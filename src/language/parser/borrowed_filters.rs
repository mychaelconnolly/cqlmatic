use super::super::advice::filter_scope::trivia;
use super::*;

const OPERATOR: &str = "CQL_OPERATOR_TEXT";
const ARITHMETIC: &str = "CQL_FILTER_GLUED_TEXT";

/// Operators of other languages, the longer spelling first.
const OPERATORS: [&str; 30] = [
    "has",
    "has_cs",
    "hasprefix",
    "hassuffix",
    "contains",
    "icontains",
    "contains_cs",
    "startswith",
    "startswith_cs",
    "starts with",
    "beginswith",
    "begins with",
    "endswith",
    "endswith_cs",
    "ends with",
    "matches regex",
    "matches",
    "rlike",
    "regexp",
    "ilike",
    "equals",
    "eq",
    "neq",
    "ne",
    "gt",
    "ge",
    "lt",
    "le",
    "is not",
    "is",
];
/// The same behind `does not`.
const VERBS: [&str; 5] = ["contain", "start with", "begin with", "end with", "equal"];

fn bare_token(source: &str) -> &str {
    source.split(bare_pattern_delimiter).next().unwrap_or("")
}

pub(in crate::language) fn regex_text(text: &str) -> Option<String> {
    let mut escaped = false;
    let mut pattern = String::new();
    for c in text.chars() {
        if c == '/' && !escaped {
            pattern.push('\\');
        }
        pattern.push(c);
        escaped = c == '\\' && !escaped;
    }
    super::super::validate::regex_syntax(&pattern)
        .ok()
        .map(|()| pattern)
}

pub(super) fn bound_regex_hint(name: &str, text: &str) -> String {
    format!(
        "Use a regex literal or a function call after =~.{}",
        value_or_regex(&field(name), "=", &quote(text), text)
    )
}

/// The two filters that a match operator with quoted text can stand for. `whole` compares the value.
pub(super) fn value_or_regex(tested: &str, sign: &str, whole: &str, text: &str) -> String {
    let mut message = String::new();
    if text.is_empty() || text.contains(['`', '"', '\r', '\n']) {
        return message;
    }
    let comparison = format!("{tested}{sign}{whole}");
    // As quoted text, a pattern such as `^web[0-9]+$` gets a warning of its own.
    let pattern = whole.starts_with('"')
        && super::super::advice::quoted_patterns::intent(text, false).is_some();
    if !pattern && super::super::advice::passes(&comparison) {
        message.push_str(&format!(" For the whole value, write {comparison}."));
    }
    if let Some(pattern) = regex_text(text) {
        let regex = format!("{tested}{sign}/{pattern}/");
        if super::super::advice::passes(&regex) {
            message.push_str(&format!(" For a regex, write {regex}."));
        }
    }
    message
}

fn operand(source: &str) -> Option<(&str, &str)> {
    let word = source
        .split(|c: char| c.is_whitespace() || "|(){},;=<>!+*/-%".contains(c))
        .next()?;
    if expression_name(word) || is_number(word) {
        Some((word, &source[word.len()..]))
    } else {
        None
    }
}

fn expression_name(word: &str) -> bool {
    simple_identifier(word.strip_prefix('@').unwrap_or(word))
        && !reserved_field_prefix(word)
        && !["true", "false"]
            .iter()
            .any(|s| word.eq_ignore_ascii_case(s))
}

fn is_number(word: &str) -> bool {
    word.parse::<serde_json::Number>().is_ok()
}

fn relational(source: &str) -> Option<(&str, &str)> {
    [">=", "<=", "!=", "=", ">", "<"]
        .into_iter()
        .find_map(|op| source.strip_prefix(op).map(|tail| (op, tail)))
}

// Require spaces around arithmetic signs. Glued values can be hostnames, offsets or paths.
fn arithmetic_tail(mut source: &str) -> (&str, Option<char>) {
    let mut first = None;
    while let Some(sign) = source
        .strip_prefix(query_space)
        .map(str::trim_start)
        .and_then(|tail| {
            tail.chars()
                .next()
                .filter(|c| "+-*/%".contains(*c))
                .map(|sign| (tail, sign))
        })
    {
        let (tail, sign) = sign;
        let Some((_, end)) = tail[1..]
            .strip_prefix(query_space)
            .and_then(|s| operand(s.trim_start()))
        else {
            break;
        };
        first.get_or_insert(sign);
        source = end;
    }
    (source, first)
}

fn simple_call_argument(source: &str) -> Option<(&str, &str)> {
    let (arg, tail) = first_word(source.trim_start());
    (arg.is_empty() || expression_name(arg) || is_number(arg))
        .then(|| tail.strip_prefix(')').map(|after| (arg, after)))?
}

fn continues_operand(tail: &str) -> bool {
    tail.starts_with('(') || relational(tail.trim_start()).is_some()
}

fn compare_op(op: &str) -> &str {
    if op == "=" { "==" } else { op }
}

fn arithmetic_hint(source: &str) -> Option<(usize, String)> {
    let (left, after_left) = operand(source)?;
    let (after_arithmetic, left_sign) = arithmetic_tail(after_left);
    let (op, right) = relational(after_arithmetic.trim_start())?;
    let right = right.trim_start();
    let (right_word, after_right) = operand(right)?;
    let (tail, right_sign) = arithmetic_tail(after_right);
    if continues_operand(tail) {
        return None;
    }
    let end = source.len() - tail.len();
    let expr = &source[..end];
    let left_expr = source[..source.len() - after_arithmetic.len()].trim_end();
    let right_expr = &right[..right.len() - tail.len()];
    if let Some(sign) = left_sign {
        if !matches!(op, "=" | "!=")
            || matches!(sign, '+' | '%')
            || is_number(left_expr.split_whitespace().last()?)
        {
            // In an equality with a bare RHS, the value is text.
            if matches!(op, "=" | "!=") && right_sign.is_none() && !is_number(right_word) {
                return None;
            }
            return Some((
                end,
                format!("test({left_expr} {} {right_expr})", compare_op(op)),
            ));
        }
    } else if right_sign.is_some() && expression_name(left) {
        if op == "=" {
            return Some((end, format!("{left} := {right_expr}")));
        }
        if !matches!(op, "!=") && is_number(right_word) {
            return Some((end, format!("test({expr})")));
        }
    } else if op == "="
        && expression_name(left)
        && field_like_identifier(right_word)
        && let Some((other, tail)) = after_right.strip_prefix('+').and_then(operand)
        && field_like_identifier(other)
        && tail.chars().next().is_none_or(bare_pattern_delimiter)
        && !continues_operand(tail)
    {
        return Some((
            source.len() - tail.len(),
            format!("{left} := {right_word} + {other}"),
        ));
    }
    None
}

fn negated_term<'a>(mut source: &'a str, mut term: &'a Filter) -> (&'a str, &'a Filter, bool) {
    let mut negated = false;
    while let Filter::Not(inner) = term {
        let Some(tail) = source.strip_prefix('!').or_else(|| {
            let (keyword, rest) = source.split_at_checked(3)?;
            (keyword.eq_ignore_ascii_case("not") && rest.starts_with(query_space)).then_some(rest)
        }) else {
            break;
        };
        term = inner;
        negated = !negated;
        source = trivia(tail);
    }
    (source, term, negated)
}

fn between_hint(tested: &str, low: &str, high: &str, quoted: bool) -> Option<String> {
    if is_number(low) && is_number(high) {
        return Some(format!("({tested}>={low} {tested}<={high})"));
    }
    if !quoted {
        return None;
    }
    if tested == "@timestamp" {
        return Some("the time range of the search to select those timestamps".into());
    }
    Some(format!(
        "parseTimestamp() to convert date strings to numbers first, then compare {tested} with the two bounds using >= and <="
    ))
}

fn borrowed_word_hint(
    tested: &str,
    op: &str,
    text: &str,
    quoted: bool,
    negated: bool,
) -> Option<String> {
    let compares = matches!(
        op,
        "eq" | "neq" | "ne" | "equals" | "equal" | "gt" | "ge" | "lt" | "le"
    );
    // Messages say that something "has stopped" or "has 5 errors".
    let meant = quoted
        || matches!(op, "eq" | "neq")
        || op != "has" && field_like_identifier(tested)
        || compares && is_number(text);
    if text.is_empty() || !meant {
        return None;
    }
    let tested = field(tested);
    if let Some(form) =
        super::super::advice::filter_scope::text_operator(&tested, op, text, negated)
    {
        return Some(form);
    }
    let eq = if negated { "!=" } else { "=" };
    let sign = match op {
        "gt" => ">",
        "ge" => ">=",
        "lt" => "<",
        "le" => "<=",
        _ => "",
    };
    if !sign.is_empty() {
        return if negated {
            None
        } else if is_number(text) {
            Some(format!("{tested}{sign}{text}"))
        } else if quoted {
            Some(format!(
                "a numeric filter of the form {tested}{sign}NUMBER for a numeric comparison. Convert the values to numbers first if needed"
            ))
        } else {
            None
        };
    }
    // The older table of the parser has these without a negation.
    if op == "equals" && !negated {
        return None;
    }
    let unequal = matches!(op, "ne" | "neq" | "is not") != negated;
    let equality = match op {
        "eq" | "neq" | "ne" => true,
        "equals" | "equal" => quoted || is_number(text),
        "is" | "is not" => {
            quoted
                && !["null", "empty"]
                    .iter()
                    .any(|v| text.eq_ignore_ascii_case(v))
        }
        _ => false,
    };
    let escaped = || super::super::plan::regex_literal(text);
    if equality {
        let sign = if unequal { "!=" } else { "=" };
        return Some(
            if !quoted
                && !is_number(text)
                && matches!(op, "eq" | "neq" | "ne")
                && !text.eq_ignore_ascii_case("null")
                && !text.contains('*')
            {
                format!("{tested}{sign}{text}")
            } else if text.contains('*') {
                format!("{tested}{sign}/{}/", escaped())
            } else {
                format!("{tested}{sign}{}", quote(text))
            },
        );
    }
    // A word starts or ends only beside a letter or digit, so `-enc` has no boundary before it.
    let boundary = |c: Option<char>| match c {
        Some(c) if c.is_alphanumeric() || c == '_' => r"\b",
        _ => "",
    };
    let (first, last) = (boundary(text.chars().next()), boundary(text.chars().last()));
    let (prefix, suffix, flags) = match op {
        "has" => (first, last, "i"),
        "has_cs" => (first, last, ""),
        "hasprefix" => (first, "", "i"),
        "hassuffix" => ("", last, "i"),
        "contain" | "icontains" => ("", "", "i"),
        "contains_cs" => ("", "", ""),
        "startswith_cs" | "starts with" | "start with" | "beginswith" | "begins with"
        | "begin with" => (r"\A", "", ""),
        "endswith_cs" | "ends with" | "end with" => ("", r"\z", ""),
        "matches" | "matches regex" | "rlike" | "regexp" if quoted => {
            let pattern = regex_text(text).unwrap_or_else(|| "pattern".into());
            return Some(format!("{tested}{eq}/{pattern}/"));
        }
        "ilike" if quoted => {
            let pattern = sql_like_regex(text).unwrap_or_else(|| "pattern".into());
            return Some(format!("{tested}{eq}/{pattern}/i"));
        }
        _ => return None,
    };
    if op.ends_with("_cs") && !matches!(op, "has_cs") && !text.contains('*') {
        let start = if prefix.is_empty() { "*" } else { "" };
        let end = if suffix.is_empty() { "*" } else { "" };
        return Some(format!(
            "{tested}{eq}{}",
            quote(&format!("{start}{text}{end}"))
        ));
    }
    let escaped = escaped();
    let literal = &escaped[2..escaped.len() - 2];
    Some(format!("{tested}{eq}/{prefix}{literal}{suffix}/{flags}"))
}

fn sql_like_regex(text: &str) -> Option<String> {
    let mut pattern = String::from(r"\A");
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '%' => pattern.push_str(r"[\s\S]*"),
            '_' => pattern.push_str(r"[\s\S]"),
            other => {
                let literal = if other == '\\' { chars.next()? } else { other };
                let mut buf = [0; 4];
                let escaped = super::super::plan::regex_literal(literal.encode_utf8(&mut buf));
                pattern.push_str(&escaped[2..escaped.len() - 2]);
            }
        }
    }
    pattern.push_str(r"\z");
    Some(pattern)
}

impl Parser<'_> {
    pub(super) fn refuse_bound_function<T>(
        &self,
        start: usize,
        name: &str,
        mut call: Call,
        mut negated: bool,
    ) -> Result<T> {
        let general = "A bound function needs its own pipeline stage. Use separate case branches for alternatives.";
        if !self.bound_rewrites {
            return self.fail(general, false);
        }
        let mut start_of_term = start;
        for &term in self.terms.iter().rev().filter(|&&term| term < start) {
            let prefix = self.input[term..start_of_term].trim();
            if prefix != "!" && !prefix.eq_ignore_ascii_case("not") {
                break;
            }
            start_of_term = term;
            negated = !negated;
        }
        if call.name.eq_ignore_ascii_case("cidr")
            && let [arg] = call.args.as_mut_slice()
            && arg.name.is_none()
        {
            arg.name = Some("subnet".into());
        }
        let bang = if negated { "!" } else { "" };
        let bound = format!("{} =~ {bang}{}", field(name), call.render());
        call.args.push(Arg {
            name: Some("field".into()),
            value: Value::String(name.into()),
        });
        let can_branch = crate::catalog::resolve(&call).is_some_and(|resolved| {
            resolved.function.resolved_effect(&resolved.arguments) == crate::catalog::Effect::Filter
        });
        let Some((guidance, rewrite)) =
            self.bound_stage_rewrite(start_of_term, call.end, &bound, can_branch)
        else {
            return self.fail(general, false);
        };
        self.fail(&format!("{guidance} Write {rewrite}."), false)
    }

    fn bound_stage_rewrite(
        &self,
        start: usize,
        end: usize,
        bound: &str,
        can_branch: bool,
    ) -> Option<(&'static str, String)> {
        const MARKER: &str = "__cqlmatic_bound_filter";
        let before = self.input.get(self.stage..start)?;
        let after = self.input.get(end..)?;
        if before.contains(MARKER) || after.contains(MARKER) {
            return None;
        }
        // Parse the surrounding Boolean expression with the bound call treated as one term.
        let text = format!("{before} {MARKER}=* {after}");
        let mut reader = Parser::new(&text, 0, false);
        let filter = reader
            .and(&mut LinkSuffix::new(PipelineKind::TopLevel))
            .ok()??;
        // Trimming a line break can extend a comment across a proposed pipe.
        if reader
            .comments
            .iter()
            .any(|comment| text[comment.start..].starts_with("//"))
        {
            return None;
        }
        let after = text
            .get(before.len() + MARKER.len() + 3..reader.pos)?
            .trim();
        let before = before.trim();
        let marker =
            |term: &Filter| matches!(term, Filter::Compare { field, .. } if field == MARKER);
        let join = |before: &str, after: &str, separator| {
            [before, bound, after]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(separator)
        };
        let (guidance, rewrite) = match &filter {
            Filter::And(terms) if terms.iter().any(marker) => {
                let before = before
                    .rsplit_once(char::is_whitespace)
                    .filter(|(_, op)| op.eq_ignore_ascii_case("and"))
                    .map_or(before, |(left, _)| left.trim_end());
                let after = after
                    .split_once(char::is_whitespace)
                    .filter(|(op, _)| op.eq_ignore_ascii_case("and"))
                    .map_or(after, |(_, right)| right.trim_start());
                ("Use a pipe between stages.", join(before, after, " | "))
            }
            Filter::Or(terms) if can_branch && terms.iter().any(marker) => {
                let before = if before.is_empty() {
                    ""
                } else {
                    before
                        .strip_suffix("or")
                        .or_else(|| before.strip_suffix("OR"))?
                        .trim_end()
                };
                let after = if after.is_empty() {
                    ""
                } else {
                    after
                        .strip_prefix("or")
                        .or_else(|| after.strip_prefix("OR"))?
                        .trim_start()
                };
                (
                    "Use a case branch for each alternative.",
                    format!("case {{ {} }}", join(before, after, "; ")),
                )
            }
            term if marker(term) => ("Use the bound function in its own stage.", bound.into()),
            _ => return None,
        };
        super::super::advice::passes(&rewrite).then_some((guidance, rewrite))
    }

    fn borrowed_text(&mut self, at: usize) -> Option<(String, usize, bool)> {
        let source = &self.input[at..];
        if source.starts_with('"') {
            return self.probe(at, |p| p.string().ok().map(|text| (text, p.pos, true)));
        }
        let text = bare_token(source);
        if text.is_empty()
            || ["and", "or", "not"]
                .iter()
                .any(|w| text.eq_ignore_ascii_case(w))
        {
            None
        } else {
            Some((text.into(), at + text.len(), false))
        }
    }

    fn advise_time_modifier(&mut self, start: usize, end: usize, name: &str, text: &str) {
        let interval = text
            .strip_prefix('-')
            .filter(|d| duration(d) && matches!(name, "start" | "earliest"))
            .map(|d| {
                format!(
                    " Or remove the modifier and begin the query with setTimeInterval(start={d})."
                )
            })
            .unwrap_or_default();
        self.advise(OPERATOR, format!(
            "This compares the {name} field. To select events by time, set the time range of the search.{interval}"
        ), false, Some(start..end));
    }

    pub(super) fn advise_borrowed_comparison(
        &mut self,
        start: usize,
        name: &str,
        op: &str,
        value_start: usize,
        value: &Pattern,
    ) -> bool {
        let end = self.pos;
        let Pattern::Text(text) = value else {
            return false;
        };
        if op == "=" && matches!(name, "start" | "end") && time_modifier(text) {
            self.advise_time_modifier(start, end, name, text);
            return true;
        }
        if !self.input[value_start..end].starts_with(text.as_str()) {
            return false;
        }
        let tail = self.input[self.pos..].trim_start();
        let at = self.input.len() - tail.len();
        let tested = field(name);
        if op == "=" {
            if text.eq_ignore_ascii_case("not")
                && at > end
                && let Some((next, value_end, quoted)) = self.borrowed_text(at)
                && (quoted || simple_identifier(&next))
                && !continues_operand(&self.input[value_end..])
            {
                self.advise(OPERATOR, format!(
                    "This compares {tested} with {} and searches event text for {}. For inequality, write {tested}!={}. For the whole value, write {tested}={}.",
                    quote(text), quote(&next), quote(&next), quote(&format!("{text} {next}"))
                ), false, Some(start..value_end));
                return true;
            }
            if let Some((low, high)) = text.split_once("..")
                && let Some(hint) = between_hint(&tested, low, high, false)
            {
                self.advise(
                    OPERATOR,
                    format!(
                        "This compares with the text {}. For an inclusive range, write {hint}.",
                        quote(text)
                    ),
                    false,
                    Some(start..end),
                );
                return true;
            }
            if matches!(name, "earliest" | "latest") && time_modifier(text) {
                self.advise_time_modifier(start, end, name, text);
                return true;
            }
        }
        if self.bound_rewrites
            && ["regex", "wildcard", "cidr"]
                .iter()
                .any(|name| text.eq_ignore_ascii_case(name))
            && let Some((range, message)) =
                super::super::advice::predicate_edit(self.input, self.stage, start, &self.terms)
        {
            self.advise(ARITHMETIC, message, false, Some(range));
            return true;
        }
        if self.rest().starts_with('(') {
            if !matches!(op, "=" | "!=")
                && ["ago", "now"]
                    .iter()
                    .any(|word| text.eq_ignore_ascii_case(word))
            {
                return true;
            }
            if self.bound_rewrites
                && crate::catalog::function(text).is_some()
                && let Some((range, message)) =
                    super::super::advice::comparison_call(self.input, self.stage, start)
            {
                self.advise(ARITHMETIC, message, false, Some(range));
                return true;
            }
        }
        if self.rest().starts_with('(')
            && let Some(function) = crate::catalog::function(text)
            && let Some((arg, closing)) = simple_call_argument(&self.rest()[1..])
        {
            let (tail, _) = arithmetic_tail(closing);
            let expression_end = self.input.len() - tail.len();
            let expression = &self.input[value_start..expression_end];
            let scalar_field = if expression_name(name) {
                name.into()
            } else {
                format!("getField({})", quote(name))
            };
            let use_test = format!("test({scalar_field} {} {expression})", compare_op(op));
            // A function without `as`, such as cidr(), filters events and gives no value.
            let gives_value = function.scalar_computation()
                && function.argument_kind("as").is_some()
                && function.positional.first().is_some_and(|first| {
                    let needed = function.required;
                    needed.is_empty() || needed == [*first] && !arg.is_empty()
                });
            let hint = if !gives_value {
                format!("Call {}() in its own stage.", function.name)
            } else {
                let placement = super::super::advice::comparison_placement(
                    self.input,
                    self.stage,
                    start..expression_end,
                    &use_test,
                );
                if op == "=" && placement == format!("Write {use_test}.") {
                    format!(
                        "To calculate the value, write {tested} := {expression}. To compare, use {use_test} in its own stage."
                    )
                } else {
                    placement
                }
            };
            self.advise(
                ARITHMETIC,
                format!(
                    "This compares {tested} with the text {}. {hint}",
                    quote(text)
                ),
                false,
                Some(start..expression_end),
            );
            return true;
        }
        false
    }

    /// `host !~ /x/` or `host~/x/`, with or without spaces: CQL looks for all of it in the event text.
    pub(super) fn advise_match_operators(&mut self, terms: &[&Filter], starts: &[usize]) {
        for (&term, &offset) in terms.iter().zip(starts) {
            let (word, negated) = match term {
                Filter::Text(Pattern::Text(word)) => (word, false),
                Filter::Not(inner) if let Filter::Text(Pattern::Text(word)) = inner.as_ref() => {
                    (word, true)
                }
                _ => continue,
            };
            let name = word.split('~').next().unwrap_or(word);
            if !simple_identifier(name.strip_prefix(['#', '@']).unwrap_or(name)) {
                continue;
            }
            let Some(after_name) = after_bare_text(&self.input[offset..], name, negated) else {
                continue;
            };
            let operator = trivia(after_name);
            let (sign, after) = match operator.strip_prefix("!~") {
                Some(after) => ("!=", after),
                None => match operator.strip_prefix('~') {
                    Some(after) => ("=", after),
                    None => continue,
                },
            };
            let source = after.trim_start();
            let Some((value, end)) = read_value(self.input, self.input.len() - source.len()) else {
                continue;
            };
            if !self.input[end..]
                .chars()
                .next()
                .is_none_or(bare_pattern_delimiter)
            {
                continue;
            }
            let tested = if negated {
                format!("not {}", field(name))
            } else {
                field(name)
            };
            let forms = match &value {
                Pattern::Regex { flags, .. } => {
                    // `bash ~/bin/`, `bash.exe ~/bin/` and `bob~/bin/x` look for a folder.
                    let program = name.rsplit_once('.').is_some_and(|(_, ending)| {
                        let mut suffixes = crate::value_shapes::FILE_SUFFIXES.iter();
                        suffixes.any(|suffix| ending.eq_ignore_ascii_case(suffix))
                    });
                    let home = sign == "="
                        && operator.len() < after_name.len()
                        && source.len() == after.len()
                        && (program || !field_like_identifier(name));
                    if home || !valid_literal_regex_flags(flags) {
                        continue;
                    }
                    let form = format!("{tested}{sign}{}", value.render());
                    if super::super::advice::passes(&form) {
                        format!(" Write {form}.")
                    } else {
                        format!(" Write {tested}{sign} before the regex.")
                    }
                }
                Pattern::Text(text) if source.starts_with('"') => {
                    if sign == "=" || text.contains('*') {
                        value_or_regex(&tested, sign, &quote(text), text)
                    } else {
                        // `!~` is a regex in some languages. In others it ignores the letter case.
                        let literal = super::super::plan::regex_literal(text);
                        let whole = format!("/{literal}/i");
                        let plain = literal == format!(r"\A{text}\z");
                        Some(value_or_regex(&tested, sign, &whole, text))
                            .filter(|forms| !plain && !forms.is_empty())
                            .unwrap_or_else(|| format!(" Write {tested}!={whole}."))
                    }
                }
                _ => continue,
            };
            if !forms.is_empty() {
                self.advise(OPERATOR, format!(
                    "This operator is searched as event text.{forms} To search for the phrase, put it in double quotes."
                ), false, Some(offset..end));
            }
        }
    }

    pub(super) fn advise_borrowed_terms(&mut self, terms: &[&Filter], starts: &[usize]) {
        let mut covered = 0;
        for (&term, &offset) in terms.iter().zip(starts) {
            if offset < covered {
                continue;
            }
            let (source, term, negated) = negated_term(&self.input[offset..self.pos], term);
            let start = self.pos - source.len();
            match term {
                Filter::Text(Pattern::Text(word)) if source.starts_with(word) => {
                    if word.contains(':') || word.eq_ignore_ascii_case("exists") {
                        self.advise_colon_or_exists(offset, start, word, negated);
                    }
                }
                Filter::Compare { .. } => {}
                _ => continue,
            }
            let hint = arithmetic_hint(source).or_else(|| self.text_arithmetic(source, start));
            if let Some((len, hint)) = hint {
                covered = start + len;
                let (range, hint) = if hint.starts_with("test(") {
                    let scope = super::super::advice::filter_scope::surrounding_filter(
                        self.input,
                        self.stage,
                        start..covered,
                    );
                    let Some(scope) = scope else {
                        self.advise(ARITHMETIC, "This runs a field comparison and searches the rest as event text. Use test() for this condition. The negation applies to the whole group.", false, Some(offset..covered));
                        continue;
                    };
                    let filter = if scope.negated {
                        format!("not {hint}")
                    } else {
                        hint
                    };
                    let place = self.step_place(scope.range.clone(), &filter);
                    let range = if scope.negated {
                        scope.range
                    } else {
                        offset..covered
                    };
                    (range, format!("{filter}{place}"))
                } else {
                    (start..covered, hint)
                };
                self.advise(
                    ARITHMETIC,
                    format!(
                        "This runs a field comparison and searches the rest as event text. Write {hint}."
                    ),
                    false,
                    Some(range),
                );
            }
        }
    }

    fn is_entire_filter(&mut self, range: Range<usize>) -> bool {
        range.start == self.stage && self.trivia_ends_stage(range.end)
    }

    /// Where to put `call`, which cannot stand between filters.
    fn step_place(&mut self, range: Range<usize>, call: &str) -> String {
        if self.is_entire_filter(range) {
            return String::new();
        }
        let own = " as a step of its own, behind a pipe";
        let stage = &self.input[self.stage..];
        let stage = stage.split(['|', ';', '}']).next().unwrap_or(stage);
        if stage
            .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')'))
            .any(|word| word.eq_ignore_ascii_case("or"))
        {
            format!("{own}. Beside or, write each condition as a branch: case {{ a=1; {call} }}")
        } else {
            own.into()
        }
    }

    /// `name = a + "text" + b`, where plus signs join quoted text and fields behind an equals sign.
    fn text_arithmetic(&mut self, source: &str, start: usize) -> Option<(usize, String)> {
        let (name, after_name) = operand(source)?;
        let first = after_name.trim_start().strip_prefix('=')?.trim_start();
        if !expression_name(name) {
            return None;
        }
        let mut at = start + source.len() - first.len();
        let mut format = String::new();
        let mut fields = Vec::new();
        let mut texts = Vec::new();
        loop {
            if self.input[at..self.pos].starts_with('"') {
                let (text, end, _) = self.borrowed_text(at)?;
                if end > self.pos {
                    return None;
                }
                format.push_str(&text.replace('%', "%%"));
                texts.push(text);
                at = end;
            } else {
                let (field, tail) = operand(&self.input[at..self.pos])?;
                if !expression_name(field) {
                    return None;
                }
                format.push_str("%s");
                fields.push(field.to_owned());
                at = self.pos - tail.len();
            }
            let Some(next) = self.input[at..self.pos]
                .strip_prefix(query_space)
                .and_then(|tail| tail.trim_start().strip_prefix('+'))
                .and_then(|tail| tail.strip_prefix(query_space))
            else {
                break;
            };
            at = self.pos - next.trim_start().len();
        }
        let compared = match texts.as_slice() {
            [] => true,
            [text] => fields.len() < 2 && (field_like_identifier(text) || is_number(text)),
            _ => false,
        };
        if compared
            || fields.is_empty()
            || self.input[at..self.pos]
                .trim_start()
                .starts_with(['=', '<', '>', '!', '+', '-', '*', '/', '%', '('])
        {
            return None;
        }
        let fields = if let [field] = fields.as_slice() {
            field.clone()
        } else {
            format!("[{}]", fields.join(", "))
        };
        Some((
            at - start,
            format!("{name} := format({}, field={fields})", quote(&format)),
        ))
    }

    pub(super) fn advise_borrowed_words(
        &mut self,
        offset: usize,
        name: &str,
        next: usize,
        negated_name: bool,
    ) -> bool {
        let rest = &self.input[next..self.pos];
        if rest.is_empty() {
            return false;
        }
        if let Some(value) = rest.strip_prefix(':') {
            return self.advise_colon(offset, name, self.pos - value.len(), negated_name);
        }
        let (first, after_first) = first_word(rest);
        let lower = first.to_ascii_lowercase();
        if lower == "not"
            && field_like_identifier(name)
            && let (null, _) = first_word(after_first)
            && null.eq_ignore_ascii_case("null")
            && !self.input[next + rest.len() - after_first.len() + null.len()..]
                .trim_start()
                .starts_with(['=', '!', '<', '>'])
        {
            let end = next + rest.len() - after_first.len() + null.len();
            let prefix = if negated_name { "not " } else { "" };
            self.advise(
                "CQL_NULL_TEXT",
                format!(
                    "This searches event text. For a field-presence check, write {prefix}{}=*.",
                    field(name)
                ),
                false,
                Some(offset..end),
            );
            return true;
        }
        let (negate, source) = negation(rest);
        let (word, bounds) = first_word(source);
        if word.eq_ignore_ascii_case("between") {
            let at = self.pos - bounds.len();
            return self.advise_borrowed_between(offset, name, at, negated_name != negate);
        }
        let Some((op, remainder)) = borrowed_operator(source, rest) else {
            return false;
        };
        let at = self.pos - remainder.len();
        let Some((text, end, quoted)) = self.borrowed_text(at) else {
            return false;
        };
        let equality_value = matches!(op, "eq" | "neq" | "ne")
            && (plain_colon_value(&text) || text.parse::<std::net::IpAddr>().is_ok());
        if !quoted && !equality_value && !is_number(&text) && !simple_identifier(&text) {
            return false;
        }
        if end > self.pos || continues_operand(&self.input[end..]) {
            return false;
        }
        let Some(after_name) = after_bare_text(&self.input[offset..next], name, negated_name)
        else {
            return false;
        };
        let name_start = next - after_name.len() - name.len();
        let Some(scope) = crate::language::advice::filter_scope::surrounding_filter(
            self.input,
            self.stage,
            name_start..end,
        ) else {
            self.advise(OPERATOR, "This operator is searched as event text. Use a field comparison. The negation applies to the whole group.", false, Some(offset..end));
            return true;
        };
        if !quoted && text.eq_ignore_ascii_case("null") && matches!(op, "eq" | "neq" | "ne") {
            let absence = (op == "eq") != (scope.negated != negate);
            let sign = if absence { "!=" } else { "=" };
            let opposite = if absence { "=" } else { "!=" };
            let tested = field(name);
            self.advise(OPERATOR, format!(
                "This searches event text. For a presence check, write {tested}{sign}*. For the text null, write {tested}{opposite}\"null\"."
            ), false, Some(scope.range));
            return true;
        }
        let case_insensitive = matches!(op, "contains" | "startswith" | "endswith");
        let Some(mut hint) = borrowed_word_hint(
            name,
            op,
            &text,
            quoted,
            if case_insensitive {
                scope.negated != negate
            } else {
                negate
            },
        ) else {
            return false;
        };
        if scope.negated && !case_insensitive {
            hint = format!("not ({hint})");
        }
        self.advise(OPERATOR, format!(
            "This operator is searched as event text. Write {hint}. To search for the phrase, put it in double quotes."
        ), false, Some(if scope.negated { scope.range } else { offset..end }));
        true
    }

    fn advise_borrowed_between(
        &mut self,
        offset: usize,
        name: &str,
        value: usize,
        negated: bool,
    ) -> bool {
        let tested = field(name);
        let Some(source) = self.input.get(value..self.pos) else {
            return false;
        };
        let (hint, end) = if let Some(inner) = source.strip_prefix('(') {
            let Some((bounds, tail)) = inner.split_once(')') else {
                return false;
            };
            let Some((low, high)) = bounds.split_once("..") else {
                return false;
            };
            (
                between_hint(&tested, low.trim(), high.trim(), false),
                self.pos - tail.len(),
            )
        } else {
            let Some((low, low_end, low_quoted)) = self.borrowed_text(value) else {
                return false;
            };
            let (and, remainder) = first_word(self.input[low_end..self.pos].trim_start());
            if !and.eq_ignore_ascii_case("and") {
                return false;
            }
            let at = self.pos - remainder.len();
            let Some((high, end, high_quoted)) = self.borrowed_text(at) else {
                return false;
            };
            let quoted = low_quoted && high_quoted;
            (between_hint(&tested, &low, &high, quoted), end)
        };
        if let Some(mut hint) = hint {
            let intro = if hint.starts_with('(') {
                if negated {
                    hint.insert_str(0, "not ");
                }
                "Write"
            } else if tested == "@timestamp" {
                if negated {
                    hint = "not with two @timestamp comparisons that use the interval bounds in epoch milliseconds".into();
                    "Use"
                } else {
                    "Set"
                }
            } else {
                if negated {
                    hint.push_str(", then negate the range");
                }
                "Use"
            };
            self.advise(
                OPERATOR,
                format!("This range is searched as event text. {intro} {hint}."),
                false,
                Some(offset..end),
            );
            return true;
        }
        false
    }

    fn advise_colon_or_exists(
        &mut self,
        start: usize,
        word_start: usize,
        word: &str,
        negated: bool,
    ) {
        let token_end = word_start + word.len();
        let source = &self.input[token_end..self.pos];
        let prefix = if negated { "not " } else { "" };
        if word.eq_ignore_ascii_case("exists")
            && source.starts_with(query_space)
            && let Some((name, end, false)) =
                self.borrowed_text(self.pos - source.trim_start().len())
            && field_like_identifier(&name)
            && !continues_operand(&self.input[end..])
        {
            self.advise(
                "CQL_NULL_TEXT",
                format!(
                    "This searches event text. For a field-presence check, write {prefix}{}=*.",
                    field(&name)
                ),
                false,
                Some(start..end),
            );
            return;
        }
        let Some((name, value)) = word.split_once(':') else {
            return;
        };
        if crate::catalog::function(word).is_some()
            || !simple_identifier(name.strip_prefix('#').unwrap_or(name))
        {
            return;
        }
        if !self.advise_colon(start, name, word_start + name.len() + 1, negated)
            && name.starts_with(|c: char| c.is_ascii_alphabetic())
            && plain_colon_value(value)
        {
            self.advise(
                COLON_TEXT,
                plain_colon_hint(name, value, word, negated),
                true,
                Some(word_start..token_end),
            );
        }
    }

    pub(super) fn single_quoted_colon_error(&self, name: &str) -> Option<Failure> {
        let is_name = |name: &str| simple_identifier(name.strip_prefix('#').unwrap_or(name));
        if !is_name(name) {
            return None;
        }
        let mut term = Some((name, self.rest().strip_prefix(":'")?));
        let mut comparisons = Vec::new();
        let mut complete = false;
        while let Some((name, value)) = term {
            let Some((value, tail)) = value.split_once('\'') else {
                break;
            };
            if value.ends_with('\\') || value.contains(['`', '"']) {
                break;
            }
            comparisons.push(format!("{}={}", field(name), quote(value)));
            let Some(next) = tail.trim_start().strip_prefix('+') else {
                complete = bound_operand_ends(tail);
                break;
            };
            term = next
                .trim_start()
                .split_once(":'")
                .filter(|(name, _)| is_name(name));
        }
        let advice = if complete {
            format!(" Write {}.", comparisons.join(" "))
        } else {
            String::new()
        };
        let mut diagnostic = Diagnostic::error(
            "CQL_QUOTE",
            format!("Use field comparisons with straight double quotes.{advice}"),
        );
        diagnostic.span = Some(Box::new(span(self.input, self.pos + 1, self.pos + 2)));
        Some(Failure {
            diagnostic,
            unsupported: false,
        })
    }

    pub(super) fn advise_explicit_colon(&mut self, start: usize) {
        use super::super::advice::filter_scope::{
            ColonFilter, colon_filter, colon_list_can_be_stage, negate_filter, surrounding_filter,
        };

        let Some(ColonFilter {
            range,
            mut form,
            inline,
        }) = colon_filter(self.input, start)
        else {
            return;
        };
        let Some(scope) = surrounding_filter(self.input, self.stage, range.clone()) else {
            self.advise(OPERATOR, "A colon here searches event text. Use a field comparison. The negation applies to the whole group.", false, Some(range));
            return;
        };
        let mut separate = false;
        if let Some(inline) = inline {
            if colon_list_can_be_stage(self.input, self.stage, &scope.range) {
                separate = scope.range.end > range.end
                    || !self.input[self.stage..scope.range.start].trim().is_empty();
            } else {
                form = inline;
            }
        }
        if scope.negated {
            let Some(negated) = negate_filter(&form) else {
                return;
            };
            form = negated;
        }
        if separate {
            form.push_str(" as a step of its own, behind a pipe");
        }
        self.advise_colon_hint(
            if scope.negated { scope.range } else { range },
            false,
            &form,
        );
    }

    /// `name:value`, `name: value` or `name : value`, where `value` starts behind the colon.
    fn advise_colon(&mut self, start: usize, name: &str, value: usize, negated: bool) -> bool {
        use super::super::advice::filter_scope::colon_filter;

        let name_start = self.input[..value - 1]
            .trim_end()
            .len()
            .saturating_sub(name.len());
        if colon_filter(self.input, name_start).is_some() {
            return true;
        }
        let tested = field(name);
        let named = field_like_identifier(name);
        let tail = self.input[value..self.pos].trim_start();
        let at = self.pos - tail.len();
        let label = self.input[..value - 1].ends_with(name);
        let attached = label && at == value;
        let (values, end) = if tail.starts_with('(') {
            match self.colon_values(at + 1) {
                Some(list) if named => list,
                _ => return false,
            }
        } else {
            let Some((text, end, quoted)) = self.borrowed_text(at) else {
                return false;
            };
            let exists = attached && name.eq_ignore_ascii_case("_exists_");
            if exists && simple_identifier(&text) {
                self.advise_colon_hint(start..end, negated, &format!("{}=*", field(&text)));
                return true;
            }
            let read = match quoted {
                true => attached || named && !log_label(name),
                false => colon_value(name, &text, !attached) || named && network(&text),
            };
            // "sshd.service: Deactivated successfully" is a message.
            let message = label && !attached && !quoted && word_follows(&self.input[end..]);
            if !read || message || continues_operand(&self.input[end..]) {
                return false;
            }
            if attached && !quoted && is_number(&text) {
                let word = &self.input[value - name.len() - 1..end];
                self.advise(
                    OPERATOR,
                    plain_colon_hint(name, &text, word, negated),
                    false,
                    Some(start..end),
                );
                return true;
            }
            if text == "*" && !quoted {
                self.advise_colon_hint(start..end, negated, &format!("{tested}=*"));
                return true;
            }
            (vec![text], end)
        };
        let quoted: Vec<_> = values.iter().map(|value| quote(value)).collect();
        let list = match quoted.as_slice() {
            [only] => only.clone(),
            _ => format!("[{}]", quoted.join(", ")),
        };
        let hint = if values.iter().all(|value| network(value)) {
            let call = format!("cidr({tested}, subnet={list})");
            let place = self.step_place(start..end, &call);
            call + &place
        } else if quoted.len() == 1 {
            format!("{tested}={list}")
        } else if self.is_entire_filter(start..end) {
            format!("in({tested}, values={list})")
        } else {
            let each: Vec<_> = quoted
                .iter()
                .map(|value| format!("{tested}={value}"))
                .collect();
            format!("({})", each.join(" or "))
        };
        self.advise_colon_hint(start..end, negated, &hint);
        true
    }

    fn advise_colon_hint(&mut self, range: Range<usize>, negated: bool, hint: &str) {
        let not = if negated { "not " } else { "" };
        self.advise(OPERATOR, format!(
            "A colon here searches event text. Write {not}{hint}. To search for the phrase, put it in double quotes."
        ), false, Some(range));
    }

    fn colon_values(&mut self, mut at: usize) -> Option<(Vec<String>, usize)> {
        let mut values = Vec::new();
        loop {
            at = self.input.len() - trivia(&self.input[at..]).len();
            let (value, end, quoted) = self.borrowed_text(at)?;
            if !quoted && !plain_colon_value(&value) && !network(&value) {
                return None;
            }
            values.push(value);
            let tail = trivia(&self.input[end..]);
            if tail.starts_with(')') {
                return (values.len() > 1).then_some((values, self.input.len() - tail.len() + 1));
            }
            let (word, rest) = first_word(tail);
            if !word.eq_ignore_ascii_case("or") || !tail[word.len()..].starts_with(query_space) {
                return None;
            }
            at = self.input.len() - rest.len();
        }
    }
}

/// Whether `source` starts with `!`, `not` or `does not`, and what follows.
fn negation(source: &str) -> (bool, &str) {
    let (first, after) = first_word(source);
    if first.starts_with('!') {
        return (true, &source[1..]);
    }
    if first.eq_ignore_ascii_case("not") {
        return (true, after);
    }
    let (second, rest) = first_word(after);
    if first.eq_ignore_ascii_case("does") && second.eq_ignore_ascii_case("not") {
        return (true, rest);
    }
    (false, source)
}

/// The operator at the start of `source`, and what follows. `whole` starts with its negation.
fn borrowed_operator<'a>(source: &'a str, whole: &str) -> Option<(&'static str, &'a str)> {
    let does = source.len() < whole.len() && first_word(whole).0.eq_ignore_ascii_case("does");
    let verbs = VERBS.iter().filter(|_| does);
    verbs.chain(&OPERATORS).find_map(|spelling| {
        let mut rest = source;
        for expected in spelling.split(' ') {
            let (word, after) = first_word(rest);
            if !word.eq_ignore_ascii_case(expected) {
                return None;
            }
            rest = after;
        }
        Some((*spelling, rest))
    })
}

fn first_word(source: &str) -> (&str, &str) {
    let skip_bang = usize::from(source.starts_with('!'));
    let len = bare_token(&source[skip_bang..]).len() + skip_bang;
    (&source[..len], trivia(&source[len..]))
}

/// Whether a word follows that is no part of a filter.
fn word_follows(source: &str) -> bool {
    let (word, rest) = first_word(source.trim_start());
    let filter = word.split_once(':');
    word.starts_with(char::is_alphanumeric)
        && !["and", "or"].iter().any(|w| word.eq_ignore_ascii_case(w))
        && !filter.is_some_and(|(name, _)| field_like_identifier(name))
        && !continues_operand(rest)
}

fn plain_colon_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-*".contains(&b))
}

fn plain_colon_hint(name: &str, value: &str, word: &str, negated: bool) -> String {
    let prefix = if negated { "not " } else { "" };
    let value = if is_number(value) {
        value.into()
    } else {
        quote(value)
    };
    let text = quote(word);
    format!(
        "{word} searches event text. To test the field {name}, write {prefix}{name}={value}. To search for that text explicitly, write {prefix}{text}."
    )
}

fn colon_value(name: &str, value: &str, separated: bool) -> bool {
    field_like_identifier(name)
        && plain_colon_value(value)
        && (!value.bytes().all(|b| b.is_ascii_digit()) || numbered(name))
        && !(separated && log_label(name))
}

/// Whether the last word of a name such as `event.code`, `event_id` or `EventID` goes with a
/// number. Without it, `web01:8080` is a host and its port.
fn numbered(name: &str) -> bool {
    [
        "port", "pid", "code", "bytes", "size", "count", "id", "type",
    ]
    .iter()
    .filter_map(|word| {
        name.split_at_checked(name.len().checked_sub(word.len())?)
            .zip(Some(word))
    })
    .any(|((head, last), word)| {
        last.eq_ignore_ascii_case(word)
            && (head.is_empty()
                || head.ends_with(['.', '_'])
                || last.starts_with(|c: char| c.is_ascii_uppercase()))
    })
}

fn network(text: &str) -> bool {
    text.contains('/') && super::super::validate::valid_cidr_subnet(text)
}

fn log_label(name: &str) -> bool {
    name.ends_with("Error") || name.ends_with("Exception")
}

fn duration(value: &str) -> bool {
    let units = value.trim_start_matches(|c: char| c.is_ascii_digit());
    units.len() < value.len() && matches!(units, "s" | "m" | "h" | "d" | "w")
}

fn time_modifier(value: &str) -> bool {
    value == "now"
        || value.strip_prefix('-').is_some_and(|time| {
            time.split_once('@').map_or_else(
                || duration(time),
                |(duration_text, unit)| {
                    duration(duration_text) && matches!(unit, "s" | "m" | "h" | "d" | "w")
                },
            )
        })
}

pub(super) fn ordinary_phrase(head: &str, filter: &Filter, source: &str) -> bool {
    if !matches!(
        head.to_ascii_lowercase().as_str(),
        "session"
            | "window"
            | "duration"
            | "test"
            | "start"
            | "end"
            | "hash"
            | "now"
            | "partition"
            | "range"
            | "sample"
            | "series"
            | "neighbor"
            | "default"
            | "percentage"
    ) {
        return false;
    }
    let Filter::And(terms) = filter else {
        return false;
    };
    let mut words = source.split_whitespace();
    terms.len() > 1
        && terms.iter().all(|term| {
            matches!(term, Filter::Text(Pattern::Text(word))
            if word.chars().all(char::is_alphabetic) && !word.eq_ignore_ascii_case("by")
                && words.next() == Some(word))
        })
        && words.next().is_none()
}

pub(super) fn extended_command(word: &str) -> bool {
    [
        "eventstats",
        "streamstats",
        "mvexpand",
        "mv-expand",
        "makeresults",
        "inputlookup",
        "appendcols",
        "group_by",
    ]
    .iter()
    .any(|command| word.eq_ignore_ascii_case(command))
}

fn explicit_word_condition(raw: &str) -> Option<String> {
    // A complete condition is required before an exact edit can replace it.
    let (name, end) = super::read_name(raw, 0)?;
    let (op, tail) = first_word(trivia(&raw[end..]));
    let (value, tail) = first_word(tail);
    if !tail.is_empty() || !simple_identifier(value) {
        return None;
    }
    if op.eq_ignore_ascii_case("ne") {
        Some(format!("{}!={value}", field(&name)))
    } else if op.eq_ignore_ascii_case("not") && value.eq_ignore_ascii_case("null") {
        Some(format!("{}=*", field(&name)))
    } else {
        None
    }
}

fn field_condition(condition: &Filter) -> bool {
    match condition {
        Filter::Compare { .. } => true,
        Filter::Call(call) => crate::catalog::resolve(call).is_some_and(|resolved| {
            resolved.function.resolved_effect(&resolved.arguments) == crate::catalog::Effect::Filter
        }),
        Filter::And(parts) | Filter::Or(parts) => parts.iter().any(field_condition),
        Filter::Not(inner) => field_condition(inner),
        _ => false,
    }
}

impl Parser<'_> {
    pub(super) fn advise_filter_commands(
        &mut self,
        terms: &[&Filter],
        starts: &[usize],
        kind: PipelineKind,
    ) -> Result<()> {
        use super::super::advice::{FilterEdit, checked_filter_edit, filter_edit, filter_tail};

        let end = self.end();
        for (index, term) in terms.iter().enumerate() {
            let Filter::Text(Pattern::Text(word)) = term else {
                continue;
            };
            if word.len() > "having".len() {
                continue;
            }
            let command = word.to_ascii_lowercase();
            if !matches!(
                command.as_str(),
                "where" | "having" | "order" | "sort" | "group" | "limit"
            ) {
                continue;
            }
            let start = starts[index];
            if !self.input[start..].strip_prefix(word).is_some_and(|tail| {
                tail.starts_with(query_space) || tail.starts_with("/*") || tail.starts_with("//")
            }) {
                continue;
            }
            let inline = index > 0;
            if inline {
                let previous = &self.input[starts[index - 1]..self.end_before(start)];
                if !(matches!(terms[index - 1], Filter::Compare { .. })
                    || previous.starts_with('('))
                    || previous.split_whitespace().last().is_some_and(|last| {
                        last.eq_ignore_ascii_case("or") || last.eq_ignore_ascii_case("and")
                    })
                {
                    continue;
                }
            } else if start != self.stage || !self.input[..self.end_before(start)].ends_with('|') {
                continue;
            }

            if matches!(command.as_str(), "where" | "having") {
                let Some(&body) = starts.get(index + 1) else {
                    continue;
                };
                let raw = &self.input[body..end];
                let parsed = super::read_query(raw);
                let explicit = explicit_word_condition(raw);
                if !terms[index + 1..].iter().any(|condition| field_condition(condition))
                    && !parsed.as_ref().is_some_and(|p| matches!(p.steps.as_slice(),
                        [Step::Call(call)] if crate::catalog::resolve(call).is_some_and(|resolved|
                            resolved.function.resolved_effect(&resolved.arguments) == crate::catalog::Effect::Filter)))
                    && explicit.is_none()
                {
                    continue;
                }
                // An ordinary leading WHERE keeps the dialect-aware stage advice.
                if !inline && explicit.is_none() {
                    continue;
                }
                let form = explicit.or_else(|| {
                    let p = parsed?;
                    match p.steps.as_slice() {
                        [Step::Filter(filter)] if filter.has_call() => {
                            super::super::advice::composition_pipeline(filter)
                                .map(|(form, _)| format!("| {form}"))
                        }
                        [Step::Call(call)] => Some(format!("| {}", call.render())),
                        [Step::Filter(_)] => Some(raw.to_owned()),
                        _ => None,
                    }
                });
                let range = start..end;
                let mut message = format!("{word} is searched as event text. Leave out {word}.");
                if let Some(form) =
                    form.filter(|form| checked_filter_edit(self.input, range.clone(), form))
                {
                    message.push_str(&format!(" Write {form}."));
                }
                self.advise("CQL_BARE_COMMAND_WORD", message, false, Some(range));
                continue;
            }

            let comma = self.rest().starts_with(',');
            let end = if comma {
                self.pos + super::super::advice::clause_length(self.rest(), false)
            } else {
                end
            };
            let Some(tail) = filter_tail(&self.input[start..end], inline) else {
                continue;
            };
            if !inline && !comma {
                continue;
            }
            let range = start..end;
            let mut message = format!("{word} is searched as event text.");
            if !tail.assumption.is_empty() {
                message.push(' ');
                message.push_str(tail.assumption);
            }
            if kind == PipelineKind::Arm {
                message.push_str(" A branch cannot group, order or limit rows. A stage after the conditional applies to all branches.");
            } else {
                let form = tail.form.as_ref().map(|form| {
                    if inline {
                        format!("| {form}")
                    } else {
                        form.clone()
                    }
                });
                let advice =
                    match form.map(|form| (filter_edit(self.input, range.clone(), &form), form)) {
                        Some((FilterEdit::Exact, form)) => format!("Write {form}."),
                        Some((FilterEdit::ForbiddenRows, _)) => tail.forbidden_rows(),
                        _ => tail.opening().to_owned(),
                    };
                message.push(' ');
                message.push_str(&advice);
            }
            if comma {
                return Err(syntax_failure(self.input, range, message));
            }
            self.advise("CQL_BARE_COMMAND_WORD", message, false, Some(range));
            break;
        }
        Ok(())
    }

    pub(super) fn advise_borrowed_command(
        &mut self,
        start: usize,
        command: &str,
        filter: &Filter,
    ) -> bool {
        let terms = match filter {
            Filter::And(terms) => terms.as_slice(),
            single => std::slice::from_ref(single),
        };
        let hint = match (command.to_ascii_lowercase().as_str(), terms) {
            ("reverse", [_]) => "Use sort() with order=asc or order=desc to order the rows.".into(),
            ("uniq", [_]) => "Use groupBy() to keep one row for each value.".into(),
            ("rare", _) if super::super::advice::rare_phrase(&self.input[start..self.pos]) => {
                "Use groupBy() and sort() to rank values by count.".into()
            }
            ("delta", _) if super::super::advice::delta_phrase(&self.input[start..self.pos]) => {
                "Use neighbor() after sorting by the field that defines row order.".into()
            }
            ("flatten" | "unwind" | "unroll", [_, Filter::Text(Pattern::Text(name))])
                if expression_name(name) =>
            {
                "Use split() on the array to emit one event per element.".into()
            }
            ("grok" | "dissect", [_, .., Filter::Text(Pattern::Text(pattern))])
                if pattern.contains("%{") =>
            {
                "Use regex() with named groups to extract fields.".into()
            }
            ("parse", _)
                if self.input[start..self.pos]
                    .split_whitespace()
                    .skip(1)
                    .skip_while(|word| !word.eq_ignore_ascii_case("with"))
                    .nth(1)
                    .is_some_and(|pattern| pattern.starts_with(['*', '"'])) =>
            {
                "Use regex() with named groups to extract fields.".into()
            }
            (
                "enrich",
                [
                    _,
                    Filter::Text(Pattern::Text(_)),
                    Filter::Text(Pattern::Text(on)),
                    Filter::Text(Pattern::Text(name)),
                    ..,
                ],
            ) if on.eq_ignore_ascii_case("on") && expression_name(name) => {
                format!("Use match() with field={name} to add columns of a lookup file.")
            }
            ("kv" | "extract", [_, Filter::Compare { field: option, .. }, ..])
                if option.eq_ignore_ascii_case("pairdelim")
                    || option.eq_ignore_ascii_case("kvdelim") =>
            {
                "Use kvParse() to extract key=value pairs.".into()
            }
            (
                "bin",
                [
                    _,
                    Filter::Compare {
                        field: option,
                        op,
                        value: Pattern::Text(value),
                        ..
                    },
                    Filter::Text(Pattern::Text(name)),
                ],
            ) if option.eq_ignore_ascii_case("span")
                && op == "="
                && duration(value)
                && expression_name(name) =>
            {
                "Use bucket() for time buckets, or math:floor() to bin a numeric field.".into()
            }
            (
                "group",
                [
                    _,
                    Filter::Text(Pattern::Text(by)),
                    Filter::Text(Pattern::Text(name)),
                ],
            ) if by.eq_ignore_ascii_case("by")
                && expression_name(name)
                && self.bare_prefix_end(start, &[command, by, name], trivia).is_some() =>
            {
                "Use groupBy() to aggregate rows by field.".into()
            }
            ("chart" | "aggregate", _) if super::super::advice::aggregate_phrase(command, &self.input[start..self.pos]) => {
                "Use groupBy() with an aggregate function.".into()
            }
            (
                "facet",
                [
                    _,
                    ..,
                    Filter::Text(Pattern::Text(by)),
                    Filter::Text(Pattern::Text(name)),
                ],
            ) if by.eq_ignore_ascii_case("by") && expression_name(name) => {
                "Use groupBy() with an aggregate function, or timeChart() for a series over time.".into()
            }
            ("render", [_, Filter::Text(Pattern::Text(kind)), rest @ ..])
                if rest.first().is_none_or(
                    |term| matches!(term, Filter::Text(Pattern::Text(word)) if word.eq_ignore_ascii_case("with")),
                ) =>
            {
                match kind.to_ascii_lowercase().as_str() {
                    "timechart" | "linechart" | "areachart" => {
                        "Use timeChart() to draw a series over time.".into()
                    }
                    kind if ["chart", "table", "card"].iter().any(|e| kind.ends_with(e)) => {
                        "Leave this step out: a query does not choose its chart.".into()
                    }
                    _ => return false,
                }
            }
            (
                "having" | "filter" | "let" | "set",
                [
                    _,
                    Filter::Compare {
                        field: name,
                        op,
                        value,
                        ..
                    },
                ],
            ) if self.input[start + command.len()..self.pos].starts_with(query_space)
                && trivia(&self.input[start + command.len()..self.pos]).starts_with(name.as_str()) =>
            {
                if command.eq_ignore_ascii_case("let") || command.eq_ignore_ascii_case("set") {
                    if op != "=" || !matches!(value, Pattern::Text(_)) {
                        return false;
                    }
                    "Use an assignment to set a field.".into()
                } else {
                    "Use a field comparison or a test() filter.".into()
                }
            }
            (
                "bin" | "transaction",
                [
                    _,
                    Filter::Text(Pattern::Text(name)),
                    Filter::Compare {
                        field: option,
                        op,
                        value: Pattern::Text(value),
                        ..
                    },
                ],
            ) if expression_name(name)
                && op == "="
                && duration(value)
                && self
                    .bare_prefix_end(start, &[command, name, option], trivia)
                    .is_some() =>
            {
                if command.eq_ignore_ascii_case("bin") && option.eq_ignore_ascii_case("span") {
                    "Use bucket() for time buckets, or math:floor() to bin a numeric field.".into()
                } else if command.eq_ignore_ascii_case("transaction")
                    && option.eq_ignore_ascii_case("maxspan")
                {
                    format!("Use correlate() to relate events by {name} within the time window.")
                } else {
                    return false;
                }
            }
            _ => return false,
        };
        let end = start + self.input[start..self.pos].trim_end().len();
        self.advise("CQL_BARE_COMMAND_WORD", format!(
            "{command} is searched as event text. {hint} To search for the words, put them in double quotes."
        ), false, Some(start..end));
        true
    }

    pub(super) fn advise_single_ampersand(&mut self, terms: &[&Filter], starts: &[usize]) {
        for (index, terms) in terms.windows(3).enumerate() {
            if !matches!(terms, [Filter::Compare { .. }, Filter::Text(Pattern::Text(word)), Filter::Compare { .. }] if word == "&")
            {
                continue;
            }
            let (start, sign, right) = (starts[index], starts[index + 1], starts[index + 2]);
            let left_text = self.input[start..sign].trim_end();
            if left_text.starts_with('(')
                || left_text
                    .split_whitespace()
                    .last()
                    .is_some_and(|t| t.eq_ignore_ascii_case("and") || t.eq_ignore_ascii_case("or"))
                || !self.input[sign..right]
                    .strip_prefix('&')
                    .is_some_and(only_whitespace)
            {
                continue;
            }
            let Filter::Compare { op, .. } = terms[2] else {
                continue;
            };
            let Some(end) = self.probe(right, |p| {
                p.identifier().ok()?;
                if !p.eat(op) {
                    return None;
                }
                p.pattern(true).ok()?;
                Some(p.pos)
            }) else {
                continue;
            };
            self.advise(
                OPERATOR,
                "& is searched as event text; use and or a space between the comparisons.",
                false,
                Some(start..end),
            );
        }
    }

    pub(super) fn advise_pipe_alternative(
        &mut self,
        previous: &Step,
        before: &Range<usize>,
        step: &Step,
        after: Range<usize>,
    ) {
        let (Step::Filter(left), Step::Filter(Filter::Text(Pattern::Text(word)))) =
            (previous, step)
        else {
            return;
        };
        let mut left = left;
        while let Filter::And(terms) = left {
            let Some(last) = terms.last() else { return };
            left = last;
        }
        let Filter::Compare {
            field: name,
            op,
            value: Pattern::Text(value),
            ..
        } = left
        else {
            return;
        };
        let first = &self.input[before.clone()];
        let second = &self.input[after.clone()];
        if op != "="
            || self.input[before.end..after.start] != *"|"
            || second != word
            || !plain_colon_value(value)
            || !plain_colon_value(word)
            || value.contains('*')
            || word.contains('*')
            || !first
                .strip_suffix(value.as_str())
                .is_some_and(|left| left.trim_end().ends_with('='))
        {
            return;
        }
        let name_spelling = field(name);
        let left_text = first[..first.len() - value.len()].trim_end();
        let Some(prefix) = left_text
            .strip_suffix('=')
            .map(str::trim_end)
            .and_then(|lhs| lhs.strip_suffix(&name_spelling))
            .filter(|prefix| prefix.is_empty() || prefix.ends_with(query_space))
        else {
            return;
        };
        let start = before.start + prefix.len();
        self.advise("CQL_OR_FREE_TEXT", format!(
            "This pipe starts a new stage that searches the whole event for {}. For either value of {}, write in(field={}, values=[{}, {}]) as a separate stage.",
            quote(word), field(name), quote(name), quote(value), quote(word)
        ), false, Some(start..after.end));
    }
}

pub(super) fn suppress_time_filters(
    source: &str,
    steps: &mut [Step],
    advisories: &mut Vec<(usize, Advisory)>,
) {
    for name in ["earliest", "latest", "start", "end"] {
        if source.contains(name) && steps.iter().any(|step| writes_field(step, name)) {
            clear_time_filters(steps, advisories, name);
        }
    }
}

fn clear_time_filters(steps: &mut [Step], advisories: &mut Vec<(usize, Advisory)>, name: &str) {
    let prefix = format!("This compares the {name} field.");
    advisories
        .retain(|(_, advice)| advice.code != OPERATOR || !advice.message.starts_with(&prefix));
    for step in steps {
        match step {
            Step::Case(arms) => {
                for arm in arms {
                    clear_time_filters(&mut arm.steps, &mut arm.advisories, name);
                }
            }
            Step::Match { arms, .. } => {
                for (_, arm) in arms {
                    clear_time_filters(&mut arm.steps, &mut arm.advisories, name);
                }
            }
            _ => {}
        }
    }
}

fn writes_field(step: &Step, name: &str) -> bool {
    match step {
        Step::Assign { field, .. } => field == name,
        Step::Call(call) => {
            crate::catalog::output_writes(call).is_some_and(|writes| writes.fields.contains(name))
        }
        Step::Case(arms) => arms
            .iter()
            .any(|arm| arm.steps.iter().any(|step| writes_field(step, name))),
        Step::Match { arms, .. } => arms
            .iter()
            .any(|(_, arm)| arm.steps.iter().any(|step| writes_field(step, name))),
        _ => false,
    }
}
