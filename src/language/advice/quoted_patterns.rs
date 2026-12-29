use super::{Pattern, escape_regex_delimiter, field, parser, quote};
use crate::language::validate;

pub(in crate::language) const EXPLANATION: &str =
    "The quotes make this plain text, so the pattern searches for its characters.";
const PIPED: &str = "This pattern finds texts that have a pipe between its parts.";

/// Names that follow a path separator, as in `C:\Users\alex\.ssh`.
const DOT_FOLDERS: &[&str] = &["aws", "env", "git", "kube", "npm", "ssh"];

#[derive(Clone, Copy)]
pub(in crate::language) enum Intent<'a> {
    Regex(&'a str),
    Alternatives(&'a str),
    FileEnding(&'a str, usize, usize),
}

fn word(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

pub(in crate::language) fn intent(text: &str, free_text: bool) -> Option<Intent<'_>> {
    if text.starts_with('^') && text.len() > 1 || text.starts_with("(?") {
        return Some(Intent::Regex(text));
    }
    if !free_text {
        if text.starts_with(".*") && text.len() > 2 {
            return Some(Intent::Regex(text));
        }
        let mut dots = text.match_indices(".*").map(|(at, _)| at);
        if let Some(mut previous) = dots.next() {
            let address = text.split('.').all(|part| {
                part == "*" || !part.is_empty() && part.bytes().all(|c| c.is_ascii_digit())
            });
            for next in dots {
                let between = &text[previous + 2..next];
                if !between.bytes().all(|c| c.is_ascii_digit()) || between.is_empty() && !address {
                    return Some(Intent::Regex(text));
                }
                previous = next;
            }
        }
    }
    // A star alone between pipes, as in "*|login|*", is a wildcard for text that holds pipes.
    if text.contains('|')
        && text.split('|').all(|part| {
            !part.trim_matches('*').is_empty()
                && part.chars().all(|ch| word(ch) || ".-\\*".contains(ch))
        })
    {
        return Some(Intent::Alternatives(text));
    }
    for (dot, _) in text.match_indices('.') {
        let rest = &text[dot..];
        let part = &text[..dot];
        let stem = part.trim_end_matches('\\');
        if part.len() == stem.len() || !stem.ends_with(word) {
            continue;
        }
        let extension: String = rest[1..]
            .chars()
            .take_while(char::is_ascii_alphabetic)
            .collect();
        let tail = &rest[1 + extension.len()..];
        if (2..=4).contains(&extension.len())
            && !DOT_FOLDERS.contains(&extension.as_str())
            && (tail.is_empty() || tail.starts_with(['|', '*']))
        {
            return Some(Intent::FileEnding(text, stem.len(), dot));
        }
    }
    None
}

impl Intent<'_> {
    pub(in crate::language) fn mixed_pipe_parts(self) -> bool {
        let Self::Alternatives(text) = self else {
            return false;
        };
        let Some((first, rest)) = text.split_once('|') else {
            return false;
        };
        let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
        rest.split('|').any(|part| digits(part) != digits(first))
    }

    pub(in crate::language) fn term(
        self,
        name: Option<&str>,
        negative: bool,
        ignore_case: bool,
    ) -> String {
        let ends = if name.is_some() { ("^", "$") } else { ("", "") };
        self.term_between(ends, name, negative, ignore_case)
    }

    /// The filter for a pattern that must fill the text between `ends`.
    pub(in crate::language) fn term_between(
        self,
        ends: (&str, &str),
        name: Option<&str>,
        negative: bool,
        ignore_case: bool,
    ) -> String {
        let pattern = match self {
            Self::Regex(text) => text
                .strip_prefix(".*")
                .and_then(|body| body.strip_suffix(".*"))
                .filter(|body| !body.is_empty() && body.chars().all(|ch| word(ch) || ch == '-'))
                .unwrap_or(text)
                .to_owned(),
            Self::Alternatives(text) => {
                let anywhere = text
                    .split('|')
                    .all(|part| part.starts_with('*') && part.ends_with('*'));
                let alternatives = if text.contains('\\') || text.contains(".*") {
                    text.to_owned()
                } else {
                    text.split('|')
                        .map(|part| {
                            if anywhere {
                                part.trim_matches('*')
                            } else {
                                part
                            }
                        })
                        .collect::<Vec<_>>()
                        .join("|")
                        .replace('.', r"\.")
                        .replace('*', ".*")
                };
                if anywhere || ends == ("", "") {
                    alternatives
                } else {
                    format!("{}(?:{alternatives}){}", ends.0, ends.1)
                }
            }
            Self::FileEnding(text, slashes, dot) => {
                format!("{}\\{}", &text[..slashes], &text[dot..])
            }
        };
        let (pattern, ignore_case) = pattern
            .strip_prefix("(?i)")
            .map_or((pattern.as_str(), ignore_case), |body| (body, true));
        let regex = Pattern::Regex {
            pattern: escape_regex_delimiter(pattern),
            flags: if ignore_case {
                "i".into()
            } else {
                String::new()
            },
        }
        .render();
        match name {
            Some(name) => format!(
                "{}{}{regex}",
                field(name),
                if negative { "!=" } else { "=" }
            ),
            None if negative => format!("not {regex}"),
            None => regex,
        }
    }
}

/// Whether the pipe can belong to the text. An anchor, an inline flag or `.*` at the start shows
/// a regex, whatever the field holds.
pub(in crate::language) fn plain_pipe(text: &str) -> bool {
    text.contains('|')
        && !["^", "(?", ".*"]
            .iter()
            .any(|start| text.starts_with(start))
}

/// Whether the field can hold the pipe itself, as in `SYN|ACK` or `curl … | bash`.
pub(in crate::language) fn holds_pipe(name: Option<&str>, text: &str) -> bool {
    let wildcards = text.contains("*|") || text.contains("|*");
    plain_pipe(text)
        && name.is_some_and(|name| {
            validate::separated_field_words(name)
                .split_whitespace()
                .any(|word| match word {
                    "flag" | "flags" => true,
                    "cmd" | "cmdline" | "command" | "commandline" | "script" => wildcards,
                    _ => false,
                })
        })
}

pub(in crate::language) fn message(replacement: Option<&str>, piped: bool) -> String {
    let (explanation, purpose) = if piped {
        (PIPED, "any one of them")
    } else {
        (EXPLANATION, "a regex")
    };
    replacement
        .filter(|form| {
            parser::read_query(form)
                .is_some_and(|q| !q.steps.is_empty() && validate::ready_for_advice(&q, form))
        })
        .map_or_else(
            || {
                if piped {
                    explanation.into()
                } else {
                    format!("{explanation} Use a /…/ regex literal for the pattern.")
                }
            },
            |form| format!("{explanation} To match {purpose}, write {form}."),
        )
}

pub(in crate::language) fn wildcard_substring(
    text: &str,
    name: Option<&str>,
    function: &str,
) -> Option<(String, bool)> {
    let plain = text.trim_matches('*');
    if plain.is_empty() || !text.contains('*') {
        return None;
    }
    // Beside a letter or a digit the star stands for more text. After a colon or a space, as in
    // `s3:*` or `select *`, it can be the character itself.
    let content = |ch: &char| !".-\\/".contains(*ch);
    let (first, last) = (text.starts_with('*'), text.ends_with('*'));
    let edge = !plain.contains(" *")
        && !plain.contains("* ")
        && (first && plain.chars().find(content).is_some_and(word)
            || last && plain.chars().rev().find(content).is_some_and(word)
            || first && last && !plain.contains('*') && plain.contains(word));
    let message = if plain.contains('*') {
        let name = name.map_or_else(|| "fieldName".into(), field);
        format!(
            "{function}() compares the star as text. To use it as a wildcard, write wildcard(field={name}, pattern={}).",
            quote(text),
        )
    } else {
        format!(
            "{function}() compares the star as text. For the {} check, write substring={}.",
            match function {
                "text:startsWith" => "prefix",
                "text:endsWith" => "suffix",
                _ => "substring",
            },
            quote(plain),
        )
    };
    Some((message, edge))
}

pub(in crate::language) fn field_as_text(
    function: &str,
    args: &std::collections::BTreeMap<String, &super::Value>,
    written: impl Fn(&str) -> bool,
) -> Option<String> {
    use super::{Value, catalog};

    let argument = match function {
        "in" => "values",
        "array:contains" | "default" => "value",
        _ => return None,
    };
    let values = args.get(argument)?.items();
    let name = values.iter().find_map(|value| match value {
        Value::Word(name) if written(name) => Some(name.as_str()),
        _ => None,
    })?;
    let operand = |name: &str| {
        let shown = field(name);
        if shown == name {
            shown
        } else {
            format!("getField({})", quote(name))
        }
    };
    let rhs = operand(name);
    let target = |argument| {
        args.get(argument)
            .and_then(|value| catalog::static_field_name(value))
    };
    let replacement = match function {
        "in" if values.len() == 1
            && let Some(target) = target("field")
            && target != name =>
        {
            let lhs = operand(target);
            if args.get("ignoreCase").and_then(|v| v.boolean()) == Some(true) {
                Some(format!("test(lower({lhs}) == lower({rhs}))"))
            } else {
                Some(format!("test({lhs} == {rhs})"))
            }
        }
        "array:contains" if let Some(array) = target("array") => {
            let var = if name == "item" { "element" } else { "item" };
            let array = quote(&format!("{}[]", array.trim_end_matches("[]")));
            Some(format!(
                "array:exists({array}, var={var}, condition={{test({var} == {rhs})}})"
            ))
        }
        "default"
            if args
                .get("replaceEmpty")
                .is_none_or(|v| v.boolean() == Some(false))
                && let Some(target) = target("field")
                && target != name =>
        {
            Some(format!(
                "{} := coalesce([{}, {rhs}], ignoreEmpty=false)",
                field(target),
                operand(target)
            ))
        }
        _ => None,
    };
    let message = format!(
        "{function}() reads {} as text here. This pipeline earlier writes a field with that name.",
        quote(name)
    );
    if let Some(form) = replacement
        && parser::read_query(&form).is_some_and(|q| validate::ready_for_advice(&q, &form))
    {
        Some(format!("{message} To use its value, write {form}."))
    } else {
        Some(format!(
            "{message} Quote it to match or write the literal text."
        ))
    }
}
