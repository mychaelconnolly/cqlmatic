use super::{Function, LONGEST, Value, catalog, is_aggregate, parser, parts, plan};
use crate::language::ast::{Arg, Call, Step};
use crate::language::validate::{
    accepts, argument_type, numeric_literal, pipeline_aggregates, valid_cidr_subnet,
    valid_timestamp_pattern,
};

const MAX_FORM: usize = LONGEST * 2;

pub(in crate::language) struct ArgumentForm {
    pub text: String,
    pub start: usize,
    pub has_series_limit_warning: bool,
}

/// Keep explicit names fixed and find a unique assignment for the remaining values.
pub(in crate::language) fn argument_form(
    spec: &Function,
    query: &str,
    call: &Call,
    stage_start: Option<usize>,
) -> Option<ArgumentForm> {
    let text = query.get(call.start..call.end)?;
    if call.field_binding.is_some()
        || matches!(spec.name, "correlate" | "eval")
        || text.contains("/*")
        || text.len() > MAX_FORM
        || call.args.iter().all(|arg| arg.name.is_some())
    {
        return None;
    }
    let (head, body) = text.split_once('(')?;
    let written = parts(body.strip_suffix(')')?);
    let call = &as_written(call, &written);
    let assignment = match call.args.len().checked_sub(written.len())? {
        0 => None,
        1 if call.args.last()?.name.as_deref() == Some("as") => {
            if let Some((target, _)) = head.rsplit_once(":=") {
                Some((call.start, target.trim()))
            } else {
                let start = stage_start?;
                let target = query
                    .get(start..call.start)?
                    .trim_end()
                    .strip_suffix(":=")?
                    .trim();
                Some((start, target))
            }
        }
        _ => return None,
    };

    let mut bound = vec![Vec::new(); spec.arguments.len()];
    let mut unused = Vec::new();
    for (index, arg) in call.args.iter().enumerate() {
        if let Some(name) = &arg.name {
            let name = spec.canonical_argument(name);
            let slot = spec.arguments.iter().position(|&(key, _)| key == name)?;
            if !bound[slot].is_empty() {
                return None;
            }
            bound[slot].push(index);
        } else {
            unused.push(index);
        }
    }
    let candidates = unused
        .iter()
        .map(|&index| {
            let mut choices: Vec<_> = spec
                .arguments
                .iter()
                .enumerate()
                .filter(|(_, (key, _))| spec.canonical_argument(key) == *key)
                .filter_map(|(slot, &(name, kind))| {
                    fit(spec, name, kind, &call.args[index].value).map(|fit| (slot, fit))
                })
                .collect();
            choices.sort_by_key(|&(_, fit)| std::cmp::Reverse(fit));
            let maximum = choices.first()?.1;
            Some((choices, maximum))
        })
        .collect::<Option<Vec<_>>>()?;
    let maximum = candidates.iter().map(|(_, maximum)| maximum).sum();
    let mut search = Search {
        spec,
        call,
        unused: &unused,
        best: None,
        score: 0,
        remaining: 2048,
    };
    search.visit(&candidates, &mut bound, 0, maximum)?;
    let found = search.best?;
    let mut arguments = Vec::new();
    let mut expected = Vec::new();
    for (slot, members) in found.iter().enumerate() {
        if members.is_empty() {
            continue;
        }
        let (name, kind) = spec.arguments[slot];
        let mut members = members.clone();
        members.sort_unstable();
        if members == [written.len()] {
            continue; // The assignment supplies this output.
        }
        let first = &call.args[members[0]].value;
        let grouped = members.len() > 1
            || kind == "A" && !matches!(first, Value::Array(_))
            || kind == "s[]" && matches!(first, Value::Bool(_));
        let (text, values): (Vec<_>, Vec<_>) = members
            .iter()
            .map(|&index| member(&call.args[index], written[index], name, kind, grouped))
            .unzip();
        let join = |parts: Vec<String>| {
            if grouped {
                format!("[{}]", parts.join(", "))
            } else {
                parts.into_iter().next().unwrap_or_default()
            }
        };
        let rhs = join(text);
        expected.push((name, join(values)));
        let positional = spec.positional.first() == Some(&name)
            && members.iter().all(|&index| call.args[index].name.is_none());
        if positional {
            arguments.push((None, rhs));
        } else {
            arguments.push((Some(members[0]), format!("{name}={rhs}")));
        }
    }
    let name = spec.name;
    arguments.sort_by_key(|(position, _)| *position);
    let own = format!(
        "{name}({})",
        arguments
            .into_iter()
            .map(|(_, text)| text)
            .collect::<Vec<_>>()
            .join(", ")
    );
    let own = if let Some((_, target)) = assignment {
        format!("{target} := {own}")
    } else {
        own
    };
    if own.len() > MAX_FORM || own.contains(['\r', '\n']) || own == text {
        return None;
    }
    let parsed = parser::read_query(&own)?;
    let rewritten = match parsed.steps.last()? {
        Step::Call(call)
        | Step::Assign {
            value: Value::Call(call),
            ..
        } => call,
        _ => return None,
    };
    let actual = catalog::resolve(rewritten)?;
    // Confirm the new spelling preserves each parsed value in its chosen slot.
    if actual.arguments.len() != expected.len()
        || expected.iter().any(|(name, value)| {
            actual
                .arguments
                .get(*name)
                .is_none_or(|arg| arg.render() != *value)
        })
    {
        return None;
    }
    let start = assignment.map_or(call.start, |(start, _)| start);
    if !accepts(&parsed, &own) {
        // A valid call can require earlier stages, for example an ordered stream or a table.
        if query.len() > 2048 {
            return None;
        }
        let edited = format!("{}{own}{}", &query[..start], &query[call.end..]);
        if !parser::read_query(&edited).is_some_and(|parsed| accepts(&parsed, &edited)) {
            return None;
        }
    }
    let series = if spec.name == "bucket" {
        "field"
    } else {
        "series"
    };
    Some(ArgumentForm {
        text: own,
        start,
        has_series_limit_warning: actual.arguments.contains_key(series)
            && !actual.arguments.contains_key("limit"),
    })
}

/// The parser reads several unnamed values as one list, and numbers and booleans among field
/// names as names. Give each unnamed value back as it was written.
fn as_written(call: &Call, written: &[&str]) -> Call {
    let mut call = call.clone();
    if written.first().is_some_and(|text| !text.starts_with('['))
        && matches!(
            call.args.first(),
            Some(Arg {
                name: None,
                value: Value::Array(_)
            })
        )
        && let Value::Array(items) = call.args.remove(0).value
    {
        let items = items.into_iter().map(|value| Arg { name: None, value });
        call.args.splice(0..0, items);
    }
    for arg in call.args.iter_mut().filter(|arg| arg.name.is_none()) {
        if let Value::Word(word) = &arg.value {
            arg.value = match word.as_str() {
                "true" | "false" => Value::Bool(word == "true"),
                word if word.starts_with(|c: char| c.is_ascii_digit() || "+-.".contains(c))
                    && word.parse::<f64>().is_ok() =>
                {
                    Value::Number(word.into())
                }
                _ => continue,
            };
        }
    }
    call
}

fn member(arg: &Arg, text: &str, name: &str, kind: &str, grouped: bool) -> (String, String) {
    if arg.name.is_none() && kind == "b" && arg.value.text() == Some(name) {
        return ("true".into(), "true".into());
    }
    let value = arg.value.render();
    let written = match arg.name.as_deref() {
        Some(key) => text
            .split_once('=')
            .filter(|(name, _)| name.trim() == key)
            .map_or(value.as_str(), |(_, rhs)| rhs.trim()),
        None => text,
    };
    let written = if written.contains(['\r', '\n']) {
        &value
    } else {
        written
    };
    if grouped && matches!(arg.value, Value::Array(_)) {
        let items = &value[1..value.len() - 1];
        let text = written
            .strip_prefix('[')
            .and_then(|text| text.strip_suffix(']'))
            .unwrap_or(items);
        (text.to_owned(), items.to_owned())
    } else {
        (written.to_owned(), value)
    }
}

// Lexical evidence ranks ahead of the wider types that the validator accepts.
fn fit(spec: &Function, name: &str, kind: &str, value: &Value) -> Option<u16> {
    let required = spec.required.contains(&name);
    let positional = spec.positional.contains(&name);
    if kind == "b" && matches!(value, Value::Word(word) if word == name) {
        return Some(12);
    }
    if !(argument_type(value, kind)
        || kind == "A" && argument_type(value, "f")
        || kind == "s[]" && matches!(value, Value::Bool(_)))
    {
        return None;
    }
    if spec.argument_role(name) == catalog::ArgumentRole::Output
        && matches!(kind, "s" | "y")
        && !positional
        && spec.argument_kind("field") != Some("P")
    {
        return None;
    }

    // A bracketed list has to fit one slot, with all its members in order.
    if let Value::Array(items) = value {
        if items.is_empty()
            || items.iter().any(|item| matches!(item, Value::Array(_)))
                && !matches!(kind, "B" | "P")
        {
            return None;
        }
        return match kind {
            "a" | "B" | "P" => Some(8),
            "A" | "F" if items.iter().all(field_value) => Some(8),
            "A" | "F" if items.iter().all(|item| matches!(item, Value::String(text) if !matches!(text.as_str(), "..." | "…"))) => Some(5),
            "e[]" | "g" | "N" | "s[]" | "S" | "q[]" => {
                let total: usize = items
                    .iter()
                    .map(|item| fit(spec, name, kind, item))
                    .try_fold(0, |sum, next| Some(sum + usize::from(next?)))?;
                u16::try_from(total / items.len()).ok()
            }
            _ => None,
        };
    }
    let text = value.text().unwrap_or_default();
    if matches!(text, "..." | "…")
        || matches!(kind, "A" | "f" | "F" | "P" | "z")
            && text == "max"
            && spec.argument_kind("limit").is_some()
    {
        return None;
    }
    // A timestamp next to a span could mean the time basis instead of a grouping key.
    if matches!(name, "field" | "series")
        && spec.argument_kind("span").is_some()
        && matches!(text, "@timestamp" | "_time" | "timestamp")
    {
        return None;
    }
    if name == "order" {
        let lower = text.to_ascii_lowercase();
        return (lower.len() >= 3
            && ["ascending", "descending"]
                .iter()
                .any(|order| order.starts_with(&lower)))
        .then_some(12);
    }
    if let Some(rule) = catalog::parameter_rules(spec.name)
        .iter()
        .find(|rule| rule.name == name)
    {
        if let Some(number) = numeric_literal(value)
            && (rule.minimum.is_some_and(|min| number < min)
                || rule.maximum.is_some_and(|max| number > max))
        {
            return None;
        }
        if !rule.choices.is_empty() && !matches!(kind, "b" | "i" | "j" | "l" | "n" | "N") {
            return rule.choices.iter().any(|choice| choice == text).then_some(
                if matches!(value, Value::Word(_)) {
                    8
                } else {
                    12
                },
            );
        }
    }
    if matches!(name, "span" | "minSpan") {
        if kind == "t" && numeric_literal(value).is_some() {
            return Some(9);
        }
        return (plan::duration(text) || name == "span" && text == "auto")
            .then_some(if name == "span" { 12 } else { 11 });
    }
    if kind == "d" || matches!(name, "duration" | "maxduration") {
        return plan::duration(text).then_some(11);
    }
    match kind {
        "e[]" | "s[]" if matches!(value, Value::Bool(_)) => Some(12),
        "b" => matches!(value, Value::Bool(_)).then_some(12),
        "i" | "j" | "l" | "N" => {
            (numeric_literal(value).is_some() || kind == "l" && text == "max").then_some(9)
        }
        "n" => numeric_literal(value).map(|_| 8),
        "g" => (is_aggregate(value) || matches!(value, Value::Query { pipeline, .. } if pipeline_aggregates(pipeline, false))).then_some(11),
        "q" | "q[]" | "Q" | "Q[]" => matches!(value, Value::Query { .. }).then_some(11),
        "u" | "R" if matches!(value, Value::Query { .. }) => Some(10),
        "u" => (!is_aggregate(value)).then_some(10),
        "y" | "z" if text.ends_with("[]") => Some(12),
        "F" if positional => field_value(value).then_some(8),
        "A" | "f" | "F" | "P" | "z" => field_value(value).then_some(7),
        "t" => Some(
            if plan::duration(text) || numeric_literal(value).is_some() {
                10
            } else {
                5
            },
        ),
        "e" if name == "field" => {
            (field_value(value) || numeric_literal(value).is_some()).then_some(8)
        }
        "e" | "e[]" | "p" => Some(match (name, value) {
            ("condition", Value::Binary { op, .. }) if super::comparison_operator(op) => 12,
            ("string", Value::Word(_)) | ("character" | "substring", Value::String(_)) => 8,
            ("begin" | "end" | "occurrence", _) if numeric_literal(value).is_some() => 8,
            _ => 5,
        }),
        "r" | "s" | "S" | "s[]" | "v" | "R" => match name {
            "subnet" => valid_cidr_subnet(text).then_some(12),
            "file"
                if text.rsplit_once('.').is_some_and(|(_, ext)| {
                    ext.eq_ignore_ascii_case("csv") || ext.eq_ignore_ascii_case("json")
                }) =>
            {
                Some(12)
            }
            "format"
                if text.contains('%')
                    || spec.name == "parseTimestamp" && valid_timestamp_pattern(text) =>
            {
                Some(10)
            }
            "flags" => {
                (!text.is_empty() && text.bytes().all(|flag| b"imdF".contains(&flag))).then_some(6)
            }
            "value" if matches!(value, Value::Word(_)) => Some(7),
            "with" if matches!(value, Value::String(_)) => Some(7),
            _ if matches!(value, Value::String(_)) => Some(6),
            _ if (positional || required) && matches!(value, Value::Word(_)) => Some(7),
            _ if kind == "v"
                || kind == "s[]"
                    && (numeric_literal(value).is_some() || matches!(value, Value::Bool(_))) =>
            {
                Some(6)
            }
            _ if name == "as" && spec.argument_kind("field") == Some("P") => Some(7),
            _ => None,
        },
        _ => None,
    }
}

fn field_value(value: &Value) -> bool {
    matches!(value, Value::Word(text) if !matches!(text.as_str(), "..." | "…"))
        || matches!(value, Value::String(text) if text.ends_with("[]"))
}

type Choices = (Vec<(usize, u16)>, u16);

struct Search<'a> {
    spec: &'a Function,
    call: &'a Call,
    unused: &'a [usize],
    best: Option<Vec<Vec<usize>>>,
    score: u16,
    remaining: usize,
}

impl Search<'_> {
    fn visit(
        &mut self,
        candidates: &[Choices],
        bound: &mut [Vec<usize>],
        score: u16,
        maximum_remaining: u16,
    ) -> Option<()> {
        if score + maximum_remaining < self.score {
            return Some(());
        }
        self.remaining = self.remaining.checked_sub(1)?;
        let Some(((choices, maximum), rest)) = candidates.split_first() else {
            if score < self.score || !self.complete(bound) {
                return Some(());
            }
            self.best = (score > self.score).then(|| bound.to_vec());
            self.score = score;
            return Some(());
        };
        let index = self.unused[self.unused.len() - candidates.len()];
        for &(slot, fit) in choices {
            let (_, kind) = self.spec.arguments[slot];
            let extends_named_list = bound[slot].first().is_some_and(|&other| {
                let arg = &self.call.args[other];
                arg.name.is_some() && matches!(arg.value, Value::Array(_))
            });
            if !bound[slot].is_empty()
                && (!matches!(kind, "A" | "F" | "N" | "g" | "e[]" | "s[]" | "S" | "q[]")
                    || bound[slot].iter().any(|&other| matches!(&self.call.args[other].value, Value::Array(items) if items.is_empty())))
            {
                continue;
            }
            bound[slot].push(index);
            self.visit(
                rest,
                bound,
                score + fit - u16::from(extends_named_list),
                maximum_remaining - maximum,
            )?;
            bound[slot].pop();
        }
        Some(())
    }

    fn complete(&self, bound: &[Vec<usize>]) -> bool {
        let slot = |name: &str| {
            self.spec
                .arguments
                .iter()
                .position(|&(key, _)| key == name)
                .and_then(|slot| bound[slot].first().copied())
        };
        if self.spec.required.iter().any(|name| slot(name).is_none()) {
            return false;
        }
        // These pairs express a direction. Keep their order when both names are omitted.
        [
            ("regex", "with"),
            ("then", "else"),
            ("start", "end"),
            ("begin", "end"),
        ]
        .into_iter()
        .chain((self.spec.argument_kind("field") == Some("P")).then_some(("field", "as")))
        .all(|(left, right)| {
            let (Some(left), Some(right)) = (slot(left), slot(right)) else {
                return true;
            };
            self.call.args[left].name.is_some()
                || self.call.args[right].name.is_some()
                || left < right
        })
    }
}
