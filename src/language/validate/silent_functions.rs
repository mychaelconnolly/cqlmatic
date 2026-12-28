use super::*;

const DAYS: &[&str] = &[
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];
const MONTHS: &[&str] = &[
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

#[derive(Clone, PartialEq, Eq)]
enum Output {
    Text(&'static str),
    Name(&'static str, &'static [&'static str]),
    Lower,
    Upper,
    DecoratedNumber,
    Subnet,
    Position,
    Distance(i64),
    Hex,
    EpochSeconds,
    GroupedNumber { single_conversion: bool },
}

/// Facts about the values last written in this pipeline, before the current step runs.
#[derive(Clone, Default)]
pub(super) struct Outputs {
    facts: BTreeMap<String, Output>,
    written: BTreeSet<String>,
    read_inputs: BTreeSet<String>,
    unknown: bool,
    default: Option<(&'static str, String)>,
    raw_json: Option<Vec<serde_json::Map<String, serde_json::Value>>>,
    /// Fields whose text can hold a `|` that the query itself put there.
    pipes: BTreeSet<String>,
    writes_pipe: bool,
}

/// Whether this pattern names a `|` of the text, as in `[^|]+` or `\|`. A bare `|` separates alternatives.
fn names_pipe(pattern: &str) -> bool {
    let (mut escaped, mut class) = (false, false);
    for c in pattern.chars() {
        match c {
            '|' if escaped || class => return true,
            '[' if !escaped => class = true,
            ']' if !escaped => class = false,
            _ => {}
        }
        escaped = c == '\\' && !escaped;
    }
    false
}

/// This aggregate and the ones that it runs, such as collect() in
/// `groupBy(host, function=[count(), collect(user)])`.
fn aggregates(call: &Call) -> Vec<&Call> {
    let mut found = vec![call];
    let inner = catalog::resolve(call).and_then(|call| call.arguments.get("function").copied());
    for value in inner.into_iter().flat_map(|value| value.items()) {
        match value {
            Value::Call(call) => found.extend(aggregates(call)),
            Value::Query { pipeline, .. } => {
                if let Some(Step::Call(call)) = pipeline.steps.last() {
                    found.extend(aggregates(call));
                }
            }
            _ => {}
        }
    }
    found
}

impl Outputs {
    pub(super) fn may_hold_pipe(&self, name: &str) -> bool {
        self.pipes.contains(name)
    }

    /// Whether the text of this value can hold a `|` that the query itself put there.
    fn gives_pipe(&self, value: &Value) -> bool {
        match value {
            Value::String(text) => text.contains('|'),
            Value::Word(name) => self.pipes.contains(name),
            Value::Array(items) => items.iter().any(|item| self.gives_pipe(item)),
            Value::Call(call) => {
                catalog::resolve(call).is_some_and(|resolved| self.call_gives_pipe(&resolved))
            }
            _ => false,
        }
    }

    /// The listed arguments end up in the result.
    fn call_gives_pipe(&self, call: &catalog::ResolvedCall) -> bool {
        // A pattern that names the pipe replaces it or cuts the text there.
        let cuts = ["regex", "by"].iter().any(|name| {
            let pattern = call.arguments.get(*name).and_then(|value| value.text());
            pattern.is_some_and(names_pipe)
        });
        call.arguments.iter().any(|(argument, value)| {
            match (call.function.name, argument.as_str()) {
                ("format" | "formatTime", "format")
                | ("replace", "with")
                | (
                    "collect" | "concatArray" | "series" | "bitfield:extractFlagsAsString",
                    "separator",
                )
                | ("concatArray", "prefix" | "suffix")
                | ("default" | "setField", "value")
                | ("if", "then" | "else")
                | ("coalesce", "expressions")
                | ("text:substring" | "text:trim", "string") => self.gives_pipe(value),
                (
                    "format" | "concat" | "concatArray" | "lower" | "upper" | "replace" | "regex"
                    | "splitString",
                    "field",
                ) => {
                    !cuts
                        && catalog::fields(value)
                            .iter()
                            .any(|name| self.pipes.contains(name))
                }
                _ => false,
            }
        })
    }

    pub(super) fn merge(&mut self, other: &Self) {
        self.facts
            .retain(|field, fact| other.facts.get(field) == Some(fact));
        self.written.extend(other.written.iter().cloned());
        self.read_inputs.extend(other.read_inputs.iter().cloned());
        self.pipes.extend(other.pipes.iter().cloned());
        self.unknown |= other.unknown;
        if self.default != other.default {
            self.default = None;
        }
        self.raw_json = None;
    }

    fn write(&mut self, field: String, fact: Option<Output>) {
        self.invalidate(&field);
        if let Some(fact) = fact {
            self.facts.insert(field.clone(), fact);
        }
        if self.writes_pipe {
            self.pipes.insert(field.clone());
        } else {
            self.pipes.remove(&field);
        }
        self.written.insert(field);
    }

    fn invalidate(&mut self, written: &str) {
        // A write to one element invalidates facts shared by the entire array.
        self.facts.retain(|field, _| {
            !crate::app::field_change_covers(written, field)
                && !field.split_once("[]").is_some_and(|(root, _)| {
                    crate::app::array_covers(&field[..root.len() + 2], written)
                })
        });
        if written == "@rawstring" {
            self.raw_json = None;
        }
    }

    pub(super) fn opaque(&mut self, prefix: &str) {
        self.facts.retain(|field, _| !field.starts_with(prefix));
        self.unknown = true;
        self.raw_json = None;
    }

    pub(super) fn remember_inputs(&mut self, fields: &BTreeSet<String>) {
        self.read_inputs
            .extend(fields.iter().filter(|name| name.starts_with('_')).cloned());
    }

    pub(super) fn record(
        &mut self,
        step: &Step,
        lookup: Option<&BTreeSet<String>>,
        reads: &BTreeSet<String>,
        absent: impl Fn(&str) -> bool,
    ) {
        self.remember_inputs(reads);
        match lookup {
            Some(outputs) => {
                for name in outputs {
                    self.writes_pipe = self.pipes.contains(name);
                    self.write(name.clone(), None);
                }
            }
            None => self.opaque(""),
        }
        match step {
            Step::Assign { field, value } => {
                self.assign(field, value);
                if let Some(call) = catalog::aliased_call(field, value)
                    && call.name.eq_ignore_ascii_case("rename")
                    && let Some(resolved) = catalog::resolve(&call)
                {
                    self.rename(&resolved.arguments);
                }
                if catalog::assigned_aggregate(value).is_some() {
                    self.default = None;
                }
            }
            Step::Call(call) => self.call(call),
            Step::Filter(filter) => self.filter(filter),
            // Branches are recorded in their own pipeline and merged by the checker.
            Step::Case(_) | Step::Match { .. } | Step::Link { .. } => {}
        }
        self.writes_pipe = false;
        self.facts.retain(|name, _| !absent(name));
        self.read_inputs.retain(|name| !absent(name));
    }

    fn rename(&mut self, args: &BTreeMap<String, &Value>) {
        for (old, new) in catalog::rename_bindings(args) {
            self.writes_pipe = self.pipes.remove(old);
            self.invalidate(old);
            self.write(new.to_owned(), None);
        }
    }

    pub(super) fn assign(&mut self, name: &str, value: &Value) {
        self.writes_pipe = self.gives_pipe(value);
        let fact = match value {
            Value::Call(call) => catalog::resolve(call).and_then(|r| call_fact(&r)),
            Value::Word(input) => self.facts.get(input).cloned(),
            Value::Number(text) | Value::String(text) => literal_fact(text),
            _ => None,
        };
        self.write(name.into(), fact);
    }

    fn filter(&mut self, filter: &Filter) {
        if let Filter::And(filters) = filter {
            for filter in filters {
                self.filter(filter);
            }
        } else if let Filter::Or(filters) = filter {
            let mut outcomes = filters.iter().map(|filter| {
                let mut branch = self.clone();
                branch.filter(filter);
                branch
            });
            if let Some(mut merged) = outcomes.next() {
                for branch in outcomes {
                    merged.merge(&branch);
                }
                *self = merged;
            }
        } else if let Filter::Call(call)
        | Filter::Compare {
            value:
                Pattern::Predicate {
                    call,
                    negated: false,
                },
            ..
        } = filter
        {
            self.call(call);
        } else {
            for pattern in positive_regexes(filter) {
                self.writes_pipe = !names_pipe(pattern)
                    && matches!(filter, Filter::Compare { field, .. } if self.pipes.contains(field));
                for name in regex_captures(pattern) {
                    self.write(name, None);
                }
            }
            if let Filter::Compare {
                value: Pattern::Regex { pattern, .. },
                ..
            }
            | Filter::Text(Pattern::Regex { pattern, .. }) = filter
                && !matches!(filter, Filter::Compare { op, .. } if op != "=")
            {
                self.hex_captures(pattern);
            }
        }
    }

    fn call(&mut self, call: &Call) {
        let Some(resolved) = catalog::resolve(call) else {
            self.opaque("");
            return;
        };
        let spec = resolved.function;
        let args = &resolved.arguments;
        let text = |name| args.get(name).and_then(|value| value.text());
        if spec.name == "eval" {
            // The checker records its assignments in argument order.
            return;
        }
        self.writes_pipe = self.call_gives_pipe(&resolved);
        if spec.name == "createEvents" {
            *self = Self::default();
            self.raw_json = args.get("rawstring").and_then(|value| {
                value
                    .items()
                    .iter()
                    .map(|row| match row {
                        Value::String(row) => serde_json::from_str(row).ok(),
                        _ => None,
                    })
                    .collect()
            });
            return;
        }
        if spec.name == "parseJson"
            && args.is_empty()
            && let Some(rows) = self.raw_json.take()
        {
            let keys = rows
                .iter()
                .flat_map(|row| row.keys())
                .collect::<BTreeSet<_>>();
            for key in keys {
                // Record scalar facts only if all rows supply the same kind of value.
                let fact = rows.first().and_then(|row| json_fact(row.get(key)?));
                let fact = fact.filter(|fact| {
                    rows.iter()
                        .all(|row| row.get(key).and_then(json_fact).as_ref() == Some(fact))
                });
                self.write(key.clone(), fact);
            }
            return;
        }
        match spec.resolved_effect(args) {
            Effect::Source | Effect::Correlation => {
                *self = Self {
                    unknown: true,
                    ..Self::default()
                };
                return;
            }
            Effect::Aggregate => {
                self.default = None;
                self.raw_json = None;
                match catalog::aggregate_outputs(call) {
                    Some((fields, true)) => {
                        for name in fields {
                            self.write(name, None);
                        }
                    }
                    _ => {
                        let kept = passed_on(call);
                        self.facts.retain(|name, _| kept.contains(name));
                    }
                }
                // Group keys keep their text. Each function inside writes its own.
                for inner in aggregates(call) {
                    if catalog::resolve(inner).is_some_and(|inner| self.call_gives_pipe(&inner))
                        && let Some((fields, _)) = catalog::aggregate_outputs(inner)
                    {
                        self.pipes.extend(fields);
                    }
                }
            }
            _ => {}
        }
        if matches!(spec.name, "callFunction" | "lowercase")
            || spec.name == "match" && args.get("include").is_none_or(|v| catalog::all_columns(v))
            || spec.name == "regex" && text("regex").is_none()
            || args.iter().any(|(name, value)| {
                spec.argument_role(name) == catalog::ArgumentRole::Output && has_parameter(value)
            })
        {
            self.opaque("");
        }
        if spec.name == "drop" {
            self.facts
                .retain(|name, _| catalog::Drops::new(args).takes(name) == Some(false));
        }
        if spec.name == "array:drop" || spec.name == "array:rename" {
            if let Some(array) = text("array") {
                self.facts
                    .retain(|name, _| !crate::app::array_covers(array, name));
            } else {
                self.facts.clear();
            }
        }
        if spec.name == "rename" {
            self.rename(args);
        }
        let stripped_hex = spec.name == "replace"
            && text("with") == Some("")
            && matches!(text("regex"), Some("^0x" | "^0X" | "^0[xX]"))
            && self.at(text("field").unwrap_or("@rawstring")) == Some(&Output::Hex);
        let split_distance = (spec.name == "split")
            .then(|| {
                let array = text("field").unwrap_or("_events");
                let fact = self.facts.get(&format!("{array}[].distance"))?.clone();
                let name = if args.get("strip").and_then(|v| v.boolean()) == Some(true) {
                    "distance".into()
                } else {
                    format!("{array}.distance")
                };
                Some((name, fact))
            })
            .flatten();
        let Some(writes) = catalog::output_writes(call) else {
            return;
        };
        if let Some(prefix) = writes.dynamic_prefix.as_deref() {
            self.opaque(prefix);
        }
        let gives_pipe = self.writes_pipe;
        for name in &writes.fields {
            // default() leaves a value that is there.
            self.writes_pipe = gives_pipe || spec.name == "default" && self.pipes.contains(name);
            self.write(name.clone(), None);
        }
        self.writes_pipe = gives_pipe;
        if let Some((name, fact)) = split_distance {
            self.write(name, Some(fact));
        }
        let output = spec.default_output(args);
        let fact = if stripped_hex {
            Some(Output::Hex)
        } else {
            call_fact(&resolved)
        };
        if let (Some(name), Some(fact)) = (output.as_ref(), fact) {
            self.write(name.clone(), Some(fact));
        }
        if spec.name == "regex"
            && spec.resolved_effect(args) == Effect::Filter
            && let Some(pattern) = text("regex")
        {
            self.hex_captures(pattern);
        }
        if spec.name == "text:editDistanceAsArray"
            && let Some(cap) = args
                .get("maxDistance")
                .and_then(|value| long_literal(value))
        {
            for member in writes
                .fields
                .iter()
                .filter(|member| member.ends_with("[].distance"))
            {
                self.facts.insert(member.clone(), Output::Distance(cap));
            }
        }
        if !args.contains_key("as") && !args.contains_key("asArray") && !args.contains_key("prefix")
        {
            let same_input = matches!(
                spec.name,
                "parseInt"
                    | "round"
                    | "formatDuration"
                    | "json:prettyPrint"
                    | "xml:prettyPrint"
                    | "stripAnsiCodes"
                    | "hashRewrite"
                    | "findTimestamp"
            );
            if let Some(output) = output
                .filter(|output| same_input || output.starts_with('_'))
                .or_else(|| {
                    (spec.name == "neighbor")
                        .then(|| writes.fields.first().cloned())
                        .flatten()
                })
            {
                self.default = Some((spec.name, output));
            }
        }
    }

    fn hex_captures(&mut self, pattern: &str) {
        let Ok(regex) = regex_analysis(pattern) else {
            return;
        };
        for name in regex.guaranteed {
            if let Some((_, captured)) = pattern.split_once(&format!("(?<{name}>"))
                && let Some((body, _)) = captured.split_once(')')
                && hexadecimal_capture(body)
            {
                self.facts.insert(name, Output::Hex);
            }
        }
    }

    fn at(&self, name: &str) -> Option<&Output> {
        self.facts.get(name).or_else(|| {
            self.facts.iter().find_map(|(pattern, fact)| {
                matches!(fact, Output::Distance(_))
                    .then_some(pattern)
                    .filter(|pattern| {
                        pattern.contains("[]") && crate::app::field_change_covers(pattern, name)
                    })
                    .map(|_| fact)
            })
        })
    }

    /// The message for a read of `name`, and whether the name can only be a wrong guess.
    pub(super) fn missing_default(&self, name: &str, aggregated: bool) -> Option<(String, bool)> {
        let (function, output) = self.default.as_ref()?;
        if aggregated && *function != "neighbor"
            || name == output
            || self.read_inputs.contains(name)
            || self.may_write(name)
        {
            return None;
        }
        if !output.starts_with('_') {
            let guess = function.rsplit(':').next().unwrap_or(function);
            if !name.trim_start_matches('_').eq_ignore_ascii_case(guess)
                && !(matches!(
                    *function,
                    "json:prettyPrint" | "xml:prettyPrint" | "stripAnsiCodes"
                ) && name == "_pretty")
                && !matches!(
                    (*function, name),
                    ("hashRewrite", "_hash") | ("findTimestamp", "_timestamp")
                )
            {
                return None;
            }
        }
        let shown = field(output);
        Some(
            if output.starts_with('_') && !guesses_output(name, output) {
                let message = format!(
                    "No step writes {name}, so this reads a field of the events. {function}() writes {shown} by default."
                );
                (message, false)
            } else {
                let message = format!(
                    "No step writes {name}. {function}() writes {shown} by default. Read {shown} here."
                );
                (message, true)
            },
        )
    }

    fn may_write(&self, name: &str) -> bool {
        self.unknown
            || self.written.iter().any(|written| {
                written == name
                    || crate::app::array_covers(written, name)
                    || name
                        .strip_prefix(written)
                        .is_some_and(|part| part.starts_with(['.', '[']))
            })
    }
}

/// Whether a name resembles the default output or names a function, as `_decoded` and `_count` do.
/// Events can hold names such as `_path` and `_HOSTNAME`.
fn guesses_output(name: &str, output: &str) -> bool {
    let plain = name.trim_start_matches('_');
    if plain.len() < 3 || !plain.contains(|c: char| c.is_ascii_lowercase()) {
        return false;
    }
    let plain = plain.to_ascii_lowercase();
    let output = output.trim_start_matches('_').to_ascii_lowercase();
    output.contains(&plain)
        || plain.contains(&output)
        || (0..plain.len()).any(|at| {
            plain
                .get(at..at + 5)
                .is_some_and(|part| output.contains(part))
        })
        || catalog::FUNCTIONS.iter().any(|function| {
            function
                .name
                .rsplit(':')
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case(&plain))
        })
}

fn literal_fact(text: &str) -> Option<Output> {
    if epoch_seconds(text).is_some() {
        Some(Output::EpochSeconds)
    } else if text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit()))
        || text.bytes().all(|b| b.is_ascii_hexdigit())
            && text.bytes().any(|b| b.is_ascii_alphabetic())
    {
        Some(Output::Hex)
    } else {
        None
    }
}

fn json_fact(value: &serde_json::Value) -> Option<Output> {
    if let Some(text) = value.as_str() {
        literal_fact(text)
    } else {
        literal_fact(&value.as_u64()?.to_string())
    }
}

fn hexadecimal_capture(body: &str) -> bool {
    let body = body
        .strip_prefix("0x")
        .or_else(|| body.strip_prefix("0X"))
        .unwrap_or(body);
    let Some((class, repeat)) = body.strip_prefix('[').and_then(|body| body.split_once(']')) else {
        return false;
    };
    matches!(
        class,
        "0-9a-fA-F" | "0-9A-Fa-f" | "a-fA-F0-9" | "A-Fa-f0-9" | "0-9a-f" | "0-9A-F"
    ) && (matches!(repeat, "" | "+") || repeat.starts_with('{') && repeat.ends_with('}'))
}

fn call_fact(resolved: &catalog::ResolvedCall<'_>) -> Option<Output> {
    let args = &resolved.arguments;
    let name = resolved.function.name;
    let text = |name| {
        args.get(name).and_then(|value| match value {
            Value::String(text) => Some(text.as_str()),
            _ => None,
        })
    };
    Some(match name {
        "time:dayOfWeekName" if !args.contains_key("locale") => Output::Name(name, DAYS),
        "time:monthName" if !args.contains_key("locale") => Output::Name(name, MONTHS),
        "time:dayOfWeekName" | "time:monthName" | "formatDuration" => Output::Text(name),
        "formatTime" if nonnumeric_time_format(text("format")?) => Output::Text(name),
        "format" => format_output(text("format")?)?,
        "lower" => Output::Lower,
        "upper" => Output::Upper,
        "unit:convert" if args.get("keepUnit").and_then(|v| v.boolean()) == Some(true) => {
            Output::Text(name)
        }
        "subnet" => Output::Subnet,
        "text:positionOf" => Output::Position,
        "text:editDistance" => Output::Distance(long_literal(args.get("maxDistance")?)?),
        _ => return None,
    })
}

fn nonnumeric_time_format(mut format: &str) -> bool {
    let mut example = String::new();
    while let Some((literal, rest)) = format.split_once('%') {
        example.push_str(literal);
        let Some((directive, rest)) = rest.split_at_checked(1) else {
            return false;
        };
        match directive {
            "F" | "T" | "R" | "D" | "r" | "c" | "x" | "X" | "%" | "a" | "A" | "b" | "B" | "h"
            | "p" | "P" => return true,
            "Y" | "y" | "C" | "m" | "d" | "j" | "H" | "I" | "M" | "S" | "L" | "N" | "s" | "u"
            | "U" | "V" | "w" | "W" | "g" | "G" => example.push('1'),
            _ => return false,
        }
        format = rest;
    }
    example.push_str(format);
    example.trim().parse::<f64>().is_err()
}

fn format_output(mut format: &str) -> Option<Output> {
    if format_field_count(format).is_err() {
        return None;
    }
    let mut literals = String::new();
    let mut grouped = false;
    let mut conversions = 0;
    let mut suffixed_number = false;
    while let Some((literal, directive)) = format.split_once('%') {
        literals.push_str(literal);
        let end = directive.find(|c: char| c.is_ascii_alphabetic() || c == '%')?;
        let (options, conversion) = directive.split_at(end);
        let (kind, rest) = conversion.split_at(1);
        match kind {
            "%" => literals.push('%'),
            "n" => literals.push('\n'),
            "t" | "T" => {
                conversions += 1;
                format = rest.get(1..)?;
                continue;
            }
            "d" | "i" | "f" | "F" | "e" | "E" | "g" | "G" => {
                conversions += 1;
                grouped |= options.contains(',');
                let options = options.split_once('$').map_or(options, |(_, rest)| rest);
                let width = options.trim_start_matches(['<', '-', '+', ' ', '#', '0', ',']);
                let flags = &options[..options.len() - width.len()];
                let zero_padded =
                    flags.contains('0') && width.starts_with(|ch: char| ch.is_ascii_digit());
                suffixed_number |= !zero_padded && !rest.trim().is_empty();
            }
            _ => conversions += 1,
        }
        format = rest;
    }
    literals.push_str(format);
    let nonnumeric_literals = literals
        .trim()
        .chars()
        .any(|c| !c.is_ascii_digit() && !matches!(c, '+' | '-' | '.' | 'e' | 'E'));
    if nonnumeric_literals {
        Some(if (suffixed_number || grouped) && conversions == 1 {
            Output::DecoratedNumber
        } else {
            Output::Text("format")
        })
    } else {
        grouped.then_some(Output::GroupedNumber {
            single_conversion: conversions == 1,
        })
    }
}

impl Checker<'_> {
    pub(super) fn silent_call(
        &mut self,
        call: &Call,
        spec: &catalog::Function,
        args: &BTreeMap<String, &Value>,
        scalar: bool,
    ) {
        let value = |name| args.get(name).copied();
        let input = || value("field").and_then(catalog::static_field_name);
        match spec.name {
            "parseInt"
                if !args.contains_key("radix")
                    && !input().is_some_and(|name| {
                        self.silent.at(name) == Some(&Output::Hex)
                            || separated_field_words(name)
                                .split_whitespace()
                                .any(|word| matches!(word, "hex" | "hexadecimal"))
                    }) =>
            {
                self.emit("CQL_PARSEINT_RADIX", "parseInt() reads hexadecimal unless radix is set, so 443 becomes 1091. Write radix=10 for decimal numbers or radix=16 for hexadecimal.", Some(call), true);
            }
            "length" if input().is_some_and(|field| field.ends_with("[]")) => {
                let mut replacement = call.clone();
                replacement.name = "array:length".into();
                self.emit(
                    "CQL_ARRAY_NO_OUTPUT",
                    format!(
                        "length() reads one field and writes no length for an array name. Use {}.",
                        replacement.render()
                    ),
                    Some(call),
                    true,
                );
            }
            "setField"
                if let Some(Value::Word(target)) = value("target")
                    && !target.contains(['.', '['])
                    && self.local_binding(target).is_none()
                    && !self.known_field(target)
                    && self.holds(target) != Some(true)
                    && !self.silent.may_write(target) =>
            {
                let message = format!(
                    "A bare target reads the field's value as the output name. To write to {target}, put the name in quotes: setField(target={}, value={}).",
                    quote(target),
                    value("value").map_or("…".into(), Value::render)
                );
                // Events hold names of other fields in fields such as `key` and `field_name`.
                let holds_name = separated_field_words(target)
                    .split_whitespace()
                    .all(|word| {
                        matches!(
                            word,
                            "attribute"
                                | "column"
                                | "field"
                                | "header"
                                | "key"
                                | "label"
                                | "name"
                                | "param"
                                | "parameter"
                                | "property"
                                | "tag"
                        )
                    });
                if holds_name {
                    self.info("CQL_DYNAMIC_FIELD_TARGET", message, Some(call));
                } else {
                    self.emit("CQL_DYNAMIC_FIELD_TARGET", message, Some(call), true);
                }
            }
            "text:positionOf" if value("occurrence").and_then(numeric_literal) == Some(0.0) => {
                self.emit("CQL_ARGUMENT_RANGE", "text:positionOf() writes no result for occurrence=0. The first occurrence is 1. Write occurrence=1.", Some(call), true);
            }
            "sample"
                if let Some(percentage) = value("percentage").and_then(numeric_literal)
                    && percentage > 0.0
                    && percentage < 1.0 =>
            {
                let shown = value("percentage").expect("percentage is present").render();
                self.info("CQL_SAMPLE_PERCENT", format!("sample({shown}) keeps about {percentage} percent of the events. For half of them write sample(50)."), Some(call));
            }
            "in" if scalar
                && value("ignoreCase").is_none_or(|v| v.boolean() == Some(false))
                && let Some(input) = input()
                && let Some(values) = value("values").filter(|v| !has_parameter(v)) =>
            {
                let texts = values
                    .items()
                    .iter()
                    .filter_map(Value::text)
                    .collect::<Vec<_>>();
                self.silent_texts(input, &texts);
            }
            "sum" | "avg" | "min" | "max" | "percentile" | "stdDev" | "range" => {
                if let Some(name) = input()
                    && let Some(writer) = self.formatted_field(name)
                {
                    self.numeric_read(writer, name, spec.name, Some(call));
                }
            }
            "sort" | "table" => {
                let keys = if spec.name == "sort" {
                    "field"
                } else {
                    "sortby"
                };
                let types = value("type").and_then(Value::string_array);
                for (index, name) in value(keys)
                    .and_then(catalog::static_field_list)
                    .into_iter()
                    .flatten()
                    .enumerate()
                {
                    let kind = types
                        .as_ref()
                        .and_then(|types| types.get(if types.len() == 1 { 0 } else { index }));
                    let message = match self.silent.at(name) {
                        Some(Output::Text("formatDuration")) => format!(
                            "formatDuration() turned {} into text such as 1m10s. {}() cannot sort those strings by duration. Sort the numeric duration before formatting it.",
                            field(name),
                            spec.name
                        ),
                        Some(
                            output @ (Output::GroupedNumber {
                                single_conversion: true,
                            }
                            | Output::DecoratedNumber),
                        ) if kind.is_none_or(|kind| kind != "string")
                            && value("type").is_none_or(|value| !has_parameter(value)) =>
                        {
                            let example = if matches!(output, Output::GroupedNumber { .. }) {
                                "such as 1,234, so 999 sorts above 1,000,000 in descending order"
                            } else {
                                "with extra characters, so a value starting with 9 sorts above one starting with 10 in descending order"
                            };
                            format!(
                                "format() turned {} into text {example} in {}(). Sort by the number first and format it afterwards.",
                                field(name),
                                spec.name
                            )
                        }
                        _ => continue,
                    };
                    self.emit("CQL_TEXT_AGGREGATE", message, Some(call), true);
                }
            }
            name if name.starts_with("time:") && spec.argument_kind("field") == Some("f") => {
                if let Some(input) = input() {
                    if self
                        .sensor_time(input)
                        .is_some_and(|(_, shape)| shape.seconds())
                    {
                        self.sensor_milliseconds(input, &format!("with {name}()"), Some(call));
                    } else if self.silent.at(input) == Some(&Output::EpochSeconds) {
                        self.emit("CQL_SENSOR_TIME_UNITS", format!("{} has the scale of epoch seconds. {name}() takes epoch milliseconds. If the value is in seconds, assign {} * 1000 to a field and use it here.", field(input), field(input)), Some(call), true);
                    }
                }
            }
            "parseTimestamp"
                if value("format").and_then(Value::text) == Some("millis")
                    && input().is_some_and(|name| {
                        self.silent.at(name) == Some(&Output::EpochSeconds)
                    }) =>
            {
                self.emit("CQL_TIMESTAMP_SECONDS", "This input has the scale of epoch seconds. To parse epoch seconds, write format=seconds.", Some(call), true);
            }
            _ => {}
        }
    }

    fn formatted_field(&self, field: &str) -> Option<&'static str> {
        if self.local_binding(field).is_some() {
            return None;
        }
        match self.silent.at(field)? {
            Output::Text(writer) | Output::Name(writer, _) => Some(writer),
            Output::GroupedNumber { .. } | Output::DecoratedNumber => Some("format"),
            _ => None,
        }
    }

    fn numeric_read(&mut self, writer: &str, input: &str, consumer: &str, call: Option<&Call>) {
        let name = field(input);
        if matches!(self.silent.at(input), Some(Output::GroupedNumber { .. })) {
            let (code, remedy) = if consumer.is_empty() {
                (
                    "CQL_TEXT_ARITHMETIC",
                    "Calculate first and format the result.",
                )
            } else if consumer == "comparison" {
                (
                    "CQL_TEXT_AGGREGATE",
                    "Compare the original number before formatting.",
                )
            } else {
                (
                    "CQL_TEXT_AGGREGATE",
                    "Aggregate first and format the result.",
                )
            };
            self.emit(code, format!("format() can insert grouping separators in {name}. Numeric operations skip values with those separators. {remedy}"), call, true);
            return;
        }
        let example = if writer == "formatDuration" {
            " such as 1m10s"
        } else {
            ""
        };
        let result = if consumer == "sum" {
            "finds no number and gives 0"
        } else {
            "finds no number"
        };
        let (code, what) = if consumer.is_empty() {
            (
                "CQL_TEXT_ARITHMETIC",
                "Arithmetic on it produces no value. Calculate first and format the result.".into(),
            )
        } else if consumer == "comparison" {
            ("CQL_TEXT_AGGREGATE", "A numeric comparison cannot match that value. Compare the original number before formatting.".into())
        } else {
            (
                "CQL_TEXT_AGGREGATE",
                format!("{consumer}() {result}. Aggregate first and format the result."),
            )
        };
        self.emit(
            code,
            format!("{writer}() turned {name} into text{example}. {what}"),
            call,
            true,
        );
    }

    pub(super) fn silent_arithmetic(&mut self, operands: &[&Value]) {
        if let Some((input, writer)) = operands.iter().find_map(|operand| match operand {
            Value::Word(input) => Some((input, self.formatted_field(input)?)),
            _ => None,
        }) {
            self.numeric_read(writer, input, "", None);
        }
    }

    pub(super) fn silent_test(&mut self, field: &str, op: &str, value: &Value) {
        if self.local_binding(field).is_some() {
            return;
        }
        if let Value::String(text) = value
            && matches!(op, "==" | "!=")
        {
            let written = match self.silent.at(field) {
                Some(Output::Lower) => Some(WrittenTexts::Lower),
                Some(Output::Upper) => Some(WrittenTexts::Upper),
                _ => None,
            };
            if let Some(written) = written {
                if exact_filter_value(text)
                    && let Some((code, message)) = written.advice(vec![text])
                {
                    self.emit(code, message, None, true);
                }
            } else {
                self.silent_texts(field, &[text]);
            }
        }
        if let Some(number) = numeric_literal(value) {
            self.silent_number(field, op, number);
        }
    }

    pub(super) fn silent_filter_numbers(
        &mut self,
        filter: &Filter,
        present: &dyn Fn(&str) -> bool,
    ) {
        match filter {
            Filter::Compare {
                field,
                op,
                value: Pattern::Text(text),
                parameterized: false,
            } => {
                if let Ok(number) = text.parse::<f64>()
                    && number.is_finite()
                {
                    if op == "!="
                        && number == -1.0
                        && !present(field)
                        && self.silent.at(field) == Some(&Output::Position)
                        && self.local_binding(field).is_none()
                    {
                        let shown = super::field(field);
                        self.emit("CQL_TEXT_NEVER_WRITTEN", format!("text:positionOf() leaves {shown} out when there is no match, and {shown}!=-1 keeps those events too. Write {shown}=*."), None, true);
                    } else {
                        self.silent_number(field, op, number);
                    }
                }
            }
            Filter::And(filters) if !filter_sets_fields(filter) => {
                let local = fields_proven_present(filter);
                let present_here = |name: &str| present(name) || local.contains(name);
                for filter in filters {
                    self.silent_filter_numbers(filter, &present_here);
                }
            }
            Filter::Or(filters) if !filter_sets_fields(filter) => {
                for filter in filters {
                    self.silent_filter_numbers(filter, present);
                }
            }
            _ => {}
        }
    }

    pub(super) fn silent_texts(&mut self, input: &str, texts: &[&str]) {
        if self.local_binding(input).is_some()
            || texts.is_empty()
            || texts.iter().any(|text| !exact_filter_value(text))
        {
            return;
        }
        match self.silent.at(input) {
            Some(Output::Name(function, names)) => {
                let Some(text) = texts.iter().find(|name| !names.contains(name)) else {
                    return;
                };
                let lower = text.to_ascii_lowercase();
                let corrected = names.iter().find(|name| {
                    let name = name.to_ascii_lowercase();
                    lower == name || lower.len() >= 3 && name.starts_with(&lower)
                });
                let expected = if let Some(corrected) = corrected {
                    format!("Write {} here.", quote(corrected))
                } else {
                    format!("Use a full name such as {}.", quote(names[0]))
                };
                self.emit(
                    "CQL_TEXT_NEVER_WRITTEN",
                    format!("{function}() never writes {}. {expected}", quote(text)),
                    None,
                    true,
                );
            }
            Some(Output::Subnet) => {
                if let Some((address, _)) = texts.iter().find_map(|text| text.split_once('/')) {
                    self.emit("CQL_TEXT_NEVER_WRITTEN", format!("subnet() writes an address without a prefix length. Compare {} with {}.", field(input), quote(address)), None, true);
                }
            }
            _ => {}
        }
    }

    fn silent_number(&mut self, input: &str, op: &str, value: f64) {
        if self.local_binding(input).is_some() {
            return;
        }
        let shown = field(input);
        match self.silent.at(input) {
            Some(Output::Position)
                if (matches!(op, "=" | "==" | "<=") && value < 0.0)
                    || op == "<" && value <= 0.0 =>
            {
                self.emit("CQL_TEXT_NEVER_WRITTEN", format!("text:positionOf() leaves the field out when there is no match. To find missing matches, write {shown}!=*."), None, true);
            }
            Some(Output::Position) if op == ">" && value == 0.0 => {
                self.info("CQL_POSITION_START", format!("text:positionOf() starts at zero, so {shown}>0 skips matches at the start. Use {shown}>=0 or {shown}=* to include them."), None);
            }
            Some(Output::Distance(cap))
                if *cap >= 0
                    && (matches!(op, ">" | ">=" | "=" | "==") && value > *cap as f64
                        || op == ">" && value == *cap as f64) =>
            {
                let remedy = if value < 100.0 || value == 100.0 && op != ">" {
                    "Set a larger maxDistance to match distances in this range."
                } else {
                    "Lower the comparison threshold. The largest maxDistance is 100."
                };
                self.emit("CQL_DISTANCE_CAP", format!("Distances above maxDistance are returned as {cap}, so {shown}{op}{value} never matches. {remedy}"), None, true);
            }
            Some(Output::Distance(cap))
                if *cap >= 0
                    && (op == "<=" && *cap as f64 <= value
                        || op == "<" && (*cap as f64) < value) =>
            {
                let required = if op == "<" {
                    value.ceil()
                } else {
                    value.floor() + 1.0
                };
                let remedy = if required <= 100.0 {
                    format!("Set maxDistance={required} or more.")
                } else {
                    "Use a threshold below maxDistance. The largest maxDistance is 100.".into()
                };
                self.emit("CQL_DISTANCE_CAP", format!("Distances above maxDistance are returned as {cap}, so {shown}{op}{value} accepts every distance. {remedy}"), None, true);
            }
            _ if matches!(op, ">" | ">=" | "<" | "<=") => {
                if let Some(writer) = self.formatted_field(input) {
                    self.numeric_read(writer, input, "comparison", None);
                }
            }
            _ => {}
        }
    }
}

pub(super) struct UnusedOutput<'a> {
    call: &'a Call,
    function: &'static str,
    input: &'a str,
    output: String,
    read_input: bool,
}

impl<'a> UnusedOutput<'a> {
    pub(super) fn new(call: &'a Call) -> Option<Self> {
        let resolved = catalog::resolve(call)?;
        let function = resolved.function;
        let [input] = function.required else {
            return None;
        };
        if !matches!(function.argument_kind(input), Some("f" | "e"))
            || function.effect != Effect::Transform
            || !function.scalar_computation()
            || resolved.arguments.contains_key("as")
            || function.arguments.iter().any(|(arg, kind)| {
                arg != input
                    && matches!(*kind, "f" | "F" | "e" | "e[]" | "p" | "u" | "y" | "q" | "g")
            })
        {
            return None;
        }
        let input = match resolved.arguments.get(*input)? {
            Value::Word(input) => input,
            Value::String(input) if function.argument_kind(function.required[0]) == Some("f") => {
                input
            }
            _ => return None,
        };
        let writes = catalog::output_writes(call)?;
        let output = function.default_output(&resolved.arguments)?;
        if writes.fields.len() != 1
            || writes.dynamic_prefix.is_some()
            || !output.starts_with('_')
            || output == *input
        {
            return None;
        }
        Some(Self {
            call,
            function: function.name,
            input,
            output,
            read_input: false,
        })
    }

    pub(super) fn observe(&mut self, reads: &BTreeSet<String>, opaque: bool, step: &Step) -> bool {
        if opaque
            || reads.contains(&self.output)
            || matches!(step, Step::Assign { field, .. } if field == &self.output)
            || matches!(step, Step::Call(call) if catalog::output_writes(call)
                .is_some_and(|writes| writes.fields.contains(&self.output)))
        {
            return false;
        }
        self.read_input |= reads.contains(self.input) && uses_letter_case(step, self.input);
        self.read_input || !overwrites_lower_input(step, self.input)
    }

    pub(super) fn report(
        self,
        checker: &mut Checker<'_>,
        projected: Option<&BTreeSet<String>>,
        removed: &BTreeSet<String>,
        origin: ProjectionOrigin,
    ) {
        let Self {
            call,
            function,
            input,
            output,
            read_input,
        } = self;
        let discarded = match projected {
            // The event still shows both fields unless a later step drops the result.
            None => read_input && removed.contains(&output),
            Some(columns) => {
                matches!(
                    origin,
                    ProjectionOrigin::Projected | ProjectionOrigin::ReadPersistedAggregation
                ) && (read_input || !removed.contains(input) && projection_has(columns, input))
                    && (removed.contains(&output) || !projection_has(columns, &output))
            }
        };
        let shown = function != "lower" && read_input && projected.is_none();
        if discarded || shown {
            let input = field(input);
            let code = if function == "lower" {
                "CQL_UNUSED_LOWER"
            } else {
                "CQL_UNUSED_TRANSFORM"
            };
            let message = if function == "lower" {
                format!(
                    "lower() writes _lower, but the later steps read {input} and discard _lower. To lowercase {input} in place, use {input} := lower({input})."
                )
            } else {
                format!(
                    "{function}() writes {output} and leaves {input} unchanged. Read {output}, or assign the result with {input} := {}.",
                    call.render()
                )
            };
            if discarded {
                checker.emit(code, message, Some(call), true);
            } else {
                checker.info(code, message, Some(call));
            }
        }
    }
}
