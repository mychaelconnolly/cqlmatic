use super::{Step, Value, catalog, field, quote};
use crate::contracts::Severity;
use crate::language::validate::regex_syntax;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

fn timestamp_tokens(format: &str) -> Vec<(Range<usize>, &str)> {
    let mut tokens = Vec::new();
    let mut offset = 0;
    for (index, part) in format.split('\'').enumerate() {
        if index % 2 == 0 {
            let mut chars = part.char_indices().peekable();
            while let Some((start, letter)) = chars.next() {
                if !letter.is_ascii_alphabetic() {
                    continue;
                }
                while chars.next_if(|&(_, next)| next == letter).is_some() {}
                let end = chars.peek().map_or(part.len(), |&(at, _)| at);
                tokens.push((offset + start..offset + end, &part[start..end]));
            }
        }
        offset += part.len() + 1;
    }
    tokens
}

pub(in crate::language) fn timestamp_letters(format: &str) -> Option<String> {
    let tokens = timestamp_tokens(format);
    let has = |letters: &[char]| tokens.iter().any(|(_, token)| token.starts_with(letters));
    let month = has(&['M', 'L']);
    let day = has(&['d', 'D']);
    let twelve_hour = has(&['a', 'B']);
    let mut fixed = String::new();
    let mut end = 0;
    let mut changed = false;
    for (index, (span, token)) in tokens.iter().enumerate() {
        let prior = index.checked_sub(1).and_then(|prior| tokens.get(prior));
        let follows = |letters: &[char]| {
            prior.is_some_and(|(previous_span, previous_token)| {
                previous_token.starts_with(letters) && &format[previous_span.end..span.start] == ":"
            })
        };
        let replacement = match *token {
            "YYYY" if !has(&['w']) => "yyyy",
            "u" | "uuuu" => "yyyy",
            "DD" if has(&['Y']) && !has(&['w']) => "dd",
            "h" | "hh" | "K" | "KK" if !twelve_hour => "HH",
            "kk" => "HH",
            "m" | "mm"
                if !month
                    && !follows(&['H', 'h', 'K', 'k'])
                    && day
                    && prior
                        .into_iter()
                        .chain(tokens.get(index + 1))
                        .any(|(other, token)| {
                            token.starts_with(['u', 'y', 'Y', 'd'])
                                && matches!(
                                    &format[other.end.min(span.end)..other.start.max(span.start)],
                                    "-" | "/"
                                )
                        }) =>
            {
                "MM"
            }
            "M" | "MM" if follows(&['H', 'h', 'K', 'k']) => "mm",
            "S" | "SS" if !has(&['s']) && follows(&['m']) => "ss",
            "s" | "ss" if !has(&['m']) && follows(&['H', 'h', 'K', 'k']) => "mm",
            _ => *token,
        };
        changed |= replacement != *token;
        fixed.push_str(&format[end..span.start]);
        fixed.push_str(replacement);
        end = span.end;
    }
    fixed.push_str(&format[end..]);
    // Ordinal and week dates can supply a date through different components.
    let tokens = timestamp_tokens(&fixed);
    let has = |letters: &[char]| tokens.iter().any(|(_, token)| token.starts_with(letters));
    let incomplete = !(has(&['M', 'L']) && has(&['d']))
        && !has(&['D', 'w', 'W', 'g', 'F'])
        && has(&['y', 'Y', 'u', 'M', 'L', 'd', 'H', 'h', 'K', 'k', 'm', 's']);
    if incomplete {
        let clock = if has(&['m', 's']) {
            " HH:mm:ss"
        } else if has(&['H', 'h', 'K', 'k']) {
            " HH"
        } else {
            ""
        };
        return Some(format!("yyyy-MM-dd{clock}"));
    }
    changed.then_some(fixed)
}

pub(in crate::language) fn compact_offset(format: &str) -> Option<String> {
    let tokens = timestamp_tokens(format);
    let [.., (prior, seconds), (zone, "Z")] = tokens.as_slice() else {
        return None;
    };
    if prior.end != zone.start || !seconds.starts_with(['s', 'S']) {
        return None;
    }
    let mut iso = format.to_owned();
    iso.replace_range(zone.clone(), "X");
    Some(iso)
}

pub(in crate::language) fn time_month_minute(format: &str) -> Option<String> {
    let mut conversions = Vec::new();
    let mut offset = 0;
    let mut rest = format;
    while let Some((literal, code)) = rest.split_once('%') {
        let modifier = code.chars().next()?;
        let start = offset + literal.len();
        let end = start + 1 + modifier.len_utf8();
        conversions.push((start, end, modifier));
        rest = &format[end..];
        offset = end;
    }
    let mut fixed = None;
    for (index, &(start, end, modifier)) in conversions.iter().enumerate() {
        let date_part = |&(at, stop, code): &(usize, usize, char)| {
            matches!(code, 'Y' | 'y' | 'd' | 'e')
                && matches!(&format[stop.min(end)..at.max(start)], "-" | "/")
        };
        let prior = index.checked_sub(1).and_then(|prev| conversions.get(prev));
        let next = conversions.get(index + 1);
        let replace = match modifier {
            'M' if prior.is_some_and(date_part) || next.is_some_and(date_part) => 'm',
            'm' if prior.is_some_and(|&(_, stop, code)| {
                matches!(code, 'H' | 'I' | 'k' | 'l') && &format[stop..start] == ":"
            }) =>
            {
                'M'
            }
            _ => continue,
        };
        fixed
            .get_or_insert_with(|| format.to_owned())
            .replace_range(start + 1..end, &replace.to_string());
    }
    fixed
}

pub(in crate::language) fn quoted_regex(text: &str, literal_syntax: bool) -> Option<(&str, &str)> {
    let (body, flags) = text.strip_prefix('/')?.rsplit_once('/')?;
    let flagged = !body.is_empty()
        && !body.contains('/')
        && !flags.is_empty()
        && flags.bytes().all(|flag| b"igmdsF".contains(&flag));
    (literal_syntax || flagged && regex_syntax(body).is_ok()).then_some((body, flags))
}

pub(in crate::language) fn replacement_groups(text: &str, count: usize) -> Option<String> {
    let mut fixed = String::new();
    let mut chars = text.chars().peekable();
    let mut changed = false;
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            fixed.push(ch);
            continue;
        }
        if chars.peek().is_some_and(|ch| ch.is_ascii_digit()) {
            let digits: String =
                std::iter::from_fn(|| chars.next_if(char::is_ascii_digit)).collect();
            if digits
                .parse::<usize>()
                .is_ok_and(|group| (1..=count).contains(&group))
            {
                fixed.push('$');
                changed = true;
            } else {
                fixed.push('\\');
            }
            fixed.push_str(&digits);
        } else {
            fixed.push(ch);
            fixed.extend(chars.next());
        }
    }
    changed.then_some(fixed)
}

pub(in crate::language) fn array_glob(pattern: &str) -> Option<String> {
    if pattern.trim_matches('*').is_empty()
        || !pattern.contains('*')
        || pattern.contains(['\\', '?'])
    {
        return None;
    }
    let mut regex = String::new();
    if !pattern.starts_with('*') {
        regex.push('^');
    }
    let middle = pattern.trim_matches('*');
    for ch in middle.chars() {
        if ch == '*' {
            regex.push_str(".*");
        } else {
            if ".^$+?()[]{}|\\".contains(ch) {
                regex.push('\\');
            }
            regex.push(ch);
        }
    }
    if !pattern.ends_with('*') {
        regex.push('$');
    }
    Some(quote(&regex))
}

pub(in crate::language) fn comma_values(value: &Value) -> Option<String> {
    let Value::String(text) = value else {
        return None;
    };
    let values: Vec<_> = text.split(',').collect();
    if values.len() < 2
        || values
            .iter()
            .any(|part| part.is_empty() || part.trim_start() != *part)
    {
        return None;
    }
    Some(format!(
        "[{}]",
        values.into_iter().map(quote).collect::<Vec<_>>().join(", ")
    ))
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(in crate::language) struct OutputAdvice {
    split: BTreeSet<String>,
    fixed: BTreeMap<String, BTreeMap<&'static str, FixedOutputs>>,
    json: BTreeSet<String>,
    existing: BTreeSet<String>,
    /// Names that a step took away, with the new name after a rename.
    moved: BTreeMap<String, Option<String>>,
}

#[derive(Clone, PartialEq, Eq)]
struct FixedOutputs {
    input: String,
    names: BTreeSet<String>,
}

impl OutputAdvice {
    pub(in crate::language) fn message(
        &self,
        name: &str,
    ) -> Option<(&'static str, String, Severity)> {
        if self.existing.contains(name) {
            return None;
        }
        if self.split.contains(name) {
            return Some((
                "CQL_SPLIT_ARRAY_READ",
                format!(
                    "splitString() writes {}, {} and so on. Read an indexed field, or set index=0 to write {}.",
                    field(&format!("{name}[0]")),
                    field(&format!("{name}[1]")),
                    field(name),
                ),
                Severity::Warning,
            ));
        }
        let (prefix, suffix) = name.rsplit_once('.')?;
        if let Some(functions) = self.fixed.get(prefix) {
            let now = |name: String| match self.moved.get(&name) {
                Some(moved) => moved.clone(),
                None => Some(name),
            };
            let mut outputs: BTreeSet<_> = functions
                .values()
                .flat_map(|writes| &writes.names)
                .cloned()
                .filter_map(now)
                .collect();
            if outputs.is_empty() || outputs.contains(name) {
                return None;
            }
            let preferred = match suffix {
                "country_name" | "countryCode" | "country_code" => "country",
                "asn_org" => "org",
                "domain" | "hostname" => "host",
                _ => "",
            };
            let recommended = format!("{prefix}.{preferred}");
            let mut columns = Vec::new();
            if let Some(best) = now(recommended.clone())
                && outputs.remove(&best)
            {
                columns.push(field(&best));
            }
            columns.extend(outputs.iter().map(|name| field(name)));
            let shown = field(name);
            let function_names: Vec<_> = functions.keys().map(|name| format!("{name}()")).collect();
            let mut message = format!(
                "The read of {shown} uses a different name from the outputs of {}. Read {}.",
                function_names.join(" and "),
                columns.join(", "),
            );
            let sibling = match suffix {
                "asn" | "org" | "asn_org" => Some(("asn", "ipLocation")),
                "city" | "country" | "lat" | "lon" | "state" | "country_name" | "countryCode"
                | "country_code" => Some(("ipLocation", "asn")),
                _ => None,
            };
            if let Some((producer, other)) = sibling
                && !functions.contains_key(producer)
                && let Some(writes) = functions.get(other)
            {
                let output = if preferred.is_empty() {
                    name
                } else {
                    &recommended
                };
                let input = field(&writes.input);
                let alias = if prefix == writes.input {
                    String::new()
                } else {
                    format!(", as={}", field(prefix))
                };
                message.push_str(&format!(
                    " To write {}, use {producer}({input}{alias}).",
                    field(output)
                ));
            }
            return Some(("CQL_UNWRITTEN_MEMBER", message, Severity::Warning));
        }
        self.json.iter().find_map(|prefix| {
            let plain = name.strip_prefix(prefix)?.strip_prefix('.')?;
            if self.moved.contains_key(plain) {
                return None;
            }
            Some((
                "CQL_UNWRITTEN_MEMBER",
                format!(
                    "With no prefix, parseJson() can write {} if the JSON has that nested key. If {} is a root key, read it directly or set prefix={}.",
                    field(name),
                    field(plain),
                    quote(&format!("{prefix}.")),
                ),
                Severity::Info,
            ))
        })
    }

    fn active(&self) -> bool {
        !self.split.is_empty() || !self.fixed.is_empty() || !self.json.is_empty()
    }

    fn outputs(&self) -> impl Iterator<Item = &str> {
        (self.split.iter().chain(&self.json).chain(self.fixed.keys())).map(String::as_str)
    }

    pub(in crate::language) fn remember(&mut self, names: &BTreeSet<String>) {
        if self.active() {
            self.existing.extend(names.iter().cloned());
        }
    }

    /// Follows a step that takes `names` away, or hands them on as `to`.
    fn take<'a>(&mut self, names: impl Iterator<Item = &'a str>, to: Option<&str>) {
        for name in names {
            for now in self.moved.values_mut() {
                if now.as_deref() == Some(name) {
                    *now = to.map(String::from);
                }
            }
            self.moved.insert(name.into(), to.map(String::from));
        }
    }

    /// Keeps what is known after every branch.
    pub(in crate::language) fn merge(&mut self, branch: &Self) {
        self.split.retain(|name| branch.split.contains(name));
        self.fixed
            .retain(|prefix, functions| branch.fixed.get(prefix) == Some(functions));
        self.json.retain(|prefix| branch.json.contains(prefix));
        self.existing.extend(branch.existing.iter().cloned());
        self.moved.extend(branch.moved.clone());
    }

    pub(in crate::language) fn advance(
        &mut self,
        step: &Step,
        held: &BTreeSet<String>,
        reads: &BTreeSet<String>,
    ) {
        let call = match step {
            Step::Call(call) => call,
            Step::Assign { field, .. } => {
                if self.active() {
                    self.existing.insert(field.clone());
                }
                return;
            }
            _ => return,
        };
        let Some(resolved) = catalog::resolve(call) else {
            *self = Self::default();
            return;
        };
        let spec = resolved.function;
        let args = &resolved.arguments;
        if matches!(
            spec.effect,
            catalog::Effect::Source | catalog::Effect::Correlation
        ) || spec.effect == catalog::Effect::Aggregate
            && !catalog::aggregate_outputs(call).is_some_and(|(_, retains)| retains)
            || spec.name == "select"
        {
            *self = Self::default();
            return;
        }
        let listed = |name| {
            args.get(name)
                .and_then(|names| catalog::static_field_list(names))
        };
        match spec.name {
            // join() without include only filters.
            "join" if !args.contains_key("include") => return,
            "join" | "match" => {
                match listed("include").filter(|names| !names.contains(&"*")) {
                    Some(names) => self.remember(&names.into_iter().map(String::from).collect()),
                    None => *self = Self::default(),
                }
                return;
            }
            "array:drop" => {
                match args.get("array").and_then(|array| array.text()) {
                    Some(array) => {
                        self.split.remove(array.trim_end_matches("[]"));
                    }
                    None => *self = Self::default(),
                }
                return;
            }
            "drop" if self.active() => {
                let drops = catalog::Drops::new(args);
                let retained = |name: &str| drops.takes(name) == Some(false);
                self.split
                    .retain(|prefix| retained(prefix) && retained(&format!("{prefix}[0]")));
                let outputs = (self.fixed.values().flat_map(BTreeMap::values))
                    .flat_map(|writes| &writes.names)
                    .chain(self.moved.values().flatten());
                let taken = outputs
                    .filter(|name| !retained(name))
                    .cloned()
                    .collect::<Vec<_>>();
                match listed("fields") {
                    Some(names) if !args.contains_key("mode") => {
                        self.take(
                            names.into_iter().chain(taken.iter().map(String::as_str)),
                            None,
                        );
                    }
                    Some(_) => {
                        self.take(taken.iter().map(String::as_str), None);
                        self.json.clear();
                    }
                    None => *self = Self::default(),
                }
                return;
            }
            "rename" if self.active() => {
                for (old, new) in catalog::rename_bindings(args) {
                    self.take([old].into_iter(), Some(new));
                    self.existing.insert(new.into());
                }
            }
            _ => {}
        }
        let fixed_prefix = spec.fixed_output_prefix(args);
        if !self.active()
            && fixed_prefix.is_none()
            && !matches!(spec.name, "splitString" | "parseJson")
        {
            return;
        }
        let Some(writes) = catalog::output_writes(call) else {
            return;
        };
        let writes_output = (writes.dynamic_prefix.as_deref()).is_some_and(|prefix| {
            (self.outputs()).any(|name| name.starts_with(prefix) || prefix.starts_with(name))
        });
        if writes_output {
            *self = Self::default();
        }
        self.remember(&writes.fields);
        let prior = |name: &str| held.contains(name) || reads.contains(name);
        if spec.name == "splitString"
            && let Some(prefix) = spec.default_output(args)
            && writes.fields.contains(&format!("{prefix}[]"))
            && (!prior(&prefix) || self.split.contains(&prefix))
        {
            self.split.insert(prefix);
        }
        if spec.name == "parseJson"
            && args
                .get("prefix")
                .is_none_or(|value| matches!(value, Value::String(prefix) if prefix.is_empty()))
            && let Some(input) = args
                .get("field")
                .and_then(|value| catalog::static_field_name(value))
        {
            self.existing.extend(held.iter().cloned());
            self.existing.extend(reads.iter().cloned());
            self.json.insert(input.into());
        }
        if let Some(prefix) = fixed_prefix {
            self.existing.extend(
                held.iter()
                    .filter(|name| !self.split.contains(*name))
                    .cloned(),
            );
            self.existing.extend(reads.iter().cloned());
            self.fixed.entry(prefix.into()).or_default().insert(
                spec.name,
                FixedOutputs {
                    input: args
                        .get("field")
                        .and_then(|value| catalog::static_field_name(value))
                        .unwrap_or(prefix)
                        .into(),
                    names: writes.fields,
                },
            );
        }
    }
}
