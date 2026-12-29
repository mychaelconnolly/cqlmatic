//! What to write when a step reads a field that an earlier step left out.

use super::super::ast::{Arg, Call, Value, field};
use super::super::validate;
use super::row_order::takes_parameters;
use crate::{
    assess,
    catalog::{self, Effect},
};
use std::{collections::BTreeSet, ops::Range, rc::Rc};

/// The longest form that a message shows.
const MAX_FORM: usize = 120;

/// A step that names the fields it returns, or the fields it adds.
#[derive(Clone)]
pub(in crate::language) struct Passed {
    /// `None` for a step with branches.
    pub call: Option<Call>,
    pub range: Range<usize>,
    /// The fields in front of the step, where all of them are known.
    pub before: Option<BTreeSet<String>>,
    /// Whether the step leaves fields out.
    pub closes: bool,
    /// Its group keys that no later step has changed.
    pub keys: BTreeSet<String>,
}

/// A step that reads fields which its events do not have.
pub(in crate::language) struct MissingRead<'a> {
    pub query: &'a str,
    pub range: Range<usize>,
    pub missing: Vec<&'a str>,
    pub reads: &'a BTreeSet<String>,
    /// The call of the reading step.
    pub call: Option<&'a Call>,
    pub available: Option<&'a BTreeSet<String>>,
    pub passed: &'a [Rc<Passed>],
    /// For a filter that every event has to pass: the fields that each part of it reads.
    pub conditions: &'a [BTreeSet<String>],
    pub table_columns: &'a dyn Fn(&str) -> Option<&'a BTreeSet<String>>,
}

impl MissingRead<'_> {
    /// The name that `missing` stands for, or how to get the field through the earlier steps.
    pub fn advice(&self, missing: &str) -> String {
        let left_out = left_out(self.passed, missing);
        let known = left_out.is_some_and(|at| self.passed[at].before.is_some());
        if !known {
            if let Some(output) = self.meant(missing) {
                return format!("Write {}.", field(output));
            }
            if let Some(text) = self.aggregate_output(missing) {
                return text;
            }
            if let Some(text) = self.neighbor(missing) {
                return text;
            }
        }
        let kept = left_out
            .and_then(|at| self.kept(at, missing))
            .unwrap_or_else(|| self.general(missing));
        match self.imported(missing) {
            Some((text, true)) => text,
            Some((text, false)) => {
                let mut rest = kept.chars();
                let first = rest.next().map(|c| c.to_ascii_lowercase());
                format!(
                    "{text} Otherwise, {}{}",
                    first.into_iter().collect::<String>(),
                    rest.as_str()
                )
            }
            None => kept,
        }
    }

    /// The one available field whose name differs only in `@`, `_`, `.`, `#` or letter case.
    fn meant(&self, missing: &str) -> Option<&str> {
        let plain = missing.trim_start_matches('_').to_ascii_lowercase();
        let digits = plain.trim_start_matches(|c: char| c.is_ascii_alphabetic() || c == '_');
        let percentile = match plain[..plain.len() - digits.len()].trim_end_matches('_') {
            "p" | "pct" | "perc" | "percentile" if !digits.is_empty() => Some(digits),
            _ => None,
        };
        let percentiles = self.query.contains("percentile(");
        let mut meant = self.available.into_iter().flatten().filter(|output| {
            letters(output) == letters(missing)
                || missing == "@timestamp" && *output == "_bucket"
                || percentiles
                    && output.rsplit_once('_').is_some_and(|(name, number)| {
                        number.parse::<u8>().is_ok()
                            && (name == missing || percentile == Some(number))
                    })
        });
        meant
            .next()
            .filter(|_| meant.next().is_none())
            .map(String::as_str)
    }

    /// Where the result of an aggregate is, for a name such as `_count` that it does not have.
    fn aggregate_output(&self, missing: &str) -> Option<String> {
        let spec = catalog::function(missing.trim_start_matches('_'))
            .filter(|spec| spec.effect == Effect::Aggregate)?;
        let call = self
            .passed
            .iter()
            .rfind(|step| step.closes)?
            .call
            .as_ref()?;
        let functions = functions(call);
        let mut same = functions.iter().filter(|value| {
            function_name(value)
                .and_then(catalog::function)
                .is_some_and(|other| other.name == spec.name)
        });
        let shown = field(missing);
        match (same.next(), same.next()) {
            (Some(function), None) => {
                let (outputs, _) = catalog::aggregate_value_outputs(function)?;
                if !(outputs.iter()).all(|name| self.available.is_some_and(|a| a.contains(name))) {
                    return None;
                }
                let names: Vec<_> = outputs.iter().map(|name| field(name)).collect();
                let shown = render_within(function).unwrap_or_else(|| format!("{}()", spec.name));
                Some(match names.as_slice() {
                    [] => return None,
                    [name] => format!("{shown} writes its result to {name}, so write {name}."),
                    names => format!("{shown} writes its results to {}.", listed(names)),
                })
            }
            (None, _) if spec.writes_own_name() && missing.starts_with('_') => {
                let list = catalog::function(&call.name)
                    .is_some_and(|spec| matches!(spec.name, "select" | "table"));
                if list {
                    return Some(format!("No earlier {}() writes {shown}.", spec.name));
                }
                let add = (spec.name == "count")
                    .then(|| function_form(call, &["count()".into()], &format!("{}()", call.name)))
                    .flatten();
                Some(match add {
                    Some(form) => format!("No earlier count() writes {shown}. To add one, {form}."),
                    None => format!(
                        "No earlier {name}() writes {shown}. Add {name}() to the aggregate functions before this step.",
                        name = spec.name
                    ),
                })
            }
            _ => None,
        }
    }

    /// `prev.x` after `neighbor(..., prefix=prev)` needs `x` among its fields.
    fn neighbor(&self, missing: &str) -> Option<String> {
        let at = (self.passed.iter())
            .rposition(|step| step.closes || is_named(step, "neighbor"))
            .filter(|&at| !self.passed[at].closes)?;
        let step = &self.passed[at];
        let call = step.call.as_ref()?;
        let resolved = catalog::resolve(call)?;
        let source = missing
            .strip_prefix(resolved.arguments.get("prefix")?.text()?)?
            .strip_prefix('.')?;
        let include = extended(resolved.arguments.get("include")?, &[source])?;
        let mut form = format!("write {include} in neighbor()");
        if (step.before.as_ref()).is_some_and(|before| !before.contains(source)) {
            let earlier = left_out(&self.passed[..at], source)?;
            form = format!(
                "{} and {include} in neighbor()",
                self.keeps(earlier, &[source])?.0
            );
        }
        Some(format!("To get {}, {form}.", field(missing)))
    }

    /// A column that `match()` or `join()` does not bring in, and whether it is there for certain.
    fn imported(&self, missing: &str) -> Option<(String, bool)> {
        let at = (self.passed.iter())
            .rposition(|step| step.closes || is_named(step, "match") || is_named(step, "join"))
            .filter(|&at| !self.passed[at].closes)?;
        let call = self.passed[at].call.as_ref()?;
        let resolved = catalog::resolve(call)?;
        let args = &resolved.arguments;
        let name = resolved.function.name;
        let shown = field(missing);
        let include = match args.get("include") {
            Some(include) => extended(include, &[missing])?,
            None if name == "join" => format!("[{shown}]"),
            None => return None,
        };
        let form = format!("write include={include} in {name}()");
        if name == "join" {
            let (outputs, _) = catalog::aggregate_value_outputs(args.get("query")?)?;
            return outputs
                .contains(missing)
                .then(|| (format!("To get {shown}, {form}."), true));
        }
        let table = args.get("file")?.text()?;
        match (self.table_columns)(table) {
            Some(columns) if columns.contains(missing) => {
                Some((format!("To get {shown}, {form}."), true))
            }
            Some(_) => None,
            None => Some((format!("If {shown} is a column of {table}, {form}."), false)),
        }
    }

    /// The `bucket()` that should only have rounded the time for this step.
    pub fn rounding_bucket(&self, missing: &str) -> Option<Range<usize>> {
        let step = &self.passed[left_out(self.passed, missing)?];
        let call = step.call.as_ref()?;
        if takes_parameters(self.query, [call]) {
            return None;
        }
        let mut times = (self.reads.iter()).filter(|name| is_bucket_time(call, name));
        let rounds = if catalog::resolve(call)?.arguments.contains_key("field") {
            by_event_time(call) && times.next().is_some()
        } else {
            times.any(|name| self.groups_by(name))
        };
        (is_named(step, "bucket")
            && rounds
            && bucket_millis(call).is_some()
            && !self.filters_earlier(missing, step))
        .then(|| step.range.clone())
    }

    /// Whether this step has the field among its group keys.
    fn groups_by(&self, name: &str) -> bool {
        self.call
            .and_then(catalog::resolve)
            .is_some_and(|resolved| {
                matches!(resolved.function.name, "groupBy" | "bucket" | "top")
                    && (resolved.arguments.get("field"))
                        .is_some_and(|keys| catalog::fields(keys).contains(name))
            })
    }

    /// How to use the field although the step at `at` left it out.
    fn kept(&self, at: usize, missing: &str) -> Option<String> {
        let step = &self.passed[at];
        let call = step.call.as_ref()?;
        let shown = self.shown(at)?;
        let name = field(missing);
        let moves = self.filters_earlier(missing, step);
        if takes_parameters(self.query, [call]) {
            // A form would have the default in place of the parameter.
            return if moves {
                Some(format!("Put the filter on {name} before {shown}."))
            } else {
                self.calculated_too_late(call, missing, &shown)
            };
        }
        let rounds = self.rounding_bucket(missing).is_some();
        if !rounds && let Some(text) = misplaced_name(call, missing, &shown) {
            return Some(text);
        }
        let one_row = single(call) && selector(call).is_none();
        if let Some(text) = self.input_of_result(at, missing, moves) {
            return Some(text);
        }
        if one_row
            && let Some(text) =
                (self.one_step(at, moves)).or_else(|| self.without_row(&shown).filter(|_| !moves))
        {
            return Some(text);
        }
        let mut together: Vec<&str> = (self.missing.iter().copied())
            .filter(|other| {
                *other == missing
                    || left_out(self.passed, other) == Some(at)
                        && (step.before.is_some()
                            || self.meant(other).is_none()
                                && self.aggregate_output(other).is_none())
            })
            .collect();
        if rounds {
            return self.rounded_time(at, call, &together);
        }
        if let Some(text) = self.calculated_too_late(call, missing, &shown) {
            return Some(text);
        }
        together.retain(|other| {
            *other == missing
                || misplaced_name(call, other, &shown).is_none()
                    && self.calculated_too_late(call, other, &shown).is_none()
                    && self.groups_by(other) == self.groups_by(missing)
        });
        if moves && one_row {
            return Some(format!("Put the filter on {name} before {shown}."));
        }
        let keeps = self.keeps_through(at, &together);
        if !moves {
            let (form, note) = keeps?;
            let names: Vec<_> = together.iter().map(|name| field(name)).collect();
            return Some(format!("To keep {}, {form}.{note}", listed(&names)));
        }
        let mut message = format!("Put the filter on {name} before {shown}.");
        if !self.passed[at + 1..].iter().any(|step| step.closes)
            && let Some((form, note)) = self.keeps(at, &[missing])
            && form.starts_with("write ")
        {
            message.push_str(&format!(" To keep {name} in the result, {form}.{note}"));
        }
        Some(message)
    }

    /// Steps that each return one row, as one list of functions.
    fn one_step(&self, at: usize, moves: bool) -> Option<String> {
        let gives_missing = |at: &usize| {
            (self.passed[*at].call.as_ref()).is_some_and(|call| {
                let outputs = catalog::aggregate_value_outputs(&Value::Call(call.clone()));
                single(call)
                    && outputs.is_some_and(|(outputs, _)| {
                        self.missing.iter().any(|name| outputs.contains(*name))
                    })
            })
        };
        let (from, reader) = match (0..at).rev().take_while(gives_missing).last() {
            Some(from) => (from, None),
            None => (at, Some(self.call.filter(|_| !moves)?)),
        };
        let steps = self.passed[from..].iter().filter(|step| step.closes);
        let calls = steps.map(|step| step.call.as_ref()).chain(reader.map(Some));
        let calls: Vec<&Call> =
            (calls.map(|call| call.filter(|call| single(call)))).collect::<Option<_>>()?;
        let mut list: Vec<String> = vec![];
        for function in calls.iter().flat_map(|call| functions(call)) {
            let form = conditional_count(&function).unwrap_or_else(|| render(&function));
            if !list.contains(&form) {
                list.push(form);
            }
        }
        let all = match list.len() {
            0 | 1 => return None,
            2 => "both",
            _ => "all",
        };
        let form = format!("[{}]", list.join(", "));
        let shows = !takes_parameters(self.query, calls);
        let step = if shows && form.len() <= MAX_FORM && super::ready(&form) {
            format!("in one step: write {form}.")
        } else {
            "in one step, and give each result its own name with as=.".into()
        };
        Some(format!(
            "An aggregate passes on only its result. Put {all} {step}"
        ))
    }

    /// This step groups, and reads nothing of the one row that it gets.
    fn without_row(&self, shown: &str) -> Option<String> {
        let reader = catalog::function(&self.call?.name)?;
        let unread = (self.reads.iter()).all(|name| self.missing.contains(&name.as_str()));
        let start = format!("{shown} returns only its result. Leave it out");
        match reader.name {
            "groupBy" | "bucket" | "timeChart" if unread => Some(format!(
                "{start}, or put it in function= of {}().",
                reader.name
            )),
            "top" if unread => Some(format!("{start}.")),
            _ => None,
        }
    }

    /// The step reads `size` after `sum(size)`, whose result has another name.
    fn input_of_result(&self, at: usize, missing: &str, filter: bool) -> Option<String> {
        let functions = functions(self.passed[at].call.as_ref()?);
        let mut same = functions.iter().filter_map(|value| {
            let Value::Call(call) = value else {
                return None;
            };
            let resolved = catalog::resolve(call)?;
            let args = &resolved.arguments;
            (matches!(resolved.function.name, "sum" | "avg" | "min" | "max")
                && args.len() == 1
                && catalog::static_field_name(args.get("field")?) == Some(missing))
            .then_some(call)
        });
        let call = same.next().filter(|_| same.next().is_none())?;
        let output = format!("_{}", call.name.to_lowercase());
        let name = field(missing);
        let result = format!(
            "{} writes its result to {output}.",
            render_within(&Value::Call(call.clone()))?
        );
        if filter {
            return Some(format!(
                "{result} To test the result, write {output}. To test {name} of each event, put the filter before {}.",
                self.shown(at)?
            ));
        }
        let mut named = call.clone();
        named.args.push(Arg {
            name: Some("as".into()),
            value: element(missing)?,
        });
        Some(format!(
            "{result} To read it as {name}, write {}.",
            named.render()
        ))
    }

    /// Whether the conditions on `missing` read nothing else than fields of the events in front
    /// of `step`.
    fn filters_earlier(&self, missing: &str, step: &Passed) -> bool {
        let mut conditions = (self.conditions.iter())
            .filter(|reads| reads.contains(missing))
            .peekable();
        conditions.peek().is_some()
            && conditions.all(|reads| {
                (reads.iter())
                    .all(|name| self.missing.contains(&name.as_str()) || step.keys.contains(name))
            })
    }

    /// How to keep `missing` where the step that left it out cannot be shown.
    fn general(&self, missing: &str) -> String {
        let kept = if self.groups_by(missing) {
            "it to the keys".into()
        } else if missing == "@timestamp" {
            "max(@timestamp, as=last_time) to the functions".into()
        } else {
            format!("collect({}) to the functions", field(missing))
        };
        format!(
            "To keep it, name it in the earlier select([...]) or table([...]), or add {kept} of groupBy() or bucket(). A further key changes the groups."
        )
    }

    /// The changes that carry `names` through the step at `at` and the later ones that leave
    /// fields out, with a note about them.
    fn keeps_through(&self, at: usize, names: &[&str]) -> Option<(String, &'static str)> {
        let mut steps = (at..self.passed.len()).filter(|&at| self.passed[at].closes);
        let (mut form, note) = self.keeps(steps.next()?, names)?;
        if let Some(later) = steps.next() {
            let second = self.keeps(later, names)?.0;
            if steps.next().is_some()
                || names.contains(&"@timestamp")
                || [&form, &second]
                    .iter()
                    .any(|form| form.contains(" in place of "))
            {
                return None;
            }
            form = format!("{form} and {}", second.strip_prefix("write ")?);
        }
        Some((form, note))
    }

    /// The change that carries `names` through the step at `at`.
    fn keeps(&self, at: usize, names: &[&str]) -> Option<(String, &'static str)> {
        let call = self.passed[at].call.as_ref()?;
        let resolved = catalog::resolve(call)?;
        let args = &resolved.arguments;
        let shown = self.shown(at)?;
        let name = resolved.function.name;
        // collect() writes one text, which is no key for a second grouping.
        let keys = names.iter().all(|name| self.groups_by(name));
        if keys && matches!(name, "groupBy" | "bucket" | "top" | "timeChart") {
            let none = Value::Array(vec![]);
            let old = (args.get("field").copied()).filter(|_| !by_event_time(call));
            let mut list = format!("field={}", extended(old.unwrap_or(&none), names)?);
            let chart = name == "timeChart";
            if chart || name == "bucket" && !args.contains_key("limit") {
                list += " and limit=500";
            }
            let form = if chart {
                format!("use bucket() with {list} in place of {shown}")
            } else {
                format!("write {list} in {shown}")
            };
            return Some((form, " A further key changes the groups."));
        }
        if let Some(argument) = list_argument(name) {
            let list = extended(args.get(argument)?, names)?;
            let argument = if argument == "include" {
                "include="
            } else {
                ""
            };
            return Some((format!("write {argument}{list} in {shown}"), ""));
        }
        if let Some((selector, argument)) = selector(call) {
            let resolved = catalog::resolve(selector)?;
            let list = extended(resolved.arguments.get(argument)?, names)?;
            let argument = if argument == "include" {
                "include="
            } else {
                ""
            };
            return Some((
                format!("write {argument}{list} in {}()", resolved.function.name),
                "",
            ));
        }
        let (totals, others): (Vec<_>, Vec<_>) = (names.iter().copied())
            .filter(|name| *name != "@timestamp")
            .map(|name| (name, self.partial_result(name)))
            .partition(|(_, partial)| partial.is_some());
        let mut collected: Vec<_> = (others.iter())
            .map(|(name, _)| element(name))
            .collect::<Option<_>>()?;
        let time = names.contains(&"@timestamp");
        let calculates = !totals.is_empty();
        let mut added: Vec<_> = totals
            .into_iter()
            .filter_map(|(_, partial)| partial)
            .collect();
        match collected.as_mut_slice() {
            [] => {}
            [only] => added.push(format!("collect({})", only.render())),
            _ => added.push(format!("collect({})", Value::Array(collected).render())),
        }
        if time {
            added.push("max(@timestamp, as=last_time)".into());
        }
        let read = if time { " and read last_time" } else { "" };
        match name {
            "groupBy" | "bucket" | "session" => {
                let form = function_form(call, &added, &shown).unwrap_or_else(|| {
                    format!("add {} to the functions of {shown}", listed(&added))
                });
                let note = if name == "groupBy" {
                    " A further key changes the groups."
                } else {
                    ""
                };
                Some((format!("{form}{read}"), note))
            }
            "top" | "timeChart" => {
                let other = if name == "top" { "groupBy" } else { "bucket" };
                Some((
                    format!(
                        "use {other}() with {} among its functions in place of {shown}{read}",
                        listed(&added)
                    ),
                    "",
                ))
            }
            _ if validate::single_aggregate(&Value::Call(call.clone())) => {
                let inner = args.get("function").filter(|_| name == "stats");
                let function = match inner {
                    Some(function) => render(function),
                    None => render(&Value::Call(call.clone())),
                };
                let mut reads = BTreeSet::new();
                assess::call_filter_fields(call, &mut reads);
                let read_again = names.iter().any(|name| reads.contains(*name));
                let form = if time || calculates || read_again {
                    function_form(call, &added, &shown)?
                } else {
                    let keys: Vec<_> = names
                        .iter()
                        .map(|name| element(name))
                        .collect::<Option<_>>()?;
                    format!(
                        "write groupBy({}, function={function}, limit=max) in place of {shown}",
                        Value::Array(keys).render()
                    )
                };
                (form.len() <= MAX_FORM + 40).then(|| (format!("{form}{read}"), ""))
            }
            _ => None,
        }
    }

    /// The function of this step that calculates with the values of `name`, if it is one of these.
    fn calculation(&self, name: &str, of: &[&str]) -> Option<(&'static str, Value)> {
        functions(self.call?).into_iter().find_map(|value| {
            let Value::Call(call) = &value else {
                return None;
            };
            let resolved = catalog::resolve(call)?;
            let input = catalog::static_field_name(resolved.arguments.get("field")?);
            (of.contains(&resolved.function.name) && input.map(field) == Some(field(name)))
                .then_some((resolved.function.name, value))
        })
    }

    /// This step adds up `size`, so the earlier one passes on partial sums. A list of the
    /// numbers in one text has no sum.
    fn partial_result(&self, name: &str) -> Option<String> {
        let (function, _) = self.calculation(name, &["sum", "min", "max"])?;
        let name = field(name);
        Some(format!("{function}({name}, as={name})"))
    }

    /// This step needs each value of `size`, and no result of the earlier one stands for them.
    fn calculated_too_late(&self, earlier: &Call, name: &str, shown: &str) -> Option<String> {
        const EACH: [&str; 5] = ["avg", "count", "percentile", "range", "stdDev"];
        let earlier = catalog::function(&earlier.name)?.name;
        let (_, function) = self.calculation(name, &EACH)?;
        let function = render_within(&function)?;
        let mut text = format!("{shown} does not pass on each value of {}.", field(name));
        match earlier {
            "select" | "table" => return None,
            "groupBy" | "bucket" | "timeChart" | "session" => {
                text += &format!(" For a result in each group, put {function} in its functions.");
            }
            _ => {}
        }
        Some(format!(
            "{text} To calculate {function} from all events, leave {shown} out."
        ))
    }

    /// `bucket()` followed by a step that wants the events with a rounded time.
    fn rounded_time(&self, at: usize, call: &Call, missing: &[&str]) -> Option<String> {
        let own = output_name(call);
        let rest = self.query.get(self.range.end..)?;
        let mut times: Vec<_> = (self.reads.iter().map(String::as_str))
            .filter(|name| is_bucket_time(call, name))
            .collect();
        let later = (times.iter().chain(&["_bucket"])).any(|name| whole(rest, name).count() > 0);
        let (name, assignment) = self.rounded_event_time(call, own, later)?;
        let names: Vec<_> = (missing.iter().copied())
            .filter(|name| !is_bucket_time(call, name))
            .map(field)
            .collect();
        let mut start = "bucket() is an aggregate and drops the other fields. ".to_owned();
        start += &match names.as_slice() {
            [] => "Write".into(),
            names => format!("To keep {}, write", listed(names)),
        };
        let step = &self.passed[at];
        let outputs = catalog::aggregate_value_outputs(&Value::Call(call.clone()))?.0;
        let reads_result = (self.reads.iter()).any(|read| {
            outputs.contains(read) && read != "@timestamp" && !is_bucket_time(call, read)
        });
        let between = self.query.get(step.range.end..self.range.start)?;
        let reader = self.query.get(self.range.clone())?.trim();
        if !reads_result
            && between.trim() == "|"
            && reader.len() <= MAX_FORM
            && let [time] = times[..]
            && (!later || time == name)
            && let mut places = whole(reader, time)
            && let (Some(place), None) = (places.next(), places.next())
        {
            let (before, after) = (&reader[..place], &reader[place + time.len()..]);
            return Some(format!(
                "{start} {assignment} | {before}{name}{after} in place of both steps."
            ));
        }
        let mut message = format!("{start} {assignment} in its place");
        times.retain(|time| *time != name);
        if let Some(time) = times.first() {
            message += &format!(" and use {} for {}", field(&name), field(time));
        }
        message.push('.');
        if reads_result {
            let functions =
                functions_value(call).map_or_else(|| Some("count()".into()), render_within)?;
            message += &format!(" In the next step, use function={functions}.");
        }
        Some(message)
    }

    /// A name for the rounded time and the step that writes it. A time that a later step reads
    /// stays a number.
    fn rounded_event_time(
        &self,
        bucket: &Call,
        own: Option<&str>,
        number: bool,
    ) -> Option<(String, String)> {
        let millis = bucket_millis(bucket)?;
        let zone = (catalog::resolve(bucket)?.arguments.get("timezone").copied())
            .map(|zone| format!(", timezone={}", zone.render()));
        let (usual, format) = match millis {
            3_600_000 if !number => ("hour", Some("%F %H:00")),
            86_400_000 if !number || zone.is_some() => ("day", Some("%F")),
            _ => ("t", None),
        };
        let name = match own {
            Some(own) => own,
            None => ([usual, "t", "rounded_time"].into_iter())
                .find(|name| whole(self.query, name).count() == 0)?,
        };
        let time = match format {
            Some(format) => format!(
                r#"formatTime("{format}", field=@timestamp{})"#,
                zone.unwrap_or_default()
            ),
            None => format!("@timestamp - (@timestamp % {millis})"),
        };
        Some((name.into(), format!("{} := {time}", field(name))))
    }

    /// The function of the step at `at`, with its arguments where another step has the same one.
    fn shown(&self, at: usize) -> Option<String> {
        let call = self.passed[at].call.as_ref()?;
        let name = catalog::function(&call.name)?.name;
        if name == "stats"
            && (self.query.get(self.passed[at].range.clone()))
                .is_some_and(|step| step.starts_with('['))
        {
            return render_within(functions_value(call)?);
        }
        let other = (self.passed.iter().enumerate())
            .any(|(index, step)| index != at && step.closes && is_named(step, name));
        if other && let Some(call) = render_within(&Value::Call(call.clone())) {
            return Some(call);
        }
        Some(format!("{name}()"))
    }
}

/// The step that had `name` and did not return it.
fn left_out(passed: &[Rc<Passed>], name: &str) -> Option<usize> {
    passed.iter().rposition(|step| {
        step.closes
            && step.before.as_ref().is_none_or(|before| {
                (before.iter()).any(|other| catalog::projection_matches(other, name))
            })
    })
}

/// The fixed width of a `bucket()`.
fn bucket_millis(call: &Call) -> Option<u64> {
    (call.args.iter())
        .filter(|arg| arg.name.as_deref().is_none_or(|name| name == "span"))
        .find_map(|arg| super::super::plan::duration_millis(arg.value.text()?))
        .filter(|millis| *millis > 0)
}

/// A name without its signs and in small letters.
fn letters(name: &str) -> String {
    name.to_ascii_lowercase().replace(['@', '_', '.', '#'], "")
}

/// Whether a name stands for the time that a `bucket()` writes to `_bucket`. Others, such as
/// `s3_bucket`, are fields of the events.
fn is_bucket_time(call: &Call, name: &str) -> bool {
    let named_so = |kind: &str| {
        let times = ["time", "hour", "minute", "day"];
        kind.is_empty() || times.iter().any(|time| kind.contains(time))
    };
    letters(name).strip_suffix("bucket").is_some_and(named_so) || output_name(call) == Some(name)
}

/// The name that the call itself has in `as`.
fn output_name(call: &Call) -> Option<&str> {
    (call.args.iter())
        .find(|arg| arg.name.as_deref() == Some("as"))
        .and_then(|arg| catalog::static_field_name(&arg.value))
}

/// The step gives a result this name, but in a place where the platform does not read it. The
/// text is empty where no form is certain.
fn misplaced_name(call: &Call, missing: &str, shown: &str) -> Option<String> {
    let spec = catalog::function(&call.name)?;
    if spec.name == "bucket" && is_bucket_time(call, missing) {
        return Some("bucket() writes the time to _bucket, so write _bucket.".into());
    }
    let named = |call: &Call| output_name(call) == Some(missing);
    let takes_name = |call: &Call| {
        catalog::function(&call.name).is_some_and(|spec| spec.argument_kind("as").is_some())
    };
    let lists: Vec<_> = (call.args.iter())
        .filter(|arg| arg.name.as_deref() == Some("function"))
        .map(|arg| arg.value.items())
        .collect();
    let functions = lists.concat();
    if named(call) && spec.argument_kind("as").is_none() {
        let mut function = match functions.as_slice() {
            _ if !matches!(spec.name, "groupBy" | "timeChart") => return Some(String::new()),
            [] => Call::new("count", vec![]),
            [Value::Call(function)] => function.clone(),
            _ => return Some(String::new()),
        };
        if output_name(&function).is_some() || !takes_name(&function) {
            return Some(String::new());
        }
        function.args.push(Arg {
            name: Some("as".into()),
            value: element(missing)?,
        });
        let form = render_within(&Value::Call(function))?;
        return Some(format!(
            "To name the result, write function={form} in {shown}."
        ));
    }
    let function = functions.iter().find_map(|function| match function {
        Value::Call(function) if named(function) => Some(function),
        _ => None,
    })?;
    if lists.len() > 1 {
        let form = render_within(&Value::Array(functions.clone()))?;
        return Some(format!(
            "Put the functions in one list: write function={form} in {shown}."
        ));
    }
    if takes_name(function) {
        return None;
    }
    let (_, argument) = selector(function)?;
    let kept = catalog::fields(catalog::resolve(function)?.arguments.get(argument)?);
    let mut kept = kept.iter().map(|name| field(name));
    Some(match (kept.next(), kept.next()) {
        (Some(only), None) => {
            format!(
                "{}() keeps the name {only}, so write {only}.",
                function.name
            )
        }
        _ => String::new(),
    })
}

/// Whether a step gives one result over all its events. A list of rows with `limit=1` is none.
fn single(call: &Call) -> bool {
    let rows = ["groupBy", "bucket", "timeChart", "top", "table"];
    catalog::function(&call.name).is_some_and(|spec| !rows.contains(&spec.name))
        && validate::single_aggregate(&Value::Call(call.clone()))
}

/// `count(status=500, as=n)` counts the matching events as `{status=500 | count(as=n)}`.
fn conditional_count(function: &Value) -> Option<String> {
    let Value::Call(call) = function else {
        return None;
    };
    let spec = catalog::function(&call.name).filter(|spec| spec.name == "count")?;
    let mut call = call.clone();
    // The whole call is shown, so its `as` stays.
    (call.start, call.end) = (0, 0);
    plain_output_name(&mut call);
    let at = call.args.iter().position(|arg| match arg.name.as_deref() {
        None | Some("field") => matches!(arg.value, Value::Binary { .. }),
        Some(name) => spec.argument_kind(name).is_none(),
    })?;
    if let Value::Word(text) = &call.args[at].value {
        call.args[at].value = Value::String(text.clone());
    }
    super::conditional_aggregate_form("", &call, &call.args[at], true, None)
}

/// The places where a text has the name as a whole.
fn whole<'a>(text: &'a str, name: &'a str) -> impl Iterator<Item = usize> + 'a {
    let part = |c: char| c.is_alphanumeric() || "_.@#".contains(c);
    text.match_indices(name).filter_map(move |(at, _)| {
        (!text[..at].ends_with(part) && !text[at + name.len()..].starts_with(part)).then_some(at)
    })
}

/// Whether a `bucket()` groups by `@timestamp` itself, on top of its span.
pub(in crate::language) fn by_event_time(call: &Call) -> bool {
    catalog::resolve(call).is_some_and(|resolved| {
        (resolved.arguments.get("field")).is_some_and(|value| match value.items() {
            [only] => catalog::static_field_name(only) == Some("@timestamp"),
            _ => false,
        })
    })
}

fn is_named(step: &Passed, name: &str) -> bool {
    (step.call.as_ref())
        .and_then(|call| catalog::function(&call.name))
        .is_some_and(|spec| spec.name == name)
}

/// The argument in which a function lists the fields that it returns.
fn list_argument(name: &str) -> Option<&'static str> {
    match name {
        "select" | "table" | "selectLast" => Some("fields"),
        "selectFromMax" | "selectFromMin" => Some("include"),
        "collect" => Some("fields"),
        _ => None,
    }
}

/// The one function in an aggregate that returns fields of a chosen event.
fn selector(call: &Call) -> Option<(&Call, &'static str)> {
    let own = catalog::function(&call.name)?.name;
    if own.starts_with("select") {
        return Some((call, list_argument(own)?));
    }
    let mut selectors = (functions_value(call)?.items().iter()).filter_map(|value| {
        let Value::Call(call) = value else {
            return None;
        };
        let name = catalog::function(&call.name)?.name;
        Some((
            call,
            list_argument(name).filter(|_| name.starts_with("select"))?,
        ))
    });
    selectors.next().filter(|_| selectors.next().is_none())
}

fn functions_value(call: &Call) -> Option<&Value> {
    let spec = catalog::function(&call.name)?;
    spec.argument_kind("function")?;
    catalog::resolve(call)?.arguments.get("function").copied()
}

/// The aggregates that this call runs: those in `function`, or the call itself.
fn functions(call: &Call) -> Vec<Value> {
    match functions_value(call) {
        Some(value) => value.items().to_vec(),
        None => vec![Value::Call(call.clone())],
    }
}

fn function_name(value: &Value) -> Option<&str> {
    match value {
        Value::Call(call) => Some(&call.name),
        Value::Word(name) => Some(name),
        _ => None,
    }
}

/// `function=[...]` of this call with further functions.
fn function_form(call: &Call, added: &[String], shown: &str) -> Option<String> {
    let spec = catalog::function(&call.name)?;
    let mut functions: Vec<_> = match functions_value(call) {
        Some(value) => value.items().iter().map(render).collect(),
        None if spec.argument_kind("function").is_some() => vec!["count()".into()],
        None => vec![render(&Value::Call(call.clone()))],
    };
    functions.extend(added.iter().cloned());
    let list = format!("[{}]", functions.join(", "));
    if list.len() > MAX_FORM {
        return None;
    }
    Some(match spec.name {
        "groupBy" | "bucket" | "session" | "timeChart" => {
            format!("write function={list} in {shown}")
        }
        _ => format!("write {list} in place of {shown}"),
    })
}

/// The list of fields with further ones.
fn extended(list: &Value, names: &[&str]) -> Option<String> {
    let mut items = list.items().to_vec();
    for name in names {
        items.push(element(name)?);
    }
    render_within(&Value::Array(items))
}

fn element(name: &str) -> Option<Value> {
    if name.contains(['[', ']', '*']) {
        return None;
    }
    Some(if field(name) == name {
        Value::Word(name.into())
    } else {
        Value::String(name.into())
    })
}

/// The value as a query, with an output name without quotes where it needs none.
fn render(value: &Value) -> String {
    let mut value = value.clone();
    for item in match &mut value {
        Value::Array(items) => items.as_mut_slice(),
        item => std::slice::from_mut(item),
    } {
        if let Value::Call(call) = item {
            plain_output_name(call);
        }
    }
    value.render()
}

fn plain_output_name(call: &mut Call) {
    for arg in (call.args.iter_mut()).filter(|arg| arg.name.as_deref() == Some("as")) {
        if let Value::String(name) = &arg.value
            && let Some(plain) = element(name)
        {
            arg.value = plain;
        }
    }
}

fn render_within(value: &Value) -> Option<String> {
    Some(render(value)).filter(|text| text.len() <= MAX_FORM && !text.contains('\n'))
}

pub(super) fn listed(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [only] => only.clone(),
        [names @ .., last] => format!("{} and {last}", names.join(", ")),
    }
}
