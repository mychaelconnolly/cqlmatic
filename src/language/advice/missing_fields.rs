//! What to write when a step reads a field that an earlier step left out.

use super::super::ast::{Arg, Call, Value, field};
use super::super::validate;
use crate::{
    assess,
    catalog::{self, Effect},
};
use std::{collections::BTreeSet, ops::Range, rc::Rc};

/// The longest form that a message shows.
const MAX_FORM: usize = 120;

/// A step that names the fields it returns, or the fields it adds.
pub(in crate::language) struct Passed {
    /// `None` for a step with branches.
    pub call: Option<Call>,
    pub range: Range<usize>,
    /// The fields in front of the step, where all of them are known.
    pub before: Option<BTreeSet<String>>,
    /// Whether the step leaves fields out.
    pub closes: bool,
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
            .unwrap_or_else(|| general(missing));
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
        let letters = |name: &str| name.to_ascii_lowercase().replace(['@', '_', '.', '#'], "");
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

    /// The `bucket(field=@timestamp)` that should only have rounded the time for this step.
    pub fn rounding_bucket(&self, missing: &str) -> Option<Range<usize>> {
        let step = &self.passed[left_out(self.passed, missing)?];
        let call = step.call.as_ref()?;
        (is_named(step, "bucket")
            && by_event_time(call)
            && rounded_event_time(call).is_some()
            && !self.filters_earlier(missing, call))
        .then(|| step.range.clone())
    }

    /// How to use the field although the step at `at` left it out.
    fn kept(&self, at: usize, missing: &str) -> Option<String> {
        let step = &self.passed[at];
        let call = step.call.as_ref()?;
        let resolved = catalog::resolve(call)?;
        let shown = self.shown(at)?;
        let name = field(missing);
        let moves = self.filters_earlier(missing, call);
        let one_row =
            validate::single_aggregate(&Value::Call(call.clone())) && selector(call).is_none();
        if let Some(text) = self.input_of_result(at, missing, moves) {
            return Some(text);
        }
        let single = |call: &Call| validate::single_aggregate(&Value::Call(call.clone()));
        let pair = if !moves && one_row && self.call.is_some_and(single) {
            Some((call, self.call?))
        } else if one_row
            && let Some(earlier) = at
                .checked_sub(1)
                .and_then(|at| self.passed[at].call.as_ref())
            && single(earlier)
        {
            Some((earlier, call))
        } else {
            None
        };
        if let Some((first, second)) = pair {
            let list = [functions(first), functions(second)].concat();
            return Some(format!(
                "An aggregate passes on only its result. Put both in one step: write {}.",
                render_within(&Value::Array(list))?
            ));
        }
        let together: Vec<&str> = (self.missing.iter().copied())
            .filter(|other| {
                *other == missing
                    || left_out(self.passed, other) == Some(at)
                        && (step.before.is_some()
                            || self.meant(other).is_none()
                                && self.aggregate_output(other).is_none())
            })
            .collect();
        if self.rounding_bucket(missing).is_some() {
            return self.rounded_time(at, call, &together);
        }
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
    /// of `call`.
    fn filters_earlier(&self, missing: &str, call: &Call) -> bool {
        let keys = catalog::resolve(call)
            .and_then(|resolved| resolved.arguments.get("field").map(|v| catalog::fields(v)))
            .unwrap_or_default();
        let mut conditions = (self.conditions.iter())
            .filter(|reads| reads.contains(missing))
            .peekable();
        conditions.peek().is_some()
            && conditions.all(|reads| {
                (reads.iter())
                    .all(|name| self.missing.contains(&name.as_str()) || keys.contains(name))
            })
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
        let mut collected: Vec<_> = (names.iter().copied())
            .filter(|name| *name != "@timestamp")
            .map(element)
            .collect::<Option<_>>()?;
        let time = names.contains(&"@timestamp");
        let mut added = vec![];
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
                let form = if time || names.iter().any(|name| reads.contains(*name)) {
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

    /// `bucket(field=@timestamp)` followed by a step that wants the events with a rounded time.
    fn rounded_time(&self, at: usize, call: &Call, missing: &[&str]) -> Option<String> {
        let (name, assignment) = rounded_event_time(call)?;
        let names: Vec<_> = missing.iter().map(|name| field(name)).collect();
        let start = "bucket() is an aggregate and drops the other fields.";
        let step = &self.passed[at];
        let outputs = catalog::aggregate_value_outputs(&Value::Call(call.clone()))?.0;
        let reads_result = (self.reads.iter()).any(|read| {
            outputs.contains(read) && !matches!(read.as_str(), "_bucket" | "@timestamp")
        });
        let between = self.query.get(step.range.end..self.range.start)?;
        let reader = self.query.get(self.range.clone())?.trim();
        let rest = self.query.get(self.range.end..)?;
        if !reads_result
            && between.trim() == "|"
            && reader.matches("_bucket").count() == 1
            && !rest.contains("_bucket")
            && !self.query.contains(&format!("{name} :="))
            && reader.len() <= MAX_FORM
        {
            let reader = reader.replace("_bucket", name);
            return Some(format!(
                "{start} To keep {}, write {assignment} | {reader} in place of both steps.",
                listed(&names)
            ));
        }
        let functions = functions_value(call)
            .filter(|_| reads_result)
            .and_then(render_within)
            .map(|functions| format!(" In the next step, use function={functions}."))
            .unwrap_or_default();
        Some(format!(
            "{start} To keep {}, write {assignment} in its place and use {name} for _bucket.{functions}",
            listed(&names)
        ))
    }

    /// The function of the step at `at`, with its arguments where another step has the same one.
    fn shown(&self, at: usize) -> Option<String> {
        let call = self.passed[at].call.as_ref()?;
        let name = catalog::function(&call.name)?.name;
        if name == "stats"
            && (self.query.get(self.passed[at].range.clone()))
                .is_some_and(|step| step.starts_with('['))
        {
            return Some(render_within(functions_value(call)?)?);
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

/// A time that `bucket(field=@timestamp)` was meant to round, as an assignment with its field.
pub(in crate::language) fn rounded_event_time(call: &Call) -> Option<(&'static str, String)> {
    let resolved = catalog::resolve(call)?;
    let span = resolved.arguments.get("span")?.text()?;
    let millis = super::super::plan::duration_millis(span).filter(|millis| *millis > 0)?;
    Some(if millis == 3_600_000 {
        (
            "hour",
            r#"hour := formatTime("%F %H:00", field=@timestamp)"#.into(),
        )
    } else {
        ("t", format!("t := @timestamp - (@timestamp % {millis})"))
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
            for arg in call
                .args
                .iter_mut()
                .filter(|arg| arg.name.as_deref() == Some("as"))
            {
                if let Value::String(name) = &arg.value
                    && let Some(plain) = element(name)
                {
                    arg.value = plain;
                }
            }
        }
    }
    value.render()
}

fn render_within(value: &Value) -> Option<String> {
    Some(render(value)).filter(|text| text.len() <= MAX_FORM && !text.contains('\n'))
}

fn listed(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [only] => only.clone(),
        [names @ .., last] => format!("{} and {last}", names.join(", ")),
    }
}

/// The advice where the step that left the field out is not known.
fn general(missing: &str) -> String {
    let kept = if missing == "@timestamp" {
        "max(@timestamp, as=last_time)".into()
    } else {
        format!("collect({})", field(missing))
    };
    format!(
        "To keep it, name it in the earlier select([...]) or table([...]), or add {kept} to the functions of groupBy() or bucket(). A further key changes the groups."
    )
}
