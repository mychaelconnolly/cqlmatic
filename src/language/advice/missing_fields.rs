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

/// What a step does with a field. This decides in which form an earlier step passes it on.
#[derive(Clone, PartialEq)]
enum Use {
    /// The values are its groups.
    Key,
    /// It shows the values, or passes them on as they are.
    Shown,
    /// It adds up the values with this function, which can add up the results of groups as well.
    Total(&'static str),
    /// These functions need each single value.
    Each(Vec<Value>),
    /// A sort, a calculation or a condition needs one value in each row. Only some of these take
    /// a number.
    One { number: bool },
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
        let imported = match self.imported(missing) {
            Some((text, true)) => return text,
            uncertain => uncertain.map(|(text, _)| text),
        };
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
        if missing.contains("[]") {
            // Only single elements such as `a[0]` go into a list of fields.
            let shown = left_out.and_then(|at| self.shown(at));
            let step = shown.unwrap_or_else(|| "the step that left it out".into());
            return format!("No list of fields keeps a whole array, so read it before {step}.");
        }
        let kept = left_out
            .and_then(|at| self.kept(at, missing))
            .unwrap_or_else(|| self.general(missing));
        let guess = imported.or_else(|| {
            let name = field(self.nearly(missing).filter(|_| !known)?);
            Some(format!("If this is a misspelling of {name}, write {name}."))
        });
        match guess {
            Some(text) => {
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

    /// The one available field that passes, unless this step reads it as well.
    fn only(&self, passes: impl Fn(&str) -> bool) -> Option<&str> {
        let mut found = (self.available.into_iter().flatten()).filter(|output| passes(output));
        let only = found.next().filter(|_| found.next().is_none())?;
        (!self.reads.contains(only)).then_some(only)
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
        self.only(|output| {
            letters(output) == letters(missing)
                || missing == "@timestamp" && output == "_bucket"
                || percentiles
                    && output.rsplit_once('_').is_some_and(|(name, number)| {
                        number.parse::<u8>().is_ok()
                            && (name == missing || percentile == Some(number))
                    })
        })
    }

    /// The one available field that `missing` can be a misspelling of: no earlier step has the name.
    fn nearly(&self, missing: &str) -> Option<&str> {
        let step = self.passed.iter().rfind(|step| step.closes)?;
        let earlier = self.query.get(..step.range.end)?;
        let new = whole(earlier, missing).next().is_none();
        self.only(|output| new && misspelled(missing, output))
    }

    /// Where the result of an aggregate is, for a name such as `_count` or `avg_size` that it does
    /// not have.
    fn aggregate_output(&self, missing: &str) -> Option<String> {
        let at = self.passed.iter().rposition(|step| step.closes)?;
        let call = self.passed[at].call.as_ref()?;
        let functions = functions(call);
        let named_so = |own: &str, input: &str| {
            [format!("{own}{input}"), format!("{input}{own}")]
                .iter()
                .any(|name| letters(name) == letters(missing))
        };
        if let Some(function) = unnamed_result(&functions, named_so) {
            return self.renamed(at, function, missing);
        }
        let spec = catalog::function(missing.trim_start_matches('_'))
            .filter(|spec| spec.effect == Effect::Aggregate)?;
        let mut same = functions.iter().filter(|value| {
            function_name(value)
                .and_then(catalog::function)
                .is_some_and(|other| other.name == spec.name)
        });
        let shown = field(missing);
        match (same.next(), same.next()) {
            (Some(function), None) => {
                let (outputs, _) = catalog::aggregate_value_outputs(function)?;
                let available = self.available?;
                let there = outputs.iter().all(|name| available.contains(name));
                let names: Vec<_> = outputs.iter().map(|name| field(name)).collect();
                let shown = render_within(function).unwrap_or_else(|| format!("{}()", spec.name));
                Some(match names.as_slice() {
                    [] => return None,
                    [name] if there => {
                        format!("{shown} writes its result to {name}, so write {name}.")
                    }
                    [name] => lost_result(&shown, name),
                    names => format!("{shown} writes its results to {}.", listed(names)),
                })
            }
            (None, _) if spec.writes_own_name() && missing.starts_with('_') => {
                let list = catalog::function(&call.name)
                    .is_some_and(|spec| matches!(spec.name, "select" | "table"));
                if list {
                    return Some(format!("No earlier {}() writes {shown}.", spec.name));
                }
                let add = (self.written(at).filter(|_| spec.name == "count")).and_then(|call| {
                    function_form(call, &["count()".into()], &format!("{}()", call.name))
                });
                Some(match add {
                    Some(form) => format!("No earlier count() writes {shown}. To add one, {form}."),
                    None => format!(
                        "No earlier {name}() writes {shown}. Add {name}(){of} to the aggregate functions before this step.",
                        name = spec.name,
                        of = if spec.required.is_empty() {
                            ""
                        } else {
                            " of a field"
                        }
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
        let mut form = if self.written(at).is_some() {
            format!("write {include} in neighbor()")
        } else {
            format!("add {} to the fields of neighbor()", field(source))
        };
        if (step.before.as_ref()).is_some_and(|before| !before.contains(source)) {
            let earlier = left_out(&self.passed[..at], source)?;
            // Each row passes on its own value.
            let usage = match self.usage(missing) {
                Use::Shown => Use::Shown,
                _ => Use::One { number: true },
            };
            form = format!(
                "{} and {}",
                self.keeps(earlier, &[(source, usage)])?.0,
                form.strip_prefix("write ").unwrap_or(&form)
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
        let form = match args.get("include") {
            Some(include) => {
                let include = extended(include, &[missing])?;
                match self.written(at) {
                    Some(_) => format!("write include={include} in {name}()"),
                    None => format!("add {shown} to include in {name}()"),
                }
            }
            None if name == "join" => format!("write include=[{shown}] in join()"),
            None => return None,
        };
        let certain = Some((format!("To get {shown}, {form}."), true));
        if name == "join" {
            return match catalog::aggregate_value_outputs(args.get("query")?) {
                Some((outputs, _)) if outputs.contains(missing) => certain,
                Some((_, false)) => None,
                _ => Some((
                    format!("If the query in join() has {shown}, {form}."),
                    false,
                )),
            };
        }
        let table = args.get("file")?.text()?;
        match (self.table_columns)(table) {
            Some(columns) if columns.contains(missing) => certain,
            Some(_) => None,
            None => Some((format!("If {shown} is a column of {table}, {form}."), false)),
        }
    }

    /// The `bucket()` that should only have rounded the time for this step.
    pub fn rounding_bucket(&self, missing: &str) -> Option<Range<usize>> {
        let at = left_out(self.passed, missing)?;
        self.rounded_time(at, missing)?;
        Some(self.passed[at].range.clone())
    }

    /// Whether this step has the field among its group keys.
    fn groups_by(&self, name: &str) -> bool {
        self.call
            .and_then(catalog::resolve)
            .and_then(|resolved| {
                let keys = key_argument(resolved.function.name)?;
                Some(catalog::fields(resolved.arguments.get(keys)?).contains(name))
            })
            .unwrap_or(false)
    }

    /// What this step does with the field.
    fn usage(&self, name: &str) -> Use {
        if self.groups_by(name) {
            return Use::Key;
        }
        let uses: Vec<_> = (self.call.map(functions).into_iter().flatten())
            .filter_map(|function| Some((function_use(&function, name)?, function)))
            .collect();
        let one = (uses.iter()).find(|(usage, _)| matches!(usage, Use::One { .. }));
        if let Some((usage, _)) = one {
            return usage.clone();
        }
        match uses.as_slice() {
            [] => Use::One { number: true },
            [(Use::Total(function), _)] => Use::Total(function),
            uses if uses.iter().all(|(usage, _)| *usage == Use::Shown) => Use::Shown,
            uses => Use::Each(uses.iter().map(|(_, function)| function.clone()).collect()),
        }
    }

    /// These functions of this step, or words where a form would be long or would have the default
    /// in place of a parameter.
    fn calculation(&self, functions: &[Value]) -> String {
        let form = match functions {
            [only] => render_within(only),
            _ => render_within(&Value::Array(functions.to_vec())),
        };
        form.filter(|_| !takes_parameters(self.query, self.call))
            .unwrap_or_else(|| "this calculation".into())
    }

    /// The call of the step at `at` for a form that writes it anew. The parser puts the default in
    /// place of a parameter, so a form would lose the parameter.
    fn written(&self, at: usize) -> Option<&Call> {
        (self.passed[at].call.as_ref()).filter(|call| !takes_parameters(self.query, [*call]))
    }

    /// Whether this step comes directly after the step at `at`. Only then it is certain that no
    /// other step works with the rows of that step.
    fn follows(&self, at: usize) -> bool {
        self.adjacent(at, self.range.start)
    }

    /// Whether only a pipe and comments are between the step at `at` and the place `next`.
    fn adjacent(&self, at: usize, next: usize) -> bool {
        let between = self.query.get(self.passed[at].range.end..next);
        let mut rest = between.unwrap_or_default().trim_start();
        let mut pipes = 0;
        while !rest.is_empty() {
            let comment = super::comment(rest);
            match comment.or_else(|| rest.starts_with('|').then_some(1)) {
                Some(length) => rest = rest[length..].trim_start(),
                None => return false,
            }
            pipes += usize::from(comment.is_none());
        }
        pipes == 1
    }

    /// How to use the field although the step at `at` left it out.
    fn kept(&self, at: usize, missing: &str) -> Option<String> {
        let step = &self.passed[at];
        let call = step.call.as_ref()?;
        let shown = self.shown(at)?;
        let name = field(missing);
        let usage = self.usage(missing);
        let moves = self.filters_earlier(missing, at);
        let mut earlier = format!("Put the filter on {name} before {shown}.");
        if !self.follows(at) {
            earlier += " The steps in between then read the results of only those events.";
        }
        if let Some(text) = (self.rounded_time(at, missing))
            .or_else(|| misplaced_name(self.query, call, missing, &shown))
            .or_else(|| self.input_of_result(at, missing, moves))
        {
            return Some(text);
        }
        let one_row = single(call) && selector(call).is_none();
        if (one_row || is_named(step, "session"))
            && let Some(text) = (self.one_step(at)).or_else(|| self.without_row(at, &shown))
        {
            return Some(text);
        }
        if moves {
            if !one_row
                && !self.passed[at + 1..].iter().any(|step| step.closes)
                && let Some((form, note)) = self.keeps(at, &[(missing, Use::Shown)])
                && form.starts_with("write ")
            {
                earlier.push_str(&format!(" To keep {name} in the result, {form}.{note}"));
            }
            return Some(earlier);
        }
        // These two join the values of a field into one text.
        let group = self.group_from(at);
        let joins = group.is_some_and(|at| {
            let step = &self.passed[at];
            is_named(step, "series") || is_named(step, "selfJoin")
        });
        let calculates = match &usage {
            Use::Each(functions) => Some(functions.as_slice()),
            Use::Total(_) | Use::One { .. } if joins => Some(&[][..]),
            _ => None,
        };
        if let Some(functions) = calculates
            && let Some(text) = self.too_late(at, missing, functions)
        {
            return Some(text);
        }
        if matches!(usage, Use::One { .. }) && missing != "@timestamp" && group.is_some() {
            let together: Vec<_> = (self.left_out_together(at, missing).into_iter())
                .filter(|other| {
                    *other == missing
                        || *other != "@timestamp"
                            && !self.filters_earlier(other, at)
                            && misplaced_name(self.query, call, other, &shown).is_none()
                })
                .map(|other| (other, self.usage(other)))
                .filter(|(_, usage)| matches!(usage, Use::One { .. }))
                .collect();
            let (form, _) = self.keeps_through(at, &together)?;
            let names: Vec<_> = together.iter().map(|(name, _)| field(name)).collect();
            let groups = if one_row { "" } else { " for each group" };
            let mut text = format!("To keep one value of {}{groups}, {form}.", listed(&names));
            if (together.iter()).all(|(_, usage)| *usage == Use::One { number: true }) {
                let only = &names[0];
                text += &if names.len() == 1 {
                    format!(
                        " For a number, sum({only}, as={only}) or max({only}, as={only}) can take the place of selectLast()."
                    )
                } else {
                    format!(
                        " For numbers, a sum() or max() of each field, such as sum({only}, as={only}), can take the place of selectLast()."
                    )
                };
            }
            let keys: Vec<_> = (together.iter())
                .map(|(name, _)| (*name, Use::Key))
                .collect();
            if let Some((keys, _)) = self.keeps_through(at, &keys) {
                text += &format!(" For a row for each value, {keys}.");
            }
            return Some(text);
        }
        let together: Vec<_> = (self.left_out_together(at, missing).into_iter())
            .map(|other| (other, self.usage(other)))
            .filter(|(other, other_usage)| {
                *other == missing
                    || (*other_usage == Use::Key) == (usage == Use::Key)
                        && (group.is_none()
                            || matches!(other_usage, Use::Key | Use::Shown | Use::Total(_)))
                        && misplaced_name(self.query, call, other, &shown).is_none()
            })
            .collect();
        let (form, note) = self.keeps_through(at, &together)?;
        let names: Vec<_> = together.iter().map(|(name, _)| field(name)).collect();
        let mut text = format!("To keep {}, {form}.{note}", listed(&names));
        let rest = self.query.get(self.range.end..)?;
        let read_later = |(name, usage): &(&str, Use)| {
            *usage == Use::Shown && *name != "@timestamp" && whole(rest, name).next().is_some()
        };
        if form.contains("collect(") && together.iter().any(read_later) {
            text += " collect() writes all values into one text, so for a calculation in a later step use selectLast(), sum() or max().";
        }
        Some(text)
    }

    /// `missing` and the other fields of this step that the step at `at` left out.
    fn left_out_together(&self, at: usize, missing: &str) -> Vec<&str> {
        let known = self.passed[at].before.is_some();
        (self.missing.iter().copied())
            .filter(|other| {
                *other == missing
                    || left_out(self.passed, other) == Some(at)
                        && (known
                            || self.meant(other).is_none()
                                && self.aggregate_output(other).is_none())
            })
            .collect()
    }

    /// The first step from `at` on that returns results of many events, not the events themselves.
    fn group_from(&self, at: usize) -> Option<usize> {
        (at..self.passed.len()).find(|&at| {
            let step = &self.passed[at];
            step.closes
                && !is_named(step, "table")
                && step
                    .call
                    .as_ref()
                    .is_none_or(|call| selector(call).is_none())
        })
    }

    /// Steps that each return one row, as one list of functions.
    fn one_step(&self, at: usize) -> Option<String> {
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
            None => (at, Some(self.call?)),
        };
        let steps = self.passed[from..].iter().filter(|step| step.closes);
        let mut starts = steps.clone().skip(1).map(|step| step.range.start);
        let next = starts.next().unwrap_or(self.range.start);
        let calls = steps.map(|step| step.call.as_ref()).chain(reader.map(Some));
        let calls: Vec<&Call> =
            (calls.map(|call| call.filter(|call| single(call)))).collect::<Option<_>>()?;
        let mut list: Vec<String> = vec![];
        let mut results = BTreeSet::new();
        for function in calls.iter().flat_map(|call| functions(call)) {
            // The functions of one list do not read each other's results.
            if reads_any(&function, &results) {
                return None;
            }
            if let Some((outputs, _)) = catalog::aggregate_value_outputs(&function) {
                results.extend(outputs);
            }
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
            // A step in between reads the result of the first one.
            let place = if self.adjacent(from, next) {
                String::new()
            } else {
                format!(" in place of {}", self.shown(from)?)
            };
            format!("in one step: write {form}{place}.")
        } else {
            "in one step, and give each result its own name with as=.".into()
        };
        Some(format!(
            "An aggregate passes on only its result. Put {all} {step}"
        ))
    }

    /// This step groups, and reads nothing of the one row that it gets.
    fn without_row(&self, at: usize, shown: &str) -> Option<String> {
        let reader = catalog::function(&self.call?.name).filter(|_| self.follows(at))?;
        let unread = (self.reads.iter()).all(|name| self.missing.contains(&name.as_str()));
        let start = format!("{} returns only its result. Leave it out", capital(shown));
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
        let function = unnamed_result(&functions, |name, input| {
            input == missing && !name.eq_ignore_ascii_case("count")
        })?;
        let output = result_name(function)?;
        let read = self.available.is_some_and(|names| names.contains(&output))
            && !self.reads.contains(&output);
        if !filter || !read {
            return self.renamed(at, function, missing).filter(|_| !filter);
        }
        Some(format!(
            "{} writes its result to {output}. To test the result, write {output}. To test {} of each event, put the filter before {}.",
            render_within(&Value::Call(function.clone()))?,
            field(missing),
            self.shown(at)?
        ))
    }

    /// How to read the result of `function`, one of the step at `at`, that this step reads as `name`.
    fn renamed(&self, at: usize, function: &Call, name: &str) -> Option<String> {
        // A step that reads the result as well means something else by the name.
        let output = result_name(function).filter(|output| !self.reads.contains(output))?;
        let shown = render_within(&Value::Call(function.clone()))?;
        if !(self.available).is_some_and(|names| names.contains(&output)) {
            return Some(lost_result(&shown, &output));
        }
        let result = format!("{shown} writes its result to {output}");
        let mut named = function.clone();
        named.args.push(Arg {
            name: Some("as".into()),
            value: element(name)?,
        });
        let later = self.query.get(self.passed[at].range.end..)?;
        if whole(later, &output).next().is_some()
            || result_name(&named).as_deref() != Some(name)
            || takes_parameters(self.query, [function])
        {
            return Some(format!("{result}, so write {output}."));
        }
        Some(format!(
            "{result}. To read it as {}, write {}.",
            field(name),
            named.render()
        ))
    }

    /// Whether the conditions on `missing` read nothing else than fields that the events have in
    /// front of the step at `at`, and the filter can go there.
    fn filters_earlier(&self, missing: &str, at: usize) -> bool {
        let step = &self.passed[at];
        let mut conditions = (self.conditions.iter())
            .filter(|reads| reads.contains(missing))
            .peekable();
        if conditions.peek().is_none() {
            return false;
        }
        // A step that chooses rows would choose others behind the filter.
        let chooses = (step.call.as_ref()).is_some_and(|call| {
            if is_named(step, "table") {
                validate::row_cap(call, Some(u64::MAX)).is_none_or(|limit| limit != u64::MAX)
            } else {
                !is_named(step, "select") && selector(call).is_some()
            }
        });
        // Behind a list of fields, the filter can also stay where it is.
        if chooses || !self.follows(at) && self.group_from(at).is_none() {
            return false;
        }
        let together = self.left_out_together(at, missing);
        conditions.all(|reads| {
            (reads.iter()).all(|name| step.keys.contains(name) || together.contains(&name.as_str()))
        })
    }

    /// How to keep `missing` where the step that left it out cannot be shown.
    fn general(&self, missing: &str) -> String {
        let name = field(missing);
        let lists = "To keep it, name it in each earlier select([...]) or table([...])";
        let groups = "of each earlier groupBy() or bucket()";
        let added = match self.usage(missing) {
            Use::Key => "it to the keys".into(),
            Use::Shown if missing != "@timestamp" => format!("collect({name}) to the functions"),
            Use::Each(functions) => {
                return format!(
                    "{lists}. groupBy() and bucket() do not pass on each value of it, so put {} in their functions.",
                    self.calculation(&functions)
                );
            }
            usage => match self.one_value(missing, &usage) {
                Some((function, Some(time))) => {
                    return format!(
                        "{lists}. groupBy() and bucket() do not pass it on, so add {function} to the functions {groups} and use {time} in the steps after it."
                    );
                }
                value => {
                    let function = value.map_or(format!("collect({name})"), |(value, _)| value);
                    format!("{function} to the functions")
                }
            },
        };
        format!("{lists}, and add {added} {groups}. A further key changes the groups.")
    }

    /// The function that gives one value of the field in each group, and the new name of a time.
    fn one_value(&self, name: &str, usage: &Use) -> Option<(String, Option<&'static str>)> {
        if name == "@timestamp" {
            let (function, names) = match usage {
                Use::Total("min") => ("min", ["first_time", "first_seen", "earliest_time"]),
                _ => ("max", ["last_time", "last_seen", "latest_time"]),
            };
            let output = self.free_name(names)?;
            return Some((format!("{function}(@timestamp, as={output})"), Some(output)));
        }
        let shown = field(name);
        Some(match usage {
            Use::Total(function) => (format!("{function}({shown}, as={shown})"), None),
            _ => (format!("selectLast([{}])", element(name)?.render()), None),
        })
    }

    /// The first of these names that the query does not have yet.
    fn free_name(&self, names: [&'static str; 3]) -> Option<&'static str> {
        (names.into_iter()).find(|name| whole(self.query, name).next().is_none())
    }

    /// The changes that carry `names` through the step at `at` and the later ones that leave
    /// fields out, with a note about them.
    fn keeps_through(&self, at: usize, names: &[(&str, Use)]) -> Option<(String, &'static str)> {
        let mut steps = (at..self.passed.len()).filter(|&at| self.passed[at].closes);
        let first = steps.next()?;
        let (mut form, note) = self.keeps(first, names)?;
        if let Some(later) = steps.next() {
            let second = self.keeps(later, names)?.0;
            // The rows of a group have no last event any more.
            let last = (names.iter()).any(|(_, usage)| matches!(usage, Use::One { .. }))
                && self.group_from(first) == Some(first)
                && self.group_from(later).is_some();
            if last
                || steps.next().is_some()
                || names.iter().any(|(name, _)| *name == "@timestamp")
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
    fn keeps(&self, at: usize, names: &[(&str, Use)]) -> Option<(String, &'static str)> {
        let call = self.written(at)?;
        let resolved = catalog::resolve(call)?;
        let args = &resolved.arguments;
        let shown = self.shown(at)?;
        let name = resolved.function.name;
        let fields: Vec<_> = names.iter().map(|(name, _)| *name).collect();
        let none = Value::Array(vec![]);
        let in_list = |argument: &str, list: Option<&Value>, shown: &str| {
            let list = extended(list.unwrap_or(&none), &fields)?;
            let argument = match argument {
                "fields" => String::new(),
                argument => format!("{argument}="),
            };
            Some((format!("write {argument}{list} in {shown}"), ""))
        };
        if let Some(argument) = list_argument(name) {
            return in_list(argument, args.get(argument).copied(), &shown);
        }
        // collect() writes one text, which is no key for a second grouping.
        let keys = names.iter().all(|(_, usage)| *usage == Use::Key);
        // The other functions beside a selector read more than its one event.
        if let Some((selector, argument)) =
            selector(call).filter(|_| !keys || functions(call).len() == 1)
        {
            let resolved = catalog::resolve(selector)?;
            let shown = format!("{}()", resolved.function.name);
            return in_list(argument, resolved.arguments.get(argument).copied(), &shown);
        }
        let follows = self.follows(at);
        if keys && let Some(argument) = key_argument(name) {
            let old = (args.get(argument).copied()).filter(|_| !by_event_time(call));
            let mut list = format!("field={}", extended(old.unwrap_or(&none), &fields)?);
            let chart = name == "timeChart";
            if chart || name == "bucket" && !args.contains_key("limit") {
                list += " and limit=500";
            }
            let form = if chart {
                format!("use bucket() with {list} in place of {shown}")
            } else {
                format!("write {list} in {shown}")
            };
            let note = if follows {
                " A further key changes the groups."
            } else {
                " A further key changes the groups, also for the steps in between."
            };
            return Some((form, note));
        }
        let one_row = validate::single_aggregate(&Value::Call(call.clone()));
        if keys && !one_row {
            return None;
        }
        let mut added = vec![];
        let mut last = vec![];
        let mut collected = vec![];
        let mut read = String::new();
        for (name, usage) in names {
            match usage {
                _ if *name == "@timestamp" => {
                    let (function, time) = self.one_value(name, usage)?;
                    added.push(function);
                    read = format!(" and read {}", time?);
                }
                Use::Total(_) => added.push(self.one_value(name, usage)?.0),
                Use::One { .. } => last.push(element(name)?),
                _ => collected.push(element(name)?),
            }
        }
        if !last.is_empty() {
            added.push(format!("selectLast({})", Value::Array(last).render()));
        }
        // The keys of a new grouping hold the values where nothing has to be calculated.
        let calculates = !added.is_empty();
        match collected.as_mut_slice() {
            [] => {}
            [only] => added.push(format!("collect({})", only.render())),
            _ => added.push(format!("collect({})", Value::Array(collected).render())),
        }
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
                // The limit of groupBy() does not choose the largest groups.
                let (other, order) = match name {
                    "top" => ("groupBy", ", and sort() after it,"),
                    _ => ("bucket", ""),
                };
                Some((
                    format!(
                        "use {other}() with {} among its functions{order} in place of {shown}{read}",
                        listed(&added)
                    ),
                    "",
                ))
            }
            _ if one_row => {
                let inner = args.get("function").filter(|_| name == "stats");
                let function = match inner {
                    Some(function) => render(function),
                    None => render(&Value::Call(call.clone())),
                };
                let mut reads = BTreeSet::new();
                assess::call_filter_fields(call, &mut reads);
                let read_again = fields.iter().any(|name| reads.contains(*name));
                let form = if calculates || read_again || !follows && !keys {
                    function_form(call, &added, &shown).filter(|_| !keys)?
                } else {
                    let keys: Vec<_> = (fields.iter())
                        .map(|name| element(name))
                        .collect::<Option<_>>()?;
                    format!(
                        "write groupBy({}, function={function}, limit=max) in place of {shown}",
                        Value::Array(keys).render()
                    )
                };
                let note = if keys && !follows {
                    " The steps in between then work on each group."
                } else {
                    ""
                };
                (form.len() <= MAX_FORM + 40).then(|| (format!("{form}{read}"), note))
            }
            _ => None,
        }
    }

    /// This step needs each value of a field, and no result of an earlier aggregate stands for them.
    fn too_late(&self, at: usize, name: &str, calculation: &[Value]) -> Option<String> {
        let group = self.group_from(at)?;
        let call = self.passed[group].call.as_ref()?;
        let shown = self.shown(group)?;
        let mut text = String::new();
        if group != at && !calculation.is_empty() {
            // A list in front of the aggregate has to pass the field on as well.
            let (form, _) = self.keeps(at, &[(name, Use::Shown)])?;
            text = format!("{}. ", capital(&form));
        }
        text += &format!(
            "{} does not pass on each value of {}.",
            capital(&shown),
            field(name)
        );
        if calculation.is_empty() {
            return Some(text);
        }
        let results = |functions: &[Value]| -> BTreeSet<String> {
            (functions
                .iter()
                .filter_map(catalog::aggregate_value_outputs))
            .flat_map(|(outputs, _)| outputs)
            .collect()
        };
        let own = results(&functions(call));
        let earlier = catalog::function(&call.name)?.name;
        if matches!(earlier, "groupBy" | "bucket" | "timeChart" | "session") {
            let named = if own.is_disjoint(&results(calculation)) {
                ""
            } else {
                " under a name of its own"
            };
            text += &format!(
                " For a result in each group, put {} in its functions{named}.",
                self.calculation(calculation)
            );
        }
        // Another function of this step can work on the groups.
        let missing = self.missing.iter().map(|name| (*name).to_owned());
        let missing = missing.collect();
        let events = |call| functions(call).iter().all(|own| reads_any(own, &missing));
        if self.follows(group) && own.is_disjoint(self.reads) && self.call.is_some_and(events) {
            text += &format!(" For a result over all events, leave {shown} out.");
        }
        Some(text)
    }

    /// `bucket()` followed by a step that wants the events with a rounded time.
    fn rounded_time(&self, at: usize, missing: &str) -> Option<String> {
        let step = &self.passed[at];
        let call = (step.call.as_ref()).filter(|_| is_named(step, "bucket") && self.follows(at))?;
        let mut times: Vec<_> = (self.reads.iter().map(String::as_str))
            .filter(|name| is_bucket_time(call, name))
            .collect();
        let rounds = if catalog::resolve(call)?.arguments.contains_key("field") {
            by_event_time(call) && !times.is_empty()
        } else {
            times.iter().any(|name| self.groups_by(name))
        };
        if !rounds || takes_parameters(self.query, [call]) || self.filters_earlier(missing, at) {
            return None;
        }
        let results: BTreeSet<_> = catalog::aggregate_value_outputs(&Value::Call(call.clone()))?
            .0
            .into_iter()
            .filter(|name| name != "@timestamp" && !is_bucket_time(call, name))
            .collect();
        let functions = self.on_events(call, &results)?;
        let own = output_name(call);
        let rest = self.query.get(self.range.end..)?;
        let later = (times.iter().chain(&["_bucket"])).any(|name| whole(rest, name).count() > 0);
        let (name, assignment) = self.rounded_event_time(call, own, later)?;
        let names: Vec<_> = (self.left_out_together(at, missing).into_iter())
            .filter(|name| !is_bucket_time(call, name))
            .map(field)
            .collect();
        let mut start = "bucket() is an aggregate and drops the other fields. ".to_owned();
        start += &match names.as_slice() {
            [] => "Write".into(),
            names => format!("To keep {}, write", listed(names)),
        };
        let reader = self.query.get(self.range.clone())?.trim();
        if functions.is_none()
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
        if let Some(functions) = functions {
            message += &format!(
                " In the next step, use function={}.",
                render_within(&functions)?
            );
        }
        Some(message)
    }

    /// The functions of this step where they read the events and no longer the results of
    /// `bucket`: a sum of counts is a count. The inner value is empty where nothing changes, and
    /// the outer one where a function needs the result of each group.
    fn on_events(&self, bucket: &Call, results: &BTreeSet<String>) -> Option<Option<Value>> {
        if results.is_disjoint(self.reads) {
            return Some(None);
        }
        // `unit` converts the results, and the events have the values as they are.
        if results.iter().any(|name| self.groups_by(name))
            || catalog::resolve(bucket)?.arguments.contains_key("unit")
            || takes_parameters(self.query, self.call)
        {
            return None;
        }
        let own = match functions_value(bucket) {
            Some(value) => value.items().to_vec(),
            None => vec![Value::Call(Call::new("count", vec![]))],
        };
        let rest = self.query.get(self.range.end..)?;
        let functions = functions_value(self.call?)?;
        let mut changed = functions.items().to_vec();
        for function in &mut changed {
            if !reads_any(function, results) {
                continue;
            }
            let Value::Call(outer) = &*function else {
                return None;
            };
            let resolved = catalog::resolve(outer)?;
            let input = catalog::static_field_name(resolved.arguments.get("field")?)?;
            let inner = own.iter().find_map(|value| {
                let call = match value {
                    Value::Call(call) => call.clone(),
                    Value::Word(name) => Call::new(name, vec![]),
                    _ => return None,
                };
                let (outputs, _) = catalog::aggregate_value_outputs(value)?;
                outputs.contains(input).then_some(call)
            })?;
            let arguments = catalog::resolve(&inner)?;
            match (resolved.function.name, arguments.function.name) {
                ("sum", "count") if !arguments.arguments.contains_key("distinct") => {}
                ("sum", "sum") | ("min", "min") | ("max", "max") => {}
                _ => return None,
            }
            // Another function can write the name that the changed one has on its own.
            let output = match output_name(outer) {
                Some(name) => Some(name.to_owned()),
                None => result_name(outer).filter(|name| {
                    functions.items().len() > 1 || whole(rest, name).next().is_some()
                }),
            };
            let mut call = inner;
            call.args.retain(|arg| arg.name.as_deref() != Some("as"));
            if let Some(name) = output.filter(|name| result_name(&call).as_ref() != Some(name)) {
                call.args.push(Arg {
                    name: Some("as".into()),
                    value: element(&name)?,
                });
            }
            *function = Value::Call(call);
        }
        Some(Some(match changed.as_slice() {
            [only] => only.clone(),
            _ => Value::Array(changed),
        }))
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
            // In a time zone, one hour can have the same text as the next.
            3_600_000 if !number && zone.is_none() => ("hour", Some("%F %H:00")),
            86_400_000 if !number => ("day", Some("%F")),
            // From six hours on, the groups begin at hours of the time zone.
            21_600_000.. if zone.is_some() => return None,
            _ => ("t", None),
        };
        let name = match own {
            Some(own) => own,
            None => self.free_name([usual, "t", "rounded_time"])?,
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
        let reader = self.call.and_then(|reader| catalog::function(&reader.name));
        Some(if reader.is_some_and(|spec| spec.name == name) {
            format!("the earlier {name}()")
        } else {
            format!("{name}()")
        })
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

/// The fixed width of a `bucket()`. `minSpan` can raise it.
fn bucket_millis(call: &Call) -> Option<u64> {
    if (call.args.iter()).any(|arg| arg.name.as_deref() == Some("minSpan")) {
        return None;
    }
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

/// Whether two names differ by one letter too many or by two neighbors that changed places.
fn misspelled(name: &str, other: &str) -> bool {
    let [name, other] = [name, other].map(|name| letters(name).chars().collect::<Vec<_>>());
    let digits = |name: &[char]| -> String { name.iter().filter(|c| c.is_ascii_digit()).collect() };
    let same = name.iter().zip(&other).take_while(|(a, b)| a == b).count();
    name.len().min(other.len()) >= 6
        && digits(&name) == digits(&other)
        && match (&name[same..], &other[same..]) {
            ([a, b, rest @ ..], [c, d, others @ ..]) if a == d && b == c => rest == others,
            ([_, rest @ ..], others) if rest == others => true,
            (rest, [_, others @ ..]) => rest == others,
            _ => false,
        }
}

/// The start of a sentence, unless this is the name of a function.
fn capital(text: &str) -> String {
    match text.split_once(' ') {
        Some((word @ ("the" | "write"), rest)) => {
            let first = word[..1].to_ascii_uppercase();
            format!("{first}{} {rest}", &word[1..])
        }
        _ => text.into(),
    }
}

/// What one function does with the field, if it reads it.
fn function_use(function: &Value, name: &str) -> Option<Use> {
    let reads = || reads_any(function, &BTreeSet::from([name.to_owned()]));
    let Value::Call(call) = function else {
        return reads().then_some(Use::One { number: true });
    };
    let resolved = catalog::resolve(call)?;
    let args = &resolved.arguments;
    let takes = |argument: &str| {
        (args.get(argument)).is_some_and(|value| catalog::fields(value).contains(name))
    };
    let texts = || {
        let format = args.get("format").and_then(|format| format.text());
        format.is_some_and(|text| text.matches('%').count() == text.matches("%s").count())
    };
    let name = resolved.function.name;
    Some(match name {
        own @ ("sum" | "min" | "max") if takes("field") => Use::Total(own),
        "top" if takes("sum") => Use::Total("sum"),
        "top" if takes("max") => Use::Total("max"),
        "avg" | "count" | "percentile" | "range" | "stdDev" if takes("field") => Use::Each(vec![]),
        "select" | "table" | "collect" | "selectLast" if takes("fields") && !takes("sortby") => {
            Use::Shown
        }
        "selectFromMax" | "selectFromMin" if takes("include") => Use::Shown,
        "rename" | "concat" if takes("field") => Use::Shown,
        "format" if takes("field") && texts() => Use::Shown,
        _ if reads() => Use::One {
            number: name.starts_with("math:")
                || matches!(
                    name,
                    "sort"
                        | "table"
                        | "test"
                        | "if"
                        | "eval"
                        | "round"
                        | "format"
                        | "formatTime"
                        | "formatDuration"
                        | "unit:convert"
                ),
        },
        _ => return None,
    })
}

/// Whether a function reads one of these fields.
fn reads_any(function: &Value, names: &BTreeSet<String>) -> bool {
    match function {
        Value::Call(call) => {
            let mut reads = BTreeSet::new();
            assess::call_filter_fields(call, &mut reads);
            !reads.is_disjoint(names)
        }
        other => {
            let text = other.render();
            names.iter().any(|name| whole(&text, name).next().is_some())
        }
    }
}

/// The one function whose result has no name of its own, for a name and an input that pass.
fn unnamed_result(functions: &[Value], passes: impl Fn(&str, &str) -> bool) -> Option<&Call> {
    let mut found = functions.iter().filter_map(|value| {
        let Value::Call(call) = value else {
            return None;
        };
        let resolved = catalog::resolve(call)?;
        let input = catalog::static_field_name(resolved.arguments.get("field")?)?;
        (resolved.function.effect == Effect::Aggregate
            && !resolved.arguments.contains_key("as")
            && resolved.function.argument_kind("as").is_some()
            && passes(&call.name, input))
        .then_some(call)
    });
    found.next().filter(|_| found.next().is_none())
}

fn lost_result(shown: &str, output: &str) -> String {
    format!("{shown} writes its result to {output}, but a later step leaves it out or renames it.")
}

/// The name that a function gives its one result.
fn result_name(call: &Call) -> Option<String> {
    let (outputs, _) = catalog::aggregate_value_outputs(&Value::Call(call.clone()))?;
    let mut outputs = outputs.into_iter();
    outputs.next().filter(|_| outputs.next().is_none())
}

/// The name that the call itself has in `as`.
fn output_name(call: &Call) -> Option<&str> {
    (call.args.iter())
        .find(|arg| arg.name.as_deref() == Some("as"))
        .and_then(|arg| catalog::static_field_name(&arg.value))
}

/// The step gives a result this name, but in a place where the platform does not read it. The
/// text is empty where no form is certain.
fn misplaced_name(query: &str, call: &Call, missing: &str, shown: &str) -> Option<String> {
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
        return Some(match render_own(query, &Value::Call(function)) {
            Some(form) => format!("To name the result, write function={form} in {shown}."),
            None => format!(
                "To name the result, move as={} into the function in {shown}.",
                field(missing)
            ),
        });
    }
    let function = functions.iter().find_map(|function| match function {
        Value::Call(function) if named(function) => Some(function),
        _ => None,
    })?;
    if lists.len() > 1 {
        return Some(match render_own(query, &Value::Array(functions)) {
            Some(form) => {
                format!("Put the functions in one list: write function={form} in {shown}.")
            }
            None => format!("Put the functions of {shown} in one list."),
        });
    }
    if takes_name(function) {
        return None;
    }
    let resolved = catalog::resolve(function)?;
    let kept = catalog::fields((resolved.arguments).get(list_argument(resolved.function.name)?)?);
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
        "select" | "table" | "selectLast" | "collect" => Some("fields"),
        "selectFromMax" | "selectFromMin" => Some("include"),
        "selfJoin" | "series" => Some("collect"),
        _ => None,
    }
}

/// The argument with the fields by which a function groups.
fn key_argument(name: &str) -> Option<&'static str> {
    match name {
        "groupBy" | "bucket" | "top" => Some("field"),
        "timeChart" => Some("series"),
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
    if name.contains('*') || name.contains("[]") {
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

/// The same for functions that take no parameter. The parser puts its default in its place.
fn render_own(query: &str, functions: &Value) -> Option<String> {
    let calls = functions.items().iter().filter_map(|value| match value {
        Value::Call(call) => Some(call),
        _ => None,
    });
    render_within(functions).filter(|_| !takes_parameters(query, calls))
}

pub(super) fn listed(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [only] => only.clone(),
        [names @ .., last] => format!("{} and {last}", names.join(", ")),
    }
}
