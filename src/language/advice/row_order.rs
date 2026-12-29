//! One step in place of a sort() and the later steps that order or cut its rows again.

use super::super::ast::{Arg, Call, Step, Value};
use super::super::validate::{
    default_row_cap, display_only, leaves_value, passes_order_through, row_cap,
    sequence_calculation,
};
use super::{literal_call, opposite_order, ordered_rows, ready};
use crate::catalog;

/// A step that sets an order. Sorts that follow each other directly count as one.
pub(in crate::language) struct RowOrder<'a> {
    calls: Vec<&'a Call>,
    name: &'static str,
    /// The place of the last step.
    last: usize,
}

impl<'a> RowOrder<'a> {
    /// The ordering that the step at `index` belongs to.
    pub fn around(steps: &'a [Step], index: usize) -> Option<Self> {
        let mut last = index;
        while unlimited_sort(steps, last).is_some()
            && named(steps, last + 1).is_some_and(|(_, name)| name == "sort")
        {
            last += 1;
        }
        Self::until(steps, last)
    }

    /// The ordering that ends with the step at `last`.
    pub fn until(steps: &'a [Step], last: usize) -> Option<Self> {
        let (call, name) = named(steps, last)?;
        let mut calls = vec![call];
        if name == "sort" {
            let before = (0..last).rev().map_while(|at| unlimited_sort(steps, at));
            calls.extend(before);
            calls.reverse();
        }
        Some(Self { calls, name, last })
    }

    pub fn several(&self) -> bool {
        self.calls.len() > 1
    }

    pub fn calls(&self) -> impl Iterator<Item = &'a Call> {
        self.calls.iter().copied()
    }

    /// One call with the order of all the steps.
    pub fn merged(&self) -> Option<Call> {
        match self.calls.as_slice() {
            [call] => Some((*call).clone()),
            sorts => one_sort(sorts),
        }
    }

    /// The steps in the words of a message.
    fn shown(&self) -> String {
        match self.calls.len() {
            1 => format!("{}()", self.name),
            2 => "both sorts".into(),
            _ => "the sorts".into(),
        }
    }

    /// The start of a sentence that tells what to write.
    fn write(&self) -> &'static str {
        match self.calls.len() {
            1 => "Write",
            2 => "The second sort keeps the order of the first among equal values, so write",
            _ => "Each sort keeps the order of the one before it among equal values, so write",
        }
    }

    /// The sentence for `call`, which has the order and the rows that the step `kind` asks for.
    fn replaced(&self, call: &str, kind: &str, between: &[Step]) -> String {
        let (write, sorts) = (self.write(), self.shown());
        let place = if between.is_empty() {
            format!("{sorts} and {kind}()")
        } else {
            format!("{sorts} and leave {kind}() out")
        };
        format!("{write} {call} in place of {place}{}.", last_rows(kind))
    }

    /// What to write for sorts whose result is not cut again.
    fn alone(&self, query: &str) -> Option<String> {
        if !self.several() || takes_parameters(query, self.calls()) {
            return None;
        }
        let merged = self.merged()?;
        let limit = row_cap(self.calls.last()?, Some(u64::MAX))?;
        let call = ordered_rows(&merged, &merged, "head", limit, |_| true)?;
        Some(format!(
            "{} {call} in place of {}.",
            self.write(),
            self.shown()
        ))
    }

    /// What to write where a later step orders or cuts the rows again.
    pub fn one_step(&self, steps: &[Step], query: &str) -> Option<String> {
        let Some((at, consumer, kind)) = self.later(steps) else {
            return self.alone(query);
        };
        let between = &steps[self.last + 1..at];
        let own_limit = row_cap(self.calls.last()?, Some(u64::MAX))?;
        let limited = own_limit != u64::MAX;
        let keeps_rows = between.iter().all(display_only);
        if between.iter().any(sequence_calculation)
            || limited && (kind == "tail" || !keeps_rows)
            || !keeps_rows && self.name != "sort"
        {
            return None;
        }
        let (rows, cut) = asked_rows(steps, at)?;
        let limit = rows.min(own_limit);
        let merged = self.merged()?;
        // The value of a parameter can change, so a limit from one has no form.
        if takes_parameters(query, [consumer].into_iter().chain(cut)) {
            return None;
        }
        if takes_parameters(query, self.calls()) {
            return self.limit_only(kind, limit, keeps_rows);
        }
        if keeps_rows && kind != "table" {
            let form = if kind == "tail" { "last" } else { kind };
            return match ordered_rows(&merged, consumer, form, limit, |_| true) {
                Some(call) => Some(self.replaced(&call, kind, between)),
                None => self.limit_only(kind, limit, keeps_rows),
            };
        }
        let (write, sorts) = (self.write(), self.shown());
        let (joint, later, end) = match cut {
            Some(_) => (",", "table() and head()".into(), ","),
            None => (" and", format!("{kind}()"), ""),
        };
        let resolved = catalog::resolve(&merged)?;
        let keys = match resolved.arguments.get("field") {
            Some(keys) => catalog::static_field_list(keys)?,
            None => vec!["_count"],
        };
        let kept = (keys.into_iter()).all(|key| between.iter().all(|step| leaves_value(step, key)));
        if kept && let Some(call) = ordered_rows(&merged, consumer, kind, limit, |_| true) {
            if !between.is_empty() {
                let rows = last_rows(kind);
                return Some(format!(
                    "{write} {call} in place of {later}{end} and leave {sorts} out{rows}."
                ));
            }
            let write = if self.several() {
                write
            } else {
                "table() has its own order, so write"
            };
            return Some(format!(
                "{write} {call} in place of {sorts}{joint} {later}."
            ));
        }
        if kind == "table" && keeps_rows {
            let call = ordered_rows(&merged, consumer, "head", limit, |_| true)?;
            let table = literal_call(consumer)?;
            let columns = (*table.arguments.get("fields")?).clone();
            let select = Call::new("select", vec![unnamed(columns)]).render();
            return ready(&select).then(|| {
                format!("{write} {call} in place of {sorts} and {select} in place of {later}.")
            });
        }
        None
    }

    /// The later step that orders or cuts the rows of this one, as long as they are the same rows.
    fn later<'s>(&self, steps: &'s [Step]) -> Option<(usize, &'s Call, &'static str)> {
        for at in self.last + 1..steps.len() {
            if let Some((call, name)) = named(steps, at)
                && matches!(name, "head" | "tail" | "table")
            {
                let applies = match name {
                    "tail" => self.name != "top",
                    "table" => {
                        self.name == "sort"
                            && !catalog::resolve(call)?.arguments.contains_key("sortby")
                    }
                    _ => true,
                };
                return applies.then_some((at, call, name));
            }
            if !passes_order_through(&steps[at]) {
                return None;
            }
        }
        None
    }

    /// The same where the call cannot be shown.
    fn limit_only(&self, kind: &str, limit: u64, keeps_rows: bool) -> Option<String> {
        let name = self.name;
        let limit = match limit {
            u64::MAX => "max".into(),
            limit => limit.to_string(),
        };
        (kind == "head"
            && keeps_rows
            && !self.several()
            && ready(&format!("{name}([a], limit={limit})")))
        .then(|| format!("Set limit={limit} in {name}() and leave head() out."))
    }
}

/// The rows that the step at `at` asks for, together with a head() directly after a table().
pub(in crate::language) fn asked_rows(steps: &[Step], at: usize) -> Option<(u64, Option<&Call>)> {
    let (call, kind) = named(steps, at)?;
    let cut = named(steps, at + 1)
        .filter(|(_, next)| kind == "table" && *next == "head")
        .map(|(head, _)| head);
    let rows = match cut {
        Some(head) => row_cap(call, Some(u64::MAX))?.min(row_cap(head, default_row_cap("head"))?),
        None => row_cap(call, default_row_cap(kind))?,
    };
    Some((rows, cut))
}

fn last_rows(kind: &str) -> &'static str {
    match kind {
        "tail" => ", for the last rows of that order",
        _ => "",
    }
}

/// The parser can substitute a parameter's default into a parsed call.
pub(in crate::language) fn takes_parameters<'c>(
    query: &str,
    calls: impl IntoIterator<Item = &'c Call>,
) -> bool {
    calls.into_iter().any(|call| {
        query
            .get(call.start..call.end)
            .is_none_or(crate::app::takes_parameters)
    })
}

fn named(steps: &[Step], at: usize) -> Option<(&Call, &'static str)> {
    match steps.get(at)? {
        Step::Call(call) => Some((call, catalog::function(&call.name)?.name)),
        _ => None,
    }
}

/// A sort that keeps all of its rows, or keeps 200 only because it names no limit.
fn unlimited_sort(steps: &[Step], at: usize) -> Option<&Call> {
    named(steps, at)
        .filter(|(call, name)| *name == "sort" && row_cap(call, Some(u64::MAX)) == Some(u64::MAX))
        .map(|(call, _)| call)
}

fn unnamed(value: Value) -> Arg {
    Arg { name: None, value }
}

/// One sort for sorts that follow each other directly. Each one keeps the order of the one before
/// it among equal values, so the keys of the last one come first.
fn one_sort(sorts: &[&Call]) -> Option<Call> {
    let mut keys: Vec<[Value; 3]> = vec![];
    let mut typed = false;
    for sort in sorts.iter().rev() {
        let resolved = literal_call(sort)?;
        let args = &resolved.arguments;
        if args.contains_key("reverse") {
            return None;
        }
        typed |= args.contains_key("type");
        let word = |text: &str| Value::Word(text.into());
        let field = args
            .get("field")
            .map_or(word("_count"), |key| (*key).clone());
        let order = args
            .get("order")
            .map_or(word("desc"), |order| (*order).clone());
        // Written as asc or desc.
        let order = opposite_order(&opposite_order(&order)?)?;
        let kind = args
            .get("type")
            .map_or(word("number"), |kind| (*kind).clone());
        for (at, key) in field.items().iter().enumerate() {
            let own = |values: &Value| match values.items() {
                [value] => Some(value.clone()),
                values => values.get(at).cloned(),
            };
            let name = catalog::static_field_name(key)?;
            let kind = own(&kind)?;
            match (keys.iter()).find(|[known, ..]| catalog::static_field_name(known) == Some(name))
            {
                // Texts of the same number can differ, such as 1 and 01.
                Some([.., known]) if known.text() != kind.text() => return None,
                Some(_) => {}
                None => keys.push([key.clone(), own(&order)?, kind]),
            }
        }
    }
    let column = |at: usize| {
        let values: Vec<_> = keys.iter().map(|key| key[at].clone()).collect();
        match values.as_slice() {
            [first, rest @ ..]
                if at > 0 && rest.iter().all(|value| value.text() == first.text()) =>
            {
                first.clone()
            }
            [only] => only.clone(),
            _ => Value::Array(values),
        }
    };
    let argument = |name: &str, value| Arg {
        name: Some(name.into()),
        value,
    };
    let mut args = vec![unnamed(column(0)), argument("order", column(1))];
    if typed {
        args.push(argument("type", column(2)));
    }
    Some(Call::new("sort", args))
}
