//! What the functions of one list write into their common row. A list such as
//! `groupBy(user, function=[count(), tail(1)])` combines rows from its functions.
//! Combinations with different values for a shared field lose their values.

use super::{
    ast::*,
    validate::{
        aggregates, contains_sequence, has_parameter, proven_absent, row_cap, several_rows,
    },
};
use crate::{assess, catalog};
use std::collections::{BTreeMap, BTreeSet};

type Problem = (&'static str, String);

/// What the query tells about the events that reach a list.
pub(super) struct Events<'a> {
    /// Whether they hold a field. `None` where nothing tells.
    pub(super) hold: &'a dyn Fn(&str) -> Option<bool>,
    /// How many there can be at most.
    pub(super) count: Option<u64>,
}

/// The functions of a list that do not fit beside each other: at most one problem that spoils the
/// result, else a note for each function that copies a name which another one computes.
pub(super) fn problems(call: &Call, events: &Events) -> Vec<Problem> {
    let Some(resolved) = checked(call) else {
        return vec![];
    };
    if resolved.function.name == "top" {
        return replaced_top_value(call, &resolved, events)
            .into_iter()
            .collect();
    }
    let Some(list) = List::new(&resolved) else {
        return vec![];
    };
    list.paired_rows(events)
        .or_else(|| list.two_events(events))
        .or_else(|| list.taken_key(events))
        .or_else(|| list.shared_name(events))
        .or_else(|| list.name_beside_an_event(events))
        .map_or_else(|| list.copied_names(), |problem| vec![problem])
}

/// Names that a function only copies beside other fields while another one computes them, as
/// `total` in `[collect([user, total]), count(as=total)]`. The list works without the copy.
pub(crate) fn optional_copies(call: &Call) -> BTreeSet<String> {
    checked(call)
        .and_then(|resolved| List::new(&resolved))
        .map(|list| list.optional)
        .unwrap_or_default()
}

/// Names that a list writes more than once with different values, its grouping keys included.
pub(crate) fn duplicate_outputs(call: &Call) -> BTreeSet<String> {
    let events = Events {
        hold: &|_| None,
        count: None,
    };
    checked(call)
        .and_then(|resolved| List::new(&resolved))
        .map(|list| &list.taken_keys(&events) | &list.shared_names(&events))
        .unwrap_or_default()
}

fn checked(call: &Call) -> Option<catalog::ResolvedCall<'_>> {
    catalog::resolve(call).filter(|resolved| {
        resolved.diagnostics.is_empty() && !call.args.iter().any(|arg| has_parameter(&arg.value))
    })
}

/// Where the value of an output comes from.
#[derive(Clone, PartialEq)]
enum Origin {
    /// This field of the events that the function chooses.
    Event(String),
    Constant(String),
    /// The function computes it. Equal texts give equal values.
    Computed(Option<String>),
}

/// The row of one function, followed from step to step.
#[derive(Clone, Default)]
struct Row {
    /// The outputs that the function names itself.
    named: BTreeMap<String, Origin>,
    /// Whether the row also has every other field of its event, except the `removed` ones.
    event: bool,
    removed: BTreeSet<String>,
    /// Which events the function chooses.
    choice: String,
    /// Fields of the events that the function tests, sorts by or computes with.
    needs: BTreeSet<String>,
}

impl Row {
    fn new(function: &Value) -> Self {
        let mut row = Self::default();
        if aggregates(function) {
            row.event = true;
            row.apply(function);
        }
        row
    }

    fn apply(&mut self, function: &Value) {
        match function {
            Value::Call(call) => self.call(call),
            Value::Word(name) => self.call(&Call::new(name, vec![])),
            Value::Query { pipeline, .. } => {
                for step in &pipeline.steps {
                    self.step(step);
                }
            }
            _ => self.keep(BTreeSet::new()),
        }
    }

    /// Where the value of `field` comes from at this point. `None` if the row lacks it.
    fn origin(&self, field: &str) -> Option<Origin> {
        self.named.get(field).cloned().or_else(|| {
            (self.event && !self.removed.contains(field)).then(|| Origin::Event(field.into()))
        })
    }

    /// The outputs that hold a value of the events, with the name of the field there.
    fn copies(&self) -> impl Iterator<Item = (&String, &String)> {
        self.named.iter().filter_map(|(name, origin)| match origin {
            Origin::Event(field) => Some((name, field)),
            Origin::Constant(_) | Origin::Computed(_) => None,
        })
    }

    fn need(&mut self, fields: BTreeSet<String>) {
        for name in fields {
            if let Some(Origin::Event(field)) = self.origin(&name) {
                self.needs.insert(field);
            }
        }
    }

    fn write(&mut self, name: String, origin: Origin) {
        self.removed.remove(&name);
        self.named.insert(name, origin);
    }

    /// Goes on with these fields alone.
    fn keep(&mut self, fields: BTreeSet<String>) {
        self.named = fields
            .into_iter()
            .filter_map(|name| Some((name.clone(), self.origin(&name)?)))
            .collect();
        self.event = false;
        self.removed.clear();
    }

    fn choose(&mut self, events: &str) {
        self.choice.push_str(events);
        self.choice.push_str(" | ");
    }

    fn step(&mut self, step: &Step) {
        match step.semantic().as_ref() {
            Step::Call(call) | Step::Filter(Filter::Call(call)) => self.call(call),
            Step::Filter(filter) => {
                let mut read = BTreeSet::new();
                assess::filter_fields(filter, &mut read);
                self.need(&read - &proven_absent(filter));
                self.choose(&filter.render());
                let mut captures = BTreeSet::new();
                catalog::filter_writes_for_aggregate(filter, &mut captures);
                for name in captures {
                    self.write(name, Origin::Computed(None));
                }
            }
            Step::Assign { field, value } => {
                if let Some(call) = catalog::aliased_call(field, value) {
                    return self.call(&call);
                }
                let mut read = BTreeSet::new();
                assess::expression_fields(value, &mut read);
                self.need(read);
                let origin = match value {
                    Value::Word(name) => self.origin(name).unwrap_or(Origin::Computed(None)),
                    Value::String(_) | Value::Number(_) | Value::Bool(_) => {
                        Origin::Constant(value.render())
                    }
                    _ => Origin::Computed(None),
                };
                self.write(field.clone(), origin);
            }
            Step::Case(branches) => self.branches(branches.iter(), step),
            Step::Match { field, arms } => {
                self.need(BTreeSet::from([field.clone()]));
                self.branches(arms.iter().map(|(_, branch)| branch), step);
            }
            Step::Link { .. } => {}
        }
    }

    fn branches<'a>(&mut self, branches: impl Iterator<Item = &'a Pipeline>, step: &Step) {
        let mut rows = vec![];
        let mut names = BTreeSet::new();
        for branch in branches {
            let mut row = self.clone();
            for step in &branch.steps {
                row.step(step);
            }
            names.extend(row.named.keys().chain(&row.removed).cloned());
            rows.push(row);
        }
        self.event = rows.iter().any(|row| row.event);
        self.named.clear();
        self.removed.clear();
        for name in names {
            let mut origins = rows.iter().filter_map(|row| row.origin(&name));
            let Some(first) = origins.next() else {
                self.removed.insert(name);
                continue;
            };
            let same = origins.all(|origin| origin == first);
            if !(same && self.event && first == Origin::Event(name.clone())) {
                let origin = if same { first } else { Origin::Computed(None) };
                self.named.insert(name, origin);
            }
        }
        for mut row in rows {
            self.needs.append(&mut row.needs);
        }
        self.choose(&step.render());
    }

    fn call(&mut self, call: &Call) {
        let Some(resolved) = catalog::resolve(call) else {
            return self.keep(BTreeSet::new());
        };
        let args = &resolved.arguments;
        let name = resolved.function.name;
        // The fields that the function only passes on.
        let passed = match name {
            "collect" | "selectLast" | "table" | "select" | "drop" => "fields",
            "selectFromMax" | "selectFromMin" => "include",
            "top" => "field",
            _ => "",
        };
        let listed = || {
            args.get(passed)
                .map(|v| catalog::fields(v))
                .unwrap_or_default()
        };
        let mut read = BTreeSet::new();
        for (argument, value) in &resolved.ordered {
            match resolved.function.argument_role(argument) {
                // top() has no result without its field.
                catalog::ArgumentRole::InputField if argument != passed || name == "top" => {
                    read.extend(catalog::fields(value));
                }
                catalog::ArgumentRole::Expression => assess::expression_fields(value, &mut read),
                _ => {}
            }
        }
        self.need(read);
        match name {
            "head" | "tail" | "sort" => self.choose(&self.chosen(call, &resolved)),
            "selectLast" | "selectFromMax" | "selectFromMin" | "collect" | "table" => {
                self.choose(&self.chosen(call, &resolved));
                self.keep(listed());
            }
            "select" => self.keep(listed()),
            "drop" => {
                let drops = catalog::Drops::new(args);
                self.named
                    .retain(|field, _| drops.takes(field) != Some(true));
                self.removed.extend(listed());
            }
            "rename" => {
                for (old, new) in catalog::rename_bindings(args) {
                    let origin = self.origin(old);
                    self.named.remove(old);
                    self.removed.insert(old.into());
                    if let Some(origin) = origin {
                        self.write(new.into(), origin);
                    }
                }
            }
            "top" => {
                self.choose(&call.render());
                self.keep(listed());
                for name in catalog::top_value_fields(args) {
                    self.write(name, Origin::Computed(None));
                }
            }
            _ => match grouping_keys(&resolved) {
                Some(keys) => self.nested(call, keys, &resolved),
                None => self.other(call, &resolved),
            },
        }
    }

    /// A function that has a list of functions of its own.
    fn nested(&mut self, call: &Call, keys: BTreeSet<String>, resolved: &catalog::ResolvedCall) {
        let mut result = self.clone();
        result.keep(keys);
        let own = match resolved.function.name {
            "bucket" | "timeChart" => Some("_bucket"),
            "session" => Some("_duration"),
            _ => None,
        };
        if let Some(name) = own {
            result.write(name.into(), Origin::Computed(None));
        }
        for function in list_functions(resolved) {
            let mut row = self.clone();
            row.apply(&function);
            result.needs.append(&mut row.needs);
            for (name, origin) in row.named {
                match result.named.get(&name) {
                    Some(known) if *known == origin => {}
                    Some(_) => result.write(name, Origin::Computed(None)),
                    None => result.write(name, origin),
                }
            }
            if row.event {
                result.event = true;
                result.removed = row.removed;
            }
        }
        result.choose(&call.render());
        *self = result;
    }

    fn other(&mut self, call: &Call, resolved: &catalog::ResolvedCall) {
        let spec = resolved.function;
        for (argument, value) in &resolved.ordered {
            if spec.argument_scope(argument) == catalog::ArgumentScope::Aggregate {
                for function in value.items() {
                    let mut row = self.clone();
                    row.apply(function);
                    self.needs.append(&mut row.needs);
                }
            }
        }
        if spec.effect == catalog::Effect::Aggregate {
            let mut plain = call.clone();
            plain.args.retain(|arg| arg.name.as_deref() != Some("as"));
            let computed = Origin::Computed(self.named.is_empty().then(|| plain.render()));
            let (outputs, retains) = catalog::aggregate_outputs(call).unwrap_or_default();
            let mut copied = match spec.name {
                "fieldstats" => catalog::fieldstats_group_fields(&resolved.arguments),
                _ => BTreeSet::new(),
            };
            copied.retain(|name| !catalog::FIELDSTATS_COLUMNS.contains(&name.as_str()));
            let copied: Vec<_> = copied
                .into_iter()
                .filter_map(|name| Some((name.clone(), self.origin(&name)?)))
                .collect();
            if retains {
                self.choose(&call.render());
            } else {
                self.keep(BTreeSet::new());
            }
            for name in outputs {
                self.write(name, computed.clone());
            }
            for (name, origin) in copied {
                self.write(name, origin);
            }
            return;
        }
        if spec.resolved_effect(&resolved.arguments) == catalog::Effect::Filter {
            self.choose(&call.render());
        }
        if let Some(writes) = catalog::output_writes(call) {
            for name in &writes.fields | &writes.required {
                self.write(name, Origin::Computed(None));
            }
        }
    }

    /// Which events a function hands on. Those that return the same single event, and those that
    /// collect the same events, get the same text.
    fn chosen(&self, call: &Call, resolved: &catalog::ResolvedCall) -> String {
        let args = &resolved.arguments;
        let text = |name: &str| match args.get(name)?.items() {
            [value] => value.string_value(),
            _ => None,
        };
        let one = row_cap(call, Some(200)) == Some(1);
        let sorted_by = |field: Option<String>| {
            let known = |name: &str| !args.contains_key(name) || text(name).is_some();
            let numbers = text("type").is_none_or(|kind| kind == "number");
            (one && numbers && ["type", "order", "reverse"].into_iter().all(known))
                .then_some(field)
                .flatten()
        };
        let time = || Some("@timestamp".to_owned());
        let field = match resolved.function.name {
            "selectLast" => time(),
            "head" | "tail" if one => time(),
            "selectFromMax" | "selectFromMin" => text("field"),
            "sort" => sorted_by(text("field")),
            "table" => sorted_by(match args.contains_key("sortby") {
                true => text("sortby"),
                false => time(),
            }),
            "collect" => {
                let mut options = call.clone();
                let fields = args.get("fields").copied();
                options.args.retain(|arg| Some(&arg.value) != fields);
                return options.render();
            }
            _ => None,
        };
        let highest = match resolved.function.name {
            "head" | "selectFromMin" => false,
            "sort" | "table" => match (text("order"), text("reverse")) {
                (Some(order), _) => !"ascending".starts_with(&order.to_ascii_lowercase()),
                (None, reverse) => reverse.is_none_or(|reverse| reverse == "true"),
            },
            _ => true,
        };
        match field.and_then(|field| self.origin(&field)) {
            Some(Origin::Event(field)) => {
                format!("{} {field}", if highest { "highest" } else { "lowest" })
            }
            _ => call.render(),
        }
    }
}

/// The grouping keys of a call that takes a list of functions, `None` for any other call.
fn grouping_keys(resolved: &catalog::ResolvedCall) -> Option<BTreeSet<String>> {
    let key = match resolved.function.name {
        "stats" | "session" => return Some(BTreeSet::new()),
        "groupBy" | "bucket" => "field",
        "timeChart" => "series",
        _ => return None,
    };
    let keys = resolved.arguments.get(key);
    Some(keys.map(|keys| catalog::fields(keys)).unwrap_or_default())
}

fn list_functions(resolved: &catalog::ResolvedCall) -> Vec<Value> {
    match resolved.arguments.get("function") {
        Some(functions) => functions.items().to_vec(),
        None => vec![Value::Word("count".into())],
    }
}

/// The functions of a list and what each of them writes.
struct List {
    caller: &'static str,
    keys: BTreeSet<String>,
    functions: Vec<(Value, Row)>,
    /// Names that a function only copies while another one computes them.
    optional: BTreeSet<String>,
    /// Fields that some function needs, or copies without such an excuse.
    expected: BTreeSet<String>,
    /// A sequence function has rules of its own beside other functions.
    sequence: bool,
}

impl List {
    fn new(resolved: &catalog::ResolvedCall) -> Option<Self> {
        let keys = grouping_keys(resolved)?;
        let functions: Vec<_> = list_functions(resolved)
            .into_iter()
            .map(|function| {
                let row = Row::new(&function);
                (function, row)
            })
            .collect();
        let rows = || functions.iter().map(|(_, row)| row);
        let computed: BTreeSet<_> = rows()
            .flat_map(|row| &row.named)
            .filter(|(_, origin)| !matches!(origin, Origin::Event(_)))
            .map(|(name, _)| name)
            .collect();
        let mut expected: BTreeSet<_> = rows().flat_map(|row| &row.needs).cloned().collect();
        let mut optional = BTreeSet::new();
        for row in rows() {
            let other_fields = row.copies().any(|(name, _)| !computed.contains(name));
            for (name, field) in row.copies() {
                if other_fields && name == field && computed.contains(name) {
                    optional.insert(name.clone());
                } else {
                    expected.insert(field.clone());
                }
            }
        }
        optional.retain(|name| !expected.contains(name) && !keys.contains(name));
        Some(Self {
            caller: resolved.function.name,
            sequence: functions
                .iter()
                .any(|(function, _)| contains_sequence(function)),
            keys,
            functions,
            optional,
            expected,
        })
    }

    /// Whether the function has a value for this output, as far as the query tells.
    fn exists(&self, origin: &Origin, events: &Events) -> bool {
        match origin {
            Origin::Event(field) => {
                (events.hold)(field).unwrap_or_else(|| self.expected.contains(field))
            }
            Origin::Constant(_) | Origin::Computed(_) => true,
        }
    }

    /// Whether two outputs hold the same value.
    fn equal(&self, one: (&Origin, &Row), other: (&Origin, &Row), events: &Events) -> bool {
        let same_choice = one.1.choice == other.1.choice;
        match (one.0, other.0) {
            (Origin::Event(field), Origin::Event(other)) => {
                field == other
                    && (same_choice || self.keys.contains(field) || events.count == Some(1))
            }
            (Origin::Constant(value), Origin::Constant(other)) => value == other,
            (Origin::Computed(Some(text)), Origin::Computed(Some(other))) => {
                same_choice && text == other
            }
            _ => false,
        }
    }

    fn paired_rows(&self, events: &Events) -> Option<Problem> {
        let mut several = self
            .functions
            .iter()
            .filter(|(function, _)| several_rows(function, &self.keys, events.count));
        let ((first, row), (second, other)) = (several.next()?, several.next()?);
        if self.sequence {
            return None;
        }
        let implicit_group_count = |function: &Value| {
            matches!(function, Value::Call(call) if catalog::resolve(call).is_some_and(|resolved|
                resolved.function.name == "groupBy" && !resolved.arguments.contains_key("function")))
        };
        let default_group_counts = implicit_group_count(first) && implicit_group_count(second);
        let shared: BTreeSet<_> = row
            .named
            .keys()
            .chain(other.named.keys())
            .filter_map(|name| {
                if default_group_counts && name == "_count" {
                    return None;
                }
                let one = row.origin(name)?;
                let two = other.origin(name)?;
                (self.exists(&one, events)
                    && self.exists(&two, events)
                    && !self.equal((&one, row), (&two, other), events))
                .then(|| name.clone())
            })
            .collect();
        let combinations = if row.event && other.event {
            "Rows with different values in shared event fields do not combine, so those rows are lost.".into()
        } else if !shared.is_empty() {
            format!(
                "Rows with different values for {} do not combine, so those rows are lost.",
                quoted(&shared)
            )
        } else {
            "The list returns every combination of their rows.".into()
        };
        let renamed = match shared.is_empty() {
            true => String::new(),
            false => format!(", with another name for {},", quoted(&shared)),
        };
        Some((
            "CQL_PAIRED_ROWS",
            format!(
                "{} and {} each return several rows. {combinations} Keep one of them here. Use collect() or limit=1{renamed} to get one row from the other, or run another search for it.",
                name(first),
                name(second)
            ),
        ))
    }

    fn two_events(&self, events: &Events) -> Option<Problem> {
        let mut whole = self.functions.iter().filter(|(_, row)| row.event);
        let (first, row) = whole.next()?;
        let (other, _) = whole.find(|(_, other)| other.choice != row.choice)?;
        if self.sequence || events.count == Some(1) {
            return None;
        }
        Some((
            "CQL_ALIAS_COLLISION",
            format!(
                "{} and {} each return every field of an event. {} Name the values, for example [{{selectFromMin(@timestamp, include=[value]) | first := rename(value)}}, {{selectFromMax(@timestamp, include=[value]) | last := rename(value)}}].",
                name(first),
                name(other),
                self.loss()
            ),
        ))
    }

    fn taken_keys(&self, events: &Events) -> BTreeSet<String> {
        self.functions
            .iter()
            .flat_map(|(_, row)| &row.named)
            .filter(|(name, origin)| {
                self.keys.contains(*name)
                    && !matches!(origin, Origin::Event(field) if field == *name)
                    && self.exists(origin, events)
            })
            .map(|(name, _)| name.clone())
            .collect()
    }

    fn taken_key(&self, events: &Events) -> Option<Problem> {
        let taken = self.taken_keys(events);
        (!taken.is_empty()).then(|| {
            (
                "CQL_ALIAS_COLLISION",
                format!(
                    "{}() groups by {} and an aggregate writes the same name, so the search fails or returns only the grouping keys. Give the output another name, for example function=count(as={}).",
                    self.caller,
                    quoted(&taken),
                    self.names(events).free("total")
                ),
            )
        })
    }

    fn shared_names(&self, events: &Events) -> BTreeSet<String> {
        let mut writers = BTreeMap::<&String, Vec<(&Origin, &Row)>>::new();
        for (_, row) in &self.functions {
            for (name, origin) in &row.named {
                if self.exists(origin, events) {
                    writers.entry(name).or_default().push((origin, row));
                }
            }
        }
        writers
            .into_iter()
            .filter(|(_, writers)| {
                writers[1..]
                    .iter()
                    .any(|writer| !self.equal(writers[0], *writer, events))
            })
            .map(|(name, _)| name.clone())
            .collect()
    }

    fn shared_name(&self, events: &Events) -> Option<Problem> {
        let shared = self.shared_names(events);
        (!shared.is_empty()).then(|| {
            (
                "CQL_ALIAS_COLLISION",
                format!(
                    "More than one aggregate of {}() writes {}. {} Give each output a distinct name.",
                    self.caller,
                    quoted(&shared),
                    self.loss()
                ),
            )
        })
    }

    fn name_beside_an_event(&self, events: &Events) -> Option<Problem> {
        if self.sequence {
            return None;
        }
        let mut names = self.names(events);
        let mut spoiled = BTreeSet::new();
        let mut forms = vec![];
        let mut whole = None;
        for (function, row) in &self.functions {
            let mut written = BTreeSet::new();
            for (name, origin) in &row.named {
                let beside = self.functions.iter().find(|(_, event)| {
                    !event.named.contains_key(name)
                        && event.origin(name).is_some_and(|other| {
                            self.exists(&other, events)
                                && !self.equal((origin, row), (&other, event), events)
                        })
                });
                if let Some((event, _)) = beside
                    && self.exists(origin, events)
                {
                    whole.get_or_insert(event);
                    written.insert(name.clone());
                }
            }
            if !written.is_empty() {
                forms.push(with_new_names(function, &written, &mut names));
                spoiled.extend(written);
            }
        }
        let whole = whole?;
        Some((
            "CQL_ALIAS_COLLISION",
            format!(
                "{} returns every field of its event, also {}. {} Write {} to keep both.",
                name(whole),
                quoted(&spoiled),
                self.loss(),
                forms.join(" and ")
            ),
        ))
    }

    /// `collect()` reads the events, so it cannot pass on what another function computes.
    fn copied_names(&self) -> Vec<Problem> {
        let copying = self.functions.iter().filter_map(|(function, row)| {
            let copied: BTreeSet<_> = row
                .copies()
                .map(|(name, _)| name.clone())
                .filter(|name| self.optional.contains(name))
                .collect();
            (!copied.is_empty()).then(|| (name(function), quoted(&copied)))
        });
        copying
            .map(|(copying, names)| {
                (
                    "CQL_COPIED_OUTPUT",
                    format!(
                        "{copying} reads the events and names {names}, which another function of this list computes. Remove {names} from {copying}. If the events hold a field with that name, the row comes back without values."
                    ),
                )
            })
            .collect()
    }

    fn loss(&self) -> String {
        let kept = match self.keys.is_empty() {
            true => "",
            false => " except its grouping keys",
        };
        format!("A row with two different values for one field comes back without values{kept}.")
    }

    fn names<'a>(&self, events: &'a Events<'a>) -> Names<'a> {
        let mut taken = &self.keys | &self.expected;
        for (_, row) in &self.functions {
            taken.extend(row.named.keys().cloned());
        }
        Names { taken, events }
    }
}

/// The names that a suggestion must not use again.
struct Names<'a> {
    taken: BTreeSet<String>,
    events: &'a Events<'a>,
}

impl Names<'_> {
    /// `wanted`, or the same name with a number.
    fn free(&mut self, wanted: &str) -> String {
        let mut name = wanted.to_owned();
        let mut number = 2;
        while self.taken.contains(&name) || (self.events.hold)(&name) == Some(true) {
            name = format!("{wanted}_{number}");
            number += 1;
        }
        self.taken.insert(name.clone());
        name
    }
}

/// `top(_count)` writes how often each value occurs over the value itself.
fn replaced_top_value(
    call: &Call,
    resolved: &catalog::ResolvedCall,
    events: &Events,
) -> Option<Problem> {
    let args = &resolved.arguments;
    let (measure, default, wanted) = if args.contains_key("sum") {
        ("sum", "_sum", "total")
    } else if args.contains_key("max") {
        ("highest value", "_max", "highest")
    } else {
        ("count", "_count", "total")
    };
    let output = args.get("as").and_then(|v| v.text()).unwrap_or(default);
    let fields = catalog::fields(args.get("field")?);
    // The highest value of the field itself is that value.
    let itself = args.get("max").and_then(|v| v.text()) == Some(output);
    if !fields.contains(output) || itself {
        return None;
    }
    let mut names = Names {
        taken: fields,
        events,
    };
    let mut named = call.clone();
    named.args.retain(|arg| arg.name.as_deref() != Some("as"));
    named.args.push(Arg {
        name: Some("as".into()),
        value: Value::Word(names.free(wanted)),
    });
    Some((
        "CQL_ALIAS_COLLISION",
        format!(
            "top() writes its {measure} to '{output}' and so replaces the values of that field. Write {} to keep both.",
            named.render()
        ),
    ))
}

fn name(function: &Value) -> String {
    match last_aggregate(function) {
        Some(call) => format!("{}()", call.name),
        None => function.render(),
    }
}

/// The aggregate that makes the rows of the function: the last one of a subquery.
fn last_aggregate(function: &Value) -> Option<Call> {
    match function {
        Value::Call(call) => Some(call.clone()),
        Value::Word(name) => Some(Call::new(name, vec![])),
        Value::Query { pipeline, .. } => pipeline.steps.iter().rev().find_map(|step| {
            let call = match step.semantic().as_ref() {
                Step::Call(call) => call.clone(),
                Step::Assign { field, value } => catalog::aliased_call(field, value)?,
                _ => return None,
            };
            aggregates(&Value::Call(call.clone())).then_some(call)
        }),
        _ => None,
    }
}

fn quoted(names: &BTreeSet<String>) -> String {
    names
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The function with other names for the outputs in `spoiled`.
fn with_new_names(function: &Value, spoiled: &BTreeSet<String>, names: &mut Names) -> String {
    let call = last_aggregate(function);
    let suffix = match call.as_ref().map_or("new", |call| call.name.as_str()) {
        "collect" => "all",
        "selectLast" => "last",
        "selectFromMax" => "at_max",
        "selectFromMin" => "at_min",
        other => other.rsplit(':').next().unwrap_or(other),
    }
    .to_owned();
    let wanted = |name: &str| format!("{}_{suffix}", name.trim_start_matches(['#', '@', '_']));
    // The only output of a function such as sum() takes its name from `as`.
    if let (Value::Call(_) | Value::Word(_), Some(mut call), Some(name)) =
        (function, call, spoiled.first())
        && spoiled.len() == 1
        && catalog::assigned_aggregate(&Value::Call(call.clone())).is_some()
        && catalog::aggregate_outputs(&call).is_some_and(|(outputs, _)| outputs == *spoiled)
    {
        let output = names.free(&match name.as_str() {
            "_count" | "_sum" => "total".into(),
            name => wanted(name),
        });
        call.args.retain(|arg| arg.name.as_deref() != Some("as"));
        call.args.push(Arg {
            name: Some("as".into()),
            value: Value::Word(field(&output)),
        });
        return call.render();
    }
    let steps = match function {
        Value::Query { pipeline, .. } => pipeline.render(),
        value => value.render(),
    };
    let renamed: Vec<_> = spoiled
        .iter()
        .map(|name| (field(name), names.free(&wanted(name))))
        .collect();
    match renamed.as_slice() {
        [(old, new)] if bare_field(new) => format!("{{{steps} | {new} := rename({old})}}"),
        pairs => format!(
            "{{{steps} | rename([{}])}}",
            pairs
                .iter()
                .map(|(old, new)| format!("[{old}, {}]", field(new)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}
