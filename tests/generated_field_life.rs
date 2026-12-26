//! Two rules for `CQL_DROPPED_FIELD`, tried on generated queries. Every run uses the same inputs;
//! `PROPTEST_CASES` and `PROPTEST_RNG_SEED` give more or other ones.
//!
//! The expected answer comes from running the steps on events that start with every field. Values do
//! not matter: a filter lets an event pass, and an event can take any clause of a `case`. Where the
//! public documentation does not say what a step does without a field that it reads, neither rule
//! speaks: `surely` holds the events with only the fields that they certainly can have, `perhaps`
//! also with those that nobody can rule out.
//!
//! Left out, because the documentation does not say which fields they need or remove: `head`, `tail`,
//! `bucket` and `timeChart`, an array and its elements by one name (`drop([x])` and `x[0]`), and a
//! `rename` of several fields that share a name. So is `NOT a=*`, after which no event has the field.
use cqlmatic::{app, contracts::*};
use proptest::{collection::vec, option::weighted, prelude::*, sample::*, test_runner::*};
use serde_json::{from_value, json};
use std::{cell::Cell, collections::*, fmt::Debug};

type Name = &'static str;
type Fields = BTreeSet<Name>;

/// Names that a query can use anywhere. The first four are not array elements.
const NAMES: [Name; 6] = ["a", "ab", "b", "c", "x[0]", "x[1]"];
/// Fields that some functions read or write by themselves.
const OTHERS: Name = "x[2] _count _max _lower _length @rawstring";

/// Steps that keep the other fields. They read {a} and {b}, and write those in the second column.
/// {p} is not an array element.
const SIMPLE: [[Name; 2]; 25] = [
    ["{a}=x", ""],
    ["NOT {a}=x", ""],
    ["{a}=x or {b}=y", ""],
    ["test({a} > 1)", ""],
    ["test({a} == {b})", ""],
    ["in({a}, values=[x, y])", ""],
    ["regex(\"^x\", field={a})", ""],
    ["{n} := 1", "{n}"],
    ["{n} := {a}", "{n}"],
    ["{n} := {a} + 1", "{n}"],
    ["{n} := upper({a})", "{n}"],
    ["{n} := getField({a})", "{n}"],
    ["{n} := getField(\"{a}\")", "{n}"],
    ["eval({p}={a}+{b})", "{p}"],
    ["format(\"%s %s\", field=[{a}, {b}], as={n})", "{n}"],
    ["concat([{a}, {b}], as={n})", "{n}"],
    ["replace(\"a\", with=\"b\", field={a}, as={n})", "{n}"],
    ["replace(\"a\", with=\"b\", field={a})", "{a}"],
    ["lower({a})", "_lower"],
    ["upper({a}, as={n})", "{n}"],
    ["length({a})", "_length"],
    ["regex(\"(?<{p}>x)\", field={a})", "{p}"],
    ["{a}=/(?<{p}>x)/", "{p}"],
    ["splitString({a}, by=\"-\", as=x)", "x[0] x[1] x[2]"],
    // It is for events without the field, so it does not need the field.
    ["default(field={n}, value=\"none\")", "{n}"],
];

/// What a step does with the fields of an event, apart from reading them.
#[derive(Clone, Debug)]
enum Does {
    /// Writes these fields, from those that the step reads.
    Write(Vec<Name>),
    /// Leaves only these fields. A star stands for any text.
    Keep(Vec<Name>),
    Drop(Vec<Name>),
    Rename(Vec<[Name; 2]>),
    /// Makes rows of these keys, and of outputs that need a field or none.
    Group(Vec<Name>, Vec<(Option<Name>, Name)>),
    /// Makes a field of every key in a text.
    Parse,
    /// Sends each event through the first clause that takes it.
    Case(Vec<Vec<Step>>),
}
use Does::*;

#[derive(Clone, Debug)]
struct Step {
    text: String,
    reads: Vec<Name>,
    does: Does,
}

fn step(text: impl Into<String>, reads: &[Name], does: Does) -> Step {
    let (text, reads) = (text.into(), reads.to_vec());
    Step { text, reads, does }
}

fn matches(pattern: Name, name: Name) -> bool {
    let start = pattern.strip_suffix('*');
    start.map_or(pattern == name, |x| name.starts_with(x))
}

fn every_field() -> Fields {
    NAMES.into_iter().chain(OTHERS.split(' ')).collect()
}

/// What becomes of an event. `sure` leaves out the fields that are not certain.
fn apply(Step { reads, does, .. }: &Step, mut event: Fields, sure: bool) -> Option<Fields> {
    let complete = !sure || reads.iter().all(|x| event.contains(x));
    match does {
        Write(names) if complete => event.extend(names),
        Keep(names) => event.retain(|x| names.iter().any(|name| matches(name, x))),
        // Whether `drop` knows a star is not documented.
        Drop(names) => event.retain(|x| {
            let gone = |name: &Name| name == x || sure && matches(name, x);
            !names.iter().any(gone)
        }),
        Rename(pairs) => {
            for [old, new] in pairs {
                let found = event.remove(old);
                event.remove(new);
                event.extend((found || !sure).then_some(new));
            }
        }
        // An event without one of the keys is in no group.
        Group(keys, outputs) if !sure || keys.iter().all(|x| event.contains(x)) => {
            let found = |x: &Option<Name>| !sure || x.is_none_or(|x| event.contains(x));
            let outputs = outputs.iter().filter(|x| found(&x.0)).map(|x| x.1);
            event = keys.iter().copied().chain(outputs).collect();
        }
        Group(..) => return None,
        Parse if !sure => event = every_field(),
        Parse if complete => event.extend(&NAMES[..4]),
        Write(_) | Parse => {}
        Case(_) => unreachable!("`run` takes its clauses"),
    }
    Some(event)
}

/// The different events between two steps, each with the names of its fields: first with those that
/// it certainly can have, then with those that it perhaps has.
type Events = [BTreeSet<Fields>; 2];

/// A step reads a field: whether an event certainly can have it there, whether one perhaps has it,
/// and whether an event was without it before.
struct Read {
    field: Name,
    surely: bool,
    perhaps: bool,
    lost: bool,
}

/// Runs the steps on these events. It notes what they read, and the fields that an event lost.
fn run(steps: &[Step], mut events: Events, reads: &mut Vec<Read>, lost: &mut Fields) -> Events {
    for step in steps {
        // Whether a step that keeps a field reads it is open.
        let kept = match &step.does {
            Keep(names) => &names[..],
            _ => &[],
        };
        let named = step.reads.iter().map(|x| (x, false));
        for (field, open) in named.chain(kept.iter().map(|x| (x, true))) {
            let [surely, perhaps] = [0, 1].map(|i| events[i].iter().any(|x| x.contains(field)));
            reads.push(Read {
                field,
                surely,
                perhaps: perhaps || open,
                lost: lost.contains(field) && !open,
            });
        }
        events = if let Case(clauses) = &step.does {
            let ends = clauses.iter().map(|x| run(x, events.clone(), reads, lost));
            let ends: Vec<_> = ends.collect();
            [0, 1].map(|i| ends.iter().flat_map(|x| x[i].clone()).collect())
        } else {
            [0, 1].map(|i| {
                let events = events[i].iter().cloned();
                events.filter_map(|x| apply(step, x, i == 0)).collect()
            })
        };
        for event in &events[0] {
            lost.extend(every_field().difference(event));
        }
    }
    events
}

fn name() -> impl Strategy<Value = Name> {
    select(&NAMES[..])
}

fn simple() -> impl Strategy<Value = Step> {
    let names = (name(), name(), name(), select(&NAMES[..4]));
    (select(&SIMPLE[..]), names).prop_map(|([text, writes], (a, b, n, p))| {
        let names = [("{a}", a), ("{b}", b), ("{n}", n), ("{p}", p)];
        let fill = |text: String, (mark, name): (_, Name)| text.replace(mark, name);
        let reads = names[..2].iter().filter(|x| text.contains(x.0));
        let reads: Vec<_> = reads.map(|x| x.1).collect();
        let name = |x| names.iter().find(|y| y.0 == x).map_or(x, |y| y.1);
        let writes = writes.split_whitespace().map(name).collect();
        let text = names.into_iter().fold(text.to_string(), fill);
        step(text, &reads, Write(writes))
    })
}

/// A list of names. One with a star needs quotes.
fn list(names: &[Name]) -> String {
    names.join(", ").replace("a*", "\"a*\"")
}

fn removes() -> impl Strategy<Value = Step> {
    let more = select(&["a*", "_count", "@rawstring"][..]);
    let names = (subsequence(NAMES.to_vec(), 1..=3), weighted(0.5, more));
    let names = names.prop_map(|(names, more)| names.into_iter().chain(more).collect::<Vec<_>>());
    let four = Just(NAMES.to_vec()).prop_shuffle();
    (0..7, names, four).prop_map(|(kind, names, four)| {
        let [a, b, c, d] = [0, 1, 2, 3].map(|i| four[i]);
        let pairs = format!("rename([[{a}, {b}], [{c}, {d}]])");
        match kind {
            0..3 => step(format!("drop([{}])", list(&names)), &[], Drop(names)),
            3..5 => step(format!("select([{}])", list(&names)), &[], Keep(names)),
            5 => step(format!("rename({a}, as={b})"), &[a], Rename(vec![[a, b]])),
            _ => step(pairs, &[a, c], Rename(vec![[a, b], [c, d]])),
        }
    })
}

fn parses() -> impl Strategy<Value = Step> {
    let steps = [
        ("kvParse()", Parse),
        ("parseJson()", Parse),
        ("regex(\"(?<b>x)\")", Write(vec!["b"])),
    ];
    select(steps.to_vec()).prop_map(|(text, does)| step(text, &["@rawstring"], does))
}

/// A step that can stand in a clause as well.
fn plain() -> impl Strategy<Value = Step> {
    let two = (Just(NAMES[..4].to_vec()).prop_shuffle(), name()).prop_map(|(names, a)| {
        let (p, q) = (names[0], names[1]);
        // The assignments are made from left to right.
        let parts = [(a, p), (p, q)].map(|(from, to)| step("", &[from], Write(vec![to])));
        let text = format!("eval({p}={a}+1, {q}={p}*2)");
        step(text, &[], Case(vec![parts.to_vec()]))
    });
    prop_oneof![10 => simple(), 6 => removes(), 1 => two, 3 => parses()]
}

fn joined(steps: &[Step]) -> String {
    let texts: Vec<_> = steps.iter().map(|x| &*x.text).collect();
    texts.join(" | ")
}

/// A `case` or a `match`, with a clause for the other events or without.
fn conditional() -> impl Strategy<Value = Step> {
    // A parser can bring back what its clause has removed.
    let back = || (removes(), parses()).prop_map(|(x, y)| vec![x, y]);
    let steps = || prop_oneof![3 => vec(plain(), 0..=2), 1 => back()];
    let clauses = vec((name().prop_map(Some), steps()), 1..=2);
    (weighted(0.3, name()), clauses, weighted(0.6, steps())).prop_map(|(subject, some, rest)| {
        let (mut texts, mut clauses) = (vec![], vec![]);
        let rest = rest.map(|steps| (None, steps));
        for (i, (field, mut steps)) in some.into_iter().chain(rest).enumerate() {
            let value = field.map_or("*".to_string(), |_| format!("v{i}"));
            if subject.is_none() {
                let guard = field.map_or(value.clone(), |x| format!("{x}={value}"));
                steps.insert(0, step(guard, field.as_slice(), Write(vec![])));
                texts.push(joined(&steps));
            } else if steps.is_empty() {
                texts.push(format!("{value} => *"));
            } else {
                texts.push(format!("{value} => {}", joined(&steps)));
            }
            clauses.push(steps);
        }
        let head = subject.map_or("case".into(), |x| format!("{x} match"));
        let text = format!("{head} {{ {} }}", texts.join("; "));
        step(text, subject.as_slice(), Case(clauses))
    })
}

/// A step that leaves only its keys and outputs, or a sort.
fn aggregate() -> impl Strategy<Value = Step> {
    let functions = (
        [name(), name(), name(), name()],
        subsequence(vec![0, 1, 2, 3], 0..=4),
    );
    let by = subsequence(NAMES.to_vec(), 1..=2);
    (0..8, by, functions).prop_map(|(kind, by, ([c, d, e, n], some))| {
        let (mut texts, mut outputs) = (vec![], vec![]);
        for i in some {
            let (text, input, output) = match i {
                0 => ("count()".to_string(), None, "_count"),
                1 => (format!("max({c})"), Some(c), "_max"),
                2 => (format!("collect([{d}])"), Some(d), d),
                _ => (format!("count({e}, as={n})"), Some(e), n),
            };
            // Two columns of one name are a mistake of their own.
            if !by.contains(&output) && outputs.iter().all(|x: &(_, Name)| x.1 != output) {
                texts.push(text);
                outputs.push((input, output));
            }
        }
        let (keys, functions) = (by.join(", "), texts.join(", "));
        let count = vec![(None, "_count")];
        let inputs: Vec<_> = outputs.iter().filter_map(|x| x.0).collect();
        let (text, reads, does) = match kind {
            0 => ("sort()".into(), vec!["_count"], Write(vec![])),
            1 => (format!("sort([{keys}], limit=5)"), by, Write(vec![])),
            2 => (format!("table([{keys}])"), vec![], Keep(by)),
            3 => (format!("top([{keys}])"), by.clone(), Group(by, count)),
            4 if texts.is_empty() => ("count()".into(), vec![], Group(vec![], count)),
            4 => (
                format!("stats([{functions}])"),
                inputs,
                Group(vec![], outputs),
            ),
            _ => {
                let text = format!("groupBy([{keys}], function=[{functions}])");
                (text, [&by[..], &inputs].concat(), Group(by, outputs))
            }
        };
        step(text, &reads, does)
    })
}

/// Queries that begin with a step after which fields can be missing, and end with one that reads
/// some fields.
fn queries() -> impl Strategy<Value = Vec<Step>> {
    let first = prop_oneof![3 => removes(), 1 => aggregate(), 1 => conditional()];
    let next = prop_oneof![6 => plain(), 2 => aggregate(), 3 => conditional()];
    let every: Vec<_> = every_field().into_iter().collect();
    let last = subsequence(every, 1..=6)
        .prop_map(|names| step(format!("{}=x", names.join("=x or ")), &names, Write(vec![])));
    (first, vec(next, 0..=3), last)
        .prop_map(|(first, next, last)| [vec![first], next, vec![last]].concat())
}

/// The query, what its steps read, and the fields that `check` reports as dropped.
fn answers(steps: &[Step]) -> (String, Vec<Read>, BTreeSet<String>) {
    let query = joined(steps);
    let events = [(); 2].map(|_| BTreeSet::from([every_field()]));
    let mut reads = vec![];
    run(steps, events, &mut reads, &mut Fields::new());
    let request = json!({"schema_version": 1, "query": query});
    let result = app::check(from_value(request).unwrap(), None);
    let found = &result.diagnostics;
    assert_eq!(
        result.validation.status,
        Acceptance::Accepted,
        "{query}\n{found:#?}"
    );
    let dropped = found.iter().filter(|x| x.code == "CQL_DROPPED_FIELD");
    // "'a' is not available here", "kvParse() reads a by default" or "sorts by a, which is not".
    let field = |x: &Diagnostic| {
        let after = |words| Some(x.message.split_once(words)?.1.split([' ', ',']).next()?);
        let quoted = x.message.split('\'').nth(1);
        let name = quoted.or_else(|| after(" reads ").or_else(|| after(" sorts by ")));
        name.unwrap().to_string()
    };
    (query, reads, dropped.map(field).collect())
}

/// Tries `rule` on generated inputs. It returns whether an input exercised the rule, and at least
/// one in `every` inputs has to: a rule that is never exercised proves nothing.
fn holds<T: Debug>(
    [cases, every]: [u32; 2],
    inputs: impl Strategy<Value = T>,
    rule: impl Fn(T) -> Result<bool, TestCaseError>,
) {
    let config = contextualize_config(Config {
        cases,
        rng_seed: RngSeed::Fixed(6),
        failure_persistence: None,
        ..Config::default()
    });
    let floor = config.cases / every;
    let exercised = Cell::new(0);
    let result = TestRunner::new(config).run(&inputs, |input| {
        exercised.set(exercised.get() + u32::from(rule(input)?));
        Ok(())
    });
    match result {
        Err(TestError::Fail(why, _)) => panic!("{why}"),
        result => result.unwrap(),
    }
    let exercised = exercised.get();
    assert!(exercised >= floor, "only {exercised} inputs exercised it");
}

/// When `check` reports a dropped field, some step reads that field where no event can have it.
#[test]
fn a_field_that_an_event_can_have_is_not_reported_as_dropped() {
    holds([3000, 10], queries(), |steps| {
        let (query, reads, reported) = answers(&steps);
        for field in &reported {
            let right = reads.iter().any(|x| x.field == field && !x.surely);
            prop_assert!(
                right,
                "\n{query}\nis reported to read {field} after it was dropped. No step does that."
            );
        }
        // Before this step an event was without the field, and now one has it.
        Ok(reads.iter().any(|x| x.surely && x.lost))
    });
}

/// When a step reads a field that the steps before it have certainly removed, and nothing has
/// written it again, `check` reports it.
#[test]
fn a_field_that_no_event_can_have_is_reported_as_dropped() {
    holds([1000, 3], queries(), |steps| {
        let (query, reads, reported) = answers(&steps);
        let gone: Vec<_> = reads.iter().filter(|x| !x.perhaps).collect();
        for Read { field, .. } in &gone {
            prop_assert!(
                reported.contains(*field),
                "\n{query}\nreads {field}, which no event has there. Reported: {reported:?}"
            );
        }
        Ok(!gone.is_empty())
    });
}
