//! Rules for what a check says about filters that contradict each other, tried on generated queries.
//! The right answer comes from running the steps of a query on every event with a few values. Every
//! run uses the same inputs; `PROPTEST_CASES` and `PROPTEST_RNG_SEED` give more or other ones.
//!
//! What the steps mean: <https://library.humio.com/crowdstrike-query-language/syntax.html>.
//! Two things are open there: whether `1` and `1.0` are equal in a filter, and whether renaming a
//! missing field removes the target. Both are tried both ways, and a report counts as wrong only if
//! it is wrong each time. Left out is free text, because it searches fields that are not listed here.
use Cond::*;
use Step::*;
use cqlmatic::{app, contracts::*};
use proptest::{collection::vec, prelude::*, sample::*, test_runner::*};
use serde_json::{from_value, json};
use std::{cell::Cell, fmt::Debug, ptr::from_ref};

type Name = &'static str;
type Event = [Option<Name>; 4];
/// The fields. A query cannot write the tag, and only a query writes `kind`.
const FIELDS: [Name; 4] = ["user", "host", "#type", "kind"];
/// What an event can have in each field, besides nothing. The tag has one of the first five.
const VALUES: [Name; 10] = ["al", "bob", "Al", "", "al*", "1", "1.0", "01", "1.5", "2"];

/// A condition of a filter, with fields as places in `FIELDS`.
#[derive(Clone, Debug)]
enum Cond {
    /// A field, whether it stands in quotes, the operator, and the value as the query spells it.
    Is(usize, bool, Name, Name),
    /// What stands before `in()`, the field, the values, and whether it ignores the case.
    In(Name, usize, Vec<Name>, bool),
    /// The word between the conditions.
    And(Name, Vec<Cond>),
    /// Whether it has brackets. It needs none beside an `and`.
    Or(bool, Vec<Cond>),
    Not(Box<Cond>),
}

#[derive(Clone, Debug)]
enum Step {
    Filter(Cond),
    /// A row of `WRITES`.
    Write(usize),
    /// A `match` on this field, or a `case`, whose branches all have the guard `*`.
    Branches(Option<usize>, Vec<(Name, Steps)>),
}
/// Steps with a pipe between them. No steps are a `*`, which lets everything through.
type Steps = Vec<Step>;

/// Steps that write fields: the text, the fields, and what happens to an event. The last argument
/// says whether renaming a missing field removes the target.
type Effect = fn(&mut Event, bool);
const WRITES: [(Name, &[usize], Effect); 10] = [
    ("kind := \"al\"", &[3], |e, _| e[3] = Some("al")),
    ("user := \"al\"", &[0], |e, _| e[0] = Some("al")),
    ("user := \"bob\"", &[0], |e, _| e[0] = Some("bob")),
    ("host := \"1\"", &[1], |e, _| e[1] = Some("1")),
    ("user := host", &[0], |e, _| e[0] = e[1].or(e[0])),
    ("rename(field=host, as=user)", &[0, 1], |e, removes| {
        e[0] = e[1].take().or(e[0].filter(|_| !removes));
    }),
    ("rename(field=user, as=kind)", &[0, 3], |e, removes| {
        e[3] = e[0].take().or(e[3].filter(|_| !removes));
    }),
    ("drop([user])", &[0], |e, _| e[0] = None),
    ("default(field=user, value=\"bob\")", &[0], |e, _| {
        _ = e[0].get_or_insert("bob")
    }),
    ("default(field=host, value=\"al\")", &[1], |e, _| {
        _ = e[1].get_or_insert("al")
    }),
];

fn joined<T>(all: &[T], word: &str, text: impl Fn(&T) -> String) -> String {
    all.iter().map(text).collect::<Vec<_>>().join(word)
}

fn condition(cond: &Cond) -> String {
    let inner = |x: &Cond| match x {
        And(_, all) if all.len() > 1 => format!("({})", condition(x)),
        _ => condition(x),
    };
    match cond {
        Is(field, true, op, value) => format!("\"{}\"{op}{value}", FIELDS[*field]),
        Is(field, false, op, value) => format!("{}{op}{value}", FIELDS[*field]),
        In(not, field, values, ignore) => {
            let ignore = if *ignore { ", ignoreCase=true" } else { "" };
            format!("{not}in({}, values={values:?}{ignore})", FIELDS[*field])
        }
        And(word, all) => joined(all, word, inner),
        Or(true, all) => format!("({})", joined(all, " or ", inner)),
        Or(false, all) => joined(all, " or ", inner),
        Not(x) if matches!(**x, Is(..)) => format!("not {}", condition(x)),
        Not(x) => format!("not ({})", condition(x)),
    }
}

fn text(steps: &Steps) -> String {
    let arm = |(guard, steps): &(Name, Steps)| format!("{guard} => {};", text(steps));
    let step = |step: &Step| match step {
        Filter(cond) => condition(cond),
        Write(row) => WRITES[*row].0.into(),
        Branches(None, all) => format!("case {{ {} }}", joined(all, "; ", |x| text(&x.1))),
        Branches(Some(x), all) => format!("{} match {{ {} }}", FIELDS[*x], joined(all, " ", arm)),
    };
    let text = joined(steps, " | ", step);
    if text.is_empty() { "*".into() } else { text }
}

fn like(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((b'*', rest)) => (0..=text.len()).any(|i| like(rest, &text[i..])),
        Some((first, rest)) => text.first() == Some(first) && like(rest, &text[1..]),
    }
}

/// Whether a value passes a comparison other than `!=`. A missing one passes none, and only a number
/// passes a comparison of numbers.
fn passes(equal_numbers: bool, op: &str, wanted: &str, value: Option<Name>) -> bool {
    let Some(value) = value else { return false };
    let wanted = wanted.trim_matches('"');
    let numbers = || Some((value.parse::<f64>().ok()?, wanted.parse::<f64>().ok()?));
    match (op, wanted) {
        ("<", _) => numbers().is_some_and(|x| x.0 < x.1),
        ("<=", _) => numbers().is_some_and(|x| x.0 <= x.1),
        (">", _) => numbers().is_some_and(|x| x.0 > x.1),
        (">=", _) => numbers().is_some_and(|x| x.0 >= x.1),
        (_, "/^al/") => value.starts_with("al"),
        (_, "/B$/i") => value.ends_with(['b', 'B']),
        _ => {
            like(wanted.as_bytes(), value.as_bytes())
                || equal_numbers && numbers().is_some_and(|x| x.0 == x.1)
        }
    }
}

/// A run of events through a query, with an answer to each of the two open questions.
struct Run {
    equal_numbers: bool,
    rename_removes: bool,
    start: Event,
    /// An event each `or` dropped and one that passed each conjunction, branch and query.
    seen: Vec<(*const (), Event)>,
}

impl Run {
    fn event(&self, place: *const ()) -> Option<Event> {
        self.seen.iter().find(|x| x.0 == place).map(|x| x.1)
    }

    fn see(&mut self, place: *const ()) {
        if self.event(place).is_none() {
            self.seen.push((place, self.start));
        }
    }

    /// Every part of a filter sees every event of its stage.
    fn cond(&mut self, cond: &Cond, event: &Event) -> bool {
        let numbers = self.equal_numbers;
        let result = match cond {
            Is(field, _, "!=", value) => !passes(numbers, "=", value, event[*field]),
            Is(field, _, op, value) => passes(numbers, op, value, event[*field]),
            In(not, field, values, ignore) => {
                let lower = |x| if *ignore && x == "Al" { "al" } else { x };
                let value = event[*field].map(lower);
                let any = values.iter().any(|x| passes(numbers, "=", lower(x), value));
                any == not.is_empty()
            }
            And(_, all) => all.iter().filter(|x| self.cond(x, event)).count() == all.len(),
            Or(_, all) => all.iter().filter(|x| self.cond(x, event)).count() > 0,
            Not(x) => !self.cond(x, event),
        };
        if !result && is_or(cond) || result && matches!(cond, And(..)) {
            self.see(from_ref(cond).cast());
        }
        result
    }

    /// An event gets through if every step lets it. Otherwise the next branch gets it as it was.
    fn steps(&mut self, steps: &Steps, event: &mut Event) -> bool {
        let mut changed = *event;
        let through = steps.iter().all(|step| match step {
            Filter(cond) => self.cond(cond, &changed),
            Write(row) => {
                WRITES[*row].2(&mut changed, self.rename_removes);
                true
            }
            Branches(field, all) => {
                let value = field.and_then(|x| changed[x]);
                all.iter().any(|(guard, steps)| {
                    let here = *guard == "*" || passes(self.equal_numbers, "=", guard, value);
                    here && self.steps(steps, &mut changed)
                })
            }
        });
        if through {
            *event = changed;
            self.see(from_ref(steps).cast());
        }
        through
    }
}

/// An `or`, or an `and` behind a `not`, which is the same.
fn is_or(cond: &Cond) -> bool {
    matches!(cond, Or(..)) || matches!(cond, Not(x) if matches!(**x, And(..)))
}

/// A part of a query that a report can be about, with its text.
type Place = (*const (), String);

/// The conditions of a query, with the guards of a `match`, and its `or`s and branches.
#[derive(Default)]
struct Parts {
    conditions: Vec<Cond>,
    ors: Vec<Place>,
    branches: Vec<Place>,
    conjunctions: Vec<Place>,
}

impl Parts {
    fn cond(&mut self, cond: &Cond, positive: bool) {
        if is_or(cond) {
            self.ors.push((from_ref(cond).cast(), condition(cond)));
        }
        match cond {
            Is(..) | In(..) => self.conditions.push(cond.clone()),
            And(_, all) => all.iter().for_each(|x| self.cond(x, positive)),
            Or(_, all) => {
                for alternative in all {
                    if positive && matches!(alternative, And(..)) {
                        self.conjunctions
                            .push((from_ref(alternative).cast(), condition(alternative)));
                    }
                    self.cond(alternative, positive);
                }
            }
            Not(x) => self.cond(x, false),
        }
    }

    fn steps(mut self, steps: &Steps) -> Self {
        for step in steps {
            match step {
                Filter(cond) => self.cond(cond, true),
                Write(_) => {}
                Branches(field, all) => {
                    for (guard, steps) in all {
                        let field = field.filter(|_| *guard != "*");
                        self.conditions
                            .extend(field.map(|x| Is(x, false, "=", guard)));
                        self.branches.push((from_ref(steps).cast(), text(steps)));
                        self = self.steps(steps);
                    }
                }
            }
        }
        self
    }

    /// Whether the conditions exclude each other for a reader who overlooks what is between them.
    fn clash(&self) -> bool {
        let all = vec![Filter(And(" ", self.conditions.clone()))];
        let place = (from_ref(&all).cast(), String::new());
        run(&all, &[place], [false; 2]).seen.is_empty()
    }
}

/// Runs every event with these values through a query, until each of the places has seen one.
fn run(query: &Steps, places: &[Place], [equal_numbers, rename_removes]: [bool; 2]) -> Run {
    let text = text(query);
    let values = |field: usize| {
        let count = if field == 2 { 5 } else { VALUES.len() };
        let count = if text.contains(FIELDS[field]) {
            count
        } else {
            0
        };
        let values = VALUES[..count].iter().map(|x| Some(*x));
        [None].into_iter().chain(values).collect::<Vec<_>>()
    };
    let [users, hosts, types] = [0, 1, 2].map(values);
    let mut run = Run {
        equal_numbers,
        rename_removes,
        start: [None; 4],
        seen: vec![],
    };
    for user in &users {
        for host in &hosts {
            for kind in &types {
                run.start = [*user, *host, *kind, None];
                run.steps(query, &mut run.start.clone());
                if places.iter().all(|x| run.event(x.0).is_some()) {
                    return run;
                }
            }
        }
    }
    run
}

fn check(query: &str) -> Result<(Analysis, String), TestCaseError> {
    let request = json!({"schema_version": 1, "query": query});
    let result = app::check(from_value(request).unwrap(), None);
    let found = joined(&result.diagnostics, "\n", |x| {
        format!("{}: {}", x.code, x.message)
    });
    let accepted = result.validation.status == Acceptance::Accepted;
    prop_assert!(accepted, "\n{query}\nis not accepted\n{found}");
    Ok((result, found))
}

/// A comparison of one of these fields.
fn comparison(fields: Vec<usize>) -> impl Strategy<Value = Cond> {
    let texts = vec!["al", "bob", "al", "Al", "\"al\"", "\"\"", "1", "1.0", "2"];
    let others = vec!["*", "al*", "\"*b\"", "/^al/", "/B$/i"];
    let value = prop_oneof![2 => select(texts), 1 => select(others)];
    let equal = (select(vec!["=", "=", "!="]), value);
    let number = (
        select(vec!["<", "<=", ">", ">="]),
        select(vec!["1", "1.0", "2"]),
    );
    let test = prop_oneof![4 => equal, 1 => number];
    (select(fields), prop::bool::weighted(0.1), test)
        .prop_map(|(field, quoted, (op, value))| Is(field, quoted, op, value))
}

/// Comparisons, most often of the same field, joined and negated at any depth.
fn conditions() -> impl Strategy<Value = Cond> {
    comparison(vec![0, 0, 0, 0, 1, 1, 2, 3]).prop_recursive(2, 6, 3, |inner| {
        let some = vec(inner.clone(), 2..=3);
        let and = (select(vec![" ", " and ", " AND "]), some.clone());
        prop_oneof![
            2 => (any::<bool>(), some).prop_map(|(brackets, all)| Or(brackets, all)),
            2 => and.prop_map(|(word, all)| And(word, all)),
            1 => inner.prop_map(|x| Not(Box::new(x))),
        ]
    })
}

fn list(fields: Vec<usize>) -> impl Strategy<Value = Cond> {
    let values = vec(select(vec!["al", "bob", "Al", "al*", "*b", "1", ""]), 1..=2);
    let before = select(vec!["", "", "!", "not "]);
    (before, select(fields), values, any::<bool>())
        .prop_map(|(not, field, values, ignore)| In(not, field, values, ignore))
}

fn step() -> impl Strategy<Value = Step> {
    let filter = prop_oneof![4 => conditions(), 1 => list(vec![0, 1, 2])].prop_map(Filter);
    let simple = prop_oneof![5 => filter, 2 => (0..WRITES.len()).prop_map(Write)];
    simple.prop_recursive(2, 8, 3, |inner| {
        let texts = vec!["al", "bob", "\"al\"", "Al", "\"\"", "1"];
        let guards = prop_oneof![2 => select(texts), 1 => select(vec!["al*", "\"*\"", "/^al/"])];
        let arms = vec((guards, vec(inner.clone(), 0..=2)), 1..=3);
        let field = prop_oneof![2 => Just(None), 1 => (0..3usize).prop_map(Some)];
        let branches = (field, arms, any::<bool>()).prop_map(|(field, mut all, last)| {
            if field.is_none() {
                all.iter_mut().for_each(|x| x.0 = "*");
            }
            all.extend(last.then_some(("*", vec![])));
            Branches(field, all)
        });
        prop_oneof![inner, branches]
    })
}

/// Any steps, or two conditions on one field with a step that writes it: between the two, there in a
/// branch, or in the last branch of a `case` whose other branches have the conditions.
fn queries() -> impl Strategy<Value = Steps> {
    let rows = (0..WRITES.len()).filter(|row| WRITES[*row].1.contains(&0));
    let write = select(rows.collect::<Vec<_>>()).prop_map(Write);
    let one = || prop_oneof![2 => comparison(vec![0]), 1 => list(vec![0])].prop_map(Filter);
    let case = |all: Vec<Steps>| Branches(None, all.into_iter().map(|x| ("*", x)).collect());
    let again = (one(), write, one(), 0..4).prop_map(move |(x, write, y, form)| match form {
        0 => vec![x, write, y],
        1 => vec![x, case(vec![vec![write]]), y],
        2 => vec![case(vec![vec![x], vec![y], vec![write]])],
        _ => vec![case(vec![vec![x.clone(), y], vec![x], vec![write]])],
    });
    prop_oneof![2 => vec(step(), 1..=4), 1 => again]
}

/// Tries a rule on generated inputs. It returns whether an input exercised the rule: whether a check
/// that breaks the rule would answer it differently. At least `floor` inputs have to, which is just
/// under half of the lowest count over ten seeds.
fn holds<T: Debug>(
    [cases, floor]: [u32; 2],
    inputs: impl Strategy<Value = T>,
    rule: impl Fn(T) -> Result<bool, TestCaseError>,
) {
    let config = contextualize_config(Config {
        cases,
        rng_seed: RngSeed::Fixed(6),
        failure_persistence: None,
        ..Config::default()
    });
    let floor = u64::from(config.cases) * u64::from(floor) / u64::from(cases);
    let exercised = Cell::new(0);
    let result = TestRunner::new(config).run(&inputs, |input| {
        exercised.set(exercised.get() + u64::from(rule(input)?));
        Ok(())
    });
    match result {
        Err(TestError::Fail(why, _)) => panic!("{why}"),
        result => result.unwrap(),
    }
    let exercised = exercised.get();
    println!("{exercised} inputs exercised the rule");
    assert!(exercised >= floor, "only {exercised} inputs exercised it");
}

/// Tries whether reports with this code are right. They are wrong if every place that they can be
/// about has seen an event. `tempting` says whether a query looks as if it deserved a report.
fn try_reports(
    counts: [u32; 2],
    finding: (&str, Option<&str>),
    places: impl Fn(&Steps, &Parts) -> Vec<Place>,
    tempting: impl Fn(&Parts) -> bool,
) {
    let (code, prefix) = finding;
    holds(counts, queries(), |query| {
        let text = text(&query);
        let parts = Parts::default().steps(&query);
        let places = places(&query, &parts);
        let mut why = String::new();
        for reading in [[false, false], [false, true], [true, false], [true, true]] {
            if reading[0] && !text.contains('1') || reading[1] && !text.contains("rename(") {
                continue;
            }
            let run = run(&query, &places, reading);
            for (place, text) in &places {
                let Some(event) = run.event(*place) else {
                    return Ok(false);
                };
                let event = FIELDS.iter().zip(event).filter_map(|x| Some((x.0, x.1?)));
                why += &format!("`{text}`: {:?}\n", event.collect::<Vec<_>>());
            }
        }
        let (result, found) = check(&text)?;
        let reported = result
            .diagnostics
            .iter()
            .any(|x| x.code == code && prefix.is_none_or(|prefix| x.message.starts_with(prefix)));
        prop_assert!(
            !reported,
            "\n{text}\nmust not get {code}, see these events:\n{why}{found}"
        );
        Ok(tempting(&parts))
    });
}

/// A check reports that filters contradict each other only if no event gets through the query or
/// through one of its branches.
#[test]
fn a_reported_contradiction_lets_no_event_through() {
    let places = |query: &Steps, parts: &Parts| {
        let query = (from_ref(query).cast(), text(query));
        [
            vec![query],
            parts.branches.clone(),
            parts.conjunctions.clone(),
        ]
        .concat()
    };
    try_reports(
        [1400, 73],
        ("CQL_FILTER_CONTRADICTION", None),
        places,
        Parts::clash,
    );
}

/// An unconditional report requires some `or` of the query that drops no event.
#[test]
fn a_reported_unconditional_or_drops_nothing() {
    let negative = |text: &str| text.contains("!=") || text.contains("not ");
    let tempting = |parts: &Parts| parts.ors.iter().any(|x| negative(&x.1));
    let ors = |_: &Steps, parts: &Parts| parts.ors.clone();
    try_reports(
        [800, 29],
        ("CQL_FILTER_NO_EFFECT", Some("This OR always matches")),
        ors,
        tempting,
    );
}

/// A check reports an unreachable branch only if a branch of a `case` or `match` takes no event.
#[test]
fn a_reported_unreachable_branch_takes_no_event() {
    let tempting = |parts: &Parts| parts.branches.len() > 1 && parts.clash();
    let branches = |_: &Steps, parts: &Parts| parts.branches.clone();
    try_reports(
        [800, 17],
        ("CQL_UNREACHABLE_BRANCH", None),
        branches,
        tempting,
    );
}

/// Whether a step is a filter, or an assignment to another field than this one.
fn leaves(step: &Step, field: usize) -> bool {
    match step {
        Filter(_) => true,
        Write(row) => WRITES[*row].0.contains(":=") && !WRITES[*row].1.contains(&field),
        Branches(..) => false,
    }
}

/// A query is not ready if it asks for two different texts in one field, for a number that no field
/// can have, or that a field is there and that it is not, and only filters and assignments to other
/// fields stand between the two. Texts that are the same number are left out.
#[test]
fn two_texts_for_one_field_are_not_ready() {
    let texts = ["al", "\"bob\"", "Al", "\"\"", "1", "\"2\""].map(|text| ("=", text));
    let two = subsequence(texts.to_vec(), 2).prop_shuffle();
    let limits = [
        [("<", "1"), (">", "2")],
        [("<=", "1"), (">=", "2")],
        [("<", "2"), (">=", "2")],
        [("=", "1"), (">", "1")],
        [("=", "2"), ("<=", "1.0")],
    ];
    let limits = select(limits.map(Vec::from).to_vec()).prop_shuffle();
    let exists = select(vec![("=", "*"), ("<", "2")]);
    let exists = exists.prop_map(|is| vec![is, ("not", "*")]).prop_shuffle();
    let pair = (
        0..3usize,
        prop_oneof![2 => two, 2 => limits, 1 => exists],
        any::<[bool; 2]>(),
    );
    let word = select(vec![" ", " and ", " | "]);
    let beside = || vec(conditions(), 0..=1);
    let some = || vec(step(), 0..=2);
    let inputs = (pair, word, [beside(), beside()], [some(), some()]);
    holds(
        [300, 63],
        inputs,
        |(pair, word, beside, [between, after])| {
            let (field, values, quoted) = pair;
            // The query with these two of the values.
            let query = |places: [usize; 2]| {
                let [first, second] = [0, 1].map(|i| {
                    let is = match values[places[i]] {
                        ("not", value) => Not(Box::new(Is(field, quoted[i], "=", value))),
                        (op, value) => Is(field, quoted[i], op, value),
                    };
                    And(" ", beside[i].iter().cloned().chain([is]).collect())
                });
                if word != " | " {
                    let both = Filter(And(word, vec![first, second]));
                    return [both].into_iter().chain(after.clone()).collect();
                }
                let between = between.iter().filter(|x| leaves(x, field)).cloned();
                let steps = [Filter(first)].into_iter().chain(between);
                steps
                    .chain([Filter(second)])
                    .chain(after.clone())
                    .collect::<Steps>()
            };
            let both = query([0, 1]);
            let text = text(&both);
            let place = from_ref(&both).cast();
            let event = run(&both, &[(place, String::new())], [false; 2]).event(place);
            assert!(event.is_none(), "this test is wrong about {text}");
            // Beside `x=1 x>1`, the other spelling of the number leaves the answer open.
            if values.iter().all(|value| value.1 == "1") && text.contains("1.0") {
                return Ok(false);
            }
            let (result, found) = check(&text)?;
            let blocked = result.outcome == Outcome::NeedsFix;
            prop_assert!(
                blocked,
                "\n{text}\nlets no event through, but it is ready\n{found}"
            );
            // The same query is ready if it asks for the first of them twice.
            let (result, _) = check(&self::text(&query([0, 0])))?;
            Ok(result.outcome == Outcome::Ready)
        },
    );
}

/// A required literal can make an OR arm impossible or make the whole OR redundant.
#[test]
fn required_equalities_predict_no_effect_in_flat_rows_and_groups() {
    let atom = || (0..3usize, select(vec!["x", "y", "z"]));
    let inputs = (
        atom(),
        atom(),
        atom(),
        prop::option::of(atom()),
        any::<bool>(),
        any::<bool>(),
    );
    holds(
        [400, 53],
        inputs,
        |(required, left, right, extra, explicit_and, reverse)| {
            let fields = ["hue", "mark", "zone"];
            let spelling = |(field, value): (usize, &str)| format!("{}={value}", fields[field]);
            let beside = spelling(required);
            let right_text = match extra {
                Some(extra) => format!("({} {})", spelling(right), spelling(extra)),
                None => spelling(right),
            };
            let or = format!("{} or {right_text}", spelling(left));
            let and = if explicit_and { " and " } else { " " };
            let text = if reverse {
                format!("{or}{and}{beside}")
            } else {
                format!("{beside}{and}{or}")
            };

            let values = [None, Some("x"), Some("y"), Some("z"), Some("w")];
            let mut seen = [false; 3];
            for x in values {
                for y in values {
                    for z in values {
                        let event = [x, y, z];
                        let matches = |(field, value): (usize, &str)| event[field] == Some(value);
                        if matches(required) {
                            let a = matches(left);
                            let b = matches(right) && extra.is_none_or(matches);
                            seen[0] |= a;
                            seen[1] |= b;
                            seen[2] |= !(a || b);
                        }
                    }
                }
            }
            let never = !seen[0] || !seen[1];
            let always = !seen[2];
            let (result, found) = check(&text)?;
            let diagnostic = result
                .diagnostics
                .iter()
                .find(|d| d.code == "CQL_OR_NO_EFFECT");
            if extra.is_none() {
                prop_assert_eq!(
                    diagnostic.is_some(),
                    never || always,
                    "\n{}\n{}",
                    text,
                    found
                );
            }
            if let Some(diagnostic) = diagnostic {
                if diagnostic.message.contains("always matches") {
                    prop_assert!(always, "\n{text}\n{found}");
                } else {
                    let rendered =
                        |(field, value): (usize, &str)| format!("{} = \"{value}\"", fields[field]);
                    let [l, r] = [left, right].map(rendered);
                    let r = match extra {
                        Some(extra) => format!("({r} AND {})", rendered(extra)),
                        None => r,
                    };
                    let named = |arm| {
                        diagnostic
                            .message
                            .contains(&format!("`{arm}` never matches"))
                    };
                    prop_assert!(
                        (!seen[0] && named(l)) || (!seen[1] && named(r)),
                        "\n{text}\n{found}"
                    );
                }
            }
            Ok(extra.is_none() && (never || always))
        },
    );
}

/// A suggested grouping keeps each OR-separated row and all of its filters.
#[test]
fn rewrites_match_the_original_rows_as_groups() {
    use cqlmatic::language::{ast, parser};

    const TYPES: [&str; 4] = ["amber", "violet", "indigo", "copper"];
    const NAMES: [&str; 3] = ["hue", "mark", "zone"];

    fn matches(filter: &ast::Filter, kind: Option<&str>, values: &[Option<&str>; 3]) -> bool {
        use ast::{Filter, Pattern};
        match filter {
            Filter::Compare {
                field,
                op,
                value: Pattern::Text(text),
                ..
            } if op == "=" => {
                let actual = if field == "#type" {
                    kind
                } else {
                    values[NAMES.iter().position(|name| name == field).unwrap()]
                };
                actual == Some(text)
            }
            Filter::And(terms) => terms.iter().all(|term| matches(term, kind, values)),
            Filter::Or(terms) => terms.iter().any(|term| matches(term, kind, values)),
            Filter::Not(term) => !matches(term, kind, values),
            other => panic!("unexpected rewrite filter {other:?}"),
        }
    }

    let field = (0..3usize, select(vec!["x", "y", "z"]), any::<bool>());
    let rows = vec(field, 2..=4);
    holds([240, 110], rows, |rows| {
        let query = rows
            .iter()
            .enumerate()
            .map(|(i, &(name, value, negate))| {
                let not = if negate { "not " } else { "" };
                format!("#type={} {not}{}={value}", TYPES[i], NAMES[name])
            })
            .collect::<Vec<_>>()
            .join(" or ");
        let (result, found) = check(&query)?;
        let warning = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_OR_NO_EFFECT");
        let suggestion = warning
            .and_then(|d| d.message.split_once("write `"))
            .and_then(|(_, text)| text.split_once('`'))
            .map(|(text, _)| text);
        let Some(text) = suggestion else {
            return Err(TestCaseError::fail(format!("{query}\n{found}\nNo rewrite")));
        };
        let parsed = parser::parse(text).unwrap();
        let [ast::Step::Filter(filter)] = parsed.steps.as_slice() else {
            return Err(TestCaseError::fail(format!("Unexpected rewrite: {text}")));
        };
        let values = [None, Some("x"), Some("y"), Some("z"), Some("w")];
        for kind in TYPES.map(Some).into_iter().chain([None, Some("other")]) {
            for a in values {
                for b in values {
                    for c in values {
                        let event = [a, b, c];
                        let expected =
                            rows.iter().enumerate().any(|(i, &(field, value, negate))| {
                                kind == Some(TYPES[i]) && (event[field] == Some(value)) != negate
                            });
                        let got = matches(filter, kind, &event);
                        prop_assert_eq!(
                            got,
                            expected,
                            "{}\n{}\n{:?} {:?}",
                            query,
                            text,
                            kind,
                            event
                        );
                    }
                }
            }
        }
        Ok(true)
    });
}

/// A warning in an alternative describes that alternative's filters even when another alternative
/// passes. Removing an always-true OR preserves matching, and a contradictory AND passes no event.
#[test]
fn a_diagnostic_inside_an_alternative_has_the_reported_effect() {
    let inputs = (0..2usize, any::<[bool; 4]>(), 0..4usize);
    let try_input = |(name, variants, depth): (usize, [bool; 4], usize)| {
        let [inequality, same, distributed, negative_guard] = variants;
        let op = if inequality { "!=" } else { "=" };
        let second = if same { "al" } else { "bob" };
        let terms = vec![Is(name, false, op, "al"), Is(name, false, op, second)];
        let guard = Is(2, false, if negative_guard { "!=" } else { "=" }, "al");
        let in_branch = |part| And(" ", vec![guard.clone(), part]);
        let distributed = inequality && distributed;
        let predicate = match (inequality, distributed) {
            (true, true) => Or(true, terms.into_iter().map(in_branch).collect()),
            (true, false) => Or(true, terms),
            (false, _) => And(" ", terms),
        };
        let alternate = Is(2, false, "=", "bob");
        let wrap = |part| {
            let branch = in_branch(part);
            let mut filter = Or(true, vec![alternate.clone(), branch]);
            for _ in 0..depth {
                filter = Or(true, vec![alternate.clone(), in_branch(filter)]);
            }
            filter
        };
        let filter = wrap(predicate.clone());
        let without = wrap(if distributed {
            guard.clone()
        } else {
            And(" ", vec![])
        });
        let query = condition(&filter);
        let (result, found) = check(&query)?;
        let code = if inequality {
            "CQL_FILTER_NO_EFFECT"
        } else {
            "CQL_FILTER_CONTRADICTION"
        };
        let reports = result.diagnostics.iter().filter(|d| d.code == code).count();
        let mut eval = Run {
            equal_numbers: false,
            rename_removes: false,
            start: [None; 4],
            seen: vec![],
        };
        let mut equivalent = true;
        let mut can_pass = false;
        for val in [None, Some("al"), Some("bob"), Some("Al")] {
            for tag in [None, Some("al"), Some("bob")] {
                let mut event = [None; 4];
                event[name] = val;
                event[2] = tag;
                equivalent &= eval.cond(&filter, &event) == eval.cond(&without, &event);
                can_pass |= eval.cond(&predicate, &event);
            }
        }
        let expected = if inequality { equivalent } else { !can_pass };
        prop_assert_eq!(reports, usize::from(expected), "{}\n{}", query, found);
        Ok(expected)
    };
    holds([200, 50], inputs, try_input);
}

/// Read the native subset this property generates, so assertions run the actual printed form.
fn repaired_condition(filter: &cqlmatic::language::ast::Filter) -> Option<Cond> {
    use cqlmatic::language::ast::{Filter as Ast, Pattern};
    match filter {
        Ast::Compare {
            field,
            op,
            value: Pattern::Text(text),
            ..
        } => Some(Is(
            FIELDS.iter().position(|name| name == field)?,
            false,
            ["=", "!="].into_iter().find(|candidate| candidate == op)?,
            VALUES.iter().copied().find(|value| value == text)?,
        )),
        Ast::Not(inner) => match inner.as_ref() {
            Ast::Call(call) => repaired_membership(call, "!"),
            other => Some(Not(Box::new(repaired_condition(other)?))),
        },
        Ast::Call(call) => repaired_membership(call, ""),
        _ => None,
    }
}

fn repaired_membership(call: &cqlmatic::language::ast::Call, not: Name) -> Option<Cond> {
    use cqlmatic::language::ast::Value;
    if call.name != "in" {
        return None;
    }
    let [field, list, rest @ ..] = call.args.as_slice() else {
        return None;
    };
    let field = field.value.text()?;
    let Value::Array(list) = &list.value else {
        return None;
    };
    let values = list
        .iter()
        .map(|item| {
            let text = item.text()?;
            VALUES.iter().copied().find(|value| *value == text)
        })
        .collect::<Option<Vec<_>>>()?;
    let ignore = matches!(rest, [option] if option.name.as_deref() == Some("ignoreCase")
        && option.value == Value::Bool(true));
    Some(In(
        not,
        FIELDS.iter().position(|name| *name == field)?,
        values,
        ignore,
    ))
}

#[test]
fn generated_filter_repairs_keep_the_same_events() {
    use cqlmatic::language::{ast::Step as AstStep, parser};
    let cases = (
        0..2usize,
        0..4usize,
        select(vec!["al", "bob", "Al", "1"]),
        select(vec!["al", "bob", "Al", "2"]),
        vec(
            select(vec![
                "not ",
                "!",
                "NOT ",
                "(",
                "not (",
                "!(",
                "not /* exclude */ ",
                "not // exclude\n ",
            ]),
            1..=4,
        ),
    );
    holds([256, 256], cases, |(field, form, a, b, wrappers)| {
        let name = FIELDS[field];
        let (mut written, mut expected) = match form {
            0 => (format!("{name}=={a}"), Is(field, false, "=", a)),
            1 => (
                format!(r#"{name} in ({a:?}, {b:?})"#),
                In("", field, vec![a, b], false),
            ),
            2 => (
                format!(r#"{name}=[{a:?}, {b:?}]"#),
                In("", field, vec![a, b], false),
            ),
            _ => (
                format!(r#"{name} in~ ({a:?}, {b:?})"#),
                In("", field, vec![a, b], true),
            ),
        };
        for wrapper in wrappers {
            written = format!(
                "{wrapper}{written}{}",
                if wrapper.ends_with('(') { ")" } else { "" }
            );
            if wrapper != "(" {
                expected = Not(Box::new(expected));
            }
        }
        let query = format!("#type=al {written} | count()");
        let result = app::check(
            from_value(json!({"schema_version": 1, "query": query})).unwrap(),
            None,
        );
        let printed = result.diagnostics.iter().find_map(|diagnostic| {
            diagnostic
                .message
                .match_indices("rite ")
                .find_map(|(at, _)| {
                    let form = &diagnostic.message[at + 5..];
                    let end = [form.find(" as a step"), form.find('.')]
                        .into_iter()
                        .flatten()
                        .min()?;
                    Some(&form[..end])
                })
        });
        let Some(printed) = printed else {
            return Err(TestCaseError::fail(format!(
                "{query}: {:?}",
                result.diagnostics
            )));
        };
        let native = format!("#type=al | {printed}");
        let pipeline = parser::parse(&native)
            .map_err(|failure| TestCaseError::fail(format!("{native}: {failure:?}")))?;
        let repaired = match pipeline.steps.as_slice() {
            [AstStep::Filter(_), AstStep::Filter(filter)] => repaired_condition(filter),
            [AstStep::Filter(_), AstStep::Call(call)] => repaired_membership(call, ""),
            _ => None,
        };
        let Some(repaired) = repaired else {
            return Err(TestCaseError::fail(format!(
                "{native}: {:?}",
                pipeline.steps
            )));
        };
        let source = Filter(Is(2, false, "=", "al"));
        let wanted = vec![source.clone(), Filter(expected)];
        let actual = vec![source, Filter(repaired)];
        let values = VALUES.into_iter().map(Some).chain([None]);
        for value in values {
            for kind in [Some("al"), Some("bob")] {
                let start = [value, value, kind, None];
                let mut run = Run {
                    equal_numbers: false,
                    rename_removes: false,
                    start,
                    seen: vec![],
                };
                prop_assert_eq!(
                    run.steps(&wanted, &mut start.clone()),
                    run.steps(&actual, &mut start.clone()),
                    "{} -> {}, {:?}",
                    query,
                    native,
                    start
                );
            }
        }
        Ok(true)
    });
}
