//! A rule for the limit of a `groupBy` in a saved result, tried on generated queries and events.
//! Every run uses the same inputs; `PROPTEST_CASES` and `PROPTEST_RNG_SEED` give more or others.
//!
//! When every stage after a `groupBy` returns all rows it receives, or the `groupBy` is the last
//! stage, the returned rows show every group that the `groupBy` returned. If there are fewer groups
//! than the limit, the limit was not reached, and it must not make the outcome inconclusive. If a
//! stage after it could have dropped a group, or the number of groups has reached the limit, the
//! limit stays open and the outcome is inconclusive.
use cqlmatic::{assess::*, contracts::*};
use proptest::{collection::*, prelude::*, sample::*, test_runner::*};
use serde_json::{Value, json};
use std::{cell::Cell, collections::*, fmt::Debug, iter, ops::RangeBounds};

type Name = &'static str;

/// Stages that return all rows they receive, the first three only below their limit.
const KEEP: [Name; 11] = [
    "sort",
    "head",
    "table",
    "select",
    "drop",
    "rename",
    "literal",
    "copy",
    "overwrite",
    "format",
    "case with a rest",
];
/// Stages that can drop groups, or make one row of several. `tail` needs `@timestamp`, which grouped
/// rows usually do not have.
const LOSE: [Name; 7] = [
    "tail",
    "comparison",
    "wildcard",
    "in",
    "case without a rest",
    "one row",
    "fewer keys",
];

/// The functions of a `groupBy`, and the columns that they add to the keys.
const FUNCTIONS: [(Name, &[Name]); 3] = [
    ("", &["_count"]),
    (", function=[count(), max(bytes)]", &["_count", "_max"]),
    (", function=tail(2)", &["bytes"]),
];

/// What the cells of a column are: a key of the `groupBy`, a number that it counted, or neither.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Key,
    Number,
    Text,
}
use Kind::*;

/// The rows between two stages of a query.
struct Table {
    columns: Vec<(String, Kind)>,
    rows: Vec<Vec<String>>,
}

impl Table {
    fn find(&self, kind: Kind) -> Option<usize> {
        self.columns.iter().rposition(|x| x.1 == kind)
    }

    fn add(&mut self, name: &str, kind: Kind, cell: impl Fn(&[String]) -> String) {
        self.columns.push((name.into(), kind));
        self.rows.iter_mut().for_each(|row| row.push(cell(row)));
    }

    /// Leaves out the other columns, and names these.
    fn project(&mut self, columns: impl RangeBounds<usize> + Clone) -> String {
        self.columns = self.columns.drain(columns.clone()).collect();
        for row in &mut self.rows {
            *row = row.drain(columns.clone()).collect();
        }
        let names: Vec<_> = self.columns.iter().map(|x| &*x.0).collect();
        names.join(", ")
    }

    fn json(&self) -> Value {
        let row = |row| iter::zip(&self.columns, row).map(|((name, _), cell)| (name, cell));
        let rows = self.rows.iter().map(|x| row(x).collect::<BTreeMap<_, _>>());
        json!({ "result": rows.collect::<Vec<_>>() })
    }

    /// Runs a stage, the `i`th, on these rows. It returns the stage as a query spells it, and a
    /// number: if fewer rows than that came back, the stage has returned all rows it received.
    fn run(&mut self, (stage, n, place): Stage, i: usize) -> (String, usize) {
        let (new, any) = (format!("c{i}"), place.index(self.columns.len()));
        let name = self.columns[any].0.clone();
        let (limit, cap) = match n {
            9 => (String::new(), 200),
            _ => (format!(", limit={n}"), n),
        };
        let only = limit.trim_start_matches(", ");
        let [number, key] = [Number, Key].map(|kind| self.find(kind));
        let named = |x: Option<usize>| x.map_or("", |x| &*self.columns[x].0).to_string();
        let [number_name, key_name] = [named(number), named(key)];
        let value = |row: &[String], x: usize| row[x].parse::<usize>().unwrap();
        let rows = &mut self.rows;
        match (stage, number, key) {
            ("sort", ..) => {
                rows.sort_by(|a, b| b[any].cmp(&a[any]));
                rows.truncate(cap);
                (format!("sort([{name}]{limit})"), cap)
            }
            ("head", ..) => {
                rows.truncate(cap);
                (format!("head({only})"), cap)
            }
            ("tail", ..) => {
                rows.drain(..rows.len().saturating_sub(cap));
                (format!("tail({only})"), 0)
            }
            ("table", ..) => {
                rows.truncate(cap);
                (format!("table([{}]{limit})", self.project(..=any)), cap)
            }
            ("select", ..) => (format!("select([{}])", self.project(any..)), usize::MAX),
            ("drop", ..) if self.columns.len() > 1 => {
                self.columns.remove(any);
                rows.iter_mut().for_each(|row| drop(row.remove(any)));
                (format!("drop([{name}])"), usize::MAX)
            }
            ("literal", ..) => {
                self.add(&new, Text, |_| "seen".into());
                (format!("{new} := \"seen\""), usize::MAX)
            }
            ("overwrite", ..) => {
                self.columns[any].1 = Text;
                rows.iter_mut().for_each(|row| row[any] = "same".into());
                (format!("{name} := \"same\""), usize::MAX)
            }
            ("copy", Some(x), _) => {
                self.add(&new, Number, |row| row[x].clone());
                (format!("{new} := {number_name}"), usize::MAX)
            }
            ("format", Some(x), _) => {
                self.add(&new, Text, |row| row[x].clone());
                let text = format!("format(\"%s\", field=[{number_name}], as={new})");
                (text, usize::MAX)
            }
            ("case with a rest", Some(x), _) => {
                let size = |row: &[String]| ["small", "big"][usize::from(value(row, x) > 2)];
                self.add(&new, Text, |row| size(row).into());
                let big = format!("{number_name} > 2 | {new} := \"big\"");
                let text = format!("case {{ {big} ; * | {new} := \"small\" }}");
                (text, usize::MAX)
            }
            ("comparison", Some(x), _) => {
                rows.retain(|row| value(row, x) > 2);
                (format!("{number_name} > 2"), 0)
            }
            ("wildcard", _, Some(x)) => {
                rows.retain(|row| row[x].starts_with('a'));
                (format!("{key_name}=a*"), 0)
            }
            ("in", _, Some(x)) => {
                rows.retain(|row| ["a1", "b1"].contains(&&*row[x]));
                (format!("in({key_name}, values=[a1, b1])"), 0)
            }
            ("case without a rest", Some(x), _) => {
                rows.retain(|row| value(row, x) > 2);
                self.add(&new, Text, |_| "big".into());
                let text = format!("case {{ {number_name} > 2 | {new} := \"big\" }}");
                (text, 0)
            }
            ("one row", Some(x), _) if !rows.is_empty() => {
                let max = rows.iter().map(|row| value(row, x)).max().unwrap();
                *rows = vec![vec![max.to_string()]];
                self.columns = vec![(new.clone(), Number)];
                (format!("max({number_name}, as={new})"), 0)
            }
            // With all of the keys it would return as many rows as it receives.
            ("fewer keys", Some(x), Some(y)) if self.columns[0].1 == Key && y > 0 => {
                let mut groups = BTreeMap::new();
                for row in &*rows {
                    let max = groups.entry(row[y].clone()).or_insert(0);
                    *max = value(row, x).max(*max);
                }
                let groups = groups
                    .into_iter()
                    .map(|(key, max)| vec![key, max.to_string()]);
                *rows = groups.take(n).collect();
                self.columns = vec![(key_name.clone(), Key), (new.clone(), Number)];
                let max = format!("function=max({number_name}, as={new})");
                (format!("groupBy([{key_name}], {max}, limit={n})"), 0)
            }
            _ => {
                // A reader looks for a key under its own name.
                let kind = match self.columns[any].1 {
                    Key => Text,
                    kind => kind,
                };
                self.columns[any] = (new.clone(), kind);
                (format!("rename({name}, as={new})"), usize::MAX)
            }
        }
    }
}

/// A stage, its limit, and the place of the column that it is about.
type Stage = (Name, usize, Index);
/// An event: the keys x and y, of which a `groupBy` uses the first or both, and its bytes.
type Event = ([Name; 2], usize);
/// Events, whether a filter comes first, the number of keys, a function and a limit of the
/// `groupBy`, and the stages after it.
type Parts = (
    Vec<Event>,
    bool,
    usize,
    (Name, &'static [Name]),
    (String, usize),
    Vec<Stage>,
);

/// Queries that end in some of these stages after a `groupBy`, and events for them. Both have few
/// groups and low limits, so that every limit is reached at times and nearly reached at others.
fn parts(stages: Vec<Name>) -> impl Strategy<Value = Parts> {
    let x = select(&["a1", "a2", "a3", "a4", "a5", "b1", "b2", "b3", "b4", "b5"][..]);
    let key = (x, select(&["a1", "b1"][..])).prop_map(|(x, y)| [x, y]);
    let number = (1..=8_usize).prop_map(|n| (format!(", limit={n}"), n));
    // The bound that stands for `max` is the default.
    let other = select(&[(", limit=max", GROUPS), ("", GROUPS)][..]);
    let other = other.prop_map(|(text, n)| (text.to_string(), n));
    (
        vec((key, 1..=5_usize), 0..=16),
        any::<bool>(),
        1..=2_usize,
        select(&FUNCTIONS[..]),
        prop_oneof![1 => other, 4 => number],
        vec((select(stages), 1..=9_usize, any::<Index>()), 0..=3),
    )
}

/// The default limit of a `groupBy`.
const GROUPS: usize = 20_000;

/// A query, and the rows that it returns.
struct Search {
    query: String,
    keys: usize,
    limit: usize,
    /// If fewer rows than this came back, each stage after the `groupBy` returned all it received.
    whole: usize,
    returned: Table,
    /// How many groups the events have. The rows do not tell.
    groups: usize,
}

fn search((events, filtered, keys, function, limit, stages): Parts) -> Search {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for (key, bytes) in events {
        groups.entry(key[..keys].to_vec()).or_default().push(bytes);
    }
    let (found, (function, numbers), (text, limit)) = (groups.len(), function, limit);
    let mut rows = vec![];
    for (key, bytes) in groups.into_iter().take(limit) {
        let row = |numbers: &[usize]| {
            let key = key.iter().map(|x| x.to_string());
            key.chain(numbers.iter().map(usize::to_string)).collect()
        };
        if function.contains("tail") {
            let last = bytes.iter().rev().take(2);
            rows.extend(last.map(|bytes| row(&[*bytes])));
        } else {
            let max = *bytes.iter().max().unwrap();
            rows.push(row(&[bytes.len(), max][..numbers.len()]));
        }
    }
    let names = &["x", "y"][..keys];
    let columns = names.iter().map(|x| (x.to_string(), Key));
    let columns = columns.chain(numbers.iter().map(|x| (x.to_string(), Number)));
    let columns = columns.collect();
    let mut returned = Table { columns, rows };
    let filter = if filtered { "kind=login | " } else { "" };
    let mut query = format!("{filter}groupBy([{}]{function}{text})", names.join(", "));
    let mut whole = usize::MAX;
    for (i, stage) in iter::zip(1.., stages) {
        let (text, below) = returned.run(stage, i);
        query = format!("{query} | {text}");
        whole = whole.min(below);
    }
    Search {
        query,
        keys,
        limit,
        whole,
        returned,
        groups: found,
    }
}

impl Search {
    /// Whether the limit may have been reached, for someone who sees the query and the rows.
    ///
    /// Go back from the last stage. If it returns all rows it receives, or fewer rows than its own
    /// limit came back, it received just the rows that came back, and so on for the stage before
    /// it. Any other stage may have received any number of groups. So either the rows are those of
    /// the `groupBy`, or there may be more groups than the limit.
    /// The `groupBy` returns at least one row for each group. Rows that agree in all of its keys
    /// are one group. If a key is gone or renamed, each row may be a group of its own.
    fn open(&self) -> bool {
        let Table { columns, rows } = &self.returned;
        let keys = (0..columns.len()).filter(|x| columns[*x].1 == Key);
        let keys: Vec<_> = keys.collect();
        let shown = rows
            .iter()
            .map(|row| keys.iter().map(|x| &row[*x]).collect());
        let shown: BTreeSet<Vec<_>> = shown.collect();
        let all = keys.len() == self.keys;
        let groups = if all { shown.len() } else { rows.len() };
        rows.len() >= self.whole || groups >= self.limit
    }
}

fn assess(query: &str, result: Value) -> AssessResult {
    let request = AssessRequest {
        schema_version: 1,
        id: None,
        query: query.into(),
        result,
        context: Context::default(),
    };
    cqlmatic::assess::assess(request, None)
}

/// What a result warns about.
fn warnings(result: &AssessResult) -> Vec<&Diagnostic> {
    let findings = result.findings.iter();
    findings.filter(|x| x.severity != Severity::Info).collect()
}

/// Whether one of the warnings is about the limit of a `groupBy`.
fn doubts_the_groups(result: &AssessResult) -> bool {
    let mut warnings = warnings(result).into_iter();
    warnings.any(|x| x.message.contains("groupBy"))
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

/// Nothing else is wrong with these results: every row has a value in every column, no count is
/// zero, and no other limit is open. So there is nothing to warn about.
#[test]
fn a_group_limit_that_was_not_reached_does_not_make_a_result_inconclusive() {
    holds([1000, 10], parts(KEEP.to_vec()), |parts| {
        let search = search(parts);
        if search.returned.rows.is_empty() || search.open() {
            return Ok(false);
        }
        let (query, limit, groups) = (&search.query, search.limit, search.groups);
        // The events agree with what the reader worked out.
        prop_assert!(groups < limit, "{query}\nhas {groups} groups");
        let rows = search.returned.json();
        let result = assess(query, rows.clone());
        let warnings = warnings(&result);
        prop_assert!(
            result.outcome == AssessOutcome::NoFindings && warnings.is_empty(),
            "\n{query}\nreturned {rows}\nThese are all of the groups, fewer than {limit}. The \
             outcome is {:?}\n{warnings:#?}",
            result.outcome
        );
        // A last `groupBy` counts only with `limit=max`. The others are the easy part.
        Ok(query.contains(") | ") || query.contains("max)"))
    });
}

#[test]
fn a_group_limit_that_may_have_been_reached_makes_a_result_inconclusive() {
    let stages = [&KEEP[..], &LOSE].concat();
    holds([1000, 4], parts(stages), |parts| {
        let search = search(parts);
        // Without a row there is nothing to count, and the outcome is open for that reason.
        let empty = search.returned.rows.is_empty();
        if !empty && !search.open() {
            return Ok(false);
        }
        let (query, limit) = (&search.query, search.limit);
        let rows = search.returned.json();
        let result = assess(query, rows.clone());
        let (outcome, findings) = (result.outcome, &result.findings);
        prop_assert!(
            outcome == AssessOutcome::Inconclusive && (empty || doubts_the_groups(&result)),
            "\n{query}\nreturned {rows}\nThe limit of {limit} groups may have been reached, or no \
             row came back. The outcome is {outcome:?}\n{findings:#?}"
        );
        Ok(!empty)
    });
}

fn counted(groups: usize) -> Value {
    let rows = (0..groups).map(|i| json!({"x": format!("a{i}"), "_count": "3"}));
    json!({ "result": rows.collect::<Vec<_>>() })
}

/// `limit=max` stands for a number that only the target knows. The default is the bound for it.
/// From 10,000 rows on every outcome is inconclusive, so there only the warnings can tell.
#[test]
fn the_default_group_limit_and_max_are_open_from_20000_groups() {
    for query in [
        "groupBy([x])",
        "groupBy([x], limit=max)",
        "groupBy([x]) | select([x, _count])",
        "groupBy([x], limit=max) | select([x, _count])",
    ] {
        for (groups, outcome, expected) in [
            (9_999, AssessOutcome::NoFindings, &[][..]),
            (19_999, AssessOutcome::Inconclusive, &["RESULT_ROW_LIMIT"]),
        ] {
            let result = assess(query, counted(groups));
            let codes: Vec<_> = warnings(&result).iter().map(|x| &*x.code).collect();
            assert_eq!((result.outcome, &*codes), (outcome, expected), "{query}");
        }
        let result = assess(query, counted(GROUPS));
        assert_eq!(result.outcome, AssessOutcome::Inconclusive, "{query}");
        assert!(doubts_the_groups(&result), "{query}: {:?}", result.findings);
    }
}

/// `sort`, `head` and `table` return at most 200 rows if the query does not say how many.
#[test]
fn a_default_row_limit_leaves_the_group_limit_open_from_200_rows() {
    for stage in ["sort(_count)", "head()", "table([x, _count])"] {
        let query = format!("groupBy([x], limit=1000) | {stage}");
        let below = assess(&query, counted(199));
        let findings = &below.findings;
        assert_eq!(
            below.outcome,
            AssessOutcome::NoFindings,
            "{query}: {findings:?}"
        );
        let reached = assess(&query, counted(200));
        assert_eq!(reached.outcome, AssessOutcome::Inconclusive, "{query}");
        assert!(
            doubts_the_groups(&reached),
            "{query}: {:?}",
            reached.findings
        );
    }
}
