//! Rules for checking a query against a map and saved results, tried on generated ones. Every run
//! uses the same inputs; `PROPTEST_CASES` and `PROPTEST_RNG_SEED` give more or other ones.
use cqlmatic::{app::*, contracts::*, environment::*, inventory::*};
use proptest::{collection::*, option::weighted, prelude::*, sample::*, test_runner::*};
use serde_json::{Value, from_value, json};
use std::{cell::Cell, collections::*, fmt::Debug, iter, ops::Range};

type Name = &'static str;
const TAGS: [Name; 3] = ["#repo", "#type", "#event_simpleName"];
/// Names for each tag. `other` is in no map, and stands for every name that is not listed.
const NAMES: [&[Name]; 3] = [
    &["repo_a", "repo_b", "other"],
    &["type_a", "type_b", "other"],
    &["ProcA", "ProcB", "DnsC", "ProcZ", "proca", "other"],
];
/// The repositories and types that maps and saved results know. An empty name is any.
const SOURCES: [[Name; 2]; 5] = [
    ["repo_a", ""],
    ["repo_a", "type_a"],
    ["repo_a", "type_b"],
    ["", "type_a"],
    ["repo_b", "type_b"],
];
const FIELDS: [Name; 3] = ["userName", "hostName", "portNumber"];
/// A read of each field. Maps know a user Alice, and portNumber is a field as well as a value.
const READS: [Name; 3] = ["userName=alice", "hostName=portNumber", "portNumber=*"];

/// Events, one bit for each combination of the names above.
type Events = u64;

/// The name that an event has for a tag.
fn name(tag: usize, event: usize) -> Name {
    NAMES[tag][event / [18, 6, 1][tag] % NAMES[tag].len()]
}

fn events(tag: usize, wanted: impl Fn(&str) -> bool) -> Events {
    let wanted = (0..54).filter(|event| wanted(name(tag, *event)));
    wanted.fold(0, |all, event| all | 1 << event)
}

/// A filter as a query spells it, the events it can let through, and the events it can drop.
type Filter = (String, Events, Events);

fn named(tag: usize, name: Name) -> Filter {
    let lets = events(tag, |x| x == name);
    (format!("{}={name}", TAGS[tag]), lets, !lets)
}

fn or(any: Vec<Filter>) -> Filter {
    let any = any.into_iter();
    let any = any.reduce(|x, y| (x.0 + " or " + &y.0, x.1 | y.1, x.2 & y.2));
    let (text, lets, drops) = any.unwrap();
    (format!("({text})"), lets, drops)
}

fn and(all: Vec<Filter>) -> Filter {
    let all = all.into_iter();
    let all = all.reduce(|x, y| (x.0 + " and " + &y.0, x.1 & y.1, x.2 | y.2));
    let (text, lets, drops) = all.unwrap();
    (format!("({text})"), lets, drops)
}

/// Terms on the event name, for a NAME that starts with START, and the names each one accepts.
/// Pipes mark the functions, which need a pipeline stage of their own.
const TERMS: [(Name, Accepts); 12] = [
    ("TAG=START*", STARTS),
    ("TAG=/^START/", STARTS),
    ("TAG=*", |_, _| true),
    ("TAG=NAME", SAME),
    ("| in(TAG, values=[NAME, DnsC]) |", LISTED),
    ("| in(TAG, values=[NAME], ignoreCase=true) |", ANY_CASE),
    ("| in(TAG, values=[\"START*\"]) |", STARTS),
    ("| wildcard(field=TAG, pattern=\"START*\") |", STARTS),
    ("| regex(\"^START\", field=TAG) |", STARTS),
    ("| text:startsWith(TAG, substring=\"START\") |", STARTS),
    ("| test(TAG==\"NAME\") |", SAME),
    ("| test(getField(\"TAG\")==\"NAME\") |", SAME),
];
type Accepts = fn(&str, &str) -> bool;
const SAME: Accepts = |x, name| x == name;
const STARTS: Accepts = |x, name| x.starts_with(&name[..3]);
const LISTED: Accepts = |x, name| x == name || x == "DnsC";
const ANY_CASE: Accepts = |x, name| x.eq_ignore_ascii_case(name);
/// Rows of the table: comparisons, those that keep a selection closed, an exact name, terms with
/// full names, `in()` with full names, and functions.
const COMPARISONS: Range<usize> = 0..4;
const CLOSED: Range<usize> = 2..4;
const NAME: Range<usize> = 3..4;
const LITERAL: Range<usize> = 3..6;
const IN: Range<usize> = 4..6;
const FUNCTIONS: Range<usize> = 4..12;

fn term(rows: Range<usize>) -> impl Strategy<Value = Filter> + Clone {
    let names = select(&["ProcA", "ProcA", "ProcB", "ProcB", "DnsC", "proca"][..]);
    (rows, names).prop_map(|(row, name)| {
        let (text, accepts) = TERMS[row];
        let text = text.replace("TAG", TAGS[2]).replace("NAME", name);
        let lets = events(2, |x| accepts(x, name));
        (text.replace("START", &name[..3]), lets, !lets)
    })
}

/// The same term with `!=`, or with `!` before the function.
fn opposite((text, lets, drops): Filter) -> Filter {
    let [from, to] = [["=", "!="], ["| ", "| !"]][usize::from(text.starts_with('|'))];
    (text.replacen(from, to, 1), drops, lets)
}

fn function() -> impl Strategy<Value = Filter> {
    prop_oneof![term(FUNCTIONS), term(FUNCTIONS).prop_map(opposite)]
}

/// A filter on another field. It can let every event through, and it can drop every event.
fn other() -> Just<Filter> {
    Just(("@rawstring=x".into(), !0, !0))
}

/// Filters that list the events they let through or drop, and an `or` with another field, which can
/// let every event through.
fn lists() -> impl Strategy<Value = Filter> {
    let names = vec(prop_oneof![3 => term(NAME), 1 => other()], 2..=3);
    prop_oneof![1 => term(IN), 1 => term(IN).prop_map(opposite), 2 => names.prop_map(or)]
}

/// Those, and a single name. All of them say by name which events they let through.
fn sure() -> impl Strategy<Value = Filter> {
    prop_oneof![1 => term(CLOSED), 4 => lists()]
}

/// These filters joined with `or` and `and` at any depth, and negated with this weight.
fn tree(leaf: BoxedStrategy<Filter>, negated: u32) -> impl Strategy<Value = Filter> {
    leaf.prop_recursive(2, 6, 3, move |inner| {
        let some = vec(inner.clone(), 1..=2).prop_map(or);
        let not = (select(&["NOT ", "!"][..]), some);
        let not = not.prop_map(|(not, (text, lets, drops))| (not.to_string() + &text, drops, lets));
        let inner = vec(inner, 2..=3);
        prop_oneof![3 => inner.clone().prop_map(or), 1 => inner.prop_map(and), negated => not]
    })
}

/// Comparisons of the event name and of another field, joined and negated at any depth.
fn comparisons() -> impl Strategy<Value = Filter> {
    let negated = term(COMPARISONS).prop_map(opposite);
    let leaf = prop_oneof![3 => term(NAME), 2 => term(COMPARISONS), 1 => negated, 1 => other()];
    tree(leaf.boxed(), 1)
}

/// Those of them that keep the selection closed.
fn closed() -> impl Strategy<Value = Filter> {
    tree(prop_oneof![4 => term(CLOSED), 1 => other()].boxed(), 0)
}

/// Some of these arms pass their events on and some end in `false`. One more can keep or drop the
/// rest.
fn arms(arm: impl Strategy<Value = Filter>) -> impl Strategy<Value = Vec<(Filter, bool)>> {
    let passes = select(&[true, true, true, false][..]);
    let rest = weighted(0.6, (Just(("*".into(), !0, 0)), passes.clone()));
    (vec((arm, passes), 1..=3), rest).prop_map(|(mut arms, rest)| {
        arms.extend(rest);
        arms
    })
}

/// A `case` with these arms. An event that one of them drops goes on to the next one.
fn case(arm: impl Strategy<Value = Filter>) -> impl Strategy<Value = Filter> {
    arms(arm).prop_map(|arms| {
        let (mut text, mut lets, mut drops) = (String::new(), 0, !0);
        for ((filter, x, y), passes) in arms {
            let filter = filter.trim_matches(['|', ' ']);
            if passes {
                text += &format!("{filter} | kind := 1; ");
                (lets, drops) = (lets | x, drops & y);
            } else if filter == "*" {
                text += "false; ";
            } else {
                text += &format!("{filter} | false; ");
            }
        }
        (format!("| case {{ {text}}} |"), lets, drops)
    })
}

/// A `match` on this tag, with a comparison of the tag for each arm. An arm takes every event that
/// it matches, also if it drops them. Arms after a catch-all are still written to test that they
/// do not change which events can ground the query.
fn matched(tag: usize, arm: impl Strategy<Value = Filter>) -> impl Strategy<Value = Filter> {
    arms(arm).prop_map(move |arms| {
        let (mut text, mut lets, mut left) = (String::new(), 0, events(tag, |_| true));
        for ((filter, x, y), passes) in arms {
            let end = ["false", "kind := 1"][usize::from(passes)];
            text += &format!("{filter} => {end}; ");
            if passes {
                lets |= left & x;
            }
            left &= y;
        }
        let text = text.replace(&format!("{}=", TAGS[tag]), "");
        (format!("| {} match {{ {text}}} |", TAGS[tag]), lets, !lets)
    })
}

/// A `case` with these arms, or a `match` on the event name.
fn branches(arm: impl Strategy<Value = Filter>) -> impl Strategy<Value = Filter> {
    prop_oneof![case(arm), matched(2, term(COMPARISONS))]
}

/// Those, or a `match` on the repository.
fn any_branches(arm: impl Strategy<Value = Filter>) -> impl Strategy<Value = Filter> {
    let repo = select(vec![
        named(0, "repo_a"),
        named(0, "repo_b"),
        named(0, "other"),
    ]);
    prop_oneof![4 => branches(arm), 1 => matched(0, repo)]
}

/// These steps, or one with a parameter that has nothing to do with the event.
fn steps(steps: impl Strategy<Value = Filter>) -> impl Strategy<Value = Option<Filter>> {
    let parameter = Just(("| head(?{limit=5}) |".into(), !0, 0));
    weighted(0.4, prop_oneof![3 => steps, 1 => parameter])
}

/// The repository and the type, or two types, that a query names, if any.
fn source() -> impl Strategy<Value = Vec<Filter>> {
    let repo = prop_oneof![4 => Just(named(0, "repo_a")), 1 => Just(named(0, "repo_b"))];
    let kind = select(vec![named(1, "type_a"), named(1, "type_b")]);
    let kinds = prop_oneof![2 => kind.clone(), 1 => vec(kind, 2).prop_map(or)];
    let filters = (weighted(0.8, repo), weighted(0.7, kinds));
    filters.prop_map(|(repo, kinds)| repo.into_iter().chain(kinds).collect())
}

fn reads() -> impl Strategy<Value = Vec<Filter>> {
    let reads = subsequence(&READS[..], 1..=2);
    reads.prop_map(|reads| reads.iter().map(|x| (x.to_string(), !0, !0)).collect())
}

/// These filters side by side, or each in a stage of its own.
fn query(filters: &[Filter], piped: bool) -> String {
    let texts: Vec<_> = filters.iter().map(|x| &*x.0).collect();
    let text = texts.join(if piped { " | " } else { " " });
    let stages = text.split('|').map(str::trim).filter(|x| !x.is_empty());
    stages.collect::<Vec<_>>().join(" | ")
}

/// A query, and the events that it lets through.
type Query = (String, Events);

/// Queries that name a source and then have one or two of these filters and some reads in any order,
/// perhaps between two of the steps that `branches` makes.
fn queries(
    before: impl Strategy<Value = Option<Filter>>,
    filter: impl Strategy<Value = Filter>,
    after: impl Strategy<Value = Option<Filter>>,
) -> impl Strategy<Value = Query> {
    let block = (vec(filter, 1..=2), reads()).prop_map(|(x, reads)| [x, reads].concat());
    let filters = (source(), before, block.prop_shuffle(), after, any::<bool>());
    filters.prop_map(|(source, before, block, after, piped)| {
        let filters = [source, Vec::from_iter(before), block, Vec::from_iter(after)].concat();
        (query(&filters, piped), and(filters).1)
    })
}

/// The same queries, half of them with a comment and with one name in quotes or in need of them.
fn spelled(queries: impl Strategy<Value = Query>) -> impl Strategy<Value = Query> {
    let [block, line] = ["/* why? // | */ ", "// why? /* |\n"];
    let spelling = select(vec![(block, "\"DnsC\""), (line, "\"Dns C?\"")]);
    let spelling = weighted(0.5, (spelling, any::<Index>()));
    (queries, spelling).prop_map(|((query, lets), spelling)| {
        let mut query = query.replace("=portNumber", "=web1");
        if let Some(((comment, name), place)) = spelling {
            let mut stages: Vec<_> = query.split(" | ").map(String::from).collect();
            let place = place.index(stages.len());
            stages[place].insert_str(0, comment);
            query = stages.join(" | ").replace("^Pro", "^Pro.?");
            query = query.replace("\"DnsC\"", "DnsC").replace("DnsC", name);
        }
        (query, lets)
    })
}

/// The repository and the type that a query names, or the first of two types.
fn named_source(query: &str) -> [Name; 2] {
    [0, 1].map(|tag| {
        let named = |name: &&&str| query.contains(&format!("{}={name}", TAGS[tag]));
        NAMES[tag].iter().find(named).copied().unwrap_or("")
    })
}

/// Whether a query leaves open which source it selects. With two types it does, and without a
/// `#repo` it does unless a single name or functions select its events.
fn open(query: &str) -> bool {
    let names = query.matches("#event_simpleName=").count();
    let several = names > 1 || query.contains("#event_simpleName=*") || query.contains(" or ");
    several && !query.contains("#repo") || query.contains(" or #type")
}

/// What a map or the saved results know: the repository and type of a source, an event, with an
/// empty name for any, the fields that were seen there, and a note. In a map the note tells why the
/// other fields are missing: they are measured as absent, unlisted, or unlisted in a partial
/// listing. The note of a saved result tells whether its query named the event.
type Seen = Vec<([Name; 2], Name, Vec<Name>, Name)>;

/// Maps, which know each source once.
fn maps(fields: Range<usize>) -> impl Strategy<Value = Seen> {
    let events = select(&["", "ProcA", "ProcB"][..]);
    let notes = select(&["absent", "unlisted", "partial"][..]);
    let fields = subsequence(&FIELDS[..], fields);
    let record = (select(&SOURCES[..]), events, fields, notes);
    vec(record, 0..=6).prop_map(|mut map| {
        map.sort();
        map.dedup_by_key(|x| x.0);
        map
    })
}

fn environment() -> EnvironmentId {
    from_value(json!({"cloud": "us1", "tenant": "0".repeat(32), "view": "all"})).unwrap()
}

fn pack(map: &Seen) -> Pack {
    let window = "2026-01-01T00:00:00Z/2026-01-08T00:00:00Z";
    let mut data = PackData::default();
    // A source that refers to a partial `fieldset` record has an incomplete listing of its fields.
    for (id, coverage) in [("prov:map", "complete"), ("prov:fieldset", "partial")] {
        data.provenance.push(json!({
            "id": id, "source_type": "ngsiem-api", "canonical_source": "synthetic",
            "retrieved_at": "2026-01-09T00:00:00Z", "redaction_status": "none",
            "coverage_status": coverage, "observation_window": window,
        }));
    }
    for (i, ([repo, kind], event, fields, note)) in map.iter().enumerate() {
        let [repo, kind, event] = [repo, kind, event].map(|x| (!x.is_empty()).then_some(x));
        let listing = ["prov:map", "prov:fieldset"][usize::from(*note == "partial")];
        data.sources.push(json!({
            "id": format!("env:repo:s{i}"), "kind": "repo", "name": "source",
            "selectors": {"repo": repo, "type": kind, "event_family": event},
            "inventory_status": "observed-only", "evidence": {"observed": true},
            "provenance_ids": ["prov:map", listing],
        }));
        for field in FIELDS.into_iter().chain([TAGS[2]]) {
            let observed = field == TAGS[2] || fields.contains(&field);
            if observed || *note == "absent" {
                data.fields.push(json!({
                    "id": format!("env:field:s{i}:{field}"), "source_id": format!("env:repo:s{i}"),
                    "path": field, "data_type": "string", "is_tag": field == TAGS[2],
                    "evidence_kind": "observed", "coverage": {"observed": observed},
                    "observation_window": window, "provenance_ids": ["prov:map"],
                }));
            }
        }
        // A value seen in one event says nothing about the values in another.
        if fields.contains(&"userName") && event.is_none() {
            data.values.push(json!({
                "id": format!("env:value:s{i}"), "field_id": format!("env:field:s{i}:userName"),
                "value": "Alice", "value_kind": "sample", "vocabulary": "sampled",
                "evidence_kind": "observed", "provenance_ids": ["prov:map"],
            }));
        }
    }
    Pack::new(environment(), "2026-01-10T00:00:00Z".into(), data).unwrap()
}

/// The map with the complete list of event names for each of its sources, as this query spells
/// them. A source that is limited to one event lists that one.
fn with_lists(pack: Pack, lists: &[Vec<Name>], query: &str) -> Pack {
    let mut data = pack.data;
    for (source, list) in iter::zip(&mut data.sources, lists) {
        let event = source["selectors"]["event_family"].as_str();
        let mut names = event.map_or(list.clone(), |event| vec![event]);
        // `spelled` writes one of the names in another way.
        let renamed = |name: &&mut &str| **name == "DnsC" && query.contains("Dns C?");
        for name in names.iter_mut().filter(renamed) {
            *name = "Dns C?";
        }
        let names = json!({"field": TAGS[2], "values": names, "truncated": false});
        source["relationship"] = json!({ "record_kinds": [names] });
    }
    Pack::new(pack.environment, pack.created_at, data).unwrap()
}

/// Saves a result of one row, an event of this source, for a query. Some queries are refused.
fn save(query: &str, source: [Name; 2], row: Value) -> Result<QueryObservation, Diagnostic> {
    save_rows(query, source, json!([row]))
}

fn save_rows(query: &str, source: [Name; 2], rows: Value) -> Result<QueryObservation, Diagnostic> {
    let [repo, kind] = source.map(|x| (!x.is_empty()).then_some(x));
    QueryObservation::from_result(
        query.as_bytes(),
        json!({ "result": rows }).to_string().as_bytes(),
        environment(),
        from_value(json!({"repo": repo, "type": kind})).unwrap(),
        "2026-02-01T00:00:00Z".into(),
        "2026-02-02T00:00:00Z".into(),
        "2026-02-03T00:00:00Z".into(),
        QueryResultAssertion::ExactQueryResultTargetWindow,
        concat!(env!("CARGO_MANIFEST_DIR"), "/result").into(),
    )
}

fn saved((source, event, fields, note): &([Name; 2], Name, Vec<Name>, Name)) -> QueryObservation {
    let [repo, kind] = *source;
    let named = [repo, kind, if *note == "named" { event } else { "" }];
    let named = iter::zip(TAGS, named).filter(|x| !x.1.is_empty());
    let query: String = named.map(|(tag, name)| format!("{tag}={name} ")).collect();
    let row = fields.iter().chain([&TAGS[2]]).map(|field| (field, event));
    save(&query, *source, json!(row.collect::<BTreeMap<_, _>>())).unwrap()
}

/// A strict check here accepts mixed record types and partial maps, so that nothing but missing
/// evidence keeps a query from being ready.
fn check(query: &str, strict: bool, pack: &Pack, saved: &[QueryObservation]) -> Analysis {
    check_saved(query, strict, Some(pack), saved)
}

fn check_saved(
    query: &str,
    strict: bool,
    pack: Option<&Pack>,
    saved: &[QueryObservation],
) -> Analysis {
    let identity = environment();
    let request = json!({"schema_version": 1, "query": query, "context": {
        "require_observed": strict, "accept_mixed_record_kinds": strict,
        "accept_partial_coverage": strict,
    }});
    let evidence = GroundingEvidence {
        environment: &identity,
        active_pack: pack,
        query_observations: saved,
        captured_observations: &[],
        capabilities: None,
        inventory: None,
    };
    let result = check_with_evidence(from_value(request).unwrap(), pack, Some(evidence));
    assert_eq!(result.validation.status, Acceptance::Accepted, "{query}");
    result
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

/// Findings about the filter itself and the summary of unanswered warnings.
const ABOUT_THE_FILTER: [Name; 8] = [
    "CQL_TAG_FILTER_ORDER",   // where a filter on a tag belongs
    "CQL_CASE_NO_DEFAULT",    // a `case` or `match` drops the events that no arm names
    "CQL_TARGET_REQUIREMENT", // the platform version that `wildcard()` needs
    "CQL_FILTER_CONTRADICTION",
    "CQL_FILTER_NO_EFFECT",
    "CQL_OR_NO_EFFECT",
    "CQL_UNREACHABLE_BRANCH",
    "CQL_ANSWER_REQUIRED",
];

/// A filter warning can block a query even when its evidence is sufficient.
fn outcome_without_filter_warnings(result: &Analysis) -> Outcome {
    let mut blockers = result
        .diagnostics
        .iter()
        .filter(|d| is_unanswered_blocking(d));
    if result.outcome == Outcome::NeedsFix
        && blockers
            .next()
            .is_some_and(|d| ABOUT_THE_FILTER.contains(&d.code.as_str()))
        && blockers.all(|d| ABOUT_THE_FILTER.contains(&d.code.as_str()))
    {
        Outcome::Ready
    } else {
        result.outcome.clone()
    }
}

/// In an ordinary check, filters on the event name never change what is reported about the map.
/// They must not hide a misspelled field, for example.
#[test]
fn an_event_filter_changes_no_finding_about_the_map() {
    let arm = prop_oneof![3 => comparisons(), 1 => function()];
    let filter = prop_oneof![4 => comparisons(), 2 => function(), 2 => branches(arm)];
    let added = vec((filter, any::<Index>()), 1..=2);
    let inputs = (maps(1..4), source(), reads(), added, any::<bool>());
    holds([500, 3], inputs, |(map, source, reads, added, piped)| {
        let mut filters = [source, reads.clone()].concat();
        let without = query(&filters, piped);
        for (filter, place) in added {
            // What a function, `case` or `match` reads is checked with the names of the source that
            // stand before it, so it goes after all of them.
            let late = filter.0.starts_with('|');
            let room = if late { reads.len() } else { filters.len() };
            filters.insert(filters.len() - place.index(room + 1), filter);
        }
        let with = query(&filters, piped);
        let pack = pack(&map);
        let [before, after] = [&without, &with].map(|query| {
            let found = check(query, false, &pack, &[]).diagnostics.into_iter();
            let found = found.filter(|x| !ABOUT_THE_FILTER.contains(&&*x.code));
            found.map(|x| [x.code, x.message]).collect::<Vec<_>>()
        });
        prop_assert!(
            before == after,
            "\n{with}\nmap: {map:?}\nwithout the event filter: {before:#?}\nwith it: {after:#?}"
        );
        Ok(!before.is_empty())
    });
}

/// An `or` that names repo_a in every branch, first, last or in between, alone or beside one of these
/// types, filters on the event and other fields. One branch in four is such an `or` itself.
fn repeating(kinds: &'static [Name]) -> impl Strategy<Value = Filter> {
    let event = prop_oneof![3 => term(NAME), 1 => comparisons()];
    let branch = (select(kinds), weighted(0.6, event), weighted(0.2, reads()));
    let branch = branch.prop_map(|(kind, event, reads)| {
        let kind = (!kind.is_empty()).then(|| named(1, kind));
        let source = iter::once(named(0, "repo_a")).chain(kind);
        Vec::from_iter(source.chain(event).chain(reads.into_iter().flatten()))
    });
    let branch = branch.prop_shuffle().prop_map(and);
    let branch = branch.prop_recursive(2, 1, 2, |inner| {
        let inner = (vec(inner, 2..=3).prop_map(or), weighted(0.5, comparisons()));
        let inner = inner.prop_map(|(or, event)| Vec::from_iter(iter::once(or).chain(event)));
        inner.prop_shuffle().prop_map(and)
    });
    vec(branch, 2..=3).prop_map(or)
}

/// The same branches without this filter. A branch that has no other lets every event through.
fn without((text, lets, drops): Filter, (filter, ..): &Filter) -> Filter {
    let [first, later] = [format!("{filter} and "), format!(" and {filter}")];
    let text = text.replace(&first, "").replace(&later, "");
    (text.replace(filter, "*"), lets, drops)
}

/// A query whose `or` repeats the same `#repo`, or the same `#repo` and `#type`, in every branch
/// gets the same findings about the map as the query that writes them once in front of the `or`.
#[test]
fn repeating_the_source_in_every_branch_changes_no_finding_about_the_map() {
    // Left out are functions, which cannot stand in an `or`, and branches that name different
    // repositories, which is another question.
    let source = [named(0, "repo_a"), named(1, "type_a"), named(1, "type_b")];
    let kinds = [&[""][..], &["type_a"], &["", "type_a", "type_b"]];
    let group = select(kinds.to_vec()).prop_flat_map(repeating);
    let map = maps(0..4).prop_filter("knows a source", |map| !map.is_empty());
    // The saved results are all from repo_a.
    let event = select(&["ProcA", "ProcB"][..]);
    let fields = subsequence(&FIELDS[..], 2..4);
    let result = (select(&SOURCES[..3]), event, fields, Just("named"));
    // Whether `#repo` stands in front as well, where the `or` goes, whether it is negated, and
    // pipes. Neither query names a source in a negated `or`.
    let not = select(&["", "", "", "", "!"][..]);
    let style = (any::<bool>(), any::<Index>(), not, any::<bool>());
    let inputs = (map, vec(result, 0..=5), group, reads(), style);
    for (strict, counts) in [(false, [300, 22]), (true, [400, 28])] {
        holds(counts, &inputs, |(map, results, group, reads, style)| {
            let (front, place, not, piped) = style;
            // Every branch names the repository once and a type at most once. So a type that all of
            // them name is there as often as the repository.
            let times = |x: &Filter| group.0.matches(&*x.0).count();
            let shared = source.iter().filter(|x| times(x) == times(&source[0]));
            let mut once: Vec<_> = shared.cloned().collect();
            once.push(once.iter().fold(group.clone(), without));
            let front = &source[..usize::from(front)];
            let (before, after) = reads.split_at(place.index(reads.len() + 1));
            let [once, repeated] = [&and(once), &group].map(|(or, ..)| {
                let or = (format!("{not}{or}"), !0, !0);
                query(&[front, before, &[or], after].concat(), piped)
            });
            let pack = pack(&map);
            let saved: Vec<_> = results.iter().map(saved).collect();
            let [expected, answer] = [&once, &repeated].map(|query| {
                let result = check(query, strict, &pack, &saved);
                let outcome = outcome_without_filter_warnings(&result);
                let found = result.diagnostics.into_iter();
                let found = found.filter(|x| !ABOUT_THE_FILTER.contains(&&*x.code));
                // A message repeats the filters in the order of the query.
                let found: Vec<_> = found
                    .map(|x| {
                        let mut words: Vec<_> = x
                            .message
                            .split([' ', ';', '.'])
                            .map(str::to_owned)
                            .collect();
                        words.sort();
                        (x.code, words)
                    })
                    .collect();
                let known = result.grounding;
                let unmet = [known.missing, known.conflicting, known.stale];
                (outcome, found, unmet, known.basis)
            });
            prop_assert!(
                expected == answer,
                "\n{repeated}\nmap: {map:?}\nsaved results: {results:?}\nstrict: {strict}\ngets \
                 {answer:#?}\nand\n{once}\ngets {expected:#?}"
            );
            // Only a check that sees which source the `or` names can say these.
            let ready = expected.0 == Outcome::Ready;
            let lacks = expected
                .1
                .iter()
                .any(|(code, _)| code == "CQL_UNMAPPED_FIELD");
            Ok(if strict { ready } else { lacks })
        });
    }
}

#[test]
fn other_leading_filters_can_exclude_the_same_type_repository_in_any_position() {
    let map = pack(&vec![
        (["repo_a", "type_a"], "", vec![], "unlisted"),
        (["repo_a", "type_b"], "", vec![], "unlisted"),
        (["repo_b", "type_b"], "", vec![], "unlisted"),
    ]);
    let filter = select(vec![
        opposite(named(0, "repo_b")),
        opposite(named(1, "type_b")),
        and(vec![
            opposite(named(0, "repo_b")),
            opposite(named(1, "other")),
        ]),
    ]);
    holds(
        [40, 1],
        (filter, any::<bool>(), any::<bool>()),
        |(filter, piped, first)| {
            let mut filters = [named(0, "repo_a"), filter];
            if first {
                filters.swap(0, 1);
            }
            let query = format!("{} | count()", query(&filters, piped));
            let result = check(&query, false, &map, &[]);
            prop_assert!(
                result
                    .diagnostics
                    .iter()
                    .all(|diagnostic| diagnostic.code != "CQL_SAME_TYPE_SOURCE"),
                "{query}: {:?}",
                result.diagnostics
            );
            Ok(true)
        },
    );
}

/// A strict check calls a query ready only if, for every field the query reads, the map or a saved
/// result shows that field in an event that the query's filters let through. The sources of the map
/// have some of these `fields`. If there are none, the map knows just the source that the query
/// names, and the filters are `sure`: then a strict check also calls the query ready whenever saved
/// results for exactly that source show every field in such events. In half of the maps the sources
/// list all the event names that they were seen with, as measured ones do. Their fields were seen
/// in those events. The searches behind the results are newer.
fn strict(counts: [u32; 2], fields: Option<Range<usize>>, queries: impl Strategy<Value = Query>) {
    let sure = fields.is_none();
    // Most results are for the source that the query names.
    let source = weighted(0.2, select(&SOURCES[..]));
    let event = select(&["ProcA", "ProcB"][..]);
    let notes = select(&["named", "named", "named", "unnamed"][..]);
    let results = (source, event, subsequence(&FIELDS[..], 2..4), notes);
    let lists = vec(subsequence(NAMES[2], 1..=NAMES[2].len()), 6);
    let map = (maps(fields.unwrap_or(0..1)), weighted(0.5, lists));
    let inputs = (map, vec(results, 0..=5), queries);
    holds(counts, inputs, |(map, results, (query, lets))| {
        let (mut map, lists) = map;
        let own = named_source(&query);
        let results = results.into_iter();
        let results = results.map(|x| (x.0.unwrap_or(own), x.1, x.2, x.3));
        let results: Seen = results.filter(|x| x.0 != ["", ""]).collect();
        if sure {
            map = vec![(own, "", vec![], "unlisted")];
        }
        // Fields that are shown where the filters let nothing through, and those shown elsewhere.
        let [mut ruled_out, mut shown, mut enough] = [(); 3].map(|_| BTreeSet::<Name>::new());
        for (i, (source, event, fields, note)) in map.iter().chain(&results).enumerate() {
            let from = iter::zip(0..3, [source[0], source[1], event]);
            let from = from.map(|(tag, name)| events(tag, |x| ["", x].contains(&name)));
            let list = lists.as_ref().filter(|_| i < map.len() && event.is_empty());
            let from = from.chain(list.map(|lists| events(2, |x| lists[i].contains(&x))));
            if from.fold(lets, |all, events| all & events) == 0 {
                ruled_out.extend(fields);
            } else {
                shown.extend(fields);
                enough.extend(fields.iter().filter(|_| *source == own && *note == "named"));
            }
        }
        let read = |x: &Name| query.contains(&format!("{x}="));
        let read: BTreeSet<_> = FIELDS.into_iter().filter(read).collect();
        // `in()` says nothing by name if a name needs quotes.
        let enough = sure && read.is_subset(&enough) && !open(&query) && !query.contains("C?");
        // Nor does an alternative for an event that neither the map nor a saved result has.
        let found = |event: &Name| {
            let mut results = results.iter();
            results.any(|x| x.0 == own && x.1 == *event && x.3 == "named")
        };
        let enough = enough
            && lists.as_ref().is_none_or(|lists| {
                let mut names = NAMES[2].iter().filter(|name| query.contains(**name));
                names.all(|name| lists[0].contains(name) || found(name))
            });
        // Only evidence that the filters rule out can mislead the check. Filters that contradict
        // each other rule out all of it, but that is a mistake in the query. A regex is not
        // compared with the listed names.
        let open_list = lists.is_some() && query.contains("/^");
        if lets == 0 || open_list || !enough && read.is_disjoint(&ruled_out) {
            return Ok(false);
        }
        let saved: Vec<_> = results.iter().map(saved).collect();
        let pack = with_lists(pack(&map), lists.as_deref().unwrap_or_default(), &query);
        let result = check(&query, true, &pack, &saved);
        let ready = outcome_without_filter_warnings(&result) == Outcome::Ready;
        prop_assert!(
            if ready {
                read.is_subset(&shown)
            } else {
                !enough
            },
            "\n{query}\nmap: {map:?}, event names listed: {lists:?}\nsaved results: {results:?}\n\
             is {:?}. It reads {read:?}, and events that it lets through show {shown:?}\n{:#?}",
            result.outcome,
            result.grounding.basis
        );
        Ok(if sure { enough } else { ready })
    });
}

#[test]
fn a_strict_check_needs_evidence_from_events_the_query_lets_through() {
    // Left out is what docs/ENVIRONMENT.md says a strict check does not use to rule out a source:
    // functions other than a positive literal `in()`, a `case` or `match` after the reads, and
    // arms that each name several events.
    let filter = prop_oneof![
        4 => vec(term(NAME), 2..=3).prop_map(or),
        2 => term(LITERAL),
        2 => term(COMPARISONS),
        1 => term(NAME).prop_map(opposite),
        1 => comparisons(),
    ];
    let before = weighted(0.2, any_branches(term(COMPARISONS)));
    strict([900, 30], Some(1..4), queries(before, filter, Just(None)));
}

#[test]
fn a_strict_check_ignores_arms_after_a_dropping_match_wildcard() {
    let query = "#event_simpleName match { ProcB => kind := 1; * => false; * => kind := 1; } | userName=alice";
    let pack = pack(&vec![(
        ["repo_a", ""],
        "ProcA",
        vec!["userName"],
        "unlisted",
    )]);
    for (query, observed) in [
        (query.replace("ProcB", "ProcA"), true),
        (query.into(), false),
    ] {
        let result = check(&query, true, &pack, &[]);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNREACHABLE_BRANCH"),
            "{query}: {:?}",
            result.diagnostics
        );
        if observed {
            assert_eq!(
                result.grounding.basis["*:*:userName"], "observed in a bounded sample",
                "{query}"
            );
        } else {
            assert_eq!(result.grounding.missing, ["*:*:userName"], "{query}");
        }
    }
}

/// Where the map lists all events of a source, its fields support a strict check only if one of
/// these events passes the filters. Then they do, unless the query names an event of its own.
#[test]
fn a_strict_check_needs_a_listed_event_that_the_filters_let_through() {
    let names = || prop_oneof![2 => term(NAME), 1 => term(0..1)];
    let drops = || names().prop_map(opposite);
    let filter = prop_oneof![
        3 => drops(),
        1 => term(IN).prop_map(opposite),
        2 => (drops(), other()).prop_map(|(x, y)| or(vec![x, y])),
        1 => names(),
    ];
    let before = prop_oneof![1 => case(drops()), 1 => matched(2, names())];
    let queries = queries(weighted(0.3, before), filter, Just(None));
    let list = subsequence(&["ProcA", "ProcB", "ProcZ", "proca"][..], 1..=2);
    let inputs = (queries, any::<bool>(), list);
    holds([900, 4], inputs, |((text, lets), tag_only, list)| {
        // Half of the queries read no field but the tag.
        let reads = READS.iter().filter(|_| tag_only);
        let text = reads.fold(text, |text, read| text.replace(read, ""));
        // A value that is also the name of a field gets a warning.
        let text = text.replace("=portNumber", "=web1");
        let query = query(&[(text, lets, lets)], false);
        let own = named_source(&query);
        if own == ["", ""] || open(&query) || lets == 0 {
            return Ok(false);
        }
        let passing = lets & events(2, |x| list.contains(&x)) != 0;
        let pack = pack(&vec![(own, "", FIELDS.to_vec(), "unlisted")]);
        let result = check(
            &query,
            true,
            &with_lists(pack, std::slice::from_ref(&list), &query),
            &[],
        );
        let ready = outcome_without_filter_warnings(&result) == Outcome::Ready;
        let named = ["#event_simpleName=", "#event_simpleName match"];
        let named = named.iter().any(|x| query.contains(x));
        prop_assert!(
            if ready { passing } else { !passing || named },
            "\n{query}\nis {:?}. The map lists {list:?}.\n{:#?}",
            result.outcome,
            result.grounding.basis
        );
        Ok(!passing || query.contains(" or "))
    });
}

/// A `case` or `match` drops the events that no arm names. An arm that says so, `false`, changes
/// nothing about the evidence, in a strict check or an ordinary one.
#[test]
fn an_arm_that_drops_the_rest_changes_no_finding_about_the_map() {
    let arms = branches(prop_oneof![2 => term(COMPARISONS), 1 => function(), 1 => comparisons()]);
    let queries = queries(arms.prop_map(Some), comparisons(), Just(None));
    let event = select(&["ProcA", "ProcB"][..]);
    let fields = subsequence(&FIELDS[..], 2..4);
    let result = (select(&SOURCES[..]), event, fields, Just("named"));
    let inputs = (maps(1..4), vec(result, 0..=3), queries, any::<bool>());
    holds([600, 10], inputs, |(map, results, (written, _), strict)| {
        let left_out = ["; * => false; }", "; false; }"];
        let left_out = left_out
            .iter()
            .fold(written.clone(), |x, y| x.replace(y, "; }"));
        // Without an arm that passes something on, the query finds nothing.
        if left_out == written || !written.contains("kind := 1") {
            return Ok(false);
        }
        let pack = pack(&map);
        let saved: Vec<_> = results.iter().map(saved).collect();
        let [expected, answer] = [&left_out, &written].map(|query| {
            let result = check(query, strict, &pack, &saved);
            let outcome = outcome_without_filter_warnings(&result);
            let found = result.diagnostics.into_iter();
            let found = found.filter(|x| !ABOUT_THE_FILTER.contains(&&*x.code));
            let found: Vec<_> = found.map(|x| [x.code, x.message]).collect();
            let known = result.grounding;
            let unmet = [known.missing, known.conflicting, known.stale];
            (outcome, found, unmet, known.basis)
        });
        prop_assert!(
            expected == answer,
            "\n{written}\nmap: {map:?}\nsaved results: {results:?}\nstrict: {strict}\ngets \
             {answer:#?}\nand\n{left_out}\ngets {expected:#?}"
        );
        Ok(true)
    });
}

/// Where only saved results show a field, every form of filter counts: a saved result is evidence
/// only if the filters are sure to let its event through.
#[test]
fn a_strict_check_needs_saved_results_that_the_query_lets_through() {
    let filter = || prop_oneof![6 => sure(), 1 => function(), 1 => comparisons(), 1 => closed()];
    let arms = || steps(any_branches(filter()));
    let queries = queries(arms(), filter(), arms());
    strict([800, 45], Some(0..1), spelled(queries));
}

/// The other way round, saved results are enough where every filter says by name which events it
/// lets through.
#[test]
fn a_strict_check_accepts_saved_results_that_the_query_lets_through() {
    // Left out is an arm for a single name, which can leave the selection open.
    let arms = || steps(case(lists()));
    strict([400, 13], None, spelled(queries(arms(), sure(), arms())));
}

/// A result saved from a query is all that a strict check of that same query needs, however the
/// query is written. The result is an event with every field that the query reads. It is newer than
/// the map, so the map may list other events. If it leaves out the event name, the map has to know
/// that tag.
#[test]
fn a_result_saved_from_a_query_supports_that_query() {
    // Left out is what leaves the selection open, so that a strict check takes no saved result: `open`
    // queries, and a comparison of the event with `!=`, `NOT`, a wildcard or a regex.
    let filter = prop_oneof![sure(), function(), closed()];
    let fields = "@rawstring, userName, hostName, portNumber";
    let select_all = format!(" | select([#event_simpleName, {fields}])");
    let without_event = format!(" | select([{fields}])");
    let ends = vec![
        String::new(),
        " | head(5)".into(),
        select_all,
        without_event.clone(),
    ];
    let queries = queries(Just(None), filter, Just(None));
    let list = weighted(0.5, subsequence(NAMES[2], 1..=NAMES[2].len()));
    let inputs = (spelled(queries), select(ends), any::<Index>(), list);
    holds([300, 5], inputs, |((query, lets), end, event, list)| {
        let no_event = end == without_event;
        let query = query + &end;
        let passing: Vec<_> = (0..54).filter(|event| lets >> event & 1 == 1).collect();
        if passing.is_empty() || open(&query) || no_event && list.is_none() {
            return Ok(false);
        }
        let [repo, kind, event] = [0, 1, 2].map(|tag| name(tag, *event.get(&passing)));
        let spelled = ["DnsC", "Dns C?"][usize::from(query.contains("Dns C?"))];
        let event = event.replace("DnsC", spelled);
        let mut row = json!({
            "#repo": repo, "#type": kind, "#event_simpleName": event, "@rawstring": "x",
            "userName": "alice", "hostName": "web1", "portNumber": "1",
        });
        if no_event {
            row.as_object_mut().unwrap().remove(TAGS[2]);
        }
        let source = named_source(&query);
        let Ok(saved) = save(&query, source, row) else {
            return Ok(false);
        };
        let map = vec![(source, "", vec![], "unlisted")];
        let pack = with_lists(pack(&map), list.as_slice(), &query);
        let result = check(&query, true, &pack, &[saved]);
        let basis = &result.grounding.basis;
        let rests = basis.iter().filter(|x| x.1.contains("query observation"));
        let rests: String = rests.map(|x| &**x.0).collect();
        let mut read = FIELDS.iter().filter(|x| query.contains(**x));
        prop_assert!(
            outcome_without_filter_warnings(&result) == Outcome::Ready
                && read.all(|x| rests.contains(x)),
            "\n{query}\nis {:?} with the result saved from it, an event {event}. The map lists \
             {list:?}.\n{basis:#?}",
            result.outcome
        );
        Ok(true)
    });
}

#[test]
fn an_unresolved_event_filter_accepts_only_its_own_saved_fields() {
    let event = TAGS[2];
    let suffix = format!(" | groupBy([hostName, {event}])");
    let row = json!({"hostName": "web1", event: "NodeA", "_count": 1});
    let alternatives = [
        (format!("{event}=NodeA"), "NodeA"),
        (format!("{event}=Node*"), "NodeA"),
        (format!("{event}=/^Node/"), "NodeA"),
        (format!("{event}=*"), "NodeA"),
        (format!("{event}!=Other"), "NodeA"),
        (format!("{event}!=Other*"), "NodeA"),
        (format!("{event}!=/^Other/"), "NodeA"),
        (format!("{event}!=*"), ""),
    ];
    for (source, selector, different_source) in [
        (["repo_b", ""], "#repo=repo_b", "#repo=repo_a"),
        (["", "type_a"], "#type=type_a", "#type=type_b"),
    ] {
        for (atom, name) in &alternatives {
            let other = format!("{event}=Other");
            for (filter, negated) in [
                (atom.clone(), false),
                (format!("({atom} and @rawstring=ok)"), false),
                (format!("({atom} or {other})"), false),
                (format!("NOT ({atom})"), true),
            ] {
                let actual_event = match (negated, *name) {
                    (true, "NodeA") if atom.contains("!=") => "Other",
                    (true, "NodeA") if !atom.ends_with("=*") => "Other",
                    (true, "") => "NodeA",
                    (false, "NodeA") => "NodeA",
                    _ => continue,
                };
                let query = format!("{selector} {filter}{suffix}");
                let mut row = row.clone();
                row[event] = json!(actual_event);
                let saved = save(&query, source, row.clone()).unwrap();
                let owned = std::slice::from_ref(&saved);
                let result = check_saved(&query, true, None, owned);
                assert_eq!(
                    outcome_without_filter_warnings(&result),
                    Outcome::Ready,
                    "{query}: {:?}",
                    result.grounding
                );
                for changed in [
                    format!("{selector} {event}=Elsewhere*{suffix}"),
                    format!("{selector} {event}=Elsewhere{suffix}"),
                    format!("{different_source} {filter}{suffix}"),
                ] {
                    let result = check_saved(&changed, true, None, owned);
                    assert_eq!(
                        result.outcome,
                        Outcome::NeedsContext,
                        "{changed} from {query}"
                    );
                }
                if saved.event_family.is_none() {
                    let exact = format!("{selector} {event}={actual_event}{suffix}");
                    let result = check_saved(&exact, true, None, owned);
                    assert_eq!(
                        result.outcome,
                        Outcome::NeedsContext,
                        "{exact} from {query}"
                    );
                }
                let broader = format!("{selector}{suffix}");
                let result = check_saved(&broader, true, None, owned);
                assert_eq!(result.outcome, Outcome::Ready, "{broader} from {query}");
                row.as_object_mut().unwrap().remove("hostName");
                let partial = save(&query, source, row).unwrap();
                let result = check_saved(&query, true, None, &[partial]);
                assert!(
                    result
                        .grounding
                        .missing
                        .iter()
                        .any(|field| field.contains("hostName")),
                    "{query}: {:?}",
                    result.grounding
                );
            }
        }
    }
    let source = ["repo_b", ""];
    let query = format!("#repo=repo_b {event}=Node*{suffix}");
    assert!(save_rows(&query, source, json!([])).is_err());

    let unfiltered = format!("#type=type_a{suffix}");
    let saved = save(&unfiltered, ["", "type_a"], row.clone()).unwrap();
    let open = format!("#type=type_a {event}=*{suffix}");
    let result = check_saved(&open, true, None, &[saved]);
    assert_eq!(result.outcome, Outcome::NeedsContext, "{open}");

    let parameterized = format!("#repo=repo_b {event}=Node* hostName=?{{h=web1}}{suffix}");
    let saved = save(&parameterized, source, row.clone()).unwrap();
    let result = check_saved(&parameterized, true, None, &[saved]);
    assert_eq!(result.outcome, Outcome::NeedsContext, "{parameterized}");

    let changed = format!("{query} ");
    let saved = save(&query, source, row).unwrap();
    let owned = std::slice::from_ref(&saved);
    let result = check_saved(&changed, true, None, owned);
    assert_eq!(result.outcome, Outcome::NeedsContext, "{changed}");

    let grouped = format!("#repo=repo_b {event}=Node* | groupBy(hostName)");
    let result = save(&grouped, source, json!({"hostName": "web1", "_count": 1})).unwrap();
    let analysis = check_saved(&grouped, true, None, &[result]);
    assert!(analysis.grounding.basis["repo_b:*:hostName"].contains("query observation"));
    assert!(
        analysis
            .grounding
            .missing
            .iter()
            .any(|field| field.contains(event))
    );

    let old = pack(&vec![(source, "", vec![], "absent")]);
    let result = check_saved(&query, true, Some(&old), owned);
    assert_eq!(
        outcome_without_filter_warnings(&result),
        Outcome::Ready,
        "{:?}",
        result.grounding
    );
    let mut data = old.data;
    let window = "2026-03-01T00:00:00Z/2026-03-08T00:00:00Z";
    for provenance in &mut data.provenance {
        provenance["observation_window"] = json!(window);
        provenance["retrieved_at"] = json!("2026-03-09T00:00:00Z");
    }
    for field in &mut data.fields {
        field["observation_window"] = json!(window);
    }
    let recent = Pack::new(environment(), "2026-03-10T00:00:00Z".into(), data).unwrap();
    let result = check_saved(&query, true, Some(&recent), owned);
    assert!(
        result
            .grounding
            .missing
            .iter()
            .any(|field| field.contains("hostName")),
        "{:?}",
        result.grounding
    );
}

#[test]
fn only_reachable_match_arms_supply_a_correlation_key() {
    let pack = pack(&vec![(
        ["repo_a", ""],
        "ProcA",
        vec!["userName"],
        "unlisted",
    )]);
    for (fallback, ready) in [("false", true), ("true", false)] {
        let query = format!(
            "correlate(A:{{key := 1}}, aggregation=[B:{{userName match {{ bob => key := 1; * => {fallback}; alice => true }} | count()}}], globalConstraints=[key])\n// cqlmatic accept CQL_UNREACHABLE_BRANCH: the final arm cannot run"
        );
        let result = check(&query, true, &pack, &[]);
        assert_eq!(result.outcome == Outcome::Ready, ready, "{result:?}");
        if !ready {
            assert_eq!(result.grounding.missing, ["*:*:key"], "{result:?}");
        }
    }
}
