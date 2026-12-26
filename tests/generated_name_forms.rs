//! A rule for the two forms of a field name, tried on generated maps and queries. A parser can turn
//! a field into a tag: the event then has `#event.outcome` and no `event.outcome`. Every run uses
//! the same inputs; `PROPTEST_CASES` and `PROPTEST_RNG_SEED` give more or other ones.
//!
//! The rule: if the map holds only the other form of a name for the selected source (`#NAME` for
//! `NAME`, or `NAME` for `#NAME`), the finding names that other form as the likely intended one, and
//! nothing suggests measuring the missing form. This holds for complete and partial field listings
//! alike, and on both the query is not ready. If only an older run observed the other form, a partial
//! listing leaves the question open: the finding still names that form, the query stays ready, and
//! the advice is to measure the name.
use cqlmatic::{app, contracts::*, environment::*};
use proptest::{collection::*, option::weighted, prelude::*, sample::*, test_runner::*};
use serde_json::{Value, from_value, json, to_value};
use std::{cell::Cell, collections::*, fmt::Debug};

type Name = &'static str;
/// Names, each as a field and as a tag. The last three are different fields, however alike they look.
const NAMES: [[Name; 2]; 4] = [
    ["host", "#host"],
    ["outcome", "#outcome"],
    ["Event.Outcome", "#Event.Outcome"],
    ["event.outcome", "#event.outcome"],
];

fn other(name: &str) -> String {
    let field = name.strip_prefix('#').map(String::from);
    field.unwrap_or_else(|| format!("#{name}"))
}

/// A source of the map, the names that it has, whether the listing of them is partial, and how the
/// map keeps them.
#[derive(Clone, Debug)]
struct Source {
    repo: Name,
    kind: Name,
    names: Vec<Name>,
    partial: bool,
    kept: Name,
}

fn maps() -> impl Strategy<Value = Vec<Source>> {
    let sources = vec![
        ("repo_a", "type_a"),
        ("repo_a", "type_b"),
        ("repo_b", "type_b"),
    ];
    let names = subsequence(NAMES.concat(), 0..=8);
    let kept = select(&["observed", "documented", "tags with their #", "historical"][..]);
    let known = vec((names, any::<bool>(), kept), 3);
    (subsequence(sources, 1..=3), known).prop_map(|(sources, known)| {
        let sources = sources.into_iter().zip(known);
        let sources = sources.map(|((repo, kind), (names, partial, kept))| Source {
            repo,
            kind,
            names,
            partial,
            kept,
        });
        sources.collect()
    })
}

fn pack(map: &[Source]) -> Pack {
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
    for (i, source) in map.iter().enumerate() {
        let listing = ["prov:map", "prov:fieldset"][usize::from(source.partial)];
        data.sources.push(json!({
            "id": format!("env:repo:s{i}"), "kind": "repo", "name": "source",
            "selectors": {"repo": source.repo, "type": source.kind},
            "inventory_status": "observed-only", "evidence": {"observed": true},
            "provenance_ids": ["prov:map", listing],
        }));
        // Every source has one more field: without any, there is nothing to compare names with.
        for name in source.names.iter().chain(&["src.ip"]) {
            let documented = source.kept == "documented";
            let path = name.strip_prefix('#').unwrap_or(name);
            let hash = source.kept == "tags with their #";
            let old = source.kept == "historical";
            data.fields.push(json!({
                "id": format!("env:field:s{i}:{name}"), "source_id": format!("env:repo:s{i}"),
                "path": if hash { name } else { path }, "data_type": "string",
                "is_tag": name.starts_with('#'),
                "evidence_kind": if documented { "documented" } else { "observed" },
                "coverage": {"observed": if documented { Value::Null } else { json!(true) }},
                "observation_window": window, "provenance_ids": ["prov:map"],
                "refresh_status": old.then_some("not-reobserved"),
            }));
        }
    }
    let environment = json!({"cloud": "us1", "tenant": "0".repeat(32), "view": "all"});
    let environment = from_value(environment).unwrap();
    Pack::new(environment, "2026-01-10T00:00:00Z".into(), data).unwrap()
}

/// Places where a query reads a name: filters, which can stand beside the source or in a stage of
/// their own, stages that keep the other fields, and stages that end the query.
const FILTERS: [Name; 7] = [
    "NAME=failure",
    "NAME=*",
    "NAME!=\"log on\"",
    "NAME=/^fail/i",
    "(NAME=failure or @rawstring=x)",
    "(@rawstring=x or NAME=/fail/)",
    "NOT NAME=failure",
];
const STAGES: [Name; 7] = [
    "in(NAME, values=[failure, success])",
    "regex(\"^fail\", field=NAME)",
    "text:contains(NAME, substring=\"fail\")",
    "test(NAME==\"failure\")",
    "copy := lower(NAME)",
    "format(\"%s\", field=[NAME], as=copy)",
    "case { NAME=failure | kind := 1; * | kind := 2 }",
];
const ENDS: [Name; 7] = [
    "groupBy(NAME, limit=10)",
    "groupBy([@id, NAME], function=count(), limit=10)",
    "groupBy(@id, function=count(NAME), limit=10)",
    "select([NAME])",
    "table([@id, NAME], limit=10)",
    "count(NAME, distinct=true)",
    "top(NAME)",
];
/// Stages after which a query has a field that it made itself.
const MAKERS: [Name; 5] = [
    "NAME := \"failure\"",
    "NAME := lower(@rawstring)",
    "rename(src.ip, as=NAME)",
    "format(\"%s\", field=[@rawstring], as=NAME)",
    "groupBy([@id, @rawstring], function=count(as=NAME), limit=10)",
];

/// A query with the source it is written for, one of the map, and the names that it reads from the
/// events. It names the repository, the type or both.
#[derive(Clone, Debug)]
struct Query {
    text: String,
    source: Index,
    selects: [bool; 2],
    reads: Vec<Name>,
}

impl Query {
    fn selected<'a>(&self, map: &'a [Source]) -> Vec<&'a Source> {
        let wanted = self.source.get(map);
        let [repo, kind] = self.selects;
        let same =
            |x: &&Source| (!repo || x.repo == wanted.repo) && (!kind || x.kind == wanted.kind);
        map.iter().filter(same).collect()
    }

    fn text(&self, map: &[Source]) -> String {
        let source = self.source.get(map);
        let [repo, kind] = self.selects;
        let repo = repo.then(|| format!("#repo={}", source.repo));
        let kind = kind.then(|| format!("#type={}", source.kind));
        let words = repo.into_iter().chain(kind).chain([self.text.clone()]);
        words.collect::<Vec<_>>().join(" ")
    }
}

fn selects() -> impl Strategy<Value = [bool; 2]> {
    select(vec![[true, true], [true, false], [false, true]])
}

/// Queries that read one to three different names, each in one form. A query that reads both forms
/// of a name is left out: it may do so on purpose.
fn queries() -> impl Strategy<Value = Query> {
    let place = prop_oneof![
        2 => select(&FILTERS[..]).prop_map(|x| format!(" {x}")),
        1 => select(&FILTERS[..]).prop_map(|x| format!(" | {x}")),
        2 => select(&STAGES[..]).prop_map(|x| format!(" | {x}")),
    ];
    let names = subsequence(&NAMES[..], 1..=3).prop_shuffle();
    let reads = (names, vec((0..2usize, place), 3));
    let end = weighted(0.5, select(&ENDS[..]));
    (reads, end, any::<Index>(), selects()).prop_map(|((names, places), end, source, selects)| {
        let reads: Vec<_> = names
            .iter()
            .zip(&places)
            .map(|(name, x)| name[x.0])
            .collect();
        let mut places: Vec<_> = places.into_iter().map(|x| x.1).take(reads.len()).collect();
        if let Some(end) = end {
            *places.last_mut().unwrap() = format!(" | {end}");
        }
        let mut text: Vec<_> = reads.iter().zip(places).collect();
        // Filters beside the source come first.
        text.sort_by_key(|x| x.1.starts_with(" |"));
        let text = text.into_iter().map(|(read, x)| x.replace("NAME", read));
        let text = text.collect::<String>().trim_start().into();
        Query {
            text,
            source,
            selects,
            reads,
        }
    })
}

/// Queries that make a field with one of the names and then read it.
fn making_queries() -> impl Strategy<Value = (Query, Name)> {
    let place = select([&FILTERS[..], &STAGES, &ENDS].concat());
    let parts = (
        select(&NAMES[..]),
        select(&MAKERS[..]),
        place,
        any::<Index>(),
        selects(),
    );
    parts.prop_map(|([name, tag], maker, place, source, selects)| {
        let text = format!("| {maker} | {place}").replace("NAME", name);
        (
            Query {
                text,
                source,
                selects,
                reads: vec![],
            },
            tag,
        )
    })
}

/// What the map says about a name that a query reads.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Known {
    Exact,
    OtherForm,
    /// Only the other form, and only from an older run.
    OldForm,
    No,
}

fn known(name: &str, source: &Source) -> Known {
    let has = |name: &str| source.names.contains(&name);
    match (has(name), has(&other(name))) {
        (true, _) => Known::Exact,
        (_, true) if source.kept == "historical" => Known::OldForm,
        (_, true) => Known::OtherForm,
        _ => Known::No,
    }
}

/// What a check says about the names: whether the query is ready, and the names that it reports as
/// unmapped, that it reports as unlisted in an incomplete map, and that it suggests measuring.
#[derive(Debug, PartialEq)]
struct Answer {
    ready: bool,
    unmapped: BTreeSet<String>,
    incomplete: BTreeSet<String>,
    measure: BTreeSet<String>,
}

/// The answer that the rule asks for, from the table of what is in the map. A name of which the map
/// holds neither form, or the other one only from an older run, gets the finding of its listing:
/// unmapped if that is complete, and otherwise incomplete, with the advice to measure it.
fn expected(reads: &[(Name, Known)], partial: bool) -> Answer {
    let these = |wanted| reads.iter().filter(move |x| x.1 == wanted).map(|x| x.0);
    let forms = |known| these(known).flat_map(|name| [name.into(), other(name)]);
    let mut unmapped: BTreeSet<String> = forms(Known::OtherForm).collect();
    let mut incomplete: BTreeSet<_> = these(Known::No).map(String::from).collect();
    incomplete.extend(forms(Known::OldForm));
    let mut measure: BTreeSet<_> = these(Known::No).chain(these(Known::OldForm)).collect();
    if !partial {
        unmapped.append(&mut incomplete);
        measure.clear();
    }
    Answer {
        ready: unmapped.is_empty(),
        unmapped,
        incomplete,
        measure: measure.into_iter().map(String::from).collect(),
    }
}

/// The names in a text, each in the form in which it stands there.
fn names(text: &str) -> impl Iterator<Item = String> {
    let words = text.split(|c: char| !c.is_alphanumeric() && !"._#@".contains(c));
    let words = words.map(|word| word.trim_end_matches('.'));
    let words = words.filter(|word| NAMES.concat().contains(word));
    words.map(String::from)
}

/// Every text in a value.
fn texts(value: &Value) -> Vec<String> {
    match value {
        Value::String(text) => vec![text.clone()],
        Value::Array(all) => all.iter().flat_map(texts).collect(),
        Value::Object(all) => all.values().flat_map(texts).collect(),
        _ => vec![],
    }
}

fn answer(result: &Analysis) -> Answer {
    let with = |code: &str| {
        let found = result.diagnostics.iter().filter(|x| x.code == code);
        found
            .flat_map(|x| {
                let finding = [" The map lists ", " Look up field names with "]
                    .into_iter()
                    .find_map(|prefix| x.message.split_once(prefix).map(|(finding, _)| finding))
                    .unwrap_or(&x.message);
                names(finding)
            })
            .collect()
    };
    let all = texts(&to_value(result).unwrap());
    let measure = all.iter().filter_map(|x| x.split_once("population_fields"));
    Answer {
        ready: result.outcome == Outcome::Ready,
        unmapped: with("CQL_UNMAPPED_FIELD"),
        incomplete: with("CQL_INCOMPLETE_MAP"),
        measure: measure.flat_map(|(_, fields)| names(fields)).collect(),
    }
}

/// Checks a query with a map and compares the answer with the rule.
fn follows(map: &[Source], query: &str, expected: &Answer) -> Result<(), TestCaseError> {
    let request = json!({"schema_version": 1, "query": query});
    let result = app::check(from_value(request).unwrap(), Some(&pack(map)));
    let found = result.diagnostics.iter();
    let found: String = found
        .map(|x| format!("{}: {}\n", x.code, x.message))
        .collect();
    let accepted = result.validation.status == Acceptance::Accepted;
    prop_assert!(accepted, "{query}\nis not accepted\n{found}");
    let answer = answer(&result);
    prop_assert!(
        answer == *expected,
        "\n{query}\nmap: {map:?}\nexpected {expected:?}\nbut it is {answer:?}\n{found}"
    );
    Ok(())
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

/// Tries the rule on maps and queries that are about this part of it. `part` gets the map and what
/// it knows about each name that the query reads.
fn try_queries(
    counts: [u32; 2],
    partial: Option<bool>,
    part: impl Fn(&[Source], &[(Name, Known)]) -> bool,
) {
    holds(counts, (maps(), queries()), |(mut map, query)| {
        if let Some(partial) = partial {
            map.iter_mut().for_each(|source| source.partial = partial);
        }
        let selected = query.selected(&map);
        // Left out are queries for several sources that know different things about a name.
        let same = |name: &Name| {
            let mut all = selected.iter().map(|source| known(name, source));
            let first = all.next()?;
            all.all(|x| x == first).then_some((*name, first))
        };
        let reads: Option<Vec<_>> = query.reads.iter().map(same).collect();
        let Some(reads) = reads.filter(|reads| part(&map, reads)) else {
            return Ok(false);
        };
        // A listing that is partial in one of several sources leaves the whole answer open.
        let partial = selected.iter().any(|source| source.partial);
        follows(&map, &query.text(&map), &expected(&reads, partial))?;
        Ok(true)
    });
}

fn any_other_form(_: &[Source], reads: &[(Name, Known)]) -> bool {
    let other_forms = [Known::OtherForm, Known::OldForm];
    reads.iter().any(|x| other_forms.contains(&x.1))
}

/// Whether some source has the other form of one of these names.
fn elsewhere(map: &[Source], mut names: impl Iterator<Item = Name>) -> bool {
    names.any(|name| map.iter().any(|x| x.names.contains(&&*other(name))))
}

#[test]
fn a_complete_listing_with_only_the_other_form_names_it() {
    try_queries([800, 10], Some(false), any_other_form);
}

#[test]
fn a_partial_listing_with_only_the_other_form_names_it() {
    try_queries([800, 10], Some(true), any_other_form);
}

/// A name that the map has as the query reads it is not reported, even if the map also has the other
/// form, or another source has only that.
#[test]
fn a_name_in_the_map_is_not_reported() {
    try_queries([1000, 9], None, |map, reads| {
        let exact = reads.iter().all(|x| x.1 == Known::Exact);
        exact && elsewhere(map, reads.iter().map(|x| x.0))
    });
}

/// Where the map holds neither form, the check names no other one, even if another source has it or
/// a name looks like it, and it still suggests measuring the name if the listing is partial.
#[test]
fn a_name_in_neither_form_gets_no_other_one() {
    try_queries([1000, 21], None, |map, reads| {
        let missing = reads.iter().filter(|x| x.1 == Known::No);
        !any_other_form(map, reads) && elsewhere(map, missing.map(|x| x.0))
    });
}

/// These tags say where an event comes from and whether it could be parsed. A field that a parser
/// calls `type` is not the tag `#type`.
#[test]
fn a_field_named_like_a_platform_tag_is_not_sent_to_that_tag() {
    for (name, tag) in [
        ("type", "#type"),
        ("repo", "#repo"),
        ("kind", "#kind"),
        ("error", "#error"),
    ] {
        for partial in [false, true] {
            let map = [Source {
                repo: "repo_a",
                kind: "type_a",
                names: vec![tag, "#event.outcome"],
                partial,
                kept: "observed",
            }];
            let query = format!("#repo=repo_a #type=type_a | {name}=login");
            let request = json!({"schema_version": 1, "query": query});
            let result = app::check(from_value(request).unwrap(), Some(&pack(&map)));
            let found = result.diagnostics.iter();
            let found: Vec<_> = found
                .filter(|x| ["CQL_UNMAPPED_FIELD", "CQL_INCOMPLETE_MAP"].contains(&&*x.code))
                .collect();
            assert_eq!(found.len(), 1, "{name}: {:?}", result.diagnostics);
            assert!(!found[0].message.contains(&format!("`{tag}`")), "{found:?}");
            assert_eq!(result.outcome == Outcome::Ready, partial, "{found:?}");
            assert_eq!(found[0].message.contains("population_fields"), partial);
        }
    }
}

/// A field that the query makes itself is not compared with the map, even if the map has a tag of
/// that name.
#[test]
fn a_name_that_the_query_makes_is_not_reported() {
    holds(
        [900, 12],
        (maps(), making_queries()),
        |(map, (query, tag))| {
            follows(&map, &query.text(&map), &expected(&[], false))?;
            let mut selected = query.selected(&map).into_iter();
            Ok(selected.any(|x| known(&other(tag), x) == Known::OtherForm))
        },
    );
}
