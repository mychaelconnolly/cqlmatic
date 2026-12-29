//! Generated inputs for the merge that ends a discovery run: a map somebody holds and the results
//! of a finished run. The inputs are the same every time. `PROPTEST_CASES=100000` tries more of
//! them and `PROPTEST_RNG_SEED=7` tries others.
use cqlmatic::environment::{self, Pack, PackData};
use proptest::{
    bool::weighted, collection::vec, option, prelude::*, sample::select, test_runner::*,
};
use serde_json::{Value, json};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::iter::zip;

/// Times are minutes into January 2026. The held map was written on day 11 and the run ended on
/// day 16, so a window of the run can lie before, across or after the writing of the map.
const DAY: u32 = 24 * 60;
const WRITTEN: u32 = 11 * DAY;
const RUN_ENDED: u32 = 16 * DAY;

/// What a map or a run says about a source or a field.
#[derive(Clone, Copy, Debug, Default)]
struct Record {
    /// `None` when it was listed or declared and never measured.
    seen: Option<bool>,
    rate: Option<f64>,
    /// Start and end of the window. Without them the window is a text or is missing.
    dated: Option<(u32, u32)>,
    text: bool,
    stale_proof: bool,
    /// The source is marked `stale`, the field `not-reobserved`.
    marked: bool,
    /// A parser contract names the field.
    declared: bool,
}

/// A source (`alpha`) or a field (`alpha #Vendor`). A map can hold a tag with and without its `#`.
#[derive(Clone, Debug)]
struct Pair {
    name: String,
    held: Vec<Record>,
    new: Option<Record>,
}

impl Record {
    /// Stale or not reobserved: it no longer counts as seen, and its dates no longer count.
    fn old(&self) -> bool {
        self.stale_proof || self.marked
    }

    /// The later measurement stays, and any measurement replaces none. Of two windows that end
    /// together and start apart, the one with a "seen" stays. An undated "seen" gives way to a dated
    /// "seen", not to a dated "not seen". An undated "not seen" and an old record give way only to a
    /// window that starts after the held map was written.
    fn gives_way_to(&self, new: &Record) -> bool {
        let (Some(seen), Some((start, end))) = (new.seen, new.dated) else {
            return false;
        };
        match (self.seen, self.dated) {
            _ if self.old() => start > WRITTEN,
            (None, _) => true,
            (Some(held), Some((from, to))) if (end, held) == (to, !seen) && start != from => seen,
            (_, Some((from, to))) => (end, start) >= (to, from),
            (Some(false), None) => start > WRITTEN,
            (Some(true), None) => seen,
        }
    }
}

impl Pair {
    /// Two copies of a tag are replaced together or not at all.
    fn replaced(&self) -> bool {
        let gives_way = |new| self.held.iter().all(|held| held.gives_way_to(new));
        self.new.as_ref().is_some_and(gives_way)
    }

    /// The map keeps what it has although the run measured something else.
    fn kept(&self) -> bool {
        let same = |held: &Record, new: &Record| (held.seen, held.rate) == (new.seen, new.rate);
        !self.replaced() && self.any_held(|held, new| held.old() || !same(held, new))
    }

    /// The map keeps "seen" against "not seen" or the reverse.
    fn contradicted(&self) -> bool {
        let counts = |held: &Record| held.seen == Some(true) && !held.old();
        self.any_held(|held, new| !held.gives_way_to(new) && Some(counts(held)) != new.seen)
    }

    fn any_held(&self, test: impl Fn(&Record, &Record) -> bool) -> bool {
        let measured = self.new.filter(|new| new.seen.is_some());
        measured.is_some_and(|new| self.held.iter().any(|held| test(held, &new)))
    }
}

prop_compose! {
    /// A day, three days or 15 minutes, up to the start of a day from 4 to `last`.
    fn window(last: u32)(day in 4..=last, length in select(vec![DAY, 3 * DAY, 15])) -> (u32, u32) {
        (day * DAY - length, day * DAY)
    }
}

prop_compose! {
    /// Anything an import or an earlier run can leave in a map.
    fn record()(
        (seen, rate) in select(vec![
            (Some(true), None), (Some(true), Some(0.5)), (Some(true), Some(0.25)),
            (Some(false), None), (Some(false), Some(0.0)), (None, None),
        ]),
        dated in option::weighted(0.6, window(11)),
        text in any::<bool>(),
        stale_proof in weighted(0.1),
        marked in weighted(0.1),
        declared in any::<bool>(),
    ) -> Record {
        Record { seen, rate, dated, text, stale_proof, marked, declared }
    }
}

prop_compose! {
    /// Up to three sources, each with a tag, a data field of the same name and another data field,
    /// and whether the map was imported. A run saw every source it writes about. It looked at each
    /// field over its whole window or over the last 15 minutes.
    fn case()(
        (start, end) in window(15),
        imported in any::<bool>(),
        sources in vec((option::weighted(0.9, record()), weighted(0.75), [2, 1, 1].map(|copies| {
            (vec(record(), 0..=copies), option::weighted(0.75, (record(), any::<bool>())))
        })), 1..=3),
    ) -> (Vec<Pair>, bool) {
        let mut pairs = Vec::new();
        for ((source, in_run, fields), repo) in zip(sources, ["alpha", "beta", "gamma"]) {
            let in_run = in_run || pairs.is_empty();
            let new = |seen, rate, start, declared| {
                let dated = Some((start, end));
                in_run.then(|| Record { seen, rate, dated, declared, ..Record::default() })
            };
            let plain = |source: &Record| Record { rate: None, declared: false, ..*source };
            let held = source.iter().map(plain).collect();
            pairs.push(Pair { name: repo.into(), held, new: new(Some(true), None, start, false) });
            // A run that looks at fields counts at least one of them.
            let counted = fields.iter().flat_map(|(_, new)| new).any(|(new, _)| new.rate.is_some());
            for ((mut held, looked), field) in zip(fields, ["#Vendor", "Vendor", "user.name"]) {
                held.retain(|_| source.is_some());
                let looked = looked.filter(|_| counted);
                let new = looked.and_then(|(Record { seen, rate, declared, .. }, last_minutes)| {
                    new(seen, rate, if last_minutes { end - 15 } else { start }, declared)
                });
                pairs.push(Pair { name: format!("{repo} {field}"), held, new });
            }
        }
        (pairs, imported)
    }
}

fn at(minutes: u32) -> String {
    let (day, hour, minute) = (minutes / DAY, minutes / 60 % 24, minutes % 60);
    format!("2026-01-{day:02}T{hour:02}:{minute:02}:00Z")
}

/// Adds a record with its proof, and a sample value to a field that was seen. A run and an import
/// give different IDs, and only an import stores a tag with its `#`.
fn write(data: &mut PackData, name: &str, record: &Record, run: bool, retrieved: u32) {
    let id = format!("{}:{name}", if run { "run" } else { "import" });
    let proof = format!("prov:{retrieved}:{id}");
    let status = |stale| if stale { "stale" } else { "observed-only" };
    let dated = |(start, end)| format!("{}/{}", at(start), at(end));
    let text = record.text.then(|| "the first week of January".into());
    let window = record.dated.map(dated).or(text);
    let evidence = json!({"id": proof, "source_type": "mcp-observation",
        "canonical_source": "CrowdStrike Falcon MCP falcon_search_ngsiem (agent-relayed)",
        "retrieved_at": at(retrieved), "redaction_status": "none", "observation_window": window,
        "coverage_status": status(record.stale_proof)});
    data.provenance.push(evidence);
    let Some((_, field)) = name.split_once(' ') else {
        let source = json!({"id": format!("env:repo:{id}"), "kind": "repo", "name": name,
            "inventory_status": status(record.marked), "selectors": {"repo": name, "type": null},
            "relationship": {"datasets": []}, "provenance_ids": [proof],
            "evidence": {"declared": false, "observed": record.seen,
                "observation_window": window}});
        return data.sources.push(source);
    };
    let path = field.trim_start_matches('#');
    let mut entry = json!({"id": format!("env:field:{id}"),
        "source_id": data.sources.last().unwrap()["id"], "path": if run { path } else { field },
        "is_tag": path != field, "is_array": null, "data_type": "unknown",
        "evidence_kind": record.seen.map_or("documented", |_| "observed"),
        "observation_window": window, "provenance_ids": [proof],
        "coverage": {"declared": record.declared.then_some(true), "observed": record.seen,
            "rate": record.rate}});
    if record.marked {
        entry["refresh_status"] = json!("not-reobserved");
    }
    if record.seen == Some(true) {
        let value = json!({"id": format!("env:value:{id}"), "field_id": entry["id"], "value": id,
            "value_kind": "sample", "vocabulary": "sampled", "evidence_kind": "observed",
            "provenance_ids": [proof]});
        data.values.push(value);
    }
    data.fields.push(entry);
}

/// The held map and the results of the run, as an import and discovery write them.
fn packs((pairs, imported): &(Vec<Pair>, bool)) -> (Pack, Pack) {
    let (mut held, mut new) = (PackData::default(), PackData::default());
    for pair in pairs {
        for (copy, record) in pair.held.iter().enumerate() {
            let retrieved = record.dated.map_or(WRITTEN, |(_, end)| end);
            // An import's second copy was written by a run, and the other way round.
            let run = *imported == (copy == 1);
            write(&mut held, &pair.name, record, run, retrieved);
        }
        if let Some(record) = &pair.new {
            write(&mut new, &pair.name, record, true, RUN_ENDED);
        }
    }
    // Discovery names the fields it counted, or says that it looked at no field.
    let counted = |pair: &&Pair| pair.new.is_some_and(|new| new.rate.is_some());
    let counted: Vec<_> = pairs.iter().filter(counted).collect();
    for source in &mut new.sources {
        let repo = format!("{} ", name(source));
        let fields = counted.iter().map(|pair| pair.name.strip_prefix(&repo));
        let fields: Vec<_> = fields.flatten().collect();
        if fields.is_empty() {
            source["evidence"]["discovery_depth"] = json!("sources-only");
        } else {
            source["evidence"]["measured_fields"] = json!(fields);
        }
    }
    let pack = |data, created| {
        let environment = json!({"cloud": "us1", "tenant": "0".repeat(32), "view": "search-all"});
        let environment = serde_json::from_value(environment).unwrap();
        Pack::new(environment, at(created), data).unwrap()
    };
    (pack(held, WRITTEN), pack(new, RUN_ENDED + 1))
}

/// The source or field that a source, a field or a value belongs to. Its ID ends with that name.
fn name(record: &Value) -> &str {
    let id = record.get("field_id").unwrap_or(&record["id"]);
    id.as_str().unwrap().rsplit(':').next().unwrap()
}

/// What a reader sees of each source and field.
fn view(pack: &Pack) -> BTreeMap<&str, String> {
    let mut view = BTreeMap::<_, String>::new();
    for record in pack.data.sources.iter().chain(&pack.data.fields) {
        let proofs: Vec<String> = serde_json::from_value(record["provenance_ids"].clone()).unwrap();
        let either = |source, field| record.pointer(source).or(record.pointer(field));
        let says = json!({"seen": either("/evidence/observed", "/coverage/observed"),
            "rate": record["coverage"]["rate"],
            "window": either("/evidence/observation_window", "/observation_window"),
            "marker": either("/inventory_status", "/refresh_status"),
            "stale proof": environment::linked_stale(pack, &proofs)});
        *view.entry(name(record)).or_default() += &says.to_string().replace('"', "");
    }
    view
}

/// Checks `rule` on every input. The rule says whether the input put it to the test, and a fifth of
/// them must. Only the first test judges a refused run. The others pass over it.
fn for_all(rule: impl Fn(&(Vec<Pair>, bool), &Pack, &Pack) -> Result<bool, TestCaseError>) {
    let config = contextualize_config(Config {
        cases: 256,
        rng_seed: RngSeed::Fixed(2026),
        failure_persistence: None,
        ..Config::default()
    });
    let (cases, tested) = (config.cases, Cell::new(0));
    let outcome = TestRunner::new(config).run(&case(), |case| {
        let (held, new) = packs(&case);
        tested.set(tested.get() + u32::from(rule(&case, &held, &new)?));
        Ok(())
    });
    if let Err(TestError::Fail(problem, case)) = outcome {
        let (map, run) = packs(&case);
        let (written, held, new) = (&map.created_at, view(&map), view(&run));
        panic!("{problem}\nheld, written {written} {held:#?}\nrun {new:#?}");
    }
    outcome.unwrap();
    let (tested, few) = (tested.get(), cases / 5);
    assert!(tested >= few, "only {tested} of {cases} inputs test it");
}

/// A finished run is never refused over the order of two measurements. Its searches are paid for.
#[test]
fn a_finished_run_is_never_refused() {
    for_all(|(pairs, _), held, new| {
        let refusal = environment::merge(held, new).err();
        prop_assert!(refusal.is_none(), "refused: {}", refusal.unwrap().message);
        Ok(pairs.iter().any(Pair::kept))
    });
}

/// The dates decide which of two results stays, and `import_update` decides the same.
#[test]
fn the_right_result_stays() {
    for_all(|(pairs, _), held, new| {
        let (mut dates, fresh) = (view(held), view(new));
        for pair in pairs.iter().filter(|pair| pair.replaced()) {
            dates.insert(&pair.name, fresh[pair.name.as_str()].clone());
        }
        let imported = environment::import_update(held, new, &BTreeSet::new());
        let imported = imported.unwrap().pack;
        prop_assert_eq!(&view(&imported), &dates, "import_update, then the dates");
        let Ok(merged) = environment::merge(held, new) else {
            return Ok(false);
        };
        prop_assert_eq!(view(&merged), dates, "discovery, then the dates");
        Ok(pairs.iter().any(Pair::kept))
    });
}

/// A parser declaration from the map or from the run is in the merged map, whichever measurement
/// stays.
#[test]
fn a_declaration_is_never_lost() {
    for_all(|(pairs, _), held, new| {
        let Ok(merged) = environment::merge(held, new) else {
            return Ok(false);
        };
        for pair in pairs {
            let declared = pair
                .held
                .iter()
                .chain(&pair.new)
                .any(|record| record.declared);
            let mut fields = merged
                .data
                .fields
                .iter()
                .filter(|field| name(field) == pair.name);
            let says_so = fields.any(|field| field["coverage"]["declared"] == true);
            prop_assert_eq!(says_so, declared, "{}: declared", pair.name);
        }
        let only_run = |pair: &Pair| pair.new.is_some_and(|new| new.declared) && !pair.replaced();
        Ok(pairs
            .iter()
            .any(|pair| !pair.held.is_empty() && only_run(pair)))
    });
}

/// A held record that conflicts with the run changes nothing else: if it said nothing, every other
/// source, field and value would come out the same.
#[test]
fn nothing_else_is_lost() {
    for_all(|(pairs, imported), held, new| {
        let Ok(merged) = environment::merge(held, new) else {
            return Ok(false);
        };
        for (index, pair) in pairs.iter().enumerate().filter(|(_, pair)| pair.kept()) {
            let mut silent = pairs.clone();
            silent[index].held.fill(Record::default());
            let (silent, _) = packs(&(silent, *imported));
            let without = environment::merge(&silent, new).unwrap();
            let [with, without] = [&merged.data, &without.data].map(|data| {
                let records = data.sources.iter().chain(&data.fields).chain(&data.values);
                let others = records.filter(|record| name(record) != pair.name);
                BTreeSet::from_iter(others.map(Value::to_string))
            });
            let differ = Vec::from_iter(with.symmetric_difference(&without).cloned());
            let (which, differ) = (&pair.name, differ.join("\n"));
            prop_assert!(differ.is_empty(), "without {which} this differs\n{differ}");
        }
        Ok(pairs.iter().any(Pair::kept))
    });
}

/// When the map keeps "seen" against "not seen" or the reverse, a notice names the source and the
/// field. When nothing was held back, no notice says so. What a notice says about who saw a field
/// is true.
#[test]
fn a_result_held_back_is_named() {
    for_all(|(pairs, _), held, new| {
        let Ok((merged, notices)) = environment::merge_with_notices(held, new) else {
            return Ok(false);
        };
        for pair in pairs {
            let (repo, field) = pair.name.split_once(' ').unwrap_or((&pair.name, ""));
            let kind = if field.is_empty() { "SOURCE" } else { "FIELD" };
            let mut sources = merged.data.sources.iter();
            let source = sources.find(|source| name(source) == repo);
            let id = source.map_or(repo, |source| source["id"].as_str().unwrap());
            let named = notices.iter().filter(|notice| {
                let words = notice.message.split_whitespace();
                let words = words.map(|word| word.trim_matches(|c| ".,:;\"'`()[]".contains(c)));
                let words: BTreeSet<_> = words.collect();
                notice.code == format!("{kind}_MEASUREMENT_NOT_APPLIED")
                    && (words.contains(id) || words.contains(repo))
                    && (field.is_empty() || words.contains(field))
            });
            let messages = Vec::from_iter(named.map(|notice| &notice.message));
            let silent = messages.is_empty() && pair.contradicted();
            prop_assert!(!silent, "{}: held back silently", pair.name);
            let map_says = |seen| pair.held.iter().any(|held| held.seen == Some(seen));
            let run_saw = pair.new.is_some_and(|new| new.seen == Some(true));
            for message in messages {
                prop_assert!(pair.kept(), "not held back: {message}");
                for (claim, holds) in [
                    ("Only this run saw ", run_saw && !map_says(true)),
                    ("Only the map saw ", !run_saw && map_says(true)),
                    (
                        "conflicting results for ",
                        map_says(true) && map_says(false),
                    ),
                ] {
                    let claimed = message.split_once(claim).is_some_and(|(_, rest)| {
                        let names = rest.split(". ").next().unwrap().trim_end_matches('.');
                        names.split(", ").any(|name| name == field)
                    });
                    prop_assert!(holds || !claimed, "{}: not true: {message}", pair.name);
                }
            }
        }
        Ok(pairs.iter().any(Pair::contradicted))
    });
}
