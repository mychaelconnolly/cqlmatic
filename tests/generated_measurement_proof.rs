//! Generated offline imports of source and field measurements, with and without their receipts.
use cqlmatic::{
    contracts::{Cloud, Diagnostic, EnvironmentId, Scope},
    discovery::{self, DiscoverReport, DiscoverRequest},
    environment::{self, Pack},
    inventory::{self, InventoryState, NativeRun, PackReference, TargetScope},
    mcp,
    network::SearchBackend,
};
use proptest::{prelude::*, test_runner::*};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

const SOURCES: [&str; 3] = ["alpha", "beta", "gamma"];
const FIELDS: [&str; 3] = ["example_user", "example.host", "#example_tag"];
const T0: &str = "2026-01-01T00:00:00Z";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Count {
    repo: &'static str,
    field: &'static str,
    window: u8,
    seen: bool,
}

#[derive(Clone, Copy, Debug)]
struct Import {
    count: Count,
    receipt: bool,
}

fn scope(repo: &str) -> Scope {
    Scope {
        repo: Some(repo.into()),
        ..Scope::default()
    }
}

fn target() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "search-all".into(),
    }
}

// Windows 1 and 2 end together. Window 2 starts later.
fn window(number: u8) -> (String, String) {
    let (start, end) = [(0, 4), (4, 12), (8, 12), (12, 16)][usize::from(number)];
    let at = |minute| format!("2026-01-01T00:{minute:02}:00Z");
    (at(start), at(end))
}

struct Answers {
    count: Count,
    rows: Vec<Value>,
}

impl SearchBackend for Answers {
    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        assert!(query.contains(self.count.repo), "{query}");
        let expected = window(self.count.window);
        assert_eq!(
            (start, end),
            (expected.0.as_str(), expected.1.as_str()),
            "{query}"
        );
        self.rows = if query.contains("stats([count(as=total), ") {
            let mut row = json!({"total":10});
            for (i, (offset, _)) in query.match_indices("count(field=").enumerate() {
                let name = query[offset..].split('"').nth(1).unwrap();
                row[format!("c{i}")] =
                    json!(u64::from(name == self.count.field && self.count.seen) * 5);
            }
            vec![row]
        } else if query.contains("count(as=total)") {
            vec![json!({"total":10})]
        } else if query.contains("head(") && !query.contains("fieldset()") {
            vec![]
        } else {
            panic!("unexpected search: {query}");
        };
        Ok(discovery::probe_id_for(view, query, start, end))
    }

    fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
        Ok(json!({"done":true, "cancelled":false, "metaData":{}, "events":self.rows}))
    }

    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        self.rows.clear();
        Ok(())
    }
}

struct Run {
    pack: Pack,
    fresh: Pack,
    request: DiscoverRequest,
    report: DiscoverReport,
    id: String,
    digest: String,
}

impl Run {
    fn new(count: Count) -> Self {
        let (start, end) = window(count.window);
        let source = scope(count.repo);
        let request = serde_json::from_value(json!({
            "schema_version":1, "environment":target(), "sources":[source],
            "start":start, "end":end, "depth":"full", "partial_listing":true,
            "population_fields":[{"source":source, "fields":[count.field]}],
            "max_queries":20, "max_seconds":60,
        }))
        .unwrap();
        let mut backend = Answers {
            count,
            rows: vec![],
        };
        let (pack, mut report) = mcp::execute_native_one_shot(&request, &mut backend);
        let pack = pack.unwrap_or_else(|| panic!("{count:?}: {:?}", report.diagnostics));
        report.active_pack_updated = true;
        mcp::bind_native_one_shot(&mut report, None, Some(&pack)).unwrap();
        let bytes = serde_json::to_vec(&report).unwrap();
        let (request, report, fresh, id) = mcp::verify_native_proof(&bytes, &pack).unwrap();
        Self {
            pack,
            fresh,
            request,
            report,
            id,
            digest: cqlmatic::sha256_hex(&bytes),
        }
    }

    fn adopt(&self, active: &Pack) -> NativeRun {
        NativeRun::adopt(
            self.id.clone(),
            format!("proof-{}.json", self.id),
            self.digest.clone(),
            0,
            &self.request,
            &self.report,
            &self.fresh,
            active,
        )
        .unwrap()
    }
}

#[derive(Clone, Copy)]
enum Rule {
    Exact,
    Independent,
    Replaced,
}

type Fields = BTreeMap<(&'static str, &'static str), (bool, bool)>;

fn play(
    actions: &[Import],
    runs: &BTreeMap<Count, Run>,
    rule: Rule,
) -> Result<Fields, TestCaseError> {
    let mut state = InventoryState::new(T0).unwrap();
    state
        .confirm(
            target(),
            TargetScope::SelectedSources,
            "example sources".into(),
            SOURCES.into_iter().map(scope).collect(),
            T0,
        )
        .unwrap();
    let mut latest = None::<Pack>;
    let mut fields = BTreeMap::<_, Count>::new();
    let mut sources = BTreeMap::<_, Count>::new();
    let mut answers = BTreeSet::new();
    let mut result = Fields::new();
    for (index, &Import { count, receipt }) in actions.iter().enumerate() {
        let step = index + 1;
        let run = &runs[&count];
        let active = if let Some(old) = latest.as_ref() {
            let measured = state
                .native_runs
                .iter()
                .flat_map(|r| r.sources.keys().cloned());
            environment::import_update(old, &run.pack, &measured.collect())
                .unwrap()
                .pack
        } else {
            environment::validate_update_input(&run.pack).unwrap();
            run.pack.clone()
        };
        if latest.as_ref().is_none_or(|old| old.data != active.data) {
            let reference = PackReference {
                path: format!("pack-{step}.json"),
                content_digest: active.content_digest.clone(),
                input_content_digest: None,
                imported_at: T0.into(),
                discovery_run: None,
                pruned_at: None,
                cleanup_pending: false,
            };
            state.packs = vec![reference.clone()];
            state.active_pack = Some(reference);
            latest = Some(active);
        }
        let active = latest.as_ref().unwrap();
        if receipt && answers.insert(count) {
            let mut adopted = run.adopt(active);
            let volumes = inventory::native_volumes(&run.request, &run.report).unwrap();
            adopted.volumes = state.new_volumes(&adopted, volumes, Some(active)).0;
            adopted.rebind();
            if !adopted.sources.is_empty() || !adopted.volumes.is_empty() {
                state.native_runs.push(adopted);
            }
        }

        let current = sources.entry(count.repo).or_insert(count);
        if count.window > current.window {
            *current = count;
        }
        let current = fields.entry((count.repo, count.field)).or_insert(count);
        // Of two windows that end together, the one that saw the field counts.
        let ends = [count, *current].map(|count| window(count.window).1);
        let counts = if ends[0] == ends[1] && count.seen != current.seen {
            count.seen
        } else {
            count.window > current.window
        };
        if counts {
            *current = count;
        }

        if matches!(rule, Rule::Exact) {
            for answer in &answers {
                let saved = &runs[answer];
                let id = discovery::source_id(&scope(answer.repo));
                let adopted = saved.adopt(active);
                let audit =
                    adopted.adoption_report(&saved.request, &saved.report, &saved.fresh, active);
                let reason = &audit.sources[&id];
                let source_expected = sources[answer.repo] == *answer;
                prop_assert_eq!(
                    reason == "credited",
                    source_expected,
                    "step {}, {:?} source, {}",
                    step,
                    answer,
                    reason
                );
                let field = audit
                    .fields
                    .iter()
                    .find(|f| f.source_id == id && f.field == answer.field)
                    .unwrap();
                let field_expected = fields[&(answer.repo, answer.field)] == *answer;
                prop_assert_eq!(
                    field.credited,
                    field_expected,
                    "step {}, {:?} field, {}",
                    step,
                    answer,
                    field.reason
                );
            }
            continue;
        }

        let status = inventory::assess(&state, std::slice::from_ref(active)).unwrap();
        let mut actual = Fields::new();
        for source in &status.sources {
            let repo = SOURCES
                .iter()
                .copied()
                .find(|&r| Some(r) == source.selectors.repo.as_deref())
                .unwrap();
            for field in source.fields.iter().filter(|f| f.measured) {
                if let Some(&name) = FIELDS.iter().find(|&&name| name == field.field) {
                    actual.insert(
                        (repo, name),
                        (field.observed, !field.needs_measurement_proof),
                    );
                }
            }
        }
        // A source without any saved receipt has an unknown measurement state, not a missing proof.
        let expected = fields
            .iter()
            .map(|(&key, m)| {
                let unknown = !answers.iter().any(|answer| answer.repo == key.0);
                (key, (m.seen, unknown || answers.contains(m)))
            })
            .collect();
        prop_assert_eq!(&actual, &expected, "step {}, (seen, has proof)", step);
        result = actual;
    }
    Ok(result)
}

fn case(rule: Rule, repo: usize, field: usize, switches: [bool; 6]) -> (Vec<Import>, usize) {
    let mut pair;
    let group = match rule {
        Rule::Exact => {
            let [seen, next, reverse, tied_end, same_field, _] = switches;
            let later = if tied_end { 2 } else { 3 };
            pair = vec![
                import(repo, field, 1, seen, true),
                import(repo, field + usize::from(!same_field), later, next, false),
            ];
            if reverse {
                pair.reverse();
            }
            2 * usize::from(same_field) + usize::from(tied_end)
        }
        Rule::Independent => {
            let [seen, next, other_receipt, reverse, third_source, third_seen] = switches;
            let sibling = import(repo, field + 1, 2, next, false);
            pair = vec![import(repo, field, 0, seen, true), sibling];
            pair.insert(
                if reverse { 0 } else { 2 },
                import(repo + 1, field + 1, 2, next, other_receipt),
            );
            if third_source {
                pair.push(import(repo + 2, field + 2, 3, third_seen, true));
            }
            pair.push(sibling);
            2 * usize::from(other_receipt) + usize::from(reverse)
        }
        Rule::Replaced => {
            let [seen, next, reverse, tied_end, newer_receipt, reattach] = switches;
            let later = if tied_end { 2 } else { 3 };
            let older = import(repo, field, 1, seen, !newer_receipt);
            let newer = import(repo, field, later, next, newer_receipt);
            let (first, last) = if reverse {
                (newer, older)
            } else {
                (older, newer)
            };
            let repeat = if reattach {
                Import {
                    receipt: true,
                    ..newer
                }
            } else {
                last
            };
            pair = vec![import(repo, field + 1, 0, true, true), first, last, repeat];
            2 * usize::from(newer_receipt) + usize::from(reverse)
        }
    };
    (pair, group)
}

fn for_all(rule: Rule) {
    let config = contextualize_config(Config {
        cases: 48,
        rng_seed: RngSeed::Fixed(2026),
        failure_persistence: None,
        ..Config::default()
    });
    let cases = config.cases;
    let tested = Cell::new([0; 4]);
    let runs = RefCell::new(BTreeMap::new());
    let mut runner = TestRunner::new(config);
    let outcome = runner.run(
        &(0..3usize, 0..3usize, any::<[bool; 6]>()),
        |(repo, field, switches)| {
            let (actions, group) = case(rule, repo, field, switches);
            let mut runs = runs.borrow_mut();
            for action in &actions {
                runs.entry(action.count)
                    .or_insert_with(|| Run::new(action.count));
            }
            let result: Result<(), TestCaseError> = (|| {
                let mut with = play(&actions, &runs, rule)?;
                if matches!(rule, Rule::Independent) {
                    let focus = SOURCES[repo];
                    let alone: Vec<_> = actions
                        .iter()
                        .copied()
                        .filter(|a| a.count.repo == focus)
                        .collect();
                    with.retain(|(repo, _), _| *repo == focus);
                    prop_assert_eq!(
                        with,
                        play(&alone, &runs, rule)?,
                        "with and without other sources"
                    );
                }
                Ok(())
            })();
            let mut coverage = tested.get();
            coverage[group] += 1;
            tested.set(coverage);
            result.map_err(|error| {
                let steps = actions.iter().map(|a| format!("{a:?}")).collect::<Vec<_>>();
                TestCaseError::fail(format!("{error}\n{}", steps.join("\n")))
            })
        },
    );
    match outcome {
        Ok(()) => assert!(
            tested.get().into_iter().all(|count| count >= cases / 10),
            "too few cases in an input group: {:?}",
            tested.get()
        ),
        Err(error) => panic!("{error}\n{runner}"),
    }
}

fn import(repo: usize, field: usize, window: u8, seen: bool, receipt: bool) -> Import {
    Import {
        count: Count {
            repo: SOURCES[repo % 3],
            field: FIELDS[field % 3],
            window,
            seen,
        },
        receipt,
    }
}

/// A receipt credits only the source and field counts from its exact search window.
#[test]
fn credit_requires_the_exact_measurement() {
    for_all(Rule::Exact);
}

/// Importing evidence for another source or field leaves existing proof decisions alone.
#[test]
fn unrelated_imports_leave_measurement_proof_alone() {
    for_all(Rule::Independent);
}

/// The retained field count uses its own receipt in both import orders.
#[test]
fn replacement_uses_the_receipt_of_the_retained_count() {
    for_all(Rule::Replaced);
}
