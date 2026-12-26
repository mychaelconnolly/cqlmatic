use cqlmatic::{
    contracts::{Cloud, Diagnostic, EnvironmentId, Scope},
    discovery::{DiscoveryDepth, source_id},
    environment::{Pack, PackData},
    inventory::{
        self, DiscoveryMode, DiscoveryRun, InventoryState, NativeCoverage, NativeRun,
        NativeSourceReason, NativeVolume, PackReference, ParserBinding, ParserPage, QuickDepth,
        RawSnapshot, SourceReview, TargetScope,
    },
};
use proptest::{collection::vec, prelude::*, test_runner::*};
use serde_json::{Value, json};
use std::{cell::Cell, collections::BTreeSet};

fn known_quiet_status(source: &Value) -> bool {
    source["known_quiet"]["active"].as_bool().unwrap_or(false)
}

fn quiet_exception_count(status: &Value) -> Option<u64> {
    status["complete_except_known_quiet"]
        .as_bool()
        .unwrap_or(false)
        .then(|| status["known_quiet_source_count"].as_u64().unwrap())
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Measure(bool),
    Census { events: bool, backdated: bool },
    Mark,
}

#[derive(Clone, Debug)]
struct Source {
    other_work_done: bool,
    history: Vec<Step>,
}

#[derive(Default)]
struct Expected {
    latest: Option<(u32, bool)>,
    marked_window: Option<u32>,
    measured_live: bool,
}

impl Expected {
    fn observe(&mut self, end: u32, events: bool) {
        if self.latest.is_none_or(|(latest, _)| end > latest) {
            self.latest = Some((end, events));
        }
        if events && self.marked_window.is_some_and(|marked| end > marked) {
            self.marked_window = None;
        }
    }

    fn mark(&mut self) -> bool {
        if let Some((end, false)) = self.latest {
            self.marked_window = Some(end);
            return true;
        }
        false
    }

    fn quiet(&self) -> bool {
        self.latest.is_some_and(|(_, events)| !events)
    }

    fn known_quiet(&self) -> bool {
        self.quiet() && self.marked_window.is_some()
    }

    fn done(&self) -> bool {
        self.measured_live && !self.quiet()
    }
}

fn inputs(with_marks: bool) -> impl Strategy<Value = Vec<Source>> {
    use Step::{Census, Mark, Measure};
    let history = if with_marks {
        let steps = prop_oneof![
            4 => any::<bool>().prop_map(Measure),
            3 => (any::<bool>(), any::<bool>()).prop_map(|(events, backdated)| Census { events, backdated }),
            4 => Just(Mark),
        ];
        let late_live = Census {
            events: true,
            backdated: true,
        };
        let new_live = Census {
            events: true,
            backdated: false,
        };
        prop_oneof![
            3 => vec(steps, 1..=6),
            2 => prop::sample::select(vec![
                vec![Mark, Measure(false), Mark, late_live],
                vec![Measure(false), Mark, new_live, Measure(false)],
                vec![Measure(false), Mark, Measure(true)],
                vec![Measure(true), Census { events: false, backdated: true }, Mark],
                vec![Measure(true), Census { events: false, backdated: false }, Mark],
                vec![Census { events: false, backdated: false }, Mark],
                vec![Measure(false), Mark],
            ]),
        ]
        .boxed()
    } else {
        vec(any::<bool>().prop_map(Measure), 1..=6).boxed()
    };
    let varied_sources = vec(
        (prop::bool::weighted(0.85), history).prop_map(|(other_work_done, history)| Source {
            other_work_done,
            history,
        }),
        1..=3,
    );
    if with_marks {
        prop_oneof![
            4 => varied_sources,
            1 => (2_usize..=3).prop_map(|count| vec![
                Source { other_work_done: true, history: vec![Measure(false), Mark] };
                count
            ]),
        ]
        .boxed()
    } else {
        varied_sources.boxed()
    }
}

const ORIGIN: &str = "2026-01-02T00:00:00Z";

fn time(minute: u32) -> String {
    format!("2026-01-02T{:02}:{:02}:00Z", minute / 60, minute % 60)
}

fn scope(index: usize) -> Scope {
    Scope {
        repo: Some("synthetic_repo".into()),
        type_: Some(format!("source_{index}")),
        event: None,
    }
}

fn environment() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "00000000000000000000000000000000".into(),
        view: "search-all".into(),
    }
}

struct Inventory {
    state: InventoryState,
    packs: Vec<Pack>,
}

impl Inventory {
    fn new(sources: &[Source]) -> Self {
        let mut state = InventoryState::new(ORIGIN).unwrap();
        state
            .confirm(
                environment(),
                TargetScope::FullEnvironment,
                "Synthetic source coverage".into(),
                (0..=sources.len()).map(scope).collect(),
                ORIGIN,
            )
            .unwrap();
        state
            .import_parser_inventory(
                vec![ParserPage {
                    offset: 0,
                    limit: 100,
                    snapshot: RawSnapshot::new(
                        br#"{"resources":[],"meta":{"pagination":{"offset":0,"total":0}}}"#,
                        ORIGIN,
                    )
                    .unwrap(),
                }],
                vec![],
            )
            .unwrap();
        for (index, done) in std::iter::once(true)
            .chain(sources.iter().map(|source| source.other_work_done))
            .enumerate()
        {
            let id = source_id(&scope(index));
            state
                .set_binding(
                    &id,
                    ParserBinding::NotApplicable {
                        reason: NativeSourceReason::FalconSensorNative,
                        reviewed_at: ORIGIN.into(),
                        evidence: "Synthetic native source".into(),
                    },
                )
                .unwrap();
            if done {
                state.source_mut(&id).unwrap().review = Some(SourceReview {
                    purpose: "Synthetic source".into(),
                    data_model: "Synthetic events".into(),
                    reviewed_at: ORIGIN.into(),
                    evidence: "Synthetic source contract".into(),
                });
            }
        }

        let mut inventory = Self {
            state,
            packs: Vec::new(),
        };
        inventory.census(&scope(0), 1, 1, true);
        inventory.measure(&scope(0), 2, true);
        inventory
    }

    /// A census returns no row for a source without events. That proves no zero for it.
    fn census(&mut self, source: &Scope, end: u32, arrival: u32, events: bool) {
        let plan = self
            .state
            .prepare_scout(environment(), time(end - 1), time(end))
            .unwrap();
        let row = if events { source } else { &scope(0) };
        let response = json!({"result":[{
            "#repo": row.repo, "#type": row.type_, "events": 1
        }]});
        self.state
            .import_scout(
                plan.arguments,
                response.to_string().as_bytes(),
                &time(arrival),
            )
            .unwrap();
        self.settle();
    }

    fn measure(&mut self, scope: &Scope, minute: u32, events: bool) {
        let id = source_id(scope);
        let state_path = format!("run-{minute}.json");
        let pack_path = format!("pack-{minute}.json");
        let start = time(minute - 1);
        let end = time(minute);
        if events {
            let mut data = self
                .packs
                .last()
                .map_or_else(PackData::default, |pack| pack.data.clone());
            let proof = format!("prov:source-{minute}");
            data.sources.retain(|record| record["id"] != id);
            data.sources.push(json!({
                "id": id, "kind": "source", "name": scope.type_,
                "inventory_status": "observed-only",
                "selectors": {"repo": scope.repo, "type": scope.type_},
                "evidence": {"observed": true, "observation_window": format!("{start}/{end}")},
                "provenance_ids": [proof]
            }));
            data.provenance.push(json!({
                "id": proof, "source_type": "mcp-observation",
                "canonical_source": "Synthetic observation", "retrieved_at": end,
                "redaction_status": "none", "coverage_status": "observed-only"
            }));
            let pack = Pack::new(environment(), end.clone(), data).unwrap();
            let reference = PackReference {
                pruned_at: None,
                cleanup_pending: false,
                path: pack_path.clone(),
                content_digest: pack.content_digest.clone(),
                input_content_digest: None,
                imported_at: end.clone(),
                discovery_run: Some(state_path.clone()),
            };
            self.state.packs.push(reference.clone());
            self.state.active_pack = Some(reference);
            self.packs.push(pack);
        }
        self.state.discovery_runs.push(DiscoveryRun {
            pruned_at: None,
            cleanup_pending: false,
            state_path,
            pack_path,
            receipt_path: format!("receipt-{minute}.json"),
            elapsed_seconds: 1.0,
            start,
            end,
            mode: DiscoveryMode::Full,
            quick_depth: QuickDepth::SourcesAndFields,
            max_queries: 16,
            max_seconds: 60,
            value_fields: Vec::new(),
            source_ids: vec![id.clone()],
            measured_fields: Default::default(),
            measured_at: Default::default(),
            quiet_source_ids: if events { Vec::new() } else { vec![id] },
            events_source_ids: Vec::new(),
            status: if events { "complete" } else { "failed" }.into(),
            answered: if events { 2 } else { 1 },
        });
        self.settle();
    }

    /// Every action that saves the inventory does this first.
    fn settle(&mut self) {
        self.state.end_known_quiet(self.packs.last());
    }

    fn mark_known_quiet(&mut self, source: &Scope, at: &str) -> Result<(), Diagnostic> {
        self.state.confirm_quiet_source(
            &source_id(source),
            "Synthetic zero observation".into(),
            at.into(),
            self.packs.last(),
        )
    }

    fn status(&mut self, at: &str) -> inventory::InventoryStatus {
        self.state.reconciled_evidence_sha256 = Some(self.state.evidence_digest().unwrap());
        self.state.reconciled_at = Some(at.into());
        inventory::assess_at(&self.state, &self.packs, at).unwrap()
    }
}

fn compare(sources: &[Source]) -> Result<[bool; 8], TestCaseError> {
    let mut inventory = Inventory::new(sources);
    let mut expected = Vec::new();
    let mut accepted_mark = false;
    let mut refused_mark = false;
    let mut retained_after_older_positive = false;
    let mut revoked_after_newer_positive = false;
    for (index, source) in sources.iter().enumerate() {
        let scope = scope(index + 1);
        let mut model = Expected::default();
        for (step, &event) in source.history.iter().enumerate() {
            let arrival = 40 * (index as u32 + 1) + 4 * (step as u32 + 1);
            match event {
                Step::Measure(events) => {
                    let was_marked = model.known_quiet();
                    model.observe(arrival, events);
                    revoked_after_newer_positive |= events && was_marked && !model.known_quiet();
                    model.measured_live = events;
                    inventory.measure(&scope, arrival, events);
                }
                Step::Census { events, backdated } => {
                    let end = if backdated { arrival - 10 } else { arrival };
                    if events {
                        let was_marked = model.known_quiet();
                        model.observe(end, events);
                        retained_after_older_positive |= was_marked && model.known_quiet();
                        revoked_after_newer_positive |= was_marked && !model.known_quiet();
                    }
                    inventory.census(&scope, end, arrival, events);
                }
                Step::Mark => {
                    let may_mark = model.mark();
                    let actual = inventory.mark_known_quiet(&scope, &time(arrival));
                    prop_assert_eq!(
                        actual.is_ok(),
                        may_mark,
                        "mark on {:?} at step {} returned {:?}",
                        scope,
                        step,
                        actual
                    );
                    accepted_mark |= may_mark;
                    refused_mark |= !may_mark;
                }
            }
        }
        expected.push(model);
    }

    let status = inventory.status(&time(160));
    let complete = sources
        .iter()
        .zip(&expected)
        .all(|(source, model)| source.other_work_done && model.done());
    let quiet = expected.iter().any(Expected::quiet);
    let otherwise_complete = sources
        .iter()
        .zip(&expected)
        .all(|(source, model)| source.other_work_done && (model.done() || model.quiet()));
    prop_assert_eq!(status.full_map_complete, complete, "full_map_complete");

    let known_count = expected.iter().filter(|model| model.known_quiet()).count() as u64;
    let report = serde_json::to_value(&status).unwrap();
    for (index, model) in expected.iter().enumerate() {
        let id = source_id(&scope(index + 1));
        let source = report["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|source| source["source_id"] == id)
            .unwrap();
        prop_assert_eq!(
            known_quiet_status(source),
            model.known_quiet(),
            "effective mark for {}",
            id
        );
    }
    let except_quiet = (known_count > 0
        && sources.iter().zip(&expected).all(|(source, model)| {
            source.other_work_done && (model.done() || model.known_quiet())
        }))
    .then_some(known_count);
    prop_assert_eq!(
        quiet_exception_count(&report),
        except_quiet,
        "map completion except known quiet sources"
    );
    Ok([
        complete,
        quiet && otherwise_complete,
        accepted_mark,
        refused_mark,
        retained_after_older_positive,
        revoked_after_newer_positive,
        except_quiet.is_some(),
        except_quiet.is_some_and(|count| count > 1),
    ])
}

fn check_histories(with_marks: bool) {
    let config = contextualize_config(Config {
        cases: 128,
        rng_seed: RngSeed::Fixed(2026),
        failure_persistence: None,
        ..Config::default()
    });
    let cases = config.cases;
    let counts = Cell::new([0; 8]);
    TestRunner::new(config)
        .run(&inputs(with_marks), |sources| {
            let exercised = compare(&sources)?;
            counts.set(std::array::from_fn(|index| {
                counts.get()[index] + u32::from(exercised[index])
            }));
            Ok(())
        })
        .unwrap();

    let counts = counts.get();
    let base_minimum = [cases * 9 / 128, cases * 28 / 128];
    let mark_minimum = [cases / 32; 8];
    let minimum: &[u32] = if with_marks {
        &mark_minimum
    } else {
        &base_minimum
    };
    let checks = &counts[..minimum.len()];
    eprintln!("Coverage counts across {cases} maps: {checks:?}");
    assert!(
        checks
            .iter()
            .zip(minimum)
            .all(|(count, minimum)| count >= minimum),
        "too few cases: {checks:?} of {cases} (complete, quiet-only, marks accepted/refused/retained/revoked, complete except one or more/multiple quiet sources)"
    );
}

/// An expected source with a current zero prevents full-map completion.
#[test]
fn unmarked_sources_must_be_done_for_full_completion() {
    check_histories(false);
}

/// A mark requires current zero evidence, ends at a later positive, and excuses only quiet work.
#[test]
fn known_quiet_sources_are_the_only_completion_exceptions() {
    check_histories(true);
}

/// Three imported runs that counted one source, after a zero of the inventory's own run or without
/// one. A zero counts only when its window ends after every imported window with events and it was
/// answered after them, whatever the order of the imports.
#[test]
fn the_order_of_imported_counts_makes_no_difference() {
    let source = Source {
        other_work_done: true,
        history: vec![],
    };
    let mut own_zero = Inventory::new(std::slice::from_ref(&source));
    own_zero.measure(&scope(1), 40, false);
    compare_import_orders(&Inventory::new(&[source]));
    compare_import_orders(&own_zero);
}

fn compare_import_orders(before: &Inventory) {
    let id = source_id(&scope(1));
    let run_id = |index: usize| format!("{index:064}");
    let answers = [(10, 0), (10, 5), (20, 0), (20, 5), (30, 0), (30, 5)];
    let cases = answers.len().pow(3);
    for case in 0..2 * cases {
        // The runs are answered in this order, or all at the same moment.
        let together = case >= cases;
        let runs = [case, case / 6, case / 36].map(|index| answers[index % 6]);
        let counts = |index: &usize| {
            let (end, events) = runs[*index];
            let newer = |(other, (window, events)): (usize, &(u32, u64))| {
                *events == 0 || *window < end && other < *index && !together
            };
            events == 0 && runs.iter().enumerate().all(newer)
        };
        let latest = (0..3)
            .filter(counts)
            .max_by_key(|index| (runs[*index].0, *index));
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let mut inventory = Inventory {
                state: before.state.clone(),
                packs: before.packs.clone(),
            };
            for index in order {
                let (end, events) = runs[index];
                let path = format!("run-{index}.json");
                let after = inventory.state.discovery_runs.len();
                let mut run = NativeRun::all_quiet(run_id(index), path, "0".repeat(64), after);
                let volume = NativeVolume {
                    events,
                    start: time(end - 5),
                    end: time(end),
                    retrieved_at: time(100 + if together { 0 } else { index as u32 }),
                };
                let volumes = [(id.clone(), volume)].into();
                run.volumes = inventory.state.new_volumes(&run, volumes, None).0;
                run.rebind();
                // The import refuses a run that adds nothing.
                if !run.volumes.is_empty() {
                    inventory.state.native_runs.push(run);
                }
            }
            let status = inventory.status(&time(160));
            let source = status.sources.iter().find(|source| source.source_id == id);
            let quiet = source.unwrap().quiet.as_ref();
            let case = format!("{runs:?}, together {together}, imported in the order {order:?}");
            assert_eq!(
                quiet.map(|quiet| quiet.end.clone()),
                latest.map(|index| time(runs[index].0)),
                "{case}"
            );
            if !together {
                let run = quiet.map(|quiet| quiet.native_run_id.clone());
                assert_eq!(run, latest.map(|index| Some(run_id(index))), "{case}");
            }
        }
    }
}

/// One run counted zero events and another counted events, one of them in a whole repository and the
/// other for one of its types. Events of the type count for the repository by the same rule as
/// between runs of one source, also when their run measured the type. Events of the repository say
/// nothing about the type.
#[test]
fn events_of_one_type_count_for_its_repository_in_every_import_order() {
    let repository = Scope {
        type_: None,
        ..scope(1)
    };
    let mut before = Inventory::new(&[]);
    let environment = environment();
    before
        .state
        .confirm(
            environment,
            TargetScope::FullEnvironment,
            "Synthetic source coverage".into(),
            vec![scope(0), scope(1), repository.clone()],
            ORIGIN,
        )
        .unwrap();
    let (repository, one_type) = (source_id(&repository), source_id(&scope(1)));
    for case in 0..24_usize {
        let (zero, events) = [(10, 20), (20, 20), (20, 10)][case % 3];
        let [zero_last, zero_first, measured] = [3, 6, 12].map(|n| case / n % 2 == 1);
        let order = if zero_first { [0, 1] } else { [1, 0] };
        for (quiet, other) in [(&repository, &one_type), (&one_type, &repository)] {
            let mut state = before.state.clone();
            for index in order {
                let after = state.discovery_runs.len();
                let mut run = NativeRun::all_quiet(
                    format!("{index:064}"),
                    format!("run-{index}.json"),
                    "0".repeat(64),
                    after,
                );
                let end = [zero, events][index];
                let id = [quiet, other][index].clone();
                let retrieved_at = time(100 + u32::from((index == 0) == zero_last));
                if index == 1 && measured {
                    let coverage = NativeCoverage {
                        end: time(end),
                        start: Some(time(end - 5)),
                        retrieved_at: Some(retrieved_at),
                        depth: DiscoveryDepth::Full,
                        listing: Some(true),
                        fields: BTreeSet::new(),
                        value_fields: BTreeSet::new(),
                        measured_at: BTreeSet::new(),
                    };
                    run.sources.insert(id, coverage);
                } else {
                    let volume = NativeVolume {
                        events: [0, 5][index],
                        start: time(end - 5),
                        end: time(end),
                        retrieved_at,
                    };
                    run.volumes = state.new_volumes(&run, [(id, volume)].into(), None).0;
                }
                run.rebind();
                if !run.volumes.is_empty() || !run.sources.is_empty() {
                    state.native_runs.push(run);
                }
            }
            let mut inventory = Inventory {
                state,
                packs: before.packs.clone(),
            };
            let status = inventory.status(&time(160));
            let is_quiet = |id: &str| {
                let source = status.sources.iter().find(|source| source.source_id == id);
                source.unwrap().quiet.is_some()
            };
            let expected = *quiet == one_type || zero > events && zero_last;
            assert_eq!(
                (is_quiet(quiet), is_quiet(other)),
                (expected, false),
                "zero for {quiet} until {zero}, events for {other} until {events}, zero answered last {zero_last}, zero imported first {zero_first}, events measured {measured}"
            );
        }
    }
}
