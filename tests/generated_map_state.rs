//! Generated inventory histories. PROPTEST_CASES and PROPTEST_RNG_SEED override the defaults.
#[path = "support/cli.rs"]
mod cli;

use cqlmatic::{
    contracts::{Diagnostic, EnvironmentId, Scope},
    discovery::{self, Origin},
    environment::{self, Pack},
    inventory::{
        self, DiscoveryMode, DiscoveryRun, InventoryState, InventoryStatus, PackReference,
        Progress, QuickDepth, TargetScope,
    },
    network::SearchBackend,
};
use proptest::{prelude::*, test_runner::*};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdout, Stdio},
    time::{Duration, Instant},
};

fn at(day: usize) -> String {
    format!("2026-01-{day:02}T00:00:00Z")
}

fn kind(index: usize) -> String {
    format!("source_{index}")
}

fn scope(index: usize) -> Scope {
    serde_json::from_value(json!({"repo":"synthetic_repo","type":kind(index)})).unwrap()
}

fn mode(quick: bool) -> DiscoveryMode {
    if quick {
        DiscoveryMode::Quick
    } else {
        DiscoveryMode::Full
    }
}

#[derive(Clone)]
struct Map {
    state: InventoryState,
    packs: Vec<Pack>,
}

impl Map {
    fn new(count: usize, quick: bool, reverse: bool) -> Self {
        let env: EnvironmentId = serde_json::from_value(
            json!({"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"}),
        )
        .unwrap();
        let mut state = InventoryState::new(&at(1)).unwrap();
        state.discovery_mode = mode(quick);
        let plan = state
            .prepare_scout_with_budget(env.clone(), at(1), at(2), Some(60))
            .unwrap();
        let mut rows: Vec<_> = (0..=count)
            .map(|i| json!({"#repo":"synthetic_repo","#type":kind(i),"events":10}))
            .collect();
        if reverse {
            rows.reverse();
        }
        let result = json!({"result":rows}).to_string();
        state
            .import_scout(plan.arguments, result.as_bytes(), &at(2))
            .unwrap();
        let selected = (0..count).map(scope).collect();
        state
            .confirm(
                env,
                TargetScope::SelectedSources,
                "Synthetic selection".into(),
                selected,
                &at(2),
            )
            .unwrap();
        for source in state.sources.iter_mut().filter(|s| s.expected) {
            source.review = serde_json::from_value(json!({"purpose":"Synthetic logs",
                "data_model":"Synthetic events","reviewed_at":at(2),"evidence":"Saved source review"})).unwrap();
            source.binding = serde_json::from_value(json!({"kind":"not-applicable",
                "reason":"falcon-sensor-native","reviewed_at":at(2),"evidence":"Synthetic native source"})).unwrap();
        }
        Self {
            state,
            packs: vec![],
        }
    }

    fn reconcile(&mut self) {
        self.state.reconciled_evidence_sha256 = Some(self.state.evidence_digest().unwrap());
        self.state.reconciled_at = Some(at(12));
    }

    fn status(&self) -> InventoryStatus {
        let mut status = inventory::assess_at(&self.state, &self.packs, &at(12)).unwrap();
        inventory::advise(&self.state, &mut status, None);
        status
    }

    fn progress(&self) -> Value {
        let report = self.status();
        let sources: Vec<_> = report.sources.iter().map(|source| json!({
            "source":source.selectors.type_, "selected":source.expected,
            "state":[source.status, source.measurements, source.observation, source.interpretation, source.parser],
            "listing":source.field_coverage.listing,
            "measured_fields":source.field_coverage.counts.measured,
            "values":source.fields.iter().filter(|f| f.values_requested)
                .map(|f| (&f.field, f.values)).collect::<Vec<_>>(),
            "quiet":source.quiet.as_ref().map(|zero| (&zero.start, &zero.end, zero.events)),
            "next":source.next_actions
        })).collect();
        json!({"completion":[report.quick_scope_complete, report.selected_scope_complete,
            report.full_map_complete, report.complete_except_known_quiet],
            "reconciliation":report.reconciliation, "next":report.completion_detail.unwrap().next_action,
            "sources":sources})
    }

    fn done(&self) -> Vec<bool> {
        self.status()
            .sources
            .iter()
            .filter(|s| s.expected)
            .map(|s| s.measurements == Progress::Done)
            .collect()
    }

    fn save_for_queries(&mut self, path: &Path) {
        if let Some(reference) = self.state.packs.last_mut() {
            let file = path.with_file_name(&reference.path);
            fs::write(
                &file,
                serde_json::to_vec(self.packs.last().unwrap()).unwrap(),
            )
            .unwrap();
            reference.path = file.to_str().unwrap().into();
            self.state.discovery_runs.last_mut().unwrap().pack_path = reference.path.clone();
            self.state.active_pack = Some(reference.clone());
        }
        self.reconcile();
        fs::write(path, serde_json::to_vec(&self.state).unwrap()).unwrap();
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct Window {
    day: usize,
    count: usize,
    quiet: Option<usize>,
    fail_at: Option<usize>,
    values: bool,
}

struct Searches(Window, usize);

impl SearchBackend for Searches {
    fn start(
        &mut self,
        _: &str,
        query: &str,
        _: &str,
        _: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        self.1 += 1;
        if self.0.fail_at == Some(self.1 - 1) {
            return Err(Diagnostic::error(
                "SEARCH_START",
                "Synthetic search could not start",
            ));
        }
        Ok(query.into())
    }

    fn poll(&mut self, _: &str, query: &str, _: Instant) -> Result<Value, Diagnostic> {
        let events = if self.0.quiet.is_some_and(|i| query.contains(&kind(i))) {
            0
        } else {
            10
        };
        let rows = if query.contains("stats([count(as=events), collect([#repo.cid]") {
            json!([{"events":events}])
        } else if query.contains("#event.dataset], function=[count(as=events)") {
            json!([{"total":events}])
        } else if query.contains("| fieldset()") {
            json!([{"field":"user"}])
        } else if query.contains("stats([count(as=total)") {
            let count = if query.contains("count(field=\"#event_simpleName\"") {
                0
            } else {
                10
            };
            let mut row = json!({"total":10});
            for i in 0..query.matches(", as=c").count() {
                row[format!("c{i}")] = json!(count);
            }
            json!([row])
        } else if query.contains("limit=max) | sort(events, order=desc, limit=25)") {
            json!([{"user":"example","events":10}])
        } else if query.contains("| head(10) | select([") {
            json!([{"user":"example"}])
        } else if query.contains("groupBy([") {
            json!([])
        } else {
            panic!("unexpected search {query}");
        };
        Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":rows}))
    }

    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        Ok(())
    }

    fn observed_at(&self, _: &str) -> Option<String> {
        Some(at(self.0.day + 1))
    }
}

type RunKey = (Window, bool, bool, Vec<String>);
type Runs = RefCell<HashMap<RunKey, (DiscoveryRun, Option<Pack>)>>;

fn run(map: &mut Map, cache: &Runs, window: Window) {
    let state = &mut map.state;
    let ids: Vec<_> = state
        .sources
        .iter()
        .filter(|s| s.expected)
        .take(window.count)
        .map(|s| s.id.clone())
        .collect();
    let key = (
        window,
        state.discovery_mode == DiscoveryMode::Quick,
        state.quick_depth == QuickDepth::SourcesOnly,
        ids.clone(),
    );
    let (record, candidate) = cache
        .borrow_mut()
        .entry(key)
        .or_insert_with(|| {
            let values = if window.values {
                vec!["user".into()]
            } else {
                vec![]
            };
            let request = state
                .discovery_request(
                    at(window.day),
                    at(window.day + 1),
                    &ids,
                    values,
                    vec![],
                    vec![],
                    100,
                    60,
                )
                .unwrap();
            let (pack, report) = discovery::execute_with_origin(
                &request,
                &mut Searches(window, 0),
                Origin::Mcp,
                Duration::from_secs(60),
            );
            let complete =
                window.fail_at.is_none() && !(window.count == 1 && window.quiet.is_some());
            assert_eq!(pack.is_some(), complete, "{window:?}: {report:#?}");
            let answers = report
                .captures
                .iter()
                .filter(|c| c.receipt.completion == "complete");
            if let Some(index) = window.fail_at {
                assert_eq!(answers.clone().count(), index, "{report:#?}");
            }
            let status = if complete { "complete" } else { "failed" };
            let day = window.day;
            let mut record: DiscoveryRun = serde_json::from_value(json!({
            "state_path":format!("relay-{day}.json"), "pack_path":format!("pack-{day}.json"),
            "receipt_path":format!("receipt-{day}.json"), "start":request.start, "end":request.end,
            "mode":state.discovery_mode, "quick_depth":state.quick_depth, "source_ids":ids,
            "value_fields":request.value_fields, "max_queries":100, "max_seconds":60,
            "answered":answers.clone().count(), "elapsed_seconds":1.0, "status":status
        })).unwrap();
            let volumes =
                answers.filter(|c| matches!(c.probe.kind.as_str(), "volume" | "volume-dataset"));
            let (quiet, live): (Vec<_>, Vec<_>) = volumes.partition(|c| {
                c.receipt
                    .events
                    .iter()
                    .all(|r| r.get("total").or_else(|| r.get("events")) == Some(&json!(0)))
            });
            let ids = |captures: Vec<&discovery::Capture>| {
                captures
                    .iter()
                    .map(|c| discovery::source_id(&c.probe.source))
                    .collect()
            };
            record.record_volumes(ids(quiet), ids(live));
            if complete {
                record.record_field_measurements(&report).unwrap();
            }
            // Cached searches can be replayed in any order, but the saved packs keep window order.
            let pack = pack.map(|p| Pack::new(p.environment, record.end.clone(), p.data).unwrap());
            (record, pack)
        })
        .clone();
    if let Some(mut pack) = candidate {
        if let Some(prior) = map.packs.last() {
            pack = environment::merge(prior, &pack).unwrap();
        }
        let reference: PackReference = serde_json::from_value(json!({
            "path":record.pack_path, "content_digest":pack.content_digest,
            "imported_at":record.end, "discovery_run":record.state_path
        }))
        .unwrap();
        state.packs.push(reference.clone());
        state.active_pack = Some(reference);
        map.packs.push(pack);
    }
    state.discovery_runs.push(record);
}

fn holds<C: std::fmt::Debug, const N: usize>(
    inputs: impl Strategy<Value = C>,
    test: impl Fn(C) -> Result<[bool; N], TestCaseError>,
) {
    let config = contextualize_config(Config {
        cases: 48,
        rng_seed: RngSeed::Fixed(2026),
        failure_persistence: None,
        ..Config::default()
    });
    let cases = config.cases;
    let hits = Cell::new([0; N]);
    let input = Cell::new(1);
    let failed_at = Cell::new(None);
    let result = TestRunner::new(config).run(&inputs, |case| {
        let tested = test(case).inspect_err(|_| {
            failed_at.set(failed_at.get().or(Some(input.get())));
        })?;
        hits.set(std::array::from_fn(|i| {
            hits.get()[i] + u32::from(tested[i])
        }));
        input.set(input.get() + 1);
        Ok(())
    });
    if let Err(error) = result {
        panic!(
            "First failure at input {}.\n{error}",
            failed_at.get().unwrap_or(0)
        );
    }
    assert!(
        hits.get().iter().all(|&n| n >= (cases / 16).max(1)),
        "{:?} exercised of {cases}",
        hits.get()
    );
}

struct Queries(Child, BufReader<ChildStdout>);
impl Queries {
    fn start(profile: &cli::IsolatedProfile, path: &Path, command: &str) -> RefCell<Self> {
        let mut child = profile
            .command()
            .args([command, "--jsonl", "--inventory-state"])
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        RefCell::new(Self(child, output))
    }

    fn ask(&mut self, request: &Value) -> Value {
        writeln!(self.0.stdin.as_mut().unwrap(), "{request}").unwrap();
        let mut line = String::new();
        assert!(self.1.read_line(&mut line).unwrap() > 0, "{request}");
        serde_json::from_str(&line).unwrap()
    }
}
impl Drop for Queries {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        self.0.wait().unwrap();
    }
}

/// Checking or generating a query leaves the inventory's completion and next step unchanged.
#[test]
fn writing_a_query_does_not_change_completion() {
    let profile = cli::IsolatedProfile::new("map-state");
    let path = profile.path().join("state.json");
    let check = Queries::start(&profile, &path, "check");
    let generate = Queries::start(&profile, &path, "generate");
    let cache = Runs::default();
    let inputs = (
        1..=3_usize,
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        0..5_usize,
        any::<u16>(),
    );
    holds(
        inputs,
        |(count, quick, complete, reverse, form, example)| {
            let mut map = Map::new(count, quick, reverse);
            if complete {
                run(
                    &mut map,
                    &cache,
                    Window {
                        day: 3,
                        count,
                        ..Window::default()
                    },
                );
            }
            map.save_for_queries(&path);
            let before = map.progress();
            prop_assert_eq!(
                before["completion"][usize::from(!quick)].as_bool(),
                Some(complete)
            );
            let selector = [
                "#type=source_0",
                "#type=misspelled",
                "#type=source_0",
                "*",
                "(#type=source_0 OR #type=other_source)",
            ][form];
            let field = if form == 2 { "missing_user" } else { "user" };
            let query = format!(r#"{selector} | {field}="example-{example}" | count()"#);
            let source = match form {
                1 => scope(count + 1),
                3 => Scope::default(),
                _ => scope(0),
            };
            let generated = json!({"schema_version":1,"input":{"mode":"english","text":"count events","source":source}});
            let checked = json!({"schema_version":1,"query":query});
            let mut steps = [(&check, &checked), (&generate, &generated)];
            if reverse {
                steps.reverse();
            }
            for (command, request) in steps {
                let reply = command.borrow_mut().ask(request);
                prop_assert!(
                    reply["validation"]["status"] == "accepted",
                    "{request}: {reply}"
                );
                let diagnostics = reply["diagnostics"].as_array().unwrap();
                prop_assert!(
                    diagnostics.iter().any(|d| d["code"] == "CQL_QUICK_TARGET"),
                    "request did not use the synthetic inventory: {request}: {reply}"
                );
                map.state = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                let after = map.progress();
                prop_assert_eq!(
                    &after,
                    &before,
                    "request={}, quick={}, selected={}, measured={}, reversed={}",
                    request,
                    quick,
                    count,
                    complete,
                    reverse
                );
            }
            Ok([complete, !complete, form == 1 || form == 4, quick, !quick])
        },
    );
}

/// A failed run followed by a completed run for the same selection leaves the same progress as the
/// completed run alone, when the completed run asks for at least as much. A retry without the
/// values that the failed run asked for leaves that request open.
#[test]
fn a_retried_failure_leaves_only_history() {
    let cache = Runs::default();
    let inputs = (
        1..=3_usize,
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    );
    holds(
        inputs,
        |(count, quick, later, values, retry_values, mixed)| {
            let mut alone = Map::new(count, quick, later);
            let mut retried = alone.clone();
            let fail_at = if later { count } else { 0 };
            let failed = Window {
                day: 3,
                count,
                fail_at: Some(fail_at),
                values,
                ..Window::default()
            };
            run(&mut retried, &cache, failed);
            let quiet = (mixed && count > 1).then_some(count - 1);
            let success = Window {
                day: 5,
                count,
                quiet,
                values: values || retry_values,
                ..Window::default()
            };
            for map in [&mut retried, &mut alone] {
                run(map, &cache, success);
                map.reconcile();
            }
            prop_assert_eq!(
                retried.progress(),
                alone.progress(),
                "quick={}; with {:?} before {:?}",
                quick,
                failed,
                success
            );
            Ok([later, !later, quick, !quick, quiet.is_some()])
        },
    );
}

/// Counting events cannot finish open field work, and it cannot reopen the finished field work of
/// a source that still has events. A zero asks for a confirmation first: the source is open until
/// it is confirmed as quiet, or until its fields are measured after the zero.
#[test]
fn counting_events_preserves_field_progress() {
    let cache = Runs::default();
    let inputs = (
        1..=3_usize,
        any::<bool>(),
        0..=3_usize,
        any::<bool>(),
        any::<bool>(),
    );
    holds(inputs, |(count, quick, measured, quiet, before)| {
        let mut control = Map::new(count, quick, false);
        let mut experiment = control.clone();
        let measured = measured.min(count);
        let fields = Window {
            day: if before { 5 } else { 3 },
            count: measured,
            ..Window::default()
        };
        let census = Window {
            day: if before { 3 } else { 5 },
            count,
            quiet: quiet.then_some(count - 1),
            ..Window::default()
        };
        let count_events = |map: &mut Map| {
            map.state.discovery_mode = DiscoveryMode::Quick;
            map.state.quick_depth = QuickDepth::SourcesOnly;
            run(map, &cache, census);
            map.state.discovery_mode = mode(quick);
            map.state.quick_depth = QuickDepth::SourcesAndFields;
        };
        if before {
            count_events(&mut experiment);
        }
        if measured > 0 {
            run(&mut control, &cache, fields);
            run(&mut experiment, &cache, fields);
        }
        if !before {
            count_events(&mut experiment);
        }
        let mut expected = control.done();
        prop_assert_eq!(
            expected.iter().filter(|&&done| done).count(),
            measured,
            "control field work incomplete"
        );
        if quiet && !before {
            let status = control.status();
            let mut selected = status.sources.iter().filter(|s| s.expected);
            let name = kind(count - 1);
            let zero = selected.position(|s| s.selectors.type_.as_ref() == Some(&name));
            expected[zero.unwrap()] = false;
        }
        prop_assert_eq!(
            experiment.done(),
            expected,
            "quick={}; fields {:?}; census {:?}",
            quick,
            fields,
            census
        );
        Ok([
            measured > 0,
            measured < count,
            quick,
            !quick,
            quiet,
            before,
            !before,
        ])
    });
}
