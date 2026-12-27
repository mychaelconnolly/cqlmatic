//! Rules for a discovery run that starts its own searches, tried with a provider that has trouble:
//! 1. One search at a time. None starts before every earlier one is known to have stopped.
//! 2. A search whose job ID is saved never strands a run. Once the provider confirms that it
//!    stopped, resuming finishes the run.
//! 3. A start with an unknown outcome is neither repeated nor forgotten until evidence settles it.
//! 4. An answer that arrived is never lost, and its search is never sent again.
//! 5. The finished map is the map of a run without trouble.
//! 6. A search that was never sent costs nothing and needs no evidence.
//!
//! What happened comes from the provider's own books and not from the checkpoint. Every test run
//! uses the same inputs; `PROPTEST_RNG_SEED` gives other ones. A run takes as long as hundreds of
//! checks of a query, so `PROPTEST_CASES=100000` gives 200 of them.
use cqlmatic::{contracts::Diagnostic, discovery, environment, mcp, network, sha256_hex};
use proptest::{collection::vec, prelude::*, strategy::ValueTree, test_runner::*};
use serde_json::{Value, from_slice, from_value, json, to_vec};
use std::{array, collections::BTreeSet, fs, iter::zip, panic, path::PathBuf, sync::*, thread};
use time::{Duration, format_description::well_known::Rfc3339};

/// The searches of the request below, each known by a part of its query, and their answers.
const SEARCHES: [(&str, &str); 4] = [
    (
        "#event.dataset], function=[count(as=events)",
        r##"{"#event.dataset": "synthetic", "events": "3", "total": "3"}"##,
    ),
    (
        r##"field="#type""##,
        r#"{"total": "3", "c0": "0", "c1": "3", "c2": "0", "c3": "0", "c4": "0",
        "c5": "0", "c6": "0", "c7": "0", "c8": "0"}"#,
    ),
    (r#"field="user""#, r#"{"total": "3", "c0": "2"}"#),
    ("head(10)", r#"{"user": "synthetic-user"}"#),
];

/// One source and one of its fields. An hour of work is far more than the run needs.
fn request() -> discovery::DiscoverRequest {
    let source = json!({"repo": "synthetic_repo"});
    from_value(json!({
        "schema_version": 1, "sources": [source], "partial_listing": true,
        "population_fields": [{"source": source, "fields": ["user"]}],
        "environment": {"cloud": "us1", "tenant": "0".repeat(32), "view": "synthetic_view"},
        "start": "2026-01-01T00:00:00Z", "end": "2026-01-01T01:00:00Z",
        "max_queries": 100, "max_seconds": 3600,
    }))
    .unwrap()
}

/// What goes wrong with one search.
#[derive(Clone, Debug)]
struct Trouble {
    start: Start,
    poll: Poll,
    /// In so many commands, one after the other, every try to stop the job fails.
    failed_stops: usize,
    /// The first of those tries stops the job all the same, and only its answer is lost. The next
    /// one finds no such job, which the API client takes for a confirmation.
    gone: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Start {
    Works,
    Refused,
    /// No connection opens, so nothing is sent.
    Unsent,
    /// The connection drops before the job ID arrives.
    Lost {
        runs: bool,
    },
}

#[derive(Clone, Copy, Debug)]
enum Poll {
    Works,
    /// Every poll fails in the command that started the search.
    Fails,
    /// The program is killed while it waits for the answer.
    Killed,
    /// The answer arrives, and the program is killed in the first try to stop the job.
    KilledLater,
}

struct Killed;

/// A search in the provider's books.
#[derive(Debug)]
struct Job {
    search: usize,
    trouble: Trouble,
    /// The command that started it, the one that got its answer, and those that failed to stop it.
    started: usize,
    answered: Option<usize>,
    failed_stops: BTreeSet<usize>,
    running: bool,
    /// CQLmatic was told that this job stopped or never started.
    over: bool,
    /// CQLmatic got the answer and, then or later, the confirmation of the stop.
    accepted: bool,
}

#[derive(Default)]
struct Provider {
    /// Troubles of the searches to come. After them nothing goes wrong.
    ahead: std::vec::IntoIter<Trouble>,
    jobs: Vec<Job>,
    command: usize,
    broken: Option<&'static str>,
}

impl Provider {
    fn job(&mut self, id: &str) -> &mut Job {
        &mut self.jobs[id.parse::<usize>().unwrap()]
    }

    fn accepted(&self) -> usize {
        self.jobs.iter().filter(|x| x.accepted).count()
    }

    /// A refused start ends a run. It leaves nothing behind that still has to stop.
    fn refused(&self) -> bool {
        let last = self.jobs.last();
        last.is_some_and(|x| x.trouble.start == Start::Refused)
    }

    /// The searches that may have reached the provider.
    fn sent(&self) -> usize {
        let sent = |x: &&Job| x.trouble.start != Start::Unsent;
        self.jobs.iter().filter(sent).count()
    }

    /// The search whose start had an unknown outcome that nothing has settled yet.
    fn lost(&mut self) -> Option<(usize, &mut Job)> {
        let mut jobs = self.jobs.iter_mut().enumerate();
        jobs.find(|(_, x)| matches!(x.trouble.start, Start::Lost { .. }) && !x.over)
    }
}

impl network::SearchBackend for Provider {
    fn start(
        &mut self,
        _: &str,
        query: &str,
        _: &str,
        _: &str,
        _: std::time::Instant,
    ) -> Result<String, Diagnostic> {
        let search = SEARCHES.iter().position(|(part, _)| query.contains(part));
        let search = search.expect("one of the searches above");
        if self.lost().is_some() {
            self.broken
                .get_or_insert("3: a search started after an unknown start");
        }
        if self.jobs.iter().any(|x| !x.over) {
            self.broken
                .get_or_insert("1: a search started before the earlier one was over");
        }
        if self.jobs.iter().any(|x| x.accepted && x.search == search) {
            self.broken
                .get_or_insert("4: an answered search was sent again");
        }
        let trouble = self.ahead.next().unwrap_or(FINE);
        let (running, over, answer) = match trouble.start {
            Start::Works => (true, false, Ok(self.jobs.len().to_string())),
            Start::Refused => (false, true, Err("HTTP_START_REJECTED")),
            Start::Unsent => (false, true, Err("HTTP_CONNECT")),
            Start::Lost { runs } => (runs, false, Err("HTTP_TRANSPORT")),
        };
        self.jobs.push(Job {
            search,
            trouble,
            started: self.command,
            answered: None,
            failed_stops: BTreeSet::new(),
            running,
            over,
            accepted: false,
        });
        answer.map_err(|code| Diagnostic::error(code, "The start failed."))
    }

    fn poll(&mut self, _: &str, id: &str, _: std::time::Instant) -> Result<Value, Diagnostic> {
        let command = self.command;
        let job = self.job(id);
        match job.trouble.poll {
            Poll::Killed if job.started == command => panic::resume_unwind(Box::new(Killed)),
            Poll::Fails if job.started == command => {
                return Err(Diagnostic::error("HTTP_TRANSPORT", "The poll failed."));
            }
            _ if !job.running => return Err(Diagnostic::error("HTTP_STATUS", "No such job.")),
            _ => job.answered = Some(command),
        }
        let row: Value = serde_json::from_str(SEARCHES[job.search].1).unwrap();
        Ok(json!({"done": true, "cancelled": false, "metaData": {}, "events": [row]}))
    }

    fn stop(&mut self, _: &str, id: &str, _: std::time::Instant) -> Result<(), Diagnostic> {
        let command = self.command;
        let job = self.job(id);
        if matches!(job.trouble.poll, Poll::KilledLater) && job.started == command {
            job.running &= !job.trouble.gone;
            panic::resume_unwind(Box::new(Killed));
        }
        if job.failed_stops.len() < job.trouble.failed_stops {
            job.failed_stops.insert(command);
        }
        if job.failed_stops.contains(&command) {
            job.running &= !job.trouble.gone;
            return Err(Diagnostic::error("HTTP_CLEANUP", "The stop failed."));
        }
        job.accepted |= job.answered.is_some();
        (job.running, job.over) = (false, true);
        Ok(())
    }

    fn wait_for_cleanup_retry(
        &mut self,
        _: std::time::Duration,
        _: std::time::Instant,
    ) -> Result<(), Diagnostic> {
        Ok(())
    }
}

const FINE: Trouble = Trouble {
    start: Start::Works,
    poll: Poll::Works,
    failed_stops: 0,
    gone: false,
};

/// A run in a folder of its own.
struct Run {
    folder: PathBuf,
    provider: Provider,
    /// What the user did and saw, for the message of a failed test.
    story: String,
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}

impl Run {
    fn new(troubles: Vec<Trouble>) -> Self {
        static NEXT: atomic::AtomicUsize = atomic::AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, atomic::Ordering::Relaxed);
        let name = format!("cqlmatic-generated-recovery-{}-{next}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        fs::create_dir(&folder).unwrap();
        let [state, pack, receipt] = ["state", "pack", "receipt"].map(|x| folder.join(x));
        mcp::init_resumable(request(), &state, &pack, &receipt, mcp::Transport::Native).unwrap();
        let provider = Provider {
            ahead: troubles.into_iter(),
            ..Provider::default()
        };
        Self {
            folder,
            provider,
            story: String::new(),
        }
    }

    /// `env discover --execute --state FILE`, with or without `--resume`. A failed command says why
    /// and leaves the run as it is.
    fn command(&mut self, resume: bool) -> Option<mcp::StepOutput> {
        let state = self.folder.join("state");
        self.provider.command += 1;
        let result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            if resume {
                if mcp::resumable_info(&state)?["in_flight"] == true {
                    mcp::recover_native_cleanup(&state, &mut self.provider)?;
                }
                mcp::resume(&state)?;
            }
            mcp::run_native(&state, &mut self.provider)
        }));
        let said = match &result {
            Ok(Ok(x)) => format!("{}, {} answered {:?}", x.status, x.answered, x.diagnostics),
            Ok(Err(x)) => format!("{}: {}", x.code, x.message),
            Err(why) if why.is::<Killed>() => "killed".into(),
            Err(_) => panic::resume_unwind(result.err().unwrap()),
        };
        self.story += &format!(
            "{}: {said}\n",
            if resume { "--resume" } else { "without it" }
        );
        result.ok()?.ok()
    }

    /// How many searches wait for evidence about their start.
    fn waiting(&self) -> Value {
        let status = mcp::native_cleanup_status(&self.folder.join("state")).unwrap();
        status["cleanup_summary"]["manual_settlement_required"].clone()
    }

    /// Settles the start with an unknown outcome as the documentation says: with a record of its
    /// refusal, or with the confirmation that its job was stopped by hand.
    fn settle(&mut self) -> Result<(), Diagnostic> {
        let (number, job) = self.provider.lost().unwrap();
        let [state, lookup, evidence] = [
            "state",
            &format!("lookup-{number}"),
            &format!("evidence-{number}"),
        ]
        .map(|x| self.folder.join(x));
        mcp::write_native_lookup(&state, &lookup)?;
        let lookup: Value = from_slice(&fs::read(lookup).unwrap()).unwrap();
        let mut settlement = lookup["settlement_binding"].clone();
        let mut seen = json!({"correlation_id": format!("trace-{number}")});
        for key in ["repository", "query_sha256", "start", "end"] {
            seen[key] = settlement[key].clone();
        }
        seen["observed_at"] = settlement["dispatched_at"].clone();
        let mut end = json!({
            "recorded_at": discovery::timestamp(), "summary": "Synthetic provider record.",
            "provider_record_sha256": sha256_hex(number.to_string().as_bytes()),
        });
        let (kind, seen_in, source, status, state_of_job) = if job.running {
            let id = json!(number.to_string());
            (seen["job_id"], end["job_id"]) = (id.clone(), id);
            (
                "external-cleanup",
                "provider-job-record",
                "external-delete-confirmation",
                204,
                "deleted",
            )
        } else {
            (
                "not-started",
                "request-trace-id",
                "provider-rejection-record",
                429,
                "rejected",
            )
        };
        (seen["kind"], end["source"]) = (json!(seen_in), json!(source));
        (end["http_status"], end["terminal_state"]) = (json!(status), json!(state_of_job));
        settlement["settlement_kind"] = json!(kind);
        settlement["provider_correlation"] = seen;
        settlement["terminal_record"] = end;
        fs::write(&evidence, to_vec(&settlement).unwrap()).unwrap();
        (job.running, job.over) = (false, true);
        let settled = mcp::settle_native(&state, &evidence)?;
        self.story += &format!("settled as {kind}: {}\n", settled.status);
        Ok(())
    }

    /// Lets this time pass before the next command, by moving all that was saved into the past.
    fn wait(&mut self, hours: i64) {
        fn earlier(value: &mut Value, hours: i64) {
            match value {
                Value::Array(values) => values.iter_mut().for_each(|x| earlier(x, hours)),
                Value::Object(values) => values.values_mut().for_each(|x| earlier(x, hours)),
                Value::String(text) => {
                    // Only the window of the searches is in January, and it stays where it is.
                    let february = environment::parse_time("2026-02-01T00:00:00Z").unwrap();
                    let time = environment::parse_time(text).ok().filter(|x| *x > february);
                    if let Some(time) = time {
                        *text = (time - Duration::hours(hours)).format(&Rfc3339).unwrap();
                    }
                }
                _ => {}
            }
        }
        let state = self.folder.join("state");
        let mut saved: Value = from_slice(&fs::read(&state).unwrap()).unwrap();
        earlier(&mut saved, hours);
        // The checkpoint holds digests of its answers and of what the run belongs to.
        let captures = saved["session"]["captures"].clone();
        for (id, capture) in captures.as_object().unwrap() {
            let capture: discovery::Capture = from_value(capture.clone()).unwrap();
            let digest = sha256_hex(&to_vec(&capture).unwrap());
            saved["session"]["capture_sha256"][id] = json!(digest);
        }
        let session = &saved["session"];
        let mut bound = to_vec(&json!([
            saved["request_sha256"],
            saved["created_at"],
            saved["pack"],
            saved["receipt"],
            session["transport"],
            session["predecessor_sha256"],
        ]))
        .unwrap();
        bound.extend(b"\0sparse-fieldset-fallback-v1\0");
        bound.extend(saved["discovery_algorithm"].as_str().unwrap().bytes());
        saved["session"]["binding_sha256"] = json!(sha256_hex(&bound));
        fs::write(&state, to_vec(&saved).unwrap()).unwrap();
        mcp::inspect_state(&state).unwrap();
        self.story += &format!("{hours} hours pass\n");
    }

    /// The finished map without the times at which the answers arrived.
    fn map(&self) -> String {
        let pack: Value = from_slice(&fs::read(self.folder.join("pack")).unwrap()).unwrap();
        let mut map = pack["data"].to_string();
        for record in pack["data"]["provenance"].as_array().unwrap() {
            let time = record["retrieved_at"].as_str().unwrap();
            let in_id = time.replace(['-', ':', '.'], "");
            map = map.replace(time, "").replace(&in_id, "");
        }
        map
    }
}

/// Goes through a whole run as a user does, with this time between two commands. It returns the
/// rules that the run exercised, or the one that it broke.
fn go(troubles: &[Trouble], hours: i64) -> Result<[bool; 5], String> {
    static MAP: LazyLock<String> = LazyLock::new(|| {
        let mut run = Run::new(vec![]);
        assert_eq!(
            run.command(false).unwrap().status,
            "complete",
            "{}",
            run.story
        );
        assert_eq!(run.provider.accepted(), SEARCHES.len());
        run.map()
    });
    let mut run = Run::new(troubles.to_vec());
    let broken = finish(&mut run, troubles, hours).err();
    let Run {
        provider, story, ..
    } = &run;
    let jobs = &provider.jobs;
    let refused = provider.refused();
    let broken = provider.broken.or(broken).or_else(|| {
        (!refused && run.map() != *MAP).then_some("5: the map differs from one without trouble")
    });
    if let Some(broken) = broken {
        return Err(format!(
            "\nbroken rule {broken}\n{troubles:#?}\n{story}{jobs:#?}"
        ));
    }
    let lost = |x: &Job| matches!(x.trouble.start, Start::Lost { .. });
    let killed = |x: &Job| matches!(x.trouble.poll, Poll::Killed | Poll::KilledLater);
    let waited = |x: &Job| lost(x) || killed(x) || !x.failed_stops.is_empty();
    let first = jobs.iter().position(|x| !x.accepted || waited(x));
    Ok([
        jobs.iter().any(waited),
        jobs.iter()
            .any(|x| x.trouble.start == Start::Works && (!x.accepted || waited(x))),
        jobs.iter().any(lost),
        first.is_some_and(|x| x > 0),
        first.is_some() && !refused,
    ])
}

/// Repeats `--resume` until the run ends.
fn finish(run: &mut Run, troubles: &[Trouble], hours: i64) -> Result<(), &'static str> {
    run.command(false);
    // A trouble takes a round for each failed stop, one to settle its start and one to try again.
    for _ in 0..=troubles.iter().map(|x| x.failed_stops + 2).sum() {
        let lost = run.provider.lost().is_some();
        // Without `--resume` a command shows where the run is.
        if let Some(now) = run.command(false) {
            if now.answered < run.provider.accepted() {
                return Err("4: an answer is lost");
            }
            let state = run.folder.join("state");
            if mcp::resumable_info(&state).unwrap()["attempts"] != run.provider.sent() {
                return Err("6: a search that was never sent counts");
            }
            match now.status {
                "complete" => return Ok(()),
                "failed" if lost => return Err("3: an unknown start is forgotten"),
                "failed" if run.provider.refused() => return Ok(()),
                "failed" => return Err("2: the run ended"),
                _ => {}
            }
        }
        if hours > 0 {
            run.wait(hours);
        }
        run.command(true);
        if lost {
            if run.waiting() != 1 {
                return Err("3: an unknown start is forgotten");
            }
            let settled = run.settle();
            settled.map_err(|_| "3: evidence does not settle an unknown start")?;
        }
    }
    Err("2: resuming does not finish the run")
}

/// Goes through runs with these troubles. Of every so many runs one has to exercise each rule: a
/// rule that is never exercised proves nothing. A run spends its time on saving, so they go side by
/// side.
fn holds(cases: u32, every: [u32; 5], hours: i64, inputs: impl Strategy<Value = Vec<Trouble>>) {
    let config = contextualize_config(Config {
        cases,
        rng_seed: RngSeed::Fixed(6),
        failure_persistence: None,
        max_shrink_iters: 100,
        ..Config::default()
    });
    let cases = cases.max(config.cases / 500);
    let mut runner = TestRunner::new(config);
    let mut exercised = [0; 5];
    for first in (0..cases).step_by(16) {
        let inputs = (first..cases.min(first + 16)).map(|_| inputs.new_tree(&mut runner).unwrap());
        let inputs: Vec<_> = inputs.collect();
        let results = thread::scope(|scope| {
            let run = |input: &_| {
                let troubles: Vec<_> = ValueTree::current(input);
                scope.spawn(move || go(&troubles, hours))
            };
            let runs: Vec<_> = inputs.iter().map(run).collect();
            runs.into_iter()
                .map(|x| x.join().unwrap_or(Err("panic".into())))
                .collect::<Vec<_>>()
        });
        for (input, result) in zip(inputs, results) {
            match result {
                Ok(rules) => exercised = array::from_fn(|i| exercised[i] + u32::from(rules[i])),
                Err(why) => {
                    let again = |x: Vec<Trouble>| go(&x, hours).map_err(TestCaseError::fail);
                    match runner.run_one(input, |x| again(x).map(drop)) {
                        Err(TestError::Fail(smallest, _)) => panic!("{smallest}"),
                        _ => panic!("{why}\nand not when tried again"),
                    }
                }
            }
        }
    }
    let enough = zip(exercised, every).all(|(x, every)| every == 0 || x >= cases / every);
    assert!(
        enough,
        "of {cases} runs only {exercised:?} exercised the rules"
    );
}

/// Up to three searches without trouble, and then up to three that may have some. The smallest
/// failing example shows a run that already has an answer to lose.
fn after_answers(trouble: impl Strategy<Value = Trouble>) -> impl Strategy<Value = Vec<Trouble>> {
    let fine = prop_oneof![3 => 1..=3_usize, 1 => Just(0)];
    let parts = (fine, vec(trouble, 1..=3));
    parts.prop_map(|(fine, troubles)| [vec![FINE; fine], troubles].concat())
}

/// Every start works, polls have this trouble, and stops fail in up to so many commands.
fn stops(poll: impl Strategy<Value = Poll>, most: usize) -> impl Strategy<Value = Vec<Trouble>> {
    let failed = prop_oneof![2 => Just(0), 2 => Just(1), 1 => 2..=most];
    let trouble = (poll, failed, any::<bool>());
    after_answers(trouble.prop_map(|(poll, failed_stops, gone)| Trouble {
        poll,
        failed_stops,
        gone,
        ..FINE
    }))
}

/// However often a stop fails, and after the program was killed, a run goes on where it was.
#[test]
fn a_run_finishes_when_its_searches_stop_at_last() {
    let poll = prop_oneof![
        Just(Poll::Works),
        Just(Poll::Killed),
        Just(Poll::KilledLater)
    ];
    holds(12, [3, 3, 0, 4, 3], 0, stops(poll, 4));
}

/// The time between two commands does not count, also while a search still has to stop.
#[test]
fn a_run_finishes_when_a_search_stops_hours_later() {
    holds(8, [5, 5, 0, 5, 5], 2, stops(Just(Poll::Works), 3));
}

/// A search that lost its answer to failed polls is sent again after it stopped.
#[test]
fn a_run_finishes_after_failed_polls() {
    holds(8, [3, 3, 0, 3, 3], 0, stops(Just(Poll::Fails), 2));
}

/// Nothing starts after an unknown start until evidence settles it, and then the run goes on.
#[test]
fn a_run_waits_for_evidence_about_an_unknown_start() {
    let lost = any::<bool>().prop_map(|runs| Start::Lost { runs });
    let start = prop_oneof![2 => Just(Start::Works), 4 => lost, 1 => Just(Start::Refused)];
    let trouble = (start, 0..=1_usize, any::<bool>());
    let trouble = trouble.prop_map(|(start, failed_stops, gone)| Trouble {
        start,
        failed_stops,
        gone,
        ..FINE
    });
    holds(12, [5, 0, 5, 5, 5], 0, after_answers(trouble));
}

/// However often no connection opens, the run goes on when one does.
#[test]
fn a_run_finishes_after_searches_that_were_never_sent() {
    let start = prop_oneof![3 => Just(Start::Unsent), 1 => Just(Start::Lost { runs: true })];
    let trouble = start.prop_map(|start| Trouble { start, ..FINE });
    holds(8, [0, 0, 0, 3, 3], 0, after_answers(trouble));
}
