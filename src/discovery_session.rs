//! Protected checkpoints for explicitly resumable discovery runs.
use super::*;
use crate::network::{self, JobReceipt};
use std::sync::atomic::Ordering;

const MAX_ACTIVE_PERIODS: usize = 4096;
/// Less search time than this counts as none in a native run. A search needs several requests, with
/// half a second between two polls.
const MIN_SEARCH_TIME: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transport {
    Mcp,
    Native,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivePeriod {
    start: String,
    end: Option<String>,
    /// The seconds that a resume allowed from this start on, in place of what was left.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_seconds: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attempt {
    pub(super) probe: Probe,
    pub(super) dispatched_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) audit_key: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) audit_query_prefix: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) dispatch_phase: Option<network::DispatchPhase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) dispatch_ended_at: Option<String>,
    pub(super) job_id: Option<String>,
    pub(super) outcome: String,
    pub(super) receipt: Option<JobReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) answer_received_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry_after_cleanup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) cleanup: Option<NativeCleanup>,
    pub(super) terminal: Option<TerminalEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) native_settlement: Option<native_recovery::NativeSettlementRecord>,
    #[serde(default)]
    pub(super) no_start_confirmed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rejected_results: Vec<RejectedResult>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeCleanup {
    tries: u32,
    last_failure: NativeCleanupFailure,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeCleanupFailure {
    code: String,
    http_status: Option<u16>,
    failed_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RejectedResult {
    evidence: TerminalEvidence,
    diagnostic: Diagnostic,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TerminalEvidence {
    file: PathBuf,
    raw_hex: String,
    raw_sha256: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    extended_result_framing: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    exact_result_framing: bool,
}

impl TerminalEvidence {
    fn framing(&self) -> ResultFraming {
        ResultFraming::saved(self.extended_result_framing, self.exact_result_framing)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub(crate) transport: Transport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) inventory_owner: Option<PathBuf>,
    #[serde(default)]
    pub(crate) sparse_fieldset_fallback: bool,
    binding_sha256: String,
    pub(crate) predecessor_sha256: Option<String>,
    periods: Vec<ActivePeriod>,
    pub(super) attempts: Vec<Attempt>,
    pub(crate) captures: BTreeMap<String, discovery::Capture>,
    capture_sha256: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_account_question: Option<String>,
}

fn error(code: &str, message: &str) -> Diagnostic {
    Diagnostic::error(code, message)
}

pub(super) fn binding(state: &State, session: &Session) -> Result<String, Diagnostic> {
    let mut bytes = serde_json::to_vec(&(
        &state.request_sha256,
        &state.created_at,
        &state.pack,
        &state.receipt,
        session.transport,
        &session.predecessor_sha256,
    ))
    .map_err(|_| error("LOCAL_PATH", "Discovery paths must be valid UTF-8."))?;
    // Missing/false retains the exact identity and measurement graph of older checkpoints.
    if session.sparse_fieldset_fallback {
        bytes.extend_from_slice(b"\0sparse-fieldset-fallback-v1");
    }
    if let Some(owner) = &session.inventory_owner {
        bytes.extend_from_slice(b"\0inventory-owner-v1\0");
        bytes.extend_from_slice(
            &serde_json::to_vec(owner)
                .map_err(|_| error("LOCAL_PATH", "Discovery paths must be valid UTF-8."))?,
        );
    }
    // Each plan keeps its own binding, so relabelling a checkpoint as another plan reads as
    // tampered. The earlier plan appends nothing.
    match state.discovery_algorithm.as_str() {
        DISCOVERY_ALGORITHM => bytes.extend_from_slice(b"\0bounded-discovery-v8"),
        WIDE_LISTING_DISCOVERY_ALGORITHM => bytes.extend_from_slice(b"\0bounded-discovery-v7"),
        SHORT_LISTING_DISCOVERY_ALGORITHM => bytes.extend_from_slice(b"\0bounded-discovery-v6"),
        PREVIOUS_DISCOVERY_ALGORITHM => bytes.extend_from_slice(b"\0bounded-discovery-v5"),
        SEPARATE_VOLUME_DISCOVERY_ALGORITHM => bytes.extend_from_slice(b"\0bounded-discovery-v4"),
        SAMPLELESS_DISCOVERY_ALGORITHM => bytes.extend_from_slice(b"\0bounded-discovery-v3"),
        _ => {}
    }
    Ok(sha256_hex(&bytes))
}

impl Session {
    pub fn verified_predecessor(&self, pack: &Path) -> Result<Option<&str>, Diagnostic> {
        if optional_bytes(pack)?.map(|bytes| sha256_hex(&bytes)) != self.predecessor_sha256 {
            return Err(error(
                "MCP_ACTIVATION_CONFLICT",
                "The starting pack changed; no new search or replacement is allowed for this checkpoint.",
            ));
        }
        Ok(self.predecessor_sha256.as_deref())
    }

    /// Check a surviving predecessor after a marked run's cleanup has begun.
    pub fn verify_prune_predecessor(&self, pack: &Path) -> Result<(), Diagnostic> {
        if optional_bytes(pack)?.is_some_and(|bytes| {
            self.predecessor_sha256.as_deref() != Some(sha256_hex(&bytes).as_str())
        }) {
            return Err(error(
                "MCP_ACTIVATION_CONFLICT",
                "The retained starting pack changed.",
            ));
        }
        Ok(())
    }

    /// The attempts that count against `max_queries`. The last ones do not if they sent nothing.
    pub fn attempts_len(&self) -> usize {
        let unsent = |attempt: &&Attempt| {
            attempt.dispatch_phase == Some(network::DispatchPhase::PrePostFailed)
        };
        self.attempts.len() - self.attempts.iter().rev().take_while(unsent).count()
    }
    /// Bytes of every answer handed back for this run, accepted or not. A cancelled
    /// attempt's terminal evidence is its cleanup report, not an answer.
    pub(crate) fn answer_bytes(&self) -> usize {
        self.attempts
            .iter()
            .flat_map(|attempt| {
                attempt
                    .terminal
                    .iter()
                    .filter(move |_| attempt.outcome != "cancelled")
                    .chain(
                        attempt
                            .rejected_results
                            .iter()
                            .map(|rejected| &rejected.evidence),
                    )
            })
            .map(|evidence| evidence.raw_hex.len() / 2)
            .sum()
    }
    fn active_nanos(periods: &[ActivePeriod], now: &str) -> Result<u64, Diagnostic> {
        let now = environment::parse_time(now)?;
        let mut total = 0_u64;
        for period in periods {
            let start = environment::parse_time(&period.start)?;
            if now < start {
                break;
            }
            let end = period
                .end
                .as_deref()
                .map(environment::parse_time)
                .transpose()?
                .unwrap_or(now)
                .min(now);
            let nanos = u64::try_from((end - start).whole_nanoseconds()).map_err(|_| tampered())?;
            total = total.checked_add(nanos).ok_or_else(tampered)?;
        }
        Ok(total)
    }

    pub(super) fn active_millis(&self, now: &str) -> Result<u64, Diagnostic> {
        Ok(Self::active_nanos(&self.periods, now)? / 1_000_000)
    }

    /// The seconds allowed at this time, and the active time used of them in nanoseconds.
    fn allowance(&self, state: &State, now: &str) -> Result<(u64, u64), Diagnostic> {
        let at = environment::parse_time(now)?;
        let mut current = (state.request.max_seconds, self.periods.as_slice());
        for (index, period) in self.periods.iter().enumerate() {
            if let Some(seconds) = period.max_seconds
                && environment::parse_time(&period.start)? <= at
            {
                current = (seconds, &self.periods[index..]);
            }
        }
        Ok((current.0, Self::active_nanos(current.1, now)?))
    }

    pub(super) fn native_clock_at<'a>(&'a self, now: &'a str) -> Result<&'a str, Diagnostic> {
        let Some(period) = self
            .periods
            .last()
            .filter(|p| self.transport == Transport::Native && p.end.is_none())
        else {
            return Ok(now);
        };
        let steps = self
            .attempts
            .iter()
            .flat_map(|attempt| {
                [
                    Some(attempt.dispatched_at.as_str()),
                    attempt.dispatch_ended_at.as_deref(),
                    attempt.answer_received_at.as_deref(),
                    attempt
                        .cleanup
                        .as_ref()
                        .filter(|_| attempt.answer_received_at.is_none())
                        .map(|c| c.last_failure.failed_at.as_str()),
                ]
                .into_iter()
                .flatten()
            })
            .chain(
                self.captures
                    .values()
                    .map(|capture| capture.retrieved_at.as_str()),
            );
        let wall_time = environment::parse_time(now)?;
        let mut latest = (
            environment::parse_time(&period.start)?,
            period.start.as_str(),
        );
        for step in steps {
            let time = environment::parse_time(step)?;
            if time > latest.0 && time <= wall_time {
                latest = (time, step);
            }
        }
        Ok(latest.1)
    }

    pub(crate) fn remaining(&self, state: &State, now: &str) -> Result<Duration, Diagnostic> {
        if environment::parse_time(now)? < environment::parse_time(&state.created_at)? {
            return Err(tampered());
        }
        let (seconds, used) = self.allowance(state, now)?;
        let budget = seconds * 1_000_000_000;
        if used >= budget {
            return Err(match self.transport {
                Transport::Native => time_used_up(),
                Transport::Mcp => self.time_limit_reached(state, used / 1_000_000_000, seconds),
            });
        }
        Ok(Duration::from_nanos(budget - used))
    }

    fn time_limit_reached(&self, state: &State, used: u64, seconds: u64) -> Diagnostic {
        let saved = match state.answers.len() {
            0 => "No answer is saved yet.".to_owned(),
            1 => "1 answer is saved.".to_owned(),
            answers => format!("All {answers} answers are saved."),
        };
        let mut message = format!("{TIME_LIMIT_REACHED} {used} of {seconds} seconds used. {saved}");
        if self.inventory_owner.is_none() {
            const RESUME: &str = "run cqlmatic env discover --mcp --state FILE --resume --max-seconds SECONDS with 1 to 3600 seconds";
            if let Some(attempt) = outstanding_attempt(state) {
                let id = discovery::probe_id(state.request.repository(), &attempt.probe);
                message.push_str(&format!(" Search {id} is still open. If it ran, submit its result with --answer {id}=FILE."));
                if attempt.outcome == "dispatched" {
                    message.push_str(&format!(" If it never started, do not run it now. Report that with --settle-cancelled {id}=FILE."));
                }
                message.push_str(&format!(
                    " If searches are left after that, {RESUME} to give the run more time."
                ));
            } else {
                message.push_str(&format!(" To give the run more time, {RESUME}."));
            }
        }
        error("MCP_DEADLINE", &message)
    }

    /// The wall clock, or the last recorded time if the clock was set back since.
    fn now(&self) -> String {
        self.not_before_recorded(discovery::timestamp())
    }

    fn not_before_recorded(&self, now: String) -> String {
        let period = self.periods.last();
        let attempt = self.attempts.last();
        [
            period.map(|p| p.end.as_ref().unwrap_or(&p.start)),
            attempt.map(|a| a.dispatch_ended_at.as_ref().unwrap_or(&a.dispatched_at)),
            attempt.and_then(|a| Some(&a.native_settlement.as_ref()?.settled_at)),
        ]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .fold(now, later)
    }

    pub(super) fn pause_now(&mut self) -> Result<(), Diagnostic> {
        self.pause_clock(&self.now())
    }

    pub(crate) fn pause_clock(&mut self, now: &str) -> Result<(), Diagnostic> {
        if let Some(period) = self.periods.last_mut()
            && period.end.is_none()
        {
            if environment::parse_time(now)? < environment::parse_time(&period.start)? {
                return Err(tampered());
            }
            period.end = Some(now.into());
        }
        Ok(())
    }

    fn period_limit(&self) -> usize {
        // Native searches each open a period. A relay keeps one open across searches.
        match self.transport {
            Transport::Native => MAX_ACTIVE_PERIODS + self.attempts_len(),
            Transport::Mcp => MAX_ACTIVE_PERIODS,
        }
    }

    fn open_clock(&mut self, now: String, max_seconds: Option<u64>) -> Result<(), Diagnostic> {
        if self.periods.len() >= self.period_limit() {
            return Err(error(
                "LOCAL_SIZE",
                "Discovery pause history reached its bounded limit.",
            ));
        }
        self.periods.push(ActivePeriod {
            start: now,
            end: None,
            max_seconds,
        });
        Ok(())
    }
}

/// How the message of a relayed run without time left starts.
pub const TIME_LIMIT_REACHED: &str = "Discovery time limit reached:";
/// The most seconds that one request can allow.
const MAX_ALLOWANCE: u64 = 3600;
/// The code of the notice that the searches of a new run may not fit into its time.
pub const TIME_ESTIMATE: &str = "DISCOVERY_TIME_ESTIMATE";
/// The code of the notice that a new run may need more searches than its limit.
pub const SEARCH_ESTIMATE: &str = "DISCOVERY_SEARCH_ESTIMATE";
/// What a relayed run says when it is paused beside an outstanding search.
pub const CANCEL_REQUESTED: &str = "Cancel requested; current search finishing. The run's time goes on until you submit the answer of this search. The answer is kept after the time limit too. The host owns remote cancellation and cleanup.";

/// The time that a relayed run has used and has left. The clock of a failed run means nothing.
pub(super) fn time(state: &State) -> Option<Time> {
    let session = state
        .session
        .as_ref()
        .filter(|session| session.transport == Transport::Mcp && state.status != "failed")?;
    let (limit_seconds, used) = session.allowance(state, &clock(state)).ok()?;
    let used_seconds = used / 1_000_000_000;
    Some(Time {
        used_seconds,
        left_seconds: limit_seconds.saturating_sub(used_seconds),
        limit_seconds,
    })
}

/// Say so when a new relayed run may need more searches than its limit, because it fails there.
fn search_estimate(state: &State) -> Option<Diagnostic> {
    let searches = discovery::expected_searches(&state.request)?.high;
    let allowed = state.request.max_queries;
    (searches > allowed).then(|| {
        Diagnostic::warning(SEARCH_ESTIMATE, format!("This run may need up to {searches} searches, and max_queries allows {allowed}. If it needs more, the run fails and cannot resume. It sends only the searches that it needs. To narrow the selection, pause the run before its first search and prepare it again with fewer sources. Keep any limit the user set."))
    })
}

/// Say so when the most searches of a new relayed run may take longer than its time.
fn time_estimate(state: &State) -> Option<Diagnostic> {
    let searches = u64::from(discovery::expected_searches(&state.request)?.high);
    let (fast, slow) = (searches * 15, searches * 20);
    let allowed = state.request.max_seconds;
    (slow > allowed).then(|| {
        Diagnostic::warning(TIME_ESTIMATE, format!("This run takes up to {searches} searches. At 15 to 20 seconds each that is about {fast} to {slow} seconds, and max_seconds allows {allowed}. When the time is over, the run pauses, keeps its answers and waits for more time."))
    })
}

fn time_used_up() -> Diagnostic {
    error(
        "MCP_DEADLINE",
        "Discovery active-time budget expired; pause and resume do not renew it.",
    )
}

/// The time left for searches. Too little for a native search counts as none.
fn search_time(state: &State, now: &str) -> Result<Duration, Diagnostic> {
    let left = elapsed(state, now)?;
    let native = state
        .session
        .as_ref()
        .is_some_and(|session| session.transport == Transport::Native);
    if native && left < MIN_SEARCH_TIME {
        return Err(time_used_up());
    }
    Ok(left)
}

fn later(now: String, recorded: &str) -> String {
    if environment::parse_time(&now).ok() < environment::parse_time(recorded).ok() {
        recorded.into()
    } else {
        now
    }
}

/// The time for a saved run. In a resumable run, it never goes back.
pub(super) fn clock(state: &State) -> String {
    clock_at(state, discovery::timestamp())
}

fn clock_at(state: &State, now: String) -> String {
    let Some(session) = &state.session else {
        return now;
    };
    let answers = state
        .answers
        .values()
        .map(|answer| answer.ingested_at.as_str());
    answers.fold(session.not_before_recorded(now), later)
}

pub(super) fn close_native_idle_period(state: &mut State) -> Result<(), Diagnostic> {
    let now = clock(state);
    if let Some(session) = state
        .session
        .as_mut()
        .filter(|s| s.transport == Transport::Native)
    {
        let end = session.native_clock_at(&now)?.to_owned();
        session.pause_clock(&end)?;
    }
    Ok(())
}

/// Whether a relayed run can still settle, complete, or reserve a search. A run without time left
/// can go on when a resume gives it more.
pub fn has_search_allowance(state: &State) -> bool {
    has_in_flight(state) || has_discovery_work_after_resume(state)
}

/// Why an unfinished relayed run hands out no search: its time limit is reached.
pub fn out_of_time(state: &State) -> Option<Diagnostic> {
    let session = state.session.as_ref()?;
    if session.transport != Transport::Mcp
        || !matches!(
            state.status.as_str(),
            "needs-probes" | "paused" | "cancel-requested" | "cleanup-pending"
        )
    {
        return None;
    }
    let time = session.remaining(state, &clock(state));
    let limit = time.err().filter(|d| d.code == "MCP_DEADLINE")?;
    // Without a search to make, the run needs no time.
    let finished = !has_in_flight(state) && pending(state).is_ok_and(|probes| probes.is_empty());
    (!finished).then_some(limit)
}

/// Whether a run without an open search goes on only when a resume gives it more time.
pub fn needs_more_time(state: &State) -> bool {
    !has_in_flight(state) && out_of_time(state).is_some()
}

/// Whether a resumable run has no search time left. A native run can then never continue.
pub fn time_limit_passed(state: &State, now: &str) -> bool {
    state.session.as_ref().is_some_and(|session| {
        let now = match session.transport {
            Transport::Mcp => clock_at(state, now.into()),
            Transport::Native => now.into(),
        };
        search_time(state, &now).is_err_and(|d| d.code == "MCP_DEADLINE")
    })
}

pub fn is_resumable(state: &State) -> bool {
    state.session.is_some()
}

pub fn has_in_flight(state: &State) -> bool {
    outstanding_attempt(state).is_some()
}

fn outstanding_attempt(state: &State) -> Option<&Attempt> {
    state.session.as_ref().and_then(|session| {
        session
            .attempts
            .iter()
            .rfind(|attempt| attempt_uncertain(session.transport, attempt))
    })
}

pub fn outstanding_refusal(state: &State) -> Option<&Diagnostic> {
    outstanding_attempt(state)?
        .rejected_results
        .last()
        .map(|result| &result.diagnostic)
}

pub fn outstanding_probe_id(state: &State) -> Option<String> {
    outstanding_attempt(state)
        .map(|attempt| discovery::probe_id(state.request.repository(), &attempt.probe))
}

fn ended(outcome: &str) -> bool {
    matches!(
        outcome,
        "timed-out" | "not-started" | "failed-after-start" | "completed-unusable"
    )
}

fn reused_evidence(state: &State, before: usize, hash: &str, body: Option<&RawValue>) -> bool {
    let matches_capture = |raw_hex: &str, raw_sha256: &str| {
        matches_retained_measurement(raw_hex, raw_sha256, hash, body)
    };
    state.session.as_ref().is_some_and(|s| {
        s.attempts[..before].iter().any(|a| {
            a.terminal
                .iter()
                .chain(a.rejected_results.iter().map(|r| &r.evidence))
                .any(|e| matches_capture(&e.raw_hex, &e.raw_sha256))
                || (a.outcome == "complete"
                    && state
                        .answers
                        .get(&discovery::probe_id(state.request.repository(), &a.probe))
                        .is_some_and(|answer| matches_capture(&answer.raw_hex, &answer.raw_sha256)))
        })
    })
}

/// Classify an inspected checkpoint for inventory guards without changing its lifecycle.
pub fn earlier_release_ended(state: &State, now: &str) -> bool {
    let Some(session) = &state.session else {
        return false;
    };
    if state.schema_version != 3
        || session.transport != Transport::Mcp
        || !matches!(state.producer_version.as_str(), "0.1.6" | "0.1.7")
        || state.producer_version == env!("CARGO_PKG_VERSION")
        || (state.producer_version == "0.1.6" && session.inventory_owner.is_some())
        || !matches!(
            state.status.as_str(),
            "cleanup-pending" | "cancel-requested"
        )
    {
        return false;
    }
    let Some((attempt, earlier)) = session.attempts.split_last() else {
        return false;
    };
    if attempt.outcome != "cleanup-pending"
        || attempt.terminal.is_some()
        || attempt.job_id.is_some()
        || attempt.receipt.is_some()
        || attempt.no_start_confirmed
        || earlier
            .iter()
            .any(|a| attempt_uncertain(session.transport, a))
    {
        return false;
    }
    let rejected = &attempt.rejected_results;
    let Some(first) = rejected.first() else {
        return false;
    };
    let evidence = &first.evidence;
    rejected.len() <= 16
        && rejected
            .iter()
            .all(|r| r.evidence.raw_sha256 == evidence.raw_sha256)
        && !reused_evidence(state, earlier.len(), &evidence.raw_sha256, None)
        && elapsed(state, now).is_err_and(|d| d.code == "MCP_DEADLINE")
        && capture_bytes(&evidence.raw_hex, &evidence.raw_sha256).is_ok_and(|raw| {
            hosted_attempt_ending_framed(&raw, false).is_some()
                || normalize_framed(&raw, false).is_ok()
        })
}

fn attempt_ending(raw: &[u8], probe: &Probe, framing: ResultFraming) -> Option<&'static str> {
    hosted_attempt_ending_with_framing(raw, framing).or_else(|| {
        (normalize_classified(raw, true, framing).is_ok()
            && complete_result(raw, probe, framing, discovery::check_answer).is_err())
        .then_some("completed-unusable")
    })
}

pub(super) fn attempt_uncertain(transport: Transport, attempt: &Attempt) -> bool {
    if matches!(
        attempt.outcome.as_str(),
        "dispatched" | "started" | "cleanup-pending" | "ambiguous"
    ) {
        return true;
    }
    match transport {
        Transport::Mcp => {
            (ended(&attempt.outcome) && attempt.terminal.is_none())
                || attempt.outcome == "failed"
                || (attempt.outcome == "cancelled" && attempt.terminal.is_none())
        }
        Transport::Native => match attempt.outcome.as_str() {
            "cancelled" => !native_cleanup_confirmed(attempt),
            "settled-not-started" | "settled-external-cleanup" => {
                attempt.job_id.is_some() || attempt.native_settlement.is_none()
            }
            "failed" if attempt.job_id.is_some() => !native_cleanup_confirmed(attempt),
            "failed" => {
                matches!(
                    attempt.dispatch_phase,
                    Some(
                        network::DispatchPhase::Reserved
                            | network::DispatchPhase::StartAmbiguous
                            | network::DispatchPhase::JobStarted
                    )
                ) || attempt.receipt.as_ref().is_none_or(|receipt| {
                    receipt.cleanup != "not-started"
                        || receipt.completion == "complete"
                        || receipt.diagnostic.as_ref().is_none_or(|d| {
                            matches!(
                                d.code.as_str(),
                                "HTTP_START_AMBIGUOUS" | "HTTP_TRANSPORT" | "HTTP_STATUS"
                            ) || (!attempt.no_start_confirmed
                                && !matches!(
                                    d.code.as_str(),
                                    "HTTP_START_REJECTED"
                                        | "AUTH_REJECTED"
                                        | "AUTH_RESPONSE"
                                        | "AUTH_TRANSPORT"
                                        | "HTTP_DEADLINE"
                                ))
                        })
                })
            }
            _ => false,
        },
    }
}

pub(super) fn native_cleanup_confirmed(attempt: &Attempt) -> bool {
    attempt.job_id.is_some()
        && attempt.receipt.as_ref().is_some_and(|receipt| {
            receipt.job_id == attempt.job_id
                && receipt.query == attempt.probe.query
                && receipt.start == attempt.probe.start
                && receipt.end == attempt.probe.end
                && receipt.cleanup == "confirmed"
        })
}

fn record_native_cleanup(attempt: &mut Attempt) {
    let receipt = attempt.receipt.get_or_insert_with(|| JobReceipt {
        query: attempt.probe.query.clone(),
        start: attempt.probe.start.clone(),
        end: attempt.probe.end.clone(),
        job_id: attempt.job_id.clone(),
        completion: "cancelled".into(),
        cleanup: "confirmed".into(),
        polls: 0,
        events: vec![],
        metadata: None,
        issues: BTreeMap::new(),
        diagnostic: None,
    });
    // A start-storage failure can leave a no-job receipt beside the saved real job ID.
    receipt.job_id = attempt.job_id.clone();
    receipt.cleanup = "confirmed".into();
}

fn stop_saved_job(
    writer: &storage::Writer,
    state: &mut State,
    index: usize,
    job: &str,
    backend: &mut impl SearchBackend,
) -> bool {
    let view = state.request.repository().to_owned();
    network::retry_cleanup(backend, &view, job, |failure| {
        let session = state.session.as_mut().expect("native session");
        let failed_at = session.now();
        let attempt = &mut session.attempts[index];
        if let Some(failure) = failure {
            attempt.cleanup = Some(NativeCleanup {
                tries: attempt
                    .cleanup
                    .as_ref()
                    .map_or(1, |history| history.tries.saturating_add(1)),
                last_failure: NativeCleanupFailure {
                    code: failure.code.clone(),
                    http_status: failure.http_status,
                    failed_at,
                },
            });
            // Keep stopping the saved job even if an intermediate write fails.
            let _ = store(writer, state);
        } else if let Some(cleanup) = &mut attempt.cleanup {
            cleanup.tries = cleanup.tries.saturating_add(1);
        }
    })
}

pub fn resumable_request(path: &Path) -> Result<DiscoverRequest, Diagnostic> {
    let state = read_state(path)?;
    if state.session.is_none() {
        return Err(error(
            "MCP_STATE_RESTART",
            "This run has no resumable checkpoint; keep its original recovery workflow.",
        ));
    }
    Ok(state.request)
}

pub fn resumable_info(path: &Path) -> Result<Value, Diagnostic> {
    let state = read_state(path)?;
    let session = state
        .session
        .as_ref()
        .ok_or_else(|| error("MCP_STATE_RESTART", "This run has no resumable checkpoint."))?;
    let now = clock(&state);
    Ok(
        json!({"transport":session.transport,"status":state.status,"attempts":session.attempts_len(),
        "max_queries":state.request.max_queries,"active_milliseconds":session.active_millis(session.native_clock_at(&now)?)?,
        "max_seconds":state.request.max_seconds,"in_flight":has_in_flight(&state),
        "request_sha256":state.request_sha256,
        "current_attempt":session.attempts.last().map(|a| json!({"probe_id":discovery::probe_id(state.request.repository(),&a.probe),"dispatched_at":a.dispatched_at,"outcome":a.outcome,"repository":state.request.repository(),"query_sha256":sha256_hex(a.probe.query.as_bytes()),"start":a.probe.start,"end":a.probe.end,"known_job":a.job_id.is_some()}))}),
    )
}

pub(crate) fn validate(state: &State, producer: &str) -> Result<(), Diagnostic> {
    validate_at(state, producer, &clock(state))
}

pub(super) fn validate_offline(state: &State, producer: &str) -> Result<(), Diagnostic> {
    let finished = state
        .session
        .as_ref()
        .and_then(|session| session.periods.last())
        .and_then(|period| period.end.as_deref())
        .ok_or_else(tampered)?;
    validate_at(state, producer, finished)
}

fn validate_at(state: &State, producer: &str, now: &str) -> Result<(), Diagnostic> {
    let Some(session) = &state.session else {
        return if matches!(
            state.status.as_str(),
            "paused" | "cancel-requested" | "cleanup-pending"
        ) {
            Err(tampered())
        } else {
            Ok(())
        };
    };
    if state.schema_version != 3
        || session.binding_sha256 != binding(state, session)?
        || session.periods.is_empty()
        || session.periods.len() > session.period_limit()
        || session.attempts.len() > state.request.max_queries as usize
        || (session.transport == Transport::Mcp && !session.captures.is_empty())
        || (session.transport == Transport::Native && !state.answers.is_empty())
        || session
            .inventory_owner
            .as_ref()
            .is_some_and(|owner| session.transport != Transport::Mcp || !owner.is_absolute())
        || session.capture_sha256.len() != session.captures.len()
        || session.pending_account_question.is_some()
            && (session.inventory_owner.is_none()
                || session
                    .attempts
                    .last()
                    .is_none_or(|last| last.outcome != "complete"))
    {
        return Err(tampered());
    }
    let mut previous = environment::parse_time(&state.created_at)?;
    let now = environment::parse_time(now)?;
    for (index, period) in session.periods.iter().enumerate() {
        let start = environment::parse_time(&period.start)?;
        let end = period
            .end
            .as_deref()
            .map(environment::parse_time)
            .transpose()?;
        if start < previous
            || period.max_seconds.is_some_and(|seconds| {
                index == 0
                    || session.transport != Transport::Mcp
                    || !(1..=MAX_ALLOWANCE).contains(&seconds)
            })
            || start > now
            || end.is_some_and(|end| end > now)
            || end.is_some_and(|end| end < start)
            || (end.is_none() && index + 1 != session.periods.len())
        {
            return Err(tampered());
        }
        previous = end.unwrap_or(start);
    }
    if state.status == "paused" && session.periods.last().is_some_and(|p| p.end.is_none()) {
        return Err(tampered());
    }
    let mut pending = 0;
    // The attempt that completed each probe.
    let mut completed_probes = BTreeMap::new();
    let mut last_dispatch = environment::parse_time(&state.created_at)?;
    let prior_v8 = state.producer_version == FIRST_V8_PRODUCER
        && state.discovery_algorithm == DISCOVERY_ALGORITHM;
    let historical_ended_attempts = matches!(
        state.producer_version.as_str(),
        "0.1.8"
            | "0.1.9"
            | "0.1.10"
            | "0.1.11"
            | "0.1.12"
            | "0.1.13"
            | "0.1.14"
            | "0.1.15"
            | "0.1.16"
            | "0.1.17"
            | "0.1.18"
            | "0.1.19"
            | "0.1.20"
    ) && state.producer_version != producer;
    // Releases before 0.1.14 checked measurements by earlier rules.
    let earlier_measurements = historical_ended_attempts
        && !matches!(
            state.producer_version.as_str(),
            "0.1.14" | "0.1.15" | "0.1.16" | "0.1.17" | "0.1.18" | "0.1.19" | "0.1.20"
        );
    for (index, attempt) in session.attempts.iter().enumerate() {
        let id = discovery::probe_id(state.request.repository(), &attempt.probe);
        if attempt.audit_query_prefix && attempt.audit_key.is_none() {
            return Err(tampered());
        }
        if let Some(key) = &attempt.audit_key
            && (session.transport != Transport::Native
                || ![
                    DISCOVERY_ALGORITHM,
                    WIDE_LISTING_DISCOVERY_ALGORITHM,
                    SHORT_LISTING_DISCOVERY_ALGORITHM,
                ]
                .contains(&state.discovery_algorithm.as_str())
                || *key
                    != audit_key(
                        session,
                        index,
                        &id,
                        &attempt.dispatched_at,
                        attempt.audit_query_prefix,
                    ))
        {
            return Err(tampered());
        }
        if !matches!(
            attempt.outcome.as_str(),
            "timed-out"
                | "not-started"
                | "failed-after-start"
                | "completed-unusable"
                | "dispatched"
                | "started"
                | "complete"
                | "completed"
                | "cancelled"
                | "failed"
                | "cleanup-pending"
                | "ambiguous"
                | "settled-not-started"
                | "settled-external-cleanup"
                | native_recovery::START_EXPIRED
        ) || environment::parse_time(&attempt.dispatched_at)? < last_dispatch
            || environment::parse_time(&attempt.dispatched_at)? > now
            || (attempt.outcome == "started" && attempt.job_id.is_none())
            || (attempt.no_start_confirmed
                && (attempt.job_id.is_some() || attempt.outcome != "failed"))
            || attempt.job_id.as_ref().is_some_and(|id| {
                id.is_empty() || id.len() > 256 || id.chars().any(char::is_control)
            })
        {
            return Err(tampered());
        }
        if ended(&attempt.outcome)
            && (session.transport != Transport::Mcp
                || attempt.terminal.is_none()
                || (state.producer_version != producer && !historical_ended_attempts && !prior_v8))
        {
            return Err(tampered());
        }
        last_dispatch = environment::parse_time(&attempt.dispatched_at)?;
        if matches!(
            attempt.outcome.as_str(),
            "dispatched" | "started" | "cleanup-pending" | "ambiguous"
        ) {
            pending += 1;
            if index + 1 != session.attempts.len() {
                return Err(tampered());
            }
        }
        if attempt.outcome == "complete"
            && (completed_probes.insert(id.clone(), attempt).is_some()
                // An answer can come late, but its search was handed out in time.
                || (session.transport == Transport::Mcp
                    && session.remaining(state, &attempt.dispatched_at).is_err())
                || (!state.answers.contains_key(&id) && !session.captures.contains_key(&id)))
        {
            return Err(tampered());
        }
        if session.transport == Transport::Mcp
            && (attempt.job_id.is_some()
                || attempt.receipt.is_some()
                || attempt.dispatch_phase.is_some()
                || attempt.dispatch_ended_at.is_some()
                || attempt.native_settlement.is_some()
                || matches!(
                    attempt.outcome.as_str(),
                    "failed" | "ambiguous" | "settled-not-started" | "settled-external-cleanup"
                )
                || (attempt.outcome == "cancelled" && attempt.terminal.is_none()))
        {
            return Err(tampered());
        }
        if state.producer_version != producer
            && !((state.discovery_algorithm == SHORT_LISTING_DISCOVERY_ALGORITHM || prior_v8)
                && session.transport == Transport::Native)
            && (attempt.dispatch_phase.is_some()
                || attempt.dispatch_ended_at.is_some()
                || attempt.native_settlement.is_some()
                || matches!(
                    attempt.outcome.as_str(),
                    "settled-not-started" | "settled-external-cleanup"
                ))
        {
            return Err(tampered());
        }
        if let Some(phase) = attempt.dispatch_phase {
            let phase_valid = match phase {
                network::DispatchPhase::JobStarted => {
                    !attempt.no_start_confirmed
                        && !matches!(
                            attempt.outcome.as_str(),
                            "settled-not-started" | "settled-external-cleanup"
                        )
                        && (attempt.job_id.is_some()
                            || matches!(attempt.outcome.as_str(), "failed" | "cleanup-pending"))
                }
                network::DispatchPhase::Reserved | network::DispatchPhase::StartAmbiguous => {
                    attempt.job_id.is_none()
                        && !attempt.no_start_confirmed
                        && !matches!(attempt.outcome.as_str(), "started" | "complete")
                }
                network::DispatchPhase::PrePostFailed | network::DispatchPhase::StartRejected => {
                    attempt.job_id.is_none()
                        && !matches!(
                            attempt.outcome.as_str(),
                            "started"
                                | "complete"
                                | "settled-not-started"
                                | "settled-external-cleanup"
                        )
                }
            };
            if !phase_valid {
                return Err(tampered());
            }
        }
        if let Some(ended) = &attempt.dispatch_ended_at {
            let ended_at = environment::parse_time(ended)?;
            if attempt.job_id.is_some()
                || ended_at < environment::parse_time(&attempt.dispatched_at)?
                || ended_at > now
            {
                return Err(tampered());
            }
        }
        if attempt.outcome == native_recovery::START_EXPIRED
            && (session.transport != Transport::Native
                || state.discovery_algorithm != DISCOVERY_ALGORITHM
                || !native_recovery::start_can_expire(attempt)
                || attempt.terminal.is_some()
                || attempt.native_settlement.is_some()
                || attempt.receipt.as_ref().is_some_and(|receipt| {
                    receipt.cleanup != "unknown-job"
                        || receipt.job_id.is_some()
                        || receipt.completion == "complete"
                        || receipt.diagnostic.is_none()
                }))
        {
            return Err(tampered());
        }
        if let Some(record) = &attempt.native_settlement {
            if session.transport != Transport::Native
                || attempt.job_id.is_some()
                || attempt.no_start_confirmed
                || attempt.terminal.is_some()
                || record.cleanup_source != native_recovery::OPERATOR_CLEANUP_SOURCE
                || attempt.outcome != record.settlement_kind.outcome_label()
                || record.file.as_os_str().is_empty()
            {
                return Err(tampered());
            }
            let settled_at = environment::parse_time(&record.settled_at)?;
            if settled_at < environment::parse_time(&attempt.dispatched_at)? || settled_at > now {
                return Err(tampered());
            }
            let raw = capture_bytes(&record.raw_hex, &record.raw_sha256)?;
            let verified = native_recovery::validate_native_settlement(
                state,
                session,
                index,
                attempt,
                &raw,
                &record.settled_at,
            )
            .map_err(|_| tampered())?;
            if verified.settlement_kind != record.settlement_kind {
                return Err(tampered());
            }
        } else if matches!(
            attempt.outcome.as_str(),
            "settled-not-started" | "settled-external-cleanup"
        ) {
            return Err(tampered());
        }
        if let Some(receipt) = &attempt.receipt
            && (receipt.query != attempt.probe.query
                || receipt.start != attempt.probe.start
                || receipt.end != attempt.probe.end
                || (receipt.job_id.is_some() && receipt.job_id != attempt.job_id))
        {
            return Err(tampered());
        }
        if let Some(received) = attempt.answer_received_at.as_deref() {
            let received = environment::parse_time(received)?;
            if session.transport != Transport::Native
                || attempt.outcome != "cleanup-pending"
                || received < last_dispatch
                || received > now
                || !session.periods.iter().any(|period| {
                    environment::parse_time(&period.start).is_ok_and(|start| start <= last_dispatch)
                        && period.end.as_deref().is_none_or(|end| {
                            environment::parse_time(end).is_ok_and(|end| received <= end)
                        })
                })
                || attempt.receipt.as_ref().is_none_or(|receipt| {
                    receipt.job_id.is_none()
                        || receipt.completion != "complete"
                        || receipt.cleanup != "unconfirmed"
                })
            {
                return Err(tampered());
            }
        }
        if attempt.retry_after_cleanup.is_some()
            && (session.transport != Transport::Native
                || attempt.outcome != "cleanup-pending"
                || attempt.receipt.as_ref().is_none_or(|receipt| {
                    receipt.job_id.is_none()
                        || receipt.cleanup != "unconfirmed"
                        || receipt.diagnostic.is_none()
                }))
        {
            return Err(tampered());
        }
        if let Some(cleanup) = &attempt.cleanup {
            let failure = &cleanup.last_failure;
            // A resume can record a deletion failure after its last search period ended.
            let at = environment::parse_time(&failure.failed_at)?;
            if session.transport != Transport::Native
                || attempt.job_id.is_none()
                || cleanup.tries == 0
                || at < last_dispatch
                || failure.code.is_empty()
                || failure.code.len() > 64
                || !failure
                    .code
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                || failure
                    .http_status
                    .is_some_and(|status| !(100..=999).contains(&status))
            {
                return Err(tampered());
            }
        }
        if attempt.outcome == "completed"
            && (session.transport != Transport::Mcp
                || attempt.terminal.is_none()
                || index + 1 != session.attempts.len()
                || state.status != "failed"
                || state
                    .failure
                    .as_ref()
                    .is_none_or(|d| d.code != "MCP_DEADLINE")
                || session
                    .periods
                    .last()
                    .and_then(|period| period.end.as_deref())
                    .is_none_or(|end| session.remaining(state, end).is_ok()))
        {
            return Err(tampered());
        }
        if attempt.rejected_results.len() > 16 {
            return Err(tampered());
        }
        for (terminal, evidence) in attempt
            .terminal
            .iter()
            .map(|evidence| (true, evidence))
            .chain(
                attempt
                    .rejected_results
                    .iter()
                    .map(|rejected| (false, &rejected.evidence)),
            )
        {
            let raw = capture_bytes(&evidence.raw_hex, &evidence.raw_sha256)?;
            let framing = evidence.framing();
            if terminal && ended(&attempt.outcome) {
                // Releases through 0.1.20 refused a listing for one name that a map cannot hold.
                let refused_for_a_name = || {
                    historical_ended_attempts
                        && complete_result(
                            &raw,
                            &attempt.probe,
                            framing,
                            discovery::check_measurement,
                        )
                        .is_ok_and(|result| {
                            let rows: Vec<_> = result.rows.into_iter().map(Value::Object).collect();
                            discovery::lists_unusable_names(&attempt.probe, &rows)
                        })
                };
                let valid_ending = if attempt.outcome == "completed-unusable"
                    && (earlier_measurements || refused_for_a_name())
                {
                    // Historical list completion is independent of current measurement rules.
                    normalize_classified(&raw, true, framing).is_ok()
                } else {
                    attempt_ending(&raw, &attempt.probe, framing) == Some(attempt.outcome.as_str())
                };
                if !valid_ending
                    || hosted_answer_body(&raw, framing).is_some_and(|body| {
                        hosted_answer_identifies_call(&body)
                            && reused_evidence(state, index, &evidence.raw_sha256, None)
                    })
                {
                    return Err(tampered());
                }
            }
            if terminal && attempt.outcome == "completed" {
                complete_result(&raw, &attempt.probe, framing, discovery::check_measurement)
                    .map_err(|_| tampered())?;
            }
            if terminal && session.transport == Transport::Mcp && attempt.outcome == "cancelled" {
                validate_cancellation(state, attempt, &id, &raw, None).map_err(|_| tampered())?;
            }
        }
    }
    if pending > 1
        || (matches!(state.status.as_str(), "paused" | "activated") && pending != 0)
        || (matches!(
            state.status.as_str(),
            "cancel-requested" | "cleanup-pending"
        ) && !has_in_flight(state))
    {
        return Err(tampered());
    }
    for (id, answer) in &state.answers {
        let ingested = environment::parse_time(&answer.ingested_at)?;
        if !completed_probes.get(id).is_some_and(|attempt| {
            environment::parse_time(&attempt.dispatched_at).is_ok_and(|time| time <= ingested)
        }) || !session.periods.iter().any(|period| {
            environment::parse_time(&period.start).is_ok_and(|start| start <= ingested)
                && period
                    .end
                    .as_deref()
                    .is_none_or(|end| environment::parse_time(end).is_ok_and(|end| ingested <= end))
        }) {
            return Err(tampered());
        }
    }
    for (id, capture) in &session.captures {
        if *id != discovery::probe_id(state.request.repository(), &capture.probe)
            || session.capture_sha256.get(id)
                != Some(&sha256_hex(
                    &serde_json::to_vec(capture).map_err(|_| tampered())?,
                ))
            || capture.receipt.completion != "complete"
            || capture.receipt.cleanup != "confirmed"
            || capture.receipt.job_id.is_none()
            || capture.receipt.query != capture.probe.query
            || capture.receipt.start != capture.probe.start
            || capture.receipt.end != capture.probe.end
            || environment::parse_time(&capture.retrieved_at)?
                < environment::parse_time(&capture.probe.end)?
            || !completed_probes
                .get(id)
                .is_some_and(|attempt| attempt.job_id == capture.receipt.job_id)
        {
            return Err(tampered());
        }
        discovery::check_measurement(&capture.probe, &capture.receipt.events)?;
    }
    Ok(())
}

pub(super) fn validate_native_completion(
    state: &State,
    report: &DiscoverReport,
) -> Result<(), Diagnostic> {
    let session = state.session.as_ref().ok_or_else(tampered)?;
    if session.transport != Transport::Native
        || has_in_flight(state)
        || session.periods.iter().any(|period| period.end.is_none())
        || session.captures.len() != report.captures.len()
        || session.attempts.len() > state.request.max_queries as usize
    {
        return Err(tampered());
    }
    let during_active_period = |at: &str| -> Result<(), Diagnostic> {
        let at = environment::parse_time(at)?;
        if !session.periods.iter().any(|period| {
            environment::parse_time(&period.start).is_ok_and(|start| start <= at)
                && period
                    .end
                    .as_deref()
                    .is_some_and(|end| environment::parse_time(end).is_ok_and(|end| at <= end))
        }) {
            return Err(tampered());
        }
        Ok(())
    };
    let mut completed = 0;
    for (index, attempt) in session.attempts.iter().enumerate() {
        let expected = report.captures.get(completed).ok_or_else(tampered)?;
        if attempt.probe != expected.probe {
            return Err(tampered());
        }
        during_active_period(&attempt.dispatched_at)?;
        session
            .remaining(state, &attempt.dispatched_at)
            .map_err(|_| tampered())?;
        if attempt.outcome != "complete" {
            if !matches!(
                attempt.outcome.as_str(),
                "failed"
                    | "cancelled"
                    | "settled-not-started"
                    | "settled-external-cleanup"
                    | native_recovery::START_EXPIRED
            ) {
                return Err(tampered());
            }
            continue;
        }
        let received = environment::parse_time(&expected.retrieved_at)?;
        let dispatched = environment::parse_time(&attempt.dispatched_at)?;
        let next = session
            .attempts
            .get(index + 1)
            .map(|next| environment::parse_time(&next.dispatched_at))
            .transpose()?;
        if received < dispatched
            || next.is_some_and(|next| received > next)
            || attempt.receipt.as_ref().is_none_or(|receipt| {
                serde_json::to_value(receipt).ok() != serde_json::to_value(&expected.receipt).ok()
            })
        {
            return Err(tampered());
        }
        during_active_period(&expected.retrieved_at)?;
        session
            .remaining(state, &expected.retrieved_at)
            .map_err(|_| tampered())?;
        completed += 1;
    }
    if completed != report.captures.len() {
        return Err(tampered());
    }
    Ok(())
}

pub(super) fn ensure_predecessor(state: &State) -> Result<(), Diagnostic> {
    if state.activation.is_some() || state.no_change.is_some() || state.status == "activated" {
        return Ok(());
    }
    let session = state.session.as_ref().ok_or_else(tampered)?;
    session
        .verified_predecessor(&state.pack)
        .map(|_| ())
        .map_err(|mut diagnostic| {
            if session.transport == Transport::Native && diagnostic.code == "LOCAL_IO" {
                diagnostic.message = format!(
                    "Cannot read starting pack {:?}. {}",
                    state.pack, diagnostic.message
                );
            }
            diagnostic
        })
}

pub fn init_resumable(
    request: DiscoverRequest,
    state_path: &Path,
    pack_path: &Path,
    receipt_path: &Path,
    transport: Transport,
) -> Result<StepOutput, Diagnostic> {
    init_resumable_with_owner(
        request,
        state_path,
        pack_path,
        receipt_path,
        transport,
        None,
    )
}

pub fn init_inventory_resumable(
    request: DiscoverRequest,
    state_path: &Path,
    pack_path: &Path,
    receipt_path: &Path,
    owner: &storage::Writer,
) -> Result<StepOutput, Diagnostic> {
    init_resumable_with_owner(
        request,
        state_path,
        pack_path,
        receipt_path,
        Transport::Mcp,
        Some(owner.identity()?),
    )
}

fn init_resumable_with_owner(
    request: DiscoverRequest,
    state_path: &Path,
    pack_path: &Path,
    receipt_path: &Path,
    transport: Transport,
    inventory_owner: Option<PathBuf>,
) -> Result<StepOutput, Diagnostic> {
    // Hold the state lock throughout initialization; a partially initialized run is never exposed.
    discovery::validate_new_request(&request)?;
    discovery::refuse_unusable_names(&request)?;
    if request.scout_only && transport != Transport::Native {
        return Err(error(
            "DISCOVERY_TRANSPORT",
            "Scout-only requests require native discovery; use prepare-scout for an MCP-host census.",
        ));
    }
    let request = request.normalize_inputs()?;
    distinct_paths(&[state_path, pack_path, receipt_path])?;
    let state_path = path_identity(state_path)?;
    let pack = path_identity(pack_path)?;
    let receipt = path_identity(receipt_path)?;
    let writer = storage::Writer::acquire(&state_path)?;
    let pack_writer = storage::Writer::acquire(&pack)?;
    let _receipt_writer = storage::Writer::acquire(&receipt)?;
    if state_path.exists() || receipt.exists() {
        return Err(error(
            "CLI_INPUT",
            "Resumable discovery requires new state and receipt paths.",
        ));
    }
    if pack_writer
        .existing()?
        .is_some_and(|p| p.environment != request.environment)
    {
        return Err(error(
            "PACK_ENVIRONMENT_MISMATCH",
            "Active pack belongs to another environment.",
        ));
    }
    let created_at = discovery::timestamp();
    let mut state = State {
        format: "cqlmatic-mcp-state".into(),
        schema_version: 3,
        discovery_algorithm: DISCOVERY_ALGORITHM.into(),
        producer_version: env!("CARGO_PKG_VERSION").into(),
        created_at: created_at.clone(),
        request_sha256: digest(&request),
        request,
        pack,
        receipt,
        status: "needs-probes".into(),
        pack_sha256: None,
        failure: None,
        answers: BTreeMap::new(),
        activation: None,
        no_change: None,
        session: None,
    };
    let mut session = Session {
        transport,
        inventory_owner,
        sparse_fieldset_fallback: true,
        binding_sha256: String::new(),
        predecessor_sha256: optional_bytes(&state.pack)?.map(|bytes| sha256_hex(&bytes)),
        periods: vec![ActivePeriod {
            start: created_at,
            end: None,
            max_seconds: None,
        }],
        attempts: vec![],
        captures: BTreeMap::new(),
        capture_sha256: BTreeMap::new(),
        pending_account_question: None,
    };
    session.binding_sha256 = binding(&state, &session)?;
    state.session = Some(session);
    let probes = pending(&state)?;
    writer.create_new_bytes(&state_bytes(&state)?, MAX_PACK_BYTES)?;
    let notices = if transport == Transport::Mcp {
        [search_estimate(&state), time_estimate(&state)]
    } else {
        [None, None]
    };
    Ok(progress(
        &state,
        "needs-probes",
        probes,
        false,
        notices.into_iter().flatten().collect(),
    ))
}

pub(super) fn accepted_rows(state: &State) -> Result<BTreeMap<String, Vec<Value>>, Diagnostic> {
    let mut rows = successes(state)?;
    if let Some(session) = &state.session {
        for (id, capture) in &session.captures {
            rows.insert(id.clone(), capture.receipt.events.clone());
        }
    }
    Ok(rows)
}

/// Stop if the searches that are left cannot measure all sources of the census.
pub(super) fn check_census(state: &State) -> Result<(), Diagnostic> {
    let Some(session) = &state.session else {
        return Ok(());
    };
    if !state.request.census {
        return Ok(());
    }
    let answers = accepted_rows(state)?;
    let open = usize::from(has_in_flight(state));
    let lost = session.attempts_len().saturating_sub(answers.len() + open);
    discovery::check_census(&state.request, &answers, lost)
}

fn audit_key(
    session: &Session,
    index: usize,
    id: &str,
    dispatched_at: &str,
    query_prefix: bool,
) -> String {
    // Bind the wire format too. Earlier attempts sent their key outside the query.
    let domain = if query_prefix {
        "query-comment-v1:"
    } else {
        ""
    };
    sha256_hex(
        format!(
            "{domain}{}:{index}:{id}:{dispatched_at}",
            session.binding_sha256
        )
        .as_bytes(),
    )
}

/// The time of the next search. A report names its attempt by this time, so it is later than that
/// of the attempt before, also after the clock was set back.
fn dispatch_time(state: &State) -> Result<String, Diagnostic> {
    let now = clock(state);
    let Some(last) = state.session.as_ref().and_then(|s| s.attempts.last()) else {
        return Ok(now);
    };
    let last = environment::parse_time(&last.dispatched_at)?;
    if environment::parse_time(&now)? > last {
        return Ok(now);
    }
    Ok(discovery::stamp(last + time::Duration::microseconds(1)))
}

fn reserve(
    writer: &storage::Writer,
    state: &mut State,
    id: &str,
    native_backend: Option<&mut dyn SearchBackend>,
) -> Result<(), Diagnostic> {
    let transport = if native_backend.is_some() {
        Transport::Native
    } else {
        Transport::Mcp
    };
    ensure_predecessor(state)?;
    if state.status != "needs-probes" || has_in_flight(state) {
        return Err(error(
            "DISCOVERY_BUSY",
            "No new probe can start; settle the outstanding attempt or resume the paused run first.",
        ));
    }
    let now = dispatch_time(state)?;
    elapsed(state, &now)?;
    let session = state.session.as_ref().ok_or_else(tampered)?;
    if session.transport != transport {
        return Err(error(
            "DISCOVERY_TRANSPORT",
            "The checkpoint belongs to a different transport.",
        ));
    }
    if session.attempts_len() >= state.request.max_queries as usize {
        return Err(error(
            "DISCOVERY_EVIDENCE",
            "Discovery attempt budget exhausted; resume does not renew it.",
        ));
    }
    if transport == Transport::Native {
        // A relayed run is checked when it accepts the answer.
        check_finished_size(state)?;
        check_census(state)?;
    }
    let probe = discovery::frontier_with_policy(
        &state.request,
        &accepted_rows(state)?,
        session.sparse_fieldset_fallback,
    )?
    .into_iter()
    .find(|probe| discovery::probe_id(state.request.repository(), probe) == id)
    .ok_or_else(|| {
        error(
            "MCP_UNKNOWN_PROBE",
            "The probe is not outstanding in this checkpoint.",
        )
    })?;
    let audit_key = native_backend.and_then(|backend| {
        let key = audit_key(session, session.attempts.len(), id, &now, true);
        backend.stage_audit_key(&key).then_some(key)
    });
    state
        .session
        .as_mut()
        .expect("session checked")
        .attempts
        .push(Attempt {
            probe,
            dispatched_at: now,
            audit_query_prefix: audit_key.is_some(),
            audit_key,
            dispatch_phase: (transport == Transport::Native)
                .then_some(network::DispatchPhase::Reserved),
            dispatch_ended_at: None,
            job_id: None,
            outcome: "dispatched".into(),
            receipt: None,
            answer_received_at: None,
            retry_after_cleanup: None,
            cleanup: None,
            terminal: None,
            native_settlement: None,
            no_start_confirmed: false,
            rejected_results: vec![],
        });
    store(writer, state)
}

pub(super) fn current_output(state: &State) -> Result<StepOutput, Diagnostic> {
    if state.status == "cleanup-pending"
        && state
            .session
            .as_ref()
            .is_some_and(|s| s.transport == Transport::Native)
    {
        return Ok(native_cleanup_pending_output(state));
    }
    let status = match state.status.as_str() {
        "paused" => "paused",
        "cancel-requested" => "cancel-requested",
        "cleanup-pending" => "cleanup-pending",
        "failed" => "failed",
        "activation-blocked" => "activation-blocked",
        _ => "needs-probes",
    };
    let probes = if status == "needs-probes" && !has_in_flight(state) {
        pending(state)?
    } else {
        vec![]
    };
    let mut diagnostics = match status {
        "cancel-requested"
            if state
                .session
                .as_ref()
                .is_some_and(|s| s.transport == Transport::Native) =>
        {
            vec![error(
                "DISCOVERY_CANCEL_REQUESTED",
                &native_cleanup_pending_output(state).diagnostics[0].message,
            )]
        }
        "cancel-requested" => vec![error("DISCOVERY_CANCEL_REQUESTED", CANCEL_REQUESTED)],
        "cleanup-pending" => vec![error(
            "DISCOVERY_CLEANUP_PENDING",
            "The outstanding job must have bound terminal cleanup evidence before another attempt can start.",
        )],
        _ => vec![],
    };
    diagnostics.extend(out_of_time(state));
    Ok(progress(state, status, probes, false, diagnostics))
}

fn native_cleanup_pending_output(state: &State) -> StepOutput {
    let mut message = String::new();
    let session = state.session.as_ref().expect("native session");
    if let Some(attempt) = session
        .attempts
        .iter()
        .rfind(|attempt| attempt.job_id.is_some() && attempt_uncertain(Transport::Native, attempt))
    {
        if let Some(cleanup) = &attempt.cleanup {
            let failure = &cleanup.last_failure;
            let reason = network::cleanup_failure_reason(&failure.code, failure.http_status);
            message = format!(
                "{reason} Last failure at {} after {} cleanup {}. ",
                failure.failed_at,
                cleanup.tries,
                if cleanup.tries == 1 { "try" } else { "tries" }
            );
        }
        message.push_str(
            "Run --resume again later with credentials to retry deletion of the saved job. ",
        );
    }
    if session.attempts.iter().any(|attempt| {
        attempt_uncertain(Transport::Native, attempt) && native_recovery::start_can_expire(attempt)
    }) {
        message.push_str("A search start has no saved job ID. Run --resume to recover it by expiry. The attempt stays charged. ");
    } else if native_recovery::has_unknown_job_in_flight(state) {
        message.push_str("A pending start has no saved job ID. Inspect --cleanup-status, export a protected lookup record with --write-lookup PATH, correlate the exact attempt in the provider's audit records, and attach terminal evidence with --settle-native FILE. Settlement keeps accepted answers. ");
        message.push_str(&unknown_start_advice(state));
    }
    message = format!(
        "{} This checkpoint stays pending until the exact attempt is settled.",
        message.trim_end()
    );
    let diagnostic = Diagnostic::error("DISCOVERY_CLEANUP_PENDING", message);
    progress(state, "cleanup-pending", vec![], false, vec![diagnostic])
}

/// The search of the outstanding MCP attempt, exactly as it was reserved.
pub fn outstanding_probe(state: &State) -> Option<Value> {
    let session = state.session.as_ref()?;
    (session.transport == Transport::Mcp)
        .then(|| outstanding_attempt(state))
        .flatten()
        .map(|attempt| wire_probe(state, &attempt.probe))
}

/// The outstanding search, if its result can be accepted without another step: the run is handing
/// out probes, and the search was handed out.
pub fn awaited_probe(state: &State) -> Option<Value> {
    let attempt = outstanding_attempt(state)?;
    (state.status == "needs-probes" && attempt.outcome == "dispatched")
        .then(|| outstanding_probe(state))
        .flatten()
}

/// Read the exact outstanding MCP probe or the first ready probe without reserving it.
pub fn inventory_probe(state: &State) -> Result<Option<Value>, Diagnostic> {
    if state.status != "needs-probes" {
        return Ok(None);
    }
    if has_in_flight(state) {
        let probe = awaited_probe(state);
        // A reserved search must not be started once the run's time limit has passed.
        if probe.is_some() {
            elapsed(state, &clock(state))?;
        }
        return Ok(probe);
    }
    Ok(pending(state)?
        .first()
        .map(|probe| wire_probe(state, probe)))
}

pub fn dispatch(path: &Path, probe_id: &str) -> Result<StepOutput, Diagnostic> {
    let writer = storage::Writer::acquire(path)?;
    let mut state = read_state(path)?;
    require_standalone(&state)?;
    reserve(&writer, &mut state, probe_id, None)?;
    current_output(&state)
}

fn require_standalone(state: &State) -> Result<(), Diagnostic> {
    if state
        .session
        .as_ref()
        .is_some_and(|s| s.inventory_owner.is_some())
    {
        return Err(error(
            "DISCOVERY_INVENTORY_OWNER",
            "This discovery belongs to an inventory. Use its dispatch-discovery or resume-discovery action so retained search guards are checked.",
        ));
    }
    Ok(())
}

fn owner_matches_identity(owner_identity: &Path, recorded: &Path) -> Result<bool, Diagnostic> {
    let missing_path = |err: &std::io::Error| {
        matches!(
            err.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        )
    };
    let resolved = match fs::canonicalize(recorded) {
        Ok(path) => Some(path),
        Err(err) if missing_path(&err) => match recorded
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            Some(parent) => match fs::canonicalize(parent) {
                Ok(parent) => recorded.file_name().map(|name| parent.join(name)),
                Err(err) if missing_path(&err) => None,
                Err(err) => {
                    return Err(error(
                        "LOCAL_IO",
                        &format!("Cannot resolve inventory owner directory: {err}"),
                    ));
                }
            },
            None => None,
        },
        Err(err) => {
            return Err(error(
                "LOCAL_IO",
                &format!("Cannot resolve inventory owner: {err}"),
            ));
        }
    };
    Ok(resolved.as_deref() == Some(owner_identity))
}

fn require_inventory(state: &State, owner: &storage::Writer) -> Result<(), Diagnostic> {
    let session = state.session.as_ref().ok_or_else(|| {
        error(
            "MCP_STATE_RESTART",
            "This run has no resumable checkpoint; keep its original recovery workflow.",
        )
    })?;
    let matches = match session.inventory_owner.as_ref() {
        Some(path) => owner_matches_identity(&owner.identity()?, path)?,
        None => false,
    };
    if !matches || session.transport != Transport::Mcp {
        return Err(error(
            "DISCOVERY_INVENTORY_OWNER",
            "Discovery checkpoint does not belong to the locked inventory.",
        ));
    }
    Ok(())
}

/// Verify an existing owner against the locked inventory without associating the checkpoint.
pub fn inspect_inventory_owner(state: &State, owner: &storage::Writer) -> Result<bool, Diagnostic> {
    let Some(session) = &state.session else {
        return Ok(false);
    };
    if session.transport != Transport::Mcp {
        return Err(error(
            "DISCOVERY_TRANSPORT",
            "Inventory discovery requires the MCP transport.",
        ));
    }
    if session.inventory_owner.is_none() {
        return Ok(false);
    }
    require_inventory(state, owner)?;
    Ok(true)
}

/// Check an owner without acquiring a writer or binding an unowned session.
pub fn inspect_inventory_owner_path(state: &State, owner: &Path) -> Result<bool, Diagnostic> {
    let Some(session) = &state.session else {
        return Ok(false);
    };
    if session.transport != Transport::Mcp {
        return Err(error(
            "DISCOVERY_TRANSPORT",
            "Inventory discovery requires the MCP transport.",
        ));
    }
    let Some(recorded) = &session.inventory_owner else {
        return Ok(false);
    };
    let owner_identity = match fs::canonicalize(owner) {
        Ok(path) => path,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            path_identity(owner)?
        }
        Err(err) => {
            return Err(error(
                "LOCAL_IO",
                &format!("Cannot resolve inventory owner: {err}"),
            ));
        }
    };
    if !owner_matches_identity(&owner_identity, recorded)? {
        return Err(error(
            "DISCOVERY_INVENTORY_OWNER",
            "Discovery checkpoint belongs to another inventory.",
        ));
    }
    Ok(true)
}

/// Associate a retained checkpoint only after verifying its complete inventory reference
/// while holding the inventory writer followed by this checkpoint writer.
pub fn bind_inventory_owner(
    writer: &storage::Writer,
    owner: &storage::Writer,
) -> Result<(), Diagnostic> {
    bind_inventory_owner_for_producer(writer, owner, env!("CARGO_PKG_VERSION"))
}

pub(super) fn bind_inventory_owner_for_producer(
    writer: &storage::Writer,
    owner: &storage::Writer,
    producer: &str,
) -> Result<(), Diagnostic> {
    let mut state = inspect_state_for_producer(&writer.identity()?, producer)?;
    let Some(session) = &mut state.session else {
        // Non-resumable legacy states cannot reserve or resume discovery attempts.
        return Ok(());
    };
    if session.transport != Transport::Mcp {
        return Err(error(
            "DISCOVERY_TRANSPORT",
            "Inventory discovery requires the MCP transport.",
        ));
    }
    if session.inventory_owner.is_some() {
        return require_inventory(&state, owner);
    }
    if state.producer_version != producer || state.discovery_algorithm != DISCOVERY_ALGORITHM {
        // Preserve foreign or earlier-plan history byte for byte.
        return Ok(());
    }
    session.inventory_owner = Some(owner.identity()?);
    let digest = binding(&state, state.session.as_ref().expect("session checked"))?;
    state
        .session
        .as_mut()
        .expect("session checked")
        .binding_sha256 = digest;
    store(writer, &state)
}

pub fn dispatch_inventory(
    writer: &storage::Writer,
    owner: &storage::Writer,
    probe_id: &str,
) -> Result<StepOutput, Diagnostic> {
    let mut state = read_state(&writer.identity()?)?;
    require_inventory(&state, owner)?;
    if state
        .session
        .as_ref()
        .is_some_and(|s| s.pending_account_question.is_some())
    {
        return Err(error(
            discovery::ACCOUNT_NOTICE,
            "An account question is waiting. Submit next-probe without an answer to read it before dispatching another search.",
        ));
    }
    reserve(writer, &mut state, probe_id, None)?;
    current_output(&state)
}

pub fn pause(path: &Path) -> Result<StepOutput, Diagnostic> {
    let writer = storage::Writer::acquire(path).map_err(|d| if d.code == "PACK_BUSY" {
        error("PACK_BUSY", "The executing process owns this discovery checkpoint. Use Ctrl-C in its owning terminal, then inspect the saved cleanup status; this command did not signal another process.")
    } else {d})?;
    let mut state = read_state(path)?;
    pause_locked(&writer, &mut state)
}

pub(super) fn pause_locked(
    writer: &storage::Writer,
    state: &mut State,
) -> Result<StepOutput, Diagnostic> {
    if state.session.is_none() {
        return Err(error(
            "MCP_STATE_RESTART",
            "Legacy discovery cannot be paused; preserve its original recovery workflow.",
        ));
    }
    if matches!(
        state.status.as_str(),
        "activated" | "activating" | "activation-blocked" | "failed"
    ) {
        return Err(error(
            "DISCOVERY_PHASE",
            "Activation or terminal failure cannot be converted into a pause.",
        ));
    }
    close_native_idle_period(state)?;
    if has_in_flight(state) {
        state.status = "cancel-requested".into();
    } else {
        state.status = "paused".into();
        let now = clock(state);
        state
            .session
            .as_mut()
            .expect("session checked")
            .pause_clock(&now)?;
    }
    store(writer, state)?;
    current_output(state)
}

impl State {
    /// Did the last relay answer raise an account question?
    pub fn has_account_question(&self) -> Result<bool, Diagnostic> {
        let Some(last) = self
            .session
            .as_ref()
            .filter(|s| s.transport == Transport::Mcp)
            .and_then(|s| s.attempts.last())
        else {
            return Ok(false);
        };
        let Some(owners) = accepted_owners(self, last)? else {
            return Ok(false);
        };
        Ok(new_owner_notice(self, &owners)?.is_some())
    }

    /// Pause an inventory-owned checkpoint while holding the inventory lock followed by the
    /// checkpoint lock.
    pub fn pause_inventory(
        writer: &storage::Writer,
        owner: &storage::Writer,
    ) -> Result<StepOutput, Diagnostic> {
        let mut state = read_state(&writer.identity()?)?;
        if state.session.is_none() {
            return Err(error(
                "MCP_STATE_RESTART",
                "Legacy discovery cannot be paused; preserve its original recovery workflow.",
            ));
        }
        require_inventory(&state, owner)?;
        pause_locked(writer, &mut state)
    }

    /// Step or promote an inventory-referenced checkpoint while holding the inventory lock
    /// followed by the checkpoint lock.
    pub fn step_inventory(
        writer: &storage::Writer,
        owner: &storage::Writer,
        answers: &[(String, PathBuf)],
    ) -> Result<StepOutput, Diagnostic> {
        Self::step_inventory_with_delivery(writer, owner, answers, false)
    }

    /// Accept an automatically captured answer whose step output is not shown to the relay caller.
    pub fn step_captured_inventory(
        writer: &storage::Writer,
        owner: &storage::Writer,
        answers: &[(String, PathBuf)],
    ) -> Result<StepOutput, Diagnostic> {
        Self::step_inventory_with_delivery(writer, owner, answers, true)
    }

    fn step_inventory_with_delivery(
        writer: &storage::Writer,
        owner: &storage::Writer,
        answers: &[(String, PathBuf)],
        defer_account_question: bool,
    ) -> Result<StepOutput, Diagnostic> {
        let mut state = read_state(&writer.identity()?)?;
        if state.session.is_none() {
            return step_legacy_locked(writer, &mut state, answers);
        }
        require_inventory(&state, owner)?;
        let mut output =
            step_resumable_locked(writer, &mut state, answers, defer_account_question)?;
        if answers.is_empty()
            && let Some(question) = state.take_account_question(writer, owner)?
        {
            output.next_action = Some(question.message.clone());
            output.diagnostics.insert(0, question);
        }
        Ok(output)
    }

    /// Consume a captured account question under the checkpoint and inventory locks.
    pub fn take_account_question(
        &mut self,
        writer: &storage::Writer,
        owner: &storage::Writer,
    ) -> Result<Option<Diagnostic>, Diagnostic> {
        if self
            .session
            .as_ref()
            .is_none_or(|s| s.pending_account_question.is_none())
        {
            return Ok(None);
        }
        require_inventory(self, owner)?;
        let message = self
            .session
            .as_mut()
            .expect("inventory session")
            .pending_account_question
            .take();
        store(writer, self)?;
        Ok(message.map(|text| Diagnostic::warning(discovery::ACCOUNT_NOTICE, text)))
    }

    /// Settle a cancelled hosted attempt for an inventory-owned checkpoint while holding the
    /// inventory lock followed by the checkpoint lock.
    pub fn settle_cancelled_inventory(
        writer: &storage::Writer,
        owner: &storage::Writer,
        probe_id: &str,
        evidence_file: &Path,
    ) -> Result<StepOutput, Diagnostic> {
        let mut state = read_state(&writer.identity()?)?;
        require_inventory(&state, owner)?;
        settle_cancelled_locked(writer, &mut state, probe_id, evidence_file)
    }
}

pub fn resume(path: &Path) -> Result<StepOutput, Diagnostic> {
    resume_with(path, None)
}

/// Resume a run. For a relayed run, `max_seconds` replaces the time that it has left.
pub fn resume_with(path: &Path, max_seconds: Option<u64>) -> Result<StepOutput, Diagnostic> {
    let writer = storage::Writer::acquire(path)?;
    let mut state = read_state(path)?;
    require_standalone(&state)?;
    resume_locked(&writer, &mut state, max_seconds)
}

pub fn resume_inventory(
    writer: &storage::Writer,
    owner: &storage::Writer,
    max_seconds: Option<u64>,
) -> Result<StepOutput, Diagnostic> {
    let mut state = read_state(&writer.identity()?)?;
    require_inventory(&state, owner)?;
    resume_locked(writer, &mut state, max_seconds)
}

fn resume_locked(
    writer: &storage::Writer,
    state: &mut State,
    max_seconds: Option<u64>,
) -> Result<StepOutput, Diagnostic> {
    if max_seconds.is_some_and(|seconds| !(1..=MAX_ALLOWANCE).contains(&seconds)) {
        return Err(error(
            "DISCOVERY_EVIDENCE",
            "More time for a run is 1 to 3600 seconds.",
        ));
    }
    let Some(session) = &state.session else {
        return Err(error(
            "MCP_STATE_RESTART",
            "Legacy discovery cannot acquire a renewed resume allowance.",
        ));
    };
    let native = session.transport == Transport::Native;
    if native && max_seconds.is_some() {
        return Err(error(
            "DISCOVERY_TRANSPORT",
            "Only a relayed run can get more time.",
        ));
    }
    close_native_idle_period(state)?;
    ensure_predecessor(state)?;
    if matches!(state.status.as_str(), "activated" | "activating" | "failed") {
        return advance(writer, state);
    }
    if has_in_flight(state) {
        return Err(error(
            "DISCOVERY_CLEANUP_PENDING",
            "Settle the exact outstanding attempt before resuming; no search was started.",
        ));
    }
    if state.status == "paused" || (native && state.status == "needs-probes") {
        if native {
            let (candidate, report) = replay_native(state);
            if state.request.scout_only && report.status == "complete" {
                return activate_no_change(writer, state, report);
            }
            if let Some(candidate) = candidate {
                return activate(writer, state, candidate, report);
            }
        }
        let now = clock(state);
        if native {
            search_time(state, &now)?;
        } else {
            if max_seconds.is_none()
                && let Some(limit) = out_of_time(state)
            {
                return Err(limit);
            }
            state
                .session
                .as_mut()
                .expect("session checked")
                .open_clock(now, max_seconds)?;
        }
        state.status = "needs-probes".into();
        store(writer, state)?;
    } else if max_seconds.is_some() && state.status == "needs-probes" {
        let now = clock(state);
        let session = state.session.as_mut().expect("session checked");
        session.pause_clock(&now)?;
        session.open_clock(now, max_seconds)?;
        store(writer, state)?;
    }
    if native && state.status == "needs-probes" {
        // The run that follows plans its searches. If that fails, it ends with the reason.
        return Ok(progress(state, "needs-probes", vec![], false, vec![]));
    }
    if state
        .session
        .as_ref()
        .is_some_and(|s| s.transport == Transport::Mcp)
        && state.status == "needs-probes"
    {
        advance(writer, state)
    } else {
        current_output(state)
    }
}

/// Read the cause of the last ended attempt in a paused or time-expired run.
pub fn ended_at_row_limit(state: &State) -> bool {
    last_unusable_answer(state).is_some_and(|(query, rows)| rows > discovery::row_limit(query))
}

/// Whether that attempt found more field names than an earlier release accepts from a listing. It
/// sent the listing without a limit, so every repeat ends the same way.
pub fn ended_on_unlimited_listing(state: &State) -> bool {
    last_unusable_answer(state).is_some_and(|(query, rows)| {
        query.ends_with(" | fieldset()") && rows > discovery::MAX_FIELDS_PER_SOURCE
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchEnding {
    TimedOut,
    NotStarted,
    FailedAfterStart,
}

/// How the last search of a paused or failed run ended when it returned no answer.
#[derive(Debug)]
pub struct EndedSearch {
    pub ending: SearchEnding,
    /// The search before it was the same one and ended the same way.
    pub repeated: bool,
    /// It covered only the last minutes of the run's window.
    pub sample: bool,
}

pub fn last_ended_search(state: &State) -> Option<EndedSearch> {
    if !matches!(state.status.as_str(), "paused" | "failed") {
        return None;
    }
    let (last, earlier) = state.session.as_ref()?.attempts.split_last()?;
    let ending = match last.outcome.as_str() {
        "timed-out" => SearchEnding::TimedOut,
        "not-started" => SearchEnding::NotStarted,
        "failed-after-start" => SearchEnding::FailedAfterStart,
        _ => return None,
    };
    let start = |value: &str| environment::parse_time(value).ok();
    Some(EndedSearch {
        ending,
        repeated: earlier
            .last()
            .is_some_and(|a| a.outcome == last.outcome && a.probe == last.probe),
        sample: start(&last.probe.start) != start(&state.request.start),
    })
}

/// The query and the row count of the last ended attempt in a paused or time-expired run, if its
/// answer was complete but unusable.
fn last_unusable_answer(state: &State) -> Option<(&str, usize)> {
    if state.status != "paused"
        && !(state.status == "failed"
            && state
                .failure
                .as_ref()
                .is_some_and(|d| d.code == "MCP_DEADLINE"))
    {
        return None;
    }
    let attempt = state.session.as_ref()?.attempts.last()?;
    if attempt.outcome != "completed-unusable" {
        return None;
    }
    let evidence = attempt.terminal.as_ref()?;
    let raw = capture_bytes(&evidence.raw_hex, &evidence.raw_sha256).ok()?;
    let result = normalize_classified(&raw, true, evidence.framing()).ok()?;
    Some((&attempt.probe.query, result.rows.len()))
}

fn complete_result(
    raw: &[u8],
    probe: &Probe,
    framing: ResultFraming,
    check: fn(&Probe, &[Value]) -> Result<(), Diagnostic>,
) -> Result<Normalized, Diagnostic> {
    let normalized = normalize_classified(raw, true, framing)?;
    if normalized.rows.len() > discovery::row_limit(&probe.query) {
        return Err(error(
            "SEARCH_ROW_LIMIT",
            "Result exceeds the evidence row budget.",
        ));
    }
    let rows = normalized
        .rows
        .iter()
        .cloned()
        .map(Value::Object)
        .collect::<Vec<_>>();
    check(probe, &rows)?;
    Ok(normalized)
}

fn step_legacy_locked(
    writer: &storage::Writer,
    state: &mut State,
    answers: &[(String, PathBuf)],
) -> Result<StepOutput, Diagnostic> {
    if state.status == "failed" {
        return advance(writer, state);
    }
    if answers.iter().any(|(id, _)| state.answers.contains_key(id)) {
        return Err(error(
            "MCP_ALREADY_ANSWERED",
            "This probe was already answered.",
        ));
    }
    if !answers.is_empty() && state.status != "needs-probes" {
        return Err(error(
            "MCP_UNKNOWN_PROBE",
            "No new probes can be answered in this state.",
        ));
    }
    if answers.is_empty() && matches!(state.status.as_str(), "activated" | "activating") {
        return advance(writer, state);
    }
    let allowed = pending(state)?
        .iter()
        .map(|p| discovery::probe_id(state.request.repository(), p))
        .collect::<BTreeSet<_>>();
    let mut seen = BTreeSet::new();
    for (id, _) in answers {
        if state.answers.contains_key(id) || !seen.insert(id.clone()) {
            return Err(error(
                "MCP_ALREADY_ANSWERED",
                "This probe was already answered.",
            ));
        }
        if !allowed.contains(id) {
            return Err(error(
                "MCP_UNKNOWN_PROBE",
                "The probe was not emitted in the current batch.",
            ));
        }
    }
    let probes = discovery::frontier_with_policy(&state.request, &successes(state)?, false)?;
    for (id, path) in answers {
        let probe = probes
            .iter()
            .find(|p| discovery::probe_id(state.request.repository(), p) == *id)
            .expect("allowed probe exists");
        let raw = read_answer(path)?;
        let ingested_at = discovery::timestamp();
        let remaining = elapsed(state, &ingested_at);
        let extended = uses_extended_framing(&raw);
        verify_fresh_result(&raw, |hash, body| {
            state.answers.values().any(|answer| {
                answer.outcome == "complete"
                    && matches_retained_measurement(&answer.raw_hex, &answer.raw_sha256, hash, body)
            })
        })?;
        let normalized = remaining.and_then(|_| {
            normalize_fresh(&raw).and_then(|value| {
                if value.rows.len() > discovery::row_limit(&probe.query) {
                    Err(error(
                        "SEARCH_ROW_LIMIT",
                        "Result shape or row count exceeds the evidence budget.",
                    ))
                } else {
                    Ok(value)
                }
            })
        });
        let (outcome, trace_id, diagnostic) = match normalized {
            Ok(value) => ("complete".into(), value.trace_id, None),
            Err(d) => ("failed".into(), None, Some(d)),
        };
        let failure = diagnostic.clone();
        state.answers.insert(
            id.clone(),
            Answer {
                query: probe.query.clone(),
                start: probe.start.clone(),
                end: probe.end.clone(),
                repository: state.request.repository().to_owned(),
                outcome,
                trace_id,
                extended_result_framing: extended,
                exact_result_framing: true,
                raw_hex: raw_hex(&raw),
                raw_sha256: sha256_hex(&raw),
                ingested_at,
                diagnostic,
            },
        );
        store(writer, state)?;
        if let Some(d) = failure {
            return fail_state(writer, state, d);
        }
    }
    advance(writer, state)
}

fn accepted_owners(
    state: &State,
    attempt: &Attempt,
) -> Result<Option<discovery::EventOwners>, Diagnostic> {
    if attempt.outcome != "complete" || !attempt.probe.query.contains("collect([#repo.cid]") {
        return Ok(None);
    }
    let id = discovery::probe_id(state.request.repository(), &attempt.probe);
    let answer =
        normalized_answer(state.answers.get(&id).ok_or_else(tampered)?)?.map_err(|_| tampered())?;
    Ok(discovery::EventOwners::collected(
        &attempt.probe,
        answer.rows.iter().filter_map(|row| row.get("#repo.cid")),
    ))
}

// Replay visits sources in plan order. Check the answer just accepted, even if it came first.
fn new_owner_notice(
    state: &State,
    owners: &discovery::EventOwners,
) -> Result<Option<Diagnostic>, Diagnostic> {
    let previous = optional_bytes(&state.pack)?
        .map(|bytes| storage::decode_pack(&bytes))
        .transpose()?;
    let Some(notice) = owners.warning(&state.request.environment, previous.as_ref()) else {
        return Ok(None);
    };
    let session = state.session.as_ref().expect("resumable session");
    for attempt in session.attempts.iter().rev().skip(1) {
        if accepted_owners(state, attempt)?.as_ref() == Some(owners) {
            return Ok(None);
        }
    }
    Ok(Some(notice))
}

pub(super) fn step_resumable_locked(
    writer: &storage::Writer,
    state: &mut State,
    answers: &[(String, PathBuf)],
    defer_account_question: bool,
) -> Result<StepOutput, Diagnostic> {
    if answers.iter().any(|(id, _)| state.answers.contains_key(id)) {
        return Err(error(
            "MCP_ALREADY_ANSWERED",
            "This probe was already answered.",
        ));
    }
    if state.session.as_ref().expect("session checked").transport != Transport::Mcp {
        return Err(error(
            "DISCOVERY_TRANSPORT",
            "Native checkpoints do not accept relayed MCP answers.",
        ));
    }
    if answers.len() > 1 {
        return Err(error(
            "MCP_UNKNOWN_PROBE",
            "A resumable run settles one explicitly dispatched attempt at a time.",
        ));
    }
    let mut notice = None;
    if let Some((id, file)) = answers.first() {
        if !matches!(
            state.status.as_str(),
            "needs-probes" | "cancel-requested" | "cleanup-pending"
        ) {
            return Err(error(
                "DISCOVERY_PHASE",
                "A terminal or paused run cannot accept a new host response.",
            ));
        }
        let attempt = state
            .session
            .as_ref()
            .expect("session checked")
            .attempts
            .last()
            .filter(|a| matches!(a.outcome.as_str(), "dispatched" | "cleanup-pending"))
            .ok_or_else(|| {
                error(
                    "MCP_UNKNOWN_PROBE",
                    "Dispatch the exact probe before supplying its original result.",
                )
            })?;
        if discovery::probe_id(state.request.repository(), &attempt.probe) != *id {
            return Err(error(
                "MCP_UNKNOWN_PROBE",
                "The result does not match the dispatched probe.",
            ));
        }
        let raw = read_answer(file)?;
        let now = clock(state);
        let extended = uses_extended_framing(&raw);
        let earlier = state
            .session
            .as_ref()
            .expect("session checked")
            .attempts
            .len()
            - 1;
        verify_fresh_result(&raw, |hash, body| {
            reused_evidence(state, earlier, hash, body)
        })?;
        let normalized = complete_result(
            &raw,
            &attempt.probe,
            ResultFraming::Exact,
            discovery::check_answer,
        );
        let result = match normalized {
            Ok(result) => result,
            Err(d) => {
                // After an unresolved reply, a refused start belongs to another call.
                let ending =
                    attempt_ending(&raw, &attempt.probe, ResultFraming::Exact).filter(|outcome| {
                        *outcome != "not-started"
                            || attempt.rejected_results.is_empty()
                            || d.message.starts_with(REJECTED_AT_START)
                    });
                if let Some(outcome) = ending {
                    let session = state.session.as_mut().expect("session checked");
                    let a = session.attempts.last_mut().expect("attempt checked");
                    a.outcome = outcome.into();
                    a.terminal = Some(TerminalEvidence {
                        file: path_identity(file)?,
                        raw_hex: raw_hex(&raw),
                        raw_sha256: sha256_hex(&raw),
                        extended_result_framing: extended,
                        exact_result_framing: true,
                    });
                    session.pause_clock(&now)?;
                    state.status = "paused".into();
                    store(writer, state)?;
                    let mut output = current_output(state)?;
                    output.diagnostics.insert(0, Diagnostic::warning("DISCOVERY_ATTEMPT_ENDED", format!("Discovery attempt ended as {outcome}. Its allowance remains charged.")));
                    output.diagnostics.insert(0, d);
                    return Ok(output);
                }
                let a = state
                    .session
                    .as_mut()
                    .expect("session checked")
                    .attempts
                    .last_mut()
                    .expect("attempt checked");
                let hash = sha256_hex(&raw);
                if let Some(previous) = a
                    .rejected_results
                    .iter()
                    .find(|r| r.evidence.raw_sha256 == hash && r.diagnostic.code == d.code)
                {
                    // The same refused file again: report its recorded cause and keep the history for other files.
                    let diagnostic = previous.diagnostic.clone();
                    let mut output = current_output(state)?;
                    output.diagnostics.insert(0, diagnostic);
                    return Ok(output);
                }
                if a.rejected_results.len() >= 16 {
                    return Err(error(
                        "MCP_REJECTION_LIMIT",
                        "The bounded rejected-result history is full; retain the original file and settle the unresolved host attempt before continuing.",
                    ));
                }
                a.outcome = "cleanup-pending".into();
                a.rejected_results.push(RejectedResult {
                    evidence: TerminalEvidence {
                        file: path_identity(file)?,
                        raw_hex: raw_hex(&raw),
                        raw_sha256: hash,
                        extended_result_framing: extended,
                        exact_result_framing: true,
                    },
                    diagnostic: d.clone(),
                });
                state.status = "cleanup-pending".into();
                store(writer, state)?;
                let mut output = current_output(state)?;
                output.diagnostics.insert(0, d);
                return Ok(output);
            }
        };
        let probe = state
            .session
            .as_ref()
            .expect("session checked")
            .attempts
            .last()
            .expect("attempt checked")
            .probe
            .clone();
        let owners = discovery::EventOwners::collected(
            &probe,
            result.rows.iter().filter_map(|row| row.get("#repo.cid")),
        );
        state.answers.insert(
            id.clone(),
            Answer {
                query: probe.query,
                start: probe.start,
                end: probe.end,
                repository: state.request.repository().to_owned(),
                outcome: "complete".into(),
                trace_id: result.trace_id,
                raw_hex: raw_hex(&raw),
                raw_sha256: sha256_hex(&raw),
                extended_result_framing: extended,
                exact_result_framing: true,
                ingested_at: now.clone(),
                diagnostic: None,
            },
        );
        state
            .session
            .as_mut()
            .expect("session checked")
            .attempts
            .last_mut()
            .expect("attempt checked")
            .outcome = "complete".into();
        if matches!(
            state.status.as_str(),
            "cancel-requested" | "cleanup-pending"
        ) {
            if pending(state).is_err() {
                // The answers leave nothing to search and nothing to save, so the run ends here.
                state.status = "needs-probes".into();
            } else {
                state.status = "paused".into();
                state
                    .session
                    .as_mut()
                    .expect("session checked")
                    .pause_clock(&now)?;
            }
        }
        let account_question = owners
            .as_ref()
            .map(|owners| new_owner_notice(state, owners))
            .transpose()
            .map(Option::flatten);
        if defer_account_question && let Ok(Some(question)) = &account_question {
            state
                .session
                .as_mut()
                .expect("session checked")
                .pending_account_question = Some(question.message.clone());
        }
        store(writer, state)?;
        notice = account_question?;
    }
    if matches!(
        state.status.as_str(),
        "paused" | "cancel-requested" | "cleanup-pending"
    ) || has_in_flight(state)
    {
        return current_output(state);
    }
    ensure_predecessor(state)?;
    let mut output = advance(writer, state)?;
    if let Some(notice) = notice {
        output.next_action = Some(notice.message.clone());
        output.diagnostics.push(notice);
    }
    Ok(output)
}

#[derive(Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DelegatedCancellation {
    schema_version: u32,
    request_sha256: String,
    probe_id: String,
    repository: String,
    query_sha256: String,
    start: String,
    end: String,
    dispatched_at: String,
    #[cfg_attr(test, schemars(extend("enum" = ["cancelled", "not-started", "lifetime-expired"])))]
    outcome: String,
    /// Required for `cancelled` and only used there.
    #[serde(default)]
    #[cfg_attr(test, schemars(extend("const" = "confirmed")))]
    cleanup: Option<String>,
    /// Required for `cancelled` and only used there.
    #[serde(default)]
    #[cfg_attr(test, schemars(extend("const" = "exact-host-attempt-terminal-cleanup")))]
    caller_assertion: Option<String>,
    /// Required for `not-started` and `lifetime-expired`: when the outcome was established.
    #[serde(default)]
    recorded_at: Option<String>,
    /// Required for `not-started` and `lifetime-expired`: what shows the outcome.
    #[serde(default)]
    evidence: Option<String>,
    /// Required for `lifetime-expired`. The lifetime counts from this time.
    #[serde(default)]
    search_started_at: Option<String>,
    /// Required for `lifetime-expired`: the same evidence that `prepare-refresh` reads.
    #[serde(default)]
    host_evidence: Option<crate::inventory::RefreshHostEvidence>,
}

/// The cancellation report fields CQLmatic holds for the outstanding hosted attempt. The host's
/// `outcome`, `cleanup` and `caller_assertion` are deliberately absent.
pub fn cancellation_report_fields(state: &State) -> Option<Value> {
    let session = state
        .session
        .as_ref()
        .filter(|s| s.transport == Transport::Mcp)?;
    let attempt = session
        .attempts
        .last()
        .filter(|a| matches!(a.outcome.as_str(), "dispatched" | "cleanup-pending"))?;
    Some(json!({
        "schema_version": 1,
        "request_sha256": state.request_sha256,
        "probe_id": discovery::probe_id(state.request.repository(), &attempt.probe),
        "repository": state.request.repository(),
        "query_sha256": sha256_hex(attempt.probe.query.as_bytes()),
        "start": attempt.probe.start,
        "end": attempt.probe.end,
        "dispatched_at": attempt.dispatched_at,
    }))
}

fn validate_cancellation(
    state: &State,
    attempt: &Attempt,
    probe_id: &str,
    raw: &[u8],
    settled_at: Option<&str>,
) -> Result<(), Diagnostic> {
    let evidence: DelegatedCancellation = serde_json::from_slice(raw).map_err(|_| {
        error(
            "MCP_CLEANUP_EVIDENCE",
            "Invalid delegated cancellation report. See `delegated_cancellation` in `cqlmatic --schema inventory`.",
        )
    })?;
    let cancelled = evidence.outcome == "cancelled";
    let expired = evidence.outcome == "lifetime-expired";
    let time = |value: &Option<String>| {
        value
            .as_deref()
            .and_then(|value| environment::parse_time(value).ok())
    };
    let dispatched = environment::parse_time(&attempt.dispatched_at)?;
    let settled = settled_at.map(environment::parse_time).transpose()?;
    let recorded = time(&evidence.recorded_at);
    let started = time(&evidence.search_started_at);
    for (valid, field) in [
        (evidence.schema_version == 1, "schema_version"),
        (
            evidence
                .request_sha256
                .eq_ignore_ascii_case(&state.request_sha256),
            "request_sha256",
        ),
        (
            evidence.probe_id == probe_id
                && discovery::probe_id(state.request.repository(), &attempt.probe) == probe_id,
            "probe_id",
        ),
        (
            evidence.repository == state.request.repository(),
            "repository",
        ),
        (
            evidence
                .query_sha256
                .eq_ignore_ascii_case(&sha256_hex(attempt.probe.query.as_bytes())),
            "query_sha256",
        ),
        (evidence.start == attempt.probe.start, "start"),
        (evidence.end == attempt.probe.end, "end"),
        (
            evidence.dispatched_at == attempt.dispatched_at,
            "dispatched_at",
        ),
        (
            cancelled || expired || evidence.outcome == "not-started",
            "outcome",
        ),
        (
            evidence.cleanup.as_deref() == cancelled.then_some("confirmed"),
            "cleanup",
        ),
        (
            evidence.caller_assertion.as_deref()
                == cancelled.then_some("exact-host-attempt-terminal-cleanup"),
            "caller_assertion",
        ),
        (
            if cancelled {
                evidence.recorded_at.is_none()
            } else {
                recorded.is_some_and(|at| at >= dispatched && settled.is_none_or(|now| at <= now))
            },
            "recorded_at",
        ),
        (
            match &evidence.evidence {
                Some(text) => !cancelled && !text.trim().is_empty(),
                None => cancelled,
            },
            "evidence",
        ),
        (
            if expired {
                started.is_some_and(|at| at >= dispatched && recorded.is_some_and(|end| at <= end))
            } else {
                evidence.search_started_at.is_none()
            },
            "search_started_at",
        ),
        (evidence.host_evidence.is_some() == expired, "host_evidence"),
    ] {
        if !valid {
            return Err(error(
                "MCP_CLEANUP_EVIDENCE",
                &format!(
                    "Cancellation report {field} does not match the required terminal evidence. Supply the report for the exact host attempt."
                ),
            ));
        }
    }
    if let (Some(host), Some(started), Some(recorded), Some(recorded_at)) = (
        &evidence.host_evidence,
        started,
        recorded,
        &evidence.recorded_at,
    ) {
        crate::inventory::validate_refresh_host(
            host,
            &state.request.environment,
            &host.session_id,
            false,
            recorded_at,
        )
        .map_err(|d| error("MCP_CLEANUP_EVIDENCE", &d.message))?;
        if recorded - started < time::Duration::seconds(host.max_search_seconds as i64) {
            return Err(error(
                "MCP_CLEANUP_EVIDENCE",
                "The verified provider search lifetime has not elapsed, so the search can still be running. Wait and record the later time.",
            ));
        }
    }
    Ok(())
}

/// Imports protected caller-attested evidence; this does not independently stop a hosted job.
pub fn settle_cancelled(
    path: &Path,
    probe_id: &str,
    evidence_file: &Path,
) -> Result<StepOutput, Diagnostic> {
    let writer = storage::Writer::acquire(path)?;
    let mut state = read_state(path)?;
    settle_cancelled_locked(&writer, &mut state, probe_id, evidence_file)
}

fn settle_cancelled_locked(
    writer: &storage::Writer,
    state: &mut State,
    probe_id: &str,
    evidence_file: &Path,
) -> Result<StepOutput, Diagnostic> {
    let session = state.session.as_ref().ok_or_else(tampered)?;
    if session.transport != Transport::Mcp {
        return Err(error(
            "DISCOVERY_TRANSPORT",
            "Native job cleanup must use its exact saved API job ID.",
        ));
    }
    let attempt = session
        .attempts
        .last()
        .filter(|a| matches!(a.outcome.as_str(), "dispatched" | "cleanup-pending"))
        .ok_or_else(|| {
            error(
                "DISCOVERY_PHASE",
                "No dispatched hosted attempt needs cancellation evidence.",
            )
        })?;
    let raw = storage::read_text(evidence_file, MAX_RESULT_BYTES as u64)?;
    let now = clock(state);
    validate_cancellation(state, attempt, probe_id, &raw, Some(&now))?;
    let session = state.session.as_mut().expect("session checked");
    let attempt = session.attempts.last_mut().expect("attempt checked");
    attempt.outcome = "cancelled".into();
    attempt.terminal = Some(TerminalEvidence {
        file: path_identity(evidence_file)?,
        raw_hex: raw_hex(&raw),
        raw_sha256: sha256_hex(&raw),
        extended_result_framing: false,
        exact_result_framing: false,
    });
    session.pause_clock(&now)?;
    state.status = "paused".into();
    store(writer, state)?;
    current_output(state)
}

struct NativeBackend<'a, B> {
    writer: &'a storage::Writer,
    state: &'a mut State,
    backend: &'a mut B,
    replay: Option<String>,
    reserved_attempt: Option<usize>,
    answer_received_at: Option<String>,
    signed_out: bool,
    transient_failure: bool,
    write_failure: Option<Diagnostic>,
    unsaved_start: Option<(usize, Instant)>,
    start_expiry_deadline: Option<Instant>,
    cleanup_time: Duration,
}

pub(super) fn checkpoint_write_failed(diagnostic: &Diagnostic) -> bool {
    matches!(diagnostic.code.as_str(), "LOCAL_IO" | "PACK_DURABILITY")
}

pub(super) fn add_native_resume_advice(diagnostic: &mut Diagnostic) {
    diagnostic
        .message
        .truncate(diagnostic.message.trim_end_matches('.').len());
    diagnostic.message.push_str(". Restore file access, then run cqlmatic env discover --execute --state FILE --resume with the same state file.");
}

pub fn native_checkpoint_error(
    path: &Path,
    diagnostic: Diagnostic,
) -> Result<StepOutput, Diagnostic> {
    if !checkpoint_write_failed(&diagnostic) || matches!(path.try_exists(), Ok(false)) {
        return Err(diagnostic);
    }
    native_storage_reply(path, diagnostic, None, None)
}

pub fn native_resume_sign_in_error(
    path: &Path,
    mut diagnostic: Diagnostic,
) -> Result<StepOutput, Diagnostic> {
    let writer = storage::Writer::acquire(path)?;
    let mut state = read_state(path)?;
    if state
        .session
        .as_ref()
        .is_none_or(|session| session.transport != Transport::Native)
    {
        return Err(diagnostic);
    }
    diagnostic
        .message
        .push_str(" Check the credentials and run --resume again.");
    if has_in_flight(&state) {
        let mut output = native_cleanup_pending_output(&state);
        output.diagnostics.push(diagnostic);
        return Ok(output);
    }
    if state.status != "paused" {
        pause_locked(&writer, &mut state)?;
    }
    Ok(progress(&state, "paused", vec![], false, vec![diagnostic]))
}

fn native_storage_reply(
    path: &Path,
    mut diagnostic: Diagnostic,
    live: Option<&State>,
    unsaved_start: Option<usize>,
) -> Result<StepOutput, Diagnostic> {
    let saved = match read_state(path) {
        Ok(state)
            if state
                .session
                .as_ref()
                .is_some_and(|s| s.transport == Transport::Native) =>
        {
            Some(state)
        }
        Ok(_) => return Err(diagnostic),
        Err(d) if checkpoint_write_failed(&d) => None,
        Err(d) => return Err(d),
    };
    let checkpoint = format!("{path:?}");
    if !diagnostic.message.contains(&checkpoint) {
        diagnostic.message = format!("Native run checkpoint {checkpoint}. {}", diagnostic.message);
    }
    let unknown = saved
        .as_ref()
        .is_some_and(native_recovery::has_unknown_job_in_flight)
        || saved.is_none() && unsaved_start.is_some();
    if unknown {
        diagnostic
            .message
            .truncate(diagnostic.message.trim_end_matches('.').len());
        if let Some(index) = unsaved_start {
            let attempt = live
                .and_then(|state| state.session.as_ref())
                .and_then(|session| session.attempts.get(index));
            if let Some(attempt) = attempt
                && let Some(job) = &attempt.job_id
            {
                diagnostic.message.push_str(&format!(
                    ". The job ID was not saved. Job {job:?}: deletion {}",
                    if attempt.outcome == "cancelled" {
                        "confirmed"
                    } else {
                        "unconfirmed"
                    }
                ));
            } else if attempt
                .is_some_and(|a| a.dispatch_phase == Some(network::DispatchPhase::StartRejected))
            {
                diagnostic
                    .message
                    .push_str(". The provider rejected the start and no job started");
            } else {
                diagnostic
                    .message
                    .push_str(". No search was sent for the outstanding reservation");
            }
        }
        diagnostic.message.push_str(". Restore file access and run --resume to recover the attempt once nobody has requested the job for two minutes.");
    } else {
        if let Some(failure) = live
            .or(saved.as_ref())
            .and_then(|state| state.session.as_ref())
            .and_then(|session| {
                session
                    .attempts
                    .iter()
                    .rfind(|a| attempt_uncertain(Transport::Native, a))
            })
            .and_then(|attempt| attempt.cleanup.as_ref())
            .map(|cleanup| &cleanup.last_failure)
        {
            diagnostic.message.push(' ');
            diagnostic
                .message
                .push_str(&network::cleanup_failure_reason(
                    &failure.code,
                    failure.http_status,
                ));
        }
        add_native_resume_advice(&mut diagnostic);
    }
    if let Some(saved) = saved {
        let status = if has_in_flight(&saved) {
            "cleanup-pending"
        } else if matches!(
            saved.status.as_str(),
            "activating" | "activation-blocked" | "activated"
        ) {
            "activation-blocked"
        } else {
            "paused"
        };
        return Ok(progress(
            &saved,
            status,
            vec![],
            visible_target(&saved),
            vec![diagnostic],
        ));
    }
    diagnostic
        .message
        .push_str(" Saved progress is unavailable while the checkpoint cannot be read.");
    Ok(StepOutput {
        mode: "native",
        status: "cleanup-pending",
        answered: 0,
        max_queries: 0,
        cost: Cost {
            searches: Searches {
                used: 0,
                ready: 0,
                expected_low: None,
                minimum_all_live: None,
                expected_high: None,
                limit: 0,
                below_expected_high: None,
            },
            answer_bytes: None,
            time: None,
        },
        probes: vec![],
        active_pack_updated: false,
        diagnostics: vec![diagnostic],
        outstanding_probe: None,
        cancellation_report: None,
        next_action: None,
        last_ended: None,
        owner: RelayOwner::Standalone,
        expired: false,
        can_resume: false,
        completion: None,
        terminal_failure: false,
        quiet_source_ids: None,
        events_source_ids: vec![],
        needs_more_time: false,
    })
}

fn retry_native_pause(
    writer: &storage::Writer,
    state: &State,
    backend: &mut impl SearchBackend,
    deadline: Instant,
    mut failure: Diagnostic,
) -> Result<(), Diagnostic> {
    let mut delay = network::FIRST_CLEANUP_WAIT;
    while !network::CANCELLED.load(Ordering::Relaxed) && backend.cleanup_now() < deadline {
        let wait = delay.min(deadline.saturating_duration_since(backend.cleanup_now()));
        if backend.wait_for_cleanup_retry(wait, deadline).is_err()
            || backend.cleanup_now() >= deadline
            || network::CANCELLED.load(Ordering::Relaxed)
        {
            break;
        }
        match store(writer, state) {
            Err(d) if checkpoint_write_failed(&d) => failure = d,
            result => return result,
        }
        delay = network::next_cleanup_wait(delay);
    }
    Err(failure)
}

impl<B> NativeBackend<'_, B> {
    fn save(&mut self) -> Result<(), Diagnostic> {
        store(self.writer, self.state).inspect_err(|diagnostic| {
            if checkpoint_write_failed(diagnostic) {
                self.write_failure.get_or_insert_with(|| diagnostic.clone());
            }
        })
    }
}

struct CapturedBackend<'a>(&'a BTreeMap<String, discovery::Capture>);

impl SearchBackend for CapturedBackend<'_> {
    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        let id = discovery::probe_id_for(view, query, start, end);
        if !self.0.contains_key(&id) {
            return Err(error(
                "DISCOVERY_CAPTURE_REQUIRED",
                "The next native measurement has no accepted capture.",
            ));
        }
        Ok(id)
    }
    fn poll(&mut self, _: &str, id: &str, _: Instant) -> Result<Value, Diagnostic> {
        let capture = self.0.get(id).ok_or_else(tampered)?;
        Ok(
            json!({"done":true,"cancelled":false,"events":capture.receipt.events,
            "metaData":capture.receipt.metadata.clone().unwrap_or_else(||json!({}))}),
        )
    }
    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        Ok(())
    }
    fn observed_at(&self, id: &str) -> Option<String> {
        self.0.get(id).map(|capture| capture.retrieved_at.clone())
    }
}

/// The map and receipt this run will leave. See `discovery::rehearse`.
pub(super) fn rehearse(state: &State) -> Result<(Pack, DiscoverReport), Diagnostic> {
    let session = state.session.as_ref().ok_or_else(tampered)?;
    let (request, sparse) = (&state.request, session.sparse_fieldset_fallback);
    match session.transport {
        Transport::Mcp => {
            let mut answers = ReplayBackend::new(&state.answers);
            discovery::rehearse(request, &mut answers, Origin::Mcp, sparse)
        }
        Transport::Native => {
            let mut captures = CapturedBackend(&session.captures);
            discovery::rehearse(request, &mut captures, Origin::Api, sparse)
        }
    }
}

/// Saved captures must be consumed with the probe sequence of their own plan.
fn replay_graph(plan: &str) -> discovery::Graph {
    match plan {
        PREVIOUS_DISCOVERY_ALGORITHM => discovery::Graph::Previous,
        SHORT_LISTING_DISCOVERY_ALGORITHM => discovery::Graph::ShortListing,
        WIDE_LISTING_DISCOVERY_ALGORITHM => discovery::Graph::WideListing,
        _ => discovery::Graph::Current,
    }
}

pub(super) fn replay_native(state: &State) -> (Option<Pack>, DiscoverReport) {
    let session = state.session.as_ref().expect("native session checked");
    replay_captures_for_plan(
        &state.request,
        &session.captures,
        session.sparse_fieldset_fallback,
        replay_graph(&state.discovery_algorithm),
        false,
    )
}

pub(super) fn replay_native_offline(state: &State) -> (Option<Pack>, DiscoverReport) {
    let session = state.session.as_ref().expect("native session checked");
    replay_captures_for_plan(
        &state.request,
        &session.captures,
        session.sparse_fieldset_fallback,
        replay_graph(&state.discovery_algorithm),
        true,
    )
}

pub(super) fn replay_captures(
    request: &DiscoverRequest,
    captures: &BTreeMap<String, discovery::Capture>,
    sparse_fieldset_fallback: bool,
    plan: &str,
) -> (Option<Pack>, DiscoverReport) {
    let graph = replay_graph(plan);
    replay_captures_for_plan(request, captures, sparse_fieldset_fallback, graph, true)
}

fn replay_captures_for_plan(
    request: &DiscoverRequest,
    captures: &BTreeMap<String, discovery::Capture>,
    sparse_fieldset_fallback: bool,
    graph: discovery::Graph,
    offline: bool,
) -> (Option<Pack>, DiscoverReport) {
    let (candidate, mut report) = if offline {
        discovery::replay_native_captures(
            request,
            &mut CapturedBackend(captures),
            captures,
            sparse_fieldset_fallback,
            graph,
        )
    } else {
        discovery::execute_graph(
            request,
            &mut CapturedBackend(captures),
            Origin::Api,
            Duration::from_secs(request.max_seconds),
            sparse_fieldset_fallback,
            graph,
        )
    };
    if report.status == "complete" {
        for capture in &mut report.captures {
            let id = discovery::probe_id(request.repository(), &capture.probe);
            let saved = captures
                .get(&id)
                .expect("capture-only replay uses accepted probes");
            if saved.probe != capture.probe {
                report.status = "error".into();
                report.diagnostics.push(tampered());
                return (None, report);
            }
            *capture = saved.clone();
        }
    }
    (candidate, report)
}

impl<B: SearchBackend> SearchBackend for NativeBackend<'_, B> {
    fn prepare(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
    ) -> Result<(), Diagnostic> {
        let id = discovery::probe_id_for(view, query, start, end);
        let captures = &self
            .state
            .session
            .as_ref()
            .expect("session checked")
            .captures;
        if captures.contains_key(&id) || !native_run_has_search_budget(self.state) {
            return Ok(());
        }
        // Without an answer to lose, the user learns at once that nobody can be reached.
        let window = if captures.is_empty() {
            Duration::ZERO
        } else {
            network::CLEANUP_WINDOW
        };
        let started = Instant::now();
        let signed_in = network::retry_sign_in(self.backend, window);
        self.cleanup_time += started.elapsed();
        if let Err(diagnostic) = &signed_in {
            self.signed_out = true;
            self.transient_failure = self.backend.search_failure_can_pass(diagnostic);
        }
        signed_in
    }
    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        deadline: std::time::Instant,
    ) -> Result<String, Diagnostic> {
        let id = discovery::probe_id_for(view, query, start, end);
        self.reserved_attempt = None;
        self.answer_received_at = None;
        self.transient_failure = false;
        if let Some(capture) = self
            .state
            .session
            .as_ref()
            .expect("session checked")
            .captures
            .get(&id)
        {
            self.replay = Some(id);
            return capture.receipt.job_id.clone().ok_or_else(tampered);
        }
        self.replay = None;
        let session = self.state.session.as_ref().expect("session checked");
        let now = session.now();
        search_time(self.state, &now)?;
        let session = self.state.session.as_mut().expect("session checked");
        // Attempts that sent nothing give their place to this one.
        session.attempts.truncate(session.attempts_len());
        let opened = session
            .periods
            .last()
            .is_none_or(|period| period.end.is_some());
        if opened {
            session.open_clock(now, None)?;
        }
        let attempts = self
            .state
            .session
            .as_ref()
            .expect("session checked")
            .attempts
            .len();
        if let Err(diagnostic) = reserve(self.writer, self.state, &id, Some(self.backend)) {
            let reserved = &mut self
                .state
                .session
                .as_mut()
                .expect("session checked")
                .attempts;
            // The provider start was never called. Discard the unsent reservation on the next save.
            if checkpoint_write_failed(&diagnostic) {
                if reserved.len() > attempts && diagnostic.code == "PACK_DURABILITY" {
                    self.unsaved_start = Some((
                        attempts,
                        self.backend.cleanup_now() + network::CLEANUP_WINDOW,
                    ));
                }
                self.write_failure = Some(diagnostic.clone());
            }
            reserved.truncate(attempts);
            if opened {
                self.state
                    .session
                    .as_mut()
                    .expect("session checked")
                    .periods
                    .pop();
            }
            return Err(diagnostic);
        }
        self.reserved_attempt = Some(attempts);
        match self.backend.start(view, query, start, end, deadline) {
            Ok(job) => {
                let attempt = self
                    .state
                    .session
                    .as_mut()
                    .expect("session checked")
                    .attempts
                    .last_mut()
                    .expect("reserved");
                attempt.job_id = Some(job.clone());
                attempt.dispatch_phase = Some(network::DispatchPhase::JobStarted);
                attempt.outcome = "started".into();
                if let Err(d) = self.save() {
                    self.unsaved_start = Some((
                        attempts,
                        self.backend.cleanup_now() + network::CLEANUP_WINDOW,
                    ));
                    // Nothing on disk names this job yet, so only this process can stop it.
                    self.state
                        .session
                        .as_mut()
                        .expect("session checked")
                        .pause_now()?;
                    let confirmed =
                        stop_saved_job(self.writer, self.state, attempts, &job, self.backend);
                    let attempt = &mut self
                        .state
                        .session
                        .as_mut()
                        .expect("session checked")
                        .attempts[attempts];
                    if confirmed {
                        attempt.outcome = "cancelled".into();
                        record_native_cleanup(attempt);
                    } else {
                        attempt.outcome = "cleanup-pending".into();
                    }
                    return Err(d);
                }
                Ok(job)
            }
            Err(d) => {
                let start_ended = self.backend.cleanup_now();
                let phase =
                    network::resolved_start_error_phase(self.backend.start_dispatch_phase(), &d);
                self.transient_failure = self.backend.search_failure_can_pass(&d);
                let session = self.state.session.as_mut().expect("session checked");
                let ended_at = session.now();
                if opened
                    && phase == network::DispatchPhase::PrePostFailed
                    && let Some(period) = session.periods.last_mut()
                {
                    // Nothing was sent, so this was no search time.
                    period.start.clone_from(&ended_at);
                    period.end = Some(ended_at.clone());
                }
                let attempt = session.attempts.last_mut().expect("reserved");
                attempt.dispatch_phase = Some(phase);
                attempt.dispatch_ended_at = Some(ended_at);
                if phase == network::DispatchPhase::StartAmbiguous {
                    self.start_expiry_deadline = Some(start_ended + network::CLEANUP_WINDOW);
                    attempt.outcome = "ambiguous".into();
                    self.save()?;
                } else {
                    // `checkpoint` saves this. Without its receipt the attempt would count as open.
                    attempt.no_start_confirmed = true;
                    attempt.outcome = "failed".into();
                }
                Err(d)
            }
        }
    }
    fn poll(
        &mut self,
        view: &str,
        job: &str,
        deadline: std::time::Instant,
    ) -> Result<Value, Diagnostic> {
        if let Some(id) = &self.replay {
            let capture = self
                .state
                .session
                .as_ref()
                .expect("session checked")
                .captures
                .get(id)
                .ok_or_else(tampered)?;
            return Ok(
                json!({"done":true,"cancelled":false,"events":capture.receipt.events,"metaData":capture.receipt.metadata.clone().unwrap_or_else(||json!({}))}),
            );
        }
        let result = self.backend.poll(view, job, deadline);
        self.transient_failure = result
            .as_ref()
            .is_err_and(|diagnostic| self.backend.search_failure_can_pass(diagnostic));
        result
    }
    fn stop(&mut self, view: &str, job: &str, _: std::time::Instant) -> Result<(), Diagnostic> {
        if self.replay.is_some() {
            return Ok(());
        }
        let index = self.reserved_attempt.ok_or_else(tampered)?;
        let attempt = &self
            .state
            .session
            .as_ref()
            .expect("native session")
            .attempts[index];
        if attempt.job_id.as_deref() != Some(job) || self.state.request.repository() != view {
            return Err(tampered());
        }
        let started = Instant::now();
        let session = self.state.session.as_mut().expect("native session");
        let received = session.now();
        session.pause_clock(&received)?;
        let attempt = &mut session.attempts[index];
        if attempt.receipt.is_some() {
            // From here on, no end of the process loses the answer. If this write fails, the job
            // still has to stop, and the next write holds the answer too.
            attempt.outcome = "cleanup-pending".into();
            attempt.answer_received_at = Some(received.clone());
            let _ = store(self.writer, self.state);
        }
        self.answer_received_at = Some(received);
        let confirmed = stop_saved_job(self.writer, self.state, index, job, self.backend);
        self.cleanup_time += started.elapsed();
        let attempt = &mut self
            .state
            .session
            .as_mut()
            .expect("native session")
            .attempts[index];
        if confirmed && attempt.answer_received_at.is_some() {
            // `checkpoint` saves the confirmation together with the accepted answer.
            Ok(())
        } else if confirmed {
            attempt.outcome = "cancelled".into();
            record_native_cleanup(attempt);
            self.save()
        } else {
            attempt.outcome = "cleanup-pending".into();
            self.save()?;
            Err(error(
                "HTTP_CLEANUP",
                "The API did not confirm job deletion.",
            ))
        }
    }
    fn observed_at(&self, job: &str) -> Option<String> {
        let session = self.state.session.as_ref()?;
        self.replay
            .as_ref()
            .and_then(|id| session.captures.get(id))
            .map(|c| c.retrieved_at.clone())
            .or_else(|| {
                self.backend.observed_at(job).filter(|observed| {
                    self.answer_received_at.as_deref().is_none_or(|received| {
                        match (
                            environment::parse_time(observed),
                            environment::parse_time(received),
                        ) {
                            (Ok(observed), Ok(received)) => observed <= received,
                            _ => true,
                        }
                    })
                })
            })
            .or_else(|| self.answer_received_at.clone())
    }
    fn answered(&mut self, receipt: &JobReceipt) {
        // `stop` saves it. A replayed search has no attempt.
        if let Some(index) = self.reserved_attempt {
            let session = self.state.session.as_mut().expect("native session");
            session.attempts[index].receipt = Some(JobReceipt {
                cleanup: "unconfirmed".into(),
                ..receipt.clone()
            });
        }
    }
    fn cleanup_time(&self) -> Duration {
        self.cleanup_time
    }
    fn checkpoint(
        &mut self,
        view: &str,
        receipt: &JobReceipt,
        retrieved_at: &str,
    ) -> Result<(), Diagnostic> {
        let Some(attempt_index) = self.reserved_attempt.take() else {
            return Ok(());
        };
        let id = discovery::probe_id_for(view, &receipt.query, &receipt.start, &receipt.end);
        let session = self.state.session.as_ref().expect("native session");
        if session.captures.contains_key(&id) {
            return Ok(());
        }
        let received_at = self
            .answer_received_at
            .take()
            .unwrap_or_else(discovery::timestamp);
        let view = self.state.request.repository();
        let session = self.state.session.as_mut().expect("session checked");
        let attempt = session
            .attempts
            .get_mut(attempt_index)
            .ok_or_else(tampered)?;
        if discovery::probe_id(view, &attempt.probe) != id {
            return Err(tampered());
        }
        if receipt.job_id.is_none() && attempt.job_id.is_some() {
            return Ok(());
        }
        // stop records confirmed cleanup in memory before saving it. A save error can make
        // the search receipt report unconfirmed cleanup even after the job was stopped.
        let write_failure = self.write_failure.take();
        let mut receipt = receipt.clone();
        if write_failure.is_some() && attempt.outcome == "cancelled" {
            receipt.cleanup = "confirmed".into();
        }
        let cleanup_confirmed = receipt.cleanup == "confirmed";
        let complete = receipt.completion == "complete" && cleanup_confirmed;
        let not_started = attempt.no_start_confirmed;
        attempt.receipt = Some(receipt.clone());
        attempt.answer_received_at = None;
        if receipt.diagnostic.as_ref().is_some_and(|diagnostic| {
            matches!(
                diagnostic.code.as_str(),
                "HTTP_DEADLINE" | "SEARCH_DEADLINE" | "SEARCH_CANCELLED"
            )
        }) {
            self.transient_failure = true;
        }
        self.transient_failure &= receipt.issues.is_empty();
        if complete {
            attempt.outcome = "failed".into();
            accept_native_answer(
                self.state,
                attempt_index,
                receipt,
                &received_at,
                retrieved_at,
            )?;
        } else if receipt.cleanup == "unconfirmed" || receipt.cleanup == "unknown-job" {
            attempt.outcome = "cleanup-pending".into();
            if receipt.completion == "complete" {
                attempt.answer_received_at = Some(received_at);
            } else if receipt.cleanup == "unconfirmed"
                && receipt
                    .diagnostic
                    .as_ref()
                    .is_some_and(|diagnostic| diagnostic.code != "CANCELLED")
            {
                attempt.retry_after_cleanup = Some(self.transient_failure);
            }
        } else if receipt.completion == "cancelled" && receipt.job_id.is_some() {
            attempt.outcome = "cancelled".into();
        } else {
            attempt.outcome = "failed".into();
        }
        if let Some(diagnostic) = write_failure {
            if complete || !cleanup_confirmed {
                self.write_failure = Some(diagnostic.clone());
                return Err(diagnostic);
            }
            return Ok(());
        }
        self.save().inspect_err(|_| {
            if not_started {
                self.unsaved_start = Some((
                    attempt_index,
                    self.backend.cleanup_now() + network::CLEANUP_WINDOW,
                ));
            }
        })
    }
    fn start_dispatch_phase(&self) -> Option<network::DispatchPhase> {
        if self.replay.is_some() {
            Some(network::DispatchPhase::JobStarted)
        } else {
            self.backend.start_dispatch_phase()
        }
    }
}

fn accept_native_answer(
    state: &mut State,
    index: usize,
    receipt: JobReceipt,
    received_at: &str,
    retrieved_at: &str,
) -> Result<(), Diagnostic> {
    elapsed(state, received_at)?;
    network::validate_complete_native_receipt(&receipt)?;
    let repository = state.request.repository();
    let session = state.session.as_mut().expect("native session");
    let attempt = &mut session.attempts[index];
    discovery::check_answer(&attempt.probe, &receipt.events)?;
    if environment::parse_time(retrieved_at)? < environment::parse_time(&attempt.probe.end)? {
        return Err(error(
            "DISCOVERY_EVIDENCE",
            "Capture predates its measurement window.",
        ));
    }
    let id = discovery::probe_id(repository, &attempt.probe);
    let capture = discovery::Capture {
        probe: attempt.probe.clone(),
        retrieved_at: retrieved_at.into(),
        receipt,
    };
    let digest = sha256_hex(&serde_json::to_vec(&capture).map_err(|_| tampered())?);
    session.capture_sha256.insert(id.clone(), digest);
    session.captures.insert(id, capture);
    attempt.outcome = "complete".into();
    Ok(())
}

fn unknown_start_advice(state: &State) -> String {
    native_recovery::unknown_start_advice(
        state.status != "failed" && native_run_has_search_budget(state),
    )
}

fn native_run_has_search_budget(state: &State) -> bool {
    let session = state.session.as_ref().expect("native session");
    session.attempts_len() < state.request.max_queries as usize
        && search_time(state, &session.now()).is_ok()
}

fn wait_for_start_expiry(backend: &mut impl SearchBackend, deadline: Instant) -> bool {
    !network::CANCELLED.load(Ordering::Relaxed)
        && (backend.cleanup_now() >= deadline || backend.wait_for_cleanup_until(deadline).is_ok())
        && backend.cleanup_now() >= deadline
        && !network::CANCELLED.load(Ordering::Relaxed)
}

pub fn recover_native_cleanup(
    path: &Path,
    backend: &mut impl SearchBackend,
) -> Result<StepOutput, Diagnostic> {
    if backend.delegated_lifecycle() {
        return Err(error(
            "DISCOVERY_TRANSPORT",
            "Native cleanup requires an API-owned job lifecycle.",
        ));
    }
    let writer = storage::Writer::acquire(path)?;
    let mut state = read_state(path)?;
    if matches!(state.status.as_str(), "activated" | "activating") {
        return Err(error(
            "DISCOVERY_PHASE",
            "Cleanup recovery cannot modify an activated discovery or an activation in progress.",
        ));
    }
    if state
        .session
        .as_ref()
        .is_none_or(|s| s.transport != Transport::Native)
        || !has_in_flight(&state)
    {
        return Err(error(
            "DISCOVERY_PHASE",
            "No native job needs cleanup recovery.",
        ));
    }
    let attempts = state
        .session
        .as_ref()
        .expect("session checked")
        .attempts
        .len();
    let mut attempted_cleanup = false;
    let mut persistence_error = None;
    for index in 0..attempts {
        let attempt = &state.session.as_ref().expect("session checked").attempts[index];
        if !attempt_uncertain(Transport::Native, attempt) {
            continue;
        }
        if native_recovery::start_can_expire(attempt) {
            let old_enough = native_recovery::resume_without_wait_at(attempt)?
                .is_some_and(|at| at <= backend.cleanup_wall_time());
            let wait = if old_enough {
                Duration::ZERO
            } else {
                network::CLEANUP_WINDOW
            };
            let deadline = backend.cleanup_now() + wait;
            close_native_idle_period(&mut state)?;
            if state.status != "failed" {
                state.status = "cleanup-pending".into();
            }
            store(&writer, &state)?;
            attempted_cleanup = true;
            if !wait_for_start_expiry(backend, deadline) {
                break;
            }
            let session = state.session.as_mut().expect("session checked");
            session.attempts[index].outcome = native_recovery::START_EXPIRED.into();
            if state.status != "failed" && !has_in_flight(&state) {
                state.status = "paused".into();
            }
            store(&writer, &state)?;
            continue;
        }
        let Some(job) = attempt.job_id.clone() else {
            continue;
        };
        if !attempted_cleanup {
            close_native_idle_period(&mut state)?;
            attempted_cleanup = true;
        }
        let confirmed = stop_saved_job(&writer, &mut state, index, &job, backend);
        let session = state.session.as_mut().expect("session checked");
        let last = index + 1 == session.attempts.len();
        let attempt = &mut session.attempts[index];
        if confirmed {
            attempt.outcome = "cancelled".into();
            record_native_cleanup(attempt);
            let search_error = attempt.retry_after_cleanup.take().map(|retry| {
                (
                    retry,
                    attempt
                        .receipt
                        .as_ref()
                        .and_then(|r| r.diagnostic.clone())
                        .expect("validated pending failure"),
                )
            });
            if let Some(received) = attempt.answer_received_at.take()
                && state.status != "failed"
            {
                let receipt = attempt.receipt.clone().expect("confirmed receipt");
                if let Err(diagnostic) =
                    accept_native_answer(&mut state, index, receipt, &received, &received)
                {
                    state.status = "failed".into();
                    state.failure = Some(diagnostic);
                }
            }
            if let Some((retry, diagnostic)) = search_error
                && state.status != "failed"
                && !(retry && native_run_has_search_budget(&state))
            {
                state.status = "failed".into();
                state.failure = Some(diagnostic);
            }
        } else if last {
            attempt.outcome = "cleanup-pending".into();
        }
        if state.status != "failed" {
            state.status = if has_in_flight(&state) {
                "cleanup-pending"
            } else {
                "paused"
            }
            .into();
        }
        // Continue cleaning validated jobs when saving their terminal proof fails.
        if let Err(diagnostic) = store(&writer, &state) {
            persistence_error.get_or_insert(diagnostic);
        }
        if network::CANCELLED.load(Ordering::Relaxed) {
            break;
        }
    }
    if !attempted_cleanup {
        return Err(Diagnostic::error(
            "DISCOVERY_CLEANUP_PENDING",
            format!(
                "The start outcome has no saved job ID. Inspect --cleanup-status, export a protected lookup record with --write-lookup PATH, and settle the exact attempt with bound provider evidence via --settle-native FILE. {}",
                unknown_start_advice(&state)
            ),
        ));
    }
    if let Some(diagnostic) = persistence_error {
        return Err(diagnostic);
    }
    if has_in_flight(&state) {
        return Ok(native_cleanup_pending_output(&state));
    }
    if state.status == "failed" {
        return advance(&writer, &mut state);
    }
    current_output(&state)
}

pub fn run_native(path: &Path, backend: &mut impl SearchBackend) -> Result<StepOutput, Diagnostic> {
    run_native_step(path, backend).or_else(|diagnostic| native_checkpoint_error(path, diagnostic))
}

fn run_native_step(
    path: &Path,
    backend: &mut impl SearchBackend,
) -> Result<StepOutput, Diagnostic> {
    if backend.delegated_lifecycle() {
        return Err(error(
            "DISCOVERY_TRANSPORT",
            "A native run requires API-owned job cleanup, not a delegated MCP lifecycle.",
        ));
    }
    let writer = storage::Writer::acquire(path)?;
    let mut state = read_state(path)?;
    ensure_predecessor(&state)?;
    if state
        .session
        .as_ref()
        .is_none_or(|s| s.transport != Transport::Native)
    {
        return Err(error(
            "DISCOVERY_TRANSPORT",
            "This is not a resumable native checkpoint.",
        ));
    }
    if matches!(state.status.as_str(), "activated" | "activating" | "failed") {
        return advance(&writer, &mut state);
    }
    if has_in_flight(&state) {
        close_native_idle_period(&mut state)?;
        state.status = "cleanup-pending".into();
        store(&writer, &state)?;
        return current_output(&state);
    }
    if state.status == "paused" {
        return current_output(&state);
    }
    close_native_idle_period(&mut state)?;
    let (candidate, report) = replay_native(&state);
    if state.request.scout_only && report.status == "complete" {
        return activate_no_change(&writer, &mut state, report);
    }
    if let Some(candidate) = candidate {
        return activate(&writer, &mut state, candidate, report);
    }
    if state.status == "activation-blocked" {
        return Ok(progress(
            &state,
            "activation-blocked",
            vec![],
            false,
            report.diagnostics,
        ));
    }
    let remaining = elapsed(&state, &clock(&state))?;
    let request = state.request.clone();
    let started = Instant::now();
    let (
        candidate,
        mut report,
        write_failure,
        unsaved_start,
        start_expiry_deadline,
        transient_failure,
        signed_out,
    ) = {
        let mut checkpoint = NativeBackend {
            writer: &writer,
            state: &mut state,
            backend,
            replay: None,
            reserved_attempt: None,
            answer_received_at: None,
            signed_out: false,
            transient_failure: false,
            write_failure: None,
            unsaved_start: None,
            start_expiry_deadline: None,
            cleanup_time: Duration::ZERO,
        };
        let sparse_fieldset_fallback = checkpoint
            .state
            .session
            .as_ref()
            .expect("session checked")
            .sparse_fieldset_fallback;
        let (candidate, report) = discovery::execute_with_policy(
            &request,
            &mut checkpoint,
            Origin::Api,
            remaining,
            sparse_fieldset_fallback,
        );
        (
            candidate,
            report,
            checkpoint.write_failure,
            checkpoint.unsaved_start,
            checkpoint.start_expiry_deadline,
            checkpoint.transient_failure,
            checkpoint.signed_out,
        )
    };
    if let Some(diagnostic) = write_failure {
        let in_flight = has_in_flight(&state);
        state.status = if in_flight {
            "cleanup-pending"
        } else {
            "paused"
        }
        .into();
        if in_flight {
            close_native_idle_period(&mut state)?;
        } else {
            state
                .session
                .as_mut()
                .expect("session checked")
                .pause_now()?;
        }
        let mut pause = store(&writer, &state);
        if let Some((_, deadline)) = unsaved_start
            && let Err(save) = &pause
            && checkpoint_write_failed(save)
            && read_state(path).map_or_else(
                |d| checkpoint_write_failed(&d),
                |saved| native_recovery::has_unknown_job_in_flight(&saved),
            )
        {
            pause = retry_native_pause(&writer, &state, backend, deadline, save.clone());
        }
        let unrecorded = match pause {
            Err(save) if checkpoint_write_failed(&save) => unsaved_start.map(|(index, _)| index),
            Err(save) => return Err(save),
            Ok(()) => None,
        };
        return native_storage_reply(path, diagnostic, Some(&state), unrecorded);
    }
    if has_in_flight(&state) {
        if start_expiry_deadline.is_some() {
            close_native_idle_period(&mut state)?;
        } else {
            state
                .session
                .as_mut()
                .expect("session checked")
                .pause_now()?;
        }
        state.status = "cleanup-pending".into();
        store(&writer, &state)?;
        if let Some(deadline) = start_expiry_deadline
            && wait_for_start_expiry(backend, deadline)
        {
            let attempt = state
                .session
                .as_mut()
                .and_then(|s| s.attempts.last_mut())
                .ok_or_else(tampered)?;
            attempt.outcome = native_recovery::START_EXPIRED.into();
            let mut diagnostic = attempt
                .receipt
                .as_ref()
                .and_then(|r| r.diagnostic.clone())
                .unwrap_or_else(|| {
                    error(
                        "HTTP_START_AMBIGUOUS",
                        "The search start returned no job ID.",
                    )
                });
            diagnostic
                .message
                .truncate(diagnostic.message.trim_end_matches(['.', ' ']).len());
            diagnostic
                .message
                .push_str(". The unknown start expired and stays charged.");
            if native_run_has_search_budget(&state) {
                diagnostic.message.push_str(
                    " Run --resume to keep saved answers and run the outstanding search.",
                );
            } else {
                diagnostic
                    .message
                    .push_str(" The run has no search allowance left.");
            }
            state.status = "paused".into();
            store(&writer, &state)?;
            return Ok(progress(&state, "paused", vec![], false, vec![diagnostic]));
        }
        return current_output(&state);
    }
    if network::CANCELLED.load(Ordering::Relaxed) {
        state.status = "paused".into();
        state
            .session
            .as_mut()
            .expect("session checked")
            .pause_now()?;
        store(&writer, &state)?;
        return current_output(&state);
    }
    if candidate.is_some() || request.scout_only && report.status == "complete" {
        for capture in &mut report.captures {
            let id = discovery::probe_id(request.repository(), &capture.probe);
            *capture = state
                .session
                .as_ref()
                .expect("session checked")
                .captures
                .get(&id)
                .ok_or_else(tampered)?
                .clone();
        }
        ensure_predecessor(&state)?;
        return match candidate {
            Some(pack) => activate(&writer, &mut state, pack, report),
            None => activate_no_change(&writer, &mut state, report),
        };
    }
    // What stopped the run comes last, after warnings about sources that are finished.
    let session = state.session.as_ref().expect("native session");
    let has_budget = native_run_has_search_budget(&state);
    let all_answers_accepted = report.captures.iter().all(|capture| {
        session
            .captures
            .contains_key(&discovery::probe_id(request.repository(), &capture.probe))
    });
    let mut diagnostic = report
        .diagnostics
        .into_iter()
        .next_back()
        .unwrap_or_else(|| error("DISCOVERY_EVIDENCE", "Native discovery did not complete."));
    let process_timed_out = has_budget
        && started.elapsed() >= remaining
        && diagnostic.code == "DISCOVERY_EVIDENCE"
        && all_answers_accepted
        && discovery::frontier_with_policy(
            &request,
            &accepted_rows(&state)?,
            session.sparse_fieldset_fallback,
        )
        .is_ok_and(|frontier| !frontier.is_empty());
    if (transient_failure || process_timed_out) && has_budget {
        if process_timed_out && !transient_failure {
            diagnostic = error(
                "HTTP_DEADLINE",
                "The process reached its search deadline while the checkpoint still has search time.",
            );
        }
        diagnostic
            .message
            .truncate(diagnostic.message.trim_end_matches(['.', ' ']).len());
        let unsent = signed_out || session.attempts_len() < session.attempts.len();
        if unsent {
            diagnostic
                .message
                .push_str(". No search was sent, and none was counted");
        }
        diagnostic
            .message
            .push_str(". Run --resume to keep saved answers and run the outstanding search.");
        state
            .session
            .as_mut()
            .expect("native session")
            .pause_now()?;
        state.status = "paused".into();
        store(&writer, &state)?;
        if unsent {
            // Nothing else slows down a script that repeats the command until it works.
            let deadline = backend.cleanup_now() + network::CLEANUP_WINDOW;
            let _ = backend.wait_for_cleanup_retry(network::FIRST_CLEANUP_WAIT, deadline);
        }
        return Ok(progress(&state, "paused", vec![], false, vec![diagnostic]));
    }
    fail_state(&writer, &mut state, diagnostic)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn inventory_owner_requires_utf8_before_checkpoint_creation() {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        struct Directory(PathBuf);
        impl Drop for Directory {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let directory = Directory(
            std::env::temp_dir().join(format!("cqlmatic-owner-path-{}", std::process::id())),
        );
        fs::create_dir(&directory.0).unwrap();
        let owner_path = directory.0.join(OsStr::from_bytes(b"inventory-\xff.json"));
        let owner = storage::Writer::acquire(&owner_path).unwrap();
        let state_path = directory.0.join("relay.json");
        let pack_path = directory.0.join("pack.json");
        let receipt_path = directory.0.join("receipt.json");
        let request: DiscoverRequest =
            serde_json::from_str(include_str!("../examples/mcp/discover.request.json")).unwrap();
        let diagnostic = init_inventory_resumable(
            request.clone(),
            &state_path,
            &pack_path,
            &receipt_path,
            &owner,
        )
        .unwrap_err();
        assert_eq!(diagnostic.code, "LOCAL_PATH");
        for path in [&owner_path, &state_path, &pack_path, &receipt_path] {
            assert!(!path.exists());
        }
        drop(owner);
        for (pack, receipt) in [(&owner_path, &receipt_path), (&pack_path, &owner_path)] {
            assert_eq!(
                init_resumable(request.clone(), &state_path, pack, receipt, Transport::Mcp)
                    .unwrap_err()
                    .code,
                "LOCAL_PATH"
            );
            assert!(!state_path.exists());
        }
        init_resumable(
            request,
            &state_path,
            &pack_path,
            &receipt_path,
            Transport::Mcp,
        )
        .unwrap();
        let before = fs::read(&state_path).unwrap();
        let writer = storage::Writer::acquire(&state_path).unwrap();
        let owner = storage::Writer::acquire(&owner_path).unwrap();
        assert_eq!(
            bind_inventory_owner(&writer, &owner).unwrap_err().code,
            "LOCAL_PATH"
        );
        assert!(fs::read(&state_path).unwrap() == before);
        let unicode_owner =
            storage::Writer::acquire(&directory.0.join("inventory-é.json")).unwrap();
        bind_inventory_owner(&writer, &unicode_owner).unwrap();
        assert_eq!(
            inspect_state(&state_path)
                .unwrap()
                .session
                .unwrap()
                .inventory_owner,
            Some(unicode_owner.identity().unwrap())
        );
    }

    #[test]
    fn native_dispatch_history_keeps_version_plan_and_transport_guards() {
        struct Native;
        impl SearchBackend for Native {
            fn start(
                &mut self,
                _: &str,
                _: &str,
                _: &str,
                _: &str,
                _: std::time::Instant,
            ) -> Result<String, Diagnostic> {
                Ok("synthetic-history-job".into())
            }
            fn poll(
                &mut self,
                _: &str,
                _: &str,
                _: std::time::Instant,
            ) -> Result<Value, Diagnostic> {
                Ok(
                    serde_json::json!({"done":true,"cancelled":false,"metaData":{},"events":[{"events":"10"}]}),
                )
            }
            fn stop(&mut self, _: &str, _: &str, _: std::time::Instant) -> Result<(), Diagnostic> {
                Ok(())
            }
        }
        struct Directory(PathBuf);
        impl Drop for Directory {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let directory = Directory(
            std::env::temp_dir().join(format!("cqlmatic-native-history-{}", std::process::id())),
        );
        fs::create_dir(&directory.0).unwrap();
        let path = directory.0.join("state.json");
        let request: DiscoverRequest = serde_json::from_value(serde_json::json!({
            "schema_version":1,"environment":{"cloud":"us1","tenant":"00000000000000000000000000000000","view":"synthetic_view"},
            "start":"2026-01-01T00:00:00Z","end":"2026-01-01T01:00:00Z",
            "sources":[{"repo":"synthetic"}],"depth":"sources-only","max_queries":1,"max_seconds":120
        })).unwrap();
        init_resumable(
            request,
            &path,
            &directory.0.join("pack.json"),
            &directory.0.join("receipt.json"),
            Transport::Native,
        )
        .unwrap();
        assert_eq!(run_native(&path, &mut Native).unwrap().status, "complete");
        let mut saved: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        saved["discovery_algorithm"] = serde_json::json!(SHORT_LISTING_DISCOVERY_ALGORITHM);
        let state: State = serde_json::from_value(saved.clone()).unwrap();
        saved["session"]["binding_sha256"] =
            serde_json::json!(binding(&state, state.session.as_ref().unwrap()).unwrap());
        for producer in SHORT_LISTING_PRODUCERS {
            saved["producer_version"] = serde_json::json!(producer);
            assert_eq!(
                saved["session"]["attempts"][0]["dispatch_phase"],
                "job-started"
            );
            fs::write(&path, serde_json::to_vec(&saved).unwrap()).unwrap();
            let before = fs::read(&path).unwrap();
            let history = inspect_state_for_producer(&path, "0.2.0").unwrap();
            assert_eq!(history.status, "activated");
            assert!(!has_in_flight(&history));
            assert_eq!(fs::read(&path).unwrap(), before);
            assert!(require_current_producer(&history).is_err());

            for case in [
                "earlier-producer",
                "earlier-plan",
                "mcp",
                "missing-job",
                "bad-ended-time",
                "bad-capture",
            ] {
                let mut altered = saved.clone();
                match case {
                    "earlier-producer" => altered["producer_version"] = serde_json::json!("0.1.16"),
                    "earlier-plan" => {
                        altered["discovery_algorithm"] =
                            serde_json::json!(PREVIOUS_DISCOVERY_ALGORITHM)
                    }
                    "mcp" => altered["session"]["transport"] = serde_json::json!("mcp"),
                    "missing-job" => altered["session"]["attempts"][0]["job_id"] = Value::Null,
                    "bad-ended-time" => {
                        altered["session"]["attempts"][0]["dispatch_ended_at"] =
                            serde_json::json!("2025-01-01T00:00:00Z")
                    }
                    "bad-capture" => altered["session"]["capture_sha256"] = serde_json::json!({}),
                    _ => unreachable!(),
                }
                let state: State = serde_json::from_value(altered.clone()).unwrap();
                altered["session"]["binding_sha256"] =
                    serde_json::json!(binding(&state, state.session.as_ref().unwrap()).unwrap());
                fs::write(&path, serde_json::to_vec(&altered).unwrap()).unwrap();
                let before = fs::read(&path).unwrap();
                assert_eq!(
                    inspect_state_for_producer(&path, "0.2.0").unwrap_err().code,
                    "MCP_STATE_TAMPERED",
                    "{case}"
                );
                assert_eq!(fs::read(&path).unwrap(), before);
            }
        }
    }

    #[test]
    fn paused_intervals_preserve_the_exact_remaining_allowance() {
        let mut request: DiscoverRequest =
            serde_json::from_str(include_str!("../examples/mcp/discover.request.json")).unwrap();
        request.max_seconds = 120;
        let state = State {
            format: "cqlmatic-mcp-state".into(),
            schema_version: 3,
            discovery_algorithm: DISCOVERY_ALGORITHM.into(),
            producer_version: env!("CARGO_PKG_VERSION").into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            request_sha256: digest(&request),
            request,
            pack: PathBuf::new(),
            receipt: PathBuf::new(),
            status: "paused".into(),
            pack_sha256: None,
            failure: None,
            answers: BTreeMap::new(),
            activation: None,
            no_change: None,
            session: None,
        };
        let mut session = Session {
            transport: Transport::Mcp,
            inventory_owner: None,
            sparse_fieldset_fallback: false,
            binding_sha256: String::new(),
            predecessor_sha256: None,
            periods: vec![ActivePeriod {
                start: state.created_at.clone(),
                end: Some("2026-01-01T00:01:00.000000001Z".into()),
                max_seconds: None,
            }],
            attempts: vec![],
            captures: BTreeMap::new(),
            capture_sha256: BTreeMap::new(),
            pending_account_question: None,
        };
        assert_eq!(
            session.remaining(&state, "2026-02-01T00:00:00Z").unwrap(),
            Duration::from_nanos(59_999_999_999)
        );
        session.periods.push(ActivePeriod {
            start: "2026-02-01T00:00:00Z".into(),
            end: None,
            max_seconds: None,
        });
        assert_eq!(
            session.remaining(&state, "2026-02-01T00:00:59Z").unwrap(),
            Duration::from_nanos(999_999_999)
        );
        assert_eq!(
            session
                .remaining(&state, "2026-02-01T00:01:00Z")
                .unwrap_err()
                .code,
            "MCP_DEADLINE"
        );
        assert!(session.pause_clock("2026-01-31T23:59:59Z").is_err());
    }

    #[test]
    fn locked_inventory_mutations_require_matching_owner_and_handle_moved_parents_and_aliases() {
        use std::sync::atomic::AtomicU64;
        struct Directory(PathBuf);
        impl Drop for Directory {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = Directory(std::env::temp_dir().join(format!(
            "cqlmatic-locked-owner-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let owner_dir = directory.0.join("owner");
        let copy_dir = directory.0.join("copy");
        fs::create_dir(&owner_dir).unwrap();
        fs::create_dir(&copy_dir).unwrap();
        let owner_path = owner_dir.join("state.json");
        let copy_path = copy_dir.join("state.json");
        fs::write(&owner_path, b"{}").unwrap();
        fs::write(&copy_path, b"{}").unwrap();

        let request: DiscoverRequest = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "environment": {
                "cloud": "us1",
                "tenant": "00000000000000000000000000000000",
                "view": "synthetic_view"
            },
            "start": "2026-01-01T00:00:00Z",
            "end": "2026-01-01T01:00:00Z",
            "sources": [{"repo": "synthetic"}],
            "depth": "sources-only",
            "max_queries": 4,
            "max_seconds": 120
        }))
        .unwrap();
        let state_path = directory.0.join("relay.json");
        let pack_path = directory.0.join("pack.json");
        let receipt_path = directory.0.join("receipt.json");
        let owner_writer = storage::Writer::acquire(&owner_path).unwrap();
        let init = init_inventory_resumable(
            request.clone(),
            &state_path,
            &pack_path,
            &receipt_path,
            &owner_writer,
        )
        .unwrap();
        let probe_id = init.probes[0]["probe_id"].as_str().unwrap().to_owned();
        let relay_writer = storage::Writer::acquire(&state_path).unwrap();
        dispatch_inventory(&relay_writer, &owner_writer, &probe_id).unwrap();
        drop(relay_writer);
        drop(owner_writer);

        let answer_path = directory.0.join("answer.json");
        fs::write(&answer_path, br#"{"result":[{"events":10}]}"#).unwrap();
        let saved = inspect_state(&state_path).unwrap();
        let mut cancel_fields = cancellation_report_fields(&saved).unwrap();
        cancel_fields["outcome"] = json!("cancelled");
        cancel_fields["cleanup"] = json!("confirmed");
        cancel_fields["caller_assertion"] = json!("exact-host-attempt-terminal-cleanup");
        let cancel_path = directory.0.join("cancel.json");
        fs::write(&cancel_path, serde_json::to_vec(&cancel_fields).unwrap()).unwrap();

        // Wrong owner fails inside the write lock for pause, step, and settlement without changing bytes.
        let copy_writer = storage::Writer::acquire(&copy_path).unwrap();
        let relay_writer = storage::Writer::acquire(&state_path).unwrap();
        let before = fs::read(&state_path).unwrap();
        assert_eq!(
            State::pause_inventory(&relay_writer, &copy_writer)
                .unwrap_err()
                .code,
            "DISCOVERY_INVENTORY_OWNER"
        );
        assert_eq!(
            State::step_inventory(
                &relay_writer,
                &copy_writer,
                &[(probe_id.clone(), answer_path.clone())]
            )
            .unwrap_err()
            .code,
            "DISCOVERY_INVENTORY_OWNER"
        );
        assert_eq!(
            State::step_inventory(&relay_writer, &copy_writer, &[])
                .unwrap_err()
                .code,
            "DISCOVERY_INVENTORY_OWNER"
        );
        assert_eq!(
            State::settle_cancelled_inventory(&relay_writer, &copy_writer, &probe_id, &cancel_path)
                .unwrap_err()
                .code,
            "DISCOVERY_INVENTORY_OWNER"
        );
        assert_eq!(fs::read(&state_path).unwrap(), before);
        assert_eq!(
            inspect_inventory_owner_path(&saved, &copy_path)
                .unwrap_err()
                .code,
            "DISCOVERY_INVENTORY_OWNER"
        );

        // Moving the recorded owner's parent away still yields DISCOVERY_INVENTORY_OWNER (not LOCAL_IO).
        let moved_dir = directory.0.join("moved");
        fs::rename(&owner_dir, &moved_dir).unwrap();
        assert_eq!(
            State::pause_inventory(&relay_writer, &copy_writer)
                .unwrap_err()
                .code,
            "DISCOVERY_INVENTORY_OWNER"
        );
        assert_eq!(
            State::step_inventory(&relay_writer, &copy_writer, &[])
                .unwrap_err()
                .code,
            "DISCOVERY_INVENTORY_OWNER"
        );
        assert_eq!(
            inspect_inventory_owner_path(&saved, &copy_path)
                .unwrap_err()
                .code,
            "DISCOVERY_INVENTORY_OWNER"
        );
        assert_eq!(fs::read(&state_path).unwrap(), before);
        drop(relay_writer);
        drop(copy_writer);

        // Restoring the original parent restores ownership, including through a path alias.
        fs::rename(&moved_dir, &owner_dir).unwrap();
        let alias_path = {
            #[cfg(unix)]
            {
                let link = directory.0.join("owner-link");
                std::os::unix::fs::symlink(&owner_dir, &link).unwrap();
                link.join("state.json")
            }
            #[cfg(not(unix))]
            {
                owner_dir.join(".").join("state.json")
            }
        };
        assert!(inspect_inventory_owner_path(&saved, &alias_path).unwrap());
        let alias_writer = storage::Writer::acquire(&alias_path).unwrap();
        let relay_writer = storage::Writer::acquire(&state_path).unwrap();
        assert_eq!(
            State::pause_inventory(&relay_writer, &alias_writer)
                .unwrap()
                .status,
            "cancel-requested"
        );
        assert_eq!(
            State::settle_cancelled_inventory(
                &relay_writer,
                &alias_writer,
                &probe_id,
                &cancel_path
            )
            .unwrap()
            .status,
            "paused"
        );
        assert_eq!(
            resume_inventory(&relay_writer, &alias_writer, None)
                .unwrap()
                .status,
            "needs-probes"
        );
        dispatch_inventory(&relay_writer, &alias_writer, &probe_id).unwrap();
        assert_eq!(
            State::step_inventory(
                &relay_writer,
                &alias_writer,
                &[(probe_id.clone(), answer_path.clone())]
            )
            .unwrap()
            .status,
            "complete"
        );
        drop(relay_writer);
        drop(alias_writer);

        // Unowned standalone format-3 checkpoints are refused by locked inventory mutations.
        let unowned_state = directory.0.join("standalone.json");
        let unowned_pack = directory.0.join("standalone-pack.json");
        let unowned_receipt = directory.0.join("standalone-receipt.json");
        init_resumable(
            request.clone(),
            &unowned_state,
            &unowned_pack,
            &unowned_receipt,
            Transport::Mcp,
        )
        .unwrap();
        let owner_writer = storage::Writer::acquire(&owner_path).unwrap();
        let relay_writer = storage::Writer::acquire(&unowned_state).unwrap();
        let unowned_before = fs::read(&unowned_state).unwrap();
        assert_eq!(
            State::pause_inventory(&relay_writer, &owner_writer)
                .unwrap_err()
                .code,
            "DISCOVERY_INVENTORY_OWNER"
        );
        assert_eq!(
            State::step_inventory(&relay_writer, &owner_writer, &[])
                .unwrap_err()
                .code,
            "DISCOVERY_INVENTORY_OWNER"
        );
        assert_eq!(fs::read(&unowned_state).unwrap(), unowned_before);
        drop(relay_writer);

        // Format-2 legacy checkpoints step under the held lock and still refuse pause/settle.
        let legacy_state = directory.0.join("legacy.json");
        let legacy_pack = directory.0.join("legacy-pack.json");
        let legacy_receipt = directory.0.join("legacy-receipt.json");
        let legacy_init =
            super::init(request, &legacy_state, &legacy_pack, &legacy_receipt).unwrap();
        let legacy_probe = legacy_init.probes[0]["probe_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let relay_writer = storage::Writer::acquire(&legacy_state).unwrap();
        assert_eq!(
            State::pause_inventory(&relay_writer, &owner_writer)
                .unwrap_err()
                .code,
            "MCP_STATE_RESTART"
        );
        assert_eq!(
            State::settle_cancelled_inventory(
                &relay_writer,
                &owner_writer,
                &legacy_probe,
                &cancel_path
            )
            .unwrap_err()
            .code,
            "MCP_STATE_RESTART"
        );
        assert_eq!(
            State::step_inventory(&relay_writer, &owner_writer, &[(legacy_probe, answer_path)])
                .unwrap()
                .status,
            "complete"
        );
    }
}
