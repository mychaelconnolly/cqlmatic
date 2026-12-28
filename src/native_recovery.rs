//! Protected lookup, redacted cleanup status, and positively correlated settlement for
//! native API discovery attempts without a saved job ID.
use super::*;
use crate::network::DispatchPhase;

const MAX_NATIVE_SETTLEMENT_BYTES: u64 = 64 * 1024;
const MAX_LOOKUP_RECORD_BYTES: u64 = 1024 * 1024;
const POST_CORRELATION_SKEW_SECS: i64 = 15;
const CRASH_CORRELATION_WINDOW_SECS: i64 = 60;
pub(super) const OPERATOR_CLEANUP_SOURCE: &str = "operator-reported";

pub(super) const START_EXPIRED: &str = "start-expired";

pub(super) fn start_can_expire(attempt: &session::Attempt) -> bool {
    attempt.job_id.is_none()
        && matches!(
            attempt.dispatch_phase,
            Some(DispatchPhase::Reserved | DispatchPhase::StartAmbiguous)
        )
}

pub(super) fn resume_without_wait_at(
    attempt: &session::Attempt,
) -> Result<Option<time::OffsetDateTime>, Diagnostic> {
    attempt
        .dispatch_ended_at
        .as_deref()
        .map(|end| {
            // Allow for a wall clock correction between invocations.
            environment::parse_time(end)?
                .checked_add(time::Duration::minutes(10))
                .ok_or_else(tampered)
        })
        .transpose()
}

/// What an unknown start costs and the ways out of it. `can_search` says whether the run can search
/// again once the attempt is settled.
pub(super) fn unknown_start_advice(can_search: bool) -> String {
    let again = if can_search {
        " Resuming after settlement runs the unanswered search again."
    } else {
        ""
    };
    format!(
        "The unknown attempt stays charged.{again} You can also start a run with new state and receipt paths and the same --pack. A new pack path starts with an empty map. A new run repeats and pays for all earlier searches, and the unknown search may still be running."
    )
}

fn settlement_error(message: impl Into<String>) -> Diagnostic {
    Diagnostic::error("NATIVE_SETTLEMENT_EVIDENCE", message.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NativeSettlementKind {
    /// Provider evidence positively establishes that this exact attempt never started a job.
    NotStarted,
    /// Provider evidence positively correlates this exact attempt to a job ID and confirms
    /// terminal external cleanup outside CQLmatic.
    ExternalCleanup,
}

impl NativeSettlementKind {
    pub(super) fn outcome_label(self) -> &'static str {
        match self {
            Self::NotStarted => "settled-not-started",
            Self::ExternalCleanup => "settled-external-cleanup",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderCorrelationKind {
    RequestTraceId,
    ProviderJobRecord,
    ProviderAuditEntry,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCorrelation {
    pub kind: ProviderCorrelationKind,
    pub correlation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    pub observed_at: String,
    pub repository: String,
    pub query_sha256: String,
    pub start: String,
    pub end: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NativeTerminalSource {
    ProviderRejectionRecord,
    ProviderNonStartAudit,
    ExternalDeleteConfirmation,
    ProviderJobTerminalRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTerminalRecord {
    pub source: NativeTerminalSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    pub terminal_state: String,
    pub recorded_at: String,
    pub provider_record_sha256: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSettlementEvidence {
    pub schema_version: u32,
    pub request_sha256: String,
    pub attempt_index: usize,
    pub probe_id: String,
    pub repository: String,
    pub query_sha256: String,
    pub start: String,
    pub end: String,
    pub dispatched_at: String,
    pub settlement_kind: NativeSettlementKind,
    pub provider_correlation: ProviderCorrelation,
    pub terminal_record: NativeTerminalRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeSettlementRecord {
    pub(super) file: PathBuf,
    pub(super) raw_hex: String,
    pub(super) raw_sha256: String,
    pub(super) settled_at: String,
    pub(super) cleanup_source: String,
    pub(super) settlement_kind: NativeSettlementKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeLookupWindow {
    pub start: String,
    pub end: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSettlementBinding {
    pub schema_version: u32,
    pub request_sha256: String,
    pub attempt_index: usize,
    pub probe_id: String,
    pub repository: String,
    pub query_sha256: String,
    pub start: String,
    pub end: String,
    pub dispatched_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeLookupRecord {
    pub format: String,
    pub schema_version: u32,
    pub state_path: PathBuf,
    pub producer_version: String,
    pub environment: crate::contracts::EnvironmentId,
    pub repository: String,
    pub request_sha256: String,
    pub attempt_index: usize,
    pub probe_id: String,
    pub probe: Probe,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_key: Option<String>,
    pub dispatched_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_phase: Option<DispatchPhase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_ended_at: Option<String>,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<Diagnostic>,
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatched_query: Option<String>,
    pub query_sha256: String,
    pub window: NativeLookupWindow,
    pub stop_endpoint_template: String,
    pub settlement_binding: NativeSettlementBinding,
    pub instructions: Vec<String>,
}

/// Redacted summary emitted on stdout after writing a protected local lookup record.
/// Contains no tenant identifier, raw query text, or provider job ID.
#[derive(Debug, Clone, Serialize)]
pub struct NativeLookupSummary {
    pub mode: &'static str,
    pub status: String,
    pub lookup_file: PathBuf,
    pub lookup_sha256: String,
    pub attempt_index: usize,
    pub probe_id: String,
    pub repository: String,
    pub query_sha256: String,
    pub start: String,
    pub end: String,
    pub dispatched_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dispatch_phase: Option<DispatchPhase>,
    pub redacted: bool,
    pub instructions: Vec<String>,
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.trim() == value
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_summary(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

fn definite_rejection_http_status(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 405 | 413 | 415 | 422 | 429)
}

fn lookup_instructions(repository: &str, resume_unavailable: Option<&str>) -> Vec<String> {
    let final_step = match resume_unavailable {
        None => "After verified settlement pauses the checkpoint, run `cqlmatic env discover --execute --state STATE --resume` separately with valid credentials to continue within the original budgets.".into(),
        Some(reason) => format!(
            "After verified settlement closes cleanup history, resume is unavailable because {reason}; do not run `--resume` to start new searches."
        ),
    };
    vec![
        format!(
            "Locate the exact provider search or request record for repository '{repository}' using the protected lookup file's dispatch timestamp, exact query, and window. An unrelated identical query from another time or run does not match."
        ),
        "In Falcon Audit Query Activity (audit_view), if available, match dispatched_query including its comment, or query if dispatched_query is absent. Verify the initiating account and the exact window. Keep the original query_sha256 for settlement.".into(),
        "You need permission to read Next-Gen SIEM audit logs. Open the account (CID) that ran the search. A parent account sees only its own searches. For a query sent with an attempt comment, use the audit filter in the protected lookup file.".into(),
        "If the lookup contains audit_key, verify that key in the provider record. Use it as provider_correlation.correlation_id for every correlation kind. If the provider omitted it, use --resume to recover by expiry.".into(),
        "A dataspace.query event confirms receipt only. Match queryId to externalQueryId on a separate terminal record that confirms the outcome for this job. The audit log can omit API client searches. A missing entry proves nothing.".into(),
        format!(
            "If the job is still running, stop it outside CQLmatic using its confirmed provider job ID via DELETE /humio/api/v1/repositories/{repository}/queryjobs/{{job_id}}. Keep the HTTP 200 or 204 confirmation. CQLmatic never deletes an operator-guessed job ID."
        ),
        "Attach a bound NativeSettlementEvidence JSON file carrying the settlement_binding fields plus a unique provider_correlation and terminal_record via `cqlmatic env discover --execute --state STATE --settle-native FILE`.".into(),
        "A bare assertion, HTTP 404, HTTP 202 Accepted, or elapsed time cannot serve as manual settlement evidence. Without a matching record, use --resume to recover by expiry.".into(),
        final_step,
    ]
}

pub(super) fn validate_native_settlement(
    state: &State,
    session: &session::Session,
    attempt_index: usize,
    attempt: &session::Attempt,
    raw: &[u8],
    reference_now: &str,
) -> Result<NativeSettlementEvidence, Diagnostic> {
    if raw.len() as u64 > MAX_NATIVE_SETTLEMENT_BYTES {
        return Err(settlement_error(
            "Native settlement evidence exceeds the 64 KiB byte budget.",
        ));
    }
    let evidence: NativeSettlementEvidence = serde_json::from_slice(raw).map_err(|_| {
        settlement_error(
            "Invalid native settlement evidence JSON. Bare assertions and unknown fields are rejected; supply bound attempt fields, unique provider_correlation, and terminal_record.",
        )
    })?;
    let expected_probe_id = discovery::probe_id(state.request.repository(), &attempt.probe);
    let expected_query_sha = sha256_hex(attempt.probe.query.as_bytes());
    let expected_repo = state.request.repository();

    for (valid, field) in [
        (evidence.schema_version == 1, "schema_version"),
        (
            evidence
                .request_sha256
                .eq_ignore_ascii_case(&state.request_sha256),
            "request_sha256",
        ),
        (evidence.attempt_index == attempt_index, "attempt_index"),
        (evidence.probe_id == expected_probe_id, "probe_id"),
        (evidence.repository == expected_repo, "repository"),
        (
            evidence
                .query_sha256
                .eq_ignore_ascii_case(&expected_query_sha),
            "query_sha256",
        ),
        (evidence.start == attempt.probe.start, "start"),
        (evidence.end == attempt.probe.end, "end"),
        (
            evidence.dispatched_at == attempt.dispatched_at,
            "dispatched_at",
        ),
    ] {
        if !valid {
            return Err(settlement_error(format!(
                "Native settlement {field} does not match the exact pending attempt."
            )));
        }
    }

    let corr = &evidence.provider_correlation;
    if attempt
        .audit_key
        .as_ref()
        .is_some_and(|key| *key != corr.correlation_id)
    {
        return Err(settlement_error(
            "For a tagged attempt, provider_correlation.correlation_id must match the protected lookup's audit_key. Verify the key in the provider record before settling.",
        ));
    }
    for (valid, field) in [
        (
            valid_identifier(&corr.correlation_id),
            "provider_correlation.correlation_id",
        ),
        (
            corr.repository == expected_repo,
            "provider_correlation.repository",
        ),
        (
            corr.query_sha256.eq_ignore_ascii_case(&expected_query_sha),
            "provider_correlation.query_sha256",
        ),
        (
            corr.start == attempt.probe.start,
            "provider_correlation.start",
        ),
        (corr.end == attempt.probe.end, "provider_correlation.end"),
    ] {
        if !valid {
            return Err(settlement_error(format!(
                "Native settlement {field} does not positively correlate to this exact attempt."
            )));
        }
    }

    let dispatched = environment::parse_time(&attempt.dispatched_at).map_err(|_| tampered())?;
    let now = environment::parse_time(reference_now)
        .map_err(|_| settlement_error("Invalid reference timestamp."))?;
    let observed = environment::parse_time(&corr.observed_at).map_err(|_| {
        settlement_error("provider_correlation.observed_at must be a valid RFC 3339 timestamp.")
    })?;
    if observed < dispatched {
        return Err(settlement_error(
            "provider_correlation.observed_at predates attempt dispatch; stale or earlier evidence is rejected.",
        ));
    }
    if observed > now {
        return Err(settlement_error(
            "provider_correlation.observed_at cannot be in the future.",
        ));
    }
    let dispatch_upper_bound = if let Some(ended) = attempt.dispatch_ended_at.as_deref() {
        let ended = environment::parse_time(ended).map_err(|_| tampered())?;
        ended + time::Duration::seconds(POST_CORRELATION_SKEW_SECS)
    } else {
        dispatched + time::Duration::seconds(CRASH_CORRELATION_WINDOW_SECS)
    };
    if observed > dispatch_upper_bound {
        return Err(settlement_error(
            "provider_correlation.observed_at falls outside this attempt's dispatch window; an unrelated identical query is rejected.",
        ));
    }
    if let Some(next_attempt) = session.attempts.get(attempt_index + 1) {
        let next_dispatch =
            environment::parse_time(&next_attempt.dispatched_at).map_err(|_| tampered())?;
        if observed > next_dispatch {
            return Err(settlement_error(
                "provider_correlation.observed_at postdates a later attempt.",
            ));
        }
    }

    let term = &evidence.terminal_record;
    if !is_sha256_hex(&term.provider_record_sha256) {
        return Err(settlement_error(
            "terminal_record.provider_record_sha256 must be a 64-character SHA-256 hex digest.",
        ));
    }
    if !valid_summary(&term.summary) {
        return Err(settlement_error(
            "terminal_record.summary must be a non-empty bounded single-line summary without control characters.",
        ));
    }
    let recorded = environment::parse_time(&term.recorded_at).map_err(|_| {
        settlement_error("terminal_record.recorded_at must be a valid RFC 3339 timestamp.")
    })?;
    if recorded < observed {
        return Err(settlement_error(
            "terminal_record.recorded_at cannot predate provider_correlation.observed_at.",
        ));
    }
    if recorded > now {
        return Err(settlement_error(
            "terminal_record.recorded_at cannot be in the future.",
        ));
    }
    if term.http_status == Some(404) {
        return Err(settlement_error(
            "A bare HTTP 404 cannot confirm non-start or external cleanup for an unknown dispatch.",
        ));
    }
    if term.http_status == Some(202) {
        return Err(settlement_error(
            "HTTP 202 Accepted is asynchronous and does not confirm terminal cleanup.",
        ));
    }

    match evidence.settlement_kind {
        NativeSettlementKind::NotStarted => {
            if !matches!(
                corr.kind,
                ProviderCorrelationKind::RequestTraceId
                    | ProviderCorrelationKind::ProviderAuditEntry
            ) {
                return Err(settlement_error(
                    "not-started settlement requires a request-trace-id or provider-audit-entry correlation.",
                ));
            }
            if corr.job_id.is_some() || term.job_id.is_some() {
                return Err(settlement_error(
                    "not-started settlement cannot carry a provider job_id.",
                ));
            }
            match term.source {
                NativeTerminalSource::ProviderRejectionRecord => {
                    if !term.http_status.is_some_and(definite_rejection_http_status) {
                        return Err(settlement_error(
                            "provider-rejection-record requires a definite non-start HTTP rejection status (400, 401, 403, 405, 413, 415, 422, or 429; never 404).",
                        ));
                    }
                }
                NativeTerminalSource::ProviderNonStartAudit => {
                    if let Some(status) = term.http_status
                        && !definite_rejection_http_status(status)
                    {
                        return Err(settlement_error(
                            "provider-non-start-audit http_status must be omitted or a definite non-start HTTP rejection status.",
                        ));
                    }
                }
                _ => {
                    return Err(settlement_error(
                        "not-started settlement requires terminal_record.source to be provider-rejection-record or provider-non-start-audit.",
                    ));
                }
            }
            if !matches!(
                term.terminal_state.as_str(),
                "rejected" | "not-started" | "not-created"
            ) {
                return Err(settlement_error(
                    "not-started terminal_state must be rejected, not-started, or not-created.",
                ));
            }
        }
        NativeSettlementKind::ExternalCleanup => {
            let Some(corr_job) = corr.job_id.as_deref() else {
                return Err(settlement_error(
                    "external-cleanup settlement requires provider_correlation.job_id.",
                ));
            };
            if !valid_identifier(corr_job) {
                return Err(settlement_error(
                    "provider_correlation.job_id must be a bounded non-whitespace identifier.",
                ));
            }
            let Some(term_job) = term.job_id.as_deref() else {
                return Err(settlement_error(
                    "external-cleanup settlement requires terminal_record.job_id matching provider_correlation.job_id.",
                ));
            };
            if term_job != corr_job {
                return Err(settlement_error(
                    "terminal_record.job_id does not match provider_correlation.job_id; evidence for a different job is rejected.",
                ));
            }
            match term.source {
                NativeTerminalSource::ExternalDeleteConfirmation => {
                    if !matches!(term.http_status, Some(200 | 204)) {
                        return Err(settlement_error(
                            "external-delete-confirmation requires HTTP 200 or 204 (bare 404 and 202 are rejected).",
                        ));
                    }
                    if !matches!(
                        term.terminal_state.as_str(),
                        "deleted" | "stopped" | "cancelled"
                    ) {
                        return Err(settlement_error(
                            "external-delete-confirmation terminal_state must be deleted, stopped, or cancelled.",
                        ));
                    }
                }
                NativeTerminalSource::ProviderJobTerminalRecord => {
                    if term.http_status.is_some_and(|s| s != 200) {
                        return Err(settlement_error(
                            "provider-job-terminal-record http_status must be omitted or 200.",
                        ));
                    }
                    if !matches!(
                        term.terminal_state.as_str(),
                        "stopped" | "cancelled" | "completed" | "failed" | "terminated"
                    ) {
                        return Err(settlement_error(
                            "provider-job-terminal-record terminal_state must be stopped, cancelled, completed, failed, or terminated; elapsed-time expiry is rejected.",
                        ));
                    }
                }
                _ => {
                    return Err(settlement_error(
                        "external-cleanup settlement requires terminal_record.source to be external-delete-confirmation or provider-job-terminal-record.",
                    ));
                }
            }
        }
    }

    let raw_sha256 = sha256_hex(raw);
    for (other_index, other) in session.attempts.iter().enumerate() {
        if other_index == attempt_index {
            continue;
        }
        if let Some(corr_job) = corr.job_id.as_deref()
            && (other.job_id.as_deref() == Some(corr_job)
                || other.receipt.as_ref().and_then(|r| r.job_id.as_deref()) == Some(corr_job))
        {
            return Err(settlement_error(
                "provider_correlation.job_id already belongs to another attempt in this checkpoint.",
            ));
        }
        if let Some(other_settlement) = &other.native_settlement {
            if other_settlement.raw_sha256 == raw_sha256 {
                return Err(settlement_error(
                    "Settlement evidence bytes were already used by another attempt.",
                ));
            }
            let other_raw = capture_bytes(&other_settlement.raw_hex, &other_settlement.raw_sha256)?;
            let other_evidence: NativeSettlementEvidence =
                serde_json::from_slice(&other_raw).map_err(|_| tampered())?;
            if other_evidence.provider_correlation.correlation_id == corr.correlation_id {
                return Err(settlement_error(
                    "provider_correlation.correlation_id was already used by another attempt.",
                ));
            }
            if corr.job_id.is_some() && other_evidence.provider_correlation.job_id == corr.job_id {
                return Err(settlement_error(
                    "provider_correlation.job_id was already settled for another attempt.",
                ));
            }
            if other_evidence
                .terminal_record
                .provider_record_sha256
                .eq_ignore_ascii_case(&term.provider_record_sha256)
            {
                return Err(settlement_error(
                    "terminal_record.provider_record_sha256 was already used by another attempt.",
                ));
            }
        }
    }
    if let Some(corr_job) = corr.job_id.as_deref()
        && session
            .captures
            .values()
            .any(|capture| capture.receipt.job_id.as_deref() == Some(corr_job))
    {
        return Err(settlement_error(
            "provider_correlation.job_id already belongs to an accepted capture in this checkpoint.",
        ));
    }

    Ok(evidence)
}

pub(super) fn has_unknown_job_in_flight(state: &State) -> bool {
    state.session.as_ref().is_some_and(|session| {
        session.transport == session::Transport::Native
            && session.attempts.iter().any(|attempt| {
                session::attempt_uncertain(session::Transport::Native, attempt)
                    && attempt.job_id.is_none()
            })
    })
}

fn require_native_session(state: &State) -> Result<&session::Session, Diagnostic> {
    let session = state.session.as_ref().ok_or_else(|| {
        Diagnostic::error(
            "MCP_STATE_RESTART",
            "This run has no resumable checkpoint; one-shot receipts and legacy runs are not resumable.",
        )
    })?;
    if session.transport != session::Transport::Native {
        return Err(Diagnostic::error(
            "DISCOVERY_TRANSPORT",
            "Native lookup, cleanup status, and native settlement require a native --execute --state checkpoint.",
        ));
    }
    Ok(session)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompletionBranch {
    PackActivated,
    ScoutOnlyNoChange,
    AllSkippedNoChange,
}

impl CompletionBranch {
    fn from_state(state: &State) -> Result<Option<Self>, Diagnostic> {
        if state.status != "activated" {
            return Ok(None);
        }
        match (&state.activation, &state.no_change) {
            (Some(_), None) => Ok(Some(Self::PackActivated)),
            (None, Some(_)) if state.request.scout_only => Ok(Some(Self::ScoutOnlyNoChange)),
            (None, Some(_)) => Ok(Some(Self::AllSkippedNoChange)),
            _ => Err(tampered()),
        }
    }

    fn outcome_label(self) -> &'static str {
        match self {
            Self::PackActivated => "pack-activated",
            Self::ScoutOnlyNoChange => "scout-only-no-change",
            Self::AllSkippedNoChange => "all-skipped-no-change",
        }
    }

    fn active_pack_updated(self) -> bool {
        matches!(self, Self::PackActivated)
    }
}

fn native_captures_complete(state: &State, resumable_by_this_build: bool) -> bool {
    if !resumable_by_this_build
        || !matches!(
            state.status.as_str(),
            "paused" | "needs-probes" | "cleanup-pending" | "cancel-requested"
        )
    {
        return false;
    }
    let (candidate, report) = session::replay_native(state);
    candidate.is_some() || (state.request.scout_only && report.status == "complete")
}

fn resume_unavailable_reason(
    state: &State,
    session: &session::Session,
    resumable_by_this_build: bool,
    expired: bool,
    captures_complete: bool,
    predecessor_error_code: Option<&str>,
) -> Option<&'static str> {
    if !resumable_by_this_build {
        return Some("this checkpoint is read-only in this build");
    }
    if state.status == "failed" {
        return Some("the run already reached terminal failure");
    }
    if let Some(code) = predecessor_error_code {
        return Some(if code == "MCP_ACTIVATION_CONFLICT" {
            "the starting pack changed (`MCP_ACTIVATION_CONFLICT`)"
        } else {
            "the starting pack could not be verified"
        });
    }
    if captures_complete {
        return None;
    }
    if expired {
        return Some("the original active-time budget has expired");
    }
    if session.attempts_len() >= state.request.max_queries as usize {
        return Some("the discovery attempt budget is exhausted");
    }
    None
}

/// Read-only redacted cleanup status for a native `--execute --state` checkpoint.
/// Routine output omits tenant identifiers, raw queries, and raw provider job/correlation IDs.
pub fn native_cleanup_status(path: &Path) -> Result<Value, Diagnostic> {
    let state = inspect_state(path)?;
    let session = require_native_session(&state)?;
    native_cleanup_status_for(&state, session)
}

/// Complete the report of a saved native command that ends with exit code 2 with what its checkpoint
/// holds. Fields the report already has stay. Reading takes no lock and changes nothing, and without
/// a readable checkpoint the report stays as it is.
pub fn native_failure_report(path: &Path, mut report: Value) -> Value {
    let busy = report["diagnostics"][0]["code"] == "PACK_BUSY";
    if let Ok(state) = inspect_state(path)
        && let Ok(session) = require_native_session(&state)
        && let Ok(mut status) = native_cleanup_status_for(&state, session)
        && let Some(fields) = report.as_object_mut()
    {
        if busy {
            // The process that holds the checkpoint is doing what the saved state would ask for.
            status["next_action"] = json!(
                "Another command is using this checkpoint. Wait until it ends, or press Ctrl-C in its terminal. Then repeat this command."
            );
        }
        fields
            .entry("answered")
            .or_insert_with(|| json!(state.answers.len() + session.captures.len()));
        fields
            .entry("max_queries")
            .or_insert_with(|| status["max_queries"].take());
        // With an activation intent, a missing or unreadable target cannot confirm no update.
        if state.activation.is_none() || status["active_pack_updated"] == true {
            fields
                .entry("active_pack_updated")
                .or_insert_with(|| status["active_pack_updated"].take());
        }
        fields.insert(
            "checkpoint".into(),
            json!({
                "status": status["status"].take(),
                "in_flight": status["in_flight"].take(),
                "cleanup_summary": status["cleanup_summary"].take(),
                "next_action": status["next_action"].take(),
            }),
        );
    }
    report
}

fn native_cleanup_status_for(
    state: &State,
    session: &session::Session,
) -> Result<Value, Diagnostic> {
    let now = session::clock(state);
    let clock_at = session.native_clock_at(&now)?;
    let repo = state.request.repository();

    let mut automatic_cleanup_available = 0usize;
    let mut manual_settlement_required = 0usize;
    let mut start_expiry_available = 0usize;
    let mut expired_starts = 0usize;
    let mut api_confirmed_cleanups = 0usize;
    let mut definite_non_starts = 0usize;
    let mut operator_settled_non_starts = 0usize;
    let mut operator_settled_external_cleanups = 0usize;
    let mut pending_attempts = Vec::new();
    let mut settled_attempts = Vec::new();

    let resumable_by_this_build = require_current_producer(state).is_ok();
    for (index, attempt) in session.attempts.iter().enumerate() {
        let probe_id = discovery::probe_id(repo, &attempt.probe);
        let query_sha256 = sha256_hex(attempt.probe.query.as_bytes());
        let uncertain = session::attempt_uncertain(session::Transport::Native, attempt);
        if uncertain {
            let can_expire = resumable_by_this_build && start_can_expire(attempt);
            let skip_wait_at = if can_expire {
                resume_without_wait_at(attempt)?
            } else {
                None
            };
            let cleanup_state = if attempt.job_id.is_some() {
                automatic_cleanup_available += 1;
                "automatic-stop-available"
            } else if can_expire {
                start_expiry_available += 1;
                "start-expiry-available"
            } else {
                manual_settlement_required += 1;
                "unknown-dispatch-lookup-required"
            };
            pending_attempts.push(json!({
                "attempt_index": index,
                "probe_id": probe_id,
                "probe_kind": attempt.probe.kind,
                "dispatched_at": attempt.dispatched_at,
                "dispatch_phase": attempt.dispatch_phase,
                "dispatch_ended_at": attempt.dispatch_ended_at,
                "resume_without_wait_at": skip_wait_at.map(discovery::stamp),
                "outcome": attempt.outcome,
                "known_job": attempt.job_id.is_some(),
                "cleanup_state": cleanup_state,
                "cleanup": attempt.cleanup,
                "repository": repo,
                "query_sha256": query_sha256,
                "start": attempt.probe.start,
                "end": attempt.probe.end,
                "diagnostic_code": attempt.receipt.as_ref().and_then(|r| r.diagnostic.as_ref()).map(|d| d.code.as_str()),
            }));
        } else if attempt.outcome == START_EXPIRED {
            expired_starts += 1;
            settled_attempts.push(json!({
                "attempt_index": index,
                "probe_id": probe_id,
                "dispatched_at": attempt.dispatched_at,
                "dispatch_phase": attempt.dispatch_phase,
                "outcome": attempt.outcome,
                "cleanup_source": "start-expiry",
            }));
        } else if session::native_cleanup_confirmed(attempt) {
            api_confirmed_cleanups += 1;
        } else if let Some(record) = &attempt.native_settlement {
            match record.settlement_kind {
                NativeSettlementKind::NotStarted => operator_settled_non_starts += 1,
                NativeSettlementKind::ExternalCleanup => operator_settled_external_cleanups += 1,
            }
            settled_attempts.push(json!({
                "attempt_index": index,
                "probe_id": probe_id,
                "dispatched_at": attempt.dispatched_at,
                "dispatch_phase": attempt.dispatch_phase,
                "outcome": attempt.outcome,
                "cleanup_source": record.cleanup_source,
                "settlement_kind": record.settlement_kind,
                "settled_at": record.settled_at,
                "evidence_sha256": record.raw_sha256,
            }));
        } else if attempt.outcome == "failed" {
            definite_non_starts += 1;
        }
    }

    let pending_total =
        automatic_cleanup_available + start_expiry_available + manual_settlement_required;
    let expired = session::time_limit_passed(state, clock_at);
    let completion_branch = CompletionBranch::from_state(state)?;
    let completion_outcome = completion_branch.map(CompletionBranch::outcome_label);
    let active_pack_updated = match completion_branch {
        Some(branch) => branch.active_pack_updated(),
        None => visible_target(state),
    };
    let captures_complete = native_captures_complete(state, resumable_by_this_build);
    let predecessor_error = if completion_branch.is_none() {
        session::ensure_predecessor(state).err()
    } else {
        None
    };
    let resume_unavailable = resume_unavailable_reason(
        state,
        session,
        resumable_by_this_build,
        expired,
        captures_complete,
        predecessor_error.as_ref().map(|d| d.code.as_str()),
    );

    let next_action = if !resumable_by_this_build {
        let readonly_prefix = if state.producer_version != env!("CARGO_PKG_VERSION") {
            format!(
                "Checkpoint was written by CQLmatic {} and is read-only in this build ({}).",
                state.producer_version,
                env!("CARGO_PKG_VERSION")
            )
        } else {
            format!(
                "Checkpoint uses an earlier discovery plan ({}) and is read-only in this build ({}).",
                state.discovery_algorithm,
                env!("CARGO_PKG_VERSION")
            )
        };
        match completion_branch {
            Some(CompletionBranch::PackActivated) => format!(
                "{readonly_prefix} Native discovery completed and activated its output pack. Preserve the checkpoint and use its producing release for lifecycle actions."
            ),
            Some(CompletionBranch::ScoutOnlyNoChange) => format!(
                "{readonly_prefix} Native scout-only census completed with no active pack change; no output pack was created or activated (legacy status remains \"activated\" for completed checkpoints). Preserve the checkpoint; submit compatible scout evidence with inventory action `import-native-scout` or use its producing release for lifecycle actions."
            ),
            Some(CompletionBranch::AllSkippedNoChange) => format!(
                "{readonly_prefix} Native skip-conflicts census completed with no active pack change: all census sources conflicted with narrower retained selector restrictions, the predecessor pack was left unchanged, and the census receipt was retained (legacy status remains \"activated\" for completed checkpoints). Preserve the checkpoint and use its producing release for lifecycle actions."
            ),
            None if ended_all_quiet(state) => {
                format!("{readonly_prefix} {}", native_proof::ALL_QUIET_IMPORT)
            }
            None => format!(
                "{readonly_prefix} Preserve the checkpoint and use its producing release for lifecycle actions."
            ),
        }
    } else if start_expiry_available > 0 {
        let mut action = "A search start has no saved job ID. Run `--resume` to record expiry. Resume waits two minutes unless the saved end of the start was at least ten minutes ago. The attempt stays charged.".to_owned();
        if let Some(reason) = resume_unavailable {
            action.push_str(&format!(
                " No new searches can start afterward because {reason}."
            ));
        } else {
            action.push_str(" Discovery then continues with the saved answers.");
        }
        action
    } else if manual_settlement_required > 0 {
        let advice = unknown_start_advice(resume_unavailable.is_none());
        if automatic_cleanup_available > 0 {
            format!(
                "Run `--resume` with valid credentials to stop saved job IDs. If deletion is still pending, repeat `--resume` later. For starts without a job ID, use `--write-lookup PATH` to correlate the exact attempt and `--settle-native FILE` to attach terminal evidence. {advice}"
            )
        } else if let Some(reason) = resume_unavailable {
            format!(
                "No job ID was saved. Export a protected lookup record with `--write-lookup PATH`, correlate and stop the exact provider job if it started, and attach bound terminal evidence with `--settle-native FILE`. Resume is unavailable afterward because {reason}. {advice}"
            )
        } else {
            format!(
                "No job ID was saved. Export a protected lookup record with `--write-lookup PATH`, correlate and stop the exact provider job if it started, and attach bound terminal evidence with `--settle-native FILE`. Then run `--resume` separately with valid credentials to continue with the accepted answers. {advice}"
            )
        }
    } else if automatic_cleanup_available > 0 {
        if session.attempts.iter().any(|attempt| {
            attempt
                .answer_received_at
                .as_deref()
                .is_some_and(|received| session.remaining(state, received).is_ok())
        }) {
            "Run `cqlmatic env discover --execute --state STATE --resume` with valid credentials to stop saved API job IDs. Confirming deletion can recover the answer already saved for that search. If deletion is still pending, repeat `--resume` later.".into()
        } else if let Some(reason) = resume_unavailable {
            format!(
                "Run `cqlmatic env discover --execute --state STATE --resume` with valid credentials to stop saved API job IDs. If deletion is still pending, repeat `--resume` later. No new searches can start afterward because {reason}."
            )
        } else {
            "Run `cqlmatic env discover --execute --state STATE --resume` with valid credentials to stop saved API job IDs before continuing. If deletion is still pending, repeat `--resume` later.".into()
        }
    } else if let Some(branch) = completion_branch {
        match branch {
            CompletionBranch::PackActivated => {
                "Native discovery completed and activated its output pack.".into()
            }
            CompletionBranch::ScoutOnlyNoChange => {
                "Native scout-only census completed with no active pack change; no output pack was created or activated (legacy status remains \"activated\" for completed checkpoints; inspect `completion_outcome` and `active_pack_updated`). Submit this checkpoint with inventory action `import-native-scout` (`proof_file`).".into()
            }
            CompletionBranch::AllSkippedNoChange => {
                "Native skip-conflicts census completed with no active pack change: all census sources conflicted with narrower retained selector restrictions, the predecessor pack was left unchanged, and the census receipt was retained (legacy status remains \"activated\" for completed checkpoints; inspect `completion_outcome` and `active_pack_updated`).".into()
            }
        }
    } else if state.status == "paused" {
        if let Some(reason) = resume_unavailable {
            format!(
                "All attempts are settled and the run is paused, but resume is unavailable because {reason}; no new searches will start."
            )
        } else if captures_complete {
            if state.request.scout_only {
                "All attempts are settled and the scout census capture is already complete. Run `cqlmatic env discover --execute --state STATE --resume` with valid credentials to finalize the scout checkpoint locally with no new searches and no pack activation.".into()
            } else {
                "All attempts are settled and all required captures are already complete. Run `cqlmatic env discover --execute --state STATE --resume` with valid credentials to finalize activation locally with no new searches.".into()
            }
        } else {
            "All attempts are settled and the run is paused. Run `cqlmatic env discover --execute --state STATE --resume` with valid credentials to continue within the original budgets.".into()
        }
    } else if state.status == "activation-blocked" {
        if predecessor_error.is_some() || inspect_activation_artifacts(state).is_err() {
            "Native discovery activation is blocked by a pack or receipt conflict; investigate the pack and receipt paths before retrying without `--resume`.".into()
        } else if state.request.scout_only {
            "Native scout-only completion is blocked (for example by a busy pack or receipt lock); no output pack was created or activated. Once the lock clears, retry `cqlmatic env discover --execute --state STATE` without `--resume` to finish writing the scout receipt.".into()
        } else {
            "Native discovery activation is blocked (for example by a busy pack or receipt lock); the active pack has not been updated. Once the lock clears, retry `cqlmatic env discover --execute --state STATE` without `--resume` to finish activation from saved captures.".into()
        }
    } else if state.status == "activating" {
        if pending_activation_conflict(state).is_some() {
            "Native discovery activation was interrupted and detected a pack or receipt conflict (`MCP_ACTIVATION_CONFLICT`); investigate the pack and receipt before retrying without `--resume`.".into()
        } else if state.no_change.is_some() {
            if state.request.scout_only {
                "Native scout-only completion was interrupted before finalizing its receipt and checkpoint; no output pack was created or activated. Retry `cqlmatic env discover --execute --state STATE` without `--resume` to finalize the scout receipt.".into()
            } else {
                "Native skip-conflicts census completion was interrupted before finalizing its receipt and checkpoint; the active pack was not changed. Retry `cqlmatic env discover --execute --state STATE` without `--resume` to finalize the no-change receipt.".into()
            }
        } else if active_pack_updated {
            "Native discovery activation was interrupted after the target pack became visible on disk. Retry `cqlmatic env discover --execute --state STATE` without `--resume` to confirm durability and finalize the receipt.".into()
        } else {
            "Native discovery activation was interrupted before the target pack was committed. Retry `cqlmatic env discover --execute --state STATE` without `--resume` to finish activation from the frozen intent.".into()
        }
    } else if ended_all_quiet(state) {
        native_proof::ALL_QUIET_IMPORT.into()
    } else if state.status == "failed" {
        "Native discovery reached a terminal failure with no unresolved remote jobs. A new run needs new state and receipt paths.".into()
    } else if let Some(reason) = resume_unavailable {
        format!(
            "No remote attempts are pending, and discovery cannot start new searches because {reason}."
        )
    } else if captures_complete {
        "All required captures are already saved. Run `cqlmatic env discover --execute --state STATE` to finalize without starting new searches.".into()
    } else {
        "Run `cqlmatic env discover --execute --state STATE` with valid credentials to continue native discovery.".into()
    };

    Ok(json!({
        "mode": "native",
        "status": state.status,
        "completion_outcome": completion_outcome,
        "active_pack_updated": active_pack_updated,
        "producer_version": state.producer_version,
        "resumable_by_this_build": resumable_by_this_build,
        "in_flight": session::has_in_flight(state),
        "attempts": session.attempts_len(),
        "max_queries": state.request.max_queries,
        "active_milliseconds": session.active_millis(clock_at)?,
        "max_seconds": state.request.max_seconds,
        "time_limit_passed": expired,
        "request_sha256": state.request_sha256,
        "redacted": true,
        "cleanup_summary": {
            "pending_total": pending_total,
            "automatic_cleanup_available": automatic_cleanup_available,
            "manual_settlement_required": manual_settlement_required,
            "start_expiry_available": start_expiry_available,
            "expired_starts": expired_starts,
            "api_confirmed_cleanups": api_confirmed_cleanups,
            "definite_non_starts": definite_non_starts,
            "operator_settled_non_starts": operator_settled_non_starts,
            "operator_settled_external_cleanups": operator_settled_external_cleanups,
        },
        "pending_attempts": pending_attempts,
        "settled_attempts": settled_attempts,
        "next_action": next_action,
    }))
}

/// Write a protected (`0600` on Unix) local lookup record for the oldest pending native attempt
/// with no saved job ID, and return a redacted summary safe for stdout.
pub fn write_native_lookup(
    state_path: &Path,
    out_path: &Path,
) -> Result<NativeLookupSummary, Diagnostic> {
    let state = inspect_state(state_path)?;
    let session = require_native_session(&state)?;
    let canonical_state = path_identity(state_path)?;
    distinct_paths(&[&canonical_state, &state.pack, &state.receipt, out_path])?;
    let canonical_out = path_identity(out_path)?;

    let (attempt_index, attempt) = session
        .attempts
        .iter()
        .enumerate()
        .find(|(_, attempt)| {
            session::attempt_uncertain(session::Transport::Native, attempt)
                && attempt.job_id.is_none()
        })
        .ok_or_else(|| {
            if session::has_in_flight(&state) {
                Diagnostic::error(
                    "DISCOVERY_PHASE",
                    "Pending native attempt already has a saved API job ID; use automatic cleanup via `cqlmatic env discover --execute --state STATE --resume`.",
                )
            } else {
                Diagnostic::error(
                    "DISCOVERY_PHASE",
                    "No pending native attempt with a missing job ID needs a local lookup record.",
                )
            }
        })?;

    if canonical_out.exists() {
        return Err(Diagnostic::error(
            "CLI_INPUT",
            "Lookup output file already exists; choose a new protected local path.",
        ));
    }
    let writer = storage::Writer::acquire(&canonical_out)?;
    if canonical_out.exists() {
        return Err(Diagnostic::error(
            "CLI_INPUT",
            "Lookup output file already exists; choose a new protected local path.",
        ));
    }

    let repository = state.request.repository().to_owned();
    let probe_id = discovery::probe_id(&repository, &attempt.probe);
    let query_sha256 = sha256_hex(attempt.probe.query.as_bytes());
    let now = session::clock(&state);
    let resumable_by_this_build = require_current_producer(&state).is_ok();
    let expired = session::time_limit_passed(&state, session.native_clock_at(&now)?);
    let predecessor_error = session::ensure_predecessor(&state).err();
    let resume_unavailable = resume_unavailable_reason(
        &state,
        session,
        resumable_by_this_build,
        expired,
        false,
        predecessor_error.as_ref().map(|d| d.code.as_str()),
    );
    let instructions = lookup_instructions(&repository, resume_unavailable);
    let tagged_key = attempt
        .audit_query_prefix
        .then(|| attempt.audit_key.as_deref().ok_or_else(tampered))
        .transpose()?;
    let mut protected_instructions = instructions.clone();
    if let Some(key) = tagged_key {
        protected_instructions.push(format!(
            r"To locate this tagged attempt, search audit_view around the dispatch time with `query.queryString=/^\/\/ cqlmatic-attempt {key}\n/`."
        ));
    }

    let record = NativeLookupRecord {
        format: "cqlmatic-native-lookup".into(),
        schema_version: 1,
        state_path: canonical_state,
        producer_version: state.producer_version.clone(),
        environment: state.request.environment.clone(),
        repository: repository.clone(),
        request_sha256: state.request_sha256.clone(),
        attempt_index,
        probe_id: probe_id.clone(),
        probe: attempt.probe.clone(),
        audit_key: attempt.audit_key.clone(),
        dispatched_at: attempt.dispatched_at.clone(),
        dispatch_phase: attempt.dispatch_phase,
        dispatch_ended_at: attempt.dispatch_ended_at.clone(),
        outcome: attempt.outcome.clone(),
        diagnostic: attempt.receipt.as_ref().and_then(|r| r.diagnostic.clone()),
        query: attempt.probe.query.clone(),
        dispatched_query: tagged_key
            .map(|key| crate::network::audit_query(&attempt.probe.query, key))
            .transpose()?,
        query_sha256: query_sha256.clone(),
        window: NativeLookupWindow {
            start: attempt.probe.start.clone(),
            end: attempt.probe.end.clone(),
        },
        stop_endpoint_template: format!(
            "/humio/api/v1/repositories/{repository}/queryjobs/{{job_id}}"
        ),
        settlement_binding: NativeSettlementBinding {
            schema_version: 1,
            request_sha256: state.request_sha256.clone(),
            attempt_index,
            probe_id: probe_id.clone(),
            repository: repository.clone(),
            query_sha256: query_sha256.clone(),
            start: attempt.probe.start.clone(),
            end: attempt.probe.end.clone(),
            dispatched_at: attempt.dispatched_at.clone(),
        },
        instructions: protected_instructions,
    };

    let bytes = serde_json::to_vec_pretty(&record)
        .map_err(|_| Diagnostic::error("LOCAL_IO", "Cannot serialize native lookup record."))?;
    writer.create_new_bytes(&bytes, MAX_LOOKUP_RECORD_BYTES)?;
    #[cfg(unix)]
    let _ = writer.unlink_lock();
    let mut disk_bytes = Vec::with_capacity(bytes.len() + 1);
    disk_bytes.extend_from_slice(&bytes);
    disk_bytes.push(b'\n');
    let lookup_sha256 = sha256_hex(&disk_bytes);

    Ok(NativeLookupSummary {
        mode: "native",
        status: state.status.clone(),
        lookup_file: canonical_out,
        lookup_sha256,
        attempt_index,
        probe_id,
        repository,
        query_sha256,
        start: attempt.probe.start.clone(),
        end: attempt.probe.end.clone(),
        dispatched_at: attempt.dispatched_at.clone(),
        dispatch_phase: attempt.dispatch_phase,
        redacted: true,
        instructions,
    })
}

/// Settle a pending native attempt that has no saved API job ID using positively correlated
/// provider evidence of definite non-start or completed external cleanup.
/// Writes once and pauses when all in-flight attempts are settled; never starts or stops a job,
/// never imports rows, and keeps operator-reported cleanup distinct from API-confirmed cleanup.
pub fn settle_native(state_path: &Path, evidence_file: &Path) -> Result<StepOutput, Diagnostic> {
    let writer = storage::Writer::acquire(state_path)?;
    let mut state = read_state(state_path)?;
    if matches!(state.status.as_str(), "activated" | "activating") {
        return Err(Diagnostic::error(
            "DISCOVERY_PHASE",
            "Native settlement cannot modify an activated discovery or an activation in progress.",
        ));
    }
    session::close_native_idle_period(&mut state)?;
    let now = session::clock(&state);
    let session = require_native_session(&state)?;
    let raw = storage::read_text(evidence_file, MAX_NATIVE_SETTLEMENT_BYTES)?;
    let parsed_preview: NativeSettlementEvidence = serde_json::from_slice(&raw).map_err(|_| {
        settlement_error(
            "Invalid native settlement evidence JSON. Bare assertions and unknown fields are rejected; supply bound attempt fields, unique provider_correlation, and terminal_record.",
        )
    })?;
    let attempt_index = parsed_preview.attempt_index;
    let attempt = session.attempts.get(attempt_index).ok_or_else(|| {
        Diagnostic::error(
            "DISCOVERY_PHASE",
            "Native settlement attempt_index does not exist in this checkpoint.",
        )
    })?;
    if !session::attempt_uncertain(session::Transport::Native, attempt) {
        return Err(Diagnostic::error(
            "DISCOVERY_PHASE",
            "That native attempt is already settled and cannot be settled again.",
        ));
    }
    if attempt.job_id.is_some() {
        return Err(Diagnostic::error(
            "DISCOVERY_PHASE",
            "That native attempt has a saved API job ID; automatic cleanup via `--execute --state STATE --resume` is required instead of manual settlement.",
        ));
    }
    if attempt.terminal.is_some()
        || matches!(
            attempt.dispatch_phase,
            Some(DispatchPhase::PrePostFailed | DispatchPhase::StartRejected)
        )
    {
        return Err(Diagnostic::error(
            "DISCOVERY_PHASE",
            "That native attempt is not eligible for unknown-dispatch manual settlement.",
        ));
    }

    let evidence = validate_native_settlement(&state, session, attempt_index, attempt, &raw, &now)?;
    let file_identity = path_identity(evidence_file)?;
    let record = NativeSettlementRecord {
        file: file_identity,
        raw_hex: raw_hex(&raw),
        raw_sha256: sha256_hex(&raw),
        settled_at: now.clone(),
        cleanup_source: OPERATOR_CLEANUP_SOURCE.into(),
        settlement_kind: evidence.settlement_kind,
    };

    let session = state.session.as_mut().expect("native session checked");
    let attempt = &mut session.attempts[attempt_index];
    attempt.no_start_confirmed = false;
    attempt.outcome = evidence.settlement_kind.outcome_label().into();
    attempt.native_settlement = Some(record);

    if state.status != "failed" {
        state.status = if session::has_in_flight(&state) {
            "cleanup-pending"
        } else {
            "paused"
        }
        .into();
    }
    store(&writer, &state)?;
    if state.status == "failed" {
        return advance(&writer, &mut state);
    }
    session::current_output(&state)
}
