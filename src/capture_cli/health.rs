//! Opt-in, read-only guard accounting from an explicit `cqlmatic-guard-events-v1` event source.
//!
//! Reads a caller-selected JSON or JSONL file within fixed byte, line, and call limits, matches
//! search tool calls against explicit guard and capture outcomes by `(client, session_id, call_id)`
//! with canonical search-argument SHA-256 consistency checks, and emits aggregate counts only.
//! Raw queries, arguments, transcripts, session IDs, and call IDs are never retained or emitted.
use super::{CaptureArgs, Client, MAX_HOOK_NOTE_BYTES, MAX_TALLY_BYTES, captures_directory};
use crate::inventory_cli::default_inventory::Selected;
use clap::ValueEnum;
use cqlmatic::{contracts::Diagnostic, setup::SEARCH_TOOL, sha256_hex, storage};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::Path,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const EVENT_FORMAT: &str = "cqlmatic-guard-events-v1";
const REPORT_FORMAT: &str = "cqlmatic-guard-health-v1";
const MAX_EVENT_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 256 * 1024;
const MAX_EVENT_RECORDS: usize = 50_000;
const MAX_TRACKED_CALLS: usize = 25_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuardEventClient {
    ClaudeCode,
    Codex,
    PassThrough,
}

impl GuardEventClient {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "claude-code" => Some(Self::ClaudeCode),
            "codex" => Some(Self::Codex),
            "pass-through" => Some(Self::PassThrough),
            _ => None,
        }
    }

    fn from_capture_client(client: Client) -> Option<Self> {
        match client {
            Client::ClaudeCode => Some(Self::ClaudeCode),
            Client::Codex => Some(Self::Codex),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookScope {
    GuardOnly,
    PairedHooks,
    PassThrough,
    Mixed,
    #[default]
    Unknown,
}

impl HookScope {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "guard-only" => Some(Self::GuardOnly),
            "paired-hooks" => Some(Self::PairedHooks),
            "pass-through" => Some(Self::PassThrough),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::GuardOnly => "guard-only",
            Self::PairedHooks => "paired-hooks",
            Self::PassThrough => "pass-through",
            Self::Mixed => "mixed",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoverageStatus {
    Complete,
    Partial,
    Indeterminate,
}

impl CoverageStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Indeterminate => "indeterminate",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct GuardHealthReport {
    pub schema_version: u32,
    pub format: &'static str,
    pub read_only: bool,
    pub source: GuardSourceSummary,
    pub period: GuardPeriodSummary,
    pub coverage: GuardCoverageSummary,
    pub counts: GuardCounts,
    pub capture: GuardCaptureSummary,
    pub unknowns: GuardUnknowns,
    pub ignored: GuardIgnoredCounts,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct GuardSourceSummary {
    pub path: String,
    pub input_format: &'static str,
    pub client_filter: Option<GuardEventClient>,
    pub server_filter: Option<String>,
    pub hook_scope: HookScope,
    pub bytes_read: u64,
    pub records_read: u64,
    pub log_rotated: bool,
    pub log_incomplete: bool,
    pub bounded_truncation: bool,
    pub truncated_trailing_line: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct GuardPeriodSummary {
    pub declared_start: Option<String>,
    pub declared_end: Option<String>,
    pub observed_start: Option<String>,
    pub observed_end: Option<String>,
    pub events_without_timestamp: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct GuardCoverageSummary {
    pub status: CoverageStatus,
    pub can_determine_all_missed_checks: bool,
    pub silent_pass_observable: bool,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct GuardCounts {
    pub executed_calls: u64,
    pub blocked_calls: u64,
    pub explicit_guard_timeouts: u64,
    pub explicit_guard_other_failures: GuardOtherFailures,
    pub explicit_guard_outcomes: GuardExplicitOutcomes,
    pub executed_with_explicit_outcome: u64,
    pub unobserved_executed_calls: u64,
    pub explicit_unknown_executed_calls: u64,
    pub unverified_executed_calls: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct GuardOtherFailures {
    pub total: u64,
    pub launch_failed: u64,
    pub hook_failed: u64,
    pub other_failure: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct GuardExplicitOutcomes {
    pub denied: u64,
    pub advisory: u64,
    pub explicit_pass: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct GuardCaptureSummary {
    pub matched_call_outcomes: BTreeMap<String, u64>,
    pub state_tally: Option<BTreeMap<String, u64>>,
    pub state_hooks: Option<StateHookNote>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StateHookNote {
    pub client: String,
    pub server: String,
    pub hooks: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct GuardUnknowns {
    pub unobserved_executed_calls: u64,
    pub explicit_unknown_executed_calls: u64,
    pub unverified_executed_calls: u64,
    pub non_executed_without_guard_deny: u64,
    pub missing_identity_events: u64,
    pub missing_argument_events: u64,
    pub argument_mismatches: u64,
    pub conflicting_outcomes: u64,
    pub unmatched_guard_events: u64,
    pub unmatched_capture_events: u64,
    pub duplicate_events: u64,
    pub unverified_target_events: u64,
    pub unrecognized_events: u64,
    pub unrecognized_outcomes: u64,
    pub malformed_records: u64,
    pub capacity_dropped_calls: u64,
}

impl GuardUnknowns {
    fn total_issues(&self) -> u64 {
        self.unobserved_executed_calls
            .saturating_add(self.explicit_unknown_executed_calls)
            .saturating_add(self.unverified_executed_calls)
            .saturating_add(self.non_executed_without_guard_deny)
            .saturating_add(self.missing_identity_events)
            .saturating_add(self.missing_argument_events)
            .saturating_add(self.argument_mismatches)
            .saturating_add(self.conflicting_outcomes)
            .saturating_add(self.unmatched_guard_events)
            .saturating_add(self.unmatched_capture_events)
            .saturating_add(self.unverified_target_events)
            .saturating_add(self.unrecognized_events)
            .saturating_add(self.unrecognized_outcomes)
            .saturating_add(self.malformed_records)
            .saturating_add(self.capacity_dropped_calls)
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct GuardIgnoredCounts {
    pub other_clients: u64,
    pub other_servers: u64,
    pub other_tools: u64,
}

pub(crate) struct GuardHealthOptions<'a> {
    pub events_path: &'a Path,
    pub client_filter: Option<GuardEventClient>,
    pub server_filter: Option<&'a str>,
    pub inventory: Option<&'a Selected>,
}

impl GuardHealthReport {
    /// Fixed-budget compact summary suitable for `status --json --brief` (<= 4096 bytes total).
    pub(crate) fn brief_value(&self) -> Value {
        json!({
            "coverage": self.coverage.status,
            "hook_scope": self.source.hook_scope,
            "executed_calls": self.counts.executed_calls,
            "blocked_calls": self.counts.blocked_calls,
            "explicit_guard_timeouts": self.counts.explicit_guard_timeouts,
            "explicit_guard_other_failures": self.counts.explicit_guard_other_failures.total,
            "unobserved_executed_calls": self.counts.unobserved_executed_calls,
            "explicit_unknown_executed_calls": self.counts.explicit_unknown_executed_calls,
            "unknown_issues": self.unknowns.total_issues(),
            "ignored_events": self.ignored.other_clients + self.ignored.other_servers,
            "log_incomplete": self.source.log_rotated
                || self.source.log_incomplete
                || self.source.bounded_truncation
                || self.source.truncated_trailing_line,
        })
    }
}

pub(super) fn run_cli(args: &CaptureArgs, events_path: &Path) -> Result<i32, Diagnostic> {
    if args.server.is_empty() {
        return Err(crate::input_error("--server must be non-empty."));
    }
    let Some(client) = GuardEventClient::from_capture_client(args.client) else {
        return Err(crate::input_error(
            "Only claude-code and codex have the guard hook.",
        ));
    };
    let inventory = args
        .state
        .clone()
        .map(crate::inventory_cli::default_inventory::follow)
        .transpose()?;
    let report = reconcile(&GuardHealthOptions {
        events_path,
        client_filter: Some(client),
        server_filter: Some(&args.server),
        inventory: inventory.as_ref(),
    })?;
    if args.json {
        let encoded = serde_json::to_string(&report).map_err(|_| {
            Diagnostic::error(
                "GUARD_HEALTH_OUTPUT",
                "Cannot serialize guard health report.",
            )
        })?;
        crate::line(&encoded)?;
    } else {
        let mut out = io::stdout().lock();
        render_status_section(&mut out, &report)
            .and_then(|()| out.flush())
            .map_err(|_| Diagnostic::error("LOCAL_IO", "Cannot write guard health report."))?;
    }
    Ok(0)
}

pub(crate) fn inspect_for_status(
    events_path: &Path,
    client_filter: Option<GuardEventClient>,
    server_filter: Option<&str>,
    inventory: Option<&Selected>,
) -> Result<GuardHealthReport, Diagnostic> {
    if let Some(server) = server_filter
        && server.is_empty()
    {
        return Err(crate::input_error("--guard-server must be non-empty."));
    }
    reconcile(&GuardHealthOptions {
        events_path,
        client_filter,
        server_filter,
        inventory,
    })
}

pub(crate) fn render_status_section(
    out: &mut impl Write,
    report: &GuardHealthReport,
) -> io::Result<()> {
    writeln!(
        out,
        "Guard health (opt-in read-only, {}): coverage={}; scope={}",
        report.source.input_format,
        report.coverage.status.as_str(),
        report.source.hook_scope.as_str()
    )?;
    let period_start = report
        .period
        .observed_start
        .as_deref()
        .or(report.period.declared_start.as_deref())
        .unwrap_or("unknown");
    let period_end = report
        .period
        .observed_end
        .as_deref()
        .or(report.period.declared_end.as_deref())
        .unwrap_or("unknown");
    writeln!(
        out,
        "  Period: {period_start} .. {period_end}; rotated={}; incomplete={}; truncated={}",
        report.source.log_rotated,
        report.source.log_incomplete || report.source.truncated_trailing_line,
        report.source.bounded_truncation
    )?;
    writeln!(
        out,
        "  Calls: executed={}, blocked={}, timeouts={}, other_failures={} (launch={}, hook={}, other={}), advisory={}, explicit_pass={}",
        report.counts.executed_calls,
        report.counts.blocked_calls,
        report.counts.explicit_guard_timeouts,
        report.counts.explicit_guard_other_failures.total,
        report.counts.explicit_guard_other_failures.launch_failed,
        report.counts.explicit_guard_other_failures.hook_failed,
        report.counts.explicit_guard_other_failures.other_failure,
        report.counts.explicit_guard_outcomes.advisory,
        report.counts.explicit_guard_outcomes.explicit_pass
    )?;
    writeln!(
        out,
        "  Unknowns: unobserved={}, explicit_unknown={}, unverified={}, missing_id={}, missing_args={}, arg_mismatch={}, conflicts={}, unmatched_guard={}, malformed={}",
        report.unknowns.unobserved_executed_calls,
        report.unknowns.explicit_unknown_executed_calls,
        report.unknowns.unverified_executed_calls,
        report.unknowns.missing_identity_events,
        report.unknowns.missing_argument_events,
        report.unknowns.argument_mismatches,
        report.unknowns.conflicting_outcomes,
        report.unknowns.unmatched_guard_events,
        report.unknowns.malformed_records
    )?;
    if !report.capture.matched_call_outcomes.is_empty() {
        let pairs: Vec<String> = report
            .capture
            .matched_call_outcomes
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        writeln!(out, "  Matched capture outcomes: {}", pairs.join(", "))?;
    }
    if let Some(tally) = &report.capture.state_tally {
        let pairs: Vec<String> = tally.iter().map(|(k, v)| format!("{k}={v}")).collect();
        writeln!(
            out,
            "  State capture tally (cumulative, separate from guard): {}",
            if pairs.is_empty() {
                "empty".to_owned()
            } else {
                pairs.join(", ")
            }
        )?;
    }
    for warning in &report.warnings {
        writeln!(out, "  - Warning: {warning}")?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuardOutcomeKind {
    Denied,
    Advisory,
    Passed,
    Timeout,
    LaunchFailed,
    HookFailed,
    OtherFailure,
    Unknown,
}

impl GuardOutcomeKind {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "denied" => Some(Self::Denied),
            "advisory" => Some(Self::Advisory),
            "passed" => Some(Self::Passed),
            "timeout" => Some(Self::Timeout),
            "launch_failed" => Some(Self::LaunchFailed),
            "hook_failed" => Some(Self::HookFailed),
            "other_failure" => Some(Self::OtherFailure),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CallKey {
    client: GuardEventClient,
    session_id: String,
    call_id: String,
}

#[derive(Default)]
struct CallRecord {
    executed: Option<bool>,
    tool_args_digest: Option<String>,
    tool_args_missing: bool,
    guard_outcome: Option<GuardOutcomeKind>,
    guard_args_digest: Option<String>,
    guard_args_missing: bool,
    capture_outcome: Option<String>,
    capture_args_digest: Option<String>,
    capture_args_missing: bool,
    capture_arg_mismatch: bool,
    capture_conflict: bool,
    guard_arg_mismatch: bool,
    guard_conflict: bool,
}

#[derive(Default)]
struct HeaderState {
    default_client: Option<GuardEventClient>,
    hook_scope: Option<HookScope>,
    declared_start: Option<(OffsetDateTime, String)>,
    declared_end: Option<(OffsetDateTime, String)>,
    log_rotated: bool,
    log_incomplete: bool,
    silent_pass_observable_declared: Option<bool>,
}

struct Reconciler<'a> {
    options: &'a GuardHealthOptions<'a>,
    header: HeaderState,
    records_read: u64,
    bounded_truncation: bool,
    truncated_trailing_line: bool,
    observed_start: Option<(OffsetDateTime, String)>,
    observed_end: Option<(OffsetDateTime, String)>,
    events_without_timestamp: u64,
    /// A search on the selected client and server was read, also one that could not be used.
    search_matched: bool,
    calls: BTreeMap<CallKey, CallRecord>,
    unknowns: GuardUnknowns,
    ignored: GuardIgnoredCounts,
    extra_warnings: Vec<String>,
}

pub(crate) fn reconcile(options: &GuardHealthOptions<'_>) -> Result<GuardHealthReport, Diagnostic> {
    let (bytes, bytes_read, hit_byte_limit) = read_bounded_event_file(options.events_path)?;
    let mut state = Reconciler {
        options,
        header: HeaderState::default(),
        records_read: 0,
        bounded_truncation: hit_byte_limit,
        truncated_trailing_line: false,
        observed_start: None,
        observed_end: None,
        events_without_timestamp: 0,
        search_matched: false,
        calls: BTreeMap::new(),
        unknowns: GuardUnknowns::default(),
        ignored: GuardIgnoredCounts::default(),
        extra_warnings: Vec::new(),
    };

    state.parse_buffer(&bytes, hit_byte_limit)?;
    Ok(state.finish(bytes_read))
}

fn read_bounded_event_file(path: &Path) -> Result<(Vec<u8>, u64, bool), Diagnostic> {
    let meta = fs::metadata(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Diagnostic::error(
                "GUARD_HEALTH_INPUT",
                format!("Guard event file does not exist ({}).", path.display()),
            )
        } else {
            Diagnostic::error(
                "LOCAL_IO",
                format!(
                    "Cannot inspect guard event file ({}): {error}",
                    path.display()
                ),
            )
        }
    })?;
    if !meta.is_file() {
        return Err(Diagnostic::error(
            "LOCAL_FILE_TYPE",
            format!(
                "Guard event source must be a regular file ({}).",
                path.display()
            ),
        ));
    }
    let file = fs::File::open(path).map_err(|error| {
        Diagnostic::error(
            "LOCAL_IO",
            format!("Cannot open guard event file ({}): {error}", path.display()),
        )
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_EVENT_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            Diagnostic::error(
                "LOCAL_IO",
                format!("Cannot read guard event file ({}): {error}", path.display()),
            )
        })?;
    let hit_limit = bytes.len() as u64 > MAX_EVENT_FILE_BYTES;
    if hit_limit {
        bytes.truncate(MAX_EVENT_FILE_BYTES as usize);
        let Some(last_newline) = bytes.iter().rposition(|&b| b == b'\n') else {
            return Err(Diagnostic::error(
                "LOCAL_SIZE",
                format!(
                    "Guard event file exceeds the {MAX_EVENT_FILE_BYTES} byte limit without a line boundary ({}).",
                    path.display()
                ),
            ));
        };
        bytes.truncate(last_newline + 1);
    }
    if bytes.starts_with(b"\xEF\xBB\xBF") {
        return Err(Diagnostic::error(
            "GUARD_HEALTH_INPUT",
            format!(
                "Guard event file starts with a UTF-8 byte order mark ({}). Save as plain UTF-8.",
                path.display()
            ),
        ));
    }
    let read_len = bytes.len() as u64;
    Ok((bytes, read_len, hit_limit))
}

impl Reconciler<'_> {
    fn parse_buffer(&mut self, bytes: &[u8], hit_byte_limit: bool) -> Result<(), Diagnostic> {
        let trimmed = trim_ascii(bytes);
        if trimmed.is_empty() {
            return Err(Diagnostic::error(
                "GUARD_HEALTH_INPUT",
                "Guard event file is empty; expected cqlmatic-guard-events-v1 JSON or JSONL.",
            ));
        }

        // Single JSON envelope document (`{"format":"cqlmatic-guard-events-v1","schema_version":1,"events":[...]}`).
        if !hit_byte_limit
            && let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(trimmed)
            && obj.contains_key("events")
        {
            return self.parse_envelope(&obj);
        }

        // Otherwise parse as JSONL stream (requires at least one v1 header or versioned record).
        self.parse_jsonl(bytes)
    }

    fn parse_envelope(&mut self, obj: &Map<String, Value>) -> Result<(), Diagnostic> {
        self.validate_format_and_version(obj, true)?;
        self.apply_header(obj)?;
        let Some(events) = obj.get("events").and_then(Value::as_array) else {
            return Err(Diagnostic::error(
                "GUARD_HEALTH_INPUT",
                "Expected 'events' to be a JSON array in cqlmatic-guard-events-v1 envelope.",
            ));
        };
        for item in events {
            if self.records_read as usize >= MAX_EVENT_RECORDS {
                self.bounded_truncation = true;
                break;
            }
            match item.as_object() {
                Some(event) => self.process_event(event),
                None => {
                    self.records_read += 1;
                    self.unknowns.malformed_records += 1;
                }
            }
        }
        Ok(())
    }

    fn parse_jsonl(&mut self, bytes: &[u8]) -> Result<(), Diagnostic> {
        let ends_with_newline = bytes.ends_with(b"\n");
        let lines: Vec<&[u8]> = bytes.split(|&b| b == b'\n').collect();
        let last_index = lines.len().saturating_sub(1);
        let mut saw_v1_marker = false;
        let mut saw_header = false;

        for (index, raw_line) in lines.into_iter().enumerate() {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            let trimmed = trim_ascii(line);
            if trimmed.is_empty() {
                continue;
            }
            let is_trailing_partial = index == last_index && !ends_with_newline;
            if trimmed.len() > MAX_LINE_BYTES {
                if is_trailing_partial {
                    self.truncated_trailing_line = true;
                    break;
                }
                self.records_read += 1;
                self.unknowns.malformed_records += 1;
                continue;
            }
            let parsed = match serde_json::from_slice::<Value>(trimmed) {
                Ok(value) => value,
                Err(_) => {
                    if is_trailing_partial {
                        self.truncated_trailing_line = true;
                        break;
                    }
                    self.records_read += 1;
                    self.unknowns.malformed_records += 1;
                    continue;
                }
            };
            let Some(obj) = parsed.as_object() else {
                self.records_read += 1;
                self.unknowns.malformed_records += 1;
                continue;
            };
            if obj.get("record").and_then(Value::as_str) == Some("header") {
                self.validate_format_and_version(obj, true)?;
                self.apply_header(obj)?;
                saw_v1_marker = true;
                saw_header = true;
                continue;
            }
            if obj.contains_key("format") || obj.contains_key("schema_version") {
                if self.validate_format_and_version(obj, false).is_err() {
                    self.records_read += 1;
                    self.unknowns.malformed_records += 1;
                    continue;
                }
                saw_v1_marker = true;
            }
            if self.records_read as usize >= MAX_EVENT_RECORDS {
                self.bounded_truncation = true;
                break;
            }
            self.process_event(obj);
        }

        if !saw_v1_marker {
            return Err(Diagnostic::error(
                "GUARD_HEALTH_INPUT",
                "Unrecognized guard event log; expected cqlmatic-guard-events-v1 header or versioned records.",
            ));
        }
        if !saw_header {
            self.header.log_incomplete = true;
            self.extra_warnings.push(
                "Event log has no cqlmatic-guard-events-v1 header record; stream completeness and rotation status are unknown."
                    .into(),
            );
        }
        Ok(())
    }

    fn validate_format_and_version(
        &self,
        obj: &Map<String, Value>,
        required: bool,
    ) -> Result<(), Diagnostic> {
        let format = obj.get("format").and_then(Value::as_str);
        let version = obj.get("schema_version").and_then(Value::as_u64);
        if required && (format != Some(EVENT_FORMAT) || version != Some(1)) {
            return Err(Diagnostic::error(
                "GUARD_HEALTH_INPUT",
                "Guard event source must declare format \"cqlmatic-guard-events-v1\" and schema_version 1.",
            ));
        }
        if !required && (format != Some(EVENT_FORMAT) || version != Some(1)) {
            return Err(Diagnostic::error(
                "GUARD_HEALTH_INPUT",
                "Unsupported guard event format or schema_version.",
            ));
        }
        Ok(())
    }

    fn apply_header(&mut self, obj: &Map<String, Value>) -> Result<(), Diagnostic> {
        if let Some(value) = obj.get("client")
            && !value.is_null()
        {
            let Some(client) = value.as_str().and_then(GuardEventClient::parse) else {
                return Err(Diagnostic::error(
                    "GUARD_HEALTH_INPUT",
                    "Invalid client in cqlmatic-guard-events-v1 header; expected claude-code, codex, or pass-through.",
                ));
            };
            self.header.default_client = Some(client);
        }
        if let Some(value) = obj.get("hook_scope")
            && !value.is_null()
        {
            let Some(scope) = value.as_str().and_then(HookScope::parse) else {
                return Err(Diagnostic::error(
                    "GUARD_HEALTH_INPUT",
                    "Invalid hook_scope in cqlmatic-guard-events-v1 header; expected guard-only, paired-hooks, pass-through, or unknown.",
                ));
            };
            self.header.hook_scope = Some(match self.header.hook_scope {
                None => scope,
                Some(prev) if prev == scope => prev,
                Some(_) => HookScope::Mixed,
            });
        }
        if let Some(value) = obj.get("rotated") {
            let Some(flag) = value.as_bool() else {
                return Err(Diagnostic::error(
                    "GUARD_HEALTH_INPUT",
                    "Header field 'rotated' must be a boolean.",
                ));
            };
            self.header.log_rotated |= flag;
        }
        if let Some(value) = obj.get("incomplete") {
            let Some(flag) = value.as_bool() else {
                return Err(Diagnostic::error(
                    "GUARD_HEALTH_INPUT",
                    "Header field 'incomplete' must be a boolean.",
                ));
            };
            self.header.log_incomplete |= flag;
        }
        if let Some(value) = obj.get("silent_pass_observable") {
            let Some(flag) = value.as_bool() else {
                return Err(Diagnostic::error(
                    "GUARD_HEALTH_INPUT",
                    "Header field 'silent_pass_observable' must be a boolean.",
                ));
            };
            self.header.silent_pass_observable_declared =
                Some(match self.header.silent_pass_observable_declared {
                    None => flag,
                    Some(prev) => prev && flag,
                });
        }
        if let Some(value) = obj.get("period_start")
            && !value.is_null()
        {
            let (dt, text) = parse_rfc3339_field(value, "period_start")?;
            update_min_time(&mut self.header.declared_start, dt, text);
        }
        if let Some(value) = obj.get("period_end")
            && !value.is_null()
        {
            let (dt, text) = parse_rfc3339_field(value, "period_end")?;
            update_max_time(&mut self.header.declared_end, dt, text);
        }
        Ok(())
    }

    fn process_event(&mut self, obj: &Map<String, Value>) {
        self.records_read += 1;
        let Some(event_kind) = obj.get("event").and_then(Value::as_str) else {
            self.unknowns.malformed_records += 1;
            return;
        };
        if !matches!(
            event_kind,
            "tool_call" | "guard_outcome" | "capture_outcome"
        ) {
            self.unknowns.unrecognized_events += 1;
            return;
        }

        let event_client = match obj.get("client") {
            Some(Value::String(text)) => match GuardEventClient::parse(text) {
                Some(client) => client,
                None => {
                    self.unknowns.malformed_records += 1;
                    return;
                }
            },
            Some(Value::Null) | None => match self.header.default_client {
                Some(client) => client,
                None => {
                    self.unknowns.missing_identity_events += 1;
                    return;
                }
            },
            Some(_) => {
                self.unknowns.malformed_records += 1;
                return;
            }
        };

        if self
            .options
            .client_filter
            .is_some_and(|want| want != event_client)
        {
            self.ignored.other_clients += 1;
            return;
        }

        let tool_name = match obj.get("tool_name") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => Some(text.as_str()),
            Some(_) => {
                self.unknowns.malformed_records += 1;
                return;
            }
        };
        let explicit_server = match obj.get("server") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => Some(text.as_str()),
            Some(_) => {
                self.unknowns.malformed_records += 1;
                return;
            }
        };
        let raw_arguments = match obj.get("arguments") {
            None | Some(Value::Null) => None,
            Some(Value::Object(map)) => Some(map),
            Some(_) => {
                self.unknowns.malformed_records += 1;
                return;
            }
        };

        let is_gateway_tool = match self.classify_tool_and_server(
            event_client,
            tool_name,
            explicit_server,
            raw_arguments,
        ) {
            ToolClassification::Search { gateway } => gateway,
            ToolClassification::OtherTool => {
                self.ignored.other_tools += 1;
                return;
            }
            ToolClassification::OtherServer => {
                self.ignored.other_servers += 1;
                return;
            }
            ToolClassification::UnverifiedTarget => {
                self.unknowns.unverified_target_events += 1;
                return;
            }
        };
        self.search_matched = true;

        // Timestamp (optional, validated when present).
        match obj.get("timestamp") {
            None | Some(Value::Null) => self.events_without_timestamp += 1,
            Some(Value::String(text)) => match OffsetDateTime::parse(text, &Rfc3339) {
                Ok(dt) => {
                    update_min_time(&mut self.observed_start, dt, text.clone());
                    update_max_time(&mut self.observed_end, dt, text.clone());
                }
                Err(_) => {
                    self.unknowns.malformed_records += 1;
                    return;
                }
            },
            Some(_) => {
                self.unknowns.malformed_records += 1;
                return;
            }
        }

        // Required correlation identity: non-empty session_id and call_id.
        let session_id = non_empty_string(obj.get("session_id"));
        let call_id = non_empty_string(obj.get("call_id"));
        let (Some(session_id), Some(call_id)) = (session_id, call_id) else {
            self.unknowns.missing_identity_events += 1;
            return;
        };

        // Argument digest (canonical search arguments SHA-256 and/or explicit arguments_sha256).
        let (args_digest, inline_mismatch) = match extract_arguments_digest(
            raw_arguments,
            obj.get("arguments_sha256"),
            is_gateway_tool,
        ) {
            Ok(result) => result,
            Err(()) => {
                self.unknowns.malformed_records += 1;
                return;
            }
        };

        let key = CallKey {
            client: event_client,
            session_id: session_id.to_owned(),
            call_id: call_id.to_owned(),
        };

        if !self.calls.contains_key(&key) && self.calls.len() >= MAX_TRACKED_CALLS {
            self.unknowns.capacity_dropped_calls += 1;
            self.bounded_truncation = true;
            return;
        }

        match event_kind {
            "tool_call" => {
                let executed = match obj.get("executed") {
                    None | Some(Value::Null) => true,
                    Some(Value::Bool(flag)) => *flag,
                    Some(_) => {
                        self.unknowns.malformed_records += 1;
                        return;
                    }
                };
                if inline_mismatch {
                    self.unknowns.argument_mismatches += 1;
                }
                if args_digest.is_none() && !inline_mismatch {
                    self.unknowns.missing_argument_events += 1;
                }
                let record = self.calls.entry(key).or_default();
                if inline_mismatch {
                    record.guard_arg_mismatch = true;
                    record.capture_arg_mismatch = true;
                }
                match record.executed {
                    None => {
                        record.executed = Some(executed);
                        if let Some(digest) = args_digest {
                            // Cross-check against any guard/capture event that arrived earlier.
                            if let Some(guard_digest) = &record.guard_args_digest
                                && guard_digest != &digest
                            {
                                self.unknowns.argument_mismatches += 1;
                                record.guard_arg_mismatch = true;
                            }
                            if let Some(capture_digest) = &record.capture_args_digest
                                && capture_digest != &digest
                            {
                                self.unknowns.argument_mismatches += 1;
                                record.capture_arg_mismatch = true;
                            }
                            record.tool_args_digest = Some(digest);
                        } else if !inline_mismatch {
                            record.tool_args_missing = true;
                        }
                    }
                    Some(prev_executed) => {
                        if prev_executed != executed {
                            self.unknowns.conflicting_outcomes += 1;
                            record.guard_conflict = true;
                            record.capture_conflict = true;
                            // Preserve true if any record says it executed so we never undercount.
                            if executed {
                                record.executed = Some(true);
                            }
                        } else if args_digest.is_some()
                            && record.tool_args_digest.is_some()
                            && args_digest != record.tool_args_digest
                        {
                            self.unknowns.argument_mismatches += 1;
                            record.guard_arg_mismatch = true;
                            record.capture_arg_mismatch = true;
                        } else {
                            self.unknowns.duplicate_events += 1;
                            if record.tool_args_digest.is_none()
                                && let Some(digest) = args_digest
                            {
                                if let Some(guard_digest) = &record.guard_args_digest
                                    && guard_digest != &digest
                                {
                                    self.unknowns.argument_mismatches += 1;
                                    record.guard_arg_mismatch = true;
                                }
                                if let Some(capture_digest) = &record.capture_args_digest
                                    && capture_digest != &digest
                                {
                                    self.unknowns.argument_mismatches += 1;
                                    record.capture_arg_mismatch = true;
                                }
                                record.tool_args_digest = Some(digest);
                                record.tool_args_missing = false;
                            }
                        }
                    }
                }
            }
            "guard_outcome" => {
                let Some(outcome_str) = obj.get("outcome").and_then(Value::as_str) else {
                    self.unknowns.malformed_records += 1;
                    return;
                };
                let Some(outcome) = GuardOutcomeKind::parse(outcome_str) else {
                    self.unknowns.unrecognized_outcomes += 1;
                    return;
                };
                if let Some(duration) = obj.get("duration_ms")
                    && !duration.is_null()
                    && duration.as_u64().is_none()
                {
                    self.unknowns.malformed_records += 1;
                    return;
                }
                if inline_mismatch {
                    self.unknowns.argument_mismatches += 1;
                }
                if args_digest.is_none() && !inline_mismatch {
                    self.unknowns.missing_argument_events += 1;
                }
                let record = self.calls.entry(key).or_default();
                let mut mismatched = inline_mismatch;
                if !mismatched
                    && let Some(digest) = &args_digest
                    && let Some(tool_digest) = &record.tool_args_digest
                    && tool_digest != digest
                {
                    mismatched = true;
                }
                if mismatched {
                    if !inline_mismatch {
                        self.unknowns.argument_mismatches += 1;
                    }
                    record.guard_arg_mismatch = true;
                }
                match record.guard_outcome {
                    None => {
                        record.guard_outcome = Some(outcome);
                        if let Some(digest) = args_digest {
                            record.guard_args_digest = Some(digest);
                        } else if !inline_mismatch {
                            record.guard_args_missing = true;
                        }
                    }
                    Some(prev) => {
                        if prev != outcome {
                            self.unknowns.conflicting_outcomes += 1;
                            record.guard_conflict = true;
                        } else if !mismatched
                            && args_digest.is_some()
                            && record.guard_args_digest.is_some()
                            && args_digest != record.guard_args_digest
                        {
                            self.unknowns.argument_mismatches += 1;
                            record.guard_arg_mismatch = true;
                        } else if !mismatched {
                            self.unknowns.duplicate_events += 1;
                        }
                    }
                }
            }
            "capture_outcome" => {
                let Some(outcome) = non_empty_string(obj.get("outcome")) else {
                    self.unknowns.malformed_records += 1;
                    return;
                };
                if outcome.len() > 64
                    || !outcome
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    self.unknowns.unrecognized_outcomes += 1;
                    return;
                }
                if inline_mismatch {
                    self.unknowns.argument_mismatches += 1;
                }
                if args_digest.is_none() && !inline_mismatch {
                    self.unknowns.missing_argument_events += 1;
                }
                let record = self.calls.entry(key).or_default();
                let mut mismatched = inline_mismatch;
                if !mismatched
                    && let Some(digest) = &args_digest
                    && let Some(tool_digest) = &record.tool_args_digest
                    && tool_digest != digest
                {
                    mismatched = true;
                }
                if mismatched {
                    if !inline_mismatch {
                        self.unknowns.argument_mismatches += 1;
                    }
                    record.capture_arg_mismatch = true;
                }
                match record.capture_outcome.as_deref() {
                    None => {
                        record.capture_outcome = Some(outcome.to_owned());
                        if let Some(digest) = args_digest {
                            record.capture_args_digest = Some(digest);
                        } else if !inline_mismatch {
                            record.capture_args_missing = true;
                        }
                    }
                    Some(prev) if prev != outcome => {
                        self.unknowns.conflicting_outcomes += 1;
                        record.capture_conflict = true;
                    }
                    Some(_) => {
                        if !mismatched
                            && args_digest.is_some()
                            && record.capture_args_digest.is_some()
                            && args_digest != record.capture_args_digest
                        {
                            self.unknowns.argument_mismatches += 1;
                            record.capture_arg_mismatch = true;
                        } else if !mismatched {
                            self.unknowns.duplicate_events += 1;
                        }
                    }
                }
            }
            _ => unreachable!("checked above"),
        }
    }

    fn classify_tool_and_server(
        &self,
        client: GuardEventClient,
        tool_name: Option<&str>,
        explicit_server: Option<&str>,
        raw_arguments: Option<&Map<String, Value>>,
    ) -> ToolClassification {
        let server_matches = |found: &str, want: &str| {
            if client == GuardEventClient::Codex {
                found.replace('-', "_") == want.replace('-', "_")
            } else {
                found == want
            }
        };

        let gateway_args_are_other_tool = || {
            raw_arguments
                .and_then(|args| args.get("name"))
                .and_then(Value::as_str)
                .is_some_and(|name| name != SEARCH_TOOL)
        };

        match tool_name {
            Some(name) => match client {
                GuardEventClient::ClaudeCode | GuardEventClient::Codex => {
                    let Some(rest) = name.strip_prefix("mcp__") else {
                        return ToolClassification::OtherTool;
                    };
                    let Some((server, tool)) = rest.rsplit_once("__") else {
                        return ToolClassification::OtherTool;
                    };
                    if server.is_empty() || tool.is_empty() {
                        return ToolClassification::OtherTool;
                    }
                    let gateway = match tool {
                        SEARCH_TOOL => false,
                        "execute_tool" => {
                            if gateway_args_are_other_tool() {
                                return ToolClassification::OtherTool;
                            }
                            true
                        }
                        _ => return ToolClassification::OtherTool,
                    };
                    if let Some(want) = self.options.server_filter
                        && !server_matches(server, want)
                    {
                        return ToolClassification::OtherServer;
                    }
                    ToolClassification::Search { gateway }
                }
                GuardEventClient::PassThrough => {
                    let (parsed_server, tool) = name
                        .strip_prefix("mcp__")
                        .and_then(|rest| rest.rsplit_once("__"))
                        .map_or((None, name), |(server, tool)| (Some(server), tool));
                    let gateway = match tool {
                        SEARCH_TOOL => false,
                        "execute_tool" => {
                            if gateway_args_are_other_tool() {
                                return ToolClassification::OtherTool;
                            }
                            true
                        }
                        _ => return ToolClassification::OtherTool,
                    };
                    if let Some(want) = self.options.server_filter {
                        match parsed_server.or(explicit_server) {
                            Some(server) if server_matches(server, want) => {}
                            Some(_) => return ToolClassification::OtherServer,
                            None => return ToolClassification::UnverifiedTarget,
                        }
                    }
                    ToolClassification::Search { gateway }
                }
            },
            None => {
                if raw_arguments
                    .and_then(|args| args.get("name"))
                    .and_then(Value::as_str)
                    .is_some_and(|name| {
                        name != SEARCH_TOOL && args_has_nested_arguments(raw_arguments)
                    })
                {
                    return ToolClassification::OtherTool;
                }
                if let Some(want) = self.options.server_filter {
                    match explicit_server {
                        Some(server) if server_matches(server, want) => {}
                        Some(_) => return ToolClassification::OtherServer,
                        None => return ToolClassification::UnverifiedTarget,
                    }
                }
                let gateway = raw_arguments
                    .and_then(|args| args.get("name"))
                    .and_then(Value::as_str)
                    == Some(SEARCH_TOOL)
                    && args_has_nested_arguments(raw_arguments);
                ToolClassification::Search { gateway }
            }
        }
    }

    fn finish(mut self, bytes_read: u64) -> GuardHealthReport {
        let mut counts = GuardCounts::default();
        let mut matched_capture: BTreeMap<String, u64> = BTreeMap::new();

        for record in self.calls.values() {
            match record.executed {
                Some(true) => {
                    counts.executed_calls += 1;
                    match record.guard_outcome {
                        None => {
                            if record.guard_arg_mismatch || record.guard_conflict {
                                counts.unverified_executed_calls += 1;
                            } else {
                                counts.unobserved_executed_calls += 1;
                            }
                        }
                        Some(outcome) => {
                            let args_verified = !record.guard_arg_mismatch
                                && !record.tool_args_missing
                                && !record.guard_args_missing
                                && record.tool_args_digest.is_some()
                                && record.tool_args_digest == record.guard_args_digest;
                            if record.guard_conflict || !args_verified {
                                counts.unverified_executed_calls += 1;
                            } else {
                                match outcome {
                                    GuardOutcomeKind::Denied => {
                                        // Contradiction: guard denied, yet host recorded execution.
                                        self.unknowns.conflicting_outcomes += 1;
                                        counts.unverified_executed_calls += 1;
                                    }
                                    GuardOutcomeKind::Timeout => {
                                        counts.explicit_guard_timeouts += 1;
                                        counts.executed_with_explicit_outcome += 1;
                                    }
                                    GuardOutcomeKind::LaunchFailed => {
                                        counts.explicit_guard_other_failures.launch_failed += 1;
                                        counts.explicit_guard_other_failures.total += 1;
                                        counts.executed_with_explicit_outcome += 1;
                                    }
                                    GuardOutcomeKind::HookFailed => {
                                        counts.explicit_guard_other_failures.hook_failed += 1;
                                        counts.explicit_guard_other_failures.total += 1;
                                        counts.executed_with_explicit_outcome += 1;
                                    }
                                    GuardOutcomeKind::OtherFailure => {
                                        counts.explicit_guard_other_failures.other_failure += 1;
                                        counts.explicit_guard_other_failures.total += 1;
                                        counts.executed_with_explicit_outcome += 1;
                                    }
                                    GuardOutcomeKind::Advisory => {
                                        counts.explicit_guard_outcomes.advisory += 1;
                                        counts.executed_with_explicit_outcome += 1;
                                    }
                                    GuardOutcomeKind::Passed => {
                                        counts.explicit_guard_outcomes.explicit_pass += 1;
                                        counts.executed_with_explicit_outcome += 1;
                                    }
                                    GuardOutcomeKind::Unknown => {
                                        counts.explicit_unknown_executed_calls += 1;
                                    }
                                }
                            }
                        }
                    }
                    if let Some(capture_outcome) = &record.capture_outcome {
                        let capture_args_verified = !record.capture_arg_mismatch
                            && !record.capture_conflict
                            && !record.tool_args_missing
                            && !record.capture_args_missing
                            && record.tool_args_digest.is_some()
                            && record.tool_args_digest == record.capture_args_digest;
                        if capture_args_verified {
                            *matched_capture.entry(capture_outcome.clone()).or_default() += 1;
                        } else {
                            self.unknowns.unmatched_capture_events += 1;
                        }
                    }
                }
                Some(false) | None => {
                    match record.guard_outcome {
                        Some(GuardOutcomeKind::Denied) => {
                            let args_verified = !record.guard_arg_mismatch
                                && !record.guard_conflict
                                && !record.guard_args_missing
                                && record.guard_args_digest.is_some()
                                && (record.executed.is_none()
                                    || (!record.tool_args_missing
                                        && record.tool_args_digest == record.guard_args_digest));
                            if args_verified {
                                counts.blocked_calls += 1;
                                counts.explicit_guard_outcomes.denied += 1;
                            } else {
                                self.unknowns.unmatched_guard_events += 1;
                            }
                        }
                        Some(_) => {
                            self.unknowns.unmatched_guard_events += 1;
                        }
                        None => {
                            if record.executed == Some(false) {
                                self.unknowns.non_executed_without_guard_deny += 1;
                            }
                        }
                    }
                    if record.capture_outcome.is_some() {
                        self.unknowns.unmatched_capture_events += 1;
                    }
                }
            }
        }

        self.unknowns.unobserved_executed_calls = counts.unobserved_executed_calls;
        self.unknowns.explicit_unknown_executed_calls = counts.explicit_unknown_executed_calls;
        self.unknowns.unverified_executed_calls = counts.unverified_executed_calls;

        let (state_tally, state_hooks, state_warning) =
            read_state_capture_info(self.options.inventory);
        if let Some(warning) = state_warning {
            self.extra_warnings.push(warning);
        }

        let hook_scope = self.header.hook_scope.unwrap_or(HookScope::Unknown);
        let log_impaired = self.header.log_rotated
            || self.header.log_incomplete
            || self.bounded_truncation
            || self.truncated_trailing_line;
        let unknown_issues = self.unknowns.total_issues();
        let silent_pass_observable = self.header.silent_pass_observable_declared == Some(true)
            && counts.unobserved_executed_calls == 0
            && counts.explicit_unknown_executed_calls == 0
            && hook_scope != HookScope::PassThrough
            && !log_impaired;

        let explicit_total = counts.executed_with_explicit_outcome + counts.blocked_calls;
        let (coverage_status, can_determine_all_missed_checks, reason) = if !log_impaired
            && unknown_issues == 0
            && hook_scope != HookScope::PassThrough
            && (counts.executed_calls == 0
                || silent_pass_observable
                || counts.unobserved_executed_calls == 0)
        {
            if counts.executed_calls == 0 && counts.blocked_calls == 0 {
                (
                    CoverageStatus::Complete,
                    true,
                    "No matching executed or blocked search calls appeared in this complete event source."
                        .to_owned(),
                )
            } else {
                (
                    CoverageStatus::Complete,
                    true,
                    "Every matching search call in this complete event source carried an argument-verified explicit guard outcome."
                        .to_owned(),
                )
            }
        } else if explicit_total == 0
            && (counts.unobserved_executed_calls > 0
                || log_impaired
                || unknown_issues > 0
                || hook_scope == HookScope::PassThrough)
        {
            (
                CoverageStatus::Indeterminate,
                false,
                "Guard coverage cannot be determined from this event source: no verified explicit guard outcomes were recorded alongside unobserved calls, log gaps, or unknown records."
                    .to_owned(),
            )
        } else {
            (
                CoverageStatus::Partial,
                false,
                "Explicit guard outcomes and failures were reconciled, but unobserved executed calls, log incompleteness, or unknown records prevent certifying total missed checks."
                    .to_owned(),
            )
        };

        let mut warnings = Vec::new();
        if counts.explicit_guard_timeouts > 0 {
            warnings.push(format!(
                "{} executed search calls recorded an explicit guard timeout and ran unchecked.",
                counts.explicit_guard_timeouts
            ));
        }
        if counts.explicit_guard_other_failures.total > 0 {
            warnings.push(format!(
                "{} executed search calls recorded another explicit guard failure (launch_failed={}, hook_failed={}, other_failure={}).",
                counts.explicit_guard_other_failures.total,
                counts.explicit_guard_other_failures.launch_failed,
                counts.explicit_guard_other_failures.hook_failed,
                counts.explicit_guard_other_failures.other_failure
            ));
        }
        if counts.unobserved_executed_calls > 0 {
            warnings.push(format!(
                "{} executed search calls had no guard outcome event; a silent guard pass may leave no event and is not inferred as a pass or a timeout.",
                counts.unobserved_executed_calls
            ));
        }
        if counts.explicit_unknown_executed_calls > 0 {
            warnings.push(format!(
                "{} executed search calls reported an explicit unknown guard outcome.",
                counts.explicit_unknown_executed_calls
            ));
        }
        if counts.unverified_executed_calls > 0 {
            warnings.push(format!(
                "{} executed search calls had unverified guard events due to missing arguments, argument mismatches, or conflicting outcomes.",
                counts.unverified_executed_calls
            ));
        }
        if self.unknowns.non_executed_without_guard_deny > 0 {
            warnings.push(format!(
                "{} non-executed search calls had no matching guard denial.",
                self.unknowns.non_executed_without_guard_deny
            ));
        }
        if self.header.log_rotated {
            warnings.push(
                "Event log header marks the source as rotated; earlier events may be missing."
                    .into(),
            );
        }
        if self.header.log_incomplete {
            warnings.push("Event log header marks the source as incomplete.".into());
        }
        if self.bounded_truncation {
            warnings.push("Bounded read or tracking ceiling reached; remaining events were not read and counts are a partial lower bound.".into());
        }
        if self.truncated_trailing_line {
            warnings.push("Trailing incomplete line ignored at end of stream; a live writer may still be appending.".into());
        }
        if self.unknowns.missing_identity_events > 0 {
            warnings.push(format!(
                "{} events lacked client, session_id, or call_id and were not matched.",
                self.unknowns.missing_identity_events
            ));
        }
        if self.unknowns.missing_argument_events > 0 {
            warnings.push(format!(
                "{} events lacked arguments or arguments_sha256 and could not be argument-verified.",
                self.unknowns.missing_argument_events
            ));
        }
        if self.unknowns.argument_mismatches > 0 {
            warnings.push(format!(
                "{} events failed canonical search-argument consistency checks.",
                self.unknowns.argument_mismatches
            ));
        }
        if self.unknowns.conflicting_outcomes > 0 {
            warnings.push(format!(
                "{} conflicting outcomes were recorded for the same call identity.",
                self.unknowns.conflicting_outcomes
            ));
        }
        if self.unknowns.unmatched_guard_events > 0 {
            warnings.push(format!(
                "{} guard events did not match an executed search call (and were not verified denials).",
                self.unknowns.unmatched_guard_events
            ));
        }
        if self.unknowns.unverified_target_events > 0 {
            warnings.push(format!(
                "{} events could not be verified against the selected --server filter.",
                self.unknowns.unverified_target_events
            ));
        }
        if self.unknowns.malformed_records > 0
            || self.unknowns.unrecognized_events > 0
            || self.unknowns.unrecognized_outcomes > 0
        {
            warnings.push(format!(
                "Unrecognized or malformed records encountered (malformed={}, unrecognized_events={}, unrecognized_outcomes={}).",
                self.unknowns.malformed_records,
                self.unknowns.unrecognized_events,
                self.unknowns.unrecognized_outcomes
            ));
        }
        if hook_scope == HookScope::PassThrough {
            warnings.push(
                "Hook scope is pass-through: cqlmatic env pass-through captures completed searches and does not run the PreToolUse guard."
                    .into(),
            );
        } else if hook_scope == HookScope::Unknown && counts.executed_calls > 0 {
            warnings.push(
                "Hook scope was not declared (guard-only, paired-hooks, or pass-through).".into(),
            );
        }
        let left_out: Vec<_> = [
            (self.ignored.other_clients, "client"),
            (self.ignored.other_servers, "server"),
        ]
        .into_iter()
        .filter(|(events, _)| *events > 0)
        .map(|(events, what)| format!("{events} events name another {what}"))
        .collect();
        if !self.search_matched && !left_out.is_empty() {
            warnings.push(format!(
                "No search matched the selected client and server: {} and were left out. Check the spelling against the client's tool names.",
                left_out.join(", ")
            ));
        } else if self.observed_start.is_none()
            && self.header.declared_start.is_none()
            && self.records_read > 0
        {
            warnings.push(
                "No valid RFC 3339 timestamps were present; covered period is unknown.".into(),
            );
        }
        if coverage_status == CoverageStatus::Indeterminate {
            warnings.push("Guard coverage cannot be determined from this event source.".into());
        }
        warnings.extend(self.extra_warnings);

        GuardHealthReport {
            schema_version: 1,
            format: REPORT_FORMAT,
            read_only: true,
            source: GuardSourceSummary {
                path: self.options.events_path.display().to_string(),
                input_format: EVENT_FORMAT,
                client_filter: self.options.client_filter,
                server_filter: self.options.server_filter.map(str::to_owned),
                hook_scope,
                bytes_read,
                records_read: self.records_read,
                log_rotated: self.header.log_rotated,
                log_incomplete: self.header.log_incomplete,
                bounded_truncation: self.bounded_truncation,
                truncated_trailing_line: self.truncated_trailing_line,
            },
            period: GuardPeriodSummary {
                declared_start: self.header.declared_start.map(|(_, s)| s),
                declared_end: self.header.declared_end.map(|(_, s)| s),
                observed_start: self.observed_start.map(|(_, s)| s),
                observed_end: self.observed_end.map(|(_, s)| s),
                events_without_timestamp: self.events_without_timestamp,
            },
            coverage: GuardCoverageSummary {
                status: coverage_status,
                can_determine_all_missed_checks,
                silent_pass_observable,
                reason,
            },
            counts,
            capture: GuardCaptureSummary {
                matched_call_outcomes: matched_capture,
                state_tally,
                state_hooks,
            },
            unknowns: self.unknowns,
            ignored: self.ignored,
            warnings,
        }
    }
}

enum ToolClassification {
    Search { gateway: bool },
    OtherTool,
    OtherServer,
    UnverifiedTarget,
}

fn args_has_nested_arguments(args: Option<&Map<String, Value>>) -> bool {
    args.and_then(|map| map.get("arguments"))
        .is_some_and(Value::is_object)
}

fn non_empty_string(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
}

fn parse_rfc3339_field(value: &Value, name: &str) -> Result<(OffsetDateTime, String), Diagnostic> {
    let Some(text) = value.as_str() else {
        return Err(Diagnostic::error(
            "GUARD_HEALTH_INPUT",
            format!("Header field '{name}' must be an RFC 3339 string."),
        ));
    };
    let dt = OffsetDateTime::parse(text, &Rfc3339).map_err(|_| {
        Diagnostic::error(
            "GUARD_HEALTH_INPUT",
            format!("Header field '{name}' must be a valid RFC 3339 timestamp."),
        )
    })?;
    Ok((dt, text.to_owned()))
}

fn update_min_time(slot: &mut Option<(OffsetDateTime, String)>, dt: OffsetDateTime, text: String) {
    if slot.as_ref().is_none_or(|(current, _)| dt < *current) {
        *slot = Some((dt, text));
    }
}

fn update_max_time(slot: &mut Option<(OffsetDateTime, String)>, dt: OffsetDateTime, text: String) {
    if slot.as_ref().is_none_or(|(current, _)| dt > *current) {
        *slot = Some((dt, text));
    }
}

fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Computes the canonical search-argument SHA-256 and verifies any caller-supplied `arguments_sha256`.
/// Returns `Ok((digest, inline_mismatch))` or `Err(())` when malformed.
fn extract_arguments_digest(
    raw_arguments: Option<&Map<String, Value>>,
    explicit_digest: Option<&Value>,
    is_gateway: bool,
) -> Result<(Option<String>, bool), ()> {
    let provided_digest = match explicit_digest {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if is_sha256_hex(text) => Some(text.clone()),
        Some(_) => return Err(()),
    };
    let computed_digest = match raw_arguments {
        None => None,
        Some(args) => {
            let target = if is_gateway {
                if args.get("name").and_then(Value::as_str) == Some(SEARCH_TOOL) {
                    args.get("arguments").and_then(Value::as_object).ok_or(())?
                } else if args.get("name").is_none() {
                    // Already unwrapped inner search arguments supplied by an observer.
                    args
                } else {
                    return Err(());
                }
            } else {
                args
            };
            Some(canonical_object_sha256(target))
        }
    };
    match (computed_digest, provided_digest) {
        (Some(computed), Some(provided)) => {
            if computed == provided {
                Ok((Some(computed), false))
            } else {
                Ok((None, true))
            }
        }
        (Some(computed), None) => Ok((Some(computed), false)),
        (None, Some(provided)) => Ok((Some(provided), false)),
        (None, None) => Ok((None, false)),
    }
}

fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&str, Value> = map
                .iter()
                .map(|(k, v)| (k.as_str(), canonicalize_value(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_owned(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

fn canonical_object_sha256(map: &Map<String, Value>) -> String {
    let canonical = canonicalize_value(&Value::Object(map.clone()));
    let bytes = serde_json::to_vec(&canonical).expect("Canonical JSON object serializes");
    sha256_hex(&bytes)
}

fn read_state_capture_info(
    inventory: Option<&Selected>,
) -> (
    Option<BTreeMap<String, u64>>,
    Option<StateHookNote>,
    Option<String>,
) {
    let Some(inventory) = inventory else {
        return (None, None, None);
    };
    let Some(dir) = captures_directory(&inventory.path) else {
        return (None, None, None);
    };
    let mut warning = None;
    let tally_path = dir.join("tally.json");
    let state_tally = match fs::metadata(&tally_path) {
        Ok(meta) if meta.is_file() => match storage::read_bytes(&tally_path, MAX_TALLY_BYTES)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<BTreeMap<String, u64>>(&bytes).ok())
        {
            Some(counts) => Some(counts),
            None => {
                warning = Some("Capture tally beside state could not be read; omitted.".into());
                None
            }
        },
        _ => None,
    };
    let state_hooks = super::hook_note(inventory).and_then(|note| {
        storage::read_bytes(&note, MAX_HOOK_NOTE_BYTES)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|note| {
                let client = note["client"].as_str()?.to_owned();
                let server = note["server"].as_str()?.to_owned();
                let hooks = note["hooks"]
                    .as_array()?
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                Some(StateHookNote {
                    client,
                    server,
                    hooks,
                })
            })
    });
    (state_tally, state_hooks, warning)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempFile(PathBuf);
    impl TempFile {
        fn write(name: &str, bytes: &[u8]) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "cqlmatic-guard-health-unit-{}-{n}-{name}",
                std::process::id()
            ));
            fs::write(&path, bytes).unwrap();
            Self(path)
        }
    }
    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn canonical_digest_matches_key_order_and_gateway_unwrapping() {
        let direct =
            json!({"query_string": "#type=synthetic | head(5)", "repository": "third-party"});
        let reordered =
            json!({"repository": "third-party", "query_string": "#type=synthetic | head(5)"});
        let gateway = json!({
            "name": SEARCH_TOOL,
            "arguments": {"repository": "third-party", "query_string": "#type=synthetic | head(5)"}
        });
        let d1 = extract_arguments_digest(direct.as_object(), None, false).unwrap();
        let d2 = extract_arguments_digest(reordered.as_object(), None, false).unwrap();
        let d3 = extract_arguments_digest(gateway.as_object(), None, true).unwrap();
        assert_eq!(d1, d2);
        assert_eq!(d1, d3);
        assert!(!d1.1);
        assert!(d1.0.is_some());
    }

    #[test]
    fn reconciles_timeouts_blocked_silent_and_unknowns_without_inference() {
        let payload = json!({
            "format": EVENT_FORMAT,
            "schema_version": 1,
            "client": "claude-code",
            "hook_scope": "paired-hooks",
            "events": [
                // 1. Executed + explicit timeout (matching arguments in different key order)
                {
                    "event": "tool_call",
                    "session_id": "sess-secret-1",
                    "call_id": "call-1",
                    "timestamp": "2026-12-10T01:00:00Z",
                    "tool_name": "mcp__cs-mcp__falcon_search_ngsiem",
                    "arguments": {"repository": "third-party", "query_string": "SENTINEL_QUERY_ONE"}
                },
                {
                    "event": "guard_outcome",
                    "session_id": "sess-secret-1",
                    "call_id": "call-1",
                    "timestamp": "2026-12-10T01:00:05Z",
                    "tool_name": "mcp__cs-mcp__falcon_search_ngsiem",
                    "outcome": "timeout",
                    "duration_ms": 5000,
                    "arguments": {"query_string": "SENTINEL_QUERY_ONE", "repository": "third-party"}
                },
                // 2. Identical query in another call_id with NO guard event -> unobserved (never inferred!)
                {
                    "event": "tool_call",
                    "session_id": "sess-secret-1",
                    "call_id": "call-2",
                    "timestamp": "2026-12-10T01:01:00Z",
                    "tool_name": "mcp__cs-mcp__falcon_search_ngsiem",
                    "arguments": {"repository": "third-party", "query_string": "SENTINEL_QUERY_ONE"}
                },
                // 3. Blocked search (denied, never executed)
                {
                    "event": "guard_outcome",
                    "session_id": "sess-secret-1",
                    "call_id": "call-3",
                    "timestamp": "2026-12-10T01:02:00Z",
                    "tool_name": "mcp__cs-mcp__falcon_search_ngsiem",
                    "outcome": "denied",
                    "arguments": {"repository": "third-party", "query_string": "SENTINEL_BLOCKED"}
                },
                // 4. Argument mismatch between tool_call and guard_outcome -> unverified
                {
                    "event": "tool_call",
                    "session_id": "sess-secret-1",
                    "call_id": "call-4",
                    "timestamp": "2026-12-10T01:03:00Z",
                    "tool_name": "mcp__cs-mcp__falcon_search_ngsiem",
                    "arguments": {"repository": "third-party", "query_string": "QUERY_A"}
                },
                {
                    "event": "guard_outcome",
                    "session_id": "sess-secret-1",
                    "call_id": "call-4",
                    "timestamp": "2026-12-10T01:03:01Z",
                    "tool_name": "mcp__cs-mcp__falcon_search_ngsiem",
                    "outcome": "timeout",
                    "arguments": {"repository": "third-party", "query_string": "QUERY_B"}
                },
                // 5. Missing call_id -> missing_identity_events
                {
                    "event": "guard_outcome",
                    "session_id": "sess-secret-1",
                    "timestamp": "2026-12-10T01:04:00Z",
                    "tool_name": "mcp__cs-mcp__falcon_search_ngsiem",
                    "outcome": "timeout",
                    "arguments": {"repository": "third-party", "query_string": "QUERY_C"}
                }
            ]
        });
        let file = TempFile::write("reconcile.json", payload.to_string().as_bytes());
        let report = reconcile(&GuardHealthOptions {
            events_path: &file.0,
            client_filter: Some(GuardEventClient::ClaudeCode),
            server_filter: Some("cs-mcp"),
            inventory: None,
        })
        .unwrap();

        assert_eq!(report.counts.executed_calls, 3);
        assert_eq!(report.counts.blocked_calls, 1);
        assert_eq!(report.counts.explicit_guard_timeouts, 1);
        assert_eq!(report.counts.unobserved_executed_calls, 1);
        assert_eq!(report.counts.unverified_executed_calls, 1);
        assert_eq!(report.unknowns.argument_mismatches, 1);
        assert_eq!(report.unknowns.missing_identity_events, 1);
        assert_eq!(report.coverage.status, CoverageStatus::Partial);
        assert!(!report.coverage.can_determine_all_missed_checks);

        let serialized = serde_json::to_string(&report).unwrap();
        for forbidden in [
            "SENTINEL_QUERY_ONE",
            "SENTINEL_BLOCKED",
            "sess-secret-1",
            "call-1",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "leaked {forbidden}: {serialized}"
            );
        }
    }

    #[test]
    fn rejects_unrecognized_jsonl_instead_of_claiming_zero_timeouts() {
        let raw_log = b"{\"type\":\"assistant\",\"text\":\"not a cqlmatic guard event log\"}\n";
        let file = TempFile::write("raw.jsonl", raw_log);
        let error = reconcile(&GuardHealthOptions {
            events_path: &file.0,
            client_filter: Some(GuardEventClient::ClaudeCode),
            server_filter: Some("cs-mcp"),
            inventory: None,
        })
        .unwrap_err();
        assert_eq!(error.code, "GUARD_HEALTH_INPUT");
    }

    #[test]
    fn matches_prehashed_arguments_and_is_independent_of_event_order() {
        let raw_args =
            json!({"repository": "third-party", "query_string": "#type=synthetic | head(5)"});
        let digest = canonical_object_sha256(raw_args.as_object().unwrap());
        let bad_digest = "0".repeat(64);
        let tool = "mcp__cs-mcp__falcon_search_ngsiem";

        // guard_outcome arrives BEFORE tool_call, using pre-hashed arguments_sha256.
        let payload = json!({
            "format": EVENT_FORMAT,
            "schema_version": 1,
            "client": "claude-code",
            "hook_scope": "paired-hooks",
            "events": [
                {
                    "event": "guard_outcome",
                    "session_id": "s1",
                    "call_id": "c1",
                    "timestamp": "2026-12-10T03:00:05Z",
                    "tool_name": tool,
                    "outcome": "timeout",
                    "arguments_sha256": digest
                },
                {
                    "event": "capture_outcome",
                    "session_id": "s1",
                    "call_id": "c1",
                    "timestamp": "2026-12-10T03:00:06Z",
                    "tool_name": tool,
                    "outcome": "recorded",
                    "arguments_sha256": digest
                },
                {
                    "event": "tool_call",
                    "session_id": "s1",
                    "call_id": "c1",
                    "timestamp": "2026-12-10T03:00:00Z",
                    "tool_name": tool,
                    "arguments": raw_args
                },
                // Inline mismatch: raw arguments disagree with explicit arguments_sha256 on same event.
                {
                    "event": "tool_call",
                    "session_id": "s1",
                    "call_id": "c2",
                    "timestamp": "2026-12-10T03:01:00Z",
                    "tool_name": tool,
                    "arguments": raw_args,
                    "arguments_sha256": bad_digest
                }
            ]
        });
        let file = TempFile::write("prehashed.json", payload.to_string().as_bytes());
        let report = reconcile(&GuardHealthOptions {
            events_path: &file.0,
            client_filter: Some(GuardEventClient::ClaudeCode),
            server_filter: Some("cs-mcp"),
            inventory: None,
        })
        .unwrap();

        assert_eq!(report.counts.executed_calls, 2);
        assert_eq!(report.counts.explicit_guard_timeouts, 1);
        assert_eq!(report.counts.unverified_executed_calls, 1);
        assert_eq!(report.unknowns.argument_mismatches, 1);
        assert_eq!(
            report.capture.matched_call_outcomes.get("recorded"),
            Some(&1)
        );
        assert_eq!(
            report.period.observed_start.as_deref(),
            Some("2026-12-10T03:00:00Z")
        );
        assert_eq!(
            report.period.observed_end.as_deref(),
            Some("2026-12-10T03:01:00Z")
        );
    }

    #[test]
    fn oversize_jsonl_line_is_counted_as_malformed_and_trailing_partial_is_flagged() {
        let header = json!({
            "record": "header",
            "format": EVENT_FORMAT,
            "schema_version": 1,
            "client": "claude-code",
            "hook_scope": "guard-only"
        })
        .to_string();
        let huge = format!(
            "{{\"event\":\"tool_call\",\"pad\":\"{}\"}}",
            "x".repeat(MAX_LINE_BYTES + 16)
        );
        let partial = "{\"event\":\"tool_call\",\"session_id\":\"unfinished";
        let raw = format!("{header}\n{huge}\n{partial}");
        let file = TempFile::write("oversize.jsonl", raw.as_bytes());
        let report = reconcile(&GuardHealthOptions {
            events_path: &file.0,
            client_filter: Some(GuardEventClient::ClaudeCode),
            server_filter: Some("cs-mcp"),
            inventory: None,
        })
        .unwrap();
        assert_eq!(report.unknowns.malformed_records, 1);
        assert!(report.source.truncated_trailing_line);
        assert_eq!(report.coverage.status, CoverageStatus::Indeterminate);
    }
}
