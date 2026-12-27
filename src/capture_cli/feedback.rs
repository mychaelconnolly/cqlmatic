//! Capture visibility, writer-side in-flight progress tracking, bounded check
//! wait/reload coordination, and per-field accepted-search sample summaries.
//!
//! All state lives under `<state>.capture-feedback/` beside the inventory state
//! file so `<state>.captures/` keeps its existing layout and `tally.json` keeps
//! its exact count-map contract. Every file is read through `storage::read_bytes`,
//! written atomically through `storage::Writer`, and stores only field names,
//! scopes, digests, counts and timestamps (never raw rows, values, or queries).

use crate::{
    inventory_cli::{self, default_inventory::Selected},
    setup_cli,
};
use cqlmatic::{
    app, catalog,
    contracts::{Analysis, Diagnostic, EnvironmentId, Scope, Severity},
    discovery,
    inventory::InventoryState,
    language::{ast, parser, plan, validate},
    mcp, sha256_hex, storage,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const FEEDBACK_SCHEMA_VERSION: u32 = 1;
const MAX_META_BYTES: u64 = 16_384;
const MAX_MARKER_BYTES: u64 = 8_192;
const MAX_CHECK_RECORDS_BYTES: u64 = 65_536;
const MAX_ACCEPTED_OUTCOMES_BYTES: u64 = 131_072;
const MAX_CHECK_RECORDS: usize = 64;
const MAX_ACCEPTED_OUTCOMES: usize = 32;
const MAX_RECORDED_FIELDS: usize = 128;
const MAX_CHECK_DIAGNOSTIC_FIELDS: usize = 32;
const MAX_STATUS_IN_FLIGHT_ITEMS: usize = 16;
const ACCEPTED_PREFIX: &str = "Accepted in the query (";
const INVALID_ACCEPT: &str = "CQL_INVALID_ACCEPT";
const UNUSED_ACCEPT: &str = "CQL_UNUSED_ACCEPT";
const UNMAPPED_FIELD: &str = "CQL_UNMAPPED_FIELD";
const UNMAPPED_SOURCE: &str = "CQL_UNMAPPED_SOURCE";

/// Age after which an unlocked progress marker is considered stale.
pub(crate) const STALE_MARKER_AFTER: Duration = Duration::from_secs(60);
/// Default bounded wait in ordinary `cqlmatic check` for a matching in-flight capture.
pub(crate) const DEFAULT_CHECK_WAIT: Duration = Duration::from_millis(1_500);
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Sibling protected directory holding capture telemetry metadata, in-flight
/// progress markers, check acceptance records, and per-field sample outcomes.
pub(crate) fn feedback_directory(state: &Path) -> Option<PathBuf> {
    let mut name = state.file_name()?.to_os_string();
    name.push(".capture-feedback");
    Some(state.with_file_name(name))
}

fn in_flight_directory(feedback_dir: &Path) -> PathBuf {
    feedback_dir.join("in-flight")
}

fn meta_path(feedback_dir: &Path) -> PathBuf {
    feedback_dir.join("meta.json")
}

fn check_records_path(feedback_dir: &Path) -> PathBuf {
    feedback_dir.join("check-records.json")
}

fn accepted_outcomes_path(feedback_dir: &Path) -> PathBuf {
    feedback_dir.join("accepted-outcomes.json")
}

fn epoch_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

/// High-level capture outcome category exposed in status telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum OutcomeCategory {
    Recorded,
    Unchanged,
    Ineligible,
    Failed,
}

impl OutcomeCategory {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Recorded => "recorded",
            Self::Unchanged => "unchanged",
            Self::Ineligible => "ineligible",
            Self::Failed => "failed",
        }
    }
}

/// Classifies raw `tally.json` outcome keys into the four settled status buckets.
pub(crate) fn classify_outcome(outcome: &str) -> OutcomeCategory {
    match outcome {
        "recorded" | "new-source-lead" | "probe-answered" => OutcomeCategory::Recorded,
        "already-covered" | "nothing-new" | "unchanged" => OutcomeCategory::Unchanged,
        "other-view" | "no-rows" | "query-not-read" | "not-creditable" | "no-single-source"
        | "ineligible" => OutcomeCategory::Ineligible,
        "search-failed"
        | "not-recorded"
        | "probe-not-answered"
        | "hook-not-saved"
        | "hook-input-unreadable"
        | "hook-server-not-matched"
        | "failed" => OutcomeCategory::Failed,
        other
            if other.starts_with("hook-")
                || other.starts_with("not-")
                || other.starts_with("probe-not-")
                || other.contains("failed")
                || other.contains("error")
                || other.contains("unreadable") =>
        {
            OutcomeCategory::Failed
        }
        other if other.contains("unchanged") || other.contains("covered") => {
            OutcomeCategory::Unchanged
        }
        other if other.contains("recorded") || other.contains("answered") => {
            OutcomeCategory::Recorded
        }
        _ => OutcomeCategory::Ineligible,
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct CountingPeriodMeta {
    scope: String,
    started_at: Option<String>,
    updated_at: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FeedbackMeta {
    schema_version: u32,
    counting_period: CountingPeriodMeta,
    last_outcome: Option<String>,
    last_category: Option<String>,
    stale_recovered: u64,
}

impl Default for FeedbackMeta {
    fn default() -> Self {
        Self {
            schema_version: FEEDBACK_SCHEMA_VERSION,
            counting_period: CountingPeriodMeta {
                scope: "state-lifetime".into(),
                started_at: None,
                updated_at: None,
            },
            last_outcome: None,
            last_category: None,
            stale_recovered: 0,
        }
    }
}

fn update_meta(state_path: &Path, mutate: impl FnOnce(&mut FeedbackMeta)) {
    let Some(dir) = feedback_directory(state_path) else {
        return;
    };
    if setup_cli::protect_directory(&dir).is_err() {
        return;
    }
    let path = meta_path(&dir);
    let Ok(writer) = super::patiently(|| storage::Writer::acquire(&path)) else {
        return;
    };
    let mut meta = storage::read_bytes(&path, MAX_META_BYTES)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<FeedbackMeta>(&bytes).ok())
        .filter(|meta| meta.schema_version == FEEDBACK_SCHEMA_VERSION)
        .unwrap_or_default();
    mutate(&mut meta);
    if let Ok(bytes) = serde_json::to_vec_pretty(&meta) {
        let _ = writer.commit_bytes(&bytes, MAX_META_BYTES);
    }
}

/// Records counting-period timestamps and latest outcome metadata after `tally.json` commits.
pub(crate) fn record_tally_metadata(state_path: &Path, outcome: &str, tally_existed_before: bool) {
    let now = discovery::timestamp();
    let category = classify_outcome(outcome).as_str().to_owned();
    let outcome = outcome.to_owned();
    update_meta(state_path, move |meta| {
        if meta.counting_period.scope.is_empty() {
            meta.counting_period.scope = "state-lifetime".into();
        }
        if meta.counting_period.started_at.is_none() && !tally_existed_before {
            meta.counting_period.started_at = Some(now.clone());
        }
        meta.counting_period.updated_at = Some(now);
        meta.last_outcome = Some(outcome);
        meta.last_category = Some(category);
    });
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct InFlightMarker {
    schema_version: u32,
    id: String,
    pid: u32,
    started_at: String,
    started_epoch_ms: u64,
    locked: bool,
    repository: String,
    query_sha256: String,
    sources: Vec<Scope>,
    is_probe: bool,
    state_updated_at: String,
    state_captured_count: usize,
}

/// Live writer-side progress guard held while `record()` processes one capture.
pub(crate) struct InFlightGuard {
    directory: PathBuf,
    marker_path: PathBuf,
    writer: Option<storage::Writer>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let _ = storage::remove_in(&self.directory, &self.marker_path);
        #[cfg(unix)]
        if let Some(writer) = self.writer.take() {
            let _ = writer.unlink_lock();
        }
        #[cfg(not(unix))]
        {
            let _ = self.writer.take();
            if let Ok(lock_path) = storage::writer_lock_path(&self.marker_path) {
                let _ = storage::remove_in(&self.directory, &lock_path);
            }
        }
    }
}

/// Marks a capture in progress from the writer side and recovers any crashed markers.
pub(super) fn begin_capture(
    state_path: &Path,
    state: &InventoryState,
    search: &super::Search,
) -> Option<InFlightGuard> {
    let feedback_dir = feedback_directory(state_path)?;
    setup_cli::protect_directory(&feedback_dir).ok()?;
    let in_flight_dir = in_flight_directory(&feedback_dir);
    setup_cli::protect_directory(&in_flight_dir).ok()?;
    let _ = recover_stale_markers(state_path, &in_flight_dir);

    static NEXT_MARKER: AtomicU64 = AtomicU64::new(0);
    let query_sha256 = sha256_hex(search.query.as_bytes());
    let started_epoch_ms = epoch_ms_now();
    let seq = NEXT_MARKER.fetch_add(1, Ordering::Relaxed);
    let id = format!(
        "{}-{}-{}-{}",
        std::process::id(),
        started_epoch_ms,
        seq,
        &query_sha256[..8]
    );
    let marker_path = in_flight_dir.join(format!("{id}.json"));
    let writer = storage::Writer::acquire(&marker_path).ok()?;
    let is_probe = search
        .arguments
        .as_ref()
        .is_some_and(|args| inventory_cli::run_awaiting(state, args).is_some());
    let marker = InFlightMarker {
        schema_version: FEEDBACK_SCHEMA_VERSION,
        id,
        pid: std::process::id(),
        started_at: discovery::timestamp(),
        started_epoch_ms,
        locked: true,
        repository: search.repository.clone(),
        query_sha256,
        sources: query_scopes(&search.query),
        is_probe,
        state_updated_at: state.updated_at.clone(),
        state_captured_count: state.captured_observations.len(),
    };
    let bytes = serde_json::to_vec_pretty(&marker).ok()?;
    if writer.commit_bytes(&bytes, MAX_MARKER_BYTES).is_err() {
        #[cfg(unix)]
        let _ = writer.unlink_lock();
        return None;
    }
    Some(InFlightGuard {
        directory: in_flight_dir,
        marker_path,
        writer: Some(writer),
    })
}

/// Probes a writer lock sidecar without creating or modifying any file.
/// Returns `Some(true)` if a live writer holds it, `Some(false)` if unlocked or
/// absent, and `None` if probing could not be performed (e.g. read-only permissions).
fn is_lock_held(lock_path: &Path) -> Option<bool> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1 | 2);
    }
    let file = match options.open(lock_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Some(false),
        Err(_) => return None,
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            Some(false)
        }
        Err(_) => Some(true),
    }
}

fn marker_expired(marker: &InFlightMarker, path: &Path, now_ms: u64) -> bool {
    let limit_ms = u64::try_from(STALE_MARKER_AFTER.as_millis()).unwrap_or(60_000);
    if marker.started_epoch_ms > 0 {
        return now_ms.saturating_sub(marker.started_epoch_ms) >= limit_ms;
    }
    fs::symlink_metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|age| age >= STALE_MARKER_AFTER)
}

#[derive(Default)]
struct InFlightScan {
    active: Vec<InFlightMarker>,
    stale_paths: Vec<PathBuf>,
}

fn inspect_in_flight(in_flight_dir: &Path) -> InFlightScan {
    let mut scan = InFlightScan::default();
    let Ok(entries) = fs::read_dir(in_flight_dir) else {
        return scan;
    };
    let now_ms = epoch_ms_now();
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| !name.starts_with('.') && name.ends_with(".json"))
        })
        .collect();
    paths.sort();

    for path in paths {
        let lock_path = storage::writer_lock_path(&path).ok();
        let held = lock_path.as_deref().and_then(is_lock_held);
        let parsed = storage::read_bytes(&path, MAX_MARKER_BYTES)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<InFlightMarker>(&bytes).ok())
            .filter(|marker| marker.schema_version == FEEDBACK_SCHEMA_VERSION);
        match parsed {
            Some(marker) => {
                let stale = if marker.locked {
                    match held {
                        Some(true) => false,
                        Some(false) => true,
                        None => marker_expired(&marker, &path, now_ms),
                    }
                } else {
                    marker_expired(&marker, &path, now_ms)
                };
                if stale {
                    scan.stale_paths.push(path);
                } else {
                    scan.active.push(marker);
                }
            }
            None => {
                // Corrupt or unreadable marker whose lock is not held by a live writer.
                if held != Some(true) {
                    scan.stale_paths.push(path);
                }
            }
        }
    }
    scan
}

/// Removes stale progress markers left behind by crashed capture processes.
pub(crate) fn recover_stale_markers(state_path: &Path, in_flight_dir: &Path) -> u64 {
    let scan = inspect_in_flight(in_flight_dir);
    if scan.stale_paths.is_empty() {
        return 0;
    }
    let now_ms = epoch_ms_now();
    let mut recovered = 0u64;
    for path in scan.stale_paths {
        let Ok(writer) = storage::Writer::acquire(&path) else {
            // A live writer now holds this marker.
            continue;
        };
        if !path.is_file() {
            #[cfg(unix)]
            let _ = writer.unlink_lock();
            continue;
        }
        let still_stale = match storage::read_bytes(&path, MAX_MARKER_BYTES)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<InFlightMarker>(&bytes).ok())
            .filter(|marker| marker.schema_version == FEEDBACK_SCHEMA_VERSION)
        {
            Some(marker) => marker.locked || marker_expired(&marker, &path, now_ms),
            None => true,
        };
        if still_stale && storage::remove_in(in_flight_dir, &path).is_ok() {
            recovered = recovered.saturating_add(1);
            #[cfg(unix)]
            let _ = writer.unlink_lock();
            #[cfg(not(unix))]
            {
                drop(writer);
                if let Ok(lock_path) = storage::writer_lock_path(&path) {
                    let _ = storage::remove_in(in_flight_dir, &lock_path);
                }
            }
        }
    }
    if recovered > 0 {
        update_meta(state_path, move |meta| {
            meta.stale_recovered = meta.stale_recovered.saturating_add(recovered);
        });
    }
    recovered
}

fn scopes_overlap(left: &Scope, right: &Scope) -> bool {
    if let (Some(a), Some(b)) = (&left.type_, &right.type_)
        && a != b
    {
        return false;
    }
    if let (Some(a), Some(b)) = (&left.repo, &right.repo)
        && a != b
    {
        return false;
    }
    left.repo.is_some() || left.type_.is_some() || right.repo.is_some() || right.type_.is_some()
}

fn marker_matches_check(
    marker: &InFlightMarker,
    query_sha256: &str,
    scopes: &[Scope],
    view_filter: Option<&str>,
) -> bool {
    if let Some(view) = view_filter
        && marker.repository != view
    {
        return false;
    }
    if marker.query_sha256 == query_sha256 || marker.is_probe {
        return true;
    }
    if scopes.is_empty() || marker.sources.is_empty() {
        return true;
    }
    scopes.iter().any(|query_scope| {
        marker
            .sources
            .iter()
            .any(|marker_scope| scopes_overlap(query_scope, marker_scope))
    })
}

/// Wait state carried across one ordinary `analyze_check` invocation.
pub(crate) struct CaptureWaitState {
    deadline: Instant,
    pub(crate) waited: bool,
    pub(crate) timed_out: bool,
    pub(crate) pending_count: usize,
}

/// Lightweight fingerprint of a committed inventory snapshot used to detect
/// replacement during an ordinary check before saving hints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotFingerprint {
    file_len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev_ino: Option<(u64, u64)>,
    meta_updated_at: Option<String>,
}

impl SnapshotFingerprint {
    pub(crate) fn capture(state_path: &Path) -> Self {
        let meta = fs::symlink_metadata(state_path).ok();
        #[cfg(unix)]
        let dev_ino = meta.as_ref().map(|m| {
            use std::os::unix::fs::MetadataExt;
            (m.dev(), m.ino())
        });
        let feedback_meta = feedback_directory(state_path)
            .and_then(|dir| storage::read_bytes(&meta_path(&dir), MAX_META_BYTES).ok())
            .and_then(|bytes| serde_json::from_slice::<FeedbackMeta>(&bytes).ok());
        Self {
            file_len: meta.as_ref().map_or(0, fs::Metadata::len),
            modified: meta.and_then(|m| m.modified().ok()),
            #[cfg(unix)]
            dev_ino,
            meta_updated_at: feedback_meta.and_then(|m| m.counting_period.updated_at),
        }
    }

    fn disk_changed(&self, state_path: &Path) -> bool {
        let Ok(meta) = fs::symlink_metadata(state_path) else {
            return true;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if Some((meta.dev(), meta.ino())) != self.dev_ino {
                return true;
            }
        }
        if meta.len() != self.file_len || meta.modified().ok() != self.modified {
            return true;
        }
        let feedback_updated = feedback_directory(state_path)
            .and_then(|dir| storage::read_bytes(&meta_path(&dir), MAX_META_BYTES).ok())
            .and_then(|bytes| serde_json::from_slice::<FeedbackMeta>(&bytes).ok())
            .and_then(|m| m.counting_period.updated_at);
        if feedback_updated != self.meta_updated_at {
            return true;
        }
        false
    }
}

/// Waits briefly within the default budget if a matching capture is already in flight.
pub(crate) fn wait_before_check(
    state_path: Option<&Path>,
    query: &str,
    view_filter: Option<&str>,
) -> CaptureWaitState {
    wait_before_check_with_budget(state_path, query, view_filter, DEFAULT_CHECK_WAIT)
}

pub(crate) fn wait_before_check_with_budget(
    state_path: Option<&Path>,
    query: &str,
    view_filter: Option<&str>,
    budget: Duration,
) -> CaptureWaitState {
    let deadline = Instant::now() + budget;
    let mut state = CaptureWaitState {
        deadline,
        waited: false,
        timed_out: false,
        pending_count: 0,
    };
    if let Some(path) = state_path.filter(|path| path.is_file()) {
        wait_for_matching_in_flight(path, query, view_filter, &mut state);
    }
    state
}

fn wait_for_matching_in_flight(
    state_path: &Path,
    query: &str,
    view_filter: Option<&str>,
    wait: &mut CaptureWaitState,
) {
    let Some(feedback_dir) = feedback_directory(state_path) else {
        return;
    };
    let in_flight_dir = in_flight_directory(&feedback_dir);
    if !in_flight_dir.is_dir() {
        return;
    }
    let query_sha256 = sha256_hex(query.as_bytes());
    let scopes = query_scopes(query);
    loop {
        let _ = recover_stale_markers(state_path, &in_flight_dir);
        let scan = inspect_in_flight(&in_flight_dir);
        let matching = scan
            .active
            .iter()
            .filter(|marker| marker_matches_check(marker, &query_sha256, &scopes, view_filter))
            .count();
        if matching == 0 {
            wait.timed_out = false;
            wait.pending_count = 0;
            return;
        }
        let now = Instant::now();
        if now >= wait.deadline {
            wait.timed_out = true;
            wait.pending_count = matching;
            return;
        }
        wait.waited = true;
        let remaining = wait.deadline.saturating_duration_since(now);
        std::thread::sleep(WAIT_POLL_INTERVAL.min(remaining));
    }
}

/// Checks after computing an initial check verdict (and before saving hints) whether
/// a matching capture became active or replaced the inventory snapshot on disk.
pub(crate) fn should_reload_before_hints(
    wait: &mut CaptureWaitState,
    state_path: &Path,
    query: &str,
    view_filter: Option<&str>,
    loaded: &SnapshotFingerprint,
) -> bool {
    if wait.timed_out {
        return false;
    }
    let previously_waited = wait.waited;
    wait_for_matching_in_flight(state_path, query, view_filter, wait);
    if wait.timed_out {
        return false;
    }
    let waited_now = wait.waited && !previously_waited;
    waited_now || loaded.disk_changed(state_path)
}

/// Parsed `// cqlmatic accept CODE: reason` directive from a query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AcceptDirective {
    pub(crate) code: String,
    pub(crate) reason: String,
}

fn after_word<'a>(text: &'a str, word: &str, ends: &str) -> Option<&'a str> {
    let head = text.get(..word.len())?;
    let rest = &text[word.len()..];
    (head.eq_ignore_ascii_case(word)
        && rest
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || ends.contains(c)))
    .then_some(rest)
}

fn parse_accept_comment_text(raw_comment: &str) -> Option<AcceptDirective> {
    let text = raw_comment.trim_start_matches('/').trim();
    let rest = after_word(text, "cqlmatic", "")
        .and_then(|rest| after_word(rest.trim_start(), "accept", ":"))
        .map(str::trim_start)?;
    let (code, reason) = rest.split_once(':')?;
    let (code, reason) = (code.trim(), reason.trim());
    if code.is_empty()
        || !code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        || code == UNUSED_ACCEPT
        || code == INVALID_ACCEPT
        || !app::BLOCKING_DEFECT_CODES.contains(&code)
        || reason.is_empty()
    {
        return None;
    }
    Some(AcceptDirective {
        code: code.to_owned(),
        reason: reason.to_owned(),
    })
}

/// Parses `query` and returns its AST together with valid `// cqlmatic accept` directives.
pub(crate) fn parse_accept_directives(
    query: &str,
) -> Option<(ast::Pipeline, Vec<AcceptDirective>)> {
    let (pipeline, comments) = parser::parse_with_line_comments(query).ok()?;
    let mut directives = Vec::new();
    let mut seen = BTreeSet::new();
    for range in comments {
        if let Some(directive) = parse_accept_comment_text(&query[range])
            && seen.insert(directive.code.clone())
        {
            directives.push(directive);
        }
    }
    Some((pipeline, directives))
}

fn fallback_accept_directives(query: &str) -> Vec<AcceptDirective> {
    let mut directives = Vec::new();
    let mut seen = BTreeSet::new();
    for line in query.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//")
            && let Some(directive) = parse_accept_comment_text(trimmed)
            && seen.insert(directive.code.clone())
        {
            directives.push(directive);
        }
    }
    directives
}

fn is_builtin_field(field: &str) -> bool {
    matches!(
        field,
        "#repo"
            | "#type"
            | "@timestamp"
            | "@rawstring"
            | "@timestamp.nanos"
            | "_count"
            | "_bucket"
            | "_duration"
            | "_index"
            | "_id"
    )
}

fn query_scopes(query: &str) -> Vec<Scope> {
    let Ok(hints) = app::inventory_hints(query) else {
        return Vec::new();
    };
    let mut scopes = Vec::new();
    for hint in hints {
        if !scopes.contains(&hint.source) {
            scopes.push(hint.source);
        }
    }
    scopes
}

fn pack_evidence_version(state: &InventoryState) -> String {
    let payload = json!({
        "target": state.target.as_ref().map(|t| &t.environment),
        "active_pack": state.active_pack.as_ref().map(|p| &p.content_digest),
    });
    let bytes = serde_json::to_vec(&payload).expect("pack evidence version payload serializes");
    sha256_hex(&bytes)
}

/// Deterministic fingerprint of inventory grounding evidence relevant to
/// `CQL_UNMAPPED_FIELD` (excludes hint-only lists like `unverified_leads` and
/// `pending_inventory` so saving check hints does not invalidate the check record).
pub(crate) fn evidence_version(state: &InventoryState) -> String {
    let payload = json!({
        "target": state.target.as_ref().map(|t| &t.environment),
        "active_pack": state.active_pack.as_ref().map(|p| &p.content_digest),
        "sources": state.sources.iter().map(|s| json!({
            "id": s.id,
            "selectors": s.selectors,
            "expected": s.expected,
            "binding": s.binding,
        })).collect::<Vec<_>>(),
        "parsers": state.parsers.iter().map(|p| json!({
            "id": p.id,
            "sha256": p.snapshot.sha256,
        })).collect::<Vec<_>>(),
        "query_observations": state.query_observations.iter().map(|o| json!({
            "id": o.id,
            "source_id": o.source_id,
            "retrieved_at": o.retrieved_at,
            "result_sha256": o.result_sha256,
        })).collect::<Vec<_>>(),
        "captured_observations": state.captured_observations.iter().map(|o| json!({
            "id": o.id,
            "source_id": o.source_id,
            "retrieved_at": o.retrieved_at,
            "result_sha256": o.result_sha256,
        })).collect::<Vec<_>>(),
    });
    let bytes = serde_json::to_vec(&payload).expect("evidence version payload serializes");
    sha256_hex(&bytes)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CheckRecord {
    query_sha256: String,
    repository: String,
    scopes: Vec<Scope>,
    accepted_codes: Vec<String>,
    accepted_fields: Vec<String>,
    evidence_version: String,
    checked_at: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct CheckRecordStore {
    schema_version: u32,
    records: Vec<CheckRecord>,
}

fn extract_fields_from_unmapped_diagnostic(
    message: &str,
    accepted_reason: Option<&str>,
) -> Vec<String> {
    let body = if let Some(reason) = accepted_reason {
        let prefix = format!("{ACCEPTED_PREFIX}{reason}): ");
        message.strip_prefix(&prefix).unwrap_or(message)
    } else if let Some(rest) = message.strip_prefix(ACCEPTED_PREFIX) {
        rest.split_once("): ").map_or(message, |(_, tail)| tail)
    } else {
        message
    };
    let markers = [
        " is not observed",
        " are not observed",
        " was measured in the map",
        " were measured in the map",
        " is ",
        " are ",
        " was ",
        " were ",
    ];
    let head = markers
        .iter()
        .find_map(|marker| body.split_once(marker).map(|(left, _)| left))
        .unwrap_or("");
    // The message writes each name as a query takes it, and a quoted name can hold a comma.
    let (mut quoted, mut escaped) = (false, false);
    let names = head.split(|c| {
        quoted ^= c == '"' && !escaped;
        escaped = c == '\\' && !escaped;
        c == ',' && !quoted
    });
    let mut fields = Vec::new();
    for name in names.map(str::trim) {
        let field = if name.starts_with('"') {
            serde_json::from_str(name).unwrap_or_default()
        } else {
            name.to_owned()
        };
        if !field.contains('*') && plan::checked_field(&field).is_ok() {
            fields.push(field);
        }
    }
    fields
}

/// Persists a bounded check record when an ordinary `cqlmatic check` accepted
/// `CQL_UNMAPPED_FIELD`. Never called from the read-only guard hook.
pub(crate) fn record_check_acceptance(
    state_path: &Path,
    state: &InventoryState,
    query: &str,
    analysis: &Analysis,
) {
    let accepted_unmapped: Vec<&Diagnostic> = analysis
        .diagnostics
        .iter()
        .filter(|d| app::is_accepted_blocking(d) && d.code == UNMAPPED_FIELD)
        .collect();
    if accepted_unmapped.is_empty() {
        return;
    }
    let Some(environment) = state.target.as_ref().map(|target| &target.environment) else {
        return;
    };
    let directives = parse_accept_directives(query)
        .map(|(_, directives)| directives)
        .unwrap_or_else(|| fallback_accept_directives(query));
    let reason = directives
        .iter()
        .find(|d| d.code == UNMAPPED_FIELD)
        .map(|d| d.reason.as_str());
    let mut accepted_fields = BTreeSet::new();
    for diagnostic in accepted_unmapped {
        for field in extract_fields_from_unmapped_diagnostic(&diagnostic.message, reason) {
            accepted_fields.insert(field);
            if accepted_fields.len() >= MAX_RECORDED_FIELDS {
                break;
            }
        }
    }
    if accepted_fields.is_empty() {
        return;
    }
    let Some(dir) = feedback_directory(state_path) else {
        return;
    };
    if setup_cli::protect_directory(&dir).is_err() {
        return;
    }
    let path = check_records_path(&dir);
    let Ok(writer) = super::patiently(|| storage::Writer::acquire(&path)) else {
        return;
    };
    let mut store = storage::read_bytes(&path, MAX_CHECK_RECORDS_BYTES)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<CheckRecordStore>(&bytes).ok())
        .filter(|store| store.schema_version == FEEDBACK_SCHEMA_VERSION)
        .unwrap_or(CheckRecordStore {
            schema_version: FEEDBACK_SCHEMA_VERSION,
            records: Vec::new(),
        });
    let query_sha256 = sha256_hex(query.as_bytes());
    let repository = environment.view.clone();
    store
        .records
        .retain(|r| !(r.query_sha256 == query_sha256 && r.repository == repository));
    store.records.push(CheckRecord {
        query_sha256,
        repository,
        scopes: query_scopes(query),
        accepted_codes: directives.into_iter().map(|d| d.code).collect(),
        accepted_fields: accepted_fields.into_iter().collect(),
        evidence_version: evidence_version(state),
        checked_at: discovery::timestamp(),
    });
    if store.records.len() > MAX_CHECK_RECORDS {
        let excess = store.records.len() - MAX_CHECK_RECORDS;
        store.records.drain(0..excess);
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(&store) {
        let _ = writer.commit_bytes(&bytes, MAX_CHECK_RECORDS_BYTES);
    }
}

fn find_check_record(
    state_path: &Path,
    query_sha256: &str,
    repository: &str,
) -> Option<CheckRecord> {
    let dir = feedback_directory(state_path)?;
    let path = check_records_path(&dir);
    let bytes = storage::read_bytes(&path, MAX_CHECK_RECORDS_BYTES).ok()?;
    let store: CheckRecordStore = serde_json::from_slice(&bytes).ok()?;
    if store.schema_version != FEEDBACK_SCHEMA_VERSION {
        return None;
    }
    store
        .records
        .into_iter()
        .rev()
        .find(|record| record.query_sha256 == query_sha256 && record.repository == repository)
}

struct ProjectionAnalysis<'a> {
    surviving: Option<BTreeSet<&'a str>>,
    mutated: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FieldOutputRelation {
    UnmodifiedOutput,
    ModifiedOrAliased,
    OutsideProjection,
    OpaquePipeline,
}

impl ProjectionAnalysis<'_> {
    fn classify_field(&self, field: &str) -> FieldOutputRelation {
        if self
            .mutated
            .iter()
            .any(|name| app::field_change_covers(name, field))
        {
            return FieldOutputRelation::ModifiedOrAliased;
        }
        match &self.surviving {
            Some(columns) if !columns.contains(field) => FieldOutputRelation::OutsideProjection,
            // An array selector is not a literal key in an indexed result row.
            Some(_) if field.contains("[]") => FieldOutputRelation::OpaquePipeline,
            Some(_) => FieldOutputRelation::UnmodifiedOutput,
            None => FieldOutputRelation::OpaquePipeline,
        }
    }
}

fn exact_field_list(value: &ast::Value) -> Option<BTreeSet<&str>> {
    let names = catalog::static_field_list(value)?;
    if names.is_empty()
        || names
            .iter()
            .any(|name| name.contains(['*', '?']) || plan::checked_field(name).is_err())
    {
        return None;
    }
    Some(names.into_iter().collect())
}

fn direct_args_only(call: &ast::Call) -> bool {
    fn simple(value: &ast::Value) -> bool {
        match value {
            ast::Value::Word(_)
            | ast::Value::String(_)
            | ast::Value::Number(_)
            | ast::Value::Bool(_) => true,
            ast::Value::Array(items) => items.iter().all(simple),
            _ => false,
        }
    }
    call.args.iter().all(|arg| simple(&arg.value))
}

fn literal_regex_pattern(value: &ast::Value) -> Option<&str> {
    match value {
        ast::Value::String(pattern) | ast::Value::Word(pattern) => Some(pattern.as_str()),
        _ => None,
    }
}

fn collect_regex_captures_from_filter(
    filter: &ast::Filter,
    mutated: &mut BTreeSet<String>,
) -> bool {
    match filter {
        ast::Filter::And(items) | ast::Filter::Or(items) => items
            .iter()
            .all(|item| collect_regex_captures_from_filter(item, mutated)),
        ast::Filter::Not(inner) => collect_regex_captures_from_filter(inner, mutated),
        ast::Filter::Compare {
            value: ast::Pattern::Regex { pattern, .. },
            ..
        }
        | ast::Filter::Text(ast::Pattern::Regex { pattern, .. }) => {
            let Ok(info) = validate::regex_analysis(pattern) else {
                return false;
            };
            mutated.extend(info.captures);
            true
        }
        ast::Filter::Compare {
            value: ast::Pattern::Parameter(_),
            ..
        }
        | ast::Filter::Text(ast::Pattern::Parameter(_)) => false,
        ast::Filter::Call(call) => {
            let Some(resolved) = catalog::resolve(call) else {
                return false;
            };
            if !resolved.diagnostics.is_empty() || !is_safe_filter_call(resolved.function.name) {
                return false;
            }
            if resolved.function.name == "regex" {
                let Some(pattern) = resolved
                    .arguments
                    .get("regex")
                    .copied()
                    .and_then(literal_regex_pattern)
                else {
                    return false;
                };
                let Ok(info) = validate::regex_analysis(pattern) else {
                    return false;
                };
                mutated.extend(info.captures);
            }
            true
        }
        ast::Filter::Compare { .. } | ast::Filter::Text(_) | ast::Filter::Bool(_) => true,
    }
}

fn is_safe_filter_call(name: &str) -> bool {
    matches!(
        name,
        "in" | "wildcard"
            | "regex"
            | "cidr"
            | "test"
            | "text:contains"
            | "text:startsWith"
            | "text:endsWith"
            | "math:iqrOutliers"
            | "math:rangeOutliers"
            | "math:stdDevOutliers"
            | "array:contains"
            | "array:regex"
            | "objectArray:exists"
    )
}

// An assigned rename removes its input just like the explicit `as` form.
fn feedback_step(step: &ast::Step) -> Cow<'_, ast::Step> {
    if let ast::Step::Assign { field, value } = step
        && let Some(call) = catalog::aliased_call(field, value)
        && call.name.eq_ignore_ascii_case("rename")
    {
        return Cow::Owned(ast::Step::Call(call));
    }
    step.semantic()
}

fn static_renames<'a>(
    call: &ast::Call,
    resolved: &catalog::ResolvedCall<'a>,
) -> Option<Vec<(&'a str, &'a str)>> {
    if !direct_args_only(call) {
        return None;
    }
    let bindings = catalog::rename_bindings(&resolved.arguments);
    let expected = match resolved.arguments.get("field") {
        Some(ast::Value::Array(pairs)) => pairs.len(),
        _ => 1,
    };
    let valid = |field: &str| !field.contains(['*', '?']) && plan::checked_field(field).is_ok();
    (expected > 0
        && bindings.len() == expected
        && bindings.iter().all(|(src, dst)| valid(src) && valid(dst)))
    .then_some(bindings)
}

/// Start with just the bounded set of sample candidates. Once a source column is
/// removed, a later projection cannot restore evidence for its original value.
fn analyze_output_projection<'a>(
    pipeline: &ast::Pipeline,
    candidates: impl IntoIterator<Item = &'a str>,
) -> ProjectionAnalysis<'a> {
    let mut mutated = BTreeSet::new();
    let surviving = surviving_columns(pipeline, candidates.into_iter().collect(), &mut mutated);
    ProjectionAnalysis { surviving, mutated }
}

fn surviving_columns<'a>(
    pipeline: &ast::Pipeline,
    mut columns: BTreeSet<&'a str>,
    mutated: &mut BTreeSet<String>,
) -> Option<BTreeSet<&'a str>> {
    for step in &pipeline.steps {
        match feedback_step(step).as_ref() {
            ast::Step::Filter(filter) => {
                if !collect_regex_captures_from_filter(filter, mutated) {
                    return None;
                }
            }
            ast::Step::Assign { field, value } => {
                if catalog::assigned_aggregate(value).is_some() {
                    return None;
                }
                mutated.insert(field.clone());
            }
            ast::Step::Call(call) => {
                let resolved = catalog::resolve(call)?;
                if !resolved.diagnostics.is_empty() {
                    return None;
                }
                let args = &resolved.arguments;
                match resolved.function.name {
                    name if is_safe_filter_call(name) => {
                        if name == "regex" {
                            let pattern =
                                args.get("regex").copied().and_then(literal_regex_pattern)?;
                            let info = validate::regex_analysis(pattern).ok()?;
                            mutated.extend(info.captures);
                        }
                    }
                    "head" | "tail" | "sort" if direct_args_only(call) => {}
                    "table" | "select" => {
                        let fields = exact_field_list(args.get("fields")?)?;
                        columns.retain(|field| fields.contains(*field));
                    }
                    "groupBy" | "top" if !args.contains_key("rest") => {
                        let keys = exact_field_list(args.get("field")?)?;
                        let outputs = catalog::grouped_overwrites(call)?;
                        columns.retain(|field| keys.contains(*field));
                        mutated.extend(outputs);
                    }
                    "default" | "drop" => {
                        let is_drop = resolved.function.name == "drop";
                        let arg = if is_drop { "fields" } else { "field" };
                        let patterns = catalog::static_field_list(args.get(arg)?)?;
                        if patterns.is_empty()
                            || patterns.iter().any(|p| plan::checked_field(p).is_err())
                        {
                            return None;
                        }
                        columns.retain(|field| {
                            let matched = patterns.iter().any(|p| {
                                catalog::field_pattern_matches(p, field)
                                    || app::field_change_covers(p, field)
                            });
                            if matched && !is_drop {
                                mutated.insert((*field).to_owned());
                            }
                            !matched
                        });
                    }
                    "rename" => {
                        for (source, target) in static_renames(call, &resolved)? {
                            columns.remove(source);
                            mutated.insert(target.to_owned());
                        }
                    }
                    _ => return None,
                }
            }
            ast::Step::Case(_) | ast::Step::Match { .. } | ast::Step::Link { .. } => return None,
        }
    }
    Some(columns)
}

fn query_inputs(
    query: &str,
    pipeline: &ast::Pipeline,
    repository: Option<&str>,
) -> Vec<app::QueryInputField> {
    app::query_input_fields(pipeline, query, repository)
        .into_iter()
        .filter(|input| !is_builtin_field(&input.field))
        .collect()
}

fn unique_input_fields(inputs: &[app::QueryInputField]) -> Vec<String> {
    let mut fields = BTreeSet::new();
    for input in inputs {
        fields.insert(input.field.clone());
    }
    fields.into_iter().take(MAX_RECORDED_FIELDS).collect()
}

/// Extracts directly requested input fields from a query using ordered input/output
/// flow analysis (excluding produced, dropped-only, default, and unverified outputs).
#[cfg(test)]
fn direct_requested_fields(
    query: &str,
    pipeline: &ast::Pipeline,
    repository: Option<&str>,
) -> Vec<String> {
    unique_input_fields(&query_inputs(query, pipeline, repository))
}

fn outcome_scopes_for_inputs(
    inputs: &[app::QueryInputField],
    target_fields: &[String],
    fallback_query: &str,
) -> (Vec<Scope>, bool) {
    if inputs.is_empty() {
        return (query_scopes(fallback_query), false);
    }
    let relevant: Vec<&app::QueryInputField> = if target_fields.is_empty() {
        inputs.iter().collect()
    } else {
        inputs
            .iter()
            .filter(|input| target_fields.iter().any(|field| field == &input.field))
            .collect()
    };
    if relevant.is_empty() {
        return (query_scopes(fallback_query), false);
    }
    if relevant.iter().any(|input| {
        input.uncertain_source || (input.scope.repo.is_none() && input.scope.type_.is_none())
    }) {
        return (Vec::new(), false);
    }
    let mut scopes = Vec::new();
    for input in &relevant {
        if !scopes.contains(&input.scope) {
            scopes.push(input.scope.clone());
        }
    }
    let scope_relaxed = relevant.iter().any(|input| input.relaxed_type);
    (scopes, scope_relaxed)
}

fn scope_compatible_for_reuse(
    query_scope: &Scope,
    outcome_scope: &Scope,
    status: FieldSampleStatus,
) -> bool {
    if (query_scope.repo.is_none() && query_scope.type_.is_none())
        || (outcome_scope.repo.is_none() && outcome_scope.type_.is_none())
    {
        return false;
    }
    if query_scope.repo == outcome_scope.repo && query_scope.type_ == outcome_scope.type_ {
        return true;
    }
    // Only populated samples from a strictly narrower scope sharing at least one
    // explicit selector may inform a broader scope (never repo -> type, never
    // unrelated repo/type, and never empty-in-sample -> broader scope).
    if status != FieldSampleStatus::Populated {
        return false;
    }
    let shared_repo = query_scope.repo.is_some() && query_scope.repo == outcome_scope.repo;
    let shared_type = query_scope.type_.is_some() && query_scope.type_ == outcome_scope.type_;
    let repo_compatible = query_scope
        .repo
        .as_ref()
        .is_none_or(|r| outcome_scope.repo.as_deref() == Some(r.as_str()));
    let type_compatible = query_scope
        .type_
        .as_ref()
        .is_none_or(|t| outcome_scope.type_.as_deref() == Some(t.as_str()));
    (shared_repo || shared_type) && repo_compatible && type_compatible
}

fn is_populated(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(text) => !text.trim().is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(entries) => !entries.is_empty(),
        _ => true,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum FieldSource {
    CheckRecord,
    QueryCandidates,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum FieldSampleStatus {
    Populated,
    EmptyInSample,
    Indeterminate,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AcceptedFieldSample {
    pub(crate) field: String,
    pub(crate) status: FieldSampleStatus,
    pub(crate) populated_rows: Option<u64>,
    pub(crate) sample_rows: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct AcceptedFieldOutcome {
    pub(crate) query_sha256: String,
    pub(crate) repository: String,
    pub(crate) scopes: Vec<Scope>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) scope_relaxed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pack_evidence_version: Option<String>,
    pub(crate) accepted_codes: Vec<String>,
    pub(crate) field_source: FieldSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) check_evidence_version: Option<String>,
    pub(crate) current_evidence_version: String,
    pub(crate) evidence_changed: bool,
    pub(crate) observed_at: String,
    pub(crate) capture_outcome: String,
    pub(crate) sample_status: String,
    pub(crate) sample_rows: Option<u64>,
    pub(crate) fields: Vec<AcceptedFieldSample>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct AcceptedOutcomeStore {
    schema_version: u32,
    outcomes: Vec<AcceptedFieldOutcome>,
}

/// Evaluates per-field sample counts for an accepted `CQL_UNMAPPED_FIELD` search
/// BEFORE any early return for empty, failed, or ineligible captures.
///
/// An acceptance directive grants no field evidence; this produces only a bounded
/// sample-feedback summary with no raw rows or values.
pub(super) fn evaluate_accepted_fields(
    state_path: &Path,
    state: &InventoryState,
    environment: &EnvironmentId,
    search: &super::Search,
) -> Option<AcceptedFieldOutcome> {
    let parsed = parse_accept_directives(&search.query);
    let directives = match &parsed {
        Some((_, directives)) => directives.clone(),
        None => fallback_accept_directives(&search.query),
    };
    if !directives.iter().any(|d| d.code == UNMAPPED_FIELD) {
        return None;
    }

    let query_sha256 = sha256_hex(search.query.as_bytes());
    let current_ev = evidence_version(state);
    let pack_ev = Some(pack_evidence_version(state));
    let observed_at = discovery::timestamp();
    let accepted_codes: Vec<String> = directives.into_iter().map(|d| d.code).collect();
    let inputs = parsed
        .as_ref()
        .map(|(pipeline, _)| query_inputs(&search.query, pipeline, Some(&search.repository)))
        .unwrap_or_default();
    let current_candidates = unique_input_fields(&inputs);
    let current_candidate_set: BTreeSet<&str> =
        current_candidates.iter().map(String::as_str).collect();

    let matched_record = find_check_record(state_path, &query_sha256, &search.repository);
    let (field_source, check_evidence_version, evidence_changed, target_fields) =
        match matched_record {
            Some(record)
                if record.evidence_version == current_ev && !record.accepted_fields.is_empty() =>
            {
                let validated = if parsed.is_some() {
                    record
                        .accepted_fields
                        .into_iter()
                        .filter(|field| current_candidate_set.contains(field.as_str()))
                        .collect()
                } else {
                    record.accepted_fields
                };
                (
                    FieldSource::CheckRecord,
                    Some(record.evidence_version),
                    false,
                    validated,
                )
            }
            Some(record) => (
                FieldSource::QueryCandidates,
                Some(record.evidence_version),
                true,
                current_candidates,
            ),
            None => (
                FieldSource::QueryCandidates,
                None,
                false,
                current_candidates,
            ),
        };
    let (scopes, scope_relaxed) = if parsed.is_some() {
        outcome_scopes_for_inputs(&inputs, &target_fields, &search.query)
    } else {
        (query_scopes(&search.query), false)
    };

    let make_indeterminate = |sample_rows: Option<u64>, reason: &str| -> Vec<AcceptedFieldSample> {
        target_fields
            .iter()
            .map(|field| AcceptedFieldSample {
                field: field.clone(),
                status: FieldSampleStatus::Indeterminate,
                populated_rows: None,
                sample_rows,
                reason: Some(reason.to_owned()),
            })
            .collect()
    };

    let (sample_status, sample_rows, fields) = if search.repository != environment.view {
        (
            "other-view".to_owned(),
            None,
            make_indeterminate(None, "other-view"),
        )
    } else if parsed.is_none() {
        (
            "unparsed-query".to_owned(),
            None,
            make_indeterminate(None, "query-not-parsed"),
        )
    } else {
        let Some(body) = search.body.as_deref() else {
            return Some(AcceptedFieldOutcome {
                query_sha256,
                repository: search.repository.clone(),
                scopes,
                scope_relaxed,
                pack_evidence_version: pack_ev,
                accepted_codes,
                field_source,
                check_evidence_version,
                current_evidence_version: current_ev,
                evidence_changed,
                observed_at,
                capture_outcome: String::new(),
                sample_status: "search-failed".into(),
                sample_rows: None,
                fields: make_indeterminate(None, "search-failed"),
            });
        };
        match mcp::normalize(body) {
            Err(_) => (
                "search-failed".to_owned(),
                None,
                make_indeterminate(None, "search-failed"),
            ),
            Ok(normalized) if normalized.rows.is_empty() => (
                "zero-rows".to_owned(),
                Some(0),
                make_indeterminate(Some(0), "zero-rows"),
            ),
            Ok(normalized) => {
                let total = normalized.rows.len() as u64;
                let (pipeline, _) = parsed.as_ref().expect("checked parsed is Some");
                let projection =
                    analyze_output_projection(pipeline, target_fields.iter().map(String::as_str));
                let mut evaluated = Vec::with_capacity(target_fields.len());
                for field in &target_fields {
                    match projection.classify_field(field) {
                        FieldOutputRelation::UnmodifiedOutput => {
                            let populated = normalized
                                .rows
                                .iter()
                                .filter(|row| row.get(field).is_some_and(is_populated))
                                .count() as u64;
                            if populated > 0 {
                                evaluated.push(AcceptedFieldSample {
                                    field: field.clone(),
                                    status: FieldSampleStatus::Populated,
                                    populated_rows: Some(populated),
                                    sample_rows: Some(total),
                                    reason: None,
                                });
                            } else {
                                evaluated.push(AcceptedFieldSample {
                                    field: field.clone(),
                                    status: FieldSampleStatus::EmptyInSample,
                                    populated_rows: Some(0),
                                    sample_rows: Some(total),
                                    reason: Some("sampled-emptiness-does-not-prove-absence".into()),
                                });
                            }
                        }
                        FieldOutputRelation::ModifiedOrAliased => {
                            evaluated.push(AcceptedFieldSample {
                                field: field.clone(),
                                status: FieldSampleStatus::Indeterminate,
                                populated_rows: None,
                                sample_rows: Some(total),
                                reason: Some("field-modified-or-aliased".into()),
                            });
                        }
                        FieldOutputRelation::OutsideProjection => {
                            evaluated.push(AcceptedFieldSample {
                                field: field.clone(),
                                status: FieldSampleStatus::Indeterminate,
                                populated_rows: None,
                                sample_rows: Some(total),
                                reason: Some("outside-output-projection".into()),
                            });
                        }
                        FieldOutputRelation::OpaquePipeline => {
                            evaluated.push(AcceptedFieldSample {
                                field: field.clone(),
                                status: FieldSampleStatus::Indeterminate,
                                populated_rows: None,
                                sample_rows: Some(total),
                                reason: Some("output-shape-indeterminate".into()),
                            });
                        }
                    }
                }
                ("sampled".to_owned(), Some(total), evaluated)
            }
        }
    };

    Some(AcceptedFieldOutcome {
        query_sha256,
        repository: search.repository.clone(),
        scopes,
        scope_relaxed,
        pack_evidence_version: pack_ev,
        accepted_codes,
        field_source,
        check_evidence_version,
        current_evidence_version: current_ev,
        evidence_changed,
        observed_at,
        capture_outcome: String::new(),
        sample_status,
        sample_rows,
        fields,
    })
}

/// Atomically stores a bounded accepted-field outcome in `<state>.capture-feedback/`.
pub(crate) fn store_accepted_outcome(state_path: &Path, outcome: AcceptedFieldOutcome) {
    let Some(dir) = feedback_directory(state_path) else {
        return;
    };
    if setup_cli::protect_directory(&dir).is_err() {
        return;
    }
    let path = accepted_outcomes_path(&dir);
    let Ok(writer) = super::patiently(|| storage::Writer::acquire(&path)) else {
        return;
    };
    let mut store = storage::read_bytes(&path, MAX_ACCEPTED_OUTCOMES_BYTES)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<AcceptedOutcomeStore>(&bytes).ok())
        .filter(|store| store.schema_version == FEEDBACK_SCHEMA_VERSION)
        .unwrap_or(AcceptedOutcomeStore {
            schema_version: FEEDBACK_SCHEMA_VERSION,
            outcomes: Vec::new(),
        });
    store.outcomes.push(outcome);
    if store.outcomes.len() > MAX_ACCEPTED_OUTCOMES {
        let excess = store.outcomes.len() - MAX_ACCEPTED_OUTCOMES;
        store.outcomes.drain(0..excess);
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(&store) {
        let _ = writer.commit_bytes(&bytes, MAX_ACCEPTED_OUTCOMES_BYTES);
    }
}

fn load_accepted_outcomes(state_path: &Path) -> Vec<AcceptedFieldOutcome> {
    let Some(dir) = feedback_directory(state_path) else {
        return Vec::new();
    };
    let path = accepted_outcomes_path(&dir);
    let Ok(bytes) = storage::read_bytes(&path, MAX_ACCEPTED_OUTCOMES_BYTES) else {
        return Vec::new();
    };
    let Ok(store) = serde_json::from_slice::<AcceptedOutcomeStore>(&bytes) else {
        return Vec::new();
    };
    if store.schema_version != FEEDBACK_SCHEMA_VERSION {
        return Vec::new();
    }
    store.outcomes
}

fn info(code: &str, message: impl Into<String>) -> Diagnostic {
    let mut diagnostic = Diagnostic::error(code, message);
    diagnostic.severity = Severity::Info;
    diagnostic
}

fn format_scope_list(scopes: &[Scope]) -> String {
    if scopes.is_empty() {
        return "unscoped query".into();
    }
    scopes
        .iter()
        .map(|scope| {
            let parts: Vec<String> = [
                scope
                    .repo
                    .as_ref()
                    .map(|r| format!("#repo={}", ast::quote(r))),
                scope
                    .type_
                    .as_ref()
                    .map(|t| format!("#type={}", ast::quote(t))),
            ]
            .into_iter()
            .flatten()
            .collect();
            if parts.is_empty() {
                "unscoped".into()
            } else {
                parts.join(" ")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn human_indeterminate_reason(reason: Option<&str>) -> &'static str {
    match reason {
        Some("outside-output-projection") => "field is outside the query's output projection",
        Some("field-modified-or-aliased") => "field was modified, defaulted, or aliased",
        Some("output-shape-indeterminate") => {
            "query output shape does not expose unmodified fields"
        }
        Some("zero-rows") => "search returned zero rows",
        Some("search-failed") => "search failed or returned an unreadable response",
        Some("other-view") => "search targeted a different view",
        Some("query-not-parsed") => "executed query could not be parsed",
        _ => "sample count could not be determined",
    }
}

/// Appends capture wait/snapshot notices and per-field accepted sample
/// summaries to an ordinary `cqlmatic check` result.
pub(crate) fn append_check_feedback(
    selected: &Selected,
    state: &InventoryState,
    query: &str,
    wait: &CaptureWaitState,
    analysis: &mut Analysis,
) {
    let state_path = selected.path.as_path();
    let snapshot_desc = format!(
        "updated {}, {} captured observation(s)",
        state.updated_at,
        state.captured_observations.len()
    );
    if wait.timed_out {
        analysis.diagnostics.push(info(
            "CQL_CAPTURE_PENDING",
            format!(
                "Capture is still in progress ({} matching in-flight); bounded wait expired and this check used the last committed snapshot ({snapshot_desc}). Retry `cqlmatic check` after capture finishes.",
                wait.pending_count
            ),
        ));
    } else if wait.waited {
        analysis.diagnostics.push(info(
            "CQL_CAPTURE_WAIT_SETTLED",
            format!(
                "Waited for a matching in-flight capture and checked against the reloaded snapshot ({snapshot_desc})."
            ),
        ));
    } else {
        let captures_dir = super::captures_directory(state_path);
        let hooks_configured = super::hook_note(selected).is_some();
        let tally_exists = captures_dir
            .as_ref()
            .is_some_and(|dir| dir.join("tally.json").is_file());
        let has_unmapped = analysis.diagnostics.iter().any(|d| {
            d.severity == Severity::Warning
                && matches!(d.code.as_str(), UNMAPPED_FIELD | UNMAPPED_SOURCE)
        }) || !analysis.grounding.missing.is_empty();
        if (hooks_configured || tally_exists) && has_unmapped {
            analysis.diagnostics.push(info(
                "CQL_CAPTURE_SNAPSHOT",
                format!(
                    "Checked against the last committed snapshot ({snapshot_desc}); no matching capture was in progress (if an asynchronous capture hook has not started yet, check again after it commits)."
                ),
            ));
        }
    }

    let Some(environment) = state.target.as_ref().map(|target| &target.environment) else {
        return;
    };
    let outcomes = load_accepted_outcomes(state_path);
    if outcomes.is_empty() {
        return;
    }
    let query_sha256 = sha256_hex(query.as_bytes());
    let Some((pipeline, directives)) = parse_accept_directives(query) else {
        return;
    };
    let has_accept_unmapped = directives.iter().any(|d| d.code == UNMAPPED_FIELD);
    let accept_reason = directives
        .iter()
        .find(|d| d.code == UNMAPPED_FIELD)
        .map(|d| d.reason.as_str());
    let inputs = query_inputs(query, &pipeline, Some(&environment.view));
    let query_fields: BTreeSet<&str> = inputs.iter().map(|input| input.field.as_str()).collect();
    if query_fields.is_empty() {
        return;
    }
    // Per-field unambiguous scope in the current query (`None` when unscoped,
    // uncertain, or spanning conflicting branch scopes).
    let mut field_scopes: BTreeMap<&str, Option<(Scope, bool)>> = BTreeMap::new();
    for input in &inputs {
        let entry = if input.uncertain_source
            || (input.scope.repo.is_none() && input.scope.type_.is_none())
        {
            None
        } else {
            Some((input.scope.clone(), input.relaxed_type))
        };
        field_scopes
            .entry(input.field.as_str())
            .and_modify(|existing| {
                if *existing != entry {
                    *existing = None;
                }
            })
            .or_insert(entry);
    }
    let current_pack_ev = pack_evidence_version(state);

    let sample_applies = |outcome: &AcceptedFieldOutcome, sample: &AcceptedFieldSample| -> bool {
        // Always revalidate saved candidates against the current query's genuine input set,
        // even when `query_sha256` matches an earlier outcome.
        if !query_fields.contains(sample.field.as_str()) {
            return false;
        }
        if outcome
            .pack_evidence_version
            .as_deref()
            .is_some_and(|saved| saved != current_pack_ev)
        {
            return false;
        }
        if outcome.query_sha256 == query_sha256 {
            return true;
        }
        if outcome.scope_relaxed {
            return false;
        }
        let [outcome_scope] = outcome.scopes.as_slice() else {
            return false;
        };
        let Some(Some((query_scope, false))) = field_scopes.get(sample.field.as_str()) else {
            return false;
        };
        scope_compatible_for_reuse(query_scope, outcome_scope, sample.status)
    };

    let matched = outcomes.into_iter().rev().find(|outcome| {
        outcome.repository == environment.view
            && !outcome.fields.is_empty()
            && outcome
                .fields
                .iter()
                .any(|sample| sample_applies(outcome, sample))
    });
    let Some(outcome) = matched else {
        return;
    };

    let relevant_fields: Vec<&AcceptedFieldSample> = outcome
        .fields
        .iter()
        .filter(|sample| sample_applies(&outcome, sample))
        .take(MAX_CHECK_DIAGNOSTIC_FIELDS)
        .collect();
    if relevant_fields.is_empty() {
        return;
    }

    let unmapped_diag_fields: BTreeSet<String> = analysis
        .diagnostics
        .iter()
        .filter(|d| d.code == UNMAPPED_FIELD)
        .flat_map(|d| extract_fields_from_unmapped_diagnostic(&d.message, accept_reason))
        .collect();
    let has_unused_unmapped_accept = analysis
        .diagnostics
        .iter()
        .any(|d| d.code == UNUSED_ACCEPT && d.message.contains(UNMAPPED_FIELD));
    let has_field_concern = has_unused_unmapped_accept
        || relevant_fields
            .iter()
            .any(|sample| unmapped_diag_fields.contains(&sample.field))
        || !analysis.grounding.missing.is_empty();
    if outcome.query_sha256 != query_sha256 && !has_accept_unmapped && !has_field_concern {
        return;
    }

    let scope_label = format_scope_list(&outcome.scopes);
    for sample in relevant_fields {
        let field = ast::field(&sample.field);
        let prefix = match outcome.field_source {
            FieldSource::CheckRecord => format!(
                "Accepted field {field} (scope {scope_label}, observed {})",
                outcome.observed_at
            ),
            FieldSource::QueryCandidates if outcome.evidence_changed => format!(
                "Query candidate field {field} (scope {scope_label}, observed {}; inventory evidence changed during search, warning origin not verified)",
                outcome.observed_at
            ),
            FieldSource::QueryCandidates => format!(
                "Query candidate field {field} (scope {scope_label}, observed {}; no matching check record, warning origin not verified)",
                outcome.observed_at
            ),
        };
        let detail = match sample.status {
            FieldSampleStatus::Populated => format!(
                "populated in {}/{} returned sample row(s).",
                sample.populated_rows.unwrap_or(0),
                sample.sample_rows.unwrap_or(0)
            ),
            FieldSampleStatus::EmptyInSample => format!(
                "empty in the returned sample (0/{} populated). Sampled emptiness does not prove source absence.",
                sample.sample_rows.unwrap_or(0)
            ),
            FieldSampleStatus::Indeterminate => format!(
                "indeterminate ({}).",
                human_indeterminate_reason(sample.reason.as_deref())
            ),
        };
        analysis.diagnostics.push(info(
            "CQL_CAPTURE_FIELD_SAMPLE",
            format!("{prefix}: {detail}"),
        ));
    }
}

/// Read-only capture telemetry and accepted-field feedback snapshot for `status`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct CaptureStatus {
    pub(crate) telemetry_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) unavailable_reason: Option<&'static str>,
    pub(crate) hooks_configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tally_path: Option<String>,
    pub(crate) counting_period: Option<CountingPeriodView>,
    pub(crate) counts: Option<CaptureCounts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) outcomes: Option<BTreeMap<String, u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    check_disagreements: Option<CheckDisagreements>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) last_outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) last_category: Option<String>,
    pub(crate) in_flight: InFlightStatus,
    pub(crate) last_committed_snapshot: CommittedSnapshotView,
    pub(crate) accepted_field_outcomes: Vec<AcceptedFieldOutcome>,
    pub(crate) note: String,
}

#[derive(Clone, Debug, Default, Serialize)]
struct CheckDisagreements {
    searches: u64,
    diagnostics: BTreeMap<String, u64>,
}

#[derive(Default, Serialize, Deserialize)]
struct DisagreementTally {
    legacy: BTreeMap<String, u64>,
    counts: BTreeMap<String, u64>,
}

const MAX_DISAGREEMENT_KEYS: usize = 128;

pub(crate) fn legacy_check_disagreements(
    outcomes: &mut BTreeMap<String, u64>,
) -> BTreeMap<String, u64> {
    let mut legacy = BTreeMap::<String, u64>::new();
    outcomes.retain(|outcome, count| {
        let Some(label) = outcome.strip_prefix(super::CHECK_DISAGREEMENT) else {
            return true;
        };
        let (code, function) = label.split_once(' ').unwrap_or((label, ""));
        let key = if code.starts_with("CQL_")
            && code.len() <= 64
            && code
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
        {
            let name = catalog::legacy_function(function)
                .map(|(alias, _)| alias)
                .or_else(|| catalog::function(function).map(|function| function.name));
            name.map_or_else(|| code.to_owned(), |name| format!("{code} {name}"))
        } else {
            "other diagnostics".into()
        };
        let total = legacy.entry(key).or_default();
        *total = total.saturating_add(*count);
        false
    });
    legacy
}

impl DisagreementTally {
    fn merge_legacy(&mut self, legacy: BTreeMap<String, u64>) {
        // The old keys can still be present if a writer stopped before replacing the outcome map.
        for (label, count) in legacy {
            let entry = self.legacy.entry(label).or_default();
            *entry = (*entry).max(count);
        }
    }

    fn report(mut self) -> CheckDisagreements {
        for (label, count) in self.counts {
            let total = self.legacy.entry(label).or_default();
            *total = total.saturating_add(count);
        }
        CheckDisagreements {
            searches: self.legacy.values().copied().fold(0, u64::saturating_add),
            diagnostics: self.legacy,
        }
    }
}

fn disagreements_path(directory: &Path) -> PathBuf {
    directory.join("check-disagreements.json")
}

fn read_disagreements(path: &Path) -> Result<DisagreementTally, Diagnostic> {
    if fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        return Ok(DisagreementTally::default());
    }
    let bytes = storage::read_bytes(path, super::MAX_TALLY_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|_| {
        Diagnostic::error("CAPTURE_TALLY", "Check disagreement tally is invalid JSON.")
    })
}

/// The outcome-map writer lock serializes both migration and capture updates.
pub(crate) fn store_check_disagreements(
    state: &Path,
    legacy: BTreeMap<String, u64>,
    label: Option<&str>,
) -> Result<(), Diagnostic> {
    let directory = feedback_directory(state).ok_or_else(|| {
        Diagnostic::error(
            "CAPTURE_TALLY",
            "Check disagreement tally path cannot be resolved.",
        )
    })?;
    setup_cli::protect_directory(&directory)?;
    let path = disagreements_path(&directory);
    let writer = super::patiently(|| storage::Writer::acquire(&path))?;
    let mut tally = read_disagreements(&path)?;
    tally.merge_legacy(legacy);
    if let Some(label) = label {
        let label = if tally.counts.len() >= MAX_DISAGREEMENT_KEYS - 1
            && !tally.counts.contains_key(label)
        {
            "other diagnostics"
        } else {
            label
        };
        let count = tally.counts.entry(label.into()).or_default();
        *count = count.saturating_add(1);
    }
    let bytes = serde_json::to_vec_pretty(&tally).expect("Check disagreement tally serializes");
    writer.commit_bytes(&bytes, super::MAX_TALLY_BYTES)
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CountingPeriodView {
    pub(crate) scope: String,
    pub(crate) started_at: Option<String>,
    pub(crate) updated_at: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CaptureCounts {
    pub(crate) recorded: u64,
    pub(crate) unchanged: u64,
    pub(crate) ineligible: u64,
    pub(crate) failed: u64,
    pub(crate) in_flight: u64,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct InFlightItemView {
    pub(crate) started_at: String,
    pub(crate) repository: String,
    pub(crate) query_sha256: String,
    pub(crate) sources: Vec<Scope>,
    pub(crate) is_probe: bool,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct InFlightStatus {
    pub(crate) active: usize,
    pub(crate) stale: usize,
    pub(crate) stale_recovered: u64,
    pub(crate) items: Vec<InFlightItemView>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CommittedSnapshotView {
    pub(crate) updated_at: String,
    pub(crate) captured_observations: usize,
}

/// Reads capture telemetry, in-flight markers, and accepted-field outcomes
/// strictly read-only (creates or modifies no files or directories).
pub(crate) fn read_status(selected: &Selected, state: &InventoryState) -> CaptureStatus {
    let state_path = selected.path.as_path();
    let captures_dir = super::captures_directory(state_path);
    let tally_file = captures_dir.as_ref().map(|dir| dir.join("tally.json"));
    let hooks_configured = super::hook_note(selected).is_some();

    let feedback_dir = feedback_directory(state_path);
    let meta = feedback_dir
        .as_ref()
        .and_then(|dir| storage::read_bytes(&meta_path(dir), MAX_META_BYTES).ok())
        .and_then(|bytes| serde_json::from_slice::<FeedbackMeta>(&bytes).ok())
        .filter(|meta| meta.schema_version == FEEDBACK_SCHEMA_VERSION);
    let stale_recovered = meta.as_ref().map_or(0, |m| m.stale_recovered);

    let scan = feedback_dir
        .as_ref()
        .map(|dir| inspect_in_flight(&in_flight_directory(dir)))
        .unwrap_or_default();
    let active_count = scan.active.len();
    let stale_count = scan.stale_paths.len();
    let in_flight_items = scan
        .active
        .into_iter()
        .take(MAX_STATUS_IN_FLIGHT_ITEMS)
        .map(|marker| InFlightItemView {
            started_at: marker.started_at,
            repository: marker.repository,
            query_sha256: marker.query_sha256,
            sources: marker.sources,
            is_probe: marker.is_probe,
        })
        .collect();

    let mut legacy_disagreements = BTreeMap::new();
    let (telemetry_status, unavailable_reason, counts, outcomes, counting_period) =
        match tally_file.as_deref() {
            None => (
                "unavailable",
                Some("tally-path-unresolved"),
                None,
                None,
                None,
            ),
            Some(path) => match fs::symlink_metadata(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    ("unavailable", Some("no-tally-recorded"), None, None, None)
                }
                Err(_) => ("unavailable", Some("tally-unreadable"), None, None, None),
                Ok(_) => match storage::read_bytes(path, super::MAX_TALLY_BYTES) {
                    Err(_) => ("unavailable", Some("tally-unreadable"), None, None, None),
                    Ok(bytes) => match serde_json::from_slice::<BTreeMap<String, u64>>(&bytes) {
                        Err(_) => ("unavailable", Some("tally-invalid"), None, None, None),
                        Ok(mut raw_counts) => {
                            let mut recorded = 0u64;
                            let mut unchanged = 0u64;
                            let mut ineligible = 0u64;
                            let mut failed = 0u64;
                            legacy_disagreements = legacy_check_disagreements(&mut raw_counts);
                            for (key, value) in &raw_counts {
                                match classify_outcome(key) {
                                    OutcomeCategory::Recorded => {
                                        recorded = recorded.saturating_add(*value);
                                    }
                                    OutcomeCategory::Unchanged => {
                                        unchanged = unchanged.saturating_add(*value);
                                    }
                                    OutcomeCategory::Ineligible => {
                                        ineligible = ineligible.saturating_add(*value);
                                    }
                                    OutcomeCategory::Failed => {
                                        failed = failed.saturating_add(*value);
                                    }
                                }
                            }
                            let period = meta.as_ref().map_or_else(
                                || CountingPeriodView {
                                    scope: "state-lifetime".into(),
                                    started_at: None,
                                    updated_at: None,
                                },
                                |m| CountingPeriodView {
                                    scope: if m.counting_period.scope.is_empty() {
                                        "state-lifetime".into()
                                    } else {
                                        m.counting_period.scope.clone()
                                    },
                                    started_at: m.counting_period.started_at.clone(),
                                    updated_at: m.counting_period.updated_at.clone(),
                                },
                            );
                            (
                                "available",
                                None,
                                Some(CaptureCounts {
                                    recorded,
                                    unchanged,
                                    ineligible,
                                    failed,
                                    in_flight: active_count as u64,
                                }),
                                Some(raw_counts),
                                Some(period),
                            )
                        }
                    },
                },
            },
        };

    let accepted_field_outcomes = load_accepted_outcomes(state_path);
    let note = if active_count > 0 {
        format!(
            "{active_count} capture(s) currently in progress; showing the last committed snapshot (updated {}, {} captured observation(s)) until active writes commit.",
            state.updated_at,
            state.captured_observations.len()
        )
    } else if telemetry_status == "unavailable" {
        match unavailable_reason {
            Some("no-tally-recorded") if hooks_configured => format!(
                "Capture hook is installed, but no capture tally has been recorded yet; showing the last committed snapshot (updated {}, {} captured observation(s)) without claiming capture failed or completed.",
                state.updated_at,
                state.captured_observations.len()
            ),
            Some("no-tally-recorded") => format!(
                "No capture tally has been recorded yet; showing the last committed snapshot (updated {}, {} captured observation(s)) without claiming capture failed or completed.",
                state.updated_at,
                state.captured_observations.len()
            ),
            Some("tally-invalid") => {
                "Capture tally file is invalid JSON; capture counts are unavailable.".into()
            }
            Some("tally-unreadable") => {
                "Capture tally file could not be read; capture counts are unavailable.".into()
            }
            _ => "Capture telemetry is unavailable.".into(),
        }
    } else {
        format!(
            "Capture counts cover the lifetime of this inventory state; showing the last committed snapshot (updated {}, {} captured observation(s)). Asynchronous hook runs appear only after they start and commit.",
            state.updated_at,
            state.captured_observations.len()
        )
    };

    let mut disagreement_tally = feedback_dir
        .as_deref()
        .and_then(|dir| read_disagreements(&disagreements_path(dir)).ok())
        .unwrap_or_default();
    disagreement_tally.merge_legacy(legacy_disagreements);
    let check_disagreements = disagreement_tally.report();
    CaptureStatus {
        telemetry_status,
        unavailable_reason,
        hooks_configured,
        tally_path: tally_file.map(|p| p.to_string_lossy().into_owned()),
        counting_period,
        counts,
        outcomes,
        check_disagreements: (check_disagreements.searches > 0).then_some(check_disagreements),
        last_outcome: meta.as_ref().and_then(|m| m.last_outcome.clone()),
        last_category: meta.as_ref().and_then(|m| m.last_category.clone()),
        in_flight: InFlightStatus {
            active: active_count,
            stale: stale_count,
            stale_recovered,
            items: in_flight_items,
        },
        last_committed_snapshot: CommittedSnapshotView {
            updated_at: state.updated_at.clone(),
            captured_observations: state.captured_observations.len(),
        },
        accepted_field_outcomes,
        note,
    }
}

pub(crate) fn status_json(status: &CaptureStatus) -> Value {
    serde_json::to_value(status).expect("CaptureStatus serializes")
}

/// Fixed-vocabulary, path-free, bounded capture status for `status --json --brief`.
/// Returns `None` when no capture hook, tally, in-flight marker, or accepted outcome exists.
pub(crate) fn status_brief_json(status: &CaptureStatus) -> Option<Value> {
    if !status.hooks_configured
        && status.telemetry_status == "unavailable"
        && status.unavailable_reason == Some("no-tally-recorded")
        && status.in_flight.active == 0
        && status.in_flight.stale == 0
        && status.in_flight.stale_recovered == 0
        && status.accepted_field_outcomes.is_empty()
    {
        return None;
    }
    let mut obj = json!({
        "telemetry": status.telemetry_status,
        "in_flight": status.in_flight.active,
        "stale_in_flight": status.in_flight.stale,
        "accepted_outcomes": status.accepted_field_outcomes.len(),
    });
    if let Some(counts) = &status.counts {
        obj["recorded"] = json!(counts.recorded);
        obj["unchanged"] = json!(counts.unchanged);
        obj["ineligible"] = json!(counts.ineligible);
        obj["failed"] = json!(counts.failed);
    } else if let Some(reason) = status.unavailable_reason {
        obj["reason"] = json!(reason);
    }
    if let Some(disagreements) = &status.check_disagreements {
        obj["check_disagreements"] = json!(disagreements.searches);
    }
    Some(obj)
}

/// Renders human-readable capture telemetry and accepted-field sample summaries for `status`.
pub(crate) fn render_text(out: &mut impl Write, status: &CaptureStatus) -> io::Result<()> {
    match &status.counts {
        Some(counts) => {
            let period = status.counting_period.as_ref().map_or_else(
                || "state-lifetime".into(),
                |p| match (&p.started_at, &p.updated_at) {
                    (Some(start), Some(end)) => format!("{} ({start}..{end})", p.scope),
                    (None, Some(end)) => format!("{} (through {end})", p.scope),
                    _ => p.scope.clone(),
                },
            );
            writeln!(
                out,
                "Capture telemetry ({period}): recorded {}, unchanged {}, ineligible {}, failed {}, in-flight {}",
                counts.recorded,
                counts.unchanged,
                counts.ineligible,
                counts.failed,
                counts.in_flight
            )?;
        }
        None => {
            writeln!(
                out,
                "Capture telemetry: unavailable ({}); in-flight: {}",
                status.unavailable_reason.unwrap_or("unknown"),
                status.in_flight.active
            )?;
        }
    }
    if status.in_flight.stale > 0 || status.in_flight.stale_recovered > 0 {
        writeln!(
            out,
            "Capture progress markers: stale {}, recovered {}",
            status.in_flight.stale, status.in_flight.stale_recovered
        )?;
    }
    if status.hooks_configured || status.counts.is_some() || status.in_flight.active > 0 {
        writeln!(out, "Capture note: {}", status.note)?;
    }
    if let Some(disagreements) = &status.check_disagreements {
        let labels: Vec<_> = disagreements
            .diagnostics
            .iter()
            .take(5)
            .map(|(diagnostic, count)| format!("{} ({count})", ast::visible(diagnostic)))
            .collect();
        let remaining = disagreements.diagnostics.len().saturating_sub(labels.len());
        let suffix = if remaining == 0 {
            String::new()
        } else {
            format!(", {remaining} more in status --json")
        };
        writeln!(
            out,
            "{} searches ran although check did not accept them: {}{suffix}",
            disagreements.searches,
            labels.join(", ")
        )?;
    }
    for outcome in status.accepted_field_outcomes.iter().rev().take(5) {
        let origin = match outcome.field_source {
            FieldSource::CheckRecord => "matched check record",
            FieldSource::QueryCandidates if outcome.evidence_changed => {
                "query candidates (evidence changed during search)"
            }
            FieldSource::QueryCandidates => "query candidates (no matching check record)",
        };
        let fields: Vec<String> = outcome
            .fields
            .iter()
            .map(|sample| match sample.status {
                FieldSampleStatus::Populated => format!(
                    "{}=populated({}/{})",
                    ast::field(&sample.field),
                    sample.populated_rows.unwrap_or(0),
                    sample.sample_rows.unwrap_or(0)
                ),
                FieldSampleStatus::EmptyInSample => format!(
                    "{}=empty-in-sample(0/{})",
                    ast::field(&sample.field),
                    sample.sample_rows.unwrap_or(0)
                ),
                FieldSampleStatus::Indeterminate => format!(
                    "{}=indeterminate({})",
                    ast::field(&sample.field),
                    sample.reason.as_deref().unwrap_or("unknown")
                ),
            })
            .collect();
        writeln!(
            out,
            "Accepted-field sample [{} | {} | {} | {}]: {}",
            outcome.observed_at,
            format_scope_list(&outcome.scopes),
            origin,
            outcome.capture_outcome,
            fields.join(", ")
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_classification_covers_recorded_unchanged_ineligible_and_failed() {
        assert_eq!(classify_outcome("recorded"), OutcomeCategory::Recorded);
        assert_eq!(
            classify_outcome("new-source-lead"),
            OutcomeCategory::Recorded
        );
        assert_eq!(
            classify_outcome("probe-answered"),
            OutcomeCategory::Recorded
        );
        assert_eq!(
            classify_outcome("already-covered"),
            OutcomeCategory::Unchanged
        );
        assert_eq!(classify_outcome("nothing-new"), OutcomeCategory::Unchanged);
        assert_eq!(classify_outcome("unchanged"), OutcomeCategory::Unchanged);
        assert_eq!(
            classify_outcome("not-creditable"),
            OutcomeCategory::Ineligible
        );
        assert_eq!(classify_outcome("no-rows"), OutcomeCategory::Ineligible);
        assert_eq!(classify_outcome("other-view"), OutcomeCategory::Ineligible);
        assert_eq!(
            classify_outcome("no-single-source"),
            OutcomeCategory::Ineligible
        );
        assert_eq!(
            classify_outcome("query-not-read"),
            OutcomeCategory::Ineligible
        );
        assert_eq!(classify_outcome("search-failed"), OutcomeCategory::Failed);
        assert_eq!(classify_outcome("not-recorded"), OutcomeCategory::Failed);
        assert_eq!(
            classify_outcome("probe-not-answered"),
            OutcomeCategory::Failed
        );
        assert_eq!(
            classify_outcome("hook-input-unreadable"),
            OutcomeCategory::Failed
        );
        assert_eq!(classify_outcome("hook-not-saved"), OutcomeCategory::Failed);
        assert_eq!(
            classify_outcome("hook-server-not-matched"),
            OutcomeCategory::Failed
        );
    }

    #[test]
    fn projection_analysis_distinguishes_unmodified_projected_modified_and_opaque() {
        let analyze = |q: &str| {
            let (pipeline, _) = parser::parse_with_line_comments(q).unwrap();
            analyze_output_projection(&pipeline, ["A", "B", "C", "bar"])
        };
        let renamed = analyze("foo := rename(bar) | head(10)");
        assert_eq!(
            renamed.classify_field("bar"),
            FieldOutputRelation::OutsideProjection
        );
        let table = analyze("#type=synthetic B=* | table([A, C]) | head(10)");
        assert_eq!(
            table.classify_field("A"),
            FieldOutputRelation::UnmodifiedOutput
        );
        assert_eq!(
            table.classify_field("C"),
            FieldOutputRelation::UnmodifiedOutput
        );
        assert_eq!(
            table.classify_field("B"),
            FieldOutputRelation::OutsideProjection
        );

        let grouped = analyze("#type=synthetic | groupBy([A, B], limit=max)");
        assert_eq!(
            grouped.classify_field("A"),
            FieldOutputRelation::UnmodifiedOutput
        );
        assert_eq!(
            grouped.classify_field("B"),
            FieldOutputRelation::UnmodifiedOutput
        );
        assert_eq!(
            grouped.classify_field("C"),
            FieldOutputRelation::OutsideProjection
        );

        let shadowed = analyze("#type=synthetic | groupBy([A, B], function=count(as=B))");
        assert_eq!(
            shadowed.classify_field("A"),
            FieldOutputRelation::UnmodifiedOutput
        );
        assert_eq!(
            shadowed.classify_field("B"),
            FieldOutputRelation::ModifiedOrAliased
        );

        let defaulted =
            analyze(r#"#type=synthetic | default(field=B, value="none") | table([A, B])"#);
        assert_eq!(
            defaulted.classify_field("A"),
            FieldOutputRelation::UnmodifiedOutput
        );
        assert_eq!(
            defaulted.classify_field("B"),
            FieldOutputRelation::ModifiedOrAliased
        );

        let count_only = analyze("#type=synthetic A=foo | count()");
        assert_eq!(
            count_only.classify_field("A"),
            FieldOutputRelation::OpaquePipeline
        );

        let regex_capture =
            analyze(r#"#type=synthetic | regex("(?<B>\\w+)", field=@rawstring) | table([A, B])"#);
        assert_eq!(
            regex_capture.classify_field("A"),
            FieldOutputRelation::UnmodifiedOutput
        );
        assert_eq!(
            regex_capture.classify_field("B"),
            FieldOutputRelation::ModifiedOrAliased
        );
    }

    #[test]
    fn wildcard_drops_exclude_matching_inputs_across_projection_stages() {
        for query in [
            r#"drop("foo*")"#,
            r#"drop(["foo*", other]) | select([foo, foobar, myfoo])"#,
            r#"table([foo, foobar, myfoo]) | drop(fields=["foo", "f*bar"])"#,
            r#"groupBy([foo, foobar, myfoo]) | drop("foo*") | head(1)"#,
        ] {
            let (pipeline, _) = parser::parse_with_line_comments(query).unwrap();
            let analysis = analyze_output_projection(&pipeline, ["foo", "foobar", "myfoo"]);
            for field in ["foo", "foobar"] {
                assert_eq!(
                    analysis.classify_field(field),
                    FieldOutputRelation::OutsideProjection,
                    "{query}: {field}"
                );
            }
            assert_eq!(
                analysis.classify_field("myfoo"),
                FieldOutputRelation::UnmodifiedOutput,
                "{query}"
            );
        }
    }

    #[test]
    fn wildcard_defaults_cannot_supply_original_field_samples() {
        let (pipeline, _) = parser::parse_with_line_comments(
            r#"table([foo, keep]) | default(field="foo*", value="unknown")"#,
        )
        .unwrap();
        let analysis = analyze_output_projection(&pipeline, ["foo", "keep"]);
        assert_eq!(
            analysis.classify_field("foo"),
            FieldOutputRelation::ModifiedOrAliased
        );
        assert_eq!(
            analysis.classify_field("keep"),
            FieldOutputRelation::UnmodifiedOutput
        );
    }

    #[test]
    fn unresolved_drop_selectors_do_not_preserve_sample_evidence() {
        for query in ["drop(?fields)", "table([foo, bar]) | drop([bar, ?field])"] {
            let (pipeline, _) = parser::parse_with_line_comments(query).unwrap();
            let analysis = analyze_output_projection(&pipeline, ["foo", "keep"]);
            assert_eq!(
                analysis.classify_field("foo"),
                FieldOutputRelation::OpaquePipeline,
                "{query}"
            );
        }
    }

    #[test]
    fn aggregate_outputs_are_not_samples_of_their_inputs() {
        for (query, field) in [
            ("foo=bar | n := count()", "foo"),
            ("table([foo, bar]) | n := sum(foo)", "foo"),
            (
                "groupBy([foo, bar], function={ drop([foo]) | tail(1) })",
                "foo",
            ),
            ("groupBy([foo], function=count(as=?out))", "foo"),
            ("top(percent, percent=true)", "percent"),
            ("top(_sum, sum=bytes)", "_sum"),
            ("top(_max, max=bytes)", "_max"),
            ("top(foo, as=?col)", "foo"),
        ] {
            let (pipeline, _) = parser::parse_with_line_comments(query).unwrap();
            let analysis = analyze_output_projection(&pipeline, [field]);
            assert_ne!(
                analysis.classify_field(field),
                FieldOutputRelation::UnmodifiedOutput,
                "{query}"
            );
        }

        let (copied, _) =
            parser::parse_with_line_comments("groupBy(foo, function=selectLast(foo), limit=max)")
                .unwrap();
        assert_eq!(
            analyze_output_projection(&copied, ["foo"]).classify_field("foo"),
            FieldOutputRelation::UnmodifiedOutput
        );

        let (pipeline, _) =
            parser::parse_with_line_comments("top([foo, percent], percent=true)").unwrap();
        let analysis = analyze_output_projection(&pipeline, ["foo", "percent"]);
        assert_eq!(
            analysis.classify_field("foo"),
            FieldOutputRelation::UnmodifiedOutput
        );
        assert_eq!(
            analysis.classify_field("percent"),
            FieldOutputRelation::ModifiedOrAliased
        );
    }

    #[test]
    fn indexed_and_generated_fields_do_not_supply_original_samples() {
        for (query, field) in [
            (r#"table(["a[0]", keep]) | drop("a[]")"#, "a[0]"),
            (r#"table(["a[]", keep])"#, "a[]"),
            (
                r#"regex("(?<foo>\\w+)", field=@rawstring, repeat=true)"#,
                "foo[0]",
            ),
            ("u := parseUrl(raw)", "u.host"),
            (r#"parts := splitString(raw, by=",")"#, "parts[0]"),
        ] {
            let (pipeline, _) = parser::parse_with_line_comments(query).unwrap();
            let analysis = analyze_output_projection(&pipeline, [field, "keep"]);
            assert_ne!(
                analysis.classify_field(field),
                FieldOutputRelation::UnmodifiedOutput,
                "{query}"
            );
            assert_eq!(
                analysis.classify_field("keep"),
                FieldOutputRelation::UnmodifiedOutput,
                "{query}"
            );
        }
    }

    #[test]
    fn rename_candidates_are_inputs_even_without_a_source_selector() {
        for query in [
            "rename([[bar, foo]]) | table([foo, keep])",
            "foo := rename(bar) | table([foo, keep])",
            "rename(bar, as=foo) | rename([[foo, other]]) | table([other, keep])",
        ] {
            let (pipeline, _) = parser::parse_with_line_comments(query).unwrap();
            assert_eq!(
                direct_requested_fields(query, &pipeline, None),
                ["bar", "keep"],
                "{query}"
            );
        }
    }

    #[test]
    fn projection_analysis_does_not_assume_unknown_rename_pairs_preserve_fields() {
        for query in [
            "table([foo, keep]) | rename([[bar, foo], unknown])",
            "table([foo, keep]) | rename([[bar, foo], [keep, other, extra]])",
            "table([foo, keep]) | rename([[bar, foo], [\"keep*\", other]])",
            "table([foo, keep]) | rename([[bar, ?target]])",
            "table([foo, keep]) | rename([])",
        ] {
            let (pipeline, _) = parser::parse_with_line_comments(query).unwrap();
            let analysis = analyze_output_projection(&pipeline, ["foo", "keep"]);
            assert_eq!(
                analysis.classify_field("foo"),
                FieldOutputRelation::OpaquePipeline,
                "{query}"
            );
            assert_eq!(
                analysis.classify_field("keep"),
                FieldOutputRelation::OpaquePipeline,
                "{query}"
            );
        }
    }

    #[test]
    fn wildcard_projections_and_parameterized_regex_stay_opaque() {
        for query in [
            r#"table(["foo*", keep])"#,
            r#"select(["*"])"#,
            r#"table(["foo?"])"#,
            r#"select([?col, keep])"#,
            r#"groupBy(["foo*"], limit=max)"#,
            r#"regex(?pat, field=@rawstring) | table([foo, keep])"#,
            r#"foo=* | unknownCall(x) | table([foo, keep])"#,
        ] {
            let (pipeline, _) = parser::parse_with_line_comments(query).unwrap();
            let analysis = analyze_output_projection(&pipeline, ["foo", "keep"]);
            assert_eq!(
                analysis.classify_field("foo"),
                FieldOutputRelation::OpaquePipeline,
                "{query}"
            );
            assert_eq!(
                analysis.classify_field("keep"),
                FieldOutputRelation::OpaquePipeline,
                "{query}"
            );
        }
    }

    #[test]
    fn nested_regex_capture_in_groupby_subquery_marks_only_rewritten_key_modified() {
        for query in [
            r#"groupBy([untouched, rewritten], function={ untouched=/(?<rewritten>.*)/ | selectLast([rewritten]) }, limit=max)"#,
            r#"groupBy([untouched, rewritten], function={ untouched=/(?<rewritten>.*)/ | selectLast([untouched, rewritten]) }, limit=max)"#,
            r#"groupBy([untouched, rewritten], function={ (kind=ok AND untouched=/(?<rewritten>.*)/) | selectLast([rewritten]) }, limit=max)"#,
            r#"groupBy([untouched, rewritten], function={ /(?<rewritten>.*)/ | selectLast([rewritten]) }, limit=max)"#,
            r#"groupBy([untouched, rewritten], function={ untouched=/(?<rewritten>.*)/ | head(1) }, limit=max)"#,
        ] {
            let (pipeline, _) = parser::parse_with_line_comments(query).unwrap();
            let analysis = analyze_output_projection(&pipeline, ["untouched", "rewritten"]);
            assert_eq!(
                analysis.classify_field("untouched"),
                FieldOutputRelation::UnmodifiedOutput,
                "{query}"
            );
            assert_eq!(
                analysis.classify_field("rewritten"),
                FieldOutputRelation::ModifiedOrAliased,
                "{query}"
            );
        }

        let (pure, _) = parser::parse_with_line_comments(
            r#"groupBy([untouched], function={ kind="ok" | selectLast([untouched]) }, limit=max)"#,
        )
        .unwrap();
        assert_eq!(
            analyze_output_projection(&pure, ["untouched"]).classify_field("untouched"),
            FieldOutputRelation::UnmodifiedOutput
        );
    }

    #[test]
    fn scope_reuse_rejects_unrelated_scopes_and_repo_to_type_promotion() {
        let scope = |repo: Option<&str>, type_: Option<&str>| Scope {
            repo: repo.map(str::to_owned),
            type_: type_.map(str::to_owned),
            event: None,
        };
        let repo_a = scope(Some("repo_a"), None);
        let type_alpha = scope(None, Some("alpha"));
        let type_beta = scope(None, Some("beta"));
        let exact = scope(Some("repo_a"), Some("alpha"));

        for status in [
            FieldSampleStatus::Populated,
            FieldSampleStatus::EmptyInSample,
            FieldSampleStatus::Indeterminate,
        ] {
            assert!(scope_compatible_for_reuse(&exact, &exact, status));
            assert!(scope_compatible_for_reuse(&repo_a, &repo_a, status));
            assert!(scope_compatible_for_reuse(&type_alpha, &type_alpha, status));
            // Unrelated repo/type dimensions never match.
            assert!(!scope_compatible_for_reuse(&repo_a, &type_beta, status));
            assert!(!scope_compatible_for_reuse(&type_beta, &repo_a, status));
            assert!(!scope_compatible_for_reuse(&repo_a, &type_alpha, status));
            assert!(!scope_compatible_for_reuse(&type_alpha, &repo_a, status));
            // Never promote repo-only or type-only evidence to a narrower repo+type scope.
            assert!(!scope_compatible_for_reuse(&exact, &repo_a, status));
            assert!(!scope_compatible_for_reuse(&exact, &type_alpha, status));
        }
        // Narrower repo+type populated evidence may inform broader repo/type, never empty/indeterminate.
        assert!(scope_compatible_for_reuse(
            &repo_a,
            &exact,
            FieldSampleStatus::Populated
        ));
        assert!(scope_compatible_for_reuse(
            &type_alpha,
            &exact,
            FieldSampleStatus::Populated
        ));
        assert!(!scope_compatible_for_reuse(
            &repo_a,
            &exact,
            FieldSampleStatus::EmptyInSample
        ));
        assert!(!scope_compatible_for_reuse(
            &type_alpha,
            &exact,
            FieldSampleStatus::EmptyInSample
        ));
    }

    #[test]
    fn accept_directive_parser_ignores_strings_and_parses_blocking_codes() {
        let q = "// cqlmatic accept CQL_UNMAPPED_FIELD: verify A and B\n#type=synthetic x=\"// cqlmatic accept CQL_SORT_HEAD: fake\" | table([A, B])";
        let (_, directives) = parse_accept_directives(q).unwrap();
        assert_eq!(
            directives,
            vec![AcceptDirective {
                code: "CQL_UNMAPPED_FIELD".into(),
                reason: "verify A and B".into(),
            }]
        );
    }

    #[test]
    fn unmapped_diagnostic_extractor_parses_single_and_multiple_fields() {
        assert_eq!(
            extract_fields_from_unmapped_diagnostic(
                "Accepted in the query (check A and B): A, B are not observed, documented or declared in the map for #type=\"synthetic\".",
                Some("check A and B")
            ),
            vec!["A", "B"]
        );
        assert_eq!(
            extract_fields_from_unmapped_diagnostic(
                "Accepted in the query (reason with ): inside): B was measured in the map for #type=\"synthetic\" and not observed during 2026-01-01/2026-01-02.",
                Some("reason with ): inside")
            ),
            vec!["B"]
        );
    }

    fn temp_state_fixture() -> (PathBuf, PathBuf, InventoryState, EnvironmentId) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "cqlmatic-feedback-unit-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = root.join("workflow/state.json");
        let environment: EnvironmentId = serde_json::from_value(json!({
            "cloud": "us1",
            "tenant": "00000000000000000000000000000000",
            "view": "third-party"
        }))
        .unwrap();
        let confirm = serde_json::from_value(json!({
            "kind": "confirm-target",
            "environment": environment,
            "scope": "selected-sources",
            "context": "Synthetic feedback target",
            "expected_sources": [{"type": "synthetic"}, {"type": "other"}]
        }))
        .unwrap();
        super::super::apply(&path, confirm).unwrap();
        let state = inventory_cli::load_existing(&path).unwrap().unwrap();
        (root, path, state, environment)
    }

    fn synthetic_search(query: &str, body: Option<Vec<u8>>) -> super::super::Search {
        super::super::Search {
            repository: "third-party".into(),
            query: query.into(),
            start: "2026-01-01T00:00:00Z".into(),
            end: Some("2026-01-01T01:00:00Z".into()),
            body,
            arguments: None,
            answered_at: discovery::timestamp(),
        }
    }

    #[test]
    fn in_flight_wait_synchronizes_before_write_during_replacement_and_on_expiry() {
        let (root, path, state, _) = temp_state_fixture();
        let query = "#type=synthetic | table([A, B])";
        let guard = begin_capture(&path, &state, &synthetic_search(query, None)).unwrap();

        // Read-only status reports active in-flight capture and unavailable tally.
        let status = read_status(&Selected::given(path.clone()), &state);
        assert_eq!(status.telemetry_status, "unavailable");
        assert_eq!(status.unavailable_reason, Some("no-tally-recorded"));
        assert!(status.counts.is_none());
        assert_eq!(status.in_flight.active, 1);
        assert_eq!(status.in_flight.stale, 0);

        // An unrelated source does not wait on this in-flight capture.
        let disjoint = wait_before_check_with_budget(
            Some(&path),
            "#type=other | table([user])",
            Some("third-party"),
            Duration::from_millis(200),
        );
        assert!(!disjoint.waited);
        assert!(!disjoint.timed_out);

        // Matching check expires cleanly when capture stays in flight past deadline.
        let expired = wait_before_check_with_budget(
            Some(&path),
            query,
            Some("third-party"),
            Duration::from_millis(60),
        );
        assert!(expired.waited);
        assert!(expired.timed_out);
        assert_eq!(expired.pending_count, 1);

        // Synchronized before-write wait wakes up as soon as capture commits and drops guard.
        let ready = std::sync::Arc::new(std::sync::Barrier::new(2));
        let ready_waiter = std::sync::Arc::clone(&ready);
        let waiter_path = path.clone();
        let waiter = std::thread::spawn(move || {
            ready_waiter.wait();
            wait_before_check_with_budget(
                Some(&waiter_path),
                query,
                Some("third-party"),
                Duration::from_secs(2),
            )
        });
        ready.wait();
        std::thread::sleep(Duration::from_millis(40));
        let fp_before = SnapshotFingerprint::capture(&path);
        drop(guard);
        let settled = waiter.join().unwrap();
        assert!(!settled.timed_out);
        assert_eq!(settled.pending_count, 0);

        // During replacement: atomic state update triggers reload before saving hints.
        let writer = storage::Writer::acquire(&path).unwrap();
        let mut bytes = storage::read_bytes(&path, cqlmatic::inventory::MAX_STATE_BYTES).unwrap();
        bytes.push(b' ');
        writer
            .commit_bytes(&bytes, cqlmatic::inventory::MAX_STATE_BYTES)
            .unwrap();
        drop(writer);
        let mut check_wait = CaptureWaitState {
            deadline: Instant::now() + Duration::from_millis(200),
            waited: false,
            timed_out: false,
            pending_count: 0,
        };
        assert!(should_reload_before_hints(
            &mut check_wait,
            &path,
            query,
            Some("third-party"),
            &fp_before
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stale_progress_markers_are_detected_readonly_and_recovered_after_crash() {
        let (root, path, state, _) = temp_state_fixture();
        let fb = feedback_directory(&path).unwrap();
        let in_flight_dir = in_flight_directory(&fb);
        setup_cli::protect_directory(&fb).unwrap();
        setup_cli::protect_directory(&in_flight_dir).unwrap();

        // Simulate a crashed locked writer (marker + unlocked lock sidecar left behind).
        let crashed_path = in_flight_dir.join("999999-1-0-deadbeef.json");
        {
            let writer = storage::Writer::acquire(&crashed_path).unwrap();
            let marker = InFlightMarker {
                schema_version: FEEDBACK_SCHEMA_VERSION,
                id: "999999-1-0-deadbeef".into(),
                pid: 999_999,
                started_at: discovery::timestamp(),
                started_epoch_ms: epoch_ms_now(),
                locked: true,
                repository: "third-party".into(),
                query_sha256: sha256_hex(b"#type=synthetic | head(5)"),
                sources: vec![Scope {
                    repo: None,
                    type_: Some("synthetic".into()),
                    event: None,
                }],
                is_probe: false,
                state_updated_at: state.updated_at.clone(),
                state_captured_count: 0,
            };
            writer
                .commit_bytes(&serde_json::to_vec(&marker).unwrap(), MAX_MARKER_BYTES)
                .unwrap();
            // Drop writer without removing marker (simulates crash / SIGKILL).
        }
        assert!(crashed_path.is_file());

        // Read-only status detects stale marker without deleting it.
        let status = read_status(&Selected::given(path.clone()), &state);
        assert_eq!(status.in_flight.active, 0);
        assert_eq!(status.in_flight.stale, 1);
        assert!(crashed_path.is_file());

        // Waiting check recovers the crashed marker immediately instead of timing out.
        let wait = wait_before_check_with_budget(
            Some(&path),
            "#type=synthetic | head(5)",
            Some("third-party"),
            Duration::from_millis(200),
        );
        assert!(!wait.waited);
        assert!(!wait.timed_out);
        assert!(!crashed_path.exists());

        let after = read_status(&Selected::given(path.clone()), &state);
        assert_eq!(after.in_flight.active, 0);
        assert_eq!(after.in_flight.stale, 0);
        assert_eq!(after.in_flight.stale_recovered, 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn accepted_fields_report_populated_empty_and_indeterminate_without_raw_values() {
        let (root, path, state, env) = temp_state_fixture();
        let canary = "CANARY_SECRET_ROW_VALUE_98765";

        // 80-row table projection where A is populated and B is completely omitted.
        let rows_80: Vec<Value> = (0..80)
            .map(|i| json!({"A": format!("{canary}-{i}")}))
            .collect();
        let table_query =
            "// cqlmatic accept CQL_UNMAPPED_FIELD: check A and B\n#type=synthetic | table([A, B])";
        let outcome = evaluate_accepted_fields(
            &path,
            &state,
            &env,
            &synthetic_search(
                table_query,
                Some(json!({"result": rows_80}).to_string().into_bytes()),
            ),
        )
        .unwrap();
        assert_eq!(outcome.field_source, FieldSource::QueryCandidates);
        assert_eq!(outcome.sample_rows, Some(80));
        let a = outcome.fields.iter().find(|f| f.field == "A").unwrap();
        let b = outcome.fields.iter().find(|f| f.field == "B").unwrap();
        assert_eq!(a.status, FieldSampleStatus::Populated);
        assert_eq!(a.populated_rows, Some(80));
        assert_eq!(b.status, FieldSampleStatus::EmptyInSample);
        assert_eq!(b.populated_rows, Some(0));
        assert_eq!(b.sample_rows, Some(80));
        assert!(!serde_json::to_string(&outcome).unwrap().contains(canary));

        // groupBy([A, B]) single-row omitted, null, and empty string B all show 0/1.
        let group_query = "// cqlmatic accept CQL_UNMAPPED_FIELD: verify group keys\n#type=synthetic | groupBy([A, B], limit=max)";
        for row in [
            json!({"A": "x", "_count": 1}),
            json!({"A": "x", "B": null, "_count": 1}),
            json!({"A": "x", "B": "", "_count": 1}),
        ] {
            let grouped = evaluate_accepted_fields(
                &path,
                &state,
                &env,
                &synthetic_search(
                    group_query,
                    Some(json!({"result": [row]}).to_string().into_bytes()),
                ),
            )
            .unwrap();
            let a = grouped.fields.iter().find(|f| f.field == "A").unwrap();
            let b = grouped.fields.iter().find(|f| f.field == "B").unwrap();
            assert_eq!(a.status, FieldSampleStatus::Populated);
            assert_eq!(a.populated_rows, Some(1));
            assert_eq!(b.status, FieldSampleStatus::EmptyInSample);
            assert_eq!(b.populated_rows, Some(0));
            assert_eq!(b.sample_rows, Some(1));
        }

        // Field outside output projection, filter-only count, zero-row, and failed search are indeterminate.
        let outside = evaluate_accepted_fields(
            &path,
            &state,
            &env,
            &synthetic_search(
                "// cqlmatic accept CQL_UNMAPPED_FIELD: check filter and projection\n#type=synthetic B=* | table([A])",
                Some(json!({"result": [{"A": "ok"}]}).to_string().into_bytes()),
            ),
        )
        .unwrap();
        assert_eq!(
            outside
                .fields
                .iter()
                .find(|f| f.field == "A")
                .unwrap()
                .status,
            FieldSampleStatus::Populated
        );
        assert_eq!(
            outside
                .fields
                .iter()
                .find(|f| f.field == "B")
                .unwrap()
                .status,
            FieldSampleStatus::Indeterminate
        );

        let count_only = evaluate_accepted_fields(
            &path,
            &state,
            &env,
            &synthetic_search(
                "// cqlmatic accept CQL_UNMAPPED_FIELD: count filtered field\n#type=synthetic A=foo | count()",
                Some(json!({"result": [{"_count": 3}]}).to_string().into_bytes()),
            ),
        )
        .unwrap();
        assert_eq!(
            count_only
                .fields
                .iter()
                .find(|f| f.field == "A")
                .unwrap()
                .status,
            FieldSampleStatus::Indeterminate
        );

        let zero_rows = evaluate_accepted_fields(
            &path,
            &state,
            &env,
            &synthetic_search(
                table_query,
                Some(json!({"result": []}).to_string().into_bytes()),
            ),
        )
        .unwrap();
        assert!(
            zero_rows
                .fields
                .iter()
                .all(|f| f.status == FieldSampleStatus::Indeterminate)
        );

        let failed =
            evaluate_accepted_fields(&path, &state, &env, &synthetic_search(table_query, None))
                .unwrap();
        assert!(
            failed
                .fields
                .iter()
                .all(|f| f.status == FieldSampleStatus::Indeterminate)
        );

        fs::remove_dir_all(root).unwrap();
    }
}
