//! Pure inventory evidence and reconciliation. Declarations never become observations.
mod native;
use crate::{
    contracts::{Diagnostic, EnvironmentId, Scope},
    discovery::{self, DiscoverRequest},
    environment::{self, Pack, ParserContract, RecordKind, Selectors},
    mcp, sha256_hex,
};
pub use native::{
    NativeAdoption, NativeCoverage, NativeFieldAdoption, NativeMeasurementStatus, NativeRun,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json, value::RawValue};
use std::collections::{BTreeMap, BTreeSet};

mod quiet;
use quiet::Zero;
pub use quiet::{
    EventsEvidence, EventsSeen, KnownQuietSource, KnownQuietStatus, NO_ZERO, NativeVolume,
    QuietLeftOut, native_volumes,
};

mod native_scout;
pub(crate) use native_scout::validate_full_scout_rows;
pub use native_scout::{NativeScoutProof, NativeScoutProvenance, VerifiedNativeScout};

mod field_coverage;
pub use field_coverage::{
    FIELD_COVERAGE_OVERLAP_NOTE, FieldCoverageCounts, FieldListingStatus, InventoryFieldCoverage,
    ResidualEvidence, ResidualFieldEvidence, ResidualSourceFields, SourceFieldCoverage,
    canonical_field_name, pending_values, pending_values_step, render_overall_field_coverage,
    render_source_field_coverage, residual_listed_only_fields, residual_unmeasured_fields,
};
mod parsers;
pub use parsers::{
    DEFAULT_PARSER_CONTEXT_LINES, DEFAULT_PARSER_LINE_LIMIT, FlaggedParserLine,
    MAX_PARSER_CONTEXT_LINES, MAX_PARSER_LINE_LIMIT, PARSER_REVIEW_DATA_NOTICE, ParserLineContext,
    ParserLineRange, ParserLinesPage, ParserReviewResult, SemanticReviewGroup,
    binding_review_complete, expand_review_groups, parser_review_result, surviving_parser_outputs,
    surviving_script_outputs,
};

mod batch_perf;
pub use batch_perf::{
    IndexedPacks, ValidatedParsers, VerifiedPack, batch_state_definitely_changed, parse_parser_raw,
    validate_parser_exclusion_fields, validate_source_review,
};

pub const COMPLETION_MESSAGE: &str = "Complete full discovery + parser inventory to validate whether your environment has any remaining quiet or inaccessible sources.";
pub const DISCOVERY_WARNING: &str = "Initial environment discovery is extensive. It examines your selected sources through multiple searches and may take substantial time. Agent-assisted discovery can also consume significant model tokens. Review the scope and limits before starting. Completed discovery is saved and reused for future query writing.";
/// The census: the events of each source and the time of the newest one.
pub const SCOUT_QUERY: &str = "groupBy([#repo, #type, @sourcetype], function=[count(as=events), max(@timestamp, as=last_event), collect([#repo.cid], limit=1000)], limit=max)";
const TIMED_SCOUT_QUERY: &str = "groupBy([#repo, #type, @sourcetype], function=[count(as=events), max(@timestamp, as=last_event)], limit=max)";
/// The census of 0.1.20 and earlier, without the time. Saved scouts and refreshes keep it.
pub const COUNT_SCOUT_QUERY: &str =
    "groupBy([#repo, #type, @sourcetype], function=count(as=events), limit=max)";
const SCOUT_QUERIES: [&str; 3] = [SCOUT_QUERY, TIMED_SCOUT_QUERY, COUNT_SCOUT_QUERY];
/// An inventory keeps copies of whole maps, so its limit is theirs.
pub const MAX_STATE_BYTES: u64 = environment::MAX_PACK_BYTES;
pub const STATE_VERSION: u32 = 4;
pub const REFRESH_OFF_WARNING: &str = "Turning off automatic inventory refresh can leave new repositories, sources, and types undiscovered. Manual refresh remains available.";
pub const REFRESH_SECONDS: u64 = 300;
pub const NO_FIELD_VALUE: &str =
    "No field of this query has a nonempty value in the result, so the result establishes none";
pub const SAVE_FIELD_VALUES: &str = "Save a complete result returning these fields unchanged with nonempty values. Include fields omitted by select in its projection.";
pub const SOURCE_SELECTION_PREFIX: &str = "Source selection is outside the allowed scope. ";
pub const REFRESH_HOST_EVIDENCE_INVALID: &str = "Expected strict protected host evidence for a provider-enforced search lifetime; a client timeout is insufficient. See `refresh_host_evidence` in `cqlmatic --schema inventory`.";

pub const UNRESOLVED_REFRESH: &str = "An unresolved refresh blocks other searches. Submit settle-refresh with its attempt_id and evidence_file first.";
pub const IMPORT_REFRESH: &str = "The refresh search is settled and its result is not imported. Submit import-refresh with its attempt_id, the saved result_file and retrieved_at.";

/// How a source outside the target gets into it. `confirm-target` replaces the whole selection.
pub const CONFIRM_SOURCE: &str = "This source is not in the confirmed target. Submit confirm-target with environment, scope, context and expected_sources that holds the selectors of this source and of every source to keep. Then submit prepare-discovery.";

pub fn source_selection_count(count: usize) -> String {
    if count == 1 {
        format!("{SOURCE_SELECTION_PREFIX}There is 1 valid inventory source ID.")
    } else {
        format!("{SOURCE_SELECTION_PREFIX}There are {count} valid inventory source IDs.")
    }
}
pub const MANUAL_REFRESH_SECONDS: u64 = 600;
pub const AUTOMATIC_REFRESH_AVAILABLE: bool = false;
const REFRESH_REMINDER_DAYS: i64 = 30;
const MAX_PENDING_WORK: usize = 1000;
const MAX_LEADS: usize = 1000;
// shortcut: retain 200 refresh attempts per state, add protected archival for longer histories.
const MAX_REFRESH_ATTEMPTS: usize = 200;

fn deserialize_keep_last<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<usize, D::Error> {
    let value = usize::deserialize(deserializer)?;
    if value > 1000 {
        return Err(serde::de::Error::custom(
            "keep_last must be between 0 and 1000",
        ));
    }
    Ok(value)
}

fn deserialize_query_limit<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u32>, D::Error> {
    u32::deserialize(deserializer).map(Some)
}

/// Some tools write SHA-256 digests in capital letters.
fn deserialize_digest<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    Ok(String::deserialize(deserializer)?.to_ascii_lowercase())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct InventoryRequest {
    pub schema_version: u32,
    pub action: InventoryAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum InventoryAction {
    Init {},
    MakeDefault {},
    RestoreDefault {},
    Prune {
        dry_run: bool,
        #[serde(default, deserialize_with = "deserialize_keep_last")]
        #[cfg_attr(test, schemars(range(min = 0, max = 1000)))]
        keep_last: usize,
        #[serde(default)]
        include_failed: bool,
    },
    SetDiscoveryMode {
        mode: DiscoveryMode,
        #[serde(default)]
        quick_depth: QuickDepth,
    },
    SetRefreshSettings {
        automatic: bool,
        lookback: RefreshLookback,
    },
    PrepareRefresh {
        session_id: String,
        host_evidence_file: String,
        #[serde(default)]
        automatic: bool,
    },
    DispatchRefresh {
        attempt_id: String,
        session_id: String,
    },
    SettleRefresh {
        attempt_id: String,
        evidence_file: String,
    },
    ImportRefresh {
        attempt_id: String,
        result_file: String,
        retrieved_at: String,
    },
    RecordInventoryHints {
        environment: EnvironmentId,
        hints: Vec<InventoryHint>,
    },
    AcknowledgeInventoryWork {
        work: Vec<WorkRevision>,
        #[serde(default)]
        defer: bool,
    },
    AcknowledgeInventoryNotice {
        #[serde(deserialize_with = "deserialize_digest")]
        snapshot_sha256: String,
        #[serde(default)]
        defer: bool,
    },
    AcknowledgeRefreshReminder {
        #[serde(deserialize_with = "deserialize_digest")]
        cycle_sha256: String,
        #[serde(default)]
        defer: bool,
    },
    ExcludeInventoryWork {
        work: Vec<WorkRevision>,
        reason: String,
        reviewed_at: String,
    },
    ImportQueryObservations {
        query_file: String,
        result_file: String,
        environment: EnvironmentId,
        source: Scope,
        start: String,
        end: String,
        retrieved_at: String,
        caller_assertion: QueryResultAssertion,
    },
    PrepareScout {
        environment: EnvironmentId,
        start: String,
        end: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(test, schemars(range(min = 1, max = 600)))]
        max_seconds: Option<u64>,
        /// Prepare the census again when a capture of it is already saved.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        rerun: bool,
    },
    ImportScout {
        result_file: String,
        /// The saved call's arguments; omitted, the prepared scout's exact arguments.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        arguments: Option<SearchArguments>,
        retrieved_at: String,
    },
    PrepareNativeScout {
        environment: EnvironmentId,
        start: String,
        end: String,
        #[cfg_attr(test, schemars(range(min = 1, max = 600)))]
        max_seconds: u64,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        rerun: bool,
    },
    ImportNativeScout {
        proof_file: String,
    },
    /// Record the zeros of a native run in which every selected source had zero events.
    ImportQuietRun {
        /// The checkpoint that `env discover --execute --state FILE` saved.
        proof_file: String,
    },
    /// Build one native population request from unmeasured fields, without dispatch.
    PrepareNativeResidual {
        source_id: String,
        start: String,
        end: String,
        #[cfg_attr(test, schemars(range(min = 1, max = 4000)))]
        max_fields: usize,
        #[cfg_attr(test, schemars(range(min = 1, max = discovery::MAX_QUERIES)))]
        max_queries: u32,
        #[cfg_attr(test, schemars(range(min = 1, max = 3600)))]
        max_seconds: u64,
        /// Deliberately retry fields blocked for the same retained evidence and interval.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        retry: bool,
    },
    /// Inspect a bounded page of verified native proof adoption without searching.
    InspectNativeProof {
        proof_file: String,
        #[serde(default)]
        offset: usize,
        #[cfg_attr(test, schemars(range(min = 1, max = 100)))]
        #[serde(default = "default_native_proof_limit")]
        limit: usize,
    },
    ConfirmTarget {
        environment: EnvironmentId,
        scope: TargetScope,
        context: String,
        expected_sources: Vec<Scope>,
    },
    ReviewSource {
        source_id: String,
        purpose: String,
        data_model: String,
        reviewed_at: String,
        evidence: String,
    },
    /// Record that a source is known to be quiet, on a zero this inventory holds for it.
    ConfirmQuietSource {
        source_id: String,
        /// Why no events are expected, in the user's words.
        reason: String,
        reviewed_at: String,
    },
    ImportParsers {
        pages: Vec<ParserPageInput>,
        details: Vec<ParserDetailInput>,
        retrieved_at: String,
    },
    FetchParsers {
        credentials_file: String,
        #[cfg_attr(test, schemars(range(min = 1, max = 100)))]
        max_pages: u32,
        #[cfg_attr(test, schemars(range(min = 1, max = 10000)))]
        max_parsers: u32,
        #[cfg_attr(test, schemars(range(min = 1, max = 900)))]
        max_seconds: u64,
    },
    FetchParsersWithSavedKey {
        #[cfg_attr(test, schemars(range(min = 1, max = 100)))]
        max_pages: u32,
        #[cfg_attr(test, schemars(range(min = 1, max = 10000)))]
        max_parsers: u32,
        #[cfg_attr(test, schemars(range(min = 1, max = 900)))]
        max_seconds: u64,
    },
    /// Only the interactive terminal can request private input.
    #[serde(skip)]
    FetchParsersOnce {
        max_pages: u32,
        max_parsers: u32,
        max_seconds: u64,
    },
    InspectParserLines {
        parser_id: String,
        #[serde(deserialize_with = "deserialize_digest")]
        parser_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_id: Option<String>,
        #[serde(default)]
        offset: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(test, schemars(range(min = 1, max = 100)))]
        limit: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(test, schemars(range(min = 0, max = 5)))]
        context_lines: Option<usize>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        only_unreviewed: bool,
    },
    BindParser {
        source_id: String,
        parser_id: String,
        #[serde(deserialize_with = "deserialize_digest")]
        parser_sha256: String,
        reviewed_at: String,
        evidence: String,
        #[serde(default)]
        semantics: Vec<SemanticReview>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        semantic_groups: Vec<SemanticReviewGroup>,
    },
    ReviewParserLines {
        source_id: String,
        parser_id: String,
        #[serde(deserialize_with = "deserialize_digest")]
        parser_sha256: String,
        reviewed_at: String,
        groups: Vec<SemanticReviewGroup>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        replace_existing: bool,
    },
    ParserNotApplicable {
        source_id: String,
        reason: NativeSourceReason,
        reviewed_at: String,
        evidence: String,
    },
    ExcludeParser {
        parser_id: String,
        #[serde(deserialize_with = "deserialize_digest")]
        parser_sha256: String,
        reviewed_at: String,
        reason: String,
    },
    PrepareDiscovery {
        start: String,
        end: String,
        #[serde(default)]
        source_ids: Vec<String>,
        #[serde(default)]
        value_fields: Vec<String>,
        #[serde(default)]
        kind_fields: Vec<String>,
        #[serde(default)]
        population_fields: Vec<discovery::FieldSelection>,
        /// Omit to size the limit from the selected discovery work.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_query_limit"
        )]
        #[cfg_attr(test, schemars(with = "u32", range(min = 1, max = discovery::MAX_QUERIES)))]
        max_queries: Option<u32>,
        max_seconds: u64,
    },
    DiscoveryStep {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        run_index: Option<usize>,
        #[serde(default)]
        answers: Vec<DiscoveryAnswer>,
    },
    DispatchDiscovery {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        run_index: Option<usize>,
        probe_id: String,
    },
    NextProbe {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        run_index: Option<usize>,
        #[serde(
            default,
            deserialize_with = "deserialize_discovery_answer",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(test, schemars(with = "DiscoveryAnswer"))]
        answer: Option<DiscoveryAnswer>,
    },
    PauseDiscovery {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        run_index: Option<usize>,
    },
    ResumeDiscovery {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        run_index: Option<usize>,
        /// New time for the run, in seconds from this resume on. It replaces what is left.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(test, schemars(range(min = 1, max = 3600)))]
        max_seconds: Option<u64>,
    },
    SettleCancelledDiscovery {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        run_index: Option<usize>,
        probe_id: String,
        evidence_file: String,
    },
    PrepareCapabilities {
        execution_context_id: String,
        session_id: String,
        case_ids: Vec<crate::capability::CaseId>,
        host_evidence_file: String,
        max_queries: u32,
        max_seconds: u64,
    },
    DispatchCapability {
        run_id: String,
        case_id: crate::capability::CaseId,
        execution_context_id: String,
        session_id: String,
    },
    SubmitCapability {
        run_id: String,
        attempt_id: String,
        execution_context_id: String,
        #[serde(default)]
        result_file: Option<String>,
        settlement_file: String,
        retrieved_at: String,
    },
    PauseCapabilities {
        run_id: String,
    },
    ResumeCapabilities {
        run_id: String,
        execution_context_id: String,
    },
    ImportPack {
        pack_file: String,
        /// Approve suspicious literals in the exact resulting pack after reviewing the diagnostic.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirm_selector_digest: Option<String>,
        /// Activated native checkpoint or a bound one-shot receipt matching this pack.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        native_proof_file: Option<String>,
        #[serde(default)]
        mode: ImportPackMode,
        #[serde(default)]
        supersede_runs: bool,
    },
    Reconcile {
        reviewed_at: String,
    },
    RecordFailure {
        stage: String,
        source_id: Option<String>,
        message: String,
        recorded_at: String,
    },
    Batch {
        #[cfg_attr(test, schemars(length(min = 1, max = 32), transform = reconcile_last))]
        actions: Vec<BatchAction>,
    },
}

fn default_native_proof_limit() -> usize {
    50
}

pub const MAX_BATCH_ACTIONS: usize = 32;
/// The longest `purpose` and the longest `data_model` of a new source review.
pub const MAX_DESCRIPTION_CHARS: usize = 240;

/// Refuses `reconcile` at any position but the last of a batch.
#[cfg(test)]
fn reconcile_last(schema: &mut schemars::Schema) {
    let reconcile = json!({"properties":{"kind":{"const":"reconcile"}}});
    let positions: Vec<Value> = (0..MAX_BATCH_ACTIONS - 1)
        .map(|index| {
            let mut prefix = vec![Value::Bool(true); index];
            prefix.push(reconcile.clone());
            json!({"minItems":index + 2,"prefixItems":prefix})
        })
        .collect();
    schema.insert("not".into(), json!({"anyOf":positions}));
}

/// The local actions one `batch` request can apply together. None reserves, dispatches or
/// settles a search, reads the network or imports a pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BatchAction {
    ReviewSource {
        source_id: String,
        purpose: String,
        data_model: String,
        reviewed_at: String,
        evidence: String,
    },
    /// Record that a source is known to be quiet, on a zero this inventory holds for it.
    ConfirmQuietSource {
        source_id: String,
        /// Why no events are expected, in the user's words.
        reason: String,
        reviewed_at: String,
    },
    BindParser {
        source_id: String,
        parser_id: String,
        #[serde(deserialize_with = "deserialize_digest")]
        parser_sha256: String,
        reviewed_at: String,
        evidence: String,
        #[serde(default)]
        semantics: Vec<SemanticReview>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        semantic_groups: Vec<SemanticReviewGroup>,
    },
    ExcludeParser {
        parser_id: String,
        #[serde(deserialize_with = "deserialize_digest")]
        parser_sha256: String,
        reviewed_at: String,
        reason: String,
    },
    ParserNotApplicable {
        source_id: String,
        reason: NativeSourceReason,
        reviewed_at: String,
        evidence: String,
    },
    ImportParsers {
        pages: Vec<ParserPageInput>,
        details: Vec<ParserDetailInput>,
        retrieved_at: String,
    },
    Reconcile {
        reviewed_at: String,
    },
}

impl From<BatchAction> for InventoryAction {
    fn from(action: BatchAction) -> Self {
        match action {
            BatchAction::ReviewSource {
                source_id,
                purpose,
                data_model,
                reviewed_at,
                evidence,
            } => Self::ReviewSource {
                source_id,
                purpose,
                data_model,
                reviewed_at,
                evidence,
            },
            BatchAction::ConfirmQuietSource {
                source_id,
                reason,
                reviewed_at,
            } => Self::ConfirmQuietSource {
                source_id,
                reason,
                reviewed_at,
            },
            BatchAction::BindParser {
                source_id,
                parser_id,
                parser_sha256,
                reviewed_at,
                evidence,
                semantics,
                semantic_groups,
            } => Self::BindParser {
                source_id,
                parser_id,
                parser_sha256,
                reviewed_at,
                evidence,
                semantics,
                semantic_groups,
            },
            BatchAction::ExcludeParser {
                parser_id,
                parser_sha256,
                reviewed_at,
                reason,
            } => Self::ExcludeParser {
                parser_id,
                parser_sha256,
                reviewed_at,
                reason,
            },
            BatchAction::ParserNotApplicable {
                source_id,
                reason,
                reviewed_at,
                evidence,
            } => Self::ParserNotApplicable {
                source_id,
                reason,
                reviewed_at,
                evidence,
            },
            BatchAction::ImportParsers {
                pages,
                details,
                retrieved_at,
            } => Self::ImportParsers {
                pages,
                details,
                retrieved_at,
            },
            BatchAction::Reconcile { reviewed_at } => Self::Reconcile { reviewed_at },
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ImportPackMode {
    #[default]
    Append,
    Update,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct StatusRequest {
    pub schema_version: u32,
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum TargetScope {
    FullEnvironment,
    SelectedSources,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum DiscoveryMode {
    #[default]
    Full,
    Quick,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum QuickDepth {
    SourcesOnly,
    #[default]
    SourcesAndFields,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub enum RefreshLookback {
    #[default]
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
    #[serde(rename = "14d")]
    Fortnight,
    #[serde(rename = "30d")]
    Month,
}
impl RefreshLookback {
    pub fn label(self) -> &'static str {
        match self {
            Self::Day => "24h",
            Self::Week => "7d",
            Self::Fortnight => "14d",
            Self::Month => "30d",
        }
    }

    fn days(self) -> i64 {
        match self {
            Self::Day => 1,
            Self::Week => 7,
            Self::Fortnight => 14,
            Self::Month => 30,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RefreshSettings {
    pub automatic: bool,
    pub lookback: RefreshLookback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RefreshReminder {
    pub environment: EnvironmentId,
    pub baseline_at: String,
    pub notified_cycle_sha256: Option<String>,
    pub defer_until: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RefreshReminderStatus {
    pub due: bool,
    pub show_startup_notice: bool,
    pub cycle_sha256: String,
    pub last_successful_window_end: Option<String>,
    pub due_at: String,
    pub clock_skew: bool,
}

/// Caller-supplied capability evidence; a client wait timeout is not a search lifetime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RefreshHostEvidence {
    pub schema_version: u32,
    pub environment: EnvironmentId,
    pub session_id: String,
    pub verified_at: String,
    pub mechanism: RefreshLifetimeMechanism,
    #[cfg_attr(test, schemars(range(min = 1, max = 600)))]
    pub max_search_seconds: u64,
    pub capability_reference: String,
    pub verification_evidence: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum RefreshLifetimeMechanism {
    ProviderEnforcedSearchLifetime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum RefreshPhase {
    Prepared,
    Dispatched,
    Unresolved,
    Settled,
    Imported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum RefreshTermination {
    Completed,
    Cancelled,
    TimedOut,
    NotStarted,
    LifetimeExpired,
    Unresolved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RefreshSettlement {
    pub schema_version: u32,
    pub attempt_id: String,
    pub environment: EnvironmentId,
    pub session_id: String,
    pub arguments: SearchArguments,
    pub termination: RefreshTermination,
    pub recorded_at: String,
    #[serde(default)]
    pub search_started_at: Option<String>,
    #[serde(default)]
    pub result_sha256: Option<String>,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RefreshAttempt {
    pub id: String,
    pub environment: EnvironmentId,
    pub session_id: String,
    pub arguments: SearchArguments,
    pub automatic: bool,
    pub host_evidence: RawSnapshot,
    pub prepared_at: String,
    pub dispatched_at: Option<String>,
    pub phase: RefreshPhase,
    pub settlement: Option<RawSnapshot>,
    #[serde(default)]
    pub settlement_history: Vec<RawSnapshot>,
    pub result: Option<RawSnapshot>,
}
impl RefreshAttempt {
    pub fn search_lifetime_seconds(&self) -> Result<u64, Diagnostic> {
        let host: RefreshHostEvidence = serde_json::from_slice(&self.host_evidence.bytes()?)
            .map_err(|_| fail("Invalid saved refresh host capability evidence."))?;
        Ok(host.max_search_seconds)
    }

    /// The search completed, and its settled result is not imported yet.
    pub fn awaits_import(&self) -> bool {
        self.phase == RefreshPhase::Settled
            && self
                .settlement
                .as_ref()
                .and_then(|settlement| settlement.bytes().ok())
                .and_then(|raw| serde_json::from_slice::<RefreshSettlement>(&raw).ok())
                .is_some_and(|report| report.termination == RefreshTermination::Completed)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RefreshStatus {
    pub attempt_id: String,
    pub session_id: String,
    pub environment: EnvironmentId,
    pub arguments: SearchArguments,
    pub phase: RefreshPhase,
    pub automatic: bool,
    pub prepared_at: String,
    pub dispatched_at: Option<String>,
    pub max_search_seconds: u64,
    pub termination: Option<RefreshTermination>,
    pub host_evidence_sha256: String,
    pub settlement_sha256: Option<String>,
    pub result_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct InventoryHint {
    pub source: Scope,
    #[serde(default)]
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SourceMetadata {
    pub source: Scope,
    pub source_types: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WorkRevision {
    pub id: String,
    pub revision: u64,
}

/// Content commitment for the selected state's complete unacknowledged notice set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryNoticeSnapshot {
    pub snapshot_sha256: String,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum WorkResolution {
    Inventoried {
        run: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        evidence: Vec<InventoryWorkRunProof>,
    },
    Excluded {
        reason: String,
        reviewed_at: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct InventoryCaptureBoundary {
    pub run: String,
    pub request_sha256: String,
    pub accepted_probe_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct InventoryWorkRunProof {
    pub run: String,
    pub request_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_probe_id: Option<String>,
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct InventoryRunEvidence {
    pub run: String,
    pub request_sha256: String,
    pub captures: Vec<discovery::Capture>,
}

impl InventoryCaptureBoundary {
    /// The I/O boundary verifies and locks the exact checkpoint before calling this pure helper.
    pub fn from_checkpoint(run: &str, relay: &mcp::State) -> Result<Self, Diagnostic> {
        text(run)?;
        discovery::validate_request(&relay.request)?;
        let request_sha256 = serde_json::to_vec(&relay.request)
            .map(|bytes| sha256_hex(&bytes))
            .map_err(|_| fail("Cannot fingerprint discovery request."))?;
        if relay.request_sha256 != request_sha256 {
            return Err(fail(
                "Discovery capture boundary requires its exact request.",
            ));
        }
        let mut accepted: BTreeSet<_> = relay
            .answers
            .iter()
            .filter(|(_, answer)| answer.outcome == "complete")
            .map(|(id, _)| id.clone())
            .collect();
        if let Some(session) = &relay.session {
            accepted.extend(session.captures.keys().cloned());
        }
        let boundary = Self {
            run: run.into(),
            request_sha256,
            accepted_probe_ids: accepted.into_iter().collect(),
        };
        boundary.validate(relay.request.max_queries)?;
        Ok(boundary)
    }

    fn validate(&self, max_queries: u32) -> Result<(), Diagnostic> {
        text(&self.run)?;
        let mut seen = BTreeSet::new();
        if !sha256_valid(&self.request_sha256)
            || self.accepted_probe_ids.len() > max_queries.min(discovery::MAX_QUERIES) as usize
            || self
                .accepted_probe_ids
                .iter()
                .any(|id| !probe_id_valid(id) || !seen.insert(id))
        {
            return Err(fail("Invalid discovery capture boundary."));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PendingInventoryWork {
    pub id: String,
    pub source: Scope,
    pub fields: Vec<String>,
    pub source_types: Vec<String>,
    pub new_source: bool,
    /// Target confirmation retires the notice. A later run can still supply its volume proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existence_confirmed_at: Option<String>,
    pub revision: u64,
    pub notified_revision: u64,
    pub deferred: bool,
    pub after_run: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_boundary: Option<InventoryCaptureBoundary>,
    pub resolution: Option<WorkResolution>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum QueryResultAssertion {
    ExactQueryResultTargetWindow,
    // Recorded by `env capture` from a client's post-tool hook payload.
    ClientHookCapture,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FieldObservation {
    pub field: String,
    pub positive_rows: u64,
    /// Structural hints of the field's positive values, sorted, at most eight.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(test, schemars(schema_with = "crate::value_shapes::schema"))]
    pub value_shapes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct QueryObservation {
    pub id: String,
    pub source_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_family: Option<String>,
    pub environment: EnvironmentId,
    pub query_sha256: String,
    pub result_sha256: String,
    pub audit_path: String,
    pub start: String,
    pub end: String,
    pub retrieved_at: String,
    pub caller_assertion: QueryResultAssertion,
    pub fields: Vec<FieldObservation>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UnverifiedFieldLead {
    pub source: Scope,
    pub field: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Progress {
    Done,
    Pending,
    Review,
    Unknown,
    #[serde(rename = "n-a")]
    NotApplicable,
}
impl std::fmt::Display for Progress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Done => "DONE",
            Self::Pending => "PENDING",
            Self::Review => "REVIEW",
            Self::Unknown => "UNKNOWN",
            Self::NotApplicable => "N/A",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum NativeSourceReason {
    FalconSensorNative,
    PlatformInternal,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SearchArguments {
    pub repository: String,
    pub query_string: String,
    pub start: String,
    pub end: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParserPageInput {
    pub offset: u32,
    pub limit: u32,
    pub result_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParserDetailInput {
    pub parser_id: String,
    pub result_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DiscoveryAnswer {
    pub probe_id: String,
    pub result_file: String,
}

fn deserialize_discovery_answer<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<DiscoveryAnswer>, D::Error> {
    DiscoveryAnswer::deserialize(deserializer).map(Some)
}

/// A review records its exact parser snapshot and line. It cannot assert observed presence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SemanticReview {
    pub line: u32,
    pub interpretation: String,
    pub evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RawSnapshot {
    pub sha256: String,
    pub retrieved_at: String,
    pub raw_hex: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    extended_result_framing: bool,
}

impl RawSnapshot {
    pub fn event_owners(&self) -> Result<discovery::EventOwners, Diagnostic> {
        let rows = self.normalized_result()?.rows;
        Ok(discovery::EventOwners::from_rows(
            rows.iter().filter_map(|row| row.get("#repo.cid")),
        ))
    }

    pub fn new(raw: &[u8], retrieved_at: &str) -> Result<Self, Diagnostic> {
        environment::parse_time(retrieved_at)?;
        if raw.len() > mcp::MAX_RESULT_BYTES {
            return Err(fail("Evidence exceeds the 8 MiB capture limit."));
        }
        Ok(Self {
            sha256: sha256_hex(raw),
            retrieved_at: retrieved_at.into(),
            raw_hex: batch_perf::encode_hex(raw),
            extended_result_framing: false,
        })
    }
    pub(super) fn from_verified_parts(
        sha256: String,
        retrieved_at: String,
        raw_hex: String,
        extended_result_framing: bool,
    ) -> Self {
        Self {
            sha256,
            retrieved_at,
            raw_hex,
            extended_result_framing,
        }
    }
    pub(crate) fn new_search_result(raw: &[u8], retrieved_at: &str) -> Result<Self, Diagnostic> {
        let mut snapshot = Self::new(raw, retrieved_at)?;
        snapshot.extended_result_framing = mcp::uses_extended_framing(raw);
        Ok(snapshot)
    }

    pub(crate) fn normalized_result(&self) -> Result<mcp::Normalized, Diagnostic> {
        mcp::normalize_framed(&self.bytes()?, self.extended_result_framing)
    }

    pub fn bytes(&self) -> Result<Vec<u8>, Diagnostic> {
        environment::parse_time(&self.retrieved_at)?;
        let bytes = batch_perf::decode_hex(&self.raw_hex)?;
        if sha256_hex(&bytes) != self.sha256 {
            return Err(fail(
                "Snapshot digest does not match its exact saved bytes.",
            ));
        }
        Ok(bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ScoutPlan {
    pub environment: EnvironmentId,
    pub arguments: SearchArguments,
    pub query_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(range(min = 1, max = 600)))]
    pub max_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ScoutEvidence {
    pub plan: ScoutPlan,
    pub snapshot: RawSnapshot,
    pub rows: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_proof: Option<NativeScoutProof>,
}

impl ScoutEvidence {
    fn summary(&self) -> ScoutSummary {
        ScoutSummary {
            plan: self.plan.clone(),
            raw_sha256: self.snapshot.sha256.clone(),
            retrieved_at: self.snapshot.retrieved_at.clone(),
            row_count: self.rows,
            native_provenance: self.native_proof.as_ref().map(NativeScoutProof::provenance),
        }
    }
}

/// A census plan now awaiting its capture, or the saved capture that already answers it.
#[derive(Debug)]
pub enum PrepareScoutOutcome {
    Prepared(ScoutPlan),
    Retained(ScoutSummary),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ConfirmedTarget {
    pub environment: EnvironmentId,
    pub scope: TargetScope,
    pub context: String,
    pub confirmed_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SourceReview {
    pub purpose: String,
    pub data_model: String,
    pub reviewed_at: String,
    pub evidence: String,
}

impl SourceReview {
    /// Every list of the map's sources shows `purpose` and `data_model`, so a new review keeps
    /// them short.
    pub fn new(
        purpose: String,
        data_model: String,
        reviewed_at: String,
        evidence: String,
    ) -> Result<Self, Diagnostic> {
        for (name, value) in [("purpose", &purpose), ("data_model", &data_model)] {
            let length = value.trim().chars().count();
            if length > MAX_DESCRIPTION_CHARS {
                return Err(fail(&format!(
                    "{name} has {length} characters. Use at most {MAX_DESCRIPTION_CHARS}, and put longer notes into evidence."
                )));
            }
        }
        let review = Self {
            purpose,
            data_model,
            reviewed_at,
            evidence,
        };
        validate_source_review(&review)?;
        Ok(review)
    }

    /// What the map says about the source. A review of an earlier release can be longer.
    pub fn description(&self) -> String {
        [&self.purpose, &self.data_model]
            .map(|text| {
                let text = text.trim();
                match text.char_indices().nth(MAX_DESCRIPTION_CHARS) {
                    Some((end, _)) => format!("{}…", &text[..end]),
                    None => text.to_owned(),
                }
            })
            .join(" ")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ParserBinding {
    Parser {
        parser_id: String,
        parser_sha256: String,
        reviewed_at: String,
        evidence: String,
        semantics: Vec<SemanticReview>,
    },
    NotApplicable {
        reason: NativeSourceReason,
        reviewed_at: String,
        evidence: String,
    },
}

/// The newest event that a census found for a source, and the end of the window of that census.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LastEvent {
    pub at: String,
    pub window_end: String,
}

/// The newest event of a source, as status and `env inspect` show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LastEventStatus {
    pub at: String,
    pub window_end: String,
    /// How long before the end of the window the event was, in whole units.
    pub before_window_end: String,
}

impl LastEvent {
    pub fn status(&self) -> Option<LastEventStatus> {
        let time = |text: &str| environment::parse_time(text).ok();
        let gap = time(&self.window_end)? - time(&self.at)?;
        let (count, unit) = match gap.whole_minutes() {
            minutes @ ..120 => (minutes.max(0), "minute"),
            minutes @ 120..4320 => (minutes / 60, "hour"),
            minutes => (minutes / 1440, "day"),
        };
        let before_window_end = match count {
            0 => "less than 1 minute".into(),
            1 => format!("1 {unit}"),
            _ => format!("{count} {unit}s"),
        };
        Some(LastEventStatus {
            at: self.at.clone(),
            window_end: self.window_end.clone(),
            before_window_end,
        })
    }

    /// Replace `saved` when this census is not older than the one that it came from.
    fn save_to(self, saved: &mut Option<Self>) {
        let end = |event: &Self| environment::parse_time(&event.window_end).ok();
        if saved.as_ref().is_none_or(|saved| end(saved) <= end(&self)) {
            *saved = Some(self);
        }
    }
}

/// The newest known event of a source: from the census of the run that made the map or from a census
/// of the inventory, whichever window ended last.
fn newest_event(
    mapped: Option<&environment::LegacySource>,
    scouted: Option<&LastEvent>,
) -> Option<LastEventStatus> {
    let measured = mapped
        .and_then(|source| source.evidence.as_ref())
        .and_then(|evidence| {
            let (_, end) = evidence.observation_window.as_deref()?.split_once('/')?;
            Some(LastEvent {
                at: evidence.last_event.clone()?,
                window_end: end.into(),
            })
        });
    let events = [scouted, measured.as_ref()].into_iter().flatten();
    events
        .max_by_key(|last| environment::parse_time(&last.window_end).ok())?
        .status()
}

/// What `newest_event` gives for each source in a map, by the source's ID there.
pub fn last_events(
    pack: &Pack,
    state: Option<&InventoryState>,
) -> BTreeMap<String, LastEventStatus> {
    let sources = state.into_iter().flat_map(|state| &state.sources);
    let scouted: BTreeMap<_, _> = sources
        .filter_map(|source| Some((source.id.clone(), source.last_event.as_ref()?)))
        .collect();
    let sources = pack.data.sources.iter();
    let events = sources.filter_map(|record| {
        let scouted = source_id(&record["selectors"]).and_then(|id| scouted.get(&id).copied());
        let source = environment::source(record).ok()?;
        let newest = newest_event(Some(&source), scouted)?;
        Some((source.id, newest))
    });
    events.collect()
}

/// The inventory source a pack source's selectors stand for: exact repository and type, with no
/// narrower event family or differing source type.
pub fn source_id(selectors: &Value) -> Option<String> {
    let repo = selectors["repo"].as_str();
    let type_ = selectors["type"].as_str();
    ((repo.is_some() || type_.is_some())
        && selectors["event_family"].is_null()
        && selectors["sourcetype"]
            .as_str()
            .is_none_or(|value| Some(value) == type_)
        && repo.into_iter().chain(type_).all(|value| {
            !value.trim().is_empty() && crate::language::plan::checked_text(value).is_ok()
        }))
    .then(|| {
        discovery::source_id(&Scope {
            repo: repo.map(str::to_owned),
            type_: type_.map(str::to_owned),
            event: None,
        })
    })
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct InventorySource {
    pub id: String,
    pub selectors: Scope,
    pub scouted_events: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event: Option<LastEvent>,
    pub expected: bool,
    pub review: Option<SourceReview>,
    pub binding: Option<ParserBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParserPage {
    pub offset: u32,
    pub limit: u32,
    pub snapshot: RawSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParserDeclarations {
    pub fields: Vec<String>,
    pub fields_to_tag: Vec<String>,
    pub array_fields: Vec<String>,
    pub review_lines: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParserSnapshot {
    pub id: String,
    pub name: String,
    pub snapshot: RawSnapshot,
    pub declarations: ParserDeclarations,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParserExclusion {
    pub parser_id: String,
    pub parser_sha256: String,
    pub reviewed_at: String,
    pub reason: String,
}

/// A binding or exclusion whose reviewed parser definition is not in the latest saved capture.
/// It satisfies nothing until a capture saves that definition again, as the same bytes or as
/// the same parsed resource.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SuspendedParserReview {
    Binding {
        source_id: String,
        /// SHA-256 of the reviewed parser resource after JSON parsing.
        resource_sha256: String,
        binding: ParserBinding,
    },
    Exclusion {
        resource_sha256: String,
        exclusion: ParserExclusion,
        /// Zero-based slot in the combined active and suspended exclusion order.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        position: Option<usize>,
    },
}

/// The latest capture saved a reviewed parser definition again as other bytes with the same
/// parsed resource, so the review made against `reviewed_sha256` stands on `saved_sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CarriedParserReview {
    pub parser_id: String,
    pub reviewed_sha256: String,
    pub saved_sha256: String,
}

/// How a parser import settled the bindings and exclusions that existed before it.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct ParserReviewCounts {
    pub kept: usize,
    pub carried: usize,
    pub suspended: usize,
    pub restored: usize,
}

pub const SUSPENDED_PARSER_REVIEWS: &str = "Some parser bindings or exclusions are suspended: the latest capture lacks the exact parser definition each was reviewed against, so they count for nothing until restored. They are kept with their line reviews and reasons. Import or fetch a capture that includes those definitions to restore them; where a parser has changed, review its new definition and bind or exclude it again.";
const SUSPENDED_SOURCE_BINDING: &str = "This source's parser binding is suspended: the latest capture lacks the exact parser definition it was reviewed against, so it counts for nothing until restored. Import or fetch a capture that includes that definition to restore it with its line reviews, or review the source's current parser definition and bind it again.";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PackReference {
    pub path: String,
    pub content_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_content_digest: Option<String>,
    pub imported_at: String,
    pub discovery_run: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pruned_at: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cleanup_pending: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DiscoveryRun {
    pub state_path: String,
    pub pack_path: String,
    pub receipt_path: String,
    pub start: String,
    pub end: String,
    pub source_ids: Vec<String>,
    pub value_fields: Vec<String>,
    pub max_queries: u32,
    pub max_seconds: u64,
    pub answered: usize,
    pub elapsed_seconds: f64,
    pub status: String,
    #[serde(default)]
    pub mode: DiscoveryMode,
    #[serde(default)]
    pub quick_depth: QuickDepth,
    /// Selected sources whose accepted volume answer in this run's window was zero, in request
    /// order. Written only for runs of the current discovery plan.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quiet_source_ids: Vec<String>,
    /// Selected sources whose accepted volume answer showed events, while the run is incomplete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events_source_ids: Vec<String>,
    /// Exact field names this relay measured, retained across pack replacement and pruning.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub measured_fields: BTreeMap<String, BTreeSet<String>>,
    /// When the measurements of `measured_fields` were retrieved. Later measurements of the same
    /// fields have other times. Earlier releases saved none.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub measured_at: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pruned_at: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cleanup_pending: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct InventoryFailure {
    pub stage: String,
    pub source_id: Option<String>,
    pub message: String,
    pub recorded_at: String,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct InventoryState {
    pub format: String,
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_evidence_schema_version: Option<u32>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub discovery_mode: DiscoveryMode,
    #[serde(default)]
    pub quick_depth: QuickDepth,
    #[serde(default)]
    pub unverified_leads: Vec<UnverifiedFieldLead>,
    #[serde(default)]
    pub query_observations: Vec<QueryObservation>,
    /// Searches a client hook passed to `env capture`. They support field grounding but are not
    /// inventory evidence: they are left out of the reconciliation fingerprint and replace
    /// one another.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub captured_observations: Vec<QueryObservation>,
    #[serde(default)]
    pub refresh_settings: RefreshSettings,
    #[serde(default)]
    pub refresh_attempts: Vec<RefreshAttempt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capability_runs: Vec<crate::capability::CapabilityRun>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_reminder: Option<RefreshReminder>,
    #[serde(default)]
    pub source_metadata: Vec<SourceMetadata>,
    #[serde(default)]
    pub pending_inventory: Vec<PendingInventoryWork>,
    pub scout_plan: Option<ScoutPlan>,
    /// Set when a scout plan is prepared and cleared when a reply to it is imported.
    #[serde(default, skip_serializing_if = "is_false")]
    pub scout_plan_pending: bool,
    pub scouting: Vec<ScoutEvidence>,
    pub target: Option<ConfirmedTarget>,
    pub sources: Vec<InventorySource>,
    /// Sources the user recorded as known to be quiet, at most one record per source.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_quiet_sources: Vec<KnownQuietSource>,
    pub parser_pages: Vec<ParserPage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parser_update_listing: Option<ParserUpdateListing>,
    pub parsers: Vec<ParserSnapshot>,
    pub parser_exclusions: Vec<ParserExclusion>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suspended_parser_reviews: Vec<SuspendedParserReview>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub carried_parser_reviews: Vec<CarriedParserReview>,
    pub packs: Vec<PackReference>,
    #[serde(default)]
    pub active_pack: Option<PackReference>,
    pub discovery_runs: Vec<DiscoveryRun>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub native_runs: Vec<NativeRun>,
    pub parser_runs: Vec<ParserRun>,
    pub failures: Vec<InventoryFailure>,
    pub reconciled_evidence_sha256: Option<String>,
    pub reconciled_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParserUpdateListing {
    pub pages: Vec<ParserPage>,
    /// The latest fetch could not finish this list, even if an older capture is still saved.
    pub incomplete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParserRun {
    pub started_at: String,
    pub max_pages: u32,
    pub max_parsers: u32,
    pub max_seconds: u64,
    pub pages_completed: usize,
    pub parsers_completed: usize,
    pub elapsed_seconds: f64,
    pub failure: Option<Diagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FieldStatus {
    pub field: String,
    pub declared: bool,
    pub observed: bool,
    pub measured: bool,
    /// A population record exists, but no adopted or retained run covers this field.
    #[serde(default, skip_serializing_if = "is_false")]
    pub needs_measurement_proof: bool,
    /// Present in a field listing without a qualifying population measurement.
    /// False once the field has a qualifying measurement.
    #[serde(default)]
    pub listed_only: bool,
    /// Measured with a qualifying zero count (`measured && !observed`).
    #[serde(default)]
    pub measured_zero: bool,
    pub status: Progress,
    pub values: Progress,
    pub values_requested: bool,
    /// The retained pack holds at least one observed value for this field. This describes
    /// cumulative evidence. A later sample can return no values while this flag stays true.
    #[serde(default)]
    pub values_saved: bool,
    pub evidence_dates: Vec<String>,
    pub not_reobserved: bool,
    #[serde(skip)]
    pub(crate) measurement: Option<environment::FieldMeasurement>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SourceRestrictions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sourcetype: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_family: Option<String>,
    pub discovery_compatible: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SourceStatus {
    pub source_id: String,
    pub expected: bool,
    pub selectors: Scope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained_restrictions: Option<SourceRestrictions>,
    pub scouted_events: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event: Option<LastEventStatus>,
    pub review: Option<SourceReview>,
    pub binding: Option<ParserBinding>,
    pub status: Progress,
    pub interpretation: Progress,
    pub parser: Progress,
    pub measurements: Progress,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_measurement: Option<NativeMeasurementStatus>,
    pub observation: Progress,
    #[serde(default)]
    pub field_coverage: SourceFieldCoverage,
    pub fields: Vec<FieldStatus>,
    pub record_kinds: Vec<RecordKind>,
    pub unobserved_declared_fields: Vec<String>,
    pub next_actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet: Option<QuietSource>,
    /// The user's record that this source is known to be quiet, with the zero it rests on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_quiet: Option<KnownQuietStatus>,
    /// Known quiet, and the run with the zero left nothing open.
    #[serde(skip)]
    pub measurement_excused: bool,
}

/// A source whose latest discovery run measured zero events in its window.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct QuietSource {
    /// The inventory's own run; absent for a zero from an imported native run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_run_id: Option<String>,
    pub events: u64,
    pub start: String,
    pub end: String,
    pub view: String,
    /// What saved census captures show for this source's repository.
    pub census: String,
    /// Other types with events in this repository, from saved scout and refresh captures,
    /// latest positive capture per type, at most 25 by count.
    pub other_types: Vec<CensusType>,
    pub omitted_types: usize,
    /// A matching capture reached the row ceiling, so it may not list every type.
    pub ceiling_capture: bool,
    /// An optional query the agent may run itself over the same window and view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CensusType {
    #[serde(rename = "type")]
    pub type_: String,
    pub events: u64,
    pub view: String,
    pub start: String,
    pub end: String,
    pub retrieved_at: String,
}

pub const NO_REPOSITORY_CENSUS: &str =
    "No repository-keyed census lookup is possible without a repository; no query is suggested.";
pub const NO_CENSUS_CAPTURE: &str = "no census capture for this repository";
pub const NO_OTHER_CENSUS_TYPE: &str =
    "Saved census captures for this repository show no other type with events.";
pub const OTHER_CENSUS_TYPES: &str =
    "Other types with events in this repository, as seen in saved census captures:";
pub const QUIET_NOTE: &str = "Zero events in this window does not show that the source is gone. Discovery reserves nothing for the query and never reads its answer.";
pub const QUIET_BRIEF_POINTER: &str = "Some selected sources had zero events in their latest discovery window. Read status --json for each zero, its window, other types seen in that repository and an optional query.";
const KNOWN_QUIET_BRIEF_LIMIT: usize = 5;
const KNOWN_QUIET_BRIEF_POINTER: &str = "Some expected sources are recorded as known quiet. Always name them when you report completion. Read status --json for the view and the reason of each one.";
pub const QUIET_RUN_BRIEF_POINTER: &str = "Some selected sources had zero events in this discovery run. Read the full output for this run_index for each zero, its window, other types seen in that repository and an optional query.";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParserSummary {
    pub id: String,
    pub name: String,
    pub sha256: String,
    pub retrieved_at: String,
    pub declared_fields: Vec<String>,
    pub fields_to_tag: Vec<String>,
    pub array_fields: Vec<String>,
    pub review_lines: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ScoutSummary {
    pub plan: ScoutPlan,
    pub raw_sha256: String,
    pub retrieved_at: String,
    pub row_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_provenance: Option<NativeScoutProvenance>,
}

/// The commands add these sections to a full status after serializing it.
#[cfg(test)]
fn command_sections(schema: &mut schemars::Schema) {
    let properties = schema.get_mut("properties").and_then(Value::as_object_mut);
    properties.unwrap().extend([
        ("capture".into(), json!({"type":"object",
            "description":"What the capture hook recorded for this inventory. Action replies leave it out."})),
        ("guard_health".into(), json!({"type":"object",
            "description":"Added by `status --guard-events FILE`."})),
        ("reference_coverage".into(), json!({"type":"string",
            "description":"Platform version and reference review date reported by status."})),
    ]);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema), schemars(transform = command_sections))]
#[serde(deny_unknown_fields)]
pub struct InventoryStatus {
    pub schema_version: u32,
    pub blank_canvas: bool,
    pub full_map_complete: bool,
    pub selected_scope_complete: bool,
    pub quick_scope_complete: bool,
    /// Everything the confirmed scope and mode need is done, except that one or more expected
    /// sources are known quiet. The completion flags above stay false.
    #[serde(default)]
    pub complete_except_known_quiet: bool,
    /// Expected sources recorded as known quiet whose measurement is not done.
    #[serde(default)]
    pub known_quiet_source_count: usize,
    pub discovery_mode: DiscoveryMode,
    pub quick_depth: QuickDepth,
    pub unverified_lead_count: usize,
    pub query_observation_count: usize,
    pub captured_observation_count: usize,
    pub refresh_settings: RefreshSettings,
    pub automatic_refresh_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_reminder: Option<RefreshReminderStatus>,
    pub refresh_attempts: Vec<RefreshStatus>,
    pub refresh_blocked: bool,
    pub capabilities: Vec<crate::capability::CapabilityStatus>,
    pub capability_blocked: bool,
    pub pending_inventory: Vec<PendingInventoryWork>,
    pub inventory_notification_count: usize,
    pub settings_attention: bool,
    pub unverified_leads: Vec<UnverifiedFieldLead>,
    pub query_observations: Vec<QueryObservation>,
    pub captured_observations: Vec<QueryObservation>,
    pub message: String,
    pub target: Progress,
    pub environment: Option<EnvironmentId>,
    pub target_scope: Option<TargetScope>,
    pub context: Option<String>,
    pub scouting: Progress,
    pub parser_catalog: Progress,
    pub reconciliation: Progress,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_detail: Option<CompletionDetail>,
    pub parser_count: usize,
    pub parser_page_count: usize,
    pub parsers: Vec<ParserSummary>,
    pub scouting_evidence: Vec<ScoutSummary>,
    pub unclassified_parser_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suspended_parser_reviews: Vec<SuspendedParserReview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspended_parser_exclusions: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub carried_parser_reviews: Vec<CarriedParserReview>,
    #[serde(default)]
    pub field_coverage: InventoryFieldCoverage,
    pub sources: Vec<SourceStatus>,
    pub discovery_runs: Vec<DiscoveryRun>,
    pub parser_runs: Vec<ParserRun>,
    pub failures: Vec<InventoryFailure>,
    pub next_actions: Vec<String>,
    pub covered_queries_usable: bool,
    pub active_pack: Option<PackReference>,
    /// Present only for an inventory that was chosen as the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_inventory: Option<DefaultInventory>,
    /// The retained discovery run that blocks another search, when the caller checked it.
    #[serde(skip)]
    pub retained_run_blocker: Option<RetainedRun>,
    /// The failed runs whose work is done or no longer wanted, by index.
    #[serde(skip)]
    pub(crate) settled_failures: BTreeSet<usize>,
}

/// The state file chosen as the default inventory and the default location it stands in for.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DefaultInventory {
    pub state: String,
    pub replaces: String,
}

/// What the progress words cover and what is still open, derived from the rest of the status.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CompletionDetail {
    /// Review time of the current evidence fingerprint; null unless reconciliation is done.
    pub evidence_reviewed_at: Option<String>,
    pub reconciliation_meaning: String,
    pub expected_sources_open: OpenSourceCounts,
    pub parser_catalog_captured: bool,
    /// A prepared census has no saved capture yet.
    pub scout_awaiting_capture: bool,
    /// The most recently imported census; null before any census is saved.
    pub latest_census: Option<CensusSize>,
    /// The first step status and reconcile advise; null when no listed step is open.
    #[serde(default)]
    pub next_action: Option<String>,
}

/// A retained discovery run that must be handled before another search, or that needs more time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetainedRun {
    /// It is paused at its time limit. It blocks no search.
    OutOfTime(usize),
    /// Its checkpoint is readable, so it can be continued or paused.
    Settle(usize),
    /// Its checkpoint is missing or cannot be read.
    Unreadable(usize),
    /// Its checkpoint is there, but the pack that it saved is missing or changed.
    LostPack(usize),
    /// Its checkpoint is there, but the receipt that it saved is missing or changed.
    LostReceipt(usize),
    /// Its checkpoint was written by a different release, which alone can settle it.
    ProducerMismatch(usize),
    /// Its checkpoint belongs to a different inventory, so this inventory cannot change it.
    OwnerMismatch(usize),
}

/// Expected sources whose work in each category is not done. `measurements` leaves out a known
/// quiet source, unless a run for it is open or the run with its zero failed for another reason.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct OpenSourceCounts {
    pub interpretation_review: usize,
    pub parser_review_or_binding: usize,
    pub measurements: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CensusSize {
    pub rows: usize,
    pub at_row_ceiling: bool,
}

impl QueryObservation {
    fn confirms_field_identity(&self, source_id: &str, req_path: &str, req_is_tag: bool) -> bool {
        self.source_id == source_id
            && self.fields.iter().any(|field| {
                field.positive_rows > 0
                    && environment::measured_field_identity(&field.field) == (req_path, req_is_tag)
            })
    }

    /// Orders captures of one source. A later window start outranks more pack measurements, so
    /// a capture is only ever replaced by one that starts no earlier.
    fn capture_rank(
        &self,
    ) -> Result<(time::OffsetDateTime, time::OffsetDateTime, &str), Diagnostic> {
        Ok((
            environment::parse_time(&self.start)?,
            environment::parse_time(&self.retrieved_at)?,
            &self.id,
        ))
    }
    fn digest(&self) -> Result<String, Diagnostic> {
        let mut copy = self.clone();
        copy.id.clear();
        serde_json::to_vec(&copy)
            .map(|bytes| sha256_hex(&bytes))
            .map_err(|_| fail("Cannot fingerprint query observations."))
    }
    pub fn validate(&self) -> Result<(), Diagnostic> {
        environment::validate_identity(&self.environment)?;
        if self
            .event_family
            .as_deref()
            .is_some_and(|name| !environment::plain_event_name(name))
        {
            return Err(fail("Invalid query observation event family."));
        }
        if self.caller_assertion == QueryResultAssertion::ClientHookCapture {
            // The agent chose this window for its own search, so its length is not limited.
            if !self.start.ends_with('Z')
                || !self.end.ends_with('Z')
                || environment::parse_time(&self.start)? >= environment::parse_time(&self.end)?
            {
                return Err(fail(
                    "Captured searches need increasing absolute UTC windows.",
                ));
            }
        } else {
            let request: DiscoverRequest = serde_json::from_value(json!({
                "schema_version":1,"environment":self.environment,"start":self.start,"end":self.end,
                "sources":[{"type":"observation-validation"}],"max_queries":1,"max_seconds":1
            }))
            .map_err(|_| fail("Invalid query observation window."))?;
            discovery::validate_request(&request)?;
        }
        if environment::parse_time(&self.retrieved_at)? < environment::parse_time(&self.end)? {
            return Err(fail(
                "Query result retrieval must not precede its completed window.",
            ));
        }
        let digest_ok =
            |digest: &str| digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit());
        if !digest_ok(&self.query_sha256)
            || !digest_ok(&self.result_sha256)
            || self.id != self.digest()?
            || !std::path::Path::new(&self.audit_path).is_absolute()
            || self.fields.is_empty()
            || self.fields.len() > 4000
        {
            return Err(fail(
                "Invalid query observation fingerprints, audit path or fields.",
            ));
        }
        let mut fields = BTreeSet::new();
        for field in &self.fields {
            crate::language::plan::checked_field(&field.field)?;
            if field.positive_rows == 0
                || field.positive_rows >= 10_000
                || !fields.insert(&field.field)
            {
                return Err(fail(
                    "Query observations require distinct fields with 1..9999 positive rows.",
                ));
            }
            if !crate::value_shapes::valid(&field.value_shapes) {
                return Err(fail(
                    "Query observation value shapes must be distinct known tags in sorted order, at most eight.",
                ));
            }
        }
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub fn from_result(
        query: &[u8],
        result: &[u8],
        environment: EnvironmentId,
        source: Scope,
        start: String,
        end: String,
        retrieved_at: String,
        caller_assertion: QueryResultAssertion,
        audit_path: String,
    ) -> Result<Self, Diagnostic> {
        Self::from_result_or_replay(
            query,
            result,
            environment,
            source,
            start,
            end,
            retrieved_at,
            caller_assertion,
            audit_path,
            None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn from_result_or_replay(
        query: &[u8],
        result: &[u8],
        environment: EnvironmentId,
        source: Scope,
        start: String,
        end: String,
        retrieved_at: String,
        caller_assertion: QueryResultAssertion,
        audit_path: String,
        retained: Option<&Self>,
    ) -> Result<Self, Diagnostic> {
        use crate::language::ast::{Call, Filter, Pattern, Step, Value as AstValue};
        let start = environment::normalize_request_time(&start)?;
        let end = environment::normalize_request_time(&end)?;
        scope_ok(&source)?;
        let query_text = std::str::from_utf8(query)
            .map_err(|_| fail("Query file must contain exact UTF-8 CQL."))?;
        let (pipeline, takes_parameters) =
            crate::language::parser::parse_with_parameters(query_text).map_err(|e| e.diagnostic)?;
        if crate::language::validate::validate(&pipeline, query_text).status
            != crate::contracts::Acceptance::Accepted
        {
            return Err(fail(
                "Query observations require a query accepted by the bundled language profile.",
            ));
        }
        // Lower the attested selector through the same literal encoder used by generated queries.
        let expected_query = crate::language::plan::lower(&crate::contracts::Plan {
            source: source.clone(),
            filters: vec![],
            steps: vec![],
        })?
        .render();
        let expected = crate::language::parser::parse(&expected_query).map_err(|e| e.diagnostic)?;
        let mut expected_patterns = BTreeMap::new();
        // Source selectors must stay explicit `=` comparisons, never filter-call arguments.
        fn names_selector(call: &Call) -> bool {
            call.args.iter().any(|arg| {
                let values = match &arg.value {
                    AstValue::Array(values) => values.as_slice(),
                    value => std::slice::from_ref(value),
                };
                values.iter().any(|value| match value {
                    AstValue::Word(text) | AstValue::String(text) => {
                        matches!(text.as_str(), "#repo" | "#type")
                    }
                    _ => false,
                })
            })
        }
        fn direct(value: &AstValue) -> bool {
            match value {
                AstValue::Word(_)
                | AstValue::String(_)
                | AstValue::Number(_)
                | AstValue::Bool(_) => true,
                AstValue::Array(values) => values.iter().all(direct),
                _ => false,
            }
        }
        fn projection(
            values: &AstValue,
            selected: Option<&BTreeSet<String>>,
            implicit_time: bool,
        ) -> Result<BTreeSet<String>, Diagnostic> {
            let values = match values {
                AstValue::Array(values) => values.as_slice(),
                value => std::slice::from_ref(value),
            };
            let mut fields = BTreeSet::new();
            for value in values {
                let field = match value {
                    AstValue::Word(field) | AstValue::String(field) => field,
                    _ => {
                        return Err(fail(
                            "Derived or aliased observation projections are unsupported.",
                        ));
                    }
                };
                crate::language::plan::checked_field(field)?;
                if field.contains('*')
                    || selected.is_some_and(|previous| {
                        !previous.contains(field)
                            && !(implicit_time
                                && field == crate::catalog::SELECT_IMPLICIT_TIMESTAMP)
                    })
                {
                    return Err(fail(
                        "Observation projections must preserve direct unchanged fields.",
                    ));
                }
                fields.insert(field.clone());
            }
            Ok(fields)
        }
        fn comparisons<'a>(
            filter: &'a Filter,
            out: &mut Vec<(&'a str, &'a str, &'a Pattern)>,
        ) -> Result<(), Diagnostic> {
            match filter {
                Filter::And(filters) => {
                    for filter in filters {
                        comparisons(filter, out)?;
                    }
                }
                Filter::Compare {
                    field, op, value, ..
                } => {
                    if let Pattern::Regex { pattern, .. } = value
                        && !crate::language::validate::regex_captures(pattern).is_empty()
                    {
                        return Err(fail(
                            "Regex capture fields cannot establish direct source observations.",
                        ));
                    }
                    out.push((field, op, value));
                }
                Filter::Or(filters) => {
                    let mut alternatives = vec![];
                    for filter in filters {
                        comparisons(filter, &mut alternatives)?;
                    }
                    if alternatives
                        .iter()
                        .any(|(field, _, _)| matches!(*field, "#repo" | "#type"))
                    {
                        return Err(fail(
                            "Alternate source selectors cannot establish one observed source.",
                        ));
                    }
                }
                Filter::Not(filter) => {
                    let mut negated = vec![];
                    comparisons(filter, &mut negated)?;
                    if negated
                        .iter()
                        .any(|(field, _, _)| matches!(*field, "#repo" | "#type"))
                    {
                        return Err(fail(
                            "Negated source selectors cannot establish one observed source.",
                        ));
                    }
                }
                Filter::Call(call)
                    if crate::app::pure_filter_call(call) && !names_selector(call) => {}
                Filter::Call(_) => {
                    return Err(fail(
                        "Computed filter calls cannot establish direct query observations.",
                    ));
                }
                Filter::Text(Pattern::Regex { pattern, .. })
                    if !crate::language::validate::regex_captures(pattern).is_empty() =>
                {
                    return Err(fail(
                        "Regex capture fields cannot establish direct source observations.",
                    ));
                }
                _ => {}
            }
            Ok(())
        }
        fn safe_group_by_call(call: &Call, out: &mut BTreeSet<String>) -> Result<(), Diagnostic> {
            let err = || {
                fail(
                    "Derived, aliased, aggregate, join and synthetic result pipelines cannot establish direct field observations.",
                )
            };
            let Some(resolved) = crate::catalog::resolve(call) else {
                return Err(err());
            };
            if !resolved.diagnostics.is_empty() {
                return Err(err());
            }
            if resolved.function.name == "stats" {
                if call
                    .args
                    .iter()
                    .any(|arg| !arg.name.as_deref().is_none_or(|name| name == "function"))
                {
                    return Err(err());
                }
                return match resolved.arguments.get("function") {
                    Some(nested) => safe_group_by_function(nested, out),
                    None => {
                        out.insert("_count".into());
                        Ok(())
                    }
                };
            }
            if !matches!(
                resolved.function.name,
                "count"
                    | "sum"
                    | "avg"
                    | "min"
                    | "max"
                    | "percentile"
                    | "range"
                    | "stdDev"
                    | "counterAsRate"
                    | "collect"
                    | "selectLast"
                    | "selectFromMax"
                    | "selectFromMin"
            ) {
                return Err(err());
            }
            if call.args.iter().any(|arg| !direct(&arg.value)) {
                return Err(err());
            }
            let Some((outputs, retains)) = crate::catalog::aggregate_outputs(call) else {
                return Err(err());
            };
            if retains || outputs.is_empty() || outputs.iter().any(|field| field.contains('*')) {
                return Err(err());
            }
            for field in &outputs {
                crate::language::plan::checked_field(field)?;
            }
            out.extend(outputs);
            Ok(())
        }
        fn safe_group_by_function(
            value: &AstValue,
            out: &mut BTreeSet<String>,
        ) -> Result<(), Diagnostic> {
            match value {
                AstValue::Array(items) => {
                    if items.is_empty() {
                        return Err(fail(
                            "Derived, aliased, aggregate, join and synthetic result pipelines cannot establish direct field observations.",
                        ));
                    }
                    for item in items {
                        safe_group_by_function(item, out)?;
                    }
                    Ok(())
                }
                AstValue::Word(name) => safe_group_by_call(&Call::new(name, vec![]), out),
                AstValue::Call(call) => safe_group_by_call(call, out),
                _ => Err(fail(
                    "Derived, aliased, aggregate, join and synthetic result pipelines cannot establish direct field observations.",
                )),
            }
        }
        let semantic_steps: Vec<_> = expected.steps.iter().map(Step::semantic).collect();
        for step in semantic_steps.iter() {
            let step = step.as_ref();
            if let Step::Filter(filter) = step {
                let mut found = vec![];
                comparisons(filter, &mut found)?;
                for (field, _, pattern) in found {
                    expected_patterns.insert(field, pattern);
                }
            }
        }
        let mut families = BTreeSet::new();
        let bind_family =
            !takes_parameters && retained.is_none_or(|saved| saved.event_family.is_some());
        let mut seen_selectors = BTreeSet::new();
        let mut implicit_time = false;
        let mut selected: Option<BTreeSet<String>> = None;
        let mut non_creditable = BTreeSet::<String>::new();
        let mut grouped = false;
        let semantic_steps: Vec<_> = pipeline.steps.iter().map(Step::semantic).collect();
        for step in semantic_steps.iter() {
            let step = step.as_ref();
            match step {
                Step::Filter(filter) => {
                    let mut found = vec![];
                    comparisons(filter, &mut found)?;
                    for (field, op, pattern) in found {
                        if bind_family
                            && field == "#event_simpleName"
                            && op == "="
                            && let Pattern::Text(name) = pattern
                            && selected
                                .as_ref()
                                .is_none_or(|fields| fields.contains(field))
                            && !name.contains('*')
                        {
                            families.insert(name);
                        }
                        if !matches!(field, "#repo" | "#type") {
                            continue;
                        }
                        if selected
                            .as_ref()
                            .is_some_and(|fields| !fields.contains(field))
                        {
                            return Err(fail(
                                "Query source selectors must constrain input events before projection or grouping.",
                            ));
                        }
                        let value = if field == "#repo" {
                            source.repo.as_deref()
                        } else {
                            source.type_.as_deref()
                        };
                        let exact = value.is_some_and(|value| {
                            matches!(pattern, Pattern::Text(text) if text == value && !text.contains('*'))
                                || expected_patterns.get(field).is_some_and(|expected| *expected == pattern)
                        });
                        if op != "=" || !exact {
                            return Err(fail(
                                "Query source selectors must exactly match one attested source.",
                            ));
                        }
                        seen_selectors.insert(field);
                    }
                }
                Step::Call(call) if crate::app::pure_filter_call(call) => {
                    if names_selector(call) {
                        return Err(fail(
                            "Query source selectors must exactly match one attested source.",
                        ));
                    }
                }
                Step::Call(call)
                    if call.name.eq_ignore_ascii_case("select")
                        || call.name.eq_ignore_ascii_case("table") =>
                {
                    let list = call
                        .args
                        .iter()
                        .position(|arg| arg.name.as_deref().is_none_or(|name| name == "fields"))
                        .filter(|_| {
                            call.name.eq_ignore_ascii_case("table") || call.args.len() == 1
                        });
                    let Some(list) = list else {
                        return Err(fail("Observation select requires one direct field list."));
                    };
                    if call
                        .args
                        .iter()
                        .enumerate()
                        .any(|(index, arg)| index != list && !direct(&arg.value))
                    {
                        return Err(fail(
                            "Observation row selection cannot compute or import fields.",
                        ));
                    }
                    let time = crate::catalog::SELECT_IMPLICIT_TIMESTAMP;
                    let had_time = implicit_time
                        || selected.as_ref().is_none_or(|fields| fields.contains(time));
                    if non_creditable.is_empty() {
                        selected = Some(projection(
                            &call.args[list].value,
                            selected.as_ref(),
                            implicit_time,
                        )?);
                    } else {
                        let allowed: BTreeSet<String> = selected
                            .as_ref()
                            .into_iter()
                            .flatten()
                            .chain(&non_creditable)
                            .cloned()
                            .collect();
                        let projected =
                            projection(&call.args[list].value, Some(&allowed), implicit_time)?;
                        let kept = projected
                            .iter()
                            .filter(|field| {
                                selected
                                    .as_ref()
                                    .is_none_or(|previous| previous.contains(*field))
                                    || implicit_time && field.as_str() == time
                            })
                            .cloned()
                            .collect();
                        non_creditable.retain(|field| projected.contains(field));
                        selected = Some(kept);
                    }
                    implicit_time = call.name.eq_ignore_ascii_case("select")
                        && had_time
                        && selected
                            .as_ref()
                            .is_some_and(|fields| !fields.contains(time));
                }
                Step::Call(call) if call.name.eq_ignore_ascii_case("groupBy") => {
                    let err = || {
                        fail(
                            "Derived, aliased, aggregate, join and synthetic result pipelines cannot establish direct field observations.",
                        )
                    };
                    let Some(resolved) = crate::catalog::resolve(call) else {
                        return Err(err());
                    };
                    if resolved.function.name != "groupBy" || !resolved.diagnostics.is_empty() {
                        return Err(err());
                    }
                    if resolved
                        .arguments
                        .get("limit")
                        .is_some_and(|value| !direct(value))
                    {
                        return Err(fail(
                            "Observation row selection cannot compute or import fields.",
                        ));
                    }
                    let Some(field_arg) = resolved.arguments.get("field") else {
                        return Err(err());
                    };
                    let keys = projection(field_arg, selected.as_ref(), implicit_time)?;
                    if keys.is_empty() {
                        return Err(err());
                    }
                    let mut agg_outputs = BTreeSet::new();
                    match resolved.arguments.get("function") {
                        Some(function) => safe_group_by_function(function, &mut agg_outputs)?,
                        None => {
                            agg_outputs.insert("_count".into());
                        }
                    }
                    if !agg_outputs.is_disjoint(&keys) {
                        return Err(err());
                    }
                    selected = Some(keys);
                    implicit_time = false;
                    non_creditable = agg_outputs;
                    grouped = true;
                }
                Step::Call(call)
                    if call.name.eq_ignore_ascii_case("head")
                        || call.name.eq_ignore_ascii_case("tail")
                        || call.name.eq_ignore_ascii_case("sort") =>
                {
                    if call.args.iter().any(|arg| !direct(&arg.value)) {
                        return Err(fail(
                            "Observation row selection cannot compute or import fields.",
                        ));
                    }
                }
                _ => {
                    return Err(fail(
                        "Derived, aliased, aggregate, join and synthetic result pipelines cannot establish direct field observations.",
                    ));
                }
            }
        }
        if expected_patterns
            .keys()
            .any(|field| !seen_selectors.contains(field))
        {
            return Err(fail(
                "Query must explicitly constrain every attested source selector.",
            ));
        }
        let event_family = if families.len() == 1 {
            families
                .pop_first()
                .filter(|name| environment::plain_event_name(name))
                .cloned()
        } else {
            None
        };
        let normalized = mcp::normalize(result)?;
        if normalized.rows.is_empty() || normalized.rows.len() >= 10_000 {
            return Err(fail(
                "Empty or cap-sized results cannot establish field observations.",
            ));
        }
        // Grouped rows never supply value shapes; legacy direct observations replay without them.
        let record_shapes = !grouped
            && retained.is_none_or(|saved| {
                saved
                    .fields
                    .iter()
                    .any(|field| !field.value_shapes.is_empty())
            });
        let mut fields = BTreeMap::<String, (u64, Vec<String>)>::new();
        let mut earlier_shapes = BTreeMap::<String, Vec<String>>::new();
        let mut empty = BTreeSet::new();
        for row in normalized.rows {
            if let (Some(family), Some(value)) = (&event_family, row.get("#event_simpleName"))
                && value.as_str() != Some(family)
            {
                return Err(fail(
                    "Result event tag differs from the query's exact event filter.",
                ));
            }
            for (selector, expected) in [("#repo", &source.repo), ("#type", &source.type_)] {
                if let Some(value) = row.get(selector)
                    && expected
                        .as_ref()
                        .is_some_and(|expected| value.as_str() != Some(expected))
                {
                    return Err(fail(
                        "Result source selectors differ from the attested query source.",
                    ));
                }
            }
            for (field, value) in row {
                if non_creditable.contains(&field) {
                    continue;
                }
                if selected
                    .as_ref()
                    .is_some_and(|selected| !selected.contains(&field))
                {
                    // Hosts may return event metadata beside a projection; it is never recorded.
                    if discovery::HOST_METADATA.contains(&field.as_str()) {
                        continue;
                    }
                    return Err(fail(
                        "Result contains a field outside its unchanged projection.",
                    ));
                }
                crate::language::plan::checked_field(&field)?;
                let positive = match &value {
                    Value::Null => false,
                    Value::String(value) => !value.trim().is_empty(),
                    Value::Array(value) => !value.is_empty(),
                    Value::Object(value) => !value.is_empty(),
                    _ => true,
                };
                if positive {
                    let earlier = earlier_shapes.entry(field.clone()).or_default();
                    let (rows, shapes) = fields.entry(field).or_default();
                    *rows += 1;
                    if record_shapes && let Some(tag) = crate::value_shapes::classify(&value) {
                        crate::value_shapes::insert(shapes, tag);
                    }
                    if record_shapes
                        && let Some(tag) = crate::value_shapes::classify_through_0_1_20(&value)
                    {
                        crate::value_shapes::insert(earlier, tag);
                    }
                } else {
                    empty.insert(field);
                }
            }
        }
        if fields.is_empty() {
            let mut names = crate::app::uncredited_observation_fields(query_text, &[])?;
            if names.is_empty() {
                names.extend(empty);
            }
            if names.is_empty() {
                return Err(fail(&format!(
                    "{NO_FIELD_VALUE}. Save a complete result whose rows have fields with nonempty values."
                )));
            }
            let shown = names.len().min(20);
            let mut list = names[..shown].join(", ");
            if names.len() > shown {
                list.push_str(&format!(" and {} more", names.len() - shown));
            }
            return Err(fail(&format!(
                "{NO_FIELD_VALUE}: {list}. {SAVE_FIELD_VALUES}"
            )));
        }
        let mut observation = Self {
            id: String::new(),
            source_id: discovery::source_id(&source),
            event_family,
            environment,
            query_sha256: sha256_hex(query),
            result_sha256: sha256_hex(result),
            audit_path,
            start,
            end,
            retrieved_at,
            caller_assertion,
            fields: fields
                .into_iter()
                .map(|(field, (positive_rows, value_shapes))| FieldObservation {
                    field,
                    positive_rows,
                    value_shapes,
                })
                .collect(),
        };
        if let Some(saved) = retained {
            for (time, original) in [
                (&mut observation.start, &saved.start),
                (&mut observation.end, &saved.end),
                (&mut observation.retrieved_at, &saved.retrieved_at),
            ] {
                if environment::exact_time_key(time)? != environment::exact_time_key(original)? {
                    return Err(fail("Retained observation time differs from this import."));
                }
                time.clone_from(original);
            }
            // A record of an earlier release keeps the shapes that release gave.
            if saved
                .fields
                .iter()
                .map(|field| &field.value_shapes)
                .eq(earlier_shapes.values())
            {
                for (field, shapes) in observation
                    .fields
                    .iter_mut()
                    .zip(earlier_shapes.into_values())
                {
                    field.value_shapes = shapes;
                }
            }
        }
        observation.id = observation.digest()?;
        observation.validate()?;
        if retained.is_some_and(|saved| saved != &observation) {
            return Err(fail(
                "Retained query observation differs from this exact import.",
            ));
        }
        Ok(observation)
    }
}

/// Compact opt-in status. Full reports retain their existing JSON contract.
pub fn summary(status: &InventoryStatus) -> Value {
    let mut summary = json!({
        "schema_version":status.schema_version,"summary":true,"blank_canvas":status.blank_canvas,
        "full_map_complete":status.full_map_complete,"selected_scope_complete":status.selected_scope_complete,
        "quick_scope_complete":status.quick_scope_complete,
        "complete_except_known_quiet":status.complete_except_known_quiet,"known_quiet_source_count":status.known_quiet_source_count,
        "discovery_mode":status.discovery_mode,"quick_depth":status.quick_depth,
        "message":status.message,"environment":status.environment,"target_scope":status.target_scope,
        "progress":{"target":status.target,"scouting":status.scouting,"parser_catalog":status.parser_catalog,"reconciliation":status.reconciliation},
        "completion_detail":status.completion_detail,
        "counts":{"sources":status.sources.len(),"expected_sources":status.sources.iter().filter(|s|s.expected).count(),
            "parsers":status.parser_count,"parser_pages":status.parser_page_count,"unclassified_parsers":status.unclassified_parser_ids.len(),
            "suspended_parser_exclusions":status.suspended_parser_exclusions.unwrap_or_default(),
            "discovery_runs":status.discovery_runs.len(),"parser_runs":status.parser_runs.len(),"failures":status.failures.len(),
            "unverified_leads":status.unverified_lead_count,"query_observations":status.query_observation_count,"captured_observations":status.captured_observation_count,
            "pending_inventory":status.pending_inventory.len(),"inventory_notifications":status.inventory_notification_count},
        "field_coverage":status.field_coverage,
        "refresh_settings":status.refresh_settings,"automatic_refresh_available":status.automatic_refresh_available,
        "refresh_reminder":status.refresh_reminder,"refresh_blocked":status.refresh_blocked,
        "capabilities":status.capabilities,"capability_blocked":status.capability_blocked,
        "settings_attention":status.settings_attention,
        "refresh_attempts":status.refresh_attempts,
        "pending_inventory":status.pending_inventory,
        "sources":status.sources.iter().map(|source| {
            let mut row = json!({"source_id":source.source_id,"selectors":source.selectors,
            "expected":source.expected,"status":source.status,"interpretation":source.interpretation,"parser":source.parser,
            "measurements":source.measurements,"observation":source.observation,"scouted_events":source.scouted_events,
            "fields":source.field_coverage.counts,
            "field_listing":source.field_coverage.listing,
            "next_actions":source.next_actions});
            if let Some(window) = &source.field_coverage.listing_window {
                row["field_listing_window"] = json!(window);
            }
            if let Some(last) = &source.last_event {
                row["last_event"] = json!(last);
            }
            if let Some(review) = &source.review {
                row["description"] = json!(review.description());
            }
            if let Some(residual) = &source.field_coverage.residual_action {
                row["residual_action"] = json!(residual);
            }
            if let Some(quiet) = &source.quiet {
                row["quiet"] = json!(quiet);
            }
            if let Some(known) = &source.known_quiet {
                row["known_quiet"] = json!(known);
            }
            if let Some(restrictions) = &source.retained_restrictions {
                row["retained_restrictions"] = json!(restrictions);
            }
            row
        }).collect::<Vec<_>>(),
        "active_pack":status.active_pack,"covered_queries_usable":status.covered_queries_usable,"next_actions":status.next_actions
    });
    if let Some(chosen) = &status.default_inventory {
        summary["default_inventory"] = json!(chosen);
    }
    summary
}

/// Fixed vocabulary and opaque references only; no retained evidence becomes agent instructions.
pub fn brief(status: &InventoryStatus, session_id: Option<&str>) -> Value {
    let reminder = status.refresh_reminder.as_ref().filter(|reminder| {
        reminder.cycle_sha256.len() == 64
            && reminder.cycle_sha256.bytes().all(|b| b.is_ascii_hexdigit())
            && environment::parse_time(&reminder.due_at).is_ok()
            && reminder
                .last_successful_window_end
                .as_ref()
                .is_none_or(|at| environment::parse_time(at).is_ok())
    });
    let reserved = status.refresh_attempts.iter().find(|attempt| {
        matches!(
            attempt.phase,
            RefreshPhase::Prepared | RefreshPhase::Dispatched | RefreshPhase::Unresolved
        )
    });
    let recorded = reserved
        .or_else(|| {
            status
                .refresh_attempts
                .iter()
                .rev()
                .find(|attempt| session_id.is_some_and(|session| attempt.session_id == session))
        })
        .or_else(|| status.refresh_attempts.last());
    let current_session_match = recorded
        .is_some_and(|attempt| session_id.is_some_and(|session| attempt.session_id == session));
    let allowance_used = session_id.map(|session| {
        status.refresh_attempts.iter().any(|attempt| {
            attempt.automatic && attempt.session_id == session && attempt.dispatched_at.is_some()
        })
    });
    let prepared_for_current_session = reserved
        .is_some_and(|attempt| attempt.phase == RefreshPhase::Prepared && current_session_match);
    let mut discovery_work: Vec<_> = status
        .discovery_runs
        .iter()
        .enumerate()
        .filter(|(index, run)| {
            run.pruned_at.is_none()
                && !matches!(run.status.as_str(), "complete" | "superseded" | "paused")
                && !failed_run_is_settled(status, *index)
        })
        .map(|(_, run)| run)
        .collect();
    discovery_work.sort_by_key(|run| {
        (
            !matches!(run.status.as_str(), "cancel-requested" | "cleanup-pending"),
            sha256_hex(run.state_path.as_bytes()),
        )
    });
    let discovery_recovery = discovery_work
        .iter()
        .filter(|run| matches!(run.status.as_str(), "cancel-requested" | "cleanup-pending"))
        .count();
    // A failed run stops a refresh only if its checkpoint still holds a search or is lost.
    let discovery_blocks = discovery_work.iter().any(|run| run.status != "failed")
        || status.retained_run_blocker.is_some();
    let blocker = if status.capability_blocked {
        "capability-termination-unresolved"
    } else {
        match reserved {
            Some(attempt) if attempt.phase == RefreshPhase::Unresolved => "termination-unresolved",
            Some(attempt) if attempt.phase == RefreshPhase::Dispatched => {
                "awaiting-host-settlement"
            }
            Some(attempt) if attempt.automatic && !status.automatic_refresh_available => {
                "automatic-unavailable"
            }
            Some(_) if prepared_for_current_session => "reserved-for-current-session",
            Some(_) => "reserved-for-other-or-unidentified-session",
            None if status.environment.is_none() => "target-required",
            None if discovery_recovery > 0
                || matches!(
                    status.retained_run_blocker,
                    Some(
                        RetainedRun::Unreadable(_)
                            | RetainedRun::LostPack(_)
                            | RetainedRun::LostReceipt(_)
                            | RetainedRun::ProducerMismatch(_)
                            | RetainedRun::OwnerMismatch(_)
                    )
                ) =>
            {
                "recorded-discovery-recovery-required"
            }
            None if discovery_blocks => "recorded-discovery-unfinished",
            None if status
                .completion_detail
                .as_ref()
                .is_some_and(|detail| detail.scout_awaiting_capture) =>
            {
                "pending-scouting"
            }
            None => "manual-refresh-available",
        }
    };
    let mut notices = Vec::new();
    if !status.suspended_parser_reviews.is_empty() {
        notices.push(json!({"code":"SUSPENDED_PARSER_REVIEWS","severity":"info",
            "message":"Import or fetch the reviewed definitions to restore suspended parser reviews."}));
    }
    if status.capability_blocked {
        notices.push(json!({"code":"CAPABILITY_SETTLEMENT_REQUIRED","severity":"warning",
            "message":"A capability search has unresolved termination. Submit exact settlement before another inventory dispatch."}));
    }
    if blocker == "termination-unresolved" {
        notices.push(json!({"code":"REFRESH_SETTLEMENT_REQUIRED","severity":"warning",
            "message":"Refresh termination is unresolved. Settle the exact attempt with settle-refresh before another search. Lost, client-wait, transport or unrecognized errors stay unresolved. Use timed-out for a hosted cutoff, not-started for a start rejection, or for a poll failure set search_started_at to the answer's arrival time and lifetime-expired after the provider lifetime."}));
    } else if blocker == "awaiting-host-settlement" {
        notices.push(json!({"code":"REFRESH_AWAITING_HOST_SETTLEMENT","severity":"info",
            "message":"Refresh dispatch was recorded. Await the original host result and exact settlement before another search. The recorded phase does not establish backend execution."}));
    } else if blocker == "automatic-unavailable" {
        notices.push(json!({"code":"REFRESH_RESERVED","severity":"info",
            "message":"A legacy automatic refresh is reserved. Safely settle it as not-started before preparing an explicit manual refresh."}));
    } else if reserved.is_some() {
        notices.push(json!({"code":"REFRESH_RESERVED","severity":"info",
            "message":"A refresh attempt is reserved. Dispatch requires its exact verified session. Reservation does not establish that a backend search is running."}));
    }
    if let Some(step) = status
        .next_actions
        .iter()
        .find(|step| step.starts_with(IMPORT_REFRESH))
    {
        notices.push(json!({"code":"REFRESH_IMPORT_PENDING","severity":"info",
            "message":step}));
    }
    if blocker == "target-required" {
        notices.push(json!({"code":"INVENTORY_TARGET_REQUIRED","severity":"info",
            "message":"Confirm the exact target before inventory refresh."}));
    }
    if discovery_recovery > 0 {
        notices.push(json!({"code":"DISCOVERY_RECOVERY_RECORDED","severity":"warning",
            "message":"Discovery has recorded unresolved termination or cleanup. Settle the saved attempt with next-probe before another search; recorded state does not prove live execution. 0.1.6/0.1.7 runs are rechecked from their saved checkpoints on the next search."}));
    } else if !discovery_work.is_empty() {
        let message = if discovery_blocks {
            "Discovery has recorded unfinished work. Inspect its exact saved checkpoint before preparing refresh; recorded state does not establish current execution readiness."
        } else {
            "A discovery run failed before it measured all its sources. It does not block a refresh. Send next-probe for it first: the reply names the reason and the next step. This notice ends when a new run measures those sources, confirm-quiet-source records a quiet one, or confirm-target leaves out one that does not exist."
        };
        notices.push(
            json!({"code":"DISCOVERY_UNFINISHED_RECORDED","severity":"info","message":message}),
        );
    }
    if reminder.is_some_and(|reminder| reminder.show_startup_notice) {
        let message = if blocker == "manual-refresh-available" {
            "Inventory refresh is due. Run an explicit manual refresh or choose Remind me in 30 days; acknowledgement does not complete refresh."
        } else {
            "Inventory refresh is due. Settle the blocker before manual refresh, or defer 30 days; acknowledgement does not complete refresh."
        };
        notices.push(json!({"code":"INVENTORY_REFRESH_DUE","severity":"info","message":message}));
    }
    let quiet_sources = status.sources.iter().filter(|s| s.quiet.is_some()).count();
    if quiet_sources > 0 {
        notices.push(json!({"code":"DISCOVERY_QUIET_SOURCES","severity":"info","message":QUIET_BRIEF_POINTER}));
    }
    let known_quiet: Vec<_> = status
        .sources
        .iter()
        .filter(|source| source.expected)
        .filter(|source| source.is_known_quiet())
        .filter_map(|source| Some((source, source.known_quiet.as_ref()?)))
        .take(KNOWN_QUIET_BRIEF_LIMIT)
        .map(|(source, known)| {
            let mut entry =
                json!({"source_id":source.source_id,"start":known.start,"end":known.end});
            if let Some(index) = known.run_index {
                entry["run_index"] = json!(index);
            }
            if let Some(id) = &known.native_run_id {
                entry["native_run_id"] = json!(id);
            }
            entry
        })
        .collect();
    if !known_quiet.is_empty() {
        notices.push(json!({"code":"KNOWN_QUIET_SOURCES","severity":"info","message":KNOWN_QUIET_BRIEF_POINTER}));
    }
    if !status.pending_inventory.is_empty() {
        notices.push(json!({"code":"INVENTORY_WORK_PENDING","severity":"warning",
            "message":"Settings *: inventory work remains pending. Acknowledgement or deferral updates its notice; applicable inventory or explicit exclusion resolves the work."}));
    }
    let mut work: Vec<_> = status
        .pending_inventory
        .iter()
        .filter(|work| work.resolution.is_none() && work.notified_revision < work.revision)
        .collect();
    work.sort_by_key(|work| (&work.id, work.revision));
    let mut references = Vec::new();
    let safe_id = |id: &str, prefix: &str, length: usize| {
        id.strip_prefix(prefix).is_some_and(|suffix| {
            suffix.len() == length && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        })
    };
    if let Some(attempt) = reserved
        && safe_id(&attempt.attempt_id, "refresh:", 64)
    {
        references.push(json!({"kind":"refresh","id":attempt.attempt_id,"phase":attempt.phase}));
    }
    for run in &discovery_work {
        if references.len() == 5 {
            break;
        }
        let phase = match run.status.as_str() {
            "needs-probes" => "needs-probes",
            "activation-blocked" => "activation-blocked",
            "activating" => "activating",
            "failed" => "failed",
            "cancel-requested" => "cancel-requested",
            "cleanup-pending" => "cleanup-pending",
            _ => "unverified",
        };
        references.push(json!({"kind":"discovery","id":format!("discovery:{}",sha256_hex(run.state_path.as_bytes())),"phase":phase}));
    }
    for entry in &work {
        if references.len() == 5 {
            break;
        }
        if safe_id(&entry.id, "env:repo:", 16) {
            references.push(json!({"kind":"work","id":entry.id,"revision":entry.revision,
                "unacknowledged":entry.notified_revision < entry.revision,"deferred":entry.deferred}));
        }
    }
    for attempt in status.refresh_attempts.iter().rev() {
        if references.len() == 5 {
            break;
        }
        if reserved.is_none_or(|reserved| reserved.attempt_id != attempt.attempt_id)
            && safe_id(&attempt.attempt_id, "refresh:", 64)
        {
            references
                .push(json!({"kind":"refresh","id":attempt.attempt_id,"phase":attempt.phase}));
        }
    }
    let mut brief = json!({
        "schema_version":1,"brief":true,"blank_canvas":status.blank_canvas,
        "discovery_mode":status.discovery_mode,"quick_depth":status.quick_depth,
        "target_present":status.environment.is_some(),"full_map_complete":status.full_map_complete,
        "selected_scope_complete":status.selected_scope_complete,"quick_scope_complete":status.quick_scope_complete,
        "covered_queries_usable":status.covered_queries_usable,"has_active_pack":status.active_pack.is_some(),
        "refresh_blocked":status.refresh_blocked,
        "capability_blocked":status.capability_blocked,"capability_run_count":status.capabilities.len(),
        "readiness":{"target":status.target,"scouting":status.scouting,"parser_catalog":status.parser_catalog,"reconciliation":status.reconciliation},
        "completion_detail":status.completion_detail.as_ref().map(|detail| json!({
            "expected_sources_open":detail.expected_sources_open,"parser_catalog_captured":detail.parser_catalog_captured,
            "scout_awaiting_capture":detail.scout_awaiting_capture,"latest_census":detail.latest_census,
            "next_action":detail.next_action})),
        "settings_attention":status.settings_attention,"settings_label":if status.settings_attention { "Settings *" } else { "Settings" },
        "refresh":{"automatic":status.refresh_settings.automatic,"automatic_available":status.automatic_refresh_available,"lookback":status.refresh_settings.lookback,
            "recorded_phase":recorded.map(|attempt| attempt.phase),"known_termination":recorded.and_then(|attempt| attempt.termination),
            "recorded_max_search_seconds":recorded.map(|attempt| attempt.max_search_seconds),
            "current_session_match":current_session_match,"session_allowance_used":allowance_used,
            "prepared_for_current_session":prepared_for_current_session,"blocker":blocker,
            "max_automatic_search_seconds":REFRESH_SECONDS,"max_manual_search_seconds":MANUAL_REFRESH_SECONDS},
        "refresh_reminder":reminder,
        "counts":{"sources":status.sources.len(),"expected_sources":status.sources.iter().filter(|source| source.expected).count(),
            "parsers":status.parser_count,"parser_pages":status.parser_page_count,"unclassified_parsers":status.unclassified_parser_ids.len(),
            "suspended_parser_exclusions":status.suspended_parser_exclusions.unwrap_or_default(),
            "discovery_runs":status.discovery_runs.len(),"parser_runs":status.parser_runs.len(),"failures":status.failures.len(),
            "discovery_recovery":discovery_recovery,"discovery_unfinished":discovery_work.len(),"quiet_sources":quiet_sources,
            "unverified_leads":status.unverified_lead_count,"query_observations":status.query_observation_count,"captured_observations":status.captured_observation_count,
            "pending_inventory":status.pending_inventory.iter().filter(|work| work.resolution.is_none()).count(),
            "inventory_notifications":status.inventory_notification_count,
            "refresh_attempts":status.refresh_attempts.len()},
        "notification_snapshot":inventory_notice_snapshot(status.environment.as_ref(), &status.pending_inventory).ok().flatten(),
        "notices":notices,"omitted_references":work.len() + status.refresh_attempts.len() + discovery_work.len() - references.len(),"references":references
    });
    // One literal with these keys as well exceeds the macro recursion limit.
    brief["complete_except_known_quiet"] = json!(status.complete_except_known_quiet);
    brief["known_quiet_source_count"] = json!(status.known_quiet_source_count);
    brief["known_quiet_sources"] = json!(known_quiet);
    brief
}

fn inventory_notice_snapshot(
    environment: Option<&EnvironmentId>,
    pending: &[PendingInventoryWork],
) -> Result<Option<InventoryNoticeSnapshot>, Diagnostic> {
    let mut work: Vec<_> = pending
        .iter()
        .filter(|work| work.resolution.is_none() && work.notified_revision < work.revision)
        .map(|work| (&work.id, work.revision))
        .collect();
    if work.is_empty() {
        return Ok(None);
    }
    work.sort_unstable();
    let environment =
        environment.ok_or_else(|| fail("Inventory notices require a confirmed target."))?;
    let bytes = serde_json::to_vec(&("cqlmatic.inventory-notice", 1_u32, environment, &work))
        .map_err(|_| fail("Cannot fingerprint the inventory notice snapshot."))?;
    Ok(Some(InventoryNoticeSnapshot {
        snapshot_sha256: sha256_hex(&bytes),
        count: work.len(),
    }))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PackFieldCoverage {
    None,
    Positive,
    Negative {
        latest_end: Option<time::OffsetDateTime>,
    },
}

fn pack_field_identity(field: &environment::LegacyField) -> Option<(&str, bool)> {
    match field.is_tag {
        Some(true) => Some((environment::canonical_field_path(&field.path, true), true)),
        Some(false) if !field.path.starts_with('#') => Some((field.path.as_str(), false)),
        _ => None,
    }
}

fn pack_source_field_coverage(
    pack: &Pack,
    candidate: &Scope,
    req_path: &str,
    req_is_tag: bool,
) -> PackFieldCoverage {
    let mut any_positive = false;
    let mut any_negative = false;
    let mut neg_unbounded = false;
    let mut latest_neg_end: Option<time::OffsetDateTime> = None;

    for raw_source in &pack.data.sources {
        let Ok(source) = environment::source(raw_source) else {
            continue;
        };
        let Some(selectors) = source.selectors.as_ref() else {
            continue;
        };
        if selectors.repo != candidate.repo
            || selectors.type_ != candidate.type_
            || selectors.event_family.is_some()
            || environment::distinct_sourcetype(selectors).is_some()
        {
            continue;
        }
        let source_obs = environment::observation(pack, &source.provenance_ids);
        let source_stale =
            source.inventory_status == "stale" || source_obs == environment::Observation::Stale;
        let source_negative =
            source_stale || source.evidence.as_ref().and_then(|e| e.observed) == Some(false);
        let source_positive = !source_negative
            && matches!(
                source.inventory_status.as_str(),
                "inventoried" | "observed-only" | "reconciled"
            )
            && source_obs == environment::Observation::Qualified;

        let mut best_dated: Option<(
            (
                time::OffsetDateTime,
                time::OffsetDateTime,
                time::OffsetDateTime,
            ),
            bool,
            time::OffsetDateTime,
        )> = None;
        let mut undated_positive = false;
        let mut undated_negative = false;
        let mut matched_any = false;

        for raw_field in &pack.data.fields {
            let Ok(field) = environment::field(raw_field) else {
                continue;
            };
            if field.source_id != source.id
                || pack_field_identity(&field) != Some((req_path, req_is_tag))
            {
                continue;
            }
            matched_any = true;
            if let Some(measurement) = environment::field_measurement(pack, &field) {
                let key = measurement.key();
                let positive = source_positive && measurement.observed;
                match best_dated {
                    None => best_dated = Some((key, positive, measurement.end)),
                    Some((prev_key, _, _)) if key > prev_key => {
                        best_dated = Some((key, positive, measurement.end));
                    }
                    Some((prev_key, prev_pos, prev_end)) if key == prev_key => {
                        best_dated = Some((prev_key, prev_pos && positive, prev_end));
                    }
                    Some(_) => {}
                }
                continue;
            }
            let field_obs = environment::observation(pack, &field.provenance_ids);
            let historical = field.refresh_status.as_deref() == Some("not-reobserved");
            let field_stale = historical || field_obs == environment::Observation::Stale;
            let field_explicit_negative =
                field.coverage.as_ref().and_then(|c| c.observed) == Some(false);
            let field_positive = source_positive
                && !field_stale
                && !field_explicit_negative
                && field.evidence_kind == "observed"
                && field.coverage.as_ref().and_then(|c| c.observed) == Some(true)
                && field_obs == environment::Observation::Qualified;
            let field_negative = field_explicit_negative
                || field_stale
                || (source_negative && field.evidence_kind == "observed");
            if field_negative {
                undated_negative = true;
            } else if field_positive {
                undated_positive = true;
            }
        }

        let source_result = if let Some((_, positive, end)) = best_dated {
            if positive {
                PackFieldCoverage::Positive
            } else {
                PackFieldCoverage::Negative {
                    latest_end: (!source_stale).then_some(end),
                }
            }
        } else if matched_any {
            if undated_negative {
                PackFieldCoverage::Negative { latest_end: None }
            } else if undated_positive {
                PackFieldCoverage::Positive
            } else {
                PackFieldCoverage::None
            }
        } else if source
            .evidence
            .as_ref()
            .and_then(|e| e.measured_fields.as_ref())
            .is_some_and(|measured| {
                measured.iter().any(|name| {
                    environment::measured_field_identity(name) == (req_path, req_is_tag)
                })
            })
        {
            let end = environment::source_measurement(pack, &source)
                .filter(|_| !source_stale)
                .map(|(end, _, _)| end);
            PackFieldCoverage::Negative { latest_end: end }
        } else {
            PackFieldCoverage::None
        };

        match source_result {
            PackFieldCoverage::Positive => any_positive = true,
            PackFieldCoverage::Negative { latest_end } => {
                any_negative = true;
                match latest_end {
                    Some(end) => {
                        latest_neg_end = Some(latest_neg_end.map_or(end, |cur| cur.max(end)));
                    }
                    None => neg_unbounded = true,
                }
            }
            PackFieldCoverage::None => {}
        }
    }

    if any_negative {
        PackFieldCoverage::Negative {
            latest_end: (!neg_unbounded).then_some(latest_neg_end).flatten(),
        }
    } else if any_positive {
        PackFieldCoverage::Positive
    } else {
        PackFieldCoverage::None
    }
}

/// Extracts concrete source-only hints from supported literal `#type` disjunctions and exact
/// `#type` filter calls (`OR`, `in()`, `test()`, `match`). Pattern, negation, sourcetype, and
/// event filters alone do not establish a new source.
pub fn disjunctive_type_source_hints(query: &str) -> Vec<InventoryHint> {
    use crate::language::ast::{Call, Filter, Pattern, Step, Value as AstValue};

    const MAX_DISJUNCTIVE_SOURCES: usize = 64;

    fn literal_type(text: &str) -> Option<String> {
        if text.trim().is_empty()
            || text.contains('*')
            || crate::language::plan::checked_text(text).is_err()
        {
            return None;
        }
        Some(text.to_owned())
    }

    fn filter_mentions_repo(filter: &Filter) -> bool {
        match filter {
            Filter::Compare { field, .. } => field == "#repo",
            Filter::And(items) | Filter::Or(items) => items.iter().any(filter_mentions_repo),
            Filter::Not(inner) => filter_mentions_repo(inner),
            Filter::Call(call) => call.args.iter().any(|arg| {
                crate::catalog::fields(&arg.value)
                    .iter()
                    .any(|name| name == "#repo")
            }),
            Filter::Text(_) | Filter::Bool(_) => false,
        }
    }

    fn collect_repo(filter: &Filter, repos: &mut BTreeSet<String>, uncertain: &mut bool) {
        match filter {
            Filter::Compare {
                field, op, value, ..
            } if field == "#repo" => match (op.as_str(), value) {
                ("=", Pattern::Text(text)) if !text.trim().is_empty() && !text.contains('*') => {
                    repos.insert(text.clone());
                }
                _ => *uncertain = true,
            },
            Filter::And(items) => {
                for item in items {
                    collect_repo(item, repos, uncertain);
                }
            }
            Filter::Or(items) => {
                if items.iter().any(filter_mentions_repo) {
                    *uncertain = true;
                }
            }
            Filter::Not(inner) => {
                if filter_mentions_repo(inner) {
                    *uncertain = true;
                }
            }
            Filter::Call(call) => {
                if call.args.iter().any(|arg| {
                    crate::catalog::fields(&arg.value)
                        .iter()
                        .any(|name| name == "#repo")
                }) {
                    *uncertain = true;
                }
            }
            Filter::Compare { .. } | Filter::Text(_) | Filter::Bool(_) => {}
        }
    }

    fn test_expr_types(value: &AstValue) -> Option<BTreeSet<String>> {
        let AstValue::Binary {
            left, op, right, ..
        } = value
        else {
            return None;
        };
        match op.as_str() {
            "==" => match (left.as_ref(), right.as_ref()) {
                (AstValue::Word(field), AstValue::String(text))
                | (AstValue::String(text), AstValue::Word(field))
                    if field == "#type" =>
                {
                    literal_type(text).map(|t| BTreeSet::from([t]))
                }
                _ => None,
            },
            "||" | "or" => {
                let mut left_types = test_expr_types(left)?;
                let right_types = test_expr_types(right)?;
                left_types.extend(right_types);
                Some(left_types)
            }
            "&&" | "and" => match (test_expr_types(left), test_expr_types(right)) {
                (Some(left_types), Some(right_types)) => {
                    let both: BTreeSet<String> =
                        left_types.intersection(&right_types).cloned().collect();
                    (!both.is_empty()).then_some(both)
                }
                (Some(types), None) | (None, Some(types)) => Some(types),
                (None, None) => None,
            },
            _ => None,
        }
    }

    fn call_types(call: &Call) -> Option<BTreeSet<String>> {
        let resolved = crate::catalog::resolve(call)?;
        if !resolved.diagnostics.is_empty()
            || resolved.function.resolved_effect(&resolved.arguments)
                != crate::catalog::Effect::Filter
        {
            return None;
        }
        match resolved.function.name {
            "in" => {
                let is_type = matches!(
                    resolved.arguments.get("field"),
                    Some(AstValue::Word(f) | AstValue::String(f)) if f == "#type"
                );
                if !is_type {
                    return None;
                }
                if let Some(ignore_case) = resolved.arguments.get("ignoreCase")
                    && ignore_case.boolean() != Some(false)
                {
                    return None;
                }
                let values = match *resolved.arguments.get("values")? {
                    AstValue::Array(items) => items.as_slice(),
                    single => std::slice::from_ref(single),
                };
                if values.is_empty() {
                    return None;
                }
                let mut out = BTreeSet::new();
                for item in values {
                    let text = match item {
                        AstValue::String(s) | AstValue::Word(s) => literal_type(s)?,
                        _ => return None,
                    };
                    out.insert(text);
                }
                Some(out)
            }
            "test" => resolved
                .arguments
                .get("expression")
                .copied()
                .and_then(test_expr_types),
            _ => None,
        }
    }

    fn branch_types(filter: &Filter) -> Option<BTreeSet<String>> {
        match filter {
            Filter::Compare {
                field,
                op,
                value: Pattern::Text(text),
                ..
            } if field == "#type" && op == "=" => literal_type(text).map(|t| BTreeSet::from([t])),
            Filter::Or(items) if !items.is_empty() => {
                let mut out = BTreeSet::new();
                for item in items {
                    out.extend(branch_types(item)?);
                }
                Some(out)
            }
            Filter::And(items) => {
                let mut found: Option<BTreeSet<String>> = None;
                for item in items {
                    if let Some(next) = branch_types(item) {
                        found = Some(match found {
                            None => next,
                            Some(cur) => cur.intersection(&next).cloned().collect(),
                        });
                    }
                }
                found.filter(|set| !set.is_empty())
            }
            Filter::Call(call) => call_types(call),
            _ => None,
        }
    }

    fn collect_filter_disjunctions(filter: &Filter, out: &mut BTreeSet<String>) {
        match filter {
            Filter::And(items) => {
                for item in items {
                    collect_filter_disjunctions(item, out);
                }
            }
            Filter::Or(_) => {
                if let Some(types) = branch_types(filter) {
                    out.extend(types);
                }
            }
            Filter::Call(call) => {
                if let Some(types) = call_types(call) {
                    out.extend(types);
                }
            }
            Filter::Compare { .. } | Filter::Not(_) | Filter::Text(_) | Filter::Bool(_) => {}
        }
    }

    fn pure_leading_filter(filter: &Filter) -> bool {
        match filter {
            Filter::Compare {
                value: Pattern::Regex { pattern, .. },
                ..
            }
            | Filter::Text(Pattern::Regex { pattern, .. }) => {
                crate::language::validate::regex_captures(pattern).is_empty()
            }
            Filter::And(items) | Filter::Or(items) => items.iter().all(pure_leading_filter),
            Filter::Not(inner) => pure_leading_filter(inner),
            Filter::Call(call) => crate::app::pure_filter_call(call),
            _ => true,
        }
    }

    let Ok(pipeline) = crate::language::parser::parse(query) else {
        return Vec::new();
    };
    let mut repos = BTreeSet::new();
    let mut repo_uncertain = false;
    let mut types = BTreeSet::new();

    for (index, raw_step) in pipeline.steps.iter().enumerate() {
        let step = raw_step.semantic();
        match step.as_ref() {
            Step::Filter(filter) if index == 0 || pure_leading_filter(filter) => {
                collect_repo(filter, &mut repos, &mut repo_uncertain);
                collect_filter_disjunctions(filter, &mut types);
                if !pure_leading_filter(filter) {
                    break;
                }
            }
            Step::Call(call)
                if crate::catalog::resolve(call).is_some_and(|r| {
                    r.diagnostics.is_empty()
                        && r.function.resolved_effect(&r.arguments)
                            == crate::catalog::Effect::Filter
                }) =>
            {
                if call.args.iter().any(|arg| {
                    crate::catalog::fields(&arg.value)
                        .iter()
                        .any(|name| name == "#repo")
                }) {
                    repo_uncertain = true;
                }
                if let Some(found) = call_types(call) {
                    types.extend(found);
                }
            }
            Step::Match { field, arms } if field == "#type" => {
                for (pattern, _) in arms {
                    if let Pattern::Text(text) = pattern
                        && let Some(kind) = literal_type(text)
                    {
                        types.insert(kind);
                    }
                }
                break;
            }
            _ => break,
        }
    }

    if repo_uncertain
        || repos.len() > 1
        || types.is_empty()
        || types.len() > MAX_DISJUNCTIVE_SOURCES
    {
        return Vec::new();
    }
    let repo = repos.into_iter().next();
    types
        .into_iter()
        .filter_map(|kind| {
            let source = Scope {
                repo: repo.clone(),
                type_: Some(kind),
                event: None,
            };
            scope_ok(&source).ok().map(|()| InventoryHint {
                source,
                fields: Vec::new(),
            })
        })
        .collect()
}

fn fail(message: &str) -> Diagnostic {
    Diagnostic::error("INVENTORY_EVIDENCE", message)
}
fn text(value: &str) -> Result<(), Diagnostic> {
    if value.trim().is_empty()
        || value.len() > 16_384
        || value
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(fail("Supply nonempty bounded review text."));
    }
    Ok(())
}

fn sha256_valid(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn probe_id_valid(value: &str) -> bool {
    value.strip_prefix("p-").is_some_and(|suffix| {
        suffix.len() == 16 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn scout_contains_source(scout: &ScoutEvidence, source_id: &str) -> bool {
    let Ok(result) = scout.snapshot.normalized_result() else {
        return false;
    };
    result.rows.iter().any(|row| {
        let selectors = Scope {
            repo: row
                .get("#repo")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            type_: row
                .get("#type")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            event: None,
        };
        (selectors.repo.is_some() || selectors.type_.is_some())
            && discovery::source_id(&selectors) == source_id
    })
}

/// The census groups by the raw tags, so an event without one leaves its key out of the row.
fn census_tag(row: &Map<String, Value>, key: &str) -> Result<Option<String>, Diagnostic> {
    match row.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        _ => Err(fail(
            "Census selectors and source-type metadata must be strings.",
        )),
    }
}

fn census_events(row: &Map<String, Value>) -> Option<u64> {
    row.get("events")
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
}

/// Every verified scout and imported refresh capture.
fn census_captures(
    state: &InventoryState,
) -> impl Iterator<Item = (EventsEvidence, &SearchArguments, &RawSnapshot)> {
    state
        .scouting
        .iter()
        .map(|scout| {
            (
                EventsEvidence::Census,
                &scout.plan.arguments,
                &scout.snapshot,
            )
        })
        .chain(state.refresh_attempts.iter().filter_map(|attempt| {
            let result = attempt.result.as_ref()?;
            (attempt.phase == RefreshPhase::Imported).then_some((
                EventsEvidence::Refresh,
                &attempt.arguments,
                result,
            ))
        }))
}

/// The exact `#repo` and `#type` pairs that imported censuses counted with events.
#[derive(Default)]
pub struct CensusSources(BTreeSet<(Option<String>, Option<String>)>);

impl CensusSources {
    /// The selector issues left when a counted `#repo` and `#type` are known to be literal.
    pub fn open_issues(&self, selectors: &Selectors) -> Vec<environment::SelectorIssue> {
        let mut issues = environment::selector_value_issues(selectors);
        if self
            .0
            .contains(&(selectors.repo.clone(), selectors.type_.clone()))
        {
            issues.retain(|issue| issue.invalid || !matches!(issue.property, "repo" | "type"));
        }
        issues
    }

    /// The counted sources with both tags that agree with the only tag of these selectors.
    pub fn with_other_tag(
        &self,
        selectors: &Selectors,
    ) -> impl Iterator<Item = &(Option<String>, Option<String>)> {
        self.0
            .iter()
            .filter(|(repo, type_)| match (&selectors.repo, &selectors.type_) {
                (Some(_), None) => *repo == selectors.repo && type_.is_some(),
                (None, Some(_)) => *type_ == selectors.type_ && repo.is_some(),
                _ => false,
            })
    }
}

fn inventory_work_run(
    runs: &[DiscoveryRun],
    work: &PendingInventoryWork,
    path: &str,
    request_sha256: Option<&str>,
) -> Option<usize> {
    runs.iter().enumerate().find_map(|(index, run)| {
        (run.state_path == path && inventory_work_run_eligible(index, run, work, request_sha256))
            .then_some(index)
    })
}

pub fn inventory_work_run_candidate(
    index: usize,
    run: &DiscoveryRun,
    work: &PendingInventoryWork,
) -> bool {
    run.status == "complete"
        && run.source_ids.contains(&work.id)
        && !run.quiet_source_ids.contains(&work.id)
        && (work.fields.is_empty()
            || run.mode != DiscoveryMode::Quick
            || run.quick_depth != QuickDepth::SourcesOnly)
        && (index >= work.after_run
            || work
                .capture_boundary
                .as_ref()
                .is_some_and(|boundary| boundary.run == run.state_path))
}

fn inventory_work_run_eligible(
    index: usize,
    run: &DiscoveryRun,
    work: &PendingInventoryWork,
    request_sha256: Option<&str>,
) -> bool {
    inventory_work_run_candidate(index, run, work)
        && (index >= work.after_run
            || work
                .capture_boundary
                .as_ref()
                .is_some_and(|boundary| request_sha256 == Some(boundary.request_sha256.as_str())))
}

fn validate_inventory_work_proof(
    runs: &[DiscoveryRun],
    work: &PendingInventoryWork,
    run: &str,
    evidence: &[InventoryWorkRunProof],
) -> Result<(), Diagnostic> {
    if evidence.is_empty() {
        return inventory_work_run(runs, work, run, None)
            .map(|_| ())
            .ok_or_else(|| {
                fail("Inventory work resolution requires its exact completed source run.")
            });
    }
    let mut proof_runs = BTreeSet::new();
    let mut fields = BTreeSet::new();
    let mut source_measured = false;
    for proof in evidence {
        let index = inventory_work_run(runs, work, &proof.run, Some(&proof.request_sha256))
            .ok_or_else(|| fail("Inventory work proof requires its exact eligible source run."))?;
        if !sha256_valid(&proof.request_sha256)
            || !proof_runs.insert(proof.run.as_str())
            || proof.fields.is_empty() && proof.source_probe_id.is_none()
            || proof
                .fields
                .keys()
                .any(|field| !work.fields.contains(field) || !fields.insert(field.as_str()))
        {
            return Err(fail("Invalid inventory work capture proof."));
        }
        for id in proof.fields.values().chain(proof.source_probe_id.iter()) {
            if !probe_id_valid(id)
                || index < work.after_run
                    && work
                        .capture_boundary
                        .as_ref()
                        .is_some_and(|boundary| boundary.accepted_probe_ids.contains(id))
            {
                return Err(fail(
                    "Inventory work proof must follow its capture boundary.",
                ));
            }
        }
        source_measured |= proof.source_probe_id.is_some();
    }
    if !proof_runs.contains(run)
        || fields.len() != work.fields.len()
        || work.fields.is_empty() && !source_measured
    {
        return Err(fail(
            "Inventory work proof must cover its exact requested measurements.",
        ));
    }
    Ok(())
}
fn scope_ok(scope: &Scope) -> Result<(), Diagnostic> {
    if (scope.repo.is_none() && scope.type_.is_none())
        || scope
            .repo
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        || scope
            .type_
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        || scope.event.is_some()
    {
        return Err(fail(
            "Inventory sources require repo or type, without an event selector.",
        ));
    }
    if let Some(repo) = &scope.repo {
        crate::language::plan::checked_text(repo)?;
    }
    if let Some(kind) = &scope.type_ {
        crate::language::plan::checked_text(kind)?;
    }
    Ok(())
}

/// Each captured field with every value shape seen on it, over the full vocabulary.
type ShownFields<'a> = BTreeMap<&'a str, u32>;

fn show_fields<'a>(shown: &mut ShownFields<'a>, capture: &'a QueryObservation) {
    for field in &capture.fields {
        *shown.entry(field.field.as_str()).or_default() |=
            crate::value_shapes::mask(&field.value_shapes);
    }
}

fn fields_shown(shown: &ShownFields, capture: &QueryObservation) -> bool {
    capture.fields.iter().all(|field| {
        shown
            .get(field.field.as_str())
            .is_some_and(|seen| crate::value_shapes::mask(&field.value_shapes) & !seen == 0)
    })
}

type ValidatedCatalog = (bool, BTreeSet<String>, BTreeMap<String, Option<String>>);

impl InventoryState {
    pub fn capability_blocked(&self) -> bool {
        self.capability_runs.iter().any(|run| run.blocked())
    }
    fn validate_refresh(&self) -> Result<(), Diagnostic> {
        if let Some(reminder) = &self.refresh_reminder {
            environment::validate_identity(&reminder.environment)?;
            environment::parse_time(&reminder.baseline_at)?;
            if let Some(until) = &reminder.defer_until {
                environment::parse_time(until)?;
            }
            if self
                .target
                .as_ref()
                .is_none_or(|target| target.environment != reminder.environment)
                || reminder.notified_cycle_sha256.as_ref().is_some_and(|hash| {
                    hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit())
                })
            {
                return Err(fail(
                    "Refresh reminders require the exact confirmed target and a valid cycle SHA-256.",
                ));
            }
        }
        if self.target.is_none()
            && (!self.refresh_attempts.is_empty()
                || !self.source_metadata.is_empty()
                || !self.pending_inventory.is_empty())
        {
            return Err(fail(
                "Continuing inventory evidence requires a confirmed environment.",
            ));
        }
        if self.refresh_attempts.len() > MAX_REFRESH_ATTEMPTS
            || self.pending_inventory.len() > MAX_PENDING_WORK
            || self.source_metadata.len() > 10_000
        {
            return Err(fail(
                "Inventory refresh history or pending work exceeds its finite limit.",
            ));
        }
        let mut metadata = BTreeSet::new();
        for entry in &self.source_metadata {
            scope_ok(&entry.source)?;
            let id = discovery::source_id(&entry.source);
            if !metadata.insert(id.clone()) || !self.sources.iter().any(|s| s.id == id) {
                return Err(fail(
                    "Source metadata requires a distinct retained source identity.",
                ));
            }
            distinct_text(&entry.source_types)?;
        }
        let mut work_ids = BTreeSet::new();
        for work in &self.pending_inventory {
            scope_ok(&work.source)?;
            if let Some(at) = &work.existence_confirmed_at {
                environment::parse_time(at)?;
                if work.new_source
                    || !work.fields.is_empty()
                    || !work.source_types.is_empty()
                    || !(self.sources.iter().any(|s| s.id == work.id)
                        || self.is_repo_represented(&work.source))
                {
                    return Err(fail(
                        "An existence confirmation requires a tracked source and no outstanding field or type questions.",
                    ));
                }
            }
            if work.id != discovery::source_id(&work.source)
                || !work_ids.insert(&work.id)
                || work.revision == 0
                || work.notified_revision > work.revision
                || work.after_run > self.discovery_runs.len()
                || (work.existence_confirmed_at.is_none()
                    && !work.new_source
                    && work.fields.is_empty()
                    && work.source_types.is_empty())
            {
                return Err(fail(
                    "Invalid pending inventory identity, revision or coverage boundary.",
                ));
            }
            distinct_text(&work.fields)?;
            distinct_text(&work.source_types)?;
            for field in &work.fields {
                crate::language::plan::checked_field(field)?;
            }
            if let Some(boundary) = &work.capture_boundary {
                let run = work
                    .after_run
                    .checked_sub(1)
                    .and_then(|index| self.discovery_runs.get(index))
                    .filter(|run| {
                        run.state_path == boundary.run && run.source_ids.contains(&work.id)
                    })
                    .ok_or_else(|| {
                        fail("Inventory capture boundary requires its exact source run.")
                    })?;
                boundary.validate(run.max_queries)?;
            }
            match &work.resolution {
                Some(WorkResolution::Excluded {
                    reason,
                    reviewed_at,
                }) => {
                    text(reason)?;
                    environment::parse_time(reviewed_at)?;
                }
                Some(WorkResolution::Inventoried { run, evidence }) => {
                    validate_inventory_work_proof(&self.discovery_runs, work, run, evidence)?;
                }
                None => {}
            }
        }
        let mut attempt_ids = BTreeSet::new();
        for (index, attempt) in self.refresh_attempts.iter().enumerate() {
            environment::validate_identity(&attempt.environment)?;
            text(&attempt.session_id)?;
            if self
                .target
                .as_ref()
                .is_none_or(|t| t.environment != attempt.environment)
                || attempt.arguments.repository != attempt.environment.view
                || !SCOUT_QUERIES.contains(&attempt.arguments.query_string.as_str())
                || attempt.id != refresh_id(attempt, index)?
                || !attempt_ids.insert(&attempt.id)
            {
                return Err(fail(
                    "Refresh must retain its exact confirmed target, session, query and identity.",
                ));
            }
            let start = environment::parse_time(&attempt.arguments.start)?;
            let end = environment::parse_time(&attempt.arguments.end)?;
            if !attempt.arguments.start.ends_with('Z')
                || !attempt.arguments.end.ends_with('Z')
                || start >= end
                || end - start > time::Duration::days(30)
                || end != environment::parse_time(&attempt.prepared_at)?
            {
                return Err(fail(
                    "Shallow refresh requires an absolute UTC window of at most 30 days.",
                ));
            }
            let host: RefreshHostEvidence = serde_json::from_slice(&attempt.host_evidence.bytes()?)
                .map_err(|_| fail("Invalid saved refresh host capability evidence."))?;
            validate_refresh_host(
                &host,
                &attempt.environment,
                &attempt.session_id,
                attempt.automatic,
                &attempt.prepared_at,
            )?;
            let dispatched = attempt
                .dispatched_at
                .as_ref()
                .map(|v| environment::parse_time(v))
                .transpose()?;
            if dispatched.is_some_and(|at| at < end)
                || (attempt.phase == RefreshPhase::Prepared && dispatched.is_some())
                || matches!(
                    attempt.phase,
                    RefreshPhase::Dispatched | RefreshPhase::Unresolved | RefreshPhase::Imported
                ) && dispatched.is_none()
            {
                return Err(fail("Invalid durable refresh dispatch transition."));
            }
            let settlement = attempt
                .settlement
                .as_ref()
                .map(|snapshot| {
                    let report: RefreshSettlement = serde_json::from_slice(&snapshot.bytes()?)
                        .map_err(|_| fail("Invalid saved refresh settlement."))?;
                    validate_refresh_settlement(attempt, &report, &snapshot.retrieved_at)?;
                    Ok::<_, Diagnostic>(report)
                })
                .transpose()?;
            if attempt.settlement_history.len() > 20 {
                return Err(fail("Refresh settlement history exceeds its finite limit."));
            }
            for snapshot in &attempt.settlement_history {
                let report: RefreshSettlement = serde_json::from_slice(&snapshot.bytes()?)
                    .map_err(|_| fail("Invalid retained refresh reconciliation evidence."))?;
                validate_refresh_settlement(attempt, &report, &snapshot.retrieved_at)?;
                if report.termination != RefreshTermination::Unresolved {
                    return Err(fail(
                        "Only unresolved settlements may precede final refresh reconciliation.",
                    ));
                }
            }
            if matches!(
                attempt.phase,
                RefreshPhase::Settled | RefreshPhase::Imported
            ) && settlement
                .as_ref()
                .is_none_or(|s| s.termination == RefreshTermination::Unresolved)
                || attempt.phase == RefreshPhase::Unresolved
                    && settlement
                        .as_ref()
                        .is_none_or(|s| s.termination != RefreshTermination::Unresolved)
                || matches!(
                    attempt.phase,
                    RefreshPhase::Prepared | RefreshPhase::Dispatched
                ) && settlement.is_some()
            {
                return Err(fail("Invalid refresh settlement phase."));
            }
            if let Some(result) = &attempt.result {
                if attempt.phase != RefreshPhase::Imported
                    || settlement
                        .as_ref()
                        .is_none_or(|s| s.termination != RefreshTermination::Completed)
                    || environment::parse_time(&result.retrieved_at)? < end
                    || settlement
                        .as_ref()
                        .and_then(|s| s.result_sha256.as_ref())
                        .is_none_or(|sha256| !sha256.eq_ignore_ascii_case(&result.sha256))
                {
                    return Err(fail(
                        "Refresh result requires an exact completed settlement.",
                    ));
                }
                refresh_rows(&result.bytes()?, result.extended_result_framing)?;
            } else if attempt.phase == RefreshPhase::Imported {
                return Err(fail("Imported refresh is missing its original result."));
            }
        }
        if self
            .refresh_attempts
            .iter()
            .filter(|a| {
                matches!(
                    a.phase,
                    RefreshPhase::Prepared | RefreshPhase::Dispatched | RefreshPhase::Unresolved
                )
            })
            .count()
            > 1
        {
            return Err(fail("Only one unresolved refresh attempt may exist."));
        }
        Ok(())
    }

    pub fn refresh_blocked(&self) -> bool {
        self.refresh_attempts.iter().any(|a| {
            matches!(
                a.phase,
                RefreshPhase::Prepared | RefreshPhase::Dispatched | RefreshPhase::Unresolved
            )
        })
    }

    /// Record an exhausted earlier-release run after verifying its retained checkpoint.
    pub fn record_expired_discovery(&mut self, run_index: usize, now: &str) -> bool {
        let run = &mut self.discovery_runs[run_index];
        if run.status == "failed" {
            return false;
        }
        run.status = "failed".into();
        self.failures.push(InventoryFailure {
            stage: "discovery".into(),
            source_id: None,
            message: format!(
                "Earlier discovery run_index {run_index} exhausted its active-time allowance and retained a final answer from the hosted search tool."
            ),
            recorded_at: now.into(),
        });
        true
    }

    /// Whether `id` is confirmed as an expected source, excluding a full-environment census
    /// source first introduced at or after the latest confirmation timestamp.
    fn is_confirmed_source_id(&self, id: &str) -> bool {
        if !self.sources.iter().any(|s| s.id == id && s.expected) {
            return false;
        }
        let Some(target) = &self.target else {
            return false;
        };
        if target.scope != TargetScope::FullEnvironment {
            return true;
        }
        let Ok(confirmed_at) = environment::parse_time(&target.confirmed_at) else {
            return false;
        };
        let earliest_scout = self
            .scouting
            .iter()
            .filter(|scout| scout_contains_source(scout, id))
            .filter_map(|scout| environment::parse_time(&scout.snapshot.retrieved_at).ok())
            .min();
        earliest_scout.is_none_or(|at| at < confirmed_at)
    }

    /// Whether `scope` omits `#type` for a repository that this inventory already represents.
    pub fn is_repo_represented(&self, scope: &Scope) -> bool {
        scope.type_.is_none()
            && scope.event.is_none()
            && scope.repo.as_deref().is_some_and(|repo| {
                self.sources.iter().any(|s| {
                    s.selectors.type_.is_some() && s.selectors.repo.as_deref() == Some(repo)
                })
            })
    }

    /// Whether `scope` omits `#repo` for a `#type` that this inventory already represents.
    pub fn is_type_represented(&self, scope: &Scope) -> bool {
        scope.repo.is_none()
            && scope.event.is_none()
            && scope.type_.as_deref().is_some_and(|kind| {
                self.sources.iter().any(|s| {
                    s.selectors.repo.is_some() && s.selectors.type_.as_deref() == Some(kind)
                })
            })
    }

    fn existence_question_open(&self, work: &PendingInventoryWork) -> bool {
        work.new_source
            && !self.is_confirmed_source_id(&work.id)
            && !self.is_repo_represented(&work.source)
            && !self.is_type_represented(&work.source)
    }

    /// Whether `field` at `scope` is positively covered by the active pack or qualifying
    /// observations across all compatible candidate sources, normalizing tag identity once and
    /// preserving negative or ambiguous cases without promoting repository evidence to a type.
    pub fn field_hint_is_covered(
        &self,
        active_pack: Option<&Pack>,
        scope: &Scope,
        field: &str,
    ) -> bool {
        if scope.event.is_some() || (scope.repo.is_none() && scope.type_.is_none()) {
            return false;
        }
        let (req_path, req_is_tag) = environment::measured_field_identity(field);
        if scope.repo.is_some() && scope.type_.is_some() {
            return self.exact_scope_field_covered(active_pack, scope, req_path, req_is_tag);
        }
        let mut candidates = BTreeSet::new();
        for source in &self.sources {
            if source.selectors.event.is_some() {
                continue;
            }
            if scope
                .repo
                .as_ref()
                .is_none_or(|repo| source.selectors.repo.as_ref() == Some(repo))
                && scope
                    .type_
                    .as_ref()
                    .is_none_or(|kind| source.selectors.type_.as_ref() == Some(kind))
            {
                candidates.insert((
                    source.selectors.repo.clone(),
                    source.selectors.type_.clone(),
                ));
            }
        }
        if let Some(pack) = active_pack {
            for record in &pack.data.sources {
                let Ok(source) = environment::source(record) else {
                    continue;
                };
                let Some(selectors) = source.selectors else {
                    continue;
                };
                if selectors.repo.is_none() && selectors.type_.is_none() {
                    continue;
                }
                if scope
                    .repo
                    .as_ref()
                    .is_none_or(|repo| selectors.repo.as_ref() == Some(repo))
                    && scope
                        .type_
                        .as_ref()
                        .is_none_or(|kind| selectors.type_.as_ref() == Some(kind))
                {
                    candidates.insert((selectors.repo, selectors.type_));
                }
            }
        }
        let direct_id = discovery::source_id(scope);
        let direct_obs_starts: Vec<Option<time::OffsetDateTime>> = self
            .query_observations
            .iter()
            .chain(&self.captured_observations)
            .filter(|obs| obs.confirms_field_identity(&direct_id, req_path, req_is_tag))
            .map(|obs| environment::parse_time(&obs.start).ok())
            .collect();
        if !direct_obs_starts.is_empty() {
            let mut neg_blocked = false;
            let mut latest_neg_end: Option<time::OffsetDateTime> = None;
            if let Some(pack) = active_pack {
                for (repo, type_) in &candidates {
                    let candidate = Scope {
                        repo: repo.clone(),
                        type_: type_.clone(),
                        event: None,
                    };
                    if let PackFieldCoverage::Negative { latest_end } =
                        pack_source_field_coverage(pack, &candidate, req_path, req_is_tag)
                    {
                        match latest_end {
                            Some(end) => {
                                latest_neg_end =
                                    Some(latest_neg_end.map_or(end, |cur| cur.max(end)));
                            }
                            None => {
                                neg_blocked = true;
                                break;
                            }
                        }
                    }
                }
            }
            if !neg_blocked
                && direct_obs_starts.iter().any(|start| {
                    latest_neg_end.is_none_or(|end| start.is_some_and(|obs_start| obs_start >= end))
                })
            {
                return true;
            }
        }
        if candidates.is_empty() {
            return false;
        }
        candidates.into_iter().all(|(repo, type_)| {
            let candidate = Scope {
                repo,
                type_,
                event: None,
            };
            self.exact_scope_field_covered(active_pack, &candidate, req_path, req_is_tag)
        })
    }

    fn exact_scope_field_covered(
        &self,
        active_pack: Option<&Pack>,
        candidate: &Scope,
        req_path: &str,
        req_is_tag: bool,
    ) -> bool {
        let pack_cov = active_pack.map_or(PackFieldCoverage::None, |pack| {
            pack_source_field_coverage(pack, candidate, req_path, req_is_tag)
        });
        match pack_cov {
            PackFieldCoverage::Positive => true,
            PackFieldCoverage::Negative { latest_end: None } => false,
            PackFieldCoverage::Negative {
                latest_end: Some(end),
            } => {
                let source_id = discovery::source_id(candidate);
                self.query_observations
                    .iter()
                    .chain(&self.captured_observations)
                    .any(|obs| {
                        obs.confirms_field_identity(&source_id, req_path, req_is_tag)
                            && environment::parse_time(&obs.start).is_ok_and(|start| start >= end)
                    })
            }
            PackFieldCoverage::None => {
                let source_id = discovery::source_id(candidate);
                self.query_observations
                    .iter()
                    .chain(&self.captured_observations)
                    .any(|obs| obs.confirms_field_identity(&source_id, req_path, req_is_tag))
            }
        }
    }

    /// Removes unverified field leads covered by the active pack or qualifying observations.
    pub fn prune_covered_unverified_leads(&mut self, active_pack: Option<&Pack>) -> usize {
        let before = self.unverified_leads.len();
        let kept: Vec<_> = self
            .unverified_leads
            .iter()
            .filter(|lead| !self.field_hint_is_covered(active_pack, &lead.source, &lead.field))
            .cloned()
            .collect();
        self.unverified_leads = kept;
        before - self.unverified_leads.len()
    }

    /// Cumulative imports carry measurements forward. Only eligible probes and completed
    /// review can resolve explicit work for a source whose fields discovery checked.
    fn pending_fields_require_proof(&self, work: &PendingInventoryWork) -> bool {
        work.resolution.is_none()
            && !work.fields.is_empty()
            && self.discovery_runs.iter().any(|run| {
                run.status == "complete"
                    && (run.mode != DiscoveryMode::Quick
                        || run.quick_depth != QuickDepth::SourcesOnly)
                    && run.source_ids.contains(&work.id)
            })
    }

    /// Projects a saved pending item to its open actionable view, retiring covered existence
    /// questions and covered field hints without mutating stored state during read-only assessment.
    pub fn open_pending_work(&self, work: &PendingInventoryWork) -> Option<PendingInventoryWork> {
        self.open_pending_work_with_pack(work, None)
    }

    pub fn open_pending_work_with_pack(
        &self,
        work: &PendingInventoryWork,
        active_pack: Option<&Pack>,
    ) -> Option<PendingInventoryWork> {
        if work.resolution.is_some() {
            return None;
        }
        let new_source = self.existence_question_open(work);
        let needs_proof = self.pending_fields_require_proof(work);
        let fields: Vec<String> = work
            .fields
            .iter()
            .filter(|field| {
                needs_proof || !self.field_hint_is_covered(active_pack, &work.source, field)
            })
            .cloned()
            .collect();
        if !new_source && fields.is_empty() && work.source_types.is_empty() {
            return None;
        }
        let mut projected = work.clone();
        projected.new_source = new_source;
        projected.fields = fields;
        Some(projected)
    }

    pub fn has_open_pending_work(&self, work: &PendingInventoryWork) -> bool {
        self.has_open_pending_work_with_pack(work, None)
    }

    pub fn has_open_pending_work_with_pack(
        &self,
        work: &PendingInventoryWork,
        active_pack: Option<&Pack>,
    ) -> bool {
        self.open_pending_work_with_pack(work, active_pack)
            .is_some()
    }

    pub fn inventory_notifications(&self) -> Vec<PendingInventoryWork> {
        self.inventory_notifications_with_pack(None)
    }

    pub fn inventory_notifications_with_pack(
        &self,
        active_pack: Option<&Pack>,
    ) -> Vec<PendingInventoryWork> {
        self.pending_inventory
            .iter()
            .filter_map(|w| self.open_pending_work_with_pack(w, active_pack))
            .filter(|w| w.notified_revision < w.revision)
            .collect()
    }

    pub fn notification_snapshot(&self) -> Result<Option<InventoryNoticeSnapshot>, Diagnostic> {
        self.notification_snapshot_with_pack(None)
    }

    pub fn notification_snapshot_with_pack(
        &self,
        active_pack: Option<&Pack>,
    ) -> Result<Option<InventoryNoticeSnapshot>, Diagnostic> {
        self.validate()?;
        let open: Vec<_> = self
            .pending_inventory
            .iter()
            .filter_map(|w| self.open_pending_work_with_pack(w, active_pack))
            .collect();
        inventory_notice_snapshot(
            self.target.as_ref().map(|target| &target.environment),
            &open,
        )
    }

    pub fn acknowledge_inventory_notice(
        &mut self,
        snapshot_sha256: &str,
        defer: bool,
    ) -> Result<InventoryNoticeSnapshot, Diagnostic> {
        self.acknowledge_inventory_notice_with_pack(snapshot_sha256, defer, None)
    }

    pub fn acknowledge_inventory_notice_with_pack(
        &mut self,
        snapshot_sha256: &str,
        defer: bool,
        active_pack: Option<&Pack>,
    ) -> Result<InventoryNoticeSnapshot, Diagnostic> {
        let snapshot = self
            .notification_snapshot_with_pack(active_pack)?
            .filter(|snapshot| snapshot.snapshot_sha256 == snapshot_sha256)
            .ok_or_else(|| {
                fail("Inventory notice changed or is empty; inspect the selected state's current notice before acknowledging.")
            })?;
        let work: Vec<_> = self
            .inventory_notifications_with_pack(active_pack)
            .into_iter()
            .map(|work| WorkRevision {
                id: work.id,
                revision: work.revision,
            })
            .collect();
        self.acknowledge_inventory_work_with_pack(&work, defer, active_pack)?;
        Ok(snapshot)
    }

    fn refresh_reminder_status(
        &self,
        now: &str,
    ) -> Result<Option<RefreshReminderStatus>, Diagnostic> {
        let now = environment::parse_time(now)?;
        let Some(target) = &self.target else {
            return Ok(None);
        };
        let baseline = environment::parse_time(
            self.refresh_reminder
                .as_ref()
                .map_or(&target.confirmed_at, |reminder| &reminder.baseline_at),
        )?;
        let mut last_successful = None;
        for attempt in &self.refresh_attempts {
            if attempt.phase == RefreshPhase::Imported
                && attempt.environment == target.environment
                && let Some(result) = &attempt.result
                && refresh_rows(&result.bytes()?, result.extended_result_framing).is_ok()
            {
                let end = environment::parse_time(&attempt.arguments.end)?;
                last_successful = Some(last_successful.map_or(end, |previous| end.max(previous)));
            }
        }
        for scout in &self.scouting {
            if scout.plan.environment == target.environment
                && scout.plan.arguments.repository == target.environment.view
                && refresh_rows(
                    &scout.snapshot.bytes()?,
                    scout.snapshot.extended_result_framing,
                )
                .is_ok()
            {
                let end = environment::parse_time(&scout.plan.arguments.end)?;
                last_successful = Some(last_successful.map_or(end, |previous| end.max(previous)));
            }
        }
        let anchor = last_successful.map_or(baseline, |end| baseline.max(end));
        let interval = time::Duration::days(REFRESH_REMINDER_DAYS);
        let mut due_at = anchor
            .checked_add(interval)
            .ok_or_else(|| fail("Refresh reminder date exceeds the supported timestamp range."))?;
        let deferred = self
            .refresh_reminder
            .as_ref()
            .and_then(|reminder| reminder.defer_until.as_deref())
            .map(environment::parse_time)
            .transpose()?;
        if let Some(until) = deferred {
            due_at = due_at.max(until);
        }
        let canonical = |at: time::OffsetDateTime| {
            at.to_offset(time::UtcOffset::UTC)
                .format(&time::format_description::well_known::Rfc3339)
                .map_err(|_| fail("Cannot format refresh reminder date."))
        };
        let anchor = canonical(anchor)?;
        let due_at_text = canonical(due_at)?;
        let cycle = serde_json::to_vec(&(
            "cqlmatic.refresh-reminder",
            1_u32,
            &target.environment,
            anchor,
            &due_at_text,
        ))
        .map_err(|_| fail("Cannot fingerprint refresh reminder cycle."))?;
        let cycle_sha256 = sha256_hex(&cycle);
        let clock_skew = baseline > now
            || last_successful.is_some_and(|end| end > now)
            || deferred.is_some_and(|until| until - now > interval);
        let due = now >= due_at;
        Ok(Some(RefreshReminderStatus {
            due,
            show_startup_notice: due
                && !clock_skew
                && self
                    .refresh_reminder
                    .as_ref()
                    .and_then(|reminder| reminder.notified_cycle_sha256.as_ref())
                    != Some(&cycle_sha256),
            cycle_sha256,
            last_successful_window_end: last_successful.map(canonical).transpose()?,
            due_at: due_at_text,
            clock_skew,
        }))
    }

    pub fn acknowledge_refresh_reminder(
        &mut self,
        cycle_sha256: &str,
        defer: bool,
        now: &str,
    ) -> Result<RefreshReminderStatus, Diagnostic> {
        self.validate()?;
        if cycle_sha256.len() != 64 || !cycle_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(fail("Supply the current refresh reminder cycle SHA-256."));
        }
        let current = self
            .refresh_reminder_status(now)?
            .filter(|status| status.due && !status.clock_skew && status.cycle_sha256 == cycle_sha256)
            .ok_or_else(|| Diagnostic::error(
                "INVENTORY_REFRESH_REMINDER_STALE",
                "Refresh reminder changed or is not due; inspect the selected state's current cycle before acknowledging.",
            ))?;
        let mut candidate = self.clone();
        let target = candidate
            .target
            .as_ref()
            .expect("Due reminder has a target");
        let reminder = candidate
            .refresh_reminder
            .get_or_insert_with(|| RefreshReminder {
                environment: target.environment.clone(),
                baseline_at: target.confirmed_at.clone(),
                notified_cycle_sha256: None,
                defer_until: None,
            });
        reminder.notified_cycle_sha256 = Some(current.cycle_sha256);
        if defer {
            reminder.defer_until = Some(
                environment::parse_time(now)?
                    .checked_add(time::Duration::days(REFRESH_REMINDER_DAYS))
                    .ok_or_else(|| fail("Refresh deferral exceeds the supported timestamp range."))?
                    .to_offset(time::UtcOffset::UTC)
                    .format(&time::format_description::well_known::Rfc3339)
                    .map_err(|_| fail("Cannot format refresh deferral date."))?,
            );
        }
        candidate.validate()?;
        let status = candidate
            .refresh_reminder_status(now)?
            .expect("Acknowledged reminder retains its target");
        *self = candidate;
        Ok(status)
    }

    pub fn record_inventory_hints(
        &mut self,
        environment: &EnvironmentId,
        hints: Vec<InventoryHint>,
    ) -> Result<usize, Diagnostic> {
        self.record_inventory_hints_with_boundary(environment, hints, None)
    }

    pub fn record_inventory_hints_with_boundary(
        &mut self,
        environment: &EnvironmentId,
        hints: Vec<InventoryHint>,
        boundary: Option<InventoryCaptureBoundary>,
    ) -> Result<usize, Diagnostic> {
        self.record_inventory_hints_with_boundary_and_pack(environment, hints, boundary, None)
    }

    pub fn record_inventory_hints_with_boundary_and_pack(
        &mut self,
        environment: &EnvironmentId,
        hints: Vec<InventoryHint>,
        boundary: Option<InventoryCaptureBoundary>,
        active_pack: Option<&Pack>,
    ) -> Result<usize, Diagnostic> {
        if self
            .target
            .as_ref()
            .is_none_or(|t| &t.environment != environment)
        {
            return Err(fail(
                "Inventory hints require the exact confirmed environment.",
            ));
        }
        if let Some(boundary) = &boundary {
            let run = self
                .discovery_runs
                .last()
                .filter(|run| {
                    run.pruned_at.is_none()
                        && run.state_path == boundary.run
                        && !matches!(run.status.as_str(), "complete" | "superseded")
                })
                .ok_or_else(|| {
                    fail("Inventory hints require the exact unfinished discovery run.")
                })?;
            boundary.validate(run.max_queries)?;
        }
        let mut candidate = self.clone();
        let mut changed = 0;
        for hint in hints {
            scope_ok(&hint.source)?;
            for field in &hint.fields {
                crate::language::plan::checked_field(field)?;
            }
            let new_source = !candidate.sources.iter().any(|s| s.selectors == hint.source)
                && !candidate.is_repo_represented(&hint.source)
                && !candidate.is_type_represented(&hint.source);
            let id = discovery::source_id(&hint.source);
            let queued = candidate.queue_inventory_work_with_pack(
                hint.source,
                hint.fields,
                vec![],
                new_source,
                active_pack,
            )?;
            if queued {
                let boundary = boundary.as_ref().filter(|_| {
                    candidate
                        .discovery_runs
                        .last()
                        .is_some_and(|run| run.source_ids.contains(&id))
                });
                candidate
                    .pending_inventory
                    .iter_mut()
                    .find(|work| work.id == id)
                    .expect("Queued exact work identity")
                    .capture_boundary = boundary.cloned();
            }
            changed += usize::from(queued);
        }
        candidate.validate()?;
        *self = candidate;
        Ok(changed)
    }

    fn queue_inventory_work(
        &mut self,
        source: Scope,
        fields: Vec<String>,
        source_types: Vec<String>,
        new_source: bool,
    ) -> Result<bool, Diagnostic> {
        self.queue_inventory_work_with_pack(source, fields, source_types, new_source, None)
    }

    fn queue_inventory_work_with_pack(
        &mut self,
        source: Scope,
        fields: Vec<String>,
        source_types: Vec<String>,
        new_source: bool,
        active_pack: Option<&Pack>,
    ) -> Result<bool, Diagnostic> {
        if !new_source && fields.is_empty() && source_types.is_empty() {
            return Ok(false);
        }
        let id = discovery::source_id(&source);
        let clear_stale_new_source = !new_source
            && self
                .pending_inventory
                .iter()
                .find(|w| w.id == id)
                .is_some_and(|w| w.new_source && !self.existence_question_open(w));
        let stale_covered_fields: BTreeSet<String> = self
            .pending_inventory
            .iter()
            .find(|w| w.id == id)
            .filter(|w| !self.pending_fields_require_proof(w))
            .map(|w| {
                w.fields
                    .iter()
                    .filter(|f| self.field_hint_is_covered(active_pack, &w.source, f))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let work = if let Some(index) = self.pending_inventory.iter().position(|w| w.id == id) {
            &mut self.pending_inventory[index]
        } else {
            if self.pending_inventory.len() >= MAX_PENDING_WORK {
                return Err(fail(
                    "Pending inventory work is limited to 1000 sources. A confirmed source needs no entry there. Send confirm-target with every source of this step in expected_sources, then repeat the step. After an import, confirm-target takes the shorter list again.",
                ));
            }
            self.pending_inventory.push(PendingInventoryWork {
                id,
                source,
                fields: vec![],
                source_types: vec![],
                new_source: false,
                existence_confirmed_at: None,
                revision: 0,
                notified_revision: 0,
                deferred: false,
                after_run: self.discovery_runs.len(),
                capture_boundary: None,
                resolution: None,
            });
            self.pending_inventory
                .last_mut()
                .expect("Just appended pending inventory work")
        };
        let mut changed = new_source && !work.new_source;
        work.new_source |= new_source;
        for (incoming, retained) in [
            (fields, &mut work.fields),
            (source_types, &mut work.source_types),
        ] {
            for value in incoming {
                if !retained.contains(&value) {
                    retained.push(value);
                    changed = true;
                }
            }
            retained.sort();
        }
        if changed {
            if clear_stale_new_source {
                work.new_source = false;
            }
            if !stale_covered_fields.is_empty() {
                work.fields.retain(|f| !stale_covered_fields.contains(f));
            }
            work.revision = work
                .revision
                .checked_add(1)
                .ok_or_else(|| fail("Inventory work revision overflow."))?;
            work.deferred = false;
            work.resolution = None;
            work.existence_confirmed_at = None;
            work.after_run = self.discovery_runs.len();
            work.capture_boundary = None;
        }
        Ok(changed)
    }

    pub fn acknowledge_inventory_work(
        &mut self,
        work: &[WorkRevision],
        defer: bool,
    ) -> Result<(), Diagnostic> {
        self.acknowledge_inventory_work_with_pack(work, defer, None)
    }

    pub fn acknowledge_inventory_work_with_pack(
        &mut self,
        work: &[WorkRevision],
        defer: bool,
        active_pack: Option<&Pack>,
    ) -> Result<(), Diagnostic> {
        let mut candidate = self.clone();
        for revision in work {
            let index = candidate
                .pending_inventory
                .iter()
                .position(|w| {
                    w.id == revision.id
                        && w.revision == revision.revision
                        && candidate.has_open_pending_work_with_pack(w, active_pack)
                })
                .ok_or_else(|| {
                    fail("Inventory work changed; inspect its current revision before acknowledging.")
                })?;
            let entry = &mut candidate.pending_inventory[index];
            entry.notified_revision = entry.revision;
            entry.deferred = defer;
        }
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }

    pub fn exclude_inventory_work(
        &mut self,
        work: &[WorkRevision],
        reason: &str,
        reviewed_at: &str,
    ) -> Result<(), Diagnostic> {
        self.exclude_inventory_work_with_pack(work, reason, reviewed_at, None)
    }

    pub fn exclude_inventory_work_with_pack(
        &mut self,
        work: &[WorkRevision],
        reason: &str,
        reviewed_at: &str,
        active_pack: Option<&Pack>,
    ) -> Result<(), Diagnostic> {
        text(reason)?;
        environment::parse_time(reviewed_at)?;
        let mut candidate = self.clone();
        candidate.acknowledge_inventory_work_with_pack(work, false, active_pack)?;
        for revision in work {
            let entry = candidate
                .pending_inventory
                .iter_mut()
                .find(|w| w.id == revision.id)
                .expect("Acknowledged exact work identity");
            entry.resolution = Some(WorkResolution::Excluded {
                reason: reason.into(),
                reviewed_at: reviewed_at.into(),
            });
        }
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }

    pub fn resolve_inventoried_work(&mut self, status: &InventoryStatus) -> Result<(), Diagnostic> {
        self.resolve_inventoried_work_with_evidence(status, &[])
    }

    pub fn resolve_inventoried_work_with_evidence(
        &mut self,
        status: &InventoryStatus,
        evidence: &[InventoryRunEvidence],
    ) -> Result<(), Diagnostic> {
        self.resolve_inventoried_work_inner(status, evidence, None)?;
        Ok(())
    }

    pub fn resolve_inventoried_work_with_evidence_cached(
        &mut self,
        status: &InventoryStatus,
        evidence: &[InventoryRunEvidence],
        validated: &mut ValidatedParsers<'_>,
    ) -> Result<bool, Diagnostic> {
        self.resolve_inventoried_work_inner(status, evidence, Some(validated))
    }

    fn resolve_inventoried_work_inner(
        &mut self,
        status: &InventoryStatus,
        evidence: &[InventoryRunEvidence],
        mut validated: Option<&mut ValidatedParsers<'_>>,
    ) -> Result<bool, Diagnostic> {
        self.validate_inner(validated.as_deref_mut())?;
        if status.environment.as_ref() != self.target.as_ref().map(|target| &target.environment) {
            return Err(fail(
                "Inventory work status requires its exact confirmed environment.",
            ));
        }
        let Some(environment) = status.environment.as_ref() else {
            return if evidence.is_empty() {
                Ok(false)
            } else {
                Err(fail("Inventory run evidence requires a confirmed target."))
            };
        };
        let mut reports = BTreeMap::new();
        for report in evidence {
            let run = self
                .discovery_runs
                .iter()
                .find(|run| run.state_path == report.run && run.status == "complete")
                .ok_or_else(|| {
                    fail("Inventory work evidence requires a completed discovery run.")
                })?;
            if !sha256_valid(&report.request_sha256)
                || reports.insert(report.run.as_str(), report).is_some()
                || report.captures.len() > run.max_queries.min(discovery::MAX_QUERIES) as usize
            {
                return Err(fail("Invalid or duplicate inventory run evidence."));
            }
            let start = environment::parse_time(&run.start)?;
            let end = environment::parse_time(&run.end)?;
            let mut ids = BTreeSet::new();
            for capture in &report.captures {
                let probe = &capture.probe;
                scope_ok(&probe.source)?;
                for field in probe.fields.iter().chain(probe.field.iter()) {
                    crate::language::plan::checked_field(field)?;
                }
                let capture_start = environment::parse_time(&probe.start)?;
                let capture_end = environment::parse_time(&probe.end)?;
                if !run
                    .source_ids
                    .contains(&discovery::source_id(&probe.source))
                    || capture_start < start
                    || capture_end > end
                    || capture_start >= capture_end
                    || environment::parse_time(&capture.retrieved_at)? < capture_end
                    || capture.receipt.completion != "complete"
                    || !capture.receipt.cleanup_complete()
                    || capture.receipt.diagnostic.is_some()
                    || capture.receipt.query != probe.query
                    || capture.receipt.start != probe.start
                    || capture.receipt.end != probe.end
                    || matches!(probe.kind.as_str(), "tag-detect" | "record-kind-facet")
                        && probe.field.is_none()
                    || !ids.insert(discovery::probe_id(&environment.view, probe))
                {
                    return Err(fail(
                        "Inventory work requires exact completed measurement captures.",
                    ));
                }
                discovery::check_measurement(probe, &capture.receipt.events)?;
            }
        }
        let mut resolutions = Vec::new();
        for (work_index, work) in self
            .pending_inventory
            .iter()
            .enumerate()
            .filter(|(_, work)| work.resolution.is_none())
        {
            let Some(source) = status
                .sources
                .iter()
                .find(|s| s.source_id == work.id && s.status == Progress::Done)
            else {
                continue;
            };
            if !work
                .fields
                .iter()
                .all(|name| source.fields.iter().any(|f| &f.field == name && f.measured))
            {
                continue;
            }
            let mut proofs = BTreeMap::new();
            if work.fields.is_empty() {
                let mut captures = Vec::new();
                let mut capture_runs = Vec::new();
                for (run_index, run) in self.discovery_runs.iter().enumerate() {
                    let Some(report) = reports.get(run.state_path.as_str()) else {
                        continue;
                    };
                    if !inventory_work_run_eligible(
                        run_index,
                        run,
                        work,
                        Some(&report.request_sha256),
                    ) {
                        continue;
                    }
                    for capture in &report.captures {
                        if capture.probe.source != work.source {
                            continue;
                        }
                        let id = discovery::probe_id(&environment.view, &capture.probe);
                        if run_index < work.after_run
                            && work
                                .capture_boundary
                                .as_ref()
                                .is_some_and(|boundary| boundary.accepted_probe_ids.contains(&id))
                        {
                            continue;
                        }
                        captures.push(capture);
                        capture_runs.push((run_index, id));
                    }
                }
                // Only a source's first search answers its volume, alone or with its datasets.
                let Some(index) = captures.iter().rposition(|capture| {
                    discovery::base_measurement(&capture.probe.kind, &capture.receipt.events)
                        .is_ok_and(|(volume, _)| volume > 0)
                }) else {
                    continue;
                };
                let (run_index, id) = &capture_runs[index];
                let run = &self.discovery_runs[*run_index];
                proofs.insert(
                    *run_index,
                    InventoryWorkRunProof {
                        run: run.state_path.clone(),
                        request_sha256: reports[run.state_path.as_str()].request_sha256.clone(),
                        source_probe_id: Some(id.clone()),
                        fields: BTreeMap::new(),
                    },
                );
            } else {
                // Evaluate within-run precedence per completed report using each run's intact
                // policy before accepted-ID filtering, then compare per-run winners across runs
                // using standard (end, start, retrieved_at) ordering.
                let mut best: BTreeMap<
                    String,
                    (
                        usize,
                        String,
                        discovery::CaptureOrderingKey,
                        bool,
                        Option<f64>,
                    ),
                > = BTreeMap::new();
                for (run_index, run) in self.discovery_runs.iter().enumerate() {
                    let Some(report) = reports.get(run.state_path.as_str()) else {
                        continue;
                    };
                    if !inventory_work_run_eligible(
                        run_index,
                        run,
                        work,
                        Some(&report.request_sha256),
                    ) || (run.mode == DiscoveryMode::Quick
                        && run.quick_depth == QuickDepth::SourcesOnly)
                    {
                        continue;
                    }
                    let current_plan =
                        discovery::source_uses_tag_batch_policy(&report.captures, &work.source);
                    let mut run_captures = Vec::new();
                    let mut run_ids = Vec::new();
                    for capture in &report.captures {
                        if capture.probe.source != work.source {
                            continue;
                        }
                        let id = discovery::probe_id(&environment.view, &capture.probe);
                        if run_index < work.after_run
                            && work
                                .capture_boundary
                                .as_ref()
                                .is_some_and(|boundary| boundary.accepted_probe_ids.contains(&id))
                        {
                            continue;
                        }
                        run_captures.push(capture.clone());
                        run_ids.push(id);
                    }
                    if run_captures.is_empty() {
                        continue;
                    }
                    let measured = discovery::field_captures_with_policy(
                        &run_captures,
                        &work.source,
                        current_plan,
                    )?;
                    for (field, (capture_index, observed, rate)) in measured {
                        let key = discovery::capture_ordering_key(&run_captures[capture_index])?;
                        let id = run_ids[capture_index].clone();
                        if let Some((_, _, prev_key, prev_observed, prev_rate)) = best.get(&field) {
                            if key == *prev_key
                                && (observed != *prev_observed
                                    || rate.zip(*prev_rate).is_some_and(|(a, b)| a != b))
                            {
                                return Err(Diagnostic::error(
                                    "DISCOVERY_EVIDENCE",
                                    "Tied field measurements contain contradictory presence or population rates.",
                                ));
                            }
                            if key < *prev_key
                                || (key == *prev_key && (rate.is_none() || prev_rate.is_some()))
                            {
                                continue;
                            }
                        }
                        best.insert(field, (run_index, id, key, observed, rate));
                    }
                }
                if !work.fields.iter().all(|field| best.contains_key(field)) {
                    continue;
                }
                for field in &work.fields {
                    let (run_index, id, _, _, _) = &best[field];
                    let run = &self.discovery_runs[*run_index];
                    proofs
                        .entry(*run_index)
                        .or_insert_with(|| InventoryWorkRunProof {
                            run: run.state_path.clone(),
                            request_sha256: reports[run.state_path.as_str()].request_sha256.clone(),
                            source_probe_id: None,
                            fields: BTreeMap::new(),
                        })
                        .fields
                        .insert(field.clone(), id.clone());
                }
            }
            let run = proofs
                .last_key_value()
                .expect("Exact work has capture proofs")
                .1
                .run
                .clone();
            let evidence: Vec<_> = proofs.into_values().collect();
            validate_inventory_work_proof(&self.discovery_runs, work, &run, &evidence)?;
            resolutions.push((work_index, WorkResolution::Inventoried { run, evidence }));
        }
        let changed = !resolutions.is_empty();
        for (index, resolution) in resolutions {
            let work = &mut self.pending_inventory[index];
            work.resolution = Some(resolution);
            work.deferred = false;
            work.notified_revision = work.revision;
        }
        if changed {
            self.validate_inner(validated)?;
        }
        Ok(changed)
    }

    pub fn prepare_refresh(
        &mut self,
        session_id: String,
        host_raw: &[u8],
        automatic: bool,
        now: &str,
    ) -> Result<String, Diagnostic> {
        self.validate()?;
        if automatic && !AUTOMATIC_REFRESH_AVAILABLE {
            return Err(fail(
                "Automatic inventory refresh is unavailable. Use explicit manual refresh.",
            ));
        }
        if self.refresh_blocked() {
            return Err(fail(UNRESOLVED_REFRESH));
        }
        if automatic && !self.refresh_settings.automatic {
            return Err(fail(
                "Automatic inventory refresh is off. Manual refresh remains available.",
            ));
        }
        if automatic
            && self
                .refresh_attempts
                .iter()
                .any(|a| a.automatic && a.session_id == session_id && a.dispatched_at.is_some())
        {
            return Err(fail(
                "Automatic inventory refresh was already dispatched in this host session. Manual refresh remains available.",
            ));
        }
        if self.refresh_attempts.len() >= MAX_REFRESH_ATTEMPTS {
            return Err(fail(
                "Refresh history reached its finite limit; retain it and use a new explicitly selected workflow state.",
            ));
        }
        if self.scout_awaiting_capture() {
            return Err(fail(
                "A scout is prepared and its result is not imported. Submit import-scout with result_file and retrieved_at before preparing a refresh; its progress is retained.",
            ));
        }
        let target = self
            .target
            .as_ref()
            .ok_or_else(|| fail("Confirm an exact target before inventory refresh."))?;
        let host: RefreshHostEvidence =
            serde_json::from_slice(host_raw).map_err(|_| fail(REFRESH_HOST_EVIDENCE_INVALID))?;
        validate_refresh_host(&host, &target.environment, &session_id, automatic, now)?;
        let end = environment::parse_time(now)?;
        let start = (end - time::Duration::days(self.refresh_settings.lookback.days()))
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|_| fail("Cannot format refresh window."))?;
        let mut attempt = RefreshAttempt {
            id: String::new(),
            environment: target.environment.clone(),
            session_id,
            arguments: SearchArguments {
                repository: target.environment.view.clone(),
                query_string: SCOUT_QUERY.into(),
                start,
                end: now.into(),
            },
            automatic,
            host_evidence: RawSnapshot::new(host_raw, now)?,
            prepared_at: now.into(),
            dispatched_at: None,
            phase: RefreshPhase::Prepared,
            settlement: None,
            settlement_history: vec![],
            result: None,
        };
        attempt.id = refresh_id(&attempt, self.refresh_attempts.len())?;
        let id = attempt.id.clone();
        self.refresh_attempts.push(attempt);
        self.validate()?;
        Ok(id)
    }

    pub fn dispatch_refresh(
        &mut self,
        attempt_id: &str,
        session_id: &str,
        now: &str,
    ) -> Result<SearchArguments, Diagnostic> {
        self.validate()?;
        if !AUTOMATIC_REFRESH_AVAILABLE
            && self
                .refresh_attempts
                .iter()
                .any(|attempt| attempt.id == attempt_id && attempt.automatic)
        {
            return Err(fail(
                "Automatic inventory refresh is unavailable; safely settle this prepared attempt as not-started before manual refresh.",
            ));
        }
        if self.refresh_attempts.iter().any(|a| {
            a.id == attempt_id
                && a.automatic
                && self.refresh_attempts.iter().any(|other| {
                    other.id != a.id
                        && other.automatic
                        && other.session_id == a.session_id
                        && other.dispatched_at.is_some()
                })
        }) {
            return Err(fail(
                "Another automatic refresh was already dispatched in this host session; this prepared attempt cannot renew that allowance.",
            ));
        }
        if !self.refresh_settings.automatic
            && self
                .refresh_attempts
                .iter()
                .any(|a| a.id == attempt_id && a.automatic)
        {
            return Err(fail(
                "Automatic refresh is off; settle the prepared attempt as not-started before preparing a manual refresh.",
            ));
        }
        let attempt = self
            .refresh_attempts
            .iter_mut()
            .find(|a| a.id == attempt_id)
            .ok_or_else(|| fail("Unknown exact refresh attempt."))?;
        if attempt.phase != RefreshPhase::Prepared || attempt.session_id != session_id {
            return Err(fail(
                "Dispatch requires the exact prepared refresh and verified host session; an attempt that was already dispatched is never retried. Submit settle-refresh with its attempt_id and evidence_file.",
            ));
        }
        if environment::parse_time(now)? < environment::parse_time(&attempt.prepared_at)? {
            return Err(fail("Refresh dispatch cannot precede preparation."));
        }
        attempt.phase = RefreshPhase::Dispatched;
        attempt.dispatched_at = Some(now.into());
        let arguments = attempt.arguments.clone();
        self.validate()?;
        Ok(arguments)
    }

    pub fn settle_refresh(
        &mut self,
        attempt_id: &str,
        raw: &[u8],
        now: &str,
    ) -> Result<(), Diagnostic> {
        let report: RefreshSettlement = serde_json::from_slice(raw)
            .map_err(|_| {
                fail("Expected strict exact-attempt host settlement evidence. See `refresh_settlement` in `cqlmatic --schema inventory`.")
            })?;
        let mut candidate = self.clone();
        let attempt = candidate
            .refresh_attempts
            .iter_mut()
            .find(|a| a.id == attempt_id)
            .ok_or_else(|| fail("Unknown exact refresh attempt."))?;
        validate_refresh_settlement(attempt, &report, now)?;
        if attempt
            .settlement
            .as_ref()
            .is_some_and(|s| s.sha256 == sha256_hex(raw))
        {
            return Ok(());
        }
        if matches!(
            attempt.phase,
            RefreshPhase::Settled | RefreshPhase::Imported
        ) {
            return Err(fail("Refresh already has different settlement evidence."));
        }
        if let Some(previous) = attempt.settlement.take() {
            let history = &mut attempt.settlement_history;
            if history.len() >= 20 {
                if report.termination == RefreshTermination::Unresolved {
                    return Err(fail(
                        "Refresh reconciliation history reached its finite limit. Submit the attempt's terminal settlement with settle-refresh.",
                    ));
                }
                // A terminal settlement is always recorded, in place of the oldest unresolved report.
                history.remove(0);
            }
            history.push(previous);
        }
        attempt.phase = if report.termination == RefreshTermination::Unresolved {
            RefreshPhase::Unresolved
        } else {
            RefreshPhase::Settled
        };
        attempt.settlement = Some(RawSnapshot::new(raw, now)?);
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }

    pub fn import_refresh(
        &mut self,
        attempt_id: &str,
        raw: &[u8],
        retrieved_at: &str,
    ) -> Result<usize, Diagnostic> {
        let rows = refresh_rows(raw, true)?;
        let mut candidate = self.clone();
        let index = candidate
            .refresh_attempts
            .iter()
            .position(|a| a.id == attempt_id)
            .ok_or_else(|| fail("Unknown exact refresh attempt."))?;
        let attempt = &candidate.refresh_attempts[index];
        if attempt.phase == RefreshPhase::Imported {
            let saved = attempt
                .result
                .as_ref()
                .expect("Validated imported refresh has its capture");
            if saved.sha256 == sha256_hex(raw)
                && environment::parse_time(&saved.retrieved_at)?
                    == environment::parse_time(retrieved_at)?
            {
                return Ok(0);
            }
            return Err(fail(
                "Refresh import conflicts with its retained exact capture.",
            ));
        }
        let settlement = attempt
            .settlement
            .as_ref()
            .ok_or_else(|| fail("Settle the exact refresh before importing its result."))?;
        let report: RefreshSettlement = serde_json::from_slice(&settlement.bytes()?)
            .map_err(|_| fail("Invalid refresh settlement."))?;
        if attempt.phase != RefreshPhase::Settled
            || report.termination != RefreshTermination::Completed
            || report
                .result_sha256
                .as_ref()
                .is_none_or(|sha256| !sha256.eq_ignore_ascii_case(&sha256_hex(raw)))
            || environment::parse_time(retrieved_at)?
                < environment::parse_time(&attempt.arguments.end)?
        {
            return Err(fail(
                "Only an exactly completed, settled refresh can contribute metadata.",
            ));
        }
        let census_end = environment::parse_time(&attempt.arguments.end)?;
        let mut census = None;
        let mut changed = 0;
        for (source, source_types, events, last_events) in rows {
            let id = discovery::source_id(&source);
            let new_source = !candidate.sources.iter().any(|s| s.id == id);
            if new_source {
                candidate.sources.push(InventorySource {
                    id: id.clone(),
                    selectors: source.clone(),
                    scouted_events: Some(events),
                    last_event: None,
                    expected: false,
                    review: None,
                    binding: None,
                });
            }
            let window = &candidate.refresh_attempts[index].arguments;
            let times = last_events.iter();
            let times =
                times.filter_map(|at| discovery::last_event(at, &window.start, &window.end));
            if let Some(at) = times.max()
                && let Some(known) = candidate.sources.iter_mut().find(|s| s.id == id)
            {
                let window_end = window.end.clone();
                LastEvent { at, window_end }.save_to(&mut known.last_event);
            }
            let novel = if let Some(existing) = candidate
                .source_metadata
                .iter_mut()
                .find(|m| m.source == source)
            {
                let novel: Vec<_> = source_types
                    .iter()
                    .filter(|s| !existing.source_types.contains(s))
                    .cloned()
                    .collect();
                existing.source_types.extend(novel.clone());
                existing.source_types.sort();
                novel
            } else if new_source {
                candidate.source_metadata.push(SourceMetadata {
                    source: source.clone(),
                    source_types: source_types.clone(),
                });
                source_types
            } else {
                // A first refresh compares with the labels a saved census recorded for the source.
                let mut known = census
                    .get_or_insert_with(|| census_source_types(&candidate.scouting, census_end))
                    .get(&id)
                    .cloned()
                    .unwrap_or_default();
                let novel = if known.is_empty() {
                    vec![]
                } else {
                    source_types
                        .iter()
                        .filter(|s| !known.contains(*s))
                        .cloned()
                        .collect()
                };
                known.extend(source_types);
                candidate.source_metadata.push(SourceMetadata {
                    source: source.clone(),
                    source_types: known.into_iter().collect(),
                });
                novel
            };
            changed +=
                usize::from(candidate.queue_inventory_work(source, vec![], novel, new_source)?);
        }
        let attempt = &mut candidate.refresh_attempts[index];
        attempt.result = Some(RawSnapshot::new_search_result(raw, retrieved_at)?);
        attempt.phase = RefreshPhase::Imported;
        candidate.validate()?;
        *self = candidate;
        Ok(changed)
    }

    pub fn new(now: &str) -> Result<Self, Diagnostic> {
        environment::parse_time(now)?;
        Ok(Self {
            format: "cqlmatic-inventory-state".into(),
            schema_version: STATE_VERSION,
            field_evidence_schema_version: None,
            created_at: now.into(),
            updated_at: now.into(),
            discovery_mode: DiscoveryMode::Full,
            quick_depth: QuickDepth::SourcesAndFields,
            unverified_leads: vec![],
            query_observations: vec![],
            captured_observations: vec![],
            refresh_settings: RefreshSettings::default(),
            refresh_attempts: vec![],
            capability_runs: vec![],
            refresh_reminder: None,
            source_metadata: vec![],
            pending_inventory: vec![],
            scout_plan: None,
            scout_plan_pending: false,
            scouting: vec![],
            target: None,
            sources: vec![],
            known_quiet_sources: vec![],
            parser_pages: vec![],
            parser_update_listing: None,
            parsers: vec![],
            parser_exclusions: vec![],
            suspended_parser_reviews: vec![],
            carried_parser_reviews: vec![],
            packs: vec![],
            active_pack: None,
            discovery_runs: vec![],
            native_runs: vec![],
            parser_runs: vec![],
            failures: vec![],
            reconciled_evidence_sha256: None,
            reconciled_at: None,
        })
    }
    /// The sources that imported censuses counted with events. Without a confirmed target, none.
    pub fn census_sources(&self) -> CensusSources {
        let mut sources = CensusSources::default();
        if self.target.is_none() {
            return sources;
        }
        for (_, _, snapshot) in census_captures(self) {
            let Ok(result) = snapshot.normalized_result() else {
                continue;
            };
            for row in &result.rows {
                // A tag that is not text does not say which source the row counted.
                if let (Ok(repo), Ok(type_)) = (census_tag(row, "#repo"), census_tag(row, "#type"))
                    && census_events(row).is_some_and(|events| events > 0)
                {
                    sources.0.insert((repo, type_));
                }
            }
        }
        sources
    }

    /// What the inventory says about each reviewed source, by source ID.
    pub fn descriptions(&self) -> BTreeMap<&str, String> {
        self.sources
            .iter()
            .filter_map(|source| Some((source.id.as_str(), source.review.as_ref()?.description())))
            .collect()
    }

    pub fn scout_awaiting_capture(&self) -> bool {
        self.scout_plan
            .as_ref()
            .is_some_and(|p| self.scout_plan_pending || !self.scouting.iter().any(|s| &s.plan == p))
    }

    pub fn evidence_digest(&self) -> Result<String, Diagnostic> {
        let mut copy = self.clone();
        copy.reconciled_evidence_sha256 = None;
        copy.reconciled_at = None;
        copy.scout_plan_pending = false;
        copy.updated_at.clear();
        // Preserve historical reconciliation commitments when the runtime preference default changes.
        copy.refresh_settings = RefreshSettings {
            automatic: true,
            lookback: RefreshLookback::Day,
        };
        copy.refresh_attempts.clear();
        copy.capability_runs.clear();
        // Query-only unverified field hints and captured searches are not inventory evidence.
        copy.unverified_leads.clear();
        copy.captured_observations.clear();
        copy.schema_version =
            copy.field_evidence_schema_version
                .unwrap_or(if copy.schema_version == 4 {
                    3
                } else {
                    copy.schema_version
                });
        copy.field_evidence_schema_version = None;
        copy.refresh_reminder = None;
        for reference in copy.packs.iter_mut().chain(copy.active_pack.iter_mut()) {
            reference.input_content_digest = None;
            reference.pruned_at = None;
            reference.cleanup_pending = false;
        }
        for run in &mut copy.discovery_runs {
            // Derived from the committed snapshot, including when backfilled at pruning.
            run.measured_fields.clear();
            run.measured_at.clear();
            run.events_source_ids.clear();
            run.pruned_at = None;
            run.cleanup_pending = false;
        }
        for work in &mut copy.pending_inventory {
            work.notified_revision = 0;
            work.deferred = false;
        }
        environment::json_sha256(&copy).map_err(|_| fail("Cannot serialize inventory evidence."))
    }
    pub fn run_pack_claimants(
        &self,
        index: usize,
    ) -> impl Iterator<Item = (usize, &PackReference)> {
        let run = &self.discovery_runs[index];
        self.packs.iter().enumerate().filter(|(_, reference)| {
            reference.path == run.pack_path
                || reference.discovery_run.as_deref() == Some(run.state_path.as_str())
        })
    }

    fn validate_prune_markers(&self) -> Result<(), Diagnostic> {
        let check = |at: &Option<String>, pending: bool| {
            if let Some(at) = at {
                if self.schema_version != STATE_VERSION {
                    return Err(fail("Pruned inventory history requires schema version 4."));
                }
                environment::parse_time(at)?;
            } else if pending {
                return Err(fail("Pending cleanup requires a pruning timestamp."));
            }
            Ok(())
        };
        let mut paths = BTreeMap::new();
        let mut track = |path, marked| {
            if paths
                .insert(path, marked)
                .is_some_and(|previous| previous != marked)
            {
                return Err(fail("Pruned and retained inventory paths overlap."));
            }
            Ok(())
        };
        let active = self.active_pack.as_ref();
        if let Some(active) = active
            && (active.pruned_at.is_some() || active.cleanup_pending)
        {
            return Err(fail("The active inventory snapshot cannot be pruned."));
        }
        let mut matched = BTreeSet::new();
        for (index, run) in self.discovery_runs.iter().enumerate() {
            check(&run.pruned_at, run.cleanup_pending)?;
            let marked = run.pruned_at.is_some();
            for path in [&run.state_path, &run.pack_path, &run.receipt_path] {
                track(path, marked)?;
            }
            if !marked {
                continue;
            }
            if active.is_some_and(|reference| {
                reference.path == run.pack_path
                    || reference.discovery_run.as_deref() == Some(run.state_path.as_str())
            }) || self.pending_inventory.iter().any(|work| {
                work.resolution.is_none() && inventory_work_run_candidate(index, run, work)
            }) {
                return Err(fail(
                    "Pruned discovery history is required by active inventory or pending work.",
                ));
            }
            let mut claimants = self.run_pack_claimants(index);
            match (run.status.as_str(), claimants.next()) {
                ("complete", Some((pack_index, reference)))
                    if claimants.next().is_none()
                        && reference.path == run.pack_path
                        && reference.discovery_run.as_deref() == Some(run.state_path.as_str())
                        && reference.pruned_at == run.pruned_at
                        && reference.cleanup_pending == run.cleanup_pending
                        && matched.insert(pack_index) => {}
                ("superseded" | "failed", None) => {}
                _ => {
                    return Err(fail(
                        "Pruned discovery history has inconsistent promotion references.",
                    ));
                }
            }
        }
        for (index, reference) in self.packs.iter().enumerate() {
            check(&reference.pruned_at, reference.cleanup_pending)?;
            let marked = reference.pruned_at.is_some();
            track(&reference.path, marked)?;
            if marked
                && (active.is_none_or(|active| {
                    active.path == reference.path
                        && active.content_digest == reference.content_digest
                }) || !sha256_valid(&reference.content_digest)
                    || (reference.discovery_run.is_some() && !matched.contains(&index)))
            {
                return Err(fail("Invalid pruned inventory snapshot reference."));
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), Diagnostic> {
        self.validate_inner(None)?;
        Ok(())
    }

    /// Runs full validation and returns a proof token for the immutable parser snapshots and
    /// catalog listings so a locked batch can skip re-parsing unchanged parser resources.
    pub fn validate_and_cache_parsers(&self) -> Result<ValidatedParsers<'_>, Diagnostic> {
        let (complete, ids, saved_resources) = self.validate_inner_full(None)?;
        Ok(ValidatedParsers::new_borrowed(
            self,
            complete,
            ids,
            saved_resources,
        ))
    }

    /// Validates the entire state, reusing parser validation when the snapshots and listings
    /// are byte-equal to the previously validated captures in `cache`.
    pub fn validate_using_parser_cache(
        &self,
        cache: &mut ValidatedParsers<'_>,
    ) -> Result<(), Diagnostic> {
        self.validate_inner(Some(cache))?;
        Ok(())
    }

    pub fn import_parser_inventory_cached(
        &mut self,
        pages: Vec<ParserPage>,
        parsers: Vec<ParserSnapshot>,
        cache: &mut ValidatedParsers<'_>,
    ) -> Result<ParserReviewCounts, Diagnostic> {
        let counts = self.import_parser_inventory(pages, parsers)?;
        cache.refresh_from_validated(self)?;
        Ok(counts)
    }

    fn validate_inner(
        &self,
        cache: Option<&mut ValidatedParsers<'_>>,
    ) -> Result<(bool, BTreeSet<String>), Diagnostic> {
        let (complete, ids, _) = self.validate_inner_full(cache)?;
        Ok((complete, ids))
    }

    fn validate_inner_full(
        &self,
        parser_cache: Option<&mut ValidatedParsers<'_>>,
    ) -> Result<ValidatedCatalog, Diagnostic> {
        self.validate_parser_catalog(self.validate_references()?, parser_cache)
    }

    /// Validate identities, paths and observation bindings before starting any pack read.
    /// The independent parser checks must also pass before either result is used.
    #[doc(hidden)]
    pub fn validate_with_pack_read<T>(&self, read: impl FnOnce() -> T) -> Result<T, Diagnostic> {
        let lookup = self.validate_references()?;
        let validate = || self.validate_parser_catalog(lookup, None).map(|_| ());
        if self.parsers.is_empty() || self.active_pack.is_none() {
            validate()?;
            return Ok(read());
        }
        std::thread::scope(|scope| {
            let Ok(worker) = std::thread::Builder::new().spawn_scoped(scope, validate) else {
                self.validate()?;
                return Ok(read());
            };
            let result = read();
            worker
                .join()
                .map_err(|_| fail("Parser validation interrupted."))??;
            Ok(result)
        })
    }

    fn validate_references(&self) -> Result<batch_perf::ParserLookup<'_>, Diagnostic> {
        if self.format != "cqlmatic-inventory-state"
            || !matches!(self.schema_version, 1..=STATE_VERSION)
        {
            return Err(fail("Unsupported inventory state."));
        }
        environment::parse_time(&self.created_at)?;
        environment::parse_time(&self.updated_at)?;
        if self
            .field_evidence_schema_version
            .is_some_and(|version| self.schema_version != 4 || !(1..=3).contains(&version))
        {
            return Err(fail("Invalid retained field-evidence schema version."));
        }
        self.validate_refresh()?;
        self.validate_prune_markers()?;
        self.validate_native_runs()?;
        self.validate_known_quiet_sources()?;
        if self.schema_version < 4 && !self.capability_runs.is_empty() {
            return Err(fail(
                "Legacy inventory states cannot attest capability checks.",
            ));
        }
        if self.capability_runs.len() > crate::capability::MAX_RUNS {
            return Err(fail("Capability history exceeds its finite limit."));
        }
        for (index, run) in self.capability_runs.iter().enumerate() {
            run.validate(index)?;
            if self
                .target
                .as_ref()
                .is_none_or(|target| target.environment != run.environment)
            {
                return Err(fail(
                    "Capability evidence requires its exact confirmed inventory target.",
                ));
            }
        }
        if self
            .capability_runs
            .iter()
            .filter(|run| run.blocked())
            .count()
            > 1
        {
            return Err(fail("Only one capability search may await termination."));
        }
        for reference in self.packs.iter().chain(self.active_pack.iter()) {
            if let Some(digest) = &reference.input_content_digest
                && (reference.discovery_run.is_some()
                    || digest.len() != 64
                    || !digest
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            {
                return Err(fail("Invalid imported pack input_content_digest."));
            }
        }
        if let Some(active) = &self.active_pack
            && !self
                .packs
                .iter()
                .any(|p| p.path == active.path && p.content_digest == active.content_digest)
        {
            return Err(fail(
                "The active pack must reference a retained inventory snapshot.",
            ));
        }
        if let Some(target) = &self.target {
            environment::validate_identity(&target.environment)?;
            text(&target.context)?;
            environment::parse_time(&target.confirmed_at)?;
        }
        let parser_lookup = batch_perf::ParserLookup::build(self);
        let mut ids = BTreeSet::new();
        for source in &self.sources {
            scope_ok(&source.selectors)?;
            if source.id != discovery::source_id(&source.selectors) || !ids.insert(&source.id) {
                return Err(fail("Inconsistent or duplicate source identity."));
            }
            if let Some(last) = &source.last_event {
                environment::parse_time(&last.at)?;
                environment::parse_time(&last.window_end)?;
            }
            if let Some(review) = &source.review {
                validate_source_review(review)?;
            }
            if let Some(binding) = &source.binding {
                self.validate_binding_with(binding, Some(&parser_lookup))?;
            }
        }
        for run in &self.discovery_runs {
            if run.measured_fields.iter().any(|(id, fields)| {
                !run.lists_fields()
                    || run.status != "complete"
                    || !run.source_ids.contains(id)
                    || run.quiet_source_ids.contains(id)
                    || fields.is_empty()
                    || fields.iter().any(String::is_empty)
            }) {
                return Err(fail(
                    "Measured relay fields require a completed run that lists fields, for a selected source with events.",
                ));
            }
            for time in &run.measured_at {
                environment::parse_time(time)?;
            }
            let mut remaining = run.source_ids.iter();
            let mut seen_quiet = BTreeSet::new();
            if !run
                .quiet_source_ids
                .iter()
                .all(|id| seen_quiet.insert(id.as_str()) && remaining.any(|source| source == id))
                || run.status == "complete"
                    && !run.quiet_source_ids.is_empty()
                    && run.quiet_source_ids.len() == run.source_ids.len()
            {
                return Err(fail(
                    "Quiet discovery sources must be distinct selected sources in request order, and a completed run needs a source with events.",
                ));
            }
            if run
                .events_source_ids
                .iter()
                .any(|id| !run.source_ids.contains(id) || run.quiet_source_ids.contains(id))
            {
                return Err(fail(
                    "Discovery sources with events must be selected sources without a zero.",
                ));
            }
        }
        if let Some(plan) = &self.scout_plan {
            validate_scout_plan(plan)?;
        }
        let mut native_scouts = BTreeSet::new();
        for scout in &self.scouting {
            validate_scout_plan(&scout.plan)?;
            if let Some(target) = &self.target
                && target.environment != scout.plan.environment
            {
                return Err(fail("Scouting belongs to another environment."));
            }
            if scout.snapshot.normalized_result()?.rows.len() != scout.rows {
                return Err(fail("Scouting row count differs from saved evidence."));
            }
            if let Some(proof) = &scout.native_proof {
                proof.validate()?;
                if !native_scouts.insert(&proof.run_id) {
                    return Err(fail("A native scout run may be retained only once."));
                }
                validate_full_scout_rows(&scout.snapshot.bytes()?)?;
                if scout.plan.arguments.repository != "search-all"
                    || environment::parse_time(&scout.snapshot.retrieved_at)?
                        < environment::parse_time(&scout.plan.arguments.end)?
                {
                    return Err(fail(
                        "Native scout evidence must retain its full census target and window.",
                    ));
                }
            }
        }
        if self.unverified_leads.len() > MAX_LEADS
            || self.query_observations.len() > 1000
            || self.captured_observations.len() > 1000
        {
            return Err(fail(
                "Inventory leads, query observations and captured observations are limited to 1000 entries each.",
            ));
        }
        let mut leads = BTreeSet::new();
        for lead in &self.unverified_leads {
            scope_ok(&lead.source)?;
            crate::language::plan::checked_field(&lead.field)?;
            if !leads.insert((discovery::source_id(&lead.source), &lead.field)) {
                return Err(fail("Duplicate unverified field lead."));
            }
        }
        let mut observations = BTreeSet::new();
        for (observation, captured) in self
            .query_observations
            .iter()
            .map(|observation| (observation, false))
            .chain(
                self.captured_observations
                    .iter()
                    .map(|capture| (capture, true)),
            )
        {
            observation.validate()?;
            if !observations.insert(&observation.id)
                || (captured
                    && observation.caller_assertion != QueryResultAssertion::ClientHookCapture)
                || !self.allows_observation_source_id(&observation.source_id)
                || self
                    .target
                    .as_ref()
                    .is_none_or(|t| t.environment != observation.environment)
            {
                return Err(fail(
                    "Query observation must belong to its exact confirmed environment and saved source.",
                ));
            }
        }
        Ok(parser_lookup)
    }

    fn validate_parser_catalog(
        &self,
        parser_lookup: batch_perf::ParserLookup<'_>,
        parser_cache: Option<&mut ValidatedParsers<'_>>,
    ) -> Result<ValidatedCatalog, Diagnostic> {
        let cache_hit = parser_cache
            .as_deref()
            .is_some_and(|cache| cache.matches(self));
        let (catalog_complete, catalog_ids) = if cache_hit {
            let cache = parser_cache.as_deref().expect("cache hit");
            (cache.catalog_complete, cache.catalog_ids.clone())
        } else {
            let mut parsers = BTreeSet::new();
            for parser in &self.parsers {
                let raw = parser.snapshot.bytes()?;
                let (name, declarations) = batch_perf::parse_parser_fields(&parser.id, &raw)?;
                if !parsers.insert(&parser.id)
                    || parser.declarations != declarations
                    || parser.name != name
                {
                    return Err(fail(
                        "Parser declaration extraction differs from its saved snapshot.",
                    ));
                }
            }
            catalog(self)?
        };
        let mut binding_keys: BTreeSet<_> = self
            .sources
            .iter()
            .filter_map(|source| parser_binding_key(source.binding.as_ref()?))
            .collect();
        let active_ids: BTreeSet<_> = binding_keys.iter().map(|&(id, _)| id).collect();
        let active_keys: BTreeSet<_> = self.active_parser_review_keys().collect();
        let mut exclusion_ids = BTreeSet::new();
        let mut exclusion_keys = BTreeSet::new();
        for exclusion in &self.parser_exclusions {
            let (id, hash) = (
                exclusion.parser_id.as_str(),
                exclusion.parser_sha256.as_str(),
            );
            if parser_lookup.parser_version(id, hash).is_none() {
                return Err(fail(
                    "Binding must identify an exact saved parser ID and SHA-256 snapshot.",
                ));
            }
            if !exclusion_ids.insert(id) || active_ids.contains(id) {
                return Err(fail(
                    "A parser cannot have duplicate exclusions or be both actively bound and excluded.",
                ));
            }
            exclusion_keys.insert((id, hash));
            validate_parser_exclusion_fields(&exclusion.reviewed_at, &exclusion.reason)?;
        }
        let mut carried = BTreeSet::new();
        for carry in &self.carried_parser_reviews {
            text(&carry.parser_id)?;
            let key = (carry.parser_id.as_str(), carry.reviewed_sha256.as_str());
            if !parser_digest_valid(&carry.reviewed_sha256)
                || !parser_digest_valid(&carry.saved_sha256)
                || carry.reviewed_sha256 == carry.saved_sha256
                || !carried.insert(key)
                || !active_keys.contains(&key)
                || !parser_lookup.contains_exact(&carry.parser_id, &carry.saved_sha256)
            {
                return Err(fail(
                    "A carried parser review must match an active review and its saved re-encoded definition.",
                ));
            }
        }
        let mut exclusion_positions = BTreeSet::new();
        let exclusion_count = self.parser_exclusions.len()
            + self
                .suspended_parser_reviews
                .iter()
                .filter(|held| matches!(held, SuspendedParserReview::Exclusion { .. }))
                .count();
        let mut held_bindings = BTreeSet::new();
        let mut held_exclusions = BTreeSet::new();
        let mut held_resources = BTreeMap::new();
        let mut saved_resources: BTreeMap<String, Option<String>> = if cache_hit {
            parser_cache
                .as_deref()
                .expect("cache hit")
                .saved_resources
                .clone()
        } else {
            BTreeMap::new()
        };
        let mut held_sources = BTreeSet::new();
        for held in &self.suspended_parser_reviews {
            let (parser_id, parser_sha256, resource_sha256) = match held {
                SuspendedParserReview::Binding {
                    source_id,
                    resource_sha256,
                    binding:
                        ParserBinding::Parser {
                            parser_id,
                            parser_sha256,
                            reviewed_at,
                            evidence,
                            semantics,
                        },
                } => {
                    // One binding record per source: a held binding waits on a source with none.
                    if !held_sources.insert(source_id)
                        || self
                            .sources
                            .iter()
                            .find(|s| &s.id == source_id)
                            .is_none_or(|s| s.binding.is_some())
                    {
                        return Err(fail(
                            "A suspended parser binding must belong to a saved source without an active binding.",
                        ));
                    }
                    environment::parse_time(reviewed_at)?;
                    text(evidence)?;
                    let mut lines = BTreeSet::new();
                    for semantic in semantics {
                        text(&semantic.interpretation)?;
                        text(&semantic.evidence)?;
                        if semantic.line == 0 || !lines.insert(semantic.line) {
                            return Err(fail(
                                "Semantic review must refer to distinct pending parser lines.",
                            ));
                        }
                    }
                    binding_keys.insert((parser_id.as_str(), parser_sha256.as_str()));
                    held_bindings.insert((parser_id.as_str(), resource_sha256.as_str()));
                    (parser_id, parser_sha256, resource_sha256)
                }
                SuspendedParserReview::Binding { .. } => {
                    return Err(fail("Only a parser binding can be suspended."));
                }
                SuspendedParserReview::Exclusion {
                    resource_sha256,
                    exclusion,
                    position,
                } => {
                    let id = exclusion.parser_id.as_str();
                    if !exclusion_ids.insert(id) {
                        return Err(fail("A parser cannot have duplicate exclusions."));
                    }
                    if position.is_some_and(|position| {
                        position >= exclusion_count || !exclusion_positions.insert(position)
                    }) {
                        return Err(fail("Invalid suspended parser exclusion position."));
                    }
                    exclusion_keys.insert((id, exclusion.parser_sha256.as_str()));
                    held_exclusions.insert((id, resource_sha256.as_str()));
                    environment::parse_time(&exclusion.reviewed_at)?;
                    text(&exclusion.reason)?;
                    (
                        &exclusion.parser_id,
                        &exclusion.parser_sha256,
                        resource_sha256,
                    )
                }
            };
            text(parser_id)?;
            if !saved_resources.contains_key(parser_id.as_str()) {
                let digest = self
                    .parsers
                    .iter()
                    .find(|parser| parser.id == *parser_id)
                    .map(|parser| parser_resource_sha256(&parser.snapshot))
                    .transpose()?;
                saved_resources.insert(parser_id.clone(), digest);
            }
            if !parser_digest_valid(parser_sha256)
                || !parser_digest_valid(resource_sha256)
                || parser_lookup
                    .parser_version(parser_id, parser_sha256)
                    .is_some()
                || saved_resources[parser_id.as_str()].as_ref() == Some(resource_sha256)
            {
                return Err(fail(
                    "A suspended parser review must name a definition absent from the saved capture.",
                ));
            }
            if held_resources
                .insert((parser_id, parser_sha256), resource_sha256)
                .is_some_and(|digest| digest != resource_sha256)
            {
                return Err(fail(
                    "Suspended parser reviews disagree on the definition for the same reviewed bytes. Restore an intact inventory state from backup.",
                ));
            }
        }
        if !binding_keys.is_disjoint(&exclusion_keys)
            || !held_bindings.is_disjoint(&held_exclusions)
        {
            return Err(fail(
                "A parser definition cannot be both bound and excluded.",
            ));
        }
        if let Some(cache) = parser_cache {
            if cache_hit {
                cache.saved_resources = saved_resources.clone();
            } else {
                cache.update_owned(
                    self,
                    catalog_complete,
                    catalog_ids.clone(),
                    saved_resources.clone(),
                );
            }
        }
        Ok((catalog_complete, catalog_ids, saved_resources))
    }
    pub fn prepare_scout(
        &mut self,
        environment: EnvironmentId,
        start: String,
        end: String,
    ) -> Result<ScoutPlan, Diagnostic> {
        self.prepare_scout_with_budget(environment, start, end, None)
    }
    /// Prepares the census even when a capture of it is already saved.
    pub fn prepare_scout_with_budget(
        &mut self,
        environment: EnvironmentId,
        start: String,
        end: String,
        max_seconds: Option<u64>,
    ) -> Result<ScoutPlan, Diagnostic> {
        let plan = self.scout_plan_for(environment, &start, &end, max_seconds)?;
        Ok(self.await_scout(plan))
    }
    /// Prepares the census unless `rerun` is false and a capture of the same environment and
    /// arguments is saved. The time limit is not part of that identity.
    pub fn prepare_scout_request(
        &mut self,
        environment: EnvironmentId,
        start: String,
        end: String,
        max_seconds: Option<u64>,
        rerun: bool,
    ) -> Result<PrepareScoutOutcome, Diagnostic> {
        let plan = self.scout_plan_for(environment, &start, &end, max_seconds)?;
        if !rerun && let Some(capture) = self.retained_scout(&plan) {
            return Ok(PrepareScoutOutcome::Retained(capture));
        }
        Ok(PrepareScoutOutcome::Prepared(self.await_scout(plan)))
    }
    /// The newest saved capture of the plan's census; the later import wins equal times.
    fn retained_scout(&self, plan: &ScoutPlan) -> Option<ScoutSummary> {
        self.scouting
            .iter()
            .enumerate()
            .filter(|(_, scout)| {
                scout.plan.environment == plan.environment && scout.plan.arguments == plan.arguments
            })
            .max_by_key(|(index, scout)| {
                (
                    environment::parse_time(&scout.snapshot.retrieved_at).ok(),
                    *index,
                )
            })
            .map(|(_, scout)| scout.summary())
    }
    fn scout_plan_for(
        &self,
        environment: EnvironmentId,
        start: &str,
        end: &str,
        max_seconds: Option<u64>,
    ) -> Result<ScoutPlan, Diagnostic> {
        if self.discovery_mode == DiscoveryMode::Quick && max_seconds.is_none() {
            return Err(fail(
                "Quick scouting requires `max_seconds` from 1 to 600, the time limit of its one search.",
            ));
        }
        let environment = environment::normalize_identity(environment)?;
        self.validate_scout_environment(&environment)?;
        let plan = ScoutPlan {
            arguments: SearchArguments {
                repository: self.scout_repository(&environment).into(),
                query_string: SCOUT_QUERY.into(),
                start: environment::normalize_request_time(start)?,
                end: environment::normalize_request_time(end)?,
            },
            environment,
            query_sha256: sha256_hex(SCOUT_QUERY.as_bytes()),
            max_seconds,
        };
        validate_scout_plan(&plan)?;
        Ok(plan)
    }
    fn await_scout(&mut self, plan: ScoutPlan) -> ScoutPlan {
        self.scout_plan = Some(plan.clone());
        self.scout_plan_pending = true;
        plan
    }
    pub fn import_scout(
        &mut self,
        arguments: SearchArguments,
        raw: &[u8],
        retrieved_at: &str,
    ) -> Result<(), Diagnostic> {
        let plan = self
            .scout_plan
            .as_ref()
            .ok_or_else(|| fail("Prepare scouting before importing its saved response."))?;
        self.validate_scout_environment(&plan.environment)?;
        validate_scout_plan(plan)?;
        if self.discovery_mode == DiscoveryMode::Quick && plan.max_seconds.is_none() {
            return Err(fail(
                "Prepare Quick scouting with `max_seconds` before importing its response.",
            ));
        }
        if plan.arguments.repository != self.scout_repository(&plan.environment) {
            return Err(fail(
                "Scout repository differs from the current discovery mode. Prepare scouting again.",
            ));
        }
        if arguments != plan.arguments {
            return Err(fail(
                "Saved tool arguments differ from the exact prepared census query/window.",
            ));
        }
        let retrieval_time = environment::parse_time(retrieved_at)?;
        if retrieval_time < environment::parse_time(&plan.arguments.end)? {
            return Err(fail("Scout retrieval time cannot precede its window end."));
        }
        let result = mcp::normalize(raw)?;
        let mut observations = BTreeMap::<String, (Scope, u64, Option<String>)>::new();
        for row in &result.rows {
            let selectors = Scope {
                repo: row
                    .get("#repo")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                type_: row
                    .get("#type")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                event: None,
            };
            scope_ok(&selectors)?;
            let events = row
                .get("events")
                .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
                .ok_or_else(|| fail("Census rows require nonnegative events counts."))?;
            let entry = observations
                .entry(discovery::source_id(&selectors))
                .or_insert((selectors, 0, None));
            entry.1 = entry
                .1
                .checked_add(events)
                .ok_or_else(|| fail("Census count overflow."))?;
            let census = &plan.arguments;
            let at = row.get("last_event");
            let at = at.and_then(|at| discovery::last_event(at, &census.start, &census.end));
            entry.2 = entry.2.take().max(at);
        }
        let evidence = ScoutEvidence {
            plan: plan.clone(),
            snapshot: RawSnapshot::new_search_result(raw, retrieved_at)?,
            rows: result.rows.len(),
            native_proof: None,
        };
        if self.scouting.iter().any(|scout| {
            scout.plan == evidence.plan
                && scout.snapshot.sha256 == evidence.snapshot.sha256
                && environment::parse_time(&scout.snapshot.retrieved_at)
                    .is_ok_and(|time| time == retrieval_time)
        }) {
            self.scout_plan_pending = false;
            return Ok(());
        }
        // Counts come from the newest retained window; on equal ends the latest import wins.
        let end = environment::parse_time(&plan.arguments.end)?;
        let newest = self.scouting.iter().all(|scout| {
            environment::parse_time(&scout.plan.arguments.end).is_ok_and(|t| t <= end)
        });
        let mut candidate = self.clone();
        if newest {
            for source in &mut candidate.sources {
                source.scouted_events = None;
            }
        }
        for (id, (selectors, events, last_event)) in observations {
            let events = newest.then_some(events);
            let last_event = last_event.map(|at| LastEvent {
                at,
                window_end: plan.arguments.end.clone(),
            });
            if let Some(source) = candidate.sources.iter_mut().find(|s| s.id == id) {
                if newest {
                    source.scouted_events = events;
                }
                if let Some(last_event) = last_event {
                    last_event.save_to(&mut source.last_event);
                }
            } else {
                candidate.sources.push(InventorySource {
                    id,
                    selectors: selectors.clone(),
                    scouted_events: events,
                    last_event,
                    expected: self
                        .target
                        .as_ref()
                        .is_some_and(|t| t.scope == TargetScope::FullEnvironment),
                    review: None,
                    binding: None,
                });
                if candidate.target.is_some() {
                    candidate.queue_inventory_work(selectors, vec![], vec![], true)?;
                }
            }
        }
        candidate.scouting.push(evidence);
        candidate.scout_plan_pending = false;
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }
    /// The environment that this inventory was confirmed or scouted for, when it is another one.
    pub fn other_environment(&self, environment: &EnvironmentId) -> Option<&EnvironmentId> {
        let confirmed = self.target.iter().map(|target| &target.environment);
        let scouted = self.scouting.iter().map(|scout| &scout.plan.environment);
        confirmed.chain(scouted).find(|known| *known != environment)
    }
    fn validate_scout_environment(&self, environment: &EnvironmentId) -> Result<(), Diagnostic> {
        if self.other_environment(environment).is_some() {
            return Err(fail("Start a new state for a different environment."));
        }
        Ok(())
    }
    fn scout_repository<'a>(&self, environment: &'a EnvironmentId) -> &'a str {
        match self.discovery_mode {
            DiscoveryMode::Full => "search-all",
            DiscoveryMode::Quick => &environment.view,
        }
    }
    pub fn confirm(
        &mut self,
        environment: EnvironmentId,
        scope: TargetScope,
        context: String,
        expected: Vec<Scope>,
        now: &str,
    ) -> Result<(), Diagnostic> {
        let mut environment = environment::normalize_identity(environment)?;
        text(&context)?;
        environment::parse_time(now)?;
        if self
            .scout_plan
            .as_ref()
            .is_some_and(|p| p.environment != environment)
            || self
                .target
                .as_ref()
                .is_some_and(|t| t.environment != environment)
        {
            return Err(fail(
                "Confirmed environment must match existing scouting; use a new state to change it.",
            ));
        }
        if let Some(target) = &self.target {
            // Preserve the spelling already bound to this inventory and its fingerprints.
            environment = target.environment.clone();
        }
        if scope == TargetScope::SelectedSources && expected.is_empty() {
            return Err(fail(
                "Selected-source scope requires explicit expected sources.",
            ));
        }
        if self.discovery_mode == DiscoveryMode::Quick && scope != TargetScope::SelectedSources {
            return Err(fail(
                "Quick discovery requires an explicitly selected-source target.",
            ));
        }
        for selectors in &expected {
            scope_ok(selectors)?;
        }
        for source in &mut self.sources {
            source.expected =
                scope == TargetScope::FullEnvironment || expected.contains(&source.selectors);
        }
        for selectors in expected {
            let id = discovery::source_id(&selectors);
            if self.sources.iter().any(|s| s.id == id) {
                continue;
            }
            self.sources.push(InventorySource {
                id,
                selectors,
                scouted_events: None,
                last_event: None,
                expected: true,
                review: None,
                binding: None,
            });
        }
        let confirmed_ids: BTreeSet<String> = self
            .sources
            .iter()
            .filter(|s| s.expected)
            .map(|s| s.id.clone())
            .collect();
        let confirmed_repos: BTreeSet<String> = self
            .sources
            .iter()
            .filter(|s| s.expected)
            .filter_map(|s| s.selectors.repo.clone())
            .collect();
        for work in &mut self.pending_inventory {
            let covered = confirmed_ids.contains(&work.id)
                || (work.source.type_.is_none()
                    && work.source.event.is_none()
                    && work
                        .source
                        .repo
                        .as_ref()
                        .is_some_and(|repo| confirmed_repos.contains(repo)));
            if work.resolution.is_none() && work.new_source && covered {
                work.new_source = false;
                if work.fields.is_empty() && work.source_types.is_empty() {
                    work.existence_confirmed_at = Some(now.into());
                    work.deferred = false;
                    work.notified_revision = work.revision;
                }
            }
        }
        if self.refresh_reminder.is_none() {
            self.refresh_reminder = Some(RefreshReminder {
                environment: environment.clone(),
                baseline_at: self
                    .target
                    .as_ref()
                    .map_or(now, |target| &target.confirmed_at)
                    .into(),
                notified_cycle_sha256: None,
                defer_until: None,
            });
        }
        self.target = Some(ConfirmedTarget {
            environment,
            scope,
            context,
            confirmed_at: now.into(),
        });
        Ok(())
    }
    pub fn register_pack_sources(&mut self, pack: &Pack) -> Result<(), Diagnostic> {
        pack.validate()?;
        if self
            .target
            .as_ref()
            .is_none_or(|t| t.environment != pack.environment)
        {
            return Err(fail(
                "Imported selectors require the exact confirmed target environment.",
            ));
        }
        let mut candidate = self.clone();
        for record in &pack.data.sources {
            let Some(selectors) = environment::source(record)?.selectors else {
                continue;
            };
            let selectors = Scope {
                repo: selectors.repo,
                type_: selectors.type_,
                event: None,
            };
            if selectors.repo.is_none() && selectors.type_.is_none() {
                continue;
            }
            scope_ok(&selectors)?;
            let id = discovery::source_id(&selectors);
            if !candidate.sources.iter().any(|s| s.id == id) {
                candidate.sources.push(InventorySource {
                    id,
                    selectors: selectors.clone(),
                    scouted_events: None,
                    last_event: None,
                    expected: false,
                    review: None,
                    binding: None,
                });
                candidate.queue_inventory_work(selectors, vec![], vec![], true)?;
            }
        }
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }
    pub fn add_unverified_leads(
        &mut self,
        leads: Vec<UnverifiedFieldLead>,
    ) -> Result<usize, Diagnostic> {
        self.add_unverified_leads_with_pack(leads, None)
    }

    /// Adds the leads that the map does not cover and returns how many were new. A full list
    /// gives up its oldest entries, so that it never stops the record of a source.
    pub fn add_unverified_leads_with_pack(
        &mut self,
        leads: Vec<UnverifiedFieldLead>,
        active_pack: Option<&Pack>,
    ) -> Result<usize, Diagnostic> {
        let mut candidate = self.clone();
        let before = candidate.unverified_leads.len();
        for lead in leads {
            if candidate.field_hint_is_covered(active_pack, &lead.source, &lead.field) {
                continue;
            }
            if !candidate.unverified_leads.contains(&lead) {
                candidate.unverified_leads.push(lead);
            }
        }
        let added = candidate.unverified_leads.len() - before;
        let oldest = candidate.unverified_leads.len().saturating_sub(MAX_LEADS);
        candidate.unverified_leads.drain(..oldest);
        candidate.validate()?;
        *self = candidate;
        Ok(added)
    }
    /// Whether later-ranked captures from the same source and family already show every field
    /// with every value shape the candidate saw.
    pub fn capture_is_covered(&self, candidate: &QueryObservation) -> Result<bool, Diagnostic> {
        let rank = candidate.capture_rank()?;
        let mut shown = ShownFields::new();
        for capture in &self.captured_observations {
            if capture.source_id == candidate.source_id
                && capture.event_family == candidate.event_family
                && capture.capture_rank()? > rank
            {
                show_fields(&mut shown, capture);
            }
        }
        Ok(fields_shown(&shown, candidate))
    }
    /// Drops captures whose fields and value shapes later-ranked captures of their source and
    /// family all show, and returns how many were dropped.
    pub fn drop_covered_captures(&mut self) -> Result<usize, Diagnostic> {
        let mut captures = vec![];
        for (index, capture) in self.captured_observations.iter().enumerate() {
            captures.push((capture.capture_rank()?, index));
        }
        captures.sort();
        let mut shown = BTreeMap::<_, ShownFields>::new();
        let mut covered = BTreeSet::new();
        for (_, index) in captures.into_iter().rev() {
            let capture = &self.captured_observations[index];
            let fields = shown
                .entry((&capture.source_id, &capture.event_family))
                .or_default();
            if fields_shown(fields, capture) {
                covered.insert(index);
            } else {
                show_fields(fields, capture);
            }
        }
        let mut index = 0;
        self.captured_observations.retain(|_| {
            index += 1;
            !covered.contains(&(index - 1))
        });
        Ok(covered.len())
    }
    pub fn record_query_observation(
        &mut self,
        observation: QueryObservation,
    ) -> Result<(), Diagnostic> {
        self.record_query_observation_with_pack(observation, None)
    }

    pub fn record_query_observation_with_pack(
        &mut self,
        observation: QueryObservation,
        active_pack: Option<&Pack>,
    ) -> Result<(), Diagnostic> {
        let mut candidate = self.clone();
        let captured = observation.caller_assertion == QueryResultAssertion::ClientHookCapture;
        let ledger = if captured {
            &mut candidate.captured_observations
        } else {
            &mut candidate.query_observations
        };
        if let Some(existing) = ledger.iter().find(|p| p.id == observation.id) {
            if existing != &observation {
                return Err(fail(
                    "Query observation identity conflicts with retained evidence.",
                ));
            }
            return Ok(());
        }
        ledger.push(observation);
        if captured {
            candidate.drop_covered_captures()?;
        }
        candidate.prune_covered_unverified_leads(active_pack);
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }
    /// Whether an observation at `source` matches an exact confirmed expected source or is a
    /// repository-only scope covering an expected source in that repository.
    pub fn allows_observation_scope(&self, source: &Scope) -> bool {
        let source_id = discovery::source_id(source);
        self.sources
            .iter()
            .any(|known| known.id == source_id && known.expected && known.selectors == *source)
            || (source.repo.is_some()
                && source.type_.is_none()
                && source.event.is_none()
                && self
                    .sources
                    .iter()
                    .any(|known| known.expected && known.selectors.repo == source.repo))
    }
    /// Whether a retained observation's source ID matches a saved source or its repository scope.
    fn allows_observation_source_id(&self, source_id: &str) -> bool {
        self.sources.iter().any(|source| {
            source.id == source_id
                || source.selectors.repo.as_ref().is_some_and(|repo| {
                    discovery::source_id(&Scope {
                        repo: Some(repo.clone()),
                        type_: None,
                        event: None,
                    }) == source_id
                })
        })
    }
    pub fn source_mut(&mut self, id: &str) -> Result<&mut InventorySource, Diagnostic> {
        let index = self
            .sources
            .iter()
            .position(|source| source.id == id)
            .ok_or_else(|| self.source_selection_error(false))?;
        Ok(&mut self.sources[index])
    }
    fn active_parser_review_keys(&self) -> impl Iterator<Item = (&str, &str)> {
        self.sources
            .iter()
            .filter_map(|source| parser_binding_key(source.binding.as_ref()?))
            .chain(self.parser_exclusions.iter().map(|exclusion| {
                (
                    exclusion.parser_id.as_str(),
                    exclusion.parser_sha256.as_str(),
                )
            }))
    }

    pub fn prune_unused_carried_parser_reviews(&mut self) {
        let mut carries = std::mem::take(&mut self.carried_parser_reviews);
        if !carries.is_empty() {
            let used: BTreeSet<_> = self.active_parser_review_keys().collect();
            carries.retain(|carry| {
                used.contains(&(carry.parser_id.as_str(), carry.reviewed_sha256.as_str()))
            });
        }
        self.carried_parser_reviews = carries;
    }

    /// Positions of active exclusions are the slots not occupied by suspended exclusions.
    fn free_exclusion_positions(&self) -> impl Iterator<Item = usize> + use<> {
        let held: BTreeSet<_> = self
            .suspended_parser_reviews
            .iter()
            .filter_map(|review| match review {
                SuspendedParserReview::Exclusion { position, .. } => *position,
                _ => None,
            })
            .collect();
        (0..).filter(move |position| !held.contains(position))
    }

    pub fn remove_parser_exclusion(&mut self, parser_id: &str) {
        let mut removed = self
            .parser_exclusions
            .iter()
            .zip(self.free_exclusion_positions())
            .find_map(|(exclusion, position)| {
                (exclusion.parser_id == parser_id).then_some(position)
            });
        self.parser_exclusions
            .retain(|exclusion| exclusion.parser_id != parser_id);
        self.suspended_parser_reviews.retain(|held| {
            if let SuspendedParserReview::Exclusion {
                exclusion,
                position,
                ..
            } = held
                && exclusion.parser_id == parser_id
            {
                removed = *position;
                false
            } else {
                true
            }
        });
        if let Some(removed) = removed {
            for held in &mut self.suspended_parser_reviews {
                if let SuspendedParserReview::Exclusion {
                    position: Some(position),
                    ..
                } = held
                    && *position > removed
                {
                    *position -= 1;
                }
            }
        }
    }

    /// An explicit binding replaces the source's binding, active or suspended.
    pub fn set_binding(
        &mut self,
        source_id: &str,
        binding: ParserBinding,
    ) -> Result<(), Diagnostic> {
        self.source_mut(source_id)?.binding = Some(binding);
        self.suspended_parser_reviews.retain(|held| {
            !matches!(held, SuspendedParserReview::Binding { source_id: id, .. } if id == source_id)
        });
        self.prune_unused_carried_parser_reviews();
        Ok(())
    }

    /// A run in the selected mode takes `value_fields`.
    pub fn measures_values(&self) -> bool {
        self.discovery_mode == DiscoveryMode::Full || self.quick_depth != QuickDepth::SourcesOnly
    }

    /// The refusal of a selection that names a source outside the confirmed target.
    fn unselected_source_error(&self, ids: &[String]) -> Diagnostic {
        let known: Vec<_> = self
            .sources
            .iter()
            .filter(|source| !source.expected && ids.contains(&source.id))
            .collect();
        let mut listed = known.iter().map(|source| source.id.as_str());
        match listed.next() {
            Some(first) => {
                let more = listed.count();
                let others = if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                };
                fail(&format!("{CONFIRM_SOURCE} Source: {first}{others}."))
            }
            None => self.source_selection_error(true),
        }
    }

    fn source_selection_error(&self, expected_only: bool) -> Diagnostic {
        let expected = self.sources.iter().filter(|source| source.expected);
        let other = self
            .sources
            .iter()
            .filter(|source| !expected_only && !source.expected);
        let valid = expected.chain(other);
        let count = valid.clone().count();
        let mut message = source_selection_count(count);
        if count == 0 {
            message.push_str(" Read status and confirm the target sources.");
        } else {
            message
                .push_str(" Choose an inventory source ID from this list or read summary status.");
        }
        for source in valid.take(20) {
            message.push_str(&format!("\n- {}", source.id));
            if let Some(repo) = &source.selectors.repo {
                message.push_str(&format!(" repo {repo:?}"));
            }
            if let Some(type_) = &source.selectors.type_ {
                message.push_str(&format!(" type {type_:?}"));
            }
        }
        if count > 20 {
            message.push_str(&format!(
                "\n{} more source IDs are available in summary status.",
                count - 20
            ));
        }
        fail(&message)
    }

    pub fn parser_version(&self, id: &str, hash: &str) -> Result<&ParserSnapshot, Diagnostic> {
        // A carried review names the bytes it was made against; the saved re-encoding stands in.
        let saved = self
            .carried_parser_reviews
            .iter()
            .find(|c| c.parser_id == id && c.reviewed_sha256 == hash)
            .map_or(hash, |c| c.saved_sha256.as_str());
        self.parsers
            .iter()
            .find(|p| p.id == id && p.snapshot.sha256 == saved)
            .ok_or_else(|| {
                fail("Binding must identify an exact saved parser ID and SHA-256 snapshot.")
            })
    }
    pub fn validate_binding(&self, binding: &ParserBinding) -> Result<(), Diagnostic> {
        self.validate_binding_with(binding, None)
    }

    fn validate_binding_with(
        &self,
        binding: &ParserBinding,
        lookup: Option<&batch_perf::ParserLookup<'_>>,
    ) -> Result<(), Diagnostic> {
        match binding {
            ParserBinding::Parser {
                parser_id,
                parser_sha256,
                reviewed_at,
                evidence,
                semantics,
            } => {
                let parser = match lookup {
                    Some(lookup) => lookup.parser_version(parser_id, parser_sha256).ok_or_else(
                        || {
                            fail(
                                "Binding must identify an exact saved parser ID and SHA-256 snapshot.",
                            )
                        },
                    )?,
                    None => self.parser_version(parser_id, parser_sha256)?,
                };
                let flagged: BTreeSet<u32> =
                    parser.declarations.review_lines.iter().copied().collect();
                let mut reviewed = BTreeSet::new();
                for semantic in semantics {
                    text(&semantic.interpretation)?;
                    text(&semantic.evidence)?;
                    if !flagged.contains(&semantic.line) || !reviewed.insert(semantic.line) {
                        return Err(fail(
                            "Semantic review must refer to distinct pending parser lines.",
                        ));
                    }
                }
                environment::parse_time(reviewed_at)?;
                text(evidence)?;
            }
            ParserBinding::NotApplicable {
                reviewed_at,
                evidence,
                ..
            } => {
                environment::parse_time(reviewed_at)?;
                text(evidence)?;
            }
        }
        Ok(())
    }
    /// Returns `Some(review_is_complete)` only when `source_id` has an active, exact-snapshot
    /// explicit parser binding whose script provably produces `field` as an unconditional
    /// surviving output.
    pub fn parser_output_advice(&self, source_id: &str, field: &str) -> Option<bool> {
        parsers::parser_output_advice(self, source_id, field)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn inspect_parser_lines(
        &self,
        parser_id: &str,
        parser_sha256: &str,
        source_id: Option<&str>,
        offset: usize,
        limit: Option<usize>,
        context_lines: Option<usize>,
        only_unreviewed: bool,
    ) -> Result<ParserLinesPage, Diagnostic> {
        parsers::inspect_parser_lines(
            self,
            parser_id,
            parser_sha256,
            source_id,
            offset,
            limit,
            context_lines,
            only_unreviewed,
        )
    }

    pub fn review_parser_lines(
        &mut self,
        source_id: &str,
        parser_id: &str,
        parser_sha256: &str,
        reviewed_at: String,
        groups: &[SemanticReviewGroup],
        replace_existing: bool,
    ) -> Result<ParserReviewResult, Diagnostic> {
        parsers::apply_review_parser_lines(
            self,
            source_id,
            parser_id,
            parser_sha256,
            reviewed_at,
            groups,
            replace_existing,
        )
    }

    pub fn import_parser_inventory(
        &mut self,
        pages: Vec<ParserPage>,
        parsers: Vec<ParserSnapshot>,
    ) -> Result<ParserReviewCounts, Diagnostic> {
        self.import_parser_inventory_with_updates(pages, parsers, None)
    }

    pub fn import_parser_inventory_with_updates(
        &mut self,
        pages: Vec<ParserPage>,
        parsers: Vec<ParserSnapshot>,
        updates: Option<ParserUpdateListing>,
    ) -> Result<ParserReviewCounts, Diagnostic> {
        enum Review {
            Binding(String, ParserBinding),
            Exclusion(ParserExclusion, usize),
        }
        enum Standing {
            Exact,
            Carried(String),
            Suspended(String),
        }
        fn suspended_key(review: &SuspendedParserReview) -> (u8, Option<usize>, &str) {
            match review {
                SuspendedParserReview::Binding { source_id, .. } => (0, None, source_id),
                SuspendedParserReview::Exclusion {
                    exclusion,
                    position,
                    ..
                } => (1, *position, &exclusion.parser_id),
            }
        }
        let mut candidate = self.clone();
        candidate.parser_pages = pages;
        candidate.parser_update_listing = updates;
        candidate.parsers = parsers;
        candidate.carried_parser_reviews.clear();
        // Every parser binding and exclusion, active or suspended, settles against the new
        // capture. A review keeps the exact hash it was made against and is never dropped.
        let mut reviews = Vec::new();
        for source in &mut candidate.sources {
            if let Some(ParserBinding::Parser {
                parser_id,
                parser_sha256,
                ..
            }) = &source.binding
            {
                let key = (parser_id.clone(), parser_sha256.clone(), None);
                let binding = source.binding.take().expect("parser binding");
                reviews.push((key, Review::Binding(source.id.clone(), binding)));
            }
        }
        let mut positions = candidate.free_exclusion_positions();
        for exclusion in std::mem::take(&mut candidate.parser_exclusions) {
            let key = (
                exclusion.parser_id.clone(),
                exclusion.parser_sha256.clone(),
                None,
            );
            reviews.push((key, Review::Exclusion(exclusion, positions.next().unwrap())));
        }
        for held in std::mem::take(&mut candidate.suspended_parser_reviews) {
            reviews.push(match held {
                SuspendedParserReview::Binding {
                    source_id,
                    resource_sha256,
                    binding,
                } => {
                    let ParserBinding::Parser {
                        parser_id,
                        parser_sha256,
                        ..
                    } = &binding
                    else {
                        return Err(fail("Only a parser binding can be suspended."));
                    };
                    let key = (
                        parser_id.clone(),
                        parser_sha256.clone(),
                        Some(resource_sha256),
                    );
                    (key, Review::Binding(source_id, binding))
                }
                SuspendedParserReview::Exclusion {
                    resource_sha256,
                    exclusion,
                    position,
                } => {
                    let key = (
                        exclusion.parser_id.clone(),
                        exclusion.parser_sha256.clone(),
                        Some(resource_sha256),
                    );
                    let position = position.unwrap_or_else(|| positions.next().unwrap());
                    (key, Review::Exclusion(exclusion, position))
                }
            });
        }
        let mut counts = ParserReviewCounts::default();
        let mut exclusions = Vec::new();
        for ((parser_id, reviewed, held), review) in reviews {
            let saved = candidate.parsers.iter().find(|p| p.id == parser_id);
            let standing = match saved {
                Some(p) if p.snapshot.sha256 == reviewed => Standing::Exact,
                _ => {
                    let resource = match &held {
                        Some(resource) => resource.clone(),
                        None => parser_resource_sha256(
                            &self.parser_version(&parser_id, &reviewed)?.snapshot,
                        )?,
                    };
                    match saved {
                        Some(p) if parser_resource_sha256(&p.snapshot)? == resource => {
                            Standing::Carried(p.snapshot.sha256.clone())
                        }
                        _ => Standing::Suspended(resource),
                    }
                }
            };
            match standing {
                Standing::Suspended(resource_sha256) => {
                    counts.suspended += 1;
                    candidate.suspended_parser_reviews.push(match review {
                        Review::Binding(source_id, binding) => SuspendedParserReview::Binding {
                            source_id,
                            resource_sha256,
                            binding,
                        },
                        Review::Exclusion(exclusion, position) => {
                            SuspendedParserReview::Exclusion {
                                resource_sha256,
                                exclusion,
                                position: Some(position),
                            }
                        }
                    });
                    continue;
                }
                Standing::Carried(saved_sha256) => {
                    counts.carried += 1;
                    let carry = CarriedParserReview {
                        parser_id,
                        reviewed_sha256: reviewed,
                        saved_sha256,
                    };
                    if !candidate.carried_parser_reviews.contains(&carry) {
                        candidate.carried_parser_reviews.push(carry);
                    }
                }
                Standing::Exact if held.is_some() => counts.restored += 1,
                Standing::Exact => counts.kept += 1,
            }
            match review {
                Review::Binding(source_id, binding) => {
                    candidate.source_mut(&source_id)?.binding = Some(binding);
                }
                Review::Exclusion(exclusion, position) => exclusions.push((position, exclusion)),
            }
        }
        exclusions.sort_unstable_by_key(|(position, _)| *position);
        candidate.parser_exclusions = exclusions
            .into_iter()
            .map(|(_, exclusion)| exclusion)
            .collect();
        candidate.prune_unused_carried_parser_reviews();
        // Reconciliation binds to the serialized reviews, regardless of which were suspended.
        candidate.carried_parser_reviews.sort_unstable_by(|a, b| {
            (&a.parser_id, &a.reviewed_sha256).cmp(&(&b.parser_id, &b.reviewed_sha256))
        });
        candidate
            .suspended_parser_reviews
            .sort_unstable_by(|a, b| suspended_key(a).cmp(&suspended_key(b)));
        candidate.validate()?;
        *self = candidate;
        Ok(counts)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn discovery_request(
        &self,
        start: String,
        end: String,
        ids: &[String],
        values: Vec<String>,
        kinds: Vec<String>,
        population_fields: Vec<discovery::FieldSelection>,
        max_queries: u32,
        max_seconds: u64,
    ) -> Result<DiscoverRequest, Diagnostic> {
        let target = self
            .target
            .as_ref()
            .ok_or_else(|| fail("Confirm CID, cloud, view and target scope before discovery."))?;
        if self.discovery_mode == DiscoveryMode::Quick
            && target.scope != TargetScope::SelectedSources
        {
            return Err(fail(
                "Confirm a selected-source target before Quick discovery.",
            ));
        }
        let mut sources = vec![];
        let mut contracts = vec![];
        for source in self
            .sources
            .iter()
            .filter(|s| s.expected && (ids.is_empty() || ids.contains(&s.id)))
        {
            sources.push(source.selectors.clone());
            if let Some(ParserBinding::Parser {
                parser_id,
                parser_sha256,
                semantics,
                ..
            }) = &source.binding
                && !(self.discovery_mode == DiscoveryMode::Quick
                    && self.quick_depth == QuickDepth::SourcesOnly)
            {
                let parser = self.parser_version(parser_id, parser_sha256)?;
                if parsers::binding_review_complete(parser, semantics) {
                    let surviving = parsers::surviving_parser_outputs(parser)?;
                    if !surviving.is_empty() {
                        let declared_fields: Vec<String> = surviving.iter().cloned().collect();
                        let fields_to_tag: Vec<String> = parser
                            .declarations
                            .fields_to_tag
                            .iter()
                            .filter(|tag| {
                                surviving.contains(&format!("#{}", tag.trim_start_matches('#')))
                            })
                            .cloned()
                            .collect();
                        let array_fields: Vec<String> = surviving
                            .iter()
                            .filter(|field| field.contains("[]"))
                            .cloned()
                            .collect();
                        contracts.push(json!({"source":source.selectors,"contract":ParserContract { source:"Explicit reviewed inventory parser binding".into(), parser:parser.id.clone(), retrieved_at:parser.snapshot.retrieved_at.clone(), source_hash:Some(parser.snapshot.sha256.clone()), declared_fields, fields_to_tag, array_fields, details:None }}));
                    }
                }
            }
        }
        if ids
            .iter()
            .any(|id| !self.sources.iter().any(|s| s.expected && &s.id == id))
        {
            return Err(self.unselected_source_error(ids));
        }
        if sources.is_empty() {
            return Err(fail(
                "Discovery requires at least one expected source in the confirmed target; follow next_actions in status first.",
            ));
        }
        let mut request: DiscoverRequest = serde_json::from_value(json!({"schema_version":1,"environment":target.environment,"start":start,"end":end,"sources":sources,"value_fields":values,"kind_fields":kinds,"population_fields":population_fields,"contracts":contracts,"max_queries":max_queries,"max_seconds":max_seconds})).map_err(|_| fail("Cannot build typed discovery request."))?;
        if self.discovery_mode == DiscoveryMode::Quick {
            if self.quick_depth == QuickDepth::SourcesOnly {
                request.depth = discovery::DiscoveryDepth::SourcesOnly;
            } else {
                request.max_population_fields_per_source = Some(discovery::QUICK_POPULATION_LIMIT);
            }
        }
        discovery::validate_request(&request)?;
        request.normalize_inputs()
    }
}

fn distinct_text(values: &[String]) -> Result<(), Diagnostic> {
    let mut seen = BTreeSet::new();
    for value in values {
        text(value)?;
        if !seen.insert(value) {
            return Err(fail("Inventory metadata and work fields must be distinct."));
        }
    }
    if values.len() > 4000 {
        return Err(fail(
            "Inventory metadata and work fields are limited to 4000 values.",
        ));
    }
    Ok(())
}

pub(crate) fn refresh_id(attempt: &RefreshAttempt, index: usize) -> Result<String, Diagnostic> {
    serde_json::to_vec(&(
        &attempt.environment,
        &attempt.session_id,
        &attempt.arguments,
        &attempt.host_evidence.sha256,
        &attempt.prepared_at,
        index,
    ))
    .map(|bytes| format!("refresh:{}", sha256_hex(&bytes)))
    .map_err(|_| fail("Cannot fingerprint refresh attempt."))
}

pub(crate) fn validate_refresh_host(
    host: &RefreshHostEvidence,
    environment: &EnvironmentId,
    session_id: &str,
    automatic: bool,
    now: &str,
) -> Result<(), Diagnostic> {
    text(session_id)?;
    text(&host.capability_reference)?;
    text(&host.verification_evidence)?;
    let max_seconds = if automatic {
        REFRESH_SECONDS
    } else {
        MANUAL_REFRESH_SECONDS
    };
    for (valid, message) in [
        (
            host.schema_version == 1,
            "Refresh host evidence requires schema_version 1. Export a compatible report.",
        ),
        (
            &host.environment == environment,
            "Refresh host evidence environment differs from the confirmed target. Use evidence for the selected target.",
        ),
        (
            host.session_id == session_id,
            "Refresh host evidence session_id differs from the selected session. Use evidence for the selected session.",
        ),
    ] {
        if !valid {
            return Err(fail(message));
        }
    }
    if !(1..=max_seconds).contains(&host.max_search_seconds) {
        return Err(fail(&format!(
            "Refresh host evidence max_search_seconds must be 1..{max_seconds} seconds. Supply a verified provider lifetime in that range."
        )));
    }
    if environment::parse_time(&host.verified_at)? > environment::parse_time(now)? {
        return Err(fail(
            "Refresh host evidence verified_at is in the future. Supply the actual verification time.",
        ));
    }
    Ok(())
}

pub(crate) fn validate_refresh_settlement(
    attempt: &RefreshAttempt,
    report: &RefreshSettlement,
    now: &str,
) -> Result<(), Diagnostic> {
    text(&report.evidence)?;
    let recorded = environment::parse_time(&report.recorded_at)?;
    for (valid, message) in [
        (
            (report.termination == RefreshTermination::Completed) == report.result_sha256.is_some(),
            "Refresh settlement requires result_sha256 for completed searches and forbids it for other outcomes. Supply the settlement for the actual outcome.",
        ),
        (
            report
                .result_sha256
                .as_ref()
                .is_none_or(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())),
            "Refresh settlement result_sha256 is invalid. Use the SHA-256 of the exact saved result.",
        ),
        (
            report.schema_version == 1,
            "Refresh settlement requires schema_version 1. Export a compatible report.",
        ),
        (
            report.attempt_id == attempt.id,
            "Refresh settlement attempt_id differs from the reserved attempt. Use evidence for the exact attempt.",
        ),
        (
            report.environment == attempt.environment,
            "Refresh settlement environment differs from the reserved target. Use evidence for the exact target.",
        ),
        (
            report.session_id == attempt.session_id,
            "Refresh settlement session_id differs from the reserved session. Use evidence for the exact session.",
        ),
        (
            report.arguments == attempt.arguments,
            "Refresh settlement arguments differ from the reservation. Use the exact reserved arguments.",
        ),
    ] {
        if !valid {
            return Err(fail(message));
        }
    }
    if recorded > environment::parse_time(now)?
        || recorded < environment::parse_time(&attempt.prepared_at)?
    {
        return Err(fail(
            "Refresh settlement recorded_at falls outside the prepared-to-current interval. Supply the actual settlement time.",
        ));
    }
    if attempt.dispatched_at.is_none() && report.termination != RefreshTermination::NotStarted {
        return Err(fail(
            "Refresh settlement for a reservation without dispatch requires not-started. Check the recorded dispatch before settling.",
        ));
    }
    if attempt
        .dispatched_at
        .as_ref()
        .is_some_and(|at| environment::parse_time(at).is_ok_and(|at| recorded < at))
    {
        return Err(fail(
            "Refresh settlement recorded_at precedes dispatch. Supply the actual settlement time.",
        ));
    }
    if report.termination == RefreshTermination::LifetimeExpired {
        let dispatched = environment::parse_time(
            attempt
                .dispatched_at
                .as_deref()
                .ok_or_else(|| fail("No dispatched refresh lifetime exists."))?,
        )?;
        let started = environment::parse_time(report.search_started_at.as_deref().ok_or_else(|| fail("A lifetime settlement requires host-attested search_started_at. For a recognized poll failure from the hosted search tool, use the answer's arrival time and wait the retained provider lifetime."))?)?;
        if started < dispatched
            || recorded - started
                < time::Duration::seconds(attempt.search_lifetime_seconds()? as i64)
        {
            return Err(fail(
                "The verified provider search lifetime has not elapsed; refresh remains unresolved.",
            ));
        }
    }
    if let Some(started) = &report.search_started_at {
        let started = environment::parse_time(started)?;
        if report.termination == RefreshTermination::NotStarted
            || started > recorded
            || attempt
                .dispatched_at
                .as_ref()
                .is_none_or(|at| environment::parse_time(at).is_ok_and(|at| started < at))
        {
            return Err(fail(
                "Reported provider search start must follow exact dispatch and precede settlement.",
            ));
        }
    }
    Ok(())
}

/// `@sourcetype` labels by source ID in retained censuses whose window ended by `end`. A capture
/// that no longer parses as a complete census contributes nothing.
fn census_source_types(
    scouting: &[ScoutEvidence],
    end: time::OffsetDateTime,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut labels = BTreeMap::<String, BTreeSet<String>>::new();
    for scout in scouting
        .iter()
        .filter(|scout| environment::parse_time(&scout.plan.arguments.end).is_ok_and(|t| t <= end))
    {
        let Some(rows) = scout
            .snapshot
            .bytes()
            .ok()
            .and_then(|raw| refresh_rows(&raw, true).ok())
        else {
            continue;
        };
        for (source, types, ..) in rows {
            labels
                .entry(discovery::source_id(&source))
                .or_default()
                .extend(types);
        }
    }
    labels
}

/// Each source with its `@sourcetype` labels, its events and the `last_event` of each of its rows.
type RefreshRows = Vec<(Scope, Vec<String>, u64, Vec<Value>)>;
fn refresh_rows(raw: &[u8], extended: bool) -> Result<RefreshRows, Diagnostic> {
    let result = mcp::normalize_framed(raw, extended)?;
    if result.rows.len() >= 10_000 {
        return Err(fail(
            "Cap-sized refresh results cannot establish a complete metadata capture.",
        ));
    }
    let mut sources = BTreeMap::<String, (Scope, BTreeSet<String>, u64, Vec<Value>)>::new();
    for row in result.rows {
        let source = Scope {
            repo: census_tag(&row, "#repo")?,
            type_: census_tag(&row, "#type")?,
            event: None,
        };
        scope_ok(&source)?;
        let source_type = census_tag(&row, "@sourcetype")?;
        let events = census_events(&row)
            .ok_or_else(|| fail("Census rows require nonnegative events counts."))?;
        let entry = sources.entry(discovery::source_id(&source)).or_insert((
            source,
            BTreeSet::new(),
            0,
            Vec::new(),
        ));
        if let Some(value) = source_type {
            text(&value)?;
            entry.1.insert(value);
        }
        entry.2 = entry
            .2
            .checked_add(events)
            .ok_or_else(|| fail("Census count overflow."))?;
        entry.3.extend(row.get("last_event").cloned());
    }
    Ok(sources
        .into_values()
        .map(|(source, types, count, times)| (source, types.into_iter().collect(), count, times))
        .collect())
}

fn validate_scout_plan(plan: &ScoutPlan) -> Result<(), Diagnostic> {
    environment::validate_identity(&plan.environment)?;
    if plan
        .max_seconds
        .is_some_and(|seconds| !(1..=600).contains(&seconds))
    {
        return Err(fail(
            "The census takes max_seconds from 1 to 600. The time for the whole discovery run is set in prepare-discovery.",
        ));
    }
    if !["search-all", plan.environment.view.as_str()].contains(&plan.arguments.repository.as_str())
        || !SCOUT_QUERIES.contains(&plan.arguments.query_string.as_str())
        || plan.query_sha256 != sha256_hex(plan.arguments.query_string.as_bytes())
    {
        return Err(fail(
            "Scouting requires the exact built-in census query and its declared searchable target.",
        ));
    }
    let request: DiscoverRequest = serde_json::from_value(json!({"schema_version":1,"environment":plan.environment,"start":plan.arguments.start,"end":plan.arguments.end,"census":true})).map_err(|_| fail("Invalid scouting window."))?;
    discovery::validate_request(&request)
}

#[derive(Debug, Clone)]
pub struct CatalogPage {
    pub ids: Vec<String>,
    pub total: Option<u64>,
}

pub fn parse_catalog_page(page: &ParserPage) -> Result<CatalogPage, Diagnostic> {
    if !(1..=100).contains(&page.limit) || page.offset > 9999 {
        return Err(fail(
            "Parser page limits must be 1..100 and offsets at most 9999.",
        ));
    }
    let value: Value = serde_json::from_slice(&page.snapshot.bytes()?)
        .map_err(|_| fail("Parser catalog response must be JSON."))?;
    if value
        .get("errors")
        .is_some_and(|e| !e.is_null() && e.as_array().is_none_or(|a| !a.is_empty()))
    {
        return Err(fail("Native parser catalog returned errors."));
    }
    let resources = value
        .get("resources")
        .and_then(Value::as_array)
        .ok_or_else(|| fail("Native parser catalog requires resources."))?;
    if resources.len() > page.limit as usize {
        return Err(fail("Parser catalog page exceeds requested limit."));
    }
    let mut ids = Vec::new();
    let mut seen = BTreeSet::new();
    for resource in resources {
        let id = resource
            .as_str()
            .or_else(|| resource.get("id").and_then(Value::as_str))
            .or_else(|| resource.get("ID").and_then(Value::as_str))
            .ok_or_else(|| fail("Parser catalog resource has no exact ID."))?;
        if id.is_empty() || id.len() > 256 || id.chars().any(char::is_control) || !seen.insert(id) {
            return Err(fail("Invalid or duplicate parser catalog ID."));
        }
        ids.push(id.into());
    }
    let total = value
        .pointer("/meta/pagination/total")
        .and_then(Value::as_u64);
    if value
        .pointer("/meta/pagination/offset")
        .and_then(Value::as_u64)
        .is_some_and(|o| o != u64::from(page.offset))
    {
        return Err(fail(
            "Parser response offset does not match saved request arguments.",
        ));
    }
    Ok(CatalogPage { ids, total })
}

fn catalog_listing(pages: &[ParserPage]) -> Result<(bool, BTreeSet<String>), Diagnostic> {
    let mut pages: Vec<_> = pages.iter().collect();
    pages.sort_by_key(|p| p.offset);
    let mut ids = BTreeSet::new();
    let mut next = 0;
    let mut total = None;
    let mut complete = !pages.is_empty();
    for page in pages {
        let parsed = parse_catalog_page(page)?;
        if page.offset != next {
            complete = false;
        }
        next = page.offset + parsed.ids.len() as u32;
        if let Some(n) = parsed.total {
            if total.is_some_and(|t| t != n) {
                return Err(fail(
                    "Parser catalog totals changed between pages; repeat a bounded inventory.",
                ));
            }
            total = Some(n);
        }
        for id in parsed.ids {
            if !ids.insert(id) {
                return Err(fail("Parser catalog repeats an ID across pages."));
            }
        }
    }
    complete &= total.is_some_and(|t| t == ids.len() as u64);
    Ok((complete, ids))
}

fn catalog(state: &InventoryState) -> Result<(bool, BTreeSet<String>), Diagnostic> {
    let (mut complete, mut ids) = catalog_listing(&state.parser_pages)?;
    if let Some(updates) = &state.parser_update_listing {
        let (update_complete, update_ids) = catalog_listing(&updates.pages)?;
        complete &= update_complete && !updates.incomplete;
        ids.extend(update_ids);
    }
    let parser_ids: std::collections::HashSet<&str> =
        state.parsers.iter().map(|p| p.id.as_str()).collect();
    complete &= ids.iter().all(|id| parser_ids.contains(id.as_str()));
    if state.parsers.iter().any(|p| !ids.contains(&p.id)) {
        return Err(fail(
            "Parser detail ID is absent from the saved catalog pages.",
        ));
    }
    Ok((complete, ids))
}

fn parser_digest_valid(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn parser_binding_key(binding: &ParserBinding) -> Option<(&str, &str)> {
    match binding {
        ParserBinding::Parser {
            parser_id,
            parser_sha256,
            ..
        } => Some((parser_id, parser_sha256)),
        ParserBinding::NotApplicable { .. } => None,
    }
}

type RawJsonObject<'a> = BTreeMap<String, &'a RawValue>;

fn parser_resource(raw: &[u8]) -> Result<&RawValue, Diagnostic> {
    let envelope: RawJsonObject<'_> = serde_json::from_slice(raw)
        .map_err(|_| fail("Native parser response must be a JSON object."))?;
    if envelope.get("errors").is_some_and(|errors| {
        errors.get() != "null"
            && !serde_json::from_str::<Vec<&RawValue>>(errors.get())
                .is_ok_and(|items| items.is_empty())
    }) {
        return Err(fail("Native parser response returned errors."));
    }
    let resources: Vec<&RawValue> = envelope
        .get("resources")
        .and_then(|resources| serde_json::from_str(resources.get()).ok())
        .ok_or_else(|| fail("Native parser detail requires resources."))?;
    match resources.as_slice() {
        [resource] => Ok(resource),
        _ => Err(fail(
            "Each parser detail capture must contain exactly one resource.",
        )),
    }
}

pub fn parse_parser(id: &str, snapshot: RawSnapshot) -> Result<ParserSnapshot, Diagnostic> {
    let raw = snapshot.bytes()?;
    let (name, declarations) = batch_perf::parse_parser_fields(id, &raw)?;
    Ok(ParserSnapshot {
        id: id.into(),
        name,
        snapshot,
        declarations,
    })
}

/// SHA-256 of the exact parsed resource, excluding formatting and envelope metadata.
fn parser_resource_sha256(snapshot: &RawSnapshot) -> Result<String, Diagnostic> {
    let raw = snapshot.bytes()?;
    let canonical = canonical_parser_resource(parser_resource(&raw)?)?;
    Ok(sha256_hex(canonical.as_bytes()))
}

fn canonical_parser_resource(resource: &RawValue) -> Result<String, Diagnostic> {
    let mut canonical = String::new();
    canonical_parser_json(resource, &mut canonical, 0)?;
    Ok(canonical)
}

// Borrow the original tokens at each level so no number is decoded through a float.
fn canonical_parser_json(
    raw: &RawValue,
    output: &mut String,
    depth: usize,
) -> Result<(), Diagnostic> {
    if depth >= 128 {
        return Err(fail(
            "Native parser resource exceeds the JSON nesting limit.",
        ));
    }
    let invalid = |_| fail("Invalid JSON in the native parser resource.");
    let json = raw.get();
    match json.as_bytes()[0] {
        b'{' => {
            let fields: RawJsonObject<'_> = serde_json::from_str(json).map_err(invalid)?;
            output.push('{');
            for (index, (key, value)) in fields.into_iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(&serde_json::to_string(&key).map_err(invalid)?);
                output.push(':');
                canonical_parser_json(value, output, depth + 1)?;
            }
            output.push('}');
        }
        b'[' => {
            let values: Vec<&RawValue> = serde_json::from_str(json).map_err(invalid)?;
            output.push('[');
            for (index, value) in values.into_iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                canonical_parser_json(value, output, depth + 1)?;
            }
            output.push(']');
        }
        b'"' => {
            let value: String = serde_json::from_str(json).map_err(invalid)?;
            output.push_str(&serde_json::to_string(&value).map_err(invalid)?);
        }
        b'-' | b'0'..=b'9' => canonical_parser_number(json, output),
        _ => output.push_str(json), // true, false and null already have one spelling.
    }
    Ok(())
}

// Each nonzero number has one signed coefficient with no leading or trailing zeros
// and one power of ten. Never expand the exponent into zero padding.
fn canonical_parser_number(token: &str, output: &mut String) {
    let (mantissa, exponent) = token.split_once(['e', 'E']).unwrap_or((token, "0"));
    let negative = mantissa.starts_with('-');
    let mantissa = mantissa.trim_start_matches('-');
    let fraction_len = mantissa
        .split_once('.')
        .map_or(0, |(_, fraction)| fraction.len());
    let digits = mantissa.replace('.', "");
    let coefficient = digits.trim_matches('0');
    if coefficient.is_empty() {
        output.push('0');
        return;
    }
    let zeros = digits.len() - digits.trim_end_matches('0').len();
    let power = offset_decimal_exponent(exponent, zeros as i64 - fraction_len as i64);
    if negative {
        output.push('-');
    }
    output.push_str(coefficient);
    if power != "0" {
        output.push('e');
        output.push_str(&power);
    }
}

fn offset_decimal_exponent(exponent: &str, offset: i64) -> String {
    let negative = exponent.starts_with('-');
    let digits = exponent
        .trim_start_matches(['+', '-'])
        .trim_start_matches('0');
    if digits.is_empty() {
        return offset.to_string();
    }
    // The shift is bounded by the capture size, even when the exponent is much larger.
    if let Ok(magnitude) = digits.parse::<i64>() {
        let signed = if negative { -magnitude } else { magnitude };
        return (i128::from(signed) + i128::from(offset)).to_string();
    }
    let mut carry = if negative { -offset } else { offset };
    let mut result = Vec::with_capacity(digits.len() + 2);
    for digit in digits.bytes().rev() {
        let sum = i64::from(digit - b'0') + carry;
        result.push(b'0' + sum.rem_euclid(10) as u8);
        carry = sum.div_euclid(10);
    }
    if carry > 0 {
        result.push(b'0' + carry as u8);
    }
    while result.last() == Some(&b'0') {
        result.pop();
    }
    if negative {
        result.push(b'-');
    }
    result.reverse();
    String::from_utf8(result).expect("decimal digits and sign are ASCII")
}

/// Conservative lexical extraction. Conditional and unsupported lines need explicit review.
pub fn extract_declarations(
    script: &str,
    tags: &[String],
) -> Result<ParserDeclarations, Diagnostic> {
    if script.len() > mcp::MAX_RESULT_BYTES {
        return Err(fail("Parser script exceeds the extraction budget."));
    }
    let mut fields = BTreeSet::new();
    let mut arrays = BTreeSet::new();
    let mut review = BTreeSet::new();
    for (line_index, line) in script.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        let masked = mask_literals(line);
        let mut assignments = 0;
        for (index, _) in masked.match_indices(":=") {
            let prefix = masked[..index].trim_end();
            let start = prefix
                .char_indices()
                .rev()
                .find(|(_, c)| !is_field_char(*c))
                .map_or(0, |(i, c)| i + c.len_utf8());
            let field = &prefix[start..];
            if !field.is_empty() && crate::language::plan::checked_field(field).is_ok() {
                assignments += 1;
                fields.insert(field.to_owned());
                if field.contains("[]") {
                    arrays.insert(field.to_owned());
                }
            }
        }
        // Functions can export fields indirectly, and branches do not prove execution.
        if assignments == 0
            || masked.contains('(')
            || masked.contains('{')
            || masked.contains('}')
            || masked.contains("case")
            || masked.contains("match")
            || masked.contains("->")
        {
            review.insert(line_index as u32 + 1);
        }
    }
    let mut fields_to_tag = BTreeSet::new();
    for tag in tags {
        crate::language::plan::checked_field(tag)?;
        fields.insert(tag.clone());
        fields_to_tag.insert(tag.clone());
    }
    Ok(ParserDeclarations {
        fields: fields.into_iter().collect(),
        fields_to_tag: fields_to_tag.into_iter().collect(),
        array_fields: arrays.into_iter().collect(),
        review_lines: review.into_iter().collect(),
    })
}

fn is_field_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '#' | '@' | '[' | ']' | '-')
}
fn mask_literals(line: &str) -> String {
    let mut result = String::with_capacity(line.len());
    let mut quoted = false;
    let mut escaped = false;
    for c in line.chars() {
        if quoted {
            result.extend(std::iter::repeat_n(' ', c.len_utf8()));
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = false;
            }
            continue;
        }
        if c == '"' {
            quoted = true;
            result.push(' ');
        } else {
            result.push(c);
        }
    }
    if let Some(index) = result.find("//") {
        result.truncate(index);
    }
    result
}

impl InventoryState {
    /// Whether the saved plan is eligible for import under the current target and mode.
    pub fn scout_plan_matches_target_and_mode(&self) -> bool {
        self.scout_plan.as_ref().is_some_and(|plan| {
            // State validation checks the plan itself. Import also checks these current-state rules.
            self.validate_scout_environment(&plan.environment).is_ok()
                && plan.arguments.repository == self.scout_repository(&plan.environment)
                && (self.discovery_mode != DiscoveryMode::Quick || plan.max_seconds.is_some())
        })
    }
}

pub fn assess(state: &InventoryState, packs: &[Pack]) -> Result<InventoryStatus, Diagnostic> {
    assess_inner(state, packs, true)
}

pub fn verify_packs<'a>(
    state: &InventoryState,
    packs: &'a [Pack],
) -> Result<BTreeMap<&'a String, &'a Pack>, Diagnostic> {
    let target = state.target.as_ref();
    let mut verified_packs = BTreeMap::new();
    for pack in packs {
        pack.validate()?;
        if target.is_some_and(|t| t.environment != pack.environment) {
            return Err(fail(
                "Referenced pack belongs to another target environment.",
            ));
        }
        verified_packs.insert(&pack.content_digest, pack);
    }
    if state
        .packs
        .iter()
        .any(|r| r.pruned_at.is_none() && !verified_packs.contains_key(&r.content_digest))
    {
        return Err(fail(
            "A referenced pack is missing or its digest changed; import the new snapshot explicitly.",
        ));
    }
    Ok(verified_packs)
}

fn assess_inner(
    state: &InventoryState,
    packs: &[Pack],
    include_quiet_census: bool,
) -> Result<InventoryStatus, Diagnostic> {
    let (catalog_complete, parser_ids) = state.validate_inner(None)?;
    let verified_packs = verify_packs(state, packs)?;
    let indexed_packs = IndexedPacks::from_verified_map(state, &verified_packs);
    let active_pack = state
        .active_pack
        .as_ref()
        .and_then(|reference| verified_packs.get(&reference.content_digest).copied());
    assess_inner_indexed(
        state,
        &indexed_packs,
        active_pack,
        catalog_complete,
        &parser_ids,
        include_quiet_census,
        None,
    )
}

fn assess_inner_indexed(
    state: &InventoryState,
    indexed_packs: &IndexedPacks,
    active_pack: Option<&Pack>,
    catalog_complete: bool,
    parser_ids: &BTreeSet<String>,
    include_quiet_census: bool,
    known_evidence_digest: Option<&str>,
) -> Result<InventoryStatus, Diagnostic> {
    let target = state.target.as_ref();
    let bound_ids: std::collections::HashSet<&str> = state
        .sources
        .iter()
        .filter_map(|s| match &s.binding {
            Some(ParserBinding::Parser { parser_id, .. }) => Some(parser_id.as_str()),
            _ => None,
        })
        .collect();
    let excluded_ids: std::collections::HashSet<&str> = state
        .parser_exclusions
        .iter()
        .map(|e| e.parser_id.as_str())
        .collect();
    let mut unclassified = Vec::new();
    for id in parser_ids {
        if !bound_ids.contains(id.as_str()) && !excluded_ids.contains(id.as_str()) {
            unclassified.push(id.clone());
        }
    }
    let parser_lookup = batch_perf::ParserLookup::build(state);
    let zeros = state.latest_zeros();
    let quiet_steps = state.quiet_steps(&zeros, active_pack);
    let census = if include_quiet_census {
        let needed_repos: BTreeSet<&str> = state
            .sources
            .iter()
            .filter(|source| zeros.contains_key(source.id.as_str()))
            .filter_map(|source| source.selectors.repo.as_deref())
            .collect();
        QuietCensusIndex::build(state, &needed_repos)
    } else {
        QuietCensusIndex::default()
    };
    let mut sources = Vec::with_capacity(state.sources.len());
    for source in &state.sources {
        sources.push(assess_source(
            state,
            source,
            indexed_packs,
            &parser_lookup,
            include_quiet_census.then_some(&census),
            zeros.get(source.id.as_str()),
            quiet_steps.get(&source.id).map(String::as_str),
        ));
    }
    let reconciliation = if let Some(expected) = state.reconciled_evidence_sha256.as_deref() {
        let matches = match known_evidence_digest {
            Some(digest) => digest == expected,
            None => state
                .evidence_digest()
                .is_ok_and(|digest| digest == expected),
        };
        if matches {
            Progress::Done
        } else {
            Progress::Pending
        }
    } else {
        Progress::Pending
    };
    let scout = if state.scouting.is_empty() {
        Progress::Pending
    } else {
        Progress::Done
    };
    let parser_catalog = if catalog_complete {
        Progress::Done
    } else if state.parser_pages.is_empty() {
        Progress::Unknown
    } else {
        Progress::Pending
    };
    let expected_sources: Vec<_> = sources.iter().filter(|s| s.expected).collect();
    // A Quick source is done once it is measured. The map is done once it also describes it.
    let done = |s: &SourceStatus| s.status == Progress::Done && s.interpretation == Progress::Done;
    let scoped_complete = !expected_sources.is_empty()
        && expected_sources.iter().all(|s| done(s))
        && reconciliation == Progress::Done;
    let known_quiet_source_count = expected_sources
        .iter()
        .filter(|s| s.is_known_quiet())
        .count();
    let quick = state.discovery_mode == DiscoveryMode::Quick;
    let scoped_complete_except_quiet = known_quiet_source_count > 0
        && reconciliation == Progress::Done
        && expected_sources.iter().all(|s| {
            done(s)
                || s.measurement_excused
                    && (quick
                        || s.interpretation == Progress::Done
                            && matches!(s.parser, Progress::Done | Progress::NotApplicable))
        });
    let (_, full_census_qualifies) = full_census(state);
    let complete = state.discovery_mode == DiscoveryMode::Full
        && target.is_some_and(|t| t.scope == TargetScope::FullEnvironment)
        && state.active_pack.is_some()
        && scout == Progress::Done
        && state
            .scouting
            .iter()
            .any(|s| s.plan.arguments.repository == "search-all")
        && full_census_qualifies
        && catalog_complete
        && unclassified.is_empty()
        && sources.iter().all(|s| s.expected)
        && state
            .pending_inventory
            .iter()
            .filter_map(|w| state.open_pending_work_with_pack(w, active_pack))
            .all(|w| !w.new_source && w.source_types.is_empty())
        && (scoped_complete || scoped_complete_except_quiet)
        && reconciliation == Progress::Done;
    let pending_inventory: Vec<_> = state
        .pending_inventory
        .iter()
        .filter_map(|w| state.open_pending_work_with_pack(w, active_pack))
        .collect();
    let open_unverified_leads: Vec<_> = state
        .unverified_leads
        .iter()
        .filter(|lead| !state.field_hint_is_covered(active_pack, &lead.source, &lead.field))
        .cloned()
        .collect();
    let inventory_notification_count = pending_inventory
        .iter()
        .filter(|w| w.notified_revision < w.revision)
        .count();
    let open = |is_open: &dyn Fn(&SourceStatus) -> bool| {
        expected_sources.iter().filter(|s| is_open(s)).count()
    };
    let completion_detail = CompletionDetail {
        evidence_reviewed_at: state
            .reconciled_at
            .clone()
            .filter(|_| reconciliation == Progress::Done),
        reconciliation_meaning: "reconciliation done means a review of the current evidence fingerprint is recorded. It is not a completion claim; read full_map_complete, selected_scope_complete or quick_scope_complete for completion.".into(),
        expected_sources_open: OpenSourceCounts {
            interpretation_review: open(&|s| {
                s.interpretation != Progress::Done && !(quick && s.measurement_excused)
            }),
            parser_review_or_binding: open(&|s| {
                !matches!(s.parser, Progress::Done | Progress::NotApplicable)
            }),
            measurements: open(&|s| s.measurements != Progress::Done && !s.measurement_excused),
        },
        parser_catalog_captured: catalog_complete,
        scout_awaiting_capture: state.scout_awaiting_capture(),
        latest_census: state.scouting.last().map(|s| CensusSize {
            rows: s.rows,
            at_row_ceiling: s.rows >= 10_000,
        }),
        next_action: None,
    };
    let selected = target.is_some_and(|t| t.scope == TargetScope::SelectedSources);
    let mut field_coverage = InventoryFieldCoverage::from_sources(&sources, state.discovery_mode);
    if sources.iter().any(|source| source.measurement_excused) {
        field_coverage.residual_action = InventoryFieldCoverage::from_sources(
            &quiet::measurable(&sources),
            state.discovery_mode,
        )
        .residual_action;
    }
    let settled_failures = settled_failures(state, &sources);
    let mut status = InventoryStatus {
        schema_version: 1,
        blank_canvas: target.is_none()
            && state.scouting.is_empty()
            && state.parsers.is_empty()
            && state.packs.is_empty(),
        full_map_complete: complete && scoped_complete,
        selected_scope_complete: state.discovery_mode == DiscoveryMode::Full
            && target.is_some_and(|t| t.scope == TargetScope::SelectedSources)
            && scoped_complete,
        quick_scope_complete: state.discovery_mode == DiscoveryMode::Quick
            && target.is_some_and(|t| t.scope == TargetScope::SelectedSources)
            && scoped_complete,
        complete_except_known_quiet: scoped_complete_except_quiet && (complete || selected),
        known_quiet_source_count,
        discovery_mode: state.discovery_mode,
        quick_depth: state.quick_depth,
        unverified_lead_count: open_unverified_leads.len(),
        query_observation_count: state.query_observations.len(),
        captured_observation_count: state.captured_observations.len(),
        refresh_settings: state.refresh_settings.clone(),
        automatic_refresh_available: AUTOMATIC_REFRESH_AVAILABLE,
        refresh_reminder: None,
        capabilities: state
            .capability_runs
            .iter()
            .map(|run| run.status())
            .collect(),
        capability_blocked: state.capability_blocked(),
        refresh_attempts: state
            .refresh_attempts
            .iter()
            .map(|a| {
                let termination = a
                    .settlement
                    .as_ref()
                    .map(|snapshot| {
                        serde_json::from_slice::<RefreshSettlement>(&snapshot.bytes()?)
                            .map(|settlement| settlement.termination)
                            .map_err(|_| fail("Invalid saved refresh settlement."))
                    })
                    .transpose()?;
                Ok(RefreshStatus {
                    attempt_id: a.id.clone(),
                    session_id: a.session_id.clone(),
                    environment: a.environment.clone(),
                    arguments: a.arguments.clone(),
                    phase: a.phase,
                    automatic: a.automatic,
                    prepared_at: a.prepared_at.clone(),
                    dispatched_at: a.dispatched_at.clone(),
                    max_search_seconds: a.search_lifetime_seconds()?,
                    termination,
                    host_evidence_sha256: a.host_evidence.sha256.clone(),
                    settlement_sha256: a.settlement.as_ref().map(|s| s.sha256.clone()),
                    result_sha256: a.result.as_ref().map(|s| s.sha256.clone()),
                })
            })
            .collect::<Result<Vec<_>, Diagnostic>>()?,
        refresh_blocked: state.refresh_blocked(),
        inventory_notification_count,
        settings_attention: !pending_inventory.is_empty(),
        pending_inventory,
        unverified_leads: open_unverified_leads,
        query_observations: state.query_observations.clone(),
        captured_observations: state.captured_observations.clone(),
        message: if state.discovery_mode == DiscoveryMode::Quick {
            "Quick discovery covers only the selected sources, window and depth. Parser review and a full environment map remain separate work.".into()
        } else {
            COMPLETION_MESSAGE.into()
        },
        target: if target.is_some() {
            Progress::Done
        } else {
            Progress::Pending
        },
        environment: target.map(|t| t.environment.clone()),
        target_scope: target.map(|t| t.scope),
        context: target.map(|t| t.context.clone()),
        scouting: scout,
        parser_catalog,
        reconciliation,
        completion_detail: Some(completion_detail),
        parser_count: state.parsers.len(),
        parser_page_count: state.parser_pages.len()
            + state
                .parser_update_listing
                .as_ref()
                .map_or(0, |updates| updates.pages.len()),
        parsers: state
            .parsers
            .iter()
            .map(|p| ParserSummary {
                id: p.id.clone(),
                name: p.name.clone(),
                sha256: p.snapshot.sha256.clone(),
                retrieved_at: p.snapshot.retrieved_at.clone(),
                declared_fields: p.declarations.fields.clone(),
                fields_to_tag: p.declarations.fields_to_tag.clone(),
                array_fields: p.declarations.array_fields.clone(),
                review_lines: p.declarations.review_lines.clone(),
            })
            .collect(),
        scouting_evidence: state.scouting.iter().map(ScoutEvidence::summary).collect(),
        unclassified_parser_ids: unclassified,
        suspended_parser_reviews: state.suspended_parser_reviews.clone(),
        suspended_parser_exclusions: Some(
            state
                .suspended_parser_reviews
                .iter()
                .filter(|review| matches!(review, SuspendedParserReview::Exclusion { .. }))
                .count(),
        )
        .filter(|&count| count > 0),
        carried_parser_reviews: state.carried_parser_reviews.clone(),
        field_coverage,
        sources,
        discovery_runs: state.discovery_runs.clone(),
        parser_runs: state.parser_runs.clone(),
        failures: state.failures.clone(),
        next_actions: vec![],
        covered_queries_usable: true,
        active_pack: state.active_pack.clone(),
        default_inventory: None,
        retained_run_blocker: None,
        settled_failures,
    };
    if let Some(completion) = status.known_quiet_completion() {
        let mut text = completion;
        text[..1].make_ascii_uppercase();
        status.message = format!(
            "{text}. Name the exception when you report completion: known_quiet on each source holds the window, the run and the reason. Later evidence with events ends it."
        );
    }
    advise(state, &mut status, None);
    Ok(status)
}

/// Whether a failed run leaves nothing to do, also in its checkpoint.
pub fn failed_run_is_settled(status: &InventoryStatus, index: usize) -> bool {
    let retained = matches!(
        status.retained_run_blocker,
        Some(
            RetainedRun::Settle(blocking)
                | RetainedRun::Unreadable(blocking)
                | RetainedRun::ProducerMismatch(blocking)
                | RetainedRun::OwnerMismatch(blocking)
        ) if blocking == index
    );
    !retained && status.settled_failures.contains(&index)
}

/// The failed runs that leave nothing to do. For each source of such a run a later run or import
/// counted events and asked for at least as much, or the source is recorded as known quiet or no
/// longer selected.
fn settled_failures(state: &InventoryState, sources: &[SourceStatus]) -> BTreeSet<usize> {
    let runs = state.discovery_runs.iter().enumerate();
    runs.filter(|(_, run)| run.status == "failed")
        .filter(|(index, run)| {
            let mut ids = run.source_ids.iter();
            ids.all(|id| failure_is_settled_for(state, sources, *index, id))
        })
        .map(|(index, _)| index)
        .collect()
}

fn failure_is_settled_for(
    state: &InventoryState,
    sources: &[SourceStatus],
    index: usize,
    id: &String,
) -> bool {
    let run = &state.discovery_runs[index];
    let mut statuses = sources.iter().filter(|source| source.source_id == *id);
    let mut later = state.discovery_runs[index + 1..].iter();
    let mut imports = state.native_runs.iter().filter(|n| index < n.after_relay);
    statuses.any(|source| !source.expected || source.is_known_quiet())
        || later.any(|later| {
            later.status == "complete"
                && later.depth() >= run.depth()
                && later.with_events().any(|counted| counted == id)
        })
        || imports.any(|import| {
            import.sources.get(id).is_some_and(|counted| {
                counted.depth == discovery::DiscoveryDepth::Full || run.depth() == 0
            })
        })
}

/// The last failed run with a source that is neither settled nor asked for again in a run that
/// completed since.
fn unexplained_failure(state: &InventoryState, sources: &[SourceStatus]) -> Option<usize> {
    let runs = &state.discovery_runs;
    let asked_again = |index: usize, id: &String| {
        let mut later = runs[index + 1..].iter();
        later.any(|later| later.status == "complete" && later.source_ids.contains(id))
    };
    runs.iter().enumerate().rposition(|(index, run)| {
        run.status == "failed"
            && run.pruned_at.is_none()
            && run.source_ids.iter().any(|id| {
                !asked_again(index, id) && !failure_is_settled_for(state, sources, index, id)
            })
    })
}

/// The saved search-all censuses, oldest first, and whether any of them qualifies.
fn full_census(state: &InventoryState) -> (Vec<&ScoutEvidence>, bool) {
    let census: Vec<_> = state
        .scouting
        .iter()
        .filter(|s| s.plan.arguments.repository == "search-all")
        .collect();
    // The refresh freshness check decides whether a census is a complete, uncapped capture.
    let qualifies = census.iter().any(|s| {
        s.snapshot
            .bytes()
            .is_ok_and(|raw| refresh_rows(&raw, s.snapshot.extended_result_framing).is_ok())
    });
    (census, qualifies)
}

const REVIEW_TEXTS: &str = "purpose says in one sentence what writes the source and what it records. data_model names the field that tells its kinds of records apart and lists its values with their meaning, the most useful first and as many as fit in 240 characters, such as: event.code identifies 4624 (logon), 4625 (failed logon), 4688 (process start).";
const UNLISTED_SOURCE: &str = "Pending work names a source that this inventory does not list. If the source exists, add it to expected_sources with confirm-target. If it does not, for example because of a wrong spelling in a query, remove its entry with exclude-inventory-work. pending_inventory in the JSON status holds its id and revision.";

pub fn lost_pack_step(index: usize) -> String {
    lost_run_file_step("pack", index)
}

fn lost_run_file_step(file: &str, index: usize) -> String {
    format!(
        "The {file} of discovery run_index {index} is missing, unreadable or changed. Restore the original at the {file}_path shown in full status before another search. If it is lost, confirm the target in a separate inventory and import the last good pack."
    )
}

/// Status and reconcile settle blockers and guide initial scouting before asking for
/// the expected sources. Full review informs field selection. While a blocker is open
/// only blockers are listed, so no step prepares or runs another search. Steps are fixed text;
/// notes with recorded detail follow them.
pub fn advise(state: &InventoryState, status: &mut InventoryStatus, retained: Option<RetainedRun>) {
    let quick = state.discovery_mode == DiscoveryMode::Quick;
    let scope = state.target.as_ref().map(|t| t.scope);
    let selected_full = !quick && scope == Some(TargetScope::SelectedSources);
    // Source review and parser work are Full discovery steps.
    let full = if quick { "Full discovery: " } else { "" };
    // A complete selected scope leaves only optional work towards a full-environment map.
    let optional_map = selected_full && status.selected_scope_complete;
    let (census, census_qualifies) = full_census(state);
    let out_of_time = match retained {
        Some(RetainedRun::OutOfTime(index)) => Some(index),
        _ => None,
    };
    status.retained_run_blocker = retained.filter(|_| out_of_time.is_none());
    if out_of_time.is_some() {
        status.field_coverage.residual_action = field_coverage::global_residual_action(
            &quiet::measurable(&status.sources),
            state.discovery_mode,
            out_of_time,
        );
    }
    let detail = status
        .completion_detail
        .as_ref()
        .expect("assessed status carries its completion detail");
    let open = &detail.expected_sources_open;
    let selected_work_done = open.measurements == 0
        && open.interpretation_review == 0
        && open.parser_review_or_binding == 0;
    // Once the selected sources need only reconciliation, catalog and census work is optional.
    let map = if selected_full && (status.selected_scope_complete || selected_work_done) {
        "Full-environment map: "
    } else {
        full
    };
    let prepared = state
        .refresh_attempts
        .iter()
        .find(|a| a.phase == RefreshPhase::Prepared);
    let unresolved = state
        .refresh_attempts
        .iter()
        .any(|a| matches!(a.phase, RefreshPhase::Dispatched | RefreshPhase::Unresolved));

    let mut steps: Vec<String> = Vec::new();
    if quick && scope == Some(TargetScope::FullEnvironment) {
        steps.push("Quick discovery covers selected sources only. Use confirm-target with scope selected-sources before Quick discovery, or set-discovery-mode full to keep the full-environment target.".into());
    }
    if state.capability_blocked() {
        steps.push("A capability search has unresolved termination. Use submit-capability with exact settlement for that attempt before another inventory search.".into());
    }
    if unresolved {
        steps.push("Refresh search termination is unresolved. Use settle-refresh for the exact attempt with safe settlement before another search; full status says which termination to record.".into());
    }
    if prepared.is_some_and(|attempt| attempt.automatic) {
        steps.push("Automatic inventory refresh is unavailable. Safely settle the reserved legacy attempt as not-started with settle-refresh before preparing explicit manual refresh.".into());
    } else if prepared.is_some() {
        steps.push("A manual refresh is prepared and reserved. Dispatch it only from that exact verified session, or use settle-refresh with not-started after confirming it never ran.".into());
    }
    match retained {
        Some(RetainedRun::Settle(index)) => steps.push(format!("Discovery run_index {index} must be continued or paused before another search. Use discovery-step with run_index {index} (probe in the menu) for its saved answer, or pause-discovery with run_index {index} and settle any outstanding attempt.")),
        Some(RetainedRun::Unreadable(index)) => steps.push(format!("The checkpoint of discovery run_index {index} is missing or cannot be read, so the run cannot be continued or paused. Restore that file at the state_path shown in full status, then reconcile again.")),
        Some(RetainedRun::LostPack(index)) => steps.push(lost_pack_step(index)),
        Some(RetainedRun::LostReceipt(index)) => steps.push(lost_run_file_step("receipt", index)),
        Some(RetainedRun::ProducerMismatch(index)) => steps.push(format!("The checkpoint of discovery run_index {index} was written by a different CQLmatic release, so this executable cannot continue or pause it. Preserve the inventory and checkpoint files and settle the run with its producing release before another search.")),
        Some(RetainedRun::OwnerMismatch(index)) => steps.push(format!("The checkpoint of discovery run_index {index} belongs to a different inventory, so this inventory cannot continue, pause or settle it. Restore the inventory at its original path, or start a fresh inventory and import a supported pack.")),
        Some(RetainedRun::OutOfTime(_)) | None => {}
    }
    // A pending scout is only advised when nothing above blocks another search.
    if steps.is_empty() && detail.scout_awaiting_capture {
        steps.push(if !state.scout_plan_matches_target_and_mode() {
            format!(
                "{}Use prepare-scout for the confirmed target and current mode, with max_seconds in Quick.",
                if optional_map { "Full-environment map: " } else { "" }
            )
        } else if optional_map {
            "Full-environment map: Import any saved response with import-scout, or a completed native scout with import-native-scout. The selected scope is complete, so running this census is optional; run the exact plan once only with authorization for its view and window.".into()
        } else {
            "Import any saved response with import-scout, or a completed native scout with import-native-scout, first. Otherwise confirm whether the search already ran. If it did not, run the exact plan once with your search tool. That needs authorization for its view and window, and no proof of a time limit.".into()
        });
    }
    if steps.is_empty() && state.target.is_none() {
        steps.push(if !state.scouting.is_empty() {
            "Use confirm-target (confirm in the menu) to select saved sources. Use expected for known quiet or missing sources, including when the census returned no rows."
        } else if quick {
            "Confirm CID, cloud, view and UTC window, unless the request names them, and set a time limit. Use prepare-scout (scout in the menu) for that view, then import-scout before confirm-target. Relay only with authorization for that view and window."
        } else {
            "Choose Quick in Settings for a restricted view. Full scouting needs explicit search-all authorization even for a named view. Full mapping needs NGSIEM Parsers: READ or saved parser responses. Confirm CID, cloud, view and UTC window, unless the request names them, and set a time limit. Use prepare-scout (scout in the menu), then import-scout before confirm-target. With API credentials, use prepare-native-scout and import-native-scout instead."
        }.into());
    }
    let blocked = !steps.is_empty();
    if !blocked {
        // The advice to measure starts another run, which can fail for the same reason.
        if let Some(index) = unexplained_failure(state, &status.sources) {
            steps.push(format!("Discovery run_index {index} failed. Before another run, send next-probe for it: the reply names the reason and the next step."));
        }
        // A partial pack can already have a precise recovery step, including a warning
        // against repeating a capped listing. Keep that ahead of general review advice.
        let residual = status
            .field_coverage
            .residual_action
            .as_ref()
            .filter(|_| status.active_pack.is_some() && open.measurements > 0);
        steps.extend(residual.cloned());
        let measure_after_review = || {
            (open.measurements > 0 && residual.is_none()).then(|| {
                field_coverage::global_measurement_step(
                    &quiet::measurable(&status.sources),
                    open.measurements,
                    state.measures_values(),
                    out_of_time,
                )
            })
        };
        let review = format!(
            "{full}Expected sources still need interpretation review. Record each with review-source (review in the menu) before measuring fields. {REVIEW_TEXTS}"
        );
        let parser = format!(
            "{full}Use parser-not-applicable for a supported native source. For others, import any missing parser evidence and use bind-parser with the required line reviews."
        );
        let catalog = format!(
            "{map}Capture the native parser catalog. Choose Parser setup or run env inventory --setup-key for NGSIEM Parsers: READ. Use fetch-parsers-with-saved-key after approval, fetch-parsers for an existing key file, or import-parsers for saved pages and exact-ID definitions."
        );
        let unclassified = format!(
            "{map}Bind or explicitly exclude every unclassified parser snapshot; parser-name similarity is not evidence."
        );
        // Sources that an imported map or a census listed can wait. This one is only a name.
        let unlisted = status.pending_inventory.iter().any(|work| {
            work.new_source && !state.sources.iter().any(|source| source.id == work.id)
        });
        let unlisted = unlisted.then(|| UNLISTED_SOURCE.to_owned());
        // Broader work that the mode does not require comes later in the list.
        let reconcile = |steps: &mut Vec<String>| {
            if status.reconciliation != Progress::Done {
                steps.push(match (steps.is_empty(), quick) {
                    (true, true) => "Reconcile with reviewed_at to finish the Quick scope. It needs no parser review.",
                    (true, false) => "Reconcile with reviewed_at. No other step is left before it.",
                    (false, true) => "Then reconcile with reviewed_at. The Quick scope needs no parser review.",
                    (false, false) => "Reconcile after completing the applicable source measurements and parser reviews.",
                }.into());
            }
        };
        if quick || selected_full {
            // The confirmed mode and scope require these; reconcile follows them.
            if !quick && open.interpretation_review > 0 {
                steps.push(review.clone());
            }
            if !quick && open.parser_review_or_binding > 0 {
                steps.push(parser.clone());
            }
            steps.extend(measure_after_review());
            steps.extend(unlisted);
            if quick && open.interpretation_review > 0 {
                steps.push(format!(
                    "Describe each selected source that has no description, with review-source (review in the menu). The map lists the values of its tags, event.action, event.code and event.type[0]. If another field tells its kinds of records apart, count the values of that field with one authorized search. {REVIEW_TEXTS} A batch can hold the reviews and the reconcile."
                ));
            }
            reconcile(&mut steps);
            // Broader work that the confirmed mode and scope do not require.
            if !detail.parser_catalog_captured {
                steps.push(catalog);
            }
            if quick && open.parser_review_or_binding > 0 {
                steps.push(parser);
            }
            if !status.unclassified_parser_ids.is_empty() {
                steps.push(unclassified);
            }
        } else {
            if open.interpretation_review > 0 {
                steps.push(review);
            }
            if !census_qualifies {
                let reason = match census.last() {
                    None => {
                        "A full-environment map needs a search-all census, and none is saved. Use prepare-scout, relay the emitted census through the existing CrowdStrike MCP and import its entire response with import-scout."
                    }
                    Some(latest) if latest.rows >= 10_000 => {
                        "The latest saved search-all census reached the 10,000-row ceiling. Use prepare-scout over a shorter window and import its entire response with import-scout."
                    }
                    Some(_) => {
                        "The latest saved search-all census rows did not pass census validation. Use prepare-scout for a fresh capture, with `rerun: true` to repeat a saved window, and import its entire response with import-scout."
                    }
                };
                steps.push(format!(
                    "{reason} A completed native search-all census for the confirmed environment can instead be adopted with import-native-scout and proof_file. Use prepare-native-scout for a matching bounded request. full_map_complete stays false until a census qualifies."
                ));
            } else if status.sources.is_empty() {
                steps.push("A full-environment map needs at least one source. Use confirm-target with the expected sources (expected in the menu), or capture a non-empty search-all census with prepare-scout and import-scout; full_map_complete stays false until a source is measured.".into());
            }
            if !detail.parser_catalog_captured {
                steps.push(catalog);
            }
            if open.parser_review_or_binding > 0 {
                steps.push(parser);
            }
            if !status.unclassified_parser_ids.is_empty() {
                steps.push(unclassified);
            }
            if status.sources.iter().any(|s| !s.expected) {
                steps.push("Use confirm-target to confirm the known source selectors within the target scope before completing a full environment map.".into());
            }
            steps.extend(measure_after_review());
            steps.extend(unlisted);
            reconcile(&mut steps);
        }
    }

    let mut notes: Vec<String> = Vec::new();
    let waiting: Vec<_> = state
        .refresh_attempts
        .iter()
        .filter(|attempt| attempt.awaits_import())
        .map(|attempt| attempt.id.as_str())
        .collect();
    if !waiting.is_empty() {
        // Three IDs leave room in a brief; the others follow when these are imported.
        let listed = waiting[..waiting.len().min(3)].join(", ");
        let more = waiting.len().saturating_sub(3);
        let more = if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        notes.push(format!("{IMPORT_REFRESH} attempt_id: {listed}{more}."));
    }
    if !state.suspended_parser_reviews.is_empty() {
        notes.push(SUSPENDED_PARSER_REVIEWS.into());
    }
    if unresolved {
        notes.push("Lost responses, client waits without an answer, transport errors and unrecognized errors stay unresolved. Use timed-out for a hosted cutoff and not-started for a recognized start rejection. For a recognized poll failure from the hosted search tool, set search_started_at to the answer's arrival time and use lifetime-expired with recorded_at at least the retained provider lifetime later.".into());
    }
    if let Some(attempt) = prepared.filter(|a| !a.automatic) {
        notes.push(format!(
            "The prepared manual refresh belongs to recorded host session {:?}.",
            attempt.session_id
        ));
    }
    if !blocked && state.active_pack.is_some() && state.capability_runs.is_empty() {
        notes.push("Optional function checks are available after field-pack activation. Choose capabilities to review fixed synthetic cases and authorize a separate finite allowance; leaving this step unselected preserves the field map.".into());
    }
    if !blocked && selected_full && status.scouting != Progress::Done {
        notes.push(format!("{map}Prepare scouting and relay the emitted census through the existing CrowdStrike MCP; save the entire result."));
    }
    if scope == Some(TargetScope::SelectedSources) {
        notes.push("Selected-source coverage cannot establish a full environment map.".into());
    }
    if !blocked
        && open.measurements == 0
        && let Some(gap) =
            field_coverage::residual_coverage_note(&quiet::measurable(&status.sources))
    {
        notes.push(gap);
    }
    if !status.pending_inventory.is_empty() {
        notes.push("Settings *: review new source, source-type metadata or field work. Deferral preserves it; inventory or explicitly exclude the exact revision.".into());
    }
    if status
        .refresh_reminder
        .as_ref()
        .is_some_and(|reminder| reminder.due)
    {
        notes.push(
            if blocked {
                "Inventory refresh is due. Settle the blocking item above before running an explicit manual refresh, or choose Remind me in 30 days; acknowledgement does not complete refresh."
            } else {
                "Inventory refresh is due. Run explicit manual refresh or choose Remind me in 30 days; acknowledgement does not complete refresh."
            }
            .into(),
        );
    }
    if let Some(detail) = status.completion_detail.as_mut() {
        detail.next_action = steps.first().cloned();
    }
    steps.extend(notes);
    status.next_actions = steps;
}

pub fn assess_at(
    state: &InventoryState,
    packs: &[Pack],
    now: &str,
) -> Result<InventoryStatus, Diagnostic> {
    assess_at_options(state, packs, now, true)
}

pub fn assess_at_options(
    state: &InventoryState,
    packs: &[Pack],
    now: &str,
    include_quiet_census: bool,
) -> Result<InventoryStatus, Diagnostic> {
    let mut status = assess_inner(state, packs, include_quiet_census)?;
    finish_assess_at(state, &mut status, now)?;
    Ok(status)
}

/// Assesses an already-validated state using pre-indexed verified packs and cached parser
/// catalog proof, avoiding redundant pack validation and parser re-parsing inside a locked batch.
pub fn assess_at_verified(
    state: &InventoryState,
    indexed_packs: &IndexedPacks,
    validated: &mut ValidatedParsers<'_>,
    now: &str,
    include_quiet_census: bool,
    known_evidence_digest: Option<&str>,
) -> Result<InventoryStatus, Diagnostic> {
    assess_at_verified_with_active_pack(
        state,
        indexed_packs,
        None,
        validated,
        now,
        include_quiet_census,
        known_evidence_digest,
    )
}

pub fn assess_at_verified_with_active_pack(
    state: &InventoryState,
    indexed_packs: &IndexedPacks,
    active_pack: Option<&Pack>,
    validated: &mut ValidatedParsers<'_>,
    now: &str,
    include_quiet_census: bool,
    known_evidence_digest: Option<&str>,
) -> Result<InventoryStatus, Diagnostic> {
    let (catalog_complete, parser_ids) = if validated.matches(state) {
        (validated.catalog_complete, validated.catalog_ids.clone())
    } else {
        state.validate_inner(Some(validated))?
    };
    let mut status = assess_inner_indexed(
        state,
        indexed_packs,
        active_pack,
        catalog_complete,
        &parser_ids,
        include_quiet_census,
        known_evidence_digest,
    )?;
    finish_assess_at(state, &mut status, now)?;
    Ok(status)
}

fn finish_assess_at(
    state: &InventoryState,
    status: &mut InventoryStatus,
    now: &str,
) -> Result<(), Diagnostic> {
    status.refresh_reminder = state.refresh_reminder_status(now)?;
    if status
        .refresh_reminder
        .as_ref()
        .is_some_and(|reminder| reminder.due)
    {
        status.settings_attention = true;
        advise(state, status, None);
    }
    Ok(())
}

impl DiscoveryRun {
    fn is_open(&self) -> bool {
        !matches!(self.status.as_str(), "complete" | "failed" | "superseded")
    }

    pub fn lists_fields(&self) -> bool {
        self.mode == DiscoveryMode::Full || self.quick_depth == QuickDepth::SourcesAndFields
    }

    /// Earlier releases saved the field names of some runs only. Those of the others are just in
    /// the snapshot of the run.
    pub fn lacks_field_names(&self) -> bool {
        self.status == "complete" && self.lists_fields() && self.measured_fields.is_empty()
    }

    /// Save which sources the accepted volume answers found quiet, and which with events. In a
    /// complete run every other selected source had events.
    pub fn record_volumes(&mut self, quiet: Vec<String>, events: Vec<String>) {
        self.quiet_source_ids = quiet;
        self.events_source_ids = events;
        if self.status == "complete" {
            self.events_source_ids.clear();
        }
    }

    /// Selected sources that this run is known to have counted events for.
    fn with_events(&self) -> impl Iterator<Item = &String> {
        let complete = self.status == "complete";
        self.source_ids.iter().filter(move |id| {
            !self.quiet_source_ids.contains(id) && (complete || self.events_source_ids.contains(id))
        })
    }

    /// Whether an accepted answer of this run counted the events of the source, or their absence.
    fn has_counted(&self, source_id: &str) -> bool {
        let mut quiet = self.quiet_source_ids.iter();
        quiet.any(|id| id == source_id) || self.with_events().any(|id| id == source_id)
    }

    /// How much this run asked for: only a count, the fields that Quick needs, or everything.
    fn depth(&self) -> u8 {
        match (self.mode, self.quick_depth) {
            (DiscoveryMode::Full, _) => 2,
            (DiscoveryMode::Quick, QuickDepth::SourcesAndFields) => 1,
            (DiscoveryMode::Quick, QuickDepth::SourcesOnly) => 0,
        }
    }

    pub fn record_field_measurements(
        &mut self,
        report: &discovery::DiscoverReport,
    ) -> Result<(), Diagnostic> {
        if self.lists_fields() {
            for capture in &report.captures {
                if !matches!(capture.probe.kind.as_str(), "volume" | "volume-dataset") {
                    continue;
                }
                let scope = &capture.probe.source;
                let id = discovery::source_id(scope);
                if !self.source_ids.contains(&id) || self.quiet_source_ids.contains(&id) {
                    continue;
                }
                let fields = discovery::field_captures_with_policy(
                    &report.captures,
                    scope,
                    discovery::source_uses_tag_batch_policy(&report.captures, scope),
                )?;
                if !fields.is_empty() {
                    let answers = fields.values().map(|(index, ..)| &report.captures[*index]);
                    self.measured_at
                        .extend(answers.map(|capture| capture.retrieved_at.clone()));
                    self.measured_fields
                        .insert(id, fields.into_keys().collect());
                }
            }
        }
        Ok(())
    }
}

/// The last actual listing, independent of subsequent volume-only and population-only work.
pub(crate) struct ListingEvidence {
    /// A relayed run saves none. Its source in the map says whether the listing stopped early.
    pub complete: Option<bool>,
    pub end: time::OffsetDateTime,
    pub retrieved: time::OffsetDateTime,
}

impl InventoryState {
    pub(crate) fn latest_field_listing(&self, id: &str) -> Option<ListingEvidence> {
        let relay = self.discovery_runs.iter().enumerate().rev().find(|(_, r)| {
            r.status == "complete"
                && r.source_ids.iter().any(|s| s == id)
                && !r.quiet_source_ids.iter().any(|s| s == id)
                && (r.mode == DiscoveryMode::Full || r.quick_depth == QuickDepth::SourcesAndFields)
                && self
                    .packs
                    .iter()
                    .any(|p| p.discovery_run.as_ref() == Some(&r.state_path))
        });
        let latest = self
            .native_runs
            .iter()
            .filter(|r| relay.is_none_or(|(index, _)| index < r.after_relay))
            .filter_map(|r| r.sources.get(id))
            .filter(|c| c.listing.is_some())
            .max_by_key(|c| c.measurement_key());
        if let Some(c) = latest {
            let (end, _, retrieved) = c.measurement_key();
            let end = end?;
            return Some(ListingEvidence {
                complete: c.listing,
                end,
                retrieved: retrieved.unwrap_or(end),
            });
        }
        let (_, run) = relay?;
        let end = environment::parse_time(&run.end).ok()?;
        let snapshot = self
            .packs
            .iter()
            .find(|p| p.discovery_run.as_ref() == Some(&run.state_path))?;
        Some(ListingEvidence {
            complete: None,
            end,
            retrieved: environment::parse_time(&snapshot.imported_at).ok()?,
        })
    }
}

fn assess_source(
    state: &InventoryState,
    source: &InventorySource,
    packs: &IndexedPacks,
    parsers: &batch_perf::ParserLookup<'_>,
    census: Option<&QuietCensusIndex>,
    zero: Option<&Zero<'_>>,
    quiet_step: Option<&str>,
) -> SourceStatus {
    let mut fields = BTreeMap::<String, FieldStatus>::new();
    let mut record_kinds = Vec::new();
    let mut observed_source = false;
    let mut retained_restrictions = None;
    let mut parser_status = Progress::Pending;
    if let Some(binding) = &source.binding {
        match binding {
            ParserBinding::NotApplicable { .. } => {
                parser_status = Progress::NotApplicable;
            }
            ParserBinding::Parser {
                parser_id,
                parser_sha256,
                semantics,
                ..
            } => {
                if let Some(parser) = parsers.parser_version(parser_id, parser_sha256) {
                    parser_status = if parsers::binding_review_complete(parser, semantics) {
                        Progress::Done
                    } else {
                        Progress::Review
                    };
                    if parser_status == Progress::Done
                        && let Ok(surviving) = parsers::surviving_parser_outputs(parser)
                    {
                        for name in surviving {
                            let entry = field_entry(&mut fields, &name);
                            entry.declared = true;
                            entry
                                .evidence_dates
                                .push(parser.snapshot.retrieved_at.clone());
                        }
                    }
                }
            }
        }
    }
    // The active snapshot already includes prior batches. Historical snapshots must never
    // override its explicit zero or not-reobserved evidence.
    let prior_listing = state.latest_field_listing(&source.id);
    let mut pack_listing = FieldListingStatus::Unknown;
    let mut short_listing = false;
    let mut sampled_listing = None;
    let mut mapped = None;
    for indexed_pack in packs.ordered() {
        let Some(indexed_source) = indexed_pack.source(&source.selectors) else {
            continue;
        };
        let pack_source = &indexed_source.source;
        let pack = &indexed_source.pack;
        if let Some(selectors) = pack_source.selectors.as_ref() {
            let mut merged = environment::Selectors {
                repo: source.selectors.repo.clone(),
                type_: source.selectors.type_.clone(),
                sourcetype: retained_restrictions
                    .as_ref()
                    .and_then(|r: &SourceRestrictions| r.sourcetype.clone())
                    .or_else(|| selectors.sourcetype.clone()),
                event_family: retained_restrictions
                    .as_ref()
                    .and_then(|r: &SourceRestrictions| r.event_family.clone())
                    .or_else(|| selectors.event_family.clone()),
            };
            if merged.sourcetype.is_some() || merged.event_family.is_some() {
                retained_restrictions = Some(SourceRestrictions {
                    discovery_compatible: environment::discovery_compatible_restrictions(&merged),
                    sourcetype: merged.sourcetype.take(),
                    event_family: merged.event_family.take(),
                });
            }
        }
        observed_source = pack_source
            .evidence
            .as_ref()
            .is_some_and(|e| e.observed == Some(true))
            && !source_evidence_dates(pack, &pack_source.provenance_ids).is_empty();
        if let Some(relationship) = &pack_source.relationship {
            record_kinds.extend(relationship.record_kinds.clone());
        }
        pack_listing = field_coverage::apply_pack_source_fields(
            pack,
            pack_source,
            observed_source,
            prior_listing.as_ref(),
            &mut fields,
        );
        short_listing = discovery::has_short_listing(pack, &pack_source.provenance_ids);
        sampled_listing = indexed_source.sampled_listing.clone();
        mapped = Some(pack_source);
    }
    let indexed: Vec<_> = state
        .discovery_runs
        .iter()
        .enumerate()
        .filter(|(_, r)| r.source_ids.contains(&source.id))
        .collect();
    let runs: Vec<_> = indexed.iter().map(|(_, r)| *r).collect();
    // A run that only asked for presence decides whether the source is quiet (`zero`). The field
    // work stays as the last run that asked for fields left it.
    let field_run = indexed.iter().rev().copied().find(|(_, r)| {
        r.mode == DiscoveryMode::Full || r.quick_depth == QuickDepth::SourcesAndFields
    });
    let presence_since =
        field_run.is_some_and(|(index, _)| indexed.last().is_some_and(|(last, _)| *last > index));
    let measuring = if state.discovery_mode == DiscoveryMode::Full
        || state.quick_depth == QuickDepth::SourcesAndFields
    {
        field_run
    } else {
        indexed.last().copied()
    };
    let has_result = |r: &DiscoveryRun| {
        r.status == "complete"
            && !r.quiet_source_ids.contains(&source.id)
            && state
                .packs
                .iter()
                .any(|p| p.discovery_run.as_ref() == Some(&r.state_path))
    };
    let receipts: Vec<_> = state
        .native_runs
        .iter()
        .filter_map(|run| {
            let coverage = run.sources.get(&source.id)?;
            Some((run, coverage))
        })
        .collect();
    // A census changes source observations, not the depth of a completed field run.
    // Import order need not match the order of the measurement windows.
    // The latest run decides: a zero there leaves the source pending whatever came before.
    let current_native = receipts
        .iter()
        .filter(|(run, _)| {
            zero.is_none() && measuring.is_none_or(|(index, _)| index < run.after_relay)
        })
        .max_by_key(|(_, c)| {
            (
                c.depth == discovery::DiscoveryDepth::Full,
                c.measurement_key(),
            )
        });
    let native_measurement = current_native.map(|(run, coverage)| NativeMeasurementStatus {
        run_id: run.run_id.clone(),
        depth: coverage.depth,
        bounded_complete: true,
        listing_complete: prior_listing.as_ref().map(|e| {
            e.complete
                .unwrap_or(pack_listing != FieldListingStatus::Partial)
        }),
        end: coverage.end.clone(),
    });
    let quiet = zero.map(|zero| match census {
        Some(census) => quiet_detail(census, state, source, zero),
        None => quiet_placeholder(state, zero),
    });
    let known_quiet = state.known_quiet_status(&source.id);
    let measurement_excused = known_quiet.as_ref().is_some_and(|known| known.active)
        && zero.is_some_and(|zero| zero.finished)
        && !runs.iter().any(|run| run.is_open());
    // A Full run asks for everything that Quick discovery needs.
    let quick_run = state.discovery_mode == DiscoveryMode::Quick && measuring.is_some();
    let relay_measured = measuring
        .is_some_and(|(_, r)| has_result(r) && (r.mode == DiscoveryMode::Full || quick_run));
    for run in &runs {
        let quiet_run = run.quiet_source_ids.contains(&source.id);
        for name in &run.value_fields {
            let field = field_entry(&mut fields, name);
            field.values_requested = true;
            if field.values != Progress::Done {
                field.values = if run.status == "complete" && !quiet_run {
                    Progress::Done
                } else {
                    Progress::Pending
                };
            }
        }
    }
    let mut missing = Vec::new();
    for field in fields.values_mut() {
        field.evidence_dates.sort();
        field.evidence_dates.dedup();
        field.status = if field.observed {
            Progress::Done
        } else if field.declared {
            missing.push(field.field.clone());
            Progress::Review
        } else {
            Progress::Unknown
        };
    }
    let interpretation = if source.review.is_some() {
        Progress::Done
    } else {
        Progress::Review
    };
    let native_fields = native_measurement
        .as_ref()
        .is_some_and(|status| status.depth == discovery::DiscoveryDepth::Full);
    let quick = state.discovery_mode == DiscoveryMode::Quick
        && (quick_run && relay_measured
            || native_measurement.as_ref().is_some_and(|status| {
                state.quick_depth == QuickDepth::SourcesOnly
                    || native_fields && status.listing_complete.is_some()
            }));
    for (_, coverage) in &receipts {
        for name in &coverage.value_fields {
            let field = field_entry(&mut fields, name);
            field.values_requested = true;
            field.values = Progress::Done;
        }
    }
    let mut listing =
        field_coverage::resolve_field_listing(pack_listing, native_measurement.as_ref());
    // Inventory-owned Full discovery always includes a field listing. A later
    // census or population-only refresh can omit that listing without replacing it.
    let full_relay =
        relay_measured && measuring.is_some_and(|(_, r)| r.mode == DiscoveryMode::Full);
    let listed_before = presence_since && field_run.is_some_and(|(_, r)| has_result(r));
    if listing == FieldListingStatus::Unknown && (full_relay || listed_before) {
        listing = FieldListingStatus::Complete;
    }
    // An import can bring measurements that no run of this inventory made.
    if !quick && (native_measurement.is_some() || full_relay) {
        let proofs = field_coverage::run_proofs(&source.id, &runs, &receipts, packs);
        for field in fields.values_mut() {
            field.needs_measurement_proof =
                field.measured && !proofs.iter().any(|proof| proof.covers(field));
        }
    }
    // One run measures at most 4,000 fields of a source. That many finish it, and its other listed
    // names need no measurement.
    let enough = fields.values().filter(|f| f.measured).count() >= discovery::MAX_FIELDS_PER_SOURCE;
    let measured = zero.is_none()
        && (relay_measured
            || observed_source && (native_fields || quick && current_native.is_some()))
        && (quick
            || listing == FieldListingStatus::Complete
                && fields.values().all(|f| {
                    (f.measured || enough && f.listed_only)
                        && !f.needs_measurement_proof
                        && (!f.values_requested || f.values == Progress::Done)
                }));
    let attempted = zero.is_some() || !runs.is_empty() || !receipts.is_empty();
    let measurements = if measured {
        Progress::Done
    } else if !attempted {
        Progress::Unknown
    } else {
        Progress::Pending
    };
    let status = if measurements == Progress::Done
        && observed_source
        && (quick
            || interpretation == Progress::Done
                && matches!(parser_status, Progress::Done | Progress::NotApplicable))
    {
        Progress::Done
    } else if parser_status == Progress::Review || interpretation == Progress::Review {
        Progress::Review
    } else {
        Progress::Pending
    };
    let mut next_actions = Vec::new();
    if interpretation != Progress::Done {
        next_actions.push(if state.discovery_mode == DiscoveryMode::Quick {
            "Describe this source with review-source.".into()
        } else {
            "Review source purpose and data-model interpretation using explicit evidence.".into()
        });
    }
    if !matches!(parser_status, Progress::Done | Progress::NotApplicable) {
        next_actions.push(if state.discovery_mode == DiscoveryMode::Quick {
            "Full discovery: resolve the explicit parser binding and all pending parser semantics."
                .into()
        } else {
            "Resolve the explicit parser binding and all pending parser semantics.".into()
        });
    }
    if state.suspended_parser_reviews.iter().any(|held| {
        matches!(held, SuspendedParserReview::Binding { source_id, .. } if source_id == &source.id)
    }) {
        next_actions.push(SUSPENDED_SOURCE_BINDING.into());
    }
    // A listing of the sample window finishes the source like one of the whole window.
    let listing_window = sampled_listing.filter(|_| listing == FieldListingStatus::Complete);
    if listing_window.is_some() {
        listing = FieldListingStatus::Sampled;
    }
    let fields_vec: Vec<FieldStatus> = fields.into_values().collect();
    let field_coverage = field_coverage::summarize_source_coverage(
        &fields_vec,
        listing,
        listing_window,
        short_listing,
        state.discovery_mode,
        attempted,
    );
    next_actions.extend(quiet_step.map(str::to_owned));
    if measurement_excused {
        // The user recorded why this measurement is missing.
    } else if !source.expected && !measured && quiet_step.is_none() {
        next_actions.push(CONFIRM_SOURCE.into());
    } else if let Some(residual) = &field_coverage.residual_action {
        next_actions.push(residual.clone());
    } else if !measured
        && quiet_step.is_none()
        && state.measures_values()
        && let names = field_coverage::pending_values(&fields_vec)
        && !names.is_empty()
    {
        next_actions.push(field_coverage::pending_values_step(&names));
    } else if !measured && quiet_step.is_none() {
        next_actions.push("Complete a finite discovery run for this source; imported pack history alone is unknown.".into());
    }
    if !missing.is_empty() {
        next_actions.push(
            "Review declared fields without qualifying observations; quiet does not mean absent."
                .into(),
        );
    }
    SourceStatus {
        source_id: source.id.clone(),
        expected: source.expected,
        selectors: source.selectors.clone(),
        retained_restrictions,
        scouted_events: source.scouted_events,
        last_event: newest_event(mapped, source.last_event.as_ref()),
        review: source.review.clone(),
        binding: source.binding.clone(),
        status,
        interpretation,
        parser: parser_status,
        measurements,
        native_measurement,
        observation: if quiet.is_some() {
            Progress::Pending
        } else if observed_source {
            Progress::Done
        } else {
            Progress::Unknown
        },
        field_coverage,
        fields: fields_vec,
        record_kinds,
        unobserved_declared_fields: missing,
        next_actions,
        quiet,
        known_quiet,
        measurement_excused,
    }
}

/// The quiet sources of one run, each with its saved census detail.
pub fn run_quiet_sources(state: &InventoryState, run_index: usize) -> Vec<Value> {
    let Some(run) = state.discovery_runs.get(run_index) else {
        return vec![];
    };
    run_quiet_sources_for(state, run_index, &run.quiet_source_ids)
}

/// The quiet sources of one run for an explicit verified list of quiet source IDs.
pub fn run_quiet_sources_for(
    state: &InventoryState,
    run_index: usize,
    quiet_ids: &[String],
) -> Vec<Value> {
    let Some(run) = state.discovery_runs.get(run_index) else {
        return vec![];
    };
    let sources: Vec<&InventorySource> = quiet_ids
        .iter()
        .filter_map(|id| state.sources.iter().find(|source| &source.id == id))
        .collect();
    if sources.is_empty() {
        return vec![];
    }
    let needed_repos: BTreeSet<&str> = sources
        .iter()
        .filter_map(|source| source.selectors.repo.as_deref())
        .collect();
    let census = QuietCensusIndex::build(state, &needed_repos);
    sources
        .into_iter()
        .map(|source| {
            let mut entry = json!(quiet_detail(
                &census,
                state,
                source,
                &Zero::relay(run_index, run)
            ));
            entry["source_id"] = json!(source.id);
            entry["selectors"] = json!(source.selectors);
            entry
        })
        .collect()
}

fn quiet_placeholder(state: &InventoryState, zero: &Zero<'_>) -> QuietSource {
    QuietSource {
        run_index: zero.run_index,
        native_run_id: zero.native_run_id.map(str::to_owned),
        events: 0,
        start: zero.start.into(),
        end: zero.end.into(),
        view: state
            .target
            .as_ref()
            .map(|target| target.environment.view.clone())
            .unwrap_or_default(),
        census: String::new(),
        other_types: Vec::new(),
        omitted_types: 0,
        ceiling_capture: false,
        query: None,
        note: String::new(),
    }
}

fn quiet_detail(
    census: &QuietCensusIndex,
    state: &InventoryState,
    source: &InventorySource,
    zero: &Zero<'_>,
) -> QuietSource {
    let (census, other_types, omitted_types, ceiling_capture) = census.lookup(source);
    QuietSource {
        run_index: zero.run_index,
        native_run_id: zero.native_run_id.map(str::to_owned),
        events: 0,
        start: zero.start.into(),
        end: zero.end.into(),
        view: state
            .target
            .as_ref()
            .map(|target| target.environment.view.clone())
            .unwrap_or_default(),
        census,
        other_types,
        omitted_types,
        ceiling_capture,
        query: discovery::quiet_census_query(&source.selectors)
            .ok()
            .flatten(),
        note: QUIET_NOTE.into(),
    }
}

#[derive(Default)]
struct RepoCensus {
    ceiling: bool,
    latest: BTreeMap<
        String,
        (
            (time::OffsetDateTime, time::OffsetDateTime, String),
            CensusType,
        ),
    >,
}

/// Decodes each verified scout and imported refresh capture at most once across all quiet sources.
#[derive(Default)]
struct QuietCensusIndex {
    repos: BTreeMap<String, RepoCensus>,
}

impl QuietCensusIndex {
    fn build(state: &InventoryState, needed_repos: &BTreeSet<&str>) -> Self {
        let mut index = Self::default();
        if needed_repos.is_empty() {
            return index;
        }
        for (_, arguments, snapshot) in census_captures(state) {
            let Ok(result) = snapshot.normalized_result() else {
                continue;
            };
            let (Ok(start), Ok(end)) = (
                environment::parse_time(&arguments.start),
                environment::parse_time(&arguments.end),
            ) else {
                continue;
            };
            let mut per_repo = BTreeMap::<&str, BTreeMap<&str, u64>>::new();
            for row in &result.rows {
                let Some(repo) = row
                    .get("#repo")
                    .and_then(Value::as_str)
                    .filter(|repo| needed_repos.contains(repo))
                else {
                    continue;
                };
                let counts = per_repo.entry(repo).or_default();
                let Some(type_) = row
                    .get("#type")
                    .and_then(Value::as_str)
                    .filter(|type_| !type_.is_empty())
                else {
                    continue;
                };
                let events = census_events(row).unwrap_or(0);
                let count = counts.entry(type_).or_default();
                *count = count.saturating_add(events);
            }
            if per_repo.is_empty() {
                continue;
            }
            let ceiling = result.rows.len() >= 10_000;
            let key = (end, start, snapshot.sha256.clone());
            for (repo, counts) in per_repo {
                let entry = index.repos.entry(repo.into()).or_default();
                entry.ceiling |= ceiling;
                for (type_, events) in counts.into_iter().filter(|(_, events)| *events > 0) {
                    if entry
                        .latest
                        .get(type_)
                        .is_some_and(|(previous, _)| *previous >= key)
                    {
                        continue;
                    }
                    entry.latest.insert(
                        type_.into(),
                        (
                            key.clone(),
                            CensusType {
                                type_: type_.into(),
                                events,
                                view: arguments.repository.clone(),
                                start: arguments.start.clone(),
                                end: arguments.end.clone(),
                                retrieved_at: snapshot.retrieved_at.clone(),
                            },
                        ),
                    );
                }
            }
        }
        index
    }

    fn lookup(&self, source: &InventorySource) -> (String, Vec<CensusType>, usize, bool) {
        let Some(repo) = source.selectors.repo.as_deref() else {
            return (NO_REPOSITORY_CENSUS.into(), vec![], 0, false);
        };
        let Some(entry) = self.repos.get(repo) else {
            return (NO_CENSUS_CAPTURE.into(), vec![], 0, false);
        };
        let mut types: Vec<_> = entry
            .latest
            .values()
            .map(|(_, item)| item)
            .filter(|item| Some(item.type_.as_str()) != source.selectors.type_.as_deref())
            .cloned()
            .collect();
        types.sort_by(|a, b| b.events.cmp(&a.events).then_with(|| a.type_.cmp(&b.type_)));
        let omitted = types.len().saturating_sub(25);
        types.truncate(25);
        let census = if types.is_empty() {
            NO_OTHER_CENSUS_TYPE
        } else {
            OTHER_CENSUS_TYPES
        };
        (census.into(), types, omitted, entry.ceiling)
    }
}

fn source_evidence_dates(pack: &Pack, ids: &[String]) -> Vec<String> {
    pack.data
        .provenance
        .iter()
        .filter(|p| {
            ids.iter().any(|id| p["id"] == *id)
                && matches!(
                    p["source_type"].as_str(),
                    Some("ngsiem-api" | "mcp-observation")
                )
                && matches!(
                    p["coverage_status"].as_str(),
                    Some("complete" | "observed-only" | "reconciled")
                )
        })
        .filter_map(|p| p["retrieved_at"].as_str().map(str::to_owned))
        .collect()
}
fn field_entry<'a>(
    fields: &'a mut BTreeMap<String, FieldStatus>,
    name: &str,
) -> &'a mut FieldStatus {
    fields.entry(name.into()).or_insert_with(|| FieldStatus {
        field: name.into(),
        declared: false,
        observed: false,
        measured: false,
        needs_measurement_proof: false,
        listed_only: false,
        measured_zero: false,
        status: Progress::Unknown,
        values: Progress::NotApplicable,
        values_requested: false,
        values_saved: false,
        evidence_dates: vec![],
        not_reobserved: false,
        measurement: None,
    })
}
