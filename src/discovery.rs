//! Bounded application use case; pure query planning plus an injected search boundary.
mod owners;
use crate::{
    contracts::*,
    environment::{self, Pack, PackData, ParserContract, Selectors},
    language::{ast::quote, plan},
    network::{CANCELLED, JobPolicy, JobReceipt, SearchBackend, run_job_with_bounds},
    sha256_hex,
};
pub use owners::{ACCOUNT_NOTICE, EventOwners, account_advice};
pub(crate) use owners::{mask_owners, valid_owner};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

const RECORD_KIND_CANDIDATES: [&str; 5] = [
    "#type",
    "#event.module",
    "#event.kind",
    "event.kind",
    "#event_simpleName",
];
const STRATIFIED_KIND_CANDIDATES: [&str; 6] = [
    "#event_simpleName",
    "#type",
    "#event.kind",
    "event.kind",
    "#event.module",
    "#event.dataset",
];
/// Fields in which the parsing standards say with a few words what an event is. Their values are
/// listed for the checks. They are no kinds of records unless the request names them.
const LISTED_VALUE_FIELDS: [&str; 3] = ["event.action", "event.code", "event.type[0]"];
/// Tag namespaces every field run counts in its tag batch, before any tagged kind candidate.
const TAG_CANDIDATES: [&str; 9] = [
    "#event_simpleName",
    "#event.dataset",
    "#event.module",
    "#event.outcome",
    "#ecs.version",
    "#Cps.version",
    "#Vendor",
    "#type",
    "#event.kind",
];
/// The most fields that one run measures per source.
pub(crate) const MAX_FIELDS_PER_SOURCE: usize = 4000;
/// The number of fields a Quick run can select for population measurements.
pub(crate) const QUICK_POPULATION_LIMIT: usize = 20;
/// The most names that one field listing keeps. A listing is one search, whatever its size.
const MAX_LISTED_FIELDS: usize = 20_000;
/// The rows that a bounded listing of `bounded-discovery-v6` asked for. It kept one name less.
const SHORT_LISTING_ROWS: usize = MAX_FIELDS_PER_SOURCE + 1;
/// Provenance sampling method emitted when a bounded field listing (`fieldset() | head(20000)`) runs.
pub const PARTIAL_LISTING_METHOD: &str = "bounded-fieldset-head";
/// Provenance sampling budget emitted for a bounded field listing.
pub const PARTIAL_LISTING_BUDGET: &str = "20000-retained";
/// The same budget from 0.1.17 to 0.1.20. Listing such a source again can return more names.
const SHORT_LISTING_BUDGET: &str = "4000-retained/4001-sentinel";
/// Provenance sampling method emitted when targeted `population_fields` runs without a field listing.
pub const TARGETED_LISTING_OMITTED_METHOD: &str = "targeted-population-only";
/// Provenance sampling budget emitted when targeted `population_fields` omits a field listing.
pub const TARGETED_LISTING_OMITTED_BUDGET: &str = "listing-omitted";
/// Left-out names that a warning shows. It counts the others.
const SHOWN_NAMES: usize = 10;
const MAX_SOURCES: usize = 100;
pub const MAX_QUERIES: u32 = 1000;
const POPULATION_CHUNK: usize = 20;
const KIND_FACET_LIMIT: usize = 50;
const EVENT_NAME_LIMIT: usize = 500;
/// A value sample keeps at most this many values of one field.
const VALUE_FACET_LIMIT: usize = 25;
/// The most events that a field listing over the whole request window reads: every event of a
/// small source, or one rare kind of a larger one. A larger listing can outlast a search tool.
const WHOLE_LISTING_EVENTS: u64 = 50_000;
const RARE_KIND_LIMIT: usize = 10;
/// A value sample reads at most this many recent events of one source.
const SAMPLE_ROWS: u32 = 10;
/// A value sample projects at most this many measured data fields.
const SAMPLE_FIELDS: usize = 20;
/// Final name components that rank a field ahead of others for a value sample.
const SAMPLE_PRIORITY: [&str; 12] = [
    "destination",
    "source",
    "ip",
    "address",
    "user",
    "username",
    "name",
    "timestamp",
    "time",
    "url",
    "hostname",
    "path",
];
/// Event metadata a host may return beside a projection; unrequested, it is ignored.
pub(crate) const HOST_METADATA: [&str; 7] = [
    "@timestamp",
    "@timestamp.nanos",
    "@id",
    "@ingesttimestamp",
    "@timezone",
    "#repo",
    "#type",
];
pub const BUDGET_RANGE: &str = "Budgets are 1..1000 queries and 1..3600 seconds.";
/// Every selected source answered its volume search with zero events.
pub const ALL_QUIET_SOURCES: &str =
    "Every selected source had zero events in the measurement window; no pack was activated.";
/// A source with events listed no fields, even over the full window when that was eligible.
pub const EMPTY_FIELD_LISTING: &str = "A source with events in the measurement window returned an empty field listing; no pack was activated.";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ContractBinding {
    pub source: Scope,
    pub contract: ParserContract,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FieldSelection {
    pub source: Scope,
    pub fields: Vec<String>,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum DiscoveryDepth {
    #[default]
    Full,
    SourcesOnly,
}
impl DiscoveryDepth {
    fn is_full(&self) -> bool {
        *self == Self::Full
    }
}

/// Listing coverage recorded on a source's provenance in a pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListingCoverage {
    /// No partial or omitted listing signal is attached to the source.
    Complete,
    /// A field listing stopped at its limit, so the source can have more names.
    Partial,
    /// Targeted `population_fields` discovery ran without a field listing.
    Unknown,
}

/// Inspect a source's linked provenance records for bounded/partial or omitted field listing coverage.
pub fn source_listing_coverage(pack: &Pack, provenance_ids: &[String]) -> ListingCoverage {
    let mut unknown = false;
    for evidence in &pack.data.provenance {
        let Some(id) = evidence["id"].as_str() else {
            continue;
        };
        if !provenance_ids.iter().any(|candidate| candidate == id)
            || !matches!(
                evidence["source_type"].as_str(),
                Some("ngsiem-api" | "mcp-observation" | "console-export")
            )
        {
            continue;
        }
        let method = evidence["sampling"]["method"].as_str();
        if evidence["coverage_status"] == "partial" && method == Some(PARTIAL_LISTING_METHOD) {
            return ListingCoverage::Partial;
        }
        if evidence["coverage_status"] == "incomplete"
            && method == Some(TARGETED_LISTING_OMITTED_METHOD)
        {
            unknown = true;
        }
    }
    if unknown {
        ListingCoverage::Unknown
    } else {
        ListingCoverage::Complete
    }
}

/// The newest field listing of each source in a pack, by the source key in its provenance ID.
pub(crate) struct Listings<'a>(BTreeMap<&'a str, Listing<'a>>);

struct Listing<'a> {
    end: time::OffsetDateTime,
    retrieved: time::OffsetDateTime,
    id: &'a str,
    window: &'a str,
    span: time::Duration,
    /// The listing stopped at its limit.
    partial: bool,
    /// The event count of the same run: its provenance ID and the length of its window.
    counted: Option<(&'a str, time::Duration)>,
}

impl<'a> Listing<'a> {
    /// The provenance IDs of this listing and of the count of the same run.
    fn proofs(&self) -> impl Iterator<Item = &'a str> + use<'a> {
        let counted = self.counted.map(|(id, _)| id);
        [Some(self.id), counted].into_iter().flatten()
    }
}

impl<'a> Listings<'a> {
    pub(crate) fn of(provenance: &'a [Value]) -> Self {
        let mut newest = BTreeMap::<&str, Listing>::new();
        let mut counts = Vec::new();
        for proof in provenance {
            let id = proof["id"].as_str().unwrap_or_default();
            let ["prov", "api" | "mcp", _, source, kind, ..] =
                id.split(':').collect::<Vec<_>>()[..]
            else {
                continue;
            };
            let window = proof["observation_window"].as_str().unwrap_or_default();
            let retrieved = proof["retrieved_at"].as_str().unwrap_or_default();
            let (Some((start, end)), Ok(retrieved)) =
                (parsed_window(window), environment::parse_time(retrieved))
            else {
                continue;
            };
            let span = end - start;
            match (kind, proof["coverage_status"].as_str()) {
                ("volume" | "volume-dataset", _) => counts.push((source, end, retrieved, id, span)),
                (
                    "fieldset",
                    Some(status @ ("complete" | "observed-only" | "reconciled" | "partial")),
                ) if newest
                    .get(source)
                    .is_none_or(|l| (l.end, l.retrieved) <= (end, retrieved)) =>
                {
                    let listing = Listing {
                        end,
                        retrieved,
                        id,
                        window,
                        span,
                        partial: status == "partial",
                        counted: None,
                    };
                    newest.insert(source, listing);
                }
                _ => {}
            }
        }
        // A run counts a source before it lists its fields, in windows that end together.
        counts.sort_by_key(|(_, _, retrieved, ..)| *retrieved);
        for (source, end, retrieved, id, span) in counts {
            if let Some(listing) = newest.get_mut(source)
                && listing.end == end
                && retrieved <= listing.retrieved
            {
                listing.counted = Some((id, span));
            }
        }
        Self(newest)
    }

    fn newest(&self, source: &environment::LegacySource) -> Option<&Listing<'a>> {
        let canonical = source.selectors.as_ref().map(|selectors| {
            source_id(&Scope {
                repo: selectors.repo.clone(),
                type_: selectors.type_.clone(),
                event: None,
            })
        });
        [Some(source.id.as_str()), canonical.as_deref()]
            .into_iter()
            .flatten()
            .filter_map(|id| self.0.get(id.rsplit(':').next()?))
            .max_by_key(|listing| (listing.end, listing.retrieved))
    }

    /// The provenance IDs of a source's newest listing and of the count of the same run.
    pub(crate) fn proofs(&self, source: &environment::LegacySource) -> Vec<&'a str> {
        let listing = self.newest(source).into_iter();
        listing.flat_map(Listing::proofs).collect()
    }

    /// The same for all sources.
    pub(crate) fn all_proofs(&self) -> impl Iterator<Item = &'a str> {
        self.0.values().flat_map(Listing::proofs)
    }

    /// The window of a source's newest listing when its run counted the source over more time, and
    /// whether the listing also stopped at its limit. Such a listing can lack names of the source.
    pub(crate) fn short(&self, source: &environment::LegacySource) -> Option<(&'a str, bool)> {
        let listing = self.newest(source)?;
        let counted = listing.counted.map(|(_, span)| span).or_else(|| {
            let window = source.evidence.as_ref()?.observation_window.as_deref()?;
            parsed_window(window).map(|(start, end)| end - start)
        })?;
        (listing.span < counted).then_some((listing.window, listing.partial))
    }

    /// The window of a listing that is a sample in time and did not stop at its limit.
    pub(crate) fn sampled(&self, source: &environment::LegacySource) -> Option<&'a str> {
        let (window, partial) = self.short(source)?;
        (!partial).then_some(window)
    }
}

/// The listing windows that `Listings::sampled` gives, by the source's ID in the pack.
pub fn sampled_listings(pack: &Pack) -> BTreeMap<String, String> {
    let listings = Listings::of(&pack.data.provenance);
    let sources = pack.data.sources.iter();
    sources
        .filter_map(|source| environment::source(source).ok())
        .filter_map(|source| {
            let window = listings.sampled(&source)?.to_owned();
            Some((source.id, window))
        })
        .collect()
}

fn parsed_window(window: &str) -> Option<(time::OffsetDateTime, time::OffsetDateTime)> {
    let (start, end) = window.split_once('/')?;
    Some((
        environment::parse_time(start).ok()?,
        environment::parse_time(end).ok()?,
    ))
}

/// Whether a source's partial listing has the limit of 0.1.17 to 0.1.20.
pub(crate) fn has_short_listing(pack: &Pack, provenance_ids: &[String]) -> bool {
    pack.data.provenance.iter().any(|evidence| {
        evidence["coverage_status"] == "partial"
            && evidence["sampling"]["method"] == PARTIAL_LISTING_METHOD
            && evidence["sampling"]["budget"] == SHORT_LISTING_BUDGET
            && provenance_ids.iter().any(|id| evidence["id"] == **id)
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DiscoverRequest {
    pub schema_version: u32,
    pub environment: EnvironmentId,
    pub start: String,
    pub end: String,
    #[serde(default)]
    pub census: bool,
    /// Run only the explicitly authorized environment-wide source census.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scout_only: bool,
    /// The scout execution target, independent of the environment's default view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scout_repository: Option<String>,
    /// Let targeted `population_fields` run without a field listing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial_listing: bool,
    #[serde(default, skip_serializing_if = "DiscoveryDepth::is_full")]
    pub depth: DiscoveryDepth,
    /// Skip sources-only census updates that conflict with narrower retained selector restrictions.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skip_conflicts: bool,
    #[serde(default)]
    pub sources: Vec<Scope>,
    #[serde(default)]
    pub value_fields: Vec<String>,
    #[serde(default)]
    pub kind_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(range(min = 1, max = 4000)))]
    pub max_population_fields_per_source: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub population_fields: Vec<FieldSelection>,
    #[serde(default)]
    pub contracts: Vec<ContractBinding>,
    #[serde(default = "query_budget")]
    pub max_queries: u32,
    #[serde(default = "time_budget")]
    pub max_seconds: u64,
}
impl DiscoverRequest {
    pub fn repository(&self) -> &str {
        self.scout_repository
            .as_deref()
            .unwrap_or(&self.environment.view)
    }

    pub fn normalize_inputs(mut self) -> Result<Self, Diagnostic> {
        self.environment = environment::normalize_identity(self.environment)?;
        self.start = environment::normalize_request_time(&self.start)?;
        self.end = environment::normalize_request_time(&self.end)?;
        Ok(self)
    }
}
fn query_budget() -> u32 {
    200
}
fn time_budget() -> u64 {
    900
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Probe {
    pub kind: String,
    pub source: Scope,
    pub query: String,
    pub start: String,
    pub end: String,
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default)]
    pub field: Option<String>,
}
impl Probe {
    /// What the service gets. Probes that agree in it have the same answer.
    fn search(&self) -> [&str; 3] {
        [&self.query, &self.start, &self.end]
    }
}
pub fn probe_id(view: &str, p: &Probe) -> String {
    probe_id_for(view, &p.query, &p.start, &p.end)
}
#[cfg(test)]
thread_local! {
    /// How many probe IDs this test computed.
    pub(crate) static PROBE_IDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
pub fn probe_id_for(view: &str, query: &str, start: &str, end: &str) -> String {
    #[cfg(test)]
    PROBE_IDS.set(PROBE_IDS.get() + 1);
    let bytes = serde_json::to_vec(&(view, query, start, end)).expect("probe identity serializes");
    format!("p-{}", &sha256_hex(&bytes)[..16])
}
#[derive(Clone, Copy)]
pub enum Origin {
    Api,
    Mcp,
}
impl Origin {
    fn source_type(self) -> &'static str {
        match self {
            Self::Api => "ngsiem-api",
            Self::Mcp => "mcp-observation",
        }
    }
    fn canonical_source(self) -> &'static str {
        match self {
            Self::Api => "Falcon NG-SIEM search API",
            Self::Mcp => "CrowdStrike Falcon MCP falcon_search_ngsiem (agent-relayed)",
        }
    }
    fn id_prefix(self) -> &'static str {
        match self {
            Self::Api => "prov:api:",
            Self::Mcp => "prov:mcp:",
        }
    }
    fn coverage(self) -> &'static str {
        match self {
            Self::Api => "complete",
            Self::Mcp => "observed-only",
        }
    }
    fn notes(self) -> &'static str {
        match self {
            Self::Api => {
                "Bounded source measurements. Sampled fields/values do not establish an exhaustive deployment inventory or exact ranking."
            }
            Self::Mcp => {
                "Agent-relayed bounded source measurements; cqlmatic did not start or stop the job. The saved MCP result carries no completeness attestation. Sampled fields/values do not establish an exhaustive deployment inventory or exact ranking."
            }
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Capture {
    pub probe: Probe,
    pub retrieved_at: String,
    pub receipt: JobReceipt,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct DiscoverReport {
    pub schema_version: u32,
    pub environment: EnvironmentId,
    pub status: String,
    pub active_pack_updated: bool,
    pub captures: Vec<Capture>,
    pub diagnostics: Vec<Diagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_proof: Option<crate::mcp::NativeProof>,
}
fn fail(msg: &str) -> Diagnostic {
    Diagnostic::error("DISCOVERY_EVIDENCE", msg)
}
#[cfg(test)]
thread_local! {
    /// The time that a test sets the wall clock to.
    pub(crate) static WALL_CLOCK: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}
pub fn timestamp() -> String {
    #[cfg(test)]
    if let Some(time) = WALL_CLOCK.get() {
        return time.into();
    }
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .expect("UTC formats")
}
pub(crate) fn stamp(t: time::OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .expect("timestamp formats")
}
pub fn validate_window(start: &str, end: &str) -> Result<(), Diagnostic> {
    let start = environment::exact_time_key(start)?;
    let end = environment::exact_time_key(end)?;
    let limit = (
        start.0 + time::Duration::days(7).whole_seconds(),
        start.1,
        start.2,
    );
    if start >= end || end > limit {
        return Err(fail(
            "Use increasing absolute UTC windows of at most seven days.",
        ));
    }
    Ok(())
}

pub fn validate_request(r: &DiscoverRequest) -> Result<(), Diagnostic> {
    if r.schema_version != 1 {
        return Err(fail("Unsupported discovery request version."));
    }
    environment::validate_identity(&r.environment)?;
    validate_window(&r.start, &r.end)?;
    if r.max_queries == 0
        || r.max_queries > MAX_QUERIES
        || r.max_seconds == 0
        || r.max_seconds > 3600
    {
        return Err(fail(BUDGET_RANGE));
    }
    if r.scout_only {
        if !r.census
            || r.depth != DiscoveryDepth::SourcesOnly
            || !r.sources.is_empty()
            || r.scout_repository.as_deref() != Some("search-all")
            || r.max_queries != 1
            || r.max_seconds > 600
        {
            return Err(fail(
                "Native scout-only requests require census=true, sources-only depth, no selected sources, search-all, one query and 1..600 seconds.",
            ));
        }
    } else if r.scout_repository.is_some() {
        return Err(fail(
            "A separate scout repository is supported only by an explicit scout-only request.",
        ));
    }
    if r.max_population_fields_per_source
        .is_some_and(|limit| !(1..=MAX_FIELDS_PER_SOURCE).contains(&limit))
    {
        return Err(fail("Population field limits are 1..4000 per source."));
    }
    if r.depth == DiscoveryDepth::SourcesOnly
        && (!r.value_fields.is_empty()
            || !r.kind_fields.is_empty()
            || !r.population_fields.is_empty()
            || !r.contracts.is_empty()
            || r.max_population_fields_per_source.is_some()
            || r.partial_listing)
    {
        return Err(fail(
            "Sources-only discovery does not measure fields, values or parser declarations.",
        ));
    }
    if r.skip_conflicts && (!r.census || r.depth != DiscoveryDepth::SourcesOnly || r.scout_only) {
        return Err(fail(
            "Skip-conflicts mode requires census=true with sources-only depth and cannot be combined with scout_only.",
        ));
    }
    if r.sources.is_empty() && !r.census {
        return Err(fail("Explicitly select sources or set census=true."));
    }
    let mut seen = BTreeSet::new();
    for s in &r.sources {
        validate_scope(s)?;
        if !seen.insert((s.repo.clone(), s.type_.clone())) {
            return Err(fail("Duplicate source selectors."));
        }
    }
    let mut value_fields = BTreeSet::new();
    for f in &r.value_fields {
        plan::checked_field(f)?;
        if !value_fields.insert(f) {
            return Err(fail("Duplicate value field selectors."));
        }
    }
    for f in &r.kind_fields {
        plan::checked_field(f)?;
    }
    let mut selected_sources = BTreeSet::new();
    for selection in &r.population_fields {
        validate_scope(&selection.source)?;
        if !r.sources.contains(&selection.source) {
            return Err(fail(
                "Population fields require an explicitly selected source.",
            ));
        }
        if !selected_sources.insert((&selection.source.repo, &selection.source.type_)) {
            return Err(fail("Duplicate population field source selections."));
        }
        let limit = r
            .max_population_fields_per_source
            .unwrap_or(MAX_FIELDS_PER_SOURCE);
        if selection.fields.is_empty() || selection.fields.len() > limit {
            return Err(fail(
                "Population selections must contain 1..4000 fields and fit the configured source cap.",
            ));
        }
        let mut fields = BTreeSet::new();
        for field in &selection.fields {
            plan::checked_field(field)?;
            if !fields.insert(field) {
                return Err(fail("Duplicate population field selectors."));
            }
        }
    }
    for c in &r.contracts {
        validate_scope(&c.source)?;
        if !r.sources.contains(&c.source) {
            return Err(fail(
                "Parser contracts require an explicitly selected source.",
            ));
        }
    }
    validate_partial_mandatory_cap(r)?;
    Ok(())
}
/// The checks for a run that starts now. Saved runs of earlier releases can hold two contracts for
/// one source and stay readable.
pub fn validate_new_request(r: &DiscoverRequest) -> Result<(), Diagnostic> {
    validate_request(r)?;
    for (index, binding) in r.contracts.iter().enumerate() {
        if let Some(first) = r.contracts[..index]
            .iter()
            .find(|earlier| earlier.source == binding.source)
        {
            let source = [
                ("repo", &binding.source.repo),
                ("type", &binding.source.type_),
            ]
            .into_iter()
            .filter_map(|(tag, value)| Some(format!("#{tag}={:?}", value.as_ref()?)))
            .collect::<Vec<_>>()
            .join(" ");
            return Err(fail(&format!(
                "The request has two parser contracts for the source {source}: {:?} and {:?}. A source takes one contract. Remove one of them.",
                first.contract.parser, binding.contract.parser
            )));
        }
    }
    Ok(())
}
fn validate_scope(s: &Scope) -> Result<(), Diagnostic> {
    if (s.repo.is_none() && s.type_.is_none())
        || s.repo.as_ref().is_some_and(|value| value.trim().is_empty())
        || s.type_
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        || s.event.is_some()
    {
        return Err(fail(
            "Discovery sources require a repository or type selector, without an event selector.",
        ));
    }
    if let Some(r) = &s.repo {
        plan::checked_text(r)?;
    }
    if let Some(t) = &s.type_ {
        plan::checked_text(t)?;
    }
    Ok(())
}
// Discovery binds probe IDs to exact query text. Keep the original control escapes
// in text emitted by the renderer, where literal backslashes already occur in pairs.
fn probe_spelling(query: String) -> String {
    if !query.contains(r"\u00") {
        return query;
    }
    let mut out = String::with_capacity(query.len());
    let mut rest = query.as_str();
    while let Some((prefix, tail)) = rest.split_once('\\') {
        out.push_str(prefix);
        out.push('\\');
        if let Some(next) = tail.strip_prefix('\\') {
            out.push('\\');
            rest = next;
        } else if let Some(hex) = tail.strip_prefix("u00").and_then(|s| s.get(..2))
            && let Ok(code) = u8::from_str_radix(hex, 16)
            && code < 0x20
        {
            match code {
                0x08 => out.push('b'),
                0x09 => out.push('t'),
                0x0a => out.push('n'),
                0x0c => out.push('f'),
                0x0d => out.push('r'),
                _ => {
                    out.push_str("u00");
                    out.extend(hex.chars().map(|c| c.to_ascii_lowercase()));
                }
            }
            rest = &tail[5..];
        } else {
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

fn render_probe_plan(plan: &Plan) -> Result<String, Diagnostic> {
    Ok(probe_spelling(plan::lower(plan)?.render()))
}

fn quote_probe_text(text: &str) -> String {
    probe_spelling(quote(text))
}

fn scope(s: &Scope) -> Result<String, Diagnostic> {
    render_probe_plan(&Plan {
        source: s.clone(),
        filters: vec![],
        steps: vec![],
    })
}
/// The type of a source whose selector lowers `#type` to literal text equality, so that every
/// event the source holds has that type. A type lowered to an anchored regular expression keeps
/// its own facet.
fn literal_type(s: &Scope) -> Result<Option<&str>, Diagnostic> {
    let Some(value) = s.type_.as_deref() else {
        return Ok(None);
    };
    let lowered = scope(&Scope {
        type_: Some(value.into()),
        ..Scope::default()
    })?;
    Ok((lowered == format!("#type = {}", quote_probe_text(value))).then_some(value))
}
fn probe(
    r: &DiscoverRequest,
    s: &Scope,
    kind: &str,
    suffix: &str,
    sample: bool,
    fields: Vec<String>,
    field: Option<String>,
) -> Result<Probe, Diagnostic> {
    let query = if kind == "census" {
        checked_query(suffix.to_string())?
    } else {
        scoped_query(s, suffix)?
    };
    checked_probe(r, s, kind, query, sample, fields, field)
}
fn checked_probe(
    r: &DiscoverRequest,
    s: &Scope,
    kind: &str,
    query: String,
    sample: bool,
    fields: Vec<String>,
    field: Option<String>,
) -> Result<Probe, Diagnostic> {
    Ok(Probe {
        kind: kind.into(),
        source: s.clone(),
        query,
        start: window(r, sample)?.0,
        // New requests have UTC bounds. Retained checkpoints may use an older UTC spelling.
        end: r.end.clone(),
        fields,
        field,
    })
}
/// A data field whose values a projection reads unchanged: no tag, raw message, wildcard or
/// empty-index pattern.
fn sample_eligible(field: &str) -> bool {
    !field.starts_with('#')
        && field != "@rawstring"
        && !field.contains('*')
        && !field.contains("[]")
        && plan::checked_field(field).is_ok()
}
/// The measured fields a value sample projects, at most twenty: an explicit population list in
/// its own order, otherwise address, account, time, location and host names first, then other
/// lowercase names, other names and metadata, each by name.
fn sample_fields(r: &DiscoverRequest, s: &Scope, fields: &[String]) -> Vec<String> {
    let mut eligible = fields
        .iter()
        .filter(|field| sample_eligible(field))
        .cloned()
        .collect::<Vec<_>>();
    if field_selection(r, s).is_none() {
        eligible.sort_by_cached_key(|field| {
            let last = field
                .rsplit('.')
                .next()
                .unwrap_or(field)
                .to_ascii_lowercase();
            (
                field.starts_with('@') || field == "Cps.version",
                !SAMPLE_PRIORITY.contains(&last.as_str()),
                !matches!(field.as_bytes().first(), Some(b'a'..=b'z' | b'_')),
                field.clone(),
            )
        });
    }
    eligible.truncate(SAMPLE_FIELDS);
    eligible
}
/// The value samples of a measured source. Fields that occur only before the sample window take one
/// of their own over the request window, from events that have one of them.
fn value_sample_probes(
    r: &DiscoverRequest,
    s: &Scope,
    measured: &SourceMeasurements,
    full_window: bool,
) -> Result<Vec<Probe>, Diagnostic> {
    let earlier = |field: &&String| measured.earlier_fields.contains(*field);
    let recent = |field: &&String| !measured.full_fields.contains(*field);
    let fields = measured.fields.iter();
    let mut probes = Vec::new();
    if !measured.earlier_fields.is_empty() {
        let recent = Vec::from_iter(fields.clone().filter(recent).cloned());
        probes.extend(value_sample_probe(r, s, &recent, false, false)?);
        let earlier = Vec::from_iter(fields.filter(earlier).cloned());
        probes.extend(value_sample_probe(r, s, &earlier, true, true)?);
    }
    if probes.is_empty() {
        probes.extend(value_sample_probe(
            r,
            s,
            &measured.fields,
            full_window,
            false,
        )?);
    }
    Ok(probes)
}
/// One search for at most ten recent events of a measured source, projected onto its
/// prioritized eligible fields. A source without an eligible field takes none. With `present`
/// each event has at least one of the fields.
fn value_sample_probe(
    r: &DiscoverRequest,
    s: &Scope,
    fields: &[String],
    full_window: bool,
    present: bool,
) -> Result<Option<Probe>, Diagnostic> {
    let mut projected = sample_fields(r, s, fields);
    while !projected.is_empty() {
        let has = |field: &String| Predicate::Exists {
            field: field.clone(),
            present: true,
        };
        let any = present.then(|| Predicate::Any {
            items: projected.iter().map(has).collect(),
        });
        let query = render_probe_plan(&Plan {
            source: s.clone(),
            filters: Vec::from_iter(any),
            steps: vec![
                Stage::Head { limit: SAMPLE_ROWS },
                Stage::Select {
                    fields: projected.clone(),
                },
            ],
        })?;
        // Very long names can overflow the query length limit; drop names from the tail.
        if query.encode_utf16().count() > MAX_QUERY_UTF16 && projected.len() > 1 {
            projected.pop();
            continue;
        }
        let query = checked_query(query)?;
        return checked_probe(r, s, "value-sample", query, !full_window, projected, None).map(Some);
    }
    Ok(None)
}
/// Validate a value sample answer: at most ten event objects holding projected fields, host
/// metadata and selector tags that match the probe's source.
fn sample_rows(probe: &Probe, rows: &[Value]) -> Result<(), Diagnostic> {
    let distinct = probe.fields.iter().collect::<BTreeSet<_>>();
    if probe.field.is_some()
        || probe.fields.is_empty()
        || probe.fields.len() > SAMPLE_FIELDS
        || distinct.len() != probe.fields.len()
        || !probe.fields.iter().all(|field| sample_eligible(field))
    {
        return Err(fail(
            "Value sample requires 1..20 distinct eligible projected fields.",
        ));
    }
    if rows.len() > SAMPLE_ROWS as usize {
        return Err(fail("Value sample exceeded its ten-row limit."));
    }
    for row in rows {
        let row = row
            .as_object()
            .ok_or_else(|| fail("Value sample rows must be event objects."))?;
        for (key, value) in row {
            if distinct.contains(key) {
                continue;
            }
            let selector = match key.as_str() {
                "#repo" => probe.source.repo.as_ref(),
                "#type" => probe.source.type_.as_ref(),
                _ => None,
            };
            if !HOST_METADATA.contains(&key.as_str()) {
                return Err(fail(
                    "Value sample row contains a field outside its projection.",
                ));
            }
            if selector.is_some_and(|expected| value.as_str() != Some(expected)) {
                return Err(fail(
                    "Value sample row selectors differ from the measured source.",
                ));
            }
        }
    }
    Ok(())
}
/// The structural hints of each projected field in a validated value sample.
fn sample_shapes(probe: &Probe, rows: &[Value], shapes: &mut BTreeMap<String, Vec<String>>) {
    for row in rows {
        for field in &probe.fields {
            if let Some(tag) = row.get(field).and_then(crate::value_shapes::classify) {
                crate::value_shapes::insert(shapes.entry(field.clone()).or_default(), tag);
            }
        }
    }
}
/// The concrete instants of the sample window (the final 15 minutes of the request window) or of
/// the full request window. They are equal when the request window is 15 minutes or shorter.
fn window(r: &DiscoverRequest, sample: bool) -> Result<Window, Diagnostic> {
    let start = environment::parse_time(&r.start)?;
    let end = environment::parse_time(&r.end)?;
    Ok((
        stamp(if sample {
            start.max(end - time::Duration::minutes(15))
        } else {
            start
        }),
        r.end.clone(),
    ))
}
/// The platform refuses unprintable characters in the text of a query and accepts `\uXXXX`, also
/// in a regular expression. It takes characters above U+FFFF and the variation selectors of
/// emoji as they are, and searches of saved runs hold them that way.
fn escape_unprintable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        // `escape_debug` also escapes a combining mark, but only at the start of a text.
        let printable = matches!(c, ' '..='~')
            || matches!(c, '\u{fe00}'..='\u{fe0f}' | '\u{10000}'..)
            || !c.is_control() && format!("a{c}").escape_debug().eq(['a', c]);
        if printable {
            out.push(c);
        } else {
            out.push_str(&format!("\\u{:04X}", c as u32));
        }
    }
    out
}
/// A field name as a query can use it: in quotes, with escapes. A very long one is cut.
fn shown_name(name: &str) -> String {
    let start: String = name.chars().take(80).collect();
    let cut = if start.len() < name.len() { "..." } else { "" };
    let quoted = start.replace('\\', r"\\").replace('"', r#"\""#);
    format!("\"{}{cut}\"", escape_unprintable(&quoted))
}
fn checked_query(query: String) -> Result<String, Diagnostic> {
    let query = escape_unprintable(&query);
    let parsed = crate::language::parser::parse(&query).map_err(|e| e.diagnostic)?;
    let checked = crate::language::validate::validate(&parsed, &query);
    if checked.status != Acceptance::Accepted {
        return Err(fail(
            "An internal discovery query did not pass the bundled language profile.",
        ));
    }
    Ok(query)
}
fn scoped_query(s: &Scope, suffix: &str) -> Result<String, Diagnostic> {
    checked_query(format!("{} | {suffix}", scope(s)?))
}
/// Output column name for facet counts. Uses `_count` when grouping by a field literally named
/// `events` so the count alias does not collide with the grouped field.
fn facet_count_field(field: &str) -> &'static str {
    if field == "events" {
        "_count"
    } else {
        "events"
    }
}
fn facet_suffix(field: &str, limit: usize) -> String {
    let count = facet_count_field(field);
    format!(
        "groupBy([{}], function=count(as={count}), limit=max) | sort({count}, order=desc, limit={limit})",
        quote_probe_text(field)
    )
}
/// The query an agent may run itself to see which types in a quiet source's repository have
/// events: the repository selector alone, grouped by type. Discovery reserves nothing for it and
/// never reads its answer. A source without both a repository and a type has none: the same
/// repository alone would repeat the measured zero, and a type alone names no repository.
pub fn quiet_census_query(s: &Scope) -> Result<Option<String>, Diagnostic> {
    if s.repo.is_none() || s.type_.is_none() {
        return Ok(None);
    }
    let repository = Scope {
        repo: s.repo.clone(),
        type_: None,
        event: None,
    };
    scoped_query(&repository, &facet_suffix("#type", 25)).map(Some)
}
/// Refuse more selected sources than one discovery run measures.
pub fn check_source_count(r: &DiscoverRequest) -> Result<(), Diagnostic> {
    if r.sources.len() > MAX_SOURCES {
        return Err(fail(
            "More than 100 sources require an explicitly narrowed discovery run.",
        ));
    }
    Ok(())
}
/// Refuses a new run that asks for a field no map can hold. Saved runs of earlier releases may
/// name one and stay readable.
pub fn refuse_unusable_names(r: &DiscoverRequest) -> Result<(), Diagnostic> {
    let declared = r.contracts.iter().map(|c| &c.contract.declared_fields);
    for name in r
        .population_fields
        .iter()
        .map(|selection| &selection.fields)
        .chain([&r.value_fields, &r.kind_fields])
        .chain(declared)
        .flatten()
    {
        if let Some(problem) = environment::field_name_problem(name) {
            return Err(fail(&format!(
                "The request names the field {} ({problem}), and a map cannot hold it. Leave it out of the request.",
                shown_name(name)
            )));
        }
    }
    Ok(())
}
/// Admission of a new run against one reading of the clock: the window has ended, the pack it
/// would extend was not created later than now, and the query limit covers every selected source
/// completing live. Activation still requires a candidate created after its predecessor.
pub fn admit(
    r: &DiscoverRequest,
    predecessor_created_at: Option<&str>,
    now: &str,
) -> Result<(), Diagnostic> {
    let clock = environment::parse_time(now)?;
    if environment::parse_time(&r.end)? > clock {
        return Err(fail(&format!(
            "The discovery window ends at {}, after the current time {now}. Choose an end at or before the current time.",
            r.end
        )));
    }
    if let Some(created_at) = predecessor_created_at
        && environment::parse_time(created_at)? > clock
    {
        return Err(fail(&format!(
            "The active pack was created at {created_at}, after the current time {now}, so no new discovery pack can follow it yet. Prepare discovery after that time."
        )));
    }
    refuse_unusable_names(r)?;
    validate_partial_mandatory_cap(r)?;
    if let Some(expected) = try_expected_searches(r)? {
        if expected.minimum_all_live > MAX_QUERIES {
            return Err(fail(&format!(
                "The {} searches needed when every selected source has events exceed the {MAX_QUERIES}-query ceiling. Select fewer sources or population fields.",
                expected.minimum_all_live
            )));
        }
        if r.max_queries < expected.minimum_all_live {
            return Err(fail(&format!(
                "The query limit {} is below the {} searches needed when every selected source has events. Set max_queries to at least {}.",
                r.max_queries, expected.minimum_all_live, expected.minimum_all_live
            )));
        }
    }
    Ok(())
}
pub fn initial_plan(r: &DiscoverRequest) -> Result<Value, Diagnostic> {
    validate_request(r)?;
    let normalized = r.clone().normalize_inputs()?;
    let r = &normalized;
    check_source_count(r)?;
    // The census answers first, then every source's volume, matching execution.
    let probes = if r.census {
        vec![census_probe(r, Graph::Current)?]
    } else {
        r.sources
            .iter()
            .map(|s| volume_probe(r, s))
            .collect::<Result<Vec<_>, _>>()?
    };
    let all_targeted = r.partial_listing
        && !r.census
        && !r.sources.is_empty()
        && r.sources.iter().all(|s| field_selection(r, s).is_some());
    let listings = if all_targeted {
        "field listing omitted for targeted population_fields sources; listing coverage is reported as unknown"
    } else if r.partial_listing {
        "fieldset (at most 20000 names) for every source without targeted population_fields, after every source's combined volume and dataset search: over the full window for a source with at most 50000 events, otherwise over the sample window"
    } else {
        "fieldset (at most 20000 names) for every source with events, after every source's combined volume and dataset search: over the full window for a source with at most 50000 events, otherwise over the sample window"
    };
    let mut result = json!({"schema_version":1,"environment":r.environment,"initial_probes":probes,"deferred_stages":[],"max_queries":r.max_queries,"max_seconds":r.max_seconds,"is_live":false,"executes_searches":false});
    if r.scout_only {
        result["scout_only"] = json!(true);
        result["repository"] = json!(r.repository());
        result["depth"] = json!(r.depth);
        result["searches"] = json!({"expected_low":1,"minimum_all_live":1,"expected_high":1,"limit":1,"below_expected_high":false});
        return Ok(result);
    }
    if r.partial_listing {
        result["partial_listing"] = json!(true);
    }
    if r.depth == DiscoveryDepth::SourcesOnly {
        result["depth"] = json!(r.depth);
        result["deferred_stages"] =
            json!(["source volume checks for sources found by explicit census"]);
    }
    if r.skip_conflicts {
        result["skip_conflicts"] = json!(true);
    }
    if let Some(limit) = r.max_population_fields_per_source {
        result["max_population_fields_per_source"] = json!(limit);
    }
    if r.depth.is_full() {
        let rare_stage = if all_targeted {
            "rare-kind fieldsets skipped when targeted population_fields omit the field listing"
        } else {
            "up to ten rare-kind fieldsets over the full request window (including events without the chosen discriminator), when the field listing covered only the shorter sample window"
        };
        result["deferred_stages"] = json!([
            "base measurements for sources found by explicit census",
            listings,
            TAG_STAGE,
            "record-kind facets over the full request window",
            rare_stage,
            if r.max_population_fields_per_source.is_some() {
                "capped population fields: requested, newly discovered, then sampled"
            } else {
                "population chunks of at most 20 fields from the field listings, reusing tag batch counts over the same window"
            },
            VALUE_SAMPLE_STAGE,
            VALUE_STAGE
        ]);
    }
    if !r.population_fields.is_empty() {
        result["population_fields"] = json!(r.population_fields);
        result["deferred_stages"][5] = json!(if r.partial_listing {
            "source-bound explicit population batches over the full request window without a field listing"
        } else {
            "source-bound explicit population batches; sampled fields use the sample window and unsampled fields use the full request window"
        });
    }
    if r.census && !r.sources.is_empty() {
        result["deferred_stages"]
            .as_array_mut()
            .expect("stages are an array")
            .insert(
                0,
                json!("volume checks for requested sources after the census"),
            );
    }
    if let Some(expected) = try_expected_searches(r)? {
        // The query limit always applies; below the high figure a run can exhaust it.
        result["searches"] = json!({"expected_low":expected.low,"minimum_all_live":expected.minimum_all_live,"expected_high":expected.high,"limit":r.max_queries,"below_expected_high":r.max_queries < expected.high});
    }
    if r.depth.is_full() && !all_targeted {
        result["deferred_stages"]
            .as_array_mut()
            .expect("stages are an array")
            .push(json!("one source-bound full-window fieldset fallback when a source with more than 50000 events has an empty recent sample; affected population, tag and value probes use that full window"));
    }
    Ok(result)
}
const TAG_STAGE: &str = "tag batches of at most 20 tag namespace counts over the sample window, or the full window when the fieldset covers it";
const VALUE_STAGE: &str = "bounded value samples requested by value_fields; a field with complete kind evidence takes no search";
const VALUE_SAMPLE_STAGE: &str = "value-shape samples of up to 10 events, projected onto up to 20 measured fields: one per source with an eligible measured data field, over the sample window or the full window when the fieldset covers it, and one over the full window for fields that only a full-window search found; only structural hints are kept";
fn census_probe(r: &DiscoverRequest, graph: Graph) -> Result<Probe, Diagnostic> {
    let census = match graph {
        Graph::Current => crate::inventory::SCOUT_QUERY,
        _ => crate::inventory::COUNT_SCOUT_QUERY,
    };
    probe(r, &Scope::default(), "census", census, false, vec![], None)
}
fn census_scope(row: &Value) -> Scope {
    let tag = |name: &str| {
        let value = row.get(name).and_then(Value::as_str);
        value.filter(|s| !s.is_empty()).map(str::to_owned)
    };
    Scope {
        repo: tag("#repo"),
        type_: tag("#type"),
        event: None,
    }
}
/// The time in the `last_event` column of a census row, in milliseconds since 1970. A time outside
/// the window of the census is not one of its events.
pub(crate) fn last_event(column: &Value, start: &str, end: &str) -> Option<String> {
    let seconds = match column {
        Value::String(text) => text.trim().parse::<f64>().ok()?,
        number => number.as_f64()?,
    } / 1000.0;
    let bound = |time| {
        let time = environment::parse_time(time).ok()?;
        Some(time.unix_timestamp_nanos() as f64 / 1e9)
    };
    if !(bound(start)?..=bound(end)?).contains(&seconds) {
        return None;
    }
    let time = time::OffsetDateTime::from_unix_timestamp(seconds as i64).ok()?;
    Some(stamp(time))
}
fn census_sources(rows: &[Value], sources: &mut Vec<Scope>) -> Result<(), Diagnostic> {
    for row in rows {
        let s = census_scope(row);
        validate_scope(&s)?;
        if !sources.contains(&s) {
            sources.push(s);
        }
    }
    Ok(())
}
/// Stop after the census if the run can never measure all its sources. `lost` is the number of
/// searches that were counted and gave no answer.
pub(crate) fn check_census(
    r: &DiscoverRequest,
    answers: &BTreeMap<String, Vec<Value>>,
    lost: usize,
) -> Result<(), Diagnostic> {
    let answer = |p: &Probe| answers.get(&probe_id(r.repository(), p));
    let (mut found, mut sources) = (Vec::new(), r.sources.clone());
    if r.census
        && let Some(rows) = answer(&census_probe(r, Graph::Current)?)
    {
        census_sources(rows, &mut found)?;
        census_sources(rows, &mut sources)?;
    }
    if found.is_empty() {
        return Ok(());
    }
    let (mut least, mut most) = (1, 1);
    for s in &sources {
        let (low, high) = live_source_searches(r, s, Graph::Current)?;
        let p = volume_probe(r, s)?;
        // Before its first search, only the census knows that a source has events.
        let live = match answer(&p) {
            Some(rows) => base_measurement(&p.kind, rows)?.0 > 0,
            None => found.contains(s),
        };
        least += if live { low } else { 1 };
        most += high;
    }
    let limit = r.max_queries as usize;
    if least + lost <= limit {
        return Ok(());
    }
    let needed = if least < most {
        format!("at least {least} searches, and more if sources have many fields")
    } else {
        format!("{least} searches")
    };
    let without = match lost {
        0 => String::new(),
        1 => " and 1 search gave no answer".into(),
        _ => format!(" and {lost} searches gave no answer"),
    };
    let way_on = if least > MAX_QUERIES as usize {
        format!(
            "One run sends at most {MAX_QUERIES}. Start new runs that set `census` to false and name fewer sources in `sources`."
        )
    } else if least > limit {
        "Start a new run with a larger max_queries, or set `census` to false and name fewer sources in `sources`.".into()
    } else {
        "Start a new run. With a larger max_queries, it can also repeat searches that give no answer.".into()
    };
    Err(fail(&format!(
        "The census is done, and this run has {} sources to measure. The whole run takes {needed}, but max_queries is {limit}{without}. No further search was sent. {way_on} The saved census answer lists the sources.",
        sources.len()
    )))
}
fn fieldset_name(row: &Value) -> Option<&str> {
    ["field", "fieldname", "name", "_field"]
        .into_iter()
        .find_map(|key| row.get(key).and_then(Value::as_str))
}

struct FieldListing {
    fields: Vec<String>,
    /// Listed names that no map can hold. They cost only themselves.
    left_out: BTreeSet<String>,
    partial: bool,
}

/// The rows that a field listing asked for, read from its query, so that a saved answer keeps the
/// limit it was made with. Plans before `bounded-discovery-v7` also listed fields without one.
fn listing_limit(query: &str) -> Option<usize> {
    [MAX_LISTED_FIELDS, SHORT_LISTING_ROWS]
        .into_iter()
        .find(|rows| query.ends_with(&format!(" | fieldset() | head({rows})")))
}

/// The most rows that an answer to this search may have. A longer answer can be incomplete.
pub(crate) fn row_limit(query: &str) -> usize {
    match listing_limit(query) {
        Some(MAX_LISTED_FIELDS) => MAX_LISTED_FIELDS,
        _ => 9_999,
    }
}

/// Whether a listing can have left names out. A search tool that returns at most 10,000 rows may
/// not say that it did.
fn listing_is_partial(query: &str, rows: usize) -> bool {
    listing_limit(query)
        .is_some_and(|limit| rows == limit || limit == MAX_LISTED_FIELDS && rows == 10_000)
}

fn is_partial_fieldset_capture(capture: &Capture) -> bool {
    listing_is_partial(&capture.probe.query, capture.receipt.events.len())
}

fn targeted_listing_skipped(r: &DiscoverRequest, s: &Scope) -> bool {
    r.partial_listing && field_selection(r, s).is_some()
}

fn bounded_fieldset_query(
    s: &Scope,
    filters: Vec<Predicate>,
    rows: usize,
) -> Result<String, Diagnostic> {
    let query = render_probe_plan(&Plan {
        source: s.clone(),
        filters,
        steps: vec![
            Stage::Call {
                function: "fieldset".into(),
                args: vec![],
            },
            Stage::Head { limit: rows as u32 },
        ],
    })?;
    checked_query(query)
}

/// The source that a field listing was asked for.
pub fn listed_source_id(r: &DiscoverRequest, query: &str) -> Option<String> {
    const LISTING: &str = " | fieldset()";
    let (asked, _) = query.split_once(LISTING)?;
    let is_asked = |s: &&Scope| {
        bounded_fieldset_query(s, vec![], 1)
            .is_ok_and(|own| own.split_once(LISTING).is_some_and(|(own, _)| own == asked))
    };
    r.sources.iter().find(is_asked).map(source_id)
}

fn fieldset_listing(query: &str, rows: &[Value]) -> Result<FieldListing, Diagnostic> {
    let limit = listing_limit(query);
    if let Some(limit) = limit.filter(|limit| rows.len() > *limit) {
        return Err(fail(&format!(
            "Bounded field listing exceeded its {limit}-row limit."
        )));
    }
    let partial = listing_is_partial(query, rows.len());
    let mut fields = Vec::with_capacity(rows.len());
    let mut left_out = BTreeSet::new();
    for row in rows {
        let name = fieldset_name(row).ok_or_else(|| fail("Unrecognized fieldset result shape."))?;
        if environment::field_name_problem(name).is_some() {
            left_out.insert(name.to_string());
            continue;
        }
        plan::checked_field(name)?;
        fields.push(name.to_string());
    }
    fields.sort();
    fields.dedup();
    match limit {
        Some(SHORT_LISTING_ROWS) => fields.truncate(MAX_FIELDS_PER_SOURCE),
        None if fields.len() > MAX_FIELDS_PER_SOURCE => {
            return Err(fail("Field budget exceeded; narrow the selected source."));
        }
        _ => {}
    }
    Ok(FieldListing {
        fields,
        left_out,
        partial,
    })
}
/// Whether this is a field listing with a name that no map can hold.
pub(crate) fn lists_unusable_names(probe: &Probe, rows: &[Value]) -> bool {
    matches!(probe.kind.as_str(), "fieldset" | "kind-fieldset")
        && fieldset_listing(&probe.query, rows).is_ok_and(|listing| !listing.left_out.is_empty())
}
fn left_out_notice(source: &str, names: &BTreeSet<String>) -> Diagnostic {
    let shown = names
        .iter()
        .take(SHOWN_NAMES)
        .map(|name| {
            let problem = environment::field_name_problem(name).unwrap_or_default();
            format!("{} ({problem})", shown_name(name))
        })
        .collect::<Vec<_>>()
        .join(", ");
    let more = match names.len().saturating_sub(SHOWN_NAMES) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    let (count, them) = match names.len() {
        1 => ("1 field name was".into(), "it"),
        count => (format!("{count} field names were"), "them"),
    };
    Diagnostic::warning(
        "DISCOVERY_NAMES_NOT_APPLIED",
        format!(
            "Source {source}: {count} left out, because a map cannot hold {them}: {shown}{more}. The other names of the source are not affected. A query can use such a name in quotes, with the escapes shown here."
        ),
    )
}
fn field_selection<'a>(r: &'a DiscoverRequest, s: &Scope) -> Option<&'a [String]> {
    r.population_fields
        .iter()
        .find(|selection| selection.source == *s)
        .map(|selection| selection.fields.as_slice())
}
fn contract_field<'a>(contract: &'a ParserContract, path: &str, tag: bool) -> Option<&'a str> {
    contract
        .declared_fields
        .iter()
        .find(|field| {
            field.strip_prefix('#').unwrap_or(field) == path
                && (field.starts_with('#') || contract.fields_to_tag.contains(field)) == tag
        })
        .map(String::as_str)
}
/// Field counts and their denominators, by namespaced field.
type Counts = BTreeMap<String, (u64, u64)>;
/// Concrete start and end instants.
type Window = (String, String);
#[derive(Clone, Copy)]
enum PopulationWindow {
    Sample,
    Full,
}
/// Field counts in chunks of at most 20 columns, each chunk numbering its aliases from `c0` in
/// `fields` order. Population searches and tag batches share this query shape.
fn population_probes_in(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
    kind: &str,
    fields: &[String],
    window: PopulationWindow,
) -> Result<Vec<Probe>, Diagnostic> {
    fields
        .chunks(POPULATION_CHUNK)
        .map(|chunk| {
            let mut args = chunk
                .iter()
                .enumerate()
                .map(|(i, f)| format!("count(field={}, as=c{i})", quote_probe_text(f)))
                .collect::<Vec<_>>()
                .join(", ");
            if graph == Graph::Current {
                args.push_str(", collect([#repo.cid], limit=1000)");
            }
            probe(
                r,
                s,
                kind,
                &format!("stats([count(as=total), {args}])"),
                matches!(window, PopulationWindow::Sample),
                chunk.to_vec(),
                None,
            )
        })
        .collect()
}
/// Whether a run lists the fields of rare kinds beside a sample listing, before it chooses the
/// fields to measure. Earlier plans did so only for a request with a field limit.
fn stratified(r: &DiscoverRequest, graph: Graph) -> bool {
    r.max_population_fields_per_source.is_some() || graph == Graph::Current
}
fn record_kind_candidates(r: &DiscoverRequest, graph: Graph) -> Vec<&str> {
    let mut seen = BTreeSet::new();
    if stratified(r, graph) {
        return r
            .kind_fields
            .iter()
            .map(String::as_str)
            .chain(STRATIFIED_KIND_CANDIDATES)
            .chain(
                LISTED_VALUE_FIELDS
                    .into_iter()
                    .filter(|_| graph == Graph::Current),
            )
            .filter(|field| seen.insert(*field))
            .collect();
    }
    RECORD_KIND_CANDIDATES
        .into_iter()
        .chain(r.kind_fields.iter().map(String::as_str))
        .filter(|field| seen.insert(*field))
        .collect()
}
/// Whether the run lists the values of a field only for the checks.
fn values_only(r: &DiscoverRequest, field: &str) -> bool {
    LISTED_VALUE_FIELDS.contains(&field) && !r.kind_fields.iter().any(|name| name == field)
}
/// The candidates whose rare values get a field listing of their own.
fn rare_kind_candidates(r: &DiscoverRequest, graph: Graph) -> Vec<&str> {
    let mut candidates = record_kind_candidates(r, graph);
    candidates.retain(|field| !values_only(r, field));
    candidates
}
/// The tag batch: every tag candidate, then each further tagged kind candidate, counted over the
/// sample window, or over the full window when the field listing covers it.
fn tag_probes(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
    full_window: bool,
) -> Result<Vec<Probe>, Diagnostic> {
    let mut fields = TAG_CANDIDATES.map(String::from).to_vec();
    // The tag candidates hold every tagged kind candidate that a request does not name.
    for field in &r.kind_fields {
        if field.starts_with('#') && !fields.contains(field) {
            fields.push(field.clone());
        }
    }
    population_probes_in(
        r,
        s,
        graph,
        "tag-batch",
        &fields,
        sample_window(full_window),
    )
}
fn sample_window(full_window: bool) -> PopulationWindow {
    if full_window {
        PopulationWindow::Full
    } else {
        PopulationWindow::Sample
    }
}
/// Each tag candidate's count and denominator once every tag batch chunk is answered.
fn tag_counts(
    r: &DiscoverRequest,
    probes: &[Probe],
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<Option<Counts>, Diagnostic> {
    let mut counts = BTreeMap::new();
    for p in probes {
        let Some(rows) = answered.get(&probe_id(r.repository(), p)) else {
            return Ok(None);
        };
        population_counts(p, rows, &mut counts)?;
    }
    Ok(Some(counts))
}
/// Record-kind candidates the run measures: listed by the source, positive in its tag batch,
/// or explicitly requested in `kind_fields` when listing coverage is partial or omitted. A
/// stratified run takes its dataset facet from the base measurement.
fn eligible_kinds<'a>(
    r: &'a DiscoverRequest,
    graph: Graph,
    fields: &[String],
    tags: &Counts,
    listing_incomplete: bool,
    full_window: bool,
) -> Vec<&'a str> {
    record_kind_candidates(r, graph)
        .into_iter()
        .filter(|field| !stratified(r, graph) || *field != "#event.dataset")
        .filter(|field| {
            fields.iter().any(|name| name == field)
                || tags.get(*field).is_some_and(|(count, _)| *count > 0)
                || (listing_incomplete
                    && r.kind_fields.iter().any(|name| name == field)
                    && !(full_window && tags.contains_key(*field)))
        })
        .collect()
}
fn kind_limit(graph: Graph, field: &str) -> usize {
    if graph == Graph::Current && field == "#event_simpleName" {
        EVENT_NAME_LIMIT
    } else {
        KIND_FACET_LIMIT
    }
}
fn probe_kind_limit(probe: &Probe) -> usize {
    if probe.field.as_deref() == Some("#event_simpleName")
        && probe.query.ends_with(&format!("limit={EVENT_NAME_LIMIT})"))
    {
        EVENT_NAME_LIMIT
    } else {
        KIND_FACET_LIMIT
    }
}
fn kind_probe(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
    field: &str,
) -> Result<Probe, Diagnostic> {
    probe(
        r,
        s,
        "record-kind-facet",
        &facet_suffix(field, kind_limit(graph, field)),
        false,
        vec![],
        Some(field.into()),
    )
}
/// A record-kind facet that the base measurement over the request window already answers
/// exactly, with no search of its own: the single type of a literal type selector, counted by
/// the source volume, and an unstratified `#event.dataset` facet whose complete dataset listing
/// has fewer rows than the facet limit, ordered as the facet search orders it.
fn base_facet(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
    field: &str,
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<Option<KindFacet>, Diagnostic> {
    let literal = if field == "#type" {
        literal_type(s)?
    } else {
        None
    };
    let dataset = field == "#event.dataset" && !stratified(r, graph);
    let grouped = graph == Graph::Current && matches!(field, "#Vendor" | "#event.module");
    if literal.is_none() && !dataset && !grouped {
        return Ok(None);
    }
    // Every facet follows the answered base measurement of its source.
    let base = volume_probe_for(r, s, graph)?;
    if grouped {
        return grouped_tag(&answered[&probe_id(r.repository(), &base)], field);
    }
    let (events, mut datasets) =
        base_measurement(&base.kind, &answered[&probe_id(r.repository(), &base)])?;
    let values = match literal {
        Some(value) => vec![(value.into(), events)],
        None if datasets.len() < KIND_FACET_LIMIT => {
            by_count(&mut datasets);
            datasets
        }
        None => return Ok(None),
    };
    Ok(Some(KindFacet {
        field: field.into(),
        values,
        truncated: false,
    }))
}
/// The most frequent value first.
fn by_count(values: &mut [(String, u64)]) {
    values.sort_by(|(a, n), (b, m)| m.cmp(n).then_with(|| a.cmp(b)));
}
#[allow(clippy::too_many_arguments)]
fn record_kind_probes(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
    fields: &[String],
    tags: &Counts,
    answered: &BTreeMap<String, Vec<Value>>,
    listing_incomplete: bool,
    full_window: bool,
) -> Result<Vec<Probe>, Diagnostic> {
    let mut probes = Vec::new();
    for field in eligible_kinds(r, graph, fields, tags, listing_incomplete, full_window) {
        if base_facet(r, s, graph, field, answered)?.is_none() {
            probes.push(kind_probe(r, s, graph, field)?);
        }
    }
    Ok(probes)
}
/// Every measured record-kind facet in candidate order, from the base measurements or from the
/// answer to its own search.
#[allow(clippy::too_many_arguments)]
fn kind_facets(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
    fields: &[String],
    tags: &Counts,
    answered: &BTreeMap<String, Vec<Value>>,
    listing_incomplete: bool,
    full_window: bool,
) -> Result<Vec<KindFacet>, Diagnostic> {
    eligible_kinds(r, graph, fields, tags, listing_incomplete, full_window)
        .into_iter()
        .map(|field| match base_facet(r, s, graph, field, answered)? {
            Some(facet) => Ok(facet),
            None => kind_facet(
                &answered[&probe_id(r.repository(), &kind_probe(r, s, graph, field)?)],
                field,
                Some(kind_limit(graph, field)),
            ),
        })
        .collect()
}
/// How one requested value field of a source gets its sample.
enum ValueSource {
    /// A `value-facet` search of its own.
    Search(Probe),
    /// Values that another probe of the run counted: the rows, and the probe whose answer proves
    /// them. Complete kind evidence for a requested field, trimmed to its 25 most frequent positive
    /// values, or the whole list of a field that every run lists.
    Kind {
        field: String,
        values: Vec<(String, u64)>,
        proof: Probe,
    },
}
/// Where each requested value field of a source gets its sample. Complete kind evidence covers the
/// request window and stands in for the value search. Earlier plans used it only when the value
/// sample covered that window too: after a fieldset fallback, or when the request was no longer
/// than the sample window. A field whose own kind facet has not answered yet is left out until it
/// does.
#[allow(clippy::too_many_arguments)]
fn value_sources(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
    listing: &[String],
    measured: &SourceMeasurements,
    full_window: bool,
    listing_incomplete: bool,
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<Vec<ValueSource>, Diagnostic> {
    let id = |p: &Probe| probe_id(r.repository(), p);
    let reusable = graph == Graph::Current || full_window || window(r, true)? == window(r, false)?;
    let tags = &measured.tags;
    let kinds = eligible_kinds(r, graph, listing, tags, listing_incomplete, full_window);
    let mut sources = Vec::new();
    for field in &r.value_fields {
        // The base listing is complete at any size, and a searched facet below its row limit.
        let complete = if !reusable {
            None
        } else if field == "#event.dataset" {
            let base = volume_probe_for(r, s, graph)?;
            let (_, datasets) = base_measurement(&base.kind, &answered[&id(&base)])?;
            Some((datasets, base))
        } else if !kinds.contains(&field.as_str()) {
            None
        } else if let Some(facet) = base_facet(r, s, graph, field, answered)? {
            Some((facet.values, volume_probe_for(r, s, graph)?))
        } else {
            let proof = kind_probe(r, s, graph, field)?;
            let Some(rows) = answered.get(&id(&proof)) else {
                continue;
            };
            let facet = kind_facet(rows, field, Some(kind_limit(graph, field)))?;
            (!facet.truncated).then_some((facet.values, proof))
        };
        sources.push(match complete {
            Some((mut values, proof)) => {
                values.retain(|(_, count)| *count > 0);
                by_count(&mut values);
                values.truncate(VALUE_FACET_LIMIT);
                ValueSource::Kind {
                    field: field.clone(),
                    values,
                    proof,
                }
            }
            None => ValueSource::Search(probe(
                r,
                s,
                "value-facet",
                &facet_suffix(field, VALUE_FACET_LIMIT),
                !full_window && !measured.earlier_fields.contains(field),
                vec![],
                Some(field.clone()),
            )?),
        });
    }
    for field in LISTED_VALUE_FIELDS {
        if graph != Graph::Current
            || !kinds.contains(&field)
            || r.value_fields.iter().any(|name| name == field)
        {
            continue;
        }
        let proof = kind_probe(r, s, graph, field)?;
        if let Some(rows) = answered.get(&id(&proof)) {
            sources.push(ValueSource::Kind {
                field: field.into(),
                values: kind_facet(rows, field, Some(kind_limit(graph, field)))?.values,
                proof,
            });
        }
    }
    Ok(sources)
}
/// The value searches a source still takes once its kind facets have answered.
#[allow(clippy::too_many_arguments)]
fn value_probes(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
    listing: &[String],
    measured: &SourceMeasurements,
    full_window: bool,
    listing_incomplete: bool,
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<Vec<Probe>, Diagnostic> {
    Ok(value_sources(
        r,
        s,
        graph,
        listing,
        measured,
        full_window,
        listing_incomplete,
        answered,
    )?
    .into_iter()
    .filter_map(|source| match source {
        ValueSource::Search(probe) => Some(probe),
        ValueSource::Kind { .. } => None,
    })
    .collect())
}

struct KindFacet {
    field: String,
    values: Vec<(String, u64)>,
    truncated: bool,
}
impl KindFacet {
    fn metadata(&self, r: &DiscoverRequest) -> Value {
        let mut kind = json!({"field":self.field,"values":self.values.iter().map(|(value,_)|value).collect::<Vec<_>>(),"truncated":self.truncated});
        if values_only(r, &self.field) {
            kind["values_only"] = json!(true);
        }
        kind
    }
}
fn lower_filter(predicate: Predicate, error: &str) -> Result<String, Diagnostic> {
    let query = render_probe_plan(&Plan {
        source: Scope::default(),
        filters: vec![predicate],
        steps: vec![],
    })?;
    let parsed = crate::language::parser::parse(&query).map_err(|e| e.diagnostic)?;
    if crate::language::validate::validate(&parsed, &query).status != Acceptance::Accepted {
        return Err(fail(error));
    }
    Ok(query)
}
fn literal_filter(field: &str, value: &str) -> Result<String, Diagnostic> {
    lower_filter(
        Predicate::Eq {
            field: field.into(),
            value: Scalar::Text(value.into()),
        },
        "Facet value cannot be expressed as a CQL literal.",
    )
}
fn missing_filter(field: &str) -> Result<String, Diagnostic> {
    lower_filter(
        Predicate::Exists {
            field: field.into(),
            present: false,
        },
        "Facet field cannot be expressed as an absence filter.",
    )
}
fn kind_facet(rows: &[Value], field: &str, limit: Option<usize>) -> Result<KindFacet, Diagnostic> {
    if limit.is_some_and(|limit| rows.len() > limit) || rows.len() >= 10_000 {
        return Err(fail("Facet exceeded its result-row limit."));
    }
    let mut values = Vec::new();
    let mut seen = BTreeSet::new();
    let mut unusable = false;
    let count_field = facet_count_field(field);
    for row in rows {
        let count = number(row.get(count_field))?;
        let value = match row.get(field) {
            Some(Value::String(value)) => Cow::Borrowed(value.as_str()),
            Some(value @ (Value::Number(_) | Value::Bool(_))) if limit.is_some() => {
                Cow::Owned(value.to_string())
            }
            _ => {
                return Err(fail(if limit.is_some() {
                    "Facet row requires a string, number or Boolean discriminator value."
                } else {
                    "Facet row requires a string discriminator value."
                }));
            }
        };
        if literal_filter(field, &value).is_err() {
            // A list for the checks goes on without such a value, like a list that is cut off.
            if LISTED_VALUE_FIELDS.contains(&field) {
                unusable = true;
                continue;
            }
            return Err(fail("Facet value cannot be expressed as a CQL literal."));
        }
        if !seen.insert(value.clone()) {
            return Err(fail("Facet contains duplicate discriminator values."));
        }
        values.push((value.into_owned(), count));
    }
    Ok(KindFacet {
        field: field.into(),
        values,
        truncated: unusable || limit.is_some_and(|limit| rows.len() == limit),
    })
}
fn population_counts(
    probe: &Probe,
    rows: &[Value],
    population: &mut BTreeMap<String, (u64, u64)>,
) -> Result<(), Diagnostic> {
    if rows.len() != 1 {
        return Err(fail("Population query requires exactly one result row."));
    }
    let total = number(rows[0].get("total"))?;
    if total == 0 {
        return Err(fail(
            "Population sample is empty; prior schema was retained.",
        ));
    }
    for (i, field) in probe.fields.iter().enumerate() {
        let count = number(rows[0].get(format!("c{i}").as_str()))?;
        if count > total {
            return Err(fail("Field count exceeds its matching denominator."));
        }
        population.insert(field.clone(), (count, total));
    }
    Ok(())
}
fn value_facet_rows(probe: &Probe, rows: &[Value]) -> Result<(), Diagnostic> {
    if rows.len() > VALUE_FACET_LIMIT {
        return Err(fail("Value facet exceeded its result-row limit."));
    }
    let field = probe.field.as_deref().expect("value probe has a name");
    let count_field = facet_count_field(field);
    for row in rows {
        row.get(field)
            .filter(|v| !v.is_array() && !v.is_object())
            .ok_or_else(|| fail("Value facet omitted its typed scalar field."))?;
        number(row.get(count_field))?;
    }
    Ok(())
}
pub(crate) fn check_measurement(probe: &Probe, rows: &[Value]) -> Result<(), Diagnostic> {
    match probe.kind.as_str() {
        "volume" | "volume-dataset" => volume_measurement(probe, rows).map(|_| ()),
        "tag-detect" => count_row(rows).map(|_| ()),
        "tag-batch" => population_counts(probe, rows, &mut BTreeMap::new()),
        "dataset-facet" => kind_facet(rows, "#event.dataset", None).map(|_| ()),
        "fieldset" | "kind-fieldset" => fieldset_listing(&probe.query, rows).map(|_| ()),
        "record-kind-facet" => kind_facet(
            rows,
            probe.field.as_deref().expect("kind probe has a field"),
            Some(probe_kind_limit(probe)),
        )
        .map(|_| ()),
        "population" => population_counts(probe, rows, &mut BTreeMap::new()),
        "value-facet" => value_facet_rows(probe, rows),
        "value-sample" => sample_rows(probe, rows),
        _ => Ok(()),
    }
}
/// Checks a new answer. Saved answers need `check_measurement` only, because earlier releases
/// accepted a volume beside other columns.
pub(crate) fn check_answer(probe: &Probe, rows: &[Value]) -> Result<(), Diagnostic> {
    check_measurement(probe, rows)?;
    if probe.kind == "volume"
        && (rows[0].get("events").is_none()
            || rows[0].as_object().is_none_or(|row| {
                row.keys().any(|name| {
                    name != "events"
                        && !(name == "#repo.cid" && probe.query.contains("collect([#repo.cid]"))
                })
            }))
    {
        return Err(fail(
            "A volume search returns only `events` and an optional `#repo.cid` list. This result belongs to another search.",
        ));
    }
    Ok(())
}
fn unanswered(
    r: &DiscoverRequest,
    probes: &[Probe],
    answered: &BTreeMap<String, Vec<Value>>,
) -> Vec<Probe> {
    probes
        .iter()
        .filter(|p| !answered.contains_key(&probe_id(r.repository(), p)))
        .cloned()
        .collect()
}
#[derive(Default)]
struct SourceMeasurements {
    fields: Vec<String>,
    fieldset_seen: BTreeSet<String>,
    full_fieldset_seen: BTreeSet<String>,
    population: BTreeMap<String, (u64, u64)>,
    /// Tag batch counts by namespaced field, and the concrete window they cover.
    tags: Counts,
    tag_window: Option<Window>,
    record_kinds: Vec<Value>,
    full_fields: BTreeSet<String>,
    /// The fields that occur in the request window and not in the listing of its sample window.
    /// Plans before `bounded-discovery-v8` do not tell them apart.
    earlier_fields: BTreeSet<String>,
    kind_fields: BTreeSet<String>,
    listing_partial: bool,
}

fn capture_key(
    capture: &Capture,
) -> Result<
    (
        time::OffsetDateTime,
        time::OffsetDateTime,
        time::OffsetDateTime,
    ),
    Diagnostic,
> {
    let start = environment::parse_time(&capture.probe.start)?;
    let end = environment::parse_time(&capture.probe.end)?;
    let retrieved = environment::parse_time(&capture.retrieved_at)?;
    if start >= end || end > retrieved {
        return Err(fail(
            "Measurement retrieval must follow its increasing observation window.",
        ));
    }
    Ok((end, start, retrieved))
}

type FieldCaptures = BTreeMap<String, (usize, bool, Option<f64>)>;

/// The capture that proves each field of `source`, its presence and, for a population count, its
/// rate. Without a selection (inventory work proofs) a tag batch column carries no rate; the
/// chosen captures do not depend on it.
pub(crate) type CaptureOrderingKey = (
    time::OffsetDateTime,
    time::OffsetDateTime,
    time::OffsetDateTime,
);

pub(crate) fn source_uses_tag_batch_policy(captures: &[Capture], source: &Scope) -> bool {
    captures
        .iter()
        .any(|capture| &capture.probe.source == source && capture.probe.kind == "tag-batch")
}

pub(crate) fn capture_ordering_key(capture: &Capture) -> Result<CaptureOrderingKey, Diagnostic> {
    capture_key(capture)
}

#[cfg(test)]
pub(crate) fn field_captures(
    captures: &[Capture],
    source: &Scope,
) -> Result<FieldCaptures, Diagnostic> {
    let current_plan = source_uses_tag_batch_policy(captures, source);
    field_captures_for(captures, source, None, current_plan)
}

pub(crate) fn field_captures_with_policy(
    captures: &[Capture],
    source: &Scope,
    current_plan: bool,
) -> Result<FieldCaptures, Diagnostic> {
    field_captures_for(captures, source, None, current_plan)
}

fn field_captures_for(
    captures: &[Capture],
    source: &Scope,
    selected: Option<&BTreeSet<String>>,
    current_plan: bool,
) -> Result<FieldCaptures, Diagnostic> {
    let counted: BTreeSet<&str> = captures
        .iter()
        .filter(|capture| &capture.probe.source == source && capture.probe.kind == "population")
        .flat_map(|capture| capture.probe.fields.iter().map(String::as_str))
        .collect();
    // A literal type selector's volume stands for the `#type` facet the run did not search for,
    // where that facet was measured: listed by the source or positive in its tag batch.
    let type_from_volume = current_plan
        && literal_type(source)?.is_some()
        && captures
            .iter()
            .filter(|capture| &capture.probe.source == source)
            .map(|capture| {
                Ok(match capture.probe.kind.as_str() {
                    "fieldset" => fieldset_listing(&capture.probe.query, &capture.receipt.events)?
                        .fields
                        .iter()
                        .any(|field| field == "#type"),
                    "tag-batch" => {
                        let mut counts = BTreeMap::new();
                        population_counts(&capture.probe, &capture.receipt.events, &mut counts)?;
                        counts.get("#type").is_some_and(|(count, _)| *count > 0)
                    }
                    _ => false,
                })
            })
            .collect::<Result<Vec<_>, Diagnostic>>()?
            .contains(&true);
    let mut seen_by_key: BTreeMap<(String, CaptureOrderingKey), (bool, Option<f64>)> =
        BTreeMap::new();
    let mut result = FieldCaptures::new();
    for (index, capture) in captures
        .iter()
        .enumerate()
        .filter(|(_, capture)| &capture.probe.source == source)
    {
        let probe = &capture.probe;
        let rows = &capture.receipt.events;
        let values = match probe.kind.as_str() {
            "population" | "tag-batch" => {
                let mut counts = BTreeMap::new();
                population_counts(probe, rows, &mut counts)?;
                counts
                    .into_iter()
                    .map(|(field, (count, total))| {
                        // A tag batch column is a population rate only for a selected field that
                        // no residual population search counted over another window.
                        let rate = probe.kind == "population"
                            || selected.is_some_and(|selected| selected.contains(&field))
                                && !counted.contains(field.as_str());
                        (field, count > 0, rate.then(|| count as f64 / total as f64))
                    })
                    .collect::<Vec<_>>()
            }
            "volume" if type_from_volume => vec![(
                "#type".into(),
                base_measurement("volume", rows)?.0 > 0,
                None,
            )],
            "volume-dataset" => {
                let (volume, datasets) = base_measurement(&probe.kind, rows)?;
                let mut values = vec![(
                    "#event.dataset".into(),
                    datasets.iter().any(|(_, count)| *count > 0),
                    None,
                )];
                if type_from_volume {
                    values.push(("#type".into(), volume > 0, None));
                }
                for field in ["#Vendor", "#event.module"] {
                    if let Some(facet) = grouped_tag(rows, field)? {
                        values.push((field.into(), facet.values.iter().any(|(_, n)| *n > 0), None));
                    }
                }
                values
            }
            "tag-detect" => vec![(
                format!(
                    "#{}",
                    probe.field.as_deref().expect("tag probe has a field")
                ),
                count_row(rows)? > 0,
                None,
            )],
            "dataset-facet" | "record-kind-facet" => {
                let field = if probe.kind == "dataset-facet" {
                    "#event.dataset"
                } else {
                    probe.field.as_deref().expect("kind probe has a field")
                };
                let facet = kind_facet(
                    rows,
                    field,
                    if probe.kind == "dataset-facet" {
                        None
                    } else {
                        Some(probe_kind_limit(probe))
                    },
                )?;
                vec![(
                    field.into(),
                    facet.values.iter().any(|(_, count)| *count > 0),
                    None,
                )]
            }
            _ => continue,
        };
        let key = capture_key(capture)?;
        for (field, observed, rate) in values {
            // Check equal-time contradictions per (field, concrete window, retrieval instant)
            // before winner reduction so an intervening narrower capture cannot mask a tie.
            if let Some((seen_observed, seen_rate)) = seen_by_key.get_mut(&(field.clone(), key)) {
                if observed != *seen_observed || rate.zip(*seen_rate).is_some_and(|(a, b)| a != b) {
                    return Err(fail(
                        "Tied field measurements contain contradictory presence or population rates.",
                    ));
                }
                if seen_rate.is_none() {
                    *seen_rate = rate;
                }
            } else {
                seen_by_key.insert((field.clone(), key), (observed, rate));
            }
            if let Some(&(previous, previous_observed, previous_rate)) = result.get(&field) {
                let previous_key = capture_key(&captures[previous])?;
                let keep = if current_plan {
                    keeps_previous(
                        (&captures[previous], previous_key, previous_observed),
                        (capture, key, observed),
                    )
                } else {
                    key < previous_key
                        || key == previous_key && (rate.is_none() || previous_rate.is_some())
                };
                if keep {
                    continue;
                }
            }
            result.insert(field, (index, observed, rate));
        }
    }
    Ok(result)
}

type Candidate<'a> = (
    &'a Capture,
    (
        time::OffsetDateTime,
        time::OffsetDateTime,
        time::OffsetDateTime,
    ),
    bool,
);

/// Current-plan precedence between two non-contradictory-at-tie measurements of one field.
fn keeps_previous(previous: Candidate, new: Candidate) -> bool {
    let (
        (p, (p_end, p_start, p_retrieved), p_observed),
        (n, (n_end, n_start, n_retrieved), n_observed),
    ) = (previous, new);
    let counts = |c: &Capture| matches!(c.probe.kind.as_str(), "population" | "tag-batch");
    if (p_end, p_start) == (n_end, n_start) {
        if p_retrieved == n_retrieved {
            // Prefer a count over presence alone.
            return counts(p) || !counts(n);
        }
        // Within one window a later count replaces the earlier measurement; a later presence-only
        // facet does so only when it contradicts it, which also drops the earlier rate.
        let new_later = n_retrieved > p_retrieved;
        let later = if new_later { n } else { p };
        let later_wins = counts(later) || p_observed != n_observed;
        return later_wins != new_later;
    }
    let new_inside = p_start <= n_start && n_end <= p_end;
    let previous_inside = n_start <= p_start && p_end <= n_end;
    // A selected population count over its window outranks a tag batch column over a narrower one.
    if p.probe.kind == "population" && n.probe.kind == "tag-batch" && new_inside {
        return true;
    }
    if n.probe.kind == "population" && p.probe.kind == "tag-batch" && previous_inside {
        return false;
    }
    // A zero in a narrower window never hides presence seen over the wider one.
    if new_inside && p_observed && !n_observed {
        return true;
    }
    if previous_inside && n_observed && !p_observed {
        return false;
    }
    (n_end, n_start) < (p_end, p_start)
}

/// Each logically selected field with its concrete population window: the sample window for a
/// field the sample listing named, the full window otherwise.
fn selected_windows(
    r: &DiscoverRequest,
    measured: &SourceMeasurements,
) -> Result<Vec<(String, Window, PopulationWindow)>, Diagnostic> {
    let (sample, full) = (window(r, true)?, window(r, false)?);
    Ok(measured
        .fields
        .iter()
        .filter(|field| !measured.full_fields.contains(*field))
        .map(|field| (field.clone(), sample.clone(), PopulationWindow::Sample))
        .chain(
            measured
                .full_fields
                .iter()
                .map(|field| (field.clone(), full.clone(), PopulationWindow::Full)),
        )
        .collect())
}

/// The tag batch count of a selected field, when the batch counted that exact namespaced field
/// over that exact window. The batch shares the source selector and view by construction.
fn reused_count(
    measured: &SourceMeasurements,
    field: &str,
    concrete: &Window,
) -> Option<(u64, u64)> {
    (measured.tag_window.as_ref() == Some(concrete))
        .then(|| measured.tags.get(field).copied())
        .flatten()
}

/// Residual population searches for the logically selected fields that the tag batch did not
/// already count, grouped by concrete window before chunking, so equal sample and full windows
/// share one search and an empty residual takes none.
fn selected_population_probes(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
    measured: &SourceMeasurements,
) -> Result<Vec<Probe>, Diagnostic> {
    let mut buckets: Vec<(Window, PopulationWindow, Vec<String>)> = Vec::new();
    for (field, concrete, nominal) in selected_windows(r, measured)? {
        if reused_count(measured, &field, &concrete).is_some() {
            continue;
        }
        match buckets
            .iter_mut()
            .find(|(window, _, _)| *window == concrete)
        {
            Some((_, _, fields)) => fields.push(field),
            None => buckets.push((concrete, nominal, vec![field])),
        }
    }
    let mut probes = Vec::new();
    for (_, nominal, fields) in buckets {
        probes.extend(population_probes_in(
            r,
            s,
            graph,
            "population",
            &fields,
            nominal,
        )?);
    }
    Ok(probes)
}

/// Add the selected fields' reused tag batch counts to their population measurements.
fn reuse_tag_counts(
    r: &DiscoverRequest,
    measured: &mut SourceMeasurements,
) -> Result<(), Diagnostic> {
    for (field, concrete, _) in selected_windows(r, measured)? {
        if let Some(count) = reused_count(measured, &field, &concrete) {
            measured.population.insert(field, count);
        }
    }
    Ok(())
}

/// The names that a source's parser contract declares, spelled as a field listing spells them.
fn declared_names(r: &DiscoverRequest, s: &Scope) -> BTreeSet<String> {
    let binding = r.contracts.iter().find(|binding| binding.source == *s);
    let contract = binding.map(|binding| &binding.contract);
    let fields = contract.iter().flat_map(|c| {
        c.declared_fields.iter().map(|field| {
            let tag = c.fields_to_tag.contains(field) && !field.starts_with('#');
            if tag {
                format!("#{field}")
            } else {
                field.clone()
            }
        })
    });
    fields.collect()
}

/// The order in which a source with too many names to measure is measured, after the names its
/// parser declares: metadata and tags, lowercase names, then other names, each with short paths
/// first. The later elements of arrays come last, because the first element already shows the field.
pub(crate) fn wide_order(field: &str) -> (bool, u8, usize) {
    let later_element = field.split('[').skip(1).any(|rest| {
        rest.split_once(']')
            .and_then(|(index, _)| index.parse::<u32>().ok())
            .is_some_and(|index| index > 0)
    });
    let group = match field.as_bytes().first() {
        Some(b'#' | b'@') => 0,
        Some(b'a'..=b'z' | b'_') => 1,
        _ => 2,
    };
    (later_element, group, field.matches('.').count())
}

fn sampled_measurements(
    r: &DiscoverRequest,
    s: &Scope,
    fields: Vec<String>,
    full_window: bool,
    listing_partial: bool,
) -> Result<SourceMeasurements, Diagnostic> {
    let fieldset_seen = fields.iter().cloned().collect::<BTreeSet<_>>();
    let selected = match field_selection(r, s) {
        Some(selected) => selected.to_vec(),
        None if listing_partial || fields.len() > MAX_FIELDS_PER_SOURCE => {
            let requested = if listing_partial {
                validate_mandatory_population(r, s, &fieldset_seen, true)?
            } else {
                let mut requested = requested_kind_and_value_fields(r);
                requested.retain(|field| fieldset_seen.contains(field));
                requested
            };
            let mut others = fields;
            others.retain(|field| !requested.contains(field));
            // `bounded-discovery-v6` listed at most 4,000 names and measured them by name.
            if fieldset_seen.len() > MAX_FIELDS_PER_SOURCE {
                let declared = declared_names(r, s);
                others.sort_by_key(|field| (!declared.contains(field), wide_order(field)));
            }
            requested
                .into_iter()
                .chain(others)
                .take(MAX_FIELDS_PER_SOURCE)
                .collect()
        }
        None => fields,
    };
    let full_fields = selected
        .iter()
        .filter(|field| full_window || !fieldset_seen.contains(*field))
        .cloned()
        .collect();
    Ok(SourceMeasurements {
        fields: selected,
        fieldset_seen,
        full_fields,
        listing_partial,
        ..SourceMeasurements::default()
    })
}
enum SourceProgress {
    Pending(Vec<Probe>),
    Complete(Box<SourceMeasurements>),
}

// Both relay planning and execution follow this dependency graph:
// base -> tag batch -> kind facets -> rare-kind fieldsets -> selected population -> values.
#[allow(clippy::too_many_arguments)]
fn stratified_source(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
    sampled: &[String],
    full_window: bool,
    listing_partial: bool,
    listing_skipped: bool,
    datasets: &[(String, u64)],
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<SourceProgress, Diagnostic> {
    let limit = r
        .max_population_fields_per_source
        .unwrap_or(MAX_FIELDS_PER_SOURCE);
    let initial_incomplete = listing_partial || listing_skipped;
    let mut datasets = datasets.to_vec();
    if graph == Graph::Current {
        by_count(&mut datasets);
    }
    let tags = tag_probes(r, s, graph, full_window)?;
    let Some(tag_counts) = tag_counts(r, &tags, answered)? else {
        return Ok(SourceProgress::Pending(unanswered(r, &tags, answered)));
    };
    let mut measured = SourceMeasurements {
        tags: tag_counts,
        tag_window: Some(window(r, !full_window)?),
        listing_partial,
        ..SourceMeasurements::default()
    };
    let mut early_observed: BTreeSet<String> = sampled.iter().cloned().collect();
    if record_kind_candidates(r, graph).contains(&"#event.dataset")
        && datasets.iter().any(|(_, count)| *count > 0)
    {
        early_observed.insert("#event.dataset".into());
    }
    early_observed.extend(
        measured
            .tags
            .iter()
            .filter(|(_, (count, _))| *count > 0)
            .map(|(field, _)| field.clone()),
    );
    validate_mandatory_population(r, s, &early_observed, listing_partial)?;
    let kinds = record_kind_probes(
        r,
        s,
        graph,
        sampled,
        &measured.tags,
        answered,
        initial_incomplete,
        full_window,
    )?;
    let pending = unanswered(r, &kinds, answered);
    if !pending.is_empty() {
        return Ok(SourceProgress::Pending(pending));
    }
    let mut facets = kind_facets(
        r,
        s,
        graph,
        sampled,
        &measured.tags,
        answered,
        initial_incomplete,
        full_window,
    )?
    .into_iter()
    .map(|facet| (facet.field.clone(), facet))
    .collect::<BTreeMap<_, _>>();
    facets.insert(
        "#event.dataset".into(),
        KindFacet {
            field: "#event.dataset".into(),
            values: datasets.clone(),
            truncated: false,
        },
    );
    let mut rare_probes = Vec::new();
    // A listing of the whole request window already names every field a kind-filtered listing
    // of that window can, so rare kinds are listed only beside a shorter sample listing.
    let listed = full_window || window(r, true)? == window(r, false)?;
    if !listed {
        let base = volume_probe_for(r, s, graph)?;
        let (volume, _) =
            base_measurement(&base.kind, &answered[&probe_id(r.repository(), &base)])?;
        let missing_of = |facet: &KindFacet| {
            let covered = facet
                .values
                .iter()
                .fold(0_u64, |acc, (_, count)| acc.saturating_add(*count));
            volume.saturating_sub(covered)
        };
        let positive_values =
            |facet: &KindFacet| facet.values.iter().filter(|(_, count)| *count > 0).count();
        let candidates = rare_kind_candidates(r, graph);
        let chosen = candidates
            .iter()
            .filter_map(|field| facets.get(*field))
            .find(|facet| {
                !facet.truncated
                    && (!matches!(
                        facet.field.as_str(),
                        "#event_simpleName" | "#event.module" | "#Vendor"
                    ) || facet.values.len() < KIND_FACET_LIMIT)
                    && positive_values(facet) > 1
            })
            .or_else(|| {
                candidates
                    .iter()
                    .filter_map(|field| facets.get(*field))
                    .find(|facet| {
                        !facet.truncated && positive_values(facet) == 1 && missing_of(facet) > 0
                    })
            });
        if let Some(facet) = chosen {
            let include_missing = (1..=WHOLE_LISTING_EVENTS).contains(&missing_of(facet));
            if include_missing {
                rare_probes.push(kind_fieldset_probe(r, s, graph, &facet.field, None)?);
            }
            let mut values = facet
                .values
                .iter()
                .filter(|(_, count)| (1..=WHOLE_LISTING_EVENTS).contains(count))
                .collect::<Vec<_>>();
            values.sort_by(|(a, n), (b, m)| n.cmp(m).then_with(|| a.cmp(b)));
            for (value, _) in values
                .into_iter()
                .take(RARE_KIND_LIMIT - usize::from(include_missing))
            {
                rare_probes.push(kind_fieldset_probe(r, s, graph, &facet.field, Some(value))?);
            }
        }
    }
    let pending = unanswered(r, &rare_probes, answered);
    if !pending.is_empty() {
        return Ok(SourceProgress::Pending(pending));
    }
    let mut rare_fields = BTreeSet::new();
    let mut any_partial = listing_partial;
    if full_window {
        rare_fields.extend(sampled.iter().cloned());
    }
    for p in rare_probes {
        let parsed = fieldset_listing(&p.query, &answered[&probe_id(r.repository(), &p)])?;
        any_partial |= parsed.partial;
        rare_fields.extend(parsed.fields);
    }
    // If a rare-kind listing turned partial after a non-partial sample listing, run any
    // newly eligible explicitly requested kind facets before computing mandatory population.
    if any_partial && !initial_incomplete {
        let extra_kinds = record_kind_probes(
            r,
            s,
            graph,
            sampled,
            &measured.tags,
            answered,
            true,
            full_window,
        )?;
        let pending = unanswered(r, &extra_kinds, answered);
        if !pending.is_empty() {
            return Ok(SourceProgress::Pending(pending));
        }
        facets = kind_facets(
            r,
            s,
            graph,
            sampled,
            &measured.tags,
            answered,
            true,
            full_window,
        )?
        .into_iter()
        .map(|facet| (facet.field.clone(), facet))
        .collect::<BTreeMap<_, _>>();
        facets.insert(
            "#event.dataset".into(),
            KindFacet {
                field: "#event.dataset".into(),
                values: datasets.clone(),
                truncated: false,
            },
        );
    }
    measured.listing_partial = any_partial;
    for field in record_kind_candidates(r, graph) {
        if let Some(facet) = facets.get(field) {
            if facet.values.iter().any(|(_, count)| *count > 0) {
                measured.kind_fields.insert(field.into());
            }
            // Without a field limit, a dataset is a kind of record only when the request says so.
            let kind = field != "#event.dataset"
                || r.max_population_fields_per_source.is_some()
                || r.kind_fields.iter().any(|name| name == field);
            if kind && !facet.values.is_empty() {
                measured.record_kinds.push(facet.metadata(r));
            }
        }
    }
    let sampled = sampled
        .iter()
        .filter(|_| !full_window)
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut observed = sampled
        .union(&rare_fields)
        .cloned()
        .collect::<BTreeSet<_>>();
    observed.extend(measured.kind_fields.iter().cloned());
    observed.extend(
        measured
            .tags
            .iter()
            .filter(|(_, (count, _))| *count > 0)
            .map(|(field, _)| field.clone()),
    );
    let mut mandatory = validate_mandatory_population(r, s, &observed, any_partial)?;
    if r.max_population_fields_per_source.is_none() && mandatory.is_empty() {
        // Without a field limit nothing is refused, but requested fields still come first.
        mandatory = requested_kind_and_value_fields(r);
        mandatory.retain(|field| observed.contains(field));
    }
    measured.fields = match field_selection(r, s) {
        Some(fields) => fields.to_vec(),
        None => {
            let mut newly_seen = rare_fields
                .difference(&sampled)
                .filter(|field| !mandatory.contains(*field))
                .cloned()
                .collect::<Vec<_>>();
            let mut listed = sampled.difference(&mandatory).cloned().collect::<Vec<_>>();
            // When all candidates fit, keep the original query bytes for checkpoint replay.
            if mandatory.len() + newly_seen.len() + listed.len() > limit {
                if r.max_population_fields_per_source.is_none() {
                    // Measured by name, whichever listing named the field.
                    let declared = declared_names(r, s);
                    newly_seen.append(&mut listed);
                    newly_seen.sort_by_key(|field| (!declared.contains(field), wide_order(field)));
                } else {
                    let priority = |field: &str, concrete: &Window| match field.as_bytes().first() {
                        Some(b'#') if reused_count(&measured, field, concrete).is_some() => 3,
                        Some(b'#' | b'@') => 2,
                        _ if field == "Cps.version" => 2,
                        Some(b'a'..=b'z' | b'_') => 0,
                        _ => 1,
                    };
                    let (sample, full) = (window(r, true)?, window(r, false)?);
                    // Stable sorts keep lexical order within each priority.
                    newly_seen.sort_by_key(|field| priority(field, &full));
                    listed.sort_by_key(|field| priority(field, &sample));
                }
            }
            mandatory
                .into_iter()
                .chain(newly_seen)
                .chain(listed)
                .take(limit)
                .collect()
        }
    };
    measured.fieldset_seen = sampled.union(&rare_fields).cloned().collect();
    measured.full_fieldset_seen = rare_fields.difference(&sampled).cloned().collect();
    measured.full_fields = measured
        .fields
        .iter()
        .filter(|field| !sampled.contains(*field))
        .cloned()
        .collect();
    let population = selected_population_probes(r, s, graph, &measured)?;
    let pending = unanswered(r, &population, answered);
    if !pending.is_empty() {
        return Ok(SourceProgress::Pending(pending));
    }
    for p in population {
        population_counts(
            &p,
            &answered[&probe_id(r.repository(), &p)],
            &mut measured.population,
        )?;
    }
    reuse_tag_counts(r, &mut measured)?;
    if graph == Graph::Current && !listed {
        let counted = measured.full_fields.iter().filter(|field| {
            let count = measured.population.get(*field);
            count.is_some_and(|(count, _)| *count > 0)
        });
        let earlier = measured.full_fieldset_seen.iter().chain(counted);
        measured.earlier_fields = earlier.cloned().collect();
    }
    Ok(SourceProgress::Complete(Box::new(measured)))
}
/// Search counts stated before the first answer, counted with the builders execution uses. A
/// quiet source costs its volume search alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedSearches {
    /// The fewest searches of a run that activates: one source live on its cheapest path, every
    /// other source quiet.
    pub low: u32,
    /// The fewest searches with which every selected source completes live; `prepare-discovery`
    /// refuses a smaller query limit.
    pub minimum_all_live: u32,
    /// The most searches any run of the request can take, whatever the limit.
    pub high: u32,
}
/// A census names its own sources, so it has no figures.
pub fn expected_searches(r: &DiscoverRequest) -> Option<ExpectedSearches> {
    try_expected_searches(r).ok().flatten()
}

/// The figures of a checkpoint of the plan before this one (`bounded-discovery-v7`).
pub(crate) fn wide_listing_plan_searches(r: &DiscoverRequest) -> Option<ExpectedSearches> {
    searches_with(r, Graph::WideListing).ok().flatten()
}

/// The figures of a checkpoint of the plan of 0.1.17 through 0.1.20 (`bounded-discovery-v6`).
pub(crate) fn short_listing_plan_searches(r: &DiscoverRequest) -> Option<ExpectedSearches> {
    searches_with(r, Graph::ShortListing).ok().flatten()
}

/// The figures of a checkpoint of the plan of 0.1.16 (`bounded-discovery-v5`). That graph is not
/// executed.
pub(crate) fn previous_plan_searches(r: &DiscoverRequest) -> Option<ExpectedSearches> {
    searches_with(r, Graph::Previous).ok().flatten()
}

/// The figures of a checkpoint of the plan of 0.1.15 (`bounded-discovery-v4`). That graph is not
/// executed.
pub(crate) fn separate_volume_plan_searches(r: &DiscoverRequest) -> Option<ExpectedSearches> {
    searches_with(r, Graph::SeparateVolume).ok().flatten()
}

/// The figures of a checkpoint of the plan before automatic value samples
/// (`bounded-discovery-v3`). That graph is not executed.
pub(crate) fn sampleless_plan_searches(r: &DiscoverRequest) -> Option<ExpectedSearches> {
    searches_with(r, Graph::Sampleless).ok().flatten()
}

fn try_expected_searches(r: &DiscoverRequest) -> Result<Option<ExpectedSearches>, Diagnostic> {
    searches_with(r, Graph::Current)
}

/// The measurement graph of a plan. New runs use the current one. A retained checkpoint keeps the
/// figures of the plan it was prepared under, and a completed native run of `Previous`,
/// `ShortListing` or `WideListing` is replayed with that graph.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Graph {
    /// `bounded-discovery-v3`: three base searches, rare-kind listings on every capped path, no
    /// value sample.
    Sampleless,
    /// `bounded-discovery-v4`: the sampleless graph with one value sample.
    SeparateVolume,
    /// `bounded-discovery-v5`: two base searches, rare-kind listings only beside a shorter sample
    /// listing, and value fields that complete kind evidence over the same window can answer.
    Previous,
    /// `bounded-discovery-v6`: field listings without a limit of their own, or with one that kept
    /// 4,000 names when the request set `partial_listing`.
    ShortListing,
    /// `bounded-discovery-v7`: every field listing keeps up to 20,000 names, and starts with the
    /// sample window.
    WideListing,
    /// `bounded-discovery-v8`: the current measurement graph. A source of at most 50,000 events is
    /// listed over the whole request window.
    Current,
}

/// The rows that a field listing of this plan asks for, if it has a limit.
fn listing_rows(r: &DiscoverRequest, graph: Graph) -> Option<usize> {
    match graph {
        Graph::WideListing | Graph::Current => Some(MAX_LISTED_FIELDS),
        Graph::ShortListing if r.partial_listing => Some(SHORT_LISTING_ROWS),
        _ => None,
    }
}

fn searches_with(
    r: &DiscoverRequest,
    graph: Graph,
) -> Result<Option<ExpectedSearches>, Diagnostic> {
    if r.scout_only {
        return Ok(Some(ExpectedSearches {
            low: 1,
            minimum_all_live: 1,
            high: 1,
        }));
    }
    if r.census || r.sources.is_empty() {
        return Ok(None);
    }
    let (mut cheapest, mut all_live, mut high) = (usize::MAX, 0, 0);
    for s in &r.sources {
        let (low, most) = live_source_searches(r, s, graph)?;
        cheapest = cheapest.min(low);
        all_live += low;
        high += most;
    }
    let count = |searches: usize| u32::try_from(searches).unwrap_or(u32::MAX);
    Ok(Some(ExpectedSearches {
        low: count(r.sources.len() - 1 + cheapest),
        minimum_all_live: count(all_live),
        high: count(high),
    }))
}
/// The cheapest and the most expensive successful path of one source with events. Every branch
/// is counted on one path: a fieldset fallback puts every field on the full window, a facet is
/// counted only when a successful run can issue it, and rare-kind listings only when a
/// discriminator can legally hold several strata and, in the current graph, the sample listing
/// is shorter than the request window. A path whose selected fields include an eligible data
/// field also takes its value sample, except in the sampleless graph; in the current graph a path
/// with fields of both windows takes two. The base dataset listing answers `#event.dataset` as a
/// value field on every path of the current graph, and on same-window paths of earlier graphs that
/// have one; the cheapest path also skips the value search of a literal `#type`.
fn live_source_searches(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
) -> Result<(usize, usize), Diagnostic> {
    if r.depth == DiscoveryDepth::SourcesOnly {
        return Ok((1, 1));
    }
    let combined_volume = !matches!(graph, Graph::Sampleless | Graph::SeparateVolume);
    let current = graph == Graph::Current;
    let wide_listing = matches!(graph, Graph::WideListing | Graph::Current);
    let partial_listing = (graph == Graph::ShortListing || wide_listing) && r.partial_listing;
    // Any listing since `bounded-discovery-v7` can stop at its limit. Requested fields are then
    // measured although the listing does not name them.
    let may_be_partial = partial_listing || wide_listing;
    let value_sample = graph != Graph::Sampleless;
    let tags = tag_probes(r, s, graph, false)?;
    // The volume, the dataset listing unless the volume search carries it, and the field listing.
    let base = if combined_volume { 2 } else { 3 };
    let fixed = base + tags.len() + r.value_fields.len();
    let tagged: BTreeSet<&str> = tags
        .iter()
        .flat_map(|p| p.fields.iter().map(String::as_str))
        .collect();
    // Over a window longer than the sample window, a listed field and an unlisted one are counted
    // over different windows, and an empty sample listing takes the full-window fallback.
    let split = window(r, true)? != window(r, false)?;
    let chunks = |fields: usize| fields.div_ceil(POPULATION_CHUNK);
    let singleton = literal_type(s)?.is_some();
    let capped = r.max_population_fields_per_source;
    let stratified = stratified(r, graph);
    let selection = field_selection(r, s);
    // Candidates whose facet is a search of its own whenever it is measured.
    let facets: Vec<&str> = record_kind_candidates(r, graph)
        .into_iter()
        .filter(|field| !stratified || *field != "#event.dataset")
        .filter(|field| !(singleton && *field == "#type"))
        .collect();
    // A capped run fails when an observed requested kind or value field is left out.
    let mandatory: BTreeSet<&str> = r
        .kind_fields
        .iter()
        .chain(&r.value_fields)
        .map(String::as_str)
        .collect();
    let legal = |field: &str| match (capped, selection) {
        (Some(_), Some(selected)) => {
            !mandatory.contains(field) || selected.iter().any(|name| name == field)
        }
        _ => true,
    };
    // Requested value fields the base measurement answers when the value sample covers the
    // request window: the dataset listing at any size, and the single type of a literal type
    // selector when measured.
    let dataset_values = if combined_volume {
        r.value_fields
            .iter()
            .filter(|field| *field == "#event.dataset")
            .count()
    } else {
        0
    };
    let reusable = if combined_volume {
        r.value_fields
            .iter()
            .filter(|field| {
                *field == "#event.dataset" || singleton && *field == "#type" && legal("#type")
            })
            .count()
    } else {
        0
    };
    // Rare-kind listings on a path where the base listing covers the request window.
    let listed_rare = |rare: usize| if combined_volume { 0 } else { rare };
    // The fixed searches of a same-window path: at its cheapest, and with `#event.dataset` reused.
    let reused = fixed - reusable;
    let same_window_fixed = fixed - dataset_values;
    // Since the current plan the dataset listing answers `#event.dataset` beside a sample too.
    let split_fixed = if current { same_window_fixed } else { fixed };
    if partial_listing
        && selection.is_none()
        && mandatory.len() > capped.unwrap_or(MAX_FIELDS_PER_SOURCE)
    {
        return Err(fail(
            "Population cap cannot include all requested kind/value fields under partial listing.",
        ));
    }
    let (fewest, most) = match selection {
        // The listing decides the fields: one non-kind tag listed alone costs nothing more.
        None => {
            let most = if stratified {
                let cap = capped.unwrap_or(MAX_FIELDS_PER_SOURCE);
                let rare = if rare_kind_candidates(r, graph)
                    .into_iter()
                    .any(|field| !(singleton && field == "#type"))
                {
                    RARE_KIND_LIMIT
                } else {
                    0
                };
                let mandatory_tagged = facets
                    .iter()
                    .filter(|field| mandatory.contains(**field) && tagged.contains(**field))
                    .count();
                let mandatory_plain = facets
                    .iter()
                    .filter(|field| mandatory.contains(**field) && !tagged.contains(**field))
                    .count();
                let optional_facets = facets.len() - mandatory_tagged - mandatory_plain;
                // An eligible requested plain kind can hold the slot of a value-sampled column.
                let eligible_facet = facets.iter().any(|field| {
                    mandatory.contains(*field) && !tagged.contains(*field) && sample_eligible(field)
                });
                let mandatory_eligible = mandatory.iter().filter(|field| sample_eligible(field));
                let mandatory_eligible = mandatory_eligible.count();
                // With `reserve`, one slot holds an eligible data field: an eligible requested
                // plain kind when there is one, otherwise an ordinary field. The chunk count
                // still covers the whole cap.
                let same_window = |reserve: bool| {
                    (0..=mandatory_tagged.min(cap - usize::from(reserve)))
                        .map(|m_t| {
                            let plain_slots = cap - m_t - usize::from(reserve && !eligible_facet);
                            let m_p = mandatory_plain.min(plain_slots);
                            same_window_fixed
                                + usize::from(split)
                                + optional_facets
                                + m_t
                                + m_p
                                + listed_rare(rare)
                                + chunks(cap - m_t)
                        })
                        .max()
                };
                // On a split window without fallback, listed plain fields use the sample window
                // and unlisted fields (including unlisted mandatory tags) use the full window.
                // Only rare-kind listings name an unlisted data field, unless partial listing
                // reserves unlisted mandatory slots directly. `recent` and `earlier` reserve a slot
                // for an eligible data field that is listed, or unlisted and positive.
                let split_direct = |recent: bool, earlier: bool| {
                    let strict = (0..=cap)
                        .filter(|_| split && (!earlier || rare > 0))
                        .filter_map(|listed| {
                            let plain = usize::from(recent && !eligible_facet);
                            let plain_slots =
                                (listed >= usize::from(recent)).then(|| listed - plain)?;
                            let tag_slots = (cap - listed).checked_sub(usize::from(earlier))?;
                            Some(
                                split_fixed
                                    + optional_facets
                                    + mandatory_plain.min(plain_slots)
                                    + mandatory_tagged.min(tag_slots)
                                    + rare
                                    + chunks(listed)
                                    + chunks(cap - listed),
                            )
                        })
                        .max();
                    let reserved = usize::from(recent) + usize::from(earlier);
                    let partial_split = if may_be_partial
                        && split
                        && mandatory.len() <= cap
                        && reserved <= mandatory_eligible + cap - mandatory.len()
                        && (!earlier || rare > 0 || mandatory_eligible > 0)
                    {
                        let max_unlisted = if rare > 0 {
                            cap
                        } else {
                            mandatory.len().min(cap)
                        };
                        (usize::from(earlier)..=max_unlisted.min(cap - usize::from(recent)))
                            .map(|unlisted| {
                                split_fixed
                                    + optional_facets
                                    + mandatory_plain
                                    + mandatory_tagged
                                    + rare
                                    + chunks(cap - unlisted)
                                    + chunks(unlisted)
                            })
                            .max()
                    } else {
                        None
                    };
                    strict.max(partial_split)
                };
                let without = same_window(false).max(split_direct(false, false));
                let mut most = without.unwrap_or(same_window_fixed);
                if value_sample {
                    let one = same_window(true)
                        .max(split_direct(true, false))
                        .max(split_direct(false, true));
                    // Since the current plan each window with an eligible field takes its sample.
                    let two = split_direct(true, true).filter(|_| current);
                    most = most
                        .max(one.map_or(0, |one| one + 1))
                        .max(two.map_or(0, |two| two + 2));
                }
                most
            } else if may_be_partial && split && !mandatory.is_empty() {
                let max_unlisted = mandatory.len().min(MAX_FIELDS_PER_SOURCE);
                let split_chunks = (0..=max_unlisted)
                    .map(|unlisted| chunks(MAX_FIELDS_PER_SOURCE - unlisted) + chunks(unlisted))
                    .max()
                    .unwrap_or(chunks(MAX_FIELDS_PER_SOURCE));
                let split_most = fixed + facets.len() + split_chunks + usize::from(value_sample);
                let same_most = same_window_fixed
                    + usize::from(split)
                    + facets.len()
                    + chunks(MAX_FIELDS_PER_SOURCE)
                    + usize::from(value_sample);
                split_most.max(same_most)
            } else {
                // A busy listing can include an eligible data field.
                let path_fixed =
                    (same_window_fixed + usize::from(split)).max(if split { fixed } else { 0 });
                path_fixed
                    + facets.len()
                    + chunks(MAX_FIELDS_PER_SOURCE)
                    + usize::from(value_sample)
            };
            // Over a split window only the listing of a small source covers the request window, or,
            // before the current plan, a fallback at the cost of its listing.
            let fewest = if split && !current {
                fixed.min(reused + 1)
            } else {
                reused
            };
            (fewest, most)
        }
        Some(selected) if partial_listing => {
            let sel_plain_count = selected
                .iter()
                .filter(|field| !tagged.contains(field.as_str()))
                .count();
            let legal_tagged_facets = facets
                .iter()
                .filter(|field| tagged.contains(**field) && legal(field))
                .count();
            let requested_plain_facets = facets
                .iter()
                .filter(|field| {
                    !tagged.contains(**field) && r.kind_fields.iter().any(|name| name == **field)
                })
                .count();
            let reused_plain_values = facets
                .iter()
                .filter(|field| {
                    !tagged.contains(**field)
                        && r.kind_fields.iter().any(|name| name == **field)
                        && r.value_fields.iter().any(|name| name == **field)
                })
                .count();
            let illegal_plain_values = facets
                .iter()
                .filter(|field| {
                    !tagged.contains(**field)
                        && !legal(field)
                        && r.kind_fields.iter().any(|name| name == **field)
                        && r.value_fields.iter().any(|name| name == **field)
                })
                .count();
            let reusable_type = usize::from(
                singleton && r.value_fields.iter().any(|field| field == "#type") && legal("#type"),
            );
            let sample =
                usize::from(value_sample && selected.iter().any(|field| sample_eligible(field)));
            let targeted_fixed = 1 + tags.len() + r.value_fields.len() - dataset_values;
            let fewest = targeted_fixed - reusable_type - reused_plain_values
                + requested_plain_facets
                + chunks(sel_plain_count)
                + sample;
            let most = targeted_fixed - illegal_plain_values
                + requested_plain_facets
                + legal_tagged_facets
                + chunks(sel_plain_count)
                + sample;
            (fewest, most)
        }
        Some(selected) => {
            let (sel_tags, sel_plain): (Vec<&String>, Vec<&String>) = selected
                .iter()
                .partition(|field| tagged.contains(field.as_str()));
            // Beside a listing that stopped at its limit, a requested kind takes its facet without
            // being listed. The selection may leave it out when that facet finds no events.
            let unlisted_facet = |field: &str| {
                may_be_partial && r.kind_fields.iter().any(|name| name.as_str() == field)
            };
            let tagged_facets = |unlisted: bool| {
                let measured = |field: &str| legal(field) || unlisted && unlisted_facet(field);
                let tagged = facets.iter().filter(|field| tagged.contains(**field));
                tagged.filter(|field| measured(field)).count()
            };
            let sel_plain_facets = sel_plain
                .iter()
                .filter(|field| facets.contains(&field.as_str()))
                .count();
            let sel_unlisted_facets = sel_plain
                .iter()
                .filter(|field| facets.contains(&field.as_str()) && unlisted_facet(field))
                .count();
            let unsel_plain_facets = facets
                .iter()
                .filter(|field| {
                    !tagged.contains(**field)
                        && (legal(field) || unlisted_facet(field))
                        && !sel_plain.iter().any(|name| name.as_str() == **field)
                })
                .count();
            let has_other_rare = stratified
                && rare_kind_candidates(r, graph).into_iter().any(|field| {
                    !(singleton && field == "#type")
                        && legal(field)
                        && !sel_plain.iter().any(|name| name.as_str() == field)
                });
            let sel_rare = sel_plain
                .iter()
                .any(|field| facets.contains(&field.as_str()) && !values_only(r, field));
            let rare_for = |listed_pf: usize| {
                if stratified && (has_other_rare || sel_rare && listed_pf > 0) {
                    RARE_KIND_LIMIT
                } else {
                    0
                }
            };
            let same_window_low = usize::from(split && !current) + chunks(sel_plain.len());
            // A fallback counts every tag over the request window, so no unlisted one is left.
            let same_window_high = same_window_fixed
                + usize::from(split)
                + tagged_facets(!split)
                + unsel_plain_facets
                + sel_plain_facets
                + listed_rare(rare_for(sel_plain_facets))
                + chunks(sel_plain.len());
            // The selected names are fixed, so a selection with an eligible data field always
            // takes its value sample.
            let sampled = selected
                .iter()
                .filter(|field| sample_eligible(field))
                .count();
            let sample = usize::from(value_sample && sampled > 0);
            let (fewest, most) = if split {
                // Other plain kind facets require their fields to appear in the sample listing, so
                // facet count and split-window population chunks share one assignment.
                let split_high = (0..=sel_plain.len())
                    .map(|listed| {
                        let listed_pf = sel_unlisted_facets
                            + listed.min(sel_plain_facets - sel_unlisted_facets);
                        // Since the current plan each window with an eligible field takes its sample.
                        let samples = usize::from(
                            current && sampled > 1 && (1..sel_plain.len()).contains(&listed),
                        );
                        split_fixed
                            + samples
                            + tagged_facets(true)
                            + unsel_plain_facets
                            + listed_pf
                            + rare_for(listed_pf)
                            + chunks(listed)
                            + chunks(sel_plain.len() - listed + sel_tags.len())
                    })
                    .max()
                    .unwrap_or(fixed);
                // A listed kind candidate takes its facet; left unlisted it is counted over the
                // full window instead. A stratified run's dataset facet and another one with a
                // short dataset listing come from the base measurement.
                let sel_tag_facets = sel_tags
                    .iter()
                    .filter(|field| {
                        facets.contains(&field.as_str()) && field.as_str() != "#event.dataset"
                    })
                    .count();
                let others = sel_plain.len() - sel_plain_facets;
                let split_low = (0..=others)
                    .flat_map(|listed| {
                        (0..=sel_tag_facets).map(move |faceted| {
                            faceted
                                + chunks(listed)
                                + chunks(
                                    others - listed + sel_plain_facets + sel_tag_facets - faceted,
                                )
                        })
                    })
                    .min()
                    .unwrap_or(0);
                (
                    (fixed + split_low).min(reused + same_window_low),
                    split_high.max(same_window_high),
                )
            } else {
                (reused + same_window_low, same_window_high)
            };
            (fewest + sample, most + sample)
        }
    };
    Ok((fewest, most))
}
/// The figures of a checkpoint of the earlier plan, which counted each tag candidate in its own
/// search. The earlier graph is not executed.
pub(crate) fn earlier_plan_searches(r: &DiscoverRequest) -> Option<(u32, Option<u32>)> {
    if r.census {
        return None;
    }
    let (mut low, mut high) = (0, Some(0));
    for s in &r.sources {
        if r.depth == DiscoveryDepth::SourcesOnly {
            low += 1;
            high = high.map(|high| high + 1);
            continue;
        }
        let tag_searches = tag_probes(r, s, Graph::SeparateVolume, false)
            .ok()?
            .iter()
            .map(|p| p.fields.len())
            .sum::<usize>();
        // That plan took the volume, the dataset listing and the field listing separately.
        let fixed = 3 + tag_searches + r.value_fields.len();
        // Fields are measured in chunks, over the sample window, the whole window or both.
        let selected = field_selection(r, s).map(|fields| fields.len().max(1));
        low += fixed + selected.unwrap_or(1).div_ceil(POPULATION_CHUNK);
        high = match (high, selected.or(r.max_population_fields_per_source)) {
            (Some(high), Some(fields)) => {
                // A capped run takes its dataset facet from the base measurement.
                let kinds = record_kind_candidates(r, Graph::Sampleless)
                    .into_iter()
                    .filter(|field| {
                        r.max_population_fields_per_source.is_none() || *field != "#event.dataset"
                    })
                    .count();
                // One more search when the sample window lists no fields, then every kind
                // facet and rare-kind field listing.
                Some(
                    high + fixed
                        + 1
                        + kinds
                        + RARE_KIND_LIMIT
                        + fields.div_ceil(POPULATION_CHUNK)
                        + 1,
                )
            }
            _ => None,
        };
    }
    let count = |searches: usize| u32::try_from(searches).unwrap_or(u32::MAX);
    Some((count(low), high.map(count)))
}

/// List the reachable, unanswered measurements using the same builders as execution.
pub fn frontier(
    r: &DiscoverRequest,
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<Vec<Probe>, Diagnostic> {
    frontier_with_policy(&r.clone().normalize_inputs()?, answered, true)
}

/// Sources whose accepted volume answer is zero, in request order. Only the exact first search
/// of each source, over the request window, counts.
pub fn quiet_sources(
    r: &DiscoverRequest,
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<Vec<Scope>, Diagnostic> {
    quiet_sources_by(r, answered, Graph::Current, volume_probe)
}
/// The quiet sources of a checkpoint of `bounded-discovery-v5` through `bounded-discovery-v7`,
/// whose census asked for no time.
pub(crate) fn earlier_quiet_sources(
    r: &DiscoverRequest,
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<Vec<Scope>, Diagnostic> {
    quiet_sources_by(r, answered, Graph::WideListing, |r, s| {
        volume_probe_for(r, s, Graph::WideListing)
    })
}
/// The quiet sources of a checkpoint of a plan before `bounded-discovery-v5`, which counted
/// every source's volume in a search of its own.
pub(crate) fn counted_quiet_sources(
    r: &DiscoverRequest,
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<Vec<Scope>, Diagnostic> {
    quiet_sources_by(r, answered, Graph::SeparateVolume, count_probe)
}
fn quiet_sources_by(
    r: &DiscoverRequest,
    answered: &BTreeMap<String, Vec<Value>>,
    graph: Graph,
    first_search: fn(&DiscoverRequest, &Scope) -> Result<Probe, Diagnostic>,
) -> Result<Vec<Scope>, Diagnostic> {
    let mut sources = r.sources.clone();
    if r.census {
        let Some(rows) = answered.get(&probe_id(r.repository(), &census_probe(r, graph)?)) else {
            return Ok(vec![]);
        };
        census_sources(rows, &mut sources)?;
    }
    let mut quiet = Vec::new();
    for s in sources {
        let p = first_search(r, &s)?;
        if let Some(rows) = answered.get(&probe_id(r.repository(), &p))
            && base_measurement(&p.kind, rows)?.0 == 0
        {
            quiet.push(s);
        }
    }
    Ok(quiet)
}

pub(crate) fn frontier_with_policy(
    r: &DiscoverRequest,
    answered: &BTreeMap<String, Vec<Value>>,
    sparse_fieldset_fallback: bool,
) -> Result<Vec<Probe>, Diagnostic> {
    validate_request(r)?;
    let id = |p: &Probe| probe_id(r.repository(), p);
    let mut sources = r.sources.clone();
    if r.census {
        let p = census_probe(r, Graph::Current)?;
        let Some(rows) = answered.get(&id(&p)) else {
            return Ok(vec![p]);
        };
        if r.scout_only {
            validate_scout_rows(rows)?;
            return Ok(vec![]);
        }
        census_sources(rows, &mut sources)?;
    }
    if sources.len() > 100 {
        return Err(fail(
            "More than 100 sources require an explicitly narrowed discovery run.",
        ));
    }
    // Every source's volume comes first, so a quiet source costs one search and nothing more.
    let mut pending = Vec::new();
    let mut live = Vec::new();
    for s in &sources {
        validate_scope(s)?;
        let p = volume_probe(r, s)?;
        match answered.get(&id(&p)) {
            Some(rows) => {
                let (volume, datasets) = volume_measurement(&p, rows)?;
                if volume > 0 {
                    live.push((s, volume, datasets));
                }
            }
            None => pending.push(p),
        }
    }
    if !pending.is_empty() {
        return Ok(pending);
    }
    if live.is_empty() {
        return Err(fail(ALL_QUIET_SOURCES));
    }
    if r.depth == DiscoveryDepth::SourcesOnly {
        return Ok(pending);
    }
    // Then every live source's listing, so an empty one fails before dependent searches.
    let mut listed = Vec::new();
    for (s, volume, datasets) in live {
        let (fields, full_window, listing_partial, listing_skipped) =
            if targeted_listing_skipped(r, s) {
                (Vec::new(), true, false, true)
            } else {
                let (listing, mut full_window) = first_listing(r, s, Graph::Current, volume)?;
                let Some(mut parsed) = answered
                    .get(&id(&listing))
                    .map(|rows| fieldset_listing(&listing.query, rows))
                    .transpose()?
                else {
                    pending.push(listing);
                    continue;
                };
                if sparse_fieldset_fallback && !full_window && parsed.fields.is_empty() {
                    let fallback = sparse_fieldset_probe(r, s, Graph::Current)?;
                    let Some(rows) = answered.get(&id(&fallback)) else {
                        pending.push(fallback);
                        continue;
                    };
                    parsed = fieldset_listing(&fallback.query, rows)?;
                    full_window = true;
                }
                if parsed.fields.is_empty() {
                    return Err(fail(EMPTY_FIELD_LISTING));
                }
                (parsed.fields, full_window, parsed.partial, false)
            };
        let mut known_observed: BTreeSet<String> = fields.iter().cloned().collect();
        if record_kind_candidates(r, Graph::Current).contains(&"#event.dataset")
            && datasets.iter().any(|(_, count)| *count > 0)
        {
            known_observed.insert("#event.dataset".into());
        }
        validate_mandatory_population(r, s, &known_observed, listing_partial)?;
        listed.push((
            s,
            datasets,
            fields,
            full_window,
            listing_partial,
            listing_skipped,
        ));
    }
    if !pending.is_empty() {
        return Ok(pending);
    }
    for (s, datasets, fields, full_window, listing_partial, listing_skipped) in listed {
        match stratified_source(
            r,
            s,
            Graph::Current,
            &fields,
            full_window,
            listing_partial,
            listing_skipped,
            &datasets,
            answered,
        )? {
            SourceProgress::Pending(probes) => pending.extend(probes),
            SourceProgress::Complete(measured) => {
                let mut values = value_sample_probes(r, s, &measured, full_window)?;
                values.extend(value_probes(
                    r,
                    s,
                    Graph::Current,
                    &fields,
                    &measured,
                    full_window,
                    measured.listing_partial || listing_skipped,
                    answered,
                )?);
                pending.extend(unanswered(r, &values, answered));
            }
        }
    }
    Ok(pending)
}

fn requested_kind_and_value_fields(r: &DiscoverRequest) -> BTreeSet<String> {
    r.kind_fields
        .iter()
        .chain(&r.value_fields)
        .cloned()
        .collect()
}

fn validate_partial_mandatory_cap(r: &DiscoverRequest) -> Result<(), Diagnostic> {
    if !r.partial_listing {
        return Ok(());
    }
    let mandatory_count = requested_kind_and_value_fields(r).len();
    let limit = r
        .max_population_fields_per_source
        .unwrap_or(MAX_FIELDS_PER_SOURCE);
    let has_unselected = r.census || r.sources.iter().any(|s| field_selection(r, s).is_none());
    if has_unselected && mandatory_count > limit {
        return Err(fail(
            "Population cap cannot include all requested kind/value fields under partial listing.",
        ));
    }
    Ok(())
}

fn validate_mandatory_population(
    r: &DiscoverRequest,
    s: &Scope,
    observed: &BTreeSet<String>,
    listing_partial: bool,
) -> Result<BTreeSet<String>, Diagnostic> {
    let unselected = field_selection(r, s).is_none();
    let limit = match r.max_population_fields_per_source {
        Some(limit) => limit,
        None if listing_partial && unselected => MAX_FIELDS_PER_SOURCE,
        None => return Ok(BTreeSet::new()),
    };
    let mandatory = r
        .kind_fields
        .iter()
        .chain(&r.value_fields)
        .filter(|field| observed.contains(*field) || (listing_partial && unselected))
        .cloned()
        .collect::<BTreeSet<_>>();
    if unselected && mandatory.len() > limit {
        return Err(fail(
            "Population cap cannot include all observed requested kind/value fields.",
        ));
    }
    if let Some(fields) = field_selection(r, s)
        && mandatory.iter().any(|field| !fields.contains(field))
    {
        return Err(fail(
            "Explicit population selections must include observed requested kind/value fields.",
        ));
    }
    Ok(mandatory)
}

/// The field listing of a source over a request window longer than the sample window.
fn sparse_fieldset_probe(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
) -> Result<Probe, Diagnostic> {
    if environment::parse_time(&r.end)? - environment::parse_time(&r.start)?
        <= time::Duration::minutes(15)
    {
        return Err(fail(EMPTY_FIELD_LISTING));
    }
    match listing_rows(r, graph) {
        Some(rows) => checked_probe(
            r,
            s,
            "fieldset",
            bounded_fieldset_query(s, vec![], rows)?,
            false,
            vec![],
            None,
        ),
        None => probe(r, s, "fieldset", "fieldset()", false, vec![], None),
    }
}
/// One search for the count, owners and, for field runs, source tags.
fn volume_probe(r: &DiscoverRequest, s: &Scope) -> Result<Probe, Diagnostic> {
    volume_probe_for(r, s, Graph::Current)
}
fn volume_probe_for(r: &DiscoverRequest, s: &Scope, graph: Graph) -> Result<Probe, Diagnostic> {
    if r.depth == DiscoveryDepth::SourcesOnly {
        if graph == Graph::Current {
            return probe(
                r,
                s,
                "volume",
                "stats([count(as=events), collect([#repo.cid], limit=1000)])",
                false,
                vec![],
                None,
            );
        }
        return count_probe(r, s);
    }
    probe(
        r,
        s,
        "volume-dataset",
        if graph == Graph::Current {
            "stats([count(as=total), groupBy([#repo, #type, #Vendor, #event.module, #event.dataset], function=[count(as=events), collect([#repo.cid], limit=1000)], limit=max)])"
        } else {
            "stats([count(as=total), groupBy([#event.dataset], function=count(as=events), limit=max)])"
        },
        false,
        vec![],
        None,
    )
}
/// Earlier plans counted events without collecting owners.
fn count_probe(r: &DiscoverRequest, s: &Scope) -> Result<Probe, Diagnostic> {
    probe(r, s, "volume", "count(as=events)", false, vec![], None)
}
/// The first field listing of a source with `volume` events, and whether it covers a request
/// window longer than the sample window.
fn first_listing(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
    volume: u64,
) -> Result<(Probe, bool), Diagnostic> {
    let whole = graph == Graph::Current
        && volume <= WHOLE_LISTING_EVENTS
        && window(r, true)? != window(r, false)?;
    let listing = if whole {
        sparse_fieldset_probe(r, s, graph)?
    } else {
        fieldset_probe(r, s, graph)?
    };
    Ok((listing, whole))
}
/// The field listing of a source over the sample window.
fn fieldset_probe(r: &DiscoverRequest, s: &Scope, graph: Graph) -> Result<Probe, Diagnostic> {
    match listing_rows(r, graph) {
        Some(rows) => checked_probe(
            r,
            s,
            "fieldset",
            bounded_fieldset_query(s, vec![], rows)?,
            true,
            vec![],
            None,
        ),
        None => probe(r, s, "fieldset", "fieldset()", true, vec![], None),
    }
}
/// A rare-kind field listing over the full request window.
fn kind_fieldset_probe(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
    field: &str,
    value: Option<&str>,
) -> Result<Probe, Diagnostic> {
    if let Some(rows) = listing_rows(r, graph) {
        let filter = match value {
            Some(value) => Predicate::Eq {
                field: field.into(),
                value: Scalar::Text(value.into()),
            },
            None => Predicate::Exists {
                field: field.into(),
                present: false,
            },
        };
        checked_probe(
            r,
            s,
            "kind-fieldset",
            bounded_fieldset_query(s, vec![filter], rows)?,
            false,
            vec![],
            Some(field.into()),
        )
    } else {
        let filter = match value {
            Some(value) => literal_filter(field, value)?,
            None => missing_filter(field)?,
        };
        probe(
            r,
            s,
            "kind-fieldset",
            &format!("{filter} | fieldset()"),
            false,
            vec![],
            Some(field.into()),
        )
    }
}
struct Run<'a, B> {
    backend: &'a mut B,
    request: &'a DiscoverRequest,
    deadline: Option<Instant>,
    saved_captures: Option<&'a BTreeMap<String, Capture>>,
    origin: Origin,
    sparse_fieldset_fallback: bool,
    graph: Graph,
    /// Give a search the backend has no answer to a plain one. See `rehearse`.
    rehearsal: bool,
    searches: usize,
    /// Its captures hold an answer once for each source that uses it. See `into_report`.
    report: DiscoverReport,
}
impl<B: SearchBackend> Run<'_, B> {
    /// The report with one capture for each search, under the probe that asked for it first.
    fn into_report(mut self) -> DiscoverReport {
        let mut searches = BTreeSet::new();
        let captures = &mut self.report.captures;
        captures.retain(|c| searches.insert(c.probe.search().map(str::to_owned)));
        self.report
    }

    /// Whether a capture lists the fields of the sample window only, for a longer request window.
    fn is_sampled_listing(&self, capture: &Capture) -> bool {
        self.graph == Graph::Current
            && capture.probe.kind == "fieldset"
            && !capture.receipt.events.is_empty()
            && window(self.request, false).is_ok_and(|(start, _)| capture.probe.start != start)
    }

    fn provenance(&self, index: usize) -> Value {
        let capture = &self.report.captures[index];
        let source = source_id(&capture.probe.source);
        let partial = is_partial_fieldset_capture(capture);
        let sampled = self.is_sampled_listing(capture);
        let short = listing_limit(&capture.probe.query) == Some(SHORT_LISTING_ROWS);
        let mut record = json!({
            "id":format!("{}{}:{}:{}:{index}", self.origin.id_prefix(), compact(&capture.retrieved_at), source.trim_start_matches("env:repo:"), capture.probe.kind),
            "source_type":self.origin.source_type(), "canonical_source":self.origin.canonical_source(),
            "retrieved_at":capture.retrieved_at,"redaction_status":"none",
            "coverage_status": if partial { "partial" } else { self.origin.coverage() },
            "observation_window":format!("{}/{}",capture.probe.start,capture.probe.end),
            "notes": if partial {
                let limit = if short {
                    format!("reached the {SHORT_LISTING_ROWS}-row sentinel and retained at most {MAX_FIELDS_PER_SOURCE} sorted distinct names")
                } else {
                    format!("stopped after {} names", capture.receipt.events.len())
                };
                format!(
                    "{} Bounded field listing {limit}; omitted fields are not proven absent.",
                    self.origin.notes()
                )
            } else if sampled {
                format!(
                    "{} This field list covers only the last 15 minutes of the window. Fields that occur only earlier are missing from it.",
                    self.origin.notes()
                )
            } else {
                self.origin.notes().to_string()
            }
        });
        // `bounded-discovery-v6` also recorded the limit of a complete listing.
        if partial || short {
            record["sampling"] = json!({
                "method": PARTIAL_LISTING_METHOD,
                "budget": if short { SHORT_LISTING_BUDGET } else { PARTIAL_LISTING_BUDGET }
            });
        }
        record
    }

    fn execute(&mut self, probe: Probe) -> Result<Vec<Value>, Diagnostic> {
        let mut captures = self.report.captures.iter();
        if let Some(capture) = captures.find(|c| c.probe.search() == probe.search()) {
            // Two sources can need the same search: the fields of a type are also the fields of
            // that rare kind of its repository.
            let mut capture = capture.clone();
            capture.probe = probe;
            let rows = capture.receipt.events.clone();
            self.report.captures.push(capture);
            return Ok(rows);
        }
        if self.searches >= self.request.max_queries as usize {
            return Err(fail(
                "Discovery budget exhausted; the working pack must remain unchanged.",
            ));
        }
        self.searches += 1;
        if let Some(captures) = self.saved_captures {
            let id = probe_id(self.request.repository(), &probe);
            let capture = captures
                .get(&id)
                .ok_or_else(|| fail("The next native measurement has no saved capture."))?;
            if capture.probe != probe {
                return Err(fail("Saved native capture differs from its issued probe."));
            }
            crate::network::validate_complete_native_receipt(&capture.receipt)?;
            check_measurement(&probe, &capture.receipt.events)?;
            capture_key(capture)?;
            self.report.captures.push(capture.clone());
            return Ok(capture.receipt.events.clone());
        }
        let deadline =
            self.deadline.expect("live execution has a deadline") + self.backend.cleanup_time();
        if Instant::now() >= deadline {
            return Err(fail(
                "Discovery budget exhausted; the working pack must remain unchanged.",
            ));
        }
        if CANCELLED.load(Ordering::Relaxed) {
            return Err(Diagnostic::error("CANCELLED", "Discovery cancelled."));
        }
        let timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(180));
        let mut receipt = run_job_with_bounds(
            self.backend,
            self.request.repository(),
            &probe.query,
            &probe.start,
            &probe.end,
            &JobPolicy {
                timeout,
                ..JobPolicy::default()
            },
            false,
        );
        if self.rehearsal && receipt.completion != "complete" {
            receipt.job_id = Some(REHEARSAL.into());
            receipt.completion = "complete".into();
            receipt.cleanup = "delegated".into();
            receipt.events = rehearsed_rows(&probe);
        }
        let capture = self.report.captures.push_mut(Capture {
            probe,
            retrieved_at: receipt
                .job_id
                .as_deref()
                .and_then(|job| self.backend.observed_at(job))
                .unwrap_or_else(timestamp),
            receipt,
        });
        let receipt = &capture.receipt;
        self.backend
            .checkpoint(self.request.repository(), receipt, &capture.retrieved_at)?;
        if receipt.completion == "complete" && receipt.cleanup_complete() {
            check_measurement(&capture.probe, &receipt.events)?;
            capture_key(capture)?;
            Ok(receipt.events.clone())
        } else {
            Err(receipt
                .diagnostic
                .clone()
                .unwrap_or_else(|| fail("Incomplete search evidence or unconfirmed search cleanup; no further measurement or pack activation is allowed.")))
        }
    }
    /// Measure a listed source, adding each answer its later measurements depend on to
    /// `answered`.
    #[allow(clippy::too_many_arguments)]
    fn measure_source(
        &mut self,
        source: &Scope,
        fields: Vec<String>,
        full_window: bool,
        listing_partial: bool,
        listing_skipped: bool,
        datasets: &[(String, u64)],
        answered: &mut BTreeMap<String, Vec<Value>>,
    ) -> Result<SourceMeasurements, Diagnostic> {
        if stratified(self.request, self.graph) {
            loop {
                match stratified_source(
                    self.request,
                    source,
                    self.graph,
                    &fields,
                    full_window,
                    listing_partial,
                    listing_skipped,
                    datasets,
                    answered,
                )? {
                    SourceProgress::Complete(measured) => return Ok(*measured),
                    SourceProgress::Pending(probes) => {
                        for p in probes {
                            let id = probe_id(self.request.repository(), &p);
                            let rows = self.execute(p)?;
                            answered.insert(id, rows);
                        }
                    }
                }
            }
        }
        let listing_incomplete = listing_partial || listing_skipped;
        let mut measured =
            sampled_measurements(self.request, source, fields, full_window, listing_partial)?;
        for p in tag_probes(self.request, source, self.graph, full_window)? {
            let rows = self.execute(p.clone())?;
            population_counts(&p, &rows, &mut measured.tags)?;
        }
        measured.tag_window = Some(window(self.request, !full_window)?);
        for p in selected_population_probes(self.request, source, self.graph, &measured)? {
            let rows = self.execute(p.clone())?;
            population_counts(&p, &rows, &mut measured.population)?;
        }
        reuse_tag_counts(self.request, &mut measured)?;
        let sampled = measured.fieldset_seen.iter().cloned().collect::<Vec<_>>();
        for p in record_kind_probes(
            self.request,
            source,
            self.graph,
            &sampled,
            &measured.tags,
            answered,
            listing_incomplete,
            full_window,
        )? {
            let id = probe_id(self.request.repository(), &p);
            let rows = self.execute(p)?;
            answered.insert(id, rows);
        }
        for facet in kind_facets(
            self.request,
            source,
            self.graph,
            &sampled,
            &measured.tags,
            answered,
            listing_incomplete,
            full_window,
        )? {
            if !listing_incomplete || !facet.values.is_empty() {
                measured.record_kinds.push(facet.metadata(self.request));
            }
        }
        Ok(measured)
    }
    fn measure(&mut self) -> Result<Pack, Diagnostic> {
        let mut sources = self.request.sources.clone();
        let mut census = BTreeMap::new();
        // The time of the newest event of each source that the census found.
        let mut newest = BTreeMap::<String, Option<String>>::new();
        if self.request.census {
            let p = census_probe(self.request, self.graph)?;
            let id = probe_id(self.request.repository(), &p);
            let rows = self.execute(p)?;
            census_sources(&rows, &mut sources)?;
            for row in &rows {
                let last = newest.entry(source_id(&census_scope(row))).or_default();
                let (start, end) = (&self.request.start, &self.request.end);
                let time = row.get("last_event");
                let time = time.and_then(|time| last_event(time, start, end));
                *last = last.take().max(time);
            }
            census.insert(id, rows);
        }
        if sources.is_empty() {
            return Err(fail(
                "Census returned no sources; no empty replacement was activated.",
            ));
        }
        if sources.len() > 100 {
            return Err(fail(
                "More than 100 sources require an explicitly narrowed discovery run.",
            ));
        }
        // A run of an earlier plan and a replay go on as before.
        if self.graph == Graph::Current && self.saved_captures.is_none() {
            check_census(self.request, &census, 0)?;
        }
        // A source whose volume is zero takes no further search and stays out of the pack.
        let (mut live, mut bases) = (Vec::new(), Vec::new());
        for s in &sources {
            validate_scope(s)?;
            let p = volume_probe_for(self.request, s, self.graph)?;
            let id = probe_id(self.request.repository(), &p);
            let kind = p.kind.clone();
            let rows = self.execute(p)?;
            let (volume, datasets) = base_measurement(&kind, &rows)?;
            if volume > 0 {
                live.push(s.clone());
                bases.push((id, rows, volume, datasets));
            }
        }
        if live.is_empty() {
            return Err(fail(ALL_QUIET_SOURCES));
        }
        let sources = live;
        // Every live source is listed before any source's dependent measurements.
        let mut listings = Vec::new();
        for (s, (base, rows, volume, datasets)) in sources.iter().zip(bases) {
            let mut fields = Vec::new();
            let mut answered = BTreeMap::from([(base, rows)]);
            let mut full_window = false;
            let mut listing_partial = false;
            let mut listing_skipped = false;
            if self.request.depth != DiscoveryDepth::SourcesOnly {
                if targeted_listing_skipped(self.request, s) {
                    full_window = true;
                    listing_skipped = true;
                } else {
                    let (p, whole) = first_listing(self.request, s, self.graph, volume)?;
                    full_window = whole;
                    let id = probe_id(self.request.repository(), &p);
                    let rows = self.execute(p.clone())?;
                    let mut parsed = fieldset_listing(&p.query, &rows)?;
                    answered.insert(id, rows);
                    if self.sparse_fieldset_fallback && !full_window && parsed.fields.is_empty() {
                        let p = sparse_fieldset_probe(self.request, s, self.graph)?;
                        let id = probe_id(self.request.repository(), &p);
                        let rows = self.execute(p.clone())?;
                        parsed = fieldset_listing(&p.query, &rows)?;
                        answered.insert(id, rows);
                        full_window = true;
                    }
                    if parsed.fields.is_empty() {
                        return Err(fail(EMPTY_FIELD_LISTING));
                    }
                    fields = parsed.fields;
                    listing_partial = parsed.partial;
                }
                let mut known_observed: BTreeSet<String> = fields.iter().cloned().collect();
                if datasets.iter().any(|(_, count)| *count > 0)
                    && record_kind_candidates(self.request, self.graph).contains(&"#event.dataset")
                {
                    known_observed.insert("#event.dataset".into());
                }
                validate_mandatory_population(self.request, s, &known_observed, listing_partial)?;
            }
            listings.push((
                datasets,
                fields,
                full_window,
                listing_partial,
                listing_skipped,
                answered,
            ));
        }
        let mut data = PackData::default();
        for (s, (datasets, listing, full_window, listing_partial, listing_skipped, mut answered)) in
            sources.into_iter().zip(listings)
        {
            let measured = if self.request.depth == DiscoveryDepth::SourcesOnly {
                sampled_measurements(self.request, &s, vec![], false, false)?
            } else {
                self.measure_source(
                    &s,
                    listing.clone(),
                    full_window,
                    listing_partial,
                    listing_skipped,
                    &datasets,
                    &mut answered,
                )?
            };
            let SourceMeasurements {
                fields,
                fieldset_seen,
                population,
                record_kinds,
                listing_partial: measured_partial,
                ..
            } = &measured;
            let listing_incomplete = *measured_partial || listing_skipped;
            let datasets = datasets
                .into_iter()
                .map(|(value, _)| value)
                .collect::<Vec<_>>();
            // Value shapes by namespaced field, from the samples and positive value facet rows.
            let mut shapes = BTreeMap::new();
            for p in value_sample_probes(self.request, &s, &measured, full_window)? {
                let rows = self.execute(p.clone())?;
                sample_shapes(&p, &rows, &mut shapes);
            }
            let sid = source_id(&s);
            let source_window = format!("{}/{}", self.request.start, self.request.end);
            let selected = population.keys().cloned().collect();
            let current_plan = source_uses_tag_batch_policy(&self.report.captures, &s);
            let measurements =
                field_captures_for(&self.report.captures, &s, Some(&selected), current_plan)?;
            let base = volume_probe_for(self.request, &s, self.graph)?;
            let volume = self
                .report
                .captures
                .iter()
                .position(|capture| capture.probe == base)
                .expect("completed source has a volume capture");
            let source_provenance = self.provenance(volume);
            let source_pid = source_provenance["id"].clone();
            let mut partial_pids = Vec::new();
            for (index, capture) in self
                .report
                .captures
                .iter()
                .enumerate()
                .filter(|(_, capture)| capture.probe.source == s)
            {
                let proof = self.provenance(index);
                if is_partial_fieldset_capture(capture) {
                    partial_pids.push(proof["id"].clone());
                }
                data.provenance.push(proof);
            }
            let contract = self
                .request
                .contracts
                .iter()
                .find(|c| c.source == s)
                .map(|c| c.contract.clone());
            let contract_pid = contract.as_ref().map(|c| {
                let digest = sha256_hex(&serde_json::to_vec(c).unwrap());
                format!(
                    "prov:contract:{}:{}",
                    compact(&c.retrieved_at),
                    &digest[..16]
                )
            });
            if let (Some(c), Some(cpid)) = (&contract, &contract_pid)
                && !data.provenance.iter().any(|p| p["id"] == *cpid)
            {
                data.provenance.push(json!({"id":cpid,"source_type":"manual-curation","canonical_source":"Explicit parser contract supplied by the operator","retrieved_at":c.retrieved_at,"source_hash":c.source_hash,"redaction_status":"none","coverage_status":"declared-only","notes":"Declaration evidence retains its original date; search observations do not re-review it."}));
            }
            let mut source = json!({"id":sid,"kind":if s.repo.is_some(){"repo"}else{"source"},"name":s.type_.as_ref().or(s.repo.as_ref()).unwrap(),"inventory_status":"observed-only","selectors":{"repo":s.repo,"type":s.type_},"relationship":{"datasets":datasets},"evidence":{"declared":contract.is_some(),"observed":true,"observation_window":source_window},"provenance_ids":[source_pid]});
            for pid in &partial_pids {
                let ids = source["provenance_ids"].as_array_mut().unwrap();
                if !ids.contains(pid) {
                    ids.push(pid.clone());
                }
            }
            if listing_skipped {
                let omitted_pid = format!(
                    "{}{}:{}:fieldset-omitted:{volume}",
                    self.origin.id_prefix(),
                    compact(&self.report.captures[volume].retrieved_at),
                    sid.trim_start_matches("env:repo:"),
                );
                data.provenance.push(json!({
                    "id": omitted_pid,
                    "source_type": self.origin.source_type(),
                    "canonical_source": self.origin.canonical_source(),
                    "retrieved_at": self.report.captures[volume].retrieved_at,
                    "redaction_status": "none",
                    "coverage_status": "incomplete",
                    "observation_window": source_window,
                    "sampling": {
                        "method": TARGETED_LISTING_OMITTED_METHOD,
                        "budget": TARGETED_LISTING_OMITTED_BUDGET
                    },
                    "notes": "Targeted population discovery ran without a field listing; listing coverage for this source is unknown and omitted fields are not proven absent."
                }));
                source["provenance_ids"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(omitted_pid));
            }
            if let Some(Some(last)) = newest.get(&sid) {
                source["evidence"]["last_event"] = json!(last);
            }
            if self.request.depth == DiscoveryDepth::SourcesOnly {
                source["evidence"]["discovery_depth"] = json!("sources-only");
            }
            if self.request.depth != DiscoveryDepth::SourcesOnly {
                source["evidence"]["measured_fields"] =
                    json!(population.keys().collect::<Vec<_>>());
            }
            let mut record_kinds = record_kinds.clone();
            for field in ["#Vendor", "#event.module"] {
                if !record_kinds.iter().any(|kind| kind["field"] == field)
                    && let Some(facet) =
                        grouped_tag(&self.report.captures[volume].receipt.events, field)?
                {
                    record_kinds.push(facet.metadata(self.request));
                }
            }
            if self.graph == Graph::Current {
                let whole = measured.tag_window.as_ref() == Some(&window(self.request, false)?);
                for (field, (count, _)) in &measured.tags {
                    // A sample cannot prove absence. The grouped volume search covers the whole window.
                    let grouped = matches!(
                        field.as_str(),
                        "#Vendor" | "#event.module" | "#event.dataset"
                    );
                    if !whole && !grouped
                        || *count > 0
                        || population.get(field).is_some_and(|(n, _)| *n > 0)
                        || field == "#event.dataset" && !datasets.is_empty()
                        || field == "#type" && s.type_.is_some()
                        || record_kinds.iter().any(|kind| kind["field"] == *field)
                    {
                        continue;
                    }
                    record_kinds.push(json!({"field":field, "values":[], "truncated":false}));
                }
            }
            if !record_kinds.is_empty() {
                source["relationship"]["record_kinds"] = json!(record_kinds);
            }
            if let Some(c) = &contract {
                source["parser_contract"] = serde_json::to_value(c).unwrap();
                source["inventory_status"] = json!("reconciled");
                source["provenance_ids"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(contract_pid));
            }
            data.sources.push(source);
            let mut listing_capture = BTreeMap::new();
            let mut left_out = BTreeSet::new();
            for (index, capture) in
                self.report
                    .captures
                    .iter()
                    .enumerate()
                    .filter(|(_, capture)| {
                        capture.probe.source == s
                            && matches!(capture.probe.kind.as_str(), "fieldset" | "kind-fieldset")
                    })
            {
                let listing = fieldset_listing(&capture.probe.query, &capture.receipt.events)?;
                left_out.extend(listing.left_out);
                for field in listing.fields {
                    listing_capture.entry(field).or_insert(index);
                }
            }
            if !left_out.is_empty() {
                self.report
                    .diagnostics
                    .push(left_out_notice(&sid, &left_out));
            }
            let mut namespace_fields: BTreeSet<(String, bool)> = fields
                .iter()
                .chain(fieldset_seen)
                .chain(measurements.keys())
                .map(|f| {
                    (
                        f.strip_prefix('#').unwrap_or(f).to_string(),
                        f.starts_with('#'),
                    )
                })
                .collect();
            if let Some(c) = &contract {
                for f in &c.declared_fields {
                    namespace_fields.insert((
                        f.strip_prefix('#').unwrap_or(f).into(),
                        c.fields_to_tag.contains(f) || f.starts_with('#'),
                    ));
                }
            }
            for (path, is_tag) in namespace_fields {
                let original = if is_tag {
                    format!("#{path}")
                } else {
                    path.clone()
                };
                let measurement = measurements.get(&original);
                let observed = measurement.map(|(_, observed, _)| *observed);
                let declaration = contract
                    .as_ref()
                    .and_then(|c| contract_field(c, &path, is_tag));
                let declared = contract.as_ref().map(|_| declaration.is_some());
                let rate = measurement.and_then(|(_, _, rate)| *rate);
                let seen = fieldset_seen.contains(&original);
                let capture = measurement.map(|(index, _, _)| *index).or_else(|| {
                    seen.then(|| listing_capture.get(&original).copied())
                        .flatten()
                });
                let field_window = capture.map(|index| {
                    format!(
                        "{}/{}",
                        self.report.captures[index].probe.start,
                        self.report.captures[index].probe.end
                    )
                });
                let is_array = contract.as_ref().zip(declaration).map(|(c, field)| {
                    c.array_fields
                        .iter()
                        .any(|array| array == field || array == &path)
                });
                let mut provenance = Vec::new();
                if let Some(index) = capture {
                    provenance.push(self.provenance(index)["id"].clone());
                }
                if declared == Some(true)
                    && let Some(cpid) = &contract_pid
                {
                    provenance.push(json!(cpid));
                }
                if provenance.is_empty() {
                    return Err(fail(
                        "A field has neither observation nor declaration evidence.",
                    ));
                }
                let mut record = json!({"id":field_id(&sid,&path,is_tag),"source_id":sid,"path":path,"data_type":"unknown","is_tag":is_tag,"is_array":is_array,"evidence_kind":if measurement.is_some(){"observed"}else if seen{"documented"}else{"declared"},"observation_window":field_window,"coverage":{"declared":declared,"observed":observed,"rate":rate},"provenance_ids":provenance});
                if let Some(tags) = shapes.get(&original) {
                    add_value_shapes(&mut record, tags);
                }
                data.fields.push(record);
            }
            for sample in value_sources(
                self.request,
                &s,
                self.graph,
                &listing,
                &measured,
                full_window,
                listing_incomplete,
                &answered,
            )? {
                // Reused kind evidence already has its capture among the source's provenance.
                let (f, rows, capture, searched) = match sample {
                    ValueSource::Search(p) => {
                        let f = p.field.clone().expect("value probe has a name");
                        let rows = self.execute(p)?;
                        (f, rows, self.report.captures.len() - 1, true)
                    }
                    ValueSource::Kind {
                        field,
                        values,
                        proof,
                    } => {
                        let count_field = facet_count_field(&field);
                        let rows = values
                            .into_iter()
                            .map(|(value, count)| json!({field.as_str():value, count_field:count}))
                            .collect();
                        let capture = self
                            .report
                            .captures
                            .iter()
                            .position(|capture| capture.probe == proof)
                            .expect("reused kind evidence has a capture");
                        (field, rows, capture, false)
                    }
                };
                let tag = f.starts_with('#');
                let path = f.strip_prefix('#').unwrap_or(&f);
                let fid = field_id(&sid, path, tag);
                if rows.is_empty() {
                    continue;
                }
                let field_allows_values = data.fields.iter().any(|v| {
                    v["id"] == fid
                        && (v["coverage"]["observed"] != Value::Bool(false)
                            || v["coverage"]["declared"] == Value::Bool(true))
                });
                let proof = self.provenance(capture);
                let pid = proof["id"].clone();
                let count_field = facet_count_field(&f);
                let mut tags = vec![];
                let mut recorded = false;
                for row in rows {
                    let value = row
                        .get(&f)
                        .filter(|v| !v.is_array() && !v.is_object())
                        .ok_or_else(|| fail("Value facet omitted its typed scalar field."))?;
                    if number(row.get(count_field))? == 0 {
                        continue;
                    }
                    if !field_allows_values {
                        // An event can arrive between the count and this later search.
                        self.report.diagnostics.push(Diagnostic::warning(
                            "DISCOVERY_VALUES_NOT_APPLIED",
                            format!(
                                "Source {sid} field {f}: the value search found values, but the earlier searches of this run did not see the field. The map leaves the values out. Run discovery again to measure the field. If `population_fields` leaves the field out for this source, add it there, within `max_population_fields_per_source`."
                            ),
                        ));
                        break;
                    }
                    if let Some(tag) = crate::value_shapes::classify(value) {
                        crate::value_shapes::insert(&mut tags, tag);
                    }
                    let value_hash = sha256_hex(&serde_json::to_vec(&(&f, value)).unwrap());
                    data.values.push(json!({"id":format!("env:value:{}:{}",sid.trim_start_matches("env:repo:"),&value_hash[..16]),"field_id":fid,"value_kind":"sample","value":value,"vocabulary":"sampled","evidence_kind":"observed","provenance_ids":[pid]}));
                    recorded = true;
                }
                if recorded && searched {
                    data.provenance.push(proof);
                }
                if let Some(record) = data.fields.iter_mut().find(|v| v["id"] == fid) {
                    add_value_shapes(record, &tags);
                }
            }
            if !partial_pids.is_empty() {
                let requested = requested_kind_and_value_fields(self.request);
                let out_of_sample: Vec<&str> = requested
                    .iter()
                    .filter(|field| !fieldset_seen.contains(*field))
                    .map(String::as_str)
                    .collect();
                let unobserved: Vec<&str> = requested
                    .iter()
                    .filter(|field| {
                        measurements
                            .get(*field)
                            .is_some_and(|(_, observed, _)| !*observed)
                    })
                    .map(String::as_str)
                    .collect();
                let mut details = vec![format!(
                    "Source {sid} can have more field names than its field listing returned. The map lists {} of its names, and this run measured {} of them.",
                    fieldset_seen.len(),
                    population.len()
                )];
                if !out_of_sample.is_empty() {
                    details.push(format!(
                        "Requested fields measured outside the retained listing: {}.",
                        out_of_sample.join(", ")
                    ));
                }
                if !unobserved.is_empty() {
                    details.push(format!(
                        "Requested fields unobserved in the window: {}.",
                        unobserved.join(", ")
                    ));
                }
                details.push("Omitted fields are not proven absent.".into());
                self.report.diagnostics.push(Diagnostic::warning(
                    "DISCOVERY_PARTIAL_LISTING",
                    details.join(" "),
                ));
            } else if listing_skipped {
                self.report.diagnostics.push(Diagnostic::warning(
                    "DISCOVERY_LISTING_UNKNOWN",
                    format!(
                        "Source {sid} ran targeted population measurements for {} fields without a field listing; listing coverage is unknown and omitted fields are not proven absent.",
                        population.len()
                    ),
                ));
            }
        }
        let created_at = if self.saved_captures.is_some() {
            // The last capture can be an earlier answer that a second source used.
            self.report
                .captures
                .iter()
                .max_by_key(|c| environment::parse_time(&c.retrieved_at).ok())
                .ok_or_else(|| fail("Native replay has no captures."))?
                .retrieved_at
                .clone()
        } else {
            timestamp()
        };
        let (owners, warning) = EventOwners::measured(&self.report, None);
        owners.record(&mut data, None);
        self.report.diagnostics.extend(warning);
        let pack = Pack::new(self.request.environment.clone(), created_at, data)?;
        if pack
            .data
            .fields
            .iter()
            .filter_map(|value| environment::field(value).ok())
            .any(|field| {
                field.evidence_kind == "observed"
                    && environment::field_measurement(&pack, &field).is_none()
            })
        {
            return Err(fail(
                "Current field measurements require exact scoped, causal observation provenance.",
            ));
        }
        Ok(pack)
    }
}
/// Add hints to a field record this run builds; an empty set adds no property.
fn add_value_shapes(record: &mut Value, tags: &[String]) {
    if tags.is_empty() {
        return;
    }
    let mut shapes = record
        .get("value_shapes")
        .and_then(|shapes| serde_json::from_value::<Vec<String>>(shapes.clone()).ok())
        .unwrap_or_default();
    crate::value_shapes::union(&mut shapes, tags);
    record["value_shapes"] = json!(shapes);
}
pub fn execute(
    request: &DiscoverRequest,
    backend: &mut impl SearchBackend,
) -> (Option<Pack>, DiscoverReport) {
    execute_with_origin(
        request,
        backend,
        Origin::Api,
        Duration::from_secs(request.max_seconds.min(3600)),
    )
}
pub fn execute_with_origin(
    request: &DiscoverRequest,
    backend: &mut impl SearchBackend,
    origin: Origin,
    remaining: Duration,
) -> (Option<Pack>, DiscoverReport) {
    match request.clone().normalize_inputs() {
        Ok(request) => execute_with_policy(&request, backend, origin, remaining, true),
        Err(diagnostic) => (
            None,
            DiscoverReport {
                schema_version: 1,
                environment: request.environment.clone(),
                status: "error".into(),
                active_pack_updated: false,
                captures: vec![],
                diagnostics: vec![diagnostic],
                native_proof: None,
            },
        ),
    }
}

pub(crate) fn execute_with_policy(
    request: &DiscoverRequest,
    backend: &mut impl SearchBackend,
    origin: Origin,
    remaining: Duration,
    sparse_fieldset_fallback: bool,
) -> (Option<Pack>, DiscoverReport) {
    execute_graph(
        request,
        backend,
        origin,
        remaining,
        sparse_fieldset_fallback,
        Graph::Current,
    )
}

pub(crate) fn execute_graph(
    request: &DiscoverRequest,
    backend: &mut impl SearchBackend,
    origin: Origin,
    remaining: Duration,
    sparse_fieldset_fallback: bool,
    graph: Graph,
) -> (Option<Pack>, DiscoverReport) {
    execute_graph_with_captures(
        request,
        backend,
        origin,
        remaining,
        sparse_fieldset_fallback,
        graph,
        None,
    )
}

pub(crate) fn replay_native_captures(
    request: &DiscoverRequest,
    backend: &mut impl SearchBackend,
    captures: &BTreeMap<String, Capture>,
    sparse_fieldset_fallback: bool,
    graph: Graph,
) -> (Option<Pack>, DiscoverReport) {
    execute_graph_with_captures(
        request,
        backend,
        Origin::Api,
        Duration::ZERO,
        sparse_fieldset_fallback,
        graph,
        Some(captures),
    )
}

fn execute_graph_with_captures<'a>(
    request: &'a DiscoverRequest,
    backend: &'a mut impl SearchBackend,
    origin: Origin,
    remaining: Duration,
    sparse_fieldset_fallback: bool,
    graph: Graph,
    saved_captures: Option<&'a BTreeMap<String, Capture>>,
) -> (Option<Pack>, DiscoverReport) {
    let mut run = Run {
        backend,
        request,
        deadline: saved_captures.is_none().then(|| Instant::now() + remaining),
        saved_captures,
        origin,
        sparse_fieldset_fallback,
        graph,
        rehearsal: false,
        searches: 0,
        report: empty_report(request),
    };
    if graph == Graph::Previous
        && (request.scout_only || request.scout_repository.is_some() || request.partial_listing)
    {
        run.report
            .diagnostics
            .push(fail("This request requires a newer discovery plan."));
        return (None, run.report);
    }
    if request.scout_only {
        let result = validate_request(request)
            .and_then(|_| run.execute(census_probe(request, graph)?))
            .and_then(|rows| validate_scout_rows(&rows));
        match result {
            Ok(()) => {
                run.report.status = "complete".into();
                let (_, warning) = EventOwners::measured(&run.report, None);
                run.report.diagnostics.extend(warning);
            }
            Err(diagnostic) => run.report.diagnostics.push(diagnostic),
        }
        return (None, run.report);
    }
    let result = validate_request(request).and_then(|_| run.measure());
    match result {
        Ok(pack) => {
            run.report.status = "complete".into();
            (Some(pack), run.into_report())
        }
        Err(d) => {
            run.report.diagnostics.push(d);
            (None, run.into_report())
        }
    }
}

fn empty_report(request: &DiscoverRequest) -> DiscoverReport {
    DiscoverReport {
        schema_version: 1,
        environment: request.environment.clone(),
        status: "error".into(),
        active_pack_updated: false,
        captures: vec![],
        diagnostics: vec![],
        native_proof: None,
    }
}

/// The job ID of an answer that `rehearse` made up.
pub(crate) const REHEARSAL: &str = "rehearsal";

/// The map and the receipt that a run will leave, near enough to tell their size. A search that has
/// no answer yet lists one field, finds every field it counts, and finds no values.
pub(crate) fn rehearse(
    request: &DiscoverRequest,
    backend: &mut impl SearchBackend,
    origin: Origin,
    sparse_fieldset_fallback: bool,
) -> Result<(Pack, DiscoverReport), Diagnostic> {
    let mut run = Run {
        backend,
        request,
        deadline: Some(Instant::now() + Duration::from_secs(request.max_seconds)),
        saved_captures: None,
        origin,
        sparse_fieldset_fallback,
        graph: Graph::Current,
        rehearsal: true,
        searches: 0,
        report: empty_report(request),
    };
    let pack = run.measure()?;
    Ok((pack, run.into_report()))
}

fn rehearsed_rows(probe: &Probe) -> Vec<Value> {
    match probe.kind.as_str() {
        "fieldset" => vec![json!({"field": REHEARSAL})],
        "tag-batch" | "population" => {
            let mut row = json!({"total": "1000000"});
            for column in 0..probe.fields.len() {
                row[format!("c{column}")] = json!("1000000");
            }
            vec![row]
        }
        _ => vec![],
    }
}

/// Validate a census without expanding it into per-source discovery work.
fn validate_scout_rows(rows: &[Value]) -> Result<(), Diagnostic> {
    let raw = serde_json::to_vec(&json!({"result":rows}))
        .map_err(|_| fail("Cannot encode native census rows."))?;
    crate::inventory::validate_full_scout_rows(&raw).map(|_| ())
}
fn number(v: Option<&Value>) -> Result<u64, Diagnostic> {
    v.and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    })
    .ok_or_else(|| {
        fail("Expected an explicit nonnegative integer count; missing rows are not zero.")
    })
}
fn count_row(rows: &[Value]) -> Result<u64, Diagnostic> {
    if rows.len() != 1 {
        return Err(fail("Count measurement requires exactly one explicit row."));
    }
    number(rows[0].get("events").or_else(|| rows[0].get("_count")))
}
/// Sum one tag over distinct groups. Rows without this tag contribute only to the source total.
fn grouped_tag(rows: &[Value], field: &str) -> Result<Option<KindFacet>, Diagnostic> {
    let mut indices = BTreeMap::new();
    let mut values = Vec::new();
    for row in rows {
        if let Some(value) = row.get(field).and_then(Value::as_str) {
            let index = *indices.entry(value).or_insert_with(|| {
                values.push((value.to_owned(), 0_u64));
                values.len() - 1
            });
            let count = &mut values[index].1;
            *count = count
                .checked_add(number(row.get("events"))?)
                .ok_or_else(|| fail("Tag count exceeds the source volume."))?;
        }
    }
    Ok((!values.is_empty()).then(|| {
        if field != "#event.dataset" {
            by_count(&mut values);
        }
        KindFacet {
            field: field.into(),
            values,
            truncated: false,
        }
    }))
}
fn volume_measurement(
    probe: &Probe,
    rows: &[Value],
) -> Result<(u64, Vec<(String, u64)>), Diagnostic> {
    if probe.kind == "volume" {
        return base_measurement(&probe.kind, rows);
    }
    for row in rows {
        for (tag, selected) in [
            ("#repo", &probe.source.repo),
            ("#type", &probe.source.type_),
        ] {
            if let (Some(value), Some(expected)) = (row.get(tag), selected)
                && value.as_str() != Some(expected)
            {
                return Err(fail("A volume group belongs to a different source."));
            }
        }
    }
    base_measurement(&probe.kind, rows)
}
/// The source total is repeated on every group. Earlier plans grouped by dataset alone.
pub(crate) fn base_measurement(
    kind: &str,
    rows: &[Value],
) -> Result<(u64, Vec<(String, u64)>), Diagnostic> {
    match kind {
        "volume" => return Ok((count_row(rows)?, vec![])),
        "volume-dataset" => {}
        _ => return Err(fail("Only a source's first search measures its volume.")),
    }
    let malformed = || fail("Unrecognized combined volume and dataset result shape.");
    let first = rows
        .first()
        .and_then(Value::as_object)
        .ok_or_else(malformed)?;
    let total = number(first.get("total"))?;
    if rows.len() == 1 && first.len() == 1 {
        return Ok((total, vec![]));
    }
    const TAGS: [&str; 5] = [
        "#repo",
        "#type",
        "#Vendor",
        "#event.module",
        "#event.dataset",
    ];
    if rows.len() >= 10_000 {
        return Err(malformed());
    }
    let mut groups = BTreeSet::new();
    let mut checked = BTreeSet::new();
    let mut listed = 0_u64;
    for row in rows {
        let map = row.as_object().ok_or_else(malformed)?;
        let mut group = Vec::new();
        for field in TAGS {
            if let Some(value) = map.get(field) {
                let value = value.as_str().ok_or_else(malformed)?;
                if checked.insert((field, value)) {
                    literal_filter(field, value).map_err(|_| malformed())?;
                }
                group.push((field, value));
            }
        }
        if group.is_empty()
            || map.len() != group.len() + 2 + usize::from(map.contains_key("#repo.cid"))
            || !groups.insert(group)
            || number(row.get("total"))? != total
        {
            return Err(malformed());
        }
        listed = listed
            .checked_add(number(row.get("events"))?)
            .ok_or_else(malformed)?;
    }
    if total == 0 || listed > total {
        return Err(malformed());
    }
    let datasets = grouped_tag(rows, "#event.dataset")?.map_or_else(Vec::new, |f| f.values);
    Ok((total, datasets))
}
fn compact(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect()
}
pub fn source_id(s: &Scope) -> String {
    let selectors = Selectors {
        repo: s.repo.clone(),
        type_: s.type_.clone(),
        ..Selectors::default()
    };
    let h = sha256_hex(&serde_json::to_vec(&selectors).unwrap());
    format!("env:repo:{}", &h[..16])
}
pub fn field_id(source: &str, path: &str, tag: bool) -> String {
    format!(
        "env:field:{}:{}{}",
        source.trim_start_matches("env:repo:"),
        if tag { "#" } else { "" },
        path
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offline_plan_is_bounded_and_source_values_are_literals() {
        let r = DiscoverRequest {
            schema_version: 1,
            environment: EnvironmentId {
                cloud: Cloud::Us1,
                tenant: "0".repeat(32),
                view: "search-all".into(),
            },
            start: "2026-01-01T00:00:00Z".into(),
            end: "2026-01-01T01:00:00Z".into(),
            census: false,
            scout_only: false,
            scout_repository: None,
            partial_listing: false,
            depth: DiscoveryDepth::Full,
            skip_conflicts: false,
            sources: vec![Scope {
                repo: Some("literal*repo".into()),
                ..Scope::default()
            }],
            value_fields: vec![],
            kind_fields: vec![],
            max_population_fields_per_source: None,
            population_fields: vec![],
            contracts: vec![],
            max_queries: 200,
            max_seconds: 900,
        };
        let p = initial_plan(&r).unwrap();
        assert_eq!(p["executes_searches"], false);
        assert!(
            p["initial_probes"][0]["query"]
                .as_str()
                .unwrap()
                .contains("\\Aliteral\\*repo\\z")
        );
    }
    fn capture(
        kind: &str,
        start: &str,
        fields: &[&str],
        field: Option<&str>,
        row: Value,
    ) -> Capture {
        let probe = Probe {
            kind: kind.into(),
            source: Scope {
                repo: Some("synthetic".into()),
                ..Scope::default()
            },
            query: format!("{kind} {start}"),
            start: start.into(),
            end: "2026-01-01T01:00:00Z".into(),
            fields: fields.iter().map(|field| field.to_string()).collect(),
            field: field.map(str::to_string),
        };
        Capture {
            receipt: JobReceipt {
                query: probe.query.clone(),
                start: probe.start.clone(),
                end: probe.end.clone(),
                job_id: Some("job".into()),
                completion: "complete".into(),
                cleanup: "confirmed".into(),
                polls: 1,
                events: vec![row],
                metadata: None,
                issues: BTreeMap::new(),
                diagnostic: None,
            },
            probe,
            retrieved_at: "2026-02-01T00:00:00Z".into(),
        }
    }
    #[test]
    fn earlier_plan_receipts_keep_their_ordering() {
        let source = Scope {
            repo: Some("synthetic".into()),
            ..Scope::default()
        };
        let full = capture(
            "population",
            "2026-01-01T00:00:00Z",
            &["#Vendor"],
            None,
            json!({"total":10,"c0":4}),
        );
        // An earlier-plan tag check over the recent window still decides presence.
        let detect = capture(
            "tag-detect",
            "2026-01-01T00:45:00Z",
            &[],
            Some("Vendor"),
            json!({"events":0}),
        );
        let earlier = field_captures(&[full.clone(), detect], &source).unwrap();
        assert_eq!(earlier["#Vendor"], (1, false, None));
        // The current plan's tag batch over the same recent window does not override the
        // full-window population count.
        let batch = capture(
            "tag-batch",
            "2026-01-01T00:45:00Z",
            &["#Vendor"],
            None,
            json!({"total":3,"c0":0}),
        );
        let current = field_captures(&[full, batch], &source).unwrap();
        assert_eq!(current["#Vendor"], (0, true, Some(0.4)));
    }
    #[test]
    fn a_value_sample_lowers_to_an_accepted_bounded_projection() {
        // The bundled profile accepts a tag in a projection read list.
        checked_query(r#"#repo = "synthetic" | head(10) | select([#type])"#.into()).unwrap();
        let source = Scope {
            repo: Some("synthetic".into()),
            ..Scope::default()
        };
        let query = plan::lower(&Plan {
            source: source.clone(),
            filters: vec![],
            steps: vec![
                Stage::Head { limit: 10 },
                Stage::Select {
                    fields: vec!["#type".into()],
                },
            ],
        })
        .unwrap()
        .render();
        checked_query(query).unwrap();
        let r = DiscoverRequest {
            schema_version: 1,
            environment: EnvironmentId {
                cloud: Cloud::Us1,
                tenant: "0".repeat(32),
                view: "search-all".into(),
            },
            start: "2026-01-01T00:00:00Z".into(),
            end: "2026-01-01T01:00:00Z".into(),
            census: false,
            scout_only: false,
            scout_repository: None,
            partial_listing: false,
            depth: DiscoveryDepth::Full,
            skip_conflicts: false,
            sources: vec![source.clone()],
            value_fields: vec![],
            kind_fields: vec![],
            max_population_fields_per_source: None,
            population_fields: vec![],
            contracts: vec![],
            max_queries: 200,
            max_seconds: 900,
        };
        // Long names drop from the tail until the query fits the parser's length limit.
        let long = |c: char| format!("{c}{}", "x".repeat(30_000));
        let fields = vec!["user".to_string(), long('a'), long('b'), long('c')];
        let probe = value_sample_probe(&r, &source, &fields, false, false)
            .unwrap()
            .unwrap();
        assert_eq!(probe.fields, fields[..3]);
        assert!(probe.query.encode_utf16().count() <= MAX_QUERY_UTF16);
        // Tags, raw messages and patterns are never projected; without a data field, no probe.
        let ineligible = ["#type", "@rawstring", "a.*", "items[].id"].map(String::from);
        assert!(
            value_sample_probe(&r, &source, &ineligible, false, false)
                .unwrap()
                .is_none()
        );
        let mut rows = vec![json!({"user":"x"})];
        assert!(sample_rows(&probe, &rows).is_ok());
        rows.push(json!({"user":"x","#repo":"synthetic","@timestamp":1}));
        assert!(sample_rows(&probe, &rows).is_ok());
        rows.push(json!({"#repo":"other"}));
        assert!(sample_rows(&probe, &rows).is_err());
        let mut bad = probe.clone();
        bad.field = Some("user".into());
        assert!(sample_rows(&bad, &[]).is_err());
        bad.field = None;
        bad.fields = vec!["user".into(), "user".into()];
        assert!(sample_rows(&bad, &[]).is_err());
        bad.fields = vec!["#type".into()];
        assert!(sample_rows(&bad, &[]).is_err());
    }
    #[test]
    fn missing_count_is_not_zero() {
        assert!(count_row(&[]).is_err());
        assert_eq!(count_row(&[json!({"events":"0"})]).unwrap(), 0);
    }
    #[test]
    fn a_combined_answer_counts_by_its_total() {
        let base = |rows: Value| base_measurement("volume-dataset", rows.as_array().unwrap());
        let dataset = |name: &str, events: u64| (name.to_string(), events);
        // A quiet source, and a source none of whose events has a dataset, answer one row.
        assert_eq!(base(json!([{"total":"0"}])).unwrap(), (0, vec![]));
        assert_eq!(base(json!([{"total":"7"}])).unwrap(), (7, vec![]));
        // Events without a dataset are in the total only.
        assert_eq!(
            base(json!([
                {"#event.dataset":"a","events":"2","total":"7"},
                {"#event.dataset":"b","events":"1","total":"7"}
            ]))
            .unwrap(),
            (7, vec![dataset("a", 2), dataset("b", 1)])
        );
        assert_eq!(
            base(json!([{"#event.dataset":"a","events":7,"total":7}])).unwrap(),
            (7, vec![dataset("a", 7)])
        );
        for refused in [
            json!([]),
            json!([{"events":7}]),
            json!([{"total":0,"_count":12}]),
            json!([{"total":7,"extra":1}]),
            json!([{"#event.dataset":"a","events":7}]),
            json!([{"#event.dataset":"a","events":1,"total":7,"extra":1}]),
            json!([{"#event.dataset":"a","events":1,"total":7},{"#event.dataset":"b","events":1,"total":8}]),
            json!([{"#event.dataset":"a","events":4,"total":7},{"#event.dataset":"b","events":4,"total":7}]),
            json!([{"#event.dataset":"a","events":0,"total":0}]),
        ] {
            assert!(base(refused.clone()).is_err(), "{refused}");
        }
        // A count answer lists no dataset, and no other search measures a volume.
        assert_eq!(
            base_measurement("volume", &[json!({"events":"3"})]).unwrap(),
            (3, vec![])
        );
        assert!(base_measurement("volume", &[json!({"total":"3"})]).is_err());
        assert!(base_measurement("dataset-facet", &[json!({"events":"3"})]).is_err());
    }
    #[test]
    fn a_value_list_goes_on_without_a_value_that_cql_cannot_name() {
        let rows = |field: &str| {
            [
                json!({field: "LOGIN", "events": 2}),
                json!({field: "a\0b", "events": 1}),
            ]
        };
        let list = kind_facet(&rows("event.action"), "event.action", Some(50)).unwrap();
        assert_eq!(list.values, [("LOGIN".to_owned(), 2)]);
        assert!(list.truncated);
        assert!(kind_facet(&rows("event.kind"), "event.kind", Some(50)).is_err());
    }

    #[test]
    fn record_kind_facets_accept_scalar_values_as_text() {
        let rows = |field: &str| {
            [
                json!({field: 4624, "events": 3}),
                json!({field: true, "events": 2}),
                json!({field: false, "events": 1}),
            ]
        };
        for field in ["event.code", "custom.kind"] {
            let list = kind_facet(&rows(field), field, Some(50)).unwrap();
            assert_eq!(
                list.values,
                [("4624".into(), 3), ("true".into(), 2), ("false".into(), 1)]
            );
            assert!(!list.truncated);
            for value in [json!({"code": 4624}), json!([4624]), Value::Null] {
                assert!(
                    kind_facet(&[json!({field: value, "events": 1})], field, Some(50)).is_err()
                );
            }
        }
        assert!(kind_facet(&rows("#event.dataset"), "#event.dataset", None).is_err());
    }

    #[test]
    fn value_facet_validation_and_events_field_alias() {
        assert_eq!(
            facet_suffix("user", 25),
            "groupBy([\"user\"], function=count(as=events), limit=max) | sort(events, order=desc, limit=25)"
        );
        assert_eq!(
            facet_suffix("_count", 25),
            "groupBy([\"_count\"], function=count(as=events), limit=max) | sort(events, order=desc, limit=25)"
        );
        assert_eq!(
            facet_suffix("events", 25),
            "groupBy([\"events\"], function=count(as=_count), limit=max) | sort(_count, order=desc, limit=25)"
        );

        let value_probe = |field: &str| Probe {
            kind: "value-facet".into(),
            source: Scope {
                repo: Some("synthetic".into()),
                ..Scope::default()
            },
            query: format!("#repo = \"synthetic\" | {}", facet_suffix(field, 25)),
            start: "2026-01-01T00:00:00Z".into(),
            end: "2026-01-01T00:15:00Z".into(),
            fields: vec![],
            field: Some(field.into()),
        };

        let user_probe = value_probe("user");
        let twenty_five: Vec<Value> = (0..25)
            .map(|i| json!({"user": format!("u{i}"), "events": i + 1}))
            .collect();
        assert!(value_facet_rows(&user_probe, &twenty_five).is_ok());
        let mut twenty_six = twenty_five;
        twenty_six.push(json!({"user": "u25", "events": 26}));
        assert!(value_facet_rows(&user_probe, &twenty_six).is_err());

        for malformed in [
            vec![json!({"events": 3})],
            vec![json!({"user": ["a"], "events": 3})],
            vec![json!({"user": {"nested": 1}, "events": 3})],
            vec![json!({"user": "alice"})],
            vec![json!({"user": "alice", "events": "not-a-number"})],
            vec![json!("not-an-object")],
        ] {
            assert!(
                value_facet_rows(&user_probe, &malformed).is_err(),
                "{malformed:?}"
            );
        }

        let events_probe = value_probe("events");
        assert!(
            value_facet_rows(
                &events_probe,
                &[
                    json!({"events": "alpha", "_count": "2"}),
                    json!({"events": "beta", "_count": 1}),
                ],
            )
            .is_ok()
        );
        assert!(value_facet_rows(&events_probe, &[json!({"events": "alpha"})]).is_err());
        let parsed_kind = kind_facet(
            &[
                json!({"events": "alpha", "_count": "2"}),
                json!({"events": "beta", "_count": "1"}),
            ],
            "events",
            Some(KIND_FACET_LIMIT),
        )
        .unwrap();
        assert_eq!(
            parsed_kind.values,
            vec![("alpha".into(), 2), ("beta".into(), 1)]
        );
    }
    #[test]
    fn a_field_listing_is_read_by_the_limit_in_its_query() {
        let source = Scope {
            repo: Some("literal*repo".into()),
            type_: Some("wide".into()),
            event: None,
        };
        let current = bounded_fieldset_query(&source, vec![], MAX_LISTED_FIELDS).unwrap();
        assert!(
            current.ends_with(" | fieldset() | head(20000)"),
            "{current}"
        );
        assert!(current.contains("\\Aliteral\\*repo\\z"), "{current}");
        let kind = bounded_fieldset_query(
            &source,
            vec![Predicate::Eq {
                field: "#type".into(),
                value: Scalar::Text("rare*kind".into()),
            }],
            MAX_LISTED_FIELDS,
        )
        .unwrap();
        assert!(kind.ends_with(" | fieldset() | head(20000)"), "{kind}");
        let short = bounded_fieldset_query(&source, vec![], SHORT_LISTING_ROWS).unwrap();
        assert!(short.ends_with(" | fieldset() | head(4001)"), "{short}");
        let unlimited = "#repo = \"wide\" | fieldset()";
        let rows = |n: usize| -> Vec<Value> {
            (0..n)
                .map(|i| json!({"field": format!("f_{i:05}")}))
                .collect()
        };
        // The rows of an answer, and the names it keeps with whether names can be missing.
        for (query, count, expected) in [
            (current.as_str(), 9_999, Some((9_999, false))),
            // A search tool that cuts every answer at 10,000 rows may not say so.
            (&current, 10_000, Some((10_000, true))),
            (&current, 10_001, Some((10_001, false))),
            (&current, 19_999, Some((19_999, false))),
            (&current, 20_000, Some((20_000, true))),
            (&current, 20_001, None),
            (&short, 4_000, Some((4_000, false))),
            (&short, 4_001, Some((4_000, true))),
            (&short, 4_002, None),
            (unlimited, 4_000, Some((4_000, false))),
            (unlimited, 4_001, None),
        ] {
            let listing = fieldset_listing(query, &rows(count));
            assert_eq!(
                listing.ok().map(|l| (l.fields.len(), l.partial)),
                expected,
                "{query} {count}"
            );
            let probe = Probe {
                kind: "fieldset".into(),
                source: source.clone(),
                query: query.into(),
                start: "2026-01-01T00:00:00Z".into(),
                end: "2026-01-01T00:15:00Z".into(),
                fields: vec![],
                field: None,
            };
            assert_eq!(
                check_measurement(&probe, &rows(count)).is_ok(),
                expected.is_some(),
                "{query} {count}"
            );
        }
        let mut repeated = rows(3_999);
        repeated.extend(rows(2));
        let listing = fieldset_listing(&short, &repeated).unwrap();
        assert_eq!((listing.fields.len(), listing.partial), (3_999, true));
        // Every other answer keeps the 10,000-row ceiling.
        assert_eq!(row_limit(&current), 20_000);
        assert_eq!(row_limit(&kind), 20_000);
        for query in [&short, unlimited, "count(as=events)", "head(20000)"] {
            assert_eq!(row_limit(query), 9_999, "{query}");
        }
    }

    #[test]
    fn the_most_useful_names_of_a_wide_source_are_measured_first() {
        let mut names = [
            "Vendor.requestParameters.filterSet.items[0].name",
            "Vendor.requestParameters.filterSet.items[1].name",
            "Vendor.userIdentity.arn",
            "Vendor.sourceIPAddress",
            "event.category[1]",
            "event.category[0]",
            "destination.geo.country_name",
            "source.ip",
            "@timestamp",
            "#event.dataset",
        ];
        names.sort();
        names.sort_by_key(|name| wide_order(name));
        assert_eq!(
            names,
            [
                "@timestamp",
                "#event.dataset",
                "event.category[0]",
                "source.ip",
                "destination.geo.country_name",
                "Vendor.sourceIPAddress",
                "Vendor.userIdentity.arn",
                "Vendor.requestParameters.filterSet.items[0].name",
                "event.category[1]",
                "Vendor.requestParameters.filterSet.items[1].name",
            ]
        );
    }
}
