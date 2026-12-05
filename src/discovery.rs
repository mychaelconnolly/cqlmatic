//! Bounded application use case; pure query planning plus an injected search boundary.
use crate::{
    contracts::*,
    environment::{self, Pack, PackData, ParserContract, Selectors},
    language::{ast::quote, plan},
    network::{CANCELLED, JobPolicy, JobReceipt, SearchBackend, run_job_with_bounds},
    sha256_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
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
const MAX_FIELDS_PER_SOURCE: usize = 4000;
const MAX_SOURCES: usize = 100;
const MAX_QUERIES: u32 = 1000;
const POPULATION_CHUNK: usize = 20;
const KIND_FACET_LIMIT: usize = 50;
/// A value sample keeps at most this many values of one field.
const VALUE_FACET_LIMIT: usize = 25;
const RARE_KIND_EVENTS: u64 = 50_000;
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
    #[serde(default, skip_serializing_if = "DiscoveryDepth::is_full")]
    pub depth: DiscoveryDepth,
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
pub fn probe_id(view: &str, p: &Probe) -> String {
    probe_id_for(view, &p.query, &p.start, &p.end)
}
pub fn probe_id_for(view: &str, query: &str, start: &str, end: &str) -> String {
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
}
fn fail(msg: &str) -> Diagnostic {
    Diagnostic::error("DISCOVERY_EVIDENCE", msg)
}
pub fn timestamp() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .expect("UTC formats")
}
fn stamp(t: time::OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .expect("timestamp formats")
}
pub fn validate_request(r: &DiscoverRequest) -> Result<(), Diagnostic> {
    if r.schema_version != 1 {
        return Err(fail("Unsupported discovery request version."));
    }
    environment::validate_identity(&r.environment)?;
    let start = environment::exact_time_key(&r.start)?;
    let end = environment::exact_time_key(&r.end)?;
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
    if r.max_queries == 0 || r.max_queries > 1000 || r.max_seconds == 0 || r.max_seconds > 3600 {
        return Err(fail("Budgets are 1..1000 queries and 1..3600 seconds."));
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
            || r.max_population_fields_per_source.is_some())
    {
        return Err(fail(
            "Sources-only discovery does not measure fields, values or parser declarations.",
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
fn scope(s: &Scope) -> Result<String, Diagnostic> {
    Ok(plan::lower(&Plan {
        source: s.clone(),
        filters: vec![],
        steps: vec![],
    })?
    .render())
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
    Ok((lowered == format!("#type = {}", quote(value))).then_some(value))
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
/// One search for at most ten recent events of a measured source, projected onto its
/// prioritized eligible fields. A source without an eligible field takes none.
fn value_sample_probe(
    r: &DiscoverRequest,
    s: &Scope,
    fields: &[String],
    full_window: bool,
) -> Result<Option<Probe>, Diagnostic> {
    let mut projected = sample_fields(r, s, fields);
    while !projected.is_empty() {
        let query = plan::lower(&Plan {
            source: s.clone(),
            filters: vec![],
            steps: vec![
                Stage::Head { limit: SAMPLE_ROWS },
                Stage::Select {
                    fields: projected.clone(),
                },
            ],
        })?
        .render();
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
fn checked_query(query: String) -> Result<String, Diagnostic> {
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
        quote(field)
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
        vec![census_probe(r)?]
    } else {
        r.sources
            .iter()
            .map(|s| volume_probe(r, s))
            .collect::<Result<Vec<_>, _>>()?
    };
    let listings = "fieldset for every source with events, after every source's combined volume and dataset search";
    let mut result = json!({"schema_version":1,"environment":r.environment,"initial_probes":probes,"deferred_stages":["base measurements for sources found by explicit census",listings,TAG_STAGE,"population chunks of at most 20 fields from fieldset, reusing tag batch counts over the same window","record-kind facets over the full request window",VALUE_SAMPLE_STAGE,VALUE_STAGE],"max_queries":r.max_queries,"max_seconds":r.max_seconds,"is_live":false,"executes_searches":false});
    if r.depth == DiscoveryDepth::SourcesOnly {
        result["depth"] = json!(r.depth);
        result["deferred_stages"] =
            json!(["source volume checks for sources found by explicit census"]);
    }
    if let Some(limit) = r.max_population_fields_per_source {
        result["max_population_fields_per_source"] = json!(limit);
        result["deferred_stages"] = json!([
            "base measurements for sources found by explicit census",
            listings,
            TAG_STAGE,
            "record-kind facets over the full request window",
            "up to ten rare-kind fieldsets over the full request window (including events without the chosen discriminator), when the field listing covered only the shorter sample window",
            "capped population fields: requested, newly discovered, then sampled",
            VALUE_SAMPLE_STAGE,
            VALUE_STAGE
        ]);
    }
    if !r.population_fields.is_empty() {
        result["population_fields"] = json!(r.population_fields);
        let stage = if r.max_population_fields_per_source.is_some() {
            5
        } else {
            3
        };
        result["deferred_stages"][stage] = json!(
            "source-bound explicit population batches; sampled fields use the sample window and unsampled fields use the full request window"
        );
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
    if r.depth.is_full() {
        result["deferred_stages"].as_array_mut().expect("stages are an array").push(json!("one source-bound full-window fieldset fallback when positive source volume has an empty recent sample; affected population, tag and value probes use that full window"));
    }
    Ok(result)
}
const TAG_STAGE: &str = "tag batches of at most 20 tag namespace counts over the sample window, or the full window after a fieldset fallback";
const VALUE_STAGE: &str = "bounded value samples requested by value_fields; a field with complete kind evidence over the same window takes no search";
const VALUE_SAMPLE_STAGE: &str = "one value-shape sample per source with an eligible measured data field: up to 10 events over the sample window, or the full window after a fieldset fallback, projected onto up to 20 measured fields; only structural hints are kept";
fn census_probe(r: &DiscoverRequest) -> Result<Probe, Diagnostic> {
    probe(
        r,
        &Scope::default(),
        "census",
        "groupBy([#repo, #type, @sourcetype], function=count(as=events), limit=max)",
        false,
        vec![],
        None,
    )
}
fn census_sources(rows: &[Value], sources: &mut Vec<Scope>) -> Result<(), Diagnostic> {
    for row in rows {
        let s = Scope {
            repo: row
                .get("#repo")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            type_: row
                .get("#type")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            event: None,
        };
        validate_scope(&s)?;
        if !sources.contains(&s) {
            sources.push(s);
        }
    }
    Ok(())
}
fn fieldset_name(row: &Value) -> Option<&str> {
    ["field", "fieldname", "name", "_field"]
        .into_iter()
        .find_map(|key| row.get(key).and_then(Value::as_str))
}

fn fieldset_fields(rows: &[Value]) -> Result<Vec<String>, Diagnostic> {
    let mut fields = Vec::new();
    for row in rows {
        let name = fieldset_name(row).ok_or_else(|| fail("Unrecognized fieldset result shape."))?;
        plan::checked_field(name)?;
        fields.push(name.to_string());
    }
    fields.sort();
    fields.dedup();
    if fields.len() > MAX_FIELDS_PER_SOURCE {
        return Err(fail("Field budget exceeded; narrow the selected source."));
    }
    Ok(fields)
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
    kind: &str,
    fields: &[String],
    window: PopulationWindow,
) -> Result<Vec<Probe>, Diagnostic> {
    fields
        .chunks(POPULATION_CHUNK)
        .map(|chunk| {
            let args = chunk
                .iter()
                .enumerate()
                .map(|(i, f)| format!("count(field={}, as=c{i})", quote(f)))
                .collect::<Vec<_>>()
                .join(", ");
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
fn record_kind_candidates(r: &DiscoverRequest) -> Vec<&str> {
    let mut seen = BTreeSet::new();
    if r.max_population_fields_per_source.is_some() {
        return r
            .kind_fields
            .iter()
            .map(String::as_str)
            .chain(STRATIFIED_KIND_CANDIDATES)
            .filter(|field| seen.insert(*field))
            .collect();
    }
    RECORD_KIND_CANDIDATES
        .into_iter()
        .chain(r.kind_fields.iter().map(String::as_str))
        .filter(|field| seen.insert(*field))
        .collect()
}
/// The tag batch: every tag candidate, then each further tagged kind candidate, counted over the
/// sample window, or over the full window after a fieldset fallback.
fn tag_probes(r: &DiscoverRequest, s: &Scope, full_window: bool) -> Result<Vec<Probe>, Diagnostic> {
    let mut fields = TAG_CANDIDATES.map(String::from).to_vec();
    for field in record_kind_candidates(r) {
        if field.starts_with('#') && !fields.iter().any(|name| name == field) {
            fields.push(field.into());
        }
    }
    population_probes_in(r, s, "tag-batch", &fields, sample_window(full_window))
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
        let Some(rows) = answered.get(&probe_id(&r.environment.view, p)) else {
            return Ok(None);
        };
        population_counts(p, rows, &mut counts)?;
    }
    Ok(Some(counts))
}
/// Record-kind candidates the run measures: listed by the source or positive in its tag batch. A
/// capped run takes its dataset facet from the base measurement.
fn eligible_kinds<'a>(r: &'a DiscoverRequest, fields: &[String], tags: &Counts) -> Vec<&'a str> {
    record_kind_candidates(r)
        .into_iter()
        .filter(|field| r.max_population_fields_per_source.is_none() || *field != "#event.dataset")
        .filter(|field| {
            fields.iter().any(|name| name == field)
                || tags.get(*field).is_some_and(|(count, _)| *count > 0)
        })
        .collect()
}
fn kind_probe(r: &DiscoverRequest, s: &Scope, field: &str) -> Result<Probe, Diagnostic> {
    probe(
        r,
        s,
        "record-kind-facet",
        &facet_suffix(field, KIND_FACET_LIMIT),
        false,
        vec![],
        Some(field.into()),
    )
}
/// A record-kind facet that the base measurement over the request window already answers
/// exactly, with no search of its own: the single type of a literal type selector, counted by
/// the source volume, and a Full `#event.dataset` facet whose complete dataset listing has fewer
/// rows than the facet limit, ordered as the facet search orders it.
fn base_facet(
    r: &DiscoverRequest,
    s: &Scope,
    field: &str,
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<Option<KindFacet>, Diagnostic> {
    let literal = if field == "#type" {
        literal_type(s)?
    } else {
        None
    };
    let dataset = field == "#event.dataset" && r.max_population_fields_per_source.is_none();
    if literal.is_none() && !dataset {
        return Ok(None);
    }
    // Every facet follows the answered base measurement of its source.
    let base = volume_probe(r, s)?;
    let (events, mut datasets) =
        base_measurement(&base.kind, &answered[&probe_id(&r.environment.view, &base)])?;
    let values = match literal {
        Some(value) => vec![(value.into(), events)],
        None if datasets.len() < KIND_FACET_LIMIT => {
            datasets.sort_by(|(a, n), (b, m)| m.cmp(n).then_with(|| a.cmp(b)));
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
fn record_kind_probes(
    r: &DiscoverRequest,
    s: &Scope,
    fields: &[String],
    tags: &Counts,
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<Vec<Probe>, Diagnostic> {
    let mut probes = Vec::new();
    for field in eligible_kinds(r, fields, tags) {
        if base_facet(r, s, field, answered)?.is_none() {
            probes.push(kind_probe(r, s, field)?);
        }
    }
    Ok(probes)
}
/// Every measured record-kind facet in candidate order, from the base measurements or from the
/// answer to its own search.
fn kind_facets(
    r: &DiscoverRequest,
    s: &Scope,
    fields: &[String],
    tags: &Counts,
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<Vec<KindFacet>, Diagnostic> {
    eligible_kinds(r, fields, tags)
        .into_iter()
        .map(|field| match base_facet(r, s, field, answered)? {
            Some(facet) => Ok(facet),
            None => kind_facet(
                &answered[&probe_id(&r.environment.view, &kind_probe(r, s, field)?)],
                field,
                Some(KIND_FACET_LIMIT),
            ),
        })
        .collect()
}
/// How one requested value field of a source gets its sample.
enum ValueSource {
    /// A `value-facet` search of its own.
    Search(Probe),
    /// Complete kind evidence over the same window, trimmed to its 25 most frequent positive
    /// values: the rows, and the probe whose answer proves them.
    Kind {
        field: String,
        values: Vec<(String, u64)>,
        proof: Probe,
    },
}
/// Where each requested value field of a source gets its sample. Kind evidence covers the
/// request window, so it stands in only when the value sample covers that window too: after a
/// fieldset fallback, or when the request is no longer than the sample window. A field whose
/// own kind facet has not answered yet is left out until it does.
fn value_sources(
    r: &DiscoverRequest,
    s: &Scope,
    listing: &[String],
    tags: &Counts,
    full_window: bool,
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<Vec<ValueSource>, Diagnostic> {
    let id = |p: &Probe| probe_id(&r.environment.view, p);
    let same_window = full_window || window(r, true)? == window(r, false)?;
    let kinds = eligible_kinds(r, listing, tags);
    let mut sources = Vec::new();
    for field in &r.value_fields {
        // The base listing is complete at any size, and a searched facet below its row limit.
        let complete = if !same_window {
            None
        } else if field == "#event.dataset" {
            let base = volume_probe(r, s)?;
            let (_, datasets) = base_measurement(&base.kind, &answered[&id(&base)])?;
            Some((datasets, base))
        } else if !kinds.contains(&field.as_str()) {
            None
        } else if let Some(facet) = base_facet(r, s, field, answered)? {
            Some((facet.values, volume_probe(r, s)?))
        } else {
            let proof = kind_probe(r, s, field)?;
            let Some(rows) = answered.get(&id(&proof)) else {
                continue;
            };
            let facet = kind_facet(rows, field, Some(KIND_FACET_LIMIT))?;
            (!facet.truncated).then_some((facet.values, proof))
        };
        sources.push(match complete {
            Some((mut values, proof)) => {
                values.retain(|(_, count)| *count > 0);
                values.sort_by(|(a, n), (b, m)| m.cmp(n).then_with(|| a.cmp(b)));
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
                !full_window,
                vec![],
                Some(field.clone()),
            )?),
        });
    }
    Ok(sources)
}
/// The value searches a source still takes once its kind facets have answered.
fn value_probes(
    r: &DiscoverRequest,
    s: &Scope,
    listing: &[String],
    tags: &Counts,
    full_window: bool,
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<Vec<Probe>, Diagnostic> {
    Ok(value_sources(r, s, listing, tags, full_window, answered)?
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
    fn metadata(&self) -> Value {
        json!({"field":self.field,"values":self.values.iter().map(|(value,_)|value).collect::<Vec<_>>(),"truncated":self.truncated})
    }
}
fn lower_filter(predicate: Predicate, error: &str) -> Result<String, Diagnostic> {
    let query = plan::lower(&Plan {
        source: Scope::default(),
        filters: vec![predicate],
        steps: vec![],
    })?
    .render();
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
    let count_field = facet_count_field(field);
    for row in rows {
        let count = number(row.get(count_field))?;
        let value = row
            .get(field)
            .and_then(Value::as_str)
            .ok_or_else(|| fail("Facet row requires a string discriminator value."))?;
        literal_filter(field, value)
            .map_err(|_| fail("Facet value cannot be expressed as a CQL literal."))?;
        if !seen.insert(value) {
            return Err(fail("Facet contains duplicate discriminator values."));
        }
        values.push((value.into(), count));
    }
    Ok(KindFacet {
        field: field.into(),
        values,
        truncated: limit.is_some_and(|limit| rows.len() == limit),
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
        "volume" | "volume-dataset" => base_measurement(&probe.kind, rows).map(|_| ()),
        "tag-detect" => count_row(rows).map(|_| ()),
        "tag-batch" => population_counts(probe, rows, &mut BTreeMap::new()),
        "dataset-facet" => kind_facet(rows, "#event.dataset", None).map(|_| ()),
        "fieldset" | "kind-fieldset" => fieldset_fields(rows).map(|_| ()),
        "record-kind-facet" => kind_facet(
            rows,
            probe.field.as_deref().expect("kind probe has a field"),
            Some(KIND_FACET_LIMIT),
        )
        .map(|_| ()),
        "population" => population_counts(probe, rows, &mut BTreeMap::new()),
        "value-facet" => value_facet_rows(probe, rows),
        "value-sample" => sample_rows(probe, rows),
        _ => Ok(()),
    }
}
fn unanswered(
    r: &DiscoverRequest,
    probes: &[Probe],
    answered: &BTreeMap<String, Vec<Value>>,
) -> Vec<Probe> {
    probes
        .iter()
        .filter(|p| !answered.contains_key(&probe_id(&r.environment.view, p)))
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
    kind_fields: BTreeSet<String>,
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
                    "fieldset" => capture
                        .receipt
                        .events
                        .iter()
                        .any(|row| fieldset_name(row) == Some("#type")),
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
            "volume" if type_from_volume => vec![("#type".into(), count_row(rows)? > 0, None)],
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
                        Some(KIND_FACET_LIMIT)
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
        probes.extend(population_probes_in(r, s, "population", &fields, nominal)?);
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

fn sampled_measurements(
    r: &DiscoverRequest,
    s: &Scope,
    fields: Vec<String>,
    full_window: bool,
) -> SourceMeasurements {
    let fieldset_seen = fields.iter().cloned().collect::<BTreeSet<_>>();
    let selected = field_selection(r, s).unwrap_or(&fields).to_vec();
    let full_fields = selected
        .iter()
        .filter(|field| full_window || !fieldset_seen.contains(*field))
        .cloned()
        .collect();
    SourceMeasurements {
        fields: selected,
        fieldset_seen,
        full_fields,
        ..SourceMeasurements::default()
    }
}
enum SourceProgress {
    Pending(Vec<Probe>),
    Complete(Box<SourceMeasurements>),
}

// Both relay planning and execution follow this dependency graph:
// base -> tag batch -> kind facets -> rare-kind fieldsets -> selected population -> values.
fn stratified_source(
    r: &DiscoverRequest,
    s: &Scope,
    sampled: &[String],
    full_window: bool,
    datasets: &[(String, u64)],
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<SourceProgress, Diagnostic> {
    let limit = r
        .max_population_fields_per_source
        .expect("stratified discovery has a population cap");
    let tags = tag_probes(r, s, full_window)?;
    let Some(tag_counts) = tag_counts(r, &tags, answered)? else {
        return Ok(SourceProgress::Pending(unanswered(r, &tags, answered)));
    };
    let mut measured = SourceMeasurements {
        tags: tag_counts,
        tag_window: Some(window(r, !full_window)?),
        ..SourceMeasurements::default()
    };
    let mut early_observed: BTreeSet<String> = sampled.iter().cloned().collect();
    if record_kind_candidates(r).contains(&"#event.dataset")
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
    validate_mandatory_population(r, s, &early_observed)?;
    let kinds = record_kind_probes(r, s, sampled, &measured.tags, answered)?;
    let pending = unanswered(r, &kinds, answered);
    if !pending.is_empty() {
        return Ok(SourceProgress::Pending(pending));
    }
    let mut facets = kind_facets(r, s, sampled, &measured.tags, answered)?
        .into_iter()
        .map(|facet| (facet.field.clone(), facet))
        .collect::<BTreeMap<_, _>>();
    facets.insert(
        "#event.dataset".into(),
        KindFacet {
            field: "#event.dataset".into(),
            values: datasets.to_vec(),
            truncated: false,
        },
    );
    let mut rare_probes = Vec::new();
    // A listing of the whole request window already names every field a kind-filtered listing
    // of that window can, so rare kinds are listed only beside a shorter sample listing.
    let listed = full_window || window(r, true)? == window(r, false)?;
    if !listed {
        let base = volume_probe(r, s)?;
        let (volume, _) =
            base_measurement(&base.kind, &answered[&probe_id(&r.environment.view, &base)])?;
        let missing_of = |facet: &KindFacet| {
            let covered = facet
                .values
                .iter()
                .fold(0_u64, |acc, (_, count)| acc.saturating_add(*count));
            volume.saturating_sub(covered)
        };
        let positive_values =
            |facet: &KindFacet| facet.values.iter().filter(|(_, count)| *count > 0).count();
        let candidates = record_kind_candidates(r);
        let chosen = candidates
            .iter()
            .filter_map(|field| facets.get(*field))
            .find(|facet| !facet.truncated && positive_values(facet) > 1)
            .or_else(|| {
                candidates
                    .iter()
                    .filter_map(|field| facets.get(*field))
                    .find(|facet| {
                        !facet.truncated && positive_values(facet) == 1 && missing_of(facet) > 0
                    })
            });
        if let Some(facet) = chosen {
            let include_missing = (1..=RARE_KIND_EVENTS).contains(&missing_of(facet));
            if include_missing {
                rare_probes.push(probe(
                    r,
                    s,
                    "kind-fieldset",
                    &format!("{} | fieldset()", missing_filter(&facet.field)?),
                    false,
                    vec![],
                    Some(facet.field.clone()),
                )?);
            }
            let mut values = facet
                .values
                .iter()
                .filter(|(_, count)| (1..=RARE_KIND_EVENTS).contains(count))
                .collect::<Vec<_>>();
            values.sort_by(|(a, n), (b, m)| n.cmp(m).then_with(|| a.cmp(b)));
            for (value, _) in values
                .into_iter()
                .take(RARE_KIND_LIMIT - usize::from(include_missing))
            {
                rare_probes.push(probe(
                    r,
                    s,
                    "kind-fieldset",
                    &format!("{} | fieldset()", literal_filter(&facet.field, value)?),
                    false,
                    vec![],
                    Some(facet.field.clone()),
                )?);
            }
        }
    }
    let pending = unanswered(r, &rare_probes, answered);
    if !pending.is_empty() {
        return Ok(SourceProgress::Pending(pending));
    }
    let mut rare_fields = BTreeSet::new();
    if full_window {
        rare_fields.extend(sampled.iter().cloned());
    }
    for p in rare_probes {
        rare_fields.extend(fieldset_fields(
            &answered[&probe_id(&r.environment.view, &p)],
        )?);
    }
    for field in record_kind_candidates(r) {
        if let Some(facet) = facets.get(field) {
            if facet.values.iter().any(|(_, count)| *count > 0) {
                measured.kind_fields.insert(field.into());
            }
            if !facet.values.is_empty() {
                measured.record_kinds.push(facet.metadata());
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
    let mandatory = validate_mandatory_population(r, s, &observed)?;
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
    let population = selected_population_probes(r, s, &measured)?;
    let pending = unanswered(r, &population, answered);
    if !pending.is_empty() {
        return Ok(SourceProgress::Pending(pending));
    }
    for p in population {
        population_counts(
            &p,
            &answered[&probe_id(&r.environment.view, &p)],
            &mut measured.population,
        )?;
    }
    reuse_tag_counts(r, &mut measured)?;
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

/// The figures of a checkpoint of the plan of 0.1.15 (`bounded-discovery-v4`). That graph is not
/// executed.
pub(crate) fn previous_plan_searches(r: &DiscoverRequest) -> Option<ExpectedSearches> {
    searches_with(r, Graph::Previous).ok().flatten()
}

/// The figures of a checkpoint of the plan before automatic value samples
/// (`bounded-discovery-v3`). That graph is not executed.
pub(crate) fn sampleless_plan_searches(r: &DiscoverRequest) -> Option<ExpectedSearches> {
    searches_with(r, Graph::Sampleless).ok().flatten()
}

fn try_expected_searches(r: &DiscoverRequest) -> Result<Option<ExpectedSearches>, Diagnostic> {
    searches_with(r, Graph::Current)
}

/// The measurement graph whose searches are counted. Only the current one is executed; a
/// retained checkpoint keeps the figures of the plan it was prepared under.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Graph {
    /// `bounded-discovery-v3`: three base searches, rare-kind listings on every capped path, no
    /// value sample.
    Sampleless,
    /// `bounded-discovery-v4`: the sampleless graph with one value sample.
    Previous,
    /// Two base searches, rare-kind listings only beside a shorter sample listing, and value
    /// fields that complete kind evidence over the same window can answer.
    Current,
}

fn searches_with(
    r: &DiscoverRequest,
    graph: Graph,
) -> Result<Option<ExpectedSearches>, Diagnostic> {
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
/// field also takes its value sample, except in the sampleless graph. In the current graph, a
/// same-window path never searches `#event.dataset` as a value field because the base dataset
/// listing always answers it; the cheapest current path also skips a literal `#type` value
/// search over the same window.
fn live_source_searches(
    r: &DiscoverRequest,
    s: &Scope,
    graph: Graph,
) -> Result<(usize, usize), Diagnostic> {
    if r.depth == DiscoveryDepth::SourcesOnly {
        return Ok((1, 1));
    }
    let current = graph == Graph::Current;
    let value_sample = graph != Graph::Sampleless;
    let tags = tag_probes(r, s, false)?;
    // The volume, the dataset listing unless the volume search carries it, and the field listing.
    let base = if current { 2 } else { 3 };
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
    let selection = field_selection(r, s);
    // Candidates whose facet is a search of its own whenever it is measured.
    let facets: Vec<&str> = record_kind_candidates(r)
        .into_iter()
        .filter(|field| capped.is_none() || *field != "#event.dataset")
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
    let dataset_values = if current {
        r.value_fields
            .iter()
            .filter(|field| *field == "#event.dataset")
            .count()
    } else {
        0
    };
    let reusable = if current {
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
    let listed_rare = |rare: usize| if current { 0 } else { rare };
    // The fixed searches of a same-window path: at its cheapest, and with `#event.dataset` reused.
    let reused = fixed - reusable;
    let same_window_fixed = fixed - dataset_values;
    let (fewest, most) = match selection {
        // The listing decides the fields: one non-kind tag listed alone costs nothing more.
        None => {
            let most = if let Some(cap) = capped {
                let rare = if record_kind_candidates(r)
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
                // Only rare-kind listings name an unlisted data field.
                let split_direct = |reserve: bool| {
                    (0..=cap)
                        .filter(|_| split)
                        .flat_map(|listed| {
                            let unlisted = cap - listed;
                            let slots = if reserve {
                                vec![
                                    (listed >= 1)
                                        .then(|| (listed - usize::from(!eligible_facet), unlisted)),
                                    (unlisted >= 1 && rare > 0).then(|| (listed, unlisted - 1)),
                                ]
                            } else {
                                vec![Some((listed, unlisted))]
                            };
                            slots
                                .into_iter()
                                .flatten()
                                .map(move |(plain_slots, tag_slots)| {
                                    fixed
                                        + optional_facets
                                        + mandatory_plain.min(plain_slots)
                                        + mandatory_tagged.min(tag_slots)
                                        + rare
                                        + chunks(listed)
                                        + chunks(unlisted)
                                })
                        })
                        .max()
                };
                let most = |reserve: bool| same_window(reserve).max(split_direct(reserve));
                let without = most(false).unwrap_or(same_window_fixed);
                match most(true).filter(|_| value_sample) {
                    Some(with) => without.max(with + 1),
                    None => without,
                }
            } else {
                // A busy listing can include an eligible data field.
                let path_fixed =
                    (same_window_fixed + usize::from(split)).max(if split { fixed } else { 0 });
                path_fixed
                    + facets.len()
                    + chunks(MAX_FIELDS_PER_SOURCE)
                    + usize::from(value_sample)
            };
            // Over a split window only a fallback, at the cost of its listing, covers the
            // request window.
            let fewest = if split { fixed.min(reused + 1) } else { reused };
            (fewest, most)
        }
        Some(selected) => {
            let (sel_tags, sel_plain): (Vec<&String>, Vec<&String>) = selected
                .iter()
                .partition(|field| tagged.contains(field.as_str()));
            let legal_tagged_facets = facets
                .iter()
                .filter(|field| tagged.contains(**field) && legal(field))
                .count();
            let sel_plain_facets = sel_plain
                .iter()
                .filter(|field| facets.contains(&field.as_str()))
                .count();
            let unsel_plain_facets = facets
                .iter()
                .filter(|field| {
                    !tagged.contains(**field)
                        && legal(field)
                        && !sel_plain.iter().any(|name| name.as_str() == **field)
                })
                .count();
            let has_other_rare = capped.is_some()
                && record_kind_candidates(r).into_iter().any(|field| {
                    !(singleton && field == "#type")
                        && legal(field)
                        && !sel_plain.iter().any(|name| name.as_str() == field)
                });
            let rare_for = |listed_pf: usize| {
                if capped.is_some() && (has_other_rare || listed_pf > 0) {
                    RARE_KIND_LIMIT
                } else {
                    0
                }
            };
            let same_window_low = usize::from(split) + chunks(sel_plain.len());
            let same_window_high = same_window_fixed
                + usize::from(split)
                + legal_tagged_facets
                + unsel_plain_facets
                + sel_plain_facets
                + listed_rare(rare_for(sel_plain_facets))
                + chunks(sel_plain.len());
            // The selected names are fixed, so a selection with an eligible data field always
            // takes its value sample.
            let sample =
                usize::from(value_sample && selected.iter().any(|field| sample_eligible(field)));
            let (fewest, most) = if split {
                // Plain kind facets require their fields to appear in the sample listing, so
                // facet count and split-window population chunks share one assignment.
                let split_high = (0..=sel_plain.len())
                    .map(|listed| {
                        let listed_pf = listed.min(sel_plain_facets);
                        fixed
                            + legal_tagged_facets
                            + unsel_plain_facets
                            + listed_pf
                            + rare_for(listed_pf)
                            + chunks(listed)
                            + chunks(sel_plain.len() - listed + sel_tags.len())
                    })
                    .max()
                    .unwrap_or(fixed);
                // A listed kind candidate takes its facet; left unlisted it is counted over the
                // full window instead. A capped run's dataset facet and a Full one with a short
                // dataset listing come from the base measurement.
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
        let tag_searches = tag_probes(r, s, false)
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
                let kinds = record_kind_candidates(r)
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
    quiet_sources_by(r, answered, volume_probe)
}
/// The quiet sources of a checkpoint of a plan before `bounded-discovery-v5`, which counted
/// every source's volume in a search of its own.
pub(crate) fn counted_quiet_sources(
    r: &DiscoverRequest,
    answered: &BTreeMap<String, Vec<Value>>,
) -> Result<Vec<Scope>, Diagnostic> {
    quiet_sources_by(r, answered, count_probe)
}
fn quiet_sources_by(
    r: &DiscoverRequest,
    answered: &BTreeMap<String, Vec<Value>>,
    first_search: fn(&DiscoverRequest, &Scope) -> Result<Probe, Diagnostic>,
) -> Result<Vec<Scope>, Diagnostic> {
    let mut sources = r.sources.clone();
    if r.census {
        let Some(rows) = answered.get(&probe_id(&r.environment.view, &census_probe(r)?)) else {
            return Ok(vec![]);
        };
        census_sources(rows, &mut sources)?;
    }
    let mut quiet = Vec::new();
    for s in sources {
        let p = first_search(r, &s)?;
        if let Some(rows) = answered.get(&probe_id(&r.environment.view, &p))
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
    let id = |p: &Probe| probe_id(&r.environment.view, p);
    let mut sources = r.sources.clone();
    if r.census {
        let p = census_probe(r)?;
        let Some(rows) = answered.get(&id(&p)) else {
            return Ok(vec![p]);
        };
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
                let (volume, datasets) = base_measurement(&p.kind, rows)?;
                if volume > 0 {
                    live.push((s, datasets));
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
    for (s, datasets) in live {
        let listing = fieldset_probe(r, s)?;
        let Some(mut fields) = answered
            .get(&id(&listing))
            .map(|rows| fieldset_fields(rows))
            .transpose()?
        else {
            pending.push(listing);
            continue;
        };
        let mut full_window = false;
        if sparse_fieldset_fallback && fields.is_empty() {
            let fallback = sparse_fieldset_probe(r, s)?;
            let Some(rows) = answered.get(&id(&fallback)) else {
                pending.push(fallback);
                continue;
            };
            fields = fieldset_fields(rows)?;
            full_window = true;
        }
        if fields.is_empty() {
            return Err(fail(EMPTY_FIELD_LISTING));
        }
        let mut known_observed: BTreeSet<String> = fields.iter().cloned().collect();
        if record_kind_candidates(r).contains(&"#event.dataset")
            && datasets.iter().any(|(_, count)| *count > 0)
        {
            known_observed.insert("#event.dataset".into());
        }
        validate_mandatory_population(r, s, &known_observed)?;
        listed.push((s, datasets, fields, full_window));
    }
    if !pending.is_empty() {
        return Ok(pending);
    }
    for (s, datasets, fields, full_window) in listed {
        if r.max_population_fields_per_source.is_some() {
            match stratified_source(r, s, &fields, full_window, &datasets, answered)? {
                SourceProgress::Pending(probes) => pending.extend(probes),
                SourceProgress::Complete(measured) => {
                    let mut values =
                        Vec::from_iter(value_sample_probe(r, s, &measured.fields, full_window)?);
                    values.extend(value_probes(
                        r,
                        s,
                        &fields,
                        &measured.tags,
                        full_window,
                        answered,
                    )?);
                    pending.extend(unanswered(r, &values, answered));
                }
            }
            continue;
        }
        // The tag batch answers before population, so no tag column is counted twice.
        let tags = tag_probes(r, s, full_window)?;
        let Some(tag_counts) = tag_counts(r, &tags, answered)? else {
            pending.extend(unanswered(r, &tags, answered));
            continue;
        };
        let mut measured = sampled_measurements(r, s, fields.clone(), full_window);
        measured.tags = tag_counts;
        measured.tag_window = Some(window(r, !full_window)?);
        let pop_probes = selected_population_probes(r, s, &measured)?;
        let mut dependent = pop_probes.clone();
        dependent.extend(record_kind_probes(r, s, &fields, &measured.tags, answered)?);
        if unanswered(r, &pop_probes, answered).is_empty() {
            dependent.extend(value_sample_probe(r, s, &measured.fields, full_window)?);
            dependent.extend(value_probes(
                r,
                s,
                &fields,
                &measured.tags,
                full_window,
                answered,
            )?);
        }
        pending.extend(unanswered(r, &dependent, answered));
    }
    Ok(pending)
}

fn validate_mandatory_population(
    r: &DiscoverRequest,
    s: &Scope,
    observed: &BTreeSet<String>,
) -> Result<BTreeSet<String>, Diagnostic> {
    let Some(limit) = r.max_population_fields_per_source else {
        return Ok(BTreeSet::new());
    };
    let mandatory = r
        .kind_fields
        .iter()
        .chain(&r.value_fields)
        .filter(|field| observed.contains(*field))
        .cloned()
        .collect::<BTreeSet<_>>();
    if field_selection(r, s).is_none() && mandatory.len() > limit {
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

fn sparse_fieldset_probe(r: &DiscoverRequest, s: &Scope) -> Result<Probe, Diagnostic> {
    if environment::parse_time(&r.end)? - environment::parse_time(&r.start)?
        <= time::Duration::minutes(15)
    {
        return Err(fail(EMPTY_FIELD_LISTING));
    }
    probe(r, s, "fieldset", "fieldset()", false, vec![], None)
}
/// The first search of a source, over the request window: its event count alone at sources-only
/// depth, otherwise the count and the `#event.dataset` listing in one answer.
fn volume_probe(r: &DiscoverRequest, s: &Scope) -> Result<Probe, Diagnostic> {
    if r.depth == DiscoveryDepth::SourcesOnly {
        return count_probe(r, s);
    }
    probe(
        r,
        s,
        "volume-dataset",
        "stats([count(as=total), groupBy([#event.dataset], function=count(as=events), limit=max)])",
        false,
        vec![],
        None,
    )
}
/// The volume search of a sources-only run, and of every source under the plans before
/// `bounded-discovery-v5`.
fn count_probe(r: &DiscoverRequest, s: &Scope) -> Result<Probe, Diagnostic> {
    probe(r, s, "volume", "count(as=events)", false, vec![], None)
}
/// The field listing of a source over the sample window.
fn fieldset_probe(r: &DiscoverRequest, s: &Scope) -> Result<Probe, Diagnostic> {
    probe(r, s, "fieldset", "fieldset()", true, vec![], None)
}
struct Run<'a, B> {
    backend: &'a mut B,
    request: &'a DiscoverRequest,
    deadline: Instant,
    origin: Origin,
    sparse_fieldset_fallback: bool,
    report: DiscoverReport,
}
impl<B: SearchBackend> Run<'_, B> {
    fn provenance(&self, index: usize) -> Value {
        let capture = &self.report.captures[index];
        let source = source_id(&capture.probe.source);
        json!({
            "id":format!("{}{}:{}:{}:{index}", self.origin.id_prefix(), compact(&capture.retrieved_at), source.trim_start_matches("env:repo:"), capture.probe.kind),
            "source_type":self.origin.source_type(), "canonical_source":self.origin.canonical_source(),
            "retrieved_at":capture.retrieved_at,"redaction_status":"none","coverage_status":self.origin.coverage(),
            "observation_window":format!("{}/{}",capture.probe.start,capture.probe.end),"notes":self.origin.notes()
        })
    }

    fn execute(&mut self, probe: Probe) -> Result<Vec<Value>, Diagnostic> {
        if self.report.captures.len() >= self.request.max_queries as usize
            || Instant::now() >= self.deadline
        {
            return Err(fail(
                "Discovery budget exhausted; the working pack must remain unchanged.",
            ));
        }
        if CANCELLED.load(Ordering::Relaxed) {
            return Err(Diagnostic::error("CANCELLED", "Discovery cancelled."));
        }
        let timeout = self
            .deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(180));
        let receipt = run_job_with_bounds(
            self.backend,
            &self.request.environment.view,
            &probe.query,
            &probe.start,
            &probe.end,
            &JobPolicy {
                timeout,
                ..JobPolicy::default()
            },
            false,
        );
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
        self.backend.checkpoint(
            &self.request.environment.view,
            receipt,
            &capture.retrieved_at,
        )?;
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
    fn measure_source(
        &mut self,
        source: &Scope,
        fields: Vec<String>,
        full_window: bool,
        datasets: &[(String, u64)],
        answered: &mut BTreeMap<String, Vec<Value>>,
    ) -> Result<SourceMeasurements, Diagnostic> {
        if self.request.max_population_fields_per_source.is_some() {
            loop {
                match stratified_source(
                    self.request,
                    source,
                    &fields,
                    full_window,
                    datasets,
                    answered,
                )? {
                    SourceProgress::Complete(measured) => return Ok(*measured),
                    SourceProgress::Pending(probes) => {
                        for p in probes {
                            let id = probe_id(&self.request.environment.view, &p);
                            let rows = self.execute(p)?;
                            answered.insert(id, rows);
                        }
                    }
                }
            }
        }
        let mut measured = sampled_measurements(self.request, source, fields, full_window);
        for p in tag_probes(self.request, source, full_window)? {
            let rows = self.execute(p.clone())?;
            population_counts(&p, &rows, &mut measured.tags)?;
        }
        measured.tag_window = Some(window(self.request, !full_window)?);
        for p in selected_population_probes(self.request, source, &measured)? {
            let rows = self.execute(p.clone())?;
            population_counts(&p, &rows, &mut measured.population)?;
        }
        reuse_tag_counts(self.request, &mut measured)?;
        let sampled = measured.fieldset_seen.iter().cloned().collect::<Vec<_>>();
        for p in record_kind_probes(self.request, source, &sampled, &measured.tags, answered)? {
            let id = probe_id(&self.request.environment.view, &p);
            let rows = self.execute(p)?;
            answered.insert(id, rows);
        }
        for facet in kind_facets(self.request, source, &sampled, &measured.tags, answered)? {
            measured.record_kinds.push(facet.metadata());
        }
        Ok(measured)
    }
    fn measure(&mut self) -> Result<Pack, Diagnostic> {
        let mut sources = self.request.sources.clone();
        if self.request.census {
            let rows = self.execute(census_probe(self.request)?)?;
            census_sources(&rows, &mut sources)?;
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
        // A source whose volume is zero takes no further search and stays out of the pack.
        let (mut live, mut bases) = (Vec::new(), Vec::new());
        for s in &sources {
            validate_scope(s)?;
            let p = volume_probe(self.request, s)?;
            let id = probe_id(&self.request.environment.view, &p);
            let kind = p.kind.clone();
            let rows = self.execute(p)?;
            let (volume, datasets) = base_measurement(&kind, &rows)?;
            if volume > 0 {
                live.push(s.clone());
                bases.push((id, rows, datasets));
            }
        }
        if live.is_empty() {
            return Err(fail(ALL_QUIET_SOURCES));
        }
        let sources = live;
        // Every live source is listed before any source's dependent measurements.
        let mut listings = Vec::new();
        for (s, (base, rows, datasets)) in sources.iter().zip(bases) {
            let mut fields = Vec::new();
            let mut answered = BTreeMap::from([(base, rows)]);
            if self.request.depth != DiscoveryDepth::SourcesOnly {
                let p = fieldset_probe(self.request, s)?;
                let id = probe_id(&self.request.environment.view, &p);
                let rows = self.execute(p)?;
                fields = fieldset_fields(&rows)?;
                answered.insert(id, rows);
            }
            let mut full_window = false;
            if self.sparse_fieldset_fallback
                && fields.is_empty()
                && self.request.depth != DiscoveryDepth::SourcesOnly
            {
                let p = sparse_fieldset_probe(self.request, s)?;
                let id = probe_id(&self.request.environment.view, &p);
                let rows = self.execute(p)?;
                fields = fieldset_fields(&rows)?;
                answered.insert(id, rows);
                full_window = true;
            }
            if fields.is_empty() && self.request.depth != DiscoveryDepth::SourcesOnly {
                return Err(fail(EMPTY_FIELD_LISTING));
            }
            if self.request.depth != DiscoveryDepth::SourcesOnly {
                let mut known_observed: BTreeSet<String> = fields.iter().cloned().collect();
                if datasets.iter().any(|(_, count)| *count > 0)
                    && record_kind_candidates(self.request).contains(&"#event.dataset")
                {
                    known_observed.insert("#event.dataset".into());
                }
                validate_mandatory_population(self.request, s, &known_observed)?;
            }
            listings.push((datasets, fields, full_window, answered));
        }
        let mut data = PackData::default();
        for (s, (datasets, listing, full_window, mut answered)) in sources.into_iter().zip(listings)
        {
            let SourceMeasurements {
                fields,
                fieldset_seen,
                population,
                record_kinds,
                tags,
                ..
            } = if self.request.depth == DiscoveryDepth::SourcesOnly {
                sampled_measurements(self.request, &s, vec![], false)
            } else {
                self.measure_source(&s, listing.clone(), full_window, &datasets, &mut answered)?
            };
            let datasets = datasets
                .into_iter()
                .map(|(value, _)| value)
                .collect::<Vec<_>>();
            // Value shapes by namespaced field, from the sample and positive value facet rows.
            let mut shapes = BTreeMap::new();
            if let Some(p) = value_sample_probe(self.request, &s, &fields, full_window)? {
                let rows = self.execute(p.clone())?;
                sample_shapes(&p, &rows, &mut shapes);
            }
            let sid = source_id(&s);
            let source_window = format!("{}/{}", self.request.start, self.request.end);
            let selected = population.keys().cloned().collect();
            let current_plan = source_uses_tag_batch_policy(&self.report.captures, &s);
            let measurements =
                field_captures_for(&self.report.captures, &s, Some(&selected), current_plan)?;
            let base = volume_probe(self.request, &s)?;
            let volume = self
                .report
                .captures
                .iter()
                .position(|capture| capture.probe == base)
                .expect("completed source has a volume capture");
            let source_provenance = self.provenance(volume);
            let source_pid = source_provenance["id"].clone();
            for (index, _) in self
                .report
                .captures
                .iter()
                .enumerate()
                .filter(|(_, capture)| capture.probe.source == s)
            {
                data.provenance.push(self.provenance(index));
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
            if self.request.depth == DiscoveryDepth::SourcesOnly {
                source["evidence"]["discovery_depth"] = json!("sources-only");
            }
            if self.request.depth != DiscoveryDepth::SourcesOnly {
                source["evidence"]["measured_fields"] =
                    json!(population.keys().collect::<Vec<_>>());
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
            let mut namespace_fields: BTreeSet<(String, bool)> = fields
                .iter()
                .chain(&fieldset_seen)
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
                    self.report
                        .captures
                        .iter()
                        .enumerate()
                        .find_map(|(index, capture)| {
                            (capture.probe.source == s
                                && matches!(
                                    capture.probe.kind.as_str(),
                                    "fieldset" | "kind-fieldset"
                                )
                                && capture
                                    .receipt
                                    .events
                                    .iter()
                                    .any(|row| fieldset_name(row) == Some(original.as_str())))
                            .then_some(index)
                        })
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
            for sample in value_sources(self.request, &s, &listing, &tags, full_window, &answered)?
            {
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
                if !data.fields.iter().any(|v| v["id"] == fid) {
                    return Err(fail(
                        "Requested value field was not observed or declared in this source.",
                    ));
                }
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
        }
        let pack = Pack::new(self.request.environment.clone(), timestamp(), data)?;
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
    let mut run = Run {
        backend,
        request,
        deadline: Instant::now() + remaining,
        origin,
        sparse_fieldset_fallback,
        report: DiscoverReport {
            schema_version: 1,
            environment: request.environment.clone(),
            status: "error".into(),
            active_pack_updated: false,
            captures: vec![],
            diagnostics: vec![],
        },
    };
    let result = validate_request(request).and_then(|_| run.measure());
    match result {
        Ok(pack) => {
            run.report.status = "complete".into();
            (Some(pack), run.report)
        }
        Err(d) => {
            run.report.diagnostics.push(d);
            (None, run.report)
        }
    }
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
/// A source's event count and `#event.dataset` rows over the request window, from the answer to
/// its first search. A `volume` answer counts events and lists no dataset. A `volume-dataset`
/// answer is one row holding `total` alone when no event has a dataset, otherwise one row per
/// dataset, each with its `events` and the same positive `total`. Events without a dataset are
/// in `total` only, so the count is always `total`. Any other shape is refused.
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
    let datasets = kind_facet(rows, "#event.dataset", None)?.values;
    let mut listed = 0_u64;
    for (row, (_, events)) in rows.iter().zip(&datasets) {
        if row.as_object().is_none_or(|map| map.len() != 3) || number(row.get("total"))? != total {
            return Err(malformed());
        }
        listed = listed.checked_add(*events).ok_or_else(malformed)?;
    }
    if total == 0 || listed > total {
        return Err(malformed());
    }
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
            depth: DiscoveryDepth::Full,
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
            depth: DiscoveryDepth::Full,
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
        let probe = value_sample_probe(&r, &source, &fields, false)
            .unwrap()
            .unwrap();
        assert_eq!(probe.fields, fields[..3]);
        assert!(probe.query.encode_utf16().count() <= MAX_QUERY_UTF16);
        // Tags, raw messages and patterns are never projected; without a data field, no probe.
        let ineligible = ["#type", "@rawstring", "a.*", "items[].id"].map(String::from);
        assert!(
            value_sample_probe(&r, &source, &ineligible, false)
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
}
