//! Single-source field coverage calculation, listing status, residual unmeasured
//! field discovery helpers, and status rendering formatters.
use super::*;
use crate::language::plan;
use std::borrow::Cow;

pub const FIELD_COVERAGE_OVERLAP_NOTE: &str = "observed and measured_zero are disjoint subsets of measured; declared can overlap measured, observed, and listed_only; field listing completeness is tracked separately from population measurement coverage.";

/// Completeness of a source's field listing, tracked separately from population
/// measurement coverage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum FieldListingStatus {
    /// No field listing evidence is retained for this source (for example,
    /// before discovery, sources-only depth, or targeted-only probes).
    #[default]
    Unknown,
    /// The retained field listing is partial or capped; omitted field names
    /// are not proven absent.
    Partial,
    /// The retained field listing covers a shorter window than the source was measured over.
    /// Fields that occur only outside it are not in it.
    Sampled,
    /// A complete field listing was retained for the source's discovery window.
    Complete,
}

impl FieldListingStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Partial => "partial (capped; omission does not prove absence)",
            Self::Sampled => "sampled (a shorter window; omission does not prove absence)",
            Self::Complete => "complete",
        }
    }
}

/// Exact counts of distinct canonical fields within one source, or summed across
/// sources overall.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FieldCoverageCounts {
    /// Distinct canonical fields known for this source (or summed across sources overall).
    pub total: usize,
    /// Fields present in a field listing without a qualifying population measurement.
    /// Can overlap `declared` when a listed field is also declared.
    pub listed_only: usize,
    /// Fields with a qualifying population measurement (`observed` plus `measured_zero`,
    /// or another qualified measurement record).
    pub measured: usize,
    /// Subset of `measured`: fields with qualifying positive observation evidence.
    pub observed: usize,
    /// Subset of `measured`: fields with a qualifying zero-count measurement.
    pub measured_zero: usize,
    /// Fields without a qualifying population measurement (`total - measured`),
    /// equal to `listed_only + declared_only + unmeasured_other`.
    pub unmeasured: usize,
    /// Fields declared by a bound parser or pack contract. Can overlap `measured`,
    /// `observed`, and `listed_only` when a declared field also has evidence.
    pub declared: usize,
    /// Subset of `declared` with neither qualifying measurement nor listing-only evidence.
    pub declared_only: usize,
    /// Overlap: fields that are both `declared` and `measured`.
    pub declared_and_measured: usize,
    /// Overlap: fields that are both `declared` and `observed`.
    pub declared_and_observed: usize,
    /// Overlap: fields that are both `declared` and `listed_only`.
    pub declared_and_listed_only: usize,
    /// Fields that are `declared` and not `observed`.
    pub unobserved_declared: usize,
    /// Unmeasured fields that are neither `listed_only` nor `declared_only`
    /// (for example, legacy undated, stale, incomplete, or not-reobserved records).
    pub unmeasured_other: usize,
}

impl FieldCoverageCounts {
    /// Computes exact coverage counts in a single pass from a source's distinct
    /// canonical `FieldStatus` records.
    pub fn from_fields(fields: &[FieldStatus]) -> Self {
        let mut counts = Self::default();
        for field in fields {
            counts.total += 1;
            if field.measured {
                counts.measured += 1;
                if field.observed {
                    counts.observed += 1;
                } else if field.measured_zero {
                    counts.measured_zero += 1;
                }
            } else {
                counts.unmeasured += 1;
                if field.listed_only {
                    counts.listed_only += 1;
                } else if !field.declared {
                    counts.unmeasured_other += 1;
                }
            }
            if field.declared {
                counts.declared += 1;
                if !field.observed {
                    counts.unobserved_declared += 1;
                }
                if field.measured {
                    counts.declared_and_measured += 1;
                    if field.observed {
                        counts.declared_and_observed += 1;
                    }
                } else if field.listed_only {
                    counts.declared_and_listed_only += 1;
                } else {
                    counts.declared_only += 1;
                }
            }
        }
        counts
    }

    /// These counts without the listed names that need no measurement. One run measures at most
    /// 4,000 fields of a source, and that many finish it.
    pub fn open(&self) -> Self {
        let mut open = self.clone();
        let needed = discovery::MAX_FIELDS_PER_SOURCE.saturating_sub(self.measured);
        open.listed_only = self.listed_only.min(needed);
        open.unmeasured -= self.listed_only - open.listed_only;
        open
    }

    pub fn add_assign(&mut self, other: &Self) {
        self.total += other.total;
        self.listed_only += other.listed_only;
        self.measured += other.measured;
        self.observed += other.observed;
        self.measured_zero += other.measured_zero;
        self.unmeasured += other.unmeasured;
        self.declared += other.declared;
        self.declared_only += other.declared_only;
        self.declared_and_measured += other.declared_and_measured;
        self.declared_and_observed += other.declared_and_observed;
        self.declared_and_listed_only += other.declared_and_listed_only;
        self.unobserved_declared += other.unobserved_declared;
        self.unmeasured_other += other.unmeasured_other;
    }
}

/// Per-source field coverage summary computed once in `assess_source`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SourceFieldCoverage {
    pub counts: FieldCoverageCounts,
    pub listing: FieldListingStatus,
    /// The window of a `sampled` listing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listing_window: Option<String>,
    /// The partial listing has the limit of an earlier release, so a new one can hold more names.
    #[serde(skip)]
    short_listing: bool,
    /// Precise residual action for unmeasured fields or a partial listing on this source, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_action: Option<String>,
}

/// Global field coverage summary aggregated across all sources in `InventoryStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct InventoryFieldCoverage {
    pub counts: FieldCoverageCounts,
    pub complete_listing_sources: usize,
    /// Sources whose field listing covers a shorter window than their measurement.
    #[serde(default)]
    pub sampled_listing_sources: usize,
    pub partial_listing_sources: usize,
    pub unknown_listing_sources: usize,
    pub sources_with_unmeasured_fields: usize,
    pub overlap_note: String,
    /// Precise residual action for unmeasured fields or partial listings across expected sources, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_action: Option<String>,
}

impl Default for InventoryFieldCoverage {
    fn default() -> Self {
        Self {
            counts: FieldCoverageCounts::default(),
            complete_listing_sources: 0,
            sampled_listing_sources: 0,
            partial_listing_sources: 0,
            unknown_listing_sources: 0,
            sources_with_unmeasured_fields: 0,
            overlap_note: FIELD_COVERAGE_OVERLAP_NOTE.into(),
            residual_action: None,
        }
    }
}

impl InventoryFieldCoverage {
    pub fn from_sources(sources: &[SourceStatus], mode: DiscoveryMode) -> Self {
        let mut coverage = Self::default();
        for source in sources {
            coverage.counts.add_assign(&source.field_coverage.counts);
            match source.field_coverage.listing {
                FieldListingStatus::Complete => coverage.complete_listing_sources += 1,
                FieldListingStatus::Sampled => coverage.sampled_listing_sources += 1,
                FieldListingStatus::Partial => coverage.partial_listing_sources += 1,
                FieldListingStatus::Unknown => coverage.unknown_listing_sources += 1,
            }
            if source.field_coverage.counts.unmeasured > 0 {
                coverage.sources_with_unmeasured_fields += 1;
            }
        }
        coverage.residual_action = global_residual_action(sources, mode, None);
        coverage
    }
}

/// Residual unmeasured canonical fields for one source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ResidualSourceFields {
    pub source_id: String,
    pub selectors: Scope,
    pub listing: FieldListingStatus,
    pub counts: FieldCoverageCounts,
    /// Distinct canonical unmeasured field names in deterministic sorted order.
    pub unmeasured_fields: Vec<String>,
}

/// Canonical display name for a field within a source, collapsing tag spelling
/// variants such as `event.dataset` (`is_tag: true`) and `#event.dataset` (`is_tag: true`).
pub fn canonical_field_name(path: &str, is_tag: Option<bool>) -> String {
    if is_tag == Some(true) {
        let canonical = environment::canonical_field_path(path, true);
        if canonical == "#" && path == "#" {
            "#".into()
        } else {
            format!("#{canonical}")
        }
    } else {
        path.to_owned()
    }
}

/// A local retry hint's evidence binding. It can suppress automatic work, never grant proof.
#[derive(Debug, Clone, Serialize)]
pub struct ResidualFieldEvidence {
    pub field: String,
    pub retained_sha256: String,
    pub blocker: Option<String>,
    #[serde(skip)]
    pub field_boundary_blocked: bool,
}

pub struct ResidualEvidence<'a> {
    pack: &'a Pack,
    index: environment::PackIndex<'a>,
    aliases: BTreeMap<(String, String), Vec<environment::LegacyField>>,
}

impl<'a> ResidualEvidence<'a> {
    pub fn new(pack: &'a Pack) -> Self {
        let mut aliases = BTreeMap::<_, Vec<_>>::new();
        for field in pack
            .data
            .fields
            .iter()
            .filter_map(|raw| environment::field(raw).ok())
        {
            aliases
                .entry((
                    field.source_id.clone(),
                    canonical_field_name(&field.path, field.is_tag),
                ))
                .or_default()
                .push(field);
        }
        Self {
            pack,
            index: environment::PackIndex::new(pack),
            aliases,
        }
    }

    pub fn fields(
        &self,
        scope: &Scope,
        names: &[String],
        start: &str,
        end: &str,
    ) -> Result<Vec<ResidualFieldEvidence>, Diagnostic> {
        let pack = self.pack;
        let clock = environment::parse_time(&pack.created_at)?;
        let start = environment::parse_time(start)?;
        let end = environment::parse_time(end)?;
        if start >= end {
            return Err(fail("Residual measurement start must precede end."));
        }
        let source = pack
            .data
            .sources
            .iter()
            .filter_map(|raw| environment::source(raw).ok())
            .find(|source| {
                source.selectors.as_ref().is_some_and(|selectors| {
                    selectors.repo == scope.repo && selectors.type_ == scope.type_
                })
            });
        let boundary = source
            .as_ref()
            .filter(|source| environment::source_requires_boundary(pack, source))
            .map(|source| environment::source_evidence_boundary(pack, source))
            .transpose()?;
        let source_blocker = if let Some(source) = &source {
            let selectors = source
                .selectors
                .as_ref()
                .expect("selected source has selectors");
            let unrestricted = environment::Selectors {
                repo: scope.repo.clone(),
                type_: scope.type_.clone(),
                ..Default::default()
            };
            if !environment::compatible_selector_restrictions(selectors, &unrestricted) {
                Some("source-mismatch")
            } else if boundary
                .as_ref()
                .is_some_and(|(boundary, _)| start <= *boundary)
            {
                Some("source-boundary")
            } else {
                None
            }
        } else {
            None
        };
        let source_key = source
            .as_ref()
            .and_then(|s| environment::source_measurement(pack, s))
            .map(|(end, start, retrieved)| {
                (
                    end.unix_timestamp_nanos(),
                    start.unix_timestamp_nanos(),
                    retrieved.unix_timestamp_nanos(),
                )
            });
        let mut result = Vec::new();
        for name in names {
            let aliases = source
                .as_ref()
                .and_then(|source| self.aliases.get(&(source.id.clone(), name.clone())));
            let mut field_blockers = BTreeSet::new();
            let mut evidence = Vec::new();
            for field in aliases.into_iter().flatten() {
                let measurement = self.index.field_measurement(field, clock);
                let stale = field.refresh_status.is_some()
                    || self.index.linked_stale(&field.provenance_ids);
                let field_boundary =
                    self.index
                        .field_statement_date(field, clock, measurement.is_some());
                if measurement.is_some_and(|m| (end, start) < (m.end, m.start)) {
                    field_blockers.insert("older-field-window");
                }
                if field_boundary.is_some_and(|(at, _)| start <= at) {
                    field_blockers.insert("field-boundary");
                }
                let key = measurement.map(|m| {
                    (
                        m.end.unix_timestamp_nanos(),
                        m.start.unix_timestamp_nanos(),
                        m.retrieved_at.unix_timestamp_nanos(),
                    )
                });
                let value = json!({"kind":field.evidence_kind,"coverage":field.coverage,"window":field.observation_window,
                    "refresh":field.refresh_status,"stale":stale,"key":key,"boundary":field_boundary.map(|(_, date)| date)});
                evidence
                    .push(serde_json::to_vec(&value).expect("JSON field evidence is serializable"));
            }
            evidence.sort();
            let blocker = source_blocker.or_else(|| field_blockers.first().copied());
            let payload = json!({
                "source":source.as_ref().map(|s| (&s.selectors, &s.inventory_status, s.evidence.as_ref().and_then(|e| e.observed))),
                "source_key":source_key,"source_boundary":boundary.as_ref().map(|(_, text)| text),
                "fields":evidence,
            });
            result.push(ResidualFieldEvidence {
                field: name.clone(),
                retained_sha256: sha256_hex(
                    &serde_json::to_vec(&payload).expect("JSON evidence is serializable"),
                ),
                blocker: blocker.map(str::to_owned),
                field_boundary_blocked: field_blockers.contains("field-boundary"),
            });
        }
        Ok(result)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MeasurementTime {
    Legacy(Option<time::OffsetDateTime>),
    Qualified(
        (
            time::OffsetDateTime,
            time::OffsetDateTime,
            time::OffsetDateTime,
        ),
    ),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RecordRank {
    Other {
        not_reobserved: bool,
    },
    Documented,
    Measured {
        key: MeasurementTime,
        observed: bool,
        zero: bool,
        rate: Option<u64>,
    },
}

fn field_evidence(
    pack: &Pack,
    field: &environment::LegacyField,
    dates: &[String],
    measurement: Option<environment::FieldMeasurement>,
) -> (RecordRank, bool, bool, bool) {
    let not_reobserved = field.refresh_status.as_deref() == Some("not-reobserved");
    let observed = !not_reobserved
        && !environment::linked_stale(pack, &field.provenance_ids)
        && field.evidence_kind == "observed"
        && field
            .coverage
            .as_ref()
            .is_some_and(|c| c.observed == Some(true))
        && !dates.is_empty();
    let measured = measurement.is_some()
        || !not_reobserved
            && !environment::linked_stale(pack, &field.provenance_ids)
            && !dates.is_empty()
            && (observed || field.coverage.as_ref().is_some_and(|c| c.rate.is_some()));
    let measured_zero = measured
        && !observed
        && field.evidence_kind == "observed"
        && if let Some(m) = measurement {
            !m.observed && m.rate.is_none_or(|rate| rate == 0.0)
        } else {
            field
                .coverage
                .as_ref()
                .is_some_and(|c| c.observed != Some(true) && c.rate == Some(0.0))
        };
    let rank = if measured {
        RecordRank::Measured {
            key: measurement.map_or_else(
                || {
                    MeasurementTime::Legacy(
                        dates
                            .iter()
                            .filter_map(|d| environment::parse_time(d).ok())
                            .max(),
                    )
                },
                |m| MeasurementTime::Qualified(m.key()),
            ),
            observed,
            zero: measured_zero,
            rate: field
                .coverage
                .as_ref()
                .and_then(|c| c.rate)
                .map(f64::to_bits),
        }
    } else if field.evidence_kind == "documented" {
        RecordRank::Documented
    } else {
        RecordRank::Other { not_reobserved }
    };
    (rank, observed, measured, measured_zero)
}

/// Coverage and proof adoption must select the same record for canonical aliases.
pub(super) struct CanonicalField {
    pub field: environment::LegacyField,
    pub measurement: Option<environment::FieldMeasurement>,
}

// Only disagreements at the newest measurement key can withhold credit. Use the
// same rule while folding the status fields and while adopting native proof.
fn update_conflict(conflicting: &mut bool, previous: RecordRank, incoming: RecordRank) {
    if let (
        RecordRank::Measured {
            key: previous_key,
            observed: previous_observed,
            zero: previous_zero,
            rate: previous_rate,
        },
        RecordRank::Measured {
            key: incoming_key,
            observed: incoming_observed,
            zero: incoming_zero,
            rate: incoming_rate,
        },
    ) = (previous, incoming)
    {
        if incoming_key > previous_key {
            *conflicting = false;
        } else if incoming_key == previous_key
            && (previous_observed != incoming_observed
                || previous_zero != incoming_zero
                || previous_rate
                    .zip(incoming_rate)
                    .is_some_and(|(left, right)| f64::from_bits(left) != f64::from_bits(right)))
        {
            *conflicting = true;
        }
    }
}

pub(super) fn canonical_field_winners(pack: &Pack) -> BTreeMap<(String, String), CanonicalField> {
    let prov = provenance_map(pack);
    let mut winners = BTreeMap::new();
    for field in pack
        .data
        .fields
        .iter()
        .filter_map(|raw| environment::field(raw).ok())
    {
        let dates = qualifying_dates_from_map(&prov, &field.provenance_ids);
        let measurement = environment::field_measurement(pack, &field);
        let rank = field_evidence(pack, &field, &dates, measurement).0;
        let identity = (
            field.source_id.clone(),
            canonical_field_name(&field.path, field.is_tag),
        );
        let entry = winners
            .entry(identity)
            .or_insert_with(|| (rank, field.clone(), measurement, false));
        update_conflict(&mut entry.3, entry.0, rank);
        if (rank, &field.id) > (entry.0, &entry.1.id) {
            *entry = (rank, field, measurement, entry.3);
        }
    }
    winners
        .into_iter()
        .map(|(identity, (_, field, measurement, conflicting))| {
            (
                identity,
                CanonicalField {
                    field,
                    measurement: measurement.filter(|_| !conflicting),
                },
            )
        })
        .collect()
}

struct FoldedPackField {
    rank: RecordRank,
    conflicting: bool,
    winner_id: String,
    declared: bool,
    observed: bool,
    measured: bool,
    measurement: Option<environment::FieldMeasurement>,
    measured_zero: bool,
    listed_only: bool,
    not_reobserved: bool,
    values_saved: bool,
    evidence_dates: Vec<String>,
}

/// What one finished run measured for one source. The map can hold another measurement of the same
/// field, which this run says nothing about.
pub(super) struct RunProof<'a> {
    /// None for a run whose names are gone: an earlier release pruned it without saving them.
    fields: Option<&'a BTreeSet<String>>,
    start: Option<time::OffsetDateTime>,
    end: time::OffsetDateTime,
    /// Empty for a run saved by an earlier release: then its window alone decides.
    answered_at: Cow<'a, BTreeSet<time::OffsetDateTime>>,
}

impl RunProof<'_> {
    pub(super) fn covers(&self, field: &FieldStatus) -> bool {
        field.measurement.is_some_and(|active| {
            self.start.is_none_or(|start| start <= active.start)
                && active.end <= self.end
                && (self.answered_at.is_empty() || self.answered_at.contains(&active.retrieved_at))
        }) && self
            .fields
            .is_none_or(|fields| fields.contains(&field.field))
    }
}

pub(super) fn answer_times(saved: &BTreeSet<String>) -> BTreeSet<time::OffsetDateTime> {
    saved
        .iter()
        .filter_map(|text| environment::parse_time(text).ok())
        .collect()
}

pub(super) fn run_proofs<'a>(
    source_id: &str,
    relays: &[&'a super::DiscoveryRun],
    receipts: &[(&'a super::NativeRun, &'a super::NativeCoverage)],
    packs: &'a IndexedPacks,
) -> Vec<RunProof<'a>> {
    let time = |text: &str| environment::parse_time(text).ok();
    let relays = relays.iter().filter_map(|run| {
        let saved = run.measured_fields.get(source_id);
        let fields = saved.or_else(|| packs.relay_fields.get(&run.state_path)?.get(source_id));
        let nameless = run.pruned_at.is_some()
            && run.lacks_field_names()
            && !run.quiet_source_ids.iter().any(|id| id == source_id);
        if fields.is_none() && !nameless {
            return None;
        }
        Some(RunProof {
            fields,
            start: time(&run.start),
            end: time(&run.end)?,
            answered_at: packs
                .relay_answers
                .get(&run.state_path)
                .map_or_else(Cow::default, Cow::Borrowed),
        })
    });
    let natives = receipts.iter().filter_map(|(_, coverage)| {
        Some(RunProof {
            fields: Some(&coverage.fields),
            start: coverage.start.as_deref().and_then(time),
            end: time(&coverage.end)?,
            answered_at: Cow::Owned(answer_times(&coverage.measured_at)),
        })
    });
    relays.chain(natives).collect()
}

fn is_deployment_source_type(source_type: Option<&str>) -> bool {
    matches!(
        source_type,
        Some("ngsiem-api" | "mcp-observation" | "console-export")
    )
}

fn provenance_map(pack: &Pack) -> BTreeMap<&str, &Value> {
    pack.data
        .provenance
        .iter()
        .filter_map(|record| Some((record["id"].as_str()?, record)))
        .collect()
}

type ListingTimeKey = (time::OffsetDateTime, time::OffsetDateTime);

fn is_qualifying_deployment_provenance(p: &Value) -> bool {
    matches!(
        p["source_type"].as_str(),
        Some("ngsiem-api" | "mcp-observation")
    ) && matches!(
        p["coverage_status"].as_str(),
        Some("complete" | "observed-only" | "reconciled")
    )
}

fn is_partial_listing_provenance(p: &Value) -> bool {
    is_deployment_source_type(p["source_type"].as_str())
        && match p["coverage_status"].as_str() {
            Some("partial") => true,
            Some("incomplete") => {
                p["sampling"]["method"].as_str() != Some(discovery::TARGETED_LISTING_OMITTED_METHOD)
            }
            _ => false,
        }
}

fn provenance_time_key(p: &Value) -> Option<ListingTimeKey> {
    let window = p["observation_window"].as_str()?;
    let (start, end) = window.split_once('/')?;
    let start = environment::parse_time(start).ok()?;
    let end = environment::parse_time(end).ok()?;
    if start >= end {
        return None;
    }
    let retrieved = environment::parse_time(p["retrieved_at"].as_str()?).ok()?;
    Some((end, retrieved))
}

fn qualifying_dates_from_map(prov: &BTreeMap<&str, &Value>, ids: &[String]) -> Vec<String> {
    ids.iter()
        .filter_map(|id| prov.get(id.as_str()).copied())
        .filter(|p| is_qualifying_deployment_provenance(p))
        .filter_map(|p| p["retrieved_at"].as_str().map(str::to_owned))
        .collect()
}

fn has_partial_provenance(prov: &BTreeMap<&str, &Value>, ids: &[String]) -> bool {
    ids.iter()
        .filter_map(|id| prov.get(id.as_str()).copied())
        .any(is_partial_listing_provenance)
}

/// Folds all `LegacyField` records for `pack_source` in `pack` by canonical field name,
/// independent of record order inside `pack.data.fields`, and returns the pack's own
/// field-listing completeness status.
pub(super) fn apply_pack_source_fields(
    pack: &Pack,
    pack_source: &environment::LegacySource,
    observed_source: bool,
    prior_listing: Option<&super::ListingEvidence>,
    fields: &mut BTreeMap<String, FieldStatus>,
) -> FieldListingStatus {
    let prov = provenance_map(pack);
    let observed_value_fields: BTreeSet<&str> = pack
        .data
        .values
        .iter()
        .filter(|v| v["evidence_kind"] == "observed")
        .filter_map(|v| v["field_id"].as_str())
        .collect();

    let mut folded: BTreeMap<String, FoldedPackField> = BTreeMap::new();
    let mut any_partial_field = false;
    let mut any_untimed_partial_field = false;
    let mut latest_partial_field_key: Option<ListingTimeKey> = None;
    let mut any_qualifying_field = false;
    let mut latest_qualifying_field_key: Option<ListingTimeKey> = None;

    for field in pack
        .data
        .fields
        .iter()
        .filter_map(|f| environment::field(f).ok())
        .filter(|f| f.source_id == pack_source.id)
    {
        for p in field
            .provenance_ids
            .iter()
            .filter_map(|id| prov.get(id.as_str()).copied())
        {
            if is_partial_listing_provenance(p) {
                any_partial_field = true;
                match provenance_time_key(p) {
                    Some(key) => {
                        latest_partial_field_key =
                            Some(latest_partial_field_key.map_or(key, |cur| cur.max(key)));
                    }
                    None => any_untimed_partial_field = true,
                }
            }
            if field.evidence_kind != "declared"
                && is_qualifying_deployment_provenance(p)
                && let Some(key) = provenance_time_key(p)
            {
                latest_qualifying_field_key =
                    Some(latest_qualifying_field_key.map_or(key, |cur| cur.max(key)));
            }
        }
        let dates = qualifying_dates_from_map(&prov, &field.provenance_ids);
        if field.evidence_kind != "declared" && !dates.is_empty() {
            any_qualifying_field = true;
        }
        let name = canonical_field_name(&field.path, field.is_tag);
        let not_reobserved = field.refresh_status.as_deref() == Some("not-reobserved");
        let measurement = environment::field_measurement(pack, &field);
        let (rank, observed, measured, measured_zero) =
            field_evidence(pack, &field, &dates, measurement);
        let listed_only = !measured && field.evidence_kind == "documented";
        let declared = field.evidence_kind == "declared"
            || field
                .coverage
                .as_ref()
                .is_some_and(|c| c.declared == Some(true));
        let values_saved = observed_value_fields.contains(field.id.as_str());

        match folded.get_mut(&name) {
            None => {
                folded.insert(
                    name,
                    FoldedPackField {
                        rank,
                        conflicting: false,
                        winner_id: field.id.clone(),
                        declared,
                        observed,
                        measured,
                        measurement,
                        measured_zero,
                        listed_only,
                        not_reobserved,
                        values_saved,
                        evidence_dates: dates,
                    },
                );
            }
            Some(existing) => {
                existing.declared |= declared;
                existing.values_saved |= values_saved;
                existing.evidence_dates.extend(dates);
                update_conflict(&mut existing.conflicting, existing.rank, rank);
                if (rank, &field.id) > (existing.rank, &existing.winner_id) {
                    existing.rank = rank;
                    existing.winner_id = field.id.clone();
                    existing.observed = observed;
                    existing.measured = measured;
                    existing.measurement = measurement;
                    existing.measured_zero = measured_zero;
                    existing.listed_only = listed_only;
                    existing.not_reobserved = not_reobserved;
                }
            }
        }
    }

    for (name, mut combined) in folded {
        if combined.conflicting {
            combined.observed = false;
            combined.measured = false;
            combined.measurement = None;
            combined.measured_zero = false;
            combined.listed_only = false;
        }
        let entry = super::field_entry(fields, &name);
        entry.not_reobserved = combined.not_reobserved;
        entry.observed = combined.observed;
        entry.measured = combined.measured;
        entry.measurement = combined.measurement;
        entry.measured_zero = combined.measured_zero;
        entry.listed_only = combined.listed_only && !combined.measured;
        entry.declared |= combined.declared;
        entry.evidence_dates.extend(combined.evidence_dates);
        if combined.values_saved {
            entry.values = Progress::Done;
            entry.values_saved = true;
        }
    }

    let sources_only = pack_source
        .evidence
        .as_ref()
        .and_then(|e| e.discovery_depth.as_deref())
        == Some("sources-only");
    let source_listing = discovery::source_listing_coverage(pack, &pack_source.provenance_ids);
    let source_partial = source_listing == discovery::ListingCoverage::Partial
        || pack_source.inventory_status == "incomplete"
        || has_partial_provenance(&prov, &pack_source.provenance_ids);
    if source_partial {
        return FieldListingStatus::Partial;
    }

    // A sources-only or population-only refresh omits the field listing. Retain
    // Partial when carried-over field listing provenance is partial; otherwise
    // report Unknown without conflating omitted listings with truncation.
    if sources_only || source_listing == discovery::ListingCoverage::Unknown {
        let superseded = prior_listing.is_some_and(|listing| {
            listing.complete != Some(false)
                && !any_untimed_partial_field
                && latest_partial_field_key
                    .is_some_and(|key| (listing.end, listing.retrieved) > key)
        });
        return if any_partial_field && !superseded {
            FieldListingStatus::Partial
        } else {
            FieldListingStatus::Unknown
        };
    }

    let complete_listing_key = (observed_source && !environment::source_stale(pack, pack_source))
        .then(|| {
            let (end, _start, retrieved) = environment::source_measurement(pack, pack_source)?;
            let key = (end, retrieved);
            let has_run_fields = pack_source
                .evidence
                .as_ref()
                .is_some_and(|e| e.measured_fields.is_some())
                || latest_qualifying_field_key.is_some_and(|field_key| field_key >= key);
            has_run_fields.then_some(key)
        })
        .flatten();

    if any_partial_field {
        let superseded = !any_untimed_partial_field
            && complete_listing_key.is_some_and(|complete_key| {
                latest_partial_field_key.is_some_and(|partial_key| complete_key > partial_key)
            });
        if !superseded {
            return FieldListingStatus::Partial;
        }
    }

    if observed_source
        && (pack_source
            .evidence
            .as_ref()
            .is_some_and(|e| e.measured_fields.is_some())
            || any_qualifying_field)
    {
        FieldListingStatus::Complete
    } else {
        FieldListingStatus::Unknown
    }
}

pub(super) fn resolve_field_listing(
    pack_listing: FieldListingStatus,
    native: Option<&NativeMeasurementStatus>,
) -> FieldListingStatus {
    match native.and_then(|status| status.listing_complete) {
        Some(false) => FieldListingStatus::Partial,
        Some(true) => match pack_listing {
            FieldListingStatus::Partial => FieldListingStatus::Partial,
            _ => FieldListingStatus::Complete,
        },
        None => match native {
            Some(status) if status.depth == discovery::DiscoveryDepth::SourcesOnly => {
                match pack_listing {
                    FieldListingStatus::Partial => FieldListingStatus::Partial,
                    _ => FieldListingStatus::Unknown,
                }
            }
            _ => pack_listing,
        },
    }
}

pub(super) fn summarize_source_coverage(
    fields: &[FieldStatus],
    listing: FieldListingStatus,
    listing_window: Option<String>,
    short_listing: bool,
    mode: DiscoveryMode,
    has_run_or_receipt: bool,
) -> SourceFieldCoverage {
    let counts = FieldCoverageCounts::from_fields(fields);
    let unproven = fields.iter().filter(|f| f.needs_measurement_proof).count();
    let short_listing = short_listing && listing == FieldListingStatus::Partial;
    let residual_action = if short_listing {
        Some(format!(
            "{SHORT_LISTING} Run discovery for this source again."
        ))
    } else {
        source_residual_action(&counts.open(), unproven, listing, mode, has_run_or_receipt)
    };
    SourceFieldCoverage {
        counts,
        listing,
        listing_window,
        short_listing,
        residual_action,
    }
}

const SHORT_LISTING: &str = "The field listing stopped at the 4,000-name limit of an earlier release; a listing now holds up to 20,000 names.";

fn plural(count: usize, singular: &'static str, plural: &'static str) -> &'static str {
    if count == 1 { singular } else { plural }
}

fn unmeasured_breakdown(counts: &FieldCoverageCounts) -> String {
    let mut parts = Vec::new();
    if counts.listed_only > 0 {
        parts.push(format!("{} listed-only", counts.listed_only));
    }
    if counts.declared_only > 0 {
        parts.push(format!("{} declared-only", counts.declared_only));
    }
    if counts.unmeasured_other > 0 {
        parts.push(format!("{} legacy-other", counts.unmeasured_other));
    }
    parts.join(", ")
}

/// The fields whose requested values are all that a source still waits for.
pub fn pending_values(fields: &[FieldStatus]) -> Vec<&str> {
    if fields
        .iter()
        .any(|f| !f.measured && !f.listed_only || f.needs_measurement_proof)
    {
        return vec![];
    }
    fields
        .iter()
        .filter(|f| f.values_requested && f.values != Progress::Done)
        .map(|f| f.field.as_str())
        .collect()
}

pub fn pending_values_step(names: &[&str]) -> String {
    let mut listed = names
        .iter()
        .take(10)
        .map(|name| crate::language::ast::quote(name))
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > 10 {
        listed.push_str(&format!(" and {} more", names.len() - 10));
    }
    format!(
        "An earlier run asked for values of {listed} and got none. Submit prepare-discovery with these names in value_fields and a window with events, then relay with next-probe."
    )
}

fn proof_gap(
    counts: &FieldCoverageCounts,
    unproven: usize,
    partial: usize,
    per_source: bool,
) -> String {
    let u = counts.unmeasured;
    let word = plural(unproven, "field", "fields");
    let mut gap = if u == 0 {
        let verb = plural(unproven, "lacks", "lack");
        format!("{unproven} measured {word} {verb} matching run proof.")
    } else {
        let qualifier = if per_source { "residual " } else { "" };
        format!(
            "Coverage gaps include {u} {qualifier}unmeasured {} ({}) and {unproven} measured {word} lacking run proof.",
            plural(u, "field", "fields"),
            unmeasured_breakdown(counts)
        )
    };
    if partial > 0 {
        gap.push_str(&format!(
            " A partial field listing affects {partial} {}. Omitted names are not proven absent.",
            plural(partial, "source", "sources")
        ));
    }
    gap
}

fn proof_action(
    counts: &FieldCoverageCounts,
    unproven: usize,
    partial: usize,
    per_source: bool,
) -> String {
    let gap = proof_gap(counts, unproven, partial, per_source);
    format!(
        "{gap} Full status marks them with needs_measurement_proof. Import matching native proof, or measure them again. {MEASURE_REMAINING}."
    )
}

fn source_residual_action(
    counts: &FieldCoverageCounts,
    unproven: usize,
    listing: FieldListingStatus,
    mode: DiscoveryMode,
    has_run_or_receipt: bool,
) -> Option<String> {
    if unproven > 0 {
        return Some(proof_action(
            counts,
            unproven,
            usize::from(listing == FieldListingStatus::Partial),
            true,
        ));
    }
    let quick = mode == DiscoveryMode::Quick;
    let prefix = if quick { "Full discovery: " } else { "" };
    let history_note = if !quick && !has_run_or_receipt {
        "; imported pack history alone does not complete discovery"
    } else {
        ""
    };
    let u = counts.unmeasured;
    let fword = plural(u, "field", "fields");
    match (u > 0, listing == FieldListingStatus::Partial) {
        (true, true) => Some(format!(
            "{prefix}Measure {u} residual unmeasured {fword} ({}) with bounded population_fields; field listing is partial, so do not repeat the capped listing{history_note}.",
            unmeasured_breakdown(counts)
        )),
        (true, false) => Some(format!(
            "{prefix}Measure {u} residual unmeasured {fword} ({}) with bounded population_fields{history_note}.",
            unmeasured_breakdown(counts)
        )),
        (false, true) => Some(format!(
            "{prefix}Bounded measurements on known fields are complete, but field listing is partial (omitted names are not proven absent); do not repeat the capped listing, and use explicit population_fields for specific out-of-sample names if needed."
        )),
        (false, false) => None,
    }
}

struct ExpectedResidualTotals {
    counts: FieldCoverageCounts,
    /// Listed names that need no measurement.
    optional_names: usize,
    unmeasured_sources: usize,
    unproven_fields: usize,
    partial_sources: usize,
    short_listings: usize,
}

fn expected_residual_totals(
    sources: &[SourceStatus],
    open_measurements_only: bool,
) -> ExpectedResidualTotals {
    let mut totals = ExpectedResidualTotals {
        counts: FieldCoverageCounts::default(),
        optional_names: 0,
        unmeasured_sources: 0,
        unproven_fields: 0,
        partial_sources: 0,
        short_listings: 0,
    };
    for source in sources
        .iter()
        .filter(|s| s.expected && (!open_measurements_only || s.measurements != Progress::Done))
    {
        let counts = &source.field_coverage.counts;
        let open = counts.open();
        totals.counts.add_assign(&open);
        totals.optional_names += counts.unmeasured - open.unmeasured;
        totals.unproven_fields += source
            .fields
            .iter()
            .filter(|f| f.needs_measurement_proof)
            .count();
        if open.unmeasured > 0 {
            totals.unmeasured_sources += 1;
        }
        if source.field_coverage.listing == FieldListingStatus::Partial {
            totals.partial_sources += 1;
        }
        totals.short_listings += usize::from(source.field_coverage.short_listing);
    }
    totals
}

const MEASURE_REMAINING: &str = "For native discovery, prepare-native-residual builds a request that measures the remaining names of one source, up to 20 names per search and without a new listing. For the relay, select them with population_fields in prepare-discovery";

/// How a paused run goes on. The run at this index is at its time limit.
fn paused_run_step(out_of_time: Option<usize>) -> String {
    match out_of_time {
        Some(index) => format!(
            "Discovery run_index {index} is paused at its time limit. Submit resume-discovery with run_index={index} and max_seconds, 1 to 3600, to give this run more time, or use prepare-discovery for other sources. Then relay with next-probe."
        ),
        None => "Resume a paused run with resume-discovery or use prepare-discovery, then relay with next-probe.".into(),
    }
}

/// Primary measurement step shared by `status`, `summary`, `brief`, and `reconcile`
/// when `open_measurements > 0`. Kept bounded for the 4,096-byte brief contract and
/// free of `/` characters.
pub(super) fn global_measurement_step(
    sources: &[SourceStatus],
    open_measurements: usize,
    values: bool,
    out_of_time: Option<usize>,
) -> String {
    let totals = expected_residual_totals(sources, true);
    let u = totals.counts.unmeasured;
    let p = totals.partial_sources;
    let s = totals.short_listings;
    if s > 0 {
        return format!(
            "{SHORT_LISTING} Run discovery again for {s} expected {}: native discovery, or prepare-discovery and next-probe over the relay.",
            plural(s, "source", "sources")
        );
    }
    if totals.unproven_fields > 0 {
        return proof_action(&totals.counts, totals.unproven_fields, p, false);
    }
    if u > 0 {
        let fword = plural(u, "field", "fields");
        let breakdown = unmeasured_breakdown(&totals.counts);
        if p > 0 {
            let lword = plural(p, "listing", "listings");
            format!(
                "{u} unmeasured {fword} ({breakdown}) and {p} partial field {lword} remain. Do not repeat the capped {lword}. {MEASURE_REMAINING}."
            )
        } else {
            let sword = plural(totals.unmeasured_sources, "source", "sources");
            let paused = if out_of_time.is_some() {
                format!(". {}", paused_run_step(out_of_time))
            } else {
                ", or continue a paused run with resume-discovery.".into()
            };
            format!(
                "{u} unmeasured {fword} ({breakdown}) across {} expected {sword}. {MEASURE_REMAINING}{paused}",
                totals.unmeasured_sources
            )
        }
    } else if p > 0 && p == open_measurements {
        let sword = plural(p, "source", "sources");
        let verb = plural(p, "retains", "retain");
        format!(
            "Bounded measurements on known fields are complete; {p} expected {sword} {verb} a partial field listing, so full_map_complete stays false. Do not repeat capped listings; use explicit population_fields for out-of-sample names if needed."
        )
    } else if p > 0 {
        let verb = plural(p, "retains", "retain");
        format!(
            "Expected sources need measurements ({p} also {verb} a partial field listing). {}",
            paused_run_step(out_of_time)
        )
    } else {
        let open: Vec<_> = sources
            .iter()
            .filter(|s| s.expected && s.measurements != Progress::Done)
            .map(|s| pending_values(&s.fields).len())
            .collect();
        if values && !open.is_empty() && open.iter().all(|&names| names > 0) {
            let count: usize = open.iter().sum();
            return format!(
                "An earlier run asked for values of {count} {} and got none. Submit prepare-discovery with their names in value_fields and a window with events, then relay with next-probe. The next_actions of each source name them.",
                plural(count, "field", "fields")
            );
        }
        format!(
            "Expected sources need measurements. {}",
            paused_run_step(out_of_time)
        )
    }
}

/// Non-blocking residual coverage note when `open.measurements == 0` (for example,
/// Quick mode after a capped discovery run) yet expected sources still carry unmeasured
/// fields or partial field listings. Contains no search-dispatch commands so blocker
/// and `no_new_search` invariants remain intact.
pub(super) fn residual_coverage_note(sources: &[SourceStatus]) -> Option<String> {
    let totals = expected_residual_totals(sources, false);
    let u = totals.counts.unmeasured;
    let p = totals.partial_sources;
    if totals.unproven_fields > 0 {
        return Some(proof_gap(&totals.counts, totals.unproven_fields, p, false));
    }
    let mut notes = Vec::new();
    if u > 0 && p > 0 {
        notes.push(format!(
            "Residual coverage gap: {u} unmeasured {} ({}) and {p} partial field {} remain across expected sources; omitted names are not proven absent.",
            plural(u, "field", "fields"),
            unmeasured_breakdown(&totals.counts),
            plural(p, "listing", "listings")
        ));
    } else if u > 0 {
        notes.push(format!(
            "Residual coverage gap: {u} unmeasured {} ({}) {} across expected sources; measure residual names with bounded population_fields for full population coverage.",
            plural(u, "field", "fields"),
            unmeasured_breakdown(&totals.counts),
            plural(u, "remains", "remain")
        ));
    } else if p > 0 {
        notes.push(format!(
            "Residual coverage gap: {p} expected {} {} a partial field listing; omitted field names are not proven absent.",
            plural(p, "source", "sources"),
            plural(p, "retains", "retain")
        ));
    }
    if totals.short_listings > 0 {
        notes.push(SHORT_LISTING.into());
    }
    let n = totals.optional_names;
    if n > 0 {
        notes.push(format!(
            "{n} {}listed {} no measurement, because an ordinary check accepts a listed name. Measure one with bounded population_fields only when a query needs its population rate or --require-observed.",
            if u > 0 { "more " } else { "" },
            plural(n, "name needs", "names need")
        ));
    }
    (!notes.is_empty()).then(|| notes.join(" "))
}

pub(super) fn global_residual_action(
    sources: &[SourceStatus],
    mode: DiscoveryMode,
    out_of_time: Option<usize>,
) -> Option<String> {
    let open_measurements = sources
        .iter()
        .filter(|s| s.expected && s.measurements != Progress::Done)
        .count();
    let totals = expected_residual_totals(sources, open_measurements > 0);
    if open_measurements > 0
        && (totals.counts.unmeasured > 0
            || totals.unproven_fields > 0
            || totals.partial_sources > 0)
    {
        Some(global_measurement_step(
            sources,
            open_measurements,
            true,
            out_of_time,
        ))
    } else if mode == DiscoveryMode::Quick || open_measurements == 0 {
        residual_coverage_note(sources)
    } else {
        None
    }
}

/// Formats declared-overlap details concisely for text status renderers.
fn format_declared_overlaps(counts: &FieldCoverageCounts) -> String {
    if counts.declared == 0 {
        return String::new();
    }
    let mut parts = Vec::new();
    if counts.declared_only > 0 {
        parts.push(format!("declared-only {}", counts.declared_only));
    }
    if counts.declared_and_observed > 0 {
        parts.push(format!(
            "declared+observed {}",
            counts.declared_and_observed
        ));
    }
    let declared_and_measured_zero = counts
        .declared_and_measured
        .saturating_sub(counts.declared_and_observed);
    if declared_and_measured_zero > 0 {
        parts.push(format!(
            "declared+measured-zero {declared_and_measured_zero}"
        ));
    }
    if counts.declared_and_listed_only > 0 {
        parts.push(format!(
            "declared+listed-only {}",
            counts.declared_and_listed_only
        ));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

fn format_other_unmeasured(counts: &FieldCoverageCounts) -> String {
    if counts.unmeasured_other > 0 {
        format!(" (legacy-other {})", counts.unmeasured_other)
    } else {
        String::new()
    }
}

/// Renders overall field coverage and listing summary lines from `InventoryFieldCoverage`.
pub fn render_overall_field_coverage(coverage: &InventoryFieldCoverage) -> Vec<String> {
    let c = &coverage.counts;
    let mut lines = vec![format!(
        "Fields overall: total {}; listed-only {}; measured {} (observed {}, measured zero {}); declared {}{}; unmeasured {}{}",
        c.total,
        c.listed_only,
        c.measured,
        c.observed,
        c.measured_zero,
        c.declared,
        format_declared_overlaps(c),
        c.unmeasured,
        format_other_unmeasured(c),
    )];
    let source_total = coverage.complete_listing_sources
        + coverage.sampled_listing_sources
        + coverage.partial_listing_sources
        + coverage.unknown_listing_sources;
    if source_total > 0 {
        let partial_note = if coverage.partial_listing_sources > 0 {
            "; partial listings are tracked separately from population measurement coverage"
        } else {
            ""
        };
        let sampled = match coverage.sampled_listing_sources {
            0 => String::new(),
            n => format!(", sampled {n} (a shorter window than the measurement)"),
        };
        lines.push(format!(
            "Field listings: complete {}{sampled}, partial {}, unknown {}{partial_note}",
            coverage.complete_listing_sources,
            coverage.partial_listing_sources,
            coverage.unknown_listing_sources,
        ));
    }
    if c.total > 0 || coverage.partial_listing_sources > 0 {
        lines.push(format!("  Coverage notes: {}", coverage.overlap_note));
    }
    lines
}

/// Renders one source's field coverage and listing summary from `SourceFieldCoverage`.
pub fn render_source_field_coverage(coverage: &SourceFieldCoverage) -> String {
    let c = &coverage.counts;
    let window = match &coverage.listing_window {
        Some(window) => format!(" {window}"),
        None => String::new(),
    };
    format!(
        "fields total {}, listed-only {}, measured {} (observed {}, measured zero {}), declared {}{}, unmeasured {}{}; listing {}{window}",
        c.total,
        c.listed_only,
        c.measured,
        c.observed,
        c.measured_zero,
        c.declared,
        format_declared_overlaps(c),
        c.unmeasured,
        format_other_unmeasured(c),
        coverage.listing.label(),
    )
}

/// Distinct canonical unmeasured field names for a source, in deterministic sorted order.
pub fn residual_unmeasured_fields(source: &SourceStatus) -> Vec<String> {
    let mut names: Vec<String> = source
        .fields
        .iter()
        .filter(|field| !field.measured)
        .map(|field| field.field.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Distinct canonical listed-only field names for a source, in deterministic sorted order.
pub fn residual_listed_only_fields(source: &SourceStatus) -> Vec<String> {
    let mut names: Vec<String> = source
        .fields
        .iter()
        .filter(|field| field.listed_only && !field.measured)
        .map(|field| field.field.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

impl SourceStatus {
    /// Distinct canonical unmeasured field names for this source, in deterministic sorted order.
    pub fn residual_unmeasured_fields(&self) -> Vec<String> {
        residual_unmeasured_fields(self)
    }

    /// Distinct canonical listed-only field names for this source, in deterministic sorted order.
    pub fn residual_listed_only_fields(&self) -> Vec<String> {
        residual_listed_only_fields(self)
    }
}

impl InventoryStatus {
    /// Returns every source (optionally restricted to `expected` sources) that has at least
    /// one unmeasured canonical field, carrying its sorted residual unmeasured field list.
    pub fn residual_unmeasured_sources(&self, expected_only: bool) -> Vec<ResidualSourceFields> {
        self.sources
            .iter()
            .filter(|source| !expected_only || source.expected)
            .filter_map(|source| {
                let unmeasured_fields = residual_unmeasured_fields(source);
                (!unmeasured_fields.is_empty()).then(|| ResidualSourceFields {
                    source_id: source.source_id.clone(),
                    selectors: source.selectors.clone(),
                    listing: source.field_coverage.listing,
                    counts: source.field_coverage.counts.clone(),
                    unmeasured_fields,
                })
            })
            .collect()
    }

    /// Builds one bounded slice of `discovery::FieldSelection` covering only unmeasured
    /// canonical fields across the selected expected sources (at most `max_fields_per_source`
    /// per source, skipping sources with zero unmeasured fields).
    pub fn residual_field_selections(
        &self,
        source_ids: &[String],
        max_fields_per_source: usize,
    ) -> Result<Vec<discovery::FieldSelection>, Diagnostic> {
        if !(1..=4000).contains(&max_fields_per_source) {
            return Err(fail(
                "Residual population field batches must be between 1 and 4000 fields per source.",
            ));
        }
        let mut selections = Vec::new();
        for source in self.sources.iter().filter(|source| {
            source.expected && (source_ids.is_empty() || source_ids.contains(&source.source_id))
        }) {
            let fields: Vec<String> = residual_unmeasured_fields(source)
                .into_iter()
                .filter(|name| plan::checked_field(name).is_ok())
                .take(max_fields_per_source)
                .collect();
            if !fields.is_empty() {
                selections.push(discovery::FieldSelection {
                    source: source.selectors.clone(),
                    fields,
                });
            }
        }
        Ok(selections)
    }
}

impl InventoryState {
    /// Generates one bounded follow-up `DiscoverRequest` targeting only expected sources
    /// and only field names without measurements or matching run proof (up to `max_fields_per_source` per
    /// source, honoring Quick mode's 20-field cap). Returns `Ok(None)` when no expected
    /// source has residual unmeasured fields, including partial-listing sources whose
    /// retained known fields are all measured.
    #[allow(clippy::too_many_arguments)]
    pub fn next_residual_discovery_request(
        &self,
        status: &InventoryStatus,
        start: String,
        end: String,
        source_ids: &[String],
        max_fields_per_source: usize,
        max_queries: u32,
        max_seconds: u64,
    ) -> Result<Option<DiscoverRequest>, Diagnostic> {
        let mut requests = self.residual_discovery_requests_limited(
            status,
            start,
            end,
            source_ids,
            max_fields_per_source,
            max_queries,
            max_seconds,
            Some(1),
        )?;
        Ok(requests.pop())
    }

    /// Generates the full sequence of disjoint, bounded `DiscoverRequest`s covering every
    /// residual unmeasured canonical field across the selected expected sources. Returns an
    /// empty list when no residual unmeasured fields remain.
    #[allow(clippy::too_many_arguments)]
    pub fn residual_discovery_requests(
        &self,
        status: &InventoryStatus,
        start: String,
        end: String,
        source_ids: &[String],
        max_fields_per_source: usize,
        max_queries: u32,
        max_seconds: u64,
    ) -> Result<Vec<DiscoverRequest>, Diagnostic> {
        self.residual_discovery_requests_limited(
            status,
            start,
            end,
            source_ids,
            max_fields_per_source,
            max_queries,
            max_seconds,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn residual_discovery_requests_limited(
        &self,
        status: &InventoryStatus,
        start: String,
        end: String,
        source_ids: &[String],
        max_fields_per_source: usize,
        max_queries: u32,
        max_seconds: u64,
        max_batches: Option<usize>,
    ) -> Result<Vec<DiscoverRequest>, Diagnostic> {
        if !(1..=4000).contains(&max_fields_per_source) {
            return Err(fail(
                "Residual population field batches must be between 1 and 4000 fields per source.",
            ));
        }
        if self.discovery_mode == DiscoveryMode::Quick
            && self.quick_depth == QuickDepth::SourcesOnly
        {
            return Err(fail(
                "Sources-only depth does not measure residual population fields.",
            ));
        }
        if source_ids
            .iter()
            .any(|id| !self.sources.iter().any(|s| s.expected && &s.id == id))
        {
            return Err(self.source_selection_error(true));
        }
        let effective_cap = if self.discovery_mode == DiscoveryMode::Quick {
            max_fields_per_source.min(20)
        } else {
            max_fields_per_source
        };
        let per_source: Vec<(String, Scope, Vec<String>)> = status
            .sources
            .iter()
            .filter(|source| {
                source.expected && (source_ids.is_empty() || source_ids.contains(&source.source_id))
            })
            .filter_map(|source| {
                let mut names: Vec<String> = source
                    .fields
                    .iter()
                    .filter(|field| !field.measured || field.needs_measurement_proof)
                    .filter(|field| plan::checked_field(&field.field).is_ok())
                    .map(|field| field.field.clone())
                    .collect();
                names.sort();
                names.dedup();
                // The source finishes before all of its listed names are measured, so take the
                // other fields first and then the most useful names.
                if names.len() > discovery::MAX_FIELDS_PER_SOURCE {
                    let listed: BTreeSet<&str> = source
                        .fields
                        .iter()
                        .filter(|field| field.listed_only)
                        .map(|field| field.field.as_str())
                        .collect();
                    names.sort_by_key(|name| {
                        (listed.contains(name.as_str()), discovery::wide_order(name))
                    });
                }
                (!names.is_empty())
                    .then(|| (source.source_id.clone(), source.selectors.clone(), names))
            })
            .collect();
        if per_source.is_empty() {
            return Ok(vec![]);
        }
        let batch_count = per_source
            .iter()
            .map(|(_, _, names)| names.len().div_ceil(effective_cap))
            .max()
            .unwrap_or(0);
        let limit = max_batches.map_or(batch_count, |cap| batch_count.min(cap));
        let mut requests = Vec::with_capacity(limit);
        for batch in 0..limit {
            let offset = batch * effective_cap;
            let mut batch_ids = Vec::new();
            let mut selections = Vec::new();
            for (source_id, selectors, names) in &per_source {
                if offset < names.len() {
                    let end_index = (offset + effective_cap).min(names.len());
                    batch_ids.push(source_id.clone());
                    selections.push(discovery::FieldSelection {
                        source: selectors.clone(),
                        fields: names[offset..end_index].to_vec(),
                    });
                }
            }
            if !selections.is_empty() {
                requests.push(self.discovery_request(
                    start.clone(),
                    end.clone(),
                    &batch_ids,
                    vec![],
                    vec![],
                    selections,
                    max_queries,
                    max_seconds,
                )?);
            }
        }
        Ok(requests)
    }
}
