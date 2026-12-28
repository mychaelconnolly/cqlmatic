//! Inventory keeps its own copy of the completed evidence. A native run never
//! becomes a resumable, inventory-owned relay checkpoint.
use super::*;
use crate::discovery::{DiscoverReport, DiscoveryDepth};
mod adoption;
pub use adoption::{NativeAdoption, NativeFieldAdoption};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeRun {
    pub path: String,
    pub proof_sha256: String,
    pub run_id: String,
    pub after_relay: usize,
    pub sources: BTreeMap<String, NativeCoverage>,
    /// What the run counted for selected sources without measurement credit, such as every zero.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub volumes: BTreeMap<String, NativeVolume>,
    pub binding_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeCoverage {
    pub end: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retrieved_at: Option<String>,
    pub depth: DiscoveryDepth,
    pub listing: Option<bool>,
    pub fields: BTreeSet<String>,
    pub value_fields: BTreeSet<String>,
    /// When the measurements of `fields` were retrieved. Earlier releases saved none.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub measured_at: BTreeSet<String>,
}

impl NativeCoverage {
    /// Orderable measurement key `(end, start, retrieved_at)` matching pack measurement ordering.
    /// Legacy records without `start` or `retrieved_at` still order by parsed `end`.
    pub fn measurement_key(
        &self,
    ) -> (
        Option<time::OffsetDateTime>,
        Option<time::OffsetDateTime>,
        Option<time::OffsetDateTime>,
    ) {
        (
            environment::parse_time(&self.end).ok(),
            self.start
                .as_deref()
                .and_then(|value| environment::parse_time(value).ok()),
            self.retrieved_at
                .as_deref()
                .and_then(|value| environment::parse_time(value).ok()),
        )
    }
}

impl NativeRun {
    fn binding(&self) -> String {
        let measured = (
            &self.path,
            &self.proof_sha256,
            &self.run_id,
            self.after_relay,
            &self.sources,
        );
        // A record with credited sources only keeps the binding earlier releases wrote.
        let bytes = if self.volumes.is_empty() {
            serde_json::to_vec(&measured)
        } else {
            serde_json::to_vec(&(measured, &self.volumes))
        };
        sha256_hex(&bytes.expect("native inventory evidence is serializable"))
    }

    /// A run in which every selected source had zero events. It has no pack.
    pub fn all_quiet(
        run_id: String,
        path: String,
        proof_sha256: String,
        after_relay: usize,
    ) -> Self {
        Self {
            path,
            proof_sha256,
            run_id,
            after_relay,
            sources: BTreeMap::new(),
            volumes: BTreeMap::new(),
            binding_sha256: String::new(),
        }
    }

    /// Bind the record again after its path or volumes changed.
    pub fn rebind(&mut self) {
        self.binding_sha256 = self.binding();
    }

    pub fn quiet_source_ids(&self) -> Vec<String> {
        let zeros = self.volumes.iter().filter(|(_, v)| v.events == 0);
        zeros.map(|(id, _)| id.clone()).collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn adopt(
        run_id: String,
        path: String,
        proof_sha256: String,
        after_relay: usize,
        request: &DiscoverRequest,
        report: &DiscoverReport,
        fresh: &Pack,
        active: &Pack,
    ) -> Result<Self, Diagnostic> {
        if request.environment != active.environment || fresh.environment != active.environment {
            return Err(fail(
                "Native evidence does not match the confirmed inventory environment.",
            ));
        }
        let mut sources = BTreeMap::new();
        let retained = active
            .data
            .sources
            .iter()
            .map(environment::source)
            .collect::<Result<Vec<_>, _>>()?;
        let mut field_keys = BTreeMap::new();
        for (identity, field) in field_coverage::canonical_field_winners(active) {
            if let Some(measurement) = field.measurement {
                field_keys.insert(identity, measurement);
            }
        }
        let measured_fields = field_coverage::canonical_field_winners(fresh);
        if !report_skipped_all(report) {
            for raw in &fresh.data.sources {
                let measured = environment::source(raw)?;
                let Some(sel) = measured.selectors.as_ref() else {
                    continue;
                };
                if measured.inventory_status == "stale"
                    || environment::linked_stale(fresh, &measured.provenance_ids)
                    || measured.evidence.as_ref().and_then(|e| e.observed) != Some(true)
                {
                    continue;
                }
                let scope = Scope {
                    repo: sel.repo.clone(),
                    type_: sel.type_.clone(),
                    event: None,
                };
                let scope_id = discovery::source_id(&scope);
                let Some(candidate) = retained.iter().find(|s| {
                    s.selectors.as_ref().is_some_and(|other| {
                        other.repo == sel.repo
                            && other.type_ == sel.type_
                            && environment::compatible_selector_restrictions(other, sel)
                    })
                }) else {
                    continue;
                };
                if source_skipped_in_report(report, &candidate.id, &measured.id, &scope_id) {
                    continue;
                }
                let Some(key) = environment::source_measurement(fresh, &measured) else {
                    continue;
                };
                let Some(active_key) = environment::source_measurement(active, candidate) else {
                    continue;
                };
                if candidate.inventory_status == "stale"
                    || environment::linked_stale(active, &candidate.provenance_ids)
                    || candidate.evidence.as_ref().and_then(|e| e.observed) != Some(true)
                    || active_key < key
                {
                    continue;
                }
                let source_matched = active_key == key;
                let mut fields = BTreeSet::new();
                let mut measured_at = BTreeSet::new();
                for ((_, field_name), field) in measured_fields
                    .iter()
                    .filter(|((source_id, _), _)| source_id == &measured.id)
                {
                    let Some(proof) = field.measurement else {
                        continue;
                    };
                    if field_keys
                        .get(&(candidate.id.clone(), field_name.clone()))
                        .is_some_and(|actual| {
                            actual.key() == proof.key()
                                && actual.observed == proof.observed
                                && actual.rate == proof.rate
                        })
                    {
                        fields.insert(field_name.clone());
                        measured_at.extend(rfc3339(proof.retrieved_at));
                    }
                }
                // Explicit population lists can accompany a real fieldset. Only a run
                // that actually listed this source may update its listing coverage.
                let listing = report
                    .captures
                    .iter()
                    .any(|capture| {
                        capture.probe.source == scope && capture.probe.kind == "fieldset"
                    })
                    .then(|| {
                        discovery::source_listing_coverage(fresh, &measured.provenance_ids)
                            == discovery::ListingCoverage::Complete
                    });
                // When a newer active source measurement supersedes this run's source
                // measurement, credit the run only if it still owns verified active field
                // measurements (never an unrelated older source-only or superseded run).
                if !source_matched && fields.is_empty() {
                    continue;
                }
                let retrieved_at = rfc3339(key.2);
                sources.insert(
                    scope_id,
                    NativeCoverage {
                        end: request.end.clone(),
                        start: Some(request.start.clone()),
                        retrieved_at,
                        depth: request.depth,
                        listing,
                        value_fields: request
                            .value_fields
                            .iter()
                            .filter(|f| fields.contains(*f))
                            .cloned()
                            .collect(),
                        measured_at,
                        fields,
                    },
                );
            }
        }
        let mut run = Self {
            path,
            proof_sha256,
            run_id,
            after_relay,
            sources,
            volumes: BTreeMap::new(),
            binding_sha256: String::new(),
        };
        run.binding_sha256 = run.binding();
        Ok(run)
    }
}

fn rfc3339(time: time::OffsetDateTime) -> Option<String> {
    time.to_offset(time::UtcOffset::UTC)
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

fn report_skipped_all(report: &DiscoverReport) -> bool {
    report.status == crate::census_conflicts::NO_CHANGE_STATUS
        || report
            .diagnostics
            .iter()
            .any(|d| d.code == crate::census_conflicts::CENSUS_NO_CHANGE)
}

fn skipped_candidate_id(message: &str) -> Option<&str> {
    let (_, rest) = message.split_once(" (candidate ")?;
    let (candidate, _) = rest.split_once(", selector ")?;
    (!candidate.is_empty()).then_some(candidate)
}

fn source_skipped_in_report(
    report: &DiscoverReport,
    candidate_id: &str,
    measured_id: &str,
    scope_id: &str,
) -> bool {
    report.diagnostics.iter().any(|d| {
        d.code == crate::census_conflicts::SOURCE_CONFLICT_SKIPPED
            && (d
                .reference
                .as_deref()
                .is_some_and(|id| id == candidate_id || id == measured_id || id == scope_id)
                || skipped_candidate_id(&d.message)
                    .is_some_and(|id| id == measured_id || id == scope_id || id == candidate_id))
    })
}

impl InventoryState {
    pub(super) fn validate_native_runs(&self) -> Result<(), Diagnostic> {
        let mut seen = BTreeSet::new();
        for run in &self.native_runs {
            if !seen.insert(&run.run_id)
                || run.after_relay > self.discovery_runs.len()
                || !sha256_valid(&run.proof_sha256)
                || !sha256_valid(&run.run_id)
                || run.binding_sha256 != run.binding()
                || (run.sources.is_empty() && run.volumes.is_empty())
                || self.target.is_none()
                || (self.packs.is_empty() && !run.sources.is_empty())
                || run
                    .sources
                    .keys()
                    .chain(run.volumes.keys())
                    .any(|id| !self.sources.iter().any(|s| &s.id == id))
            {
                return Err(fail("Invalid retained native measurement binding."));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeMeasurementStatus {
    pub run_id: String,
    pub depth: DiscoveryDepth,
    pub end: String,
    pub bounded_complete: bool,
    pub listing_complete: Option<bool>,
}
