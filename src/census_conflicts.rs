//! Pure per-source selector-conflict planning and candidate filtering for opt-in sources-only censuses.
use crate::{
    contracts::Diagnostic,
    environment::{self, Pack, PackData, Selectors},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Warning diagnostic emitted once per source skipped because of a selector restriction conflict.
pub const SOURCE_CONFLICT_SKIPPED: &str = "SOURCE_CONFLICT_SKIPPED";
/// Warning diagnostic emitted when every census source was skipped and no pack change occurred.
pub const CENSUS_NO_CHANGE: &str = "CENSUS_NO_CHANGE";
/// Terminal report and step status when every census source was skipped without mutating the pack.
pub const NO_CHANGE_STATUS: &str = "no-change";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectorRestrictions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sourcetype: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkippedSource {
    pub retained_source_id: String,
    pub candidate_source_id: String,
    pub selectors: Selectors,
    pub retained_restrictions: SelectorRestrictions,
    pub reason: String,
}

impl PartialEq for SkippedSource {
    fn eq(&self, other: &Self) -> bool {
        self.retained_source_id == other.retained_source_id
            && self.candidate_source_id == other.candidate_source_id
            && self.selectors.repo == other.selectors.repo
            && self.selectors.type_ == other.selectors.type_
            && self.selectors.event_family == other.selectors.event_family
            && self.selectors.sourcetype == other.selectors.sourcetype
            && self.retained_restrictions == other.retained_restrictions
            && self.reason == other.reason
    }
}

impl Eq for SkippedSource {}

#[derive(Debug)]
pub enum MergePlan {
    Updated {
        pack: Box<Pack>,
        notices: Vec<Diagnostic>,
        skipped: Vec<SkippedSource>,
    },
    NoChange {
        notices: Vec<Diagnostic>,
        skipped: Vec<SkippedSource>,
    },
}

pub fn is_conflict_notice(diagnostic: &Diagnostic) -> bool {
    matches!(
        diagnostic.code.as_str(),
        SOURCE_CONFLICT_SKIPPED | CENSUS_NO_CHANGE
    )
}

pub fn skip_notice(skipped: &SkippedSource) -> Diagnostic {
    let mut diagnostic = Diagnostic::warning(
        SOURCE_CONFLICT_SKIPPED,
        format!(
            "Skipped source {} (candidate {}, selector {}): {}",
            skipped.retained_source_id,
            skipped.candidate_source_id,
            describe_selectors(&skipped.selectors),
            skipped.reason
        ),
    );
    diagnostic.reference = Some(skipped.retained_source_id.clone());
    diagnostic
}

pub fn no_change_notice(skipped_count: usize) -> Diagnostic {
    let noun = if skipped_count == 1 {
        "source"
    } else {
        "sources"
    };
    Diagnostic::warning(
        CENSUS_NO_CHANGE,
        format!(
            "All {skipped_count} census {noun} conflicted with narrower retained selector restrictions; active pack was not changed and the census receipt was retained."
        ),
    )
}

/// Plan a merge of `candidate` into `old`, optionally skipping only recognized local selector
/// restriction conflicts (such as a broader census selector against `event_family` or a distinct
/// `sourcetype`). Corrupt packs, environment mismatches, timestamp regressions, broken references
/// and invalid source statuses remain strict errors.
pub fn plan_merge(
    old: Option<&Pack>,
    candidate: &Pack,
    skip_conflicts: bool,
) -> Result<MergePlan, Diagnostic> {
    plan_merge_with_owner_evidence(
        old,
        std::borrow::Cow::Borrowed(candidate),
        skip_conflicts,
        |_| {},
    )
}

pub(crate) fn plan_merge_with_owner_evidence(
    old: Option<&Pack>,
    candidate: std::borrow::Cow<'_, Pack>,
    skip_conflicts: bool,
    record_owners: impl FnOnce(&mut PackData),
) -> Result<MergePlan, Diagnostic> {
    let Some(old) = old else {
        candidate.validate()?;
        environment::validate_incoming_fields(&candidate)?;
        return Ok(MergePlan::Updated {
            pack: Box::new(candidate.into_owned()),
            notices: Vec::new(),
            skipped: Vec::new(),
        });
    };
    let candidate = candidate.as_ref();
    if !skip_conflicts {
        return environment::merge_with_notices(old, candidate).map(|(pack, notices)| {
            MergePlan::Updated {
                pack: Box::new(pack),
                notices,
                skipped: Vec::new(),
            }
        });
    }

    old.validate()?;
    candidate.validate()?;
    if old.environment != candidate.environment {
        return Err(Diagnostic::error(
            "PACK_ENVIRONMENT_MISMATCH",
            "Cloud, tenant and searchable target must all match.",
        ));
    }
    if environment::parse_time(&candidate.created_at)? <= environment::parse_time(&old.created_at)?
    {
        return Err(invalid(
            "An older or same-time snapshot cannot replace current evidence.",
        ));
    }
    environment::validate_incoming_fields(candidate)?;

    let mut retained_positions: BTreeMap<_, _> = old
        .data
        .sources
        .iter()
        .enumerate()
        .filter_map(|(index, record)| {
            environment::source(record)
                .ok()?
                .selectors
                .map(|selectors| ((selectors.repo, selectors.type_), index))
        })
        .collect();

    let mut skipped = Vec::new();
    let mut skipped_ids = BTreeSet::new();
    for fresh_record in &candidate.data.sources {
        let fresh = environment::source(fresh_record)?;
        if !matches!(
            fresh.inventory_status.as_str(),
            "reconciled" | "observed-only"
        ) {
            return Err(invalid(
                "Only completed source measurements can replace a source.",
            ));
        }
        let fresh_selectors = fresh.selectors.clone().unwrap_or_default();
        let Some(old_index) = retained_positions
            .remove(&(fresh_selectors.repo.clone(), fresh_selectors.type_.clone()))
        else {
            continue;
        };
        let retained = environment::source(&old.data.sources[old_index])?;
        let old_selectors = retained.selectors.clone().unwrap_or_default();
        if !environment::compatible_selector_restrictions(&old_selectors, &fresh_selectors) {
            let (event_family, sourcetype) = environment::effective_restrictions(&old_selectors);
            let retained_restrictions = SelectorRestrictions {
                event_family: event_family.map(str::to_owned),
                sourcetype: sourcetype.map(str::to_owned),
            };
            let reason = restriction_conflict_reason(&old_selectors, &fresh_selectors);
            skipped_ids.insert(fresh.id.clone());
            skipped.push(SkippedSource {
                retained_source_id: retained.id,
                candidate_source_id: fresh.id,
                selectors: fresh_selectors,
                retained_restrictions,
                reason,
            });
        }
    }

    if skipped.is_empty() {
        return environment::merge_with_notices(old, candidate).map(|(pack, notices)| {
            MergePlan::Updated {
                pack: Box::new(pack),
                notices,
                skipped: Vec::new(),
            }
        });
    }

    let mut notices = skipped.iter().map(skip_notice).collect::<Vec<_>>();
    if skipped_ids.len() == candidate.data.sources.len() && !candidate.data.sources.is_empty() {
        notices.push(no_change_notice(skipped.len()));
        return Ok(MergePlan::NoChange { notices, skipped });
    }

    let filtered = filter_candidate(candidate, &skipped_ids, record_owners)?;
    let (pack, merge_notices) = environment::merge_with_notices(old, &filtered)?;
    notices.extend(merge_notices);
    Ok(MergePlan::Updated {
        pack: Box::new(pack),
        notices,
        skipped,
    })
}

fn filter_candidate(
    candidate: &Pack,
    skipped_ids: &BTreeSet<String>,
    record_owners: impl FnOnce(&mut PackData),
) -> Result<Pack, Diagnostic> {
    let mut kept_sources = Vec::new();
    let mut referenced_provenance = BTreeSet::new();

    for record in &candidate.data.sources {
        let source = environment::source(record)?;
        if skipped_ids.contains(&source.id) {
            continue;
        }
        if let Some(parent) = source
            .relationship
            .as_ref()
            .and_then(|relationship| relationship.parent_repo_id.as_deref())
            && skipped_ids.contains(parent)
        {
            return Err(invalid(&format!(
                "Source {} references skipped conflicting source {} as parent_repo_id.",
                source.id, parent
            )));
        }
        for pid in &source.provenance_ids {
            referenced_provenance.insert(pid.clone());
        }
        kept_sources.push(record.clone());
    }

    let mut kept_fields = Vec::new();
    let mut kept_field_ids = BTreeSet::new();
    for record in &candidate.data.fields {
        let field = environment::field(record)?;
        if skipped_ids.contains(&field.source_id) {
            continue;
        }
        kept_field_ids.insert(field.id.clone());
        for pid in &field.provenance_ids {
            referenced_provenance.insert(pid.clone());
        }
        kept_fields.push(record.clone());
    }

    let mut kept_values = Vec::new();
    for record in &candidate.data.values {
        let field_id = record
            .get("field_id")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Value record is missing field_id."))?;
        if !kept_field_ids.contains(field_id) {
            continue;
        }
        for pid in record
            .get("provenance_ids")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            referenced_provenance.insert(pid.to_owned());
        }
        kept_values.push(record.clone());
    }

    let mut kept_annotations = Vec::new();
    for record in &candidate.data.annotations {
        let source_id = record
            .get("source_id")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Annotation record is missing source_id."))?;
        if skipped_ids.contains(source_id) {
            continue;
        }
        kept_annotations.push(record.clone());
    }

    let kept_provenance = candidate
        .data
        .provenance
        .iter()
        .filter(|record| {
            record
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|pid| referenced_provenance.contains(pid))
        })
        .cloned()
        .collect();

    let mut data = PackData {
        sources: kept_sources,
        fields: kept_fields,
        values: kept_values,
        provenance: kept_provenance,
        annotations: kept_annotations,
    };
    // The first proof carries run-wide owner evidence and may belong to a skipped source.
    if data.provenance.first() != candidate.data.provenance.first() {
        record_owners(&mut data);
    }
    Pack::new(
        candidate.environment.clone(),
        candidate.created_at.clone(),
        data,
    )
}

fn restriction_conflict_reason(retained: &Selectors, incoming: &Selectors) -> String {
    let retained_parts = describe_restrictions(retained);
    let incoming_parts = describe_restrictions(incoming);
    if !retained_parts.is_empty() && incoming_parts.is_empty() {
        format!(
            "retained source restricts {retained_parts}; a broad measurement cannot replace narrower source evidence."
        )
    } else if retained_parts.is_empty() && !incoming_parts.is_empty() {
        format!(
            "incoming source restricts {incoming_parts}, differing from the unrestricted retained source."
        )
    } else {
        format!(
            "retained selector restrictions ({retained_parts}) differ from incoming selector restrictions ({incoming_parts})."
        )
    }
}

fn describe_restrictions(selectors: &Selectors) -> String {
    let (event_family, sourcetype) = environment::effective_restrictions(selectors);
    let mut parts = Vec::new();
    if let Some(family) = event_family {
        parts.push(format!("event_family={family}"));
    }
    if let Some(st) = sourcetype {
        parts.push(format!("sourcetype={st}"));
    }
    parts.join(", ")
}

fn describe_selectors(selectors: &Selectors) -> String {
    let mut parts = Vec::new();
    if let Some(repo) = selectors.repo.as_deref() {
        parts.push(format!("repo={repo}"));
    }
    if let Some(type_) = selectors.type_.as_deref() {
        parts.push(format!("type={type_}"));
    }
    if parts.is_empty() {
        "unscoped".into()
    } else {
        parts.join(", ")
    }
}

fn invalid(message: &str) -> Diagnostic {
    Diagnostic::error("PACK_INTEGRITY", message)
}
