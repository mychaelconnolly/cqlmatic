use super::*;

/// Explanation of one requested field's relationship to verified and retained evidence.
#[derive(Debug, Clone, Serialize)]
pub struct NativeFieldAdoption {
    pub source_id: String,
    /// A leading `#` identifies the tag namespace.
    pub field: String,
    pub requested: bool,
    pub verified: bool,
    pub credited: bool,
    pub reason: String,
}

/// Transient import diagnostics; this does not change retained proof or inventory formats.
#[derive(Debug, Clone, Serialize)]
pub struct NativeAdoption {
    pub sources: BTreeMap<String, String>,
    pub fields: Vec<NativeFieldAdoption>,
}

fn source_candidate(
    active: &Pack,
    selectors: &environment::Selectors,
) -> Option<environment::LegacySource> {
    active
        .data
        .sources
        .iter()
        .filter_map(|raw| environment::source(raw).ok())
        .find(|source| {
            source.selectors.as_ref().is_some_and(|other| {
                other.repo == selectors.repo
                    && other.type_ == selectors.type_
                    && environment::compatible_selector_restrictions(other, selectors)
            })
        })
}

impl NativeRun {
    pub fn adoption_report(
        &self,
        request: &DiscoverRequest,
        report: &DiscoverReport,
        fresh: &Pack,
        active: &Pack,
    ) -> NativeAdoption {
        let retained = field_coverage::canonical_field_winners(active);
        let measured = field_coverage::canonical_field_winners(fresh);
        let mut audit = NativeAdoption {
            sources: BTreeMap::new(),
            fields: vec![],
        };
        let mut scopes: BTreeMap<String, Scope> = request
            .sources
            .iter()
            .map(|scope| (discovery::source_id(scope), scope.clone()))
            .collect();
        for raw in &fresh.data.sources {
            if let Ok(source) = environment::source(raw)
                && let Some(sel) = source.selectors
            {
                let scope = Scope {
                    repo: sel.repo,
                    type_: sel.type_,
                    event: None,
                };
                scopes.insert(discovery::source_id(&scope), scope);
            }
        }
        for (source_id, scope) in scopes {
            let fresh_source = fresh
                .data
                .sources
                .iter()
                .filter_map(|raw| environment::source(raw).ok())
                .find(|source| {
                    source
                        .selectors
                        .as_ref()
                        .is_some_and(|sel| sel.repo == scope.repo && sel.type_ == scope.type_)
                });
            let candidate = fresh_source
                .as_ref()
                .and_then(|source| source.selectors.as_ref())
                .and_then(|selectors| source_candidate(active, selectors));
            // A later import can replace the count of the source and leave its fields.
            let newer_count = fresh_source.as_ref().zip(candidate.as_ref()).is_some_and(
                |(measured, retained)| {
                    environment::source_measurement(active, retained)
                        > environment::source_measurement(fresh, measured)
                },
            );
            let source_reason = if report_skipped_all(report)
                || fresh_source.as_ref().is_some_and(|source| {
                    source_skipped_in_report(
                        report,
                        candidate.as_ref().map_or("", |s| &s.id),
                        &source.id,
                        &source_id,
                    )
                }) {
                "skipped-source"
            } else if fresh_source.is_none() {
                "measurement-unavailable"
            } else if fresh_source.as_ref().is_some_and(|source| {
                source.inventory_status == "stale"
                    || environment::linked_stale(fresh, &source.provenance_ids)
            }) || candidate.as_ref().is_some_and(|source| {
                source.inventory_status == "stale"
                    || environment::linked_stale(active, &source.provenance_ids)
            }) {
                "stale-source"
            } else if candidate.is_none() {
                "source-mismatch"
            } else if newer_count {
                "older-source"
            } else if !self.sources.contains_key(&source_id) {
                "source-proof-mismatch"
            } else {
                "credited"
            };
            audit
                .sources
                .insert(source_id.clone(), source_reason.into());
            let mut names = BTreeSet::new();
            let mut explicitly_requested = BTreeSet::new();
            let mut has_selection = false;
            for selection in &request.population_fields {
                if selection.source == scope {
                    has_selection = true;
                    names.extend(selection.fields.iter().cloned());
                    explicitly_requested.extend(selection.fields.iter().cloned());
                }
            }
            explicitly_requested.extend(request.value_fields.iter().cloned());
            explicitly_requested.extend(request.kind_fields.iter().cloned());
            names.extend(explicitly_requested.iter().cloned());
            for capture in &report.captures {
                if capture.probe.source == scope
                    && matches!(capture.probe.kind.as_str(), "population" | "tag-batch")
                {
                    names.extend(capture.probe.fields.iter().cloned());
                }
            }
            if let Some(source) = &fresh_source {
                // Retained native writers also support implicit field selection.
                names.extend(
                    measured
                        .iter()
                        .filter(|((id, _), field)| {
                            id == &source.id && field.field.evidence_kind == "observed"
                        })
                        .map(|((_, name), _)| name.clone()),
                );
            }
            for field_name in names {
                let proof = fresh_source
                    .as_ref()
                    .and_then(|source| measured.get(&(source.id.clone(), field_name.clone())))
                    .and_then(|field| field.measurement);
                let actual = candidate
                    .as_ref()
                    .and_then(|source| retained.get(&(source.id.clone(), field_name.clone())))
                    .and_then(|field| field.measurement);
                let exact = proof.zip(actual).is_some_and(|(proof, actual)| {
                    proof.key() == actual.key()
                        && proof.observed == actual.observed
                        && proof.rate == actual.rate
                });
                let credited = exact
                    && matches!(source_reason, "credited" | "older-source")
                    && self
                        .sources
                        .get(&source_id)
                        .is_some_and(|coverage| coverage.fields.contains(&field_name));
                let reason = if credited {
                    "exact-reattachment"
                } else if matches!(
                    source_reason,
                    "skipped-source" | "stale-source" | "source-mismatch"
                ) {
                    source_reason
                } else if let Some(proof) = proof {
                    if let Some(actual) = actual {
                        if actual.key() > proof.key() {
                            "older-field"
                        } else if actual.observed != proof.observed || actual.rate != proof.rate {
                            "conflicting-field"
                        } else if exact {
                            "proof-not-attached"
                        } else {
                            "proof-mismatch"
                        }
                    } else {
                        "conflicting-field"
                    }
                } else {
                    "measurement-unavailable"
                };
                audit.fields.push(NativeFieldAdoption {
                    source_id: source_id.clone(),
                    requested: !has_selection || explicitly_requested.contains(&field_name),
                    field: field_name,
                    verified: proof.is_some(),
                    credited,
                    reason: reason.into(),
                });
            }
        }
        audit
    }
}

impl NativeAdoption {
    /// A bounded page with exact totals; callers can inspect later offsets without searching.
    pub fn page(&self, offset: usize, limit: usize) -> Result<Value, Diagnostic> {
        let total = self.fields.len().max(self.sources.len());
        if !(1..=100).contains(&limit) || offset > total {
            return Err(fail(
                "Native proof pages require limit 1..100 and an offset within the field total.",
            ));
        }
        let mut reasons = BTreeMap::<&str, usize>::new();
        for field in &self.fields {
            *reasons.entry(&field.reason).or_default() += 1;
        }
        let end = offset.saturating_add(limit).min(total);
        Ok(json!({
            "field_total":self.fields.len(),
            "requested_fields":self.fields.iter().filter(|field| field.requested).count(),
            "requested_verified_fields":self.fields.iter().filter(|field| field.requested && field.verified).count(),
            "requested_credited_fields":self.fields.iter().filter(|field| field.requested && field.credited).count(),
            "verified_fields":self.fields.iter().filter(|field| field.verified).count(),
            "credited_fields":self.fields.iter().filter(|field| field.credited).count(),
            "source_count":self.sources.len(),
            "credited_sources":self.sources.values().filter(|reason| reason.as_str() == "credited").count(),
            "sources":self.sources.iter().skip(offset).take(limit).collect::<BTreeMap<_,_>>(),
            "reason_counts":reasons,"fields":&self.fields[offset.min(self.fields.len())..end.min(self.fields.len())],
            "offset":offset,"next_offset":(end < total).then_some(end),
        }))
    }
}
