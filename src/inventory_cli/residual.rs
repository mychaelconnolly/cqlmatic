use super::*;

const MAX_RETRY_BYTES: u64 = 1_048_576;
const MAX_RETRIES: usize = 4000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetryRecord {
    source_id: String,
    field: String,
    retained_sha256: String,
    start: String,
    end: String,
    reason: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetryFile {
    schema_version: u32,
    owner_sha256: String,
    target_sha256: String,
    #[serde(default)]
    truncated: bool,
    records: Vec<RetryRecord>,
}

fn identity(path: &Path, state: &InventoryState) -> Result<(PathBuf, String, String), Diagnostic> {
    let owner = storage::path_identity(path)?;
    let owner_sha256 = cqlmatic::sha256_hex(
        &serde_json::to_vec(&(&owner, &state.created_at))
            .map_err(|_| fail("Cannot bind local residual retry history."))?,
    );
    let target_sha256 = cqlmatic::sha256_hex(
        &serde_json::to_vec(
            &state
                .target
                .as_ref()
                .map(|target| (&target.environment, &target.scope)),
        )
        .map_err(|_| fail("Cannot bind the residual target."))?,
    );
    let destination = owner
        .parent()
        .ok_or_else(|| fail("Inventory needs a parent directory."))?
        .join(format!(
            ".inventory-{}-residual-retries.json",
            &owner_sha256[..16]
        ));
    Ok((destination, owner_sha256, target_sha256))
}

fn interval(start: &str, end: &str) -> Result<(String, String), Diagnostic> {
    let start = environment::parse_time(start)?;
    let end = environment::parse_time(end)?;
    if start >= end {
        return Err(fail("Residual measurement start must precede end."));
    }
    let format = |time: time::OffsetDateTime| {
        time.to_offset(time::UtcOffset::UTC)
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|_| fail("Cannot format residual measurement window."))
    };
    Ok((format(start)?, format(end)?))
}

fn known_reason(reason: &str) -> bool {
    matches!(
        reason,
        "older-field"
            | "conflicting-field"
            | "proof-mismatch"
            | "source-proof-mismatch"
            | "stale-source"
            | "source-mismatch"
            | "skipped-source"
            | "measurement-unavailable"
    )
}

fn bound_records(saved: &mut RetryFile) {
    if saved.records.len() > MAX_RETRIES {
        saved.truncated = true;
        saved.records.drain(..saved.records.len() - MAX_RETRIES);
    }
    let header = RetryFile {
        schema_version: saved.schema_version,
        owner_sha256: saved.owner_sha256.clone(),
        target_sha256: saved.target_sha256.clone(),
        truncated: true,
        records: vec![],
    };
    let lengths: Vec<_> = saved
        .records
        .iter()
        .map(|record| {
            serde_json::to_vec(record)
                .expect("retry records are serializable")
                .len()
        })
        .collect();
    let mut bytes = serde_json::to_vec(&header)
        .expect("retry header is serializable")
        .len()
        + 2
        + lengths.iter().sum::<usize>()
        + lengths.len().saturating_sub(1);
    let mut removed = 0;
    while bytes > MAX_RETRY_BYTES as usize && removed < lengths.len() {
        bytes -= lengths[removed] + usize::from(removed + 1 < lengths.len());
        removed += 1;
    }
    if removed > 0 {
        saved.truncated = true;
        saved.records.drain(..removed);
    }
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn read(path: &Path, owner: &str, target: &str) -> Result<(RetryFile, &'static str), Diagnostic> {
    let empty = || RetryFile {
        schema_version: 1,
        owner_sha256: owner.into(),
        target_sha256: target.into(),
        records: vec![],
        truncated: false,
    };
    if !crate::setup_cli::private_input_exists(path)? {
        return Ok((empty(), "missing"));
    }
    let bytes = storage::read_bytes(path, MAX_RETRY_BYTES)?;
    let saved: RetryFile = serde_json::from_slice(&bytes).map_err(|_| {
        fail("Local residual retry history is invalid; no automatic retry was prepared.")
    })?;
    if saved.schema_version != 1
        || saved.records.len() > MAX_RETRIES
        || !digest(&saved.owner_sha256)
        || !digest(&saved.target_sha256)
    {
        return Err(fail(
            "Local residual retry history exceeds its limits or has an invalid binding.",
        ));
    }
    let mut seen = BTreeSet::new();
    for record in &saved.records {
        if !digest(&record.retained_sha256)
            || !known_reason(&record.reason)
            || record.source_id.len() > 1024
            || record.field.len() > 1024
            || cqlmatic::language::plan::checked_field(&record.field).is_err()
            || interval(&record.start, &record.end)? != (record.start.clone(), record.end.clone())
            || !seen.insert((&record.source_id, &record.field, &record.start, &record.end))
        {
            return Err(fail(
                "Local residual retry history contains an invalid record.",
            ));
        }
    }
    if saved.owner_sha256 != owner || saved.target_sha256 != target {
        return Ok((empty(), "stale"));
    }
    Ok((saved, "valid"))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare(
    path: &Path,
    state: &InventoryState,
    status: &InventoryStatus,
    active: Option<&Pack>,
    source_id: String,
    start: String,
    end: String,
    max_fields: usize,
    max_queries: u32,
    max_seconds: u64,
    retry: bool,
) -> Result<(Option<discovery::DiscoverRequest>, Value), Diagnostic> {
    let (start, end) = interval(&start, &end)?;
    let source = status
        .sources
        .iter()
        .find(|source| source.source_id == source_id && source.expected)
        .ok_or_else(|| fail("Select an expected inventory source for residual discovery."))?;
    let names: Vec<_> = source
        .fields
        .iter()
        .filter(|field| !field.measured || field.needs_measurement_proof)
        .filter(|field| cqlmatic::language::plan::checked_field(&field.field).is_ok())
        .map(|field| field.field.clone())
        .collect();
    let evidence = active
        .map(|pack| {
            inventory::ResidualEvidence::new(pack).fields(&source.selectors, &names, &start, &end)
        })
        .transpose()?
        .unwrap_or_default();
    let (destination, owner, target) = identity(path, state)?;
    let (saved, history_status) = match read(&destination, &owner, &target) {
        Ok((saved, status)) => (Some(saved), status),
        Err(_) => (None, "invalid"),
    };
    let mut blockers = BTreeMap::new();
    let mut stale_records = 0;
    for field in evidence {
        let prior: Vec<_> = saved
            .iter()
            .flat_map(|saved| &saved.records)
            .filter(|record| {
                record.source_id == source_id
                    && record.field == field.field
                    && record.start == start
                    && record.end == end
            })
            .collect();
        stale_records += prior
            .iter()
            .filter(|record| record.retained_sha256 != field.retained_sha256)
            .count();
        if let Some(reason) = field.blocker {
            blockers.insert(field.field, (reason, field.field_boundary_blocked));
        } else if let Some(prior) = prior
            .into_iter()
            .find(|record| record.retained_sha256 == field.retained_sha256)
        {
            blockers.insert(field.field, (prior.reason.clone(), false));
        }
    }
    if history_status == "invalid" {
        for name in &names {
            blockers
                .entry(name.clone())
                .or_insert_with(|| ("retry-history-invalid".into(), false));
        }
    }
    let mut eligible = status.clone();
    for source in &mut eligible.sources {
        if source.source_id == source_id {
            source.fields.retain(|field| {
                blockers
                    .get(&field.field)
                    .is_none_or(|(_, boundary)| retry && !boundary)
            });
        }
    }
    let request = state.next_residual_discovery_request(
        &eligible,
        start,
        end,
        &[source_id],
        max_fields,
        max_queries,
        max_seconds,
    )?;
    let mut reasons = BTreeMap::<&str, usize>::new();
    for (reason, _) in blockers.values() {
        *reasons.entry(reason).or_default() += 1;
    }
    let uncertainty = history_status != "valid"
        || stale_records > 0
        || saved.as_ref().is_some_and(|saved| saved.truncated);
    let partial = source.field_coverage.listing == FieldListingStatus::Partial;
    let enough = source.field_coverage.counts.open().unmeasured == 0
        && !source
            .fields
            .iter()
            .any(|field| field.needs_measurement_proof);
    let pending = !names.is_empty() && !enough || source.measurements != Progress::Done || partial;
    let values = inventory::pending_values(&source.fields);
    let values_step = (state.measures_values() && !values.is_empty())
        .then(|| inventory::pending_values_step(&values));
    let detail = json!({
        "pending":pending,"blocked_total":blockers.len(),
        "blocked_fields":blockers.iter().take(100).map(|(field, (reason, _))| json!({"field":field,"reason":reason})).collect::<Vec<_>>(),
        "blocked_omitted":blockers.len().saturating_sub(100),"reason_counts":reasons,
        "retry_history":history_status,"retry_history_uncertain":uncertainty,"stale_retry_records":stale_records,
        "retry_history_file":destination,
        "retry_override":retry,
        "next_action":if request.is_some() && !pending {
            "This source needs no more measurements. Authorize the prepared request only when a query needs the population rate of these names."
        } else if request.is_some() && partial && enough {
            "This source needs no more measurements. It stays pending because its field listing is partial. Authorize the prepared request only when a query needs the population rate of these names."
        } else if request.is_some() {
            "Review the dispositions and authorize the prepared request. Missing or stale local retry history cannot establish completion and may omit an earlier unsuccessful attempt."
        } else if let Some(step) = &values_step {
            step.as_str()
        } else {
            "No automatic request was prepared. Remaining gaps stay pending. Choose a window that can advance the retained evidence. After reviewing the reasons, use retry:true to include other blocked fields. Preparing never runs searches."
        },
    });
    Ok((request, detail))
}

fn update(
    path: &Path,
    state: &InventoryState,
    proof: &Path,
    active: Option<&Pack>,
) -> Result<(usize, bool), Diagnostic> {
    let active = active.ok_or_else(|| fail("No active pack for residual retry history."))?;
    let (request, audit) = native::audit_snapshot(state, proof, active)?;
    let index = inventory::ResidualEvidence::new(active);
    let (start, end) = interval(&request.start, &request.end)?;
    let (destination, owner, target) = identity(path, state)?;
    let (mut saved, invalid) = match read(&destination, &owner, &target) {
        Ok((saved, _)) => (saved, None),
        Err(_) => {
            // Never replace unreadable, oversized, or non-file contents. Preserve readable
            // corruption before rebuilding hints from this verified import.
            let bytes = storage::read_bytes(&destination, MAX_RETRY_BYTES)?;
            (
                RetryFile {
                    schema_version: 1,
                    owner_sha256: owner,
                    target_sha256: target,
                    truncated: true,
                    records: vec![],
                },
                Some(bytes),
            )
        }
    };
    let mut retained = Vec::new();
    for record in saved.records {
        let Some(source) = state
            .sources
            .iter()
            .find(|source| source.id == record.source_id)
        else {
            continue;
        };
        let evidence = index.fields(
            &source.selectors,
            std::slice::from_ref(&record.field),
            &record.start,
            &record.end,
        )?;
        if evidence[0].retained_sha256 == record.retained_sha256
            && !audit.fields.iter().any(|field| {
                field.source_id == record.source_id
                    && field.field == record.field
                    && (field.credited || record.start == start && record.end == end)
            })
        {
            retained.push(record);
        }
    }
    for field in audit
        .fields
        .iter()
        .filter(|field| !field.credited && known_reason(&field.reason))
    {
        // A targeted request omits the sample listing and measures its explicit fields
        // over the full requested interval. An auxiliary sample must never suppress
        // an untried full-window population measurement.
        let targeted = request.partial_listing
            && request.population_fields.iter().any(|selection| {
                discovery::source_id(&selection.source) == field.source_id
                    && selection.fields.contains(&field.field)
            });
        if !targeted {
            saved.truncated = true;
            continue;
        }
        if field.source_id.len() > 1024
            || field.field.len() > 1024
            || cqlmatic::language::plan::checked_field(&field.field).is_err()
        {
            saved.truncated = true;
            continue;
        }
        let Some(source) = state
            .sources
            .iter()
            .find(|source| source.id == field.source_id)
        else {
            continue;
        };
        let evidence = index.fields(
            &source.selectors,
            std::slice::from_ref(&field.field),
            &start,
            &end,
        )?;
        retained.push(RetryRecord {
            source_id: field.source_id.clone(),
            field: field.field.clone(),
            retained_sha256: evidence[0].retained_sha256.clone(),
            start: start.clone(),
            end: end.clone(),
            reason: field.reason.clone(),
        });
    }
    saved.records = retained;
    bound_records(&mut saved);
    let count = saved.records.len();
    let bytes = serde_json::to_vec(&saved)
        .map_err(|_| fail("Cannot serialize local residual retry history."))?;
    let writer = storage::Writer::acquire(&destination)?;
    if let Some(invalid) = &invalid {
        if storage::read_bytes(&destination, MAX_RETRY_BYTES)? != *invalid {
            return Err(fail(
                "Local residual retry history changed during recovery.",
            ));
        }
        let backup = destination.with_extension("invalid.json");
        if crate::setup_cli::private_input_exists(&backup)? {
            if storage::read_bytes(&backup, MAX_RETRY_BYTES)? != *invalid {
                return Err(fail(
                    "Inspect the previous invalid retry history backup before recovering another.",
                ));
            }
        } else {
            storage::Writer::acquire(&backup)?.create_new_frozen_bytes(invalid, MAX_RETRY_BYTES)?;
        }
    }
    writer.commit_bytes(&bytes, MAX_RETRY_BYTES)?;
    Ok((count, invalid.is_some()))
}

/// Called with the inventory owner lock held, only after its durable commit succeeds.
pub(super) fn after_import(
    path: &Path,
    state: &InventoryState,
    proof: &Path,
    active: Option<&Pack>,
    reply: &mut Value,
) {
    reply["residual_retry_record"] = match update(path, state, proof, active) {
        Ok((count, recovered)) => json!({"status":"saved","records":count,"inventory_saved":true,
            "history_recovered":recovered}),
        Err(_) => json!({"status":"not-saved","inventory_saved":true,
            "message":"Inventory import was saved, but local residual retry history could not be saved. Review proof adoption before repeating a residual search; this does not roll back the import."}),
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "cqlmatic-residual-retry-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> PathBuf {
            self.0.join("retry.json")
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn record(field: &str) -> RetryRecord {
        RetryRecord {
            source_id: "env:source:synthetic".into(),
            field: field.into(),
            retained_sha256: "a".repeat(64),
            start: "2026-01-01T00:00:00Z".into(),
            end: "2026-01-02T00:00:00Z".into(),
            reason: "conflicting-field".into(),
        }
    }
    fn saved() -> RetryFile {
        RetryFile {
            schema_version: 1,
            owner_sha256: "b".repeat(64),
            target_sha256: "c".repeat(64),
            truncated: false,
            records: vec![record("items")],
        }
    }
    fn save(path: &Path, saved: &RetryFile) {
        storage::Writer::acquire(path)
            .unwrap()
            .commit_bytes(&serde_json::to_vec(saved).unwrap(), MAX_RETRY_BYTES)
            .unwrap();
    }

    #[test]
    fn retry_history_missing_legacy_defaults_and_stale_bindings_never_complete_work() {
        let dir = Temp::new();
        let state = saved();
        let (missing, status) =
            read(&dir.path(), &state.owner_sha256, &state.target_sha256).unwrap();
        assert_eq!(status, "missing");
        assert!(missing.records.is_empty());
        let mut legacy = serde_json::to_value(&state).unwrap();
        legacy.as_object_mut().unwrap().remove("truncated");
        std::fs::write(dir.path(), serde_json::to_vec(&legacy).unwrap()).unwrap();
        let (loaded, status) =
            read(&dir.path(), &state.owner_sha256, &state.target_sha256).unwrap();
        assert_eq!(status, "valid");
        assert!(!loaded.truncated);
        assert_eq!(loaded.records.len(), 1);
        for (owner, target) in [
            ("d".repeat(64), state.target_sha256.clone()),
            (state.owner_sha256.clone(), "d".repeat(64)),
        ] {
            let (stale, status) = read(&dir.path(), &owner, &target).unwrap();
            assert_eq!(status, "stale");
            assert!(stale.records.is_empty());
        }
    }

    #[test]
    fn retry_history_rejects_corruption_duplicate_keys_unknown_reasons_and_invalid_windows() {
        let dir = Temp::new();
        let state = saved();
        let duplicate = serde_json::to_string(&state).unwrap().replacen(
            "\"schema_version\":1",
            "\"schema_version\":1,\"schema_version\":1",
            1,
        );
        for bytes in ["{", duplicate.as_str()] {
            std::fs::write(dir.path(), bytes).unwrap();
            assert!(read(&dir.path(), &state.owner_sha256, &state.target_sha256).is_err());
        }
        let mut invalid = vec![saved(), saved(), saved()];
        invalid[0].records[0].reason = "unknown".into();
        invalid[1].records[0].retained_sha256 = "invalid".into();
        invalid[2].records[0].field = "items\0".into();
        for bad in invalid {
            save(&dir.path(), &bad);
            assert!(read(&dir.path(), &state.owner_sha256, &state.target_sha256).is_err());
        }
        let mut bad = saved();
        bad.records.push(bad.records[0].clone());
        save(&dir.path(), &bad);
        assert!(read(&dir.path(), &state.owner_sha256, &state.target_sha256).is_err());
        let mut bad = saved();
        bad.records[0].end = bad.records[0].start.clone();
        save(&dir.path(), &bad);
        assert!(read(&dir.path(), &state.owner_sha256, &state.target_sha256).is_err());
    }

    #[test]
    fn retry_history_prunes_oldest_entries_and_enforces_record_and_byte_budgets() {
        let dir = Temp::new();
        let mut state = saved();
        state.records = (0..=MAX_RETRIES)
            .map(|i| record(&format!("field_{i}")))
            .collect();
        std::fs::write(dir.path(), serde_json::to_vec(&state).unwrap()).unwrap();
        assert!(read(&dir.path(), &state.owner_sha256, &state.target_sha256).is_err());
        bound_records(&mut state);
        assert!(state.records.len() <= MAX_RETRIES);
        assert_ne!(state.records[0].field, "field_0");
        assert_eq!(
            state.records.last().unwrap().field,
            format!("field_{MAX_RETRIES}")
        );
        assert!(state.truncated);
        save(&dir.path(), &state);
        assert_eq!(
            read(&dir.path(), &state.owner_sha256, &state.target_sha256)
                .unwrap()
                .0
                .records
                .len(),
            state.records.len()
        );
        std::fs::write(dir.path(), vec![b' '; MAX_RETRY_BYTES as usize + 1]).unwrap();
        assert!(read(&dir.path(), &state.owner_sha256, &state.target_sha256).is_err());
    }
}
