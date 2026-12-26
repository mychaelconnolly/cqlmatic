use super::*;
use std::borrow::Cow;

fn retained_credit(run: &mut NativeRun, state: &InventoryState) {
    if let Some(retained) = state
        .native_runs
        .iter()
        .find(|retained| retained.run_id == run.run_id)
    {
        run.sources.retain(|source, coverage| {
            if let Some(saved) = retained.sources.get(source) {
                coverage.fields.retain(|name| saved.fields.contains(name));
                coverage
                    .value_fields
                    .retain(|name| saved.value_fields.contains(name));
                true
            } else {
                false
            }
        });
    } else {
        run.sources.clear();
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static RETAINED_NATIVE_REPLAYS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn verify(state: &InventoryState) -> Result<(), Diagnostic> {
    for run in &state.native_runs {
        let bytes = storage::read_bytes(Path::new(&run.path), MAX_STATE_BYTES)?;
        if cqlmatic::sha256_hex(&bytes) != run.proof_sha256 {
            return Err(fail(
                "The retained native measurement snapshot has changed.",
            ));
        }
        let (environment, id) =
            if let Some((environment, id)) = mcp::retained_native_snapshot_identity(&bytes) {
                (environment, Cow::Borrowed(id))
            } else {
                #[cfg(test)]
                RETAINED_NATIVE_REPLAYS.set(RETAINED_NATIVE_REPLAYS.get() + 1);
                // A run without credited measurements can be one that has no pack.
                let quiet = run
                    .sources
                    .is_empty()
                    .then(|| mcp::verify_native_quiet_run(&bytes).ok())
                    .flatten();
                let (request, id) = match quiet {
                    Some((request, _, id)) => (request, id),
                    None => {
                        let (request, _, _, id) = mcp::verify_native_snapshot(&bytes)?;
                        (request, id)
                    }
                };
                (request.environment, Cow::Owned(id))
            };
        if state
            .target
            .as_ref()
            .is_none_or(|t| t.environment != environment)
            || id != run.run_id
        {
            return Err(fail(
                "The retained native measurement belongs to a different run or target.",
            ));
        }
    }
    Ok(())
}

// Adoption compares fields only for source selectors present in the verified measurements.
fn active_for_proof<'a>(active: &'a Pack, fresh: &Pack) -> Cow<'a, Pack> {
    let selector_key = |value: &Value| {
        let selectors = environment::source(value).ok()?.selectors?;
        Some((selectors.repo, selectors.type_))
    };
    let measured: BTreeSet<_> = fresh.data.sources.iter().filter_map(selector_key).collect();
    let sources: Vec<_> = active
        .data
        .sources
        .iter()
        .filter(|row| selector_key(row).is_some_and(|key| measured.contains(&key)))
        .collect();
    if sources.len() == active.data.sources.len() {
        return Cow::Borrowed(active);
    }
    let ids: BTreeSet<_> = sources
        .iter()
        .filter_map(|row| row["id"].as_str())
        .collect();
    let fields: Vec<_> = active
        .data
        .fields
        .iter()
        .filter(|row| row["source_id"].as_str().is_some_and(|id| ids.contains(id)))
        .collect();
    let parent_ids: BTreeSet<_> = active
        .data
        .sources
        .iter()
        .filter_map(|row| row["relationship"]["parent_repo_id"].as_str())
        .collect();
    let sources: Vec<_> = active
        .data
        .sources
        .iter()
        .filter(|row| {
            row["id"]
                .as_str()
                .is_some_and(|id| ids.contains(id) || parent_ids.contains(id))
        })
        .collect();
    let links: BTreeSet<_> = sources
        .iter()
        .chain(&fields)
        .filter_map(|row| row["provenance_ids"].as_array())
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let provenance = active
        .data
        .provenance
        .iter()
        .filter(|row| row["id"].as_str().is_some_and(|id| links.contains(id)))
        .cloned()
        .collect();
    let data = environment::PackData {
        sources: sources.into_iter().cloned().collect(),
        fields: fields.into_iter().cloned().collect(),
        provenance,
        ..Default::default()
    };
    Pack::new(active.environment.clone(), active.created_at.clone(), data)
        .map_or(Cow::Borrowed(active), Cow::Owned)
}

/// Import a finished native run in which every selected source had zero events.
pub(super) fn import_quiet(
    path: &Path,
    state: &mut InventoryState,
    proof: &Path,
) -> Result<Value, Diagnostic> {
    distinct_from_state(path, proof)?;
    let bytes = storage::read_bytes(proof, MAX_STATE_BYTES)?;
    let (request, report, id) = mcp::verify_native_quiet_run(&bytes)?;
    if state
        .target
        .as_ref()
        .is_none_or(|target| target.environment != request.environment)
    {
        return Err(Diagnostic::error(
            "PACK_ENVIRONMENT_MISMATCH",
            "This run belongs to a different environment. Confirm the exact cloud, CID and view of the run with confirm-target before importing it.",
        ));
    }
    let active = crate::load_active_pack(state)?;
    let saved = state.native_runs.iter().position(|run| run.run_id == id);
    let mut run = match saved {
        Some(index) => state.native_runs[index].clone(),
        None => NativeRun::all_quiet(
            id,
            absolute_path(proof)?,
            cqlmatic::sha256_hex(&bytes),
            state.discovery_runs.len(),
        ),
    };
    let volumes = inventory::native_volumes(&request, &report)?;
    let (volumes, left_out) = state.new_volumes(&run, volumes, active.as_ref());
    let already_imported = volumes.is_empty();
    if saved.is_none() {
        if already_imported {
            let mut reasons: Vec<_> = left_out.iter().map(|entry| entry.reason.as_str()).collect();
            reasons.dedup();
            return Err(fail(&format!(
                "No zero of this run can be recorded. {}",
                reasons.join(" ")
            )));
        }
        let number = state.native_runs.len() + 1;
        let destination = snapshot_directory(path, state, "native", number)?.join("proof.json");
        run.path = absolute_path(&destination)?;
        storage::Writer::acquire(&destination)?.create_new_frozen_bytes(&bytes, MAX_STATE_BYTES)?;
    }
    run.volumes.extend(volumes);
    run.rebind();
    let quiet = run.quiet_source_ids();
    let mut reply = json!({"kind":"import-quiet-run","already_imported":already_imported,
        "executes_searches":false,"start":request.start,"end":request.end,
        "view":request.environment.view,"native_run_id":run.run_id,"quiet_source_ids":quiet});
    if !left_out.is_empty() {
        reply["left_out"] = json!(left_out);
    }
    match saved {
        Some(index) => state.native_runs[index] = run,
        None => state.native_runs.push(run),
    }
    let mut steps = state.quiet_next_actions(active.as_ref());
    steps.retain(|id, _| quiet.contains(id));
    reply["next_actions"] = json!(steps);
    Ok(reply)
}

/// End the known quiet records that saved evidence contradicts, before a save can lose it.
pub(super) fn settle_known_quiet(state: &mut InventoryState, loaded: &[Pack]) {
    let active = state.active_pack.as_ref().and_then(|active| {
        let mut packs = loaded.iter();
        packs.find(|pack| pack.content_digest == active.content_digest)
    });
    state.end_known_quiet(active);
}

pub(super) fn confirm_quiet(
    state: &mut InventoryState,
    source_id: &str,
    reason: String,
    reviewed_at: String,
) -> Result<Value, Diagnostic> {
    let active = crate::load_active_pack(state)?;
    state.confirm_quiet_source(source_id, reason, reviewed_at, active.as_ref())?;
    Ok(Value::Null)
}

pub(super) fn prepare(
    path: &Path,
    state: &InventoryState,
    proof: &Path,
    pack: &Pack,
    cumulative: &Pack,
    reply: &mut Value,
) -> Result<Option<(NativeRun, Vec<u8>)>, Diagnostic> {
    distinct_from_state(path, proof)?;
    let bytes = storage::read_bytes(proof, MAX_STATE_BYTES)?;
    let (request, report, fresh, id) = mcp::verify_native_proof(&bytes, pack)?;
    let active = active_for_proof(cumulative, &fresh);
    let mut preview = NativeRun::adopt(
        id.clone(),
        absolute_path(proof)?,
        cqlmatic::sha256_hex(&bytes),
        state.discovery_runs.len(),
        &request,
        &report,
        &fresh,
        &active,
    )?;
    let saved = state.native_runs.iter().find(|run| run.run_id == id);
    if saved.is_some() {
        retained_credit(&mut preview, state);
    }
    let audit = preview.adoption_report(&request, &report, &fresh, &active);
    reply["native_adoption"] = audit.page(0, 50)?;
    let inspect_offset = reply["native_adoption"]["next_offset"]
        .as_u64()
        .unwrap_or(0);
    reply["native_adoption"]["inspect"] = json!({
        "kind":"inspect-native-proof","proof_file":proof,
        "offset":inspect_offset,"limit":50
    });
    let mut run = saved.unwrap_or(&preview).clone();
    let volumes = inventory::native_volumes(&request, &report)?;
    let (volumes, left_out) = state.new_volumes(&run, volumes, Some(cumulative));
    let nothing_new = volumes.is_empty();
    run.volumes.extend(volumes);
    let quiet = run.quiet_source_ids();
    if !quiet.is_empty() {
        reply["native_quiet_source_ids"] = json!(quiet);
    }
    if !left_out.is_empty() {
        reply["native_quiet_left_out"] = json!(left_out);
    }
    if saved.is_some() {
        reply["history"] = json!("verified-native");
        reply["native_proof_added"] = json!(!nothing_new);
        run.rebind();
        return Ok((!nothing_new).then_some((run, bytes)));
    }
    reply["native_proof_added"] = json!(!preview.sources.is_empty() || !nothing_new);
    reply["native_sources"] = json!(preview.sources.keys().collect::<Vec<_>>());
    if preview.sources.is_empty() {
        reply["note"] = json!(
            "No applicable native measurements matched the active source evidence. Inspect native_adoption for the field dispositions."
        );
        if nothing_new {
            return Ok(None);
        }
    }
    let directory = snapshot_directory(path, state, "native", state.native_runs.len() + 1)?;
    run.path = absolute_path(&directory.join("proof.json"))?;
    run.rebind();
    reply["history"] = json!("verified-native");
    Ok(Some((run, bytes)))
}

pub(super) fn audit_snapshot(
    state: &InventoryState,
    proof: &Path,
    active: &Pack,
) -> Result<(discovery::DiscoverRequest, NativeAdoption), Diagnostic> {
    let bytes = storage::read_bytes(proof, MAX_STATE_BYTES)?;
    let (request, report, fresh, id) = mcp::verify_native_snapshot(&bytes)?;
    let active = active_for_proof(active, &fresh);
    let mut run = NativeRun::adopt(
        id,
        absolute_path(proof)?,
        cqlmatic::sha256_hex(&bytes),
        state.discovery_runs.len(),
        &request,
        &report,
        &fresh,
        &active,
    )?;
    retained_credit(&mut run, state);
    let audit = run.adoption_report(&request, &report, &fresh, &active);
    Ok((request, audit))
}

pub(super) fn inspect(
    path: &Path,
    proof: &Path,
    offset: usize,
    limit: usize,
) -> Result<Value, Diagnostic> {
    let (state, _, loaded) = read_status_packs(path, false)?;
    let history = CumulativePack::from_packs(&state, loaded)?;
    let active = history
        .current()
        .ok_or_else(|| fail("Import a pack before inspecting native proof adoption."))?;
    let (_, audit) = audit_snapshot(&state, proof, active)?;
    let mut page = audit.page(offset, limit)?;
    if let Some(next) = page["next_offset"].as_u64() {
        page["inspect"] =
            json!({"kind":"inspect-native-proof","proof_file":proof,"offset":next,"limit":limit});
    }
    Ok(json!({"native_adoption":page,"executes_searches":false}))
}
