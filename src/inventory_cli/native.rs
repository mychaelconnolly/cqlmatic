use super::*;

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

pub(super) fn verify(state: &InventoryState) -> Result<(), Diagnostic> {
    for run in &state.native_runs {
        let bytes = storage::read_bytes(Path::new(&run.path), MAX_STATE_BYTES)?;
        if cqlmatic::sha256_hex(&bytes) != run.proof_sha256 {
            return Err(fail(
                "The retained native measurement snapshot has changed.",
            ));
        }
        let (request, _, _, id) = mcp::verify_native_snapshot(&bytes)?;
        if state
            .target
            .as_ref()
            .is_none_or(|t| t.environment != request.environment)
            || id != run.run_id
        {
            return Err(fail(
                "The retained native measurement belongs to a different run or target.",
            ));
        }
    }
    Ok(())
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
    let preview = NativeRun::adopt(
        id.clone(),
        absolute_path(proof)?,
        cqlmatic::sha256_hex(&bytes),
        state.discovery_runs.len(),
        &request,
        &report,
        &fresh,
        cumulative,
    )?;
    let mut credited = preview.clone();
    if state.native_runs.iter().any(|run| run.run_id == id) {
        retained_credit(&mut credited, state);
    }
    let audit = credited.adoption_report(&request, &report, &fresh, cumulative);
    reply["native_adoption"] = audit.page(0, 50)?;
    let inspect_offset = reply["native_adoption"]["next_offset"]
        .as_u64()
        .unwrap_or(0);
    reply["native_adoption"]["inspect"] = json!({
        "kind":"inspect-native-proof","proof_file":proof,
        "offset":inspect_offset,"limit":50
    });
    if state.native_runs.iter().any(|r| r.run_id == id) {
        reply["history"] = json!("verified-native");
        reply["native_proof_added"] = json!(false);
        return Ok(None);
    }
    if preview.sources.is_empty() {
        reply["native_proof_added"] = json!(false);
        reply["native_sources"] = json!([]);
        reply["note"] = json!(
            "No applicable native measurements matched the active source evidence. Inspect native_adoption for the field dispositions."
        );
        return Ok(None);
    }
    let directory = snapshot_directory(path, state, "native", state.native_runs.len() + 1)?;
    let destination = absolute_path(&directory.join("proof.json"))?;
    let run = NativeRun::adopt(
        id,
        destination,
        cqlmatic::sha256_hex(&bytes),
        state.discovery_runs.len(),
        &request,
        &report,
        &fresh,
        cumulative,
    )?;
    reply["native_proof_added"] = json!(!run.sources.is_empty());
    reply["native_sources"] = json!(run.sources.keys().collect::<Vec<_>>());
    if run.sources.is_empty() {
        reply["note"] =
            json!("No applicable native measurements matched the active source evidence.");
        return Ok(None);
    }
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
    let mut run = NativeRun::adopt(
        id,
        absolute_path(proof)?,
        cqlmatic::sha256_hex(&bytes),
        state.discovery_runs.len(),
        &request,
        &report,
        &fresh,
        active,
    )?;
    retained_credit(&mut run, state);
    let audit = run.adoption_report(&request, &report, &fresh, active);
    Ok((request, audit))
}

pub(super) fn inspect(
    path: &Path,
    proof: &Path,
    offset: usize,
    limit: usize,
) -> Result<Value, Diagnostic> {
    let (state, _, loaded) = read_status_packs(path, false)?;
    let active = cumulative_loaded(&state, loaded)?
        .current
        .ok_or_else(|| fail("Import a pack before inspecting native proof adoption."))?;
    let (_, audit) = audit_snapshot(&state, proof, &active)?;
    let mut page = audit.page(offset, limit)?;
    if let Some(next) = page["next_offset"].as_u64() {
        page["inspect"] =
            json!({"kind":"inspect-native-proof","proof_file":proof,"offset":next,"limit":limit});
    }
    Ok(json!({"native_adoption":page,"executes_searches":false}))
}
