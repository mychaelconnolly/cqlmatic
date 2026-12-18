use super::*;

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
    if state.native_runs.iter().any(|r| r.run_id == id) {
        reply["history"] = json!("verified-native");
        reply["native_proof_added"] = json!(false);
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
