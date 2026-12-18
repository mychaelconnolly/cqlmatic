use super::*;

pub(super) fn validate_snapshots(state: &InventoryState) -> Result<(), Diagnostic> {
    for scout in &state.scouting {
        if let Some(proof) = &scout.native_proof {
            let raw = storage::read_bytes(Path::new(&proof.path), MAX_STATE_BYTES)?;
            if cqlmatic::sha256_hex(&raw) != proof.sha256 {
                return Err(fail(
                    "Retained native scout snapshot digest does not match its saved evidence.",
                ));
            }
            VerifiedNativeScout::verify(&raw)?.verify_reference(scout)?;
        }
    }
    Ok(())
}

pub(super) fn prepare(
    state: &mut InventoryState,
    environment: cqlmatic::contracts::EnvironmentId,
    start: String,
    end: String,
    max_seconds: u64,
    rerun: bool,
    now: &str,
) -> Result<Value, Diagnostic> {
    let environment = environment::normalize_identity(environment)?;
    if state.discovery_mode != DiscoveryMode::Full {
        return Err(fail(
            "Native environment scouting requires Full discovery mode.",
        ));
    }
    if state
        .target
        .as_ref()
        .is_none_or(|target| target.environment != environment)
    {
        return Err(fail(
            "Confirm the exact inventory environment before preparing a native scout.",
        ));
    }
    check_retained_searches(state, None, None, now)?;
    if state.refresh_blocked() {
        return Err(fail(
            "Reconcile the unresolved refresh before preparing a new search.",
        ));
    }
    match state.prepare_scout_request(environment, start, end, Some(max_seconds), rerun)? {
        PrepareScoutOutcome::Prepared(plan) => {
            let request = state.native_scout_request(&plan)?;
            Ok(json!({
                "mode":"native-scout","request":request,"arguments":plan.arguments,
                "query_sha256":plan.query_sha256,
                "search_budget":{"max_queries":1,"max_seconds":max_seconds,"enforced_by":"cqlmatic"},
                "authorization_required":true,"executes_searches":false,
                "next_action":"Obtain authorization for the displayed search-all repository, identity, window and budget. Save request and run env discover --request FILE --execute --state FILE --pack FILE --receipt FILE with fresh output paths. After confirmed completion and cleanup, submit import-native-scout with the checkpoint as proof_file. Use the existing checkpoint recovery workflow for an uncertain start; do not repeat the search."
            }))
        }
        PrepareScoutOutcome::Retained(capture) => Ok(json!({
            "mode":RETAINED_SCOUT_MODE,"retained":true,"arguments":capture.plan.arguments,
            "query_sha256":capture.plan.query_sha256,
            "captured":{"retrieved_at":capture.retrieved_at,"rows":capture.row_count,
                "at_row_ceiling":capture.row_count>=10_000,"raw_sha256":capture.raw_sha256},
            "authorization_required":false,"executes_searches":false,"next_action":RETAINED_SCOUT_NEXT
        })),
    }
}

pub(super) fn adopt(
    path: &Path,
    state: &mut InventoryState,
    proof_path: &Path,
) -> Result<Value, Diagnostic> {
    distinct_from_state(path, proof_path)?;
    let raw = storage::read_bytes(proof_path, MAX_STATE_BYTES)?;
    let verified = VerifiedNativeScout::verify(&raw)?;
    if let Some(proof) = state
        .scouting
        .iter()
        .filter_map(|scout| scout.native_proof.as_ref())
        .find(|proof| proof.run_id == verified.run_id())
        .cloned()
    {
        state.adopt_native_scout(&verified, proof)?;
        return Ok(
            json!({"mode":"native-scout","already_imported":true,"executes_searches":false}),
        );
    }
    let mut candidate = state.clone();
    candidate.adopt_native_scout(
        &verified,
        verified.proof_reference(absolute_path(proof_path)?),
    )?;
    let directory = snapshot_directory(path, state, "native-scout", state.scouting.len() + 1)?;
    let retained_path = directory.join("proof.json");
    let proof = verified.proof_reference(absolute_path(&retained_path)?);
    for scout in &mut candidate.scouting {
        if scout
            .native_proof
            .as_ref()
            .is_some_and(|saved| saved.run_id == verified.run_id())
        {
            scout.native_proof = Some(proof.clone());
        }
    }
    storage::Writer::acquire(&retained_path)?.create_new_frozen_bytes(&raw, MAX_STATE_BYTES)?;
    *state = candidate;
    Ok(json!({"mode":"native-scout","already_imported":false,"executes_searches":false}))
}
