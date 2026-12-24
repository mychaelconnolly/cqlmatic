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
        let (environment, id) = if state.schema_version == STATE_VERSION
            && let Some((environment, id)) = current_snapshot_identity(&bytes)
        {
            (environment, Cow::Borrowed(id))
        } else {
            #[cfg(test)]
            RETAINED_NATIVE_REPLAYS.set(RETAINED_NATIVE_REPLAYS.get() + 1);
            let (request, _, _, id) = mcp::verify_native_snapshot(&bytes)?;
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

// Adoption replayed these exact bytes. Older producers still need the compatibility verifier.
fn current_snapshot_identity(bytes: &[u8]) -> Option<(cqlmatic::contracts::EnvironmentId, &str)> {
    use cqlmatic::contracts::EnvironmentId;

    #[derive(Deserialize)]
    struct Request {
        environment: EnvironmentId,
    }

    #[derive(Deserialize)]
    struct Activation<'a> {
        run_id: &'a str,
    }

    #[derive(Deserialize)]
    struct Receipt<'a> {
        producer_version: &'a str,
        request: Request,
        run_id: &'a str,
    }

    #[derive(Deserialize)]
    struct Header<'a> {
        format: Option<&'a str>,
        producer_version: Option<&'a str>,
        request: Option<Request>,
        #[serde(borrow)]
        activation: Option<Activation<'a>>,
        #[serde(borrow)]
        native_proof: Option<Receipt<'a>>,
    }

    let header: Header<'_> = serde_json::from_slice(bytes).ok()?;
    let current = env!("CARGO_PKG_VERSION");
    if header.format == Some("cqlmatic-mcp-state") {
        (header.producer_version == Some(current))
            .then_some((header.request?.environment, header.activation?.run_id))
    } else {
        let receipt = header.native_proof?;
        (receipt.producer_version == current)
            .then_some((receipt.request.environment, receipt.run_id))
    }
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
    let proof_sha256 = cqlmatic::sha256_hex(&bytes);
    let active = active_for_proof(cumulative, &fresh);
    let mut preview = NativeRun::adopt(
        id.clone(),
        absolute_path(proof)?,
        proof_sha256.clone(),
        state.discovery_runs.len(),
        &request,
        &report,
        &fresh,
        &active,
    )?;
    let already_imported = state.native_runs.iter().any(|run| run.run_id == id);
    if already_imported {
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
    if already_imported {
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
        proof_sha256,
        state.discovery_runs.len(),
        &request,
        &report,
        &fresh,
        &active,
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
