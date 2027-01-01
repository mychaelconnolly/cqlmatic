//! Offline verification of completed API-owned discovery evidence.
use super::*;

/// What to do with a native run that ended because every selected source had zero events.
const NOT_ALL_QUIET: &str = "This is not a finished native run in which every selected source had zero events, so it proves no quiet source. Use the checkpoint of such a run.";
const NOT_A_CHECKPOINT: &str = "This file is not a discovery checkpoint. Use the file that env discover --execute --state FILE saved. A run without --state cannot be imported this way.";
const HAS_A_PACK: &str = "This run measured events and has a pack. Use import-pack with mode update, pack_file and native_proof_file. That also records its quiet sources.";
const TOO_OLD: &str = "This run was made by release 0.1.15 or older, and the inventory cannot import it. Run the same sources again with this release, then use import-quiet-run with the new checkpoint.";
/// Every reason to refuse a checkpoint for `import-quiet-run`. None holds data of the user.
pub const QUIET_RUN_REFUSALS: [&str; 4] = [NOT_ALL_QUIET, NOT_A_CHECKPOINT, HAS_A_PACK, TOO_OLD];
pub(super) const ALL_QUIET_IMPORT: &str = "Every selected source had zero events in the window, so there is no pack to import. The zeros are evidence. Use import-quiet-run with this checkpoint as proof_file to record them in the inventory.";

/// A self-contained receipt for a single native execution. Its captures are observations,
/// while the output pack may also contain evidence inherited from the starting pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeProof {
    schema_version: u32,
    producer_version: String,
    discovery_algorithm: String,
    request: DiscoverRequest,
    request_sha256: String,
    input_pack_sha256: Option<String>,
    output_pack_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_pack: Option<Pack>,
    started_at: String,
    finished_at: String,
    elapsed_nanoseconds: u64,
    attempts: Vec<NativeAttempt>,
    capture_sha256: Vec<String>,
    run_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeAttempt {
    probe_id: String,
    dispatched_at: String,
    elapsed_nanoseconds: u64,
}

struct OneShotBackend<'a, B> {
    backend: &'a mut B,
    started: Instant,
    max_seconds: u64,
    attempts: Vec<NativeAttempt>,
}

fn deadline_error() -> Diagnostic {
    Diagnostic::error(
        "DISCOVERY_DEADLINE",
        "Native discovery exceeded its execution deadline; no replacement was activated.",
    )
}

impl<B> OneShotBackend<'_, B> {
    fn elapsed(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
    fn check_deadline(&self) -> Result<(), Diagnostic> {
        if self.elapsed() >= self.max_seconds.saturating_mul(1_000_000_000) {
            return Err(deadline_error());
        }
        Ok(())
    }
}

impl<B: SearchBackend> SearchBackend for OneShotBackend<'_, B> {
    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        deadline: Instant,
    ) -> Result<String, Diagnostic> {
        self.check_deadline()?;
        self.attempts.push(NativeAttempt {
            probe_id: discovery::probe_id_for(view, query, start, end),
            dispatched_at: discovery::timestamp(),
            elapsed_nanoseconds: self.elapsed(),
        });
        self.backend.start(view, query, start, end, deadline)
    }
    fn poll(&mut self, view: &str, job: &str, deadline: Instant) -> Result<Value, Diagnostic> {
        self.backend.poll(view, job, deadline)
    }
    fn stop(&mut self, view: &str, job: &str, deadline: Instant) -> Result<(), Diagnostic> {
        self.backend.stop(view, job, deadline)
    }
    fn observed_at(&self, job: &str) -> Option<String> {
        self.backend.observed_at(job)
    }
    fn checkpoint(
        &mut self,
        view: &str,
        receipt: &crate::network::JobReceipt,
        retrieved_at: &str,
    ) -> Result<(), Diagnostic> {
        self.backend.checkpoint(view, receipt, retrieved_at)?;
        self.check_deadline()
    }
}

/// Execute once with a recorded dispatch count and a deadline checked after cleanup too.
pub fn execute_native_one_shot(
    request: &DiscoverRequest,
    backend: &mut impl SearchBackend,
) -> (Option<Pack>, DiscoverReport) {
    if backend.delegated_lifecycle() {
        return (
            None,
            DiscoverReport {
                schema_version: 1,
                environment: request.environment.clone(),
                status: "error".into(),
                active_pack_updated: false,
                captures: vec![],
                diagnostics: vec![Diagnostic::error(
                    "DISCOVERY_TRANSPORT",
                    "Native receipts require API-owned job cleanup.",
                )],
                native_proof: None,
            },
        );
    }
    let normalized = request.clone().normalize_inputs();
    let request = normalized.as_ref().unwrap_or(request);
    let started_at = discovery::timestamp();
    let mut bounded = OneShotBackend {
        backend,
        started: Instant::now(),
        max_seconds: request.max_seconds,
        attempts: vec![],
    };
    let (mut candidate, mut report) = discovery::execute(request, &mut bounded);
    let elapsed_nanoseconds = bounded.elapsed();
    let finished_at = discovery::timestamp();
    if elapsed_nanoseconds >= request.max_seconds.saturating_mul(1_000_000_000) {
        candidate = None;
        report.status = "error".into();
        report.diagnostics.push(deadline_error());
    }
    let captures = report
        .captures
        .iter()
        .map(|capture| sha256_hex(&serde_json::to_vec(capture).expect("capture serializes")))
        .collect();
    report.native_proof = Some(NativeProof {
        schema_version: 1,
        producer_version: env!("CARGO_PKG_VERSION").into(),
        discovery_algorithm: DISCOVERY_ALGORITHM.into(),
        request: request.clone(),
        request_sha256: digest(request),
        input_pack_sha256: None,
        output_pack_sha256: None,
        output_pack: None,
        started_at,
        finished_at,
        elapsed_nanoseconds,
        attempts: bounded.attempts,
        capture_sha256: captures,
        run_id: String::new(),
    });
    (candidate, report)
}

/// Bind the completed receipt to the exact predecessor digest and committed output.
pub fn bind_native_one_shot(
    report: &mut DiscoverReport,
    predecessor_pack_sha256: Option<String>,
    output_pack: Option<&Pack>,
) -> Result<(), Diagnostic> {
    let mut proof = report.native_proof.as_ref().ok_or_else(tampered)?.clone();
    proof.input_pack_sha256 = predecessor_pack_sha256;
    // A directory-sync error leaves the preflighted output visible. Keep its binding when
    // the merge helper reports that write without returning a successful result.
    if output_pack.is_some() || !report.active_pack_updated {
        proof.output_pack_sha256 = output_pack
            .map(|pack| frozen_json(pack).map(|bytes| sha256_hex(bytes.as_bytes())))
            .transpose()?;
        proof.output_pack = output_pack.cloned();
    }
    proof.run_id = receipt_run_id(report, &proof)?;
    let previous = report.native_proof.replace(proof);
    if let Err(diagnostic) = frozen_json(report) {
        report.native_proof = previous;
        return Err(diagnostic);
    }
    Ok(())
}

fn receipt_run_id(report: &DiscoverReport, proof: &NativeProof) -> Result<String, Diagnostic> {
    let mut report = serde_json::to_value(report).map_err(|_| tampered())?;
    report
        .as_object_mut()
        .ok_or_else(tampered)?
        .remove("native_proof");
    let mut proof = serde_json::to_value(proof).map_err(|_| tampered())?;
    proof.as_object_mut().ok_or_else(tampered)?.remove("run_id");
    Ok(sha256_hex(
        &serde_json::to_vec(&(report, proof)).map_err(|_| tampered())?,
    ))
}

pub fn verify_native_proof(
    bytes: &[u8],
    pack: &Pack,
) -> Result<(DiscoverRequest, DiscoverReport, Pack, String), Diagnostic> {
    pack.validate()?;
    let verified = verify(bytes)?;
    if verified
        .output
        .as_ref()
        .is_none_or(|output| output.content_digest != pack.content_digest)
    {
        return Err(tampered());
    }
    Ok((
        verified.request,
        verified.report,
        verified.measured.ok_or_else(tampered)?,
        verified.run_id,
    ))
}

pub fn verify_native_snapshot(
    bytes: &[u8],
) -> Result<(DiscoverRequest, DiscoverReport, Pack, String), Diagnostic> {
    let verified = verify_retained(bytes)?;
    if verified.output.is_none() {
        return Err(tampered());
    }
    Ok((
        verified.request,
        verified.report,
        verified.measured.ok_or_else(tampered)?,
        verified.run_id,
    ))
}

/// Read the identity of a retained proof whose exact bytes have already been verified.
#[doc(hidden)]
pub fn retained_native_snapshot_identity(
    bytes: &[u8],
) -> Option<(crate::contracts::EnvironmentId, &str)> {
    #[derive(Deserialize)]
    struct Request {
        environment: crate::contracts::EnvironmentId,
    }

    #[derive(Deserialize)]
    struct Activation<'a> {
        run_id: &'a str,
    }

    #[derive(Deserialize)]
    struct SessionHeader {
        transport: Transport,
    }

    #[derive(Deserialize)]
    struct Receipt<'a> {
        schema_version: u32,
        producer_version: &'a str,
        discovery_algorithm: &'a str,
        request: Request,
        run_id: &'a str,
    }

    #[derive(Deserialize)]
    struct Header<'a> {
        schema_version: u32,
        format: Option<&'a str>,
        producer_version: Option<&'a str>,
        discovery_algorithm: Option<&'a str>,
        request: Option<Request>,
        status: Option<&'a str>,
        session: Option<SessionHeader>,
        active_pack_updated: Option<bool>,
        #[serde(borrow)]
        activation: Option<Activation<'a>>,
        #[serde(borrow)]
        native_proof: Option<Receipt<'a>>,
    }

    if bytes.len() as u64 > MAX_PACK_BYTES {
        return None;
    }
    let header: Header<'_> = serde_json::from_slice(bytes).ok()?;
    if header.format == Some("cqlmatic-mcp-state") {
        let producer = header.producer_version?;
        let algorithm = header.discovery_algorithm?;
        let reader = env!("CARGO_PKG_VERSION");
        (header.schema_version == 3
            && header.status == Some("activated")
            && header.session?.transport == Transport::Native
            && native_checkpoint_algorithm(algorithm)
            && (producer == reader || compatible_resumable_producer(producer))
            && checkpoint_plan_accepts_producer(algorithm, producer, reader))
        .then_some((header.request?.environment, header.activation?.run_id))
    } else {
        let receipt = header.native_proof?;
        (header.schema_version == 1
            && header.active_pack_updated == Some(true)
            && native_receipt_header_supported(
                receipt.schema_version,
                receipt.producer_version,
                receipt.discovery_algorithm,
                true,
            ))
        .then_some((receipt.request.environment, receipt.run_id))
    }
}

pub fn verify_native_census(bytes: &[u8]) -> Result<(DiscoverRequest, DiscoverReport), Diagnostic> {
    verify_native_census_identity(bytes).map(|(request, report, _)| (request, report))
}

pub fn verify_native_census_identity(
    bytes: &[u8],
) -> Result<(DiscoverRequest, DiscoverReport, String), Diagnostic> {
    census_identity(verify(bytes)?)
}

/// Revalidate immutable evidence already bound to saved inventory history.
pub fn verify_retained_native_census_identity(
    bytes: &[u8],
) -> Result<(DiscoverRequest, DiscoverReport, String), Diagnostic> {
    census_identity(verify_retained(bytes)?)
}

fn census_identity(
    verified: Verified,
) -> Result<(DiscoverRequest, DiscoverReport, String), Diagnostic> {
    if !verified.request.census {
        return Err(Diagnostic::error(
            "DISCOVERY_EVIDENCE",
            "This native run has no source census.",
        ));
    }
    Ok((verified.request, verified.report, verified.run_id))
}

struct Verified {
    request: DiscoverRequest,
    report: DiscoverReport,
    measured: Option<Pack>,
    output: Option<Pack>,
    run_id: String,
}

/// Verify a native checkpoint that ended because every selected source had zero events. It has no
/// pack, so its answers are the whole result.
pub fn verify_native_quiet_run(
    bytes: &[u8],
) -> Result<(DiscoverRequest, DiscoverReport, String), Diagnostic> {
    let refuse = |message: &str| Err(Diagnostic::error("DISCOVERY_EVIDENCE", message));
    let header =
        parse_unique_json(bytes, "Invalid native discovery proof.").map_err(|_| tampered())?;
    if header.get("format").and_then(Value::as_str) != Some("cqlmatic-mcp-state") {
        return refuse(NOT_A_CHECKPOINT);
    }
    drop(header);
    let mut state = inspect_checkpoint_bytes(bytes, env!("CARGO_PKG_VERSION"), false)?;
    if state.activation.is_some() {
        return refuse(HAS_A_PACK);
    }
    let quiet_failure = |d: &Diagnostic| {
        d.code == "DISCOVERY_EVIDENCE" && d.message == discovery::ALL_QUIET_SOURCES
    };
    if state.status != "failed"
        || !state.failure.as_ref().is_some_and(quiet_failure)
        || state
            .session
            .as_ref()
            .is_none_or(|session| session.transport != Transport::Native)
    {
        return refuse(NOT_ALL_QUIET);
    }
    if !native_checkpoint_algorithm(&state.discovery_algorithm) {
        return refuse(TOO_OLD);
    }
    let (_, replay) = session::replay_native_offline(&state);
    if !replay.diagnostics.last().is_some_and(quiet_failure) {
        return Err(tampered());
    }
    // A run that ends in a failure leaves its last active period open.
    let finished = replay
        .captures
        .last()
        .ok_or_else(tampered)?
        .retrieved_at
        .clone();
    state
        .session
        .as_mut()
        .ok_or_else(tampered)?
        .pause_clock(&finished)?;
    session::validate_native_completion(&state, &replay).map_err(|_| tampered())?;
    for capture in &replay.captures {
        complete_capture(capture)?;
    }
    let run_id = run_id(&state);
    Ok((state.request, replay, run_id))
}

/// Return the identity only after validating the complete immutable proof.
pub fn native_proof_run_id(bytes: &[u8]) -> Result<String, Diagnostic> {
    Ok(verify(bytes)?.run_id)
}

fn verify(bytes: &[u8]) -> Result<Verified, Diagnostic> {
    verify_for_history(bytes, false)
}

fn verify_retained(bytes: &[u8]) -> Result<Verified, Diagnostic> {
    verify_for_history(bytes, true)
}

fn verify_for_history(bytes: &[u8], retained: bool) -> Result<Verified, Diagnostic> {
    if bytes.len() as u64 > MAX_PACK_BYTES {
        return Err(tampered());
    }
    let header =
        parse_unique_json(bytes, "Invalid native discovery proof.").map_err(|_| tampered())?;
    if header.get("format").and_then(Value::as_str) == Some("cqlmatic-mcp-state") {
        checkpoint(bytes)
    } else if header.get("native_proof").is_some() {
        one_shot(header, retained)
    } else {
        Err(Diagnostic::error(
            "DISCOVERY_EVIDENCE",
            "This receipt has no bound native execution proof. For a future discovery run, retain --state PATH.",
        ))
    }
}

fn deterministic_measurements(mut pack: Pack, report: &DiscoverReport) -> Result<Pack, Diagnostic> {
    pack.created_at = report
        .captures
        .last()
        .ok_or_else(tampered)?
        .retrieved_at
        .clone();
    pack.content_digest = pack.digest()?;
    pack.validate()?;
    Ok(pack)
}

fn valid_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn complete_capture(capture: &discovery::Capture) -> Result<(), Diagnostic> {
    let receipt = &capture.receipt;
    crate::network::validate_complete_native_receipt(receipt).map_err(|_| tampered())?;
    if receipt.query != capture.probe.query
        || receipt.start != capture.probe.start
        || receipt.end != capture.probe.end
        || environment::parse_time(&capture.retrieved_at)?
            < environment::parse_time(&capture.probe.end)?
    {
        return Err(tampered());
    }
    discovery::check_measurement(&capture.probe, &receipt.events).map_err(|_| tampered())
}

fn native_receipt_header_supported(
    schema_version: u32,
    producer: &str,
    algorithm: &str,
    retained: bool,
) -> bool {
    schema_version == 1
        && ([DISCOVERY_ALGORITHM, WIDE_LISTING_DISCOVERY_ALGORITHM].contains(&algorithm)
            && producer == env!("CARGO_PKG_VERSION")
            || retained
                && ((algorithm == SHORT_LISTING_DISCOVERY_ALGORITHM
                    && SHORT_LISTING_PRODUCERS.contains(&producer))
                    || (algorithm == DISCOVERY_ALGORITHM && producer == FIRST_V8_PRODUCER)))
}

fn one_shot(header: Value, retained: bool) -> Result<Verified, Diagnostic> {
    let report: DiscoverReport = serde_json::from_value(header).map_err(|_| tampered())?;
    let proof = report.native_proof.as_ref().ok_or_else(tampered)?;
    let request = &proof.request;
    discovery::validate_request(request).map_err(|_| tampered())?;
    if !native_receipt_header_supported(
        proof.schema_version,
        &proof.producer_version,
        &proof.discovery_algorithm,
        retained,
    ) || proof.request_sha256 != digest(request)
        || report.schema_version != 1
        || report.environment != request.environment
        || !matches!(
            report.status.as_str(),
            "complete" | census_conflicts::NO_CHANGE_STATUS
        )
        || proof
            .input_pack_sha256
            .as_ref()
            .is_some_and(|hash| !valid_hash(hash))
        || proof.run_id != receipt_run_id(&report, proof)?
        || proof.attempts.len() != report.captures.len()
        || proof.capture_sha256.len() != report.captures.len()
        || proof.attempts.len() > request.max_queries as usize
        || proof.elapsed_nanoseconds >= request.max_seconds * 1_000_000_000
        || report.active_pack_updated != proof.output_pack.is_some()
        || (!report.active_pack_updated
            && !request.scout_only
            && report.status != census_conflicts::NO_CHANGE_STATUS)
    {
        return Err(tampered());
    }
    if report.status == census_conflicts::NO_CHANGE_STATUS {
        if report.active_pack_updated || !request.skip_conflicts || request.scout_only {
            return Err(tampered());
        }
        validate_skip_notices(&report.diagnostics, true)?;
    } else if !request.skip_conflicts
        && report
            .diagnostics
            .iter()
            .any(census_conflicts::is_conflict_notice)
    {
        return Err(tampered());
    }
    let started = environment::parse_time(&proof.started_at)?;
    let finished = environment::parse_time(&proof.finished_at)?;
    if finished < started
        || (finished - started).whole_nanoseconds()
            >= i128::from(request.max_seconds) * 1_000_000_000
    {
        return Err(tampered());
    }
    if let Some(output) = &proof.output_pack {
        output.validate().map_err(|_| tampered())?;
        if output.environment != request.environment
            || proof.output_pack_sha256.as_deref()
                != Some(sha256_hex(frozen_json(output)?.as_bytes()).as_str())
        {
            return Err(tampered());
        }
        if request.skip_conflicts {
            for retained_id in validate_skip_notices(&report.diagnostics, false)? {
                if !output
                    .data
                    .sources
                    .iter()
                    .filter_map(|record| environment::source(record).ok())
                    .any(|source| {
                        source.id == retained_id
                            && !environment::discovery_compatible_restrictions(
                                &source.selectors.unwrap_or_default(),
                            )
                    })
                {
                    return Err(tampered());
                }
            }
        }
    } else if proof.output_pack_sha256.is_some() {
        return Err(tampered());
    }
    let mut captures = BTreeMap::new();
    let mut previous_time = started;
    let mut previous_elapsed = 0;
    for ((capture, attempt), hash) in report
        .captures
        .iter()
        .zip(&proof.attempts)
        .zip(&proof.capture_sha256)
    {
        complete_capture(capture)?;
        let id = discovery::probe_id(request.repository(), &capture.probe);
        let dispatched = environment::parse_time(&attempt.dispatched_at)?;
        let received = environment::parse_time(&capture.retrieved_at)?;
        if attempt.probe_id != id
            || attempt.elapsed_nanoseconds < previous_elapsed
            || attempt.elapsed_nanoseconds > proof.elapsed_nanoseconds
            || dispatched < previous_time
            || received < dispatched
            || received > finished
            || hash != &sha256_hex(&serde_json::to_vec(capture).map_err(|_| tampered())?)
            || captures.insert(id, capture.clone()).is_some()
        {
            return Err(tampered());
        }
        previous_time = received;
        previous_elapsed = attempt.elapsed_nanoseconds;
    }
    let (measured, replay) =
        session::replay_captures(request, &captures, true, &proof.discovery_algorithm);
    if replay.status != "complete"
        || frozen_json(&replay.captures)? != frozen_json(&report.captures)?
        || (measured.is_none() && !request.scout_only)
        || (request.scout_only && report.active_pack_updated)
    {
        return Err(tampered());
    }
    let measured = measured
        .map(|pack| deterministic_measurements(pack, &report))
        .transpose()?;
    let output = proof.output_pack.clone();
    let run_id = proof.run_id.clone();
    Ok(Verified {
        request: request.clone(),
        report,
        measured,
        output,
        run_id,
    })
}

/// Whether the inventory can import native evidence of this discovery plan.
pub(super) fn native_checkpoint_algorithm(algorithm: &str) -> bool {
    matches!(
        algorithm,
        DISCOVERY_ALGORITHM
            | WIDE_LISTING_DISCOVERY_ALGORITHM
            | SHORT_LISTING_DISCOVERY_ALGORITHM
            | PREVIOUS_DISCOVERY_ALGORITHM
    )
}

fn checkpoint(bytes: &[u8]) -> Result<Verified, Diagnostic> {
    let state =
        inspect_checkpoint_bytes(bytes, env!("CARGO_PKG_VERSION"), true).map_err(|error| {
            if verify_native_quiet_run(bytes).is_ok() {
                Diagnostic::error("DISCOVERY_EVIDENCE", ALL_QUIET_IMPORT)
            } else {
                error
            }
        })?;
    if state.status != "activated"
        || !native_checkpoint_algorithm(&state.discovery_algorithm)
        || state
            .session
            .as_ref()
            .is_none_or(|session| session.transport != Transport::Native)
        || !state.answers.is_empty()
    {
        return Err(Diagnostic::error(
            "DISCOVERY_EVIDENCE",
            "Use an activated native discovery checkpoint, or a bound native receipt from this release. For a future discovery run, retain --state PATH.",
        ));
    }
    let (receipt_bytes, predecessor, run_id, output) = match (&state.activation, &state.no_change) {
        (Some(intent), None) => (
            &intent.receipt_bytes,
            &intent.predecessor_pack_sha256,
            intent.run_id.clone(),
            Some(serde_json::from_str::<Pack>(&intent.pack_bytes).map_err(|_| tampered())?),
        ),
        (None, Some(intent)) => (
            &intent.receipt_bytes,
            &intent.predecessor_pack_sha256,
            intent.run_id.clone(),
            None,
        ),
        _ => return Err(tampered()),
    };
    if output
        .as_ref()
        .is_some_and(|pack| pack.producer_version != state.producer_version)
    {
        return Err(tampered());
    }
    if predecessor
        != &state
            .session
            .as_ref()
            .ok_or_else(tampered)?
            .predecessor_sha256
    {
        return Err(Diagnostic::error(
            "MCP_STATE_TAMPERED",
            "Native checkpoint predecessor binding differs.",
        ));
    }
    let report: DiscoverReport = serde_json::from_str(receipt_bytes).map_err(|_| tampered())?;
    let (measured, replay) = session::replay_native_offline(&state);
    if (measured.is_none() && !state.request.scout_only) || replay.status != "complete" {
        return Err(Diagnostic::error(
            "MCP_STATE_TAMPERED",
            "Saved native captures do not complete the requested measurement graph.",
        ));
    }
    if frozen_json(&replay.captures)? != frozen_json(&report.captures)? {
        return Err(Diagnostic::error(
            "MCP_STATE_TAMPERED",
            "Native checkpoint report differs from its capture sequence.",
        ));
    }
    session::validate_native_completion(&state, &replay).map_err(|_| {
        Diagnostic::error(
            "MCP_STATE_TAMPERED",
            "Native dispatch or capture timing does not match the saved budget.",
        )
    })?;
    for capture in &report.captures {
        complete_capture(capture)?;
    }
    let measured = measured
        .map(|pack| deterministic_measurements(pack, &report))
        .transpose()?;
    Ok(Verified {
        request: state.request,
        report,
        measured,
        output,
        run_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Native {
        query: String,
        starts: usize,
    }

    impl SearchBackend for Native {
        fn start(
            &mut self,
            _: &str,
            query: &str,
            _: &str,
            _: &str,
            _: Instant,
        ) -> Result<String, Diagnostic> {
            self.query = query.into();
            self.starts += 1;
            Ok("synthetic-job".into())
        }
        fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
            let events = if self.query.contains("groupBy([#repo, #type, @sourcetype") {
                json!([{"#repo":"synthetic", "events":"10"}])
            } else {
                json!([{"events":"10"}])
            };
            Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":events}))
        }
        fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
            Ok(())
        }
    }

    fn request() -> DiscoverRequest {
        serde_json::from_value(json!({
            "schema_version":1,
            "environment":{"cloud":"us1","tenant":"00000000000000000000000000000000","view":"search-all"},
            "start":"2026-01-01T00:00:00Z","end":"2026-01-01T01:00:00Z",
            "census":true,"depth":"sources-only","max_queries":2,"max_seconds":120
        })).unwrap()
    }

    // Before owner collection, the only query of this run was a count.
    const OWNER_COUNT: &str = "stats([count(as=events), collect([#repo.cid], limit=1000)])";

    fn request_without_census() -> DiscoverRequest {
        let mut request = request();
        request.census = false;
        request.sources = serde_json::from_value(json!([{"repo":"synthetic"}])).unwrap();
        request
    }

    fn completed_checkpoint() -> (PathBuf, Vec<u8>, Pack) {
        checkpoint_with_predecessor(None)
    }

    fn checkpoint_with_predecessor(old: Option<&Pack>) -> (PathBuf, Vec<u8>, Pack) {
        checkpoint_for(request(), old)
    }

    fn checkpoint_for(request: DiscoverRequest, old: Option<&Pack>) -> (PathBuf, Vec<u8>, Pack) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "cqlmatic-native-proof-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        let state = directory.join("state.json");
        let pack_path = directory.join("pack.json");
        let receipt = directory.join("receipt.json");
        if let Some(old) = old {
            storage::Writer::acquire(&pack_path)
                .unwrap()
                .commit(old)
                .unwrap();
        }
        init_resumable(request, &state, &pack_path, &receipt, Transport::Native).unwrap();
        let result = run_native(
            &state,
            &mut Native {
                query: String::new(),
                starts: 0,
            },
        )
        .unwrap();
        assert!(
            matches!(result.status, "complete" | "no-change"),
            "{:?}",
            result.diagnostics
        );
        let pack = storage::read_pack(&pack_path).unwrap();
        (directory, fs::read(state).unwrap(), pack)
    }

    #[test]
    fn checkpoint_verification_uses_frozen_outputs_after_scratch_replacement() {
        let (directory, bytes, pack) = completed_checkpoint();
        fs::write(directory.join("pack.json"), b"reused scratch output").unwrap();
        fs::remove_file(directory.join("receipt.json")).unwrap();
        assert!(inspect_completed_report(&directory.join("state.json")).is_err());
        let (request, report, measured, _) = verify_native_proof(&bytes, &pack).unwrap();
        assert_eq!(request.environment, pack.environment);
        assert_eq!(report.status, "complete");
        assert_eq!(report.captures.len(), 2);
        assert_eq!(
            serde_json::to_value(&measured.data).unwrap(),
            serde_json::to_value(&pack.data).unwrap()
        );
        verify_native_snapshot(&bytes).unwrap();
        verify_native_census(&bytes).unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn checkpoint_verification_refuses_substitution_and_inconsistent_bindings() {
        let (directory, bytes, pack) = completed_checkpoint();
        let substitute = Pack::new(
            pack.environment.clone(),
            "2026-01-01T01:00:00Z".into(),
            Default::default(),
        )
        .unwrap();
        assert!(verify_native_proof(&bytes, &substitute).is_err());
        for field in [
            "pack",
            "request_sha256",
            "pack_sha256",
            "producer_version",
            "discovery_algorithm",
        ] {
            let mut changed: Value = serde_json::from_slice(&bytes).unwrap();
            changed[field] = json!("changed");
            assert!(
                verify_native_proof(&serde_json::to_vec(&changed).unwrap(), &pack).is_err(),
                "{field}"
            );
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn replay_returns_only_fresh_measurements_from_an_inherited_output() {
        let (first_directory, _, original) = completed_checkpoint();
        let mut data = original.data.clone();
        let retained: crate::contracts::Scope =
            serde_json::from_value(json!({"repo":"retained"})).unwrap();
        data.sources[0]["id"] = json!(discovery::source_id(&retained));
        data.sources[0]["name"] = json!("retained");
        data.sources[0]["selectors"] = json!({"repo":"retained"});
        let mut old = Pack::new(original.environment, original.created_at, data).unwrap();
        old.producer_version = "0.1.19".into();
        old.content_digest = old.digest().unwrap();
        let (directory, bytes, output) = checkpoint_with_predecessor(Some(&old));
        assert_eq!(output.producer_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(output.data.sources.len(), 2);
        let (_, _, measured, _) = verify_native_proof(&bytes, &output).unwrap();
        assert_eq!(measured.data.sources.len(), 1);
        assert_eq!(measured.data.sources[0]["selectors"]["repo"], "synthetic");
        fs::remove_dir_all(directory).unwrap();
        fs::remove_dir_all(first_directory).unwrap();
    }

    #[test]
    fn all_skipped_native_census_is_valid_without_a_pack_activation() {
        let (first_directory, _, mut old) = completed_checkpoint();
        old.data.sources[0]["selectors"]["event_family"] = json!("process");
        old.producer_version = "0.1.19".into();
        old.content_digest = old.digest().unwrap();
        old.validate().unwrap();
        let mut request = request();
        request.skip_conflicts = true;
        let (directory, bytes, output) = checkpoint_for(request, Some(&old));
        assert_eq!(output.content_digest, old.content_digest);
        fs::remove_dir_all(directory).unwrap();
        let (_, report) = verify_native_census(&bytes).unwrap();
        assert_eq!(report.status, census_conflicts::NO_CHANGE_STATUS);
        assert!(!report.active_pack_updated);
        assert!(verify_native_proof(&bytes, &output).is_err());
        fs::remove_dir_all(first_directory).unwrap();
    }

    #[test]
    fn frozen_previous_producer_checkpoint_keeps_its_own_plan_binding() {
        for (producer, algorithm) in [
            (PREVIOUS_PRODUCER, PREVIOUS_DISCOVERY_ALGORITHM),
            ("0.1.17", SHORT_LISTING_DISCOVERY_ALGORITHM),
            ("0.1.18", SHORT_LISTING_DISCOVERY_ALGORITHM),
            ("0.1.19", SHORT_LISTING_DISCOVERY_ALGORITHM),
            ("0.1.20", SHORT_LISTING_DISCOVERY_ALGORITHM),
            (env!("CARGO_PKG_VERSION"), WIDE_LISTING_DISCOVERY_ALGORITHM),
        ] {
            let (directory, bytes, mut pack) = checkpoint_for(request_without_census(), None);
            let mut state: State = serde_json::from_slice(&bytes).unwrap();
            state.producer_version = producer.into();
            state.discovery_algorithm = algorithm.into();
            let session = state.session.as_mut().unwrap();
            let (_, mut capture) = session.captures.pop_first().unwrap();
            capture.probe.query = capture.probe.query.replace(OWNER_COUNT, "count(as=events)");
            capture.receipt.query.clone_from(&capture.probe.query);
            session.attempts[0].probe = capture.probe.clone();
            session.attempts[0].receipt = Some(capture.receipt.clone());
            let id = discovery::probe_id(state.request.repository(), &capture.probe);
            let digest = sha256_hex(&serde_json::to_vec(&capture).unwrap());
            session.captures.insert(id.clone(), capture);
            pack.producer_version = producer.into();
            pack.content_digest = pack.digest().unwrap();
            let intent = state.activation.as_mut().unwrap();
            intent.receipt_bytes = intent
                .receipt_bytes
                .replace(OWNER_COUNT, "count(as=events)");
            intent.receipt_sha256 = sha256_hex(intent.receipt_bytes.as_bytes());
            intent.pack_bytes = frozen_json(&pack).unwrap();
            intent.pack_sha256 = sha256_hex(intent.pack_bytes.as_bytes());
            state.pack_sha256 = Some(intent.pack_sha256.clone());
            let binding = session::binding(&state, state.session.as_ref().unwrap()).unwrap();
            let mut state = serde_json::to_value(&state).unwrap();
            state["session"]["capture_sha256"] = json!({id: digest});
            state["session"]["binding_sha256"] = json!(binding);
            if producer == PREVIOUS_PRODUCER {
                for attempt in state["session"]["attempts"].as_array_mut().unwrap() {
                    for field in ["dispatch_phase", "dispatch_ended_at", "native_settlement"] {
                        attempt.as_object_mut().unwrap().remove(field);
                    }
                }
            }
            let bytes = serde_json::to_vec(&state).unwrap();
            verify_native_proof(&bytes, &pack).unwrap();
            assert_eq!(
                retained_native_snapshot_identity(&bytes).unwrap().1,
                state["activation"]["run_id"].as_str().unwrap()
            );
            if producer != env!("CARGO_PKG_VERSION") {
                let mut relabelled = state.clone();
                relabelled["producer_version"] = json!(env!("CARGO_PKG_VERSION"));
                assert!(
                    verify_native_proof(&serde_json::to_vec(&relabelled).unwrap(), &pack).is_err()
                );
            }
            state["discovery_algorithm"] =
                json!(if algorithm == SHORT_LISTING_DISCOVERY_ALGORITHM {
                    PREVIOUS_DISCOVERY_ALGORITHM
                } else {
                    SHORT_LISTING_DISCOVERY_ALGORITHM
                });
            assert!(verify_native_proof(&serde_json::to_vec(&state).unwrap(), &pack).is_err());
            fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn a_retained_run_of_a_later_release_or_without_a_pack_is_replayed() {
        let (directory, bytes, _) = completed_checkpoint();
        let state: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(retained_native_snapshot_identity(&bytes).is_some());
        for (key, value) in [("producer_version", "999.0.0"), ("status", "paused")] {
            let mut changed = state.clone();
            changed[key] = json!(value);
            let bytes = serde_json::to_vec(&changed).unwrap();
            assert!(retained_native_snapshot_identity(&bytes).is_none(), "{key}");
        }
        fs::remove_dir_all(directory).unwrap();
    }

    /// One source with `names` plain fields.
    struct Listed {
        names: usize,
        query: String,
    }
    impl SearchBackend for Listed {
        fn start(
            &mut self,
            _: &str,
            query: &str,
            _: &str,
            _: &str,
            _: Instant,
        ) -> Result<String, Diagnostic> {
            self.query = query.into();
            Ok("synthetic-job".into())
        }
        fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
            let events = if self.query.contains("| fieldset()") {
                (0..self.names)
                    .map(|n| json!({"field": format!("f{n:05}")}))
                    .collect()
            } else if self.query.contains("count(as=total)") {
                let mut row = json!({"total":"10"});
                for alias in 0..self.query.matches("count(field=").count() {
                    row[format!("c{alias}")] = json!("1");
                }
                vec![row]
            } else {
                vec![]
            };
            Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":events}))
        }
        fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
            Ok(())
        }
    }

    #[test]
    fn a_saved_run_replays_with_the_field_listing_of_its_own_plan() {
        use discovery::Graph::{Current, ShortListing, WideListing};
        let plain = |pack: Pack| {
            let fields = pack.data.fields.iter();
            fields.filter(|field| field["is_tag"] == false).count()
        };
        let plans = [
            DISCOVERY_ALGORITHM,
            SHORT_LISTING_DISCOVERY_ALGORITHM,
            WIDE_LISTING_DISCOVERY_ALGORITHM,
        ];
        for (plan, graph, partial_listing, names, listing, kept) in [
            (plans[0], Current, false, 4001, "head(20000)", 4001),
            (plans[2], WideListing, false, 4001, "head(20000)", 4001),
            (plans[1], ShortListing, false, 4000, "fieldset()", 4000),
            (plans[1], ShortListing, true, 4001, "head(4001)", 4000),
        ] {
            let mut request = serde_json::to_value(request()).unwrap();
            for (key, value) in [
                ("census", json!(false)),
                ("depth", json!("full")),
                ("sources", json!([{"repo":"synthetic"}])),
                ("max_population_fields_per_source", json!(20)),
                ("partial_listing", json!(partial_listing)),
                ("max_queries", json!(40)),
            ] {
                request[key] = value;
            }
            let request: DiscoverRequest = serde_json::from_value(request).unwrap();
            let mut backend = Listed {
                names,
                query: String::new(),
            };
            let limit = Duration::from_secs(request.max_seconds);
            let origin = discovery::Origin::Api;
            let (pack, report) =
                discovery::execute_graph(&request, &mut backend, origin, limit, true, graph);
            let pack = pack.unwrap_or_else(|| panic!("{plan}: {:?}", report.diagnostics));
            let is_listing = |c: &&discovery::Capture| c.probe.kind == "fieldset";
            let sent = &report.captures.iter().find(is_listing).unwrap().probe.query;
            assert!(sent.ends_with(&format!(" | {listing}")), "{plan}: {sent}");
            assert_eq!(plain(pack), kept, "{plan}");

            let id = |c: &discovery::Capture| discovery::probe_id(request.repository(), &c.probe);
            let captures: BTreeMap<_, _> =
                report.captures.iter().map(|c| (id(c), c.clone())).collect();
            for replayed in plans {
                let (again, replay) = session::replay_captures(&request, &captures, true, replayed);
                assert_eq!(
                    replay.status == "complete",
                    replayed == plan,
                    "{plan} {replayed}"
                );
                assert_eq!(again.map(plain), (replayed == plan).then_some(kept));
            }
        }
    }

    #[test]
    fn a_saved_census_replays_with_the_plans_that_send_the_same_query() {
        use discovery::Graph::{Current, Previous, ShortListing, WideListing};
        let plans = [
            (DISCOVERY_ALGORITHM, Current),
            (WIDE_LISTING_DISCOVERY_ALGORITHM, WideListing),
            (SHORT_LISTING_DISCOVERY_ALGORITHM, ShortListing),
            (PREVIOUS_DISCOVERY_ALGORITHM, Previous),
        ];
        let request = request();
        for (plan, graph) in plans {
            let mut backend = Native {
                query: String::new(),
                starts: 0,
            };
            let limit = Duration::from_secs(request.max_seconds);
            let origin = discovery::Origin::Api;
            let (pack, report) =
                discovery::execute_graph(&request, &mut backend, origin, limit, true, graph);
            assert!(pack.is_some(), "{plan}: {:?}", report.diagnostics);
            let current = plan == DISCOVERY_ALGORITHM;
            let census = &report.captures[0].probe.query;
            assert_eq!(census.contains("max(@timestamp"), current, "{plan}");

            let id = |c: &discovery::Capture| discovery::probe_id(request.repository(), &c.probe);
            let captures: BTreeMap<_, _> =
                report.captures.iter().map(|c| (id(c), c.clone())).collect();
            for (replayed, _) in plans {
                let (again, _) = session::replay_captures(&request, &captures, true, replayed);
                let same = current == (replayed == DISCOVERY_ALGORITHM);
                assert_eq!(again.is_some(), same, "{plan} {replayed}");
            }
        }
    }

    fn one_shot_receipt() -> (DiscoverReport, Pack) {
        one_shot_receipt_for(&request())
    }

    fn one_shot_receipt_for(request: &DiscoverRequest) -> (DiscoverReport, Pack) {
        let (pack, mut report) = execute_native_one_shot(
            request,
            &mut Native {
                query: String::new(),
                starts: 0,
            },
        );
        let pack = pack.unwrap();
        report.active_pack_updated = true;
        bind_native_one_shot(&mut report, None, Some(&pack)).unwrap();
        (report, pack)
    }

    #[test]
    fn one_shot_receipt_requires_the_exact_current_producer() {
        let request = request_without_census();
        let (mut report, pack) = one_shot_receipt_for(&request);
        let query = report.captures[0].probe.query.clone();
        let current = env!("CARGO_PKG_VERSION");
        for producer in [
            "0.1.16", "0.1.17", "0.1.18", "0.1.19", "0.1.20", "0.2.0", current, "999.0.0",
        ] {
            for plan in [
                DISCOVERY_ALGORITHM,
                WIDE_LISTING_DISCOVERY_ALGORITHM,
                SHORT_LISTING_DISCOVERY_ALGORITHM,
                PREVIOUS_DISCOVERY_ALGORITHM,
            ] {
                let mut proof = report.native_proof.take().unwrap();
                proof.producer_version = producer.into();
                proof.discovery_algorithm = plan.into();
                let capture = &mut report.captures[0];
                capture.probe.query = if plan == DISCOVERY_ALGORITHM {
                    query.clone()
                } else {
                    query.replace(OWNER_COUNT, "count(as=events)")
                };
                capture.receipt.query.clone_from(&capture.probe.query);
                proof.attempts[0].probe_id =
                    discovery::probe_id(request.repository(), &capture.probe);
                proof.capture_sha256[0] = sha256_hex(&serde_json::to_vec(capture).unwrap());
                proof.run_id = receipt_run_id(&report, &proof).unwrap();
                report.native_proof = Some(proof);
                let bytes = serde_json::to_vec(&report).unwrap();
                let is_current = producer == current
                    && [DISCOVERY_ALGORITHM, WIDE_LISTING_DISCOVERY_ALGORITHM].contains(&plan);
                assert_eq!(
                    verify_native_proof(&bytes, &pack).is_ok(),
                    is_current,
                    "{producer} {plan}"
                );
                let readable = is_current
                    || plan == DISCOVERY_ALGORITHM && producer == "0.2.0"
                    || plan == SHORT_LISTING_DISCOVERY_ALGORITHM
                        && SHORT_LISTING_PRODUCERS.contains(&producer);
                assert_eq!(
                    verify_native_snapshot(&bytes).is_ok(),
                    readable,
                    "{producer} {plan}"
                );
                assert_eq!(
                    retained_native_snapshot_identity(&bytes).is_some(),
                    readable,
                    "{producer} {plan}"
                );
            }
        }
    }

    #[test]
    fn one_shot_receipt_is_self_contained_and_has_a_stable_identity() {
        let (report, pack) = one_shot_receipt();
        let bytes = serde_json::to_vec(&report).unwrap();
        let (_, _, measured, run_id) = verify_native_proof(&bytes, &pack).unwrap();
        let (_, _, reopened, reopened_id) = verify_native_snapshot(&bytes).unwrap();
        assert_eq!(run_id, reopened_id);
        assert_eq!(measured.content_digest, reopened.content_digest);
        assert_eq!(
            serde_json::to_value(&measured.data).unwrap(),
            serde_json::to_value(&pack.data).unwrap()
        );
        assert_eq!(verify_native_census_identity(&bytes).unwrap().2, run_id);
    }

    #[test]
    fn native_proofs_bind_each_probe_even_when_job_ids_are_reused() {
        let (report, pack) = one_shot_receipt();
        assert_eq!(
            report.captures[0].receipt.job_id,
            report.captures[1].receipt.job_id
        );
        verify_native_proof(&serde_json::to_vec(&report).unwrap(), &pack).unwrap();
        let (directory, bytes, pack) = completed_checkpoint();
        verify_native_proof(&bytes, &pack).unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn one_shot_scout_retains_the_executed_repository_without_pack_activation() {
        let mut request = request();
        request.environment.view = "default-view".into();
        request.scout_only = true;
        request.scout_repository = Some("search-all".into());
        request.max_queries = 1;
        let (pack, mut report) = execute_native_one_shot(
            &request,
            &mut Native {
                query: String::new(),
                starts: 0,
            },
        );
        assert!(pack.is_none());
        assert_eq!(report.status, "complete");
        assert!(!report.active_pack_updated);
        bind_native_one_shot(&mut report, None, None).unwrap();
        let bytes = serde_json::to_vec(&report).unwrap();
        let (saved, report) = verify_native_census(&bytes).unwrap();
        assert_eq!(saved.environment.view, "default-view");
        assert_eq!(saved.repository(), "search-all");
        assert_eq!(report.captures.len(), 1);
        assert!(verify_native_snapshot(&bytes).is_err());
    }

    #[test]
    fn one_shot_durability_error_retains_the_visible_output_binding() {
        let (directory, _, _) = completed_checkpoint();
        let path = directory.join("pack.json");
        fs::remove_file(&path).unwrap();
        let writer = storage::Writer::acquire(&path).unwrap();
        let (candidate, mut report) = execute_native_one_shot(
            &request(),
            &mut Native {
                query: String::new(),
                starts: 0,
            },
        );
        let candidate = candidate.unwrap();
        storage::inject_snapshot_fault(&path, "directory-sync");
        assert!(
            apply_one_shot_merge(&writer, &path, None, None, &candidate, false, &mut report)
                .is_none()
        );
        assert!(report.active_pack_updated);
        assert_eq!(report.status, "error");
        bind_native_one_shot(&mut report, None, None).unwrap();
        let visible = storage::read_pack(&path).unwrap();
        assert_eq!(
            report
                .native_proof
                .as_ref()
                .unwrap()
                .output_pack
                .as_ref()
                .unwrap()
                .content_digest,
            visible.content_digest
        );
        assert!(verify_native_proof(&serde_json::to_vec(&report).unwrap(), &visible).is_err());
        drop(writer);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn offline_verification_is_independent_of_process_cancellation() {
        const CHILD: &str = "CQLMATIC_TEST_NATIVE_PROOF_CANCELLED";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "mcp::native_proof::tests::offline_verification_is_independent_of_process_cancellation", "--nocapture"])
                .env(CHILD, "1")
                .output().unwrap();
            assert!(output.status.success(), "{output:?}");
            return;
        }
        let (report, pack) = one_shot_receipt();
        let (directory, checkpoint_bytes, checkpoint_pack) = completed_checkpoint();
        crate::network::CANCELLED.store(true, Ordering::Relaxed);
        verify_native_proof(&serde_json::to_vec(&report).unwrap(), &pack).unwrap();
        verify_native_proof(&checkpoint_bytes, &checkpoint_pack).unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn one_shot_receipt_rejects_capture_timing_budget_and_output_tampering() {
        let (report, pack) = one_shot_receipt();
        for change in [
            "elapsed",
            "attempt",
            "cleanup",
            "window",
            "selection",
            "output",
            "producer",
            "metadata",
            "truncation",
            "warning",
            "live",
            "partial",
        ] {
            let mut value = serde_json::to_value(&report).unwrap();
            match change {
                "elapsed" => {
                    value["native_proof"]["elapsed_nanoseconds"] = json!(120_000_000_000_u64)
                }
                "attempt" => {
                    value["native_proof"]["attempts"]
                        .as_array_mut()
                        .unwrap()
                        .pop();
                }
                "cleanup" => value["captures"][0]["receipt"]["cleanup"] = json!("unconfirmed"),
                "window" => value["captures"][0]["retrieved_at"] = json!("2025-01-01T00:00:00Z"),
                "selection" => {
                    value["native_proof"]["request"]["sources"] = json!([{"repo":"other"}])
                }
                "output" => {
                    value["native_proof"]["output_pack"]["created_at"] =
                        json!("2026-01-01T01:00:00Z")
                }
                "producer" => value["native_proof"]["producer_version"] = json!("0.1.16"),
                "metadata" => value["captures"][0]["receipt"]["metadata"] = Value::Null,
                "truncation" => {
                    value["captures"][0]["receipt"]["metadata"]["hasMoreEvents"] = json!(true)
                }
                "warning" => {
                    value["captures"][0]["receipt"]["metadata"]["warnings"] = json!(["incomplete"])
                }
                "live" => {
                    value["captures"][0]["receipt"]["metadata"]["filterQuery"] =
                        json!({"isLive":true})
                }
                "partial" => {
                    value["captures"][0]["receipt"]["metadata"]["extraData"] = json!({"partial":1})
                }
                _ => unreachable!(),
            }
            let mut changed: DiscoverReport = serde_json::from_value(value).unwrap();
            let mut proof = changed.native_proof.take().unwrap();
            proof.request_sha256 = digest(&proof.request);
            proof.capture_sha256 = changed
                .captures
                .iter()
                .map(|capture| sha256_hex(&serde_json::to_vec(capture).unwrap()))
                .collect();
            proof.run_id = receipt_run_id(&changed, &proof).unwrap();
            changed.native_proof = Some(proof);
            assert!(
                verify_native_proof(&serde_json::to_vec(&changed).unwrap(), &pack).is_err(),
                "{change}"
            );
            assert!(
                verify_native_snapshot(&serde_json::to_vec(&changed).unwrap()).is_err(),
                "{change}"
            );
        }
    }

    #[test]
    fn one_shot_checks_the_deadline_after_cleanup() {
        let mut backend = Native {
            query: String::new(),
            starts: 0,
        };
        let mut bounded = OneShotBackend {
            backend: &mut backend,
            started: Instant::now() - Duration::from_secs(2),
            max_seconds: 1,
            attempts: vec![],
        };
        let (_, report) = discovery::execute(
            &request(),
            &mut Native {
                query: String::new(),
                starts: 0,
            },
        );
        let receipt = &report.captures[0];
        let diagnostic = bounded
            .checkpoint("search-all", &receipt.receipt, &receipt.retrieved_at)
            .unwrap_err();
        assert_eq!(diagnostic.code, "DISCOVERY_DEADLINE");
    }
}
