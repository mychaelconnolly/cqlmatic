use super::*;

/// Inventory-managed immutable evidence for a completed native census.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeScoutProof {
    pub path: String,
    pub sha256: String,
    pub run_id: String,
    pub job_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeScoutProvenance {
    pub mode: String,
    pub proof_sha256: String,
    pub run_id: String,
    pub job_id: String,
    pub cleanup: String,
}

impl NativeScoutProof {
    pub fn validate(&self) -> Result<(), Diagnostic> {
        text(&self.path)?;
        text(&self.job_id)?;
        if [&self.sha256, &self.run_id].iter().any(|value| {
            value.len() != 64
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }) {
            return Err(fail("Invalid native scout evidence binding."));
        }
        Ok(())
    }

    pub fn provenance(&self) -> NativeScoutProvenance {
        NativeScoutProvenance {
            mode: "native".into(),
            proof_sha256: self.sha256.clone(),
            run_id: self.run_id.clone(),
            job_id: self.job_id.clone(),
            cleanup: "confirmed".into(),
        }
    }
}

/// A native checkpoint or bound one-shot receipt after independent replay and census checks.
pub struct VerifiedNativeScout {
    request: DiscoverRequest,
    capture: discovery::Capture,
    raw: Vec<u8>,
    run_id: String,
    proof_sha256: String,
}

impl VerifiedNativeScout {
    pub fn verify(bytes: &[u8]) -> Result<Self, Diagnostic> {
        Self::from_verified(bytes, mcp::verify_native_census_identity(bytes)?)
    }

    pub fn verify_saved_reference(bytes: &[u8], scout: &ScoutEvidence) -> Result<(), Diagnostic> {
        let verified =
            Self::from_verified(bytes, mcp::verify_retained_native_census_identity(bytes)?)?;
        verified.verify_reference(scout)
    }

    fn from_verified(
        bytes: &[u8],
        (request, report, run_id): (DiscoverRequest, discovery::DiscoverReport, String),
    ) -> Result<Self, Diagnostic> {
        if !request.census
            || request.repository() != "search-all"
            || report.environment != request.environment
        {
            return Err(fail(
                "Native scout adoption requires the confirmed environment and an explicitly authorized search-all census. Use prepare-native-scout for a matching request.",
            ));
        }
        let mut censuses = report
            .captures
            .into_iter()
            .filter(|capture| capture.probe.kind == "census");
        let capture = censuses
            .next()
            .ok_or_else(|| fail("Native proof has no completed census capture."))?;
        if censuses.next().is_some()
            || capture.probe.source != Scope::default()
            || !SCOUT_QUERIES.contains(&capture.probe.query.as_str())
            || !capture.probe.fields.is_empty()
            || capture.probe.field.is_some()
            || environment::exact_time_key(&capture.probe.start)?
                != environment::exact_time_key(&request.start)?
            || environment::exact_time_key(&capture.probe.end)?
                != environment::exact_time_key(&request.end)?
            || capture.receipt.query != capture.probe.query
            || capture.receipt.start != capture.probe.start
            || capture.receipt.end != capture.probe.end
            || capture.receipt.completion != "complete"
            || capture.receipt.cleanup != "confirmed"
            || capture.receipt.job_id.as_deref().is_none_or(str::is_empty)
            || environment::parse_time(&capture.retrieved_at)?
                < environment::parse_time(&capture.probe.end)?
        {
            return Err(fail(
                "Native census arguments, retrieval time or confirmed cleanup do not match the exact scout.",
            ));
        }
        let raw = serde_json::to_vec(&json!({"result":capture.receipt.events}))
            .map_err(|_| fail("Cannot encode native census rows."))?;
        validate_full_scout_rows(&raw)?;
        Ok(Self {
            request,
            capture,
            raw,
            run_id,
            proof_sha256: sha256_hex(bytes),
        })
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    pub fn proof_reference(&self, path: String) -> NativeScoutProof {
        NativeScoutProof {
            path,
            sha256: self.proof_sha256.clone(),
            run_id: self.run_id.clone(),
            job_id: self
                .capture
                .receipt
                .job_id
                .clone()
                .expect("native census job checked"),
        }
    }

    pub fn verify_reference(&self, scout: &ScoutEvidence) -> Result<(), Diagnostic> {
        if scout
            .native_proof
            .as_ref()
            .is_none_or(|proof| proof.sha256 != self.proof_sha256)
        {
            return Err(fail(
                "Retained native scout proof digest differs from its inventory binding.",
            ));
        }
        self.verify_capture_reference(scout)
    }

    fn verify_capture_reference(&self, scout: &ScoutEvidence) -> Result<(), Diagnostic> {
        let proof = scout
            .native_proof
            .as_ref()
            .ok_or_else(|| fail("Native scout evidence is missing its retained proof."))?;
        proof.validate()?;
        if proof.run_id != self.run_id
            || Some(&proof.job_id) != self.capture.receipt.job_id.as_ref()
            || scout.plan.environment != self.request.environment
            || scout.plan.arguments != self.arguments()
            || scout.snapshot.retrieved_at != self.capture.retrieved_at
            || scout.snapshot.bytes()? != self.raw
            || scout.rows != self.capture.receipt.events.len()
        {
            return Err(fail(
                "Retained native scout proof differs from its inventory census binding.",
            ));
        }
        Ok(())
    }

    fn arguments(&self) -> SearchArguments {
        SearchArguments {
            repository: self.request.repository().into(),
            query_string: self.capture.probe.query.clone(),
            start: self.capture.probe.start.clone(),
            end: self.capture.probe.end.clone(),
        }
    }
}

pub(crate) fn validate_full_scout_rows(raw: &[u8]) -> Result<usize, Diagnostic> {
    let rows = refresh_rows(raw, true)?;
    if rows.is_empty() {
        return Err(fail(
            "An empty census cannot establish the full source inventory.",
        ));
    }
    Ok(rows.len())
}

impl InventoryState {
    pub fn native_scout_request(&self, plan: &ScoutPlan) -> Result<DiscoverRequest, Diagnostic> {
        if self.discovery_mode != DiscoveryMode::Full {
            return Err(fail(
                "Native environment scouting requires Full discovery mode.",
            ));
        }
        self.validate_scout_environment(&plan.environment)?;
        validate_scout_plan(plan)?;
        if plan.arguments.repository != "search-all" {
            return Err(fail(
                "A native scout request requires an explicit search-all plan.",
            ));
        }
        let max_seconds = plan
            .max_seconds
            .ok_or_else(|| fail("Native scouting requires an explicit finite search budget."))?;
        let request: DiscoverRequest = serde_json::from_value(json!({
            "schema_version":1,"environment":plan.environment,
            "start":plan.arguments.start,"end":plan.arguments.end,
            "census":true,"depth":"sources-only","sources":[],
            "scout_only":true,"scout_repository":"search-all",
            "max_queries":1,"max_seconds":max_seconds
        }))
        .map_err(|_| fail("Cannot prepare a native scout request."))?;
        discovery::validate_request(&request)?;
        Ok(request)
    }

    /// Adopt source existence independently of the native run's pack update decisions.
    pub fn adopt_native_scout(
        &mut self,
        verified: &VerifiedNativeScout,
        proof: NativeScoutProof,
    ) -> Result<bool, Diagnostic> {
        proof.validate()?;
        if self
            .target
            .as_ref()
            .is_some_and(|target| target.environment != verified.request.environment)
        {
            return Err(fail(
                "Native census belongs to a different confirmed cloud, account or default view.",
            ));
        }
        self.validate_scout_environment(&verified.request.environment)?;
        // confirm-target accepts only the environment of the prepared scout.
        if self
            .scout_plan
            .as_ref()
            .is_some_and(|plan| plan.environment != verified.request.environment)
        {
            return Err(fail(
                "Native census belongs to a different cloud, account or default view than the prepared scout. Prepare the scout again for the environment of the census, or import it into a new state.",
            ));
        }
        if proof.run_id != verified.run_id
            || Some(&proof.job_id) != verified.capture.receipt.job_id.as_ref()
        {
            return Err(fail(
                "Native scout snapshot does not match its verified run.",
            ));
        }
        let arguments = verified.arguments();
        let pending = self
            .scout_awaiting_capture()
            .then(|| self.scout_plan.clone())
            .flatten();
        // A scout that an earlier release prepared can name the census of that release.
        let matches_pending = pending.as_ref().is_some_and(|plan| {
            let prepared = SearchArguments {
                query_string: arguments.query_string.clone(),
                ..plan.arguments.clone()
            };
            plan.environment == verified.request.environment && prepared == arguments
        });
        if let Some(scout) = self.scouting.iter().find(|scout| {
            scout
                .native_proof
                .as_ref()
                .is_some_and(|saved| saved.run_id == verified.run_id)
        }) {
            verified.verify_capture_reference(scout)?;
            if matches_pending {
                self.scout_plan = Some(scout.plan.clone());
                self.scout_plan_pending = false;
            }
            return Ok(false);
        }
        if proof.sha256 != verified.proof_sha256 {
            return Err(fail(
                "Native scout snapshot digest does not match its verified proof.",
            ));
        }
        let mut candidate = self.clone();
        // Retained native evidence also answers a future expansion to the full environment.
        candidate.discovery_mode = DiscoveryMode::Full;
        let budget = pending.as_ref().filter(|_| matches_pending);
        candidate.scout_plan = Some(ScoutPlan {
            environment: verified.request.environment.clone(),
            arguments: arguments.clone(),
            query_sha256: sha256_hex(arguments.query_string.as_bytes()),
            max_seconds: budget.and_then(|plan| plan.max_seconds),
        });
        candidate.import_scout(arguments, &verified.raw, &verified.capture.retrieved_at)?;
        let digest = sha256_hex(&verified.raw);
        let arguments = verified.arguments();
        let mut index = candidate
            .scouting
            .iter()
            .rposition(|scout| {
                scout.snapshot.sha256 == digest
                    && scout.snapshot.retrieved_at == verified.capture.retrieved_at
                    && scout.plan.arguments == arguments
            })
            .ok_or_else(|| fail("Imported native census was not retained."))?;
        if candidate.scouting[index]
            .native_proof
            .as_ref()
            .is_some_and(|saved| saved.run_id != verified.run_id)
        {
            let capture = candidate.scouting[index].clone();
            candidate.scouting.push(capture);
            index = candidate.scouting.len() - 1;
        }
        let scout = &mut candidate.scouting[index];
        scout.native_proof = Some(proof);
        verified.verify_reference(scout)?;
        candidate.discovery_mode = self.discovery_mode;
        if pending.is_some() && !matches_pending {
            candidate.scout_plan = pending;
            candidate.scout_plan_pending = true;
        }
        candidate.validate()?;
        *self = candidate;
        Ok(true)
    }
}
