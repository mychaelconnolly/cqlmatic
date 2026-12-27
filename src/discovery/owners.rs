use super::*;

pub const ACCOUNT_NOTICE: &str = "DISCOVERY_ACCOUNT";

fn fingerprint(value: &str) -> Option<String> {
    let cid = falcon_cid(value)?.to_ascii_lowercase();
    Some(format!("{}:{}", sha256_hex(cid.as_bytes()), &cid[28..]))
}

pub(crate) fn valid_owner(value: &str) -> bool {
    value.split_once(':').is_some_and(|(hash, suffix)| {
        hash.len() == 64
            && suffix.len() == 4
            && hash
                .bytes()
                .chain(suffix.bytes())
                .all(|b| b.is_ascii_hexdigit())
    })
}

// A full collection can omit members. It cannot identify the account reliably.
fn owners(value: &Value) -> Option<Vec<String>> {
    let ids = value
        .as_str()?
        .lines()
        .take(1000)
        .map(|v| fingerprint(v).or_else(|| valid_owner(v).then(|| v.to_owned())))
        .collect::<Option<Vec<_>>>()?;
    (!ids.is_empty() && ids.len() < 1000).then_some(ids)
}

// Native checkpoints replay the receipt, so its projection must be idempotent.
pub(crate) fn mask_owners(rows: &mut [Value]) {
    for row in rows {
        if let Some(value) = row.get_mut("#repo.cid") {
            *value = json!(owners(value).map(|ids| ids.join("\n")));
        }
    }
}

#[derive(Default)]
pub struct EventOwners(BTreeSet<String>);

impl EventOwners {
    pub(crate) fn from_rows<'a>(rows: impl Iterator<Item = &'a Value>) -> Self {
        let mut result = Self::default();
        for row in rows {
            let Some(ids) = owners(row) else {
                return Self::default();
            };
            result.0.extend(ids);
        }
        result
    }

    pub(crate) fn in_answer(capture: &Capture) -> Option<Self> {
        if !matches!(
            capture.probe.kind.as_str(),
            "census" | "volume" | "volume-dataset" | "tag-batch" | "population"
        ) || !capture.probe.query.contains("#repo.cid")
        {
            return None;
        }
        let owners = Self::from_rows(
            capture
                .receipt
                .events
                .iter()
                .filter_map(|r| r.get("#repo.cid")),
        );
        (!owners.0.is_empty()).then_some(owners)
    }

    // A sign-in can change between searches. An earlier match cannot clear a later warning.
    pub(crate) fn measured(
        report: &DiscoverReport,
        old: Option<&Pack>,
    ) -> (Self, Option<Diagnostic>) {
        let mut owners = Self::default();
        let mut warning = None;
        for answer in report.captures.iter().filter_map(Self::in_answer) {
            warning = warning.or_else(|| answer.warning(&report.environment, old));
            owners.0.extend(answer.0);
        }
        (owners, warning)
    }

    pub fn warning(&self, env: &EnvironmentId, old: Option<&Pack>) -> Option<Diagnostic> {
        if self.0.is_empty() {
            return None;
        }
        let mismatch = fingerprint(&env.tenant).is_some_and(|id| !self.0.contains(&id));
        let previous = old.and_then(|pack| {
            pack.data
                .provenance
                .iter()
                .rev()
                .find_map(|p| p["event_owners"].as_array())
        });
        let changed = previous.is_some_and(|ids| {
            !ids.is_empty()
                && ids
                    .iter()
                    .filter_map(Value::as_str)
                    .all(|id| !self.0.contains(id))
        });
        if !mismatch && !changed {
            return None;
        }
        let mut suffixes = self
            .0
            .iter()
            .take(5)
            .map(|id| &id[65..])
            .collect::<Vec<_>>()
            .join(", ");
        if self.0.len() > 5 {
            suffixes.push_str(", …");
        }
        Some(Diagnostic::warning(
            ACCOUNT_NOTICE,
            format!(
                "{} Ask the user to confirm the event owners (CID endings {suffixes}) before continuing or using this map.",
                if mismatch {
                    "None of the event owners matches the confirmed CID."
                } else {
                    "The event owners differ from every owner in the previous map."
                }
            ),
        ))
    }

    pub(crate) fn record(&self, data: &mut PackData, warning: Option<&Diagnostic>) {
        if !self.0.is_empty()
            && let Some(proof) = data.provenance.first_mut()
        {
            proof["event_owners"] = json!(self.0);
            if let Some(d) = warning {
                proof["notes"] = json!(format!(
                    "{} {}",
                    proof["notes"].as_str().unwrap_or_default(),
                    d.message
                ));
            }
        }
    }
}

pub fn account_advice(diagnostics: &[Diagnostic]) -> Option<&str> {
    diagnostics
        .iter()
        .find(|d| d.code == ACCOUNT_NOTICE)
        .map(|d| d.message.as_str())
}
