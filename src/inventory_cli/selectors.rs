//! Approvals are private to a snapshot and match only unchanged literal scopes.
use super::{
    BTreeSet, Diagnostic, InventoryState, Pack, Path, PathBuf, Value, environment, storage,
};
use serde::{Deserialize, Serialize};

const LIMIT: u64 = 1 << 20;
pub(super) const CONFIRM: &str = "repeat import-pack with confirm_selector_digest set to ";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema_version: u32,
    confirmed_pack: String,
    selectors: BTreeSet<String>,
}

/// The reviews of a saved snapshot: its receipt, then the census for sources the receipt lacks.
pub(crate) fn confirmed(
    state: &InventoryState,
    path: &Path,
    digest: &str,
    sources: &[Value],
) -> BTreeSet<String> {
    let mut keys = receipt(path, digest);
    keys.extend(census(state, sources, &keys));
    keys
}

/// The flagged sources outside `known` whose exact `#repo` and `#type` an imported census counted.
pub(super) fn census(
    state: &InventoryState,
    sources: &[Value],
    known: &BTreeSet<String>,
) -> BTreeSet<String> {
    let flagged: Vec<_> = sources
        .iter()
        .filter(|raw| {
            environment::Selectors::deserialize(&raw["selectors"])
                .is_ok_and(|s| !environment::selector_value_issues(&s).is_empty())
        })
        .filter_map(|raw| environment::source(raw).ok())
        .map(|source| (environment::selector_identity(&source), source.selectors))
        .filter(|(key, _)| !known.contains(key))
        .collect();
    if flagged.is_empty() {
        return BTreeSet::new();
    }
    let census = state.census_sources();
    flagged
        .into_iter()
        .filter(|(_, selectors)| {
            selectors
                .as_ref()
                .is_some_and(|s| census.open_issues(s).is_empty())
        })
        .map(|(key, _)| key)
        .collect()
}

fn receipt(path: &Path, digest: &str) -> BTreeSet<String> {
    let file = path.with_extension("selectors.json");
    let read = || {
        if !crate::setup_cli::private_input_exists(&file).ok()? {
            return None;
        }
        let bytes = storage::read_bytes(&file, LIMIT).ok()?;
        let receipt: Receipt = serde_json::from_slice(&bytes).ok()?;
        (receipt.schema_version == 1 && receipt.confirmed_pack == digest)
            .then_some(receipt.selectors)
    };
    read().unwrap_or_default()
}

pub(super) struct Pending {
    path: PathBuf,
    bytes: Vec<u8>,
}

impl Pending {
    pub(super) fn save(self) -> Result<(), Diagnostic> {
        storage::Writer::acquire(&self.path)?.commit_bytes(&self.bytes, LIMIT)
    }
}

// Validate input before merging. Confirmation never extends to other rows
// which happen to share the destination inventory.
pub(super) fn review(
    pack: &Pack,
    supplied: Option<&str>,
    replay: bool,
) -> Result<BTreeSet<String>, Diagnostic> {
    if supplied.is_some_and(|digest| !digest.eq_ignore_ascii_case(&pack.content_digest)) {
        return Err(Diagnostic::error(
            "PACK_SELECTOR_MISMATCH",
            "Confirmation must match the input pack. Inspect that file and verify its literal selectors.",
        ));
    }
    if let Some(issue) = notice(pack)?
        && (issue.code == "PACK_SELECTOR_INVALID" || (!replay && supplied.is_none()))
    {
        return Err(Diagnostic::error(&issue.code, issue.message));
    }
    let mut reviewed = BTreeSet::new();
    if supplied.is_some() {
        for raw in &pack.data.sources {
            let source = environment::source(raw)?;
            if !environment::selector_issues(&source).is_empty() {
                reviewed.insert(environment::selector_identity(&source));
            }
        }
    }
    Ok(reviewed)
}

/// The input digest that a review refusal names after the source text it quotes.
pub(super) fn digest_to_confirm(refusal: &Diagnostic) -> Option<&str> {
    let (_, digest) = refusal.message.strip_suffix('.')?.rsplit_once(CONFIRM)?;
    (refusal.code == "PACK_SELECTOR_REVIEW"
        && digest.len() == 64
        && digest.bytes().all(|b| b.is_ascii_hexdigit()))
    .then_some(digest)
}

pub(super) fn carry(
    path: &Path,
    previous: Option<&Pack>,
    pack: &Pack,
    verified: &BTreeSet<String>,
) -> Result<Option<Pending>, Diagnostic> {
    let mut selectors = BTreeSet::new();
    for raw in &pack.data.sources {
        let source = environment::source(raw)?;
        if environment::selector_issues(&source).is_empty() {
            continue;
        }
        let key = environment::selector_identity(&source);
        if verified.contains(&key) || previous.is_some_and(|prior| prior.selector_reviewed(&source))
        {
            selectors.insert(key);
        }
    }
    if selectors.is_empty() || selectors == receipt(path, &pack.content_digest) {
        return Ok(None);
    }
    let receipt = Receipt {
        schema_version: 1,
        confirmed_pack: pack.content_digest.clone(),
        selectors,
    };
    let bytes = serde_json::to_vec(&receipt)
        .map_err(|_| super::fail("Cannot serialize selector review."))?;
    if bytes.len() as u64 >= LIMIT {
        return Err(super::fail(
            "Selector review exceeds 1 MiB. Split the input or correct the flagged sources.",
        ));
    }
    Ok(Some(Pending {
        path: path.with_extension("selectors.json"),
        bytes,
    }))
}

pub(crate) fn notice(pack: &Pack) -> Result<Option<Diagnostic>, Diagnostic> {
    let mut details = Vec::new();
    let mut count = 0;
    let mut invalid = false;
    for raw in &pack.data.sources {
        let source = environment::source(raw)?;
        if pack.selector_reviewed(&source) {
            continue;
        }
        for issue in environment::selector_issues(&source) {
            invalid |= issue.invalid;
            if details.len() < 12 {
                details.push(format!(
                    "Source {:?}, selectors.{}: {}",
                    source.id.chars().take(100).collect::<String>(),
                    issue.property,
                    issue.message
                ));
            }
            count += 1;
        }
    }
    if count == 0 {
        return Ok(None);
    }
    if count > details.len() {
        details.push(format!(
            "{} additional findings omitted. Run env import --check --from FILE for details.",
            count - details.len()
        ));
    }
    let (code, action) = if invalid {
        (
            "PACK_SELECTOR_INVALID",
            "Correct invalid selectors before adoption.".to_owned(),
        )
    } else {
        (
            "PACK_SELECTOR_REVIEW",
            format!(
                "Check all {count} flagged literals. To confirm this input, {CONFIRM}{}.",
                pack.content_digest
            ),
        )
    };
    Ok(Some(Diagnostic::warning(
        code,
        format!("{} {action}", details.join(" ")),
    )))
}
