//! Pure pack contracts, validation, grounding and evidence-preserving merge.
use crate::{
    contracts::{Diagnostic, EnvironmentId, PROFILE, falcon_cid},
    sha256_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub const MAX_PACK_BYTES: u64 = 268_435_456;
/// The sources, fields, values, proofs and annotations of one map, counted together.
pub const MAX_PACK_RECORDS: usize = 200_000;

fn record_limit() -> usize {
    #[cfg(test)]
    {
        RECORD_LIMIT.with(|limit| limit.get())
    }
    #[cfg(not(test))]
    {
        MAX_PACK_RECORDS
    }
}
#[cfg(test)]
thread_local! {
    pub(crate) static RECORD_LIMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(MAX_PACK_RECORDS) };
}
const MAX_MEASURED_FIELDS: usize = 4000;
pub const KNOWLEDGE_REVISION: &str =
    "68934852af025c8a762ff3787a8316d4e7b7045a63a2d4dc1d8a7613afa68d59";
const LEGACY_KNOWLEDGE_REVISION: &str = "2158f99fc529e234d5fd6fd4d4af899d7d83a848";
const COMPATIBLE_PACKS: &[(u32, &str, &str)] = &[
    (1, "cqlmatic-ngsiem-core-v1", LEGACY_KNOWLEDGE_REVISION),
    (1, "cqlmatic-ngsiem-core-v2", LEGACY_KNOWLEDGE_REVISION),
    (
        1,
        PROFILE,
        "29db942fa5364af3a454e8e6525d20b7d9337075958807280f3d998dc8504357",
    ),
    (
        1,
        PROFILE,
        "b71fce37fea7286d253252ca224899b70ad35ba0ed84e8a2b2d986a0ad46284a",
    ),
    (
        1,
        PROFILE,
        "7b539e4d1a9e535c1dfa4cd1a6d9996696761647a97607f978d0011c1586ee14",
    ),
    (1, PROFILE, KNOWLEDGE_REVISION),
];

pub(crate) fn validate_pack_header(
    format_version: u32,
    environment: &EnvironmentId,
    profile_id: &str,
    knowledge_revision: &str,
    created_at: &str,
) -> Result<(), Diagnostic> {
    if format_version != 1 {
        return Err(Diagnostic::error(
            "PACK_VERSION",
            "Unsupported pack format; no automatic migration was performed.",
        ));
    }
    validate_identity(environment)?;
    if !COMPATIBLE_PACKS.contains(&(format_version, profile_id, knowledge_revision)) {
        return Err(Diagnostic::error(
            "PACK_PROFILE",
            "Pack uses an incompatible capability or knowledge revision.",
        ));
    }
    parse_time(created_at)?;
    Ok(())
}

/// Knowledge revisions admitted for newly synthesized format-1, current-profile snapshots.
pub fn compatible_knowledge_revisions() -> impl Iterator<Item = &'static str> {
    COMPATIBLE_PACKS
        .iter()
        .filter_map(|&(format, profile, revision)| {
            (format == 1 && profile == PROFILE).then_some(revision)
        })
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
#[cfg_attr(test, schemars(rename = "PackData"))]
pub struct PackData<F = Value> {
    #[cfg_attr(test, schemars(with = "Vec<LegacySource>"))]
    pub sources: Vec<Value>,
    #[cfg_attr(test, schemars(with = "Vec<LegacyField>"))]
    pub fields: Vec<F>,
    #[cfg_attr(test, schemars(with = "Vec<LegacyValue>"))]
    pub values: Vec<Value>,
    #[cfg_attr(test, schemars(with = "Vec<LegacyProvenance>"))]
    pub provenance: Vec<Value>,
    #[cfg_attr(test, schemars(with = "Vec<LegacyAnnotation>"))]
    #[serde(default)]
    pub annotations: Vec<Value>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
#[cfg_attr(test, schemars(rename = "Pack"))]
pub struct Pack<F = Value> {
    pub format_version: u32,
    pub environment: EnvironmentId,
    pub producer_version: String,
    pub profile_id: String,
    pub knowledge_revision: String,
    pub created_at: String,
    pub content_digest: String,
    pub data: PackData<F>,
    // Only the local inventory reader can supply this. A serialized pack cannot
    // attest to the review of its own selectors.
    #[serde(skip)]
    pub(crate) reviewed_selectors: BTreeSet<String>,
}
impl Pack {
    pub fn new(
        environment: EnvironmentId,
        created_at: String,
        data: PackData,
    ) -> Result<Self, Diagnostic> {
        Self::with_writer(
            environment,
            created_at,
            data,
            env!("CARGO_PKG_VERSION"),
            KNOWLEDGE_REVISION,
        )
    }

    fn with_writer(
        environment: EnvironmentId,
        created_at: String,
        data: PackData,
        producer: &str,
        revision: &str,
    ) -> Result<Self, Diagnostic> {
        let mut p = Self {
            format_version: 1,
            environment,
            producer_version: producer.into(),
            profile_id: PROFILE.into(),
            knowledge_revision: revision.into(),
            created_at,
            content_digest: String::new(),
            reviewed_selectors: BTreeSet::new(),
            data,
        };
        // A newly constructed pack has no external digest to verify.
        p.content_digest = p.digest()?;
        p.validate_header()?;
        p.data.validate()?;
        Ok(p)
    }
}

/// The pack as its digest covers it: with an empty `content_digest`.
#[derive(Serialize)]
struct DigestView<'a, F> {
    format_version: u32,
    environment: &'a EnvironmentId,
    producer_version: &'a str,
    profile_id: &'a str,
    knowledge_revision: &'a str,
    created_at: &'a str,
    content_digest: &'static str,
    data: &'a PackData<F>,
}

impl<F: Serialize> Pack<F> {
    pub fn digest(&self) -> Result<String, Diagnostic> {
        json_sha256(&self.digest_view())
            .map_err(|_| Diagnostic::error("PACK_SERIALIZATION", "Cannot serialize pack."))
    }
    fn digest_view(&self) -> DigestView<'_, F> {
        let Self {
            format_version,
            environment,
            producer_version,
            profile_id,
            knowledge_revision,
            created_at,
            content_digest: _,
            reviewed_selectors: _,
            data,
        } = self;
        DigestView {
            format_version: *format_version,
            environment,
            producer_version,
            profile_id,
            knowledge_revision,
            created_at,
            content_digest: "",
            data,
        }
    }
    fn validate_header(&self) -> Result<(), Diagnostic> {
        validate_pack_header(
            self.format_version,
            &self.environment,
            &self.profile_id,
            &self.knowledge_revision,
            &self.created_at,
        )
    }
}

impl Pack {
    pub fn selector_reviewed(&self, source: &LegacySource) -> bool {
        !self.reviewed_selectors.is_empty()
            && self.reviewed_selectors.contains(&selector_identity(source))
    }

    #[doc(hidden)]
    pub fn bind_selector_review(&mut self, keys: BTreeSet<String>) {
        self.reviewed_selectors = keys;
    }

    pub fn validate(&self) -> Result<(), Diagnostic> {
        self.validate_header()?;
        // Large inventories spend comparable time hashing and checking the records.
        // Complete both checks before returning and preserve digest error precedence.
        if self.data.fields.len() >= 4_000 {
            return std::thread::scope(|scope| {
                let Ok(worker) =
                    std::thread::Builder::new().spawn_scoped(scope, || self.check_digest())
                else {
                    self.check_digest()?;
                    return self.data.validate();
                };
                let records = self.data.validate();
                worker
                    .join()
                    .map_err(|_| invalid("Pack digest check interrupted."))??;
                records
            });
        }
        self.check_digest()?;
        self.data.validate()
    }

    fn check_digest(&self) -> Result<(), Diagnostic> {
        if self.content_digest != self.digest()? {
            return Err(Diagnostic::error(
                "PACK_DIGEST",
                "Pack content digest does not match.",
            ));
        }
        Ok(())
    }
}

/// A fully validated guard input. Only the checker can access the split representation.
#[doc(hidden)]
pub struct GuardPack {
    pub(crate) pack: Pack,
    pub(crate) fields: Vec<Vec<LegacyField>>,
}

impl GuardPack {
    #[doc(hidden)]
    pub fn bind_selector_review(&mut self, keys: BTreeSet<String>) {
        self.pack.bind_selector_review(keys);
    }

    pub fn identity(&self) -> (&str, &EnvironmentId, &[Value]) {
        (
            &self.pack.content_digest,
            &self.pack.environment,
            &self.pack.data.sources,
        )
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Diagnostic> {
        if bytes.len() >= 3_000_000
            && let Some(guard) = Self::decode_split(bytes, 256 * 1024)
            && guard.fields.iter().map(Vec::len).sum::<usize>() >= 8000
        {
            return Ok(guard);
        }
        crate::storage::decode_pack(bytes).map(|pack| Self {
            pack,
            fields: Vec::new(),
        })
    }

    /// Decodes a map one field at a time in parallel runs of about `run_bytes`.
    ///
    /// `None` leaves the input to [`crate::storage::decode_pack`], which reads every map and names
    /// what is wrong with a bad one.
    fn decode_split(input: &[u8], run_bytes: usize) -> Option<Self> {
        use sha2::{Digest, Sha256};
        use std::hash::BuildHasher;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let text = std::str::from_utf8(input).ok()?;
        let array = field_array(text)?;
        // The map without its fields. Parsing it also checks the JSON on both sides of the cut.
        let rest = [&text[..array.start], &text[array.end..]].concat();
        let pack: Pack = serde_json::from_str(&rest).ok()?;
        drop(rest);
        if !pack.data.fields.is_empty() {
            return None;
        }
        pack.validate_header().ok()?;
        let references = pack.data.check_references().ok()?;
        let valued: HashSet<&str> = (pack.data.values.iter())
            .filter_map(|value| value["field_id"].as_str())
            .collect();
        // The runs count their fields that have values, so a missing field shows in the sum.
        pack.data.check_values(&references, |_| true).ok()?;
        let hashes = std::hash::RandomState::new();
        let mut identities = Vec::new();
        for records in [&pack.data.sources, &pack.data.values, &pack.data.provenance] {
            for record in records {
                let id = id(record);
                if !required_text(id) {
                    return None;
                }
                identities.push(hashes.hash_one(id));
            }
        }

        let canonical = serde_json::to_string(&pack.digest_view()).ok()?;
        // Source metadata may contain other arrays called "fields".
        let slot = field_array(&canonical)?;
        if !slot.is_empty() {
            return None;
        }
        let cut = slot.start;
        let mut digest = Sha256::new();
        digest.update(&canonical[..cut]);

        let runs = record_runs(&text[array], run_bytes);
        let workers = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(8)
            .min(runs.len());
        let next = AtomicUsize::new(0);
        let mut fields = Vec::with_capacity(runs.len());
        let mut valued_found = 0;
        std::thread::scope(|scope| {
            let (send, receive) = std::sync::mpsc::channel();
            for _ in 0..workers {
                let send = send.clone();
                let (runs, next, references, valued, hashes) =
                    (&runs, &next, &references, &valued, &hashes);
                std::thread::Builder::new()
                    .spawn_scoped(scope, move || {
                        while let index = next.fetch_add(1, Ordering::Relaxed)
                            && let Some(run) = runs.get(index)
                        {
                            let run = FieldRun::decode(run, references, valued, hashes);
                            let failed = run.is_none();
                            if send.send((index, run)).is_err() || failed {
                                break;
                            }
                        }
                    })
                    .ok()?;
            }
            drop(send);
            // The digest covers the runs in their order in the map.
            let mut waiting = BTreeMap::new();
            for (index, run) in receive {
                waiting.insert(index, run?);
                while let Some(run) = waiting.remove(&fields.len()) {
                    if !fields.is_empty() {
                        digest.update(b",");
                    }
                    digest.update(&run.canonical);
                    identities.extend(run.identities);
                    valued_found += run.valued;
                    fields.push(run.fields);
                }
            }
            Some(())
        })?;
        digest.update(&canonical[cut..]);

        pack.data
            .check_size(fields.iter().map(Vec::len).sum())
            .ok()?;
        // Different hashes prove different identities. Equal ones are left to the ordinary decoder.
        identities.sort_unstable();
        let valid = valued_found == valued.len()
            && identities.windows(2).all(|pair| pair[0] != pair[1])
            && finish_sha256(digest) == pack.content_digest;
        valid.then_some(Self { pack, fields })
    }
}

/// Where the records of `data.fields` are in the JSON text of a map.
fn field_array(text: &str) -> Option<std::ops::Range<usize>> {
    #[derive(Deserialize)]
    struct Map<'a> {
        #[serde(borrow)]
        data: Data<'a>,
    }
    #[derive(Deserialize)]
    struct Data<'a> {
        #[serde(borrow)]
        fields: &'a serde_json::value::RawValue,
    }
    // Borrow exactly the array in the input, in any key order, without building a JSON tree.
    let map: Map<'_> = serde_json::from_str(text).ok()?;
    let records = map.data.fields.get().strip_prefix('[')?.strip_suffix(']')?;
    let records = records.trim_matches(JSON_SPACE);
    let start = records.as_ptr() as usize - text.as_ptr() as usize;
    Some(start..start + records.len())
}

/// Cuts an array of objects into runs of about `run_bytes`, each of whole records.
///
/// A cut may fall inside a string that holds `},{`. The run before it then ends inside that string
/// and does not decode. So if every run decodes, every cut is between two records.
fn record_runs(text: &str, run_bytes: usize) -> Vec<&str> {
    let bytes = text.as_bytes();
    let skip_space = |mut at: usize| {
        while bytes
            .get(at)
            .is_some_and(|b| JSON_SPACE.contains(&(*b as char)))
        {
            at += 1;
        }
        at
    };
    let mut runs = Vec::with_capacity(text.len() / run_bytes + 1);
    let mut start = 0;
    while start < text.len() {
        let (end, next) = (start + run_bytes..text.len())
            .filter(|&at| bytes[at] == b'}')
            .find_map(|at| {
                let comma = skip_space(at + 1);
                let next = skip_space(comma + 1);
                (bytes.get(comma) == Some(&b',') && bytes.get(next) == Some(&b'{'))
                    .then_some((at + 1, next))
            })
            .unwrap_or((text.len(), text.len()));
        runs.push(&text[start..end]);
        start = next;
    }
    runs
}

/// Consecutive field records of a map, checked except for what concerns other runs.
struct FieldRun {
    fields: Vec<LegacyField>,
    /// The records as [`Pack::digest`] covers them, separated by commas.
    canonical: Vec<u8>,
    /// Hashes of the record IDs and of the paths within their sources.
    identities: Vec<u64>,
    /// How many of the fields have values in the map.
    valued: usize,
}

impl FieldRun {
    fn decode(
        text: &str,
        references: &References,
        valued: &HashSet<&str>,
        hashes: &std::hash::RandomState,
    ) -> Option<Self> {
        use std::hash::BuildHasher;

        let mut json = JsonText { text, at: 0 };
        let mut run = Self {
            fields: Vec::new(),
            canonical: Vec::with_capacity(text.len()),
            identities: Vec::new(),
            valued: 0,
        };
        loop {
            // Use the same JSON tree and field decoder as the ordinary reader,
            // keeping only this record alive while emitting its canonical bytes.
            let mut values =
                serde_json::Deserializer::from_str(&text[json.at..]).into_iter::<Value>();
            let value = values.next()?.ok()?;
            value.as_object()?;
            json.at += values.byte_offset();
            let field = field(&value).ok()?;
            serde_json::to_writer(&mut run.canonical, &value).ok()?;
            references.check_field(&field).ok()?;
            let path = (&field.source_id, &field.path, field.is_tag.unwrap_or(false));
            run.identities.push(hashes.hash_one(&field.id));
            run.identities.push(hashes.hash_one(path));
            run.valued += usize::from(valued.contains(field.id.as_str()));
            if run.fields.is_empty() {
                let expected = text.len() / json.at + 1;
                run.fields.reserve(expected);
                run.identities.reserve(2 * expected);
            }
            run.fields.push(field);
            json.skip_space();
            if json.at == text.len() {
                return Some(run);
            }
            json.take(b',')?;
            run.canonical.push(b',');
            json.skip_space();
        }
    }
}

const JSON_SPACE: [char; 4] = [' ', '\n', '\t', '\r'];

/// A position in JSON text that is read from front to back.
#[derive(Clone, Copy)]
struct JsonText<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> JsonText<'a> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn skip_space(&mut self) {
        while let Some(b' ' | b'\n' | b'\t' | b'\r') = self.peek() {
            self.at += 1;
        }
    }

    /// Passes over one expected byte. Does not move without it.
    fn take(&mut self, expected: u8) -> Option<()> {
        (self.peek()? == expected).then(|| self.at += 1)
    }
}

#[derive(Debug)]
struct Sha256Writer(sha2::Sha256);

impl std::io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use sha2::Digest;
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Streams compact JSON serialization directly into SHA-256 without buffering the full document.
#[doc(hidden)]
pub fn json_sha256<T: Serialize + ?Sized>(value: &T) -> Result<String, serde_json::Error> {
    use sha2::{Digest, Sha256};

    let mut writer = std::io::BufWriter::with_capacity(16 * 1024, Sha256Writer(Sha256::new()));
    serde_json::to_writer(&mut writer, value)?;
    let Sha256Writer(hasher) = writer
        .into_inner()
        .expect("in-memory SHA-256 writer cannot fail to flush");
    Ok(finish_sha256(hasher))
}

fn finish_sha256(hasher: sha2::Sha256) -> String {
    use sha2::Digest;
    crate::encode_hex(&hasher.finalize())
}

pub fn parse_time(s: &str) -> Result<time::OffsetDateTime, Diagnostic> {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).map_err(|_| {
        Diagnostic::error(
            "PACK_TIME",
            "Expected an RFC3339 timestamp with an explicit offset.",
        )
    })
}
/// Sort RFC 3339 timestamps by UTC instant without truncating fractional seconds.
pub fn exact_time_key(s: &str) -> Result<(i64, bool, &str), Diagnostic> {
    let time = parse_time(s)?;
    let offset_len = if s.ends_with(['Z', 'z']) { 1 } else { 6 };
    let fraction = s[19..s.len() - offset_len]
        .trim_start_matches('.')
        .trim_end_matches('0');
    // The parser represents a leap second at the end of the previous Unix second.
    Ok((time.unix_timestamp(), &s[17..19] == "60", fraction))
}

pub fn normalize_request_time(s: &str) -> Result<String, Diagnostic> {
    let separator = s.as_bytes().get(10);
    if !matches!(separator, Some(b'T' | b't' | b' ')) {
        return Err(Diagnostic::error(
            "PACK_TIME",
            "Use T, t or a space between the date and time in an RFC 3339 timestamp with an explicit offset.",
        ));
    }
    let time = parse_time(s)?;
    if separator == Some(&b'T') && s.ends_with('Z') {
        return Ok(s.into());
    }
    let utc = time
        .checked_to_offset(time::UtcOffset::UTC)
        .and_then(|utc| {
            utc.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .ok_or_else(|| {
            Diagnostic::error("PACK_TIME", "Timestamp is outside the UTC RFC 3339 range.")
        })?;
    // An RFC 3339 offset changes the date, hour and minute. Keep the original seconds and
    // fractional digits, including any trailing zeros that the formatter would remove.
    let offset_len = if s.ends_with(['Z', 'z']) { 1 } else { 6 };
    Ok(format!("{}{}Z", &utc[..17], &s[17..s.len() - offset_len]))
}

pub fn validate_tenant(tenant: &str) -> Result<(), Diagnostic> {
    let cid = falcon_cid(tenant).is_some();
    let client = tenant
        .strip_prefix("api-client:")
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()));
    if !cid && !client {
        return Err(Diagnostic::error(
            "ENV_TENANT",
            "Supply a Falcon CID of 32 hexadecimal digits with an optional two-digit hexadecimal checksum suffix (-XX), or an api-client:<SHA-256> fingerprint.",
        ));
    }
    Ok(())
}

pub fn validate_identity(e: &EnvironmentId) -> Result<(), Diagnostic> {
    validate_tenant(&e.tenant)?;
    if e.view.trim().is_empty() || e.view.len() > 256 || e.view.chars().any(char::is_control) {
        return Err(Diagnostic::error(
            "ENV_VIEW",
            "Supply a nonempty searchable target without control characters.",
        ));
    }
    Ok(())
}

pub fn normalize_identity(mut identity: EnvironmentId) -> Result<EnvironmentId, Diagnostic> {
    validate_identity(&identity)?;
    if let Some(cid) = falcon_cid(&identity.tenant) {
        identity.tenant = cid.to_ascii_lowercase();
    }
    Ok(identity)
}

// Typed legacy records validate structure; original JSON is stored to preserve absent/null values.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LegacySource {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub inventory_status: String,
    pub provenance_ids: Vec<String>,
    #[serde(default)]
    pub selectors: Option<Selectors>,
    #[serde(default)]
    pub relationship: Option<Relationship>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub evidence: Option<SourceEvidence>,
    #[serde(default)]
    pub parser_contract: Option<ParserContract>,
    #[serde(default)]
    pub retained_context: Option<RetainedContext>,
}
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Selectors {
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default, rename = "type")]
    pub type_: Option<String>,
    #[serde(default)]
    pub event_family: Option<String>,
    #[serde(default)]
    pub sourcetype: Option<String>,
}
#[derive(Debug, PartialEq, Eq)]
pub struct SelectorIssue {
    pub property: &'static str,
    pub message: &'static str,
    pub invalid: bool,
}

/// Scoped source identity survives an import ID remap. All restrictions are literal.
pub fn selector_identity(source: &LegacySource) -> String {
    let unscoped = source
        .selectors
        .as_ref()
        .is_none_or(|s| s.repo.is_none() && s.type_.is_none());
    sha256_hex(
        &serde_json::to_vec(&(
            unscoped.then_some(&source.id),
            source.kind == "view",
            &source.selectors,
        ))
        .expect("selector identity is serializable"),
    )
}

pub fn selector_issues(source: &LegacySource) -> Vec<SelectorIssue> {
    let Some(s) = &source.selectors else {
        return vec![];
    };
    selector_value_issues(s)
}

pub fn selector_value_issues(s: &Selectors) -> Vec<SelectorIssue> {
    let mut issues = Vec::new();
    for (property, value) in [
        ("repo", &s.repo),
        ("type", &s.type_),
        ("event_family", &s.event_family),
        ("sourcetype", &s.sourcetype),
    ] {
        let Some(value) = value else { continue };
        let literal = value.trim();
        let invalid = literal.is_empty() || value.chars().any(char::is_control);
        let message = if invalid {
            "Supply a nonblank selector without control characters or omit the dimension."
        } else if value.contains(',') {
            "This looks like a list. One selector matches one literal value."
        } else if ["none", "null", "n/a", "tbd", "todo", "fixme", "*"]
            .iter()
            .any(|word| literal.eq_ignore_ascii_case(word))
            || literal.starts_with('<') && literal.ends_with('>')
            || literal.starts_with("{{") && literal.ends_with("}}")
            || literal.starts_with("${") && literal.ends_with('}')
        {
            "This looks like a placeholder. Verify the literal selector."
        } else {
            continue;
        };
        issues.push(SelectorIssue {
            property,
            message,
            invalid,
        });
    }
    issues
}

pub fn distinct_sourcetype(selectors: &Selectors) -> Option<&str> {
    selectors
        .sourcetype
        .as_deref()
        .filter(|sourcetype| selectors.type_.as_deref() != Some(*sourcetype))
}

pub fn effective_restrictions(selectors: &Selectors) -> (Option<&str>, Option<&str>) {
    (
        selectors.event_family.as_deref(),
        distinct_sourcetype(selectors),
    )
}

pub fn discovery_compatible_restrictions(selectors: &Selectors) -> bool {
    effective_restrictions(selectors) == (None, None)
}

pub fn compatible_selector_restrictions(retained: &Selectors, incoming: &Selectors) -> bool {
    effective_restrictions(retained) == effective_restrictions(incoming)
}

pub(crate) fn plain_event_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Relationship {
    #[serde(default)]
    pub parent_repo_id: Option<String>,
    #[serde(default)]
    pub datasets: Vec<String>,
    #[serde(default)]
    pub record_kinds: Vec<RecordKind>,
    #[serde(default)]
    pub parsers: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RecordKind {
    pub field: String,
    pub values: Vec<String>,
    pub truncated: bool,
    /// The values are listed for the checks. They do not tell kinds of records apart.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub values_only: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SourceEvidence {
    #[serde(default)]
    pub declared: Option<bool>,
    #[serde(default)]
    pub observed: Option<bool>,
    #[serde(default)]
    pub observation_window: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_fields: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_depth: Option<String>,
    /// The time of the newest event in the observation window, from the census of the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ParserContract {
    pub source: String,
    pub parser: String,
    pub retrieved_at: String,
    #[serde(default)]
    pub source_hash: Option<String>,
    pub declared_fields: Vec<String>,
    pub fields_to_tag: Vec<String>,
    #[serde(default)]
    pub array_fields: Vec<String>,
    #[serde(default)]
    pub details: Option<Value>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RetainedContext {
    pub text: String,
    pub evidence_retrieved_at: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LegacyField {
    pub id: String,
    pub source_id: String,
    pub path: String,
    pub data_type: String,
    pub evidence_kind: String,
    pub provenance_ids: Vec<String>,
    #[serde(default)]
    pub schema_variant: Option<String>,
    #[serde(default)]
    pub is_tag: Option<bool>,
    #[serde(default)]
    pub is_array: Option<bool>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub observation_window: Option<String>,
    #[serde(default)]
    pub coverage: Option<Coverage>,
    #[serde(default)]
    pub retained_context: Option<RetainedContext>,
    #[serde(default)]
    pub refresh_status: Option<String>,
    /// Structural hints of sampled values, sorted, at most eight. Absent when none were seen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(test, schemars(schema_with = "crate::value_shapes::schema"))]
    pub value_shapes: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    #[serde(default)]
    pub declared: Option<bool>,
    #[serde(default)]
    pub observed: Option<bool>,
    #[serde(default)]
    pub population: Option<String>,
    #[serde(default)]
    pub rate: Option<f64>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LegacyValue {
    pub id: String,
    pub field_id: String,
    pub value_kind: String,
    pub vocabulary: String,
    pub evidence_kind: String,
    pub provenance_ids: Vec<String>,
    #[serde(default)]
    pub value: Value,
    #[serde(default)]
    pub sanitized: Option<bool>,
    #[serde(default)]
    pub meaning: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LegacyProvenance {
    pub id: String,
    pub source_type: String,
    pub canonical_source: String,
    pub retrieved_at: String,
    pub redaction_status: String,
    pub coverage_status: String,
    #[serde(default)]
    pub source_version: Option<String>,
    #[serde(default)]
    pub source_hash: Option<String>,
    /// Fingerprints and last four digits of the event owners seen by a discovery run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub event_owners: Vec<String>,
    #[serde(default)]
    pub observation_window: Option<String>,
    #[serde(default)]
    pub sampling: Option<Sampling>,
    #[serde(default)]
    pub notes: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Sampling {
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub budget: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LegacyAnnotation {
    pub source_id: String,
    pub reviewed_at: String,
    pub notes: String,
}

pub fn source(v: &Value) -> Result<LegacySource, Diagnostic> {
    typed(v, "source")
}
pub fn field(v: &Value) -> Result<LegacyField, Diagnostic> {
    typed(v, "field")
}

#[derive(PartialEq, Eq)]
pub(crate) enum Observation {
    Qualified,
    Stale,
    Missing,
}

pub(crate) fn observation(pack: &Pack, ids: &[String]) -> Observation {
    let mut stale = false;
    for evidence in &pack.data.provenance {
        if !evidence["id"]
            .as_str()
            .is_some_and(|id| ids.iter().any(|candidate| candidate == id))
            || !matches!(
                evidence["source_type"].as_str(),
                Some("ngsiem-api" | "mcp-observation" | "console-export")
            )
        {
            continue;
        }
        match evidence["coverage_status"].as_str() {
            Some("complete" | "observed-only" | "reconciled") => return Observation::Qualified,
            Some("stale") => stale = true,
            _ => {}
        }
    }
    if stale {
        Observation::Stale
    } else {
        Observation::Missing
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FieldMeasurement {
    pub start: time::OffsetDateTime,
    pub end: time::OffsetDateTime,
    pub retrieved_at: time::OffsetDateTime,
    pub observed: bool,
    pub rate: Option<f64>,
}

impl FieldMeasurement {
    pub(crate) fn key(
        self,
    ) -> (
        time::OffsetDateTime,
        time::OffsetDateTime,
        time::OffsetDateTime,
    ) {
        (self.end, self.start, self.retrieved_at)
    }
}

fn deployment_provenance(value: &Value) -> bool {
    matches!(
        value["source_type"].as_str(),
        Some("ngsiem-api" | "mcp-observation" | "console-export")
    )
}

/// A proof that can show what a deployment held, however it was acquired.
pub(crate) fn qualified_deployment(value: &Value) -> bool {
    deployment_provenance(value)
        && matches!(
            value["coverage_status"].as_str(),
            Some("complete" | "observed-only" | "reconciled")
        )
}

pub(crate) fn deployment_with(value: &Value, coverage_status: &str) -> bool {
    deployment_provenance(value) && value["coverage_status"] == coverage_status
}

fn linked_stale_in<'a>(provenance: impl IntoIterator<Item = &'a Value>, ids: &[String]) -> bool {
    provenance.into_iter().any(|value| {
        deployment_provenance(value)
            && value["coverage_status"] == "stale"
            && ids.iter().any(|id| value["id"] == *id)
    })
}

pub fn linked_stale(pack: &Pack, ids: &[String]) -> bool {
    linked_stale_in(&pack.data.provenance, ids)
}

pub(crate) type MeasurementKey = (
    time::OffsetDateTime,
    time::OffsetDateTime,
    time::OffsetDateTime,
);
/// The date of a measurement, and whether an event had the field.
type Sighting = (MeasurementKey, Option<bool>);

fn measurement_key_in<'a>(
    provenance: impl IntoIterator<Item = &'a Value>,
    created: time::OffsetDateTime,
    provenance_ids: &[String],
    window: &str,
) -> Option<MeasurementKey> {
    let (start, end) = window.split_once('/')?;
    let start = parse_time(start).ok()?;
    let end = parse_time(end).ok()?;
    if start >= end {
        return None;
    }
    let retrieved = provenance
        .into_iter()
        .filter(|value| {
            deployment_provenance(value)
                && provenance_ids.iter().any(|id| value["id"] == *id)
                && matches!(
                    value["coverage_status"].as_str(),
                    Some("complete" | "observed-only" | "reconciled")
                )
                && value["observation_window"].as_str() == Some(window)
        })
        .filter_map(|value| parse_time(value["retrieved_at"].as_str()?).ok())
        .filter(|retrieved| end <= *retrieved && *retrieved <= created)
        .max()?;
    Some((end, start, retrieved))
}

fn measurement_key(
    pack: &Pack,
    created: time::OffsetDateTime,
    provenance_ids: &[String],
    window: &str,
) -> Option<MeasurementKey> {
    measurement_key_in(&pack.data.provenance, created, provenance_ids, window)
}

fn source_stale_in(provenance: &[Value], source: &LegacySource) -> bool {
    source.inventory_status == "stale" || linked_stale_in(provenance, &source.provenance_ids)
}

pub fn source_stale(pack: &Pack, source: &LegacySource) -> bool {
    source_stale_in(&pack.data.provenance, source)
}

fn source_qualified_measurement_in(
    provenance: &[Value],
    source: &LegacySource,
    created: time::OffsetDateTime,
) -> Option<MeasurementKey> {
    if !source_stale_in(provenance, source)
        && matches!(
            source.inventory_status.as_str(),
            "observed-only" | "reconciled"
        )
    {
        let evidence = source.evidence.as_ref()?;
        evidence.observed?;
        measurement_key_in(
            provenance,
            created,
            &source.provenance_ids,
            evidence.observation_window.as_deref()?,
        )
    } else {
        None
    }
}

fn source_requires_boundary_in(
    provenance: &[Value],
    source: &LegacySource,
    created: time::OffsetDateTime,
) -> bool {
    source_stale_in(provenance, source)
        || (source.evidence.as_ref().and_then(|e| e.observed) == Some(false)
            && source_qualified_measurement_in(provenance, source, created).is_none())
}

/// True when replacing this source requires a qualified positive measurement starting strictly
/// after its retained evidence boundary (stale status/provenance or undated negative observation).
pub fn source_requires_boundary(pack: &Pack, source: &LegacySource) -> bool {
    let Ok(created) = parse_time(&pack.created_at) else {
        return false;
    };
    source_requires_boundary_in(&pack.data.provenance, source, created)
}

const SOURCE_BOUNDARY_PREFIX: &str = "prov:source-boundary:";
const SOURCE_BOUNDARY_CANONICAL: &str =
    "CQLmatic retained source evidence boundary; not a deployment observation";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceBoundaryNote {
    source_id: String,
    boundary_at: String,
    evidence_digest: String,
}

fn is_source_boundary_record(record: &Value) -> bool {
    id(record).starts_with(SOURCE_BOUNDARY_PREFIX)
        && record["source_type"].as_str() == Some("manual-curation")
        && record["canonical_source"].as_str() == Some(SOURCE_BOUNDARY_CANONICAL)
        && record["coverage_status"].as_str() == Some("declared-only")
}

fn source_boundary_id(source_id: &str) -> String {
    format!(
        "{SOURCE_BOUNDARY_PREFIX}{}",
        &sha256_hex(source_id.as_bytes())[..16]
    )
}

fn source_evidence_digest(provenance: &[Value], record: &Value) -> String {
    let mut proofs = Vec::new();
    for pid in record["provenance_ids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if let Some(proof) = provenance.iter().find(|p| id(p) == pid) {
            let mut normalized = proof.clone();
            if let Some(obj) = normalized.as_object_mut() {
                obj.remove("id");
            }
            proofs.push(normalized);
        }
    }
    let payload = serde_json::json!({
        "inventory_status": record.get("inventory_status"),
        "evidence": record.get("evidence"),
        "provenance": proofs,
    });
    let bytes = serde_json::to_vec(&payload).expect("validated JSON is serializable");
    sha256_hex(&bytes)
}

fn source_boundary_record(
    source_id: &str,
    boundary_at: &str,
    evidence_digest: &str,
) -> Result<Value, Diagnostic> {
    let notes = serde_json::to_string(&SourceBoundaryNote {
        source_id: source_id.to_owned(),
        boundary_at: boundary_at.to_owned(),
        evidence_digest: evidence_digest.to_owned(),
    })
    .map_err(|_| invalid("Cannot serialize source evidence boundary metadata."))?;
    Ok(serde_json::json!({
        "id": source_boundary_id(source_id),
        "source_type": "manual-curation",
        "canonical_source": SOURCE_BOUNDARY_CANONICAL,
        "retrieved_at": boundary_at,
        "redaction_status": "none",
        "coverage_status": "declared-only",
        "source_hash": evidence_digest,
        "notes": notes,
    }))
}

fn source_evidence_boundary_at(
    pack: &Pack,
    record: &Value,
    pack_clock: time::OffsetDateTime,
) -> Result<(time::OffsetDateTime, String), Diagnostic> {
    let source_id = id(record);
    let expected_id = source_boundary_id(source_id);
    let expected_digest = source_evidence_digest(&pack.data.provenance, record);
    if let Some(proof) = pack
        .data
        .provenance
        .iter()
        .find(|p| id(p) == expected_id && is_source_boundary_record(p))
        && proof["source_hash"].as_str() == Some(expected_digest.as_str())
        && let Some(notes) = proof["notes"].as_str()
        && let Ok(note) = serde_json::from_str::<SourceBoundaryNote>(notes)
        && note.source_id == source_id
        && note.evidence_digest == expected_digest
        && proof["retrieved_at"].as_str() == Some(note.boundary_at.as_str())
        && let Ok(ts) = parse_time(&note.boundary_at)
    {
        return Ok((ts, note.boundary_at));
    }
    Ok((pack_clock, pack.created_at.clone()))
}

/// Verified per-source evidence boundary for a stale or undated-negative source, falling back
/// conservatively to the pack creation timestamp (never inferred from free text).
pub fn source_evidence_boundary(
    pack: &Pack,
    source: &LegacySource,
) -> Result<(time::OffsetDateTime, String), Diagnostic> {
    let pack_clock = parse_time(&pack.created_at)?;
    let Some(record) = pack.data.sources.iter().find(|v| id(v) == source.id) else {
        return Ok((pack_clock, pack.created_at.clone()));
    };
    source_evidence_boundary_at(pack, record, pack_clock)
}

/// Earliest whole-second RFC 3339 UTC timestamp strictly after `boundary`.
pub fn earliest_follow_up_start(boundary: time::OffsetDateTime) -> Result<String, Diagnostic> {
    let next = boundary
        .checked_to_offset(time::UtcOffset::UTC)
        .and_then(|utc| utc.replace_nanosecond(0).ok())
        .and_then(|whole| whole.checked_add(time::Duration::seconds(1)))
        .ok_or_else(|| invalid("Cannot represent the follow-up window start time."))?;
    next.format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| invalid("Cannot format the follow-up window start time."))
}

/// Feasible follow-up discovery window `(start, end)` wholly after `boundary` and ending at
/// `end_cap` (clamped to at most 7 days). Returns `None` when `end_cap` is not strictly after the
/// earliest feasible start.
pub fn follow_up_window(
    boundary: time::OffsetDateTime,
    end_cap: time::OffsetDateTime,
) -> Result<Option<(String, String)>, Diagnostic> {
    let earliest_str = earliest_follow_up_start(boundary)?;
    let earliest = parse_time(&earliest_str)?;
    let end_utc = end_cap
        .checked_to_offset(time::UtcOffset::UTC)
        .ok_or_else(|| invalid("Cannot represent the follow-up window end time."))?;
    if end_utc <= earliest {
        return Ok(None);
    }
    let seven_days = time::Duration::days(7);
    let start = match end_utc.checked_sub(seven_days) {
        Some(window_start) if window_start > earliest => window_start,
        _ => earliest,
    };
    let start_str = start
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| invalid("Cannot format the follow-up window start time."))?;
    let end_str = end_utc
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| invalid("Cannot format the follow-up window end time."))?;
    Ok(Some((start_str, end_str)))
}

fn sync_source_boundaries(
    data: &mut PackData,
    new_clock: time::OffsetDateTime,
    preserved_boundaries: &BTreeMap<String, (time::OffsetDateTime, String)>,
) -> Result<(), Diagnostic> {
    let mut desired = BTreeMap::new();
    for record in &data.sources {
        let parsed = source(record)?;
        if !source_requires_boundary_in(&data.provenance, &parsed, new_clock) {
            continue;
        }
        let Some((boundary_ts, boundary_str)) = preserved_boundaries.get(&parsed.id) else {
            continue;
        };
        if *boundary_ts == new_clock {
            continue;
        }
        let digest = source_evidence_digest(&data.provenance, record);
        let entry = source_boundary_record(&parsed.id, boundary_str, &digest)?;
        let bid = id(&entry).to_owned();
        if data
            .provenance
            .iter()
            .any(|prior| id(prior) == bid && !is_source_boundary_record(prior))
        {
            return Err(invalid("Conflicting source evidence boundary metadata."));
        }
        desired.insert(bid, entry);
    }
    data.provenance.retain(|record| {
        if !is_source_boundary_record(record) {
            return true;
        }
        match desired.get(id(record)) {
            Some(expected) if expected == record => {
                desired.remove(id(record));
                true
            }
            _ => false,
        }
    });
    data.provenance.extend(desired.into_values());
    Ok(())
}

/// The proofs that discovery wrote and that nothing uses any more: no record names them, and they
/// are not the latest field listing of their source or the count of its run, which a check reads by
/// their IDs.
fn unused_discovery_proofs(data: &PackData) -> BTreeSet<String> {
    let named: BTreeSet<_> = [&data.sources, &data.fields, &data.values]
        .into_iter()
        .flatten()
        .flat_map(|record| record["provenance_ids"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .collect();
    let mut unused = BTreeSet::new();
    let mut listings = BTreeMap::new();
    for proof in &data.provenance {
        let proof_id = id(proof);
        if named.contains(proof_id)
            || !matches!(
                (discovery_proof_class(proof), proof["source_type"].as_str()),
                (Some("prov:mcp"), Some("mcp-observation"))
                    | (Some("prov:api"), Some("ngsiem-api"))
            )
        {
            continue;
        }
        unused.insert(proof_id.to_owned());
        if let [_, _, _, source, kind @ ("fieldset" | "kind-fieldset"), _] =
            proof_id.split(':').collect::<Vec<_>>()[..]
        {
            let (coverage, origin) = (&proof["coverage_status"], &proof["source_type"]);
            let listing = (source, kind, coverage.as_str(), origin.as_str());
            let latest = (crate::app::provenance_time_key(proof), proof_id);
            let kept = listings.entry(listing).or_insert(latest);
            *kept = latest.max(*kept);
        }
    }
    for (_, latest) in listings.into_values() {
        unused.remove(latest);
    }
    for read in crate::discovery::Listings::of(&data.provenance).all_proofs() {
        unused.remove(read);
    }
    unused
}

fn drop_unused_discovery_proofs(data: &mut PackData) {
    let unused = unused_discovery_proofs(data);
    data.provenance.retain(|proof| !unused.contains(id(proof)));
}

#[expect(
    clippy::too_many_arguments,
    reason = "Formatting a structured source-boundary notice needs retained source context and incoming window."
)]
fn source_not_applied_notice(
    source_id: &str,
    stale: bool,
    retained_observed: Option<bool>,
    boundary_str: &str,
    boundary_ts: time::OffsetDateTime,
    incoming_end: time::OffsetDateTime,
    windows: (Option<&str>, &str),
    quiet_followup: bool,
) -> Result<Diagnostic, Diagnostic> {
    let status_label = if retained_observed == Some(false) && !stale {
        "retained undated negative"
    } else if stale && retained_observed == Some(true) {
        "retained stale-linked positive"
    } else {
        "retained stale or negative"
    };
    let (held_window, run_window) = windows;
    let held_window = held_window.unwrap_or("undated");
    let context = format!("Map window: {held_window}. Run window: {run_window}.");
    let earliest = earliest_follow_up_start(boundary_ts)?;
    let recovery = match follow_up_window(boundary_ts, incoming_end)? {
        Some((start, end)) if !quiet_followup && start == earliest => format!(
            "Run a follow-up discovery over {start}/{end} (wholly after {boundary_str}; fresh positive events there are required to clear retained stale or negative status)."
        ),
        Some((start, end)) if !quiet_followup => format!(
            "Run a follow-up discovery over {start}/{end} (earliest feasible start {earliest}, wholly after {boundary_str}; fresh positive events there are required to clear retained stale or negative status)."
        ),
        _ => format!(
            "Run a follow-up discovery starting at or after {earliest} (wholly after {boundary_str}; fresh positive events there are required to clear retained stale or negative status)."
        ),
    };
    let message = if quiet_followup {
        format!(
            "Quiet follow-up measurement for source {source_id} recorded zero events and left {status_label} status unresolved. {context} {recovery}"
        )
    } else {
        format!(
            "Measurement for source {source_id} did not start strictly after the {status_label} evidence boundary {boundary_str}. The map kept its source evidence. {context} {recovery}"
        )
    };
    Ok(Diagnostic::warning(
        "SOURCE_MEASUREMENT_NOT_APPLIED",
        message,
    ))
}

pub fn source_measurement(
    pack: &Pack,
    source: &LegacySource,
) -> Option<(
    time::OffsetDateTime,
    time::OffsetDateTime,
    time::OffsetDateTime,
)> {
    source_measurement_at(pack, source, parse_time(&pack.created_at).ok()?)
}

fn source_measurement_at(
    pack: &Pack,
    source: &LegacySource,
    created: time::OffsetDateTime,
) -> Option<MeasurementKey> {
    let evidence = source.evidence.as_ref()?;
    evidence.observed?;
    measurement_key(
        pack,
        created,
        &source.provenance_ids,
        evidence.observation_window.as_deref()?,
    )
}

pub(crate) fn field_measurement(pack: &Pack, field: &LegacyField) -> Option<FieldMeasurement> {
    let mut sources = pack.data.sources.iter();
    let source = sources.find(|value| value["id"] == field.source_id);
    let created = parse_time(&pack.created_at).ok()?;
    field_measurement_in(source, &pack.data.provenance, field, created)
}

fn field_measurement_in<'a>(
    source: Option<&Value>,
    provenance: impl IntoIterator<Item = &'a Value> + Clone,
    field: &LegacyField,
    created: time::OffsetDateTime,
) -> Option<FieldMeasurement> {
    if field.evidence_kind != "observed"
        || field.refresh_status.is_some()
        || linked_stale_in(provenance.clone(), &field.provenance_ids)
        || field.is_tag.is_none()
        || field.path.starts_with('#') && field.is_tag == Some(false)
    {
        return None;
    }
    let observed = field.coverage.as_ref()?.observed?;
    let selectors: Selectors = typed(source?.get("selectors")?, "source").ok()?;
    if !selectors
        .repo
        .as_ref()
        .is_some_and(|value| required_text(value))
        && !selectors
            .type_
            .as_ref()
            .is_some_and(|value| required_text(value))
    {
        return None;
    }
    let (end, start, retrieved_at) = measurement_key_in(
        provenance,
        created,
        &field.provenance_ids,
        field.observation_window.as_deref()?,
    )?;
    Some(FieldMeasurement {
        start,
        end,
        retrieved_at,
        observed,
        rate: field.coverage.as_ref().and_then(|coverage| coverage.rate),
    })
}

/// A pack with its sources and proofs by ID. A loop over the fields of a large map would otherwise
/// search all of them again for each field.
pub(crate) struct PackIndex<'a> {
    pack: &'a Pack,
    sources: BTreeMap<&'a str, usize>,
    proofs: BTreeMap<&'a str, usize>,
    field_dates: BTreeMap<&'a str, (time::OffsetDateTime, &'a str)>,
}

impl<'a> PackIndex<'a> {
    pub(crate) fn new(pack: &'a Pack) -> Self {
        let mut field_dates = BTreeMap::new();
        for proof in pack
            .data
            .provenance
            .iter()
            .filter(|p| is_field_boundary_record(p))
        {
            if let (Some(date), Some(members)) =
                (proof["retrieved_at"].as_str(), proof["notes"].as_str())
                && let Ok(at) = parse_time(date)
            {
                for member in members.split(',') {
                    let retained = field_dates.entry(member).or_insert((at, date));
                    *retained = (*retained).max((at, date));
                }
            }
        }
        Self {
            pack,
            sources: record_indices(&pack.data.sources),
            proofs: record_indices(&pack.data.provenance),
            field_dates,
        }
    }

    fn proof(&self, id: &str) -> Option<&'a Value> {
        let index = self.proofs.get(id)?;
        Some(&self.pack.data.provenance[*index])
    }

    /// The proofs that a record names.
    pub(crate) fn linked(&self, ids: &[String]) -> impl Iterator<Item = &'a Value> + Clone {
        ids.iter().filter_map(|id| self.proof(id))
    }

    pub(crate) fn linked_stale(&self, ids: &[String]) -> bool {
        linked_stale_in(self.linked(ids), ids)
    }

    pub(crate) fn field_measurement(
        &self,
        field: &LegacyField,
        created: time::OffsetDateTime,
    ) -> Option<FieldMeasurement> {
        let source = self.sources.get(field.source_id.as_str());
        let source = source.map(|&index| &self.pack.data.sources[index]);
        field_measurement_in(source, self.linked(&field.provenance_ids), field, created)
    }

    pub(crate) fn field_statement_date(
        &self,
        field: &LegacyField,
        clock: time::OffsetDateTime,
        measured: bool,
    ) -> Option<(time::OffsetDateTime, &'a str)> {
        (!measured && field_negative(field, self.linked_stale(&field.provenance_ids))).then(|| {
            self.field_dates
                .get(field_boundary_member(&field.id).as_str())
                .copied()
                .unwrap_or((clock, &self.pack.created_at))
        })
    }
}

const FIELD_BOUNDARY_PREFIX: &str = "prov:field-boundary:";
const FIELD_BOUNDARY_PROVENANCE: &str =
    "CQLmatic retained field evidence boundary; not a deployment observation";

fn field_boundary_member(field_id: &str) -> String {
    sha256_hex(field_id.as_bytes())[..20].to_owned()
}

fn is_field_boundary_record(proof: &Value) -> bool {
    id(proof).starts_with(FIELD_BOUNDARY_PREFIX)
        && proof["source_type"] == "manual-curation"
        && proof["canonical_source"] == FIELD_BOUNDARY_PROVENANCE
        && proof["coverage_status"] == "declared-only"
}

fn field_negative(field: &LegacyField, stale_proof: bool) -> bool {
    field.refresh_status.is_some()
        || stale_proof
        || field.coverage.as_ref().and_then(|c| c.observed) == Some(false)
}

fn sync_field_boundaries<'a>(
    data: &mut PackData,
    old: &PackIndex<'_>,
    incoming: &PackIndex<'_>,
    added: impl IntoIterator<Item = (&'a str, &'a Value)>,
    created_at: &str,
) -> Result<(), Diagnostic> {
    let clock = parse_time(created_at)?;
    let old_clock = parse_time(&old.pack.created_at)?;
    let incoming_clock = parse_time(&incoming.pack.created_at)?;
    let old_fields = record_indices(&old.pack.data.fields);
    let added: BTreeMap<_, _> = added.into_iter().collect();
    let proofs = record_indices(&data.provenance);
    let sources = record_indices(&data.sources);
    let mut members_by_date = BTreeMap::<_, (_, Vec<_>)>::new();
    for record in &data.fields {
        let current = field(record)?;
        let linked = || {
            current.provenance_ids.iter().filter_map(|id| {
                proofs
                    .get(id.as_str())
                    .map(|&index| &data.provenance[index])
            })
        };
        let stale = linked_stale_in(linked(), &current.provenance_ids);
        if !field_negative(&current, stale)
            || field_measurement_in(
                sources
                    .get(current.source_id.as_str())
                    .map(|&index| &data.sources[index]),
                linked(),
                &current,
                clock,
            )
            .is_some()
        {
            continue;
        }
        let prior = old_fields
            .get(id(record))
            .map(|&index| &old.pack.data.fields[index]);
        let statement = if let Some(prior) = prior
            && record["observation_window"] == prior["observation_window"]
            && record["provenance_ids"]
                .as_array()
                .unwrap()
                .starts_with(prior["provenance_ids"].as_array().unwrap())
            && record["coverage"]["observed"] == prior["coverage"]["observed"]
        {
            let previous = field(prior)?;
            old.field_statement_date(
                &previous,
                old_clock,
                old.field_measurement(&previous, old_clock).is_some(),
            )
        } else if let Some(original) = added.get(id(record)) {
            let original = field(original)?;
            incoming
                .field_statement_date(
                    &original,
                    incoming_clock,
                    incoming
                        .field_measurement(&original, incoming_clock)
                        .is_some(),
                )
                .or(Some((incoming_clock, &incoming.pack.created_at)))
        } else {
            None
        };
        let (at, date) = statement.unwrap_or((clock, created_at));
        members_by_date
            .entry(at)
            .or_insert_with(|| (date, Vec::new()))
            .1
            .push(field_boundary_member(&current.id));
    }
    let mut boundaries = Vec::with_capacity(members_by_date.len());
    for (at, (date, mut members)) in members_by_date {
        let proof_id = format!("{FIELD_BOUNDARY_PREFIX}{}", at.unix_timestamp_nanos());
        if let Some(&index) = proofs.get(proof_id.as_str())
            && !is_field_boundary_record(&data.provenance[index])
        {
            return Err(invalid("Conflicting field evidence boundary metadata."));
        }
        members.sort_unstable();
        boundaries.push(serde_json::json!({
            "id": proof_id,
            "source_type": "manual-curation",
            "canonical_source": FIELD_BOUNDARY_PROVENANCE,
            "retrieved_at": date,
            "redaction_status": "none",
            "coverage_status": "declared-only",
            "notes": members.join(","),
        }));
    }
    let named: BTreeSet<_> = [&data.sources, &data.fields, &data.values]
        .into_iter()
        .flatten()
        .flat_map(|record| record["provenance_ids"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .collect();
    // These are pack metadata. A caller's explicit proof links still have to resolve.
    boundaries.retain(|proof| !named.contains(id(proof)));
    data.provenance
        .retain(|proof| !is_field_boundary_record(proof) || named.contains(id(proof)));
    data.provenance.extend(boundaries);
    Ok(())
}

fn compatible_field_decisions(left: &LegacyField, right: &LegacyField) -> bool {
    let decision = |field: &LegacyField| {
        if field.refresh_status.is_some() {
            Some(false)
        } else {
            field
                .coverage
                .as_ref()
                .and_then(|coverage| coverage.observed)
        }
    };
    let rates = left
        .coverage
        .as_ref()
        .and_then(|coverage| coverage.rate)
        .zip(right.coverage.as_ref().and_then(|coverage| coverage.rate));
    decision(left)
        .zip(decision(right))
        .is_none_or(|(a, b)| a == b)
        && rates.is_none_or(|(a, b)| a == b)
}

fn typed<T: serde::de::DeserializeOwned>(v: &Value, kind: &str) -> Result<T, Diagnostic> {
    T::deserialize(v)
        .map_err(|e| Diagnostic::error("PACK_RECORD", format!("Invalid {kind} structure: {e}")))
}
fn invalid(s: &str) -> Diagnostic {
    Diagnostic::error("PACK_INTEGRITY", s)
}
fn id(v: &Value) -> &str {
    v.get("id").and_then(Value::as_str).unwrap_or("")
}
fn valid_entity_id(s: &str, prefix: &str) -> bool {
    s.starts_with(prefix) && s.len() > prefix.len() && s.chars().all(|c| !c.is_control())
}
/// Why no map can hold a field of this name, written with its `#` for a tag.
pub(crate) fn field_name_problem(name: &str) -> Option<&'static str> {
    let path = name.strip_prefix('#').unwrap_or(name);
    if path.trim().is_empty() {
        Some("no visible text")
    } else if path.chars().any(char::is_control) {
        Some("control character")
    } else {
        None
    }
}
fn required_text(s: &str) -> bool {
    !s.trim().is_empty() && !s.contains('\0')
}
fn provenance_ids(ids: &[String], all: &HashSet<String>) -> Result<(), Diagnostic> {
    if ids.is_empty() || ids.iter().any(|i| !all.contains(i)) {
        Err(invalid("Missing or dangling provenance reference."))
    } else {
        Ok(())
    }
}
fn date_prefix(s: &str) -> bool {
    s.get(..10).is_some_and(|s| {
        time::Date::parse(s, time::macros::format_description!("[year]-[month]-[day]")).is_ok()
    })
}

/// The records of a map that its fields, values and annotations refer to.
struct References {
    provenance: HashSet<String>,
    sources: HashSet<String>,
}

impl PackData {
    pub fn validate(&self) -> Result<(), Diagnostic> {
        self.check_size(self.fields.len())?;
        let mut all = HashSet::with_capacity(self.fields.len());
        for records in [&self.sources, &self.fields, &self.values, &self.provenance] {
            for v in records {
                if !required_text(id(v)) || !all.insert(id(v)) {
                    return Err(invalid("Empty or duplicate record ID."));
                }
            }
        }
        let references = self.check_references()?;
        let mut fids = HashSet::new();
        let mut paths = HashSet::with_capacity(self.fields.len());
        for v in &self.fields {
            let f = field(v)?;
            references.check_field(&f)?;
            if !paths.insert((f.source_id, f.path, f.is_tag.unwrap_or(false))) {
                return Err(invalid("Duplicate field path/namespace within a source."));
            }
            if !self.values.is_empty() {
                fids.insert(f.id);
            }
        }
        self.check_values(&references, |id| fids.contains(id))
    }

    fn check_size(&self, fields: usize) -> Result<(), Diagnostic> {
        if self.sources.len()
            + fields
            + self.values.len()
            + self.provenance.len()
            + self.annotations.len()
            > record_limit()
        {
            return Err(Diagnostic::error(
                "PACK_SIZE",
                "A map holds at most 200,000 records.",
            ));
        }
        Ok(())
    }

    fn check_references(&self) -> Result<References, Diagnostic> {
        let mut pids = HashSet::new();
        for v in &self.provenance {
            let p: LegacyProvenance = typed(v, "provenance")?;
            if !valid_entity_id(&p.id, "prov:")
                || !p
                    .event_owners
                    .iter()
                    .all(|owner| crate::discovery::valid_owner(owner))
                || !date_prefix(&p.retrieved_at)
                || !required_text(&p.canonical_source)
                || !matches!(
                    p.source_type.as_str(),
                    "official-docs"
                        | "mcp-observation"
                        | "console-export"
                        | "ngsiem-api"
                        | "manual-curation"
                )
                || !matches!(
                    p.redaction_status.as_str(),
                    "none" | "sanitized" | "redacted"
                )
                || !matches!(
                    p.coverage_status.as_str(),
                    "complete"
                        | "partial"
                        | "declared-only"
                        | "observed-only"
                        | "reconciled"
                        | "stale"
                        | "unavailable"
                        | "incomplete"
                        | "error"
                )
            {
                return Err(invalid(
                    "Invalid provenance identity, date, type or coverage.",
                ));
            }
            pids.insert(p.id);
        }
        let mut sids = HashSet::new();
        let mut selectors = BTreeSet::new();
        for v in &self.sources {
            let s = source(v)?;
            if !["env:repo:", "env:source:", "env:view:"]
                .iter()
                .any(|p| valid_entity_id(&s.id, p))
                || !matches!(s.kind.as_str(), "repo" | "source" | "view")
                || !required_text(&s.name)
                || !matches!(
                    s.inventory_status.as_str(),
                    "inventoried"
                        | "declared-only"
                        | "observed-only"
                        | "reconciled"
                        | "stale"
                        | "unavailable"
                        | "incomplete"
                        | "not-applicable"
                )
            {
                return Err(invalid(
                    "Invalid source identity, kind or inventory status.",
                ));
            }
            provenance_ids(&s.provenance_ids, &pids)?;
            if s.evidence.as_ref().is_some_and(|e| {
                e.discovery_depth
                    .as_deref()
                    .is_some_and(|depth| depth != "sources-only")
                    || e.discovery_depth.is_some() && e.measured_fields.is_some()
            }) {
                return Err(invalid(
                    "Sources-only depth cannot assert a measured field batch.",
                ));
            }
            if let Some(last) = s.evidence.as_ref().and_then(|e| e.last_event.as_deref()) {
                parse_time(last)?;
            }
            if let Some(evidence) = s.evidence.as_ref()
                && let Some(fields) = &evidence.measured_fields
            {
                let unique = fields.iter().collect::<BTreeSet<_>>();
                if fields.is_empty()
                    || fields.len() > MAX_MEASURED_FIELDS
                    || unique.len() != fields.len()
                    || fields
                        .iter()
                        .any(|field| !required_text(field) || field.chars().any(char::is_control))
                {
                    return Err(invalid(
                        "Measured field batches must contain 1..4000 unique field names.",
                    ));
                }
                let window = evidence
                    .observation_window
                    .as_deref()
                    .and_then(|window| window.split_once('/'));
                let valid_window = window.is_some_and(|(start, end)| {
                    matches!((parse_time(start), parse_time(end)), (Ok(start), Ok(end)) if start < end)
                });
                let measured = evidence.observed == Some(true)
                    && valid_window
                    && s.selectors.as_ref().is_some_and(|selectors| {
                        selectors.repo.as_ref().is_some_and(|v| required_text(v))
                            || selectors.type_.as_ref().is_some_and(|v| required_text(v))
                    })
                    && self.provenance.iter().any(|provenance| {
                        s.provenance_ids.iter().any(|pid| provenance["id"] == *pid)
                            && matches!(
                                provenance["source_type"].as_str(),
                                Some("ngsiem-api" | "mcp-observation" | "console-export")
                            )
                            && matches!(
                                provenance["coverage_status"].as_str(),
                                Some("complete" | "observed-only" | "reconciled")
                            )
                            && provenance["observation_window"].as_str()
                                == evidence.observation_window.as_deref()
                    });
                if !measured {
                    return Err(invalid(
                        "Measured field batches require scoped, dated source observation provenance.",
                    ));
                }
            }
            sids.insert(s.id.clone());
            if let Some(x) = &s.selectors
                && !selectors.insert((x.repo.clone(), x.type_.clone()))
            {
                if x.repo.is_none() && x.type_.is_none() {
                    return Err(invalid(
                        "Distinct unscoped sources cannot share an empty selector object. Use JSON null for sources without selectors or restrictions.",
                    ));
                }
                return Err(invalid("Duplicate source selectors."));
            }
            if let Some(c) = &s.parser_contract
                && (!date_prefix(&c.retrieved_at)
                    || !required_text(&c.parser)
                    || c.declared_fields.iter().any(|f| !required_text(f)))
            {
                return Err(invalid("Invalid parser contract."));
            }
        }
        for v in &self.sources {
            let s = source(v)?;
            if let Some(parent) = s.relationship.and_then(|r| r.parent_repo_id)
                && !sids.contains(&parent)
            {
                return Err(invalid("Dangling source parent."));
            }
        }
        Ok(References {
            provenance: pids,
            sources: sids,
        })
    }

    fn check_values(
        &self,
        references: &References,
        is_field: impl Fn(&str) -> bool,
    ) -> Result<(), Diagnostic> {
        for v in &self.values {
            let x: LegacyValue = typed(v, "value")?;
            if !valid_entity_id(&x.id, "env:value:")
                || !is_field(&x.field_id)
                || x.value.is_array()
                || x.value.is_object()
                || !matches!(
                    x.value_kind.as_str(),
                    "enum"
                        | "sample"
                        | "boolean"
                        | "numeric"
                        | "string"
                        | "missing"
                        | "null"
                        | "empty"
                )
                || !matches!(x.vocabulary.as_str(), "exhaustive" | "sampled" | "unknown")
                || !matches!(
                    x.evidence_kind.as_str(),
                    "declared" | "observed" | "documented"
                )
            {
                return Err(invalid("Invalid typed value sample or field reference."));
            }
            provenance_ids(&x.provenance_ids, &references.provenance)?;
        }
        let mut annotated = BTreeSet::new();
        for v in &self.annotations {
            let a: LegacyAnnotation = typed(v, "annotation")?;
            if !references.sources.contains(&a.source_id)
                || !annotated.insert(a.source_id)
                || !date_prefix(&a.reviewed_at)
                || !required_text(&a.notes)
            {
                return Err(invalid("Invalid or duplicate source annotation."));
            }
        }
        Ok(())
    }
}

impl References {
    fn check_field(&self, f: &LegacyField) -> Result<(), Diagnostic> {
        if !valid_entity_id(&f.id, "env:field:")
            || !self.sources.contains(&f.source_id)
            || !required_text(&f.path)
            || !matches!(
                f.data_type.as_str(),
                "string"
                    | "int"
                    | "long"
                    | "float"
                    | "boolean"
                    | "timestamp"
                    | "array"
                    | "object"
                    | "unknown"
            )
            || !matches!(
                f.evidence_kind.as_str(),
                "declared" | "observed" | "documented"
            )
        {
            return Err(invalid(
                "Invalid field identity, source, path, type or evidence.",
            ));
        }
        if f.refresh_status
            .as_ref()
            .is_some_and(|s| s != "not-reobserved")
        {
            return Err(invalid("Invalid historical-field marker."));
        }
        if !crate::value_shapes::valid(&f.value_shapes) {
            return Err(invalid(
                "Field value shapes must be distinct known tags in sorted order, at most eight.",
            ));
        }
        if let Some(c) = &f.coverage
            && c.rate
                .is_some_and(|n| !n.is_finite() || !(0.0..=1.0).contains(&n))
        {
            return Err(invalid(
                "Field population rate must lie between zero and one.",
            ));
        }
        provenance_ids(&f.provenance_ids, &self.provenance)
    }
}

/// Import compatible historical records without refreshing or weakening retained evidence.
pub fn import_history(old: &Pack, candidate: &Pack) -> Result<Pack, Diagnostic> {
    validate_import_pair(old, candidate)?;
    if old.content_digest == candidate.content_digest {
        return Ok(old.clone());
    }
    let mut data = old.data.clone();
    let mut selectors: BTreeSet<_> = old.data.sources.iter().filter_map(selector_key).collect();
    for (collection, retained, imported, key) in [
        ("sources", &mut data.sources, &candidate.data.sources, "id"),
        ("fields", &mut data.fields, &candidate.data.fields, "id"),
        ("values", &mut data.values, &candidate.data.values, "id"),
        (
            "provenance",
            &mut data.provenance,
            &candidate.data.provenance,
            "id",
        ),
        (
            "annotations",
            &mut data.annotations,
            &candidate.data.annotations,
            "source_id",
        ),
    ] {
        let by_key: BTreeMap<_, _> = retained.iter().map(|v| (v[key].as_str(), v)).collect();
        let mut added = Vec::new();
        for record in imported {
            if let Some(&previous) = by_key.get(&record[key].as_str()) {
                if previous != record
                    && !(collection == "provenance"
                        && is_field_boundary_record(previous)
                        && is_field_boundary_record(record))
                {
                    return Err(invalid(&format!(
                        "Imported {collection} {key} {} conflicts with retained evidence. Submit import-pack with mode: \"update\" to update matching records.",
                        record[key],
                    )));
                }
            } else {
                if collection == "sources"
                    && let Some(selector) = selector_key(record)
                    && !selectors.insert(selector)
                {
                    return Err(invalid(&format!(
                        "Imported sources have duplicate source selectors (repo: {:?}, type: {:?}). Submit import-pack with mode: \"update\" to update matching records.",
                        selector.0, selector.1,
                    )));
                }
                added.push(record.clone());
            }
        }
        retained.extend(added);
    }
    // The map can have dropped proofs of this pack that nothing uses. They are nothing new.
    if data == old.data {
        return Ok(old.clone());
    }
    if data.sources.len() == old.data.sources.len()
        && data.fields.len() == old.data.fields.len()
        && data.values.len() == old.data.values.len()
        && data.annotations.len() == old.data.annotations.len()
    {
        let unused = unused_discovery_proofs(&data);
        if data.provenance[old.data.provenance.len()..]
            .iter()
            .all(|proof| unused.contains(id(proof)))
        {
            return Ok(old.clone());
        }
    }
    let old_clock = parse_time(&old.created_at)?;
    let cand_clock = parse_time(&candidate.created_at)?;
    let (new_clock, created_at) = if cand_clock > old_clock {
        (cand_clock, candidate.created_at.clone())
    } else {
        (old_clock, old.created_at.clone())
    };
    let mut preserved_boundaries = BTreeMap::new();
    let old_source_ids: BTreeSet<_> = old.data.sources.iter().map(id).collect();
    for prior in &old.data.sources {
        if source_requires_boundary_in(&old.data.provenance, &source(prior)?, old_clock) {
            preserved_boundaries.insert(
                id(prior).to_owned(),
                source_evidence_boundary_at(old, prior, old_clock)?,
            );
        }
    }
    for cand_src in &candidate.data.sources {
        if !old_source_ids.contains(id(cand_src))
            && source_requires_boundary_in(
                &candidate.data.provenance,
                &source(cand_src)?,
                cand_clock,
            )
        {
            preserved_boundaries.insert(
                id(cand_src).to_owned(),
                source_evidence_boundary_at(candidate, cand_src, cand_clock)?,
            );
        }
    }
    sync_source_boundaries(&mut data, new_clock, &preserved_boundaries)?;
    sync_field_boundaries(
        &mut data,
        &PackIndex::new(old),
        &PackIndex::new(candidate),
        candidate
            .data
            .fields
            .iter()
            .map(|record| (id(record), record)),
        &created_at,
    )?;
    Pack::new(old.environment.clone(), created_at, data)
}

fn validate_import_pair(old: &Pack, candidate: &Pack) -> Result<(), Diagnostic> {
    old.validate()?;
    candidate.validate()?;
    if old.environment != candidate.environment {
        return Err(Diagnostic::error(
            "PACK_ENVIRONMENT_MISMATCH",
            "Cloud, tenant and searchable target must all match.",
        ));
    }
    Ok(())
}

#[derive(Default, Debug, Serialize)]
pub struct ImportCounts {
    pub sources_updated: usize,
    pub sources_added: usize,
    pub sources_unchanged: usize,
    pub fields_updated: usize,
    pub fields_added: usize,
    pub fields_unchanged: usize,
    pub values_updated: usize,
    pub values_added: usize,
    pub annotations_added: usize,
    pub reidentified: Reidentified,
}

#[derive(Default, Debug, Serialize)]
pub struct Reidentified {
    pub sources: usize,
    pub fields: usize,
    pub values: usize,
    pub provenance: usize,
}

impl ImportCounts {
    pub fn appended(previous: Option<&Pack>, pack: &Pack, input: &Pack) -> Self {
        let old = previous.map(|p| &p.data);
        let old_sources = old.map_or(0, |data| data.sources.len());
        let old_fields = old.map_or(0, |data| data.fields.len());
        Self {
            sources_added: pack.data.sources.len() - old_sources,
            sources_unchanged: input.data.sources.len() - (pack.data.sources.len() - old_sources),
            fields_added: pack.data.fields.len() - old_fields,
            fields_unchanged: input.data.fields.len() - (pack.data.fields.len() - old_fields),
            values_added: pack.data.values.len() - old.map_or(0, |data| data.values.len()),
            annotations_added: pack.data.annotations.len()
                - old.map_or(0, |data| data.annotations.len()),
            ..Self::default()
        }
    }
}

#[derive(Debug, Serialize)]
pub struct NotAppliedRecord {
    pub collection: &'static str,
    pub id: String,
    pub reason: &'static str,
}

#[derive(Debug)]
pub struct ImportUpdateResult {
    pub pack: Pack,
    pub counts: ImportCounts,
    pub not_applied: Vec<NotAppliedRecord>,
}

fn selector_key(record: &Value) -> Option<(Option<&str>, Option<&str>)> {
    let selectors = record["selectors"].as_object()?;
    let repo = selectors.get("repo").and_then(Value::as_str);
    let ty = selectors.get("type").and_then(Value::as_str);
    (repo.is_some() || ty.is_some()).then_some((repo, ty))
}

fn scoped(record: &Value) -> bool {
    selector_key(record).is_some()
}

fn duplicate_incoming_field_error(
    second_id: &str,
    first_id: &str,
    target_source: &str,
    canonical_path: &str,
    is_tag: bool,
) -> Diagnostic {
    let canonical = if is_tag {
        format!("#{canonical_path}")
    } else {
        canonical_path.to_owned()
    };
    invalid(&format!(
        "Duplicate incoming fields {second_id:?} and {first_id:?} for source {target_source:?} (canonical field {canonical:?}, is_tag={is_tag})."
    ))
}

pub fn validate_update_input(pack: &Pack) -> Result<(), Diagnostic> {
    let mut identities = BTreeMap::new();
    for record in &pack.data.fields {
        let (source, path, tag) = record_field_parts(record);
        let identity = field_identity(source, path, tag);
        if let Some(previous) = identities.insert(identity, id(record)) {
            return Err(duplicate_incoming_field_error(
                id(record),
                previous,
                source,
                identity.1,
                tag,
            ));
        }
    }
    Ok(())
}

fn record_indices(records: &[Value]) -> BTreeMap<&str, usize> {
    records
        .iter()
        .enumerate()
        .map(|(i, v)| (id(v), i))
        .collect()
}

fn import_id(collection: &str, prefix: &str, record: &Value, counter: u64) -> String {
    let bytes = serde_json::to_vec(&(collection, id(record), record, counter))
        .expect("validated JSON records are serializable");
    format!("{prefix}:import:{}", &sha256_hex(&bytes)[..16])
}

fn imported_id(
    collection: &str,
    prefix: &str,
    record: &Value,
    used: &mut BTreeSet<String>,
    count: &mut usize,
    identical: impl Fn(&str) -> bool,
) -> String {
    for counter in 0u64.. {
        let id = import_id(collection, prefix, record, counter);
        if used.insert(id.clone()) || identical(&id) {
            *count += 1;
            return id;
        }
    }
    unreachable!("finite pack record IDs cannot exhaust the import ID space")
}

fn discovery_proof_class(record: &Value) -> Option<&'static str> {
    let class = match record["canonical_source"].as_str()? {
        "CrowdStrike Falcon MCP falcon_search_ngsiem (agent-relayed)" => "prov:mcp",
        "Falcon NG-SIEM search API" => "prov:api",
        _ => return None,
    };
    let tail = id(record).strip_prefix(class)?.strip_prefix(':')?;
    let hash = |s: &str| {
        s.len() == 16
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let valid = match tail.split(':').collect::<Vec<_>>().as_slice() {
        ["import", digest] => hash(digest),
        [clock, digest, kind, index] => {
            let bytes = clock.as_bytes();
            bytes.len() >= 16
                && bytes[..8].iter().all(u8::is_ascii_digit)
                && matches!(bytes[8], b'T' | b't')
                && bytes[9..15].iter().all(u8::is_ascii_digit)
                && (bytes[15..].iter().all(u8::is_ascii_digit)
                    || matches!(bytes.last(), Some(b'Z' | b'z'))
                        && bytes[15..bytes.len() - 1].iter().all(u8::is_ascii_digit))
                && hash(digest)
                && !kind.is_empty()
                && !index.is_empty()
                && index.bytes().all(|b| b.is_ascii_digit())
        }
        _ => false,
    };
    valid.then_some(class)
}

fn value_identity<'a>(field: &'a str, record: &'a Value) -> (&'a str, &'a str, String) {
    (
        field,
        record["value_kind"].as_str().unwrap(),
        record["value"].to_string(),
    )
}

struct ImportIds<'a> {
    sources: BTreeMap<&'a str, String>,
    fields: BTreeMap<&'a str, String>,
    provenance: BTreeMap<&'a str, String>,
    field_matches: BTreeMap<&'a str, Vec<usize>>,
    retained_ids: BTreeSet<&'a str>,
    used: BTreeSet<String>,
    reidentified: Reidentified,
}

fn import_ids<'a>(old: &'a PackData, fresh: &'a PackData) -> Result<ImportIds<'a>, Diagnostic> {
    let source_indices = record_indices(&old.sources);
    let selector_indices: BTreeMap<_, _> = old
        .sources
        .iter()
        .filter_map(|v| Some((selector_key(v)?, id(v))))
        .collect();
    let retained_ids: BTreeSet<_> = [&old.sources, &old.fields, &old.values, &old.provenance]
        .into_iter()
        .flatten()
        .map(id)
        .collect();
    // Reserve incoming IDs too so a generated ID cannot take an unmatched record's ID.
    let mut used = retained_ids
        .iter()
        .copied()
        .chain(
            [
                &fresh.sources,
                &fresh.fields,
                &fresh.values,
                &fresh.provenance,
            ]
            .into_iter()
            .flatten()
            .map(id),
        )
        .map(str::to_owned)
        .collect();
    let mut counts = Reidentified::default();
    let mut sources = BTreeMap::new();
    let mut claimed_sources = BTreeSet::new();
    for record in &fresh.sources {
        let original = id(record);
        let same_id = source_indices.get(original).map(|&i| &old.sources[i]);
        let key = selector_key(record);
        let matched = match key {
            Some(key) => selector_indices.get(&key).copied(),
            None => same_id
                .filter(|v| v["selectors"] == record["selectors"] && v["kind"] == record["kind"])
                .map(id),
        };
        let prefix = original
            .splitn(3, ':')
            .take(2)
            .collect::<Vec<_>>()
            .join(":");
        if let Some(prior) = same_id {
            let conflict = if key.is_none() && scoped(prior) {
                Some(id(prior))
            } else {
                // The copy that an earlier import made of this same record is not ambiguous.
                matched.filter(|target| {
                    scoped(record)
                        && !scoped(prior)
                        && *target != original
                        && *target != import_id("sources", &prefix, record, 0)
                })
            };
            if let Some(target) = conflict {
                return Err(invalid(&format!(
                    "Incoming source {original:?} has an ambiguous identity with retained source {target:?}."
                )));
            }
        }
        let target = if let Some(target) = matched {
            target.to_owned()
        } else if retained_ids.contains(original) {
            imported_id(
                "sources",
                &prefix,
                record,
                &mut used,
                &mut counts.sources,
                |candidate| {
                    key.is_none()
                        && !claimed_sources.contains(candidate)
                        && source_indices
                            .get(candidate)
                            .is_some_and(|&i| selector_key(&old.sources[i]).is_none())
                },
            )
        } else {
            original.to_owned()
        };
        claimed_sources.insert(target.clone());
        sources.insert(original, target);
    }

    let proofs = record_indices(&old.provenance);
    let mut provenance = BTreeMap::new();
    for record in &fresh.provenance {
        let original = id(record);
        let target = if is_source_boundary_record(record) {
            original.to_owned()
        } else if proofs
            .get(original)
            .is_some_and(|&i| old.provenance[i] != *record)
        {
            imported_id(
                "provenance",
                discovery_proof_class(record).unwrap_or("prov"),
                record,
                &mut used,
                &mut counts.provenance,
                |id| {
                    proofs.get(id).is_some_and(|&index| {
                        let mut rewritten = record.clone();
                        rewritten["id"] = Value::String(id.into());
                        old.provenance[index] == rewritten
                    })
                },
            )
        } else {
            original.to_owned()
        };
        provenance.insert(original, target);
    }

    let mut identities = BTreeMap::<_, Vec<usize>>::new();
    for (index, record) in old.fields.iter().enumerate() {
        let (source, path, tag) = record_field_parts(record);
        identities
            .entry(field_identity(source, path, tag))
            .or_default()
            .push(index);
    }
    let mut incoming_groups = BTreeMap::<_, Vec<usize>>::new();
    for (index, record) in fresh.fields.iter().enumerate() {
        let (source, path, tag) = record_field_parts(record);
        let target_source = sources[source].as_str();
        incoming_groups
            .entry(field_identity(target_source, path, tag))
            .or_default()
            .push(index);
    }
    let mut exempt_matches = BTreeMap::<&str, usize>::new();
    for ((target_source, canonical_path, is_tag), group) in &incoming_groups {
        if group.len() <= 1 {
            continue;
        }
        let retained_group = identities.get(&(*target_source, *canonical_path, *is_tag));
        let mut matched_pairs = Vec::with_capacity(group.len());
        let mut matched_retained = BTreeSet::new();
        let all_match = retained_group.is_some_and(|retained| retained.len() == group.len())
            && group.iter().all(|&in_index| {
                let record = &fresh.fields[in_index];
                let mut remapped = record.clone();
                remapped["source_id"] = Value::String((*target_source).into());
                rewrite_proof(&mut remapped, &provenance);
                let Some(ret_index) = retained_group.unwrap().iter().copied().find(|&ret_index| {
                    !matched_retained.contains(&ret_index) && old.fields[ret_index] == remapped
                }) else {
                    return false;
                };
                matched_retained.insert(ret_index);
                matched_pairs.push((id(record), ret_index));
                true
            });
        if !all_match {
            let first_id = id(&fresh.fields[group[0]]);
            let second_id = id(&fresh.fields[group[1]]);
            return Err(duplicate_incoming_field_error(
                second_id,
                first_id,
                target_source,
                canonical_path,
                *is_tag,
            ));
        }
        for (original, ret_index) in matched_pairs {
            exempt_matches.insert(original, ret_index);
        }
    }

    let mut fields = BTreeMap::new();
    let mut field_matches = BTreeMap::new();
    for record in &fresh.fields {
        let original = id(record);
        if let Some(&ret_index) = exempt_matches.get(original) {
            field_matches.insert(original, vec![ret_index]);
            fields.insert(original, id(&old.fields[ret_index]).to_owned());
            continue;
        }
        let (source, path, tag) = record_field_parts(record);
        let identity = field_identity(&sources[source], path, tag);
        let target = if let Some(matches) = identities.get(&identity) {
            field_matches.insert(original, matches.clone());
            id(&old.fields[matches[0]]).to_owned()
        } else if retained_ids.contains(original) {
            imported_id(
                "fields",
                "env:field",
                record,
                &mut used,
                &mut counts.fields,
                |_| false,
            )
        } else {
            original.to_owned()
        };
        fields.insert(original, target);
    }

    Ok(ImportIds {
        sources,
        fields,
        provenance,
        field_matches,
        retained_ids,
        used,
        reidentified: counts,
    })
}

fn match_value_ids<'a>(
    retained_values: &[Value],
    incoming_values: &'a [Value],
    fields: &BTreeMap<&'a str, String>,
    retained_ids: &BTreeSet<&str>,
    used: &mut BTreeSet<String>,
    reidentified_values: &mut usize,
) -> BTreeMap<&'a str, String> {
    let value_indices = record_indices(retained_values);
    let mut value_ids = BTreeMap::new();
    let mut claimed = BTreeSet::new();

    // Pass 1: reserve exact-ID matches first so later records cannot overwrite them.
    for record in incoming_values {
        let original = id(record);
        let key = value_identity(
            fields[record["field_id"].as_str().unwrap()].as_str(),
            record,
        );
        if value_indices.get(original).is_some_and(|&i| {
            value_identity(
                retained_values[i]["field_id"].as_str().unwrap(),
                &retained_values[i],
            ) == key
        }) {
            claimed.insert(original.to_owned());
            value_ids.insert(original, original.to_owned());
        }
    }

    // Pass 2: unique key fallback only when one unclaimed retained value matches one
    // remaining incoming value, keeping assignment order-independent.
    let mut retained_by_key = BTreeMap::new();
    for record in retained_values {
        let rid = id(record);
        if claimed.contains(rid) {
            continue;
        }
        let key = value_identity(record["field_id"].as_str().unwrap(), record);
        retained_by_key
            .entry(key)
            .and_modify(|slot| *slot = None)
            .or_insert(Some(rid));
    }
    let mut incoming_by_key = BTreeMap::<_, usize>::new();
    for record in incoming_values {
        if value_ids.contains_key(id(record)) {
            continue;
        }
        let key = value_identity(
            fields[record["field_id"].as_str().unwrap()].as_str(),
            record,
        );
        *incoming_by_key.entry(key).or_default() += 1;
    }
    for record in incoming_values {
        let original = id(record);
        if value_ids.contains_key(original) {
            continue;
        }
        let key = value_identity(
            fields[record["field_id"].as_str().unwrap()].as_str(),
            record,
        );
        if incoming_by_key.get(&key) == Some(&1)
            && let Some(Some(target)) = retained_by_key.get(&key)
        {
            claimed.insert((*target).to_owned());
            value_ids.insert(original, (*target).to_owned());
        }
    }

    // Pass 3: add remaining values, reusing a prior collision re-ID on identical replay.
    for record in incoming_values {
        let original = id(record);
        if value_ids.contains_key(original) {
            continue;
        }
        let key = value_identity(
            fields[record["field_id"].as_str().unwrap()].as_str(),
            record,
        );
        let target = if retained_ids.contains(original) {
            imported_id(
                "values",
                "env:value",
                record,
                used,
                reidentified_values,
                |candidate| {
                    !claimed.contains(candidate)
                        && value_indices.get(candidate).is_some_and(|&i| {
                            value_identity(
                                retained_values[i]["field_id"].as_str().unwrap(),
                                &retained_values[i],
                            ) == key
                        })
                },
            )
        } else {
            original.to_owned()
        };
        if value_indices.contains_key(target.as_str()) {
            claimed.insert(target.clone());
        }
        value_ids.insert(original, target);
    }

    value_ids
}

fn rewrite_proof(record: &mut Value, ids: &BTreeMap<&str, String>) {
    for proof in record["provenance_ids"].as_array_mut().unwrap() {
        *proof = Value::String(ids[proof.as_str().unwrap()].clone());
    }
}

fn discovery_sources(data: &PackData) -> BTreeSet<&str> {
    let proofs: BTreeSet<_> = data
        .provenance
        .iter()
        .filter(|v| discovery_proof_class(v).is_some())
        .map(id)
        .collect();
    let has_discovery = |v: &Value| {
        v["provenance_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| proofs.contains(p.as_str().unwrap()))
    };
    let field_sources: BTreeMap<_, _> = data
        .fields
        .iter()
        .map(|v| (id(v), v["source_id"].as_str().unwrap()))
        .collect();
    data.sources
        .iter()
        .filter(|v| has_discovery(v))
        .map(id)
        .chain(
            data.fields
                .iter()
                .filter(|v| has_discovery(v))
                .map(|v| v["source_id"].as_str().unwrap()),
        )
        .chain(
            data.values
                .iter()
                .filter(|v| has_discovery(v))
                .map(|v| field_sources[v["field_id"].as_str().unwrap()]),
        )
        .collect()
}

#[derive(Clone, Copy)]
enum UpdatedRecord {
    Source,
    Field,
}

impl UpdatedRecord {
    fn collection(self) -> &'static str {
        match self {
            Self::Source => "sources",
            Self::Field => "fields",
        }
    }
}

struct UpdateObservation {
    key: Option<MeasurementKey>,
    observed: Option<bool>,
    stale: bool,
}

fn update_observation(
    index: &PackIndex<'_>,
    kind: UpdatedRecord,
    record: &Value,
    created: time::OffsetDateTime,
) -> Result<UpdateObservation, Diagnostic> {
    Ok(match kind {
        UpdatedRecord::Source => {
            let record = source(record)?;
            let stale = source_stale(index.pack, &record);
            let observed = record.evidence.as_ref().and_then(|e| e.observed);
            let provenance = &index.pack.data.provenance;
            let key = source_qualified_measurement_in(provenance, &record, created);
            UpdateObservation {
                key,
                observed,
                stale,
            }
        }
        UpdatedRecord::Field => {
            let record = field(record)?;
            let stale =
                record.refresh_status.is_some() || index.linked_stale(&record.provenance_ids);
            let measurement = index.field_measurement(&record, created);
            let key = measurement.map(FieldMeasurement::key);
            let observed = record.coverage.and_then(|c| c.observed);
            UpdateObservation {
                key,
                observed,
                stale,
            }
        }
    })
}

/// The measurement key exposed to existing pack readers (`source_measurement` / `field_measurement`).
fn pack_reader_measurement(
    index: &PackIndex<'_>,
    kind: UpdatedRecord,
    record: &Value,
    created: time::OffsetDateTime,
) -> Result<Option<MeasurementKey>, Diagnostic> {
    Ok(match kind {
        UpdatedRecord::Source => source_measurement_at(index.pack, &source(record)?, created),
        UpdatedRecord::Field => index
            .field_measurement(&field(record)?, created)
            .map(FieldMeasurement::key),
    })
}

/// Latest qualifying own-clock deployment retrieval linked by an applied value observation.
fn value_qualifying_retrieved_at(
    index: &PackIndex<'_>,
    created: time::OffsetDateTime,
    all_proofs: &[String],
    linked_proofs: &BTreeSet<&str>,
) -> Option<time::OffsetDateTime> {
    if linked_proofs.is_empty() || index.linked_stale(all_proofs) {
        return None;
    }
    index
        .linked(all_proofs)
        .filter(|value| {
            deployment_provenance(value)
                && linked_proofs.contains(id(value))
                && matches!(
                    value["coverage_status"].as_str(),
                    Some("complete" | "observed-only" | "reconciled")
                )
        })
        .filter_map(|value| {
            let (start, end) = value["observation_window"].as_str()?.split_once('/')?;
            let start = parse_time(start).ok()?;
            let end = parse_time(end).ok()?;
            if start >= end {
                return None;
            }
            let retrieved = parse_time(value["retrieved_at"].as_str()?).ok()?;
            (end <= retrieved && retrieved <= created).then_some(retrieved)
        })
        .max()
}

fn strip_post_clock_incoming_proofs(
    fresh: &mut Value,
    original: &Value,
    post_clock_incoming: &BTreeSet<&str>,
    ids: &BTreeMap<&str, String>,
) {
    if post_clock_incoming.is_empty() {
        return;
    }
    let allowed: BTreeSet<&str> = original["provenance_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .filter(|p| !post_clock_incoming.contains(*p))
        .map(|p| ids[p].as_str())
        .collect();
    let incoming_all: BTreeSet<&str> = original["provenance_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| ids[p.as_str().unwrap()].as_str())
        .collect();
    fresh["provenance_ids"].as_array_mut().unwrap().retain(|p| {
        let pid = p.as_str().unwrap();
        !incoming_all.contains(pid) || allowed.contains(pid)
    });
}

/// Whether two windows end together and start apart, and one search saw something where the other one
/// found none. Then that one counts: a look at the last minutes does not hide what a search over the
/// whole day saw.
pub(crate) fn one_saw_more((one, seen): Sighting, (other, seen_by_other): Sighting) -> bool {
    let differ = seen.zip(seen_by_other).is_some_and(|(a, b)| a != b);
    differ && one.0 == other.0 && one.1 != other.1
}

fn keep_observation(
    kind: UpdatedRecord,
    incoming: &UpdateObservation,
    retained: &UpdateObservation,
    boundary: time::OffsetDateTime,
) -> Option<&'static str> {
    let Some(key) = incoming.key else {
        return Some("unqualified-incoming");
    };
    if let Some(previous) = retained.key {
        if one_saw_more((key, incoming.observed), (previous, retained.observed)) {
            return (retained.observed == Some(true)).then_some("positive-with-same-end");
        }
        return match key.cmp(&previous) {
            std::cmp::Ordering::Greater => None,
            std::cmp::Ordering::Less => Some("older-observation"),
            std::cmp::Ordering::Equal => Some("tied-observation"),
        };
    }
    if retained.stale || retained.observed == Some(false) {
        if key.1 <= boundary {
            return Some(if retained.observed == Some(false) {
                "unorderable-against-negative"
            } else {
                "unorderable-against-stale"
            });
        }
        if matches!(kind, UpdatedRecord::Source) && incoming.observed != Some(true) {
            return Some("positive-observation-required");
        }
        return None;
    }
    (retained.observed == Some(true) && incoming.observed == Some(false))
        .then_some("unorderable-contradiction")
}

fn copy_key(to: &mut Value, from: &Value, key: &str) {
    let to = to.as_object_mut().unwrap();
    if let Some(value) = from.get(key) {
        to.insert(key.to_owned(), value.clone());
    } else {
        to.remove(key);
    }
}

fn set_parent(record: &mut Value, parent: &Value) {
    if !parent.is_null() {
        record["relationship"]["parent_repo_id"] = parent.clone();
    } else if let Some(relationship) = record["relationship"].as_object_mut() {
        relationship.remove("parent_repo_id");
        if relationship.is_empty() {
            record.as_object_mut().unwrap().remove("relationship");
        }
    }
}

fn union_proof(record: &mut Value, incoming: impl IntoIterator<Item = Value>) {
    let ids = record["provenance_ids"].as_array_mut().unwrap();
    for value in incoming {
        if !ids.contains(&value) {
            ids.push(value);
        }
    }
}

// A census or targeted population run has no new listing. Keep the prior
// truncation marker even if every retained name has since been measured.
fn carry_partial_listing(
    old: &Pack,
    prior: &Value,
    candidate: &Pack,
    incoming: &LegacySource,
    merged: &mut Value,
) {
    use crate::discovery::{ListingCoverage, PARTIAL_LISTING_METHOD, source_listing_coverage};
    let sources_only = incoming
        .evidence
        .as_ref()
        .and_then(|e| e.discovery_depth.as_deref())
        == Some("sources-only");
    if !sources_only
        && source_listing_coverage(candidate, &incoming.provenance_ids) != ListingCoverage::Unknown
    {
        return;
    }
    union_proof(
        merged,
        old.data
            .provenance
            .iter()
            .filter(|p| {
                p["coverage_status"] == "partial"
                    && p["sampling"]["method"] == PARTIAL_LISTING_METHOD
                    && prior["provenance_ids"]
                        .as_array()
                        .is_some_and(|ids| ids.contains(&p["id"]))
            })
            .map(|p| p["id"].clone()),
    );
}

fn retained_proof<'a>(
    record: &'a Value,
    deployment: &'a BTreeSet<&str>,
) -> impl Iterator<Item = Value> + 'a {
    record["provenance_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|value| !deployment.contains(value.as_str().unwrap()))
        .cloned()
}

const SELECTOR_KEPT: &str = "discovery-evidence-selector-kept";

fn not_applied(
    entries: &mut Vec<NotAppliedRecord>,
    collection: &'static str,
    id: &str,
    reason: &'static str,
) {
    entries.push(NotAppliedRecord {
        collection,
        id: id.to_owned(),
        reason,
    });
}

type AddedObservation<'a> = (
    UpdatedRecord,
    &'a Value,
    &'a str,
    Option<MeasurementKey>,
    Option<MeasurementKey>,
    bool,
);

struct UpdateClockInputs<'a> {
    applied: &'a BTreeMap<&'a str, MeasurementKey>,
    folded: &'a BTreeMap<&'a str, &'a str>,
    additions: &'a [AddedObservation<'a>],
    value_clocks: &'a [(&'a str, time::OffsetDateTime)],
}

fn protect_update_clock(
    old_index: &PackIndex<'_>,
    new_index: &PackIndex<'_>,
    data: &mut PackData,
    inputs: &UpdateClockInputs<'_>,
    skipped: &mut Vec<NotAppliedRecord>,
) -> Result<(time::OffsetDateTime, BTreeSet<String>), Diagnostic> {
    let old = old_index.pack;
    let retained = &old.data;
    let old_clock = parse_time(&old.created_at)?;
    let mut children = BTreeMap::<_, Vec<_>>::new();
    for record in &data.sources[retained.sources.len()..] {
        if let Some(parent) = record["relationship"]["parent_repo_id"].as_str() {
            children.entry(parent).or_default().push(id(record));
        }
    }
    let compute_clock = |blocked: &BTreeSet<String>| {
        inputs
            .applied
            .values()
            .map(|key| key.2)
            .chain(
                inputs
                    .additions
                    .iter()
                    .filter_map(|(_, _, target, key, _, _)| {
                        key.filter(|_| !blocked.contains(*target)).map(|key| key.2)
                    }),
            )
            .chain(
                inputs
                    .value_clocks
                    .iter()
                    .filter(|(field_target, _)| !blocked.contains(*field_target))
                    .map(|(_, retrieved_at)| *retrieved_at),
            )
            .fold(old_clock, std::cmp::max)
    };
    let mut date_blocked = BTreeSet::<String>::new();
    let mut clock = compute_clock(&date_blocked);
    loop {
        let mut next_blocked = BTreeSet::<String>::new();
        for &(kind, record, target, key, raw_key, stripped) in inputs.additions {
            if stripped {
                continue;
            }
            if update_observation(new_index, kind, record, clock)?.key != key
                || pack_reader_measurement(new_index, kind, record, clock)? != raw_key
            {
                next_blocked.insert(target.to_owned());
            }
        }
        // Omit dependent new records as well, so refusing a date cannot leave dangling references.
        let mut queue: Vec<_> = next_blocked.iter().cloned().collect();
        while let Some(parent) = queue.pop() {
            for &child in children.get(parent.as_str()).into_iter().flatten() {
                if next_blocked.insert(child.to_owned()) {
                    queue.push(child.to_owned());
                }
            }
        }
        for record in &data.fields[retained.fields.len()..] {
            if next_blocked.contains(record["source_id"].as_str().unwrap()) {
                next_blocked.insert(id(record).to_owned());
            }
        }
        let next_clock = compute_clock(&next_blocked);
        date_blocked = next_blocked;
        if next_clock == clock {
            break;
        }
        clock = next_clock;
    }
    for (kind, record, target, _, _, _) in inputs.additions {
        if date_blocked.contains(*target) {
            not_applied(skipped, kind.collection(), id(record), "date-inconsistent");
        }
    }
    for (prior, record) in retained.sources.iter().zip(&mut data.sources) {
        if record["relationship"]["parent_repo_id"]
            .as_str()
            .is_some_and(|p| date_blocked.contains(p))
        {
            set_parent(record, &prior["relationship"]["parent_repo_id"]);
        }
    }
    if clock > old_clock {
        for (kind, records) in [
            (UpdatedRecord::Source, &retained.sources),
            (UpdatedRecord::Field, &retained.fields),
        ] {
            for record in records {
                if inputs.applied.contains_key(id(record)) || inputs.folded.contains_key(id(record))
                {
                    continue;
                }
                let before_obs = update_observation(old_index, kind, record, old_clock)?.key;
                let after_obs = update_observation(old_index, kind, record, clock)?.key;
                let before_raw = pack_reader_measurement(old_index, kind, record, old_clock)?;
                let after_raw = pack_reader_measurement(old_index, kind, record, clock)?;
                if after_obs != before_obs || after_raw != before_raw {
                    let (_, _, retrieved_at) = after_obs
                        .filter(|_| after_obs != before_obs)
                        .or(after_raw)
                        .expect("a changed measurement key under a later clock is present");
                    let retrieved_at = retrieved_at
                        .format(&time::format_description::well_known::Rfc3339)
                        .map_err(|_| invalid("Cannot represent the retained retrieval time."))?;
                    return Err(invalid(&format!(
                        "Retained {} record {:?} has retrieved_at {retrieved_at} after its pack created_at {}; an update would newly qualify or strengthen it.",
                        kind.collection(),
                        id(record),
                        old.created_at,
                    )));
                }
            }
        }
    }
    Ok((clock, date_blocked))
}

/// Update an inventory snapshot without attaching an observation to a different search scope.
pub fn import_update(
    old: &Pack,
    candidate: &Pack,
    discovery_measured_sources: &BTreeSet<String>,
) -> Result<ImportUpdateResult, Diagnostic> {
    validate_import_pair(old, candidate)?;
    let retained = &old.data;
    let incoming = &candidate.data;
    let mut ids = import_ids(retained, incoming)?;
    let (old_index, new_index) = (PackIndex::new(old), PackIndex::new(candidate));
    let (old_names, new_names) = (fields_by_name(old), fields_by_name(candidate));
    let old_clock = parse_time(&old.created_at)?;
    let input_clock = parse_time(&candidate.created_at)?;
    let post_clock_incoming: BTreeSet<_> = incoming
        .provenance
        .iter()
        .filter(|v| {
            deployment_provenance(v)
                && v["retrieved_at"]
                    .as_str()
                    .and_then(|s| parse_time(s).ok())
                    .is_some_and(|retrieved| retrieved > input_clock)
        })
        .map(id)
        .collect();
    let mut data = retained.clone();
    let mut skipped = Vec::new();
    let mut applied = BTreeMap::new();
    let mut additions = Vec::new();
    let mut added_source_origins = BTreeMap::new();
    let deployment: BTreeSet<_> = retained
        .provenance
        .iter()
        .filter(|v| deployment_provenance(v))
        .map(id)
        .collect();
    let old_sources = record_indices(&retained.sources);
    let mut measured = discovery_sources(retained);
    measured.extend(
        discovery_sources(incoming)
            .into_iter()
            .map(|id| ids.sources[id].as_str()),
    );
    let mut restricted = BTreeSet::new();
    let mut joined = BTreeSet::new();

    for record in &incoming.sources {
        let original = id(record);
        let target = ids.sources[original].as_str();
        let mut fresh = record.clone();
        fresh["id"] = Value::String(target.into());
        if let Some(parent) = record["relationship"]["parent_repo_id"].as_str() {
            set_parent(&mut fresh, &Value::String(ids.sources[parent].clone()));
        }
        rewrite_proof(&mut fresh, &ids.provenance);
        let kind = UpdatedRecord::Source;
        let Some(&index) = old_sources.get(target) else {
            let measurement = update_observation(&new_index, kind, record, input_clock)?;
            let raw_key = pack_reader_measurement(&new_index, kind, record, input_clock)?;
            let stripped = measurement.key.is_some() || raw_key.is_some();
            if stripped {
                strip_post_clock_incoming_proofs(
                    &mut fresh,
                    record,
                    &post_clock_incoming,
                    &ids.provenance,
                );
            }
            data.sources.push(fresh);
            added_source_origins.insert(target.to_owned(), record);
            additions.push((kind, record, target, measurement.key, raw_key, stripped));
            continue;
        };

        let prior = &retained.sources[index];
        let previous = source(prior)?;
        let old_selector = previous.selectors.unwrap_or_default();
        let new_selector = source(record)?.selectors.unwrap_or_default();
        let scope = crate::contracts::Scope {
            repo: old_selector.repo.clone(),
            type_: old_selector.type_.clone(),
            event: None,
        };
        let discovery_measured = measured.contains(target)
            || discovery_measured_sources.contains(&crate::discovery::source_id(&scope))
            || previous
                .evidence
                .as_ref()
                .is_some_and(|e| e.measured_fields.is_some() || e.discovery_depth.is_some());
        let metadata = &mut data.sources[index];
        for key in ["name", "description"] {
            if !fresh[key].is_null() {
                copy_key(metadata, &fresh, key);
            }
        }
        if discovery_measured && !compatible_selector_restrictions(&old_selector, &new_selector) {
            restricted.insert(target);
            not_applied(&mut skipped, "sources", original, SELECTOR_KEPT);
            continue;
        }
        if !discovery_measured {
            copy_key(metadata, &fresh, "selectors");
        }
        if !fresh["relationship"]["parent_repo_id"].is_null() {
            let parent = fresh["relationship"]["parent_repo_id"].clone();
            set_parent(metadata, &parent);
        } else if !metadata["relationship"]["parent_repo_id"].is_null() {
            set_parent(&mut fresh, &metadata["relationship"]["parent_repo_id"]);
        }
        for key in ["name", "description", "selectors", "kind"] {
            copy_key(&mut fresh, metadata, key);
        }
        union_proof(&mut fresh, retained_proof(prior, &deployment));
        carry_partial_listing(old, prior, candidate, &source(record)?, &mut fresh);
        if fresh == *metadata {
            continue;
        }
        let measurement = update_observation(&new_index, kind, record, input_clock)?;
        let previous = update_observation(&old_index, kind, prior, old_clock)?;
        let source_boundary = source_evidence_boundary_at(old, prior, old_clock)?.0;
        let kept = keep_observation(kind, &measurement, &previous, source_boundary);
        if kept.is_none() || (measurement.key.is_some() && previous.key.is_some()) {
            let (datasets, record_kinds) = merge_value_lists(
                &DatedSource {
                    record: prior,
                    key: previous.key,
                    map: &old_index,
                    fields: &old_names,
                },
                &DatedSource {
                    record,
                    key: measurement.key,
                    map: &new_index,
                    fields: &new_names,
                },
            )?;
            let newest = if kept.is_none() {
                &mut fresh
            } else {
                &mut *metadata
            };
            if !datasets.is_empty() {
                newest["relationship"]["datasets"] = serde_json::json!(datasets);
            }
            if !record_kinds.is_empty() || !newest["relationship"]["record_kinds"].is_null() {
                newest["relationship"]["record_kinds"] = serde_json::json!(record_kinds);
            }
            joined.insert(target);
        }
        if let Some(reason) = kept {
            not_applied(&mut skipped, "sources", original, reason);
        } else {
            strip_post_clock_incoming_proofs(
                &mut fresh,
                record,
                &post_clock_incoming,
                &ids.provenance,
            );
            *metadata = fresh;
            applied.insert(target, measurement.key.unwrap());
        }
    }

    let mut folded = BTreeMap::new();
    let mut unmatched_shape_conflicts = Vec::new();
    for record in &incoming.fields {
        let original = id(record);
        let target = ids.fields[original].as_str();
        let source_id = ids.sources[record["source_id"].as_str().unwrap()].as_str();
        let mut fresh = record.clone();
        fresh["id"] = Value::String(target.into());
        fresh["source_id"] = Value::String(source_id.into());
        rewrite_proof(&mut fresh, &ids.provenance);
        let matches = ids.field_matches.get(original);
        if restricted.contains(source_id) {
            if matches.is_none_or(|indices| retained.fields[indices[0]] != fresh) {
                not_applied(&mut skipped, "fields", original, SELECTOR_KEPT);
            }
            continue;
        }
        let kind = UpdatedRecord::Field;
        let Some(matches) = matches else {
            if resolve_unmatched_field_shape(&mut fresh).is_some() {
                unmatched_shape_conflicts.push((original, target));
            }
            let measurement = update_observation(&new_index, kind, record, input_clock)?;
            let raw_key = pack_reader_measurement(&new_index, kind, record, input_clock)?;
            let stripped = measurement.key.is_some() || raw_key.is_some();
            if stripped {
                strip_post_clock_incoming_proofs(
                    &mut fresh,
                    record,
                    &post_clock_incoming,
                    &ids.provenance,
                );
            }
            data.fields.push(fresh);
            additions.push((kind, record, target, measurement.key, raw_key, stripped));
            continue;
        };
        let first = matches[0];
        let retained_matches: Vec<&Value> = matches
            .iter()
            .map(|&index| &retained.fields[index])
            .collect();
        let metadata = &mut data.fields[first];
        for key in ["description", "schema_variant"] {
            if !fresh[key].is_null() {
                copy_key(metadata, &fresh, key);
            }
            copy_key(&mut fresh, metadata, key);
        }
        let shape_conflict =
            resolve_field_shape(&mut fresh, old, &retained_matches, Some(old_clock));
        // Observed shape changes must pass the same ordering check as their measurement.
        if shape_conflict.is_none()
            && matches!(
                record["evidence_kind"].as_str(),
                Some("declared" | "documented")
            )
        {
            apply_compatible_non_array_shape(metadata, record);
        }
        preserve_declared_coverage(&mut fresh, &retained_matches);
        union_proof(
            &mut fresh,
            retained_proof(&retained.fields[first], &deployment),
        );
        if fresh == *metadata {
            if shape_conflict.is_some() {
                not_applied(&mut skipped, "fields", original, ARRAY_SHAPE_CONFLICT);
            }
            continue;
        }
        let measurement = update_observation(&new_index, kind, record, input_clock)?;
        let mut reason = None;
        for &index in matches {
            let prior = &retained.fields[index];
            let previous = update_observation(&old_index, kind, prior, old_clock)?;
            let boundary = old_index
                .field_statement_date(&field(prior)?, old_clock, previous.key.is_some())
                .map_or(old_clock, |(at, _)| at);
            reason = keep_observation(kind, &measurement, &previous, boundary);
            if reason.is_some() {
                break;
            }
        }
        if let Some(reason) = reason {
            not_applied(&mut skipped, "fields", original, reason);
            continue;
        }
        for &index in &matches[1..] {
            let prior = &retained.fields[index];
            union_proof(&mut fresh, retained_proof(prior, &deployment));
        }
        for &index in &matches[1..] {
            folded.insert(id(&retained.fields[index]), target);
        }
        fresh.as_object_mut().unwrap().remove("refresh_status");
        strip_post_clock_incoming_proofs(&mut fresh, record, &post_clock_incoming, &ids.provenance);
        *metadata = fresh;
        applied.insert(target, measurement.key.unwrap());
        if shape_conflict.is_some() {
            not_applied(&mut skipped, "fields", original, ARRAY_SHAPE_CONFLICT);
        }
    }

    // Rewrite retained value field links for folded fields before indexing and matching values.
    for record in &mut data.values {
        if let Some(&survivor) = folded.get(record["field_id"].as_str().unwrap()) {
            record["field_id"] = Value::String(survivor.into());
        }
    }
    let value_ids = match_value_ids(
        &data.values,
        &incoming.values,
        &ids.fields,
        &ids.retained_ids,
        &mut ids.used,
        &mut ids.reidentified.values,
    );
    let old_values: BTreeMap<String, usize> = data
        .values
        .iter()
        .enumerate()
        .map(|(i, v)| (id(v).to_owned(), i))
        .collect();
    let incoming_field_indices = record_indices(&incoming.fields);
    let mut value_clocks = Vec::new();
    for record in &incoming.values {
        let original = id(record);
        let field = record["field_id"].as_str().unwrap();
        let field_target = ids.fields[field].as_str();
        let field_record = &incoming.fields[incoming_field_indices[field]];
        let source = ids.sources[field_record["source_id"].as_str().unwrap()].as_str();
        if restricted.contains(source) {
            continue;
        }
        let target = value_ids[original].as_str();
        let all_proofs: Vec<String> = record["provenance_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_owned())
            .collect();
        let newly_linked: BTreeSet<&str> = if let Some(&i) = old_values.get(target) {
            let existing: BTreeSet<&str> = data.values[i]["provenance_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_str().unwrap())
                .collect();
            record["provenance_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_str().unwrap())
                .filter(|p| !existing.contains(ids.provenance[*p].as_str()))
                .collect()
        } else {
            record["provenance_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_str().unwrap())
                .collect()
        };
        if let Some(retrieved_at) =
            value_qualifying_retrieved_at(&new_index, input_clock, &all_proofs, &newly_linked)
        {
            value_clocks.push((field_target, retrieved_at));
        }
    }

    let clock_inputs = UpdateClockInputs {
        applied: &applied,
        folded: &folded,
        additions: &additions,
        value_clocks: &value_clocks,
    };
    let (clock, date_blocked) = protect_update_clock(
        &old_index,
        &new_index,
        &mut data,
        &clock_inputs,
        &mut skipped,
    )?;
    for (original, target) in unmatched_shape_conflicts {
        if !date_blocked.contains(target) {
            not_applied(&mut skipped, "fields", original, ARRAY_SHAPE_CONFLICT);
        }
    }

    for record in &incoming.values {
        let original = id(record);
        let target = value_ids[original].as_str();
        let field = record["field_id"].as_str().unwrap();
        let field_record = &incoming.fields[incoming_field_indices[field]];
        let source = ids.sources[field_record["source_id"].as_str().unwrap()].as_str();
        let mut fresh = record.clone();
        fresh["id"] = Value::String(target.into());
        fresh["field_id"] = Value::String(ids.fields[field].clone());
        rewrite_proof(&mut fresh, &ids.provenance);
        let index = old_values.get(target).copied();
        let reason = if restricted.contains(source) {
            Some(SELECTOR_KEPT)
        } else {
            date_blocked
                .contains(ids.fields[field].as_str())
                .then_some("date-inconsistent")
        };
        if let Some(reason) = reason {
            if index.is_none_or(|i| data.values[i] != fresh) {
                not_applied(&mut skipped, "values", original, reason);
            }
        } else if let Some(i) = index {
            for key in ["meaning", "sanitized"] {
                if !fresh[key].is_null() {
                    copy_key(&mut data.values[i], &fresh, key);
                }
            }
            union_proof(
                &mut data.values[i],
                fresh["provenance_ids"].as_array().unwrap().iter().cloned(),
            );
        } else {
            data.values.push(fresh);
        }
    }

    let old_annotations: BTreeMap<_, _> = retained
        .annotations
        .iter()
        .map(|v| (v["source_id"].as_str().unwrap(), v))
        .collect();
    for record in &incoming.annotations {
        let original = record["source_id"].as_str().unwrap();
        let target = ids.sources[original].as_str();
        let mut fresh = record.clone();
        fresh["source_id"] = Value::String(target.into());
        let prior = old_annotations.get(target);
        if prior.is_some_and(|v| **v == fresh) {
            continue;
        }
        if restricted.contains(target) {
            not_applied(&mut skipped, "annotations", original, SELECTOR_KEPT);
        } else if date_blocked.contains(target) {
            not_applied(&mut skipped, "annotations", original, "date-inconsistent");
        } else if prior.is_some() {
            not_applied(
                &mut skipped,
                "annotations",
                original,
                "retained-annotation-kept",
            );
        } else {
            data.annotations.push(fresh);
        }
    }

    let mut counts = ImportCounts {
        reidentified: ids.reidentified,
        sources_added: data.sources[retained.sources.len()..]
            .iter()
            .filter(|v| !date_blocked.contains(id(v)))
            .count(),
        fields_added: data.fields[retained.fields.len()..]
            .iter()
            .filter(|v| !date_blocked.contains(id(v)))
            .count(),
        values_updated: retained
            .values
            .iter()
            .zip(&data.values)
            .filter(|(a, b)| a != b)
            .count(),
        values_added: data.values.len() - retained.values.len(),
        annotations_added: data.annotations.len() - retained.annotations.len(),
        ..ImportCounts::default()
    };
    for (incoming, indices, before, after, updated, unchanged) in [
        (
            &ids.sources,
            &old_sources,
            &retained.sources,
            &data.sources,
            &mut counts.sources_updated,
            &mut counts.sources_unchanged,
        ),
        (
            &ids.fields,
            &record_indices(&retained.fields),
            &retained.fields,
            &data.fields,
            &mut counts.fields_updated,
            &mut counts.fields_unchanged,
        ),
    ] {
        for target in incoming.values() {
            if let Some(&index) = indices.get(target.as_str()) {
                if before[index] == after[index] {
                    *unchanged += 1;
                } else {
                    *updated += 1;
                }
            }
        }
    }
    data.sources.retain(|v| !date_blocked.contains(id(v)));
    data.fields
        .retain(|v| !folded.contains_key(id(v)) && !date_blocked.contains(id(v)));
    let mut referenced: BTreeSet<_> = [&data.sources, &data.fields, &data.values]
        .into_iter()
        .flatten()
        .flat_map(|v| v["provenance_ids"].as_array().unwrap())
        .map(|p| p.as_str().unwrap())
        .collect();
    // No record names the listing that says which names a source has.
    let listings = crate::discovery::Listings::of(&candidate.data.provenance);
    for record in &incoming.sources {
        let target = ids.sources[id(record)].as_str();
        if joined.contains(target)
            || added_source_origins.contains_key(target) && !date_blocked.contains(target)
        {
            let proofs = listings.proofs(&source(record)?).into_iter();
            let proofs = proofs.filter(|proof| !post_clock_incoming.contains(proof));
            referenced.extend(proofs.map(|proof| ids.provenance[proof].as_str()));
        }
    }
    let old_proofs = record_indices(&retained.provenance);
    for record in &incoming.provenance {
        if is_source_boundary_record(record) {
            continue;
        }
        let target = ids.provenance[id(record)].as_str();
        if referenced.contains(target) && !old_proofs.contains_key(target) {
            let mut proof = record.clone();
            proof["id"] = Value::String(target.into());
            data.provenance.push(proof);
        }
    }

    let pack = if data == old.data {
        old.clone()
    } else {
        let mut preserved_boundaries = BTreeMap::new();
        for (prior, current) in retained.sources.iter().zip(&data.sources) {
            if source_evidence_digest(&data.provenance, current)
                == source_evidence_digest(&retained.provenance, prior)
                && source_requires_boundary_in(&retained.provenance, &source(prior)?, old_clock)
            {
                preserved_boundaries.insert(
                    id(prior).to_owned(),
                    source_evidence_boundary_at(old, prior, old_clock)?,
                );
            }
        }
        for current in &data.sources[retained.sources.len()..] {
            if let Some(&cand_record) = added_source_origins.get(id(current))
                && source_requires_boundary_in(
                    &incoming.provenance,
                    &source(cand_record)?,
                    input_clock,
                )
            {
                preserved_boundaries.insert(
                    id(current).to_owned(),
                    source_evidence_boundary_at(candidate, cand_record, input_clock)?,
                );
            }
        }
        sync_source_boundaries(&mut data, clock, &preserved_boundaries)?;
        drop_unused_discovery_proofs(&mut data);
        let created_at = if clock == old_clock {
            old.created_at.clone()
        } else {
            clock
                .format(&time::format_description::well_known::Rfc3339)
                .map_err(|_| invalid("Cannot represent the cumulative pack creation time."))?
        };
        sync_field_boundaries(
            &mut data,
            &old_index,
            &new_index,
            additions.iter().filter_map(|(kind, record, target, ..)| {
                matches!(kind, UpdatedRecord::Field).then_some((*target, *record))
            }),
            &created_at,
        )?;
        Pack::new(old.environment.clone(), created_at, data)?
    };
    Ok(ImportUpdateResult {
        pack,
        counts,
        not_applied: skipped,
    })
}

fn merge_id(
    prefix: &str,
    identity: impl Fn(u64) -> Vec<u8>,
    available: impl Fn(&str) -> bool,
) -> String {
    (0..)
        .map(|counter| {
            let hash = sha256_hex(&identity(counter));
            format!("{prefix}:merge:{}", &hash[..16])
        })
        .find(|id| available(id))
        .expect("finite pack record IDs cannot exhaust the merge ID space")
}

pub fn canonical_field_path(path: &str, is_tag: bool) -> &str {
    if is_tag {
        path.strip_prefix('#')
            .filter(|path| !path.is_empty())
            .unwrap_or(path)
    } else {
        path
    }
}

pub fn field_identity<'a>(
    source_id: &'a str,
    path: &'a str,
    is_tag: bool,
) -> (&'a str, &'a str, bool) {
    (source_id, canonical_field_path(path, is_tag), is_tag)
}

pub fn measured_field_identity(name: &str) -> (&str, bool) {
    name.strip_prefix('#')
        .map_or((name, false), |path| (path, true))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldMerge {
    Historical,
    Canonical,
}

impl FieldMerge {
    fn identity<'a>(
        self,
        source: &'a str,
        path: &'a str,
        is_tag: bool,
    ) -> (&'a str, &'a str, bool) {
        match self {
            Self::Historical => (source, path, is_tag),
            Self::Canonical => field_identity(source, path, is_tag),
        }
    }

    fn batch_entry(self, name: &str) -> (&str, bool) {
        match self {
            Self::Historical => (name, false),
            Self::Canonical => measured_field_identity(name),
        }
    }

    fn batch_contains(self, batch: &BTreeSet<(&str, bool)>, path: &str, is_tag: bool) -> bool {
        match self {
            Self::Historical if is_tag => batch.contains(&(format!("#{path}").as_str(), false)),
            Self::Historical => batch.contains(&(path, false)),
            Self::Canonical => batch.contains(&(canonical_field_path(path, is_tag), is_tag)),
        }
    }
}

fn record_field_parts(record: &Value) -> (&str, &str, bool) {
    (
        record["source_id"]
            .as_str()
            .expect("validated field source"),
        record["path"].as_str().expect("validated field path"),
        record["is_tag"].as_bool().unwrap_or(false),
    )
}

enum FieldUpdate<'a> {
    Keep,
    Replace,
    Unapplied(&'a str),
    Held(&'static str),
}

fn held_measurement_reason(reason: &str) -> &'static str {
    match reason {
        "older-observation" => "the map has a later measurement",
        "tied-observation" => "the measurements have the same window and retrieval time",
        "unorderable-contradiction" => "the map holds an undated positive result",
        "positive-with-same-end" => {
            "the map holds a positive result over a window with the same end"
        }
        _ => "the measurements cannot be put in order",
    }
}

#[derive(Default)]
struct HeldFields<'a> {
    windows: BTreeSet<(Option<&'a str>, &'a str)>,
    seen_by_run: BTreeSet<String>,
    seen_by_map: BTreeSet<String>,
    conflicting: BTreeSet<String>,
    fill_rate: BTreeSet<String>,
}

impl HeldFields<'_> {
    fn notice(self, source_id: &str, reason: &str) -> Diagnostic {
        let mut message = format!(
            "Kept field measurements for source {source_id} because {}.",
            held_measurement_reason(reason)
        );
        for (held, incoming) in self.windows {
            let held = held.unwrap_or("undated");
            message.push_str(&format!(" Map window: {held}. Run window: {incoming}."));
        }
        for (what, names) in [
            ("Only this run saw", self.seen_by_run),
            ("Only the map saw", self.seen_by_map),
            ("The map holds conflicting results for", self.conflicting),
        ] {
            if !names.is_empty() {
                let names = names.into_iter().collect::<Vec<_>>().join(", ");
                message.push_str(&format!(" {what} {names}."));
            }
        }
        let count = self.fill_rate.len();
        if count > 0 {
            let noun = if count == 1 { "field" } else { "fields" };
            message.push_str(&format!(" Only the fill rate differed for {count} {noun}."));
        }
        Diagnostic::warning("FIELD_MEASUREMENT_NOT_APPLIED", message)
    }
}

fn field_update<'a>(
    old: &PackIndex<'a>,
    retained: &LegacyField,
    fresh: &LegacyField,
    retained_measurement: Option<FieldMeasurement>,
    incoming_measurement: Option<FieldMeasurement>,
    in_batch: Option<bool>,
    field_merge: FieldMerge,
) -> Result<FieldUpdate<'a>, Diagnostic> {
    let incoming_observed = fresh
        .coverage
        .as_ref()
        .and_then(|coverage| coverage.observed);
    if incoming_observed.is_none() || (in_batch == Some(false) && incoming_measurement.is_none()) {
        return Ok(FieldUpdate::Keep);
    }
    let stale = retained.refresh_status.is_some() || old.linked_stale(&retained.provenance_ids);
    let retained_observed = retained.coverage.as_ref().and_then(|c| c.observed);
    let retained_negative = stale || retained_observed == Some(false);
    let clock = parse_time(&old.pack.created_at)?;
    let boundary = old
        .field_statement_date(retained, clock, retained_measurement.is_some())
        .map(|date| match field_merge {
            FieldMerge::Canonical => date,
            FieldMerge::Historical => (clock, old.pack.created_at.as_str()),
        });
    let after_undated_negative = boundary
        .zip(incoming_measurement)
        .is_some_and(|((at, _), measurement)| measurement.start > at);
    let conflict = |reason| {
        invalid(&format!(
            "Field measurement ordering conflict for source {} field {}: {reason}",
            retained.source_id, fresh.path
        ))
    };
    if let Some((_, date)) = boundary
        && !after_undated_negative
    {
        let compatible_rate = retained
            .coverage
            .as_ref()
            .and_then(|coverage| coverage.rate)
            .zip(fresh.coverage.as_ref().and_then(|coverage| coverage.rate))
            .is_none_or(|(previous, incoming)| previous == incoming);
        if incoming_observed == Some(false) && compatible_rate {
            return Ok(FieldUpdate::Keep);
        }
        // Preserve undated negative evidence when the new window cannot clear its boundary.
        if field_merge == FieldMerge::Canonical && incoming_measurement.is_some() {
            return Ok(FieldUpdate::Unapplied(date));
        }
        return Err(conflict(
            "contradictory evidence has no orderable measurement after the retained negative snapshot boundary.",
        ));
    }
    let compatible = retained_measurement.zip(incoming_measurement).map_or_else(
        || compatible_field_decisions(retained, fresh),
        |(previous, incoming)| {
            previous.observed == incoming.observed
                && previous.rate.zip(incoming.rate).is_none_or(|(a, b)| a == b)
        },
    ) && !(retained_negative
        && incoming_measurement.is_some_and(|measurement| measurement.observed));
    if field_merge == FieldMerge::Canonical
        && let Some(incoming) = incoming_measurement
    {
        let reason = keep_observation(
            UpdatedRecord::Field,
            &UpdateObservation {
                key: Some(incoming.key()),
                observed: incoming_observed,
                stale: false,
            },
            &UpdateObservation {
                key: retained_measurement.map(FieldMeasurement::key),
                observed: retained_observed,
                stale,
            },
            boundary.map_or(clock, |(at, _)| at),
        );
        return Ok(match reason {
            Some(reason) if !compatible => FieldUpdate::Held(reason),
            Some(_) => FieldUpdate::Keep,
            None => FieldUpdate::Replace,
        });
    }
    match (retained_measurement, incoming_measurement) {
        (Some(previous), Some(incoming)) if incoming.key() <= previous.key() => {
            if !compatible {
                return Err(conflict(
                    "an older or tied contradictory measurement cannot replace current evidence.",
                ));
            }
            Ok(FieldUpdate::Keep)
        }
        (Some(_), None) | (None, Some(_)) | (None, None)
            if !compatible && !after_undated_negative =>
        {
            Err(conflict(
                "contradictory evidence has no orderable current measurement.",
            ))
        }
        (Some(_), None) => Ok(FieldUpdate::Keep),
        _ => Ok(FieldUpdate::Replace),
    }
}

const ARRAY_SHAPE_CONFLICT: &str = "array-shape-conflict";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArrayShape<'a> {
    Unknown,
    Array {
        data_type: Option<&'a str>,
        has_flag: bool,
    },
    NonArray {
        concrete_type: Option<&'a str>,
        explicit_false: bool,
    },
    Contradictory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShapeConflict {
    SelfContradictory,
    RetainedContradictory,
    Disagreement,
}

fn classify_array_shape(record: &Value) -> ArrayShape<'_> {
    let data_type = record["data_type"].as_str().unwrap_or("unknown");
    let is_array = record.get("is_array").and_then(Value::as_bool);
    match (data_type, is_array) {
        ("unknown", None) => ArrayShape::Unknown,
        ("array", Some(true)) => ArrayShape::Array {
            data_type: Some("array"),
            has_flag: true,
        },
        ("array", None) => ArrayShape::Array {
            data_type: Some("array"),
            has_flag: false,
        },
        ("unknown", Some(true)) => ArrayShape::Array {
            data_type: None,
            has_flag: true,
        },
        ("unknown", Some(false)) => ArrayShape::NonArray {
            concrete_type: None,
            explicit_false: true,
        },
        ("array", Some(false)) => ArrayShape::Contradictory,
        (other, Some(true)) => ArrayShape::Array {
            data_type: Some(other),
            has_flag: true,
        },
        (other, Some(false)) => ArrayShape::NonArray {
            concrete_type: Some(other),
            explicit_false: true,
        },
        (other, None) => ArrayShape::NonArray {
            concrete_type: Some(other),
            explicit_false: false,
        },
    }
}

fn qualified_deployment_provenance(
    pack: &Pack,
    ids: &[String],
    clock: Option<time::OffsetDateTime>,
) -> bool {
    if linked_stale(pack, ids) {
        return false;
    }
    pack.data.provenance.iter().any(|evidence| {
        evidence["id"]
            .as_str()
            .is_some_and(|pid| ids.iter().any(|candidate| candidate == pid))
            && deployment_provenance(evidence)
            && matches!(
                evidence["coverage_status"].as_str(),
                Some("complete" | "observed-only" | "reconciled")
            )
            && clock.is_none_or(|limit| {
                evidence["retrieved_at"]
                    .as_str()
                    .and_then(|s| parse_time(s).ok())
                    .is_none_or(|retrieved| retrieved <= limit)
            })
    })
}

fn qualified_array_shape(pack: &Pack, record: &Value, clock: Option<time::OffsetDateTime>) -> bool {
    let Ok(f) = field(record) else {
        return false;
    };
    if f.evidence_kind != "observed"
        || f.refresh_status.is_some()
        || f.coverage.as_ref().and_then(|c| c.observed) == Some(false)
        || !qualified_deployment_provenance(pack, &f.provenance_ids, clock)
    {
        return false;
    }
    let Some(src_record) = pack.data.sources.iter().find(|s| id(s) == f.source_id) else {
        return false;
    };
    let Ok(src) = source(src_record) else {
        return false;
    };
    !source_stale(pack, &src)
        && matches!(
            src.inventory_status.as_str(),
            "inventoried" | "observed-only" | "reconciled"
        )
        && src.evidence.as_ref().and_then(|e| e.observed) != Some(false)
        && qualified_deployment_provenance(pack, &src.provenance_ids, clock)
}

fn apply_compatible_non_array_shape(metadata: &mut Value, incoming: &Value) {
    let ArrayShape::NonArray {
        concrete_type,
        explicit_false,
    } = classify_array_shape(incoming)
    else {
        return;
    };
    let concrete = concrete_type.map(str::to_owned);
    match classify_array_shape(metadata) {
        ArrayShape::Unknown => {
            if let Some(t) = concrete {
                metadata["data_type"] = Value::String(t);
            }
            if explicit_false {
                metadata["is_array"] = Value::Bool(false);
            }
        }
        ArrayShape::NonArray {
            concrete_type: existing_type,
            explicit_false: existing_false,
        } => {
            if existing_type.is_none()
                && let Some(t) = concrete
            {
                metadata["data_type"] = Value::String(t);
            }
            if !existing_false && explicit_false {
                metadata["is_array"] = Value::Bool(false);
            }
        }
        ArrayShape::Array { .. } | ArrayShape::Contradictory => {}
    }
}

fn detect_shape_conflict(incoming: &Value, matches: &[&Value]) -> Option<ShapeConflict> {
    let fresh_shape = classify_array_shape(incoming);
    if fresh_shape == ArrayShape::Contradictory {
        return Some(ShapeConflict::SelfContradictory);
    }
    let mut retained_array = false;
    let mut retained_non_array = false;
    for prior in matches {
        match classify_array_shape(prior) {
            ArrayShape::Contradictory => return Some(ShapeConflict::RetainedContradictory),
            ArrayShape::Array { .. } => retained_array = true,
            ArrayShape::NonArray { .. } => retained_non_array = true,
            ArrayShape::Unknown => {}
        }
    }
    if retained_array && retained_non_array {
        return Some(ShapeConflict::RetainedContradictory);
    }
    match fresh_shape {
        ArrayShape::Array { .. } if retained_non_array => Some(ShapeConflict::Disagreement),
        ArrayShape::NonArray { .. } if retained_array => Some(ShapeConflict::Disagreement),
        _ => None,
    }
}

fn resolve_unmatched_field_shape(fresh: &mut Value) -> Option<ShapeConflict> {
    if classify_array_shape(fresh) == ArrayShape::Contradictory {
        fresh["data_type"] = Value::String("unknown".into());
        fresh["is_array"] = Value::Bool(false);
        Some(ShapeConflict::SelfContradictory)
    } else {
        None
    }
}

fn resolve_field_shape(
    fresh: &mut Value,
    old: &Pack,
    matches: &[&Value],
    old_clock: Option<time::OffsetDateTime>,
) -> Option<ShapeConflict> {
    if let Some(conflict) = detect_shape_conflict(fresh, matches) {
        if !matches!(classify_array_shape(fresh), ArrayShape::NonArray { .. }) {
            fresh["data_type"] = Value::String("unknown".into());
        }
        fresh["is_array"] = Value::Bool(false);
        return Some(conflict);
    }

    match classify_array_shape(fresh) {
        ArrayShape::Unknown => {
            let mut qualified_type: Option<String> = None;
            let mut qualified_flag = false;
            let mut retained_type: Option<String> = None;
            let mut retained_false = false;
            for prior in matches {
                match classify_array_shape(prior) {
                    ArrayShape::Array {
                        data_type,
                        has_flag,
                    } => {
                        if qualified_array_shape(old, prior, old_clock) {
                            if qualified_type.is_none()
                                && let Some(t) = data_type
                            {
                                qualified_type = Some(t.to_owned());
                            }
                            qualified_flag |= has_flag;
                        }
                    }
                    ArrayShape::NonArray {
                        concrete_type,
                        explicit_false,
                    } => {
                        if retained_type.is_none()
                            && let Some(t) = concrete_type
                        {
                            retained_type = Some(t.to_owned());
                        }
                        retained_false |= explicit_false;
                    }
                    ArrayShape::Unknown | ArrayShape::Contradictory => {}
                }
            }
            if let Some(t) = qualified_type {
                fresh["data_type"] = Value::String(t);
            } else if let Some(t) = retained_type {
                fresh["data_type"] = Value::String(t);
            }
            if qualified_flag {
                fresh["is_array"] = Value::Bool(true);
            } else if retained_false {
                fresh["is_array"] = Value::Bool(false);
            }
        }
        ArrayShape::Array {
            data_type,
            has_flag,
        } => {
            let mut qualified_type = data_type.map(str::to_owned);
            let mut qualified_flag = has_flag;
            for prior in matches {
                if let ArrayShape::Array {
                    data_type: prior_type,
                    has_flag: prior_flag,
                } = classify_array_shape(prior)
                    && qualified_array_shape(old, prior, old_clock)
                {
                    if qualified_type.is_none()
                        && let Some(t) = prior_type
                    {
                        qualified_type = Some(t.to_owned());
                    }
                    qualified_flag |= prior_flag;
                }
            }
            if data_type.is_none()
                && let Some(t) = qualified_type
            {
                fresh["data_type"] = Value::String(t);
            }
            if qualified_flag && !has_flag {
                fresh["is_array"] = Value::Bool(true);
            }
        }
        ArrayShape::NonArray {
            concrete_type,
            explicit_false,
        } => {
            let mut retained_type = concrete_type.map(str::to_owned);
            let mut retained_false = explicit_false;
            for prior in matches {
                if let ArrayShape::NonArray {
                    concrete_type: prior_type,
                    explicit_false: prior_flag,
                } = classify_array_shape(prior)
                {
                    if retained_type.is_none()
                        && let Some(t) = prior_type
                    {
                        retained_type = Some(t.to_owned());
                    }
                    retained_false |= prior_flag;
                }
            }
            if concrete_type.is_none()
                && let Some(t) = retained_type
            {
                fresh["data_type"] = Value::String(t);
            }
            if !explicit_false && retained_false {
                fresh["is_array"] = Value::Bool(false);
            }
        }
        ArrayShape::Contradictory => unreachable!("contradiction handled above"),
    }
    None
}

fn preserve_declared_coverage(fresh: &mut Value, matches: &[&Value]) {
    if !fresh
        .pointer("/coverage/declared")
        .is_none_or(Value::is_null)
    {
        return;
    }
    if let Some(declared) = matches
        .iter()
        .find_map(|prior| prior.pointer("/coverage/declared").filter(|v| !v.is_null()))
    {
        if !fresh["coverage"].is_object() {
            fresh["coverage"] = serde_json::json!({});
        }
        fresh["coverage"]["declared"] = declared.clone();
    }
}

fn array_shape_conflict_notice(
    source_id: &str,
    field_name: &str,
    conflict: ShapeConflict,
    applied: bool,
) -> Diagnostic {
    let detail = match conflict {
        ShapeConflict::SelfContradictory => {
            "incoming data_type and is_array flags contradict each other"
        }
        ShapeConflict::RetainedContradictory => "retained array shape metadata is contradictory",
        ShapeConflict::Disagreement => "retained and incoming array shape metadata disagree",
    };
    let resolution = if applied {
        "Array shape was conservatively withheld (is_array=false) instead of inferring shape from punctuation or conflicting metadata."
    } else {
        "Retained field evidence was kept without applying the conflicting incoming array shape."
    };
    Diagnostic::warning(
        "FIELD_ARRAY_SHAPE_CONFLICT",
        format!(
            "Array shape conflict for source {source_id} field {field_name}: {detail}. {resolution}"
        ),
    )
}

fn retain_field_metadata(
    fresh: &mut Value,
    matches: &[&Value],
    old: &PackIndex<'_>,
    field_merge: FieldMerge,
) {
    // Preserve explicit nulls on single-record refreshes. A fold can fill them from another match.
    let metadata_present = |value: &&Value| matches.len() == 1 || !value.is_null();
    if let Some(variant) = matches
        .iter()
        .find_map(|p| p.get("schema_variant").filter(metadata_present))
    {
        fresh["schema_variant"] = variant.clone();
    }
    for prior in matches {
        if let Some(context) = prior.get("retained_context").filter(metadata_present) {
            fresh["retained_context"] = context.clone();
            break;
        }
        if let Some(description) = prior["description"].as_str().filter(|s| !s.is_empty()) {
            let dates = prior["provenance_ids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|pid| old.proof(pid.as_str()?))
                .filter_map(|p| p["retrieved_at"].as_str())
                .collect::<BTreeSet<_>>();
            fresh["retained_context"] =
                serde_json::json!({"text":description,"evidence_retrieved_at":dates});
            break;
        }
    }

    let mut evidence = fresh["provenance_ids"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for prior in matches {
        if field_merge == FieldMerge::Historical {
            if fresh["data_type"] == "unknown"
                && prior["data_type"].as_str().is_some_and(|s| s != "unknown")
            {
                fresh["data_type"] = prior["data_type"].clone();
            }
            if fresh["is_array"].is_null() && prior.get("is_array").is_some() {
                fresh["is_array"] = prior["is_array"].clone();
            }
        }
        if let Some(declared) = prior.pointer("/coverage/declared").filter(|_| {
            fresh
                .pointer("/coverage/declared")
                .is_none_or(Value::is_null)
        }) {
            if fresh.get("coverage").is_none() {
                fresh["coverage"] = serde_json::json!({});
            }
            fresh["coverage"]["declared"] = declared.clone();
        }
        for proof in prior["provenance_ids"].as_array().into_iter().flatten() {
            if !evidence.contains(proof)
                && !old
                    .proof(proof.as_str().unwrap_or_default())
                    .is_some_and(deployment_provenance)
            {
                evidence.push(proof.clone());
            }
        }
    }
    fresh["provenance_ids"] = Value::Array(evidence);
}

/// Replace only fully measured selected sources. Quiet fields retain their original evidence.
pub fn validate_incoming_fields(candidate: &Pack) -> Result<(), Diagnostic> {
    let mut incoming_fields = BTreeMap::new();
    for record in &candidate.data.fields {
        let _ = field(record)?;
        let (source_id, path, is_tag) = record_field_parts(record);
        let identity = FieldMerge::Canonical.identity(source_id, path, is_tag);
        if let Some(previous) = incoming_fields.insert(identity, id(record)) {
            let prefix = if is_tag { "#" } else { "" };
            return Err(invalid(&format!(
                "Duplicate incoming field for source {source_id} field {prefix}{} ({:?} and {previous:?}).",
                identity.1,
                id(record)
            )));
        }
    }
    Ok(())
}

pub fn merge(old: &Pack, candidate: &Pack) -> Result<Pack, Diagnostic> {
    merge_with_notices(old, candidate).map(|(pack, _)| pack)
}

pub fn merge_with_notices(
    old: &Pack,
    candidate: &Pack,
) -> Result<(Pack, Vec<Diagnostic>), Diagnostic> {
    merge_fields(
        old,
        candidate,
        FieldMerge::Canonical,
        env!("CARGO_PKG_VERSION"),
        KNOWLEDGE_REVISION,
    )
}

/// Reconstruct saved snapshots with their original field identity and ordering rules.
pub fn merge_historical(old: &Pack, candidate: &Pack) -> Result<Pack, Diagnostic> {
    merge_historical_with_writer(
        old,
        candidate,
        env!("CARGO_PKG_VERSION"),
        KNOWLEDGE_REVISION,
    )
}

/// Reproduce a cumulative snapshot using the writer bound to its checkpoint.
pub fn merge_historical_with_writer(
    old: &Pack,
    candidate: &Pack,
    producer: &str,
    revision: &str,
) -> Result<Pack, Diagnostic> {
    merge_fields(old, candidate, FieldMerge::Historical, producer, revision).map(|(pack, _)| pack)
}

type FieldRecords<'a> = BTreeMap<(&'a str, &'a str, bool), &'a Value>;

fn fields_by_name(pack: &Pack) -> FieldRecords<'_> {
    let fields = pack.data.fields.iter();
    fields
        .map(|record| {
            let (source, path, is_tag) = record_field_parts(record);
            (field_identity(source, path, is_tag), record)
        })
        .collect()
}

const DATASET: &str = "#event.dataset";

/// A source as a map has it, with the date of its newest measurement.
struct DatedSource<'a> {
    record: &'a Value,
    key: Option<MeasurementKey>,
    map: &'a PackIndex<'a>,
    fields: &'a FieldRecords<'a>,
}

impl DatedSource<'_> {
    /// The datasets and the value lists, with one list for each field. `whole` adds the datasets as a
    /// list.
    fn lists(&self, whole: bool) -> Result<(Vec<String>, Vec<RecordKind>), Diagnostic> {
        let mut lists: Vec<RecordKind> = Vec::new();
        let Some(relationship) = source(self.record)?.relationship else {
            return Ok((Vec::new(), lists));
        };
        for entry in relationship.record_kinds {
            match lists.iter_mut().find(|list| list.field == entry.field) {
                Some(list) => add_values(list, entry),
                None => lists.push(entry),
            }
        }
        let datasets = relationship.datasets;
        if whole && !datasets.is_empty() && !lists.iter().any(|list| list.field == DATASET) {
            lists.push(RecordKind {
                field: DATASET.into(),
                values: datasets.clone(),
                truncated: false,
                values_only: true,
            });
        }
        Ok((datasets, lists))
    }

    /// When a run last counted a field, and whether that says something about its values. A source
    /// names the fields that its newest run measured. A field that an earlier run counted has its own
    /// date. No event with it can also mean that only a sample was counted. The last part is the
    /// field's own measurement: its date, and whether an event had the field.
    fn counted(&self, name: &str) -> Result<Option<(MeasurementKey, bool, Sighting)>, Diagnostic> {
        let (path, is_tag) = measured_field_identity(name);
        let record = self.fields.get(&(id(self.record), path, is_tag));
        let field = record.map(|record| field(record)).transpose()?;
        let seen = (field.as_ref()).and_then(|f| f.coverage.as_ref()?.observed);
        let (map, created) = (self.map, parse_time(&self.map.pack.created_at)?);
        let own = field.and_then(|field| {
            let (ids, window) = (&field.provenance_ids, field.observation_window?);
            measurement_key_in(map.linked(ids), created, ids, &window)
        });
        let measured = self.record["evidence"]["measured_fields"].as_array();
        if measured.is_some_and(|names| names.iter().any(|measured| measured == name)) {
            return Ok(self.key.map(|key| (key, true, (own.unwrap_or(key), seen))));
        }
        Ok(own
            .zip(seen)
            .map(|(key, observed)| (key, observed, (key, seen))))
    }
}

fn add_values(list: &mut RecordKind, more: RecordKind) {
    for value in more.values {
        if !list.values.contains(&value) {
            list.values.push(value);
        }
    }
    list.truncated |= more.truncated;
    list.values_only &= more.values_only;
}

/// The values of a field after a newer run looked at it. Its own list decides whether some are
/// missing. Without one, the older list can lack values.
fn renewed_list(newer: Option<RecordKind>, older: Option<RecordKind>) -> Option<RecordKind> {
    let Some(mut older) = older else {
        return newer;
    };
    // One value does not tell kinds apart, so an old list of one asks for no other filter.
    older.values_only |= older.values.len() < 2;
    older.truncated = newer.is_none();
    let Some(mut list) = newer else {
        return (!older.values.is_empty()).then_some(older);
    };
    add_values(&mut list, older);
    Some(list)
}

/// The datasets and the value lists of a source that is in two maps. A run decides about the fields
/// that it looked at. Every other list stays as it is.
fn merge_value_lists(
    one: &DatedSource<'_>,
    other: &DatedSource<'_>,
) -> Result<(Vec<String>, Vec<RecordKind>), Diagnostic> {
    let (newest, older) = if one.key < other.key {
        (other, one)
    } else {
        (one, other)
    };
    let dated = newest.key.is_some();
    let (mut datasets, lists) = newest.lists(dated)?;
    let (old_datasets, mut old_lists) = older.lists(dated)?;
    for value in old_datasets {
        if !datasets.contains(&value) {
            datasets.push(value);
        }
    }
    let mut pairs = Vec::new();
    for new in lists {
        let old = old_lists.iter().position(|old| old.field == new.field);
        let old = old.map(|index| old_lists.remove(index));
        pairs.push((new.field.clone(), Some(new), old));
    }
    pairs.extend(
        old_lists
            .into_iter()
            .map(|old| (old.field.clone(), None, Some(old))),
    );
    let mut merged = Vec::new();
    for (field, new, old) in pairs {
        let (last, before) = (newest.counted(&field)?, older.counted(&field)?);
        let list = match (new, old) {
            (Some(mut new), Some(old)) if newest.key == older.key => {
                add_values(&mut new, old);
                Some(new)
            }
            (new, old) if newest.key == older.key => new.or(old),
            // The newest run did not look at the field, and the other map has a newer count of it.
            (new, old)
                if let (Some((last, ..)), Some((key, true, _))) = (last, before)
                    && key.0 > last.0 =>
            {
                renewed_list(old, new)
            }
            (None, old) if last.is_none_or(|(key, seen, _)| !seen || Some(key) <= older.key) => old,
            (new, old) => renewed_list(new, old),
        };
        // An empty list says that the field has no value. It goes with the search that saw none. A
        // merge without dates keeps every list.
        let one_saw = dated
            && (last.zip(before)).is_some_and(|((.., one), (.., other))| one_saw_more(one, other));
        let list = list.filter(|list| !(one_saw && list.values.is_empty()));
        // `datasets` holds this list too, but cannot say that it lacks some.
        let twice = |l: &RecordKind| l.field == DATASET && l.values_only && !l.truncated;
        merged.extend(list.filter(|l| !(dated && twice(l))));
    }
    Ok((datasets, merged))
}

fn merge_fields(
    old: &Pack,
    candidate: &Pack,
    field_merge: FieldMerge,
    producer: &str,
    revision: &str,
) -> Result<(Pack, Vec<Diagnostic>), Diagnostic> {
    old.validate()?;
    candidate.validate()?;
    if old.environment != candidate.environment {
        return Err(Diagnostic::error(
            "PACK_ENVIRONMENT_MISMATCH",
            "Cloud, tenant and searchable target must all match.",
        ));
    }
    let old_clock = parse_time(&old.created_at)?;
    let cand_clock = parse_time(&candidate.created_at)?;
    if cand_clock <= old_clock {
        return Err(invalid(
            "An older or same-time snapshot cannot replace current evidence.",
        ));
    }
    let mut data = old.data.clone();
    let retained_sources: BTreeSet<_> = old.data.sources.iter().map(id).collect();
    let mut retained_positions: BTreeMap<_, _> = old
        .data
        .sources
        .iter()
        .enumerate()
        .filter_map(|(index, record)| Some((selector_key(record)?, index)))
        .collect();
    let fresh_sources = candidate
        .data
        .sources
        .iter()
        .map(source)
        .collect::<Result<Vec<_>, _>>()?;
    let positions = candidate
        .data
        .sources
        .iter()
        .map(|fresh| selector_key(fresh).and_then(|key| retained_positions.remove(&key)))
        .collect::<Vec<_>>();
    let mut used_ids = [
        &old.data.sources,
        &old.data.fields,
        &old.data.values,
        &old.data.provenance,
        &candidate.data.fields,
        &candidate.data.values,
        &candidate.data.provenance,
    ]
    .into_iter()
    .flatten()
    .map(|record| id(record).to_owned())
    .collect::<BTreeSet<_>>();

    // Reserve the retained and unchanged IDs before assigning IDs to colliding sources.
    let mut source_ids = BTreeMap::new();
    for (fresh, previous) in fresh_sources.iter().zip(&positions) {
        if let Some(index) = previous {
            source_ids.insert(fresh.id.as_str(), id(&old.data.sources[*index]).to_owned());
        } else if used_ids.insert(fresh.id.clone()) {
            source_ids.insert(fresh.id.as_str(), fresh.id.clone());
        }
    }
    for fresh in &fresh_sources {
        if !source_ids.contains_key(fresh.id.as_str()) {
            let selector = fresh.selectors.as_ref();
            let repo = selector.and_then(|s| s.repo.as_deref());
            let type_ = selector.and_then(|s| s.type_.as_deref());
            let final_id = merge_id(
                "env:repo",
                |counter| serde_json::to_vec(&("source", &fresh.id, repo, type_, counter)).unwrap(),
                |id| !used_ids.contains(id),
            );
            used_ids.insert(final_id.clone());
            source_ids.insert(fresh.id.as_str(), final_id);
        }
    }
    let (old_index, new_index) = (PackIndex::new(old), PackIndex::new(candidate));
    let (old_names, new_names) = (fields_by_name(old), fields_by_name(candidate));
    let mut field_batches = BTreeMap::new();
    let mut omission_measurements = BTreeMap::new();
    let mut added_source_origins = BTreeMap::new();
    let mut notices = Vec::new();
    for ((fresh, f), previous) in candidate
        .data
        .sources
        .iter()
        .zip(&fresh_sources)
        .zip(positions)
    {
        let selector = f.selectors.clone().unwrap_or_default();
        if !matches!(f.inventory_status.as_str(), "reconciled" | "observed-only") {
            return Err(invalid(
                "Only completed source measurements can replace a source.",
            ));
        }
        let mut merged = fresh.clone();
        let source_id = source_ids[f.id.as_str()].clone();
        merged["id"] = Value::String(source_id.clone());
        if let Some(parent) = f
            .relationship
            .as_ref()
            .and_then(|r| r.parent_repo_id.as_deref())
        {
            merged["relationship"]["parent_repo_id"] = Value::String(source_ids[parent].clone());
        }
        if let Some(fields) = f.evidence.as_ref().and_then(|e| e.measured_fields.as_ref()) {
            field_batches.insert(
                source_id.clone(),
                fields
                    .iter()
                    .map(|name| field_merge.batch_entry(name))
                    .collect::<BTreeSet<_>>(),
            );
        } else if f
            .evidence
            .as_ref()
            .is_some_and(|e| e.discovery_depth.as_deref() == Some("sources-only"))
        {
            field_batches.insert(source_id.clone(), BTreeSet::new());
        }
        let incoming_source = if field_merge == FieldMerge::Historical {
            source_measurement(candidate, f)
        } else {
            source_qualified_measurement_in(&candidate.data.provenance, f, cand_clock)
        };
        if let Some(measurement) = incoming_source {
            omission_measurements.insert(source_id.clone(), measurement);
        }
        if let Some(index) = previous {
            let prior = data.sources[index].clone();
            let retained = source(&prior)?;
            let old_selectors = retained.selectors.clone().unwrap_or_default();
            if !compatible_selector_restrictions(&old_selectors, &selector) {
                return Err(invalid(&format!(
                    "Source selector restrictions differ for source {}; a broad measurement cannot replace narrower source evidence.",
                    retained.id
                )));
            }
            let stale = source_stale(old, &retained);
            let retained_observed = retained
                .evidence
                .as_ref()
                .and_then(|evidence| evidence.observed);
            let negative = stale || retained_observed == Some(false);
            let incoming_observed = f.evidence.as_ref().and_then(|evidence| evidence.observed);
            let retained_measurement = if field_merge == FieldMerge::Historical {
                source_measurement(old, &retained)
            } else {
                source_qualified_measurement_in(&old.data.provenance, &retained, old_clock)
            };
            let requires_boundary =
                stale || (retained_observed == Some(false) && retained_measurement.is_none());
            let (boundary_ts, boundary_str) =
                if field_merge == FieldMerge::Canonical && requires_boundary {
                    source_evidence_boundary_at(old, &prior, old_clock)?
                } else {
                    (old_clock, old.created_at.clone())
                };
            let decision = incoming_source
                .filter(|_| field_merge == FieldMerge::Canonical)
                .map(|key| {
                    keep_observation(
                        UpdatedRecord::Source,
                        &UpdateObservation {
                            key: Some(key),
                            observed: incoming_observed,
                            stale: false,
                        },
                        &UpdateObservation {
                            key: retained_measurement,
                            observed: retained_observed,
                            stale,
                        },
                        boundary_ts,
                    )
                });
            let ordered_source = if let Some(reason) = decision {
                reason.is_none()
            } else if requires_boundary {
                incoming_source.is_some_and(|(_, start, _)| {
                    start > boundary_ts
                        && (field_merge == FieldMerge::Historical
                            || incoming_observed == Some(true))
                })
            } else {
                retained_measurement
                    .zip(incoming_source)
                    .is_some_and(|(previous, incoming)| incoming > previous)
            };
            let conflicting_source = if negative {
                incoming_observed != Some(false)
            } else {
                retained_observed
                    .zip(incoming_observed)
                    .is_some_and(|(previous, incoming)| previous != incoming)
            };
            let mut source_unapplied = false;
            if conflicting_source && !ordered_source {
                if field_merge == FieldMerge::Canonical
                    && requires_boundary
                    && incoming_observed == Some(true)
                    && let Some((end, _, _)) = incoming_source
                {
                    source_unapplied = true;
                    notices.push(source_not_applied_notice(
                        &retained.id,
                        stale,
                        retained_observed,
                        &boundary_str,
                        boundary_ts,
                        end,
                        (
                            prior["evidence"]["observation_window"].as_str(),
                            fresh["evidence"]["observation_window"]
                                .as_str()
                                .expect("qualified source window"),
                        ),
                        false,
                    )?);
                } else if let Some(reason) = decision.flatten() {
                    let held = prior["evidence"]["observation_window"].as_str();
                    let held = held
                        .filter(|_| retained_measurement.is_some())
                        .unwrap_or("undated");
                    let incoming = fresh["evidence"]["observation_window"]
                        .as_str()
                        .expect("qualified source window");
                    let who = if incoming_observed == Some(true) {
                        "this run"
                    } else {
                        "the map"
                    };
                    notices.push(Diagnostic::warning("SOURCE_MEASUREMENT_NOT_APPLIED", format!(
                        "Kept the measurement for source {source_id} because {}. Map window: {held}. Run window: {incoming}. Only {who} saw events.",
                        held_measurement_reason(reason)
                    )));
                } else {
                    return Err(invalid(&format!(
                        "Source measurement ordering conflict for source {}: contradictory source evidence cannot replace current evidence without a newer qualifying measurement.",
                        retained.id
                    )));
                }
            } else if field_merge == FieldMerge::Canonical
                && requires_boundary
                && !ordered_source
                && incoming_observed == Some(false)
                && let Some((end, start, _)) = incoming_source
                && start > boundary_ts
            {
                source_unapplied = true;
                notices.push(source_not_applied_notice(
                    &retained.id,
                    stale,
                    retained_observed,
                    &boundary_str,
                    boundary_ts,
                    end,
                    (
                        prior["evidence"]["observation_window"].as_str(),
                        fresh["evidence"]["observation_window"]
                            .as_str()
                            .expect("qualified source window"),
                    ),
                    true,
                )?);
            }
            let preserve_source = decision.flatten().is_some()
                || (!ordered_source
                    && (negative || incoming_observed.is_none() || retained_measurement.is_some()));
            for key in ["name", "description", "parser_contract", "retained_context"] {
                if prior.get(key).is_some()
                    && (fresh.get(key).is_none_or(Value::is_null)
                        || key == "name"
                        || key == "description")
                {
                    merged[key] = prior[key].clone();
                }
            }
            if fresh.get("parser_contract").is_none_or(Value::is_null)
                && let Some(declared) = prior.pointer("/evidence/declared")
            {
                merged["evidence"]["declared"] = declared.clone();
            }
            if let Some(relationship) = prior.get("relationship").and_then(Value::as_object) {
                if let Some(parent) = relationship
                    .get("parent_repo_id")
                    .filter(|value| !value.is_null())
                {
                    merged["relationship"]["parent_repo_id"] = parent.clone();
                }
                let mut parsers = merged["relationship"]["parsers"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                for item in relationship
                    .get("parsers")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if !parsers.contains(item) {
                        parsers.push(item.clone());
                    }
                }
                merged["relationship"]["parsers"] = Value::Array(parsers);
                // The historical merge joins all lists, as for two records of one run.
                let dated = |key: Option<MeasurementKey>| {
                    key.filter(|_| field_merge == FieldMerge::Canonical)
                };
                let (datasets, record_kinds) = merge_value_lists(
                    &DatedSource {
                        record: fresh,
                        key: dated(incoming_source),
                        map: &new_index,
                        fields: &new_names,
                    },
                    &DatedSource {
                        record: &prior,
                        key: dated(retained_measurement),
                        map: &old_index,
                        fields: &old_names,
                    },
                )?;
                merged["relationship"]["datasets"] = serde_json::json!(datasets);
                if !record_kinds.is_empty() || !merged["relationship"]["record_kinds"].is_null() {
                    merged["relationship"]["record_kinds"] = serde_json::json!(record_kinds);
                }
            }
            let mut evidence = merged["provenance_ids"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            for p in prior["provenance_ids"].as_array().into_iter().flatten() {
                if !evidence.contains(p)
                    && !data
                        .provenance
                        .iter()
                        .any(|value| value["id"] == *p && deployment_provenance(value))
                {
                    evidence.push(p.clone());
                }
            }
            merged["provenance_ids"] = Value::Array(evidence);
            if field_merge == FieldMerge::Canonical {
                carry_partial_listing(old, &prior, candidate, f, &mut merged);
            }
            if let Some(selectors) = prior.get("selectors").and_then(Value::as_object) {
                for key in ["event_family", "sourcetype"] {
                    if let Some(v) = selectors.get(key).filter(|value| !value.is_null()) {
                        merged["selectors"][key] = v.clone();
                    }
                }
            }
            if preserve_source {
                // Retained source proof cannot date a new historical marker for omitted fields.
                field_batches.insert(source_id, BTreeSet::new());
                for key in ["evidence", "inventory_status", "provenance_ids"] {
                    merged[key] = prior[key].clone();
                }
                if source_unapplied {
                    copy_key(&mut merged, &prior, "relationship");
                }
            }
            data.sources[index] = merged;
        } else {
            added_source_origins.insert(source_id, fresh);
            data.sources.push(merged);
        }
    }
    let mut fresh_fields = Vec::new();
    let mut field_ids = BTreeMap::new();
    let mut collision_field_sources = BTreeMap::new();
    let mut incoming_fields = BTreeMap::new();
    let mut matched_fields = BTreeSet::new();
    let mut no_fold_matches = BTreeMap::new();
    let mut folded_fields = BTreeMap::new();
    let mut held_fields = BTreeMap::<_, HeldFields<'_>>::new();
    let mut undated_negatives = BTreeMap::<_, BTreeSet<_>>::new();
    let mut added_field_origins = BTreeMap::new();
    let declaration_proofs: BTreeSet<_> = candidate
        .data
        .provenance
        .iter()
        .filter(|p| p["coverage_status"] == "declared-only" && !is_source_boundary_record(p))
        .map(id)
        .collect();
    let mut retained_fields: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for prior in &old.data.fields {
        let (source, path, is_tag) = record_field_parts(prior);
        retained_fields
            .entry(field_merge.identity(source, path, is_tag))
            .or_default()
            .push(prior);
    }
    let old_fields = record_indices(&old.data.fields);
    for record in &candidate.data.fields {
        let fresh = field(record)?;
        let (original_source, path, is_tag) = record_field_parts(record);
        let source_id = &source_ids[original_source];
        let identity = field_merge.identity(source_id, path, is_tag);
        let name = || {
            let prefix = if is_tag { "#" } else { "" };
            format!("{prefix}{}", identity.1)
        };
        if field_merge == FieldMerge::Canonical
            && let Some(previous) = incoming_fields.insert(identity, id(record))
        {
            return Err(invalid(&format!(
                "Duplicate incoming field for source {source_id} field {} ({:?} and {previous:?}).",
                name(),
                id(record)
            )));
        }

        let mut f = record.clone();
        let colliding_source =
            fresh.source_id != *source_id && retained_sources.contains(fresh.source_id.as_str());
        if colliding_source {
            collision_field_sources.insert(fresh.id.clone(), source_id);
        }
        f["source_id"] = Value::String(source_id.clone());
        let mut colliding_field = false;
        if let Some(&index) = old_fields.get(fresh.id.as_str()) {
            let prior = &old.data.fields[index];
            let (prior_source, prior_path, prior_tag) = record_field_parts(prior);
            if field_merge.identity(prior_source, prior_path, prior_tag) != identity {
                if !colliding_source || prior_source == source_id {
                    return Err(invalid(
                        "A field ID cannot be reused for a different source, path or namespace.",
                    ));
                }
                colliding_field = true;
            }
        }
        if let Some(matches) = retained_fields.get(&identity) {
            let first = matches[0];
            let incoming_measurement = new_index.field_measurement(&fresh, cand_clock);
            let in_batch = field_batches
                .get(source_id)
                .map(|batch| field_merge.batch_contains(batch, path, is_tag));
            let mut replace = matches.len() == 1 || incoming_measurement.is_some();
            let mut newest = first;
            let mut newest_measurement = None;
            for &prior in matches {
                let retained = field(prior)?;
                let prior_measurement = old_index.field_measurement(&retained, old_clock);
                let key = prior_measurement.map(FieldMeasurement::key);
                if key > newest_measurement {
                    newest = prior;
                    newest_measurement = key;
                }
                match field_update(
                    &old_index,
                    &retained,
                    &fresh,
                    prior_measurement,
                    incoming_measurement,
                    in_batch,
                    field_merge,
                )? {
                    FieldUpdate::Keep => replace = false,
                    FieldUpdate::Unapplied(date) => {
                        replace = false;
                        undated_negatives
                            .entry((source_id, date))
                            .or_default()
                            .insert(name());
                    }
                    FieldUpdate::Held(reason) => {
                        replace = false;
                        let held = held_fields.entry((source_id, reason)).or_default();
                        let map_window = prior["observation_window"]
                            .as_str()
                            .filter(|_| prior_measurement.is_some());
                        let run_window = record["observation_window"]
                            .as_str()
                            .expect("qualified field window");
                        held.windows.insert((map_window, run_window));
                        // An imported map can hold a tag twice, with and without its `#`.
                        let map_says =
                            |seen| matches.iter().any(|f| f["coverage"]["observed"] == seen);
                        let names = match (record["coverage"]["observed"] == true, map_says(true)) {
                            (true, false) => &mut held.seen_by_run,
                            (false, true) => &mut held.seen_by_map,
                            (true, true) if map_says(false) => &mut held.conflicting,
                            _ => &mut held.fill_rate,
                        };
                        names.insert(name());
                    }
                    FieldUpdate::Replace => {}
                }
                matched_fields.insert(id(prior));
            }
            if !replace {
                if field_merge == FieldMerge::Canonical && record["coverage"]["declared"] == true {
                    for &prior in matches.iter().filter(|p| p["coverage"]["declared"] != true) {
                        let mut kept = prior.clone();
                        kept["coverage"]["declared"] = Value::Bool(true);
                        let proofs = fresh
                            .provenance_ids
                            .iter()
                            .filter(|proof| declaration_proofs.contains(proof.as_str()))
                            .map(|proof| Value::String(proof.clone()));
                        union_proof(&mut kept, proofs);
                        fresh_fields.push(kept);
                    }
                }
                if field_merge == FieldMerge::Canonical
                    && let Some(conflict) = detect_shape_conflict(record, matches)
                {
                    notices.push(array_shape_conflict_notice(
                        source_id,
                        &name(),
                        conflict,
                        false,
                    ));
                }
                if matches.len() > 1 {
                    no_fold_matches.insert(id(record), matches.as_slice());
                }
                field_ids.insert(fresh.id, id(newest).to_owned());
                continue;
            }

            let survivor = id(first);
            field_ids.insert(fresh.id.clone(), survivor.to_owned());
            f["id"] = Value::String(survivor.into());
            for prior in &matches[1..] {
                folded_fields.insert(id(prior), survivor);
            }
            if in_batch.is_some()
                && incoming_measurement.is_none()
                && fresh
                    .coverage
                    .as_ref()
                    .and_then(|coverage| coverage.observed)
                    == Some(false)
            {
                f["refresh_status"] = Value::String("not-reobserved".into());
            }
            retain_field_metadata(&mut f, matches, &old_index, field_merge);
            if field_merge == FieldMerge::Canonical
                && let Some(conflict) = resolve_field_shape(&mut f, old, matches, Some(old_clock))
            {
                notices.push(array_shape_conflict_notice(
                    source_id,
                    &name(),
                    conflict,
                    true,
                ));
            }
        } else {
            if colliding_field {
                let final_id = merge_id(
                    "env:field",
                    |counter| {
                        serde_json::to_vec(&("field", &fresh.id, source_id, counter)).unwrap()
                    },
                    |id| !used_ids.contains(id),
                );
                used_ids.insert(final_id.clone());
                field_ids.insert(fresh.id, final_id.clone());
                f["id"] = Value::String(final_id);
            }
            if field_merge == FieldMerge::Canonical
                && let Some(conflict) = resolve_unmatched_field_shape(&mut f)
            {
                notices.push(array_shape_conflict_notice(
                    source_id,
                    &name(),
                    conflict,
                    true,
                ));
            }
            added_field_origins.insert(id(&f).to_owned(), record);
        }
        fresh_fields.push(f);
    }
    for ((source_id, reason), held) in held_fields {
        notices.push(held.notice(source_id, reason));
    }
    for ((source_id, date), names) in undated_negatives {
        let (measurement, field) = if names.len() == 1 {
            ("Measurement", "field")
        } else {
            ("Measurements", "fields")
        };
        let names = names.into_iter().collect::<Vec<_>>().join(", ");
        notices.push(Diagnostic::warning("FIELD_MEASUREMENT_NOT_APPLIED", format!(
            "{measurement} for source {source_id} {field} {names} did not start after the retained field evidence date {date}. Choose a refresh window that starts after {date}."
        )));
    }
    data.fields
        .retain(|prior| !folded_fields.contains_key(id(prior)));
    for value in &mut data.values {
        if let Some(survivor) = value["field_id"]
            .as_str()
            .and_then(|id| folded_fields.get(id))
        {
            value["field_id"] = Value::String((*survivor).into());
        }
    }
    let selected: BTreeSet<_> = source_ids.values().map(String::as_str).collect();
    let fresh_by_id = record_indices(&fresh_fields);
    for prior in &mut data.fields {
        let (source_id, path, is_tag) = record_field_parts(prior);
        if !selected.contains(source_id) {
            continue;
        }
        if let Some(&index) = fresh_by_id.get(id(prior)) {
            *prior = fresh_fields[index].clone();
        } else if !matched_fields.contains(id(prior))
            && field_batches
                .get(source_id)
                .is_none_or(|batch| field_merge.batch_contains(batch, path, is_tag))
            && (field_merge == FieldMerge::Historical
                || old_index
                    .field_measurement(&field(prior)?, old_clock)
                    .is_none_or(|measurement| {
                        omission_measurements
                            .get(source_id)
                            .is_some_and(|batch| *batch > measurement.key())
                    }))
        {
            prior["refresh_status"] = Value::String("not-reobserved".into());
        }
    }
    let new_fields = fresh_fields.into_iter();
    data.fields
        .extend(new_fields.filter(|f| !old_fields.contains_key(id(f))));
    for p in &candidate.data.provenance {
        if field_merge == FieldMerge::Canonical && is_source_boundary_record(p) {
            continue;
        }
        if let Some(prior) = old_index.proof(id(p)) {
            if prior != p
                && !(field_merge == FieldMerge::Canonical
                    && is_field_boundary_record(prior)
                    && is_field_boundary_record(p))
            {
                return Err(invalid(
                    "Conflicting provenance IDs; use a new dated run identity.",
                ));
            }
        } else {
            data.provenance.push(p.clone());
        }
    }
    let old_values = record_indices(&old.data.values);
    let mut incoming_value_ids: BTreeSet<_> = candidate
        .data
        .values
        .iter()
        .map(|v| id(v).to_owned())
        .collect();
    for fresh in &candidate.data.values {
        let mut v = fresh.clone();
        let original_field = fresh["field_id"]
            .as_str()
            .expect("validated value field ID");
        if let Some(field) = field_ids.get(original_field) {
            v["field_id"] = Value::String(field.clone());
        }
        let colliding_source = collision_field_sources.get(original_field);
        let aliases = no_fold_matches.get(original_field);
        if (colliding_source.is_some() || aliases.is_some())
            && let Some(prior_value) = old.data.values.iter().find(|p| id(p) == id(fresh))
            && (colliding_source.is_some_and(|source_id| {
                old.data.fields.iter().any(|field| {
                    field["id"] == prior_value["field_id"] && field["source_id"] != **source_id
                })
            }) || aliases.is_some_and(|matches| {
                // A repeated sample can move to the newest alias while preserving its old binding.
                prior_value["value"] == v["value"]
                    && prior_value["field_id"] != v["field_id"]
                    && matches
                        .iter()
                        .any(|field| field["id"] == prior_value["field_id"])
            }))
        {
            let final_field = v["field_id"].as_str().expect("mapped value field ID");
            let final_id = merge_id(
                "env:value",
                |counter| serde_json::to_vec(&("value", id(fresh), final_field, counter)).unwrap(),
                |id| {
                    !incoming_value_ids.contains(id)
                        && (!used_ids.contains(id)
                            || old.data.values.iter().any(|prior| {
                                prior["id"] == id
                                    && prior["field_id"] == final_field
                                    && prior["value"] == fresh["value"]
                            }))
                },
            );
            incoming_value_ids.insert(final_id.clone());
            used_ids.insert(final_id.clone());
            v["id"] = Value::String(final_id);
        }
        if let Some(&index) = old_values.get(id(&v)) {
            let prior = &data.values[index];
            if prior["field_id"] != v["field_id"] || prior["value"] != v["value"] {
                return Err(invalid(
                    "A value ID cannot be reused for different evidence.",
                ));
            }
            let mut evidence = v["provenance_ids"].as_array().cloned().unwrap_or_default();
            for p in prior["provenance_ids"].as_array().into_iter().flatten() {
                if !evidence.contains(p) {
                    evidence.push(p.clone());
                }
            }
            v["provenance_ids"] = Value::Array(evidence);
            for key in ["meaning", "sanitized"] {
                if let Some(value) = prior.get(key) {
                    v[key] = value.clone();
                }
            }
            data.values[index] = v;
        } else {
            data.values.push(v);
        }
    }
    // Existing operator annotations are intentionally authoritative across refresh.
    for a in &candidate.data.annotations {
        let mut a = a.clone();
        if let Some(fresh) = a["source_id"].as_str()
            && let Some(final_id) = source_ids.get(fresh)
        {
            a["source_id"] = Value::String(final_id.clone());
        }
        if !data
            .annotations
            .iter()
            .any(|p| p["source_id"] == a["source_id"])
        {
            data.annotations.push(a);
        }
    }
    for parent in [old, candidate] {
        let lineage = serde_json::json!({
            "id": format!("prov:snapshot:{}", parent.content_digest),
            "source_type": "manual-curation",
            "canonical_source": "CQLmatic parent snapshot metadata; not a deployment observation",
            "retrieved_at": parent.created_at,
            "redaction_status": "none",
            "coverage_status": "declared-only",
            "source_version": parent.producer_version,
            "source_hash": parent.content_digest,
            "notes": serde_json::to_string(&serde_json::json!({
                "format_version": parent.format_version,
                "profile_id": parent.profile_id,
                "knowledge_revision": parent.knowledge_revision,
                "environment": parent.environment,
                "created_at": parent.created_at
            })).map_err(|_| invalid("Cannot serialize parent metadata."))?
        });
        if let Some(prior) = data.provenance.iter().find(|p| id(p) == id(&lineage)) {
            if prior != &lineage {
                return Err(invalid("Conflicting parent snapshot metadata."));
            }
        } else {
            data.provenance.push(lineage);
        }
    }
    if field_merge == FieldMerge::Canonical {
        let mut preserved_boundaries = BTreeMap::new();
        for (prior, current) in old.data.sources.iter().zip(&data.sources) {
            if source_evidence_digest(&data.provenance, current)
                == source_evidence_digest(&old.data.provenance, prior)
                && source_requires_boundary_in(&old.data.provenance, &source(prior)?, old_clock)
            {
                preserved_boundaries.insert(
                    id(prior).to_owned(),
                    source_evidence_boundary_at(old, prior, old_clock)?,
                );
            }
        }
        for current in &data.sources[old.data.sources.len()..] {
            if let Some(&cand_record) = added_source_origins.get(id(current))
                && source_requires_boundary_in(
                    &candidate.data.provenance,
                    &source(cand_record)?,
                    cand_clock,
                )
            {
                preserved_boundaries.insert(
                    id(current).to_owned(),
                    source_evidence_boundary_at(candidate, cand_record, cand_clock)?,
                );
            }
        }
        sync_source_boundaries(&mut data, cand_clock, &preserved_boundaries)?;
        sync_field_boundaries(
            &mut data,
            &old_index,
            &new_index,
            added_field_origins
                .iter()
                .map(|(target, &record)| (target.as_str(), record)),
            &candidate.created_at,
        )?;
        drop_unused_discovery_proofs(&mut data);
    }
    let pack = Pack::with_writer(
        old.environment.clone(),
        candidate.created_at.clone(),
        data,
        producer,
        revision,
    )?;
    Ok((pack, notices))
}

/// The guard reads a large map in parts. It accepts a map exactly when the ordinary reader accepts
/// it, and then both see the same map.
#[cfg(test)]
mod split_decoder {
    use super::*;
    use crate::storage::decode_pack;
    use proptest::{prelude::*, test_runner::*};
    use serde_json::json;
    use std::{cell::Cell, fmt::Write as _};

    /// Tries `rule` on many seeds. At least one in `every` has to exercise it.
    fn holds(cases: u32, every: u32, rule: impl Fn(&mut Choices) -> bool) {
        let config = contextualize_config(Config {
            cases,
            rng_seed: RngSeed::Fixed(6),
            failure_persistence: None,
            max_shrink_iters: 0,
            ..Config::default()
        });
        let floor = config.cases / every;
        let exercised = Cell::new(0);
        TestRunner::new(config)
            .run(&any::<u64>(), |seed| {
                exercised.set(exercised.get() + u32::from(rule(&mut Choices(seed | 1))));
                Ok(())
            })
            .unwrap();
        assert!(exercised.get() >= floor, "only {} cases", exercised.get());
    }

    struct Choices(u64);

    impl Choices {
        fn below(&mut self, limit: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % limit
        }

        fn one_in(&mut self, n: usize) -> bool {
            self.below(n) == 0
        }

        fn of<T: Copy>(&mut self, all: &[T]) -> T {
            all[self.below(all.len())]
        }
    }

    /// The first three hold what separates two records, where a cut can fall.
    const TEXTS: [&str; 12] = [
        "ends},{\"id\":\"x\"}],",
        "},{",
        "\"fields\":[{\"id\":1},{\"id\":2}],\"values\":[",
        "plain",
        "",
        "a \"quoted\" word",
        "C:\\Windows\\",
        "line\nbreak\ttab",
        "\u{1}\u{1b}\u{7f}",
        "Grüße 🦀 名前",
        "a/b",
        "null",
    ];

    /// A valid map. Its texts and nested members look like the places where the reader cuts.
    fn map(choose: &mut Choices) -> Pack {
        let window = "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z";
        let sources = 1 + choose.below(3);
        let texts = if choose.one_in(4) {
            &TEXTS
        } else {
            &TEXTS[3..]
        };
        let mut data = PackData::default();
        for s in 0..sources {
            data.provenance.push(json!({
                "id": format!("prov:{s}"), "source_type": "ngsiem-api",
                "canonical_source": "synthetic", "retrieved_at": "2026-01-02T01:00:00Z",
                "redaction_status": "none", "coverage_status": "complete",
                "observation_window": window, "notes": choose.of(texts)}));
            data.sources.push(json!({
                "id": format!("env:repo:{s}"), "kind": "repo", "name": "fields",
                "inventory_status": "observed-only", "selectors": {"repo": format!("repo{s}")},
                "provenance_ids": [format!("prov:{s}")],
                "parser_contract": {"source": "data", "parser": "p", "retrieved_at": "2026-01-02",
                    "declared_fields": ["values"], "fields_to_tag": [],
                    "details": {"data": {"fields": [], "values": []},
                        "more": {"fields": [{"id": 1}, {"id": 2}], "values": [{}]}}}}));
            if choose.one_in(2) {
                data.annotations
                    .push(json!({"source_id": format!("env:repo:{s}"),
                    "reviewed_at": "2026-01-02", "notes": "\"fields\":[],\"values\":["}));
            }
        }
        for f in 0..2 + choose.below(12) {
            let source = choose.below(sources);
            let id = format!("env:field:{f}:{}", choose.of(&["a", "ü", "\"", "\\"]));
            let mut field = json!({
                "id": id, "source_id": format!("env:repo:{source}"),
                "path": format!("vendor.name{f}{}", choose.of(&["", "ß", "\"", "\\"])),
                "data_type": "string", "evidence_kind": "observed",
                "provenance_ids": [format!("prov:{}", choose.below(sources))]});
            if choose.one_in(2) {
                field["coverage"] = json!({"observed": true, "declared": null,
                    "rate": choose.of(&[0.0, 1.0, 0.1, 1.0 / 3.0, 1e-7, 5e-324])});
            }
            if choose.one_in(3) {
                field["coverage"] = json!({"rate": choose.below(2)});
            }
            if choose.one_in(2) {
                field["description"] = json!(choose.of(texts));
                field["is_tag"] = json!(choose.one_in(2));
            }
            if choose.one_in(3) {
                field["retained_context"] = json!({"text": choose.of(texts),
                    "evidence_retrieved_at": [choose.of(texts), "2026"]});
                field["value_shapes"] = json!([]);
            }
            if choose.one_in(3) {
                data.values
                    .push(json!({"id": format!("env:value:{f}"), "field_id": id,
                    "value": choose.of(&["values", "x"]), "value_kind": "sample",
                    "vocabulary": "sampled", "evidence_kind": "observed",
                    "provenance_ids": ["prov:0"]}));
            }
            data.fields.push(field);
        }
        let environment = json!({"cloud": "us1", "tenant": "0".repeat(32), "view": "all"});
        let environment = serde_json::from_value(environment).unwrap();
        Pack::new(environment, "2026-01-03T00:00:00Z".into(), data).unwrap()
    }

    /// Changes one record so that most of the results are no valid map. The digest still fits.
    fn alter(choose: &mut Choices, pack: &mut Pack) {
        let count = pack.data.fields.len();
        let (one, other) = (choose.below(count), choose.below(count));
        let copy = pack.data.fields[other].clone();
        let value = pack.data.values.first().cloned();
        let field = &mut pack.data.fields[one];
        match choose.below(30) {
            0 => field["id"] = copy["id"].clone(),
            1 => {
                for key in ["source_id", "path", "is_tag"] {
                    field[key] = copy[key].clone();
                }
            }
            2 => field["id"] = json!("prov:0"),
            3 => field["id"] = json!("env:field:"),
            4 => field["source_id"] = json!("env:repo:9"),
            5 => field["provenance_ids"] = json!(["prov:0", "prov:9"]),
            6 => field["provenance_ids"] = json!([]),
            7 => field["unknown"] = json!(1),
            8 => field["data_type"] = json!("text"),
            9 => field["path"] = json!(" "),
            10 => field["coverage"] = json!({"rate": 1.5}),
            11 => field["coverage"] = json!([true, false, null, 0.5]),
            12 => field["is_array"] = json!("true"),
            13 => field["value_shapes"] = json!(["integer", "integer"]),
            14 => field["refresh_status"] = json!("not-reobserved"),
            15 => field["refresh_status"] = json!("other"),
            16 => drop(field.as_object_mut().unwrap().remove("path")),
            17 => *field = json!(null),
            // The same members in their declared order, which a typed read alone would take.
            18 => {
                *field = json!([
                    field["id"],
                    field["source_id"],
                    field["path"],
                    "string",
                    "observed",
                    field["provenance_ids"],
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    []
                ]);
            }
            19 => drop(pack.data.fields.remove(one)),
            20 => pack.data.sources[0]["id"] = copy["id"].clone(),
            21 => pack.data.provenance[0]["id"] = json!(""),
            22 => {
                let tag = !copy["is_tag"].as_bool().unwrap_or(false);
                (field["source_id"], field["path"]) =
                    (copy["source_id"].clone(), copy["path"].clone());
                field["is_tag"] = json!(tag);
            }
            23 => {
                pack.data.annotations = vec![json!({"source_id": "env:repo:9",
                "reviewed_at": "2026-01-02", "notes": "n"})]
            }
            24 => pack.created_at = "yesterday".into(),
            25 => pack.knowledge_revision = "other".into(),
            26 => pack.data.provenance.push(pack.data.provenance[0].clone()),
            27.. => {
                if let Some(mut value) = value {
                    match choose.below(3) {
                        0 => value["id"] = json!("env:value:new"),
                        1 => value["field_id"] = json!("env:field:absent"),
                        _ => {}
                    }
                    pack.data.values.push(value);
                }
            }
        }
        pack.content_digest = pack.digest().unwrap();
    }

    /// Writes the same value in another way: `odd` also reorders keys, repeats them and respells
    /// texts and numbers.
    fn write(choose: &mut Choices, out: &mut String, value: &Value, odd: bool) {
        let space = |choose: &mut Choices, out: &mut String| {
            out.push_str(choose.of(&["", "", " ", "\n  ", "\r\n\t"]));
        };
        match value {
            Value::Object(members) => {
                let mut members: Vec<_> = members.iter().collect();
                if odd && members.len() > 1 {
                    let (a, b) = (choose.below(members.len()), choose.below(members.len()));
                    members.swap(a, b);
                    if choose.one_in(3) {
                        members.push(members[a]);
                    }
                }
                out.push('{');
                for (i, (key, member)) in members.into_iter().enumerate() {
                    out.push_str(if i == 0 { "" } else { "," });
                    space(choose, out);
                    let odd_key = odd && choose.one_in(4);
                    write(choose, out, &json!(key), odd_key);
                    space(choose, out);
                    out.push(':');
                    space(choose, out);
                    write(choose, out, member, odd);
                    space(choose, out);
                }
                out.push('}');
            }
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    out.push_str(if i == 0 { "" } else { "," });
                    space(choose, out);
                    write(choose, out, item, odd);
                    space(choose, out);
                }
                out.push(']');
            }
            Value::String(text) if odd => {
                out.push('"');
                for unit in text.encode_utf16() {
                    match char::from_u32(unit.into()) {
                        Some('/') => out.push_str("\\/"),
                        Some(c) if c.is_ascii_alphanumeric() && !choose.one_in(6) => out.push(c),
                        _ => write!(out, "\\u{unit:04X}").unwrap(),
                    }
                }
                out.push('"');
            }
            Value::Number(number) if odd && number.is_f64() => {
                write!(out, "{:e}", number.as_f64().unwrap()).unwrap();
            }
            _ => out.push_str(&value.to_string()),
        }
    }

    /// The map as JSON, with only the field records written oddly.
    fn text(choose: &mut Choices, pack: &Pack) -> String {
        match choose.below(4) {
            0 => serde_json::to_string(pack).unwrap(),
            1 => serde_json::to_string_pretty(pack).unwrap() + "\n",
            style => {
                let mut fields = String::new();
                for (i, field) in pack.data.fields.iter().enumerate() {
                    fields.push_str(if i == 0 { "" } else { " ,\n" });
                    let odd = style == 3 && choose.one_in(3);
                    write(choose, &mut fields, field, odd);
                }
                let mut rest = pack.clone();
                rest.data.fields.clear();
                let rest = serde_json::to_string_pretty(&rest).unwrap();
                let (head, tail) = rest.rsplit_once("\n    \"fields\": []").unwrap();
                format!("{head}\"fields\" : [ {fields}\n]{tail}")
            }
        }
    }

    /// Deletes, repeats or replaces a few characters, or cuts off the end.
    fn damage(choose: &mut Choices, text: &mut String) {
        let mut at = [0; 2].map(|_| choose.below(text.len()));
        at.sort_unstable();
        let [start, end] = at.map(|at| text.floor_char_boundary(at));
        let near = text.floor_char_boundary((start + 1 + choose.below(3)).min(text.len()));
        match choose.below(8) {
            0 => text.truncate(start),
            1 => drop(text.drain(start..near)),
            2 => {
                let again = text[start..near].to_owned();
                text.insert_str(end, &again);
            }
            3 => text.insert_str(
                start,
                choose.of(&[",", "}", "]", "\"", " ", "\\", "0", "\u{1}"]),
            ),
            4 => text.push_str(choose.of(&["{}", " \n", ",", "x"])),
            5 | 6 if text.contains(',') => {
                let commas: Vec<_> = text.match_indices(',').map(|(at, _)| at).collect();
                text.remove(choose.of(&commas));
            }
            _ => text.insert_str(0, choose.of(&["\u{feff}", " ", "["])),
        }
    }

    fn typed_fields<'a>(fields: impl Iterator<Item = &'a LegacyField>) -> Vec<Value> {
        fields.map(|field| json!(field)).collect()
    }

    #[derive(PartialEq)]
    enum Answer {
        Refused,
        Accepted,
        AcceptedInParts,
    }

    /// Panics when the two readers differ.
    fn same_answer(text: &str, run_bytes: usize) -> Answer {
        let split = GuardPack::decode_split(text.as_bytes(), run_bytes);
        let ordinary = decode_pack(text.as_bytes());
        let Ok(mut ordinary) = ordinary else {
            assert!(
                split.is_none(),
                "{ordinary:?}, but accepted in parts:\n{text}"
            );
            return Answer::Refused;
        };
        let Some(split) = split else {
            // A run that is cut inside a text is left to the ordinary reader.
            let mut fields = ordinary.data.fields.iter();
            let cut_in_text =
                run_bytes < text.len() && fields.any(|field| field.to_string().contains("},{"));
            assert!(cut_in_text, "refused in parts of {run_bytes}:\n{text}");
            return Answer::Accepted;
        };
        let expected: Vec<_> = (ordinary.data.fields.drain(..))
            .map(|value| field(&value).unwrap())
            .collect();
        assert_eq!(
            typed_fields(split.fields.iter().flatten()),
            typed_fields(expected.iter()),
            "{text}"
        );
        assert_eq!(json!(split.pack), json!(ordinary), "{text}");
        Answer::AcceptedInParts
    }

    #[test]
    fn accepts_the_maps_that_the_ordinary_reader_accepts() {
        holds(400, 9, |choose| {
            let pack = map(choose);
            let text = text(choose, &pack);
            let run_bytes = choose.of(&[1, 300, 2_000, 1 << 20]);
            let answer = same_answer(&text, run_bytes);
            assert!(answer != Answer::Refused, "{text}");
            answer == Answer::AcceptedInParts && pack.data.fields.len() > 4 && run_bytes < 2_000
        });
    }

    #[test]
    fn refuses_the_maps_that_the_ordinary_reader_refuses() {
        holds(900, 3, |choose| {
            let mut pack = map(choose);
            alter(choose, &mut pack);
            let text = text(choose, &pack);
            same_answer(&text, choose.of(&[1, 300, 1 << 20])) == Answer::Refused
        });
        holds(500, 3, |choose| {
            let pack = map(choose);
            let mut text = text(choose, &pack);
            damage(choose, &mut text);
            same_answer(&text, choose.of(&[1, 300, 1 << 20])) == Answer::Refused
        });
    }

    #[test]
    fn refuses_deep_nesting_before_the_stack_ends() {
        let pack = map(&mut Choices(1));
        let text = serde_json::to_string(&pack).unwrap();
        let deep = format!("\"path\":{}", "[".repeat(1 << 20));
        assert!(same_answer(&text.replacen("\"path\":", &deep, 1), 1 << 21) == Answer::Refused);
    }

    #[test]
    fn reads_a_map_with_sorted_keys_in_parts() {
        let map = serde_json::to_value(map(&mut Choices(1))).unwrap();
        let text = serde_json::to_string_pretty(&map).unwrap();
        assert!(same_answer(&text, 1 << 20) == Answer::AcceptedInParts);
    }

    #[test]
    fn counts_every_record_towards_the_limit() {
        let pack = map(&mut Choices(1));
        let text = serde_json::to_string(&pack).unwrap();
        let PackData {
            sources,
            fields,
            values,
            provenance,
            annotations,
        } = &pack.data;
        let count = [sources, fields, values, provenance, annotations]
            .map(Vec::len)
            .iter()
            .sum();
        for (limit, accepted) in [(count, true), (count - 1, false)] {
            RECORD_LIMIT.with(|current| current.set(limit));
            assert_eq!(
                same_answer(&text, 1 << 20) == Answer::AcceptedInParts,
                accepted
            );
        }
        RECORD_LIMIT.with(|current| current.set(MAX_PACK_RECORDS));
    }
}
