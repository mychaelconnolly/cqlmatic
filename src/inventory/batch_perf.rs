//! Immutable-resource validation caching and per-source pack indexing for inventory batches
//! and assessments.
use super::{
    InventoryState, ParserDeclarations, ParserPage, ParserSnapshot, RawSnapshot, SourceReview,
    catalog, extract_declarations, fail, parser_resource, text,
};
use crate::{
    contracts::{Diagnostic, Scope},
    environment::{self, LegacySource, Pack, PackData},
    mcp, sha256_hex,
};
use serde_json::{Value, value::RawValue};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
};

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

pub(super) fn encode_hex(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for &byte in raw {
        out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        out.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(super) fn decode_hex(raw_hex: &str) -> Result<Vec<u8>, Diagnostic> {
    if raw_hex.len() > mcp::MAX_RESULT_BYTES * 2 || !raw_hex.len().is_multiple_of(2) {
        return Err(fail("Invalid snapshot bytes."));
    }
    let mut bytes = Vec::with_capacity(raw_hex.len() / 2);
    for &[hi, lo] in raw_hex.as_bytes().as_chunks::<2>().0 {
        let (Some(hi), Some(lo)) = (hex_nibble(hi), hex_nibble(lo)) else {
            return Err(fail("Invalid snapshot encoding."));
        };
        bytes.push((hi << 4) | lo);
    }
    Ok(bytes)
}

/// Validates a single source review with the same checks and order as `InventoryState::validate`.
pub fn validate_source_review(review: &SourceReview) -> Result<(), Diagnostic> {
    text(&review.purpose)?;
    text(&review.data_model)?;
    text(&review.evidence)?;
    environment::parse_time(&review.reviewed_at)?;
    Ok(())
}

/// Validates parser exclusion fields with the same checks and order as `InventoryState::validate`.
pub fn validate_parser_exclusion_fields(reviewed_at: &str, reason: &str) -> Result<(), Diagnostic> {
    environment::parse_time(reviewed_at)?;
    text(reason)?;
    Ok(())
}

pub(super) fn parse_parser_fields(
    id: &str,
    raw: &[u8],
) -> Result<(String, ParserDeclarations), Diagnostic> {
    let resource = parser_resource(raw)?;
    let parser: BTreeMap<String, &RawValue> = serde_json::from_str(resource.get())
        .map_err(|_| fail("Native parser resource must be a JSON object."))?;
    let string = |field| {
        parser
            .get(field)
            .and_then(|raw| serde_json::from_str::<String>(raw.get()).ok())
    };
    if string("id").as_deref() != Some(id) {
        return Err(fail(
            "Parser detail ID differs from the explicitly requested catalog ID.",
        ));
    }
    let name = string("name").unwrap_or_else(|| id.into());
    let script = string("script").ok_or_else(|| {
        if parser.contains_key("yaml_template") {
            fail("Import needs the JSON parser definition with a script string. Save the response from `cqlmatic env parsers --environment FILE --id ID` without --template.")
        } else {
            fail("Native parser resource needs a script string; unsupported shapes remain pending.")
        }
    })?;
    let tags: Vec<String> = parser
        .get("fields_to_tag")
        .map(|raw| {
            serde_json::from_str(raw.get())
                .map_err(|_| fail("fields_to_tag must be an array of field names."))
        })
        .transpose()?
        .unwrap_or_default();
    let declarations = extract_declarations(&script, &tags)?;
    // Check the entire resource now, including strings and nesting in unknown fields.
    super::canonical_parser_resource(resource)?;
    Ok((name, declarations))
}

/// Parses raw parser detail bytes directly into a `ParserSnapshot`, avoiding a hex round-trip.
pub fn parse_parser_raw(
    id: &str,
    raw: &[u8],
    retrieved_at: &str,
) -> Result<ParserSnapshot, Diagnostic> {
    environment::parse_time(retrieved_at)?;
    if raw.len() > mcp::MAX_RESULT_BYTES {
        return Err(fail("Evidence exceeds the 8 MiB capture limit."));
    }
    let (name, declarations) = parse_parser_fields(id, raw)?;
    let snapshot = RawSnapshot::from_verified_parts(
        sha256_hex(raw),
        retrieved_at.into(),
        encode_hex(raw),
        false,
    );
    Ok(ParserSnapshot {
        id: id.into(),
        name,
        snapshot,
        declarations,
    })
}

/// Proof that a specific slice of parser snapshots and catalog pages passed full validation.
#[derive(Debug, Clone)]
pub struct ValidatedParsers<'a> {
    parsers: Cow<'a, [ParserSnapshot]>,
    parser_pages: Cow<'a, [ParserPage]>,
    parser_update_listing: Option<Cow<'a, super::ParserUpdateListing>>,
    pub(super) catalog_complete: bool,
    pub(super) catalog_ids: BTreeSet<String>,
    pub(super) saved_resources: BTreeMap<String, Option<String>>,
}

impl<'a> ValidatedParsers<'a> {
    pub(super) fn new_borrowed(
        state: &'a InventoryState,
        catalog_complete: bool,
        catalog_ids: BTreeSet<String>,
        saved_resources: BTreeMap<String, Option<String>>,
    ) -> Self {
        Self {
            parsers: Cow::Borrowed(&state.parsers),
            parser_pages: Cow::Borrowed(&state.parser_pages),
            parser_update_listing: state.parser_update_listing.as_ref().map(Cow::Borrowed),
            catalog_complete,
            catalog_ids,
            saved_resources,
        }
    }

    pub(super) fn matches(&self, state: &InventoryState) -> bool {
        self.parsers.as_ref() == state.parsers.as_slice()
            && self.parser_pages.as_ref() == state.parser_pages.as_slice()
            && self.parser_update_listing.as_deref() == state.parser_update_listing.as_ref()
    }

    pub(super) fn update_owned(
        &mut self,
        state: &InventoryState,
        catalog_complete: bool,
        catalog_ids: BTreeSet<String>,
        saved_resources: BTreeMap<String, Option<String>>,
    ) {
        self.parsers = Cow::Owned(state.parsers.clone());
        self.parser_pages = Cow::Owned(state.parser_pages.clone());
        self.parser_update_listing = state.parser_update_listing.clone().map(Cow::Owned);
        self.catalog_complete = catalog_complete;
        self.catalog_ids = catalog_ids;
        self.saved_resources = saved_resources;
    }

    pub(super) fn refresh_from_validated(
        &mut self,
        state: &InventoryState,
    ) -> Result<(), Diagnostic> {
        let (complete, ids) = catalog(state)?;
        self.update_owned(state, complete, ids, BTreeMap::new());
        Ok(())
    }
}

/// A `Pack` that has already passed `Pack::validate()`.
#[derive(Debug, Clone)]
pub struct VerifiedPack {
    pack: Pack,
}

impl VerifiedPack {
    pub fn new(pack: Pack) -> Result<Self, Diagnostic> {
        pack.validate()?;
        Ok(Self { pack })
    }

    pub fn pack(&self) -> &Pack {
        &self.pack
    }
}

/// One source partitioned out of a verified pack, carrying only its own source record, fields,
/// referenced provenance records, and observed/sampled values so per-source assessment runs in
/// linear time across all sources.
pub(super) struct IndexedPackSource {
    pub(super) source: LegacySource,
    pub(super) pack: Pack,
    /// The window of a field listing that covers less than the source's measurement.
    pub(super) sampled_listing: Option<String>,
}

pub(super) struct IndexedPack {
    sources: Vec<IndexedPackSource>,
    by_selector: HashMap<(Option<String>, Option<String>), usize>,
}

impl IndexedPack {
    fn build(pack: &Pack, needed_selectors: &HashSet<(Option<&str>, Option<&str>)>) -> Self {
        let mut prov_by_id: HashMap<&str, &Value> =
            HashMap::with_capacity(pack.data.provenance.len());
        for value in &pack.data.provenance {
            if let Some(id) = value.get("id").and_then(Value::as_str) {
                prov_by_id.entry(id).or_insert(value);
            }
        }

        let mut values_by_field: HashMap<&str, Vec<&Value>> = HashMap::new();
        for value in &pack.data.values {
            if let Some(field_id) = value.get("field_id").and_then(Value::as_str) {
                values_by_field.entry(field_id).or_default().push(value);
            }
        }

        struct Builder<'a> {
            source: LegacySource,
            source_value: Value,
            fields: Vec<Value>,
            values: Vec<Value>,
            provenance: Vec<Value>,
            seen_prov: HashSet<&'a str>,
        }

        let mut builders: Vec<Builder<'_>> = Vec::new();
        let mut by_selector = HashMap::new();
        let mut by_source_id: HashMap<String, usize> = HashMap::new();

        for value in &pack.data.sources {
            let Ok(parsed) = environment::source(value) else {
                continue;
            };
            let Some(selectors) = parsed.selectors.as_ref() else {
                continue;
            };
            if !needed_selectors.contains(&(selectors.repo.as_deref(), selectors.type_.as_deref()))
            {
                continue;
            }
            let key = (selectors.repo.clone(), selectors.type_.clone());
            if by_selector.contains_key(&key) {
                continue;
            }
            let mut provenance = Vec::new();
            let mut seen_prov = HashSet::new();
            for pid in &parsed.provenance_ids {
                if let Some((&key_id, &prov_value)) = prov_by_id.get_key_value(pid.as_str())
                    && seen_prov.insert(key_id)
                {
                    provenance.push(prov_value.clone());
                }
            }
            let idx = builders.len();
            by_source_id.insert(parsed.id.clone(), idx);
            by_selector.insert(key, idx);
            builders.push(Builder {
                source: parsed,
                source_value: value.clone(),
                fields: Vec::new(),
                values: Vec::new(),
                provenance,
                seen_prov,
            });
        }

        if !by_source_id.is_empty() {
            for value in &pack.data.fields {
                let Some(source_id) = value.get("source_id").and_then(Value::as_str) else {
                    continue;
                };
                let Some(&idx) = by_source_id.get(source_id) else {
                    continue;
                };
                let builder = &mut builders[idx];
                if let Some(pids) = value.get("provenance_ids").and_then(Value::as_array) {
                    for pid in pids.iter().filter_map(Value::as_str) {
                        if let Some((&key_id, &prov_value)) = prov_by_id.get_key_value(pid)
                            && builder.seen_prov.insert(key_id)
                        {
                            builder.provenance.push(prov_value.clone());
                        }
                    }
                }
                if let Some(field_id) = value.get("id").and_then(Value::as_str)
                    && let Some(vals) = values_by_field.get(field_id)
                {
                    builder.values.extend(vals.iter().map(|v| (*v).clone()));
                }
                builder.fields.push(value.clone());
            }
        }

        let listings = crate::discovery::Listings::of(&pack.data.provenance);
        let sources = builders
            .into_iter()
            .map(|builder| IndexedPackSource {
                sampled_listing: listings.sampled(&builder.source).map(str::to_owned),
                source: builder.source,
                pack: Pack {
                    reviewed_selectors: Default::default(),
                    format_version: pack.format_version,
                    profile_id: pack.profile_id.clone(),
                    producer_version: pack.producer_version.clone(),
                    knowledge_revision: pack.knowledge_revision.clone(),
                    created_at: pack.created_at.clone(),
                    environment: pack.environment.clone(),
                    content_digest: pack.content_digest.clone(),
                    data: PackData {
                        sources: vec![builder.source_value],
                        fields: builder.fields,
                        values: builder.values,
                        provenance: builder.provenance,
                        annotations: vec![],
                    },
                },
            })
            .collect();

        Self {
            sources,
            by_selector,
        }
    }

    pub(super) fn source(&self, scope: &Scope) -> Option<&IndexedPackSource> {
        let idx = *self
            .by_selector
            .get(&(scope.repo.clone(), scope.type_.clone()))?;
        Some(&self.sources[idx])
    }
}

/// Pre-indexed packs in assessment order, built once per assessment or locked batch.
pub struct IndexedPacks {
    packs: Vec<IndexedPack>,
    order: Vec<usize>,
    /// What each older relay measured, by its state path and source. Newer runs save it.
    pub(super) relay_fields: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    /// The saved answer times of each relay, by its state path. All its sources share them.
    pub(super) relay_answers: BTreeMap<String, BTreeSet<time::OffsetDateTime>>,
}

impl IndexedPacks {
    /// Verifies pack target bindings and state digest references, then indexes referenced packs once.
    pub fn build(state: &InventoryState, packs: &[VerifiedPack]) -> Result<Self, Diagnostic> {
        let target = state.target.as_ref();
        let mut verified = BTreeMap::new();
        for entry in packs {
            let pack = entry.pack();
            if target.is_some_and(|t| t.environment != pack.environment) {
                return Err(fail(
                    "Referenced pack belongs to another target environment.",
                ));
            }
            verified.insert(&pack.content_digest, pack);
        }
        if state
            .packs
            .iter()
            .any(|r| r.pruned_at.is_none() && !verified.contains_key(&r.content_digest))
        {
            return Err(fail(
                "A referenced pack is missing or its digest changed; import the new snapshot explicitly.",
            ));
        }
        Ok(Self::from_verified_map(state, &verified))
    }

    /// Index already validated snapshots after checking every retained reference.
    #[doc(hidden)]
    pub fn from_verified_map<'a>(
        state: &InventoryState,
        verified: &BTreeMap<&'a String, &'a Pack>,
    ) -> Self {
        let needed_selectors: HashSet<(Option<&str>, Option<&str>)> = state
            .sources
            .iter()
            .map(|s| (s.selectors.repo.as_deref(), s.selectors.type_.as_deref()))
            .collect();
        let mut references: Vec<_> = state
            .active_pack
            .as_ref()
            .map_or_else(|| state.packs.iter().collect(), |active| vec![active]);
        references.sort_by_key(|r| {
            verified
                .get(&r.content_digest)
                .and_then(|p| environment::parse_time(&p.created_at).ok())
        });
        let mut packs = Vec::new();
        let mut by_digest: HashMap<&'a str, usize> = HashMap::new();
        let mut order = Vec::with_capacity(references.len());
        for reference in references {
            let Some(&pack) = verified.get(&reference.content_digest) else {
                continue;
            };
            let idx = *by_digest
                .entry(pack.content_digest.as_str())
                .or_insert_with(|| {
                    let next = packs.len();
                    packs.push(IndexedPack::build(pack, &needed_selectors));
                    next
                });
            order.push(idx);
        }
        // Only a relay's own verified snapshot establishes the names it measured.
        // A later cumulative import can contain other fields from the same window.
        let mut relay_fields = BTreeMap::<String, BTreeMap<String, BTreeSet<String>>>::new();
        for reference in &state.packs {
            let Some(path) = &reference.discovery_run else {
                continue;
            };
            let Some(run) = state
                .discovery_runs
                .iter()
                .find(|run| run.state_path == *path && run.lacks_field_names())
            else {
                continue;
            };
            // Older inventories retained the selected population names on the source
            // and the tag and facet measurements on individual field records.
            let Some(pack) = verified.get(&reference.content_digest) else {
                continue;
            };
            let measured = relay_fields.entry(path.clone()).or_default();
            let mut ids = HashMap::new();
            for raw in &pack.data.sources {
                let Ok(source) = environment::source(raw) else {
                    continue;
                };
                let Some(selector) = source.selectors else {
                    continue;
                };
                let id = crate::discovery::source_id(&Scope {
                    repo: selector.repo,
                    type_: selector.type_,
                    event: None,
                });
                if run.source_ids.contains(&id)
                    && !run.quiet_source_ids.contains(&id)
                    && let Some(names) = source.evidence.and_then(|e| e.measured_fields)
                {
                    ids.insert(source.id, id.clone());
                    measured.entry(id).or_default().extend(names);
                }
            }
            for field in pack
                .data
                .fields
                .iter()
                .filter_map(|raw| environment::field(raw).ok())
            {
                if let Some(id) = ids.get(&field.source_id)
                    && field.evidence_kind == "observed"
                    && field.provenance_ids.iter().any(|p| {
                        p.starts_with("prov:mcp:")
                            && matches!(
                                p.rsplit(':').nth(1),
                                Some(
                                    "tag-batch"
                                        | "tag-detect"
                                        | "volume"
                                        | "volume-dataset"
                                        | "dataset-facet"
                                        | "record-kind-facet"
                                )
                            )
                    })
                {
                    measured
                        .entry(id.clone())
                        .or_default()
                        .insert(super::canonical_field_name(&field.path, field.is_tag));
                }
            }
        }
        Self {
            packs,
            order,
            relay_fields,
            relay_answers: state
                .discovery_runs
                .iter()
                .map(|run| {
                    (
                        run.state_path.clone(),
                        super::field_coverage::answer_times(&run.measured_at),
                    )
                })
                .collect(),
        }
    }

    pub(super) fn ordered(&self) -> impl Iterator<Item = &IndexedPack> {
        self.order.iter().map(|&idx| &self.packs[idx])
    }
}

/// Returns `true` when any field mutated by standard batch actions already differs from `saved`,
/// avoiding two full JSON fingerprints on the common committed-batch path.
pub fn batch_state_definitely_changed(saved: &InventoryState, candidate: &InventoryState) -> bool {
    saved.schema_version != candidate.schema_version
        || saved.field_evidence_schema_version != candidate.field_evidence_schema_version
        || saved.reconciled_at != candidate.reconciled_at
        || saved.reconciled_evidence_sha256 != candidate.reconciled_evidence_sha256
        || saved.sources != candidate.sources
        || saved.parser_exclusions != candidate.parser_exclusions
        || saved.carried_parser_reviews != candidate.carried_parser_reviews
}

/// Fast lookup table for parser snapshots and carried reviews.
pub(super) struct ParserLookup<'a> {
    by_id_sha: HashMap<(&'a str, &'a str), &'a ParserSnapshot>,
    carried: HashMap<(&'a str, &'a str), &'a str>,
}

impl<'a> ParserLookup<'a> {
    pub(super) fn build(state: &'a InventoryState) -> Self {
        let mut by_id_sha = HashMap::with_capacity(state.parsers.len());
        for parser in &state.parsers {
            by_id_sha
                .entry((parser.id.as_str(), parser.snapshot.sha256.as_str()))
                .or_insert(parser);
        }
        let mut carried = HashMap::with_capacity(state.carried_parser_reviews.len());
        for carry in &state.carried_parser_reviews {
            carried
                .entry((carry.parser_id.as_str(), carry.reviewed_sha256.as_str()))
                .or_insert(carry.saved_sha256.as_str());
        }
        Self { by_id_sha, carried }
    }

    pub(super) fn parser_version(&self, id: &str, hash: &str) -> Option<&'a ParserSnapshot> {
        let saved = self.carried.get(&(id, hash)).copied().unwrap_or(hash);
        self.by_id_sha.get(&(id, saved)).copied()
    }

    pub(super) fn contains_exact(&self, id: &str, saved_sha256: &str) -> bool {
        self.by_id_sha.contains_key(&(id, saved_sha256))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::{Cloud, EnvironmentId};
    use serde_json::json;

    #[test]
    fn sliced_pack_matches_full_pack_for_field_coverage() {
        let env = EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "search-all".into(),
        };
        let created = "2026-01-03T00:00:00Z";
        let window = "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z";
        let pack = Pack::new(
            env,
            created.into(),
            PackData {
                provenance: vec![
                    json!({"id":"prov:s1","source_type":"ngsiem-api","canonical_source":"s1","retrieved_at":"2026-01-02T12:00:00Z","redaction_status":"sanitized","coverage_status":"complete","observation_window":window}),
                    json!({"id":"prov:s2","source_type":"ngsiem-api","canonical_source":"s2","retrieved_at":"2026-01-02T12:00:00Z","redaction_status":"sanitized","coverage_status":"partial","observation_window":window}),
                ],
                sources: vec![
                    json!({"id":"env:source:s1","kind":"source","name":"S1","inventory_status":"inventoried","selectors":{"repo":"r1","type":"t1"},"evidence":{"observed":true,"observation_window":window},"provenance_ids":["prov:s1"]}),
                    json!({"id":"env:source:s2","kind":"source","name":"S2","inventory_status":"inventoried","selectors":{"repo":"r2","type":"t2"},"evidence":{"observed":true,"observation_window":window},"provenance_ids":["prov:s2"]}),
                ],
                fields: vec![
                    json!({"id":"env:field:f1","source_id":"env:source:s1","path":"a","data_type":"string","evidence_kind":"observed","is_tag":false,"coverage":{"observed":true,"rate":1.0},"observation_window":window,"provenance_ids":["prov:s1"]}),
                    json!({"id":"env:field:f2","source_id":"env:source:s1","path":"b","data_type":"string","evidence_kind":"observed","is_tag":false,"coverage":{"observed":false,"rate":0.0},"observation_window":window,"provenance_ids":["prov:s1"]}),
                    json!({"id":"env:field:f3","source_id":"env:source:s2","path":"c","data_type":"string","evidence_kind":"documented","is_tag":false,"provenance_ids":["prov:s2"]}),
                ],
                values: vec![
                    json!({"id":"env:value:v1","field_id":"env:field:f1","value_kind":"sample","vocabulary":"sampled","value":"x","evidence_kind":"observed","provenance_ids":["prov:s1"]}),
                ],
                ..Default::default()
            },
        )
        .unwrap();
        let needed = HashSet::from([(Some("r1"), Some("t1")), (Some("r2"), Some("t2"))]);
        let indexed = IndexedPack::build(&pack, &needed);
        for (repo, typ, sid) in [("r1", "t1", "env:source:s1"), ("r2", "t2", "env:source:s2")] {
            let scope = Scope {
                repo: Some(repo.into()),
                type_: Some(typ.into()),
                event: None,
            };
            let sliced = indexed.source(&scope).unwrap();
            let raw_source = pack
                .data
                .sources
                .iter()
                .filter_map(|s| environment::source(s).ok())
                .find(|s| s.id == sid)
                .unwrap();
            let mut full_fields = BTreeMap::new();
            let full_listing = super::super::field_coverage::apply_pack_source_fields(
                &pack,
                &raw_source,
                true,
                None,
                &mut full_fields,
            );
            let mut sliced_fields = BTreeMap::new();
            let sliced_listing = super::super::field_coverage::apply_pack_source_fields(
                &sliced.pack,
                &sliced.source,
                true,
                None,
                &mut sliced_fields,
            );
            assert_eq!(sliced_listing, full_listing);
            assert_eq!(
                serde_json::to_value(&sliced_fields).unwrap(),
                serde_json::to_value(&full_fields).unwrap()
            );
        }
    }

    #[test]
    fn json_sha256_matches_buffered_sha256() {
        let value = json!({"a": [1, 2, 3], "b": {"c": "hello", "d": true}});
        let expected = sha256_hex(&serde_json::to_vec(&value).unwrap());
        assert_eq!(environment::json_sha256(&value).unwrap(), expected);
    }

    #[test]
    fn hex_roundtrip_and_invalid_encoding() {
        let bytes: Vec<u8> = (0u8..=255).collect();
        let hex = encode_hex(&bytes);
        assert_eq!(decode_hex(&hex).unwrap(), bytes);
        assert_eq!(decode_hex("0A0f").unwrap(), vec![0x0a, 0x0f]);
        assert!(decode_hex("0").is_err());
        assert!(decode_hex("+a").is_err());
        assert!(decode_hex("zz").is_err());
    }

    #[test]
    fn validated_parsers_cache_detects_parser_mutations() {
        let now = "2026-01-02T00:00:00Z";
        let mut state = InventoryState::new(now).unwrap();
        let detail_raw = serde_json::to_vec(&json!({
            "resources": [{"id": "p1", "name": "P1", "script": "user := \"a\"", "fields_to_tag": []}]
        }))
        .unwrap();
        let page_raw = serde_json::to_vec(&json!({
            "resources": [{"ID": "p1", "Name": "P1"}],
            "meta": {"pagination": {"offset": 0, "limit": 100, "total": 1}}
        }))
        .unwrap();
        let page = ParserPage {
            offset: 0,
            limit: 100,
            snapshot: RawSnapshot::new(&page_raw, now).unwrap(),
        };
        let parsed = parse_parser_raw("p1", &detail_raw, now).unwrap();
        state
            .import_parser_inventory(vec![page], vec![parsed])
            .unwrap();

        let mut cache = state.validate_and_cache_parsers().unwrap();
        assert!(cache.matches(&state));
        state.validate_using_parser_cache(&mut cache).unwrap();

        // Mutating a parser's declarations invalidates the cache and fails validation.
        let mut tampered = state.clone();
        tampered.parsers[0].declarations.fields.push("bogus".into());
        assert!(!cache.matches(&tampered));
        assert!(tampered.validate_using_parser_cache(&mut cache).is_err());
    }
}
