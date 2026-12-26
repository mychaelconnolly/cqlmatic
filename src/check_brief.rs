//! Compact JSON rendering for `cqlmatic check --json --brief` and `--jsonl --brief`.
//!
//! Preserves outcomes, validation, exit semantics, query-specific diagnostics, acceptances,
//! and grounding requirements while omitting tenant identifiers, lifting invariant inventory
//! context once, and sharing bounded record-kind summaries across diagnostics and grounding.

use crate::inventory_cli::default_inventory;
use cqlmatic::contracts::{Analysis, Diagnostic, Severity};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MAX_RECORD_KIND_EXAMPLES: usize = 5;
const MAX_RECORD_KIND_EXAMPLE_BYTES: usize = 240;
const MAX_SINGLE_EXAMPLE_CHARS: usize = 160;
const MAX_SATISFIED_BASIS_ENTRIES: usize = 20;

const KNOWN_RECORD_KIND_GUIDANCE_PREFIXES: [&str; 4] = [
    "the exact #event_simpleName selector does not establish #event.dataset;",
    "this query can include these kinds;",
    "constrain one, group by it, or set accept_mixed_record_kinds",
    "other kinds may exist;",
];

const SINGLE_FULL_DETAIL: &str = "Re-run the same cqlmatic check command with --json and without --brief for full diagnostics, complete record-kind lists, and grounding.basis.";
const JSONL_FULL_DETAIL: &str = "Re-run the same cqlmatic check command with --jsonl and without --brief for full diagnostics, complete record-kind lists, and grounding.basis.";

/// Tracks invariant target and pending inventory context across rows in a `--brief` stream.
pub struct BriefStream {
    jsonl: bool,
    last_context: Option<Value>,
}

impl BriefStream {
    pub fn new(jsonl: bool) -> Self {
        Self {
            jsonl,
            last_context: None,
        }
    }

    pub fn render(&mut self, analysis: &Analysis) -> Value {
        let mut registry = RecordKindRegistry::default();
        let mut basis_record_kinds = BTreeMap::<String, Vec<String>>::new();
        for (key, value) in &analysis.grounding.basis {
            if let Some(source_id) = key.strip_suffix(":@record-kind") {
                let ids = registry.register_many(source_id, value);
                if !ids.is_empty() {
                    basis_record_kinds.insert(key.clone(), ids);
                }
            }
        }

        let context = extract_context(analysis);
        let mut grouped_record_kind_diags: Vec<GroupedRecordKindDiagnostic> = Vec::new();
        let mut grouped_index = BTreeMap::<(String, String, Vec<String>), usize>::new();
        let mut diagnostics = Vec::new();

        for d in &analysis.diagnostics {
            if d.severity == Severity::Info
                && matches!(
                    d.code.as_str(),
                    "CQL_QUICK_TARGET" | "CQL_INVENTORY_PENDING"
                )
            {
                continue;
            }
            if matches!(
                d.code.as_str(),
                "CQL_RECORD_KIND_NOTICE" | "CQL_RECORD_KIND_AMBIGUOUS"
            ) && let Some((source_prefix, rest)) = split_record_kind_prefix(&d.message)
            {
                let (ids, diag_sources) = resolve_diagnostic_record_kinds(
                    source_prefix,
                    rest,
                    &basis_record_kinds,
                    &mut registry,
                );
                if !ids.is_empty() {
                    let sev = severity_name(&d.severity).to_string();
                    let group_key = (d.code.clone(), sev.clone(), ids.clone());
                    if let Some(&idx) = grouped_index.get(&group_key) {
                        grouped_record_kind_diags[idx].sources.extend(diag_sources);
                    } else {
                        let idx = grouped_record_kind_diags.len();
                        grouped_record_kind_diags.push(GroupedRecordKindDiagnostic {
                            code: d.code.clone(),
                            severity: sev,
                            record_kinds: ids,
                            sources: diag_sources,
                        });
                        grouped_index.insert(group_key, idx);
                    }
                    continue;
                }
            }
            diagnostics.push(render_diagnostic(d));
        }

        for group in grouped_record_kind_diags {
            let sources: Vec<String> = group.sources.into_iter().collect();
            let message = registry.summarize_diagnostic(&group.code, &group.record_kinds, &sources);
            diagnostics.push(json!({
                "code": group.code,
                "severity": group.severity,
                "message": message,
                "record_kinds": group.record_kinds,
                "sources": sources,
            }));
        }

        let missing: Vec<String> = analysis
            .grounding
            .missing
            .iter()
            .map(|item| compact_missing_item(item, &basis_record_kinds, &mut registry))
            .collect();

        let (basis, omitted_basis_count) = compact_basis(
            &analysis.grounding.basis,
            &basis_record_kinds,
            &analysis.grounding.missing,
            &analysis.grounding.conflicting,
            &analysis.grounding.stale,
        );

        let mut grounding = Map::new();
        grounding.insert(
            "policy".into(),
            serde_json::to_value(&analysis.grounding.policy).expect("policy serializes"),
        );
        grounding.insert("missing".into(), json!(missing));
        grounding.insert("conflicting".into(), json!(&analysis.grounding.conflicting));
        grounding.insert("stale".into(), json!(&analysis.grounding.stale));
        if !analysis.grounding.values_not_compared.is_empty() {
            grounding.insert(
                "values_not_compared".into(),
                json!(&analysis.grounding.values_not_compared),
            );
        }
        if let Some(line) = cqlmatic::app::map_last_observed(&analysis.grounding) {
            grounding.insert("map_last_observed".into(), json!(line));
        }
        grounding.insert("basis".into(), Value::Object(basis));
        if omitted_basis_count > 0 {
            grounding.insert("omitted_basis_count".into(), json!(omitted_basis_count));
        }

        let mut out = Map::new();
        out.insert("schema_version".into(), json!(analysis.schema_version));
        out.insert("brief".into(), json!(true));
        if let Some(id) = &analysis.id {
            out.insert("id".into(), json!(id));
        }
        out.insert(
            "outcome".into(),
            serde_json::to_value(&analysis.outcome).expect("outcome serializes"),
        );
        out.insert(
            "validation".into(),
            serde_json::to_value(&analysis.validation).expect("validation serializes"),
        );

        match context {
            Some(ctx) => {
                if self.jsonl && self.last_context.as_ref() == Some(&ctx) {
                    out.insert("context_unchanged".into(), json!(true));
                } else {
                    if self.jsonl {
                        self.last_context = Some(ctx.clone());
                    }
                    out.insert("context".into(), ctx);
                }
            }
            None => {
                if self.jsonl && self.last_context.is_some() {
                    self.last_context = None;
                    out.insert("context".into(), Value::Null);
                }
            }
        }

        out.insert("grounding".into(), Value::Object(grounding));
        let record_kinds = registry.into_json();
        if !record_kinds.is_empty() {
            out.insert("record_kinds".into(), Value::Array(record_kinds));
        }
        if !analysis.interpretation.assumptions.is_empty() {
            out.insert(
                "assumptions".into(),
                json!(&analysis.interpretation.assumptions),
            );
        }
        out.insert("diagnostics".into(), Value::Array(diagnostics));
        out.insert(
            "full_detail".into(),
            json!(if self.jsonl {
                JSONL_FULL_DETAIL
            } else {
                SINGLE_FULL_DETAIL
            }),
        );
        Value::Object(out)
    }
}

struct GroupedRecordKindDiagnostic {
    code: String,
    severity: String,
    record_kinds: Vec<String>,
    sources: BTreeSet<String>,
}

fn severity_name(severity: &Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "info",
    }
}

/// Renders one non-lifted diagnostic, clarifying unknown platform versions as unverified
/// without recommending rewriting a supported function.
fn render_diagnostic(d: &Diagnostic) -> Value {
    let message = if d.code == "CQL_TARGET_REQUIREMENT" && d.severity == Severity::Info {
        format_version_requirement(&d.message).unwrap_or_else(|| d.message.clone())
    } else {
        default_inventory::brief_message(d).unwrap_or_else(|| d.message.clone())
    };
    let mut obj = Map::new();
    obj.insert("code".into(), json!(&d.code));
    obj.insert("severity".into(), json!(severity_name(&d.severity)));
    obj.insert("message".into(), json!(message));
    if let Some(span) = &d.span {
        obj.insert(
            "span".into(),
            serde_json::to_value(span).expect("span serializes"),
        );
    }
    if let Some(pointer) = &d.pointer {
        obj.insert("pointer".into(), json!(pointer));
    }
    if let Some(reference) = &d.reference {
        obj.insert("reference".into(), json!(reference));
    }
    Value::Object(obj)
}

fn format_version_requirement(message: &str) -> Option<String> {
    let (func, rest) = message.split_once(" requires target support documented from version ")?;
    let version =
        rest.strip_suffix(". Availability has not been confirmed for the selected target.")?;
    if func.is_empty() || version.is_empty() {
        return None;
    }
    Some(format!(
        "{func}: target platform version is unverified (documented from version {version}); no mismatch is known."
    ))
}

/// Extracts invariant target/pack/pending context while omitting any tenant identifier.
fn extract_context(analysis: &Analysis) -> Option<Value> {
    let mut ctx = Map::new();
    for d in &analysis.diagnostics {
        if d.severity != Severity::Info {
            continue;
        }
        if d.code == "CQL_QUICK_TARGET" {
            if let Some((mode, cloud, view)) = parse_quick_target(&d.message) {
                if let Some(mode) = mode {
                    ctx.insert("inventory_mode".into(), json!(mode));
                }
                if let Some(cloud) = cloud {
                    ctx.insert("cloud".into(), json!(cloud));
                }
                if let Some(view) = view {
                    ctx.insert("view".into(), json!(view));
                }
            }
        } else if d.code == "CQL_INVENTORY_PENDING" {
            let mut pending = Map::new();
            if let Some(sources) = parse_pending_sources(&d.message) {
                pending.insert("sources".into(), json!(sources));
            }
            pending.insert("notice".into(), json!(&d.message));
            ctx.insert("pending_inventory".into(), Value::Object(pending));
        }
    }
    if let Some(pack_id) = &analysis.grounding.pack_id {
        ctx.insert("pack_id".into(), json!(pack_id));
    }
    (!ctx.is_empty()).then_some(Value::Object(ctx))
}

/// Parses `Confirmed <Mode> inventory target supplied: {"cloud":"...","tenant":"...","view":"..."}.`
/// and intentionally discards `tenant`.
fn parse_quick_target(message: &str) -> Option<(Option<String>, Option<String>, Option<String>)> {
    let rest = message.strip_prefix("Confirmed ")?;
    let (mode, payload) = rest.split_once(" inventory target supplied:")?;
    let mode = (!mode.trim().is_empty()).then(|| mode.trim().to_string());
    let json_text = payload.trim().trim_end_matches('.');
    let parsed = serde_json::from_str::<Value>(json_text).ok();
    let cloud = parsed
        .as_ref()
        .and_then(|v| v.get("cloud"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let view = parsed
        .as_ref()
        .and_then(|v| v.get("view"))
        .and_then(Value::as_str)
        .map(str::to_string);
    Some((mode, cloud, view))
}

fn parse_pending_sources(message: &str) -> Option<u64> {
    let (_, after_for) = message.split_once(" for ")?;
    let digits = after_for.split_whitespace().next()?;
    digits.parse::<u64>().ok()
}

fn split_record_kind_prefix(text: &str) -> Option<(&str, &str)> {
    text.split_once(":@record-kind: ")
}

fn parse_record_kind_source_ids(prefix: &str) -> Vec<&str> {
    let trimmed = prefix.split_once(" (+").map_or(prefix, |(head, _)| head);
    trimmed
        .split(", ")
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .collect()
}

fn resolve_diagnostic_record_kinds(
    source_prefix: &str,
    rest: &str,
    basis_record_kinds: &BTreeMap<String, Vec<String>>,
    registry: &mut RecordKindRegistry,
) -> (Vec<String>, BTreeSet<String>) {
    let source_ids = parse_record_kind_source_ids(source_prefix);
    let mut from_basis = Vec::new();
    for source_id in &source_ids {
        let key = format!("{source_id}:@record-kind");
        if let Some(ids) = basis_record_kinds.get(&key) {
            for id in ids {
                if !from_basis.contains(id) {
                    from_basis.push(id.clone());
                }
            }
        }
    }
    if !from_basis.is_empty() {
        let mut sources = registry.sources_for(&from_basis);
        if sources.is_empty() {
            sources.extend(source_ids.into_iter().map(str::to_string));
        }
        return (from_basis, sources);
    }
    let mut ids = Vec::new();
    let mut sources = BTreeSet::new();
    for source_id in source_ids {
        let registered = registry.register_many(source_id, rest);
        if !registered.is_empty() {
            sources.insert(source_id.to_string());
            for id in registered {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
    }
    (ids, sources)
}

fn compact_missing_item(
    item: &str,
    basis_record_kinds: &BTreeMap<String, Vec<String>>,
    registry: &mut RecordKindRegistry,
) -> String {
    let Some((source_id, rest)) = split_record_kind_prefix(item) else {
        return item.to_string();
    };
    let basis_key = format!("{source_id}:@record-kind");
    let ids = basis_record_kinds
        .get(&basis_key)
        .cloned()
        .unwrap_or_else(|| registry.register_many(source_id, rest));
    if ids.is_empty() {
        return item.to_string();
    }
    let summary = registry.short_ref_label(&ids);
    format!(
        "{source_id}:@record-kind (see record_kinds[{}]: {summary})",
        ids.join(", ")
    )
}

fn compact_basis(
    basis: &BTreeMap<String, String>,
    basis_record_kinds: &BTreeMap<String, Vec<String>>,
    missing: &[String],
    conflicting: &[String],
    stale: &[String],
) -> (Map<String, Value>, usize) {
    let mut required_keys = BTreeSet::<&str>::new();
    for item in missing.iter().chain(conflicting).chain(stale) {
        required_keys.insert(item.as_str());
        if let Some((prefix, _)) = item.split_once(": ") {
            required_keys.insert(prefix);
        }
    }
    let mut out = Map::new();
    let mut satisfied_kept = 0usize;
    let mut omitted = 0usize;
    for (key, value) in basis {
        if let Some(ids) = basis_record_kinds.get(key) {
            out.insert(
                key.clone(),
                json!(format!("see record_kinds[{}]", ids.join(", "))),
            );
        } else if required_keys.contains(key.as_str()) {
            out.insert(key.clone(), json!(value));
        } else if satisfied_kept < MAX_SATISFIED_BASIS_ENTRIES {
            satisfied_kept += 1;
            out.insert(key.clone(), json!(value));
        } else {
            omitted += 1;
        }
    }
    (out, omitted)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RecordKindKey {
    field: String,
    truncated: bool,
    visible_raw: String,
    guidance: String,
    nested_scope: Option<String>,
}

struct RecordKindEntry {
    id: String,
    field: String,
    truncated: bool,
    sources: BTreeSet<String>,
    visible_count: usize,
    examples: Vec<String>,
    omitted_count: usize,
    guidance: String,
    nested_scope: Option<String>,
}

#[derive(Default)]
struct RecordKindRegistry {
    index: BTreeMap<RecordKindKey, usize>,
    id_lookup: BTreeMap<String, usize>,
    entries: Vec<RecordKindEntry>,
}

impl RecordKindRegistry {
    fn register_many(&mut self, source_id: &str, evidence: &str) -> Vec<String> {
        let mut ids = Vec::new();
        for segment in split_record_kind_segments(evidence) {
            let Some(parsed) = parse_record_kind_segment(segment) else {
                return Vec::new();
            };
            let id = self.register_one(source_id, parsed);
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        ids
    }

    fn register_one(&mut self, source_id: &str, parsed: ParsedRecordKind) -> String {
        let key = RecordKindKey {
            field: parsed.field.clone(),
            truncated: parsed.truncated,
            visible_raw: parsed.visible_raw,
            guidance: parsed.guidance.clone(),
            nested_scope: parsed.nested_scope.clone(),
        };
        if let Some(&idx) = self.index.get(&key) {
            self.entries[idx].sources.insert(source_id.to_string());
            return self.entries[idx].id.clone();
        }
        let idx = self.entries.len();
        let id = format!("rk-{}", idx + 1);
        let visible_count = parsed.values.len();
        let examples = bound_examples(&parsed.values);
        let omitted_count = visible_count.saturating_sub(examples.len());
        let mut sources = BTreeSet::new();
        sources.insert(source_id.to_string());
        self.entries.push(RecordKindEntry {
            id: id.clone(),
            field: parsed.field,
            truncated: parsed.truncated,
            sources,
            visible_count,
            examples,
            omitted_count,
            guidance: parsed.guidance,
            nested_scope: parsed.nested_scope,
        });
        self.index.insert(key, idx);
        self.id_lookup.insert(id.clone(), idx);
        id
    }

    fn sources_for(&self, ids: &[String]) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for id in ids {
            if let Some(&idx) = self.id_lookup.get(id) {
                out.extend(self.entries[idx].sources.iter().cloned());
            }
        }
        out
    }

    fn short_ref_label(&self, ids: &[String]) -> String {
        ids.iter()
            .filter_map(|id| self.id_lookup.get(id).map(|&idx| &self.entries[idx]))
            .map(|entry| {
                let mut label = format!("{}, {} visible", entry.field, entry.visible_count);
                if entry.truncated {
                    label.push_str(", truncated");
                }
                label
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn summarize_diagnostic(&self, code: &str, ids: &[String], sources: &[String]) -> String {
        let entries: Vec<&RecordKindEntry> = ids
            .iter()
            .filter_map(|id| self.id_lookup.get(id).map(|&idx| &self.entries[idx]))
            .collect();
        if entries.len() == 1 {
            let entry = entries[0];
            let heading = if entry.truncated {
                "Record-kind facet truncated"
            } else if code == "CQL_RECORD_KIND_AMBIGUOUS" {
                "Ambiguous record kinds"
            } else {
                "Multiple record kinds observed"
            };
            let mut detail = format!(
                "{heading} on {} across {} source(s) ({} visible",
                entry.field,
                source_count(sources),
                entry.visible_count
            );
            if entry.truncated {
                detail.push_str("; other kinds may exist");
            }
            if !entry.examples.is_empty() {
                detail.push_str("; e.g. ");
                detail.push_str(&entry.examples.join(", "));
            }
            if entry.omitted_count > 0 {
                detail.push_str(&format!("; {} omitted", entry.omitted_count));
            }
            detail.push_str("). ");
            if code == "CQL_RECORD_KIND_AMBIGUOUS" {
                detail.push_str(&entry.guidance);
                detail.push_str(". ");
            }
            detail.push_str(&format!("See record_kinds[{}].", entry.id));
            return detail;
        }
        let summary = self.short_ref_label(ids);
        let heading = if code == "CQL_RECORD_KIND_AMBIGUOUS" {
            "Ambiguous record kinds"
        } else {
            "Multiple record kinds observed"
        };
        format!(
            "{heading} across {} source(s) ({summary}). See record_kinds[{}].",
            source_count(sources),
            ids.join(", ")
        )
    }

    fn into_json(self) -> Vec<Value> {
        self.entries
            .into_iter()
            .map(|entry| {
                let sources: Vec<String> = entry.sources.into_iter().collect();
                let mut obj = Map::new();
                obj.insert("id".into(), json!(entry.id));
                obj.insert("field".into(), json!(entry.field));
                obj.insert("truncated".into(), json!(entry.truncated));
                obj.insert("sources".into(), json!(sources));
                obj.insert("visible_count".into(), json!(entry.visible_count));
                obj.insert("examples".into(), json!(entry.examples));
                obj.insert("omitted_count".into(), json!(entry.omitted_count));
                obj.insert("guidance".into(), json!(entry.guidance));
                if let Some(scope) = entry.nested_scope {
                    obj.insert("nested_scope".into(), json!(scope));
                }
                Value::Object(obj)
            })
            .collect()
    }
}

/// One entry can stand for several sources, such as `example:* (12 sources)`.
fn source_count(sources: &[String]) -> usize {
    sources
        .iter()
        .map(|source| {
            source
                .strip_suffix(" sources)")
                .and_then(|source| source.rsplit_once(" ("))
                .and_then(|(_, count)| count.parse().ok())
                .unwrap_or(1)
        })
        .sum()
}

struct ParsedRecordKind {
    field: String,
    truncated: bool,
    visible_raw: String,
    values: Vec<String>,
    guidance: String,
    nested_scope: Option<String>,
}

/// Splits `" | "`-joined record-kind basis entries only at genuine record-kind prefixes.
fn split_record_kind_segments(text: &str) -> Vec<&str> {
    const MARKERS: [&str; 2] = [
        " | multiple record kinds observed (",
        " | record-kind facet truncated (",
    ];
    let mut segments = Vec::new();
    let mut start = 0;
    let mut cursor = 0;
    while cursor < text.len() {
        let next_split = MARKERS
            .iter()
            .filter_map(|marker| text[cursor..].find(marker).map(|pos| cursor + pos))
            .min();
        let Some(split_pos) = next_split else {
            break;
        };
        segments.push(&text[start..split_pos]);
        start = split_pos + 3; // skip " | "
        cursor = start;
    }
    if start < text.len() {
        segments.push(&text[start..]);
    }
    segments
}

fn parse_record_kind_segment(segment: &str) -> Option<ParsedRecordKind> {
    let (truncated, rest) =
        if let Some(rest) = segment.strip_prefix("record-kind facet truncated (") {
            (true, rest)
        } else {
            (
                false,
                segment.strip_prefix("multiple record kinds observed (")?,
            )
        };
    let (field, after_field) = rest.split_once(": ")?;
    if field.is_empty() {
        return None;
    }
    let (visible_raw, tail) = if truncated {
        after_field.rsplit_once("); other kinds may exist; ")?
    } else {
        split_visible_and_guidance(after_field)?
    };
    let (guidance, nested_scope) = match tail.rsplit_once("; nested query scope ") {
        Some((g, scope)) => (g.to_string(), Some(scope.to_string())),
        None => (tail.to_string(), None),
    };
    let values = if visible_raw.is_empty() {
        Vec::new()
    } else {
        visible_raw.split(", ").map(str::to_string).collect()
    };
    Some(ParsedRecordKind {
        field: field.to_string(),
        truncated,
        visible_raw: visible_raw.to_string(),
        values,
        guidance,
        nested_scope,
    })
}

fn split_visible_and_guidance(after_field: &str) -> Option<(&str, &str)> {
    for prefix in KNOWN_RECORD_KIND_GUIDANCE_PREFIXES {
        let needle = format!("); {prefix}");
        if let Some(pos) = after_field.rfind(&needle) {
            return Some((&after_field[..pos], &after_field[pos + 3..]));
        }
    }
    after_field.rsplit_once("); ")
}

fn bound_examples(values: &[String]) -> Vec<String> {
    let mut examples = Vec::new();
    let mut bytes = 0usize;
    for value in values.iter().take(MAX_RECORD_KIND_EXAMPLES) {
        let clipped = clip_example(value);
        if !examples.is_empty() && bytes + clipped.len() > MAX_RECORD_KIND_EXAMPLE_BYTES {
            break;
        }
        bytes += clipped.len();
        examples.push(clipped);
    }
    examples
}

fn clip_example(value: &str) -> String {
    if value.chars().count() <= MAX_SINGLE_EXAMPLE_CHARS {
        return value.to_string();
    }
    let prefix: String = value.chars().take(MAX_SINGLE_EXAMPLE_CHARS - 3).collect();
    format!("{prefix}...")
}

#[cfg(test)]
mod tests {
    use super::*;
    use cqlmatic::contracts::{
        Acceptance, Grounding, GroundingPolicy, Interpretation, Outcome, Validation,
    };

    fn sample_analysis() -> Analysis {
        Analysis {
            schema_version: 1,
            id: None,
            outcome: Outcome::Ready,
            query: None,
            validation: Validation {
                status: Acceptance::Accepted,
                profile_id: "cqlmatic-ngsiem-core-v3".into(),
                execution: "not-run".into(),
            },
            grounding: Grounding {
                policy: GroundingPolicy::default(),
                pack_id: Some("a".repeat(64)),
                basis: BTreeMap::new(),
                missing: vec![],
                conflicting: vec![],
                stale: vec![],
                values_not_compared: vec![],
                mapped_sources: vec![],
            },
            interpretation: Interpretation {
                path: "raw-cql".into(),
                plan: None,
                assumptions: vec![],
            },
            diagnostics: vec![],
        }
    }

    #[test]
    fn quick_target_omits_tenant_and_lifts_pending_once() {
        let mut analysis = sample_analysis();
        let tenant = "0123456789abcdef0123456789abcdef";
        let mut target = Diagnostic::error(
            "CQL_QUICK_TARGET",
            format!(
                "Confirmed Quick inventory target supplied: {{\"cloud\":\"us1\",\"tenant\":\"{tenant}\",\"view\":\"search-all\"}}."
            ),
        );
        target.severity = Severity::Info;
        let mut pending = Diagnostic::error(
            "CQL_INVENTORY_PENDING",
            "Inventory work awaits acknowledgement for 3 source(s). Inventory now or defer through Settings; Settings * remains until the work is resolved.",
        );
        pending.severity = Severity::Info;
        analysis.diagnostics.push(target);
        analysis.diagnostics.push(pending);

        let mut stream = BriefStream::new(true);
        let first = stream.render(&analysis);
        let serialized = serde_json::to_string(&first).unwrap();
        assert!(!serialized.contains(tenant), "{serialized}");
        assert_eq!(first["context"]["inventory_mode"], "Quick");
        assert_eq!(first["context"]["cloud"], "us1");
        assert_eq!(first["context"]["view"], "search-all");
        assert_eq!(first["context"]["pending_inventory"]["sources"], 3);
        assert!(first["diagnostics"].as_array().unwrap().is_empty());

        let second = stream.render(&analysis);
        assert_eq!(second["context_unchanged"], true);
        assert!(second.get("context").is_none());
    }

    #[test]
    fn repeated_wide_record_kinds_collapse_below_four_kib() {
        let mut analysis = sample_analysis();
        let values: Vec<String> = (0..320)
            .map(|i| format!("aws.cloudtrail.service.{i:03}"))
            .collect();
        let visible = values.join(", ");
        assert!(visible.len() >= 7_200, "len={}", visible.len());
        let evidence = format!(
            "multiple record kinds observed (#event.dataset: {visible}); this query can include these kinds; filter or group by the kind field when you need separate results"
        );
        for src in ["env:repo:wide_cloudtrail", "env:type:shared"] {
            analysis
                .grounding
                .basis
                .insert(format!("{src}:@record-kind"), evidence.clone());
            let mut notice = Diagnostic::error(
                "CQL_RECORD_KIND_NOTICE",
                format!("{src}:@record-kind: {evidence}"),
            );
            notice.severity = Severity::Info;
            analysis.diagnostics.push(notice);
        }

        let mut stream = BriefStream::new(false);
        let brief = stream.render(&analysis);
        let bytes = serde_json::to_vec(&brief).unwrap();
        assert!(
            bytes.len() <= 4_096,
            "expected <= 4096 bytes, got {}",
            bytes.len()
        );
        let kinds = brief["record_kinds"].as_array().unwrap();
        assert_eq!(kinds.len(), 1);
        assert_eq!(kinds[0]["id"], "rk-1");
        assert_eq!(kinds[0]["visible_count"], 320);
        assert_eq!(kinds[0]["examples"].as_array().unwrap().len(), 5);
        assert_eq!(kinds[0]["omitted_count"], 315);
        assert_eq!(
            kinds[0]["sources"],
            json!(["env:repo:wide_cloudtrail", "env:type:shared"])
        );
        assert_eq!(
            brief["grounding"]["basis"]["env:repo:wide_cloudtrail:@record-kind"],
            "see record_kinds[rk-1]"
        );
        assert_eq!(
            brief["grounding"]["basis"]["env:type:shared:@record-kind"],
            "see record_kinds[rk-1]"
        );
        assert_eq!(brief["diagnostics"].as_array().unwrap().len(), 1);
        assert_eq!(brief["diagnostics"][0]["code"], "CQL_RECORD_KIND_NOTICE");
        assert_eq!(brief["diagnostics"][0]["record_kinds"], json!(["rk-1"]));
    }

    #[test]
    fn unknown_platform_version_is_described_as_unverified_without_rewrite_advice() {
        let mut analysis = sample_analysis();
        let mut req = Diagnostic::error(
            "CQL_TARGET_REQUIREMENT",
            "if requires target support documented from version 1.132. Availability has not been confirmed for the selected target.",
        );
        req.severity = Severity::Info;
        analysis.diagnostics.push(req);

        let mut stream = BriefStream::new(false);
        let brief = stream.render(&analysis);
        let msg = brief["diagnostics"][0]["message"].as_str().unwrap();
        assert!(msg.contains("unverified"), "{msg}");
        assert!(!msg.to_lowercase().contains("rewrite"), "{msg}");
    }

    #[test]
    fn deduplicated_bounded_record_kind_diagnostics_reuse_full_basis_registry_entries() {
        let mut analysis = sample_analysis();
        let values: Vec<String> = (0..120)
            .map(|i| format!("service.dataset.{i:03}"))
            .collect();
        let visible = values.join(", ");
        let full_evidence = format!(
            "multiple record kinds observed (#event.dataset: {visible}); this query can include these kinds; filter or group by the kind field when you need separate results"
        );
        for src in [
            "env:repo:wide:a",
            "env:repo:wide:b",
            "env:repo:wide:c",
            "env:repo:wide:d",
        ] {
            analysis
                .grounding
                .basis
                .insert(format!("{src}:@record-kind"), full_evidence.clone());
        }
        let mut notice = Diagnostic::error(
            "CQL_RECORD_KIND_NOTICE",
            "env:repo:wide:a, env:repo:wide:b, env:repo:wide:c (+1 more sources):@record-kind: multiple record kinds observed (#event.dataset: service.dataset.000, service.dataset.001, service.dataset.002, service.dataset.003, service.dataset.004; +115 more; inspect with cqlmatic env inspect or check grounding.basis for the full list); this query can include these kinds; filter or group by the kind field when you need separate results",
        );
        notice.severity = Severity::Info;
        analysis.diagnostics.push(notice);

        let mut stream = BriefStream::new(false);
        let brief = stream.render(&analysis);
        let kinds = brief["record_kinds"].as_array().unwrap();
        assert_eq!(kinds.len(), 1, "{brief}");
        assert_eq!(kinds[0]["visible_count"], 120);
        assert_eq!(kinds[0]["omitted_count"], 115);
        assert_eq!(
            kinds[0]["sources"],
            json!([
                "env:repo:wide:a",
                "env:repo:wide:b",
                "env:repo:wide:c",
                "env:repo:wide:d"
            ])
        );
        assert_eq!(brief["diagnostics"].as_array().unwrap().len(), 1);
        assert_eq!(brief["diagnostics"][0]["record_kinds"], json!(["rk-1"]));
        assert_eq!(
            brief["diagnostics"][0]["sources"],
            json!([
                "env:repo:wide:a",
                "env:repo:wide:b",
                "env:repo:wide:c",
                "env:repo:wide:d"
            ])
        );
    }
}
