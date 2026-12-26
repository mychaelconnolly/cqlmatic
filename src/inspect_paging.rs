//! Filtered field paging, stable ordering, continuation binding, and actionable pointers
//! for `cqlmatic env inspect`.

use crate::capture_cli;
use cqlmatic::{contracts::Diagnostic, environment::Pack, sha256_hex};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

const CONTINUATION_PREFIX: &str = "v1:";

/// Clap value parser for `env inspect --limit` that teaches working commands when out of range.
pub fn parse_limit(raw: &str) -> Result<u32, String> {
    let value: u32 = raw.parse().map_err(|_| {
        format!(
            "'{raw}' is not a valid page size in 1..=100. Keep --limit in 1..=100 and page with --offset and --continuation, or use `cqlmatic env inspect --source <id> --full` with the same FILE or --state to return all matching records in the pack layout (under data.*)."
        )
    })?;
    if (1..=100).contains(&value) {
        Ok(value)
    } else {
        Err(format!(
            "{value} is not in 1..=100. Keep --limit in 1..=100 and page with --offset and --continuation, or use `cqlmatic env inspect --source <id> --full` with the same FILE or --state to return all matching records without the limit (pack layout under data.*, not compact fields[]/values[])."
        ))
    }
}

pub struct InspectPagingFlags<'a> {
    pub summary: bool,
    pub full: bool,
    pub source: Option<&'a str>,
    pub field: Option<&'a str>,
    pub offset: Option<usize>,
    pub continuation: Option<&'a str>,
}

/// Validates incompatible flag combinations before opening or filtering a pack.
pub fn validate_flags(flags: &InspectPagingFlags<'_>) -> Result<(), Diagnostic> {
    let has_paging = flags.offset.is_some() || flags.continuation.is_some();
    if flags.summary {
        if flags.full || flags.field.is_some() || flags.source.is_some() {
            return Err(Diagnostic::error(
                "CLI_INPUT",
                "--summary is an overview; use --full, --field, or --source for details.",
            ));
        }
        if has_paging {
            return Err(Diagnostic::error(
                "CLI_INPUT",
                "--offset and --continuation apply only to compact filtered inspection (with --source or --field), not --summary.",
            ));
        }
        return Ok(());
    }
    if flags.full && has_paging {
        return Err(Diagnostic::error(
            "CLI_INPUT",
            "--offset and --continuation cannot be combined with --full; --full already returns all matching records in the pack layout under data.*.",
        ));
    }
    if flags.source.is_none() && flags.field.is_none() && has_paging {
        return Err(Diagnostic::error(
            "CLI_INPUT",
            "--offset and --continuation require --source or --field.",
        ));
    }
    if flags.continuation.is_some() && flags.offset.is_none() {
        return Err(Diagnostic::error(
            "CLI_INPUT",
            "--continuation requires --offset N (for example the next_offset returned by the previous page).",
        ));
    }
    if flags.offset.unwrap_or(0) > 0 && flags.continuation.is_none() {
        return Err(Diagnostic::error(
            "CLI_INPUT",
            "Field paging past offset 0 requires --continuation TOKEN from the previous page so a changed pack or filter forces a restart from offset 0. Start at --offset 0, or use `cqlmatic env inspect --source <id> --full` with the same FILE or --state to return all matching records in the pack layout under data.*.",
        ));
    }
    Ok(())
}

/// Computes the deterministic continuation token binding one snapshot digest and filter pair.
pub fn continuation_token(pack_digest: &str, source: Option<&str>, field: Option<&str>) -> String {
    let filter_bytes = serde_json::to_vec(&json!({"source": source, "field": field}))
        .expect("inspect filter serializes");
    let filter_digest = sha256_hex(&filter_bytes);
    format!("{CONTINUATION_PREFIX}{pack_digest}:{filter_digest}")
}

/// Verifies a supplied `--continuation` token against the opened pack and active filters.
pub fn verify_continuation(
    token: &str,
    pack_digest: &str,
    source: Option<&str>,
    field: Option<&str>,
) -> Result<(), Diagnostic> {
    let Some(rest) = token.strip_prefix(CONTINUATION_PREFIX) else {
        return Err(Diagnostic::error(
            "CLI_INPUT",
            "Invalid --continuation token. Pass the exact continuation value from the previous env inspect page, or restart from --offset 0.",
        ));
    };
    let Some((expected_pack, expected_filter)) = rest.split_once(':') else {
        return Err(Diagnostic::error(
            "CLI_INPUT",
            "Invalid --continuation token. Pass the exact continuation value from the previous env inspect page, or restart from --offset 0.",
        ));
    };
    let is_hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !is_hex64(expected_pack) || !is_hex64(expected_filter) {
        return Err(Diagnostic::error(
            "CLI_INPUT",
            "Invalid --continuation token. Pass the exact continuation value from the previous env inspect page, or restart from --offset 0.",
        ));
    }
    if expected_pack != pack_digest {
        return Err(Diagnostic::error(
            "CLI_INPUT",
            format!(
                "Pack snapshot changed since the previous page (continuation expects {expected_pack}, current snapshot is {pack_digest}). Restart field paging from --offset 0."
            ),
        ));
    }
    let current_filter = sha256_hex(
        &serde_json::to_vec(&json!({"source": source, "field": field}))
            .expect("inspect filter serializes"),
    );
    if expected_filter != current_filter {
        return Err(Diagnostic::error(
            "CLI_INPUT",
            "Filters (--source / --field) changed since the previous page. Reuse the original filters with this --continuation token, or restart from --offset 0.",
        ));
    }
    Ok(())
}

fn field_sort_key(row: &Value) -> (&str, &str, u8, &str) {
    let source_id = row["source_id"].as_str().unwrap_or("");
    let path = row["path"].as_str().unwrap_or("");
    let tag_rank = match row["is_tag"].as_bool() {
        Some(false) => 0,
        Some(true) => 1,
        None => 2,
    };
    let id = row["id"].as_str().unwrap_or("");
    (source_id, path, tag_rank, id)
}

fn value_sort_key(row: &Value) -> (&str, &str) {
    (
        row["field_id"].as_str().unwrap_or(""),
        row["id"].as_str().unwrap_or(""),
    )
}

/// What a filtered inspection reads. `input` is the pack file or `--state` of the call, written for
/// the shell, so that a printed command reads the same map.
#[derive(Clone, Copy)]
pub struct Selection<'a> {
    pub input: &'a str,
    pub source: Option<&'a str>,
    pub field: Option<&'a str>,
}

/// Whether a field record matches `--field`, in any ASCII letter case. A leading `#`, as a query
/// writes it, asks for tags. Most records keep a tag's name without it, and some do not say whether
/// the field is a tag.
pub fn field_matches(row: &Value, wanted: &str) -> bool {
    let (path, wanted) = (
        row["path"].as_str().map(str::to_ascii_lowercase),
        wanted.to_ascii_lowercase(),
    );
    path.is_some_and(|path| match wanted.strip_prefix('#') {
        Some(name) => {
            row["is_tag"] != false && path.strip_prefix('#').unwrap_or(&path).starts_with(name)
        }
        None => path.contains(&wanted),
    })
}

/// Builds the compact filtered inspection view with stable field ordering, offset paging,
/// snapshot/filter continuation binding, offset-independent matched value counts, and actionable pointers.
pub fn build_filtered_page(
    pack: &Pack,
    shapes: &BTreeMap<String, Vec<String>>,
    selection: Selection<'_>,
    limit: u32,
    offset: usize,
    continuation: Option<&str>,
) -> Result<Value, Diagnostic> {
    let Selection { source, field, .. } = selection;
    if let Some(token) = continuation {
        verify_continuation(token, &pack.content_digest, source, field)?;
    }

    let source_matches = |row: &Value| {
        source.is_none_or(|q| {
            row["id"].as_str() == Some(q)
                || row["name"].as_str() == Some(q)
                || row.pointer("/selectors/repo").and_then(Value::as_str) == Some(q)
        })
    };
    let field_matches = |row: &Value| field.is_none_or(|q| field_matches(row, q));

    let ids: BTreeSet<&str> = pack
        .data
        .sources
        .iter()
        .filter(|row| source_matches(row))
        .filter_map(|row| row["id"].as_str())
        .collect();

    let mut matched: Vec<&Value> = pack
        .data
        .fields
        .iter()
        .filter(|row| {
            row["source_id"].as_str().is_some_and(|id| ids.contains(id)) && field_matches(row)
        })
        .collect();
    matched.sort_by(|a, b| field_sort_key(a).cmp(&field_sort_key(b)));

    let matched_sources = if source.is_some() {
        ids.len()
    } else {
        matched
            .iter()
            .filter_map(|row| row["source_id"].as_str())
            .collect::<BTreeSet<_>>()
            .len()
    };

    let page_slice = matched
        .get(offset..)
        .map(|tail| &tail[..tail.len().min(limit as usize)])
        .unwrap_or(&[]);

    let shaped: Vec<Value> = page_slice
        .iter()
        .map(|row| {
            let mut row = (*row).clone();
            row["value_shapes"] = json!(
                row["id"]
                    .as_str()
                    .and_then(|id| shapes.get(id))
                    .cloned()
                    .unwrap_or_default()
            );
            row
        })
        .collect();

    fn field_ids<'a>(rows: &[&'a Value]) -> BTreeSet<&'a str> {
        rows.iter().filter_map(|row| row["id"].as_str()).collect()
    }
    let matched_ids = field_ids(&matched);
    let returned_ids = field_ids(page_slice);

    let mut matching_values: Vec<&Value> = pack
        .data
        .values
        .iter()
        .filter(|v| {
            v["field_id"]
                .as_str()
                .is_some_and(|id| matched_ids.contains(id))
        })
        .collect();
    matching_values.sort_by(|a, b| value_sort_key(a).cmp(&value_sort_key(b)));

    // Value counts cover every field matching the filter, independent of field offset.
    let matched_values = matching_values.len();
    let values: Vec<&Value> = matching_values
        .into_iter()
        .filter(|v| {
            v["field_id"]
                .as_str()
                .is_some_and(|id| returned_ids.contains(id))
        })
        .take(limit as usize)
        .collect();

    let matched_fields = matched.len();
    let omitted_fields = matched_fields - page_slice.len();
    let omitted_values = matched_values - values.len();
    let end = offset.saturating_add(page_slice.len());
    let remaining_fields = matched_fields.saturating_sub(end);
    let (next_offset, next_continuation) = if remaining_fields > 0 {
        (
            Some(end),
            Some(continuation_token(&pack.content_digest, source, field)),
        )
    } else {
        (None, None)
    };

    let mut out = Map::new();
    out.insert(
        "environment".into(),
        serde_json::to_value(&pack.environment).expect("environment serializes"),
    );
    out.insert("pack_id".into(), json!(&pack.content_digest));
    out.insert("source_pack_digest".into(), json!(&pack.content_digest));
    out.insert("filter".into(), json!({"source": source, "field": field}));
    out.insert("offset".into(), json!(offset));
    out.insert("limit".into(), json!(limit));
    out.insert("fields".into(), Value::Array(shaped));
    out.insert("values".into(), json!(values));
    out.insert("matched_sources".into(), json!(matched_sources));
    out.insert("matched_fields".into(), json!(matched_fields));
    out.insert("matched_values".into(), json!(matched_values));
    out.insert("omitted_fields".into(), json!(omitted_fields));
    out.insert("omitted_values".into(), json!(omitted_values));
    out.insert("remaining_fields".into(), json!(remaining_fields));
    out.insert("next_offset".into(), json!(next_offset));
    out.insert("continuation".into(), json!(next_continuation));

    if let Some(hint) = next_action_hint(
        selection,
        limit,
        remaining_fields,
        omitted_values,
        next_offset,
        next_continuation.as_deref(),
    ) {
        out.insert("next_action".into(), json!(hint));
    }

    Ok(Value::Object(out))
}

fn next_action_hint(
    selection: Selection<'_>,
    limit: u32,
    remaining_fields: usize,
    omitted_values: usize,
    next_offset: Option<usize>,
    continuation: Option<&str>,
) -> Option<String> {
    let Selection {
        input,
        source,
        field,
    } = selection;
    let mut command = format!("cqlmatic env inspect{input}");
    for (flag, value) in [("--source", source), ("--field", field)] {
        if let Some(value) = value {
            command.push(' ');
            command.push_str(&capture_cli::shell_flag(flag, value));
        }
    }
    if let (Some(next), Some(token)) = (next_offset, continuation) {
        Some(format!(
            "{remaining_fields} matching field(s) remain after this page. Continue with `{command} --limit {limit} --offset {next} --continuation {token}` (keep the same snapshot and filters), or retrieve all matching records without paging via `{command} --full` (--full returns the pack layout under data.sources/data.fields/data.values/data.provenance/data.annotations with filtered: true and source_pack_digest instead of compact fields[]/values[])."
        ))
    } else if omitted_values > 0 {
        Some(format!(
            "{omitted_values} matching value sample(s) are outside this page. Retrieve all matching records without the page limit via `{command} --full` (--full returns the pack layout under data.* with filtered: true and source_pack_digest instead of compact fields[]/values[])."
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cqlmatic::{
        contracts::{Cloud, EnvironmentId},
        environment::PackData,
    };

    const WIDE: Selection<'_> = Selection {
        input: "",
        source: Some("env:repo:wide"),
        field: None,
    };

    fn wide_pack(field_count: usize, tag_seed: &str) -> Pack {
        let mut fields = Vec::with_capacity(field_count);
        // Insert in reverse order to prove stable ordering does not depend on input order.
        for i in (0..field_count).rev() {
            let path = format!("f_{i:04}");
            fields.push(json!({
                "id": format!("env:field:wide:{path}"),
                "source_id": "env:repo:wide",
                "path": path,
                "data_type": "string",
                "is_tag": false,
                "evidence_kind": "observed",
                "coverage": {"observed": true},
                "provenance_ids": ["prov:wide"]
            }));
        }
        let values = vec![
            json!({
                "id": "env:value:wide:0",
                "field_id": "env:field:wide:f_0000",
                "value_kind": "sample",
                "vocabulary": "sampled",
                "evidence_kind": "observed",
                "provenance_ids": ["prov:wide"],
                "value": tag_seed
            }),
            json!({
                "id": "env:value:wide:1",
                "field_id": "env:field:wide:f_0000",
                "value_kind": "sample",
                "vocabulary": "sampled",
                "evidence_kind": "observed",
                "provenance_ids": ["prov:wide"],
                "value": "second"
            }),
        ];
        Pack::new(
            EnvironmentId {
                cloud: Cloud::Us1,
                tenant: "0".repeat(32),
                view: "search-all".into(),
            },
            "2026-01-02T00:00:00Z".into(),
            PackData {
                sources: vec![json!({
                    "id": "env:repo:wide",
                    "kind": "repo",
                    "name": "wide",
                    "selectors": {"repo": "wide"},
                    "inventory_status": "observed-only",
                    "evidence": {"observed": true},
                    "provenance_ids": ["prov:wide"]
                })],
                fields,
                values,
                provenance: vec![json!({
                    "id": "prov:wide",
                    "source_type": "ngsiem-api",
                    "canonical_source": "Synthetic wide source",
                    "retrieved_at": "2026-01-02T00:00:00Z",
                    "redaction_status": "none",
                    "coverage_status": "complete"
                })],
                annotations: vec![],
            },
        )
        .unwrap()
    }

    #[test]
    fn limit_range_error_teaches_full_and_offset() {
        let err = parse_limit("200").unwrap_err();
        assert!(err.contains("1..=100"), "{err}");
        assert!(err.contains("env inspect --source <id> --full"), "{err}");
        assert!(err.contains("--offset"), "{err}");
        assert!(err.contains("data.*"), "{err}");
        assert!(parse_limit("0").is_err());
        assert_eq!(parse_limit("1"), Ok(1));
        assert_eq!(parse_limit("100"), Ok(100));
    }

    #[test]
    fn paging_visits_every_field_once_and_keeps_matched_values_offset_independent() {
        let pack = wide_pack(121, "v1");
        let shapes = BTreeMap::new();
        let mut seen = Vec::new();
        let mut offset = 0usize;
        let mut continuation: Option<String> = None;

        loop {
            let page =
                build_filtered_page(&pack, &shapes, WIDE, 100, offset, continuation.as_deref())
                    .unwrap();
            assert!(page.get("content_digest").is_none());
            assert_eq!(page["source_pack_digest"], pack.content_digest);
            assert_eq!(page["matched_fields"], 121);
            assert_eq!(page["matched_values"], 2);
            for f in page["fields"].as_array().unwrap() {
                seen.push(f["path"].as_str().unwrap().to_string());
            }
            if let Some(next) = page["next_offset"].as_u64() {
                assert!(page["next_action"].as_str().unwrap().contains("--full"));
                offset = next as usize;
                continuation = Some(page["continuation"].as_str().unwrap().to_string());
            } else {
                assert!(page["continuation"].is_null());
                assert_eq!(page["remaining_fields"], 0);
                break;
            }
        }
        assert_eq!(seen.len(), 121);
        let expected: Vec<String> = (0..121).map(|i| format!("f_{i:04}")).collect();
        assert_eq!(seen, expected);
    }

    #[test]
    fn changed_pack_or_changed_filter_rejects_continuation() {
        let pack_a = wide_pack(121, "v1");
        let pack_b = wide_pack(121, "v2");
        assert_ne!(pack_a.content_digest, pack_b.content_digest);
        let shapes = BTreeMap::new();
        let page1 = build_filtered_page(&pack_a, &shapes, WIDE, 100, 0, None).unwrap();
        let token = page1["continuation"].as_str().unwrap();

        let err_pack =
            build_filtered_page(&pack_b, &shapes, WIDE, 100, 100, Some(token)).unwrap_err();
        assert!(err_pack.message.contains("Restart"), "{err_pack:?}");

        let err_filter = build_filtered_page(
            &pack_a,
            &shapes,
            Selection {
                field: Some("f_00"),
                ..WIDE
            },
            100,
            100,
            Some(token),
        )
        .unwrap_err();
        assert!(err_filter.message.contains("Filters"), "{err_filter:?}");
    }
}
