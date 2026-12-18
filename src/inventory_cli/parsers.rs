use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn inspect_lines(
    path: &Path,
    parser_id: &str,
    parser_sha256: &str,
    source_id: Option<&str>,
    offset: usize,
    limit: Option<usize>,
    context_lines: Option<usize>,
    only_unreviewed: bool,
    as_json: bool,
    brief: bool,
) -> Result<i32, Diagnostic> {
    let state = load_existing(path)?.ok_or_else(|| {
        fail("Binding must identify an exact saved parser ID and SHA-256 snapshot.")
    })?;
    let page = state.inspect_parser_lines(
        parser_id,
        parser_sha256,
        source_id,
        offset,
        limit,
        context_lines,
        only_unreviewed,
    )?;
    if as_json {
        if brief {
            let mut action = json!({
                "kind": "inspect-parser-lines",
                "outcome": "ok",
                "notification_only": true,
                "executes_searches": false,
                "total_flagged": page.total_flagged,
                "matching_flagged": page.matching_flagged,
                "reviewed_count": page.reviewed_count,
                "uncovered_count": page.uncovered_count,
                "returned": page.items.len(),
                "offset": page.offset,
                "has_more": page.has_more,
                "next_action": "Run inspect-parser-lines without --brief to inspect escaped flagged parser lines."
            });
            if let Some(next_offset) = page.next_offset {
                action["next_offset"] = json!(next_offset);
            }
            read_output(output_brief(json!({
                "schema_version": 1,
                "brief": true,
                "action": action
            })))?;
        } else {
            read_output(output(&json!({
                "schema_version": 1,
                "state": path,
                "action": page
            })))?;
        }
    } else {
        read_output(render_lines_page(&page))?;
    }
    Ok(0)
}

fn render_lines_page(page: &ParserLinesPage) -> Result<(), Diagnostic> {
    let mut out = io::stdout().lock();
    writeln!(out, "{}", page.review_data_notice).map_err(|_| fail(READ_OUTPUT_FAILED))?;
    writeln!(
        out,
        "Parser {} ({}) sha256={} lines={} flagged={} reviewed={} uncovered={}",
        page.parser_id,
        page.parser_name,
        page.parser_sha256,
        page.script_line_count,
        page.total_flagged,
        page.reviewed_count,
        page.uncovered_count
    )
    .map_err(|_| fail(READ_OUTPUT_FAILED))?;
    for item in &page.items {
        writeln!(
            out,
            "-- line {} [{}]: {}",
            item.line,
            if item.reviewed { "reviewed" } else { "pending" },
            item.text_escaped
        )
        .map_err(|_| fail(READ_OUTPUT_FAILED))?;
        for ctx in &item.context {
            let marker = if ctx.line == item.line {
                ">"
            } else if ctx.flagged {
                "*"
            } else {
                " "
            };
            writeln!(out, "  {marker} {}: {}", ctx.line, ctx.text_escaped)
                .map_err(|_| fail(READ_OUTPUT_FAILED))?;
        }
    }
    if let Some(next_offset) = page.next_offset {
        writeln!(out, "More flagged lines available at offset={next_offset}.")
            .map_err(|_| fail(READ_OUTPUT_FAILED))?;
    }
    out.flush().map_err(|_| fail(READ_OUTPUT_FAILED))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn bind_parser(
    state: &mut InventoryState,
    source_id: String,
    parser_id: String,
    parser_sha256: String,
    reviewed_at: String,
    evidence: String,
    semantics: Vec<SemanticReview>,
    semantic_groups: Vec<SemanticReviewGroup>,
) -> Result<Value, Diagnostic> {
    let parser = state.parser_version(&parser_id, &parser_sha256)?;
    let expanded = inventory::expand_review_groups(parser, semantics, &semantic_groups)?;
    let result = inventory::parser_review_result(
        &source_id,
        parser,
        &parser_sha256,
        &expanded,
        "bind-parser",
        None,
    );
    let binding = ParserBinding::Parser {
        parser_id: parser_id.clone(),
        parser_sha256,
        reviewed_at,
        evidence,
        semantics: expanded,
    };
    let mut candidate = state.clone();
    candidate.validate_binding(&binding)?;
    candidate.remove_parser_exclusion(&parser_id);
    candidate.set_binding(&source_id, binding)?;
    *state = candidate;
    serde_json::to_value(result).map_err(|_| fail("Cannot serialize parser review summary."))
}

pub(super) fn review_lines(
    state: &mut InventoryState,
    source_id: String,
    parser_id: String,
    parser_sha256: String,
    reviewed_at: String,
    groups: Vec<SemanticReviewGroup>,
    replace_existing: bool,
) -> Result<Value, Diagnostic> {
    let result = state.review_parser_lines(
        &source_id,
        &parser_id,
        &parser_sha256,
        reviewed_at,
        &groups,
        replace_existing,
    )?;
    serde_json::to_value(result).map_err(|_| fail("Cannot serialize parser review summary."))
}
