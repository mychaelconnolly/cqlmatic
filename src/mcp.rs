//! Pure normalization of saved Falcon MCP search results.

use std::{borrow::Cow, collections::HashSet, fmt};

use serde::de::{DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, value::RawValue};

use crate::{
    contracts::Diagnostic,
    network::{flagged, incomplete_flag, is_completeness_flag},
    sha256_hex,
};

pub const MAX_RESULT_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const STRUCTURED_CONTENT_MISMATCH: &str =
    "MCP structuredContent does not match the text content";
// Retain the oversized sentinel byte so rejected captures can be replayed unchanged.
const MAX_CAPTURE_BYTES: usize = MAX_RESULT_BYTES + 1;

#[derive(Debug, Clone, PartialEq)]
pub struct Normalized {
    pub rows: Vec<Map<String, Value>>,
    pub trace_id: Option<String>,
    pub raw_sha256: String,
}

pub fn normalize(raw: &[u8]) -> Result<Normalized, Diagnostic> {
    normalize_framed(raw, true)
}

pub(crate) fn normalize_framed(raw: &[u8], extended: bool) -> Result<Normalized, Diagnostic> {
    normalize_classified(raw, true, ResultFraming::saved(extended, false))
}

/// Normalize a newly delivered discovery response, comparing framing copies exactly.
pub fn normalize_fresh(raw: &[u8]) -> Result<Normalized, Diagnostic> {
    normalize_classified(raw, true, ResultFraming::Exact)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResultFraming {
    Original,
    Extended,
    Exact,
}

impl ResultFraming {
    fn saved(extended: bool, exact: bool) -> Self {
        match (extended, exact) {
            (_, true) => Self::Exact,
            (true, false) => Self::Extended,
            (false, false) => Self::Original,
        }
    }
}

// `hosted` classifies an error object inside `result`; without it such an answer is a shape error.
fn normalize_classified(
    raw: &[u8],
    hosted: bool,
    framing: ResultFraming,
) -> Result<Normalized, Diagnostic> {
    let frame = decode_frame(raw, framing)?;
    let value = frame.value;
    let object = value
        .as_object()
        .ok_or_else(|| shape("MCP search result must be an object"))?;
    let body = if object.contains_key("content") {
        let source = BodySource::outer(frame.rpc);
        let envelope =
            if framing == ResultFraming::Exact && object.contains_key("structuredContent") {
                Some(
                    source
                        .exact_value(raw)
                        .ok_or_else(|| shape("Invalid MCP text envelope"))?,
                )
            } else {
                None
            };
        parse_envelope(object, hosted, envelope)?
    } else {
        value
    };

    parse_result(body, raw, hosted)
}

fn parse_envelope(
    object: &Map<String, Value>,
    hosted: bool,
    envelope: Option<&RawValue>,
) -> Result<Value, Diagnostic> {
    // structuredContent is optional; when present it must equal the parsed text payload.
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "content" | "isError" | "structuredContent"))
    {
        return Err(shape("MCP text envelope has unexpected fields"));
    }
    let is_error = match object.get("isError") {
        None => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| shape("MCP text envelope isError must be a boolean"))?,
    };
    let content = object["content"]
        .as_array()
        .filter(|items| items.len() == 1)
        .ok_or_else(|| shape("MCP text envelope must contain one text item"))?;
    let item = content[0]
        .as_object()
        .filter(|item| item.len() == 2 && item.get("type").and_then(Value::as_str) == Some("text"))
        .ok_or_else(|| shape("MCP text envelope must contain a text item"))?;
    let text = item["text"]
        .as_str()
        .ok_or_else(|| shape("MCP text envelope text must be a string"))?;

    if is_error {
        if let Ok(Value::Object(inner)) = serde_json::from_str::<Value>(text) {
            parse_unique_json(
                text.as_bytes(),
                "MCP text envelope does not contain a JSON object",
            )?;
            if inner.contains_key("content") || inner.contains_key("isError") {
                return Err(shape("Nested MCP text envelopes are not supported"));
            }
            if hosted && inner.get("result").is_some_and(Value::is_object) {
                let body = Value::Object(inner);
                if !matching_structured_content(object, &body, text, envelope) {
                    return Err(shape(STRUCTURED_CONTENT_MISMATCH));
                }
                return Err(
                    hosted_result_error(body.as_object().expect("inner is an object"))
                        .unwrap_or_else(|| shape("MCP search result must have a result array")),
                );
            }
        }
        if has_deadline(text) {
            return Err(Diagnostic::error(
                "MCP_DEADLINE",
                "MCP search tool reported a timeout",
            ));
        }
        return Err(Diagnostic::error(
            "MCP_TOOL_ERROR",
            format!(
                "MCP search tool error: {}",
                text.chars().take(300).collect::<String>()
            ),
        ));
    }

    let body = parse_unique_json(
        text.as_bytes(),
        "MCP text envelope does not contain a JSON object",
    )?;
    let inner = body
        .as_object()
        .ok_or_else(|| shape("MCP text envelope does not contain a JSON object"))?;
    if inner.contains_key("content") || inner.contains_key("isError") {
        return Err(shape("Nested MCP text envelopes are not supported"));
    }
    if !matching_structured_content(object, &body, text, envelope) {
        return Err(shape(STRUCTURED_CONTENT_MISMATCH));
    }
    Ok(body)
}

fn matching_structured_content(
    object: &Map<String, Value>,
    body: &Value,
    text: &str,
    envelope: Option<&RawValue>,
) -> bool {
    object.get("structuredContent").is_none_or(|structured| {
        if let Some(envelope) = envelope {
            raw_field(envelope, "structuredContent")
                .zip(first_raw_value(text.as_bytes()))
                .is_some_and(|(left, right)| exact_json_equal(left, right))
        } else {
            structured == body
        }
    })
}

fn is_single_text_block(value: &Value) -> bool {
    let Some([item]) = value.as_array().map(Vec::as_slice) else {
        return false;
    };
    item.as_object().is_some_and(|item| {
        item.get("type").and_then(Value::as_str) == Some("text")
            && item.get("text").is_some_and(Value::is_string)
            && item
                .keys()
                .all(|key| matches!(key.as_str(), "type" | "text" | "_meta" | "annotations"))
            && ["_meta", "annotations"]
                .iter()
                .all(|key| item.get(*key).is_none_or(|v| v.is_null() || v.is_object()))
    })
}

struct DecodedFrame {
    value: Value,
    changed: bool,
    rpc: bool,
}

// Strip only framing metadata. The original bytes are still the evidence.
fn decode_frame(raw: &[u8], framing: ResultFraming) -> Result<DecodedFrame, Diagnostic> {
    let extended = framing != ResultFraming::Original;
    let mut value = parse_result_json(raw, framing)?;
    let mut changed = extended && raw.starts_with(b"\xef\xbb\xbf");
    if !extended {
        return Ok(DecodedFrame {
            value,
            changed,
            rpc: false,
        });
    }
    let mut rpc = false;
    if let Some(wrapper) = value.as_object_mut()
        && wrapper.len() == 3
        && wrapper
            .get("jsonrpc")
            .is_some_and(|version| version == "2.0")
        && wrapper
            .get("id")
            .is_some_and(|id| id.is_number() || id.is_string() || id.is_null())
        && wrapper
            .get("result")
            .and_then(Value::as_object)
            .is_some_and(|inner| {
                inner.get("content").is_some_and(is_single_text_block)
                    || inner.contains_key("result")
            })
    {
        value = wrapper.remove("result").expect("Result object was checked");
        changed = true;
        rpc = true;
    }
    if value.is_array() && is_single_text_block(&value) {
        value = Value::Object(Map::from_iter([("content".into(), value)]));
        changed = true;
    }
    if let Some(object) = value.as_object_mut()
        && object.keys().all(|key| {
            matches!(
                key.as_str(),
                "content" | "isError" | "structuredContent" | "_meta"
            )
        })
        && object
            .get("_meta")
            .is_none_or(|v| v.is_null() || v.is_object())
        && object.get("isError").is_none_or(Value::is_boolean)
        && object.get("content").is_some_and(is_single_text_block)
    {
        changed |= object.remove("_meta").is_some();
        if object.get("structuredContent").is_some_and(Value::is_null) {
            object.remove("structuredContent");
            changed = true;
        }
        let item = object
            .get_mut("content")
            .and_then(Value::as_array_mut)
            .and_then(|items| items.first_mut())
            .and_then(Value::as_object_mut)
            .expect("The single text block was checked");
        changed |= item.remove("_meta").is_some();
        changed |= item.remove("annotations").is_some();
    }
    Ok(DecodedFrame {
        value,
        changed,
        rpc,
    })
}

pub(crate) fn uses_extended_framing(raw: &[u8]) -> bool {
    decode_frame(raw, ResultFraming::Extended).is_ok_and(|frame| frame.changed)
}

fn parse_result(value: Value, raw: &[u8], hosted: bool) -> Result<Normalized, Diagnostic> {
    let mut object = match value {
        Value::Object(object) => object,
        _ => return Err(shape("MCP search result must be an object")),
    };

    if hosted && let Some(diagnostic) = hosted_result_error(&object) {
        return Err(diagnostic);
    }

    let errors = ["error", "errors"]
        .into_iter()
        .filter_map(|key| object.get(key))
        .chain(
            ["metaData", "metadata"]
                .into_iter()
                .filter_map(|key| object.get(key).and_then(Value::as_object))
                .flat_map(|metadata| {
                    ["error", "errors"]
                        .into_iter()
                        .filter_map(|key| metadata.get(key))
                }),
        )
        .collect::<Vec<_>>();
    if object.values().filter_map(Value::as_str).any(has_deadline)
        || errors.iter().any(|value| error_has_deadline(value))
    {
        return Err(Diagnostic::error(
            "MCP_DEADLINE",
            "MCP search tool reported a timeout",
        ));
    }
    if errors.iter().any(|value| !value.is_null()) {
        return Err(Diagnostic::error(
            "MCP_TOOL_ERROR",
            "MCP search tool reported an error",
        ));
    }

    for (key, value) in &object {
        if is_completeness_flag(key) && incomplete_flag(value) {
            return Err(Diagnostic::error(
                "MCP_INCOMPLETE",
                format!("MCP search result indicates incomplete results: {key}"),
            ));
        }
    }
    for key in ["metaData", "metadata"] {
        if let Some(value) = object.get(key) {
            value
                .as_object()
                .ok_or_else(|| shape("MCP search result metadata must be an object"))?;
            if flagged(value)
                || value
                    .pointer("/filterQuery/isLive")
                    .is_some_and(incomplete_flag)
            {
                return Err(Diagnostic::error(
                    "MCP_INCOMPLETE",
                    "MCP search result metadata indicates incomplete results",
                ));
            }
        }
    }

    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "result" | "trace_id" | "metaData" | "metadata" | "error" | "errors"
        ) && !is_completeness_flag(key)
    }) {
        return Err(shape("MCP search result has unknown top-level fields"));
    }

    let trace_id = match object.remove("trace_id") {
        None => None,
        Some(Value::String(trace_id)) => Some(trace_id),
        Some(_) => return Err(shape("MCP search result trace_id must be a string")),
    };
    let rows = match object.remove("result") {
        Some(Value::Array(rows)) => rows,
        _ => return Err(shape("MCP search result must have a result array")),
    }
    .into_iter()
    .map(|row| match row {
        Value::Object(row) => Ok(row),
        _ => Err(shape("MCP search result contains a non-object row")),
    })
    .collect::<Result<Vec<_>, _>>()?;
    Ok(Normalized {
        rows,
        trace_id,
        raw_sha256: sha256_hex(raw),
    })
}

/// Recognize the hosted search tool's final error answer from its exact decoded shape.
pub fn hosted_attempt_ending(raw: &[u8]) -> Option<&'static str> {
    hosted_attempt_ending_framed(raw, true)
}

/// Classify an error for assessment advice using its text after decoding the saved frame.
pub(crate) fn assess_error_ending(raw: &[u8]) -> Option<&'static str> {
    let body = hosted_answer_body(raw, ResultFraming::Extended)?;
    let text = body.get("result")?.as_object()?.get("error")?.as_str()?;
    if text.starts_with("NGSIEM search timed out after ") {
        Some("timed-out")
    } else if text.starts_with("Failed to start NGSIEM search:") {
        Some("not-started")
    } else if text.starts_with("Failed to poll NGSIEM search status:") {
        Some("failed-after-start")
    } else {
        None
    }
}

pub(crate) fn hosted_attempt_ending_framed(raw: &[u8], extended: bool) -> Option<&'static str> {
    hosted_attempt_ending_with_framing(raw, ResultFraming::saved(extended, false))
}

fn hosted_attempt_ending_with_framing(raw: &[u8], framing: ResultFraming) -> Option<&'static str> {
    hosted_body_ending(hosted_answer_body(raw, framing)?.as_object()?)
}

pub(crate) fn hosted_answer_identifies_call(value: &Value) -> bool {
    value
        .get("trace_id")
        .and_then(Value::as_str)
        .is_some_and(|id| !id.is_empty())
        || value
            .as_object()
            .is_some_and(|body| hosted_body_ending(body) == Some("timed-out"))
}

fn identifies_measurement(body: &Value) -> bool {
    let has_job_id = ["metadata", "metaData"]
        .iter()
        .filter_map(|key| body.get(key))
        .any(|metadata| {
            ["job_id", "jobId"]
                .iter()
                .filter_map(|key| metadata.get(key).and_then(Value::as_str))
                .any(|id| !id.is_empty())
        });
    hosted_answer_identifies_call(body) || has_job_id
        // A different numeric spelling can match a retained cutoff. Only the strict
        // hosted outcome decoder may settle an attempt.
        || body.as_object().and_then(hosted_error_result).and_then(hosted_timeout_seconds).is_some_and(Value::is_number)
}

/// Compare a fresh identified result against retained captures without changing replay.
fn verify_fresh_result(
    raw: &[u8],
    is_reused: impl FnOnce(&str, Option<&RawValue>) -> bool,
) -> Result<(), Diagnostic> {
    if let Some((body, source)) = decode_hosted_answer(raw, ResultFraming::Exact)
        && identifies_measurement(&body)
        && is_reused(&sha256_hex(raw), source.exact_value(raw))
    {
        return Err(Diagnostic::error(
            "MCP_RESULT_REUSED",
            "This answer was already retained by an earlier attempt.",
        ));
    }
    Ok(())
}

fn matches_retained_measurement(
    raw_hex: &str,
    hash: &str,
    fresh_hash: &str,
    fresh: Option<&RawValue>,
) -> bool {
    hash == fresh_hash
        || fresh.is_some_and(|fresh| {
            capture_bytes(raw_hex, hash).is_ok_and(|raw| {
                decode_hosted_answer(&raw, ResultFraming::Exact).is_some_and(|(_, source)| {
                    source
                        .exact_value(&raw)
                        .is_some_and(|prior| exact_json_equal(prior, fresh))
                })
            })
        })
}

enum BodySource {
    Bare,
    Rpc,
    Text(String),
}

impl BodySource {
    fn outer(rpc: bool) -> Self {
        if rpc { Self::Rpc } else { Self::Bare }
    }

    fn exact_value<'a>(&'a self, raw: &'a [u8]) -> Option<&'a RawValue> {
        let bare = || first_raw_value(raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw));
        match self {
            Self::Bare => bare(),
            Self::Rpc => raw_field(bare()?, "result"),
            Self::Text(text) => first_raw_value(text.as_bytes()),
        }
    }
}

fn raw_field<'a>(object: &'a RawValue, key: &str) -> Option<&'a RawValue> {
    serde_json::from_str::<BTreeMap<String, &RawValue>>(object.get())
        .ok()?
        .get(key)
        .copied()
}

fn first_raw_value(raw: &[u8]) -> Option<&RawValue> {
    serde_json::Deserializer::from_slice(raw)
        .into_iter::<&RawValue>()
        .next()?
        .ok()
}

fn hosted_answer_body(raw: &[u8], framing: ResultFraming) -> Option<Value> {
    decode_hosted_answer(raw, framing).map(|(body, _)| body)
}

fn decode_hosted_answer(raw: &[u8], framing: ResultFraming) -> Option<(Value, BodySource)> {
    let DecodedFrame { mut value, rpc, .. } = decode_frame(raw, framing).ok()?;
    let source = BodySource::outer(rpc);
    if value.as_object()?.contains_key("content") {
        let object = value.as_object()?;
        if object
            .keys()
            .any(|k| !matches!(k.as_str(), "content" | "isError" | "structuredContent"))
            || object.get("isError").is_some_and(|v| !v.is_boolean())
        {
            return None;
        }
        let content = object.get("content")?.as_array()?;
        if content.len() != 1 {
            return None;
        }
        let item = content[0].as_object()?;
        if item.len() != 2 || item.get("type")?.as_str()? != "text" {
            return None;
        }
        let text = item.get("text")?.as_str()?;
        let exact = framing == ResultFraming::Exact;
        let body = parse_repeated_json(text.as_bytes(), "Invalid hosted answer", exact).ok()?;
        let envelope = if exact && object.contains_key("structuredContent") {
            Some(source.exact_value(raw)?)
        } else {
            None
        };
        if !matching_structured_content(object, &body, text, envelope) {
            return None;
        }
        let Value::String(text) = value["content"][0]["text"].take() else {
            unreachable!("the text block was checked");
        };
        return Some((body, BodySource::Text(text)));
    }
    Some((value, source))
}

// The captures have already passed JSON and framing validation. Read number tokens from
// that same body so comparison never rounds a decimal or converts a large integer to f64.
fn exact_json_equal(left: &RawValue, right: &RawValue) -> bool {
    let (left, right) = (left.get(), right.get());
    if left == right {
        return true;
    }
    match (left.as_bytes()[0], right.as_bytes()[0]) {
        (b'{', b'{') => {
            let Ok(left) = serde_json::from_str::<BTreeMap<String, &RawValue>>(left) else {
                return false;
            };
            let Ok(right) = serde_json::from_str::<BTreeMap<String, &RawValue>>(right) else {
                return false;
            };
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right.iter())
                    .all(|((lk, lv), (rk, rv))| lk == rk && exact_json_equal(lv, rv))
        }
        (b'[', b'[') => {
            let Ok(left) = serde_json::from_str::<Vec<&RawValue>>(left) else {
                return false;
            };
            let Ok(right) = serde_json::from_str::<Vec<&RawValue>>(right) else {
                return false;
            };
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right.iter())
                    .all(|(l, r)| exact_json_equal(l, r))
        }
        (b'"', b'"') => {
            serde_json::from_str::<String>(left).ok() == serde_json::from_str::<String>(right).ok()
        }
        (b'-' | b'0'..=b'9', b'-' | b'0'..=b'9') => decimal_parts(left) == decimal_parts(right),
        _ => false,
    }
}

fn decimal_parts(token: &str) -> (bool, String, String) {
    let unsigned = token.strip_prefix('-').unwrap_or(token);
    let (mantissa, exponent) = unsigned.split_once(['e', 'E']).unwrap_or((unsigned, "0"));
    let (integer, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{integer}{fraction}");
    let significant = digits.trim_matches('0');
    if significant.is_empty() {
        return (false, String::new(), String::new());
    }
    let trailing = digits.len() - digits.trim_end_matches('0').len();
    let shift = trailing as i64 - fraction.len() as i64;
    (
        unsigned != token,
        significant.into(),
        shift_exponent(exponent, shift),
    )
}

fn shift_exponent(exponent: &str, shift: i64) -> String {
    let unsigned = exponent
        .trim_start_matches(['+', '-'])
        .trim_start_matches('0');
    let negative = exponent.starts_with('-');
    let magnitude = if unsigned.is_empty() { "0" } else { unsigned };
    let signed_shift = if negative { -shift } else { shift };
    if let Ok(value) = magnitude.parse::<i128>()
        && let Some(value) = value.checked_add(i128::from(signed_shift))
    {
        return (if negative { -value } else { value }).to_string();
    }

    // A very large exponent can still parse as an underflowing JSON number.
    // Its sign cannot change because the adjustment is bounded by the capture length.
    let mut carry = signed_shift;
    let mut digits = Vec::with_capacity(magnitude.len() + 1);
    for digit in magnitude.bytes().rev() {
        let sum = i64::from(digit - b'0') + carry;
        digits.push(b'0' + sum.rem_euclid(10) as u8);
        carry = sum.div_euclid(10);
    }
    if carry > 0 {
        digits.push(b'1');
    }
    while digits.last() == Some(&b'0') {
        digits.pop();
    }
    if negative {
        digits.push(b'-');
    }
    digits.reverse();
    String::from_utf8(digits).expect("exponent contains only ASCII digits and sign")
}

fn hosted_error_result(object: &Map<String, Value>) -> Option<&Map<String, Value>> {
    if object
        .keys()
        .any(|k| !matches!(k.as_str(), "result" | "trace_id"))
        || object.get("trace_id").is_some_and(|v| !v.is_string())
    {
        return None;
    }
    object.get("result")?.as_object()
}

fn hosted_timeout_seconds(result: &Map<String, Value>) -> Option<&Value> {
    let text = result.get("error")?.as_str()?;
    let details = result.get("details")?.as_object()?;
    if result.len() == 3
        && result.get("operation")?.as_str()? == "GetSearchStatusV1"
        && text.starts_with("NGSIEM search timed out after ")
        && details.len() == 2
    {
        let id = details.get("job_id")?.as_str()?;
        if !id.is_empty() && id.chars().count() <= 256 && !id.chars().any(char::is_control) {
            return details.get("timeout_seconds");
        }
    }
    None
}

fn hosted_body_ending(object: &Map<String, Value>) -> Option<&'static str> {
    let result = hosted_error_result(object)?;
    if hosted_timeout_seconds(result)
        .and_then(Value::as_u64)
        .is_some_and(|seconds| seconds >= 1)
    {
        return Some("timed-out");
    }
    let text = result.get("error")?.as_str()?;
    let details = result.get("details")?.as_object()?;
    if result.len() != 2 || details.len() != 2 || !details.get("body")?.is_object() {
        return None;
    }
    let status = details.get("status_code")?.as_i64()?;
    match status {
        0 if text
            .starts_with("Failed to start NGSIEM search: Request failed with status code 0 ")
            && text.contains("MsaspecResponseFields")
            && text.contains("TextConsumer") =>
        {
            Some("not-started")
        }
        400 if text.starts_with("Failed to poll NGSIEM search status:") => {
            Some("failed-after-start")
        }
        _ if text.starts_with("Failed to start NGSIEM search:")
            && u16::try_from(status).is_ok_and(crate::network::refuses_start)
            && !text.contains(" status code 0 ")
            // Whole words only: the text can end with a hexadecimal trace ID.
            && text
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|word| word.len() == 3 && word.bytes().all(|b| b.is_ascii_digit()))
                .all(|number| number == status.to_string()) =>
        {
            Some("not-started")
        }
        _ => None,
    }
}

/// Begins the diagnostic of a refused start that every release recognizes.
const REJECTED_AT_START: &str = "The hosted search was rejected at start and did not run";

fn hosted_result_error(object: &Map<String, Value>) -> Option<Diagnostic> {
    let text = object.get("result")?.as_object()?.get("error")?.as_str()?;
    if text.trim().is_empty() {
        return None;
    }
    // Failed runs of earlier releases hold the general text for a status other than 0.
    let prefix = if hosted_body_ending(object) == Some("not-started")
        && text.contains(" status code 0 ")
    {
        REJECTED_AT_START
    } else if hosted_body_ending(object) == Some("timed-out") {
        return Some(Diagnostic::error(
            "MCP_DEADLINE",
            "The hosted search was accepted and cut off before completion; no rows were returned.",
        ));
    } else {
        "MCP search tool error"
    };
    Some(Diagnostic::error(
        "MCP_TOOL_ERROR",
        format!("{prefix}: {}", text.chars().take(300).collect::<String>()),
    ))
}

fn error_has_deadline(value: &Value) -> bool {
    match value {
        Value::String(text) => has_deadline(text),
        Value::Array(values) => values.iter().any(error_has_deadline),
        Value::Object(values) => values.values().any(error_has_deadline),
        _ => false,
    }
}

fn has_deadline(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["timeout", "timed out", "deadline"]
        .iter()
        .any(|word| lower.contains(word))
}

fn shape(message: &str) -> Diagnostic {
    Diagnostic::error("MCP_SHAPE", message)
}

/// Parse a saved MCP result file into one JSON value, accepting identical host-rendered repeats
/// (see `parse_repeated_json`). Callers that keep the value (for example `assess`) must still pass it
/// through [`normalize`] before trusting it.
pub fn parse_saved_result(raw: &[u8]) -> Result<Value, Diagnostic> {
    parse_result_json(raw, ResultFraming::Extended)
}

/// The exact bytes of a saved answer. A file in UTF-16 is refused before the attempt is touched.
fn read_answer(path: &Path) -> Result<Vec<u8>, Diagnostic> {
    let raw = storage::read_bytes(path, MAX_CAPTURE_BYTES as u64)?;
    storage::text_input(&raw)?;
    Ok(raw)
}

fn parse_result_json(raw: &[u8], framing: ResultFraming) -> Result<Value, Diagnostic> {
    if raw.len() > MAX_RESULT_BYTES {
        return Err(Diagnostic::error(
            "MCP_TOO_LARGE",
            "MCP search result exceeds the maximum size",
        ));
    }
    parse_repeated_json(
        if framing != ResultFraming::Original {
            storage::text_input(raw).map_err(|d| shape(&d.message))?
        } else {
            raw
        },
        "MCP search result must be valid UTF-8 JSON",
        framing == ResultFraming::Exact,
    )
}

/// Agent hosts can render one MCP result more than once (GitHub Copilot CLI shows the text content
/// followed by the identical structuredContent). Accept whitespace-separated repeats only when every
/// copy is identical; any difference, or any copy failing the duplicate-key check, fails closed.
fn parse_repeated_json(raw: &[u8], message: &str, exact: bool) -> Result<Value, Diagnostic> {
    let mut stream = serde_json::Deserializer::from_slice(raw).into_iter::<serde::de::IgnoredAny>();
    let mut spans = Vec::new();
    let mut start = 0;
    while let Some(item) = stream.next() {
        item.map_err(|_| shape(message))?;
        let end = stream.byte_offset();
        spans.push((start, end));
        start = end;
    }
    let mut copies = spans.into_iter().map(|(from, to)| &raw[from..to]);
    let first_raw = copies.next().ok_or_else(|| shape(message))?;
    let first = parse_unique_json(first_raw, message)?;
    for raw in copies {
        let copy = parse_unique_json(raw, message)?;
        let matches = if exact {
            first_raw_value(first_raw)
                .zip(first_raw_value(raw))
                .is_some_and(|(left, right)| exact_json_equal(left, right))
        } else {
            copy == first
        };
        if !matches {
            return Err(shape("MCP search result repeats with different content"));
        }
    }
    Ok(first)
}

fn parse_unique_json(raw: &[u8], message: &str) -> Result<Value, Diagnostic> {
    let mut deserializer = serde_json::Deserializer::from_slice(raw);
    UniqueObjectKeys
        .deserialize(&mut deserializer)
        .and_then(|()| deserializer.end())
        .map_err(|_| shape(message))?;
    serde_json::from_slice(raw).map_err(|_| shape(message))
}

struct UniqueObjectKeys;

impl<'de> DeserializeSeed<'de> for UniqueObjectKeys {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for UniqueObjectKeys {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON with unique object keys")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(A::Error::custom("duplicate JSON object key"));
            }
            map.next_value_seed(UniqueObjectKeys)?;
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(UniqueObjectKeys)?.is_some() {}
        Ok(())
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        Ok(())
    }
}

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    census_conflicts,
    contracts::Severity,
    discovery::{self, DiscoverReport, DiscoverRequest, Origin, Probe},
    environment::{self, MAX_PACK_BYTES, Pack},
    network::SearchBackend,
    storage,
};

const STATE_SCHEMA_VERSION: u32 = 2;
const DISCOVERY_ALGORITHM: &str = "bounded-discovery-v8";
const FIRST_V8_PRODUCER: &str = "0.2.0";
/// The plan before it, in no release: every source was listed over the last 15 minutes first, and
/// a run without a field limit listed no rare kinds. Its checkpoints stay readable.
const WIDE_LISTING_DISCOVERY_ALGORITHM: &str = "bounded-discovery-v7";
/// The plan of 0.1.17 through 0.1.20: field listings that failed above 4,000 names, or kept the
/// first 4,000 with `partial_listing`. Its checkpoints stay readable.
const SHORT_LISTING_DISCOVERY_ALGORITHM: &str = "bounded-discovery-v6";
/// The plan of 0.1.16: combined volume-dataset base searches without bounded partial listings.
/// Its checkpoints stay readable.
const PREVIOUS_DISCOVERY_ALGORITHM: &str = "bounded-discovery-v5";
/// The plan of 0.1.15: value samples, with each source's volume and dataset listing in separate
/// searches. Its checkpoints stay readable.
const SEPARATE_VOLUME_DISCOVERY_ALGORITHM: &str = "bounded-discovery-v4";
/// The plan of 0.1.14: tag batches and volume-first measurement without value samples. Its
/// checkpoints stay readable.
const SAMPLELESS_DISCOVERY_ALGORITHM: &str = "bounded-discovery-v3";
/// The plan of earlier builds: measured each source in turn. Its checkpoints stay readable.
const EARLIER_DISCOVERY_ALGORITHM: &str = "bounded-discovery-v2";
/// The releases that wrote the short-listing plan.
const SHORT_LISTING_PRODUCERS: [&str; 4] = ["0.1.17", "0.1.18", "0.1.19", "0.1.20"];
/// The only release that wrote the previous plan.
const PREVIOUS_PRODUCER: &str = "0.1.16";
/// The only release that wrote the separate-volume plan.
const SEPARATE_VOLUME_PRODUCER: &str = "0.1.15";
/// The only release that wrote the sampleless plan.
const SAMPLELESS_PRODUCER: &str = "0.1.14";

#[path = "native_proof.rs"]
mod native_proof;
#[path = "native_recovery.rs"]
mod native_recovery;
#[path = "discovery_session.rs"]
mod session;
pub(crate) use native_proof::verify_retained_native_census_identity;
pub use native_proof::{
    NativeProof, QUIET_RUN_REFUSALS, bind_native_one_shot, execute_native_one_shot,
    native_proof_run_id, retained_native_snapshot_identity, verify_native_census,
    verify_native_census_identity, verify_native_proof, verify_native_quiet_run,
    verify_native_snapshot,
};
pub use native_recovery::{
    NativeLookupRecord, NativeLookupSummary, NativeLookupWindow, NativeSettlementBinding,
    NativeSettlementEvidence, NativeSettlementKind, NativeTerminalRecord, NativeTerminalSource,
    ProviderCorrelation, ProviderCorrelationKind, native_cleanup_status, native_failure_report,
    settle_native, write_native_lookup,
};
pub use session::has_search_allowance;
pub use session::{
    CANCEL_REQUESTED, DelegatedCancellation, EndedSearch, SEARCH_ESTIMATE, SearchEnding,
    TIME_ESTIMATE, TIME_LIMIT_REACHED, Transport, awaited_probe, bind_inventory_owner,
    cancellation_report_fields, dispatch, dispatch_inventory, earlier_release_ended,
    ended_on_unlimited_listing, has_in_flight, init_inventory_resumable, init_resumable,
    inspect_inventory_owner, inspect_inventory_owner_path, inventory_probe, is_resumable,
    last_ended_search, native_checkpoint_error, native_resume_sign_in_error, needs_more_time,
    out_of_time, outstanding_probe, outstanding_probe_id, outstanding_refusal, pause,
    recover_native_cleanup, resumable_info, resumable_request, resume, resume_inventory,
    resume_with, run_native, settle_cancelled, time_limit_passed,
};
pub use step as step_resumable;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationIntent {
    request_sha256: String,
    run_id: String,
    predecessor_pack_sha256: Option<String>,
    pack_bytes: String,
    pack_sha256: String,
    receipt_bytes: String,
    receipt_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NoChangeIntent {
    request_sha256: String,
    run_id: String,
    predecessor_pack_sha256: Option<String>,
    receipt_bytes: String,
    receipt_sha256: String,
}

/// The frozen starting pack, including an explicitly absent predecessor.
pub fn activation_predecessor(state: &State) -> Option<Option<&str>> {
    state
        .activation
        .as_ref()
        .map(|intent| intent.predecessor_pack_sha256.as_deref())
        .or_else(|| {
            state
                .no_change
                .as_ref()
                .map(|intent| intent.predecessor_pack_sha256.as_deref())
        })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub query: String,
    pub start: String,
    pub end: String,
    pub repository: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    extended_result_framing: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    exact_result_framing: bool,
    pub raw_hex: String,
    pub raw_sha256: String,
    pub ingested_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<Diagnostic>,
}

/// Unkeyed state detects corruption and inconsistent edits, not a party that can rewrite it
/// consistently; the agent is trusted to relay the MCP result bytes.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    #[serde(rename = "format")]
    pub format: String,
    pub schema_version: u32,
    discovery_algorithm: String,
    pub producer_version: String,
    pub created_at: String,
    pub request: DiscoverRequest,
    pub request_sha256: String,
    pub pack: PathBuf,
    pub receipt: PathBuf,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<Diagnostic>,
    pub answers: BTreeMap<String, Answer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    activation: Option<ActivationIntent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    no_change: Option<NoChangeIntent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<session::Session>,
}

impl State {
    pub(crate) fn completed_receipt_bytes(&self) -> Option<&str> {
        self.activation
            .as_ref()
            .map(|intent| intent.receipt_bytes.as_str())
            .or_else(|| {
                self.no_change
                    .as_ref()
                    .map(|intent| intent.receipt_bytes.as_str())
            })
    }

    pub fn is_no_change_completion(&self) -> bool {
        self.status == "activated" && self.no_change.is_some()
    }
}

#[derive(Debug)]
pub struct VerifiedCompletion {
    pub pack_path: PathBuf,
    pub receipt_path: PathBuf,
    pub pack_sha256: String,
    pub predecessor_pack_sha256: Option<String>,
}

/// What a run has used and is expected to need, in searches and answer bytes.
#[derive(Debug, Serialize)]
pub struct Cost {
    pub searches: Searches,
    /// Bytes of every answer handed back so far. Absent for a native run, whose answers are
    /// fetched by this program and never handed back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer_bytes: Option<usize>,
    /// Whole seconds of a relayed run, counted from the last resume that gave it more time. Absent
    /// for a native or failed run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<Time>,
}

#[derive(Debug, Serialize)]
pub struct Time {
    pub used_seconds: u64,
    pub left_seconds: u64,
    pub limit_seconds: u64,
}

#[derive(Debug, Serialize)]
pub struct Searches {
    /// Searches charged to the run, whatever their outcome.
    pub used: usize,
    /// Searches this response asks for.
    pub ready: usize,
    /// The range of a completed run's searches, from one live source on its cheapest path with
    /// every other source quiet to the most any run can take; absent when it cannot be stated
    /// before the first answers. An earlier-plan checkpoint keeps its own figures within `limit`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_low: Option<u32>,
    /// The fewest searches with which every selected source completes live.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_all_live: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_high: Option<u32>,
    pub limit: u32,
    /// Whether `limit` is below `expected_high`, so a run can exhaust it before completing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub below_expected_high: Option<bool>,
}

/// Who can reserve and resume the searches of a run.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum RelayOwner {
    Standalone,
    /// Its state file, and the pack by which it knows the run.
    Inventory(PathBuf, PathBuf),
    /// Checkpoints of format 2 reserve nothing and cannot be paused.
    Legacy,
}

#[derive(Debug, Serialize)]
pub struct StepOutput {
    pub mode: &'static str,
    pub status: &'static str,
    pub answered: usize,
    pub max_queries: u32,
    pub cost: Cost,
    pub probes: Vec<Value>,
    pub active_pack_updated: bool,
    pub diagnostics: Vec<Diagnostic>,
    /// The reserved search that still needs its answer, exactly as it was reserved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outstanding_probe: Option<Value>,
    /// In a standalone run, what a report on that search has to repeat.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancellation_report: Option<Value>,
    /// Set when a native run ended with zero events for every selected source, and by `for_relay`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
    #[serde(skip)]
    pub(crate) last_ended: Option<EndedSearch>,
    #[serde(skip)]
    pub(crate) owner: RelayOwner,
    /// The time limit of the run has passed.
    #[serde(skip)]
    pub(crate) expired: bool,
    /// A paused run has a search left, or needs none.
    #[serde(skip)]
    pub(crate) can_resume: bool,
    #[serde(skip)]
    pub completion: Option<VerifiedCompletion>,
    #[serde(skip)]
    pub terminal_failure: bool,
    /// Sources whose accepted volume answer was zero; `None` for an earlier-plan checkpoint.
    #[serde(skip)]
    pub quiet_source_ids: Option<Vec<String>>,
    /// Sources whose accepted volume answer showed events, under the same plans.
    #[serde(skip)]
    pub events_source_ids: Vec<String>,
    /// Whether the run goes on only when a resume gives it more time.
    #[serde(skip)]
    pub needs_more_time: bool,
}
impl StepOutput {
    pub fn exit_code(&self) -> i32 {
        match self.status {
            "complete" | census_conflicts::NO_CHANGE_STATUS => 0,
            "needs-probes" | "activation-blocked" | "paused" | "cancel-requested"
            | "cleanup-pending" => 3,
            _ => 2,
        }
    }

    /// The reply of `env discover --mcp`: the first ready searches, and what to do next.
    pub fn for_relay(mut self) -> Self {
        let more = self.probes.len().saturating_sub(PRINTED_PROBES);
        self.probes.truncate(PRINTED_PROBES);
        self.next_action = if let Some(message) = discovery::account_advice(&self.diagnostics) {
            Some(if self.active_pack_updated {
                format!(
                    "{message} If the account is wrong, the map has already changed. Sign in to the right account and measure the sources again."
                )
            } else {
                format!(
                    "{message} If confirmed, use --dispatch PROBE_ID for the next search. Otherwise sign in to the right account, pause with --cancel and prepare a new run."
                )
            })
        } else {
            self.relay_step(more)
        };
        self
    }

    fn relay_step(&self, more: usize) -> Option<String> {
        const NEW_RUN: &str = "with new --state and --receipt paths";
        const NOT_STARTED: &str = "--settle-cancelled PROBE_ID=FILE. FILE holds cancellation_report with outcome \"not-started\", recorded_at and evidence";
        if let RelayOwner::Inventory(inventory, pack) = &self.owner
            && self.status != "complete"
        {
            let index = inventory_run_index(inventory, pack)
                .map_or_else(|| "N from its status".to_owned(), |index| index.to_string());
            return Some(format!(
                "This run belongs to an inventory. Continue it with env inventory --json --state FILE --next-probe --run-index {index}. FILE is {}",
                inventory.display()
            ));
        }
        let resume = if self.needs_more_time {
            "--resume --max-seconds SECONDS, 1 to 3600"
        } else {
            "--resume"
        };
        if let Some(last) = &self.last_ended {
            let again = if self.can_resume && !last.repeated {
                format!(" To try the same search once more first, use {resume}.")
            } else {
                String::new()
            };
            return Some(match last.ending {
                SearchEnding::TimedOut if last.sample => format!(
                    "The last search timed out, although it covers only the last 15 minutes of the window. Start a new run over a window that ends at a quieter time or is shorter than 15 minutes, {NEW_RUN}.{again}"
                ),
                SearchEnding::TimedOut => format!(
                    "The last search timed out. Start a new run over a shorter window {NEW_RUN}.{again}"
                ),
                SearchEnding::NotStarted => format!(
                    "The search tool refused to start the last search, so nothing ran. Read its message in the saved result and correct the cause. Then {}.",
                    if self.can_resume {
                        format!("use {resume}")
                    } else {
                        format!("start a new run {NEW_RUN}")
                    }
                ),
                SearchEnding::FailedAfterStart => format!(
                    "The last search started and then failed. Start a new run over another window {NEW_RUN}.{again}"
                ),
            });
        }
        Some(match self.status {
            "needs-probes" | "cancel-requested" | "cleanup-pending"
                if self.expired && self.outstanding_probe.is_some() =>
            {
                format!(
                    "The time limit of this run has passed, so do not run outstanding_probe now. If it ran, submit its result with --answer PROBE_ID=FILE. If it never started, use {NOT_STARTED}. The answers are kept. If searches are left after that, use --resume --max-seconds SECONDS, 1 to 3600, to give the run more time."
                )
            }
            "needs-probes" if self.outstanding_probe.is_some() => "outstanding_probe is reserved. Run it with these exact arguments only if it never ran, save the whole result and submit it with --answer PROBE_ID=FILE.".into(),
            "needs-probes" => {
                let mut step = String::from(if self.owner == RelayOwner::Legacy {
                    "Run one of these searches with its exact arguments and submit the whole result with --answer PROBE_ID=FILE."
                } else {
                    "Reserve one of these searches with --dispatch PROBE_ID, run it with its exact arguments and submit the whole result with --answer PROBE_ID=FILE."
                });
                if more > 0 {
                    step.push_str(&format!(" {more} more are ready and follow when these are answered."));
                }
                step
            }
            "cleanup-pending" => format!(
                "The answer did not settle outstanding_probe. Submit its original result with --answer PROBE_ID=FILE if it can still be had. Do not run the search again for this reservation. If the error shows that it never started, for example an expired sign-in, a rate limit or no connection, correct the cause and use {NOT_STARTED}. Then --resume makes the same search ready again, which counts as another search. If it may have started, the outcome is \"lifetime-expired\" or \"cancelled\"."
            ),
            "cancel-requested" => "The run stops when outstanding_probe is settled. Submit its result with --answer PROBE_ID=FILE, or use --settle-cancelled PROBE_ID=FILE. Then continue with --resume.".into(),
            "paused" if self.can_resume && self.needs_more_time => {
                format!("Give this run more time with {resume}. It keeps its answers.")
            }
            "paused" if self.can_resume => "Continue this run with --resume.".into(),
            "paused" => format!(
                "This run has no searches left. Start a new run with a larger max_queries and {NEW_RUN}."
            ),
            "failed"
                if self
                    .diagnostics
                    .iter()
                    .any(|d| d.message == discovery::ALL_QUIET_SOURCES) =>
            {
                format!("Start a new run over a window with events, which can be an earlier one, {NEW_RUN}.")
            }
            _ => return self.next_action.clone(),
        })
    }
}

/// The index of the run with this pack in an inventory's state file.
fn inventory_run_index(inventory: &Path, pack: &Path) -> Option<usize> {
    let raw = storage::read_bytes(inventory, crate::inventory::MAX_STATE_BYTES).ok()?;
    let saved: Value = serde_json::from_slice(&raw).ok()?;
    saved["discovery_runs"].as_array()?.iter().position(|run| {
        run["pack_path"]
            .as_str()
            .is_some_and(|path| storage::path_identity(Path::new(path)).is_ok_and(|p| p == pack))
    })
}

/// How many ready searches one reply of the standalone relay prints.
const PRINTED_PROBES: usize = 5;

pub struct ReplayBackend<'a> {
    answers: &'a BTreeMap<String, Answer>,
}
impl<'a> ReplayBackend<'a> {
    pub fn new(answers: &'a BTreeMap<String, Answer>) -> Self {
        Self { answers }
    }
}
impl SearchBackend for ReplayBackend<'_> {
    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        let id = discovery::probe_id_for(view, query, start, end);
        let answer = self.answers.get(&id).ok_or_else(|| {
            Diagnostic::error(
                "MCP_PROBE_REQUIRED",
                "The next MCP measurement has no saved answer.",
            )
        })?;
        if answer.repository != view
            || answer.query != query
            || answer.start != start
            || answer.end != end
        {
            return Err(tampered());
        }
        if let Some(d) = &answer.diagnostic {
            return Err(d.clone());
        }
        if answer.outcome != "complete" {
            return Err(tampered());
        }
        Ok(id)
    }
    fn poll(&mut self, _: &str, job: &str, _: Instant) -> Result<Value, Diagnostic> {
        let answer = self.answers.get(job).ok_or_else(tampered)?;
        let rows = answer_rows(answer)?;
        let mut snapshot = json!({"done":true,"cancelled":false,"metaData":{"mcp":{"trace_id":answer.trace_id,"raw_sha256":answer.raw_sha256}}});
        snapshot["events"] = Value::Array(rows);
        Ok(snapshot)
    }
    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        Err(Diagnostic::error(
            "MCP_LIFECYCLE",
            "The agent, not cqlmatic, owns the MCP search lifecycle.",
        ))
    }
    fn delegated_lifecycle(&self) -> bool {
        true
    }
    fn observed_at(&self, job: &str) -> Option<String> {
        self.answers.get(job).map(|a| a.ingested_at.clone())
    }
}

fn tampered() -> Diagnostic {
    Diagnostic::error(
        "MCP_STATE_TAMPERED",
        "MCP state identity or saved probe does not match the discovery request.",
    )
}

pub const RUN_PACK_PROBLEM: &str = "Cannot use the pack that this discovery run saved";
pub const RUN_RECEIPT_PROBLEM: &str = "Cannot use the receipt that this discovery run saved";

/// The checkpoint itself is fine. A file that it committed is not the one it wrote.
fn lost_run_file(problem: &str, path: &Path) -> Diagnostic {
    Diagnostic::error(
        "MCP_STATE_TAMPERED",
        format!(
            "{problem} at {}. It is missing, unreadable or changed. Restore the original file.",
            path.display()
        ),
    )
}

use crate::encode_hex as raw_hex;

fn normalized_answer(answer: &Answer) -> Result<Result<Normalized, Diagnostic>, Diagnostic> {
    Ok(normalize_classified(
        &answer_bytes(answer)?,
        true,
        ResultFraming::saved(answer.extended_result_framing, answer.exact_result_framing),
    ))
}
/// Report the ceiling independently of the recorded failure verdict.
pub fn ended_at_row_limit(state: &State) -> bool {
    if state.session.is_some() {
        return session::ended_at_row_limit(state);
    }
    state.status == "failed"
        && state
            .failure
            .as_ref()
            .is_some_and(|d| d.code == "MCP_DEADLINE")
        && state.answers.values().any(|answer| {
            answer.outcome == "failed"
                && normalized_answer(answer).is_ok_and(|result| {
                    result
                        .is_ok_and(|result| result.rows.len() > discovery::row_limit(&answer.query))
                })
        })
}

fn answer_bytes(answer: &Answer) -> Result<Vec<u8>, Diagnostic> {
    capture_bytes(&answer.raw_hex, &answer.raw_sha256)
}
fn capture_bytes(raw_hex: &str, raw_sha256: &str) -> Result<Vec<u8>, Diagnostic> {
    if raw_hex.len() > MAX_CAPTURE_BYTES * 2 || !raw_hex.len().is_multiple_of(2) {
        return Err(tampered());
    }
    let raw = crate::decode_hex(raw_hex)
        .or_else(|| {
            // Earlier checkpoint readers also accepted a leading plus in a two-byte pair.
            if !raw_hex.contains('+') {
                return None;
            }
            raw_hex
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
                .collect()
        })
        .ok_or_else(tampered)?;
    if sha256_hex(&raw) != raw_sha256 {
        return Err(tampered());
    }
    Ok(raw)
}
// Releases before 0.1.8 recorded a shape error when the hosted `result` was an error object.
fn earlier_hosted_diagnostic(producer: &str, raw: &[u8], saved: &Diagnostic) -> bool {
    matches!(
        producer,
        "0.1.0" | "0.1.1" | "0.1.2" | "0.1.3" | "0.1.4" | "0.1.5" | "0.1.6" | "0.1.7"
    ) && producer != env!("CARGO_PKG_VERSION")
        && normalize_classified(raw, false, ResultFraming::Original)
            .is_err_and(|earlier| same_diagnostic(saved, &earlier))
}
fn same_diagnostic(a: &Diagnostic, b: &Diagnostic) -> bool {
    serde_json::to_value(a).ok() == serde_json::to_value(b).ok()
}
fn path_identity(path: &Path) -> Result<PathBuf, Diagnostic> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| Diagnostic::error("LOCAL_PATH", "Cannot resolve the current directory."))?
            .join(path)
    };
    let path = absolute.as_path();
    let name = path
        .file_name()
        .ok_or_else(|| Diagnostic::error("LOCAL_PATH", "Discovery paths need filenames."))?;
    let mut parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| Diagnostic::error("LOCAL_PATH", "Invalid discovery directory."))?;
    let mut missing = Vec::new();
    while !parent.exists() {
        missing.push(
            parent
                .file_name()
                .ok_or_else(|| Diagnostic::error("LOCAL_PATH", "Invalid discovery directory."))?
                .to_os_string(),
        );
        parent = parent
            .parent()
            .ok_or_else(|| Diagnostic::error("LOCAL_PATH", "Invalid discovery directory."))?;
    }
    if !parent.is_dir() {
        return Err(Diagnostic::error(
            "LOCAL_PATH",
            "Discovery parent must be a directory.",
        ));
    }
    let mut result = fs::canonicalize(parent)
        .map_err(|_| Diagnostic::error("LOCAL_PATH", "Cannot resolve discovery directory."))?;
    for component in missing.iter().rev() {
        result.push(component);
    }
    result.push(name);
    Ok(result)
}
fn distinct_paths(paths: &[&Path]) -> Result<(), Diagnostic> {
    let mut unique = BTreeSet::new();
    for path in paths {
        let identity = if path.exists() {
            fs::canonicalize(path).map_err(|_| {
                Diagnostic::error("LOCAL_PATH", "Cannot resolve existing discovery path.")
            })?
        } else {
            path_identity(path)?
        };
        if !unique.insert(path_key(identity)) {
            return Err(Diagnostic::error(
                "CLI_INPUT",
                "State, pack and receipt paths must be different.",
            ));
        }
    }
    for path in paths {
        let lock = path_identity(&storage::writer_lock_path(path)?)?;
        if unique.contains(&path_key(lock)) {
            return Err(Diagnostic::error(
                "CLI_INPUT",
                "Discovery destinations must not overlap writer lock paths.",
            ));
        }
    }
    Ok(())
}
fn path_key(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        // New destination filenames cannot be canonicalized before they exist.
        PathBuf::from(path.to_string_lossy().to_lowercase())
    }
    #[cfg(not(windows))]
    {
        path
    }
}
fn digest(request: &DiscoverRequest) -> String {
    sha256_hex(&serde_json::to_vec(request).expect("discovery request serializes"))
}
fn state_bytes(state: &State) -> Result<Vec<u8>, Diagnostic> {
    encode_into(state, Vec::new())
}

fn encode_into(state: &State, mut bytes: Vec<u8>) -> Result<Vec<u8>, Diagnostic> {
    bytes.clear();
    serde_json::to_writer_pretty(&mut bytes, state)
        .map_err(|_| Diagnostic::error("LOCAL_SERIALIZATION", "Cannot serialize MCP state."))?;
    if bytes.len() as u64 + 1 > state_byte_limit() {
        return Err(too_large(None));
    }
    Ok(bytes)
}
const RUN_SIZE: &str = "DISCOVERY_RUN_SIZE";
/// The map would hold too many records or bytes.
const PACK_SIZE: &str = "PACK_SIZE";

/// The map will hold too many records, or the run will not fit in its checkpoint, which holds every
/// answer, the whole map and a receipt.
fn too_large(sources: Option<usize>) -> Diagnostic {
    if sources == Some(1) {
        return Diagnostic::error(
            "DISCOVERY_MAP_FULL",
            "The map has no room for this source. A map holds at most 200,000 records, and a run takes at most 256 MiB with the map it adds to. Map the source in a separate inventory, and name that inventory with --inventory-state FILE to check queries on it.",
        );
    }
    Diagnostic::error(
        RUN_SIZE,
        "This run is too large to save. A map holds at most 200,000 records, and a run takes at most 256 MiB with the map it adds to. Map each of its sources in a separate run.",
    )
}
fn state_byte_limit() -> u64 {
    #[cfg(test)]
    {
        STATE_BYTE_LIMIT.with(|limit| limit.get())
    }
    #[cfg(not(test))]
    {
        MAX_PACK_BYTES
    }
}
fn store(writer: &storage::Writer, state: &State) -> Result<(), Diagnostic> {
    writer.commit_bytes(&state_bytes(state)?, MAX_PACK_BYTES)
}
fn run_id(state: &State) -> String {
    sha256_hex(
        &serde_json::to_vec(&(
            &state.request_sha256,
            &state.created_at,
            &state.pack,
            &state.receipt,
        ))
        .expect("run identity serializes"),
    )
}
fn validate_receipt_captures(
    state: &State,
    captures: &[discovery::Capture],
) -> Result<(), Diagnostic> {
    if captures.len()
        != state.answers.len() + state.session.as_ref().map_or(0, |s| s.captures.len())
    {
        return Err(tampered());
    }
    let mut seen = BTreeSet::new();
    for capture in captures {
        let id = discovery::probe_id(state.request.repository(), &capture.probe);
        if let Some(session) = &state.session
            && session.transport == Transport::Native
        {
            let saved = session.captures.get(&id).ok_or_else(tampered)?;
            if !seen.insert(id) || frozen_json(capture)? != frozen_json(saved)? {
                return Err(tampered());
            }
            continue;
        }
        let answer = state.answers.get(&id).ok_or_else(tampered)?;
        if !seen.insert(id)
            || answer.outcome != "complete"
            || answered_in_time(state, answer).is_err()
            || capture.retrieved_at != answer.ingested_at
            || capture.receipt.query != answer.query
            || capture.receipt.start != answer.start
            || capture.receipt.end != answer.end
            || capture.receipt.completion != "complete"
            || capture
                .receipt
                .metadata
                .as_ref()
                .and_then(|v| v.pointer("/mcp/raw_sha256"))
                .and_then(Value::as_str)
                != Some(answer.raw_sha256.as_str())
        {
            return Err(tampered());
        }
    }
    Ok(())
}

fn validate_skip_notices(
    diagnostics: &[Diagnostic],
    require_no_change: bool,
) -> Result<Vec<String>, Diagnostic> {
    let mut skipped_ids = Vec::new();
    let mut seen = BTreeSet::new();
    let mut no_change_count = 0usize;
    for diagnostic in diagnostics {
        if diagnostic.code == census_conflicts::SOURCE_CONFLICT_SKIPPED {
            let Some(retained_id) = diagnostic
                .reference
                .as_deref()
                .filter(|id| !id.trim().is_empty())
            else {
                return Err(tampered());
            };
            if diagnostic.severity != Severity::Warning
                || diagnostic.message.trim().is_empty()
                || !seen.insert(retained_id.to_owned())
            {
                return Err(tampered());
            }
            skipped_ids.push(retained_id.to_owned());
        } else if diagnostic.code == census_conflicts::CENSUS_NO_CHANGE {
            if diagnostic.severity != Severity::Warning || diagnostic.message.trim().is_empty() {
                return Err(tampered());
            }
            no_change_count += 1;
        }
    }
    if require_no_change {
        if skipped_ids.is_empty() || no_change_count != 1 {
            return Err(tampered());
        }
    } else if no_change_count != 0 {
        return Err(tampered());
    }
    Ok(skipped_ids)
}

fn receipt_mode(state: &State) -> &'static str {
    if state
        .session
        .as_ref()
        .is_some_and(|s| s.transport == Transport::Native)
    {
        "native"
    } else {
        "mcp"
    }
}

fn verified_report(state: &State, bytes: &str, run_id: &str) -> Result<DiscoverReport, Diagnostic> {
    let receipt =
        parse_unique_json(bytes.as_bytes(), "Invalid frozen receipt.").map_err(|_| tampered())?;
    if receipt["mode"] != receipt_mode(state)
        || receipt["request_sha256"] != state.request_sha256
        || receipt["run_id"] != run_id
    {
        return Err(tampered());
    }
    serde_json::from_value(receipt).map_err(|_| tampered())
}

fn validate_intent(state: &State, intent: &ActivationIntent) -> Result<(), Diagnostic> {
    if intent.request_sha256 != state.request_sha256
        || intent.run_id != run_id(state)
        || intent.pack_bytes.len() as u64 > MAX_PACK_BYTES
        || intent.receipt_bytes.len() as u64 > MAX_PACK_BYTES
        || !intent.pack_bytes.ends_with('\n')
        || !intent.receipt_bytes.ends_with('\n')
        || sha256_hex(intent.pack_bytes.as_bytes()) != intent.pack_sha256
        || sha256_hex(intent.receipt_bytes.as_bytes()) != intent.receipt_sha256
        || intent.predecessor_pack_sha256.as_ref().is_some_and(|hash| {
            hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    {
        return Err(tampered());
    }
    // The receipt check only needs the sources after the map has passed full validation.
    let pack = environment::GuardPack::decode(intent.pack_bytes.as_bytes())
        .map_err(|_| tampered())?
        .pack;
    drop(pack.data.fields);
    let report = verified_report(state, &intent.receipt_bytes, &intent.run_id)?;
    if pack.environment != state.request.environment
        || report.environment != state.request.environment
        || report.status != "complete"
        || !report.active_pack_updated
    {
        return Err(tampered());
    }
    if !state.request.skip_conflicts {
        if report
            .diagnostics
            .iter()
            .any(census_conflicts::is_conflict_notice)
        {
            return Err(tampered());
        }
    } else {
        let skipped_ids = validate_skip_notices(&report.diagnostics, false)?;
        for retained_id in skipped_ids {
            let preserved = pack
                .data
                .sources
                .iter()
                .filter_map(|record| environment::source(record).ok())
                .find(|source| source.id == retained_id)
                .is_some_and(|source| {
                    !environment::discovery_compatible_restrictions(
                        &source.selectors.unwrap_or_default(),
                    )
                });
            if !preserved {
                return Err(tampered());
            }
        }
    }
    validate_receipt_captures(state, &report.captures)
}

fn validate_no_change_intent(state: &State, intent: &NoChangeIntent) -> Result<(), Diagnostic> {
    let valid_predecessor =
        |hash: &String| hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit());
    if !state.request.census
        || state.request.depth != discovery::DiscoveryDepth::SourcesOnly
        || intent.request_sha256 != state.request_sha256
        || intent.run_id != run_id(state)
        || intent.receipt_bytes.len() as u64 > MAX_PACK_BYTES
        || !intent.receipt_bytes.ends_with('\n')
        || sha256_hex(intent.receipt_bytes.as_bytes()) != intent.receipt_sha256
        || intent
            .predecessor_pack_sha256
            .as_ref()
            .is_some_and(|hash| !valid_predecessor(hash))
    {
        return Err(tampered());
    }
    let report = verified_report(state, &intent.receipt_bytes, &intent.run_id)?;
    if report.environment != state.request.environment || report.active_pack_updated {
        return Err(tampered());
    }
    if state.request.scout_only {
        if state.request.skip_conflicts
            || report.status != "complete"
            || report.captures.len() != 1
            || report
                .diagnostics
                .iter()
                .any(census_conflicts::is_conflict_notice)
        {
            return Err(tampered());
        }
    } else if state.request.skip_conflicts {
        if intent.predecessor_pack_sha256.is_none()
            || report.status != census_conflicts::NO_CHANGE_STATUS
        {
            return Err(tampered());
        }
        validate_skip_notices(&report.diagnostics, true)?;
    } else {
        return Err(tampered());
    }
    validate_receipt_captures(state, &report.captures)
}
fn optional_bytes(path: &Path) -> Result<Option<Vec<u8>>, Diagnostic> {
    match fs::symlink_metadata(path) {
        Ok(_) => storage::read_bytes(path, MAX_PACK_BYTES).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Diagnostic::error(
            "LOCAL_IO",
            format!("Cannot inspect discovery path: {e}"),
        )),
    }
}
fn read_state(path: &Path) -> Result<State, Diagnostic> {
    let state = inspect_state(path)?;
    require_current_producer(&state)?;
    Ok(state)
}

/// Refuse lifecycle changes to inspected history from another producing version or plan.
pub fn require_current_producer(state: &State) -> Result<(), Diagnostic> {
    if state.producer_version != env!("CARGO_PKG_VERSION") {
        return Err(Diagnostic::error(
            "MCP_STATE_PRODUCER",
            format!(
                "Discovery checkpoint was written by CQLmatic {}, but this build is {}. Preserve the inventory and checkpoint files. Settle all outstanding inventory searches before any new search dispatch, and prevent concurrent inventory execution throughout standalone recovery. Use the producing release's standalone checkpoint workflow for an unowned run. For paused unowned resumable MCP runs, use env discover --mcp --state CHECKPOINT --resume, then --dispatch PROBE_ID and --answer PROBE_ID=RESULT_FILE for each authorized emitted search. Runs bound to inventory require their producing release with compatible inventory, or a tested recovery build. Standalone completion does not register inventory completion.",
                state.producer_version,
                env!("CARGO_PKG_VERSION")
            ),
        ));
    }
    if state.discovery_algorithm != DISCOVERY_ALGORITHM {
        return Err(Diagnostic::error(
            "MCP_STATE_PRODUCER",
            "Discovery checkpoint was prepared under an earlier discovery plan; this build can inspect it but not continue it. Preserve the inventory and checkpoint files.",
        ));
    }
    Ok(())
}

/// Verify protected lifecycle history without granting execution or resume compatibility.
pub fn inspect_state(path: &Path) -> Result<State, Diagnostic> {
    inspect_state_for_producer(path, env!("CARGO_PKG_VERSION"))
}
fn inspect_state_for_producer(path: &Path, producer: &str) -> Result<State, Diagnostic> {
    inspect_checkpoint(path, producer, None)
}

/// Verify a marked run's surviving activation artifacts. The inventory cleaner
/// supplies the verified live or detached paths, which may now be absent.
pub fn inspect_prune_leftovers(
    path: &Path,
    pack: &Path,
    receipt: &Path,
) -> Result<State, Diagnostic> {
    inspect_checkpoint(path, env!("CARGO_PKG_VERSION"), Some((pack, receipt)))
}

fn inspect_checkpoint(
    path: &Path,
    producer: &str,
    leftovers: Option<(&Path, &Path)>,
) -> Result<State, Diagnostic> {
    let bytes = storage::read_bytes(path, MAX_PACK_BYTES)?;
    let state = inspect_checkpoint_bytes(&bytes, producer, false)?;
    if path_identity(&state.pack)? != state.pack || path_identity(&state.receipt)? != state.receipt
    {
        return Err(tampered());
    }
    distinct_paths(&[path, &state.pack, &state.receipt])?;
    if state.status == "activated" {
        let (pack, receipt) = leftovers.unwrap_or((&state.pack, &state.receipt));
        let committed = |problem, path: &Path, intact: &dyn Fn(&[u8]) -> bool| {
            let bytes = match leftovers {
                Some(_) => optional_bytes(path)?,
                None => Some(
                    storage::read_bytes(path, MAX_PACK_BYTES)
                        .map_err(|_| lost_run_file(problem, path))?,
                ),
            };
            if bytes.is_some_and(|bytes| !intact(&bytes)) {
                return Err(lost_run_file(problem, path));
            }
            Ok(())
        };
        let receipt_bytes = if let Some(intent) = state.activation.as_ref() {
            let expected = state.pack_sha256.as_deref().ok_or_else(tampered)?;
            committed(RUN_PACK_PROBLEM, pack, &|bytes| {
                expected == sha256_hex(bytes)
            })?;
            &intent.receipt_bytes
        } else if let Some(intent) = state.no_change.as_ref() {
            &intent.receipt_bytes
        } else {
            return Err(tampered());
        };
        committed(RUN_RECEIPT_PROBLEM, receipt, &|bytes| {
            bytes == receipt_bytes.as_bytes()
        })?;
    }
    Ok(state)
}

pub(crate) fn known_historical_producer(producer: &str) -> bool {
    matches!(
        producer,
        "0.1.0"
            | "0.1.1"
            | "0.1.2"
            | "0.1.3"
            | "0.1.4"
            | "0.1.5"
            | "0.1.6"
            | "0.1.7"
            | "0.1.8"
            | "0.1.9"
            | "0.1.10"
            | "0.1.11"
            | "0.1.12"
            | "0.1.13"
            | "0.1.14"
            | "0.1.15"
            | "0.1.16"
            | "0.1.17"
            | "0.1.18"
            | "0.1.19"
            | "0.1.20"
            | FIRST_V8_PRODUCER
    )
}

fn compatible_resumable_producer(producer: &str) -> bool {
    known_historical_producer(producer)
        && !matches!(
            producer,
            "0.1.0" | "0.1.1" | "0.1.2" | "0.1.3" | "0.1.4" | "0.1.5"
        )
}

/// Each plan has its producers: earlier releases wrote the earlier plan, 0.1.14 the sampleless
/// one, 0.1.15 the separate-volume one, 0.1.16 the previous one, 0.1.17 through 0.1.20 the
/// short-listing one, and 0.2.0 the current one. The unreleased v7 plan stays version-bound.
fn checkpoint_plan_accepts_producer(algorithm: &str, writer: &str, reader: &str) -> bool {
    match algorithm {
        DISCOVERY_ALGORITHM => {
            writer == reader || (writer == FIRST_V8_PRODUCER && reader == env!("CARGO_PKG_VERSION"))
        }
        WIDE_LISTING_DISCOVERY_ALGORITHM => writer == reader,
        SHORT_LISTING_DISCOVERY_ALGORITHM => SHORT_LISTING_PRODUCERS.contains(&writer),
        PREVIOUS_DISCOVERY_ALGORITHM => writer == PREVIOUS_PRODUCER,
        SEPARATE_VOLUME_DISCOVERY_ALGORITHM => writer == SEPARATE_VOLUME_PRODUCER,
        SAMPLELESS_DISCOVERY_ALGORITHM => writer == SAMPLELESS_PRODUCER,
        // Only releases before 0.1.14 and the reading build's own history can carry this plan.
        _ => {
            writer == reader
                || !matches!(
                    writer,
                    SAMPLELESS_PRODUCER
                        | SEPARATE_VOLUME_PRODUCER
                        | PREVIOUS_PRODUCER
                        | FIRST_V8_PRODUCER
                ) && !SHORT_LISTING_PRODUCERS.contains(&writer)
        }
    }
}

fn inspect_checkpoint_bytes(
    bytes: &[u8],
    producer: &str,
    offline: bool,
) -> Result<State, Diagnostic> {
    if bytes.len() as u64 > MAX_PACK_BYTES {
        return Err(tampered());
    }
    let header = parse_unique_json(bytes, "Cannot decode MCP state.").map_err(|_| tampered())?;
    if header.get("format").and_then(Value::as_str) == Some("cqlmatic-mcp-state")
        && ((header.get("schema_version").and_then(Value::as_u64) == Some(3)
            && header.get("session").is_none())
            || header
                .get("schema_version")
                .and_then(Value::as_u64)
                .is_none_or(|version| ![STATE_SCHEMA_VERSION as u64, 3].contains(&version))
            || !header
                .get("discovery_algorithm")
                .and_then(Value::as_str)
                .is_some_and(|plan| {
                    [
                        DISCOVERY_ALGORITHM,
                        WIDE_LISTING_DISCOVERY_ALGORITHM,
                        SHORT_LISTING_DISCOVERY_ALGORITHM,
                        PREVIOUS_DISCOVERY_ALGORITHM,
                        SEPARATE_VOLUME_DISCOVERY_ALGORITHM,
                        SAMPLELESS_DISCOVERY_ALGORITHM,
                        EARLIER_DISCOVERY_ALGORITHM,
                    ]
                    .contains(&plan)
                }))
    {
        return Err(Diagnostic::error(
            "MCP_STATE_RESTART",
            "MCP state uses an incompatible discovery algorithm or schema; restart discovery with new state and receipt paths. Existing packs remain readable.",
        ));
    }
    let state: State = serde_json::from_value(header)
        .map_err(|_| Diagnostic::error("MCP_STATE_TAMPERED", "Cannot decode MCP state."))?;
    // Producer compatibility permits inspection, never cross-version lifecycle changes.
    let compatible_history = match state.schema_version {
        STATE_SCHEMA_VERSION => {
            state.session.is_none() && known_historical_producer(&state.producer_version)
        }
        3 => compatible_resumable_producer(&state.producer_version),
        _ => false,
    };
    if state.format != "cqlmatic-mcp-state"
        || ![STATE_SCHEMA_VERSION, 3].contains(&state.schema_version)
        || (state.schema_version == 3) != state.session.is_some()
        || (state.producer_version != producer && !compatible_history)
        || !checkpoint_plan_accepts_producer(
            &state.discovery_algorithm,
            &state.producer_version,
            producer,
        )
        || (![
            DISCOVERY_ALGORITHM,
            WIDE_LISTING_DISCOVERY_ALGORITHM,
            SHORT_LISTING_DISCOVERY_ALGORITHM,
        ]
        .contains(&state.discovery_algorithm.as_str())
            && (state.request.scout_only
                || state.request.scout_repository.is_some()
                || state.request.partial_listing
                || state.request.skip_conflicts))
        || !matches!(
            state.status.as_str(),
            "needs-probes"
                | "activation-blocked"
                | "activating"
                | "activated"
                | "failed"
                | "paused"
                | "cancel-requested"
                | "cleanup-pending"
        )
        || state.request_sha256 != digest(&state.request)
        || discovery::validate_request(&state.request).is_err()
        || environment::parse_time(&state.created_at).is_err()
    {
        return Err(tampered());
    }
    if offline {
        session::validate_offline(&state, producer)?;
    } else {
        session::validate(&state, producer)?;
    }
    if !state.pack.is_absolute() || !state.receipt.is_absolute() || state.pack == state.receipt {
        return Err(tampered());
    }
    if state.activation.is_some() && state.no_change.is_some() {
        return Err(tampered());
    }
    if let Some(intent) = &state.activation {
        validate_intent(&state, intent)?;
    }
    if let Some(intent) = &state.no_change {
        validate_no_change_intent(&state, intent)?;
    }
    if state.status == "activated" {
        if state.failure.is_some() {
            return Err(tampered());
        }
        match (&state.activation, &state.no_change) {
            (Some(intent), None) => {
                let expected = state.pack_sha256.as_deref().ok_or_else(tampered)?;
                if expected != intent.pack_sha256 {
                    return Err(tampered());
                }
            }
            (None, Some(_)) => {
                if state.pack_sha256.is_some() {
                    return Err(tampered());
                }
            }
            _ => return Err(tampered()),
        }
    } else if state.pack_sha256.is_some()
        || (state.status == "failed") != state.failure.is_some()
        || (state.status == "activating")
            != (state.activation.is_some() || state.no_change.is_some())
    {
        return Err(tampered());
    }
    for (id, answer) in &state.answers {
        if discovery::probe_id_for(
            &answer.repository,
            &answer.query,
            &answer.start,
            &answer.end,
        ) != *id
            || answer.repository != state.request.repository()
            || environment::parse_time(&answer.ingested_at).is_err()
        {
            return Err(tampered());
        }
        // Replay ingestion's deadline precedence while still checking the raw capture hash.
        let normalized = normalized_answer(answer)?;
        let row_limit = discovery::row_limit(&answer.query);
        match answered_in_time(&state, answer).and(normalized) {
            Ok(value)
                if value.rows.len() > row_limit
                    && answer.outcome == "failed"
                    && answer
                        .diagnostic
                        .as_ref()
                        .is_some_and(|d| d.code == "SEARCH_ROW_LIMIT")
                    && answer.trace_id.is_none() => {}
            Ok(value)
                if value.rows.len() <= row_limit
                    && answer.outcome == "complete"
                    && answer.diagnostic.is_none()
                    && answer.trace_id == value.trace_id => {}
            Err(d)
                if answer.outcome == "failed"
                    && answer.diagnostic.as_ref().is_some_and(|saved| {
                        same_diagnostic(saved, &d)
                            || (matches!(d.code.as_str(), "MCP_DEADLINE" | "MCP_TOOL_ERROR")
                                && answer_bytes(answer).is_ok_and(|raw| {
                                    earlier_hosted_diagnostic(&state.producer_version, &raw, saved)
                                }))
                    })
                    && answer.trace_id.is_none() => {}
            _ => return Err(tampered()),
        }
    }
    Ok(state)
}

/// Read an activated run and its verified frozen report without enabling resume.
pub fn inspect_completed_report(path: &Path) -> Result<(State, DiscoverReport), Diagnostic> {
    let state = inspect_state(path)?;
    if state.status != "activated" {
        return Err(Diagnostic::error(
            "DISCOVERY_PHASE",
            "Only an activated discovery run supplies a completed report.",
        ));
    }
    let receipt_bytes = state.completed_receipt_bytes().ok_or_else(tampered)?;
    let report = serde_json::from_str(receipt_bytes).map_err(|_| tampered())?;
    Ok((state, report))
}

fn answer_rows(answer: &Answer) -> Result<Vec<Value>, Diagnostic> {
    Ok(normalized_answer(answer)?
        .map_err(|_| tampered())?
        .rows
        .into_iter()
        .map(Value::Object)
        .collect())
}

fn successes(state: &State) -> Result<BTreeMap<String, Vec<Value>>, Diagnostic> {
    state
        .answers
        .iter()
        .filter(|(_, answer)| answer.outcome == "complete")
        .map(|(id, answer)| Ok((id.clone(), answer_rows(answer)?)))
        .collect()
}
fn pending(state: &State) -> Result<Vec<Probe>, Diagnostic> {
    let sparse_fieldset_fallback = state
        .session
        .as_ref()
        .is_some_and(|session| session.sparse_fieldset_fallback);
    let rows = if sparse_fieldset_fallback {
        session::accepted_rows(state)?
    } else {
        successes(state)?
    };
    let remaining = state.request.max_queries.saturating_sub(
        state
            .session
            .as_ref()
            .map_or(state.answers.len(), |session| session.attempts_len()) as u32,
    );
    Ok(
        discovery::frontier_with_policy(&state.request, &rows, sparse_fieldset_fallback)?
            .into_iter()
            .take(remaining as usize)
            .collect(),
    )
}
fn wire_probe(state: &State, p: &Probe) -> Value {
    json!({"probe_id":discovery::probe_id(state.request.repository(),p),"kind":p.kind,"source":p.source,"fields":p.fields,"field":p.field,"mcp":{"tool":"falcon_search_ngsiem","arguments":{"query_string":p.query,"start":p.start,"end":p.end,"repository":state.request.repository()}}})
}
pub fn cost(state: &State, ready: usize) -> Cost {
    let limit = state.request.max_queries;
    let figures = |e: Option<discovery::ExpectedSearches>| {
        e.map_or((None, None, None), |e| {
            (Some(e.low), Some(e.minimum_all_live), Some(e.high))
        })
    };
    // An earlier-plan checkpoint keeps the figures of its own plan.
    let (expected_low, minimum_all_live, expected_high) = match state.discovery_algorithm.as_str() {
        DISCOVERY_ALGORITHM => figures(discovery::expected_searches(&state.request)),
        WIDE_LISTING_DISCOVERY_ALGORITHM => {
            figures(discovery::wide_listing_plan_searches(&state.request))
        }
        SHORT_LISTING_DISCOVERY_ALGORITHM => {
            figures(discovery::short_listing_plan_searches(&state.request))
        }
        PREVIOUS_DISCOVERY_ALGORITHM => figures(discovery::previous_plan_searches(&state.request)),
        SEPARATE_VOLUME_DISCOVERY_ALGORITHM => {
            figures(discovery::separate_volume_plan_searches(&state.request))
        }
        SAMPLELESS_DISCOVERY_ALGORITHM => {
            figures(discovery::sampleless_plan_searches(&state.request))
        }
        _ => discovery::earlier_plan_searches(&state.request).map_or((None, None, None), |e| {
            (Some(e.0.min(limit)), None, e.1.map(|high| high.min(limit)))
        }),
    };
    Cost {
        searches: Searches {
            used: state
                .session
                .as_ref()
                .map_or(state.answers.len(), |session| session.attempts_len()),
            ready,
            expected_low,
            minimum_all_live,
            expected_high,
            limit,
            below_expected_high: minimum_all_live.and(expected_high).map(|high| limit < high),
        },
        answer_bytes: state
            .session
            .as_ref()
            .is_none_or(|session| session.transport != Transport::Native)
            .then(|| {
                state
                    .answers
                    .values()
                    .map(|answer| answer.raw_hex.len() / 2)
                    .sum::<usize>()
                    + state
                        .session
                        .as_ref()
                        .map_or(0, |session| session.answer_bytes())
            }),
        time: session::time(state),
    }
}
/// Whether a native run ended, with evidence to import, because every selected source had zero events.
fn ended_all_quiet(state: &State) -> bool {
    state.status == "failed"
        && native_proof::native_checkpoint_algorithm(&state.discovery_algorithm)
        && state
            .session
            .as_ref()
            .is_some_and(|s| s.transport == Transport::Native)
        && state
            .failure
            .as_ref()
            .is_some_and(|d| d.message == discovery::ALL_QUIET_SOURCES)
}
fn progress(
    state: &State,
    status: &'static str,
    probes: Vec<Probe>,
    active_pack_updated: bool,
    diagnostics: Vec<Diagnostic>,
) -> StepOutput {
    let expired = time_limit_passed(state, &discovery::timestamp());
    let owner = match &state.session {
        None => RelayOwner::Legacy,
        Some(session) => session
            .inventory_owner
            .clone()
            .map_or(RelayOwner::Standalone, |inventory| {
                RelayOwner::Inventory(inventory, state.pack.clone())
            }),
    };
    let quiet_source_ids = quiet_source_ids(state).ok().flatten();
    let events_source_ids = events_excluding_quiet(state, quiet_source_ids.as_deref());
    StepOutput {
        mode: if state
            .session
            .as_ref()
            .is_some_and(|s| s.transport == Transport::Native)
        {
            "native"
        } else {
            "mcp"
        },
        outstanding_probe: outstanding_probe(state),
        cancellation_report: (owner == RelayOwner::Standalone)
            .then(|| cancellation_report_fields(state))
            .flatten(),
        expired,
        can_resume: status == "paused" && has_discovery_work_after_resume(state),
        next_action: discovery::account_advice(&diagnostics)
            .map(str::to_owned)
            .or_else(|| ended_all_quiet(state).then(|| native_proof::ALL_QUIET_IMPORT.to_owned())),
        last_ended: last_ended_search(state),
        owner,
        status,
        answered: state.answers.len() + state.session.as_ref().map_or(0, |s| s.captures.len()),
        max_queries: state.request.max_queries,
        cost: cost(state, probes.len()),
        probes: probes
            .iter()
            .map(|probe| wire_probe(state, probe))
            .collect(),
        active_pack_updated,
        diagnostics,
        completion: (status == "complete").then(|| {
            let intent = state
                .activation
                .as_ref()
                .expect("completed state has a verified activation intent");
            VerifiedCompletion {
                pack_path: state.pack.clone(),
                receipt_path: state.receipt.clone(),
                pack_sha256: intent.pack_sha256.clone(),
                predecessor_pack_sha256: intent.predecessor_pack_sha256.clone(),
            }
        }),
        terminal_failure: status == "failed" && state.status == "failed",
        quiet_source_ids,
        events_source_ids,
        needs_more_time: session::needs_more_time(state),
    }
}

/// Source IDs whose accepted volume answer is zero, in request order, from the checkpoint's
/// verified answers. Only plans that measure every volume first record them, each by the volume
/// search of its own plan.
pub fn quiet_source_ids(state: &State) -> Result<Option<Vec<String>>, Diagnostic> {
    use discovery::Graph;
    let graph = match state.discovery_algorithm.as_str() {
        EARLIER_DISCOVERY_ALGORITHM => return Ok(None),
        DISCOVERY_ALGORITHM => Graph::Current,
        WIDE_LISTING_DISCOVERY_ALGORITHM
        | SHORT_LISTING_DISCOVERY_ALGORITHM
        | PREVIOUS_DISCOVERY_ALGORITHM => Graph::WideListing,
        _ => Graph::SeparateVolume,
    };
    // Only the census and volume searches can change this summary.
    let quiet = discovery::quiet_sources_by(&state.request, graph, |id| {
        if let Some(capture) = state.session.as_ref().and_then(|s| s.captures.get(id)) {
            return Ok(Some(Cow::Borrowed(&capture.receipt.events)));
        }
        state
            .answers
            .get(id)
            .filter(|a| a.outcome == "complete")
            .map(|answer| answer_rows(answer).map(Cow::Owned))
            .transpose()
    })?;
    Ok(Some(quiet.iter().map(discovery::source_id).collect()))
}
/// Source IDs whose accepted volume answer shows events, under the same plans.
pub fn events_source_ids(state: &State) -> Result<Vec<String>, Diagnostic> {
    Ok(events_excluding_quiet(
        state,
        quiet_source_ids(state)?.as_deref(),
    ))
}

fn events_excluding_quiet(state: &State, quiet: Option<&[String]>) -> Vec<String> {
    let Some(quiet) = quiet else {
        return vec![];
    };
    state
        .session
        .iter()
        .flat_map(|session| &session.attempts)
        .filter(|attempt| {
            attempt.outcome == "complete"
                && matches!(attempt.probe.kind.as_str(), "volume" | "volume-dataset")
        })
        .map(|attempt| discovery::source_id(&attempt.probe.source))
        .filter(|id| !quiet.contains(id))
        .collect()
}
/// Whether this answer came within the time that its run allows for answers. A resumable run limits
/// the start of a search, which its attempts show.
fn answered_in_time(state: &State, answer: &Answer) -> Result<(), Diagnostic> {
    if state.session.is_some() {
        return Ok(());
    }
    elapsed(state, &answer.ingested_at).map(drop)
}
fn elapsed(state: &State, now: &str) -> Result<Duration, Diagnostic> {
    if let Some(session) = &state.session {
        return session.remaining(state, now);
    }
    let created = environment::parse_time(&state.created_at).map_err(|_| tampered())?;
    let now = environment::parse_time(now).map_err(|_| tampered())?;
    if now < created {
        return Err(tampered());
    }
    let seconds = (now - created).as_seconds_f64();
    if seconds >= state.request.max_seconds as f64 {
        return Err(Diagnostic::error(
            "MCP_DEADLINE",
            "Discovery wall-clock budget expired before the last answer was ingested.",
        ));
    }
    Ok(Duration::from_secs_f64(
        state.request.max_seconds as f64 - seconds,
    ))
}

pub fn init(
    request: DiscoverRequest,
    state_path: &Path,
    pack_path: &Path,
    receipt_path: &Path,
) -> Result<StepOutput, Diagnostic> {
    discovery::validate_new_request(&request)?;
    if request.scout_only {
        return Err(Diagnostic::error(
            "DISCOVERY_TRANSPORT",
            "Scout-only requests require native discovery; use prepare-scout for an MCP-host census.",
        ));
    }
    let request = request.normalize_inputs()?;
    distinct_paths(&[state_path, pack_path, receipt_path])?;
    let state_path = path_identity(state_path)?;
    let pack_path = path_identity(pack_path)?;
    let receipt_path = path_identity(receipt_path)?;
    if state_path.exists() || receipt_path.exists() {
        return Err(Diagnostic::error(
            "CLI_INPUT",
            "MCP initialization requires new state and receipt paths.",
        ));
    }
    // Every MCP writer takes locks in state -> pack -> receipt order.
    let writer = storage::Writer::acquire(&state_path)?;
    let pack_writer = storage::Writer::acquire(&pack_path)?;
    let _receipt_writer = storage::Writer::acquire(&receipt_path)?;
    if pack_writer
        .existing()?
        .is_some_and(|p| p.environment != request.environment)
    {
        return Err(Diagnostic::error(
            "PACK_ENVIRONMENT_MISMATCH",
            "Active pack belongs to a different cloud/account/view.",
        ));
    }
    if receipt_path.exists() {
        return Err(Diagnostic::error(
            "CLI_INPUT",
            "MCP receipt path must not already exist.",
        ));
    }
    let created_at = discovery::timestamp();
    let state = State {
        format: "cqlmatic-mcp-state".into(),
        schema_version: STATE_SCHEMA_VERSION,
        discovery_algorithm: DISCOVERY_ALGORITHM.into(),
        producer_version: env!("CARGO_PKG_VERSION").into(),
        created_at,
        request_sha256: digest(&request),
        request,
        pack: pack_path,
        receipt: receipt_path,
        status: "needs-probes".into(),
        pack_sha256: None,
        failure: None,
        answers: BTreeMap::new(),
        activation: None,
        no_change: None,
        session: None,
    };
    let probes = pending(&state)?;
    if probes.is_empty() {
        return Err(Diagnostic::error(
            "MCP_PROBE_REQUIRED",
            "Discovery has no initial probes.",
        ));
    }
    elapsed(&state, &discovery::timestamp())?;
    writer.create_new_bytes(&state_bytes(&state)?, MAX_PACK_BYTES)?;
    Ok(progress(&state, "needs-probes", probes, false, vec![]))
}

fn fail_state(
    writer: &storage::Writer,
    state: &mut State,
    diagnostic: Diagnostic,
) -> Result<StepOutput, Diagnostic> {
    if let Some(session) = state
        .session
        .as_mut()
        .filter(|s| s.transport == Transport::Native)
    {
        session.pause_now()?;
    }
    state.status = "failed".into();
    state.failure = Some(diagnostic.clone());
    store(writer, state)?;
    Ok(progress(state, "failed", vec![], false, vec![diagnostic]))
}

fn fail_activation_read(
    writer: &storage::Writer,
    state: &mut State,
    mut diagnostic: Diagnostic,
) -> Result<StepOutput, Diagnostic> {
    if diagnostic.code == "LOCAL_IO"
        && state
            .session
            .as_ref()
            .is_some_and(|s| s.transport == Transport::Native)
    {
        if !diagnostic.message.contains(&format!("{:?}", state.pack)) {
            diagnostic.message = format!(
                "Cannot read starting pack {:?}. {}",
                state.pack, diagnostic.message
            );
        }
        return Err(diagnostic);
    }
    fail_state(writer, state, diagnostic)
}

fn merge_discovery(
    old: Option<&Pack>,
    mut candidate: Cow<'_, Pack>,
    skip_conflicts: bool,
    report: &mut DiscoverReport,
) -> Result<census_conflicts::MergePlan, Diagnostic> {
    // Only the writer has the previous map and knows which members were already saved.
    let (owners, warning) = discovery::EventOwners::measured(report, old);
    report
        .diagnostics
        .retain(|d| d.code != discovery::ACCOUNT_NOTICE);
    if let Some(notice) = &warning {
        let annotated = candidate.to_mut();
        owners.record(&mut annotated.data, Some(notice));
        annotated.content_digest = annotated.digest()?;
    }
    let plan =
        census_conflicts::plan_merge_with_owner_evidence(old, candidate, skip_conflicts, |data| {
            owners.record(data, warning.as_ref())
        });
    report.diagnostics.extend(warning);
    plan
}

fn activate(
    writer: &storage::Writer,
    state: &mut State,
    candidate: Pack,
    mut report: DiscoverReport,
) -> Result<StepOutput, Diagnostic> {
    let now = session::clock(state);
    if let Some(session) = state.session.as_mut() {
        session.pause_clock(&now)?;
        store(writer, state)?;
    }
    let pack_writer = match storage::Writer::acquire(&state.pack) {
        Ok(writer) => writer,
        Err(d) if d.code == "PACK_BUSY" => {
            state.status = "activation-blocked".into();
            store(writer, state)?;
            return Ok(progress(
                state,
                "activation-blocked",
                vec![],
                false,
                vec![d],
            ));
        }
        Err(d) => return fail_state(writer, state, d),
    };
    let old = match pack_writer.existing() {
        Ok(old) => old,
        Err(d) => return fail_activation_read(writer, state, d),
    };
    if state.session.is_some()
        && let Err(d) = session::ensure_predecessor(state)
    {
        return fail_activation_read(writer, state, d);
    }
    if old
        .as_ref()
        .is_some_and(|p| p.environment != state.request.environment)
    {
        return fail_state(
            writer,
            state,
            Diagnostic::error(
                "PACK_ENVIRONMENT_MISMATCH",
                "Active pack belongs to a different cloud/account/view.",
            ),
        );
    }
    let source_count = candidate.data.sources.len();
    let plan = match merge_discovery(
        old.as_ref(),
        Cow::Owned(candidate),
        state.request.skip_conflicts,
        &mut report,
    ) {
        Ok(plan) => plan,
        Err(d) if d.code == PACK_SIZE => {
            return fail_state(writer, state, too_large(Some(source_count)));
        }
        Err(d) => return fail_state(writer, state, d),
    };
    drop(old);
    let receipt_writer = match storage::Writer::acquire(&state.receipt) {
        Ok(writer) => writer,
        Err(d) if d.code == "PACK_BUSY" => {
            state.status = "activation-blocked".into();
            store(writer, state)?;
            return Ok(activation_blocked(state, d));
        }
        Err(d) => return fail_state(writer, state, d),
    };
    if optional_bytes(&state.receipt)?.is_some() {
        return fail_state(
            writer,
            state,
            Diagnostic::error(
                "LOCAL_IO",
                "MCP receipt path must remain absent before activation.",
            ),
        );
    }
    let predecessor = optional_bytes(&state.pack)?.map(|bytes| sha256_hex(&bytes));
    let intent_bytes = match freeze(state, plan, report, predecessor) {
        Err(d) if d.code == RUN_SIZE => {
            (state.activation, state.no_change) = (None, None);
            return fail_state(writer, state, too_large(Some(source_count)));
        }
        frozen => frozen?,
    };
    activation_checkpoint("before-intent")?;
    if let Err(d) = writer.commit_bytes(&intent_bytes, MAX_PACK_BYTES) {
        // A visible intent with unconfirmed directory durability must never authorize a pack write.
        return Ok(activation_blocked(state, d));
    }
    activation_checkpoint("after-intent")?;
    finish_activation(writer, &pack_writer, &receipt_writer, state, intent_bytes)
}

/// Put the finished map and receipt into the state, and return its bytes. Nothing is saved yet.
fn freeze(
    state: &mut State,
    plan: census_conflicts::MergePlan,
    mut report: DiscoverReport,
    predecessor: Option<String>,
) -> Result<Vec<u8>, Diagnostic> {
    match plan {
        census_conflicts::MergePlan::Updated {
            pack: merged,
            notices,
            ..
        } => {
            report.active_pack_updated = true;
            report.diagnostics.extend(notices.iter().cloned());
            let receipt = bind_receipt(state, &report)?;
            drop(report);
            let pack_bytes = frozen_json(&merged)?;
            drop(merged);
            let receipt_bytes = frozen_json(&receipt)?;
            drop(receipt);
            let intent = ActivationIntent {
                request_sha256: state.request_sha256.clone(),
                run_id: run_id(state),
                predecessor_pack_sha256: predecessor,
                pack_sha256: sha256_hex(pack_bytes.as_bytes()),
                pack_bytes,
                receipt_sha256: sha256_hex(receipt_bytes.as_bytes()),
                receipt_bytes,
            };
            validate_intent(state, &intent)?;
            state.activation = Some(intent);
            state.no_change = None;
        }
        census_conflicts::MergePlan::NoChange { notices, .. } => {
            report.status = census_conflicts::NO_CHANGE_STATUS.into();
            report.active_pack_updated = false;
            report.diagnostics.extend(notices.iter().cloned());
            let receipt = bind_receipt(state, &report)?;
            let receipt_bytes = frozen_json(&receipt)?;
            let intent = NoChangeIntent {
                request_sha256: state.request_sha256.clone(),
                run_id: run_id(state),
                predecessor_pack_sha256: predecessor,
                receipt_sha256: sha256_hex(receipt_bytes.as_bytes()),
                receipt_bytes,
            };
            validate_no_change_intent(state, &intent)?;
            state.activation = None;
            state.no_change = Some(intent);
        }
    }
    state.status = "activating".into();
    // Preflight both serialized states before the first activation side effect.
    let scratch = completed_state_bytes(state, Vec::new())?;
    encode_into(state, scratch)
}

/// Refuse a run that would be too large to save as soon as a field listing shows it, not after its
/// last search. Any other problem is left to the finished run.
fn check_finished_size(state: &State) -> Result<(), Diagnostic> {
    let last = state.session.as_ref().and_then(|s| s.attempts.last());
    let kind = last.map_or("", |attempt| &attempt.probe.kind);
    if !matches!(kind, "fieldset" | "kind-fieldset") {
        return Ok(());
    }
    let (candidate, report) = match session::rehearse(state) {
        Ok(finished) => finished,
        Err(d) if d.code == PACK_SIZE => return Err(too_large(None)),
        Err(_) => return Ok(()),
    };
    let source_count = candidate.data.sources.len();
    match finished_size(state, candidate, &report) {
        Ok(size) if size as u64 > state_byte_limit() => {}
        Err(d) if d.code == RUN_SIZE || d.code == PACK_SIZE => {}
        _ => return Ok(()),
    }
    Err(too_large(Some(source_count)))
}

/// The size of the checkpoint once it holds the rehearsed answers, map and receipt.
fn finished_size(
    state: &State,
    candidate: Pack,
    report: &DiscoverReport,
) -> Result<usize, Diagnostic> {
    let old = optional_bytes(&state.pack)?;
    let old = old.map(|bytes| storage::decode_pack(&bytes)).transpose()?;
    let plan = census_conflicts::plan_merge_with_owner_evidence(
        old.as_ref(),
        Cow::Owned(candidate),
        state.request.skip_conflicts,
        |_| {},
    )?;
    drop(old);
    let pack = match plan {
        census_conflicts::MergePlan::Updated { pack, .. } => frozen_json(&pack)?,
        census_conflicts::MergePlan::NoChange { .. } => String::new(),
    };
    let receipt = frozen_json(&bind_receipt(state, report)?)?;
    let later = report
        .captures
        .iter()
        .filter(|c| c.receipt.job_id.as_deref() == Some(discovery::REHEARSAL));
    let mut later = frozen_json(&later.collect::<Vec<_>>())?.len();
    if state
        .session
        .as_ref()
        .is_some_and(|s| s.transport == Transport::Native)
    {
        // A run over the API keeps each answer twice: with its attempt and with its capture.
        later *= 2;
    }
    Ok(state_bytes(state)?.len() + frozen_json(&(pack, receipt))?.len() + later)
}

pub(crate) fn activate_no_change(
    writer: &storage::Writer,
    state: &mut State,
    mut report: DiscoverReport,
) -> Result<StepOutput, Diagnostic> {
    if !state.request.scout_only || report.status != "complete" {
        return fail_state(
            writer,
            state,
            Diagnostic::error(
                "DISCOVERY_EVIDENCE",
                "Only a completed scout-only census activates without a candidate pack.",
            ),
        );
    }
    let now = session::clock(state);
    if let Some(session) = state.session.as_mut() {
        session.pause_clock(&now)?;
        store(writer, state)?;
    }
    let pack_writer = match storage::Writer::acquire(&state.pack) {
        Ok(writer) => writer,
        Err(d) if d.code == "PACK_BUSY" => {
            state.status = "activation-blocked".into();
            store(writer, state)?;
            return Ok(progress(
                state,
                "activation-blocked",
                vec![],
                false,
                vec![d],
            ));
        }
        Err(d) => return fail_state(writer, state, d),
    };
    let old = match pack_writer.existing() {
        Ok(old) => old,
        Err(d) => return fail_activation_read(writer, state, d),
    };
    if state.session.is_some()
        && let Err(d) = session::ensure_predecessor(state)
    {
        return fail_activation_read(writer, state, d);
    }
    if old
        .as_ref()
        .is_some_and(|p| p.environment != state.request.environment)
    {
        return fail_state(
            writer,
            state,
            Diagnostic::error(
                "PACK_ENVIRONMENT_MISMATCH",
                "Active pack belongs to a different cloud/account/view.",
            ),
        );
    }
    let receipt_writer = match storage::Writer::acquire(&state.receipt) {
        Ok(writer) => writer,
        Err(d) if d.code == "PACK_BUSY" => {
            state.status = "activation-blocked".into();
            store(writer, state)?;
            return Ok(activation_blocked(state, d));
        }
        Err(d) => return fail_state(writer, state, d),
    };
    if optional_bytes(&state.receipt)?.is_some() {
        return fail_state(
            writer,
            state,
            Diagnostic::error(
                "LOCAL_IO",
                "MCP receipt path must remain absent before activation.",
            ),
        );
    }
    let predecessor = optional_bytes(&state.pack)?.map(|bytes| sha256_hex(&bytes));
    report.active_pack_updated = false;
    let receipt = bind_receipt(state, &report)?;
    let receipt_bytes = frozen_json(&receipt)?;
    let intent = NoChangeIntent {
        request_sha256: state.request_sha256.clone(),
        run_id: run_id(state),
        predecessor_pack_sha256: predecessor,
        receipt_sha256: sha256_hex(receipt_bytes.as_bytes()),
        receipt_bytes,
    };
    validate_no_change_intent(state, &intent)?;
    state.activation = None;
    state.no_change = Some(intent);
    state.status = "activating".into();
    // Preflight both serialized states before the first activation side effect.
    let scratch = completed_state_bytes(state, Vec::new())?;
    let intent_bytes = encode_into(state, scratch)?;
    activation_checkpoint("before-intent")?;
    if let Err(d) = writer.commit_bytes(&intent_bytes, MAX_PACK_BYTES) {
        // A visible intent with unconfirmed directory durability must never authorize a receipt write.
        return Ok(activation_blocked(state, d));
    }
    activation_checkpoint("after-intent")?;
    finish_activation(writer, &pack_writer, &receipt_writer, state, intent_bytes)
}

fn bind_receipt(state: &State, report: &DiscoverReport) -> Result<Value, Diagnostic> {
    let mut receipt = serde_json::to_value(report)
        .map_err(|_| Diagnostic::error("LOCAL_SERIALIZATION", "Cannot serialize MCP receipt."))?;
    receipt["mode"] = json!(receipt_mode(state));
    receipt["request_sha256"] = json!(state.request_sha256);
    receipt["run_id"] = json!(run_id(state));
    Ok(receipt)
}

/// Apply a completed one-shot discovery merge with predecessor verification and the durability
/// error contract. Returns the committed pack when updated, or `None` on no-change or error.
pub fn apply_one_shot_merge(
    writer: &storage::Writer,
    pack_path: &Path,
    old: Option<&Pack>,
    predecessor_sha256: Option<&str>,
    candidate: &Pack,
    skip_conflicts: bool,
    report: &mut DiscoverReport,
) -> Option<Pack> {
    let current_hash = match optional_bytes(pack_path) {
        Ok(bytes) => bytes.map(|raw| sha256_hex(&raw)),
        Err(d) => {
            report.active_pack_updated = false;
            report.status = "error".into();
            report.diagnostics.push(d);
            return None;
        }
    };
    if current_hash.as_deref() != predecessor_sha256 {
        report.active_pack_updated = false;
        report.status = "error".into();
        report.diagnostics.push(Diagnostic::error(
            "MCP_ACTIVATION_CONFLICT",
            ACTIVATION_PACK_CONFLICT,
        ));
        return None;
    }
    match merge_discovery(old, Cow::Borrowed(candidate), skip_conflicts, report) {
        Ok(census_conflicts::MergePlan::Updated { pack, notices, .. }) => {
            let pack = *pack;
            report.diagnostics.extend(notices);
            if report.native_proof.is_some() {
                report.active_pack_updated = true;
                if let Err(d) =
                    bind_native_one_shot(report, predecessor_sha256.map(str::to_owned), Some(&pack))
                {
                    report.active_pack_updated = false;
                    report.status = "error".into();
                    report.diagnostics.push(d);
                    return None;
                }
            }
            match writer.commit(&pack) {
                Ok(()) => {
                    report.active_pack_updated = true;
                    Some(pack)
                }
                Err(d) => {
                    report.active_pack_updated = d.code == "PACK_DURABILITY";
                    report.status = "error".into();
                    report.diagnostics.push(d);
                    None
                }
            }
        }
        Ok(census_conflicts::MergePlan::NoChange { notices, .. }) => {
            report.active_pack_updated = false;
            report.status = census_conflicts::NO_CHANGE_STATUS.into();
            report.diagnostics.extend(notices);
            None
        }
        Err(d) => {
            report.active_pack_updated = false;
            report.status = "error".into();
            report.diagnostics.push(d);
            None
        }
    }
}
fn frozen_json(value: &impl Serialize) -> Result<String, Diagnostic> {
    let mut bytes = serde_json::to_string_pretty(value).map_err(|_| {
        Diagnostic::error(
            "LOCAL_SERIALIZATION",
            "Cannot serialize activation payload.",
        )
    })?;
    bytes.push('\n');
    if bytes.len() as u64 > MAX_PACK_BYTES {
        return Err(too_large(None));
    }
    Ok(bytes)
}
fn completed_state_bytes(state: &mut State, scratch: Vec<u8>) -> Result<Vec<u8>, Diagnostic> {
    let target = match (&state.activation, &state.no_change) {
        (Some(intent), None) => Some(intent.pack_sha256.clone()),
        (None, Some(_)) => None,
        _ => return Err(tampered()),
    };
    let prior_status = std::mem::replace(&mut state.status, "activated".into());
    let prior_hash = std::mem::replace(&mut state.pack_sha256, target);
    let bytes = encode_into(state, scratch);
    state.status = prior_status;
    state.pack_sha256 = prior_hash;
    bytes
}
fn visible_target(state: &State) -> bool {
    state.activation.as_ref().is_some_and(|intent| {
        optional_bytes(&state.pack)
            .ok()
            .flatten()
            .is_some_and(|bytes| sha256_hex(&bytes) == intent.pack_sha256)
    })
}
fn activation_blocked(state: &State, mut diagnostic: Diagnostic) -> StepOutput {
    if state
        .session
        .as_ref()
        .is_some_and(|s| s.transport == Transport::Native)
        && session::checkpoint_write_failed(&diagnostic)
    {
        session::add_native_resume_advice(&mut diagnostic);
    }
    progress(
        state,
        "activation-blocked",
        vec![],
        visible_target(state),
        vec![diagnostic],
    )
}
fn activation_conflict(state: &State, message: &str) -> StepOutput {
    progress(
        state,
        "failed",
        vec![],
        visible_target(state),
        vec![Diagnostic::error("MCP_ACTIVATION_CONFLICT", message)],
    )
}
fn recover_activation(
    writer: &storage::Writer,
    state: &mut State,
) -> Result<StepOutput, Diagnostic> {
    let pack_writer = match storage::Writer::acquire(&state.pack) {
        Ok(writer) => writer,
        Err(d) => return Ok(activation_blocked(state, d)),
    };
    let receipt_writer = match storage::Writer::acquire(&state.receipt) {
        Ok(writer) => writer,
        Err(d) => return Ok(activation_blocked(state, d)),
    };
    if let Err(d) = writer.confirm_durable() {
        return Ok(activation_blocked(state, d));
    }
    finish_activation(writer, &pack_writer, &receipt_writer, state, Vec::new())
}
pub const ACTIVATION_PACK_CONFLICT: &str = "Active pack differs from both the frozen predecessor and activation target. No files were replaced on this attempt; prior activation outcome is unknown.";
pub const ACTIVATION_RECEIPT_CONFLICT: &str =
    "Receipt differs from the frozen activation receipt. No files were replaced on this attempt.";
pub const ACTIVATION_RECEIPT_BEFORE_PACK: &str = "Receipt exists before its frozen pack target. No files were replaced on this attempt; prior activation outcome is unknown.";

fn activation_artifacts(
    state: &State,
    intent: &ActivationIntent,
) -> Result<(bool, bool), Diagnostic> {
    let current_pack = optional_bytes(&state.pack)?;
    let current_hash = current_pack.as_ref().map(|bytes| sha256_hex(bytes));
    let target_visible = current_hash.as_deref() == Some(intent.pack_sha256.as_str());
    if !target_visible && current_hash != intent.predecessor_pack_sha256 {
        return Err(Diagnostic::error(
            "MCP_ACTIVATION_CONFLICT",
            ACTIVATION_PACK_CONFLICT,
        ));
    }
    let receipt = optional_bytes(&state.receipt)?;
    if receipt
        .as_ref()
        .is_some_and(|bytes| bytes != intent.receipt_bytes.as_bytes())
    {
        return Err(Diagnostic::error(
            "MCP_ACTIVATION_CONFLICT",
            ACTIVATION_RECEIPT_CONFLICT,
        ));
    }
    if receipt.is_some() && !target_visible {
        return Err(Diagnostic::error(
            "MCP_ACTIVATION_CONFLICT",
            ACTIVATION_RECEIPT_BEFORE_PACK,
        ));
    }
    Ok((target_visible, receipt.is_some()))
}

fn no_change_artifacts(state: &State, intent: &NoChangeIntent) -> Result<bool, Diagnostic> {
    if state.status != "activated" {
        let current_pack = optional_bytes(&state.pack)?;
        let current_hash = current_pack.as_ref().map(|bytes| sha256_hex(bytes));
        if current_hash != intent.predecessor_pack_sha256 {
            return Err(Diagnostic::error(
                "MCP_ACTIVATION_CONFLICT",
                ACTIVATION_PACK_CONFLICT,
            ));
        }
    }
    let receipt = optional_bytes(&state.receipt)?;
    if receipt
        .as_ref()
        .is_some_and(|bytes| bytes != intent.receipt_bytes.as_bytes())
    {
        return Err(Diagnostic::error(
            "MCP_ACTIVATION_CONFLICT",
            ACTIVATION_RECEIPT_CONFLICT,
        ));
    }
    Ok(receipt.is_some())
}

/// Verify that the on-disk pack and receipt agree with the frozen activation, or that an
/// activation-blocked run without frozen intent has no stale receipt blocking recovery.
pub fn inspect_activation_artifacts(state: &State) -> Result<(), Diagnostic> {
    if state.status == "activation-blocked"
        && state.activation.is_none()
        && state.no_change.is_none()
    {
        if optional_bytes(&state.receipt)?.is_some() {
            return Err(Diagnostic::error(
                "LOCAL_IO",
                "MCP receipt path must remain absent before activation.",
            ));
        }
        return Ok(());
    }
    if let Some(intent) = state.activation.as_ref() {
        if let Some(session) = &state.session
            && intent.predecessor_pack_sha256 != session.predecessor_sha256
        {
            return Err(Diagnostic::error(
                "MCP_ACTIVATION_CONFLICT",
                "Frozen activation predecessor disagrees with the bound session predecessor.",
            ));
        }
        return activation_artifacts(state, intent).map(|_| ());
    }
    let intent = state.no_change.as_ref().ok_or_else(tampered)?;
    if let Some(session) = &state.session
        && intent.predecessor_pack_sha256 != session.predecessor_sha256
    {
        return Err(Diagnostic::error(
            "MCP_ACTIVATION_CONFLICT",
            "Frozen activation predecessor disagrees with the bound session predecessor.",
        ));
    }
    no_change_artifacts(state, intent).map(|_| ())
}

/// Report a current conflict with the frozen activation artifacts without attempting promotion.
pub fn pending_activation_conflict(state: &State) -> Option<Diagnostic> {
    if state.status != "activating" {
        return None;
    }
    if let Some(intent) = state.activation.as_ref() {
        activation_artifacts(state, intent)
            .err()
            .filter(|error| error.code == "MCP_ACTIVATION_CONFLICT")
    } else if let Some(intent) = state.no_change.as_ref() {
        no_change_artifacts(state, intent)
            .err()
            .filter(|error| error.code == "MCP_ACTIVATION_CONFLICT")
    } else {
        None
    }
}

fn receipt_notices(state: &State) -> Vec<Diagnostic> {
    let Some(receipt_bytes) = state.completed_receipt_bytes() else {
        return Vec::new();
    };
    #[derive(Deserialize)]
    struct Notices {
        diagnostics: Vec<Value>,
    }
    let Ok(receipt) = serde_json::from_str::<Notices>(receipt_bytes) else {
        return Vec::new();
    };
    receipt
        .diagnostics
        .into_iter()
        .filter_map(|item| serde_json::from_value::<Diagnostic>(item).ok())
        .filter(|diagnostic| {
            matches!(
                diagnostic.code.as_str(),
                "FIELD_MEASUREMENT_NOT_APPLIED"
                    | "SOURCE_MEASUREMENT_NOT_APPLIED"
                    | "DISCOVERY_VALUES_NOT_APPLIED"
                    | "DISCOVERY_NAMES_NOT_APPLIED"
                    | "DISCOVERY_PARTIAL_LISTING"
                    | "DISCOVERY_LISTING_UNKNOWN"
            ) || census_conflicts::is_conflict_notice(diagnostic)
                || diagnostic.code == discovery::ACCOUNT_NOTICE
                    && state
                        .session
                        .as_ref()
                        .is_some_and(|s| s.transport == Transport::Native)
        })
        .collect()
}

fn finish_activation(
    writer: &storage::Writer,
    pack_writer: &storage::Writer,
    receipt_writer: &storage::Writer,
    state: &mut State,
    scratch: Vec<u8>,
) -> Result<StepOutput, Diagnostic> {
    let completed_bytes = completed_state_bytes(state, scratch)?;
    if let Some(intent) = state.no_change.as_ref() {
        let receipt_exists = match no_change_artifacts(state, intent) {
            Ok(exists) => exists,
            Err(d) if d.code == "MCP_ACTIVATION_CONFLICT" => {
                return Ok(activation_conflict(state, &d.message));
            }
            Err(d) => return Err(d),
        };
        activation_checkpoint("before-receipt")?;
        let committed = if receipt_exists {
            receipt_writer.confirm_durable()
        } else {
            receipt_writer.commit_frozen_bytes(intent.receipt_bytes.as_bytes(), MAX_PACK_BYTES)
        };
        if let Err(d) = committed {
            return Ok(activation_blocked(state, d));
        }
        activation_checkpoint("after-receipt")?;
        activation_checkpoint("before-activated")?;
        state.pack_sha256 = None;
        state.status = "activated".into();
        if let Err(d) = writer.commit_bytes(&completed_bytes, MAX_PACK_BYTES) {
            return Ok(activation_blocked(state, d));
        }
        activation_checkpoint("after-activated")?;
        return Ok(progress(
            state,
            census_conflicts::NO_CHANGE_STATUS,
            vec![],
            false,
            receipt_notices(state),
        ));
    }
    let intent = state.activation.as_ref().ok_or_else(tampered)?;
    let (target_visible, receipt_exists) = match activation_artifacts(state, intent) {
        Ok(status) => status,
        Err(d) if d.code == "MCP_ACTIVATION_CONFLICT" => {
            return Ok(activation_conflict(state, &d.message));
        }
        Err(d) => return Err(d),
    };
    activation_checkpoint("before-pack")?;
    let committed = if target_visible {
        pack_writer.confirm_durable()
    } else {
        pack_writer.commit_frozen_bytes(intent.pack_bytes.as_bytes(), MAX_PACK_BYTES)
    };
    if let Err(d) = committed {
        return Ok(activation_blocked(state, d));
    }
    activation_checkpoint("after-pack")?;
    activation_checkpoint("before-receipt")?;
    let committed = if receipt_exists {
        receipt_writer.confirm_durable()
    } else {
        receipt_writer.commit_frozen_bytes(intent.receipt_bytes.as_bytes(), MAX_PACK_BYTES)
    };
    if let Err(d) = committed {
        return Ok(activation_blocked(state, d));
    }
    activation_checkpoint("after-receipt")?;
    activation_checkpoint("before-activated")?;
    state.pack_sha256 = Some(intent.pack_sha256.clone());
    state.status = "activated".into();
    if let Err(d) = writer.commit_bytes(&completed_bytes, MAX_PACK_BYTES) {
        return Ok(activation_blocked(state, d));
    }
    activation_checkpoint("after-activated")?;
    Ok(progress(
        state,
        "complete",
        vec![],
        true,
        receipt_notices(state),
    ))
}

#[cfg(test)]
thread_local! {
    static ACTIVATION_FAULT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    static STATE_BYTE_LIMIT: std::cell::Cell<u64> = const { std::cell::Cell::new(MAX_PACK_BYTES) };
}
fn activation_checkpoint(_stage: &str) -> Result<(), Diagnostic> {
    #[cfg(test)]
    if ACTIVATION_FAULT.with(|fault| {
        if fault.get() == Some(_stage) {
            fault.set(None);
            return true;
        }
        false
    }) {
        return Err(Diagnostic::error(
            "TEST_INTERRUPTED",
            "Injected activation interruption.",
        ));
    }
    Ok(())
}
/// Enough time to read the saved answers of a run again.
const REPLAY_TIME: Duration = Duration::from_secs(3600);
fn replay_mcp(state: &State, remaining: Duration) -> (Option<Pack>, DiscoverReport) {
    let mut replay = ReplayBackend::new(&state.answers);
    discovery::execute_with_policy(
        &state.request,
        &mut replay,
        Origin::Mcp,
        remaining,
        state
            .session
            .as_ref()
            .is_some_and(|session| session.sparse_fieldset_fallback),
    )
}

/// A paused relay may still activate after its final allowed search was accepted.
pub fn has_discovery_work_after_resume(state: &State) -> bool {
    state.session.as_ref().is_some_and(|session| {
        session.attempts_len() < state.request.max_queries as usize
            || (state.discovery_algorithm == DISCOVERY_ALGORITHM
                && session.transport == Transport::Mcp
                && {
                    let (candidate, report) = replay_mcp(state, REPLAY_TIME);
                    candidate.is_some() || (state.request.scout_only && report.status == "complete")
                })
    })
}

fn advance(writer: &storage::Writer, state: &mut State) -> Result<StepOutput, Diagnostic> {
    if state.status == "activated" {
        if let Err(d) = writer.confirm_durable() {
            return Ok(activation_blocked(state, d));
        }
        let no_change = state.no_change.is_some();
        return Ok(progress(
            state,
            if no_change {
                census_conflicts::NO_CHANGE_STATUS
            } else {
                "complete"
            },
            vec![],
            !no_change,
            receipt_notices(state),
        ));
    }
    if state.status == "activating" {
        return recover_activation(writer, state);
    }
    if state.status == "failed" {
        writer.confirm_parent_durable()?;
        let diagnostic = state
            .failure
            .clone()
            .expect("failed state has a diagnostic");
        return Ok(progress(state, "failed", vec![], false, vec![diagnostic]));
    }
    let remaining = if state.session.is_some() {
        // Reading saved answers again takes nothing of the time for searches.
        REPLAY_TIME
    } else if let Some(last_ingest) = state.answers.values().max_by_key(|answer| {
        environment::parse_time(&answer.ingested_at).expect("state times were validated")
    }) {
        if let Err(d) = elapsed(state, &last_ingest.ingested_at) {
            return fail_state(writer, state, d);
        }
        Duration::from_secs(state.request.max_seconds)
    } else {
        match elapsed(state, &session::clock(state)) {
            Ok(remaining) => remaining,
            Err(d) => return fail_state(writer, state, d),
        }
    };
    let (candidate, mut report) = replay_mcp(state, remaining);
    if let Some(candidate) = candidate {
        return activate(writer, state, candidate, report);
    }
    if state.request.scout_only && report.status == "complete" {
        return activate_no_change(writer, state, report);
    }
    // What stopped this step comes last, after warnings about sources that are finished.
    let diagnostic = report
        .diagnostics
        .pop()
        .expect("discovery failure has a diagnostic");
    if diagnostic.code == "MCP_PROBE_REQUIRED" {
        match pending(state) {
            Ok(probes) if !probes.is_empty() => {
                if let Err(d) =
                    check_finished_size(state).and_then(|()| session::check_census(state))
                {
                    return fail_state(writer, state, d);
                }
                // A timely earlier answer does not extend the budget for later measurements.
                match elapsed(state, &session::clock(state)) {
                    Ok(_) => {}
                    Err(d) if d.code == "MCP_DEADLINE" && state.session.is_some() => {
                        return session::pause_locked(writer, state);
                    }
                    Err(d) => return fail_state(writer, state, d),
                }
                state.status = "needs-probes".into();
                store(writer, state)?;
                return Ok(progress(state, "needs-probes", probes, false, vec![]));
            }
            Ok(_) => {}
            Err(d) => return fail_state(writer, state, d),
        }
        return fail_state(
            writer,
            state,
            Diagnostic::error("DISCOVERY_EVIDENCE", "Discovery query budget exhausted."),
        );
    }
    fail_state(writer, state, diagnostic)
}
pub fn step(state_path: &Path, answers: &[(String, PathBuf)]) -> Result<StepOutput, Diagnostic> {
    let writer = storage::Writer::acquire(state_path)?;
    let mut state = read_state(state_path)?;
    if state.session.is_some() {
        return session::step_resumable_locked(&writer, &mut state, answers, false);
    }
    if state.status == "failed" {
        return advance(&writer, &mut state);
    }
    if answers.iter().any(|(id, _)| state.answers.contains_key(id)) {
        return Err(Diagnostic::error(
            "MCP_ALREADY_ANSWERED",
            "This probe was already answered.",
        ));
    }
    if !answers.is_empty() && state.status != "needs-probes" {
        return Err(Diagnostic::error(
            "MCP_UNKNOWN_PROBE",
            "No new probes can be answered in this state.",
        ));
    }
    if answers.is_empty() && matches!(state.status.as_str(), "activated" | "activating") {
        return advance(&writer, &mut state);
    }
    let probes = pending(&state)?;
    let allowed = probes
        .iter()
        .map(|p| discovery::probe_id(state.request.repository(), p))
        .collect::<BTreeSet<_>>();
    let mut seen = BTreeSet::new();
    for (id, _) in answers {
        if state.answers.contains_key(id) || !seen.insert(id.clone()) {
            return Err(Diagnostic::error(
                "MCP_ALREADY_ANSWERED",
                "This probe was already answered.",
            ));
        }
        if !allowed.contains(id) {
            return Err(Diagnostic::error(
                "MCP_UNKNOWN_PROBE",
                "The probe was not emitted in the current batch.",
            ));
        }
    }
    for (id, path) in answers {
        let probe = probes
            .iter()
            .find(|p| discovery::probe_id(state.request.repository(), p) == *id)
            .expect("allowed probe exists");
        let raw = read_answer(path)?;
        let ingested_at = discovery::timestamp();
        let remaining = elapsed(&state, &ingested_at);
        let extended = uses_extended_framing(&raw);
        verify_fresh_result(&raw, |hash, body| {
            state.answers.values().any(|answer| {
                answer.outcome == "complete"
                    && matches_retained_measurement(&answer.raw_hex, &answer.raw_sha256, hash, body)
            })
        })?;
        let normalized = remaining.and_then(|_| {
            normalize_fresh(&raw).and_then(|value| {
                if value.rows.len() > discovery::row_limit(&probe.query) {
                    Err(Diagnostic::error(
                        "SEARCH_ROW_LIMIT",
                        "Result shape or row count exceeds the evidence budget.",
                    ))
                } else {
                    Ok(value)
                }
            })
        });
        let (outcome, trace_id, diagnostic) = match normalized {
            Ok(value) => ("complete".into(), value.trace_id, None),
            Err(d) => ("failed".into(), None, Some(d)),
        };
        let failure = diagnostic.clone();
        state.answers.insert(
            id.clone(),
            Answer {
                query: probe.query.clone(),
                start: probe.start.clone(),
                end: probe.end.clone(),
                repository: state.request.repository().to_owned(),
                outcome,
                trace_id,
                extended_result_framing: extended,
                exact_result_framing: true,
                raw_hex: raw_hex(&raw),
                raw_sha256: sha256_hex(&raw),
                ingested_at,
                diagnostic,
            },
        );
        store(&writer, &state)?;
        if let Some(d) = failure {
            return fail_state(&writer, &mut state, d);
        }
    }
    advance(&writer, &mut state)
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn capture_pairs_still_require_exact_bytes_and_digest() {
        let raw: Vec<_> = (0..=255).collect();
        let digest = sha256_hex(&raw);
        let encoded = crate::encode_hex(&raw);
        assert_eq!(capture_bytes(&encoded, &digest).unwrap(), raw);
        assert_eq!(
            capture_bytes(&encoded.to_uppercase(), &digest).unwrap(),
            raw
        );
        let small = [10, 255];
        assert_eq!(capture_bytes("+AfF", &sha256_hex(&small)).unwrap(), small);
        for invalid in ["+aff0", "+gff", "0a-f", "0aé", "0aff"] {
            assert!(capture_bytes(invalid, &digest).is_err());
        }
    }

    struct Run {
        directory: PathBuf,
        state: PathBuf,
        pack: PathBuf,
        receipt: PathBuf,
    }
    impl Drop for Run {
        fn drop(&mut self) {
            STATE_BYTE_LIMIT.with(|limit| limit.set(MAX_PACK_BYTES));
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    struct SaveFaultBackend<'a> {
        state: &'a Path,
        starts: Vec<String>,
        stopped: Vec<String>,
        fault_at: &'static str,
        failed_saves: usize,
        failed_stops: usize,
        clock: Option<Instant>,
        phase_asked: std::cell::Cell<usize>,
    }

    impl SearchBackend for SaveFaultBackend<'_> {
        fn start(
            &mut self,
            _: &str,
            query: &str,
            _: &str,
            _: &str,
            _: Instant,
        ) -> Result<String, Diagnostic> {
            if !self.starts.is_empty() {
                assert_eq!(
                    self.stopped.last().unwrap(),
                    &format!("synthetic-job-{}", self.starts.len())
                );
            }
            if self.starts.len() == 1 && self.fault_at.starts_with("no-start") {
                if self.fault_at == "no-start" {
                    storage::inject_snapshot_write_failure(self.state, self.failed_saves);
                }
                return Err(Diagnostic::error(
                    "AUTH_REJECTED",
                    "Synthetic preflight refusal.",
                ));
            }
            self.starts.push(query.into());
            if self.fault_at == "provider-error" {
                return Err(Diagnostic::error("LOCAL_IO", "Cannot read search input."));
            }
            if self.starts.len() == 2 && matches!(self.fault_at, "start" | "start-delete-failed") {
                storage::inject_snapshot_write_failure(self.state, self.failed_saves);
            }
            Ok(format!("synthetic-job-{}", self.starts.len()))
        }

        fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
            if self.fault_at == "scout" {
                return Ok(
                    json!({"done":true,"cancelled":false,"metaData":{},"events":[{"#repo":"example_a","#type":"events","events":10}]}),
                );
            }
            if self.starts.len() == 2 && self.fault_at == "answer" {
                storage::inject_snapshot_write_failure(self.state, self.failed_saves);
            }
            Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":[{"events":10}]}))
        }

        fn stop(&mut self, _: &str, job: &str, _: Instant) -> Result<(), Diagnostic> {
            self.stopped.push(job.into());
            if job == "synthetic-job-2" && matches!(self.fault_at, "stop" | "stop-failed") {
                storage::inject_snapshot_write_failure(self.state, self.failed_saves);
            }
            if job == "synthetic-job-2"
                && matches!(self.fault_at, "stop-failed" | "start-delete-failed")
            {
                return Err(Diagnostic::error("STOP_DENIED", "Synthetic failure."));
            }
            if job == "synthetic-job-2" && self.failed_stops > 0 {
                self.failed_stops -= 1;
                return Err(Diagnostic::error("HTTP_TRANSPORT", "Synthetic failure."));
            }
            Ok(())
        }

        fn start_dispatch_phase(&self) -> Option<crate::network::DispatchPhase> {
            // The second question comes after the start returned, for its receipt.
            self.phase_asked.set(self.phase_asked.get() + 1);
            if self.fault_at == "no-start-receipt" && self.phase_asked.get() == 2 {
                storage::inject_snapshot_write_failure(self.state, self.failed_saves);
            }
            None
        }

        fn cleanup_now(&self) -> Instant {
            self.clock.unwrap_or_else(Instant::now)
        }

        fn wait_for_cleanup_retry(
            &mut self,
            delay: Duration,
            _: Instant,
        ) -> Result<(), Diagnostic> {
            self.clock = Some(self.cleanup_now() + delay);
            Ok(())
        }

        fn wait_for_cleanup_until(&mut self, deadline: Instant) -> Result<(), Diagnostic> {
            assert_eq!(
                deadline.duration_since(self.cleanup_now()),
                Duration::from_secs(120)
            );
            self.clock = Some(deadline);
            Ok(())
        }

        fn observed_at(&self, job: &str) -> Option<String> {
            #[cfg(unix)]
            if job == "synthetic-job-1" && self.fault_at == "predecessor" {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(
                    self.state.with_file_name("pack.json"),
                    fs::Permissions::from_mode(0o000),
                )
                .unwrap();
            }
            if job == "synthetic-job-2" && self.fault_at == "capture" {
                storage::inject_snapshot_write_failure(self.state, self.failed_saves);
            }
            #[cfg(unix)]
            if job == "synthetic-job-2" && self.fault_at == "unreadable" {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(self.state, fs::Permissions::from_mode(0o000)).unwrap();
                storage::inject_snapshot_write_failure(self.state, self.failed_saves);
            }
            if job == "synthetic-job-2" && self.fault_at == "directory-sync" {
                storage::inject_snapshot_fault(self.state, "directory-sync");
            }
            None
        }
    }

    #[test]
    fn native_snapshot_write_failure_keeps_saved_answers_resumable() {
        for (fault_at, failed_saves, failed_stops, answered, repeat_second) in [
            ("capture", 1, 0, 2, false),
            ("capture", 2, 0, 1, false),
            ("stop", 1, 0, 2, false),
            ("stop", 2, 0, 1, false),
            ("start", 1, 0, 1, true),
            ("start", 1, 2, 1, true),
            ("directory-sync", 0, 0, 2, false),
            ("stop-failed", 2, 0, 1, false),
            ("answer", 2, 0, 2, false),
            ("start", 4, 0, 1, true),
            ("start", 1000, 0, 1, true),
            ("start-delete-failed", 1000, 0, 1, true),
        ] {
            let run = empty_run();
            init_resumable(
                snapshot_test_request(),
                &run.state,
                &run.pack,
                &run.receipt,
                Transport::Native,
            )
            .unwrap();
            let mut backend = SaveFaultBackend {
                state: &run.state,
                starts: vec![],
                stopped: vec![],
                fault_at,
                failed_saves,
                failed_stops,
                clock: Some(Instant::now()),
                phase_asked: Default::default(),
            };
            let output = run_native(&run.state, &mut backend).unwrap();
            storage::inject_snapshot_write_failure(&run.state, 0);
            eprintln!(
                "{fault_at}/{failed_saves}: exit {} {}",
                output.exit_code(),
                json!(output)
            );
            assert_eq!(output.exit_code(), 3);
            let unsaved_start = fault_at.starts_with("start") && failed_saves == 1000;
            let cleanup_pending = matches!(fault_at, "capture" | "stop" | "stop-failed")
                && failed_saves == 2
                || unsaved_start;
            assert_eq!(
                output.status,
                if cleanup_pending {
                    "cleanup-pending"
                } else {
                    "paused"
                }
            );
            assert_eq!(output.answered, answered);
            let diagnostic = &output.diagnostics[0];
            let reason = if fault_at == "directory-sync" {
                "injected interruption"
            } else {
                "os error 5"
            };
            assert_eq!(
                diagnostic.code,
                if fault_at == "directory-sync" {
                    "PACK_DURABILITY"
                } else {
                    "LOCAL_IO"
                }
            );
            assert!(
                diagnostic.message.contains("state.json") && diagnostic.message.contains(reason),
                "{diagnostic:?}"
            );
            if unsaved_start {
                assert_eq!(output.diagnostics.len(), 1);
                assert!(
                    diagnostic.message.contains("synthetic-job-2")
                        && diagnostic
                            .message
                            .contains(if fault_at == "start-delete-failed" {
                                "deletion unconfirmed"
                            } else {
                                "deletion confirmed"
                            })
                        && diagnostic.message.contains("--resume")
                );
                assert!(!diagnostic.message.contains("--settle-native"));
            } else {
                assert!(diagnostic.message.contains("--resume"));
            }
            if fault_at == "stop-failed" {
                assert!(diagnostic.message.contains("STOP_DENIED"), "{diagnostic:?}");
            }
            let saved = inspect_state(&run.state).unwrap();
            assert_ne!(saved.status, "failed");
            assert_eq!(has_in_flight(&saved), cleanup_pending);
            assert_eq!(backend.stopped[0], "synthetic-job-1");
            assert_eq!(
                backend.stopped[1..],
                vec!["synthetic-job-2"; 1 + failed_stops]
            );
            if unsaved_start {
                assert_eq!(
                    resume(&run.state).unwrap_err().code,
                    "DISCOVERY_CLEANUP_PENDING"
                );
                let stops = backend.stopped.clone();
                backend.fault_at = "";
                let paused = recover_native_cleanup(&run.state, &mut backend).unwrap();
                assert_eq!((paused.status, paused.answered), ("paused", 1));
                assert_eq!(backend.stopped, stops);
                let cleanup = native_cleanup_status(&run.state).unwrap();
                assert_eq!(cleanup["cleanup_summary"]["expired_starts"], 1);
                assert_eq!(cleanup["attempts"], 2);
                resume(&run.state).unwrap();
                assert_eq!(
                    run_native(&run.state, &mut backend).unwrap().status,
                    "complete"
                );
                continue;
            }
            if cleanup_pending {
                assert_eq!(
                    resume(&run.state).unwrap_err().code,
                    "DISCOVERY_CLEANUP_PENDING"
                );
                backend.fault_at = "";
                assert_eq!(
                    recover_native_cleanup(&run.state, &mut backend)
                        .unwrap()
                        .status,
                    "paused"
                );
                assert_eq!(backend.stopped.last().unwrap(), "synthetic-job-2");
            }
            resume(&run.state).unwrap();
            let output = run_native(&run.state, &mut backend).unwrap();
            assert_eq!(output.status, "complete");
            assert_eq!(output.answered, 3);
            assert_eq!(backend.starts.len(), if repeat_second { 4 } else { 3 });
            assert!(
                backend.starts[1..]
                    .iter()
                    .all(|query| query != &backend.starts[0])
            );
            if repeat_second {
                assert_eq!(backend.starts[1], backend.starts[2]);
            }
        }
    }

    fn snapshot_test_request() -> DiscoverRequest {
        serde_json::from_value(json!({
            "schema_version": 1,
            "environment": {"cloud": "us1", "tenant": "0".repeat(32), "view": "search-all"},
            "start": "2026-01-01T00:00:00Z",
            "end": "2026-01-01T01:00:00Z",
            "sources": [{"repo": "example_a"}, {"repo": "example_b"}, {"repo": "example_c"}],
            "depth": "sources-only",
            "max_queries": 6,
            "max_seconds": 120
        }))
        .unwrap()
    }

    #[test]
    fn blocked_native_snapshot_recovers_a_nonstart_without_terminal_evidence() {
        for (fault_at, failed_saves, status) in [
            ("no-start", 6, "paused"),
            ("no-start", 1000, "cleanup-pending"),
            ("no-start-receipt", 6, "paused"),
            ("no-start-receipt", 1000, "cleanup-pending"),
        ] {
            let run = empty_run();
            init_resumable(
                snapshot_test_request(),
                &run.state,
                &run.pack,
                &run.receipt,
                Transport::Native,
            )
            .unwrap();
            let started = Instant::now();
            let mut backend = SaveFaultBackend {
                state: &run.state,
                starts: vec![],
                stopped: vec![],
                fault_at,
                failed_saves,
                failed_stops: 0,
                clock: Some(started),
                phase_asked: Default::default(),
            };
            let paused = run_native(&run.state, &mut backend).unwrap();
            storage::inject_snapshot_write_failure(&run.state, 0);
            assert_eq!(
                (paused.exit_code(), paused.status, paused.answered),
                (3, status, 1)
            );
            assert_eq!(backend.starts.len(), 1);
            let message = &paused.diagnostics[0].message;
            if status == "cleanup-pending" {
                assert_eq!(backend.cleanup_now() - started, Duration::from_secs(120));
                assert!(message.contains("No search was sent") && message.contains("--resume"));
                assert!(!message.contains("--settle-native"));
            } else {
                assert!(message.contains("--resume"));
                assert!(!has_in_flight(&inspect_state(&run.state).unwrap()));
                backend.fault_at = "";
                resume(&run.state).unwrap();
                assert_eq!(
                    run_native(&run.state, &mut backend).unwrap().status,
                    "complete"
                );
                assert_eq!(backend.starts.len(), 3);
            }
        }
    }

    /// Somebody sets the clock of its machine at this step.
    struct ClockBackend {
        set_at: &'static str,
        clock: Option<&'static str>,
        ending: &'static str,
        starts: usize,
        stops: usize,
        asked: std::cell::Cell<bool>,
    }

    const SET_BACK: Option<&str> = Some("2020-01-01T00:00:00Z");

    impl ClockBackend {
        fn step(&self, step: &str) {
            if self.set_at == format!("{step} {}", self.starts) {
                discovery::WALL_CLOCK.set(self.clock);
            }
            assert!(
                self.ending != format!("killed at {step} {}", self.starts),
                "Synthetic end of the process."
            );
        }
    }

    impl SearchBackend for ClockBackend {
        fn start(
            &mut self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: Instant,
        ) -> Result<String, Diagnostic> {
            self.starts += 1;
            self.step("start");
            let code = match self.ending {
                "paused" => "AUTH_REJECTED",
                "failed" => "HTTP_START_REJECTED",
                "cleanup-pending" => "HTTP_START_AMBIGUOUS",
                _ => "",
            };
            if self.starts == 2 && !code.is_empty() {
                return Err(Diagnostic::error(code, "Synthetic failure."));
            }
            Ok(format!("synthetic-job-{}", self.starts))
        }

        fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
            self.step("poll");
            Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":[{"events":10}]}))
        }

        fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
            self.stops += 1;
            self.step("stop");
            if self.stops == 2 {
                return Err(Diagnostic::error("HTTP_TRANSPORT", "Synthetic failure."));
            }
            Ok(())
        }

        fn wait_for_cleanup_retry(&mut self, _: Duration, _: Instant) -> Result<(), Diagnostic> {
            Ok(())
        }

        fn wait_for_cleanup_until(&mut self, _: Instant) -> Result<(), Diagnostic> {
            Err(Diagnostic::error("CANCELLED", "Synthetic interruption"))
        }

        fn start_dispatch_phase(&self) -> Option<crate::network::DispatchPhase> {
            // The last question about a failed start comes when its end has a time.
            self.step(if self.asked.replace(true) {
                "receipt"
            } else {
                "failure"
            });
            None
        }

        fn observed_at(&self, _: &str) -> Option<String> {
            self.step("observed");
            None
        }
    }

    #[test]
    fn a_native_run_goes_on_when_the_clock_is_set_back() {
        let refused = ["paused", "failed", "cleanup-pending"];
        let started = ["killed at poll 2", "killed at stop 2", "complete"];
        for (set_back_at, endings) in [
            ("observed 1", [refused, started].concat()),
            ("start 2", [refused, started].concat()),
            ("receipt 2", refused.to_vec()),
            ("poll 2", started.to_vec()),
            ("stop 2", started[1..].to_vec()),
            ("observed 2", started[2..].to_vec()),
        ] {
            for ending in endings {
                let run = empty_run();
                init_resumable(
                    snapshot_test_request(),
                    &run.state,
                    &run.pack,
                    &run.receipt,
                    Transport::Native,
                )
                .unwrap();
                let mut backend = ClockBackend {
                    set_at: set_back_at,
                    clock: SET_BACK,
                    ending,
                    starts: 0,
                    stops: 0,
                    asked: Default::default(),
                };
                let output = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_native(&run.state, &mut backend)
                }));
                let case = format!("{set_back_at}, {ending}");
                let every_time_is_in_order = || {
                    let saved: State =
                        serde_json::from_slice(&fs::read(&run.state).unwrap()).unwrap();
                    session::validate_offline(&saved, env!("CARGO_PKG_VERSION")).expect(&case);
                };
                let killed = output.is_err();
                if !killed {
                    assert_eq!(output.unwrap().expect(&case).status, ending, "{case}");
                    every_time_is_in_order();
                }
                assert_eq!(killed, ending.starts_with("killed"), "{case}");
                assert_eq!(discovery::WALL_CLOCK.get(), SET_BACK, "{case}");

                // The next process reads the same file and goes on, while the clock is still behind.
                let [right, behind] = [None, SET_BACK].map(|clock| {
                    discovery::WALL_CLOCK.set(clock);
                    native_cleanup_status(&run.state).expect(&case)
                });
                assert_eq!(behind, right, "{case}");
                backend.ending = "complete";
                if killed {
                    recover_native_cleanup(&run.state, &mut backend).expect(&case);
                } else if ending == "cleanup-pending" {
                    settle_as_not_started(&run).expect(&case);
                }
                every_time_is_in_order();
                if ending != "failed" {
                    resume(&run.state).expect(&case);
                    let output = run_native(&run.state, &mut backend).expect(&case);
                    assert_eq!((output.status, output.answered), ("complete", 3), "{case}");
                    every_time_is_in_order();
                }
                discovery::WALL_CLOCK.set(None);
            }
        }
    }

    #[test]
    fn a_settlement_can_be_read_when_the_clock_is_set_back_afterwards() {
        let run = empty_run();
        init_resumable(
            snapshot_test_request(),
            &run.state,
            &run.pack,
            &run.receipt,
            Transport::Native,
        )
        .unwrap();
        let mut backend = ClockBackend {
            set_at: "",
            clock: None,
            ending: "cleanup-pending",
            starts: 0,
            stops: 0,
            asked: Default::default(),
        };
        run_native(&run.state, &mut backend).unwrap();
        settle_as_not_started(&run).unwrap();
        discovery::WALL_CLOCK.set(SET_BACK);
        backend.ending = "complete";
        resume(&run.state).unwrap();
        assert_eq!(
            run_native(&run.state, &mut backend).unwrap().status,
            "complete"
        );
        discovery::WALL_CLOCK.set(None);
    }

    #[test]
    fn a_lookup_record_knows_the_used_time_when_the_clock_is_set_back() {
        let run = empty_run();
        discovery::WALL_CLOCK.set(Some("2026-02-01T00:00:00Z"));
        init_resumable(
            snapshot_test_request(),
            &run.state,
            &run.pack,
            &run.receipt,
            Transport::Native,
        )
        .unwrap();
        // The second start fails 119 of 120 seconds later. That leaves no time for another search.
        let mut backend = ClockBackend {
            set_at: "start 2",
            clock: Some("2026-02-01T00:01:59Z"),
            ending: "cleanup-pending",
            starts: 0,
            stops: 0,
            asked: Default::default(),
        };
        run_native(&run.state, &mut backend).unwrap();
        let [right, behind] =
            [("right", backend.clock), ("behind", SET_BACK)].map(|(name, clock)| {
                discovery::WALL_CLOCK.set(clock);
                let lookup = run.directory.join(name);
                write_native_lookup(&run.state, &lookup).unwrap();
                fs::read_to_string(lookup).unwrap()
            });
        discovery::WALL_CLOCK.set(None);
        assert!(right.contains("the original active-time budget has expired"));
        assert_eq!(behind, right);
    }

    #[test]
    fn a_relay_run_goes_on_when_the_clock_is_set_back() {
        // Every search is dispatched, answered, paused and resumed.
        for set_back_after in 0..12 {
            let run = empty_run();
            let mut output = init_resumable(
                snapshot_test_request(),
                &run.state,
                &run.pack,
                &run.receipt,
                Transport::Mcp,
            )
            .unwrap();
            let mut done = 0;
            let mut step_done = |result: Result<StepOutput, Diagnostic>| {
                let output = result.unwrap_or_else(|refusal| {
                    panic!("set back after {set_back_after}, {done}: {refusal:?}")
                });
                if done == set_back_after {
                    discovery::WALL_CLOCK.set(SET_BACK);
                }
                done += 1;
                output
            };
            for search in 0..3 {
                let id = output.probes[0]["probe_id"].as_str().unwrap().to_owned();
                step_done(dispatch(&run.state, &id));
                let answer = run.directory.join(format!("answer-{search}.json"));
                fs::write(&answer, r#"{"result":[{"events":10}]}"#).unwrap();
                output = step_done(step(&run.state, &[(id, answer)]));
                if search < 2 {
                    assert_eq!(step_done(pause(&run.state)).status, "paused");
                    output = step_done(resume(&run.state));
                }
            }
            assert_eq!((output.status, output.answered), ("complete", 3));
            // The run is also in order for a reader whose clock is right again.
            discovery::WALL_CLOCK.set(None);
            assert_eq!(inspect_state(&run.state).unwrap().status, "activated");
        }
    }

    #[test]
    fn a_check_of_a_relay_run_computes_a_fixed_number_of_ids_for_each_answer() {
        let run = empty_run();
        let mut request = snapshot_test_request();
        request.sources = (0..20)
            .map(|n| serde_json::from_value(json!({"repo": format!("example_{n}")})).unwrap())
            .collect();
        request.max_queries = 20;
        let mut output =
            init_resumable(request, &run.state, &run.pack, &run.receipt, Transport::Mcp).unwrap();
        let ids = || {
            discovery::PROBE_IDS.set(0);
            inspect_state(&run.state).unwrap();
            discovery::PROBE_IDS.get()
        };
        let mut after = vec![];
        for search in 0..20 {
            let id = output.probes[0]["probe_id"].as_str().unwrap().to_owned();
            dispatch(&run.state, &id).unwrap();
            let answer = run.directory.join(format!("answer-{search}.json"));
            fs::write(&answer, r#"{"result":[{"events":10}]}"#).unwrap();
            output = step(&run.state, &[(id, answer)]).unwrap();
            after.push(ids());
        }
        assert_eq!(output.status, "complete");
        // The last five answers cost what the five before them cost.
        assert_eq!(after[18] - after[13], after[13] - after[8], "{after:?}");
    }

    /// Settle the open search with a record that the provider never started it.
    fn settle_as_not_started(run: &Run) -> Result<StepOutput, Diagnostic> {
        let lookup = run.directory.join("lookup.json");
        write_native_lookup(&run.state, &lookup)?;
        let lookup: Value = serde_json::from_slice(&fs::read(lookup).unwrap()).unwrap();
        let mut evidence = lookup["settlement_binding"].clone();
        let at = &lookup["dispatch_ended_at"];
        evidence["settlement_kind"] = json!("not-started");
        evidence["provider_correlation"] = json!({
            "kind": "request-trace-id",
            "correlation_id": "synthetic-trace",
            "observed_at": at,
            "repository": evidence["repository"],
            "query_sha256": evidence["query_sha256"],
            "start": evidence["start"],
            "end": evidence["end"],
        });
        evidence["terminal_record"] = json!({
            "source": "provider-rejection-record",
            "http_status": 429,
            "terminal_state": "rejected",
            "recorded_at": at,
            "provider_record_sha256": "0".repeat(64),
            "summary": "Synthetic record of a rejected start.",
        });
        let file = run.directory.join("evidence.json");
        fs::write(&file, evidence.to_string()).unwrap();
        settle_native(&run.state, &file)
    }

    #[test]
    fn blocked_native_activation_reuses_saved_answers_for_maps_and_scouts() {
        for scout in [false, true] {
            let run = empty_run();
            let mut request = snapshot_test_request();
            if scout {
                request.sources.clear();
                request.census = true;
                request.scout_only = true;
                request.scout_repository = Some("search-all".into());
                request.max_queries = 1;
            }
            init_resumable(
                request,
                &run.state,
                &run.pack,
                &run.receipt,
                Transport::Native,
            )
            .unwrap();
            let pack_writer = storage::Writer::acquire(&run.pack).unwrap();
            let mut backend = SaveFaultBackend {
                state: &run.state,
                starts: vec![],
                stopped: vec![],
                fault_at: if scout { "scout" } else { "" },
                failed_saves: 0,
                failed_stops: 0,
                clock: None,
                phase_asked: Default::default(),
            };
            let first = run_native(&run.state, &mut backend).unwrap();
            assert_eq!(first.status, "activation-blocked", "{first:?}");
            let starts = backend.starts.len();
            drop(pack_writer);
            storage::inject_snapshot_write_failure(&run.state, 1);
            let blocked = run_native(&run.state, &mut backend).unwrap();
            assert_eq!(
                (blocked.exit_code(), blocked.status, blocked.answered),
                (3, "activation-blocked", starts)
            );
            assert!(blocked.diagnostics[0].message.contains("--resume"));
            let complete = run_native(&run.state, &mut backend).unwrap();
            assert_eq!(complete.exit_code(), 0);
            assert_eq!(backend.starts.len(), starts);
            assert!(run.receipt.exists());
            assert_eq!(run.pack.exists(), !scout);
        }
    }

    #[cfg(unix)]
    #[test]
    fn native_checkpoint_pauses_when_the_starting_pack_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt;
        let run = empty_run();
        let request = snapshot_test_request();
        let pack = Pack::new(
            request.environment.clone(),
            "2026-01-01T00:00:00Z".into(),
            Default::default(),
        )
        .unwrap();
        storage::Writer::acquire(&run.pack)
            .unwrap()
            .commit(&pack)
            .unwrap();
        fs::set_permissions(&run.pack, fs::Permissions::from_mode(0o000)).unwrap();
        let denied = fs::File::open(&run.pack).is_err();
        fs::set_permissions(&run.pack, fs::Permissions::from_mode(0o600)).unwrap();
        if !denied {
            return;
        }
        init_resumable(
            request,
            &run.state,
            &run.pack,
            &run.receipt,
            Transport::Native,
        )
        .unwrap();
        let mut backend = SaveFaultBackend {
            state: &run.state,
            starts: vec![],
            stopped: vec![],
            fault_at: "predecessor",
            failed_saves: 0,
            failed_stops: 0,
            clock: None,
            phase_asked: Default::default(),
        };
        let paused = run_native(&run.state, &mut backend);
        fs::set_permissions(&run.pack, fs::Permissions::from_mode(0o600)).unwrap();
        let paused = paused.unwrap();
        assert_eq!(
            (paused.exit_code(), paused.status, paused.answered),
            (3, "paused", 1)
        );
        let message = &paused.diagnostics[0].message;
        assert!(
            message.contains("pack.json") && message.contains("--resume"),
            "{message}"
        );
        backend.fault_at = "";
        resume(&run.state).unwrap();
        assert_eq!(
            run_native(&run.state, &mut backend).unwrap().status,
            "complete"
        );
        assert_eq!(backend.starts.len(), 3);
    }

    #[cfg(unix)]
    #[test]
    fn a_checkpoint_that_cannot_be_read_does_not_ask_for_a_settlement_of_a_known_job() {
        use std::os::unix::fs::PermissionsExt;
        let run = empty_run();
        init_resumable(
            snapshot_test_request(),
            &run.state,
            &run.pack,
            &run.receipt,
            Transport::Native,
        )
        .unwrap();
        let mut backend = SaveFaultBackend {
            state: &run.state,
            starts: vec![],
            stopped: vec![],
            fault_at: "unreadable",
            failed_saves: 1000,
            failed_stops: 0,
            clock: None,
            phase_asked: Default::default(),
        };
        let blocked = run_native(&run.state, &mut backend).unwrap();
        storage::inject_snapshot_write_failure(&run.state, 0);
        let denied = fs::File::open(&run.state).is_err();
        fs::set_permissions(&run.state, fs::Permissions::from_mode(0o600)).unwrap();
        if !denied {
            return;
        }
        let message = &blocked.diagnostics[0].message;
        assert!(message.contains("--resume"), "{message}");
        assert!(!message.contains("--settle-native"), "{message}");
        backend.fault_at = "";
        recover_native_cleanup(&run.state, &mut backend).unwrap();
        resume(&run.state).unwrap();
        assert_eq!(
            run_native(&run.state, &mut backend).unwrap().status,
            "complete"
        );
    }

    #[test]
    fn native_snapshot_write_failure_discards_only_an_unsent_reservation() {
        let run = empty_run();
        init_resumable(
            snapshot_test_request(),
            &run.state,
            &run.pack,
            &run.receipt,
            Transport::Native,
        )
        .unwrap();
        let mut backend = SaveFaultBackend {
            state: &run.state,
            starts: vec![],
            stopped: vec![],
            fault_at: "",
            failed_saves: 0,
            failed_stops: 0,
            clock: None,
            phase_asked: Default::default(),
        };
        for _ in 0..3 {
            storage::inject_snapshot_write_failure(&run.state, 1);
            let paused = run_native(&run.state, &mut backend).unwrap();
            assert_eq!(paused.status, "paused");
            assert_eq!(paused.cost.searches.used, 0);
            assert!(backend.starts.is_empty());
            let saved: Value =
                serde_json::from_slice(&storage::read_bytes(&run.state, MAX_PACK_BYTES).unwrap())
                    .unwrap();
            assert_eq!(saved["session"]["periods"].as_array().unwrap().len(), 1);
            resume(&run.state).unwrap();
        }
        backend.fault_at = "provider-error";
        let failed = run_native(&run.state, &mut backend).unwrap();
        assert_eq!(failed.status, "failed");
        assert!(failed.terminal_failure);
        assert_eq!(failed.diagnostics[0].code, "LOCAL_IO");
    }

    fn fixture(probe: &Value) -> &'static str {
        match (probe["kind"].as_str().unwrap(), probe["field"].as_str()) {
            ("volume", _) => include_str!("../examples/mcp/count.json"),
            ("volume-dataset", _) => include_str!("../examples/mcp/volume-dataset.json"),
            ("tag-batch", _) => include_str!("../examples/mcp/tags.json"),
            ("fieldset", _) => include_str!("../examples/mcp/fieldset.json"),
            ("population", _) => include_str!("../examples/mcp/population.json"),
            ("value-facet", _) => include_str!("../examples/mcp/value.json"),
            ("value-sample", _) => include_str!("../examples/mcp/value-sample.json"),
            ("record-kind-facet", Some("#type")) => include_str!("../examples/mcp/kind.json"),
            ("record-kind-facet", Some("#event_simpleName")) => {
                include_str!("../examples/mcp/simple-name.json")
            }
            _ => panic!("unexpected probe: {probe}"),
        }
    }
    fn ready(predecessor: bool) -> Run {
        ready_kind(predecessor, false)
    }
    fn empty_run() -> Run {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "cqlmatic-recovery-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        Run {
            state: directory.join("state.json"),
            pack: directory.join("pack.json"),
            receipt: directory.join("receipt.json"),
            directory,
        }
    }
    fn ready_kind(predecessor: bool, resumable: bool) -> Run {
        let run = empty_run();
        let request: DiscoverRequest =
            serde_json::from_str(include_str!("../examples/mcp/discover.request.json")).unwrap();
        if predecessor {
            let pack = Pack::new(
                request.environment.clone(),
                "2026-01-01T00:00:00Z".into(),
                Default::default(),
            )
            .unwrap();
            storage::Writer::acquire(&run.pack)
                .unwrap()
                .commit(&pack)
                .unwrap();
        }
        let mut output = if resumable {
            init_resumable(request, &run.state, &run.pack, &run.receipt, Transport::Mcp)
        } else {
            init(request, &run.state, &run.pack, &run.receipt)
        }
        .unwrap();
        let held = storage::Writer::acquire(&run.pack).unwrap();
        while output.status == "needs-probes" {
            let answers = output
                .probes
                .iter()
                .take(if resumable { 1 } else { usize::MAX })
                .enumerate()
                .map(|(i, probe)| {
                    let path = run.directory.join(format!("answer-{i}.json"));
                    let mut response: Value = serde_json::from_str(fixture(probe)).unwrap();
                    response.as_object_mut().unwrap().remove("trace_id");
                    fs::write(&path, serde_json::to_vec(&response).unwrap()).unwrap();
                    (probe["probe_id"].as_str().unwrap().to_string(), path)
                })
                .collect::<Vec<_>>();
            if resumable {
                dispatch(&run.state, &answers[0].0).unwrap();
            }
            output = step(&run.state, &answers).unwrap();
        }
        assert_eq!(output.status, "activation-blocked");
        drop(held);
        run
    }
    /// The discovery plan written by each released producer.
    fn released_plan(producer: &str) -> &'static str {
        match producer {
            FIRST_V8_PRODUCER => DISCOVERY_ALGORITHM,
            _ if SHORT_LISTING_PRODUCERS.contains(&producer) => SHORT_LISTING_DISCOVERY_ALGORITHM,
            PREVIOUS_PRODUCER => PREVIOUS_DISCOVERY_ALGORITHM,
            SEPARATE_VOLUME_PRODUCER => SEPARATE_VOLUME_DISCOVERY_ALGORITHM,
            SAMPLELESS_PRODUCER => SAMPLELESS_DISCOVERY_ALGORITHM,
            _ => EARLIER_DISCOVERY_ALGORITHM,
        }
    }
    /// Released producers wrote the plan of their release, so their simulated history carries
    /// it.
    fn released(state: &mut State, producer: &str) {
        state.producer_version = producer.into();
        state.discovery_algorithm = released_plan(producer).into();
        if let Some(session) = &state.session {
            let digest = session::binding(state, session).unwrap();
            let mut value = serde_json::to_value(&*state).unwrap();
            value["session"]["binding_sha256"] = json!(digest);
            *state = serde_json::from_value(value).unwrap();
        }
    }
    fn released_json(saved: &mut Value, producer: &str) {
        let mut state: State = serde_json::from_value(saved.clone()).unwrap();
        released(&mut state, producer);
        *saved = serde_json::to_value(state).unwrap();
    }
    fn mark_previous_producer(run: &Run) {
        let mut state = read_state(&run.state).unwrap();
        released(&mut state, "0.1.6");
        let writer = storage::Writer::acquire(&run.state).unwrap();
        store(&writer, &state).unwrap();
    }
    fn interrupt(run: &Run, stage: &'static str) {
        ACTIVATION_FAULT.with(|fault| fault.set(Some(stage)));
        assert_eq!(step(&run.state, &[]).unwrap_err().code, "TEST_INTERRUPTED");
    }
    fn frozen(run: &Run) -> ActivationIntent {
        read_state(&run.state).unwrap().activation.unwrap()
    }
    fn assert_complete(run: &Run, intent: &ActivationIntent) {
        let output = step(&run.state, &[]).unwrap();
        assert_eq!(output.status, "complete", "{:?}", output.diagnostics);
        assert!(output.active_pack_updated);
        assert!(!output.terminal_failure);
        let wire = serde_json::to_value(&output).unwrap();
        assert!(wire.get("completion").is_none());
        assert!(wire.get("terminal_failure").is_none());
        let completion = output.completion.unwrap();
        assert_eq!(completion.pack_path, path_identity(&run.pack).unwrap());
        assert_eq!(
            completion.receipt_path,
            path_identity(&run.receipt).unwrap()
        );
        assert_eq!(completion.pack_sha256, intent.pack_sha256);
        assert_eq!(
            completion.predecessor_pack_sha256,
            intent.predecessor_pack_sha256
        );
        assert_eq!(fs::read(&run.pack).unwrap(), intent.pack_bytes.as_bytes());
        assert_eq!(
            fs::read(&run.receipt).unwrap(),
            intent.receipt_bytes.as_bytes()
        );
        assert_eq!(
            sha256_hex(&fs::read(&run.pack).unwrap()),
            intent.pack_sha256
        );
        assert_eq!(
            sha256_hex(&fs::read(&run.receipt).unwrap()),
            intent.receipt_sha256
        );
    }

    #[test]
    fn saved_result_frames_preserve_rows_and_raw_hash_and_refuse_invalid_bodies() {
        let body = json!({"result":[{"events":10}]});
        let expected = normalize(&serde_json::to_vec(&body).unwrap()).unwrap().rows;
        for (payload, code) in [
            (body, None),
            (
                json!({"result":[{"events":10}],"partial":true}),
                Some("MCP_INCOMPLETE"),
            ),
            (json!({"result":[7]}), Some("MCP_SHAPE")),
            (
                json!({"result":{"error":"Synthetic result failure"}}),
                Some("MCP_TOOL_ERROR"),
            ),
        ] {
            let item = json!({"type":"text","text":payload.to_string()});
            let frames = [
                json!({"content":[item], "_meta":{"progressToken":3}}),
                json!({"jsonrpc":"2.0","id":1,"result":{"content":[item]}}),
                json!([item]),
                json!({"content":[{"type":"text","text":payload.to_string(),
                    "annotations":{"audience":["assistant"]}}]}),
                json!({"content":[{"type":"text","text":payload.to_string(),"_meta":{}}]}),
                json!({"content":[{"type":"text","text":payload.to_string(),
                    "annotations":null,"_meta":null}],"_meta":null,"structuredContent":null}),
            ];
            let mut bom = b"\xef\xbb\xbf".to_vec();
            bom.extend(serde_json::to_vec(&payload).unwrap());
            for raw in frames
                .into_iter()
                .map(|frame| frame.to_string().into_bytes())
                .chain([bom])
            {
                assert!(uses_extended_framing(&raw));
                assert_eq!(normalize_framed(&raw, false).unwrap_err().code, "MCP_SHAPE");
                match code {
                    Some(code) => assert_eq!(normalize(&raw).unwrap_err().code, code),
                    None => {
                        let normalized = normalize(&raw).unwrap();
                        assert_eq!(normalized.rows, expected);
                        assert_eq!(normalized.raw_sha256, sha256_hex(&raw));
                    }
                }
            }
        }
    }

    #[test]
    fn unrecognized_framings_keep_the_original_rejection() {
        let item = json!({"type":"text","text":"{}"});
        for input in [
            json!([]),
            json!([item, item]),
            json!([{"type":"image","data":"eA==","mimeType":"image/png"}]),
            json!({"content":[{"type":"text","text":"{}","_meta":true}],"_meta":{}}),
        ] {
            let raw = input.to_string();
            let raw = raw.as_bytes();
            assert!(!uses_extended_framing(raw));
            assert!(same_diagnostic(
                &normalize(raw).unwrap_err(),
                &normalize_framed(raw, false).unwrap_err()
            ));
        }
    }

    #[test]
    fn json_rpc_errors_use_the_original_error_classification() {
        for (message, code) in [
            ("Server failure", "MCP_TOOL_ERROR"),
            ("Request timed out", "MCP_DEADLINE"),
        ] {
            let raw = json!({"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":message}})
                .to_string();
            let saved = normalize_framed(raw.as_bytes(), false).unwrap_err();
            assert!(!uses_extended_framing(raw.as_bytes()));
            assert_eq!(saved.code, code);
            assert!(same_diagnostic(
                &saved,
                &normalize(raw.as_bytes()).unwrap_err()
            ));
        }
    }

    #[test]
    fn supported_legacy_completion_is_history_only_for_every_released_producer() {
        struct NoSearch;
        impl SearchBackend for NoSearch {
            fn start(
                &mut self,
                _: &str,
                _: &str,
                _: &str,
                _: &str,
                _: Instant,
            ) -> Result<String, Diagnostic> {
                panic!("Historical inspection must not start a search")
            }
            fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
                panic!("Historical inspection must not poll a search")
            }
            fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
                panic!("Historical inspection must not stop a search")
            }
        }
        let run = ready(false);
        assert_eq!(
            inspect_completed_report(&run.state).unwrap_err().code,
            "DISCOVERY_PHASE"
        );
        assert_eq!(step(&run.state, &[]).unwrap().status, "complete");
        let mut checkpoint: Value = serde_json::from_slice(&fs::read(&run.state).unwrap()).unwrap();
        for producer in ["0.1.0", "0.1.1", "0.1.2", "0.1.3", "0.1.4", "0.1.5"] {
            released_json(&mut checkpoint, producer);
            fs::write(&run.state, serde_json::to_vec(&checkpoint).unwrap()).unwrap();
            assert_eq!(inspect_state(&run.state).unwrap().status, "activated");
            let (history, report) = inspect_completed_report(&run.state).unwrap();
            assert_eq!(history.producer_version, producer);
            assert_eq!(report.status, "complete");
            assert_eq!(report.captures.len(), history.answers.len());
            let before = fs::read(&run.state).unwrap();
            for result in [
                step(&run.state, &[]),
                step_resumable(&run.state, &[]),
                dispatch(&run.state, "unused"),
                pause(&run.state),
                resume(&run.state),
                settle_cancelled(&run.state, "unused", &run.receipt),
                run_native(&run.state, &mut NoSearch),
                recover_native_cleanup(&run.state, &mut NoSearch),
            ] {
                assert_eq!(result.unwrap_err().code, "MCP_STATE_PRODUCER");
                assert_eq!(fs::read(&run.state).unwrap(), before);
            }
        }
    }

    #[test]
    fn released_legacy_completion_is_readable_after_an_upgrade() {
        let run = ready(false);
        assert_eq!(step(&run.state, &[]).unwrap().status, "complete");
        mark_previous_producer(&run);
        let before = fs::read(&run.state).unwrap();
        let history = inspect_state_for_producer(&run.state, "0.1.7").unwrap();
        assert_eq!(history.producer_version, "0.1.6");
        assert_eq!(history.schema_version, 2);
        assert_eq!(history.status, "activated");
        assert!(fs::read(&run.state).unwrap() == before);
    }

    #[test]
    fn released_resumable_completion_is_readable_after_an_upgrade() {
        let run = ready_kind(false, true);
        assert_eq!(step(&run.state, &[]).unwrap().status, "complete");
        mark_previous_producer(&run);
        let before = fs::read(&run.state).unwrap();
        let history = inspect_state_for_producer(&run.state, "0.1.7").unwrap();
        assert_eq!(history.producer_version, "0.1.6");
        assert_eq!(history.status, "activated");
        assert!(!has_in_flight(&history));
        assert_eq!(fs::read(&run.state).unwrap(), before);
    }

    const HOSTED_ENDINGS: [(&str, &[u8]); 3] = [
        (
            "timed-out",
            include_bytes!("../tests/fixtures/mcp/hosted-timeout.json"),
        ),
        (
            "not-started",
            include_bytes!("../tests/fixtures/mcp/hosted-rejected.json"),
        ),
        (
            "failed-after-start",
            include_bytes!("../tests/fixtures/mcp/hosted-poll-failed.json"),
        ),
    ];

    #[test]
    fn released_checkpoint_formats_are_readable_by_later_producers() {
        for (writer_version, reader_version) in [
            ("0.1.8", "0.1.9"),
            ("0.1.9", "0.1.10"),
            ("0.1.10", "0.1.11"),
            ("0.1.11", "0.1.12"),
            ("0.1.12", "0.1.13"),
            ("0.1.13", "0.1.14"),
            ("0.1.14", "0.1.15"),
            ("0.1.15", "0.1.16"),
            ("0.1.16", "0.1.17"),
            ("0.1.17", "0.1.18"),
            ("0.1.18", "0.1.19"),
            ("0.1.19", "0.1.20"),
            ("0.1.20", "0.2.0"),
            ("0.2.0", "0.2.1"),
        ] {
            for resumable in [false, true] {
                let run = ready_kind(false, resumable);
                assert_eq!(step(&run.state, &[]).unwrap().status, "complete");
                let mut state = read_state(&run.state).unwrap();
                released(&mut state, writer_version);
                let writer = storage::Writer::acquire(&run.state).unwrap();
                store(&writer, &state).unwrap();
                let before = fs::read(&run.state).unwrap();
                let history = inspect_state_for_producer(&run.state, reader_version).unwrap();
                assert_eq!(history.schema_version, if resumable { 3 } else { 2 });
                assert_eq!(history.status, "activated");
                assert_eq!(fs::read(&run.state).unwrap(), before);
            }
        }
    }

    #[test]
    fn legacy_hosted_diagnostic_is_limited_to_legacy_producers() {
        let run = empty_run();
        let request =
            serde_json::from_str(include_str!("../examples/mcp/discover.request.json")).unwrap();
        let output = init(request, &run.state, &run.pack, &run.receipt).unwrap();
        let probe_id = output.probes[0]["probe_id"].as_str().unwrap().to_owned();
        let reply = run.directory.join("answer.json");
        fs::write(&reply, HOSTED_ENDINGS[0].1).unwrap();
        let output = step(&run.state, &[(probe_id.clone(), reply)]).unwrap();
        assert_eq!(output.status, "failed");

        let mut state = read_state(&run.state).unwrap();
        assert_eq!(state.schema_version, 2);
        let answer = state.answers.get_mut(&probe_id).unwrap();
        assert_eq!(answer.diagnostic.as_ref().unwrap().code, "MCP_DEADLINE");
        answer.diagnostic = Some(Diagnostic::error(
            "MCP_SHAPE",
            "MCP search result must have a result array",
        ));

        let outcomes = [
            "0.1.7", "0.1.8", "0.1.9", "0.1.10", "0.1.11", "0.1.12", "0.1.13", "0.1.14", "0.1.15",
            "0.1.16", "0.1.17", "0.1.18", "0.1.19", "0.1.20",
        ]
        .map(|producer| {
            released(&mut state, producer);
            let writer = storage::Writer::acquire(&run.state).unwrap();
            store(&writer, &state).unwrap();
            (
                producer,
                inspect_state(&run.state)
                    .map(|history| history.producer_version)
                    .map_err(|diagnostic| diagnostic.code),
            )
        });
        assert_eq!(
            outcomes,
            [
                ("0.1.7", Ok("0.1.7".into())),
                ("0.1.8", Err("MCP_STATE_TAMPERED".into())),
                ("0.1.9", Err("MCP_STATE_TAMPERED".into())),
                ("0.1.10", Err("MCP_STATE_TAMPERED".into())),
                ("0.1.11", Err("MCP_STATE_TAMPERED".into())),
                ("0.1.12", Err("MCP_STATE_TAMPERED".into())),
                ("0.1.13", Err("MCP_STATE_TAMPERED".into())),
                ("0.1.14", Err("MCP_STATE_TAMPERED".into())),
                ("0.1.15", Err("MCP_STATE_TAMPERED".into())),
                ("0.1.16", Err("MCP_STATE_TAMPERED".into())),
                ("0.1.17", Err("MCP_STATE_TAMPERED".into())),
                ("0.1.18", Err("MCP_STATE_TAMPERED".into())),
                ("0.1.19", Err("MCP_STATE_TAMPERED".into())),
                ("0.1.20", Err("MCP_STATE_TAMPERED".into())),
            ]
        );
    }

    fn inspect_ended_history(
        path: &Path,
        writer_version: &str,
        reader_version: &str,
    ) -> Result<State, Diagnostic> {
        if writer_version == env!("CARGO_PKG_VERSION") && writer_version != reader_version {
            // Before the version bump, exercise the later reader's session validation directly.
            let state = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            session::validate(&state, reader_version)?;
            Ok(state)
        } else {
            inspect_state_for_producer(path, reader_version)
        }
    }

    #[test]
    fn released_ended_attempts_revalidate_retained_bytes_without_remeasuring_lists() {
        for writer_version in ["0.1.8", "0.1.9", "0.1.10", "0.1.11", "0.1.12", "0.1.13"] {
            assert_ended_attempt_history(writer_version, "0.1.17");
        }
    }

    fn assert_ended_attempt_history(writer_version: &str, reader_version: &str) {
        let run = ready_kind(false, true);
        let mut saved = serde_json::to_value(read_state(&run.state).unwrap()).unwrap();
        let mut attempt = saved["session"]["attempts"][0].clone();
        let probe: Probe = serde_json::from_value(attempt["probe"].clone()).unwrap();
        let id = discovery::probe_id(
            saved["request"]["environment"]["view"].as_str().unwrap(),
            &probe,
        );
        let accepted = &saved["answers"][id];
        let accepted_raw = capture_bytes(
            accepted["raw_hex"].as_str().unwrap(),
            accepted["raw_sha256"].as_str().unwrap(),
        )
        .unwrap();

        released_json(&mut saved, writer_version);
        saved["status"] = json!("paused");
        saved["answers"] = json!({});
        let store_attempt = |saved: &mut Value, attempt: &mut Value, label: &str, raw: &[u8]| {
            attempt["outcome"] = json!(label);
            attempt["terminal"] = json!({"file":run.directory.join("answer.json"),
                "raw_hex":raw_hex(raw),"raw_sha256":sha256_hex(raw)});
            saved["session"]["attempts"] = json!([attempt]);
            fs::write(&run.state, serde_json::to_vec(saved).unwrap()).unwrap();
        };
        for (label, raw) in HOSTED_ENDINGS
            .into_iter()
            .chain([("completed-unusable", accepted_raw.as_slice())])
        {
            store_attempt(&mut saved, &mut attempt, label, raw);
            let before = fs::read(&run.state).unwrap();
            let history = inspect_ended_history(&run.state, writer_version, reader_version)
                .unwrap_or_else(|diagnostic| panic!("{writer_version} {label}: {diagnostic:?}"));
            assert_eq!(history.status, "paused");
            assert!(!has_in_flight(&history));
            assert_eq!(fs::read(&run.state).unwrap(), before);
            if label == "completed-unusable" {
                // These rows satisfy today's measurement, as shown by their accepted record.
                assert_eq!(
                    inspect_state_for_producer(&run.state, writer_version)
                        .unwrap_err()
                        .code,
                    "MCP_STATE_TAMPERED"
                );
            }
            store_attempt(
                &mut saved,
                &mut attempt,
                label,
                br#"{"result":[],"partial":true}"#,
            );
            assert_eq!(
                inspect_ended_history(&run.state, writer_version, reader_version)
                    .unwrap_err()
                    .code,
                "MCP_STATE_TAMPERED"
            );
        }
        store_attempt(
            &mut saved,
            &mut attempt,
            "failed-after-start",
            HOSTED_ENDINGS[0].1,
        );
        assert_eq!(
            inspect_ended_history(&run.state, writer_version, reader_version)
                .unwrap_err()
                .code,
            "MCP_STATE_TAMPERED"
        );
    }

    #[test]
    fn retained_plan_ended_attempts_keep_their_measurement_rules_for_a_later_reader() {
        for (producer, reader) in [
            (SAMPLELESS_PRODUCER, "0.1.15"),
            (SEPARATE_VOLUME_PRODUCER, "0.1.16"),
            (PREVIOUS_PRODUCER, "0.1.17"),
            ("0.1.17", "0.1.18"),
            ("0.1.18", "0.1.19"),
            ("0.1.19", "0.1.20"),
            ("0.1.20", "0.2.0"),
            ("0.2.0", "0.2.1"),
        ] {
            let run = ready_kind(false, true);
            let mut saved = serde_json::to_value(read_state(&run.state).unwrap()).unwrap();
            let mut attempt = saved["session"]["attempts"][0].clone();
            let probe: Probe = serde_json::from_value(attempt["probe"].clone()).unwrap();
            let id = discovery::probe_id(
                saved["request"]["environment"]["view"].as_str().unwrap(),
                &probe,
            );
            let accepted = &saved["answers"][id];
            let accepted_raw = capture_bytes(
                accepted["raw_hex"].as_str().unwrap(),
                accepted["raw_sha256"].as_str().unwrap(),
            )
            .unwrap();
            released_json(&mut saved, producer);
            assert_eq!(saved["discovery_algorithm"], released_plan(producer));
            saved["status"] = json!("paused");
            saved["answers"] = json!({});
            let mut store_attempt = |label: &str, raw: &[u8]| {
                attempt["outcome"] = json!(label);
                attempt["terminal"] = json!({"file":run.directory.join("answer.json"),
                    "raw_hex":raw_hex(raw),"raw_sha256":sha256_hex(raw)});
                saved["session"]["attempts"] = json!([attempt]);
                fs::write(&run.state, serde_json::to_vec(&saved).unwrap()).unwrap();
            };
            // A later reader admits its ended attempts; an unusable list must still fail today's
            // measurement, because releases from 0.1.14 measured by the same rules.
            for (label, raw) in HOSTED_ENDINGS
                .into_iter()
                .chain([("completed-unusable", b"{\"result\":[]}".as_slice())])
            {
                store_attempt(label, raw);
                let before = fs::read(&run.state).unwrap();
                let history = inspect_state_for_producer(&run.state, reader)
                    .unwrap_or_else(|diagnostic| panic!("{producer} {label}: {diagnostic:?}"));
                assert_eq!(history.status, "paused");
                assert_eq!(quiet_source_ids(&history).unwrap(), Some(vec![]));
                assert!(cost(&history, 0).searches.minimum_all_live.is_some());
                assert!(require_current_producer(&history).is_err());
                assert_eq!(fs::read(&run.state).unwrap(), before);
            }
            store_attempt("completed-unusable", &accepted_raw);
            assert_eq!(
                inspect_state_for_producer(&run.state, reader)
                    .unwrap_err()
                    .code,
                "MCP_STATE_TAMPERED",
                "{producer}"
            );
        }
    }

    /// Releases through 0.1.20 refused a whole listing for one name that a map cannot hold.
    #[test]
    fn a_listing_that_an_earlier_release_refused_for_one_name_stays_readable() {
        for (producer, reader) in [
            (SAMPLELESS_PRODUCER, "0.2.0"),
            (PREVIOUS_PRODUCER, "0.2.0"),
            ("0.1.17", "0.2.0"),
            ("0.1.20", "0.2.0"),
        ] {
            let run = ready_kind(false, true);
            let mut saved = serde_json::to_value(read_state(&run.state).unwrap()).unwrap();
            let mut attempt = saved["session"]["attempts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|attempt| attempt["probe"]["kind"] == "fieldset")
                .unwrap()
                .clone();
            released_json(&mut saved, producer);
            saved["status"] = json!("paused");
            saved["answers"] = json!({});
            let mut inspect = |names: &[&str]| {
                let rows: Vec<_> = names.iter().map(|name| json!({"field":name})).collect();
                let raw = serde_json::to_vec(&json!({"result":rows})).unwrap();
                attempt["outcome"] = json!("completed-unusable");
                attempt["terminal"] = json!({"file":run.directory.join("answer.json"),
                    "raw_hex":raw_hex(&raw),"raw_sha256":sha256_hex(&raw)});
                saved["session"]["attempts"] = json!([attempt]);
                fs::write(&run.state, serde_json::to_vec(&saved).unwrap()).unwrap();
                inspect_ended_history(&run.state, producer, reader)
            };
            for name in ["\u{1b}[0mlevel", "na\u{85}me", ""] {
                let history = inspect(&["user", name])
                    .unwrap_or_else(|error| panic!("{producer} {name:?}: {error:?}"));
                assert_eq!(history.status, "paused");
                assert!(!has_in_flight(&history));
            }
            // Nothing in this listing was ever a reason to refuse it.
            assert_eq!(
                inspect(&["user", "host.name"]).unwrap_err().code,
                "MCP_STATE_TAMPERED",
                "{producer}"
            );
        }
    }

    #[test]
    fn each_plan_is_readable_only_from_the_releases_that_wrote_it() {
        let run = empty_run();
        let request: DiscoverRequest =
            serde_json::from_str(include_str!("../examples/mcp/discover.request.json")).unwrap();
        let output =
            init_resumable(request, &run.state, &run.pack, &run.receipt, Transport::Mcp).unwrap();
        dispatch(&run.state, output.probes[0]["probe_id"].as_str().unwrap()).unwrap();
        let current = read_state(&run.state).unwrap();
        assert_eq!(current.discovery_algorithm, DISCOVERY_ALGORITHM);
        let relabel = |producer: &str, plan: &str| {
            let mut value = serde_json::to_value(&current).unwrap();
            value["producer_version"] = json!(producer);
            value["discovery_algorithm"] = json!(plan);
            let state: State = serde_json::from_value(value.clone()).unwrap();
            value["session"]["binding_sha256"] =
                json!(session::binding(&state, state.session.as_ref().unwrap()).unwrap());
            fs::write(&run.state, serde_json::to_vec(&value).unwrap()).unwrap();
        };
        for (producer, plan, reader, admitted) in [
            ("0.2.0", DISCOVERY_ALGORITHM, "0.2.0", true),
            ("0.2.0", DISCOVERY_ALGORITHM, "0.2.1", true),
            ("0.2.0", EARLIER_DISCOVERY_ALGORITHM, "0.2.1", false),
            ("0.2.0", SHORT_LISTING_DISCOVERY_ALGORITHM, "0.2.1", false),
            ("0.1.20", DISCOVERY_ALGORITHM, "0.2.0", false),
            ("0.1.17", DISCOVERY_ALGORITHM, "0.2.0", false),
            ("0.2.0", DISCOVERY_ALGORITHM, "0.1.20", false),
            ("0.2.0", WIDE_LISTING_DISCOVERY_ALGORITHM, "0.2.0", true),
            ("0.1.20", WIDE_LISTING_DISCOVERY_ALGORITHM, "0.2.0", false),
            ("0.2.0", WIDE_LISTING_DISCOVERY_ALGORITHM, "0.2.1", false),
            ("0.1.17", SHORT_LISTING_DISCOVERY_ALGORITHM, "0.1.17", true),
            ("0.1.17", SHORT_LISTING_DISCOVERY_ALGORITHM, "0.2.0", true),
            ("0.1.18", SHORT_LISTING_DISCOVERY_ALGORITHM, "0.2.0", true),
            ("0.1.19", SHORT_LISTING_DISCOVERY_ALGORITHM, "0.2.0", true),
            ("0.1.20", SHORT_LISTING_DISCOVERY_ALGORITHM, "0.1.20", true),
            ("0.1.20", SHORT_LISTING_DISCOVERY_ALGORITHM, "0.2.0", true),
            ("0.2.0", SHORT_LISTING_DISCOVERY_ALGORITHM, "0.2.0", false),
            ("0.1.16", SHORT_LISTING_DISCOVERY_ALGORITHM, "0.2.0", false),
            ("0.1.20", EARLIER_DISCOVERY_ALGORITHM, "0.2.0", false),
            ("0.1.20", PREVIOUS_DISCOVERY_ALGORITHM, "0.2.0", false),
            ("0.1.20", SAMPLELESS_DISCOVERY_ALGORITHM, "0.2.0", false),
            (
                "0.1.20",
                SEPARATE_VOLUME_DISCOVERY_ALGORITHM,
                "0.2.0",
                false,
            ),
            ("0.1.17", EARLIER_DISCOVERY_ALGORITHM, "0.1.18", false),
            ("0.1.17", PREVIOUS_DISCOVERY_ALGORITHM, "0.1.18", false),
            ("0.1.17", SAMPLELESS_DISCOVERY_ALGORITHM, "0.1.18", false),
            (
                "0.1.17",
                SEPARATE_VOLUME_DISCOVERY_ALGORITHM,
                "0.1.18",
                false,
            ),
            ("0.1.16", DISCOVERY_ALGORITHM, "0.1.17", false),
            ("0.1.13", DISCOVERY_ALGORITHM, "0.1.17", false),
            ("0.1.16", PREVIOUS_DISCOVERY_ALGORITHM, "0.1.16", true),
            ("0.1.16", PREVIOUS_DISCOVERY_ALGORITHM, "0.1.17", true),
            ("0.1.15", PREVIOUS_DISCOVERY_ALGORITHM, "0.1.17", false),
            ("0.1.17", PREVIOUS_DISCOVERY_ALGORITHM, "0.1.17", false),
            (
                "0.1.15",
                SEPARATE_VOLUME_DISCOVERY_ALGORITHM,
                "0.1.16",
                true,
            ),
            (
                "0.1.15",
                SEPARATE_VOLUME_DISCOVERY_ALGORITHM,
                "0.1.17",
                true,
            ),
            (
                "0.1.14",
                SEPARATE_VOLUME_DISCOVERY_ALGORITHM,
                "0.1.17",
                false,
            ),
            (
                "0.1.16",
                SEPARATE_VOLUME_DISCOVERY_ALGORITHM,
                "0.1.17",
                false,
            ),
            (
                "0.1.17",
                SEPARATE_VOLUME_DISCOVERY_ALGORITHM,
                "0.1.17",
                false,
            ),
            ("0.1.14", SAMPLELESS_DISCOVERY_ALGORITHM, "0.1.15", true),
            ("0.1.14", SAMPLELESS_DISCOVERY_ALGORITHM, "0.1.17", true),
            ("0.1.13", SAMPLELESS_DISCOVERY_ALGORITHM, "0.1.17", false),
            ("0.1.15", SAMPLELESS_DISCOVERY_ALGORITHM, "0.1.17", false),
            ("0.1.16", SAMPLELESS_DISCOVERY_ALGORITHM, "0.1.17", false),
            ("0.1.17", SAMPLELESS_DISCOVERY_ALGORITHM, "0.1.17", false),
            ("0.1.13", EARLIER_DISCOVERY_ALGORITHM, "0.1.17", true),
            ("0.1.14", EARLIER_DISCOVERY_ALGORITHM, "0.1.17", false),
            ("0.1.15", EARLIER_DISCOVERY_ALGORITHM, "0.1.17", false),
            ("0.1.16", EARLIER_DISCOVERY_ALGORITHM, "0.1.17", false),
            ("0.1.16", EARLIER_DISCOVERY_ALGORITHM, "0.1.16", true),
            ("0.1.17", EARLIER_DISCOVERY_ALGORITHM, "0.1.17", true),
        ] {
            relabel(producer, plan);
            let before = fs::read(&run.state).unwrap();
            let result = inspect_state_for_producer(&run.state, reader);
            assert_eq!(fs::read(&run.state).unwrap(), before);
            match (result, admitted) {
                (Ok(state), true) => {
                    assert_eq!(state.discovery_algorithm, plan);
                }
                (Err(diagnostic), false) => {
                    assert_eq!(
                        diagnostic.code, "MCP_STATE_TAMPERED",
                        "{producer} {plan} {reader}"
                    );
                }
                (result, _) => panic!("{producer} {plan} {reader}: {:?}", result.err()),
            }
        }
    }

    #[test]
    #[ignore = "Set CQLMATIC_V020_BINARY to the unmodified release executable"]
    fn genuine_version_020_ended_attempts_are_readable_by_a_later_producer() {
        assert_genuine_ended_attempt_history("CQLMATIC_V020_BINARY", "0.2.0", "0.2.1");
    }

    #[test]
    #[ignore = "Set CQLMATIC_V0120_BINARY to the unmodified release executable"]
    fn genuine_version_0120_ended_attempts_are_readable_by_a_later_producer() {
        assert_genuine_ended_attempt_history("CQLMATIC_V0120_BINARY", "0.1.20", "0.2.0");
    }

    #[test]
    #[ignore = "Set CQLMATIC_V0119_BINARY to the unmodified release executable"]
    fn genuine_version_0119_ended_attempts_are_readable_by_a_later_producer() {
        assert_genuine_ended_attempt_history("CQLMATIC_V0119_BINARY", "0.1.19", "0.1.20");
    }

    #[test]
    #[ignore = "Set CQLMATIC_V0118_BINARY to the unmodified release executable"]
    fn genuine_version_0118_ended_attempts_are_readable_by_a_later_producer() {
        assert_genuine_ended_attempt_history("CQLMATIC_V0118_BINARY", "0.1.18", "0.1.19");
    }

    #[test]
    #[ignore = "Set CQLMATIC_V0117_BINARY to the unmodified release executable"]
    fn genuine_version_0117_ended_attempts_are_readable_by_a_later_producer() {
        assert_genuine_ended_attempt_history("CQLMATIC_V0117_BINARY", "0.1.17", "0.1.18");
    }

    #[test]
    #[ignore = "Set CQLMATIC_V0116_BINARY to the unmodified release executable"]
    fn genuine_version_0116_ended_attempts_are_readable_by_a_later_producer() {
        assert_genuine_ended_attempt_history("CQLMATIC_V0116_BINARY", "0.1.16", "0.1.17");
    }

    #[test]
    #[ignore = "Set CQLMATIC_V0115_BINARY to the unmodified release executable"]
    fn genuine_version_0115_ended_attempts_are_readable_by_a_later_producer() {
        assert_genuine_ended_attempt_history("CQLMATIC_V0115_BINARY", "0.1.15", "0.1.17");
    }

    #[test]
    #[ignore = "Set CQLMATIC_V0114_BINARY to the unmodified release executable"]
    fn genuine_version_0114_ended_attempts_are_readable_by_a_later_producer() {
        assert_genuine_ended_attempt_history("CQLMATIC_V0114_BINARY", "0.1.14", "0.1.17");
    }

    #[test]
    #[ignore = "Set CQLMATIC_V018_BINARY to the unmodified release executable"]
    fn genuine_version_018_ended_attempts_are_readable_by_a_later_producer() {
        assert_genuine_ended_attempt_history("CQLMATIC_V018_BINARY", "0.1.8", "0.1.17");
    }

    #[test]
    #[ignore = "Set CQLMATIC_V019_BINARY to the unmodified release executable"]
    fn genuine_version_019_ended_attempts_are_readable_by_a_later_producer() {
        assert_genuine_ended_attempt_history("CQLMATIC_V019_BINARY", "0.1.9", "0.1.17");
    }

    #[test]
    #[ignore = "Set CQLMATIC_V0110_BINARY to the unmodified release executable"]
    fn genuine_version_0110_ended_attempts_are_readable_by_a_later_producer() {
        assert_genuine_ended_attempt_history("CQLMATIC_V0110_BINARY", "0.1.10", "0.1.17");
    }

    #[test]
    #[ignore = "Set CQLMATIC_V0111_BINARY to the unmodified release executable"]
    fn genuine_version_0111_ended_attempts_are_readable_by_a_later_producer() {
        assert_genuine_ended_attempt_history("CQLMATIC_V0111_BINARY", "0.1.11", "0.1.17");
    }

    #[test]
    #[ignore = "Set CQLMATIC_V0112_BINARY to the unmodified release executable"]
    fn genuine_version_0112_ended_attempts_are_readable_by_a_later_producer() {
        assert_genuine_ended_attempt_history("CQLMATIC_V0112_BINARY", "0.1.12", "0.1.17");
    }

    #[test]
    #[ignore = "Set CQLMATIC_V0113_BINARY to the unmodified release executable"]
    fn genuine_version_0113_ended_attempts_are_readable_by_a_later_producer() {
        assert_genuine_ended_attempt_history("CQLMATIC_V0113_BINARY", "0.1.13", "0.1.17");
    }

    fn assert_genuine_ended_attempt_history(
        variable: &str,
        writer_version: &str,
        reader_version: &str,
    ) {
        use std::process::Command;
        let binary = std::env::var_os(variable).unwrap_or_else(|| {
            panic!("Set {variable} to the unmodified CQLmatic {writer_version} executable")
        });
        let version = Command::new(&binary).arg("--version").output().unwrap();
        assert!(version.status.success());
        assert_eq!(
            version.stdout,
            format!("cqlmatic {writer_version}\n").as_bytes()
        );
        for (label, raw) in HOSTED_ENDINGS
            .into_iter()
            .chain([("completed-unusable", b"{\"result\":[]}".as_slice())])
        {
            let run = empty_run();
            let command = || {
                let mut command = Command::new(&binary);
                command
                    .args(["env", "discover", "--mcp", "--state"])
                    .arg(&run.state);
                command
            };
            let request = run.directory.join("request.json");
            fs::write(
                &request,
                include_bytes!("../examples/mcp/discover.request.json"),
            )
            .unwrap();
            let prepared = command()
                .arg("--request")
                .arg(&request)
                .arg("--pack")
                .arg(&run.pack)
                .arg("--receipt")
                .arg(&run.receipt)
                .output()
                .unwrap();
            assert_eq!(prepared.status.code(), Some(3), "{prepared:?}");
            let prepared: Value = serde_json::from_slice(&prepared.stdout).unwrap();
            let probe = prepared["probes"][0]["probe_id"].as_str().unwrap();
            let reserved = command().args(["--dispatch", probe]).output().unwrap();
            assert_eq!(reserved.status.code(), Some(3), "{reserved:?}");
            let answer = run.directory.join("answer.json");
            fs::write(&answer, raw).unwrap();
            let output = command()
                .args(["--answer", &format!("{probe}={}", answer.display())])
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(3), "{output:?}");
            let before = fs::read(&run.state).unwrap();
            let saved: Value = serde_json::from_slice(&before).unwrap();
            assert_eq!(saved["producer_version"], writer_version);
            assert_eq!(saved["session"]["attempts"][0]["outcome"], label);
            assert_eq!(saved["discovery_algorithm"], released_plan(writer_version));
            let history = inspect_ended_history(&run.state, writer_version, reader_version)
                .unwrap_or_else(|diagnostic| panic!("{writer_version} {label}: {diagnostic:?}"));
            assert_eq!(history.status, "paused");
            assert!(!has_in_flight(&history));
            assert_eq!(fs::read(&run.state).unwrap(), before);
        }
    }

    #[test]
    fn earlier_discovery_relief_recomputes_across_inventory_snapshot_faults() {
        use crate::inventory::{
            DiscoveryMode, DiscoveryRun, InventoryState, QuickDepth, TargetScope,
        };
        let run = ready_kind(false, true);
        let mut saved = serde_json::to_value(read_state(&run.state).unwrap()).unwrap();
        released_json(&mut saved, "0.1.7");
        saved["status"] = json!("cleanup-pending");
        saved["answers"] = json!({});
        let raw = include_bytes!("../tests/fixtures/mcp/hosted-poll-failed.json");
        let mut attempt = saved["session"]["attempts"][0].clone();
        attempt["outcome"] = json!("cleanup-pending");
        attempt["rejected_results"] = json!([{"evidence":{
            "file":run.directory.join("answer.json"),"raw_hex":raw_hex(raw),"raw_sha256":sha256_hex(raw)
        },"diagnostic":Diagnostic::error("MCP_SHAPE", "Synthetic rejection")}]);
        saved["session"]["attempts"] = json!([attempt]);
        saved["session"]["periods"][0]["end"] = Value::Null;
        fs::write(&run.state, serde_json::to_vec(&saved).unwrap()).unwrap();
        let relay = inspect_state(&run.state).unwrap();
        let before = fs::read(&run.state).unwrap();
        let request = relay.request;
        let now = (environment::parse_time(&relay.created_at).unwrap()
            + time::Duration::seconds(request.max_seconds as i64))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
        let mut inventory = InventoryState::new(&relay.created_at).unwrap();
        inventory
            .confirm(
                request.environment.clone(),
                TargetScope::SelectedSources,
                "Synthetic discovery target".into(),
                request.sources.clone(),
                &relay.created_at,
            )
            .unwrap();
        inventory.discovery_runs.push(DiscoveryRun {
            pruned_at: None,
            cleanup_pending: false,
            state_path: run.state.to_str().unwrap().into(),
            pack_path: run.pack.to_str().unwrap().into(),
            receipt_path: run.receipt.to_str().unwrap().into(),
            start: request.start.clone(),
            end: request.end.clone(),
            source_ids: request.sources.iter().map(discovery::source_id).collect(),
            value_fields: request.value_fields.clone(),
            max_queries: request.max_queries,
            max_seconds: request.max_seconds,
            answered: 0,
            elapsed_seconds: 0.0,
            status: "cleanup-pending".into(),
            mode: DiscoveryMode::Full,
            quick_depth: QuickDepth::SourcesOnly,
            measured_fields: Default::default(),
            measured_at: Default::default(),
            quiet_source_ids: vec![],
            events_source_ids: vec![],
        });
        let path = run.directory.join("inventory.json");
        let writer = storage::Writer::acquire(&path).unwrap();
        let _relay_guard = storage::Writer::acquire(&run.state).unwrap();
        let initial = serde_json::to_vec(&inventory).unwrap();
        let read_inventory =
            || serde_json::from_slice::<InventoryState>(&fs::read(&path).unwrap()).unwrap();
        let commit_scout = || {
            let mut inventory = read_inventory();
            assert!(earlier_release_ended(
                &inspect_state(&run.state).unwrap(),
                &now
            ));
            inventory
                .prepare_scout_with_budget(
                    request.environment.clone(),
                    request.start.clone(),
                    request.end.clone(),
                    Some(60),
                )
                .unwrap();
            inventory.record_expired_discovery(0, &now);
            writer.commit_bytes(&serde_json::to_vec(&inventory).unwrap(), MAX_PACK_BYTES)
        };
        for (stage, code, visible) in [
            ("before-rename", "TEST_INTERRUPTED", false),
            ("directory-sync", "PACK_DURABILITY", true),
        ] {
            writer.commit_bytes(&initial, MAX_PACK_BYTES).unwrap();
            storage::inject_snapshot_fault(&path, stage);
            assert_eq!(commit_scout().unwrap_err().code, code);
            let after = read_inventory();
            assert_eq!(after.scout_plan.is_some(), visible);
            assert_eq!(after.discovery_runs[0].status == "failed", visible);
            assert_eq!(after.failures.len(), usize::from(visible));
            assert_eq!(fs::read(&run.state).unwrap(), before);
            commit_scout().unwrap();
            assert!(read_inventory().scout_plan.is_some());
            assert_eq!(read_inventory().discovery_runs[0].status, "failed");
            assert_eq!(read_inventory().failures.len(), 1);
            assert_eq!(fs::read(&run.state).unwrap(), before);
        }
    }

    #[test]
    fn released_resumable_history_retains_its_owner_binding_after_an_upgrade() {
        let run = ready_kind(false, true);
        assert_eq!(step(&run.state, &[]).unwrap().status, "complete");
        let unowned = fs::read(&run.state).unwrap();
        mark_previous_producer(&run);
        let before = fs::read(&run.state).unwrap();
        let owner = storage::Writer::acquire(&run.directory.join("inventory.json")).unwrap();
        let writer = storage::Writer::acquire(&run.state).unwrap();
        session::bind_inventory_owner_for_producer(&writer, &owner, "0.1.7").unwrap();
        assert!(fs::read(&run.state).unwrap() == before);
        drop(writer);
        // Its producing release bound the checkpoint before the upgrade.
        fs::write(&run.state, &unowned).unwrap();
        let writer = storage::Writer::acquire(&run.state).unwrap();
        session::bind_inventory_owner(&writer, &owner).unwrap();
        drop(writer);
        mark_previous_producer(&run);
        let writer = storage::Writer::acquire(&run.state).unwrap();
        let bound = fs::read(&run.state).unwrap();
        session::bind_inventory_owner_for_producer(&writer, &owner, "0.1.7").unwrap();
        assert!(fs::read(&run.state).unwrap() == bound);
        let other = storage::Writer::acquire(&run.directory.join("other-inventory.json")).unwrap();
        assert_eq!(
            session::bind_inventory_owner_for_producer(&writer, &other, "0.1.7")
                .unwrap_err()
                .code,
            "DISCOVERY_INVENTORY_OWNER"
        );
        assert!(fs::read(&run.state).unwrap() == bound);
    }

    #[test]
    fn released_resumable_settled_failure_is_readable_after_an_upgrade() {
        let run = ready_kind(false, true);
        let mut state = read_state(&run.state).unwrap();
        state.status = "failed".into();
        state.failure = Some(Diagnostic::error(
            "DISCOVERY_BUDGET",
            "Discovery allowance exhausted.",
        ));
        storage::Writer::acquire(&run.state)
            .unwrap()
            .commit_bytes(&state_bytes(&state).unwrap(), MAX_PACK_BYTES)
            .unwrap();
        mark_previous_producer(&run);
        let current = inspect_state(&run.state).unwrap();
        assert_eq!(current.status, "failed");
        assert!(!has_in_flight(&current));
        let before = fs::read(&run.state).unwrap();
        let history = inspect_state_for_producer(&run.state, "0.1.7").unwrap();
        assert_eq!(history.status, "failed");
        assert!(!has_in_flight(&history));
        let owner = storage::Writer::acquire(&run.directory.join("inventory.json")).unwrap();
        let writer = storage::Writer::acquire(&run.state).unwrap();
        session::bind_inventory_owner_for_producer(&writer, &owner, "0.1.7").unwrap();
        assert!(fs::read(&run.state).unwrap() == before);
    }

    #[test]
    fn settled_attempts_cannot_claim_pending_cleanup() {
        let run = ready_kind(false, true);
        let original: Value = serde_json::from_slice(&fs::read(&run.state).unwrap()).unwrap();
        for status in ["cancel-requested", "cleanup-pending"] {
            let mut edited = original.clone();
            edited["status"] = json!(status);
            fs::write(&run.state, serde_json::to_vec(&edited).unwrap()).unwrap();
            assert!(
                matches!(inspect_state(&run.state), Err(diagnostic) if diagnostic.code == "MCP_STATE_TAMPERED"),
                "{status} requires an unresolved attempt"
            );
        }
    }

    #[test]
    fn released_resumable_history_inspects_states_without_weakening_validation() {
        let run = ready_kind(false, true);
        mark_previous_producer(&run);
        let original: Value = serde_json::from_slice(&fs::read(&run.state).unwrap()).unwrap();
        for status in ["needs-probes", "activation-blocked", "paused"] {
            let mut checkpoint = original.clone();
            checkpoint["status"] = json!(status);
            fs::write(&run.state, serde_json::to_vec(&checkpoint).unwrap()).unwrap();
            assert_eq!(inspect_state(&run.state).unwrap().status, status);
            let before = fs::read(&run.state).unwrap();
            assert_eq!(
                inspect_state_for_producer(&run.state, "0.1.7")
                    .unwrap()
                    .status,
                status,
                "{status}"
            );
            assert!(fs::read(&run.state).unwrap() == before);
        }
        let mut checkpoint = original;
        checkpoint["status"] = json!("failed");
        checkpoint["failure"] = serde_json::to_value(Diagnostic::error(
            "MCP_TOOL_ERROR",
            "Search termination is uncertain.",
        ))
        .unwrap();
        let attempt = checkpoint["session"]["attempts"]
            .as_array()
            .unwrap()
            .last()
            .unwrap();
        let probe: Probe = serde_json::from_value(attempt["probe"].clone()).unwrap();
        let id = discovery::probe_id(
            checkpoint["request"]["environment"]["view"]
                .as_str()
                .unwrap(),
            &probe,
        );
        let answer = checkpoint["answers"]
            .as_object_mut()
            .unwrap()
            .remove(&id)
            .unwrap();
        let attempt = checkpoint["session"]["attempts"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap();
        attempt["outcome"] = json!("failed");
        attempt["terminal"] = json!({"file":run.directory.join("result.json"),"raw_hex":answer["raw_hex"],"raw_sha256":answer["raw_sha256"]});
        fs::write(&run.state, serde_json::to_vec(&checkpoint).unwrap()).unwrap();
        let before = fs::read(&run.state).unwrap();
        assert_eq!(
            inspect_state(&run.state).unwrap_err().code,
            "MCP_STATE_TAMPERED"
        );
        assert_eq!(
            inspect_state_for_producer(&run.state, "0.1.7")
                .unwrap_err()
                .code,
            "MCP_STATE_TAMPERED"
        );
        assert!(fs::read(&run.state).unwrap() == before);
    }

    #[test]
    fn released_resumable_history_rejects_incompatible_or_damaged_checkpoints() {
        let run = ready_kind(false, true);
        assert_eq!(step(&run.state, &[]).unwrap().status, "complete");
        mark_previous_producer(&run);
        let original: Value = serde_json::from_slice(&fs::read(&run.state).unwrap()).unwrap();
        let pack = fs::read(&run.pack).unwrap();
        let receipt = fs::read(&run.receipt).unwrap();
        for problem in [
            "future-producer",
            "unknown-producer",
            "older-format-producer",
            "format",
            "schema",
            "algorithm",
            "request",
            "binding",
            "raw-capture",
            "activation",
            "pack",
            "receipt",
        ] {
            let mut checkpoint = original.clone();
            let expected = match problem {
                "future-producer" => {
                    checkpoint["producer_version"] = json!("999.0.0");
                    "MCP_STATE_TAMPERED"
                }
                "unknown-producer" => {
                    checkpoint["producer_version"] = json!("0.1.6-custom");
                    "MCP_STATE_TAMPERED"
                }
                "older-format-producer" => {
                    checkpoint["producer_version"] = json!("0.1.5");
                    "MCP_STATE_TAMPERED"
                }
                "format" => {
                    checkpoint["format"] = json!("unknown-state");
                    "MCP_STATE_TAMPERED"
                }
                "schema" => {
                    checkpoint["schema_version"] = json!(4);
                    "MCP_STATE_RESTART"
                }
                "algorithm" => {
                    checkpoint["discovery_algorithm"] = json!("unknown");
                    "MCP_STATE_RESTART"
                }
                "request" => {
                    checkpoint["request"]["environment"]["view"] = json!("other-view");
                    "MCP_STATE_TAMPERED"
                }
                "binding" => {
                    checkpoint["session"]["binding_sha256"] = json!("0".repeat(64));
                    "MCP_STATE_TAMPERED"
                }
                "raw-capture" => {
                    checkpoint["answers"]
                        .as_object_mut()
                        .unwrap()
                        .values_mut()
                        .next()
                        .unwrap()["raw_hex"] = json!("00");
                    "MCP_STATE_TAMPERED"
                }
                "activation" => {
                    checkpoint["activation"]["run_id"] = json!("changed");
                    "MCP_STATE_TAMPERED"
                }
                "pack" => {
                    fs::write(&run.pack, b"{}").unwrap();
                    "MCP_STATE_TAMPERED"
                }
                "receipt" => {
                    fs::write(&run.receipt, b"{}").unwrap();
                    "MCP_STATE_TAMPERED"
                }
                _ => unreachable!(),
            };
            fs::write(&run.state, serde_json::to_vec(&checkpoint).unwrap()).unwrap();
            let before = fs::read(&run.state).unwrap();
            assert_eq!(
                inspect_state_for_producer(&run.state, "0.1.7")
                    .unwrap_err()
                    .code,
                expected,
                "{problem}"
            );
            assert!(fs::read(&run.state).unwrap() == before);
            fs::write(&run.pack, &pack).unwrap();
            fs::write(&run.receipt, &receipt).unwrap();
        }
    }

    #[test]
    fn older_producer_cannot_claim_a_completed_resumable_checkpoint() {
        let run = ready_kind(false, true);
        assert_eq!(step(&run.state, &[]).unwrap().status, "complete");
        let mut checkpoint: Value = serde_json::from_slice(&fs::read(&run.state).unwrap()).unwrap();
        checkpoint["producer_version"] = json!("0.1.5");
        fs::write(&run.state, serde_json::to_vec(&checkpoint).unwrap()).unwrap();
        assert_eq!(
            inspect_state(&run.state).unwrap_err().code,
            "MCP_STATE_TAMPERED"
        );
    }

    #[test]
    fn resumable_activation_recovers_the_same_frozen_bytes() {
        for stage in [
            "after-intent",
            "after-pack",
            "after-receipt",
            "after-activated",
        ] {
            let run = ready_kind(false, true);
            interrupt(&run, stage);
            let intent = frozen(&run);
            assert_complete(&run, &intent);
            assert!(read_state(&run.state).unwrap().session.is_some());
        }
    }

    #[test]
    fn interruptions_at_every_activation_transition_recover_frozen_bytes() {
        for predecessor in [false, true] {
            for stage in [
                "before-intent",
                "after-intent",
                "before-pack",
                "after-pack",
                "before-receipt",
                "after-receipt",
                "before-activated",
                "after-activated",
            ] {
                let run = ready(predecessor);
                let before = optional_bytes(&run.pack).unwrap();
                interrupt(&run, stage);
                if stage == "before-intent" {
                    assert_eq!(optional_bytes(&run.pack).unwrap(), before);
                    assert!(!run.receipt.exists());
                    assert!(read_state(&run.state).unwrap().activation.is_none());
                    assert_eq!(step(&run.state, &[]).unwrap().status, "complete");
                    continue;
                }
                let intent = frozen(&run);
                assert_eq!(
                    intent.predecessor_pack_sha256,
                    before.map(|bytes| sha256_hex(&bytes))
                );
                if let Some(receipt) = optional_bytes(&run.receipt).unwrap() {
                    assert_eq!(receipt, intent.receipt_bytes.as_bytes());
                    assert!(!receipt.is_empty());
                }
                // Recovery must work without any original answer files.
                for entry in fs::read_dir(&run.directory).unwrap() {
                    let path = entry.unwrap().path();
                    if path
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with("answer-")
                    {
                        fs::remove_file(path).unwrap();
                    }
                }
                assert_complete(&run, &intent);
            }
        }
    }

    #[test]
    fn intent_write_failures_never_mutate_the_pack() {
        for stage in ["before-rename", "directory-sync"] {
            let run = ready(true);
            let before = fs::read(&run.pack).unwrap();
            storage::inject_snapshot_fault(&run.state, stage);
            let output = step(&run.state, &[]).unwrap();
            assert_eq!(output.status, "activation-blocked");
            assert!(!output.active_pack_updated);
            assert_eq!(fs::read(&run.pack).unwrap(), before);
            assert!(!run.receipt.exists());
            if stage == "directory-sync" {
                assert_eq!(output.diagnostics[0].code, "PACK_DURABILITY");
                assert_complete(&run, &frozen(&run));
            } else {
                assert!(read_state(&run.state).unwrap().activation.is_none());
                assert_eq!(step(&run.state, &[]).unwrap().status, "complete");
            }
        }
    }

    #[test]
    fn failed_pack_receipt_and_final_state_writes_remain_recoverable() {
        for target in ["pack", "receipt", "state"] {
            for stage in ["before-rename", "directory-sync"] {
                let run = ready(false);
                interrupt(&run, "after-intent");
                let intent = frozen(&run);
                let state = read_state(&run.state).unwrap();
                let path = match target {
                    "pack" => &state.pack,
                    "receipt" => &state.receipt,
                    _ => &run.state,
                };
                storage::inject_snapshot_fault(path, stage);
                let output = step(&run.state, &[]).unwrap();
                assert_eq!(output.status, "activation-blocked", "{target} {stage}");
                let target_visible = target != "pack" || stage == "directory-sync";
                assert_eq!(
                    output.active_pack_updated, target_visible,
                    "{target} {stage}"
                );
                assert_ne!(output.exit_code(), 0);
                if stage == "directory-sync" {
                    assert_eq!(output.diagnostics[0].code, "PACK_DURABILITY");
                }
                assert_complete(&run, &intent);
            }
        }
    }

    #[test]
    fn failed_relay_readback_reconfirms_directory_durability() {
        let run = ready(false);
        let mut state = read_state(&run.state).unwrap();
        let writer = storage::Writer::acquire(&run.state).unwrap();
        let failure = Diagnostic::error("DISCOVERY_EVIDENCE", "Synthetic terminal failure.");
        storage::inject_snapshot_fault(&run.state, "directory-sync");
        let error = fail_state(&writer, &mut state, failure.clone()).unwrap_err();
        assert_eq!(error.code, "PACK_DURABILITY");
        drop(writer);
        let visible = fs::read(&run.state).unwrap();
        assert_eq!(read_state(&run.state).unwrap().status, "failed");

        storage::inject_snapshot_fault(&run.state, "directory-sync");
        assert_eq!(step(&run.state, &[]).unwrap_err().code, "PACK_DURABILITY");
        let recovered = step(&run.state, &[]).unwrap();
        assert!(recovered.terminal_failure);
        assert!(same_diagnostic(&recovered.diagnostics[0], &failure));
        assert_eq!(fs::read(&run.state).unwrap(), visible);
    }

    #[test]
    fn recovery_refuses_unrelated_pack_and_receipt_replacements() {
        for target in ["pack", "receipt"] {
            let run = ready(true);
            interrupt(&run, "after-intent");
            let state = read_state(&run.state).unwrap();
            let path = if target == "pack" {
                &state.pack
            } else {
                &state.receipt
            };
            fs::write(path, b"unrelated replacement").unwrap();
            let before_pack = fs::read(&run.pack).unwrap();
            let before_receipt = optional_bytes(&run.receipt).unwrap();
            let output = step(&run.state, &[]).unwrap();
            assert_eq!(output.status, "failed");
            assert!(!output.terminal_failure);
            assert!(output.completion.is_none());
            assert_eq!(output.diagnostics[0].code, "MCP_ACTIVATION_CONFLICT");
            assert_eq!(fs::read(&run.pack).unwrap(), before_pack);
            assert_eq!(optional_bytes(&run.receipt).unwrap(), before_receipt);
            assert_eq!(read_state(&run.state).unwrap().status, "activating");
        }
    }

    /// A run over `sources` sources that list 200 fields each. A rare kind of event has `rare` more.
    /// The map holds `held` fields of another source already.
    #[derive(Debug, Clone, Copy)]
    struct Wide {
        sources: usize,
        cap: Option<usize>,
        rare: usize,
        held: usize,
        transport: Transport,
    }
    impl Wide {
        fn rows(&self, probe: &Value) -> Value {
            let list = |prefix, names| {
                (0..names)
                    .map(move |n| json!({"field": format!("{prefix}.section{}.field{n}", n % 20)}))
            };
            match probe["kind"].as_str().unwrap() {
                "volume-dataset" if self.rare > 0 => json!([
                    {"#event.dataset": "common", "events": "900000", "total": "900100"},
                    {"#event.dataset": "rare", "events": "100", "total": "900100"}
                ]),
                "volume-dataset" => json!([{"total": "900100"}]),
                "fieldset" => list("Vendor", 200).collect(),
                "kind-fieldset" => list("Rare", self.rare).collect(),
                "tag-batch" | "population" => {
                    let seen = if probe["kind"] == "population" {
                        "10"
                    } else {
                        "0"
                    };
                    let mut row = json!({"total": "900100"});
                    for column in 0..probe["fields"].as_array().unwrap().len() {
                        row[format!("c{column}")] = json!(seen);
                    }
                    json!([row])
                }
                _ => json!([]),
            }
        }

        fn prepare(&self) -> Run {
            let run = empty_run();
            let mut request = json!({"schema_version": 1, "max_queries": 1000, "max_seconds": 3600,
                "environment": {"cloud": "us1", "tenant": "0".repeat(32), "view": "search-all"},
                "start": "2026-01-01T00:00:00Z", "end": "2026-01-01T01:00:00Z",
                "sources": (0..self.sources).map(|n| json!({"repo": format!("wide-{n}")})).collect::<Value>()});
            if let Some(cap) = self.cap {
                request["max_population_fields_per_source"] = json!(cap);
            }
            let request: DiscoverRequest = serde_json::from_value(request).unwrap();
            if self.held > 0 {
                let proof = json!({"id": "prov:mcp:held", "source_type": "mcp-observation",
                    "canonical_source": "synthetic", "retrieved_at": "2025-12-03T00:00:00Z",
                    "redaction_status": "none", "coverage_status": "observed-only"});
                let source = json!({"id": "env:repo:held", "kind": "repo", "name": "held",
                    "inventory_status": "observed-only", "selectors": {"repo": "held"},
                    "provenance_ids": ["prov:mcp:held"]});
                let field = |n| {
                    json!({"id": format!("env:field:held:{n}"), "source_id": "env:repo:held",
                        "path": format!("Held.field{n}"), "data_type": "string", "is_tag": false,
                        "evidence_kind": "documented", "provenance_ids": ["prov:mcp:held"]})
                };
                let data = environment::PackData {
                    sources: vec![source],
                    fields: (0..self.held).map(field).collect(),
                    provenance: vec![proof],
                    ..Default::default()
                };
                let created = "2025-12-03T01:00:00Z".into();
                let pack = Pack::new(request.environment.clone(), created, data).unwrap();
                let writer = storage::Writer::acquire(&run.pack).unwrap();
                writer.commit(&pack).unwrap();
            }
            init_resumable(request, &run.state, &run.pack, &run.receipt, self.transport).unwrap();
            run
        }

        /// Answers the run one search at a time, up to its end. Returns its last output.
        fn finish(&self, run: &Run) -> StepOutput {
            if self.transport == Transport::Native {
                return run_native(&run.state, &mut WideApi(&run.state, *self)).unwrap();
            }
            let mut output = step(&run.state, &[]).unwrap();
            while output.status == "needs-probes" {
                let probe = &output.probes[0];
                let id = probe["probe_id"].as_str().unwrap().to_owned();
                let path = run.directory.join(format!("answer-{}", output.answered));
                let answer = serde_json::to_vec(&json!({"result": self.rows(probe)})).unwrap();
                fs::write(&path, answer).unwrap();
                dispatch(&run.state, &id).unwrap();
                output = step(&run.state, &[(id, path)]).unwrap();
            }
            output
        }

        /// The run is finished once to learn its size. With a limit just above that size it still
        /// finishes. With a limit below it, it stops at a field listing.
        fn stops_when_too_large(&self) {
            let run = self.prepare();
            let done = self.finish(&run);
            assert_eq!(done.status, "complete", "{self:?}: {:?}", done.diagnostics);
            let size = fs::metadata(&run.state).unwrap().len();
            drop(run);

            let run = self.prepare();
            STATE_BYTE_LIMIT.with(|limit| limit.set(size * 108 / 100));
            let done = self.finish(&run);
            assert_eq!(done.status, "complete", "{self:?}: {:?}", done.diagnostics);
            drop(run);

            for percent in [97, 50] {
                let run = self.prepare();
                let before = optional_bytes(&run.pack).unwrap();
                STATE_BYTE_LIMIT.with(|limit| limit.set(size * percent / 100));
                let stopped = self.finish(&run);
                let state = read_state(&run.state).unwrap();
                let session = state.session.unwrap();
                let kinds = session.attempts.iter().map(|a| a.probe.kind.as_str());
                let kinds = kinds.collect::<Vec<_>>();
                let listings = kinds.iter().filter(|kind| **kind == "fieldset").count();
                let case = format!("{self:?} at {percent}%: {kinds:?}");
                assert_eq!(stopped.status, "failed", "{case}");
                assert!(stopped.terminal_failure, "{case}");
                let code = if self.sources == 1 {
                    "DISCOVERY_MAP_FULL"
                } else {
                    "DISCOVERY_RUN_SIZE"
                };
                assert_eq!(stopped.diagnostics[0].code, code, "{case}");
                let last = if self.rare > 0 {
                    "kind-fieldset"
                } else {
                    "fieldset"
                };
                assert_eq!(kinds.last(), Some(&last), "{case}");
                assert!(!kinds.contains(&"population"), "{case}");
                assert!(
                    percent == 97 || self.sources < 3 || listings < self.sources,
                    "{case}"
                );
                assert_eq!(optional_bytes(&run.pack).unwrap(), before, "{case}");
                assert!(!run.receipt.exists(), "{case}");
                assert_eq!(self.finish(&run).answered, kinds.len(), "{case}");
            }
        }
    }

    /// The API side of a run: answers the search that the run just reserved.
    struct WideApi<'a>(&'a Path, Wide);
    impl SearchBackend for WideApi<'_> {
        fn start(
            &mut self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: Instant,
        ) -> Result<String, Diagnostic> {
            Ok(format!("job-{}", sha256_hex(&fs::read(self.0).unwrap())))
        }
        fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
            let state = read_state(self.0)?;
            let probe = &state
                .session
                .as_ref()
                .unwrap()
                .attempts
                .last()
                .unwrap()
                .probe;
            let rows = self.1.rows(&serde_json::to_value(probe).unwrap());
            Ok(json!({"done": true, "cancelled": false, "metaData": {}, "events": rows}))
        }
        fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
            Ok(())
        }
    }

    #[test]
    fn a_run_too_large_to_save_stops_at_a_field_listing() {
        use Transport::{Mcp, Native};
        std::thread::scope(|scope| {
            for (sources, cap, rare, held, transport) in [
                (2, None, 0, 0, Mcp),
                (2, None, 0, 0, Native),
                (3, Some(20), 0, 0, Mcp),
                (1, None, 0, 0, Mcp),
                (1, Some(20), 0, 900, Mcp),
                (1, Some(20), 0, 900, Native),
                (1, Some(20), 300, 0, Mcp),
            ] {
                let run = Wide {
                    sources,
                    cap,
                    rare,
                    held,
                    transport,
                };
                scope.spawn(move || run.stops_when_too_large());
            }
        });
    }

    #[test]
    fn a_run_that_would_overfill_the_map_stops_at_a_field_listing() {
        std::thread::scope(|scope| {
            for (sources, held, transport, code) in [
                (1, 900, Transport::Mcp, "DISCOVERY_MAP_FULL"),
                (1, 900, Transport::Native, "DISCOVERY_MAP_FULL"),
                (2, 0, Transport::Mcp, "DISCOVERY_RUN_SIZE"),
            ] {
                let wide = Wide {
                    sources,
                    cap: None,
                    rare: 0,
                    held,
                    transport,
                };
                scope.spawn(move || {
                    let set_limit = |records| environment::RECORD_LIMIT.with(|l| l.set(records));
                    let run = wide.prepare();
                    assert_eq!(wide.finish(&run).status, "complete", "{wide:?}");
                    let map = storage::read_pack(&run.pack).unwrap().data;
                    let records = map.sources.len()
                        + map.fields.len()
                        + map.values.len()
                        + map.provenance.len()
                        + map.annotations.len();

                    // The estimate counts every tag that the run looks for.
                    set_limit(records + sources * 30);
                    let run = wide.prepare();
                    assert_eq!(wide.finish(&run).status, "complete", "{wide:?}");

                    set_limit(records - 1);
                    let run = wide.prepare();
                    let before = optional_bytes(&run.pack).unwrap();
                    let stopped = wide.finish(&run);
                    let session = read_state(&run.state).unwrap().session.unwrap();
                    let kinds = session.attempts.iter().map(|a| a.probe.kind.as_str());
                    let kinds = kinds.collect::<Vec<_>>();
                    assert_eq!(stopped.status, "failed", "{wide:?}: {kinds:?}");
                    assert_eq!(stopped.diagnostics[0].code, code, "{wide:?}");
                    assert_eq!(kinds.last(), Some(&"fieldset"), "{wide:?}: {kinds:?}");
                    assert_eq!(optional_bytes(&run.pack).unwrap(), before, "{wide:?}");
                    assert!(!run.receipt.exists(), "{wide:?}");
                });
            }
        });
    }

    #[test]
    fn complete_state_size_is_preflighted_before_activation_side_effects() {
        let run = ready(true);
        let before = fs::read(&run.pack).unwrap();
        let state_before = fs::read(&run.state).unwrap();
        STATE_BYTE_LIMIT.with(|limit| limit.set(state_before.len() as u64 + 1000));
        let output = step(&run.state, &[]).unwrap();
        assert_eq!(output.status, "failed");
        assert!(output.terminal_failure);
        assert_eq!(output.diagnostics[0].code, "DISCOVERY_MAP_FULL");
        assert_eq!(fs::read(&run.pack).unwrap(), before);
        assert!(read_state(&run.state).unwrap().activation.is_none());
        assert!(!run.receipt.exists());
    }

    #[test]
    fn final_state_metadata_is_included_in_size_preflight() {
        let run = ready(false);
        let before = fs::read(&run.state).unwrap();
        interrupt(&run, "after-intent");
        let state = read_state(&run.state).unwrap();
        let intent_limit = state_bytes(&state).unwrap().len() as u64 + 1;
        let intent = state.activation.unwrap();
        let candidate: Pack = serde_json::from_str(&intent.pack_bytes).unwrap();
        let report: DiscoverReport = serde_json::from_str(&intent.receipt_bytes).unwrap();
        fs::write(&run.state, &before).unwrap();
        let mut state = read_state(&run.state).unwrap();
        let writer = storage::Writer::acquire(&run.state).unwrap();
        STATE_BYTE_LIMIT.with(|limit| limit.set(intent_limit));
        let output = activate(&writer, &mut state, candidate, report).unwrap();
        assert_eq!(output.status, "failed");
        assert_eq!(output.diagnostics[0].code, "DISCOVERY_MAP_FULL");
        assert!(read_state(&run.state).unwrap().activation.is_none());
        assert!(!run.pack.exists());
        assert!(!run.receipt.exists());
    }

    #[test]
    fn recovery_preflights_completed_state_size_before_mutation() {
        let run = ready(false);
        interrupt(&run, "after-intent");
        let before = fs::read(&run.state).unwrap();
        let state = read_state(&run.state).unwrap();
        let intent_limit = state_bytes(&state).unwrap().len() as u64 + 1;
        STATE_BYTE_LIMIT.with(|limit| limit.set(intent_limit));
        let error = step(&run.state, &[]).unwrap_err();
        assert_eq!(error.code, "DISCOVERY_RUN_SIZE");
        assert_eq!(fs::read(&run.state).unwrap(), before);
        assert!(!run.pack.exists());
        assert!(!run.receipt.exists());
    }

    #[test]
    fn intent_hashes_and_request_identity_are_checked_before_recovery() {
        for field in [
            "pack_bytes",
            "pack_sha256",
            "receipt_bytes",
            "receipt_sha256",
            "request_sha256",
            "run_id",
        ] {
            let run = ready(false);
            interrupt(&run, "after-intent");
            let mut state: Value = serde_json::from_slice(&fs::read(&run.state).unwrap()).unwrap();
            state["activation"][field] = json!("substituted");
            fs::write(&run.state, serde_json::to_vec(&state).unwrap()).unwrap();
            assert_eq!(
                step(&run.state, &[]).unwrap_err().code,
                "MCP_STATE_TAMPERED",
                "{field}"
            );
            assert!(!run.pack.exists());
            assert!(!run.receipt.exists());
        }
    }

    #[test]
    fn receipt_request_and_run_binding_survive_payload_rehashing() {
        for field in ["request_sha256", "run_id"] {
            let run = ready(false);
            interrupt(&run, "after-intent");
            let mut state = read_state(&run.state).unwrap();
            let intent = state.activation.as_mut().unwrap();
            let mut receipt: Value = serde_json::from_str(&intent.receipt_bytes).unwrap();
            receipt[field] = json!("unrelated run");
            intent.receipt_bytes = frozen_json(&receipt).unwrap();
            intent.receipt_sha256 = sha256_hex(intent.receipt_bytes.as_bytes());
            fs::write(&run.state, state_bytes(&state).unwrap()).unwrap();
            assert_eq!(
                step(&run.state, &[]).unwrap_err().code,
                "MCP_STATE_TAMPERED"
            );
            assert!(!run.pack.exists());
            assert!(!run.receipt.exists());
        }
    }

    #[test]
    fn activation_only_retry_remains_available_after_budget_expiration() {
        let run = ready(false);
        let mut state = read_state(&run.state).unwrap();
        state.created_at = state.request.end.clone();
        let end = environment::parse_time(&state.request.end).unwrap();
        let mut answers = state.answers.values_mut().collect::<Vec<_>>();
        answers.sort_by_key(|answer| environment::parse_time(&answer.ingested_at).unwrap());
        for (index, answer) in answers.into_iter().enumerate() {
            answer.ingested_at = (end + time::Duration::seconds(index as i64 + 1))
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap();
        }
        fs::write(&run.state, state_bytes(&state).unwrap()).unwrap();
        let output = step(&run.state, &[]).unwrap();
        assert_eq!(output.status, "complete", "{:?}", output.diagnostics);
    }

    #[test]
    fn native_interruption_before_intent_replays_without_a_live_backend() {
        struct Native {
            starts: usize,
            polls: usize,
            stops: usize,
        }
        impl SearchBackend for Native {
            fn start(
                &mut self,
                _: &str,
                _: &str,
                _: &str,
                _: &str,
                _: Instant,
            ) -> Result<String, Diagnostic> {
                self.starts += 1;
                Ok(format!("synthetic-job-{}", self.starts))
            }
            fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
                self.polls += 1;
                Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":[{"events":"10"}]}))
            }
            fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
                self.stops += 1;
                Ok(())
            }
        }
        let directory = std::env::temp_dir().join(format!(
            "cqlmatic-native-before-intent-{}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        let run = Run {
            state: directory.join("state.json"),
            pack: directory.join("pack.json"),
            receipt: directory.join("receipt.json"),
            directory,
        };
        let request: DiscoverRequest = serde_json::from_value(json!({
            "schema_version":1,"environment":{"cloud":"us1","tenant":"00000000000000000000000000000000","view":"synthetic_view"},
            "start":"2026-01-01T00:00:00Z","end":"2026-01-01T01:00:00Z",
            "sources":[{"repo":"synthetic"}],"depth":"sources-only","max_queries":1,"max_seconds":120
        })).unwrap();
        init_resumable(
            request,
            &run.state,
            &run.pack,
            &run.receipt,
            Transport::Native,
        )
        .unwrap();
        let mut native = Native {
            starts: 0,
            polls: 0,
            stops: 0,
        };
        ACTIVATION_FAULT.with(|fault| fault.set(Some("before-intent")));
        assert_eq!(
            run_native(&run.state, &mut native).unwrap_err().code,
            "TEST_INTERRUPTED"
        );
        let before = read_state(&run.state).unwrap();
        assert_eq!(before.status, "needs-probes");
        assert!(before.activation.is_none());
        let captures = frozen_json(&before.session.as_ref().unwrap().captures).unwrap();
        assert_eq!(
            run_native(&run.state, &mut native).unwrap().status,
            "complete"
        );
        assert_eq!((native.starts, native.polls, native.stops), (1, 1, 1));
        assert_eq!(
            frozen_json(
                &read_state(&run.state)
                    .unwrap()
                    .session
                    .as_ref()
                    .unwrap()
                    .captures
            )
            .unwrap(),
            captures
        );
    }

    #[test]
    fn deadline_boundary_expires_exactly_at_budget() {
        let run = ready(false);
        let mut state = read_state(&run.state).unwrap();
        state.created_at = "2026-01-01T00:00:00Z".into();
        state.request.max_seconds = 2;
        assert!(elapsed(&state, "2026-01-01T00:00:01.999999999Z").is_ok());
        assert_eq!(
            elapsed(&state, "2026-01-01T00:00:02Z").unwrap_err().code,
            "MCP_DEADLINE"
        );
    }

    fn restricted_pack(env: &crate::contracts::EnvironmentId) -> Pack {
        Pack::new(
            env.clone(),
            "2026-01-01T02:00:00Z".into(),
            environment::PackData {
                sources: vec![json!({
                    "id": "env:repo:restricted",
                    "kind": "repo",
                    "name": "Restricted auth",
                    "inventory_status": "observed-only",
                    "selectors": {"repo": "alpha", "type": "auth_log", "event_family": "login"},
                    "relationship": {"datasets": []},
                    "evidence": {
                        "declared": false,
                        "observed": true,
                        "observation_window": "2025-12-01T00:00:00Z/2025-12-01T01:00:00Z",
                        "discovery_depth": "sources-only"
                    },
                    "provenance_ids": ["prov:old:restricted"]
                })],
                provenance: vec![json!({
                    "id": "prov:old:restricted",
                    "source_type": "ngsiem-api",
                    "canonical_source": "Synthetic predecessor",
                    "retrieved_at": "2026-01-01T02:00:00Z",
                    "redaction_status": "none",
                    "coverage_status": "complete",
                    "observation_window": "2025-12-01T00:00:00Z/2025-12-01T01:00:00Z"
                })],
                ..Default::default()
            },
        )
        .unwrap()
    }

    fn ready_skip_conflicts(mixed: bool) -> (Run, Vec<u8>) {
        let run = empty_run();
        let request: DiscoverRequest = serde_json::from_value(json!({
            "schema_version": 1,
            "environment": {
                "cloud": "us1",
                "tenant": "00000000000000000000000000000000",
                "view": "search-all"
            },
            "start": "2026-01-01T00:00:00Z",
            "end": "2026-01-01T01:00:00Z",
            "census": true,
            "depth": "sources-only",
            "skip_conflicts": true,
            "max_queries": 10,
            "max_seconds": 300
        }))
        .unwrap();
        let old = restricted_pack(&request.environment);
        storage::Writer::acquire(&run.pack)
            .unwrap()
            .commit(&old)
            .unwrap();
        let before = fs::read(&run.pack).unwrap();
        let mut output =
            init_resumable(request, &run.state, &run.pack, &run.receipt, Transport::Mcp).unwrap();
        let held = storage::Writer::acquire(&run.pack).unwrap();
        let mut idx = 0usize;
        while output.status == "needs-probes" {
            let probe = &output.probes[0];
            let pid = probe["probe_id"].as_str().unwrap().to_string();
            let rows = if probe["kind"] == "census" {
                if mixed {
                    json!([
                        {"#repo": "alpha", "#type": "auth_log", "events": "5"},
                        {"#repo": "beta", "#type": "dns_log", "events": "4"}
                    ])
                } else {
                    json!([{"#repo": "alpha", "#type": "auth_log", "events": "5"}])
                }
            } else {
                json!([{"events": "4"}])
            };
            idx += 1;
            let path = run.directory.join(format!("census-{idx}.json"));
            fs::write(&path, serde_json::to_vec(&json!({"result": rows})).unwrap()).unwrap();
            dispatch(&run.state, &pid).unwrap();
            output = step(&run.state, &[(pid, path)]).unwrap();
        }
        assert_eq!(output.status, "activation-blocked");
        drop(held);
        (run, before)
    }

    #[test]
    fn skip_conflicts_mixed_crash_recovery_and_concurrent_predecessor_change() {
        for stage in [
            "before-intent",
            "after-intent",
            "before-pack",
            "after-pack",
            "before-receipt",
            "after-receipt",
            "before-activated",
        ] {
            let (run, _) = ready_skip_conflicts(true);
            interrupt(&run, stage);
            let recovered = step(&run.state, &[]).unwrap();
            assert_eq!(recovered.status, "complete", "{stage}");
            assert!(recovered.active_pack_updated, "{stage}");
            assert_eq!(recovered.diagnostics.len(), 1, "{stage}");
            assert_eq!(
                recovered.diagnostics[0].code,
                census_conflicts::SOURCE_CONFLICT_SKIPPED,
                "{stage}"
            );
            let pack = storage::read_pack(&run.pack).unwrap();
            assert_eq!(pack.data.sources.len(), 2, "{stage}");
            assert!(
                pack.data.sources.iter().any(|s| {
                    s["id"] == "env:repo:restricted"
                        && s["selectors"]["event_family"] == json!("login")
                }),
                "{stage}"
            );
        }

        // Concurrent predecessor change during activating refuses to overwrite.
        let (run, _) = ready_skip_conflicts(true);
        interrupt(&run, "after-intent");
        fs::write(&run.pack, b"external concurrent replacement").unwrap();
        let conflict = step(&run.state, &[]).unwrap();
        assert_eq!(conflict.status, "failed");
        assert!(!conflict.active_pack_updated);
        assert_eq!(conflict.diagnostics[0].code, "MCP_ACTIVATION_CONFLICT");
        assert_eq!(
            fs::read(&run.pack).unwrap(),
            b"external concurrent replacement"
        );
        assert!(!run.receipt.exists());
    }

    #[test]
    fn skip_conflicts_all_skipped_crash_recovery_durability_and_concurrent_predecessor_change() {
        for stage in [
            "before-intent",
            "after-intent",
            "before-receipt",
            "after-receipt",
            "before-activated",
        ] {
            let (run, before) = ready_skip_conflicts(false);
            interrupt(&run, stage);
            let recovered = step(&run.state, &[]).unwrap();
            assert_eq!(
                recovered.status,
                census_conflicts::NO_CHANGE_STATUS,
                "{stage}"
            );
            assert!(!recovered.active_pack_updated, "{stage}");
            assert!(recovered.completion.is_none(), "{stage}");
            assert_eq!(recovered.exit_code(), 0, "{stage}");
            assert_eq!(recovered.diagnostics.len(), 2, "{stage}");
            assert_eq!(fs::read(&run.pack).unwrap(), before, "{stage}");
            assert!(run.receipt.exists(), "{stage}");
        }

        // Snapshot faults on receipt and state remain recoverable without touching pack.
        for target in ["receipt", "state"] {
            for stage in ["before-rename", "directory-sync"] {
                let (run, before) = ready_skip_conflicts(false);
                interrupt(&run, "after-intent");
                let saved = read_state(&run.state).unwrap();
                let path = if target == "receipt" {
                    &saved.receipt
                } else {
                    &run.state
                };
                storage::inject_snapshot_fault(path, stage);
                let blocked = step(&run.state, &[]).unwrap();
                assert_eq!(blocked.status, "activation-blocked", "{target} {stage}");
                assert!(!blocked.active_pack_updated, "{target} {stage}");
                assert_eq!(fs::read(&run.pack).unwrap(), before, "{target} {stage}");
                if stage == "directory-sync" {
                    assert_eq!(blocked.diagnostics[0].code, "PACK_DURABILITY");
                }
                let recovered = step(&run.state, &[]).unwrap();
                assert_eq!(
                    recovered.status,
                    census_conflicts::NO_CHANGE_STATUS,
                    "{target} {stage}"
                );
                assert!(!recovered.active_pack_updated);
                assert_eq!(fs::read(&run.pack).unwrap(), before);
            }
        }

        // Concurrent predecessor change during no-change activating refuses receipt commit.
        let (run, _) = ready_skip_conflicts(false);
        interrupt(&run, "after-intent");
        fs::write(&run.pack, b"concurrent pack edit").unwrap();
        let conflict = step(&run.state, &[]).unwrap();
        assert_eq!(conflict.status, "failed");
        assert!(!conflict.active_pack_updated);
        assert_eq!(conflict.diagnostics[0].code, "MCP_ACTIVATION_CONFLICT");
        assert!(!run.receipt.exists());
        assert_eq!(read_state(&run.state).unwrap().status, "activating");
    }

    #[test]
    fn skip_conflicts_tampered_intents_and_policy_binding_are_rejected() {
        // 1. Tampering no-change checkpoint (fabricated pack_sha256, stripped notices, or active_pack_updated=true).
        let (run, _) = ready_skip_conflicts(false);
        assert_eq!(
            step(&run.state, &[]).unwrap().status,
            census_conflicts::NO_CHANGE_STATUS
        );
        let original = fs::read(&run.state).unwrap();

        // Fabricating pack_sha256 on a no-change completion is rejected.
        let mut fabricated: Value = serde_json::from_slice(&original).unwrap();
        fabricated["pack_sha256"] = json!("0".repeat(64));
        fs::write(&run.state, serde_json::to_vec(&fabricated).unwrap()).unwrap();
        assert_eq!(
            inspect_state(&run.state).unwrap_err().code,
            "MCP_STATE_TAMPERED"
        );

        // Stripping skip notices from the frozen no-change receipt is rejected even after rehashing.
        fs::write(&run.state, &original).unwrap();
        let mut state = read_state(&run.state).unwrap();
        let intent = state.no_change.as_mut().unwrap();
        let mut receipt: Value = serde_json::from_str(&intent.receipt_bytes).unwrap();
        receipt["diagnostics"] = json!([]);
        intent.receipt_bytes = frozen_json(&receipt).unwrap();
        intent.receipt_sha256 = sha256_hex(intent.receipt_bytes.as_bytes());
        fs::write(&run.state, state_bytes(&state).unwrap()).unwrap();
        assert_eq!(
            inspect_state(&run.state).unwrap_err().code,
            "MCP_STATE_TAMPERED"
        );

        // 2. Mixed activation: removing the retained restriction from frozen pack_bytes is rejected.
        let (mixed, _) = ready_skip_conflicts(true);
        interrupt(&mixed, "after-intent");
        let mut state = read_state(&mixed.state).unwrap();
        let intent = state.activation.as_mut().unwrap();
        let mut pack: Pack = serde_json::from_str(&intent.pack_bytes).unwrap();
        let restricted = pack
            .data
            .sources
            .iter_mut()
            .find(|s| s["id"] == "env:repo:restricted")
            .unwrap();
        restricted["selectors"]
            .as_object_mut()
            .unwrap()
            .remove("event_family");
        pack.content_digest = pack.digest().unwrap();
        intent.pack_bytes = frozen_json(&pack).unwrap();
        intent.pack_sha256 = sha256_hex(intent.pack_bytes.as_bytes());
        fs::write(&mixed.state, state_bytes(&state).unwrap()).unwrap();
        assert_eq!(
            inspect_state(&mixed.state).unwrap_err().code,
            "MCP_STATE_TAMPERED"
        );
    }

    #[test]
    fn one_shot_merge_durability_error_contract_for_mixed_and_no_change() {
        let env = crate::contracts::EnvironmentId {
            cloud: crate::contracts::Cloud::Us1,
            tenant: "0".repeat(32),
            view: "search-all".into(),
        };
        let old = restricted_pack(&env);
        let candidate = Pack::new(
            env.clone(),
            "2026-01-01T03:00:00Z".into(),
            environment::PackData {
                sources: vec![
                    json!({
                        "id": "env:repo:cand-restricted",
                        "kind": "repo",
                        "name": "alpha",
                        "inventory_status": "observed-only",
                        "selectors": {"repo": "alpha", "type": "auth_log"},
                        "relationship": {"datasets": []},
                        "evidence": {
                            "declared": false,
                            "observed": true,
                            "observation_window": "2026-01-01T00:00:00Z/2026-01-01T01:00:00Z",
                            "discovery_depth": "sources-only"
                        },
                        "provenance_ids": ["prov:cand:1"]
                    }),
                    json!({
                        "id": "env:repo:cand-peer",
                        "kind": "repo",
                        "name": "beta",
                        "inventory_status": "observed-only",
                        "selectors": {"repo": "beta", "type": "dns_log"},
                        "relationship": {"datasets": []},
                        "evidence": {
                            "declared": false,
                            "observed": true,
                            "observation_window": "2026-01-01T00:00:00Z/2026-01-01T01:00:00Z",
                            "discovery_depth": "sources-only"
                        },
                        "provenance_ids": ["prov:cand:2"]
                    }),
                ],
                provenance: vec![
                    json!({
                        "id": "prov:cand:1",
                        "source_type": "ngsiem-api",
                        "canonical_source": "Synthetic candidate",
                        "retrieved_at": "2026-01-01T03:00:00Z",
                        "redaction_status": "none",
                        "coverage_status": "complete",
                        "observation_window": "2026-01-01T00:00:00Z/2026-01-01T01:00:00Z"
                    }),
                    json!({
                        "id": "prov:cand:2",
                        "source_type": "ngsiem-api",
                        "canonical_source": "Synthetic candidate",
                        "retrieved_at": "2026-01-01T03:00:00Z",
                        "redaction_status": "none",
                        "coverage_status": "complete",
                        "observation_window": "2026-01-01T00:00:00Z/2026-01-01T01:00:00Z"
                    }),
                ],
                ..Default::default()
            },
        )
        .unwrap();

        for (stage, expected_updated, expected_code) in [
            ("before-rename", false, "TEST_INTERRUPTED"),
            ("directory-sync", true, "PACK_DURABILITY"),
        ] {
            let run = empty_run();
            let writer = storage::Writer::acquire(&run.pack).unwrap();
            writer.commit(&old).unwrap();
            let pred = sha256_hex(&fs::read(&run.pack).unwrap());
            let mut report = DiscoverReport {
                schema_version: 1,
                environment: env.clone(),
                status: "complete".into(),
                active_pack_updated: false,
                captures: vec![],
                diagnostics: vec![],
                native_proof: None,
            };
            storage::inject_snapshot_fault(&run.pack, stage);
            let committed = apply_one_shot_merge(
                &writer,
                &run.pack,
                Some(&old),
                Some(&pred),
                &candidate,
                true,
                &mut report,
            );
            assert!(committed.is_none(), "{stage}");
            assert_eq!(report.status, "error", "{stage}");
            assert_eq!(report.active_pack_updated, expected_updated, "{stage}");
            assert!(
                report
                    .diagnostics
                    .iter()
                    .any(|d| d.code == census_conflicts::SOURCE_CONFLICT_SKIPPED),
                "{stage}"
            );
            assert_eq!(
                report.diagnostics.last().unwrap().code,
                expected_code,
                "{stage}"
            );
        }
    }
}
