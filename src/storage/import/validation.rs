use super::{MAX_CHANGES, MAX_ISSUES, Report, Row, bounded};
use crate::environment;
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value, value::RawValue};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

pub(super) fn pointer(parent: &str, key: &str) -> String {
    format!("{parent}/{}", key.replace('~', "~0").replace('/', "~1"))
}

struct Json<'a> {
    path: String,
    duplicates: &'a mut Vec<String>,
    omitted: &'a mut usize,
}
impl<'de> DeserializeSeed<'de> for Json<'_> {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Json<'_> {
    type Value = Value;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON")
    }
    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }
    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("number is out of range"))
    }
    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.into()))
    }
    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(Json {
            path: pointer(&self.path, &values.len().to_string()),
            duplicates: self.duplicates,
            omitted: self.omitted,
        })? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let path = pointer(&self.path, &key);
            let value = map.next_value_seed(Json {
                path: path.clone(),
                duplicates: self.duplicates,
                omitted: self.omitted,
            })?;
            if values.contains_key(&key) {
                if self.duplicates.len() < MAX_ISSUES {
                    self.duplicates.push(bounded(&path));
                } else {
                    *self.omitted += 1;
                }
            }
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}

pub(super) fn parse(text: &str) -> Result<(Value, Vec<String>, usize, bool), serde_json::Error> {
    let mut duplicates = Vec::new();
    let mut omitted = 0;
    let mut parser = serde_json::Deserializer::from_str(text);
    let result = Json {
        path: String::new(),
        duplicates: &mut duplicates,
        omitted: &mut omitted,
    }
    .deserialize(&mut parser)
    .and_then(|value| {
        parser.end()?;
        Ok(value)
    });
    match result {
        Ok(value) => Ok((value, duplicates, omitted, false)),
        Err(error) if error.to_string().starts_with("number out of range") => {
            let raw: &RawValue = serde_json::from_str(text)?;
            duplicates.clear();
            omitted = 0;
            let value = raw_tree(raw.get(), "", 0, &mut duplicates, &mut omitted)?;
            Ok((value, duplicates, omitted, true))
        }
        Err(error) => Err(error),
    }
}

struct RawFields;
impl<'de> Visitor<'de> for RawFields {
    type Value = Vec<(String, &'de RawValue)>;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut fields = Vec::new();
        while let Some(pair) = map.next_entry()? {
            fields.push(pair);
        }
        Ok(fields)
    }
}

fn raw_fields(text: &str) -> Result<Vec<(String, &RawValue)>, serde_json::Error> {
    use serde::Deserializer;
    serde_json::Deserializer::from_str(text).deserialize_map(RawFields)
}

fn raw_tree(
    raw: &str,
    path: &str,
    depth: usize,
    duplicates: &mut Vec<String>,
    omitted: &mut usize,
) -> Result<Value, serde_json::Error> {
    if depth > 128 {
        return Err(serde::de::Error::custom("JSON nesting limit exceeded"));
    }
    match raw.trim_start().as_bytes().first() {
        Some(b'{') => {
            let mut values = Map::new();
            for (key, value) in raw_fields(raw)? {
                let property = pointer(path, &key);
                if values.contains_key(&key) {
                    if duplicates.len() < MAX_ISSUES {
                        duplicates.push(bounded(&property));
                    } else {
                        *omitted += 1;
                    }
                }
                values.insert(
                    key,
                    raw_tree(value.get(), &property, depth + 1, duplicates, omitted)?,
                );
            }
            Ok(Value::Object(values))
        }
        Some(b'[') => {
            let values: Vec<&RawValue> = serde_json::from_str(raw)?;
            values
                .into_iter()
                .enumerate()
                .map(|(index, value)| {
                    raw_tree(
                        value.get(),
                        &pointer(path, &index.to_string()),
                        depth + 1,
                        duplicates,
                        omitted,
                    )
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array)
        }
        _ => match serde_json::from_str(raw) {
            Ok(value) => Ok(value),
            // Known number locations are independently rejected before any copy or write.
            Err(error) if error.to_string().starts_with("number out of range") => Ok(Value::Null),
            Err(error) => Err(error),
        },
    }
}

fn decimal(text: &str) -> Option<(bool, String, i64)> {
    let text = text.trim();
    let negative = text.starts_with('-');
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    let (mantissa, exponent) = unsigned
        .split_once(['e', 'E'])
        .map_or(Some((unsigned, 0)), |(mantissa, exponent)| {
            Some((mantissa, exponent.parse::<i64>().ok()?))
        })?;
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let nonzero = digits.trim_start_matches('0');
    if nonzero.is_empty() {
        return Some((false, "0".into(), 0));
    }
    let significant = nonzero.trim_end_matches('0');
    let exponent = exponent
        .checked_sub(fraction.len().try_into().ok()?)?
        .checked_add((nonzero.len() - significant.len()).try_into().ok()?)?;
    Some((negative, significant.into(), exponent))
}

pub(super) fn numbers(raw: &str, unknowns: &[String], mut invalid: impl FnMut(&str)) {
    let unknowns: BTreeSet<_> = unknowns.iter().map(String::as_str).collect();
    number_at(raw, "", &unknowns, &mut invalid);
}

fn number_at(raw: &str, path: &str, unknowns: &BTreeSet<&str>, invalid: &mut impl FnMut(&str)) {
    if unknowns.contains(path) {
        return;
    }
    match raw.trim_start().as_bytes().first() {
        Some(b'{') => {
            for (key, value) in raw_fields(raw).expect("validated JSON object") {
                number_at(value.get(), &pointer(path, &key), unknowns, invalid);
            }
        }
        Some(b'[') => {
            let values: Vec<&RawValue> = serde_json::from_str(raw).expect("validated JSON array");
            for (index, value) in values.into_iter().enumerate() {
                number_at(
                    value.get(),
                    &pointer(path, &index.to_string()),
                    unknowns,
                    invalid,
                );
            }
        }
        Some(b'-' | b'0'..=b'9')
            if serde_json::from_str::<Number>(raw)
                .ok()
                .is_none_or(|number| decimal(raw) != decimal(&number.to_string())) =>
        {
            invalid(path);
        }
        _ => {}
    }
}

pub(super) fn raw_at<'a>(text: &'a str, path: &str) -> Option<&'a str> {
    let mut raw = text;
    for part in path.split('/').skip(1) {
        let key = part.replace("~1", "/").replace("~0", "~");
        if raw.trim_start().starts_with('[') {
            let values: Vec<&RawValue> = serde_json::from_str(raw).ok()?;
            raw = values.get(key.parse::<usize>().ok()?)?.get();
        } else {
            let values: BTreeMap<String, &RawValue> = serde_json::from_str(raw).ok()?;
            raw = values.get(&key)?.get();
        }
    }
    Some(raw)
}

pub(super) fn shape(
    row: &mut Row,
    definition: &Value,
    schema: &Value,
    report: &mut Report,
) -> Vec<String> {
    let location = Row {
        component: row.component,
        file: row.file.clone(),
        line: row.line,
        prefix: row.prefix.clone(),
        value: serde_json::json!({"id":row.value["id"]}),
    };
    let mut unknowns = Vec::new();
    shape_at(
        &mut row.value,
        definition,
        schema,
        "",
        &location,
        report,
        &mut unknowns,
    );
    unknowns
}

fn type_matches(value: &Value, expected: &str) -> bool {
    match expected {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "number" => value.is_number(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        _ => true,
    }
}

fn shape_at<'a>(
    value: &mut Value,
    mut definition: &'a Value,
    schema: &'a Value,
    path: &str,
    row: &Row,
    report: &mut Report,
    unknowns: &mut Vec<String>,
) {
    if let Some(reference) = definition["$ref"].as_str() {
        definition = &schema["$defs"][reference
            .strip_prefix("#/$defs/")
            .expect("local bundled schema reference")];
    }
    if let Some(branches) = definition["anyOf"].as_array() {
        if value.is_null() && branches.iter().any(|branch| branch["type"] == "null") {
            return;
        }
        definition = branches
            .iter()
            .find(|branch| branch["type"] != "null")
            .expect("bundled nullable schema");
        return shape_at(value, definition, schema, path, row, report, unknowns);
    }
    let types: Vec<&str> = if let Some(type_) = definition["type"].as_str() {
        vec![type_]
    } else {
        definition["type"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect()
    };
    if !types.is_empty() && !types.iter().any(|type_| type_matches(value, type_)) {
        report.issue(row.issue(
            "IMPORT_SHAPE",
            path,
            &types.join(" or "),
            "Supply the required JSON shape; null is allowed only for optional properties.",
        ));
        return;
    }
    if let Some(allowed) = definition["enum"].as_array()
        && !allowed.contains(value)
    {
        report.issue(row.issue(
            "IMPORT_VALUE",
            path,
            "a documented enum value",
            "Choose a supported value from the pack schema.",
        ));
    }
    if let Some(object) = value.as_object_mut() {
        for key in definition["required"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if !object.contains_key(key) {
                report.issue(row.issue(
                    "IMPORT_REQUIRED",
                    &pointer(path, key),
                    "a required property",
                    "Add this property with the documented JSON shape.",
                ));
            }
        }
        let properties = definition["properties"].as_object();
        let keys: Vec<_> = object.keys().cloned().collect();
        for key in keys {
            let child = pointer(path, &key);
            if let Some(property) = properties.and_then(|properties| properties.get(&key)) {
                shape_at(
                    object.get_mut(&key).expect("existing object property"),
                    property,
                    schema,
                    &child,
                    row,
                    report,
                    unknowns,
                );
            } else if definition["additionalProperties"] == false {
                if row.component == "sources" && path == "/selectors" {
                    report.issue(row.issue("IMPORT_SELECTOR_PROPERTY", &child, "a recognized selector restriction", "Correct this selector key manually. Automatic removal could broaden the source scope."));
                    if unknowns.len() < MAX_CHANGES {
                        unknowns.push(child);
                    }
                    object.remove(&key);
                    continue;
                }
                report.issue(row.issue("IMPORT_UNKNOWN_PROPERTY", &child, "a recognized property", "Correct a typo, or review a separate --repair-out copy. Extensions require explicit --unknown-property approval."));
                if unknowns.len() < MAX_CHANGES {
                    unknowns.push(child);
                }
                object.remove(&key);
            }
        }
    } else if let Some(array) = value.as_array_mut() {
        if definition["maxItems"]
            .as_u64()
            .is_some_and(|max| array.len() as u64 > max)
            || definition["uniqueItems"] == true
                && array
                    .iter()
                    .enumerate()
                    .any(|(index, value)| array[..index].contains(value))
        {
            report.issue(row.issue(
                "IMPORT_VALUE",
                path,
                "a bounded array of distinct entries",
                "Remove duplicate entries and respect the documented array limit.",
            ));
        }
        if !definition["items"].is_null() {
            for (index, item) in array.iter_mut().enumerate() {
                shape_at(
                    item,
                    &definition["items"],
                    schema,
                    &pointer(path, &index.to_string()),
                    row,
                    report,
                    unknowns,
                );
            }
        }
    }
}

fn text_ok(text: &str) -> bool {
    !text.trim().is_empty() && !text.contains('\0')
}
fn date_ok(text: &str) -> bool {
    text.get(..10).is_some_and(|date| {
        time::Date::parse(
            date,
            time::macros::format_description!("[year]-[month]-[day]"),
        )
        .is_ok()
    })
}
fn expect(row: &Row, property: &str, valid: bool, expected: &str, report: &mut Report) {
    if !valid {
        report.issue(row.issue(
            "IMPORT_VALUE",
            property,
            expected,
            "Correct this known property; unknown-property removal cannot repair it.",
        ));
    }
}
fn nonempty(row: &Row, key: &str, report: &mut Report) {
    if let Some(text) = row.value.pointer(key).and_then(Value::as_str) {
        expect(row, key, text_ok(text), "nonblank text without NUL", report);
    }
}
fn choice(row: &Row, key: &str, choices: &[&str], report: &mut Report) {
    if let Some(text) = row.value.pointer(key).and_then(Value::as_str) {
        expect(
            row,
            key,
            choices.contains(&text),
            &format!("one of {}", choices.join(", ")),
            report,
        );
    }
}

pub(super) fn records(rows: &[Row], report: &mut Report) {
    let mut ids = BTreeSet::new();
    let by_component = |component| rows.iter().filter(move |row| row.component == component);
    let source_ids: BTreeSet<_> = by_component("sources")
        .filter_map(|row| row.value["id"].as_str())
        .collect();
    let field_ids: BTreeSet<_> = by_component("fields")
        .filter_map(|row| row.value["id"].as_str())
        .collect();
    let provenance: BTreeMap<_, _> = by_component("provenance")
        .filter_map(|row| Some((row.value["id"].as_str()?, &row.value)))
        .collect();
    let broken_components = report.broken_components.clone();
    let mut selectors = BTreeSet::new();
    let mut fields = BTreeSet::new();
    let mut annotated = BTreeSet::new();
    for row in rows {
        if row.component != "annotations"
            && let Some(id) = row.value["id"].as_str()
        {
            let prefixes: &[&str] = match row.component {
                "sources" => &["env:repo:", "env:source:", "env:view:"],
                "fields" => &["env:field:"],
                "values" => &["env:value:"],
                _ => &["prov:"],
            };
            expect(
                row,
                "/id",
                prefixes
                    .iter()
                    .any(|prefix| id.starts_with(prefix) && id.len() > prefix.len())
                    && !id.chars().any(char::is_control),
                "a nonempty ID with the documented record prefix",
                report,
            );
            if !ids.insert(id) {
                report.issue(row.issue(
                    "IMPORT_DUPLICATE_ID",
                    "/id",
                    "a unique record ID across all files",
                    "Assign distinct IDs and update their references.",
                ));
            }
        }
        if row.component != "provenance"
            && row.component != "annotations"
            && let Some(references) = row.value["provenance_ids"].as_array()
        {
            expect(
                row,
                "/provenance_ids",
                !references.is_empty(),
                "one or more provenance IDs",
                report,
            );
            if !broken_components.contains("provenance") {
                for (index, reference) in references.iter().enumerate() {
                    if let Some(reference) = reference.as_str() {
                        expect(
                            row,
                            &format!("/provenance_ids/{index}"),
                            provenance.contains_key(reference),
                            "an existing provenance ID",
                            report,
                        );
                    }
                }
            }
        }
        match row.component {
            "provenance" => {
                choice(
                    row,
                    "/source_type",
                    &[
                        "official-docs",
                        "mcp-observation",
                        "console-export",
                        "ngsiem-api",
                        "manual-curation",
                    ],
                    report,
                );
                choice(
                    row,
                    "/redaction_status",
                    &["none", "sanitized", "redacted"],
                    report,
                );
                choice(
                    row,
                    "/coverage_status",
                    &[
                        "complete",
                        "partial",
                        "declared-only",
                        "observed-only",
                        "reconciled",
                        "stale",
                        "unavailable",
                        "incomplete",
                        "error",
                    ],
                    report,
                );
                nonempty(row, "/canonical_source", report);
                if let Some(date) = row.value["retrieved_at"].as_str() {
                    expect(
                        row,
                        "/retrieved_at",
                        date_ok(date),
                        "a valid date prefix YYYY-MM-DD",
                        report,
                    );
                }
            }
            "sources" => {
                choice(row, "/kind", &["repo", "source", "view"], report);
                choice(
                    row,
                    "/inventory_status",
                    &[
                        "inventoried",
                        "declared-only",
                        "observed-only",
                        "reconciled",
                        "stale",
                        "unavailable",
                        "incomplete",
                        "not-applicable",
                    ],
                    report,
                );
                nonempty(row, "/name", report);
                if let Ok(selectors_value) =
                    serde_json::from_value::<environment::Selectors>(row.value["selectors"].clone())
                {
                    for issue in environment::selector_value_issues(&selectors_value) {
                        let mut diagnostic = row.issue(
                            "IMPORT_SELECTOR",
                            &format!("/selectors/{}", issue.property),
                            "one verified literal selector",
                            issue.message,
                        );
                        if !issue.invalid {
                            diagnostic.severity = "warning";
                        }
                        report.issue(diagnostic);
                    }
                    if !selectors.insert((selectors_value.repo, selectors_value.type_)) {
                        report.issue(row.issue(
                            "IMPORT_DUPLICATE_SELECTOR",
                            "/selectors",
                            "a distinct source selector pair",
                            "Combine or remove duplicate source records explicitly.",
                        ));
                    }
                }
                if let Some(parent) = row
                    .value
                    .pointer("/relationship/parent_repo_id")
                    .and_then(Value::as_str)
                    && !broken_components.contains("sources")
                {
                    expect(
                        row,
                        "/relationship/parent_repo_id",
                        source_ids.contains(parent),
                        "an existing source ID",
                        report,
                    );
                }
                if let Some(date) = row
                    .value
                    .pointer("/parser_contract/retrieved_at")
                    .and_then(Value::as_str)
                {
                    expect(
                        row,
                        "/parser_contract/retrieved_at",
                        date_ok(date),
                        "a valid date prefix YYYY-MM-DD",
                        report,
                    );
                }
                nonempty(row, "/parser_contract/parser", report);
                for (index, field) in row
                    .value
                    .pointer("/parser_contract/declared_fields")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .enumerate()
                {
                    if let Some(field) = field.as_str() {
                        expect(
                            row,
                            &format!("/parser_contract/declared_fields/{index}"),
                            text_ok(field),
                            "a nonblank field name",
                            report,
                        );
                    }
                }
                source_evidence(
                    row,
                    &provenance,
                    broken_components.contains("provenance"),
                    report,
                );
            }
            "fields" => {
                if let Some(source) = row.value["source_id"].as_str()
                    && !broken_components.contains("sources")
                {
                    expect(
                        row,
                        "/source_id",
                        source_ids.contains(source),
                        "an existing source ID",
                        report,
                    );
                }
                nonempty(row, "/path", report);
                choice(
                    row,
                    "/data_type",
                    &[
                        "string",
                        "int",
                        "long",
                        "float",
                        "boolean",
                        "timestamp",
                        "array",
                        "object",
                        "unknown",
                    ],
                    report,
                );
                choice(
                    row,
                    "/evidence_kind",
                    &["declared", "observed", "documented"],
                    report,
                );
                choice(row, "/refresh_status", &["not-reobserved"], report);
                if let Some(rate) = row.value.pointer("/coverage/rate").and_then(Value::as_f64) {
                    expect(
                        row,
                        "/coverage/rate",
                        (0.0..=1.0).contains(&rate),
                        "a rate between zero and one",
                        report,
                    );
                }
                if let Some(shapes) = row.value["value_shapes"].as_array()
                    && shapes.iter().all(Value::is_string)
                {
                    let shapes: Vec<_> = shapes
                        .iter()
                        .map(|shape| shape.as_str().unwrap_or_default().to_owned())
                        .collect();
                    // Shape checking already reports unsupported entries, duplicates and limits.
                    if shapes.len() <= 8
                        && shapes.iter().collect::<BTreeSet<_>>().len() == shapes.len()
                        && shapes.windows(2).any(|pair| pair[0] > pair[1])
                    {
                        expect(
                            row,
                            "/value_shapes",
                            false,
                            "known value shapes in sorted order",
                            report,
                        );
                    }
                }
                if let (Some(source), Some(path)) =
                    (row.value["source_id"].as_str(), row.value["path"].as_str())
                    && !fields.insert((
                        source,
                        path,
                        row.value["is_tag"].as_bool().unwrap_or(false),
                    ))
                {
                    report.issue(row.issue(
                        "IMPORT_DUPLICATE_FIELD",
                        "/path",
                        "one field path per source and namespace",
                        "Combine or remove duplicate field records explicitly.",
                    ));
                }
            }
            "values" => {
                if let Some(field) = row.value["field_id"].as_str()
                    && !broken_components.contains("fields")
                {
                    expect(
                        row,
                        "/field_id",
                        field_ids.contains(field),
                        "an existing field ID",
                        report,
                    );
                }
                choice(
                    row,
                    "/value_kind",
                    &[
                        "enum", "sample", "boolean", "numeric", "string", "missing", "null",
                        "empty",
                    ],
                    report,
                );
                choice(
                    row,
                    "/vocabulary",
                    &["exhaustive", "sampled", "unknown"],
                    report,
                );
                choice(
                    row,
                    "/evidence_kind",
                    &["declared", "observed", "documented"],
                    report,
                );
                expect(
                    row,
                    "/value",
                    !row.value["value"].is_array() && !row.value["value"].is_object(),
                    "a scalar value or null",
                    report,
                );
            }
            "annotations" => {
                if let Some(source) = row.value["source_id"].as_str() {
                    if !broken_components.contains("sources") {
                        expect(
                            row,
                            "/source_id",
                            source_ids.contains(source),
                            "an existing source ID",
                            report,
                        );
                    }
                    if !annotated.insert(source) {
                        report.issue(row.issue(
                            "IMPORT_DUPLICATE_ANNOTATION",
                            "/source_id",
                            "one annotation per source",
                            "Combine the source annotations explicitly.",
                        ));
                    }
                }
                if let Some(date) = row.value["reviewed_at"].as_str() {
                    expect(
                        row,
                        "/reviewed_at",
                        date_ok(date),
                        "a valid date prefix YYYY-MM-DD",
                        report,
                    );
                }
                nonempty(row, "/notes", report);
            }
            _ => {}
        }
    }
}

fn source_evidence(
    row: &Row,
    provenance: &BTreeMap<&str, &Value>,
    broken_provenance: bool,
    report: &mut Report,
) {
    let evidence = &row.value["evidence"];
    if let Some(depth) = evidence["discovery_depth"].as_str() {
        expect(
            row,
            "/evidence/discovery_depth",
            depth == "sources-only",
            "sources-only or an omitted depth",
            report,
        );
    }
    let Some(fields) = evidence["measured_fields"].as_array() else {
        return;
    };
    if fields.iter().any(|field| !field.is_string()) {
        return;
    }
    let unique: BTreeSet<_> = fields.iter().filter_map(Value::as_str).collect();
    expect(
        row,
        "/evidence/measured_fields",
        !fields.is_empty()
            && fields.len() <= 4000
            && unique.len() == fields.len()
            && unique
                .iter()
                .all(|field| text_ok(field) && !field.chars().any(char::is_control)),
        "1..4000 distinct nonblank field names without control characters",
        report,
    );
    if !evidence["discovery_depth"].is_null() {
        expect(
            row,
            "/evidence/measured_fields",
            false,
            "a measured batch without sources-only depth",
            report,
        );
    }
    let Some(references) = row.value["provenance_ids"].as_array() else {
        return;
    };
    if broken_provenance
        || references.is_empty()
        || references.iter().any(|reference| {
            reference
                .as_str()
                .is_none_or(|id| !provenance.contains_key(id))
        })
    {
        return;
    }
    if serde_json::from_value::<environment::SourceEvidence>(evidence.clone()).is_err()
        || !row.value["selectors"].is_null()
            && serde_json::from_value::<environment::Selectors>(row.value["selectors"].clone())
                .is_err()
        || serde_json::from_value::<environment::Selectors>(row.value["selectors"].clone())
            .is_ok_and(|selectors| {
                environment::selector_value_issues(&selectors)
                    .iter()
                    .any(|issue| issue.invalid)
            })
    {
        return;
    }
    let valid_window = evidence["observation_window"].as_str().and_then(|window| window.split_once('/')).is_some_and(|(start, end)| matches!((environment::parse_time(start), environment::parse_time(end)), (Ok(start), Ok(end)) if start < end));
    let scoped = ["repo", "type"]
        .iter()
        .any(|key| row.value["selectors"][key].as_str().is_some_and(text_ok));
    let measured = row.value["provenance_ids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(|id| provenance.get(id))
        .any(|record| {
            matches!(
                record["source_type"].as_str(),
                Some("ngsiem-api" | "mcp-observation" | "console-export")
            ) && matches!(
                record["coverage_status"].as_str(),
                Some("complete" | "observed-only" | "reconciled")
            ) && record["observation_window"].as_str() == evidence["observation_window"].as_str()
        });
    expect(
        row,
        "/evidence/measured_fields",
        evidence["observed"] == true && valid_window && scoped && measured,
        "scoped, dated source observation provenance for the measured batch",
        report,
    );
}
