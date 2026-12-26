//! Bounded, read-only import preflight and separately published review copies.
mod validation;

use crate::{
    contracts::{Diagnostic, EnvironmentId},
    environment::{self, MAX_PACK_BYTES, Pack, PackData},
    sha256_hex,
};
use serde::Serialize;
use serde_json::{Value, value::RawValue};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::{Path, PathBuf},
    sync::OnceLock,
};

const MAX_ISSUES: usize = 100;
const MAX_CHANGES: usize = 10_000;
pub const MAX_RECEIPT_BYTES: u64 = MAX_PACK_BYTES;
const COMPONENTS: [(&str, &str, bool); 5] = [
    ("sources", "LegacySource", false),
    ("fields", "LegacyField", false),
    ("provenance", "LegacyProvenance", false),
    ("values", "LegacyValue", true),
    ("annotations", "LegacyAnnotation", true),
];

#[derive(Debug, Clone, Serialize)]
pub struct Issue {
    pub severity: &'static str,
    pub code: &'static str,
    pub file: String,
    pub line: Option<usize>,
    pub record_id: Option<String>,
    pub property: String,
    pub expected: String,
    pub remedy: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnknownProperty {
    pub path: String,
    pub record_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub status: &'static str,
    pub validation_scope: &'static str,
    pub environment_required_for_import: bool,
    pub input_directory: PathBuf,
    pub error_count: usize,
    pub warning_count: usize,
    pub omitted_issues: usize,
    pub issues: Vec<Issue>,
    pub unknown_properties: Vec<UnknownProperty>,
    pub omitted_unknown_properties: usize,
    pub source_files_modified: bool,
    #[serde(skip)]
    unknown_count: usize,
    #[serde(skip)]
    broken_components: BTreeSet<&'static str>,
}

impl Report {
    fn new(directory: &Path) -> Self {
        Self {
            status: "valid",
            validation_scope: "records",
            environment_required_for_import: true,
            input_directory: directory.to_path_buf(),
            error_count: 0,
            warning_count: 0,
            omitted_issues: 0,
            issues: vec![],
            unknown_properties: vec![],
            omitted_unknown_properties: 0,
            source_files_modified: false,
            unknown_count: 0,
            broken_components: BTreeSet::new(),
        }
    }

    fn issue(&mut self, mut issue: Issue) {
        if matches!(
            issue.code,
            "PACK_JSON" | "PACK_UTF8" | "IMPORT_FILE" | "PACK_SIZE" | "IMPORT_DUPLICATE_KEY"
        ) || matches!(issue.code, "IMPORT_SHAPE" | "IMPORT_REQUIRED")
            && (issue.property.is_empty() || issue.property == "/id")
        {
            for (component, _, _) in COMPONENTS {
                if issue.file == format!("{component}.jsonl") {
                    self.broken_components.insert(component);
                }
            }
        }
        if issue.code == "IMPORT_UNKNOWN_PROPERTY" {
            self.unknown_count += 1;
        }
        if issue.severity == "error" {
            self.error_count += 1;
            self.status = "invalid";
        } else {
            self.warning_count += 1;
        }
        if self.issues.len() >= MAX_ISSUES {
            self.omitted_issues += 1;
            if issue.severity == "error" && issue.code != "IMPORT_UNKNOWN_PROPERTY" {
                if let Some(index) = self.issues.iter().position(|saved| {
                    saved.severity == "warning" || saved.code == "IMPORT_UNKNOWN_PROPERTY"
                }) {
                    self.issues.remove(index);
                } else {
                    return;
                }
            } else {
                return;
            }
        }
        issue.file = bounded(&issue.file);
        issue.record_id = issue.record_id.map(|id| bounded(&id));
        issue.property = bounded(&issue.property);
        issue.expected = bounded(&issue.expected);
        self.issues.push(issue);
    }
}

fn bounded(text: &str) -> String {
    let mut chars = text.chars();
    let prefix: String = chars.by_ref().take(240).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

#[derive(Clone)]
struct Row {
    component: &'static str,
    file: String,
    line: usize,
    prefix: String,
    value: Value,
}

impl Row {
    fn issue(&self, code: &'static str, property: &str, expected: &str, remedy: &str) -> Issue {
        Issue {
            severity: "error",
            code,
            file: self.file.clone(),
            line: Some(self.line),
            record_id: self.value["id"].as_str().map(str::to_owned),
            property: format!("{}{property}", self.prefix),
            expected: expected.into(),
            remedy: remedy.into(),
        }
    }
}

#[derive(Serialize)]
struct OriginalFile {
    file: String,
    sha256: String,
    bytes: String,
}

#[derive(Serialize)]
struct Change {
    file: String,
    line: usize,
    record_id: Option<String>,
    property: String,
    unknown_path: String,
    original_value: Box<RawValue>,
    action: &'static str,
}

pub struct Input {
    pub data: PackData,
    pub report: Report,
    originals: Vec<OriginalFile>,
    changes: Vec<Change>,
    unknown_count: usize,
    native: Option<Pack>,
    rows: Vec<Row>,
    record_count: usize,
}

pub fn legacy_directory(directory: &Path) -> PathBuf {
    if COMPONENTS.iter().any(|(name, _, _)| {
        std::fs::symlink_metadata(directory.join(format!("{name}.jsonl"))).is_ok()
    }) || !directory.join("environment").is_dir()
    {
        directory.to_path_buf()
    } else {
        directory.join("environment")
    }
}

impl Input {
    fn empty(directory: &Path) -> Self {
        Self {
            data: PackData::default(),
            report: Report::new(directory),
            originals: vec![],
            changes: vec![],
            unknown_count: 0,
            native: None,
            rows: vec![],
            record_count: 0,
        }
    }

    pub fn legacy(directory: &Path) -> Self {
        Self::legacy_with_limit(directory, MAX_PACK_BYTES)
    }

    fn legacy_with_limit(directory: &Path, limit: u64) -> Self {
        let directory = legacy_directory(directory);
        let mut input = Self::empty(&directory);
        let mut remaining = limit;
        for (component, definition, optional) in COMPONENTS {
            let file = format!("{component}.jsonl");
            let path = directory.join(&file);
            if optional
                && std::fs::symlink_metadata(&path)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            {
                continue;
            }
            let bytes = match super::read_bytes(&path, remaining) {
                Ok(bytes) => bytes,
                Err(error) => {
                    input.file_error(
                        &file,
                        if error.code == "LOCAL_SIZE" {
                            "PACK_SIZE"
                        } else {
                            "IMPORT_FILE"
                        },
                        if error.code == "LOCAL_SIZE" {
                            "combined input no larger than 256 MiB"
                        } else {
                            "a readable regular UTF-8 JSONL file"
                        },
                        if path.exists() {
                            "Check this file and its access permissions."
                        } else {
                            "Add the missing required file in the selected input directory."
                        },
                    );
                    continue;
                }
            };
            remaining -= bytes.len() as u64;
            let Ok(lines) = super::text_input(&bytes) else {
                input.file_error(
                    &file,
                    "PACK_UTF8",
                    "UTF-8 JSONL",
                    "Save the original data as UTF-8 and retry.",
                );
                continue;
            };
            for (offset, line) in lines.split(|byte| *byte == b'\n').enumerate() {
                let text = match std::str::from_utf8(line) {
                    Ok(text) => text,
                    Err(_) => {
                        input.report.issue(Issue {
                            severity: "error",
                            code: "PACK_UTF8",
                            file: file.clone(),
                            line: Some(offset + 1),
                            record_id: None,
                            property: String::new(),
                            expected: "UTF-8 JSONL".into(),
                            remedy: "Save the original data as UTF-8 and retry.".into(),
                        });
                        continue;
                    }
                };
                if text.trim().is_empty() {
                    continue;
                }
                input.add_row(component, definition, &file, offset + 1, text, "");
            }
            if let Ok(text) = String::from_utf8(bytes) {
                input.originals.push(OriginalFile {
                    file,
                    sha256: sha256_hex(text.as_bytes()),
                    bytes: text,
                });
            }
        }
        input.finish();
        input
    }

    pub fn native(path: &Path) -> Result<Self, Diagnostic> {
        let bytes = super::read_bytes(path, MAX_PACK_BYTES)?;
        let text = std::str::from_utf8(super::text_input(&bytes)?)
            .map_err(|_| Diagnostic::error("PACK_UTF8", "Pack JSON must be UTF-8."))?;
        let mut input = Self::empty(path.parent().unwrap_or(Path::new(".")));
        input.pack_validated();
        let file = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let (value, duplicate_paths, omitted_duplicates, out_of_range) = validation::parse(text)
            .map_err(|_| {
                Diagnostic::error(
                    "PACK_JSON",
                    "Invalid pack JSON. Correct its syntax and retry.",
                )
            })?;
        if out_of_range {
            return Err(Diagnostic::error(
                "PACK_JSON",
                "Native pack contains a number outside the supported numeric representation.",
            ));
        }
        if !duplicate_paths.is_empty() {
            for property in duplicate_paths {
                input.report.issue(Issue {
                    severity: "error",
                    code: "IMPORT_DUPLICATE_KEY",
                    file: file.clone(),
                    line: None,
                    record_id: None,
                    property,
                    expected: "one value per property".into(),
                    remedy:
                        "Resolve duplicate properties explicitly; automatic repair is ambiguous."
                            .into(),
                });
            }
            input.report.error_count += omitted_duplicates;
            input.report.omitted_issues += omitted_duplicates;
            return Ok(input);
        }
        let mut pack: Pack = serde_json::from_value(value).map_err(|_| {
            Diagnostic::error(
                "PACK_JSON",
                "Invalid pack structure. Check the bundled pack schema.",
            )
        })?;
        // Preserve the ordinary header/digest failure precedence before inspecting record content.
        if let Err(error) = pack.validate()
            && !matches!(error.code.as_str(), "PACK_RECORD" | "PACK_INTEGRITY")
        {
            return Err(error);
        }
        let raw_root: BTreeMap<String, &RawValue> =
            serde_json::from_str(text).expect("validated pack JSON");
        let raw_data: BTreeMap<String, &RawValue> =
            serde_json::from_str(raw_root["data"].get()).expect("validated pack data");
        let mut entries = Vec::new();
        for (component, definition, _) in COMPONENTS {
            let values = match component {
                "sources" => &pack.data.sources,
                "fields" => &pack.data.fields,
                "provenance" => &pack.data.provenance,
                "values" => &pack.data.values,
                _ => &pack.data.annotations,
            };
            let raw_values: Vec<&RawValue> = raw_data
                .get(component)
                .map(|raw| serde_json::from_str(raw.get()).expect("validated pack array"))
                .unwrap_or_default();
            for (index, (value, raw)) in values.iter().zip(raw_values).enumerate() {
                let prefix = format!("/data/{component}/{index}");
                entries.push((
                    raw.get().as_ptr() as usize - text.as_ptr() as usize,
                    component,
                    definition,
                    value,
                    raw.get(),
                    prefix,
                ));
            }
        }
        entries.sort_unstable_by_key(|entry| entry.0);
        let (mut offset, mut line) = (0, 1);
        for (start, component, definition, value, raw, prefix) in entries {
            line += text[offset..start]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count();
            offset = start;
            input.add_parsed_row(
                component,
                definition,
                &file,
                line,
                value.clone(),
                raw,
                &prefix,
            );
        }
        input.originals.push(OriginalFile {
            file,
            sha256: sha256_hex(&bytes),
            bytes: String::from_utf8(bytes).expect("checked as UTF-8"),
        });
        input.finish();
        pack.data = input.data.clone();
        input.native = Some(pack);
        Ok(input)
    }

    fn file_error(&mut self, file: &str, code: &'static str, expected: &str, remedy: &str) {
        self.report.issue(Issue {
            severity: "error",
            code,
            file: file.into(),
            line: None,
            record_id: None,
            property: String::new(),
            expected: expected.into(),
            remedy: remedy.into(),
        });
    }

    fn add_row(
        &mut self,
        component: &'static str,
        definition: &str,
        file: &str,
        line: usize,
        text: &str,
        prefix: &str,
    ) {
        self.record_count += 1;
        if self.record_count > 200_000 {
            self.report.broken_components.insert(component);
            if self.record_count == 200_001 {
                self.file_error(
                    "<pack>",
                    "PACK_INTEGRITY",
                    "at most 200000 records",
                    "Split the input into smaller packs.",
                );
            }
            return;
        }
        match validation::parse(text) {
            Ok((value, duplicates, _, _)) if duplicates.is_empty() => {
                self.add_parsed_row(component, definition, file, line, value, text, prefix)
            }
            Ok((value, duplicates, omitted, _)) => {
                let row = Row {
                    component,
                    file: file.into(),
                    line,
                    prefix: prefix.into(),
                    value,
                };
                for path in duplicates {
                    self.report.issue(row.issue(
                        "IMPORT_DUPLICATE_KEY",
                        &path,
                        "one value per property",
                        "Resolve duplicate properties explicitly; automatic repair is ambiguous.",
                    ));
                }
                self.report.error_count += omitted;
                self.report.omitted_issues += omitted;
            }
            Err(error) => self.report.issue(Issue {
                severity: "error",
                code: "PACK_JSON",
                file: file.into(),
                line: Some(line),
                record_id: None,
                property: String::new(),
                expected: format!(
                    "one JSON object (syntax error at column {})",
                    error.column()
                ),
                remedy: "Correct this line's JSON syntax and retry.".into(),
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_parsed_row(
        &mut self,
        component: &'static str,
        definition: &str,
        file: &str,
        line: usize,
        value: Value,
        raw: &str,
        prefix: &str,
    ) {
        let mut row = Row {
            component,
            file: file.into(),
            line,
            prefix: prefix.into(),
            value,
        };
        if !row.value.is_object() || component != "annotations" && !row.value["id"].is_string() {
            self.report.broken_components.insert(component);
        }
        let schema = schema();
        let before = self.report.unknown_count;
        let removed = validation::shape(
            &mut row,
            &schema["$defs"][definition],
            schema,
            &mut self.report,
        );
        self.unknown_count += self.report.unknown_count - before;
        validation::numbers(raw, &removed, |property| {
            self.report.issue(row.issue("IMPORT_NUMBER", property, "a JSON number preserved exactly by the supported numeric representation", "Correct this known number or use its documented string representation; automatic repair cannot round values."))
        });
        for property in removed {
            if format!("{component}{property}").chars().count() > 240 {
                self.report.issue(row.issue("IMPORT_PATH_SIZE", &property, "an unknown path of at most 240 characters", "Rename this property manually so its exact approval path can be reported within the diagnostic budget."));
            }
            if self.changes.len() >= MAX_CHANGES {
                continue;
            }
            if let Some(raw) = validation::raw_at(raw, &property) {
                let original_value =
                    RawValue::from_string(raw.into()).expect("subvalue of valid JSON");
                self.changes.push(Change {
                    file: file.into(),
                    line,
                    record_id: row.value["id"].as_str().map(str::to_owned),
                    property: format!("{prefix}{property}"),
                    unknown_path: format!("{component}{property}"),
                    original_value,
                    action: "remove-unknown-property",
                });
            }
        }
        self.rows.push(row);
    }

    fn finish(&mut self) {
        validation::records(&self.rows, &mut self.report);
        if self.rows.len() > 200_000 {
            self.file_error(
                "<pack>",
                "PACK_INTEGRITY",
                "at most 200000 records",
                "Split the input into smaller packs.",
            );
        }
        for row in &self.rows {
            let records = match row.component {
                "sources" => &mut self.data.sources,
                "fields" => &mut self.data.fields,
                "provenance" => &mut self.data.provenance,
                "values" => &mut self.data.values,
                _ => &mut self.data.annotations,
            };
            records.push(row.value.clone());
        }
        if self.report.error_count == self.unknown_count
            && let Err(error) = self.data.validate()
        {
            self.file_error("<pack>", "PACK_INTEGRITY", &error.message, "Correct the related known records; automatic repair only removes unknown properties.");
        }
        if self.unknown_count > MAX_CHANGES {
            self.file_error(
                "<pack>",
                "IMPORT_RECEIPT_SIZE",
                "at most 10000 preserved unknown properties",
                "Split the input before requesting a repair or preservation copy.",
            );
        }
        if self.report.error_count == self.unknown_count
            && let Err(error) = json_bytes(
                &self.data,
                MAX_PACK_BYTES,
                "PACK_SIZE",
                "Normalized records exceed the 256 MiB serialized budget.",
            )
        {
            self.pack_error(&error);
        }
        let mut paths = BTreeMap::new();
        for change in &self.changes {
            *paths.entry(change.unknown_path.clone()).or_insert(0) += 1;
        }
        self.report.omitted_unknown_properties = paths.len().saturating_sub(MAX_ISSUES);
        self.report.unknown_properties = paths
            .into_iter()
            .take(MAX_ISSUES)
            .map(|(path, record_count)| UnknownProperty {
                path: bounded(&path),
                record_count,
            })
            .collect();
    }

    pub fn report(&self, allow_unknown: bool) -> Report {
        let mut report = self.report.clone();
        if allow_unknown {
            report.error_count -= self.unknown_count;
            report.warning_count += self.unknown_count;
            report.status = if report.error_count == 0 {
                "valid"
            } else {
                "invalid"
            };
            for issue in &mut report.issues {
                if issue.code == "IMPORT_UNKNOWN_PROPERTY" {
                    issue.severity = "warning";
                }
            }
        }
        if report.error_count == 0 && report.validation_scope == "records" {
            report.status = "records-valid";
        }
        report
    }

    pub fn pack_validated(&mut self) {
        self.report.validation_scope = "pack";
        self.report.environment_required_for_import = false;
    }

    pub fn require_valid(&self, allow_unknown: bool) -> Result<(), Diagnostic> {
        let report = self.report(allow_unknown);
        if report.error_count == 0 {
            return Ok(());
        }
        let mut message = format!(
            "Import from {:?} has {} error(s).",
            report.input_directory, report.error_count
        );
        for issue in report
            .issues
            .iter()
            .filter(|issue| issue.severity == "error")
        {
            use std::fmt::Write;
            let _ = write!(
                message,
                " {}{}{} {}: expected {}; {}",
                issue.file,
                issue
                    .line
                    .map(|line| format!(":{line}"))
                    .unwrap_or_default(),
                issue
                    .record_id
                    .as_ref()
                    .map(|id| format!(" ({id})"))
                    .unwrap_or_default(),
                issue.property,
                issue.expected,
                issue.remedy
            );
        }
        if report.omitted_issues > 0 {
            message.push_str(&format!(
                " {} further issue(s) omitted.",
                report.omitted_issues
            ));
        }
        Err(Diagnostic::error("IMPORT_INVALID", message))
    }

    pub fn pack_error(&mut self, error: &Diagnostic) {
        self.file_error(
            "<pack>",
            if error.code == "PACK_SIZE" {
                "PACK_SIZE"
            } else {
                "IMPORT_PACK"
            },
            &error.message,
            "Correct the known input or choose a smaller pack before importing.",
        );
    }

    pub fn failure(path: &Path, error: &Diagnostic) -> Report {
        let mut input = Self::empty(path.parent().unwrap_or(Path::new(".")));
        input.pack_validated();
        let code = match error.code.as_str() {
            "PACK_DIGEST" => "PACK_DIGEST",
            "PACK_JSON" => "PACK_JSON",
            "PACK_UTF8" => "PACK_UTF8",
            "PACK_VERSION" => "PACK_VERSION",
            "PACK_PROFILE" => "PACK_PROFILE",
            "LOCAL_SIZE" => "PACK_SIZE",
            "LOCAL_FILE_TYPE" => "LOCAL_FILE_TYPE",
            _ => "IMPORT_PACK",
        };
        input.file_error(&path.file_name().unwrap_or_default().to_string_lossy(), code, &error.message, "Correct the input file and retry; native packs must retain their original valid digest.");
        input.report(false)
    }

    pub fn pack(
        &self,
        explicit: Option<EnvironmentId>,
        timestamp: String,
        allow_unknown: bool,
    ) -> Result<Pack, Diagnostic> {
        self.require_valid(allow_unknown)?;
        let pack = if let Some(native) = &self.native {
            if explicit
                .as_ref()
                .is_some_and(|identity| identity != &native.environment)
            {
                return Err(Diagnostic::error(
                    "CLI_INPUT",
                    "Imported snapshot conflicts with the explicit environment.",
                ));
            }
            let mut pack = native.clone();
            pack.content_digest = pack.digest()?;
            pack.validate()?;
            pack
        } else {
            let identity = explicit.ok_or_else(|| {
                Diagnostic::error(
                    "CLI_INPUT",
                    "Legacy import requires --environment FILE with explicit cloud/account/view.",
                )
            })?;
            Pack::new(
                environment::normalize_identity(identity)?,
                timestamp,
                self.data.clone(),
            )?
        };
        pack_bytes(&pack)?;
        Ok(pack)
    }

    pub fn copy_files(
        &self,
        pack: &Pack,
        preserve: bool,
        reviewed_paths: &[String],
    ) -> Result<Vec<(String, Vec<u8>)>, Diagnostic> {
        self.copy_files_with_limit(pack, preserve, reviewed_paths, MAX_RECEIPT_BYTES)
    }

    fn copy_files_with_limit(
        &self,
        pack: &Pack,
        preserve: bool,
        reviewed_paths: &[String],
        receipt_limit: u64,
    ) -> Result<Vec<(String, Vec<u8>)>, Diagnostic> {
        self.require_valid(true)?;
        if preserve {
            let actual: std::collections::BTreeSet<_> = self
                .changes
                .iter()
                .map(|change| change.unknown_path.as_str())
                .collect();
            let reviewed: std::collections::BTreeSet<_> =
                reviewed_paths.iter().map(String::as_str).collect();
            if actual.is_empty() || actual != reviewed {
                return Err(Diagnostic::error(
                    "IMPORT_INTENT",
                    "Preservation requires --unknown-property PATH for each exact path reported by --check; extra paths are also rejected.",
                ));
            }
        }
        let mut files = vec![("pack.json".into(), pack_bytes(pack)?)];
        if self.native.is_none() {
            for (component, _, optional) in COMPONENTS {
                let name = format!("{component}.jsonl");
                if optional && !self.originals.iter().any(|file| file.file == name) {
                    continue;
                }
                let mut output = LimitedBytes::new(MAX_PACK_BYTES);
                for row in self.rows.iter().filter(|row| row.component == component) {
                    serde_json::to_writer(&mut output, &row.value).map_err(|_| {
                        Diagnostic::error("PACK_SIZE", "Normalized JSONL exceeds 256 MiB.")
                    })?;
                    output.write_all(b"\n").map_err(|_| {
                        Diagnostic::error("PACK_SIZE", "Normalized JSONL exceeds 256 MiB.")
                    })?;
                }
                files.push((name, output.bytes));
            }
        }
        #[derive(Serialize)]
        struct Manifest<'a> {
            format_version: u32,
            action: &'static str,
            pack_digest: &'a str,
            original_files: &'a [OriginalFile],
            changes: &'a [Change],
            output_sha256: BTreeMap<&'a str, String>,
        }
        let manifest = Manifest {
            format_version: 1,
            action: if preserve {
                "preserve-unknown-properties"
            } else {
                "repair-unknown-properties"
            },
            pack_digest: &pack.content_digest,
            original_files: &self.originals,
            changes: &self.changes,
            output_sha256: files
                .iter()
                .map(|(name, bytes)| (name.as_str(), sha256_hex(bytes)))
                .collect(),
        };
        let receipt = json_bytes(
            &manifest,
            receipt_limit,
            "IMPORT_RECEIPT_SIZE",
            "Import manifest exceeds its 256 MiB byte budget.",
        )?;
        files.push((
            if preserve {
                "preservation-receipt.json"
            } else {
                "repair-manifest.json"
            }
            .into(),
            receipt,
        ));
        Ok(files)
    }

    pub fn publish_copy(
        &self,
        directory: &Path,
        files: &[(String, Vec<u8>)],
    ) -> Result<(), Diagnostic> {
        super::publish_import_directory(directory, files)
    }
}

fn schema() -> &'static Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        serde_json::from_str(include_str!("../../schemas/pack.json"))
            .expect("bundled pack schema is valid JSON")
    })
}

struct LimitedBytes {
    bytes: Vec<u8>,
    limit: u64,
}
impl LimitedBytes {
    fn new(limit: u64) -> Self {
        Self {
            bytes: vec![],
            limit,
        }
    }
}
impl Write for LimitedBytes {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.bytes.len() as u64 + bytes.len() as u64 > self.limit {
            return Err(std::io::Error::other("byte budget exceeded"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn json_bytes(
    value: &impl Serialize,
    limit: u64,
    code: &str,
    message: &str,
) -> Result<Vec<u8>, Diagnostic> {
    let mut output = LimitedBytes::new(limit);
    serde_json::to_writer_pretty(&mut output, value)
        .and_then(|_| output.write_all(b"\n").map_err(serde_json::Error::io))
        .map_err(|_| Diagnostic::error(code, message))?;
    Ok(output.bytes)
}

pub fn pack_bytes(pack: &Pack) -> Result<Vec<u8>, Diagnostic> {
    json_bytes(
        pack,
        MAX_PACK_BYTES,
        "PACK_SIZE",
        "Pack exceeds the 256 MiB storage budget.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::Cloud;
    use std::fs;

    fn fixture() -> (PathBuf, Input) {
        let root = crate::storage::tests::temp();
        let input = root.join("input");
        fs::create_dir(&input).unwrap();
        for name in ["sources", "fields", "provenance"] {
            fs::copy(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("examples/legacy-observation")
                    .join(format!("{name}.jsonl")),
                input.join(format!("{name}.jsonl")),
            )
            .unwrap();
        }
        let read = Input::legacy(&input);
        (root, read)
    }

    fn pack(input: &Input) -> Pack {
        input
            .pack(
                Some(EnvironmentId {
                    cloud: Cloud::Us1,
                    tenant: "0".repeat(32),
                    view: "search-all".into(),
                }),
                "2026-01-01T00:17:00Z".into(),
                true,
            )
            .unwrap()
    }

    #[test]
    fn aggregate_reader_enforces_the_remaining_shared_budget() {
        let (root, input) = fixture();
        let total: usize = input.originals.iter().map(|file| file.bytes.len()).sum();
        let individual_max = input
            .originals
            .iter()
            .map(|file| file.bytes.len())
            .max()
            .unwrap();
        assert!(individual_max < total - 1);
        let checked = Input::legacy_with_limit(&root.join("input"), (total - 1) as u64);
        assert!(
            checked
                .report
                .issues
                .iter()
                .any(|issue| issue.code == "PACK_SIZE")
        );
        assert!(!root.join("output").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn final_serialized_pack_and_receipt_limits_fail_before_publication() {
        let (root, input) = fixture();
        let pack = pack(&input);
        let bytes = pack_bytes(&pack).unwrap();
        let error = json_bytes(
            &pack,
            bytes.len() as u64 - 1,
            "PACK_SIZE",
            "Pack budget exceeded.",
        )
        .unwrap_err();
        assert_eq!(error.code, "PACK_SIZE");
        let error = input
            .copy_files_with_limit(&pack, false, &[], 100)
            .unwrap_err();
        assert_eq!(error.code, "IMPORT_RECEIPT_SIZE");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn excess_legacy_records_are_rejected_before_allocating_more_rows() {
        let mut input = Input::empty(Path::new("input"));
        input.record_count = 200_000;
        input.add_row("fields", "LegacyField", "fields.jsonl", 200_001, "{}", "");
        assert!(input.rows.is_empty());
        assert_eq!(input.report.error_count, 1);
        assert_eq!(input.report.issues[0].code, "PACK_INTEGRITY");
    }

    #[test]
    fn interrupted_copy_publishes_neither_half_and_cleans_staging() {
        let (root, input) = fixture();
        let destination = root.join("copy");
        let original = fs::read(root.join("input/fields.jsonl")).unwrap();
        let files = input.copy_files(&pack(&input), false, &[]).unwrap();
        crate::storage::inject_snapshot_fault(&destination, "before-rename");
        assert_eq!(
            input.publish_copy(&destination, &files).unwrap_err().code,
            "TEST_INTERRUPTED"
        );
        assert!(!destination.exists());
        assert!(!fs::read_dir(&root).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        }));
        assert_eq!(fs::read(root.join("input/fields.jsonl")).unwrap(), original);
        input.publish_copy(&destination, &files).unwrap();
        assert!(destination.join("pack.json").exists());
        assert!(destination.join("repair-manifest.json").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unconfirmed_directory_sync_keeps_a_complete_visible_unit() {
        let (root, input) = fixture();
        let destination = root.join("copy");
        let files = input.copy_files(&pack(&input), false, &[]).unwrap();
        crate::storage::inject_snapshot_fault(&destination, "directory-sync");
        assert_eq!(
            input.publish_copy(&destination, &files).unwrap_err().code,
            "PACK_DURABILITY"
        );
        for (name, expected) in files {
            assert_eq!(fs::read(destination.join(name)).unwrap(), expected);
        }
        fs::remove_dir_all(root).unwrap();
    }
}
