//! Bundled, pinned language knowledge. Packs cannot extend executable semantics.
use crate::{
    contracts::Diagnostic,
    language::ast::{Call, Filter, Pipeline, Step, Value},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::OnceLock,
};

pub const REFERENCE_COVERAGE: &str = "version 1.271 on 2026-12-25";
const REFERENCE_GAP: &str = "is not in this release's reference";

pub(crate) enum VersionChange {
    ArgumentIntroduced(&'static str),
    EnforcedRange { argument: &'static str },
}

/// Arguments whose version matters. The bundled function scope holds the version of each function.
pub(crate) const VERSIONED_FORMS: &[(&str, &str, VersionChange)] = &[
    (
        "persistedAggregationTable",
        "1.271",
        VersionChange::ArgumentIntroduced("include"),
    ),
    (
        "readPersistedAggregation",
        "1.271",
        VersionChange::ArgumentIntroduced("include"),
    ),
    (
        "top",
        "1.269",
        VersionChange::EnforcedRange { argument: "error" },
    ),
];

pub(crate) fn unknown_function(name: &str, advice: &str, allow_spelling_guess: bool) -> String {
    let mut message = format!(
        "Function '{name}' {REFERENCE_GAP} (read through {REFERENCE_COVERAGE}). Check the spelling, or your platform may be newer. List known names with cqlmatic catalog --functions --limit 250."
    );
    if !advice.is_empty() {
        message.push_str(advice);
    } else if name.eq_ignore_ascii_case("lookup") {
        message.push_str(" See match() for a supported lookup form.");
    } else if allow_spelling_guess
        && let Some(nearby) =
            crate::app::closest_reference_name(name, FUNCTIONS.iter().map(|f| f.name), 6)
        && !nearby.starts_with("array:")
    {
        message.push_str(&format!(" Did you mean '{nearby}()'?"));
    }
    message
}

pub fn legacy_function(name: &str) -> Option<(&'static str, &'static str)> {
    [
        ("rdns", "reverseDns"),
        ("pow", "math:pow"),
        ("mod", "math:mod"),
        ("shannon_entropy", "shannonEntropy"),
        ("to_radix_10", "parseInt"),
    ]
    .into_iter()
    .find(|(alias, _)| alias.eq_ignore_ascii_case(name))
}

pub(crate) fn argument_spelling(function: &Function, name: &str) -> Option<&'static str> {
    crate::app::closest_reference_name(name, function.arguments.iter().map(|(key, _)| *key), 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgumentScope {
    Value,
    Independent,
    FilterQuery,
    Inline,
    Continuing,
    Aggregate,
    ElementAggregate,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgumentRole {
    InputField,
    ForeignField,
    Expression,
    Output,
    Renames,
    Removal,
    Value,
}

pub struct ResolvedCall<'a> {
    pub function: &'static Function,
    pub arguments: BTreeMap<String, &'a Value>,
    pub ordered: Vec<(String, &'a Value)>,
    pub queries: Vec<&'a Value>,
    pub diagnostics: Vec<Diagnostic>,
}

impl ResolvedCall<'_> {
    pub fn resource_names(&self) -> BTreeSet<String> {
        self.ordered
            .iter()
            .filter(|(name, _)| name == "file")
            .flat_map(|(_, value)| fields(value))
            .collect()
    }
}

/// One mapping for validation and grounding; values remain borrowed from the parsed call.
pub fn resolve(call: &Call) -> Option<ResolvedCall<'_>> {
    let function = function(&call.name)?;
    let mut resolved = ResolvedCall {
        function,
        arguments: BTreeMap::new(),
        ordered: vec![],
        queries: vec![],
        diagnostics: vec![],
    };
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum QueryForm {
        None,
        Unnamed,
        Named,
        Array,
    }
    let mut position = 0;
    let mut corrections = BTreeSet::new();
    let mut query_form = QueryForm::None;
    for arg in &call.args {
        if function.name == "correlate" {
            let is_labeled_query = matches!(arg.value, Value::Query { label: Some(_), .. });
            let query_array = match &arg.value {
                Value::Array(xs)
                    if !xs.is_empty()
                        && xs
                            .iter()
                            .all(|v| matches!(v, Value::Query { label: Some(_), .. })) =>
                {
                    Some(xs.as_slice())
                }
                _ => None,
            };
            if arg.name.is_none() && is_labeled_query {
                if matches!(query_form, QueryForm::Named | QueryForm::Array) {
                    resolved.diagnostics.push(Diagnostic::error(
                        "CQL_DUPLICATE_ARGUMENT",
                        "Cannot mix named query= or a query list with unnamed query arguments; pass unnamed queries or query=[...].",
                    ));
                }
                if query_form == QueryForm::None {
                    query_form = QueryForm::Unnamed;
                }
                resolved.queries.push(&arg.value);
                continue;
            }
            if arg.name.is_none()
                && let Some(xs) = query_array
            {
                if query_form != QueryForm::None {
                    resolved.diagnostics.push(Diagnostic::error(
                        "CQL_DUPLICATE_ARGUMENT",
                        "Duplicate query list; pass unnamed queries or a single query=[...] list.",
                    ));
                }
                query_form = QueryForm::Array;
                resolved.queries.extend(xs.iter());
                continue;
            }
            if arg.name.as_deref() == Some("query") && (is_labeled_query || query_array.is_some()) {
                if query_form == QueryForm::Named {
                    resolved.diagnostics.push(Diagnostic::error(
                        "CQL_DUPLICATE_ARGUMENT",
                        "Duplicate named query parameter; use unnamed queries or query=[...].",
                    ));
                } else if query_form != QueryForm::None {
                    resolved.diagnostics.push(Diagnostic::error(
                        "CQL_DUPLICATE_ARGUMENT",
                        "Cannot mix named query= with unnamed query arguments; pass unnamed queries or query=[...].",
                    ));
                }
                query_form = QueryForm::Named;
                if let Some(xs) = query_array {
                    resolved.queries.extend(xs.iter());
                } else {
                    resolved.queries.push(&arg.value);
                }
                continue;
            }
        }
        let name = if let Some(name) = &arg.name {
            name.as_str()
        } else if let Some(name) = function.positional.get(position) {
            position += 1;
            name
        } else {
            resolved.diagnostics.push(Diagnostic::error(
                "CQL_ARGUMENT_COUNT",
                "Too many positional arguments for this function.",
            ));
            continue;
        };
        let name = function.canonical_argument(name);
        if resolved.arguments.contains_key(name) {
            resolved.diagnostics.push(Diagnostic::error(
                "CQL_DUPLICATE_ARGUMENT",
                format!("Duplicate argument '{name}'."),
            ));
            continue;
        }
        resolved.arguments.insert(name.into(), &arg.value);
        resolved.ordered.push((name.into(), &arg.value));
        if function.name != "eval" && !function.arguments.iter().any(|(key, _)| *key == name) {
            let names: Vec<_> = function.arguments.iter().map(|(key, _)| *key).collect();
            let mut message = format!(
                "Unknown '{}' argument '{name}'. This argument {REFERENCE_GAP} (read through {REFERENCE_COVERAGE}). Check the spelling, or your platform may be newer.",
                function.name
            );
            if names.is_empty() {
                message.push_str(" This function has no known named arguments.");
            } else {
                message.push_str(&format!(" Known arguments: {}.", names.join(", ")));
            }
            if let Some(nearby) = argument_spelling(function, name) {
                message.push_str(&format!(" Did you mean '{nearby}'?"));
                corrections.insert(nearby);
            }
            resolved
                .diagnostics
                .push(Diagnostic::error("CQL_ARGUMENT_UNKNOWN", message));
        }
    }
    for required in function.required {
        if !resolved.arguments.contains_key(*required)
            && !corrections.contains(required)
            && !(function.name == "correlate"
                && *required == "query"
                && !resolved.queries.is_empty())
        {
            resolved.diagnostics.push(Diagnostic::error(
                "CQL_ARGUMENT_REQUIRED",
                format!("'{}' requires argument '{required}'.", function.name),
            ));
        }
    }
    Some(resolved)
}

pub fn query_all_fields(value: &Value) -> bool {
    matches!(value, Value::Word(s) if s == "*")
        || matches!(value, Value::Array(xs) if xs.len() == 1 && matches!(&xs[0], Value::Word(s) if s == "*"))
}

pub fn correlation_links(pipeline: &Pipeline) -> Vec<(&str, &str, bool)> {
    fn visit<'a>(pipeline: &'a Pipeline, nested: bool, out: &mut Vec<(&'a str, &'a str, bool)>) {
        for step in &pipeline.steps {
            match step {
                Step::Link { field, target } => out.push((field, target, nested)),
                Step::Case(branches) => {
                    for branch in branches {
                        visit(branch, true, out);
                    }
                }
                Step::Match { arms, .. } => {
                    for (_, branch) in arms {
                        visit(branch, true, out);
                    }
                }
                _ => {}
            }
        }
    }
    let mut links = Vec::new();
    visit(pipeline, false, &mut links);
    links
}

pub const CORRELATE_BUILTINS: [&str; 4] =
    ["@id", "@timestamp", "@ingesttimestamp", "@timestamp.nanos"];

/// Exact exports; None retains an explicitly unknown all-fields projection.
pub fn correlation_outputs(
    args: &BTreeMap<String, &Value>,
    queries: &[(&Value, bool)],
    columns: &BTreeMap<String, Option<BTreeSet<String>>>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut outputs = BTreeSet::new();
    let mut unknown = BTreeSet::new();
    for (value, aggregation) in queries {
        let Value::Query {
            label: Some(name),
            pipeline,
            attributes,
        } = value
        else {
            continue;
        };
        let mut fields = BTreeSet::new();
        let known = columns.get(name).and_then(|c| c.as_ref());
        let include = attributes
            .iter()
            .find(|a| a.name.as_deref() == Some("include"));
        if *aggregation || include.is_some_and(|a| query_all_fields(&a.value)) {
            if let Some(known) = known {
                fields.extend(known.iter().cloned());
            } else {
                unknown.insert(format!("{name}."));
            }
        } else if let Some(include) = include {
            for field in self::fields(&include.value) {
                if known.is_none_or(|cols| cols.contains(&field)) {
                    fields.insert(field);
                }
            }
        }
        if !*aggregation {
            for builtin in CORRELATE_BUILTINS {
                if known.is_none_or(|cols| cols.contains(builtin)) {
                    fields.insert(builtin.to_owned());
                }
            }
        }
        if !*aggregation
            && args
                .get("includeConstraintValues")
                .and_then(|v| v.boolean())
                != Some(false)
        {
            if let Some(globals) = args.get("globalConstraints") {
                fields.extend(self::fields(globals));
            }
            for (source, target, _) in correlation_links(pipeline) {
                fields.insert(source.into());
                if let Some((other, key)) = target.split_once('.') {
                    outputs.insert(format!("{other}.{key}"));
                }
            }
        } else if *aggregation
            && args
                .get("includeConstraintValues")
                .and_then(|v| v.boolean())
                != Some(false)
        {
            for (_, target, _) in correlation_links(pipeline) {
                if let Some((other, key)) = target.split_once('.') {
                    outputs.insert(format!("{other}.{key}"));
                }
            }
        }
        outputs.extend(fields.into_iter().map(|f| format!("{name}.{f}")));
    }
    (outputs, unknown)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Record {
    pub id: String,
    pub title: String,
    pub topic: String,
    pub body: String,
    pub sources: Vec<String>,
    pub reference: String,
    pub source_path: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ParameterRule {
    pub name: String,
    pub choices: Vec<String>,
    pub minimum: Option<f64>,
    pub maximum: Option<f64>,
    pub default: Option<String>,
    /// Parameter-name omission annotated in the bundled reference parameter facts.
    pub omittable_name: bool,
}

#[derive(Debug, Deserialize)]
struct ParameterFunction {
    name: String,
    parameters: Vec<ParameterRule>,
}

/// Bounds that the bundled parameter facts leave out or give for another setting.
const PARAMETER_BOUNDS: &[(&str, &str, Option<f64>, Option<f64>)] = &[
    ("bucket", "buckets", Some(1.0), Some(1500.0)),
    ("bucket", "limit", Some(1.0), None),
    ("formatDuration", "precision", Some(0.0), Some(7.0)),
    ("geohash", "precision", Some(1.0), Some(12.0)),
    ("json:prettyPrint", "step", Some(2.0), None),
    ("match", "nrows", Some(1.0), None),
    ("neighbor", "distance", Some(1.0), None),
    ("percentile", "percentiles", Some(0.0), Some(100.0)),
    ("regex", "limit", Some(0.0), Some(500.0)),
    ("reverseDns", "limit", Some(1.0), Some(20_000.0)),
    ("sample", "percentage", Some(0.01), None),
    ("selfJoin", "limit", None, Some(1_000_000.0)),
    ("subnet", "bits", Some(0.0), Some(32.0)),
    ("timeChart", "limit", Some(1.0), None),
    ("top", "limit", None, Some(24_576.0)),
    ("window", "buckets", Some(1.0), Some(1500.0)),
    ("worldMap", "precision", Some(1.0), Some(12.0)),
    ("xml:prettyPrint", "step", Some(0.0), Some(20.0)),
    ("xml:prettyPrint", "width", Some(1.0), None),
];

pub fn parameter_rules(name: &str) -> &'static [ParameterRule] {
    #[derive(Deserialize)]
    struct Rules {
        functions: Vec<ParameterFunction>,
    }
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES
        .get_or_init(|| {
            let mut rules: Rules =
                serde_json::from_str(include_str!("../data/function-parameters.json"))
                    .expect("bundled parameter facts are verified");
            for function in &mut rules.functions {
                for parameter in &mut function.parameters {
                    if parameter.name == "timestampfield" {
                        parameter.name = "timestampField".into();
                    }
                    for (_, _, minimum, maximum) in PARAMETER_BOUNDS.iter().filter(|row| {
                        (row.0, row.1) == (function.name.as_str(), parameter.name.as_str())
                    }) {
                        parameter.minimum = minimum.or(parameter.minimum);
                        parameter.maximum = maximum.or(parameter.maximum);
                    }
                }
            }
            let current = rules.functions.iter().find(|f| f.name == "reverseDns");
            let mut parameters = current.map_or_else(Vec::new, |f| f.parameters.clone());
            for parameter in &mut parameters {
                match parameter.name.as_str() {
                    "as" => parameter.default = Some("hostname".into()),
                    "limit" => parameter.default = Some("5000".into()),
                    _ => {}
                }
            }
            rules.functions.push(ParameterFunction {
                name: RDNS.name.into(),
                parameters,
            });
            rules
        })
        .functions
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.parameters.as_slice())
        .unwrap_or(&[])
}

pub fn function_scope() -> &'static serde_json::Value {
    static SCOPE: OnceLock<serde_json::Value> = OnceLock::new();
    SCOPE.get_or_init(|| {
        serde_json::from_str(include_str!("../data/function-scope.json"))
            .expect("bundled function scope is verified")
    })
}

pub fn scope_entry(name: &str) -> Option<&'static serde_json::Value> {
    let name = legacy_function(name).map_or(name, |(_, current)| current);
    function_scope()["functions"]
        .as_array()?
        .iter()
        .find(|entry| entry["canonical_name"] == name)
}

pub fn records() -> &'static [Record] {
    static RECORDS: OnceLock<Vec<Record>> = OnceLock::new();
    RECORDS.get_or_init(|| {
        let mut records: Vec<Record> = serde_json::from_str(include_str!("../data/knowledge.json"))
            .expect("bundled knowledge is checked at build verification");
        records.push(Record {
            id: "cql:workflow:analyst".into(),
            title: "Analyst workflow: interpret, construct, execute and inspect".into(),
            topic: "workflow".into(),
            body: include_str!("../docs/ANALYST-WORKFLOW.md").into(),
            sources: vec!["docs/ANALYST-WORKFLOW.md".into()],
            reference: "docs/ANALYST-WORKFLOW.md".into(),
            source_path: "cqlmatic/profile/core-v3".into(),
        });
        records
    })
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Effect {
    Filter,
    Transform,
    Aggregate,
    Source,
    Definition,
    Correlation,
}

#[derive(Debug, Clone, Serialize)]
pub struct Function {
    pub name: &'static str,
    pub positional: &'static [&'static str],
    pub required: &'static [&'static str],
    /// Argument type codes: f field, s string, b bool, n number, i integer,
    /// F field(s), A field array, S string(s), d duration, p predicate,
    /// l integer/max, a unqualified array, s[] string array, q unlabeled query,
    /// q[] filter query array, e expression, g aggregate(s), r regex,
    /// y array name, u non-aggregate inline pipeline/function, Q named query,
    /// Q[] named aggregation queries with qualified attributes.
    pub arguments: &'static [(&'static str, &'static str)],
    pub effect: Effect,
    pub reference_id: &'static str,
    pub placement: &'static str,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Requirement {
    pub when_arguments_present: &'static [&'static str],
    pub note: &'static str,
}

impl Requirement {
    pub fn applies(&self, args: &BTreeMap<String, &Value>) -> bool {
        self.when_arguments_present.is_empty()
            || self
                .when_arguments_present
                .iter()
                .any(|name| args.contains_key(*name))
    }
}

impl Function {
    pub fn requirements(&self) -> &'static [Requirement] {
        match self.name {
            "array:intersection" | "array:reduceColumn" | "array:reduceRow" | "array:union" => {
                &[Requirement {
                    when_arguments_present: &[],
                    note: "The ArrayFunctions feature flag must be enabled on the target.",
                }]
            }
            "beta:repeating" => &[Requirement {
                when_arguments_present: &[],
                note: "The RepeatingQueries feature must be enabled; the function has no effect in a historical query.",
            }],
            "readPersistedAggregation" => &[
                Requirement {
                    when_arguments_present: &[],
                    note: "The target must support readPersistedAggregation (documented from version 1.252) and have the named persisted aggregation.",
                },
                Requirement {
                    when_arguments_present: &["span", "timezone"],
                    note: "The span/timezone rollup form requires version 1.263 or newer and a rollup-enabled persisted aggregation.",
                },
            ],
            "persistedAggregationTable" => &[
                Requirement {
                    when_arguments_present: &[],
                    note: "The named view must hold a persisted aggregation with this tag.",
                },
                Requirement {
                    when_arguments_present: &["span", "timezone"],
                    note: "The span/timezone rollup form requires a rollup-enabled persisted aggregation.",
                },
            ],
            "remoteTable" => &[Requirement {
                when_arguments_present: &[],
                note: "The target must be Falcon NG-SIEM with an existing federated connection for the named remote source.",
            }],
            "explain:asTable" => &[Requirement {
                when_arguments_present: &[],
                note: "This experimental function is for ad hoc profiling only, not scheduled searches or triggers.",
            }],
            "matchAsArray" => &[Requirement {
                when_arguments_present: &[],
                note: "The named lookup file or ad hoc table must exist and be accessible on the target.",
            }],
            "reverseDns" | "rdns" => &[Requirement {
                when_arguments_present: &[],
                note: "External DNS resolution must be available to the target; hostname enrichment can fail at runtime.",
            }],
            _ => &[],
        }
    }
    pub fn argument_role(&self, name: &str) -> ArgumentRole {
        if matches!(self.name, "parseCsv" | "parseFixedWidth") && name == "columns"
            || self.name == "bitfield:extractFlags" && name == "output"
            || self.name == "transpose" && matches!(name, "column" | "pivot")
        {
            return ArgumentRole::Output;
        }
        if self.name == "array:drop" && name == "array" {
            return ArgumentRole::Removal;
        }
        if self.name == "eval" {
            return ArgumentRole::Expression;
        }
        if self.name == "parseJson" && matches!(name, "include" | "exclude") {
            return ArgumentRole::Value;
        }
        if self.name == "rename" && name == "field" {
            return ArgumentRole::Renames;
        }
        if self.name == "drop" && name == "fields" {
            return ArgumentRole::Removal;
        }
        if matches!(name, "as" | "asArray" | "var" | "timezoneAs") {
            return ArgumentRole::Output;
        }
        if matches!(
            (self.name, name),
            ("join", "key" | "include")
                | ("defineTable", "include")
                | ("remoteTable", "include")
                | ("match", "column" | "include")
                | ("matchAsArray", "column" | "include")
                | ("readFile", "include")
                | (
                    "readPersistedAggregation" | "persistedAggregationTable",
                    "include"
                )
                | ("cidr", "column")
        ) {
            return ArgumentRole::ForeignField;
        }
        match self.argument_kind(name) {
            Some("f" | "F" | "A" | "y" | "z") => ArgumentRole::InputField,
            Some("e" | "p" | "e[]") => ArgumentRole::Expression,
            _ if self.name == "eval" => ArgumentRole::Expression,
            _ => ArgumentRole::Value,
        }
    }
    pub(crate) fn canonical_argument<'a>(&self, name: &'a str) -> &'a str {
        match (self.name, name) {
            ("replace", "replacement") => "with",
            ("kvParse", "prefix") => "as",
            ("cidr" | "match" | "matchAsArray" | "readFile", "table") => "file",
            ("join", "repo") => "view",
            _ => name,
        }
    }

    pub fn argument_kind(&self, name: &str) -> Option<&'static str> {
        self.arguments
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, kind)| *kind)
    }
    pub(crate) fn unnamed_list(&self) -> Option<(&'static str, &'static str)> {
        let [name] = self.positional else { return None };
        let kind = self.argument_kind(name)?;
        // appendAggregation takes one aggregate, and the self-joins need brackets for several keys.
        if matches!(
            self.name,
            "appendAggregation" | "selfJoin" | "selfJoinFilter"
        ) {
            return None;
        }
        matches!(kind, "F" | "A" | "S" | "s[]" | "e[]" | "g").then_some((name, kind))
    }
    fn supports_output_assignment(&self) -> bool {
        self.argument_kind("as").is_some() && self.name != "array:reduceColumn"
    }

    pub fn argument_scope(&self, name: &str) -> ArgumentScope {
        if matches!(
            self.name,
            "array:reduceAll" | "array:reduceColumn" | "array:reduceRow"
        ) && name == "function"
        {
            return ArgumentScope::ElementAggregate;
        }
        if matches!(
            (self.name, name),
            ("series", "startmatch" | "endmatch") | ("selfJoinFilter", "where")
        ) {
            return ArgumentScope::Continuing;
        }
        match self.argument_kind(name) {
            Some("q" | "Q" | "Q[]" | "R") => ArgumentScope::Independent,
            Some("q[]") => ArgumentScope::FilterQuery,
            Some("u") => ArgumentScope::Inline,
            Some("g") => ArgumentScope::Aggregate,
            _ => ArgumentScope::Value,
        }
    }
    pub fn resolved_effect(&self, args: &BTreeMap<String, &Value>) -> Effect {
        if self.name == "matchAsArray" {
            return if args.get("strict").and_then(|v| v.boolean()) == Some(false) {
                Effect::Transform
            } else {
                Effect::Filter
            };
        }
        if self.name == "ioc:lookup" {
            return if args.get("strict").and_then(|v| v.boolean()) == Some(true) {
                Effect::Filter
            } else {
                Effect::Transform
            };
        }
        if self.name == "join"
            && (args.contains_key("include")
                || args.get("mode").and_then(|v| v.text()) == Some("left"))
        {
            return Effect::Transform;
        }
        if matches!(self.name, "regex" | "match")
            && args.get("strict").and_then(|v| v.boolean()) == Some(false)
        {
            Effect::Transform
        } else {
            self.effect
        }
    }
    pub(crate) fn array_path_argument(&self, name: &str) -> bool {
        matches!(self.argument_kind(name), Some("y" | "z"))
            || name == "array" && matches!(self.name, "array:contains" | "array:length")
            || name == "asArray"
                && matches!(
                    self.name,
                    "array:sort"
                        | "array:dedup"
                        | "array:rename"
                        | "matchAsArray"
                        | "bitfield:extractFlagsAsArray"
                )
    }
    pub fn scalar_computation(&self) -> bool {
        self.effect == Effect::Filter && !matches!(self.name, "join" | "selfJoinFilter")
            || self.tracked_scalar_computation()
    }
    pub(crate) fn tracked_scalar_computation(&self) -> bool {
        self.name.starts_with("math:") && self.effect != Effect::Filter
            || matches!(
                self.name,
                "in" | "wildcard" | "regex" | "cidr" | "array:contains" | "objectArray:exists"
            )
            || matches!(
                self.name,
                "lower"
                    | "upper"
                    | "length"
                    | "concat"
                    | "replace"
                    | "format"
                    | "round"
                    | "if"
                    | "array:length"
                    | "base64Decode"
                    | "urlDecode"
                    | "shannonEntropy"
                    | "splitString"
                    | "coalesce"
                    | "getField"
                    | "formatTime"
                    | "base64Encode"
                    | "communityId"
                    | "concatArray"
                    | "crypto:md5"
                    | "crypto:sha1"
                    | "crypto:sha256"
                    | "duration"
                    | "end"
                    | "eventFieldCount"
                    | "formatDuration"
                    | "geography:distance"
                    | "geohash"
                    | "hash"
                    | "json:prettyPrint"
                    | "now"
                    | "parseHexString"
                    | "parseInt"
                    | "start"
                    | "stripAnsiCodes"
                    | "subnet"
                    | "tokenHash"
                    | "unit:convert"
                    | "urlEncode"
                    | "writeJson"
                    | "xml:prettyPrint"
                    | "text:editDistance"
                    | "text:length"
                    | "text:positionOf"
                    | "text:substring"
                    | "text:trim"
                    | "time:dayOfMonth"
                    | "time:dayOfWeek"
                    | "time:dayOfWeekName"
                    | "time:dayOfYear"
                    | "time:hour"
                    | "time:millisecond"
                    | "time:minute"
                    | "time:month"
                    | "time:monthName"
                    | "time:second"
                    | "time:weekOfYear"
                    | "time:year"
            )
    }

    pub fn field_pattern_argument(&self, name: &str) -> bool {
        matches!(
            (self.name, name),
            ("select" | "table" | "selectLast", "fields")
                | ("selectFromMax" | "selectFromMin", "include")
        )
    }
    pub(crate) fn literal_star_fields<'a>(
        &self,
        name: &str,
        fields: &BTreeMap<String, &'a Value>,
        args: &BTreeMap<String, &Value>,
    ) -> Vec<&'a str> {
        let Some(value) = fields.get(name) else {
            return Vec::new();
        };
        let is_star = |field: &&str| self.literal_field_star(name, args, field);
        match self.argument_kind(name) {
            Some("f" | "F" | "A") => value
                .items()
                .iter()
                .filter_map(static_field_name)
                .filter(is_star)
                .collect(),
            Some("P") => rename_bindings(fields)
                .into_iter()
                .map(|(old, _)| old)
                .filter(is_star)
                .collect(),
            _ => Vec::new(),
        }
    }
    fn literal_field_star(&self, name: &str, args: &BTreeMap<String, &Value>, field: &str) -> bool {
        if !field.contains('*') {
            return false;
        }
        if matches!(
            (self.name, name),
            ("defineTable" | "remoteTable", "include") | ("lowercase", "field")
        ) && args
            .get(name)
            .is_some_and(|value| matches!(value.items(), [column] if all_columns(column)))
        {
            return false;
        }
        match self.argument_role(name) {
            ArgumentRole::Removal => Drops::new(args).glob == Some(false),
            ArgumentRole::InputField if self.name == "writeJson" && name == "field" => {
                field.split("[*]").any(|part| part.contains('*'))
            }
            ArgumentRole::InputField | ArgumentRole::ForeignField | ArgumentRole::Renames => true,
            ArgumentRole::Output | ArgumentRole::Value | ArgumentRole::Expression => false,
        }
    }
    pub(crate) fn needs_event_time(&self) -> bool {
        matches!(
            self.name,
            "bucket" | "timeChart" | "tail" | "slidingTimeWindow"
        )
    }

    pub fn default_read_fields(&self, args: &BTreeMap<String, &Value>) -> &'static [&'static str] {
        if self.name == "geohash" {
            return match (args.contains_key("lat"), args.contains_key("lon")) {
                (false, false) => &["ip.lat", "ip.lon"],
                (false, true) => &["ip.lat"],
                (true, false) => &["ip.lon"],
                (true, true) => &[],
            };
        }
        // The columns that `percentile`, `avg` and `stdDev` write under their default names.
        if self.name == "math:iqrOutliers" {
            return match (
                args.contains_key("lowerQuartile"),
                args.contains_key("upperQuartile"),
            ) {
                (false, false) => &["_25", "_75"],
                (false, true) => &["_25"],
                (true, false) => &["_75"],
                (true, true) => &[],
            };
        }
        if self.name == "math:stdDevOutliers" {
            return match (
                args.contains_key("average"),
                args.contains_key("standardDeviation"),
            ) {
                (false, false) => &["_avg", "_stddev"],
                (false, true) => &["_avg"],
                (true, false) => &["_stddev"],
                (true, true) => &[],
            };
        }
        if self.name == "wildcard"
            && args
                .get("field")
                .is_none_or(|v| matches!(v,Value::Array(xs) if xs.is_empty()))
        {
            return &["<original-event-fields>"];
        }
        if self.needs_event_time()
            && (self.name != "slidingTimeWindow" || !args.contains_key("timestampField"))
        {
            return &["@timestamp"];
        }
        if self.name == "parseTimestamp"
            && !["timezone", "timezoneField"]
                .iter()
                .any(|name| args.contains_key(*name))
            && args.get("format").is_some_and(|format| {
                matches!(format, Value::Word(text) | Value::String(text)
                    if !crate::language::validate::reads_time_zone(text))
            })
        {
            return &["@timezone"];
        }
        if args.contains_key("field") {
            return &[];
        }
        if self.name.starts_with("time:") {
            return &["@timestamp"];
        }
        match self.name {
            "regex" | "replace" | "parseJson" | "kvParse" | "splitString" | "parseCsv"
            | "parseFixedWidth" | "parseCEF" | "parseLEEF" | "parseXml" | "json:prettyPrint"
            | "xml:prettyPrint" | "stripAnsiCodes" | "hashMatch" | "writeJson"
            | "findTimestamp" => &["@rawstring"],
            "parseUrl" => &["url"],
            "sort" => &["_count"],
            "sample" => &["@timestamp"],
            "formatTime" => &["@timestamp"],
            "asn" | "ipLocation" => &["ip"],
            "split" => &["_events[]"],
            _ => &[],
        }
    }
    /// Prefix for functions whose component names are fixed by the function.
    pub(crate) fn fixed_output_prefix<'a>(
        &self,
        args: &BTreeMap<String, &'a Value>,
    ) -> Option<&'a str> {
        let (argument, default) = match self.name {
            "parseUri" => ("prefix", "url"),
            "parseUrl" => ("as", "url"),
            "asn" | "ipLocation" => ("as", "ip"),
            _ => return None,
        };
        args.get(argument)
            .or_else(|| args.get("field"))
            .map_or(Some(default), |value| static_field_name(value))
    }
    pub fn named_outputs(
        &self,
        args: &BTreeMap<String, &Value>,
    ) -> Option<(Vec<String>, Vec<String>)> {
        if matches!(self.name, "parseCsv" | "parseFixedWidth") {
            return Some((
                args.get("columns")
                    .map(|v| fields(v).into_iter().collect())
                    .unwrap_or_default(),
                vec![],
            ));
        }
        if self.name == "bitfield:extractFlags" {
            let outputs = args
                .get("output")
                .and_then(|value| {
                    if let Value::Array(pairs) = value {
                        Some(pairs)
                    } else {
                        None
                    }
                })
                .into_iter()
                .flatten()
                .filter_map(|pair| {
                    if let Value::Array(pair) = pair {
                        pair.get(1).and_then(|v| v.text()).map(str::to_owned)
                    } else {
                        None
                    }
                })
                .collect();
            return Some((outputs, vec![]));
        }
        if matches!(
            self.name,
            "array:append" | "array:dedup" | "array:sort" | "array:rename"
        ) {
            let array = args
                .get("asArray")
                .or_else(|| args.get("array"))
                .and_then(|v| v.text())?;
            return Some((vec![], vec![format!("{}[]", array.trim_end_matches("[]"))]));
        }
        if self.name == "bitfield:extractFlagsAsArray" {
            return Some((
                vec![],
                vec![
                    args.get("asArray")
                        .and_then(|v| v.text())
                        .unwrap_or("_flags[]")
                        .into(),
                ],
            ));
        }
        if self.name == "matchAsArray" {
            let array = match args.get("asArray") {
                Some(value) => value.text()?,
                None => "_row[]",
            };
            return Some((vec![], vec![format!("{}[]", array.trim_end_matches("[]"))]));
        }
        if matches!(self.name, "parseUri" | "parseUrl") {
            let prefix = self.fixed_output_prefix(args)?;
            let fields = [
                "scheme", "username", "password", "host", "port", "path", "query", "fragment",
            ];
            return Some((
                fields
                    .into_iter()
                    .map(|name| format!("{prefix}.{name}"))
                    .collect(),
                vec![],
            ));
        }
        if matches!(self.name, "parseTimestamp" | "findTimestamp") {
            let time = args
                .get("as")
                .and_then(|v| v.text())
                .unwrap_or("@timestamp");
            let mut fields: Vec<String> = vec![
                time.into(),
                format!("{time}.nanos"),
                args.get("timezoneAs")
                    .and_then(|v| v.text())
                    .unwrap_or("@timezone")
                    .into(),
            ];
            let mut members = vec![];
            if args.get("addErrors").and_then(|v| v.boolean()) != Some(false) {
                let (errors, texts) = error_outputs();
                fields.extend(errors);
                members = texts;
            }
            return Some((fields, members));
        }
        if matches!(self.name, "parseJson" | "parseXml") {
            return Some(error_outputs());
        }
        if self.name == "array:reduceRow" {
            let prefix = args.get("as").and_then(|v| v.text())?;
            let (outputs, _) = aggregate_value_outputs(args.get("function")?)?;
            return Some((
                outputs
                    .into_iter()
                    .map(|field| format!("{prefix}.{field}"))
                    .collect(),
                vec![],
            ));
        }
        if self.name == "text:editDistanceAsArray" {
            let prefix = args
                .get("asArray")
                .and_then(|v| v.text())
                .unwrap_or("_distance[]");
            let prefix = prefix.strip_suffix("[]").unwrap_or(prefix);
            return Some((
                vec![],
                ["distance", "reference"]
                    .iter()
                    .map(|member| format!("{prefix}[].{member}"))
                    .collect(),
            ));
        }
        if self.name == "neighbor" {
            let prefix = args
                .get("prefix")
                .and_then(|v| v.text())
                .unwrap_or("_neighbor");
            return Some((
                args.get("include")
                    .into_iter()
                    .flat_map(|v| fields(v))
                    .map(|field| {
                        if prefix.is_empty() {
                            field
                        } else {
                            format!("{prefix}.{field}")
                        }
                    })
                    .collect(),
                vec![],
            ));
        }
        let (prefix, suffixes): (&str, &[&str]) = match self.name {
            "asn" | "ipLocation" => (
                self.fixed_output_prefix(args)?,
                if self.name == "asn" {
                    &["asn", "org"]
                } else {
                    &["country", "city", "lon", "lat", "state"]
                },
            ),
            "ioc:lookup" => (
                args.get("prefix").and_then(|v| v.text()).unwrap_or("ioc"),
                &["detected"],
            ),
            _ => return None,
        };
        let members = if self.name == "ioc:lookup" {
            args.get("include")
                .map(|v| fields(v))
                .unwrap_or_else(|| {
                    [
                        "indicator",
                        "labels",
                        "last_updated",
                        "malicious_confidence",
                        "published_date",
                        "type",
                    ]
                    .into_iter()
                    .map(str::to_string)
                    .collect()
                })
                .into_iter()
                .map(|column| format!("{prefix}[].{column}"))
                .collect()
        } else {
            vec![]
        };
        Some((
            suffixes.iter().map(|s| format!("{prefix}.{s}")).collect(),
            members,
        ))
    }
    pub fn default_output(&self, args: &BTreeMap<String, &Value>) -> Option<String> {
        if self.effect != Effect::Filter
            && let Some(name) = self.name.strip_prefix("math:")
        {
            return Some(
                args.get("as")
                    .and_then(|v| v.text())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("_{name}")),
            );
        }
        if self.name == "callFunction" {
            let named = args.get("as").and_then(|v| v.text()).map(str::to_owned);
            return named.or_else(|| match args.get("function")? {
                Value::Parameter(_) => None,
                function => Some(format!("_{}", function.text()?)),
            });
        }
        let output = match self.name {
            "bitfield:extractFlagsAsString" => "_flags",
            "reverseDns" => "_hostname",
            "rdns" => "hostname",
            "hashRewrite" => args.get("field").and_then(|v| v.text())?,
            "base64Encode" => "_base64Encode",
            "beta:param" => args.get("as").and_then(|v| v.text())?,
            "communityId" => "_community_id",
            "concatArray" => "_concatArray",
            "counterAsRate" => "_rate",
            "crypto:md5" => "_md5",
            "crypto:sha1" => "_sha1",
            "crypto:sha256" => "_sha256",
            "duration" => "_duration",
            "end" => "_end",
            "eventFieldCount" => "_eventFieldCount",
            "eventSize" => "_eventSize",
            "formatDuration" => args
                .get("field")
                .and_then(|v| v.text())
                .unwrap_or("@rawstring"),
            "geography:distance" => "_distance",
            "geohash" => "_geohash",
            "hash" => "_hash",
            "json:prettyPrint" => args
                .get("field")
                .and_then(|v| v.text())
                .unwrap_or("@rawstring"),
            "math:abs" => "_abs",
            "math:arccos" => "_arccos",
            "math:arcsin" => "_arcsin",
            "math:arctan" => "_arctan",
            "math:arctan2" => "_arctan2",
            "math:ceil" => "_ceil",
            "math:cos" => "_cos",
            "math:cosh" => "_cosh",
            "math:deg2rad" => "_deg2rad",
            "math:exp" => "_exp",
            "math:expm1" => "_expm1",
            "math:floor" => "_floor",
            "math:log" => "_log",
            "math:log10" => "_log10",
            "math:log1p" => "_log1p",
            "math:log2" => "_log2",
            "math:mod" => "_mod",
            "math:pow" => "_pow",
            "math:rad2deg" => "_rad2deg",
            "math:sin" => "_sin",
            "math:sinh" => "_sinh",
            "math:sqrt" => "_sqrt",
            "math:tan" => "_tan",
            "math:tanh" => "_tanh",
            "now" => "_now",
            "parseHexString" => "_parsehexstring",
            "parseInt" => args
                .get("field")
                .and_then(|v| v.text())
                .unwrap_or("@rawstring"),
            "findTimestamp" | "parseTimestamp" => "@timestamp",
            "percentage" => "_percentage",
            "range" => "_range",
            "start" => "_start",
            "statistics:holtWinters" => "_prediction",
            "stdDev" => "_stddev",
            "stripAnsiCodes" => args
                .get("field")
                .and_then(|v| v.text())
                .unwrap_or("@rawstring"),
            "subnet" => "_subnet",
            "tokenHash" => "_tokenHash",
            "unit:convert" => args
                .get("field")
                .and_then(|v| v.text())
                .unwrap_or("@rawstring"),
            "urlEncode" => "_urlencode",
            "writeJson" => "_json",
            "xml:prettyPrint" => args
                .get("field")
                .and_then(|v| v.text())
                .unwrap_or("@rawstring"),
            "lower" => "_lower",
            "upper" => "_upper",
            "length" | "array:length" | "text:length" => "_length",
            "text:editDistance" => "_distance",
            "text:positionOf" => "_position",
            "text:substring" => "_substring",
            "text:trim" => "_trim",
            "time:dayOfMonth" => "_dayOfMonth",
            "time:dayOfWeek" => "_dayOfWeek",
            "time:dayOfWeekName" => "_dayOfWeekName",
            "time:dayOfYear" => "_dayOfYear",
            "time:hour" => "_hour",
            "time:millisecond" => "_millisecond",
            "time:minute" => "_minute",
            "time:month" => "_month",
            "time:monthName" => "_monthName",
            "time:second" => "_second",
            "time:weekOfYear" => "_weekOfYear",
            "time:year" => "_year",
            "concat" => "_concat",
            "format" => "_format",
            "if" => "_if",
            "base64Decode" => "_base64Decode",
            "urlDecode" => "_urldecode",
            "shannonEntropy" => "_shannonentropy",
            "coalesce" => "_coalesce",
            "getField" => "_getField",
            "splitString" => "_splitstring",
            "replace" => args
                .get("field")
                .and_then(|v| v.text())
                .unwrap_or("@rawstring"),
            "round" => args.get("field").and_then(|v| v.text())?,
            "formatTime" => args.get("as").and_then(|v| v.text())?,
            _ => return None,
        };
        Some(
            args.get("as")
                .and_then(|v| v.text())
                .unwrap_or(output)
                .into(),
        )
    }
}

/// The fields and the array in which a parser reports a text that it cannot read.
fn error_outputs() -> (Vec<String>, Vec<String>) {
    let fields = vec!["@error".into(), "@error_msg".into()];
    (fields, vec!["@error_msg[]".into()])
}

/// Statically named writes, with dynamic output names kept separate from required columns.
pub struct OutputWrites {
    pub fields: BTreeSet<String>,
    pub required: BTreeSet<String>,
    pub dynamic_prefix: Option<String>,
    pub preserves_existing: bool,
}

/// The prefix as it stands in front of a name. One that ends with a dot already gets a second dot, and
/// `CQL_PREFIX_DOT` reports the names read with one, so they count as written here.
fn dotted(prefix: &str) -> String {
    format!("{}.", prefix.strip_suffix('.').unwrap_or(prefix))
}

pub fn output_writes(call: &Call) -> Option<OutputWrites> {
    let resolved = resolve(call)?;
    let spec = resolved.function;
    let args = &resolved.arguments;
    let mut writes = OutputWrites {
        fields: BTreeSet::new(),
        required: BTreeSet::new(),
        dynamic_prefix: None,
        preserves_existing: false,
    };
    if let Some((outputs, members)) = spec.named_outputs(args) {
        writes.fields.extend(outputs);
        writes.fields.extend(members);
    }
    if let Some(output) = spec.default_output(args) {
        if spec.name == "splitString" && !args.contains_key("index") {
            writes.fields.insert(format!("{output}[]"));
        } else if spec.name == "statistics:holtWinters" {
            writes.fields.insert(output);
        } else {
            writes.required.insert(output);
        }
    }
    match spec.name {
        "lowercase" => {
            let rename = args
                .get("include")
                .and_then(|v| v.text())
                .is_some_and(|v| matches!(v, "fields" | "both"));
            if let Some(value) = args.get("field") {
                for field in fields(value) {
                    if field.contains(['*', '?']) {
                        writes.dynamic_prefix = Some(String::new());
                    } else {
                        writes
                            .fields
                            .insert(if rename { field.to_lowercase() } else { field });
                    }
                }
            }
        }
        "setField" => {
            if let Some(Value::String(field)) = args.get("target") {
                writes.required.insert(field.clone());
            } else {
                writes.dynamic_prefix = Some(String::new());
            }
        }
        "hashRewrite" => {
            if args.get("replaceInRawstring").and_then(|v| v.boolean()) != Some(false) {
                writes.fields.insert("@rawstring".into());
            }
        }
        "parseCEF" | "parseLEEF" => {
            writes.dynamic_prefix = Some(String::new());
        }
        "parseXml" => {
            let prefix = args.get("prefix").and_then(|v| v.text()).unwrap_or("");
            writes.dynamic_prefix = Some(match prefix {
                "" => String::new(),
                _ => dotted(prefix),
            });
        }
        "eventInternals" => {
            let prefix = args.get("prefix").and_then(|v| v.text());
            writes.dynamic_prefix = Some(prefix.unwrap_or("@").into());
        }
        "matchAsArray" if spec.named_outputs(args).is_none() => {
            writes.dynamic_prefix = Some(String::new());
        }
        "array:reduceRow" if !args.contains_key("as") => {
            writes.dynamic_prefix = Some(String::new());
        }
        "split" => {
            let prefix = args
                .get("field")
                .and_then(|v| v.text())
                .unwrap_or("_events");
            writes.fields.insert("_index".into());
            writes.dynamic_prefix = Some(
                if args.get("strip").and_then(|v| v.boolean()) == Some(true) {
                    String::new()
                } else {
                    prefix.into()
                },
            );
        }
        "eval" => writes.required.extend(args.keys().cloned()),
        "default" => {
            if let Some(value) = args.get("field") {
                writes.required.extend(fields(value));
            }
        }
        "regex" => {
            if let Some(pattern) = args.get("regex").and_then(|v| v.text())
                && let Ok(info) = crate::language::validate::regex_analysis(pattern)
            {
                writes.fields.extend(info.capture_outputs().cloned());
                if spec.resolved_effect(args) == Effect::Filter {
                    writes.required.extend(info.guaranteed);
                }
            }
        }
        "parseJson" => {
            let prefix = args.get("prefix").and_then(|v| v.text());
            writes.dynamic_prefix = Some(prefix.unwrap_or("").into());
        }
        "kvParse" => {
            let prefix = args.get("as").and_then(|v| v.text());
            writes.dynamic_prefix = Some(prefix.map_or(String::new(), dotted));
            writes.preserves_existing =
                args.get("override").and_then(|v| v.boolean()) != Some(true);
        }
        "array:eval" | "array:filter" | "objectArray:eval" => {
            if !(spec.name == "objectArray:eval"
                && crate::language::validate::object_eval_without_mapping(args))
                && let Some(array) = args.get("asArray").or_else(|| args.get("array"))
            {
                writes.fields.extend(fields(array));
            }
        }
        "createEvents" => {
            writes.required.insert("@rawstring".into());
        }
        _ => {}
    }
    writes.fields.extend(writes.required.iter().cloned());
    Some(writes)
}

pub fn imported_fields(
    name: &str,
    args: &BTreeMap<String, &Value>,
    columns: Option<&BTreeSet<String>>,
) -> Option<BTreeSet<String>> {
    if let Some(include) = args.get("include") {
        return Some(fields(include));
    }
    if name == "join" {
        return Some(BTreeSet::new());
    }
    if name != "match" {
        return None;
    }
    let keys = args
        .get("column")
        .or_else(|| args.get("field"))
        .map(|v| fields(v))
        .unwrap_or_default();
    Some(columns?.difference(&keys).cloned().collect())
}

pub(crate) fn negated_scalar_lookup(value: &Value) -> Option<&Call> {
    if let Value::Unary { op, value } = value
        && op == "!"
        && let Value::Call(call) = value.as_ref()
        && ["match", "ioc:lookup"]
            .iter()
            .any(|name| call.name.eq_ignore_ascii_case(name))
    {
        Some(call)
    } else {
        None
    }
}

/// Possible lookup writes in scalar operands. An open lookup has no known column list.
pub(crate) fn expression_lookup_outputs(step: &Step) -> Option<BTreeSet<String>> {
    fn arguments(call: &Call, outputs: &mut BTreeSet<String>) -> Option<()> {
        if call.args.iter().any(|arg| {
            matches!(
                arg.value,
                Value::Call(_) | Value::Array(_) | Value::Binary { .. } | Value::Unary { .. }
            )
        }) && let Some(resolved) = resolve(call)
        {
            for (name, value) in resolved.ordered {
                if resolved.function.argument_role(&name) == ArgumentRole::Expression {
                    expression(value, outputs)?;
                }
            }
        }
        Some(())
    }

    fn expression(value: &Value, outputs: &mut BTreeSet<String>) -> Option<()> {
        if let Some(call) = negated_scalar_lookup(value) {
            return arguments(call, outputs);
        }
        match value {
            Value::Call(call) => {
                if ["match", "ioc:lookup"]
                    .iter()
                    .any(|name| call.name.eq_ignore_ascii_case(name))
                    && let Some(resolved) = resolve(call)
                    && resolved.function.resolved_effect(&resolved.arguments) == Effect::Filter
                {
                    if resolved.function.name == "match" {
                        let include = resolved.arguments.get("include")?;
                        if all_columns(include) || static_field_list(include).is_none() {
                            return None;
                        }
                        outputs.extend(fields(include));
                    } else if let Some((fields, members)) =
                        resolved.function.named_outputs(&resolved.arguments)
                    {
                        outputs.extend(fields);
                        outputs.extend(members);
                    }
                }
                arguments(call, outputs)?;
            }
            Value::Array(items) => {
                for item in items {
                    expression(item, outputs)?;
                }
            }
            Value::Binary { left, right, .. } => {
                expression(left, outputs)?;
                expression(right, outputs)?;
            }
            Value::Unary { value, .. } => expression(value, outputs)?,
            _ => {}
        }
        Some(())
    }

    fn conditions(filter: &Filter, outputs: &mut BTreeSet<String>) -> Option<()> {
        match filter {
            Filter::Call(call) => arguments(call, outputs)?,
            Filter::Not(inner) => conditions(inner, outputs)?,
            Filter::And(items) | Filter::Or(items) => {
                for item in items {
                    conditions(item, outputs)?;
                }
            }
            _ => {}
        }
        Some(())
    }

    let mut outputs = BTreeSet::new();
    match step {
        Step::Assign { value, .. } => expression(value, &mut outputs)?,
        Step::Call(call) => arguments(call, &mut outputs)?,
        Step::Filter(filter) => conditions(filter, &mut outputs)?,
        _ => {}
    }
    Some(outputs)
}

/// The columns of a table read from a persisted aggregation, or `None` without `include`.
/// The two repository columns stay in the rows whatever `include` lists.
pub fn persisted_table_columns(args: &BTreeMap<String, &Value>) -> Option<BTreeSet<String>> {
    let mut columns = fields(args.get("include")?);
    columns.extend(
        [
            "@persistedAggregation.repository.id",
            "@persistedAggregation.repository.name",
        ]
        .map(String::from),
    );
    Some(columns)
}

pub fn all_columns(value: &Value) -> bool {
    matches!(value, Value::String(s) | Value::Word(s) if s == "*")
}

pub(crate) fn static_field_name(value: &Value) -> Option<&str> {
    match value {
        Value::Word(s) | Value::String(s) => Some(s.as_str()),
        Value::ArrayPath { name, .. } => Some(name),
        _ => None,
    }
}

/// Read a literal field or list without silently dropping unresolved entries.
pub fn static_field_list(value: &Value) -> Option<Vec<&str>> {
    match value {
        Value::Array(items) => items.iter().map(static_field_name).collect(),
        other => Some(vec![static_field_name(other)?]),
    }
}

/// Only expand projections for names the query can read. These are candidates for
/// filtering, never evidence that the input contains a column.
pub(crate) struct ProjectionNames<'a> {
    root: &'a Pipeline,
    names: std::cell::OnceCell<Option<BTreeSet<String>>>,
}

impl<'a> ProjectionNames<'a> {
    pub fn new(root: &'a Pipeline) -> Self {
        Self {
            root,
            names: std::cell::OnceCell::new(),
        }
    }

    pub fn exceeded_budget(&self) -> bool {
        matches!(self.names.get(), Some(None))
    }

    pub fn expanded(&self) -> Option<&BTreeSet<String>> {
        self.names.get()?.as_ref()
    }

    pub fn get(&self) -> Option<&BTreeSet<String>> {
        self.names
            .get_or_init(|| {
                let mut names = BTreeSet::from(["@timestamp".into()]);
                projection_names(self.root, &mut names);
                let masks: Vec<_> = names
                    .extract_if(.., |name| name.contains(['*', '?']))
                    .collect();
                let arrays: Vec<_> = names
                    .iter()
                    .filter_map(|name| name.strip_suffix("[]").map(str::to_owned))
                    .collect();
                let mut budget = crate::contracts::MAX_QUERY_UTF16;
                for base in arrays {
                    let prefix = format!("{base}[");
                    // A literal removal can distinguish two otherwise equivalent indices.
                    let literals = names
                        .range(prefix.clone()..)
                        .take_while(|s| s.starts_with(&prefix))
                        .filter(|s| s.ends_with(']') && !s.ends_with("[]"));
                    let patterns: Vec<_> =
                        masks.iter().chain(literals).map(String::as_str).collect();
                    let members = projected_members(&prefix, &patterns, &mut budget)?;
                    names.extend(members);
                }
                Some(names)
            })
            .as_ref()
    }
}

/// A whole-array read may never name a concrete index. Walk the globs together
/// and keep one member for each distinct set of matching patterns. For example,
/// [1?] and [?2] need a shared representative [12] as well as separate ones.
fn projected_members(prefix: &str, patterns: &[&str], budget: &mut usize) -> Option<Vec<String>> {
    // Each position names a pattern and the byte offset of its unmatched suffix.
    // A star can consume the character or let the next token consume it.
    let advance = |positions: &[(usize, usize)], ch: char| {
        let mut next = Vec::new();
        for &(id, offset) in positions {
            let pattern = patterns[id];
            let suffix = &pattern[offset..];
            let tail = suffix.trim_start_matches('*');
            if tail.len() < suffix.len() {
                next.push((id, pattern.len() - tail.len() - 1));
            }
            if let Some(rest) = tail.strip_prefix(['?', ch]) {
                next.push((id, pattern.len() - rest.len()));
            }
        }
        next.sort_unstable();
        next.dedup();
        next
    };
    let mut start: Vec<_> = (0..patterns.len()).map(|id| (id, 0)).collect();
    for ch in prefix.chars() {
        if start.is_empty() {
            break;
        }
        *budget = budget.checked_sub(start.len())?;
        start = advance(&start, ch);
    }
    let mut queue = VecDeque::from([(start, String::new())]);
    let mut seen = BTreeSet::new();
    let mut emitted = BTreeSet::new();
    let mut members = Vec::new();
    // Equivalent prefixes have identical continuations, even for unbounded '*'.
    // Bound the combined state and string expansion across all arrays in the query.
    while let Some((positions, digits)) = queue.pop_front() {
        for digit in '0'..='9' {
            let next = advance(&positions, digit);
            if !seen.insert(next.clone()) {
                continue;
            }
            *budget = budget.checked_sub(next.len() + digits.len() + 1)?;
            let index = format!("{digits}{digit}");
            let mut matches: Vec<_> = advance(&next, ']')
                .into_iter()
                .filter_map(|(id, pos)| {
                    patterns[id][pos..]
                        .trim_start_matches('*')
                        .is_empty()
                        .then_some(id)
                })
                .collect();
            matches.dedup();
            // Keep the empty set too. Outside a narrowing projection, dropping
            // a literal index still leaves other possible indices.
            if emitted.insert(matches) {
                *budget = budget.checked_sub(prefix.len() + index.len() + 1)?;
                members.push(format!("{prefix}{index}]"));
            }
            queue.push_back((next, index));
        }
    }
    Some(members)
}

fn projection_names(pipeline: &Pipeline, names: &mut BTreeSet<String>) {
    use crate::language::ast::Filter;
    fn filter(f: &Filter, names: &mut BTreeSet<String>) {
        match f {
            Filter::Compare { field, .. } => {
                names.insert(field.clone());
            }
            Filter::And(xs) | Filter::Or(xs) => xs.iter().for_each(|x| filter(x, names)),
            Filter::Not(x) => filter(x, names),
            Filter::Call(c) => call(c, names),
            _ => {}
        }
    }
    fn call(c: &Call, names: &mut BTreeSet<String>) {
        let Some(resolved) = resolve(c) else {
            return;
        };
        let spec = resolved.function;
        names.extend(
            spec.default_read_fields(&resolved.arguments)
                .iter()
                .map(|s| s.to_string()),
        );
        if spec.name == "getField"
            && let Some(Value::String(field)) = resolved.arguments.get("source")
        {
            names.insert(field.clone());
        }
        for (name, v) in &resolved.ordered {
            match spec.argument_role(name) {
                ArgumentRole::InputField | ArgumentRole::ForeignField | ArgumentRole::Removal => {
                    for field in fields(v) {
                        if spec.name == "concatArray" && name == "field"
                            || name == "array" && spec.name.starts_with("array:")
                        {
                            names.insert(format!("{}[]", field.trim_end_matches("[]")));
                        } else {
                            names.insert(field);
                        }
                    }
                }
                ArgumentRole::Renames => names.extend(
                    rename_bindings(&resolved.arguments)
                        .into_iter()
                        .map(|(old, _)| old.to_owned()),
                ),
                _ => value(v, names),
            }
        }
        for query in &resolved.queries {
            value(query, names);
        }
    }
    fn value(v: &Value, names: &mut BTreeSet<String>) {
        match v {
            Value::Word(s) => {
                names.insert(s.clone());
            }
            Value::Call(c) => call(c, names),
            Value::Query { pipeline, .. } => projection_names(pipeline, names),
            Value::Array(xs) => xs.iter().for_each(|x| value(x, names)),
            Value::Binary { left, right, .. } => {
                value(left, names);
                value(right, names);
            }
            Value::Unary { value: v, .. } => value(v, names),
            _ => {}
        }
    }
    for step in &pipeline.steps {
        match step {
            Step::Filter(f) => filter(f, names),
            Step::Call(c) => call(c, names),
            Step::Assign { value: v, .. } => value(v, names),
            Step::Case(branches) => branches.iter().for_each(|p| projection_names(p, names)),
            Step::Match { field, arms } => {
                names.insert(field.clone());
                for (pattern, p) in arms {
                    if let crate::language::ast::Pattern::Predicate {
                        call: predicate, ..
                    } = pattern
                    {
                        call(predicate, names);
                    }
                    projection_names(p, names);
                }
            }
            Step::Link { field, .. } => {
                names.insert(field.clone());
            }
        }
    }
}

/// Match a whole field name, with '*' for any sequence and '?' for one character.
pub fn field_pattern_matches(pattern: &str, text: &str) -> bool {
    match_pattern(pattern, text, false)
}

/// The field select() carries between stages even when it is not listed.
pub(crate) const SELECT_IMPLICIT_TIMESTAMP: &str = "@timestamp";

/// An empty array index represents all possible index widths. Only a star can
/// cover that span. Single-character matches are checked on concrete reads.
pub(crate) fn projection_matches(pattern: &str, field: &str) -> bool {
    match_pattern(pattern, field, true)
}

fn match_pattern(pattern: &str, text: &str, logical_indices: bool) -> bool {
    if !pattern.contains(['*', '?']) {
        return pattern == text;
    }
    let p: Vec<char> = pattern.chars().collect();
    let mut t = Vec::with_capacity(text.len());
    for ch in text.chars() {
        if logical_indices && ch == ']' && t.last() == Some(&Some('[')) {
            t.push(None);
        }
        t.push(Some(ch));
    }
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star = None;
    let mut match_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && t[ti].is_some_and(|ch| p[pi] == '?' || p[pi] == ch) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            match_ti = ti;
        } else if let Some(star_idx) = star {
            pi = star_idx + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// What a `drop` call does to a field name. `mode=glob` reads the listed names as patterns.
pub(crate) struct Drops {
    listed: BTreeSet<String>,
    /// `None` while the mode is not a literal.
    glob: Option<bool>,
    open_entry: bool,
}

impl Drops {
    pub fn new(args: &BTreeMap<String, &Value>) -> Self {
        let entries = args.get("fields");
        Self {
            listed: entries.map(|value| fields(value)).unwrap_or_default(),
            glob: args
                .get("mode")
                .map_or(Some(false), |mode| match mode.text() {
                    Some("exact") => Some(false),
                    Some("glob") => Some(true),
                    _ => None,
                }),
            open_entry: entries.is_some_and(|value| static_field_list(value).is_none()),
        }
    }

    pub fn exact_names(&self) -> Option<&BTreeSet<String>> {
        (self.glob == Some(false)).then_some(&self.listed)
    }

    /// Whether a pattern matches every name, which leaves no event.
    pub fn takes_all(&self) -> bool {
        self.glob == Some(true)
            && (self.listed.iter())
                .any(|pattern| !pattern.is_empty() && pattern.bytes().all(|byte| byte == b'*'))
    }

    /// Patterns that cover every direct index without naming any particular index.
    pub fn takes_flat_array(&self, array: &str) -> bool {
        self.glob == Some(true)
            && array.strip_suffix("[]").is_some_and(|root| {
                let prefix = format!("{root}[");
                self.listed.iter().any(|pattern| {
                    let literal = pattern.trim_end_matches('*');
                    literal.len() < pattern.len()
                        && !literal.contains('*')
                        && prefix.starts_with(literal)
                        || pattern.strip_suffix("[*]") == Some(root) && !root.contains('*')
                })
            })
    }

    /// Whether the call removes `field`; `None` where its text leaves that open.
    pub fn takes(&self, field: &str) -> Option<bool> {
        let exact = self.listed.contains(field);
        if self.glob == Some(false) {
            return Some(exact);
        }
        let glob = (self.listed.iter()).any(|pattern| drop_pattern_matches(pattern, field));
        if !glob && self.open_entry || self.glob.is_none() && glob != exact {
            None
        } else {
            Some(glob)
        }
    }

    /// The names to call removed: a pattern can only be compared with names that are `known`.
    pub fn removed<'a, I>(&'a self, known: impl FnOnce() -> I) -> BTreeSet<String>
    where
        I: IntoIterator<Item = &'a String>,
    {
        if self.glob == Some(false) {
            return self.listed.clone();
        }
        self.listed
            .iter()
            .filter(|name| !name.contains('*'))
            .chain(known())
            .filter(|name| self.takes(name) == Some(true))
            .cloned()
            .collect()
    }
}

/// `*` ends at the first character that equals the one after it and does not backtrack.
/// No other character is a wildcard.
fn drop_pattern_matches(pattern: &str, field: &str) -> bool {
    let mut rest = field;
    let mut pattern = pattern.chars().peekable();
    while let Some(ch) = pattern.next() {
        let after = match (ch, pattern.peek()) {
            ('*', None) => return true,
            ('*', Some('*')) => Some(rest),
            ('*', Some(&end)) => rest.find(end).map(|at| &rest[at..]),
            _ => rest.strip_prefix(ch),
        };
        let Some(after) = after else { return false };
        rest = after;
    }
    rest.is_empty()
}

pub fn fields(value: &Value) -> BTreeSet<String> {
    match value {
        Value::Array(xs) => xs.iter().flat_map(fields).collect(),
        value => static_field_name(value)
            .map(str::to_owned)
            .into_iter()
            .collect(),
    }
}

pub(crate) fn top_value_field<'a>(args: &BTreeMap<String, &'a Value>) -> &'a str {
    let default = if args.contains_key("sum") {
        "_sum"
    } else if args.contains_key("max") {
        "_max"
    } else {
        "_count"
    };
    args.get("as").and_then(|v| v.text()).unwrap_or(default)
}

pub(crate) fn top_value_fields(args: &BTreeMap<String, &Value>) -> BTreeSet<String> {
    let mut outputs = BTreeSet::from([top_value_field(args).into()]);
    if args.get("percent").and_then(|v| v.boolean()) == Some(true) {
        outputs.insert("percent".into());
    }
    outputs
}

pub(crate) const FIELDSTATS_COLUMNS: [&str; 3] = ["field", "_count", "distinct"];

pub(crate) fn fieldstats_group_fields(args: &BTreeMap<String, &Value>) -> BTreeSet<String> {
    args.get("groupBy")
        .map_or_else(|| BTreeSet::from(["#type".into()]), |value| fields(value))
}

/// Columns that can shadow original keys in a grouped result. Unknown
/// subquery output cannot establish that a key survives unchanged.
pub fn grouped_overwrites(call: &Call) -> Option<BTreeSet<String>> {
    let resolved = resolve(call)?;
    if !resolved.diagnostics.is_empty()
        || call
            .args
            .iter()
            .any(|arg| crate::language::validate::has_parameter(&arg.value))
    {
        return None;
    }
    match resolved.function.name {
        "top" => Some(top_value_fields(&resolved.arguments)),
        "groupBy" => {
            // Collision detection alone skips unknown outputs. Require a known
            // result first, then allow selectors that only copy the grouping key.
            aggregate_outputs(call)?;
            Some(crate::language::function_list::duplicate_outputs(call))
        }
        _ => None,
    }
}

/// Known aggregate outputs and whether an aggregator also retains input fields.
pub fn aggregate_outputs(call: &Call) -> Option<(BTreeSet<String>, bool)> {
    aggregate_outputs_with_time(call, false)
}

pub(crate) fn aggregate_outputs_with_time(
    call: &Call,
    input_time: bool,
) -> Option<(BTreeSet<String>, bool)> {
    let resolved = resolve(call)?;
    let args = &resolved.arguments;
    if matches!(
        resolved.function.name,
        "selectLast" | "selectFromMax" | "selectFromMin"
    ) && args.iter().any(|(name, value)| {
        resolved.function.field_pattern_argument(name)
            && fields(value).iter().any(|field| field.contains(['*', '?']))
    }) {
        return None;
    }
    let argument_fields = |name: &str| args.get(name).map(|v| fields(v)).unwrap_or_default();
    let mut outputs = BTreeSet::new();
    let mut retains = false;
    match resolved.function.name {
        "head" | "tail" | "sort" => retains = true,
        "collect" | "selectLast" | "table" => outputs = argument_fields("fields"),
        "selectFromMax" | "selectFromMin" => outputs = argument_fields("include"),
        "fieldset" => {
            outputs.insert("field".into());
        }
        "fieldstats" => {
            if args
                .get("groupBy")
                .is_some_and(|value| crate::language::validate::has_parameter(value))
            {
                return None;
            }
            outputs = fieldstats_group_fields(args);
            outputs.extend(FIELDSTATS_COLUMNS.map(str::to_owned));
        }
        "sankey" => outputs.extend(["source", "target", "weight"].map(str::to_owned)),
        "groupBy" | "stats" | "bucket" | "timeChart" | "session" => {
            if matches!(resolved.function.name, "groupBy" | "bucket") {
                outputs = argument_fields("field");
            }
            if resolved.function.name == "timeChart" {
                outputs = argument_fields("series");
            }
            if matches!(resolved.function.name, "bucket" | "timeChart") {
                outputs.insert("_bucket".into());
            }
            if resolved.function.name == "session" {
                outputs.extend(["@timestamp".into(), "_duration".into()]);
            }
            if let Some(value) = args.get("function") {
                let functions = match value {
                    Value::Array(xs) => xs.as_slice(),
                    _ => std::slice::from_ref(*value),
                };
                for value in functions {
                    let (fields, input) = aggregate_value_outputs_with_time(value, input_time)?;
                    outputs.extend(fields);
                    retains |= input;
                }
            } else {
                outputs.insert("_count".into());
            }
        }
        "series" => {
            outputs = argument_fields("collect");
            outputs.extend(["@timestamp".into(), "_duration".into()]);
        }
        "neighbor" => {
            if let Some((fields, _)) = resolved.function.named_outputs(args) {
                outputs.extend(fields);
            }
            retains = true;
        }
        "statistics:holtWinters" | "rdns" => {
            outputs.insert(resolved.function.default_output(args)?);
            retains = true;
        }
        "accumulate" | "slidingWindow" | "slidingTimeWindow" | "partition" | "window"
        | "appendAggregation" | "array:reduceAll" => {
            let mut child_retains = false;
            if let Some(value) = args.get("function") {
                let values = match *value {
                    Value::Array(values) => values.as_slice(),
                    value => std::slice::from_ref(value),
                };
                for value in values {
                    let (fields, input) = aggregate_value_outputs_with_time(value, input_time)?;
                    outputs.extend(fields);
                    child_retains |= input;
                }
            } else {
                outputs.insert("_count".into());
            }
            retains = matches!(
                resolved.function.name,
                "accumulate" | "slidingWindow" | "slidingTimeWindow" | "appendAggregation"
            ) || matches!(resolved.function.name, "partition" | "array:reduceAll")
                && child_retains;
        }
        "array:intersection" | "array:union" | "array:reduceColumn" => {
            let default = match resolved.function.name {
                "array:intersection" => "_intersection",
                "array:union" => "_union",
                _ => "_reduceColumn",
            };
            outputs.insert(format!(
                "{}[]",
                args.get("as")
                    .and_then(|v| v.text())
                    .unwrap_or(default)
                    .trim_end_matches("[]")
            ));
        }
        "selfJoin" => {
            outputs.extend(argument_fields("field"));
            outputs.extend(argument_fields("select"));
            outputs.extend(argument_fields("collect"));
        }
        "linReg" => {
            let prefix = args.get("prefix").and_then(|v| v.text()).unwrap_or("_");
            outputs.extend(
                ["slope", "intercept", "r2", "n"]
                    .into_iter()
                    .map(|name| format!("{prefix}{name}")),
            );
        }
        "percentile" => {
            let defaults = [
                Value::Number("50".into()),
                Value::Number("75".into()),
                Value::Number("99".into()),
            ];
            let values = args
                .get("percentiles")
                .map_or(defaults.as_slice(), |v| v.items());
            let prefix = args.get("as").and_then(|v| v.text()).unwrap_or("");
            for value in values {
                // Each name carries the 32-bit float percentile value rounded half-up to at most four decimal places.
                let number = crate::language::validate::numeric_literal(value)?;
                let scaled = f64::from(number as f32) * 10_000.0;
                if !scaled.is_finite() {
                    return None;
                }
                let rounded = format!("{:.4}", scaled.round() / 10_000.0);
                let suffix = rounded.trim_end_matches('0').trim_end_matches('.');
                outputs.insert(format!("{prefix}_{suffix}"));
            }
        }
        "top" => {
            outputs = argument_fields("field");
            outputs.extend(top_value_fields(args));
        }
        "count" | "sum" | "avg" | "min" | "max" => {
            outputs.insert(
                args.get("as")
                    .and_then(|v| v.text())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("_{}", resolved.function.name.to_lowercase())),
            );
        }
        _ if resolved.function.effect == Effect::Aggregate => {
            outputs.insert(resolved.function.default_output(args)?);
        }
        _ => return None,
    }
    Some((outputs, retains))
}

pub(crate) fn filter_writes_for_aggregate(
    filter: &crate::language::ast::Filter,
    out: &mut BTreeSet<String>,
) -> bool {
    use crate::language::ast::{Filter, Pattern};
    match filter {
        Filter::And(items) | Filter::Or(items) => items
            .iter()
            .all(|item| filter_writes_for_aggregate(item, out)),
        Filter::Not(inner) => filter_writes_for_aggregate(inner, out),
        Filter::Compare {
            value: Pattern::Regex { pattern, .. },
            ..
        }
        | Filter::Text(Pattern::Regex { pattern, .. }) => {
            let Ok(info) = crate::language::validate::regex_analysis(pattern) else {
                return false;
            };
            out.extend(info.captures);
            true
        }
        Filter::Compare {
            value: Pattern::Parameter(_),
            ..
        }
        | Filter::Text(Pattern::Parameter(_)) => false,
        Filter::Call(call) => crate::app::pure_filter_call(call),
        Filter::Compare { .. } | Filter::Text(_) | Filter::Bool(_) => true,
    }
}

/// A direct function assignment supplies the call's output alias.
pub fn aliased_call(field: &str, value: &Value) -> Option<Call> {
    let Value::Call(call) = value else {
        return None;
    };
    let resolved = resolve(call)?;
    if !resolved.function.supports_output_assignment() || resolved.arguments.contains_key("as") {
        return None;
    }
    let mut call = call.clone();
    call.args.push(crate::language::ast::Arg {
        name: Some("as".into()),
        value: Value::String(field.into()),
    });
    Some(call)
}

pub fn assigned_aggregate(value: &Value) -> Option<&Call> {
    let Value::Call(call) = value else {
        return None;
    };
    let spec = function(&call.name)?;
    (spec.effect == Effect::Aggregate && spec.supports_output_assignment()).then_some(call)
}

pub fn aggregate_value_outputs(value: &Value) -> Option<(BTreeSet<String>, bool)> {
    aggregate_value_outputs_with_time(value, false)
}

fn aggregate_value_outputs_with_time(
    value: &Value,
    input_time: bool,
) -> Option<(BTreeSet<String>, bool)> {
    let time = SELECT_IMPLICIT_TIMESTAMP;
    match value {
        Value::Call(call) => aggregate_outputs_with_time(call, input_time),
        Value::Word(name)
            if function(name)
                .is_some_and(|f| f.effect == Effect::Aggregate && f.required.is_empty()) =>
        {
            aggregate_outputs_with_time(&Call::new(name, vec![]), input_time)
        }
        Value::Query { pipeline, .. } => {
            let mut keeps_time = input_time;
            let mut outputs = BTreeSet::new();
            let mut retains = true;
            // Later reducers can replace an uncertain intermediate schema.
            let mut complete = true;
            for original in &pipeline.steps {
                let semantic = original.semantic();
                let step = semantic.as_ref();
                let aliased = match step {
                    Step::Assign { field, value } => aliased_call(field, value).map(Step::Call),
                    _ => None,
                };
                let step = aliased.as_ref().unwrap_or(step);
                match step {
                    Step::Call(call) => {
                        let resolved = resolve(call)?;
                        if let Some((fields, input)) = aggregate_outputs_with_time(call, keeps_time)
                        {
                            keeps_time = fields.contains(time) || input && keeps_time;
                            if !input {
                                outputs.clear();
                                retains = false;
                                complete = true;
                            }
                            outputs.extend(fields);
                        } else if resolved.function.effect == Effect::Aggregate {
                            outputs.clear();
                            retains = false;
                            complete = false;
                            keeps_time = false;
                        } else if resolved.function.name == "select" {
                            outputs = resolved
                                .arguments
                                .get("fields")
                                .map(|v| fields(v))
                                .unwrap_or_default();
                            if keeps_time {
                                outputs.insert(time.into());
                            }
                            retains = false;
                            complete = true;
                        } else if resolved.function.name == "drop" {
                            let drops = Drops::new(&resolved.arguments);
                            if retains || outputs.iter().any(|f| drops.takes(f).is_none()) {
                                complete = false;
                            }
                            outputs.retain(|field| drops.takes(field) != Some(true));
                            keeps_time &= drops.takes(time) != Some(true);
                        } else if resolved.function.name == "rename" {
                            if retains {
                                complete = false;
                            }
                            for (old, new) in rename_bindings(&resolved.arguments) {
                                keeps_time = new == time || old != time && keeps_time;
                                if outputs.remove(old) {
                                    outputs.insert(new.into());
                                }
                            }
                        } else if let Some(writes) = output_writes(call) {
                            if writes.dynamic_prefix.is_some()
                                || resolved.function.name == "lowercase"
                                    && resolved
                                        .arguments
                                        .get("include")
                                        .and_then(|value| value.text())
                                        .is_some_and(|mode| matches!(mode, "fields" | "both"))
                                    && resolved.arguments.get("field").is_some_and(|value| {
                                        fields(value)
                                            .iter()
                                            .any(|field| *field != field.to_lowercase())
                                    })
                            {
                                complete = false;
                            }
                            keeps_time |= writes.fields.contains(time);
                            outputs.extend(writes.fields);
                        }
                    }
                    Step::Assign { field, value } => {
                        if assigned_aggregate(value).is_some() {
                            outputs.clear();
                            retains = false;
                            complete = true;
                            keeps_time = false;
                        }
                        keeps_time |= field == time;
                        outputs.insert(field.clone());
                    }
                    Step::Case(branches) => {
                        let incoming = outputs.clone();
                        let mut branch_outputs = BTreeSet::new();
                        let mut retains_branch = false;
                        let mut branches_complete = !branches.is_empty();
                        for branch in branches {
                            let Some((mut fields, input)) = aggregate_value_outputs_with_time(
                                &Value::Query {
                                    label: None,
                                    pipeline: branch.clone(),
                                    attributes: vec![],
                                },
                                keeps_time,
                            ) else {
                                branches_complete = false;
                                retains_branch = true;
                                continue;
                            };
                            if input {
                                fields.extend(incoming.iter().cloned());
                                branches_complete &= complete;
                            }
                            branch_outputs.extend(fields);
                            retains_branch |= input;
                        }
                        keeps_time = branch_outputs.contains(time) || retains_branch && keeps_time;
                        outputs = branch_outputs;
                        retains &= retains_branch;
                        complete = branches_complete;
                    }
                    Step::Match { arms, .. } => {
                        let incoming = outputs.clone();
                        let mut branch_outputs = BTreeSet::new();
                        let mut retains_branch = false;
                        let mut branches_complete = !arms.is_empty();
                        for (_, branch) in arms {
                            let Some((mut fields, input)) = aggregate_value_outputs_with_time(
                                &Value::Query {
                                    label: None,
                                    pipeline: branch.clone(),
                                    attributes: vec![],
                                },
                                keeps_time,
                            ) else {
                                branches_complete = false;
                                retains_branch = true;
                                continue;
                            };
                            if input {
                                fields.extend(incoming.iter().cloned());
                                branches_complete &= complete;
                            }
                            branch_outputs.extend(fields);
                            retains_branch |= input;
                        }
                        keeps_time = branch_outputs.contains(time) || retains_branch && keeps_time;
                        outputs = branch_outputs;
                        retains &= retains_branch;
                        complete = branches_complete;
                    }
                    Step::Filter(filter) => {
                        complete &= filter_writes_for_aggregate(filter, &mut outputs);
                        keeps_time |= outputs.contains(time);
                    }
                    _ => {}
                }
            }
            complete.then_some((outputs, retains))
        }
        _ => None,
    }
}

pub fn rename_bindings<'a>(args: &BTreeMap<String, &'a Value>) -> Vec<(&'a str, &'a str)> {
    let field = args.get("field").copied();
    if let Some(alias) = args.get("as").and_then(|v| v.text()) {
        let source = match field {
            Some(Value::Array(sources)) => match sources.as_slice() {
                [source] => source.text(),
                _ => None,
            },
            Some(source) => source.text(),
            None => None,
        };
        return source.map(|source| (source, alias)).into_iter().collect();
    }
    match field {
        Some(Value::Array(pairs)) => pairs
            .iter()
            .filter_map(|pair| match pair {
                Value::Array(pair) if pair.len() == 2 => Some((pair[0].text()?, pair[1].text()?)),
                _ => None,
            })
            .collect(),
        _ => vec![],
    }
}

macro_rules! function {
    ($name:literal, $effect:ident, [$($p:literal),*], [$($r:literal),*], [$($a:literal:$t:literal),*]) => {
        function!($name, $effect, [$($p),*], [$($r),*], [$($a:$t),*], concat!("cql:function:",$name))
    };
    ($name:literal, $effect:ident, [$($p:literal),*], [$($r:literal),*], [$($a:literal:$t:literal),*], $reference:expr) => {
        Function { name: $name, positional: &[$($p),*], required: &[$($r),*], arguments: &[$(($a,$t)),*], effect: Effect::$effect, reference_id: $reference, placement: "pipeline; nested use requires the scalar, aggregate or subquery context checked by this profile" }
    };
}

pub static FUNCTIONS: &[Function] = &[
    function!("accumulate", Aggregate, ["function"], ["function"], ["current":"s","function":"g"]),
    function!("appendAggregation", Aggregate, ["function"], ["function"], ["function":"g"]),
    function!("array:append", Transform, ["array"], ["array","values"], ["array":"y","values":"e[]"]),
    function!("array:dedup", Transform, ["array"], ["array"], ["array":"y","asArray":"s"]),
    function!("array:drop", Transform, ["array"], ["array"], ["array":"y"]),
    function!("array:exists", Filter, ["array"], ["array","condition"], ["array":"y","condition":"u","var":"s"]),
    function!("array:intersection", Aggregate, ["array"], ["array"], ["array":"z","as":"s"]),
    function!("array:reduceAll", Aggregate, ["array"], ["array","function","var"], ["array":"y","function":"g","var":"s"]),
    function!("array:reduceColumn", Aggregate, ["array"], ["array","function","var"], ["array":"z","as":"s","function":"g","var":"s"]),
    function!("array:reduceRow", Transform, ["array"], ["array","function","var"], ["array":"z","as":"s","function":"g","var":"s"]),
    function!("array:regex", Filter, ["array"], ["array","regex"], ["array":"z","flags":"s","regex":"r"]),
    function!("array:rename", Transform, ["array"], ["array","asArray"], ["array":"y","asArray":"s"]),
    function!("array:sort", Transform, ["array"], ["array"], ["array":"y","asArray":"s","order":"s","type":"s"]),
    function!("array:union", Aggregate, ["array"], ["array"], ["array":"z","as":"s"]),
    function!("base64Encode", Transform, ["field"], ["field"], ["as":"s","field":"f"]),
    function!("beta:param", Transform, ["parameter"], ["as","parameter"], ["as":"s","parameter":"s"]),
    function!("beta:repeating", Transform, ["interval"], [], ["as":"s","interval":"d"]),
    function!("bitfield:extractFlags", Transform, ["field"], ["field","output"], ["field":"f","onlyTrue":"b","output":"B"]),
    function!("bitfield:extractFlagsAsArray", Transform, ["field"], ["field","flagNames"], ["asArray":"s","field":"f","flagNames":"B"]),
    function!("bitfield:extractFlagsAsString", Transform, ["field"], ["field","flagNames"], ["as":"s","field":"f","flagNames":"B","separator":"s"]),
    function!("callFunction", Aggregate, ["function"], ["field","function"], ["as":"s","field":"f","function":"s"]),
    function!("communityId", Transform, [], ["destinationip","proto","sourceip"], ["as":"s","destinationip":"f","destinationport":"f","icmpcode":"f","icmptype":"f","proto":"f","seed":"i","sourceip":"f","sourceport":"f"]),
    function!("concatArray", Transform, ["field"], ["field"], ["as":"s","field":"z","from":"i","prefix":"s","separator":"s","suffix":"s","to":"i"]),
    function!("counterAsRate", Aggregate, ["field"], ["field"], ["as":"s","field":"f"]),
    function!("crypto:md5", Transform, ["field"], ["field"], ["as":"s","field":"F"]),
    function!("crypto:sha1", Transform, ["field"], ["field"], ["as":"s","field":"F"]),
    function!("crypto:sha256", Transform, ["field"], ["field"], ["as":"s","field":"F"]),
    function!("dropEvent", Filter, [], [], []),
    function!("duration", Transform, ["duration"], ["duration"], ["as":"s","duration":"s"]),
    function!("end", Transform, ["as"], [], ["as":"s"]),
    function!("eventFieldCount", Transform, [], [], ["as":"s"]),
    function!("eventInternals", Transform, [], [], ["prefix":"s"]),
    function!("eventSize", Transform, [], [], ["as":"s"]),
    function!("explain:asTable", Aggregate, [], [], ["showPrefilters":"b"]),
    function!("fieldstats", Aggregate, [], [], ["groupBy":"F","limit":"i"]),
    function!("formatDuration", Transform, ["field"], ["field"], ["as":"s","field":"f","from":"s","precision":"i"]),
    function!("geography:distance", Transform, [], ["lat1","lat2","lon1","lon2"], ["as":"s","lat1":"f","lat2":"f","lon1":"f","lon2":"f"]),
    function!("geohash", Transform, [], [], ["as":"s","lat":"f","lon":"f","precision":"i"]),
    function!("hash", Transform, ["field"], ["field"], ["as":"s","field":"F","limit":"i","seed":"s"]),
    function!("hashMatch", Filter, ["input"], ["input","salt"], ["bits":"i","field":"f","hash":"s","input":"s","salt":"s"]),
    function!("hashRewrite", Transform, ["field"], ["field","salt"], ["as":"s","bits":"i","field":"f","hash":"s","replaceInRawstring":"b","salt":"s"]),
    function!("json:prettyPrint", Transform, ["field"], [], ["as":"s","field":"f","step":"i","strict":"b"]),
    function!("linReg", Aggregate, [], ["x","y"], ["prefix":"s","x":"f","y":"f"]),
    function!("lowercase", Transform, ["field"], ["field"], ["field":"F","include":"s","locale":"s"]),
    function!("matchAsArray", Transform, ["file"], ["field","file","nrows"], ["asArray":"s","column":"F","field":"F","file":"s","ignoreCase":"b","include":"F","nrows":"i","strict":"b","table":"s"]),
    function!("now", Transform, ["as"], [], ["as":"s"]),
    function!("parseCEF", Transform, ["field"], [], ["field":"f","headerprefix":"s","keeplabels":"b","labelprefix":"s","prefix":"s"]),
    function!("parseCsv", Transform, ["field"], ["columns"], ["columns":"F","delimiter":"s","excludeEmpty":"b","field":"f","trim":"b"]),
    function!("parseFixedWidth", Transform, ["field"], ["columns","widths"], ["columns":"F","field":"f","trim":"b","widths":"N"]),
    function!("parseHexString", Transform, ["field"], ["field"], ["as":"s","charset":"s","field":"f"]),
    function!("parseInt", Transform, ["field"], ["field"], ["as":"s","endian":"s","field":"f","radix":"v"]),
    function!("parseLEEF", Transform, ["field"], [], ["delimiter":"s","field":"f","headerprefix":"s","keeplabels":"b","labelprefix":"s","parsetime":"b","prefix":"s","timezone":"s"]),
    function!("parseTimestamp", Transform, ["format"], ["field"], ["addErrors":"b","as":"s","caseSensitive":"b","field":"f","format":"s","timezone":"s","timezoneAs":"s","timezoneField":"f"]),
    function!("parseUri", Transform, ["field"], ["field"], ["defaultBase":"s","field":"f","prefix":"s"]),
    function!("parseUrl", Transform, ["field"], [], ["as":"s","field":"f"]),
    function!("parseXml", Transform, ["field"], [], ["field":"f","prefix":"s","strict":"b"]),
    function!("partition", Aggregate, ["function"], ["condition","function"], ["condition":"u","function":"g","split":"s"]),
    function!("percentage", Aggregate, ["condition"], ["condition"], ["as":"s","condition":"u"]),
    function!("percentile", Aggregate, ["field"], ["field"], ["accuracy":"n","as":"s","field":"f","percentiles":"N"]),
    function!("range", Aggregate, ["field"], ["field"], ["as":"s","field":"f"]),
    function!("readPersistedAggregation", Source, ["tag"], ["tag","view"], ["end":"s","include":"F","span":"s","start":"s","tag":"s","timezone":"s","view":"s"]),
    function!("persistedAggregationTable", Definition, ["tag"], ["name","tag","view"], ["end":"s","include":"F","name":"s","span":"s","start":"s","tag":"s","timezone":"s","view":"s"]),
    function!("remoteTable", Definition, ["name"], ["connection","name","query"], ["connection":"s","end":"s","include":"F","name":"s","start":"s","query":"R"]),
    function!("reverseDns", Transform, ["field"], ["field"], ["as":"s","field":"f","limit":"i","server":"s"]),
    function!("sample", Filter, ["percentage"], [], ["field":"f","percentage":"n"]),
    function!("sankey", Aggregate, [], ["source","target"], ["source":"f","target":"f","weight":"g"]),
    function!("selfJoin", Aggregate, ["field"], ["field","where"], ["collect":"F","field":"F","limit":"i","postfilter":"b","prefilter":"b","select":"F","where":"q[]"]),
    function!("setField", Transform, ["target"], ["target","value"], ["target":"e","value":"e"]),
    function!("setTimeInterval", Definition, [], ["start"], ["end":"t","start":"t","timezone":"s"]),
    function!("slidingTimeWindow", Aggregate, ["function"], ["function","span"], ["current":"s","function":"g","span":"t","timestampField":"f"]),
    function!("slidingWindow", Aggregate, ["function"], ["events","function"], ["current":"s","events":"i","function":"g"]),
    function!("start", Transform, ["as"], [], ["as":"s"]),
    function!("stdDev", Aggregate, ["field"], ["field"], ["as":"s","field":"f"]),
    function!("statistics:holtWinters", Aggregate, ["field"], ["cycleLength","field"], ["as":"s","baselineConstant":"n","cycleLength":"i","field":"f","forecastLength":"i","seasonalityConstant":"n","seasonalityMode":"s","slopeConstant":"n"]),
    function!("stripAnsiCodes", Transform, ["field"], [], ["as":"s","field":"f"]),
    function!("subnet", Transform, ["field"], ["bits","field"], ["as":"s","bits":"i","field":"f"]),
    function!("tokenHash", Transform, ["field"], ["field"], ["as":"s","field":"f"]),
    function!("transpose", Aggregate, ["pivot"], [], ["column":"f","header":"f","limit":"i","pivot":"f"]),
    function!("unit:convert", Transform, ["field"], ["field"], ["as":"s","binary":"b","field":"f","from":"s","keepUnit":"b","to":"s","unit":"s"]),
    function!("urlEncode", Transform, ["field"], ["field"], ["as":"s","field":"f"]),
    function!("window", Aggregate, ["function"], [], ["buckets":"i","function":"g","span":"d"]),
    function!("worldMap", Aggregate, [], [], ["ip":"f","lat":"f","lon":"f","magnitude":"g","precision":"i"]),
    function!("writeJson", Transform, ["field"], [], ["as":"s","field":"F"]),
    function!("xml:prettyPrint", Transform, ["field"], [], ["as":"s","field":"f","step":"i","strict":"b","width":"i"]),
    function!("math:abs", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:arccos", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:arcsin", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:arctan", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:arctan2", Transform, [], ["x","y"], ["x":"f","y":"f","as":"s"]),
    function!("math:ceil", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:cos", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:cosh", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:deg2rad", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:exp", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:expm1", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:floor", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:log", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:log10", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:log1p", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:log2", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:mod", Transform, ["field"], ["field","divisor"], ["field":"f","divisor":"e","as":"s"]),
    function!("math:pow", Transform, ["field"], ["field","exponent"], ["field":"f","exponent":"e","as":"s"]),
    function!("math:rad2deg", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:sin", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:sinh", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:sqrt", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:tan", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:tanh", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("math:iqrOutliers", Filter, ["value"], ["value"], ["factor":"e","lowerQuartile":"e","upperQuartile":"e","value":"e"]),
    function!("math:rangeOutliers", Filter, ["value"], ["high","low","value"], ["high":"e","low":"e","value":"e"]),
    function!("math:stdDevOutliers", Filter, ["value"], ["value"], ["average":"e","factor":"e","standardDeviation":"e","value":"e"]),
    function!("text:contains", Filter, ["string"], ["string","substring"], ["string":"e","substring":"e"]),
    function!("text:endsWith", Filter, ["string"], ["string","substring"], ["string":"e","substring":"e"]),
    function!("text:startsWith", Filter, ["string"], ["string","substring"], ["string":"e","substring":"e"]),
    function!("text:editDistance", Transform, ["target"], ["maxDistance","reference","target"], ["allowTranspositions":"b","as":"s","ignoreCase":"b","maxDistance":"i","reference":"e","target":"e"]),
    function!("text:editDistanceAsArray", Transform, ["target"], ["maxDistance","references","target"], ["allowTranspositions":"b","asArray":"y","ignoreCase":"b","maxDistance":"i","references":"e[]","target":"e"]),
    function!("text:length", Transform, ["string"], ["string"], ["string":"e","as":"s"]),
    function!("text:positionOf", Transform, ["string"], ["string","character"], ["string":"e","character":"e","begin":"e","occurrence":"e","as":"s"]),
    function!("text:substring", Transform, ["string"], ["string"], ["string":"e","begin":"e","end":"e","as":"s"]),
    function!("text:trim", Transform, ["string"], ["string"], ["string":"e","mode":"s","as":"s"]),
    function!("time:dayOfMonth", Transform, ["field"], [], ["field":"f","as":"s","timezone":"s","timezoneField":"f"]),
    function!("time:dayOfWeek", Transform, ["field"], [], ["field":"f","as":"s","timezone":"s","timezoneField":"f"]),
    function!("time:dayOfWeekName", Transform, ["field"], [], ["field":"f","as":"s","timezone":"s","timezoneField":"f"]),
    function!("time:dayOfYear", Transform, ["field"], [], ["field":"f","as":"s","timezone":"s","timezoneField":"f"]),
    function!("time:hour", Transform, ["field"], [], ["field":"f","as":"s","timezone":"s","timezoneField":"f"]),
    function!("time:millisecond", Transform, ["field"], [], ["field":"f","as":"s","timezone":"s","timezoneField":"f"]),
    function!("time:minute", Transform, ["field"], [], ["field":"f","as":"s","timezone":"s","timezoneField":"f"]),
    function!("time:month", Transform, ["field"], [], ["field":"f","as":"s","timezone":"s","timezoneField":"f"]),
    function!("time:monthName", Transform, ["field"], [], ["field":"f","as":"s","timezone":"s","timezoneField":"f"]),
    function!("time:second", Transform, ["field"], [], ["field":"f","as":"s","timezone":"s","timezoneField":"f"]),
    function!("time:weekOfYear", Transform, ["field"], [], ["field":"f","as":"s","timezone":"s","timezoneField":"f"]),
    function!("time:year", Transform, ["field"], [], ["field":"f","as":"s","timezone":"s","timezoneField":"f"]),
    function!("cidr", Filter, ["field"], ["field"], ["field":"f","subnet":"S","file":"s","table":"s","column":"f","negate":"b"]),
    function!("base64Decode", Transform, ["field"], ["field"], ["field":"f","as":"s","charset":"s"]),
    function!("urlDecode", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("shannonEntropy", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("splitString", Transform, ["field"], ["by"], ["field":"f","by":"r","as":"s","index":"j"]),
    function!("coalesce", Transform, ["expressions"], ["expressions"], ["expressions":"e[]","as":"s","ignoreEmpty":"b"]),
    function!("getField", Transform, ["source"], ["source"], ["source":"e","as":"s"]),
    function!("count", Aggregate, ["field"], [], ["field":"f","distinct":"b","as":"s"]),
    function!("groupBy", Aggregate, ["field"], ["field"], ["field":"F","function":"g","limit":"l"]),
    function!("stats", Aggregate, ["function"], [], ["function":"g"]),
    function!("sum", Aggregate, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("avg", Aggregate, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("min", Aggregate, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("max", Aggregate, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("collect", Aggregate, ["fields"], ["fields"], ["fields":"F","limit":"i","multival":"b","separator":"s"]),
    function!("selectFromMax", Aggregate, ["field"], ["field","include"], ["field":"f","include":"F"]),
    function!("selectFromMin", Aggregate, ["field"], ["field","include"], ["field":"f","include":"F"]),
    function!("selectLast", Aggregate, ["fields"], ["fields"], ["fields":"F"]),
    function!("top", Aggregate, ["field"], ["field"], ["field":"F","as":"s","error":"n","limit":"i","max":"f","percent":"b","rest":"s","sum":"f"]),
    function!("formatTime", Transform, ["format"], ["format","as"], ["format":"s","as":"s","field":"e","locale":"s","timezone":"s","unit":"s"]),
    function!("select", Transform, ["fields"], ["fields"], ["fields":"F"]),
    function!("drop", Transform, ["fields"], ["fields"], ["fields":"F","mode":"s"]),
    function!("rename", Transform, ["field"], ["field"], ["field":"P","as":"s"]),
    function!("head", Aggregate, ["limit"], [], ["limit":"l"]),
    function!("tail", Aggregate, ["limit"], [], ["limit":"l"]),
    function!("sort", Aggregate, ["field"], [], ["field":"F","order":"S","type":"S","limit":"l","reverse":"b"]),
    function!("table", Aggregate, ["fields"], ["fields"], ["fields":"F","sortby":"F","order":"S","type":"S","limit":"l","reverse":"b"]),
    function!("fieldset", Aggregate, [], [], []),
    function!("eval", Transform, [], [], []),
    function!("test", Filter, ["expression"], ["expression"], ["expression":"p"]),
    function!("in", Filter, ["field"], ["field","values"], ["field":"f","values":"s[]","ignoreCase":"b"]),
    function!("wildcard", Filter, ["pattern"], ["pattern"], ["pattern":"s","field":"F","ignoreCase":"b","includeEverythingOnAsterisk":"b"]),
    function!("regex", Filter, ["regex"], ["regex"], ["regex":"r","field":"f","flags":"s","strict":"b","repeat":"b","limit":"i"]),
    function!("parseJson", Transform, ["field"], [], ["field":"F","prefix":"s","exclude":"F","include":"F","handleNull":"s","removePrefixes":"s[]","excludeEmpty":"b"]),
    function!("kvParse", Transform, ["field"], [], ["field":"F","as":"s","prefix":"s","excludeEmpty":"b","onDuplicate":"s","separator":"s","separatorPadding":"s","override":"b"]),
    function!("lower", Transform, ["field"], ["field"], ["field":"f","as":"s","locale":"s"]),
    function!("upper", Transform, ["field"], ["field"], ["field":"f","as":"s","locale":"s"]),
    function!("length", Transform, ["field"], ["field"], ["field":"f","as":"s"]),
    function!("concat", Transform, ["field"], ["field"], ["field":"F","as":"s"]),
    function!("split", Transform, ["field"], [], ["field":"f","strip":"b"]),
    function!("replace", Transform, ["regex"], ["regex"], ["regex":"r","with":"s","field":"f","as":"s","flags":"s"]),
    function!("format", Transform, ["format"], ["format","field"], ["format":"s","field":"F","as":"s","timezone":"s"]),
    function!("default", Transform, ["value"], ["field","value"], ["field":"F","value":"v","replaceEmpty":"b"]),
    function!("round", Transform, ["field"], ["field"], ["field":"f","as":"s","how":"s"]),
    function!("if", Transform, ["condition"], ["condition","then","else"], ["condition":"e","then":"e","else":"e","as":"s"]),
    function!("array:contains", Filter, ["array"], ["array","value"], ["array":"f","value":"s"], "cql:function:array.contains"),
    function!("array:length", Transform, ["array"], ["array"], ["array":"f","as":"s"], "cql:function:array.length"),
    function!("array:eval", Transform, ["array"], ["array","function"], ["array":"y","asArray":"y","function":"u","var":"s"], "cql:function:array.eval"),
    function!("array:filter", Transform, ["array"], ["array","function"], ["array":"y","asArray":"y","function":"u","var":"s"], "cql:function:array.filter"),
    function!("objectArray:eval", Transform, ["array"], ["array","asArray","function"], ["array":"y","asArray":"y","function":"u","var":"s"], "cql:function:objectArray.eval"),
    function!("objectArray:exists", Filter, ["array"], ["array","condition"], ["array":"y","condition":"u","var":"s"], "cql:function:objectArray.exists"),
    function!("join", Filter, ["query"], ["query","field"], ["query":"q","field":"F","key":"F","include":"F","mode":"s","limit":"i","max":"i","start":"t","end":"t","view":"s","repo":"s","live":"b"]),
    function!("defineTable", Definition, ["query"], ["name","query","include"], ["name":"s","query":"q","include":"F","start":"t","end":"t","view":"s"]),
    function!("match", Filter, ["file"], ["file","field"], ["file":"s","table":"s","field":"F","column":"F","include":"F","strict":"b","ignoreCase":"b","nrows":"l","glob":"b","mode":"s"]),
    function!("asn", Transform, ["field"], [], ["field":"f","as":"s"]),
    function!("ipLocation", Transform, ["field"], [], ["field":"f","as":"s"]),
    function!("ioc:lookup", Filter, ["field"], ["field","type"], ["field":"F","type":"s","confidenceThreshold":"s","include":"s[]","prefix":"s","strict":"b"], "cql:function:ioc.lookup"),
    function!("selfJoinFilter", Filter, ["field"], ["field","where"], ["field":"F","where":"q[]","prefilter":"b"]),
    function!("correlate", Correlation, ["query"], ["query"], ["query":"Q","sequence":"b","within":"d","globalConstraints":"F","sequenceBy":"F","root":"s","maxPerRoot":"i","iterationLimit":"i","jitterTolerance":"d","includeConstraintValues":"b","includeMatchesOnceOnly":"b","aggregation":"Q[]"]),
    function!("bucket", Aggregate, ["span"], [], ["field":"F","function":"g","span":"s","buckets":"i","limit":"i","minSpan":"s","timezone":"s","unit":"S"]),
    function!("timeChart", Aggregate, ["series"], [], ["series":"f","function":"g","span":"s","buckets":"i","limit":"i","minSpan":"s","timezone":"s","unit":"S"]),
    function!("session", Aggregate, ["function"], [], ["function":"g","maxpause":"d"]),
    function!("series", Aggregate, ["collect"], ["collect"], ["collect":"F","maxpause":"d","maxduration":"d","startmatch":"q","endmatch":"q","separator":"s","memlimit":"s"]),
    function!("neighbor", Aggregate, ["include"], ["include"], ["include":"F","direction":"s","distance":"i","prefix":"s"]),
    function!("readFile", Source, ["file"], ["file"], ["file":"S","table":"S","include":"F","limit":"i"]),
    function!("findTimestamp", Transform, [], [], ["addErrors":"b","as":"s","field":"f","timezone":"s","timezoneField":"f","timezoneAs":"s"]),
    function!("createEvents", Source, ["rawstring"], ["rawstring"], ["rawstring":"s[]"]),
];

/// The older form of reverseDns() is an aggregate that keeps at most `limit` events.
static RDNS: Function = function!("rdns", Aggregate, ["field"], ["field"], ["as":"s","field":"f","limit":"i","server":"s"], "cql:function:reverseDns");

pub fn function(name: &str) -> Option<&'static Function> {
    if name.eq_ignore_ascii_case(RDNS.name) {
        return Some(&RDNS);
    }
    let name = legacy_function(name).map_or(name, |(_, canonical)| canonical);
    FUNCTIONS.iter().find(|f| f.name.eq_ignore_ascii_case(name))
}

pub fn search(term: &str, limit: usize, full: bool) -> Vec<serde_json::Value> {
    let needle = term
        .strip_prefix("cql:function:")
        .and_then(function)
        .map(|f| f.reference_id)
        .unwrap_or(term)
        .to_lowercase();
    let mut matches = records()
        .iter()
        .filter(|r| {
            format!("{} {} {}", r.id, r.title, r.body)
                .to_lowercase()
                .contains(&needle)
        })
        .collect::<Vec<_>>();
    matches.sort_by_key(|r| !r.id.eq_ignore_ascii_case(&needle));
    matches.into_iter().take(limit.min(250)).map(|r| {
        if full { serde_json::to_value(r).expect("record serializes") }
        else { serde_json::json!({"id":r.id,"title":r.title,"topic":r.topic,"sources":r.sources,"supported":r.id.strip_prefix("cql:function:").and_then(function).is_some() || FUNCTIONS.iter().any(|f|f.reference_id == r.id)}) }
    }).collect()
}

pub fn standard(name: &str, term: &str, limit: usize) -> (Vec<serde_json::Value>, usize) {
    let data = match name {
        "cps" => include_str!("../data/corpus/standards/cps.jsonl"),
        "ecs" => include_str!("../data/corpus/standards/ecs.jsonl"),
        _ => return (vec![], 0),
    };
    let needle = term.to_lowercase();
    let mut out = Vec::new();
    for line in data.lines().filter(|s| !s.trim().is_empty()) {
        let record: serde_json::Value =
            serde_json::from_str(line).expect("bundled standards are verified");
        if name == "cps" {
            if record.to_string().to_lowercase().contains(&needle) {
                let mut record = record;
                record["evidence"] =
                    serde_json::json!("documented standard; not deployment observation");
                out.push(record);
            }
        } else if let Some(fields) = record["fields"].as_array() {
            for field in fields.iter().filter(|f| {
                f.as_str()
                    .is_some_and(|s| s.to_lowercase().contains(&needle))
            }) {
                out.push(serde_json::json!({"standard":"ecs","version":record["version"],"path":field,"field_set":record["field_set"],"provenance_ids":record["provenance_ids"],"evidence":"documented standard; not deployment observation"}));
            }
        }
    }
    out.sort_by_key(|record| {
        !record["path"]
            .as_str()
            .is_some_and(|path| path.eq_ignore_ascii_case(term))
    });
    let total = out.len();
    out.truncate(limit);
    (out, total)
}
