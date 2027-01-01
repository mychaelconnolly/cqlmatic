//! Application use cases: explicit context in, structured assessments out.
use crate::{
    contracts::*,
    environment::{self, Observation, Pack, observation},
    inventory::{
        FieldObservation, InventoryHint, LastEventStatus, QueryObservation, UnverifiedFieldLead,
    },
    language::{self, ast::*},
};
use std::borrow::Cow;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;

#[derive(Clone, Copy)]
pub struct GroundingEvidence<'a> {
    pub environment: &'a EnvironmentId,
    pub active_pack: Option<&'a Pack>,
    pub query_observations: &'a [QueryObservation],
    /// Searches a client hook passed to `env capture`, reported as their own kind of basis.
    pub captured_observations: &'a [QueryObservation],
    pub capabilities: Option<crate::capability::CapabilityEvidence<'a>>,
    pub inventory: Option<&'a crate::inventory::InventoryState>,
}

pub fn generate(request: GenerateRequest, pack: Option<&Pack>) -> Analysis {
    generate_with_evidence(request, pack, None)
}

pub fn generate_with_evidence(
    request: GenerateRequest,
    pack: Option<&Pack>,
    evidence: Option<GroundingEvidence<'_>>,
) -> Analysis {
    let mut result = Analysis::failed(
        request.id.clone(),
        Diagnostic::error("INTERNAL", "Analysis did not complete."),
    );
    result.grounding.policy = (&request.context).into();
    if request.schema_version != 1 {
        result.diagnostics = vec![Diagnostic::error(
            "REQUEST_VERSION",
            "Only schema_version=1 is supported.",
        )];
        return result;
    }
    let (path, plan) = match &request.input {
        GenerateInput::Plan { plan } => ("plan", Ok(plan.clone())),
        GenerateInput::Recipe { request } => ("recipe", Ok(language::plan::recipe(request))),
        GenerateInput::English { text, source } => {
            ("english", language::english::interpret(text, source))
        }
    };
    result.interpretation.path = path.into();
    result.diagnostics.clear();
    let plan = match plan {
        Ok(p) => p,
        Err(d) => {
            result.outcome = if d.is_unsupported() {
                Outcome::Unsupported
            } else {
                Outcome::NeedsContext
            };
            result.diagnostics.push(d);
            return result;
        }
    };
    result.interpretation.plan = Some(plan.clone());
    let pipeline = match language::plan::lower(&plan) {
        Ok(q) => q,
        Err(d) => {
            result.outcome = if d.is_unsupported() {
                Outcome::Unsupported
            } else {
                Outcome::Invalid
            };
            result.validation.status = if result.outcome == Outcome::Unsupported {
                Acceptance::Unknown
            } else {
                Acceptance::Rejected
            };
            result.diagnostics.push(d);
            return result;
        }
    };
    let query = pipeline.render();
    let parsed = match language::parser::parse(&query) {
        Ok(q) => q,
        Err(e) => {
            result.outcome = if e.unsupported {
                Outcome::Unsupported
            } else {
                Outcome::Invalid
            };
            result.validation.status = if e.unsupported {
                Acceptance::Unknown
            } else {
                Acceptance::Rejected
            };
            result.diagnostics.push(e.diagnostic);
            return result;
        }
    };
    let (result, held_back, _) = finish(
        result,
        &parsed,
        &query,
        &request.context,
        pack,
        evidence,
        CheckOptions::default(),
    );
    // A typed plan carries no comments, so nothing in a generated query accepts a warning.
    settle(result, &query, &[], true, held_back)
}
pub fn check(request: CheckRequest, pack: Option<&Pack>) -> Analysis {
    check_with_evidence(request, pack, None)
}

pub fn check_with_evidence(
    request: CheckRequest,
    pack: Option<&Pack>,
    evidence: Option<GroundingEvidence<'_>>,
) -> Analysis {
    check_inner(request, pack, evidence, CheckOptions::default())
}

/// Used by the CLI after its pack readers validate the primary and active packs.
#[doc(hidden)]
pub fn check_with_validated_packs(
    request: CheckRequest,
    pack: Option<&Pack>,
    evidence: Option<GroundingEvidence<'_>>,
    batch: Option<&CheckBatch<'_>>,
) -> Analysis {
    check_inner(
        request,
        pack,
        evidence,
        CheckOptions {
            packs_validated: true,
            batch,
            ..CheckOptions::default()
        },
    )
}

/// Checks a query using a pack and inventory observations already validated in this invocation.
#[doc(hidden)]
pub fn check_with_prevalidated_evidence<'a>(
    request: CheckRequest,
    guard: Option<&'a environment::GuardPack>,
    evidence: Option<GroundingEvidence<'a>>,
) -> Analysis {
    check_guard_with_window(request, guard, evidence, None)
}

#[doc(hidden)]
pub fn check_guard_with_window<'a>(
    request: CheckRequest,
    guard: Option<&'a environment::GuardPack>,
    mut evidence: Option<GroundingEvidence<'a>>,
    search_window: Option<(&str, Option<&str>)>,
) -> Analysis {
    let pack = guard.map(|g| &g.pack);
    if let Some(e) = &mut evidence {
        e.active_pack = pack;
    }
    check_inner(
        request,
        pack,
        evidence,
        CheckOptions {
            packs_validated: true,
            batch: None,
            borrowed: &[],
            prevalidated: Some(guard.map_or(&[], |g| g.fields.as_slice())),
            window_ms: search_window
                .and_then(|(start, end)| language::validate::search_window_ms(start, end)),
        },
    )
}

#[derive(Clone, Copy, Default)]
struct CheckOptions<'a, 'map> {
    borrowed: &'a [language::validate::ReplacedStep],
    batch: Option<&'a CheckBatch<'map>>,
    packs_validated: bool,
    prevalidated: Option<&'a [Vec<environment::LegacyField>]>,
    window_ms: Option<u128>,
}

fn check_inner(
    request: CheckRequest,
    pack: Option<&Pack>,
    evidence: Option<GroundingEvidence<'_>>,
    options: CheckOptions<'_, '_>,
) -> Analysis {
    let begin = |id| {
        let mut result = Analysis::failed(
            id,
            Diagnostic::error("INTERNAL", "Analysis did not complete."),
        );
        result.grounding.policy = (&request.context).into();
        if request.schema_version != 1 {
            result.diagnostics = vec![Diagnostic::error(
                "REQUEST_VERSION",
                "Only schema_version=1 is supported.",
            )];
        } else {
            result.diagnostics.clear();
            result.interpretation.path = "check".into();
        }
        result
    };
    let mut result = begin(request.id);
    if request.schema_version != 1 {
        return result;
    }
    let parsed = if options.prevalidated.is_some() {
        language::parser::parse_with_line_comments(&request.query)
            .map(|(pipeline, comments)| (pipeline, comments, Vec::new()))
    } else {
        language::parser::parse_for_check(&request.query, &request.parameters)
    };
    match parsed {
        Ok((pipeline, line_comments, notes)) => {
            let run =
                |result, pipeline: &Pipeline, borrowed: &[language::validate::ReplacedStep]| {
                    finish(
                        result,
                        pipeline,
                        &request.query,
                        &request.context,
                        pack,
                        evidence,
                        CheckOptions {
                            borrowed,
                            ..options
                        },
                    )
                };
            let (mut result, mut held_back, replacements) = run(result, &pipeline, &[]);
            // Only a diagnosed command can interrupt filter facts. Accepting its warning
            // explicitly asks for the original CQL reading of the words and comparisons.
            if !replacements.is_empty()
                && result.diagnostics.iter().any(|d| {
                    matches!(
                        d.code.as_str(),
                        "CQL_UNMAPPED_FIELD" | "CQL_FILTER_CONTRADICTION" | "CQL_OR_NO_EFFECT"
                    )
                })
            {
                let mut diagnostics = Cow::Borrowed(&result.diagnostics);
                if !line_comments.is_empty() {
                    answer_blocking_warnings(
                        diagnostics.to_mut(),
                        &request.query,
                        &line_comments,
                        vec![],
                    );
                }
                let mut borrowed: Vec<_> = replacements
                    .into_iter()
                    .filter(|step| {
                        !step.keeps_filter
                            && diagnostics
                                .iter()
                                .any(|d| step.is_primary(d) && d.severity != Severity::Info)
                    })
                    .collect();
                borrowed.sort_unstable_by_key(|step| step.start());
                if !borrowed.is_empty() {
                    let parameters = options
                        .prevalidated
                        .is_none()
                        .then_some(&request.parameters);
                    let adjusted = diagnostics
                        .iter()
                        .any(|d| d.code == "CQL_OR_NO_EFFECT")
                        .then(|| {
                            language::parser::after_commands(&request.query, parameters, &borrowed)
                        })
                        .flatten();
                    (result, held_back, _) = run(
                        begin(result.id.take()),
                        adjusted.as_ref().unwrap_or(&pipeline),
                        &borrowed,
                    );
                }
            }
            if options.prevalidated.is_none() {
                for diagnostic in &mut result.diagnostics {
                    if diagnostic.code == "CQL_UNSUPPORTED_PARAMETER" {
                        diagnostic
                            .message
                            .push_str(" Or pass --param NAME=VALUE to check.");
                    }
                }
            }
            result.diagnostics.extend(notes);
            settle(result, &request.query, &line_comments, false, held_back)
        }
        Err(e) => {
            result.outcome = if e.unsupported {
                Outcome::Unsupported
            } else {
                Outcome::Invalid
            };
            result.validation.status = if e.unsupported {
                Acceptance::Unknown
            } else {
                Acceptance::Rejected
            };
            result.diagnostics.push(e.diagnostic);
            result
        }
    }
}

fn target_requirements(
    pipeline: &Pipeline,
    selected_environment: Option<&EnvironmentId>,
    evidence: Option<crate::capability::CapabilityEvidence<'_>>,
) -> Vec<Diagnostic> {
    use crate::capability::{self, CaseId, ResourceBindings};
    use crate::catalog::{VERSIONED_FORMS, VersionChange};
    const OLDEST_NOTED_VERSION: [u32; 3] = [1, 236, 0];
    const OLDEST_RECENT_VERSION: [u32; 3] = [1, 267, 0];
    struct Notices<'a> {
        selected_view: Option<&'a str>,
        evidence: Option<capability::CapabilityEvidence<'a>>,
        remote: bool,
        qualified: BTreeMap<CaseId, Option<capability::QualifiedCapability>>,
        diagnostics: BTreeMap<String, Diagnostic>,
    }
    fn note(code: &str, message: String) -> Diagnostic {
        let mut diagnostic = Diagnostic::warning(code, message);
        diagnostic.severity = Severity::Info;
        diagnostic
    }
    fn observed(message: String) -> Diagnostic {
        note("CQL_TARGET_OBSERVED", message)
    }
    impl Notices<'_> {
        fn notice(&mut self, key: String, diagnostic: Diagnostic) {
            // One observed form cannot waive an unqualified sibling's prerequisite.
            if self.diagnostics.get(&key).is_none_or(|previous| {
                previous.code == "CQL_TARGET_OBSERVED" && diagnostic.code != "CQL_TARGET_OBSERVED"
            }) {
                self.diagnostics.insert(key, diagnostic);
            }
        }
        fn call(&mut self, call: &Call, target: Option<&str>, scalar: bool) {
            let Some(resolved) = crate::catalog::resolve(call) else {
                return;
            };
            let spec = resolved.function;
            let case = match spec.name {
                "array:union" => Some(CaseId::ArrayUnion),
                "array:intersection" => Some(CaseId::ArrayIntersection),
                "array:reduceRow" => Some(CaseId::ArrayReduceRow),
                "array:reduceColumn" => Some(CaseId::ArrayReduceColumn),
                _ => None,
            }
            .filter(|case| {
                !self.remote && resolved.diagnostics.is_empty() && case.matches_call(call)
            });
            let qualified = case
                .and_then(|case| {
                    self.evidence
                        .filter(|e| target.is_none_or(|t| t == e.environment.view))
                        .and_then(|e| {
                            // Eligibility precedes the cache: remote and unqualified calls cannot inherit it.
                            self.qualified
                                .entry(case)
                                .or_insert_with(|| {
                                    capability::qualify(e, case, ResourceBindings::None {})
                                        .ok()
                                        .flatten()
                                })
                                .as_ref()
                        })
                })
                .cloned();
            for requirement in spec
                .requirements()
                .iter()
                .filter(|r| r.applies(&resolved.arguments))
            {
                let key = format!("{}:{}:{target:?}", spec.name, requirement.note);
                let diagnostic = if let Some(qualified) = &qualified {
                    observed(format!(
                        "{}: this form was observed available at {}; evidence expires at {}. Target and execution context are caller-attested.",
                        spec.name, qualified.observed_at, qualified.expires_at
                    ))
                } else {
                    let remediation = if case.is_none() {
                        "Verify the prerequisite on the selected target; no automated capability case covers this form."
                    } else if target.is_some_and(|target| self.selected_view != Some(target)) {
                        "Verify the prerequisite on the queried view, or analyze it with capability evidence from a matching selected target."
                    } else {
                        "Run the optional capability check for this form or verify the prerequisite."
                    };
                    note(
                        "CQL_TARGET_REQUIREMENT",
                        format!(
                            "{} requires this prerequisite: {} Availability has not been confirmed for the selected target. {remediation}",
                            spec.name, requirement.note
                        ),
                    )
                };
                self.notice(key, diagnostic);
            }
            if let Some(entry) = crate::catalog::scope_entry(spec.name) {
                let form_conditions = entry["forms"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(
                        |form| match (spec.name, form["id"].as_str().unwrap_or("")) {
                            ("wildcard", "expression") => scalar,
                            ("rename", "field_pairs") => {
                                matches!(resolved.arguments.get("field"), Some(Value::Array(_)))
                            }
                            ("cidr", "lookup_subnets") => resolved.arguments.contains_key("file"),
                            ("drop", "field_patterns") => resolved.arguments.contains_key("mode"),
                            (
                                "readPersistedAggregation" | "persistedAggregationTable",
                                "selected_fields",
                            ) => resolved.arguments.contains_key("include"),
                            ("worldMap", "ip_input") => resolved.arguments.contains_key("ip"),
                            _ => false,
                        },
                    )
                    .flat_map(|form| form["conditions"].as_array().into_iter().flatten());
                let versioned_form = VERSIONED_FORMS
                    .iter()
                    .filter(|(name, _, _)| *name == spec.name)
                    .filter_map(|(_, version, change)| match change {
                        VersionChange::ArgumentIntroduced(argument)
                            if resolved.arguments.contains_key(*argument) =>
                        {
                            Some((*version, *argument))
                        }
                        _ => None,
                    })
                    .max_by_key(|(version, _)| version_key(version));
                let mut highest_version = versioned_form.map(|(version, _)| version);
                for condition in entry["conditions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .chain(form_conditions)
                {
                    let kind = condition["kind"].as_str().unwrap_or("");
                    let value = condition["value"].as_str().unwrap_or("");
                    if !matches!(kind, "lifecycle" | "minimum_version" | "resource")
                        || kind == "resource" && !spec.requirements().is_empty()
                    {
                        continue;
                    }
                    if kind == "minimum_version" {
                        if highest_version
                            .is_none_or(|current| version_key(value) > version_key(current))
                        {
                            highest_version = Some(value);
                        }
                        continue;
                    }
                    let key = format!("{}:{kind}:{value}:{target:?}", spec.name);
                    let diagnostic = if kind == "lifecycle" {
                        Diagnostic::warning(
                            "CQL_FUNCTION_LIFECYCLE",
                            format!(
                                "{} is {value}; {}",
                                spec.name,
                                condition["reason"]
                                    .as_str()
                                    .unwrap_or("verify the documented usage restrictions")
                            ),
                        )
                    } else {
                        note(
                            "CQL_TARGET_REQUIREMENT",
                            format!(
                                "{} requires {value}; verify the existing resource and access on the selected target.",
                                spec.name
                            ),
                        )
                    };
                    self.notice(key, diagnostic);
                }
                if let Some(value) = highest_version
                    && version_key(value) > OLDEST_NOTED_VERSION
                {
                    let key = if case.is_some() {
                        format!("{}:minimum_version:{target:?}", spec.name)
                    } else {
                        format!("{}:minimum_version", spec.name)
                    };
                    if let Some(qualified) = &qualified {
                        if spec.requirements().is_empty() {
                            self.notice(
                                key,
                                observed(format!(
                                    "{}: this form was observed available at {}; evidence expires at {}.",
                                    spec.name, qualified.observed_at, qualified.expires_at
                                )),
                            );
                        }
                    } else {
                        let diagnostic = if version_key(value) > OLDEST_RECENT_VERSION {
                            let form = versioned_form
                                .filter(|(version, _)| version_key(version) == version_key(value))
                                .map_or_else(
                                    || spec.name.to_owned(),
                                    |(_, argument)| format!("{}({argument}=...)", spec.name),
                                );
                            Diagnostic::warning(
                                "CQL_TARGET_REQUIREMENT",
                                format!(
                                    "{form} needs version {} or newer. Check the version of your search platform.",
                                    value
                                        .strip_suffix(".0")
                                        .filter(|v| v.contains('.'))
                                        .unwrap_or(value)
                                ),
                            )
                        } else {
                            note(
                                "CQL_TARGET_REQUIREMENT",
                                format!(
                                    "{}: target platform version is unverified (documented from version {value}); no mismatch is known.",
                                    spec.name
                                ),
                            )
                        };
                        let replace = self.diagnostics.get(&key).is_none_or(|previous| {
                            previous.code == "CQL_TARGET_OBSERVED"
                                || previous
                                    .message
                                    .split_once("(documented from version ")
                                    .and_then(|(_, rest)| rest.split_once(')'))
                                    .or_else(|| {
                                        previous
                                            .message
                                            .split_once(" needs version ")
                                            .and_then(|(_, rest)| rest.split_once(" or newer"))
                                    })
                                    .is_some_and(|(prev, _)| version_key(value) > version_key(prev))
                        });
                        if replace {
                            self.diagnostics.insert(key, diagnostic);
                        }
                    }
                }
            }
            let nested_target = resolved
                .arguments
                .get("view")
                .and_then(|v| v.text())
                .or(target);
            let enclosing_evidence = self.evidence;
            let enclosing_remote = self.remote;
            if spec.name == "remoteTable" {
                self.evidence = None;
                self.remote = true;
            }
            for argument in &call.args {
                self.value(&argument.value, nested_target);
            }
            self.evidence = enclosing_evidence;
            self.remote = enclosing_remote;
        }
        fn value(&mut self, value: &Value, target: Option<&str>) {
            match value {
                Value::Call(call) => self.call(call, target, true),
                Value::Array(values) => {
                    for value in values {
                        self.value(value, target);
                    }
                }
                Value::Query { pipeline, .. } => self.pipeline(pipeline, target),
                Value::Binary { left, right, .. } => {
                    self.value(left, target);
                    self.value(right, target);
                }
                Value::Unary { value, .. } => self.value(value, target),
                _ => {}
            }
        }
        fn filter(&mut self, filter: &Filter, target: Option<&str>) {
            match filter {
                Filter::Call(call) => self.call(call, target, false),
                Filter::And(filters) | Filter::Or(filters) => {
                    for filter in filters {
                        self.filter(filter, target);
                    }
                }
                Filter::Not(filter) => self.filter(filter, target),
                _ => {}
            }
        }
        fn pipeline(&mut self, pipeline: &Pipeline, target: Option<&str>) {
            let semantic_steps: Vec<_> = pipeline.steps.iter().map(Step::semantic).collect();
            for step in semantic_steps.iter() {
                let step = step.as_ref();
                match step {
                    Step::Call(call) => self.call(call, target, false),
                    Step::Assign { value, .. } => self.value(value, target),
                    Step::Filter(filter) => self.filter(filter, target),
                    Step::Case(branches) => {
                        for branch in branches {
                            self.pipeline(branch, target);
                        }
                    }
                    Step::Match { arms, .. } => {
                        for (_, branch) in arms {
                            self.pipeline(branch, target);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    let mut notices = Notices {
        selected_view: selected_environment.map(|environment| environment.view.as_str()),
        evidence,
        remote: false,
        qualified: BTreeMap::new(),
        diagnostics: BTreeMap::new(),
    };
    notices.pipeline(pipeline, None);
    notices.diagnostics.into_values().collect()
}

fn inventory_requirements(query: &str) -> Result<Vec<Requirement>, Diagnostic> {
    let pipeline = language::parser::parse(query).map_err(|error| error.diagnostic)?;
    let report = language::validate::validate(&pipeline, query);
    if let Some(error) = report
        .diagnostics
        .into_iter()
        .find(|d| d.severity == Severity::Error)
    {
        return Err(error);
    }
    Ok(requirements(
        &pipeline,
        query,
        None,
        &Context::default(),
        false,
        &[],
        &mut Grounding::default(),
        &[],
    )
    .reads)
}

/// A direct deployment input read from ordered query flow analysis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryInputField {
    pub field: String,
    pub scope: Scope,
    pub uncertain_source: bool,
    pub relaxed_type: bool,
}

/// Returns direct deployment input fields read by `pipeline`, preserving genuine reads
/// before overwrite while excluding produced, conditional, dropped/unavailable, built-in,
/// wildcard, and dynamically enriched/unverified outputs.
pub fn query_input_fields(
    pipeline: &Pipeline,
    query: &str,
    repository: Option<&str>,
) -> Vec<QueryInputField> {
    let mut seen = BTreeSet::new();
    let mut inputs = Vec::new();
    let reads = requirements(
        pipeline,
        query,
        repository.map(str::to_owned),
        &Context::default(),
        false,
        &[],
        &mut Grounding::default(),
        &[],
    )
    .reads;
    for r in reads {
        if !r.is_direct_deployment_input()
            || r.unverified_output
            || r.target.as_deref() != repository
            || r.field.contains(['*', '?'])
            || language::plan::checked_field(&r.field).is_err()
        {
            continue;
        }
        let scope = Scope {
            repo: r.scope.repo,
            type_: r.scope.type_,
            event: None,
        };
        let key = (
            r.field.clone(),
            scope.repo.clone(),
            scope.type_.clone(),
            r.uncertain_source,
            r.relaxed_type,
        );
        if seen.insert(key) {
            inputs.push(QueryInputField {
                field: r.field,
                scope,
                uncertain_source: r.uncertain_source,
                relaxed_type: r.relaxed_type,
            });
        }
    }
    inputs
}

pub fn unverified_leads(query: &str) -> Result<Vec<UnverifiedFieldLead>, Diagnostic> {
    let mut leads = BTreeMap::new();
    for r in inventory_requirements(query)? {
        if !r.is_direct_deployment_input()
            || r.uncertain_source
            || r.target.is_some()
            || (r.scope.repo.is_none() && r.scope.type_.is_none())
        {
            continue;
        }
        let source = Scope {
            event: None,
            ..r.scope
        };
        let key = (source.repo.clone(), source.type_.clone(), r.field.clone());
        leads.insert(
            key,
            UnverifiedFieldLead {
                source,
                field: r.field,
            },
        );
        if leads.len() > 1000 {
            return Err(Diagnostic::error(
                "CQL_LEAD_BUDGET",
                "Query input fields exceed the 1000-lead inventory limit.",
            ));
        }
    }
    Ok(leads.into_values().collect())
}

/// Suggestions retain exact input scopes; they are never observation evidence.
pub fn inventory_hints(query: &str) -> Result<Vec<InventoryHint>, Diagnostic> {
    let leads = unverified_leads(query)?;
    let pipeline = language::parser::parse(query).map_err(|error| error.diagnostic)?;
    let mut hints: BTreeMap<_, BTreeSet<String>> = BTreeMap::new();
    let mut flow = Flow::default();
    constrain(&mut flow, &pipeline.steps, false);
    if !flow.uncertain_source && (flow.scope.repo.is_some() || flow.scope.type_.is_some()) {
        hints.insert((flow.scope.repo, flow.scope.type_), BTreeSet::new());
    }
    for lead in leads {
        hints
            .entry((lead.source.repo, lead.source.type_))
            .or_default()
            .insert(lead.field);
    }
    Ok(hints
        .into_iter()
        .map(|((repo, type_), fields)| InventoryHint {
            source: Scope {
                repo,
                type_,
                event: None,
            },
            fields: fields.into_iter().collect(),
        })
        .collect())
}

pub fn uncredited_observation_fields(
    query: &str,
    fields: &[FieldObservation],
) -> Result<Vec<String>, Diagnostic> {
    let positive: BTreeSet<_> = fields
        .iter()
        .filter(|field| field.positive_rows > 0)
        .map(|field| field.field.as_str())
        .collect();
    let missing: BTreeSet<_> = inventory_requirements(query)?
        .into_iter()
        .filter(|r| {
            r.is_direct_deployment_input()
                && !r.array
                && r.target.is_none()
                && !positive.contains(r.field.as_str())
        })
        .map(|r| r.field)
        .collect();
    Ok(missing.into_iter().collect())
}

fn is_builtin_field(field: &str) -> bool {
    matches!(
        field,
        "#repo" | "#type" | "@timestamp" | "@rawstring" | "@timestamp.nanos"
    )
}

/// Warnings that name a specific defect in the query, or a source or field the map has no
/// evidence for. Each one leaves the outcome `needs-fix` until the query is fixed or a
/// `// cqlmatic accept CODE: why the query is right` comment in it accepts that code.
pub const BLOCKING_DEFECT_CODES: &[&str] = &[
    "CQL_DROPPED_FIELD",
    "CQL_ARRAY_NO_OUTPUT",
    "CQL_ARRAY_OLD_ELEMENTS",
    "CQL_ARRAY_OUTPUT",
    "CQL_WHERE_CLAUSE_FIELD",
    "CQL_TEXT_ARITHMETIC",
    "CQL_TRUTH_OPERAND",
    "CQL_TEXT_ORDER",
    "CQL_MODULO_SPACING",
    "CQL_OPERATOR_SPACING",
    "CQL_CONSTANT_TEST",
    "CQL_COALESCE_TEXT",
    "CQL_SPLIT_SEPARATOR",
    "CQL_TIMESTAMP_SECONDS",
    "CQL_SENSOR_TIME_UNITS",
    "CQL_FUTURE_TIME",
    "CQL_UNUSED_LOWER",
    "CQL_UNUSED_TRANSFORM",
    "CQL_PARSEINT_RADIX",
    "CQL_TEXT_AGGREGATE",
    "CQL_DISTANCE_CAP",
    "CQL_DYNAMIC_FIELD_TARGET",
    "CQL_DEFAULT_OUTPUT",
    "CQL_ARGUMENT_RANGE",
    "CQL_UNEXPORTED_FIELD",
    "CQL_SORT_HEAD",
    "CQL_TOP_REST_LABEL",
    "CQL_DEFAULT_ROW_LIMIT",
    "CQL_TAIL_WITHOUT_TIMESTAMP",
    "CQL_JOIN_MAX",
    "CQL_MATCH_NROWS",
    "CQL_CORRELATION_SEQUENCE_BY",
    "CQL_TIME_BUCKET_SERIES_LIMIT",
    "CQL_TIME_BUCKET_SPAN_CHANGED",
    "CQL_ALIAS_COLLISION",
    "CQL_PAIRED_ROWS",
    "CQL_REGEX_PATH_ESCAPE",
    "CQL_REGEX_POSIX_CLASS",
    "CQL_REGEX_CAPTURE_TEXT",
    "CQL_REGEX_REPETITION_BOUNDS",
    "CQL_REGEX_CAPTURE_COMPATIBILITY",
    "CQL_STRING_ESCAPE_CONTROL",
    "CQL_UNARY_PLUS",
    "CQL_NEGATION_NO_EFFECT",
    "CQL_SOURCE_DISCARDS_INPUT",
    "CQL_SYNTHETIC_FIELD_BEFORE_PARSE",
    "CQL_SQL_STATEMENT",
    "CQL_FIELD_EXISTS_TEXT",
    "CQL_OPERATOR_TEXT",
    "CQL_COMMENT_TEXT",
    "CQL_CASE_FALLBACK",
    "CQL_NULL_TEXT",
    "CQL_EXPRESSION_UNIT",
    "CQL_TIME_FORMAT_LITERAL",
    "CQL_TIMESTAMP_ZONE_OVERRIDE",
    "CQL_SUBSTRING_POSITION",
    "CQL_UNIT_PREFIX",
    "CQL_PREFIX_DOT",
    "CQL_PERCENTILE_FRACTION",
    "CQL_CHART_UNIT",
    "CQL_FIELD_LITERAL",
    "CQL_REVERSED_FILTER",
    "CQL_STAR_FIELD",
    "CQL_EMPTY_GROUP_KEYS",
    "CQL_FILTER_CONTRADICTION",
    "CQL_FILTER_NO_EFFECT",
    "CQL_OR_NO_EFFECT",
    "CQL_WEEKDAY_NAME",
    "CQL_TEXT_NEVER_WRITTEN",
    "CQL_UNREACHABLE_BRANCH",
    "CQL_PATTERN_AS_TEXT",
    "CQL_FIELD_COMPARE_LITERAL",
    "CQL_FILTER_GLUED_TEXT",
    "CQL_BARE_FUNCTION_NAME",
    "CQL_UNNAMED_LIST_OPTION",
    "CQL_CONCAT_SEPARATOR",
    "CQL_BARE_COMMAND_WORD",
    "CQL_FOREIGN_STEP",
    "CQL_EMPTY_STAGE",
    "CQL_UNMAPPED_FIELD",
    "CQL_UNMAPPED_SOURCE",
    "CQL_TIMESTAMP_ZONE_MISSING",
    "CQL_REPLACE_BACKSLASH_GROUP",
    "CQL_ARRAY_LITERAL_WILDCARD",
    "CQL_IN_COMMA_TEXT",
    "CQL_SPLIT_ARRAY_READ",
    "CQL_UNWRITTEN_MEMBER",
    "CQL_CIDR_PREFIX_MISSING",
    "CQL_EXPRESSION_WILDCARD",
    INVALID_ACCEPT,
];
const INVALID_ACCEPT: &str = "CQL_INVALID_ACCEPT";
const UNUSED_ACCEPT: &str = "CQL_UNUSED_ACCEPT";
const ACCEPTED_PREFIX: &str = "Accepted in the query (";
const MIN_ACCEPT_REASON: usize = 8;

/// Whether `diagnostic` is a blocking warning that the query has neither fixed nor accepted.
pub fn is_unanswered_blocking(diagnostic: &Diagnostic) -> bool {
    diagnostic.severity == Severity::Warning
        && BLOCKING_DEFECT_CODES.contains(&diagnostic.code.as_str())
}

/// Whether `diagnostic` is a blocking warning that a `// cqlmatic accept` comment accepted.
pub fn is_accepted_blocking(diagnostic: &Diagnostic) -> bool {
    diagnostic.severity == Severity::Info
        && BLOCKING_DEFECT_CODES.contains(&diagnostic.code.as_str())
        && diagnostic.message.starts_with(ACCEPTED_PREFIX)
}

/// Applies the query's `// cqlmatic accept CODE: why the query is right` comments to its
/// blocking warnings: an accepted warning becomes informational, an invalid directive blocks
/// with `CQL_INVALID_ACCEPT`, and a valid redundant directive warns with `CQL_UNUSED_ACCEPT`.
fn answer_blocking_warnings(
    diagnostics: &mut Vec<Diagnostic>,
    query: &str,
    line_comments: &[std::ops::Range<usize>],
    held_back: HeldBack,
) {
    struct Accept<'a> {
        code: &'a str,
        reason: &'a str,
        span: Span,
        used: bool,
    }
    // The text after a leading `word`, in any case, when `word` ends at one of `ends`.
    fn after<'a>(text: &'a str, word: &str, ends: &str) -> Option<&'a str> {
        let head = text.get(..word.len())?;
        let rest = &text[word.len()..];
        (head.eq_ignore_ascii_case(word)
            && rest
                .chars()
                .next()
                .is_none_or(|c| c.is_whitespace() || ends.contains(c)))
        .then_some(rest)
    }
    let mut accepts: Vec<Accept> = Vec::new();
    let mut invalid = Vec::new();
    for range in line_comments {
        let text = query[range.clone()].trim_start_matches('/').trim();
        let Some(rest) = after(text, "cqlmatic", "")
            .and_then(|rest| after(rest.trim_start(), "accept", ":"))
            .map(str::trim_start)
        else {
            continue;
        };
        let span = language::ast::span(query, range.start, range.end);
        let problem = match rest.split_once(':') {
            Some((code, reason))
                if !code.trim().is_empty()
                    && code
                        .trim()
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') =>
            {
                let (code, reason) = (code.trim(), reason.trim());
                if reason.chars().filter(|c| !c.is_whitespace()).count() < MIN_ACCEPT_REASON {
                    Some(format!(
                        "The reason for accepting {code} is too short; say why the query is right as written, in at least {MIN_ACCEPT_REASON} non-space characters."
                    ))
                } else if accepts.iter().any(|a| a.code == code) {
                    Some(format!("This repeats an earlier accept for {code}."))
                } else {
                    accepts.push(Accept {
                        code,
                        reason,
                        span,
                        used: false,
                    });
                    continue;
                }
            }
            _ => Some(format!(
                "Write it as // cqlmatic accept CODE: why the query is right (at least {MIN_ACCEPT_REASON} non-space characters)."
            )),
        };
        if let Some(problem) = problem {
            invalid.push((span, problem));
        }
    }
    // Accepting a finding says that the text is right as written, so what it held back applies.
    for (code, diagnostic) in held_back {
        if accepts.iter().any(|a| a.code == code)
            && diagnostics
                .iter()
                .any(|d| d.code == code && is_unanswered_blocking(d))
        {
            diagnostics.push(diagnostic);
        }
    }
    for diagnostic in diagnostics.iter_mut() {
        let optional_pipe =
            diagnostic.code == "CQL_EMPTY_STAGE" && diagnostic.severity == Severity::Info;
        if diagnostic.code == INVALID_ACCEPT
            || !optional_pipe && !is_unanswered_blocking(diagnostic)
        {
            continue;
        }
        if let Some(accept) = accepts.iter_mut().find(|a| a.code == diagnostic.code) {
            accept.used = true;
            if optional_pipe {
                continue;
            }
            diagnostic.severity = Severity::Info;
            diagnostic.message = format!(
                "{ACCEPTED_PREFIX}{}): {}",
                accept.reason, diagnostic.message
            );
        }
    }
    for (span, problem) in invalid {
        let mut diagnostic = Diagnostic::warning(
            INVALID_ACCEPT,
            format!("{problem} Remove or fix this cqlmatic accept comment."),
        );
        diagnostic.span = Some(Box::new(span));
        diagnostics.push(diagnostic);
    }
    for accept in accepts.into_iter().filter(|a| !a.used) {
        let code = accept.code;
        let problem = if code != INVALID_ACCEPT && BLOCKING_DEFECT_CODES.contains(&code) {
            format!(
                "No blocking {code} warning applies to this query, so there is nothing to accept."
            )
        } else {
            format!("{code} is not a warning that an accept comment can answer.")
        };
        let mut diagnostic = Diagnostic::warning(
            UNUSED_ACCEPT,
            format!("{problem} This accept comment is redundant and can be removed."),
        );
        diagnostic.span = Some(Box::new(accept.span));
        diagnostics.push(diagnostic);
    }
}

/// Answers blocking warnings from the query's accept comments, turns a result that would be
/// ready into `needs-fix` while one remains, and emits generated CQL only when ready.
fn settle(
    mut result: Analysis,
    query: &str,
    line_comments: &[std::ops::Range<usize>],
    emit_query: bool,
    held_back: HeldBack,
) -> Analysis {
    answer_blocking_warnings(&mut result.diagnostics, query, line_comments, held_back);
    if result.outcome == Outcome::Ready && result.diagnostics.iter().any(is_unanswered_blocking) {
        result.outcome = Outcome::NeedsFix;
        result.diagnostics.push(Diagnostic::error(
            "CQL_ANSWER_REQUIRED",
            if emit_query {
                "Change the generation request to fix each blocking warning, then generate again."
            } else {
                "Fix each blocking warning above and check again. Only if the query is right as written, add a line // cqlmatic accept CODE: why the query is right naming that warning's code and at least 8 non-space characters explaining why."
            },
        ));
    }
    if result.outcome == Outcome::Ready && emit_query {
        result.query = Some(query.into());
    }
    result
}

/// Findings that another finding answers, each with the code of that finding.
type HeldBack = Vec<(String, Diagnostic)>;

fn finish(
    mut result: Analysis,
    pipeline: &Pipeline,
    query: &str,
    context: &Context,
    pack: Option<&Pack>,
    evidence: Option<GroundingEvidence<'_>>,
    options: CheckOptions<'_, '_>,
) -> (Analysis, HeldBack, Vec<language::validate::ReplacedStep>) {
    let (dropped, unmapped, known_stars, explained_exports, unmapped_groups);
    let mut listed_reads = language::validate::ListedReads::new();
    (
        result.grounding,
        dropped,
        unmapped,
        known_stars,
        explained_exports,
        unmapped_groups,
    ) = ground(
        pipeline,
        query,
        context,
        pack,
        evidence,
        options,
        &mut listed_reads,
    );
    let typed = options.prevalidated.unwrap_or_default();
    let samples = OnceCell::new();
    let mapped_fields = OnceCell::new();
    let typed_names = OnceCell::new();
    let bound_pack = pack.filter(|_| result.grounding.conflicting.is_empty());
    let observed = |field: &str, pattern, any_source| {
        samples
            .get_or_init(|| {
                bound_pack
                    .map(|pack| sampled_text_patterns(pack, typed, pipeline))
                    .unwrap_or_default()
            })
            .get(field)
            .is_some_and(|kinds| {
                kinds.contains(&(pattern, true)) || any_source && kinds.contains(&(pattern, false))
            })
    };
    let mapped = |name: &str| {
        (matches!(name, "index" | "sourcetype")
            && (result.interpretation.path != "check"
                || context.confirmed_fields.iter().any(|field| field == name)))
            || bound_pack.is_some_and(|pack| {
                let identity = environment::measured_field_identity(name);
                if !typed.is_empty() {
                    let names = typed_names.get_or_init(|| {
                        let mut names = typed
                            .iter()
                            .flatten()
                            .map(|field| {
                                let tag = field.is_tag == Some(true) || field.path.starts_with('#');
                                (environment::canonical_field_path(&field.path, tag), tag)
                            })
                            .collect::<Vec<_>>();
                        names.sort_unstable();
                        names
                    });
                    return names.binary_search(&identity).is_ok();
                }
                let entries = match options.batch.filter(|b| std::ptr::eq(b.pack, pack)) {
                    Some(batch) => batch.field_paths().lookup(name),
                    None => mapped_fields
                        .get_or_init(|| FieldPaths::new(pack))
                        .lookup(name),
                };
                entries.iter().any(|&(_, i)| {
                    let field = &pack.data.fields[i];
                    let path = field["path"].as_str().expect("indexed path");
                    let tag = field["is_tag"] == true || path.starts_with('#');
                    (environment::canonical_field_path(path, tag), tag) == identity
                })
            })
    };
    let scoped_times = OnceCell::new();
    let all_times = OnceCell::new();
    let time_shape = |field: &str, any_source: bool| {
        let pack = bound_pack?;
        let samples = if any_source {
            &all_times
        } else {
            &scoped_times
        };
        samples
            .get_or_init(|| sampled_sensor_times(pack, typed, (!any_source).then_some(pipeline)))
            .get(field)
            .copied()
    };
    let report = language::validate::validate_with_evidence(
        pipeline,
        query,
        language::validate::Evidence {
            pattern_samples: (result.interpretation.path == "check").then_some(&observed),
            mapped_field: Some(&mapped),
            listed_reads: Some(&listed_reads),
            time_samples: Some(&time_shape),
            window_ms: options.window_ms,
            known_stars: Some(&known_stars),
            borrowed: options.borrowed,
        },
    );
    result.validation.status = report.status.clone();
    let mut held_back = HeldBack::new();
    for diagnostic in report.diagnostics {
        match report
            .replaced_steps
            .iter()
            .find(|step| step.answers(&diagnostic))
        {
            Some(step) => held_back.push((step.code.clone(), diagnostic)),
            None => result.diagnostics.push(diagnostic),
        }
    }
    if !explained_exports.is_empty() {
        let messages: BTreeMap<_, _> = explained_exports
            .into_iter()
            .map(|(field, start)| (language::validate::correlate_drop_message(&field), start))
            .fold(
                BTreeMap::<String, BTreeSet<usize>>::new(),
                |mut seen, (message, start)| {
                    seen.entry(message).or_default().insert(start);
                    seen
                },
            );
        result.diagnostics.retain(|diagnostic| {
            diagnostic.code != "CQL_DROPPED_FIELD"
                || diagnostic.span.as_ref().is_none_or(|span| {
                    messages
                        .get(&diagnostic.message)
                        .is_none_or(|starts| !starts.contains(&span.start))
                })
        });
    }
    let capability_evidence = evidence.and_then(|e| e.capabilities).filter(|e| {
        report.status == Acceptance::Accepted
            && evidence.is_some_and(|outer| outer.environment == e.environment)
            && context.execution_context_id.as_deref() == e.execution_context_id
            && context
                .environment
                .as_ref()
                .is_none_or(|target| target == e.environment)
            && pack.is_none_or(|pack| &pack.environment == e.environment)
            && result.grounding.conflicting.is_empty()
    });
    result.diagnostics.extend(target_requirements(
        pipeline,
        context
            .environment
            .as_ref()
            .or(pack.map(|pack| &pack.environment))
            .or(evidence.map(|evidence| evidence.environment)),
        capability_evidence,
    ));
    result.outcome = match report.status {
        Acceptance::Rejected => Outcome::Invalid,
        Acceptance::Unknown => Outcome::Unsupported,
        Acceptance::Accepted => {
            if !result.grounding.missing.is_empty()
                || !result.grounding.conflicting.is_empty()
                || !result.grounding.stale.is_empty()
            {
                Outcome::NeedsContext
            } else {
                Outcome::Ready
            }
        }
    };
    if result.outcome == Outcome::NeedsContext {
        result.diagnostics.push(Diagnostic::error("CQL_CONTEXT_REQUIRED","Resolve the missing, conflicting or stale grounding requirements; grounding.basis explains the evidence. Language acceptance remains separate."));
    }
    let mut record_kind_groups = BTreeMap::<&str, Vec<&str>>::new();
    for (key, evidence) in &result.grounding.basis {
        if evidence
            .split(" | ")
            .any(|basis| basis.starts_with("caller-attested query observation;"))
        {
            result.diagnostics.push(Diagnostic::warning(
                "CQL_QUERY_OBSERVATION",
                format!("{key}: {evidence}; exact query/result/target/window binding is caller-attested, not independent execution attestation."),
            ));
        }
        if evidence
            .split(" | ")
            .any(|basis| basis.starts_with("captured search observation;"))
        {
            let mut diagnostic = Diagnostic::warning(
                "CQL_CAPTURED_OBSERVATION",
                format!(
                    "{key}: {evidence}; the search and its result were passed on by a client hook, not independent execution attestation."
                ),
            );
            if !context.require_observed {
                diagnostic.severity = Severity::Info;
            }
            result.diagnostics.push(diagnostic);
        }
        if evidence
            .split(" | ")
            .any(|basis| basis.starts_with("observed with accepted partial coverage;"))
        {
            result.diagnostics.push(Diagnostic::warning(
                "CQL_PARTIAL_COVERAGE",
                format!(
                    "{key}: {evidence}; positive observations do not establish complete coverage."
                ),
            ));
        }
        if let Some(source_id) = key.strip_suffix(":@record-kind")
            && (evidence.starts_with("multiple record kinds observed (")
                || evidence.starts_with("record-kind facet truncated ("))
        {
            record_kind_groups
                .entry(evidence.as_str())
                .or_default()
                .push(source_id);
        }
    }
    for (evidence, source_ids) in record_kind_groups {
        let prefix = if source_ids.len() <= FEW_KIND_SOURCES {
            source_ids.join(", ")
        } else {
            format!(
                "{} (+{} more sources)",
                source_ids[..FEW_KIND_SOURCES].join(", "),
                source_ids.len() - FEW_KIND_SOURCES
            )
        };
        let bounded = bound_record_kind_evidence(evidence);
        let message = format!("{prefix}:@record-kind: {bounded}");
        result.diagnostics.push(if !context.require_observed {
            let mut notice = Diagnostic::error("CQL_RECORD_KIND_NOTICE", message);
            notice.severity = Severity::Info;
            notice
        } else if context.accept_mixed_record_kinds {
            Diagnostic::warning("CQL_RECORD_KIND_AMBIGUOUS", message)
        } else {
            Diagnostic::error("CQL_RECORD_KIND_AMBIGUOUS", message)
        });
    }
    for (field, diagnostic) in dropped {
        if report.dropped.contains(&field) {
            // One message per field: this one names the cause.
            let shown = language::ast::named_field(&field);
            if let Some(general) = result
                .diagnostics
                .iter_mut()
                .find(|d| d.code == diagnostic.code && d.message.starts_with(&shown))
            {
                general.message = diagnostic.message;
            }
        } else if diagnostic.span.as_ref().is_some_and(|span| {
            report
                .option_reads
                .get(&(span.start, span.end))
                .is_some_and(|fields| fields.contains(&field))
        }) {
            held_back.push(("CQL_UNNAMED_LIST_OPTION".into(), diagnostic));
        } else {
            result.diagnostics.push(diagnostic);
        }
    }
    let compared: BTreeSet<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_FIELD_COMPARE_LITERAL")
        .filter_map(|d| d.span.as_ref().map(|s| s.start))
        .collect();
    let timestamp_dates: BTreeSet<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_TIMESTAMP_SECONDS")
        .filter_map(|d| d.span.as_ref())
        .filter(|s| query.get(s.start..s.end).is_some_and(arithmetic_date))
        .map(|s| (s.start, s.end))
        .collect();
    let mapped_colons: HashSet<_> = unmapped
        .iter()
        .filter(|d| d.code == "CQL_OPERATOR_TEXT")
        .filter_map(|d| d.span.as_ref().map(|s| s.start))
        .collect();
    if !mapped_colons.is_empty() {
        result.diagnostics.retain(|d| {
            d.code != language::parser::COLON_TEXT
                || d.span
                    .as_ref()
                    .is_none_or(|s| !mapped_colons.contains(&s.start))
        });
    }
    let (answered, unmapped): (Vec<_>, Vec<_>) = unmapped.into_iter().partition(|d| {
        report
            .replaced_steps
            .iter()
            .any(|step| !step.keeps_filter && step.answers(d))
    });
    held_back.extend(answered.into_iter().filter_map(|d| {
        let step = report.replaced_steps.iter().find(|step| step.answers(&d))?;
        Some((step.code.clone(), d))
    }));
    result.diagnostics.extend(unmapped.into_iter().filter(|d| {
        if d.code == "CQL_FIELD_LITERAL"
            && d.span
                .as_ref()
                .is_some_and(|s| timestamp_dates.contains(&(s.start, s.end)))
        {
            return false;
        }
        if d.code == "CQL_UNMAPPED_FIELD"
            && let Some(span) = &d.span
            && let Some(fields) = unmapped_groups.get(&(span.start, span.end))
            && let Some(explained) = report.explained_outputs.get(&Some((span.start, span.end)))
            && fields.is_subset(explained)
        {
            return false;
        }
        d.code != "CQL_FIELD_COMPARE_LITERAL"
            || d.span.as_ref().is_none_or(|s| !compared.contains(&s.start))
    }));
    (result, held_back, report.replaced_steps)
}

#[derive(Clone, PartialEq)]
enum FamilyConstraint {
    Literal {
        names: BTreeSet<String>,
        ignore_case: bool,
        negated: bool,
    },
    All(Vec<FamilyConstraint>),
    Any(Rc<[FamilyConstraint]>),
    SavedRows(Box<FamilyConstraint>),
    UnprovenMembership,
}
impl FamilyConstraint {
    // Whether rows of this family can pass. A saved row needs proof. A pack's named scope can
    // still be used under a negated or an inconclusive filter, and `SavedRows` never limits it.
    fn admits(&self, family: Option<&str>, require_proof: bool) -> bool {
        match self {
            Self::UnprovenMembership => !require_proof,
            Self::SavedRows(constraint) => {
                !require_proof || constraint.admits(family, require_proof)
            }
            Self::Literal { negated: true, .. } if !require_proof => true,
            Self::Literal {
                names,
                ignore_case,
                negated,
            } => family.is_some_and(|family| {
                let listed = if *ignore_case {
                    family.is_ascii() && names.iter().any(|name| name.eq_ignore_ascii_case(family))
                } else {
                    names.contains(family)
                };
                listed != *negated
            }),
            Self::All(parts) => parts.iter().all(|x| x.admits(family, require_proof)),
            Self::Any(parts) => parts.iter().any(|x| x.admits(family, require_proof)),
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ReadAdvice {
    Duration,
    DataSize,
    FieldLiteral(String),
    Null(Option<NullComparison>),
    QuotedField,
    TimeField,
    ProtocolField,
    LookupMember,
    ArrayField(ArrayFieldUse),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ArrayFieldUse {
    Field,
    Filter,
    Projection,
    Count,
    Drop { descendants: bool },
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct NullComparison {
    field: String,
    absent: bool,
    range: Option<(usize, usize)>,
}

type EventReads = Rc<RefCell<BTreeMap<String, bool>>>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Match {
    No,
    Unknown,
    Yes,
}

#[derive(PartialEq, Eq, Hash)]
enum SourceTest {
    Tag {
        field: String,
        values: Vec<String>,
        negative: bool,
        ignore_case: bool,
    },
    All(Vec<Rc<Self>>),
    Any(Vec<Rc<Self>>),
    Unknown,
}

/// The one value of a tag that all events of a source have, because its selectors name it.
fn tag_identity<'a>(source: &'a environment::LegacySource, field: &str) -> Option<&'a String> {
    let selectors = source.selectors.as_ref()?;
    let value = match field {
        "#repo" => &selectors.repo,
        "#type" => &selectors.type_,
        "#event_simpleName" => &selectors.event_family,
        _ => return None,
    };
    value.as_ref().filter(|value| !value.trim().is_empty())
}

fn tag_values<'a>(
    source: &'a environment::LegacySource,
    field: &'a str,
) -> (impl Iterator<Item = &'a String>, bool) {
    let identity = tag_identity(source, field).filter(|_| matches!(field, "#repo" | "#type"));
    let relationship = source.relationship.as_ref().filter(|_| identity.is_none());
    let datasets = relationship
        .filter(|_| field == "#event.dataset")
        .map_or(&[][..], |r| r.datasets.as_slice());
    let kinds = relationship
        .into_iter()
        .flat_map(|r| &r.record_kinds)
        .filter(move |kind| kind.field == field);
    let complete = identity.is_some()
        || source.inventory_status != "stale"
            && (!datasets.is_empty() || kinds.clone().next().is_some())
            && kinds.clone().all(|kind| !kind.truncated);
    (
        identity
            .into_iter()
            .chain(datasets)
            .chain(kinds.flat_map(|k| &k.values)),
        complete,
    )
}

/// The same with the one event of a source that is limited to it.
fn known_tags<'a>(
    source: &'a environment::LegacySource,
    field: &'a str,
) -> (impl Iterator<Item = &'a String>, bool) {
    let identity = tag_identity(source, field);
    let (listed, complete) = tag_values(source, field);
    let listed = listed.filter(move |_| identity.is_none());
    let complete = complete || identity.is_some();
    (identity.into_iter().chain(listed), complete)
}

/// Whether a saved search is newer than what a map measured for its source.
fn follows_map(
    pack: &Pack,
    source: &environment::LegacySource,
    observation: &QueryObservation,
) -> bool {
    let dates = Vec::from_iter(environment::source_measurement(pack, source));
    let ids = source.provenance_ids.iter().cloned().collect();
    measurement_precedes_observation(pack, &ids, &[], &dates, None, observation)
}

/// The ID that saved searches have for a source of a map.
fn saved_source_id(source: &environment::LegacySource) -> Option<String> {
    let selectors = source.selectors.as_ref()?;
    Some(crate::discovery::source_id(&Scope {
        repo: selectors.repo.clone(),
        type_: selectors.type_.clone(),
        event: None,
    }))
}

/// Adds the events that newer saved searches found to the lists that a map has for its sources.
/// Returns these sources as they were, because the map saw no field in such an event.
fn list_found_events(
    map: &mut DecodedPack<'_>,
    evidence: GroundingEvidence<'_>,
) -> HashMap<String, environment::LegacySource> {
    let mut found = HashMap::<&str, Vec<(&String, &QueryObservation)>>::new();
    let saved = evidence.query_observations.iter();
    for saved in saved.chain(evidence.captured_observations) {
        if let Some(event) = &saved.event_family {
            let events = found.entry(&saved.source_id).or_default();
            events.push((event, saved));
        }
    }
    let mut unchanged = HashMap::new();
    for source in map.sources.iter_mut().filter(|_| !found.is_empty()) {
        let Some(events) = saved_source_id(source).and_then(|id| found.get(id.as_str())) else {
            continue;
        };
        let before = source.clone();
        let lists = source.relationship.iter_mut();
        let mut lists = lists.flat_map(|relationship| &mut relationship.record_kinds);
        let Some(list) = lists.find(|kind| kind.field == "#event_simpleName") else {
            continue;
        };
        for (event, saved) in events {
            if !list.values.contains(event) && follows_map(map.pack, &before, saved) {
                list.values.push(event.to_string());
                unchanged.insert(before.id.clone(), before.clone());
            }
        }
    }
    unchanged
}

/// The advice for a filter on texts that are not among all the values the map lists for a field.
/// The values that look like one of the texts come first, then the most frequent ones. `elsewhere`
/// holds the other sources that list one of the texts.
fn unlisted_value(
    field: &str,
    sought: &[SoughtValue],
    mut listed: Vec<&str>,
    elsewhere: &BTreeSet<String>,
) -> String {
    const SHOWN: usize = 12;
    let like = |value: &str| {
        sought.iter().any(|wanted| {
            let (value, text) = (
                value.to_lowercase(),
                wanted.text.trim_matches('*').to_lowercase(),
            );
            value.contains(&text)
                || value
                    .split(|c: char| !c.is_alphanumeric())
                    .any(|word| name_distance(word, &text, false).is_some())
        })
    };
    let mut seen = HashSet::new();
    listed.retain(|value| seen.insert(*value));
    listed.sort_by_key(|value| !like(value));
    let texts: BTreeSet<_> = sought.iter().map(|wanted| &wanted.text).collect();
    let texts = texts
        .into_iter()
        .map(|text| display_name(text).into_owned());
    let advice = if elsewhere.is_empty() {
        "Use the listed value that you mean".into()
    } else {
        format!(
            "Another source lists it: {}. Select the source that you mean, use a listed value",
            few(elsewhere)
        )
    };
    format!(
        "The map does not list {field}={}. It lists {} for {field}. {advice}, or keep yours if it is rare or new.",
        first_items(texts, 5),
        first_items(
            listed.into_iter().map(|v| display_name(v).into_owned()),
            SHOWN
        ),
    )
}

/// Whether a filter text, which can hold `*`, matches a value.
fn filter_text_matches(pattern: &str, value: &str, ignore_case: bool) -> bool {
    if ignore_case {
        filter_text_matches(&pattern.to_lowercase(), &value.to_lowercase(), false)
    } else if pattern.contains('*') && !pattern.contains('?') {
        crate::catalog::field_pattern_matches(pattern, value)
    } else {
        pattern == value
    }
}

impl SourceTest {
    fn matches(&self, source: &environment::LegacySource) -> Match {
        self.matches_omitting_repo(source, None)
    }

    fn matches_omitting_repo(
        &self,
        source: &environment::LegacySource,
        omitted_repo: Option<&str>,
    ) -> Match {
        match self {
            Self::Unknown => Match::Unknown,
            Self::All(parts) => {
                let mut result = Match::Yes;
                for part in parts {
                    result = result.min(part.matches_omitting_repo(source, omitted_repo));
                    if result == Match::No {
                        break;
                    }
                }
                result
            }
            Self::Any(parts) => {
                let mut result = Match::No;
                for part in parts {
                    result = result.max(part.matches_omitting_repo(source, omitted_repo));
                    if result == Match::Yes {
                        break;
                    }
                }
                result
            }
            Self::Tag {
                field,
                values,
                negative,
                ignore_case,
            } => {
                if field == "#repo"
                    && !negative
                    && !ignore_case
                    && let [repo] = values.as_slice()
                    && Some(repo.as_str()) == omitted_repo
                {
                    return Match::Yes;
                }
                let (mut known, complete) = known_tags(source, field);
                let matches = |value: &String| {
                    values
                        .iter()
                        .any(|pattern| filter_text_matches(pattern, value, *ignore_case))
                };
                let open = || values.iter().any(|v| v.contains(['?', '\\']));
                if values.is_empty() {
                    return Match::Unknown;
                }
                if *negative && tag_identity(source, field).is_none() {
                    // A complete list confirms an exclusion if it has another value. If it has
                    // none, no event has the tag, and all of them pass.
                    let mut known = known.peekable();
                    let none = known.peek().is_none();
                    return if complete && (none || !open() && known.any(|value| !matches(value))) {
                        Match::Yes
                    } else {
                        Match::Unknown
                    };
                }
                let found = known.any(matches);
                // A presence test also reads the field. Its observation can prove presence
                // without a list of the values, but a complete empty list rules it out.
                if !complete
                    && !negative
                    && !is_builtin_field(field)
                    && values.iter().any(|v| v == "*")
                {
                    Match::Yes
                } else if !found && (!complete || open()) {
                    Match::Unknown
                } else if found != *negative {
                    Match::Yes
                } else {
                    Match::No
                }
            }
        }
    }

    fn group(mut parts: Vec<Rc<Self>>, any: bool) -> Option<Rc<Self>> {
        parts.dedup();
        // Many branches can test different fields on the same few sources.
        if any && parts.len() > 2 {
            let mut seen = HashSet::new();
            parts.retain(|part| {
                !matches!(part.as_ref(), Self::Tag { .. }) || seen.insert(part.clone())
            });
        }
        match parts.len() {
            0 => None,
            1 => parts.pop(),
            _ if any => Some(Rc::new(Self::Any(parts))),
            _ => Some(Rc::new(Self::All(parts))),
        }
    }

    /// What this selection adds to `before`, the selection that it grew from.
    fn since(&self, before: &Rc<Self>) -> Option<Rc<Self>> {
        let Self::All(parts) = self else {
            return None;
        };
        let (last, added) = parts.split_last()?;
        let mut added = added.to_vec();
        if !Rc::ptr_eq(last, before) {
            added.push(last.since(before)?);
        }
        Self::group(added, false)
    }

    fn from_call(call: &Call, state: &Flow, negative: bool) -> Option<Rc<Self>> {
        let resolved = crate::catalog::resolve(call)?;
        if resolved.function.name != "in" || !resolved.diagnostics.is_empty() {
            return None;
        }
        let fields = fields_of(resolved.arguments.get("field")?);
        let [field] = fields.as_slice() else {
            return None;
        };
        if !state.selects_tag(field) {
            return None;
        }
        let values = match resolved.arguments.get("values")? {
            values if has_open_parameter(values) => Vec::new(),
            values => values.string_array()?,
        };
        let ignore_case = resolved
            .arguments
            .get("ignoreCase")
            .and_then(|v| v.boolean())
            .unwrap_or(false);
        Some(Rc::new(Self::Tag {
            field: field.clone(),
            values,
            negative,
            ignore_case,
        }))
    }

    fn from_filter(filter: &Filter, state: &Flow, negative: bool) -> Option<Rc<Self>> {
        match filter {
            Filter::Compare {
                field, op, value, ..
            } if state.selects_tag(field) => {
                let values = match value {
                    Pattern::Text(text) if matches!(op.as_str(), "=" | "!=") => vec![text.clone()],
                    _ => Vec::new(),
                };
                Some(Rc::new(Self::Tag {
                    field: field.clone(),
                    values,
                    negative: negative != (op == "!="),
                    ignore_case: false,
                }))
            }
            Filter::Call(call) => Self::from_call(call, state, negative),
            Filter::Not(filter) => Self::from_filter(&source_first(filter), state, !negative),
            Filter::And(filters) | Filter::Or(filters) => {
                let any = matches!(filter, Filter::Or(_)) != negative;
                let mut parts: Vec<_> = filters
                    .iter()
                    .filter_map(|f| Self::from_filter(f, state, negative))
                    .collect();
                if any && !parts.is_empty() && parts.len() < filters.len() {
                    let unrestricted = |f: &Filter| {
                        matches!(f, Filter::Text(Pattern::Any) | Filter::Bool(true))
                            || matches!(f, Filter::And(xs) if xs.is_empty())
                    };
                    if !negative
                        || filters.iter().any(|f| {
                            !unrestricted(f)
                                && !mentions_field(f, &|field| state.selects_tag(field))
                                && !matches!(f,Filter::Or(xs) if xs.iter().any(unrestricted))
                        })
                    {
                        parts.push(Rc::new(Self::Unknown));
                    }
                }
                Self::group(parts, any)
            }
            _ => None,
        }
    }

    /// Collects the exact names of this tag that every selected event must have.
    fn exact_names<'a>(&'a self, tag: &str, names: &mut BTreeSet<&'a str>) {
        match self {
            Self::All(parts) => {
                for part in parts {
                    part.exact_names(tag, names);
                }
            }
            Self::Tag {
                field,
                values,
                negative: false,
                ignore_case: false,
            } if field == tag => {
                if let [name] = values.as_slice()
                    && !name.contains('*')
                {
                    names.insert(name);
                }
            }
            _ => {}
        }
    }

    /// Whether the repository and the type of a source pass, whatever its other tags are. No source
    /// has `view`, the name of a view, for its repository.
    fn matches_names(&self, source: &environment::LegacySource, view: Option<&str>) -> Match {
        self.matches_where(source, view, &|tag| matches!(tag, "#repo" | "#type"))
    }

    /// Whether the tags that `decides` names pass, whatever the other tags of a source are.
    fn matches_where(
        &self,
        source: &environment::LegacySource,
        view: Option<&str>,
        decides: &dyn Fn(&str) -> bool,
    ) -> Match {
        let parts_match = |part: &Rc<Self>| part.matches_where(source, view, decides);
        match self {
            Self::All(parts) => parts.iter().map(parts_match).min().unwrap_or(Match::Yes),
            Self::Any(parts) => parts.iter().map(parts_match).max().unwrap_or(Match::No),
            Self::Tag { field, .. } if !decides(field) => Match::Yes,
            Self::Tag {
                field,
                values,
                negative: false,
                ..
            } if field == "#repo"
                && !values.is_empty()
                && values.iter().all(|name| Some(name.as_str()) == view) =>
            {
                Match::No
            }
            _ => self.matches(source),
        }
    }

    fn tests_tag(&self, tag: &str, positive_only: bool) -> bool {
        match self {
            Self::Tag {
                field,
                negative,
                values,
                ..
            } => field == tag && (!positive_only || !negative && !values.is_empty()),
            Self::All(parts) | Self::Any(parts) => {
                parts.iter().any(|part| part.tests_tag(tag, positive_only))
            }
            Self::Unknown => false,
        }
    }

    /// Calls this for every comparison, with the tag that it tests and the values that it names.
    fn each_tag<'a>(&'a self, call: &mut impl FnMut(&'a str, &'a [String])) {
        match self {
            Self::Tag { field, values, .. } => call(field, values),
            Self::All(parts) | Self::Any(parts) => {
                parts.iter().for_each(|part| part.each_tag(call))
            }
            Self::Unknown => {}
        }
    }

    /// Whether an event can pass if this tag has this value, whatever its other tags are. Without
    /// a value, the tag has one that these filters do not name.
    fn passes(&self, tag: &str, value: Option<&str>) -> bool {
        match self {
            Self::All(parts) => parts.iter().all(|part| part.passes(tag, value)),
            Self::Any(parts) => parts.iter().any(|part| part.passes(tag, value)),
            Self::Tag {
                field,
                values,
                negative,
                ignore_case,
            } if field == tag && !values.is_empty() => {
                let open = |text: &String| text.contains(['?', '\\']);
                let found = |text: &String| match value {
                    Some(value) => filter_text_matches(text, value, *ignore_case),
                    None => !negative && (*ignore_case || text.contains('*')),
                };
                values.iter().any(found) != *negative || !negative && values.iter().any(open)
            }
            _ => true,
        }
    }

    /// Whether no event can pass, whatever values the map lists.
    fn passes_nothing(&self) -> bool {
        let mut tags = BTreeMap::<_, BTreeSet<_>>::new();
        self.each_tag(&mut |tag, values| {
            let named = values.iter().map(|value| Some(value.as_str()));
            tags.entry(tag).or_default().extend(named.chain([None]));
        });
        let mut tags = tags.iter();
        tags.any(|(tag, values)| values.iter().all(|value| !self.passes(tag, *value)))
    }

    /// Whether none of the values that the map lists for this tag passes, and the list is complete.
    fn leaves_out_listed(&self, source: &environment::LegacySource, tag: &str) -> bool {
        let (known, complete) = known_tags(source, tag);
        let mut known = known.peekable();
        complete && known.peek().is_some() && !known.any(|value| self.passes(tag, Some(value)))
    }

    /// These filters without the other tags. The map decides whether a comparison of another tag
    /// can pass. `All` of nothing always does, and `Any` of nothing never does.
    fn only_tag(self: &Rc<Self>, source: &environment::LegacySource, tag: &str) -> Rc<Self> {
        let only = |parts: &[Rc<Self>]| {
            let parts = parts.iter();
            parts.map(|part| part.only_tag(source, tag)).collect()
        };
        Rc::new(match &**self {
            Self::All(parts) => Self::All(only(parts)),
            Self::Any(parts) => Self::Any(only(parts)),
            Self::Tag { field, .. } if field == tag => return self.clone(),
            Self::Tag { field, .. }
                if self.matches(source) == Match::No || self.leaves_out_listed(source, field) =>
            {
                Self::Any(Vec::new())
            }
            _ => Self::All(Vec::new()),
        })
    }

    /// A tag for which these filters leave out every value that the map lists for a source, if
    /// possible one for which its own filters do.
    fn emptied_tag(self: &Rc<Self>, source: &environment::LegacySource) -> Option<&str> {
        let mut tags = BTreeSet::new();
        self.each_tag(&mut |tag, _| {
            tags.insert(tag);
        });
        let emptied = tags
            .iter()
            .find(|tag| self.only_tag(source, tag).leaves_out_listed(source, tag))?;
        let mut tags = tags.iter();
        let alone = tags.find(|tag| self.leaves_out_listed(source, tag));
        Some(alone.unwrap_or(emptied))
    }

    // One literal constraint suffices in a conjunction. Every alternative needs one.
    fn names_sources(&self) -> bool {
        match self {
            Self::Tag {
                field,
                negative,
                values,
                ..
            } => {
                matches!(field.as_str(), "#repo" | "#type")
                    && !negative
                    && !values.is_empty()
                    && values.iter().all(|v| !v.contains('*'))
            }
            Self::All(parts) => parts.iter().any(|part| part.names_sources()),
            Self::Any(parts) => parts.iter().all(|part| part.names_sources()),
            Self::Unknown => false,
        }
    }

    fn open_scope(&self) -> bool {
        match self {
            Self::Tag {
                field,
                negative,
                values,
                ..
            } => {
                matches!(field.as_str(), "#repo" | "#type")
                    && (*negative || values.is_empty() || values.iter().any(|v| v.contains('*')))
            }
            Self::All(parts) | Self::Any(parts) => parts.iter().any(|part| part.open_scope()),
            Self::Unknown => false,
        }
    }

    // Keep the sources just before the first filter that rules out the last one.
    fn conflict(&self, sources: &mut Vec<&environment::LegacySource>) -> Option<&Self> {
        if let Self::All(parts) = self {
            return parts.iter().find_map(|part| part.conflict(sources));
        }
        if sources.iter().all(|s| self.matches(s) == Match::No) {
            return Some(self);
        }
        sources.retain(|s| self.matches(s) != Match::No);
        None
    }

    fn describe(&self) -> String {
        match self {
            Self::Tag {
                field,
                negative,
                values,
                ..
            } => format!(
                "{field}{}{}",
                if *negative { "!=" } else { "=" },
                first_items(values.iter().map(|v| display_name(v).into_owned()), 5)
            ),
            Self::All(parts) | Self::Any(parts) => {
                first_items(parts.iter().map(|part| part.describe()), 5)
            }
            Self::Unknown => "other filters".into(),
        }
    }
    fn anchored_types(&self) -> bool {
        match self {
            Self::Tag {
                field,
                values,
                negative,
                ignore_case,
            } => {
                matches!(field.as_str(), "#repo" | "#type")
                    && !negative
                    && !ignore_case
                    && values.len() == 1
                    && (!values[0].contains('*') || field == "#type" && values[0] == "*")
            }
            Self::All(parts) | Self::Any(parts) => parts.iter().all(|p| p.anchored_types()),
            Self::Unknown => false,
        }
    }

    fn broader_than_exact(&self) -> bool {
        match self {
            Self::Tag {
                field,
                values,
                negative,
                ignore_case,
            } => {
                !matches!(field.as_str(), "#repo" | "#type")
                    || *negative
                    || *ignore_case
                    || values.len() != 1
                    || values[0].contains('*')
            }
            Self::All(parts) => parts.iter().any(|part| part.broader_than_exact()),
            _ => true,
        }
    }

    /// Whether more than one exact repository and type can pass. Filters on other tags only
    /// narrow the events of a source.
    fn opens_sources(&self) -> bool {
        match self {
            Self::All(parts) => parts.iter().any(|part| part.opens_sources()),
            _ => {
                (self.tests_tag("#repo", false) || self.tests_tag("#type", false))
                    && self.broader_than_exact()
            }
        }
    }
}

impl Flow {
    fn selects_tag(&self, field: &str) -> bool {
        self.map_tags.contains(field) && !wrote_field(self, field) && !self.absent(field)
    }

    /// What these events select, or what they selected before a step replaced them.
    fn search_sources(&self) -> Rc<SearchSources> {
        self.replaced.clone().unwrap_or_else(|| {
            Rc::new(SearchSources {
                scope: self.scope.clone(),
                selection: self.selection.clone(),
            })
        })
    }

    fn start_search(&mut self) -> SearchEnd {
        self.replaced = None;
        self.search.insert(SearchEnd::default()).clone()
    }

    /// The state after a step that puts other events in the place of these.
    fn replaced_by(&self, events: Flow) -> Flow {
        Flow {
            search: self.search.clone(),
            replaced: Some(self.search_sources()),
            ..events
        }
    }

    /// These names, each together with what the events around already have.
    fn scopes(&self, repos: BTreeSet<String>, types: BTreeSet<String>) -> Vec<Scope> {
        let scope = |repo: Option<&String>, type_: Option<&String>| Scope {
            repo: repo.cloned(),
            type_: type_.cloned(),
            event: None,
        };
        let around = exact_scope(&self.scope, &self.selection);
        let one = |names: &BTreeSet<String>, around: &Option<String>| {
            names.first().cloned().or_else(|| around.clone())
        };
        let (repo, type_) = (one(&repos, &around.repo), one(&types, &around.type_));
        let repos_named = repos.iter().map(|name| (Some(name), type_.as_ref()));
        let types_named = types.iter().map(|name| (repo.as_ref(), Some(name)));
        match (repos.len(), types.len()) {
            (0 | 1, 0 | 1) => repos_named.chain(types_named).take(1).collect::<Vec<_>>(),
            (_, 0 | 1) => repos_named.collect(),
            (0 | 1, _) => types_named.collect(),
            _ => (repos.iter().map(|name| (Some(name), None)))
                .chain(types.iter().map(|name| (None, Some(name))))
                .collect(),
        }
        .into_iter()
        .map(|(repo, type_)| scope(repo, type_))
        .collect()
    }

    /// The sources that events of this filter alternative have.
    fn named_scopes(&self, filter: &Filter, negated: bool) -> Vec<Scope> {
        let names = |field: &str| {
            passing_names(filter, field, negated)
                .filter(|names| !names.except && self.selects_tag(field))
                .map_or_else(BTreeSet::new, |names| names.listed)
        };
        self.scopes(names("#repo"), names("#type"))
    }

    fn restrict_sources(&mut self, tests: impl IntoIterator<Item = Rc<SourceTest>>) {
        let mut parts = Vec::from_iter(tests);
        if !parts.is_empty() {
            parts.extend(self.selection.take());
            self.selection = SourceTest::group(parts, false);
        }
    }
}

/// The one repository and the one type that every selected event has.
fn exact_scope(scope: &Scope, selection: &Option<Rc<SourceTest>>) -> Scope {
    let one = |field: &str, known: &Option<String>| {
        known.clone().or_else(|| {
            let mut names = BTreeSet::new();
            selection.as_ref()?.exact_names(field, &mut names);
            let name = names.pop_first().filter(|_| names.is_empty())?;
            Some(name.to_owned())
        })
    };
    Scope {
        repo: one("#repo", &scope.repo),
        type_: one("#type", &scope.type_),
        event: None,
    }
}

/// The sources that the events of a search can have after its last step.
#[derive(PartialEq, Eq)]
struct SearchSources {
    scope: Scope,
    selection: Option<Rc<SourceTest>>,
}

/// Set when the search has been scanned.
type SearchEnd = Rc<OnceCell<Rc<SearchSources>>>;

/// The exact repositories and types that one filter names.
struct NamedSources {
    target: Option<String>,
    around: Scope,
    scopes: Vec<Scope>,
    search: Option<SearchEnd>,
}

#[derive(Clone, PartialEq)]
struct SoughtValue {
    text: String,
    ignore_case: bool,
}

impl SoughtValue {
    fn case_sensitive(text: String) -> Self {
        Self {
            text,
            ignore_case: false,
        }
    }

    fn matches(&self, value: &str) -> bool {
        filter_text_matches(&self.text, value, self.ignore_case)
    }

    fn comparable(&self) -> bool {
        !self.text.contains(['?', '\\'])
    }
}

fn membership_values(values: &Value, ignore_case: bool) -> Option<Vec<SoughtValue>> {
    values
        .items()
        .iter()
        .map(|value| {
            let text = match value {
                Value::Word(_)
                | Value::String(_)
                | Value::Number(_)
                | Value::Bool(_)
                | Value::Unary { .. } => value.string_value()?,
                _ => return None,
            };
            let wanted = SoughtValue { text, ignore_case };
            wanted.comparable().then_some(wanted)
        })
        .collect()
}

#[derive(Clone, PartialEq)]
struct Requirement {
    stage_range: Option<(usize, usize)>,
    target: Option<String>,
    array: bool,
    scope: Scope,
    event_families: Rc<Vec<FamilyConstraint>>,
    types: Option<Rc<Names>>,
    repos: Option<Rc<Names>>,
    selection: Option<Rc<SourceTest>>,
    search: Option<SearchEnd>,
    strict_sources: [Option<Rc<Names>>; 2],
    in_selector: Rc<Cell<Option<SourceMembership>>>,
    field: String,
    written_name: Option<String>,
    case_literals: Vec<String>,
    /// A comparison or `in()` tests the field here.
    tested: bool,
    /// The compared texts of which an event must have one. None leaves the comparison open.
    sought: Option<Vec<SoughtValue>>,
    alternative_read: bool,
    derived: bool,
    conditional: bool,
    origin: Origin,
    uncertain_source: bool,
    unverified_output: bool,
    relaxed_type: bool,
    relaxed_event: bool,
    unavailable: bool,
    removed: bool,
    /// A missing array whose name is a plain field here.
    one_field: bool,
    clause_only: bool,
    unexported_by: Option<Exporter>,
    advice: Option<ReadAdvice>,
    quoted_event_reads: Option<EventReads>,
}
impl Requirement {
    fn source_match(&self, source: &environment::LegacySource) -> Match {
        self.selection
            .as_ref()
            .map_or(Match::Yes, |test| test.matches(source))
    }
    fn filtered_sources(&self) -> bool {
        self.selection.as_ref().is_some_and(|test| {
            self.scope.repo.is_none() && self.scope.type_.is_none() || test.broader_than_exact()
        })
    }

    /// Whether this read is in an alternative that no event can reach, whatever the map lists. The
    /// search finds others.
    fn is_unreachable(&self) -> bool {
        let nothing = |test: &Option<Rc<SourceTest>>| {
            let test = test.as_ref();
            test.is_some_and(|test| test.passes_nothing())
        };
        let end = self.search.as_ref().and_then(|end| end.get());
        nothing(&self.selection) && end.is_some_and(|end| !nothing(&end.selection))
    }

    fn named_type_alternatives(&self) -> Option<&Names> {
        self.types.as_deref().filter(|names| {
            self.relaxed_type
                && self.scope.type_.is_none()
                && !names.except
                && names.listed.len() > 1
        })
    }

    fn admits_source(&self, repo: Option<&str>, kind: Option<&str>, require_known: bool) -> bool {
        self.admits_leading_source(repo, kind, require_known)
            && (!require_known || self.admits_strict_source(repo, kind))
    }

    fn admits_strict_source(&self, repo: Option<&str>, kind: Option<&str>) -> bool {
        self.strict_sources
            .iter()
            .zip([repo, kind])
            .all(|(names, selector)| Names::admits_membership(names.as_deref(), selector, true))
    }

    fn admits_leading_source(
        &self,
        repo: Option<&str>,
        kind: Option<&str>,
        require_known: bool,
    ) -> bool {
        if require_known && self.in_selector.get() == Some(SourceMembership::Parameterized) {
            return false;
        }
        [(&self.repos, repo), (&self.types, kind)]
            .into_iter()
            .all(|(names, selector)| {
                Names::admits_membership(names.as_deref(), selector, require_known)
            })
    }

    fn event_family_allows(&self, family: Option<&str>, require_proof: bool) -> bool {
        self.scope
            .event
            .as_deref()
            .is_none_or(|event| Some(event) == family)
            && self
                .event_families
                .iter()
                .all(|constraint| constraint.admits(family, require_proof))
    }

    fn is_direct_deployment_input(&self) -> bool {
        self.origin == Origin::Deployment
            && !self.derived
            && !self.conditional
            && !self.unavailable
            && !is_builtin_field(&self.field)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceMembership {
    Literal,
    Parameterized,
}

/// The reads in their order, where those that differ only in the compared literals become one.
fn distinct_reads(reads: Vec<Requirement>) -> Vec<Requirement> {
    let mut distinct = Vec::<(Requirement, Vec<String>, Option<Vec<SoughtValue>>)>::new();
    let mut by_field = HashMap::<String, Vec<usize>>::new();
    for mut read in reads {
        let case_literals = std::mem::take(&mut read.case_literals);
        let sought = read.sought.take();
        let same_field = by_field.entry(read.field.clone()).or_default();
        if let Some(&index) = same_field.iter().find(|&&index| distinct[index].0 == read) {
            let (_, all_case_literals, all_sought) = &mut distinct[index];
            all_case_literals.extend(case_literals);
            match (all_sought.as_mut(), sought) {
                (Some(all), Some(more)) => all.extend(more),
                _ => *all_sought = None,
            }
        } else {
            same_field.push(distinct.len());
            distinct.push((read, case_literals, sought));
        }
    }
    distinct
        .into_iter()
        .map(|(read, case_literals, sought)| Requirement {
            case_literals,
            sought,
            ..read
        })
        .collect()
}

struct ColonRead {
    range: Range<usize>,
    read: Requirement,
    message: String,
}

#[derive(Default)]
struct GroundingReads {
    reads: Vec<Requirement>,
    comparisons: Vec<(*const Filter, usize)>,
    colons: Vec<ColonRead>,
    star_probes: Vec<(language::validate::StarField, Requirement)>,
    named_sources: Vec<NamedSources>,
    warnings: Vec<Diagnostic>,
    drop_advice: Vec<Requirement>,
}

struct ScannedRead {
    requirement: Requirement,
    comparison: Option<*const Filter>,
}

struct GroundingScan<'a> {
    borrowed: &'a [language::validate::ReplacedStep],
    stage_range: Option<(usize, usize)>,
    lookup_input: Option<Rc<Flow>>,
    projection_names: crate::catalog::ProjectionNames<'a>,
    strict_query: Option<&'a str>,
    literal_equalities: bool,
    ignore_event: bool,
    requirements: Vec<ScannedRead>,
    named_sources: Vec<NamedSources>,
    colon_query: Option<&'a str>,
    colons: Vec<ColonRead>,
    warnings: Vec<Diagnostic>,
    drop_advice: Vec<Requirement>,
    query_text: &'a str,
    star_probes: Option<Vec<(language::validate::StarField, Requirement)>>,
    record_kind_context: Option<(&'a Context, Vec<&'a DecodedPack<'a>>, &'a mut Grounding)>,
    first_pipeline: bool,
    skip_next_kind_check: bool,
    query: Option<String>,
}

impl GroundingScan<'_> {
    fn name_sources(&mut self, state: &Flow, scopes: Vec<Scope>) {
        if !scopes.is_empty() && state.origin == Origin::Deployment {
            self.named_sources.push(NamedSources {
                target: state.target.clone(),
                around: exact_scope(&state.scope, &state.selection),
                scopes,
                search: state.search.clone(),
            });
        }
    }

    fn mark_alternative_reads(&mut self, start: usize, branches: usize) {
        if branches > 1 {
            for read in &mut self.requirements[start..] {
                read.requirement.alternative_read = true;
            }
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Origin {
    #[default]
    Deployment,
    Synthetic,
    External,
    Mixed,
}
#[derive(Clone)]
struct ElementBinding {
    array: String,
    structured: bool,
}
#[derive(Clone, Default)]
struct Flow {
    map_tags: Rc<BTreeSet<String>>,
    // Ambient execution target can differ from a named table's field provenance.
    target: Option<String>,
    field_target: Option<String>,
    scope: Scope,
    event_families: Rc<Vec<FamilyConstraint>>,
    // Keep mapped-source listings tied to the leading filters, even in strict mode.
    types: Option<Rc<Names>>,
    repos: Option<Rc<Names>>,
    selection: Option<Rc<SourceTest>>,
    /// The search that these events belong to.
    search: Option<SearchEnd>,
    /// What that search selected before a step replaced its events.
    replaced: Option<Rc<SearchSources>>,
    strict_sources: [Option<Rc<Names>>; 2],
    in_selector: Rc<Cell<Option<SourceMembership>>>,
    derived: BTreeSet<String>,
    definite: BTreeSet<String>,
    conditional: BTreeSet<String>,
    arrays: BTreeSet<String>,
    conditional_arrays: BTreeSet<String>,
    origin: Origin,
    uncertain_source: bool,
    relaxed_type: bool,
    relaxed_event: bool,
    tables: BTreeMap<String, Flow>,
    lookup_arrays: BTreeMap<String, LookupArray>,
    locals: BTreeMap<String, ElementBinding>,
    available: Option<BTreeSet<String>>,
    implicit_time: bool,
    removed: BTreeSet<Removal>,
    unwritten_removals: BTreeSet<Removal>,
    removing: BTreeSet<Removal>,
    split_unknown: BTreeSet<(String, bool)>,
    unverified_fields: BTreeSet<String>,
    // Explicit input names can disambiguate literals without establishing map evidence.
    named_inputs: BTreeSet<String>,
    unknown_enrichment: bool,
    unknown_prefixes: BTreeSet<String>,
    // Set by a where clause of selfJoinFilter(), which passes the events on without them.
    clause_only: BTreeSet<String>,
    // What the query read from these events, and whether it read each name in a filter.
    event_reads: EventReads,
    export: Option<Export>,
}
#[derive(Clone, PartialEq, Eq)]
struct LookupArray {
    columns: Vec<String>,
    rows: Option<u64>,
}

#[derive(Clone)]
enum Export {
    Correlate {
        labels: BTreeSet<String>,
        mandatory_labels: BTreeSet<String>,
        include_all_labels: BTreeSet<String>,
        branch_available: BTreeMap<String, BTreeSet<String>>,
        outputs: BTreeSet<String>,
        removed: BTreeSet<Removal>,
        removed_after: BTreeSet<Removal>,
    },
    Query(String),
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Exporter {
    QueryExport(String),
    QueryPipeline(String),
    ForeignColumns(String),
    Correlate,
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Removal {
    Field(String),
    Array(String),
    FlatArray(String),
}

impl Removal {
    fn name(&self) -> &str {
        match self {
            Self::Field(name) | Self::Array(name) | Self::FlatArray(name) => name,
        }
    }

    fn qualified(&self, label: &str) -> Self {
        let name = format!("{label}.{}", self.name());
        match self {
            Self::Field(_) => Self::Field(name),
            Self::Array(_) => Self::Array(name),
            Self::FlatArray(_) => Self::FlatArray(name),
        }
    }

    fn matches_field(&self, field: &str) -> bool {
        match self {
            Self::Field(name) => field == name,
            Self::Array(name) => array_element(field, name),
            Self::FlatArray(name) => array_drop_matches(name, field),
        }
    }

    fn covers_array(&self, array: &str, flat: bool) -> bool {
        match self {
            Self::Field(_) => false,
            Self::Array(name) => array_covers(name, array),
            Self::FlatArray(name) => flat && name == array,
        }
    }
}

fn removed_matches(removed: &BTreeSet<Removal>, field: &str) -> bool {
    removed.iter().any(|removed| removed.matches_field(field))
}
impl Flow {
    fn set_in_clause(&self, field: &str) -> bool {
        let names = &self.clause_only;
        names.contains(field)
            || names.iter().any(|name| array_element(field, name))
            || element_written(names, field)
    }
    fn unexported_by(&self, field: &str) -> Option<Exporter> {
        match self.export.as_ref()? {
            Export::Query(name) => Some(Exporter::QueryPipeline(name.clone())),
            Export::Correlate {
                labels,
                mandatory_labels,
                include_all_labels,
                branch_available,
                outputs,
                removed,
                removed_after,
            } => {
                let removed_post = removed_matches(removed_after, field);
                let removed_in_branch = !outputs.contains(field) && removed_matches(removed, field);
                let missing = !removed_post && (removed_in_branch || !outputs.contains(field));
                missing.then(|| match field.split_once('.') {
                    Some((label, sub)) if labels.contains(label) => {
                        let excluded_in_branch = removed_in_branch
                            || !mandatory_labels.contains(label)
                            || include_all_labels.contains(label)
                            || crate::catalog::CORRELATE_BUILTINS.contains(&sub)
                            || branch_available
                                .get(label)
                                .is_some_and(|cols| !cols.contains(sub));
                        if excluded_in_branch {
                            Exporter::QueryPipeline(label.into())
                        } else {
                            Exporter::QueryExport(label.into())
                        }
                    }
                    _ => Exporter::Correlate,
                })
            }
        }
    }
    fn known_columns(&self) -> Option<&BTreeSet<String>> {
        (self.arrays.is_empty()
            && self.conditional_arrays.is_empty()
            && self.split_unknown.is_empty()
            && self.unknown_prefixes.is_empty()
            && !self.unknown_enrichment)
            .then_some(())?;
        self.available.as_ref()
    }
    fn conditional(&self, field: &str) -> bool {
        if self.derived.contains(field) || self.arrays.iter().any(|a| array_element(field, a)) {
            return false;
        }
        self.conditional.contains(field)
            || self
                .conditional_arrays
                .iter()
                .any(|a| array_element(field, a))
                && !self.removed.contains(&Removal::Field(field.into()))
    }
    fn produces(&self, field: &str) -> bool {
        !self.conditional(field)
            && (self.derived.contains(field)
                || self.arrays.iter().any(|a| array_element(field, a))
                    && !self.removed.contains(&Removal::Field(field.into())))
    }
    fn unverified(&self, field: &str) -> bool {
        (self.unverified_fields.contains(field)
            || field.contains('[')
                && self
                    .unverified_fields
                    .iter()
                    .any(|array| array_covers(array, field))
            || self.unknown_enrichment
            || self
                .unknown_prefixes
                .iter()
                .any(|prefix| field.starts_with(prefix))
            || self.split_unknown.iter().any(|(prefix, strip)| {
                *strip
                    || field
                        .strip_prefix(prefix)
                        .is_some_and(|tail| tail.starts_with('.') || tail.starts_with('['))
            }))
            && !self.produces(field)
    }
    fn remove(&mut self, field: String) {
        if field == crate::catalog::SELECT_IMPLICIT_TIMESTAMP {
            self.implicit_time = false;
        }
        self.record_removal(Removal::Field(field));
    }
    fn record_removal(&mut self, removal: Removal) {
        self.named_inputs
            .retain(|name| !removal.matches_field(name));
        self.removing.insert(removal.clone());
        if let Some(Export::Correlate { removed_after, .. }) = &mut self.export {
            removed_after.insert(removal.clone());
        }
        self.removed.insert(removal);
    }
    fn drop_field(&mut self, field: String, names: &crate::catalog::ProjectionNames<'_>) {
        self.definite.remove(&field);
        self.derived.remove(&field);
        self.conditional.remove(&field);
        self.remove(field.clone());
        if let Some(available) = &mut self.available {
            available.remove(&field);
            return;
        }
        // On open input only exclusions track the last projected member.
        if let Some((base, _)) = field.strip_suffix(']').and_then(|s| s.rsplit_once('['))
            && let Some(names) = names.expanded()
        {
            let array = format!("{base}[]");
            if names.contains(&array)
                && !names
                    .iter()
                    .any(|member| array_element(member, &array) && !self.absent(member))
            {
                self.record_removal(Removal::Array(array));
            }
        }
    }
    fn drop_flat_array(&mut self, array: &str) {
        let keep = |field: &String| !array_drop_matches(array, field);
        self.derived.retain(keep);
        self.conditional.retain(keep);
        self.definite.retain(keep);
        self.arrays.remove(array);
        self.conditional_arrays.remove(array);
        if let Some(fields) = &mut self.available {
            fields.retain(keep);
        }
        self.record_removal(Removal::FlatArray(array.into()));
    }
    fn removed_in(&self, removed: &BTreeSet<Removal>, field: &str) -> bool {
        removed_matches(removed, field)
            && !self.produces(field)
            && !self.conditional.contains(field)
    }
    fn absent(&self, field: &str) -> bool {
        self.removed_in(&self.removed, field) || self.projected_out(field)
    }
    fn projected_out(&self, field: &str) -> bool {
        !self.unverified(field)
            && self.available.as_ref().is_some_and(|fields| {
                !fields.contains(field)
                    && !self
                        .arrays
                        .iter()
                        .chain(&self.conditional_arrays)
                        .any(|a| array_element(field, a))
            })
    }
    /// An earlier step removed the field, and no step since then can have written it.
    fn stays_removed(&self, field: &str) -> bool {
        self.removed_in(&self.removed, field) && self.removed_in(&self.unwritten_removals, field)
    }
    fn array_absent(&self, array: &str, flat: bool) -> bool {
        if flat
            && self.removed.contains(&Removal::FlatArray(array.into()))
            && !self.arrays.contains(array)
            && !self.conditional_arrays.contains(array)
            && !self
                .derived
                .iter()
                .chain(&self.conditional)
                .any(|f| array_drop_matches(array, f))
        {
            return true;
        }
        !self.array_produces(array)
            && !element_written(&self.derived, array)
            && !element_written(&self.conditional, array)
            && (self
                .removed
                .iter()
                .any(|removed| removed.covers_array(array, false))
                || !self.unknown_namespace(array)
                    && !self
                        .split_unknown
                        .iter()
                        .any(|(prefix, strip)| *strip || path_contains(prefix, array))
                    && !self
                        .arrays
                        .iter()
                        .chain(&self.conditional_arrays)
                        .any(|a| array_covers(a, array) || array_covers(array, a))
                    && self.available.as_ref().is_some_and(|fields| {
                        !fields.iter().any(|f| indexed_member(f, array).is_some())
                    }))
    }
    fn array_produces(&self, array: &str) -> bool {
        if self.arrays.iter().any(|a| array_covers(a, array)) {
            return true;
        }
        !self.unknown_namespace(array)
            && self.available.as_ref().is_some_and(|fields| {
                let members = fields
                    .iter()
                    .filter(|f| indexed_member(f, array).is_some())
                    .collect::<Vec<_>>();
                (!members.is_empty() || self.arrays.iter().any(|a| array_covers(array, a)))
                    && members.iter().all(|f| self.produces(f))
                    && !self
                        .conditional_arrays
                        .iter()
                        .any(|a| array_covers(array, a) || array_covers(a, array))
            })
    }
    fn member_produces(&self, member: &str) -> bool {
        self.arrays.iter().any(|a| array_covers(a, member))
            || !self.unknown_namespace(member)
                && self.available.as_ref().is_some_and(|fields| {
                    let members = fields
                        .iter()
                        .filter(|f| indexed_member(f, member) == Some(""))
                        .collect::<Vec<_>>();
                    !members.is_empty() && members.iter().all(|f| self.produces(f))
                })
    }
    fn member_conditional(&self, member: &str) -> bool {
        !self.member_produces(member)
            && self
                .conditional_arrays
                .iter()
                .any(|a| array_covers(a, member))
    }
    fn unknown_namespace(&self, field: &str) -> bool {
        self.unknown_prefixes
            .iter()
            .any(|prefix| field.starts_with(prefix))
    }
    fn array_conditional(&self, array: &str) -> bool {
        !self.array_produces(array)
            && self
                .conditional_arrays
                .iter()
                .any(|a| array_covers(a, array) || array_covers(array, a))
    }
}
pub(crate) fn path_contains(parent: &str, field: &str) -> bool {
    field
        .strip_prefix(parent)
        .is_some_and(|tail| tail.is_empty() || tail.starts_with('.') || tail.starts_with('['))
}
// Match only [] dimensions; fixed parent and member indices remain literal.
fn indexed_member<'a>(field: &'a str, pattern: &str) -> Option<&'a str> {
    let mut rest = field;
    let mut pattern = pattern;
    let mut indexed = false;
    while let Some((prefix, suffix)) = pattern.split_once("[]") {
        rest = rest.strip_prefix(prefix)?.strip_prefix('[')?;
        let (index, tail) = rest.split_once(']')?;
        if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        rest = tail;
        pattern = suffix;
        indexed = true;
    }
    let tail = rest.strip_prefix(pattern)?;
    (indexed && (tail.is_empty() || tail.starts_with('.') || tail.starts_with('['))).then_some(tail)
}

pub(crate) fn array_drop_matches(array: &str, field: &str) -> bool {
    indexed_member(field, array) == Some("")
}

pub(crate) fn array_covers(array: &str, field: &str) -> bool {
    if array.ends_with("[]") {
        path_contains(array, field) || indexed_member(field, array).is_some()
    } else {
        array == field || indexed_member(field, array) == Some("")
    }
}

/// A change to a structured field or array can also affect its members.
pub fn field_change_covers(name: &str, field: &str) -> bool {
    path_contains(name, field) || array_covers(name, field)
}

fn fields_of(v: &Value) -> Vec<String> {
    crate::catalog::fields(v).into_iter().collect()
}

fn independent(state: &Flow) -> Flow {
    Flow {
        map_tags: state.map_tags.clone(),
        target: state.target.clone(),
        field_target: state.target.clone(),
        tables: state.tables.clone(),
        in_selector: state.in_selector.clone(),
        ..Flow::default()
    }
}
fn query_context(state: &Flow, args: &BTreeMap<String, &Value>) -> Flow {
    let mut context = independent(state);
    if let Some(view) = args.get("view").and_then(|v| v.text()) {
        context.target = Some(view.into());
        context.field_target = Some(view.into());
    }
    context
}
fn define(state: &mut Flow, field: String) {
    state.conditional.remove(&field);
    state.unverified_fields.remove(&field);
    state.removed.remove(&Removal::Field(field.clone()));
    if let Some(available) = &mut state.available {
        available.insert(field.clone());
    }
    state.derived.insert(field);
}
fn write(state: &mut Flow, field: String, definite: bool) {
    if field == crate::catalog::SELECT_IMPLICIT_TIMESTAMP {
        state.implicit_time = false;
    }
    if definite {
        state.definite.insert(field.clone());
    } else {
        state.definite.remove(&field);
    }
    if definite || state.produces(&field) || state.absent(&field) {
        define(state, field);
    } else {
        state.derived.remove(&field);
        state.removed.remove(&Removal::Field(field.clone()));
        if let Some(available) = &mut state.available {
            available.insert(field.clone());
        }
        state.conditional.insert(field);
    }
}
fn write_array(state: &mut Flow, array: String) {
    state
        .lookup_arrays
        .retain(|root, _| !field_change_covers(root, &array) && !field_change_covers(&array, root));
    state.definite.retain(|field| !array_element(field, &array));
    let removed = state
        .removed
        .iter()
        .filter_map(|removed| match removed {
            Removal::Field(field) if array_element(field, &array) => Some(field.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    for field in removed {
        define(state, field);
    }
    let produced = state.array_produces(&array) || state.array_absent(&array, true);
    state.arrays.remove(&array);
    state.conditional_arrays.remove(&array);
    if produced {
        state.arrays.insert(array);
    } else {
        state.conditional_arrays.insert(array);
    }
}
fn definite_value(value: &Value, state: &Flow) -> bool {
    match value {
        Value::Word(field) => {
            !state.locals.iter().any(|(binding, local)| {
                field == binding || local.structured && path_contains(binding, field)
            }) && state.definite.contains(field)
        }
        Value::String(_) | Value::Bool(_) => true,
        Value::Call(call) if call.name.eq_ignore_ascii_case("coalesce") => {
            crate::catalog::resolve(call).is_some_and(|resolved| {
                resolved.diagnostics.is_empty() && definite_coalesce(&resolved.arguments, state)
            })
        }
        Value::Number(number) => number
            .strip_prefix('+')
            .unwrap_or(number)
            .parse::<serde_json::Number>()
            .is_ok(),
        Value::Unary { op, value } if matches!(op.as_str(), "+" | "-") => {
            matches!(value.as_ref(), Value::Number(number) if number.parse::<serde_json::Number>().is_ok())
        }
        Value::Unary { op, value } if op == "!" => {
            matches!(value.as_ref(), Value::Bool(_))
        }
        _ => false,
    }
}
fn definite_coalesce(args: &BTreeMap<String, &Value>, state: &Flow) -> bool {
    let allows_empty = args.get("ignoreEmpty").and_then(|value| value.boolean()) == Some(false);
    args.get("expressions").is_some_and(|values| {
        values.items().iter().any(|value| {
            if allows_empty {
                definite_value(value, state)
            } else {
                match value {
                    Value::String(text) => !text.is_empty(),
                    Value::Number(_) | Value::Bool(_) | Value::Unary { .. } => {
                        definite_value(value, state)
                    }
                    _ => false,
                }
            }
        })
    })
}
fn project(state: &mut Flow, fields: BTreeSet<String>) {
    let unverified = fields
        .iter()
        .filter(|field| state.unverified(field))
        .cloned()
        .collect();
    let derived = fields
        .iter()
        .filter(|field| state.produces(field))
        .cloned()
        .collect();
    let conditional = fields
        .iter()
        .filter(|field| state.conditional(field))
        .cloned()
        .collect();
    state.derived = derived;
    state.conditional = conditional;
    state.arrays.clear();
    state.conditional_arrays.clear();
    state.definite.retain(|field| fields.contains(field));
    state.named_inputs.retain(|field| fields.contains(field));
    state.clause_only.clear();
    state.lookup_arrays.clear();
    state.available = Some(fields);
    state.implicit_time = false;
    state.export = None;
    state.split_unknown.clear();
    state.unknown_enrichment = false;
    state.unknown_prefixes.clear();
    state.unverified_fields = unverified;
}
fn project_patterns(
    state: &mut Flow,
    patterns: &[&str],
    names: &crate::catalog::ProjectionNames<'_>,
) {
    state.export = None;
    if patterns.contains(&"*") {
        return;
    }
    let matches = |field: &str| {
        patterns
            .iter()
            .any(|pattern| crate::catalog::projection_matches(pattern, field))
    };
    // Filter open deployment inputs too, without claiming a complete column list.
    // Materialize concrete reads and representatives of index intersections before filtering
    // the logical array. A pattern such as parts[?] matches parts[0] but not parts[].
    let Some(names) = names.get() else { return };
    for field in names {
        if !matches(field) {
            if state.available.is_none() || state.unverified(field) {
                state.remove(field.clone());
                if field.contains("[]")
                    && !names.iter().any(|member| {
                        array_element(member, field) && matches(member) && !state.absent(member)
                    })
                {
                    state.record_removal(Removal::Array(field.clone()));
                }
            }
            continue;
        }
        if !field.contains('[') {
            continue;
        }
        if state.produces(field) {
            state.derived.insert(field.clone());
        } else if state.conditional(field) {
            state.conditional.insert(field.clone());
        } else {
            continue;
        }
        if let Some(available) = &mut state.available {
            available.insert(field.clone());
        }
    }
    let dropped: Vec<_> = state
        .derived
        .extract_if(.., |field| !matches(field))
        .chain(state.conditional.extract_if(.., |field| !matches(field)))
        .collect();
    for field in dropped {
        state.remove(field);
    }
    let arrays: Vec<_> = state
        .arrays
        .extract_if(.., |field| !matches(field))
        .chain(
            state
                .conditional_arrays
                .extract_if(.., |field| !matches(field)),
        )
        .collect();
    for array in arrays {
        state.record_removal(Removal::Array(array));
    }
    state.definite.retain(|field| matches(field));
    state.unverified_fields.retain(|field| matches(field));
    if let Some(available) = &mut state.available {
        available.retain(|field| matches(field));
    }
}
fn split_members(state: &Flow, prefix: &str) -> BTreeSet<String> {
    let root = format!("{prefix}[]");
    state
        .available
        .iter()
        .flatten()
        .chain(&state.derived)
        .chain(&state.conditional)
        .filter(|f| array_element(f, &root))
        .cloned()
        .collect()
}
fn apply_split(state: &mut Flow, args: &BTreeMap<String, &Value>) {
    let prefix = args
        .get("field")
        .and_then(|v| v.text())
        .unwrap_or("_events");
    let strip = args.get("strip").and_then(|v| v.boolean()) == Some(true);
    let root = format!("{prefix}[]");
    let members = split_members(state, prefix)
        .into_iter()
        .filter(|field| {
            !strip
                || field
                    .strip_prefix(prefix)
                    .and_then(|tail| tail.split_once(']'))
                    .is_some_and(|(_, tail)| !tail.is_empty())
        })
        .collect::<BTreeSet<_>>();
    let known = state.available.is_some()
        && !state
            .arrays
            .iter()
            .chain(&state.conditional_arrays)
            .any(|a| array_covers(&root, a) || array_covers(a, &root));
    if strip && known && members.is_empty() {
        return;
    }
    let outputs = members
        .iter()
        .filter_map(|field| {
            field
                .strip_prefix(prefix)
                .and_then(|s| s.strip_prefix('['))
                .and_then(|s| s.split_once(']'))
                .map(|(_, tail)| {
                    if strip && !tail.is_empty() {
                        tail.strip_prefix('.').unwrap_or(tail).to_string()
                    } else {
                        format!("{prefix}{tail}")
                    }
                })
        })
        .collect::<BTreeSet<_>>();
    for field in &members {
        state.derived.remove(field);
        state.conditional.remove(field);
        state.definite.remove(field);
        state.remove(field.clone());
        if let Some(fields) = &mut state.available {
            fields.remove(field);
        }
    }
    state.arrays.retain(|a| !array_covers(&root, a));
    state.conditional_arrays.retain(|a| !array_covers(&root, a));
    if !known {
        state.split_unknown.insert((prefix.into(), strip));
        let affected = |field: &str| {
            strip
                || field
                    .strip_prefix(prefix)
                    .is_some_and(|tail| tail.starts_with('.') || tail.starts_with('['))
        };
        state.derived.retain(|f| !affected(f));
        state.definite.retain(|f| !affected(f));
        let arrays = state
            .arrays
            .iter()
            .filter(|a| affected(a))
            .cloned()
            .collect::<Vec<_>>();
        for array in arrays {
            state.arrays.remove(&array);
            state.conditional_arrays.insert(array);
        }
    }
    if !strip {
        write(state, prefix.into(), false);
    }
    for field in outputs {
        write(state, field, false);
    }
    write(state, "_index".into(), false);
}
fn map_tags(packs: &[&DecodedPack<'_>]) -> Rc<BTreeSet<String>> {
    let mut tags = BTreeSet::new();
    if !packs.is_empty() {
        tags.extend(
            [
                "#repo",
                "#type",
                "#Vendor",
                "#event.module",
                "#event.dataset",
                "#event.kind",
            ]
            .map(String::from),
        );
        for source in packs.iter().flat_map(|p| &p.sources) {
            if let Some(relationship) = &source.relationship {
                tags.extend(
                    relationship
                        .record_kinds
                        .iter()
                        .filter(|k| k.field.starts_with('#'))
                        .map(|k| k.field.clone()),
                );
            }
        }
    }
    Rc::new(tags)
}

#[allow(clippy::too_many_arguments)]
fn requirements<'a>(
    p: &'a Pipeline,
    query: &'a str,
    target: Option<String>,
    context: &'a Context,
    ignore_event: bool,
    packs: &[&'a DecodedPack<'a>],
    grounding: &'a mut Grounding,
    borrowed: &'a [language::validate::ReplacedStep],
) -> GroundingReads {
    let mut out = GroundingScan {
        borrowed,
        stage_range: None,
        lookup_input: None,
        projection_names: crate::catalog::ProjectionNames::new(p),
        strict_query: context.require_observed.then_some(query),
        literal_equalities: context.require_observed && !takes_parameters(query),
        ignore_event,
        requirements: Vec::new(),
        named_sources: Vec::new(),
        colon_query: (!packs.is_empty()).then_some(query),
        colons: Vec::new(),
        warnings: Vec::new(),
        drop_advice: Vec::new(),
        query_text: query,
        star_probes: (!packs.is_empty()).then(Vec::new),
        record_kind_context: (!packs.is_empty()).then(|| (context, packs.to_vec(), grounding)),
        first_pipeline: true,
        skip_next_kind_check: false,
        query: None,
    };
    scan_subquery(
        p,
        Flow {
            map_tags: map_tags(packs),
            target: target.clone(),
            field_target: target,
            ..Flow::default()
        },
        &mut out,
    );
    if out.projection_names.exceeded_budget() {
        // Validation reports the unsupported projection. Do not infer input
        // evidence from an incomplete scan, including during capture.
        return GroundingReads::default();
    }
    let mut comparisons = Vec::new();
    let reads = out
        .requirements
        .into_iter()
        .enumerate()
        .map(|(index, read)| {
            if let Some(node) = read.comparison {
                comparisons.push((node, index));
            }
            read.requirement
        })
        .collect();
    GroundingReads {
        reads,
        comparisons,
        colons: out.colons,
        warnings: out.warnings,
        drop_advice: out.drop_advice,
        star_probes: out.star_probes.unwrap_or_default(),
        named_sources: out.named_sources,
    }
}
fn array_element(field: &str, array: &str) -> bool {
    indexed_member(field, array).is_some_and(|tail| array.ends_with("[]") || tail.is_empty())
}

fn local_binding<'a>(state: &'a Flow, field: &str) -> Option<(&'a String, &'a ElementBinding)> {
    state
        .locals
        .iter()
        .filter(|(binding, local)| {
            field == binding.as_str() || local.structured && path_contains(binding, field)
        })
        .max_by_key(|(binding, _)| binding.len())
}
fn local_field(state: &Flow, field: &str) -> String {
    local_binding(state, field)
        .map(|(binding, local)| format!("{}{}", local.array, &field[binding.len()..]))
        .unwrap_or_else(|| field.into())
}
fn add(state: &Flow, field: &str, out: &mut GroundingScan<'_>) {
    add_read(state, field, Vec::new(), false, out);
}

fn add_foreign_column(state: &Flow, field: &str, side: &str, out: &mut GroundingScan<'_>) {
    add(state, field, out);
    if let Some(read) = out
        .requirements
        .last_mut()
        .map(|read| &mut read.requirement)
        && read.unavailable
        && state.available.is_some()
        && !field.contains(['*', '?'])
    {
        read.unexported_by = Some(Exporter::ForeignColumns(side.into()));
    }
}

/// `sought` tells whether an event must have one of the compared texts.
fn add_read(
    state: &Flow,
    field: &str,
    case_literals: Vec<String>,
    sought: bool,
    out: &mut GroundingScan<'_>,
) {
    out.requirements.push(ScannedRead {
        requirement: named_read(
            state,
            field,
            case_literals,
            sought,
            out,
            false,
            Some(ArrayFieldUse::Field),
        ),
        comparison: None,
    });
}

/// A read together with the texts it looks for and the name under which an earlier step writes
/// the field.
fn named_read(
    state: &Flow,
    field: &str,
    case_literals: Vec<String>,
    sought: bool,
    out: &GroundingScan<'_>,
    in_filter: bool,
    use_: Option<ArrayFieldUse>,
) -> Requirement {
    let mut read = read_requirement(
        state,
        field,
        case_literals,
        out.stage_range,
        Some(in_filter),
    );
    if field.ends_with("[]")
        && !read.derived
        && !read.conditional
        && !read.removed
        && !state.named_inputs.contains(field)
        && let Some(use_) = use_
    {
        read.advice = Some(ReadAdvice::ArrayField(use_));
    }
    if sought {
        read.sought = Some(
            read.case_literals
                .iter()
                .cloned()
                .map(SoughtValue::case_sensitive)
                .collect(),
        );
    }
    if out.star_probes.is_some()
        && read.is_direct_deployment_input()
        && !read.uncertain_source
        && local_binding(state, field).is_none()
    {
        read.written_name = written_name_at_read(state, field);
    }
    read
}

/// `event_read` tells whether this is a filter. It is `None` for a read that the query does not
/// make on these events itself.
fn read_requirement(
    state: &Flow,
    field: &str,
    case_literals: Vec<String>,
    stage_range: Option<(usize, usize)>,
    event_read: Option<bool>,
) -> Requirement {
    if let Some((binding, local)) = local_binding(state, field) {
        let array = &local.array;
        let suffix = &field[binding.len()..];
        let mapped = format!("{array}{suffix}");
        let unavailable = state.array_absent(array, !local.structured)
            || !suffix.is_empty()
                && !state.unknown_namespace(&mapped)
                && state.available.as_ref().is_some_and(|fields| {
                    !state
                        .arrays
                        .iter()
                        .chain(&state.conditional_arrays)
                        .any(|a| array_covers(a, &mapped))
                        && !fields
                            .iter()
                            .any(|f| indexed_member(f, &mapped) == Some(""))
                });
        let flat_write = !local.structured
            && state.available.is_none()
            && state.origin == Origin::Deployment
            && !state.uncertain_source
            && !state.unverified(array);
        return Requirement {
            advice: None,
            quoted_event_reads: None,
            stage_range,
            target: state.field_target.clone(),
            array: suffix.is_empty(),
            scope: state.scope.clone(),
            event_families: state.event_families.clone(),
            types: state.types.clone(),
            repos: state.repos.clone(),
            selection: state.selection.clone(),
            search: state.search.clone(),
            strict_sources: state.strict_sources.clone(),
            in_selector: state.in_selector.clone(),
            field: mapped.clone(),
            written_name: None,
            case_literals,
            tested: false,
            sought: Some(Vec::new()),
            alternative_read: false,
            derived: if suffix.is_empty() {
                state.array_produces(array)
                    || flat_write
                        && state
                            .derived
                            .iter()
                            .any(|f| indexed_member(f, array) == Some(""))
            } else {
                state.member_produces(&mapped)
            },
            conditional: if suffix.is_empty() {
                state.array_conditional(array)
                    || flat_write
                        && state
                            .conditional
                            .iter()
                            .any(|f| indexed_member(f, array) == Some(""))
            } else {
                state.member_conditional(&mapped)
            },
            origin: state.origin,
            uncertain_source: state.uncertain_source
                || state.unverified(field)
                || state.unverified(&mapped),
            unverified_output: state.unverified(field) || state.unverified(&mapped),
            relaxed_type: state.relaxed_type,
            relaxed_event: state.relaxed_event,
            unavailable,
            removed: false,
            one_field: false,
            clause_only: false,
            unexported_by: unavailable.then(|| state.unexported_by(&mapped)).flatten(),
        };
    }
    let missing_lookup_member = state.available.as_ref().is_some_and(|available| {
        if available.contains(field)
            || state.unverified_fields.contains(field)
            || state.unknown_enrichment
            || state.unknown_namespace(field)
        {
            return false;
        }
        state.lookup_arrays.iter().any(|(root, lookup)| {
            field
                .strip_prefix(root.trim_end_matches("[]"))
                .and_then(|suffix| suffix.strip_prefix('['))
                .and_then(|suffix| suffix.split_once("]."))
                .and_then(|(index, member)| Some((index.parse::<u64>().ok()?, member)))
                .is_some_and(|(index, member)| {
                    lookup.rows.is_some_and(|rows| index >= rows)
                        || !lookup
                            .columns
                            .iter()
                            .any(|column| field_change_covers(column, member))
                })
        })
    });
    let unavailable = state.absent(field) || missing_lookup_member;
    let removed = state.stays_removed(field);
    let derived = state.produces(field);
    let conditional = state.conditional(field);
    let incoming = !derived && !conditional && !removed && !state.unverified(field);
    let clause_only = if incoming && let Some(in_filter) = event_read {
        let mut event_reads = state.event_reads.borrow_mut();
        let clause_only = state.set_in_clause(field) && !event_reads.contains_key(field);
        *event_reads.entry(field.into()).or_default() |= in_filter && !unavailable;
        clause_only
    } else {
        false
    };
    Requirement {
        advice: missing_lookup_member.then_some(ReadAdvice::LookupMember),
        quoted_event_reads: None,
        stage_range,
        target: state.field_target.clone(),
        array: false,
        scope: state.scope.clone(),
        event_families: state.event_families.clone(),
        types: state.types.clone(),
        repos: state.repos.clone(),
        selection: state.selection.clone(),
        search: state.search.clone(),
        strict_sources: state.strict_sources.clone(),
        in_selector: state.in_selector.clone(),
        field: field.into(),
        written_name: None,
        case_literals,
        tested: false,
        sought: Some(Vec::new()),
        alternative_read: false,
        derived,
        conditional,
        origin: state.origin,
        uncertain_source: state.uncertain_source || state.unverified(field),
        unverified_output: state.unverified(field),
        relaxed_type: state.relaxed_type,
        relaxed_event: state.relaxed_event,
        unavailable,
        unexported_by: unavailable.then(|| state.unexported_by(field)).flatten(),
        removed,
        one_field: false,
        clause_only,
    }
}
fn element_written(fields: &BTreeSet<String>, array: &str) -> bool {
    array.ends_with("[]") && fields.iter().any(|field| array_element(field, array))
}
fn add_array(state: &Flow, array: &str, flat: bool, out: &mut GroundingScan<'_>) {
    let field = local_field(state, array);
    let unavailable = state.array_absent(&field, flat);
    let covers_array = |removed: &Removal| removed.covers_array(&field, flat);
    let removed = unavailable
        && !state.unverified(&field)
        && (!state.removed.iter().any(covers_array)
            || state.unwritten_removals.iter().any(covers_array));
    let one_field = removed
        && state.available.as_ref().is_some_and(|fields| {
            field
                .strip_suffix("[]")
                .is_some_and(|name| fields.contains(name))
        });
    let derived = state.array_produces(&field) || element_written(&state.derived, &field);
    let conditional =
        state.array_conditional(&field) || element_written(&state.conditional, &field);
    let incoming = !derived && !conditional && !removed && !state.unverified(&field);
    let mut event_reads = state.event_reads.borrow_mut();
    let clause_only = incoming && state.set_in_clause(&field) && !event_reads.contains_key(&field);
    if incoming {
        event_reads.entry(field.clone()).or_default();
    }
    let requirement = Requirement {
        advice: None,
        quoted_event_reads: None,
        stage_range: out.stage_range,
        target: state.field_target.clone(),
        array: true,
        scope: state.scope.clone(),
        event_families: state.event_families.clone(),
        types: state.types.clone(),
        repos: state.repos.clone(),
        selection: state.selection.clone(),
        search: state.search.clone(),
        strict_sources: state.strict_sources.clone(),
        in_selector: state.in_selector.clone(),
        case_literals: Vec::new(),
        tested: false,
        sought: Some(Vec::new()),
        alternative_read: false,
        derived,
        conditional,
        origin: state.origin,
        uncertain_source: state.uncertain_source || state.unverified(&field),
        unverified_output: state.unverified(&field),
        relaxed_type: state.relaxed_type,
        relaxed_event: state.relaxed_event,
        unavailable,
        removed,
        one_field,
        clause_only,
        unexported_by: unavailable.then(|| state.unexported_by(&field)).flatten(),
        field,
        written_name: None,
    };
    out.requirements.push(ScannedRead {
        requirement,
        comparison: None,
    });
}

fn add_unknown(state: &Flow, field: &str, out: &mut GroundingScan<'_>) {
    out.requirements.push(ScannedRead {
        requirement: unknown_requirement(state, field, out.stage_range),
        comparison: None,
    });
}

fn unknown_requirement(
    state: &Flow,
    field: &str,
    stage_range: Option<(usize, usize)>,
) -> Requirement {
    Requirement {
        advice: None,
        quoted_event_reads: None,
        stage_range,
        target: state.field_target.clone(),
        array: false,
        scope: state.scope.clone(),
        event_families: state.event_families.clone(),
        types: state.types.clone(),
        repos: state.repos.clone(),
        selection: state.selection.clone(),
        search: state.search.clone(),
        strict_sources: state.strict_sources.clone(),
        in_selector: state.in_selector.clone(),
        field: field.into(),
        written_name: None,
        case_literals: Vec::new(),
        tested: false,
        sought: Some(Vec::new()),
        alternative_read: false,
        derived: false,
        conditional: false,
        origin: state.origin,
        uncertain_source: true,
        unverified_output: true,
        relaxed_type: state.relaxed_type,
        relaxed_event: state.relaxed_event,
        unavailable: false,
        removed: false,
        one_field: false,
        clause_only: false,
        unexported_by: None,
    }
}

fn probe_star_fields(
    c: &Call,
    spec: &crate::catalog::Function,
    name: &str,
    args: &BTreeMap<String, &Value>,
    state: &Flow,
    out: &mut GroundingScan<'_>,
) {
    let Some(probes) = &mut out.star_probes else {
        return;
    };
    if state.origin != Origin::Deployment {
        return;
    }
    for field in spec.literal_star_fields(name, args, args) {
        if !state.absent(field) && local_binding(state, field).is_none() {
            probes.push((
                ((c.start, c.end), name.into(), field.into()),
                unknown_requirement(state, field, out.stage_range),
            ));
        }
    }
}
fn array_field_message(field: &str, use_: ArrayFieldUse) -> String {
    use language::ast::{field as render_field, quote};
    let array = field.strip_suffix("[]").unwrap_or(field);
    let index = |i| {
        if field.contains("[]") {
            render_field(&field.replace("[]", &format!("[{i}]")))
        } else {
            render_field(&format!("{field}[{i}]"))
        }
    };
    let first = index(0);
    let second = index(1);
    let quoted = quote(field);
    let array_path = language::validate::suffixed_array_path(&format!("{array}[]"));
    let prefix = render_field(array);
    let repair = match (use_, array_path.as_deref().map(quote)) {
        (ArrayFieldUse::Filter, Some(array_path)) => {
            format!("To match an element, use array:contains({array_path}, value=…).")
        }
        (ArrayFieldUse::Projection, _) => format!(
            "To show or group all elements as one text, run concatArray({prefix}, as=array_text) first."
        ),
        (ArrayFieldUse::Count, Some(array_path)) => {
            format!("To count elements in each event, use array:length({array_path}).")
        }
        (ArrayFieldUse::Drop { .. }, _) if field.contains("[]") && !field.ends_with("[]") => {
            let glob = quote(&field.replace("[]", "[*]"));
            format!("To remove these indexed fields, use drop({glob}, mode=glob).")
        }
        (ArrayFieldUse::Drop { descendants: true }, _) => {
            let glob = quote(&format!("{array}[*"));
            format!("To remove the indexed fields and their members, use drop({glob}, mode=glob).")
        }
        (ArrayFieldUse::Drop { .. }, Some(array_path)) => {
            format!("To remove the array elements, use array:drop({array_path}).")
        }
        _ => {
            format!("Read an indexed field or use split({prefix}) for one row per element.")
        }
    };
    if matches!(use_, ArrayFieldUse::Drop { .. }) {
        format!(
            "drop() removes {quoted} only if a field has that exact name. Array elements are stored in fields such as {first} and {second}. {repair}"
        )
    } else {
        format!(
            "The array has no field called {quoted}. Its elements are stored in fields such as {first} and {second}. {repair}"
        )
    }
}

fn unit_read_advice(name: &str) -> Option<ReadAdvice> {
    if !name.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    if language::validate::valid_duration_literal(name) {
        return Some(ReadAdvice::Duration);
    }
    let unit = name.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
    let number = &name[..name.len() - unit.len()];
    (matches!(
        unit,
        "B" | "KB" | "MB" | "GB" | "TB" | "PB" | "KiB" | "MiB" | "GiB" | "TiB" | "PiB"
    ) && number.parse::<f64>().is_ok_and(f64::is_finite))
    .then_some(ReadAdvice::DataSize)
}

fn all_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

fn literal_read_advice(name: &str) -> Option<ReadAdvice> {
    if name.strip_suffix('f').is_some_and(all_digits) {
        return None;
    }
    let unsigned = name.strip_prefix('-').unwrap_or(name);
    let sign = if name.starts_with('-') { "-" } else { "" };
    let text = language::ast::quote(name);
    let advice = if matches!(name, "TRUE" | "True" | "FALSE" | "False") {
        format!("Write {} for a Boolean.", name.to_ascii_lowercase())
    } else if matches!(name, "NaN" | "nan" | "inf" | "Infinity") {
        "Use a finite number or omit the value.".into()
    } else if matches!(name.len(), 32 | 40 | 56 | 64 | 96 | 128)
        && name.bytes().all(|b| b.is_ascii_hexdigit())
        || name.split('.').count() >= 3 && name.split('.').all(all_digits)
        || name.contains(':') && name.parse::<std::net::Ipv6Addr>().is_ok()
    {
        format!("Put the literal text in double quotes: {text}.")
    } else if let Some(value) = [
        ("0x", 16),
        ("0X", 16),
        ("0b", 2),
        ("0B", 2),
        ("0o", 8),
        ("0O", 8),
    ]
    .into_iter()
    .find_map(|(prefix, radix)| u64::from_str_radix(unsigned.strip_prefix(prefix)?, radix).ok())
    {
        format!("For a number, write {sign}{value}; for literal text, write {text}.")
    } else if unsigned.contains('_') && unsigned.split('_').all(all_digits) {
        format!(
            "Write the number without underscores: {}.",
            name.replace('_', "")
        )
    } else if let Some(digits) = unsigned.strip_suffix('L').filter(|s| all_digits(s)) {
        format!("Write the number without L: {sign}{digits}.")
    } else if language::parser::signed_exponent(name) && sign.is_empty() {
        match name.parse::<f64>() {
            Ok(number) if number != 0.0 && number.is_finite() => {
                format!("Write the plain decimal number {number}.")
            }
            _ => "Write the value as a plain decimal number.".into(),
        }
    } else if let Some(number) = name
        .strip_suffix('%')
        .and_then(|digits| digits.parse::<f64>().ok())
        && number.is_finite()
    {
        format!("Write the plain number {}.", number / 100.0)
    } else if let Some((digits, scale)) = [('k', 1e3), ('K', 1e3), ('M', 1e6)]
        .into_iter()
        .find_map(|(suffix, scale)| Some((name.strip_suffix(suffix)?, scale)))
        && let Ok(value) = digits.parse::<f64>()
        && (value * scale).is_finite()
    {
        format!("Write the plain number {}.", value * scale)
    } else if unsigned.strip_suffix(['e', 'E']).is_some_and(all_digits) {
        "Complete the exponent or write a plain number.".into()
    } else if !sign.is_empty()
        && unsigned.starts_with(|c: char| c.is_ascii_digit())
        && !unsigned.contains(['+', '-', '*', '/', '%', '^'])
    {
        format!("Use a plain number or write getField({text}) to read that field.")
    } else if let Some(unit) = unit_read_advice(name) {
        return Some(unit);
    } else if name.starts_with(|c: char| c.is_ascii_digit()) && !name.contains(['%', '^', '*']) {
        format!("Put the literal text in double quotes: {text}.")
    } else {
        return None;
    };
    Some(ReadAdvice::FieldLiteral(advice))
}

fn null_word(name: &str) -> bool {
    matches!(name, "null" | "NULL" | "None" | "nil")
}

fn arithmetic_date(source: &str) -> bool {
    let Some(separator @ ('-' | '/')) = source.get(4..5).and_then(|s| s.chars().next()) else {
        return false;
    };
    let mut parts = source.split(separator);
    let (Some(year), Some(month), Some(day), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if !(all_digits(year)
        && all_digits(month)
        && all_digits(day)
        && month.len() <= 2
        && day.len() <= 2)
    {
        return false;
    }
    let date = format!("{year}-{month:0>2}-{day:0>2}");
    language::validate::date_field_literal(&date)
}

fn mark_read(state: &Flow, out: &mut GroundingScan<'_>, advice: Option<ReadAdvice>) {
    if let Some(read) = out
        .requirements
        .last_mut()
        .map(|read| &mut read.requirement)
        && read.advice.is_none()
        && !read.derived
        && !read.conditional
        && !state.named_inputs.contains(&read.field)
    {
        if advice == Some(ReadAdvice::QuotedField) {
            read.quoted_event_reads = Some(state.event_reads.clone());
        }
        read.advice = advice;
    }
}

fn expression_fields(v: &Value, state: &Flow, out: &mut GroundingScan<'_>) {
    if let Some(call) = crate::catalog::negated_scalar_lookup(v) {
        scan_call(call, state, out, true, false);
        return;
    }
    match v {
        Value::Word(s) => {
            add(state, s, out);
            if local_binding(state, s).is_none() {
                mark_read(state, out, literal_read_advice(s));
            }
        }
        Value::Binary {
            left,
            op,
            right,
            range,
        } => {
            if let Some(range) = range
                && let Some(text) = out.query_text.get(range.clone())
                && arithmetic_date(text)
            {
                let quoted = language::ast::quote(text);
                let mut diagnostic = Diagnostic::warning(
                    "CQL_FIELD_LITERAL",
                    format!(
                        "The expression reads {quoted} as arithmetic. Put the date in double quotes, or use epoch milliseconds for a numeric comparison."
                    ),
                );
                diagnostic.span = Some(Box::new(language::ast::span(
                    out.query_text,
                    range.start,
                    range.end,
                )));
                out.warnings.push(diagnostic);
            }
            for (operand, other) in [(left, right), (right, left)] {
                expression_fields(operand, state, out);
                if matches!(op.as_str(), "==" | "!=")
                    && matches!(operand.as_ref(), Value::Word(name) if null_word(name) && local_binding(state, name).is_none())
                {
                    let comparison = plain_expression_field(other)
                        .filter(|name| !null_word(name))
                        .map(|field| NullComparison {
                            field: field.into(),
                            absent: op == "==",
                            range: range.as_ref().map(|r| (r.start, r.end)),
                        });
                    mark_read(state, out, Some(ReadAdvice::Null(comparison)));
                }
            }
        }
        Value::Unary { value, .. } => expression_fields(value, state, out),
        Value::Call(c) => {
            scan_call(c, state, out, false, false);
        }
        Value::Array(xs) => {
            for x in xs {
                expression_fields(x, state, out);
            }
        }
        Value::Query { pipeline, .. } => {
            scan_subquery(pipeline, independent(state), out);
        }
        _ => {}
    }
}

fn plain_expression_field(value: &Value) -> Option<&str> {
    match value {
        Value::Word(name) => Some(name),
        Value::Call(call) if call.name.eq_ignore_ascii_case("getField") && call.args.len() == 1 => {
            let resolved = crate::catalog::resolve(call)?;
            match resolved.arguments.get("source")? {
                Value::String(name) => Some(name),
                _ => None,
            }
        }
        _ => None,
    }
}

fn test_text_equality(value: &Value, negated: bool) -> Option<&str> {
    let Value::Binary {
        left, op, right, ..
    } = value
    else {
        return None;
    };
    let equality = if negated { "!=" } else { "==" };
    if op != equality {
        return None;
    }
    match (left.as_ref(), right.as_ref()) {
        (Value::Word(_), Value::String(text)) | (Value::String(text), Value::Word(_))
            if !text.contains(['*', '?', '\\']) =>
        {
            Some(text)
        }
        _ => None,
    }
}

fn quoted_field_advice(names: &[String]) -> String {
    let (shown, noun) = match names {
        [first @ .., last] if !first.is_empty() => {
            (format!("{} and {last}", first.join(", ")), "field names")
        }
        _ => (names.concat(), "a field name"),
    };
    format!(
        "This argument reads {shown} as {noun}. To insert literal text, put it in a format() pattern or assign it to a field first."
    )
}

fn null_comparison_advice(
    name: &str,
    comparison: Option<&NullComparison>,
    query: &str,
    stage: Option<(usize, usize)>,
) -> String {
    let prefix = format!("The expression reads {name} as a field name.");
    let Some(comparison) = comparison else {
        return format!(
            "{prefix} Use wildcard(field=FIELD, pattern=\"*\") for presence, or negate it with ! for absence. In a filter, use FIELD=* or FIELD!=*."
        );
    };
    let field = language::ast::field(&comparison.field);
    let predicate = format!(
        "{}wildcard(field={field}, pattern=\"*\")",
        if comparison.absent { "!" } else { "" }
    );
    let replacement = (|| {
        let (start, end) = stage?;
        let stage = query.get(start..end)?;
        let (left, right) = comparison.range?;
        let range = left.checked_sub(start)?..right.checked_sub(start)?;
        stage.get(range.clone())?;
        let plain_test = stage[..range.start].trim().eq_ignore_ascii_case("test(")
            && stage[range.end..].trim() == ")";
        if !plain_test && stage.len() > 160 {
            return None;
        }
        let direct_test = plain_test
            || match language::parser::parse(stage).ok()?.steps.as_slice() {
                [Step::Call(call) | Step::Filter(Filter::Call(call))]
                    if call.name.eq_ignore_ascii_case("test") =>
                {
                    crate::catalog::resolve(call).is_some_and(|resolved| {
                        matches!(resolved.arguments.get("expression"),
                        Some(Value::Binary { range: Some(comparison), .. }) if *comparison == range)
                    })
                }
                _ => false,
            };
        let replacement = if direct_test {
            language::ast::presence_filter(&comparison.field, comparison.absent)
        } else {
            let mut updated = stage.to_owned();
            updated.replace_range(range, &predicate);
            updated
        };
        let parsed = language::parser::parse(&replacement).ok()?;
        let report = language::validate::validate(&parsed, &replacement);
        if report.status != Acceptance::Accepted
            || report.diagnostics.iter().any(is_unanswered_blocking)
        {
            return None;
        }
        let remaining = requirements(
            &parsed,
            &replacement,
            None,
            &Context::default(),
            false,
            &[],
            &mut Grounding::default(),
            &[],
        );
        (!remaining.reads.iter().any(|r| {
            r.removed
                || r.advice
                    .as_ref()
                    .is_some_and(|advice| *advice != ReadAdvice::QuotedField)
        }))
        .then_some(replacement)
    })();
    match replacement {
        Some(replacement) => format!("{prefix} Write {replacement}."),
        None => format!(
            "{prefix} Use {predicate} to test {}.",
            if comparison.absent {
                "absence"
            } else {
                "presence"
            }
        ),
    }
}

fn step_aggregates(step: &Step) -> bool {
    match step {
        Step::Call(call) => crate::catalog::function(&call.name)
            .is_some_and(|function| function.effect == crate::catalog::Effect::Aggregate),
        Step::Assign { value, .. } => crate::catalog::assigned_aggregate(value).is_some(),
        _ => false,
    }
}

fn correlation_input_fields(
    state: &Flow,
    args: &BTreeMap<String, &Value>,
    out: &mut GroundingScan<'_>,
    aggregation: bool,
) {
    if let Some(globals) = args.get("globalConstraints") {
        for field in fields_of(globals) {
            add(state, &field, out);
        }
    }
    if let Some(dimension) = args.get("sequenceBy") {
        for field in fields_of(dimension) {
            if aggregation
                || !matches!(field.as_str(), "@timestamp" | "@id")
                || !state.absent(&field)
            {
                add(state, &field, out);
            }
        }
    } else if aggregation || !state.absent("@timestamp") {
        add(state, "@timestamp", out);
    }
}

// Every grounding pass stops at the first catch-all, even when its body drops all events.
fn reachable_arms(arms: &[(Pattern, Pipeline)]) -> &[(Pattern, Pipeline)] {
    let end = arms
        .iter()
        .position(|(pattern, _)| matches!(pattern, Pattern::Any))
        .map_or(arms.len(), |index| index + 1);
    &arms[..end]
}

fn correlation_inputs(
    pipeline: &Pipeline,
    mut state: Flow,
    args: &BTreeMap<String, &Value>,
    out: &mut GroundingScan<'_>,
) -> Option<Flow> {
    // Trace only paths that have not aggregated. The ordinary scan records all query reads.
    let mut trace = GroundingScan {
        borrowed: out.borrowed,
        stage_range: None,
        lookup_input: None,
        projection_names: crate::catalog::ProjectionNames::new(pipeline),
        strict_query: out.strict_query,
        literal_equalities: out.literal_equalities,
        ignore_event: out.ignore_event,
        requirements: Vec::new(),
        named_sources: Vec::new(),
        colon_query: None,
        colons: Vec::new(),
        warnings: Vec::new(),
        drop_advice: Vec::new(),
        query_text: out.query_text,
        star_probes: None,
        record_kind_context: None,
        first_pipeline: false,
        skip_next_kind_check: true,
        query: None,
    };
    let mut start = 0;
    let semantic_steps: Vec<_> = pipeline.steps.iter().map(Step::semantic).collect();
    for (index, step) in semantic_steps.iter().enumerate() {
        let step = step.as_ref();
        if !step_aggregates(step) && !matches!(step, Step::Case(_) | Step::Match { .. }) {
            continue;
        }
        state = scan_pipeline(
            &Pipeline {
                advisories: vec![],
                step_ranges: vec![],
                steps: pipeline.steps[start..index].to_vec(),
            },
            state,
            &mut trace,
        );
        trace.requirements.clear();
        if step_aggregates(step) {
            state.export = out.query.clone().map(Export::Query);
            correlation_input_fields(&state, args, out, true);
            return None;
        }
        let pending = match step {
            Step::Case(branches) => branches
                .iter()
                .filter(|branch| !crate::assess::rejects_all(branch))
                .filter_map(|branch| correlation_inputs(branch, state.clone(), args, out))
                .collect::<Vec<_>>(),
            Step::Match { field, arms } => reachable_arms(arms)
                .iter()
                .enumerate()
                .filter(|(_, (_, branch))| !crate::assess::rejects_all(branch))
                .filter_map(|(index, (pattern, branch))| {
                    let dropping = arms[..index].iter();
                    let dropping = dropping.filter(|(_, arm)| crate::assess::rejects_all(arm));
                    let incoming = scan_pipeline(
                        &Pipeline {
                            advisories: vec![],
                            step_ranges: vec![],
                            steps: vec![Step::Match {
                                field: field.clone(),
                                arms: dropping
                                    .cloned()
                                    .chain([(pattern.clone(), Pipeline::default())])
                                    .collect(),
                            }],
                        },
                        state.clone(),
                        &mut trace,
                    );
                    trace.requirements.clear();
                    correlation_inputs(branch, incoming, args, out)
                })
                .collect::<Vec<_>>(),
            _ => unreachable!("only conditional steps remain"),
        };
        if pending.is_empty() {
            return None;
        }
        state = merge_branches(&state, pending, out.ignore_event);
        start = index + 1;
    }
    Some(scan_pipeline(
        &Pipeline {
            advisories: vec![],
            step_ranges: vec![],
            steps: pipeline.steps[start..].to_vec(),
        },
        state,
        &mut trace,
    ))
}

fn scan_call(
    c: &Call,
    state: &Flow,
    out: &mut GroundingScan<'_>,
    negated: bool,
    filtering: bool,
) -> Option<Flow> {
    let resolved = crate::catalog::resolve(c)?;
    if resolved.function.name == "in"
        && resolved.arguments.get("field").is_some_and(|value| {
            fields_of(value).iter().any(|field| {
                matches!(field.as_str(), "#repo" | "#type") && !wrote_field(state, field)
            })
        })
    {
        let parameterized = state.in_selector.get() == Some(SourceMembership::Parameterized)
            || out
                .strict_query
                .is_some_and(|query| query.get(c.start..c.end).is_none_or(takes_parameters));
        state.in_selector.set(Some(if parameterized {
            SourceMembership::Parameterized
        } else {
            SourceMembership::Literal
        }));
    }
    if !resolved.diagnostics.is_empty() {
        return None;
    }
    if resolved.function.name == "in" && filtering && !negated {
        let names = |field: &str| {
            let names = in_names(c, field, false).filter(|_| state.selects_tag(field));
            names.map_or_else(BTreeSet::new, |names| names.listed)
        };
        let scopes = state.scopes(names("#repo"), names("#type"));
        out.name_sources(state, scopes);
    }
    if resolved.function.name == "correlate" {
        let aggregations = resolved
            .arguments
            .get("aggregation")
            .map(|v| v.items())
            .unwrap_or_default();
        let queries = resolved
            .queries
            .iter()
            .map(|v| (*v, false))
            .chain(aggregations.iter().map(|v| (v, true)))
            .collect::<Vec<_>>();
        let mut contexts = BTreeMap::new();
        for (value, aggregation) in &queries {
            if let Value::Query {
                label: Some(name),
                pipeline,
                ..
            } = value
            {
                // Correlation aggregation queries are scanned in pieces for field flow.
                check_record_kinds(pipeline, state, out, true);
                out.query = Some(name.clone());
                let export = Some(Export::Query(name.clone()));
                let mut branch = state.clone();
                branch.in_selector = Rc::default();
                let end = branch.start_search();
                if *aggregation {
                    if let Some(mut input) =
                        correlation_inputs(pipeline, branch.clone(), &resolved.arguments, out)
                    {
                        input.export = export.clone();
                        correlation_input_fields(&input, &resolved.arguments, out, true);
                    }
                } else {
                    out.skip_next_kind_check = true;
                    let mut input = scan_pipeline(pipeline, branch, out);
                    let _ = end.set(input.search_sources());
                    input.export = export;
                    correlation_input_fields(&input, &resolved.arguments, out, false);
                    contexts.insert(name.clone(), input);
                    continue;
                }
                out.skip_next_kind_check = true;
                let mut local = scan_pipeline(pipeline, branch, out);
                let _ = end.set(local.search_sources());
                local.export = export;
                contexts.insert(name.clone(), local);
            }
        }
        out.query = None;
        for (value, aggregation) in &queries {
            let Value::Query {
                label: Some(name),
                pipeline,
                attributes,
            } = value
            else {
                continue;
            };
            let Some(local) = contexts.get(name) else {
                continue;
            };
            if !aggregation {
                for attr in attributes.iter().filter(|a| {
                    a.name.as_deref() == Some("include")
                        && !crate::catalog::query_all_fields(&a.value)
                }) {
                    for field in fields_of(&attr.value) {
                        add(local, &field, out);
                    }
                }
            }
            for (_, target, _) in crate::catalog::correlation_links(pipeline) {
                if let Some((other, key)) = target.split_once('.')
                    && let Some(foreign) = contexts.get(other)
                {
                    add(foreign, key, out);
                }
            }
        }
        let columns = contexts
            .iter()
            .map(|(name, flow)| (name.clone(), flow.known_columns().cloned()))
            .collect();
        let (mut outputs, unknown_prefixes) =
            crate::catalog::correlation_outputs(&resolved.arguments, &queries, &columns);
        let labelled_removals = |removals: fn(&Flow) -> &BTreeSet<Removal>| {
            contexts
                .iter()
                .flat_map(|(name, flow)| {
                    removals(flow)
                        .iter()
                        .map(move |removal| removal.qualified(name))
                })
                .collect::<BTreeSet<_>>()
        };
        let removed = labelled_removals(|flow| &flow.removed);
        let unwritten_removals = labelled_removals(|flow| &flow.unwritten_removals);
        outputs.retain(|f| {
            f.split_once('.').map_or_else(
                || !removed_matches(&removed, f),
                |(name, sub)| {
                    contexts
                        .get(name)
                        .map_or_else(|| !removed_matches(&removed, f), |flow| !flow.absent(sub))
                },
            )
        });
        let mandatory_labels: BTreeSet<String> = queries
            .iter()
            .filter(|(_, aggregation)| !*aggregation)
            .filter_map(|(value, _)| match value {
                Value::Query {
                    label: Some(name), ..
                } => Some(name.clone()),
                _ => None,
            })
            .collect();
        let include_all_labels: BTreeSet<String> = queries
            .iter()
            .filter(|(_, aggregation)| !*aggregation)
            .filter_map(|(value, _)| match value {
                Value::Query {
                    label: Some(name),
                    attributes,
                    ..
                } if attributes.iter().any(|a| {
                    a.name.as_deref() == Some("include")
                        && crate::catalog::query_all_fields(&a.value)
                }) =>
                {
                    Some(name.clone())
                }
                _ => None,
            })
            .collect();
        let branch_available: BTreeMap<String, BTreeSet<String>> = contexts
            .iter()
            .filter_map(|(name, flow)| {
                flow.available
                    .as_ref()
                    .map(|cols| (name.clone(), cols.clone()))
            })
            .collect();
        return Some(Flow {
            target: state.target.clone(),
            field_target: state.target.clone(),
            derived: outputs.clone(),
            available: Some(outputs.clone()),
            removed: removed.clone(),
            unwritten_removals,
            unknown_prefixes,
            tables: state.tables.clone(),
            export: Some(Export::Correlate {
                labels: contexts.into_keys().collect(),
                mandatory_labels,
                include_all_labels,
                branch_available,
                outputs,
                removed,
                removed_after: BTreeSet::new(),
            }),
            ..Flow::default()
        });
    }
    // The omitted sort key is evidence from this pipeline, not a source field.
    for field in resolved.function.default_read_fields(&resolved.arguments) {
        if field.starts_with('<') {
            add_unknown(state, field, out);
        } else if resolved.function.name == "split" {
            add_array(state, field, false, out);
        } else if resolved.function.name != "sort"
            || state.produces(field)
            || state.conditional(field)
            || state.absent(field)
        {
            add(state, field, out);
        }
    }
    if resolved.function.name == "split" {
        let prefix = resolved
            .arguments
            .get("field")
            .and_then(|v| v.text())
            .unwrap_or("_events");
        for field in split_members(state, prefix) {
            add(state, &field, out);
        }
    }
    if resolved.function.name == "eval" {
        let mut local = state.clone();
        let lookup_input = out.lookup_input.clone();
        for (name, value) in &resolved.ordered {
            expression_fields(value, &local, out);
            let definite = definite_value(value, &local) || local.definite.contains(name);
            write(&mut local, name.clone(), definite);
            if let Some(input) = &mut out.lookup_input {
                write(Rc::make_mut(input), name.clone(), definite);
            }
        }
        out.lookup_input = lookup_input;
        return None;
    }
    if resolved.function.name == "getField"
        && let Some(source) = resolved.arguments.get("source")
    {
        if let Value::String(field) = source {
            add(state, field, out);
        } else {
            expression_fields(source, state, out);
            add_unknown(state, "<runtime-field-name>", out);
        }
    }
    let external = || Flow {
        origin: Origin::External,
        ..Flow::default()
    };
    let stored = (resolved.function.name == "persistedAggregationTable").then(external);
    let foreign = stored.or_else(|| {
        let value = resolved.arguments.get("query")?;
        if resolved.function.name == "remoteTable" {
            let external = external();
            return Some(if let Value::Query { pipeline, .. } = value {
                scan_subquery(pipeline, external, out)
            } else {
                external
            });
        }
        if let Value::Query { pipeline, .. } = value {
            Some(scan_subquery(
                pipeline,
                query_context(state, &resolved.arguments),
                out,
            ))
        } else {
            None
        }
    });
    let table_name = resolved
        .arguments
        .get("file")
        .and_then(|value| value.text());
    let table = table_name.and_then(|name| state.tables.get(name));
    let function = resolved.function.name;
    if function == "eval" {
        let mut local = state.clone();
        for (field, value) in &resolved.ordered {
            expression_fields(value, &local, out);
            let definite = definite_value(value, &local) || local.definite.contains(field);
            write(&mut local, field.clone(), definite);
        }
        return None;
    }
    let side = match function {
        "join" | "defineTable" => Cow::Owned(format!("the {function} subquery")),
        "match" | "matchAsArray" | "readFile" if table.is_some() => {
            Cow::Owned(format!("table {:?}", table_name.unwrap_or_default()))
        }
        _ => Cow::Borrowed("the input tables"),
    };
    if resolved.function.name == "readFile" {
        let mut sources = Vec::new();
        let requested = resolved
            .arguments
            .get("include")
            .map(|v| fields_of(v).into_iter().collect::<BTreeSet<_>>())
            .unwrap_or_default();
        let mut provided = BTreeSet::new();
        {
            for name in resolved.resource_names() {
                let mut source = state.tables.get(&name).cloned().unwrap_or_else(|| Flow {
                    origin: Origin::External,
                    field_target: state.target.clone(),
                    ..Flow::default()
                });
                if source.origin == Origin::External {
                    add_unknown(&source, &format!("<resource:{name}>"), out);
                }
                if let Some(include) = resolved.arguments.get("include") {
                    probe_star_fields(
                        c,
                        resolved.function,
                        "include",
                        &resolved.arguments,
                        &source,
                        out,
                    );
                    let fields: BTreeSet<_> = fields_of(include)
                        .into_iter()
                        .filter(|field| !source.absent(field))
                        .collect();
                    provided.extend(fields.iter().cloned());
                    for field in &fields {
                        add(&source, field, out);
                    }
                    project(&mut source, fields);
                }
                sources.push(source);
            }
        }
        let mut source = merge_branches(&Flow::default(), sources, out.ignore_event);
        source.target = state.target.clone();
        source.tables = state.tables.clone();
        for missing in requested.difference(&provided) {
            add_foreign_column(&source, missing, &side, out);
        }
        return Some(source);
    }
    for value in &resolved.queries {
        if let Value::Query { pipeline, .. } = value {
            scan_subquery(pipeline, independent(state), out);
        }
    }
    let after_clauses = matches!(function, "selfJoin" | "selfJoinFilter")
        .then(|| resolved.arguments.get("where"))
        .flatten()
        .map(|clauses| {
            // Only events that match a clause pass with prefilter=true.
            let prefilter = resolved.arguments.get("prefilter");
            let passed_on = prefilter.is_some_and(|value| value.boolean() != Some(false));
            scan_clauses(clauses, state, passed_on, out)
        });
    let earlier_reads = out.requirements.len();
    for (name, value) in &resolved.arguments {
        if name == "where" && after_clauses.is_some() {
            continue;
        }
        if negated
            && matches!(resolved.function.name, "join" | "match" | "matchAsArray")
            && name == "include"
        {
            continue;
        }
        if name == "source" && resolved.function.name == "getField" {
            continue;
        }
        if name == "query" && foreign.is_some() {
            continue;
        }
        if resolved.function.name.starts_with("time:")
            && name == "timezoneField"
            && resolved.arguments.contains_key("timezone")
        {
            continue;
        }
        let role = resolved.function.argument_role(name);
        if (function, name.as_str()) == ("formatTime", "field")
            && let Value::String(text) = value
            && (numeric_field(text) || language::validate::date_field_literal(text))
        {
            add(state, text, out);
            mark_read(state, out, Some(ReadAdvice::TimeField));
            continue;
        }
        if role == crate::catalog::ArgumentRole::ForeignField {
            let external = external();
            let context = foreign.as_ref().or(table).unwrap_or(&external);
            probe_star_fields(
                c,
                resolved.function,
                name,
                &resolved.arguments,
                context,
                out,
            );
            for field in fields_of(value) {
                if !(matches!(resolved.function.name, "defineTable" | "remoteTable")
                    && name == "include"
                    && crate::catalog::all_columns(value))
                {
                    add_foreign_column(context, &field, &side, out);
                }
            }
        } else if role == crate::catalog::ArgumentRole::Renames {
            probe_star_fields(c, resolved.function, name, &resolved.arguments, state, out);
            for (old, _) in crate::catalog::rename_bindings(&resolved.arguments) {
                add(state, old, out);
            }
        } else if role == crate::catalog::ArgumentRole::InputField {
            if function == "lowercase" && crate::catalog::sole_star(value) {
                continue;
            }
            let lookup_input = if name == "field" && matches!(function, "match" | "ioc:lookup") {
                out.lookup_input.clone()
            } else {
                None
            };
            let state = match (name.as_str(), &after_clauses) {
                ("collect" | "select", Some(after)) => after,
                _ => lookup_input.as_deref().unwrap_or(state),
            };
            probe_star_fields(c, resolved.function, name, &resolved.arguments, state, out);
            let quoted = match (function, name.as_str(), value) {
                ("concat" | "format", "field", Value::Array(items)) => items
                    .iter()
                    .filter_map(|item| match item {
                        Value::String(text) if text.chars().any(char::is_alphanumeric) => {
                            Some(text.as_str())
                        }
                        _ => None,
                    })
                    .collect::<HashSet<_>>(),
                _ => HashSet::new(),
            };
            for field in fields_of(value) {
                if resolved.function.field_pattern_argument(name) && field.contains(['*', '?']) {
                    if state.available.is_none() || state.unverified(&field) {
                        add_unknown(state, &field, out);
                    }
                    continue;
                }
                if resolved.function.name == "array:append" && name == "array" {
                    continue;
                }
                if resolved.function.name != "default" || !state.absent(&field) {
                    if resolved.function.name == "split" && name == "field" {
                        add_array(state, &format!("{field}[]"), false, out);
                    } else if matches!(resolved.function.argument_kind(name), Some("y" | "z"))
                        || name == "array"
                            && (field.ends_with("[]") || function.starts_with("array:"))
                    {
                        add_array(
                            state,
                            &format!("{}[]", field.trim_end_matches("[]")),
                            !function.starts_with("objectArray:"),
                            out,
                        );
                    } else {
                        if function == "in"
                            && name == "field"
                            && let Some(values) = resolved.arguments.get("values")
                        {
                            let ignore_case = resolved
                                .arguments
                                .get("ignoreCase")
                                .map_or(Some(false), |value| value.boolean());
                            let literals = match (ignore_case, values) {
                                (Some(false), Value::Array(values)) => values
                                    .iter()
                                    .filter_map(|value| match value {
                                        Value::String(text) | Value::Word(text) => {
                                            Some(text.clone())
                                        }
                                        _ => None,
                                    })
                                    .collect(),
                                _ => Vec::new(),
                            };
                            let mut read = named_read(
                                state,
                                &field,
                                literals,
                                false,
                                out,
                                false,
                                Some(ArrayFieldUse::Filter),
                            );
                            read.tested = filtering;
                            if filtering && !negated {
                                read.sought = ignore_case
                                    .filter(|_| {
                                        out.query_text
                                            .get(c.start..c.end)
                                            .is_none_or(|text| !takes_parameters(text))
                                    })
                                    .and_then(|ignore_case| membership_values(values, ignore_case));
                            }
                            out.requirements.push(ScannedRead {
                                requirement: read,
                                comparison: None,
                            });
                        } else {
                            let use_ = match function {
                                // CQL_ARRAY_NO_OUTPUT reports length() with its replacement.
                                "default" | "length" => None,
                                "count" => Some(ArrayFieldUse::Count),
                                "table" | "select" | "groupBy" | "top" | "timeChart"
                                | "collect" => Some(ArrayFieldUse::Projection),
                                "regex" => Some(ArrayFieldUse::Filter),
                                _ if filtering => Some(ArrayFieldUse::Filter),
                                _ => Some(ArrayFieldUse::Field),
                            };
                            out.requirements.push(ScannedRead {
                                requirement: named_read(
                                    state,
                                    &field,
                                    Vec::new(),
                                    false,
                                    out,
                                    false,
                                    use_,
                                ),
                                comparison: None,
                            });
                        }
                        if name == "field"
                            && value
                                .items()
                                .iter()
                                .any(|item| matches!(item, Value::String(text) if text == &field))
                            && language::validate::date_field_literal(&field)
                        {
                            mark_read(state, out, Some(ReadAdvice::TimeField));
                        } else if (function, name.as_str()) == ("communityId", "proto")
                            && (numeric_field(&field)
                                || matches!(
                                    field.to_ascii_lowercase().as_str(),
                                    "tcp"
                                        | "udp"
                                        | "icmp"
                                        | "icmpv6"
                                        | "ipv6-icmp"
                                        | "sctp"
                                        | "dccp"
                                        | "igmp"
                                        | "gre"
                                        | "esp"
                                        | "ah"
                                ))
                        {
                            mark_read(state, out, Some(ReadAdvice::ProtocolField));
                        } else if quoted.contains(field.as_str())
                            && !is_builtin_field(&field)
                            && local_binding(state, &field).is_none()
                        {
                            mark_read(state, out, Some(ReadAdvice::QuotedField));
                        }
                    }
                }
            }
        } else if role == crate::catalog::ArgumentRole::Expression {
            let first = out.requirements.len();
            expression_fields(value, state, out);
            if filtering
                && function == "test"
                && let Some(text) = test_text_equality(value, negated)
                && out
                    .query_text
                    .get(c.start..c.end)
                    .is_none_or(|text| !takes_parameters(text))
                && let [read] = &mut out.requirements[first..]
            {
                read.requirement.sought = Some(vec![SoughtValue::case_sensitive(text.into())]);
            }
        } else {
            if role == crate::catalog::ArgumentRole::Removal {
                probe_star_fields(c, resolved.function, name, &resolved.arguments, state, out);
            }
            match resolved.function.argument_scope(name) {
                crate::catalog::ArgumentScope::Independent => {
                    scan_queries(value, &independent(state), out);
                }
                crate::catalog::ArgumentScope::Aggregate if value.items().len() > 1 => {
                    // A function that finds nothing leaves the others their events.
                    let mut each = state.clone();
                    let end = each.start_search();
                    let functions = value.items().iter();
                    let results = functions.map(|function| match function {
                        Value::Query { pipeline, .. } => scan_inline(pipeline, each.clone(), out),
                        function => {
                            scan_queries(function, &each, out);
                            each.clone()
                        }
                    });
                    let results = results.collect();
                    let merged = merge_branches(state, results, out.ignore_event);
                    let _ = end.set(merged.search_sources());
                }
                crate::catalog::ArgumentScope::Continuing
                | crate::catalog::ArgumentScope::FilterQuery
                | crate::catalog::ArgumentScope::Aggregate => match value {
                    // The events or rows around these braces stay, whatever the braces find. A
                    // series that never starts has nothing.
                    Value::Query { pipeline, .. }
                        if name == "endmatch" || function == "appendAggregation" =>
                    {
                        scan_inline(pipeline, state.clone(), out);
                    }
                    _ => scan_queries(value, state, out),
                },
                crate::catalog::ArgumentScope::Inline
                | crate::catalog::ArgumentScope::ElementAggregate => {
                    let mut local = state.clone();
                    if let Some(array) = resolved.arguments.get("array").and_then(|v| v.text()) {
                        let array_name = if resolved.function.argument_kind("array") == Some("z") {
                            format!("{}[]", array.trim_end_matches("[]"))
                        } else {
                            array.into()
                        };
                        let binding = resolved
                            .arguments
                            .get("var")
                            .and_then(|v| v.text())
                            .unwrap_or_else(|| array.trim_end_matches("[]"));
                        let structured = resolved.function.name.starts_with("objectArray:");
                        let shadows = |field: &str| {
                            field == binding || structured && path_contains(binding, field)
                        };
                        local.definite.retain(|field| !shadows(field));
                        local.locals.retain(|name, _| !shadows(name));
                        local.locals.insert(
                            binding.into(),
                            ElementBinding {
                                array: local_field(state, &array_name),
                                structured,
                            },
                        );
                    }
                    let exported = match value {
                        Value::Query { pipeline, .. } => Some(scan_inline(pipeline, local, out)),
                        Value::Call(call) => Some(scan_pipeline(
                            &Pipeline {
                                advisories: vec![],
                                step_ranges: vec![],
                                steps: vec![Step::Call(call.clone())],
                            },
                            local,
                            out,
                        )),
                        _ => None,
                    };
                    if matches!(resolved.function.name, "array:eval" | "objectArray:eval")
                        && !(resolved.function.name == "objectArray:eval"
                            && language::validate::object_eval_without_mapping(&resolved.arguments))
                        && let (Some(exported), Some(output)) = (
                            exported,
                            resolved
                                .arguments
                                .get("asArray")
                                .or_else(|| resolved.arguments.get("array"))
                                .and_then(|v| v.text())
                                .and_then(|s| s.strip_suffix("[]")),
                        )
                    {
                        add(&exported, output, out);
                    }
                }
                _ => scan_nested_calls(value, state, out),
            }
        }
    }
    if resolved.arguments.contains_key("function") {
        let copied = crate::language::function_list::optional_copies(c);
        let reads = out.requirements.split_off(earlier_reads);
        out.requirements.extend(
            reads
                .into_iter()
                .filter(|read| !copied.contains(&read.requirement.field)),
        );
    }
    if matches!(resolved.function.name, "join" | "match" | "matchAsArray") {
        let foreign_name = if resolved.function.name == "join" {
            "key"
        } else {
            "column"
        };
        if !resolved.arguments.contains_key(foreign_name)
            && let Some(fields) = resolved.arguments.get("field")
        {
            let external = Flow {
                origin: Origin::External,
                ..Flow::default()
            };
            for field in fields_of(fields) {
                add_foreign_column(
                    foreign.as_ref().or(table).unwrap_or(&external),
                    &field,
                    &side,
                    out,
                );
            }
        }
    }
    if resolved.function.name == "match" && !negated && !resolved.arguments.contains_key("include")
    {
        let external = Flow {
            origin: Origin::External,
            ..Flow::default()
        };
        let context = table.unwrap_or(&external);
        if let Some(fields) =
            crate::catalog::imported_fields("match", &resolved.arguments, context.known_columns())
        {
            for field in fields {
                add(context, &field, out);
            }
        } else {
            add_unknown(context, "<lookup-output-columns>", out);
        }
    }
    foreign.or(after_clauses)
}
/// The events after a self join. Each where clause gets the same incoming events, and what it
/// changes is passed on or stays its own.
fn scan_clauses(
    clauses: &Value,
    state: &Flow,
    passed_on: bool,
    out: &mut GroundingScan<'_>,
) -> Flow {
    let mut after = Vec::new();
    for clause in clauses.items() {
        if let Value::Query { pipeline, .. } = clause {
            after.push(scan_subquery(pipeline, state.clone(), out));
        } else {
            scan_queries(clause, state, out);
        }
    }
    if passed_on {
        after.insert(0, state.clone());
        // A clause selects events, but they stay events of the same source.
        return Flow {
            scope: state.scope.clone(),
            uncertain_source: state.uncertain_source,
            relaxed_type: state.relaxed_type,
            relaxed_event: state.relaxed_event,
            ..merge_branches(state, after, true)
        };
    }
    let mut state = state.clone();
    for clause in after {
        state.clause_only.extend(clause.derived);
        state.clause_only.extend(clause.conditional);
        state.clause_only.extend(clause.arrays);
        state.clause_only.extend(clause.conditional_arrays);
    }
    state
}
fn scan_nested_calls(value: &Value, state: &Flow, out: &mut GroundingScan<'_>) {
    match value {
        Value::Call(c) => {
            scan_call(c, state, out, false, false);
        }
        Value::Array(xs) => {
            for x in xs {
                scan_nested_calls(x, state, out);
            }
        }
        _ => {}
    }
}
fn scan_queries(value: &Value, state: &Flow, out: &mut GroundingScan<'_>) {
    match value {
        Value::Query { pipeline, .. } => {
            scan_subquery(pipeline, state.clone(), out);
        }
        Value::Array(xs) => {
            for x in xs {
                scan_queries(x, state, out);
            }
        }
        Value::Call(c) => {
            scan_call(c, state, out, false, false);
        }
        Value::Word(name)
            if crate::catalog::function(name).is_some_and(|f| {
                f.effect == crate::catalog::Effect::Aggregate && f.required.is_empty()
            }) =>
        {
            scan_call(&Call::new(name, vec![]), state, out, false, false);
        }
        _ => {}
    }
}
/// True when an earlier step wrote the field, or a parser with a prefix such as `#` could have.
fn wrote_field(state: &Flow, field: &str) -> bool {
    state.derived.contains(field)
        || state.conditional.contains(field)
        || state
            .unknown_prefixes
            .iter()
            .any(|prefix| !prefix.is_empty() && field.starts_with(prefix))
}

fn selectors(filter: &Filter, found: &mut [BTreeSet<String>; 3]) {
    match filter {
        Filter::Compare {
            field,
            op,
            value: Pattern::Text(text),
            ..
        } if op == "=" && !text.contains('*') => {
            let index = match field.as_str() {
                "#repo" => 0,
                "#type" => 1,
                "#event_simpleName" => 2,
                _ => return,
            };
            found[index].insert(text.clone());
        }
        Filter::And(xs) => {
            for x in xs {
                selectors(x, found);
            }
        }
        _ => {}
    }
}
fn pure_filter(filter: &Filter) -> bool {
    match filter {
        Filter::Call(_) => false,
        Filter::Compare {
            value: Pattern::Regex { pattern, .. },
            ..
        }
        | Filter::Text(Pattern::Regex { pattern, .. }) => {
            !language::validate::has_named_regex_capture(pattern)
        }
        Filter::And(xs) | Filter::Or(xs) => xs.iter().all(pure_filter),
        Filter::Not(x) => pure_filter(x),
        _ => true,
    }
}
fn apply_captures(state: &mut Flow, info: language::validate::RegexAnalysis, strict: bool) {
    for capture in info.capture_outputs() {
        let definite = strict && info.guaranteed.contains(capture);
        write(state, capture.clone(), definite);
    }
    for capture in info.shifted_captures.into_keys() {
        state.derived.remove(&capture);
        state.conditional.remove(&capture);
        state.definite.remove(&capture);
        state.unverified_fields.insert(capture);
    }
}
fn scan_filter(filter: &Filter, state: &Flow, out: &mut GroundingScan<'_>, negated: bool) {
    scan_filter_branch(filter, state, state, out, negated);
}

fn scan_filter_branch(
    filter: &Filter,
    state: &Flow,
    enclosing: &Flow,
    out: &mut GroundingScan<'_>,
    negated: bool,
) {
    if let (Filter::Or(xs), false) | (Filter::And(xs), true) = (filter, negated) {
        let named = xs.iter().flat_map(|x| state.named_scopes(x, negated));
        out.name_sources(state, named.collect());
    }
    match filter {
        Filter::Compare {
            field,
            op,
            value,
            parameterized,
        } => {
            let comparison = (!state.named_inputs.contains(field)
                && !matches!(value, Pattern::Text(word) if state.absent(word)))
            .then(|| std::ptr::from_ref(filter));
            let literals = match value {
                Pattern::Text(text) if matches!(op.as_str(), "=" | "!=") => vec![text.clone()],
                _ => Vec::new(),
            };
            let state = if is_builtin_field(field) {
                enclosing
            } else {
                state
            };
            let sought = negated == (op == "!=");
            let mut requirement = named_read(
                state,
                field,
                literals,
                sought,
                out,
                true,
                Some(ArrayFieldUse::Filter),
            );
            requirement.tested = true;
            if sought && (*parameterized || !matches!(value, Pattern::Text(_))) {
                requirement.sought = None;
            }
            out.requirements.push(ScannedRead {
                requirement,
                comparison,
            });
        }
        Filter::Or(xs) if !negated && state.selection.is_some() && !state.uncertain_source => {
            for x in xs {
                if let Some(test) = SourceTest::from_filter(&source_first(x), state, false)
                    && Some(&test) != state.selection.as_ref()
                {
                    let mut branch = state.clone();
                    branch.restrict_sources([test]);
                    if out.ignore_event && mentions_field(x, &|f| matches!(f, "#type" | "#repo")) {
                        constrain(&mut branch, &[Step::Filter(x.clone())], true);
                        if !mentions_field(x, &|f| f == "#type") {
                            branch.scope.event.clone_from(&state.scope.event);
                        }
                    }
                    scan_filter_branch(x, &branch, enclosing, out, false);
                } else {
                    scan_filter_branch(x, state, enclosing, out, false);
                }
            }
        }
        Filter::And(xs) | Filter::Or(xs) => {
            for x in xs {
                scan_filter_branch(x, state, enclosing, out, negated);
            }
        }
        Filter::Not(x) => scan_filter_branch(x, state, enclosing, out, true),
        Filter::Call(c) => {
            scan_call(c, state, out, negated, true);
        }
        _ => {}
    }
}

fn record_presence(filter: &Filter, names: &mut BTreeSet<String>) {
    match filter {
        Filter::Compare {
            field, op, value, ..
        } if op == "="
            && (matches!(value, Pattern::Any)
                || matches!(value, Pattern::Text(text) if text == "*")) =>
        {
            names.insert(field.clone());
        }
        Filter::And(filters) => {
            for filter in filters {
                record_presence(filter, names);
            }
        }
        _ => {}
    }
}

/// What the arms of a `case` or `match` pass on. An arm that drops every event says nothing about
/// the events after the arms, unless all of them do.
fn passing_arms(mut arms: Vec<(&Pipeline, Flow)>) -> Vec<Flow> {
    let passes = |arm: &(&Pipeline, Flow)| !crate::assess::rejects_all(arm.0);
    if arms.iter().any(passes) {
        arms.retain(passes);
    }
    arms.into_iter().map(|(_, after)| after).collect()
}
/// What the later arms of a `match` never get if this arm drops every event: it takes each event
/// that its pattern matches. An event that a `case` branch drops goes on to the next branch.
fn dropped_events(field: &str, (pattern, arm): &(Pattern, Pipeline)) -> Option<Step> {
    let taken = arm_filter(field, pattern).unwrap_or(Filter::Bool(true));
    crate::assess::rejects_all(arm).then(|| Step::Filter(Filter::Not(Box::new(taken))))
}
fn merge_branches(incoming: &Flow, branches: Vec<Flow>, ignore_event: bool) -> Flow {
    let mut merged = incoming.clone();
    if let Some(first) = branches.first() {
        if !incoming.map_tags.is_empty() {
            let arms = branches
                .iter()
                .filter_map(|branch| branch.selection.clone())
                .collect::<Vec<_>>();
            if !arms.is_empty()
                && arms.len() == branches.len()
                && arms
                    .iter()
                    .all(|arm| Some(arm) != incoming.selection.as_ref())
            {
                // Repeated in every arm, the shared part would multiply with each such step.
                let added = incoming.selection.as_ref().and_then(|before| {
                    let added = arms.iter().map(|arm| arm.since(before));
                    added.collect::<Option<Vec<_>>>()
                });
                match added {
                    Some(added) => merged.restrict_sources(SourceTest::group(added, true)),
                    None => merged.selection = SourceTest::group(arms, true),
                }
            } else if !arms.is_empty() && incoming.selection.is_none() {
                // An open arm lets every source through. Include them in the mapped source list.
                merged.selection = Some(Rc::new(SourceTest::All(Vec::new())));
            }
        }
        merged.event_families = first.event_families.clone();
        if branches
            .iter()
            .any(|branch| branch.event_families != first.event_families)
        {
            Rc::make_mut(&mut merged.event_families).retain(|constraint| {
                branches
                    .iter()
                    .all(|branch| branch.event_families.contains(constraint))
            });
        }
        merged.derived = first.derived.clone();
        merged.conditional.clear();
        merged.origin = if branches.iter().all(|b| b.origin == first.origin) {
            first.origin
        } else {
            Origin::Mixed
        };
        merged.field_target = if branches
            .iter()
            .all(|b| b.field_target == first.field_target)
        {
            first.field_target.clone()
        } else {
            None
        };
        let same_event = branches.iter().all(|b| b.scope.event == first.scope.event);
        let same_repo = branches.iter().all(|b| b.scope.repo == first.scope.repo);
        let same_type = branches.iter().all(|b| b.scope.type_ == first.scope.type_);
        let same_scope = (same_event || ignore_event) && same_repo && same_type;
        let shared_repository = (same_event || ignore_event)
            && same_repo
            && first.scope.repo.is_some()
            && first.scope.repo == incoming.scope.repo
            && first.origin == Origin::Deployment
            && branches.iter().all(|b| b.origin == first.origin);
        merged.scope = if same_scope {
            first.scope.clone()
        } else if shared_repository {
            Scope {
                repo: first.scope.repo.clone(),
                type_: None,
                event: first.scope.event.clone(),
            }
        } else {
            Scope::default()
        };
        if !same_event {
            merged.scope.event = None;
        }
        merged.uncertain_source = !(same_scope
            || shared_repository
            || merged.selection.is_some()
                && (same_event || ignore_event || incoming.map_tags.contains("#event_simpleName")))
            || branches
                .iter()
                .any(|b| b.uncertain_source || b.field_target != first.field_target);
        merged.relaxed_type =
            shared_repository && !same_type || branches.iter().any(|b| b.relaxed_type);
        merged.relaxed_event = branches.iter().any(|b| b.relaxed_event);
        for branch in &branches {
            merged
                .derived
                .retain(|field| branch.derived.contains(field));
            merged
                .conditional
                .extend(branch.conditional.iter().cloned());
        }
        for branch in &branches {
            merged
                .conditional
                .extend(branch.derived.difference(&merged.derived).cloned());
        }
        let candidates: BTreeSet<_> = branches
            .iter()
            .flat_map(|branch| branch.derived.iter().cloned())
            .collect();
        for field in candidates {
            if branches
                .iter()
                .all(|branch| branch.derived.contains(&field) || branch.absent(&field))
            {
                merged.derived.insert(field);
            }
        }
    }
    merged
        .conditional
        .retain(|field| !merged.derived.contains(field));
    merged.definite = branches
        .first()
        .map(|branch| branch.definite.clone())
        .unwrap_or_default();
    for branch in &branches {
        merged
            .definite
            .retain(|field| branch.definite.contains(field));
    }
    merged.arrays.clear();
    merged.conditional_arrays.clear();
    let arrays: BTreeSet<_> = branches
        .iter()
        .flat_map(|b| b.arrays.iter().chain(&b.conditional_arrays).cloned())
        .collect();
    for array in arrays {
        if branches
            .iter()
            .all(|b| b.array_produces(&array) || b.array_absent(&array, false))
        {
            merged.arrays.insert(array);
        } else {
            merged.conditional_arrays.insert(array);
        }
    }
    merged.unknown_enrichment = branches.iter().any(|b| b.unknown_enrichment);
    merged.unknown_prefixes = branches
        .iter()
        .flat_map(|b| b.unknown_prefixes.iter().cloned())
        .collect();
    merged.unverified_fields = branches
        .iter()
        .flat_map(|b| b.unverified_fields.iter().cloned())
        .collect();
    merged.split_unknown = branches
        .iter()
        .flat_map(|b| b.split_unknown.iter().cloned())
        .collect();
    merged.available = branches_available(&branches);
    merged.implicit_time = branches.iter().all(|branch| branch.implicit_time);
    merged.lookup_arrays = branches.first().map_or_else(BTreeMap::new, |first| {
        first
            .lookup_arrays
            .iter()
            .filter(|(root, bound)| {
                branches
                    .iter()
                    .all(|branch| branch.lookup_arrays.get(*root) == Some(*bound))
            })
            .map(|(root, bound)| (root.clone(), bound.clone()))
            .collect()
    });
    merged.named_inputs = branches.first().map_or_else(BTreeSet::new, |first| {
        first
            .named_inputs
            .iter()
            .filter(|field| {
                branches
                    .iter()
                    .all(|branch| branch.named_inputs.contains(*field))
            })
            .cloned()
            .collect()
    });
    let candidate_removed: BTreeSet<_> = branches
        .iter()
        .flat_map(|branch| branch.removed.iter().cloned())
        .collect();
    merged.removed = candidate_removed
        .into_iter()
        .filter(|field| {
            branches.iter().all(|branch| match field {
                Removal::Field(name) => branch.absent(name),
                Removal::Array(name) => branch.array_absent(name, false),
                Removal::FlatArray(name) => branch.array_absent(name, true),
            })
        })
        .collect();
    merged.unwritten_removals = branches
        .iter()
        .flat_map(|branch| branch.unwritten_removals.iter().cloned())
        .filter(|field| {
            branches.iter().all(|branch| match field {
                Removal::Field(name) => branch.stays_removed(name) || branch.projected_out(name),
                Removal::Array(name) => {
                    branch.array_absent(name, false)
                        && (!branch.removed.contains(field)
                            || branch.unwritten_removals.contains(field))
                }
                Removal::FlatArray(name) => {
                    branch.array_absent(name, true)
                        && (!branch.removed.contains(field)
                            || branch.unwritten_removals.contains(field))
                }
            })
        })
        .collect();
    merged
}
fn branches_available(branches: &[Flow]) -> Option<BTreeSet<String>> {
    let mut fields = branches.first()?.available.clone()?;
    for branch in branches {
        fields.extend(branch.available.as_ref()?.iter().cloned());
    }
    Some(fields)
}
// `ignore_event`: an ordinary map comparison. An event filter only narrows the
// sources that #repo and #type name, so it cannot make them uncertain.
fn mentions_source(filter: &Filter, ignore_event: bool) -> bool {
    mentions_field(filter, &|field| {
        matches!(field, "#repo" | "#type") || !ignore_event && field == "#event_simpleName"
    })
}
fn positive_discriminators(filter: &Filter, is_selector: &impl Fn(&str) -> bool) -> bool {
    match filter {
        _ if !mentions_field(filter, is_selector) => true,
        Filter::Compare {
            field, op, value, ..
        } => {
            field != "#repo"
                && matches!(value, Pattern::Text(text) if op == "=" && (text == "*" || !text.contains('*')))
        }
        Filter::And(xs) | Filter::Or(xs) => {
            xs.iter().all(|x| positive_discriminators(x, is_selector))
        }
        _ => false,
    }
}
fn mentions_field(filter: &Filter, selected: &impl Fn(&str) -> bool) -> bool {
    match filter {
        Filter::Compare { field, .. } => selected(field),
        Filter::And(xs) | Filter::Or(xs) => xs.iter().any(|x| mentions_field(x, selected)),
        Filter::Not(x) => mentions_field(x, selected),
        _ => false,
    }
}
fn relaxed_selector(filter: &Filter, selected: &str) -> bool {
    match filter {
        Filter::Compare {
            field, op, value, ..
        } => field == selected && op == "=" && matches!(value, Pattern::Text(text) if text == "*"),
        Filter::And(xs) => xs.iter().any(|x| relaxed_selector(x, selected)),
        Filter::Or(_) => mentions_field(filter, &|field| field == selected),
        _ => false,
    }
}
/// The filter with the `#repo` and `#type` that every branch of an `or` repeats written once, in
/// front of the `or`: `(#repo=a x) or (#repo=a y)` selects the events of `#repo=a (x or y)`.
pub(crate) fn source_first(filter: &Filter) -> Cow<'_, Filter> {
    if mentions_source(filter, true) {
        Cow::Owned(Filter::And(conjuncts(filter)))
    } else {
        Cow::Borrowed(filter)
    }
}
fn conjuncts(filter: &Filter) -> Vec<Filter> {
    match filter {
        Filter::And(filters) => filters.iter().flat_map(conjuncts).collect(),
        Filter::Or(filters) if mentions_source(filter, true) => {
            let mut branches: Vec<_> = filters.iter().map(conjuncts).collect();
            let mut shared = branches.first().cloned().unwrap_or_default();
            shared.retain(|x| {
                mentions_source(x, true) && branches.iter().all(|branch| branch.contains(x))
            });
            for branch in &mut branches {
                branch.retain(|x| !shared.contains(x));
            }
            shared.push(Filter::Or(branches.into_iter().map(Filter::And).collect()));
            shared
        }
        _ => vec![filter.clone()],
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceAnchor {
    Unresolved,
    Repository,
}
fn unresolved_selector(
    filter: &Filter,
    anchor: SourceAnchor,
    is_selector: &impl Fn(&str) -> bool,
) -> bool {
    let anchored =
        || anchor == SourceAnchor::Repository && positive_discriminators(filter, is_selector);
    match filter {
        _ if !mentions_field(filter, is_selector) => false,
        Filter::Compare { op, value, .. } => {
            !matches!(value, Pattern::Text(text) if op == "=" && !text.contains('*')) && !anchored()
        }
        Filter::And(xs) => xs
            .iter()
            .any(|x| unresolved_selector(x, anchor, is_selector)),
        Filter::Or(_) => !anchored(),
        _ => true,
    }
}
fn constrain(state: &mut Flow, steps: &[Step], ignore_event: bool) {
    let mut found: [BTreeSet<String>; 3] = Default::default();
    let mut filters = Vec::new();
    let semantic_steps: Vec<_> = steps.iter().map(Step::semantic).collect();
    for (index, step) in semantic_steps.iter().enumerate() {
        let step = step.as_ref();
        match step {
            Step::Filter(filter) if index == 0 || pure_filter(filter) => {
                let source_first = source_first(filter);
                selectors(&source_first, &mut found);
                filters.push(source_first);
                if !pure_filter(filter) {
                    break;
                }
            }
            _ => break,
        }
    }
    let written = |field| wrote_field(state, field) || state.absent(field);
    let repo_written = written("#repo");
    let type_written = written("#type");
    let event_written = written("#event_simpleName");
    for ((slot, ignored, written), mut values) in [
        (&mut state.scope.repo, false, repo_written),
        (&mut state.scope.type_, false, type_written),
        (&mut state.scope.event, ignore_event, event_written),
    ]
    .into_iter()
    .zip(found)
    {
        if written {
            continue;
        }
        if let Some(existing) = slot.as_ref() {
            values.insert(existing.clone());
        }
        if values.len() == 1 {
            *slot = values.into_iter().next();
        } else if values.len() > 1 {
            *slot = None;
            state.uncertain_source |= !ignored;
        }
    }
    let anchor = if state.origin == Origin::Deployment
        && state.scope.repo.is_some()
        && !state.uncertain_source
    {
        SourceAnchor::Repository
    } else {
        SourceAnchor::Unresolved
    };
    let is_selector = |field: &str| match field {
        "#repo" => !repo_written,
        "#type" => !type_written,
        "#event_simpleName" => !ignore_event && !event_written,
        _ => false,
    };
    for filter in &filters {
        let unresolved = unresolved_selector(filter, anchor, &is_selector);
        // Relaxing an event family does not relax a source's type namespace.
        // Keep each restriction so one discriminator cannot broaden the other.
        state.relaxed_type |= !type_written && !unresolved && relaxed_selector(filter, "#type");
        state.relaxed_event |=
            !event_written && !unresolved && relaxed_selector(filter, "#event_simpleName");
        state.uncertain_source |= unresolved
            && (state.selection.is_none()
                || !ignore_event
                    && !state.map_tags.contains("#event_simpleName")
                    && mentions_field(filter, &|f| f == "#event_simpleName"));
    }
}
fn check_record_kinds(p: &Pipeline, state: &Flow, out: &mut GroundingScan<'_>, nested: bool) {
    if state.scope == Scope::default()
        && state.origin == Origin::Deployment
        && !state.uncertain_source
        && let Some((context, packs, grounding)) = &mut out.record_kind_context
        && packs
            .iter()
            .any(|decoded| state.target.as_deref() == Some(decoded.pack.environment.view.as_str()))
    {
        record_kind_gaps(p, context, packs, grounding, nested);
    }
}

fn event_membership(call: &Call, query: &str) -> Option<FamilyConstraint> {
    let resolved = crate::catalog::resolve(call)?;
    let mut tested = BTreeSet::new();
    crate::assess::call_filter_fields(call, &mut tested);
    if !resolved.diagnostics.is_empty()
        || resolved.function.resolved_effect(&resolved.arguments) != crate::catalog::Effect::Filter
        || !tested.contains("#event_simpleName")
    {
        return None;
    }
    if resolved.function.name != "in" {
        // Patterns, lookups and tests on the event prove no name.
        return Some(FamilyConstraint::UnprovenMembership);
    }
    let literal = || {
        let text = query.get(call.start..call.end)?;
        if text.is_empty() || takes_parameters(text) {
            return None;
        }
        let ignore_case = match resolved.arguments.get("ignoreCase") {
            None => false,
            Some(value @ (Value::Bool(_) | Value::Word(_) | Value::String(_))) => {
                value.boolean()?
            }
            _ => return None,
        };
        let Value::Array(values) = resolved.arguments.get("values")? else {
            return None;
        };
        let names = values
            .iter()
            .map(|value| match value {
                Value::Word(name) | Value::String(name) if environment::plain_event_name(name) => {
                    Some(name.clone())
                }
                _ => None,
            })
            .collect::<Option<BTreeSet<_>>>()?;
        (!names.is_empty()).then_some(FamilyConstraint::Literal {
            names,
            ignore_case,
            negated: false,
        })
    };
    Some(literal().unwrap_or(FamilyConstraint::UnprovenMembership))
}

// The filters that can restrict the original event tag, through the next step that may change
// or remove it. A row passes a `case` or `match` when one of its arms lets it through.
fn event_filters(
    steps: &[Step],
    query: &str,
    literal_equalities: bool,
) -> (Vec<FamilyConstraint>, usize) {
    let mut found = Vec::new();
    for (index, step) in steps.iter().enumerate() {
        let step = step.semantic();
        let arm = |steps: &[Step]| event_filters(steps, query, literal_equalities).0;
        let arms: Vec<_> = match step.as_ref() {
            Step::Case(arms) => arms.iter().map(|x| arm(&x.steps)).collect(),
            Step::Match { field, arms } => {
                let mut dropped = Vec::new();
                reachable_arms(arms)
                    .iter()
                    .map(|taken @ (pattern, x)| {
                        let mut found = arm(&x.steps);
                        let filter = arm_filter(field, pattern).map(Step::Filter);
                        for step in filter.iter().chain(&dropped) {
                            if let Step::Filter(filter) = step {
                                collect_event_filter(filter, query, literal_equalities, &mut found);
                            }
                        }
                        dropped.extend(dropped_events(field, taken));
                        found
                    })
                    .collect()
            }
            Step::Filter(filter) => {
                collect_event_filter(filter, query, literal_equalities, &mut found);
                Vec::new()
            }
            Step::Call(call) => {
                found.extend(event_membership(call, query));
                Vec::new()
            }
            _ => Vec::new(),
        };
        if !arms.is_empty() && arms.iter().all(|filters| !filters.is_empty()) {
            let arms = FamilyConstraint::Any(arms.into_iter().map(FamilyConstraint::All).collect());
            found.push(FamilyConstraint::SavedRows(arms.into()));
        }
        if !preserves_tag(step.as_ref(), "#event_simpleName", literal_equalities) {
            return (found, index + 1);
        }
    }
    (found, steps.len())
}

fn preserves_tag(step: &Step, tag: &str, literal_arguments: bool) -> bool {
    match step {
        Step::Assign { field, value } => {
            !field_change_covers(field, tag)
                && crate::catalog::assigned_aggregate(value).is_none()
                && crate::catalog::aliased_call(field, value).is_none()
        }
        Step::Filter(filter) => {
            fn preserves(filter: &Filter, tag: &str) -> bool {
                match filter {
                    Filter::Compare {
                        value: Pattern::Regex { pattern, .. },
                        ..
                    }
                    | Filter::Text(Pattern::Regex { pattern, .. }) => {
                        language::validate::regex_analysis(pattern).is_ok_and(|info| {
                            !info
                                .captures
                                .iter()
                                .any(|name| field_change_covers(name, tag))
                        })
                    }
                    Filter::And(filters) | Filter::Or(filters) => {
                        filters.iter().all(|filter| preserves(filter, tag))
                    }
                    Filter::Not(inner) => preserves(inner, tag),
                    other => filter_adds_no_fields(other),
                }
            }
            preserves(filter, tag)
        }
        Step::Call(call) => {
            let Some(resolved) = crate::catalog::resolve(call).filter(|r| r.diagnostics.is_empty())
            else {
                return false;
            };
            let fields = || {
                literal_arguments
                    .then(|| crate::catalog::static_field_list(resolved.arguments.get("fields")?))
                    .flatten()
            };
            match resolved.function.name {
                "head" | "tail" | "sort" => true,
                "select" | "table" => fields().is_some_and(|fields| fields.contains(&tag)),
                "drop" => fields().is_some_and(|fields| {
                    fields.iter().all(|field| {
                        !field.contains(['*', '?']) && !field_change_covers(field, tag)
                    })
                }),
                _ => call_adds_no_fields(call),
            }
        }
        _ => false,
    }
}

// What a `match` arm says about its field. The arm `*` says nothing.
fn arm_filter(field: &str, pattern: &Pattern) -> Option<Filter> {
    match pattern {
        Pattern::Any => None,
        Pattern::Predicate { call, negated } => {
            let filter = Filter::Call(call.clone());
            Some(if *negated {
                Filter::Not(Box::new(filter))
            } else {
                filter
            })
        }
        _ => Some(Filter::Compare {
            parameterized: false,
            field: field.into(),
            op: "=".into(),
            value: pattern.clone(),
        }),
    }
}

fn collect_event_filter(
    filter: &Filter,
    query: &str,
    literal_equalities: bool,
    found: &mut Vec<FamilyConstraint>,
) {
    match filter {
        Filter::And(filters) => {
            for filter in filters {
                collect_event_filter(filter, query, literal_equalities, found);
            }
        }
        // A parameter can name another event than its default.
        Filter::Compare { .. } if !literal_equalities => found.extend(
            event_constraint(filter, query, false)
                .map(|constraint| FamilyConstraint::SavedRows(constraint.into())),
        ),
        _ => found.extend(event_constraint(filter, query, false)),
    }
}

// What a filter says about the event, or nothing when rows of every event can pass it.
fn event_constraint(filter: &Filter, query: &str, negated: bool) -> Option<FamilyConstraint> {
    match filter {
        Filter::Compare {
            field, op, value, ..
        } if field == "#event_simpleName" => match value {
            Pattern::Text(name) if name == "*" && op == "=" && !negated => None,
            Pattern::Text(name) if matches!(op.as_str(), "=" | "!=") && !name.contains('*') => {
                Some(FamilyConstraint::Literal {
                    names: BTreeSet::from([name.clone()]),
                    ignore_case: false,
                    negated: negated != (op == "!="),
                })
            }
            _ => Some(FamilyConstraint::UnprovenMembership),
        },
        Filter::Call(call) => {
            let mut constraint = event_membership(call, query)?;
            if let FamilyConstraint::Literal { negated: slot, .. } = &mut constraint {
                *slot = negated;
            }
            Some(constraint)
        }
        Filter::Not(inner) => event_constraint(inner, query, !negated),
        // `false` lets no row through.
        Filter::Bool(passes) => (*passes == negated).then(|| FamilyConstraint::Any([].into())),
        Filter::And(filters) | Filter::Or(filters) => {
            let parts = filters.iter().map(|x| event_constraint(x, query, negated));
            if matches!(filter, Filter::Or(_)) == negated {
                let all: Vec<_> = parts.flatten().collect();
                (!all.is_empty()).then_some(FamilyConstraint::All(all))
            } else {
                parts.collect::<Option<_>>().map(FamilyConstraint::Any)
            }
        }
        _ => None,
    }
}

pub(crate) fn takes_parameters(query: &str) -> bool {
    query.contains('?')
        && language::parser::parse_with_parameters(query).map_or(true, |(_, parameters)| parameters)
}

/// Scans one search. Each source it names is judged by what the whole search selects.
fn scan_subquery(p: &Pipeline, mut state: Flow, out: &mut GroundingScan<'_>) -> Flow {
    let end = state.start_search();
    let after = scan_inline(p, state, out);
    let _ = end.set(after.search_sources());
    after
}

/// Scans a query in braces that is a part of the search around it.
fn scan_inline(p: &Pipeline, mut state: Flow, out: &mut GroundingScan<'_>) -> Flow {
    state.in_selector = Rc::default();
    scan_pipeline(p, state, out)
}

fn filter_has_unresolved_call(filter: &Filter) -> bool {
    match filter {
        Filter::And(items) | Filter::Or(items) => items.iter().any(filter_has_unresolved_call),
        Filter::Not(inner) => filter_has_unresolved_call(inner),
        Filter::Call(call) => {
            crate::catalog::resolve(call).is_none_or(|resolved| !resolved.diagnostics.is_empty())
        }
        Filter::Compare { .. } | Filter::Text(_) | Filter::Bool(_) => false,
    }
}

fn mark_unknown_output(state: &mut Flow) {
    state.derived.clear();
    state.conditional.clear();
    state.definite.clear();
    state.arrays.clear();
    state.conditional_arrays.clear();
    state.available = None;
    state.unknown_enrichment = true;
}

fn scan_pipeline(p: &Pipeline, mut state: Flow, out: &mut GroundingScan<'_>) -> Flow {
    let root = out.first_pipeline;
    out.first_pipeline = false;
    if !std::mem::take(&mut out.skip_next_kind_check) && (root || state.scope == Scope::default()) {
        check_record_kinds(p, &state, out, !root);
    }
    let strict = out.strict_query.is_some();
    let written = [wrote_field(&state, "#repo"), wrote_field(&state, "#type")];
    for (index, (names, field)) in [(&mut state.repos, "#repo"), (&mut state.types, "#type")]
        .into_iter()
        .enumerate()
        .filter(|(index, _)| !written[*index])
    {
        if (field == "#type" || strict)
            && let Some(inner) = first_filters(p, field, false, false)
        {
            let outer = names.as_deref().cloned();
            *names = Some(Rc::new(outer.into_iter().fold(inner, Names::and)));
        }
        if strict && let Some(inner) = first_filters(p, field, true, out.literal_equalities) {
            let names = &mut state.strict_sources[index];
            let outer = names.as_deref().cloned();
            *names = Some(Rc::new(outer.into_iter().fold(inner, Names::and)));
        }
    }
    let semantic_steps: Vec<_> = p.steps.iter().map(Step::semantic).collect();
    let mut next_event_block = 0;
    let mut next_source_block = 0;
    let enclosing_range = out.stage_range;
    let enclosing_lookup_input = out.lookup_input.take();
    let mut colon_notes = p
        .advisories
        .iter()
        .filter(|(_, advice)| advice.code == language::parser::COLON_TEXT)
        .peekable();
    for (index, step) in semantic_steps.iter().enumerate() {
        out.stage_range = p
            .step_ranges
            .get(index)
            .filter(|range| !range.is_empty())
            .map(|range| (range.start, range.end))
            .or(enclosing_range);
        let step = step.as_ref();
        if index >= next_source_block && !state.map_tags.is_empty() {
            let mut tests = Vec::new();
            for step in &semantic_steps[index..] {
                let (test, writes) = match step.as_ref() {
                    Step::Filter(filter) => (
                        SourceTest::from_filter(&source_first(filter), &state, false),
                        !pure_filter(filter) && !filter_adds_no_fields(filter),
                    ),
                    Step::Call(call) if call_adds_no_fields(call) => {
                        (SourceTest::from_call(call, &state, false), false)
                    }
                    _ => break,
                };
                tests.extend(test);
                next_source_block = next_source_block.max(index) + 1;
                if writes {
                    break;
                }
            }
            state.restrict_sources(tests);
        }
        if let Some(query) = out.strict_query
            && index == next_event_block
        {
            let (found, steps) = event_filters(&p.steps[index..], query, out.literal_equalities);
            if !found.is_empty() && !wrote_field(&state, "#event_simpleName") {
                Rc::make_mut(&mut state.event_families).extend(found);
            }
            next_event_block += steps;
        }
        if let Step::Filter(filter) = step
            && (!pure_filter(filter)
                || index == 0
                || !matches!(&p.steps[index - 1], Step::Filter(filter) if pure_filter(filter)))
        {
            constrain(&mut state, &p.steps[index..], out.ignore_event);
        }
        if let Some(query) = out.colon_query {
            while let Some((_, note)) = colon_notes.next_if(|(step, _)| *step == index) {
                if let Some(range) = &note.range
                    && let Some((name, _)) = query
                        .get(range.clone())
                        .and_then(|term| term.split_once(':'))
                {
                    let read = read_requirement(&state, name, Vec::new(), out.stage_range, None);
                    if read.is_direct_deployment_input() && !read.uncertain_source {
                        out.colons.push(ColonRead {
                            range: range.clone(),
                            read,
                            message: note.message.clone(),
                        });
                    }
                }
            }
        }
        if !strict
            && let Some(range) = p.step_ranges.get(index)
            && let Some(command) = language::validate::ReplacedStep::at(out.borrowed, range.start)
        {
            state.conditional.extend(command.changed.iter().cloned());
        }
        out.lookup_input = None;
        if let Step::Assign { field, value } = step
            && let Some(call) = crate::catalog::aliased_call(field, value)
        {
            let definite =
                call.name.eq_ignore_ascii_case("formatTime") && state.definite.contains(field);
            state = scan_pipeline(
                &Pipeline {
                    advisories: vec![],
                    step_ranges: vec![],
                    steps: vec![Step::Call(call)],
                },
                state,
                out,
            );
            if definite {
                write(&mut state, field.clone(), true);
            }
            continue;
        }
        match crate::catalog::expression_lookup_outputs(step) {
            Some(outputs)
                if !outputs.is_empty()
                    && (!state.removed.is_empty()
                        || !outputs.is_subset(&state.unverified_fields)) =>
            {
                out.lookup_input = Some(Rc::new(state.clone()));
                state.removed.retain(|removed| {
                    !outputs.contains(removed.name())
                        && !outputs
                            .iter()
                            .any(|array| array_covers(array, removed.name()))
                });
                state.unverified_fields.extend(outputs);
            }
            None if !state.unknown_enrichment || !state.removed.is_empty() => {
                out.lookup_input = Some(Rc::new(state.clone()));
                state.unknown_enrichment = true;
                state.removed.clear();
            }
            _ => {}
        }
        match step {
            Step::Filter(f) => {
                scan_filter(f, &state, out, false);
                record_presence(f, &mut state.named_inputs);
                for pattern in language::validate::positive_regexes(f) {
                    if let Ok(info) = language::validate::regex_analysis(pattern) {
                        apply_captures(&mut state, info, true);
                    }
                }
                if filter_has_unresolved_call(f) {
                    mark_unknown_output(&mut state);
                }
            }
            Step::Assign { field, value } => {
                expression_fields(value, &state, out);
                if crate::catalog::assigned_aggregate(value).is_some() {
                    project(&mut state, BTreeSet::new());
                    state.derived.clear();
                    state.conditional.clear();
                    state.definite.clear();
                }
                let definite = definite_value(value, &state) || state.definite.contains(field);
                write(&mut state, field.clone(), definite);
            }
            Step::Case(branches) => {
                let start = out.requirements.len();
                let results = branches
                    .iter()
                    .map(|p| (p, scan_pipeline(p, state.clone(), out)))
                    .collect();
                out.mark_alternative_reads(start, branches.len());
                state = merge_branches(&state, passing_arms(results), out.ignore_event);
            }
            Step::Match { field, arms } => {
                let arms = reachable_arms(arms);
                let tag = state.selects_tag(field) && !is_builtin_field(field);
                if arms.iter().any(|(pattern, _)| match pattern {
                    Pattern::Any | Pattern::Predicate { .. } => false,
                    Pattern::Text(_) => !tag,
                    _ => true,
                }) {
                    let mut read = named_read(
                        &state,
                        field,
                        Vec::new(),
                        false,
                        out,
                        false,
                        Some(ArrayFieldUse::Filter),
                    );
                    read.alternative_read = arms
                        .iter()
                        .any(|(pattern, _)| matches!(pattern, Pattern::Any));
                    if !tag
                        && out.stage_range.is_none_or(|(start, end)| {
                            out.query_text
                                .get(start..end)
                                .is_none_or(|text| !takes_parameters(text))
                        })
                    {
                        read.sought = arms
                            .iter()
                            .map(|(pattern, _)| match pattern {
                                Pattern::Text(text) => {
                                    Some(SoughtValue::case_sensitive(text.clone()))
                                }
                                _ => None,
                            })
                            .collect();
                    }
                    out.requirements.push(ScannedRead {
                        requirement: read,
                        comparison: None,
                    });
                }
                let start = out.requirements.len();
                let mut dropped = Vec::new();
                let results = arms
                    .iter()
                    .map(|arm @ (pattern, p)| {
                        let mut branch = state.clone();
                        for step in &dropped {
                            if let Step::Filter(filter) = step {
                                branch.restrict_sources(SourceTest::from_filter(
                                    filter, &state, false,
                                ));
                            }
                            constrain(&mut branch, std::slice::from_ref(step), out.ignore_event);
                        }
                        dropped.extend(dropped_events(field, arm));
                        if let Some(filter) = arm_filter(field, pattern) {
                            branch
                                .restrict_sources(SourceTest::from_filter(&filter, &state, false));
                            if tag && let Pattern::Text(value) = pattern {
                                add_read(&branch, field, vec![value.clone()], true, out);
                            }
                            constrain(
                                &mut branch,
                                &[Step::Filter(filter.clone())],
                                out.ignore_event,
                            );
                            // An arm names its source as the filter of a `case` branch does.
                            if matches!(field.as_str(), "#repo" | "#type")
                                && matches!(pattern, Pattern::Text(_))
                            {
                                scan_filter(&filter, &branch, out, false);
                            }
                        }
                        if let Pattern::Predicate { call, negated } = pattern {
                            scan_call(call, &branch, out, *negated, true);
                        }
                        (p, scan_pipeline(p, branch, out))
                    })
                    .collect();
                out.mark_alternative_reads(start, arms.len());
                state = merge_branches(&state, passing_arms(results), out.ignore_event);
            }
            Step::Link { field, .. } => {
                let mut linked = state.clone();
                linked.export = out.query.clone().map(Export::Query);
                add(&linked, field, out);
            }
            Step::Call(c) => {
                let exported = scan_call(c, &state, out, false, true);
                if let Some(resolved) =
                    crate::catalog::resolve(c).filter(|resolved| resolved.diagnostics.is_empty())
                {
                    let spec = resolved.function;
                    if spec.resolved_effect(&resolved.arguments) == crate::catalog::Effect::Source {
                        let tables = state.tables.clone();
                        let target = state.target.clone();
                        let in_selector = state.in_selector.clone();
                        state = state.replaced_by(exported.clone().unwrap_or_else(|| Flow {
                            target: target.clone(),
                            field_target: target,
                            origin: if spec.name == "createEvents" {
                                Origin::Synthetic
                            } else {
                                Origin::External
                            },
                            ..Flow::default()
                        }));
                        state.in_selector = in_selector;
                        state.tables = tables;
                        if spec.name == "createEvents" {
                            let fields = ["@rawstring", "@timestamp", "@timestamp.nanos"]
                                .into_iter()
                                .map(str::to_owned)
                                .collect::<BTreeSet<_>>();
                            state.available = Some(fields.clone());
                            state.definite = fields.clone();
                            state.derived = fields;
                        }
                    }
                    if spec.name == "readPersistedAggregation"
                        && let Some(include) = resolved.arguments.get("include")
                    {
                        project(&mut state, fields_of(include).into_iter().collect());
                    }
                    if spec.name == "correlate"
                        && let Some(exported) = &exported
                    {
                        let in_selector = state.in_selector.clone();
                        state = state.replaced_by(exported.clone());
                        state.in_selector = in_selector;
                    }
                    if spec.name == "selfJoinFilter"
                        && let Some(after_clauses) = &exported
                    {
                        state = after_clauses.clone();
                    }
                    if matches!(
                        spec.name,
                        "defineTable" | "remoteTable" | "persistedAggregationTable"
                    ) && let (Some(name), Some(mut exported)) = (
                        resolved.arguments.get("name").and_then(|v| v.text()),
                        exported,
                    ) {
                        if spec.name == "persistedAggregationTable" {
                            if let Some(columns) =
                                crate::catalog::persisted_table_columns(&resolved.arguments)
                            {
                                project(&mut exported, columns);
                            }
                        } else if let Some(include) = resolved.arguments.get("include")
                            && !crate::catalog::all_columns(include)
                        {
                            let fields: BTreeSet<_> = fields_of(include)
                                .into_iter()
                                .filter(|field| !exported.absent(field))
                                .collect();
                            project(&mut exported, fields.clone());
                            if spec.name == "defineTable" {
                                exported.derived = fields;
                            }
                        }
                        if exported.implicit_time {
                            exported.drop_field(
                                crate::catalog::SELECT_IMPLICIT_TIMESTAMP.into(),
                                &out.projection_names,
                            );
                        }
                        exported.tables.clear();
                        state.tables.insert(name.into(), exported);
                    }
                    if matches!(spec.name, "join" | "match") {
                        let columns = resolved
                            .arguments
                            .get("file")
                            .and_then(|v| v.text())
                            .and_then(|name| state.tables.get(name))
                            .and_then(Flow::known_columns);
                        let include = crate::catalog::imported_fields(
                            spec.name,
                            &resolved.arguments,
                            columns,
                        );
                        if let Some(include) = include {
                            for field in include {
                                write(&mut state, field, false);
                            }
                        } else if spec.name == "match" {
                            state.unknown_enrichment = true;
                            state.removed.clear();
                            state.conditional.extend(std::mem::take(&mut state.derived));
                            state
                                .conditional_arrays
                                .extend(std::mem::take(&mut state.arrays));
                            state.definite.clear();
                        }
                    }
                    if spec.name != "split"
                        && let Some(writes) = crate::catalog::output_writes(c)
                        && let Some(prefix) = writes.dynamic_prefix
                    {
                        state.unknown_prefixes.insert(prefix.clone());
                        if !writes.preserves_existing {
                            state.conditional.extend(
                                state
                                    .derived
                                    .iter()
                                    .filter(|field| field.starts_with(&prefix))
                                    .cloned(),
                            );
                            state.derived.retain(|field| !field.starts_with(&prefix));
                            state.definite.retain(|field| !field.starts_with(&prefix));
                            state.conditional_arrays.extend(
                                state
                                    .arrays
                                    .iter()
                                    .filter(|field| field.starts_with(&prefix))
                                    .cloned(),
                            );
                            state.arrays.retain(|field| !field.starts_with(&prefix));
                        }
                    }
                    if let Some((outputs, members)) = spec.named_outputs(&resolved.arguments) {
                        for field in outputs {
                            write(&mut state, field, false);
                        }
                        for member in members {
                            let known_lookup = spec.name == "matchAsArray"
                                && state.available.is_some()
                                && state.array_absent(&member, false);
                            if spec.name == "array:append" {
                                state.arrays.insert(member.clone());
                            }
                            write_array(&mut state, member.clone());
                            let args = &resolved.arguments;
                            if known_lookup
                                && let Some(columns) = args
                                    .get("include")
                                    .and_then(|value| crate::catalog::static_field_list(value))
                                    .filter(|columns| {
                                        !columns.iter().any(|name| name.contains(['*', '?']))
                                    })
                            {
                                state.lookup_arrays.insert(
                                    member,
                                    LookupArray {
                                        columns: columns.into_iter().map(str::to_owned).collect(),
                                        rows: args
                                            .get("nrows")
                                            .and_then(|value| value.unsigned_integer()),
                                    },
                                );
                            }
                        }
                    }
                    if spec.name == "eval" {
                        for (field, value) in &resolved.ordered {
                            let definite =
                                definite_value(value, &state) || state.definite.contains(field);
                            write(&mut state, field.clone(), definite);
                        }
                    }
                    if let Some(output) = spec.default_output(&resolved.arguments) {
                        if spec.name == "splitString" && !resolved.arguments.contains_key("index") {
                            write_array(&mut state, format!("{output}[]"));
                        } else {
                            let definite = spec.name == "coalesce"
                                && definite_coalesce(&resolved.arguments, &state);
                            write(&mut state, output, definite);
                        }
                    }
                    if matches!(
                        spec.name,
                        "array:eval" | "array:filter" | "objectArray:eval"
                    ) && !(spec.name == "objectArray:eval"
                        && language::validate::object_eval_without_mapping(&resolved.arguments))
                        && let Some(array) = resolved
                            .arguments
                            .get("asArray")
                            .or_else(|| resolved.arguments.get("array"))
                            .and_then(|v| v.text())
                    {
                        if resolved.arguments.get("array").and_then(|v| v.text()) != Some(array)
                            && (state.arrays.contains(array)
                                || state.conditional_arrays.contains(array)
                                || state
                                    .available
                                    .iter()
                                    .flatten()
                                    .chain(&state.definite)
                                    .chain(&state.derived)
                                    .chain(&state.conditional)
                                    .any(|field| array_element(field, array))
                                || state.event_reads.borrow().keys().any(|field| {
                                    (field == array || array_element(field, array))
                                        && !state.absent(field)
                                }))
                        {
                            let mut warning = Diagnostic::warning(
                                "CQL_ARRAY_OUTPUT_REUSE",
                                format!(
                                    "This step writes to the existing array {array}. Old indexed fields beyond a gap can survive. Use a fresh output-array name or clear the existing array first."
                                ),
                            );
                            warning.span = out.stage_range.map(|(start, end)| {
                                Box::new(language::ast::span(out.query_text, start, end))
                            });
                            warning.reference = Some(spec.reference_id.into());
                            out.warnings.push(warning);
                        }
                        write_array(&mut state, array.into());
                    }
                    if spec.name == "regex"
                        && let Some(pattern) =
                            resolved.arguments.get("regex").and_then(|v| v.text())
                        && let Ok(info) = language::validate::regex_analysis(pattern)
                    {
                        apply_captures(
                            &mut state,
                            info,
                            resolved.arguments.get("strict").and_then(|v| v.boolean())
                                != Some(false),
                        );
                    }
                    match spec.name {
                        "parseJson" => {
                            let args = &resolved.arguments;
                            if !args.contains_key("removePrefixes")
                                && let Some(include) = args.get("include")
                                && let Some(prefix) = args.get("prefix").map_or(Some(""), |value| {
                                    crate::catalog::static_field_name(value)
                                })
                            {
                                state.named_inputs.extend(
                                    include
                                        .items()
                                        .iter()
                                        .filter_map(crate::catalog::static_field_name)
                                        .map(|field| format!("{prefix}{field}")),
                                );
                            }
                        }
                        "split" => apply_split(&mut state, &resolved.arguments),
                        "default" => {
                            if let Some(fields) = resolved.arguments.get("field") {
                                for field in fields_of(fields) {
                                    write(&mut state, field, true);
                                }
                            }
                        }
                        "rename" => {
                            for (old, new) in crate::catalog::rename_bindings(&resolved.arguments) {
                                let definite = state.definite.contains(old);
                                if old != new {
                                    state.definite.remove(old);
                                    state.derived.remove(old);
                                    state.conditional.remove(old);
                                    state.remove(old.into());
                                    if let Some(available) = &mut state.available {
                                        available.remove(old);
                                    }
                                }
                                if old != new {
                                    write(&mut state, new.into(), definite);
                                }
                            }
                        }
                        "setField" => {
                            if let Some(Value::String(field)) = resolved.arguments.get("target") {
                                write(&mut state, field.clone(), false);
                            }
                        }
                        "lowercase"
                            if crate::catalog::lowercase_writes_names(&resolved.arguments) =>
                        {
                            if let Some(value) = resolved.arguments.get("field") {
                                if crate::catalog::sole_star(value) {
                                    mark_unknown_output(&mut state);
                                    state.removed.clear();
                                    state.named_inputs.clear();
                                    state.lookup_arrays.clear();
                                    state.export = None;
                                } else {
                                    for old in fields_of(value) {
                                        let new = old.to_lowercase();
                                        if new != old {
                                            let definite = state.definite.contains(&old);
                                            write(&mut state, new, definite);
                                        }
                                    }
                                }
                            }
                        }
                        "array:drop" => {
                            if let Some(array) =
                                resolved.arguments.get("array").and_then(|v| v.text())
                            {
                                state.drop_flat_array(array);
                            }
                        }
                        "array:rename" => {
                            if let Some(array) =
                                resolved.arguments.get("array").and_then(|v| v.text())
                            {
                                if resolved.arguments.get("asArray").and_then(|v| v.text())
                                    == Some(array)
                                {
                                    continue;
                                }
                                let prefix = array.trim_end_matches("[]");
                                let keep = |field: &String| !path_contains(prefix, field);
                                state.record_removal(Removal::Array(array.into()));
                                state.derived.retain(keep);
                                state.conditional.retain(keep);
                                state.definite.retain(keep);
                                state.arrays.retain(keep);
                                state.conditional_arrays.retain(keep);
                                if let Some(fields) = &mut state.available {
                                    fields.retain(keep);
                                }
                            }
                        }
                        "select" | "table" => {
                            let time = crate::catalog::SELECT_IMPLICIT_TIMESTAMP;
                            if let Some(fields) = resolved.arguments.get("fields") {
                                match crate::catalog::static_field_list(fields) {
                                    Some(mut names) => {
                                        let has_time = !state.absent(time);
                                        let implicit_time = spec.name == "select"
                                            && has_time
                                            && !names.iter().any(|name| {
                                                crate::catalog::projection_matches(name, time)
                                            });
                                        if implicit_time {
                                            names.push(time);
                                        }
                                        if names.iter().any(|name| name.contains(['*', '?'])) {
                                            project_patterns(
                                                &mut state,
                                                &names,
                                                &out.projection_names,
                                            );
                                        } else {
                                            let mut fields: BTreeSet<_> =
                                                names.into_iter().map(str::to_owned).collect();
                                            if spec.name == "select" && !has_time {
                                                fields.remove(time);
                                            }
                                            project(&mut state, fields);
                                        }
                                        state.implicit_time = implicit_time;
                                    }
                                    None => {
                                        state.available = None;
                                        state.export = None;
                                        state.implicit_time = false;
                                    }
                                }
                            }
                        }
                        "drop" => {
                            let drops = crate::catalog::Drops::new(&resolved.arguments);
                            if let Some(fields) = drops.exact_names() {
                                for field in fields {
                                    let is_array_prefix = || {
                                        let array = format!("{field}[]");
                                        state.arrays.contains(&array)
                                            || state.conditional_arrays.contains(&array)
                                            || element_written(&state.derived, &array)
                                            || element_written(&state.conditional, &array)
                                    };
                                    if !state.derived.contains(field)
                                        && !state.conditional.contains(field)
                                        && !state.named_inputs.contains(field)
                                        && (field.contains("[]")
                                            || !state.unverified(field) && is_array_prefix())
                                    {
                                        let mut read = read_requirement(
                                            &state,
                                            field,
                                            Vec::new(),
                                            out.stage_range,
                                            None,
                                        );
                                        let array = field.strip_suffix("[]").unwrap_or(field);
                                        let array = format!("{array}[]");
                                        let descendants =
                                            state.derived.iter().chain(&state.conditional).any(
                                                |name| {
                                                    indexed_member(name, &array)
                                                        .is_some_and(|tail| !tail.is_empty())
                                                },
                                            );
                                        read.advice =
                                            Some(ReadAdvice::ArrayField(ArrayFieldUse::Drop {
                                                descendants,
                                            }));
                                        out.drop_advice.push(read);
                                    }
                                }
                            }
                            for field in
                                drops.removed(|| out.projection_names.get().into_iter().flatten())
                            {
                                state.drop_field(field, &out.projection_names);
                            }
                            if drops.exact_names().is_none()
                                && let Some(names) = out.projection_names.expanded()
                            {
                                for array in
                                    names.iter().filter(|name| drops.takes_flat_array(name))
                                {
                                    state.drop_flat_array(array);
                                }
                            }
                        }
                        _ if spec.resolved_effect(&resolved.arguments)
                            == crate::catalog::Effect::Aggregate =>
                        {
                            let input_time =
                                !state.absent(crate::catalog::SELECT_IMPLICIT_TIMESTAMP);
                            if let Some((outputs, retains)) =
                                crate::catalog::aggregate_outputs_with_time(c, input_time)
                            {
                                if spec.name == "appendAggregation" {
                                    let mut summary = state.clone();
                                    project(&mut summary, outputs.clone());
                                    summary.arrays.extend(
                                        outputs
                                            .iter()
                                            .filter(|field| field.contains("[]"))
                                            .cloned(),
                                    );
                                    summary.derived = outputs;
                                    summary.conditional.clear();
                                    summary.definite.clear();
                                    state = merge_branches(
                                        &state,
                                        vec![state.clone(), summary],
                                        out.ignore_event,
                                    );
                                } else if retains {
                                    for field in outputs {
                                        write(&mut state, field, false);
                                    }
                                } else {
                                    project(&mut state, outputs.clone());
                                    state.arrays.extend(
                                        outputs
                                            .iter()
                                            .filter(|field| field.contains("[]"))
                                            .cloned(),
                                    );
                                    state.derived = outputs;
                                    state.conditional.clear();
                                    state.definite.clear();
                                    state.removed.clear();
                                }
                            } else if let Some(patterns) = resolved
                                .arguments
                                .iter()
                                .find(|(name, _)| spec.field_pattern_argument(name))
                                .and_then(|(_, fields)| crate::catalog::static_field_list(fields))
                            {
                                project_patterns(&mut state, &patterns, &out.projection_names);
                            } else {
                                mark_unknown_output(&mut state);
                            }
                        }
                        _ => {}
                    }
                } else if crate::catalog::function(&c.name).is_none() {
                    let events = Flow {
                        tables: std::mem::take(&mut state.tables),
                        target: state.target.clone(),
                        origin: Origin::External,
                        uncertain_source: true,
                        unknown_enrichment: true,
                        ..Flow::default()
                    };
                    state = state.replaced_by(events);
                } else {
                    mark_unknown_output(&mut state);
                }
            }
        }
        state
            .unwritten_removals
            .retain(|field| !may_write_unnamed(step, field.name()));
        let removing = std::mem::take(&mut state.removing);
        state.unwritten_removals.extend(removing);
    }
    out.stage_range = enclosing_range;
    out.lookup_input = enclosing_lookup_input;
    state
}

/// Whether a step can write `field` though the query does not name it there. A step that writes
/// only named fields brings back no other field that an earlier step removed.
fn may_write_unnamed(step: &Step, field: &str) -> bool {
    match step {
        Step::Filter(filter) => filter_may_write_unnamed(filter, field),
        Step::Call(call) => call_may_write_unnamed(call, field),
        // The branches of a `case` or `match` are joined with what each of them removed.
        _ => false,
    }
}

fn call_may_write_unnamed(call: &Call, field: &str) -> bool {
    let Some(resolved) =
        crate::catalog::resolve(call).filter(|resolved| resolved.diagnostics.is_empty())
    else {
        return true;
    };
    let effect = resolved.function.resolved_effect(&resolved.arguments);
    effect == crate::catalog::Effect::Aggregate && crate::catalog::aggregate_outputs(call).is_none()
        || resolved.function.name == "regex"
            && resolved
                .arguments
                .get("regex")
                .and_then(|v| v.text())
                .is_none_or(|pattern| language::validate::regex_analysis(pattern).is_err())
        || crate::catalog::output_writes(call)
            .and_then(|writes| writes.dynamic_prefix)
            .is_some_and(|prefix| field.starts_with(&prefix))
}

fn filter_may_write_unnamed(filter: &Filter, field: &str) -> bool {
    match filter {
        Filter::Compare {
            value: Pattern::Regex { pattern, .. },
            ..
        }
        | Filter::Text(Pattern::Regex { pattern, .. }) => {
            language::validate::regex_analysis(pattern).is_err()
        }
        Filter::Compare { .. } | Filter::Text(_) | Filter::Bool(_) => false,
        // The scan does not follow the fields a negated transform writes.
        Filter::Call(call) => {
            crate::catalog::function(&call.name)
                .is_none_or(|spec| spec.effect != crate::catalog::Effect::Filter)
                || call_may_write_unnamed(call, field)
        }
        Filter::And(filters) | Filter::Or(filters) => filters
            .iter()
            .any(|filter| filter_may_write_unnamed(filter, field)),
        Filter::Not(filter) => filter_may_write_unnamed(filter, field),
    }
}

fn call_adds_no_fields(call: &Call) -> bool {
    pure_filter_call(call) || calls_only(call, "test")
}

fn calls_only(call: &Call, name: &str) -> bool {
    crate::catalog::resolve(call)
        .is_some_and(|r| r.diagnostics.is_empty() && r.function.name == name)
}

fn filter_adds_no_fields(filter: &Filter) -> bool {
    match filter {
        Filter::Compare {
            value: Pattern::Regex { pattern, .. },
            ..
        }
        | Filter::Text(Pattern::Regex { pattern, .. }) => {
            language::validate::regex_captures(pattern).is_empty()
        }
        Filter::Compare { .. } | Filter::Text(_) | Filter::Bool(_) => true,
        Filter::Call(call) => call_adds_no_fields(call),
        Filter::And(filters) | Filter::Or(filters) => filters.iter().all(filter_adds_no_fields),
        Filter::Not(filter) => filter_adds_no_fields(filter),
    }
}

fn record_basis(grounding: &mut Grounding, key: String, evidence: String) {
    let entry = grounding.basis.entry(key).or_default();
    if entry.is_empty() {
        *entry = evidence;
    } else if !entry.split(" | ").any(|item| item == evidence) {
        entry.push_str(" | ");
        entry.push_str(&evidence);
    }
}

fn kind_filter_value(filter: &Filter, field: &str) -> Option<String> {
    match filter {
        Filter::Compare {
            field: candidate,
            op,
            value,
            ..
        } if candidate == field && op == "=" => match value {
            Pattern::Text(text) if !text.contains('*') => Some(text.clone()),
            _ => None,
        },
        Filter::And(filters) => {
            let values = filters
                .iter()
                .filter_map(|filter| kind_filter_value(filter, field))
                .collect::<BTreeSet<_>>();
            (values.len() == 1)
                .then(|| values.into_iter().next())
                .flatten()
        }
        Filter::Or(filters) => {
            let values = filters
                .iter()
                .map(|filter| kind_filter_value(filter, field))
                .collect::<Option<BTreeSet<_>>>()?;
            (values.len() == 1)
                .then(|| values.into_iter().next())
                .flatten()
        }
        Filter::Call(call) => positive_kind_call(call, field),
        _ => None,
    }
}

fn positive_kind_call(call: &Call, field: &str) -> Option<String> {
    let values = exact_in_values(call, field)?;
    (values.len() == 1).then(|| values[0].clone())
}

/// Whether one of these values is a parameter that got no value for this check.
fn has_open_parameter(values: &Value) -> bool {
    let mut values = values.items().iter();
    values.any(|value| matches!(value, Value::Parameter(_)))
}

/// The values of an `in()` on `field`, if each of them stands for itself only.
fn exact_in_values(call: &Call, field: &str) -> Option<Vec<String>> {
    let resolved = crate::catalog::resolve(call)?;
    if !resolved.diagnostics.is_empty()
        || call_assigns_fields(call)
        || !resolved
            .arguments
            .get("field")
            .is_some_and(|value| fields_of(value) == [field])
    {
        return None;
    }
    match resolved.function.name {
        "in" if resolved
            .arguments
            .get("ignoreCase")
            .and_then(|v| v.boolean())
            != Some(true) =>
        {
            let values = resolved.arguments.get("values")?;
            let exact = !has_open_parameter(values);
            let values = values.string_array().filter(|_| exact)?;
            (!values.iter().any(|value| value.contains('*'))).then_some(values)
        }
        _ => None,
    }
}

/// These values of a field, or every value except these.
#[derive(Clone, PartialEq)]
struct Names {
    listed: BTreeSet<String>,
    except: bool,
    membership: bool,
}
impl Names {
    fn admits_membership(
        names: Option<&Self>,
        selector: Option<&str>,
        require_known: bool,
    ) -> bool {
        names
            .filter(|names| names.membership)
            .is_none_or(|names| selector.map_or(!require_known, |value| names.contain(value)))
    }

    fn contain(&self, value: &str) -> bool {
        self.listed.contains(value) != self.except
    }

    fn opposite(mut self) -> Self {
        self.except = !self.except;
        self
    }

    fn and(mut self, mut other: Self) -> Self {
        if self.except && !other.except {
            std::mem::swap(&mut self, &mut other);
        }
        self.membership |= other.membership;
        if self.except {
            self.listed.extend(other.listed);
        } else {
            self.listed.retain(|value| other.contain(value));
        }
        self
    }
}

/// The values of `field` that pass the leading filters. Strict checks also follow the tag
/// through steps known to preserve it.
fn first_filters(
    pipeline: &Pipeline,
    field: &str,
    strict: bool,
    literal_arguments: bool,
) -> Option<Names> {
    let mut passing = None;
    for step in &pipeline.steps {
        let step = step.semantic();
        let names = match step.as_ref() {
            Step::Filter(filter)
                if !strict || preserves_tag(step.as_ref(), field, literal_arguments) =>
            {
                passing_names(filter, field, false)
            }
            Step::Call(call) if call_adds_no_fields(call) => in_names(call, field, false),
            step if strict && preserves_tag(step, field, literal_arguments) => None,
            _ => break,
        };
        passing = passing.into_iter().chain(names).reduce(Names::and);
    }
    passing
}

/// The values of `field` with which an event can pass the filter, or nothing when all can.
fn passing_names(filter: &Filter, field: &str, negated: bool) -> Option<Names> {
    match filter {
        Filter::Compare {
            field: tested,
            op,
            value: Pattern::Text(text),
            ..
        } if tested == field && matches!(op.as_str(), "=" | "!=") && !text.contains('*') => {
            Some(Names {
                listed: [text.clone()].into(),
                except: negated != (op == "!="),
                membership: false,
            })
        }
        Filter::Call(call) => in_names(call, field, negated),
        Filter::Not(filter) => passing_names(filter, field, !negated),
        Filter::And(filters) | Filter::Or(filters) => {
            let parts = filters.iter().map(|x| passing_names(x, field, negated));
            if matches!(filter, Filter::Or(_)) == negated {
                parts.flatten().reduce(Names::and)
            } else {
                // An event passes when one part lets it through: when not all parts drop it.
                let dropped = parts.map(|names| names.map(Names::opposite));
                let dropped = dropped.collect::<Option<Vec<_>>>()?;
                dropped.into_iter().reduce(Names::and).map(Names::opposite)
            }
        }
        _ => None,
    }
}

fn in_names(call: &Call, field: &str, except: bool) -> Option<Names> {
    let listed = exact_in_values(call, field)?.into_iter().collect();
    Some(Names {
        listed,
        except,
        membership: true,
    })
}

fn call_assigns_fields(call: &Call) -> bool {
    let Some(resolved) = crate::catalog::resolve(call) else {
        return true;
    };
    !resolved.diagnostics.is_empty()
        || resolved.function.name == "regex"
            && resolved
                .arguments
                .get("regex")
                .and_then(|value| value.text())
                .is_some_and(|pattern| !language::validate::regex_captures(pattern).is_empty())
        || resolved.ordered.iter().any(|(name, _)| {
            resolved.function.argument_role(name) == crate::catalog::ArgumentRole::Output
                || matches!(name.as_str(), "output" | "include")
                || name == "strict"
                    && resolved.arguments.get("strict").and_then(|v| v.boolean()) == Some(false)
        })
}

/// A filter function that only keeps or drops events: it writes, renames and creates no field.
pub(crate) fn pure_filter_call(call: &Call) -> bool {
    crate::catalog::resolve(call).is_some_and(|resolved| {
        matches!(
            resolved.function.name,
            "in" | "regex"
                | "wildcard"
                | "cidr"
                | "text:contains"
                | "text:startsWith"
                | "text:endsWith"
                | "math:iqrOutliers"
                | "math:rangeOutliers"
                | "math:stdDevOutliers"
        )
    }) && !call_assigns_fields(call)
}

fn transparent_kind_filter(filter: &Filter) -> bool {
    match filter {
        Filter::Compare { .. } => !language::validate::positive_regexes(filter)
            .iter()
            .any(|pattern| !language::validate::regex_captures(pattern).is_empty()),
        Filter::Call(call) => call_adds_no_fields(call),
        Filter::And(filters) | Filter::Or(filters) => filters.iter().all(transparent_kind_filter),
        Filter::Not(filter) => transparent_kind_filter(filter),
        Filter::Text(_) | Filter::Bool(_) => filter_adds_no_fields(filter),
    }
}

fn leading_kind_filter(pipeline: &Pipeline, field: &str) -> Option<String> {
    let semantic_steps: Vec<_> = pipeline.steps.iter().map(Step::semantic).collect();
    for step in semantic_steps.iter() {
        let step = step.as_ref();
        match step {
            Step::Filter(filter) => {
                if !transparent_kind_filter(filter) {
                    return None;
                }
                if let Some(value) = kind_filter_value(filter, field) {
                    return Some(value);
                }
            }
            Step::Call(call) => {
                if !call_adds_no_fields(call) {
                    return None;
                }
                if let Some(value) = positive_kind_call(call, field) {
                    return Some(value);
                }
            }
            _ => break,
        }
    }
    None
}

fn uses_record_kind(pipeline: &Pipeline, field: &str, scope: &Scope) -> bool {
    if field == "#event_simpleName" && scope.event.is_some() {
        return true;
    }
    let semantic_steps: Vec<_> = pipeline.steps.iter().map(Step::semantic).collect();
    for step in semantic_steps.iter() {
        let step = step.as_ref();
        match step {
            Step::Filter(filter) if transparent_kind_filter(filter) => {
                if kind_filter_value(filter, field).is_some() {
                    return true;
                }
            }
            Step::Call(call) => {
                let Some(resolved) = crate::catalog::resolve(call) else {
                    return false;
                };
                let groups = match resolved.function.name {
                    "groupBy" | "top" | "bucket" => resolved.arguments.get("field"),
                    "timeChart" => resolved.arguments.get("series"),
                    _ => None,
                };
                if resolved.diagnostics.is_empty()
                    && groups
                        .is_some_and(|keys| fields_of(keys).iter().any(|key| key == field))
                {
                    return true;
                }
                if !call_adds_no_fields(call) {
                    return false;
                }
                if positive_kind_call(call, field).is_some() {
                    return true;
                }
            }
            Step::Match {
                field: matched,
                arms,
            } if matched == field
                && !arms.is_empty()
                && arms.iter().all(|(pattern, _)| {
                    matches!(pattern, Pattern::Text(value) if !value.contains(['*', '?']))
                }) =>
            {
                return true;
            }
            Step::Case(branches)
                if !branches.is_empty()
                    && branches
                        .iter()
                        .all(|branch| leading_kind_filter(branch, field).is_some()) =>
            {
                return true;
            }
            _ => return false,
        }
    }
    false
}

/// Whether this filter leaves out a list of events, as `!=` leaves out one.
fn leaves_out_events(filter: &Filter) -> bool {
    match filter {
        Filter::And(filters) => filters.iter().any(leaves_out_events),
        Filter::Not(filter) => matches!(&**filter, Filter::Call(call)
        if crate::catalog::resolve(call).is_some_and(|resolved| {
            let field = resolved.arguments.get("field");
            resolved.function.name == "in"
                && field.is_some_and(|value| fields_of(value) == ["#event_simpleName"])
        })),
        _ => false,
    }
}

const FEW_KIND_SOURCES: usize = 3;

fn record_kind_gaps(
    pipeline: &Pipeline,
    context: &Context,
    packs: &[&DecodedPack<'_>],
    g: &mut Grounding,
    nested: bool,
) {
    let mut state = Flow {
        map_tags: map_tags(packs),
        ..Flow::default()
    };
    let mut with_event = Flow::default();
    let semantic_steps: Vec<_> = pipeline.steps.iter().map(Step::semantic).collect();
    let pure = |step: &Step| matches!(step, Step::Filter(filter) if pure_filter(filter));
    for (index, step) in semantic_steps.iter().enumerate() {
        let step = step.as_ref();
        let test = match step {
            Step::Filter(filter) => SourceTest::from_filter(filter, &state, false),
            Step::Call(call) => SourceTest::from_call(call, &state, false),
            _ => None,
        };
        state.restrict_sources(test);
        with_event.uncertain_source |=
            matches!(step, Step::Filter(filter) if leaves_out_events(filter));
        match step {
            // `constrain` has read on through the plain filters behind the first one.
            _ if index > 0 && pure(step) && pure(&semantic_steps[index - 1]) => {}
            Step::Filter(_) => {
                let steps = &pipeline.steps[index..];
                constrain(&mut state, steps, !context.require_observed);
                constrain(&mut with_event, steps, false);
            }
            Step::Call(call)
                if crate::catalog::resolve(call).is_some_and(|resolved| {
                    resolved.function.resolved_effect(&resolved.arguments)
                        == crate::catalog::Effect::Filter
                        && matches!(resolved.function.name, "in" | "regex")
                }) => {}
            _ => break,
        }
    }
    let named_selection = context.require_observed
        && state
            .selection
            .as_ref()
            .is_some_and(|test| test.names_sources());
    let exact_scope = state.scope.repo.is_some() || state.scope.type_.is_some();
    if state.uncertain_source || (!exact_scope && !named_selection) {
        return;
    }
    let mut kinds = BTreeMap::<String, (BTreeSet<String>, BTreeSet<String>, bool)>::new();
    for source in packs
        .iter()
        .flat_map(|decoded| &decoded.sources)
        .filter(|source| {
            source_overlaps_scope(source, &state.scope)
                && names_scope(source, &state.scope)
                && state.selection.as_ref().is_none_or(|test| {
                    let matched = test.matches(source);
                    let left_out = context.require_observed && test.emptied_tag(source).is_some();
                    !left_out
                        && if exact_scope {
                            matched != Match::No
                        } else {
                            matched == Match::Yes
                        }
                })
        })
    {
        if let Some(type_) = source.selectors.as_ref().and_then(|s| selector(s, false)) {
            let (values, ids, _) = kinds.entry("#type".into()).or_default();
            values.insert(type_.to_owned());
            ids.insert(source.id.clone());
        }
        if let Some(relationship) = &source.relationship {
            for dataset in &relationship.datasets {
                let (values, ids, _) = kinds.entry("#event.dataset".into()).or_default();
                values.insert(dataset.clone());
                ids.insert(source.id.clone());
            }
            for kind in &relationship.record_kinds {
                if kind.field == "#Vendor" || kind.values_only {
                    continue;
                }
                let (values, ids, truncated) = kinds.entry(kind.field.clone()).or_default();
                *truncated |= kind.truncated;
                ids.insert(source.id.clone());
                for value in &kind.values {
                    values.insert(value.clone());
                }
            }
        }
    }
    for (field, (values, ids, truncated)) in kinds {
        if (!truncated && values.len() < 2)
            || uses_record_kind(pipeline, &field, &state.scope)
            // A negated or pattern filter already chooses among the events.
            || field == "#event_simpleName" && with_event.uncertain_source
        {
            continue;
        }
        let visible = values.into_iter().collect::<Vec<_>>().join(", ");
        let guidance = if !context.require_observed
            && field == "#event.dataset"
            && state.scope.event.is_some()
        {
            "the exact #event_simpleName selector does not establish #event.dataset; this query can include these kinds; add an exact #event.dataset filter or group by #event.dataset when you need separate results"
        } else if !context.require_observed {
            "this query can include these kinds; filter or group by the kind field when you need separate results"
        } else if field == "#event.dataset" && state.scope.event.is_some() {
            "the exact #event_simpleName selector does not establish #event.dataset; add an exact #event.dataset filter, group by #event.dataset, or explicitly accept mixed record kinds with accept_mixed_record_kinds"
        } else {
            "constrain one, group by it, or set accept_mixed_record_kinds"
        };
        let mut message = if truncated {
            format!(
                "record-kind facet truncated ({field}: {visible}); other kinds may exist; {guidance}"
            )
        } else {
            format!("multiple record kinds observed ({field}: {visible}); {guidance}")
        };
        if nested {
            let mut scope = [
                state
                    .scope
                    .repo
                    .as_ref()
                    .map(|repo| format!("#repo={repo}")),
                state
                    .scope
                    .type_
                    .as_ref()
                    .map(|type_| format!("#type={type_}")),
                state
                    .scope
                    .event
                    .as_ref()
                    .map(|event| format!("#event_simpleName={event}")),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
            if scope.is_empty()
                && let Some(selection) = &state.selection
            {
                scope = selection.describe();
            }
            message.push_str(&format!("; nested query scope {scope}"));
        }
        // Many sources share one entry, so that the list of kinds is not repeated for each of them.
        let owners = if ids.len() <= FEW_KIND_SOURCES {
            ids.into_iter().collect()
        } else {
            vec![format!(
                "{}:{} ({} sources)",
                state.scope.repo.as_deref().unwrap_or("*"),
                state.scope.type_.as_deref().unwrap_or("*"),
                ids.len()
            )]
        };
        for id in owners {
            let key = format!("{id}:@record-kind");
            record_basis(g, key.clone(), message.clone());
            if context.require_observed && !context.accept_mixed_record_kinds {
                g.missing
                    .push(format!("{key}: {}", bound_record_kind_evidence(&message)));
            }
        }
    }
}

fn record_stage<K: Ord>(
    locations: &mut BTreeMap<K, Option<(usize, usize)>>,
    key: K,
    location: Option<(usize, usize)>,
) {
    locations
        .entry(key)
        .and_modify(|existing| {
            if *existing != location {
                *existing = None;
            }
        })
        .or_insert(location);
}

fn common_stage(
    mut locations: impl Iterator<Item = Option<(usize, usize)>>,
) -> Option<(usize, usize)> {
    let first = locations.next()??;
    locations
        .all(|location| location == Some(first))
        .then_some(first)
}

/// The patterns that the sampled values of each field have. The flag marks those from a source
/// that the query's own source filters can select.
fn sampled_text_patterns(
    pack: &Pack,
    typed: &[Vec<environment::LegacyField>],
    pipeline: &Pipeline,
) -> HashMap<String, HashSet<(language::validate::TextPattern, bool)>> {
    if pack.data.values.is_empty() {
        return HashMap::new();
    }
    let mut own = Flow::default();
    let filters = pipeline
        .steps
        .iter()
        .position(|step| matches!(step.semantic().as_ref(), Step::Filter(_)))
        .unwrap_or_default();
    constrain(&mut own, &pipeline.steps[filters..], false);
    let others: HashSet<_> = pack
        .data
        .sources
        .iter()
        .filter_map(|source| {
            <environment::LegacySource as serde::Deserialize>::deserialize(source).ok()
        })
        .filter(|source| {
            source_has_repo_or_type(source) && !source_overlaps_scope(source, &own.scope)
        })
        .map(|source| source.id)
        .collect();
    let paths: HashMap<_, _> = pack
        .data
        .fields
        .iter()
        .filter_map(|field| {
            Some((
                field["id"].as_str()?,
                (
                    field["path"].as_str()?,
                    field["is_tag"].as_bool(),
                    !field["source_id"]
                        .as_str()
                        .is_some_and(|id| others.contains(id)),
                ),
            ))
        })
        .chain(typed.iter().flatten().map(|field| {
            (
                field.id.as_str(),
                (
                    field.path.as_str(),
                    field.is_tag,
                    !others.contains(&field.source_id),
                ),
            )
        }))
        .collect();
    let mut patterns = HashMap::<_, HashSet<_>>::new();
    for value in &pack.data.values {
        if value["evidence_kind"] != "observed" || value["sanitized"].as_bool() == Some(true) {
            continue;
        }
        if let Some(id) = value["field_id"].as_str()
            && let Some(&(path, tagged, selected)) = paths.get(id)
            && let Some(kind) = value["value"]
                .as_str()
                .and_then(language::validate::sampled_text_pattern)
        {
            let path = map_path(path, tagged == Some(true) || path.starts_with('#'));
            patterns.entry(path).or_default().insert((kind, selected));
        }
    }
    patterns
}

fn sampled_sensor_times(
    pack: &Pack,
    typed: &[Vec<environment::LegacyField>],
    pipeline: Option<&Pipeline>,
) -> HashMap<String, language::validate::TimeShape> {
    use language::validate::{SENSOR_TIME_FIELDS, TimeShape};
    let excluded: HashSet<_> = if let Some(pipeline) = pipeline {
        let mut flow = Flow::default();
        constrain(&mut flow, &pipeline.steps, false);
        pack.data
            .sources
            .iter()
            .filter_map(|source| {
                <environment::LegacySource as serde::Deserialize>::deserialize(source).ok()
            })
            .filter(|source| {
                source_has_repo_or_type(source) && !source_overlaps_scope(source, &flow.scope)
            })
            .map(|source| source.id)
            .collect()
    } else {
        HashSet::new()
    };
    let mut times = HashMap::<String, TimeShape>::new();
    let raw = pack
        .data
        .fields
        .iter()
        .filter(|field| {
            field["path"]
                .as_str()
                .is_some_and(|name| SENSOR_TIME_FIELDS.contains(&name))
        })
        .filter_map(|value| environment::field(value).ok())
        .map(Cow::Owned);
    let decoded = typed
        .iter()
        .flatten()
        .filter(|field| SENSOR_TIME_FIELDS.contains(&field.path.as_str()))
        .map(Cow::Borrowed);
    for field in decoded.chain(raw) {
        if field.is_tag == Some(true)
            || field.evidence_kind != "observed"
            || field.coverage.as_ref().and_then(|c| c.observed) == Some(false)
            || excluded.contains(&field.source_id)
        {
            continue;
        }
        let name = field.path.as_str();
        let shape = match field.value_shapes.as_slice() {
            [] => continue,
            [item] if item == "epoch_s" => TimeShape::Seconds,
            [item] if item == "epoch_ms" => TimeShape::Milliseconds,
            [item] if item == "decimal" => TimeShape::FractionalSeconds,
            [decimal, seconds] if decimal == "decimal" && seconds == "epoch_s" => {
                TimeShape::FractionalSeconds
            }
            _ => TimeShape::Other,
        };
        times
            .entry(name.into())
            .and_modify(|seen| {
                if *seen != shape {
                    *seen = if seen.seconds() && shape.seconds() {
                        TimeShape::FractionalSeconds
                    } else {
                        TimeShape::Other
                    };
                }
            })
            .or_insert(shape);
    }
    times
}

fn numeric_field(field: &str) -> bool {
    field.starts_with(|ch: char| ch.is_ascii_digit() || matches!(ch, '+' | '-'))
        && field.parse::<f64>().is_ok_and(f64::is_finite)
}

type GroundingResult = (
    Grounding,
    BTreeMap<String, Diagnostic>,
    Vec<Diagnostic>,
    BTreeSet<language::validate::StarField>,
    BTreeSet<(String, usize)>,
    BTreeMap<(usize, usize), BTreeSet<String>>,
);

fn ground(
    pipeline: &Pipeline,
    query: &str,
    context: &Context,
    pack: Option<&Pack>,
    evidence: Option<GroundingEvidence<'_>>,
    options: CheckOptions<'_, '_>,
    listed_reads: &mut language::validate::ListedReads,
) -> GroundingResult {
    let prevalidated = options.prevalidated;
    let mut g = Grounding {
        policy: context.into(),
        ..Grounding::default()
    };
    if let Some(e) = &context.environment
        && let Err(diagnostic) = environment::validate_identity(e)
    {
        g.conflicting.push(diagnostic.message);
    }
    if let Some(p) = pack {
        g.pack_id = Some(p.content_digest.clone());
        if !options.packs_validated && p.validate().is_err() {
            g.conflicting
                .push("Pack integrity or version validation failed.".into());
            return (
                g,
                BTreeMap::new(),
                Vec::new(),
                BTreeSet::new(),
                BTreeSet::new(),
                BTreeMap::new(),
            );
        }
        if context
            .environment
            .as_ref()
            .is_some_and(|e| e != &p.environment)
        {
            g.conflicting
                .push("Cloud, tenant or searchable target conflicts with selected pack.".into());
            return (
                g,
                BTreeMap::new(),
                Vec::new(),
                BTreeSet::new(),
                BTreeSet::new(),
                BTreeMap::new(),
            );
        }
    }
    let mut kind_packs = pack.into_iter().collect::<Vec<_>>();
    if let Some(evidence) = evidence {
        if environment::validate_identity(evidence.environment).is_err()
            || context
                .environment
                .as_ref()
                .is_some_and(|environment| environment != evidence.environment)
            || pack.is_some_and(|pack| &pack.environment != evidence.environment)
        {
            g.conflicting
                .push("Query evidence conflicts with the selected environment identity.".into());
            return (
                g,
                BTreeMap::new(),
                Vec::new(),
                BTreeSet::new(),
                BTreeSet::new(),
                BTreeMap::new(),
            );
        }
        if evidence.query_observations.len() > 1000
            || evidence.captured_observations.len() > 1000
            || evidence
                .query_observations
                .iter()
                .chain(evidence.captured_observations)
                .any(|observation| {
                    (prevalidated.is_none() && observation.validate().is_err())
                        || &observation.environment != evidence.environment
                })
        {
            g.conflicting
                .push("Query observation integrity, identity or budget validation failed.".into());
            return (
                g,
                BTreeMap::new(),
                Vec::new(),
                BTreeSet::new(),
                BTreeSet::new(),
                BTreeMap::new(),
            );
        }
        if let Some(active) = evidence.active_pack {
            let same_pack = pack.is_some_and(|p| std::ptr::eq(p, active));
            if (!options.packs_validated && !same_pack && active.validate().is_err())
                || &active.environment != evidence.environment
            {
                g.conflicting
                    .push("Active pack integrity or environment validation failed.".into());
                return (
                    g,
                    BTreeMap::new(),
                    Vec::new(),
                    BTreeSet::new(),
                    BTreeSet::new(),
                    BTreeMap::new(),
                );
            }
            if !kind_packs
                .iter()
                .any(|pack| pack.content_digest == active.content_digest)
            {
                kind_packs.push(active);
            }
        }
        if let Some(inventory) = evidence.inventory
            && inventory
                .target
                .as_ref()
                .is_none_or(|target| &target.environment != evidence.environment)
        {
            g.conflicting
                .push("Inventory state conflicts with the selected environment identity.".into());
            return (
                g,
                BTreeMap::new(),
                Vec::new(),
                BTreeSet::new(),
                BTreeSet::new(),
                BTreeMap::new(),
            );
        }
    }
    let primary_target = pack
        .map(|p| &p.environment)
        .or(context.environment.as_ref())
        .or(evidence.map(|evidence| evidence.environment))
        .map(|e| e.view.clone());
    let mut decoded = Vec::<DecodedPack>::new();
    for p in pack.into_iter().chain(evidence.and_then(|e| e.active_pack)) {
        if !decoded.iter().any(|d| std::ptr::eq(d.pack, p)) {
            decoded.push(DecodedPack::with_sources(
                p,
                prevalidated.unwrap_or_default(),
            ));
        }
    }
    let mut unreviewed = Vec::new();
    for view in &mut decoded {
        view.sources.retain(|source| {
            if !environment::selector_issues(source).is_empty()
                && !view.pack.selector_reviewed(source)
            {
                unreviewed.push((view.pack, source.clone()));
                false
            } else {
                true
            }
        });
    }
    let kind_indices: Vec<usize> = kind_packs
        .iter()
        .map(|p| {
            decoded
                .iter()
                .position(|d| std::ptr::eq(d.pack, *p))
                .expect("every kind pack is decoded")
        })
        .collect();
    let mut query_observed = false;
    let parameterized = takes_parameters(query);
    let own_query = (!parameterized
        && (!query.contains('$') || language::parser::parse(query).is_ok()))
    .then(|| crate::sha256_hex(query.as_bytes()));
    let GroundingReads {
        reads,
        comparisons,
        colons,
        star_probes,
        named_sources,
        warnings: array_warnings,
        drop_advice,
    } = {
        let kind_decoded: Vec<&DecodedPack<'_>> =
            kind_indices.iter().map(|&idx| &decoded[idx]).collect();
        requirements(
            pipeline,
            query,
            primary_target.clone(),
            context,
            !context.require_observed && !decoded.is_empty(),
            &kind_decoded,
            &mut g,
            options.borrowed,
        )
    };
    let lenient = !context.require_observed;
    let has_map_fields = pack
        .is_some_and(|p| !p.data.fields.is_empty() || prevalidated.is_some_and(|v| !v.is_empty()));
    let bare_comparisons = if lenient
        && !reads.is_empty()
        && (has_map_fields
            || reads.iter().any(|read| {
                !read.derived
                    && !read.conditional
                    && (read.unavailable
                        || numeric_field(&read.field)
                        || read.field.eq_ignore_ascii_case("null"))
            })) {
        language::parser::bare_comparisons(pipeline, query)
    } else {
        Vec::new()
    };
    if !reads.is_empty()
        || !bare_comparisons.is_empty()
        || !colons.is_empty()
        || !star_probes.is_empty()
        || !drop_advice.is_empty()
    {
        let filter = FieldFilter::new(
            &reads,
            &bare_comparisons,
            &colons,
            star_probes
                .iter()
                .map(|(_, r)| r.field.as_str())
                .chain(drop_advice.iter().map(|r| r.field.as_str())),
            lenient,
        );
        for d in &mut decoded {
            d.decode_needed_fields(&filter, options.batch);
        }
    }
    let without_found_events = match (pack.and(decoded.first_mut()), evidence) {
        (Some(map), Some(evidence)) => list_found_events(map, evidence),
        _ => HashMap::new(),
    };
    // The rows of this very query passed its filters. If they are newer than the map, they overrule
    // its lists.
    let own_rows: Vec<_> = evidence
        .into_iter()
        .flat_map(|e| e.query_observations.iter().chain(e.captured_observations))
        .filter(|saved| own_query.as_ref() == Some(&saved.query_sha256))
        .filter(|saved| {
            let mut maps = pack.and(decoded.first()).into_iter();
            maps.all(|map| {
                let mut sources = map.sources.iter();
                sources.all(|source| {
                    saved_source_id(source).as_ref() != Some(&saved.source_id)
                        || follows_map(map.pack, source, saved)
                })
            })
        })
        .cloned()
        .collect();
    let decoded_of = |p: &Pack| {
        decoded
            .iter()
            .find(|d| std::ptr::eq(d.pack, p))
            .expect("every pack is decoded")
    };
    let evidence_packs: Vec<_> = pack
        .into_iter()
        .chain(
            evidence
                .and_then(|e| e.active_pack)
                .filter(|active| pack.is_none_or(|p| p.content_digest != active.content_digest)),
        )
        .map(decoded_of)
        .collect();
    let primary = pack.map(decoded_of);
    let pack_sources = primary.map_or(&[][..], |pack| pack.sources.as_slice());
    let sources_by_id: HashMap<_, _> = pack_sources
        .iter()
        .map(|source| (source.id.as_str(), source))
        .collect();
    let mapped: Vec<_> = pack_sources
        .iter()
        .filter(|source| source_has_repo_or_type(source))
        .collect();
    let shared_types = std::cell::LazyCell::new(|| sources_sharing_type(&mapped));
    let mut records = BTreeMap::<&str, Vec<(String, &environment::LegacyField)>>::new();
    let mut field_keys = BTreeMap::new();
    let case_comparison = |r: &Requirement| {
        r.is_direct_deployment_input()
            && !r.uncertain_source
            && !r.field.starts_with(['#', '@'])
            && r.case_literals.iter().any(|literal| {
                !literal.contains('*') && literal.bytes().any(|b| b.is_ascii_alphabetic())
            })
    };
    let seeks_text = |r: &Requirement| {
        r.is_direct_deployment_input()
            && !r.uncertain_source
            && !r.field.starts_with(['#', '@'])
            && r.sought.as_ref().is_some_and(|wanted| {
                !wanted.is_empty() && wanted.iter().all(SoughtValue::comparable)
            })
    };
    let fields_with_values = std::cell::LazyCell::new(|| {
        pack_sources
            .iter()
            .filter_map(|source| source.relationship.as_ref())
            .flat_map(|relationship| &relationship.record_kinds)
            .filter(|kind| !kind.values.is_empty())
            .map(|kind| kind.field.as_str())
            .collect::<HashSet<_>>()
    });
    let check_case = primary.is_some() && reads.iter().any(case_comparison);
    let case_paths: HashSet<String> = if check_case {
        reads
            .iter()
            .filter(|r| case_comparison(r))
            .map(|r| map_path(&r.field, false))
            .collect()
    } else {
        HashSet::new()
    };
    for field in primary.into_iter().flat_map(|p| &p.fields) {
        let tag = field.is_tag == Some(true) || field.path.starts_with('#');
        let path = map_path(&field.path, tag);
        if check_case && !tag && listed(field) && case_paths.contains(path.as_str()) {
            field_keys.insert(field.id.as_str(), (field.source_id.as_str(), path.clone()));
        }
        records
            .entry(&field.source_id)
            .or_default()
            .push((path, field));
    }
    let mut samples = BTreeMap::<&str, BTreeMap<&str, Vec<String>>>::new();
    if check_case && !field_keys.is_empty() {
        for value in pack.into_iter().flat_map(|p| &p.data.values) {
            if value.get("vocabulary").and_then(serde_json::Value::as_str) != Some("sampled") {
                continue;
            }
            let Some(field_id) = value.get("field_id").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some((source, field)) = field_keys.get(field_id) else {
                continue;
            };
            if let Some(text) = value.get("value").and_then(serde_json::Value::as_str) {
                samples
                    .entry(source)
                    .or_default()
                    .entry(field)
                    .or_default()
                    .push(text.to_owned());
            }
        }
    }
    let recorded = |value: &str, repo: bool| {
        mapped
            .iter()
            .filter_map(|s| s.selectors.as_ref())
            .any(|s| selector(s, repo) == Some(value))
    };
    let unrecorded = |repo: bool| {
        mapped
            .iter()
            .filter_map(|s| s.selectors.as_ref())
            .any(|s| selector(s, repo).is_none())
    };
    let view = primary_target.as_deref();
    let overlaps = |source: &environment::LegacySource, scope: &Scope| {
        scope.repo.is_none() && scope.type_.is_none()
            || source_overlaps_scope(source, scope)
                && scope.type_.as_ref().is_none_or(|kind| {
                    mapped_type(source, kind).unwrap_or_else(|| {
                        primary.is_none_or(|p| !p.types_absent.contains(&source.id))
                    })
                })
    };
    let awaiting_review = |scope: &Scope| {
        unreviewed.iter().any(|(input, source)| {
            pack.is_some_and(|p| std::ptr::eq(p, *input))
                && source_overlaps_scope(source, scope)
                && names_scope(source, scope)
        })
    };
    let scope_unmapped = |scope: &Scope, no_sources: bool| {
        let view_repo = scope
            .repo
            .as_deref()
            .is_some_and(|repo| Some(repo) == view && !recorded(repo, true));
        (view_repo || no_sources && !mapped.is_empty()) && !(no_sources && awaiting_review(scope))
    };
    // Consecutive reads of a filter block share its selection, including large membership lists.
    let previous = RefCell::new(None);
    let select = |r: &Requirement| {
        if pack.is_none() || r.origin != Origin::Deployment {
            return Some(Vec::new());
        }
        if let Some((scope, test, sources)) = &*previous.borrow()
            && scope == &r.scope
            && test == &r.selection
        {
            return Some(Vec::clone(sources));
        }
        let mut selected: Vec<_> = pack_sources
            .iter()
            .filter(|source| overlaps(source, &r.scope))
            .collect();
        if scope_unmapped(&r.scope, selected.is_empty()) {
            None
        } else {
            if r.filtered_sources() {
                selected.retain(|source| r.source_match(source) != Match::No);
                *previous.borrow_mut() =
                    Some((r.scope.clone(), r.selection.clone(), selected.clone()));
            } else if !lenient {
                selected.retain(|source| {
                    let (repo, kind) = source
                        .selectors
                        .as_ref()
                        .map_or((None, None), |s| (selector(s, true), selector(s, false)));
                    r.admits_leading_source(repo, kind, true)
                });
            }
            Some(selected)
        }
    };
    // Those reads share this too: for each of these sources, a tag for which the filters leave out
    // every value that the map lists.
    let previous_tags = RefCell::new(None);
    let left_out_tags =
        |r: &Requirement, sources: &[&environment::LegacySource], test: &Option<Rc<SourceTest>>| {
            let filters = (r.scope.clone(), r.selection.clone(), test.clone());
            if let Some((known, tags)) = &*previous_tags.borrow()
                && known == &filters
            {
                return Rc::clone(tags);
            }
            let tag = |source| filters.2.as_ref()?.emptied_tag(source);
            let tags = sources.iter().map(|source| tag(source).map(str::to_owned));
            let tags = Rc::new(Vec::from_iter(tags));
            *previous_tags.borrow_mut() = Some((filters, Rc::clone(&tags)));
            tags
        };
    let null_on_left = |bare: &language::parser::BareComparison| {
        bare.field.eq_ignore_ascii_case("null") && !query[bare.span.start..].starts_with('"')
    };
    let literal: Vec<_> = if bare_comparisons.is_empty() || records.is_empty() {
        Vec::new()
    } else {
        bare_comparisons
            .iter()
            .filter(|(node, b)| {
                !null_on_left(b)
                    && language::validate::field_shaped(&b.word)
                    && comparisons.iter().any(|&(scanned, index)| {
                        let r = &reads[index];
                        std::ptr::eq(scanned, *node)
                            && !r.uncertain_source
                            && (r.target.is_none() || r.target == primary_target)
                            && select(r).is_some_and(|selected| {
                                selected.iter().any(|s| {
                                    names_scope(s, &r.scope)
                                        && records.get(s.id.as_str()).is_some_and(|fields| {
                                            fields.iter().any(|(path, field)| {
                                                *path == b.word && listed(field)
                                            })
                                        })
                                })
                            })
                    })
            })
            .map(|(_, b)| language::validate::field_compare_literal(query, b))
            .collect()
    };
    let mapped_colons = colons.into_iter().filter_map(|colon| {
        let r = &colon.read;
        if r.target.is_some() && r.target != primary_target {
            return None;
        }
        select(r)?
            .iter()
            .any(|source| {
                source_matches_requirement(source, r, true)
                    && records.get(source.id.as_str()).is_some_and(|fields| {
                        fields
                            .iter()
                            .any(|(path, field)| *path == r.field && listed(field))
                    })
            })
            .then(|| {
                let mut diagnostic = Diagnostic::warning("CQL_OPERATOR_TEXT", colon.message);
                diagnostic.span = Some(Box::new(span(query, colon.range.start, colon.range.end)));
                diagnostic
            })
    });
    let bound_inventory = pack.and_then(|p| {
        evidence.and_then(|e| e.inventory).filter(|inv| {
            inv.active_pack
                .as_ref()
                .is_some_and(|active| active.content_digest == p.content_digest)
        })
    });
    let map_index = OnceCell::new();
    let index_for = |p: &Pack| {
        if let Some(batch) = options.batch.filter(|b| std::ptr::eq(b.pack, p)) {
            return batch.proofs.get_or_init(|| MapIndex::new(batch.pack, &[]));
        }
        map_index.get_or_init(|| {
            let map = decoded_of(p);
            MapIndex::new(map.pack, map.typed)
        })
    };
    // With a sampled listing, the names that it has.
    let mut listing_cache = BTreeMap::<&str, (SourceListing, Vec<String>)>::new();
    let listings = std::cell::LazyCell::new(|| {
        pack.map(|pack| crate::discovery::Listings::of(&pack.data.provenance))
    });
    let sampled = |source: &environment::LegacySource| listings.as_ref()?.sampled(source);
    let field_names = OnceCell::new();
    let listed_fields = || {
        if let Some(batch) = options
            .batch
            .filter(|b| pack.is_some_and(|p| std::ptr::eq(b.pack, p)))
        {
            return batch.names.get_or_init(|| listed_names(batch.pack, &[]));
        }
        field_names.get_or_init(|| {
            primary.map_or_else(BTreeMap::new, |map| listed_names(map.pack, map.typed))
        })
    };
    let mut dropped = BTreeMap::new();
    let mut unexported = BTreeMap::<Exporter, BTreeSet<String>>::new();
    let mut unexported_locations = BTreeMap::new();
    let mut explained_exports = BTreeSet::new();
    let mut field_locations = BTreeMap::new();
    let mut written_at_every_read = BTreeMap::new();
    let mut source_locations = BTreeMap::new();
    let warning_at = |code, message, location: Option<(usize, usize)>| {
        let mut diagnostic = Diagnostic::warning(code, message);
        diagnostic.span =
            location.map(|(start, end)| Box::new(language::ast::span(query, start, end)));
        diagnostic
    };
    let map_lists = |r: &Requirement, name: &str, exact: bool| {
        let target = r.target.as_ref();
        (target.is_none() || target == primary_target.as_ref())
            && select(r).is_some_and(|sources| {
                sources.iter().any(|source| {
                    records.get(source.id.as_str()).is_some_and(|fields| {
                        match map_field(fields, name, name) {
                            MapField::Listed => true,
                            MapField::Covered(_) => !exact,
                            _ => false,
                        }
                    })
                })
            })
    };
    let known_stars = star_probes
        .into_iter()
        .filter(|(_, read)| map_lists(read, &read.field, true))
        .map(|(key, _)| key)
        .collect();
    let mut read_warnings = Vec::new();
    let mut warned = BTreeSet::new();
    let mut quoted_fields: BTreeMap<_, Vec<String>> = BTreeMap::new();
    let mut lookup_members = BTreeMap::new();
    for r in reads.iter().chain(&drop_advice) {
        let Some(advice) = &r.advice else { continue };
        let array_field = matches!(advice, ReadAdvice::ArrayField(_));
        if *advice != ReadAdvice::LookupMember
            && (context.confirmed_fields.contains(&r.field)
                || *advice == ReadAdvice::QuotedField
                    && !r.unavailable
                    && matches!(r.origin, Origin::External | Origin::Mixed)
                || !r.unavailable && map_lists(r, &r.field, array_field))
        {
            continue;
        }
        let mapped_quote = *advice == ReadAdvice::QuotedField
            && r.origin == Origin::Deployment
            && !r.uncertain_source
            && select(r).is_some_and(|sources| {
                sources
                    .iter()
                    .any(|source| primary.is_some_and(|pack| pack.has_fields(&source.id)))
            });
        if *advice == ReadAdvice::QuotedField
            && !mapped_quote
            && r.quoted_event_reads
                .as_ref()
                .is_some_and(|reads| reads.borrow().get(&r.field) == Some(&true))
        {
            continue;
        }
        if !warned.insert((advice, r.field.as_str())) {
            continue;
        }
        let quoted = language::ast::quote(&r.field);
        if *advice == ReadAdvice::QuotedField && !mapped_quote {
            quoted_fields.entry(r.stage_range).or_default().push(quoted);
            continue;
        }
        let (code, message) = match advice {
            ReadAdvice::Duration => {
                let meaning = if let Some(number) = r
                    .field
                    .strip_suffix('d')
                    .and_then(|digits| digits.parse::<u64>().ok())
                {
                    let days = match number {
                        1 => "one day".into(),
                        5 => "five days".into(),
                        _ => format!("{number} days"),
                    };
                    format!("the number {number}, not as {days}")
                } else {
                    "a field name".into()
                };
                (
                    "CQL_EXPRESSION_UNIT",
                    format!(
                        "The expression reads {quoted} as {meaning}. For a duration, write duration({quoted}) or use the number of milliseconds."
                    ),
                )
            }
            ReadAdvice::DataSize => (
                "CQL_EXPRESSION_UNIT",
                format!(
                    "The expression reads {quoted} as a field name. Use a number in the same units as the field you are comparing, such as a byte count."
                ),
            ),
            ReadAdvice::FieldLiteral(advice) => (
                "CQL_FIELD_LITERAL",
                format!("The expression reads {quoted} as a field name. {advice}"),
            ),
            ReadAdvice::Null(comparison) => (
                "CQL_NULL_TEXT",
                null_comparison_advice(&r.field, comparison.as_ref(), query, r.stage_range),
            ),
            ReadAdvice::QuotedField => ("CQL_UNMAPPED_FIELD", quoted_field_advice(&[quoted])),
            ReadAdvice::TimeField => (
                "CQL_FIELD_LITERAL",
                format!(
                    "This argument reads {quoted} as a field name. Assign the value to a field first and pass that field. For comparisons with @timestamp, use epoch milliseconds."
                ),
            ),
            ReadAdvice::ProtocolField => (
                "CQL_FIELD_LITERAL",
                format!(
                    "communityId() reads {quoted} as a field name. Assign the protocol with p := {quoted}, then pass proto=p."
                ),
            ),
            ReadAdvice::ArrayField(use_) => (
                "CQL_ARRAY_PROJECTION_LITERAL",
                array_field_message(&r.field, *use_),
            ),
            ReadAdvice::LookupMember => {
                lookup_members.entry(r.field.clone()).or_insert_with(|| {
                    warning_at(
                        "CQL_DROPPED_FIELD",
                        format!(
                            "{} is outside the columns or row limit of matchAsArray(). Check include and nrows, or keep the field from an earlier step.",
                            language::ast::named_field(&r.field)
                        ),
                        r.stage_range,
                    )
                });
                continue;
            }
        };
        read_warnings.push(warning_at(code, message, r.stage_range));
    }
    for (stage, names) in quoted_fields {
        let mut note = warning_at("CQL_QUOTED_FIELD", quoted_field_advice(&names), stage);
        note.severity = Severity::Info;
        read_warnings.push(note);
    }
    let reversed = bare_comparisons.iter().filter(|(_, bare)| {
        null_on_left(bare)
            || numeric_field(&bare.field)
            || query[bare.span.start..].starts_with('"')
    });
    if reversed.clone().next().is_some() {
        let compare_reads: HashMap<_, _> = comparisons
            .iter()
            .map(|&(node, index)| (node, &reads[index]))
            .collect();
        for (node, bare) in reversed {
            let Some(r) = compare_reads.get(&std::ptr::from_ref(*node)) else {
                continue;
            };
            if r.derived
                || r.conditional
                || r.removed
                || context.confirmed_fields.contains(&r.field)
                || map_lists(r, &r.field, false)
            {
                continue;
            }
            let quoted = query[bare.span.start..].starts_with('"');
            if null_on_left(bare) {
                let absent = bare.op == "=";
                let replacement = language::ast::presence_filter(&bare.word, absent);
                let intent = if absent { "absence" } else { "presence" };
                read_warnings.push(warning_at(
                    "CQL_NULL_TEXT",
                    format!("Bare null on the left is a field name in this filter. For field {intent}, write {replacement}."),
                    Some((bare.span.start, bare.span.end)),
                ));
            } else if numeric_field(&r.field) || quoted && r.unavailable {
                let replacement = format!(
                    "{} {} {}",
                    language::ast::field(&bare.word),
                    bare.op,
                    language::ast::quote(&r.field)
                );
                read_warnings.push(warning_at(
                    "CQL_REVERSED_FILTER",
                    format!("This filter reads the value on the left as a field name. To filter by that value, write {replacement}."),
                    Some((bare.span.start, bare.span.end)),
                ));
            }
        }
    }
    let mut spellings = BTreeMap::new();
    for r in reads
        .iter()
        .filter(|read| read.is_direct_deployment_input())
    {
        let key = (
            &r.target,
            &r.scope.repo,
            &r.scope.type_,
            &r.scope.event,
            r.field.to_ascii_lowercase(),
        );
        let (first, noted) = spellings.entry(key).or_insert((r.field.as_str(), false));
        if *first != r.field && !*noted {
            *noted = true;
            let a = language::ast::quote(first);
            let b = language::ast::quote(&r.field);
            let mut diagnostic = warning_at(
                "CQL_FIELD_CASE",
                format!(
                    "{a} and {b} refer to different fields. Use the same spelling if you meant one field."
                ),
                r.stage_range,
            );
            diagnostic.severity = Severity::Info;
            read_warnings.push(diagnostic);
        }
    }
    let mut unmapped_selections = BTreeMap::<_, BTreeSet<String>>::new();
    // The same in a search that still selects a mapped source.
    let mut partial_selections = BTreeSet::new();
    let judged = RefCell::new(HashMap::new());
    // Another tag can have values that the map does not list. Only a misspelling of one asks for
    // the sources that have the listed values.
    let selects_mapped = |search: &Option<SearchEnd>, by_tags: bool| {
        let Some(end) = search.as_ref().and_then(|end| end.get()) else {
            return false;
        };
        let mut judged = judged.borrow_mut();
        *judged.entry((Rc::as_ptr(end), by_tags)).or_insert_with(|| {
            let found = |source| match &end.selection {
                None => Match::Yes,
                Some(test) if by_tags => test.matches(source),
                Some(test) => test.matches_names(source, view.filter(|view| !recorded(view, true))),
            };
            pack_sources
                .iter()
                .any(|source| overlaps(source, &end.scope) && found(source) != Match::No)
                || unreviewed.iter().any(|(input, source)| {
                    pack.is_some_and(|p| std::ptr::eq(p, *input))
                        && source_overlaps_scope(source, &end.scope)
                        && found(source) == Match::Yes
                })
        })
    };
    // Whether a search finds events that the map lists.
    let listed = RefCell::new(HashMap::new());
    let finds_listed = |end: &Rc<SearchSources>| {
        *listed
            .borrow_mut()
            .entry(Rc::as_ptr(end))
            .or_insert_with(|| {
                pack_sources.iter().any(|source| {
                    let finds = |test: &Rc<SourceTest>| {
                        test.matches(source) != Match::No && test.emptied_tag(source).is_none()
                    };
                    overlaps(source, &end.scope) && end.selection.as_ref().is_none_or(finds)
                })
            })
    };
    let mut selected_sources = BTreeMap::new();
    let kind_reads: Vec<_> = reads
        .iter()
        .filter(|r| SOURCE_KINDS.contains(&r.field.as_str()))
        .map(|r| (r.scope.repo.clone(), r.field.clone()))
        .collect();
    let mut partial_overlaps = BTreeMap::<(Option<String>, Option<String>), PartialOverlap>::new();
    let mut selection_warnings = BTreeSet::new();
    let mut unconfirmed_tags = BTreeMap::<_, (BTreeSet<String>, BTreeSet<String>)>::new();
    let mut unlisted_by_tag = BTreeMap::<_, BTreeSet<String>>::new();
    let mut unmapped_fields = BTreeMap::<BTreeSet<String>, AdviceGroup<'_>>::new();
    let mut tag_form_groups = BTreeMap::<TagFormSources<'_>, BTreeSet<String>>::new();
    let mut parser_fields = BTreeMap::<(bool, Option<TagFormEvidence>), BTreeSet<String>>::new();
    let mut incomplete_fields =
        BTreeMap::<(BTreeSet<String>, IncompleteKind), AdviceGroup<'_>>::new();
    let mut measured_absent = BTreeMap::<AbsentKey, AdviceGroup<'_>>::new();
    let mut last_seen_fields = BTreeMap::<LastSeen<'_>, BTreeSet<String>>::new();
    let mut case_mismatches = BTreeSet::new();
    let mut values_not_compared = BTreeSet::new();
    let mut unlisted_values = BTreeMap::new();
    // Sources that the query leaves out by their repository: whether they have all that it reads.
    let mut left_out = BTreeMap::<&str, bool>::new();
    let mut alternative_fields = BTreeSet::new();
    let selector_notices: BTreeSet<_> = unreviewed
        .iter()
        .filter(|(_, source)| {
            reads.iter().any(|r| {
                r.origin == Origin::Deployment
                    && (r.target.is_none() || r.target == primary_target)
                    && (r.scope.repo.is_none() && r.scope.type_.is_none()
                        || source_overlaps_scope(source, &r.scope) && names_scope(source, &r.scope))
            })
        })
        .map(|(_, source)| format!("{:?}", source.id.chars().take(100).collect::<String>()))
        .collect();
    let mut clause_fields = BTreeMap::new();
    for r in &reads {
        if r.clause_only
            && !is_builtin_field(&r.field)
            && !context.confirmed_fields.contains(&r.field)
        {
            record_stage(&mut clause_fields, r.field.clone(), r.stage_range);
        }
    }
    for mut r in distinct_reads(reads) {
        if r.alternative_read && r.is_direct_deployment_input() && r.field != "@id" {
            alternative_fields.insert(r.field.clone());
        }
        if pack.is_some() {
            record_stage(&mut field_locations, r.field.clone(), r.stage_range);
            // After groupBy([url.host]), the query itself writes the field that a later step reads.
            if !r.derived {
                written_at_every_read
                    .entry(r.field.clone())
                    .and_modify(|name| {
                        if *name != r.written_name {
                            *name = None;
                        }
                    })
                    .or_insert(r.written_name.clone());
            }
            let selector = match r.field.as_str() {
                "#repo" => r.scope.repo.as_ref().map(|repo| (true, repo)),
                "#type" => r.scope.type_.as_ref().map(|type_| (false, type_)),
                _ => None,
            };
            if let Some((is_repo, value)) = selector
                && r.case_literals.contains(value)
            {
                record_stage(
                    &mut source_locations,
                    (is_repo, value.clone()),
                    r.stage_range,
                );
            }
        }
        let key = format!(
            "{}{}:{}:{}",
            r.target
                .as_ref()
                .filter(|t| Some(*t) != primary_target.as_ref())
                .map(|t| format!("view={t}:"))
                .unwrap_or_default(),
            r.scope.repo.as_deref().unwrap_or("*"),
            r.scope.type_.as_deref().unwrap_or("*"),
            r.field
        );
        if r.unavailable {
            record_basis(
                &mut g,
                key.clone(),
                "not exported by preceding query".into(),
            );
            if context.require_observed {
                g.missing
                    .push(format!("{key}: not exported by preceding query."));
            } else if r.removed {
                record_stage(&mut dropped, (r.field.clone(), r.one_field), r.stage_range);
            }
            if lenient && let Some(source) = r.unexported_by {
                if !matches!(source, Exporter::ForeignColumns(_))
                    && let Some((start, _)) = r.stage_range
                {
                    explained_exports.insert((
                        r.field.clone(),
                        language::ast::span(query, start, start).start,
                    ));
                }
                record_stage(&mut unexported_locations, source.clone(), r.stage_range);
                unexported.entry(source).or_default().insert(r.field);
            }
            continue;
        }
        if r.derived && !r.conditional {
            record_basis(&mut g, key, "query-produced".into());
            continue;
        }
        if let Some(target) = &r.target
            && pack
                .map(|p| &p.environment)
                .or(context.environment.as_ref())
                .or(evidence.map(|evidence| evidence.environment))
                .is_none_or(|e| &e.view != target)
        {
            record_basis(
                &mut g,
                key.clone(),
                "searchable target has no matching environment evidence".into(),
            );
            if context.require_observed {
                g.missing.push(format!(
                    "{key}: subquery target requires separate evidence."
                ));
            }
            continue;
        }
        let mut selected = select(&r).unwrap_or_else(|| {
            let selection = (r.scope.repo.clone(), r.scope.type_.clone());
            if selects_mapped(&r.search, false) {
                partial_selections.insert(selection);
                return Vec::new();
            }
            let fields = unmapped_selections.entry(selection).or_default();
            if r.in_selector.get().is_none()
                && r.is_direct_deployment_input()
                && !SOURCE_KINDS.contains(&r.field.as_str())
            {
                fields.insert(r.field.clone());
            }
            Vec::new()
        });
        let filtered = r.filtered_sources() && r.origin == Origin::Deployment && pack.is_some();
        let by_tag = filtered
            && r.scope.repo.is_none()
            && r.scope.type_.is_none()
            && !r.selection.as_ref().is_some_and(|t| t.names_sources());
        if matches!(r.selection.as_deref(), Some(SourceTest::All(arms)) if arms.is_empty())
            || !r.uncertain_source
                && (r.selection.is_some() || r.scope.repo.is_some() || r.scope.type_.is_some())
        {
            selected_sources.extend(
                selected
                    .iter()
                    .filter(|source| {
                        let type_ = source.selectors.as_ref().and_then(|s| selector(s, false));
                        names_scope(source, &r.scope)
                            && r.types
                                .as_ref()
                                .zip(type_)
                                .is_none_or(|(types, type_)| types.contain(type_))
                    })
                    .map(|source| (source.id.as_str(), *source)),
            );
        }
        let repository_scope = filtered
            && r.scope.repo.is_some()
            && r.relaxed_type
            && r.scope.type_.is_none()
            && r.selection.as_ref().is_some_and(|t| t.anchored_types())
            && selected
                .iter()
                .any(|s| s.selectors.as_ref().is_some_and(|s| s.type_.is_none()));
        let filtered = filtered && !repository_scope;
        if !lenient && !filtered {
            selected.retain(|source| {
                let (repo, kind) = source
                    .selectors
                    .as_ref()
                    .map_or((None, None), |s| (selector(s, true), selector(s, false)));
                r.admits_strict_source(repo, kind)
            });
        }
        if pack.is_some()
            && r.origin == Origin::Deployment
            && !r.uncertain_source
            && (r.scope.repo.is_some() || r.scope.type_.is_some())
            && !selected.is_empty()
            && !selected
                .iter()
                .any(|source| source_matches_scope_dimensions(source, &r.scope))
        {
            let entry = partial_overlaps
                .entry((r.scope.repo.clone(), r.scope.type_.clone()))
                .or_default();
            for source in &selected {
                if let Some(sel) = source.selectors.as_ref().filter(|s| has_repo_or_type(s)) {
                    if r.scope.repo.is_some() && sel.repo == r.scope.repo {
                        entry.matched_repo = true;
                    }
                    if r.scope
                        .type_
                        .as_ref()
                        .is_some_and(|kind| mapped_type(source, kind) == Some(true))
                    {
                        entry.matched_type = true;
                    }
                    entry
                        .candidates
                        .insert(quoted_selector(selector(sel, true), selector(sel, false)));
                }
            }
        }
        let uncertain_source =
            r.uncertain_source || r.in_selector.get() == Some(SourceMembership::Parameterized);
        if matches!(r.origin, Origin::External | Origin::Mixed) || uncertain_source {
            if !lenient
                && r.origin == Origin::Deployment
                && !r.unverified_output
                && own_query.is_some()
                && evidence.is_some()
                && let Ok(Some(basis)) = query_observation_basis(
                    &r,
                    &evidence_packs,
                    evidence,
                    context,
                    own_query.as_deref(),
                    &mut None,
                )
            {
                query_observed |= !is_builtin_field(&r.field);
                clause_fields.remove(&r.field);
                record_basis(&mut g, key, basis);
                continue;
            }
            let basis = if uncertain_source {
                "source or field selection unresolved; unverified"
            } else if r.origin == Origin::Mixed {
                "mixed-source; unverified"
            } else {
                "external-source; unverified"
            };
            record_basis(&mut g, key.clone(), basis.into());
            if context.require_observed {
                g.missing
                    .push(format!("{key}: source fields require separate evidence."));
            }
            continue;
        }
        if r.conditional && !context.require_observed {
            record_basis(
                &mut g,
                key,
                "query-produced; conditional; incoming field unverified".into(),
            );
            continue;
        }
        let source_tag = r.field.starts_with('#')
            && r.selection
                .as_ref()
                .is_some_and(|test| test.tests_tag(&r.field, false));
        // Sources in which the map saw none of the events that pass. A newer saved search found one,
        // or the filters leave out every value that the map lists for a tag.
        let mut unseen = HashSet::new();
        // That tag, if they do so in every source.
        let mut emptied = None;
        // Whether this is a test of a tag in such an alternative, and the search finds other events.
        let mut fits = false;
        if filtered && !lenient {
            let shared = |tags: &[Option<String>]| {
                let first = tags.first()?;
                first
                    .clone()
                    .filter(|_| tags.iter().all(|tag| tag == first))
            };
            // If the search finds no event that the map lists, no alternative helps.
            let end = r.search.as_ref().filter(|_| source_tag && r.tested);
            let end = end.and_then(|end| end.get());
            let found = end.is_some_and(finds_listed);
            let test = end
                .filter(|_| !found)
                .map_or(&r.selection, |end| &end.selection);
            let tags = left_out_tags(&r, &selected, test);
            fits = found && tags.iter().all(Option::is_some);
            if tags.iter().any(Option::is_some) && !fits && !r.is_unreachable() {
                emptied = shared(&tags);
                if emptied.is_none() {
                    let mut tags = tags.iter();
                    selected.retain(|source| {
                        let left_out = tags.next().is_some_and(|tag| tag.is_some());
                        if left_out {
                            unseen.insert(source.id.as_str());
                        }
                        !left_out
                    });
                }
            }
        }
        if filtered {
            let unknown = || {
                labels(
                    selected
                        .iter()
                        .copied()
                        .filter(|s| r.source_match(s) == Match::Unknown),
                )
            };
            if source_tag
                && own_query.is_some()
                && !mapped.is_empty()
                && (!is_builtin_field(&r.field) || selected.is_empty())
                && !unmapped_selections.contains_key(&(r.scope.repo.clone(), r.scope.type_.clone()))
            {
                let mut relevant = mapped
                    .iter()
                    .copied()
                    .filter(|s| overlaps(s, &r.scope))
                    .collect::<Vec<_>>();
                let conflict = r
                    .selection
                    .as_deref()
                    .filter(|_| selected.is_empty())
                    .and_then(|test| test.conflict(&mut relevant));
                if !relevant.is_empty()
                    && conflict.is_none_or(|test| test.tests_tag(&r.field, false))
                {
                    let (mut values, mut complete) = (BTreeSet::new(), true);
                    for source in &relevant {
                        let (known, closed) = known_tags(source, &r.field);
                        values.extend(known.map(String::as_str));
                        complete &= closed;
                    }
                    let positive = r
                        .selection
                        .as_ref()
                        .is_some_and(|test| test.tests_tag(&r.field, true));
                    let near = positive
                        .then(|| {
                            r.case_literals.iter().find_map(|literal| {
                                if literal.contains('*') || values.contains(literal.as_str()) {
                                    return None;
                                }
                                values
                                    .iter()
                                    .find(|value| {
                                        near_name(value, literal)
                                            || name_distance(value, literal, false) == Some(1)
                                    })
                                    .map(|value| (literal, *value))
                            })
                        })
                        .flatten();
                    let known =
                        || first_items(values.iter().map(|v| display_name(v).into_owned()), 5);
                    if let Some((literal, suggestion)) = near {
                        let is_name = matches!(r.field.as_str(), "#repo" | "#type");
                        let blocking = complete
                            && selected.is_empty()
                            && r.field != "#event_simpleName"
                            && !selects_mapped(&r.search, !is_name);
                        selection_warnings.insert((
                            blocking,
                            format!(
                                "The map does not list {}={}. Check the spelling against {}.",
                                r.field,
                                display_name(literal),
                                display_name(suggestion)
                            ),
                        ));
                    } else if selected.is_empty()
                        && (!values.is_empty() || complete && positive)
                        && (!is_builtin_field(&r.field)
                            || !positive
                            || r.case_literals.is_empty()
                            || r.case_literals.iter().any(|v| v.contains('*')))
                    {
                        let asked = match r.case_literals.as_slice() {
                            [literal] if positive && !values.contains(literal.as_str()) => {
                                format!("{}={}", r.field, display_name(literal))
                            }
                            _ => conflict
                                .unwrap_or_else(|| r.selection.as_deref().unwrap())
                                .describe(),
                        };
                        let listed = if values.is_empty() {
                            format!("The map lists no values for {}.", r.field)
                        } else {
                            format!("The map lists {} for {}.", known(), r.field)
                        };
                        selection_warnings
                            .insert((false, format!("No mapped source matches {asked}. {listed}")));
                    } else if !complete
                        && !is_builtin_field(&r.field)
                        && positive
                        && !r.case_literals.is_empty()
                        && r.case_literals
                            .iter()
                            .all(|v| !v.contains('*') && !values.contains(v.as_str()))
                    {
                        let missing = unknown();
                        if !missing.is_empty() {
                            let (tags, sources) =
                                unconfirmed_tags.entry(r.stage_range).or_default();
                            tags.insert(r.field.clone());
                            sources.extend(missing);
                        }
                    }
                }
            }
            if !lenient {
                let missing = if emptied.is_some() {
                    labels(selected.iter().copied())
                } else if fits {
                    Default::default()
                } else {
                    unknown()
                };
                // The query names the repository and type of the only selected source, as far as
                // it has them, and no filter leaves open whether its named event passes.
                let exact = matches!(selected.as_slice(), [source] if {
                    let own = |tag: &str| tag_identity(source, tag).is_some();
                    emptied.is_none()
                        && source_matches_scope_dimensions(source, &r.scope)
                        && (r.scope.repo.is_some() || !own("#repo"))
                        && (r.scope.type_.is_some() || !own("#type"))
                        && r.selection.as_ref().is_none_or(|test| {
                            let decides = |tag: &str| matches!(tag, "#repo" | "#type") || own(tag);
                            test.matches_where(source, None, &decides) == Match::Yes
                        })
                });
                if selected.is_empty() || !exact && !missing.is_empty() {
                    let own = evidence.map(|evidence| GroundingEvidence {
                        query_observations: &own_rows,
                        captured_observations: &[],
                        ..evidence
                    });
                    let basis = if own_rows.is_empty() {
                        None
                    } else if is_builtin_field(&r.field) {
                        Some("language-built-in".into())
                    } else {
                        let own_query = own_query.as_deref();
                        query_observation_basis(
                            &r,
                            &evidence_packs,
                            own,
                            context,
                            own_query,
                            &mut None,
                        )
                        .ok()
                        .flatten()
                    };
                    if let Some(basis) = basis {
                        query_observed |= !is_builtin_field(&r.field);
                        clause_fields.remove(&r.field);
                        record_basis(&mut g, key, basis);
                        continue;
                    }
                    if !own_rows.is_empty() && source_tag {
                        // The rows passed the filter on this tag. The map only has to know the tag.
                        r.selection = None;
                    } else {
                        let reason = if selected.is_empty() {
                            "No mapped source matches these filters.".into()
                        } else if let Some(tag) = emptied {
                            format!(
                                "These filters leave out every value that the map lists for {tag} in {}.",
                                few(&missing)
                            )
                        } else {
                            format!(
                                "The map cannot confirm the tag filters for {}. Run field discovery for these sources or use exact source selectors.",
                                few(&missing)
                            )
                        };
                        record_basis(&mut g, key.clone(), reason);
                        g.missing.push(key);
                        continue;
                    }
                }
                if r.field != "#event_simpleName" {
                    unseen.extend(selected.iter().filter_map(|source| {
                        let before = without_found_events.get(&source.id)?;
                        let test = r.selection.as_ref()?;
                        let unseen = test.matches(before) == Match::No
                            || test.emptied_tag(before).is_some() && !r.is_unreachable();
                        unseen.then_some(source.id.as_str())
                    }));
                }
            }
        }
        // Every event passes an exclusion if the map found none that has the tag.
        let untagged = |source: &&environment::LegacySource| {
            let (mut values, complete) = known_tags(source, &r.field);
            complete && values.next().is_none() && r.source_match(source) == Match::Yes
        };
        if filtered
            && !lenient
            && source_tag
            && r.tested
            && !selected.is_empty()
            && selected.iter().all(untagged)
        {
            let basis = "no event has it in the measured window, so all events pass".into();
            record_basis(&mut g, key, basis);
            continue;
        }
        let compare = pack.is_some() && r.origin == Origin::Deployment;
        let builtin = is_builtin_field(&r.field);
        let repository_filter = compare
            && !parameterized
            && !r.alternative_read
            && (r.scope.repo.is_some()
                || r.selection
                    .as_ref()
                    .is_some_and(|test| test.tests_tag("#repo", true)))
            && !shared_types.is_empty();
        let candidates = if compare && (!builtin || repository_filter) {
            let field_selected: Vec<_> = selected
                .iter()
                .copied()
                .filter(|source| {
                    r.scope
                        .type_
                        .as_ref()
                        .is_none_or(|kind| mapped_type(source, kind) != Some(false))
                })
                .collect();
            field_sources(&field_selected, &r.scope, |s| {
                primary.is_some_and(|p| p.has_fields(s))
            })
        } else {
            Vec::new()
        };
        let read = map_path(&r.field, r.field.starts_with('#'));
        let of_event = |s: &&&environment::LegacySource| {
            s.selectors
                .as_ref()
                .is_none_or(|selectors| !event_family_mismatch(selectors, &r))
        };
        let field_state = |source: &environment::LegacySource| {
            let fields = records
                .get(source.id.as_str())
                .map_or(&[][..], Vec::as_slice);
            map_field(fields, &read, &r.field)
        };
        let has_field = |source: &environment::LegacySource| {
            matches!(field_state(source), MapField::Listed | MapField::Covered(_))
        };
        let wanted = r.sought.as_deref().unwrap_or_default();
        let sent = |value: &str| wanted.iter().any(|wanted| wanted.matches(value));
        if repository_filter {
            let mut candidate_types = HashMap::new();
            for source in &candidates {
                if let Some(repo) = source_selector(source, true)
                    && let Some(kind) = source_selector(source, false)
                        .filter(|kind| shared_types.contains_key(kind))
                {
                    let (first, several) = candidate_types.entry(kind).or_insert((repo, false));
                    *several |= *first != repo;
                }
            }
            let selected_ids = std::cell::LazyCell::new(|| {
                selected
                    .iter()
                    .map(|source| source.id.as_str())
                    .collect::<HashSet<_>>()
            });
            for (kind, (repo, several)) in candidate_types {
                for other in &shared_types[kind] {
                    let other_repo = source_selector(other, true);
                    if other_repo.is_none()
                        || (!several && other_repo == Some(repo))
                        || selected_ids.contains(other.id.as_str())
                    {
                        continue;
                    }
                    let whole = left_out.entry(other.id.as_str()).or_insert(true);
                    if *whole {
                        let (mut values, complete) = tag_values(other, &r.field);
                        *whole = r.selection.as_ref().is_none_or(|test| {
                            test.matches_omitting_repo(other, Some(repo)) != Match::No
                        }) && (builtin
                            || r.field == "@id"
                            || has_field(other)
                                && (wanted.is_empty()
                                    || !wanted.iter().all(SoughtValue::comparable)
                                    || !complete
                                    || values.any(|value| sent(value))));
                    }
                }
            }
        }
        if builtin {
            record_basis(&mut g, key, "language-built-in".into());
            continue;
        }
        let mut unlisted = false;
        if let Some(p) = pack
            && seeks_text(&r)
            && fields_with_values.contains(r.field.as_str())
        {
            let (mut listed, mut closed) = (Vec::new(), true);
            for source in candidates.iter().filter(of_event) {
                let (values, complete) = tag_values(source, &r.field);
                listed.extend(values.map(String::as_str));
                closed &= complete
                    || match field_state(source) {
                        MapField::NotObserved(zero) => !listings
                            .as_ref()
                            .and_then(|l| l.short(source))
                            .is_some_and(|(window, partial)| {
                                !partial && zero.observation_window.as_deref() == Some(window)
                            }),
                        MapField::Unlisted => {
                            let index = index_for(p);
                            source_listing(p, index, source, bound_inventory)
                                == SourceListing::Complete
                                && sampled(source).is_none()
                                && crate::discovery::source_listing_coverage(
                                    p,
                                    &source.provenance_ids,
                                ) != crate::discovery::ListingCoverage::Unknown
                        }
                        MapField::Listed | MapField::Covered(_) => false,
                    };
            }
            if closed && !listed.is_empty() && !listed.iter().any(|value| sent(value)) {
                let candidate_ids: HashSet<_> =
                    candidates.iter().map(|source| source.id.as_str()).collect();
                let elsewhere = labels(mapped.iter().copied().filter(|source| {
                    !candidate_ids.contains(source.id.as_str())
                        && tag_values(source, &r.field).0.any(|value| sent(value))
                }));
                // A number is a known code more often than a guess, unless another source sends it.
                unlisted = !elsewhere.is_empty()
                    || wanted
                        .iter()
                        .all(|wanted| wanted.text.contains(char::is_alphabetic));
                if unlisted {
                    record_stage(
                        &mut unlisted_values,
                        unlisted_value(&r.field, wanted, listed, &elsewhere),
                        r.stage_range,
                    );
                }
            }
        }
        if check_case && !unlisted && case_comparison(&r) {
            let sources = candidates.iter().filter(of_event);
            let values = sources
                .clone()
                .flat_map(|s| {
                    let sampled = samples
                        .get(s.id.as_str())
                        .and_then(|fields| fields.get(read.as_str()));
                    sampled
                        .into_iter()
                        .flatten()
                        .chain(tag_values(s, &r.field).0)
                })
                .collect::<Vec<_>>();
            if values.is_empty() && sources.clone().any(|source| has_field(source)) {
                values_not_compared.insert(r.field.clone());
            } else if lenient
                && r.case_literals.iter().any(|literal| {
                    !literal.contains('*')
                        && values
                            .iter()
                            .any(|value| value.eq_ignore_ascii_case(literal))
                        && !values.contains(&literal)
                })
            {
                case_mismatches.insert(r.field.clone());
            }
        }

        let unmeasured = || {
            let mut text = String::from("query-supplied; not measured in selected pack");
            if !lenient
                && filtered
                && !r.relaxed_type
                && let [source] = candidates.as_slice()
            {
                text.push_str(&format!(" for {}", few(&labels([*source]))));
            }
            if context.require_observed
                && !r.array
                && evidence.is_some_and(|evidence| {
                    let source = crate::discovery::source_id(&r.scope);
                    evidence
                        .query_observations
                        .iter()
                        .chain(evidence.captured_observations)
                        .filter(|saved| {
                            saved.source_id == source
                                && !r.event_family_allows(saved.event_family.as_deref(), true)
                        })
                        .any(|saved| saved.fields.iter().any(|f| f.field == r.field))
                })
            {
                text.push_str("; a saved result has this field, but not for an event this query is sure to include. Name the events with = or in(), then save a result with this field from a query for one of them: #event_simpleName=NAME");
            }
            text
        };
        let mut winning_namespace = None;
        let mut observation_error = None;
        if evidence.is_some() || !lenient && r.array {
            match query_observation_basis(
                &r,
                &evidence_packs,
                evidence,
                context,
                own_query.as_deref(),
                &mut winning_namespace,
            ) {
                Ok(Some(basis)) => {
                    query_observed = true;
                    clause_fields.remove(&r.field);
                    record_basis(&mut g, key, basis);
                    continue;
                }
                Err(basis) => {
                    if pack.is_none() {
                        record_basis(&mut g, key.clone(), basis);
                        if context.require_observed {
                            g.missing.push(key);
                        }
                        continue;
                    }
                    observation_error = Some(basis);
                }
                Ok(None) => {}
            }
        }
        let Some(p) = pack else {
            record_basis(
                &mut g,
                key.clone(),
                if context.confirmed_fields.contains(&r.field) {
                    "caller-confirmed"
                } else {
                    "query-supplied; deployment unverified"
                }
                .into(),
            );
            if context.require_observed && evidence.is_some() {
                g.missing.push(key);
            }
            continue;
        };
        let skipped = if compare {
            let coverage = candidates
                .iter()
                .map(|s| {
                    let fields = records.get(s.id.as_str()).map_or(&[][..], Vec::as_slice);
                    let status = primary
                        .is_some_and(|p| p.has_fields(&s.id))
                        .then(|| map_field(fields, &read, &r.field));
                    let other_form =
                        if matches!(status, Some(MapField::Unlisted | MapField::NotObserved(_)))
                            && r.is_direct_deployment_input()
                            && s.selectors
                                .as_ref()
                                .is_none_or(|sel| !event_family_mismatch(sel, &r))
                        {
                            other_form_evidence(p, s, fields, &read, &r.field)
                        } else {
                            None
                        };
                    (*s, status, other_form)
                })
                .collect::<Vec<_>>();

            // A declaration can explain an otherwise unlisted input only at the
            // exact bound source. Explicit absence, an observed other form and
            // strict checks take priority.
            if lenient
                && let [(source, Some(MapField::Unlisted) | None, other_form)] = coverage.as_slice()
                && *other_form != Some(TagFormEvidence::Observed)
                && r.is_direct_deployment_input()
                && r.in_selector.get().is_none()
                && !r.uncertain_source
                && !r.field.starts_with('@')
                && let Some(inventory) = bound_inventory
                && let Some(sel) = source.selectors.as_ref()
                && (r.scope.repo.is_some() || r.scope.type_.is_some())
                && r.scope.repo == sel.repo
                && r.scope.type_ == sel.type_
                && !event_family_mismatch(sel, &r)
                && let Some(reviewed) = inventory.parser_output_advice(
                    &crate::discovery::source_id(&Scope {
                        repo: sel.repo.clone(),
                        type_: sel.type_.clone(),
                        event: None,
                    }),
                    &r.field,
                )
            {
                parser_fields
                    .entry((reviewed, *other_form))
                    .or_default()
                    .insert(r.field.clone());
                let basis = if reviewed {
                    "declared by reviewed parser"
                } else {
                    "declared by unreviewed parser"
                };
                if r.clause_only {
                    clause_fields.remove(&r.field);
                }
                record_basis(&mut g, key, format!("{basis}; population unverified"));
                continue;
            }

            let has_other_form = coverage
                .iter()
                .any(|(_, _, other_form)| other_form.is_some());
            if coverage
                .iter()
                .any(|(_, status, _)| matches!(status, Some(MapField::Listed)))
            {
                // The events have the field themselves.
                clause_fields.remove(&r.field);
                let index = || index_for(p);
                let seen = coverage
                    .iter()
                    .filter(|(_, status, _)| matches!(status, Some(MapField::Listed)))
                    .map(|(source, _, _)| {
                        let fields = records
                            .get(source.id.as_str())
                            .map_or(&[][..], Vec::as_slice);
                        // A sample in time does not show that a field is gone.
                        last_seen(index, source, fields, &read, &r.field)
                            .filter(|_| sampled(source).is_none())
                    })
                    .collect::<Option<Vec<_>>>();
                if let Some(newest) = seen.and_then(|seen| seen.into_iter().max()) {
                    last_seen_fields
                        .entry(newest)
                        .or_default()
                        .insert(r.field.clone());
                }
                None
            } else if r.in_selector.get().is_some() && r.selection.is_none() {
                Some("in() source selector".into())
            } else if r.field.starts_with('@') {
                Some("metadata field".into())
            } else if let Some(problem) = environment::field_name_problem(&r.field) {
                Some(format!("a map cannot hold this field name ({problem})"))
            } else if candidates.iter().any(|s| records_kind_field(s, &r.field)) {
                if r.clause_only {
                    clause_fields.remove(&r.field);
                }
                Some("recorded kind field".into())
            } else if lenient && source_tag {
                Some("source tag filter".into())
            } else if let Some(reason) = coverage.iter().find_map(|(_, status, _)| match status {
                Some(MapField::Covered(reason)) => Some(*reason),
                _ => None,
            }) {
                if r.clause_only {
                    clause_fields.remove(&r.field);
                }
                Some(reason.into())
            } else if lenient
                && (by_tag
                    || candidates.is_empty()
                        && r.selection.is_some()
                        && !awaiting_review(&r.scope)
                        && evidence
                            .and_then(|e| {
                                counted_source_advice(
                                    e,
                                    r.scope.repo.as_deref(),
                                    r.scope.type_.as_deref(),
                                )
                            })
                            .is_none())
                && !has_other_form
                && r.is_direct_deployment_input()
                && primary.is_some_and(|p| !p.sources_with_fields.is_empty())
            {
                let elsewhere = labels(pack_sources.iter().filter(|s| {
                    records.get(s.id.as_str()).is_some_and(|fields| {
                        matches!(
                            map_field(fields, &read, &r.field),
                            MapField::Listed | MapField::Covered(_)
                        )
                    })
                }));
                let known = listed_fields();
                let mut hint = None;
                let mut near_all = !candidates.is_empty();
                let near = candidates.iter().any(|s| {
                    let Some(&(path, _)) = known.get(s.id.as_str()).and_then(|paths| {
                        paths.iter().find(|&&(path, tag)| {
                            tag == r.field.starts_with('#') && near_name(path, &read)
                        })
                    }) else {
                        near_all = false;
                        return false;
                    };
                    hint = Some(path);
                    r.source_match(s) == Match::Yes
                });
                let open = by_tag && r.selection.as_ref().is_some_and(|t| t.open_scope());
                if near || elsewhere.is_empty() && (!open || near_all) {
                    let checked = if candidates.is_empty() {
                        &mapped
                    } else {
                        &candidates
                    };
                    let group = unmapped_fields
                        .entry(labels(checked.iter().copied()))
                        .or_default();
                    group.sources.extend(checked.iter().copied());
                    group.fields.insert(r.field.clone());
                } else if !candidates.is_empty() || open {
                    if let Some(path) = hint {
                        selection_warnings.insert((false, format!(
                            "The map lists {path} near {} on a source whose tags it cannot confirm.",
                            r.field
                        )));
                    }
                    unlisted_by_tag
                        .entry((labels(candidates.iter().copied()), elsewhere))
                        .or_default()
                        .insert(r.field.clone());
                }
                None
            } else if candidates.is_empty() {
                Some("no mapped source matched selection".into())
            } else if !has_other_form && !lenient {
                None
            } else if !has_other_form && coverage.iter().any(|(_, status, _)| status.is_none()) {
                let sources =
                    few(&labels(coverage.iter().filter_map(|(s, status, _)| {
                        status.is_none().then_some(*s)
                    })));
                Some(format!("selected source has no field records ({sources})"))
            } else {
                let mut unlisted_complete = Vec::new();
                let mut unlisted_incomplete = Vec::new();
                let mut tag_forms = TagFormSources::default();
                let mut absent =
                    BTreeMap::<(Option<String>, NegativeRefresh, Option<String>), Vec<_>>::new();
                for (source, status, other_form) in coverage {
                    if let Some(basis) = other_form {
                        tag_forms
                            .listed
                            .entry(basis)
                            .or_default()
                            .insert(source.id.as_str());
                        // A form that only an older run observed leaves an incomplete listing open.
                        if basis != TagFormEvidence::Historical {
                            continue;
                        }
                    }
                    let negative = match status {
                        Some(MapField::Unlisted) => None,
                        Some(MapField::NotObserved(negative)) => Some(negative),
                        None => {
                            tag_forms.open.insert(source.id.as_str(), false);
                            continue;
                        }
                        _ => continue,
                    };
                    // A zero over the window of a sample says no more than its list without the name.
                    // Beside a list that stopped at its limit, a run counts only tags without being
                    // asked to.
                    let short = || listings.as_ref()?.short(source);
                    let unproven = negative.is_none_or(|zero| {
                        short().is_some_and(|(window, partial)| {
                            zero.observation_window.as_deref() == Some(window)
                                && (!partial || r.field.starts_with('#'))
                        })
                    });
                    let open = if unproven {
                        let (listing, known) =
                            listing_cache.entry(source.id.as_str()).or_insert_with(|| {
                                let index = index_for(p);
                                match source_listing(p, index, source, bound_inventory) {
                                    SourceListing::Complete | SourceListing::Unknown
                                        if sampled(source).is_some() =>
                                    {
                                        let names = listed_fields();
                                        let known = names.get(source.id.as_str());
                                        let known = known.into_iter().flatten();
                                        let known = known.map(|&(path, tag)| map_path(path, tag));
                                        (SourceListing::Sampled, known.collect())
                                    }
                                    listing => (listing, Vec::new()),
                                }
                            });
                        // A name one letter from a listed one is more likely misspelled than
                        // missing from a sample.
                        let misspelled = known.iter().any(|name| near_name(name, &read));
                        (!matches!(listing, SourceListing::Complete | SourceListing::Unknown)
                            && !misspelled)
                            .then_some(*listing)
                    } else {
                        None
                    };
                    match (open, negative) {
                        (Some(listing), _) => unlisted_incomplete.push((source, listing)),
                        (None, None) => unlisted_complete.push(source),
                        (None, Some(negative)) if !has_other_form => {
                            let skipped_newer = skipped_in_newer_run(p, source, negative);
                            let refresh_kind = negative_refresh_kind(p, source, negative);
                            absent
                                .entry((
                                    negative.observation_window.clone(),
                                    refresh_kind,
                                    skipped_newer,
                                ))
                                .or_default()
                                .push(source);
                        }
                        _ => {}
                    }
                }
                let has_absent = !absent.is_empty();
                for ((window, refresh_kind, skipped_newer), sources) in absent {
                    let entry = measured_absent
                        .entry(AbsentKey {
                            sources: labels(sources.iter().copied()),
                            window,
                            refresh_kind,
                            skipped_newer,
                        })
                        .or_default();
                    entry.sources.extend(sources);
                    entry.fields.insert(r.field.clone());
                }
                if has_other_form {
                    tag_forms.open.extend(unlisted_incomplete.into_iter().map(
                        |(source, listing)| {
                            (source.id.as_str(), listing != SourceListing::LegacyPending)
                        },
                    ));
                    tag_form_groups
                        .entry(tag_forms)
                        .or_default()
                        .insert(r.field.clone());
                    None
                } else if !unlisted_incomplete.is_empty() {
                    let only = |wanted| {
                        unlisted_incomplete
                            .iter()
                            .all(|(_, listing)| *listing == wanted)
                    };
                    let kind = if only(SourceListing::Partial) {
                        IncompleteKind::Partial
                    } else if only(SourceListing::LegacyPending) {
                        IncompleteKind::LegacyPending
                    } else if only(SourceListing::Sampled) {
                        IncompleteKind::Sampled
                    } else {
                        IncompleteKind::Mixed
                    };
                    let sources: Vec<_> = unlisted_incomplete
                        .into_iter()
                        .map(|(source, _)| source)
                        .collect();
                    let source_labels = labels(sources.iter().copied());
                    let shown = few(&source_labels);
                    let entry = incomplete_fields.entry((source_labels, kind)).or_default();
                    entry.sources.extend(sources);
                    entry.fields.insert(r.field.clone());
                    if has_absent {
                        None
                    } else {
                        Some(match kind {
                            IncompleteKind::Partial => {
                                format!("partial field listing ({shown})")
                            }
                            IncompleteKind::LegacyPending => {
                                format!("pending discovery on legacy source ({shown})")
                            }
                            IncompleteKind::Sampled => {
                                format!("field list from a sample in time ({shown})")
                            }
                            IncompleteKind::Mixed => {
                                format!("incomplete field coverage ({shown})")
                            }
                        })
                    }
                } else {
                    if !unlisted_complete.is_empty() {
                        let group = unmapped_fields
                            .entry(labels(unlisted_complete.iter().copied()))
                            .or_default();
                        group.sources.extend(unlisted_complete);
                        group.fields.insert(r.field.clone());
                    }
                    None
                }
            }
        } else {
            None
        };
        let record = |mut basis: String| {
            if lenient && let Some(reason) = skipped {
                basis.push_str("; CQL_UNMAPPED_FIELD skipped: ");
                basis.push_str(&reason);
            }
            record_basis(&mut g, key.clone(), basis);
        };
        if let Some(basis) = observation_error {
            record(basis);
            if context.require_observed {
                g.missing.push(key);
            }
            continue;
        }
        let mut matches = decoded_of(p)
            .fields
            .iter()
            .filter(|f| {
                field_matches_requirement(f, &r, !lenient)
                    && (!lenient || !r.array || supplies_array_shape(f, &r, false))
            })
            .filter_map(|f| {
                sources_by_id
                    .get(f.source_id.as_str())
                    .copied()
                    .filter(|source| {
                        source_matches_requirement(source, &r, !lenient)
                            && !unseen.contains(source.id.as_str())
                    })
                    .map(|source| {
                        (
                            f,
                            source
                                .selectors
                                .as_ref()
                                .expect("matching source has selectors"),
                            source,
                        )
                    })
            })
            .collect::<Vec<_>>();
        let several = !lenient && candidates.len() > 1;
        if several && (filtered || selects_pairs(&r, &candidates)) {
            let mut absent = Vec::new();
            let mut partial = None;
            let mut unlisted = 0;
            for source in &candidates {
                let mut matching = matches
                    .iter()
                    .filter(|(_, sel, s)| s.id == source.id && !event_family_mismatch(sel, &r))
                    .map(|(field, _, _)| *field);
                let field = if r.array {
                    match preferred_array_field(
                        p,
                        &r,
                        source,
                        matching,
                        context.accept_partial_coverage,
                    ) {
                        Some((field, true)) => Some(field),
                        Some((_, false)) => {
                            absent.push(*source);
                            continue;
                        }
                        None => None,
                    }
                } else {
                    matching.next().filter(|_| matching.next().is_none())
                };
                let status = field.map(|field| {
                    pack_field_presence(p, field, source, context.accept_partial_coverage)
                });
                let (mut values, complete) = known_tags(source, &r.field);
                match status {
                    Some((Presence::Observed, _)) => {}
                    Some((Presence::Partial, basis)) => partial = Some(basis),
                    // The map has the complete list of its values, and that is empty.
                    _ if complete && values.next().is_none() => unlisted += 1,
                    None if records.get(source.id.as_str()).is_none_or(|fields| {
                        matches!(map_field(fields, &read, &r.field), MapField::Unlisted)
                    }) && sampled(source).is_none()
                        && source_listing(p, index_for(p), source, bound_inventory)
                            == SourceListing::Complete =>
                    {
                        unlisted += 1;
                    }
                    _ => absent.push(*source),
                }
            }
            if !absent.is_empty() {
                record(format!(
                    "No eligible observation of {} for {}. Measure it on each of these sources.",
                    r.field,
                    few(&labels(absent))
                ));
                g.missing.push(key);
                continue;
            }
            if unlisted == candidates.len() {
                record(format!(
                    "No selected source listed {} in its measured window. Check the field and source filters.",
                    r.field
                ));
                g.missing.push(key);
                continue;
            }
            record(partial.unwrap_or_else(|| {
                if unlisted == 0 {
                    "observed in bounded samples of all selected sources".into()
                } else {
                    "observed in bounded samples of the selected sources that list it".into()
                }
            }));
            continue;
        }
        let sole_match = match matches.as_slice() {
            [candidate] => Some(*candidate),
            _ => None,
        };
        let mut ambiguity = None;
        if !lenient {
            matches.retain(|(_, selectors, _)| {
                !event_family_mismatch(selectors, &r)
                    && winning_namespace.is_none_or(|winner| winner == field_namespace(selectors))
            });
            if matches.len() > 1 {
                let namespaces = matches
                    .iter()
                    .map(|(_, selectors, _)| field_namespace(selectors))
                    .collect();
                match resolve_field_namespace(&namespaces, &r.scope) {
                    Ok(Some(winner)) => {
                        matches.retain(|(_, selectors, _)| winner == field_namespace(selectors))
                    }
                    Err(basis) => ambiguity = Some(basis),
                    Ok(None) => {}
                }
            }
        }
        if !lenient && r.array && matches.len() > 1 {
            let source = matches[0].2;
            if matches.iter().all(|(f, _, _)| f.source_id == source.id)
                && let Some((best, _)) = preferred_array_field(
                    p,
                    &r,
                    source,
                    matches.iter().map(|candidate| candidate.0),
                    context.accept_partial_coverage,
                )
            {
                matches.retain(|(f, _, _)| f.id == best.id);
            }
        }
        if r.is_direct_deployment_input()
            && matches.iter().any(|(field, _, _)| {
                field
                    .coverage
                    .as_ref()
                    .and_then(|coverage| coverage.observed)
                    != Some(false)
            })
        {
            listed_reads
                .entry(r.stage_range)
                .or_default()
                .insert(r.field.clone());
        }
        if let Some(types) = r.named_type_alternatives() {
            if lenient
                && types.listed.iter().all(|kind| {
                    matches.iter().any(|(field, selectors, source)| {
                        selector(selectors, false) == Some(kind.as_str())
                            && pack_field_presence(
                                p,
                                field,
                                source,
                                context.accept_partial_coverage,
                            )
                            .0 == Presence::Observed
                    })
                })
            {
                record("observed in bounded samples of the selected types".into());
                continue;
            }
            if let [(field, selectors, source)] = matches.as_slice()
                && let Some(kind) = selector(selectors, false)
                && pack_field_presence(p, field, source, context.accept_partial_coverage).0
                    >= Presence::Partial
            {
                record(format!(
                    "source-specific observation for #type={}. Measure the field at the query's scope.",
                    quote(kind)
                ));
                if !lenient {
                    g.missing.push(key);
                }
                continue;
            }
        }
        let candidate = match matches.as_slice() {
            [candidate] => Some((*candidate, true)),
            // A nonmatching namespace can still report an unambiguous negative.
            [] => sole_match.map(|candidate| (candidate, false)),
            _ => None,
        };
        if let Some(((f, _, source), eligible)) = candidate
            && (!r.array || supplies_array_shape(f, &r, !lenient))
        {
            let (status, mut basis) =
                pack_field_presence(p, f, source, context.accept_partial_coverage);
            if status >= Presence::Partial && !eligible {
                let active_has_winner = winning_namespace.is_some_and(|winner| {
                    evidence
                        .and_then(|e| e.active_pack)
                        .filter(|active| active.content_digest != p.content_digest)
                        .map(decoded_of)
                        .is_some_and(|active| {
                            active.sources.iter().any(|source| {
                                source.selectors.as_ref().map(field_namespace) == Some(winner)
                                    && active.fields.iter().any(|field| {
                                        field.source_id == source.id
                                            && field_matches_requirement(field, &r, !lenient)
                                    })
                            })
                        })
                });
                basis = if active_has_winner {
                    "The selected pack measures this field at a different scope. See the field record at the query's scope in the inventory's active pack.".into()
                } else {
                    unmeasured()
                };
            }
            record(basis);
            if context.require_observed {
                if status == Presence::Stale {
                    g.stale.push(key);
                } else if status == Presence::Missing || !eligible {
                    g.missing.push(key);
                }
            }
        } else {
            record(if matches.len() > 1 {
                ambiguity.unwrap_or_else(|| AMBIGUOUS_FIELD.into())
            } else {
                unmeasured()
            });
            if context.require_observed {
                g.missing.push(key);
            }
        }
    }
    let mut warnings = unexported
        .into_iter()
        .map(|(source, fields)| {
            let location = unexported_locations.get(&source).copied().flatten();
            let name = crate::language::ast::field;
            let listed = fields.iter().map(|f| name(f)).collect::<Vec<_>>().join(", ");
            let verb = if fields.len() == 1 { "is" } else { "are" };
            let message = match source {
                Exporter::QueryExport(label) => {
                    let prefix = format!("{label}.");
                    let example = fields
                        .iter()
                        .map(|f| name(f.strip_prefix(&prefix).unwrap_or(f.as_str())))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(
                        "{listed} {verb} not exported by correlate query {label}. Add missing fields to {label}'s include: [...] clause after the closing brace (for example, {label}: {{ ... }} include: [{example}]), or keep them in {label}'s pipeline."
                    )
                }
                Exporter::QueryPipeline(label) => format!(
                    "{listed} {verb} not exported by correlate query {label}. Keep or compute {} inside {label}'s pipeline.",
                    if fields.len() == 1 { "it" } else { "them" },
                ),
                Exporter::ForeignColumns(side) => {
                    format!("{listed} {verb} not exported by {side}. Keep the missing columns in its output or use columns it exports.")
                }
                Exporter::Correlate => format!(
                    "{listed} {verb} not exported by correlate, which names the fields of each query QUERY.FIELD. Prefix {} with the query label (QUERY.FIELD) and, for a mandatory query, list non-metadata fields in its include: [...] clause after the closing brace.",
                    if fields.len() == 1 { "it" } else { "each field" },
                ),
            };
            warning_at("CQL_UNEXPORTED_FIELD", message, location)
        })
        .collect::<Vec<_>>();
    warnings.extend(array_warnings);
    let lacks = |value: &str, is_repo: bool| {
        !recorded(value, is_repo) && (!unrecorded(is_repo) || is_repo && Some(value) == view)
    };
    let view_note = |field: &str, names: &BTreeSet<String>| {
        view.filter(|view| field == "#repo" && !recorded(view, true) && names.contains(*view))
            .map(|name| format!(" {name} is the target view's name."))
            .unwrap_or_default()
    };
    let shown = |names: &BTreeSet<String>| {
        let names = names.iter().map(|name| {
            if environment::plain_event_name(name) {
                name.clone()
            } else {
                quote(name)
            }
        });
        first_items(names, 5)
    };
    let mut missing_lists = BTreeSet::new();
    let own_names = named_sources
        .iter()
        .filter(|named| named.target.is_none() || named.target == primary_target);
    for named in own_names {
        let end = named.search.as_ref().and_then(|end| end.get());
        let end = end.map_or_else(Scope::default, |end| {
            exact_scope(&end.scope, &end.selection)
        });
        // A later filter can name the repository or the type that goes with these.
        let whole = |scope: &Scope| Scope {
            repo: scope.repo.clone().or_else(|| end.repo.clone()),
            type_: scope.type_.clone().or_else(|| end.type_.clone()),
            event: None,
        };
        let selection = |scope: Scope| (scope.repo, scope.type_);
        let missing: BTreeSet<_> = named
            .scopes
            .iter()
            .map(whole)
            .filter(|scope| {
                let no_sources = !pack_sources.iter().any(|source| overlaps(source, scope));
                scope_unmapped(scope, no_sources)
            })
            .map(selection)
            .collect();
        if missing.is_empty() || unmapped_selections.contains_key(&selection(whole(&named.around)))
        {
            continue;
        }
        if selects_mapped(&named.search, false) {
            partial_selections.extend(missing);
            continue;
        }
        if missing
            .iter()
            .all(|one| unmapped_selections.contains_key(one))
        {
            continue;
        }
        let (repos, types): (BTreeSet<_>, BTreeSet<_>) = missing.iter().cloned().unzip();
        let one = |names: &BTreeSet<Option<String>>| names.first().cloned().flatten();
        let (field, names, beside) = match (repos.len(), types.len()) {
            (2.., 1) if !repos.contains(&None) => {
                let beside = selector_text(None, one(&types).as_deref());
                ("#repo", repos, beside)
            }
            (1, 2..) if !types.contains(&None) => {
                let beside = selector_text(one(&repos).as_deref(), None);
                ("#type", types, beside)
            }
            _ => {
                for one in missing {
                    unmapped_selections.entry(one).or_default();
                }
                continue;
            }
        };
        let names: BTreeSet<_> = names.into_iter().flatten().collect();
        missing_lists.insert((field, beside, names));
    }
    let mut source_list_diagnostics = Vec::new();
    for (field, beside, names) in &missing_lists {
        let longer = |(other, around, all): &(&str, String, BTreeSet<String>)| {
            (other, around) == (field, beside) && names != all && names.is_subset(all)
        };
        if missing_lists.iter().any(longer) {
            continue;
        }
        let with = if beside.is_empty() { "" } else { " with " };
        let mapped = labels(mapped.iter().copied());
        let listed = if mapped.is_empty() {
            String::new()
        } else {
            format!(" The map includes {}.", few(&mapped))
        };
        source_list_diagnostics.push(Diagnostic::warning(
            "CQL_UNMAPPED_SOURCE",
            format!(
                "No mapped source matches the selected {field} values ({}){with}{beside}.{}{listed}",
                shown(names),
                view_note(field, names)
            ),
        ));
    }
    const PAIR: &str = "pairs of #repo and #type";
    let mut partial = BTreeMap::<&str, BTreeSet<String>>::new();
    for (repo, type_) in partial_selections {
        let mut named = false;
        for (field, value, is_repo) in [("#repo", &repo, true), ("#type", &type_, false)] {
            if let Some(value) = value.as_ref().filter(|value| lacks(value, is_repo)) {
                partial.entry(field).or_default().insert(value.clone());
                named = true;
            }
        }
        // The map has both names, but not together.
        if !named {
            let pair = selector_text(repo.as_deref(), type_.as_deref());
            partial.entry(PAIR).or_default().insert(pair);
        }
    }
    for (kind, names) in &partial {
        let (what, names_shown) = if *kind == PAIR {
            (PAIR.into(), first_items(names.iter().cloned(), 5))
        } else {
            (format!("{kind} values"), shown(names))
        };
        let mut note = Diagnostic::warning(
            "CQL_PARTIAL_SOURCE_MATCH",
            format!(
                "Some selected {what} have no mapped source ({names_shown}).{}",
                view_note(kind, names)
            ),
        );
        note.severity = Severity::Info;
        source_list_diagnostics.push(note);
    }
    left_out.retain(|id, whole| *whole && !selected_sources.contains_key(id));
    let observations: HashMap<_, _> = pack
        .filter(|_| !selected_sources.is_empty() || !unmapped_selections.is_empty())
        .into_iter()
        .flat_map(|p| &p.data.provenance)
        .filter(|proof| is_deployment_provenance(proof))
        .filter_map(|proof| Some((proof["id"].as_str()?, proof)))
        .collect();
    let last_events = pack
        .filter(|_| !selected_sources.is_empty() || !unmapped_selections.is_empty())
        .map(|p| crate::inventory::last_events(p, bound_inventory))
        .unwrap_or_default();
    if !selected_sources.is_empty() {
        let mut dates: Vec<_> = selected_sources
            .values()
            .map(|source| {
                let selectors = source.selectors.as_ref();
                let selector = [("#repo", true), ("#type", false)]
                    .iter()
                    .filter_map(|&(field, is_repo)| exact(field, selector(selectors?, is_repo)?))
                    .collect::<Vec<_>>()
                    .join(" ");
                let searched_until = searched_until(source, &observations);
                let last_event = last_events.get(&source.id).cloned();
                let newest = last_event
                    .as_ref()
                    .and_then(|last| parse_time_or_date(&last.at));
                (
                    newest.or(searched_until),
                    selector,
                    searched_until,
                    last_event,
                )
            })
            .collect();
        dates.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        g.mapped_sources = dates
            .into_iter()
            .map(|(_, selector, date, last_event)| MappedSource {
                selector,
                last_event,
                searched_until: date.and_then(utc_text),
            })
            .collect();
    }
    let mut unmapped = source_list_diagnostics;
    for ((repo, type_), fields) in unmapped_selections {
        let lacking: Vec<_> = [(repo.as_deref(), true), (type_.as_deref(), false)]
            .into_iter()
            .filter_map(|(value, is_repo)| {
                let value = value?;
                lacks(value, is_repo).then_some((value, is_repo))
            })
            .collect();
        let relevant_locations = |value: &str, is_repo| {
            source_locations
                .get(&(is_repo, value.to_owned()))
                .copied()
                .flatten()
        };
        let location = if lacking.is_empty() {
            common_stage(
                [(repo.as_deref(), true), (type_.as_deref(), false)]
                    .into_iter()
                    .filter_map(|(value, is_repo)| {
                        value.map(|value| relevant_locations(value, is_repo))
                    }),
            )
        } else {
            common_stage(
                lacking
                    .iter()
                    .map(|&(value, is_repo)| relevant_locations(value, is_repo)),
            )
        };
        let named = |is_repo: bool| if is_repo { "repo" } else { "type" };
        if let Some(message) =
            evidence.and_then(|e| counted_source_advice(e, repo.as_deref(), type_.as_deref()))
        {
            unmapped.push(warning_at("CQL_INCOMPLETE_MAP", message, location));
            continue;
        }
        let head = if lacking.is_empty() {
            format!(
                "{} matches no mapped source.",
                selector_text(repo.as_deref(), type_.as_deref())
            )
        } else {
            format!(
                "{} {} no mapped source.",
                lacking
                    .iter()
                    .map(|(value, is_repo)| format!("#{}={}", named(*is_repo), display_name(value)))
                    .collect::<Vec<_>>()
                    .join(" and "),
                if lacking.len() == 1 {
                    "matches"
                } else {
                    "match"
                }
            )
        };
        let views: String = lacking
            .iter()
            .filter(|(value, _)| Some(*value) == view)
            .map(|(value, is_repo)| {
                format!(
                    " {} is the target view's name, not a mapped {}.",
                    display_name(value),
                    if *is_repo { "repository" } else { "type" }
                )
            })
            .collect();
        if let (Some(repo), Some(type_)) = (&repo, &type_)
            && recorded(repo, true)
        {
            // Only a query that a check of its own accepts on this map is worth offering.
            let accepted = |query: &str| {
                language::parser::parse(query).is_ok_and(|pipeline| {
                    let (g, _, warnings, ..) = ground(
                        &pipeline,
                        query,
                        context,
                        pack,
                        evidence,
                        CheckOptions {
                            packs_validated: true,
                            prevalidated: Some(prevalidated.unwrap_or_default()),
                            ..options
                        },
                        &mut Default::default(),
                    );
                    g.missing.is_empty()
                        && g.conflicting.is_empty()
                        && g.stale.is_empty()
                        && !warnings.iter().any(is_unanswered_blocking)
                })
            };
            // The value each condition of this selection asks for, if it is one plain equality.
            let conditions = kind_reads
                .iter()
                .filter(|(scope, _)| scope.as_ref().is_none_or(|scope| scope == repo))
                .map(|(_, field)| {
                    let once = kind_reads
                        .iter()
                        .filter(|(_, other)| other == field)
                        .count()
                        == 1;
                    let value = leading_kind_filter(pipeline, field).filter(|_| once);
                    (field.as_str(), value)
                })
                .collect();
            let can_narrow = |source: &environment::LegacySource,
                              peers: &[&environment::LegacySource]| {
                fields.iter().all(|field| {
                    let path = map_path(field, field.starts_with('#'));
                    let status = |source: &environment::LegacySource| {
                        let records = records
                            .get(source.id.as_str())
                            .map_or(&[][..], Vec::as_slice);
                        map_field(records, &path, field)
                    };
                    match status(source) {
                        MapField::Listed | MapField::Covered(_) => true,
                        MapField::NotObserved(_) => false,
                        MapField::Unlisted => !peers.iter().any(|peer| {
                            matches!(status(peer), MapField::Listed | MapField::Covered(_))
                        }),
                    }
                })
            };
            let advice = unmapped_type_advice(
                &observations,
                &last_events,
                &mapped,
                repo,
                type_,
                &conditions,
                accepted,
                can_narrow,
            );
            let field_note = if fields.is_empty() {
                ""
            } else {
                " This check skipped the map's field comparison for this selector."
            };
            unmapped.push(warning_at(
                "CQL_UNMAPPED_SOURCE",
                format!("{head}{views}{advice}{field_note}"),
                location,
            ));
            continue;
        }
        let kept = |is_repo: bool| !lacking.iter().any(|(_, lacks)| *lacks == is_repo);
        let sharing: Vec<_> = mapped
            .iter()
            .copied()
            .filter(|s| {
                s.selectors.as_ref().is_some_and(|s| {
                    (repo.is_some() && kept(true) && s.repo == repo)
                        || (type_.is_some() && kept(false) && s.type_ == type_)
                })
            })
            .collect();
        let listed = if !sharing.is_empty() {
            format!(
                " Mapped sources with the same #repo or #type: {}.",
                few(&labels(sharing))
            )
        } else if !mapped.is_empty() {
            format!(
                " Mapped selectors: {}.",
                few(&labels(mapped.iter().copied()))
            )
        } else {
            String::new()
        };
        let parser = if type_.is_some() && repo.is_none() {
            " Check the spelling. A parser change can also change #type. Run scout again, then submit confirm-target with the new source and every source to keep in expected_sources, followed by prepare-discovery."
        } else {
            ""
        };
        unmapped.push(warning_at(
            "CQL_UNMAPPED_SOURCE",
            format!("{head}{views}{listed}{parser}"),
            location,
        ));
    }
    for ((repo, type_), overlap) in partial_overlaps {
        if overlap.candidates.is_empty() {
            continue;
        }
        let scope_label = quoted_selector(repo.as_deref(), type_.as_deref());
        let (shown, omitted) = bound_candidate_list(&overlap.candidates);
        let candidates_text = if omitted > 0 {
            format!("{shown}; {omitted} omitted")
        } else {
            shown
        };
        let inspect = if omitted > 0 {
            " Inspect the map with cqlmatic env inspect for the complete source list."
        } else {
            ""
        };
        let message = if repo.is_some() && !overlap.matched_repo {
            if type_.is_none() {
                format!(
                    "{scope_label} matches no mapped repository directly; only partial selector candidate(s) without #repo overlap ({candidates_text}). No repository was inferred; possible overlap does not confirm this source or grant strict grounding.{inspect}"
                )
            } else {
                format!(
                    "{scope_label} matches no mapped source with that #repo directly; only partial selector candidate(s) without #repo overlap ({candidates_text}). No repository was inferred; type-only field evidence remains non-strict.{inspect}"
                )
            }
        } else if type_.is_some() && !overlap.matched_type {
            if repo.is_none() {
                format!(
                    "{scope_label} matches no mapped type directly; only partial selector candidate(s) without #type overlap ({candidates_text}). No type was inferred; possible overlap does not confirm this source or grant strict grounding.{inspect}"
                )
            } else {
                format!(
                    "{scope_label} matches no mapped source with that #type directly; only partial selector candidate(s) without #type overlap ({candidates_text}). No type was inferred; repo-only field evidence remains non-strict.{inspect}"
                )
            }
        } else {
            format!(
                "{scope_label} matches no single mapped source directly; only partial selector candidates overlap ({candidates_text}). Possible overlap does not confirm this pair or grant strict grounding.{inspect}"
            )
        };
        let mut diagnostic = Diagnostic::warning("CQL_PARTIAL_SOURCE_MATCH", message);
        diagnostic.severity = Severity::Info;
        unmapped.push(diagnostic);
    }
    let names = |fields: &BTreeSet<String>| {
        fields
            .iter()
            .map(|field| crate::language::ast::field(field))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let field_location = |fields: &BTreeSet<String>| {
        common_stage(
            fields
                .iter()
                .map(|field| field_locations.get(field).copied().flatten()),
        )
    };
    for ((reviewed, other_form), fields) in parser_fields {
        let (code, description) = if reviewed {
            ("CQL_PARSER_DECLARATION", "The reviewed parser declares")
        } else {
            (
                "CQL_PARSER_UNREVIEWED",
                "The bound parser still needs review and declares",
            )
        };
        let confirm = match other_form {
            None => ". Confirm population with a targeted measurement.".into(),
            Some(basis) => {
                let others = fields
                    .iter()
                    .map(|field| {
                        let name = other_form_name(field).1;
                        format!("`{}`", crate::language::ast::field(&name))
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    ", but the map lists {others} as {}. Confirm with a targeted measurement of both forms.",
                    basis.label()
                )
            }
        };
        unmapped.push(Diagnostic::warning(
            code,
            format!("{description} {}{confirm}", names(&fields)),
        ));
    }
    for (stage, (tags, sources)) in unconfirmed_tags {
        unmapped.push(warning_at(
            "CQL_INCOMPLETE_MAP",
            format!(
                "The map cannot confirm {} for {}. Run field discovery over the required window to measure these tag values.",
                names(&tags), few(&sources)
            ),
            stage,
        ));
    }
    for (blocking, message) in selection_warnings {
        unmapped.push(Diagnostic::warning(
            if blocking {
                "CQL_UNMAPPED_SOURCE"
            } else {
                "CQL_INCOMPLETE_MAP"
            },
            message,
        ));
    }
    for ((sources, elsewhere), fields) in unlisted_by_tag {
        let message = if elsewhere.is_empty() {
            format!(
                "No mapped source lists {}. Check the field names or measure the sources covered by these filters.",
                names(&fields)
            )
        } else if sources.is_empty() {
            format!(
                "No mapped source remains after these filters. The map lists {} on {}. Check the source filters.",
                names(&fields),
                few(&elsewhere)
            )
        } else {
            format!(
                "{} {} listed for none of the selected sources ({}). The map lists {} on {}. Check the source filters or measure these fields over a wider window.",
                names(&fields),
                if fields.len() == 1 { "is" } else { "are" },
                few(&sources),
                if fields.len() == 1 { "it" } else { "them" },
                few(&elsewhere)
            )
        };
        unmapped.push(warning_at(
            "CQL_INCOMPLETE_MAP",
            message,
            field_location(&fields),
        ));
    }
    let mut unmapped_groups = BTreeMap::<_, BTreeSet<String>>::new();
    for (sources, group) in unmapped_fields {
        let sources = few(&sources);
        let field_names = listed_fields();
        let from_inventory = evidence
            .and_then(|e| e.active_pack)
            .zip(pack)
            .is_some_and(|(active, pack)| active.content_digest == pack.content_digest);
        let mut rest = group.fields.clone();
        let mut advice = written_names(&mut rest, &written_at_every_read);
        if !rest.is_empty() {
            let rest = AdviceGroup {
                sources: group.sources,
                fields: rest,
            };
            advice.push_str(&field_name_advice(field_names, &rest, from_inventory));
        }
        let location = field_location(&group.fields);
        if let Some(location) = location {
            unmapped_groups
                .entry(location)
                .or_default()
                .extend(group.fields.iter().cloned());
        }
        unmapped.push(warning_at(
            "CQL_UNMAPPED_FIELD",
            format!(
                "{} {} not observed, documented or declared in the map for {sources}.{advice}",
                names(&group.fields),
                if group.fields.len() == 1 { "is" } else { "are" },
            ),
            location,
        ));
    }
    for (group, fields) in tag_form_groups {
        let mut diagnostic = tag_form_advice(&fields, &group, &sources_by_id);
        diagnostic.span = field_location(&fields)
            .map(|(start, end)| Box::new(language::ast::span(query, start, end)));
        unmapped.push(diagnostic);
    }
    for (seen, fields) in last_seen_fields {
        let (verb, pronoun) = if fields.len() == 1 {
            ("was", "it")
        } else {
            ("were", "them")
        };
        let next = if seen.other_form {
            let forms: Vec<_> = fields
                .iter()
                .map(|field| {
                    format!(
                        "`{}`",
                        crate::language::ast::field(&other_form_name(field).1)
                    )
                })
                .collect();
            format!(
                "The map has {} from that newer run: use that name for newer events.",
                forms.join(", ")
            )
        } else {
            format!(
                "`{} {}=* | count()` over a newer time range tells whether events still carry it.",
                seen.selector,
                crate::language::ast::field(fields.first().expect("a group has a field")),
            )
        };
        unmapped.push(warning_at(
            "CQL_INCOMPLETE_MAP",
            format!(
                "{} {verb} last observed during {} ({}). A newer run with a complete field listing, during {}, brought no new measurement of {pronoun}. Either that run did not measure {pronoun}, or newer events no longer carry {pronoun} and a search of them finds nothing. {next}",
                names(&fields), seen.window, seen.selector, seen.listing
            ),
            field_location(&fields),
        ));
    }
    for ((sources, kind), group) in incomplete_fields {
        let sources = few(&sources);
        let mut rest = group.fields.clone();
        let written = written_names(&mut rest, &written_at_every_read);
        let verb = if group.fields.len() == 1 { "is" } else { "are" };
        let pronoun = if rest.len() == 1 { "it" } else { "them" };
        let head = match kind {
            IncompleteKind::Partial => format!(
                "{} {verb} not listed in the map for {sources}; the map is incomplete (partial field listing).",
                names(&group.fields),
            ),
            IncompleteKind::LegacyPending => format!(
                "{} {verb} not listed in the map for {sources}; the map is incomplete (legacy import with discovery still pending and no completed field listing).",
                names(&group.fields),
            ),
            IncompleteKind::Sampled => {
                let windows: BTreeSet<_> =
                    group.sources.iter().filter_map(|s| sampled(s)).collect();
                let covered = match Vec::from_iter(&windows)[..] {
                    [window] => format!("covers only {window}"),
                    _ => "covers only a sample in time".into(),
                };
                format!(
                    "{} {verb} not listed in the map for {sources}; the map is incomplete (its field list {covered}, not the whole measured window).",
                    names(&group.fields),
                )
            }
            IncompleteKind::Mixed => format!(
                "{} {verb} not listed in the map for {sources}; the map is incomplete for those sources.",
                names(&group.fields),
            ),
        };
        let action = match population_fields_hint(group.sources, &rest) {
            _ if rest.is_empty() => String::new(),
            Some(hint) => format!(" Measure {pronoun} directly with population_fields: {hint}."),
            None => format!(
                " Measure {pronoun} directly with a targeted population_fields discovery run."
            ),
        };
        unmapped.push(Diagnostic::warning(
            "CQL_INCOMPLETE_MAP",
            format!("{head}{written}{action}"),
        ));
    }
    for (
        AbsentKey {
            sources,
            window,
            refresh_kind,
            skipped_newer,
        },
        group,
    ) in measured_absent
    {
        let verb = if group.fields.len() == 1 {
            "was"
        } else {
            "were"
        };
        let base = format!(
            "{} {verb} measured in the map for {} and not observed{}",
            names(&group.fields),
            few(&sources),
            window
                .map(|window| format!(" during {window}"))
                .unwrap_or_default()
        );
        let subject = if group.fields.len() == 1 {
            "it was"
        } else {
            "they were"
        };
        let pronoun = if group.fields.len() == 1 {
            "it"
        } else {
            "them"
        };
        let refresh = || {
            match scoped_negative_refresh_hint(&group.sources, &group.fields) {
            Some(hint) => format!(" Refresh {pronoun} with population_fields: {hint}."),
            None => " Disambiguate the intended source with an exact #repo and/or #type selector before running a targeted population_fields refresh.".into(),
        }
        };
        let message = match (refresh_kind, skipped_newer) {
            (NegativeRefresh::FreshDated, None) => format!("{base}."),
            (NegativeRefresh::FreshDated | NegativeRefresh::StaleDated, Some(newer_window)) => {
                format!(
                    "{base}; {subject} skipped in the newer run ({newer_window}).{}",
                    refresh()
                )
            }
            (NegativeRefresh::StaleDated, None) => {
                format!(
                    "{base}; this negative observation is stale or not re-observed.{}",
                    refresh()
                )
            }
            (NegativeRefresh::RelativeWindow, Some(newer_window)) => {
                format!(
                    "{base} (relative window; absolute dates unknown); {subject} skipped in the newer run ({newer_window}).{}",
                    refresh()
                )
            }
            (NegativeRefresh::RelativeWindow, None) => {
                format!(
                    "{base} (relative window; absolute dates unknown).{}",
                    refresh()
                )
            }
            (NegativeRefresh::NonUtcWindow, Some(newer_window)) => {
                format!(
                    "{base} (non-UTC window; absolute dates unknown); {subject} skipped in the newer run ({newer_window}).{}",
                    refresh()
                )
            }
            (NegativeRefresh::NonUtcWindow, None) => {
                format!(
                    "{base} (non-UTC window; absolute dates unknown).{}",
                    refresh()
                )
            }
            (NegativeRefresh::Undated, Some(newer_window)) => {
                format!(
                    "{base} (no observation window recorded; absolute dates unknown); {subject} skipped in the newer run ({newer_window}).{}",
                    refresh()
                )
            }
            (NegativeRefresh::Undated, None) => {
                format!(
                    "{base} (no observation window recorded; absolute dates unknown).{}",
                    refresh()
                )
            }
        };
        unmapped.push(warning_at(
            "CQL_UNMAPPED_FIELD",
            message,
            field_location(&group.fields),
        ));
    }
    if pack.is_none() && context.require_observed && !query_observed {
        g.missing.push(
            if evidence.is_some() {
                "A measured environment pack or qualifying query observation is required."
            } else {
                "A measured environment pack is required."
            }
            .into(),
        );
    }
    g.missing.sort();
    g.missing.dedup();
    g.stale.sort();
    g.stale.dedup();
    g.values_not_compared = values_not_compared.into_iter().collect();
    warnings.extend(clause_fields.into_iter().map(|(field, location)| {
        warning_at(
            "CQL_WHERE_CLAUSE_FIELD",
            format!(
                "Only a self-join where clause sets {}. To keep the original rows, set the field before the self join with the same condition, for example case {{ kind=example | {} := value; * }}. With prefilter=true, the clause's fields pass through and the self join removes events that match no clause.",
                crate::language::ast::named_field(&field),
                crate::language::ast::field(&field)
            ),
            location,
        )
    }));
    warnings.extend(unmapped);
    warnings.extend(literal);
    warnings.extend(mapped_colons);
    warnings.extend(read_warnings);
    warnings.extend(
        unlisted_values
            .into_iter()
            .map(|(message, location)| warning_at("CQL_UNLISTED_VALUE", message, location)),
    );
    warnings.extend(case_mismatches.into_iter().map(|field| {
        Diagnostic::warning(
            "CQL_VALUE_CASE",
            format!("Comparison on {} is case-sensitive. Sampled values use different letter case. Match the sampled spelling or use case-insensitive matching.", crate::language::ast::field(&field)),
        )
    }));
    if !selector_notices.is_empty() {
        let omitted = selector_notices.len().saturating_sub(5);
        let names = selector_notices
            .into_iter()
            .take(5)
            .collect::<Vec<_>>()
            .join(", ");
        let more = if omitted == 0 {
            String::new()
        } else {
            format!(" ({omitted} more omitted)")
        };
        warnings.push(Diagnostic::warning("CQL_SELECTOR_REVIEW",
            format!("Unverified selectors on {names}{more}. These sources cannot supply field evidence. Use env inspect to review them before confirming literal values.")));
    }
    let mut repositories = selected_sources
        .values()
        .filter_map(|source| source_selector(source, true));
    if !left_out.is_empty()
        && let Some(repo) = repositories.next()
        && repositories.all(|selected| selected == repo)
    {
        let omitted = mapped
            .iter()
            .copied()
            .filter(|source| left_out.contains_key(source.id.as_str()));
        let others = labels(omitted.clone());
        // Which of them holds the events shows only in the counts of the inventory.
        let counted = |theirs: bool| {
            let sources = &evidence.as_ref()?.inventory?.sources;
            let ids = mapped.iter().filter(|source| {
                left_out.contains_key(source.id.as_str()) == theirs
                    && (theirs || selected_sources.contains_key(source.id.as_str()))
            });
            ids.map(|source| sources.iter().find(|s| s.id == source.id)?.scouted_events)
                .sum::<Option<u64>>()
        };
        let events = match (counted(true), counted(false)) {
            (Some(theirs), Some(own)) => format!(
                " The last count of events, without the query's other filters, found {theirs} there and {own} here."
            ),
            _ => String::new(),
        };
        let advice = {
            let mut types = omitted
                .clone()
                .chain(selected_sources.values().copied())
                .map(|source| source_selector(source, false));
            let kind = types
                .next()
                .flatten()
                .filter(|&kind| types.all(|value| value == Some(kind)));
            kind.and_then(|kind| same_type_filter_advice(pipeline, repo, kind))
                .unwrap_or_default()
        };
        let missing_alternative_field = alternative_fields.iter().any(|field| {
            let path = map_path(field, field.starts_with('#'));
            omitted.clone().any(|source| {
                records.get(source.id.as_str()).is_none_or(|fields| {
                    !matches!(
                        map_field(fields, &path, field),
                        MapField::Listed | MapField::Covered(_)
                    )
                })
            })
        });
        let candidate = if missing_alternative_field {
            "that could contribute to this query"
        } else {
            "with all the fields of this query"
        };
        let mut notice = Diagnostic::warning(
            "CQL_SAME_TYPE_SOURCE",
            format!(
                "The map has another source of the same type {candidate}: {}. This query does not read it.{events}{advice}",
                few(&others)
            ),
        );
        notice.severity = Severity::Info;
        warnings.push(notice);
    }
    let dropped = dropped
        .into_iter()
        .map(|((field, one_field), location)| {
            let diagnostic = warning_at(
                "CQL_DROPPED_FIELD",
                language::validate::removed_field(&field, one_field),
                location,
            );
            (field, diagnostic)
        })
        .chain(lookup_members)
        .collect();
    (
        g,
        dropped,
        warnings,
        known_stars,
        explained_exports,
        unmapped_groups,
    )
}

fn counted_source_advice(
    evidence: GroundingEvidence<'_>,
    repo: Option<&str>,
    type_: Option<&str>,
) -> Option<String> {
    let sources = || evidence.inventory.into_iter().flat_map(|i| &i.sources);
    let counted: Vec<_> = sources()
        .filter(|source| {
            let selectors = &source.selectors;
            source.scouted_events.is_some_and(|events| events > 0)
                && selectors.event.is_none()
                && repo.is_none_or(|repo| selectors.repo.as_deref() == Some(repo))
                && type_.is_none_or(|type_| selectors.type_.as_deref() == Some(type_))
        })
        .collect();
    let (seen, ids, expected) = if counted.is_empty() {
        let id = crate::discovery::source_id(&Scope {
            repo: repo.map(str::to_owned),
            type_: type_.map(str::to_owned),
            event: None,
        });
        let saved = evidence
            .query_observations
            .iter()
            .chain(evidence.captured_observations)
            .filter(|saved| saved.source_id == id)
            .filter(|saved| saved.fields.iter().any(|field| field.positive_rows > 0))
            .max_by_key(|saved| environment::parse_time(&saved.end).ok())?;
        let expected = sources().any(|source| source.id == id && source.expected);
        let seen = format!(
            "a saved search over {}/{} returned events",
            saved.start, saved.end
        );
        (seen, vec![id], expected)
    } else {
        let seen = if let [source] = counted.as_slice() {
            format!(
                "the inventory counted {} events",
                source
                    .scouted_events
                    .expect("only positive counts were selected")
            )
        } else {
            format!(
                "the inventory counted events for {} matching sources",
                counted.len()
            )
        };
        (
            seen,
            counted
                .iter()
                .take(FEW)
                .map(|source| source.id.clone())
                .collect(),
            counted.iter().all(|source| source.expected),
        )
    };
    let confirm = if expected {
        ""
    } else {
        "add the source to expected_sources with `confirm-target`, then "
    };
    let mut ids = format!("`\"source_ids\":{}`", serde_json::json!(ids));
    if counted.len() > FEW {
        ids.push_str(&format!(
            " ({} more matching sources in inventory status)",
            counted.len() - FEW
        ));
    }
    Some(format!(
        "{} is missing from the map, but {seen}. This check skipped the map's field comparison for this selector. To measure fields, {confirm}run `prepare-discovery` with {ids}.",
        selector_text(repo, type_)
    ))
}

/// Fields that tell a repository's sources apart without naming the parser, the preferred one first.
const SOURCE_KINDS: [&str; 3] = ["#event.dataset", "#event.module", "#Vendor"];

/// What to do about a `#type` that the map lacks for a repository it has. A misspelled type and a
/// changed parser look the same, so the text serves both readers.
#[allow(clippy::too_many_arguments)]
fn unmapped_type_advice(
    observations: &Observations<'_>,
    last_events: &BTreeMap<String, LastEventStatus>,
    mapped: &[&environment::LegacySource],
    repo: &str,
    type_: &str,
    conditions: &BTreeMap<&str, Option<String>>,
    accepted: impl Fn(&str) -> bool,
    can_narrow: impl Fn(&environment::LegacySource, &[&environment::LegacySource]) -> bool,
) -> String {
    let mut types = Vec::new();
    let mut peers = Vec::new();
    let mut elsewhere = BTreeSet::new();
    let rank = |name: &str| {
        let same_stem = name
            .rsplit_once(['-', '_', '.'])
            .zip(type_.rsplit_once(['-', '_', '.']))
            .is_some_and(|((a, _), (b, _))| a.eq_ignore_ascii_case(b));
        name_distance(name, type_, true).unwrap_or(if same_stem { 4 } else { u8::MAX })
    };
    for source in mapped {
        let Some(selectors) = &source.selectors else {
            continue;
        };
        if selector(selectors, true) != Some(repo) {
            if selector(selectors, false) == Some(type_) {
                elsewhere.insert(selector_text(selector(selectors, true), None));
            }
            continue;
        }
        peers.push(*source);
        if let Some(name) = selector(selectors, false) {
            types.push((rank(name), name, *source));
        } else if let Some(facet) = type_facet(source).filter(|facet| !facet.truncated) {
            types.extend(
                facet
                    .values
                    .iter()
                    .map(|name| (rank(name), name.as_str(), *source)),
            );
        }
    }
    types.sort_by_cached_key(|&(rank, name, _)| {
        let common_start = name
            .chars()
            .zip(type_.chars())
            .take_while(|(known, typed)| known.eq_ignore_ascii_case(typed))
            .count();
        (rank, std::cmp::Reverse(common_start), name)
    });
    let vendors = peers
        .iter()
        .flat_map(|s| tag_values(s, "#Vendor").0)
        .collect::<BTreeSet<_>>();
    let compatible = peers
        .iter()
        .copied()
        .filter(|source| {
            conditions.iter().all(|(field, value)| {
                let (mut values, complete) = tag_values(source, field);
                !complete
                    || value
                        .as_ref()
                        .is_none_or(|v| values.any(|known| known == v))
            })
        })
        .collect::<Vec<_>>();
    let preferred = match (compatible.as_slice(), types.as_slice()) {
        ([only], _) => Some(*only),
        (_, [(rank, _, best), (next, ..), ..]) if rank < next => Some(*best),
        _ => None,
    };
    let mut known_kinds = BTreeMap::<&str, BTreeSet<&str>>::new();
    if let Some(relationship) = preferred
        .filter(|source| {
            source
                .selectors
                .as_ref()
                .and_then(|s| selector(s, false))
                .is_some()
        })
        .filter(|source| can_narrow(source, &peers))
        .and_then(|source| source.relationship.as_ref())
    {
        let datasets = ("#event.dataset", &relationship.datasets);
        let kinds = relationship.record_kinds.iter();
        for (field, values) in kinds
            .map(|k| (k.field.as_str(), &k.values))
            .chain([datasets])
        {
            // Quotes do not stop a star from being a wildcard.
            let plain = values
                .iter()
                .map(String::as_str)
                .filter(|v| !v.contains('*'));
            known_kinds.entry(field).or_default().extend(plain);
        }
    }
    let repo_display = display_name(repo);
    let (type_advice, spelling, since) = if types.is_empty() {
        (
            format!(" The map found no #type in #repo={repo_display}."),
            "",
            "the last observation",
        )
    } else {
        let types = first_items(
            types.into_iter().map(|(_, name, source)| {
                let date = searched_until(source, observations).and_then(utc_text);
                format!(
                    "{} ({})",
                    display_name(name),
                    source_date(last_events.get(&source.id), date.as_deref())
                )
            }),
            10,
        );
        (
            format!(" Types in the map for #repo={repo_display}: {types}."),
            " Check the spelling against these.",
            "these times",
        )
    };
    let elsewhere = if elsewhere.is_empty() {
        String::new()
    } else {
        format!(
            " The map has #type={} for: {}.",
            display_name(type_),
            first_items(elsewhere.into_iter(), 5)
        )
    };
    let repository = exact("#repo", repo);
    let repository = repository.as_deref();
    let pair = || {
        let mut parts = vec![repository?.to_owned()];
        for field in ["#Vendor", "#event.module", "#event.dataset"] {
            let value = if let Some(value) = conditions.get(field) {
                known_kinds.get(field)?.get(value.as_deref()?)?
            } else if field == "#event.dataset" {
                continue;
            } else {
                let values = known_kinds.get(field)?;
                if values.len() != 1 {
                    return None;
                }
                values.first()?
            };
            parts.push(exact(field, value)?);
        }
        let selector = parts.join(" ");
        accepted(&selector).then(|| format!(": `{selector}`"))
    };
    let narrowed = if vendors.len() > 1 {
        pair()
    } else if conditions.is_empty() {
        SOURCE_KINDS
            .iter()
            .filter(|field| **field != "#Vendor")
            .find_map(|field| {
                let mut others = known_kinds.get(field)?.clone();
                let value = others.pop_first()?;
                let selector = format!("{} {}", repository?, exact(field, value)?);
                accepted(&selector).then(|| {
                    let others = if others.is_empty() {
                        String::new()
                    } else {
                        let others = first_items(
                            others
                                .into_iter()
                                .map(|name| display_name(name).into_owned()),
                            5,
                        );
                        format!(" (other {field} values in the map: {others})")
                    };
                    format!(": `{selector}`{others}")
                })
            })
    } else {
        // A condition that is not one plain equality with a mapped value may rule out what the map has.
        let own = conditions.iter().map(|(field, value)| {
            let value = known_kinds.get(field)?.get(value.as_deref()?)?;
            exact(field, value)
        });
        std::iter::once(repository.map(str::to_owned))
            .chain(own)
            .collect::<Option<Vec<_>>>()
            .map(|parts| parts.join(" "))
            .filter(|selector| accepted(selector))
            .map(|selector| format!(": `{selector}`"))
    };
    let keep = if conditions.is_empty() {
        ""
    } else {
        ", and keep your other conditions"
    };
    let selector = narrowed
        .or_else(|| {
            if vendors.len() > 1 {
                return Some(" with both #Vendor and #event.module for the intended source".into());
            }
            repository
                .filter(|repository| accepted(repository))
                .map(|repository| format!(": `{repository}`{keep}"))
        })
        .unwrap_or_default();
    // A check that requires observed fields wants the field that tells record kinds apart as well.
    let types_now = ["", ", #event.dataset", ", #event.module"]
        .iter()
        .filter_map(|kind| {
            Some(format!(
                "{} | groupBy([#type{kind}], limit=max)",
                repository?
            ))
        })
        .find(|query| accepted(query))
        .map(|query| format!(" `{query}` shows which types the repository holds now."))
        .unwrap_or_default();
    format!(
        "{type_advice}{elsewhere}{spelling} #type is the name of the parser, so a parser change after {since} looks exactly like this. If the parser changed, use a selector that does not name it{selector}.{types_now} To add the new type to the map, scout again, submit confirm-target with expected_sources that holds the new source and every source to keep, and then submit prepare-discovery."
    )
}

/// `field=value` as query text that means exactly this value.
fn exact(field: &str, value: &str) -> Option<String> {
    if environment::plain_event_name(value) {
        return Some(format!("{field}={value}"));
    }
    match language::plan::equality(field, &Scalar::Text(value.into())) {
        Ok(Filter::Compare { value, .. }) => Some(format!("{field}={}", value.render())),
        _ => None,
    }
}

const UNDATED: &str = "no dated observation";

/// When a source last sent an event or, when no census says so, until when the map searched it.
fn source_date(last_event: Option<&LastEventStatus>, searched_until: Option<&str>) -> String {
    match (last_event, searched_until) {
        (Some(last), _) => format!(
            "last event {}, {} before the end of the search window",
            last.at, last.before_window_end
        ),
        (None, Some(date)) => format!("searched until {date}"),
        (None, None) => UNDATED.into(),
    }
}

/// The mapped sources behind a check with the date of each, as one short line.
pub fn map_dates(grounding: &Grounding) -> Option<String> {
    let sources = grounding.mapped_sources.iter().map(|source| {
        let date = source_date(source.last_event.as_ref(), source.searched_until.as_deref());
        format!("{} ({date})", source.selector)
    });
    (sources.len() > 0).then(|| first_items(sources, 5))
}

/// How many sources or names of the map a message lists before it counts the rest.
const FEW: usize = 5;

fn first_items(items: impl ExactSizeIterator<Item = String>, most: usize) -> String {
    const MOST_CHARS: usize = 160;
    let more = items.len().saturating_sub(most);
    let mut shown: Vec<_> = items
        .take(most)
        .map(|item| match item.char_indices().nth(MOST_CHARS) {
            Some((end, _)) => format!("{}...", &item[..end]),
            None => item,
        })
        .collect();
    if more > 0 {
        shown.push(format!("{more} more"));
    }
    shown.join("; ")
}

fn listed(field: &environment::LegacyField) -> bool {
    field.evidence_kind != "observed"
        || field
            .coverage
            .as_ref()
            .is_none_or(|c| c.observed != Some(false) || c.declared == Some(true))
}

fn records_kind_field(source: &environment::LegacySource, field: &str) -> bool {
    source.relationship.as_ref().is_some_and(|relationship| {
        field == "#event.dataset" && !relationship.datasets.is_empty()
            || relationship
                .record_kinds
                .iter()
                .any(|kind| kind.field == field)
    })
}

pub(crate) fn has_repo_or_type(selectors: &environment::Selectors) -> bool {
    selectors
        .repo
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty())
        || selectors
            .type_
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty())
}

fn source_has_repo_or_type(source: &environment::LegacySource) -> bool {
    source.selectors.as_ref().is_some_and(has_repo_or_type)
}

fn is_unscoped_view_source(source: &environment::LegacySource) -> bool {
    source.kind == "view"
        && !source_has_repo_or_type(source)
        && source
            .selectors
            .as_ref()
            .is_some_and(environment::discovery_compatible_restrictions)
}

fn source_matches_scope_dimensions(source: &environment::LegacySource, scope: &Scope) -> bool {
    source.selectors.as_ref().is_some_and(|s| {
        has_repo_or_type(s)
            && scope
                .repo
                .as_deref()
                .is_none_or(|repo| selector(s, true) == Some(repo))
            && scope
                .type_
                .as_deref()
                .is_none_or(|ty| mapped_type(source, ty) == Some(true))
    })
}

fn mapped_type(source: &environment::LegacySource, name: &str) -> Option<bool> {
    if let Some(kind) = source.selectors.as_ref().and_then(|s| selector(s, false)) {
        return Some(kind == name);
    }
    let (mut types, complete) = tag_values(source, "#type");
    if types.any(|kind| kind == name) {
        Some(true)
    } else {
        complete.then_some(false)
    }
}

fn type_facet(source: &environment::LegacySource) -> Option<&environment::RecordKind> {
    source
        .relationship
        .as_ref()?
        .record_kinds
        .iter()
        .find(|kind| kind.field == "#type")
}

fn selector(selectors: &environment::Selectors, repo: bool) -> Option<&str> {
    let value = if repo {
        selectors.repo.as_deref()
    } else {
        selectors.type_.as_deref()
    };
    value.filter(|v| !v.trim().is_empty())
}

fn source_selector(source: &environment::LegacySource, repo: bool) -> Option<&str> {
    source.selectors.as_ref().and_then(|s| selector(s, repo))
}

fn sources_sharing_type<'a>(
    sources: &[&'a environment::LegacySource],
) -> HashMap<&'a str, Vec<&'a environment::LegacySource>> {
    let mut by_type = HashMap::<_, Vec<_>>::new();
    for &source in sources {
        if let Some(kind) = source_selector(source, false) {
            by_type.entry(kind).or_default().push(source);
        }
    }
    by_type.retain(|_, sources| {
        let repo = source_selector(sources[0], true);
        sources[1..]
            .iter()
            .any(|source| source_selector(source, true) != repo)
    });
    by_type
}

fn same_type_filter_advice(pipeline: &Pipeline, repo: &str, kind: &str) -> Option<String> {
    let mut anchor = false;
    let mut fields = BTreeSet::new();
    for step in pipeline.steps.iter().map(Step::semantic) {
        match step.as_ref() {
            Step::Filter(filter) if filter_adds_no_fields(filter) => {
                let filter = source_first(filter);
                let terms = match filter.as_ref() {
                    Filter::And(terms) => terms.as_slice(),
                    term => std::slice::from_ref(term),
                };
                for term in terms {
                    if matches!(term, Filter::Compare {
                        field, op, value: Pattern::Text(text), parameterized: false,
                    } if field == "#repo" && op == "=" && text == repo && !text.contains(['*', '?', '\\']))
                    {
                        anchor = true;
                    } else {
                        if mentions_field(term, &|field| field == "#repo") {
                            return None;
                        }
                        crate::assess::filter_fields(term, &mut fields);
                    }
                }
            }
            Step::Call(call) if call_adds_no_fields(call) => {
                crate::assess::call_filter_fields(call, &mut fields);
            }
            _ => break,
        }
    }
    if !anchor || fields.contains("#repo") {
        return None;
    }
    let prefix = " If the question is about both, ";
    match first_filters(pipeline, "#type", false, false) {
        Some(names) if !names.except && names.listed.len() == 1 && names.contain(kind) => {
            Some(format!("{prefix}leave out #repo."))
        }
        None if !kind.contains(['*', '?', '\\']) => Some(format!(
            "{prefix}use {} instead of #repo.",
            selector_text(None, Some(kind)),
        )),
        _ => None,
    }
}

fn selector_text(repo: Option<&str>, type_: Option<&str>) -> String {
    [
        repo.map(|repo| format!("#repo={}", display_name(repo))),
        type_.map(|type_| format!("#type={}", display_name(type_))),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" ")
}

fn display_name(name: &str) -> Cow<'_, str> {
    if environment::plain_event_name(name) {
        Cow::Borrowed(name)
    } else {
        Cow::Owned(quote(name))
    }
}

fn quoted_selector(repo: Option<&str>, type_: Option<&str>) -> String {
    [
        repo.map(|repo| format!("#repo={}", quote(repo))),
        type_.map(|type_| format!("#type={}", quote(type_))),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" ")
}

/// The selectors of these sources, or the name of a source without any.
fn labels<'a>(
    sources: impl IntoIterator<Item = &'a environment::LegacySource>,
) -> BTreeSet<String> {
    sources
        .into_iter()
        .map(|source| {
            source
                .selectors
                .as_ref()
                .filter(|s| has_repo_or_type(s))
                .map(|s| selector_text(selector(s, true), selector(s, false)))
                .filter(|label| !label.is_empty())
                .unwrap_or_else(|| display_name(&source.name).into_owned())
        })
        .collect()
}

fn few(labels: &BTreeSet<String>) -> String {
    first_items(labels.iter().cloned(), FEW)
}

fn map_path(path: &str, tag: bool) -> String {
    let mut out = String::from(if tag { "#" } else { "" });
    let mut rest = path.trim_start_matches('#');
    while let Some((head, tail)) = rest.split_once('[') {
        out.push_str(head);
        out.push('[');
        rest = match tail.split_once(']') {
            Some((index, after)) if index.bytes().all(|b| b.is_ascii_digit()) => {
                out.push(']');
                after
            }
            _ => tail,
        };
    }
    out.push_str(rest);
    out
}

/// Whether `name` is `listed` in another letter case, without its `#`, with another separator, or
/// with one letter added, left out, changed or swapped. Digits and short words often tell real
/// fields apart, as in `RemoteAddressIP4` and `RemoteAddressIP6`, or `user.id` and `user.ip`.
fn near_name(listed: &str, name: &str) -> bool {
    let fold = |s: &str| Vec::from_iter(s.trim_start_matches('#').to_lowercase().chars());
    let (a, b) = (fold(listed), fold(name));
    let same = |(x, y): &(&char, &char)| x == y;
    let start = a.iter().zip(&b).take_while(same).count();
    let (rest_a, rest_b) = (&a[start..], &b[start..]);
    let end = rest_a
        .iter()
        .rev()
        .zip(rest_b.iter().rev())
        .take_while(same);
    let end = end.count();
    let changed = match (&rest_a[..rest_a.len() - end], &rest_b[..rest_b.len() - end]) {
        ([], []) => return true,
        ([x], []) | ([], [x]) => [*x, *x],
        ([x], [y]) => [*x, *y],
        ([x, y], [z, w]) if (x, y) == (w, z) => [*x, *y],
        _ => return false,
    };
    let separator = |c: &char| matches!(c, '.' | '_' | '-');
    let word = |chars: &[char]| {
        let before = chars[..start].iter().rev().take_while(|c| !separator(c));
        let after = chars[start..].iter().take_while(|c| !separator(c));
        before.count() + after.count()
    };
    // A missing, extra or swapped letter in a qualified name can affect a short component.
    // Keep short substitutions such as user.id and user.ip distinct.
    let qualified =
        a.contains(&'.') && b.contains(&'.') && (a.len() != b.len() || rest_a.len() - end == 2);
    changed.iter().all(separator)
        || changed.iter().all(|c| c.is_alphabetic()) && (qualified || word(&a).min(word(&b)) >= 5)
}

fn field_sources<'a>(
    selected: &[&'a environment::LegacySource],
    scope: &Scope,
    has_fields: impl Fn(&str) -> bool,
) -> Vec<&'a environment::LegacySource> {
    let mut candidates = selected
        .iter()
        .copied()
        .filter(|source| names_scope(source, scope))
        .collect::<Vec<_>>();
    let fielded = candidates
        .iter()
        .copied()
        .filter(|s| has_fields(&s.id))
        .collect::<Vec<_>>();
    let exact_pair = |s: &environment::LegacySource| {
        scope.repo.is_some()
            && scope.type_.is_some()
            && s.selectors
                .as_ref()
                .is_some_and(|s| s.repo == scope.repo && s.type_ == scope.type_)
    };
    let prefer_exact = fielded.iter().any(|s| exact_pair(s));
    candidates.retain(|source| {
        if fielded.is_empty() {
            return true;
        }
        if has_fields(&source.id) {
            return !prefer_exact || exact_pair(source);
        }
        source.evidence.as_ref().and_then(|e| e.observed) != Some(false)
            && !source
                .selectors
                .as_ref()
                .filter(|child| has_repo_or_type(child))
                .is_some_and(|child| {
                    fielded
                        .iter()
                        .filter_map(|s| s.selectors.as_ref())
                        .filter(|parent| has_repo_or_type(parent))
                        .any(|parent| {
                            (parent.repo.is_none() || parent.repo == child.repo)
                                && (parent.type_.is_none() || parent.type_ == child.type_)
                        })
                })
    });
    candidates
}

enum MapField<'a> {
    Listed,
    Covered(&'static str),
    Unlisted,
    NotObserved(&'a environment::LegacyField),
}

fn map_field<'a>(
    records: &'a [(String, &'a environment::LegacyField)],
    read: &str,
    field: &str,
) -> MapField<'a> {
    let exact = || {
        records
            .iter()
            .filter(|(path, _)| path == read || read.ends_with("[]") && path_contains(read, path))
            .map(|(_, record)| *record)
    };
    if exact().any(|record| {
        listed(record) && record.path.trim_start_matches('#') == field.trim_start_matches('#')
    }) {
        MapField::Listed
    } else if exact().any(listed) {
        MapField::Covered("covered by array element record")
    } else if let Some(negative) = exact()
        .find(|f| f.observation_window.is_some())
        .or_else(|| exact().next())
    {
        MapField::NotObserved(negative)
    } else if records.iter().any(|(path, field)| {
        field.evidence_kind == "documented"
            && matches!(field.data_type.as_str(), "object" | "array")
            && path_contains(path, read)
    }) {
        MapField::Covered("covered by documented parent")
    } else {
        MapField::Unlisted
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TagFormEvidence {
    Historical,
    Declared,
    Documented,
    Observed,
}

impl TagFormEvidence {
    fn label(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Documented => "documented",
            Self::Declared => "declared",
            Self::Historical => "historically recorded",
        }
    }
}

#[derive(Default, PartialEq, Eq, PartialOrd, Ord)]
struct TagFormSources<'a> {
    listed: BTreeMap<TagFormEvidence, BTreeSet<&'a str>>,
    open: BTreeMap<&'a str, bool>,
}

fn other_form_evidence(
    pack: &Pack,
    source: &environment::LegacySource,
    fields: &[(String, &environment::LegacyField)],
    read: &str,
    field: &str,
) -> Option<TagFormEvidence> {
    if !has_tag_counterpart(field) {
        return None;
    }
    fields
        .iter()
        .filter(|(path, other)| {
            listed(other)
                && path.starts_with('#') != read.starts_with('#')
                && other.path.trim_start_matches('#') == field.trim_start_matches('#')
        })
        .map(|(_, other)| {
            if pack_field_presence(pack, other, source, false).0 == Presence::Stale {
                TagFormEvidence::Historical
            } else if field_is_observed(other) {
                TagFormEvidence::Observed
            } else if other.evidence_kind == "documented" {
                TagFormEvidence::Documented
            } else {
                TagFormEvidence::Declared
            }
        })
        .max()
}

/// What the other form of a field is called, and its name.
fn other_form_name(field: &str) -> (&'static str, String) {
    if let Some(plain) = field.strip_prefix('#') {
        ("plain field form", plain.to_owned())
    } else {
        ("tag form", format!("#{field}"))
    }
}

/// The last sighting of a field that the newest complete field listing of its source lacks.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct LastSeen<'a> {
    end: time::OffsetDateTime,
    window: &'a str,
    listing: &'a str,
    selector: String,
    other_form: bool,
}

/// None if the field may well be current in this source, or if the map cannot tell.
fn last_seen<'a, 'm>(
    index: impl Fn() -> &'m MapIndex<'a>,
    source: &'a environment::LegacySource,
    fields: &[(String, &'a environment::LegacyField)],
    read: &str,
    field: &str,
) -> Option<LastSeen<'a>>
where
    'a: 'm,
{
    if field.starts_with('@') || records_kind_field(source, field) {
        return None;
    }
    let dated = |f: &'a environment::LegacyField| {
        let window = f.observation_window.as_deref()?;
        Some((parse_window(window)?.1, window))
    };
    let (end, window) = fields
        .iter()
        .filter(|(path, f)| {
            listed(f) && (path == read || read.ends_with("[]") && path_contains(read, path))
        })
        .map(|(_, f)| {
            (f.evidence_kind != "documented" && field_is_observed(f))
                .then_some(*f)
                .and_then(dated)
        })
        .collect::<Option<Vec<_>>>()?
        .into_iter()
        .max()?;
    // Most fields are as new as their source, and need no look at the listings.
    let evidence = source.evidence.as_ref()?;
    let (_, measured_at) = parse_window(evidence.observation_window.as_deref()?)?;
    if measured_at <= end {
        return None;
    }
    let index = index();
    let listing = newest_complete_listing(index, source)?;
    let listed_at = parse_window(listing)?.1;
    if listed_at != measured_at {
        return None;
    }
    // An update can keep the older proof of a field that the newest listing did not measure.
    let has_listing_without_counts =
        index
            .field_proofs
            .get(source.id.as_str())
            .is_some_and(|proofs| {
                proofs.iter().any(|(id, documented)| {
                    *documented
                        && index
                            .proofs
                            .get(id)
                            .is_some_and(|proof| fieldset_kind_from_meta(proof).is_some())
                })
            });
    // At the Quick population limit, the pack cannot show that every listed field was measured.
    let at_quick_limit = evidence
        .measured_fields
        .as_ref()
        .is_some_and(|fields| fields.len() == crate::discovery::QUICK_POPULATION_LIMIT);
    if has_listing_without_counts || at_quick_limit {
        return None;
    }
    let is_new = |window: &str| parse_window(window).is_some_and(|(_, end)| end >= listed_at);
    let (mut new, mut old) = (0, 0);
    for (window, count) in index.sightings.get(source.id.as_str())? {
        *(if is_new(window) { &mut new } else { &mut old }) += count;
    }
    if old > new {
        return None;
    }
    let selectors = source.selectors.as_ref()?;
    let (_, other) = other_form_name(read);
    Some(LastSeen {
        end,
        window,
        listing,
        selector: selector_text(selector(selectors, true), selector(selectors, false)),
        other_form: has_tag_counterpart(field)
            && fields.iter().any(|(path, f)| {
                *path == other
                    && field_is_observed(f)
                    && f.observation_window.as_deref().is_some_and(is_new)
            }),
    })
}

/// The window of the source's newest field listing, unless that listing was cut off.
fn newest_complete_listing<'a>(
    index: &MapIndex<'a>,
    source: &environment::LegacySource,
) -> Option<&'a str> {
    let selectors = source.selectors.as_ref()?;
    let id = crate::discovery::source_id(&Scope {
        repo: selectors.repo.clone(),
        type_: selectors.type_.clone(),
        event: None,
    });
    let newest = index
        .listings
        .get(id.strip_prefix("env:repo:")?)?
        .iter()
        .filter(|(_, kind)| *kind == FieldsetKind::Main)
        .map(|(pid, _)| index.proofs[pid])
        .max_by_key(|proof| provenance_time_key(proof))?;
    matches!(
        newest["coverage_status"].as_str(),
        Some("complete" | "observed-only" | "reconciled")
    )
    .then(|| newest["observation_window"].as_str())?
}

fn has_tag_counterpart(field: &str) -> bool {
    !matches!(
        field.trim_start_matches('#'),
        "repo" | "type" | "kind" | "error"
    )
}

fn tag_form_advice(
    fields: &BTreeSet<String>,
    sources: &TagFormSources<'_>,
    sources_by_id: &HashMap<&str, &environment::LegacySource>,
) -> Diagnostic {
    let field_names = fields
        .iter()
        .map(|name| crate::language::ast::field(name))
        .collect::<Vec<_>>()
        .join(", ");
    let forms = fields
        .iter()
        .map(|field| {
            let (form, other_name) = other_form_name(field);
            (
                crate::language::ast::field(field),
                form,
                crate::language::ast::field(&other_name),
            )
        })
        .collect::<Vec<_>>();
    let (verb, forms_description) = if let [(_, form, other)] = forms.as_slice() {
        ("is", format!("its {form} `{other}`"))
    } else {
        let pairs = forms
            .iter()
            .map(|(field, form, other)| format!("`{field}` as its {form} `{other}`"))
            .collect::<Vec<_>>()
            .join(", ");
        ("are", format!("these forms ({pairs})"))
    };
    let other_names = forms
        .iter()
        .map(|(_, _, other)| format!("`{other}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let source_labels =
        |ids: &BTreeSet<&str>| few(&labels(ids.iter().map(|id| sources_by_id[*id])));
    let evidence = sources
        .listed
        .iter()
        .rev()
        .map(|(evidence, ids)| format!("{} for {}", evidence.label(), source_labels(ids)))
        .collect::<Vec<_>>()
        .join("; ");
    let mut message =
        format!("{field_names} {verb} mapped only as {forms_description}: {evidence}.");
    let action = if let Some(observed) = sources.listed.get(&TagFormEvidence::Observed) {
        format!(" Use {other_names} for {}.", source_labels(observed))
    } else {
        format!(" Check whether the query should use {other_names} there.")
    };
    message.push_str(&action);
    if sources.open.is_empty() {
        return Diagnostic::warning("CQL_UNMAPPED_FIELD", message);
    }
    let unknown = few(&labels(sources.open.keys().map(|id| sources_by_id[*id])));
    let (subject, pronoun) = if fields.len() == 1 {
        (format!("`{field_names}` exists"), "it")
    } else {
        ("these fields exist".into(), "them")
    };
    message.push_str(&format!(
        " The map cannot tell whether {subject} for {unknown}."
    ));
    let partial = sources
        .open
        .iter()
        .filter_map(|(id, partial)| partial.then_some(sources_by_id[*id]));
    if let Some(hint) = population_fields_hint(partial, fields) {
        message.push_str(&format!(
            " Measure {pronoun} with population_fields: {hint}."
        ));
    }
    Diagnostic::warning("CQL_INCOMPLETE_MAP", message)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SourceListing {
    Complete,
    Unknown,
    /// Complete for a shorter window than the source was measured over.
    Sampled,
    Partial,
    LegacyPending,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum IncompleteKind {
    Sampled,
    Partial,
    LegacyPending,
    Mixed,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NegativeRefresh {
    FreshDated,
    StaleDated,
    RelativeWindow,
    NonUtcWindow,
    Undated,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct AbsentKey {
    sources: BTreeSet<String>,
    window: Option<String>,
    refresh_kind: NegativeRefresh,
    skipped_newer: Option<String>,
}

#[derive(Default)]
struct PartialOverlap {
    matched_repo: bool,
    matched_type: bool,
    candidates: BTreeSet<String>,
}

#[derive(Default)]
struct AdviceGroup<'a> {
    sources: Vec<&'a environment::LegacySource>,
    fields: BTreeSet<String>,
}

type ListedNames<'a> = BTreeMap<&'a str, Vec<(&'a str, bool)>>;

fn listed_names<'a>(pack: &'a Pack, typed: &'a [Vec<environment::LegacyField>]) -> ListedNames<'a> {
    let mut names = BTreeMap::<_, Vec<_>>::new();
    for field in typed.iter().flatten().filter(|field| listed(field)) {
        names.entry(field.source_id.as_str()).or_default().push((
            field.path.as_str(),
            field.is_tag == Some(true) || field.path.starts_with('#'),
        ));
    }
    for field in &pack.data.fields {
        let coverage = &field["coverage"];
        if field["evidence_kind"] == "observed"
            && coverage["observed"] == false
            && coverage["declared"] != true
        {
            continue;
        }
        if let (Some(source), Some(path)) = (field["source_id"].as_str(), field["path"].as_str()) {
            names
                .entry(source)
                .or_default()
                .push((path, field["is_tag"] == true || path.starts_with('#')));
        }
    }
    names
}

fn written_name_at_read(state: &Flow, field: &str) -> Option<String> {
    fn last(name: &str) -> &str {
        name.rsplit('.').next().unwrap_or(name)
    }

    let suffix = last(field);
    let mut matching = state
        .derived
        .iter()
        .chain(&state.conditional)
        .filter(|name| {
            *name != field
                && name.starts_with('#') == field.starts_with('#')
                && last(name).eq_ignore_ascii_case(suffix)
                && !state.absent(name)
                && !state.unverified(name)
        });
    let name = matching.next()?;
    matching.next().is_none().then(|| name.clone())
}

/// A grouped warning can suggest a name only when it is available at every read of the field.
fn written_names(
    fields: &mut BTreeSet<String>,
    at_every_read: &BTreeMap<String, Option<String>>,
) -> String {
    let mut said = String::new();
    fields.retain(|field| {
        let Some(Some(name)) = at_every_read.get(field) else {
            return true;
        };
        said.push_str(&format!(
            " An earlier step can write `{}`: read that name.",
            language::ast::field(name)
        ));
        false
    });
    said
}

fn field_name_advice(
    names: &BTreeMap<&str, Vec<(&str, bool)>>,
    group: &AdviceGroup<'_>,
    from_inventory: bool,
) -> String {
    let sources: BTreeSet<_> = group
        .sources
        .iter()
        .map(|source| source.id.as_str())
        .collect();
    let candidates: BTreeSet<_> = sources
        .iter()
        .filter_map(|source| names.get(source))
        .flatten()
        .copied()
        .collect();
    let mut advice = String::new();
    let mut lookup = None;
    for field in group.fields.iter().take(FEW) {
        let tag = field.starts_with('#');
        let plain = field.trim_start_matches('#');
        let nearest = candidates
            .iter()
            .filter(|(_, is_tag)| *is_tag == tag)
            .filter_map(|(name, _)| {
                let name = name.trim_start_matches('#');
                let rank = name_distance(plain, name, false)?;
                let suffix_length = if rank == 3 {
                    plain.len().min(name.len())
                } else {
                    0
                };
                Some((rank, std::cmp::Reverse(suffix_length), name))
            })
            .min();
        if let Some((_, _, name)) = nearest {
            let name = if tag {
                format!("#{name}")
            } else {
                name.to_owned()
            };
            advice.push_str(&format!(
                " The map lists `{}` near {}.",
                crate::language::ast::field(&name),
                crate::language::ast::field(field),
            ));
        } else if lookup.is_none() {
            lookup = Some(plain);
        }
    }
    if let Some(name) = lookup {
        let file = if from_inventory { "" } else { " PACK_FILE" };
        let mut options = String::new();
        let source = sources.iter().copied().find(|source| {
            names.contains_key(source)
                && source
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b":._-".contains(&b))
        });
        if let Some(source) = source {
            options.push_str(&format!(" --source {source}"));
        }
        let paths = source
            .into_iter()
            .filter_map(|source| names.get(source))
            .flatten()
            .map(|&(path, _)| path)
            .chain(
                candidates
                    .iter()
                    .filter(|_| source.is_none())
                    .map(|&(path, _)| path),
            );
        if let Some(word) = lookup_word(name, paths) {
            options.push_str(&format!(" --field {word}"));
        } else if source.is_none() {
            options.push_str(" --source SOURCE_ID");
        }
        advice.push_str(&format!(
            " Look up field names with `cqlmatic env inspect{file}{options}`."
        ));
        if from_inventory {
            advice.push_str(" Add `--state FILE` if you selected another inventory.");
        }
    }
    advice
}

fn lookup_word<'a>(name: &str, paths: impl Iterator<Item = &'a str> + Clone) -> Option<String> {
    let mut words = vec![String::new()];
    let mut previous = ' ';
    for ch in name.chars() {
        if !ch.is_ascii_alphanumeric() || ch.is_ascii_uppercase() && previous.is_ascii_lowercase() {
            words.push(String::new());
        }
        if ch.is_ascii_alphanumeric() {
            words.last_mut().expect("at least one word").push(ch);
        }
        previous = ch;
    }
    words
        .into_iter()
        .rev()
        .filter(|word| word.len() > 1)
        .find(|word| {
            let lower = word.to_ascii_lowercase();
            paths
                .clone()
                .any(|path| path.to_ascii_lowercase().contains(&lower))
        })
}

fn name_distance(a: &str, b: &str, prefer_dotted_suffix: bool) -> Option<u8> {
    if a.eq_ignore_ascii_case(b) {
        return Some(0);
    }
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let (prefix, suffix) = long.as_bytes().split_at(long.len() - short.len());
    let dotted_suffix = prefix.ends_with(b".") && suffix.eq_ignore_ascii_case(short.as_bytes());
    if prefer_dotted_suffix && dotted_suffix {
        return Some(1);
    }
    (1..=2)
        .filter(|edits| 3 * usize::from(*edits) <= short.len())
        .find(|edits| within_edits(a.chars(), b.chars(), *edits))
        .map(|edits| edits + u8::from(prefer_dotted_suffix))
        .or(dotted_suffix.then_some(3))
}

fn within_edits(mut a: std::str::Chars<'_>, mut b: std::str::Chars<'_>, edits: u8) -> bool {
    loop {
        let (x, y) = (a.clone().next(), b.clone().next());
        match (x, y) {
            (None, None) => return true,
            (None, Some(_)) => return b.take(usize::from(edits) + 1).count() <= usize::from(edits),
            (Some(_), None) => return a.take(usize::from(edits) + 1).count() <= usize::from(edits),
            (Some(x), Some(y)) if x.eq_ignore_ascii_case(&y) => {
                a.next();
                b.next();
            }
            _ if edits == 0 => return false,
            _ => {
                let (mut a_next, mut b_next) = (a.clone(), b.clone());
                a_next.next();
                b_next.next();
                return within_edits(a_next.clone(), b_next.clone(), edits - 1)
                    || within_edits(a_next, b, edits - 1)
                    || within_edits(a, b_next, edits - 1);
            }
        }
    }
}

fn version_key(version: &str) -> [u32; 3] {
    let mut parts = version.split('.');
    std::array::from_fn(|_| parts.next().and_then(|part| part.parse().ok()).unwrap_or(0))
}

pub(crate) fn closest_reference_name<'a>(
    name: &str,
    known: impl Iterator<Item = &'a str> + Clone,
    min_letters: usize,
) -> Option<&'a str> {
    if let Some(exact) = known.clone().find(|known| name.eq_ignore_ascii_case(known)) {
        return Some(exact);
    }
    let mut matches = known.filter(|known| {
        let ordinary_edit = || {
            name.len().min(known.len()) >= 3
                && known.rsplit(':').next().is_some_and(|word| {
                    word.bytes().filter(u8::is_ascii_alphabetic).count() >= min_letters
                })
        };
        let (left, right) = (name.as_bytes(), known.as_bytes());
        let prefix = left
            .iter()
            .zip(right)
            .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
            .count();
        let (left, right) = (&left[prefix..], &right[prefix..]);
        let suffix = left
            .iter()
            .rev()
            .zip(right.iter().rev())
            .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
            .count();
        match (&left[..left.len() - suffix], &right[..right.len() - suffix]) {
            ([a, b], [c, d]) => {
                a.is_ascii_alphabetic()
                    && b.is_ascii_alphabetic()
                    && a.eq_ignore_ascii_case(d)
                    && b.eq_ignore_ascii_case(c)
            }
            ([a], []) | ([], [a]) => a.is_ascii_alphabetic() && ordinary_edit(),
            ([a], [b]) => a.is_ascii_alphabetic() && b.is_ascii_alphabetic() && ordinary_edit(),
            _ => false,
        }
    });
    let closest = matches.next()?;
    matches.next().is_none().then_some(closest)
}

/// These errors describe a platform rule. Other errors may only describe checker coverage.
pub fn is_known_platform_rejection(diagnostic: &Diagnostic) -> bool {
    diagnostic.severity == Severity::Error
        && !diagnostic.is_unsupported()
        && matches!(
            diagnostic.code.as_str(),
            "CQL_ARGUMENT_RANGE"
                | "CQL_ARGUMENT_REQUIRED"
                | "CQL_ARGUMENT_TYPE"
                | "CQL_ASSIGN_ALIAS"
                | "CQL_DUPLICATE_ARGUMENT"
                | "CQL_FREE_TEXT_AFTER_AGGREGATE"
                | "CQL_FUNCTION_FILTER_COMPOSITION"
                | "CQL_SEQUENCE_AGGREGATE_LIST"
                | "CQL_SEQUENCE_STATS"
                | "CQL_FILTER_FUNCTION"
                | "CQL_NUMERIC_FILTER"
                | "CQL_JOIN_PLACEMENT"
                | "CQL_SERIES_RESERVED_FIELD"
                | "CQL_JITTER_SEQUENCE_FIELD"
                | "CQL_QUOTE"
                | "CQL_RESERVED_WORD"
                | "CQL_SYNTAX"
        )
}

fn bound_candidate_list(values: &BTreeSet<String>) -> (String, usize) {
    const MAX_ITEMS: usize = 5;
    const MAX_BYTES: usize = 240;
    const MAX_ITEM_CHARS: usize = 160;
    let mut shown = Vec::new();
    let mut bytes = 0usize;
    for value in values.iter().take(MAX_ITEMS) {
        let clipped = if value.chars().count() <= MAX_ITEM_CHARS {
            value.clone()
        } else {
            let prefix: String = value.chars().take(MAX_ITEM_CHARS - 3).collect();
            format!("{prefix}...")
        };
        if !shown.is_empty() && bytes + clipped.len() > MAX_BYTES {
            break;
        }
        bytes += clipped.len();
        shown.push(clipped);
    }
    let omitted = values.len().saturating_sub(shown.len());
    (shown.join("; "), omitted)
}

fn bound_record_kind_evidence(evidence: &str) -> String {
    const MAX_EXAMPLES: usize = 5;
    const MAX_BYTES: usize = 240;
    const MAX_ITEM_CHARS: usize = 160;
    const MARKERS: [&str; 2] = [
        " | multiple record kinds observed (",
        " | record-kind facet truncated (",
    ];
    const GUIDANCE_PREFIXES: [&str; 4] = [
        "the exact #event_simpleName selector does not establish #event.dataset;",
        "this query can include these kinds;",
        "constrain one, group by it, or set accept_mixed_record_kinds",
        "other kinds may exist;",
    ];
    let mut segments = Vec::new();
    let mut start = 0;
    let mut cursor = 0;
    while cursor < evidence.len() {
        let next_split = MARKERS
            .iter()
            .filter_map(|marker| evidence[cursor..].find(marker).map(|pos| cursor + pos))
            .min();
        let Some(split_pos) = next_split else {
            break;
        };
        segments.push(&evidence[start..split_pos]);
        start = split_pos + 3;
        cursor = start;
    }
    if start < evidence.len() {
        segments.push(&evidence[start..]);
    }
    let mut out = Vec::with_capacity(segments.len());
    for segment in segments {
        let parsed = if let Some(rest) = segment.strip_prefix("record-kind facet truncated (") {
            rest.split_once(": ").and_then(|(field, after)| {
                after
                    .rsplit_once("); other kinds may exist; ")
                    .map(|(visible, tail)| (true, field, visible, tail))
            })
        } else if let Some(rest) = segment.strip_prefix("multiple record kinds observed (") {
            rest.split_once(": ").and_then(|(field, after)| {
                GUIDANCE_PREFIXES
                    .iter()
                    .find_map(|prefix| {
                        let needle = format!("); {prefix}");
                        after
                            .rfind(&needle)
                            .map(|pos| (&after[..pos], &after[pos + 3..]))
                    })
                    .or_else(|| after.rsplit_once("); "))
                    .map(|(visible, tail)| (false, field, visible, tail))
            })
        } else {
            None
        };
        let Some((truncated, field, visible_raw, tail)) = parsed else {
            out.push(segment.to_string());
            continue;
        };
        let values: Vec<&str> = if visible_raw.is_empty() {
            Vec::new()
        } else {
            visible_raw.split(", ").collect()
        };
        if values.len() <= MAX_EXAMPLES && visible_raw.len() <= MAX_BYTES {
            out.push(segment.to_string());
            continue;
        }
        let mut examples = Vec::new();
        let mut bytes = 0usize;
        for value in values.iter().take(MAX_EXAMPLES) {
            let clipped = if value.chars().count() <= MAX_ITEM_CHARS {
                (*value).to_string()
            } else {
                let prefix: String = value.chars().take(MAX_ITEM_CHARS - 3).collect();
                format!("{prefix}...")
            };
            if !examples.is_empty() && bytes + clipped.len() > MAX_BYTES {
                break;
            }
            bytes += clipped.len();
            examples.push(clipped);
        }
        let omitted = values.len().saturating_sub(examples.len());
        let summary = if omitted > 0 {
            format!(
                "{}; +{omitted} more; inspect with cqlmatic env inspect or check grounding.basis for the full list",
                examples.join(", ")
            )
        } else {
            examples.join(", ")
        };
        if truncated {
            out.push(format!(
                "record-kind facet truncated ({field}: {summary}); other kinds may exist; {tail}"
            ));
        } else {
            out.push(format!(
                "multiple record kinds observed ({field}: {summary}); {tail}"
            ));
        }
    }
    out.join(" | ")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldsetKind {
    Main,
    Kind,
}

fn is_deployment_provenance(proof: &serde_json::Value) -> bool {
    matches!(
        proof["source_type"].as_str(),
        Some("ngsiem-api" | "mcp-observation" | "console-export")
    )
}

fn is_discovery_canonical_source(proof: &serde_json::Value) -> bool {
    matches!(
        proof["canonical_source"].as_str(),
        Some(
            "Falcon NG-SIEM search API"
                | "CrowdStrike Falcon MCP falcon_search_ngsiem (agent-relayed)"
        )
    )
}

fn fieldset_kind_from_meta(proof: &serde_json::Value) -> Option<FieldsetKind> {
    if let Some(id) = proof["id"].as_str() {
        for segment in id.split(':') {
            if segment == "kind-fieldset" || segment.ends_with("-kind-fieldset") {
                return Some(FieldsetKind::Kind);
            }
            if segment == "fieldset"
                || segment.starts_with("fieldset-")
                || segment.ends_with("-fieldset")
            {
                return Some(FieldsetKind::Main);
            }
        }
    }
    for text in [
        proof["sampling"]["method"].as_str(),
        proof["notes"].as_str(),
    ]
    .into_iter()
    .flatten()
    {
        let lower = text.to_ascii_lowercase();
        if lower.contains("kind-fieldset") {
            return Some(FieldsetKind::Kind);
        }
        if lower.contains("fieldset")
            || lower.contains("field listing")
            || lower.contains("partial-listing")
            || lower.contains("partial_listing")
        {
            return Some(FieldsetKind::Main);
        }
    }
    None
}

fn parse_window(window: &str) -> Option<(time::OffsetDateTime, time::OffsetDateTime)> {
    let (start, end) = window.split_once('/')?;
    let start = environment::parse_time(start).ok()?;
    let end = environment::parse_time(end).ok()?;
    (start < end).then_some((start, end))
}

fn parse_time_or_date(value: &str) -> Option<time::OffsetDateTime> {
    environment::parse_time(value).ok().or_else(|| {
        let date = time::Date::parse(
            value,
            time::macros::format_description!("[year]-[month]-[day]"),
        )
        .ok()?;
        Some(date.midnight().assume_utc())
    })
}

pub(crate) fn provenance_time_key(
    proof: &serde_json::Value,
) -> (Option<time::OffsetDateTime>, Option<time::OffsetDateTime>) {
    let window_end = proof["observation_window"]
        .as_str()
        .and_then(parse_window)
        .map(|(_, end)| end);
    let retrieved = proof["retrieved_at"].as_str().and_then(parse_time_or_date);
    (window_end.or(retrieved), retrieved)
}

/// Observations of the deployment by provenance id. Parser declarations are not among them.
type Observations<'a> = HashMap<&'a str, &'a serde_json::Value>;

/// Until when the map searched a `source` that had events: the newest window end of the source and
/// of its linked observations, or without any window their newest retrieval.
fn searched_until(
    source: &environment::LegacySource,
    observations: &Observations<'_>,
) -> Option<time::OffsetDateTime> {
    let evidence = source.evidence.as_ref();
    let observed = evidence.and_then(|e| e.observed);
    if observed == Some(false) || source.inventory_status == "declared-only" {
        return None;
    }
    let linked: Vec<_> = source
        .provenance_ids
        .iter()
        .filter_map(|id| observations.get(id.as_str()))
        .collect();
    let answered: Vec<_> = linked
        .iter()
        .filter(|proof| {
            matches!(
                proof["coverage_status"].as_str(),
                Some("complete" | "observed-only" | "reconciled" | "partial" | "stale")
            )
        })
        .collect();
    // A search without a complete answer still dates events that the source says it saw.
    let own = evidence
        .filter(|_| !answered.is_empty() || observed == Some(true) && !linked.is_empty())
        .and_then(|e| e.observation_window.as_deref());
    answered
        .iter()
        .filter_map(|proof| proof["observation_window"].as_str())
        .chain(own)
        .filter_map(parse_window)
        .map(|(_, end)| end)
        .max()
        .or_else(|| {
            answered
                .iter()
                .filter_map(|proof| parse_time_or_date(proof["retrieved_at"].as_str()?))
                .max()
        })
}

fn utc_text(date: time::OffsetDateTime) -> Option<String> {
    date.checked_to_offset(time::UtcOffset::UTC)?
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

/// The map's proofs, and which source each one is about, gathered once for every source.
struct MapIndex<'a> {
    proofs: HashMap<&'a str, &'a serde_json::Value>,
    /// The field listings of discovery runs, by the key of the source in their id.
    listings: HashMap<&'a str, Vec<(&'a str, FieldsetKind)>>,
    /// The proofs of each source's fields, and whether a field that is only documented names them.
    field_proofs: HashMap<&'a str, BTreeMap<&'a str, bool>>,
    /// The windows in which fields of each source were observed, and how many fields in each.
    sightings: HashMap<&'a str, BTreeMap<&'a str, usize>>,
}

impl<'a> MapIndex<'a> {
    fn new(pack: &'a Pack, typed: &'a [Vec<environment::LegacyField>]) -> Self {
        let proofs: HashMap<_, _> = pack
            .data
            .provenance
            .iter()
            .filter(|proof| is_deployment_provenance(proof))
            .filter_map(|proof| Some((proof["id"].as_str()?, proof)))
            .collect();
        let mut listings = HashMap::<_, Vec<_>>::new();
        for &pid in proofs.keys() {
            let mut parts = pid.split(':');
            if let (Some("prov"), Some("api" | "mcp"), Some(_), Some(key), Some(kind), Some(_)) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) {
                let kind = match kind {
                    "fieldset" => FieldsetKind::Main,
                    "kind-fieldset" => FieldsetKind::Kind,
                    _ => continue,
                };
                listings.entry(key).or_default().push((pid, kind));
            }
        }
        let mut field_proofs = HashMap::<_, BTreeMap<_, bool>>::new();
        let mut add = |source: &'a str, pid: &'a str, doc_only: bool| {
            *field_proofs
                .entry(source)
                .or_default()
                .entry(pid)
                .or_default() |= doc_only;
        };
        let mut sightings = HashMap::<_, BTreeMap<_, usize>>::new();
        let mut saw = |source: &'a str, window: &'a str| {
            *sightings
                .entry(source)
                .or_default()
                .entry(window)
                .or_default() += 1;
        };
        for field in typed.iter().flatten() {
            if field_is_observed(field)
                && let Some(window) = &field.observation_window
            {
                saw(&field.source_id, window);
            }
            let doc_only = field.evidence_kind == "documented"
                && field.coverage.as_ref().is_none_or(|c| c.observed.is_none());
            for pid in &field.provenance_ids {
                add(&field.source_id, pid, doc_only);
            }
        }
        for field in &pack.data.fields {
            let doc_only =
                field["evidence_kind"] == "documented" && field["coverage"]["observed"].is_null();
            let ids = field["provenance_ids"].as_array().into_iter().flatten();
            if let Some(source) = field["source_id"].as_str() {
                for pid in ids.filter_map(serde_json::Value::as_str) {
                    add(source, pid, doc_only);
                }
                if let Some(window) = field["observation_window"].as_str()
                    && field["coverage"]["observed"]
                        .as_bool()
                        .unwrap_or(field["evidence_kind"] == "observed")
                {
                    saw(source, window);
                }
            }
        }
        Self {
            proofs,
            listings,
            field_proofs,
            sightings,
        }
    }
}

fn source_listing(
    pack: &Pack,
    index: &MapIndex<'_>,
    source: &environment::LegacySource,
    bound_inventory: Option<&crate::inventory::InventoryState>,
) -> SourceListing {
    let mut source_keys = BTreeSet::new();
    if let Some(key) = source
        .id
        .strip_prefix("env:repo:")
        .or_else(|| source.id.strip_prefix("env:source:"))
    {
        source_keys.insert(key.to_owned());
    }
    let scope = source.selectors.as_ref().and_then(|sel| {
        (sel.repo.is_some() || sel.type_.is_some()).then(|| Scope {
            repo: sel.repo.clone(),
            type_: sel.type_.clone(),
            event: None,
        })
    });
    let canonical_id = scope.as_ref().map(crate::discovery::source_id);
    if let Some(key) = canonical_id
        .as_deref()
        .and_then(|id| id.strip_prefix("env:repo:"))
    {
        source_keys.insert(key.to_owned());
    }
    let source_pids: BTreeSet<&str> = source.provenance_ids.iter().map(String::as_str).collect();
    let no_fields = BTreeMap::new();
    let field_pids = index
        .field_proofs
        .get(source.id.as_str())
        .unwrap_or(&no_fields);
    let linked = source_pids
        .iter()
        .chain(field_pids.keys())
        .filter_map(|pid| {
            let proof = *index.proofs.get(pid)?;
            let doc_only = !source_pids.contains(pid) && field_pids[pid];
            let kind = fieldset_kind_from_meta(proof).or_else(|| {
                (doc_only && is_discovery_canonical_source(proof)).then_some(FieldsetKind::Main)
            })?;
            Some((proof, kind))
        });
    let unlinked = source_keys
        .iter()
        .filter_map(|key| index.listings.get(key.as_str()))
        .flatten()
        .filter(|(pid, _)| !source_pids.contains(pid) && !field_pids.contains_key(pid))
        .map(|&(pid, kind)| (index.proofs[pid], kind));
    let mut latest_partial = None;
    let mut latest_complete_main = None;
    for (proof, kind) in linked.chain(unlinked) {
        let key = provenance_time_key(proof);
        match proof["coverage_status"].as_str() {
            Some("partial") => {
                if latest_partial.is_none_or(|current| key >= current) {
                    latest_partial = Some(key);
                }
            }
            Some("complete" | "observed-only" | "reconciled")
                if kind == FieldsetKind::Main
                    && latest_complete_main.is_none_or(|current| key >= current) =>
            {
                latest_complete_main = Some(key);
            }
            _ => {}
        }
    }
    // An update can drop an unreferenced fieldset record when all returned
    // fields have their own population proofs. Use the same bound history as status.
    if let Some(inv) = bound_inventory
        && let Some(id) = canonical_id.as_deref()
        && source
            .selectors
            .as_ref()
            .is_some_and(environment::discovery_compatible_restrictions)
        && let Some(listing) = inv.latest_field_listing(id)
    {
        let key = Some((Some(listing.end), Some(listing.retrieved)));
        let complete = listing.complete.unwrap_or_else(|| {
            crate::discovery::source_listing_coverage(pack, &source.provenance_ids)
                != crate::discovery::ListingCoverage::Partial
        });
        if complete {
            latest_complete_main = latest_complete_main.max(key);
        } else {
            latest_partial = latest_partial.max(key);
        }
    }
    if let Some(partial_key) = latest_partial {
        return if latest_complete_main.is_some_and(|complete_key| complete_key > partial_key) {
            SourceListing::Complete
        } else {
            SourceListing::Partial
        };
    }
    if latest_complete_main.is_some() {
        return SourceListing::Complete;
    }
    let Some(inv) = bound_inventory else {
        return SourceListing::Unknown;
    };
    let Some(sel) = source.selectors.as_ref() else {
        return SourceListing::Unknown;
    };
    if !environment::discovery_compatible_restrictions(sel) {
        return SourceListing::Unknown;
    }
    let Some(inv_id) = canonical_id.as_deref() else {
        return SourceListing::Unknown;
    };
    let Some(inv_source) = inv.sources.iter().find(|s| s.id == inv_id) else {
        return SourceListing::Unknown;
    };
    let pending_new_source = inv
        .pending_inventory
        .iter()
        .any(|work| work.id == inv_source.id && work.resolution.is_none() && work.new_source);
    let unfinished_run = inv.discovery_runs.iter().any(|run| {
        run.source_ids.contains(&inv_source.id)
            && (run.status != "complete"
                || run.quiet_source_ids.contains(&inv_source.id)
                || (run.mode == crate::inventory::DiscoveryMode::Quick
                    && run.quick_depth == crate::inventory::QuickDepth::SourcesOnly)
                || !inv
                    .packs
                    .iter()
                    .any(|p| p.discovery_run.as_ref() == Some(&run.state_path)))
    });
    if inv_source.expected || pending_new_source || unfinished_run {
        SourceListing::LegacyPending
    } else {
        SourceListing::Unknown
    }
}

fn field_in_measured_batch(measured: &[String], field: &environment::LegacyField) -> bool {
    let field_tag = field.is_tag == Some(true) || field.path.starts_with('#');
    let field_path = field.path.trim_start_matches('#');
    measured.iter().any(|name| {
        let (path, is_tag) = environment::measured_field_identity(name);
        is_tag == field_tag && path == field_path
    })
}

fn skipped_in_newer_run(
    pack: &Pack,
    source: &environment::LegacySource,
    field: &environment::LegacyField,
) -> Option<String> {
    if source.inventory_status == "stale"
        || environment::linked_stale(pack, &source.provenance_ids)
        || source.evidence.as_ref().and_then(|e| e.observed) != Some(true)
    {
        return None;
    }
    let (source_end, source_start, source_retrieved) =
        environment::source_measurement(pack, source)?;
    let source_window = source
        .evidence
        .as_ref()
        .and_then(|e| e.observation_window.as_deref())?;
    let in_batch = source
        .evidence
        .as_ref()
        .and_then(|e| e.measured_fields.as_deref())
        .is_some_and(|measured| field_in_measured_batch(measured, field));
    if in_batch {
        return None;
    }
    let has_measured_batch = source.evidence.as_ref().is_some_and(|e| {
        e.measured_fields.is_some() || e.discovery_depth.as_deref() == Some("sources-only")
    });
    if let Some(field_window) = field.observation_window.as_deref() {
        if let Some((field_start, field_end)) = parse_window(field_window) {
            let field_retrieved =
                environment::field_measurement(pack, field).map(|m| m.retrieved_at);
            let newer = source_end > field_end
                || (has_measured_batch
                    && (source_start > field_start
                        || (source_end == field_end
                            && field_retrieved.is_some_and(|r| source_retrieved > r))));
            newer.then(|| source_window.to_owned())
        } else if has_measured_batch {
            Some(source_window.to_owned())
        } else {
            None
        }
    } else if has_measured_batch {
        Some(source_window.to_owned())
    } else {
        None
    }
}

fn negative_refresh_kind(
    pack: &Pack,
    source: &environment::LegacySource,
    field: &environment::LegacyField,
) -> NegativeRefresh {
    let Some(window) = field.observation_window.as_deref() else {
        return NegativeRefresh::Undated;
    };
    if parse_window(window).is_none() {
        return if window.contains('/') {
            NegativeRefresh::NonUtcWindow
        } else {
            NegativeRefresh::RelativeWindow
        };
    }
    let stale = field.refresh_status.as_deref() == Some("not-reobserved")
        || observation(pack, &field.provenance_ids) == Observation::Stale
        || source.inventory_status == "stale"
        || environment::linked_stale(pack, &source.provenance_ids);
    if stale {
        NegativeRefresh::StaleDated
    } else {
        NegativeRefresh::FreshDated
    }
}

fn scoped_negative_refresh_hint(
    sources: &[&environment::LegacySource],
    fields: &BTreeSet<String>,
) -> Option<String> {
    if sources.is_empty() || fields.is_empty() || fields.len() > 4000 {
        return None;
    }
    if fields
        .iter()
        .any(|field| language::plan::checked_field(field).is_err())
    {
        return None;
    }
    let mut scopes = BTreeSet::<(Option<String>, Option<String>)>::new();
    for source in sources {
        let sel = source.selectors.as_ref()?;
        if !has_repo_or_type(sel) || !environment::discovery_compatible_restrictions(sel) {
            return None;
        }
        let repo_ok = sel
            .repo
            .as_ref()
            .is_none_or(|v| !v.trim().is_empty() && language::plan::checked_text(v).is_ok());
        let type_ok = sel
            .type_
            .as_ref()
            .is_none_or(|v| !v.trim().is_empty() && language::plan::checked_text(v).is_ok());
        if !repo_ok || !type_ok {
            return None;
        }
        scopes.insert((sel.repo.clone(), sel.type_.clone()));
    }
    if scopes.len() != 1 {
        return None;
    }
    let (repo, type_) = scopes.into_iter().next()?;
    let selections = vec![crate::discovery::FieldSelection {
        source: Scope {
            repo,
            type_,
            event: None,
        },
        fields: fields.iter().cloned().collect(),
    }];
    serde_json::to_string(&selections).ok()
}

fn population_fields_hint<'a>(
    sources: impl IntoIterator<Item = &'a environment::LegacySource>,
    fields: &BTreeSet<String>,
) -> Option<String> {
    let valid_fields: Vec<String> = fields
        .iter()
        .filter(|field| language::plan::checked_field(field).is_ok())
        .cloned()
        .collect();
    if valid_fields.is_empty() || valid_fields.len() > 4000 {
        return None;
    }
    let mut scopes = BTreeSet::<(Option<String>, Option<String>)>::new();
    for source in sources {
        let Some(sel) = source.selectors.as_ref() else {
            continue;
        };
        if !environment::discovery_compatible_restrictions(sel) {
            continue;
        }
        let repo_ok = sel
            .repo
            .as_ref()
            .is_none_or(|v| !v.trim().is_empty() && language::plan::checked_text(v).is_ok());
        let type_ok = sel
            .type_
            .as_ref()
            .is_none_or(|v| !v.trim().is_empty() && language::plan::checked_text(v).is_ok());
        if (sel.repo.is_some() || sel.type_.is_some()) && repo_ok && type_ok {
            scopes.insert((sel.repo.clone(), sel.type_.clone()));
        }
    }
    if scopes.is_empty() || scopes.len() > FEW {
        return None;
    }
    let selections: Vec<crate::discovery::FieldSelection> = scopes
        .into_iter()
        .map(|(repo, type_)| crate::discovery::FieldSelection {
            source: Scope {
                repo,
                type_,
                event: None,
            },
            fields: valid_fields.clone(),
        })
        .collect();
    serde_json::to_string(&selections).ok()
}

const AMBIGUOUS_FIELD: &str = "multiple source-specific observations; not interchangeable";

type FieldNamespace<'a> = (
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
);

fn field_namespace(selectors: &environment::Selectors) -> FieldNamespace<'_> {
    (
        selectors.repo.as_deref(),
        selectors.type_.as_deref(),
        selectors.event_family.as_deref(),
        selectors.sourcetype.as_deref(),
    )
}

fn exact_namespace((repo, kind, event, sourcetype): FieldNamespace<'_>, scope: &Scope) -> bool {
    repo == scope.repo.as_deref()
        && kind == scope.type_.as_deref()
        && event.is_none()
        && (sourcetype.is_none() || sourcetype == kind)
}

fn resolve_field_namespace<'a>(
    namespaces: &BTreeSet<FieldNamespace<'a>>,
    scope: &Scope,
) -> Result<Option<FieldNamespace<'a>>, String> {
    if namespaces.len() < 2 {
        return Ok(None);
    }
    let mut exact = namespaces
        .iter()
        .copied()
        .filter(|&namespace| exact_namespace(namespace, scope));
    let multiple_exact = match (exact.next(), exact.next()) {
        (Some(winner), None) => return Ok(Some(winner)),
        (Some(_), Some(_)) => true,
        _ => false,
    };
    let &(repo, kind, event, _) = namespaces.first().expect("competing namespaces");
    let next_action = if namespaces
        .iter()
        .all(|&(r, k, e, _)| (r, k, e) == (repo, kind, event))
    {
        "Select the intended snapshot, or measure the field at the query's own scope."
    } else if multiple_exact {
        "Select the snapshot you intend, or update the other."
    } else {
        "Narrow the query to one of these selectors, or measure the field at the query's own scope."
    };
    let labels = namespaces.iter().map(|&(repo, kind, event, sourcetype)| {
        let label = [
            ("#repo", repo),
            ("#type", kind),
            ("#event_simpleName", event),
            ("@sourcetype", sourcetype),
        ]
        .into_iter()
        .filter_map(|(field, value)| value.map(|value| format!("{field}={}", quote(value))))
        .collect::<Vec<_>>()
        .join(" ");
        if label.is_empty() {
            "unscoped".into()
        } else {
            label
        }
    });
    let labels = first_items(labels, FEW);
    Err(format!("{AMBIGUOUS_FIELD} ({labels}). {next_action}"))
}

/// A single exact repository or type can still select several pairs of both.
fn selects_pairs(r: &Requirement, sources: &[&environment::LegacySource]) -> bool {
    sources.len() > 1
        && r.selection.is_some()
        && r.scope.repo.is_some() != r.scope.type_.is_some()
        && sources.iter().all(|source| {
            source.selectors.as_ref().is_some_and(|s| {
                s.repo.is_some()
                    && s.type_.is_some()
                    && environment::discovery_compatible_restrictions(s)
            })
        })
}

fn event_family_mismatch(selectors: &environment::Selectors, r: &Requirement) -> bool {
    selectors
        .event_family
        .as_deref()
        .is_some_and(|family| !r.event_family_allows(Some(family), false))
}

fn source_matches_requirement(
    source: &environment::LegacySource,
    r: &Requirement,
    strict: bool,
) -> bool {
    let constrained = r.scope.repo.is_some() || r.scope.type_.is_some();
    source.selectors.as_ref().is_some_and(|selectors| {
        (has_repo_or_type(selectors) || !constrained && is_unscoped_view_source(source))
            && r.source_match(source) != Match::No
            && (!strict
                || r.admits_source(selector(selectors, true), selector(selectors, false), true))
            && r.scope
                .repo
                .as_ref()
                .is_none_or(|repo| selectors.repo.as_ref() == Some(repo))
            && r.scope
                .type_
                .as_ref()
                .is_none_or(|kind| selectors.type_.as_ref() == Some(kind))
            && (!r.relaxed_type
                || ((r.scope.type_.is_some()
                    || selectors.type_.is_none()
                    || r.named_type_alternatives().is_some_and(|names| {
                        selector(selectors, false).is_some_and(|kind| names.contain(kind))
                    }))
                    && selectors.event_family.is_none()
                    && environment::distinct_sourcetype(selectors).is_none()))
            && (!r.relaxed_event || selectors.event_family.is_none())
    })
}

fn names_scope(source: &environment::LegacySource, scope: &Scope) -> bool {
    match (&scope.repo, &scope.type_) {
        (None, None) => true,
        (repo, type_) => source.selectors.as_ref().is_some_and(|s| {
            has_repo_or_type(s)
                && (repo.is_some() && &s.repo == repo
                    || type_
                        .as_ref()
                        .is_some_and(|kind| mapped_type(source, kind) == Some(true)))
        }),
    }
}

fn source_overlaps_scope(source: &environment::LegacySource, scope: &Scope) -> bool {
    // Broader source measurements and kind facets still apply to narrowed queries.
    let constrained = scope.repo.is_some() || scope.type_.is_some();
    source.selectors.as_ref().is_some_and(|selectors| {
        (has_repo_or_type(selectors) || !constrained && is_unscoped_view_source(source))
            && selectors
                .repo
                .as_ref()
                .zip(scope.repo.as_ref())
                .is_none_or(|(stored, query)| stored == query)
            && scope
                .type_
                .as_ref()
                .is_none_or(|kind| mapped_type(source, kind) != Some(false))
    })
}

fn requirement_path_matches(path: &str, r: &Requirement, strict: bool) -> bool {
    let required = r.field.trim_start_matches('#');
    let stored = path.trim_start_matches('#');
    stored == required
        || strict
            && r.array
            && required.ends_with("[]")
            && indexed_member(stored, required) == Some("")
}

fn field_matches_requirement(
    field: &environment::LegacyField,
    r: &Requirement,
    strict: bool,
) -> bool {
    field
        .is_tag
        .or_else(|| (!field.path.starts_with('#')).then_some(false))
        == Some(r.field.starts_with('#'))
        && requirement_path_matches(&field.path, r, strict)
}

fn supplies_array_shape(f: &environment::LegacyField, r: &Requirement, strict: bool) -> bool {
    f.is_array == Some(true)
        || f.is_array.is_none() && f.data_type == "array"
        || strict
            && r.field.ends_with("[]")
            && f.is_array.is_none()
            && f.data_type == "unknown"
            && f.evidence_kind == "observed"
            && f.coverage.as_ref().and_then(|c| c.observed) == Some(true)
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Presence {
    Stale,
    Missing,
    Partial,
    Observed,
}

fn field_is_observed(field: &environment::LegacyField) -> bool {
    field
        .coverage
        .as_ref()
        .and_then(|c| c.observed)
        .unwrap_or(field.evidence_kind == "observed")
}

fn pack_field_presence(
    p: &Pack,
    f: &environment::LegacyField,
    source: &environment::LegacySource,
    accept_partial: bool,
) -> (Presence, String) {
    let historical = f.refresh_status.as_deref() == Some("not-reobserved");
    let field_observed = field_is_observed(f);
    let source_observed = matches!(
        source.inventory_status.as_str(),
        "inventoried" | "observed-only" | "reconciled"
    ) && source.evidence.as_ref().and_then(|e| e.observed) != Some(false);
    let field_evidence = observation(p, &f.provenance_ids);
    let source_evidence = observation(p, &source.provenance_ids);
    let stale = historical
        || source.inventory_status == "stale"
        || field_evidence == Observation::Stale
        || source_evidence == Observation::Stale;
    let partial_applicable = accept_partial && !stale && field_observed && source_observed;
    let field_partial = if partial_applicable && field_evidence == Observation::Missing {
        partial_observation(p, &f.provenance_ids)
    } else {
        None
    };
    let source_partial = if partial_applicable && source_evidence == Observation::Missing {
        partial_observation(p, &source.provenance_ids)
    } else {
        None
    };
    let accepted_partial = partial_applicable
        && (field_evidence == Observation::Qualified || field_partial.is_some())
        && (source_evidence == Observation::Qualified
            || (source.evidence.as_ref().and_then(|e| e.observed) == Some(true)
                && source_partial.is_some()))
        && (field_evidence != Observation::Qualified || source_evidence != Observation::Qualified);
    let observed = field_observed
        && source_observed
        && ((field_evidence == Observation::Qualified
            && source_evidence == Observation::Qualified)
            || accepted_partial);
    if historical {
        (Presence::Stale, "historical; not re-observed".into())
    } else if source.inventory_status == "stale" {
        (Presence::Stale, "source marked stale".into())
    } else if stale {
        (Presence::Stale, "observation evidence marked stale".into())
    } else if accepted_partial {
        let mut details = Vec::new();
        if field_evidence != Observation::Qualified {
            details.push(format!(
                "field {}",
                field_partial.expect("accepted field coverage")
            ));
        }
        if source_evidence != Observation::Qualified {
            details.push(format!(
                "source {}",
                source_partial.expect("accepted source coverage")
            ));
        }
        (
            Presence::Partial,
            format!(
                "observed with accepted partial coverage; {}",
                details.join("; ")
            ),
        )
    } else if observed {
        (Presence::Observed, "observed in a bounded sample".into())
    } else if !source_observed {
        (
            Presence::Missing,
            "source has no current observed evidence".into(),
        )
    } else if f.evidence_kind == "documented"
        && f.coverage.as_ref().is_none_or(|c| c.observed.is_none())
    {
        (
            Presence::Missing,
            "listed field namespace; population not measured".into(),
        )
    } else if !field_observed {
        (
            Presence::Missing,
            "not observed in the selected sample".into(),
        )
    } else {
        let missing = match (
            field_evidence == Observation::Qualified,
            source_evidence == Observation::Qualified,
        ) {
            (false, true) => "field",
            (true, false) => "source",
            _ => "field and source",
        };
        (
            Presence::Missing,
            format!(
                "no qualifying deployment observation provenance for {missing}; requires source_type ngsiem-api, mcp-observation, or console-export and coverage_status complete, observed-only, or reconciled"
            ),
        )
    }
}

// An exact logical record can contradict membership. Otherwise a single
// current direct member of this source suffices, in either storage order.
fn preferred_array_field<'a>(
    pack: &Pack,
    r: &Requirement,
    source: &environment::LegacySource,
    fields: impl Iterator<Item = &'a environment::LegacyField>,
    accept_partial: bool,
) -> Option<(&'a environment::LegacyField, bool)> {
    fields
        .map(|f| {
            let (presence, _) = pack_field_presence(pack, f, source, accept_partial);
            let exact = requirement_path_matches(&f.path, r, false);
            let authoritative = exact
                && (f.is_array == Some(false)
                    || !matches!(f.data_type.as_str(), "unknown" | "array")
                    || presence == Presence::Stale
                    || f.coverage.as_ref().and_then(|c| c.observed) == Some(false));
            let positive = supplies_array_shape(f, r, true) && presence >= Presence::Partial;
            (
                (authoritative, positive, presence, exact, &f.path),
                (f, positive),
            )
        })
        .max_by(|(a, _), (b, _)| a.cmp(b))
        .map(|(_, field)| field)
}

fn normalized_map_path<'a>(path: &'a str, tag: bool) -> Cow<'a, str> {
    if !path.contains('[') {
        if !tag {
            return Cow::Borrowed(path.trim_start_matches('#'));
        }
        if path.starts_with('#') && !path[1..].starts_with('#') {
            return Cow::Borrowed(path);
        }
    }
    Cow::Owned(map_path(path, tag))
}

struct FieldFilter<'a> {
    lenient: bool,
    exact_trimmed: HashSet<&'a str>,
    array_reqs: Vec<&'a str>,
    needed_map_paths: HashSet<String>,
    array_map_reads: Vec<String>,
    doc_parent_prefixes: HashSet<String>,
}

impl<'a> FieldFilter<'a> {
    fn new(
        reads: &'a [Requirement],
        bare_comparisons: &[(&Filter, language::parser::BareComparison)],
        colons: &'a [ColonRead],
        star_names: impl Iterator<Item = &'a str>,
        lenient: bool,
    ) -> Self {
        let mut exact_trimmed = HashSet::with_capacity(reads.len());
        exact_trimmed.extend(star_names.map(|field| field.trim_start_matches('#')));
        let mut array_reqs_set = HashSet::new();
        let mut needed_map_paths = HashSet::new();
        let mut array_map_set = HashSet::new();
        let mut doc_parent_prefixes = HashSet::new();

        exact_trimmed.extend(colons.iter().map(|colon| colon.read.field.as_str()));

        for r in reads {
            let trimmed = r.field.trim_start_matches('#');
            exact_trimmed.insert(trimmed);
            if r.array && trimmed.ends_with("[]") {
                array_reqs_set.insert(trimmed);
            }
            let read = map_path(&r.field, r.field.starts_with('#'));
            for (idx, byte) in read.bytes().enumerate() {
                if byte == b'.' || byte == b'[' {
                    doc_parent_prefixes.insert(read[..idx].to_owned());
                }
            }
            if lenient {
                if read.ends_with("[]") {
                    array_map_set.insert(read.clone());
                }
                needed_map_paths.insert(read);
            }
        }
        if lenient {
            for (_, bare) in bare_comparisons {
                if language::validate::field_shaped(&bare.word) {
                    needed_map_paths.insert(bare.word.clone());
                }
            }
        }
        Self {
            lenient,
            exact_trimmed,
            array_reqs: array_reqs_set.into_iter().collect(),
            needed_map_paths,
            array_map_reads: array_map_set.into_iter().collect(),
            doc_parent_prefixes,
        }
    }

    fn matches(&self, value: &serde_json::Value) -> bool {
        let Some(raw_path) = value.get("path").and_then(serde_json::Value::as_str) else {
            return false;
        };
        self.matches_field(
            raw_path,
            value.get("is_tag").and_then(serde_json::Value::as_bool),
            value
                .get("evidence_kind")
                .and_then(serde_json::Value::as_str),
            value.get("data_type").and_then(serde_json::Value::as_str),
        )
    }
    fn matches_field(
        &self,
        raw_path: &str,
        is_tag: Option<bool>,
        evidence: Option<&str>,
        data_type: Option<&str>,
    ) -> bool {
        let trimmed = raw_path.trim_start_matches('#');
        if self.exact_trimmed.contains(trimmed) {
            return true;
        }
        if !self.array_reqs.is_empty()
            && trimmed.contains('[')
            && self
                .array_reqs
                .iter()
                .any(|req| indexed_member(trimmed, req) == Some(""))
        {
            return true;
        }
        let document_container =
            evidence == Some("documented") && matches!(data_type, Some("object" | "array"));
        if !self.lenient && !document_container {
            return false;
        }
        let tag = is_tag == Some(true) || raw_path.starts_with('#');
        let norm = normalized_map_path(raw_path, tag);
        if self.needed_map_paths.contains(norm.as_ref()) {
            return true;
        }
        if !self.array_map_reads.is_empty()
            && self
                .array_map_reads
                .iter()
                .any(|read| path_contains(read, norm.as_ref()))
        {
            return true;
        }
        document_container && self.doc_parent_prefixes.contains(norm.as_ref())
    }
}

/// An index over the immutable explicit map shared by successive JSONL requests.
/// The active inventory can change between requests and must be read separately.
#[doc(hidden)]
pub struct CheckBatch<'a> {
    pack: &'a Pack,
    fields: OnceCell<FieldPaths<'a>>,
    names: OnceCell<ListedNames<'a>>,
    proofs: OnceCell<MapIndex<'a>>,
}

impl<'a> CheckBatch<'a> {
    pub fn new(pack: &'a Pack) -> Self {
        Self {
            pack,
            fields: OnceCell::new(),
            names: OnceCell::new(),
            proofs: OnceCell::new(),
        }
    }

    fn field_paths(&self) -> &FieldPaths<'a> {
        self.fields.get_or_init(|| FieldPaths::new(self.pack))
    }
}

struct FieldPaths<'a> {
    paths: Vec<(&'a str, usize)>,
    sources: HashSet<&'a str>,
}

impl<'a> FieldPaths<'a> {
    fn new(pack: &'a Pack) -> Self {
        let mut paths = Vec::with_capacity(pack.data.fields.len());
        let mut sources = HashSet::new();
        for (i, field) in pack.data.fields.iter().enumerate() {
            if let Some(path) = field["path"].as_str() {
                paths.push((path.trim_start_matches('#'), i));
            }
            if let Some(source) = field["source_id"].as_str() {
                sources.insert(source);
            }
        }
        paths.sort_unstable();
        Self { paths, sources }
    }

    fn lookup(&self, name: &str) -> &[(&'a str, usize)] {
        let name = name.trim_start_matches('#');
        let start = self.paths.partition_point(|&(path, _)| path < name);
        let rest = &self.paths[start..];
        &rest[..rest.partition_point(|&(path, _)| path == name)]
    }

    fn candidates(&self, filter: &FieldFilter<'_>) -> Option<Vec<usize>> {
        // Logical array reads can match many different concrete subscripts.
        let normalized = filter
            .needed_map_paths
            .iter()
            .chain(&filter.doc_parent_prefixes);
        if !filter.array_reqs.is_empty()
            || !filter.array_map_reads.is_empty()
            || normalized.clone().any(|name| name.contains('['))
        {
            return None;
        }
        let mut rows = Vec::new();
        for name in filter
            .exact_trimmed
            .iter()
            .copied()
            .chain(normalized.map(String::as_str))
        {
            rows.extend(self.lookup(name).iter().map(|&(_, i)| i));
        }
        // Restore pack order, retaining distinct records for the same name.
        rows.sort_unstable();
        rows.dedup();
        Some(rows)
    }
}

struct DecodedPack<'a> {
    typed: &'a [Vec<environment::LegacyField>],
    pack: &'a Pack,
    sources: Vec<environment::LegacySource>,
    fields: Vec<environment::LegacyField>,
    sources_with_fields: HashSet<&'a str>,
    types_absent: HashSet<String>,
}

impl<'a> DecodedPack<'a> {
    fn with_sources(pack: &'a Pack, typed: &'a [Vec<environment::LegacyField>]) -> Self {
        Self {
            typed,
            pack,
            sources: pack
                .data
                .sources
                .iter()
                .filter_map(|value| {
                    <environment::LegacySource as serde::Deserialize>::deserialize(value).ok()
                })
                .collect(),
            fields: Vec::new(),
            sources_with_fields: HashSet::new(),
            types_absent: HashSet::new(),
        }
    }

    fn decode_needed_fields(
        &mut self,
        filter: &FieldFilter<'_>,
        batch: Option<&'a CheckBatch<'_>>,
    ) {
        self.fields.clear();
        self.sources_with_fields.clear();
        for field in self.typed.iter().flatten() {
            self.sources_with_fields.insert(&field.source_id);
            if filter.matches_field(
                &field.path,
                field.is_tag,
                Some(&field.evidence_kind),
                Some(&field.data_type),
            ) {
                self.fields.push(field.clone());
            }
        }
        let mut decode = |value: &serde_json::Value| {
            if filter.matches(value)
                && let Ok(field) =
                    <environment::LegacyField as serde::Deserialize>::deserialize(value)
            {
                self.fields.push(field);
            }
        };
        if let Some(paths) = batch
            .filter(|b| std::ptr::eq(b.pack, self.pack))
            .map(CheckBatch::field_paths)
            && let Some(rows) = paths.candidates(filter)
        {
            self.sources_with_fields
                .extend(paths.sources.iter().copied());
            for i in rows {
                decode(&self.pack.data.fields[i]);
            }
        } else {
            for value in &self.pack.data.fields {
                if let Some(sid) = value.get("source_id").and_then(serde_json::Value::as_str) {
                    self.sources_with_fields.insert(sid);
                }
                decode(value);
            }
        }
        self.types_absent.clear();
        let mut present = HashSet::new();
        let mut absent = HashSet::new();
        for field in &self.fields {
            if field.path.trim_start_matches('#') == "type"
                && (field.path.starts_with('#') || field.is_tag == Some(true))
            {
                match (
                    field
                        .coverage
                        .as_ref()
                        .and_then(|coverage| coverage.observed),
                    field.observation_window.as_deref(),
                ) {
                    (Some(true), _) => {
                        present.insert(field.source_id.as_str());
                    }
                    (Some(false), Some(window)) => {
                        absent.insert((field.source_id.as_str(), window));
                    }
                    _ => {}
                }
            }
        }
        if !absent.is_empty() {
            self.types_absent.extend(
                self.sources
                    .iter()
                    .filter(|source| {
                        !present.contains(source.id.as_str())
                            && type_facet(source).is_none()
                            && source
                                .evidence
                                .as_ref()
                                .and_then(|e| e.observation_window.as_deref())
                                .is_some_and(|window| {
                                    absent.contains(&(source.id.as_str(), window))
                                })
                    })
                    .map(|source| source.id.clone()),
            );
        }
    }

    fn has_fields(&self, source_id: &str) -> bool {
        self.sources_with_fields.contains(source_id)
    }
}

fn query_observation_basis<'a>(
    r: &Requirement,
    packs: &[&'a DecodedPack<'_>],
    evidence: Option<GroundingEvidence<'_>>,
    context: &Context,
    own_query: Option<&str>,
    winning_namespace: &mut Option<FieldNamespace<'a>>,
) -> Result<Option<String>, String> {
    let strict = context.require_observed;
    let broad_repo_query = !strict
        && r.scope.repo.is_some()
        && r.scope.type_.is_none()
        && !r.relaxed_type
        && r.in_selector.get().is_none()
        && !r.array;
    let mut namespaces = BTreeSet::new();
    let mut absent_array_namespaces = BTreeSet::new();
    let mut contradictions = Vec::new();
    let mut contradicted_types = BTreeSet::new();
    let mut typed_sources = BTreeMap::<String, String>::new();
    let mut active_contradiction = false;
    let mut each_source = r.filtered_sources();
    for decoded in packs {
        let pack = decoded.pack;
        let sources = decoded
            .sources
            .iter()
            .filter(|source| {
                source_overlaps_scope(source, &r.scope)
                    && r.source_match(source) != Match::No
                    && names_scope(source, &r.scope)
                    && (!strict
                        || source.selectors.as_ref().is_some_and(|s| {
                            r.admits_source(selector(s, true), selector(s, false), false)
                        }))
            })
            .collect::<Vec<_>>();
        each_source |= selects_pairs(r, &sources);
        let fields = decoded
            .fields
            .iter()
            .filter(|field| {
                field_matches_requirement(field, r, strict)
                    && sources.iter().any(|source| source.id == field.source_id)
            })
            .collect::<Vec<_>>();
        let mut provenance_ids = BTreeSet::new();
        let mut windows = Vec::new();
        let mut contradicted = false;
        let mut snapshot_bound = false;
        let mut statement_date = None;
        let statement_index = OnceCell::new();
        let map_date = environment::parse_time(&pack.created_at).ok();
        let mut dates = Vec::new();
        for source in &sources {
            if broad_repo_query
                && source_matches_requirement(source, r, strict)
                && let Some(selectors) = &source.selectors
                && !event_family_mismatch(selectors, r)
                && selectors.repo == r.scope.repo
                && let Some(kind) = &selectors.type_
                && environment::distinct_sourcetype(selectors).is_none()
            {
                let typed_id = crate::discovery::source_id(&Scope {
                    repo: selectors.repo.clone(),
                    type_: Some(kind.clone()),
                    event: None,
                });
                typed_sources
                    .entry(typed_id)
                    .or_insert_with(|| kind.clone());
            }
            let source_fields = fields
                .iter()
                .copied()
                .filter(|field| field.source_id == source.id)
                .collect::<Vec<_>>();
            let measured_absent = source
                .evidence
                .as_ref()
                .and_then(|e| e.measured_fields.as_ref())
                .is_some_and(|measured| {
                    measured.iter().any(|name| {
                        if name == &r.field {
                            return !source_fields
                                .iter()
                                .any(|f| requirement_path_matches(&f.path, r, false));
                        }
                        strict
                            && r.array
                            && source_fields.is_empty()
                            && name.starts_with('#') == r.field.starts_with('#')
                            && requirement_path_matches(name, r, true)
                    })
                });
            if (!source_fields.is_empty() || strict && r.array && measured_absent)
                && source_matches_requirement(source, r, strict)
                && let Some(selectors) = &source.selectors
                && (!strict || !event_family_mismatch(selectors, r))
            {
                let namespace = field_namespace(selectors);
                namespaces.insert(namespace);
                if strict && r.array && measured_absent {
                    absent_array_namespaces.insert(namespace);
                }
            }
            if evidence.is_none() {
                continue;
            }
            let source_evidence = observation(pack, &source.provenance_ids);
            let source_negative = source.inventory_status == "stale"
                || source
                    .evidence
                    .as_ref()
                    .and_then(|evidence| evidence.observed)
                    == Some(false)
                || source_evidence == Observation::Stale;
            let positive_member = strict
                && r.array
                && source_fields.len() > 1
                && preferred_array_field(
                    pack,
                    r,
                    source,
                    source_fields.iter().copied(),
                    context.accept_partial_coverage,
                )
                .is_some_and(|(_, positive)| positive);
            let negative_fields = source_fields
                .into_iter()
                .filter(|_| !positive_member)
                .filter(|field| {
                    field.refresh_status.as_deref() == Some("not-reobserved")
                        || field
                            .coverage
                            .as_ref()
                            .and_then(|coverage| coverage.observed)
                            == Some(false)
                        || observation(pack, &field.provenance_ids) == Observation::Stale
                })
                .collect::<Vec<_>>();
            if source_negative || !negative_fields.is_empty() || measured_absent {
                contradicted = true;
                if let Some(kind) = source
                    .selectors
                    .as_ref()
                    .and_then(|selectors| selectors.type_.as_ref())
                {
                    contradicted_types.insert(kind.clone());
                }
                if source_negative || measured_absent {
                    let measured = environment::source_measurement(pack, source);
                    dates.extend(measured);
                    let undated = source.inventory_status == "stale"
                        || environment::linked_stale(pack, &source.provenance_ids)
                        || measured.is_none();
                    if undated {
                        snapshot_bound = true;
                        statement_date = statement_date.max(map_date);
                    }
                    provenance_ids.extend(source.provenance_ids.iter().cloned());
                    windows.extend(
                        source
                            .evidence
                            .as_ref()
                            .and_then(|evidence| evidence.observation_window.clone()),
                    );
                }
                for field in negative_fields {
                    let measured = environment::field_measurement(pack, field).map(|m| m.key());
                    dates.extend(measured);
                    let undated = field.refresh_status.as_deref() == Some("not-reobserved")
                        || environment::linked_stale(pack, &field.provenance_ids)
                        || measured.is_none();
                    if undated {
                        snapshot_bound = true;
                        let date = map_date.map(|clock| {
                            statement_index
                                .get_or_init(|| environment::PackIndex::new(pack))
                                .field_statement_date(field, clock, measured.is_some())
                                .map_or(clock, |(at, _)| at)
                        });
                        statement_date = statement_date.max(date);
                    }
                    provenance_ids.extend(field.provenance_ids.iter().cloned());
                    windows.extend(field.observation_window.clone());
                }
            }
        }
        if contradicted {
            active_contradiction |= evidence
                .and_then(|e| e.active_pack)
                .is_some_and(|active| active.content_digest == pack.content_digest);
            if snapshot_bound {
                dates.clear();
            }
            contradictions.push((pack, provenance_ids, windows, dates, statement_date));
        }
    }
    if strict {
        // The caller checks each selected source of a single map.
        if !each_source || packs.len() > 1 || namespaces.len() <= 1 {
            *winning_namespace = resolve_field_namespace(&namespaces, &r.scope)?;
        }
    } else if namespaces.len() > 1 {
        return Err(AMBIGUOUS_FIELD.into());
    }
    if !active_contradiction
        && !absent_array_namespaces.is_empty()
        && winning_namespace.is_none_or(|winner| absent_array_namespaces.contains(&winner))
    {
        return Err("query-supplied; not measured in selected pack".into());
    }
    let Some(evidence) = evidence else {
        return Ok(None);
    };
    if broad_repo_query && let Some(inventory) = evidence.inventory {
        for source in &inventory.sources {
            if source.selectors.repo == r.scope.repo
                && let Some(kind) = &source.selectors.type_
                && source.selectors.event.is_none()
            {
                typed_sources
                    .entry(source.id.clone())
                    .or_insert_with(|| kind.clone());
            }
        }
    }
    let source_id = crate::discovery::source_id(&r.scope);
    let mut matching = false;
    for observation in evidence
        .query_observations
        .iter()
        .chain(evidence.captured_observations)
        .filter(|observation| {
            observation.source_id == source_id
                && (!strict
                    || !r.uncertain_source
                        && !r.selection.as_ref().is_some_and(|test| test.opens_sources())
                        && r.admits_source(r.scope.repo.as_deref(), r.scope.type_.as_deref(), true)
                        && r.event_family_allows(observation.event_family.as_deref(), true)
                    // The rows of this very query passed its event filters.
                    || own_query == Some(observation.query_sha256.as_str()))
                && r.target
                    .as_ref()
                    .is_some_and(|target| target == &observation.environment.view)
                && !r.array
        })
    {
        if r.uncertain_source && is_builtin_field(&r.field) {
            return Ok(Some("language-built-in".into()));
        }
        let Some(field) = observation
            .fields
            .iter()
            .find(|field| field.field == r.field)
        else {
            continue;
        };
        matching = true;
        if contradictions
            .iter()
            .all(|(pack, ids, windows, dates, statement_date)| {
                measurement_precedes_observation(
                    pack,
                    ids,
                    windows,
                    dates,
                    *statement_date,
                    observation,
                )
            })
        {
            return Ok(Some(format!(
                "{}; id={}; positive_rows={}; retrieved_at={}; observation_window={}/{}",
                if observation.caller_assertion
                    == crate::inventory::QueryResultAssertion::ClientHookCapture
                {
                    "captured search observation"
                } else {
                    "caller-attested query observation"
                },
                observation.id,
                field.positive_rows,
                observation.retrieved_at,
                observation.start,
                observation.end
            )));
        }
    }
    if broad_repo_query && !typed_sources.is_empty() {
        for observation in evidence
            .query_observations
            .iter()
            .chain(evidence.captured_observations)
        {
            let Some(kind) = typed_sources.get(&observation.source_id) else {
                continue;
            };
            if !r
                .target
                .as_ref()
                .is_some_and(|target| target == &observation.environment.view)
                || !observation
                    .event_family
                    .as_deref()
                    .is_none_or(|family| r.event_family_allows(Some(family), false))
            {
                continue;
            }
            let Some(field) = observation
                .fields
                .iter()
                .find(|field| field.field == r.field)
            else {
                continue;
            };
            if namespaces
                .iter()
                .any(|&(_, ns_kind, _, _)| ns_kind.is_some_and(|k| k != kind.as_str()))
            {
                continue;
            }
            matching = true;
            if contradicted_types
                .iter()
                .all(|contradicted_kind| contradicted_kind == kind)
                && contradictions
                    .iter()
                    .all(|(pack, ids, windows, dates, statement_date)| {
                        measurement_precedes_observation(
                            pack,
                            ids,
                            windows,
                            dates,
                            *statement_date,
                            observation,
                        )
                    })
            {
                return Ok(Some(format!(
                    "{}; observed on #type={} only, not every type; id={}; positive_rows={}; retrieved_at={}; observation_window={}/{}",
                    if observation.caller_assertion
                        == crate::inventory::QueryResultAssertion::ClientHookCapture
                    {
                        "captured search observation"
                    } else {
                        "caller-attested query observation"
                    },
                    quote(kind),
                    observation.id,
                    field.positive_rows,
                    observation.retrieved_at,
                    observation.start,
                    observation.end
                )));
            }
        }
    }
    if active_contradiction || (matching && !contradictions.is_empty()) {
        Err("stale, not-reobserved or nonobserved pack measurement remains authoritative; query observation is absent, older or cannot be ordered after that measurement".into())
    } else {
        Ok(None)
    }
}

fn measurement_precedes_observation(
    pack: &Pack,
    ids: &BTreeSet<String>,
    windows: &[String],
    dates: &[environment::MeasurementKey],
    statement_date: Option<time::OffsetDateTime>,
    observation: &QueryObservation,
) -> bool {
    let Ok(start) = environment::parse_time(&observation.start) else {
        return false;
    };
    // The window that ends later wins, as when two maps are merged. The result has to stand against
    // each measurement.
    if !dates.is_empty() {
        let (Ok(end), Ok(retrieved)) = (
            environment::parse_time(&observation.end),
            environment::parse_time(&observation.retrieved_at),
        ) else {
            return false;
        };
        let search = (end, start, retrieved);
        return dates.iter().all(|&measured| {
            measured < search
                || environment::one_saw_more((search, Some(true)), (measured, Some(false)))
        });
    }
    let Ok(created) = environment::parse_time(&pack.created_at) else {
        return false;
    };
    if statement_date.unwrap_or(created) >= start {
        return false;
    }
    let window_before = |window: &str, before| {
        window.split_once('/').is_some_and(|(from, to)| {
            matches!((environment::parse_time(from), environment::parse_time(to)), (Ok(from), Ok(to)) if from < to && to <= before)
        })
    };
    if windows.iter().any(|window| !window_before(window, start)) {
        return false;
    }
    let mut measured = false;
    for provenance in &pack.data.provenance {
        if !provenance["id"].as_str().is_some_and(|id| ids.contains(id))
            || !matches!(
                provenance["source_type"].as_str(),
                Some("ngsiem-api" | "mcp-observation" | "console-export")
            )
        {
            continue;
        }
        measured = true;
        let Some(retrieved) = provenance["retrieved_at"]
            .as_str()
            .and_then(|retrieved| environment::parse_time(retrieved).ok())
        else {
            return false;
        };
        if retrieved > created
            || retrieved >= start
            || provenance["observation_window"]
                .as_str()
                .is_some_and(|window| !window_before(window, retrieved))
        {
            return false;
        }
    }
    measured
}

fn partial_observation(pack: &Pack, ids: &[String]) -> Option<String> {
    pack.data.provenance.iter().find_map(|evidence| {
        (evidence["id"]
            .as_str()
            .is_some_and(|id| ids.iter().any(|candidate| candidate == id))
            && matches!(
                evidence["source_type"].as_str(),
                Some("ngsiem-api" | "mcp-observation" | "console-export")
            )
            && evidence["coverage_status"] == "partial")
            .then(|| {
                format!(
                    "retrieved_at={} observation_window={}",
                    evidence["retrieved_at"].as_str().unwrap_or("not recorded"),
                    evidence["observation_window"]
                        .as_str()
                        .unwrap_or("not recorded")
                )
            })
    })
}

pub fn recipe_catalog() -> serde_json::Value {
    serde_json::json!([
        {"id":"events","use":"Filter and project events; explicit earliest row cap"},
        {"id":"count-events","use":"Count matching events"},
        {"id":"count-by","use":"Count events per key combination"},
        {"id":"distinct","use":"Explicit exact or estimated cardinality"},
        {"id":"top-values","use":"Rank grouped values, with execution-cap warning"},
        {"id":"threshold","use":"Filter groups by an event-count threshold"},
        {"id":"pivot","use":"Literal entity pivot, including literal asterisks"},
        {"id":"join-pivot","use":"Explicit join keys, match count and row caps"},
        {"id":"sequence","use":"Named, linked filter queries within an explicit duration"}
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_notices_replay_retained_capture_once_and_reject_corruption() {
        use crate::capability::{CapabilityEvidence, CapabilityRun, CaseId, QUALIFICATION_CALLS};
        use serde_json::json;
        let environment = EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "synthetic".into(),
        };
        let start = "2026-01-01T00:00:00Z";
        let settled = "2026-01-01T00:00:01Z";
        let host = serde_json::to_vec(&json!({"schema_version":1,"environment":environment,
            "session_id":"synthetic-session","verified_at":start,
            "mechanism":"provider-enforced-search-lifetime","max_search_seconds":1,
            "capability_reference":"Synthetic reference","verification_evidence":"Synthetic fixture"})).unwrap();
        let mut run = CapabilityRun::prepare(
            environment.clone(),
            "synthetic-auth".into(),
            "synthetic-session".into(),
            vec![CaseId::ArrayUnion],
            &host,
            1,
            10,
            start,
            0,
        )
        .unwrap();
        let reservation = run
            .dispatch(
                CaseId::ArrayUnion,
                "synthetic-auth",
                "synthetic-session",
                start,
            )
            .unwrap()
            .reservation
            .clone();
        let raw = br#"{"result":[{"out[0]":1,"out[1]":2,"out[2]":3}]}"#;
        let report = serde_json::to_vec(&json!({"schema_version":1,"environment":environment,
            "session_id":"synthetic-session","attempt_id":reservation.id,"arguments":reservation.arguments,
            "termination":"completed","recorded_at":settled,"result_sha256":crate::sha256_hex(raw),
            "evidence":"Synthetic terminal report"})).unwrap();
        run.submit(
            &reservation.id,
            "synthetic-auth",
            Some(raw),
            &report,
            settled,
            settled,
        )
        .unwrap();
        let pipeline = language::parser::parse(
            "array:union(items,as=out)|array:union(out,as=again)|array:union(again,as=last)",
        )
        .unwrap();
        for valid in [true, false] {
            if !valid {
                run.attempts[0].capture.as_mut().unwrap().sha256 = "0".repeat(64);
            }
            QUALIFICATION_CALLS.with(|calls| calls.set(0));
            let diagnostics = target_requirements(
                &pipeline,
                Some(&environment),
                Some(CapabilityEvidence {
                    runs: std::slice::from_ref(&run),
                    environment: &environment,
                    execution_context_id: Some("synthetic-auth"),
                    now: settled,
                }),
            );
            assert_eq!(QUALIFICATION_CALLS.with(|calls| calls.get()), 1);
            assert_eq!(
                diagnostics.iter().any(|d| d.code == "CQL_TARGET_OBSERVED"),
                valid
            );
            assert_eq!(
                diagnostics
                    .iter()
                    .any(|d| d.code == "CQL_TARGET_REQUIREMENT"),
                !valid
            );
        }
    }

    #[test]
    fn target_notices_qualify_each_eligible_case_once_including_absence_and_errors() {
        use crate::capability::{CapabilityEvidence, QUALIFICATION_CALLS};
        let environment = EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "synthetic".into(),
        };
        let calls = "array:union(items,as=out) | array:intersection(items,as=out) | array:reduceRow(items,var=x,function=sum(x),as=out) | array:reduceColumn(items,var=x,function=sum(x),as=out)";
        let pipeline = language::parser::parse(&format!("{calls} | {calls}")).unwrap();
        for now in ["2026-01-01T00:00:00Z", "invalid-time"] {
            QUALIFICATION_CALLS.with(|calls| calls.set(0));
            let diagnostics = target_requirements(
                &pipeline,
                Some(&environment),
                Some(CapabilityEvidence {
                    runs: &[],
                    environment: &environment,
                    execution_context_id: Some("synthetic-auth"),
                    now,
                }),
            );
            assert_eq!(QUALIFICATION_CALLS.with(|calls| calls.get()), 4);
            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.code == "CQL_TARGET_REQUIREMENT")
            );
            assert!(diagnostics.iter().all(|d| d.code != "CQL_TARGET_OBSERVED"));
        }
        QUALIFICATION_CALLS.with(|calls| calls.set(0));
        let pipeline = language::parser::parse(
            "math:sqrt(value,as=root) | array:union(items) | join(query={array:union(items,as=out)},field=host,view=other)",
        ).unwrap();
        target_requirements(
            &pipeline,
            Some(&environment),
            Some(CapabilityEvidence {
                runs: &[],
                environment: &environment,
                execution_context_id: Some("synthetic-auth"),
                now: "2026-01-01T00:00:00Z",
            }),
        );
        assert_eq!(QUALIFICATION_CALLS.with(|calls| calls.get()), 0);
    }

    #[test]
    fn uncredited_fields_use_positive_exact_names_without_the_quick_lead_cap() {
        let fields = [
            FieldObservation {
                field: "#action".into(),
                positive_rows: 1,
                value_shapes: vec![],
            },
            FieldObservation {
                field: "user".into(),
                positive_rows: 0,
                value_shapes: vec![],
            },
        ];
        let query =
            "#repo=sample action=* | user=* | sort(user) | select([#action, user, @timestamp])";
        assert_eq!(
            uncredited_observation_fields(query, &fields).unwrap(),
            ["action", "user"]
        );

        let names = (0..1001)
            .map(|i| format!("field_{i:04}"))
            .collect::<Vec<_>>();
        let wide_query = format!("#repo=sample | select([{}])", names.join(", "));
        assert_eq!(
            unverified_leads(&wide_query).unwrap_err().code,
            "CQL_LEAD_BUDGET"
        );
        assert_eq!(
            uncredited_observation_fields(&wide_query, &[]).unwrap(),
            names
        );
    }

    #[test]
    fn exact_asterisk_is_not_lowered_to_a_glob() {
        let r = GenerateRequest {
            schema_version: 1,
            id: None,
            input: GenerateInput::Plan {
                plan: Plan {
                    source: Scope::default(),
                    filters: vec![Predicate::Eq {
                        field: "name".into(),
                        value: Scalar::Text("a*b".into()),
                    }],
                    steps: vec![],
                },
            },
            context: Context::default(),
        };
        let a = generate(r, None);
        assert_eq!(a.outcome, Outcome::Ready, "{:?}", a.diagnostics);
        let q = a.query.unwrap();
        assert!(q.contains("\\A") && q.contains("\\*") && q.contains("\\z"));
        assert!(!q.contains("name = \"a*b\""));
    }
    #[test]
    fn accepted_language_is_not_execution_proof() {
        let a = check(
            CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: "count()".into(),
                context: Context::default(),
            },
            None,
        );
        assert_eq!(a.validation.status, Acceptance::Accepted);
        assert_eq!(a.validation.execution, "not-run");
    }
    #[test]
    fn inventory_hints_keep_source_only_and_reject_uncertain_selectors() {
        let hints = inventory_hints("#repo=unseen | count()").unwrap();
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].source.repo.as_deref(), Some("unseen"));
        assert!(hints[0].fields.is_empty());
        assert!(inventory_hints("#repo=* | count()").unwrap().is_empty());
        assert!(
            inventory_hints("(#repo=a OR #repo=b) | count()")
                .unwrap()
                .is_empty()
        );
        let hints = inventory_hints("#repo=unseen | user=* | count()").unwrap();
        assert_eq!(hints[0].fields, ["user"]);
    }

    #[test]
    fn unresolved_english_never_emits_query() {
        let a = generate(
            GenerateRequest {
                schema_version: 1,
                id: None,
                input: GenerateInput::English {
                    text: "show events without admins".into(),
                    source: Scope::default(),
                },
                context: Context::default(),
            },
            None,
        );
        assert_ne!(a.outcome, Outcome::Ready);
        assert!(a.query.is_none());
    }
}
