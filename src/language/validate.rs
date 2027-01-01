use super::{
    advice,
    advice::row_order::{RowOrder, asked_rows, takes_parameters},
    advice::{
        missing_fields::{MissingRead, Passed, by_event_time},
        quoted_patterns, silent_arguments,
    },
    ast::*,
    function_list,
};
use crate::{
    assess,
    catalog::{self, Effect},
    contracts::*,
};
use std::{
    borrow::Cow,
    cell::Cell,
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    rc::Rc,
};

mod silent_functions;

#[derive(Debug)]
pub struct Report {
    pub status: Acceptance,
    pub diagnostics: Vec<Diagnostic>,
    pub fields: BTreeSet<String>,
    pub dropped: BTreeSet<String>,
    pub(crate) explained_outputs: ListedReads,
    pub(crate) option_reads: BTreeMap<(usize, usize), BTreeSet<String>>,
    pub(crate) replaced_steps: Vec<ReplacedStep>,
}

pub const GROUPBY_DEFAULT_LIMIT: &str = "groupBy without limit defaults to 20,000 groups and can discard groups before a later sort or row cap. Consider limit=max and verify execution completeness.";
pub const GROUPBY_MAX_LIMIT: &str = "limit=max still has group and memory ceilings; check the executed result for a cap hit and verify completeness.";
pub(crate) const IMPLICIT_TAIL_CODE: &str = "CQL_IMPLICIT_TAIL";
pub(crate) const IMPLICIT_TAIL_ROWS: usize = 200;

pub(crate) fn correlate_drop_message(field: &str) -> String {
    let shown = named_field(field);
    format!(
        "{shown} is not among the known correlate outputs. Export it as QUERY.FIELD from the correlate query (or keep it in that query's pipeline), or recompute it before reading it."
    )
}

pub fn validate(pipeline: &Pipeline, query: &str) -> Report {
    validate_with_evidence(pipeline, query, Evidence::default())
}

/// Whether sampled values of a field have a pattern. The flag asks for the samples of every
/// source, for a filter inside a branch or a nested query.
type PatternSamples<'a> = Option<&'a dyn Fn(&str, TextPattern, bool) -> bool>;
pub(crate) type StarField = ((usize, usize), String, String);

pub(crate) type ListedReads = BTreeMap<Option<(usize, usize)>, BTreeSet<String>>;

pub(crate) const SENSOR_TIME_FIELDS: &[&str] = &[
    "ContextTimeStamp",
    "LogonTime",
    "ProcessEndTime",
    "ProcessStartTime",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimeShape {
    Seconds,
    FractionalSeconds,
    Milliseconds,
    Other,
}

impl TimeShape {
    pub(crate) fn seconds(self) -> bool {
        matches!(self, Self::Seconds | Self::FractionalSeconds)
    }
}

type TimeSamples<'a> = Option<&'a dyn Fn(&str, bool) -> Option<TimeShape>>;

/// What is known beyond the query itself: samples and fields of the map, and the search window.
#[derive(Clone, Copy, Default)]
pub(crate) struct Evidence<'a> {
    pub(crate) borrowed: &'a [ReplacedStep],
    pub(crate) pattern_samples: PatternSamples<'a>,
    pub(crate) mapped_field: Option<&'a dyn Fn(&str) -> bool>,
    pub(crate) listed_reads: Option<&'a ListedReads>,
    pub(crate) time_samples: TimeSamples<'a>,
    pub(crate) window_ms: Option<u128>,
    pub(crate) known_stars: Option<&'a BTreeSet<StarField>>,
}

pub(crate) fn validate_with_evidence(
    pipeline: &Pipeline,
    query: &str,
    evidence: Evidence<'_>,
) -> Report {
    check(pipeline, query, evidence, !advice::checking_edit(), None)
}

/// Whether the query is accepted, found without advice, so that advice can try what it suggests.
pub(super) fn accepts(pipeline: &Pipeline, query: &str) -> bool {
    check(pipeline, query, Evidence::default(), false, None).status == Acceptance::Accepted
}

pub(super) fn ready_for_advice(pipeline: &Pipeline, query: &str) -> bool {
    let report = check(pipeline, query, Evidence::default(), false, None);
    report.status == Acceptance::Accepted
        && !report
            .diagnostics
            .iter()
            .any(crate::app::is_unanswered_blocking)
}

/// The replacement must clear this span without introducing a blocker elsewhere.
pub(super) fn replacement_for_advice(
    pipeline: &Pipeline,
    repaired: &str,
    original: &str,
    range: Range<usize>,
    replacement_len: usize,
) -> bool {
    let after = check(pipeline, repaired, Evidence::default(), false, None);
    replacement_preserves_blockers(
        &after.diagnostics,
        || {
            let pipeline = super::parser::read_query(original)?;
            Some(check(&pipeline, original, Evidence::default(), false, None).diagnostics)
        },
        range,
        replacement_len,
        false,
    )
}

pub(super) fn replacement_preserves_blockers(
    after: &[Diagnostic],
    before: impl FnOnce() -> Option<Vec<Diagnostic>>,
    range: Range<usize>,
    replacement_len: usize,
    allow_changed_findings: bool,
) -> bool {
    let blocks = |diagnostic: &&Diagnostic| {
        diagnostic.code != "CQL_ANSWER_REQUIRED"
            && (diagnostic.severity == Severity::Error
                || crate::app::is_unanswered_blocking(diagnostic))
    };
    let mut remaining = after.iter().filter(blocks).peekable();
    if remaining.peek().is_none() {
        return true;
    }
    let repaired_end = range.start + replacement_len;
    let original_span = |diagnostic: &Diagnostic| {
        let span = diagnostic.span.as_ref()?;
        if span.end <= range.start {
            Some((span.start, span.end))
        } else if span.start >= repaired_end {
            Some((
                range.end + (span.start - repaired_end),
                range.end + (span.end - repaired_end),
            ))
        } else {
            None
        }
    };
    if remaining
        .clone()
        .any(|diagnostic| original_span(diagnostic).is_none())
    {
        return false;
    }
    let Some(before) = before() else {
        return false;
    };
    remaining.all(|diagnostic| {
        let Some((start, end)) = original_span(diagnostic) else {
            return false;
        };
        before.iter().filter(blocks).any(|old| {
            old.span.as_ref().is_some_and(|span| {
                if allow_changed_findings {
                    (span.end <= range.start || span.start >= range.end)
                        && (span.start == start || span.start < end && start < span.end)
                } else {
                    span.start == start
                        && span.end == end
                        && old.code == diagnostic.code
                        && old.severity == diagnostic.severity
                        && same_finding(old, diagnostic)
                }
            })
        })
    })
}

/// Advice about a missing field can show a step that the replacement changed.
fn same_finding(old: &Diagnostic, new: &Diagnostic) -> bool {
    let finding = |diagnostic: &Diagnostic| {
        let advice = (diagnostic.code == "CQL_DROPPED_FIELD")
            .then(|| diagnostic.message.find(MISSING_OUTPUT))
            .flatten();
        diagnostic.message[..advice.unwrap_or(diagnostic.message.len())].to_owned()
    };
    finding(old) == finding(new)
}

pub(super) struct CommandInput<'a> {
    pub start: usize,
    pub writes: &'a BTreeSet<String>,
    pub reads: &'a BTreeSet<String>,
}

struct CommandProbe<'a> {
    inputs: &'a [CommandInput<'a>],
    fits: &'a Cell<usize>,
    foreign: &'a Cell<bool>,
}

/// With `edit`, the range of `original` that a text of this length replaced, a blocker elsewhere
/// that was there before may stay.
pub(super) fn ready_for_commands(
    pipeline: &Pipeline,
    query: &str,
    inputs: &[CommandInput<'_>],
    edit: Option<(&str, Range<usize>, usize)>,
) -> bool {
    let fits = Cell::new(0);
    let foreign = Cell::new(false);
    let probe = CommandProbe {
        inputs,
        fits: &fits,
        foreign: &foreign,
    };
    let report = check(pipeline, query, Evidence::default(), false, Some(probe));
    fits.get() == inputs.len()
        && !foreign.get()
        && report.status == Acceptance::Accepted
        && !report.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic.code.as_str(),
                "CQL_DROPPED_FIELD" | "CQL_UNEXPORTED_FIELD"
            )
        })
        && match edit {
            Some((original, range, length)) => replacement_preserves_blockers(
                &report.diagnostics,
                || {
                    let pipeline = super::parser::read_query(original)?;
                    Some(check(&pipeline, original, Evidence::default(), false, None).diagnostics)
                },
                range,
                length,
                false,
            ),
            None => !report
                .diagnostics
                .iter()
                .any(crate::app::is_unanswered_blocking),
        }
}

/// Only the initial filters can be mistaken for another language's choice of data source.
fn source_selection(
    pipeline: &Pipeline,
    query: &str,
    mapped: Option<&dyn Fn(&str) -> bool>,
    replacements: &[ReplacedStep],
) -> Option<Diagnostic> {
    for (index, (step, range)) in pipeline.steps.iter().zip(&pipeline.step_ranges).enumerate() {
        let Step::Filter(filter) = step else { break };
        if filter.has_call()
            || filter_sets_fields(filter)
            || replacements
                .iter()
                .any(|step| !step.keeps_filter && step.range == *range)
        {
            break;
        }
        let stage = query.get(range.clone())?;
        let reason = if index == 0 && pipeline.steps.len() > 1
            && matches!(filter, Filter::Text(Pattern::Text(word)) if word == stage)
            && matches!(stage, "SecurityEvent" | "WindowsEvent" | "SigninLogs" | "AuditLogs" |
                "DeviceProcessEvents" | "DeviceNetworkEvents" | "DeviceFileEvents" | "DeviceLogonEvents" | "CommonSecurityLog")
        {
            "CQL searches event text for this word. It does not select a KQL table."
        } else if index == 0 && stage.split_once(char::is_whitespace).is_some_and(|(word, rest)| {
            let pattern = rest.trim_start();
            word.eq_ignore_ascii_case("from") && pattern.contains('*')
                && pattern.chars().all(|c| c.is_ascii_alphanumeric() || ".*_-".contains(c))
        }) {
            "CQL searches event text for these words. FROM does not select an index."
        } else if filter.any_comparison(&|name, op, value| {
            matches!(name, "index" | "sourcetype") && op == "="
                && matches!(value, Some(Pattern::Text(text)) if text.chars().any(char::is_alphabetic) && text.parse::<f64>().is_err())
                && !mapped.is_some_and(|listed| listed(name))
        }) {
            "CQL treats index and sourcetype as event fields, not Splunk source selectors."
        } else {
            continue;
        };
        let mut warning = Diagnostic::warning(
            "CQL_FOREIGN_STEP",
            format!(
                "{reason} Select the source using tags such as #Vendor or #event.module and values from your map."
            ),
        );
        warning.span = Some(Box::new(span(query, range.start, range.end)));
        return Some(warning);
    }
    None
}

fn check(
    pipeline: &Pipeline,
    query: &str,
    evidence: Evidence<'_>,
    advises: bool,
    command_probe: Option<CommandProbe<'_>>,
) -> Report {
    let Evidence {
        borrowed,
        pattern_samples,
        mapped_field,
        listed_reads,
        time_samples,
        window_ms,
        known_stars,
    } = evidence;
    let window_ms = match pipeline.steps.first() {
        Some(Step::Call(call)) if call.name.eq_ignore_ascii_case("setTimeInterval") => {
            catalog::resolve(call)
                .and_then(|resolved| fixed_query_window(&resolved.arguments, true))
        }
        _ => window_ms,
    };
    let mut checker = Checker {
        borrowed,
        projection_names: catalog::ProjectionNames::new(pipeline),
        query,
        diagnostics: Vec::new(),
        argument_forms: BTreeMap::new(),
        stage_range: None,
        fields: BTreeSet::new(),
        held_input: BTreeSet::new(),
        output_advice: silent_arguments::OutputAdvice::default(),
        rows_input: None,
        optional_reads: BTreeSet::new(),
        reads: BTreeSet::new(),
        option_reads: BTreeSet::new(),
        option_reads_by_stage: BTreeMap::new(),
        regex_typos: Vec::new(),
        lookup_input: None,
        passed: vec![],
        conditions: vec![],
        opaque_reads: false,
        default_reads: Vec::new(),
        dropped: BTreeSet::new(),
        explained_outputs: BTreeMap::new(),
        projected_input: None,
        projected_origin_input: ProjectionOrigin::Projected,
        removed_input: BTreeSet::new(),
        nodes: 0,
        bindings: vec![],
        nesting: 0,
        query_nesting: 1,
        definitions: 0,
        joins: false,
        correlation_seen: false,
        profiling_seen: false,
        table_columns: BTreeMap::new(),
        tables_with_time: BTreeSet::new(),
        table_queries: BTreeMap::new(),
        unused_tables: BTreeSet::new(),
        dynamic_table_name: false,
        correlation_columns: BTreeMap::new(),
        clauses: Vec::new(),
        narrowed: false,
        aggregate_input: false,
        after_aggregate: false,
        late_text: None,
        ordered_input: false,
        unknown_rows: false,
        aggregate_parents: vec![],
        enclosed_queries: 0,
        stored_input: true,
        synthetic_input: false,
        timestamp_written: false,
        times: TimeFields::default(),
        silent: silent_functions::Outputs::default(),
        time_samples,
        track_times: SENSOR_TIME_FIELDS.iter().any(|name| query.contains(name))
            || query.contains("@ingesttimestamp"),
        time_interval_seen: false,
        bucket_window_ms: window_ms,
        in_branch: false,
        pattern_samples,
        mapped_field,
        listed_reads,
        known_stars,
        advises,
        command_probe,
        command_repairs: advice::CommandRepairs::new(&pipeline.step_ranges),
        replaced_steps: Vec::new(),
        written: BTreeSet::new(),
    };
    let mut state = PipelineState::default();
    checker.pipeline_state(
        pipeline,
        QueryContext::Plain,
        &mut BTreeSet::new(),
        &mut state,
    );
    if advises
        && let Some(warning) =
            source_selection(pipeline, query, mapped_field, &checker.replaced_steps)
    {
        checker.diagnostics.push(warning);
    }
    if !checker.unused_tables.is_empty()
        && !checker.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic.code.as_str(),
                "CQL_UNSUPPORTED_FUNCTION" | "CQL_UNSUPPORTED_SYNTAX"
            )
        })
    {
        for table in std::mem::take(&mut checker.unused_tables) {
            checker.emit(
                "CQL_TABLE_UNUSED",
                format!("Table '{table}' is unused. Read it with match(file=...), or remove the step that defines it."),
                None,
                false,
            );
        }
    }
    if checker.projection_names.exceeded_budget() {
        checker.unsupported(
            "CQL_UNSUPPORTED_BUDGET",
            "Array projection analysis exceeded its budget. Simplify the wildcard patterns.",
            None,
            false,
        );
    }
    let bare = super::parser::bare_comparisons(pipeline, query);
    let literal_calls = query.contains('(') && {
        let lower = query.to_ascii_lowercase();
        ["in", "array:contains", "default"].iter().any(|function| {
            lower
                .match_indices(function)
                .any(|(at, name)| lower[at + name.len()..].trim_start().starts_with('('))
        })
    };
    if !bare.is_empty() || literal_calls {
        let mut scan = LiteralScan {
            bare: &bare,
            sites: vec![None; bare.len()],
            reads_by_query: vec![],
            argument_warnings: Vec::new(),
        };
        scan.query(pipeline);
        checker
            .diagnostics
            .extend(scan.hits().map(|b| field_compare_literal(query, b)));
        for (call, message) in scan.argument_warnings {
            checker.emit("CQL_FIELD_COMPARE_LITERAL", message, Some(call), true);
        }
    }
    if leading_fixed_time(pipeline) {
        checker.info("CQL_ABSOLUTE_TIME_FILTER", "A top-level filter compares @timestamp with a fixed time, which ties the query to one window. Set the time window with the search request's start and end instead.", None);
    }
    if checker.definitions > 0 && checker.joins {
        checker.emit(
            "CQL_TABLE_JOIN_CONFLICT",
            "defineTable cannot be combined with join, selfJoin or selfJoinFilter.",
            None,
            false,
        );
    }
    if checker.joins && checker.correlation_seen {
        checker.emit(
            "CQL_CORRELATION_JOIN_CONFLICT",
            "correlate cannot be combined with join, selfJoin or selfJoinFilter.",
            None,
            false,
        );
    }
    let status = if checker
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error && !d.is_unsupported())
    {
        Acceptance::Rejected
    } else if checker
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error)
    {
        Acceptance::Unknown
    } else {
        Acceptance::Accepted
    };
    if status == Acceptance::Accepted && state.has_input && !state.after_aggregate {
        checker.info(
            IMPLICIT_TAIL_CODE,
            "A standard event search can display only the newest 200 events by default. Append count() to count all matches or use tail(limit=N) with a larger limit.",
            None,
        );
    }
    if advises && status != Acceptance::Accepted {
        // Compute acceptance before hiding diagnostics caused by the original binding.
        let mut shown = BTreeSet::new();
        checker.diagnostics.retain_mut(|diagnostic| {
            let Some(location) = &diagnostic.span else {
                return true;
            };
            let site = (location.start, location.end);
            let Some(form) = checker.argument_forms.get(&site) else {
                return true;
            };
            if diagnostic.code == "CQL_TIME_BUCKET_SERIES_LIMIT" {
                return form.has_series_limit_warning;
            }
            if diagnostic.severity != Severity::Error || !argument_form_code(&diagnostic.code) {
                return true;
            }
            if !shown.insert(site) {
                return false;
            }
            if !is_positional_error(&diagnostic.code) {
                diagnostic.message = "Pass these arguments by name.".into();
            }
            diagnostic
                .message
                .push_str(&format!(" Write {}.", form.text));
            diagnostic.span = Some(Box::new(span(query, form.start, site.1)));
            true
        });
        checker
            .diagnostics
            .sort_by_key(|d| d.severity != Severity::Error);
    }
    Report {
        status,
        diagnostics: checker.diagnostics,
        fields: checker.fields,
        dropped: checker.dropped,
        explained_outputs: checker.explained_outputs,
        option_reads: checker.option_reads_by_stage,
        replaced_steps: checker.replaced_steps,
    }
}

/// A step of another query language, and the finding that says what to write for all of it.
#[derive(Debug)]
pub(crate) struct ReplacedStep {
    range: Range<usize>,
    pub code: String,
    span: (usize, usize),
    /// The rest of the step stays a filter, so what the map says about its fields still holds.
    pub keeps_filter: bool,
    replacement: Vec<Step>,
    pub(crate) changed: BTreeSet<String>,
}

impl ReplacedStep {
    pub(crate) fn at(steps: &[Self], start: usize) -> Option<&Self> {
        steps
            .binary_search_by_key(&start, Self::start)
            .ok()
            .map(|i| &steps[i])
    }

    pub(super) fn leaves_value(&self, field: &str) -> bool {
        if self.replacement.is_empty() {
            !self.changed.contains(field)
        } else {
            self.replacement
                .iter()
                .all(|step| leaves_value(step, field))
        }
    }

    pub(crate) fn start(&self) -> usize {
        self.range.start
    }

    pub(crate) fn is_primary(&self, diagnostic: &Diagnostic) -> bool {
        self.code == diagnostic.code
            && diagnostic
                .span
                .as_ref()
                .is_some_and(|s| (s.start, s.end) == self.span)
    }

    /// Whether `diagnostic` reads a word of this step as if the step were a filter.
    pub(crate) fn answers(&self, diagnostic: &Diagnostic) -> bool {
        diagnostic.severity != Severity::Error
            && diagnostic.span.as_ref().is_some_and(|span| {
                self.range.start <= span.start
                    && span.end <= self.range.end
                    && (diagnostic.code != self.code || (span.start, span.end) != self.span)
            })
    }
}
fn is_positional_error(code: &str) -> bool {
    matches!(code, "CQL_ARGUMENT_COUNT" | "CQL_DUPLICATE_ARGUMENT")
}

fn argument_form_code(code: &str) -> bool {
    is_positional_error(code)
        || matches!(
            code,
            "CQL_ARGUMENT_REQUIRED"
                | "CQL_ARGUMENT_TYPE"
                | "CQL_ARGUMENT_VALUE"
                | "CQL_ARGUMENT_RANGE"
                | "CQL_AGGREGATE_REQUIRED"
                | "CQL_SEQUENCE_AGGREGATE_ROWS"
                | "CQL_WINDOW_WIDTH"
                | "CQL_TABLE_NOT_DEFINED"
                | "CQL_UNSUPPORTED_ARGUMENT_EXPRESSION"
                | "CQL_UNSUPPORTED_DURATION"
                | "CQL_UNSUPPORTED_BUCKET_SPAN"
        )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QueryContext {
    Plain,
    Conditional,
    Continuing,
    Mandatory,
    Aggregation,
    Subaggregate,
}

/// What the stages of one query have done so far, for notes about stage order and cost.
#[derive(Default)]
struct StageOrder {
    /// An earlier stage is not a per-event step with listed outputs, so no filter can be
    /// said to belong before it.
    fixed_order: bool,
    /// A stage other than a tag filter or a declaration has run.
    past_tag_filters: bool,
    transformed: bool,
    /// An earlier stage may have removed events.
    filtered: bool,
    /// Leading names of the fields earlier stages wrote, renamed or were given.
    touched: BTreeSet<String>,
    assigned_text: BTreeSet<String>,
    tag_noted: bool,
    filter_noted: bool,
}

impl StageOrder {
    fn notes(&mut self, step: &Step, narrowed: bool) -> Vec<(&'static str, &'static str)> {
        let mut notes = vec![];
        match step {
            Step::Filter(filter) => {
                let mut fields = vec![];
                let comparisons = compared_fields(filter, &mut fields);
                let tags_only = comparisons && fields.iter().all(|field| field.starts_with('#'));
                // Only a whole filter that reads nothing an earlier stage touched, and writes
                // nothing itself, gives the same result when it runs earlier.
                let movable = comparisons
                    && !self.fixed_order
                    && !has_capture_marker(filter)
                    && !fields.iter().any(|field| {
                        // A failing function reports through the @error fields.
                        field.starts_with("@error") || self.touched.contains(leading_name(field))
                    });
                if movable && tags_only && self.past_tag_filters && !self.tag_noted {
                    self.tag_noted = true;
                    notes.push((
                        "CQL_TAG_FILTER_ORDER",
                        "Tag filters select the data that is searched. Put filters on #-fields before other filters and transformations.",
                    ));
                }
                if movable
                    && self.transformed
                    && !self.filter_noted
                    && !fields.iter().any(|field| field.starts_with('#'))
                {
                    self.filter_noted = true;
                    notes.push((
                        "CQL_FILTER_AFTER_TRANSFORM",
                        "This filter reads only fields that the preceding transformations did not write. Filter first, so that the transformations run on fewer events.",
                    ));
                }
                // Once a stage has written a field, a named field may no longer hold the
                // event's own value, which is what a regex with no field searches.
                if narrowed
                    && !self.transformed
                    && !self.fixed_order
                    && self.touched.is_empty()
                    && unfielded_regex(filter)
                {
                    notes.push((
                        "CQL_REGEX_ALL_FIELDS",
                        "A regex with no field searches the fields of each event, which is slower than a regex on one field. If the text is in a known field, field=/regex/ is faster.",
                    ));
                }
                if !self.assigned_text.is_empty()
                    && searches_assigned_text(filter, &self.assigned_text)
                {
                    notes.push((
                        "CQL_FREE_TEXT_AFTER_WRITE",
                        "Free-text filters search original event fields. To search a field created or changed in this pipeline, name the field in the filter.",
                    ));
                }
                let mut calls = vec![];
                filter_calls(filter, &mut calls);
                if calls.iter().any(|call| case_insensitive_wildcard(call)) {
                    notes.push(WILDCARD_IGNORE_CASE);
                }
                self.past_tag_filters |= !tags_only;
                self.filtered = true;
                self.fixed_order |= !calls.is_empty();
                for pattern in positive_regexes(filter) {
                    for capture in regex_captures(pattern) {
                        self.touched.insert(leading_name(&capture).into());
                    }
                }
            }
            Step::Assign { field, value } => {
                self.past_tag_filters = true;
                self.transformed = true;
                self.touched.insert(leading_name(field).into());
                match value {
                    Value::String(text) => {
                        self.assigned_text.insert(text.clone());
                    }
                    Value::Call(call) => self.touch_call(call),
                    _ => {}
                }
            }
            Step::Call(call) => {
                let resolved = catalog::resolve(call);
                let effect = resolved
                    .as_ref()
                    .map(|resolved| resolved.function.resolved_effect(&resolved.arguments));
                if effect == Some(Effect::Definition) {
                    return notes;
                }
                let name = resolved.as_ref().map(|resolved| resolved.function.name);
                if !self.filtered && name == Some("sort") {
                    notes.push((
                        "CQL_SORT_COST",
                        "sort works in memory and no earlier stage filters the events it sorts. Narrow the events before sorting where the query allows, or sort after an aggregate.",
                    ));
                }
                if !self.filtered && name == Some("split") {
                    notes.push((
                        "CQL_SPLIT_COST",
                        "split copies the other fields of an event for every array element and no earlier stage filters the events. Filter on other fields before the split where the query allows.",
                    ));
                }
                if case_insensitive_wildcard(call) {
                    notes.push(WILDCARD_IGNORE_CASE);
                }
                self.past_tag_filters = true;
                // A function may drop the events it cannot process.
                self.filtered = true;
                if let Some(resolved) = resolved
                    .as_ref()
                    .filter(|resolved| resolved.function.name == "eval")
                {
                    self.assigned_text
                        .extend(
                            resolved
                                .ordered
                                .iter()
                                .filter_map(|(_, value)| match value {
                                    Value::String(text) => Some(text.clone()),
                                    _ => None,
                                }),
                        );
                }
                if effect == Some(Effect::Transform) {
                    self.transformed = true;
                    self.touch_call(call);
                } else {
                    self.fixed_order = true;
                }
            }
            _ => {
                self.past_tag_filters = true;
                self.filtered = true;
                self.fixed_order = true;
            }
        }
        notes
    }

    /// Records what a call writes and every name it is given, since a transformation may
    /// rename, remove or overwrite its inputs.
    fn touch_call(&mut self, call: &Call) {
        match catalog::output_writes(call) {
            // lowercase can rename fields by locale rules that are not modelled here.
            Some(writes)
                if !call.name.eq_ignore_ascii_case("lowercase")
                    && !call.name.eq_ignore_ascii_case("regex")
                    && writes.dynamic_prefix.is_none()
                    && !(writes.fields.is_empty() && writes.required.is_empty()) =>
            {
                for name in writes.fields.iter().chain(&writes.required) {
                    self.touched.insert(leading_name(name).into());
                }
            }
            _ => self.fixed_order = true,
        }
        for argument in &call.args {
            named_values(&argument.value, &mut self.touched);
        }
    }
}

const WILDCARD_IGNORE_CASE: (&str, &str) = (
    "CQL_WILDCARD_IGNORE_CASE",
    "A case-insensitive wildcard search can take up to twice as long. Set ignoreCase=true only when the case varies.",
);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum ProjectionOrigin {
    #[default]
    Projected,
    Correlate,
    ReadFile,
    UnverifiedFileTime,
    ReadPersistedAggregation,
    CreateEvents,
}

type SensorTime = (Option<&'static str>, TimeShape);

#[derive(Clone, Default)]
struct TimeFields {
    changed: BTreeSet<String>,
    seconds_durations: BTreeSet<String>,
    sensor_aliases: BTreeMap<String, SensorTime>,
}

impl TimeFields {
    fn write(&mut self, name: &str) {
        if SENSOR_TIME_FIELDS.contains(&name) || name == "@ingesttimestamp" {
            self.changed.insert(name.into());
        }
        self.seconds_durations.remove(name);
        self.sensor_aliases.remove(name);
    }

    fn write_unknown(&mut self, prefix: &str) {
        for name in SENSOR_TIME_FIELDS
            .iter()
            .copied()
            .chain(["@ingesttimestamp"])
            .filter(|name| name.starts_with(prefix))
        {
            self.changed.insert(name.into());
        }
        self.seconds_durations
            .retain(|name| !name.starts_with(prefix));
        self.sensor_aliases
            .retain(|name, _| !name.starts_with(prefix));
    }
}

#[derive(Clone, Default)]
struct PipelineState {
    has_input: bool,
    aggregated: bool,
    after_aggregate: bool,
    synthetic: bool,
    replaced: bool,
    ordered: bool,
    unknown_rows: bool,
    narrowed: bool,
    projected: Option<BTreeSet<String>>,
    projected_origin: ProjectionOrigin,
    removed: BTreeSet<String>,
    present: BTreeSet<String>,
    timestamp_written: bool,
    implicit_time: bool,
    times: TimeFields,
    silent: silent_functions::Outputs,
    output_advice: silent_arguments::OutputAdvice,
    /// Fields that the events hold, as far as the steps so far tell.
    held: BTreeSet<String>,
    /// How many events can arrive at most.
    rows: Option<u64>,
    /// Fields that the steps of a branch read, and whether one can read others too.
    branch_reads: BTreeSet<String>,
    opaque_reads: bool,
}
impl PipelineState {
    /// Whether open rows still have event time. Rows of a file need a written value or a filter
    /// that asks for it; other rows have it until a step removes it.
    fn keeps_event_time(&self) -> bool {
        self.projected.is_none()
            && !self.removed.contains("@timestamp")
            && (self.projected_origin != ProjectionOrigin::UnverifiedFileTime
                || self.timestamp_written
                || self.present.contains("@timestamp"))
    }

    fn merge(branches: &[Self]) -> Self {
        let Some(first) = branches.first() else {
            return Self::default();
        };
        let mut merged = first.clone();
        merged.has_input = branches.iter().any(|b| b.has_input);
        merged.aggregated = branches.iter().any(|b| b.aggregated);
        merged.after_aggregate = branches.iter().any(|b| b.after_aggregate);
        merged.synthetic = branches.iter().any(|b| b.synthetic);
        merged.timestamp_written = if first.projected_origin == ProjectionOrigin::UnverifiedFileTime
        {
            branches
                .iter()
                .all(|b| b.timestamp_written || b.present.contains("@timestamp"))
        } else {
            branches.iter().any(|b| b.timestamp_written)
        };
        merged.implicit_time = branches.iter().all(|b| b.implicit_time);
        merged.replaced = branches.iter().any(|b| b.replaced);
        merged.ordered = branches.iter().all(|b| b.ordered);
        merged.unknown_rows = branches.iter().any(|b| b.unknown_rows);
        merged.narrowed = branches.iter().all(|b| b.narrowed);
        merged.projected_origin = if branches
            .iter()
            .all(|b| b.projected_origin == first.projected_origin)
        {
            first.projected_origin
        } else {
            ProjectionOrigin::Projected
        };
        for branch in branches {
            merged.silent.merge(&branch.silent);
            merged
                .times
                .changed
                .extend(branch.times.changed.iter().cloned());
            merged
                .times
                .seconds_durations
                .retain(|name| branch.times.seconds_durations.contains(name));
            merged
                .times
                .sensor_aliases
                .retain(|name, time| branch.times.sensor_aliases.get(name) == Some(time));
            if let (Some(left), Some(right)) = (&mut merged.projected, &branch.projected) {
                left.extend(right.iter().cloned());
            } else {
                merged.projected = None;
            }
            merged.present.retain(|f| branch.present.contains(f));
            merged.output_advice.merge(&branch.output_advice);
            (merged.branch_reads).extend(branch.branch_reads.iter().cloned());
            merged.opaque_reads |= branch.opaque_reads;
        }
        let candidate_removed: BTreeSet<_> = branches
            .iter()
            .flat_map(|b| b.removed.iter().cloned())
            .collect();
        merged.removed = candidate_removed
            .into_iter()
            .filter(|field| {
                branches.iter().all(|b| {
                    b.removed.contains(field)
                        || b.projected
                            .as_ref()
                            .is_some_and(|cols| !cols.contains(field) && !element_of(cols, field))
                })
            })
            .collect();
        merged
    }
}
struct DefaultRead {
    field: &'static str,
    function: &'static str,
    start: usize,
    end: usize,
}

struct LookupInput {
    projected: Option<BTreeSet<String>>,
    origin: ProjectionOrigin,
    removed: BTreeSet<String>,
    keys: BTreeSet<String>,
}

struct Checker<'a> {
    borrowed: &'a [ReplacedStep],
    projection_names: catalog::ProjectionNames<'a>,
    query: &'a str,
    diagnostics: Vec<Diagnostic>,
    argument_forms: BTreeMap<(usize, usize), advice::ArgumentForm>,
    stage_range: Option<(usize, usize)>,
    fields: BTreeSet<String>,
    /// The fields that the events of this step hold, as far as the earlier steps tell.
    held_input: BTreeSet<String>,
    output_advice: silent_arguments::OutputAdvice,
    /// How many events can reach this step at most.
    rows_input: Option<u64>,
    reads: BTreeSet<String>,
    option_reads: BTreeSet<String>,
    option_reads_by_stage: BTreeMap<(usize, usize), BTreeSet<String>>,
    regex_typos: Vec<(String, usize)>,
    /// Names that a list of functions does without, so that no function reads them.
    optional_reads: BTreeSet<String>,
    lookup_input: Option<LookupInput>,
    /// The earlier steps that name the fields they return or add.
    passed: Vec<Rc<Passed>>,
    /// The fields that each part of this step reads, where it is a filter for every event.
    conditions: Vec<BTreeSet<String>>,
    opaque_reads: bool,
    default_reads: Vec<DefaultRead>,
    dropped: BTreeSet<String>,
    explained_outputs: ListedReads,
    projected_input: Option<BTreeSet<String>>,
    projected_origin_input: ProjectionOrigin,
    removed_input: BTreeSet<String>,
    nodes: usize,
    bindings: Vec<(String, bool, Option<String>)>,
    nesting: usize,
    /// The nesting of the main query, or of the subquery with its own source that is being read.
    query_nesting: usize,
    definitions: usize,
    joins: bool,
    correlation_seen: bool,
    profiling_seen: bool,
    table_columns: BTreeMap<String, Option<BTreeSet<String>>>,
    tables_with_time: BTreeSet<String>,
    table_queries: BTreeMap<String, Pipeline>,
    unused_tables: BTreeSet<String>,
    dynamic_table_name: bool,
    correlation_columns: BTreeMap<usize, Option<BTreeSet<String>>>,
    /// The events after each where clause of the self join that was read last.
    clauses: Vec<PipelineState>,
    narrowed: bool,
    aggregate_input: bool,
    after_aggregate: bool,
    /// The advice about the words of this stage, until the one error about a text search behind an
    /// aggregate takes it.
    late_text: Option<(String, Option<Range<usize>>)>,
    ordered_input: bool,
    unknown_rows: bool,
    aggregate_parents: Vec<&'static str>,
    enclosed_queries: usize,
    stored_input: bool,
    synthetic_input: bool,
    timestamp_written: bool,
    times: TimeFields,
    silent: silent_functions::Outputs,
    time_interval_seen: bool,
    bucket_window_ms: Option<u128>,
    in_branch: bool,
    pattern_samples: PatternSamples<'a>,
    mapped_field: Option<&'a dyn Fn(&str) -> bool>,
    listed_reads: Option<&'a ListedReads>,
    time_samples: TimeSamples<'a>,
    track_times: bool,
    known_stars: Option<&'a BTreeSet<StarField>>,
    /// Whether messages name the CQL form to write instead.
    advises: bool,
    command_probe: Option<CommandProbe<'a>>,
    command_repairs: advice::CommandRepairs<'a>,
    replaced_steps: Vec<ReplacedStep>,
    /// Fields that the query wrote itself so far, in any of its pipelines.
    written: BTreeSet<String>,
}
impl Checker<'_> {
    fn location(&self, call: Option<&Call>) -> Option<Box<Span>> {
        call.filter(|c| c.start < c.end)
            .map(|c| (c.start, c.end))
            .or(self.stage_range)
            .map(|(start, end)| Box::new(span(self.query, start, end)))
    }

    fn emit(&mut self, code: &str, message: impl Into<String>, call: Option<&Call>, warning: bool) {
        let mut d = if warning {
            Diagnostic::warning(code, message)
        } else {
            Diagnostic::error(code, message)
        };
        if code != "CQL_UNSUPPORTED_BUDGET" {
            d.span = self.location(call);
        }
        if let Some(c) = call {
            d.reference = catalog::function(&c.name).map(|f| f.reference_id.into());
        }
        self.diagnostics.push(d);
    }
    fn direct_aggregate_argument(&self, call: &Call) -> bool {
        !self.aggregate_parents.is_empty()
            && self.stage_range.is_none_or(|(start, _)| start < call.start)
    }

    fn assignment_target(&self, call: &Call) -> Option<&str> {
        let (start, end) = self.stage_range?;
        (end == call.end).then_some(())?;
        let before = self.query.get(start..call.start)?.trim_end();
        before.strip_suffix(":=").map(str::trim)
    }

    fn function_site(&self, call: &Call, scalar: bool) -> advice::names::FunctionSite<'_> {
        advice::names::FunctionSite {
            query: self.query,
            stage: self.stage_range,
            assigned: self.assignment_target(call),
            scalar,
            nested: self.direct_aggregate_argument(call),
        }
    }

    fn unknown_function(&self, call: &Call, scalar: bool) -> String {
        if call.name.eq_ignore_ascii_case("copyEvent") {
            "copyEvent() returns every event twice in a search, so counts double. It is meant for a parser.".into()
        } else if self.advises {
            advice::names::unknown(&self.function_site(call, scalar), call)
        } else {
            catalog::unknown_function(&call.name, "", false)
        }
    }
    /// One step with the order of the step at `order` and the rows that the step at `index` asks
    /// for.
    fn ordering_advice(
        &self,
        steps: &[Step],
        order: usize,
        index: usize,
        kind: &str,
    ) -> Option<String> {
        if !self.advises {
            return None;
        }
        let (Step::Call(last), Step::Call(consumer)) = (&steps[order], &steps[index]) else {
            return None;
        };
        let between = &steps[order + 1..index];
        let ordering = RowOrder::until(steps, order)?;
        let (mut limit, cut) = asked_rows(steps, index)?;
        let calls = ordering.calls().chain([consumer]).chain(cut);
        if takes_parameters(self.query, calls) {
            return None;
        }
        let own_limit = row_cap(last, Some(u64::MAX))?;
        if between.is_empty() && kind == "table" && last.name.eq_ignore_ascii_case("sort") {
            limit = limit.min(own_limit);
        }
        let merged = (kind == "table").then(|| ordering.merged()).flatten();
        let producer = merged.as_ref().unwrap_or(last);
        advice::ordered_rows(producer, consumer, kind, limit, |key| {
            !self.removed_input.contains(key)
                && self
                    .projected_input
                    .as_ref()
                    .is_none_or(|fields| projection_has(fields, key))
                && between.iter().all(|step| match step {
                    Step::Filter(filter) => !filter.has_call() && !filter_sets_fields(filter),
                    Step::Assign { field, value } => {
                        !crate::app::field_change_covers(field, key)
                            && matches!(
                                value,
                                Value::String(_)
                                    | Value::Word(_)
                                    | Value::Number(_)
                                    | Value::Bool(_)
                            )
                    }
                    Step::Call(call) => {
                        is_call(step, &["select", "drop"])
                            || keeps_fields(call)
                                && catalog::expression_lookup_outputs(step).is_some_and(|fields| {
                                    !fields
                                        .iter()
                                        .any(|field| crate::app::field_change_covers(field, key))
                                })
                    }
                    _ => false,
                })
        })
    }

    /// One step in place of the step at `index`, which sets an order and no limit, and the later
    /// step that orders or cuts its rows again.
    fn one_ordered_step(&self, steps: &[Step], index: usize) -> Option<String> {
        (self.advises.then(|| RowOrder::around(steps, index))??).one_step(steps, self.query)
    }

    fn strict_default(&mut self, c: &Call, function: &str, args: &BTreeMap<String, &Value>) {
        if self.in_branch || args.contains_key("strict") {
            return;
        }
        let (code, message) = match function {
            "regex"
                if args
                    .get("regex")
                    .and_then(|v| v.text())
                    .is_some_and(|pattern| !regex_captures(pattern).is_empty())
                    && c.field_binding.is_none() =>
            {
                (
                    "CQL_REGEX_STRICT_DEFAULT",
                    "regex() defaults to strict=true and drops events that do not match. Keep strict=true to filter, or set strict=false to extract fields while keeping unmatched events.",
                )
            }
            "match" if imports_columns(args) => (
                "CQL_MATCH_STRICT_DEFAULT",
                "match() defaults to strict=true and drops events with no matching lookup row. Keep strict=true to filter, or set strict=false to enrich while keeping unmatched events.",
            ),
            _ => return,
        };
        self.emit(code, message, Some(c), true);
    }
    fn info(&mut self, code: &str, message: impl Into<String>, call: Option<&Call>) {
        self.emit(code, message, call, true);
        self.diagnostics.last_mut().expect("just emitted").severity = Severity::Info;
    }
    fn raw_scan_note(&mut self, call: Option<&Call>) {
        self.info(
            "CQL_RAW_SCAN_COST",
            "Regex or wildcard scans raw event text without a guaranteed preceding source/tag or field filter. Narrow earlier when possible and review execution cost; the query is unchanged.",
            call,
        );
    }
    fn free_text(&mut self, call: Option<&Call>) {
        self.opaque_reads = true;
        if self.after_aggregate
            && let Some((advice, range)) = self.late_text.take()
        {
            let (message, parser_range) = self
                .stage_range
                .filter(|_| self.advises)
                .and_then(|(start, end)| {
                    advice::late_text(self.query, start..end, &advice, self.projected_input.as_ref())
                })
                .unwrap_or_else(|| {
                    ("Free-text filters must precede the first aggregate; use a field comparison after aggregation.".into(), false)
                });
            self.emit("CQL_FREE_TEXT_AFTER_AGGREGATE", message, call, false);
            if parser_range
                && let Some(range) = range
                && let Some(diagnostic) = self.diagnostics.last_mut()
            {
                diagnostic.span = Some(Box::new(span(self.query, range.start, range.end)));
            }
        }
    }
    fn show_step_command(&mut self, first_diagnostic: usize) {
        if !self.advises {
            return;
        }
        let Some((start, end)) = self.stage_range else {
            return;
        };
        let mut replacement = None;
        let form = self.show_command_form(first_diagnostic, start, end, &mut replacement);
        let exact = form.is_some();
        let keeps_filter = advice::filter_command(&self.query[start..end]).is_some();
        // General advice about a filter step leaves the findings about its comparison.
        if !exact && keeps_filter {
            return;
        }
        let recognized = || advice::recognizes_step(self.query, start..end);
        if let Some(primary) =
            self.diagnostics[first_diagnostic..]
                .iter()
                .find(|d| match (&form, d.code.as_str()) {
                    (Some(form), code) => code == form,
                    (None, "CQL_BARE_FUNCTION_NAME") => recognized(),
                    (None, code) => matches!(code, "CQL_BARE_COMMAND_WORD" | "CQL_FOREIGN_STEP"),
                })
            && let Some(span) = &primary.span
            && span.start == start
        {
            let (replacement, changed) =
                advice::command_effect(&self.query[start..end], replacement.as_deref());
            self.replaced_steps.push(ReplacedStep {
                replacement,
                changed,
                range: start..end,
                code: primary.code.clone(),
                span: (span.start, span.end),
                keeps_filter,
            });
        }
    }

    /// Shows what to write for a command of another language. Returns the code of the finding that
    /// names a form for the whole step.
    fn show_command_form(
        &mut self,
        first_diagnostic: usize,
        start: usize,
        end: usize,
        replacement: &mut Option<String>,
    ) -> Option<String> {
        if let Some(diagnostic) = self.diagnostics[first_diagnostic..]
            .iter_mut()
            .find(|d| d.code == "CQL_FILTER_GLUED_TEXT")
            && let Some(form) = advice::aggregate_stage_alias(&self.query[start..end])
            && advice::slips::checked_replacement(self.query, start..end, &form)
        {
            diagnostic.message = format!("Use as= to name an aggregate result. Write {form}.");
            return None;
        }
        let stage = &self.query[start..end];
        if let Some((range, message)) =
            advice::limit_sorted_rows(self.query, start..end, &self.command_repairs)
        {
            self.replace_step_message(first_diagnostic, message, false, false);
            if let Some(diagnostic) = self.diagnostics[first_diagnostic..]
                .iter_mut()
                .find(|d| d.message.contains("Set the limit on the preceding sort"))
            {
                diagnostic.span = Some(Box::new(span(self.query, range.start, range.end)));
            }
            return None;
        }
        if self.diagnostics[first_diagnostic..].iter().any(|d| {
            d.code == "CQL_FILTER_GLUED_TEXT"
                && d.span.as_ref().is_some_and(|span| span.start == start)
                && d.message.starts_with(advice::FIXED_FILTER_VALUE)
                && d.message.contains(" Write ")
        }) && stage
            .split_whitespace()
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case("where"))
        {
            let stage_diagnostics = self.diagnostics.split_off(first_diagnostic);
            self.diagnostics
                .extend(stage_diagnostics.into_iter().filter(|d| {
                    !matches!(
                        d.code.as_str(),
                        "CQL_BARE_COMMAND_WORD" | "CQL_FOREIGN_STEP"
                    )
                }));
            return None;
        }
        let command = if self.after_aggregate && stage.trim().eq_ignore_ascii_case("count") {
            None
        } else {
            advice::step_command(
                self.query,
                start..end,
                self.projected_input.as_ref(),
                Some(&self.command_repairs),
                self.after_aggregate,
                replacement,
            )
        };
        if command.is_none()
            && self.diagnostics[first_diagnostic..]
                .iter()
                .any(|d| d.code == "CQL_FUNCTION_FILTER_COMPOSITION")
            && let Some(advisory) = self.diagnostics[first_diagnostic..]
                .iter()
                .find(|d| d.code == "CQL_BARE_COMMAND_WORD" && d.message.contains(". Leave out "))
                .cloned()
        {
            self.replace_step_message(first_diagnostic, advisory.message, false, false);
            if let Some(error) = self.diagnostics[first_diagnostic..]
                .iter_mut()
                .find(|d| d.code == "CQL_FUNCTION_FILTER_COMPOSITION")
            {
                error.span = advisory.span;
            }
            return None;
        }
        let names_form =
            |message: &str| message.contains(" Write ") || message.starts_with("Leave out ");
        // A finding about the operator covers the rest of the step. Its form then replaces all of it.
        let command = match command {
            Some(message) if names_form(&message) => Some(message),
            general => advice::filter_command(stage)
                .and_then(|body| {
                    self.diagnostics[first_diagnostic..].iter().find_map(|d| {
                        let span = d.span.as_ref()?;
                        if !matches!(d.code.as_str(), "CQL_OPERATOR_TEXT" | "CQL_NULL_TEXT")
                            || (span.start, span.end) != (end - body.len(), end)
                        {
                            return None;
                        }
                        let (_, form) = d.message.split_once(" Write ")?;
                        let form = form.strip_suffix(advice::QUOTE_PHRASE)?.strip_suffix('.')?;
                        advice::replacement_ready(self.query, start..end, form)
                            .then(|| format!("{} Write {form}.", advice::FILTER_STEP))
                    })
                })
                .or(general),
        };
        let recognized = command.is_some();
        let preserve_bare_warning =
            stage
                .split_once(char::is_whitespace)
                .is_some_and(|(command, body)| {
                    command.eq_ignore_ascii_case("where")
                        && !body.contains(['=', '<', '>'])
                        && !body
                            .trim_start()
                            .to_ascii_lowercase()
                            .starts_with("isnotempty(")
                });
        let mut form = None;
        if let Some(message) = command {
            let exact = names_form(&message);
            let code =
                self.replace_step_message(first_diagnostic, message, preserve_bare_warning, exact);
            if exact {
                if let Some(primary) = self.diagnostics[first_diagnostic..]
                    .iter_mut()
                    .find(|d| d.code == code)
                    && advice::filter_command(&self.query[start..end]).is_some()
                {
                    primary.span = Some(Box::new(span(self.query, start, end)));
                }
                form = Some(code);
            }
        }
        let exact = form.is_some();
        if recognized {
            let diagnostics = self.diagnostics.split_off(first_diagnostic);
            self.diagnostics
                .extend(diagnostics.into_iter().filter(|diagnostic| {
                    // A checked stats replacement already accounts for the borrowed dc() call.
                    let covered_distinct_count = exact
                        && diagnostic.code == "CQL_UNSUPPORTED_FUNCTION"
                        && stage
                            .split_whitespace()
                            .next()
                            .is_some_and(|word| word.eq_ignore_ascii_case("stats"))
                        && diagnostic.span.as_ref().is_some_and(|span| {
                            self.query[span.start..span.end]
                                .split_once('(')
                                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("dc"))
                        });
                    !(covered_distinct_count
                        || diagnostic.code == "CQL_FILTER_GLUED_TEXT"
                            && diagnostic.message.starts_with(advice::FIXED_FILTER_VALUE))
                }));
        }
        let diagnostics = &mut self.diagnostics[first_diagnostic..];
        if !recognized && diagnostics.iter().any(|d| d.message.contains(" Write ")) {
            return None;
        }
        for diagnostic in diagnostics {
            if recognized
                && !exact
                && matches!(
                    diagnostic.code.as_str(),
                    "CQL_FILTER_GLUED_TEXT" | "CQL_OPERATOR_TEXT" | "CQL_NULL_TEXT"
                )
                && let Some((reason, _)) = diagnostic.message.split_once(" Write ")
            {
                diagnostic.message = reason.to_owned();
            }
            if recognized
                && diagnostic.code == "CQL_UNSUPPORTED_FUNCTION"
                && let Some((reason, form)) = diagnostic
                    .message
                    .split_once(" In CQL, write ")
                    .or_else(|| diagnostic.message.split_once(" Write "))
            {
                let mut message = reason.to_owned();
                if !exact {
                    if let Some((function, _)) = form.split_once('(')
                        && bare_field(function)
                        && !reason.contains(&format!("{function}()"))
                    {
                        message.push_str(&format!(" Use {function}()."));
                    }
                    advice::add_example(stage, &mut message);
                }
                diagnostic.message = message;
            }
            if exact {
                continue;
            }
            if matches!(
                diagnostic.code.as_str(),
                "CQL_BARE_COMMAND_WORD"
                    | "CQL_BARE_FUNCTION_NAME"
                    | "CQL_FOREIGN_STEP"
                    | "CQL_FREE_TEXT_AFTER_AGGREGATE"
                    | "CQL_SQL_STATEMENT"
            ) || recognized
                && matches!(
                    diagnostic.code.as_str(),
                    "CQL_FUNCTION_FILTER_COMPOSITION" | "CQL_NUMERIC_FILTER"
                )
            {
                let suffix = diagnostic.message.ends_with(advice::QUOTE_COMMAND);
                if suffix {
                    diagnostic
                        .message
                        .truncate(diagnostic.message.len() - advice::QUOTE_COMMAND.len());
                }
                advice::add_example(stage, &mut diagnostic.message);
                if suffix {
                    diagnostic.message.push_str(advice::QUOTE_COMMAND);
                }
            }
        }
        form
    }

    fn replace_step_message(
        &mut self,
        first_diagnostic: usize,
        mut message: String,
        preserve_bare_warning: bool,
        exact: bool,
    ) -> String {
        let quote_command = !self.after_aggregate && message != advice::MISSING_TOP_PERCENT;
        let replacement_codes = [
            "CQL_FUNCTION_FILTER_COMPOSITION",
            "CQL_NUMERIC_FILTER",
            "CQL_FREE_TEXT_AFTER_AGGREGATE",
            "CQL_SQL_STATEMENT",
            "CQL_BARE_COMMAND_WORD",
            "CQL_BARE_FUNCTION_NAME",
            "CQL_OPERATOR_TEXT",
            "CQL_NULL_TEXT",
        ];
        // Only a form for the whole step takes the place of a finding about its operator.
        let codes = &replacement_codes[..if exact { 8 } else { 6 }];
        let diagnostics = &self.diagnostics[first_diagnostic..];
        let replace = codes.iter().find_map(|code| {
            diagnostics
                .iter()
                .position(|diagnostic| diagnostic.code == *code)
        });
        let Some(replace) = replace else {
            if quote_command {
                message.push_str(advice::QUOTE_COMMAND);
            }
            self.emit("CQL_FOREIGN_STEP", message, None, true);
            return "CQL_FOREIGN_STEP".into();
        };
        let primary = &diagnostics[replace];
        let code = primary.code.clone();
        if primary.code == "CQL_FREE_TEXT_AFTER_AGGREGATE" {
            message = format!("A text search cannot follow an aggregate. {message}");
        } else if matches!(
            primary.code.as_str(),
            "CQL_BARE_COMMAND_WORD" | "CQL_OPERATOR_TEXT" | "CQL_NULL_TEXT"
        ) && quote_command
            && !message.starts_with("Leave out ")
        {
            message.push_str(advice::QUOTE_COMMAND);
        }
        if diagnostics[replace].severity == Severity::Error {
            let stage = self.diagnostics.split_off(first_diagnostic);
            self.diagnostics
                .extend(
                    stage
                        .into_iter()
                        .enumerate()
                        .filter_map(|(i, mut diagnostic)| {
                            if i == replace {
                                diagnostic.message.clone_from(&message);
                                Some(diagnostic)
                            } else if diagnostic.code == "CQL_BARE_COMMAND_WORD"
                                && preserve_bare_warning
                            {
                                Some(diagnostic)
                            } else if matches!(
                                diagnostic.code.as_str(),
                                "CQL_BARE_FUNCTION_NAME"
                                    | "CQL_BARE_COMMAND_WORD"
                                    | "CQL_FILTER_FUNCTION"
                            ) {
                                None
                            } else {
                                Some(diagnostic)
                            }
                        }),
                );
        } else {
            self.diagnostics[first_diagnostic + replace].message = message;
        }
        code
    }
    fn unsupported(
        &mut self,
        code: &str,
        message: impl Into<String>,
        call: Option<&Call>,
        warning: bool,
    ) {
        self.emit(code, message, call, warning);
        self.diagnostics.last_mut().expect("just emitted").class = DiagnosticClass::Coverage;
    }
    fn field(&mut self, f: &str) {
        self.fields.insert(f.into());
        if self.local_binding(f).is_none() && !self.optional_reads.contains(f) {
            self.reads.insert(f.into());
        }
    }
    fn array_input(&mut self, prefix: &str) {
        let array = format!("{}[]", prefix.trim_end_matches("[]"));
        if self.projected_input.as_ref().is_some_and(|fields| {
            fields
                .iter()
                .any(|member| crate::app::array_covers(&array, member))
        }) {
            self.fields.insert(prefix.into());
        } else {
            self.field(&array);
        }
    }
    /// Whether an earlier step of this pipeline removed `field` or left it out of a closed projection.
    fn known_absent(&self, field: &str) -> bool {
        self.removed_input.contains(field)
            || (self.projected_input.as_ref())
                .is_some_and(|available| !projection_has(available, field))
    }
    fn known_field(&self, field: &str) -> bool {
        self.written.contains(field)
            || self
                .projected_input
                .as_ref()
                .is_some_and(|fields| fields.contains(field))
            || self.mapped_field.is_some_and(|mapped| mapped(field))
    }

    /// Whether the events of this step hold `field`. They do where an earlier step read or wrote
    /// it or a closed projection lists it. `None` where nothing tells.
    fn holds(&self, field: &str) -> Option<bool> {
        if self.known_absent(field) {
            return Some(false);
        }
        let listed = |fields: &BTreeSet<String>| fields.contains(field);
        let own = !self.aggregate_input
            && match field {
                "@timestamp" | "@rawstring" => self.stored_input || self.synthetic_input,
                "@id" | "@ingesttimestamp" => self.stored_input,
                _ => false,
            };
        (own || listed(&self.held_input) || self.projected_input.as_ref().is_some_and(listed))
            .then_some(true)
    }
    fn local_binding(&self, field: &str) -> Option<&(String, bool, Option<String>)> {
        let contains = |binding: &str, structured: bool, field: &str| {
            field == binding
                || structured
                    && field
                        .strip_prefix(binding)
                        .is_some_and(|tail| tail.starts_with('.') || tail.starts_with('['))
        };
        self.bindings
            .iter()
            .enumerate()
            .filter(|(index, (binding, structured, _))| {
                contains(binding, *structured, field)
                    && !self.bindings[index + 1..]
                        .iter()
                        .any(|(later, structured, _)| contains(later, *structured, binding))
            })
            .map(|(_, binding)| binding)
            .max_by_key(|(binding, _, _)| binding.len())
    }
    fn timestamp_format_is_parameter(&self, start: usize, end: usize) -> bool {
        self.query
            .get(start..end)
            .filter(|text| text.contains('?'))
            .and_then(|text| super::parser::call_without_defaults(text).ok())
            .is_some_and(|call| {
                catalog::resolve(&call).is_some_and(|resolved| {
                    matches!(resolved.arguments.get("format"), Some(Value::Parameter(_)))
                })
            })
    }
    fn projected_reads(
        &mut self,
        previous: BTreeSet<String>,
        available: Option<&BTreeSet<String>>,
        origin: ProjectionOrigin,
        removed: &BTreeSet<String>,
        call: Option<&Call>,
    ) {
        let fields = std::mem::replace(&mut self.fields, previous);
        self.fields.extend(fields);
        let reads = std::mem::take(&mut self.reads);
        let option_reads = std::mem::take(&mut self.option_reads);
        if !option_reads.is_empty()
            && let Some(stage) = self.stage_range
        {
            self.option_reads_by_stage.entry(stage).or_default().extend(
                option_reads
                    .into_iter()
                    .filter(|field| !reads.contains(field)),
            );
        }
        let defaults = std::mem::take(&mut self.default_reads);
        let lookup_input = self.lookup_input.take();
        let [patterns, key_patterns] = [
            available,
            lookup_input
                .as_ref()
                .and_then(|input| input.projected.as_ref()),
        ]
        .map(|fields| {
            fields
                .into_iter()
                .flatten()
                .filter(|f| f.contains(['*', '?']))
                .collect::<Vec<_>>()
        });
        for field in &reads {
            let (available, origin, removed, patterns) = if let Some(input) = &lookup_input
                && input.keys.contains(field)
            {
                (
                    input.projected.as_ref(),
                    input.origin,
                    &input.removed,
                    &key_patterns,
                )
            } else {
                (available, origin, removed, &patterns)
            };
            let absent = available.is_some_and(|fields| {
                !fields.contains(field)
                    && !element_of(fields, field)
                    && !patterns
                        .iter()
                        .any(|p| catalog::field_pattern_matches(p, field))
            });
            if !removed.contains(field)
                && !call.is_some_and(|call| call.name.eq_ignore_ascii_case("default"))
                && !self.mapped_field.is_some_and(|mapped| mapped(field))
                && !self
                    .listed_reads
                    .and_then(|listed| listed.get(&self.stage_range))
                    .is_some_and(|fields| fields.contains(field))
                && let Some((code, message, severity)) = self.output_advice.message(field)
            {
                if severity == Severity::Warning {
                    self.dropped.insert(field.clone());
                    self.explained_outputs
                        .entry(self.stage_range)
                        .or_default()
                        .insert(field.clone());
                    self.emit(code, message, call, true);
                    continue;
                }
                self.info(code, message, call);
            }
            let unverified_time = origin == ProjectionOrigin::UnverifiedFileTime
                && !self.timestamp_written
                && !removed.contains(field)
                && field == "@timestamp";
            let mut missing_default = false;
            for read in defaults.iter().filter(|read| read.field == field) {
                let from_file = unverified_time
                    && catalog::function(read.function)
                        .is_some_and(catalog::Function::needs_event_time);
                if !(from_file
                    || removed.contains(field)
                    || absent
                        && (origin != ProjectionOrigin::ReadPersistedAggregation
                            || read.function == "tail"))
                {
                    continue;
                }
                if read.function == "parseTimestamp"
                    && field == "@timezone"
                    && (self.timestamp_format_is_parameter(read.start, read.end)
                        || self
                            .diagnostics
                            .iter()
                            .rev()
                            .take_while(|diagnostic| {
                                diagnostic
                                    .span
                                    .as_ref()
                                    .is_some_and(|span| span.start >= read.start)
                            })
                            .any(|diagnostic| {
                                (matches!(
                                    diagnostic.code.as_str(),
                                    "CQL_TIME_FORMAT_LITERAL" | "CQL_TIMESTAMP_ZONE_MISSING"
                                ) || diagnostic.code == "CQL_ARGUMENT_VALUE"
                                    && diagnostic.message.starts_with("Invalid timestamp pattern"))
                                    && diagnostic
                                        .span
                                        .as_ref()
                                        .is_some_and(|span| span.start == read.start)
                            }))
                {
                    missing_default = true;
                    continue;
                }
                let (code, message) = if from_file {
                    (
                        missing_default_code(read),
                        format!(
                            "{}() needs @timestamp. Rows from readFile() have @timestamp only if the file has that column. If it does, add @timestamp=* before this call. Otherwise write @timestamp first.{}",
                            read.function,
                            if read.function == "slidingTimeWindow" {
                                " Use timestampField to name a different time column."
                            } else {
                                ""
                            }
                        ),
                    )
                } else {
                    (
                        missing_default_code(read),
                        missing_default_field(read, available),
                    )
                };
                self.emit(code, message, None, true);
                let diagnostic = self.diagnostics.last_mut().expect("just emitted");
                diagnostic.span = Some(Box::new(span(self.query, read.start, read.end)));
                diagnostic.reference =
                    catalog::function(read.function).map(|f| f.reference_id.into());
                missing_default = true;
            }
            if missing_default {
                self.dropped.insert(field.clone());
                continue;
            }
            if !(absent || removed.contains(field) && available.is_some()) {
                continue;
            }
            self.dropped.insert(field.clone());
            let mut code = "CQL_DROPPED_FIELD";
            let shown = named_field(field);
            let one_field = field
                .strip_suffix("[]")
                .is_some_and(|name| available.is_some_and(|fields| fields.contains(name)));
            let message = if one_field || removed.contains(field) {
                removed_field(field, one_field)
            } else {
                match origin {
                    ProjectionOrigin::CreateEvents => {
                        code = "CQL_SYNTHETIC_FIELD_BEFORE_PARSE";
                        let prefixes = patterns
                            .iter()
                            .filter_map(|pattern| pattern.strip_suffix('*'))
                            .filter(|prefix| !prefix.contains(['*', '?', '[']));
                        let prefixed: Vec<_> =
                            prefixes.map(|prefix| format!("{prefix}{field}")).collect();
                        if prefixed.is_empty() {
                            format!(
                                "createEvents emits raw strings, so {shown} does not exist until a step extracts it. Parse with kvParse() or parseJson(), or extract it with regex(), parseCsv() or an assignment, before reading it."
                            )
                        } else {
                            format!(
                                "{shown} does not exist here, because the parser before this step puts a prefix in front of every name. Read {}, or parse without the prefix.",
                                prefixed.join(" or ")
                            )
                        }
                    }
                    ProjectionOrigin::Correlate => correlate_drop_message(field),
                    ProjectionOrigin::ReadFile => format!(
                        "{shown} is not among the known readFile outputs. Include it in readFile(..., include=[...]) or the defining table, or recompute it before reading it."
                    ),
                    ProjectionOrigin::ReadPersistedAggregation => format!(
                        "'{field}' is absent from the stored fields selected here. Add '{field}' to the include list of readPersistedAggregation."
                    ),
                    ProjectionOrigin::Projected | ProjectionOrigin::UnverifiedFileTime => {
                        let missing = MissingRead {
                            query: self.query,
                            range: self.stage_range.map_or(0..0, |(start, end)| start..end),
                            missing: (reads.iter())
                                .filter(|read| {
                                    !removed.contains(*read)
                                        && available.is_some_and(|fields| {
                                            !projection_has(fields, read)
                                                && !element_of(fields, read)
                                        })
                                })
                                .map(String::as_str)
                                .collect(),
                            reads: &reads,
                            call,
                            available,
                            passed: &self.passed,
                            conditions: &self.conditions,
                            table_columns: &|table| self.table_columns.get(table)?.as_ref(),
                        };
                        let advice = missing.advice(field);
                        if let Some(bucket) = missing.rounding_bucket(field)
                            && let Some(series) = self.diagnostics.iter_mut().find(|diagnostic| {
                                diagnostic.code == "CQL_TIME_BUCKET_SERIES_LIMIT"
                                    && (diagnostic.span.as_ref())
                                        .is_some_and(|span| span.start == bucket.start)
                            })
                        {
                            series.message = format!("{TIME_SERIES} {advice}");
                        }
                        format!(
                            "{shown}{MISSING_OUTPUT}.{} {advice}",
                            available_fields(available),
                        )
                        .trim_end()
                        .to_owned()
                    }
                }
            };
            self.emit(code, message, call, true);
        }
        self.reads = reads;
    }
    /// Notes a step that names the fields it returns or adds, for advice about a missing one.
    fn remember_passed(&mut self, step: &Step, projected: Option<&BTreeSet<String>>) {
        let Some(projected) = projected else {
            self.passed.clear();
            return;
        };
        for passed in &mut self.passed {
            if passed.keys.iter().any(|key| !leaves_value(step, key)) {
                (Rc::make_mut(passed).keys).retain(|key| leaves_value(step, key));
            }
        }
        let call = match step {
            Step::Call(call) => Some(call),
            Step::Assign { value, .. } => catalog::assigned_aggregate(value),
            _ => None,
        };
        let name = call
            .and_then(|call| catalog::function(&call.name))
            .map(|spec| spec.name);
        let closes = !matches!(name, Some("rename" | "drop"))
            && (self.projected_input.as_ref()).is_none_or(|before| !before.is_subset(projected))
            || name == Some("select")
            || call
                .and_then(catalog::aggregate_outputs)
                .is_some_and(|(_, retains)| !retains);
        let source = call.and_then(catalog::resolve).is_some_and(|resolved| {
            resolved.function.resolved_effect(&resolved.arguments) == Effect::Source
        });
        if source {
            self.passed.clear();
        }
        if closes || matches!(name, Some("neighbor" | "match" | "join")) {
            self.passed.push(Rc::new(Passed {
                call: call.filter(|_| !source).cloned(),
                range: self.stage_range.map_or(0..0, |(start, end)| start..end),
                before: self.projected_input.clone(),
                closes,
                keys: (call.and_then(catalog::resolve))
                    .and_then(|step| {
                        step.arguments
                            .get("field")
                            .map(|keys| catalog::fields(keys))
                    })
                    .unwrap_or_default(),
            }));
        }
    }
    fn pipeline(&mut self, p: &Pipeline, context: QueryContext, tables: &mut BTreeSet<String>) {
        self.pipeline_state(p, context, tables, &mut PipelineState::default());
    }
    fn continuing_state(&self) -> PipelineState {
        PipelineState {
            narrowed: self.narrowed,
            after_aggregate: self.after_aggregate,
            unknown_rows: self.unknown_rows,
            projected: self.projected_input.clone(),
            projected_origin: self.projected_origin_input,
            removed: self.removed_input.clone(),
            timestamp_written: self.timestamp_written,
            times: self.times.clone(),
            silent: self.silent.clone(),
            ..PipelineState::default()
        }
    }
    fn branches(
        &mut self,
        branches: Vec<(&Pipeline, BTreeSet<String>)>,
        context: QueryContext,
        tables: &BTreeSet<String>,
        incoming: PipelineState,
    ) -> PipelineState {
        let context = if context == QueryContext::Plain {
            QueryContext::Conditional
        } else {
            context
        };
        let enclosing_branch = std::mem::replace(&mut self.in_branch, true);
        let opaque_reads = self.opaque_reads;
        let mut outcomes = Vec::new();
        for (pipeline, guaranteed) in branches {
            for original_step in &pipeline.steps {
                let semantic_step = original_step.semantic();
                let step = semantic_step.as_ref();
                match step {
                    Step::Call(call)
                    | Step::Assign {
                        value: Value::Call(call),
                        ..
                    } => self.branch_function(call),
                    Step::Filter(filter) => self.branch_filter(filter),
                    _ => {}
                }
            }
            let mut branch = incoming.clone();
            branch.present.extend(guaranteed);
            self.pipeline_state(pipeline, context, &mut tables.clone(), &mut branch);
            outcomes.push(branch);
        }
        self.in_branch = enclosing_branch;
        let mut merged = PipelineState::merge(&outcomes);
        self.opaque_reads = opaque_reads || merged.opaque_reads;
        merged.silent.merge_branch_truths(
            outcomes.iter().map(|branch| &branch.silent),
            &incoming.silent,
            |name| {
                self.mapped_field.is_some_and(|mapped| mapped(name))
                    || incoming
                        .projected
                        .as_ref()
                        .is_some_and(|fields| projection_has(fields, name))
                    || incoming.present.contains(name)
                    || incoming.held.contains(name)
            },
        );
        merged.ordered &= incoming.ordered;
        merged
    }
    fn branch_function(&mut self, call: &Call) {
        if catalog::function(&call.name).is_some_and(|f| first_aggregate(f.name, f.effect)) {
            self.emit("CQL_BRANCH_FUNCTION", format!("{}() cannot be used inside a case or match branch; aggregate before or after the conditional.", call.name), Some(call), false);
        } else if matches!(call.name.as_str(), "join" | "selfJoin" | "selfJoinFilter") {
            self.emit("CQL_BRANCH_FUNCTION", format!("{}() cannot be used inside a case or match branch; join before or after the conditional.", call.name), Some(call), false);
        }
    }
    fn branch_filter(&mut self, filter: &Filter) {
        match filter {
            Filter::Call(call) => self.branch_function(call),
            Filter::Not(filter) => self.branch_filter(filter),
            Filter::And(filters) | Filter::Or(filters) => {
                for filter in filters {
                    self.branch_filter(filter);
                }
            }
            _ => {}
        }
    }
    fn pipeline_state(
        &mut self,
        p: &Pipeline,
        context: QueryContext,
        tables: &mut BTreeSet<String>,
        state: &mut PipelineState,
    ) {
        const MAX_QUERY_STEPS: usize = 200;
        if p.steps.len() > MAX_QUERY_STEPS {
            self.emit(
                "CQL_STEP_LIMIT",
                format!(
                    "This pipeline has {} steps. Use at most {MAX_QUERY_STEPS} by removing redundant steps or splitting the work into separate queries.",
                    p.steps.len()
                ),
                None,
                false,
            );
        }
        self.nesting += 1;
        let enclosing_narrowed = self.narrowed;
        let enclosing_input = (
            self.aggregate_input,
            self.ordered_input,
            self.stored_input,
            self.synthetic_input,
            self.unknown_rows,
        );
        let enclosing_after_aggregate = self.after_aggregate;
        let enclosing_timestamp_written = self.timestamp_written;
        let enclosing_times = std::mem::replace(&mut self.times, std::mem::take(&mut state.times));
        let enclosing_silent =
            std::mem::replace(&mut self.silent, std::mem::take(&mut state.silent));
        let enclosing_reads = std::mem::take(&mut self.reads);
        let enclosing_option_reads = std::mem::take(&mut self.option_reads);
        let enclosing_regex_typos = std::mem::take(&mut self.regex_typos);
        let enclosing_output_advice = std::mem::replace(
            &mut self.output_advice,
            std::mem::take(&mut state.output_advice),
        );
        let enclosing_lookup_input = self.lookup_input.take();
        let enclosing_default_reads = std::mem::take(&mut self.default_reads);
        let enclosing_projection = self.projected_input.take();
        let enclosing_origin = self.projected_origin_input;
        let enclosing_passed = self.passed.clone();
        let enclosing_conditions = std::mem::take(&mut self.conditions);
        if state.projected.is_none() {
            self.passed.clear();
        }
        let every_event = !self.in_branch
            && !matches!(
                context,
                QueryContext::Subaggregate | QueryContext::Continuing
            );
        let enclosing_removed = std::mem::take(&mut self.removed_input);
        let PipelineState {
            mut has_input,
            mut aggregated,
            mut after_aggregate,
            mut synthetic,
            mut replaced,
            mut ordered,
            mut unknown_rows,
            mut narrowed,
            mut projected,
            mut projected_origin,
            mut removed,
            mut present,
            mut timestamp_written,
            mut implicit_time,
            times: _,
            silent: _,
            output_advice: _,
            mut held,
            rows,
            mut branch_reads,
            opaque_reads: mut opaque_branch,
        } = state.clone();
        // Inside the loop `fields` has those of one step, `earlier` has the others.
        let mut earlier = std::mem::take(&mut self.fields);
        let mut absent = BTreeSet::new();
        let mut filter_facts = BTreeMap::<&str, _>::new();
        let mut linked = false;
        // Order notes apply to a query's own stages, not to function arguments or branches.
        let own_stages = context == QueryContext::Plain
            && self.enclosed_queries == 0
            && self.aggregate_parents.is_empty();
        let mut order = own_stages.then(StageOrder::default);
        let enclosing_range = self.stage_range;
        let mut unused = Vec::<silent_functions::UnusedOutput>::new();
        let mut regex_typos = Vec::<(String, usize)>::new();
        let mut seen_case = false;
        for (index, original_step) in p.steps.iter().enumerate() {
            let named = std::mem::take(&mut self.fields);
            held.extend(named.iter().cloned());
            held.retain(|field| !absent.contains(field));
            absent.clear();
            earlier.extend(named);
            let first_diagnostic = self.diagnostics.len();
            self.stage_range = p
                .step_ranges
                .get(index)
                .filter(|range| !range.is_empty())
                .map(|range| (range.start, range.end));
            self.late_text = Some((String::new(), None));
            let mut quoted_comparisons = Vec::new();
            for (_, advice) in p.advisories.iter().filter(|(stage, _)| *stage == index) {
                if advice.code == "CQL_PATTERN_AS_TEXT"
                    && (advice.compared_pattern.is_none() && after_aggregate && !unknown_rows
                        || advice
                            .compared_pattern
                            .as_ref()
                            .is_some_and(|(field, text)| self.pipe_from_query(field, text))
                        || self.pattern_samples.is_none_or(|observed| {
                            advice.compared_pattern.as_ref().is_some_and(|(field, _)| {
                                observed(field, TextPattern::QuotedRegex, self.nesting > 1)
                            })
                        }))
                {
                    continue;
                }
                if after_aggregate
                    && !unknown_rows
                    && matches!(
                        advice.code,
                        "CQL_BARE_FUNCTION_NAME"
                            | "CQL_BARE_COMMAND_WORD"
                            | "CQL_SQL_STATEMENT"
                            | "CQL_FIELD_EXISTS_TEXT"
                    )
                {
                    self.late_text = Some((advice.message.clone(), advice.range.clone()));
                    continue;
                }
                // A name that an earlier step wrote is one field for certain.
                if matches!(
                    advice.code,
                    "CQL_MODULO_SPACING" | "CQL_OPERATOR_SPACING" | "CQL_OPERATOR_TEXT"
                ) && let Some(range) = advice.range.clone()
                    && self.query.get(range).is_some_and(|name| {
                        (advice.code != "CQL_OPERATOR_TEXT"
                            || name.contains('^')
                            || name.contains("**"))
                            && self.written.contains(name)
                    })
                {
                    continue;
                }
                let mut diagnostic = Diagnostic::warning(advice.code, &advice.message);
                if advice.informational {
                    diagnostic.severity = Severity::Info;
                }
                diagnostic.span = advice
                    .range
                    .as_ref()
                    .map(|range| Box::new(span(self.query, range.start, range.end)))
                    .or_else(|| self.location(None));
                self.diagnostics.push(diagnostic);
                if let Some((field, text)) = &advice.compared_pattern {
                    quoted_comparisons.push((field.as_str(), text.as_str()));
                }
            }
            let transformed;
            let step = if let Step::Filter(filter) = original_step
                && let Some(call) = filter.negated_transform()
            {
                self.emit(
                    "CQL_NEGATION_NO_EFFECT",
                    "Negation has no effect on this transform; the transform still runs.",
                    Some(call),
                    true,
                );
                transformed = Step::Call(call.clone());
                &transformed
            } else if let Step::Assign { field, value } = original_step
                && let Some(call) = catalog::aliased_call(field, value)
            {
                transformed = Step::Call(call);
                &transformed
            } else {
                original_step
            };
            let lookup_outputs = catalog::expression_lookup_outputs(step);
            // Lookup keys use the stage input, even when the lookup can write the same field.
            let changes_projection = match &lookup_outputs {
                Some(outputs) => {
                    !outputs.is_empty()
                        && (!removed.is_empty()
                            || projected
                                .as_ref()
                                .is_some_and(|fields| !outputs.is_subset(fields)))
                }
                None => projected.is_some() || !removed.is_empty(),
            };
            self.lookup_input = changes_projection.then(|| LookupInput {
                projected: projected.clone(),
                origin: projected_origin,
                removed: removed.clone(),
                keys: BTreeSet::new(),
            });
            match &lookup_outputs {
                Some(outputs) => {
                    for output in outputs {
                        present.remove(output);
                        filter_facts.remove(output.as_str());
                        record_output(&mut projected, &mut removed, output.clone());
                    }
                }
                None => {
                    projected = None;
                    projected_origin = ProjectionOrigin::Projected;
                    removed.clear();
                    present.clear();
                    filter_facts.clear();
                }
            }
            self.reads.clear();
            self.option_reads.clear();
            self.regex_typos.clear();
            self.default_reads.clear();
            self.opaque_reads = false;
            self.projected_input = projected.clone();
            self.projected_origin_input = projected_origin;
            self.removed_input = removed.clone();
            self.narrowed = narrowed;
            self.aggregate_input = aggregated;
            self.after_aggregate = after_aggregate && !unknown_rows;
            self.ordered_input = ordered;
            self.unknown_rows = unknown_rows;
            self.stored_input = !synthetic && !replaced;
            self.synthetic_input = synthetic;
            // A filter that needs @timestamp leaves only file rows that have it.
            timestamp_written |= projected_origin == ProjectionOrigin::UnverifiedFileTime
                && present.contains("@timestamp");
            self.timestamp_written = timestamp_written;
            if let Some(probe) = &self.command_probe
                && let Some((start, _)) = self.stage_range
                && let Some(input) = probe.inputs.iter().find(|input| start == input.start)
            {
                let missing_input = input.reads.iter().any(|field| self.known_absent(field));
                let occupied_output = input.writes.iter().any(|field| {
                    self.written.contains(field)
                        || projected
                            .as_ref()
                            .is_some_and(|fields| fields.contains(field))
                        || self.local_binding(field).is_some()
                });
                if !missing_input && !occupied_output {
                    probe.fits.set(probe.fits.get() + 1);
                }
            }
            if linked && !matches!(step, Step::Link { .. }) {
                if context == QueryContext::Mandatory {
                    self.emit("CQL_LINK_ORDER", LINK_ORDER, None, false);
                } else if context == QueryContext::Aggregation
                    && !aggregated
                    && !may_aggregate(step)
                {
                    self.emit("CQL_LINK_ORDER", AGGREGATION_LINK_ORDER, None, false);
                }
            }
            linked |= matches!(step, Step::Link { .. });
            self.nodes += 1;
            if self.nodes > MAX_NODES {
                self.unsupported(
                    "CQL_UNSUPPORTED_BUDGET",
                    "AST node budget exceeded.",
                    None,
                    false,
                );
                break;
            }
            if matches!(
                context,
                QueryContext::Mandatory | QueryContext::Aggregation | QueryContext::Subaggregate
            ) {
                let call = match step {
                    Step::Call(call)
                    | Step::Assign {
                        value: Value::Call(call),
                        ..
                    } => Some(call),
                    _ => None,
                };
                if let Some(call) = call
                    && let Some(resolved) = catalog::resolve(call)
                    && (matches!(
                        resolved.function.resolved_effect(&resolved.arguments),
                        Effect::Source | Effect::Definition | Effect::Correlation
                    ) || context == QueryContext::Mandatory
                        && resolved.function.resolved_effect(&resolved.arguments)
                            == Effect::Aggregate)
                {
                    self.emit(
                        "CQL_CORRELATION_BRANCH",
                        "Mandatory correlation queries cannot aggregate or replace the stream; aggregation queries cannot replace or nest correlation.",
                        Some(call),
                        false,
                    );
                }
            }
            if aggregated || replaced || synthetic {
                order = None;
            }
            if let Some(order) = &mut order {
                for (code, message) in order.notes(step, narrowed) {
                    let call = if let Step::Call(call) = step {
                        Some(call)
                    } else {
                        None
                    };
                    self.info(code, message, call);
                }
            }
            match original_step {
                _ if let Some(command) = self
                    .stage_range
                    .and_then(|(start, _)| ReplacedStep::at(self.borrowed, start)) =>
                {
                    filter_facts.retain(|field, _| command.leaves_value(field))
                }
                Step::Filter(f) if !f.has_call() && !filter_sets_fields(f) => {
                    if let Some(conflict) = check_conjunction(f, &mut filter_facts, None) {
                        self.emit(
                            "CQL_FILTER_CONTRADICTION",
                            conflict.message(false),
                            None,
                            true,
                        );
                    }
                    self.check_inequality_disjunctions(f, false);
                }
                step => filter_facts.retain(|field, _| leaves_value(step, field)),
            }
            self.texts_never_written(&p.steps[..index], step, &quoted_comparisons);
            let mut step_reads = BTreeSet::new();
            self.conditions = if every_event && self.projected_input.is_some() {
                filter_conditions(step)
            } else {
                vec![]
            };
            match step {
                Step::Filter(f) => {
                    self.silent_filter_numbers(f, &|name| present.contains(name));
                    let previous = std::mem::take(&mut self.fields);
                    std::mem::swap(&mut self.held_input, &mut held);
                    self.filter(f, tables, true, false, None, false);
                    std::mem::swap(&mut self.held_input, &mut held);
                    self.show_step_command(first_diagnostic);
                    if self.advises
                        && after_aggregate
                        && matches!(f, Filter::Compare { op, value: Pattern::Text(_), .. } if op == "=")
                        && let Some((start, end)) = self.stage_range
                        && let Some(projected) = projected.as_ref()
                        && let Some(form) =
                            advice::aggregate_division(self.query, start..end, projected)
                    {
                        self.emit("CQL_FOREIGN_STEP", format!(
                            "This step compares a field with text. To divide the aggregate results, write {form}."
                        ), None, true);
                    }
                    if let Some(probe) = &self.command_probe
                        && !probe.foreign.get()
                        && let Some((start, end)) = self.stage_range
                        && advice::recognizes_step(self.query, start..end)
                    {
                        probe.foreign.set(true);
                    }
                    if !after_aggregate && !unknown_rows {
                        self.check_or_free_text(f);
                    }
                    self.check_empty_negations(f, &present, &filter_facts);
                    present.extend(fields_proven_present(f));
                    absent = proven_absent(f);
                    narrowed |= narrowing_filter(f);
                    self.projected_reads(
                        previous,
                        projected.as_ref(),
                        projected_origin,
                        &removed,
                        None,
                    );
                    for pattern in positive_regexes(f) {
                        let captures = regex_outputs(pattern);
                        self.output_advice.remember(&captures);
                        timestamp_written |= captures.contains("@timestamp");
                        for cap in &captures {
                            self.times.write(cap);
                            removed.remove(cap);
                        }
                        self.written.extend(captures.iter().cloned());
                        self.fields.extend(captures.iter().cloned());
                        if let Some(available) = &mut projected {
                            available.extend(captures);
                        }
                    }
                }
                Step::Assign { field, value } => {
                    if self.advises
                        && let Value::String(text) = value
                        && let Some(form) = advice::slips::template_format(text)
                        && let Some((start, end)) = self.stage_range
                    {
                        let replacement =
                            format!("{} := {form}", crate::language::ast::field(field));
                        if advice::slips::checked_replacement(self.query, start..end, &replacement)
                        {
                            self.emit("CQL_TEXT_TEMPLATE", format!(
                                "This assignment keeps the braces as text. To insert field values, write {form}."
                            ), None, true);
                        }
                    }
                    self.output_field(field, None);
                    let previous = std::mem::take(&mut self.fields);
                    if let Value::Call(call) = value {
                        let resolved = catalog::resolve(call);
                        // eval() takes no named parameters; its assigned form stays unclassified.
                        if resolved.as_ref().is_some_and(|resolved| {
                            resolved.function.name != "eval"
                                && resolved.function.argument_kind("as").is_none()
                        }) {
                            let repair = self
                                .advises
                                .then(|| {
                                    let spec = catalog::function(&call.name)?;
                                    if spec.name == "neighbor" {
                                        let mut corrected = call.clone();
                                        corrected.args.push(Arg {
                                            name: Some("as".into()),
                                            value: Value::String(field.clone()),
                                        });
                                        advice::neighbor_repair(
                                            &corrected,
                                            false,
                                            self.aggregate_input,
                                        )
                                    } else {
                                        advice::names::known(
                                            &self.function_site(call, true),
                                            call,
                                            spec,
                                        )
                                        .or_else(|| {
                                            advice::borrowed_call(
                                                spec,
                                                self.query,
                                                call,
                                                true,
                                                self.aggregate_input,
                                            )
                                        })
                                    }
                                })
                                .flatten();
                            self.emit(
                                "CQL_ASSIGN_ALIAS",
                                repair.unwrap_or_else(|| "Direct assignment requires a function with an as parameter.".into()),
                                Some(call),
                                false,
                            );
                        } else if call
                            .args
                            .iter()
                            .any(|arg| arg.name.as_deref() == Some("as"))
                            || resolved
                                .is_some_and(|resolved| resolved.arguments.contains_key("as"))
                        {
                            self.emit("CQL_ASSIGN_ALIAS", "Direct assignment and an explicit as argument cannot be combined; choose one output name.", Some(call), false);
                        }
                    }
                    std::mem::swap(&mut self.held_input, &mut held);
                    if let Some(call) = catalog::aliased_call(field, value) {
                        let args = self.function(&call, tables, false, false, false);
                        self.projected_reads(
                            previous,
                            projected.as_ref(),
                            projected_origin,
                            &removed,
                            Some(&call),
                        );
                        if let Some(writes) = catalog::output_writes(&call) {
                            for written in writes.fields {
                                record_output(&mut projected, &mut removed, written);
                            }
                        }
                        if call.name.eq_ignore_ascii_case("rename") {
                            for (old, new) in catalog::rename_bindings(&args) {
                                if old != new {
                                    removed.insert(old.into());
                                    removed.remove(new);
                                }
                                if let Some(fields) = &mut projected {
                                    fields.remove(old);
                                    fields.insert(new.into());
                                }
                            }
                            rename_present(&args, &mut present);
                        }
                    } else if let Some(call) = catalog::assigned_aggregate(value) {
                        self.function(call, tables, false, false, false);
                        self.projected_reads(
                            previous,
                            projected.as_ref(),
                            projected_origin,
                            &removed,
                            Some(call),
                        );
                        projected = Some(BTreeSet::from([field.clone()]));
                        projected_origin = ProjectionOrigin::Projected;
                        removed.clear();
                        present.clear();
                        if call.name.eq_ignore_ascii_case("count") {
                            present.insert(field.clone());
                        }
                        aggregated = true;
                        ordered = false;
                        has_input = true;
                    } else {
                        self.assigned_value(field, value, tables);
                        self.projected_reads(
                            previous,
                            projected.as_ref(),
                            projected_origin,
                            &removed,
                            if let Value::Call(call) = value {
                                Some(call)
                            } else {
                                None
                            },
                        );
                        if present_after_assign(value, &present) {
                            present.insert(field.clone());
                        }
                    }
                    std::mem::swap(&mut self.held_input, &mut held);
                    timestamp_written |= field == "@timestamp";
                    implicit_time &= field != catalog::SELECT_IMPLICIT_TIMESTAMP;
                    if self.track_times {
                        self.assign_time(field, value);
                    }
                    if catalog::aliased_call(field, value).is_none() {
                        removed.remove(field);
                        if let Some(xs) = &mut projected {
                            xs.insert(field.clone());
                        }
                    }
                }
                Step::Case(branches) => {
                    let first_case = !std::mem::replace(&mut seen_case, true);
                    self.check_branch_order(branches.iter().map(retains_every_row), Some(branches));
                    let fallback = branches
                        .last()
                        .and_then(|branch| advice::slips::last_case_branch(self.query, branch));
                    if let Some((word, branch)) = &fallback {
                        let mut message = format!(
                            "The last branch searches event text for {}.",
                            quote(&self.query[word.clone()])
                        );
                        if self.advises
                            && let Some((start, end)) = self.stage_range
                            && advice::slips::checked_replacement(self.query, word.clone(), "*")
                        {
                            message.push_str(&format!(
                                " Write * for all other events. Write {}*{}.",
                                &self.query[start..word.start],
                                &self.query[word.end..end],
                            ));
                        } else {
                            message.push_str(" A bare * matches all remaining events.");
                        }
                        self.emit(advice::slips::FALLBACK, message, None, true);
                        self.diagnostics.last_mut().expect("just emitted").span =
                            Some(Box::new(span(self.query, branch.start, branch.end)));
                    }
                    let merged = self.branches(
                        branches.iter().map(|p| (p, BTreeSet::new())).collect(),
                        context,
                        tables,
                        PipelineState {
                            has_input,
                            aggregated,
                            after_aggregate,
                            synthetic,
                            replaced,
                            ordered,
                            unknown_rows,
                            narrowed,
                            projected: projected.clone(),
                            projected_origin,
                            removed: removed.clone(),
                            present: present.clone(),
                            timestamp_written,
                            implicit_time,
                            times: self.times.clone(),
                            silent: self.silent.clone(),
                            output_advice: self.output_advice.clone(),
                            held: held.clone(),
                            ..PipelineState::default()
                        },
                    );
                    if fallback.is_none()
                        && !merged.unknown_rows
                        && !branches.iter().any(|branch| {
                            matches!(
                                branch.steps.first(),
                                Some(Step::Filter(Filter::Text(Pattern::Any)))
                            ) || retains_every_row(branch)
                        })
                        && branches.iter().any(sets_fields)
                        && !(self.nesting == 1
                            && own_stages
                            && first_case
                            && branches.iter().all(source_dispatch))
                    {
                        self.emit("CQL_CASE_NO_DEFAULT", "case block has no catch-all (*) branch and drops events that match no clause. Add a '*' branch if unmatched events should be kept.", None, true);
                    }
                    aggregated = merged.aggregated;
                    after_aggregate = merged.after_aggregate;
                    synthetic = merged.synthetic;
                    replaced = merged.replaced;
                    ordered = merged.ordered;
                    unknown_rows = merged.unknown_rows;
                    narrowed = merged.narrowed;
                    projected = merged.projected;
                    projected_origin = merged.projected_origin;
                    removed = merged.removed;
                    present = merged.present;
                    timestamp_written = merged.timestamp_written;
                    implicit_time = merged.implicit_time;
                    self.times = merged.times;
                    self.silent = merged.silent;
                    self.output_advice = merged.output_advice;
                    step_reads = merged.branch_reads;
                }
                Step::Match { field, arms } => {
                    // The parser has already reported an unquoted `true` in front of other arms.
                    if !p.advisories.iter().any(|(stage, advice)| {
                        *stage == index && advice.code == "CQL_UNREACHABLE_BRANCH"
                    }) {
                        self.check_branch_order(arms.iter().map(catch_all_arm), None);
                    }
                    let previous = std::mem::take(&mut self.fields);
                    if arms.iter().any(|(pattern, _)| {
                        !matches!(pattern, Pattern::Any | Pattern::Predicate { .. })
                    }) {
                        self.field(field);
                    }
                    if !unknown_rows
                        && !narrowed
                        && field == "@rawstring"
                        && arms.iter().any(|(pattern, _)| costly_raw_pattern(pattern))
                    {
                        self.raw_scan_note(None);
                    }
                    if let Some(name) = arms.iter().find_map(|(pattern, _)| match pattern {
                        Pattern::Regex { pattern, .. } => regex_captures(pattern).pop_first(),
                        _ => None,
                    }) {
                        let tested = super::ast::field(field);
                        self.emit(
                            "CQL_MATCH_ARM_CAPTURE",
                            format!("A match arm pattern cannot contain a named capture group, such as (?<{name}>...). To extract the group, use a case branch instead: case {{ {tested} = /(?<{name}>...)/ | ... }}. To only test the value, write the group as (...) or (?:...)."),
                            None,
                            false,
                        );
                    }
                    for (pattern, _) in arms {
                        if let Pattern::Predicate { call, negated } = pattern {
                            self.function(call, tables, false, *negated, false);
                        } else {
                            self.pattern(pattern, false, false, false);
                        }
                    }
                    self.projected_reads(
                        previous,
                        projected.as_ref(),
                        projected_origin,
                        &removed,
                        None,
                    );
                    let mut silent = self.silent.clone();
                    silent.remember_inputs(&self.reads);
                    let merged = self.branches(
                        arms.iter()
                            .map(|(pattern, p)| {
                                let proven = match pattern {
                                    Pattern::Any => BTreeSet::new(),
                                    Pattern::Predicate { negated: true, .. } => BTreeSet::new(),
                                    Pattern::Predicate { call, .. } => {
                                        call_fields_proven_present(call)
                                    }
                                    _ => BTreeSet::from([field.clone()]),
                                };
                                (p, proven)
                            })
                            .collect(),
                        context,
                        tables,
                        PipelineState {
                            has_input,
                            aggregated,
                            after_aggregate,
                            synthetic,
                            replaced,
                            ordered,
                            unknown_rows,
                            narrowed,
                            projected: projected.clone(),
                            projected_origin,
                            removed: removed.clone(),
                            present: present.clone(),
                            timestamp_written,
                            implicit_time,
                            times: self.times.clone(),
                            silent,
                            output_advice: self.output_advice.clone(),
                            held: held.clone(),
                            ..PipelineState::default()
                        },
                    );
                    if !merged.unknown_rows
                        && !arms.iter().any(catch_all_arm)
                        && arms.iter().any(|(_, p)| sets_fields(p))
                    {
                        self.emit("CQL_CASE_NO_DEFAULT", "match block has no catch-all (*) arm and drops events that match no arm. Add a '*' arm if unmatched events should be kept.", None, true);
                    }
                    aggregated = merged.aggregated;
                    after_aggregate = merged.after_aggregate;
                    synthetic = merged.synthetic;
                    replaced = merged.replaced;
                    ordered = merged.ordered;
                    unknown_rows = merged.unknown_rows;
                    narrowed = merged.narrowed;
                    projected = merged.projected;
                    projected_origin = merged.projected_origin;
                    removed = merged.removed;
                    present = merged.present;
                    timestamp_written = merged.timestamp_written;
                    implicit_time = merged.implicit_time;
                    self.times = merged.times;
                    self.silent = merged.silent;
                    self.output_advice = merged.output_advice;
                    step_reads = merged.branch_reads;
                }
                Step::Link { field, target } => {
                    self.field(field);
                    if context == QueryContext::Aggregation && aggregated {
                        self.emit(
                            "CQL_LINK_AFTER_AGGREGATE",
                            "Aggregation links must precede aggregate functions.",
                            None,
                            false,
                        );
                    }
                    if !matches!(context, QueryContext::Mandatory | QueryContext::Aggregation) {
                        self.emit("CQL_LINK_PLACEMENT", LINK_PLACEMENT, None, false);
                    }
                    if !target.contains('.') {
                        self.emit(
                            "CQL_LINK_TARGET",
                            "Link target must include a query label and field.",
                            None,
                            false,
                        );
                    }
                }
                Step::Call(c) => {
                    let Some(spec) = catalog::function(&c.name) else {
                        unused.clear();
                        self.silent.opaque("");
                        if c.is_saved_query() {
                            self.saved_query_step(c);
                            self.dynamic_table_name = true;
                        } else {
                            self.unsupported(
                                "CQL_UNSUPPORTED_FUNCTION",
                                self.unknown_function(c, false),
                                Some(c),
                                false,
                            );
                        }
                        unknown_rows = true;
                        order = None;
                        has_input = true;
                        aggregated = false;
                        after_aggregate = false;
                        synthetic = false;
                        replaced = false;
                        ordered = false;
                        narrowed = false;
                        timestamp_written = false;
                        projected = None;
                        projected_origin = ProjectionOrigin::Projected;
                        removed.clear();
                        present.clear();
                        self.times.write_unknown("");
                        continue;
                    };
                    if spec.effect == Effect::Definition
                        && spec.name != "setTimeInterval"
                        && (self.nesting != 1 || has_input)
                    {
                        self.emit("CQL_TABLE_PLACEMENT", format!("{} declarations must form a top-level preamble before other operations.", spec.name), Some(c), false);
                    }
                    let previous = std::mem::take(&mut self.fields);
                    let preamble = self.nesting == 1 && !has_input && self.definitions == 0;
                    let has_original_time = !unknown_rows
                        && !state.aggregated
                        && !replaced
                        && !timestamp_written
                        && !removed.contains("@timestamp")
                        && projected
                            .as_ref()
                            .is_none_or(|fields| fields.contains("@timestamp"));
                    let row_cap_order = if matches!(spec.name, "head" | "tail") {
                        order_ignored_by_row_cap(&p.steps, index, c, spec.name, has_original_time)
                    } else {
                        None
                    };
                    let tail_lacks_time = spec.name == "tail" && self.known_absent("@timestamp");
                    if let Some((order, producer)) = row_cap_order
                        && !tail_lacks_time
                    {
                        let mut message = format!(
                            "{} after {producer} does not keep its order and can return rows from the other end.",
                            spec.name
                        );
                        let concrete = if matches!(producer, "sort" | "table" | "top") {
                            self.ordering_advice(&p.steps, order, index, spec.name)
                        } else {
                            None
                        };
                        let sorts = RowOrder::until(&p.steps, order)
                            .filter(|sorts| self.advises && sorts.several())
                            .and_then(|sorts| sorts.one_step(&p.steps, self.query));
                        match (spec.name, producer) {
                            (_, "top") => {
                                let call = concrete.unwrap_or_else(|| {
                                    let limit = row_cap(c, default_row_cap("head"))
                                        .filter(|limit| *limit != u64::MAX)
                                        .map_or_else(|| "N".into(), |limit| limit.to_string());
                                    format!("top(..., limit={limit})")
                                });
                                message.push_str(&format!(" Use {call} for the highest ranked rows. A rest row is extra when rest is enabled."));
                            }
                            (_, "bucket" | "timeChart") => {
                                let limit = row_cap(c, default_row_cap("head")).map_or_else(
                                    || "N".into(),
                                    |limit| {
                                        if limit == u64::MAX {
                                            "max".into()
                                        } else {
                                            limit.to_string()
                                        }
                                    },
                                );
                                message.push_str(&format!(" Use sort(_bucket, order=asc, limit={limit}) for the first buckets or order=desc for the last buckets. Use the actual bucket field if it has another name."));
                            }
                            _ if sorts.is_some() => {}
                            ("tail", _) => {
                                if let Some(call) = concrete {
                                    message.push_str(&format!(" Use {call} in place of tail to select the last rows of the {producer} result."));
                                } else {
                                    message.push_str(&format!(" To select the opposite end of the full input, reverse {producer}'s order and use {producer}(..., limit=N). If {producer} already capped the input, keep that cap and reverse the order in a separate sort to select from those capped rows."));
                                }
                            }
                            _ => {
                                if let Some(call) = concrete {
                                    message.push_str(&format!(
                                        " Use {call} to select the first rows in that order."
                                    ));
                                } else {
                                    message.push_str(&format!(" Use {producer}(..., limit=N) to select the first N rows in that order."));
                                }
                            }
                        }
                        if let Some(advice) = sorts {
                            message.push_str(&format!(" {advice}"));
                        } else if !p.steps[order + 1..index].iter().all(display_only) {
                            match producer {
                                "sort" | "table" | "top" => message.push_str(&format!(
                                    " Move filters and other row-changing stages ahead of {producer} when their inputs are available there. Keep projections that drop its input fields after it."
                                )),
                                _ => message.push_str(" Apply the sort after intervening filters so its limit applies to the buckets they keep."),
                            }
                        }
                        if p.steps[order + 1..index].iter().any(sequence_calculation) {
                            message = format!(
                                "{} after {producer} can return rows from the other end. Keep the full input to the sequence calculation. Sort its output with the intended keys and an explicit limit.",
                                spec.name
                            );
                        }
                        self.emit("CQL_SORT_HEAD", message, Some(c), true);
                    }
                    if spec.name == "table"
                        && let Some(table) = catalog::resolve(c)
                        && !table.arguments.contains_key("sortby")
                        && let Some((order, producer)) = preceding_order(&p.steps, index, "table")
                        && !(producer == "sort"
                            && has_original_time
                            && numeric_order_is(&table.arguments, "descending")
                            && chronological_sort(&p.steps, order, index, "descending"))
                    {
                        let asked = asked_rows(&p.steps, index).filter(|(_, cut)| {
                            !takes_parameters(self.query, [c].into_iter().chain(*cut))
                        });
                        let limit = asked.map_or_else(
                            || "N".into(),
                            |(limit, _)| {
                                if limit == u64::MAX {
                                    "max".into()
                                } else {
                                    limit.to_string()
                                }
                            },
                        );
                        if producer == "sort"
                            && p.steps[order + 1..index].iter().any(sequence_calculation)
                        {
                            self.info(
                                "CQL_SORT_HEAD",
                                format!("table can change the row order and cap the sequence result. Use table([...], sortby=FIELD, order=ORDER, limit={limit}) to set the table's order and row limit."),
                                Some(c),
                            );
                        } else {
                            let call = self
                                .ordering_advice(&p.steps, order, index, "table")
                                .unwrap_or_else(|| {
                                    format!(
                                        "table([...], sortby=FIELD, order=ORDER, limit={limit})"
                                    )
                                });
                            let after_top = if producer == "top" { " after top" } else { "" };
                            let place = match asked {
                                Some((_, Some(_))) => " in place of table() and head()",
                                _ => "",
                            };
                            let advice = format!(
                                " Use {call}{after_top}{place} to set its order, or set the intended limit in {producer} and use select([...])."
                            );
                            if !row_cap_covers(&p.steps[..index], c, "table") {
                                self.emit("CQL_SORT_HEAD", format!("table after {producer} does not keep its order and can return rows from the other end.{advice}"), Some(c), true);
                            } else if producer == "sort"
                                && !state.aggregated
                                && !replaced
                                && !removed.contains("@timestamp")
                                && projected
                                    .as_ref()
                                    .is_none_or(|fields| fields.contains("@timestamp"))
                                && p.steps[..order].iter().all(|step| {
                                    passes_rows_through(step)
                                        || is_call(
                                            step,
                                            &["head", "tail", "sort", "table", "setTimeInterval"],
                                        )
                                })
                            {
                                self.info(
                                    "CQL_SORT_HEAD",
                                    format!(
                                        "table keeps these rows and orders them by @timestamp.{advice}"
                                    ),
                                    Some(c),
                                );
                            }
                        }
                    }
                    if own_stages
                        && !unknown_rows
                        && matches!(spec.name, "sort" | "table" | "top")
                        && let Some(resolved) = catalog::resolve(c)
                        && !resolved.arguments.contains_key("limit")
                    {
                        let name = spec.name;
                        let later = &p.steps[index + 1..];
                        let top = name == "top";
                        let cap = if top {
                            u64::from(DEFAULT_TOP_LIMIT)
                        } else {
                            DEFAULT_ROW_LIMIT
                        };
                        let rest = top && resolved.arguments.contains_key("rest");
                        let following = following_row_cap(later, top);
                        let asks_for_more = following
                            .and_then(|(call, name)| row_cap(call, default_row_cap(name)))
                            .is_some_and(|limit| limit > cap + u64::from(rest));
                        if asks_for_more
                            && pipeline_row_effect(&p.steps[..index], None)
                                .bound
                                .is_none_or(|n| n > cap)
                        {
                            let rows = if top { "ranked rows" } else { "rows" };
                            let limit = if top {
                                "an explicit integer limit"
                            } else {
                                "limit=max or an explicit limit"
                            };
                            let advice = self
                                .one_ordered_step(&p.steps, index)
                                .unwrap_or_else(|| format!("Set {limit} in {name}()."));
                            self.emit("CQL_DEFAULT_ROW_LIMIT", format!("{name}() without limit keeps at most {cap} {rows}, fewer than the later row limit requests. {advice}"), Some(c), true);
                        } else if !top
                            && following.is_none()
                            && let upstream = pipeline_row_effect(&p.steps[..index], None)
                            && upstream.bound.is_none_or(|n| n > cap)
                        {
                            if !upstream.known {
                                self.info("CQL_DEFAULT_ROW_LIMIT", format!("{name}() without limit keeps at most 200 rows; CQLmatic cannot tell whether the earlier stages return more. Set limit=max (or an explicit limit) if they can."), Some(c));
                            } else if later.iter().all(|step| {
                                display_only(step)
                                    || name == "table"
                                        && matches!(step.semantic().as_ref(), Step::Call(call)
                                            if call.name.eq_ignore_ascii_case("rdns")
                                                && row_cap(call, default_row_cap("rdns"))
                                                    .is_some_and(|limit| limit >= cap))
                            }) {
                                self.info("CQL_DEFAULT_ROW_LIMIT", format!("{name}() without limit returns at most 200 rows. Set limit=max (or an explicit limit) if more than 200 rows may be needed."), Some(c));
                            } else {
                                let advice = self.one_ordered_step(&p.steps, index).unwrap_or_else(|| {
                                    format!("Set limit=max (or an explicit limit), or move aggregation before {name}().")
                                });
                                self.emit("CQL_DEFAULT_ROW_LIMIT", format!("{name}() without limit keeps at most 200 rows, so later stages only see the first 200. {advice}"), Some(c), true);
                            }
                        }
                    }
                    let enclosing = (
                        std::mem::replace(&mut self.held_input, std::mem::take(&mut held)),
                        self.rows_input,
                    );
                    self.rows_input = (spec.name == "slidingTimeWindow"
                        || c.args
                            .iter()
                            .any(|arg| matches!(arg.value, Value::Array(_) | Value::Query { .. })))
                    .then(|| pipeline_row_effect(&p.steps[..index], rows).bound)
                    .flatten();
                    let args = self.function(c, tables, false, false, preamble);
                    held = std::mem::replace(&mut self.held_input, enclosing.0);
                    self.rows_input = enclosing.1;
                    let time = catalog::SELECT_IMPLICIT_TIMESTAMP;
                    let time_available = !removed.contains(time)
                        && projected
                            .as_ref()
                            .is_none_or(|fields| projection_has(fields, time));
                    let aggregate_outputs = catalog::aggregate_outputs_with_time(c, time_available);
                    if self.track_times && spec.name != "eval" && aggregate_outputs.is_none() {
                        self.record_time_writes(c, spec, &args);
                    }
                    self.strict_default(c, spec.name, &args);
                    if matches!(spec.name, "bucket" | "timeChart") {
                        self.chart_advice(
                            c,
                            spec.name,
                            &args,
                            &p.steps[..index],
                            self.nesting > 1 || p.steps[index + 1..].iter().any(uses_series_rows),
                        );
                    }
                    if spec.name == "sort"
                        && args.get("limit").and_then(|v| v.text()) == Some("max")
                    {
                        self.info("CQL_SORT_LIMIT", "sort(limit=max) keeps at most the target's configured StateRowLimit. Check the result for a row cap.", Some(c));
                    }
                    if matches!(spec.name, "selfJoin" | "selfJoinFilter")
                        && args
                            .get("prefilter")
                            .is_some_and(|value| value.boolean() != Some(false))
                        && !self.clauses.is_empty()
                    {
                        self.lookup_input = Some(LookupInput {
                            projected: projected.clone(),
                            origin: projected_origin,
                            removed: removed.clone(),
                            keys: arg_fields(args.get("field").copied()),
                        });
                        for clause in std::mem::take(&mut self.clauses) {
                            removed.retain(|field| clause.removed.contains(field));
                            projected =
                                projected.zip(clause.projected).map(|(mut known, columns)| {
                                    known.extend(columns);
                                    known
                                });
                        }
                    }
                    let before_reads = self.diagnostics.len();
                    self.projected_reads(
                        previous,
                        projected.as_ref(),
                        projected_origin,
                        &removed,
                        Some(c),
                    );
                    if tail_lacks_time
                        && let Some((order, _)) = row_cap_order
                        && let Some(diagnostic) = self.diagnostics[before_reads..]
                            .iter()
                            .position(|d| d.code == "CQL_TAIL_WITHOUT_TIMESTAMP")
                    {
                        let replacement = self.ordering_advice(&p.steps, order, index, "tail");
                        let message = &mut self.diagnostics[before_reads + diagnostic].message;
                        if let Some(call) = replacement {
                            message.push_str(&format!(" To select the last rows of the ordered result without event time, keep the preceding row cap and use {call} in place of tail()."));
                        } else {
                            message.push_str(" To select the last rows of the ordered result without event time, keep the preceding row cap and use a sort with the opposite order and the intended limit in place of tail().");
                        }
                    }
                    let effect = spec.resolved_effect(&args);
                    if spec.name == "correlate" {
                        let resolved = catalog::resolve(c).expect("known function");
                        self.correlation(
                            c,
                            tables,
                            &args,
                            &resolved.queries,
                            &PipelineState {
                                has_input,
                                aggregated,
                                after_aggregate,
                                synthetic,
                                replaced,
                                ordered,
                                unknown_rows,
                                narrowed,
                                projected: projected.clone(),
                                projected_origin,
                                removed: removed.clone(),
                                present: present.clone(),
                                timestamp_written,
                                times: self.times.clone(),
                                silent: self.silent.clone(),
                                ..PipelineState::default()
                            },
                        );
                        if self.nesting != 1 {
                            self.emit(
                                "CQL_CORRELATION_PLACEMENT",
                                "correlate() must be at the top level of the main query. It cannot be used in a subquery such as defineTable(), in a branch or in a function argument.",
                                Some(c),
                                false,
                            );
                        }
                    }
                    if effect == Effect::Source {
                        implicit_time = false;
                        if has_input {
                            self.emit("CQL_SOURCE_DISCARDS_INPUT","This source replaces the event stream; preceding filters do not constrain its rows.",Some(c),true);
                        }
                        synthetic = c.name.eq_ignore_ascii_case("createEvents");
                        replaced = true;
                        unknown_rows = false;
                        timestamp_written = false;
                        self.times = TimeFields::default();
                        aggregated = false;
                        ordered = c.name.eq_ignore_ascii_case("readFile");
                        narrowed = false;
                        projected = None;
                        projected_origin = ProjectionOrigin::Projected;
                        removed.clear();
                        present.clear();
                        regex_typos.clear();
                    } else {
                        narrowed |= narrowing_call(c);
                        present.extend(call_fields_proven_present(c));
                    }
                    if effect == Effect::Correlation && (aggregated || replaced) {
                        self.emit(
                            "CQL_CORRELATION_PLACEMENT",
                            "Correlation cannot follow an aggregate or source replacement.",
                            Some(c),
                            false,
                        );
                    }
                    if implicit_time
                        && catalog::output_writes(c)
                            .is_some_and(|writes| writes.fields.contains(time))
                    {
                        implicit_time = false;
                    }
                    let incoming_projection = projected.clone();
                    let name = c.name.to_ascii_lowercase();
                    if name == "text:substring" {
                        self.shortened_text(c, &args);
                    }
                    match name.as_str() {
                        "select" => {
                            let time = catalog::SELECT_IMPLICIT_TIMESTAMP;
                            implicit_time = false;
                            let selected = literal_selection(c).map(|fields| {
                                let mut selected = expand_projection(
                                    fields,
                                    projected.as_ref(),
                                    &self.projection_names,
                                );
                                if removed.contains(time)
                                    || projected
                                        .as_ref()
                                        .is_some_and(|fields| !projection_has(fields, time))
                                {
                                    selected.remove(time);
                                } else if selected.insert(time.into()) {
                                    implicit_time = true;
                                }
                                selected
                            });
                            present.retain(|f| selected.as_ref().is_some_and(|s| s.contains(f)));
                            projected = selected;
                            if projected_origin != ProjectionOrigin::UnverifiedFileTime {
                                projected_origin = ProjectionOrigin::Projected;
                            }
                        }
                        "drop" => {
                            let drops = catalog::Drops::new(&args);
                            removed.extend(
                                drops.removed(|| self.projection_names.get().into_iter().flatten()),
                            );
                            present.retain(|f| drops.takes(f) == Some(false));
                            if let Some(xs) = &mut projected {
                                xs.retain(|f| drops.takes(f) != Some(true));
                            }
                        }
                        "rename" => {
                            rename_present(&args, &mut present);
                            for (old, new) in catalog::rename_bindings(&args) {
                                timestamp_written |= new == "@timestamp" && old != new;
                                implicit_time &= new != time || old == new;
                                if old != new {
                                    removed.insert(old.into());
                                    removed.remove(new);
                                }
                                if let Some(available) = &mut projected {
                                    available.remove(old);
                                    available.insert(new.into());
                                }
                            }
                        }
                        "join" => {
                            let keys = ["field", "key"]
                                .into_iter()
                                .filter_map(|name| args.get(name))
                                .flat_map(|keys| catalog::fields(keys));
                            let letter_case = self.key_case(keys, "compare lower() of both");
                            self.info("CQL_JOIN_COST",format!("join scans both sides and caps subquery rows and matches. Verify the requested cardinality and completion.{letter_case}"),Some(c));
                            if aggregated {
                                self.info(
                                    "CQL_JOIN_AFTER_AGGREGATE",
                                    "Check that join keys survived the preceding aggregation.",
                                    Some(c),
                                );
                            }
                            if let Some((field, process_key)) =
                                joined_comparison(&args, &p.steps[index + 1..])
                            {
                                if process_key {
                                    self.info(
                                        "CQL_JOIN_MAX",
                                        format!("join keeps one matching row per process key before comparing {field}. One row per process is suitable for its start or end event. Set max=N to keep multiple events per process."),
                                        Some(c),
                                    );
                                } else {
                                    self.emit(
                                        "CQL_JOIN_MAX",
                                        format!("join keeps one matching subquery row per key unless max is set, so the later comparison of {field} may test only one of several matches. Set max=<N> on join(...) to retain multiple matches per key, or, when one summary value per key suffices, aggregate the join subquery to one row per key with groupBy(...)."),
                                        Some(c),
                                        true,
                                    );
                                }
                            }
                            let listed = match args.get("include") {
                                None => Some(vec![]),
                                Some(include) => catalog::static_field_list(include)
                                    .filter(|names| !names.contains(&"*")),
                            };
                            if let Some(names) = listed {
                                for name in names {
                                    if name == time {
                                        projected_origin = ProjectionOrigin::Projected;
                                    }
                                    record_output(&mut projected, &mut removed, name.into());
                                }
                            } else {
                                projected = None;
                                projected_origin = ProjectionOrigin::Projected;
                                removed.clear();
                            }
                        }
                        "parsejson" | "kvparse"
                            if record_writes(c, &mut projected, &mut removed) => {}
                        "parsejson" | "kvparse" => {
                            let still_missing_zone = self.known_absent("@timezone")
                                && args.get("field").is_none_or(|value| {
                                    catalog::static_field_name(value) == Some("@rawstring")
                                })
                                && !["prefix", "as", "separator"]
                                    .iter()
                                    .any(|name| args.contains_key(*name))
                                && index
                                    .checked_sub(1)
                                    .and_then(|previous| p.steps.get(previous))
                                    .is_some_and(|step| {
                                        raw_events_without_timezone(step, spec.name == "parseJson")
                                    });
                            projected = None;
                            projected_origin = ProjectionOrigin::Projected;
                            removed.clear();
                            if still_missing_zone {
                                removed.insert("@timezone".into());
                            }
                        }
                        "definetable" | "remotetable" | "persistedaggregationtable" => {
                            if let Some(name) = args.get("name") {
                                if has_parameter(name) {
                                    self.dynamic_table_name = true;
                                } else if let Some(name) = name.text() {
                                    if !tables.insert(name.into()) {
                                        self.emit(
                                            "CQL_DUPLICATE_TABLE",
                                            "Table names must be unique.",
                                            Some(c),
                                            false,
                                        );
                                    } else if matches!(
                                        spec.name,
                                        "defineTable" | "persistedAggregationTable"
                                    ) {
                                        self.unused_tables.insert(name.into());
                                    }
                                }
                            }
                        }
                        "match" => {
                            let table_name = args.get("file").and_then(|v| v.text());
                            let columns = table_name
                                .and_then(|t| self.table_columns.get(t))
                                .and_then(|c| c.as_ref());
                            let includes = catalog::imported_fields(spec.name, &args, columns);
                            let match_warning = table_name.and_then(|table| {
                                let table_query = self.table_queries.get(table)?;
                                let (field, process_key) = matched_comparison(
                                    &args,
                                    columns,
                                    table_query,
                                    &p.steps[index + 1..],
                                )?;
                                match_nrows_warning(table, &field, &args, process_key)
                            });
                            if let Some((msg, warning)) = match_warning {
                                if warning {
                                    self.emit("CQL_MATCH_NROWS", msg, Some(c), true);
                                } else {
                                    self.info("CQL_MATCH_NROWS", msg, Some(c));
                                }
                            }
                            if let Some(includes) = includes {
                                for f in &includes {
                                    removed.remove(f);
                                }
                                if let Some(available) = &mut projected {
                                    available.extend(includes);
                                }
                            } else {
                                projected = None;
                                projected_origin = ProjectionOrigin::Projected;
                                removed.clear();
                            }
                        }
                        "asn" | "iplocation" | "ioc:lookup" | "findtimestamp" => {}
                        "matchasarray" => {
                            if args.get("asArray").is_some_and(|v| has_parameter(v)) {
                                projected = None;
                                removed.clear();
                            }
                        }
                        "objectarray:eval" if object_eval_without_mapping(&args) => {}
                        "setfield" => {
                            if let Some(Value::String(target)) = args.get("target") {
                                timestamp_written |= target == "@timestamp";
                                record_output(&mut projected, &mut removed, target.clone());
                            } else {
                                projected = None;
                                removed.clear();
                            }
                        }
                        "correlate" => {
                            projected = self.correlation_columns.get(&c.start).cloned().flatten();
                            projected_origin = ProjectionOrigin::Correlate;
                            removed.clear();
                        }
                        "splitstring" if !args.contains_key("index") => {
                            if args.get("as").is_some_and(|value| has_parameter(value)) {
                                projected = None;
                                projected_origin = ProjectionOrigin::Projected;
                                removed.clear();
                            } else if let Some(output) = spec.default_output(&args) {
                                record_output(&mut projected, &mut removed, format!("{output}[]"));
                            }
                        }
                        "eval" => {
                            if let Some(resolved) = catalog::resolve(c) {
                                for (field, value) in &resolved.ordered {
                                    if present_after_assign(value, &present) {
                                        present.insert(field.clone());
                                    }
                                }
                            }
                            timestamp_written |= args.contains_key("@timestamp");
                            for key in args.keys() {
                                removed.remove(key);
                            }
                            if let Some(available) = &mut projected {
                                available.extend(args.keys().cloned());
                            }
                        }
                        "default" => {
                            if let Some(fields) = args.get("field") {
                                let defaulted = catalog::fields(fields);
                                timestamp_written |= defaulted.contains("@timestamp");
                                present.extend(defaulted.iter().cloned());
                                for f in &defaulted {
                                    removed.remove(f);
                                }
                                if let Some(available) = &mut projected {
                                    available.extend(defaulted);
                                }
                            }
                        }
                        "createevents" => {
                            projected = Some(
                                ["@rawstring", "@timestamp", "@timestamp.nanos"]
                                    .map(String::from)
                                    .into(),
                            );
                            projected_origin = ProjectionOrigin::CreateEvents;
                        }
                        "readfile" => {
                            projected = args
                                .get("include")
                                .map(|v| catalog::fields(v))
                                .filter(|fields| !fields.contains("*"));
                            let names = catalog::resolve(c)
                                .expect("known function")
                                .resource_names();
                            if projected.is_none() {
                                let mut columns = BTreeSet::new();
                                let known = !names.is_empty()
                                    && names.iter().all(|name| {
                                        if let Some(Some(fields)) = self.table_columns.get(name) {
                                            columns.extend(fields.iter().cloned());
                                            true
                                        } else {
                                            false
                                        }
                                    });
                                projected = known.then_some(columns);
                            }
                            projected_origin = if projected.is_some()
                                || !names.is_empty()
                                    && names
                                        .iter()
                                        .all(|name| self.tables_with_time.contains(name))
                            {
                                ProjectionOrigin::ReadFile
                            } else {
                                ProjectionOrigin::UnverifiedFileTime
                            };
                            removed.clear();
                        }
                        "readpersistedaggregation" => {
                            projected = args.get("include").map(|v| catalog::fields(v));
                            projected_origin = ProjectionOrigin::ReadPersistedAggregation;
                            removed.clear();
                            present.clear();
                        }
                        "lowercase"
                            if args
                                .get("field")
                                .is_some_and(|value| catalog::sole_star(value)) =>
                        {
                            if catalog::lowercase_writes_names(&args) {
                                projected = None;
                                projected_origin = ProjectionOrigin::Projected;
                                removed.clear();
                                present.clear();
                                self.written.clear();
                            }
                        }
                        "regex" => {
                            if let Some(pattern) = args.get("regex").and_then(|v| v.text()) {
                                let captures = regex_outputs(pattern);
                                timestamp_written |= captures.contains("@timestamp");
                                for cap in &captures {
                                    removed.remove(cap);
                                }
                                self.written.extend(captures.iter().cloned());
                                self.fields.extend(captures.iter().cloned());
                                if let Some(available) = &mut projected {
                                    available.extend(captures);
                                }
                            }
                        }
                        _ => {
                            if let Some(output) = spec.default_output(&args).or_else(|| {
                                args.get("as").and_then(|v| v.text()).map(str::to_string)
                            }) {
                                timestamp_written |= output == "@timestamp";
                                removed.remove(&output);
                                if let Some(xs) = &mut projected {
                                    xs.insert(output);
                                }
                            } else if effect == Effect::Transform
                                && !record_writes(c, &mut projected, &mut removed)
                            {
                                projected = None;
                                projected_origin = ProjectionOrigin::Projected;
                                removed.clear();
                            }
                        }
                    }
                    if let Some((outputs, members)) = spec.named_outputs(&args) {
                        if spec.name == "matchAsArray" {
                            for array in members {
                                let base = array.trim_end_matches("[]");
                                if let Some(columns) = args
                                    .get("include")
                                    .filter(|value| !catalog::all_columns(value))
                                    .and_then(|value| catalog::static_field_list(value))
                                {
                                    for column in columns {
                                        record_output(
                                            &mut projected,
                                            &mut removed,
                                            format!("{array}.{column}"),
                                        );
                                    }
                                } else {
                                    record_output(
                                        &mut projected,
                                        &mut removed,
                                        format!("{base}[*].*"),
                                    );
                                }
                                record_output(&mut projected, &mut removed, array);
                            }
                        } else {
                            for member in members {
                                record_output(&mut projected, &mut removed, member);
                            }
                            for o in &outputs {
                                timestamp_written |= o == "@timestamp";
                                removed.remove(o);
                            }
                            if let Some(available) = &mut projected {
                                available.extend(outputs);
                            }
                        }
                    }
                    if let Some((outputs, retains)) = aggregate_outputs {
                        implicit_time &= retains && !outputs.contains(time);
                        if self.track_times && !outputs.is_empty() {
                            let times = self.aggregate_times(c, &args);
                            match spec.name {
                                "table" | "selectLast" | "selectFromMax" | "selectFromMin" => {}
                                "groupBy" | "bucket" | "top" => {
                                    let keys = arg_fields(args.get("field").copied());
                                    for output in outputs.difference(&keys) {
                                        self.times.write(output);
                                    }
                                    if let Some(overwrites) = catalog::grouped_overwrites(c) {
                                        for output in overwrites {
                                            self.times.write(&output);
                                        }
                                    }
                                }
                                _ => {
                                    for output in &outputs {
                                        self.times.write(output);
                                    }
                                }
                            }
                            self.times.sensor_aliases.extend(times.sensor_aliases);
                            self.times.seconds_durations.extend(times.seconds_durations);
                        }
                        timestamp_written |= outputs.contains("@timestamp")
                            && match spec.name {
                                "collect" | "table" | "selectLast" | "selectFromMax"
                                | "selectFromMin" | "selfJoin" | "series" | "session" => false,
                                "groupBy" | "bucket" => {
                                    !arg_fields(args.get("field").copied()).contains("@timestamp")
                                }
                                _ => true,
                            };
                        if !(retains && matches!(name.as_str(), "head" | "tail" | "sort")) {
                            present.clear();
                            if name == "count" {
                                present.extend(outputs.iter().cloned());
                            } else if name == "groupby"
                                && let Some(group_fields) =
                                    args.get("field").map(|v| catalog::fields(v))
                                && group_fields.len() == 1
                            {
                                present.extend(group_fields);
                            }
                        }
                        projected = if retains {
                            for o in &outputs {
                                removed.remove(o);
                            }
                            incoming_projection.map(|mut fields| {
                                fields.extend(outputs);
                                fields
                            })
                        } else {
                            projected_origin = ProjectionOrigin::Projected;
                            Some(if name == "table" {
                                expand_projection(
                                    outputs,
                                    incoming_projection.as_ref(),
                                    &self.projection_names,
                                )
                            } else {
                                removed.clear();
                                outputs
                            })
                        };
                    } else if effect == Effect::Aggregate {
                        present.clear();
                        // selectLast(["host*"]) keeps the names that fit. Other results are unknown.
                        let selected = args
                            .iter()
                            .find(|(argument, _)| spec.field_pattern_argument(argument));
                        if selected.is_none() {
                            removed.clear();
                            if name == "explain:astable" {
                                removed.insert("@timestamp".into());
                            }
                            self.times.sensor_aliases.clear();
                        }
                        projected = selected.map(|(_, value)| {
                            expand_projection(
                                catalog::fields(value),
                                incoming_projection.as_ref(),
                                &self.projection_names,
                            )
                        });
                        projected_origin = ProjectionOrigin::Projected;
                    } else if effect == Effect::Correlation {
                        implicit_time = false;
                        present.clear();
                    }
                    if matches!(effect, Effect::Aggregate | Effect::Correlation) {
                        aggregated = true;
                        unknown_rows = false;
                        if !matches!(
                            name.as_str(),
                            "accumulate"
                                | "neighbor"
                                | "partition"
                                | "slidingwindow"
                                | "slidingtimewindow"
                                | "statistics:holtwinters"
                        ) {
                            ordered =
                                matches!(name.as_str(), "head" | "tail" | "sort" | "table" | "top");
                        }
                    }
                    if effect != Effect::Definition {
                        has_input = true;
                    }
                }
            }
            self.remember_passed(step, projected.as_ref());
            self.output_advice.advance(step, &held, &self.reads);
            regex_typos.retain(|(name, diagnostic)| {
                if self.reads.contains(name) {
                    if !self
                        .listed_reads
                        .and_then(|reads| reads.get(&self.stage_range))
                        .is_some_and(|fields| fields.contains(name))
                    {
                        self.diagnostics[*diagnostic].severity = Severity::Warning;
                    }
                    false
                } else {
                    !self.written.contains(name)
                }
            });
            regex_typos.extend(
                self.regex_typos
                    .drain(..)
                    .filter(|(name, _)| !present.contains(name)),
            );
            if self.track_times {
                if projected.is_some() || !removed.is_empty() {
                    let missing = |name: &str| {
                        removed.contains(name)
                            || projected
                                .as_ref()
                                .is_some_and(|fields| !projection_has(fields, name))
                    };
                    for &name in SENSOR_TIME_FIELDS {
                        if !self.times.changed.contains(name) && missing(name) {
                            self.times.write(name);
                        }
                    }
                    self.times.seconds_durations.retain(|name| !missing(name));
                    self.times.sensor_aliases.retain(|name, _| !missing(name));
                }
                if let Some(outputs) = &lookup_outputs {
                    for output in outputs {
                        self.times.write(output);
                    }
                } else {
                    self.times.write_unknown("");
                }
            }
            if self.projected_input.is_none() {
                let missing = self
                    .reads
                    .iter()
                    .filter(|name| {
                        name.starts_with('_')
                            && bare_field(name)
                            && !self.removed_input.contains(*name)
                            && !self.known_field(name)
                            && !self
                                .listed_reads
                                .and_then(|reads| reads.get(&self.stage_range))
                                .is_some_and(|fields| fields.contains(*name))
                    })
                    .filter_map(|name| {
                        self.silent
                            .missing_default(name, self.aggregate_input)
                            .filter(|_| !steps_write(&p.steps[index + 1..], name, false))
                    })
                    .collect::<Vec<_>>();
                for (message, guessed) in missing {
                    if guessed {
                        self.emit("CQL_DEFAULT_OUTPUT", message, None, true);
                    } else {
                        self.info("CQL_DEFAULT_OUTPUT", message, None);
                    }
                }
            }
            self.silent
                .record(step, lookup_outputs.as_ref(), &self.reads, |name| {
                    removed.contains(name)
                        || projected
                            .as_ref()
                            .is_some_and(|fields| !projection_has(fields, name))
                });
            step_reads.extend(self.reads.iter().cloned());
            unused.retain_mut(|output| output.observe(&step_reads, self.opaque_reads, step));
            branch_reads.append(&mut step_reads);
            opaque_branch |= self.opaque_reads;
            implicit_time &= projected
                .as_ref()
                .is_some_and(|fields| fields.contains(catalog::SELECT_IMPLICIT_TIMESTAMP));
            if own_stages
                && !self.in_branch
                && let Step::Call(call) = original_step
                && let Some(output) = silent_functions::UnusedOutput::new(call)
            {
                unused.push(output);
            }
            if let Some(function) = match step {
                Step::Call(call)
                | Step::Assign {
                    value: Value::Call(call),
                    ..
                } => catalog::function(&call.name),
                _ => None,
            } {
                after_aggregate |= first_aggregate(function.name, function.effect);
            }
            if !matches!(step,Step::Call(c) if catalog::function(&c.name).is_some_and(|f|f.effect==Effect::Definition))
            {
                has_input = true;
            }
        }
        for output in unused {
            output.report(self, projected.as_ref(), &removed, projected_origin);
        }
        self.nesting -= 1;
        self.stage_range = enclosing_range;
        self.narrowed = enclosing_narrowed;
        (
            self.aggregate_input,
            self.ordered_input,
            self.stored_input,
            self.synthetic_input,
            self.unknown_rows,
        ) = enclosing_input;
        self.after_aggregate = enclosing_after_aggregate;
        self.timestamp_written = enclosing_timestamp_written;
        let times = std::mem::replace(&mut self.times, enclosing_times);
        let silent = std::mem::replace(&mut self.silent, enclosing_silent);
        self.reads = enclosing_reads;
        self.option_reads = enclosing_option_reads;
        self.regex_typos = enclosing_regex_typos;
        let output_advice = std::mem::replace(&mut self.output_advice, enclosing_output_advice);
        self.lookup_input = enclosing_lookup_input;
        self.default_reads = enclosing_default_reads;
        // The enclosing step may read fields inside this query.
        self.opaque_reads = true;
        self.projected_input = enclosing_projection;
        self.projected_origin_input = enclosing_origin;
        self.passed = enclosing_passed;
        self.conditions = enclosing_conditions;
        self.removed_input = enclosing_removed;
        *state = PipelineState {
            has_input,
            aggregated,
            after_aggregate,
            synthetic,
            replaced,
            ordered,
            unknown_rows,
            narrowed,
            projected,
            projected_origin,
            removed,
            present,
            timestamp_written,
            implicit_time,
            times,
            silent,
            output_advice,
            held,
            rows,
            branch_reads,
            opaque_reads: opaque_branch,
        };
        self.fields.append(&mut earlier);
    }
    fn check_branch_order(
        &mut self,
        mut catches_all: impl ExactSizeIterator<Item = bool>,
        case_branches: Option<&[Pipeline]>,
    ) {
        let branches = catches_all.len();
        if let Some(index) = case_branches.and_then(|branches| {
            let (_, earlier) = branches.split_last()?;
            earlier.iter().position(crate::assess::rejects_all)
        }) {
            self.emit(
                "CQL_FILTER_NO_EFFECT",
                format!(
                    "Branch {} of this case ends in false and drops nothing: an event that a branch filters out goes on to the next branch. To leave these events out, filter them out before the case.",
                    index + 1
                ),
                None,
                true,
            );
        }
        if let Some(index) = catches_all.position(|all| all)
            && index + 1 < branches
        {
            let mut message = format!(
                "The first branch that {} every event is branch {}. Later branches never run.",
                if case_branches.is_some() {
                    "keeps"
                } else {
                    "takes"
                },
                index + 1
            );
            let array = case_branches.and_then(|branches| {
                branches[index].steps.iter().find_map(|step| {
                    let Step::Call(call) = step else { return None };
                    if !call.name.eq_ignore_ascii_case("objectArray:eval") {
                        return None;
                    }
                    catalog::resolve(call)?
                        .arguments
                        .get("array")?
                        .text()?
                        .strip_suffix("[]")
                })
            });
            if let Some(array) = array {
                let example = quote(&format!("{array}[0].member"));
                message.push_str(&format!(
                    " objectArray:eval() keeps events even when the input array is missing. To route events by array, add an existence filter on an input member before the call, for example {example}=*."
                ));
            } else if let Some(joins) =
                case_branches.and_then(|branches| split_branches(branches, index))
            {
                message = format!(
                    "A ; starts a new branch, so the assignment after it is a branch that keeps every event, and later branches never run. To join it to the branch before it, write | in place of the ; before {joins}."
                );
            } else {
                message.push_str(" Move that branch last.");
            }
            self.emit("CQL_UNREACHABLE_BRANCH", message, None, true);
        }
    }
    fn check_inequality_disjunctions(&mut self, f: &Filter, same_disjunction: bool) {
        match f {
            Filter::And(terms) => {
                for term in terms {
                    self.check_inequality_disjunctions(term, false);
                }
            }
            Filter::Or(terms) => {
                if !same_disjunction {
                    let unconditional = disjoint_inequalities(f, &mut BTreeMap::new());
                    if let Some((name, first, second)) =
                        unconditional.or_else(|| guarded_inequalities(f, &mut BTreeMap::new()))
                    {
                        let name = field(name);
                        let first = quote(first);
                        let second = quote(second);
                        let message = if unconditional.is_some() {
                            format!(
                                "This OR always matches because {name} cannot equal both {first} and {second}. To exclude both values, write ({name}!={first} and {name}!={second})."
                            )
                        } else {
                            format!(
                                "These alternatives always match events that pass their shared filters because {name} cannot equal both {first} and {second}. To exclude both values in these alternatives, keep the shared filters and use ({name}!={first} and {name}!={second})."
                            )
                        };
                        self.emit("CQL_FILTER_NO_EFFECT", message, None, true);
                    }
                }
                // The same disjunction already includes every descendant joined only by OR.
                for term in terms {
                    self.check_inequality_disjunctions(term, true);
                }
            }
            _ => {}
        }
    }
    fn check_empty_negations(
        &mut self,
        f: &Filter,
        present: &BTreeSet<String>,
        facts: &BTreeMap<&str, Required<'_>>,
    ) {
        let target = match f {
            Filter::Compare {
                field,
                op,
                value: Pattern::Text(text),
                ..
            } if op == "!=" && text.is_empty() => {
                Some((field.as_str(), format!("{field} != \"\"")))
            }
            Filter::Not(inner) => match inner.as_ref() {
                Filter::Compare {
                    field,
                    op,
                    value: Pattern::Text(text),
                    ..
                } if op == "=" && text.is_empty() => {
                    Some((field.as_str(), format!("not {field} = \"\"")))
                }
                _ => None,
            },
            _ => None,
        };
        if let Some((field, expr)) = target {
            if !present.contains(field) {
                let tested = super::ast::field(field);
                let known = facts.get(field).and_then(|known| known.value);
                let message = if known == Some(RequiredValue::Absent) {
                    format!(
                        "{expr} also matches missing fields. A filter requires {tested} to be absent. Replace that absence filter with {tested}=* to require a present, nonempty value."
                    )
                } else {
                    format!(
                        "{expr} also matches events where {field} is missing; add {tested}=* (or match {tested}=/.+/) to require the field to be present."
                    )
                };
                self.emit("CQL_EMPTY_STRING_NEGATION", message, None, true);
            }
            return;
        }
        match f {
            Filter::And(xs) => {
                let mut local = present.clone();
                for x in xs {
                    local.extend(fields_proven_present(x));
                }
                for x in xs {
                    self.check_empty_negations(x, &local, facts);
                }
            }
            Filter::Or(xs) => {
                for x in xs {
                    self.check_empty_negations(x, present, facts);
                }
            }
            _ => {}
        }
    }
    fn is_borrowed_predicate_argument(&self, text: &str) -> bool {
        let Some((start, end)) = self.stage_range else {
            return false;
        };
        self.diagnostics.iter().rev().any(|diagnostic| {
            diagnostic.code == "CQL_FILTER_GLUED_TEXT"
                && diagnostic.message.starts_with(advice::FIXED_FILTER_VALUE)
                && diagnostic
                    .span
                    .as_ref()
                    .filter(|span| span.start >= start && span.end <= end)
                    .and_then(|span| self.query.get(span.start..span.end))
                    .is_some_and(|written| {
                        let folded = written.to_ascii_lowercase();
                        ["regex", "cidr"].iter().any(|name| {
                            folded.match_indices(name).any(|(at, name)| {
                                let tail =
                                    advice::filter_scope::trivia(&written[at + name.len()..]);
                                tail.strip_prefix('(').is_some_and(|argument| {
                                    matches!(
                                        super::parser::read_value(argument, 0),
                                        Some((Pattern::Text(value), _)) if value == text
                                    )
                                })
                            })
                        })
                    })
        })
    }

    /// Whether `text` starts or ends a phrase that has its own advice, such as `user.name is null`.
    fn is_part_of_phrase(&self, text: &str) -> bool {
        self.stage_range.is_some_and(|(start, end)| {
            self.diagnostics.iter().any(|diagnostic| {
                matches!(
                    diagnostic.code.as_str(),
                    "CQL_NULL_TEXT" | "CQL_OPERATOR_TEXT"
                ) && diagnostic
                    .span
                    .as_ref()
                    .filter(|span| span.start >= start && span.end <= end)
                    .and_then(|span| self.query.get(span.start..span.end))
                    .is_some_and(|phrase| {
                        phrase.starts_with(text) || phrase.trim_end_matches('"').ends_with(text)
                    })
            })
        })
    }

    /// Whether `text` follows a regex that ended early at a slash.
    fn is_rest_of_regex(&self, text: &str) -> bool {
        self.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "CQL_FILTER_GLUED_TEXT"
                && (diagnostic.message.strip_prefix(advice::slips::REGEX_END)).is_some_and(|rest| {
                    rest.strip_prefix(text)
                        .is_some_and(|rest| rest.starts_with([',', '.']))
                })
        })
    }
    fn check_or_free_text(&mut self, f: &Filter) {
        fn collect<'a>(xs: &'a [Filter], out: &mut Vec<&'a Filter>) {
            for x in xs {
                match x {
                    Filter::Or(nested) => collect(nested, out),
                    other => out.push(other),
                }
            }
        }
        match f {
            Filter::Or(xs) => {
                let mut alternatives = Vec::new();
                collect(xs, &mut alternatives);
                if let Some(field) = alternatives.iter().find_map(|x| match x {
                    Filter::Compare { field, .. } => Some(field.as_str()),
                    _ => None,
                }) && let Some(text) = alternatives.iter().find_map(|x| match x {
                    Filter::Text(Pattern::Text(text))
                        if text != "&&"
                            && !self.is_borrowed_predicate_argument(text)
                            && !self.is_part_of_phrase(text)
                            && !self.is_rest_of_regex(text) =>
                    {
                        Some(text.as_str())
                    }
                    _ => None,
                }) {
                    let field = super::ast::field(field);
                    let repair = if text.eq_ignore_ascii_case("null") {
                        format!(
                            "For events without the field, write {field}!=*. To compare the text, write {field}=\"{text}\"."
                        )
                    } else {
                        format!(
                            "Repeat the field name ({field}=\"{text}\") or use in({field}, values=[...])."
                        )
                    };
                    self.emit(
                        "CQL_OR_FREE_TEXT",
                        format!(
                            "In an or expression, bare text \"{text}\" searches the whole event instead of comparing {field}. {repair}"
                        ),
                        None,
                        true,
                    );
                }
                if let Some(field) = alternatives.iter().find_map(|x| match x {
                    Filter::Compare { field, .. } => Some(field.as_str()),
                    _ => None,
                }) && let Some(regex) = alternatives.iter().find_map(|x| match x {
                    Filter::Text(pattern @ Pattern::Regex { .. }) => Some(pattern.render()),
                    _ => None,
                }) {
                    self.emit(
                        "CQL_OR_FREE_TEXT",
                        format!(
                            "In an or expression, {regex} searches the whole event. Repeat the field name ({}={regex}) to search that field.",
                            super::ast::field(field)
                        ),
                        None,
                        true,
                    );
                }
                for alt in alternatives {
                    if !matches!(alt, Filter::Compare { .. } | Filter::Text(_)) {
                        self.check_or_free_text(alt);
                    }
                }
            }
            Filter::And(xs) => {
                for x in xs {
                    self.check_or_free_text(x);
                }
            }
            Filter::Not(inner) => self.check_or_free_text(inner),
            _ => {}
        }
    }
    fn unchanged_millisecond_field(&self, field: &str) -> bool {
        !self.unknown_rows
            && match field {
                "@timestamp" => !self.timestamp_written,
                "@ingesttimestamp" => self.stored_input && !self.times.changed.contains(field),
                _ => false,
            }
    }

    fn sensor_time(&self, field: &str) -> Option<SensorTime> {
        if let Some(&time) = self.times.sensor_aliases.get(field) {
            return Some(time);
        }
        let source = *SENSOR_TIME_FIELDS.iter().find(|&&name| name == field)?;
        if !self.stored_input || self.times.changed.contains(field) {
            return None;
        }
        let shape = self
            .time_samples
            .and_then(|samples| samples(field, self.nesting > 1))
            .unwrap_or(TimeShape::FractionalSeconds);
        Some((Some(source), shape))
    }

    fn millisecond_operand(&self, value: &Value) -> bool {
        match value {
            Value::Word(name) => {
                self.unchanged_millisecond_field(name)
                    || matches!(self.sensor_time(name), Some((_, TimeShape::Milliseconds)))
            }
            Value::Number(literal) => epoch_milliseconds(literal),
            Value::Call(c) => {
                c.args.is_empty()
                    && ["now", "start", "end"]
                        .iter()
                        .any(|name| c.name.eq_ignore_ascii_case(name))
            }
            Value::Binary {
                left, op, right, ..
            } if matches!(op.as_str(), "+" | "-") => {
                (millisecond_offset(right) && self.millisecond_operand(left))
                    || (millisecond_offset(left) && self.millisecond_operand(right))
            }
            _ => false,
        }
    }

    fn sensor_seconds<'v>(&self, value: &'v Value) -> Option<&'v str> {
        let Value::Word(name) = value else {
            return None;
        };
        self.sensor_time(name)
            .is_some_and(|(_, shape)| shape.seconds())
            .then_some(name)
    }

    fn coalesce_time(&self, args: &BTreeMap<String, &Value>) -> Option<SensorTime> {
        let time_of = |value: &Value| match value {
            Value::Word(field) => self.sensor_time(field),
            _ => None,
        };
        let mut members = args.get("expressions")?.items().iter();
        let (mut source, mut shape) = time_of(members.next()?)?;
        if shape == TimeShape::Other {
            return None;
        }
        for member in members {
            let (other_source, other_shape) = time_of(member)?;
            if shape != other_shape {
                if !shape.seconds() || !other_shape.seconds() {
                    return None;
                }
                shape = TimeShape::FractionalSeconds;
            }
            if source != other_source {
                source = None;
            }
        }
        Some((source, shape))
    }

    fn assign_time(&mut self, name: &str, value: &Value) {
        let sensor = match value {
            Value::Word(input) => self.sensor_time(input),
            Value::Call(call) if call.name.eq_ignore_ascii_case("coalesce") => {
                catalog::resolve(call).and_then(|r| self.coalesce_time(&r.arguments))
            }
            Value::Binary {
                left, op, right, ..
            } if op == "*" => match (left.as_ref(), right.as_ref()) {
                (Value::Word(input), factor) | (factor, Value::Word(input))
                    if numeric_literal(factor) == Some(1000.0) =>
                {
                    self.sensor_time(input)
                        .filter(|(_, shape)| shape.seconds())
                        .map(|(source, _)| (source, TimeShape::Milliseconds))
                }
                _ => None,
            },
            _ => None,
        };
        let seconds_duration = match value {
            Value::Word(input) => self.times.seconds_durations.contains(input),
            Value::Binary {
                left, op, right, ..
            } if op == "-" => {
                self.sensor_seconds(left).is_some() && self.sensor_seconds(right).is_some()
            }
            _ => false,
        };
        self.times.write(name);
        if let Some(time) = sensor {
            self.times.sensor_aliases.insert(name.into(), time);
        }
        if seconds_duration {
            self.times.seconds_durations.insert(name.into());
        }
    }

    fn aggregate_times(&self, call: &Call, args: &BTreeMap<String, &Value>) -> TimeFields {
        let members = args.get("function").into_iter().flat_map(|v| v.items());
        let calls = std::iter::once(call).chain(members.filter_map(|value| match value {
            Value::Call(call) => Some(call),
            _ => None,
        }));
        let duplicates = function_list::duplicate_outputs(call);
        let mut times = TimeFields::default();
        for call in calls {
            let Some(resolved) =
                catalog::resolve(call).filter(|r| !r.arguments.values().any(|v| has_parameter(v)))
            else {
                continue;
            };
            let function = resolved.function.name;
            let input = |argument| {
                resolved
                    .arguments
                    .get(argument)
                    .and_then(|v| catalog::static_field_name(v))
            };
            let source = match function {
                "min" | "max" | "range" if input("field").is_some() => input("field"),
                "top" if input("max").is_some() && !resolved.arguments.contains_key("sum") => {
                    input("max")
                }
                "selectLast" | "selectFromMin" | "selectFromMax" => None,
                _ => continue,
            };
            let rank = (function == "top").then(|| catalog::top_value_field(&resolved.arguments));
            if let Some((names, _)) = catalog::aggregate_outputs(call) {
                for name in names.difference(&duplicates) {
                    if rank.is_some_and(|rank| {
                        rank != name
                            || rank == "percent"
                                && resolved.arguments.get("percent").and_then(|v| v.boolean())
                                    == Some(true)
                    }) {
                        continue;
                    }
                    if let Some(time) = self.sensor_time(source.unwrap_or(name)) {
                        if function == "range" {
                            if time.1.seconds() {
                                times.seconds_durations.insert(name.clone());
                            }
                        } else {
                            times.sensor_aliases.insert(name.clone(), time);
                        }
                    }
                }
            }
        }
        times
    }

    fn record_time_writes(
        &mut self,
        call: &Call,
        spec: &catalog::Function,
        args: &BTreeMap<String, &Value>,
    ) {
        if matches!(spec.name, "match" | "join") {
            let columns = args
                .get("file")
                .and_then(|v| v.text())
                .and_then(|name| self.table_columns.get(name))
                .and_then(Option::as_ref);
            if args.get("include").is_some_and(|value| {
                catalog::all_columns(value) || catalog::static_field_list(value).is_none()
            }) {
                self.times.write_unknown("");
            } else if let Some(fields) = catalog::imported_fields(spec.name, args, columns) {
                for name in fields {
                    self.times.write(&name);
                }
            } else {
                self.times.write_unknown("");
            }
            return;
        }
        if spec.name == "rename" {
            for (from, to) in catalog::rename_bindings(args) {
                if from != to {
                    self.assign_time(to, &Value::Word(from.into()));
                    self.times.write(from);
                }
            }
            return;
        }
        let coalesced = (spec.name == "coalesce")
            .then(|| self.coalesce_time(args))
            .flatten();
        if let Some(writes) = catalog::output_writes(call) {
            for name in writes.fields {
                self.times.write(&name);
            }
            if let Some(time) = coalesced
                && let Some(output) = spec.default_output(args)
            {
                self.times.sensor_aliases.insert(output, time);
            }
            if let Some(prefix) = writes.dynamic_prefix {
                self.times.write_unknown(&prefix);
            }
            if spec.arguments.iter().any(|(name, _)| {
                spec.argument_role(name) == catalog::ArgumentRole::Output
                    && args.get(*name).map_or_else(
                        || spec.required.contains(name),
                        |value| has_parameter(value),
                    )
            }) {
                self.times.write_unknown("");
            }
        }
    }

    fn sensor_milliseconds(&mut self, name: &str, context: &str, call: Option<&Call>) {
        let shown = field(name);
        let description = match self.times.sensor_aliases.get(name) {
            Some(&(Some(source), _)) if source != name => {
                format!("{shown} holds {source}, which is in epoch seconds")
            }
            _ => format!("{shown} uses epoch seconds"),
        };
        self.emit(
            "CQL_SENSOR_TIME_UNITS",
            format!("{description}. Assign {shown} * 1000 to a field and use it {context}."),
            call,
            true,
        );
    }

    fn timestamp_seconds(&mut self, field: &str, literal: &str) {
        if self.unchanged_millisecond_field(field)
            && let Some(milliseconds) = epoch_seconds(literal)
        {
            self.emit(
                "CQL_TIMESTAMP_SECONDS",
                format!(
                    "{field} uses milliseconds. If {literal} is epoch seconds, write {milliseconds}."
                ),
                None,
                true,
            );
        }
    }
    fn filter(
        &mut self,
        f: &Filter,
        tables: &mut BTreeSet<String>,
        allows_global: bool,
        negated: bool,
        alternatives: Option<(&[Filter], bool)>,
        rewritten: bool,
    ) {
        if !self.unknown_rows
            && !self.narrowed
            && match f {
                Filter::Compare { field, value, .. } => {
                    field == "@rawstring" && costly_raw_pattern(value)
                }
                Filter::Text(pattern) => costly_raw_pattern(pattern),
                _ => false,
            }
        {
            self.raw_scan_note(None);
        }
        match f {
            Filter::Compare {
                field, op, value, ..
            } => {
                self.field(field);
                self.pattern(
                    value,
                    matches!(op.as_str(), "=" | "!=" | "like"),
                    allows_global && op == "=",
                    alternatives.is_none() && (negated || op == "!="),
                );
                // Raw JSON text has two backslashes, also in a value that the query cuts out of it.
                if let Pattern::Regex { pattern, flags } = value
                    && !matches!(field.as_str(), "@rawstring" | "event.original")
                    && !self.written.contains(field)
                    && !finds_json_key(pattern)
                    && let Some(single) = doubled_path_escape(pattern)
                {
                    let form = if single.is_empty() {
                        r"Write \\ where the text has a backslash, and one backslash in escapes such as \. and \s."
                            .into()
                    } else {
                        format!("Write /{single}/{flags}.")
                    };
                    self.emit(
                        "CQL_REGEX_PATH_ESCAPE",
                        format!("This regex escapes some characters twice, so it asks for a backslash that the text does not have. {form}"),
                        None,
                        true,
                    );
                }
                if let Pattern::Text(text) = value
                    && matches!(op.as_str(), "=" | "!=")
                {
                    let values = std::slice::from_ref(text);
                    self.check_text_patterns(
                        field,
                        values,
                        (op == "!=") != negated,
                        false,
                        None,
                        alternatives.and_then(|(arms, positive)| positive.then_some(arms)),
                    );
                }
                if let Pattern::Text(literal) = value {
                    if matches!(field.as_str(), "@timestamp" | "@ingesttimestamp") {
                        self.timestamp_seconds(field, literal);
                    } else if self.track_times
                        && epoch_milliseconds(literal)
                        && self
                            .sensor_time(field)
                            .is_some_and(|(_, shape)| shape.seconds())
                    {
                        self.sensor_milliseconds(field, "in the comparison", None);
                    }
                }
                if matches!(op.as_str(), ">" | ">=" | "<" | "<=")
                    && !matches!(value, Pattern::Parameter(_))
                    && !matches!(value,Pattern::Text(s) if s.trim().parse::<f64>().is_ok_and(f64::is_finite))
                {
                    let mut message =
                        "Numeric filter comparisons require a numeric literal.".to_owned();
                    if let Pattern::Text(text) = value
                        && let Some(advice) = numeric_date_advice(text)
                    {
                        message += &format!(" {advice}");
                    } else if let Pattern::Text(text) = value
                        && self.advises
                        && let Some((start, end)) = self.stage_range
                        && let Some(advice) = advice::unequal(self.query, start..end, field, text)
                    {
                        message += &format!(" {advice}");
                    }
                    self.emit("CQL_NUMERIC_FILTER", message, None, false);
                }
            }
            Filter::And(xs) | Filter::Or(xs) => {
                let is_or = matches!(f, Filter::Or(_));
                if is_or && xs.iter().any(has_capture_marker) {
                    self.unsupported(
                        "CQL_UNSUPPORTED_REGEX_FILTER_COMPOSITION",
                        "Regex capture markers inside OR are outside this profile.",
                        None,
                        false,
                    );
                }
                let mut rewritten = rewritten;
                if !rewritten && xs.iter().any(Filter::has_call) {
                    let repair = (self.advises && !negated)
                        .then(|| advice::filter_composition(f))
                        .flatten();
                    rewritten = repair.is_some();
                    self.emit(
                        "CQL_FUNCTION_FILTER_COMPOSITION",
                        repair.unwrap_or_else(|| "AND and OR cannot combine function calls. Use a pipe for conjunctions or case for alternatives.".into()),
                        None,
                        false,
                    );
                }
                let allows_global = allows_global && !is_or;
                for x in xs {
                    let alternatives = if is_or {
                        Some((xs.as_slice(), !negated))
                    } else {
                        alternatives
                    };
                    self.filter(x, tables, allows_global, negated, alternatives, rewritten)
                }
            }
            Filter::Not(x) => {
                if matches!(x.as_ref(), Filter::Not(inner) if matches!(inner.as_ref(), Filter::Call(_)))
                {
                    self.emit(
                        "CQL_FUNCTION_FILTER_COMPOSITION",
                        "A function call takes one negation. Two cancel each other, so remove both.",
                        None,
                        false,
                    );
                }
                self.filter(x, tables, false, true, alternatives, rewritten)
            }
            Filter::Call(c) => {
                if let Some(resolved) = catalog::resolve(c)
                    && resolved.function.resolved_effect(&resolved.arguments) != Effect::Filter
                    && !(negated && resolved.function.name == "join")
                {
                    if resolved.function.effect == Effect::Filter
                        || resolved.function.name == "matchAsArray"
                    {
                        self.unsupported(
                            "CQL_UNSUPPORTED_PREDICATE_EFFECT",
                            "This retaining argument form is not qualified in predicate context.",
                            Some(c),
                            false,
                        );
                    } else if !rewritten {
                        self.emit(
                            "CQL_FILTER_FUNCTION",
                            "This function cannot be used as a boolean filter.",
                            Some(c),
                            false,
                        );
                    }
                }
                let before = self.diagnostics.len();
                self.function(c, tables, false, negated, false);
                if self.advises
                    && let Some((start, _)) = self.stage_range
                {
                    for diagnostic in &mut self.diagnostics[before..] {
                        if diagnostic.code == "CQL_UNSUPPORTED_FUNCTION"
                            && let Some(range) = advice::filter_scope::predicate_message(
                                self.query,
                                start,
                                c.start..c.end,
                                c,
                                &mut diagnostic.message,
                            )
                        {
                            diagnostic.span =
                                Some(Box::new(span(self.query, range.start, range.end)));
                        }
                    }
                }
            }
            Filter::Text(p) => {
                if matches!(p, Pattern::Text(_)) || matches!(p, Pattern::Regex { .. }) {
                    self.free_text(None);
                }
                self.pattern(p, true, false, negated && alternatives.is_none());
            }
            Filter::Bool(_) => {}
        }
    }
    /// Reports a quoted regex or a network that a filter compares as text. The suggested form keeps
    /// every value of an `in()` list, and it ignores case when the list does.
    fn check_text_patterns(
        &mut self,
        name: &str,
        values: &[String],
        negative: bool,
        ignore_case: bool,
        call: Option<&Call>,
        alternatives: Option<&[Filter]>,
    ) {
        let Some(observed) = self.pattern_samples else {
            return;
        };
        let stored = |kind| observed(name, kind, self.nesting > 1);
        let kinds: Vec<_> = values.iter().map(|value| text_pattern(value)).collect();
        let is_network = |kind: &Option<TextPattern>| *kind == Some(TextPattern::Network);
        let networks = kinds.iter().any(is_network)
            && names_an_address(name)
            && !self.written.contains(name)
            && values
                .iter()
                .zip(&kinds)
                .all(|(value, kind)| !is_network(kind) || network_of_addresses(value))
            && !stored(TextPattern::Network);
        let Some((found, kind)) = values.iter().zip(&kinds).find_map(|(value, &kind)| {
            let kind = kind?;
            match kind {
                TextPattern::Network => networks,
                TextPattern::Regex => !stored(kind),
                TextPattern::QuotedRegex => false,
            }
            .then_some((quote(value), kind))
        }) else {
            return;
        };
        let name = field(name);
        let op = if negative { "!=" } else { "=" };
        let not = if negative { "not " } else { "" };
        let (mut subnets, mut listed, mut terms) = (Vec::new(), Vec::new(), Vec::new());
        for (value, kind) in values.iter().zip(&kinds) {
            match (kind, value.parse::<std::net::IpAddr>()) {
                (Some(TextPattern::Regex), _) => {
                    let cased = !value
                        .rsplit('/')
                        .next()
                        .is_some_and(|flags| flags.contains('i'));
                    let flag = if ignore_case && cased { "i" } else { "" };
                    terms.push(format!("{name}{op}{value}{flag}"));
                }
                (Some(TextPattern::Network), _) if networks => subnets.push(quote(value)),
                (_, Ok(address)) if networks => {
                    let bits = if address.is_ipv4() { 32 } else { 128 };
                    subnets.push(quote(&format!("{value}/{bits}")));
                }
                _ if ignore_case => listed.push(quote(value)),
                _ => terms.push(format!("{name}{op}{}", quote(value))),
            }
        }
        // A function call is a stage or a case branch of its own; it joins no other filter.
        let mut parts = Vec::new();
        if networks {
            let subnet = match subnets.as_slice() {
                [one] => one.clone(),
                all => format!("[{}]", all.join(", ")),
            };
            parts.push(format!("{not}cidr({name}, subnet={subnet})"));
        }
        if !listed.is_empty() {
            let values = listed.join(", ");
            parts.push(format!(
                "{not}in({name}, values=[{values}], ignoreCase=true)"
            ));
        }
        let calls = !parts.is_empty();
        parts.append(&mut terms);
        let form = match parts.as_slice() {
            [one] if networks && let Some(alternatives) = alternatives => {
                network_case(alternatives, &name, values, one, negative).map_or_else(
                    || format!("one branch per alternative, for example case {{ a=1; {one} }}"),
                    |case| format!("the stage {case}"),
                )
            }
            [one] if calls => format!("the stage {one}"),
            [one] => one.clone(),
            all if calls && negative => format!("the stages {}", all.join(" | ")),
            all if calls => format!("the stage case {{ {} }}", all.join("; ")),
            all if negative => all.join(" "),
            all => format!("({})", all.join(" or ")),
        };
        let mut hint = match kind {
            TextPattern::Network => format!("To find addresses in the network, use {form}."),
            TextPattern::Regex | TextPattern::QuotedRegex => {
                format!("To match the pattern, use {form}.")
            }
        };
        if networks {
            hint += " The text comparison is right when the field stores networks.";
        }
        self.emit(
            "CQL_PATTERN_AS_TEXT",
            format!("This filter compares {name} with the text {found}. {hint}"),
            call,
            true,
        );
    }
    fn pattern(
        &mut self,
        p: &Pattern,
        text_filter: bool,
        allows_global: bool,
        reject_capture: bool,
    ) {
        match p {
            Pattern::Regex { pattern, flags } => {
                if !allows_global && flags.contains('g') {
                    self.emit(
                        "CQL_REGEX_FLAGS",
                        "The g flag requires a positive field comparison outside OR or NOT. Use field=/pattern/g or regex(..., repeat=true) to extract each match.",
                        None,
                        false,
                    );
                }
                self.regex(
                    pattern,
                    flags,
                    None,
                    reject_capture,
                    text_filter && !reject_capture,
                );
            }
            Pattern::Parameter(name) => self.unsupported_parameter(name, text_filter),
            _ => {}
        }
    }
    fn unsupported_parameter(&mut self, name: &str, text_filter: bool) {
        self.opaque_reads = true;
        let rendered = parameter_name(name);
        let mut message = if text_filter {
            format!("Give the parameter a value to check the query, such as ?{{{rendered}=\"*\"}}.")
        } else {
            format!(
                "Use ?{{{rendered}=VALUE}} to supply the parameter and replace VALUE with a value that fits here."
            )
        };
        if rendered == name
            && let Some(index) = name.find(['*', '/'])
        {
            let (prefix, suffix) = name.split_at(index);
            let prefix = if prefix.is_empty() { "name" } else { prefix };
            if suffix.starts_with('/') {
                message.push_str(&format!(
                    " The slash is part of the bare parameter name. To use the shorter name, write ?{} and supply the complete path as its value.",
                    quote(prefix),
                ));
            } else {
                message.push_str(&format!(
                    " The star is part of the bare parameter name. To use a wildcard, write ?{} and include the star in the supplied value or default.",
                    quote(prefix),
                ));
            }
        }
        self.unsupported("CQL_UNSUPPORTED_PARAMETER", message, None, false);
    }
    fn saved_query_step(&mut self, call: &Call) {
        self.unsupported(
            "CQL_UNSUPPORTED_SYNTAX",
            "The checker did not read this saved query. It checks later stages without assuming what the saved query returns.",
            Some(call),
            false,
        );
        if call.args.iter().any(|argument| argument.name.is_none()) {
            self.emit(
                "CQL_ARGUMENT_REQUIRED",
                "Name each saved-query argument, as in field=example.",
                Some(call),
                false,
            );
        }
    }
    fn value(&mut self, v: &Value, tables: &mut BTreeSet<String>) {
        match v {
            Value::Call(c) => {
                self.function(c, tables, false, false, false);
            }
            Value::Array(xs) => {
                for x in xs {
                    self.value(x, tables)
                }
            }
            Value::Query { pipeline, .. } => {
                self.pipeline(pipeline, QueryContext::Plain, &mut tables.clone())
            }
            Value::Binary { left, right, .. } => {
                self.value(left, tables);
                self.value(right, tables);
            }
            Value::Unary { value, .. } => self.value(value, tables),
            Value::Parameter(parameter) => self.unsupported_parameter(&parameter.name, false),
            _ => {}
        }
    }
    fn parameters(&mut self, value: &Value, tables: &mut BTreeSet<String>) {
        match value {
            Value::Parameter(_) => self.value(value, tables),
            Value::Array(values) => {
                for value in values {
                    self.parameters(value, tables);
                }
            }
            Value::Call(call) => {
                for arg in &call.args {
                    self.parameters(&arg.value, tables);
                }
            }
            Value::Binary { left, right, .. } => {
                self.parameters(left, tables);
                self.parameters(right, tables);
            }
            Value::Unary { value, .. } => self.parameters(value, tables),
            _ => {}
        }
    }
    fn mutation(&mut self, field: &str, call: Option<&Call>) {
        if self
            .local_binding(field)
            .is_some_and(|(binding, structured, _)| *structured && field != binding)
        {
            self.unsupported(
                "CQL_UNSUPPORTED_PSEUDO_WRITE",
                "Structured element members are read-only in this profile.",
                call,
                false,
            );
        }
    }
    fn output_field(&mut self, field: &str, call: Option<&Call>) {
        self.written.insert(field.into());
        self.fields.insert(field.into());
        if !self
            .local_binding(field)
            .is_some_and(|(_, _, output)| output.as_deref() == Some(field))
        {
            self.mutation(field, call);
        }
        if super::plan::checked_text(field).is_err() {
            self.emit(
                "CQL_OUTPUT_FIELD",
                "Output field names cannot contain forbidden control characters.",
                call,
                false,
            );
        } else if field.trim().is_empty() {
            let refused = field.is_empty()
                && call.is_some_and(|call| call.name.eq_ignore_ascii_case("parseCsv"));
            let message = if refused {
                "parseCsv() needs a name for every column."
            } else {
                "This output has a blank name, which gives a column without a header. Give it a name if a later step or a reader needs one."
            };
            self.emit("CQL_OUTPUT_FIELD", message, call, !refused);
        }
    }
    /// Whether `value` fits a field argument of this kind once empty names count: one to read only
    /// if the query wrote it, and any that a pair gives to its output.
    fn fits_with_empty_names(&self, value: &Value, kind: &str) -> bool {
        let read = |item: &Value| {
            argument_type(item, "f") || item.text().is_some_and(|name| self.written.contains(name))
        };
        match (kind, value) {
            ("F", Value::Array(items)) => items.iter().all(read),
            ("P", Value::Array(pairs)) => pairs.iter().all(|pair| {
                matches!(pair, Value::Parameter(_))
                    || matches!(pair, Value::Array(pair) if matches!(pair.as_slice(),
                        [from, to] if read(from) && (argument_type(to, "f") || to.text().is_some())))
            }),
            ("f" | "F" | "P", item) => read(item),
            _ => false,
        }
    }
    /// The value of `name := value` or of one entry of eval().
    fn assigned_value(&mut self, name: &str, value: &Value, tables: &mut BTreeSet<String>) {
        let Value::Array(items) = value else {
            return self.scalar_value(value, tables);
        };
        let array = Value::String(format!("{name}[]")).render();
        let form = format!("array:append(array={array}, values={})", value.render());
        let plain = !items.is_empty() && !name.contains('[');
        let form = if self.advises && plain && advice::passes(&form) {
            form
        } else {
            "array:append(array=\"name[]\", values=[...])".into()
        };
        self.emit(
            "CQL_ARGUMENT_TYPE",
            format!("A field holds one value, not a list. To write a list, use {form}."),
            None,
            false,
        );
    }
    fn scalar_value(&mut self, v: &Value, tables: &mut BTreeSet<String>) {
        self.scalar_operand(v, tables, false, None, false);
    }
    fn scalar_operand(
        &mut self,
        v: &Value,
        tables: &mut BTreeSet<String>,
        in_sum: bool,
        test_filter: Option<&Call>,
        condition: bool,
    ) {
        match v {
            Value::Word(field) => self.field(field),
            Value::Call(c) => {
                if let Some(resolved) = catalog::resolve(c) {
                    let retaining_filter = resolved.function.effect == Effect::Filter
                        && resolved.function.resolved_effect(&resolved.arguments) != Effect::Filter;
                    let regex = resolved.function.name == "regex";
                    let captures = regex
                        && resolved.arguments.get("regex").and_then(|v| v.text())
                            .is_some_and(|pattern| !regex_captures(pattern).is_empty());
                    let extracting_regex = regex
                        && (captures || resolved.arguments.get("repeat").and_then(|v| v.boolean()) == Some(true));
                    if regex && condition {
                        if retaining_filter {
                            self.emit(
                                "CQL_CONSTANT_TEST",
                                "regex() with strict=false returns true for every event. Omit strict=false to test for a match.",
                                Some(c),
                                true,
                            );
                        }
                        if captures {
                            self.emit(
                                "CQL_REGEX_CONDITION_CAPTURE",
                                "regex() in this condition writes no named groups. To save the captures, put regex() in its own step before the condition. Set strict=false on that step to keep unmatched events.",
                                Some(c),
                                true,
                            );
                        }
                    }
                    let array_result = resolved.function.name == "splitString"
                        && !resolved.arguments.contains_key("index");
                    if array_result || (retaining_filter || extracting_regex) && !(condition && regex) {
                        let message = self.no_calculation_value(c, &resolved, condition);
                        self.unsupported("CQL_UNSUPPORTED_SCALAR_EFFECT", message, Some(c), false);
                    }
                    if condition && resolved.function.name == "parseXml"
                        && resolved.arguments.get("strict").is_none_or(|v| v.boolean() == Some(false))
                    {
                        self.emit(
                            "CQL_CONSTANT_TEST",
                            "parseXml() in this condition returns true for every event, even when it cannot read the XML. Run it in its own earlier step and test a field from the XML.",
                            Some(c),
                            true,
                        );
                    } else if !resolved.function.scalar_computation() {
                        let message = self.no_calculation_value(c, &resolved, condition);
                        self.unsupported("CQL_UNSUPPORTED_SCALAR_FUNCTION", message, Some(c), false);
                    }
                }
                self.function(c, tables, true, false, false);
            }
            Value::Binary {
                left,
                op,
                right,
                range,
            } => {
                let comparison = matches!(op.as_str(), "==" | "!=" | "<" | "<=" | ">" | ">=");
                let mut reported_pattern = false;
                if matches!(op.as_str(), "==" | "!=")
                    && let (Value::Word(field), Value::String(pattern)) = match (left.as_ref(), right.as_ref()) {
                        (Value::String(_), Value::Word(_)) => (right.as_ref(), left.as_ref()),
                        values => values,
                    }
                {
                    if let Some(call) = test_filter
                        && let Some(intent) = self.quoted_intent(Some(field), pattern)
                    {
                        let form = intent.term(Some(field), op == "!=", false);
                        self.quoted_pattern(Some(&form), intent.mixed_pipe_parts(), call);
                        reported_pattern = true;
                    } else if pattern.contains('*') {
                        self.info(
                            "CQL_EXPRESSION_WILDCARD",
                            "Expression equality compares * as literal text. For pattern matching, use wildcard(pattern=..., field=...) or a field filter.",
                            None,
                        );
                    }
                }
                if self.track_times && (comparison || op == "-") {
                    for (candidate, other) in [
                        (left.as_ref(), right.as_ref()),
                        (right.as_ref(), left.as_ref()),
                    ] {
                        if let Some(name) = self.sensor_seconds(candidate)
                            && self.millisecond_operand(other)
                        {
                            self.sensor_milliseconds(
                                name,
                                if comparison {
                                    "in the comparison"
                                } else {
                                    "in the subtraction"
                                },
                                None,
                            );
                            break;
                        }
                    }
                }
                let mut reported_timestamp_date = false;
                if comparison {
                    if !reported_pattern {
                        if let Value::Word(field) = left.as_ref() {
                            self.silent_test(field, op, right);
                        } else if let Value::Word(field) = right.as_ref() {
                            let reversed = match op.as_str() {
                                "<" => ">", ">" => "<", "<=" => ">=", ">=" => "<=", _ => op,
                            };
                            self.silent_test(field, reversed, left);
                        }
                    }
                    match (left.as_ref(), right.as_ref()) {
                        (Value::Word(field), Value::Number(literal))
                        | (Value::Number(literal), Value::Word(field))
                            if matches!(field.as_str(), "@timestamp" | "@ingesttimestamp") =>
                        {
                            self.timestamp_seconds(field, literal);
                        }
                        (Value::Word(field), value) | (value, Value::Word(field))
                            if self.unchanged_millisecond_field(field) =>
                        {
                            if let Some((date, milliseconds)) =
                                date_text(self.query, value).and_then(date_milliseconds)
                            {
                                self.emit(
                                    "CQL_TIMESTAMP_SECONDS",
                                    format!("{field} holds epoch milliseconds, not a date. For {date}, write {milliseconds}."),
                                    None,
                                    true,
                                );
                                if let Value::Binary { range: Some(date_range), .. } = value {
                                    self.diagnostics.last_mut().expect("just emitted").span =
                                        Some(Box::new(span(self.query, date_range.start, date_range.end)));
                                }
                                reported_timestamp_date = true;
                            }
                        }
                        _ => {}
                    }
                } else if op == "-"
                    && matches!(left.as_ref(), Value::Call(call) if call.name.eq_ignore_ascii_case("now") && call.args.is_empty())
                    && let Some(offset @ (60 | 300 | 900 | 3600 | 86400 | 604800)) =
                        long_literal(right)
                {
                    self.emit(
                        "CQL_SHORT_TIME_OFFSET",
                        format!("now() uses milliseconds. If you meant to subtract {offset} seconds, use {}.", offset * 1000),
                        None,
                        true,
                    );
                }
                if !reported_timestamp_date {
                    let operand_warning =
                        advice::operands::warning(v, self.query, self.stage_range, self.advises);
                    let constant_warning = if comparison {
                        advice::operands::constant_comparison(left, right)
                            .map(|message| ("CQL_CONSTANT_TEST", message))
                    } else {
                        None
                    };
                    for (code, message) in operand_warning.into_iter().chain(constant_warning) {
                        let mut diagnostic = Diagnostic::warning(code, message);
                        diagnostic.span = range
                            .as_ref()
                            .map(|r| Box::new(span(self.query, r.start, r.end)));
                        self.diagnostics.push(diagnostic);
                    }
                }
                let sum = op == "+";
                let truth_arithmetic = !comparison
                    && matches!(op.as_str(), "+" | "-" | "*" | "/" | "%")
                    && self.silent_truth_arithmetic(op, &[left, right], range.as_ref());
                let text_advice = if truth_arithmetic {
                    None
                } else if sum && !in_sum && sum_has_text(v) {
                    let call = joined_text(v).unwrap_or_else(|| "format()".into());
                    Some(format!(
                        "Arithmetic with text produces no value. To join the text, use {call}."
                    ))
                } else if matches!(op.as_str(), "-" | "*" | "/" | "%")
                    && (nonnumeric_text(left) || nonnumeric_text(right))
                {
                    Some("Arithmetic with text produces no value. Use numeric operands.".into())
                } else {
                    None
                };
                let has_text_advice = text_advice.is_some();
                if let Some(message) = text_advice {
                    let mut diagnostic = Diagnostic::warning("CQL_TEXT_ARITHMETIC", message);
                    diagnostic.span = range
                        .as_ref()
                        .map(|r| Box::new(span(self.query, r.start, r.end)));
                    self.diagnostics.push(diagnostic);
                }
                if !comparison && matches!(op.as_str(), "+" | "-" | "*" | "/" | "%")
                    && !truth_arithmetic && !has_text_advice
                {
                    self.silent_arithmetic(&[left, right]);
                }
                self.scalar_operand(left, tables, sum, None, false);
                self.scalar_operand(right, tables, sum, None, false);
            }
            Value::Unary { op, value } => {
                if matches!(op.as_str(), "+" | "-")
                    && !self.silent_truth_arithmetic(op, &[value], None)
                {
                    self.silent_arithmetic(&[value]);
                }
                self.scalar_operand(value, tables, false, None, condition && op == "!");
            }
            Value::Array(_) => self.emit(
                "CQL_ARGUMENT_TYPE",
                "An expression takes one value, not a list. To compare a field with several values, use in(field=..., values=[...]).",
                None,
                false,
            ),
            Value::Query { .. } => self.emit(
                "CQL_ARGUMENT_TYPE",
                "An expression takes one value, not a query in braces.",
                None,
                false,
            ),
            _ => self.value(v, tables),
        }
    }
    fn chart_advice(
        &mut self,
        call: &Call,
        name: &str,
        args: &BTreeMap<String, &Value>,
        before: &[Step],
        consumed: bool,
    ) {
        let parameter = if name == "bucket" { "field" } else { "series" };
        if !args.contains_key("limit")
            && let Some(value) = args.get(parameter)
            && !matches!(value, Value::Array(fields) if fields.is_empty())
            && !series_fit_default(value, before)
        {
            let (message, later) = if name == "bucket" && by_event_time(call) {
                let mut by_span = call.clone();
                (by_span.args).retain(|arg| arg.name.as_deref() != Some("field"));
                let form = if advice::row_order::takes_parameters(self.query, [call]) {
                    String::new()
                } else {
                    format!(" Write {}.", by_span.render())
                };
                (
                    format!(
                        "{TIME_SERIES} bucket() already groups by time, so leave out field.{form}"
                    ),
                    "",
                )
            } else {
                (
                    format!(
                        "{name} with {parameter} defaults to limit=10 series (maximum 500; limit=max is not supported). Set an explicit integer limit up to 500 when more series are possible."
                    ),
                    " Later steps can give a different answer when series are omitted.",
                )
            };
            if consumed {
                self.emit(
                    "CQL_TIME_BUCKET_SERIES_LIMIT",
                    format!("{message}{later}"),
                    Some(call),
                    true,
                );
            } else {
                self.info("CQL_TIME_BUCKET_SERIES_LIMIT", message, Some(call));
            }
        }

        let fixed_span = args
            .get("span")
            .and_then(|value| value.text())
            .and_then(|text| Some((text, bucket_span_millis(text)?)));
        let Some((span_text, span)) = fixed_span else {
            self.info("CQL_TIME_BUCKET_LIMIT", "Bucket boundaries depend on the query window and timezone. Trailing data can add a bucket, and series and memory caps can discard groups.", Some(call));
            return;
        };
        let minimum = args
            .get("minSpan")
            .and_then(|value| value.text())
            .and_then(|text| Some((text, bucket_span_millis(text)?)));
        let (width_text, width) = minimum
            .filter(|&(_, minimum)| minimum > span)
            .unwrap_or((span_text, span));
        let maximum = width * 1500;
        let outside_window = self
            .bucket_window_ms
            .filter(|window| !(width..=maximum).contains(window));
        let mut message = if let Some(window) = outside_window {
            let floor = minimum.map_or(1, |(_, duration)| duration);
            let preferred = usual_bucket_span(window, floor);
            let mut note = format!(
                "For a search window of {}, span={width_text} is outside the fixed-width range. Use span={preferred}",
                chart_duration(window)
            );
            if window < floor {
                note.push_str(&format!(" and lower minSpan to {preferred}"));
            }
            note.push_str(" to keep a fixed width.");
            if span == 60_000 && window > span * 1500 {
                note.push_str(r#" For counts per minute, use minute := formatTime("%Y-%m-%d %H:%M", field=@timestamp) | groupBy([minute], limit=max)."#);
            }
            note
        } else if width > span {
            format!("Use span={width_text} to request that width explicitly.")
        } else {
            format!(
                "span={span_text} holds for a search window from {} to {} (at most 1,500 buckets). Outside that range the span changes without notice. The time zone sets bucket boundaries, and trailing data can add a bucket.",
                chart_duration(span),
                chart_duration(maximum)
            )
        };
        if width > span {
            message =
                format!("minSpan={width_text} raises span={span_text} to {width_text}. {message}");
        }
        if args.contains_key("buckets") {
            message.push_str(" buckets has no effect when span sets a fixed width.");
        }
        if outside_window.is_some() || width > span {
            let code = if consumed {
                "CQL_TIME_BUCKET_SPAN_CHANGED"
            } else {
                "CQL_TIME_BUCKET_LIMIT"
            };
            self.emit(code, message, Some(call), true);
        } else {
            self.info("CQL_TIME_BUCKET_LIMIT", message, Some(call));
        }
    }

    fn no_calculation_value(
        &self,
        call: &Call,
        resolved: &catalog::ResolvedCall<'_>,
        condition: bool,
    ) -> String {
        let name = resolved.function.name;
        let args = &resolved.arguments;
        if name == "eval"
            && let Some(target) = self.assignment_target(call)
            && let [(output, value)] = resolved.ordered.as_slice()
        {
            return format!(
                "eval() writes {} directly and gives the assignment no value. Write {target} := {}.",
                field(output),
                value.render()
            );
        }

        let output = match name {
            "rename" => catalog::rename_bindings(args)
                .first()
                .map(|(_, new)| (*new).into()),
            "kvParse" => None,
            "splitString" => resolved
                .function
                .default_output(args)
                .map(|prefix| format!("{prefix}[0]")),
            "join" | "match" => catalog::imported_fields(name, args, None)
                .and_then(|fields| fields.into_iter().find(|name| name != "*")),
            _ => resolved
                .function
                .default_output(args)
                .or_else(|| {
                    catalog::output_writes(call)?
                        .fields
                        .into_iter()
                        .find(|name| !name.starts_with("@error"))
                })
                .or_else(|| {
                    args.get("as")
                        .and_then(|value| catalog::static_field_name(value))
                        .map(str::to_owned)
                }),
        };
        let consequence = if condition {
            "so it cannot test a field value"
        } else {
            "so there is no result to write"
        };
        let use_field = output.map_or_else(
            || "use an output field from that step".into(),
            |name| format!("use its {} output", field(&name)),
        );
        format!(
            "{name}() gives no value inside a calculation, {consequence}. Run it in its own earlier step and {use_field}."
        )
    }

    fn star_field_arguments(
        &mut self,
        call: &Call,
        function: &catalog::Function,
        args: &BTreeMap<String, &Value>,
    ) {
        if function.name == "drop" && catalog::Drops::new(args).takes_all() {
            self.emit("CQL_STAR_FIELD", "This pattern removes every field, and events without a field leave the search, so nothing is left. Name the fields to remove, or keep the ones you need with select([...]).", Some(call), true);
        }
        let literal_call = self.query.get(call.start..call.end).and_then(|text| {
            text.contains("?{")
                .then(|| super::parser::call_without_defaults(text).ok())
                .flatten()
        });
        let literal_args = literal_call.as_ref().and_then(catalog::resolve);
        let field_args = literal_args
            .as_ref()
            .map_or(args, |resolved| &resolved.arguments);
        for name in field_args.keys() {
            let unwritten_star = |field: &&str| {
                !self.known_stars.is_some_and(|known| {
                    known.contains(&((call.start, call.end), name.clone(), (*field).into()))
                }) && if function.argument_role(name) == catalog::ArgumentRole::ForeignField {
                    !matches!(args.get("query"), Some(Value::Query { pipeline, .. })
                            if pipeline_writes(pipeline, field, false))
                } else {
                    !self.written.contains(*field)
                }
            };
            let star = function
                .literal_star_fields(name, field_args, args)
                .into_iter()
                .find(unwritten_star);
            let Some(star) = star else { continue };
            let remedy = match (function.name, name.as_str()) {
                ("select", _) => "Omit select() to keep all fields, or name the fields to keep.",
                ("selectLast", _) => {
                    "Name the fields to keep, or use tail(1) to keep the whole newest event."
                }
                ("count", _) if args.get("distinct").and_then(|v| v.boolean()) == Some(true) => {
                    "Name the field whose distinct values you want to count."
                }
                ("count", _) => "Use count() to count every event.",
                ("drop", _) if star.bytes().all(|byte| byte == b'*') => {
                    "Name the fields to remove."
                }
                ("drop", _) => "Name the fields to remove, or use mode=glob to match a pattern.",
                ("match" | "matchAsArray" | "readFile", "include") => {
                    "Omit include to read the default columns, or list the columns you want."
                }
                _ => "Name the fields you want the function to use.",
            };
            self.emit(
                "CQL_STAR_FIELD",
                format!(
                    "This argument looks for the literal field {}. {remedy}",
                    quote(star)
                ),
                Some(call),
                true,
            );
        }
    }
    fn function<'a>(
        &mut self,
        c: &'a Call,
        tables: &mut BTreeSet<String>,
        scalar: bool,
        negated: bool,
        preamble: bool,
    ) -> BTreeMap<String, &'a Value> {
        let Some(resolved) = catalog::resolve(c) else {
            self.opaque_reads = true;
            self.unsupported(
                "CQL_UNSUPPORTED_FUNCTION",
                self.unknown_function(c, scalar),
                Some(c),
                false,
            );
            return BTreeMap::new();
        };
        let spec = resolved.function;
        let legacy = catalog::legacy_function(&c.name);
        if let Some((old, current)) = legacy {
            let mut message = format!("{old}() is an older name. Use {current}() in new queries.");
            if old == "rdns" {
                message.push_str(" Put it after an aggregate. By default it writes _hostname and rdns() writes hostname. It keeps every row; rdns() keeps at most limit rows, 5,000 by default.");
            }
            self.info("CQL_LEGACY_FUNCTION", message, Some(c));
        }
        let mut counted = false;
        let mut repaired_count = false;
        let nested = self.direct_aggregate_argument(c);
        let borrowed = if self.advises
            && !nested
            && resolved.diagnostics.iter().any(|d| {
                matches!(
                    d.code.as_str(),
                    "CQL_ARGUMENT_COUNT" | "CQL_ARGUMENT_UNKNOWN"
                )
            }) {
            advice::names::known(&self.function_site(c, scalar), c, spec).or_else(|| {
                advice::borrowed_call(
                    spec,
                    self.query,
                    c,
                    self.assignment_target(c).is_some(),
                    self.aggregate_input,
                )
            })
        } else {
            None
        };
        if self.advises
            && borrowed.is_none()
            && (resolved
                .diagnostics
                .iter()
                .any(|diagnostic| is_positional_error(&diagnostic.code))
                // Several unnamed values are one list, so a missing argument can stand in it.
                || matches!(c.args.first(), Some(Arg { name: None, value: Value::Array(items) }) if items.len() > 1)
                    && resolved
                        .diagnostics
                        .iter()
                        .any(|diagnostic| diagnostic.code == "CQL_ARGUMENT_REQUIRED")
                || c.args
                    .iter()
                    .filter(|arg| arg.name.is_none())
                    .enumerate()
                    .any(|(index, arg)| {
                        spec.positional
                            .get(index)
                            .and_then(|name| spec.argument_kind(name))
                            .is_some_and(|kind| !argument_type(&arg.value, kind))
                    }))
            && let Some(form) = advice::argument_form(
                spec,
                self.query,
                c,
                self.stage_range.map(|(start, _)| start),
            )
        {
            self.argument_forms.insert((c.start, c.end), form);
        }
        let mut borrowed_shown = false;
        let neighbor = if self.advises
            && spec.name == "neighbor"
            && resolved
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARGUMENT_UNKNOWN")
        {
            advice::neighbor_repair(c, nested, self.aggregate_input)
        } else {
            None
        };
        let mut neighbor_shown = false;
        let mut repaired = BTreeSet::new();
        let mut repaired_names = false;
        let mut unknown = resolved.ordered.iter().filter_map(|(name, value)| {
            spec.argument_kind(name)
                .is_none()
                .then_some((name.as_str(), *value))
        });
        if resolved.diagnostics.is_empty() {
            self.silent_call(c, spec, &resolved.arguments, scalar, negated);
        }
        for mut diagnostic in resolved.diagnostics {
            match diagnostic.code.as_str() {
                "CQL_ARGUMENT_UNKNOWN" | "CQL_ARGUMENT_COUNT" if borrowed.is_some() => {
                    if std::mem::replace(&mut borrowed_shown, true) {
                        continue;
                    }
                    diagnostic
                        .message
                        .clone_from(borrowed.as_ref().expect("a rewrite"));
                }
                "CQL_ARGUMENT_REQUIRED" if borrowed_shown => continue,
                "CQL_ARGUMENT_COUNT" if repaired_count => continue,
                "CQL_ARGUMENT_COUNT" if self.advises => {
                    // One message covers all the arguments of the call.
                    if std::mem::replace(&mut counted, true) {
                        continue;
                    }
                    (diagnostic.message, repaired_count) = advice::unnamed_arguments(
                        spec,
                        c,
                        self.argument_forms.contains_key(&(c.start, c.end)),
                        false,
                    );
                }
                "CQL_DUPLICATE_ARGUMENT"
                    if self.advises
                        && !self.argument_forms.contains_key(&(c.start, c.end))
                        && c.args.iter().any(|arg| arg.name.is_none()) =>
                {
                    diagnostic.message += &advice::other_arguments(spec);
                }
                "CQL_ARGUMENT_UNKNOWN" if self.advises => {
                    if repaired_names {
                        continue;
                    }
                    if let Some(message) = &neighbor {
                        if std::mem::replace(&mut neighbor_shown, true) {
                            continue;
                        }
                        diagnostic.message.clone_from(message);
                    } else if let Some((name, value)) = unknown.next() {
                        let conditional = matches!(spec.name, "count" | "sum")
                            .then(|| c.args.iter().find(|arg| std::ptr::eq(&arg.value, value)))
                            .flatten()
                            .and_then(|arg| {
                                advice::conditional_aggregate(
                                    self.query,
                                    c,
                                    arg,
                                    nested,
                                    self.assignment_target(c),
                                )
                            });
                        if advice::names::grouping_argument(spec, name) {
                            let site = self.function_site(c, scalar);
                            diagnostic.message = advice::names::grouping(&site, c, spec.name)
                                .unwrap_or_else(|| format!("{}() has no '{name}' argument. Put grouping keys in groupBy() and the aggregate in function=.", spec.name));
                        } else if let Some(message) = conditional {
                            diagnostic.message = message;
                            repaired.insert("field");
                        } else if let Some((message, arguments)) =
                            advice::argument_repair(spec, self.query, c, name, self.stage_range)
                        {
                            diagnostic.message = message;
                            repaired_count |=
                                matches!(spec.name, "if" | "test") && !arguments.is_empty();
                            repaired_names = arguments.len() > 1;
                            repaired.extend(arguments);
                        } else if (spec.name, name) == ("lower", "type") {
                            diagnostic.message = "lower() has no 'type' argument. Use locale=\"en_US\" for a language or omit the argument.".into();
                        } else if matches!(
                            (spec.name, name),
                            ("partition", "by") | ("accumulate", "groupBy")
                        ) {
                            diagnostic.message = format!(
                                "{}() has no '{name}' argument. Put the function in a groupBy() pipeline and sort by the field that orders the rows.",
                                spec.name
                            );
                        } else {
                            diagnostic.message +=
                                &advice::unknown_argument(spec, self.query, c, &resolved.arguments)
                                    .unwrap_or_default();
                        }
                    }
                }
                "CQL_ARGUMENT_REQUIRED"
                    if repaired_count
                        || (neighbor_shown && !resolved.arguments.contains_key("include"))
                        || repaired.iter().any(|argument| {
                            diagnostic.message
                                == format!("'{}' requires argument '{argument}'.", spec.name)
                        }) =>
                {
                    continue;
                }
                _ => {}
            }
            diagnostic.span = self.location(Some(c));
            diagnostic.reference = Some(spec.reference_id.into());
            self.diagnostics.push(diagnostic);
        }
        let ordered = resolved.ordered;
        let args = resolved.arguments;
        let option_fields = if self.advises
            && let Some(advice) =
                advice::unnamed_list_option(spec, c, |name| self.known_field(name))
        {
            self.emit("CQL_UNNAMED_LIST_OPTION", advice.message, Some(c), true);
            if let Some(diagnostic) = self.diagnostics.last_mut() {
                diagnostic.span = Some(Box::new(span(
                    self.query,
                    advice.range.start,
                    advice.range.end,
                )));
            }
            advice.fields
        } else {
            BTreeSet::new()
        };
        self.star_field_arguments(c, spec, &args);
        if self.pattern_samples.is_some()
            && spec.name == "in"
            && !args.values().any(|value| has_parameter(value))
            && let Some(name) = args.get("field").and_then(|value| value.text())
            && let Some(values) = args.get("values")
        {
            let values = values.items().iter().filter_map(Value::string_value);
            let values: Vec<_> = values.collect();
            let ignore_case =
                args.get("ignoreCase").and_then(|value| value.boolean()) == Some(true);
            self.check_text_patterns(name, &values, negated, ignore_case, Some(c), None);
        }
        if let Some(message) = advice::operands::quoted_text_call(spec, &args, |name| {
            self.known_field(name)
                || self.fields.contains(name)
                || self.held_input.contains(name)
                || self.local_binding(name).is_some()
        }) {
            self.emit("CQL_CONSTANT_TEST", message, Some(c), true);
        }
        if spec.name == "coalesce"
            && let Some(message) = advice::operands::coalesce_literal(&args)
        {
            self.emit("CQL_COALESCE_TEXT", message, Some(c), true);
        }
        if spec.name == "concat"
            && let Some(Value::Array(fields)) = args.get("field")
            && let Some(message) =
                advice::concat_separator(fields, args.get("as").copied(), scalar, |index, name| {
                    self.known_field(name)
                        || c.plain_fields.as_ref().is_some_and(|plain| {
                            matches!(plain.items.get(index), Some(PlainField::Bare(_)))
                        })
                })
        {
            self.emit("CQL_CONCAT_SEPARATOR", message, Some(c), true);
        }
        for field in spec.default_read_fields(&args) {
            // A window on at most one row does not compare event timestamps.
            if spec.name == "slidingTimeWindow" && self.rows_input.is_some_and(|rows| rows <= 1) {
                continue;
            }
            if field.starts_with('<') {
                self.opaque_reads = true;
            } else if spec.name != "writeJson" {
                if spec.name == "split" {
                    self.array_input(field);
                } else {
                    self.field(field);
                }
                if self.local_binding(field).is_none() {
                    self.default_reads.push(DefaultRead {
                        field,
                        function: spec.name,
                        start: c.start,
                        end: c.end,
                    });
                }
            }
        }
        if spec.name == "getField"
            && let Some(Value::String(field)) = args.get("source")
        {
            self.field(field);
        } else if spec.name == "getField" || spec.effect == Effect::Source {
            self.opaque_reads = true;
        }
        if spec.name == "wildcard" && !args.contains_key("field") {
            self.free_text(Some(c));
        }
        let known_args: BTreeMap<_, _> = args
            .iter()
            .filter(|(_, value)| !has_parameter(value))
            .map(|(name, value)| (name.clone(), *value))
            .collect();
        self.array_name_values(c, spec.name, &known_args);
        self.format_and_time_values(c, spec, &args, &known_args);
        self.quoted_call_patterns(c, spec.name, &known_args, negated);
        self.literal_argument_advice(c, spec.name, &known_args);
        self.substring_positions(c, spec.name, &known_args);
        self.conversion_units(c, spec.name, &args);
        self.prefix_dot(c, spec.name, &known_args);
        if spec.name == "parseUrl" {
            self.url_without_scheme(c, &known_args);
        }
        self.other_literal_values(c, spec.name, &known_args);
        if spec.name == "writeJson"
            && let Some(output) = known_args.get("as").and_then(|value| value.text())
            && args.get("field").is_some_and(|value| {
                value
                    .items()
                    .iter()
                    .any(|item| catalog::static_field_name(item) == Some(output))
            })
        {
            self.emit(
                "CQL_ARGUMENT_VALUE",
                format!(
                    "writeJson() reads {} as an input. Give as a different output field name.",
                    quote(output)
                ),
                Some(c),
                false,
            );
        }
        if spec.name == "cidr" {
            self.cidr_values(c, &args);
        }
        if matches!(spec.name, "sort" | "table") {
            self.sort_options(c, spec.name, &args, &known_args);
        }
        if matches!(
            spec.name,
            "readPersistedAggregation" | "persistedAggregationTable"
        ) {
            if args.contains_key("span") != args.contains_key("timezone") {
                self.emit(
                    "CQL_ARGUMENT_REQUIRED",
                    "Persisted aggregation rollups require both span and timezone. Omit both when reading stored results without rollup support.",
                    Some(c),
                    false,
                );
            }
            if let Some(value) = known_args.get("span")
                && argument_type(value, "s")
                && !value.text().is_some_and(super::plan::duration)
            {
                self.emit(
                    "CQL_ARGUMENT_VALUE",
                    "A persisted aggregation rollup span must be a positive fixed duration, such as 1h.",
                    Some(c),
                    false,
                );
            }
            if known_args
                .get("timezone")
                .and_then(|value| value.text())
                .is_some_and(rollup_timezone_is_nonzero)
            {
                self.emit(
                    "CQL_ARGUMENT_VALUE",
                    "A persisted aggregation rollup timezone must be UTC or a zone with a fixed zero offset.",
                    Some(c),
                    false,
                );
            }
        }
        if matches!(
            spec.name,
            "eventSize" | "eventFieldCount" | "eventInternals"
        ) && (self.aggregate_input || !self.stored_input)
        {
            self.emit(
                "CQL_STORED_EVENT_PLACEMENT",
                "Stored-event inspection must precede aggregation and source replacement.",
                Some(c),
                false,
            );
        }
        if spec.name == "reverseDns"
            && (self.nesting != self.query_nesting
                || (!self.unknown_rows && !self.aggregate_input && self.stored_input)
                || !self.aggregate_parents.is_empty())
        {
            self.emit(
                "CQL_REVERSE_DNS_PLACEMENT",
                "reverseDns() must follow an aggregate at the top level of the query, or of a subquery such as defineTable() or join().",
                Some(c),
                false,
            );
        }
        if spec.name == "explain:asTable" {
            if self.nesting != 1
                || !self.aggregate_parents.is_empty()
                || self.profiling_seen
                || self.correlation_seen
            {
                self.emit(
                    "CQL_PROFILING_PLACEMENT",
                    "Use explain:asTable() once, at the top level of the main query, and without correlate().",
                    Some(c),
                    false,
                );
            }
            self.profiling_seen = true;
        }
        if spec.name == "parseInt"
            && let Some(value) = known_args.get("radix")
            && value
                .unsigned_integer()
                .is_none_or(|n| !(2..=36).contains(&n))
        {
            self.emit(
                "CQL_ARGUMENT_RANGE",
                "Integer radix must be from 2 through 36.",
                Some(c),
                false,
            );
        }
        if spec.name == "setTimeInterval" {
            if !preamble || self.time_interval_seen {
                self.emit("CQL_TIME_INTERVAL_PLACEMENT", "setTimeInterval must appear once at the beginning of the top-level query, before filters and table declarations.", Some(c), false);
            }
            self.time_interval_seen = true;
            self.emit("CQL_QUERY_TIME_OVERRIDE", "This declaration overrides the API/UI time interval. Authorize and verify its effective start/end before execution.", Some(c), true);
        }
        if matches!(
            spec.name,
            "setTimeInterval"
                | "join"
                | "defineTable"
                | "remoteTable"
                | "persistedAggregationTable"
                | "readPersistedAggregation"
        ) {
            let runtime_forms = spec.name == "setTimeInterval";
            let mut endpoints = [None, None];
            for (name, parsed) in ["start", "end"].into_iter().zip(&mut endpoints) {
                let Some(value) = known_args.get(name) else {
                    continue;
                };
                if let Some(message) = date_text(self.query, value).and_then(endpoint_date_advice) {
                    self.unsupported("CQL_UNSUPPORTED_DURATION", message, Some(c), false);
                    continue;
                }
                if value
                    .text()
                    .is_some_and(|text| text.trim_start().starts_with('+'))
                {
                    self.unsupported(
                        "CQL_UNSUPPORTED_DURATION",
                        format!("'{name}' starts with a plus sign, which {} does not support. Write {name}=5m, use now, or write epoch milliseconds without a plus sign.", spec.name),
                        Some(c),
                        false,
                    );
                    continue;
                }
                *parsed = interval_value(value, runtime_forms);
                if let Some(literal) = value.text()
                    && let Some(milliseconds) = epoch_seconds(literal)
                {
                    self.emit(
                        "CQL_TIMESTAMP_SECONDS",
                        format!("Interval endpoints use milliseconds. If {literal} is epoch seconds, write {milliseconds}."),
                        Some(c),
                        true,
                    );
                }
                if let Some(lookback) = after_minus_sign(value, runtime_forms) {
                    let target = if spec.name == "setTimeInterval" {
                        "to the future"
                    } else {
                        "past the end of the main query's time interval"
                    };
                    self.emit(
                        "CQL_FUTURE_TIME",
                        format!("A minus sign in '{name}' points {target}. A time without a sign looks back, so write {name}={}.", lookback.render()),
                        Some(c),
                        true,
                    );
                    continue;
                }
                if parsed.is_none()
                    && argument_type(value, spec.argument_kind(name).expect("interval argument"))
                {
                    let runtime = if runtime_forms {
                        " Anchored and calendar times also work."
                    } else {
                        ""
                    };
                    self.unsupported(
                        "CQL_UNSUPPORTED_DURATION",
                        format!("{}() cannot read '{name}' as a time. Write {name}=5m or {name}=\"5m\", or use now or epoch milliseconds.{runtime}", spec.name),
                        Some(c),
                        false,
                    );
                }
            }
            let [start, end] = endpoints;
            let end =
                end.or_else(|| (!args.contains_key("end")).then_some(IntervalValue::Relative(0)));
            if matches!(start, Some(IntervalValue::Runtime))
                || matches!(end, Some(IntervalValue::Runtime))
            {
                self.info(
                    "CQL_TIME_WINDOW_RUNTIME",
                    "Window not known until execution. Verify the resolved interval on the target.",
                    Some(c),
                );
            }
            if matches!(
                (start, end),
                (Some(IntervalValue::Relative(start)), Some(IntervalValue::Relative(end)))
                    | (Some(IntervalValue::Absolute(start)), Some(IntervalValue::Absolute(end)))
                    if start >= end
            ) {
                self.emit(
                    "CQL_TIME_INTERVAL_ORDER",
                    "The start of the interval must come before its end.",
                    Some(c),
                    false,
                );
            }
        }
        if spec.name == "slidingTimeWindow"
            && let Some(value) = known_args.get("span")
            && !value.text().is_some_and(super::plan::duration)
        {
            let example = value.unsigned_integer().filter(|&n| n > 0).unwrap_or(60);
            self.unsupported(
                "CQL_UNSUPPORTED_DURATION",
                format!("slidingTimeWindow() needs a positive fixed duration with a unit. For {example} seconds, write span={example}s."),
                Some(c),
                false,
            );
        }
        if spec.name == "remoteTable"
            && matches!(args.get("query"), Some(Value::Query { .. }))
            && !args.contains_key("include")
        {
            self.emit(
                "CQL_ARGUMENT_REQUIRED",
                "The CQL remoteTable form requires include.",
                Some(c),
                false,
            );
        }
        if spec.name == "window" {
            if !self
                .aggregate_parents
                .last()
                .is_some_and(|name| matches!(*name, "bucket" | "timeChart"))
            {
                self.emit(
                    "CQL_WINDOW_PLACEMENT",
                    "window is only supported as the aggregate function of bucket or timeChart.",
                    Some(c),
                    false,
                );
            }
            if args.contains_key("span") == args.contains_key("buckets") {
                self.emit(
                    "CQL_WINDOW_WIDTH",
                    "Specify exactly one of window span or buckets.",
                    Some(c),
                    false,
                );
            }
        }
        if spec.name == "neighbor" && !neighbor_shown && !self.unknown_rows {
            if !self.aggregate_input && self.stored_input {
                let message = self
                    .advises
                    .then(|| advice::ordered_sequence(c, nested))
                    .flatten()
                    .map_or_else(
                        || "neighbor() needs a preceding aggregate that orders the events.".into(),
                        |form| format!("neighbor() needs ordered events. Write {form}."),
                    );
                self.emit("CQL_NEIGHBOR_ORDER", message, Some(c), false);
            } else if !self.ordered_input {
                let message = if self.synthetic_input && !self.aggregate_input {
                    "createEvents output has no qualified row order. Sort explicitly when the neighbor relationship depends on order."
                } else {
                    "The preceding aggregate has no qualified row order. Sort explicitly when the neighbor relationship depends on order."
                };
                self.emit("CQL_NEIGHBOR_UNORDERED", message, Some(c), true);
            }
        }
        if spec.name == "appendAggregation" && !self.after_aggregate && !self.unknown_rows {
            self.emit(
                "CQL_SEQUENCE_PLACEMENT",
                "appendAggregation adds rows to a result. Use it after head(), groupBy() or another aggregate.",
                Some(c),
                false,
            );
        }
        if !borrowed_shown
            && !self.unknown_rows
            && matches!(
                spec.name,
                "accumulate" | "slidingWindow" | "slidingTimeWindow" | "partition"
            )
        {
            if !self.aggregate_input && self.stored_input {
                let message = self
                    .advises
                    .then(|| advice::ordered_sequence(c, nested))
                    .flatten()
                    .map_or_else(
                        || {
                            format!(
                                "{}() needs a preceding aggregate that orders the events.",
                                spec.name
                            )
                        },
                        |form| format!("{}() needs ordered events. Write {form}.", spec.name),
                    );
                self.emit("CQL_SEQUENCE_PLACEMENT", message, Some(c), false);
            } else if !self.ordered_input {
                let message = if self.synthetic_input && !self.aggregate_input {
                    "createEvents output has no statically established row order; verify ordering before sequence analysis."
                } else {
                    "The preceding aggregate has no statically established row order; verify ordering before sequence analysis."
                };
                self.emit("CQL_SEQUENCE_ORDER", message, Some(c), true);
            }
        }
        if spec.name == "statistics:holtWinters" && !self.unknown_rows {
            if !self.aggregate_input {
                self.emit(
                    "CQL_SEQUENCE_PLACEMENT",
                    "statistics:holtWinters requires a preceding aggregate. Use sort, bucket or groupBy before calling it.",
                    Some(c),
                    false,
                );
            } else if !self.ordered_input {
                self.emit("CQL_SEQUENCE_ORDER", "statistics:holtWinters reads the events as a series in the order in which they arrive, and no earlier step sorts them. Sort them first, for example with sort(@timestamp, order=asc, limit=max).", Some(c), true);
            }
        }
        if matches!(
            spec.name,
            "accumulate" | "slidingWindow" | "slidingTimeWindow"
        ) && let Some(function) = known_args.get("function")
            && aggregate_list_member(function).1
        {
            self.emit(
                "CQL_SEQUENCE_AGGREGATE_ROWS",
                "Every function in this argument must return at most one event, also when a later one reduces them. Do this step before the sequence function, or give it limit=1.",
                Some(c),
                false,
            );
        }
        if spec.name == "array:reduceRow"
            && let Some(function) = known_args.get("function")
            && (!single_aggregate(function)
                || catalog::aggregate_value_outputs(function)
                    .is_none_or(|(fields, _)| fields.len() != 1))
        {
            self.unsupported(
                "CQL_UNSUPPORTED_REDUCER_OUTPUT",
                "Row reduction requires a qualified single-event, single-field aggregate.",
                Some(c),
                false,
            );
        }
        let events = function_list::Events {
            hold: &|field| self.holds(field),
            count: self.rows_input,
        };
        for (code, message) in function_list::problems(c, &events) {
            self.emit(code, message, Some(c), true);
        }
        if spec.name == "setField"
            && let Some(Value::String(field)) = args.get("target")
        {
            self.output_field(field, Some(c));
        }
        if spec.name == "format"
            && let Some(Value::Word(format)) = known_args.get("format")
            && format.contains('%')
        {
            match bare_format_field_count(format) {
                None => self.emit(
                    "CQL_ARGUMENT_VALUE",
                    "The bare format contains an invalid format specifier.",
                    Some(c),
                    false,
                ),
                Some(count)
                    if known_args
                        .get("field")
                        .is_some_and(|fields| fields.items().len() != count) =>
                {
                    self.emit(
                        "CQL_ARGUMENT_COUNT",
                        "The format must reference one value for each field.",
                        Some(c),
                        false,
                    )
                }
                Some(_) => {}
            }
        }
        if spec.name == "parseUri" && known_args.get("prefix").and_then(|v| v.text()) == Some("") {
            self.emit(
                "CQL_ARGUMENT_VALUE",
                "parseUri prefix cannot be empty.",
                Some(c),
                false,
            );
        }
        if spec.name == "percentile" {
            if known_args.get("accuracy").is_some_and(|value| {
                compare_numeric_literal(value, 0.0).is_some_and(|order| order != Ordering::Greater)
                    || compare_numeric_literal(value, 1.0)
                        .is_some_and(|order| order != Ordering::Less)
                    || numeric_literal(value).is_some_and(|number| number <= 0.0 || number >= 1.0)
            }) {
                self.emit(
                    "CQL_ARGUMENT_RANGE",
                    "Percentile accuracy must be greater than zero and less than one.",
                    Some(c),
                    false,
                );
            }
            if let Some(values) = known_args.get("percentiles").map(|value| value.items())
                && !values.is_empty()
                && values.iter().all(|value| {
                    numeric_literal(value).is_some_and(|number| number > 0.0 && number < 1.0)
                })
            {
                let percent = values
                    .iter()
                    .filter_map(numeric_literal)
                    .map(|number| ((number * 1e6).round() / 1e4).to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                self.emit(
                    "CQL_PERCENTILE_FRACTION",
                    format!("percentiles counts from 0 to 100, so a value below 1 returns almost the lowest value of the field. Write percentiles=[{percent}]."),
                    Some(c),
                    true,
                );
            }
            self.emit("CQL_APPROXIMATE_PERCENTILE", "Percentiles are estimates over non-negative inputs; verify error tolerance and execution completeness.", Some(c), true);
        }
        if matches!(spec.name, "hashMatch" | "hashRewrite")
            && known_args
                .get("bits")
                .and_then(|v| long_literal(v))
                .is_some_and(|n| n % 8 != 0)
        {
            self.emit(
                "CQL_ARGUMENT_RANGE",
                "Hash bits must be a multiple of eight.",
                Some(c),
                false,
            );
        }
        if matches!(spec.name, "parseCsv" | "parseFixedWidth") {
            if let Some(columns) = args.get("columns") {
                let mut names = BTreeSet::new();
                if let Some(repeated) = columns
                    .items()
                    .iter()
                    .filter_map(Value::text)
                    .find(|name| !names.insert(*name))
                {
                    self.emit(
                        "CQL_ARGUMENT_VALUE",
                        format!(
                            "Give each column its own name. {repeated} appears more than once."
                        ),
                        Some(c),
                        false,
                    );
                }
            }
            if spec.name == "parseCsv"
                && known_args
                    .get("delimiter")
                    .and_then(|v| v.text())
                    .is_some_and(|value| value.chars().count() != 1)
            {
                self.emit(
                    "CQL_ARGUMENT_VALUE",
                    "CSV delimiter must be one character.",
                    Some(c),
                    false,
                );
            }
            if spec.name == "parseFixedWidth"
                && let (Some(columns), Some(widths)) = (args.get("columns"), args.get("widths"))
                && (matches!(columns, Value::Array(_)) || !has_parameter(columns))
                && (matches!(widths, Value::Array(_)) || !has_parameter(widths))
                && columns.items().len() != widths.items().len()
            {
                self.emit(
                    "CQL_ARGUMENT_COUNT",
                    "Fixed-width columns and widths must have the same length.",
                    Some(c),
                    false,
                );
            }
            if spec.name == "parseFixedWidth"
                && known_args.get("widths").is_some_and(|widths| {
                    widths
                        .items()
                        .iter()
                        .any(|width| numeric_literal(width).is_some_and(|width| width < 1.0))
                })
            {
                self.emit(
                    "CQL_ARGUMENT_RANGE",
                    "Each column width must be at least 1.",
                    Some(c),
                    false,
                );
            }
        }
        if spec.name == "lowercase"
            && let Some(value) = args.get("field")
        {
            let rename = catalog::lowercase_writes_names(&known_args);
            if rename {
                self.info("CQL_LOWERCASE_RETENTION", "With one name or a list the old field stays beside the new one, and with \"*\" names with capital letters are replaced.", Some(c));
            }
            if catalog::sole_star(value) {
                self.opaque_reads = true;
            } else {
                for field in catalog::fields(value) {
                    self.output_field(&if rename { field.to_lowercase() } else { field }, Some(c));
                }
            }
        }
        if !self.unknown_rows
            && !self.narrowed
            && matches!(spec.name, "regex" | "wildcard")
            && raw_scan_field(spec.name, &args)
        {
            self.raw_scan_note(Some(c));
        }
        let mut query_projection = None;
        let mut query_keeps_open_time = false;
        if matches!(
            spec.name,
            "readPersistedAggregation" | "persistedAggregationTable"
        ) && let Some(include) = args.get("include")
        {
            let names = match include {
                Value::Array(names) => names.as_slice(),
                name => std::slice::from_ref(*name),
            };
            let texts: Vec<_> = names.iter().filter_map(|name| name.text()).collect();
            if names.is_empty()
                || texts.iter().any(|name| name.contains('*'))
                || texts.iter().collect::<BTreeSet<_>>().len() < texts.len()
            {
                self.emit(
                    "CQL_ARGUMENT_VALUE",
                    "'include' must list at least one field name, without * and without repeating a name. Leave include out to read all fields.",
                    Some(c),
                    false,
                );
            }
        }
        if spec.name == "persistedAggregationTable"
            && known_args
                .get("name")
                .and_then(|name| name.text())
                .is_some_and(|name| name.contains('*') || name.chars().count() > 100)
        {
            self.emit(
                "CQL_ARGUMENT_VALUE",
                "'name' must have at most 100 characters and no *.",
                Some(c),
                false,
            );
        }
        if matches!(
            spec.name,
            "defineTable" | "remoteTable" | "persistedAggregationTable"
        ) {
            if spec.name != "persistedAggregationTable"
                && matches!(args.get("include"), Some(Value::Array(xs)) if xs.iter().any(catalog::all_columns))
            {
                self.unsupported("CQL_UNSUPPORTED_ALL_COLUMNS", "Use * by itself to export all columns, or list named columns. A wildcard cannot be combined with named columns.", Some(c), false);
            }
            self.definitions += 1;
            if self.definitions > 10 {
                self.emit(
                    "CQL_TABLE_LIMIT",
                    "A query supports at most ten ad-hoc tables.",
                    Some(c),
                    false,
                );
            }
        }
        if matches!(spec.name, "join" | "defineTable")
            && let Some(Value::Word(name) | Value::String(name)) = args.get("view")
            && self.query.get(c.start..c.end).is_none_or(|text| {
                !text.contains('?')
                    || super::parser::call_without_defaults(text).is_ok_and(|call| {
                        call.args.iter().any(|arg| {
                            arg.name
                                .as_deref()
                                .is_some_and(|arg| spec.canonical_argument(arg) == "view")
                                && matches!(arg.value, Value::Word(_) | Value::String(_))
                        })
                    })
            })
        {
            self.info(
                "CQL_TARGET_REQUIREMENT",
                format!("{}() needs an existing repository or view named {}. Verify the name and access before running the search.", spec.name, quote(name)),
                Some(c),
            );
        }
        if matches!(spec.name, "join" | "selfJoin" | "selfJoinFilter")
            && (self.enclosed_queries > 0 || !self.aggregate_parents.is_empty())
        {
            self.emit(
                "CQL_JOIN_PLACEMENT",
                format!(
                    "{}() must be at the top level of the query or of a join subquery; it cannot be used inside a function argument.",
                    spec.name
                ),
                Some(c),
                false,
            );
        }
        if matches!(spec.name, "selfJoin" | "selfJoinFilter")
            && (self.aggregate_input || !self.stored_input)
        {
            self.emit(
                "CQL_JOIN_PLACEMENT",
                format!(
                    "{}() must run on the event stream before aggregation or source replacement.",
                    spec.name
                ),
                Some(c),
                false,
            );
        }
        self.joins |= matches!(spec.name, "join" | "selfJoin" | "selfJoinFilter");
        self.correlation_seen |= spec.name == "correlate";
        if matches!(spec.name, "match" | "matchAsArray" | "readFile" | "cidr") {
            self.lookup_name_values(c, spec.name, &ordered, tables);
        }
        if matches!(spec.name, "join" | "match" | "matchAsArray") {
            let other = if spec.name == "join" { "key" } else { "column" };
            if let Some(field) = args.get("field")
                && !has_parameter(field)
                && args.get(other).is_none_or(|value| !has_parameter(value))
            {
                let fields = catalog::fields(field);
                let keys = args.get(other).map(|v| catalog::fields(v));
                // Count positional slots, including repeated field names.
                let arity = |v: &&Value| match v {
                    Value::Array(xs) => xs.len(),
                    _ => 1,
                };
                if fields.is_empty()
                    || args.get(other).is_some_and(|v| arity(v) != arity(field))
                    || keys.is_some_and(|k| k.is_empty())
                {
                    self.emit(
                        "CQL_JOIN_KEY_ARITY",
                        "Matching requires nonempty field/key lists of equal length.",
                        Some(c),
                        false,
                    );
                }
            }
        }
        if spec.name == "match" {
            self.lookup_mode_values(c, &known_args);
            if args.contains_key("mode") && args.contains_key("glob") {
                self.unsupported(
                    "CQL_UNSUPPORTED_MATCH_MODE",
                    "Combining deprecated glob with mode is unsupported; choose one matching option.",
                    Some(c),
                    false,
                );
            }
            let keys = ["field", "column"]
                .into_iter()
                .filter(|_| !args.contains_key("ignoreCase"))
                .filter_map(|name| args.get(name))
                .flat_map(|keys| catalog::fields(keys));
            let letter_case = self.key_case(keys, "set ignoreCase=true");
            self.info("CQL_LOOKUP_COMPLETENESS", format!("Verify lookup/table availability, matching mode, row caps and duplicate cardinality; omitted include imports all non-key columns.{letter_case}"), Some(c));
        }
        if let Some((outputs, members)) = spec.named_outputs(&known_args) {
            if !(scalar && spec.name == "ioc:lookup") {
                for output in outputs {
                    self.output_field(&output, Some(c));
                }
                for member in members {
                    self.output_field(&member, Some(c));
                }
            }
            if spec.name == "ioc:lookup"
                && args
                    .get("prefix")
                    .and_then(|v| v.text())
                    .is_some_and(|p| p.contains("[]"))
            {
                self.unsupported(
                    "CQL_UNSUPPORTED_ARRAY_NAME",
                    "Empty-index patterns in an IOC output prefix are unsupported.",
                    Some(c),
                    false,
                );
            }
            if matches!(spec.name, "asn" | "ipLocation" | "ioc:lookup") {
                self.info("CQL_ENRICHMENT_CAPABILITY", "External enrichment data, updates and target availability are unverified. Outputs can be absent or retain incoming values; acceptance is not match or data-quality proof.", Some(c));
            }
        }
        if matches!(spec.name, "join" | "match") && !negated && !(spec.name == "match" && scalar) {
            let columns = args
                .get("file")
                .and_then(|v| v.text())
                .and_then(|t| self.table_columns.get(t))
                .and_then(|c| c.as_ref());
            let includes = catalog::imported_fields(spec.name, &args, columns);
            if let Some(includes) = includes {
                for field in includes {
                    self.output_field(&field, Some(c));
                }
            }
        }
        if matches!(spec.name, "bucket" | "timeChart")
            && let Some(n) = known_args
                .get("limit")
                .and_then(|value| value.unsigned_integer())
            && !(1..=500).contains(&n)
        {
            let correction = if n == 0 {
                ""
            } else {
                " Write limit=500 for the maximum."
            };
            self.emit(
                "CQL_ARGUMENT_RANGE",
                format!(
                    "limit counts series and must be between 1 and 500.{correction} Set span to change the time bucket width."
                ),
                Some(c),
                false,
            );
        }
        if matches!(spec.name, "bucket" | "timeChart") {
            for key in ["span", "minSpan"] {
                if let Some(value) = known_args.get(key) {
                    if matches!(value, Value::Unary { op, .. } if op == "-")
                        && numeric_literal(value).is_some()
                    {
                        self.emit(
                            "CQL_ARGUMENT_RANGE",
                            format!("{key} must be a positive duration. Write a number with its unit, such as 1h."),
                            Some(c),
                            false,
                        );
                    } else if let Some(text) = value.text()
                        && !(super::plan::duration(text) || key == "span" && text == "auto")
                    {
                        self.unsupported("CQL_UNSUPPORTED_BUCKET_SPAN", "Use a positive duration, such as 1h or 1mon. For span, you can also use auto.", Some(c), false);
                    }
                }
            }
            self.chart_units(c, spec.name, &args);
            if let Some(Value::Array(units)) = args.get("unit")
                && !units.iter().any(has_parameter)
                && args
                    .get("function")
                    .is_none_or(|value| !has_parameter(value))
            {
                let functions = match args.get("function") {
                    Some(Value::Array(xs)) => xs.len(),
                    _ => 1,
                };
                if units.len() != 1 && units.len() != functions {
                    self.emit(
                        "CQL_UNIT_ARITY",
                        "unit must contain one conversion or one per aggregate function.",
                        Some(c),
                        false,
                    );
                }
            }
        }
        if spec.name == "findTimestamp" {
            self.emit("CQL_TIMESTAMP_DETECTION", "Timestamp detection is bounded and nullable; missing date/year can use the current date/year, and a text without a time zone needs the timezone argument or a value in @timezone. Use fully dated fixtures and verify the resulting epoch value.", Some(c), true);
        }
        if matches!(spec.name, "session" | "series") {
            self.info("CQL_TEMPORAL_STREAM", "Transactions depend on event timestamps, stream order, key scope and memory limits; partial end sequences can survive. A single synthetic batch does not prove production gap or ordering behavior.", Some(c));
        }
        if spec.name == "series"
            && let Some(value) = known_args.get("memlimit").and_then(|v| v.text())
            && !series_memlimit_in_range(value)
        {
            self.emit("CQL_ARGUMENT_RANGE", "series memlimit must be from 1 byte through 1KiB: a decimal number of bytes, optionally followed by a B, KB or KiB unit in any letter case.", Some(c), false);
        }
        if matches!(spec.name, "math:mod" | "math:pow") {
            self.math_operand(c, spec.name, &args);
        }
        if matches!(spec.name, "text:editDistance" | "text:editDistanceAsArray") {
            if known_args
                .get("maxDistance")
                .and_then(|v| v.unsigned_integer())
                .is_some_and(|v| !(1..=100).contains(&v))
            {
                self.emit(
                    "CQL_ARGUMENT_RANGE",
                    "maxDistance must be from 1 through 100.",
                    Some(c),
                    false,
                );
            }
            if let Some(Value::Array(references)) = args.get("references")
                && !(1..=100).contains(&references.len())
            {
                self.emit(
                    "CQL_ARGUMENT_RANGE",
                    "references must contain from 1 through 100 expressions.",
                    Some(c),
                    false,
                );
            }
        }
        if spec.name == "count" && args.get("distinct").and_then(|v| v.boolean()) == Some(true) {
            if !args.contains_key("field") {
                self.emit(
                    "CQL_ARGUMENT_REQUIRED",
                    "Distinct counting requires field.",
                    Some(c),
                    false,
                );
            }
            self.info("CQL_APPROXIMATE_DISTINCT", "count(distinct=true) estimates cardinality. Use explicit exact grouping when exactness is required, and check execution caps. Values that differ only in letter case count separately, so use lower() first if they mean the same thing.", Some(c));
        }
        if spec.name == "groupBy" {
            let empty = matches!(args.get("field"),Some(Value::Array(xs)) if xs.is_empty());
            if empty {
                let function = match args.get("function") {
                    None => "count()".into(),
                    Some(Value::Array(items)) if items.is_empty() => "count()".into(),
                    Some(Value::Array(items)) if matches!(items.as_slice(), [Value::Call(_)]) => {
                        items[0].render()
                    }
                    Some(function @ Value::Call(_)) => function.render(),
                    Some(function) => format!("stats({})", function.render()),
                };
                self.emit(
                    "CQL_EMPTY_GROUP_KEYS",
                    format!("groupBy([]) returns no rows. To aggregate the whole stream, write {function}."),
                    Some(c),
                    true,
                );
            } else if args.get("limit").and_then(|v| v.text()) == Some("max") {
                self.info("CQL_GROUPBY_LIMIT", GROUPBY_MAX_LIMIT, Some(c));
            } else if let Some(limit) = args.get("limit") {
                let limit = limit.text().map_or_else(|| limit.render(), str::to_owned);
                self.info("CQL_GROUPBY_LIMIT", format!("groupBy(limit={limit}) keeps at most {limit} groups, not the largest ones, and drops the rest without a warning. Use limit=max. For only the largest groups, put the limit on a sort() after it."), Some(c));
            } else {
                self.info("CQL_GROUPBY_LIMIT", GROUPBY_DEFAULT_LIMIT, Some(c));
            }
        }
        if spec.name == "array:append"
            && let Some(array) = args.get("array").and_then(|value| value.text())
            && let Some(root) = array.strip_suffix("[]")
            && let Some(Value::Array(values)) = args.get("values")
        {
            let indices: BTreeSet<usize> = self
                .written
                .iter()
                .filter_map(|field| {
                    field
                        .strip_prefix(root)?
                        .strip_prefix('[')?
                        .strip_suffix(']')?
                        .parse()
                        .ok()
                })
                .collect();
            if let Some((gap, index)) = indices
                .into_iter()
                .enumerate()
                .find(|(position, index)| position < index)
                && index - gap < values.len()
            {
                self.info("CQL_ARRAY_APPEND_GAP", format!("Appending at missing index {gap} can overwrite {}. Fill the gap first to preserve the existing element.", quote(&format!("{root}[{index}]"))), Some(c));
            }
        }
        let sensor_format = if spec.name == "formatTime"
            && self.track_times
            && let Some(Value::Word(name) | Value::String(name)) = args.get("field")
            && let Some((source, shape)) = self.sensor_time(name)
        {
            let unit = known_args.get("unit").map(|v| v.text());
            match unit {
                None | Some(Some("auto" | "seconds" | "milliseconds"))
                    if shape == TimeShape::FractionalSeconds =>
                {
                    let context = if unit == Some(Some("seconds")) {
                        "with formatTime(), which requires an integer timestamp. Leave out unit=seconds (milliseconds are the default)"
                    } else {
                        "with formatTime(), which requires an integer timestamp"
                    };
                    self.sensor_milliseconds(name, context, Some(c));
                    true
                }
                Some(Some("seconds")) if shape == TimeShape::Milliseconds => {
                    let shown = field(name);
                    let description = match source {
                        Some(source) if source != name => {
                            format!("{shown} holds {source} in milliseconds")
                        }
                        _ => format!("{shown} uses milliseconds"),
                    };
                    self.emit(
                        "CQL_SENSOR_TIME_UNITS",
                        format!("{description}. Leave out unit=seconds."),
                        Some(c),
                        true,
                    );
                    true
                }
                Some(Some("milliseconds")) if shape.seconds() => {
                    self.sensor_milliseconds(name, "with formatTime()", Some(c));
                    true
                }
                _ => false,
            }
        } else {
            false
        };
        if spec.name == "formatDuration"
            && args
                .get("field")
                .and_then(|v| v.text())
                .is_some_and(|name| self.times.seconds_durations.contains(name))
            && matches!(
                args.get("from").map(|v| v.text()),
                None | Some(Some("ms" | "us" | "ns" | "m" | "h" | "d"))
            )
        {
            self.emit(
                "CQL_SENSOR_TIME_UNITS",
                "This timestamp difference is in seconds. Use from=s for whole seconds, or convert the difference to whole milliseconds before formatting.",
                Some(c),
                true,
            );
        }
        if spec.name == "formatTime"
            && !sensor_format
            && known_args
                .get("unit")
                .and_then(|v| v.text())
                .is_some_and(|unit| matches!(unit, "seconds" | "milliseconds"))
        {
            let literal = args.get("field").is_some_and(|value| matches!(value,Value::Number(_)) || matches!(value,Value::Unary{op,value} if matches!(op.as_str(),"-"|"+") && matches!(value.as_ref(),Value::Number(_))));
            if literal {
                if args.get("field").and_then(|v| long_literal(v)).is_none() {
                    self.emit("CQL_TIME_INTEGER_INPUT", "An explicit seconds/milliseconds unit requires an exact signed-long integer timestamp input.", Some(c), false);
                }
            } else {
                self.emit("CQL_TIME_INTEGER_INPUT", "Verify that the runtime timestamp expression is a long integer for the explicit unit.", Some(c), true);
            }
        }
        match spec.name {
            "concatArray" | "split"
                if args
                    .get("field")
                    .and_then(|value| catalog::static_field_name(value))
                    .is_some_and(|name| name.contains("[]")) =>
            {
                self.emit("CQL_ARRAY_NO_OUTPUT", bracketed_array(c), Some(c), true);
            }
            "split" => self.info("CQL_SPLIT_SHAPE", "split defaults to _events, expands indexed fields, adds _index and can rewrite @id. Verify strip/prefix mappings and memory growth; unresolved member shapes are not deployment evidence.", Some(c)),
            "top" => self.info("CQL_APPROXIMATE_TOP", "top uses a sketch. With default settings, ranking is exact up to 24,576 distinct items in historical searches and 6,144 in live searches. Beyond those thresholds, top can miss rows and overestimate counts.", Some(c)),
            "collect" => self.info("CQL_COLLECT_LIMIT", "collect has distinct-value and memory caps, undefined value order, and can return partial results; inspect execution warnings.", Some(c)),
            "selectFromMax" | "selectFromMin" => self.info("CQL_SELECTOR_TIES", "Ties select an unspecified event; output contains only include fields.", Some(c)),
            "selectLast" => self.info("CQL_LAST_EVENT_ORDER", "Last-seen values depend on event time and ties; verify the required ordering on the selected target.", Some(c)),
            _ => {}
        }
        if spec.name == "top"
            && let Some(rest) = args.get("rest")
            && rest.boolean() == Some(false)
        {
            self.emit("CQL_TOP_REST_LABEL", format!("rest names an extra row for the values beyond the limit, so this adds a row called {}. Leave rest out to get no such row.", rest.string_value().unwrap_or_default()), Some(c), true);
        }
        if spec.name == "top" && args.contains_key("sum") && args.contains_key("max") {
            self.unsupported(
                "CQL_UNSUPPORTED_TOP_RANKING",
                "Simultaneous sum and max ranking is unsupported; choose one ranking mode.",
                Some(c),
                false,
            );
        }
        if !scalar
            && !args.contains_key("as")
            && let Some(output) = spec.default_output(&known_args)
        {
            self.output_field(&output, Some(c));
        }
        if spec.name == "default"
            && let Some(fields) = args.get("field")
        {
            for field in catalog::fields(fields) {
                self.output_field(&field, Some(c));
            }
        }
        if spec.name == "eval" {
            let timestamp_written = self.timestamp_written;
            let time_input =
                (scalar || !self.aggregate_parents.is_empty()).then(|| self.times.clone());
            let silent_input =
                (scalar || !self.aggregate_parents.is_empty()).then(|| self.silent.clone());
            let mut written = BTreeSet::new();
            for (name, value) in &ordered {
                self.output_field(name, Some(c));
                let prior = std::mem::take(&mut self.reads);
                let prior_keys = self
                    .lookup_input
                    .as_mut()
                    .map(|input| std::mem::take(&mut input.keys));
                self.assigned_value(name, value, tables);
                self.silent.assign(name, value);
                if self.track_times {
                    self.assign_time(name, value);
                }
                let expression_reads = std::mem::replace(&mut self.reads, prior);
                self.reads.extend(
                    expression_reads
                        .into_iter()
                        .filter(|field| !written.contains(field) && !element_of(&written, field)),
                );
                if let Some((input, prior_keys)) = self.lookup_input.as_mut().zip(prior_keys) {
                    input
                        .keys
                        .retain(|field| !written.contains(field) && !element_of(&written, field));
                    input.keys.extend(prior_keys);
                }
                written.insert(name.clone());
                self.timestamp_written |= name == "@timestamp";
            }
            self.timestamp_written = timestamp_written;
            if let Some(silent_input) = silent_input {
                self.silent = silent_input;
            }
            if let Some(time_input) = time_input {
                self.times = time_input;
            }
        }
        let rename_singleton = spec.name == "rename"
            && args.contains_key("as")
            && matches!(args.get("field"), Some(Value::Array(values))
                if matches!(values.as_slice(), [field] if self.fits_with_empty_names(field, "f")));
        for (name, value) in &args {
            if spec.name == "eval" {
                continue;
            }
            let Some(kind) = spec.argument_kind(name) else {
                continue;
            };
            if spec.name == "split" && name == "field" && value.text() == Some("") {
                continue;
            }
            if matches!(value, Value::Parameter(_)) {
                self.value(value, tables);
                continue;
            }
            if has_parameter(value)
                && (!matches!(kind, "g" | "u" | "e" | "p" | "e[]") || !argument_type(value, kind))
            {
                self.parameters(value, tables);
                if argument_type(value, kind) {
                    continue;
                }
            }
            if spec.name == "formatTime"
                && name == "field"
                && matches!(
                    value,
                    Value::Call(_) | Value::Binary { .. } | Value::Unary { .. }
                )
                && numeric_literal(value).is_none()
            {
                let advice = self
                    .stage_range
                    .filter(|_| self.advises)
                    .and_then(|stage| advice::computed_field(self.query, stage, c, value, nested));
                self.unsupported(
                    "CQL_UNSUPPORTED_ARGUMENT_EXPRESSION",
                    advice.unwrap_or_else(|| "formatTime takes a field name or a number. Assign the value to a field first.".into()),
                    Some(c),
                    false,
                );
                continue;
            }
            let array_prefix = spec.name == "concatArray" && name == "field";
            if spec.array_path_argument(name)
                && !array_prefix
                && let Value::String(text) | Value::Word(text) = value
                && !text.strip_suffix("[]").unwrap_or(text).contains("[]")
                && !super::ast::bare_array_path(text)
            {
                if suffixed_array_argument(spec.name) == Some(name)
                    && !text.ends_with("[]")
                    && array_path_spelling(text).is_some()
                {
                    continue;
                }
                let message = super::ast::quote_array_members(text).map_or_else(
                    || format!("Use a quoted array path for '{name}', such as \"items[0].labels[]\". Put backticks around special members."),
                    |path| format!("Put backticks around special array members. Write {name}={}.", quote(&path)),
                );
                self.emit("CQL_ARGUMENT_TYPE", message, Some(c), false);
                continue;
            }
            let boolean_string = matches!(
                (spec.name, name.as_str()),
                ("top", "rest") | ("in", "values")
            ) && matches!(value, Value::Bool(_));
            // A lookup needs a name for a single key.
            let unnamed_key = matches!(spec.name, "match" | "matchAsArray")
                && matches!(value.items(), [key] if key.text() == Some(""));
            let expected_type = argument_type(value, kind)
                || array_prefix
                    && catalog::static_field_name(value)
                        .is_some_and(|name| super::plan::checked_field(name).is_ok());
            let concat_blank = spec.name == "concat"
                && name == "field"
                && matches!(value, Value::Array(items) if items.iter().all(|item| {
                    argument_type(item, "f")
                        || matches!(item, Value::String(text)
                            if !text.is_empty() && text.trim().is_empty()
                                && super::plan::checked_text(text).is_ok())
                }));
            if !(expected_type
                || concat_blank
                || boolean_string
                || kind == "P" && rename_singleton
                || !unnamed_key && self.fits_with_empty_names(value, kind)
                || spec.name == "window"
                    && name == "span"
                    && value.text().is_some_and(super::plan::duration))
            {
                if kind == "d" && value.text().is_some() {
                    self.unsupported("CQL_UNSUPPORTED_DURATION", "Only positive whole-number fixed durations are supported; other relative-time spellings and explicit zero are unsupported.", Some(c), false);
                    continue;
                }
                if matches!(spec.name, "bucket" | "timeChart")
                    && name == "minSpan"
                    && matches!(value, Value::Number(_))
                {
                    continue;
                }
                let complex = matches!(
                    value,
                    Value::Call(_) | Value::Binary { .. } | Value::Unary { .. }
                ) && !(kind == "f"
                    && matches!(value, Value::Call(call) if call.name.eq_ignore_ascii_case("formatTime")));
                let emit = if complex {
                    Self::unsupported
                } else {
                    Self::emit
                };
                let advice = (self.advises && spec.name == "count" && name == "distinct")
                    .then(|| advice::names::known(&self.function_site(c, scalar), c, spec))
                    .flatten()
                    .or_else(|| (self.advises && spec.name == "sort" && name == "field")
                    .then(|| advice::sort_order(self.query, c, value))
                    .flatten())
                    .or_else(|| (self.advises && kind == "g")
                        .then(|| advice::bare_aggregate(name, value))
                        .flatten())
                    .or_else(|| {
                        if !self.advises || !matches!(spec.name, "sum" | "count") || name != "field"
                        {
                            return None;
                        }
                        let arg = c.args.iter().find(|arg| std::ptr::eq(&arg.value, *value))?;
                        advice::conditional_aggregate(
                            self.query, c, arg, nested, self.assignment_target(c),
                        )
                    })
                    .or_else(|| {
                        (self.advises
                            && name == "field"
                            && matches!(spec.name, "lower" | "groupBy"))
                        .then(|| advice::field_argument(spec, c, value))
                        .flatten()
                    })
                    .or_else(|| {
                        if !self.advises { return None; }
                        if spec.name == "sankey" && name == "weight" {
                            let weight = field(catalog::static_field_name(value)?);
                            return Some(format!("sankey() takes an aggregate for weight. Write weight=sum({weight})."));
                        }
                        if matches!(spec.name, "bucket" | "timeChart") && name == "limit" && value.text() == Some("max") {
                            return Some("limit counts series and must be between 1 and 500. Write limit=500 for the maximum. Set span to change the time bucket width.".into());
                        }
                        if matches!(kind, "f" | "F") &&
                            (complex || spec.name == "communityId" && name == "proto" && numeric_literal(value).is_some())
                        {
                            if spec.effect == Effect::Aggregate
                                && matches!(value, Value::Binary { op, .. } if advice::comparison_operator(op))
                            {
                                return None;
                            }
                            let stage = self.stage_range?;
                            let repair = advice::computed_field(self.query, stage, c, value, nested)?;
                            return Some(if spec.name == "communityId" && name == "proto" {
                                format!("Argument 'proto' names a field that holds the value. {repair}")
                            } else {
                                repair
                            });
                        }
                        None
                    });
                emit(
                    self,
                    if complex {
                        "CQL_UNSUPPORTED_ARGUMENT_EXPRESSION"
                    } else {
                        "CQL_ARGUMENT_TYPE"
                    },
                    advice.unwrap_or_else(|| argument_type_message(name, kind, value)),
                    Some(c),
                    false,
                );
                continue;
            }
            if matches!(kind, "Q" | "Q[]") {
                continue;
            }
            if kind == "a" {
                self.unsupported(
                    "CQL_UNSUPPORTED_ARGUMENT_CONTRACT",
                    format!("The element and execution context contract for argument '{name}' is outside this profile."),
                    Some(c),
                    false,
                );
                continue;
            }
            if spec.argument_role(name) == catalog::ArgumentRole::Removal {
                for field in catalog::fields(value) {
                    self.mutation(&field, Some(c));
                }
            }
            if kind == "P" {
                for (old, _) in catalog::rename_bindings(&args) {
                    self.mutation(old, Some(c));
                    self.field(old);
                }
            }
            if matches!(kind, "f" | "F" | "A")
                && spec.argument_role(name) == catalog::ArgumentRole::InputField
                && spec.name != "correlate"
                && !(spec.name == "lowercase" && catalog::sole_star(value))
                && !(spec.name.starts_with("time:")
                    && name == "timezoneField"
                    && args.contains_key("timezone"))
            {
                for f in arg_fields(Some(value)) {
                    let pattern = f.contains(['*', '?']);
                    self.opaque_reads |= pattern && catalog::projection_matches(&f, "_lower");
                    if spec.field_pattern_argument(name) && pattern {
                        continue;
                    }
                    if spec.array_path_argument(name) || spec.name == "split" && name == "field" {
                        self.array_input(&f);
                    } else if !(spec.name == "default" && name == "field" && self.known_absent(&f))
                    {
                        if name == "field"
                            && matches!(spec.name, "match" | "ioc:lookup")
                            && self.local_binding(&f).is_none()
                            && let Some(input) = &mut self.lookup_input
                        {
                            input.keys.insert(f.clone());
                        }
                        if option_fields.contains(f.as_str())
                            && c.args
                                .first()
                                .is_some_and(|arg| std::ptr::eq(&arg.value, *value))
                        {
                            self.fields.insert(f.clone());
                            self.option_reads.insert(f);
                        } else {
                            self.field(&f);
                        }
                    }
                }
            }
            if matches!(name.as_str(), "as" | "timezoneAs")
                && let Some(field) = value.text()
            {
                self.output_field(field, Some(c));
            }
            if spec.name != "concatArray"
                && matches!(name.as_str(), "prefix" | "headerprefix" | "labelprefix")
                && let Some(prefix) = value.text().filter(|s| !s.is_empty())
            {
                self.output_field(prefix, Some(c));
            }
            if name == "asArray"
                && let Some(array) = value.text().and_then(|s| s.strip_suffix("[]"))
            {
                self.output_field(array, Some(c));
            }
            if (name == "array" || name == "asArray")
                && value
                    .text()
                    .and_then(|s| s.strip_suffix("[]"))
                    .is_some_and(|base| base.contains("[]"))
            {
                self.unsupported(
                    "CQL_UNSUPPORTED_ARRAY_NAME",
                    "Empty-index patterns inside an array-name prefix are unsupported.",
                    Some(c),
                    false,
                );
            }
            if spec.name == "splitString"
                && name == "as"
                && !args.contains_key("index")
                && let Some(prefix) = value.text().filter(|prefix| prefix.contains("[]"))
            {
                let plain = prefix.replace("[]", "");
                let plain = if plain.is_empty() { "parts" } else { &plain };
                self.emit(
                    "CQL_ARRAY_OUTPUT",
                    format!("splitString() adds an index to the output name, starting with {}. Write as={} to omit the empty brackets.", quote(&format!("{prefix}[0]")), field(plain)),
                    Some(c),
                    true,
                );
            }
            if kind == "r"
                && let Some(pattern) = value.text()
            {
                if matches!(value, Value::String(_)) {
                    self.quoted_regex_argument(c, spec, name, pattern, &args);
                }
                if matches!(pattern, "." | "|" | "^" | "$") {
                    let escaped = quote(&format!("\\{pattern}"));
                    if spec.name == "splitString" && name == "by" {
                        self.emit(
                            "CQL_SPLIT_SEPARATOR",
                            format!("splitString() reads {pattern:?} as a regular expression. To split on that character, use by={escaped}."),
                            Some(c),
                            true,
                        );
                    } else if spec.name == "replace" && name == "regex" {
                        self.emit(
                            "CQL_REPLACE_PATTERN",
                            format!("replace() reads {pattern:?} as a regular expression. To replace that character literally, use {escaped}."),
                            Some(c),
                            true,
                        );
                    }
                }
                // The raw text of a JSON event has two.
                if pattern == r"\\\\"
                    && spec.name == "splitString"
                    && args
                        .get("field")
                        .and_then(|field| field.text())
                        .is_some_and(|field| {
                            !matches!(field, "@rawstring" | "event.original")
                                && !self.written.contains(field)
                        })
                {
                    self.emit(
                        "CQL_SPLIT_SEPARATOR",
                        r#"This separator is two backslashes in a row. A path has one between its parts. For one, write four in the quotes: by="\\\\"."#,
                        Some(c),
                        true,
                    );
                }
                let flags = c
                    .args
                    .iter()
                    .find(|a| a.name.as_deref() == Some("flags"))
                    .and_then(|a| a.value.text())
                    .unwrap_or("m");
                self.regex(
                    pattern,
                    flags,
                    Some(c),
                    false,
                    !(negated || scalar && spec.name == "regex"),
                );
            }
            if kind == "g" {
                if matches!(spec.name, "appendAggregation" | "sankey" | "worldMap")
                    && matches!(value, Value::Array(_))
                {
                    self.emit(
                        "CQL_AGGREGATE_REQUIRED",
                        "Give one aggregate call or one aggregate subquery.",
                        Some(c),
                        false,
                    );
                    continue;
                }
                let element_scope =
                    spec.argument_scope(name) == catalog::ArgumentScope::ElementAggregate;
                let binding = element_scope
                    .then(|| args.get("var").and_then(|v| v.text()))
                    .flatten();
                if let Some(binding) = binding {
                    self.bindings.push((binding.into(), false, None));
                }
                let optional = &self.optional_reads | &function_list::optional_copies(c);
                let enclosing = std::mem::replace(&mut self.optional_reads, optional);
                self.aggregate_parents.push(spec.name);
                self.aggregates(value, c, tables);
                self.aggregate_parents.pop();
                self.optional_reads = enclosing;
                if binding.is_some() {
                    self.bindings.pop();
                }
                continue;
            }
            if kind == "u" {
                let binding = args
                    .get("var")
                    .or_else(|| args.get("array"))
                    .and_then(|v| v.text())
                    .map(|s| s.trim_end_matches("[]").to_string());
                if let Some(binding) = &binding {
                    let output = (spec.name == "objectArray:eval")
                        .then(|| {
                            args.get("asArray")
                                .and_then(|v| v.text())
                                .and_then(|s| s.strip_suffix("[]"))
                        })
                        .flatten()
                        .map(str::to_owned);
                    self.bindings.push((
                        binding.clone(),
                        spec.name.starts_with("objectArray:"),
                        output,
                    ));
                }
                self.inline(value, tables);
                if binding.is_some() {
                    self.bindings.pop();
                }
            } else if kind == "q[]" {
                let mut clauses = Vec::new();
                for item in value.items() {
                    if let Value::Query { pipeline, .. } = item {
                        clauses.push(self.filter_query(pipeline, c, tables));
                    }
                }
                self.clauses = clauses;
            } else if kind == "e[]" {
                for item in value.items() {
                    self.scalar_value(item, tables);
                }
            } else if matches!(kind, "e" | "p") {
                self.scalar_operand(
                    value,
                    tables,
                    false,
                    (spec.name == "test" && !scalar).then_some(c),
                    matches!(
                        (spec.name, name.as_str()),
                        ("if", "condition") | ("test", "expression")
                    ),
                );
            } else if spec.argument_scope(name) == catalog::ArgumentScope::Continuing {
                if let Value::Query { pipeline, .. } = value {
                    self.filter_query(pipeline, c, tables);
                }
            } else if spec.argument_scope(name) == catalog::ArgumentScope::Independent {
                let outer = std::mem::take(&mut self.bindings);
                let fields = std::mem::take(&mut self.fields);
                let written = std::mem::take(&mut self.written);
                let opaque_reads = self.opaque_reads;
                let enclosed = std::mem::take(&mut self.enclosed_queries);
                let parents = std::mem::take(&mut self.aggregate_parents);
                let query_nesting = std::mem::replace(&mut self.query_nesting, self.nesting + 1);
                let outer_window = self.bucket_window_ms;
                if args.contains_key("start") || args.contains_key("end") {
                    self.bucket_window_ms = fixed_query_window(&args, false);
                }
                if let Value::Query { pipeline, .. } = value {
                    let mut state = PipelineState::default();
                    self.pipeline_state(
                        pipeline,
                        QueryContext::Plain,
                        &mut tables.clone(),
                        &mut state,
                    );
                    if name == "query" {
                        query_keeps_open_time = state.keeps_event_time();
                        query_projection = state.projected;
                        if state.implicit_time
                            && let Some(columns) = &mut query_projection
                        {
                            columns.remove(catalog::SELECT_IMPLICIT_TIMESTAMP);
                        }
                    }
                } else {
                    self.value(value, tables);
                }
                self.bindings = outer;
                self.fields = fields;
                self.written = written;
                self.opaque_reads = opaque_reads;
                self.enclosed_queries = enclosed;
                self.aggregate_parents = parents;
                self.query_nesting = query_nesting;
                self.bucket_window_ms = outer_window;
            } else {
                self.value(value, tables);
            }
        }
        if matches!(
            spec.name,
            "defineTable" | "remoteTable" | "persistedAggregationTable"
        ) && let Some(name) = known_args.get("name").and_then(|v| v.text())
        {
            let columns = if spec.name == "persistedAggregationTable" {
                catalog::persisted_table_columns(&args)
            } else if args.get("include").is_some_and(|v| catalog::all_columns(v)) {
                query_projection
            } else {
                args.get("include").map(|v| catalog::fields(v))
            };
            if query_keeps_open_time && args.get("include").is_some_and(|v| catalog::all_columns(v))
            {
                self.tables_with_time.insert(name.into());
            }
            self.table_columns.insert(name.into(), columns);
            if spec.name == "defineTable"
                && let Some(Value::Query { pipeline, .. }) = args.get("query")
            {
                self.table_queries.insert(name.into(), pipeline.clone());
            }
        }
        if matches!(
            spec.name,
            "array:eval"
                | "array:filter"
                | "array:exists"
                | "objectArray:eval"
                | "objectArray:exists"
        ) {
            if !matches!(spec.name, "array:exists" | "objectArray:exists")
                && !args.contains_key("asArray")
                && let Some(output) = args
                    .get("array")
                    .and_then(|v| v.text())
                    .and_then(|s| s.strip_suffix("[]"))
            {
                self.output_field(output, Some(c));
            }
            if spec.name != "array:filter"
                && let Some(binding) = known_args.get("var").and_then(|v| v.text())
                && (binding.contains(['.', '[', ']']) || binding.starts_with(['@', '#']))
            {
                self.emit(
                    "CQL_ARRAY_BINDING",
                    "The name in var cannot contain a dot or a bracket, or start with @ or #. Write a simple name, such as var=item.",
                    Some(c),
                    false,
                );
            }
            if spec.name == "objectArray:eval"
                && args.get("array").is_none_or(|value| !has_parameter(value))
                && args
                    .get("asArray")
                    .is_none_or(|value| !has_parameter(value))
                && args.get("array").and_then(|v| v.text())
                    == args.get("asArray").and_then(|v| v.text())
            {
                self.emit(
                    "CQL_ARRAY_OUTPUT",
                    "objectArray:eval output array must differ from input.",
                    Some(c),
                    false,
                );
            }
            let base = |name: &str| {
                let text = args.get(name).and_then(|v| v.text());
                text.and_then(|array| array.strip_suffix("[]"))
            };
            if matches!(spec.name, "array:eval" | "objectArray:eval")
                && !repaired.contains("asArray")
                && let Some(output) = base(if args.contains_key("asArray") {
                    "asArray"
                } else {
                    "array"
                })
                && let Some(function) = args.get("function")
                && let Some(steps) = inline_steps(function)
            {
                let in_place = base("array") == Some(output);
                let element = args.get("var").map_or(base("array"), |var| var.text());
                // Such an element is written as it is when the function leaves it alone.
                let own = in_place && element == Some(output);
                let (tested, extracted) = if in_place {
                    element_filters(&steps, element, own)
                } else {
                    (false, false)
                };
                if !steps_may_hold(&steps, output, false) && !(own && tested) {
                    self.emit("CQL_ARRAY_NO_OUTPUT", format!("{0}() writes what its function assigns to {1}, and this function assigns nothing to it, so no element is written. Write {1} := ... in the function.", spec.name, field(output)), Some(c), true);
                } else if in_place
                    && (tested || !extracted && !inline_writes(function, output, own))
                {
                    self.emit("CQL_ARRAY_OLD_ELEMENTS", format!("This function leaves elements out, and array:eval() writes the others to the start of {output}[] while the old ones stay behind them. Use array:filter() to remove elements, or write to a new array with asArray."), Some(c), true);
                } else if in_place && (extracted || misses_elements(&steps, element)) {
                    let (left_out, repair) = if extracted {
                        ("without a match", "If one may not match, write")
                    } else {
                        (
                            "that no branch keeps",
                            "Add a * branch to keep every element, or write",
                        )
                    };
                    self.emit("CQL_ARRAY_OUTPUT_REUSE", format!("array:eval() leaves out the elements {left_out}. It writes the others to the start of {output}[], and the old ones stay behind them. {repair} to a new array with asArray."), Some(c), true);
                }
            }
        }
        let parameter_rules = catalog::parameter_rules(spec.name);
        for key in ["limit", "max", "maxPerRoot"] {
            if matches!(spec.argument_kind(key), Some("i" | "l"))
                && !(key == "limit" && matches!(spec.name, "bucket" | "timeChart" | "regex"))
                && known_args
                    .get(key)
                    .and_then(|value| value.unsigned_integer())
                    == Some(0)
            {
                let rule = parameter_rules.iter().find(|rule| rule.name == key);
                if rule
                    .and_then(|rule| rule.minimum)
                    .is_some_and(|minimum| minimum > 0.0)
                {
                    continue;
                }
                self.emit(
                    "CQL_ARGUMENT_RANGE",
                    argument_range_message(
                        spec.name,
                        key,
                        Some(1.0),
                        rule.and_then(|rule| rule.maximum),
                        spec.argument_kind(key) == Some("l"),
                    ),
                    Some(c),
                    false,
                );
            }
        }
        for rule in parameter_rules {
            if neighbor_shown && rule.name == "direction" {
                continue;
            }
            let Some(value) = args.get(&rule.name) else {
                continue;
            };
            if rule.name == "limit"
                && matches!(spec.name, "bucket" | "timeChart")
                && value.unsigned_integer().is_some()
            {
                continue;
            }
            let kind = spec.argument_kind(&rule.name).unwrap_or("");
            let values = value.items();
            if !rule.choices.is_empty()
                && matches!(kind, "s" | "S" | "s[]")
                && !(spec.name == "top" && rule.name == "rest")
            {
                for value in values {
                    if !has_parameter(value)
                        && let Some(choice) = value
                            .text()
                            .map(str::to_owned)
                            .or_else(|| numeric_literal(value).map(|_| value.render()))
                            .or_else(|| matches!(value, Value::Bool(_)).then(|| value.render()))
                        && !(if rule.name == "order" {
                            advice::order_spelling(&choice)
                        } else {
                            rule.choices.iter().any(|allowed| {
                                if rule.choices == ["false", "true"]
                                    || matches!(
                                        (spec.name, rule.name.as_str()),
                                        ("ioc:lookup", "type" | "confidenceThreshold")
                                            | ("kvParse", "onDuplicate" | "separatorPadding")
                                            | ("text:trim", "mode")
                                    )
                                {
                                    allowed.eq_ignore_ascii_case(&choice)
                                } else {
                                    allowed == &choice
                                }
                            })
                        })
                    {
                        self.emit(
                            "CQL_ARGUMENT_VALUE",
                            format!(
                                "'{}' must be one of {}.",
                                rule.name,
                                rule.choices.join(", ")
                            ),
                            Some(c),
                            false,
                        );
                    }
                }
            }
            if matches!(kind, "i" | "j" | "l" | "n" | "N") {
                let (minimum, maximum) = (rule.minimum, rule.maximum);
                for value in values {
                    let converted;
                    let value = if matches!(kind, "i" | "j" | "l")
                        && let Value::String(text) = value
                    {
                        converted = Value::Number(text.clone());
                        &converted
                    } else {
                        value
                    };
                    if !has_parameter(value)
                        && (minimum.is_some_and(|minimum| {
                            compare_numeric_literal(value, minimum) == Some(Ordering::Less)
                        }) || maximum.is_some_and(|maximum| {
                            compare_numeric_literal(value, maximum) == Some(Ordering::Greater)
                        }) || numeric_literal(value).is_some_and(|number| {
                            minimum.is_some_and(|minimum| number < minimum)
                                || maximum.is_some_and(|maximum| number > maximum)
                        }))
                    {
                        let enforced_from = catalog::VERSIONED_FORMS.iter().find_map(
                            |(function, version, change)| match change {
                                catalog::VersionChange::EnforcedRange { argument }
                                    if *function == spec.name && *argument == rule.name =>
                                {
                                    Some(*version)
                                }
                                _ => None,
                            },
                        );
                        if let Some(version) = enforced_from {
                            self.emit(
                                "CQL_TARGET_REQUIREMENT",
                                format!(
                                    "{}({}=...) must be between 0 and 100 on version {version} and newer. Check the version of your search platform.",
                                    spec.name, rule.name
                                ),
                                Some(c),
                                true,
                            );
                        } else {
                            self.emit(
                                "CQL_ARGUMENT_RANGE",
                                if (spec.name, rule.name.as_str()) == ("top", "limit") {
                                    top_limit_message(value).into()
                                } else {
                                    argument_range_message(
                                        spec.name,
                                        &rule.name,
                                        minimum,
                                        maximum,
                                        kind == "l",
                                    )
                                },
                                Some(c),
                                false,
                            );
                        }
                    }
                }
            }
        }
        if spec.name == "kvParse"
            && known_args
                .get("separator")
                .and_then(|v| v.text())
                .is_some_and(|separator| separator.chars().count() != 1)
        {
            self.emit(
                "CQL_SEPARATOR",
                "kvParse separator must be one character.",
                Some(c),
                false,
            );
        }
        if spec.name == "rename" {
            if let Some(Value::Array(pairs)) = args.get("field").copied() {
                if args.contains_key("as") && !rename_singleton {
                    self.emit(
                        "CQL_RENAME_FORM",
                        "Use one field with as, or list old/new pairs without as.",
                        Some(c),
                        false,
                    );
                }
                let mut inputs = BTreeSet::new();
                let mut outputs = BTreeSet::new();
                for pair in pairs {
                    if let Value::Array(pair) = pair
                        && pair.len() == 2
                    {
                        if !has_parameter(&pair[0])
                            && let Some(old) = pair[0].text()
                        {
                            inputs.insert(old);
                        }
                        if !has_parameter(&pair[1])
                            && let Some(new) = pair[1].text()
                        {
                            outputs.insert(new);
                            self.output_field(new, Some(c));
                        }
                    }
                }
                if inputs.intersection(&outputs).next().is_some() {
                    self.unsupported(
                        "CQL_UNSUPPORTED_RENAME_OVERLAP",
                        "Overlapping rename pairs need qualified simultaneous/ordered effects.",
                        Some(c),
                        false,
                    );
                }
            } else if !args.contains_key("as")
                && args.get("field").is_none_or(|value| !has_parameter(value))
            {
                self.emit(
                    "CQL_ARGUMENT_REQUIRED",
                    "Scalar rename requires as.",
                    Some(c),
                    false,
                );
            }
        }
        if spec.name == "getField" && !matches!(args.get("source"), Some(Value::String(_))) {
            let message = match args.get("source") {
                Some(Value::Word(name)) => format!(
                    "getField({name}) reads the field whose name is stored in {name}. To read {name} itself, write {name}."
                ),
                _ => "The runtime field name is not statically grounded.".into(),
            };
            self.emit("CQL_DYNAMIC_FIELD", message, Some(c), true);
        }
        args
    }
    fn array_name_values(&mut self, call: &Call, function: &str, args: &BTreeMap<String, &Value>) {
        let Some(name) = suffixed_array_argument(function) else {
            return;
        };
        if let Some(spelling) = args.get(name).and_then(|value| match value {
            Value::ArrayPath { spelling, .. } => Some(spelling.as_str()),
            other => catalog::static_field_name(other),
        }) && !spelling.ends_with("[]")
        {
            let path = suffixed_array_path(spelling);
            if path.is_none() && !spelling.contains("[]") {
                // The check of the argument types names what is wrong with this path.
                return;
            }
            let form = if self.advises {
                path.and_then(|path| advice::array_name_repair(self.query, call, name, path))
                    .map_or_else(String::new, |form| format!(" Write {form}."))
            } else {
                String::new()
            };
            self.emit(
                "CQL_ARGUMENT_TYPE",
                format!("Argument '{name}' requires a quoted array name ending in [].{form}"),
                Some(call),
                false,
            );
        }
    }

    fn cidr_values(&mut self, call: &Call, args: &BTreeMap<String, &Value>) {
        let Some(subnet) = args.get("subnet") else {
            if !args.contains_key("file") || !args.contains_key("column") {
                self.emit(
                    "CQL_ARGUMENT_REQUIRED",
                    "cidr() requires subnet or both file and column.",
                    Some(call),
                    false,
                );
            }
            return;
        };
        let subnets = match subnet {
            Value::Array(items) => items.as_slice(),
            value => std::slice::from_ref(*value),
        };
        let invalid = |subnet: &Value| match numeric_literal(subnet) {
            Some(number) => Some(number.to_string()),
            None => catalog::static_field_name(subnet)
                .filter(|subnet| !valid_cidr_subnet(subnet))
                .map(str::to_owned),
        };
        if let Some(subnet) = subnets.iter().find_map(invalid) {
            self.emit(
                "CQL_ARGUMENT_VALUE",
                format!("Invalid subnet {subnet:?}. Use an IPv4 or IPv6 address with an optional prefix length from 0 to 32 or 128, respectively."),
                Some(call),
                false,
            );
            return;
        }
        for address in subnets.iter().filter_map(catalog::static_field_name) {
            let address = address.trim();
            if address.contains('/') {
                continue;
            }
            let size = if address.contains(':') { 128 } else { 32 };
            let message = format!(
                "Without a prefix length, cidr() matches only {address}. Add a prefix length for a network, or write {address}/{size} for this one address."
            );
            if !address.contains(':')
                && !address.split('.').all(|part| part.parse::<u8>() == Ok(0))
                && address
                    .rsplit_once('.')
                    .is_some_and(|(_, last)| last.parse::<u8>() == Ok(0))
            {
                self.emit("CQL_CIDR_PREFIX_MISSING", message, Some(call), true);
            } else {
                self.info("CQL_CIDR_PREFIX_MISSING", message, Some(call));
            }
        }
    }

    fn sort_options(
        &mut self,
        call: &Call,
        function: &str,
        args: &BTreeMap<String, &Value>,
        known: &BTreeMap<String, &Value>,
    ) {
        if known.contains_key("order") && known.contains_key("reverse") {
            self.emit(
                "CQL_ARGUMENT_VALUE",
                "Use either order or reverse.",
                Some(call),
                false,
            );
        }
        let key = if function == "sort" {
            "field"
        } else {
            "sortby"
        };
        let count = match args.get(key) {
            None => 1,
            Some(value) => match catalog::static_field_list(value) {
                Some(fields) => fields.len(),
                None => return,
            },
        };
        for option in ["order", "type"] {
            if let Some(Value::Array(values)) = known.get(option)
                && values.len() != 1
                && values.len() != count
            {
                self.emit(
                    "CQL_ARGUMENT_VALUE",
                    format!("{option} needs one value or one per sort key ({count})."),
                    Some(call),
                    false,
                );
            }
        }
    }

    fn lookup_mode_values(&mut self, call: &Call, args: &BTreeMap<String, &Value>) {
        let mode = args.get("mode").and_then(|v| v.text());
        let glob = mode == Some("glob") || args.get("glob").and_then(|v| v.boolean()) == Some(true);
        let cidr = mode == Some("cidr");
        if (glob || cidr)
            && ["field", "column"]
                .iter()
                .any(|k| matches!(args.get(*k), Some(Value::Array(keys)) if keys.len() > 1))
        {
            self.emit(
                if glob {
                    "CQL_GLOB_MATCH_KEYS"
                } else {
                    "CQL_ARGUMENT_VALUE"
                },
                "Use mode=string for lookups with multiple keys. Glob and CIDR modes take one key.",
                Some(call),
                false,
            );
        }
        if cidr && args.get("ignoreCase").and_then(|v| v.boolean()) == Some(true) {
            self.emit(
                "CQL_ARGUMENT_VALUE",
                "Remove ignoreCase=true when using mode=cidr.",
                Some(call),
                false,
            );
        }
    }

    fn lookup_name_values(
        &mut self,
        call: &Call,
        function: &str,
        arguments: &[(String, &Value)],
        tables: &BTreeSet<String>,
    ) {
        let explicit_table = call
            .args
            .iter()
            .any(|arg| arg.name.as_deref() == Some("table"));
        for (_, value) in arguments.iter().filter(|(name, _)| name == "file") {
            if has_parameter(value) {
                self.unused_tables.retain(|name| !tables.contains(name));
            }
            let names = match value {
                Value::Array(values) => values.as_slice(),
                value => std::slice::from_ref(*value),
            };
            for name in names.iter().filter_map(catalog::static_field_name) {
                if function == "readFile"
                    && name
                        .split_once("://")
                        .is_some_and(|(scheme, _)| scheme != "file")
                {
                    self.emit(
                        "CQL_ARGUMENT_VALUE",
                        "readFile accepts the file:// scheme. Use a lookup filename, a file:// reference or a defined table.",
                        Some(call),
                        false,
                    );
                } else if tables.contains(name) {
                    self.unused_tables.remove(name);
                } else if self.dynamic_table_name
                    || name.rsplit_once('.').is_some_and(|(_, extension)| {
                        extension.eq_ignore_ascii_case("csv")
                            || function != "readFile" && extension.eq_ignore_ascii_case("json")
                    })
                {
                    continue;
                } else if explicit_table {
                    self.emit(
                        "CQL_TABLE_NOT_DEFINED",
                        format!("Table '{name}' has not been defined."),
                        Some(call),
                        false,
                    );
                } else {
                    let suffix = if function == "readFile" {
                        ".csv"
                    } else {
                        ".csv or .json"
                    };
                    self.emit(
                        "CQL_ARGUMENT_VALUE",
                        format!("Lookup {name:?} needs a {suffix} filename or a defined table."),
                        Some(call),
                        false,
                    );
                }
            }
        }
    }

    /// Positions with which `text:substring()` runs and writes nothing.
    fn substring_positions(
        &mut self,
        call: &Call,
        function: &str,
        args: &BTreeMap<String, &Value>,
    ) {
        if function != "text:substring" {
            return;
        }
        let Some(input) = args.get("string").map(|value| value.render()) else {
            return;
        };
        let characters = |count: i64| match count {
            1 => "character".to_string(),
            _ => format!("{count} characters"),
        };
        let [begin, end] =
            ["begin", "end"].map(|name| args.get(name).and_then(|value| long_literal(value)));
        let advice = if let Some(begin) = begin.filter(|begin| *begin < 0) {
            let count = -begin;
            format!(
                "text:substring() does not count from the end, so begin={begin} gives no result. For the last {}, write begin=text:length({input}) - {count}.",
                characters(count)
            )
        } else if let Some(end) = end.filter(|end| *end < 0) {
            let count = -end;
            format!(
                "text:substring() does not count from the end, so end={end} gives no result. To leave out the last {}, write end=text:length({input}) - {count}.",
                characters(count)
            )
        } else if let (Some(begin), Some(end)) = (begin, end)
            && end <= begin
        {
            let mut advice = "text:substring() gives no result unless end is after begin. end is a position, not a length.".to_string();
            if end > 0 {
                advice.push_str(&format!(
                    " For a length of {end}, write end={}.",
                    begin + end
                ));
            }
            advice
        } else {
            return;
        };
        self.emit("CQL_SUBSTRING_POSITION", advice, Some(call), true);
    }

    /// Comparisons with texts that the function before them never writes into the field.
    fn texts_never_written(&mut self, before: &[Step], step: &Step, quoted: &[(&str, &str)]) {
        let mut compared = BTreeMap::new();
        compared_texts(step, &mut compared, &|field, text, membership| {
            if membership {
                self.quoted_intent(Some(field), text).is_some()
            } else {
                quoted.contains(&(field, text))
            }
        });
        // The branch itself checks new output facts with its own incoming state.
        let checks_silent = !matches!(step, Step::Case(_))
            && !matches!(step, Step::Filter(filter) if filter_sets_fields(filter));
        for (field, texts) in compared {
            if checks_silent {
                self.silent_texts(field, &texts);
            }
            let Some(written) = WrittenTexts::before(before, field) else {
                continue;
            };
            if let Some((code, advice)) = written.advice(texts) {
                self.emit(code, advice, None, true);
            }
        }
    }

    fn chart_units(&mut self, call: &Call, function: &str, args: &BTreeMap<String, &Value>) {
        let items = args.get("unit").map_or(&[][..], |units| units.items());
        let units = items
            .iter()
            .enumerate()
            .filter(|(_, unit)| !has_parameter(unit))
            .filter_map(|(at, unit)| Some((at, unit.text()?)));
        if let Some((_, unit)) = units.clone().find(|(_, unit)| !valid_chart_unit(unit)) {
            self.emit(
                "CQL_ARGUMENT_VALUE",
                format!("Invalid chart unit {}. Use a name of one or two words with one space between them, or a rate such as unit=\"bytes/hour\". Put a lowercase time unit, span or bucket directly after each slash.", quote(unit)),
                Some(call),
                false,
            );
        } else if let Some(advice) = units.into_iter().find_map(|(at, unit)| {
            chart_unit_advice(function, unit, items.len() > 1, &chart_scale(args, at))
        }) {
            self.emit("CQL_CHART_UNIT", advice, Some(call), true);
        }
    }

    fn math_operand(&mut self, call: &Call, function: &str, args: &BTreeMap<String, &Value>) {
        let modulo = function == "math:mod";
        let name = if modulo { "divisor" } else { "exponent" };
        let Some(value) = args.get(name).copied() else {
            return;
        };
        if matches!(value, Value::Parameter(_)) || advice::literal_number(value) {
            return;
        }
        let mut message = format!("Argument '{name}' requires a literal number.");
        if let Some(input) = args
            .get("field")
            .and_then(|value| catalog::static_field_name(value))
        {
            let output = args
                .get("as")
                .and_then(|value| value.text())
                .unwrap_or(if modulo { "_mod" } else { "_pow" });
            let repair = if modulo {
                advice::remainder_steps(self.query, input, value, output)
            } else {
                advice::power_steps(self.query, input, value, output)
            };
            message.push_str(&format!(" {repair}"));
        }
        self.emit("CQL_ARGUMENT_TYPE", message, Some(call), false);
    }

    /// Units that unit:convert() accepts but reads as something else than their names say.
    fn conversion_units(&mut self, call: &Call, function: &str, args: &BTreeMap<String, &Value>) {
        if function != "unit:convert" {
            return;
        }
        let text = |name| {
            args.get(name)
                .filter(|value| !has_parameter(value))
                .and_then(|value| value.text())
        };
        let [from, to] = ["from", "to"].map(text);
        if args.contains_key("unit") {
            if let Some(unit) = text("unit")
                && let Some(target) = to
                && !matches_conversion_unit(unit, target)
            {
                self.emit(
                    "CQL_ARGUMENT_VALUE",
                    format!("With unit={}, to needs that unit with an optional prefix and rate. For example, write to={}.", quote(unit), quote(&format!("k{unit}"))),
                    Some(call),
                    false,
                );
            }
            return;
        }
        if to.is_some_and(|unit| !valid_conversion_target(unit)) {
            self.emit(
                "CQL_ARGUMENT_VALUE",
                "Use a unit such as MB or a rate such as MB/s.",
                Some(call),
                false,
            );
        }
        let input = args.get("field").and_then(|value| value.text());
        let corrected = [("from", from), ("to", to)]
            .into_iter()
            .filter_map(|(name, unit)| Some(format!("{name}=\"{}\"", corrected_size_unit(unit?)?)))
            .collect::<Vec<_>>();
        let advice = if let Some(advice) = time_conversion(input, from, to) {
            advice
        } else if !corrected.is_empty() {
            format!(
                "unit:convert() reads the prefixes k, M, G and T only in this letter case, and Ki, Mi, Gi and Ti for powers of 1,024. Write {}.",
                corrected.join(" and ")
            )
        } else if let Some(unit) = from.filter(|unit| misread_word(unit)) {
            let remedy =
                if let Some(target) = to.filter(|target| !matches_conversion_unit(unit, target)) {
                    let (prefix, rate) =
                        target
                            .split_once('/')
                            .map_or((target, ""), |(prefix, rate)| {
                                (
                                    prefix,
                                    if valid_conversion_rate(rate) {
                                        &target[prefix.len()..]
                                    } else {
                                        ""
                                    },
                                )
                            });
                    let prefix = if CONVERSION_PREFIXES.contains(&prefix) {
                        prefix
                    } else {
                        "k"
                    };
                    format!(
                        "Add unit={} and write to={}.",
                        quote(unit),
                        quote(&format!("{prefix}{unit}{rate}"))
                    )
                } else {
                    format!("Add unit={}.", quote(unit))
                };
            format!("unit:convert() reads the first letter of from={unit} as a prefix. {remedy}")
        } else {
            if args.get("binary").and_then(|value| value.boolean()) == Some(true)
                && let Some(unit) = to.filter(|unit| {
                    unit.starts_with(['k', 'M', 'G', 'T', 'P', 'E']) && !unit[1..].starts_with('i')
                })
            {
                let message = format!(
                    "binary=true changes how unit:convert() reads the value, not how it reads to. For powers of 1,024, write to=\"{}i{}\".",
                    unit[..1].to_ascii_uppercase(),
                    &unit[1..]
                );
                self.info("CQL_UNIT_PREFIX", message, Some(call));
            }
            return;
        };
        self.emit("CQL_UNIT_PREFIX", advice, Some(call), true);
    }

    /// Two sources can write the same host or user name in different letter case.
    fn key_case(&self, keys: impl IntoIterator<Item = String>, remedy: &str) -> String {
        const NAMES: [&str; 6] = ["host", "user", "computer", "domain", "account", "name"];
        let mut keys = keys.into_iter().map(|key| key.to_ascii_lowercase());
        let folded = ["lower(", "upper("]
            .iter()
            .any(|call| self.query.contains(call));
        if folded || !keys.any(|key| NAMES.iter().any(|name| key.contains(name))) {
            return String::new();
        }
        format!(
            " Keys match only in the same letter case. If the two sides may write a host or user name differently, {remedy}."
        )
    }

    fn url_without_scheme(&mut self, call: &Call, args: &BTreeMap<String, &Value>) {
        let field = args
            .get("field")
            .map_or("url".into(), |value| value.render());
        let (prefix, option) = args.get("as").map_or_else(
            || (field.clone(), String::new()),
            |value| (value.render(), format!(", prefix={}", value.render())),
        );
        if ["host", "port"]
            .iter()
            .any(|part| self.query.contains(&format!("{prefix}.{part}")))
        {
            let form = if takes_parameters(self.query, [call]) {
                "parseUri() with defaultBase=\"http://\"".into()
            } else {
                format!("parseUri({field}, defaultBase=\"http://\"{option})")
            };
            self.info(
                "CQL_URL_WITHOUT_SCHEME",
                format!("parseUrl() finds no host or port in an address without a scheme, such as example.com:443 in the CONNECT requests of a web proxy. {form} reads both forms."),
                Some(call),
            );
        }
    }

    /// These functions put a dot of their own between the prefix and each name.
    fn prefix_dot(&mut self, call: &Call, function: &str, args: &BTreeMap<String, &Value>) {
        let argument = match function {
            "asn" | "ipLocation" | "kvParse" | "parseUrl" => "as",
            "neighbor" | "parseUri" | "parseXml" => "prefix",
            _ => return,
        };
        if let Some(prefix) = args.get(argument).and_then(|value| value.text())
            && let Some(plain) = prefix.strip_suffix('.')
            && !plain.is_empty()
            // A query that reads such a name has it right.
            && !self.query.contains(&format!("{prefix}."))
        {
            self.emit(
                "CQL_PREFIX_DOT",
                format!("{function}() puts a dot after the prefix, so these names begin with '{prefix}.'. Write {argument}=\"{plain}\"."),
                Some(call),
                true,
            );
        }
    }

    fn shortened_text(&mut self, call: &Call, args: &BTreeMap<String, &Value>) {
        if let Some(Value::Word(input)) = args.get("string")
            && let Some(end) = args.get("end").and_then(|value| long_literal(value))
            && end > 0
            && args
                .get("begin")
                .is_none_or(|begin| long_literal(begin) == Some(0))
            // A query that measures this text treats the short ones itself.
            && !self.query.split("length(").skip(1).any(|rest| {
                let part = |c: char| c.is_alphanumeric() || "_.[]#@".contains(c);
                rest.split(')').next().is_some_and(|args| {
                    args.match_indices(input.as_str()).any(|(at, name)| {
                        !args[..at].ends_with(part) && !args[at + name.len()..].starts_with(part)
                    })
                })
            })
        {
            self.emit(
                "CQL_SUBSTRING_LENGTH",
                format!("A text shorter than end={end} gets no result. To shorten long texts and keep the others, use format(\"%.{end}s\", field={}).", field(input)),
                Some(call),
                true,
            );
        }
    }

    fn quoted_regex_argument(
        &mut self,
        call: &Call,
        spec: &catalog::Function,
        name: &str,
        pattern: &str,
        args: &BTreeMap<String, &Value>,
    ) {
        let Some((body, modifiers)) = silent_arguments::quoted_regex(
            pattern,
            text_pattern(pattern) == Some(TextPattern::Regex),
        ) else {
            return;
        };
        // The final path component can be spelled like regex flags.
        let path_or_address = args
            .get("field")
            .and_then(|value| value.text())
            .is_some_and(|field| {
                names_an_address(field)
                    || separated_field_words(field)
                        .split_whitespace()
                        .any(|word| matches!(word, "path" | "url" | "uri" | "route"))
            });
        let path_root = matches!(
            body.to_ascii_lowercase().as_str(),
            "applications"
                | "bin"
                | "boot"
                | "dev"
                | "etc"
                | "home"
                | "lib"
                | "lib64"
                | "library"
                | "mnt"
                | "opt"
                | "private"
                | "proc"
                | "root"
                | "run"
                | "sbin"
                | "srv"
                | "sys"
                | "system"
                | "tmp"
                | "users"
                | "usr"
                | "var"
                | "volumes"
        );
        if (path_or_address || path_root) && !body.starts_with('^') && !body.ends_with('$') {
            return;
        }
        let mut flags_to_use = modifiers.replace('s', "d");
        flags_to_use.retain(|flag| flag != 'g');
        if let Some(Value::String(flags)) = args.get("flags") {
            flags_to_use.push_str(flags);
        }
        let mut distinct = BTreeSet::new();
        flags_to_use.retain(|flag| distinct.insert(flag));
        let form = if flags_to_use.is_empty() {
            format!("{name}={}", quote(body))
        } else if spec.argument_kind("flags").is_some() {
            format!("{name}={}, flags={}", quote(body), quote(&flags_to_use))
        } else {
            let inline = flags_to_use.replace('d', "s").replace('F', "");
            let body = if inline.is_empty() {
                body.to_owned()
            } else {
                format!("(?{inline}){body}")
            };
            format!("{name}={}", quote(&body))
        };
        let repeat = if spec.name == "regex" && modifiers.contains('g') {
            " Use repeat=true to extract multiple matches."
        } else {
            ""
        };
        self.emit(
            "CQL_PATTERN_AS_TEXT",
            format!(
                "{}() treats the enclosing slashes as part of the pattern. Write {form}.{repeat}",
                spec.name
            ),
            Some(call),
            true,
        );
    }

    fn quoted_intent<'a>(
        &self,
        name: Option<&str>,
        value: &'a str,
    ) -> Option<quoted_patterns::Intent<'a>> {
        let intent = quoted_patterns::intent(value, false)?;
        if name.is_some_and(|name| {
            self.pipe_from_query(name, value)
                || self.pattern_samples.is_some_and(|observed| {
                    observed(name, TextPattern::QuotedRegex, self.nesting > 1)
                })
        }) {
            return None;
        }
        Some(intent)
    }

    /// A key such as `alice|srv1` that an earlier step joined with `format("%s|%s", …)`.
    fn pipe_from_query(&self, name: &str, value: &str) -> bool {
        quoted_patterns::plain_pipe(value)
            && self.local_binding(name).is_none()
            && self.silent.may_hold_pipe(name)
    }

    fn quoted_pattern(&mut self, form: Option<&str>, piped: bool, call: &Call) {
        let message = quoted_patterns::message(form, piped);
        if piped {
            self.info("CQL_PATTERN_AS_TEXT", message, Some(call));
        } else {
            self.emit("CQL_PATTERN_AS_TEXT", message, Some(call), true);
        }
    }

    fn quoted_call_patterns(
        &mut self,
        call: &Call,
        function: &str,
        args: &BTreeMap<String, &Value>,
        negative: bool,
    ) {
        if function == "in"
            && let Some(name) = args
                .get("field")
                .and_then(|value| catalog::static_field_name(value))
            && let Some(values) = args.get("values")
        {
            let mut pattern = false;
            let mut mixed_pipe = false;
            let mut piped = true;
            let ignore_case = args.get("ignoreCase").and_then(|v| v.boolean()) == Some(true);
            let terms = values
                .items()
                .iter()
                .map(|value| {
                    if let Value::String(text) = value
                        && let Some(intent) = self.quoted_intent(Some(name), text)
                    {
                        if intent.mixed_pipe_parts() {
                            mixed_pipe = true;
                        } else {
                            pattern = true;
                            piped &= quoted_patterns::holds_pipe(Some(name), text);
                            return Some(intent.term(Some(name), negative, ignore_case));
                        }
                    }
                    if ignore_case {
                        return None;
                    }
                    let text = value.string_value()?;
                    let op = if negative { "!=" } else { "=" };
                    Some(format!("{}{op}{}", field(name), quote(&text)))
                })
                .collect::<Vec<_>>();
            if pattern {
                let form = terms
                    .into_iter()
                    .collect::<Option<Vec<_>>>()
                    .map(|terms| terms.join(if negative { " " } else { " or " }));
                self.quoted_pattern(form.as_deref(), piped, call);
            } else if mixed_pipe {
                self.quoted_pattern(None, true, call);
            }
        }
        if function == "wildcard"
            && let Some(Value::String(pattern)) = args.get("pattern")
        {
            let names = args
                .get("field")
                .and_then(|value| catalog::static_field_list(value));
            let name = names.as_deref().and_then(|fields| match fields {
                [field] => Some(*field),
                _ => None,
            });
            if let Some(intent) = self.quoted_intent(name, pattern)
                && !(matches!(intent, quoted_patterns::Intent::Regex(_))
                    && pattern.contains('*')
                    && regex_syntax(pattern).is_err())
            {
                // An explicit glob can use a star where a regex has no preceding atom.
                let ignore_case = args.get("ignoreCase").and_then(|v| v.boolean()) == Some(true);
                let form = name.map(|name| intent.term(Some(name), negative, ignore_case));
                let piped = intent.mixed_pipe_parts() || quoted_patterns::holds_pipe(name, pattern);
                self.quoted_pattern(form.as_deref(), piped, call);
            }
        }
        if matches!(
            function,
            "text:contains" | "text:startsWith" | "text:endsWith"
        ) && let Some(Value::String(text)) = args.get("substring")
        {
            let name = args.get("string").and_then(|value| match value {
                Value::Word(name) => Some(name.as_str()),
                _ => None,
            });
            if let Some(intent) = self.quoted_intent(name, text) {
                let ends = match function {
                    "text:startsWith" => ("^", ""),
                    "text:endsWith" => ("", "$"),
                    _ => ("", ""),
                };
                let form = name.map(|name| intent.term_between(ends, Some(name), negative, false));
                self.quoted_pattern(form.as_deref(), intent.mixed_pipe_parts(), call);
            } else if let Some((message, blocks)) =
                quoted_patterns::wildcard_substring(text, name, function)
            {
                if blocks {
                    self.emit("CQL_EXPRESSION_WILDCARD", message, Some(call), true);
                } else {
                    self.info("CQL_EXPRESSION_WILDCARD", message, Some(call));
                }
            }
        }
    }

    fn literal_argument_advice(
        &mut self,
        call: &Call,
        function: &str,
        args: &BTreeMap<String, &Value>,
    ) {
        if function == "array:contains"
            && let Some(Value::String(value)) = args.get("value")
            && let Some(array) = args.get("array").and_then(|value| value.text())
            && let Some(pattern) = silent_arguments::array_glob(value)
        {
            let array = format!("{}[]", array.trim_end_matches("[]"));
            let message = format!(
                "array:contains() treats the star as a character. For a pattern, write array:regex({}, regex={pattern}).",
                quote(&array),
            );
            if value
                .split_once(':')
                .is_some_and(|(_, action)| action.contains('*'))
            {
                self.info("CQL_ARRAY_LITERAL_WILDCARD", message, Some(call));
            } else {
                self.emit("CQL_ARRAY_LITERAL_WILDCARD", message, Some(call), true);
            }
        }
        if function == "in"
            && !matches!(args.get("values"), Some(Value::String(text)) if quoted_patterns::intent(text, false).is_some())
            && let Some(values) = args
                .get("values")
                .and_then(|value| silent_arguments::comma_values(value))
        {
            self.emit(
                "CQL_IN_COMMA_TEXT",
                format!("in() compares this as one comma-containing value. To test several values, write values={values}."),
                Some(call),
                true,
            );
        }
    }

    fn format_and_time_values(
        &mut self,
        call: &Call,
        spec: &catalog::Function,
        all_args: &BTreeMap<String, &Value>,
        args: &BTreeMap<String, &Value>,
    ) {
        let function = spec.name;
        if spec.argument_kind("timezone").is_some()
            && !matches!(
                function,
                "persistedAggregationTable" | "readPersistedAggregation"
            )
            && let Some(zone) = args.get("timezone").and_then(|value| value.text())
        {
            if !timezone_name(zone) {
                self.emit(
                    "CQL_ARGUMENT_VALUE",
                    "Use a time zone name with its capital letters, such as Europe/London or UTC, or an offset such as +05:30. Abbreviations of daylight saving time, such as EDT and CEST, are not supported.",
                    Some(call),
                    false,
                );
            } else if let Some((_, meaning, usual, name)) =
                MISREAD_ZONES.iter().find(|(short, ..)| *short == zone)
            {
                self.emit(
                    "CQL_TIMEZONE_ABBREVIATION",
                    format!("The time zone {zone} means {meaning} here. For {usual}, use {name}."),
                    Some(call),
                    true,
                );
            }
        }
        let format = args.get("format").and_then(|value| value.text());
        let message = match (function, format) {
            ("format", Some(format)) => match parse_format_fields(format) {
                Ok(fields) if fields.precision_exceeded => {
                    self.emit(
                        "CQL_ARGUMENT_RANGE",
                        "Format precision must be at most 19 for conversions other than %s. Reduce the number after the decimal point.",
                        Some(call),
                        false,
                    );
                    return;
                }
                Ok(format) => {
                    let fields = args
                        .get("field")
                        .and_then(|v| catalog::static_field_list(v));
                    if let Some(fields) = fields
                        && format.count != fields.len()
                    {
                        self.emit(
                            "CQL_ARGUMENT_VALUE",
                            format!(
                                "Format references {} fields, but field supplies {}.",
                                format.count,
                                fields.len()
                            ),
                            Some(call),
                            false,
                        );
                    } else {
                        for (directive, flags_and_width) in format.whole_floats {
                            self.info(
                                "CQL_FORMAT_SCIENTIFIC",
                                format!("Format conversion %{directive} uses scientific notation for numbers above 1,000,000,000 or below -1,000,000,000. Use %{flags_and_width}d to round and write every digit."),
                                Some(call),
                            );
                        }
                    }
                    return;
                }
                Err(problem) => {
                    self.emit("CQL_ARGUMENT_VALUE", problem, Some(call), false);
                    return;
                }
            },
            ("formatTime", Some(format)) => match time_format_conversion(format) {
                Err(code) => {
                    if let Some(mut message) = advice::time_conversion(format) {
                        if self.advises
                            && format == "%w"
                            && let Some((start, end)) = self.stage_range
                            && end == call.end
                            && (start == call.start || self.assignment_target(call).is_some())
                            && let Some(form) =
                                advice::sunday_zero(args, self.assignment_target(call))
                            && advice::replacement_ready(self.query, start..end, &form)
                        {
                            message.push_str(&format!(" Write {form}."));
                        }
                        self.emit("CQL_ARGUMENT_VALUE", message, Some(call), false);
                        return;
                    }
                    self.emit(
                        "CQL_ARGUMENT_VALUE",
                        format!(
                            "Invalid time format specifier. formatTime() does not support {}. Use {} or %% for a percent sign.",
                            quote(&format!("%{code}")),
                            percent_codes(TIME_FORMAT_MODIFIERS),
                        ),
                        Some(call),
                        false,
                    );
                    return;
                }
                Ok(()) => {
                    if !format.contains(['%', '\''])
                        && let Some(replacement) = date_letter_pattern(format, true)
                    {
                        self.emit(
                            "CQL_TIME_FORMAT_LITERAL",
                            format!("This formatTime pattern produces fixed text. Use the pattern {} to format the timestamp.", quote(&replacement)),
                            Some(call),
                            true,
                        );
                    } else if let Some(replacement) = silent_arguments::time_month_minute(format) {
                        self.emit(
                            "CQL_TIME_FORMAT_LITERAL",
                            format!("This formatTime pattern uses a month conversion for minutes or a minute conversion for the month. Use the pattern {}.", quote(&replacement)),
                            Some(call),
                            true,
                        );
                    }
                    return;
                }
            },
            ("parseTimestamp", Some(format)) => {
                let supplies_zone =
                    all_args.contains_key("timezone") || all_args.contains_key("timezoneField");
                let missing_zone = !supplies_zone
                    && self.known_absent("@timezone")
                    && !self.timestamp_format_is_parameter(call.start, call.end);
                let repair = if epoch_format(format) {
                    None
                } else if !format.contains('\'') && format.contains('%') {
                    timestamp_pattern_replacement(format).map(|pattern| {
                        silent_arguments::timestamp_letters(&pattern).unwrap_or(pattern)
                    })
                } else if valid_timestamp_pattern(format) {
                    silent_arguments::timestamp_letters(format)
                } else {
                    None
                };
                if let Some(replacement) = repair
                    && valid_timestamp_pattern(&replacement)
                {
                    let zone = if missing_zone && !reads_time_zone(&replacement) {
                        " Add timezone=\"UTC\" or the zone of the source."
                    } else {
                        ""
                    };
                    self.emit(
                        "CQL_TIME_FORMAT_LITERAL",
                        format!("This parseTimestamp pattern can fail to write a timestamp. Use a complete date/time pattern such as {}.{zone}", quote(&replacement)),
                        Some(call),
                        true,
                    );
                    return;
                }
                if valid_timestamp_pattern(format) {
                    if missing_zone && !reads_time_zone(format) {
                        self.emit(
                            "CQL_TIMESTAMP_ZONE_MISSING",
                            "This pattern has no time zone and the event has no @timezone here, so parseTimestamp() writes nothing. Add timezone=\"UTC\" or the zone of the source.",
                            Some(call),
                            true,
                        );
                        return;
                    }
                    if !epoch_format(format)
                        && let Some(iso) = silent_arguments::compact_offset(format)
                    {
                        self.info(
                            "CQL_TIMESTAMP_OFFSET_PATTERN",
                            format!("Z here matches an offset such as +0100. For a timestamp ending in the letter Z, use {}.", quote(&iso)),
                            Some(call),
                        );
                    }
                    if let Some(zone) = args.get("timezone").and_then(|value| value.text())
                        && timezone_name(zone)
                        && timestamp_zone_directive(format)
                    {
                        let message = "parseTimestamp() ignores the time zone or offset in the text when timezone is set. Leave out timezone to use the value in the text.";
                        if zone == "UTC" {
                            self.info("CQL_TIMESTAMP_ZONE_OVERRIDE", message, Some(call));
                        } else {
                            self.emit("CQL_TIMESTAMP_ZONE_OVERRIDE", message, Some(call), true);
                        }
                    }
                    return;
                }
                "Invalid timestamp pattern. Use a date/time pattern such as yyyy-MM-dd, or an epoch format such as milliseconds. Put literal letters in single quotes."
            }
            ("duration", _)
                if args
                    .get("duration")
                    .and_then(|value| value.text())
                    .is_some_and(|duration| !valid_duration_literal(duration)) =>
            {
                "Invalid duration. Use a whole number and a duration unit, such as 5m or 2 days."
            }
            _ => return,
        };
        self.emit("CQL_ARGUMENT_VALUE", message, Some(call), false);
    }

    fn other_literal_values(
        &mut self,
        call: &Call,
        function: &str,
        args: &BTreeMap<String, &Value>,
    ) {
        let text = |name| args.get(name).and_then(|value| value.text());
        let present = |name: &str| args.contains_key(name);
        let supplied = |name: &str| {
            call.args
                .iter()
                .any(|arg| arg.name.as_deref() == Some(name))
        };
        let message = match function {
            "array:sort"
                if text("order").is_some_and(|order| {
                    !matches!(order, "asc" | "desc" | "ascending" | "descending")
                }) =>
            {
                "Array sort order must be asc or desc."
            }
            "array:sort"
                if text("type").is_some_and(|kind| !matches!(kind, "string" | "number")) =>
            {
                "Array sort type must be string or number."
            }
            "parseInt"
                if text("endian").is_some_and(|endian| !matches!(endian, "big" | "little")) =>
            {
                "parseInt endian must be big or little."
            }
            "parseUri" if text("defaultBase").is_some_and(|base| !uri_base_shape(base)) => {
                "Use // or a scheme prefix such as https:// for defaultBase."
            }
            "reverseDns" | "rdns"
                if text("server")
                    .is_some_and(|server| server.parse::<std::net::IpAddr>().is_err()) =>
            {
                "Use an IP address for the DNS server."
            }
            "hashRewrite"
                if text("salt").is_some_and(|salt| {
                    salt.is_empty()
                        || !salt
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                }) =>
            {
                "Use letters, digits, underscores, hyphens or periods in the salt."
            }
            "communityId"
                if ["sourceport", "destinationport", "icmpcode", "icmptype"]
                    .iter()
                    .all(|name| !supplied(name) || present(name))
                    && (present("sourceport") != present("destinationport")
                        || present("icmpcode") != present("icmptype")) =>
            {
                "Supply both sourceport and destinationport together, and both icmpcode and icmptype together."
            }
            "transpose" if present("pivot") && (present("header") || present("column")) => {
                "Use pivot by itself, or use header and column."
            }
            "defineTable" if text("name").is_some_and(|name| name.contains('.')) => {
                "Choose a table name without periods."
            }
            "defineTable"
                if args
                    .get("include")
                    .and_then(|value| catalog::static_field_list(value))
                    .is_some_and(|fields| {
                        let mut seen = BTreeSet::new();
                        fields.into_iter().any(|field| !seen.insert(field))
                    }) =>
            {
                "List each column once in defineTable(include=...)."
            }
            "worldMap"
                if ["ip", "lat", "lon"]
                    .iter()
                    .all(|name| !supplied(name) || present(name))
                    && !matches!(
                        (present("ip"), present("lat"), present("lon")),
                        (true, false, false) | (false, true, true)
                    ) =>
            {
                "Use ip by itself, or provide both lat and lon."
            }
            "readFile"
                if matches!(args.get("file"), Some(Value::Array(files)) if files.is_empty())
                    && call
                        .args
                        .iter()
                        .filter(|arg| {
                            arg.name
                                .as_deref()
                                .is_none_or(|name| matches!(name, "file" | "table"))
                        })
                        .count()
                        == 1 =>
            {
                "Give readFile at least one file or table name."
            }
            "top" if matches!(args.get("field"), Some(Value::Array(fields)) if fields.is_empty()) => {
                "Give top at least one grouping field."
            }
            "parseCsv" | "parseFixedWidth" if matches!(args.get("columns"), Some(Value::Array(columns)) if columns.is_empty()) => {
                "Name at least one column."
            }
            "collect" if matches!(args.get("fields"), Some(Value::Array(fields)) if fields.is_empty()) => {
                "Give collect at least one field."
            }
            "rename" if matches!(args.get("field"), Some(Value::Array(fields)) if fields.is_empty()) => {
                "Give rename at least one field mapping."
            }
            "series" if matches!(args.get("collect"), Some(Value::Array(fields)) if fields.is_empty()) => {
                "Give series at least one collection field, or omit collect."
            }
            _ => "",
        };
        if !message.is_empty() {
            self.emit("CQL_ARGUMENT_VALUE", message, Some(call), false);
        }
        if function == "series"
            && let Some(field) = args
                .get("collect")
                .into_iter()
                .flat_map(|value| value.items())
                .filter(|value| !has_parameter(value))
                .filter_map(Value::text)
                .find(|field| matches!(*field, "@timestamp" | "@id" | "_duration"))
        {
            self.emit(
                "CQL_SERIES_RESERVED_FIELD",
                format!("series cannot collect '{field}'. Leave it out of the collection fields or use collect()."),
                Some(call),
                false,
            );
        }
        if function == "concatArray"
            && let Some(from) = args.get("from").and_then(|value| value.unsigned_integer())
            && let Some(to) = args.get("to").and_then(|value| value.unsigned_integer())
            && from > to
        {
            self.emit(
                "CQL_ARGUMENT_RANGE",
                "The 'from' index must be at or below 'to'. Decrease 'from' or increase 'to'.",
                Some(call),
                false,
            );
        }
    }

    fn correlation(
        &mut self,
        call: &Call,
        tables: &BTreeSet<String>,
        args: &BTreeMap<String, &Value>,
        mandatory: &[&Value],
        incoming: &PipelineState,
    ) {
        let aggregations = args
            .get("aggregation")
            .map(|v| v.items())
            .unwrap_or_default();
        let names = mandatory
            .iter()
            .filter_map(|v| {
                if let Value::Query {
                    label: Some(name), ..
                } = v
                {
                    Some(name.as_str())
                } else {
                    None
                }
            })
            .collect::<BTreeSet<_>>();
        if (names.is_empty()
            || names.len() + aggregations.len() < 2
                && args
                    .get("aggregation")
                    .is_none_or(|value| !has_parameter(value)))
            && args.get("query").is_none_or(|value| !has_parameter(value))
        {
            self.emit(
                "CQL_CORRELATION_BINDINGS",
                "Correlation requires a mandatory named query and at least two queries in total.",
                Some(call),
                false,
            );
        }
        let mut unique = BTreeSet::new();
        let mut projections = BTreeMap::new();
        let mut branch_removed = BTreeSet::new();
        let mut equated = BTreeSet::new();
        if let Some(globals) = args.get("globalConstraints").filter(|v| !has_parameter(v)) {
            equated.extend(catalog::fields(globals));
        }
        let mut keys = equated.clone();
        let mut graph: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut unresolved_links = false;
        if matches!(args.get("globalConstraints"), Some(Value::Array(fields)) if fields.is_empty())
        {
            self.emit(
                "CQL_ARGUMENT_VALUE",
                "globalConstraints requires at least one field.",
                Some(call),
                false,
            );
        }
        let sequence = args.get("sequence").and_then(|v| v.boolean()) == Some(true);
        let unresolved_sequence = args
            .get("sequence")
            .is_some_and(|value| has_parameter(value));
        let within = args
            .get("within")
            .filter(|value| !has_parameter(value))
            .and_then(|v| v.text())
            .and_then(super::plan::duration_millis);
        if within.is_some_and(|span| span < 1_000) {
            self.emit(
                "CQL_ARGUMENT_RANGE",
                "Correlation within must be at least one second.",
                Some(call),
                false,
            );
        }
        if args.contains_key("sequenceBy") && !sequence && !unresolved_sequence {
            self.emit(
                "CQL_SEQUENCE_REQUIRED",
                "sequenceBy requires sequence=true.",
                Some(call),
                false,
            );
        }
        if args.contains_key("jitterTolerance") {
            if !sequence && !unresolved_sequence {
                self.emit(
                    "CQL_SEQUENCE_REQUIRED",
                    "jitterTolerance requires sequence=true.",
                    Some(call),
                    false,
                );
            }
            if let (Some(jitter), Some(within)) = (
                args.get("jitterTolerance")
                    .filter(|value| !has_parameter(value))
                    .and_then(|v| v.text())
                    .and_then(super::plan::duration_millis),
                within,
            ) && jitter > within
            {
                self.emit(
                    "CQL_JITTER_WINDOW",
                    "jitterTolerance must not exceed within.",
                    Some(call),
                    false,
                );
            }
            if let Some(order) = args.get("sequenceBy")
                && let Some(first) = order
                    .items()
                    .first()
                    .filter(|value| !has_parameter(value))
                    .and_then(Value::text)
                && !matches!(first, "@timestamp" | "@ingesttimestamp")
            {
                self.emit(
                    "CQL_JITTER_SEQUENCE_FIELD",
                    "When using jitterTolerance, start sequenceBy with @timestamp or @ingesttimestamp, or omit sequenceBy.",
                    Some(call),
                    false,
                );
            }
        }
        if let Some(root) = args
            .get("root")
            .filter(|value| !has_parameter(value))
            .and_then(|v| v.text())
            && !names.contains(root)
        {
            self.emit(
                "CQL_CORRELATION_ROOT",
                "Root must name a mandatory query.",
                Some(call),
                false,
            );
        }
        if args
            .get("iterationLimit")
            .filter(|value| !has_parameter(value))
            .and_then(|v| v.unsigned_integer())
            .is_some_and(|n| n == 0 || n > 20)
        {
            self.emit(
                "CQL_ARGUMENT_RANGE",
                "iterationLimit must be in 1..=20.",
                Some(call),
                false,
            );
        }
        for (value, aggregation) in mandatory
            .iter()
            .map(|v| (*v, false))
            .chain(aggregations.iter().map(|v| (v, true)))
        {
            let Value::Query {
                label: Some(name),
                pipeline,
                attributes,
            } = value
            else {
                continue;
            };
            if !super::plan::query_label(name) || !unique.insert(name.as_str()) {
                self.emit(
                    "CQL_QUERY_LABEL",
                    "Mandatory and aggregation queries need unique ASCII labels.",
                    Some(call),
                    false,
                );
            }
            for attr in attributes {
                if has_parameter(&attr.value) {
                    self.value(&attr.value, &mut tables.clone());
                    continue;
                }
                match attr.name.as_deref() {
                    Some("include") if !aggregation => {
                        if matches!(&attr.value, Value::Array(fields) if fields.is_empty()) {
                            self.emit("CQL_ARGUMENT_VALUE", "Query include requires at least one field. Omit include to use the default.", Some(call), false);
                        }
                        if !catalog::query_all_fields(&attr.value) && !argument_type(&attr.value,"A") { self.emit("CQL_QUERY_INCLUDE","Query include requires a field list or explicit *.",Some(call),false); }
                        if !catalog::query_all_fields(&attr.value) && catalog::fields(&attr.value).contains("*") { self.unsupported("CQL_UNSUPPORTED_INCLUDE_STAR","A quoted literal star include is not qualified; use explicit all-fields syntax.",Some(call),false); }
                    }
                    Some("after"|"before") if aggregation => {}
                    _ => self.unsupported("CQL_UNSUPPORTED_QUERY_ATTRIBUTE","This query attribute is outside its qualified mandatory/aggregation context.",Some(call),false),
                }
            }
            let mut anchors = BTreeMap::new();
            for attr in attributes.iter().filter(|a| {
                matches!(a.name.as_deref(), Some("after" | "before")) && !has_parameter(&a.value)
            }) {
                if let Some((reference, offset)) = time_anchor(&attr.value) {
                    if !names.contains(reference) {
                        self.emit(
                            "CQL_TIME_ANCHOR",
                            "Time anchors must name mandatory queries.",
                            Some(call),
                            false,
                        );
                    }
                    anchors.insert(
                        attr.name.as_deref().unwrap_or_default(),
                        (reference, offset),
                    );
                    if attr.value.text().is_some_and(|v| v.trim() != reference)
                        && args.get("sequenceBy").is_some_and(|v| {
                            catalog::fields(v)
                                .iter()
                                .any(|f| !matches!(f.as_str(), "@timestamp" | "@ingesttimestamp"))
                        })
                    {
                        self.emit(
                            "CQL_TIME_SEQUENCE_DIMENSION",
                            "Temporal offsets cannot use a custom sequenceBy dimension.",
                            Some(call),
                            false,
                        );
                    }
                } else {
                    self.unsupported(
                        "CQL_UNSUPPORTED_TIME_ANCHOR",
                        "Use a named anchor with an optional signed fixed duration.",
                        Some(call),
                        false,
                    );
                }
            }
            if anchors.len() == 1
                && within.is_some_and(|w| {
                    anchors
                        .values()
                        .any(|(_, offset)| offset.unsigned_abs() >= u128::from(w))
                })
            {
                self.emit(
                    "CQL_TIME_WINDOW",
                    "An open-interval offset must be smaller than within.",
                    Some(call),
                    false,
                );
            }
            if let (Some((after, a)), Some((before, b))) =
                (anchors.get("after"), anchors.get("before"))
            {
                let index = |label: &&str| {
                    mandatory
                        .iter()
                        .position(|v| matches!(v,Value::Query{label:Some(n),..}if n==label))
                        .unwrap_or_default()
                };
                let timestamp_order = sequence
                    && args
                        .get("jitterTolerance")
                        .is_none_or(|v| v.text().and_then(super::plan::duration_millis) == Some(0))
                    && args.get("sequenceBy").is_some_and(|v| match v {
                        Value::Array(xs) => xs.first().and_then(Value::text) == Some("@timestamp"),
                        _ => v.text() == Some("@timestamp"),
                    });
                if (after == before && a >= b)
                    || (timestamp_order && index(after) > index(before) && a >= b)
                {
                    self.emit(
                        "CQL_TIME_WINDOW",
                        "The documented window policy excludes this same-anchor zero/reversed interval or provably reversed timestamp order.",
                        Some(call),
                        false,
                    );
                } else if after != before {
                    self.emit("CQL_TIME_WINDOW_RUNTIME","Actual event timestamps determine the anchor interval; within does not bound a closed interval.",Some(call),true);
                }
            }
            let links = catalog::correlation_links(pipeline);
            for (field, target, nested) in links {
                if nested {
                    unresolved_links |= !aggregation;
                    self.unsupported("CQL_UNSUPPORTED_LINK_CONTEXT","Place links directly in the named query pipeline; conditional link graphs are unsupported.",Some(call),false);
                }
                if let Some((other, key)) = target.split_once('.') {
                    if !names.contains(other) || other == name || !super::ast::bare_field(key) {
                        self.emit("CQL_LINK_TARGET","Links need a different mandatory query and a qualified bare field reference.",Some(call),false);
                    } else if !aggregation && !nested {
                        graph.entry(name).or_default().push(other);
                        graph.entry(other).or_default().push(name);
                        keys.extend([field.to_owned(), key.to_owned()]);
                        if field == key {
                            equated.insert(field.to_owned());
                        }
                    }
                    if !super::ast::bare_field(field) {
                        self.unsupported(
                            "CQL_UNSUPPORTED_LINK_REFERENCE",
                            "Use a bare field identifier for the link source; this syntax is unsupported.",
                            Some(call),
                            false,
                        );
                    }
                } else {
                    let mut other = names
                        .iter()
                        .copied()
                        .filter(|other| other != &name.as_str());
                    let message = match (other.next(), other.next()) {
                        (Some(other), None) if super::plan::query_label(other)
                            && super::ast::bare_field(field) && super::ast::bare_field(target) =>
                        {
                            format!("A link needs the name of the other query. Write `{field} <=> {other}.{target}`.")
                        }
                        _ => "A link needs the name of another mandatory query before the target field. Choose the query to link to and put its name and a dot before the field.".into(),
                    };
                    self.emit("CQL_LINK_TARGET", message, Some(call), false);
                }
            }
            let bindings = std::mem::take(&mut self.bindings);
            let fields = std::mem::take(&mut self.fields);
            let mut state = incoming.clone();
            let branch_start = self.diagnostics.len();
            self.pipeline_state(
                pipeline,
                if aggregation {
                    QueryContext::Aggregation
                } else {
                    QueryContext::Mandatory
                },
                &mut tables.clone(),
                &mut state,
            );
            unresolved_links |= !aggregation
                && self.diagnostics[branch_start..]
                    .iter()
                    .any(|d| d.code == "CQL_UNSUPPORTED_SYNTAX");
            self.bindings = bindings;
            let read = std::mem::replace(&mut self.fields, fields);
            // No event has a field such as `other.@timestamp`. A name like `dns.question` can be one.
            let of_another = |field: &&String| {
                field
                    .split_once(".@")
                    .is_some_and(|(other, _)| other != name && names.contains(other))
            };
            if !aggregation && let Some(field) = read.iter().find(of_another) {
                self.emit(
                    "CQL_UNEXPORTED_FIELD",
                    format!("Query {name} cannot read other queries of correlate(), so {field} is empty there. For the order in time, write the queries in that order and use sequence=true. Compare other fields after correlate()."),
                    Some(call),
                    true,
                );
            }
            if aggregation {
                match ends_in_one_row(pipeline) {
                    Some(true) => {}
                    Some(false) => {
                        // After sort() and table(), head(1) returns the newest row and not the first. With a
                        // limit of one, a later filter would test only the first row.
                        let ordered = list_step(pipeline).and_then(|index| match &pipeline.steps[index] {
                            Step::Call(call) if matches!(catalog::resolve(call)?.function.name, "sort" | "table") => {
                                Some((call, pipeline.steps[index + 1..].iter().all(retains_rows)))
                            }
                            _ => None,
                        });
                        let first = ordered.filter(|(_, kept)| *kept).and_then(|(call, _)| {
                            super::advice::ordered_rows(call, call, "head", 1, |_| true)
                        });
                        let end = match first {
                            Some(first) => format!("For the first row, write {first}. For one result from all rows, end the query with an aggregate such as count()."),
                            None if ordered.is_some() => "End the query with one aggregate such as count().".into(),
                            None => "End the query with one aggregate such as count(), or with head(1).".into(),
                        };
                        self.emit("CQL_CORRELATION_BRANCH",format!("An aggregation query of correlate() must return at most one event, and the last step that sets the number of rows here can return several. {end}"),Some(call),false);
                    }
                    None => self.unsupported("CQL_UNSUPPORTED_CORRELATION_ROWS","The aggregation pipeline must be statically bounded to at most one output row; use a qualified scalar aggregate or explicit head(1).",Some(call),false),
                }
            } else {
                let missing = ["@id", "@timestamp"]
                    .into_iter()
                    .filter(|field| {
                        state.removed.contains(*field)
                            || state
                                .projected
                                .as_ref()
                                .is_some_and(|columns| !projection_has(columns, field))
                    })
                    .collect::<Vec<_>>();
                if !missing.is_empty() {
                    let missing = missing.join(" and ");
                    self.emit(
                        "CQL_UNEXPORTED_FIELD",
                        format!("correlate() needs @id and @timestamp from each query, and query {name} drops {missing}. Include the missing fields in select(), or keep them through drop() and rename()."),
                        Some(call),
                        true,
                    );
                }
            }
            projections.insert(name.clone(), state.projected);
            branch_removed.extend(state.removed.into_iter().map(|f| format!("{name}.{f}")));
        }
        let queries = mandatory
            .iter()
            .map(|v| (*v, false))
            .chain(aggregations.iter().map(|v| (v, true)))
            .collect::<Vec<_>>();
        let (mut outputs, unknown) = catalog::correlation_outputs(args, &queries, &projections);
        outputs.retain(|f| !branch_removed.contains(f));
        self.correlation_columns
            .insert(call.start, unknown.is_empty().then_some(outputs));
        if mandatory.len() > 1
            && (sequence || unresolved_sequence)
            && let Some(seq_by) = args.get("sequenceBy").filter(|v| !has_parameter(v))
        {
            let conflicts: Vec<String> = catalog::fields(seq_by)
                .into_iter()
                .filter(|f| equated.contains(f))
                .collect();
            if !conflicts.is_empty() {
                let listed = conflicts.join(", ");
                let verb = if conflicts.len() == 1 { "is" } else { "are" };
                self.emit(
                    "CQL_CORRELATION_SEQUENCE_BY",
                    format!(
                        "sequenceBy orders events rather than grouping them, and {listed} {verb} already equated across correlated queries. Equal values fall back to later sequenceBy fields and then @id instead of default timestamp order; omit sequenceBy for default timestamp ordering."
                    ),
                    Some(call),
                    true,
                );
            }
        }
        if names.len() > 1
            && !unresolved_links
            && args
                .get("globalConstraints")
                .is_none_or(|value| !has_parameter(value) && catalog::fields(value).is_empty())
            && !connected_correlation(&names, &graph)
            && !(self.advises
                && ["field", "on", "by", "key", "keys", "join"]
                    .into_iter()
                    .any(|name| {
                        args.contains_key(name)
                            && catalog::function("correlate").is_some_and(|spec| {
                                advice::argument_repair(spec, self.query, call, name, None)
                                    .is_some()
                            })
                    }))
        {
            self.emit("CQL_CORRELATION_UNLINKED", "Connect all mandatory queries with equality links (<=>) or shared globalConstraints.", Some(call), false);
        }
        let letter_case = self.key_case(keys, "compare lower() of both");
        self.info("CQL_CORRELATION_CAPABILITY",format!("Correlation needs target capability, actual source timestamps and representative execution. Local acceptance does not establish temporal row behavior.{letter_case}"),Some(call));
    }

    fn filter_query(
        &mut self,
        pipeline: &Pipeline,
        call: &Call,
        tables: &BTreeSet<String>,
    ) -> PipelineState {
        if pipeline
            .steps
            .iter()
            .any(|step| match step.semantic().as_ref() {
                Step::Call(c)
                | Step::Assign {
                    value: Value::Call(c),
                    ..
                } => catalog::resolve(c).is_some_and(|r| {
                    !matches!(
                        r.function.resolved_effect(&r.arguments),
                        Effect::Filter | Effect::Transform
                    )
                }),
                _ => false,
            })
        {
            self.emit(
                "CQL_FILTER_QUERY_REQUIRED",
                "This argument requires a subquery that only filters or transforms events. Leave out aggregates, sources and definitions.",
                Some(call),
                false,
            );
        }
        self.enclosed_queries += 1;
        let mut state = self.continuing_state();
        self.pipeline_state(
            pipeline,
            QueryContext::Continuing,
            &mut tables.clone(),
            &mut state,
        );
        self.enclosed_queries -= 1;
        state
    }
    fn inline(&mut self, value: &Value, tables: &mut BTreeSet<String>) {
        // Element pseudo-fields do not belong to the enclosing event's projection.
        let outer_fields = std::mem::take(&mut self.fields);
        let mut state = PipelineState {
            narrowed: self.narrowed,
            after_aggregate: self.after_aggregate,
            unknown_rows: self.unknown_rows,
            ..PipelineState::default()
        };
        self.enclosed_queries += 1;
        match value {
            Value::Query { pipeline, .. } => {
                self.nonaggregate(pipeline);
                self.pipeline_state(
                    pipeline,
                    QueryContext::Plain,
                    &mut tables.clone(),
                    &mut state,
                );
            }
            Value::Call(call) => {
                let pipeline = Pipeline {
                    advisories: vec![],
                    step_ranges: vec![],
                    steps: vec![Step::Call(call.clone())],
                };
                self.nonaggregate(&pipeline);
                self.pipeline_state(
                    &pipeline,
                    QueryContext::Plain,
                    &mut tables.clone(),
                    &mut state,
                );
            }
            _ => {}
        }
        self.enclosed_queries -= 1;
        self.fields = outer_fields;
    }
    fn nonaggregate(&mut self, pipeline: &Pipeline) {
        for original_step in &pipeline.steps {
            let semantic_step = original_step.semantic();
            let step = semantic_step.as_ref();
            match step {
                Step::Call(call)
                | Step::Assign {
                    value: Value::Call(call),
                    ..
                } => {
                    if let Some(resolved) = catalog::resolve(call)
                        && matches!(
                            resolved.function.resolved_effect(&resolved.arguments),
                            Effect::Aggregate
                                | Effect::Source
                                | Effect::Definition
                                | Effect::Correlation
                        )
                    {
                        self.emit("CQL_INLINE_EFFECT", "An element pipeline cannot replace, aggregate or define an event stream.", Some(call), false);
                    }
                }
                Step::Case(branches) => {
                    for branch in branches {
                        self.nonaggregate(branch);
                    }
                }
                Step::Match { arms, .. } => {
                    for (_, branch) in arms {
                        self.nonaggregate(branch);
                    }
                }
                _ => {}
            }
        }
    }
    fn aggregates(&mut self, v: &Value, c: &Call, tables: &mut BTreeSet<String>) {
        match v {
            Value::Parameter(_) => self.value(v, tables),
            Value::Array(xs) => {
                let conflict = sequence_list_conflict(xs);
                let stats = self.aggregate_parents.last() == Some(&"stats");
                if conflict {
                    let message = if self.advises {
                        advice::sequence_list_repair(xs)
                    } else {
                        "A sequence function cannot share a list with another multirow result."
                            .into()
                    };
                    let code = if stats {
                        "CQL_SEQUENCE_STATS"
                    } else {
                        "CQL_SEQUENCE_AGGREGATE_LIST"
                    };
                    self.emit(code, message, Some(c), false);
                } else if stats
                    && xs.iter().enumerate().any(|(i, value)| {
                        contains_holt_winters(value)
                            && xs
                                .iter()
                                .enumerate()
                                .any(|(j, other)| i != j && !single_aggregate(other))
                    })
                {
                    self.emit("CQL_SEQUENCE_STATS", "A sequence function cannot share stats with another function that can output multiple events.", Some(c), false);
                }
                let children_start = self.diagnostics.len();
                for x in xs {
                    if matches!(x, Value::Array(_)) {
                        self.emit(
                            "CQL_AGGREGATE_REQUIRED",
                            "Put the aggregate functions in one list, without a list inside it.",
                            Some(c),
                            false,
                        );
                    }
                    self.aggregates(x, c, tables)
                }
                if conflict {
                    let mut children = self.diagnostics.split_off(children_start);
                    children.retain(|d| {
                        !matches!(
                            d.code.as_str(),
                            "CQL_NEIGHBOR_ORDER" | "CQL_NEIGHBOR_UNORDERED"
                                | "CQL_SEQUENCE_PLACEMENT" | "CQL_SEQUENCE_ORDER"
                        ) || !d.span.as_ref().is_some_and(|span| xs.iter().any(|v| {
                            matches!(v, Value::Call(call) if call.start == span.start && call.end == span.end
                                && catalog::function(&call.name).is_some_and(|f| list_sequence(f.name)))
                        }))
                    });
                    self.diagnostics.extend(children);
                }
            }
            Value::Call(f)
                if catalog::function(&f.name).is_some_and(|s| s.effect == Effect::Aggregate) =>
            {
                let args = self.function(f, tables, false, false, false);
                if let Some(spec) = catalog::function(&f.name)
                    && matches!(spec.name, "bucket" | "timeChart")
                {
                    self.chart_advice(f, spec.name, &args, &[], true);
                }
            }
            Value::Call(f) if catalog::function(&f.name).is_none() => {
                self.function(f, tables, false, false, false);
            }
            Value::Query {
                label: None,
                pipeline,
                attributes,
            } if attributes.is_empty() => {
                let mut state = PipelineState {
                    aggregated: self.aggregate_input,
                    after_aggregate: self.after_aggregate,
                    synthetic: self.synthetic_input,
                    ordered: self.ordered_input,
                    unknown_rows: self.unknown_rows,
                    replaced: !self.stored_input,
                    narrowed: self.narrowed,
                    projected: self.projected_input.clone(),
                    projected_origin: self.projected_origin_input,
                    removed: self.removed_input.clone(),
                    timestamp_written: self.timestamp_written,
                    times: self.times.clone(),
                    silent: self.silent.clone(),
                    held: self.held_input.clone(),
                    rows: self.rows_input,
                    ..PipelineState::default()
                };
                self.pipeline_state(
                    pipeline,
                    QueryContext::Subaggregate,
                    &mut tables.clone(),
                    &mut state,
                );
                if !state.unknown_rows && !pipeline_aggregates(pipeline, false) {
                    self.emit(
                        "CQL_AGGREGATE_REQUIRED",
                        "A composite aggregate pipeline must aggregate its input.",
                        Some(c),
                        false,
                    );
                } else if pipeline.steps.len() > 1
                    && let Some(fields) = state.projected
                {
                    let column = if c.name.eq_ignore_ascii_case("sankey") {
                        "weight"
                    } else if c.name.eq_ignore_ascii_case("worldMap") {
                        "magnitude"
                    } else {
                        return;
                    };
                    if !fields.contains(column) {
                        let last = pipeline.steps.last().map(Step::semantic);
                        let remedy = match last.as_deref() {
                            Some(Step::Call(call))
                                if catalog::function(&call.name).is_some_and(|spec| {
                                    spec.effect == Effect::Aggregate
                                        && spec.argument_kind("as").is_some()
                                }) =>
                            {
                                format!("Set as={column} on the final aggregate.")
                            }
                            Some(Step::Assign { value, .. }) => format!(
                                "Name the final result with {column} := {}.",
                                value.render()
                            ),
                            _ => format!(
                                "Assign or rename the final result to {column} in the subquery."
                            ),
                        };
                        self.emit(
                            "CQL_CHART_OUTPUT",
                            format!("This subquery must return the {column} field. {remedy}"),
                            Some(c),
                            false,
                        );
                    }
                }
            }
            _ => {
                self.emit(
                    "CQL_AGGREGATE_REQUIRED",
                    "This argument requires aggregate functions.",
                    Some(c),
                    false,
                );
                self.parameters(v, tables);
            }
        }
    }
    fn regex(
        &mut self,
        pattern: &str,
        flags: &str,
        c: Option<&Call>,
        reject_capture: bool,
        advise_capture: bool,
    ) {
        if c.is_none() {
            if !super::parser::valid_literal_regex_flags(flags) {
                let path = self
                    .stage_range
                    .filter(|_| self.advises)
                    .and_then(|(start, end)| {
                        advice::path_flags(self.query, start..end, &format!("/{pattern}/{flags}"))
                    })
                    .map_or_else(String::new, |advice| format!(" {advice}"));
                self.emit(
                    "CQL_REGEX_FLAGS",
                    format!("Regex literal flags must be g, m, i, d or F.{path}"),
                    c,
                    false,
                );
            }
        } else if flags.chars().any(|flag| !"imdF".contains(flag))
            || flags.chars().collect::<BTreeSet<_>>().len() != flags.len()
        {
            let replacement = flags.replace('s', "d");
            let message = if self.advises
                && replacement != flags
                && replacement.bytes().all(|flag| b"imdF".contains(&flag))
                && replacement.bytes().collect::<BTreeSet<_>>().len() == replacement.len()
            {
                format!("d is the flag for dot matching line breaks. Write flags={replacement}.")
            } else {
                "Function regex flags must be distinct i, m, d or F.".into()
            };
            self.unsupported("CQL_UNSUPPORTED_REGEX_FLAGS", message, c, false);
        }
        let analysis = regex_analysis_with_case(pattern, flags.contains('i'));
        if reject_capture
            && let Ok(info) = &analysis
            && let Some(name) = info.captures.first()
        {
            self.emit(
                "CQL_NEGATED_CAPTURE",
                format!("A negated regex filter cannot extract the named group (?<{name}>...). Events that pass the filter have no match to capture. Write the group as (...) or (?:...)."),
                c,
                false,
            );
        }
        if let Ok(info) = &analysis
            && let Some(ch) = info.cased_literal
        {
            self.info(
                "CQL_UNSUPPORTED_REGEX_UNICODE_CASE",
                format!("Verify how case-insensitive matching handles {ch:?} on the target."),
                c,
            );
        }
        match analysis {
            Err((unsupported, msg)) => {
                let emit = if unsupported {
                    Self::unsupported
                } else {
                    Self::emit
                };
                emit(
                    self,
                    if unsupported {
                        "CQL_UNSUPPORTED_REGEX"
                    } else {
                        "CQL_REGEX_SYNTAX"
                    },
                    msg,
                    c,
                    false,
                );
            }
            Ok(info) if info.repetition_limit_exceeded => {
                self.unsupported(
                    "CQL_UNSUPPORTED_REGEX",
                    REGEX_REPETITION_LIMIT_MESSAGE,
                    c,
                    false,
                );
            }
            Ok(info) => {
                if advise_capture
                    && c.is_none_or(|call| call.name.eq_ignore_ascii_case("regex"))
                    && let Some((name, cause)) = info.shifted_captures.first_key_value()
                {
                    let (construct, fix) = match cause {
                        CaptureShift::AdjacentPositiveLookbehind => (
                            "a lookbehind",
                            "Put the lookbehind inside the named group, or match the prefix outside the group and save only the desired text.",
                        ),
                        CaptureShift::Lookbehind => ("a lookbehind", ""),
                        CaptureShift::LeadingBracketClass if c.is_some() => (
                            "a class that starts with ] and contains (",
                            r"Escape the class's leading bracket as \\] in the quoted argument.",
                        ),
                        CaptureShift::LeadingBracketClass => (
                            "a class that starts with ] and contains (",
                            r"Escape the class's leading bracket as \].",
                        ),
                    };
                    self.emit(
                        "CQL_REGEX_CAPTURE_COMPATIBILITY",
                        format!("The group (?<{name}>...) opens after {construct}. Targets before 1.268 can save the wrong value or leave {name} unset. {fix}").trim_end(),
                        c,
                        true,
                    );
                }
                if let Some((min, max)) = info.reversed_bounds {
                    self.emit(
                        "CQL_REGEX_REPETITION_BOUNDS",
                        format!("{{{min},{max}}} can never match because its minimum exceeds its maximum. Use {{{max},{min}}} for {max} to {min} repetitions."),
                        c,
                        true,
                    );
                }
                if let Some(max) = info.omitted_minimum {
                    self.emit(
                        "CQL_REGEX_REPETITION_BOUNDS",
                        format!("{{,{max}}} matches literal text. Use {{0,{max}}} for zero to {max} repetitions."),
                        c,
                        true,
                    );
                }
                if let Some((name, replacement)) = info.posix_class {
                    let suggestion = replacement.map_or_else(
                        || "Rewrite the class using character ranges or regex shorthand.".into(),
                        |replacement| {
                            let replacement = if c.is_some() {
                                quote(&replacement)
                            } else {
                                replacement
                            };
                            format!("Use {replacement} for the intended set.")
                        },
                    );
                    self.emit(
                        "CQL_REGEX_POSIX_CLASS",
                        format!(
                            "This regex treats [:{name}:] as literal class characters. {suggestion}"
                        ),
                        c,
                        true,
                    );
                }
                for name in info.capture_typos.into_iter().filter(|_| advise_capture) {
                    let diagnostic = self.diagnostics.len();
                    self.info(
                        "CQL_REGEX_CAPTURE_TEXT",
                        format!("The group matches the literal text <{name}>. To extract {name}, put the text to capture inside a named group: (?<{name}>...)."),
                        c,
                    );
                    if c.is_none_or(|call| call.name.eq_ignore_ascii_case("regex"))
                        && !self.written.contains(&name)
                        && !info.output_names.contains(&name)
                    {
                        self.regex_typos.push((name, diagnostic));
                    }
                }
                if let Some(call) = c.filter(|call| call.name.eq_ignore_ascii_case("replace"))
                    && let Some(resolved) = catalog::resolve(call)
                    && let Some(replacement) = resolved
                        .arguments
                        .get("with")
                        .and_then(|value| catalog::static_field_name(value))
                {
                    if let Some(index) = missing_replacement_group(replacement, info.capture_count)
                    {
                        self.emit(
                            "CQL_ARGUMENT_VALUE",
                            if index.is_empty() {
                                "Use a numbered capture reference such as $1, or escape a literal dollar sign.".to_owned()
                            } else {
                                format!("Replacement reference ${index} has no matching regex capture.")
                            },
                            c,
                            false,
                        );
                    } else if let Some(fixed) =
                        silent_arguments::replacement_groups(replacement, info.capture_count)
                    {
                        self.emit(
                            "CQL_REPLACE_BACKSLASH_GROUP",
                            format!("A backslash before a digit does not substitute a capture. Write with={}.", quote(&fixed)),
                            c,
                            true,
                        );
                    }
                }
                if let Some(escape) = regex_path_escape(pattern) {
                    self.emit(
                        "CQL_REGEX_PATH_ESCAPE",
                        format!(
                            "Single backslash '\\{escape}' in a Windows-path regex is interpreted as a regex escape rather than a literal backslash. Write \\\\ for a literal backslash in a regex literal (or \\\\\\\\ inside a double-quoted regex string)."
                        ),
                        c,
                        true,
                    );
                }
            }
        }
    }
}

fn raw_events_without_timezone(step: &Step, json: bool) -> bool {
    let Step::Call(call) = step else {
        return false;
    };
    if !call.name.eq_ignore_ascii_case("createEvents") {
        return false;
    }
    catalog::resolve(call)
        .and_then(|resolved| resolved.arguments.get("rawstring").copied())
        .is_some_and(|value| {
            value.items().iter().all(|event| {
                matches!(event, Value::String(raw)
                if if json {
                    serde_json::from_str::<serde_json::Value>(raw)
                        .is_ok_and(|event| event.is_object() && event.get("@timezone").is_none())
                } else {
                    !raw.contains("@timezone")
                })
            })
        })
}

fn record_output(
    projected: &mut Option<BTreeSet<String>>,
    removed: &mut BTreeSet<String>,
    output: String,
) {
    removed.remove(&output);
    if output.contains("[]") {
        removed.retain(|field| !crate::app::array_covers(&output, field));
    }
    if let Some(fields) = projected {
        fields.insert(output);
    }
}

/// Adds what `call` writes if its names, or the text that they all begin with, are known.
fn record_writes(
    call: &Call,
    projected: &mut Option<BTreeSet<String>>,
    removed: &mut BTreeSet<String>,
) -> bool {
    let Some(writes) = catalog::output_writes(call) else {
        return false;
    };
    match &writes.dynamic_prefix {
        Some(prefix) if prefix.is_empty() => return false,
        Some(prefix) => {
            removed.retain(|field| !field.starts_with(prefix));
            if let Some(available) = projected {
                available.insert(format!("{prefix}*"));
            }
        }
        None if writes.fields.is_empty() => return call.name.eq_ignore_ascii_case("array:drop"),
        None => {}
    }
    for output in writes.fields {
        record_output(projected, removed, output);
    }
    true
}

/// Whether `field` indexes an element of an array output named in `available`, such as
/// `out[0]` after an aggregate that writes `out[]`.
fn element_of(available: &BTreeSet<String>, field: &str) -> bool {
    let mut logical = String::new();
    let mut rest = field;
    while let Some((head, tail)) = rest.split_once('[') {
        logical.push_str(head);
        logical.push('[');
        rest = match tail.split_once(']') {
            Some((index, after))
                if !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit()) =>
            {
                logical.push(']');
                after
            }
            _ => tail,
        };
    }
    logical.push_str(rest);
    logical != field && available.contains(&logical)
}

fn nonnumeric_text(value: &Value) -> bool {
    matches!(value, Value::String(text) if text.trim().parse::<f64>().is_err())
}

pub(super) fn sum_has_text(value: &Value) -> bool {
    match value {
        Value::Binary {
            left, op, right, ..
        } if op == "+" => sum_has_text(left) || sum_has_text(right),
        value => nonnumeric_text(value),
    }
}

/// The `format()` call that joins the parts of `user + "@" + host`.
pub(super) fn joined_text(value: &Value) -> Option<String> {
    let (mut format, mut fields) = (String::new(), Vec::new());
    (append_format_parts(value, &mut format, &mut fields) && !fields.is_empty())
        .then(|| format!("format({}, field=[{}])", quote(&format), fields.join(", ")))
}

fn append_format_parts(value: &Value, format: &mut String, fields: &mut Vec<String>) -> bool {
    match value {
        Value::Binary {
            left, op, right, ..
        } if op == "+" => {
            return append_format_parts(left, format, fields)
                && append_format_parts(right, format, fields);
        }
        Value::Word(name) => {
            format.push_str("%s");
            fields.push(field(name));
        }
        Value::String(text) => format.push_str(&text.replace('%', "%%")),
        _ => return false,
    }
    true
}

fn missing_default_code(read: &DefaultRead) -> &'static str {
    if read.function == "tail" {
        "CQL_TAIL_WITHOUT_TIMESTAMP"
    } else {
        "CQL_DROPPED_FIELD"
    }
}

fn missing_default_field(read: &DefaultRead, available: Option<&BTreeSet<String>>) -> String {
    if read.function == "tail" {
        return "tail requires @timestamp. The preceding steps leave it unavailable, so tail returns no events. Keep or restore @timestamp before tail().".into();
    }
    if read.function == "parseTimestamp" {
        return "The pattern has no time zone, so parseTimestamp() reads @timezone, which is not available here, and writes no time. Add timezone=\"UTC\", or the zone in which the text was written.".into();
    }
    let field = field(read.field);
    let reason = if read.function == "sort" {
        format!("sort() without a field sorts by {field}")
    } else {
        format!("{}() reads {field} by default", read.function)
    };
    let remedy = match read.function {
        "sort" => "Name the field to sort by.",
        "bucket" | "timeChart" => "Keep or restore @timestamp before this call.",
        "slidingTimeWindow" => {
            "Keep or restore @timestamp, or use timestampField to name an available time field."
        }
        "split" => "Name the array field to split.",
        "asn" | "ipLocation" => "Name the IP address field.",
        "parseUrl" => "Name the URL field.",
        "geohash" if read.field == "ip.lat" => "Set lat to the latitude field.",
        "geohash" => "Set lon to the longitude field.",
        _ if read.field == "@timestamp" => "Name the timestamp field.",
        _ => "Name the input field.",
    };
    format!(
        "{reason}, which is not available here. {remedy}{}",
        available_fields(available)
    )
}

fn available_fields(available: Option<&BTreeSet<String>>) -> String {
    let Some(fields) = available.filter(|fields| {
        (1..=8).contains(&fields.len())
            && fields
                .iter()
                .all(|f| !f.contains(['*', '?']) && f.len() <= 64)
    }) else {
        return String::new();
    };
    let names: Vec<_> = fields.iter().map(|name| super::ast::field(name)).collect();
    format!(" Available fields are {}.", names.join(", "))
}

const MISSING_OUTPUT: &str = " is not among the known projected/aggregate outputs";

/// `bucket(field=@timestamp)`.
const TIME_SERIES: &str =
    "With field=@timestamp, bucket() makes one series for each time value and keeps 10 of them.";

/// The fields that each condition of a filter step reads. A condition that also extracts fields
/// or looks up a table is left out.
fn filter_conditions(step: &Step) -> Vec<BTreeSet<String>> {
    let reads = |filter: &Filter| {
        let mut reads = BTreeSet::new();
        if let Filter::Compare { field, .. } = filter {
            reads.insert(field.clone());
        }
        assess::filter_fields(filter, &mut reads);
        reads
    };
    match step {
        Step::Filter(Filter::And(filters)) => filters
            .iter()
            .filter(|filter| !filter_sets_fields(filter))
            .map(reads)
            .collect(),
        Step::Filter(filter) if !filter_sets_fields(filter) => vec![reads(filter)],
        Step::Call(call)
            if keeps_fields(call)
                && catalog::function(&call.name)
                    .is_some_and(catalog::Function::scalar_computation)
                && !is_call(step, &["match", "matchAsArray", "ioc:lookup"]) =>
        {
            vec![reads(&Filter::Call(call.clone()))]
        }
        _ => vec![],
    }
}

fn projection_has(fields: &BTreeSet<String>, field: &str) -> bool {
    fields
        .iter()
        .any(|name| catalog::projection_matches(name, field))
}

/// Whether `step`, or a step of its branches, treats `field` by the case of its letters.
fn uses_letter_case(step: &Step, field: &str) -> bool {
    match step.semantic().as_ref() {
        Step::Filter(filter) => filter_uses_letter_case(filter, field),
        Step::Call(call) => call_uses_letter_case(call, field),
        Step::Match { field: head, arms }
            if head == field && arms.iter().any(|(arm, _)| pattern_uses_letter_case(arm)) =>
        {
            true
        }
        _ => (step_branches(step).flat_map(|branch| &branch.steps))
            .any(|step| uses_letter_case(step, field)),
    }
}

fn pattern_uses_letter_case(pattern: &Pattern) -> bool {
    match pattern {
        Pattern::Regex { flags, .. } => !flags.contains('i'),
        Pattern::Text(text) => text.chars().any(char::is_alphabetic),
        _ => false,
    }
}

fn filter_uses_letter_case(filter: &Filter, input: &str) -> bool {
    match filter {
        Filter::Compare {
            field, op, value, ..
        } if field == input => matches!(op.as_str(), "=" | "!=") && pattern_uses_letter_case(value),
        Filter::And(filters) | Filter::Or(filters) => {
            filters.iter().any(|f| filter_uses_letter_case(f, input))
        }
        Filter::Not(filter) => filter_uses_letter_case(filter, input),
        Filter::Call(call) => call_uses_letter_case(call, input),
        _ => false,
    }
}

fn call_uses_letter_case(call: &Call, input: &str) -> bool {
    let Some(resolved) = catalog::resolve(call) else {
        return false;
    };
    let args = &resolved.arguments;
    let names_field = |arg| arg_fields(args.get(arg).copied()).contains(input);
    let ignores_case = args.get("ignoreCase").and_then(|value| value.boolean()) == Some(true);
    match resolved.function.name {
        "test" => args
            .get("expression")
            .is_some_and(|expr| compares_text_in_test(expr, input)),
        "table" => sort_uses_text(
            args.get("sortby").copied(),
            args.get("type").copied(),
            input,
        ),
        "sort" => sort_uses_text(args.get("field").copied(), args.get("type").copied(), input),
        "timeChart" => names_field("series"),
        "regex" => {
            names_field("field")
                && !args
                    .get("flags")
                    .and_then(|v| v.text())
                    .is_some_and(|flags| flags.contains('i'))
        }
        "wildcard" => {
            names_field("field")
                && !ignores_case
                && args
                    .get("pattern")
                    .and_then(|v| v.text())
                    .is_some_and(|pattern| pattern.chars().any(char::is_alphabetic))
        }
        "match" | "matchAsArray" => names_field("field") && !ignores_case,
        "in" => {
            names_field("field")
                && !ignores_case
                && args
                    .get("values")
                    .and_then(|v| v.string_array())
                    .is_some_and(|values| {
                        values
                            .iter()
                            .any(|text| text.chars().any(char::is_alphabetic))
                    })
        }
        "groupBy" | "top" | "bucket" | "join" | "selfJoin" | "selfJoinFilter" => {
            names_field("field")
        }
        _ => false,
    }
}

fn sort_uses_text(fields: Option<&Value>, types: Option<&Value>, input: &str) -> bool {
    let Some(fields) = fields.and_then(Value::string_array) else {
        return false;
    };
    let Some(types) = types.and_then(Value::string_array) else {
        return false;
    };
    fields.iter().enumerate().any(|(i, name)| {
        name == input
            && types
                .get(if types.len() == 1 { 0 } else { i })
                .is_some_and(|kind| matches!(kind.as_str(), "string" | "any"))
    })
}

fn compares_text_in_test(value: &Value, input: &str) -> bool {
    let Value::Binary {
        left, op, right, ..
    } = value
    else {
        return matches!(value, Value::Unary { value, .. } if compares_text_in_test(value, input));
    };
    let compares = |field: &Value, other: &Value| {
        let same = match field {
            Value::Word(field) => field == input,
            Value::Call(call) if call.name.eq_ignore_ascii_case("getField") => catalog::resolve(call)
                .is_some_and(|r| matches!(r.arguments.get("source"), Some(Value::String(field)) if field == input)),
            _ => false,
        };
        same && matches!(other, Value::String(text) if text.chars().any(char::is_alphabetic))
    };
    matches!(op.as_str(), "==" | "!=" | "<" | "<=" | ">" | ">=")
        && (compares(left, right) || compares(right, left))
}

/// Whether `step`, or a step of its branches, computes a new value for `field`.
fn overwrites(step: &Step, field: &str) -> bool {
    match step.semantic().as_ref() {
        Step::Assign { field: output, .. } => output == field,
        Step::Call(call) => {
            catalog::output_writes(call).is_some_and(|writes| writes.fields.contains(field))
        }
        _ => (step_branches(step).flat_map(|branch| &branch.steps))
            .any(|step| overwrites(step, field)),
    }
}

/// The texts that a function can write into a field.
enum WrittenTexts {
    /// Its call, the lowest and the highest number, and whether it always writes two digits.
    Numbers(String, u32, u32, bool),
    Lower,
    Upper,
}

/// Fields that an aggregate hands on with the values they had: group keys and listed columns.
fn passed_on(call: &Call) -> BTreeSet<String> {
    let Some(resolved) = catalog::resolve(call) else {
        return BTreeSet::new();
    };
    let argument = match resolved.function.name {
        "groupBy" => "field",
        "selectLast" | "table" => "fields",
        "selectFromMax" | "selectFromMin" => "include",
        _ => return BTreeSet::new(),
    };
    let mut fields = resolved
        .arguments
        .get(argument)
        .map(|value| catalog::fields(value))
        .unwrap_or_default();
    for value in resolved
        .arguments
        .get("function")
        .into_iter()
        .flat_map(|value| value.items())
    {
        if let Value::Call(call) = value {
            fields.extend(passed_on(call));
        }
    }
    fields
}

/// Whether every event that passes `step` keeps its value of `field`, also inside a branch.
pub(super) fn leaves_value(step: &Step, field: &str) -> bool {
    // Names are flat. A write to `user` leaves `user.id` alone.
    use crate::app::array_covers as written;
    fn pattern_leaves(pattern: &Pattern, field: &str) -> bool {
        match pattern {
            Pattern::Regex { pattern, .. } => !regex_captures(pattern).contains(field),
            Pattern::Predicate {
                call,
                negated: false,
            } => call_leaves(call, field),
            _ => true,
        }
    }
    fn filter_leaves(filter: &Filter, field: &str) -> bool {
        match filter {
            Filter::Compare { op, value, .. } => op == "!=" || pattern_leaves(value, field),
            Filter::Text(pattern) => pattern_leaves(pattern, field),
            Filter::Call(call) => call_leaves(call, field),
            Filter::And(filters) | Filter::Or(filters) => {
                filters.iter().all(|filter| filter_leaves(filter, field))
            }
            _ => true,
        }
    }
    fn call_leaves(call: &Call, field: &str) -> bool {
        let Some(resolved) = catalog::resolve(call) else {
            return false;
        };
        let args = &resolved.arguments;
        if matches!(resolved.function.name, "head" | "tail" | "sort") {
            return true;
        }
        let effect = resolved.function.resolved_effect(args);
        // A parameter can name a field that the step writes.
        if (effect != Effect::Filter || resolved.function.name == "regex")
            && call.args.iter().any(|arg| has_parameter(&arg.value))
        {
            return false;
        }
        let written = |name: &str| written(name, field);
        match resolved.function.name {
            "drop" => catalog::Drops::new(args).takes(field) == Some(false),
            "select" => {
                field == catalog::SELECT_IMPLICIT_TIMESTAMP
                    || (args.get("fields"))
                        .and_then(|fields| catalog::static_field_list(fields))
                        .is_some_and(|names| {
                            names
                                .iter()
                                .any(|name| catalog::projection_matches(name, field))
                        })
            }
            "rename" => !(catalog::rename_bindings(args).iter())
                .any(|(old, new)| written(old) || written(new)),
            "join" | "match" => match args.get("include") {
                Some(include) => catalog::static_field_list(include)
                    .is_some_and(|names| !names.iter().any(|name| *name == "*" || written(name))),
                None => resolved.function.name == "join",
            },
            _ => match effect {
                Effect::Filter | Effect::Transform => {
                    catalog::output_writes(call).is_some_and(|writes| {
                        !(writes.dynamic_prefix).is_some_and(|prefix| field.starts_with(&prefix))
                            && !writes.fields.iter().any(|name| written(name))
                    })
                }
                Effect::Aggregate => passed_on(call).contains(field),
                Effect::Definition => true,
                _ => false,
            },
        }
    }
    let step = step.semantic();
    let by_lookup = catalog::expression_lookup_outputs(&step);
    if by_lookup.is_none_or(|names| (names.iter()).any(|name| written(name, field))) {
        return false;
    }
    match step.as_ref() {
        Step::Filter(filter) => filter_leaves(filter, field),
        Step::Assign {
            field: output,
            value,
        } => {
            !written(output, field)
                && catalog::assigned_aggregate(value).is_none()
                && catalog::aliased_call(output, value).is_none_or(|call| call_leaves(&call, field))
        }
        Step::Call(call) => call_leaves(call, field),
        // The guard of a `match` arm cannot write a field.
        Step::Case(_) | Step::Match { .. } => (step_branches(&step))
            .flat_map(|branch| &branch.steps)
            .all(|step| leaves_value(step, field)),
        Step::Link { .. } => false,
    }
}

/// The branches of a `case` or `match`.
fn step_branches(step: &Step) -> impl Iterator<Item = &Pipeline> {
    let (branches, arms): (&[Pipeline], &[(Pattern, Pipeline)]) = match step {
        Step::Case(branches) => (branches, &[]),
        Step::Match { arms, .. } => (&[], arms),
        _ => (&[], &[]),
    };
    branches.iter().chain(arms.iter().map(|(_, arm)| arm))
}

impl WrittenTexts {
    /// What the last of `steps` that writes `field` can write into it.
    fn before(steps: &[Step], field: &str) -> Option<Self> {
        for step in steps.iter().rev() {
            let written = Self::of(step, field);
            if written.is_some() || !leaves_value(step, field) {
                return written;
            }
        }
        None
    }

    /// What `step` writes into `field`, if only some texts are possible.
    fn of(step: &Step, field: &str) -> Option<Self> {
        let (call, assigned) = match step {
            Step::Assign {
                field,
                value: Value::Call(call),
            } => (call, Some(field.clone())),
            Step::Call(call) => (call, None),
            _ => return None,
        };
        let resolved = catalog::resolve(call)?;
        let argument = |name| resolved.arguments.get(name).and_then(|value| value.text());
        let name = resolved.function.name;
        if assigned.or_else(|| resolved.function.default_output(&resolved.arguments))? != field {
            return None;
        }
        let (lowest, highest) = match (name, argument("format")) {
            ("lower", _) => return Some(Self::Lower),
            ("upper", _) => return Some(Self::Upper),
            ("time:dayOfWeek", _) => (1, 7),
            ("time:hour", _) | ("formatTime", Some("%H")) => (0, 23),
            ("time:minute" | "time:second", _) | ("formatTime", Some("%M" | "%S")) => (0, 59),
            ("time:dayOfMonth", _) | ("formatTime", Some("%d")) => (1, 31),
            ("time:month", _) | ("formatTime", Some("%m")) => (1, 12),
            _ => return None,
        };
        let shown = argument("format").map_or(format!("{name}()"), |format| {
            format!("{name}(\"{format}\")")
        });
        Some(Self::Numbers(shown, lowest, highest, name == "formatTime"))
    }

    /// `text` as the function writes it, or None if it writes nothing like it.
    fn corrected(&self, text: &str) -> Option<String> {
        match self {
            Self::Lower => Some(text.to_lowercase()),
            Self::Upper => Some(text.to_uppercase()),
            Self::Numbers(_, lowest, highest, two_digits) => {
                let number = text
                    .parse::<u32>()
                    .ok()
                    .filter(|number| (lowest..=highest).contains(&number))?;
                Some(if *two_digits {
                    format!("{number:02}")
                } else {
                    number.to_string()
                })
            }
        }
    }

    fn advice(&self, mut texts: Vec<&str>) -> Option<(&'static str, String)> {
        texts.retain(|text| !text.is_empty() && !text.contains('*'));
        if let Self::Numbers(call, ..) = self
            && call == "time:dayOfWeek()"
            && let days = texts
                .iter()
                .filter_map(|text| {
                    let day = [
                        "Monday",
                        "Tuesday",
                        "Wednesday",
                        "Thursday",
                        "Friday",
                        "Saturday",
                        "Sunday",
                    ]
                    .iter()
                    .position(|name| text.eq_ignore_ascii_case(name))?;
                    Some((day + 1).to_string())
                })
                .collect::<Vec<_>>()
            && !days.is_empty()
        {
            return Some((
                "CQL_WEEKDAY_NAME",
                format!(
                    "time:dayOfWeek() returns numbers from 1 (Monday) to 7 (Sunday). Use {} here, or use time:dayOfWeekName() to compare names.",
                    days.join(", ")
                ),
            ));
        }
        let corrected = texts
            .iter()
            .map(|text| self.corrected(text))
            .collect::<Vec<_>>();
        if corrected
            .iter()
            .zip(&texts)
            .all(|(corrected, text)| corrected.as_deref() == Some(text))
        {
            return None;
        }
        let write = corrected
            .iter()
            .flatten()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let never = texts
            .iter()
            .zip(&corrected)
            .filter(|(_, corrected)| corrected.is_none())
            .map(|(text, _)| *text)
            .collect::<Vec<_>>()
            .join(", ");
        Some((
            "CQL_TEXT_NEVER_WRITTEN",
            match self {
                Self::Lower => format!(
                    "lower() leaves no capital letters, and a filter compares letter case. Write {write} here."
                ),
                Self::Upper => format!(
                    "upper() leaves no small letters, and a filter compares letter case. Write {write} here."
                ),
                Self::Numbers(call, lowest, highest, _) if !never.is_empty() => {
                    let range = if call == "time:dayOfWeek()" {
                        "1 (Monday) to 7 (Sunday)".into()
                    } else {
                        format!("{lowest} to {highest}")
                    };
                    format!(
                        "{call} writes numbers from {range}, so this filter never matches {never}."
                    )
                }
                Self::Numbers(call, _, _, true) => {
                    format!(
                        "{call} writes two digits, such as 09, and a filter compares text. Write {write} here."
                    )
                }
                Self::Numbers(call, ..) => {
                    format!(
                        "{call} writes numbers without a leading zero, and a filter compares text. Write {write} here."
                    )
                }
            },
        ))
    }
}

/// The fields that a step compares with whole texts, and these texts.
fn compared_texts<'a>(
    step: &'a Step,
    found: &mut BTreeMap<&'a str, Vec<&'a str>>,
    reported_pattern: &impl Fn(&str, &str, bool) -> bool,
) {
    fn listed<'a>(
        call: &'a Call,
        found: &mut BTreeMap<&'a str, Vec<&'a str>>,
        reported_pattern: &impl Fn(&str, &str, bool) -> bool,
    ) {
        let Some(args) = catalog::resolve(call)
            .filter(|resolved| resolved.function.name == "in")
            .map(|resolved| resolved.arguments)
        else {
            return;
        };
        if let Some(field) = args.get("field").and_then(|value| value.text())
            && let Some(values) = args.get("values").filter(|values| !has_parameter(values))
            && args
                .get("ignoreCase")
                .is_none_or(|value| value.boolean() == Some(false))
        {
            for value in values.items() {
                if let Some(text) = value.text()
                    && !(matches!(value, Value::String(_)) && reported_pattern(field, text, true))
                {
                    found.entry(field).or_default().push(text);
                }
            }
        }
    }
    fn filtered<'a>(
        filter: &'a Filter,
        found: &mut BTreeMap<&'a str, Vec<&'a str>>,
        reported_pattern: &impl Fn(&str, &str, bool) -> bool,
    ) {
        match filter {
            Filter::Compare {
                field,
                op,
                value: Pattern::Text(text),
                parameterized: false,
            } if matches!(op.as_str(), "=" | "!=") && !reported_pattern(field, text, false) => {
                found.entry(field).or_default().push(text);
            }
            Filter::And(filters) | Filter::Or(filters) => {
                for filter in filters {
                    filtered(filter, found, reported_pattern);
                }
            }
            Filter::Not(filter) => filtered(filter, found, reported_pattern),
            Filter::Call(call) => listed(call, found, reported_pattern),
            _ => {}
        }
    }
    match step {
        Step::Filter(filter) => filtered(filter, found, reported_pattern),
        Step::Call(call) => listed(call, found, reported_pattern),
        Step::Match { field, arms } => {
            for (pattern, _) in arms {
                if let Pattern::Text(text) = pattern {
                    found.entry(field).or_default().push(text);
                }
            }
        }
        Step::Case(branches) => branches
            .iter()
            .filter_map(|branch| branch.steps.first())
            .for_each(|step| compared_texts(step, found, reported_pattern)),
        _ => {}
    }
}

fn inline_writes(value: &Value, output: &str, initial: bool) -> bool {
    match value {
        Value::Query { pipeline, .. } => pipeline_writes(pipeline, output, initial),
        Value::Call(call) => call_writes(call, output, initial),
        _ => false,
    }
}
/// The steps of an inline function. A single call is one step.
fn inline_steps(function: &Value) -> Option<Cow<'_, [Step]>> {
    match function {
        Value::Query { pipeline, .. } => Some(Cow::Borrowed(&pipeline.steps)),
        Value::Call(call) => Some(Cow::Owned(vec![Step::Call(call.clone())])),
        _ => None,
    }
}

/// Whether this step can drop an element that reaches it.
fn filters_element(step: &Step, element: Option<&str>) -> bool {
    match step {
        Step::Filter(Filter::Text(Pattern::Any) | Filter::Bool(true)) => false,
        Step::Filter(Filter::Compare {
            field, op, value, ..
        }) if op == "="
            && (matches!(value, Pattern::Any)
                || matches!(value, Pattern::Text(text) if text == "*")) =>
        {
            element != Some(field.as_str())
        }
        Step::Filter(_) => true,
        Step::Call(call) => catalog::resolve(call)
            .is_some_and(|call| call.function.resolved_effect(&call.arguments) == Effect::Filter),
        _ => false,
    }
}

/// The fields that this step reads, also inside its branches.
fn step_reads(step: &Step, reads: &mut BTreeSet<String>) {
    match step.semantic().as_ref() {
        Step::Filter(filter) => assess::filter_fields(filter, reads),
        Step::Call(call) => assess::call_filter_fields(call, reads),
        Step::Assign { value, .. } => assess::expression_fields(value, reads),
        Step::Case(branches) => (branches.iter().flat_map(|branch| &branch.steps))
            .for_each(|step| step_reads(step, reads)),
        Step::Match { field, arms } => {
            reads.insert(field.clone());
            (arms.iter().flat_map(|(_, arm)| &arm.steps)).for_each(|step| step_reads(step, reads));
        }
        Step::Link { .. } => {}
    }
}

/// Whether the function of `array:eval` removes elements by a test, and whether it extracts from
/// them something that not every element has. A test of other fields of the event treats all the
/// elements alike, so the array stays whole.
fn element_filters(steps: &[Step], element: Option<&str>, own: bool) -> (bool, bool) {
    let mut found = (false, false);
    // The steps that read the element, or what an earlier one of them made of it.
    let mut readers: Vec<&[Step]> = vec![];
    for (at, step) in steps.iter().enumerate() {
        let mut reads = BTreeSet::new();
        step_reads(step, &mut reads);
        if !reads.iter().any(|name| {
            element == Some(name.as_str())
                || (readers.iter()).any(|earlier| steps_may_hold(earlier, name, false))
        }) {
            continue;
        }
        readers.push(&steps[at..=at]);
        let sets = match step {
            Step::Filter(filter) => filter_sets_fields(filter),
            Step::Call(call) => call_sets_fields(call),
            _ => continue,
        };
        let drops = filters_element(step, element);
        found.0 |= drops && !sets;
        found.1 |= sets && (drops || !own && is_call(step, &["regex"]));
    }
    found
}

/// Whether a `case` or `match` in this function has no branch for some elements.
fn misses_elements(steps: &[Step], element: Option<&str>) -> bool {
    let keeps = |branch: &Pipeline| {
        !(branch.steps.iter()).any(|step| filters_element(step, element))
            && !misses_elements(&branch.steps, element)
    };
    steps.iter().any(|step| match step {
        Step::Case(branches) => !branches.iter().any(keeps),
        Step::Match { arms, .. } => {
            !arms.iter().any(catch_all_arm) || !arms.iter().all(|(_, arm)| keeps(arm))
        }
        _ => false,
    })
}

/// Whether `output` can have a value after these steps, given that it `held` one before.
fn steps_may_hold(steps: &[Step], output: &str, held: bool) -> bool {
    fn call(call: &Call, output: &str, held: bool) -> bool {
        call_writes(call, output, held)
            || catalog::output_writes(call).is_none_or(|writes| {
                writes.fields.contains(output)
                    || (writes.dynamic_prefix).is_some_and(|prefix| output.starts_with(&prefix))
            })
    }
    fn filter(value: &Filter, output: &str) -> bool {
        match value {
            Filter::Call(value) => call(value, output, false),
            Filter::And(filters) => filters.iter().any(|value| filter(value, output)),
            _ => (positive_regexes(value).iter())
                .any(|pattern| regex_captures(pattern).contains(output)),
        }
    }
    steps
        .iter()
        .fold(held, |held, step| match step.semantic().as_ref() {
            Step::Assign { field, value } => match catalog::aliased_call(field, value) {
                Some(value) => call(&value, output, held),
                None => held || field == output,
            },
            Step::Call(value) => call(value, output, held),
            Step::Filter(value) => held || filter(value, output),
            Step::Case(branches) => {
                (branches.iter()).any(|branch| steps_may_hold(&branch.steps, output, held))
            }
            Step::Match { arms, .. } => arms.iter().any(|(pattern, arm)| {
                let captured = match pattern {
                    Pattern::Predicate { call: value, .. } => call(value, output, false),
                    Pattern::Regex { pattern, .. } => regex_captures(pattern).contains(output),
                    _ => false,
                };
                steps_may_hold(&arm.steps, output, held || captured)
            }),
            Step::Link { .. } => held,
        })
}

pub(crate) fn object_eval_without_mapping(args: &BTreeMap<String, &Value>) -> bool {
    args.get("asArray")
        .and_then(|v| v.text())
        .and_then(|s| s.strip_suffix("[]"))
        .zip(
            args.get("function")
                .and_then(|function| inline_steps(function)),
        )
        .is_some_and(|(output, steps)| !steps_may_hold(&steps, output, false))
}

fn pipeline_writes(pipeline: &Pipeline, output: &str, written: bool) -> bool {
    steps_write(&pipeline.steps, output, written)
}

fn steps_write(steps: &[Step], output: &str, mut written: bool) -> bool {
    for original_step in steps {
        let semantic_step = original_step.semantic();
        let step = semantic_step.as_ref();
        match step {
            Step::Assign { field, value } => {
                if let Some(call) = catalog::aliased_call(field, value) {
                    written = call_writes(&call, output, written);
                } else if catalog::assigned_aggregate(value).is_some() {
                    written = field == output;
                } else if field == output {
                    written = true;
                }
            }
            Step::Call(call) => written = call_writes(call, output, written),
            Step::Case(branches) => {
                written = branches.iter().all(|p| pipeline_writes(p, output, written))
            }
            Step::Match { arms, .. } => {
                written = arms
                    .iter()
                    .all(|(_, p)| pipeline_writes(p, output, written))
            }
            Step::Filter(filter)
                if positive_regexes(filter)
                    .iter()
                    .any(|p| regex_guaranteed_captures(p).contains(output)) =>
            {
                written = true
            }
            _ => {}
        }
    }
    written
}

fn call_writes(call: &Call, output: &str, initial: bool) -> bool {
    let Some(resolved) = catalog::resolve(call) else {
        return initial;
    };
    let args = &resolved.arguments;
    if resolved.function.effect == Effect::Aggregate {
        return catalog::aggregate_outputs(call)
            .is_some_and(|(fields, retains)| fields.contains(output) || retains && initial);
    }
    match resolved.function.name {
        "select" if output == catalog::SELECT_IMPLICIT_TIMESTAMP => initial,
        "splitString" if !args.contains_key("index") => initial,
        "eval" => initial || args.contains_key(output),
        "drop" => initial && catalog::Drops::new(args).takes(output) == Some(false),
        "select" | "table" => {
            initial
                && args
                    .get("fields")
                    .is_some_and(|v| catalog::fields(v).contains(output))
        }
        "createEvents" | "readFile" | "readPersistedAggregation" | "correlate" => false,
        "rename" => {
            let pairs = catalog::rename_bindings(args);
            pairs.iter().any(|(_, new)| *new == output)
                || initial && !pairs.iter().any(|(old, _)| *old == output)
        }
        "default" => {
            initial
                || args
                    .get("field")
                    .is_some_and(|v| catalog::fields(v).contains(output))
        }
        "regex" => {
            initial
                || args.get("strict").and_then(|v| v.boolean()) != Some(false)
                    && args
                        .get("regex")
                        .and_then(|v| v.text())
                        .is_some_and(|p| regex_guaranteed_captures(p).contains(output))
        }
        _ => initial || resolved.function.default_output(args).as_deref() == Some(output),
    }
}

pub(crate) fn positive_regexes(filter: &Filter) -> Vec<&str> {
    match filter {
        Filter::Compare {
            op,
            value: Pattern::Regex { pattern, .. },
            ..
        } if op == "=" => vec![pattern],
        Filter::Text(Pattern::Regex { pattern, .. }) => vec![pattern],
        Filter::And(filters) => filters.iter().flat_map(positive_regexes).collect(),
        _ => vec![],
    }
}

fn repeating_regex_filter(filter: &Filter) -> bool {
    match filter {
        Filter::Compare {
            op,
            value: Pattern::Regex { flags, .. },
            ..
        } => op == "=" && flags.contains('g'),
        Filter::Call(call) if call.name.eq_ignore_ascii_case("regex") => {
            catalog::resolve(call).is_some_and(|resolved| regex_may_repeat(&resolved.arguments))
        }
        Filter::And(parts) => parts.iter().any(repeating_regex_filter),
        _ => false,
    }
}

fn regex_may_repeat(args: &BTreeMap<String, &Value>) -> bool {
    args.get("repeat")
        .is_some_and(|value| value.boolean() != Some(false))
}

pub fn regex_captures(pattern: &str) -> BTreeSet<String> {
    regex_analysis(pattern)
        .map(|info| info.captures)
        .unwrap_or_default()
}

fn regex_outputs(pattern: &str) -> BTreeSet<String> {
    regex_analysis(pattern)
        .map(|info| info.capture_outputs().cloned().collect())
        .unwrap_or_default()
}

fn regex_guaranteed_captures(pattern: &str) -> BTreeSet<String> {
    regex_analysis(pattern)
        .map(|info| info.guaranteed)
        .unwrap_or_default()
}

pub(crate) fn field_shaped(word: &str) -> bool {
    word.contains(['.', '_'])
        || word
            .as_bytes()
            .windows(2)
            .any(|pair| pair[0].is_ascii_lowercase() && pair[1].is_ascii_uppercase())
}

pub(crate) fn field_compare_literal(
    query: &str,
    bare: &super::parser::BareComparison,
) -> Diagnostic {
    let super::parser::BareComparison {
        field: name,
        op,
        word,
        span: range,
    } = bare;
    let test_op = if op == "=" { "==" } else { "!=" };
    let operand = |name: &str| {
        if field(name) == name {
            name.to_string()
        } else {
            format!("getField({})", quote(name))
        }
    };
    let (left, right, written) = (operand(name), operand(word), field(name));
    let mut d = Diagnostic::warning(
        "CQL_FIELD_COMPARE_LITERAL",
        format!(
            "`{written} {op} {word}` compares field `{name}` with the literal text \"{word}\". To compare two fields use `test({left} {test_op} {right})`; to match the literal text, quote it: `{written} {op} \"{word}\"`."
        ),
    );
    d.span = Some(Box::new(span(query, range.start, range.end)));
    d
}

#[derive(Clone, Copy)]
struct Site {
    query: usize,
    written: bool,
    absent: bool,
}

#[derive(Clone, Default)]
struct LiveFields {
    written: BTreeSet<String>,
    removed: BTreeSet<String>,
    removed_prefixes: BTreeSet<String>,
    projected: Option<BTreeSet<String>>,
    opaque: bool,
}

impl LiveFields {
    fn write(&mut self, field: String) {
        self.removed.remove(&field);
        self.removed_prefixes
            .retain(|prefix| !crate::app::path_contains(prefix, &field));
        if let Some(kept) = &mut self.projected {
            kept.insert(field.clone());
        }
        self.written.insert(field);
    }

    fn extend_writes(&mut self, fields: impl IntoIterator<Item = String>) {
        for field in fields {
            self.write(field);
        }
    }

    fn remove(&mut self, field: &str) {
        self.written.remove(field);
        if let Some(kept) = &mut self.projected {
            kept.remove(field);
        }
        self.removed.insert(field.into());
    }

    fn remove_prefix(&mut self, prefix: &str) {
        self.written
            .retain(|field| !crate::app::path_contains(prefix, field));
        if let Some(kept) = &mut self.projected {
            kept.retain(|field| !crate::app::path_contains(prefix, field));
        }
        self.removed_prefixes.insert(prefix.into());
    }

    fn project(&mut self, keep: BTreeSet<String>) {
        self.written.retain(|field| keep.contains(field));
        self.removed.clear();
        self.removed_prefixes.clear();
        self.projected = Some(keep);
    }

    fn replace(&mut self, outputs: BTreeSet<String>) {
        self.written = outputs.clone();
        self.removed.clear();
        self.removed_prefixes.clear();
        self.projected = Some(outputs);
    }

    fn reset_unknown(&mut self) {
        self.written.clear();
        self.removed.clear();
        self.removed_prefixes.clear();
        self.projected = None;
    }

    fn allow_dynamic(&mut self, prefix: &str) {
        self.projected = None;
        if prefix.is_empty() {
            self.removed.clear();
            self.removed_prefixes.clear();
        } else {
            self.removed.retain(|field| !field.starts_with(prefix));
            self.removed_prefixes
                .retain(|removed| !removed.starts_with(prefix) && !prefix.starts_with(removed));
        }
    }

    fn is_absent(&self, word: &str) -> bool {
        self.removed.contains(word)
            || self
                .removed_prefixes
                .iter()
                .any(|prefix| crate::app::path_contains(prefix, word))
            || self
                .projected
                .as_ref()
                .is_some_and(|kept| !kept.contains(word))
    }

    fn merge(branches: Vec<Self>) -> Self {
        let mut iter = branches.into_iter();
        let Some(mut merged) = iter.next() else {
            return Self::default();
        };
        for branch in iter {
            merged.opaque |= branch.opaque;
            merged.written.extend(branch.written);
            merged.removed.retain(|f| branch.removed.contains(f));
            merged
                .removed_prefixes
                .retain(|p| branch.removed_prefixes.contains(p));
            merged.projected = match (merged.projected, branch.projected) {
                (Some(mut a), Some(b)) => {
                    a.extend(b);
                    Some(a)
                }
                _ => None,
            };
        }
        merged
    }
}

struct LiteralScan<'a> {
    bare: &'a [(&'a Filter, super::parser::BareComparison)],
    sites: Vec<Option<Site>>,
    reads_by_query: Vec<BTreeSet<String>>,
    argument_warnings: Vec<(&'a Call, String)>,
}

impl<'a> LiteralScan<'a> {
    fn hits(&self) -> impl Iterator<Item = &'a super::parser::BareComparison> + '_ {
        self.bare
            .iter()
            .zip(&self.sites)
            .filter_map(|((_, bare), site)| {
                let site = (*site)?;
                (bare.word != bare.field
                    && !site.absent
                    && (site.written
                        || field_shaped(&bare.word)
                            && self.reads_by_query[site.query].contains(&bare.word)))
                .then_some(bare)
            })
    }

    fn query(&mut self, pipeline: &'a Pipeline) {
        let query = self.segment();
        self.pipeline(pipeline, query, &mut LiveFields::default());
    }

    fn segment(&mut self) -> usize {
        self.reads_by_query.push(BTreeSet::new());
        self.reads_by_query.len() - 1
    }

    fn pipeline(&mut self, pipeline: &'a Pipeline, mut query: usize, live: &mut LiveFields) {
        let mut events: Vec<&str> = vec![];
        for step in &pipeline.steps {
            match step {
                Step::Filter(filter) => {
                    self.filter(filter, query, live);
                    for pattern in positive_regexes(filter) {
                        live.extend_writes(regex_outputs(pattern));
                    }
                }
                Step::Assign { field, value } => {
                    self.expression(value, query, live);
                    if let Some(call) = catalog::aliased_call(field, value) {
                        if catalog::assigned_aggregate(value).is_some() {
                            events.clear();
                            match catalog::aggregate_outputs(&call) {
                                Some((fields, true)) => live.extend_writes(fields),
                                Some((fields, false)) => live.replace(fields),
                                None => live.reset_unknown(),
                            }
                        } else if call.name.eq_ignore_ascii_case("rename") {
                            events.clear();
                            if let Some(resolved) = catalog::resolve(&call) {
                                for (old, new) in catalog::rename_bindings(&resolved.arguments) {
                                    if old != new {
                                        live.remove(old);
                                        live.write(new.to_owned());
                                    }
                                }
                            }
                        } else if let Some(writes) = catalog::output_writes(&call) {
                            if writes.dynamic_prefix.is_some()
                                || !writes.preserves_existing
                                || writes.fields.contains("@rawstring")
                            {
                                events.clear();
                            }
                            if let Some(prefix) = &writes.dynamic_prefix {
                                live.allow_dynamic(prefix);
                            }
                            live.extend_writes(writes.fields);
                        }
                    } else {
                        if field == "@rawstring" {
                            events.clear();
                        }
                        live.write(field.clone());
                    }
                }
                Step::Call(call) => {
                    self.call(call, query, live);
                    if let Some(resolved) = catalog::resolve(call) {
                        let spec = resolved.function;
                        let args = &resolved.arguments;
                        let effect = spec.resolved_effect(args);
                        match spec.name {
                            "createEvents" => {
                                live.reset_unknown();
                                events = match args.get("rawstring") {
                                    Some(Value::Array(rows)) => {
                                        rows.iter().filter_map(Value::text).collect()
                                    }
                                    Some(row) => row.text().into_iter().collect(),
                                    None => vec![],
                                };
                                step_output_writes(call, live);
                            }
                            "parseJson" if args.is_empty() => {
                                for row in events.drain(..) {
                                    if let Ok(serde_json::Value::Object(entries)) =
                                        serde_json::from_str(row)
                                    {
                                        for (name, value) in entries {
                                            json_literal_writes(name, value, live);
                                        }
                                    }
                                }
                                step_output_writes(call, live);
                            }
                            "kvParse"
                                if !args.contains_key("as")
                                    && !args.contains_key("separator")
                                    && args
                                        .get("field")
                                        .is_none_or(|f| f.text() == Some("@rawstring")) =>
                            {
                                let exclude_empty = args.get("excludeEmpty").is_some_and(|v| {
                                    matches!(v, Value::Bool(true)) || v.text() == Some("true")
                                });
                                live.extend_writes(
                                    events.iter().flat_map(|row| kv_keys(row, exclude_empty)),
                                );
                                step_output_writes(call, live);
                            }
                            "rename" => {
                                events.clear();
                                for (old, new) in catalog::rename_bindings(args) {
                                    if old != new {
                                        live.remove(old);
                                        live.write(new.to_string());
                                    }
                                }
                            }
                            "drop" => {
                                events.clear();
                                let words = self.bare.iter().map(|(_, bare)| &bare.word);
                                let removed = catalog::Drops::new(args)
                                    .removed(|| live.written.iter().chain(words));
                                for field in removed {
                                    live.remove(&field);
                                }
                            }
                            "select" | "table" => {
                                events.clear();
                                if let Some(fields) = args.get("fields") {
                                    let mut fields = catalog::fields(fields);
                                    let time = catalog::SELECT_IMPLICIT_TIMESTAMP;
                                    if spec.name == "select"
                                        && !live.removed.contains(time)
                                        && live
                                            .projected
                                            .as_ref()
                                            .is_none_or(|fields| projection_has(fields, time))
                                    {
                                        fields.insert(time.into());
                                    }
                                    live.project(fields);
                                }
                            }
                            "array:drop" => {
                                events.clear();
                                if let Some(array) = args.get("array").and_then(|v| v.text()) {
                                    let fields = live
                                        .written
                                        .iter()
                                        .chain(live.projected.iter().flatten())
                                        .chain(self.bare.iter().map(|(_, bare)| &bare.word));
                                    let removed: BTreeSet<_> = fields
                                        .filter(|field| {
                                            crate::app::array_drop_matches(array, field)
                                        })
                                        .cloned()
                                        .collect();
                                    for field in removed {
                                        live.remove(&field);
                                    }
                                }
                            }
                            "array:rename" => {
                                events.clear();
                                if let Some(array) = args.get("array").and_then(|v| v.text())
                                    && args.get("asArray").and_then(|v| v.text()) != Some(array)
                                {
                                    live.remove_prefix(array.trim_end_matches("[]"));
                                }
                                step_output_writes(call, live);
                            }
                            "lowercase" => {
                                events.clear();
                                if args
                                    .get("field")
                                    .is_some_and(|value| catalog::sole_star(value))
                                {
                                    if catalog::lowercase_writes_names(args) {
                                        live.reset_unknown();
                                    }
                                } else {
                                    step_output_writes(call, live);
                                }
                            }
                            _ if matches!(effect, Effect::Source | Effect::Correlation) => {
                                events.clear();
                                live.reset_unknown();
                                step_output_writes(call, live);
                            }
                            _ if effect == Effect::Aggregate => {
                                events.clear();
                                if spec.name == "appendAggregation" {
                                    if let Some((outputs, _)) = catalog::aggregate_outputs(call) {
                                        live.extend_writes(outputs);
                                    }
                                } else if let Some((outputs, retains)) =
                                    catalog::aggregate_outputs(call)
                                {
                                    if retains {
                                        live.extend_writes(outputs);
                                    } else {
                                        live.replace(outputs);
                                    }
                                } else {
                                    live.reset_unknown();
                                }
                                step_output_writes(call, live);
                            }
                            _ => {
                                if effect != Effect::Filter
                                    || catalog::output_writes(call).is_some_and(|writes| {
                                        writes.dynamic_prefix.is_some()
                                            || !writes.preserves_existing
                                            || writes.fields.iter().any(|f| f == "@rawstring")
                                    })
                                {
                                    events.clear();
                                }
                                if matches!(spec.name, "match" | "join")
                                    && args.get("include").is_none_or(|v| catalog::all_columns(v))
                                {
                                    live.allow_dynamic("");
                                }
                                step_output_writes(call, live);
                            }
                        }
                    } else {
                        events.clear();
                        live.reset_unknown();
                        live.opaque = true;
                        query = self.segment();
                    }
                }
                Step::Case(branches) => {
                    events.clear();
                    if !branches.is_empty() {
                        let before = live.clone();
                        let mut outcomes = Vec::with_capacity(branches.len());
                        for branch in branches {
                            let mut local = before.clone();
                            self.pipeline(branch, query, &mut local);
                            outcomes.push(local);
                        }
                        *live = LiveFields::merge(outcomes);
                        if live.opaque {
                            query = self.segment();
                        }
                    }
                }
                Step::Match { field, arms } => {
                    events.clear();
                    if arms.iter().any(|(pattern, _)| {
                        !matches!(pattern, Pattern::Any | Pattern::Predicate { .. })
                    }) {
                        self.reads_by_query[query].insert(field.clone());
                    }
                    if !arms.is_empty() {
                        let before = live.clone();
                        let mut outcomes = Vec::with_capacity(arms.len());
                        for (pattern, arm) in arms {
                            let mut local = before.clone();
                            if let Pattern::Predicate { call, .. } = pattern {
                                self.call(call, query, &local);
                            }
                            self.pipeline(arm, query, &mut local);
                            outcomes.push(local);
                        }
                        *live = LiveFields::merge(outcomes);
                        if live.opaque {
                            query = self.segment();
                        }
                    }
                }
                Step::Link { field, .. } => {
                    self.reads_by_query[query].insert(field.clone());
                }
            }
        }
    }

    fn filter(&mut self, filter: &'a Filter, query: usize, live: &mut LiveFields) {
        match filter {
            Filter::Compare { field, .. } => {
                self.reads_by_query[query].insert(field.clone());
                if let Some(index) = self
                    .bare
                    .iter()
                    .position(|(node, _)| std::ptr::eq(*node, filter))
                {
                    let word = &self.bare[index].1.word;
                    self.sites[index] = Some(Site {
                        query,
                        written: live.written.contains(word),
                        absent: live.is_absent(word),
                    });
                }
            }
            Filter::And(filters) | Filter::Or(filters) => {
                for filter in filters {
                    self.filter(filter, query, live);
                }
            }
            Filter::Not(filter) => {
                let mut local = live.clone();
                self.filter(filter, query, &mut local);
            }
            Filter::Call(call) => {
                self.call(call, query, live);
                if catalog::resolve(call).is_some_and(|r| {
                    matches!(r.function.name, "match" | "join")
                        && r.arguments
                            .get("include")
                            .is_none_or(|v| catalog::all_columns(v))
                }) {
                    live.allow_dynamic("");
                }
                step_output_writes(call, live);
            }
            Filter::Text(_) | Filter::Bool(_) => {}
        }
    }

    fn call(&mut self, call: &'a Call, query: usize, live: &LiveFields) {
        let Some(resolved) = catalog::resolve(call) else {
            return;
        };
        let spec = resolved.function;
        if let Some(message) =
            quoted_patterns::field_as_text(spec.name, &resolved.arguments, |word| {
                live.written.contains(word) && !live.is_absent(word)
            })
        {
            self.argument_warnings.push((call, message));
        }
        if spec.name == "getField"
            && let Some(Value::String(field)) = resolved.arguments.get("source")
        {
            self.reads_by_query[query].insert(field.clone());
        }
        for value in &resolved.queries {
            self.independent(value);
        }
        for (name, value) in &resolved.ordered {
            match spec.argument_role(name) {
                catalog::ArgumentRole::InputField => {
                    if spec.name == "lowercase" && catalog::sole_star(value) {
                        continue;
                    }
                    self.reads_by_query[query].extend(catalog::fields(value).into_iter().filter(
                        |field| !spec.field_pattern_argument(name) || !field.contains(['*', '?']),
                    ));
                }
                catalog::ArgumentRole::Renames => self.reads_by_query[query].extend(
                    catalog::rename_bindings(&resolved.arguments)
                        .into_iter()
                        .map(|(old, _)| old.to_string()),
                ),
                catalog::ArgumentRole::Expression => {
                    self.expression(value, query, live);
                    continue;
                }
                _ => {}
            }
            if spec.argument_scope(name) == catalog::ArgumentScope::Independent {
                self.independent(value);
            } else {
                self.value(value, query, live);
            }
        }
    }

    fn independent(&mut self, value: &'a Value) {
        match value {
            Value::Query { pipeline, .. } => self.query(pipeline),
            Value::Array(values) => {
                for value in values {
                    self.independent(value);
                }
            }
            _ => {}
        }
    }

    fn expression(&mut self, value: &'a Value, query: usize, live: &LiveFields) {
        match value {
            Value::Word(field) => {
                self.reads_by_query[query].insert(field.clone());
            }
            Value::Binary { left, right, .. } => {
                self.expression(left, query, live);
                self.expression(right, query, live);
            }
            Value::Unary { value, .. } => self.expression(value, query, live),
            Value::Array(values) => {
                for value in values {
                    self.expression(value, query, live);
                }
            }
            value => self.value(value, query, live),
        }
    }

    fn value(&mut self, value: &'a Value, query: usize, live: &LiveFields) {
        match value {
            Value::Call(call) => self.call(call, query, live),
            Value::Query { pipeline, .. } => self.pipeline(pipeline, query, &mut live.clone()),
            Value::Array(values) => {
                for value in values {
                    self.value(value, query, live);
                }
            }
            _ => {}
        }
    }
}

fn step_output_writes(call: &Call, live: &mut LiveFields) {
    if let Some(writes) = catalog::output_writes(call) {
        if let Some(prefix) = &writes.dynamic_prefix {
            live.allow_dynamic(prefix);
        }
        live.extend_writes(writes.fields);
    }
}

fn json_literal_writes(name: String, value: serde_json::Value, live: &mut LiveFields) {
    match value {
        serde_json::Value::Object(entries) => {
            for (key, value) in entries {
                json_literal_writes(format!("{name}.{key}"), value, live);
            }
        }
        serde_json::Value::Array(items) => {
            for (index, value) in items.into_iter().enumerate() {
                json_literal_writes(format!("{name}[{index}]"), value, live);
            }
        }
        serde_json::Value::Null => {}
        _ => live.write(name),
    }
}

fn kv_keys(row: &str, exclude_empty: bool) -> Vec<String> {
    let mut keys = Vec::new();
    let mut rest = row;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
        if rest.is_empty() {
            return keys;
        }
        let key;
        (key, rest) = kv_token(rest);
        if let Some(value) = rest.strip_prefix('=') {
            let parsed;
            (parsed, rest) = kv_token(value);
            if (!exclude_empty || !parsed.is_empty())
                && key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_.".contains(c))
            {
                keys.push(key.into());
            }
        }
    }
}

fn kv_token(text: &str) -> (&str, &str) {
    match text.chars().next() {
        Some(quote @ ('"' | '\'')) => {
            let body = &text[1..];
            let mut escaped = false;
            for (index, ch) in body.char_indices() {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == quote {
                    return (&body[..index], &body[index + 1..]);
                }
            }
            (body, "")
        }
        _ => text.split_at(
            text.find(|c: char| c.is_whitespace() || ",=".contains(c))
                .unwrap_or(text.len()),
        ),
    }
}

fn long_literal(value: &Value) -> Option<i64> {
    match value {
        Value::Number(_) | Value::Unary { .. } => value.signed_integer(),
        _ => None,
    }
}

fn time_anchor(value: &Value) -> Option<(&str, i128)> {
    let text = value.text()?.trim();
    let end = text
        .find(|c: char| c.is_whitespace() || c == '+' || c == '-')
        .unwrap_or(text.len());
    let name = &text[..end];
    if !super::plan::query_label(name) {
        return None;
    }
    let offset = text[end..].trim();
    Some((
        name,
        if offset.is_empty() {
            0
        } else {
            super::plan::correlation_offset(offset)?
        },
    ))
}

pub(super) fn list_sequence(name: &str) -> bool {
    matches!(
        name,
        "neighbor" | "accumulate" | "slidingWindow" | "slidingTimeWindow" | "partition"
    )
}

fn sequence_list_conflict(items: &[Value]) -> bool {
    if items.len() < 2 {
        return false;
    }
    let (mut sequence, mut multirow) = (false, false);
    for item in items {
        let (next_sequence, next_multirow) = aggregate_list_member(item);
        if sequence && next_multirow || multirow && next_sequence {
            return true;
        }
        sequence |= next_sequence;
        multirow |= next_multirow;
    }
    false
}

// A composite member can contain a multirow stage even if a later reducer keeps one row.
fn aggregate_list_member(value: &Value) -> (bool, bool) {
    match value {
        Value::Call(call) => aggregate_list_call(call),
        Value::Array(items) => either(items.iter().map(aggregate_list_member)),
        Value::Query { pipeline, .. } => either(pipeline.steps.iter().map(aggregate_list_step)),
        _ => (false, false),
    }
}

fn aggregate_list_step(step: &Step) -> (bool, bool) {
    let branch = |pipeline: &Pipeline| either(pipeline.steps.iter().map(aggregate_list_step));
    match step {
        Step::Call(call) => aggregate_list_call(call),
        Step::Assign { value, .. } => aggregate_list_member(value),
        Step::Case(branches) => either(branches.iter().map(branch)),
        Step::Match { arms, .. } => either(arms.iter().map(|(_, pipeline)| branch(pipeline))),
        _ => (false, false),
    }
}

fn either(members: impl Iterator<Item = (bool, bool)>) -> (bool, bool) {
    members.fold((false, false), |(a, b), (c, d)| (a || c, b || d))
}

fn aggregate_list_call(call: &Call) -> (bool, bool) {
    let Some(spec) = catalog::function(&call.name) else {
        return (false, false);
    };
    if list_sequence(spec.name) {
        return (true, true);
    }
    match spec.name {
        "bucket" | "timeChart" | "session" | "series" | "transpose" | "fieldset" | "fieldstats"
        | "worldMap" | "sankey" | "window" | "appendAggregation" | "split" => (false, true),
        "head" | "tail" | "sort" | "table" | "top" | "rdns" => (
            false,
            row_cap(call, Some(2)).is_some_and(|limit| limit > 1)
                || catalog::resolve(call).is_some_and(|call| call.arguments.contains_key("rest")),
        ),
        "match" => (
            false,
            catalog::resolve(call)
                .and_then(|r| r.arguments.get("nrows").copied())
                .is_some_and(|n| {
                    n.text() == Some("max") || n.unsigned_integer().is_some_and(|n| n > 1)
                }),
        ),
        "stats" | "groupBy" | "array:reduceAll" | "collect" => {
            let Some(resolved) = catalog::resolve(call) else {
                return (false, false);
            };
            let (sequence, multirow) = resolved
                .arguments
                .get("function")
                .map_or((false, false), |value| aggregate_list_member(value));
            let rows = match spec.name {
                "groupBy" => resolved.arguments.get("limit").is_none_or(|limit| {
                    limit.text() == Some("max") || limit.unsigned_integer().is_some_and(|n| n > 1)
                }),
                "collect" => {
                    resolved.arguments.get("multival").and_then(|v| v.boolean()) == Some(false)
                }
                _ => false,
            };
            (sequence, multirow || rows)
        }
        _ => (false, false),
    }
}

/// Whether a member of a function list reads the order of its events.
pub(super) fn contains_sequence(value: &Value) -> bool {
    aggregate_list_member(value).0 || contains_holt_winters(value)
}

fn contains_holt_winters(value: &Value) -> bool {
    match value {
        Value::Call(call) => {
            catalog::function(&call.name)
                .is_some_and(|function| function.name == "statistics:holtWinters")
                || call
                    .args
                    .iter()
                    .any(|arg| contains_holt_winters(&arg.value))
        }
        Value::Array(values) => values.iter().any(contains_holt_winters),
        Value::Query { pipeline, .. } => {
            pipeline
                .steps
                .iter()
                .any(|step| match step.semantic().as_ref() {
                    Step::Call(call) => contains_holt_winters(&Value::Call(call.clone())),
                    Step::Assign { value, .. } => contains_holt_winters(value),
                    Step::Case(branches) => branches.iter().any(|pipeline| {
                        contains_holt_winters(&Value::Query {
                            label: None,
                            pipeline: pipeline.clone(),
                            attributes: vec![],
                        })
                    }),
                    Step::Match { arms, .. } => arms.iter().any(|(_, pipeline)| {
                        contains_holt_winters(&Value::Query {
                            label: None,
                            pipeline: pipeline.clone(),
                            attributes: vec![],
                        })
                    }),
                    _ => false,
                })
        }
        _ => false,
    }
}

pub(super) fn pipeline_aggregates(pipeline: &Pipeline, mut aggregated: bool) -> bool {
    for original_step in &pipeline.steps {
        let semantic_step = original_step.semantic();
        let step = semantic_step.as_ref();
        match step {
            Step::Call(call) => {
                aggregated |=
                    catalog::function(&call.name).is_some_and(|f| f.effect == Effect::Aggregate)
            }
            Step::Assign { value, .. } => {
                aggregated |= catalog::assigned_aggregate(value).is_some()
            }
            Step::Case(branches) => {
                aggregated = branches.iter().all(|p| pipeline_aggregates(p, aggregated))
            }
            Step::Match { arms, .. } => {
                aggregated = arms.iter().all(|(_, p)| pipeline_aggregates(p, aggregated))
            }
            _ => {}
        }
    }
    aggregated
}

/// Whether a step after the links of an aggregation query can be its aggregate.
fn may_aggregate(step: &Step) -> bool {
    match step {
        Step::Call(call) => {
            catalog::function(&call.name).is_none_or(|f| f.effect == Effect::Aggregate)
        }
        Step::Assign { value, .. } => catalog::assigned_aggregate(value).is_some(),
        _ => false,
    }
}

pub(crate) fn single_aggregate(value: &Value) -> bool {
    match value {
        Value::Call(call) => bounded_single(
            &Pipeline {
                advisories: vec![],
                step_ranges: vec![],
                steps: vec![Step::Call(call.clone())],
            },
            false,
        ),
        Value::Word(name)
            if catalog::function(name)
                .is_some_and(|f| f.effect == Effect::Aggregate && f.required.is_empty()) =>
        {
            bounded_single(
                &Pipeline {
                    advisories: vec![],
                    step_ranges: vec![],
                    steps: vec![Step::Call(Call::new(name, vec![]))],
                },
                false,
            )
        }
        Value::Query { pipeline, .. } => bounded_single(pipeline, false),
        Value::Array(xs) => !xs.is_empty() && xs.iter().all(single_aggregate),
        _ => false,
    }
}

pub(super) fn row_cap(call: &Call, default: Option<u64>) -> Option<u64> {
    match catalog::resolve(call)?.arguments.get("limit") {
        None => default,
        Some(v) if v.text() == Some("max") => Some(u64::MAX),
        Some(v) => v.unsigned_integer(),
    }
}

const DEFAULT_ROW_LIMIT: u64 = 200;
pub(super) const DEFAULT_TOP_LIMIT: u32 = 10;

pub(super) fn is_call(step: &Step, names: &[&str]) -> bool {
    let call = match step {
        Step::Call(call) => Some(call.clone()),
        Step::Assign { field, value } => catalog::aliased_call(field, value),
        _ => None,
    };
    call.is_some_and(|call| {
        names
            .iter()
            .any(|name| call.name.eq_ignore_ascii_case(name))
    })
}

#[derive(Clone, Copy)]
struct RowEffect {
    non_expanding: bool,
    bound: Option<u64>,
    known: bool,
}

impl RowEffect {
    const SINGLE: Self = Self {
        non_expanding: true,
        bound: Some(1),
        known: true,
    };
    const UNBOUNDED: Self = Self {
        non_expanding: false,
        bound: None,
        known: true,
    };
    const UNKNOWN: Self = Self {
        non_expanding: false,
        bound: None,
        known: false,
    };
}

fn min_bound(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    left.into_iter().chain(right).min()
}

fn capped(state: RowEffect, cap: Option<u64>) -> RowEffect {
    RowEffect {
        bound: min_bound(state.bound, cap),
        known: state.known && cap.is_some(),
        ..state
    }
}

fn independent_rows(rows: Option<u64>) -> RowEffect {
    RowEffect {
        non_expanding: false,
        bound: rows,
        known: rows.is_some(),
    }
}

fn reduced_known(state: RowEffect, reducer: RowEffect) -> bool {
    state.known
        && reducer.known
        && (reducer.non_expanding || state.bound.is_none() || reducer.bound.is_none())
}

pub(super) fn display_only(step: &Step) -> bool {
    match step {
        Step::Call(call) if is_call(step, &["sort", "table"]) => {
            row_cap(call, Some(DEFAULT_ROW_LIMIT)).is_some_and(|rows| rows <= DEFAULT_ROW_LIMIT)
        }
        Step::Case(_) | Step::Match { .. } => retains_rows(step) && adds_no_rows(step),
        _ => retains_rows(step),
    }
}

/// Whether one row in gives at most one row out.
fn adds_no_rows(step: &Step) -> bool {
    let rows = pipeline_row_effect(std::slice::from_ref(step), Some(1)).bound;
    rows.is_some_and(|rows| rows <= 1)
}

fn fan_out(state: RowEffect, factor: Option<&Value>) -> RowEffect {
    let Some(value) = factor else {
        return state;
    };
    match value.unsigned_integer() {
        Some(1) => state,
        Some(n) => RowEffect {
            non_expanding: false,
            bound: state.bound.map(|rows| rows.saturating_mul(n)),
            known: state.known && state.bound.is_none(),
        },
        None if value.text() == Some("max") => RowEffect::UNBOUNDED,
        None => RowEffect::UNKNOWN,
    }
}

fn pipeline_row_effect(steps: &[Step], input: Option<u64>) -> RowEffect {
    let mut state = RowEffect {
        non_expanding: true,
        bound: input,
        known: true,
    };
    for step in steps {
        let step = step.semantic();
        // The name of its result does not change how many rows an aggregate returns.
        let aggregate = match step.as_ref() {
            Step::Assign { value, .. } => catalog::assigned_aggregate(value),
            _ => None,
        };
        let aggregate = aggregate.map(|call| Step::Call(call.clone()));
        state = match aggregate.as_ref().unwrap_or(step.as_ref()) {
            Step::Filter(filter) if repeating_regex_filter(filter) => RowEffect::UNBOUNDED,
            Step::Filter(_) | Step::Link { .. } | Step::Assign { .. } => state,
            Step::Case(branches) => branch_row_effect(branches.iter(), state),
            Step::Match { arms, .. } => branch_row_effect(arms.iter().map(|(_, p)| p), state),
            Step::Call(call) => catalog::resolve(call).map_or(RowEffect::UNKNOWN, |resolved| {
                let args = &resolved.arguments;
                match resolved.function.name {
                    "head" | "tail" | "sort" | "table" => {
                        capped(state, row_cap(call, Some(DEFAULT_ROW_LIMIT)))
                    }
                    "rdns" => capped(state, row_cap(call, default_row_cap("rdns"))),
                    "top" => {
                        let rest = args.contains_key("rest");
                        let cap = row_cap(call, Some(u64::from(DEFAULT_TOP_LIMIT)));
                        RowEffect {
                            non_expanding: state.non_expanding && !rest,
                            bound: min_bound(state.bound, cap)
                                .map(|n| n.saturating_add(u64::from(rest))),
                            known: state.known && cap.is_some(),
                        }
                    }
                    "groupBy" => {
                        let groups = min_bound(
                            state.bound,
                            args.get("limit").and_then(|v| v.unsigned_integer()),
                        );
                        let reducer = match args.get("function") {
                            None => RowEffect::SINGLE,
                            Some(value) => aggregate_row_effect(value, state.bound),
                        };
                        let product = groups
                            .zip(reducer.bound)
                            .map(|(groups, rows)| groups.saturating_mul(rows));
                        RowEffect {
                            non_expanding: state.non_expanding && reducer.non_expanding,
                            bound: if reducer.non_expanding {
                                min_bound(state.bound, product)
                            } else {
                                product
                            },
                            known: reduced_known(state, reducer),
                        }
                    }
                    "stats" => {
                        let reducer = match args.get("function") {
                            None => RowEffect::SINGLE,
                            Some(value) => aggregate_row_effect(value, state.bound),
                        };
                        RowEffect {
                            non_expanding: state.non_expanding && reducer.non_expanding,
                            bound: reducer.bound,
                            known: reduced_known(state, reducer),
                        }
                    }
                    "array:reduceAll" => {
                        let reducer = match args.get("function") {
                            None => RowEffect::SINGLE,
                            Some(value) => aggregate_row_effect(value, None),
                        };
                        RowEffect {
                            non_expanding: state.non_expanding && reducer.bound == Some(1),
                            bound: reducer.bound,
                            known: reduced_known(state, reducer),
                        }
                    }
                    "collect" => match args.get("multival").map(|v| v.boolean()) {
                        None | Some(Some(true)) => RowEffect {
                            bound: Some(1),
                            known: true,
                            ..state
                        },
                        Some(Some(false)) => match args.get("fields") {
                            Some(Value::Array(fields)) if fields.len() > 1 => RowEffect::UNKNOWN,
                            _ => capped(state, row_cap(call, Some(2000))),
                        },
                        Some(None) => RowEffect::UNKNOWN,
                    },
                    "fieldstats" => independent_rows(row_cap(call, Some(200))),
                    "readFile" => independent_rows(row_cap(call, None)),
                    "selfJoin" => capped(state, row_cap(call, Some(20_000))),
                    "createEvents" => independent_rows(match args.get("rawstring") {
                        Some(Value::Array(rows)) => u64::try_from(rows.len()).ok(),
                        Some(Value::Parameter(_)) | None => None,
                        Some(_) => Some(1),
                    }),
                    "partition" => {
                        let reducer = match args.get("function") {
                            None => RowEffect {
                                non_expanding: true,
                                bound: state.bound,
                                known: true,
                            },
                            Some(value) => aggregate_row_effect(value, state.bound),
                        };
                        RowEffect {
                            non_expanding: state.non_expanding && reducer.non_expanding,
                            bound: if reducer.non_expanding {
                                state.bound
                            } else {
                                state
                                    .bound
                                    .zip(reducer.bound)
                                    .map(|(partitions, rows)| partitions.saturating_mul(rows))
                            },
                            known: reduced_known(state, reducer),
                        }
                    }
                    "accumulate" | "neighbor" | "slidingWindow" | "slidingTimeWindow" => state,
                    // Several rows, though nobody can tell how many.
                    "bucket" | "timeChart" | "session" => RowEffect {
                        bound: Some(u64::MAX),
                        ..RowEffect::UNKNOWN
                    },
                    "split" => RowEffect::UNBOUNDED,
                    "join" => fan_out(state, args.get("max").copied()),
                    "match" => fan_out(state, args.get("nrows").copied()),
                    "regex" if regex_may_repeat(args) => RowEffect::UNBOUNDED,
                    _ => match resolved.function.resolved_effect(args) {
                        Effect::Filter | Effect::Transform | Effect::Definition => state,
                        Effect::Aggregate if single_aggregate(&Value::Call(call.clone())) => {
                            RowEffect {
                                bound: Some(1),
                                known: true,
                                ..state
                            }
                        }
                        Effect::Aggregate | Effect::Source | Effect::Correlation => {
                            RowEffect::UNKNOWN
                        }
                    },
                }
            }),
        };
    }
    state
}

fn branch_row_effect<'a>(
    branches: impl Iterator<Item = &'a Pipeline>,
    state: RowEffect,
) -> RowEffect {
    let mut all_non_expanding = true;
    let mut known = state.known;
    let mut sum = Some(0u64);
    for branch in branches {
        let effect = pipeline_row_effect(&branch.steps, state.bound);
        all_non_expanding &= effect.non_expanding && !pipeline_aggregates(branch, false);
        known &= effect.known;
        sum = sum
            .zip(effect.bound)
            .map(|(total, rows)| total.saturating_add(rows));
    }
    RowEffect {
        non_expanding: state.non_expanding && all_non_expanding,
        bound: if all_non_expanding {
            min_bound(state.bound, sum)
        } else {
            sum
        },
        known: known && (all_non_expanding || sum.is_none()),
    }
}

/// Whether `function` aggregates the events it gets.
pub(super) fn aggregates(function: &Value) -> bool {
    match function {
        Value::Query { pipeline, .. } => pipeline_aggregates(pipeline, false),
        Value::Call(Call { name, .. }) | Value::Word(name) => {
            catalog::function(name).is_some_and(|f| f.effect == Effect::Aggregate)
        }
        _ => false,
    }
}

/// Whether an aggregate in a list returns more than one row, as far as its arguments tell. The
/// list has these grouping `keys` and gets at most `input` events.
pub(super) fn several_rows(function: &Value, keys: &BTreeSet<String>, input: Option<u64>) -> bool {
    let last = match function {
        Value::Call(call) => Some(call),
        Value::Query { pipeline, .. } => match pipeline.steps.split_last() {
            Some((Step::Call(call), before))
                if before.iter().all(|step| matches!(step, Step::Filter(_))) =>
            {
                Some(call)
            }
            _ => None,
        },
        _ => None,
    };
    // A grouping key has one value here, so another grouping by it returns one group.
    if let Some(resolved) = last.and_then(catalog::resolve)
        && matches!(resolved.function.name, "groupBy" | "top")
        && let Some(field) = resolved.arguments.get("field")
        && catalog::fields(field).is_subset(keys)
    {
        return resolved
            .arguments
            .get("function")
            .is_some_and(|inner| inner.items().iter().any(|f| several_rows(f, keys, input)));
    }
    let rows = aggregate_row_effect(function, input);
    aggregates(function) && rows.bound.map_or(rows.known, |rows| rows > 1)
}

fn aggregate_row_effect(value: &Value, input: Option<u64>) -> RowEffect {
    if single_aggregate(value) {
        return RowEffect::SINGLE;
    }
    match value {
        Value::Call(call) => pipeline_row_effect(&[Step::Call(call.clone())], input),
        Value::Query { pipeline, .. } => pipeline_row_effect(&pipeline.steps, input),
        Value::Array(items) => match items.as_slice() {
            [] => RowEffect::UNKNOWN,
            [only] => aggregate_row_effect(only, input),
            _ => {
                let mut bound = Some(1u64);
                let mut known = true;
                for item in items {
                    let effect = aggregate_row_effect(item, input);
                    bound = bound
                        .zip(effect.bound)
                        .map(|(acc, rows)| acc.saturating_mul(rows.max(1)));
                    known &= effect.known;
                }
                RowEffect {
                    non_expanding: false,
                    bound,
                    known,
                }
            }
        },
        _ => RowEffect::UNKNOWN,
    }
}

/// Whether `step` hands on the rows it receives, possibly fewer, more or changed, without
/// aggregating them or replacing the stream. `head` and `tail` select by `@timestamp`, so
/// across such stages they still ignore the order of an earlier ordering stage.
fn passes_rows_through(step: &Step) -> bool {
    match step.semantic().as_ref() {
        Step::Filter(_) | Step::Case(_) | Step::Match { .. } => true,
        Step::Assign { value, .. } => catalog::assigned_aggregate(value).is_none(),
        Step::Call(call) => catalog::resolve(call).is_some_and(|r| {
            matches!(
                r.function.resolved_effect(&r.arguments),
                Effect::Filter | Effect::Transform
            )
        }),
        Step::Link { .. } => false,
    }
}

pub(super) fn sequence_calculation(step: &Step) -> bool {
    is_call(
        step,
        &[
            "accumulate",
            "slidingWindow",
            "slidingTimeWindow",
            "neighbor",
        ],
    )
}

pub(super) fn passes_order_through(step: &Step) -> bool {
    passes_rows_through(step) || sequence_calculation(step) || is_call(step, &["rdns"])
}

/// The nearest relevant ordering stage with only row-passing stages after it.
fn preceding_order(steps: &[Step], index: usize, cap_name: &str) -> Option<(usize, &'static str)> {
    for (at, step) in steps[..index].iter().enumerate().rev() {
        if let Step::Call(call) = step
            && let Some(spec) = catalog::function(&call.name)
            && match cap_name {
                "table" => matches!(spec.name, "sort" | "top"),
                "head" => matches!(spec.name, "sort" | "table" | "top" | "bucket" | "timeChart"),
                _ => matches!(spec.name, "sort" | "table"),
            }
        {
            return Some((at, spec.name));
        }
        if !passes_order_through(step) {
            return None;
        }
    }
    None
}

fn following_row_cap(steps: &[Step], head_only: bool) -> Option<(&Call, &'static str)> {
    for step in steps {
        if let Step::Call(call) = step
            && let Some(spec) = catalog::function(&call.name)
            && (spec.name == "head" || !head_only && spec.name == "tail")
        {
            return Some((call, spec.name));
        }
        if !passes_order_through(step) {
            return None;
        }
    }
    None
}

/// The ordering stage whose row order can change which rows a later cap selects.
fn order_ignored_by_row_cap(
    steps: &[Step],
    index: usize,
    cap: &Call,
    cap_name: &str,
    has_original_time: bool,
) -> Option<(usize, &'static str)> {
    let (order, producer) = preceding_order(steps, index, cap_name)?;
    if row_cap_covers(&steps[..index], cap, cap_name)
        || cap_name == "head"
            && row_cap(cap, None) == Some(1)
            && matches!(producer, "table" | "bucket" | "timeChart")
        || producer == "sort"
            && has_original_time
            && chronological_sort(steps, order, index, "ascending")
    {
        return None;
    }
    Some((order, producer))
}

fn row_cap_covers(steps: &[Step], cap: &Call, cap_name: &str) -> bool {
    matches!(
        (pipeline_row_effect(steps, None).bound, row_cap(cap, default_row_cap(cap_name))),
        (Some(kept), Some(cap)) if kept <= cap
    )
}

fn sorts_timestamp(args: &BTreeMap<String, &Value>) -> bool {
    args.get("field").is_some_and(|value| match value.items() {
        [field] => catalog::static_field_name(field) == Some("@timestamp"),
        _ => false,
    })
}

fn numeric_order_is(args: &BTreeMap<String, &Value>, direction: &str) -> bool {
    let single = |key: &str| match args.get(key)?.items() {
        [value] => catalog::static_field_name(value),
        _ => None,
    };
    !args.contains_key("reverse")
        && args
            .get("type")
            .is_none_or(|_| single("type") == Some("number"))
        && args.get("order").map_or(direction == "descending", |_| {
            single("order").is_some_and(|order| {
                !order.is_empty() && direction.starts_with(&order.to_ascii_lowercase())
            })
        })
}

fn chronological_sort(steps: &[Step], sort: usize, cap: usize, direction: &str) -> bool {
    let Step::Call(call) = &steps[sort] else {
        return false;
    };
    catalog::resolve(call)
        .is_some_and(|r| sorts_timestamp(&r.arguments) && numeric_order_is(&r.arguments, direction))
        && steps[..sort]
            .iter()
            .chain(&steps[sort + 1..cap])
            .all(|step| {
                is_call(
                    step,
                    &["sort", "table", "head", "tail", "select", "drop", "rename"],
                ) || if direction == "ascending"
                    && let Step::Call(call) = step
                    && sequence_calculation(step)
                {
                    !call.args.iter().any(|arg| has_parameter(&arg.value))
                        && catalog::aggregate_outputs(call).is_some_and(|(outputs, retains)| {
                            retains && !outputs.contains("@timestamp")
                        })
                } else {
                    !may_aggregate(step) && leaves_value(step, "@timestamp")
                }
            })
}

pub(super) fn default_row_cap(name: &str) -> Option<u64> {
    catalog::parameter_rules(name)
        .iter()
        .find(|rule| rule.name == "limit")?
        .default
        .as_deref()?
        .parse()
        .ok()
}

/// The last step that can return several rows of its own.
fn list_step(pipeline: &Pipeline) -> Option<usize> {
    let mut steps = pipeline.steps.iter();
    steps.rposition(|step| aggregate_list_step(step).1)
}

/// Whether the last step that sets the number of rows leaves at most one, where that is known.
fn ends_in_one_row(pipeline: &Pipeline) -> Option<bool> {
    let several = list_step(pipeline);
    let rest = Pipeline {
        advisories: vec![],
        step_ranges: vec![],
        steps: pipeline.steps[several.map_or(0, |i| i + 1)..].to_vec(),
    };
    if bounded_single(&rest, false) {
        Some(true)
    } else {
        (several.is_some() && !pipeline_aggregates(&rest, false)).then_some(false)
    }
}

fn bounded_single(pipeline: &Pipeline, mut single: bool) -> bool {
    for original_step in &pipeline.steps {
        let semantic_step = original_step.semantic();
        let step = semantic_step.as_ref();
        match step {
            Step::Call(call) => {
                let Some(resolved) = catalog::resolve(call) else {
                    return false;
                };
                let args = &resolved.arguments;
                let one_row = args.get("limit").and_then(|v| v.unsigned_integer()) == Some(1);
                match resolved.function.name {
                    "count" | "sum" | "avg" | "min" | "max" | "selectFromMax" | "selectFromMin"
                    | "selectLast" | "array:union" | "array:intersection" | "callFunction"
                    | "counterAsRate" | "linReg" | "percentage" | "percentile" | "range"
                    | "stdDev" => single = true,
                    "collect" => {
                        single = args.get("multival").and_then(|v| v.boolean()) != Some(false)
                    }
                    "stats" | "array:reduceAll" => {
                        single = args.get("function").is_none_or(|v| single_aggregate(v))
                    }
                    "head" | "tail" | "sort" | "table" | "top" | "rdns" => {
                        single |= one_row && !args.contains_key("rest")
                    }
                    "groupBy" => {
                        single = (single || one_row)
                            && args.get("function").is_none_or(|v| single_aggregate(v))
                    }
                    "join" => {
                        single &= args
                            .get("max")
                            .is_none_or(|v| v.unsigned_integer() == Some(1))
                    }
                    "match" => {
                        single &= args
                            .get("nrows")
                            .is_none_or(|v| v.unsigned_integer() == Some(1))
                    }
                    "split" => single = false,
                    "regex" if regex_may_repeat(args) => single = false,
                    _ if matches!(
                        resolved.function.resolved_effect(args),
                        Effect::Aggregate | Effect::Source | Effect::Correlation
                    ) =>
                    {
                        single = false
                    }
                    _ => {}
                }
            }
            Step::Assign { value, .. } if catalog::assigned_aggregate(value).is_some() => {
                single = single_aggregate(value);
            }
            Step::Filter(filter) if repeating_regex_filter(filter) => single = false,
            Step::Case(branches) => single &= branches.iter().all(|p| bounded_single(p, single)),
            Step::Match { arms, .. } => {
                single &= arms.iter().all(|(_, p)| bounded_single(p, single))
            }
            _ => {}
        }
    }
    single
}

pub(crate) fn has_parameter(value: &Value) -> bool {
    match value {
        Value::Parameter(_) => true,
        Value::Array(values) => values.iter().any(has_parameter),
        Value::Call(call) => call.args.iter().any(|arg| has_parameter(&arg.value)),
        Value::Binary { left, right, .. } => has_parameter(left) || has_parameter(right),
        Value::Unary { value, .. } => has_parameter(value),
        _ => false,
    }
}

pub(super) fn quoted_number(text: &str) -> Option<&str> {
    let text = text.trim();
    text.parse::<f64>()
        .is_ok_and(f64::is_finite)
        .then_some(text)
}

pub(crate) fn numeric_literal(value: &Value) -> Option<f64> {
    let number = match value {
        Value::Number(number) => number.parse::<f64>().ok()?,
        Value::Unary { op, value } if matches!(op.as_str(), "+" | "-") => {
            numeric_literal(value)? * if op == "-" { -1.0 } else { 1.0 }
        }
        _ => return None,
    };
    number.is_finite().then_some(number)
}

fn top_limit_message(value: &Value) -> &'static str {
    if numeric_literal(value).is_some_and(|number| number > 200_000.0) {
        "top(limit=...) cannot exceed 200,000. Use 24,576 or less with default settings."
    } else {
        "Set top(limit=...) between 1 and 24,576 by default. The upper limit is 75% of the configured map size, up to 200,000."
    }
}

fn argument_range_message(
    function: &str,
    argument: &str,
    minimum: Option<f64>,
    maximum: Option<f64>,
    allows_max: bool,
) -> String {
    let bounds = match (minimum, maximum) {
        (Some(low), Some(high)) => format!("between {low} and {high}"),
        (Some(low), None) => format!("at least {low}"),
        (None, Some(high)) => format!("at most {high}"),
        (None, None) => unreachable!("a range diagnostic requires a bound"),
    };
    let mut message = format!("{argument} must be {bounds} for {function}().");
    if allows_max {
        message.push_str(&format!(" For the maximum, write {argument}=max."));
    }
    message
}

fn compare_numeric_literal(value: &Value, bound: f64) -> Option<Ordering> {
    numeric_literal(value)?;
    if !bound.is_finite() {
        return None;
    }
    fn decimal(text: &str) -> (bool, Vec<u8>, i128) {
        let negative = text.starts_with('-');
        let text = text.trim_start_matches(['+', '-']);
        let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
        // Exponents beyond this range already exceed every finite catalog bound.
        let exponent = exponent
            .parse::<i128>()
            .unwrap_or(if exponent.starts_with('-') {
                i128::MIN
            } else {
                i128::MAX
            });
        let fraction = mantissa
            .split_once('.')
            .map_or(0, |(_, fraction)| fraction.len());
        let digits = mantissa
            .bytes()
            .filter(|byte| *byte != b'.')
            .skip_while(|byte| *byte == b'0')
            .collect::<Vec<_>>();
        let order = exponent
            .saturating_sub(fraction as i128)
            .saturating_add(digits.len() as i128);
        (negative, digits, order)
    }
    let mut value = value;
    let mut negative = false;
    let text = loop {
        match value {
            Value::Number(text) => break text,
            Value::Unary { op, value: inner } if matches!(op.as_str(), "+" | "-") => {
                negative ^= op == "-";
                value = inner;
            }
            _ => return None,
        }
    };
    let (sign, left, left_order) = decimal(text);
    negative = (negative ^ sign) && !left.is_empty();
    let (sign, right, right_order) = decimal(&bound.to_string());
    let right_negative = sign && !right.is_empty();
    if negative != right_negative {
        return Some(if negative {
            Ordering::Less
        } else {
            Ordering::Greater
        });
    }
    let magnitude = match (left.is_empty(), right.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => left_order.cmp(&right_order).then_with(|| {
            let width = left.len().max(right.len());
            left.into_iter()
                .chain(std::iter::repeat(b'0'))
                .take(width)
                .cmp(right.into_iter().chain(std::iter::repeat(b'0')).take(width))
        }),
    };
    Some(if negative {
        magnitude.reverse()
    } else {
        magnitude
    })
}

/// The text of a value that can spell a date, quoted or as the subtraction `2026-01-01`.
fn date_text<'a>(query: &'a str, value: &'a Value) -> Option<&'a str> {
    match value {
        Value::String(text) | Value::Word(text) => Some(text),
        Value::Binary { range, .. } => query.get(range.clone()?),
        _ => None,
    }
}

/// A date with an optional time, as the text to repeat and its epoch milliseconds.
/// Without an offset it counts as UTC.
pub(super) fn date_milliseconds(text: &str) -> Option<(String, i128)> {
    let (date, rest) = text.split_at_checked(10)?;
    let clock = match rest {
        "" => "00:00",
        _ => rest.strip_prefix(['T', 't', ' '])?,
    };
    let (minutes, tail) = clock.split_at_checked(5)?;
    let seconds = if tail.starts_with(':') { "" } else { ":00" };
    let (zone, shown) = if tail.contains(['Z', 'z', '+', '-']) {
        ("", text.to_owned())
    } else {
        ("Z", format!("{text} in UTC"))
    };
    let time =
        crate::environment::parse_time(&format!("{date}T{minutes}{seconds}{tail}{zone}")).ok()?;
    Some((shown, time.unix_timestamp_nanos().div_euclid(1_000_000)))
}

pub(crate) fn date_field_literal(text: &str) -> bool {
    if text.as_bytes().get(2) == Some(&b':') {
        return date_milliseconds(&format!("1970-01-01T{text}")).is_some();
    }
    if let Some((month, rest)) = text.split_once('/')
        && let Some((day, rest)) = rest.split_once('/')
        && let Some((year, clock)) = rest.split_at_checked(4)
        && (1..=2).contains(&month.len())
        && (1..=2).contains(&day.len())
        && let (Ok(month), Ok(day)) = (month.parse::<u8>(), day.parse::<u8>())
    {
        return date_milliseconds(&format!("{year}-{month:02}-{day:02}{clock}")).is_some();
    }
    text.as_bytes().get(4) == Some(&b'-')
        && text.as_bytes().get(7) == Some(&b'-')
        && date_milliseconds(text).is_some()
}

pub(super) fn endpoint_date_advice(text: &str) -> Option<String> {
    let (date, milliseconds) = date_milliseconds(text)?;
    Some(format!(
        "An interval endpoint is a relative time such as 7d or epoch milliseconds, not a date. For {date}, write {milliseconds}."
    ))
}

/// The advice for a date where a comparison takes a number.
pub(super) fn numeric_date_advice(text: &str) -> Option<String> {
    let (date, milliseconds) = date_milliseconds(text)?;
    Some(format!(
        "For {date}, write {milliseconds} if the field holds epoch milliseconds."
    ))
}

fn millisecond_offset(value: &Value) -> bool {
    fn numeric_product(value: &Value) -> Option<f64> {
        if let Value::Binary {
            left, op, right, ..
        } = value
            && op == "*"
        {
            let product = numeric_product(left)? * numeric_product(right)?;
            return product.is_finite().then_some(product);
        }
        numeric_literal(value)
    }

    match value {
        Value::Call(call) if call.name.eq_ignore_ascii_case("duration") => {
            catalog::resolve(call).is_some_and(|resolved| {
                resolved.diagnostics.is_empty()
                    && matches!(resolved.arguments.get("duration"),
                        Some(Value::Word(text) | Value::String(text)) if valid_duration_literal(text))
            })
        }
        _ => numeric_product(value).is_some(),
    }
}

fn epoch_milliseconds(literal: &str) -> bool {
    literal.len() == 13
        && literal.as_bytes()[0] != b'0'
        && literal.bytes().all(|b| b.is_ascii_digit())
}

/// The milliseconds behind a ten-digit number, which reads as epoch seconds of 2001 or later.
fn epoch_seconds(literal: &str) -> Option<u64> {
    let seconds = literal.parse::<u64>().ok()?;
    (literal.len() == 10 && seconds >= 1_000_000_000).then(|| seconds * 1000)
}

fn rollup_timezone_is_nonzero(value: &str) -> bool {
    // Named zones outside this list depend on the target's timezone database.
    if matches!(
        value,
        "America/New_York"
            | "America/Chicago"
            | "America/Los_Angeles"
            | "America/Phoenix"
            | "America/Denver"
            | "Europe/London"
            | "Europe/Dublin"
            | "Europe/Paris"
            | "Europe/Berlin"
            | "Europe/Madrid"
            | "Asia/Kolkata"
            | "Asia/Tokyo"
            | "Australia/Sydney"
            | "Pacific/Auckland"
            | "EST"
            | "HST"
            | "MST"
    ) {
        return true;
    }
    for (prefix, maximum) in [("Etc/GMT+", 12), ("Etc/GMT-", 14)] {
        if let Some(hours) = value.strip_prefix(prefix) {
            return !hours.starts_with('0')
                && hours.bytes().all(|byte| byte.is_ascii_digit())
                && hours
                    .parse::<u8>()
                    .is_ok_and(|hour| (1..=maximum).contains(&hour));
        }
    }
    let offset = value
        .strip_prefix("UTC")
        .or_else(|| value.strip_prefix("GMT"))
        .or_else(|| value.strip_prefix("UT"))
        .unwrap_or(value);
    [
        time::macros::format_description!("[offset_hour sign:mandatory padding:none]"),
        time::macros::format_description!("[offset_hour sign:mandatory][offset_minute]"),
        time::macros::format_description!("[offset_hour sign:mandatory]:[offset_minute]"),
        time::macros::format_description!(
            "[offset_hour sign:mandatory][offset_minute][offset_second]"
        ),
        time::macros::format_description!(
            "[offset_hour sign:mandatory]:[offset_minute]:[offset_second]"
        ),
    ]
    .iter()
    .any(|format| {
        time::UtcOffset::parse(offset, *format)
            .is_ok_and(|offset| (1..=64_800).contains(&offset.whole_seconds().abs()))
    })
}

enum IntervalValue {
    Absolute(i128),
    Relative(i128),
    Runtime,
}

pub(super) fn anchored_time_point(text: &str) -> bool {
    let Some((base, anchor)) = text.split_once('@') else {
        return false;
    };
    let base = base.trim_end();
    if base != "now" && super::plan::duration_millis(base).is_none() {
        return false;
    }
    let anchor = anchor.trim_start();
    let (unit, mut offsets) = anchor.split_at(anchor.find(['+', '-']).unwrap_or(anchor.len()));
    if super::plan::duration_multiplier(unit.trim_end_matches(|c: char| c.is_ascii_digit()))
        .is_none()
    {
        return false;
    }
    while !offsets.is_empty() {
        let part = offsets.trim_start_matches(['+', '-']);
        let unit = part.trim_start_matches(|c: char| c.is_ascii_digit());
        let digits = &part[..part.len() - unit.len()];
        let (unit, rest) = unit.split_at(
            unit.find(|c: char| c.is_ascii_digit() || "+-".contains(c))
                .unwrap_or(unit.len()),
        );
        let multiplier = if unit.is_empty() && rest.is_empty() {
            Some(1)
        } else {
            super::plan::duration_multiplier(unit)
        };
        if digits
            .parse::<u64>()
            .ok()
            .and_then(|number| number.checked_mul(multiplier?))
            .is_none()
        {
            return false;
        }
        offsets = rest;
    }
    true
}

/// The time after a leading minus sign. The platform reads `1d` as a day before the reference
/// time and `-1d` as a day after it.
fn after_minus_sign(value: &Value, runtime_forms: bool) -> Option<Value> {
    let time = match value {
        Value::Unary { op, value } if op == "-" => value.as_ref().clone(),
        Value::String(text) => Value::String(text.strip_prefix('-')?.into()),
        _ => return None,
    };
    time.text()
        .is_some_and(|text| {
            super::plan::duration(text) || runtime_forms && anchored_time_point(text)
        })
        .then_some(time)
}

fn interval_value(value: &Value, runtime_forms: bool) -> Option<IntervalValue> {
    if let Some(epoch) = long_literal(value) {
        return (epoch >= 0).then_some(IntervalValue::Absolute(i128::from(epoch) * 1_000_000));
    }
    if let Some(ahead) = after_minus_sign(value, runtime_forms) {
        return Some(match super::plan::duration_millis(ahead.text()?) {
            Some(duration) => IntervalValue::Relative(i128::from(duration) * 1_000_000),
            None => IntervalValue::Runtime,
        });
    }
    match value {
        Value::String(text) | Value::Word(text) => {
            if text == "now" {
                Some(IntervalValue::Relative(0))
            } else if let Ok(epoch) = text.parse::<i64>() {
                (epoch >= 0).then_some(IntervalValue::Absolute(i128::from(epoch) * 1_000_000))
            } else if runtime_forms
                && (anchored_time_point(text)
                    || text.strip_prefix("calendar: ").is_some_and(|calendar| {
                        let calendar = calendar.trim_start();
                        super::plan::duration(calendar) || anchored_time_point(calendar)
                    }))
            {
                Some(IntervalValue::Runtime)
            } else {
                super::plan::duration_millis(text)
                    .filter(|duration| *duration > 0)
                    .map(|duration| IntervalValue::Relative(-i128::from(duration) * 1_000_000))
            }
        }
        _ => None,
    }
}

fn fixed_query_window(args: &BTreeMap<String, &Value>, default_to_now: bool) -> Option<u128> {
    let start = interval_value(args.get("start")?, false)?;
    let end = match args.get("end") {
        Some(value) => interval_value(value, false)?,
        None if default_to_now => IntervalValue::Relative(0),
        None => return None,
    };
    interval_width_ms(start, end)
}

fn interval_width_ms(start: IntervalValue, end: IntervalValue) -> Option<u128> {
    match (start, end) {
        (IntervalValue::Relative(start), IntervalValue::Relative(end))
        | (IntervalValue::Absolute(start), IntervalValue::Absolute(end))
            if end > start =>
        {
            let millis = (end - start) as u128 / 1_000_000;
            (millis > 0).then_some(millis)
        }
        _ => None,
    }
}

pub(crate) fn search_window_ms(start: &str, end: Option<&str>) -> Option<u128> {
    fn bound(text: &str) -> Option<IntervalValue> {
        time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
            .ok()
            .map(|value| value.unix_timestamp_nanos())
            .filter(|nanos| nanos % 1_000_000 == 0)
            .map(IntervalValue::Absolute)
            .or_else(|| interval_value(&Value::String(text.into()), false))
    }
    interval_width_ms(bound(start)?, bound(end.unwrap_or("now"))?)
}

fn finite_number_literals(value: &Value) -> bool {
    match value {
        Value::Number(_) => numeric_literal(value).is_some(),
        Value::Array(values) => values.iter().all(finite_number_literals),
        Value::Call(call) => call
            .args
            .iter()
            .all(|arg| finite_number_literals(&arg.value)),
        Value::Unary { value, .. } => finite_number_literals(value),
        Value::Binary { left, right, .. } => {
            finite_number_literals(left) && finite_number_literals(right)
        }
        _ => true,
    }
}

pub(super) fn numeric_expression(value: &Value) -> bool {
    match value {
        Value::Number(_) => numeric_literal(value).is_some(),
        Value::Word(_) => true,
        Value::Call(_) => finite_number_literals(value),
        Value::String(s) => s.parse::<f64>().is_ok_and(f64::is_finite),
        Value::Unary { op, value } => matches!(op.as_str(), "+" | "-") && numeric_expression(value),
        Value::Binary {
            op, left, right, ..
        } => {
            matches!(op.as_str(), "+" | "-" | "*" | "/" | "%")
                && numeric_expression(left)
                && numeric_expression(right)
        }
        _ => false,
    }
}

fn first_aggregate(name: &str, effect: Effect) -> bool {
    effect == Effect::Aggregate
        || matches!(
            name,
            "createEvents" | "readFile" | "readPersistedAggregation" | "correlate"
        )
}

fn row_preserving_transform(call: &Call) -> bool {
    let Some(resolved) = catalog::resolve(call) else {
        return false;
    };
    let args = &resolved.arguments;
    if resolved.function.resolved_effect(args) != Effect::Transform {
        return false;
    }
    match resolved.function.name {
        "split" | "join" | "beta:repeating" | "array:eval" | "array:filter" => false,
        "objectArray:eval" => args.get("function").is_some_and(|value| match value {
            Value::Query { pipeline, .. } => retains_every_row(pipeline),
            Value::Call(call) => row_preserving_transform(call),
            _ => false,
        }),
        "parseXml" | "json:prettyPrint" | "xml:prettyPrint" => args
            .get("strict")
            .is_none_or(|v| v.boolean() == Some(false)),
        "match" => args
            .get("nrows")
            .is_none_or(|v| v.unsigned_integer() == Some(1)),
        "regex" => !regex_may_repeat(args),
        _ => true,
    }
}

pub(crate) fn retains_every_row(p: &Pipeline) -> bool {
    p.steps.iter().all(retains_rows)
}

fn retains_rows(step: &Step) -> bool {
    match step.semantic().as_ref() {
        Step::Filter(Filter::Text(Pattern::Any) | Filter::Bool(true)) => true,
        Step::Filter(_) => false,
        Step::Call(call) => row_preserving_transform(call),
        Step::Assign { field, value } => {
            catalog::assigned_aggregate(value).is_none()
                && catalog::aliased_call(field, value)
                    .is_none_or(|call| row_preserving_transform(&call))
        }
        Step::Link { .. } => true,
        Step::Case(branches) => branches.iter().any(retains_every_row),
        Step::Match { arms, .. } => {
            arms.iter().any(catch_all_arm) && arms.iter().all(|(_, arm)| retains_every_row(arm))
        }
    }
}

/// The first fields of the branches that a `;` in place of `|` split from the branch before them,
/// where joining them leaves no branch that hides a later one.
fn split_branches(branches: &[Pipeline], first: usize) -> Option<String> {
    let mut assigned = BTreeSet::new();
    let mut conditional = false;
    let mut joins = vec![];
    let mut kept = vec![];
    for (index, branch) in branches.iter().enumerate() {
        let fields: Vec<_> = (branch.steps.iter())
            .map_while(|step| match step {
                Step::Assign { field, .. } => Some(field),
                _ => None,
            })
            .collect();
        let only_assigns = !fields.is_empty() && fields.len() == branch.steps.len();
        if only_assigns && conditional && fields.iter().all(|field| !assigned.contains(*field)) {
            joins.push((field(fields[0]), index));
        } else {
            kept.push(retains_every_row(branch));
            assigned.clear();
            conditional = (branch.steps.first())
                .is_some_and(|step| matches!(step, Step::Filter(_)) || filters_element(step, None));
        }
        assigned.extend(branch.steps.iter().filter_map(|step| match step {
            Step::Assign { field, .. } => Some(field),
            _ => None,
        }));
    }
    if kept
        .iter()
        .position(|all| *all)
        .is_some_and(|at| at + 1 < kept.len())
    {
        return None;
    }
    let (name, _) = joins.iter().find(|(_, index)| *index == first)?;
    let list = |items: Vec<String>| match items.as_slice() {
        [items @ .., last] if !items.is_empty() => format!("{} and {last}", items.join(", ")),
        items => items.concat(),
    };
    Some(if joins.iter().all(|(other, _)| other == name) {
        let branches = joins.iter().map(|(_, index)| (index + 1).to_string());
        let word = if joins.len() == 1 {
            "branch"
        } else {
            "branches"
        };
        format!("{name} in {word} {}", list(branches.collect()))
    } else {
        let named = |(name, index): &(String, usize)| format!("{name} in branch {}", index + 1);
        list(joins.iter().map(named).collect())
    })
}

/// Unlike a branch of `case`, an arm of `match` takes an event for good, also when its steps drop it.
pub(super) fn catch_all_arm((pattern, _): &(Pattern, Pipeline)) -> bool {
    matches!(pattern, Pattern::Any)
}

fn source_dispatch(pipeline: &Pipeline) -> bool {
    fn source_call(call: &Call) -> bool {
        catalog::resolve(call).is_some_and(|resolved| {
            let args = &resolved.arguments;
            matches!(resolved.function.name, "in" | "wildcard" | "regex")
                && keeps_fields(call)
                && !regex_may_repeat(args)
                && args
                    .get("field")
                    .and_then(|value| value.text())
                    .is_some_and(|field| field.starts_with('#'))
        })
    }
    fn source_tags(filter: &Filter) -> bool {
        match filter {
            Filter::Compare { field, value, .. } => {
                field.starts_with('#')
                    && !matches!(value, Pattern::Regex { pattern, flags } if flags.contains('g') || !regex_captures(pattern).is_empty())
            }
            Filter::And(filters) | Filter::Or(filters) => filters.iter().all(source_tags),
            Filter::Not(filter) => source_tags(filter),
            Filter::Call(call) => source_call(call),
            _ => false,
        }
    }
    let source_filter = |step: &Step| match step {
        Step::Filter(filter) => source_tags(filter),
        Step::Call(call) => source_call(call),
        _ => false,
    };
    pipeline.steps.iter().any(source_filter)
        && pipeline.steps.iter().all(|step| {
            source_filter(step) || matches!(step, Step::Assign { .. }) && display_only(step)
        })
}

fn uses_series_rows(step: &Step) -> bool {
    match step {
        Step::Call(call) if is_call(step, &["sort", "table"]) => {
            catalog::resolve(call).is_some_and(|resolved| resolved.arguments.contains_key("limit"))
        }
        _ => !display_only(step),
    }
}

fn series_fit_default(value: &Value, before: &[Step]) -> bool {
    const DEFAULT_SERIES_LIMIT: usize = 10;
    catalog::static_field_list(value).is_some_and(|fields| {
        fields
            .into_iter()
            .try_fold(1usize, |bound, field| {
                let count = literal_text_outputs(before, field, None)?.len();
                let combinations = bound.checked_mul(count)?;
                (combinations <= DEFAULT_SERIES_LIMIT).then_some(combinations)
            })
            .is_some()
    })
}

/// The texts that `field` can hold after `steps`, if the query writes out all of them.
/// `texts` are those it can hold before.
fn literal_text_outputs<'a>(
    steps: &'a [Step],
    field: &str,
    mut texts: Option<BTreeSet<&'a str>>,
) -> Option<BTreeSet<&'a str>> {
    for step in steps {
        texts = match step {
            Step::Assign {
                field: output,
                value: Value::String(text),
            } if output == field => Some(BTreeSet::from([text.as_str()])),
            _ if leaves_value(step, field) => texts,
            Step::Case(_) | Step::Match { .. } => step_branches(step)
                .map(|branch| literal_text_outputs(&branch.steps, field, texts.clone()))
                .try_fold(BTreeSet::new(), |mut all, branch| {
                    all.extend(branch?);
                    Some(all)
                }),
            _ => None,
        };
    }
    texts
}

fn sets_fields(p: &Pipeline) -> bool {
    p.steps.iter().any(|step| match step {
        Step::Filter(filter) => filter_sets_fields(filter),
        Step::Call(call) => call_sets_fields(call),
        Step::Assign { .. } => true,
        Step::Link { .. } => false,
        Step::Case(branches) => branches.iter().any(sets_fields),
        Step::Match { arms, .. } => arms.iter().any(|(_, p)| sets_fields(p)),
    })
}

pub(super) fn filter_sets_fields(filter: &Filter) -> bool {
    match filter {
        Filter::Compare {
            op,
            value: Pattern::Regex { pattern, .. },
            ..
        } if op == "=" => !regex_captures(pattern).is_empty(),
        Filter::Text(Pattern::Regex { pattern, .. }) => !regex_captures(pattern).is_empty(),
        Filter::Call(call) => call_sets_fields(call),
        Filter::And(filters) | Filter::Or(filters) => filters.iter().any(filter_sets_fields),
        _ => false,
    }
}

pub(super) fn keeps_fields(call: &Call) -> bool {
    catalog::function(&call.name).is_some_and(|f| f.effect == Effect::Filter)
        && !call_sets_fields(call)
}

fn call_sets_fields(call: &Call) -> bool {
    let Some(resolved) = catalog::resolve(call) else {
        return true;
    };
    if matches!(resolved.function.name, "drop" | "array:drop" | "select") {
        return false;
    }
    let args = &resolved.arguments;
    resolved.function.resolved_effect(args) != Effect::Filter
        || resolved.function.name == "match" && imports_columns(args)
        || catalog::output_writes(call)
            .is_some_and(|writes| !writes.fields.is_empty() || writes.dynamic_prefix.is_some())
}

fn imports_columns(args: &BTreeMap<String, &Value>) -> bool {
    !matches!(args.get("include"), Some(Value::Array(xs)) if xs.is_empty())
}

fn connected_correlation<'a>(
    names: &BTreeSet<&'a str>,
    graph: &BTreeMap<&str, Vec<&'a str>>,
) -> bool {
    let mut pending: Vec<_> = names.first().copied().into_iter().collect();
    let mut reached = BTreeSet::new();
    while let Some(name) = pending.pop() {
        if reached.insert(name)
            && let Some(neighbors) = graph.get(name)
        {
            pending.extend(neighbors);
        }
    }
    reached.len() == names.len()
}

pub(super) const TIME_FORMAT_MODIFIERS: &[u8] = b"ABCDFHILMNQRSTYZabcdehjklmprsyz";

fn uri_base_shape(base: &str) -> bool {
    base == "//"
        || base.strip_suffix("://").is_some_and(|scheme| {
            scheme
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
        })
}

/// The unit with the prefix that its name stands for, if unit:convert() reads another prefix or none.
fn corrected_size_unit(unit: &str) -> Option<String> {
    let (size, rate) = unit.split_at(unit.find('/').unwrap_or(unit.len()));
    let lower = size.to_ascii_lowercase();
    let (stem, base) = if size == "K" {
        ("k", "")
    } else {
        [
            ("bytes", "B"),
            ("byte", "B"),
            ("bits", "bit"),
            ("bit", "bit"),
            (
                "b",
                if size.ends_with('b') && size != lower {
                    "b"
                } else {
                    "B"
                },
            ),
        ]
        .into_iter()
        .find_map(|(ending, base)| Some((lower.strip_suffix(ending)?, base)))?
    };
    let prefix = match stem {
        "k" | "kilo" => "k",
        "m" | "mega" => "M",
        "g" | "giga" => "G",
        "t" | "tera" => "T",
        "p" | "peta" => "P",
        "ki" | "kibi" => "Ki",
        "mi" | "mebi" => "Mi",
        "gi" | "gibi" => "Gi",
        "ti" | "tebi" => "Ti",
        "pi" | "pebi" => "Pi",
        _ => return None,
    };
    let read_as_meant = size
        .strip_prefix(prefix)
        .is_some_and(|rest| prefix == "k" || prefix.len() == 2 || !rest.starts_with('i'));
    (!read_as_meant).then(|| format!("{prefix}{base}{rate}"))
}

/// Whether `name` is a measure that a prefix can stand before, as in Kbytes and Mi events.
fn chart_measure(name: &str) -> bool {
    name.is_empty()
        || name.starts_with(' ')
        || [
            "b", "bit", "byte", "event", "message", "packet", "request", "row",
        ]
        .contains(&name.strip_suffix('s').unwrap_or(name))
}

/// The factor that a chart reads from the first letters of a unit, and whether its name means it.
fn chart_factor(unit: &str) -> (f64, bool) {
    let unit = unit.trim().to_ascii_lowercase();
    let name = unit.trim_start_matches(|c: char| c.is_ascii_digit());
    let number = unit[..unit.len() - name.len()].parse().unwrap_or(1.0);
    let name = name.trim_start();
    [
        ("ki", 1_024.0, "bi"),
        ("mi", 1_048_576.0, "bi"),
        ("gi", 1_073_741_824.0, "bi"),
        ("k", 1e3, "ilo"),
        ("m", 1e6, "ega"),
        ("g", 1e9, "iga"),
        ("p", 1e12, "eta"),
    ]
    .into_iter()
    .find_map(|(prefix, factor, long)| {
        let rest = name.strip_prefix(prefix)?;
        let meant = chart_measure(rest.strip_prefix(long).unwrap_or(rest));
        Some((number * factor, meant))
    })
    .unwrap_or((number, true))
}

/// A unit is one or two words, and a conversion has " to " between two units.
fn valid_chart_unit(unit: &str) -> bool {
    let sides = unit.split_once(" to ").map_or(vec![unit], |(from, to)| {
        vec![from.trim_end_matches(' '), to.trim_start_matches(' ')]
    });
    sides.into_iter().all(|side| {
        side.split(' ').count() <= 2
            && side
                .split(' ')
                .all(|word| !word.is_empty() && !word.contains(char::is_whitespace))
            && side.split_once('/').is_none_or(|(_, rate)| {
                matches!(rate, "span" | "bucket")
                    || matches!(
                        rate.trim_start_matches(|c: char| c.is_ascii_digit()),
                        "ms" | "milli"
                            | "millis"
                            | "millisecond"
                            | "milliseconds"
                            | "s"
                            | "sec"
                            | "second"
                            | "seconds"
                            | "m"
                            | "min"
                            | "minute"
                            | "minutes"
                            | "h"
                            | "hour"
                            | "hours"
                            | "d"
                            | "day"
                            | "days"
                            | "w"
                            | "week"
                            | "weeks"
                            | "y"
                            | "year"
                            | "years"
                    )
            })
    })
}

/// How to divide the result of the function that the unit at `at` belongs to, after a chart.
fn chart_scale(args: &BTreeMap<String, &Value>, at: usize) -> impl Fn(Option<f64>) -> String {
    let output = match args.get("function").map(|function| function.items()) {
        None => Some("_count".to_owned()),
        Some(functions) => (functions.get(at).or(functions.first()))
            .and_then(catalog::aggregate_value_outputs)
            .and_then(|(outputs, _)| outputs.into_iter().find(|name| field(name) == *name)),
    };
    move |divisor| match (&output, divisor) {
        (Some(name), Some(divisor)) => {
            format!("calculate after the chart, such as {name} := {name} / {divisor}")
        }
        _ => "calculate after the chart".into(),
    }
}

/// What a chart does with a unit whose text says something else.
fn chart_unit_advice(
    function: &str,
    unit: &str,
    listed: bool,
    scale: &dyn Fn(Option<f64>) -> String,
) -> Option<String> {
    let (from, to) = unit.split_once(" to ").unwrap_or(("", unit));
    let [(from, from_rate), (to, rate)] =
        [from, to].map(|side| side.split_once('/').unwrap_or((side, "")));
    let per_time = |rate: &str| !matches!(rate.trim(), "" | "bucket" | "span");
    let tera = |size: &str| {
        let size = size.trim().to_ascii_lowercase();
        size.strip_prefix("tera")
            .or(size.strip_prefix('t'))
            .is_some_and(chart_measure)
    };
    // The other units of a list still apply.
    let without = if listed {
        "Write a name such as \"events\" in its place"
    } else {
        "Leave out unit"
    };
    // One division gives the unit only for plain values.
    let plain = !tera(from) && !per_time(from_rate) && chart_factor(from) == (1.0, true);
    if to != unit && [from, to].into_iter().any(tera) {
        let advice = if per_time(rate) && !tera(from) {
            "Use the prefix G".into()
        } else {
            format!("{without} and {}", scale(plain.then_some(1e12)))
        };
        return Some(format!(
            "{function}() does not read the prefix T, so unit=\"{unit}\" does not change the scale. {advice}."
        ));
    }
    let ((from, from_meant), (to, to_meant)) = (chart_factor(from), chart_factor(to));
    let factor = if to > from { to / from } else { from / to };
    if factor == 1.0 {
        None
    } else if !per_time(rate) {
        let verb = if to > from { "multiplies" } else { "divides" };
        Some(format!(
            "{function}() reads unit=\"{unit}\" as a conversion and {verb} every value by {factor}. unit is not a label, and it converts correctly only to a rate per time, such as \"bytes/bucket to Mbytes/hour\". {without}. For another scale, {}.",
            scale((plain && to_meant).then_some(to))
        ))
    } else if !from_meant || !to_meant {
        let verb = if to > from { "divides" } else { "multiplies" };
        Some(format!(
            "{function}() reads the first letter k, m, g or p of a unit as a prefix, so unit=\"{unit}\" {verb} every value by {factor}. Use a name such as events or Kbytes."
        ))
    } else {
        None
    }
}

/// Nanoseconds in a time unit, a field name for it, and whether unit:convert() reads its name as that unit.
fn time_unit(unit: &str) -> Option<(u64, &'static str, bool)> {
    Some(match unit.to_ascii_lowercase().as_str() {
        "ns" | "nanosecond" | "nanoseconds" => (1, "nanoseconds", true),
        "us" => (1_000, "microseconds", true),
        "microsecond" | "microseconds" => (1_000, "microseconds", false),
        "ms" | "msec" | "millisecond" | "milliseconds" => (1_000_000, "milliseconds", true),
        "s" | "sec" | "secs" | "second" | "seconds" => (1_000_000_000, "seconds", true),
        "min" | "mins" | "minute" | "minutes" => (60_000_000_000, "minutes", false),
        "hr" | "hrs" | "hour" | "hours" => (3_600_000_000_000, "hours", false),
        "day" | "days" => (86_400_000_000_000, "days", false),
        "week" | "weeks" => (604_800_000_000_000, "weeks", false),
        _ => return None,
    })
}

fn time_conversion(input: Option<&str>, from: Option<&str>, to: Option<&str>) -> Option<String> {
    // Beside a time unit, a single letter means a time as well. Alone it is a prefix.
    let beside = |unit: Option<&str>, other: Option<&str>| {
        unit.and_then(|unit| {
            time_unit(unit).or_else(|| {
                other.and_then(time_unit)?;
                time_unit(match unit {
                    "m" => "min",
                    "h" => "hour",
                    "d" => "day",
                    "w" => "week",
                    _ => return None,
                })
            })
        })
    };
    let (source, target) = (beside(from, to), beside(to, from));
    if [source, target].iter().flatten().all(|(_, _, read)| *read) {
        return None;
    }
    let example = match (source, target, input) {
        (Some((from, ..)), Some((to, name, _)), Some(input)) if from < to => {
            format!("{name} := {} / {}", field(input), to / from)
        }
        (Some((from, ..)), Some((to, name, _)), Some(input)) if from > to => {
            format!("{name} := {} * {}", field(input), from / to)
        }
        (Some(_), Some(_), _) => return None,
        _ => "minutes := seconds / 60".into(),
    };
    Some(format!(
        "unit:convert() changes only prefixes and does not know minutes, hours or days. Calculate the value, as in {example}."
    ))
}

/// A word whose first letter unit:convert() takes for a prefix, such as p in packets.
fn misread_word(unit: &str) -> bool {
    unit.len() > 3
        && unit.bytes().all(|byte| byte.is_ascii_lowercase())
        && unit.starts_with(['a', 'c', 'd', 'f', 'h', 'm', 'n', 'p', 'u', 'y', 'z'])
        && ![
            "atto", "centi", "deca", "deci", "femto", "hecto", "milli", "nano", "pico",
        ]
        .iter()
        .any(|prefix| unit.starts_with(prefix))
}

fn valid_conversion_target(unit: &str) -> bool {
    let (unit, rate) = unit
        .split_once('/')
        .map_or((unit, None), |(unit, rate)| (unit, Some(rate)));
    unit.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && rate.is_none_or(valid_conversion_rate)
}

fn valid_conversion_rate(rate: &str) -> bool {
    matches!(
        rate,
        "ns" | "us" | "ms" | "s" | "sec" | "m" | "min" | "h" | "hour" | "d" | "day" | "w" | "week"
    )
}

const CONVERSION_PREFIXES: &[&str] = &[
    "", "k", "M", "G", "T", "P", "E", "Z", "Y", "m", "u", "n", "p", "f", "a", "z", "y", "c", "d",
    "h", "da", "Ki", "Mi", "Gi", "Ti", "Pi", "Ei", "Zi", "Yi",
];

fn matches_conversion_unit(unit: &str, target: &str) -> bool {
    CONVERSION_PREFIXES.iter().copied().any(|prefix| {
        target
            .strip_prefix(prefix)
            .and_then(|tail| tail.strip_prefix(unit))
            .is_some_and(|tail| {
                tail.is_empty() || tail.strip_prefix('/').is_some_and(valid_conversion_rate)
            })
    })
}

fn missing_replacement_group(replacement: &str, capture_count: usize) -> Option<&str> {
    let mut chars = replacement.char_indices().peekable();
    while let Some((_, ch)) = chars.next() {
        if ch == '\\' {
            chars.next();
        } else if ch == '$' {
            let Some(&(start, _)) = chars.peek().filter(|(_, next)| next.is_ascii_digit()) else {
                return Some("");
            };
            let mut end = start;
            while let Some((index, _)) = chars.next_if(|&(_, ch)| ch.is_ascii_digit()) {
                end = index + 1;
            }
            let number = &replacement[start..end];
            if !number
                .parse::<usize>()
                .is_ok_and(|index| index <= capture_count)
            {
                return Some(number);
            }
        }
    }
    None
}

pub(super) fn valid_time_format(format: &str) -> bool {
    time_format_conversion(format).is_ok()
}

fn time_format_conversion(mut format: &str) -> Result<(), &str> {
    while let Some((_, suffix)) = format.split_once('%') {
        let mut chars = suffix.chars();
        let modifier = chars.next().ok_or("")?;
        if modifier != '%'
            && !u8::try_from(modifier).is_ok_and(|code| TIME_FORMAT_MODIFIERS.contains(&code))
        {
            return Err(&suffix[..modifier.len_utf8()]);
        }
        format = chars.as_str();
    }
    Ok(())
}

fn percent_codes(codes: &[u8]) -> String {
    codes
        .iter()
        .map(|&code| format!("%{}", char::from(code)))
        .collect::<Vec<_>>()
        .join(", ")
}

const DATE_PATTERN_TOKENS: &[(&str, &str)] = &[
    ("yyyy", "%Y"),
    ("MM", "%m"),
    ("dd", "%d"),
    ("HH", "%H"),
    ("mm", "%M"),
    ("ss", "%S"),
    ("SSS", "%L"),
];

fn date_letter_pattern(mut format: &str, to_percent: bool) -> Option<String> {
    let mut output = String::new();
    let mut tokens = 0;
    let mut uppercase = false;
    while let Some(first) = format.chars().next() {
        let bytes = format.chars().take_while(|&ch| ch == first).count() * first.len_utf8();
        let (token, rest) = format.split_at(bytes);
        format = rest;
        let canonical = match token {
            "YYYY" | "uuuu" => "yyyy",
            "DD" => "dd",
            _ => token,
        };
        if let Some(&(letters, percent)) = DATE_PATTERN_TOKENS
            .iter()
            .find(|(letters, _)| *letters == canonical)
        {
            tokens += 1;
            uppercase |= matches!(token, "YYYY" | "DD");
            output.push_str(if to_percent {
                percent
            } else if matches!(token, "YYYY" | "DD") {
                letters
            } else {
                token
            });
        } else {
            output.push_str(token);
        }
    }
    (if to_percent {
        tokens > 0
    } else {
        uppercase && tokens > 1
    })
    .then_some(output)
}

fn timestamp_pattern_replacement(mut format: &str) -> Option<String> {
    if !format.contains('%') {
        return date_letter_pattern(format, false);
    }
    let mut output = String::new();
    let mut has_code = false;
    let mut untranslated = false;
    while let Some((literal, suffix)) = format.split_once('%') {
        output.push_str(literal);
        let Some(&modifier) = suffix.as_bytes().first() else {
            output.push('%');
            format = "";
            break;
        };
        if !modifier.is_ascii() {
            format = suffix;
            continue;
        }
        let (code, rest) = suffix.split_at(1);
        if TIME_FORMAT_MODIFIERS.contains(&modifier) {
            has_code = true;
            if let Some((letters, _)) = DATE_PATTERN_TOKENS
                .iter()
                .find(|(_, percent)| &percent[1..] == code)
            {
                output.push_str(letters);
            } else {
                untranslated = true;
            }
        } else {
            output.push('%');
            if code != "%" {
                output.push_str(code);
            }
        }
        format = rest;
    }
    output.push_str(format);
    has_code.then(|| {
        if untranslated {
            "yyyy-MM-dd".into()
        } else {
            date_letter_pattern(&output, false).unwrap_or(output)
        }
    })
}

const FORMAT_CONVERSIONS: &[u8] = b"bBcCdieEfFgGosxX";

struct FormatFields<'a> {
    count: usize,
    precision_exceeded: bool,
    whole_floats: Vec<(&'a str, &'a str)>,
}

fn parse_format_fields(mut format: &str) -> Result<FormatFields<'_>, String> {
    let mut implicit = 0;
    let mut previous = None;
    let mut highest = 0;
    let mut precision_exceeded = false;
    let mut whole_floats = Vec::new();
    while let Some((_, suffix)) = format.split_once('%') {
        let directive = suffix;
        let invalid = |rest: &str| {
            let code = &directive[..directive.len() - rest.len()];
            format!(
                "Invalid format specifier {}. Use {}, %n, %% or %t/%T followed by a time conversion.",
                quote(&format!("%{code}")),
                percent_codes(FORMAT_CONVERSIONS)
            )
        };
        let after_digits = suffix.trim_start_matches(|c: char| c.is_ascii_digit());
        let (index, suffix) = if let Some(rest) = after_digits.strip_prefix('$') {
            let index = suffix[..suffix.len() - after_digits.len()]
                .parse::<usize>()
                .ok()
                .filter(|index| *index != 0)
                .ok_or_else(|| invalid(rest))?;
            (Some(index), rest)
        } else {
            (None, suffix)
        };
        let (reuse, suffix) = suffix
            .strip_prefix('<')
            .map_or((false, suffix), |s| (true, s));
        if reuse && index.is_some() {
            return Err(invalid(suffix));
        }
        let suffix = suffix.trim_start_matches(['-', '+', ' ', '#', '0', ',']);
        let after_width = suffix.trim_start_matches(|c: char| c.is_ascii_digit());
        let width = &suffix[..suffix.len() - after_width.len()];
        if !width.is_empty() {
            width
                .parse::<u32>()
                .ok()
                .filter(|width| *width <= 1_048_576)
                .ok_or_else(|| {
                    format!(
                        "Format width must be at most 1048576. Reduce the width in {}.",
                        quote(&format!(
                            "%{}",
                            &directive[..directive.len() - after_width.len()]
                        ))
                    )
                })?;
        }
        let (precision, suffix) = after_width
            .strip_prefix('.')
            .map_or(("", after_width), |s| {
                let rest = s.trim_start_matches(|c: char| c.is_ascii_digit());
                (&s[..s.len() - rest.len()], rest)
            });
        if suffix.starts_with('f')
            && !precision.is_empty()
            && precision.trim_start_matches('0').is_empty()
        {
            let conversion = &directive[..directive.len() - suffix.len() + 1];
            let flags_and_width = &directive[..directive.len() - after_width.len()];
            whole_floats.push((conversion, flags_and_width));
        }
        let suffix = suffix.strip_prefix('h').unwrap_or(suffix);
        let mut chars = suffix.chars();
        let kind = chars.next().ok_or_else(|| invalid(suffix))?;
        let rest = chars.as_str();
        if kind != 's' {
            let digits = precision.trim_start_matches('0');
            precision_exceeded |=
                !digits.is_empty() && !digits.parse::<u8>().is_ok_and(|n| n <= 19);
        }
        format = rest;
        match kind {
            't' | 'T' => {
                let mut chars = format.chars();
                let modifier = chars.next().ok_or_else(|| invalid(format))?;
                format = chars.as_str();
                if !u8::try_from(modifier).is_ok_and(|code| TIME_FORMAT_MODIFIERS.contains(&code)) {
                    return Err(format!(
                        "{} For %t or %T, use one of {} after the letter.",
                        invalid(format),
                        std::str::from_utf8(TIME_FORMAT_MODIFIERS).expect("ASCII time conversions"),
                    ));
                }
            }
            '%' | 'n' => {
                previous = index;
                continue;
            }
            code if u8::try_from(code).is_ok_and(|code| FORMAT_CONVERSIONS.contains(&code)) => {}
            _ => return Err(invalid(rest)),
        }
        let index = index.or(previous.filter(|_| reuse)).unwrap_or_else(|| {
            implicit += 1;
            implicit
        });
        previous = Some(index);
        highest = highest.max(index);
    }
    Ok(FormatFields {
        count: highest,
        precision_exceeded,
        whole_floats,
    })
}

fn epoch_format(format: &str) -> bool {
    [
        "millis",
        "milliseconds",
        "nanos",
        "nanoseconds",
        "seconds",
        "unixTimeMillis",
        "unixTimeMilliseconds",
        "unixTimeSeconds",
        "unixtime",
    ]
    .iter()
    .any(|name| format.eq_ignore_ascii_case(name))
}

/// Whether a `parseTimestamp()` format takes the time zone from the text or needs none.
pub(crate) fn reads_time_zone(format: &str) -> bool {
    epoch_format(format) || timestamp_zone_directive(format)
}

fn timestamp_zone_directive(format: &str) -> bool {
    format
        .split('\'')
        .step_by(2)
        .any(|pattern| pattern.contains(['O', 'V', 'X', 'Z', 'v', 'x', 'z']))
}

pub(super) fn valid_timestamp_pattern(format: &str) -> bool {
    if epoch_format(format) {
        return true;
    }
    let mut chars = format.chars().peekable();
    let mut literal = false;
    let mut optional = 0usize;
    while let Some(ch) = chars.next() {
        let valid = match ch {
            '\'' => {
                literal = !literal;
                true
            }
            _ if literal => true,
            '[' => {
                optional += 1;
                true
            }
            ']' if optional > 0 => {
                optional -= 1;
                true
            }
            ']' | '{' | '}' | '#' => false,
            ch if ch.is_ascii_alphabetic() => {
                let mut width = 1;
                while chars.next_if_eq(&ch).is_some() {
                    width += 1;
                }
                match ch {
                    'a' | 'F' | 'W' => width == 1,
                    'd' | 'h' | 'H' | 'k' | 'K' | 'm' | 's' | 'w' => width <= 2,
                    'D' => width <= 3,
                    'B' => matches!(width, 1 | 4 | 5),
                    'O' | 'v' => matches!(width, 1 | 4),
                    'V' => width == 2,
                    'c' => width <= 5 && width != 2,
                    'z' => width <= 4,
                    'E' | 'G' | 'L' | 'M' | 'Q' | 'X' | 'Z' | 'e' | 'q' | 'x' => width <= 5,
                    'S' => width <= 9,
                    'A' | 'N' | 'g' | 'n' | 'u' | 'y' => width <= 19,
                    'Y' => true,
                    'p' => chars.peek().is_some_and(char::is_ascii_alphabetic),
                    _ => false,
                }
            }
            _ => true,
        };
        if !valid {
            return false;
        }
    }
    !literal
}

const ZONE_AREAS: [&str; 17] = [
    "Africa",
    "America",
    "Antarctica",
    "Arctic",
    "Asia",
    "Atlantic",
    "Australia",
    "Brazil",
    "Canada",
    "Chile",
    "Etc",
    "Europe",
    "Indian",
    "Mexico",
    "Pacific",
    "SystemV",
    "US",
];

/// The time zone names without an area. They are old, and none are added anymore.
const ZONES_WITHOUT_AREA: [&str; 68] = [
    "ACT",
    "AET",
    "AGT",
    "ART",
    "AST",
    "BET",
    "BST",
    "CAT",
    "CET",
    "CNT",
    "CST",
    "CST6CDT",
    "CTT",
    "Cuba",
    "EAT",
    "ECT",
    "EET",
    "EST",
    "EST5EDT",
    "Egypt",
    "Eire",
    "GB",
    "GB-Eire",
    "GMT",
    "GMT0",
    "Greenwich",
    "HST",
    "Hongkong",
    "IET",
    "IST",
    "Iceland",
    "Iran",
    "Israel",
    "JST",
    "Jamaica",
    "Japan",
    "Kwajalein",
    "Libya",
    "MET",
    "MIT",
    "MST",
    "MST7MDT",
    "NET",
    "NST",
    "NZ",
    "NZ-CHAT",
    "Navajo",
    "PLT",
    "PNT",
    "PRC",
    "PRT",
    "PST",
    "PST8PDT",
    "Poland",
    "Portugal",
    "ROK",
    "SST",
    "Singapore",
    "Turkey",
    "UCT",
    "UT",
    "UTC",
    "Universal",
    "VST",
    "W-SU",
    "WET",
    "Z",
    "Zulu",
];

/// Abbreviations that many people read as another time zone: what each one means here, what they
/// have in mind, and the name for that.
const MISREAD_ZONES: [(&str, &str, &str, &str); 4] = [
    (
        "EST",
        "-05:00 all year",
        "local time in New York",
        "America/New_York",
    ),
    (
        "MST",
        "-07:00 all year",
        "local time in Denver",
        "America/Denver",
    ),
    ("BST", "Asia/Dhaka", "British Summer Time", "Europe/London"),
    (
        "AST",
        "America/Anchorage",
        "Atlantic Standard Time",
        "America/Halifax",
    ),
];

fn timezone_name(zone: &str) -> bool {
    let offset = zone
        .strip_prefix("UTC")
        .or_else(|| zone.strip_prefix("GMT"))
        .or_else(|| zone.strip_prefix("UT"))
        .unwrap_or(zone);
    if let Some(offset) = offset.strip_prefix(['+', '-']) {
        if !offset.bytes().all(|b| b.is_ascii_digit() || b == b':') {
            return false;
        }
        let (hour, minute, second) = match offset.len() {
            1 | 2 => (offset, "0", "0"),
            4 => (&offset[..2], &offset[2..], "0"),
            5 if offset.as_bytes()[2] == b':' => (&offset[..2], &offset[3..], "0"),
            6 => (&offset[..2], &offset[2..4], &offset[4..]),
            8 if offset.as_bytes()[2] == b':' && offset.as_bytes()[5] == b':' => {
                (&offset[..2], &offset[3..5], &offset[6..])
            }
            _ => return false,
        };
        return hour.parse::<u16>().is_ok_and(|hour| {
            minute.parse::<u16>().is_ok_and(|minute| {
                second.parse::<u16>().is_ok_and(|second| {
                    hour <= 18
                        && minute < 60
                        && second < 60
                        && (hour < 18 || minute == 0 && second == 0)
                })
            })
        });
    }
    let Some((area, places)) = zone.split_once('/') else {
        return ZONES_WITHOUT_AREA.contains(&zone);
    };
    // New places are added from time to time, so only the way they are written is checked.
    ZONE_AREAS.contains(&area)
        && places.split('/').all(|place| {
            place.starts_with(|c: char| c.is_ascii_uppercase())
                && place
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b))
        })
}

/// `one_field`: the name of the missing array is a plain field here.
pub(crate) fn removed_field(field: &str, one_field: bool) -> String {
    let shown = super::ast::named_field(field);
    let Some(name) = field.strip_suffix("[]").filter(|_| one_field) else {
        if field.contains("[]") {
            return format!(
                "{shown} is not available here; an earlier step removed it. No list of fields keeps a whole array, so read it before that step."
            );
        }
        return format!(
            "{shown} is not available here; an earlier step removed it. Keep it before that step, use the new name after rename, or recompute it before reading it."
        );
    };
    let name = super::ast::field(name);
    format!(
        "{shown} is not available here: {name} is one field, not an array. collect() writes one text, by default with a line break between the values. splitString(field={name}, by=\"\\n\", as={name}) makes an array of it."
    )
}

/// `concatArray` and `split` read `name[0]`, `name[1]` and so on, so a name with `[]` in it reads nothing.
fn bracketed_array(call: &Call) -> String {
    let effect = if call.name == "split" {
        "changes nothing"
    } else {
        "writes nothing"
    };
    let mut call = call.clone();
    let mut repair = String::new();
    let field = call
        .args
        .iter_mut()
        .find(|arg| arg.name.as_deref().is_none_or(|name| name == "field"));
    if let Some(value) = field.map(|arg| &mut arg.value)
        && let Some((array, member)) = catalog::static_field_name(value)
            .and_then(|name| name.split_once("[]"))
            .map(|(array, member)| (array.to_owned(), member.to_owned()))
        && !array.is_empty()
    {
        if member.is_empty() {
            *value = if array.contains('[') || super::ast::field(&array) != array {
                Value::String(array)
            } else {
                Value::Word(array)
            };
            repair = format!(" Write {}.", call.render());
        } else if member.starts_with('.') && !member.contains('[') {
            repair = format!(
                " Use split({}), then read {} in each row.",
                super::ast::field(&array),
                super::ast::field(&format!("{array}{member}"))
            );
        }
    }
    format!(
        "{}() takes the array name without brackets. With [] in the name it {effect}.{repair}",
        call.name
    )
}

/// The argument that takes an array name ending in `[]`.
fn suffixed_array_argument(function: &str) -> Option<&'static str> {
    match function {
        "array:contains" | "array:length" | "array:regex" => Some("array"),
        "array:sort"
        | "array:dedup"
        | "array:rename"
        | "matchAsArray"
        | "bitfield:extractFlagsAsArray" => Some("asArray"),
        _ => None,
    }
}

/// An array path as a query writes it, with backticks around special members.
fn array_path_spelling(path: &str) -> Option<String> {
    if path.contains('`') || super::ast::bare_array_path(path) {
        Some(path.to_owned())
    } else {
        super::ast::quote_array_members(path)
    }
}

pub(crate) fn suffixed_array_path(spelling: &str) -> Option<String> {
    let path = if let Some(name) = spelling.strip_suffix("[]`") {
        format!("{name}`[]")
    } else if spelling.ends_with("[]") {
        array_path_spelling(spelling)?
    } else {
        format!("{}[]", array_path_spelling(spelling)?)
    };
    super::ast::decoded_array_path(&path)?;
    Some(path)
}

pub(crate) fn valid_duration_literal(duration: &str) -> bool {
    duration.trim_end() == duration
        && super::plan::duration_millis(duration)
            .is_some_and(|millis| i64::try_from(millis).is_ok())
}

fn network_case(
    alternatives: &[Filter],
    field_name: &str,
    values: &[String],
    call: &str,
    negative: bool,
) -> Option<String> {
    let [value] = values else {
        return None;
    };
    let mut replaced = false;
    let branches = alternatives
        .iter()
        .map(|branch| {
            let (term, negated) = match branch {
                Filter::Not(term) => (term.as_ref(), true),
                other => (other, false),
            };
            if let Filter::Compare {
                field: name,
                op,
                value: Pattern::Text(text),
                ..
            } = term
                && field(name) == field_name
                && text == value
                && ((op == "!=") != negated) == negative
            {
                replaced = true;
                call.into()
            } else {
                branch.render()
            }
        })
        .collect::<Vec<_>>();
    (replaced && !alternatives.iter().any(Filter::has_call))
        .then(|| format!("case {{ {} }}", branches.join("; ")))
}

pub(super) fn valid_cidr_subnet(subnet: &str) -> bool {
    let subnet = subnet.trim();
    let (address, prefix) = subnet
        .split_once('/')
        .map_or((subnet, None), |(address, prefix)| (address, Some(prefix)));
    let maximum = if address.contains(':') {
        if address.contains('.') || address.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        128
    } else {
        // The decimal IPv4 form permits leading zeroes.
        let mut octets = address.split('.');
        if !(0..4).all(|_| {
            octets.next().is_some_and(|part| {
                !part.is_empty()
                    && part.bytes().all(|b| b.is_ascii_digit())
                    && part.parse::<u8>().is_ok()
            })
        }) || octets.next().is_some()
        {
            return false;
        }
        32
    };
    prefix.is_none_or(|prefix| {
        prefix
            .parse::<i32>()
            .is_ok_and(|bits| (0..=maximum).contains(&bits))
    })
}

fn argument_type_message(name: &str, kind: &str, value: &Value) -> String {
    if matches!(kind, "f" | "F") && numeric_literal(value).is_some() {
        return format!(
            "Argument '{name}' names a field that holds the value. Pass the field name."
        );
    }
    let expected = match kind {
        "f" => "one field name",
        "F" => "a field name or a list of field names",
        "A" => "a list of field names",
        "s" => "one text or numeric value",
        "S" | "s[]" => "a value or a list of values",
        "e" => "an expression",
        "p" => "a comparison or another expression that returns true or false",
        "e[]" => "an expression or a list of expressions",
        "d" => "a time span such as 5m",
        "v" => "a text, numeric, or true/false value",
        "P" => "a field name or a list of old and new field name pairs",
        "j" => "a whole number",
        "r" => "a regular expression in double quotes",
        "b" => "true or false",
        "n" => "a number",
        "i" => "a nonnegative whole number",
        "l" => "a nonnegative whole number or max",
        "a" => "a list",
        "y" => "a quoted array name ending in []",
        "z" => "a field or array name",
        "N" => "a number or a list of numbers",
        "B" => "a list of bit numbers and labels, such as [[0, \"enabled\"]]",
        "t" => "a time value",
        "R" => "a resource name or a query in braces",
        "u" => "a function call or a query in braces",
        "q" => "a query in braces",
        "Q" => "a named query",
        "Q[]" => "a list of named queries",
        "q[]" => "a list of queries in braces",
        "g" => "an aggregate call, an aggregate pipeline in braces, or a list of either",
        _ => "a different kind of value",
    };
    format!("Argument '{name}' requires {expected}.")
}

pub(super) fn argument_type(v: &Value, kind: &str) -> bool {
    if matches!(v, Value::Parameter(_))
        || matches!(
            v,
            Value::Call(_) | Value::Binary { .. } | Value::Unary { .. }
        ) && has_parameter(v)
    {
        return true;
    }
    if let Value::ArrayPath { spelling, .. } = v {
        return match kind {
            "y" => spelling.ends_with("[]"),
            "s" | "f" | "z" => true,
            _ => false,
        };
    }
    match kind {
        "e" => !matches!(
            v,
            Value::Query { .. } | Value::Parameter(_) | Value::Array(_)
        ),
        "f" => matches!(v,Value::String(s)|Value::Word(s)if super::plan::checked_field(s).is_ok()),
        "F" => argument_type(v, "f") || argument_type(v, "A"),
        "A" => matches!(v,Value::Array(xs)if xs.iter().all(|x|argument_type(x,"f"))),
        "s" => {
            matches!(v, Value::String(_) | Value::Word(_) | Value::Number(_))
                || numeric_literal(v).is_some()
        }
        "S" => {
            argument_type(v, "s")
                || matches!(v,Value::Array(xs)if xs.iter().all(|x|argument_type(x,"s")))
        }
        "s[]" => {
            argument_type(v, "s")
                || matches!(v,Value::Array(xs)if xs.iter().all(|x|argument_type(x,"s") || matches!(x, Value::Bool(_)) || matches!(x, Value::Unary { op, value } if op == "-" && matches!(value.as_ref(), Value::Number(_)))))
        }
        "d" => v.text().is_some_and(super::plan::duration),
        "p" => argument_type(v, "e"),
        "e[]" => v.items().iter().all(|x| argument_type(x, "e")),
        "v" => {
            matches!(
                v,
                Value::String(_) | Value::Word(_) | Value::Number(_) | Value::Bool(_)
            ) || matches!(v,Value::Unary{op,value} if op=="-" && matches!(value.as_ref(),Value::Number(_)))
        }
        "P" => {
            argument_type(v, "f")
                || matches!(v,Value::Array(xs) if xs.iter().all(|x| matches!(x, Value::Parameter(_)) || matches!(x,Value::Array(pair) if pair.len()==2 && pair.iter().all(|x| argument_type(x,"f")))))
        }
        "j" => v.signed_integer().is_some(),
        "r" => argument_type(v, "s"),
        "b" => v.boolean().is_some(),
        "n" => {
            numeric_literal(v).is_some()
                || matches!(v, Value::String(text) if quoted_number(text).is_some())
        }
        "i" => v.unsigned_integer().is_some(),
        "l" => argument_type(v, "i") || matches!(v,Value::Word(s)|Value::String(s)if s=="max"),
        "a" => matches!(v, Value::Array(_)),
        "y" => {
            matches!(v,Value::String(s)|Value::Word(s) if s.ends_with("[]") && super::ast::bare_array_path(s))
        }
        "z" => {
            matches!(v, Value::String(s) | Value::Word(s) if super::ast::bare_array_path(s))
        }
        "N" => v.items().iter().all(|x| argument_type(x, "n")),
        "B" => {
            matches!(v, Value::Array(xs) if xs.iter().all(|x| matches!(x, Value::Parameter(_)) || matches!(x, Value::Array(pair) if pair.len() == 2 && (matches!(pair[0], Value::Parameter(_)) || pair[0].signed_integer().is_some_and(|n| (0..64).contains(&n))) && argument_type(&pair[1], "s"))))
        }
        "t" => {
            matches!(v, Value::String(_) | Value::Word(_) | Value::Number(_))
                || matches!(v, Value::Unary { op, value } if matches!(op.as_str(), "+" | "-") && matches!(value.as_ref(), Value::Number(_) | Value::Word(_)))
        }
        "R" => argument_type(v, "q") || argument_type(v, "s"),
        "u" => matches!(v, Value::Call(_)) || argument_type(v, "q"),
        "q" => matches!(v, Value::Query { label: None, attributes, .. } if attributes.is_empty()),
        "Q" => matches!(v, Value::Query { label: Some(_), .. }),
        "Q[]" => v.items().iter().all(|x| argument_type(x, "Q")),
        "q[]" => v.items().iter().all(|x| argument_type(x, "q")),
        "g" => {
            matches!(v, Value::Call(_) | Value::Query { label: None, .. })
                || matches!(v, Value::Array(xs) if xs.iter().all(|x| argument_type(x, "g")))
        }
        _ => false,
    }
}
fn arg_fields(v: Option<&Value>) -> BTreeSet<String> {
    v.map(catalog::fields).unwrap_or_default()
}
/// Resolve the wildcard against concrete reads while the preceding projection is still
/// available. Keeping the raw pattern instead would let a later '*' restore lost fields.
fn expand_projection(
    mut selected: BTreeSet<String>,
    available: Option<&BTreeSet<String>>,
    names: &catalog::ProjectionNames<'_>,
) -> BTreeSet<String> {
    let patterns: Vec<_> = selected
        .extract_if(.., |f| f.contains(['*', '?']))
        .collect();
    if patterns.is_empty() {
        return selected;
    }
    if patterns.iter().any(|p| p == "*")
        && let Some(fields) = available
    {
        return fields.clone();
    }
    let Some(names) = names.get() else {
        return available
            .cloned()
            .unwrap_or_else(|| BTreeSet::from(["*".into()]));
    };
    let matches = |field: &str| {
        patterns
            .iter()
            .any(|p| catalog::projection_matches(p, field))
    };
    if let Some(fields) = available {
        selected.extend(
            fields
                .iter()
                .filter(|f| !f.contains(['*', '?']) && matches(f))
                .cloned(),
        );
        if !fields
            .iter()
            .any(|f| f.contains("[]") || f.contains(['*', '?']))
        {
            return selected;
        }
    }
    for name in names {
        if matches(name)
            && available.is_none_or(|fields| {
                element_of(fields, name)
                    || fields
                        .iter()
                        .any(|f| f.contains(['*', '?']) && catalog::projection_matches(f, name))
            })
        {
            selected.insert(name.into());
        }
    }
    selected
}
/// The fields a resolved `select` call names with literal field names, or `None`.
fn literal_selection(call: &Call) -> Option<BTreeSet<String>> {
    let resolved = catalog::resolve(call)
        .filter(|resolved| resolved.function.name == "select" && resolved.diagnostics.is_empty())?;
    let fields = resolved.arguments.get("fields").copied()?;
    let literal = |value: &Value| matches!(value, Value::String(_) | Value::Word(_));
    let literal = match fields {
        Value::Array(values) => values.iter().all(literal),
        value => literal(value),
    };
    (literal && argument_type(fields, "F")).then(|| catalog::fields(fields))
}
fn bare_format_field_count(mut format: &str) -> Option<usize> {
    let digits = |text: &str| text.bytes().take_while(u8::is_ascii_digit).count();
    let exceeds = |digits: &str, max: u32| {
        !digits.is_empty() && !digits.parse::<u32>().is_ok_and(|number| number <= max)
    };
    let mut fields = 0;
    while let Some((_, directive)) = format.split_once('%') {
        let (width, rest) = directive.split_at(digits(directive));
        let rest = rest
            .strip_prefix('.')
            .map_or(rest, |rest| &rest[digits(rest)..]);
        let rest = rest.strip_prefix('h').unwrap_or(rest);
        let mut specifier = rest.chars();
        let kind = specifier.next()?;
        if exceeds(width, 1_048_576) {
            return None;
        }
        match kind {
            '%' | 'n' => {}
            't' | 'T'
                if specifier.next().is_some_and(|modifier| {
                    modifier != 'h'
                        && u8::try_from(modifier)
                            .is_ok_and(|code| TIME_FORMAT_MODIFIERS.contains(&code))
                }) =>
            {
                fields += 1
            }
            code if u8::try_from(code).is_ok_and(|code| FORMAT_CONVERSIONS.contains(&code)) => {
                fields += 1;
            }
            _ => return None,
        }
        format = specifier.as_str();
    }
    Some(fields)
}

fn bucket_span_millis(value: &str) -> Option<u128> {
    super::plan::duration_millis(value)
        .filter(|millis| *millis > 0)
        .map(u128::from)
}

fn chart_duration(millis: u128) -> String {
    for (unit, divisor) in [
        ("week", 604_800_000),
        ("day", 86_400_000),
        ("hour", 3_600_000),
        ("minute", 60_000),
        ("second", 1_000),
        ("millisecond", 1),
    ] {
        if millis.is_multiple_of(divisor) {
            let n = millis / divisor;
            return format!("{n} {unit}{}", if n == 1 { "" } else { "s" });
        }
    }
    unreachable!("milliseconds are always a whole number")
}

fn usual_bucket_span(window: u128, floor: u128) -> String {
    let minimum = window
        .div_ceil(1500)
        .max(if floor <= window { floor } else { 1 });
    [
        "1ms", "5ms", "10ms", "20ms", "50ms", "100ms", "200ms", "500ms", "1s", "2s", "3s", "5s",
        "10s", "15s", "20s", "30s", "1m", "2m", "3m", "5m", "10m", "15m", "30m", "1h", "2h", "3h",
        "6h", "12h", "1d", "2d", "1w",
    ]
    .into_iter()
    .find(|span| bucket_span_millis(span).is_some_and(|ms| (minimum..=window).contains(&ms)))
    .map_or_else(|| format!("{minimum}ms"), str::to_owned)
}

/// Exact decimal comparison, without floating point, of `[0-9]+(\.[0-9]+)?` and an optional
/// B, KB or KiB unit against 1 byte through 1 KiB.
fn series_memlimit_in_range(value: &str) -> bool {
    let end = value
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(value.len());
    let (number, unit) = value.split_at(end);
    let multiplier: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "kb" => 1000,
        "kib" => 1024,
        _ => return false,
    };
    let (whole, fraction) = number.split_once('.').unwrap_or((number, "0"));
    if whole.is_empty() || fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    // Multiply the fraction by the unit right to left; the carry stays below the multiplier.
    let (mut carry, mut remainder) = (0, false);
    for digit in fraction.bytes().rev() {
        let product = u64::from(digit - b'0') * multiplier + carry;
        remainder |= !product.is_multiple_of(10);
        carry = product / 10;
    }
    let Some(bytes) = whole
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(multiplier))
        .and_then(|n| n.checked_add(carry))
    else {
        return false;
    };
    (1..=if remainder { 1023 } else { 1024 }).contains(&bytes)
}
fn costly_raw_pattern(pattern: &Pattern) -> bool {
    matches!(pattern, Pattern::Regex { .. })
        || matches!(pattern, Pattern::Text(text) if text.contains('*') && text.chars().any(|character| character != '*'))
}

fn raw_scan_field(name: &str, args: &BTreeMap<String, &Value>) -> bool {
    let fields = args.get("field").map(|value| catalog::fields(value));
    fields.is_none_or(|fields| {
        fields.contains("@rawstring")
            || fields.contains("*")
            || (name == "wildcard" && fields.is_empty())
    })
}

fn narrowing_call(call: &Call) -> bool {
    let Some(resolved) = catalog::resolve(call) else {
        return false;
    };
    if resolved.function.resolved_effect(&resolved.arguments) != Effect::Filter {
        return false;
    }
    let field = resolved
        .arguments
        .get("field")
        .map(|value| catalog::fields(value));
    if field.is_none_or(|fields| {
        fields.is_empty() || fields.contains("@rawstring") || fields.contains("*")
    }) {
        return false;
    }
    match resolved.function.name {
        "in" => resolved
            .arguments
            .get("values")
            .and_then(|v| v.string_array())
            .is_some_and(|values| !values.is_empty()),
        "regex" => resolved
            .arguments
            .get("regex")
            .and_then(|value| value.text())
            .is_some_and(|pattern| !matches!(pattern, "" | ".*" | ".+")),
        "wildcard" => resolved
            .arguments
            .get("pattern")
            .and_then(|value| value.text())
            .is_some_and(|pattern| pattern.chars().any(|character| character != '*')),
        _ => false,
    }
}

fn narrowing_filter(filter: &Filter) -> bool {
    match filter {
        Filter::Compare {
            field, op, value, ..
        } => {
            field != "@rawstring"
                && matches!(op.as_str(), "=" | ">" | ">=" | "<" | "<=")
                && match value {
                    Pattern::Text(text) => text.chars().any(|character| character != '*'),
                    Pattern::Predicate { .. } => true,
                    Pattern::Regex { pattern, .. } => !matches!(pattern.as_str(), "" | ".*" | ".+"),
                    _ => false,
                }
        }
        Filter::And(filters) => filters.iter().any(narrowing_filter),
        Filter::Or(filters) => !filters.is_empty() && filters.iter().all(narrowing_filter),
        Filter::Call(call) => narrowing_call(call),
        _ => false,
    }
}

/// Collects the compared fields; false when the filter holds anything but field comparisons.
fn compared_fields<'a>(filter: &'a Filter, fields: &mut Vec<&'a str>) -> bool {
    match filter {
        Filter::Compare { field, .. } => {
            fields.push(field);
            true
        }
        Filter::And(filters) | Filter::Or(filters) => {
            filters.iter().all(|filter| compared_fields(filter, fields))
        }
        Filter::Not(filter) => compared_fields(filter, fields),
        _ => false,
    }
}

/// The last step that can add rows or change one of `keys`, with the names of the keys there. The
/// steps behind it filter, order, cap, rename or copy, or write other fields. A key with a fixed
/// text separates no rows, so it is left out.
fn closing_step(pipeline: &Pipeline, keys: &BTreeSet<String>) -> Option<(usize, BTreeSet<String>)> {
    fn renamed(call: &Call, keys: &mut BTreeSet<String>) -> bool {
        let Some(resolved) = catalog::resolve(call).filter(|r| r.function.name == "rename") else {
            return false;
        };
        for (old, new) in (catalog::rename_bindings(&resolved.arguments).into_iter()).rev() {
            if keys.remove(new) {
                keys.insert(old.into());
            }
        }
        true
    }
    let mut keys = keys.clone();
    for (index, step) in pipeline.steps.iter().enumerate().rev() {
        let followed = match step {
            Step::Assign { field, value } if keys.contains(field) => match value {
                Value::Word(source) => {
                    keys.remove(field);
                    keys.insert(source.clone());
                    true
                }
                Value::String(_) | Value::Number(_) | Value::Bool(_) => keys.remove(field),
                _ => catalog::aliased_call(field, value)
                    .is_some_and(|call| renamed(&call, &mut keys)),
            },
            Step::Call(call) => renamed(call, &mut keys),
            _ => false,
        };
        if !followed
            && !is_call(step, &["select", "head", "tail", "sort", "table"])
            && !(passes_rows_through(step)
                && adds_no_rows(step)
                && keys.iter().all(|key| leaves_value(step, key)))
        {
            return Some((index, keys));
        }
    }
    None
}

/// Outputs of a closing `groupBy()` that are equal in every row of one key. A nested `groupBy()`
/// returns several rows for a key and repeats the outputs of each outer level in all of them.
fn repeated_outputs(pipeline: &Pipeline, keys: &BTreeSet<String>) -> BTreeSet<String> {
    fn collect(call: &Call, keys: &BTreeSet<String>, outputs: &mut BTreeSet<String>) {
        let Some(resolved) = catalog::resolve(call).filter(|r| r.function.name == "groupBy") else {
            return;
        };
        let args = &resolved.arguments;
        if !args
            .get("field")
            .is_some_and(|fields| catalog::fields(fields).is_subset(keys))
        {
            return;
        }
        let Some(functions) = args.get("function") else {
            outputs.insert("_count".into());
            return;
        };
        for function in functions.items() {
            let Value::Call(inner) = function else {
                continue;
            };
            if single_aggregate(function) {
                outputs.extend(
                    catalog::aggregate_outputs(inner)
                        .into_iter()
                        .flat_map(|o| o.0),
                );
            } else {
                collect(inner, keys, outputs);
            }
        }
    }
    let mut outputs = BTreeSet::new();
    if let Some((index, keys)) = closing_step(pipeline, keys)
        && let Step::Call(call) = &pipeline.steps[index]
        && let Some(ambiguous) = catalog::grouped_overwrites(call)
        && catalog::aggregate_outputs(call).is_some_and(|(all, _)| keys.is_subset(&all))
    {
        collect(call, &keys, &mut outputs);
        outputs.retain(|output| {
            !ambiguous.contains(output)
                && (pipeline.steps[index + 1..].iter()).all(|step| leaves_value(step, output))
        });
    }
    outputs
}

fn subquery_one_row_per_key(pipeline: &Pipeline, keys: &BTreeSet<String>) -> bool {
    fn included(function: &Value) -> BTreeSet<String> {
        match function {
            Value::Call(call) => catalog::resolve(call)
                .filter(|r| matches!(r.function.name, "selectFromMax" | "selectFromMin"))
                .and_then(|r| r.arguments.get("include").map(|v| catalog::fields(v)))
                .unwrap_or_default(),
            Value::Array(functions) => functions.iter().flat_map(included).collect(),
            _ => BTreeSet::new(),
        }
    }
    let rows = pipeline_row_effect(&pipeline.steps, None).bound;
    if bounded_single(pipeline, false) || rows.is_some_and(|rows| rows <= 1) {
        return true;
    }
    let Some((index, keys)) = closing_step(pipeline, keys) else {
        return false;
    };
    let Step::Call(call) = &pipeline.steps[index] else {
        return false;
    };
    catalog::resolve(call).is_some_and(|resolved| {
        let groups = resolved.arguments.get("field").map(|f| catalog::fields(f));
        resolved.function.name == "groupBy"
            && groups.as_ref().is_some_and(|groups| {
                let rest = &keys - groups;
                groups.is_subset(&keys)
                    && catalog::grouped_overwrites(call)
                        .is_some_and(|outputs| outputs.is_disjoint(groups))
                    && match resolved.arguments.get("function") {
                        None => rest.is_empty(),
                        Some(f) => single_aggregate(f) && rest.is_subset(&included(f)),
                    }
            })
    })
}

fn ordered_comparison_after(mut joined: BTreeSet<String>, steps: &[Step]) -> Option<String> {
    fn ordered(op: &str) -> bool {
        matches!(op, "<" | "<=" | ">" | ">=")
    }
    fn literal_source<'a>(args: &BTreeMap<String, &'a Value>) -> Option<&'a String> {
        match args.get("source") {
            Some(Value::String(source)) => Some(source),
            _ => None,
        }
    }
    fn joined_word<'a>(value: &'a Value, joined: &BTreeSet<String>) -> Option<&'a String> {
        match value {
            Value::Word(field) => joined.contains(field).then_some(field),
            Value::Binary { left, right, .. } => {
                joined_word(left, joined).or_else(|| joined_word(right, joined))
            }
            Value::Unary { value, .. } => joined_word(value, joined),
            Value::Call(call) if call.name.eq_ignore_ascii_case("getField") => {
                let resolved = catalog::resolve(call)?;
                literal_source(&resolved.arguments).filter(|field| joined.contains(*field))
            }
            Value::Call(call) => call.args.iter().find_map(|a| joined_word(&a.value, joined)),
            Value::Array(values) => values.iter().find_map(|v| joined_word(v, joined)),
            _ => None,
        }
    }
    fn compared<'a>(value: &'a Value, joined: &BTreeSet<String>) -> Option<&'a String> {
        match value {
            Value::Binary { op, .. } if ordered(op) => joined_word(value, joined),
            Value::Binary { left, right, .. } => {
                compared(left, joined).or_else(|| compared(right, joined))
            }
            Value::Unary { value, .. } => compared(value, joined),
            _ => None,
        }
    }
    fn tested<'a>(call: &'a Call, joined: &BTreeSet<String>) -> Option<&'a String> {
        call.name
            .eq_ignore_ascii_case("test")
            .then(|| call.args.iter().find_map(|a| compared(&a.value, joined)))
            .flatten()
    }
    fn filtered<'a>(filter: &'a Filter, joined: &BTreeSet<String>) -> Option<&'a String> {
        match filter {
            Filter::Compare { field, op, .. } => {
                (ordered(op) && joined.contains(field)).then_some(field)
            }
            Filter::And(filters) | Filter::Or(filters) => {
                filters.iter().find_map(|f| filtered(f, joined))
            }
            Filter::Not(filter) => filtered(filter, joined),
            Filter::Call(call) => tested(call, joined),
            _ => None,
        }
    }
    fn assign(field: &str, value: &Value, joined: &mut BTreeSet<String>) {
        if joined_word(value, joined).is_some() {
            joined.insert(field.into());
        } else {
            joined.remove(field);
        }
    }
    fn transform(call: &Call, joined: &mut BTreeSet<String>) -> Option<()> {
        if !row_preserving_transform(call) || call.args.iter().any(|arg| has_parameter(&arg.value))
        {
            return None;
        }
        let resolved = catalog::resolve(call)?;
        let args = &resolved.arguments;
        match resolved.function.name {
            "eval" => {
                for (field, value) in &resolved.ordered {
                    assign(field, value, joined);
                }
            }
            "default" => {}
            "getField" => {
                let copy = literal_source(args).is_some_and(|source| joined.contains(source));
                let output = resolved.function.default_output(args)?;
                if copy {
                    joined.insert(output);
                } else {
                    joined.remove(&output);
                }
            }
            "drop" => {
                let drops = catalog::Drops::new(args);
                joined.retain(|field| drops.takes(field) == Some(false));
            }
            "rename" => {
                for (old, new) in catalog::rename_bindings(args) {
                    if old != new {
                        joined.remove(old);
                        joined.remove(new);
                    }
                }
            }
            "select" => {
                let fields = catalog::static_field_list(args.get("fields")?)?;
                joined.retain(|field| {
                    field == catalog::SELECT_IMPLICIT_TIMESTAMP
                        || fields
                            .iter()
                            .any(|name| catalog::projection_matches(name, field))
                });
            }
            "array:drop" => {
                let array = args.get("array")?.text()?;
                joined.retain(|field| !crate::app::array_drop_matches(array, field));
            }
            "array:rename" => {
                let path = |name: &str| format!("{}[]", name.trim_end_matches("[]"));
                let array = path(args.get("array")?.text()?);
                let alias = args.get("asArray").and_then(|value| value.text()).map(path);
                joined.retain(|field| {
                    !crate::app::field_change_covers(&array, field)
                        && !alias
                            .as_ref()
                            .is_some_and(|name| crate::app::field_change_covers(name, field))
                });
            }
            "lowercase"
                if args
                    .get("include")
                    .and_then(|value| value.text())
                    .is_some_and(|mode| matches!(mode, "fields" | "both")) =>
            {
                return None;
            }
            "lowercase" => {}
            _ => {
                let writes = catalog::output_writes(call).filter(|writes| {
                    writes.dynamic_prefix.is_none() && !writes.fields.is_empty()
                })?;
                let copy = resolved.ordered.iter().any(|(name, value)| {
                    match resolved.function.argument_role(name) {
                        catalog::ArgumentRole::InputField => {
                            !catalog::fields(value).is_disjoint(joined)
                        }
                        catalog::ArgumentRole::Expression => joined_word(value, joined).is_some(),
                        _ => false,
                    }
                });
                // Replacing an included field ends tracking for its original value. An
                // additional output that reads an included value carries it forward.
                let copies = copy.then(|| &writes.fields - joined);
                joined.retain(|field| {
                    !writes
                        .fields
                        .iter()
                        .any(|output| crate::app::array_covers(output, field))
                });
                joined.extend(copies.into_iter().flatten());
            }
        }
        Some(())
    }
    /// The first comparison of a joined field in `steps`. `joined` ends with the fields that
    /// still hold a joined value after them.
    fn follow(steps: &[Step], joined: &mut BTreeSet<String>) -> Option<String> {
        for step in steps {
            let compared = match step {
                Step::Filter(filter) => filtered(filter, joined),
                Step::Call(call) => tested(call, joined),
                _ => None,
            };
            if let Some(field) = compared {
                return Some(field.clone());
            }
            let followed = match step {
                Step::Filter(filter) => {
                    for pattern in positive_regexes(filter) {
                        for capture in regex_guaranteed_captures(pattern) {
                            joined.remove(&capture);
                        }
                    }
                    Some(())
                }
                Step::Call(call) if call.name.eq_ignore_ascii_case("test") => Some(()),
                Step::Assign { field, value } if matches!(value, Value::Call(_)) => {
                    catalog::aliased_call(field, value).and_then(|call| transform(&call, joined))
                }
                Step::Assign { field, value } => {
                    assign(field, value, joined);
                    Some(())
                }
                Step::Call(call) => transform(call, joined),
                Step::Case(_) | Step::Match { .. } => {
                    let mut after: Option<BTreeSet<String>> = None;
                    for branch in step_branches(step) {
                        let mut left = joined.clone();
                        if let Some(field) = follow(&branch.steps, &mut left) {
                            return Some(field);
                        }
                        after = Some(after.map_or_else(|| left.clone(), |kept| &kept & &left));
                    }
                    *joined = after.unwrap_or_default();
                    Some(())
                }
                Step::Link { .. } => None,
            };
            if followed.is_none() {
                joined.retain(|field| leaves_value(step, field));
            }
        }
        None
    }
    follow(steps, &mut joined)
}

fn has_process_key(keys: &BTreeSet<String>) -> bool {
    keys.iter().any(|key| {
        let mut parts = key.rsplit('.');
        let last = parts.next().unwrap_or_default();
        last.eq_ignore_ascii_case("ProcessGuid")
            || last.eq_ignore_ascii_case("TargetProcessId")
            || last.eq_ignore_ascii_case("entity_id")
                && parts
                    .next()
                    .is_some_and(|part| part.eq_ignore_ascii_case("process"))
    })
}

fn joined_comparison(args: &BTreeMap<String, &Value>, steps: &[Step]) -> Option<(String, bool)> {
    let keys = catalog::fields(args.get("key").or(args.get("field"))?);
    if args.contains_key("max") {
        return None;
    }
    let mut joined = &catalog::fields(args.get("include")?) - &keys;
    if let Some(Value::Query { pipeline, .. }) = args.get("query") {
        if subquery_one_row_per_key(pipeline, &keys) {
            return None;
        }
        joined = &joined - &repeated_outputs(pipeline, &keys);
    }
    ordered_comparison_after(joined, steps).map(|field| (field, has_process_key(&keys)))
}

const MAX_MATCH_NROWS: u64 = 500;
const REGEX_ESCAPE_LETTERS: &str = "wWsSdDbBtnrfvVaeHhRZ";

enum MatchRowCap {
    Default,
    Max,
    Limit(u64),
    Parameter,
    Invalid,
}

fn match_row_cap(args: &BTreeMap<String, &Value>) -> MatchRowCap {
    match args.get("nrows") {
        None => MatchRowCap::Default,
        Some(v) if has_parameter(v) => MatchRowCap::Parameter,
        Some(v) if v.text() == Some("max") => MatchRowCap::Max,
        Some(v) => match v.unsigned_integer() {
            Some(n) if (1..=MAX_MATCH_NROWS).contains(&n) => MatchRowCap::Limit(n),
            _ => MatchRowCap::Invalid,
        },
    }
}

fn match_nrows_warning(
    table: &str,
    field: &str,
    args: &BTreeMap<String, &Value>,
    process_key: bool,
) -> Option<(String, bool)> {
    let suffix = "Aggregate the table to one row per key or use correlate() for time-bounded event matching.";
    match match_row_cap(args) {
        MatchRowCap::Default if process_key => Some((
            format!(
                "match keeps one matching row per process key from defineTable '{table}' before comparing {field}. One row per process is suitable for its start or end event. Set nrows=N to keep multiple events per process."
            ),
            false,
        )),
        MatchRowCap::Default => Some((
            format!(
                "match keeps at most 1 row per key from defineTable '{table}' (default nrows=1; maximum {MAX_MATCH_NROWS} with nrows=max), so the later comparison of {field} may miss matches when a key has multiple rows. Set nrows=max (or nrows=<N>), aggregate the table to one row per key with groupBy(...) when one summary value per key suffices, or use correlate() for time-bounded event matching."
            ),
            true,
        )),
        MatchRowCap::Parameter => Some((
            format!(
                "match caps matched rows per event (up to {MAX_MATCH_NROWS}) from defineTable '{table}', so the later comparison of {field} can miss matches when a key exceeds nrows. {suffix}"
            ),
            false,
        )),
        MatchRowCap::Max => Some((
            format!(
                "match with nrows=max keeps at most {MAX_MATCH_NROWS} rows per event from defineTable '{table}', so the later comparison of {field} can silently miss matches when a key has more than {MAX_MATCH_NROWS} rows. {suffix}"
            ),
            false,
        )),
        MatchRowCap::Limit(n) => {
            let rows_word = if n == 1 { "row" } else { "rows" };
            Some((
                format!(
                    "match with nrows={n} keeps at most {n} {rows_word} per event from defineTable '{table}', so the later comparison of {field} can silently miss matches when a key has more than {n} {rows_word}. {suffix}"
                ),
                false,
            ))
        }
        MatchRowCap::Invalid => None,
    }
}

fn table_row_bound(pipeline: &Pipeline) -> Option<u64> {
    if bounded_single(pipeline, false) {
        return Some(1);
    }
    let mut bound: Option<u64> = None;
    for original_step in &pipeline.steps {
        let semantic_step = original_step.semantic();
        match semantic_step.as_ref() {
            Step::Call(call) => {
                let resolved = catalog::resolve(call)?;
                let args = &resolved.arguments;
                match resolved.function.name {
                    "count" | "sum" | "avg" | "min" | "max" | "selectFromMax" | "selectFromMin"
                    | "selectLast" | "array:union" | "array:intersection" | "callFunction"
                    | "counterAsRate" | "linReg" | "percentage" | "percentile" | "range"
                    | "stdDev" => bound = Some(1),
                    "collect" => {
                        bound = (args.get("multival").and_then(|v| v.boolean()) != Some(false))
                            .then_some(1);
                    }
                    "stats" | "array:reduceAll" => {
                        bound = args
                            .get("function")
                            .is_none_or(|v| single_aggregate(v))
                            .then_some(1);
                    }
                    "head" | "tail" | "sort" | "table" => {
                        if let Some(n) = args.get("limit").and_then(|v| v.unsigned_integer())
                            && n > 0
                        {
                            bound = Some(bound.map_or(n, |prev| prev.min(n)));
                        }
                    }
                    "join" => {
                        if !args
                            .get("max")
                            .is_none_or(|v| v.unsigned_integer() == Some(1))
                        {
                            bound = None;
                        }
                    }
                    "match" => {
                        if !args
                            .get("nrows")
                            .is_none_or(|v| v.unsigned_integer() == Some(1))
                        {
                            bound = None;
                        }
                    }
                    "split" => bound = None,
                    "regex" if regex_may_repeat(args) => bound = None,
                    _ if matches!(
                        resolved.function.resolved_effect(args),
                        Effect::Aggregate | Effect::Source | Effect::Correlation
                    ) =>
                    {
                        bound = None;
                    }
                    _ => {}
                }
            }
            Step::Assign { value, .. } if catalog::assigned_aggregate(value).is_some() => {
                bound = single_aggregate(value).then_some(1);
            }
            Step::Filter(filter) if repeating_regex_filter(filter) => bound = None,
            Step::Case(_) | Step::Match { .. } => bound = None,
            _ => {}
        }
    }
    bound
}

fn matched_comparison(
    args: &BTreeMap<String, &Value>,
    table_columns: Option<&BTreeSet<String>>,
    table_query: &Pipeline,
    steps: &[Step],
) -> Option<(String, bool)> {
    let cap = match_row_cap(args);
    let effective_limit = match cap {
        MatchRowCap::Invalid => return None,
        MatchRowCap::Default => Some(1),
        MatchRowCap::Max => Some(MAX_MATCH_NROWS),
        MatchRowCap::Limit(n) => Some(n),
        MatchRowCap::Parameter => None,
    };
    if let Some(bound) = table_row_bound(table_query)
        && (bound <= 1 || effective_limit.is_some_and(|limit| bound <= limit))
    {
        return None;
    }
    let keys = catalog::fields(args.get("column").or_else(|| args.get("field"))?);
    let exact_match = args.get("ignoreCase").and_then(|v| v.boolean()) != Some(true)
        && args.get("glob").and_then(|v| v.boolean()) != Some(true)
        && args
            .get("mode")
            .and_then(|v| v.text())
            .is_none_or(|m| m.eq_ignore_ascii_case("string"));
    let mut imported = &catalog::imported_fields("match", args, table_columns)? - &keys;
    if exact_match {
        if subquery_one_row_per_key(table_query, &keys) {
            return None;
        }
        imported = &imported - &repeated_outputs(table_query, &keys);
    }
    ordered_comparison_after(imported, steps).map(|field| (field, has_process_key(&keys)))
}

fn present_after_assign(value: &Value, present: &BTreeSet<String>) -> bool {
    matches!(value, Value::String(_) | Value::Number(_) | Value::Bool(_))
        || matches!(value, Value::Word(src) if present.contains(src))
}

fn rename_present(args: &BTreeMap<String, &Value>, present: &mut BTreeSet<String>) {
    for (old, new) in catalog::rename_bindings(args) {
        if present.remove(old) {
            present.insert(new.into());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RequiredValue<'a> {
    Absent,
    Present,
    Exact(&'a str),
}

/// A comparison with a number, as the query writes it.
#[derive(Clone, Copy)]
struct Limit<'a> {
    op: &'a str,
    text: &'a str,
    number: f64,
}

impl<'a> Limit<'a> {
    fn new(op: &'a str, text: &'a str) -> Option<Self> {
        let number = text
            .parse()
            .ok()
            .filter(|number: &f64| number.is_finite())?;
        Some(Self { op, text, number })
    }

    fn strict(&self) -> bool {
        matches!(self.op, "<" | ">")
    }
}

/// What earlier filters require of a field.
#[derive(Default)]
struct Required<'a> {
    value: Option<RequiredValue<'a>>,
    /// The highest lower limit and the lowest upper limit. An equal number is both.
    limits: [Option<Limit<'a>>; 2],
}

impl<'a> Required<'a> {
    /// Adds a limit, or returns an earlier one that no number meets together with it. Two long
    /// numbers can be different and still round to the same one. They leave the answer open.
    fn narrow(&mut self, next: Limit<'a>) -> Option<Limit<'a>> {
        for (side, sign, opposite) in [(0, 1.0, '<'), (1, -1.0, '>')] {
            if next.op.starts_with(opposite) {
                continue;
            }
            let beyond = |other: &Limit| sign * next.number > sign * other.number;
            if let Some(other) = self.limits[1 - side].filter(|other| {
                beyond(other) || next.text == other.text && (next.strict() || other.strict())
            }) {
                return Some(other);
            }
            if self.limits[side]
                .is_none_or(|prior| beyond(&prior) || next.number == prior.number && next.strict())
            {
                self.limits[side] = Some(next);
            }
        }
        None
    }
}

fn scalar_comparison(filter: &Filter) -> Option<(&str, &str, bool)> {
    let (filter, negated) = match filter {
        Filter::Not(inner) => (inner.as_ref(), true),
        _ => (filter, false),
    };
    let Filter::Compare {
        field,
        op,
        value: Pattern::Text(text),
        parameterized: false,
    } = filter
    else {
        return None;
    };
    if !matches!(op.as_str(), "=" | "!=") || field.contains(['[', ']']) {
        return None;
    }
    Some((field, text, (op == "=") != negated))
}

pub(super) fn exact_filter_value(text: &str) -> bool {
    !text.contains(['*', '?'])
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum TextPattern {
    Network,
    Regex,
    QuotedRegex,
}

pub(crate) fn sampled_text_pattern(text: &str) -> Option<TextPattern> {
    text_pattern(text)
        .or_else(|| quoted_patterns::intent(text, false).map(|_| TextPattern::QuotedRegex))
}

fn network_prefix(text: &str) -> Option<(std::net::IpAddr, u8)> {
    let (address, bits) = text.split_once('/')?;
    if !bits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (address, bits) = (
        address.parse::<std::net::IpAddr>().ok()?,
        bits.parse().ok()?,
    );
    (bits <= if address.is_ipv4() { 32 } else { 128 }).then_some((address, bits))
}

/// Whether `text` is the prefix of one network: not of every address, as in `0.0.0.0/0`, and not
/// a host with its prefix length, as in `192.168.1.10/24`.
fn network_of_addresses(text: &str) -> bool {
    network_prefix(text).is_some_and(|(address, bits)| {
        let host = match address {
            std::net::IpAddr::V4(a) => u32::MAX
                .checked_shr(bits.into())
                .is_some_and(|mask| a.to_bits() & mask != 0),
            std::net::IpAddr::V6(a) => u128::MAX
                .checked_shr(bits.into())
                .is_some_and(|mask| a.to_bits() & mask != 0),
        };
        bits > 0 && !host
    })
}

pub(super) fn separated_field_words(name: &str) -> String {
    let mut spaced = String::with_capacity(name.len() + 8);
    let mut previous = ' ';
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        let next_is_lowercase = chars.peek().is_some_and(char::is_ascii_lowercase);
        if c.is_ascii_uppercase()
            && (previous.is_ascii_lowercase() || previous.is_ascii_uppercase() && next_is_lowercase)
        {
            spaced.push(' ');
        }
        spaced.push(if c.is_ascii_alphabetic() {
            c.to_ascii_lowercase()
        } else {
            ' '
        });
        previous = c;
    }
    spaced
}

/// Whether the last word of a field name says that the field holds one address, as in `src_ip`,
/// `RemoteAddressIP4` and `sourceIPAddress`, and no word says that it holds a network, as in `cidrIp`.
fn names_an_address(name: &str) -> bool {
    let name = name.replace("IPv", "Ipv");
    let spaced = separated_field_words(&name);
    let words: Vec<_> = spaced.split_whitespace().collect();
    let holds_network = |word: &&str| {
        matches!(
            word.strip_suffix('s').unwrap_or(word),
            "cidr"
                | "subnet"
                | "net"
                | "network"
                | "prefix"
                | "range"
                | "block"
                | "route"
                | "mask"
                | "acl"
        )
    };
    matches!(
        words.last(),
        Some(&("ip" | "ipv" | "aip" | "addr" | "address"))
    ) && !words.iter().any(holds_network)
}

/// Whether the text between two slashes has syntax that only a regex has. Directories and routes
/// such as `/mnt/d`, `/$metadata/`, `/(admin)/` and `/[id]/` have none.
fn has_regex_syntax(pattern: &str) -> bool {
    let placeholder = pattern
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .is_some_and(|inner| !inner.contains(['[', ']']));
    let (mut escaped, mut groups) = (false, 0);
    let mut chars = pattern.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        let next = chars.peek().map(|(_, c)| *c);
        if std::mem::take(&mut escaped) {
            if c.is_ascii_alphabetic() {
                return true;
            }
            continue;
        }
        match c {
            '\\' => escaped = true,
            '^' if at == 0 && next.is_some() => return true,
            '$' if at > 0 && next.is_none() => return true,
            '.' if matches!(next, Some('*' | '+')) => return true,
            '[' if !placeholder => return true,
            '(' => groups += 1,
            ')' => groups -= 1,
            '|' if groups > 0 => return true,
            _ => {}
        }
    }
    false
}

pub(crate) fn text_pattern(text: &str) -> Option<TextPattern> {
    if network_prefix(text).is_some() {
        return Some(TextPattern::Network);
    }
    let (pattern, flags) = text.strip_prefix('/')?.rsplit_once('/')?;
    (has_regex_syntax(pattern)
        && super::parser::valid_literal_regex_flags(flags)
        && escape_regex_delimiter(pattern) == pattern
        && regex_syntax(pattern).is_ok())
    .then_some(TextPattern::Regex)
}

pub(super) fn different_exact_values(a: &str, b: &str) -> bool {
    a != b && !matches!((a.parse::<f64>(), b.parse::<f64>()), (Ok(a), Ok(b)) if a == b)
}

#[derive(Clone, Copy)]
enum ConjunctionConflict<'a> {
    Presence(&'a str),
    Exact(&'a str, &'a str, &'a str),
    Limits(&'a str, Limit<'a>, Limit<'a>),
}

impl ConjunctionConflict<'_> {
    fn message(self, in_alternative: bool) -> String {
        let mut message = match self {
            Self::Presence(name) => format!(
                "These filters require {} to be both present and absent. Keep only the intended condition.",
                field(name)
            ),
            Self::Exact(name, a, b) => {
                let name = field(name);
                let a = quote(a);
                let b = quote(b);
                format!(
                    "{name}={a} and {name}={b} cannot both match. To match either value, write ({name}={a} or {name}={b})."
                )
            }
            Self::Limits(name, a, b) => {
                let name = field(name);
                let turned = |limit: Limit| {
                    let op = match limit.op.strip_prefix('<') {
                        Some(rest) => format!(">{rest}"),
                        None => limit.op.replace('>', "<"),
                    };
                    format!("{name}{op}{}", limit.text)
                };
                let between = format!("{} {}", turned(a), turned(b));
                let equal = a.op == "=" || b.op == "=";
                let same = a.text == b.text;
                let [a, b] = [a, b].map(|limit| format!("{name}{}{}", limit.op, limit.text));
                let advice = if equal {
                    format!(
                        "One of them may name the wrong field. To match either, write ({a} or {b})."
                    )
                } else if same {
                    "Keep only the intended condition.".into()
                } else {
                    format!(
                        "For numbers outside these limits, write ({a} or {b}). For numbers between them, write {between}."
                    )
                };
                format!("{a} and {b} cannot both match. {advice}")
            }
        };
        if in_alternative {
            message.insert_str(0, "This alternative never matches. ");
        }
        message
    }
}

pub(super) fn alternative_contradiction(
    filter: &Filter,
    reported: Option<(&str, &str, &str)>,
) -> Option<String> {
    check_conjunction(filter, &mut BTreeMap::new(), reported).map(|conflict| conflict.message(true))
}

/// A comparison such as `bytes>90`. It lets only numbers through.
fn number_limit(filter: &Filter) -> Option<(&str, Limit<'_>)> {
    let Filter::Compare {
        field,
        op,
        value: Pattern::Text(text),
        parameterized: false,
    } = filter
    else {
        return None;
    };
    if !op.starts_with(['<', '>']) || field.contains(['[', ']']) {
        return None;
    }
    Some((field, Limit::new(op, text)?))
}

fn check_conjunction<'a>(
    filter: &'a Filter,
    required: &mut BTreeMap<&'a str, Required<'a>>,
    reported: Option<(&str, &str, &str)>,
) -> Option<ConjunctionConflict<'a>> {
    if let Filter::And(terms) = filter {
        return terms
            .iter()
            .find_map(|term| check_conjunction(term, required, reported));
    }
    use RequiredValue::{Absent, Exact, Present};
    let (name, next, limit) = if let Some((name, limit)) = number_limit(filter) {
        (name, Present, Some(limit))
    } else {
        let (name, text, equal) = scalar_comparison(filter)?;
        if text == "*" {
            (name, if equal { Present } else { Absent }, None)
        } else if equal && exact_filter_value(text) {
            (name, Exact(text), Limit::new("=", text))
        } else {
            return None;
        }
    };
    let known = required.entry(name).or_default();
    match (*known.value.get_or_insert(next), next) {
        (Absent, Present | Exact(_)) | (Present | Exact(_), Absent) => {
            return Some(ConjunctionConflict::Presence(name));
        }
        (Exact(a), Exact(b)) if different_exact_values(a, b) => {
            let duplicate = reported
                .is_some_and(|(f, x, y)| f == name && ((x, y) == (a, b) || (y, x) == (a, b)));
            return (!duplicate).then_some(ConjunctionConflict::Exact(name, a, b));
        }
        (Present, Exact(_)) => known.value = Some(next),
        _ => {}
    }
    let limit = limit?;
    let other = known.narrow(limit)?;
    Some(ConjunctionConflict::Limits(name, other, limit))
}

fn disjoint_inequalities<'a>(
    filter: &'a Filter,
    excluded: &mut BTreeMap<&'a str, &'a str>,
) -> Option<(&'a str, &'a str, &'a str)> {
    if let Filter::Or(terms) = filter {
        return terms
            .iter()
            .find_map(|term| disjoint_inequalities(term, excluded));
    }
    let (name, text) = exact_inequality(filter)?;
    let first = *excluded.entry(name).or_insert(text);
    different_exact_values(first, text).then_some((name, first, text))
}

fn exact_inequality(filter: &Filter) -> Option<(&str, &str)> {
    let (name, text, equal) = scalar_comparison(filter)?;
    (!equal && exact_filter_value(text)).then_some((name, text))
}

type GuardTerm<'a> = (String, Option<(&'a str, &'a str)>);
type GuardedExclusions<'a> = BTreeMap<(&'a str, u64), Vec<GuardedExclusion<'a>>>;

struct GuardedExclusion<'a> {
    value: &'a str,
    terms: Rc<[GuardTerm<'a>]>,
    index: usize,
}

impl GuardedExclusion<'_> {
    fn guards(&self) -> impl Iterator<Item = &str> {
        let (before, after) = self.terms.split_at(self.index);
        before.iter().chain(&after[1..]).map(|term| term.0.as_str())
    }
}

fn guarded_inequalities<'a>(
    filter: &'a Filter,
    excluded: &mut GuardedExclusions<'a>,
) -> Option<(&'a str, &'a str, &'a str)> {
    use std::hash::{DefaultHasher, Hash, Hasher};

    if let Filter::Or(terms) = filter {
        return terms
            .iter()
            .find_map(|term| guarded_inequalities(term, excluded));
    }
    if !matches!(filter, Filter::And(_)) {
        return None;
    }
    let mut terms = Vec::new();
    collect_inequality_guards(filter, &mut terms)?;
    if !terms.iter().any(|(_, exclusion)| exclusion.is_some()) {
        return None;
    }
    terms.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    terms.dedup_by(|a, b| a.0 == b.0);
    if terms.len() < 2 {
        return None;
    }
    let terms: Rc<[_]> = terms.into();
    let hashes: Vec<_> = terms
        .iter()
        .map(|(term, _)| {
            let mut hasher = DefaultHasher::new();
            term.hash(&mut hasher);
            hasher.finish()
        })
        .collect();
    let all = hashes.iter().fold(0, |all, hash| all ^ hash);
    for (index, (_, exclusion)) in terms.iter().enumerate() {
        let Some((name, value)) = *exclusion else {
            continue;
        };
        // Index the remaining guards without copying a branch per exclusion. Verify bucket hits
        // against the actual guards before reporting a match.
        let alternatives = excluded.entry((name, all ^ hashes[index])).or_default();
        let candidate = GuardedExclusion {
            value,
            terms: Rc::clone(&terms),
            index,
        };
        if let Some(first) = alternatives
            .iter()
            .find(|earlier| earlier.guards().eq(candidate.guards()))
        {
            if different_exact_values(first.value, value) {
                return Some((name, first.value, value));
            }
        } else {
            alternatives.push(candidate);
        }
    }
    None
}

fn collect_inequality_guards<'a>(filter: &'a Filter, terms: &mut Vec<GuardTerm<'a>>) -> Option<()> {
    if let Filter::And(conjuncts) = filter {
        return conjuncts
            .iter()
            .try_for_each(|term| collect_inequality_guards(term, terms));
    }
    let exclusion = exact_inequality(filter).or_else(|| {
        // Typed exclusions that include missing fields lower to this form. The exact
        // inequality already matches missing fields, so the absence arm adds nothing.
        let Filter::Or(terms) = filter else {
            return None;
        };
        let [absent, negative] = terms.as_slice() else {
            return None;
        };
        let (field, "*", false) = scalar_comparison(absent)? else {
            return None;
        };
        let (name, text) = exact_inequality(negative)?;
        (field == name).then_some((name, text))
    });
    let rendered = if let Some((name, text)) = exclusion {
        format!("{} != {}", field(name), quote(text))
    } else {
        pure_inequality_guard(filter).then_some(())?;
        filter.render()
    };
    terms.push((rendered, exclusion));
    Some(())
}

fn pure_inequality_guard(filter: &Filter) -> bool {
    match filter {
        Filter::Compare {
            value,
            parameterized: false,
            ..
        } => match value {
            Pattern::Any | Pattern::Text(_) => true,
            Pattern::Regex { pattern, .. } => !has_named_regex_capture(pattern),
            _ => false,
        },
        Filter::And(terms) | Filter::Or(terms) => terms.iter().all(pure_inequality_guard),
        Filter::Not(inner) => pure_inequality_guard(inner),
        Filter::Bool(_) => true,
        _ => false,
    }
}

/// The fields that a filter wants to be missing, as `user!=*` does.
pub(super) fn proven_absent(filter: &Filter) -> BTreeSet<String> {
    let tested = |filter: &Filter, missing: &str| match filter {
        Filter::Compare {
            field,
            op,
            value: Pattern::Text(value),
            ..
        } if op == missing && value == "*" => BTreeSet::from([field.clone()]),
        _ => BTreeSet::new(),
    };
    match filter {
        Filter::And(filters) => filters.iter().flat_map(proven_absent).collect(),
        Filter::Not(inner) => tested(inner, "="),
        filter => tested(filter, "!="),
    }
}

fn fields_proven_present(filter: &Filter) -> BTreeSet<String> {
    match filter {
        Filter::Compare { field, op, .. } if op != "!=" => BTreeSet::from([field.clone()]),
        Filter::And(xs) => xs.iter().flat_map(fields_proven_present).collect(),
        Filter::Or(xs) => {
            let mut iter = xs.iter().map(fields_proven_present);
            let Some(mut common) = iter.next() else {
                return BTreeSet::new();
            };
            for next in iter {
                common.retain(|f| next.contains(f));
            }
            common
        }
        Filter::Call(c) => call_fields_proven_present(c),
        _ => BTreeSet::new(),
    }
}

fn call_fields_proven_present(call: &Call) -> BTreeSet<String> {
    let Some(resolved) = catalog::resolve(call) else {
        return BTreeSet::new();
    };
    match resolved.function.name {
        "in" => {}
        "regex" if resolved.arguments.get("strict").and_then(|v| v.boolean()) == Some(false) => {
            return BTreeSet::new();
        }
        "regex" => {}
        "wildcard"
            if resolved
                .arguments
                .get("includeEverythingOnAsterisk")
                .and_then(|v| v.boolean())
                == Some(true) =>
        {
            return BTreeSet::new();
        }
        "wildcard" => {}
        "cidr" if resolved.arguments.get("negate").and_then(|v| v.boolean()) == Some(true) => {
            return BTreeSet::new();
        }
        "cidr" => {}
        _ => return BTreeSet::new(),
    }
    let fields = resolved
        .arguments
        .get("field")
        .map(|v| catalog::fields(v))
        .unwrap_or_default();
    if fields.len() == 1 {
        fields
    } else {
        BTreeSet::new()
    }
}

pub(super) fn is_drive_prefix(chars: &[char], slash_idx: usize) -> bool {
    if slash_idx < 2 || chars[slash_idx - 1] != ':' {
        return false;
    }
    let before_colon = slash_idx - 2;
    if chars[before_colon].is_ascii_alphabetic() {
        if before_colon == 0 {
            return true;
        }
        let prev = chars[before_colon - 1];
        if !(prev.is_ascii_alphanumeric() || prev == '_') {
            return true;
        }
        if before_colon >= 2 && matches!(prev, 'b' | 'B' | 'A' | 'z' | 'Z') {
            let mut slashes = 0;
            while before_colon - 1 > slashes && chars[before_colon - 2 - slashes] == '\\' {
                slashes += 1;
            }
            return slashes % 2 == 1;
        }
        return false;
    }
    if chars[before_colon] == ']' {
        let mut j = before_colon;
        let mut has_letter = false;
        while j > 0 {
            j -= 1;
            let c = chars[j];
            if c == '[' {
                return has_letter;
            }
            if c.is_ascii_alphabetic() {
                has_letter = true;
            } else if c != '-' {
                return false;
            }
        }
    }
    false
}

pub(super) fn is_path_segment_prefix(chars: &[char], slash_idx: usize) -> bool {
    let mut j = slash_idx;
    let mut has_alnum = false;
    while j > 0 {
        let prev = chars[j - 1];
        if prev.is_ascii_alphanumeric() {
            has_alnum = true;
            j -= 1;
        } else if matches!(prev, '_' | '.' | '-' | ' ') {
            j -= 1;
        } else {
            break;
        }
    }
    if !has_alnum || j < 2 {
        return false;
    }
    let mut slashes = 0;
    while j > slashes && chars[j - 1 - slashes] == '\\' {
        slashes += 1;
    }
    slashes >= 2 && slashes % 2 == 0
}

fn has_other_backslash(chars: &[char], skip_idx: usize) -> bool {
    chars
        .iter()
        .enumerate()
        .any(|(idx, &c)| idx != skip_idx && c == '\\')
}

fn regex_path_escape(pattern: &str) -> Option<char> {
    if !pattern.contains('\\') {
        return None;
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    let mut class_start: Option<usize> = None;
    while i < chars.len() {
        if chars[i] == '\\' {
            if class_start.is_none() && chars.get(i + 1) == Some(&'Q') {
                i += 2;
                while i < chars.len() && !chars[i..].starts_with(&['\\', 'E']) {
                    i += 1;
                }
                i += 2;
                continue;
            }
            if class_start.is_none()
                && let Some(&next) = chars.get(i + 1)
                && REGEX_ESCAPE_LETTERS.contains(next)
                && let Some(&letter) = chars.get(i + 2).filter(|c| c.is_ascii_alphabetic())
                && !(next == 's' && letter.is_ascii_uppercase())
            {
                let path_segment = is_path_segment_prefix(&chars, i);
                let drive = !path_segment
                    && is_drive_prefix(&chars, i)
                    && (next != 's' || has_other_backslash(&chars, i));
                if path_segment || drive {
                    return Some(next);
                }
            }
            i += 2;
            continue;
        }
        if let Some(start) = class_start {
            let leading_literal =
                i == start + 1 || (i == start + 2 && chars.get(start + 1) == Some(&'^'));
            if chars[i] == ']' && !leading_literal {
                class_start = None;
            }
        } else if chars[i] == '[' {
            class_start = Some(i);
        }
        i += 1;
    }
    None
}

/// Whether the pattern looks for a JSON key, as in `"path":"C:\\\\Temp`. The text behind it is escaped.
fn finds_json_key(pattern: &str) -> bool {
    let pattern = pattern.replace("(?:", "(");
    pattern.match_indices(['"', '\'']).any(|(at, _)| {
        let (before, mut after) = (&pattern[..at], &pattern[at + 1..]);
        // `["']` is a quote as well.
        if before.rfind('[') > before.rfind(']') {
            after = after.split_once(']').map_or("", |(_, after)| after);
        }
        let quoted = before.trim_end_matches(['[', '\\']);
        let start = quoted.trim_end_matches(|c: char| c.is_alphanumeric() || "_.-@$".contains(c));
        let word = start.len() < quoted.len() && start.ends_with(['"', '\'', ']']);
        after
            .trim_start_matches(|c: char| c.is_ascii_digit() || r" \s*+?()[{},".contains(c))
            .starts_with(':')
            || word && [r"\W", "[^", "."].iter().any(|gap| after.starts_with(gap))
    })
}

/// The pattern without the spare escapes, if it escapes the separators of a Windows path, the dot of a
/// file name or `\s+` twice, as text copied from JSON does: `HKLM\\\\`, `C:\\\\Temp` or `cmd\\.exe`. Only
/// a network path has two backslashes in a row, at its start: `\\\\server\\share`. The repair is empty
/// if one of the backslashes has a second likely reading.
fn doubled_path_escape(pattern: &str) -> Option<String> {
    let mut single = half_path_escape(pattern)?;
    // Some patterns are escaped more than twice.
    while let Some(shorter) = half_path_escape(&single) {
        single = shorter;
    }
    let mut escaped = false;
    let ends_literal = single.chars().any(|c| {
        let ends = c == '/' && !escaped;
        escaped = c == '\\' && !escaped;
        ends
    });
    if ends_literal || regex_syntax(&single).is_err() || regex_path_escape(&single).is_some() {
        single.clear();
    }
    Some(single)
}

/// What escaped backslashes (`\\`) in a regex stand for, as far as the pattern tells.
#[derive(Clone, Copy, PartialEq)]
enum Slashes {
    /// One separator, as in `Temp\\tool`.
    Once,
    /// One separator that is escaped twice, as in `Temp\\\\tool`.
    Twice,
    /// The start of a network path, or one separator in a pattern where nothing is written once.
    Network,
    /// The escape of the next character, written twice, as in `tool\\.exe`.
    Escape,
    /// An escape in a pattern where nothing is written once, as in `=\\$value`. In others, `Temp\\w+`
    /// can lack a third backslash.
    Sign,
    /// Two readings are usual: `\\bin` can be a folder, and `\b` before `in`.
    Open,
}

/// Whether this pattern finds one text only. `\s` finds several, and `\u0007` is a character.
fn fixed_text(pattern: &str) -> bool {
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        let other = |c: char| c.is_ascii_alphanumeric() && c != 'u';
        if ".+*?()[]{}^$|".contains(c) || c == '\\' && chars.next().is_none_or(other) {
            return false;
        }
    }
    true
}

/// One step of that repair.
fn half_path_escape(pattern: &str) -> Option<String> {
    fn name_char(c: char) -> bool {
        c.is_alphanumeric() || c == '_'
    }
    fn group(text: &str) -> &str {
        ["(?:", "("]
            .iter()
            .find_map(|open| text.strip_prefix(open))
            .unwrap_or(text)
    }
    /// The text behind a file ending such as `exe` or `(exe|dll)`.
    fn file_ending(text: &str) -> Option<&str> {
        let text = group(text);
        let end = text.trim_start_matches(|c: char| c.is_ascii_alphanumeric());
        let ending = &text[..text.len() - end.len()];
        crate::value_shapes::FILE_SUFFIXES
            .iter()
            .any(|suffix| ending.eq_ignore_ascii_case(suffix))
            .then_some(end)
    }
    /// Whether the text goes on with a file name, for which the pattern needs the separator.
    fn file_name(before: &str, after: &str) -> bool {
        let closed = after.trim_start_matches(')');
        let name = match closed.strip_prefix('?') {
            Some(name) => {
                // Elsewhere, a match can start behind the path that the optional group leaves out.
                if !["^(.*", "^(?:.*", "^(.+", "^(?:.+"].contains(&before) {
                    return false;
                }
                name
            }
            None if before.ends_with(r"\\|") => return false,
            None => closed,
        };
        let name = group(name);
        let dot = name.trim_start_matches(|c: char| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '|')
        });
        let ending = group(dot.strip_prefix(')').unwrap_or(dot));
        dot.len() < name.len()
            && [r"\\.", r"\."].iter().any(|dot| {
                // A host such as `srv.sh` goes on with a share.
                ending
                    .strip_prefix(dot)
                    .and_then(file_ending)
                    .is_some_and(|end| !end.starts_with(r"\\"))
            })
    }
    /// `\\d+` stands for `\d+`, and `\\data` or `\\S-1-5-21` for a separator and a name.
    fn letter_escape(after: &str) -> bool {
        after.starts_with(|c| "bdswBDSWrntzZ".contains(c))
            && !after[1..].starts_with(name_char)
            && !after.starts_with("S-")
    }
    /// Whether a folder starts here, as in `bin\\data`: a name and one more separator.
    fn folder(after: &str) -> bool {
        let next = after.trim_start_matches(|c| name_char(c) || c == '-');
        next.strip_prefix(r"\\").is_some_and(|name| {
            name.starts_with(|c| name_char(c) && c != 's') && !letter_escape(name)
        })
    }
    /// `\\x64` stands for `\x64` or for a separator and a folder of that name.
    fn code(after: &str) -> bool {
        [("x", 2), ("u", 4)].iter().any(|(letter, length)| {
            after
                .strip_prefix(letter)
                .and_then(|digits| digits.get(..*length))
                .is_some_and(|digits| digits.bytes().all(|c| c.is_ascii_hexdigit()))
        })
    }
    fn class_length(text: &str) -> usize {
        let bytes = text.as_bytes();
        let first = if text.starts_with("[^") { 2 } else { 1 };
        let mut i = first;
        while i < bytes.len() && (bytes[i] != b']' || i == first) {
            i += if bytes[i] == b'\\' { 2 } else { 1 };
        }
        (i + 1).min(bytes.len())
    }
    /// Where a parenthesis behind `\\` belongs to a group, as in `\\(a|b)` and `(a\\)?`. In `\\(a\\)`,
    /// both can be escapes.
    fn grouping_signs(pattern: &str) -> Vec<usize> {
        let (mut found, mut open, mut at) = (Vec::new(), Vec::new(), 0);
        while let Some(c) = pattern[at..].chars().next() {
            let behind = pattern[..at].ends_with('\\');
            at += match c {
                '\\' if !pattern[at..].starts_with(r"\\") => {
                    1 + pattern[at + 1..].chars().next().map_or(0, char::len_utf8)
                }
                '\\' => 2,
                '[' => class_length(&pattern[at..]),
                _ => {
                    match c {
                        '(' => open.push((at, behind)),
                        ')' => match open.pop() {
                            Some((start, true)) if !behind => found.push(start),
                            Some((_, false)) if behind => found.push(at),
                            _ => {}
                        },
                        _ => {}
                    }
                    c.len_utf8()
                }
            };
        }
        found
    }
    /// Whether a class finds the end of a name, as `[\w.-]` and `[^\\\\]` do. A network path can follow
    /// `["'\s]` or `[^\\]`.
    fn name_class(class: &str) -> bool {
        if class.starts_with("[^") {
            return class.contains(r"\\\\");
        }
        let chars = class.trim_matches(['[', ']']).replace('\\', "");
        ![r"\s", r"\S", r"\W", r"\D", r"\\]"]
            .iter()
            .any(|other| class.contains(other))
            && chars
                .chars()
                .all(|c| name_char(c) || "-.%~$(){}".contains(c))
    }
    /// The length of a repeat such as `{2,8}`. The brace of a GUID is a character.
    fn repeat_length(text: &str) -> Option<usize> {
        let digits = text.strip_prefix('{')?;
        let end = digits.trim_start_matches(|c: char| c.is_ascii_digit() || c == ',');
        end.starts_with('}').then_some(text.len() - end.len() + 1)
    }
    /// The length of `(`, `(?:`, `(?<name>`, `(?<=` or `(?i)`.
    fn opening_length(text: &str) -> usize {
        let kind = text.strip_prefix("(?");
        let end = kind.and_then(|kind| kind.find([')', ':', '=', '!', '>']));
        end.map_or(1, |end| end + 3)
    }
    const X86: &str = r"(x86\\)";
    /// `\w`, `\d` and the signs that a name often ends with.
    const NAME_ESCAPES: &str = "wd)}$-";
    const NETWORK_START: [&str; 15] = [
        "^", "(", "|", "\"", "'", "=", ":", ",", ">", " ", r"\s", r"\s+", r"\s*", r"\b", "(?i)",
    ];

    // Generation writes a whole value between these anchors. Its backslashes are data.
    let value = pattern.strip_prefix(r"\A");
    let value = value.and_then(|value| value.strip_suffix(r"\z"));
    if value.is_some_and(fixed_text) || pattern.contains(r"\Q") {
        return None;
    }
    let grouping = grouping_signs(pattern);
    // `shorter` has the parts to write in another way if the separators stand there twice.
    let (mut parts, mut shorter) = (Vec::<String>::new(), Vec::new());
    let mut seen = Vec::new();
    // Whether the pattern escapes something twice for sure, and something once.
    let (mut doubled, mut single) = (false, false);
    // Whether a network path has to start at a certain place, as in `^\\\\srv`.
    let mut bound = false;
    let (mut rest, mut last, mut behind_escape) = (pattern, None, false);
    // Whether the pattern before this place finds the end of a name, as in `Volume\d+` or `(a|b)`,
    // or a folder: `\\[^\\]+`.
    let (mut behind_name, mut behind_folder) = (false, false);
    // For each open group, whether it is a lookaround.
    let mut groups = Vec::new();
    while let Some(c) = rest.chars().next() {
        let after = rest.trim_start_matches(r"\\");
        let pairs = (rest.len() - after.len()) / 2;
        if pairs == 0 && c == '[' {
            let (class, next) = rest.split_at(class_length(rest));
            let (mut inside, mut written) = (class, String::new());
            while let Some(at) = inside.find('\\') {
                let after = inside[at..].trim_start_matches(r"\\");
                let pairs = (inside.len() - at - after.len()) / 2;
                written.push_str(&inside[..at]);
                // A class can name the backslash twice.
                written.push_str(&r"\\"[..2 * pairs.min(1)]);
                let letter = after.starts_with(|c| "dswDSW".contains(c));
                seen.extend(match pairs {
                    0 => None,
                    1 if after.starts_with([']', '\\']) => Some(Slashes::Once),
                    1 if letter => Some(Slashes::Sign),
                    1 => Some(Slashes::Open),
                    _ => letter.then_some(Slashes::Open),
                });
                let escape = match after.strip_prefix('\\') {
                    Some(next) => {
                        single |= !next.starts_with('/');
                        1 + next.chars().next().map_or(0, char::len_utf8)
                    }
                    None => 0,
                };
                written.push_str(&after[..escape]);
                inside = &after[escape..];
            }
            shorter.push((parts.len(), written + inside));
            let mut before = parts.iter().rev().skip_while(|part| part.starts_with('('));
            behind_folder = class.starts_with("[^")
                && class.contains(r"\\")
                && before.next().is_some_and(|part| part.ends_with(r"\\"));
            parts.push(class.into());
            behind_name = name_class(class);
            (rest, last, behind_escape) = (next, None, false);
            continue;
        }
        if pairs == 0 && c == '(' {
            let (open, next) = rest.split_at(opening_length(rest));
            // `(?i)` finds no text.
            if !open.ends_with(')') {
                groups.push(["(?=", "(?!", "(?<=", "(?<!"].contains(&open));
                behind_name = false;
            }
            parts.push(open.into());
            (rest, last, behind_escape) = (next, None, false);
            continue;
        }
        if pairs == 0 {
            let escape = if c == '\\' { 1 } else { 0 };
            let length = repeat_length(rest).unwrap_or_else(|| {
                escape + rest[escape..].chars().next().map_or(0, char::len_utf8)
            });
            let (text, next) = rest.split_at(length);
            let lookaround = c == ')' && groups.pop() == Some(true);
            // These belong to what stands before them.
            let closes = "+*?){".contains(c);
            behind_folder &= closes && !lookaround;
            behind_name = match c {
                _ if closes => behind_name && !lookaround,
                '\\' => NAME_ESCAPES.contains(&text[1..]),
                _ => name_char(c) || "%~}-".contains(c),
            };
            // A slash needs its own escape in a literal.
            single |= escape == 1 && text != r"\/";
            last = (escape == 0).then_some(c);
            parts.push(text.into());
            (rest, behind_escape) = (next, false);
            continue;
        }
        let before = &pattern[..pattern.len() - rest.len()];
        let named = last.is_some_and(name_char);
        let drive = last == Some(':') && {
            // `(C|D):` holds drives, and PowerShell has `HKLM:`.
            let name = before.trim_end_matches([')', ':']).to_ascii_lowercase();
            let chars: Vec<_> = name.chars().chain([':']).collect();
            is_drive_prefix(&chars, chars.len()) || name.ends_with("hklm") || name.ends_with("hkcu")
        };
        rest = after;
        if pairs == 1
            && let Some((name, after)) = after.split_at_checked(X86.len())
            && name.eq_ignore_ascii_case(X86)
        {
            doubled |= last == Some(' ');
            parts.push(r"\(x86\)".into());
            (rest, last, behind_escape) = (after, Some('6'), false);
            behind_name = true;
            continue;
        }
        let file = after.strip_prefix('.').and_then(file_ending).is_some();
        let repeated = |text: &str| text.starts_with(['+', '*', '{']);
        let slashes = if pairs > 1 {
            // Before an escape that is written twice, a separator can be written once: `Temp\\\\d+`.
            let dot = after.starts_with('.') && !after[1..].starts_with(['*', '+']);
            let sign = after.starts_with('$') && after[1..].starts_with(name_char);
            let start =
                before.is_empty() || NETWORK_START.iter().any(|text| before.ends_with(text));
            let root = [r"device\\", r"registry\\"]
                .iter()
                .any(|root| after.to_ascii_lowercase().starts_with(root));
            if after.starts_with(['?', '*']) || repeat_length(after).is_some() {
                Slashes::Open
            } else if pairs == 2 && (dot || sign || letter_escape(after)) {
                doubled |= behind_name || drive;
                Slashes::Open
            } else if pairs != 3 && (root || file_name(before, after))
                || behind_name
                || drive
                || pairs > 3
            {
                Slashes::Twice
            } else if pairs == 2 && start {
                // Without a text in front, the pattern `\\srv` finds `\\\\srv` as well.
                bound |= !before.is_empty() && before != "(?i)" && !after.starts_with(')');
                Slashes::Network
            } else {
                // `\\[^\\]+\\\\` can go on with a folder, or with a network path behind a space.
                doubled |= behind_folder;
                Slashes::Open
            }
        } else if file {
            // `\\.exe` alone can look for a file without a name.
            let stem = before.trim_end_matches("(?:").trim_end_matches('(');
            doubled |= stem.ends_with(|c: char| c.is_alphanumeric() || "_)]}+*?".contains(c));
            Slashes::Escape
        } else if letter_escape(after) && "dswDSW".contains(&after[..1]) && repeated(&after[1..]) {
            doubled = true;
            // No folder ends in `S-1-5-21-` or in `HarddiskVolume`.
            let volume = after.starts_with('d') && before.to_ascii_lowercase().ends_with("volume");
            if after.starts_with('s') || before.ends_with('-') || volume {
                Slashes::Escape
            } else if drive || behind_name && after.starts_with(['w', 'S']) {
                Slashes::Open
            } else {
                Slashes::Sign
            }
        } else if drive {
            Slashes::Once
        } else if letter_escape(after) {
            let ending = after[1..].trim_start_matches('\\').strip_prefix('.');
            let rare = after.starts_with(['n', 'r', 't', 'z', 'B', 'D', 'Z']);
            if rare || !named && ending.and_then(file_ending).is_some() {
                Slashes::Open
            } else {
                Slashes::Escape
            }
        } else {
            let certain = match after.chars().next() {
                None | Some('\\') => !after.starts_with(r"\/"),
                Some('(' | ')') => grouping.contains(&(pattern.len() - after.len())),
                Some('[') => {
                    // `\\[1\\]` looks for the text `[1]`.
                    let class = &after[..class_length(after)];
                    class.starts_with("[^") || !class.ends_with(r"\\]")
                }
                Some('.') => after[1..].starts_with(['*', '+']),
                Some('b') => named,
                Some('0'..='9') => named || folder(after),
                // `Session\sManager` and `cmd\.exe\srun\.bat` have a space between the words.
                Some('s') => {
                    let ending = before
                        .rsplit_once('.')
                        .and_then(|(_, end)| file_ending(end));
                    (file_name(before, after) || folder(after))
                        && !after[1..].starts_with(|c: char| c.is_ascii_uppercase())
                        && !ending.is_some_and(|end| end.trim_matches([')', '?']).is_empty())
                }
                Some(c) => name_char(c) && !code(after) && !behind_escape,
            };
            // Which signs need an escape. Others, as in `\\~`, stand behind a separator. So can these:
            // a path ends in `Temp\\"` and in `Temp\\$`.
            let closed = before.ends_with(|c| name_char(c) || ")]}+*?".contains(c));
            let next = after.chars().nth(1);
            let sign = match after.chars().next() {
                Some('.') => true,
                Some('"' | '\'') => !closed,
                Some('$') => !named && !matches!(next, None | Some(')' | '|')),
                Some('^' | '-' | '(' | ')' | '[' | ']' | '}') => !named,
                // In `\\bData`, the capital letter tells that a word starts there.
                Some('b' | 's') => next.is_some_and(char::is_uppercase),
                _ => false,
            };
            match (certain, sign) {
                (true, _) => Slashes::Once,
                (false, true) => Slashes::Sign,
                (false, false) => Slashes::Open,
            }
        };
        let count = match slashes {
            Slashes::Escape => 1,
            // `\\\\\\w+` stands for a separator and `\w+`.
            Slashes::Twice if pairs % 2 == 1 && after.starts_with(name_char) => {
                pairs + usize::from(!letter_escape(after))
            }
            Slashes::Twice => pairs,
            _ => 2 * pairs,
        };
        seen.push(slashes);
        parts.push(r"\".repeat(count));
        (last, behind_escape) = (None, slashes == Slashes::Escape);
        (behind_name, behind_folder) = (false, false);
        if behind_escape {
            // The escaped character is no name for the next separator to follow.
            let (escaped, next) = rest.split_at(rest.chars().next().map_or(0, char::len_utf8));
            parts.push(escaped.into());
            behind_name = NAME_ESCAPES.contains(escaped);
            rest = next;
        }
    }
    let has = |slashes| seen.contains(&slashes);
    let (once, twice) = (has(Slashes::Once), has(Slashes::Twice));
    if !doubled && !twice {
        return None;
    }
    if has(Slashes::Open) || has(Slashes::Network) && !once && (!twice || bound) {
        return Some(String::new());
    }
    if !single && !once {
        return Some(pattern.replace(r"\\", r"\"));
    }
    if has(Slashes::Sign) || has(Slashes::Network) && twice {
        return Some(String::new());
    }
    if twice {
        for (part, text) in shorter {
            parts[part] = text;
        }
    }
    Some(parts.concat())
}

fn leading_fixed_time(pipeline: &Pipeline) -> bool {
    fn bounds(filter: &Filter) -> bool {
        match filter {
            Filter::Compare {
                field,
                op,
                value: Pattern::Text(text),
                ..
            } => {
                field == "@timestamp"
                    && matches!(op.as_str(), "<" | "<=" | ">" | ">=")
                    && text.parse::<serde_json::Number>().is_ok()
            }
            Filter::And(filters) => filters.iter().any(bounds),
            _ => false,
        }
    }
    fn reads_search_window(value: &Value) -> bool {
        match value {
            Value::Query { .. } => true,
            Value::Call(call) => call_reads_search_window(call),
            Value::Array(values) => values.iter().any(reads_search_window),
            Value::Binary { left, right, .. } => {
                reads_search_window(left) || reads_search_window(right)
            }
            Value::Unary { value, .. } => reads_search_window(value),
            _ => false,
        }
    }
    fn call_reads_search_window(call: &Call) -> bool {
        ["setTimeInterval", "bucket", "timeChart", "start", "end"]
            .iter()
            .any(|name| call.name.eq_ignore_ascii_case(name))
            || call.args.iter().any(|arg| reads_search_window(&arg.value))
    }
    fn uses_window(pipeline: &Pipeline) -> bool {
        pipeline.steps.iter().any(|step| match step {
            Step::Filter(filter) => {
                let mut calls = Vec::new();
                filter_calls(filter, &mut calls);
                calls.into_iter().any(call_reads_search_window)
            }
            Step::Call(call) => call_reads_search_window(call),
            Step::Assign { value, .. } => reads_search_window(value),
            Step::Case(branches) => branches.iter().any(uses_window),
            Step::Match { arms, .. } => arms.iter().any(|(_, branch)| uses_window(branch)),
            Step::Link { .. } => false,
        })
    }
    !uses_window(pipeline)
        && pipeline
            .steps
            .iter()
            .map_while(|step| match step {
                Step::Filter(filter) if !filter.has_call() => Some(filter),
                _ => None,
            })
            .any(bounds)
}

fn filter_calls<'a>(filter: &'a Filter, calls: &mut Vec<&'a Call>) {
    match filter {
        Filter::Call(call) => calls.push(call),
        Filter::And(filters) | Filter::Or(filters) => {
            for filter in filters {
                filter_calls(filter, calls);
            }
        }
        Filter::Not(filter) => filter_calls(filter, calls),
        _ => {}
    }
}

fn searches_assigned_text(filter: &Filter, assigned: &BTreeSet<String>) -> bool {
    match filter {
        Filter::Text(Pattern::Text(text)) => assigned.contains(text),
        Filter::And(filters) | Filter::Or(filters) => filters
            .iter()
            .any(|filter| searches_assigned_text(filter, assigned)),
        Filter::Not(filter) => searches_assigned_text(filter, assigned),
        _ => false,
    }
}

fn unfielded_regex(filter: &Filter) -> bool {
    match filter {
        Filter::Text(Pattern::Regex { .. }) => true,
        Filter::And(filters) | Filter::Or(filters) => filters.iter().any(unfielded_regex),
        Filter::Not(filter) => unfielded_regex(filter),
        _ => false,
    }
}

fn case_insensitive_wildcard(call: &Call) -> bool {
    catalog::resolve(call).is_some_and(|resolved| {
        resolved.function.name == "wildcard"
            // Case can only matter to a pattern that holds a letter.
            && resolved
                .arguments
                .get("pattern")
                .and_then(|value| value.text())
                .is_some_and(|pattern| pattern.chars().any(char::is_alphabetic))
            && resolved
                .arguments
                .get("ignoreCase")
                .is_some_and(|value| match value {
                    Value::Bool(value) => *value,
                    Value::Word(text) | Value::String(text) => text == "true",
                    _ => false,
                })
    })
}

/// The part of a field name before its first member or element, as in `a` for `a[0].b`.
fn leading_name(field: &str) -> &str {
    &field[..field.find(['[', '.']).unwrap_or(field.len())]
}

fn named_values(value: &Value, names: &mut BTreeSet<String>) {
    match value {
        Value::Word(text) | Value::String(text) => {
            names.insert(leading_name(text).into());
        }
        Value::Array(values) => {
            for value in values {
                named_values(value, names);
            }
        }
        _ => {}
    }
}

fn has_capture_marker(f: &Filter) -> bool {
    match f {
        Filter::Compare { value, .. } | Filter::Text(value) => {
            matches!(value, Pattern::Regex { pattern, .. }
                if has_named_regex_capture(pattern))
        }
        Filter::And(xs) | Filter::Or(xs) => xs.iter().any(has_capture_marker),
        Filter::Not(x) => has_capture_marker(x),
        _ => false,
    }
}

pub(crate) fn has_named_regex_capture(pattern: &str) -> bool {
    (pattern.contains("(?<") || pattern.contains("(?P<"))
        && regex_analysis(pattern).is_ok_and(|info| !info.captures.is_empty())
}

const REGEX_REPETITION_LIMIT: u32 = 100_000;
const REGEX_REPETITION_LIMIT_MESSAGE: &str = "CQLmatic checks repetition counts up to 100,000.";

#[derive(Debug)]
pub struct RegexAnalysis {
    pub captures: BTreeSet<String>,
    output_names: BTreeSet<String>,
    pub(super) capture_count: usize,
    pub(crate) shifted_captures: BTreeMap<String, CaptureShift>,
    /// Nonempty captures on every successful path within the supported regex profile;
    /// backend materialization remains scoped evidence.
    pub guaranteed: BTreeSet<String>,
    cased_literal: Option<char>,
    reversed_bounds: Option<(u32, u32)>,
    omitted_minimum: Option<String>,
    posix_class: Option<(&'static str, Option<String>)>,
    capture_typos: BTreeSet<String>,
    /// True when the regex parsed completely within the modeled syntax except that a repetition
    /// count exceeded the conservative profile limit.
    pub repetition_limit_exceeded: bool,
}
impl RegexAnalysis {
    pub(crate) fn capture_outputs(&self) -> impl Iterator<Item = &String> {
        self.output_names
            .iter()
            .filter(|name| !self.shifted_captures.contains_key(*name))
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum CaptureShift {
    Lookbehind,
    AdjacentPositiveLookbehind,
    LeadingBracketClass,
}

pub fn regex_syntax(pattern: &str) -> std::result::Result<(), (bool, String)> {
    let info = regex_analysis(pattern)?;
    if info.repetition_limit_exceeded {
        return Err((true, REGEX_REPETITION_LIMIT_MESSAGE.into()));
    }
    Ok(())
}

/// Parses the qualified syntax and capture paths without running a substitute regex engine.
pub fn regex_analysis(pattern: &str) -> std::result::Result<RegexAnalysis, (bool, String)> {
    regex_analysis_with_case(pattern, false)
}

/// The first letter outside ASCII from `first` to `last` that has another case.
fn cased_letter(first: u32, last: u32) -> Option<char> {
    static CASED: std::sync::OnceLock<Vec<char>> = std::sync::OnceLock::new();
    let cased = CASED.get_or_init(|| {
        ('\u{80}'..='\u{ffff}')
            .filter(|ch| ch.to_uppercase().ne([*ch]) || ch.to_lowercase().ne([*ch]))
            .collect()
    });
    let next = cased.partition_point(|ch| u32::from(*ch) < first);
    cased.get(next).copied().filter(|ch| u32::from(*ch) <= last)
}

fn regex_analysis_with_case(
    pattern: &str,
    ignore_case: bool,
) -> std::result::Result<RegexAnalysis, (bool, String)> {
    enum Escape {
        Literal(u32),
        Class,
        LineBreak,
        Anchor,
        Backreference,
    }
    struct Facts {
        guaranteed: BTreeSet<String>,
        nullable: bool,
        width: Option<u64>,
        impossible: bool,
    }
    impl Facts {
        fn empty() -> Self {
            Self {
                guaranteed: BTreeSet::new(),
                nullable: true,
                width: Some(0),
                impossible: false,
            }
        }
        fn alternative(previous: Option<Self>, current: Self) -> Self {
            if let Some(mut prior) = previous {
                prior
                    .guaranteed
                    .retain(|field| current.guaranteed.contains(field));
                prior.nullable |= current.nullable;
                prior.impossible &= current.impossible;
                if prior.width != current.width {
                    prior.width = None;
                }
                prior
            } else {
                current
            }
        }
    }
    struct Rx {
        xs: Vec<char>,
        at: usize,
        depth: usize,
        names: BTreeSet<String>,
        output_names: BTreeSet<String>,
        repeated_names: BTreeSet<String>,
        capture_shift: Option<CaptureShift>,
        positive_lookbehind_end: Option<usize>,
        shifted_captures: BTreeMap<String, CaptureShift>,
        closed_groups: Vec<bool>,
        cased_literal: Option<char>,
        reversed_bounds: Option<(u32, u32)>,
        omitted_minimum: Option<String>,
        repetition_limit_exceeded: bool,
        posix_class: Option<(&'static str, Option<String>)>,
        capture_typos: BTreeSet<String>,
    }
    impl Rx {
        fn err<T>(
            &self,
            unknown: bool,
            s: impl Into<String>,
        ) -> std::result::Result<T, (bool, String)> {
            Err((unknown, s.into()))
        }
        fn literal(&mut self, value: u32, ignore_case: bool) {
            if ignore_case
                && self.cased_literal.is_none()
                && let Some(ch) = char::from_u32(value)
                && !ch.is_ascii()
                && (ch.to_uppercase().ne([ch]) || ch.to_lowercase().ne([ch]))
            {
                self.cased_literal = Some(ch);
            }
        }
        fn escape(&mut self, in_class: bool) -> std::result::Result<Escape, (bool, String)> {
            let Some(c) = self.xs.get(self.at).copied() else {
                return self.err(
                    false,
                    r#"Trailing regex escape. For one backslash, write four in the quotes: "\\\\"."#,
                );
            };
            self.at += 1;
            if "dDsSwWhHvV".contains(c) {
                return Ok(Escape::Class);
            }
            if "bBAzZ".contains(c) && !in_class {
                return Ok(Escape::Anchor);
            }
            let literal = match c {
                'R' if !in_class => return Ok(Escape::LineBreak),
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'a' => '\x07',
                'e' => '\x1b',
                'f' => '\x0c',
                'c' => {
                    let Some(control @ '@'..='_') = self.xs.get(self.at).copied() else {
                        return self.err(false, r"Use a character from @ through _ after \c.");
                    };
                    self.at += 1;
                    return Ok(Escape::Literal(u32::from(control) - u32::from('@')));
                }
                'p' | 'P' => {
                    let rest = &self.xs[self.at..];
                    let width = match rest {
                        ['{', 'L' | 'P' | 'S', '}', ..] => 3,
                        ['{', 'C', 'c', '}', ..] => 4,
                        _ => return self.err(false, r"Unicode property escapes \p and \P require one of {L}, {P}, {S} or {Cc}."),
                    };
                    self.at += width;
                    return Ok(Escape::Class);
                }
                'x' if self.xs.get(self.at) == Some(&'{') => {
                    self.at += 1;
                    let start = self.at;
                    let mut value = 0;
                    while self.at - start < 4
                        && let Some(digit) = self.xs.get(self.at).and_then(|ch| ch.to_digit(16))
                    {
                        self.at += 1;
                        value = value * 16 + digit;
                    }
                    if self.at == start
                        || self.xs.get(self.at) != Some(&'}')
                        || char::from_u32(value).is_none()
                    {
                        return self.err(false, r"Escape \x{...} requires one to four hexadecimal digits for a Unicode character. Write the character directly or remove leading zeros if four digits suffice.");
                    }
                    self.at += 1;
                    return Ok(Escape::Literal(value));
                }
                'x' | 'u' => {
                    let digits = if c == 'x' { 2 } else { 4 };
                    let mut value = 0;
                    for _ in 0..digits {
                        let Some(digit) = self.xs.get(self.at).and_then(|ch| ch.to_digit(16))
                        else {
                            return self.err(
                                false,
                                format!(r"Escape \{c} requires {digits} hexadecimal digits."),
                            );
                        };
                        self.at += 1;
                        value = value * 16 + digit;
                    }
                    return Ok(Escape::Literal(value));
                }
                '0'..='9' => {
                    let mut index = c.to_digit(10).unwrap_or_default() as usize;
                    while let Some(digit) = self.xs.get(self.at).and_then(|ch| ch.to_digit(10)) {
                        self.at += 1;
                        index = index.saturating_mul(10).saturating_add(digit as usize);
                    }
                    if in_class || index == 0 || self.closed_groups.get(index - 1) != Some(&true) {
                        return self.err(false, "A numbered regex backreference must follow its capture group and appear outside a character class.");
                    }
                    return Ok(Escape::Backreference);
                }
                'Q' | 'E' | 'b' | 'B' | 'A' | 'z' | 'Z' | 'R' => {
                    return self.err(false, format!(r"Escape \{c} is invalid here."));
                }
                'K' => return self.err(false, r"Regex patterns cannot use \K."),
                ch if ch > '\u{ff}' || !(ch.is_alphabetic() || ch.is_ascii_digit()) => ch,
                _ => {
                    return self.err(
                        true,
                        format!(r"CQLmatic does not recognize regex escape \{c}."),
                    );
                }
            };
            Ok(Escape::Literal(literal.into()))
        }
        fn posix_member(chars: &[char]) -> Option<(&'static str, &'static str, usize)> {
            let rest = chars.strip_prefix(&['[', ':'])?;
            for (name, replacement) in [
                ("digit", r"\d"),
                ("alnum", "A-Za-z0-9"),
                ("alpha", "A-Za-z"),
                ("ascii", r"\x00-\x7f"),
                ("blank", r" \t"),
                ("cntrl", r"\x00-\x1f\x7f"),
                ("graph", "!-~"),
                ("lower", "a-z"),
                ("print", " -~"),
                ("punct", r"!-/:-@\[-`{-~"),
                ("space", r"\s"),
                ("upper", "A-Z"),
                ("word", r"\w"),
                ("xdigit", "0-9A-Fa-f"),
            ] {
                if rest
                    .get(..name.len())
                    .is_some_and(|chars| chars.iter().copied().eq(name.chars()))
                    && rest[name.len()..].starts_with(&[':', ']'])
                {
                    return Some((name, replacement, name.len() + 4));
                }
            }
            None
        }
        fn posix_rewrite(mut members: &[char], negated: bool) -> Option<String> {
            let mut replacement = if negated {
                "[^".to_owned()
            } else {
                "[".to_owned()
            };
            while let Some((&ch, tail)) = members.split_first() {
                match ch {
                    '[' => {
                        let (_, set, width) = Self::posix_member(members)?;
                        if replacement.ends_with('-') || members.get(width) == Some(&'-') {
                            return None;
                        }
                        replacement.push_str(set);
                        members = &members[width..];
                        continue;
                    }
                    ']' => {
                        replacement.push(ch);
                        return Some(match replacement.as_str() {
                            r"[\d]" | r"[\s]" | r"[\w]" => replacement[1..3].into(),
                            r"[^\d]" => r"\D".into(),
                            r"[^\s]" => r"\S".into(),
                            r"[^\w]" => r"\W".into(),
                            _ => replacement,
                        });
                    }
                    '\\' => {
                        let (&escaped, tail) = tail.split_first()?;
                        replacement.push(ch);
                        replacement.push(escaped);
                        members = tail;
                        continue;
                    }
                    _ => replacement.push(ch),
                }
                members = tail;
            }
            None
        }
        fn class(&mut self, ignore_case: bool) -> std::result::Result<(), (bool, String)> {
            let negated = self.xs.get(self.at) == Some(&'^');
            if negated {
                self.at += 1;
            }
            let start = self.at;
            let leading_bracket = self.xs.get(start) == Some(&']');
            let mut prev: Option<u32> = None;
            let mut range_start = None;
            loop {
                let Some(c) = self.xs.get(self.at).copied() else {
                    return self.err(false, "Unclosed regex character class.");
                };
                self.at += 1;
                if c == ']' && self.at > start + 1 {
                    return Ok(());
                }
                if c == '&' && self.xs.get(self.at) == Some(&'&') {
                    return self.err(
                        false,
                        "Regex character classes cannot use && to intersect sets.",
                    );
                }
                if c == '[' && leading_bracket {
                    return self.err(
                        false,
                        "An unescaped [ cannot follow a leading ] in a character class; escape either bracket.",
                    );
                }
                if c == '['
                    && self.posix_class.is_none()
                    && let Some((name, _, _)) = Self::posix_member(&self.xs[self.at - 1..])
                {
                    self.posix_class =
                        Some((name, Self::posix_rewrite(&self.xs[start..], negated)));
                }
                if c == '(' && leading_bracket {
                    self.capture_shift
                        .get_or_insert(CaptureShift::LeadingBracketClass);
                }
                if c == '-' && prev.is_some() {
                    while self.xs.get(self.at) == Some(&'-') {
                        self.at += 1;
                    }
                    // A hyphen run is one range operator, or literal when it ends the class.
                    if self.xs.get(self.at).is_some_and(|c| *c != ']') {
                        range_start = prev;
                    }
                    prev = None;
                    continue;
                }
                let current = if c == '\\' {
                    match self.escape(true)? {
                        Escape::Literal(c) => Some(c),
                        _ => None,
                    }
                } else {
                    Some(c.into())
                };
                if let Some(cp) = current {
                    self.literal(cp, ignore_case);
                }
                if let Some(first) = range_start.take() {
                    if let Some(last) = current {
                        if first.max(last) > u32::from(u16::MAX) {
                            return self.err(
                                true,
                                "Regex class ranges with endpoints above U+FFFF are outside the supported subset. List each intended character as a separate alternative.",
                            );
                        }
                        if first > last {
                            return self.err(false, "Reversed regex range.");
                        }
                        if ignore_case && self.cased_literal.is_none() {
                            self.cased_literal = cased_letter(first, last);
                        }
                    }
                    prev = None;
                } else {
                    prev = current;
                }
            }
        }
        fn skip_empty_quotes(&mut self) {
            while self.xs[self.at..].starts_with(&['\\', 'Q', '\\', 'E']) {
                self.at += 4;
            }
        }
        fn quantifier(&self) -> Option<char> {
            match self.xs.get(self.at).copied()? {
                ch @ ('*' | '+' | '?') => Some(ch),
                '{' if self.xs.get(self.at + 1).is_none_or(char::is_ascii_digit) => Some('{'),
                _ => None,
            }
        }
        fn count(&mut self) -> std::result::Result<Option<u32>, (bool, String)> {
            let start = self.at;
            let mut count = 0u32;
            while let Some(digit) = self.xs.get(self.at).and_then(|ch| ch.to_digit(10)) {
                self.at += 1;
                count = count
                    .checked_mul(10)
                    .and_then(|count| count.checked_add(digit))
                    .ok_or_else(|| (false, "Invalid repetition count.".into()))?;
            }
            Ok((self.at != start).then_some(count))
        }
        fn group(
            &mut self,
            inside: bool,
            mut ignore_case: bool,
            inside_negative_assertion: bool,
        ) -> std::result::Result<Facts, (bool, String)> {
            self.depth += 1;
            if self.depth > 32 {
                return self.err(true, "Regex nesting exceeds the profile budget.");
            }
            let mut sequence = Facts::empty();
            let mut alternatives = None;
            let mut quoted = false;
            loop {
                if !quoted {
                    self.skip_empty_quotes();
                    if self.xs[self.at..].starts_with(&['\\', 'Q']) {
                        self.at += 2;
                        quoted = true;
                    }
                }
                let Some(ch) = self.xs.get(self.at).copied() else {
                    break;
                };
                if !quoted && ch == ')' {
                    if !inside {
                        return self.err(false, "Unmatched regex closing parenthesis.");
                    }
                    self.at += 1;
                    self.depth -= 1;
                    return Ok(Facts::alternative(alternatives, sequence));
                }
                self.at += 1;
                let mut atom = Facts {
                    guaranteed: BTreeSet::new(),
                    nullable: false,
                    width: Some(ch.len_utf16() as u64),
                    impossible: false,
                };
                let mut repeatable = true;
                if quoted {
                    self.literal(ch.into(), ignore_case);
                    if self.xs[self.at..].starts_with(&['\\', 'E']) {
                        self.at += 2;
                        quoted = false;
                    }
                } else {
                    match ch {
                        '(' => {
                            let opening = self.at - 1;
                            let mut capture = None;
                            let mut child_ignore_case = ignore_case;
                            let numbered = self.xs.get(self.at) != Some(&'?');
                            let mut assertion = None;
                            let mut lookbehind = false;
                            let mut first_positive_lookbehind = false;
                            if self.xs.get(self.at) == Some(&'?') {
                                self.at += 1;
                                match self.xs.get(self.at) {
                                    Some(':') => {
                                        self.at += 1;
                                        if self.xs.get(self.at) == Some(&'<') {
                                            let name: String = self.xs[self.at + 1..]
                                                .iter()
                                                .copied()
                                                .take_while(|ch| ch.is_alphanumeric() || *ch == '_')
                                                .collect();
                                            let end = self.at + 1 + name.chars().count();
                                            if !name.is_empty() && self.xs.get(end) == Some(&'>') {
                                                self.capture_typos.insert(name);
                                            }
                                        }
                                    }
                                    Some('>') => self.at += 1,
                                    Some(flag @ ('=' | '!')) => {
                                        assertion = Some(*flag == '=');
                                        self.at += 1;
                                    }
                                    Some('P') if self.xs.get(self.at + 1) == Some(&'<') => {
                                        self.at += 2;
                                        capture = Some(
                                            self.capture_name(opening, inside_negative_assertion)?,
                                        );
                                    }
                                    Some('(') => {
                                        return self.err(
                                            false,
                                            "Regex groups cannot use conditional branches.",
                                        );
                                    }
                                    Some('<') => {
                                        self.at += 1;
                                        if let Some(flag @ ('=' | '!')) = self.xs.get(self.at) {
                                            assertion = Some(*flag == '=');
                                            lookbehind = true;
                                            first_positive_lookbehind =
                                                *flag == '=' && self.capture_shift.is_none();
                                            self.capture_shift
                                                .get_or_insert(CaptureShift::Lookbehind);
                                            self.at += 1;
                                        } else {
                                            capture = Some(self.capture_name(
                                                opening,
                                                inside_negative_assertion,
                                            )?);
                                        }
                                    }
                                    Some('i' | 'm' | 's' | '-') => {
                                        let mut flags = BTreeSet::new();
                                        let mut minus = false;
                                        let mut disabled = false;
                                        while let Some(flag) = self.xs.get(self.at).copied() {
                                            if flag == '-' {
                                                if minus {
                                                    return self.err(
                                                        false,
                                                        "Repeated inline flag separator.",
                                                    );
                                                }
                                                minus = true;
                                                self.at += 1;
                                                continue;
                                            }
                                            if !"ims".contains(flag) {
                                                break;
                                            }
                                            if !flags.insert(flag) {
                                                return self.err(false, "Duplicate inline flag.");
                                            }
                                            disabled |= minus;
                                            if flag == 'i' {
                                                child_ignore_case = !minus;
                                            }
                                            self.at += 1;
                                        }
                                        if flags.is_empty() || minus && !disabled {
                                            return self.err(false, "Inline flags require a modifier after a separator.");
                                        }
                                        if self.xs.get(self.at) == Some(&')') {
                                            ignore_case = child_ignore_case;
                                            self.at += 1;
                                            self.skip_empty_quotes();
                                            if self.quantifier().is_some() {
                                                return self.err(
                                                    false,
                                                    "Cannot quantify a regex flag change.",
                                                );
                                            }
                                            continue;
                                        }
                                        if self.xs.get(self.at) != Some(&':') {
                                            return self.err(true, "Unqualified inline modifier.");
                                        }
                                        self.at += 1;
                                    }
                                    None | Some(')') => {
                                        return self.err(false, "Incomplete regex group prefix.");
                                    }
                                    _ => {
                                        return self.err(
                                            true,
                                            "CQLmatic does not recognize this regex group prefix.",
                                        );
                                    }
                                }
                            }
                            let group = (numbered || capture.is_some()).then(|| {
                                let group = self.closed_groups.len();
                                self.closed_groups.push(false);
                                group
                            });
                            atom = self.group(
                                true,
                                child_ignore_case,
                                inside_negative_assertion || assertion == Some(false),
                            )?;
                            if first_positive_lookbehind {
                                self.positive_lookbehind_end = Some(self.at);
                            }
                            if let Some(group) = group {
                                self.closed_groups[group] = true;
                            }
                            if let Some(positive) = assertion {
                                if lookbehind && atom.width.is_none() {
                                    return self.err(
                                        false,
                                        "A lookbehind must match a fixed input length.",
                                    );
                                }
                                if !positive {
                                    atom.guaranteed.clear();
                                    atom.impossible = false;
                                }
                                repeatable = false;
                                atom.nullable = true;
                                atom.width = Some(0);
                            }
                            if !atom.nullable
                                && !atom.impossible
                                && let Some(name) = capture
                            {
                                atom.guaranteed.insert(name);
                            }
                        }
                        '[' => self.class(ignore_case)?,
                        '\\' => match self.escape(false)? {
                            Escape::Anchor => {
                                repeatable = false;
                                atom.nullable = true;
                                atom.width = Some(0);
                            }
                            Escape::Class => {}
                            Escape::LineBreak => atom.width = None,
                            Escape::Backreference => {
                                atom.nullable = true;
                                atom.width = None;
                            }
                            Escape::Literal(value) => {
                                self.literal(value, ignore_case);
                                atom.width = Some(if value > u32::from(u16::MAX) { 2 } else { 1 });
                            }
                        },
                        '^' | '$' => {
                            repeatable = false;
                            atom.nullable = true;
                            atom.width = Some(0);
                        }
                        '|' => {
                            alternatives = Some(Facts::alternative(alternatives, sequence));
                            sequence = Facts::empty();
                            continue;
                        }
                        '*' | '+' | '?' => {
                            return self.err(false, format!(
                                "`{ch}` has nothing to repeat. Use `.*` for any text, or leave it out when the regex already finds the text anywhere."
                            ));
                        }
                        _ => self.literal(ch.into(), ignore_case),
                    }
                }
                if !quoted {
                    self.skip_empty_quotes();
                    let tail = &self.xs[self.at..];
                    if self.omitted_minimum.is_none() && repeatable && tail.starts_with(&['{', ','])
                    {
                        let digits = tail[2..].iter().take_while(|c| c.is_ascii_digit()).count();
                        if digits > 0 && tail.get(2 + digits) == Some(&'}') {
                            self.omitted_minimum = Some(tail[2..2 + digits].iter().collect());
                        }
                    }
                }
                if !quoted && let Some(next) = self.quantifier() {
                    if !repeatable {
                        return self.err(false, "Cannot quantify an anchor.");
                    }
                    self.at += 1;
                    let (min, max) = match next {
                        '*' => (0, None),
                        '+' => (1, None),
                        '?' => (0, Some(1)),
                        _ => {
                            let Some(min) = self.count()? else {
                                return self.err(false, "Unclosed regex repetition.");
                            };
                            let max = if self.xs.get(self.at) == Some(&',') {
                                self.at += 1;
                                self.count()?
                            } else {
                                Some(min)
                            };
                            if self.xs.get(self.at) != Some(&'}') {
                                return self.err(false, "Unclosed regex repetition.");
                            }
                            self.at += 1;
                            if let Some(max) = max.filter(|&max| max < min) {
                                self.reversed_bounds.get_or_insert((min, max));
                                atom.guaranteed.clear();
                                atom.nullable = false;
                                atom.impossible = true;
                            }
                            if min > REGEX_REPETITION_LIMIT
                                || max.is_some_and(|n| n > REGEX_REPETITION_LIMIT)
                            {
                                self.repetition_limit_exceeded = true;
                            }
                            (min, max)
                        }
                    };
                    if min == 0 {
                        atom.guaranteed.clear();
                        atom.nullable = true;
                        atom.impossible = false;
                    }
                    atom.width = match (atom.width, max) {
                        (_, Some(0)) | (Some(0), _) => Some(0),
                        (Some(width), Some(max)) if min == max => width.checked_mul(min.into()),
                        _ => None,
                    };
                    if matches!(self.xs.get(self.at), Some('?' | '+')) {
                        self.at += 1;
                    }
                    self.skip_empty_quotes();
                    if self.quantifier().is_some() {
                        return self.err(
                            false,
                            "A regex atom takes one quantifier with at most one modifier.",
                        );
                    }
                }
                sequence.guaranteed.extend(atom.guaranteed);
                sequence.nullable &= atom.nullable;
                sequence.impossible |= atom.impossible;
                sequence.width = sequence
                    .width
                    .zip(atom.width)
                    .and_then(|(left, right)| left.checked_add(right));
            }
            self.depth -= 1;
            if inside {
                self.err(false, "Unclosed regex group.")
            } else {
                Ok(Facts::alternative(alternatives, sequence))
            }
        }
        fn capture_name(
            &mut self,
            opening: usize,
            inside_negative_assertion: bool,
        ) -> std::result::Result<String, (bool, String)> {
            let start = self.at;
            let Some(&first) = self.xs.get(start).filter(|&&ch| ch != '>') else {
                return self.err(false, "Invalid regex capture name.");
            };
            if !(first.is_alphanumeric() || "_@#".contains(first)) {
                return self.err(
                    true,
                    "Start the regex capture name with a letter, digit, _, @, or #.",
                );
            }
            self.at += 1;
            while self
                .xs
                .get(self.at)
                .is_some_and(|&ch| ch.is_alphanumeric() || "_.-[]".contains(ch))
            {
                self.at += 1;
            }
            match self.xs.get(self.at) {
                Some('>') if self.at > start + 1 || !matches!(first, '@' | '#') => {}
                Some('>' | '@' | '#') | None => {
                    return self.err(false, "Invalid regex capture name.");
                }
                Some(_) => {
                    return self.err(
                        true,
                        "CQLmatic does not recognize a character in the regex capture name.",
                    );
                }
            }
            let name = self.xs[start..self.at].iter().collect::<String>();
            if !self.names.insert(name.clone()) {
                self.repeated_names.insert(name.clone());
            }
            if !inside_negative_assertion {
                self.output_names.insert(name.clone());
                if let Some(cause) = self.capture_shift {
                    let cause = if self.positive_lookbehind_end == Some(opening) {
                        CaptureShift::AdjacentPositiveLookbehind
                    } else {
                        cause
                    };
                    self.shifted_captures.entry(name.clone()).or_insert(cause);
                }
            }
            self.at += 1;
            Ok(name)
        }
    }
    let mut rx = Rx {
        xs: pattern.chars().collect(),
        at: 0,
        depth: 0,
        names: BTreeSet::new(),
        output_names: BTreeSet::new(),
        repeated_names: BTreeSet::new(),
        capture_shift: None,
        positive_lookbehind_end: None,
        shifted_captures: BTreeMap::new(),
        closed_groups: Vec::new(),
        cased_literal: None,
        reversed_bounds: None,
        omitted_minimum: None,
        repetition_limit_exceeded: false,
        posix_class: None,
        capture_typos: BTreeSet::new(),
    };
    let facts = rx.group(false, ignore_case, false)?;
    let mut guaranteed = facts.guaranteed;
    if facts.impossible || rx.repetition_limit_exceeded {
        guaranteed.clear();
    } else {
        // Match paths alone cannot establish how an engine resolves repeated names.
        guaranteed.retain(|name| {
            !rx.repeated_names.contains(name) && !rx.shifted_captures.contains_key(name)
        });
    }
    Ok(RegexAnalysis {
        captures: rx.names,
        output_names: rx.output_names,
        capture_count: rx.closed_groups.len(),
        shifted_captures: rx.shifted_captures,
        guaranteed,
        cased_literal: rx.cased_literal,
        reversed_bounds: rx.reversed_bounds,
        omitted_minimum: rx.omitted_minimum,
        repetition_limit_exceeded: rx.repetition_limit_exceeded,
        posix_class: rx.posix_class,
        capture_typos: rx.capture_typos,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check(q: &str) -> Report {
        validate(&super::super::parser::parse(q).unwrap(), q)
    }
    #[test]
    fn decimal_literal_comparison_preserves_boundaries_and_signs() {
        for (text, bound, expected) in [
            ("100.0000000000000001", 100.0, Ordering::Greater),
            ("99.9999999999999999", 100.0, Ordering::Less),
            ("100.000", 100.0, Ordering::Equal),
            ("1e2", 100.0, Ordering::Equal),
            ("-0.1", 0.0, Ordering::Less),
            ("-100.0000000000000001", -100.0, Ordering::Less),
            ("-99.9999999999999999", -100.0, Ordering::Greater),
            ("-0.0", 0.0, Ordering::Equal),
            ("0.99999999999999999", 1.0, Ordering::Less),
            ("1e-400", 0.0, Ordering::Greater),
            ("1.0e-9223372036854775808", 0.0, Ordering::Greater),
            (
                "1e-999999999999999999999999999999999999999999",
                1.0,
                Ordering::Less,
            ),
            (
                "0e999999999999999999999999999999999999999999",
                0.0,
                Ordering::Equal,
            ),
        ] {
            let value = Value::Number(text.into());
            assert_eq!(
                compare_numeric_literal(&value, bound),
                Some(expected),
                "{text}"
            );
            let negative = Value::Unary {
                op: "-".into(),
                value: Box::new(value),
            };
            assert_eq!(
                compare_numeric_literal(&negative, -bound),
                Some(expected.reverse()),
                "-{text}"
            );
        }
        assert_eq!(
            compare_numeric_literal(&Value::Number("1e400".into()), 100.0),
            None
        );
    }
    #[test]
    fn signature_checks_are_not_parse_checks() {
        assert_eq!(check("count(foo=1)").status, Acceptance::Rejected);
        assert_eq!(check("counnt()").status, Acceptance::Unknown);
        assert_eq!(check("count(distinct=wat)").status, Acceptance::Rejected);
    }
    #[test]
    fn max_group_ceiling_is_informational() {
        let report = check("groupBy([host], limit=max)");
        assert_eq!(report.status, Acceptance::Accepted);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| { d.code == "CQL_GROUPBY_LIMIT" && d.severity == Severity::Info })
        );
    }
    #[test]
    fn source_and_synthetic_rules_are_structural() {
        let r = check("x=1 | createEvents([\"a=1\"]) | a=1");
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.code == "CQL_SOURCE_DISCARDS_INPUT")
        );
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.code == "CQL_SYNTHETIC_FIELD_BEFORE_PARSE")
        );
        assert!(
            !check("createEvents([\"a=1\"]) | kvParse() | a=1")
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_SYNTHETIC_FIELD_BEFORE_PARSE")
        );
    }
    #[test]
    fn regex_profiles_are_conservative() {
        assert!(regex_syntax("\\Atext\\*\\z").is_ok());
        assert!(regex_syntax("[z-a]").is_err());
        assert!(regex_syntax("(?=a)").is_ok());
        assert!(regex_syntax("\\bword").is_ok());
        assert!(regex_syntax("[abc").is_err());
        assert!(regex_syntax("(?<ctx>a.{0,100000})").is_ok());
        assert_eq!(
            regex_syntax("(?<ctx>a.{0,100001})").unwrap_err(),
            (true, REGEX_REPETITION_LIMIT_MESSAGE.into())
        );
        let over = regex_analysis("(?<ctx>a.{0,100001})").unwrap();
        assert!(over.repetition_limit_exceeded);
        assert!(over.captures.contains("ctx"));
        assert!(over.guaranteed.is_empty());
        let reversed = regex_analysis("(?<ctx>a.{2000,1001})").unwrap();
        assert_eq!(reversed.reversed_bounds, Some((2000, 1001)));
        assert!(reversed.guaranteed.is_empty());
    }
}
