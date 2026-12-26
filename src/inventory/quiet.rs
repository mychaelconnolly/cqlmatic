//! A finished search that counted zero events is evidence. A user can record its source as known
//! to be quiet, until later evidence shows events.
use super::*;
use crate::discovery::DiscoverReport;

/// What one search counted for a source over a native run's whole window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeVolume {
    pub events: u64,
    pub start: String,
    pub end: String,
    pub retrieved_at: String,
}

/// The user's record that a source is known to be quiet, bound to the run that counted zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KnownQuietSource {
    pub source_id: String,
    pub reason: String,
    pub reviewed_at: String,
    /// The inventory's own run with the zero; otherwise `native_run_id` names the imported one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_run_id: Option<String>,
    /// The evidence that ended this record. It stays when that evidence is replaced or pruned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events_since: Option<EventsSeen>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KnownQuietStatus {
    /// False once later evidence shows events; `events_since` then holds that evidence.
    pub active: bool,
    pub reason: String,
    pub reviewed_at: String,
    pub events: u64,
    pub start: String,
    pub end: String,
    pub view: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events_since: Option<EventsSeen>,
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum EventsEvidence {
    Census,
    Refresh,
    DiscoveryRun,
    NativeRun,
    QueryResult,
    Pack,
}

/// Saved evidence that a source had events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EventsSeen {
    pub evidence: EventsEvidence,
    /// The count, when the evidence is a census or a refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<u64>,
    /// Absent when an imported pack gives a retrieval time but no window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    pub end: String,
}

impl EventsSeen {
    fn describe(&self) -> String {
        let evidence = match self.evidence {
            EventsEvidence::Census => "a saved census",
            EventsEvidence::Refresh => "an imported refresh",
            EventsEvidence::DiscoveryRun => "a discovery run",
            EventsEvidence::NativeRun => "an imported native run",
            EventsEvidence::QueryResult => "an imported query result",
            EventsEvidence::Pack => "a pack",
        };
        match &self.start {
            Some(start) => format!("{evidence} over {start}/{}", self.end),
            None => format!("{evidence} retrieved {}", self.end),
        }
    }

    /// The next step for a source with this evidence beside its zero.
    fn next_step(&self, zero: &Zero<'_>) -> String {
        let seen = self.describe();
        let window = self.start.as_deref().and_then(|start| {
            let from = moment(start)?;
            Some((start, from, moment(&self.end)? - from))
        });
        // Only a window that began after the start of the zero can show that events came back.
        let earlier =
            window.is_some_and(|(_, from, _)| moment(zero.start).is_some_and(|zero| from <= zero));
        let finding = if earlier {
            format!(
                "The latest run counted zero events for this source over {}/{}, but {seen} shows events for it.",
                zero.start, zero.end
            )
        } else {
            format!("This source has events again: {seen} shows them.")
        };
        let measure = match window {
            // One run covers at most seven days.
            Some((start, _, length)) if length <= time::Duration::days(7) => {
                format!("this source_id, start {start} and end {}", self.end)
            }
            Some(_) => {
                "this source_id over at most seven days of that window, with events in them".into()
            }
            None => "this source_id over a window with events".into(),
        };
        format!("{finding} Measure it with prepare-discovery, {measure}, or with a native run.")
    }
}

/// A quiet source of a native run that the import did not record, and why.
#[derive(Debug, Clone, Serialize)]
pub struct QuietLeftOut {
    pub source_id: String,
    pub reason: String,
}

const KNOWN_QUIET_NOTE: &str = "This source counts as known quiet until later evidence shows events for it. Its fields are not measured in that window.";
pub const NO_ZERO: &str = "The latest run in the inventory holds no zero for this source. Measure it first. If a native run ended because every selected source had zero events, use import-quiet-run with proof_file.";
pub(super) const QUIET_NEXT: &str = "The latest run counted zero events for this source. Measure a window with events, which can be an earlier one. If the source is known to be quiet, use confirm-quiet-source with source_id, reason and reviewed_at.";
const NOT_LISTED: &str = "The inventory does not list this source. Check its spelling, because a misspelled source also counts zero events. Then add it with confirm-target expected_sources and import the run again.";

/// The run that counted zero events for a source.
pub(super) struct Zero<'a> {
    pub run_index: Option<usize>,
    pub native_run_id: Option<&'a str>,
    pub start: &'a str,
    pub end: &'a str,
    /// Nothing of the run is open, and only sources without events kept it from completing.
    pub finished: bool,
}

impl<'a> Zero<'a> {
    pub(super) fn relay(run_index: usize, run: &'a DiscoveryRun) -> Self {
        Self {
            run_index: Some(run_index),
            native_run_id: None,
            start: &run.start,
            end: &run.end,
            finished: run.status == "complete"
                || run.status == "failed" && run.quiet_source_ids.len() == run.source_ids.len(),
        }
    }
    fn native(run: &'a NativeRun, zero: &'a NativeVolume) -> Self {
        Self {
            run_index: None,
            native_run_id: Some(&run.run_id),
            start: &zero.start,
            end: &zero.end,
            finished: true,
        }
    }
}

/// Events per selector values; the count is known only for a census or a refresh.
type EventRows = Vec<(Scope, Option<u64>)>;

/// Whether events with these selector values count for the source. An omitted selector matches all.
fn covers(source: &Scope, events: &Scope) -> bool {
    (source.repo.is_none() || source.repo == events.repo)
        && (source.type_.is_none() || source.type_ == events.type_)
}

fn capture_rows(snapshot: &RawSnapshot) -> EventRows {
    let Ok(result) = snapshot.normalized_result() else {
        return vec![];
    };
    let rows = result.rows.iter().filter_map(|row| {
        let events = census_events(row).filter(|events| *events > 0)?;
        let scope = Scope {
            repo: census_tag(row, "#repo").ok()?,
            type_: census_tag(row, "#type").ok()?,
            event: None,
        };
        Some((scope, Some(events)))
    });
    rows.collect()
}

/// The wanted sources that a pack shows events for, each with the time of its latest record.
fn pack_events(
    pack: &Pack,
    wanted: impl Fn(&Scope) -> bool,
) -> Vec<(Scope, Option<String>, String)> {
    let mut records = Vec::new();
    for raw in &pack.data.sources {
        let selector = |name: &str| raw["selectors"][name].as_str().map(str::to_owned);
        let scope = Scope {
            repo: selector("repo"),
            type_: selector("type"),
            event: None,
        };
        if wanted(&scope) {
            records.push((scope, raw));
        }
    }
    if records.is_empty() {
        return vec![];
    }
    let index = environment::PackIndex::new(pack);
    let mut latest = BTreeMap::new();
    for (scope, raw) in records {
        if let Some(id) = raw["id"].as_str() {
            latest.insert(id, (scope, source_time(&index, raw)));
        }
    }
    // An observation of a field can be newer than the record of its source.
    for raw in &pack.data.fields {
        let source = raw["source_id"].as_str().and_then(|id| latest.get_mut(id));
        if let Some((_, seen)) = source
            && let Some(time) = field_time(&index, raw)
            && seen
                .as_ref()
                .is_none_or(|(_, end)| moment(&time.1) > moment(end))
        {
            *seen = Some(time);
        }
    }
    let timed = latest.into_values().filter_map(|(scope, seen)| {
        let (start, end) = seen?;
        Some((scope, start, end))
    });
    timed.collect()
}

/// A saved time. A pack can give the day of a retrieval only, which counts as its last second.
fn moment(value: &str) -> Option<time::OffsetDateTime> {
    let value = value.trim();
    environment::parse_time(value).ok().or_else(|| {
        let format = time::macros::format_description!("[year]-[month]-[day]");
        let day = time::Date::parse(value.get(..10)?, format).ok()?;
        Some(day.with_hms(23, 59, 59).ok()?.assume_utc())
    })
}

type EventsTime = (Option<String>, String);

fn source_time(index: &environment::PackIndex<'_>, raw: &Value) -> Option<EventsTime> {
    let record = environment::source(raw).ok()?;
    let evidence = record.evidence.as_ref();
    let observed = evidence.and_then(|e| e.observed);
    if observed == Some(false)
        || !matches!(
            record.inventory_status.as_str(),
            "inventoried" | "observed-only" | "reconciled"
        )
    {
        return None;
    }
    let window = evidence.and_then(|e| e.observation_window.as_deref());
    events_time(
        index,
        observed == Some(true),
        window,
        &record.provenance_ids,
    )
}

/// Only a positive observation of a field needs an event. A name can be listed or declared.
fn field_time(index: &environment::PackIndex<'_>, raw: &Value) -> Option<EventsTime> {
    if raw["evidence_kind"] != "observed" || raw["coverage"]["observed"] != true {
        return None;
    }
    let record = environment::field(raw).ok()?;
    let window = record.observation_window.as_deref();
    events_time(index, true, window, &record.provenance_ids)
}

/// The window of a record that shows events. Without a valid one, its latest retrieval.
fn events_time(
    index: &environment::PackIndex<'_>,
    observed: bool,
    window: Option<&str>,
    provenance_ids: &[String],
) -> Option<EventsTime> {
    let time = |value: &str| environment::parse_time(value).ok();
    let proofs = || index.linked(provenance_ids);
    // As in a check: a partial proof counts for a record that itself says it was observed.
    let shows_events = |proof: &Value| {
        environment::qualified_deployment(proof)
            || observed && environment::deployment_with(proof, "partial")
    };
    if let Some((start, end)) = window.and_then(|window| window.split_once('/'))
        && time(start).zip(time(end)).is_some_and(|(a, b)| a < b)
    {
        // The window says when, so the proof can be stale by now.
        return proofs()
            .any(|proof| shows_events(proof) || environment::deployment_with(proof, "stale"))
            .then(|| (Some(start.to_owned()), end.to_owned()));
    }
    let retrieved = proofs()
        .filter(|proof| shows_events(proof))
        .filter_map(|proof| proof["retrieved_at"].as_str())
        .max_by_key(|date| moment(date))?;
    Some((None, retrieved.to_owned()))
}

/// The volume answers of a verified native run by source ID.
pub fn native_volumes(
    request: &DiscoverRequest,
    report: &DiscoverReport,
) -> Result<BTreeMap<String, NativeVolume>, Diagnostic> {
    let captures = report.captures.iter();
    captures
        .filter(|capture| matches!(capture.probe.kind.as_str(), "volume" | "volume-dataset"))
        .map(|capture| {
            let rows = &capture.receipt.events;
            let volume = NativeVolume {
                events: discovery::base_measurement(&capture.probe.kind, rows)?.0,
                start: request.start.clone(),
                end: request.end.clone(),
                retrieved_at: capture.retrieved_at.clone(),
            };
            Ok((discovery::source_id(&capture.probe.source), volume))
        })
        .collect()
}

impl InventoryState {
    /// The latest run that counted the events of a source, if it counted zero. That is the
    /// inventory's own last such run, or a native run imported after it. Among those a zero counts
    /// only when it is newer than all events: its window ends after theirs, and it was answered
    /// after them. Events of one type also count for a source that selects the whole repository.
    pub(super) fn latest_zero(&self, source_id: &str) -> Option<Zero<'_>> {
        let relay = self
            .discovery_runs
            .iter()
            .enumerate()
            .rfind(|(_, run)| run.has_counted(source_id));
        let time = |value: &str| environment::parse_time(value).ok();
        let selectors = &self.source(source_id)?.selectors;
        let counted = self.sources.iter();
        let counted = counted.filter(|other| covers(selectors, &other.selectors));
        let counted = Vec::from_iter(counted.map(|other| &other.id));
        let (mut zeros, mut events) = (Vec::new(), Vec::new());
        for run in self
            .native_runs
            .iter()
            .filter(|run| relay.is_none_or(|(index, _)| index < run.after_relay))
        {
            for id in &counted {
                if let Some(volume) = run.volumes.get(*id) {
                    let at = (time(&volume.end), time(&volume.retrieved_at));
                    if volume.events > 0 {
                        events.push(at);
                    } else if *id == source_id {
                        zeros.push((at, Zero::native(run, volume)));
                    }
                } else if let Some(credited) = run.sources.get(*id) {
                    let answered = credited.retrieved_at.as_ref().unwrap_or(&credited.end);
                    events.push((time(&credited.end), time(answered)));
                }
            }
        }
        if !zeros.is_empty() || !events.is_empty() {
            let newer = |(end, answered)| events.iter().all(|(e, a)| *e < end && *a < answered);
            return zeros
                .into_iter()
                .filter(|(at, _)| newer(*at))
                .max_by_key(|(at, _)| *at)
                .map(|(_, zero)| zero);
        }
        let (index, run) = relay?;
        let quiet = run.quiet_source_ids.iter().any(|id| id == source_id);
        quiet.then(|| Zero::relay(index, run))
    }

    /// Every zero that the inventory holds for a source.
    fn zeros<'a>(&'a self, source_id: &'a str) -> impl Iterator<Item = Zero<'a>> {
        let runs = self.discovery_runs.iter().enumerate();
        runs.filter(move |(_, run)| run.quiet_source_ids.iter().any(|id| id == source_id))
            .map(|(index, run)| Zero::relay(index, run))
            .chain(self.native_runs.iter().filter_map(move |run| {
                let zero = run.volumes.get(source_id).filter(|v| v.events == 0)?;
                Some(Zero::native(run, zero))
            }))
    }

    pub(super) fn latest_zeros(&self) -> BTreeMap<&str, Zero<'_>> {
        let ids = self.sources.iter().map(|source| source.id.as_str());
        ids.filter_map(|id| Some((id, self.latest_zero(id)?)))
            .collect()
    }

    /// The next step for every source whose latest run counted zero events, unless the user
    /// recorded it as known quiet.
    pub(super) fn quiet_steps(
        &self,
        zeros: &BTreeMap<&str, Zero<'_>>,
        active: Option<&Pack>,
    ) -> BTreeMap<String, String> {
        let marked = |id: &str| {
            let mut marks = self.known_quiet_sources.iter();
            marks.any(|mark| mark.source_id == id && mark.is_active())
        };
        let open = zeros.iter().filter(|(id, _)| !marked(id));
        let events = self.events_since(active, open.clone().map(|(id, zero)| (*id, zero.end)));
        let step = |id: &str, zero: &Zero<'_>| match events.get(id) {
            Some(seen) => seen.next_step(zero),
            None => QUIET_NEXT.to_owned(),
        };
        open.map(|(id, zero)| ((*id).to_owned(), step(id, zero)))
            .collect()
    }
    pub fn quiet_next_actions(&self, active: Option<&Pack>) -> BTreeMap<String, String> {
        self.quiet_steps(&self.latest_zeros(), active)
    }

    /// Per source and end of its zero: the latest saved events whose window ends then or later.
    pub(super) fn events_since<'a>(
        &self,
        active: Option<&Pack>,
        zeros: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> BTreeMap<String, EventsSeen> {
        let zeros: Vec<_> = zeros
            .into_iter()
            .filter_map(|(id, end)| Some((self.source(id)?, moment(end)?)))
            .collect();
        let Some(earliest) = zeros.iter().map(|(_, at)| *at).min() else {
            return BTreeMap::new();
        };
        let mut found = BTreeMap::<String, (time::OffsetDateTime, EventsSeen)>::new();
        let mut add = |evidence, start: Option<&str>, end: &str, rows: EventRows| {
            let Some(at) = moment(end) else { return };
            for (source, _) in zeros.iter().filter(|(_, zero)| at >= *zero) {
                let mut counts = rows
                    .iter()
                    .filter(|(scope, _)| covers(&source.selectors, scope))
                    .map(|(_, events)| *events)
                    .peekable();
                let latest = found.get(&source.id).is_none_or(|(latest, _)| at > *latest);
                if latest && counts.peek().is_some() {
                    let seen = EventsSeen {
                        evidence,
                        events: counts.flatten().reduce(u64::saturating_add),
                        start: start.map(str::to_owned),
                        end: end.to_owned(),
                    };
                    found.insert(source.id.clone(), (at, seen));
                }
            }
        };
        let listed = |id: &String| Some((self.source(id)?.selectors.clone(), None));
        for (evidence, plan, snapshot) in census_captures(self) {
            if moment(&plan.end) >= Some(earliest) {
                let rows = capture_rows(snapshot);
                add(evidence, Some(&plan.start), &plan.end, rows);
            }
        }
        for run in &self.discovery_runs {
            let rows = run.with_events().filter_map(listed).collect();
            let evidence = EventsEvidence::DiscoveryRun;
            add(evidence, Some(&run.start), &run.end, rows);
        }
        for run in &self.native_runs {
            let credited = run.sources.iter();
            let credited = credited.map(|(id, c)| (id, c.start.as_deref(), &c.end));
            let other = run.volumes.iter().filter(|(_, v)| v.events > 0);
            let other = other.map(|(id, v)| (id, Some(v.start.as_str()), &v.end));
            for (id, start, end) in credited.chain(other) {
                let rows = Vec::from_iter(listed(id));
                add(EventsEvidence::NativeRun, start, end, rows);
            }
        }
        for query in self
            .query_observations
            .iter()
            .filter(|q| !q.fields.is_empty())
        {
            let rows = Vec::from_iter(listed(&query.source_id));
            let evidence = EventsEvidence::QueryResult;
            add(evidence, Some(&query.start), &query.end, rows);
        }
        for mark in &self.known_quiet_sources {
            if let Some((seen, (scope, _))) =
                mark.events_since.as_ref().zip(listed(&mark.source_id))
            {
                let rows = vec![(scope, seen.events)];
                add(seen.evidence, seen.start.as_deref(), &seen.end, rows);
            }
        }
        let wanted = |scope: &Scope| zeros.iter().any(|(s, _)| covers(&s.selectors, scope));
        for (scope, start, end) in active.iter().flat_map(|pack| pack_events(pack, wanted)) {
            let rows = vec![(scope, None)];
            add(EventsEvidence::Pack, start.as_deref(), &end, rows);
        }
        found
            .into_iter()
            .map(|(id, (_, seen))| (id, seen))
            .collect()
    }

    /// What the volume answers of a native run add to its record: every answer for a listed source
    /// that the record does not hold yet. A zero with later events is left out, with the reason.
    pub fn new_volumes(
        &self,
        run: &NativeRun,
        mut volumes: BTreeMap<String, NativeVolume>,
        active: Option<&Pack>,
    ) -> (BTreeMap<String, NativeVolume>, Vec<QuietLeftOut>) {
        volumes.retain(|id, _| !run.volumes.contains_key(id) && !run.sources.contains_key(id));
        let zeros = volumes.iter().filter(|(_, v)| v.events == 0);
        let events = self.events_since(active, zeros.map(|(id, v)| (id.as_str(), v.end.as_str())));
        let mut left_out = Vec::new();
        volumes.retain(|id, _| {
            let reason = if self.source(id).is_none() {
                NOT_LISTED.to_owned()
            } else if let Some(seen) = events.get(id) {
                format!(
                    "Later evidence shows events for this source: {}. This run's window does not end after it.",
                    seen.describe()
                )
            } else {
                return true;
            };
            left_out.push(QuietLeftOut {
                source_id: id.clone(),
                reason,
            });
            false
        });
        (volumes, left_out)
    }

    /// Record that a source is known to be quiet, on the zero of its latest run.
    pub fn confirm_quiet_source(
        &mut self,
        source_id: &str,
        reason: String,
        reviewed_at: String,
        active: Option<&Pack>,
    ) -> Result<(), Diagnostic> {
        text(&reason)?;
        environment::parse_time(&reviewed_at)?;
        self.source_mut(source_id)?;
        let zero = self.latest_zero(source_id).ok_or_else(|| fail(NO_ZERO))?;
        if let Some(seen) = self
            .events_since(active, [(source_id, zero.end)])
            .remove(source_id)
        {
            return Err(fail(&format!(
                "Later evidence shows events for this source: {}. Measure a window that ends after it. Only a zero without later events supports known quiet.",
                seen.describe()
            )));
        }
        let mark = KnownQuietSource {
            source_id: source_id.into(),
            reason,
            reviewed_at,
            run_index: zero.run_index,
            native_run_id: zero.native_run_id.map(str::to_owned),
            events_since: None,
        };
        self.known_quiet_sources
            .retain(|known| known.source_id != source_id);
        self.known_quiet_sources.push(mark);
        Ok(())
    }

    /// End every record that saved evidence contradicts, and keep that evidence with it.
    pub fn end_known_quiet(&mut self, active: Option<&Pack>) {
        let open = self.known_quiet_sources.iter().filter_map(|mark| {
            let zero = self.marked_zero(mark).filter(|_| mark.is_active())?;
            Some((mark.source_id.as_str(), zero.end))
        });
        let mut events = self.events_since(active, open);
        for mark in &mut self.known_quiet_sources {
            if mark.is_active() {
                mark.events_since = events.remove(&mark.source_id);
            }
        }
    }

    /// The zero that a record rests on.
    fn marked_zero<'a>(&'a self, mark: &'a KnownQuietSource) -> Option<Zero<'a>> {
        self.zeros(&mark.source_id).find(|zero| {
            zero.run_index == mark.run_index && zero.native_run_id == mark.native_run_id.as_deref()
        })
    }

    pub(super) fn validate_known_quiet_sources(&self) -> Result<(), Diagnostic> {
        let mut seen = BTreeSet::new();
        for mark in &self.known_quiet_sources {
            text(&mark.reason)?;
            environment::parse_time(&mark.reviewed_at)?;
            if let Some(events) = &mark.events_since {
                let valid = moment(&events.end);
                valid.ok_or_else(|| fail("A known quiet source holds an invalid time."))?;
            }
            if !seen.insert(&mark.source_id)
                || self.source(&mark.source_id).is_none()
                || self.marked_zero(mark).is_none()
            {
                return Err(fail(
                    "A known quiet source must name one saved source and a run that counted zero events for it.",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn known_quiet_status(&self, source_id: &str) -> Option<KnownQuietStatus> {
        let mark = self
            .known_quiet_sources
            .iter()
            .find(|mark| mark.source_id == source_id)?;
        let zero = self.marked_zero(mark)?;
        Some(KnownQuietStatus {
            active: mark.is_active(),
            reason: mark.reason.clone(),
            reviewed_at: mark.reviewed_at.clone(),
            events: 0,
            start: zero.start.into(),
            end: zero.end.into(),
            view: self.target.as_ref()?.environment.view.clone(),
            run_index: mark.run_index,
            native_run_id: mark.native_run_id.clone(),
            events_since: mark.events_since.clone(),
            note: match &mark.events_since {
                None => KNOWN_QUIET_NOTE.into(),
                Some(seen) => format!(
                    "This record ended, because {} showed events for the source.",
                    seen.describe()
                ),
            },
        })
    }

    fn source(&self, id: &str) -> Option<&InventorySource> {
        self.sources.iter().find(|source| source.id == id)
    }
}

impl KnownQuietSource {
    pub fn is_active(&self) -> bool {
        self.events_since.is_none()
    }
}

impl SourceStatus {
    /// Marked by the user, not contradicted, and not measured by a later run either.
    pub fn is_known_quiet(&self) -> bool {
        self.known_quiet.as_ref().is_some_and(|known| known.active)
            && self.measurements != Progress::Done
    }
}

/// Every source whose missing measurement is still work.
pub(super) fn measurable(sources: &[SourceStatus]) -> std::borrow::Cow<'_, [SourceStatus]> {
    if sources.iter().any(|source| source.measurement_excused) {
        let open = sources.iter().filter(|source| !source.measurement_excused);
        open.cloned().collect::<Vec<_>>().into()
    } else {
        sources.into()
    }
}

impl InventoryStatus {
    /// "complete except N known quiet sources", with what is complete; never without the exception.
    pub fn known_quiet_completion(&self) -> Option<String> {
        self.complete_except_known_quiet.then(|| {
            let count = self.known_quiet_source_count;
            format!(
                "{}complete except {count} known quiet {}",
                if self.target_scope == Some(TargetScope::FullEnvironment) {
                    ""
                } else {
                    "selected sources "
                },
                if count == 1 { "source" } else { "sources" }
            )
        })
    }
}
