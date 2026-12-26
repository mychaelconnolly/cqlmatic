#![allow(dead_code)]
//! A made-up tenant. It answers every search that discovery asks for from a list of events.

use cqlmatic::{
    contracts::{Diagnostic, Scope},
    discovery::{self, DiscoverReport, DiscoverRequest, Probe},
    environment::Pack,
    network::SearchBackend,
};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

pub const START: &str = "2026-01-01T00:00:00Z";
pub const END: &str = "2026-01-02T00:00:00Z";
pub const SAMPLE: &str = "2026-01-01T23:45:00Z/2026-01-02T00:00:00Z";
pub const WHOLE: &str = "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z";
pub const REPO: &str = "synthetic_repo";
pub const TYPE: &str = "example-parser";

/// Events of one minute that are all alike.
#[derive(Clone)]
pub struct Events {
    pub minute: i64,
    pub count: u64,
    pub fields: BTreeMap<String, String>,
}

/// One entry for each minute of the day. `count` events of `REPO` and `TYPE` have the fields that
/// `fields` gives for the minute.
pub fn day(count: u64, fields: impl Fn(i64) -> Vec<(&'static str, &'static str)>) -> Tenant {
    let minutes = (0..1440).map(|minute| Events {
        minute,
        count,
        fields: [("#repo", REPO), ("#type", TYPE)]
            .into_iter()
            .chain(fields(minute))
            .map(|(name, value)| (name.into(), value.into()))
            .collect(),
    });
    Tenant(minutes.collect())
}

#[derive(Clone)]
pub struct Tenant(pub Vec<Events>);

fn minute(instant: &str) -> i64 {
    let format = &time::format_description::well_known::Rfc3339;
    let first = time::OffsetDateTime::parse(START, format).unwrap();
    (time::OffsetDateTime::parse(instant, format).unwrap() - first).whole_minutes()
}

impl Tenant {
    fn events(&self, p: &Probe) -> Vec<&Events> {
        let (start, end) = (minute(&p.start), minute(&p.end));
        let is = |events: &Events, name: &str, value: &Option<String>| {
            value.is_none() || events.fields.get(name) == value.as_ref()
        };
        self.0
            .iter()
            .filter(|e| (start..end).contains(&e.minute))
            .filter(|e| is(e, "#repo", &p.source.repo) && is(e, "#type", &p.source.type_))
            .collect()
    }

    pub fn rows(&self, p: &Probe) -> Vec<Value> {
        let events = self.events(p);
        let count = |keep: &dyn Fn(&Events) -> bool| -> u64 {
            events.iter().filter(|e| keep(e)).map(|e| e.count).sum()
        };
        let total = count(&|_| true);
        let groups = |field: &str| {
            let mut groups = BTreeMap::<&str, u64>::new();
            for e in &events {
                if let Some(value) = e.fields.get(field) {
                    *groups.entry(value).or_default() += e.count;
                }
            }
            let mut groups = Vec::from_iter(groups);
            groups.sort_by_key(|(value, count)| (std::cmp::Reverse(*count), *value));
            groups
        };
        match p.kind.as_str() {
            "census" => {
                let mut rows = BTreeMap::<Vec<Option<&String>>, (u64, i64)>::new();
                for e in &events {
                    let key = ["#repo", "#type", "@sourcetype"].map(|name| e.fields.get(name));
                    let row = rows.entry(key.to_vec()).or_default();
                    *row = (row.0 + e.count, row.1.max(e.minute));
                }
                let row = |(key, (events, last)): (Vec<Option<&String>>, (u64, i64))| {
                    let mut row = json!({"events": events.to_string()});
                    for (name, value) in ["#repo", "#type", "@sourcetype"].iter().zip(key) {
                        if let Some(value) = value {
                            row[*name] = json!(value);
                        }
                    }
                    if p.query.contains("max(@timestamp, as=last_event)") {
                        // 2026-01-01T00:00:00Z in milliseconds.
                        row["last_event"] = json!((1_767_225_600_000 + last * 60_000).to_string());
                    }
                    row
                };
                rows.into_iter().map(row).collect()
            }
            "volume" => vec![json!({"events": total.to_string()})],
            "volume-dataset" => {
                let datasets = groups("#event.dataset");
                if datasets.is_empty() {
                    return vec![json!({"total": total.to_string()})];
                }
                datasets
                    .into_iter()
                    .map(|(value, n)| json!({"#event.dataset":value,"events":n.to_string(),"total":total.to_string()}))
                    .collect()
            }
            "fieldset" | "kind-fieldset" => {
                let kind = p.field.as_deref();
                let names: BTreeSet<&String> = events
                    .iter()
                    .filter(|e| match kind.map(|kind| (kind, e.fields.get(kind))) {
                        None => true,
                        Some((kind, Some(value))) => {
                            p.query.contains(&format!("| {kind} = \"{value}\" |"))
                        }
                        Some((kind, None)) => !p.query.contains(&format!("| {kind} = \"")),
                    })
                    .flat_map(|e| e.fields.keys())
                    .collect();
                names
                    .into_iter()
                    .take(20_000)
                    .map(|name| json!({"field": name}))
                    .collect()
            }
            "tag-batch" | "population" => {
                let mut row = json!({"total": total.to_string()});
                for (column, field) in p.fields.iter().enumerate() {
                    row[format!("c{column}")] =
                        json!(count(&|e| e.fields.contains_key(field)).to_string());
                }
                vec![row]
            }
            "record-kind-facet" | "value-facet" => {
                let field = p.field.as_deref().unwrap();
                let limit = if p.kind == "value-facet" { 25 } else { 50 };
                groups(field)
                    .into_iter()
                    .take(limit)
                    .map(|(value, n)| json!({field: value, "events": n.to_string()}))
                    .collect()
            }
            "value-sample" => {
                let filtered = p.query.contains("*");
                events
                    .iter()
                    .rev()
                    .filter(|e| !filtered || p.fields.iter().any(|f| e.fields.contains_key(f)))
                    .take(10)
                    .map(|e| {
                        let projected = p
                            .fields
                            .iter()
                            .filter_map(|f| e.fields.get(f).map(|value| (f.clone(), json!(value))));
                        Value::Object(Map::from_iter(projected))
                    })
                    .collect()
            }
            other => panic!("unexpected search {other}: {}", p.query),
        }
    }

    /// Every search that the relay asks for, in order.
    pub fn searches(&self, r: &DiscoverRequest) -> Vec<Probe> {
        self.answers(r).0
    }

    fn answers(&self, r: &DiscoverRequest) -> (Vec<Probe>, BTreeMap<String, Vec<Value>>) {
        let (mut probes, mut answers) = (Vec::new(), BTreeMap::new());
        loop {
            let pending = discovery::frontier(r, &answers).unwrap();
            if pending.is_empty() {
                return (probes, answers);
            }
            for p in pending {
                let id = discovery::probe_id(r.repository(), &p);
                assert!(answers.insert(id, self.rows(&p)).is_none(), "{p:?}");
                probes.push(p);
            }
        }
    }

    /// The searches and the map of a run. The relay and a native run ask for the same searches.
    pub fn discover(&self, r: &DiscoverRequest) -> (Vec<Probe>, Pack, DiscoverReport) {
        self.discover_at(r, &r.end.replace(":00Z", ":05Z"))
    }

    /// The same for a run whose first answer came at this time, and one more each second.
    pub fn discover_at(
        &self,
        r: &DiscoverRequest,
        observed_at: &str,
    ) -> (Vec<Probe>, Pack, DiscoverReport) {
        let (probes, answers) = self.answers(r);
        let mut backend = Backend {
            answers,
            jobs: Vec::new(),
            observed_at: observed_at.into(),
        };
        let (pack, report) = discovery::execute(r, &mut backend);
        assert_eq!(report.status, "complete", "{:?}", report.diagnostics);
        assert_eq!(
            BTreeSet::from_iter(&backend.jobs),
            BTreeSet::from_iter(backend.answers.keys())
        );
        assert_eq!(backend.jobs.len(), probes.len());
        (probes, pack.unwrap(), report)
    }
}

pub struct Backend {
    answers: BTreeMap<String, Vec<Value>>,
    jobs: Vec<String>,
    observed_at: String,
}
impl SearchBackend for Backend {
    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        self.jobs
            .push(discovery::probe_id_for(view, query, start, end));
        Ok(format!("job-{}", self.jobs.len()))
    }
    fn poll(&mut self, _: &str, job: &str, _: Instant) -> Result<Value, Diagnostic> {
        let index: usize = job.strip_prefix("job-").unwrap().parse().unwrap();
        let events = &self.answers[&self.jobs[index - 1]];
        Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":events}))
    }
    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        Ok(())
    }
    fn observed_at(&self, job: &str) -> Option<String> {
        let format = &time::format_description::well_known::Rfc3339;
        let first = time::OffsetDateTime::parse(&self.observed_at, format).unwrap();
        let answers: i64 = job.strip_prefix("job-").unwrap().parse().unwrap();
        let time = first + time::Duration::seconds(answers - 1);
        Some(time.format(format).unwrap())
    }
}

/// A request for the whole day of `REPO` and `TYPE`. `cap` is the field limit of Quick runs; Full
/// runs have none.
pub fn request(cap: Option<usize>) -> DiscoverRequest {
    serde_json::from_value(json!({
        "schema_version":1,
        "environment":{"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"},
        "start":START,"end":END,"sources":[{"repo":REPO,"type":TYPE}],
        "max_population_fields_per_source":cap,"max_queries":1000,"max_seconds":3600
    }))
    .unwrap()
}

pub fn source() -> Scope {
    Scope {
        repo: Some(REPO.into()),
        type_: Some(TYPE.into()),
        event: None,
    }
}
