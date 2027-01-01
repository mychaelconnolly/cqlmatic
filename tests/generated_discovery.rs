//! Generated mapping runs on a simulated service. The service holds a few events, each with the
//! moment it arrives, and answers the text of every search from the events that are there when the
//! search runs. `PROPTEST_CASES` and `PROPTEST_RNG_SEED` try more or other runs.
#[path = "support/cli.rs"]
mod cli_support;

use cli_support::IsolatedProfile;
use cqlmatic::{
    app,
    census_conflicts::{self, MergePlan},
    contracts::{Diagnostic, Outcome, Scope},
    discovery::{self, DiscoverRequest, ListingCoverage, Origin},
    environment::{self, Pack},
    language::ast::{self, Call, Filter, Pattern, Step, Value as Arg},
    language::parser,
    mcp::{self, StepOutput, Transport},
    network::{SearchBackend, SignInFailure},
    sha256_hex, storage,
};
use proptest::{
    bool::weighted,
    collection::{btree_map, btree_set, vec},
    option,
    prelude::*,
    sample::{select, subsequence},
    test_runner::*,
};
use serde_json::{Map, Value, json};
use std::{
    cell::Cell,
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    fmt::{self, Debug, Formatter},
    fs, iter,
    path::Path,
    time::{Duration, Instant},
};

type Row = Map<String, Value>;

const DAY: i64 = 86_400;
/// When the first and the second run start. Every search takes one second.
const RUNS: [i64; 2] = [2 * DAY, 3 * DAY];
/// The service gives at most this many names of fields.
const NAMES_AT_MOST: usize = 10_000;

/// A moment, given in seconds since the start of 2026.
fn stamp(seconds: i64) -> String {
    let time = time::OffsetDateTime::from_unix_timestamp(1_767_225_600 + seconds).unwrap();
    let format = &time::format_description::well_known::Rfc3339;
    time.format(format).unwrap()
}

/// Events that are all alike.
#[derive(Clone)]
struct Events {
    at: String,
    arrives: String,
    count: u64,
    fields: BTreeMap<String, String>,
}

impl Debug for Events {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        let (at, arrives) = (&self.at, &self.arrives);
        write!(
            f,
            "{} at {at}, there since {arrives}: {:?}",
            self.count, self.fields
        )
    }
}

/// `at_once` is how many of the open searches an agent runs before it asks for more. With 0 the
/// program itself runs the searches.
#[derive(Clone)]
struct Run {
    request: DiscoverRequest,
    at_once: usize,
}

impl Debug for Run {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        let mut request = json!(self.request);
        let shown = request.as_object_mut().unwrap();
        shown.retain(|key, v| key != "environment" && *v != json!(null) && *v != json!([]));
        write!(f, "{} at once: {request}", self.at_once)
    }
}

struct Service(Vec<Events>);

impl Service {
    /// The events in a window such as `START/END` that had arrived at a moment.
    fn events(&self, window: &str, now: &str) -> Vec<&Events> {
        let (start, end) = window.split_once('/').unwrap();
        let there = |e: &&Events| (start..end).contains(&&*e.at) && *e.arrives <= *now;
        self.0.iter().filter(there).collect()
    }

    fn search(&self, query: &str, window: &str, now: &str) -> Vec<Row> {
        let (mut events, mut rows) = (self.events(window, now), vec![]);
        for step in parser::parse(query).unwrap().steps {
            match step {
                Step::Filter(filter) => events.retain(|e| keeps(&filter, e)),
                Step::Call(call) => rows = run(&call, &events, rows),
                other => panic!("unexpected step {other:?} in {query}"),
            }
        }
        rows
    }
}

fn keeps(filter: &Filter, event: &Events) -> bool {
    match filter {
        Filter::Compare {
            field, op, value, ..
        } => {
            let held = event.fields.get(field);
            let equal = held.is_some_and(|held| match value {
                Pattern::Any => true,
                Pattern::Text(text) => text == held,
                // A text with a star, between `\A` and `\z`.
                Pattern::Regex { pattern, .. } => {
                    let text = pattern.strip_prefix("\\A").unwrap();
                    text.strip_suffix("\\z").unwrap().replace('\\', "") == *held
                }
                other => panic!("unexpected pattern {other:?}"),
            });
            equal == (op == "=")
        }
        Filter::And(all) => all.iter().all(|f| keeps(f, event)),
        Filter::Or(any) => any.iter().any(|f| keeps(f, event)),
        Filter::Not(filter) => !keeps(filter, event),
        other => panic!("unexpected filter {other:?}"),
    }
}

/// The rows after a function that reads the events or the rows before it.
fn run(call: &Call, events: &[&Events], mut rows: Vec<Row>) -> Vec<Row> {
    let named = |name: &str| {
        let arg = call.args.iter().find(|a| a.name.as_deref() == Some(name));
        arg.map(|arg| &arg.value)
    };
    let first = || &call.args[0].value;
    let limit = || {
        named("limit")
            .unwrap_or(first())
            .unsigned_integer()
            .unwrap() as usize
    };
    let one = |value: u64| {
        let name = named("as").unwrap().text().unwrap().to_owned();
        vec![Row::from_iter([(name, json!(value.to_string()))])]
    };
    match call.name.as_str() {
        "fieldset" => {
            let names = events.iter().flat_map(|e| e.fields.keys());
            let names = BTreeSet::from_iter(names).into_iter().take(NAMES_AT_MOST);
            names
                .map(|name| Row::from_iter([("field".into(), json!(name))]))
                .collect()
        }
        "head" if rows.is_empty() => {
            let each = events
                .iter()
                .rev()
                .flat_map(|e| iter::repeat_n(e, e.count.min(10) as usize));
            let row = |e: &&Events| {
                e.fields
                    .iter()
                    .map(|(k, v)| (k.clone(), json!(v)))
                    .collect()
            };
            each.take(limit()).map(row).collect()
        }
        "select" => {
            let mut fields = first().string_array().unwrap();
            fields.extend(["#repo".into(), "#type".into()]);
            rows.iter_mut()
                .for_each(|row| row.retain(|name, _| fields.contains(name)));
            rows
        }
        "sort" => {
            let by = first().text().unwrap();
            rows.sort_by_key(|row| Reverse(row[by].as_str().unwrap().parse::<u64>().unwrap()));
            rows.truncate(limit());
            rows
        }
        "head" => {
            rows.truncate(limit());
            rows
        }
        "stats" => aggregate(first(), events),
        "count" => one(count(
            events,
            named("field").map(|field| field.text().unwrap()),
        )),
        "max" => {
            let last = events.iter().map(|e| &e.at).max().unwrap();
            one(environment::parse_time(last).unwrap().unix_timestamp() as u64 * 1000)
        }
        // No event names the account that owns it.
        "collect" => vec![],
        "groupBy" => {
            let fields = first().string_array().unwrap();
            let mut groups = BTreeMap::<Vec<_>, Vec<&Events>>::new();
            for event in events {
                let key = fields.iter().filter_map(|f| event.fields.get_key_value(f));
                groups.entry(key.collect()).or_default().push(event);
            }
            groups.retain(|key, _| !key.is_empty());
            let rows = groups.iter().flat_map(|(key, events)| {
                let key = key
                    .iter()
                    .map(|(name, value)| ((*name).clone(), json!(value)));
                let key = Row::from_iter(key);
                let rows = aggregate(named("function").unwrap(), events).into_iter();
                rows.map(move |row| key.clone().into_iter().chain(row).collect())
            });
            rows.collect()
        }
        other => panic!("unexpected function {other}"),
    }
}

/// The rows of a function or of a list of functions, side by side.
fn aggregate(functions: &Arg, events: &[&Events]) -> Vec<Row> {
    match functions {
        Arg::Call(call) => run(call, events, vec![]),
        Arg::Array(functions) => functions.iter().fold(vec![Row::new()], |rows, function| {
            let more = aggregate(function, events);
            let join = |row: &Row| {
                let row = row.clone();
                more.iter()
                    .map(move |m| row.clone().into_iter().chain(m.clone()).collect())
            };
            if more.is_empty() {
                rows.clone()
            } else {
                rows.iter().flat_map(join).collect()
            }
        }),
        other => panic!("unexpected function {other:?}"),
    }
}

fn count(events: &[&Events], field: Option<&str>) -> u64 {
    let has = |e: &&&Events| field.is_none_or(|field| e.fields.contains_key(field));
    events.iter().filter(has).map(|e| e.count).sum()
}

/// Runs a search that has no answer yet, unless an agent had to run it.
struct Backend<'a> {
    service: &'a Service,
    clock: i64,
    relayed: bool,
    answers: BTreeMap<String, Vec<Value>>,
    times: BTreeMap<String, String>,
}

impl<'a> Backend<'a> {
    fn new(service: &'a Service, clock: i64, relayed: bool) -> Self {
        let (answers, times) = Default::default();
        Self {
            service,
            clock,
            relayed,
            answers,
            times,
        }
    }
    fn ask(&mut self, id: &str, query: &str, start: &str, end: &str) {
        self.clock += 1;
        let now = stamp(self.clock);
        let rows = self.service.search(query, &format!("{start}/{end}"), &now);
        let rows = rows.into_iter().map(Value::Object).collect();
        let asked = self.answers.insert(id.to_owned(), rows);
        assert!(asked.is_none(), "asked twice: {query}");
        self.times.insert(id.to_owned(), now);
    }
    /// Runs a search with the arguments that the program gave, and saves the result.
    fn save(&mut self, probe: &Value, arguments: &Value, file: &Path) -> String {
        let [id, query, start, end] = [
            &probe["probe_id"],
            &arguments["query_string"],
            &arguments["start"],
            &arguments["end"],
        ]
        .map(|text| text.as_str().unwrap());
        self.ask(id, query, start, end);
        fs::write(file, json!({"result":self.answers[id]}).to_string()).unwrap();
        id.to_owned()
    }
}

impl SearchBackend for Backend<'_> {
    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        let id = discovery::probe_id_for(view, query, start, end);
        if !self.relayed {
            self.ask(&id, query, start, end);
        }
        assert!(self.answers.contains_key(&id), "nobody asked for {query}");
        Ok(id)
    }
    fn poll(&mut self, _: &str, id: &str, _: Instant) -> Result<Value, Diagnostic> {
        let events = &self.answers[id];
        Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":events}))
    }
    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        Ok(())
    }
    fn observed_at(&self, id: &str) -> Option<String> {
        self.times.get(id).cloned()
    }
}

/// The program runs the searches itself, in real time. Before the search with the number `stop` it
/// cannot sign in.
struct Api<'a> {
    service: Backend<'a>,
    stop: usize,
}

impl SearchBackend for Api<'_> {
    fn sign_in(&mut self) -> Result<(), SignInFailure> {
        if self.service.answers.len() != self.stop {
            return Ok(());
        }
        self.stop = usize::MAX;
        Err(SignInFailure {
            diagnostic: Box::new(Diagnostic::error("AUTH_TRANSPORT", "No connection.")),
            retry_after: None,
        })
    }
    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        deadline: Instant,
    ) -> Result<String, Diagnostic> {
        self.service.start(view, query, start, end, deadline)
    }
    fn poll(&mut self, view: &str, job: &str, deadline: Instant) -> Result<Value, Diagnostic> {
        self.service.poll(view, job, deadline)
    }
    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        Ok(())
    }
}

/// A whole run: the map of this run alone, or the refusal that ended it.
fn discover(service: &Service, run: &Run, begin: i64) -> Result<Pack, Diagnostic> {
    let mut backend = Backend::new(service, begin, run.at_once > 0);
    while backend.relayed {
        let open = discovery::frontier(&run.request, &backend.answers)?;
        for p in open.iter().take(run.at_once) {
            let id = discovery::probe_id(run.request.repository(), p);
            backend.ask(&id, &p.query, &p.start, &p.end);
        }
        if open.is_empty() {
            break;
        }
    }
    let origin = if backend.relayed {
        Origin::Mcp
    } else {
        Origin::Api
    };
    let time = Duration::from_secs(60);
    let (pack, mut report) =
        discovery::execute_with_origin(&run.request, &mut backend, origin, time);
    let pack = pack.ok_or_else(|| report.diagnostics.pop().unwrap())?;
    assert_eq!(report.captures.len(), backend.answers.len());
    // The program dates the map with the clock of the computer.
    Pack::new(pack.environment, stamp(backend.clock + 1), pack.data)
}

/// The same run with a checkpoint on disk, which `env discover --mcp` steps through. It pauses
/// once. Its map joins `map.json`.
fn relay(
    service: &Service,
    request: &DiscoverRequest,
    begin: i64,
    dir: &Path,
) -> Result<StepOutput, Diagnostic> {
    let file = |name: &str| dir.join(format!("{name}-{begin}.json"));
    let (state, receipt, map) = (file("state"), file("receipt"), dir.join("map.json"));
    let mut backend = Backend::new(service, begin, true);
    let request = request.clone();
    let mut step = mcp::init_resumable(request, &state, &map, &receipt, Transport::Mcp)?;
    while step.status == "needs-probes" {
        let (probe, answer) = (&step.probes[0], file("answer"));
        let id = backend.save(probe, &probe["mcp"]["arguments"], &answer);
        mcp::dispatch(&state, &id)?;
        step = mcp::step_resumable(&state, &[(id, answer)])?;
        assert_eq!(step.answered, backend.answers.len());
        if step.status == "needs-probes" && step.answered == 3 {
            mcp::pause(&state)?;
            step = mcp::resume(&state)?;
        }
    }
    Ok(step)
}

fn fails<T>(result: Result<T, Diagnostic>) -> Result<T, TestCaseError> {
    result.map_err(|d| TestCaseError::fail(format!("{d:?}")))
}

fn texts(list: &Value) -> Vec<&str> {
    let list = list.as_array().into_iter().flatten();
    list.map(|v| v.as_str().unwrap_or("not a text")).collect()
}

fn belongs(event: &Events, source: &Scope) -> bool {
    let is = |tag: &str, value: &Option<String>| {
        value.is_none() || event.fields.get(tag) == value.as_ref()
    };
    is("#repo", &source.repo) && is("#type", &source.type_)
}

/// How many events have each value of a field.
fn values_of<'a>(events: &[&'a Events], field: &str) -> BTreeMap<&'a str, u64> {
    let mut values = BTreeMap::new();
    for event in events {
        if let Some(value) = event.fields.get(field) {
            *values.entry(value.as_str()).or_default() += event.count;
        }
    }
    values
}

/// Compares what a map says with the events that its searches could see. `fresh` is the request
/// when the map is of one run.
fn check_claims(
    service: &Service,
    map: &Pack,
    fresh: Option<&DiscoverRequest>,
) -> Result<(), TestCaseError> {
    let proofs = map.data.provenance.iter();
    let proofs: BTreeMap<_, _> = proofs.map(|p| (p["id"].as_str().unwrap(), p)).collect();
    for record in &map.data.sources {
        let text = |key: &str| record["selectors"][key].as_str().map(str::to_owned);
        let mut source = Scope::default();
        (source.repo, source.type_) = (text("repo"), text("type"));
        // The events of the source that a search could see.
        let seen = |proof: &str, window: Option<&str>| {
            let (window, proof) = (window.map(Value::from), proofs[proof]);
            let window = window.as_ref().unwrap_or(&proof["observation_window"]);
            let now = proof["retrieved_at"].as_str().unwrap();
            let mut events = service.events(window.as_str().unwrap(), now);
            events.retain(|e| belongs(e, &source));
            events
        };
        let ids: Vec<String> = serde_json::from_value(record["provenance_ids"].clone()).unwrap();
        let (evidence, counted) = (&record["evidence"], seen(&ids[0], None));
        prop_assert!(!counted.is_empty(), "no events: {record}");
        let window = proofs[&*ids[0]]["observation_window"].as_str().unwrap();
        prop_assert_eq!(&evidence["observation_window"], window);

        let mut fields = BTreeMap::new();
        let own = |f: &&Value| f["source_id"] == record["id"];
        for field in map.data.fields.iter().filter(own) {
            // It says whether, and how often, the events of its window have the field.
            let tag = if field["is_tag"] == true { "#" } else { "" };
            let name = format!("{tag}{}", field["path"].as_str().unwrap());
            let (observed, rate) = (&field["coverage"]["observed"], &field["coverage"]["rate"]);
            let holds = |id: &&str| {
                let events = seen(id, None);
                let (n, total) = (count(&events, Some(&name)), count(&events, None));
                let rated = rate.is_null() || *rate == json!(n as f64 / total as f64);
                let observed = observed.is_null() || *observed == json!(n > 0);
                let window = &proofs[id]["observation_window"];
                rated && observed && *window == field["observation_window"]
            };
            let proven = texts(&field["provenance_ids"]).iter().any(holds);
            prop_assert!(proven, "wrong: {field}");

            // The values that a search gave are the most frequent ones, 25 or 50 when it has more.
            let mut searches = BTreeMap::<_, Vec<_>>::new();
            let own = |v: &&Value| v["field_id"] == field["id"];
            for value in map.data.values.iter().filter(own) {
                for id in texts(&value["provenance_ids"]) {
                    let listed = searches.entry(id).or_default();
                    listed.push(value["value"].as_str().unwrap_or("not a text"));
                }
            }
            for (id, listed) in &searches {
                let mut others = values_of(&seen(id, None), &name);
                let least = listed.iter().map(|v| others.remove(v)).min().unwrap();
                let most = others.values().max().copied();
                let full = most.is_none() || [25, 50].contains(&listed.len());
                prop_assert!(
                    least.is_some() && least >= most && full,
                    "{name:?} has the values {listed:?} and not {others:?}"
                );
            }
            fields.insert(name, (field, !searches.is_empty()));
        }

        // A complete list of fields has every name of its window. In the map of one run that is the
        // window of the count, unless the map names another one.
        let id = record["id"].as_str().unwrap();
        let lists = |p: &&str| {
            let parts: Vec<_> = p.split(':').collect();
            parts.get(4) == Some(&"fieldset") && parts.get(3).copied() == id.split(':').nth(2)
        };
        let newest = |p: &&str| {
            let proof = &proofs[p];
            let window = proof["observation_window"].as_str().unwrap();
            let end = window.split_once('/').unwrap().1;
            (end.to_owned(), proof["retrieved_at"].to_string())
        };
        let listed = proofs.keys().copied().filter(lists).max_by_key(newest);
        let listing = discovery::source_listing_coverage(map, &ids);
        if let Some(listed) = listed.filter(|_| listing == ListingCoverage::Complete) {
            let sampled = discovery::sampled_listings(map);
            let (when, whole) = fresh.map_or((listed, None), |_| (&*ids[0], Some(window)));
            let events = seen(when, sampled.get(id).map(String::as_str).or(whole));
            for name in events.iter().flat_map(|e| e.fields.keys()) {
                let Some((field, valued)) = fields.get(name) else {
                    return Err(TestCaseError::fail(format!("{source:?} lacks {name:?}")));
                };
                prop_assert!(field["refresh_status"].is_null(), "still there: {field}");
                let Some(request) = fresh else { continue };
                let chosen = request.max_population_fields_per_source.is_some()
                    || request.population_fields.iter().any(|s| s.source == source);
                let measured = chosen || !field["coverage"]["rate"].is_null();
                let asked = request.value_fields.contains(name);
                prop_assert!(measured && (*valued || !asked), "not measured: {field}");
            }
        }

        // A list of values that is not cut off has every value of the newest window, if the newest
        // run counted the field. No list has a value that never was. A list that an older run made
        // can be short and still incomplete.
        let ever: Vec<_> = service.0.iter().filter(|e| belongs(e, &source)).collect();
        let kinds = record["relationship"]["record_kinds"].as_array();
        for kind in kinds.into_iter().flatten() {
            let (name, listed) = (kind["field"].as_str().unwrap(), texts(&kind["values"]));
            let (then, ever) = (values_of(&counted, name), values_of(&ever, name));
            let cut = kind["truncated"] == true;
            let all = then.keys().all(|v| listed.contains(v));
            let right = if cut {
                fresh.is_none() || listed.len() >= 50
            } else {
                all || fresh.is_none() && !counts(record, name)
            };
            prop_assert!(right, "{kind}, but the events have {then:?}");
            let known = listed.iter().all(|v| ever.contains_key(v));
            prop_assert!(known, "never seen: {kind}");
        }
        let alone = alone(map, record);
        for event in &counted {
            check_filters(&alone, fresh.is_some(), event)?;
        }
    }
    Ok(())
}

/// Whether the newest run of a source counted a field. Its first search groups by the dataset, unless
/// the run only counts events.
fn counts(source: &Value, field: &str) -> bool {
    let measured = &source["evidence"]["measured_fields"];
    measured.is_array() && (field == "#event.dataset" || texts(measured).contains(&field))
}

fn lists(source: &Value) -> impl Iterator<Item = &Value> {
    let kinds = source["relationship"]["record_kinds"].as_array();
    kinds.into_iter().flatten()
}

/// The map with one source. Another source can have an older map.
fn alone(map: &Pack, source: &Value) -> Pack {
    let mut data = map.data.clone();
    data.sources.retain(|other| other["id"] == source["id"]);
    data.fields.retain(|f| f["source_id"] == source["id"]);
    let fields: BTreeSet<_> = data.fields.iter().map(|f| f["id"].to_string()).collect();
    data.values
        .retain(|v| fields.contains(&v["field_id"].to_string()));
    Pack::new(map.environment.clone(), map.created_at.clone(), data).unwrap()
}

/// Filters on the values of an event that the newest run counted. The program may not doubt a value
/// of a field that this run counted, and may not stop at a value of another field.
fn check_filters(map: &Pack, fresh: bool, event: &Events) -> Result<(), TestCaseError> {
    let source = &map.data.sources[0];
    let mut listed: BTreeSet<_> = lists(source)
        .map(|k| k["field"].as_str().unwrap())
        .collect();
    listed.extend(["#repo", "#type", "#event.dataset"]);
    let own = event.fields.iter();
    let own = own.filter(|(name, _)| listed.contains(&***name));
    let selects = |name: &str| {
        let key = name.trim_start_matches('#');
        ["repo", "type"].contains(&key) && !source["selectors"][key].is_null()
    };
    let (counted, other): (Vec<_>, Vec<_>) =
        own.partition(|(name, _)| fresh || selects(name) || counts(source, name));
    for (fields, all) in [(counted.clone(), false), ([counted, other].concat(), true)] {
        let filters = fields.iter();
        let filters = filters.map(|(name, value)| format!("{}={}", ast::field(name), json!(value)));
        let filters = filters.collect::<Vec<_>>().join(" ");
        let request = json!({"schema_version":1,"query":filters + " | count()","context":{}});
        let result = app::check(serde_json::from_value(request.clone()).unwrap(), Some(map));
        let wrong = result.diagnostics.iter().find(|d| {
            let doubts = ["CQL_UNLISTED_VALUE", "No mapped source matches"];
            let doubts = doubts.iter().any(|t| d.code == *t || d.message.contains(t));
            // Left out: a tag value that is new since the last list. The program stops when it looks
            // like a misspelling or names a type outside the map, as it does at a new field name.
            let stops = app::is_unanswered_blocking(d);
            if all {
                stops && d.code != "CQL_UNMAPPED_SOURCE"
            } else {
                stops || doubts || result.outcome != Outcome::Ready
            }
        });
        prop_assert!(wrong.is_none(), "{request}: {wrong:?} from {source}");
    }
    Ok(())
}

/// A run changes no list of a field that it did not count, and no value gets lost. When it only counted
/// events, the program says the same as before about a field name and a value that never were.
fn check_older(before: &Pack, run: &Pack, map: &Pack) -> Result<(), TestCaseError> {
    for source in &map.data.sources {
        let of = |map: &Pack| {
            let mut sources = map.data.sources.iter();
            sources.find(|other| other["id"] == source["id"]).cloned()
        };
        let (Some(first), Some(second)) = (of(before), of(run)) else {
            continue;
        };
        let count = |record: &Value| record["provenance_ids"][0] == source["provenance_ids"][0];
        let (older, held, newest, last) = if count(&second) {
            (first, before, second, run)
        } else {
            (second, run, first, before)
        };
        let end = |window: &Value| {
            window
                .as_str()
                .unwrap()
                .split_once('/')
                .unwrap()
                .1
                .to_owned()
        };
        // The end of the window in which a map saw a field.
        let saw = |map: &Pack, name: &str| {
            let mut fields = map.data.fields.iter();
            let tag = |f: &Value| if f["is_tag"] == true { "#" } else { "" };
            let field = fields.find(|f| {
                let own = format!("{}{}", tag(f), f["path"].as_str().unwrap());
                f["source_id"] == source["id"] && own == name && f["coverage"]["observed"] == true
            });
            field.map(|f| end(&f["observation_window"]))
        };
        for new in lists(&newest) {
            let kept = lists(source).any(|kind| {
                let more = texts(&kind["values"]).starts_with(&texts(&new["values"]));
                kind["field"] == new["field"] && more && kind["truncated"] == new["truncated"]
            });
            // An empty list goes when the other map saw the field in a window with the same end.
            let seen = saw(held, new["field"].as_str().unwrap());
            let seen = seen == Some(end(&source["evidence"]["observation_window"]));
            let overruled = seen && texts(&new["values"]).is_empty();
            prop_assert!(kept || overruled, "{new} changed in {source}");
        }
        let named = |kind: &Value| lists(&newest).any(|new| new["field"] == kind["field"]);
        for kind in lists(&older) {
            let name = kind["field"].as_str().unwrap();
            // An event can arrive after the count and before the search for its tag.
            let looked_at = named(kind) || counts(&newest, name) || saw(last, name).is_some();
            let kept = lists(source).any(|other| other == kind);
            prop_assert!(looked_at || kept, "{kind} changed in {source}");
            let own = lists(source).filter(|other| other["field"] == name);
            let mut values: Vec<_> = own.flat_map(|list| texts(&list["values"])).collect();
            if name == "#event.dataset" {
                values.extend(texts(&source["relationship"]["datasets"]));
            }
            let all = texts(&kind["values"]).iter().all(|v| values.contains(v));
            prop_assert!(all, "{kind} lost a value in {source}");
        }
        if newest["evidence"]["discovery_depth"] == "sources-only" {
            let sets = |record: &Value| record["relationship"]["datasets"].clone();
            prop_assert_eq!(sets(&older), sets(source));
            let (held, map) = (alone(held, source), alone(map, source));
            for filter in [
                "never=1",
                "event.action=never",
                "#event.kind=never",
                "#type=never",
            ] {
                let codes = |map: &Pack| {
                    let (ready, said) = answer(map, filter, false);
                    let codes = said.lines().map(|line| line.split(':').next().unwrap());
                    (ready, codes.map(str::to_owned).collect::<Vec<_>>())
                };
                prop_assert_eq!(codes(&held), codes(&map));
            }
        }
    }
    Ok(())
}

/// A search that found no event with a field takes the place of one that did only when its window ends
/// later, or when it is a later search over the same window.
fn check_zeros(maps: [&Pack; 2], map: &Pack) -> Result<(), TestCaseError> {
    let fields = |map: &Pack, observed: bool| {
        let own = map.data.fields.iter();
        let own = own.filter(move |f| f["coverage"]["observed"] == observed);
        own.cloned().collect::<Vec<_>>()
    };
    let date = |map: &Pack, field: &Value| {
        let window = field["observation_window"].as_str().unwrap();
        let (start, end) = window.split_once('/').unwrap();
        let proofs = map.data.provenance.iter();
        let own = proofs.filter(|p| {
            texts(&field["provenance_ids"]).contains(&p["id"].as_str().unwrap())
                && p["observation_window"] == window
        });
        let searched = own.map(|p| p["retrieved_at"].as_str().unwrap().to_owned());
        (end.to_owned(), start.to_owned(), searched.max())
    };
    for zero in fields(map, false) {
        for other in maps {
            for seen in fields(other, true) {
                if ["source_id", "path", "is_tag"]
                    .iter()
                    .any(|key| seen[*key] != zero[*key])
                {
                    continue;
                }
                let (zero_at, seen_at) = (date(map, &zero), date(other, &seen));
                let same = (&zero_at.0, &zero_at.1) == (&seen_at.0, &seen_at.1);
                let later = zero_at.0 > seen_at.0 || same && zero_at.2 >= seen_at.2;
                prop_assert!(later, "{zero} hides {seen}");
            }
        }
    }
    Ok(())
}

/// What a map says, one line for each fact.
fn facts(map: &Pack) -> BTreeSet<String> {
    let data = &map.data;
    let sources = data.sources.iter().map(|s| {
        let (evidence, window) = (&s["evidence"], &s["evidence"]["observation_window"]);
        let (id, seen) = (&s["id"], &evidence["observed"]);
        let lists = &s["relationship"];
        let (sets, kinds) = (&lists["datasets"], &lists["record_kinds"]);
        format!("{id} {} {window} {seen} {sets} {kinds}", s["selectors"])
    });
    let fields = data.fields.iter().map(|f| {
        let (mut window, status) = (&f["observation_window"], &f["refresh_status"]);
        // Left out: when a field was listed that no run counted. An import applies only counts.
        if f["coverage"]["observed"].is_null() {
            window = &Value::Null;
        }
        format!("{} {} {window} {status}", f["id"], f["coverage"])
    });
    let values = data.values.iter();
    let values = values.map(|v| format!("{}={}", v["field_id"], v["value"]));
    let samples = discovery::sampled_listings(map).into_iter();
    let samples = samples.map(|(source, window)| format!("{source} lists fields of {window}"));
    sources.chain(fields).chain(values).chain(samples).collect()
}

/// All that a map says about a source, with the proofs in place of their IDs.
fn said(map: &Pack, source: &Scope) -> Vec<Value> {
    let (data, id) = (&map.data, json!(discovery::source_id(source)));
    let sources = data.sources.iter().filter(|s| s["id"] == id);
    let fields: Vec<_> = data
        .fields
        .iter()
        .filter(|f| f["source_id"] == id)
        .collect();
    let ids: BTreeSet<_> = fields.iter().map(|f| f["id"].as_str()).collect();
    let values = data
        .values
        .iter()
        .filter(|v| ids.contains(&v["field_id"].as_str()));
    let mut records: Vec<_> = sources.chain(fields).chain(values).cloned().collect();
    for record in &mut records {
        for id in record["provenance_ids"].as_array_mut().unwrap() {
            let mut proof = data
                .provenance
                .iter()
                .find(|p| p["id"] == *id)
                .unwrap()
                .clone();
            let kind = id.as_str().unwrap().rsplit(':').nth(1).unwrap().to_owned();
            proof["id"] = json!(kind);
            proof["retrieved_at"].take();
            *id = proof;
        }
    }
    records
}

/// Whether one answer listed the fields of a source and of a rare kind of another source.
fn shares_a_search(map: &Pack) -> bool {
    let times = |kind: &str| {
        let proofs = map.data.provenance.iter();
        let listings = proofs.filter(|p| p["id"].as_str().unwrap().contains(kind));
        BTreeSet::from_iter(listings.map(|p| p["retrieved_at"].to_string()))
    };
    !times(":fieldset:").is_disjoint(&times(":kind-fieldset:"))
}

/// Maps each source of a request in a run of its own, and compares what the maps say.
fn check_alone(service: &Service, run: &Run, map: &Pack) -> Result<(), TestCaseError> {
    for source in &run.request.sources {
        let mut alone = run.clone();
        let request = &mut alone.request;
        request.sources = vec![source.clone()];
        request.population_fields.retain(|s| s.source == *source);
        request.partial_listing &= !request.population_fields.is_empty();
        match discover(service, &alone, RUNS[0]) {
            Ok(alone) => prop_assert_eq!(said(map, source), said(&alone, source)),
            Err(quiet) => {
                prop_assert_eq!(quiet.message, discovery::ALL_QUIET_SOURCES);
                prop_assert_eq!(said(map, source), Vec::<Value>::new());
            }
        }
    }
    Ok(())
}

fn same_facts(what: &str, one: &Pack, other: &Pack) -> Result<(), TestCaseError> {
    let (one, other) = (facts(one), facts(other));
    let differs: Vec<_> = one.symmetric_difference(&other).collect();
    prop_assert!(differs.is_empty(), "{what} differs in {differs:#?}");
    Ok(())
}

/// Reads a map from its file, then imports it over itself and over the map before its run.
fn check_import(before: Option<&Pack>, map: &Pack) -> Result<(), TestCaseError> {
    let read = fails(storage::decode_pack(&serde_json::to_vec(map).unwrap()))?;
    let sources = map.data.sources.iter();
    let measured = sources.map(|s| s["id"].as_str().unwrap().to_owned());
    for measured in [BTreeSet::new(), measured.collect()] {
        let import = fails(environment::import_update(map, &read, &measured))?;
        let refused = import.not_applied;
        prop_assert!(refused.is_empty(), "not applied: {refused:?}");
        prop_assert!(import.pack.data == map.data, "the import changed the map");
        if let Some(before) = before {
            let import = fails(environment::import_update(before, &read, &measured))?;
            same_facts("the import", &import.pack, map)?;
        }
    }
    Ok(())
}

/// Imports the sources of one run into the map of another.
fn import(one: &Pack, other: &Pack) -> Result<Pack, TestCaseError> {
    let sources = other.data.sources.iter();
    let measured = sources.map(|s| s["id"].as_str().unwrap().to_owned());
    fails(environment::import_update(one, other, &measured.collect())).map(|import| import.pack)
}

/// Imports two runs into each other. The order may not matter.
fn check_order(first: &Pack, second: &Pack) -> Result<(), TestCaseError> {
    let (one, other) = (import(first, second)?, import(second, first)?);
    same_facts("the order of the imports", &one, &other)
}

/// Names of fields. Some are words that the program uses in its own searches.
const NAMES: &str = "events,total,_count,name,value,field,c0,count,user,source.ip,custom kind,\
    Vendor.items[0].name,event.kind,event.action,event.code,event.type[0],#event.kind,\
    #event.module,#event.dataset,#event.outcome,#Vendor,#event_simpleName,#custom,#name,@rawstring";
const VALUES: &str = ",0,0012,1e3,true,alpha,beta,192.0.2.10,one \"quoted\" * value,\
    back\\slash,né 😀, ";

/// Fields that can have many values. The map lists the values of the first three by itself.
const MANY: &str = "event.action,event.code,#event.kind,events";

fn one_of(list: &'static str) -> impl Strategy<Value = String> {
    select(list.split(',').map(str::to_owned).collect::<Vec<_>>())
}

fn events() -> impl Strategy<Value = Vec<Events>> {
    let sources = [
        "alpha_repo/example-parser",
        "alpha_repo/one * type",
        "beta_repo/example-parser",
    ];
    let late =
        (select(vec![RUNS[0], RUNS[0], RUNS[1]]), 2..16_i64).prop_map(|(run, search)| run + search);
    let group = (
        select(vec![100, DAY - 60, DAY + 100, 2 * DAY - 60]),
        prop_oneof![Just(0), late],
        select(vec![1, 2, 20, 40_000, 60_000, 60_000]),
        select(sources.to_vec()),
        btree_map(one_of(NAMES), one_of(VALUES), 0..5),
        option::weighted(0.4, (one_of(MANY), select(vec![3, 25, 26, 50, 51]))),
    );
    let group = group.prop_map(|(at, arrives, count, source, mut fields, many)| {
        let (repo, kind) = source.split_once('/').unwrap();
        fields.extend([("#repo", repo), ("#type", kind)].map(|(k, v)| (k.into(), v.into())));
        let (at, arrives) = (stamp(at), stamp(arrives));
        let events = Events {
            at,
            arrives,
            count,
            fields,
        };
        let Some((name, values)) = many else {
            return vec![events];
        };
        let each = (0..values).map(|i| {
            let mut events = events.clone();
            events.count += i % 7;
            events.fields.insert(name.clone(), format!("value {i}"));
            events
        });
        each.collect()
    });
    vec(group, 1..7).prop_map(|groups: Vec<Vec<_>>| groups.concat())
}

fn request(start: i64, end: i64, more: Value) -> DiscoverRequest {
    let mut request = json!({"schema_version":1,"environment":environment(),"start":stamp(start),
        "end":stamp(end),"max_queries":1000,"max_seconds":3600});
    request
        .as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    let mut request: DiscoverRequest = serde_json::from_value(request).unwrap();
    // Left out: "exhausted budgets fail closed". The budget is the most searches that the program
    // says the run can take.
    if let Some(expected) = discovery::expected_searches(&request) {
        request.max_queries = expected.high.min(discovery::MAX_QUERIES);
    }
    request
}

fn environment() -> Value {
    json!({"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"})
}

/// Events, runs, and whether the runs go through a checkpoint on disk.
fn input() -> impl Strategy<Value = (Vec<Events>, Vec<Run>, bool)> {
    let sources = [
        json!({"repo":"alpha_repo"}),
        json!({"repo":"alpha_repo","type":"one * type"}),
        json!({"repo":"beta_repo","type":"example-parser"}),
        json!({"type":"example-parser"}),
    ];
    // A repository beside one of its types. When that type is a rare kind of the repository, one
    // search lists the fields of both.
    let beside = events().prop_map(|mut events| {
        for day in [DAY, 2 * DAY] {
            events.push(event("alpha_repo", day - 60, 0, 60_000, &[]));
            let kind = ("#type", "one * type");
            events.push(event("alpha_repo", day - 60, 0, 20, &[kind]));
        }
        events
    });
    let two = Just(sources[..2].to_vec());
    prop_oneof![
        3 => (events(), runs(subsequence(sources.to_vec(), 1..=3)), weighted(0.02)),
        1 => (beside, runs(two), weighted(0.05)),
    ]
}

fn runs(sources: impl Strategy<Value = Vec<Value>>) -> impl Strategy<Value = Vec<Run>> {
    let windows = [
        (0, DAY),
        (DAY, 2 * DAY),
        (DAY / 2, 2 * DAY),
        (DAY - 600, DAY),
    ];
    let names = |count| btree_set(one_of(NAMES), count);
    let run = (
        select(windows.to_vec()),
        sources,
        (names(0..3), names(0..3), option::of(0..20_usize)),
        option::weighted(0.2, (names(1..4), any::<bool>())),
        (
            weighted(0.2),
            weighted(0.1),
            select(vec![0, 0, 0, 0, 1000, 1]),
        ),
    );
    let run = run.prop_map(|(window, sources, (kinds, values, spare), chosen, how)| {
        let (sources_only, census, at_once) = how;
        let mut more = json!({"census":census,"depth":"sources-only","sources":sources});
        if !sources_only {
            let asked: BTreeSet<_> = kinds.union(&values).cloned().collect();
            let mut most = asked.len().max(1);
            more = json!({"census":census,"sources":sources,"kind_fields":kinds,
                "value_fields":values});
            if let Some((mut fields, no_listing)) = chosen {
                // Left out: "With a population cap, the list must include every directly observed
                // requested `kind_fields`/`value_fields` field."
                fields.extend(asked.into_iter().filter(|_| spare.is_some()));
                most = most.max(fields.len());
                more["population_fields"] = json!([{"source":sources[0],"fields":fields}]);
                more["partial_listing"] = json!(no_listing);
            }
            // Left out: "A cap too small for the observed requested fields fails the run".
            more["max_population_fields_per_source"] = json!(spare.map(|spare| most + spare));
        }
        Run {
            request: request(window.0, window.1, more),
            at_once,
        }
    });
    // Two runs are used, so two of three inputs have a second one.
    vec(run, 1..=3)
}

/// When every search that a mapping run asked for has been answered, the run ends with a map. The
/// map claims what the searches returned, and calls a list complete only where they prove it. A map
/// that CQLmatic wrote can be imported again, and importing it unchanged changes nothing.
#[test]
fn a_run_ends_with_a_map_that_says_what_the_searches_returned() {
    let config = contextualize_config(Config {
        cases: 40,
        rng_seed: RngSeed::Fixed(2026),
        failure_persistence: None,
        ..Config::default()
    });
    let cases = config.cases;
    let hits = Cell::new([0; 6]);
    let result = TestRunner::new(config).run(&input(), |(events, runs, on_disk)| {
        let service = Service(events);
        let dir = on_disk.then(|| IsolatedProfile::new("discovery"));
        let mut held: Option<Pack> = None;
        let mut earlier: Option<Pack> = None;
        for (begin, mut run) in RUNS.into_iter().zip(runs) {
            run.at_once = if on_disk { 1 } else { run.at_once };
            let request = &run.request;
            let window = format!("{}/{}", request.start, request.end);
            let first = service.events(&window, &stamp(begin + 1));
            let candidate = match discover(&service, &run, begin) {
                Ok(candidate) => candidate,
                // Left out: "when every source has zero volume it fails without activating
                // anything". An empty field listing also fails a run. It cannot occur here,
                // because every event has `#repo`.
                Err(refusal) => {
                    let asked = |e: &&Events| request.sources.iter().any(|s| belongs(e, s));
                    let quiet = !first.iter().any(|e| request.census || asked(e));
                    let expected = quiet && refusal.message == discovery::ALL_QUIET_SOURCES;
                    prop_assert!(expected, "{refusal:?}");
                    continue;
                }
            };
            check_claims(&service, &candidate, Some(request))?;
            let settled = |e: &Events| e.arrives < stamp(RUNS[0]);
            if !request.census && service.0.iter().all(settled) {
                check_alone(&service, &run, &candidate)?;
            }
            let plan = census_conflicts::plan_merge(held.as_ref(), &candidate, false);
            let MergePlan::Updated { pack: map, .. } = fails(plan)? else {
                panic!("nothing is skipped");
            };
            check_claims(&service, &map, None)?;
            if let Some(held) = &held {
                check_older(held, &candidate, &map)?;
                check_zeros([held, &candidate], &map)?;
            }
            check_import(held.as_ref(), &map)?;
            if let Some(earlier) = &earlier {
                check_order(earlier, &candidate)?;
            }
            if let Some(dir) = &dir {
                let step = fails(relay(&service, request, begin, dir.path()))?;
                let ends = &step.diagnostics;
                prop_assert!(step.status == "complete", "{}: {ends:?}", step.status);
                let saved = storage::read_pack(&dir.path().join("map.json")).unwrap();
                same_facts("the map on disk", &saved, &map)?;
            }
            let last = service.events(&window, &candidate.created_at);
            let kinds = json!(candidate.data.sources).to_string();
            let mut counts = hits.get();
            for (n, hit) in counts.iter_mut().zip([
                true,
                held.is_some(),
                last.len() > first.len(),
                !discovery::sampled_listings(&candidate).is_empty(),
                kinds.contains("\"truncated\":true"),
                shares_a_search(&candidate),
            ]) {
                *n += u32::from(hit);
            }
            hits.set(counts);
            held = Some(*map);
            earlier = Some(candidate);
        }
        Ok(())
    });
    if let Err(error) = result {
        panic!("{error}");
    }
    if cases >= 40 {
        // Maps, maps on top of another one, runs in which events arrived, runs with a listing of
        // the last 15 minutes, runs with a list of values that is cut off, and runs in which one
        // search served two sources.
        let (hits, floors) = (hits.get(), [15, 3, 3, 2, 1, 1]);
        let enough = hits.iter().zip(floors).all(|(n, floor)| *n >= floor);
        assert!(enough, "too few inputs: {hits:?} of {floors:?}");
    }
}

/// Events of the type `example-parser`.
fn event(repo: &str, at: i64, arrives: i64, count: u64, more: &[(&str, &str)]) -> Events {
    let own = [("#repo", repo), ("#type", "example-parser")];
    let fields = own.iter().chain(more);
    let fields = fields.map(|(k, v)| ((*k).into(), (*v).into())).collect();
    let (at, arrives) = (stamp(at), stamp(arrives));
    Events {
        at,
        arrives,
        count,
        fields,
    }
}

/// An event that arrives before any one search of a run does not end the run.
#[test]
fn an_event_may_arrive_before_any_search_of_a_run() {
    let more = json!({"sources":[{"repo":"alpha_repo"}],"value_fields":["custom kind"]});
    let run = Run {
        request: request(0, DAY, more),
        at_once: 0,
    };
    let mut maps = BTreeSet::new();
    for second in 0..16 {
        let service = Service(vec![
            event(
                "alpha_repo",
                100,
                0,
                60_000,
                &[("#event.outcome", "failure")],
            ),
            event("alpha_repo", DAY - 60, 0, 1, &[]),
            event(
                "alpha_repo",
                DAY - 9,
                RUNS[0] + second,
                5,
                &[("custom kind", "late")],
            ),
        ]);
        let map = discover(&service, &run, RUNS[0]).unwrap();
        check_claims(&service, &map, Some(&run.request)).unwrap();
        maps.insert(facts(&map));
    }
    // One map with the event and one without it.
    assert_eq!(maps.len(), 2);
}

/// The service stopped at 10,000 names, so the map may not say that it lists every field.
#[test]
fn a_list_of_fields_that_was_cut_off_is_not_complete() {
    let mut events = event("alpha_repo", 100, 0, 3, &[]);
    let names = (0..NAMES_AT_MOST).map(|n| (format!("name {n}"), String::new()));
    events.fields.extend(names);
    let service = Service(vec![events]);
    let more = json!({"sources":[{"repo":"alpha_repo"}],"max_population_fields_per_source":3});
    let run = Run {
        request: request(0, DAY, more),
        at_once: 0,
    };
    let map = discover(&service, &run, RUNS[0]).unwrap();
    assert!(map.data.fields.len() >= NAMES_AT_MOST);
    check_claims(&service, &map, Some(&run.request)).unwrap();
}

/// A run of `alpha_repo` over a window.
fn over(service: &Service, (start, end): (i64, i64), begin: i64, more: Value) -> Pack {
    let mut request = request(start, end, more);
    request.sources = vec![Scope {
        repo: Some("alpha_repo".into()),
        ..Scope::default()
    }];
    let run = Run {
        request,
        at_once: 0,
    };
    discover(service, &run, begin).unwrap()
}

/// A run of `alpha_repo` over its first or second day.
fn day(service: &Service, day: i64, begin: i64, more: Value) -> Pack {
    over(service, ((day - 1) * DAY, day * DAY), begin, more)
}

/// A map and a later run, joined in every way.
fn joined(first: &Pack, second: &Pack) -> Vec<Pack> {
    let merged = census_conflicts::plan_merge(Some(first), second, false).unwrap();
    let MergePlan::Updated { pack: merged, .. } = merged else {
        panic!("nothing is skipped");
    };
    let mut maps = vec![*merged];
    maps.push(import(first, second).unwrap());
    maps.push(import(second, first).unwrap());
    for run in [first, second] {
        maps.push(import(run, &maps[0]).unwrap());
        maps.push(import(&maps[0], run).unwrap());
    }
    maps
}

/// A full run over the first day and another run over the second one, joined in every way.
fn two_days(service: &Service, kinds: &[&str], more: Value) -> Vec<Pack> {
    let first = day(service, 1, RUNS[0], json!({"kind_fields":kinds}));
    joined(&first, &day(service, 2, RUNS[1], more))
}

/// What the program says about a query with a map: whether it accepts it, and its messages.
fn answer(map: &Pack, filters: &str, observed: bool) -> (bool, String) {
    let request = json!({"schema_version":1,"query":format!("{filters} | count()"),
        "context":{"require_observed":observed}});
    let result = app::check(serde_json::from_value(request).unwrap(), Some(map));
    let said = result.diagnostics.iter();
    let said = said.map(|d| format!("{}: {}\n", d.code, d.message));
    (result.outcome == Outcome::Ready, said.collect())
}

/// The second run counted a tag on every event. The first run saw no event with it.
#[test]
fn a_newer_count_wins_over_an_older_empty_list() {
    let failure = [("#event.outcome", "failure"), ("#event.dataset", "two")];
    let service = Service(vec![
        event("alpha_repo", 100, 0, 9, &[]),
        event("alpha_repo", DAY + 100, 0, 9, &failure),
    ]);
    for map in &two_days(&service, &[], json!({})) {
        for filter in ["#event.outcome=failure", "#event.dataset=two"] {
            let filters = format!("#repo=alpha_repo {filter}");
            for observed in [false, true] {
                assert_eq!(answer(map, &filters, observed), (true, String::new()));
            }
        }
    }
}

/// The sources of two days. Each day has values of its own.
fn changing() -> Service {
    let event = |at, action, count, own: &'static str| {
        let more = [
            ("event.action", action),
            ("custom kind", own),
            ("#event.module", own),
            ("#event.dataset", own),
            (own, "yes"),
        ];
        event("alpha_repo", at, 0, count, &more)
    };
    Service(vec![
        event(100, "log on", 9, "one"),
        event(100, "log off", 5, "one"),
        event(DAY + 100, "other", 9, "two"),
    ])
}

/// The values of a field in a map, and whether the list lacks some.
fn list(map: &Pack, field: &str) -> (Value, bool) {
    let kind = lists(&map.data.sources[0]).find(|kind| kind["field"] == field);
    let kind = kind.unwrap_or_else(|| panic!("no list of {field}"));
    (kind["values"].clone(), kind["truncated"] == true)
}

/// A run that only counts events looks at no name and no value.
#[test]
fn a_count_of_the_sources_changes_no_list() {
    for map in &two_days(
        &changing(),
        &["custom kind"],
        json!({"depth":"sources-only"}),
    ) {
        let actions = json!(["log on", "log off"]);
        assert_eq!(list(map, "event.action"), (actions, false));
        assert_eq!(list(map, "custom kind"), (json!(["one"]), false));
        assert_eq!(list(map, "#event.outcome"), (json!([]), false));
        let relationship = &map.data.sources[0]["relationship"];
        assert_eq!(relationship["datasets"], json!(["one"]));

        // A value of the second day is not in the lists. That is a warning and stops nothing.
        for observed in [false, true] {
            let (ready, said) = answer(map, "#repo=alpha_repo event.action=other", observed);
            let warning = "CQL_UNLISTED_VALUE: The map does not list event.action=other. It lists";
            assert!(ready && said.starts_with(warning), "{said}");
        }
        for tag in ["#event.module", "#event.dataset"] {
            let (ready, said) = answer(map, &format!("#repo=alpha_repo {tag}=two"), false);
            assert!(ready && said.contains("No mapped source matches"), "{said}");
        }
        let (ready, said) = answer(map, "#repo=alpha_repo never=yes", false);
        assert!(!ready && said.starts_with("CQL_UNMAPPED_FIELD"), "{said}");
    }
}

/// The second run counted two fields and listed none of their values. One of them had no event. The
/// run did not look at another field.
#[test]
fn an_older_list_of_a_counted_field_is_not_complete() {
    let service = changing();
    let kinds = ["custom kind", "one"];
    let counted = json!([{"source":{"repo":"alpha_repo"},"fields":kinds}]);
    let more = json!({"population_fields":counted,"partial_listing":true});
    let maps = two_days(&service, &kinds, more);
    for map in &maps {
        assert_eq!(list(map, "custom kind"), (json!(["one"]), true));
        assert_eq!(list(map, "one"), (json!(["yes"]), true));
        let actions = json!(["log on", "log off"]);
        assert_eq!(list(map, "event.action"), (actions, false));
        assert_eq!(list(map, "#event.module"), (json!(["two", "one"]), false));
        for field in ["\"custom kind\"", "#event.module", "#event.dataset"] {
            for value in ["one", "two"] {
                let filters = format!("#repo=alpha_repo {field}={value}");
                let (ready, said) = answer(map, &filters, false);
                let doubts = ["CQL_UNLISTED_VALUE", "No mapped source matches"];
                let doubts = doubts.iter().any(|text| said.contains(text));
                assert!(ready && !doubts, "{said}");
            }
        }
        // An older list of one value asks for no other filter.
        let filters = "#repo=alpha_repo #event.module=two #event.dataset=two";
        assert_eq!(answer(map, filters, true), (true, String::new()));
    }

    // The next run that lists the field knows its values of now, and those that were seen before.
    let more = json!({"kind_fields":["custom kind"]});
    let last = day(&service, 2, RUNS[1] + 100, more);
    let map = import(&maps[0], &last).unwrap();
    assert_eq!(list(&map, "custom kind"), (json!(["two", "one"]), false));
    let (_, said) = answer(&map, "#repo=alpha_repo \"custom kind\"=never", false);
    assert!(said.contains("CQL_UNLISTED_VALUE"), "{said}");
}

/// A map of two runs, and the run between them or a later run over an older window. The source in the
/// map names only what its newest run measured, and that run only counted events.
#[test]
fn a_map_of_several_runs_keeps_what_each_run_counted() {
    let tagged = [("#event.outcome", "failure"), ("custom kind", "two")];
    let service = Service(vec![
        event("alpha_repo", 100, 0, 9, &[("custom kind", "one")]),
        event("alpha_repo", DAY + 100, 0, 9, &tagged),
    ]);
    let kinds = json!({"kind_fields":["custom kind"]});
    let count = day(&service, 2, RUNS[1] + 100, json!({"depth":"sources-only"}));
    let several = import(&day(&service, 2, RUNS[1], json!({})), &count).unwrap();
    let first = day(&service, 1, RUNS[0], kinds.clone());
    let late = day(&service, 1, RUNS[1] + 200, kinds.clone());
    let merged = census_conflicts::plan_merge(Some(&several), &late, false).unwrap();
    let MergePlan::Updated { pack: merged, .. } = merged else {
        panic!("nothing is skipped");
    };
    let imports = [(&first, &several), (&several, &first)];
    let imports = imports.map(|(one, other)| import(one, other).unwrap());
    for map in imports.iter().chain([&*merged]) {
        assert_eq!(list(map, "custom kind"), (json!(["one"]), true));
        let filters = "#repo=alpha_repo #event.outcome=failure";
        assert_eq!(answer(map, filters, true), (true, String::new()));
    }

    // The run between them counted the fields after the first run listed them.
    let several = import(&first, &count).unwrap();
    let between = day(&service, 2, RUNS[1], json!({}));
    for (one, other) in [(&between, &several), (&several, &between)] {
        let map = import(one, other).unwrap();
        assert_eq!(list(&map, "custom kind"), (json!(["one"]), true));
        let filters = "#repo=alpha_repo #event.outcome=failure";
        assert_eq!(answer(&map, filters, true), (true, String::new()));
    }

    // Here the list is newer than the count of the field.
    let several = import(&day(&service, 1, RUNS[0], json!({})), &count).unwrap();
    let between = day(&service, 2, RUNS[1], kinds);
    for (one, other) in [(&between, &several), (&several, &between)] {
        let map = import(one, other).unwrap();
        assert_eq!(list(&map, "custom kind"), (json!(["two"]), false));
    }

    // The run between them saw that no event has the tag now.
    let service = Service(vec![
        event("alpha_repo", 100, 0, 9, &tagged),
        event("alpha_repo", DAY + 100, 0, 9, &[]),
    ]);
    let count = day(&service, 2, RUNS[1] + 100, json!({"depth":"sources-only"}));
    let several = import(&day(&service, 1, RUNS[0], json!({})), &count).unwrap();
    let between = day(&service, 2, RUNS[1], json!({}));
    for (one, other) in [(&between, &several), (&several, &between)] {
        let map = import(one, other).unwrap();
        assert_eq!(list(&map, "#event.outcome"), (json!([]), false));
    }
}

/// Two runs over windows with the same end. An empty list goes when only one of them saw the field.
/// Every other list stays, whichever run came first.
#[test]
fn the_lists_of_two_windows_with_the_same_end() {
    let service = |count| {
        let early = [("#event.outcome", "failure"), ("custom kind", "one")];
        let late = [("#event.module", "late"), ("custom kind", "two")];
        Service(vec![
            event("alpha_repo", 100, 0, 9, &early),
            event("alpha_repo", DAY - 60, 0, count, &late),
        ])
    };
    let (quiet, busy) = (service(9), service(60_000));
    let (minutes, whole) = ((DAY - 600, DAY), (0, DAY));
    let (longer, shorter) = ([minutes, whole], [whole, minutes]);
    let (tag, never, module) = ("#event.outcome", "#event.kind", "#event.module");
    let (plain, kind) = (json!({}), "custom kind");
    let lists_of = |field: &str| json!({"kind_fields":[field]});
    let asked_for = |field: &str| {
        let fields = json!([{"source":{"repo":"alpha_repo"},"fields":[field]}]);
        json!({"population_fields":fields})
    };
    let (asked, counted) = (asked_for(never), asked_for(tag));
    let (listed, modules, tagged) = (lists_of(kind), lists_of(module), lists_of(tag));
    let of = |values: &[&str], cut: bool| Some((json!(values), cut));
    for (service, windows, more, field, expected) in [
        // Only the run over the whole day saw the tag.
        (&quiet, longer, [&plain, &plain], tag, None),
        (&quiet, shorter, [&plain, &plain], tag, None),
        (&quiet, longer, [&counted, &plain], tag, None),
        // That run listed its values as well.
        (
            &quiet,
            longer,
            [&plain, &tagged],
            tag,
            of(&["failure"], false),
        ),
        (
            &quiet,
            shorter,
            [&tagged, &plain],
            tag,
            of(&["failure"], false),
        ),
        // Neither run saw this one, and the run over the whole day was asked for it.
        (&busy, longer, [&plain, &asked], never, of(&[], false)),
        (&busy, shorter, [&asked, &plain], never, of(&[], false)),
        // Both runs saw the field, and one of them listed its values.
        (&quiet, longer, [&listed, &plain], kind, of(&["two"], false)),
        (
            &quiet,
            shorter,
            [&plain, &listed],
            kind,
            of(&["two"], false),
        ),
        // The first run looked for tags in the last 15 minutes. The later one read the whole day.
        (
            &busy,
            [whole, whole],
            [&plain, &modules],
            module,
            of(&["late"], false),
        ),
    ] {
        let first = over(service, windows[0], RUNS[0], more[0].clone());
        let second = over(service, windows[1], RUNS[1], more[1].clone());
        for (n, map) in joined(&first, &second).iter().enumerate() {
            let has = lists(&map.data.sources[0]).any(|kind| kind["field"] == field);
            let found = has.then(|| list(map, field));
            assert_eq!(found, expected, "{field}, map {n}");
        }
    }
}

/// The first run looks for tags in the last 15 minutes of a busy source, and `check` names the
/// request that measures one that is missing there. A run of this request over the same day counts.
#[test]
fn a_tag_measured_as_check_advises_is_in_the_map() {
    let service = Service(vec![
        event("alpha_repo", DAY - 60, 0, 60_000, &[]),
        event("alpha_repo", 100, 0, 9, &[("#event.outcome", "failure")]),
    ]);
    let filter = "#repo=alpha_repo #event.outcome=failure";
    let first = day(&service, 1, RUNS[0], json!({}));
    let (_, said) = answer(&first, filter, false);
    let advice = said.split_once("population_fields: ").unwrap().1;
    let mut advice = serde_json::Deserializer::from_str(advice).into_iter::<Value>();
    let advice = advice.next().unwrap().unwrap();
    let more = json!({"population_fields":advice,"partial_listing":true});
    let second = day(&service, 1, RUNS[1], more);
    let merged = census_conflicts::plan_merge(Some(&first), &second, false).unwrap();
    let MergePlan::Updated {
        pack: merged,
        notices,
        ..
    } = merged
    else {
        panic!("nothing is skipped");
    };
    assert!(notices.is_empty(), "{notices:?}");
    let imports = [(&first, &second), (&second, &first), (&first, &*merged)];
    let imports = imports.map(|(one, other)| import(one, other).unwrap());
    for map in imports.iter().chain([&*merged]) {
        assert_eq!(answer(map, filter, true), (true, String::new()));
    }
}

/// A run lists the types of a source, also when it did not measure `#type`.
#[test]
fn a_new_list_wins_over_an_older_one_that_was_cut_off() {
    let types = (0..51).map(|n| format!("type {n}"));
    let events = types.map(|value| event("alpha_repo", 100, 0, 1, &[("#type", &value)]));
    let mut service = Service(events.collect());
    assert!(list(&day(&service, 1, RUNS[0], json!({})), "#type").1);
    service.0.push(event("alpha_repo", DAY + 100, 0, 9, &[]));
    let counted = json!([{"source":{"repo":"alpha_repo"},"fields":["custom kind"]}]);
    let more = json!({"population_fields":counted,"partial_listing":true});
    for map in &two_days(&service, &[], more) {
        assert!(!list(map, "#type").1);
    }
}

/// The first search of a run lists the datasets. An event with another one can arrive after it.
#[test]
fn an_older_list_of_datasets_follows_the_same_rule() {
    for arrives in [0, RUNS[1] + 2] {
        let service = Service(vec![
            event("alpha_repo", 100, 0, 9, &[("#event.dataset", "one")]),
            event("alpha_repo", DAY + 100, 0, 9, &[]),
            event(
                "alpha_repo",
                DAY + 100,
                arrives,
                9,
                &[("#event.dataset", "two")],
            ),
        ]);
        for kinds in [&[][..], &["#event.dataset"]] {
            for map in &two_days(&service, kinds, json!({})) {
                let doubts = |value: &str| {
                    let filters = format!("#repo=alpha_repo #event.dataset={value}");
                    let (_, said) = answer(map, &filters, false);
                    said.contains("No mapped source matches")
                };
                // A complete list is in `datasets` alone.
                let mut kinds_of = lists(&map.data.sources[0]).map(|kind| &kind["field"]);
                let own = kinds_of.any(|field| field == "#event.dataset");
                assert_eq!(own, arrives > 0);
                assert!(!doubts("one") && !doubts("two"));
                assert_eq!(doubts("never"), arrives == 0);
            }
        }
    }
}

/// The real program with `--brief`, from an empty inventory to the import of its own map. It pauses
/// while it waits for the answer that serves two sources. Two sources give some equal
/// answers, some searches cover 15 minutes and some the whole day, and the budget is exactly the
/// number of searches.
#[test]
fn the_program_ends_a_brief_run_with_the_same_map() {
    let fields = [("events", ""), ("event.action", "log on")];
    let vpn = [("#type", "vpn"), ("user", "alpha")];
    let service = Service(vec![
        event("alpha_repo", DAY - 60, 0, 60_000, &fields),
        event("beta_repo", DAY - 60, 0, 60_000, &fields),
        event("alpha_repo", 100, 0, 40, &vpn),
    ]);
    let sources = json!([{"repo":"alpha_repo"}, {"repo":"alpha_repo","type":"vpn"},
        {"repo":"beta_repo"}]);
    let run = Run {
        request: request(0, DAY, json!({"sources":sources})),
        at_once: 1,
    };
    let expected = discover(&service, &run, RUNS[0]).unwrap();
    assert!(shares_a_search(&expected));

    let profile = IsolatedProfile::new("discovery-brief");
    let file = |name: &str| profile.path().join(name);
    let (state, input, answer) = (
        file("work/state.json"),
        file("input.json"),
        file("answer.json"),
    );
    let call = |action: Value| {
        let request = json!({"schema_version":1,"action":action});
        fs::write(&input, request.to_string()).unwrap();
        let mut command = profile.command();
        command.args(["env", "inventory", "--json", "--brief", "--state"]);
        command.arg(&state).arg("--request").arg(&input);
        let output = command.output().unwrap();
        let reply = [output.stdout, output.stderr].concat();
        let reply: Value = serde_json::from_slice(&reply).unwrap();
        let ended_well = [0, 3].contains(&output.status.code().unwrap());
        assert!(ended_well, "{action}: {reply}");
        reply["action"].clone()
    };
    call(json!({"kind":"set-discovery-mode","mode":"full"}));
    call(
        json!({"kind":"confirm-target","environment":environment(),"scope":"selected-sources",
        "context":"Made-up events","expected_sources":sources}),
    );
    call(
        json!({"kind":"prepare-discovery","start":stamp(0),"end":stamp(DAY),
        "max_queries":searches(&expected),"max_seconds":3600}),
    );
    let mut backend = Backend::new(&service, RUNS[0], true);
    let mut reply = call(json!({"kind":"next-probe"}));
    while reply["state"] != "complete" {
        assert_eq!(reply["state"], "probe", "{reply}");
        let id = backend.save(&reply["probe"], &reply["probe"]["arguments"], &answer);
        let query = reply["probe"]["arguments"]["query_string"].as_str();
        let pause = query.unwrap().contains("\"vpn\" | fieldset()");
        if pause {
            call(json!({"kind":"pause-discovery"}));
        }
        reply = call(json!({"kind":"next-probe","answer":{"probe_id":id,"result_file":answer}}));
        if pause {
            assert_eq!(reply["state"], "paused", "{reply}");
            call(json!({"kind":"resume-discovery"}));
            reply = call(json!({"kind":"next-probe"}));
        }
    }
    let inventory: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    let map = &inventory["active_pack"]["path"];
    let saved = storage::read_pack(Path::new(map.as_str().unwrap())).unwrap();
    same_facts("the map of the program", &saved, &expected).unwrap();

    let import = call(json!({"kind":"import-pack","mode":"update","pack_file":map}));
    assert_eq!(import["pack_updated"], false, "{import}");
}

/// A type beside its repository, in which it is rare: one search lists the fields of both.
fn shared(chosen: Value) -> (Service, Run) {
    let vpn = [("#type", "vpn"), ("user", "alpha")];
    let service = Service(vec![
        event(
            "alpha_repo",
            DAY - 60,
            0,
            60_000,
            &[("#event.module", "one")],
        ),
        event("alpha_repo", 100, 0, 40, &vpn),
    ]);
    let sources = json!([{"repo":"alpha_repo","type":"vpn"}, {"repo":"alpha_repo"}]);
    let more = json!({"sources":sources,"population_fields":chosen});
    let request = request(0, DAY, more);
    (
        service,
        Run {
            request,
            at_once: 0,
        },
    )
}

/// How many searches a run took. Every search takes one second.
fn searches(map: &Pack) -> usize {
    let ended = environment::parse_time(&map.created_at).unwrap();
    let began = environment::parse_time(&stamp(RUNS[0] + 1)).unwrap();
    (ended - began).whole_seconds().try_into().unwrap()
}

/// However a run is driven, it asks for a search that two sources need once, and the map says about
/// each source what a run of that source alone says.
#[test]
fn one_search_can_serve_two_sources() {
    // With this choice the shared search is the last one that the run needs.
    let tag = json!([{"source":{"repo":"alpha_repo"},"fields":["#event.module"]}]);
    for chosen in [json!([]), tag] {
        let (service, mut run) = shared(chosen);
        let map = discover(&service, &run, RUNS[0]).unwrap();
        assert!(shares_a_search(&map));
        let used = searches(&map);
        run.request.max_queries = used as u32 - 1;
        let refusal = discover(&service, &run, RUNS[0]).unwrap_err().message;
        assert!(refusal.contains("budget exhausted"), "{refusal}");
        run.request.max_queries = used as u32;
        for at_once in [0, 1, 1000] {
            run.at_once = at_once;
            let map = discover(&service, &run, RUNS[0]).unwrap();
            assert_eq!(searches(&map), used);
            check_claims(&service, &map, Some(&run.request)).unwrap();
            check_alone(&service, &run, &map).unwrap();
        }

        let dir = IsolatedProfile::new("discovery-shared");
        let step = relay(&service, &run.request, RUNS[0], dir.path()).unwrap();
        assert_eq!((step.status, step.answered), ("complete", used));
        let map = storage::read_pack(&dir.path().join("map.json")).unwrap();
        check_alone(&service, &run, &map).unwrap();

        run.at_once = 0;
        let api = |stop| Api {
            service: Backend::new(&service, RUNS[0], false),
            stop,
        };
        let [state, receipt, map, once] =
            ["api-state", "api-receipt", "api-map", "once"].map(|name| dir.path().join(name));
        let request = run.request.clone();
        mcp::init_resumable(request, &state, &map, &receipt, Transport::Native).unwrap();
        let mut backend = api(used - 1);
        let step = mcp::run_native(&state, &mut backend).unwrap();
        assert_eq!((step.status, step.answered), ("paused", used - 1));
        mcp::resume(&state).unwrap();
        let step = mcp::run_native(&state, &mut backend).unwrap();
        assert_eq!((step.status, step.answered), ("complete", used));

        let (map, mut report) = mcp::execute_native_one_shot(&run.request, &mut api(usize::MAX));
        assert_eq!(report.captures.len(), used, "{:?}", report.diagnostics);
        let writer = storage::Writer::acquire(&once).unwrap();
        let map = map.unwrap();
        mcp::apply_one_shot_merge(&writer, &once, None, None, &map, false, &mut report).unwrap();
        for proof in [fs::read(&state).unwrap(), json!(report).to_string().into()] {
            let (_, _, map, _) = mcp::verify_native_snapshot(&proof).unwrap();
            check_alone(&service, &run, &map).unwrap();
        }
    }
}

/// A checkpoint is refused when its answers are not those that its map rests on.
#[test]
fn a_saved_run_with_another_answer_is_refused() {
    let (service, run) = shared(json!([]));
    let dir = IsolatedProfile::new("discovery-foreign");
    let step = relay(&service, &run.request, RUNS[0], dir.path()).unwrap();
    let read = |path: &Path| -> Value { serde_json::from_slice(&fs::read(path).unwrap()).unwrap() };
    let file = dir.path().join(format!("state-{}.json", RUNS[0]));
    let saved = read(&file);
    let id = |query: &str| {
        let (start, end) = (&run.request.start, &run.request.end);
        discovery::probe_id_for(run.request.repository(), query, start, end)
    };
    let query = "#repo = \"alpha_repo\" | #type = \"vpn\" | fieldset() | head(20000)";
    let is_listing = |attempt: &&Value| attempt["probe"]["query"] == query;

    let mut altered = saved.clone();
    let answer = &mut altered["answers"][id(query)];
    let raw = json!({"result":[{"field":"#repo"}]}).to_string();
    let hex: String = raw.bytes().map(|byte| format!("{byte:02x}")).collect();
    answer["raw_hex"] = json!(hex);
    answer["raw_sha256"] = json!(sha256_hex(raw.as_bytes()));

    // The answer to a search that the run did not ask for.
    let add = |state: &mut Value| {
        let foreign = query.replace("vpn", "other");
        let mut answer = state["answers"][id(query)].clone();
        answer["query"] = json!(foreign);
        state["answers"][id(&foreign)] = answer;
        let attempts = state["session"]["attempts"].as_array_mut().unwrap();
        let listing = attempts.iter().position(|a| is_listing(&a)).unwrap();
        let mut attempt = attempts[listing].clone();
        attempt["probe"]["query"] = json!(foreign);
        attempts.insert(listing + 1, attempt);
    };
    let mut added = saved.clone();
    add(&mut added);
    for wrong in [altered, added] {
        fs::write(&file, wrong.to_string()).unwrap();
        let refusal = mcp::inspect_state(&file).unwrap_err();
        assert_eq!(refusal.code, "MCP_STATE_TAMPERED");
    }
    fs::write(&file, saved.to_string()).unwrap();
    mcp::inspect_state(&file).unwrap();

    // The same before the last answer: the run ends without a map.
    let [state, map, receipt, file] =
        ["state", "map", "receipt", "answer"].map(|name| dir.path().join(name));
    let mut backend = Backend::new(&service, RUNS[0], true);
    let request = run.request.clone();
    let mut open = mcp::init_resumable(request, &state, &map, &receipt, Transport::Mcp).unwrap();
    for left in (0..step.answered).rev() {
        if left == 0 {
            let mut saved = read(&state);
            add(&mut saved);
            fs::write(&state, saved.to_string()).unwrap();
            mcp::inspect_state(&state).unwrap();
        }
        let probe = &open.probes[0];
        let id = backend.save(probe, &probe["mcp"]["arguments"], &file);
        mcp::dispatch(&state, &id).unwrap();
        match mcp::step_resumable(&state, &[(id, file.clone())]) {
            Ok(step) => open = step,
            Err(refusal) => assert_eq!((left, &*refusal.code), (0, "MCP_STATE_TAMPERED")),
        }
    }
    assert!(!map.exists() && open.status == "needs-probes");
}
