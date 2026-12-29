//! Generated mapping runs on a simulated service. The service holds a few events, each with the
//! moment it arrives, and answers the text of every search from the events that are there when the
//! search runs. `PROPTEST_CASES` and `PROPTEST_RNG_SEED` try more or other runs.
#[path = "support/cli.rs"]
mod cli_support;

use cli_support::IsolatedProfile;
use cqlmatic::{
    census_conflicts::{self, MergePlan},
    contracts::{Diagnostic, Scope},
    discovery::{self, DiscoverRequest, ListingCoverage, Origin},
    environment::{self, Pack},
    language::ast::{Call, Filter, Pattern, Step, Value as Arg},
    language::parser,
    mcp::{self, StepOutput, Transport},
    network::SearchBackend,
    storage,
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
        self.answers.insert(id.to_owned(), rows);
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
        if !self.answers.contains_key(&id) {
            assert!(!self.relayed, "nobody was asked for {query}");
            self.ask(&id, query, start, end);
        }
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
    // The program dates the map with the clock of the computer.
    Pack::new(pack.environment, stamp(backend.clock + 1), pack.data)
}

/// The same run with a checkpoint on disk, which `env discover --mcp` steps through. Its map joins
/// `map.json`.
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
        let window = &proofs[&*ids[0]]["observation_window"];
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

        // A complete list of fields has every name of its window.
        let listing = discovery::source_listing_coverage(map, &ids);
        if evidence["discovery_depth"] != "sources-only" && listing == ListingCoverage::Complete {
            let sampled = discovery::sampled_listings(map);
            let window = sampled.get(record["id"].as_str().unwrap());
            let events = seen(&ids[0], window.map(|window| window.as_ref()));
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

        // A list of values that is not cut off has every value, and no list has another value.
        let ever: Vec<_> = service.0.iter().filter(|e| belongs(e, &source)).collect();
        let kinds = record["relationship"]["record_kinds"].as_array();
        for kind in kinds.into_iter().flatten() {
            let (name, listed) = (kind["field"].as_str().unwrap(), texts(&kind["values"]));
            let (then, ever) = (values_of(&counted, name), values_of(&ever, name));
            // Left out: lists that a second run kept from the first. They stay "not cut off",
            // although nobody listed the values in the newer window.
            let cut = kind["truncated"] == true;
            let all = fresh.is_none() || then.keys().all(|v| listed.contains(v));
            let right = if cut { listed.len() >= 50 } else { all };
            prop_assert!(right, "{kind}, but the events have {then:?}");
            let known = listed.iter().all(|v| ever.contains_key(v));
            prop_assert!(known, "never seen: {kind}");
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
        format!("{id} {} {window} {seen}", s["selectors"])
    });
    let fields = data.fields.iter().map(|f| {
        let (window, status) = (&f["observation_window"], &f["refresh_status"]);
        format!("{} {} {window} {status}", f["id"], f["coverage"])
    });
    let values = data.values.iter();
    let values = values.map(|v| format!("{}={}", v["field_id"], v["value"]));
    sources.chain(fields).chain(values).collect()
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
        request.max_queries = expected.high.min(1000);
    }
    request
}

fn environment() -> Value {
    json!({"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"})
}

fn runs() -> impl Strategy<Value = Vec<Run>> {
    let windows = [
        (0, DAY),
        (DAY, 2 * DAY),
        (DAY / 2, 2 * DAY),
        (DAY - 600, DAY),
    ];
    let sources = json!([{"repo":"alpha_repo"}, {"repo":"alpha_repo","type":"one * type"},
        {"repo":"beta_repo","type":"example-parser"}, {"type":"example-parser"}]);
    let names = |count| btree_set(one_of(NAMES), count);
    let run = (
        select(windows.to_vec()),
        subsequence(sources.as_array().unwrap().clone(), 1..=3),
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
    let hits = Cell::new([0; 5]);
    let input = (events(), runs(), weighted(0.02));
    let result = TestRunner::new(config).run(&input, |(events, runs, on_disk)| {
        let service = Service(events);
        // Left out: a repository beside one of its types. When that type is a rare kind of the
        // repository, one search lists the fields of both, and the checkpoint refuses the run.
        let beside = |Run { request, .. }: &Run| {
            let whole = request.sources.iter().any(|s| s.type_.is_none());
            whole && (request.census || request.sources.len() > 1)
        };
        let on_disk = on_disk && !runs.iter().any(beside);
        let dir = on_disk.then(|| IsolatedProfile::new("discovery"));
        let mut held: Option<Pack> = None;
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
            let plan = census_conflicts::plan_merge(held.as_ref(), &candidate, false);
            let MergePlan::Updated { pack: map, .. } = fails(plan)? else {
                panic!("nothing is skipped");
            };
            check_claims(&service, &map, None)?;
            check_import(held.as_ref(), &map)?;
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
            ]) {
                *n += u32::from(hit);
            }
            hits.set(counts);
            held = Some(*map);
        }
        Ok(())
    });
    if let Err(error) = result {
        panic!("{error}");
    }
    if cases >= 40 {
        // Maps, maps on top of another one, runs in which events arrived, runs with a listing of
        // the last 15 minutes, and runs with a list of values that is cut off.
        let (hits, floors) = (hits.get(), [15, 3, 3, 2, 1]);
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

/// The real program with `--brief`, from an empty inventory to the import of its own map. Both
/// sources give some equal answers, some searches cover 15 minutes and some the whole day, and the
/// budget is exactly the number of searches.
#[test]
fn the_program_ends_a_brief_run_with_the_same_map() {
    let fields = [("events", ""), ("event.action", "log on")];
    let service = Service(vec![
        event("alpha_repo", DAY - 60, 0, 60_000, &fields),
        event("beta_repo", DAY - 60, 0, 60_000, &fields),
    ]);
    let sources = json!([{"repo":"alpha_repo"}, {"repo":"beta_repo"}]);
    let run = Run {
        request: request(0, DAY, json!({"sources":sources})),
        at_once: 1,
    };
    let expected = discover(&service, &run, RUNS[0]).unwrap();
    let ended = environment::parse_time(&expected.created_at).unwrap();
    let searches = ended - environment::parse_time(&stamp(RUNS[0] + 1)).unwrap();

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
        "max_queries":searches.whole_seconds(),"max_seconds":3600}),
    );
    let mut backend = Backend::new(&service, RUNS[0], true);
    let mut reply = call(json!({"kind":"next-probe"}));
    while reply["state"] != "complete" {
        assert_eq!(reply["state"], "probe", "{reply}");
        let id = backend.save(&reply["probe"], &reply["probe"]["arguments"], &answer);
        reply = call(json!({"kind":"next-probe","answer":{"probe_id":id,"result_file":answer}}));
    }
    let inventory: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    let map = &inventory["active_pack"]["path"];
    let saved = storage::read_pack(Path::new(map.as_str().unwrap())).unwrap();
    same_facts("the map of the program", &saved, &expected).unwrap();

    let import = call(json!({"kind":"import-pack","mode":"update","pack_file":map}));
    assert_eq!(import["pack_updated"], false, "{import}");
}
