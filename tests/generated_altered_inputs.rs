//! Whatever query, request, saved result or map CQLmatic is given, it answers with one of its
//! outcomes or a clear error. It never stops with a panic, and it does not hang.
//!
//! Each test changes good inputs the way people do by mistake: cut off, doubled, swapped, pasted
//! together, a part missing or of another kind. Every run uses the same inputs; `PROPTEST_CASES`
//! and `PROPTEST_RNG_SEED` give more or other ones.
use cqlmatic::{app, assess, assess::*, contracts::*, environment::*, language::parser, storage};
use proptest::{prelude::*, test_runner::*};
use serde_json::{Value, from_str, from_value, json};
use std::{
    cell::RefCell,
    cmp::Reverse,
    collections::BTreeSet,
    fs,
    ops::Range,
    panic,
    sync::{Arc, LazyLock, Mutex, Once, mpsc, mpsc::RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

type Alter = fn(&mut TestRng, &mut Value);
type Give = fn(&Value) -> bool;

/// Two seconds up to 4 KiB. Some corrections are tried out on the whole query, so the time for a
/// longer one may grow with the square of its length.
fn longest_answer(input: &Value) -> Duration {
    let length = input["query"].as_str().map_or(0, str::len);
    Duration::from_secs(2).mul_f64((length as f64 / 4096.0).powi(2).max(1.0))
}

/// Short queries that together use every part of the language.
const QUERIES: [&str; 69] = [
    "#repo=synthetic_repo #type=example-parser user=alice | count()",
    "#repo=synthetic_repo user=alice or (host!=db-1 and not status=ok) | tail(20)",
    "#repo=synthetic_repo | portNumber=* | table([user, host, portNumber], limit=50)",
    "#repo=synthetic_repo #kind=login | Vendor.alpha_id=* | groupBy([user, #kind], limit=max)",
    "#repo=synthetic_repo | nosuchfield=7 | select([user, alpha.beta, portNumber])",
    "#repo=synthetic_orders | total > 10 | buyer=* | sort(total, order=desc, limit=5)",
    "#repo=absent_repo | groupBy(user, function=[count(as=n), max(total)]) | n >= 3",
    "#type=example-parser items[0].name=/^a.b$/i | array:contains(\"items[]\", value=\"x\")",
    "in(#repo, values=[synthetic_repo, synthetic_orders]) | in(user, values=[\"a*\", bob])",
    "user=/^(?<first>[a-z]+)\\.(?<last>\\w{2,})$/i | groupBy([first, last])",
    "\"free text\" and /err(or)?\\s\\d+/ | head(10)",
    "@rawstring=/id=(?<alpha_id>\\S+)/ | alpha_id!=\"\"",
    "regex(\"code=(?<code>\\\\d+)\", field=message, strict=false) | code=5*",
    "message=~regex(\"(?<word>a+)b\", flags=i) | drop([message])",
    "CommandLine=*powershell* CommandLine!=\"*\\\\temp\\\\*\" | count(user, distinct=true)",
    "user like \"ali\" | wildcard(field=host, pattern=\"db-*\", ignoreCase=true)",
    "x := 1 + 2 * (total - 3) / 4 | y := -x | test(y <= x)",
    "test(user == \"alice\") | eval(ratio = failed / total) | ratio > 0.5",
    "a := if(status == \"ok\", then=\"good\", else=\"bad\") | top(a, limit=3)",
    "name := format(\"%s-%05.2f\", field=[user, total]) | upper(name, as=big)",
    "default(value=\"none\", field=[user, host], replaceEmpty=true) | user!=none",
    "case { status=ok | kind := \"good\"; status=/^5/ | kind := \"bad\"; * | kind := \"other\" }",
    "case { user=alice; host=db-1 | total > 3 | seen := true; * } | seen=true",
    "status match { \"ok\" => a := 1; /^5\\d\\d$/ => a := 2; in(values=[\"x\", \"y\"]) => a := 3; * => a := 4 }",
    "match(file=\"example.csv\", field=user, column=name, include=[team], strict=false)",
    "cidr(address, subnet=[\"10.0.0.0/8\", \"192.168.0.0/16\"]) | !cidr(peer, subnet=\"10.1.0.0/16\")",
    "join({#repo=synthetic_orders | total=*}, field=user, key=buyer, include=[total])",
    "join(query={#repo=synthetic_orders | in(status, values=[a, b])}, field=[user, host], mode=left)",
    "selfJoinFilter(field=session, where=[{status=ok}, {status=failed}], prefilter=true)",
    "selfJoin(field=session, where=[{a=1}, {b=2}], select=[user, host])",
    "correlate(A: {#repo=synthetic_repo} include: [user], B: {#repo=synthetic_orders | buyer <=> A.user}, within=5m)",
    "defineTable(query={#repo=synthetic_orders}, include=[buyer, total], name=\"orders\") | match(\"orders\", field=user, column=buyer)",
    "series(collect=[status, host], startmatch={status=start}, endmatch={status=stop}, maxpause=5m)",
    "groupBy(user, function=[count(), avg(total), {status=failed | count(as=failed)}])",
    "groupBy([user, host], function=collect([status, message], limit=100), limit=20000)",
    "stats([count(as=events), sum(total, as=sum), percentile(total, percentiles=[50, 99])])",
    "[count(as=a), min(total), max(total)] | a > 0",
    "groupBy(user, function=session(maxpause=15m, [count(), min(@timestamp)]))",
    "timeChart(status, span=1h, function=count(), limit=10, timezone=\"Europe/Berlin\")",
    "bucket(10m, field=[host], function=[count(as=n), {status=failed | count(as=bad)}])",
    "sort(@timestamp, order=asc, limit=max) | slidingWindow([count(as=n)], events=5) | n > 3",
    "sort(@timestamp, order=asc, limit=max) | slidingTimeWindow(sum(total), span=5m)",
    "groupBy([user, day], function=count(as=n)) | neighbor(n, prefix=before) | test(before.n < n)",
    "head() | accumulate(sum(total, as=running)) | running > 100",
    "setTimeInterval(start=7d, end=now, timezone=\"UTC\") | #repo=synthetic_repo | count()",
    "@timestamp > 1767225600000 | t := formatTime(\"%Y-%m-%d %H:%M\", field=@timestamp, locale=en_US)",
    "parseTimestamp(\"yyyy-MM-dd'T'HH:mm:ssX\", field=when, as=at) | age := now() - at | age < 86400000",
    "d := time:dayOfWeek(@timestamp) | formatDuration(\"age\", from=ms, precision=2) | d > 5",
    "test(@timestamp < (now() - duration(\"1d\"))) | start() | end()",
    "array:eval(\"items[]\", asArray=\"sizes[]\", var=x, function={sizes := x * 2})",
    "array:filter(array=\"items[]\", var=x, function={x=a*}, asArray=\"kept[]\") | array:length(\"kept[]\")",
    "objectArray:eval(\"items[]\", asArray=\"names[]\", function={names := items.name}) | concatArray(\"names\")",
    "array:reduceAll(\"items[]\", var=x, function=max(x)) | split(items) | splitString(field=host, by=\"-\", as=part)",
    "parseJson(field=payload, prefix=\"p.\") | kvParse() | parseCsv(line, columns=[a, b])",
    "parseUrl(url) | urlDecode(url.path, as=path) | replace(\"/+\", with=\"/\", field=path, as=short)",
    "geohash() | ipLocation(address) | worldMap(ip=address, magnitude=count())",
    "math:floor(total, as=low) | unit:convert(bytes, from=\"B\", to=\"MB\", as=size) | round(size)",
    "// first look\n#repo=synthetic_repo /* only one\n person */ user=alice // the end",
    "user=?person host=?{machine=\"*\"} | groupBy(?by) | sort(_count, limit=?{rows=10})",
    "test(total > ?least) | \"?not_one\" | user=\"?{quoted}\"",
    "// cqlmatic accept CQL_FILTER_CONTRADICTION: this shows the empty answer\nuser=a user=b | count()",
    "groupBy(user) | partition(neighbor(_count, prefix=before), condition=test(user != before.user))",
    "\"odd name\"=1 | rename(field=[[\"odd name\", plain], [host, \"new host\"]]) | plain=1",
    "sample(percentage=10) | callFunction(count, field=user, as=n) | transpose(limit=5)",
    "bitfield:extractFlags(field=flags, output=[[0, first], [3, third]]) | first=true",
    "createEvents([\"a=1\", \"a=2\"]) | kvParse() | hash(a, as=h) | crypto:sha256(a, as=digest)",
    "#repo=synthetic_repo | !match(file=\"example.csv\", field=user, include=[]) | ioc:lookup(address, type=ip_address)",
    "rename(user, as=person) | text:substring(person, begin=0, end=3, as=short) | top([short, host], percent=true)",
    "user=\"Ünïcode 漢字 🦉\" | naïve := lower(user) | naïve=*ß*",
];

/// Words and signs that end up in a query by a slip of the hand or a paste, between spaces.
const WORDS: &str = "| ( ) [ ] { } \" ' \\ / /i =~ := = != <=> >= * # @ , ; : :: .. - % ? ?{a= => and \
    or not case{ count() groupBy([ function=[ limit=max [] [-1] // /* é 🦉 \n \u{a0} \u{200d} 1e400";

/// Values of other kinds than the one that belongs in a place, or with unusual text.
const OTHERS: &str = r##"[null, "", [], {}, true, 0, -1, 18446744073709551615, 1e308, [["a"], 1], "#",
    "xé漢字🦉Ω", "a:b", "9999-12-31T23:59:59Z", "0001-01-01T00:00:00Z/2026-01-01T00:00:00Z"]"##;

/// A map of two sources with every kind of record.
static MAP: LazyLock<Pack> = LazyLock::new(|| {
    let day = "2026-01-02T00:00:00Z";
    let window = "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z";
    let listing = "prov:mcp:20260102:synthetic_repo:fieldset:1";
    let field = |source: &str, path: &str, kind: &str| {
        json!({
            "id": format!("env:field:{source}:{path}"), "source_id": format!("env:repo:{source}"),
            "path": path.trim_start_matches('#'), "is_tag": path.starts_with('#'), "data_type": kind,
            "evidence_kind": "observed", "provenance_ids": [listing], "observation_window": window,
            "coverage": {"observed": true, "rate": 0.5, "population": "50 of 100"},
        })
    };
    let proof = |id: &str, kind: &str| {
        json!({
            "id": id, "source_type": kind, "canonical_source": "synthetic", "retrieved_at": day,
            "redaction_status": "none", "coverage_status": "complete",
            "observation_window": window, "notes": "field listing",
            "sampling": {"method": "head", "budget": "100"},
        })
    };
    let data = json!({
        "provenance": [
            proof(listing, "mcp-observation"),
            proof("prov:api:20260102:synthetic_orders:kind-fieldset:2", "ngsiem-api"),
            proof("prov:docs:parser", "official-docs"),
        ],
        "sources": [{
            "id": "env:repo:synthetic_repo", "kind": "repo", "name": "synthetic_repo",
            "selectors": {"repo": "synthetic_repo", "type": "example-parser"},
            "inventory_status": "observed-only", "provenance_ids": [listing],
            "evidence": {
                "observed": true, "observation_window": window, "last_event": day,
                "measured_fields": ["user", "host", "gone"],
            },
            "relationship": {
                "datasets": ["synthetic.login"], "parsers": ["example-parser"], "record_kinds": [
                    {"field": "#kind", "truncated": false, "values":
                        ["create", "delete", "lock", "login", "logout", "reset", "unlock"]},
                ],
            },
            "parser_contract": {
                "source": "synthetic", "parser": "example-parser", "retrieved_at": day,
                "declared_fields": ["user", "Vendor.alpha_id"], "fields_to_tag": ["kind"],
                "array_fields": ["items[]"],
            },
            "retained_context": {"text": "older notes", "evidence_retrieved_at": [day]},
        }, {
            "id": "env:repo:synthetic_orders", "kind": "repo", "name": "synthetic_orders",
            "selectors": {"repo": "synthetic_orders"}, "inventory_status": "reconciled",
            "provenance_ids": ["prov:docs:parser"], "evidence": {"declared": true},
            "relationship": {"parent_repo_id": "env:repo:synthetic_repo"},
        }],
        "fields": [
            field("synthetic_repo", "user", "string"), field("synthetic_repo", "host", "string"),
            field("synthetic_repo", "#kind", "string"), field("synthetic_orders", "total", "long"),
            field("synthetic_repo", "items[0].name", "string"),
        ],
        "values": [{
            "id": "env:value:kind:login", "field_id": "env:field:synthetic_repo:#kind",
            "value_kind": "enum", "vocabulary": "sampled", "evidence_kind": "observed",
            "provenance_ids": [listing], "value": "login",
        }],
        "annotations": [
            {"source_id": "env:repo:synthetic_repo", "reviewed_at": day, "notes": "sign-ins"},
        ],
    });
    let environment = json!({"cloud": "us1", "tenant": "0".repeat(32), "view": "all"});
    let environment = from_value(environment).unwrap();
    Pack::new(environment, day.into(), from_value(data).unwrap()).unwrap()
});

/// Reads a map as a saved file is read, after its digest is made to fit its content.
fn sealed(map: &Value) -> Option<Pack> {
    let mut pack: Pack = from_value(map.clone()).ok()?;
    pack.content_digest = pack.digest().ok()?;
    storage::decode_pack(&serde_json::to_vec(&pack).unwrap()).ok()
}

fn below(rng: &mut TestRng, end: usize) -> usize {
    rng.random_range(0..end.max(1))
}

fn pick<'a, T>(rng: &mut TestRng, all: &'a [T]) -> &'a T {
    &all[below(rng, all.len())]
}

/// Part of a text: some characters, some words and signs, or some arguments and stages.
fn piece(rng: &mut TestRng, text: &[char]) -> Range<usize> {
    let size = below(rng, 3);
    let end = |i: &usize| match size {
        0 => true,
        1 => text[i - 1].is_alphanumeric() != text[*i].is_alphanumeric(),
        _ => ",|)]}".contains(text[*i]) || "([{".contains(text[i - 1]),
    };
    let mut ends: Vec<_> = (1..text.len()).filter(end).collect();
    ends.insert(0, 0);
    ends.push(text.len());
    let start = below(rng, ends.len());
    let end = (start + 1 + below(rng, 5)).min(ends.len() - 1);
    ends[start]..ends[end]
}

/// Changes a text in one place.
fn alter_text(rng: &mut TestRng, text: &str) -> String {
    let mut text: Vec<char> = text.chars().collect();
    let at = piece(rng, &text);
    let part = text[at.clone()].to_vec();
    let before = at.start..at.start;
    let words: Vec<_> = WORDS.split(' ').collect();
    let word = pick(rng, &words).chars();
    let other: Vec<char> = pick(rng, &QUERIES).chars().collect();
    match below(rng, 9) {
        0 => text.truncate(at.start),
        1 => drop(text.drain(at)),
        2 => drop(text.splice(before, part)),
        3 => drop(text.splice(before, part.repeat(1 + below(rng, 80)))),
        4 => {
            text.drain(at);
            let to = piece(rng, &text).start;
            text.splice(to..to, part);
        }
        5 => {
            let from = piece(rng, &other);
            text.splice(at, other[from].iter().copied());
        }
        6 => text.extend(["", " ", "\n", " | "][below(rng, 4)].chars().chain(other)),
        7 => drop(text.splice(at, word)),
        _ => drop(text.splice(before, word)),
    }
    text.into_iter().collect()
}

/// The place of every part of a value, the outer ones first.
fn places(value: &Value) -> Vec<String> {
    let mut places = vec![String::new()];
    let mut next = 0;
    while let Some(place) = places.get(next).cloned() {
        next += 1;
        let keys: Vec<_> = match value.pointer(&place).unwrap() {
            Value::Array(items) => (0..items.len()).map(|i| i.to_string()).collect(),
            Value::Object(members) => members.keys().cloned().collect(),
            _ => continue,
        };
        let keys = keys
            .iter()
            .map(|key| key.replace('~', "~0").replace('/', "~1"));
        places.extend(keys.map(|key| format!("{place}/{key}")));
    }
    places.split_off(1)
}

fn remove(value: &mut Value, place: &str) {
    let (parent, key) = place.rsplit_once('/').unwrap();
    match value.pointer_mut(parent).unwrap() {
        Value::Array(items) => drop(items.remove(key.parse().unwrap())),
        Value::Object(members) => {
            drop(members.remove(&key.replace("~1", "/").replace("~0", "~")));
        }
        _ => unreachable!("only lists and objects have parts"),
    }
}

fn replace_everywhere(value: &mut Value, old: &Value, new: &Value) {
    let replace = |part| replace_everywhere(part, old, new);
    match value {
        value if value == old => *value = new.clone(),
        Value::Array(items) => items.iter_mut().for_each(replace),
        Value::Object(members) => members.values_mut().for_each(replace),
        _ => {}
    }
}

/// Changes one part of a request, a saved result or a map.
fn alter_value(rng: &mut TestRng, value: &mut Value) {
    let places = places(value);
    if below(rng, 3) == 0 {
        // Shorten a name at one of its separators, wherever it stands.
        let texts = places.iter().filter_map(|x| value.pointer(x)?.as_str());
        let ends = texts.flat_map(|text| {
            let ends = text.match_indices([':', '/', '.', '-', '_', ' ']);
            ends.map(move |(end, _)| (text, end))
        });
        let ends = Vec::from_iter(BTreeSet::from_iter(ends));
        if !ends.is_empty() {
            let (text, end) = *pick(rng, &ends);
            let (old, new) = (json!(text), json!(text[..end]));
            return replace_everywhere(value, &old, &new);
        }
    }
    let place = pick(rng, &places);
    let old = value.pointer(place).unwrap().clone();
    let new = match (below(rng, 7), &old) {
        (0 | 1, _) => return remove(value, place),
        (2, _) => {
            let parent = place.rsplit_once('/').unwrap().0;
            if let Some(Value::Array(items)) = value.pointer_mut(parent) {
                return items.push(old);
            }
            value.pointer(pick(rng, &places)).unwrap().clone()
        }
        (3 | 4, Value::String(text)) => json!(alter_text(rng, text)),
        (5, Value::String(text)) => json!(text.repeat(200)),
        _ => pick(rng, &from_str::<Vec<Value>>(OTHERS).unwrap()).clone(),
    };
    // A name that other records refer to usually changes everywhere.
    if old.is_string() && below(rng, 4) > 0 {
        replace_everywhere(value, &old, &new);
    } else {
        *value.pointer_mut(place).unwrap() = new;
    }
}

/// Whether a check or a generated query was of use. It has to give a reason when it was not.
fn answered(answer: &Analysis) -> bool {
    use Outcome::*;
    let reasons = &answer.diagnostics;
    assert!(answer.outcome == Ready || !reasons.is_empty(), "no reason");
    assert!(reasons.iter().all(|x| x.code != "INTERNAL"), "unfinished");
    !matches!(answer.outcome, Invalid | Unsupported | Error)
}

fn check(input: &Value) -> bool {
    from_value(input.clone()).is_ok_and(|request: CheckRequest| {
        answered(&app::check(request.clone(), Some(&MAP)));
        let parses = parser::parse(&request.query).is_ok();
        answered(&app::check(request, None)) || parses
    })
}

fn generate(input: &Value) -> bool {
    from_value(input.clone()).is_ok_and(|request: GenerateRequest| {
        answered(&app::generate(request.clone(), Some(&MAP)));
        let answer = app::generate(request, None);
        answered(&answer) && answer.query.is_some()
    })
}

fn assess(input: &Value) -> bool {
    from_value(input.clone()).is_ok_and(|request: AssessRequest| {
        assess::assess(request.clone(), Some(&MAP));
        assess::assess(request, None).outcome != AssessOutcome::Error
    })
}

fn check_with_map(input: &Value) -> bool {
    let map = sealed(&input["map"]);
    let request = from_value(input["request"].clone()).unwrap();
    map.map(|map| answered(&app::check(request, Some(&map))))
        .is_some()
}

/// The input at work with the time it began, and the three that took longest.
#[derive(Default)]
struct Progress(Option<(Instant, Value)>, Vec<(Duration, Value)>);

impl Progress {
    fn end(&mut self) {
        if let Some((start, input)) = self.0.take() {
            self.1.push((start.elapsed(), input));
            self.1.sort_by_key(|(time, _)| Reverse(*time));
            self.1.truncate(3);
        }
    }
}

thread_local! {
    /// Where and why this thread panicked last, if it is one that tries inputs.
    static PANIC: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Gives an input to the program: whether it was of use, or where and why the program panicked.
fn attempt(give: Give, input: &Value, progress: &Mutex<Progress>) -> Result<bool, String> {
    progress.lock().unwrap().0 = Some((Instant::now(), input.clone()));
    let result = panic::catch_unwind(|| give(input));
    progress.lock().unwrap().end();
    result.map_err(|_| PANIC.with_borrow(|why| why.clone().unwrap()))
}

/// The input without the part at a place, or with shorter and shorter pieces cut from a text there.
fn smaller(input: &Value, place: &str, cut: bool) -> Vec<Value> {
    if !cut {
        let mut input = input.clone();
        remove(&mut input, place);
        return vec![input];
    }
    let text = input.pointer(place).unwrap().as_str().unwrap_or("");
    let text: Vec<char> = text.chars().collect();
    let mut smaller = vec![];
    let mut size = text.len() / 2;
    while size > 0 {
        for start in (0..text.len()).step_by(size) {
            let rest = text[..start].iter().chain(text.iter().skip(start + size));
            let mut input = input.clone();
            *input.pointer_mut(place).unwrap() = json!(rest.collect::<String>());
            smaller.push(input);
        }
        size /= 2;
    }
    smaller
}

/// Removes parts of a failing input, then pieces of its texts, for at most ten seconds.
fn shrink(mut input: Value, fails: impl Fn(&Value) -> bool) -> Value {
    let end = Instant::now() + Duration::from_secs(10);
    for cut in [false, true] {
        let mut next = 0;
        while let Some(place) = places(&input).get(next) {
            let mut smaller = smaller(&input, place, cut).into_iter();
            match smaller.find(|input| Instant::now() < end && fails(input)) {
                Some(smaller) => input = smaller,
                None => next += 1,
            }
        }
    }
    input
}

/// Alters good inputs and gives each to the program. Fails on a panic, on a slow answer, and if
/// fewer than `floor` in a hundred altered inputs were of use.
fn all_answered(floor: u32, good: Vec<Value>, alter: Alter, give: Give) {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let usual = panic::take_hook();
        panic::set_hook(Box::new(move |why| {
            PANIC.with_borrow_mut(|last| match last {
                Some(last) => *last = why.to_string(),
                None => usual(why),
            })
        }));
    });
    for input in &good {
        assert!(give(input), "not a good input: {input}");
    }
    let config = contextualize_config(Config {
        cases: 1250,
        rng_seed: RngSeed::Fixed(17),
        failure_persistence: None,
        ..Config::default()
    });
    let cases = config.cases;
    let progress = Arc::new(Mutex::new(Progress::default()));
    let (send, receive) = mpsc::channel();
    let shared = progress.clone();
    let work = move || {
        PANIC.set(Some(String::new()));
        let mut rng = TestRunner::new(config).new_rng();
        let mut used = 0;
        for _ in 0..cases {
            let original = pick(&mut rng, &good);
            let mut input = original.clone();
            alter(&mut rng, &mut input);
            match attempt(give, &input, &shared) {
                Ok(useful) => used += u32::from(useful && input != *original),
                Err(why) => {
                    let place = why.lines().next();
                    let fails = |x: &Value| {
                        attempt(give, x, &shared).is_err_and(|why| why.lines().next() == place)
                    };
                    let input = shrink(input, fails);
                    return send.send(Err(format!("{why}\nstopped on {input}")));
                }
            }
        }
        send.send(Ok(used))
    };
    // As much stack as the program itself has on macOS and Linux.
    let thread = thread::Builder::new().stack_size(8 << 20);
    thread.spawn(work).unwrap();
    let used = loop {
        let result = receive.recv_timeout(Duration::from_millis(100));
        let mut progress = progress.lock().unwrap();
        let slow = |time: Duration, input: &Value| time > longest_answer(input);
        if progress
            .0
            .as_ref()
            .is_some_and(|x| slow(x.0.elapsed(), &x.1))
        {
            progress.end();
        }
        if progress.1.iter().any(|x| slow(x.0, &x.1)) {
            let slowest = progress
                .1
                .iter()
                .map(|(time, input)| format!("\n{time:?}: {input}"));
            panic!("an answer took too long:{}", slowest.collect::<String>());
        }
        match result {
            Ok(result) => break result.unwrap_or_else(|why| panic!("{why}")),
            Err(RecvTimeoutError::Timeout) => {}
            Err(why) => panic!("the thread that tries the inputs is gone: {why}"),
        }
    };
    println!("{used} of {cases} altered inputs were of use");
    assert!(used >= cases * floor / 100, "too few: {used} of {cases}");
}

/// Every query above, for an ordinary and a strict check.
fn check_requests() -> Vec<Value> {
    let request = |i: usize| {
        json!({
            "schema_version": 1, "query": QUERIES[i / 2], "context": {"require_observed": i % 2 == 1},
            "parameters": {"person": "alice", "by": "user", "least": "3"},
        })
    };
    (0..QUERIES.len() * 2).map(request).collect()
}

#[test]
fn every_altered_query_is_answered() {
    let alter = |rng: &mut TestRng, request: &mut Value| {
        for _ in 0..1 + below(rng, 2) {
            request["query"] = json!(alter_text(rng, request["query"].as_str().unwrap()));
        }
    };
    all_answered(10, check_requests(), alter, check);
}

#[test]
fn every_altered_request_is_answered() {
    let examples = concat!(env!("CARGO_MANIFEST_DIR"), "/examples");
    let folders = [examples.to_string(), format!("{examples}/query-reference")];
    let files = folders.iter().flat_map(|x| fs::read_dir(x).unwrap());
    let mut files: Vec<_> = files.map(|file| file.unwrap().path()).collect();
    files.sort();
    let mut requests = vec![];
    for file in files {
        if !file.to_str().unwrap().contains(".json") {
            continue;
        }
        let text = fs::read_to_string(file).unwrap();
        for value in serde_json::Deserializer::from_str(&text).into_iter() {
            let value: Value = value.unwrap();
            if value["input"].is_object() {
                requests.push(value);
            } else if value["steps"].is_array() {
                let input = json!({"mode": "plan", "plan": value});
                requests.push(json!({"schema_version": 1, "input": input}));
            }
        }
    }
    all_answered(17, requests, alter_value, generate);
}

#[test]
fn every_altered_result_is_answered() {
    let results = json!([
        {
            "schema_version": 1,
            "query": "#repo=synthetic_repo | groupBy([user], function=[count(), max(total)], limit=2)",
            "result": {"structuredContent": {"result": [
                {"user": "alice", "_count": "3", "_max": 7.5}, {"user": "bob", "_count": 1},
            ]}},
        },
        {
            "schema_version": 1, "id": "events-1", "context": {"confirmed_fields": ["user"]},
            "query": "#repo=synthetic_repo host=db-* | table([@timestamp, user, host], limit=3)",
            "result": {"result": [
                {"@timestamp": 1767225600000_u64, "user": "alice", "host": "db-1"},
                {"@timestamp": "1767225600001", "user": "", "host": null},
            ]},
        },
    ]);
    let results = results.as_array().unwrap().clone();
    all_answered(34, results, alter_value, assess);
}

#[test]
fn every_altered_map_is_answered() {
    // Only a query for a repository of the map makes the program look at its other records.
    let mut requests = check_requests();
    requests.retain(|request| {
        request["query"]
            .as_str()
            .unwrap()
            .contains("#repo=synthetic_")
    });
    let input = |request| json!({"request": request, "map": *MAP});
    let inputs = requests.into_iter().map(input).collect();
    let alter = |rng: &mut TestRng, input: &mut Value| alter_value(rng, &mut input["map"]);
    all_answered(18, inputs, alter, check_with_map);
}
