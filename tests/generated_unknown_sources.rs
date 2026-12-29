//! Rules for what a check says about a repository or type that the map lacks, tried on generated
//! maps and queries. Every run uses the same inputs; `PROPTEST_CASES` and `PROPTEST_RNG_SEED` give
//! more or other ones.
#[path = "support/cli.rs"]
mod cli_support;

use cli_support::{IsolatedProfile, run_with_input};
use cqlmatic::{app::*, contracts::*, environment::*, inventory::*, storage::Writer};
use proptest::{collection::vec, option, prelude::*, sample::*, test_runner::*};
use serde_json::{Value, from_slice, from_value, json, to_value, to_vec};
use std::{cell::Cell, fmt::Debug, path::Path};

type Name = &'static str;
const TAGS: [Name; 2] = ["#repo", "#type"];
/// The sources that maps have. An empty name is one that the map did not record.
const SOURCES: [[Name; 2]; 7] = [
    ["repo_a", "type_a"],
    ["repo_a", "type_b"],
    ["repo_b", "type_b"],
    ["repo_a", ""],
    ["repo_b", ""],
    ["", "type_a"],
    ["", "type_c"],
];
type Map = [[Name; 2]];
/// Names that no map has: new ones, one letter off, in other case, in need of quotes, and the view.
const UNKNOWN: [Name; 9] = [
    "zeta", "kappa-1", "sig.log", "repo_x", "type_x", "Repo_A", "Type_A", "omega 7", VIEW,
];
const VIEW: Name = "synthetic_view";
const WINDOW: [Name; 2] = ["2026-01-01T00:00:00Z", "2026-01-08T00:00:00Z"];

/// Whether a search finds the events of a source that has the first names, the second ones or both.
type Finds = fn([bool; 2]) -> bool;
const FIRST: Finds = |has| has[0];
const BOTH: Finds = |has| has[0] && has[1];
const EITHER: Finds = |has| has[0] || has[1];
const ALL: Finds = |_| true;
/// The ways a search names its sources. FIRST and SECOND are each a repository, a type or both. ONE
/// and TWO are the names of FIRST one by one, and NAMES and ARMS are those that both have for a TAG.
const SHAPES: [(Name, Finds); 18] = [
    ("FIRST", FIRST),
    ("(FIRST)", FIRST),
    ("ONE | low := lower(user) | TWO", BOTH),
    ("ONE | case { TWO | kind := 1; * | kind := 2 }", FIRST),
    (
        "groupBy(user, function={FIRST | count()}, limit=max)",
        FIRST,
    ),
    (
        "stats([{FIRST | count(as=n)}, {SECOND | count(as=m)}])",
        EITHER,
    ),
    ("stats([{FIRST | count(as=n)}, count(as=m)])", ALL),
    ("percentage({FIRST})", ALL),
    ("percentage(in(TAG, values=[NAMES]))", ALL),
    ("((FIRST) or (SECOND))", EITHER),
    ("((FIRST user=alice) or (SECOND user=bob))", EITHER),
    ("((FIRST) or (SECOND)) #event_simpleName=ProcA", EITHER),
    ("((FIRST) or user=alice)", ALL),
    ("case { FIRST | kind := 1; SECOND | kind := 2 }", EITHER),
    (
        "case { FIRST | user=* | kind := 1; SECOND | kind := 2; * | kind := 3 }",
        ALL,
    ),
    ("in(TAG, values=[NAMES])", EITHER),
    ("TAG match { ARMS }", EITHER),
    ("TAG match { ARMS; * => kind := 2 }", ALL),
    // Left out, since the check does not report an unknown name there:
    // - under another repository: "#repo=repo_a | case { FIRST | kind := 1; * | kind := 2 }"
    // - after a `groupBy`: "groupBy([#repo, #type, user], limit=max) | FIRST"
    // Two more are no names: `#repo=/^zeta$/` can cover sources that the map lacks, as
    // docs/COVERAGE.md says, and `"zeta"=#repo` reads a field called zeta.
];

/// What a search with several sources to choose from contains.
const SEVERAL: [Name; 6] = [
    ") or ",
    "case {",
    "values=[\"",
    "match {",
    "stats([",
    "percentage(",
];
/// How a search starts that ends with other rows than events. A filter on a source goes before it.
const ROWS: [Name; 3] = ["groupBy(", "stats(", "percentage("];

/// How a query can go on with another search.
const FORMS: [Name; 7] = [
    "MAIN",
    "MAIN",
    "MAIN",
    "MAIN | join({OTHER | user=*}, field=user)",
    "MAIN | !join({OTHER}, field=user)",
    "defineTable(query={OTHER}, name=\"t\", include=[user]) | MAIN | match(table=\"t\", field=user)",
    "correlate(a: {MAIN} include: [user], b: {OTHER | user <=> a.user} include: [user], within=1h)",
];
/// Filters that say nothing about the source, or only which one it is not.
const FILTERS: [Name; 10] = [
    "#Vendor=none",
    "user=alice",
    "(user=alice or host=web1)",
    "NOT host=web1",
    "host=?{name=*}",
    "@rawstring=/x/",
    "#event_simpleName=ProcA",
    "missing=*",
    "#repo!=old",
    "#type!=old",
];
/// Steps that keep the repository and the type of an event.
const STEPS: [Name; 7] = [
    "low := lower(user)",
    "low := if(in(#repo, values=[old]), then=1, else=2)",
    "head(5)",
    "rename(host, as=place)",
    "drop([host])",
    "case { user=alice | low := 1; * | low := 2 }",
    "select([#repo, #type, user, host])",
];
const SPELLINGS: [Name; 4] = ["TAG=NAME", "(TAG=NAME)", "TAG=\"NAME\"", "TAG = \"NAME\""];

/// Where the names of a source come from, for the repository and the type: nowhere, from a source
/// of the map, or from the names that no map has.
type Origins = [u8; 2];
const KNOWN: &[Origins] = &[[1, 1], [1, 0], [0, 1]];
const ANY: &[Origins] = &[[1, 1], [2, 0], [0, 2], [2, 2], [1, 2], [2, 1]];
type Pick = (Index, Origins, [usize; 2]);
/// A filter that leaves some sources of the map: a tag, a source that has a name for it, and whether
/// the filter asks for this name. Otherwise it leaves out the name.
type Limit = (usize, Index, bool);
/// A search before its map is known: its sources, its shape, filters, a limit, steps, whether each
/// filter is a step of its own, and whether the steps and the limit follow the names.
type Plan = (
    [Pick; 2],
    (Name, Finds),
    Vec<Name>,
    Option<Limit>,
    Vec<Name>,
    [bool; 2],
);
/// Two searches, how they are joined, the end of the query, and the unknown names in this order.
type Plans = ([Plan; 2], usize, Name, Vec<Name>);

fn plans(origins: &'static [Origins]) -> impl Strategy<Value = Plans> {
    let pick = || (any::<Index>(), select(origins), [0..4usize, 0..4]);
    let plan = || {
        let filters = subsequence(&FILTERS[..], 0..=2).prop_shuffle();
        let steps = prop_oneof![2 => Just(vec![]), 1 => subsequence(&STEPS[..], 1..=2)];
        let shape = select(&SHAPES[..]);
        let limit = option::of((0..2usize, any::<Index>(), any::<bool>()));
        let places = [pick(), pick()];
        (places, shape, filters, limit, steps, any::<[bool; 2]>())
    };
    let end = select(&["", " | count()", " | groupBy(user, limit=max)"][..]);
    let names = Just(UNKNOWN.to_vec()).prop_shuffle();
    ([plan(), plan()], 0..FORMS.len(), end, names)
}

/// The text of a search, the names of each source in it, and whether it finds events of a source of
/// the map. An empty name is one that the search leaves out.
type Search = (String, Vec<[Name; 2]>, bool);

fn search(map: &Map, plan: &Plan, unknown: &mut Vec<Name>) -> Search {
    let (picks, (shape, finds), filters, limit, steps, [piped, late]) = plan;
    let mut places = picks.each_ref().map(|(source, origins, _)| {
        let source = source.get(map);
        let names = [0, 1].map(|tag| match origins[tag] {
            0 => "",
            1 => source[tag],
            _ => unknown.pop().unwrap(),
        });
        if names == ["", ""] { *source } else { names }
    });
    let mut text = shape.to_string();
    if shape.contains("TAG") {
        // One tag has all these names. A second source without it leaves the first name alone.
        let tag = usize::from(places[0][0].is_empty());
        places[0][1 - tag] = "";
        places[1][1 - tag] = "";
        if places[1][tag].is_empty() {
            places[1] = places[0];
        }
        let names = places.map(|names| format!("\"{}\"", names[tag]));
        text = text.replace("TAG", TAGS[tag]);
        text = text.replace("NAMES", &names.join(", "));
        text = text.replace("ARMS", &names.map(|name| name + " => kind := 1").join("; "));
    }
    let count = 1 + usize::from(["SECOND", "TAG"].iter().any(|x| shape.contains(x)));
    let used = &places[..count];
    // Only a search that names an unknown source gets the limit, and only if each source of the map
    // has both names. It asks for a name of a tag that the search does not use, since two names for
    // one tag contradict each other.
    let limit =
        limit
            .filter(|_| closed(map) && used.iter().any(lacks))
            .map(|(tag, source, asks)| {
                let asks = asks && used.iter().all(|names| names[tag].is_empty());
                (tag, source.get(map)[tag], asks)
            });
    let mut parts = places;
    for ((names, (_, _, spelling)), word) in places.iter().zip(picks).zip(["FIRST", "SECOND"]) {
        let mut words = vec![];
        for tag in (0..2).filter(|tag| !names[*tag].is_empty()) {
            let quoted = usize::from(names[tag].contains(' ')) * 2;
            let word = SPELLINGS[spelling[tag] | quoted].replace("TAG", TAGS[tag]);
            let mut alone = ["", ""];
            alone[tag] = names[tag];
            words.push((word.replace("NAME", names[tag]), alone));
        }
        if spelling[0] > spelling[1] {
            words.reverse();
        }
        let two = words.get(1).cloned().unwrap_or(("*".into(), ["", ""]));
        if shape.contains("ONE") && word == "FIRST" {
            parts = [words[0].1, two.1];
        }
        let all = words.iter().map(|x| &*x.0).collect::<Vec<_>>();
        text = text.replace(word, &all.join([" ", " and "][usize::from(*piped)]));
        text = text.replace("ONE", all[0]).replace("TWO", &two.0);
    }
    let finds = map.iter().any(|source| {
        let has = |names: [Name; 2]| [0, 1].iter().all(|i| ["", source[*i]].contains(&names[*i]));
        limit.is_none_or(|(tag, name, asks)| (source[tag] == name) == asks) && finds(parts.map(has))
    });
    let limit = limit.map(|(tag, name, asks)| {
        let sign = ["!=", "="][usize::from(asks)];
        format!("{}{sign}{name}", TAGS[tag])
    });
    let limit = Vec::from_iter(limit.as_deref());
    let (before, after) = filters.split_at(filters.len() / 2);
    let late = *late && !ROWS.iter().any(|x| shape.starts_with(x));
    let parts = if late {
        [before, &[&text], steps, &limit, after].concat()
    } else {
        [before, &limit, steps, &[&text], after].concat()
    };
    let beside = shape.starts_with(['F', '(']) && !piped && steps.is_empty();
    let text = parts.join(if beside { " " } else { " | " });
    (text, used.to_vec(), finds)
}

/// Whether every source of the map has a recorded repository and type.
fn closed(map: &Map) -> bool {
    map.iter().all(|names| !names.contains(&""))
}

fn lacks(names: &[Name; 2]) -> bool {
    names.iter().any(|name| UNKNOWN.contains(name))
}

/// A query and its searches.
fn query(map: &Map, (plans, form, end, names): &Plans) -> (String, Vec<Search>) {
    let mut names = names.clone();
    let [main, other] = [0, 1].map(|i| search(map, &plans[i], &mut names));
    // `correlate` takes no steps that change the events.
    let both = [&*main.0, &*other.0].concat();
    let changes = ["(user", "(5)", "([", ":=", "as=", "percentage("]
        .iter()
        .any(|x| both.contains(x));
    let form = FORMS[if *form == 6 && changes { 3 } else { *form }];
    let text = form.replace("MAIN", &main.0).replace("OTHER", &other.0);
    let mut searches = vec![main];
    searches.extend(form.contains("OTHER").then_some(other));
    (text + end, searches)
}

fn maps() -> impl Strategy<Value = Vec<[Name; 2]>> {
    let full = subsequence(&SOURCES[..3], 1..=3);
    prop_oneof![1 => full, 1 => subsequence(&SOURCES[..], 1..=4)]
}

fn environment() -> EnvironmentId {
    from_value(json!({"cloud": "us1", "tenant": "0".repeat(32), "view": VIEW})).unwrap()
}

fn pack(map: &Map) -> Pack {
    let window = WINDOW.join("/");
    let mut data = PackData::default();
    data.provenance.push(json!({
        "id": "prov:fieldset", "source_type": "ngsiem-api", "canonical_source": "synthetic",
        "retrieved_at": "2026-01-09T00:00:00Z", "redaction_status": "none",
        "coverage_status": "complete", "observation_window": window,
    }));
    let shown = json!({"observed": true});
    let vendors = json!([{"field": "#Vendor", "values": ["birch"], "truncated": false}]);
    for (i, names) in map.iter().enumerate() {
        let [repo, kind] = names.map(|x| (!x.is_empty()).then_some(x));
        let source = format!("env:repo:s{i}");
        data.sources.push(json!({
            "id": source, "kind": "repo", "name": "source",
            "selectors": {"repo": repo, "type": kind}, "inventory_status": "observed-only",
            "evidence": shown, "provenance_ids": ["prov:fieldset"],
            "relationship": {"record_kinds": vendors},
        }));
        for field in ["user", "host"] {
            data.fields.push(json!({
                "id": format!("env:field:s{i}:{field}"), "source_id": source, "path": field,
                "data_type": "string", "is_tag": false, "evidence_kind": "observed",
                "coverage": shown, "observation_window": window,
                "provenance_ids": ["prov:fieldset"],
            }));
        }
    }
    Pack::new(environment(), "2026-01-10T00:00:00Z".into(), data).unwrap()
}

fn request(query: &str, strict: bool) -> CheckRequest {
    let context = json!({"require_observed": strict});
    from_value(json!({"schema_version": 1, "query": query, "context": context})).unwrap()
}

/// The outcome of a check, and what it says about the sources that the query names.
fn sources(query: &str, strict: bool, map: &Map) -> (Outcome, Vec<Diagnostic>) {
    let result = check(request(query, strict), Some(&pack(map)));
    assert_eq!(result.validation.status, Acceptance::Accepted, "{query}");
    let codes = ["CQL_UNMAPPED_SOURCE", "CQL_PARTIAL_SOURCE_MATCH"];
    let found = result.diagnostics.into_iter();
    (
        result.outcome,
        found.filter(|x| codes.contains(&&*x.code)).collect(),
    )
}

fn config(cases: u32) -> Config {
    contextualize_config(Config {
        cases,
        rng_seed: RngSeed::Fixed(6),
        failure_persistence: None,
        ..Config::default()
    })
}

/// Tries `rule` on generated inputs. It returns how many times an input exercised the rule, and
/// there has to be at least one in `every` inputs: a rule that is never exercised proves nothing.
fn holds<T: Debug>(
    [cases, every]: [u32; 2],
    inputs: impl Strategy<Value = T>,
    rule: impl Fn(T) -> Result<bool, TestCaseError>,
) {
    let config = config(cases);
    let floor = config.cases / every;
    let exercised = Cell::new(0);
    let result = TestRunner::new(config).run(&inputs, |input| {
        exercised.set(exercised.get() + u32::from(rule(input)?));
        Ok(())
    });
    match result {
        Err(TestError::Fail(why, _)) => panic!("{why}"),
        result => result.unwrap(),
    }
    let exercised = exercised.get();
    assert!(exercised >= floor, "only {exercised} inputs exercised it");
}

/// A query that names a repository or a type that the map does not have is always told so, wherever
/// and however the query names it. If every source of the map has a recorded repository and type,
/// the finding stops the query exactly when one of its searches is left with none of them at its end.
#[test]
fn a_name_that_the_map_lacks_is_always_reported() {
    let inputs = (maps(), plans(ANY), any::<bool>());
    holds([600, 3], inputs, |(map, input, strict)| {
        let (query, searches) = query(&map, &input);
        let closed = closed(&map);
        // Left out are two cases where a source has no recorded repository or type: an exclusion such
        // as `#type!=old` in a strict check, where only `grounding.missing` names the source, and a
        // value of another tag that the source does not have, where the finding is about this tag.
        let strictly = strict && query.contains("!=old") && query.contains("#event_simpleName");
        if !closed && (strictly || query.contains("#Vendor")) {
            return Ok(false);
        }
        let (outcome, found) = sources(&query, strict, &map);
        let mut exercised = false;
        for (text, places, finds) in &searches {
            // Also left out: a source without a recorded repository or type hides an unknown one
            // that is only one of several.
            if !closed && SEVERAL.iter().any(|x| text.contains(x)) {
                continue;
            }
            for names in places {
                let lacks: Vec<_> = names.iter().filter(|x| UNKNOWN.contains(x)).collect();
                if lacks.is_empty() {
                    continue;
                }
                let told = found.iter().any(|x| {
                    lacks.iter().any(|name| x.message.contains(**name))
                        && (!closed || *finds || is_unanswered_blocking(x))
                });
                prop_assert!(
                    told,
                    "\n{query}\nmap: {map:?}\nlacks {lacks:?} and is {outcome:?}, with {found:#?}"
                );
                exercised = true;
            }
        }
        if closed {
            let stops = searches.iter().any(|x| !x.2);
            prop_assert!(
                stops == found.iter().any(is_unanswered_blocking)
                    && (!stops || outcome != Outcome::Ready),
                "\n{query}\nmap: {map:?}\nstops: {stops}, but is {outcome:?}, with {found:#?}"
            );
        }
        Ok(exercised)
    });
}

/// A query that names only repositories and types that the map has is never told that its source is
/// missing.
#[test]
fn a_name_that_the_map_has_is_never_reported() {
    let inputs = (maps(), plans(KNOWN), any::<bool>());
    holds([400, 1], inputs, |(map, input, strict)| {
        let query = query(&map, &input).0;
        let (_, found) = sources(&query, strict, &map);
        prop_assert!(found.is_empty(), "\n{query}\nmap: {map:?}\ngets {found:#?}");
        Ok(true)
    });
}

/// A name that a second search makes is known there, and after it if the search hands it on. The
/// same query without that step reads a name that nothing makes, and is told so.
#[test]
fn a_second_search_knows_only_the_names_that_it_makes() {
    let map = pack(&SOURCES[..1]);
    for query in [
        "#repo=repo_a | join({#repo=repo_a MAKE | made=1}, field=user)",
        "#repo=repo_a | join({#repo=repo_a MAKE}, field=user, include=[made]) | made=1",
        "defineTable(query={#repo=repo_a MAKE | made=1}, name=\"t\", include=[user]) | #repo=repo_a \
         | match(table=\"t\", field=user)",
        "#repo=repo_a | groupBy(user, function={user=* MAKE | made=1 | count()}, limit=max)",
    ] {
        for (step, missing) in [("| made := 1", false), ("", true)] {
            let query = query.replace("MAKE", step);
            let result = check(request(&query, false), Some(&map));
            let told = |x: &Diagnostic| x.code == "CQL_UNMAPPED_FIELD";
            assert_eq!(result.validation.status, Acceptance::Accepted, "{query}");
            assert_eq!(result.diagnostics.iter().any(told), missing, "{query}");
        }
    }
}

/// A saved inventory whose active map is the last of these files. The others are earlier maps.
fn inventory(maps: &[(&Path, &Pack)]) -> InventoryState {
    let now = "2026-01-10T00:00:00Z";
    let mut state = InventoryState::new(now).unwrap();
    let source = from_value(json!({"type": "type_a"})).unwrap();
    let scope = TargetScope::SelectedSources;
    let confirmed = state.confirm(environment(), scope, "example".into(), vec![source], now);
    confirmed.unwrap();
    for (path, pack) in maps {
        let digest = &pack.content_digest;
        let saved = json!({"path": path, "content_digest": digest, "imported_at": now});
        state.packs.push(from_value(saved).unwrap());
    }
    state.active_pack = state.packs.last().cloned();
    state.validate().unwrap();
    state
}

/// A map and this many queries to ask in several ways. Some accept the finding that would stop them.
fn questions(count: usize) -> impl Strategy<Value = (Vec<[Name; 2]>, Vec<String>)> {
    let accept = "// cqlmatic accept CQL_UNMAPPED_SOURCE: a source that is new here\n";
    let accept = prop_oneof![4 => Just(""), 1 => Just(accept)];
    let inputs = prop_oneof![2 => plans(ANY), 1 => plans(KNOWN)];
    (maps(), vec((inputs, accept), count)).prop_map(|(map, inputs)| {
        let text = |(input, accept): (Plans, Name)| accept.to_owned() + &query(&map, &input).0;
        let queries = inputs.into_iter().map(text).collect();
        (map, queries)
    })
}

/// A message without the command that looks up a field, which names the map file or the inventory.
fn brief(message: &str) -> &str {
    message.split(" Look up field names with ").next().unwrap()
}

/// The outcome, the findings and the requirements that are not met. Left out are three findings that
/// USAGE.md describes: `CQL_QUICK_TARGET` says that the inventory was used, and `--brief` words
/// notes about record kinds and platform versions in another way.
fn answer(result: &Value) -> Value {
    let worded = ["QUICK_TARGET", "RECORD_KIND_NOTICE", "TARGET_REQUIREMENT"];
    let found = result["diagnostics"].as_array().unwrap().iter();
    let found = found.filter(|x| !worded.contains(&&x["code"].as_str().unwrap()[4..]));
    let found = found.map(|x| {
        let message = brief(x["message"].as_str().unwrap());
        json!([x["code"], x["severity"], message, x["span"]])
    });
    let known = &result["grounding"];
    let unmet = [&known["missing"], &known["conflicting"], &known["stale"]];
    json!({"outcome": result["outcome"], "findings": found.collect::<Vec<_>>(), "unmet": unmet})
}

/// The answer depends on the query and the map, not on how you ask: a check with a map file, with
/// the same map in the saved inventory, and before a search all give the same findings.
#[test]
fn a_file_an_inventory_and_the_guard_give_the_same_answer() {
    // Left out are searches that the inventory counted or saved, a map without a finished field
    // listing, of which only the inventory knows whether it is still in work, and query parameters,
    // which only `check` can fill in.
    let inputs = (questions(1), any::<bool>());
    holds([150, 6], inputs, |((map, queries), strict)| {
        let query = &queries[0];
        let pack = pack(&map);
        let state = inventory(&[(Path::new("/map.json"), &pack)]);
        let identity = environment();
        let evidence = |active| GroundingEvidence {
            environment: &identity,
            active_pack: active,
            query_observations: &state.query_observations,
            captured_observations: &state.captured_observations,
            capabilities: None,
            inventory: Some(&state),
        };
        let ask = || request(query, strict);
        let answer = |x: Analysis| answer(&to_value(x).unwrap());
        let file = answer(check(ask(), Some(&pack)));
        let saved = check_with_evidence(ask(), Some(&pack), Some(evidence(Some(&pack))));
        let guard = GuardPack::decode(&to_vec(&pack).unwrap()).unwrap();
        let window = Some((WINDOW[0], Some(WINDOW[1])));
        let guard = check_guard_with_window(ask(), Some(&guard), Some(evidence(None)), window);
        for (way, other) in [("the inventory", saved), ("the guard", guard)] {
            let other = answer(other);
            prop_assert!(
                file == other,
                "\n{query}\nmap: {map:?}\nwith the file: {file:#}\nwith {way}: {other:#}"
            );
        }
        Ok(file.to_string().contains("CQL_UNMAPPED_SOURCE"))
    });
}

/// The commands agree as well: `check` with a map file and with the saved inventory, each of them
/// with `--brief`, and the guard. There are few queries, since each run starts the program.
#[test]
fn the_commands_give_the_same_answer() {
    let mut config = config(3);
    config.cases = 3;
    let result = TestRunner::new(config).run(&questions(8), |(map, queries)| {
        let home = IsolatedProfile::new("unknown-sources");
        let [file, earlier, state] =
            ["map.json", "earlier.json", "state/state.json"].map(|x| home.path().join(x));
        let [now, before] = [pack(&map), pack(&[["repo_old", "type_old"]])];
        for (path, pack) in [(&file, &now), (&earlier, &before)] {
            Writer::acquire(path).unwrap().commit(pack).unwrap();
        }
        let saved = to_vec(&inventory(&[(&earlier, &before), (&file, &now)])).unwrap();
        let writer = Writer::acquire(&state).unwrap();
        writer.commit_bytes(&saved, MAX_STATE_BYTES).unwrap();
        drop(writer);
        let run = |args: &str, path: &Path, input: &str| {
            let mut command = home.command();
            run_with_input(command.args(args.split(' ')).arg(path), input.as_bytes()).stdout
        };
        let expected = queries.iter().map(|x| check(request(x, false), Some(&now)));
        let expected: Vec<_> = queries.iter().zip(expected).collect();
        let requests = queries.iter().map(|x| to_value(request(x, false)).unwrap());
        let requests: String = requests.map(|x| format!("{x}\n")).collect();
        for way in ["--pack", "--inventory-state", "--brief --pack", "--brief --inventory-state"] {
            let path = if way.ends_with("pack") { &file } else { &state };
            let output = run(&format!("check --jsonl {way}"), path, &requests);
            let output = String::from_utf8(output).unwrap();
            prop_assert_eq!(output.lines().count(), queries.len(), "{}", output);
            for ((query, expected), line) in expected.iter().zip(output.lines()) {
                let expected = answer(&to_value(expected).unwrap());
                let answer = answer(&serde_json::from_str(line).unwrap());
                prop_assert!(
                    expected == answer,
                    "\n{query}\nmap: {map:?}\ngets {expected:#}\nand with {way} {answer:#}"
                );
            }
        }
        for (query, expected) in &expected {
            let [start, end] = WINDOW;
            let hook = json!({
                "session_id": "example", "hook_event_name": "PreToolUse", "tool_use_id": "example",
                "tool_name": "mcp__example__falcon_search_ngsiem",
                "tool_input": {"repository": VIEW, "query_string": query, "start": start, "end": end},
            });
            let guard = "env capture --client claude-code --server example --state";
            let reply = run(guard, &state, &hook.to_string());
            let reply: Value = from_slice(&reply).unwrap_or_default();
            let reply = &reply["hookSpecificOutput"];
            let stops = reply["permissionDecision"] == "deny";
            let text = ["additionalContext", "permissionDecisionReason"][usize::from(stops)];
            let text = reply[text].as_str().unwrap_or_default();
            // docs/SETUP.md: a denial lists each blocking warning, and a note lists all warnings.
            let mut found = expected.diagnostics.clone();
            found.retain(|x| x.severity == Severity::Warning);
            found.retain(|x| !stops || is_unanswered_blocking(x));
            let lines: Vec<_> = text.lines().filter(|x| x.starts_with("- CQL_")).collect();
            let mut pairs = lines.iter().zip(&found);
            let listed = pairs.all(|(x, y)| x.contains(&y.code) && x.contains(brief(&y.message)));
            prop_assert!(
                stops == (expected.outcome == Outcome::NeedsFix)
                    && lines.len() == found.len()
                    && listed,
                "\n{query}\nmap: {map:?}\ngets {found:#?}\nand the guard says {text}"
            );
        }
        Ok(())
    });
    result.unwrap();
}
