//! Equivalence of plain and bracketed list arguments, with a fixed seed by default.
//! Numbers, option-like words such as `asc`, and punctuation-only strings as plain field names
//! are omitted: the checker can warn about those even when the platform accepts them.

use cqlmatic::{
    app,
    contracts::*,
    environment::{Pack, PackData},
};
use proptest::{prelude::*, test_runner::*};
use serde_json::json;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    fmt::Debug,
};

const FIELDS: [&str; 4] = ["sample_a", "sample_b", "sample_c", "sample_d"];
const MISSING: &str = "sample_unmapped";
const DROPPED: &str = "sample_removed";
const FILTER: &str = "#repo=list_lab lane_key=*";

fn map() -> Pack {
    let window = "2026-01-01T00:00:00Z/2026-01-08T00:00:00Z";
    let data = PackData {
        provenance: vec![json!({
            "id": "prov:examples", "source_type": "ngsiem-api", "canonical_source": "synthetic",
            "retrieved_at": "2026-01-09T00:00:00Z", "redaction_status": "none",
            "coverage_status": "complete", "observation_window": window,
        })],
        sources: vec![json!({
            "id": "env:repo:list_lab", "kind": "repo", "name": "list_lab",
            "selectors": {"repo": "list_lab"}, "inventory_status": "observed-only",
            "evidence": {"observed": true}, "provenance_ids": ["prov:examples"],
        })],
        fields: FIELDS
            .into_iter()
            .chain(["lane_key", DROPPED])
            .map(|field| {
                json!({
                    "id": format!("env:field:list_lab:{field}"), "source_id": "env:repo:list_lab",
                    "path": field, "data_type": "string", "is_tag": false,
                    "evidence_kind": "observed", "coverage": {"observed": true},
                    "observation_window": window, "provenance_ids": ["prov:examples"],
                })
            })
            .collect(),
        ..PackData::default()
    };
    let environment = EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "all".into(),
    };
    Pack::new(environment, "2026-01-10T00:00:00Z".into(), data).unwrap()
}

fn check(query: &str, pack: Option<&Pack>, strict: bool) -> Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            parameters: Default::default(),
            context: Context {
                require_observed: strict,
                ..Context::default()
            },
        },
        pack,
    )
}

fn diagnostics(analysis: &Analysis) -> Vec<(&str, u8, Option<&str>)> {
    let mut codes: Vec<_> = analysis
        .diagnostics
        .iter()
        .map(|d| {
            let severity = match d.severity {
                Severity::Error => 0,
                Severity::Warning => 1,
                Severity::Info => 2,
            };
            let dropped = (d.code == "CQL_DROPPED_FIELD")
                .then(|| d.message.split('\'').nth(1))
                .flatten();
            (d.code.as_str(), severity, dropped)
        })
        .collect();
    codes.sort_unstable();
    codes
}

#[derive(Clone, Copy, Debug)]
enum Placement {
    Pipeline,
    Case,
    Group,
    Table,
}

#[rustfmt::skip]
const FUNCTIONS: &[&str] = &[
    "coalesce", "groupBy", "select", "table", "drop", "concat", "sort", "top",
    "stats", "collect", "selectLast", "hash", "crypto:md5", "crypto:sha256",
    "accumulate", "ioc:lookup", "lowercase", "neighbor", "series", "session", "slidingWindow",
];
// The nested positions use functions valid in the corresponding context.
const IN_CASE: &[&str] = &["coalesce", "concat", "select", "drop", "hash", "lowercase"];
const IN_GROUP: &[&str] = &["collect", "selectLast"];

#[derive(Clone, Copy, Debug)]
enum Input {
    Mapped,
    Missing,
    Dropped,
}

#[derive(Debug)]
struct Call {
    placement: Placement,
    function: &'static str,
    input: Input,
    width: usize,
    position: usize,
    variant: bool,
}

fn calls() -> impl Strategy<Value = Call> {
    use Placement::*;
    let outer = || proptest::sample::select(FUNCTIONS);
    let call = prop_oneof![
        6 => (Just(Pipeline), outer()),
        2 => (Just(Case), proptest::sample::select(IN_CASE)),
        2 => (Just(Group), proptest::sample::select(IN_GROUP)),
        2 => (Just(Table), outer()),
    ];
    (call, 0_usize..3, 2_usize..=4, any::<u8>(), any::<bool>()).prop_map(
        |((placement, function), mode, width, position, variant)| Call {
            placement,
            function,
            input: [Input::Mapped, Input::Missing, Input::Dropped][mode],
            width,
            position: usize::from(position) % width,
            variant,
        },
    )
}

impl Call {
    fn queries(&self) -> [String; 2] {
        let mut fields = FIELDS[..self.width].to_vec();
        fields[self.position] = match self.input {
            Input::Mapped => fields[self.position],
            Input::Missing => MISSING,
            Input::Dropped => DROPPED,
        };
        let first = fields[0];
        let last = fields[self.width - 1];
        let mut args = fields.join(", ");
        let (named, output) = match self.function {
            "coalesce" if self.variant => {
                let rest = fields[1..]
                    .iter()
                    .map(|field| format!("{field} + 1"))
                    .collect::<Vec<_>>();
                args = format!("lower({first}), \"fallback, text\", {}", rest.join(", "));
                (", as=made", "made".into())
            }
            "coalesce" | "concat" | "hash" | "crypto:md5" | "crypto:sha256" => {
                (", as=made", "made".into())
            }
            "groupBy" => (", limit=19", "_count".into()),
            "top" => (", limit=17", "_count".into()),
            "sort" => (", order=asc", last.into()),
            "table" => (", limit=11", last.into()),
            "collect" => (", limit=9", last.into()),
            "selectLast" | "select" | "lowercase" | "drop" => ("", last.into()),
            "ioc:lookup" => (", type=domain", "lane_key".into()),
            "neighbor" => (", prefix=prior", format!("prior.{first}")),
            "series" => (", maxpause=7m", last.into()),
            "stats" | "session" | "accumulate" | "slidingWindow" => {
                args = fields
                    .iter()
                    .enumerate()
                    .map(|(i, field)| {
                        let aggregate = ["max", "min", "sum", "avg"][i];
                        format!("{aggregate}({field}, as=peak_{i})")
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let named = match self.function {
                    "session" => ", maxpause=7m",
                    "accumulate" => ", current=include",
                    "slidingWindow" => ", events=5",
                    _ => "",
                };
                (named, format!("peak_{}", self.width - 1))
            }
            _ => unreachable!(),
        };
        let prior = match self.input {
            Input::Dropped => " | drop([sample_removed])",
            _ => "",
        };
        let head = match self.function {
            "accumulate" | "slidingWindow" | "neighbor" => " | head(13)",
            _ => "",
        };
        // Read a surviving output or a field the call was supposed to drop.
        let read = if [MISSING, DROPPED].contains(&output.as_str()) {
            String::new()
        } else {
            format!(" | {output}=*")
        };
        let body = |list| {
            let call = format!("{}({list}{named})", self.function);
            match self.placement {
                Placement::Pipeline => format!("{FILTER}{prior}{head} | {call}{read}"),
                Placement::Case => {
                    format!("{FILTER}{prior} | case {{ lane_key=green | {call}{read}; * }}")
                }
                Placement::Group => {
                    format!("{FILTER}{prior} | groupBy(lane_key, function={call}){read}")
                }
                Placement::Table => format!(
                    "defineTable(name=shape, query={{{FILTER}{prior}{head} | {call}{read}}}, include=*) | readFile(shape)"
                ),
            }
        };
        [body(args.clone()), body(format!("[{args}]"))]
    }
}

fn holds<T: Debug>(
    cases: u32,
    seed: u64,
    inputs: impl Strategy<Value = T>,
    rule: impl Fn(T) -> Result<(), TestCaseError>,
) -> u32 {
    let config = contextualize_config(Config {
        cases,
        rng_seed: RngSeed::Fixed(seed),
        failure_persistence: None,
        ..Config::default()
    });
    let cases = config.cases;
    let mut runner = TestRunner::new(config);
    match runner.run(&inputs, rule) {
        Err(TestError::Fail(why, _)) => panic!("{why}\n{runner}"),
        result => result.unwrap(),
    }
    cases
}

/// Plain values for one list argument give the same check result as a bracketed list.
#[test]
fn plain_lists_match_bracketed_lists() {
    let map = map();
    let coverage = RefCell::new(BTreeMap::new());
    let placements = Cell::new([0; 4]);
    let cases = holds(960, 832, calls(), |call| {
        equivalent(&map, &call)?;
        *coverage.borrow_mut().entry(call.function).or_insert(0) += 1;
        let mut seen = placements.get();
        seen[call.placement as usize] += 1;
        placements.set(seen);
        Ok(())
    });
    let coverage = coverage.into_inner();
    for name in FUNCTIONS {
        let count = coverage.get(name).copied().unwrap_or_default();
        assert!(
            count >= (cases / 150).max(1),
            "only {count} cases for {name}"
        );
    }
    assert!(
        placements.get().iter().all(|&count| count >= cases / 16),
        "too few cases in some placements: {:?}",
        placements.get()
    );
    // Hit every slot even when a seed generates few late missing or dropped reads.
    for input in [Input::Mapped, Input::Missing, Input::Dropped] {
        for position in 0..4 {
            equivalent(
                &map,
                &Call {
                    placement: Placement::Pipeline,
                    function: "coalesce",
                    input,
                    width: 4,
                    position,
                    variant: false,
                },
            )
            .unwrap();
        }
    }
}

fn equivalent(map: &Pack, call: &Call) -> Result<(), TestCaseError> {
    let [plain, bracket] = call.queries();
    let strict = !matches!(call.input, Input::Dropped);
    let expected = check(&bracket, Some(map), strict);
    let actual = check(&plain, Some(map), strict);
    let codes = diagnostics(&expected);
    let actual_codes = diagnostics(&actual);
    let left = (
        &actual.outcome,
        &actual.validation.status,
        &actual_codes,
        &actual.grounding.missing,
        &actual.grounding.basis,
    );
    let right = (
        &expected.outcome,
        &expected.validation.status,
        &codes,
        &expected.grounding.missing,
        &expected.grounding.basis,
    );
    prop_assert!(
        expected.validation.status == Acceptance::Accepted,
        "{bracket}\n{right:?}"
    );
    prop_assert!(
        left == right,
        "\n{plain}\n{bracket}\nMap list_lab: {FIELDS:?}, lane_key, {DROPPED}\n(outcome, acceptance, diagnostics, missing, field basis)\nPlain: {left:?}\nBracket: {right:?}"
    );
    let field = |name: &str| format!("list_lab:*:{name}");
    if call.function == "stats" && matches!(call.placement, Placement::Pipeline) {
        let output = field(&format!("peak_{}", call.width - 1));
        prop_assert_eq!(
            expected.grounding.basis.get(&output).map(String::as_str),
            Some("query-produced"),
            "{}",
            bracket
        );
    }
    if call.function == "coalesce" && matches!(call.placement, Placement::Pipeline) {
        let checks = &expected.grounding.basis;
        let missing = &expected.grounding.missing;
        let found = match call.input {
            Input::Mapped => {
                let key = field(FIELDS[call.position]);
                checks
                    .get(&key)
                    .is_some_and(|basis| basis.starts_with("observed"))
                    && !missing.contains(&key)
            }
            Input::Missing => missing.contains(&field(MISSING)),
            Input::Dropped => codes
                .iter()
                .any(|&(code, _, field)| code == "CQL_DROPPED_FIELD" && field == Some(DROPPED)),
        };
        prop_assert!(found, "{bracket}\n{right:?}");
    }
    Ok(())
}

#[rustfmt::skip]
const REFUSED: &[(&str, &str)] = &[
    ("coalesce([{a}, {b}], {c})", "coalesce([{a}, {b}, {c}])"),
    ("groupBy({a}, limit={n}, {b})", "groupBy([{a}, {b}], limit={n})"),
    ("groupBy(field={a}, {b})", "groupBy(field=[{a}, {b}])"),
    ("groupBy({a}, count())", "groupBy({a}, function=count())"),
    (r#"in({a}, "lime", "plum")"#, r#"in({a}, values=["lime", "plum"])"#),
    (r#"cidr({a}, "198.51.100.0/24", "203.0.113.0/24")"#,
     r#"cidr({a}, subnet=["198.51.100.0/24", "203.0.113.0/24"])"#),
    (r#"format("%s:%s", {a}, {b})"#, r#"format("%s:%s", field=[{a}, {b}])"#),
    ("ipLocation({a}, {b})", "ipLocation({a})"),
    (r#"text:contains({a}, "plum")"#, r#"text:contains({a}, substring="plum")"#),
    ("bucket(3m, count(), max({a}))", "bucket(3m, function=[count(), max({a})])"),
    ("timeChart({a}, count())", "timeChart({a}, function=count())"),
    ("rename({a}, {b})", "rename({a}, as={b})"),
];

/// Mixed list spellings, wrong item types and extra scalar arguments are refused.
#[test]
fn malformed_plain_lists_are_refused() {
    let counts = RefCell::new([0; REFUSED.len()]);
    let cases = holds(
        144,
        182,
        (0..REFUSED.len(), 1_u32..99, any::<bool>()),
        |(shape, n, prefixed)| {
            let (bad, good) = REFUSED[shape];
            let query = |call: &str| {
                let call = call
                    .replace("{a}", &format!("sample_{n}_a"))
                    .replace("{b}", "sample_b")
                    .replace("{c}", "sample_c")
                    .replace("{n}", &n.to_string());
                if prefixed {
                    format!("{FILTER} | {call}")
                } else {
                    call
                }
            };
            let (bad, good) = (query(bad), query(good));
            let refused = check(&bad, None, false);
            let control = check(&good, None, false);
            prop_assert!(
                control.validation.status == Acceptance::Accepted,
                "{good}\n{:?}",
                control.diagnostics
            );
            prop_assert!(
                refused.validation.status == Acceptance::Rejected,
                "{bad}\n{:?}",
                refused.diagnostics
            );
            counts.borrow_mut()[shape] += 1;
            Ok(())
        },
    );
    for (count, (shape, _)) in counts.into_inner().into_iter().zip(REFUSED) {
        assert!(
            count >= (cases / 48).max(1),
            "only {count} cases for {shape}"
        );
    }
}

#[test]
fn order_spellings_get_advice_only_in_plain_sort_arguments() {
    for direction in ["ascending", "descending"] {
        for end in 3..=direction.len() {
            let lower = &direction[..end];
            let upper = lower.to_ascii_uppercase();
            let mixed = format!("{}{}", lower[..1].to_ascii_uppercase(), &lower[1..]);
            for order in [lower, &upper, &mixed] {
                for option in [order.to_owned(), format!("\"{order}\"")] {
                    let query = format!("groupBy(sample_a) | sort(sample_a, {option})");
                    let checked = check(&query, None, false);
                    assert_eq!(
                        checked.outcome,
                        Outcome::NeedsFix,
                        "{query}: {:?}",
                        checked.diagnostics
                    );
                    let warnings: Vec<_> = checked
                        .diagnostics
                        .iter()
                        .filter(|d| d.severity == Severity::Warning)
                        .collect();
                    assert_eq!(warnings.len(), 1, "{query}: {warnings:?}");
                    let warning = warnings[0];
                    assert_eq!(warning.code, "CQL_UNNAMED_LIST_OPTION");
                    assert!(
                        warning.message.contains(&format!("order={option}")),
                        "{query}: {warning:?}"
                    );
                    assert!(
                        warning.message.contains("bracketed field list"),
                        "{query}: {warning:?}"
                    );
                    let span = warning.span.as_ref().unwrap();
                    assert_eq!(&query[span.start..span.end], option);
                    let bracketed = format!("sort([sample_a, {option}])");
                    let checked = check(&bracketed, None, false);
                    assert_eq!(
                        checked.outcome,
                        Outcome::Ready,
                        "{bracketed}: {:?}",
                        checked.diagnostics
                    );
                }
            }
        }
    }
    // One or two letters are more likely a short field name.
    for name in ["a", "as", "d", "de"] {
        let query = format!("sort(sample_a, {name})");
        let checked = check(&query, None, false);
        assert_eq!(
            checked.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            checked.diagnostics
        );
    }
}

#[test]
fn sort_type_and_limit_spellings_get_one_named_rewrite() {
    for kind in ["string", "number", "hex"] {
        for kind in [kind.to_owned(), format!("\"{kind}\"")] {
            for order in ["desc", r#""desc""#] {
                for limit in ["10", r#""10""#] {
                    let query =
                        format!("groupBy(sample_a) | sort(sample_a, {kind}, {order}, {limit})");
                    let checked = check(&query, None, false);
                    assert_eq!(
                        checked.outcome,
                        Outcome::NeedsFix,
                        "{query}: {:?}",
                        checked.diagnostics
                    );
                    let warnings: Vec<_> = checked
                        .diagnostics
                        .iter()
                        .filter(|d| d.severity == Severity::Warning)
                        .collect();
                    assert_eq!(warnings.len(), 1, "{query}: {warnings:?}");
                    let warning = warnings[0];
                    assert_eq!(warning.code, "CQL_UNNAMED_LIST_OPTION");
                    let span = warning.span.as_ref().unwrap();
                    assert_eq!(&query[span.start..span.end], kind);
                    let named =
                        format!("sort(sample_a, type={kind}, order={order}, limit={limit})");
                    assert!(warning.message.contains(&named), "{query}: {warning:?}");
                    assert!(
                        warning.message.contains("bracketed field list"),
                        "{query}: {warning:?}"
                    );
                    for explicit in [named, format!("sort([sample_a, {kind}, {order}, {limit}])")] {
                        let checked = check(&explicit, None, false);
                        assert_eq!(
                            checked.outcome,
                            Outcome::Ready,
                            "{explicit}: {:?}",
                            checked.diagnostics
                        );
                    }
                }
            }
        }
    }
}
