//! Check filters written in another query language and run the suggested CQL on small events.
//! PROPTEST_CASES and PROPTEST_RNG_SEED change the number and choice of inputs.
use Outcome::{Invalid, NeedsFix, Ready, Unsupported};
use cqlmatic::{app, contracts::*, language::ast::*, language::parser};
use proptest::{prelude::*, sample::select, test_runner::*};
use std::{cell::Cell, fmt::Debug};

type Text = &'static str;

// F needs a distinctive field name, X also accepts plain words. T is text and N is a number.
// Each event has text s and its numeric value a (NaN if absent or nonnumeric).
struct Sample<'a> {
    s: &'a str,
    has: bool,
    a: f64,
    b: f64,
    t: &'a str,
    n: f64,
}
type Form = (Text, fn(&Sample) -> bool);
const FORMS: &[Form] = &[
    ("X contains \"T\"", |e| e.s.contains(e.t)),
    ("X !~ \"T\"", |e| !e.s.eq_ignore_ascii_case(e.t)),
    ("X between N and 10", |e| (e.n..=10.).contains(&e.a)),
    ("X = 1 && peer = 2", |e| e.s == "1" && e.b == 2.),
    ("F is null", |e| !e.has),
    ("X =~ /T/i", |e| e.s.to_lowercase().contains(e.t)),
    ("X + peer > N", |e| e.a + e.b > e.n),
    ("X * 2 > 10", |e| e.a * 2. > 10.),
    ("X % 2 = 0", |e| e.a % 2. == 0.),
    ("X / 2 / 3 > 1", |e| e.a / 6. > 1.),
    ("X > 10 * 2", |e| e.a > 20.),
    ("X has \"T\"", |e| e.s.contains(e.t)),
    ("X !has \"T\"", |e| !e.s.contains(e.t)),
    ("X !contains \"T\"", |e| !e.s.contains(e.t)),
    ("X not contains \"T\"", |e| !e.s.contains(e.t)),
    ("X starts with \"T\"", |e| e.s.starts_with(e.t)),
    ("X ends with \"T\"", |e| e.s.ends_with(e.t)),
    ("X matches \"T\"", |e| e.s.contains(e.t)),
    ("X rlike \"T\"", |e| e.s.contains(e.t)),
    ("X regexp \"T\"", |e| e.s.contains(e.t)),
    ("X eq \"T\"", |e| e.s == e.t),
    ("X ne \"T\"", |e| e.s != e.t),
    ("X gt N", |e| e.a > e.n),
    ("X ge N", |e| e.a >= e.n),
    ("X lt N", |e| e.a < e.n),
    ("X le N", |e| e.a <= e.n),
    ("X is \"T\"", |e| e.s == e.t),
    ("X is not \"T\"", |e| e.s != e.t),
    ("X between (N .. 10)", |e| (e.n..=10.).contains(&e.a)),
    ("F not null", |e| e.has),
    ("exists F", |e| e.has),
    ("X:\"T\"", |e| e.s == e.t),
    ("F:T", |e| e.s == e.t),
    ("F: T", |e| e.s == e.t),
    ("F:(T or bob)", |e| e.s == e.t || e.s == "bob"),
    ("_exists_:F", |e| e.has),
    ("X = not \"T\"", |e| e.s != e.t),
    ("X = 1 & peer = 2", |e| e.s == "1" && e.b == 2.),
];

const NAMES: &[Text] = &["user", "user.name", "host_id", "eventType"];
const STEPS: &[Text] = &[
    "@",
    "case { @ }",
    "tier match { * => @; }",
    "ok=1 | @",
    "join(query={ @ }, field=key)",
    "// note\n@",
];
const FILTERS: &[Text] = &["ok=1 @", "ok=1 and @", "ok=1 or @", "not @", "!@", "(@)"];

fn borrowed(assignments: bool) -> impl Strategy<Value = (String, Text, Form, Text, Text, u8)> {
    let mut forms = FORMS.to_vec();
    if assignments {
        forms.push(("out = X * 2", |_| false));
        forms.push(("out = X + peer * 2", |_| false));
    }
    let others = ["@ ok=1", "ok=1\n@", "ok=1 // note\n@"];
    let places = [STEPS, FILTERS, &others].concat();
    let values = (select(vec!["al", "red", "xy"]), 5..=8u8, any::<bool>());
    let inputs = (select(forms), select(places), select(NAMES), values);
    inputs.prop_map(|(form, mut place, mut field, (t, n, split))| {
        let pattern = form.0;
        if pattern.contains('F') && field == "user" {
            field = "user.name";
        }
        if pattern.contains("=~") && (STEPS.contains(&place) || place == "@ ok=1") {
            place = "ok=1 @";
        }
        let term = pattern.replace('T', t).replace('N', &n.to_string());
        let mut term = term.replace(['X', 'F'], field);
        if split {
            term = term.replacen(' ', "\n", 1);
        }
        // Make the scope of the conjunction explicit after negation or disjunction.
        if pattern.contains('&') && matches!(place, "not @" | "!@" | "ok=1 or @") {
            term = format!("({term})");
        }
        (place.replace('@', &term), place, form, field, t, n)
    })
}

fn check(query: &str) -> Analysis {
    let req = serde_json::json!({"schema_version": 1, "query": query});
    app::check(serde_json::from_value(req).unwrap(), None)
}

fn number(s: &str) -> f64 {
    s.parse().unwrap_or(f64::NAN)
}

fn operation(a: f64, op: &str, b: f64) -> f64 {
    match op {
        "+" => a + b,
        "-" => a - b,
        "*" => a * b,
        "/" => a / b,
        "%" => a % b,
        ">" => f64::from(a > b),
        ">=" => f64::from(a >= b),
        "<" => f64::from(a < b),
        "<=" => f64::from(a <= b),
        "==" => f64::from(a == b),
        "!=" => f64::from(a != b),
        _ => panic!("unexpected operator {op}"),
    }
}

fn matches_text(s: &str, pattern: &str, start: bool, end: bool) -> bool {
    match (start, end) {
        (true, true) => s == pattern,
        (true, false) => s.starts_with(pattern),
        (false, true) => s.ends_with(pattern),
        (false, false) => s.contains(pattern),
    }
}

fn matches_pattern(s: &str, op: &str, p: &Pattern) -> bool {
    match p {
        Pattern::Any => true,
        Pattern::Text(t) if matches!(op, ">" | "<" | ">=" | "<=") => {
            operation(number(s), op, number(t)) == 1.
        }
        Pattern::Text(t) if op == "like" => s.contains(t.trim_matches('*')),
        Pattern::Text(t) => {
            let literal = t.trim_matches('*');
            matches_text(s, literal, !t.starts_with('*'), !t.ends_with('*'))
        }
        Pattern::Regex { pattern: p, flags } => {
            let start = p.strip_prefix('^').or_else(|| p.strip_prefix(r"\A"));
            let p = start.unwrap_or(p);
            let end = p.strip_suffix('$').or_else(|| p.strip_suffix(r"\z"));
            let t = end.unwrap_or(p);
            let (a, b) = (start.is_some(), end.is_some());
            // The values are single words, so a whole word is the whole value.
            if let Some(word) = t.strip_prefix(r"\b").and_then(|t| t.strip_suffix(r"\b")) {
                return s.eq_ignore_ascii_case(word) && (flags.contains('i') || s == word);
            }
            if flags.contains('i') {
                matches_text(&s.to_lowercase(), &t.to_lowercase(), a, b)
            } else {
                matches_text(s, t, a, b)
            }
        }
        _ => panic!("unexpected pattern {p:?}"),
    }
}

#[derive(Debug)]
struct Event<'a>([(&'a str, Option<&'a str>); 3]);
impl Event<'_> {
    fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(k, _)| *k == name)?.1
    }
    fn expression(&self, value: &Value) -> f64 {
        match value {
            Value::Binary {
                left, op, right, ..
            } => operation(self.expression(left), op, self.expression(right)),
            Value::Number(n) => number(n),
            Value::Word(name) => number(self.get(name).unwrap_or_default()),
            _ => panic!("unknown value {value:?}"),
        }
    }
    fn call(&self, c: &Call) -> bool {
        let arg = |name: &str| {
            c.args
                .iter()
                .find(|a| a.name.as_deref().unwrap_or("field") == name)
                .map(|a| &a.value)
        };
        match c.name.as_str() {
            "test" => self.expression(&c.args[0].value) == 1.,
            "in" => {
                let field = arg("field").unwrap().text().unwrap();
                let ignore = arg("ignoreCase").and_then(Value::boolean) == Some(true);
                let values = arg("values").unwrap().string_array().unwrap();
                let same = |s: &str, v: &str| s == v || ignore && s.eq_ignore_ascii_case(v);
                self.get(field)
                    .is_some_and(|s| values.iter().any(|v| same(s, v)))
            }
            // One event on each side with the same key.
            "join" if let Some(Value::Query { pipeline, .. }) = arg("query") => {
                self.passes(pipeline)
            }
            _ => panic!("unexpected call {c:?}"),
        }
    }
    fn filter(&self, f: &Filter) -> bool {
        match f {
            Filter::Compare { field, op, value } => {
                let matched = self
                    .get(field)
                    .is_some_and(|s| matches_pattern(s, op, value));
                matched != (op == "!=")
            }
            Filter::And(xs) => xs.iter().all(|x| self.filter(x)),
            Filter::Or(xs) => xs.iter().any(|x| self.filter(x)),
            Filter::Not(x) => !self.filter(x),
            Filter::Call(c) => self.call(c),
            _ => panic!("unexpected filter {f:?}"),
        }
    }
    fn passes(&self, p: &Pipeline) -> bool {
        p.steps.iter().all(|step| match step {
            Step::Filter(f) => self.filter(f),
            Step::Call(c) => self.call(c),
            Step::Case(arms) => self.passes(&arms[0]),
            Step::Match { arms, .. } => self.passes(&arms[0].1),
            _ => panic!("unexpected step {step:?}"),
        })
    }
}

fn repair(query: &str, place: Text, d: &Diagnostic) -> Option<String> {
    if d.severity != Severity::Error && !app::is_unanswered_blocking(d) {
        return None;
    }
    let msg = &d.message;
    if query.contains('&')
        && let Some((_, advice)) = msg.split_once("; use ")
    {
        let op = advice.split_whitespace().next()?;
        return Some(query.replace("&&", op).replace('&', op));
    }
    let i = msg.to_ascii_lowercase().find("write ")? + 6;
    let advice = msg[i..].split(". ").next()?.trim_end_matches('.');
    let own_step = advice.contains(" as a step of its own");
    let hint = [" as a step", " to ", " for "]
        .iter()
        .fold(advice, |hint, end| hint.split(end).next().unwrap_or(hint));
    let hint = hint.trim_matches('`');
    if matches!(place, "not @" | "!@") && d.span.as_ref().is_some_and(|s| s.start == 0) {
        return Some(hint.to_owned());
    }
    if own_step {
        // An alternative with a calculation has no form of its own.
        return match place {
            "(@)" => Some(hint.to_owned()),
            "@ ok=1" => Some(format!("{hint} | ok=1")),
            "ok=1 or @" => None,
            _ => Some(
                place
                    .replace("and @", "@")
                    .replace('@', &format!("| {hint}")),
            ),
        };
    }
    Some(place.replace('@', hint))
}

fn holds<T: Debug>(
    inputs: impl Strategy<Value = T>,
    floor: u64,
    rule: impl Fn(T) -> Result<bool, TestCaseError>,
) -> u64 {
    let config = contextualize_config(Config {
        cases: 1000,
        rng_seed: RngSeed::Fixed(6),
        failure_persistence: None,
        ..Config::default()
    });
    let used = Cell::new(0);
    let cases = u64::from(config.cases);
    let result = TestRunner::new(config).run(&inputs, |input| {
        used.set(used.get() + u64::from(rule(input)?));
        Ok(())
    });
    match result {
        Err(TestError::Fail(why, _)) => panic!("{why}"),
        other => other.unwrap(),
    }
    let count = used.get();
    println!("{count} exercised out of {cases}");
    assert!(count * 1000 >= cases * floor, "only {count}/{cases}");
    count
}

/// A filter or calculation in another language's spelling is never ready, wherever it stands.
#[test]
fn borrowed_filters_are_blocked() {
    holds(borrowed(true), 480, |(q, ..)| {
        let got = check(&q).outcome;
        let blocked = matches!(got, NeedsFix | Invalid | Unsupported);
        prop_assert!(blocked, "\n{q}\nexpected a block, got {got:?}");
        Ok(got == NeedsFix)
    });
}

/// Substituting the suggested CQL makes the query ready and selects the intended events.
#[test]
fn suggested_filters_keep_the_right_events() {
    let missed = Cell::new(0);
    let tested = holds(borrowed(false), 50, |case| {
        let (q, place, (pattern, wants), field, t, n) = case;
        let r = check(&q);
        let Some(fixed) = r.diagnostics.iter().find_map(|d| repair(&q, place, d)) else {
            missed.set(missed.get() + u64::from(r.outcome == NeedsFix));
            return Ok(false);
        };
        let got = check(&fixed).outcome;
        prop_assert!(got == Ready, "{q} -> {fixed} expected ready, got {got:?}");
        let p = parser::parse(&fixed).unwrap();
        let ambiguous = ["contains", "has", "with"];
        let one_case = ambiguous.iter().any(|w| pattern.contains(w));
        let whole_word = pattern.contains("has");
        let upper = t.to_uppercase();
        let words = format!("{t} bob {t}x x{t} x{t}x 1 2 3 4 5 6 7 8 9 10 11 19 20 21");
        let mut values = vec![None, Some("")];
        values.extend(words.split_whitespace().map(Some));
        if !one_case {
            values.push(Some(&upper));
        }
        let n = f64::from(n);
        for value in values {
            let s = value.unwrap_or_default();
            if whole_word && s != t && s.contains(t) {
                continue;
            }
            let a = number(s);
            let has = value.is_some();
            for (b, flag) in [("2", "1"), ("3", "1"), ("2", "0"), ("3", "0")] {
                let e = Event([(field, value), ("peer", Some(b)), ("ok", Some(flag))]);
                let b = number(b);
                let wanted = wants(&Sample { s, has, a, b, t, n });
                let expected = match place {
                    "not @" | "!@" => !wanted,
                    "ok=1 or @" => flag == "1" || wanted,
                    place if place.contains("ok") => flag == "1" && wanted,
                    _ => wanted,
                };
                let actual = e.passes(&p);
                prop_assert_eq!(actual, expected, "{} -> {}\n{:?}", q, fixed, e);
            }
        }
        Ok(true)
    });
    let missed = missed.get();
    println!("{missed} warnings without a usable suggestion");
    assert!(missed * 4 <= tested, "{missed} missed, {tested} tested");
}

/// Ordinary search terms, phrases, comparisons and correctly bound regexes remain ready.
#[test]
fn ordinary_filters_are_ready() {
    let names = "event login error request policy account record";
    let word = select(names.split_whitespace().collect::<Vec<_>>());
    let words = select(vec![
        "has expired",
        "is active",
        "matches pattern",
        "contains details",
        "set by policy",
        "group changed",
        "filter removed",
    ]);
    let inputs = (word, words, select(NAMES), select(STEPS), 0..8, 1..8);
    holds(inputs, 410, |(word, words, field, place, style, n)| {
        let term = match style {
            0 => format!("{word} {words}"),
            1 => format!(r#"{word} "{words}""#),
            2 => format!("{word} {field}={n} {words}"),
            3 => format!("{field}>={n}"),
            4 => format!(r#""{word} {words}""#),
            5 => format!("{field}={n} {word} {words}"),
            6 => format!("{word} {words} {field}={n}"),
            _ => format!("{field} =~ /{word}/i"),
        };
        let q = place.replace('@', &term);
        let got = check(&q).outcome;
        prop_assert!(got == Ready, "\n{q}\nexpected ready, got {got:?}");
        Ok(style != 3)
    });
}
