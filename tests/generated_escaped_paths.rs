//! A regex for a Windows path that writes some of its backslashes twice, as text copied from JSON
//! does, is shown as it was meant or with general advice, never as a regex with another meaning.
use cqlmatic::{
    app,
    contracts::{Acceptance, CheckRequest, Context},
};
use proptest::{
    collection::vec,
    prelude::*,
    sample::select,
    test_runner::{Config, RngSeed, TestRunner, contextualize_config},
};
use std::cell::Cell;

const STARTS: [&str; 8] = [
    "",
    "^",
    "C:",
    "^[A-Z]:",
    r"^\\\\server\\share",
    r"^\\Device\\HarddiskVolume\d+",
    r"^(.*\\)?tool",
    r"\s",
];
const NAMES: [&str; 24] = [
    "Windows",
    "Users",
    "temp",
    "bin",
    "data",
    "system32",
    "net-tools",
    "x64",
    "2026",
    r"Program Files \(x86\)",
    r"Program Files( \(x86\))?",
    r"\$Recycle\.Bin",
    r"Volume\d+",
    "(Temp|Data)",
    r"(one|two\\three)",
    "[a-z]+",
    "[A-Z]",
    r"[^\\]+",
    r"[^\\\/]*",
    r"[\w.-]+",
    r"\w+",
    r"\d{4}",
    r"\S",
    ".*",
];
const FILES: [&str; 8] = [
    "",
    r"\\",
    r"\\tool\.exe",
    r"\\bash\.exe",
    r"\\(tool|other)\.exe",
    r"\\tool(\.exe)?",
    r"\\\w+\.(exe|dll)",
    r"\\.*\d+\.log",
];
const ENDS: [&str; 5] = ["", "$", r"\s+-enc", r"\s+\/c\s", "\""];

/// The pattern with some of its backslashes written twice: separators (`s`), escapes that make a
/// letter a class (`l`) and escapes of signs (`e`). A slash needs its one escape in a literal.
fn twice(pattern: &str, kinds: &str) -> String {
    let (mut text, mut rest) = (String::new(), pattern.chars());
    while let Some(c) = rest.next() {
        if c != '\\' {
            text.push(c);
            continue;
        }
        let next = rest.next().unwrap();
        let kind = match next {
            '\\' => 's',
            '/' => '/',
            next if next.is_ascii_alphabetic() => 'l',
            _ => 'e',
        };
        let copies = if kinds.contains(kind) { 2 } else { 1 };
        text += &if kind == 's' { r"\\" } else { r"\" }.repeat(copies);
        if kind != 's' {
            text.push(next);
        }
    }
    text
}

/// What the check says about a regex that escapes something twice: the form it shows, or an empty
/// text for general advice.
fn shown(pattern: &str) -> Option<String> {
    let request = CheckRequest {
        schema_version: 1,
        id: None,
        query: format!("path=/{pattern}/ | count()"),
        parameters: Default::default(),
        context: Context::default(),
    };
    let result = app::check(request, None);
    let accepted = result.validation.status == Acceptance::Accepted;
    assert!(accepted, "{pattern}: {:?}", result.diagnostics);
    let mut found = result.diagnostics.into_iter();
    let found = found.find(|d| d.code == "CQL_REGEX_PATH_ESCAPE")?.message;
    let form = found.split_once(" Write /").map(|(_, form)| form);
    Some(form.map_or(String::new(), |form| form.trim_end_matches("/.").into()))
}

#[test]
fn a_path_regex_that_is_escaped_twice_is_shown_as_it_was_meant_or_not_at_all() {
    let config = contextualize_config(Config {
        cases: 1000,
        rng_seed: RngSeed::Fixed(6),
        failure_persistence: None,
        ..Config::default()
    });
    let cases = config.cases;
    let kinds = select(&["sle", "le", "e", "l", "s"][..]);
    let names = vec(select(&NAMES[..]), 1..=3);
    let parts = (
        select(&STARTS[..]),
        names,
        select(&FILES[..]),
        select(&ENDS[..]),
    );
    let restored = Cell::new(0);
    TestRunner::new(config)
        .run(&(parts, kinds), |((start, names, file, end), kinds)| {
            let names: String = names.iter().map(|name| format!(r"\\{name}")).collect();
            let meant = format!("{start}{names}{file}{end}");
            prop_assert_eq!(shown(&meant), None, "{}", meant);
            let written = twice(&meant, kinds);
            if let Some(form) = shown(&written).filter(|form| !form.is_empty()) {
                prop_assert_eq!(&form, &meant, "{}", written);
                restored.set(restored.get() + 1);
            }
            Ok(())
        })
        .unwrap();
    let restored = restored.get();
    assert!(restored >= cases / 4, "only {restored} forms were shown");
}
