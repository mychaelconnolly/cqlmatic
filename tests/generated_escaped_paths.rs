//! A regex for a Windows path that writes some of its backslashes twice, as text copied from JSON
//! does, is shown as it was meant or with general advice, never as a regex with another meaning.
use cqlmatic::{
    app,
    contracts::{Acceptance, CheckRequest, Context},
};
use proptest::{
    collection::vec,
    option,
    prelude::*,
    sample::select,
    test_runner::{Config, RngSeed, TestRunner, contextualize_config},
};
use std::cell::Cell;

const STARTS: [&str; 22] = [
    "",
    "^",
    "C:",
    "^[A-Z]:",
    r"^\\\\server\\share",
    r"^\\Device\\HarddiskVolume\d+",
    r"^(.*\\)?tool",
    r"\s",
    "(?i)",
    "(?i)C:",
    "(?i:C:)",
    r"[^\\]",
    r"(?i)\\\\server\\share",
    r"(?i:\\\\server\\share)",
    r#"["'\s]\\\\[^\\]+\\share"#,
    r#"\s["']?\\\\server"#,
    r#"(^|[\s"'=])\\\\server"#,
    r#"(?<=[\s"])\\\\server"#,
    "^(C|D):",
    "HKLM:",
    r#""?"#,
    r"%\w+%",
];
const NAMES: [&str; 29] = [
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
    r"S-1-5-21-\d+",
    r"\{[0-9A-F-]{36}\}",
    "(?:Local|Roaming)",
    "@scope",
    r"\.ssh",
];
const FILES: [&str; 9] = [
    "",
    r"\\",
    r"\\tool\.exe",
    r"\\bash\.exe",
    r"\\(tool|other)\.exe",
    r"\\tool(\.exe)?",
    r"\\\w+\.(exe|dll)",
    r"\\.*\d+\.log",
    r"\\~\$\w+\.docx",
];
const ENDS: [&str; 5] = ["", "$", r"\s+-enc", r"\s+\/c\s", "\""];

/// The pattern with some of its backslashes written twice: separators (`s`), escapes that make a
/// letter a class (`l`) and escapes of signs (`e`), or only one of these places. A slash needs its
/// one escape in a literal.
fn twice(pattern: &str, kinds: &str, only: Option<usize>) -> String {
    let (mut text, mut rest) = (String::new(), pattern.chars());
    let mut places = 0..;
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
        let chosen = kinds.contains(kind)
            && only.is_none_or(|only| places.next().is_some_and(|place| place == only));
        let copies = if chosen { 2 } else { 1 };
        text += &if kind == 's' { r"\\" } else { r"\" }.repeat(copies);
        if kind != 's' {
            text.push(next);
        }
    }
    text
}

/// Whether the check accepts a regex, and what it says if the regex escapes something twice: the form
/// it shows, or an empty text for general advice.
fn shown(pattern: &str) -> (bool, Option<String>) {
    let request = CheckRequest {
        schema_version: 1,
        id: None,
        query: format!("path=/{pattern}/ | count()"),
        parameters: Default::default(),
        context: Context::default(),
    };
    let result = app::check(request, None);
    let mut found = result.diagnostics.into_iter();
    let found = found.find(|d| d.code == "CQL_REGEX_PATH_ESCAPE");
    let form = found.map(|found| {
        let form = found.message.split_once(" Write /").map(|(_, form)| form);
        form.map_or(String::new(), |form| form.trim_end_matches("/.").into())
    });
    (result.validation.status == Acceptance::Accepted, form)
}

fn config() -> Config {
    contextualize_config(Config {
        cases: 1000,
        rng_seed: RngSeed::Fixed(6),
        failure_persistence: None,
        ..Config::default()
    })
}

/// The names, the file and the end of a path.
fn path(ends: &'static [&'static str]) -> impl Strategy<Value = String> {
    let names = vec(select(&NAMES[..]), 1..=3);
    (names, select(&FILES[..]), select(ends)).prop_map(|(names, file, end)| {
        let names: String = names.iter().map(|name| format!(r"\\{name}")).collect();
        format!("{names}{file}{end}")
    })
}

/// A brace that starts no repeat means the same without its escape.
fn plain(text: &str) -> String {
    text.replace(r"\\\{", r"\\{")
}

#[test]
fn a_path_regex_that_is_escaped_twice_is_shown_as_it_was_meant_or_not_at_all() {
    let config = config();
    let cases = config.cases;
    let kinds = select(&["sle", "le", "e", "l", "s"][..]);
    let only = option::of(0_usize..8);
    let restored = Cell::new(0);
    TestRunner::new(config)
        .run(
            &(select(&STARTS[..]), path(&ENDS), kinds, only),
            |(start, path, kinds, only)| {
                let meant = format!("{start}{path}");
                prop_assert_eq!(shown(&meant), (true, None), "{}", meant);
                let written = twice(&meant, kinds, only);
                if let Some(form) = shown(&written).1.filter(|form| !form.is_empty()) {
                    prop_assert_eq!(plain(&form), plain(&meant), "{}", written);
                    restored.set(restored.get() + 1);
                }
                Ok(())
            },
        )
        .unwrap();
    let restored = restored.get();
    assert!(restored >= cases / 6, "only {restored} forms were shown");
}

#[test]
fn a_path_regex_that_lacks_the_escape_behind_a_separator_is_not_shown_with_another_meaning() {
    let advised = Cell::new(0);
    TestRunner::new(config())
        .run(&path(&["", "$"]), |path| {
            let meant = format!(r"C:\\Temp{path}");
            // `\\\w+` has lost its third backslash.
            let written = meant.replace(r"\\\", r"\\");
            if let Some(form) = shown(&written).1 {
                prop_assert!(form.is_empty(), "{} shown for {}", form, written);
                advised.set(advised.get() + 1);
            }
            Ok(())
        })
        .unwrap();
    assert!(advised.get() > 0);
}
