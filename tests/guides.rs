//! The guides say what the program does: their commands run here on made-up data.
#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    app,
    contracts::{CheckRequest, Context, Outcome},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
};

const EXAMPLES: &str = "examples/query-reference/README.md";

fn read(guide: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(guide)).unwrap()
}

/// The text of one section, up to the next heading.
fn section<'a>(guide: &'a str, heading: &str) -> &'a str {
    let start = guide
        .find(&format!("{heading}\n"))
        .unwrap_or_else(|| panic!("no section {heading:?}"));
    let body = &guide[start + heading.len()..];
    &body[..body.find("\n#").unwrap_or(body.len())]
}

/// The arguments of a command line that quotes with `'` only.
fn arguments(line: &str) -> Vec<String> {
    line.split('\'')
        .enumerate()
        .flat_map(|(index, part)| {
            if index % 2 == 1 {
                vec![part.to_string()]
            } else {
                part.split_whitespace().map(str::to_string).collect()
            }
        })
        .collect()
}

#[test]
fn the_negative_examples_have_the_outcomes_that_the_guide_names() {
    let guide = read(EXAMPLES);
    let text = section(&guide, "## Negative boundaries");
    let commands: Vec<_> = text
        .lines()
        .filter_map(|line| line.strip_prefix("cqlmatic "))
        .collect();
    let expected: Vec<_> = text
        .lines()
        .find_map(|line| line.strip_prefix("Expected outcomes respectively: "))
        .unwrap()
        .split_once("). ")
        .unwrap()
        .0
        .split("), ")
        .map(|entry| {
            let (outcome, rest) = entry.split_once(" (`").unwrap();
            (outcome, rest.split_once('`').unwrap().0)
        })
        .collect();
    assert_eq!(commands.len(), expected.len());
    assert!(!commands.is_empty());
    for (command, (outcome, code)) in commands.iter().zip(expected) {
        let output = cli_support::isolated_command()
            .args(arguments(command))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{command}");
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], outcome, "{command}");
        assert!(
            result["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|found| found["code"] == code && found["severity"] == "error"),
            "{command}: {result}"
        );
    }
}

/// Windows PowerShell 5.1 removes these quotes, so a guide that shows them has to say so.
#[test]
fn a_guide_with_quotes_in_an_inline_query_names_the_shell_that_removes_them() {
    for name in [
        "README.md",
        "USAGE.md",
        "docs/ENVIRONMENT.md",
        "docs/INVENTORY.md",
        "docs/MCP-COMPANION.md",
        "docs/QUERY-REFERENCE.md",
        "docs/SETUP.md",
        EXAMPLES,
    ] {
        let guide = read(name);
        let quoted = guide.lines().map(str::trim).find(|line| {
            (line.starts_with("cqlmatic check ") || line.starts_with("cqlmatic generate --intent "))
                && line.contains('"')
        });
        if let Some(line) = quoted {
            assert!(
                guide.contains("Windows PowerShell 5.1") && guide.contains("--file"),
                "{name}: {line}"
            );
        }
    }
}

struct Map(PathBuf);
impl Map {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("cqlmatic-guides-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn run(&self, args: &[&str], request: Option<&Value>) -> Value {
        let mut child = cli_support::command_in(&self.0)
            .args(args)
            .arg("--state")
            .arg(self.0.join("map").join("state.json"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        if let Some(request) = request {
            input.write_all(request.to_string().as_bytes()).unwrap();
        }
        drop(input);
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{args:?} {request:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
    fn send(&self, request: &Value) -> Value {
        let brief = request["action"]["kind"] != "prepare-scout";
        let mut args = vec!["env", "inventory", "--request", "-", "--json"];
        args.extend(brief.then_some("--brief"));
        self.run(&args, Some(request))
    }
    fn act(&self, action: Value) -> Value {
        self.send(&json!({"schema_version":1,"action":action}))
    }
    fn status(&self) -> Value {
        self.run(&["status", "--json", "--summary"], None)
    }
    fn save(&self, name: &str, rows: Value) -> String {
        let path = self.0.join(name);
        fs::write(&path, json!({"result":rows}).to_string()).unwrap();
        path.to_string_lossy().into_owned()
    }
    /// Answers each search of the latest run and returns the sources it measured.
    fn relay(&self) -> Vec<&'static str> {
        let mut measured = vec![];
        let mut answer: Option<(String, String)> = None;
        loop {
            let mut args = vec!["env", "inventory", "--json", "--next-probe"];
            if let Some((probe, file)) = &answer {
                args.extend(["--probe-id", probe, "--result-file", file]);
            }
            let action = self.run(&args, None)["action"].clone();
            let Some(probe) = action["probe"].as_object() else {
                assert_eq!(action["state"], "complete", "{action}");
                return measured;
            };
            let query = probe["arguments"]["query_string"].as_str().unwrap();
            measured.push(if query.contains("\"vpn\"") {
                "vpn"
            } else {
                assert!(query.contains("\"web\""), "{query}");
                "web"
            });
            assert!(measured.len() < 10, "the run does not end");
            let file = self.save(
                &format!("answer-{}.json", measured.len()),
                json!([{"events":"5"}]),
            );
            answer = Some((probe["probe_id"].as_str().unwrap().into(), file));
        }
    }
}
impl Drop for Map {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_requests_that_renew_a_map_and_add_a_source_work_in_the_order_of_the_guide() {
    let guide = read("docs/INVENTORY.md");
    let text = section(&guide, "### Renew a map or add a source");
    let requests: Vec<Value> = text
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("{\"schema_version\""))
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let kinds: Vec<_> = requests
        .iter()
        .map(|request| request["action"]["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "prepare-scout",
            "import-scout",
            "prepare-discovery",
            "reconcile",
            "confirm-target",
            "prepare-discovery",
            "batch",
        ]
    );
    let environment = &requests[0]["action"]["environment"];
    let added = json!({"repo":"edge","type":"vpn"});
    let present = json!({"repo":"edge","type":"web"});

    let map = Map::new();
    map.act(json!({"kind":"init"}));
    for command in text
        .split('`')
        .map(|part| part.strip_prefix("cqlmatic ").unwrap_or(part))
        .filter(|part| part.starts_with("status -"))
    {
        map.run(&command.split(' ').collect::<Vec<_>>(), None);
    }
    map.act(json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-only"}));
    map.act(
        json!({"kind":"confirm-target","environment":environment,"scope":"selected-sources",
        "context":"Synthetic map","expected_sources":[present]}),
    );
    map.act(
        json!({"kind":"prepare-discovery","start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z",
        "max_queries":10,"max_seconds":600}),
    );
    assert_eq!(map.relay(), ["web"]);
    let source_id = map.status()["sources"][0]["source_id"].clone();
    map.act(
        json!({"kind":"review-source","source_id":source_id,"purpose":"Requests to the site.",
        "data_model":"One kind of record.","reviewed_at":"2026-01-02T01:00:00Z","evidence":"Synthetic"}),
    );
    map.act(json!({"kind":"reconcile","reviewed_at":"2026-01-02T01:00:00Z"}));
    assert_eq!(map.status()["quick_scope_complete"], true);

    let source = |status: &Value, selectors: &Value| {
        status["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|source| source["selectors"] == *selectors)
            .cloned()
    };
    let census = map.send(&requests[0]);
    let mut import = requests[1].clone();
    assert_eq!(import["action"]["arguments"], census["action"]["arguments"]);
    import["action"]["result_file"] = json!(map.save(
        "census.json",
        json!([{"#repo":"edge","#type":"web","events":"5"},{"#repo":"edge","#type":"vpn","events":"5"}]),
    ));
    map.send(&import);
    let status = map.status();
    assert_eq!(
        status["refresh_reminder"]["last_successful_window_end"],
        requests[0]["action"]["end"]
    );
    assert_eq!(source(&status, &present).unwrap()["expected"], true);
    assert_eq!(source(&status, &added).unwrap()["expected"], false);
    map.send(&requests[2]);
    assert_eq!(map.relay(), ["web"]);
    map.send(&requests[3]);
    assert_eq!(map.status()["quick_scope_complete"], true);

    map.send(&requests[4]);
    let status = map.status();
    assert_eq!(source(&status, &present).unwrap()["expected"], true);
    assert_eq!(status["quick_scope_complete"], false);
    let mut measure = requests[5].clone();
    assert_eq!(measure["action"]["source_ids"], json!(["SOURCE_ID"]));
    measure["action"]["source_ids"] = json!([source(&status, &added).unwrap()["source_id"]]);
    map.send(&measure);
    assert_eq!(map.relay(), ["vpn"]);
    let mut describe = requests[6].clone();
    assert_eq!(describe["action"]["actions"][0]["source_id"], "SOURCE_ID");
    describe["action"]["actions"][0]["source_id"] = measure["action"]["source_ids"][0].clone();
    map.send(&describe);
    assert_eq!(map.status()["quick_scope_complete"], true);
}

#[test]
fn both_modes_save_field_names_from_checks_as_the_guide_says() {
    assert!(read("docs/ENVIRONMENT.md").contains("in Quick and in Full mode"));
    for mode in [
        json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-only"}),
        json!({"kind":"set-discovery-mode","mode":"full"}),
    ] {
        let map = Map(std::env::temp_dir().join(format!(
            "cqlmatic-guides-{}-{}",
            mode["mode"].as_str().unwrap(),
            std::process::id()
        )));
        fs::create_dir(&map.0).unwrap();
        map.act(json!({"kind":"init"}));
        map.act(mode.clone());
        map.act(json!({"kind":"confirm-target","environment":{"cloud":"us1","tenant":"0".repeat(32),"view":"synthetic-view"},
            "scope":"selected-sources","context":"Synthetic map","expected_sources":[{"repo":"edge","type":"web"}]}));
        let state: &Path = &map.0.join("map").join("state.json");
        let output = cli_support::command_in(&map.0)
            .args([
                "check",
                "#repo=edge #type=web | select([example_input])",
                "--inventory-state",
            ])
            .arg(state)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let saved: Value = serde_json::from_slice(&fs::read(state).unwrap()).unwrap();
        assert_eq!(
            saved["unverified_leads"][0]["field"], "example_input",
            "{mode}"
        );
    }
}

const GUIDE: &str = "docs/QUERY-REFERENCE.md";
const MISTAKES: &str = "## CQL is not SQL or SPL";

/// Full queries for the forms that leave something out or read the result of another step.
const FRAMES: [(&str, &str); 3] = [
    (
        "correlate(a: {...}, b: {... | t := @timestamp | ip <=> a.ip}, within=5m)",
        "correlate(a: {#repo=orchid door=open}, b: {#repo=orchid door=shut | t := @timestamp | ip <=> a.ip}, within=5m)",
    ),
    (
        "correlate(a: {...} include: [user], b: {...} include: [cmd], within=5m) | table([a.user, b.cmd], limit=max)",
        "correlate(a: {#repo=orchid door=open} include: [user], b: {#repo=orchid door=shut | ip <=> a.ip} include: [cmd], within=5m) | table([a.user, b.cmd], limit=max)",
    ),
    (
        "prev.x",
        "sort(@timestamp, order=asc, limit=max) | neighbor(x, prefix=prev) | test(prev.x != x)",
    ),
];

/// The same for forms in the first column.
const WRONG_FRAMES: [(&str, &str); 4] = [
    ("partition(by=k, ...)", "partition(by=k, function=count())"),
    (
        "correlate(a: {...}, b: {...}, field=ip)",
        "correlate(a: {#repo=orchid door=open}, b: {#repo=orchid door=shut}, field=ip)",
    ),
    (
        "b: {... | ip <=> a.ip | t := @timestamp}",
        "correlate(a: {#repo=orchid door=open}, b: {#repo=orchid door=shut | ip <=> a.ip | t := @timestamp}, within=5m)",
    ),
    (
        "correlate(a: {...}, b: {...}, within=5m) | table([a.user, b.cmd])",
        "correlate(a: {#repo=orchid door=open}, b: {#repo=orchid door=shut | ip <=> a.ip}, within=5m) | table([a.user, b.cmd], limit=max)",
    ),
];

/// Forms in the first column that are right for another question, so a check accepts them.
const RIGHT_ELSEWHERE: [&str; 10] = [
    "sort(n) | table([k, n])",
    "sort(n)",
    "table([a, b])",
    "select([a, b])",
    "user + \"@\" + host",
    "\"failed password\"",
    "user=admin",
    "groupBy(host)",
    "event.module=zeek",
    "groupBy(event.module)",
];

fn check(query: &str) -> cqlmatic::contracts::Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context::default(),
            parameters: Default::default(),
        },
        None,
    )
}

/// The rows of the table without its heading, as cells.
fn mistakes() -> Vec<Vec<String>> {
    let guide = read(GUIDE);
    let rows: Vec<_> = section(&guide, MISTAKES)
        .lines()
        .filter(|line| line.starts_with('|'))
        .map(cells)
        .collect();
    assert_eq!(rows[0][1], "Write");
    assert!(rows.len() > 2);
    rows[2..].to_vec()
}

/// The cells of a table row. `\|` is a pipe inside a cell.
fn cells(row: &str) -> Vec<String> {
    row.trim_matches('|')
        .replace("\\|", "\0")
        .split('|')
        .map(|cell| cell.trim().replace('\0', "|"))
        .collect()
}

#[test]
fn every_form_that_the_table_of_mistakes_recommends_passes_the_check() {
    let mut framed = vec![];
    for row in mistakes() {
        assert_eq!(row.len(), 3, "{row:?}");
        let forms: Vec<_> = row[1].split('`').skip(1).step_by(2).collect();
        assert!(!forms.is_empty(), "{row:?}");
        for form in forms {
            let frame = FRAMES.iter().find(|(framed, _)| *framed == form);
            framed.extend(frame.map(|(form, _)| *form));
            let query = frame.map_or(form, |(_, query)| query);
            assert!(!query.contains("..."), "{form} needs a full query");
            let result = check(query);
            assert!(
                matches!(result.outcome, Outcome::Ready | Outcome::NeedsContext),
                "{form}: {:?}",
                result.diagnostics
            );
        }
    }
    assert_eq!(framed, FRAMES.map(|(form, _)| form));
}

#[test]
fn every_form_that_the_table_warns_about_is_stopped_or_right_elsewhere() {
    let (mut framed, mut elsewhere) = (vec![], vec![]);
    for row in mistakes() {
        for form in row[0].split('`').skip(1).step_by(2) {
            let frame = WRONG_FRAMES.iter().find(|(framed, _)| *framed == form);
            framed.extend(frame.map(|(form, _)| *form));
            let query = frame.map_or(form, |(_, query)| query);
            assert!(!query.contains("..."), "{form} needs a full query");
            if matches!(check(query).outcome, Outcome::Ready | Outcome::NeedsContext) {
                elsewhere.push(form.to_string());
            }
        }
    }
    assert_eq!(framed, WRONG_FRAMES.map(|(form, _)| form));
    assert_eq!(elsewhere, RIGHT_ELSEWHERE);
}

#[test]
fn the_skill_and_the_guide_hold_the_same_table_of_mistakes() {
    let [guide, skill] = [GUIDE, "integrations/agent/SKILL.md"].map(|name| {
        let text = read(name);
        let section = section(&text, MISTAKES);
        section[section.find("\n| ").unwrap()..].trim().to_string()
    });
    assert_eq!(guide, skill);
}
