//! Files and standard input as Windows PowerShell and some editors save them: UTF-8 with a byte
//! order mark, or UTF-16.
#[path = "support/cli.rs"]
mod cli_support;

use cli_support::IsolatedProfile;
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Output, Stdio},
};

const MARK: &[u8] = b"\xef\xbb\xbf";
const QUERY: &str = "// cqlmatic accept CQL_SORT_HEAD: any three will do\r\n#repo=synthetic_repo user=\"José\"\r\n| groupBy(user, limit=max) | sort(_count) | head(3)\r\n";

fn example(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("examples")
            .join(name),
    )
    .unwrap()
}

fn marked(text: &[u8]) -> Vec<u8> {
    [MARK, text].concat()
}

fn utf16(text: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(text).unwrap();
    let units = std::iter::once(0xfeff).chain(text.encode_utf16());
    units.flat_map(u16::to_le_bytes).collect()
}

struct Desk(IsolatedProfile);

impl Desk {
    fn new() -> Self {
        Self(IsolatedProfile::new("text-inputs"))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn save(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        path.to_str().unwrap().into()
    }

    fn run(&self, args: &[&str], input: &[u8]) -> Output {
        let mut child = self
            .0
            .command()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A command that refuses its arguments can end before it reads.
        let _ = child.stdin.take().unwrap().write_all(input);
        child.wait_with_output().unwrap()
    }

    /// Runs the command with the file as it is, with a mark, and in UTF-16.
    fn compare(&self, args: &[&str], file: &str, text: &[u8]) -> Output {
        let path = self.save(file, text);
        let args: Vec<_> = args
            .iter()
            .map(|arg| if *arg == "FILE" { path.as_str() } else { *arg })
            .collect();
        let plain = self.run(&args, b"");
        self.save(file, &marked(text));
        assert_eq!(self.run(&args, b""), plain, "{args:?}");
        self.save(file, &utf16(text));
        let refused = self.run(&args, b"");
        assert_utf16(&refused, &args);
        self.save(file, text);
        plain
    }

    fn compare_stdin(&self, args: &[&str], text: &[u8]) -> Output {
        let plain = self.run(args, text);
        assert_eq!(self.run(args, &marked(text)), plain, "{args:?}");
        assert_utf16(&self.run(args, &utf16(text)), args);
        plain
    }
}

fn assert_utf16(output: &Output, args: &[&str]) {
    assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("UTF-16") && error.contains("Save it as UTF-8"),
        "{args:?}: {error}"
    );
    assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
}

fn reply(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"))
}

#[test]
fn check_reads_a_marked_query_as_the_query_without_the_mark() {
    let desk = Desk::new();
    let plain = desk.compare(&["check", "--file", "FILE"], "query.cql", QUERY.as_bytes());
    assert!(
        String::from_utf8_lossy(&plain.stdout).starts_with("accepted"),
        "{plain:?}"
    );
    let plain = desk.compare_stdin(&["check", "-", "--json"], QUERY.as_bytes());
    assert_eq!(reply(&plain)["outcome"], "ready", "{plain:?}");
    // The position in a message counts from the first character of the query.
    let plain = desk.compare_stdin(&["check", "-", "--json"], b"count() | | head()");
    assert_eq!(
        reply(&plain)["diagnostics"][0]["span"]["line"],
        1,
        "{plain:?}"
    );
    let request = json!({"schema_version":1,"query":QUERY}).to_string();
    let args = ["check", "--json", "--request", "FILE"];
    let plain = desk.compare(&args, "check.json", request.as_bytes());
    assert_eq!(reply(&plain)["outcome"], "ready", "{plain:?}");
    desk.compare_stdin(&["check", "--json", "--request", "-"], request.as_bytes());
}

#[test]
fn only_the_first_mark_is_removed() {
    let desk = Desk::new();
    let twice = desk.run(&["check", "-", "--json"], &marked(&marked(b"count()")));
    assert_eq!(reply(&twice)["outcome"], "invalid", "{twice:?}");
}

#[test]
fn utf16_is_refused_in_either_byte_order() {
    let desk = Desk::new();
    let mut bytes = utf16(QUERY.as_bytes());
    for first in [0xff, 0xfe] {
        assert_eq!(bytes[0], first);
        assert_utf16(&desk.run(&["check", "-"], &bytes), &["check"]);
        for unit in bytes.as_chunks_mut::<2>().0 {
            unit.swap(0, 1);
        }
    }
}

#[test]
fn json_lines_in_utf16_get_one_refusal() {
    let desk = Desk::new();
    let lines = utf16(&example("checks.jsonl"));
    for command in ["check", "generate", "assess"] {
        assert_utf16(&desk.run(&[command, "--jsonl"], &lines), &[command]);
    }
}

#[test]
fn json_lines_may_start_with_a_mark() {
    let desk = Desk::new();
    let plain = desk.compare_stdin(&["check", "--jsonl"], &example("checks.jsonl"));
    assert!(plain.stdout.split(|b| *b == b'\n').count() > 2, "{plain:?}");
    let blank = [b"\r\n".as_slice(), &example("checks.jsonl")].concat();
    desk.compare_stdin(&["check", "--jsonl"], &blank);
    desk.compare_stdin(&["generate", "--jsonl"], &example("requests.jsonl"));
    let assess: Value = serde_json::from_slice(&example("assess.request.json")).unwrap();
    let rows = format!("{assess}\n{assess}\n");
    let plain = desk.compare_stdin(&["assess", "--jsonl"], rows.as_bytes());
    assert!(
        !String::from_utf8_lossy(&plain.stdout).contains("REQUEST_JSON"),
        "{plain:?}"
    );
    // A mark inside the stream belongs to no file start. It stays an error of its own row.
    let request = b"{\"schema_version\":1,\"query\":\"count()\"}\n".as_slice();
    let later = desk.run(&["check", "--jsonl"], &[request, MARK, request].concat());
    let text = String::from_utf8_lossy(&later.stdout);
    assert!(text.contains("Line 2: "), "{text}");
}

#[test]
fn generate_reads_marked_requests_plans_and_parameters() {
    let desk = Desk::new();
    for (args, file) in [
        (
            vec!["generate", "--request", "FILE"],
            "generate.request.json",
        ),
        (
            vec!["generate", "--plan", "FILE"],
            "process-count.plan.json",
        ),
        (
            vec!["generate", "--recipe", "threshold", "--params", "FILE"],
            "threshold.params.json",
        ),
    ] {
        let plain = desk.compare(&args, "input.json", &example(file));
        assert!(plain.status.success(), "{args:?}: {plain:?}");
    }
}

#[test]
fn assess_gives_a_marked_query_the_fingerprint_of_the_query() {
    let desk = Desk::new();
    let request: Value = serde_json::from_slice(&example("assess.request.json")).unwrap();
    let query = request["query"].as_str().unwrap();
    let result = desk.save("result.json", request["result"].to_string().as_bytes());
    let args = ["assess", "--json", "--query-file", "FILE", "--result"];
    let plain = desk.compare(
        &[&args[..], &[result.as_str()]].concat(),
        "query.cql",
        query.as_bytes(),
    );
    assert_eq!(
        reply(&plain)["query_sha256"],
        cqlmatic::sha256_hex(query.as_bytes())
    );
    let query = desk.save("query.cql", query.as_bytes());
    desk.compare(
        &["assess", "--query-file", &query, "--result", "FILE"],
        "result.json",
        request["result"].to_string().as_bytes(),
    );
    desk.compare(
        &["assess", "--request", "FILE"],
        "assess.json",
        request.to_string().as_bytes(),
    );
}

#[test]
fn maps_may_start_with_a_mark() {
    let desk = Desk::new();
    let corpus = ["sources.jsonl", "fields.jsonl", "provenance.jsonl"];
    for name in corpus {
        desk.save(
            &format!("corpus/{name}"),
            &marked(&example(&format!("legacy-observation/{name}"))),
        );
    }
    let corpus = desk.path("corpus");
    let corpus = corpus.to_str().unwrap();
    let environment = example("environment.json");
    let file = desk.save("environment.json", &utf16(&environment));
    let out = desk.path("pack.json");
    let import = ["env", "import", "--from", corpus, "--environment", &file];
    let import = [&import[..], &["--out", out.to_str().unwrap()]].concat();
    assert_utf16(&desk.run(&import, b""), &import);
    desk.save("environment.json", &marked(&environment));
    let imported = desk.run(&import, b"");
    assert!(imported.status.success(), "{imported:?}");
    let pack = fs::read(&out).unwrap();
    let query = "#repo=example_repo | user=* | count()";
    for args in [
        vec!["env", "inspect", "FILE", "--source", "example_repo"],
        vec!["check", query, "--require-observed", "--pack", "FILE"],
        vec!["env", "import", "--check", "--from", "FILE"],
    ] {
        let path = desk.save("pack.json", &pack);
        let args: Vec<_> = args
            .iter()
            .map(|arg| if *arg == "FILE" { path.as_str() } else { *arg })
            .collect();
        let plain = desk.run(&args, b"");
        assert!(plain.status.success(), "{args:?}: {plain:?}");
        desk.save("pack.json", &marked(&pack));
        let marked = desk.run(&args, b"");
        assert_eq!(marked.status, plain.status, "{args:?}: {marked:?}");
        assert_eq!(marked.stdout, plain.stdout, "{args:?}: {marked:?}");
    }
}

#[test]
fn a_utf16_map_component_is_reported_once() {
    let desk = Desk::new();
    for name in ["sources.jsonl", "fields.jsonl", "provenance.jsonl"] {
        let text = example(&format!("legacy-observation/{name}"));
        let bytes = if name == "fields.jsonl" {
            utf16(&text)
        } else {
            text
        };
        desk.save(&format!("corpus/{name}"), &bytes);
    }
    let environment = desk.save("environment.json", &example("environment.json"));
    let output = desk.run(
        &[
            "env",
            "import",
            "--check",
            "--from",
            desk.path("corpus").to_str().unwrap(),
            "--environment",
            &environment,
        ],
        b"",
    );
    let issues = reply(&output)["issues"].as_array().unwrap().clone();
    let about: Vec<_> = issues
        .iter()
        .filter(|issue| issue["file"] == "fields.jsonl")
        .collect();
    assert_eq!(about.len(), 1, "{issues:#?}");
    assert_eq!(about[0]["code"], "PACK_UTF8");
    assert!(
        about[0]["remedy"].as_str().unwrap().contains("UTF-8"),
        "{issues:#?}"
    );
}

#[test]
fn inventory_status_and_setup_requests_may_start_with_a_mark() {
    let desk = Desk::new();
    let state = desk.path("map/state.json");
    let state = state.to_str().unwrap();
    let inventory = ["env", "inventory", "--state", state, "--request"];
    for flags in [&["--json"][..], &["--json", "--brief"]] {
        let request = b"{\"schema_version\":1,\"action\":{\"kind\":\"init\"}}";
        let file = desk.save("init.json", &marked(request));
        let _ = fs::remove_dir_all(desk.path("map"));
        let args = [&inventory[..], &[file.as_str()], flags].concat();
        let output = desk.run(&args, b"");
        assert!(output.status.success(), "{args:?}: {output:?}");
        desk.save("init.json", &utf16(request));
        assert_utf16(&desk.run(&args, b""), &args);
        let args = [&inventory[..], &["-"], flags].concat();
        let output = desk.run(&args, &marked(b"{\"schema_version\":1,\"action\":{}}"));
        let error = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(error.contains("required"), "{args:?}: {error}");
    }
    desk.compare(
        &[
            "status",
            "--state",
            state,
            "--json",
            "--brief",
            "--request",
            "FILE",
        ],
        "status.json",
        b"{\"schema_version\":2}",
    );
    let setup = desk.path("setup/state.json");
    let plain = desk.compare(
        &[
            "setup",
            "--json",
            "--state",
            setup.to_str().unwrap(),
            "--request",
            "FILE",
        ],
        "setup.json",
        b"{\"schema_version\":2,\"action\":{\"type\":\"detect\"}}",
    );
    // The request was read: its version is refused, not its form.
    let error = String::from_utf8_lossy(&plain.stderr);
    assert!(!error.contains("SETUP_REQUEST_JSON"), "{error}");
}

#[test]
fn a_saved_search_is_recorded_under_the_fingerprint_of_its_query() {
    let desk = Desk::new();
    let environment = json!({"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"});
    let source = json!({"repo":"synthetic_repo"});
    let state = desk.path("map/state.json");
    let state = state.to_str().unwrap();
    let act = |action: Value| {
        let request = json!({"schema_version":1,"action":action}).to_string();
        let args = [
            "env",
            "inventory",
            "--json",
            "--state",
            state,
            "--request",
            "-",
        ];
        desk.run(&args, request.as_bytes())
    };
    for action in [
        json!({"kind":"init"}),
        json!({"kind":"confirm-target","environment":environment,"scope":"selected-sources",
            "context":"Synthetic","expected_sources":[source]}),
    ] {
        let output = act(action);
        assert!(output.status.success(), "{output:?}");
    }
    let query = b"#repo=synthetic_repo user=* | select([user])";
    let query_file = desk.save("search.cql", &marked(query));
    let result_file = desk.save(
        "search.json",
        json!({"result":[{"user":"example"}]})
            .to_string()
            .as_bytes(),
    );
    let output = act(
        json!({"kind":"import-query-observations","query_file":query_file,
        "result_file":result_file,"environment":environment,"source":source,
        "start":"2026-01-01T00:00:00Z","end":"2026-01-01T00:15:00Z",
        "retrieved_at":"2026-01-01T00:16:00Z",
        "caller_assertion":"exact-query-result-target-window"}),
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        reply(&output)["action"]["query_sha256"],
        cqlmatic::sha256_hex(query)
    );
}

#[test]
fn a_credential_file_may_start_with_a_mark() {
    let desk = Desk::new();
    let args = [
        "env",
        "identity",
        "--cloud",
        "us1",
        "--view",
        "search-all",
        "--credentials-file",
        "FILE",
    ];
    for text in [
        "client_id=example-id\r\nclient_secret=example-secret\r\n",
        "{\"client_id\":\"example-id\",\"client_secret\":\"example-secret\"}",
    ] {
        let plain = desk.compare(&args, "credentials.txt", text.as_bytes());
        assert!(plain.status.success(), "{plain:?}");
    }
}

#[test]
fn parser_files_may_start_with_a_mark() {
    let desk = Desk::new();
    let state = desk.path("map/state.json");
    let state = state.to_str().unwrap();
    let act = |action: Value| {
        let request = json!({"schema_version":1,"action":action}).to_string();
        let args = [
            "env",
            "inventory",
            "--json",
            "--state",
            state,
            "--request",
            "-",
        ];
        desk.run(&args, request.as_bytes())
    };
    let import = |save: fn(&[u8]) -> Vec<u8>| {
        let _ = fs::remove_dir_all(desk.path("map"));
        let page = desk.save(
            "page.json",
            &save(&example("inventory/parser-page.synthetic.json")),
        );
        let detail = desk.save(
            "parser.json",
            &save(&example("inventory/parser.synthetic.json")),
        );
        let action = json!({"kind":"import-parsers",
            "pages":[{"offset":0,"limit":100,"result_file":page}],
            "details":[{"parser_id":"synthetic-parser-id","result_file":detail}],
            "retrieved_at":"2026-01-02T00:00:00Z"});
        for action in [
            json!({"kind":"init"}),
            json!({"kind":"confirm-target","environment":{"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"},
                "scope":"full-environment","context":"Synthetic","expected_sources":[]}),
        ] {
            let output = act(action);
            assert!(output.status.success(), "{output:?}");
        }
        [
            act(action.clone()),
            act(json!({"kind":"batch","actions":[action]})),
        ]
    };
    for (plain, marked) in import(<[u8]>::to_vec).into_iter().zip(import(marked)) {
        assert!(plain.status.success(), "{plain:?}");
        assert!(marked.status.success(), "{marked:?}");
        let parser = |output: &Output| reply(output)["status"]["parsers"][0]["sha256"].clone();
        assert!(parser(&plain).is_string(), "{plain:?}");
        assert_eq!(parser(&marked), parser(&plain));
    }
    for refused in import(utf16) {
        assert_eq!(refused.status.code(), Some(2), "{refused:?}");
        let text = [refused.stdout, refused.stderr].concat();
        assert!(
            String::from_utf8_lossy(&text).contains("UTF-16"),
            "{}",
            String::from_utf8_lossy(&text)
        );
    }
}

#[test]
fn evidence_and_guard_event_files_may_start_with_a_mark() {
    let desk = Desk::new();
    let state = desk.path("map/state.json");
    let state = state.to_str().unwrap();
    let evidence = example("inventory/refresh-host.synthetic.json");
    let file = desk.save("host.json", &evidence);
    let request = json!({"schema_version":1,"action":{"kind":"prepare-refresh",
        "session_id":"synthetic-session","host_evidence_file":file}});
    let args = [
        "env",
        "inventory",
        "--json",
        "--state",
        state,
        "--request",
        "-",
    ];
    let plain = desk.run(&args, request.to_string().as_bytes());
    let error = String::from_utf8_lossy(&plain.stderr).into_owned();
    assert!(!error.contains("Expected"), "{error}");
    desk.save("host.json", &marked(&evidence));
    let refused = desk.run(&args, request.to_string().as_bytes());
    assert_eq!(String::from_utf8_lossy(&refused.stderr), error);

    let events =
        "{\"format\":\"cqlmatic-guard-events-v1\",\"schema_version\":1,\"record\":\"header\"}\n";
    let health = |bytes: &[u8]| {
        let file = desk.save("events.jsonl", bytes);
        desk.run(&["status", "--json", "--guard-events", &file], b"")
    };
    let measured = |output: &Output| {
        let health = &reply(output)["guard_health"];
        assert_eq!(health["coverage"]["status"], "complete", "{health}");
        (health["coverage"].clone(), health["counts"].clone())
    };
    let plain = measured(&health(events.as_bytes()));
    assert_eq!(measured(&health(&marked(events.as_bytes()))), plain);
    assert_utf16(&health(&utf16(events.as_bytes())), &["status"]);
}
