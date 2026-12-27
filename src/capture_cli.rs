//! Records inventory evidence from a client's post-tool hook payload, and checks a search
//! before it runs when the payload is Claude Code's or Codex's pre-tool event.
//!
//! A hook's output and exit status can reach the model, so the recorder prints nothing and
//! always exits 0. Each search it sees is counted by outcome in `tally.json`, in the
//! `<state file>.captures` folder beside the state. The guard also exits 0; it answers with
//! one line of JSON, or with nothing to let the search run unremarked.
pub(crate) mod feedback;
pub(crate) mod health;
mod install;
pub(crate) use install::{same_state_file, shell_flag, shell_word};

use crate::{
    inventory_cli::{self, default_inventory::Selected},
    setup_cli,
};
use clap::{Args, ValueEnum};
use cqlmatic::{
    app,
    contracts::{Analysis, Diagnostic, EnvironmentId, Outcome, Severity},
    discovery, environment,
    inventory::{
        self, InventoryAction, InventoryHint, InventoryState, QueryObservation,
        QueryResultAssertion, UnverifiedFieldLead,
    },
    language::validate,
    mcp,
    setup::SEARCH_TOOL,
    storage,
};
use serde_json::{Value, json, value::RawValue};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

/// The search tool's documented repository when a call names none.
const DEFAULT_REPOSITORY: &str = "search-all";
const MAX_PAYLOAD_BYTES: u64 = 2 * mcp::MAX_RESULT_BYTES as u64;
const MAX_TALLY_BYTES: u64 = 65_536;
const CHECK_DISAGREEMENT: &str = "check-disagreement:";
const MAX_CHECK_DISAGREEMENT_KEYS: usize = 128;
const MAX_HOOK_NOTE_BYTES: u64 = 65_536;
const MAX_AUDIT_BYTES: u64 = 1_048_576;
/// A file no saved observation refers to may be removed once it is this old. A running capture
/// finishes well within it.
const UNREFERENCED_AFTER: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, Args)]
pub struct CaptureArgs {
    #[arg(long, value_enum, help = "Client whose hook payload arrives on stdin")]
    client: Client,
    #[arg(
        long,
        value_name = "NAME",
        help = "MCP server of the confirmed inventory target, as the client's tool names spell it"
    )]
    server: String,
    #[arg(
        long,
        value_name = "FILE",
        help = "Workflow state; defaults to local cqlmatic/inventory/state.json"
    )]
    state: Option<PathBuf>,
    #[arg(long, help = "Install or print the hooks for the selected client")]
    install: bool,
    #[arg(
        long,
        requires = "install",
        help = "Report the hooks without writing files"
    )]
    dry_run: bool,
    #[arg(
        long,
        requires = "install",
        value_name = "TEXT",
        help = "Use this command prefix verbatim instead of the running executable"
    )]
    program: Option<String>,
    #[arg(
        long,
        requires = "install",
        value_enum,
        value_delimiter = ',',
        value_name = "LIST",
        help = "Hooks to keep installed, comma-separated: capture, guard, or none to remove both; claude-code and codex default to capture,guard, other clients to capture"
    )]
    hooks: Vec<HookName>,
    #[arg(
        long,
        group = "report_mode",
        conflicts_with_all = ["install", "dry_run", "program", "hooks"],
        help = "Run the installed guard on a synthetic search and report whether it blocks it, writing no CQLmatic file"
    )]
    check: bool,
    #[arg(
        long,
        group = "report_mode",
        value_name = "FILE",
        conflicts_with_all = ["install", "dry_run", "program", "hooks", "check"],
        help = "Reconcile an explicit cqlmatic-guard-events-v1 JSON/JSONL file read-only for missed guard checks and outcomes"
    )]
    guard_events: Option<PathBuf>,
    #[arg(
        long,
        requires = "report_mode",
        help = "Report --check or --guard-events as one line of JSON"
    )]
    json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, ValueEnum)]
enum HookName {
    Capture,
    Guard,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, ValueEnum)]
enum Client {
    ClaudeCode,
    Cline,
    Codex,
    CopilotApp,
    CopilotCli,
    CopilotVscode,
    Cursor,
    GeminiCli,
    /// Any client or wrapper that supplies `tool_name`, `tool_input` and `tool_response`.
    Generic,
    Kiro,
    QwenCode,
}

/// One search call as a client hook reported it. `body` is absent when the call failed.
struct Search {
    repository: String,
    query: String,
    start: String,
    end: Option<String>,
    body: Option<Vec<u8>>,
    /// The search tool's whole arguments, when the call passed nothing besides them.
    arguments: Option<Value>,
    answered_at: String,
}

pub fn run(args: CaptureArgs) -> Result<i32, Diagnostic> {
    if args.check {
        return install::check(&args);
    }
    if let Some(events_path) = &args.guard_events {
        return health::run_cli(&args, events_path);
    }
    if args.install {
        return install::run(&args);
    }
    // One lookup for the whole hook, so a failure is counted where the search would be recorded.
    let state = inventory_cli::state_path(args.state.clone()).ok();
    let mut payload = Vec::new();
    if std::io::stdin()
        .take(MAX_PAYLOAD_BYTES + 1)
        .read_to_end(&mut payload)
        .is_ok()
        && payload.len() as u64 <= MAX_PAYLOAD_BYTES
        && let Ok(hook) = serde_json::from_slice::<Value>(&payload)
        && hook.is_object()
    {
        if hook["hook_event_name"] == GUARD_EVENT && guards(args.client) {
            if let Some(answer) = guard(&args, state.as_deref(), &hook) {
                let _ = crate::line(&answer);
            }
        } else if let Some(state) = &state
            && capture(&args, state, &hook, &payload).is_err()
        {
            count_failure(state, "hook-not-saved");
        }
    } else if let Some(state) = &state {
        count_failure(state, "hook-input-unreadable");
    }
    Ok(0)
}

/// Counts a failure of the hook itself in the state's tally, still printing nothing: a hook's
/// output can reach the model. Nothing is counted for a state file that does not exist.
fn count_failure(path: &Path, reason: &str) {
    if path.is_file()
        && let Some(directory) = captures_directory(path)
        && setup_cli::protect_directory(&directory).is_ok()
    {
        let _ = tally(path, &directory, reason, None);
    }
}

/// Whether the payload is a search on a server other than `--server`: the search tool, or the
/// gateway running it, under a tool name the client gives another server.
fn search_on_other_server(hook: &Value, client: Client) -> bool {
    let (name, arguments) = match client {
        Client::CopilotApp | Client::CopilotCli | Client::CopilotVscode => {
            (&hook["toolName"], &hook["toolArgs"])
        }
        Client::GeminiCli => (&hook["mcp_context"]["tool_name"], &hook["tool_input"]),
        Client::Cline => match &hook["tool_result"] {
            Value::Null => (
                &hook["postToolUse"]["toolName"],
                &hook["postToolUse"]["parameters"],
            ),
            record => (&record["name"], &record["input"]),
        },
        _ => (&hook["tool_name"], &hook["tool_input"]),
    };
    let arguments = match arguments {
        Value::String(text) => serde_json::from_str(text).unwrap_or(Value::Null),
        value => value.clone(),
    };
    let tool = |name: &str, tool: &str| {
        let Some(server) = name.strip_suffix(tool) else {
            return false;
        };
        match client {
            Client::Cursor | Client::GeminiCli => server.is_empty(),
            Client::CopilotApp | Client::CopilotCli | Client::CopilotVscode => server
                .strip_suffix('-')
                .is_some_and(|name| !name.is_empty()),
            Client::Kiro => {
                server.starts_with("mcp_") && server.ends_with('_')
                    || server.starts_with('@') && server.ends_with('/')
            }
            Client::Cline => server
                .strip_suffix("__")
                .is_some_and(|name| !name.is_empty()),
            _ => server
                .strip_prefix("mcp__")
                .and_then(|name| name.strip_suffix("__"))
                .is_some_and(|name| !name.is_empty()),
        }
    };
    name.as_str().is_some_and(|name| {
        tool(name, SEARCH_TOOL) || tool(name, "execute_tool") && arguments["name"] == SEARCH_TOOL
    })
}

const GUARD_EVENT: &str = "PreToolUse";
const GUARD_FAILURE_NOTICE: &str = "CQLmatic pre-search check failed and did not verify this search. The search was not blocked; do not treat this as a clean check. Run `cqlmatic check` on the query. To inspect the guard, run `cqlmatic env capture --client CLIENT --server SERVER --check` with the --client, --server and, if set, --state values of this hook's command in the client's hook settings.";
/// The first sentence is the same in every release. An installed guard can be of another one.
const GUARD_FAILURE_START: &str =
    "CQLmatic pre-search check failed and did not verify this search.";

thread_local! {
    static SUPPRESS_GUARD_PANIC_LOG: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
static GUARD_PANIC_HOOK: std::sync::Once = std::sync::Once::new();

struct SuppressGuardPanic;

impl SuppressGuardPanic {
    fn enter() -> Self {
        GUARD_PANIC_HOOK.call_once(|| {
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                if !SUPPRESS_GUARD_PANIC_LOG.with(std::cell::Cell::get) {
                    previous(info);
                }
            }));
        });
        SUPPRESS_GUARD_PANIC_LOG.with(|flag| flag.set(true));
        Self
    }
}

impl Drop for SuppressGuardPanic {
    fn drop(&mut self) {
        SUPPRESS_GUARD_PANIC_LOG.with(|flag| flag.set(false));
    }
}

/// Clients whose hook runs before a search and can add a note the agent reads.
fn guards(client: Client) -> bool {
    matches!(client, Client::ClaudeCode | Client::Codex)
}

/// Checks a recognized Claude Code or Codex pre-search call before it runs.
///
/// Boundary: a hook process that never starts or is killed externally cannot report its own
/// failure. Once a recognized pre-search call reaches this function, check errors and unwinds
/// surface as one fixed, redacted `additionalContext` notice with no permission decision, and a
/// configured map that cannot load still runs static checks while noting lost map coverage.
fn guard(args: &CaptureArgs, state: Option<&Path>, hook: &Value) -> Option<String> {
    let state = state.filter(|path| path.file_name().is_some() && !path.is_dir());
    guard_with(args, hook, |_, query, repository, arguments| {
        let window = arguments["start"]
            .as_str()
            .map(|start| (start, arguments["end"].as_str()));
        crate::guard_check(query, state, repository, window)
    })
}

fn guard_with<F>(args: &CaptureArgs, hook: &Value, check: F) -> Option<String>
where
    F: FnOnce(&CaptureArgs, String, &str, &Value) -> (Analysis, Option<InventoryState>, bool),
{
    let call = call(hook, None, &args.server, args.client)?;
    let arguments = search_arguments(&call)?;
    let query = arguments["query_string"].as_str()?.to_owned();
    let repository = arguments["repository"]
        .as_str()
        .unwrap_or(DEFAULT_REPOSITORY);
    let _quiet_panic = SuppressGuardPanic::enter();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        evaluate_guard(args, arguments, query, repository, check)
    })) {
        Ok(result) => result,
        Err(_) => Some(guard_failure_answer()),
    }
}

fn evaluate_guard<F>(
    args: &CaptureArgs,
    arguments: &Value,
    query: String,
    repository: &str,
    check: F,
) -> Option<String>
where
    F: FnOnce(&CaptureArgs, String, &str, &Value) -> (Analysis, Option<InventoryState>, bool),
{
    let (analysis, saved, map_unavailable) = check(args, query, repository, arguments);
    if analysis.outcome == Outcome::Error {
        return Some(guard_failure_answer());
    }
    let inspect = map_unavailable.then(|| how_to_inspect(args));
    // CQLmatic's own discovery probes run as issued, whatever an older map says of them.
    let is_discovery_probe = saved
        .as_ref()
        .is_some_and(|saved| inventory_cli::run_awaiting(saved, arguments).is_some());
    if analysis.outcome == Outcome::NeedsFix {
        if is_discovery_probe {
            return None;
        }
        return Some(deny(&analysis, inspect));
    }
    note(&analysis, inspect.filter(|_| !is_discovery_probe)).map(answer)
}

/// The command that gives the reason. The agent reads this, so it never shows the path.
fn how_to_inspect(args: &CaptureArgs) -> &'static str {
    let is_default = args.state.as_deref().is_none_or(|state| {
        inventory_cli::state_location(None)
            .is_ok_and(|default| install::same_state_file(state, &default))
    });
    if is_default {
        "`cqlmatic status`"
    } else {
        "`cqlmatic status --state FILE`, where FILE is the --state value of this hook's command in the client's hook settings"
    }
}

fn guard_failure_answer() -> String {
    answer(GUARD_FAILURE_NOTICE.to_owned())
}

fn listed(diagnostic: &Diagnostic) -> String {
    let message = diagnostic.message.replace(['\r', '\n'], " ");
    let message = cqlmatic::language::ast::visible(&message);
    match &diagnostic.span {
        Some(span) => format!(
            "- {} at line {}, column {}: {message}",
            diagnostic.code, span.line, span.column
        ),
        None => format!("- {}: {message}", diagnostic.code),
    }
}

/// Stops a search whose query still has a blocking warning it neither fixed nor accepted.
/// `inspect` says how to find out why the map is unavailable, if it is.
fn deny(analysis: &Analysis, inspect: Option<&str>) -> String {
    let mut lines: Vec<String> = analysis
        .diagnostics
        .iter()
        .filter(|d| app::is_unanswered_blocking(d))
        .map(listed)
        .collect();
    if let Some(inspect) = inspect {
        lines.push(format!("Note: the configured inventory map could not be loaded, so only static checks ran and source/field grounding was skipped. To see why, run {inspect}."));
    }
    let reason = fit(
        "CQLmatic check blocked this search: the query has the blocking warnings below, which usually mean wrong or empty results. Fix each one and search again. Only if the query is right as written, add a line // cqlmatic accept CODE: why the query is right to it, naming that warning's code and at least 8 non-space characters explaining why.",
        lines,
        (200, 8_000),
    );
    ascii_json(json!({"hookSpecificOutput": {
        "hookEventName": GUARD_EVENT,
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }}))
}

fn silent_cap(diagnostic: &Diagnostic) -> bool {
    diagnostic.severity == Severity::Info
        && !app::is_accepted_blocking(diagnostic)
        && (diagnostic.code == "CQL_DEFAULT_ROW_LIMIT"
            || diagnostic.code == "CQL_GROUPBY_LIMIT"
                && diagnostic.message == validate::GROUPBY_DEFAULT_LIMIT)
}

fn note(analysis: &Analysis, inspect: Option<&str>) -> Option<String> {
    if analysis.outcome == Outcome::Error {
        return Some(GUARD_FAILURE_NOTICE.to_owned());
    }
    let issues: Vec<_> = [Severity::Error, Severity::Warning]
        .iter()
        .flat_map(|severity| {
            analysis
                .diagnostics
                .iter()
                .filter(move |d| d.severity == *severity)
        })
        .chain(analysis.diagnostics.iter().filter(|d| silent_cap(d)))
        .map(listed)
        .collect();
    let accepted: BTreeSet<&str> = analysis
        .diagnostics
        .iter()
        .filter(|d| app::is_accepted_blocking(d))
        .map(|d| d.code.as_str())
        .collect();
    if issues.is_empty() && accepted.is_empty() {
        return inspect.map(|inspect| format!("CQLmatic check could not load the configured inventory map, so only static checks ran and source/field grounding was skipped. The search was not blocked; do not treat this as a map-verified check. To see why, run {inspect}."));
    }
    let heading = if analysis.outcome == Outcome::Invalid
        && analysis
            .diagnostics
            .iter()
            .any(app::is_known_platform_rejection)
    {
        "CQLmatic check expects the search platform to reject this query, but did not block the search. Wait for the tool result. If the search failed, fix the errors below."
    } else if issues.is_empty() {
        "CQLmatic check allowed this search with accepted blocking warnings. Wait for the tool result."
    } else {
        "CQLmatic check found the issues below and did not block this search. Wait for the tool result."
    };
    let mut lines: Vec<_> = (!accepted.is_empty())
        .then(|| {
            format!(
                "- Accepted blocking warnings in this query: {}. Verify each override is intentional.",
                accepted.into_iter().collect::<Vec<_>>().join(", ")
            )
        })
        .into_iter()
        .collect();
    if let Some(inspect) = inspect {
        lines.push(format!("- Configured inventory map could not be loaded; only static checks ran and source/field grounding was skipped. To see why, run {inspect}."));
    }
    lines.extend(issues);
    Some(fit(heading, lines, (200, 8_000)))
}

fn answer(context: String) -> String {
    let output = json!({"hookEventName": GUARD_EVENT, "additionalContext": context});
    ascii_json(json!({ "hookSpecificOutput": output }))
}

/// JSON text with every character outside ASCII written as a `\u` escape.
fn ascii_json(value: Value) -> String {
    ascii_text(&value.to_string())
}

pub(crate) fn ascii_text(json: &str) -> String {
    escaped_text(json, |c| !c.is_ascii())
}

/// JSON text with a `\u` escape for each character that `escape` selects.
pub(crate) fn escaped_text(json: &str, escape: impl Fn(char) -> bool) -> String {
    let mut text = String::new();
    for c in json.chars() {
        if !escape(c) {
            text.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                text.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    text
}

/// The heading and the lines within the limits. The longest lines are shortened first. Only when
/// there are too many for that are lines left out, from the end.
fn fit(heading: &str, lines: Vec<String>, (most_lines, most_characters): (usize, usize)) -> String {
    const SHORTEST: usize = 120;
    const LAST_LINE: usize = 100;
    let size = |text: &str| text.encode_utf16().count();
    let all: Vec<&str> = std::iter::once(heading)
        .chain(lines.iter().map(String::as_str))
        .collect();
    let joined = all.join("\n");
    if all.len() <= most_lines && size(&joined) <= most_characters {
        return joined;
    }
    let accepted = lines
        .first()
        .is_some_and(|line| line.starts_with("- Accepted blocking warnings in this query: "));
    let (fixed, lines) = lines.split_at(usize::from(accepted));
    let fixed_size: usize = fixed.iter().map(|line| size(line) + 1).sum();
    let room = most_characters.saturating_sub(size(heading) + fixed_size + LAST_LINE);
    let kept = lines
        .len()
        .min(most_lines.saturating_sub(2 + fixed.len()))
        .min(room / (SHORTEST + 1));
    // The most characters a line may have so that all kept lines fit.
    let mut sizes: Vec<_> = lines[..kept].iter().map(|line| size(line)).collect();
    sizes.sort_unstable();
    let (mut left, mut most) = (room.saturating_sub(kept), usize::MAX);
    for (done, size) in sizes.iter().enumerate() {
        let share = left / (kept - done);
        if *size > share {
            most = share;
            break;
        }
        left -= size;
    }
    let mut text = vec![heading.to_owned()];
    text.extend_from_slice(fixed);
    text.extend(lines[..kept].iter().map(|line| shortened(line, most)));
    text.push(if kept < lines.len() {
        format!(
            "- and {} more. Run cqlmatic check on the query to see all.",
            lines.len() - kept
        )
    } else {
        "- A line that ends in ... is shortened. Run cqlmatic check on the query to see all.".into()
    });
    text.join("\n")
}

/// The line, cut so that it has at most `most` UTF-16 units with the three dots that show the cut.
fn shortened(line: &str, most: usize) -> String {
    if line.encode_utf16().count() <= most {
        return line.to_owned();
    }
    let mut left = most.saturating_sub(3);
    let fits = |c: &char| {
        let fits = c.len_utf16() <= left;
        left = left.saturating_sub(c.len_utf16());
        fits
    };
    line.chars().take_while(fits).collect::<String>() + "..."
}

#[cfg(test)]
mod guard_tests {
    use super::*;

    fn test_args(client: Client, server: &str) -> CaptureArgs {
        CaptureArgs {
            client,
            server: server.to_owned(),
            state: None,
            install: false,
            dry_run: false,
            program: None,
            hooks: Vec::new(),
            check: false,
            guard_events: None,
            json: false,
        }
    }

    fn pre_search_hook(client: Client, server: &str, gateway: bool, query: &str) -> Value {
        let token = codex_server(client, server);
        let search_args = json!({
            "repository": "synthetic-view",
            "query_string": query,
        });
        let (tool_name, tool_input) = if gateway {
            (
                format!("mcp__{token}__execute_tool"),
                json!({"name": SEARCH_TOOL, "arguments": search_args}),
            )
        } else {
            (format!("mcp__{token}__{SEARCH_TOOL}"), search_args)
        };
        json!({
            "hook_event_name": GUARD_EVENT,
            "tool_name": tool_name,
            "tool_input": tool_input,
        })
    }

    fn assert_fixed_failure_envelope(raw: Option<String>) {
        let raw = raw.expect("expected fixed failure notice");
        assert!(raw.is_ascii(), "{raw}");
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        let output = parsed["hookSpecificOutput"].as_object().unwrap();
        assert_eq!(
            output.keys().collect::<Vec<_>>(),
            ["additionalContext", "hookEventName"],
            "{parsed}"
        );
        assert_eq!(output["hookEventName"], GUARD_EVENT);
        assert_eq!(output["additionalContext"], GUARD_FAILURE_NOTICE);
        assert!(!raw.contains("secret"), "{raw}");
        assert!(!raw.contains("/private/"), "{raw}");
    }

    #[test]
    fn guard_surfaces_check_error_as_fixed_redacted_additional_context() {
        for client in [Client::ClaudeCode, Client::Codex] {
            for gateway in [false, true] {
                let args = test_args(client, "my-server");
                let hook = pre_search_hook(client, "my-server", gateway, "secret_query_text");
                let reply = guard_with(&args, &hook, |_, _, _, _| {
                    (
                        Analysis::failed(
                            None,
                            Diagnostic::error("INTERNAL", "secret internal /private/path failure"),
                        ),
                        None,
                        false,
                    )
                });
                assert_fixed_failure_envelope(reply);
            }
        }
    }

    #[test]
    fn guard_catches_unwind_and_emits_fixed_redacted_additional_context() {
        for client in [Client::ClaudeCode, Client::Codex] {
            let args = test_args(client, "my-server");
            let hook = pre_search_hook(client, "my-server", true, "secret_query_text");
            let reply = guard_with(
                &args,
                &hook,
                |_, _, _, _| -> (Analysis, Option<InventoryState>, bool) {
                    panic!("injected guard unwind with secret /private/state.json");
                },
            );
            assert_fixed_failure_envelope(reply);
        }
    }

    #[test]
    fn the_failure_notice_names_a_command_that_the_program_takes() {
        let (_, command) = GUARD_FAILURE_NOTICE.split_once("`cqlmatic env ").unwrap();
        let (command, advice) = command.split_once('`').unwrap();
        for option in ["--client", "--server", "--state"] {
            assert!(advice.contains(option), "{advice}");
        }
        // The notice serves every client, so the reader fills in the values.
        assert!(!GUARD_FAILURE_NOTICE.to_lowercase().contains("claude"));
        assert!(!GUARD_FAILURE_NOTICE.to_lowercase().contains("codex"));
        for client in ["claude-code", "codex"] {
            let words = command.split(' ').map(|word| match word {
                "CLIENT" => client,
                "SERVER" => "synthetic-server",
                word => word,
            });
            #[derive(clap::Parser)]
            struct Capture {
                #[command(flatten)]
                args: CaptureArgs,
            }
            let parsed = <Capture as clap::Parser>::try_parse_from(words).unwrap();
            assert!(parsed.args.check);
        }
        // The observer has its own copy of the text.
        let observer = include_str!("../integrations/guard_observer.py").replace("\"\n    \"", "");
        let (start, rest) = GUARD_FAILURE_NOTICE.split_once(". ").unwrap();
        for part in [start, rest] {
            assert!(observer.contains(part), "{part}");
        }
    }

    #[test]
    fn note_returns_fixed_failure_notice_on_outcome_error() {
        let failed = Analysis::failed(None, Diagnostic::error("INTERNAL", "secret details"));
        assert_eq!(note(&failed, None).as_deref(), Some(GUARD_FAILURE_NOTICE));
        assert_eq!(
            note(&failed, Some("`cqlmatic status`")).as_deref(),
            Some(GUARD_FAILURE_NOTICE)
        );
    }

    #[test]
    fn guard_keeps_unrelated_calls_silent_even_if_checker_would_panic() {
        let args = test_args(Client::ClaudeCode, "my-server");
        let mut other_server = pre_search_hook(Client::ClaudeCode, "other-server", true, "x");
        let mut other_tool = pre_search_hook(Client::ClaudeCode, "my-server", true, "x");
        other_tool["tool_input"]["name"] = json!("list_repositories");
        let mut missing_query = pre_search_hook(Client::ClaudeCode, "my-server", false, "x");
        missing_query["tool_input"]
            .as_object_mut()
            .unwrap()
            .remove("query_string");
        for hook in [&mut other_server, &mut other_tool, &mut missing_query] {
            let reply = guard_with(
                &args,
                hook,
                |_, _, _, _| -> (Analysis, Option<InventoryState>, bool) {
                    panic!("checker must not run on unrecognized calls");
                },
            );
            assert_eq!(reply, None);
        }
    }
}

fn capture(
    args: &CaptureArgs,
    state: &Path,
    hook: &Value,
    payload: &[u8],
) -> Result<(), Diagnostic> {
    match call(hook, Some(payload), &args.server, args.client) {
        Some(call) if search_arguments(&call).is_some() => record(state, call),
        _ => {
            if search_on_other_server(hook, args.client) && !has_own_hook(args, hook) {
                count_failure(state, "hook-server-not-matched");
            }
            Ok(())
        }
    }
}

/// Whether the hook note names a server whose own hook sees this search too.
fn has_own_hook(args: &CaptureArgs, hook: &Value) -> bool {
    let note = inventory_cli::state_location(args.state.clone())
        .ok()
        .and_then(|state| Some(captures_directory(&state)?.join("hooks.json")))
        .and_then(|note| storage::read_bytes(&note, MAX_HOOK_NOTE_BYTES).ok())
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .unwrap_or_default();
    let others = note["others"].as_array().into_iter().flatten();
    others.chain([&note]).any(|noted| {
        install::same_client(noted, args.client)
            && install::same_profile(noted, args.client)
            && noted["server"].as_str().is_some_and(|server| {
                let call = call(hook, None, server, args.client);
                call.as_ref().and_then(search_arguments).is_some()
            })
    })
}

/// Records a finished tool call when it is a search of the confirmed inventory's target.
pub(crate) fn record(path: &Path, call: Call) -> Result<(), Diagnostic> {
    let Some(search) = search(call) else {
        return Ok(());
    };
    let Some(state) = inventory_cli::load_existing(path)? else {
        return Ok(());
    };
    let Some(environment) = state.target.as_ref().map(|target| &target.environment) else {
        return Ok(());
    };
    let Some(directory) = captures_directory(path) else {
        return Ok(());
    };
    setup_cli::protect_directory(&directory)?;
    let _in_flight = feedback::begin_capture(path, &state, &search);
    let accepted = feedback::evaluate_accepted_fields(path, &state, environment, &search);
    let mut disagreement = None;
    let outcome = match answer_probe(path, &directory, &state, &search) {
        Some(outcome) => outcome,
        None => observe(
            path,
            &directory,
            &state,
            environment,
            search,
            &mut disagreement,
        ),
    };
    if let Some(mut accepted) = accepted {
        accepted.capture_outcome = outcome.to_owned();
        feedback::store_accepted_outcome(path, accepted);
    }
    let counted = tally(path, &directory, outcome, disagreement.as_deref());
    if matches!(
        outcome,
        "recorded" | "not-recorded" | "probe-answered" | "probe-not-answered"
    ) {
        tidy(path, &directory);
    }
    counted
}

/// Hands a completed search to the discovery probe it answers: the outstanding probe of the
/// latest run, when the search used exactly that probe's arguments. `None` means the search
/// answers no probe and is judged as an ordinary capture.
fn answer_probe(
    path: &Path,
    directory: &Path,
    state: &InventoryState,
    search: &Search,
) -> Option<&'static str> {
    let (body, arguments) = (search.body.as_ref()?, search.arguments.as_ref()?);
    // Most searches answer no probe: find that out before waiting for any lock.
    let index = inventory_cli::run_awaiting(state, arguments)?;
    // A failed search stays with the agent, which can run it again on the same reservation.
    mcp::normalize_fresh(body).ok()?;
    // Named like a capture's copy, so one left by a stopped hook is tidied with them.
    let file = directory.join(format!(
        "probe-{}-{}.json",
        std::process::id(),
        copy_name(&discovery::timestamp(), &cqlmatic::sha256_hex(body))
    ));
    let (mut matched, mut saved) = (false, false);
    let mut save = || {
        matched = true;
        if !saved {
            private_file(directory, &file, body)?;
            saved = true;
        }
        Ok(file.to_string_lossy().into_owned())
    };
    let settled =
        patiently(|| inventory_cli::answer_outstanding_probe(path, index, arguments, &mut save));
    if saved {
        // The checkpoint keeps its own copy of an answer it was given.
        let _ = storage::remove_in(directory, &file);
    }
    match settled {
        Ok(Some(true)) => Some("probe-answered"),
        // The search matched a probe, and its result was refused or could not be handed over.
        Ok(Some(false)) => Some("probe-not-answered"),
        Err(_) if matched => Some("probe-not-answered"),
        Ok(None) | Err(_) => None,
    }
}

/// Whether a value of a result is neither empty nor zero.
fn has_value(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Number(number) => number.as_f64() != Some(0.0),
        Value::String(text) => {
            let text = text.trim();
            !text.is_empty() && text.parse::<f64>() != Ok(0.0)
        }
        _ => true,
    }
}

fn observe(
    path: &Path,
    directory: &Path,
    state: &InventoryState,
    environment: &EnvironmentId,
    search: Search,
    disagreement: &mut Option<String>,
) -> &'static str {
    if search.repository != environment.view {
        return "other-view";
    }
    let Some(body) = search.body else {
        return "search-failed";
    };
    let rows = match mcp::normalize(&body) {
        Ok(result) if result.rows.is_empty() => return "no-rows",
        Ok(result) => result.rows,
        Err(_) => return "search-failed",
    };
    // A count that found nothing is a row too, but it shows no event of a new source.
    let shows_events = rows.iter().flat_map(|row| row.values()).any(has_value);
    let hints = match app::inventory_hints(&search.query) {
        Ok(hints) => hints,
        Err(error) => {
            if error.code != "CQL_LEAD_BUDGET" {
                *disagreement = Some(disagreement_key(&search.query, &error));
            }
            return "query-not-read";
        }
    };
    if state.sources.iter().any(|known| {
        known.expected
            && known.selectors.type_.is_some()
            && discovery::quiet_census_query(&known.selectors)
                .ok()
                .flatten()
                .as_deref()
                == Some(search.query.trim())
    }) {
        return "not-creditable";
    }
    let mut disjunctive = inventory::disjunctive_type_source_hints(&search.query);
    if !shows_events {
        disjunctive.clear();
    }
    if hints.is_empty() {
        if !disjunctive.is_empty() {
            return match record_capture_hints(path, environment, disjunctive, Vec::new()) {
                Ok((_, 0)) => "nothing-new",
                Ok(_) => "new-source-lead",
                Err(_) => "not-recorded",
            };
        }
        return "no-single-source";
    }
    let [hint] = hints.as_slice() else {
        return "no-single-source";
    };
    let source = hint.source.clone();
    let field_leads: Vec<UnverifiedFieldLead> = hint
        .fields
        .iter()
        .map(|field| UnverifiedFieldLead {
            source: source.clone(),
            field: field.clone(),
        })
        .collect();
    let exact_source = state
        .sources
        .iter()
        .any(|known| known.expected && known.selectors == source);
    let repo_covered = !exact_source && state.allows_observation_scope(&source);
    let type_covered = !exact_source && !repo_covered && state.is_type_represented(&source);
    if !exact_source && !repo_covered && !type_covered {
        if !shows_events {
            return "no-rows";
        }
        let source_hints = vec![InventoryHint {
            source,
            fields: Vec::new(),
        }];
        return match record_capture_hints(path, environment, source_hints, field_leads) {
            Ok((_, 0)) => "nothing-new",
            Ok(_) => "new-source-lead",
            Err(_) => "not-recorded",
        };
    }
    if type_covered {
        if !field_leads.is_empty() {
            let _ = record_capture_hints(path, environment, Vec::new(), field_leads);
        }
        return "not-creditable";
    }
    let retrieved_at = search.answered_at;
    // A call without `end`, or with one that is still ahead, searched up to the moment it ran.
    // An `end` that no search accepts is left for the check below to refuse.
    let is_ahead = |end: &String| {
        let time = |text: &str| environment::parse_time(text).ok();
        environment::normalize_request_time(end).is_ok() && time(end) > time(&retrieved_at)
    };
    let end = search
        .end
        .filter(|end| !is_ahead(end))
        .unwrap_or_else(|| retrieved_at.clone());
    // Judge the search before anything is written; most that fail here are aggregates.
    let Ok(observation) = QueryObservation::from_result(
        search.query.as_bytes(),
        &body,
        environment.clone(),
        source.clone(),
        search.start.clone(),
        end.clone(),
        retrieved_at.clone(),
        QueryResultAssertion::ClientHookCapture,
        path.to_string_lossy().into_owned(),
    ) else {
        // Only supported literal `#type` disjunctions establish concrete new sources; filters
        // alone never invent pending work and raw query terms stay in filtered unverified leads.
        if !disjunctive.is_empty() {
            return match record_capture_hints(path, environment, disjunctive, field_leads) {
                Ok((_, 0)) => "nothing-new",
                Ok(_) => "new-source-lead",
                Err(_) => "not-recorded",
            };
        }
        if !field_leads.is_empty() {
            let _ = record_capture_hints(path, environment, Vec::new(), field_leads);
        }
        return "not-creditable";
    };
    if state.capture_is_covered(&observation).unwrap_or(false) {
        return "already-covered";
    }
    let digest = observation.result_sha256;
    let name = copy_name(&retrieved_at, &digest);
    let query_file = directory.join(format!("{name}.cql"));
    let result_file = directory.join(format!("{name}.json"));
    let mut created = Vec::new();
    if private_file(directory, &query_file, search.query.as_bytes()).is_ok() {
        created.push(query_file.as_path());
        if private_file(directory, &result_file, &body).is_ok() {
            created.push(result_file.as_path());
        }
    }
    let imported = created.len() == 2
        && apply(
            path,
            InventoryAction::ImportQueryObservations {
                query_file: query_file.to_string_lossy().into_owned(),
                result_file: result_file.to_string_lossy().into_owned(),
                environment: environment.clone(),
                source,
                start: search.start,
                end,
                retrieved_at: retrieved_at.clone(),
                caller_assertion: QueryResultAssertion::ClientHookCapture,
            },
        )
        .is_ok();
    if imported {
        return "recorded";
    }
    after_failed_import(path, directory, &retrieved_at, &digest, &created)
}

/// The name shared by a captured search's query and result copies.
fn copy_name(retrieved_at: &str, digest: &str) -> String {
    format!("{}-{}", retrieved_at.replace([':', '-'], ""), &digest[..12])
}

/// Removes what a stopped capture, a failed save or a dropped capture left behind in this
/// state's own folder: aged copies, and aged audit records of its captures, that no saved
/// observation refers to. Failures are ignored; the next capture tries again.
fn tidy(path: &Path, directory: &Path) {
    let Ok(directory) = fs::canonicalize(directory) else {
        return;
    };
    let aged = |file: &Path| {
        fs::symlink_metadata(file)
            .ok()
            .filter(fs::Metadata::is_file)
            .and_then(|meta| meta.modified().ok())
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age >= UNREFERENCED_AFTER)
    };
    let files = |directory: &Path, extensions: &[&str]| {
        fs::read_dir(directory)
            .into_iter()
            .flatten()
            .filter_map(|entry| Some(entry.ok()?.path()))
            .filter(|file| {
                file.extension()
                    .is_some_and(|found| extensions.iter().any(|extension| found == *extension))
                    && aged(file)
            })
            .collect::<Vec<_>>()
    };
    let aged_copies = files(&directory, &["json", "cql"])
        .into_iter()
        .filter(|file| {
            let stem = file.file_stem().unwrap_or_default().to_string_lossy();
            stem.rsplit_once('-').is_some_and(|(_, digits)| {
                digits.len() == 12 && digits.bytes().all(|digit| digit.is_ascii_hexdigit())
            })
        })
        .collect::<Vec<_>>();
    let audit_directory = path.with_file_name("query-observations");
    let audits = files(&audit_directory, &["json"]);
    if aged_copies.is_empty() && audits.is_empty() {
        return;
    }
    let Ok(Some(state)) = inventory_cli::load_existing(path) else {
        return;
    };
    let record = |audit: &Path| {
        fs::File::open(audit)
            .ok()
            .and_then(|file| serde_json::from_reader::<_, Value>(file.take(MAX_AUDIT_BYTES)).ok())
    };
    let observations = || {
        state
            .captured_observations
            .iter()
            .chain(&state.query_observations)
    };

    // Copies are named `<time>-<twelve digits of the result's hash>`; a current capture's are kept
    // by name alone.
    let copies = aged_copies
        .into_iter()
        .filter(|file| {
            let stem = file.file_stem().unwrap_or_default().to_string_lossy();
            !state
                .captured_observations
                .iter()
                .any(|capture| copy_name(&capture.retrieved_at, &capture.result_sha256) == stem)
        })
        .collect::<Vec<_>>();
    if copies.is_empty() && audits.is_empty() {
        return;
    }

    // Resolve the retained references before removing anything. A hook can be
    // reinstalled through an alias, and an unreadable record may still own a file.
    let mut retained_audits = BTreeSet::new();
    let mut retained_copies = BTreeSet::new();
    for observation in observations() {
        let Ok(audit) = fs::canonicalize(&observation.audit_path) else {
            return;
        };
        let Some(record) = record(&audit) else {
            return;
        };
        retained_audits.insert(audit);
        for name in ["query_file", "result_file"] {
            let Some(file) = record[name].as_str() else {
                continue;
            };
            let file = match fs::canonicalize(file) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => return,
            };
            retained_copies.insert(file);
        }
    }
    for copy in copies {
        if fs::canonicalize(&copy).is_ok_and(|path| !retained_copies.contains(&path)) {
            let _ = storage::remove_in(&directory, &copy);
        }
    }

    // Audit records for imports and for other states' captures are left alone.
    let audits = audits.into_iter().filter(|audit| {
        fs::canonicalize(audit).is_ok_and(|path| !retained_audits.contains(&path))
            && record(audit).is_some_and(|record| {
                record["observation"]["caller_assertion"] == "client-hook-capture"
                    && record["query_file"]
                        .as_str()
                        .and_then(|query| Path::new(query).parent())
                        .and_then(|parent| fs::canonicalize(parent).ok())
                        .is_some_and(|parent| parent == directory)
            })
    });
    for audit in audits {
        let _ = storage::remove_in(&audit_directory, &audit);
        // The writer that created the record left its lock file beside it.
        if let Some(name) = audit.file_name() {
            let lock = format!(".{}.lock", name.to_string_lossy());
            let _ = storage::remove_in(&audit_directory, &audit.with_file_name(lock));
        }
    }
}

/// Settles a failed import. The error can follow a replaced state, so the copies this call
/// created are removed only when the saved state holds no observation of them.
fn after_failed_import(
    path: &Path,
    directory: &Path,
    retrieved_at: &str,
    digest: &str,
    created: &[&Path],
) -> &'static str {
    let saved = inventory_cli::load_existing(path).map(|state| {
        state.is_some_and(|state| {
            state.captured_observations.iter().any(|observation| {
                observation.retrieved_at == retrieved_at && observation.result_sha256 == digest
            })
        })
    });
    match saved {
        Ok(true) => "recorded",
        Ok(false) => {
            for file in created {
                let _ = storage::remove_in(directory, file);
            }
            "not-recorded"
        }
        // Unknown: keep the copies an observation may refer to.
        Err(_) => "not-recorded",
    }
}

/// Parallel tool calls run their hooks at once, so wait briefly for another writer to finish.
fn patiently<T>(mut attempt: impl FnMut() -> Result<T, Diagnostic>) -> Result<T, Diagnostic> {
    let mut waits = 0;
    loop {
        match attempt() {
            Err(busy) if busy.code == "PACK_BUSY" && waits < 50 => {
                waits += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            result => return result,
        }
    }
}

fn apply(path: &Path, action: InventoryAction) -> Result<Value, Diagnostic> {
    patiently(|| inventory_cli::apply_and_store_capture(path, action.clone()))
}

fn record_capture_hints(
    path: &Path,
    environment: &EnvironmentId,
    source_hints: Vec<InventoryHint>,
    field_leads: Vec<UnverifiedFieldLead>,
) -> Result<(usize, usize), Diagnostic> {
    patiently(|| {
        inventory_cli::record_capture_hints(
            path,
            environment,
            source_hints.clone(),
            field_leads.clone(),
        )
    })
}

/// Creates a new owner-only file, leaving nothing behind when it cannot be written in full.
fn private_file(directory: &Path, path: &Path, bytes: &[u8]) -> Result<(), Diagnostic> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let failed = || Diagnostic::error("CAPTURE_WRITE", "Cannot save the captured search.");
    let mut file = options.open(path).map_err(|_| failed())?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| {
            let _ = storage::remove_in(directory, path);
            failed()
        })
}

/// Each state file has its own folder, so states sharing a directory keep separate copies.
fn captures_directory(state: &Path) -> Option<PathBuf> {
    let mut name = state.file_name()?.to_os_string();
    name.push(".captures");
    Some(state.with_file_name(name))
}

/// The note of the installed hooks that serve this inventory. Hooks leave it beside the state
/// file they were installed for, whichever inventory is chosen in its place now.
fn hook_note(selected: &Selected) -> Option<PathBuf> {
    [Some(&selected.path), selected.replaces.as_ref()]
        .into_iter()
        .flatten()
        .filter_map(|state| Some(captures_directory(state)?.join("hooks.json")))
        .find(|note| note.is_file())
}

fn disagreement_key(query: &str, error: &Diagnostic) -> String {
    let function = if let Some(reference) = &error.reference {
        cqlmatic::catalog::FUNCTIONS
            .iter()
            .find(|function| function.reference_id == reference)
            .map(|function| function.name)
    } else if error.code == "CQL_UNSUPPORTED_FUNCTION" {
        error
            .span
            .as_ref()
            .and_then(|span| query.get(span.start..span.end))
            .and_then(|call| call.split_once('('))
            .map(|(name, _)| name.trim())
            .filter(|name| {
                !name.is_empty()
                    && name.len() <= 64
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b':' | b'.'))
            })
    } else {
        None
    };
    match function {
        Some(name) => format!("{CHECK_DISAGREEMENT}{} {name}", error.code),
        None => format!("{CHECK_DISAGREEMENT}{}", error.code),
    }
}

fn tally(
    state_path: &Path,
    directory: &Path,
    outcome: &str,
    disagreement: Option<&str>,
) -> Result<(), Diagnostic> {
    let path = directory.join("tally.json");
    let writer = patiently(|| storage::Writer::acquire(&path))?;
    let (existed, mut counts) = match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            (false, BTreeMap::<String, u64>::new())
        }
        Err(error) => {
            return Err(storage::access_error(
                "CAPTURE_TALLY",
                "cannot be inspected",
                &path,
                &error,
            ));
        }
        Ok(_) => {
            let bytes = storage::read_bytes(&path, MAX_TALLY_BYTES)?;
            let counts: BTreeMap<String, u64> = serde_json::from_slice(&bytes).map_err(|_| {
                Diagnostic::error("CAPTURE_TALLY", "Capture tally is invalid JSON.")
            })?;
            (true, counts)
        }
    };
    let count = counts.entry(outcome.into()).or_default();
    *count = count.saturating_add(1);
    if let Some(key) = disagreement {
        let key = if !counts.contains_key(key)
            && counts
                .range(CHECK_DISAGREEMENT.to_owned()..)
                .take_while(|(key, _)| key.starts_with(CHECK_DISAGREEMENT))
                .nth(MAX_CHECK_DISAGREEMENT_KEYS - 1)
                .is_some()
        {
            format!("{CHECK_DISAGREEMENT}other diagnostics")
        } else {
            key.to_owned()
        };
        let count = counts.entry(key).or_default();
        *count = count.saturating_add(1);
    }
    let bytes = serde_json::to_vec_pretty(&counts).expect("A string-keyed count map serializes");
    writer.commit_bytes(&bytes, MAX_TALLY_BYTES)?;
    feedback::record_tally_metadata(state_path, outcome, existed);
    Ok(())
}

/// One MCP tool call in the form every client's payload is reduced to.
pub(crate) struct Call {
    /// The tool's name within its server.
    pub(crate) tool: String,
    pub(crate) arguments: Value,
    /// The result as the client handed it over; absent when the call failed.
    pub(crate) response: Option<Box<RawValue>>,
    saved: Option<Saved>,
    /// When the answer arrived here; recording it can wait for another search.
    answered_at: String,
}

impl Call {
    /// Whether the call names the search tool or the hosted server's gateway to it.
    pub(crate) fn may_be_search(&self) -> bool {
        self.tool == SEARCH_TOOL
            || (self.tool == "execute_tool" && self.arguments["name"] == SEARCH_TOOL)
    }
    /// A call seen on the server's own connection: `result` is the MCP result object, absent
    /// when the server answered with an error.
    pub(crate) fn on_connection(
        tool: String,
        arguments: Value,
        result: Option<Box<RawValue>>,
    ) -> Self {
        Self {
            tool,
            arguments,
            response: result,
            saved: None,
            answered_at: discovery::timestamp(),
        }
    }
}

/// How a client reports a result it moved into a file instead of handing it over.
struct Saved {
    /// How the notice that replaces the result begins.
    notice: &'static str,
    /// The text that precedes the file's path.
    before_path: &'static str,
    /// The only directory such a file is read from.
    directory: PathBuf,
    /// Text the file's name must contain.
    name: &'static str,
}

/// The server's name as the client spells it in tool names. Codex writes a configured
/// name's hyphens as underscores, so `cs-mcp` and `cs_mcp` name the same server there.
fn codex_server(client: Client, server: &str) -> String {
    if client == Client::Codex {
        server.replace('-', "_")
    } else {
        server.into()
    }
}

fn raw_response(payload: &[u8], path: &[&str]) -> Option<Box<RawValue>> {
    let mut value = serde_json::from_slice::<&RawValue>(payload).ok()?;
    for key in path {
        value = if value.get().starts_with('[') {
            let items: Vec<&RawValue> = serde_json::from_str(value.get()).ok()?;
            *items.get(key.parse::<usize>().ok()?)?
        } else {
            let fields: BTreeMap<String, &RawValue> = serde_json::from_str(value.get()).ok()?;
            *fields.get(*key)?
        };
    }
    Some(value.to_owned())
}

fn call(hook: &Value, payload: Option<&[u8]>, server: &str, client: Client) -> Option<Call> {
    let server = codex_server(client, server);
    let server = server.as_str();
    let text = |name: &str| hook[name].as_str();
    // Some clients hand over arguments or results as JSON text.
    let parsed = |value: &Value| match value {
        Value::String(text) => serde_json::from_str(text).unwrap_or_else(|_| value.clone()),
        value => value.clone(),
    };
    let response = |path: &[&str]| raw_response(payload?, path);
    let parsed_response = |path: &[&str]| {
        let value = response(path)?;
        let nested = serde_json::from_str::<String>(value.get())
            .ok()
            .and_then(|text| serde_json::from_str::<Box<RawValue>>(&text).ok());
        Some(nested.unwrap_or(value))
    };
    let answered_at = discovery::timestamp();
    // The tool's own name, when `name` places it on this server.
    let on_server = |name: &str, before: &str, after: &str| {
        name.strip_prefix(before)?
            .strip_prefix(server)?
            .strip_prefix(after)
            .map(str::to_owned)
    };
    Some(match client {
        Client::ClaudeCode | Client::Codex | Client::Generic => Call {
            tool: on_server(text("tool_name")?, "mcp__", "__")?,
            arguments: hook["tool_input"].clone(),
            // Claude Code reports a failed call as a different event without a result.
            response: if text("hook_event_name") == Some("PostToolUseFailure") {
                None
            } else {
                response(&["tool_response"])
            },
            saved: text("transcript_path")
                .filter(|_| client == Client::ClaudeCode)
                .map(|transcript| Saved {
                    notice: "Error: result",
                    before_path: "Output has been saved to ",
                    directory: Path::new(transcript)
                        .with_extension("")
                        .join("tool-results"),
                    name: "",
                }),
            answered_at,
        },
        Client::Cline => {
            // The command-line client sends `tool_result`; the editor extension `postToolUse`.
            let (name, arguments, failed, output) = match &hook["tool_result"] {
                Value::Null => {
                    let legacy = &hook["postToolUse"];
                    (
                        &legacy["toolName"],
                        &legacy["parameters"],
                        legacy["success"] == false,
                        ["postToolUse", "result"],
                    )
                }
                record => (
                    &record["name"],
                    &record["input"],
                    !record["error"].is_null(),
                    ["tool_result", "output"],
                ),
            };
            Call {
                tool: on_server(name.as_str()?, "", "__")?,
                arguments: arguments.clone(),
                response: if failed {
                    None
                } else {
                    parsed_response(&output)
                },
                saved: None,
                answered_at,
            }
        }
        Client::CopilotApp | Client::CopilotCli | Client::CopilotVscode => Call {
            tool: on_server(text("toolName")?, "", "-")?,
            arguments: parsed(&hook["toolArgs"]),
            // A failed call carries `error` in place of a result.
            response: hook["toolResult"]["textResultForLlm"]
                .as_str()
                .and_then(|_| response(&["toolResult", "textResultForLlm"])),
            saved: Some(Saved {
                notice: "Output too large to read at once",
                before_path: "Saved to: ",
                directory: std::env::temp_dir(),
                name: "-copilot-tool-output-",
            }),
            answered_at,
        },
        Client::Cursor => Call {
            tool: text("tool_name")
                .filter(|_| text("mcp_server_name") == Some(server))?
                .into(),
            arguments: parsed(&hook["tool_input"]),
            response: parsed_response(&["result_json"]),
            saved: None,
            answered_at,
        },
        Client::GeminiCli => {
            let context = &hook["mcp_context"];
            Call {
                tool: context["tool_name"]
                    .as_str()
                    .filter(|_| context["server_name"] == server)?
                    .into(),
                arguments: hook["tool_input"].clone(),
                // `returnDisplay` holds the result text without the wrapper added for the model.
                response: if hook["tool_response"]["error"].is_null() {
                    response(&["tool_response", "returnDisplay"])
                } else {
                    None
                },
                saved: None,
                answered_at,
            }
        }
        Client::Kiro => {
            let name = text("tool_name")?;
            Call {
                tool: on_server(name, "mcp_", "_").or_else(|| on_server(name, "@", "/"))?,
                arguments: hook["tool_input"].clone(),
                response: if hook["tool_response"]["success"] == false
                    || !hook["tool_response"]["result"].is_array()
                {
                    None
                } else {
                    response(&["tool_response", "result", "0"])
                },
                saved: None,
                answered_at,
            }
        }
        Client::QwenCode => Call {
            tool: on_server(text("tool_name")?, "mcp__", "__")?,
            arguments: hook["tool_input"].clone(),
            response: if text("hook_event_name") == Some("PostToolUseFailure") {
                None
            } else {
                response(&["tool_response", "returnDisplay"]).map(without_saved_note)
            },
            saved: None,
            answered_at,
        },
    })
}

/// Qwen Code hands over a long result in full and adds where it also saved it. A line break
/// inside a JSON result is escaped, so the note cannot be part of one.
fn without_saved_note(display: Box<RawValue>) -> Box<RawValue> {
    let result = serde_json::from_str::<String>(display.get())
        .ok()
        .and_then(|text| {
            let (result, _) = text.rsplit_once("\nOutput too long and was saved to:\n")?;
            serde_json::value::to_raw_value(result).ok()
        });
    result.unwrap_or(display)
}

fn search_arguments(call: &Call) -> Option<&Value> {
    match call.tool.as_str() {
        SEARCH_TOOL => Some(&call.arguments),
        // The hosted server runs its tools through one gateway tool.
        "execute_tool" if call.arguments["name"] == SEARCH_TOOL => {
            Some(&call.arguments["arguments"])
        }
        _ => None,
    }
}

fn search(call: Call) -> Option<Search> {
    let arguments = search_arguments(&call)?;
    let text = |name: &str| arguments[name].as_str().map(str::to_owned);
    Some(Search {
        repository: text("repository").unwrap_or_else(|| DEFAULT_REPOSITORY.into()),
        query: text("query_string")?,
        start: text("start")?,
        end: text("end"),
        body: body(&call),
        answered_at: call.answered_at.clone(),
        // A gateway call that passes anything else is not the search a probe asked for.
        arguments: (call.tool == SEARCH_TOOL
            || call
                .arguments
                .as_object()
                .is_some_and(|outer| outer.len() == 2))
        .then(|| arguments.clone()),
    })
}

/// The bytes `mcp::normalize` judges: the result text, or the whole MCP result object so that
/// its error flag and structured copy are checked with it.
fn body(call: &Call) -> Option<Vec<u8>> {
    let raw = call.response.as_deref()?.get();
    match raw.as_bytes().first()? {
        b'"' => {
            let text = serde_json::from_str::<String>(raw).ok()?;
            match &call.saved {
                Some(saved) if text.starts_with(saved.notice) => {
                    let (_, rest) = text.split_once(saved.before_path)?;
                    let path = Path::new(rest.lines().next()?.trim_end_matches('.'));
                    (path.parent() == Some(&saved.directory)
                        && path.file_name()?.to_string_lossy().contains(saved.name))
                    .then(|| saved_result(path))
                    .flatten()
                }
                _ => Some(text.into_bytes()),
            }
        }
        // A bare content list is the MCP result object without its wrapper.
        b'[' => Some(format!(r#"{{"content":{raw}}}"#).into_bytes()),
        b'{' => Some(raw.as_bytes().to_vec()),
        _ => None,
    }
}

fn saved_result(path: &Path) -> Option<Vec<u8>> {
    let limit = mcp::MAX_RESULT_BYTES as u64;
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_failed_import_removes_copies_only_when_the_state_holds_no_observation_of_them() {
        let root =
            std::env::temp_dir().join(format!("cqlmatic-capture-unit-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = root.join("workflow/state.json");
        let environment: EnvironmentId = serde_json::from_value(json!({
            "cloud": "us1", "tenant": "00000000000000000000000000000000", "view": "third-party"
        }))
        .unwrap();
        let confirm = serde_json::from_value(json!({
            "kind": "confirm-target", "environment": environment, "scope": "selected-sources",
            "context": "Synthetic capture target", "expected_sources": [{"type": "synthetic"}]
        }))
        .unwrap();
        apply(&path, confirm).unwrap();
        let state = inventory_cli::load_existing(&path).unwrap().unwrap();
        let directory = root.join("workflow/state.json.captures");
        setup_cli::protect_directory(&directory).unwrap();
        let search = Search {
            repository: "third-party".into(),
            query: "#type=synthetic | head(5)".into(),
            start: "2026-01-01T00:00:00Z".into(),
            end: Some("2026-01-01T01:00:00Z".into()),
            body: Some(br#"{"result":[{"user":"ann"}]}"#.to_vec()),
            arguments: None,
            answered_at: discovery::timestamp(),
        };
        assert_eq!(
            observe(&path, &directory, &state, &environment, search, &mut None),
            "recorded"
        );
        // A capture is its own category: no imported observation, no change to the evidence
        // that reconciliation commits to.
        let mut after = inventory_cli::load_existing(&path).unwrap().unwrap();
        assert!(after.query_observations.is_empty());
        assert_eq!(
            after.evidence_digest().unwrap(),
            state.evidence_digest().unwrap()
        );
        let saved = after.captured_observations.remove(0);
        let copies = fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        let copies = copies.iter().map(PathBuf::as_path).collect::<Vec<_>>();
        assert_eq!(copies.len(), 2);
        let settle = |retrieved_at: &str| {
            after_failed_import(
                &path,
                &directory,
                retrieved_at,
                &saved.result_sha256,
                &copies,
            )
        };

        // The import reported an error after the state had been replaced.
        assert_eq!(settle(&saved.retrieved_at), "recorded");
        assert!(copies.iter().all(|copy| copy.exists()));

        // A state that cannot be read leaves the answer unknown.
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, b"{").unwrap();
        assert_eq!(settle("2026-01-01T02:00:00Z"), "not-recorded");
        assert!(copies.iter().all(|copy| copy.exists()));

        // The state holds no observation of these copies.
        fs::write(&path, bytes).unwrap();
        assert_eq!(settle("2026-01-01T02:00:00Z"), "not-recorded");
        assert!(copies.iter().all(|copy| !copy.exists()));
        fs::remove_dir_all(root).unwrap();
    }
}
