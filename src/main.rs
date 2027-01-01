#![deny(unsafe_code)]
mod capture_cli;
mod check_brief;
mod inspect_paging;
mod inventory_cli;
mod pass_through_cli;
mod setup_cli;
mod skill_cli;
mod terminal;
use clap::{Args, Parser, Subcommand, ValueEnum};
use cqlmatic::{
    app,
    assess::{self, AssessOutcome, AssessRequest, AssessResult},
    catalog,
    contracts::*,
    discovery,
    environment::{self, Pack},
    inventory::{self, DiscoveryMode, InventoryHint, InventoryState, UnverifiedFieldLead},
    mcp, network, sha256_hex, storage, value_shapes,
};
use inventory_cli::default_inventory::Selected;
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, BufRead, IsTerminal, Read, Write},
    path::{Component, Path, PathBuf},
    process::ExitCode,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

#[derive(Parser)]
#[command(
    name = "cqlmatic",
    version,
    about = "Generate, validate, and lint CrowdStrike CQL locally.",
    long_about = "A native, deterministic CQL toolkit. Generation, checking, catalog lookup and pack inspection are offline. Discovery executes bounded authenticated searches only with --execute. No internal model calls."
)]
struct Cli {
    #[arg(
        long,
        value_enum,
        help = "Print a bundled machine-readable contract and exit"
    )]
    schema: Option<Schema>,
    #[command(subcommand)]
    command: Option<Command>,
}
#[derive(Clone, Copy, ValueEnum)]
enum Schema {
    Generate,
    Check,
    Pack,
    Discovery,
    Result,
    Assess,
    Setup,
    Inventory,
    Status,
}
#[derive(Clone, Copy, ValueEnum)]
enum Standard {
    Cps,
    Ecs,
}
#[derive(Subcommand)]
enum Command {
    /// Configure a supported MCP client through a resumable local setup flow.
    Setup(setup_cli::SetupArgs),
    /// Show the offline environment discovery checklist and next actions.
    Status(inventory_cli::StatusArgs),
    /// Generate through a recipe, typed plan, or bounded English request.
    Generate(GenerateArgs),
    /// Validate and lint existing CQL within the bundled coverage profile.
    Check(CheckArgs),
    /// Assess a saved MCP search result offline (exit 0 no findings, 1 advisory/inconclusive, 2 error).
    Assess(AssessArgs),
    /// Retrieve focused knowledge, function contracts, recipes, and coverage.
    Catalog(CatalogArgs),
    /// Import, inspect, or explicitly discover an environment pack.
    Env {
        #[command(subcommand)]
        command: EnvCommand,
    },
    /// Install the bundled agent skill for a supported client.
    Skill {
        #[command(subcommand)]
        command: skill_cli::SkillCommand,
    },
}
#[derive(Args)]
struct Common {
    #[arg(
        long,
        help = "Caller-attested current authorization-context ID for exact capability evidence; never inferred from CID"
    )]
    execution_context_id: Option<String>,
    #[arg(long, help = "Emit compact structured results")]
    json: bool,
    #[arg(
        long,
        help = "Read one versioned request per stdin line; continue on record errors"
    )]
    jsonl: bool,
    #[arg(
        long,
        help = "Optional local environment snapshot; never triggers discovery"
    )]
    pack: Option<PathBuf>,
    #[arg(
        long,
        value_name = "FILE",
        help = "Saved inventory state; defaults to the local inventory state"
    )]
    inventory_state: Option<PathBuf>,
    #[arg(
        long,
        help = "Require current observed pack evidence for source fields"
    )]
    require_observed: bool,
    #[arg(
        long,
        help = "Accept positive current partial source/field observations with a coverage warning"
    )]
    accept_partial_coverage: bool,
    #[arg(
        long,
        help = "Return exit 1 for advisory warnings as well as unsuccessful checks"
    )]
    fail_on_warning: bool,
    #[arg(
        long,
        help = "Accept mixed record kinds with an ambiguity warning instead of requiring context"
    )]
    accept_mixed_record_kinds: bool,
}
#[derive(Args)]
struct GenerateArgs {
    #[command(flatten)]
    common: Common,
    #[arg(
        long,
        value_name = "FILE",
        help = "Full v1 GenerateRequest JSON; '-' reads stdin"
    )]
    request: Option<PathBuf>,
    #[arg(long, value_name = "FILE", help = "Typed Plan JSON; '-' reads stdin")]
    plan: Option<PathBuf>,
    #[arg(long, help = "Recipe ID; use catalog --recipes for choices")]
    recipe: Option<String>,
    #[arg(
        long,
        value_name = "FILE",
        help = "Recipe parameter JSON, used with --recipe"
    )]
    params: Option<PathBuf>,
    #[arg(
        long,
        help = "Bounded English; quote values and consume the full request"
    )]
    intent: Option<String>,
    #[arg(long, help = "Literal repository selector for --intent")]
    repo: Option<String>,
    #[arg(long = "type", help = "Literal #type selector for --intent")]
    type_: Option<String>,
    #[arg(long, help = "Literal #event_simpleName selector for --intent")]
    event: Option<String>,
}
#[derive(Args)]
struct CheckArgs {
    #[command(flatten)]
    common: Common,
    #[arg(
        long,
        help = "Emit compact JSON check output with bounded shared notices and no tenant identifier; requires --json or --jsonl"
    )]
    brief: bool,
    #[arg(
        value_name = "QUERY",
        help = "CQL text, or '-' to read stdin; in Windows PowerShell, put the query into a file and use --file"
    )]
    query: Option<String>,
    #[arg(long, value_name = "FILE", help = "Read CQL from a file")]
    file: Option<PathBuf>,
    #[arg(long, value_name = "FILE", help = "Read a full v1 CheckRequest JSON")]
    request: Option<PathBuf>,
    #[arg(
        long,
        value_name = "NAME=VALUE",
        conflicts_with_all = ["request", "jsonl"],
        help = "Supply a text value for a query parameter. Repeat for each name."
    )]
    param: Vec<String>,
}
#[derive(Args)]
struct AssessArgs {
    #[arg(long, help = "Emit compact structured results")]
    json: bool,
    #[arg(
        long,
        help = "Read one v1 AssessRequest per stdin line; continue on record errors"
    )]
    jsonl: bool,
    #[arg(
        long,
        help = "Optional local environment snapshot; never triggers discovery"
    )]
    pack: Option<PathBuf>,
    #[arg(
        long,
        value_name = "FILE",
        help = "Saved inventory state; defaults to the local inventory state"
    )]
    inventory_state: Option<PathBuf>,
    #[arg(long, value_name = "FILE", help = "Full v1 AssessRequest JSON")]
    request: Option<PathBuf>,
    #[arg(
        long,
        value_name = "FILE",
        help = "Read the assessed CQL query from a file"
    )]
    query_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "FILE",
        help = "Read the saved MCP search result JSON"
    )]
    result: Option<PathBuf>,
}
/// `--json` for a command whose output is always JSON, so nothing reads it.
#[derive(Args, Default)]
struct AlwaysJson {
    #[arg(long = "json", help = "Changes nothing: the output is always JSON")]
    _json: bool,
}
const MAX_CATALOG_LIMIT: u32 = 250;

#[derive(Args)]
struct CatalogArgs {
    #[arg(default_value = "", help = "Record ID or search text")]
    term: String,
    #[arg(long)]
    functions: bool,
    #[arg(long)]
    recipes: bool,
    #[arg(long)]
    profile: bool,
    #[arg(
        long,
        value_enum,
        help = "Find standard field names; these are predictions, not tenant observations"
    )]
    standard: Option<Standard>,
    #[arg(
        long,
        help = "Include full knowledge records instead of the compact index"
    )]
    full: bool,
    #[arg(long, default_value_t = 10,
        value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_CATALOG_LIMIT)))]
    limit: u32,
    #[command(flatten)]
    _json: AlwaysJson,
}
#[derive(Subcommand)]
enum EnvCommand {
    /// Build and reconcile the environment reference map with explicit evidence.
    Inventory(inventory_cli::InventoryArgs),
    /// Record inventory evidence from stdin or install the client hook.
    Capture(capture_cli::CaptureArgs),
    /// Run an MCP server command, pass its messages through, and record finished searches.
    PassThrough(pass_through_cli::PassThroughArgs),
    /// Derive a local API-client account binding without authenticating or exposing keys.
    Identity {
        #[arg(long, value_parser = parse_cloud)]
        cloud: Cloud,
        #[arg(long)]
        view: String,
        #[arg(long)]
        credentials_file: Option<PathBuf>,
        #[command(flatten)]
        _json: AlwaysJson,
    },
    /// Read a snapshot, never credentials or the network.
    #[command(
        after_help = "Examples:\n  cqlmatic env inspect --summary\n  cqlmatic env inspect --source <id> --limit 100 --offset 0\n  cqlmatic env inspect --source <id> --full\n\nCompact filtered views (--source / --field) return 1-100 fields per page under fields[]/values[] with stable ordering, source_pack_digest, next_offset, and continuation (pass --offset N --continuation TOKEN to continue on the same snapshot and filters).\nFiltered --full (for example `cqlmatic env inspect --source <id> --full`) returns all matching records without the 100-field limit in the pack layout under data.sources, data.fields, data.values, data.provenance, and data.annotations with filtered: true, source_pack_digest, and no content_digest."
    )]
    Inspect {
        #[arg(
            conflicts_with = "state",
            help = "Pack snapshot; without it, the active pack of the saved inventory"
        )]
        file: Option<PathBuf>,
        #[arg(
            long,
            value_name = "FILE",
            help = "Inventory state whose active pack to read; defaults to the local inventory state"
        )]
        state: Option<PathBuf>,
        #[arg(
            long,
            help = "Emit compact source and count overview; use detail flags to narrow"
        )]
        summary: bool,
        #[arg(
            long,
            help = "Emit all matching records without the 100-field limit (pack layout under data.*, not compact fields[]/values[]); e.g. env inspect --source <id> --full"
        )]
        full: bool,
        #[arg(
            long,
            help = "Filter fields by path substring, ignoring ASCII letter case; a leading # selects tags; returns compact paged fields[]/values[] unless --full is set"
        )]
        field: Option<String>,
        #[arg(
            long,
            help = "Filter by exact source ID, display name, or repository selector; combine with --full for all fields of a wide source"
        )]
        source: Option<String>,
        #[arg(
            long,
            default_value_t = 20,
            value_parser = inspect_paging::parse_limit,
            help = "Page size (1-100) for compact filtered output; page further with --offset/--continuation or use --source <id> --full"
        )]
        limit: u32,
        #[arg(
            long,
            help = "Zero-based field offset for compact filtered paging; values > 0 require --continuation TOKEN from the previous page"
        )]
        offset: Option<usize>,
        #[arg(
            long,
            value_name = "TOKEN",
            help = "Continuation token from the previous filtered page, binding the same snapshot digest and filters"
        )]
        continuation: Option<String>,
        #[command(flatten)]
        _json: AlwaysJson,
    },
    /// Validate and import native JSON or pinned legacy JSONL; source files are untouched.
    Import {
        #[arg(long)]
        from: PathBuf,
        #[arg(long, required_unless_present_any = ["check", "repair_out"], conflicts_with_all = ["check", "repair_out"])]
        out: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["out", "repair_out", "replace"], help = "Validate read-only and emit bounded JSON diagnostics; creates no files or locks")]
        check: bool,
        #[arg(long, value_name = "DIR", conflicts_with_all = ["out", "check", "replace"], help = "Write a strictly validated review copy and protected repair manifest in a fresh disjoint directory")]
        repair_out: Option<PathBuf>,
        #[arg(long, value_parser = ["preserve"], conflicts_with = "out", help = "Preserve reviewed unknown properties in a private receipt outside the evidence pack; requires --repair-out or --check")]
        unknown_properties: Option<String>,
        #[arg(
            long,
            value_name = "PATH",
            requires = "unknown_properties",
            help = "Explicitly approve one exact unknown path reported by --check; repeat for every path"
        )]
        unknown_property: Vec<String>,
        #[arg(long, help = "EnvironmentId JSON; required for legacy input")]
        environment: Option<PathBuf>,
        #[arg(
            long,
            requires = "out",
            help = "Explicitly replace an existing output snapshot"
        )]
        replace: bool,
        #[command(flatten)]
        _json: AlwaysJson,
    },
    /// Print a plan, run API searches with --execute, or relay MCP probes with --mcp (exit 3 while pending).
    Discover {
        /// Check flagged source literals against this inventory's imported census and current review receipt.
        #[arg(long)]
        inventory_state: Option<PathBuf>,
        #[arg(long)]
        request: Option<PathBuf>,
        #[arg(long)]
        execute: bool,
        #[arg(
            long,
            help = "Credential-free agent-relayed discovery; exit 3 needs probes or activation retry"
        )]
        mcp: bool,
        #[arg(
            long,
            help = "New state path at init, existing state path at subsequent steps"
        )]
        state: Option<PathBuf>,
        #[arg(
            long = "answer",
            value_name = "PROBE_ID=FILE",
            help = "Saved MCP tool result for an emitted probe; repeatable"
        )]
        answers: Vec<String>,
        #[arg(
            long,
            help = "Cancel queued discovery work and retain a resumable checkpoint"
        )]
        cancel: bool,
        #[arg(
            long,
            help = "Resume a safely paused discovery without resetting its budgets"
        )]
        resume: bool,
        #[arg(
            long,
            value_name = "SECONDS",
            requires = "resume",
            value_parser = clap::value_parser!(u64).range(1..=3600),
            help = "Give a resumed --mcp run this much time from now on (1 to 3600)"
        )]
        max_seconds: Option<u64>,
        #[arg(
            long,
            value_name = "PROBE_ID",
            help = "Durably reserve an MCP probe before its host call"
        )]
        dispatch: Option<String>,
        #[arg(
            long,
            value_name = "PROBE_ID=FILE",
            help = "Import bound host terminal cleanup evidence for a cancelled MCP attempt"
        )]
        settle_cancelled: Option<String>,
        #[arg(
            long,
            help = "Print redacted cleanup status for a saved native --execute --state checkpoint"
        )]
        cleanup_status: bool,
        #[arg(
            long,
            conflicts_with = "no_audit_correlation",
            help = "Tag new saved native job queries for audit lookup (the default)"
        )]
        audit_correlation: bool,
        #[arg(long, help = "Send saved native job queries without the audit tag")]
        no_audit_correlation: bool,
        #[arg(
            long,
            value_name = "PATH",
            help = "Write a protected local lookup record for a pending native attempt with no saved job ID"
        )]
        write_lookup: Option<PathBuf>,
        #[arg(
            long,
            value_name = "FILE",
            help = "Settle a pending native attempt without a saved job ID using positively correlated provider evidence"
        )]
        settle_native: Option<PathBuf>,
        #[arg(long)]
        pack: Option<PathBuf>,
        #[arg(long)]
        credentials_file: Option<PathBuf>,
        #[arg(
            long,
            help = "New protected local receipt path, required with --execute"
        )]
        receipt: Option<PathBuf>,
        #[command(flatten)]
        _json: AlwaysJson,
    },
    /// Read parser metadata using the explicit environment; additional parser-read scope may be needed.
    Parsers {
        #[arg(long)]
        environment: PathBuf,
        #[arg(long)]
        credentials_file: Option<PathBuf>,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        template: bool,
        #[arg(long, default_value_t = 0)]
        offset: u32,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[command(flatten)]
        _json: AlwaysJson,
    },
}

fn input_error(message: &str) -> Diagnostic {
    Diagnostic::error("CLI_INPUT", message)
}
fn parse_cloud(s: &str) -> Result<Cloud, String> {
    Cloud::parse_name(s).ok_or_else(|| format!("Choose one of {}.", Cloud::names()))
}
fn bytes(path: &Path, limit: usize) -> Result<Vec<u8>, Diagnostic> {
    if path == Path::new("-") {
        let mut bytes = Vec::new();
        io::stdin()
            .lock()
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| input_error("Cannot read stdin."))?;
        if bytes.len() > limit {
            return Err(input_error("Input byte budget exceeded."));
        }
        storage::text_input(&bytes).map(<[u8]>::to_vec)
    } else {
        storage::read_text(path, limit as u64)
    }
}
fn json_file<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, Diagnostic> {
    serde_json::from_slice(&bytes(path, MAX_REQUEST_BYTES)?)
        .map_err(|e| Diagnostic::error("REQUEST_JSON", format!("Invalid request: {e}")))
}
/// PowerShell reads what a program prints in the console's code page, which changes every letter
/// outside ASCII. A person at a terminal still sees the letters.
pub(crate) fn escapes_json(output: &impl IsTerminal) -> bool {
    cfg!(windows) && !output.is_terminal()
}
/// Passes JSON text on, with `\u` escapes for the characters that nobody can see and, when `escape`
/// is set, for all characters outside ASCII.
pub(crate) struct JsonText<W> {
    pub out: W,
    pub escape: bool,
}
impl<W: Write> Write for JsonText<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.iter().all(|b| b.is_ascii() && *b != 0x7f) {
            self.out.write_all(bytes)?;
        } else {
            // serde_json hands over whole characters.
            let text = std::str::from_utf8(bytes).map_err(io::Error::other)?;
            let hidden = |c| cqlmatic::language::ast::unreadable_character(c).is_some();
            let text =
                capture_cli::escaped_text(text, |c| self.escape && !c.is_ascii() || hidden(c));
            self.out.write_all(text.as_bytes())?;
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}
pub(crate) fn json_stdout() -> JsonText<io::StdoutLock<'static>> {
    let out = io::stdout().lock();
    let escape = escapes_json(&out);
    JsonText { out, escape }
}
fn json_stderr(text: &str) {
    let out = io::stderr().lock();
    let escape = escapes_json(&out);
    let _ = writeln!(JsonText { out, escape }, "{text}");
}
/// A pipe whose reader ended, such as `head` or a command that is not installed, gets its own text.
fn output_error(kind: Option<io::ErrorKind>, text: &str) -> Diagnostic {
    let text = match kind {
        Some(io::ErrorKind::BrokenPipe) => {
            "The command after the pipe stopped reading, so this output is cut. To see all of it, run cqlmatic without that command."
        }
        _ => text,
    };
    Diagnostic::error("OUTPUT_IO", text)
}
fn output(value: &impl serde::Serialize, pretty: bool) -> Result<(), Diagnostic> {
    let mut out = json_stdout();
    if pretty {
        serde_json::to_writer_pretty(&mut out, value)
    } else {
        serde_json::to_writer(&mut out, value)
    }
    .map_err(|error| output_error(error.io_error_kind(), "Cannot write structured output."))?;
    out.write_all(b"\n")
        .and_then(|_| out.flush())
        .map_err(|error| output_error(Some(error.kind()), "Cannot finish structured output."))
}
fn human(text: &str) -> String {
    let mut safe = String::new();
    for c in text.chars() {
        if c.is_control() {
            safe.extend(c.escape_default());
        } else {
            safe.push(c);
        }
    }
    safe
}
/// The same for a message about a query: a character that nobody can see is written as the escape
/// that a query takes.
fn about_query(text: &str) -> String {
    cqlmatic::language::ast::visible(&human(text))
}
fn line(text: &str) -> Result<(), Diagnostic> {
    let mut out = io::stdout().lock();
    writeln!(out, "{text}")
        .and_then(|_| out.flush())
        .map_err(|error| output_error(Some(error.kind()), "Cannot write output."))
}
fn persist_discovery(file: std::fs::File, report: &mut discovery::DiscoverReport) {
    if let Err(d) = storage::finish_receipt(file, report) {
        report.status = "error".into();
        report.diagnostics.push(d);
    }
}
fn import_report(path: &Path, pack_id: &str, error: Option<&Diagnostic>) -> Value {
    match error {
        None => {
            json!({"status":"imported","path":path,"pack_id":pack_id,"source_files_modified":false})
        }
        Some(d) => {
            json!({"status":"error","path":path,"pack_id":pack_id,"source_files_modified":false,"active_pack_updated":true,"durability_confirmed":false,"diagnostics":[d]})
        }
    }
}
fn import_commit_result(
    path: &Path,
    pack_id: &str,
    committed: Result<(), Diagnostic>,
) -> Result<(Value, i32), Diagnostic> {
    match committed {
        Ok(()) => Ok((import_report(path, pack_id, None), 0)),
        Err(d) if d.code == "PACK_DURABILITY" => Ok((import_report(path, pack_id, Some(&d)), 2)),
        Err(d) => Err(d),
    }
}
fn reserved_preflight<T>(
    file: std::fs::File,
    path: &Path,
    preflight: impl FnOnce() -> Result<T, Diagnostic>,
) -> Result<(std::fs::File, T), Diagnostic> {
    match preflight() {
        Ok(value) => Ok((file, value)),
        Err(d) => {
            drop(file);
            #[expect(
                clippy::disallowed_methods,
                reason = "Discovery reserved this empty receipt and preflight failed before any run began."
            )]
            std::fs::remove_file(path).map_err(|_| {
                Diagnostic::error(
                    "LOCAL_IO",
                    "Cannot remove empty receipt after discovery preflight failure.",
                )
            })?;
            Err(d)
        }
    }
}
fn emit_analysis(a: &Analysis, common: &Common, generated: bool) -> Result<i32, Diagnostic> {
    if common.json || common.jsonl {
        output(a, false)?;
    } else {
        if let Some(query) = &a.query {
            line(query)?;
        } else if !generated {
            line(&format!(
                "{} ({})",
                match a.outcome {
                    Outcome::Ready => "accepted",
                    Outcome::NeedsContext => "needs context",
                    Outcome::NeedsFix => "needs fix",
                    Outcome::Unsupported => "unsupported",
                    Outcome::Invalid => "invalid",
                    Outcome::Error => "error",
                },
                a.validation.profile_id
            ))?;
        }
        for d in &a.diagnostics {
            let text = format!("{}: {}", human(&d.code), about_query(&d.message));
            (if d.severity == Severity::Warning {
                terminal::warning_stderr(&text)
            } else {
                writeln!(io::stderr().lock(), "{text}")
            })
            .map_err(|_| Diagnostic::error("OUTPUT_IO", "Cannot write diagnostics."))?;
        }
        if let Some(dates) = app::map_dates(&a.grounding) {
            writeln!(io::stderr().lock(), "map dates: {}", about_query(&dates))
                .map_err(|_| Diagnostic::error("OUTPUT_IO", "Cannot write diagnostics."))?;
        }
        let unchecked = &a.grounding.values_not_compared;
        if !unchecked.is_empty() {
            let mut fields = unchecked
                .iter()
                .take(5)
                .map(|field| cqlmatic::language::ast::field(field))
                .collect::<Vec<_>>()
                .join(", ");
            if unchecked.len() > 5 {
                fields.push_str(&format!(" and {} more", unchecked.len() - 5));
            }
            writeln!(
                io::stderr().lock(),
                "No sampled values to compare for {}.",
                human(&fields)
            )
            .map_err(|_| Diagnostic::error("OUTPUT_IO", "Cannot write diagnostics."))?;
        }
        for (label, fields) in [
            ("missing context", &a.grounding.missing),
            ("historical evidence", &a.grounding.stale),
        ] {
            for f in fields {
                writeln!(
                    io::stderr().lock(),
                    "{label}: {}{}",
                    about_query(f),
                    a.grounding
                        .basis
                        .get(f)
                        .map(|basis| format!(": {}", human(basis)))
                        .unwrap_or_default()
                )
                .map_err(|_| Diagnostic::error("OUTPUT_IO", "Cannot write diagnostics."))?;
            }
        }
        for f in &a.grounding.conflicting {
            writeln!(
                io::stderr().lock(),
                "conflicting context: {}",
                about_query(f)
            )
            .map_err(|_| Diagnostic::error("OUTPUT_IO", "Cannot write diagnostics."))?;
        }
    }
    Ok(a.exit_code(common.fail_on_warning))
}
fn context(mut c: Context, common: &Common) -> Context {
    if let Some(context) = &common.execution_context_id {
        c.execution_context_id = Some(context.clone());
    }
    c.require_observed |= common.require_observed;
    c.accept_mixed_record_kinds |= common.accept_mixed_record_kinds;
    c.accept_partial_coverage |= common.accept_partial_coverage;
    c
}
fn pack(common: &Common) -> Result<Option<Pack>, Diagnostic> {
    common.pack.as_deref().map(storage::read_pack).transpose()
}

struct SavedInventory {
    selected: Selected,
    state: InventoryState,
    active_pack: Option<Pack>,
}

impl SavedInventory {
    fn mode_name(&self) -> &'static str {
        match self.state.discovery_mode {
            DiscoveryMode::Full => "Full",
            DiscoveryMode::Quick => "Quick",
        }
    }
}

/// The inventory that grounds a request, if there is one.
fn find_inventory(named: Option<&Path>) -> Result<Option<Selected>, Diagnostic> {
    let path = if let Some(path) = named {
        std::path::absolute(path)
            .map_err(|_| input_error("Cannot resolve inventory state path."))?
    } else {
        // With no place to look for a default inventory, there is none.
        match inventory_cli::default_state_path() {
            Ok(path) => path,
            Err(_) => return Ok(None),
        }
    };
    inventory_cli::default_inventory::follow(path).map(Some)
}

fn select_inventory(
    named: Option<&Path>,
    context: &mut Context,
    pack: Option<&Pack>,
) -> Result<(Option<SavedInventory>, bool), Diagnostic> {
    match find_inventory(named)? {
        Some(selected) => read_inventory(&selected, named.is_some(), context, pack),
        None => Ok((None, false)),
    }
}

/// `strict` says that the command names the inventory, so it must be there and usable.
fn read_inventory(
    selected: &Selected,
    strict: bool,
    context: &mut Context,
    pack: Option<&Pack>,
) -> Result<(Option<SavedInventory>, bool), Diagnostic> {
    let path = selected.path.as_path();
    if !setup_cli::private_input_exists(path).map_err(|error| selected.explain(error))? {
        return match &selected.replaces {
            Some(location) => Err(selected.missing(location)),
            None if strict => Err(input_error("Selected inventory state does not exist.")),
            None => Ok((None, false)),
        };
    }
    let (selection, active_pack) = inventory_cli::read_with_pack_reload(
        path,
        |data| {
            let mut candidate_context = context.clone();
            let (selection, applied) =
                prepare_inventory_selection(selected, data, strict, &mut candidate_context, pack)?;
            Ok((selection, applied, candidate_context))
        },
        |(selection, _, _)| match selection {
            Some(quick) => load_active_pack(&quick.state),
            None => Ok(None),
        },
    )
    .map_err(|error| selected.explain(error))?;
    let (mut quick, target_applied, candidate_context) = selection;
    if let Some(quick) = &mut quick {
        quick.active_pack = active_pack;
    }
    *context = candidate_context;
    Ok((quick, target_applied))
}

fn prepare_inventory_selection(
    selected: &Selected,
    data: &[u8],
    strict: bool,
    context: &mut Context,
    pack: Option<&Pack>,
) -> Result<(Option<SavedInventory>, bool), Diagnostic> {
    let state = match parse_inventory_state(data) {
        Ok(state) => state,
        Err(d) if !strict && pack.is_some() => {
            return Err(Diagnostic::warning(
                "CQL_QUICK_INVENTORY_IGNORED",
                format!(
                    "Default inventory is invalid and was ignored; the explicit pack was used: {}",
                    d.message
                ),
            ));
        }
        Err(d) => return Err(d),
    };
    if !strict && state.target.is_none() {
        return Ok((None, false));
    }
    if state.active_pack.is_none() && !state.packs.is_empty() {
        return Err(input_error(
            "Inventory has retained packs but no active pack for evidence checks.",
        ));
    }
    if state.target.is_none() {
        if !state.unverified_leads.is_empty()
            || !state.query_observations.is_empty()
            || !state.captured_observations.is_empty()
            || state.scout_plan.is_some()
            || !state.scouting.is_empty()
            || (state.scouting.is_empty() && !state.sources.is_empty())
            || state.sources.iter().any(|source| {
                source.expected || source.review.is_some() || source.binding.is_some()
            })
            || !state.parser_pages.is_empty()
            || !state.parsers.is_empty()
            || !state.parser_exclusions.is_empty()
            || !state.packs.is_empty()
            || !state.discovery_runs.is_empty()
            || !state.parser_runs.is_empty()
            || !state.failures.is_empty()
            || !state.pending_inventory.is_empty()
            || !state.source_metadata.is_empty()
            || !state.refresh_attempts.is_empty()
            || !state.capability_runs.is_empty()
            || state.reconciled_evidence_sha256.is_some()
            || state.reconciled_at.is_some()
        {
            return Err(input_error(
                "Inventory evidence requires a confirmed target.",
            ));
        }
        return Ok((None, false));
    }
    let quick = SavedInventory {
        selected: selected.clone(),
        state,
        active_pack: None,
    };
    let target_applied = apply_inventory_target(context, pack, &quick)?;
    Ok((Some(quick), target_applied))
}

fn read_inventory_state(selected: &Selected) -> Result<InventoryState, Diagnostic> {
    inventory_cli::read_consistent(&selected.path, parse_inventory_state)
        .map_err(|error| selected.explain(error))
}

fn parse_inventory_state(data: &[u8]) -> Result<InventoryState, Diagnostic> {
    let state: InventoryState = serde_json::from_slice(data).map_err(|_| {
        input_error(
            storage::misplaced_file(data, false).unwrap_or("Inventory state is invalid JSON."),
        )
    })?;
    state.validate()?;
    Ok(state)
}

fn load_active_pack(state: &InventoryState) -> Result<Option<Pack>, Diagnostic> {
    load_bound_pack(
        state,
        storage::decode_pack,
        |p| (&p.content_digest, &p.environment, &p.data.sources),
        Pack::bind_selector_review,
    )
}

fn load_bound_pack<T>(
    state: &InventoryState,
    decode: impl FnOnce(&[u8]) -> Result<T, Diagnostic>,
    identity: impl FnOnce(&T) -> (&str, &EnvironmentId, &[Value]),
    bind_review: impl FnOnce(&mut T, BTreeSet<String>),
) -> Result<Option<T>, Diagnostic> {
    if state.active_pack.is_none() && !state.packs.is_empty() {
        return Err(input_error(
            "Inventory has retained packs but no active pack for evidence checks.",
        ));
    }
    state
        .active_pack
        .as_ref()
        .map(|reference| {
            let file = Path::new(&reference.path);
            if !setup_cli::private_input_exists(file)? {
                return Err(input_error("Active inventory pack does not exist."));
            }
            let mut pack = decode(&storage::read_bytes(file, environment::MAX_PACK_BYTES)?)?;
            let (digest, environment, sources) = identity(&pack);
            if digest != reference.content_digest
                || state
                    .target
                    .as_ref()
                    .is_none_or(|target| environment != &target.environment)
            {
                return Err(input_error(
                    "Active pack differs from its protected inventory reference.",
                ));
            }
            let keys = inventory_cli::selectors::confirmed(state, file, digest, sources);
            bind_review(&mut pack, keys);
            Ok(pack)
        })
        .transpose()
}

/// The saved inventory and its active pack, from one consistent read.
fn inventory_active_pack(named: Option<PathBuf>) -> Result<(InventoryState, Pack), Diagnostic> {
    let explicit = named.is_some();
    let selected = inventory_cli::selected_state(named)?;
    let path = selected.path.as_path();
    if !setup_cli::private_input_exists(path).map_err(|error| selected.explain(error))? {
        return Err(input_error(if explicit {
            "Selected inventory state does not exist."
        } else {
            "No saved inventory. Pass a pack FILE or --state FILE."
        }));
    }
    let (state, pack) =
        inventory_cli::read_with_pack_reload(path, parse_inventory_state, load_active_pack)
            .map_err(|error| selected.explain(error))?;
    let pack = pack.ok_or_else(|| {
        input_error(
            "The inventory has no active pack yet. Run `cqlmatic status --json --summary` for the next inventory step, or pass a pack FILE.",
        )
    })?;
    Ok((state, pack))
}

/// Each pack field's value shapes for display: its stored hints, the shapes of its stored
/// values and, with an inventory, the shapes its saved search observations saw on the same
/// field of the same whole source. Hints never change the pack.
fn derived_value_shapes(
    pack: &Pack,
    state: Option<&InventoryState>,
) -> BTreeMap<String, Vec<String>> {
    let mut shapes = BTreeMap::<String, Vec<String>>::new();
    for field in pack
        .data
        .fields
        .iter()
        .filter_map(|record| environment::field(record).ok())
    {
        value_shapes::union(shapes.entry(field.id).or_default(), &field.value_shapes);
    }
    for value in &pack.data.values {
        if !matches!(
            value["value_kind"].as_str(),
            Some("missing" | "null" | "empty")
        ) && let (Some(id), Some(tag)) = (
            value["field_id"].as_str(),
            value.get("value").and_then(value_shapes::classify),
        ) && let Some(entry) = shapes.get_mut(id)
        {
            value_shapes::insert(entry, tag);
        }
    }
    let Some(state) = state else {
        return shapes;
    };
    // Grouped observations carry no value shapes, and repository-only observations never cross
    // into typed pack sources because matching requires the same exact whole-source ID.
    let mut seen = BTreeMap::<(&str, &str, bool), Vec<String>>::new();
    for observation in state
        .query_observations
        .iter()
        .chain(&state.captured_observations)
        .filter(|observation| observation.environment == pack.environment)
    {
        for field in &observation.fields {
            if field.value_shapes.is_empty() {
                continue;
            }
            let (path, is_tag) = environment::measured_field_identity(&field.field);
            let key = environment::field_identity(&observation.source_id, path, is_tag);
            value_shapes::union(seen.entry(key).or_default(), &field.value_shapes);
        }
    }
    // A pack source takes the hints of the inventory source it alone stands for.
    let mut sources = BTreeMap::<String, Vec<&str>>::new();
    for source in &pack.data.sources {
        if let (Some(id), Some(inventory)) = (
            source["id"].as_str(),
            inventory::source_id(&source["selectors"]),
        ) {
            sources.entry(inventory).or_default().push(id);
        }
    }
    let bridge = sources
        .iter()
        .filter(|(_, ids)| ids.len() == 1)
        .map(|(inventory, ids)| (ids[0], inventory.as_str()))
        .collect::<BTreeMap<_, _>>();
    for field in pack
        .data
        .fields
        .iter()
        .filter_map(|record| environment::field(record).ok())
    {
        if let Some(inventory) = bridge.get(field.source_id.as_str())
            && let Some(tags) = seen.get(&environment::field_identity(
                inventory,
                &field.path,
                field.is_tag.unwrap_or(false),
            ))
            && let Some(entry) = shapes.get_mut(&field.id)
        {
            value_shapes::union(entry, tags);
        }
    }
    shapes
}

/// Set each field row's derived hints where they add to its stored ones. Returns whether any did.
fn enrich_fields(fields: &mut [Value], shapes: &BTreeMap<String, Vec<String>>) -> bool {
    let mut enriched = false;
    for record in fields {
        let stored = environment::field(record)
            .map(|field| field.value_shapes)
            .unwrap_or_default();
        if let Some(derived) = record["id"].as_str().and_then(|id| shapes.get(id))
            && *derived != stored
        {
            record["value_shapes"] = json!(derived);
            enriched = true;
        }
    }
    enriched
}

fn save_inventory_hints(
    quick: &SavedInventory,
    leads: Vec<UnverifiedFieldLead>,
    mut hints: Vec<InventoryHint>,
) -> Result<(usize, usize), Diagnostic> {
    let path = quick.selected.path.as_path();
    let parent = path
        .parent()
        .ok_or_else(|| input_error("Quick inventory state needs a parent directory."))?;
    setup_cli::protect_directory(parent)?;
    let writer = storage::Writer::acquire(path)?;
    if !setup_cli::private_input_exists(path)? {
        return Err(input_error(
            "Quick inventory disappeared before leads could be saved.",
        ));
    }
    let mut current = read_inventory_state(&quick.selected)?;
    if current.discovery_mode != quick.state.discovery_mode {
        return Err(input_error(
            "Quick inventory mode changed before leads could be saved.",
        ));
    }
    if current.target.as_ref().map(|target| &target.environment)
        != quick
            .state
            .target
            .as_ref()
            .map(|target| &target.environment)
    {
        return Err(input_error(
            "Quick inventory target changed before leads could be saved.",
        ));
    }
    let active = load_active_pack(&current)?;
    let target = current
        .target
        .as_ref()
        .expect("confirmed inventory")
        .environment
        .clone();
    let added = if current.discovery_mode == DiscoveryMode::Quick {
        current.add_unverified_leads_with_pack(leads, active.as_ref())?
    } else {
        0
    };
    // Query-only field names are filtered against covered evidence and recorded as unverified
    // hints rather than actionable pending work.
    let mut query_field_leads = Vec::new();
    for hint in &mut hints {
        for name in std::mem::take(&mut hint.fields) {
            if !current.field_hint_is_covered(active.as_ref(), &hint.source, &name) {
                query_field_leads.push(UnverifiedFieldLead {
                    source: hint.source.clone(),
                    field: name,
                });
            }
        }
    }
    let hint_leads_added = if query_field_leads.is_empty() {
        0
    } else {
        current.add_unverified_leads_with_pack(query_field_leads, active.as_ref())?
    };
    // A query does not show that a source exists. Beside a map or a recorded review, a source
    // that is missing there can only be a misspelling or wait for a search that returns rows.
    if current.active_pack.is_some() || current.reconciled_at.is_some() {
        hints.clear();
    }
    let (boundary, _checkpoint_guard) = inventory_cli::inventory_capture_boundary(&current);
    let changed = current.record_inventory_hints_with_boundary_and_pack(
        &target,
        hints,
        boundary,
        active.as_ref(),
    )?;
    let notifications = current.inventory_notifications_with_pack(active.as_ref());
    if added == 0 && hint_leads_added == 0 && changed == 0 {
        return Ok((0, notifications.len()));
    }
    if current.schema_version < inventory::STATE_VERSION {
        current.field_evidence_schema_version = Some(current.schema_version);
    }
    current.schema_version = inventory::STATE_VERSION;
    current.updated_at = discovery::timestamp();
    current.validate()?;
    setup_cli::protect_directory(parent)?;
    writer.commit_bytes(
        &serde_json::to_vec_pretty(&current)
            .map_err(|_| input_error("Cannot serialize Quick inventory state."))?,
        inventory::MAX_STATE_BYTES,
    )?;
    Ok((added, notifications.len()))
}

fn inventory_info(code: &str, message: impl Into<String>) -> Diagnostic {
    let mut diagnostic = Diagnostic::error(code, message);
    diagnostic.severity = Severity::Info;
    diagnostic
}

fn apply_inventory_target(
    context: &mut Context,
    pack: Option<&Pack>,
    quick: &SavedInventory,
) -> Result<bool, Diagnostic> {
    let target = &quick
        .state
        .target
        .as_ref()
        .expect("Quick inventory has a confirmed target")
        .environment;
    if context.environment.as_ref().is_some_and(|e| e != target)
        || pack.is_some_and(|pack| &pack.environment != target)
    {
        return Err(Diagnostic::warning(
            "CQL_QUICK_TARGET_MISMATCH",
            "Inventory target differs from the explicit request or pack; no inventory evidence or query leads were applied.",
        ));
    }
    if context.environment.is_none() {
        context.environment = Some(target.clone());
        Ok(true)
    } else {
        Ok(false)
    }
}

fn inventory_result(
    mut result: Analysis,
    quick: Option<&SavedInventory>,
    target_applied: bool,
    capture_leads: bool,
    notice: Option<Diagnostic>,
    query: Option<String>,
) -> Analysis {
    if target_applied && let Some(quick) = quick {
        let target = &quick
            .state
            .target
            .as_ref()
            .expect("Quick inventory has a confirmed target")
            .environment;
        result.diagnostics.push(inventory_info(
            "CQL_QUICK_TARGET",
            format!(
                "Confirmed {} inventory target supplied: {}.",
                quick.mode_name(),
                serde_json::to_string(target).expect("environment identity serializes")
            ),
        ));
    }
    if let Some(notice) = notice {
        if notice.severity == Severity::Error && result.validation.status == Acceptance::Accepted {
            result.outcome = Outcome::NeedsContext;
            result.query = None;
            result
                .grounding
                .conflicting
                .push("Selected inventory state or active evidence is unavailable.".into());
        }
        result.diagnostics.push(notice);
        return result;
    }
    let Some(quick) = quick else {
        return result;
    };
    if result.validation.status != Acceptance::Accepted {
        return result;
    }
    let Some(query) = query else {
        return result;
    };
    let hints = app::inventory_hints(&query).and_then(|mut hints| {
        for disjunctive in inventory::disjunctive_type_source_hints(&query) {
            if !hints
                .iter()
                .any(|existing| existing.source == disjunctive.source)
            {
                hints.push(disjunctive);
            }
        }
        let leads = if capture_leads {
            app::unverified_leads(&query)?
        } else {
            Vec::new()
        };
        save_inventory_hints(quick, leads, hints)
    });
    match hints {
        Ok((added, notifications)) => {
            if added > 0 {
                result.diagnostics.push(inventory_info(
                    "CQL_QUICK_LEADS",
                    format!("Saved {added} unverified source/field lead(s) in Quick inventory."),
                ));
            }
            if notifications > 0 {
                result.diagnostics.push(inventory_info("CQL_INVENTORY_PENDING", format!("Inventory work awaits acknowledgement for {notifications} source(s). Inventory now or defer through Settings; Settings * remains until the work is resolved.")));
            }
        }
        Err(d) => result.diagnostics.push(Diagnostic::warning(
            "CQL_QUICK_LEAD_SAVE",
            format!("Quick inventory could not save query leads: {}", d.message),
        )),
    }
    result
}

fn inventory_notice(diagnostic: Diagnostic) -> Diagnostic {
    if diagnostic.severity == Severity::Warning || diagnostic.code == "INVENTORY_DEFAULT" {
        diagnostic
    } else {
        Diagnostic::error(
            "CQL_QUICK_INVENTORY",
            format!("Inventory unavailable: {}", diagnostic.message),
        )
    }
}

fn analyze_generate(
    mut request: GenerateRequest,
    common: &Common,
    pack: Option<&Pack>,
) -> Analysis {
    request.context = context(request.context, common);
    let (quick, target_applied, notice) = match select_inventory(
        common.inventory_state.as_deref(),
        &mut request.context,
        pack,
    ) {
        Ok((quick, applied)) => (quick, applied, None),
        Err(d) => (None, false, Some(inventory_notice(d))),
    };
    let capability_now = discovery::timestamp();
    let capability_context = request.context.execution_context_id.clone();
    let evidence = quick.as_ref().map(|quick| {
        check_evidence(
            &quick.state,
            quick.active_pack.as_ref(),
            capability_context.as_deref(),
            &capability_now,
        )
    });
    let primary = pack.or_else(|| quick.as_ref().and_then(|quick| quick.active_pack.as_ref()));
    let result = app::generate_with_evidence(request, primary, evidence);
    let query = result.query.clone().or_else(|| {
        result.interpretation.plan.as_ref().and_then(|plan| {
            cqlmatic::language::plan::lower(plan)
                .ok()
                .map(|pipeline| pipeline.render())
        })
    });
    inventory_result(
        result,
        quick.as_ref(),
        target_applied,
        quick
            .as_ref()
            .is_some_and(|quick| quick.state.discovery_mode == DiscoveryMode::Quick),
        notice,
        query,
    )
}

fn analyze_check(
    mut request: CheckRequest,
    common: &Common,
    pack: Option<&Pack>,
    batch: Option<&app::CheckBatch<'_>>,
) -> Analysis {
    request.context = context(request.context, common);
    let base_context = request.context.clone();
    let query = request.query.clone();
    let explicit_view = base_context.environment.as_ref().map(|e| e.view.as_str());
    // One lookup for the whole check, so a switch in the meantime cannot mix two inventories.
    let found = find_inventory(common.inventory_state.as_deref());
    // A query-text record cannot identify which values this check used.
    let use_query_history = request.parameters.is_empty();
    let mut capture_wait = capture_cli::feedback::wait_before_check(
        found
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .filter(|_| use_query_history)
            .map(|selected| selected.path.as_path()),
        &query,
        explicit_view,
    );
    let eval = |base: &Context| {
        let mut req = CheckRequest {
            schema_version: request.schema_version,
            id: request.id.clone(),
            query: query.clone(),
            context: base.clone(),
            parameters: request.parameters.clone(),
        };
        let read = match &found {
            Ok(Some(selected)) => {
                let strict = common.inventory_state.is_some();
                read_inventory(selected, strict, &mut req.context, pack)
            }
            Ok(None) => Ok((None, false)),
            Err(d) => Err(d.clone()),
        };
        let (quick, target_applied, notice) = match read {
            Ok((quick, applied)) => (quick, applied, None),
            Err(d) => (None, false, Some(inventory_notice(d))),
        };
        let fingerprint = quick
            .as_ref()
            .map(|quick| capture_cli::feedback::SnapshotFingerprint::capture(&quick.selected.path));
        let capability_now = discovery::timestamp();
        let capability_context = req.context.execution_context_id.clone();
        let evidence = quick.as_ref().map(|quick| {
            check_evidence(
                &quick.state,
                quick.active_pack.as_ref(),
                capability_context.as_deref(),
                &capability_now,
            )
        });
        let primary = pack.or_else(|| quick.as_ref().and_then(|quick| quick.active_pack.as_ref()));
        let result = app::check_with_validated_packs(req, primary, evidence, batch);
        (quick, target_applied, notice, fingerprint, result)
    };
    let (mut quick, mut target_applied, mut notice, fingerprint, mut result) = eval(&base_context);
    if let (Some(loaded), Some(fp)) = (quick.as_ref(), fingerprint.as_ref()) {
        let view = loaded
            .state
            .target
            .as_ref()
            .map(|target| target.environment.view.as_str());
        if capture_cli::feedback::should_reload_before_hints(
            &mut capture_wait,
            &loaded.selected.path,
            &query,
            view,
            fp,
        ) {
            let (reloaded_quick, reloaded_target, reloaded_notice, _, reloaded_result) =
                eval(&base_context);
            quick = reloaded_quick;
            target_applied = reloaded_target;
            notice = reloaded_notice;
            result = reloaded_result;
        }
    }
    let save_hints = use_query_history && !capture_wait.timed_out;
    let mut result = inventory_result(
        result,
        quick.as_ref(),
        target_applied,
        quick
            .as_ref()
            .is_some_and(|quick| quick.state.discovery_mode == DiscoveryMode::Quick),
        notice,
        save_hints.then(|| query.clone()),
    );
    if use_query_history && let Some(quick) = quick.as_ref() {
        capture_cli::feedback::record_check_acceptance(
            &quick.selected.path,
            &quick.state,
            &query,
            &result,
        );
        capture_cli::feedback::append_check_feedback(
            &quick.selected,
            &quick.state,
            &query,
            &capture_wait,
            &mut result,
        );
    }
    result
}

fn check_evidence<'a>(
    state: &'a InventoryState,
    active_pack: Option<&'a Pack>,
    execution_context_id: Option<&'a str>,
    now: &'a str,
) -> app::GroundingEvidence<'a> {
    let environment = &state.target.as_ref().expect("confirmed target").environment;
    app::GroundingEvidence {
        environment,
        active_pack,
        query_observations: &state.query_observations,
        captured_observations: &state.captured_observations,
        capabilities: Some(cqlmatic::capability::CapabilityEvidence {
            runs: &state.capability_runs,
            environment,
            execution_context_id,
            now,
        }),
        inventory: Some(state),
    }
}

struct GuardInventory {
    state: InventoryState,
    pack: Option<environment::GuardPack>,
}

fn load_guard_inventory(
    selected_path: &Path,
    repository: &str,
    context: &mut Context,
) -> (Option<GuardInventory>, Option<InventoryState>, bool) {
    let Ok(path) = std::path::absolute(selected_path) else {
        return (None, None, true);
    };
    match setup_cli::private_input_exists(&path) {
        Ok(true) => {}
        Ok(false) => return (None, None, false),
        Err(_) => return (None, None, true),
    }
    let mut saved_state = None;
    let loaded = inventory_cli::read_consistent(&path, |data| {
        saved_state = None;
        let state: InventoryState = serde_json::from_slice(data)
            .map_err(|_| input_error("Inventory state is invalid JSON."))?;
        let matching_view = state
            .target
            .as_ref()
            .is_some_and(|target| target.environment.view == repository);
        let use_for_grounding =
            matching_view && (state.active_pack.is_some() || state.packs.is_empty());
        let active_pack = if use_for_grounding {
            state.validate_with_pack_read(|| {
                load_bound_pack(
                    &state,
                    environment::GuardPack::decode,
                    environment::GuardPack::identity,
                    environment::GuardPack::bind_selector_review,
                )
            })?
        } else {
            state.validate()?;
            Ok(None)
        };
        // Keep a valid state for the outstanding-probe exemption even if the pack is unavailable.
        saved_state = Some(state);
        active_pack.map(|pack| (use_for_grounding, matching_view, pack))
    });
    match loaded {
        Ok((true, _, active_pack)) => {
            let state = saved_state.expect("validated state stored");
            let target = &state
                .target
                .as_ref()
                .expect("guard inventory has a confirmed target")
                .environment;
            context.environment = Some(target.clone());
            (
                Some(GuardInventory {
                    state,
                    pack: active_pack,
                }),
                None,
                false,
            )
        }
        Ok((false, matching_view, _)) => (None, saved_state, matching_view),
        Err(_) => (None, saved_state, true),
    }
}

pub(crate) fn guard_check(
    query: String,
    state: Option<&Path>,
    repository: &str,
    window: Option<(&str, Option<&str>)>,
) -> (Analysis, Option<InventoryState>, bool) {
    let mut request = CheckRequest {
        schema_version: 1,
        id: None,
        query,
        context: Context::default(),
        parameters: BTreeMap::new(),
    };
    let (quick, fallback_state, map_unavailable) = match state {
        Some(path) => load_guard_inventory(path, repository, &mut request.context),
        None => (None, None, true),
    };
    let now = discovery::timestamp();
    let evidence = quick
        .as_ref()
        .map(|quick| check_evidence(&quick.state, None, None, &now));
    let primary = quick.as_ref().and_then(|quick| quick.pack.as_ref());
    let analysis = app::check_guard_with_window(request, primary, evidence, window);
    let saved_state = quick.map(|quick| quick.state).or(fallback_state);
    (analysis, saved_state, map_unavailable)
}

/// Bounded line reader drains oversized records before continuing to the next request.
fn next_line(reader: &mut impl BufRead) -> io::Result<Option<(Vec<u8>, bool)>> {
    let mut line = Vec::new();
    let mut oversized = false;
    let mut any = false;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(if any { Some((line, oversized)) } else { None });
        }
        any = true;
        let n = chunk
            .iter()
            .position(|c| *c == b'\n')
            .map_or(chunk.len(), |n| n + 1);
        let ended = chunk[n - 1] == b'\n';
        if line.len() + n <= MAX_REQUEST_BYTES {
            line.extend_from_slice(&chunk[..n]);
        } else {
            oversized = true;
        }
        reader.consume(n);
        if ended {
            return Ok(Some((line, oversized)));
        }
    }
}
fn jsonl<T: serde::de::DeserializeOwned>(
    common: &Common,
    mut analyze: impl FnMut(T) -> Analysis,
    generated: bool,
    mut brief: Option<&mut check_brief::BriefStream>,
) -> Result<i32, Diagnostic> {
    let mut reader = io::stdin().lock();
    let mut exit = 0;
    let mut row = 0;
    let failed = |diagnostic| {
        let mut result = Analysis::failed(None, diagnostic);
        result.grounding.policy = (&context(Context::default(), common)).into();
        result
    };
    while let Some((line, oversized)) =
        next_line(&mut reader).map_err(|_| input_error("Cannot read request stream."))?
    {
        row += 1;
        let line = if row == 1 {
            storage::text_input(&line)?
        } else {
            &line
        };
        if !oversized && line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let result = if oversized {
            failed(input_error("Request line exceeds 1 MiB.").at(&format!("/line/{row}")))
        } else {
            match serde_json::from_slice::<T>(line) {
                Ok(r) => analyze(r),
                Err(e) => failed(
                    Diagnostic::error("REQUEST_JSON", format!("Line {row}: {e}"))
                        .at(&format!("/line/{row}")),
                ),
            }
        };
        let row_exit = if let Some(stream) = brief.as_deref_mut() {
            let compact = stream.render(&result);
            output(&compact, false)?;
            result.exit_code(common.fail_on_warning)
        } else {
            emit_analysis(&result, common, generated)?
        };
        exit = exit.max(row_exit);
    }
    Ok(exit)
}
fn generate(args: GenerateArgs) -> Result<i32, Diagnostic> {
    let modes = usize::from(args.request.is_some())
        + usize::from(args.plan.is_some())
        + usize::from(args.recipe.is_some())
        + usize::from(args.intent.is_some())
        + usize::from(args.common.jsonl);
    if modes != 1 {
        return Err(input_error(
            "Choose exactly one of --request, --plan, --recipe, --intent, or --jsonl.",
        ));
    }
    if args.params.is_some() != args.recipe.is_some() {
        return Err(input_error("--recipe and --params must be used together."));
    }
    if args.intent.is_none()
        && (args.repo.is_some() || args.type_.is_some() || args.event.is_some())
    {
        return Err(input_error(
            "Source flags belong to --intent; other modes supply their own source.",
        ));
    }
    let p = pack(&args.common)?;
    if args.common.jsonl {
        return jsonl(
            &args.common,
            |r: GenerateRequest| analyze_generate(r, &args.common, p.as_ref()),
            true,
            None,
        );
    }
    let request = if let Some(path) = &args.request {
        json_file(path)?
    } else {
        let input = if let Some(path) = &args.plan {
            GenerateInput::Plan {
                plan: json_file(path)?,
            }
        } else if let Some(recipe) = &args.recipe {
            let params: Value = json_file(args.params.as_ref().unwrap())?;
            let request = serde_json::from_value(json!({"recipe":recipe,"params":params}))
                .map_err(|e| {
                    Diagnostic::error("RECIPE_JSON", format!("Invalid recipe parameters: {e}"))
                })?;
            GenerateInput::Recipe { request }
        } else {
            GenerateInput::English {
                text: args.intent.unwrap(),
                source: Scope {
                    repo: args.repo,
                    type_: args.type_,
                    event: args.event,
                },
            }
        };
        GenerateRequest {
            schema_version: 1,
            id: None,
            input,
            context: Context::default(),
        }
    };
    emit_analysis(
        &analyze_generate(request, &args.common, p.as_ref()),
        &args.common,
        true,
    )
}
fn file_name_query_error(query: &str) -> Option<Diagnostic> {
    let bare_cql_name = query
        .rsplit_once('.')
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("cql"))
        && !query
            .chars()
            .any(|c| c.is_whitespace() || "\"'=|(){}<>!*".contains(c));
    if !(bare_cql_name || query.contains(['.', '/', '\\']) && Path::new(query).is_file()) {
        return None;
    }

    let shell_quote = |text: &str| {
        let escaped = if cfg!(windows) {
            text.replace('\'', "''")
                .replace('‘', "‘‘")
                .replace('’', "’’")
        } else {
            text.replace('\'', "'\"'\"'")
        };
        format!("'{escaped}'")
    };
    let file = if query.starts_with('-') {
        shell_quote(&format!("--file={query}"))
    } else {
        format!("--file {}", shell_quote(query))
    };
    let literal = cqlmatic::language::ast::quote(query);
    let search = if cfg!(windows) {
        format!(
            "To search events for this text, save {literal} as CQL in a UTF-8 file and use --file."
        )
    } else {
        format!(
            "To search events for this text, quote it inside the query:\n  cqlmatic check {}",
            shell_quote(&literal)
        )
    };
    Some(input_error(&format!(
        "To check the file, use --file:\n  cqlmatic check {file}\n{search}"
    )))
}
fn check(args: CheckArgs) -> Result<i32, Diagnostic> {
    if args.brief && !args.common.json && !args.common.jsonl {
        return Err(input_error("--brief requires --json or --jsonl."));
    }
    let modes = usize::from(args.request.is_some())
        + usize::from(args.file.is_some())
        + usize::from(args.query.is_some())
        + usize::from(args.common.jsonl);
    if modes != 1 {
        return Err(input_error(
            "Choose one inline query, --file, --request, or --jsonl.",
        ));
    }
    let p = pack(&args.common)?;
    let batch = p.as_ref().map(app::CheckBatch::new);
    if args.common.jsonl {
        let mut stream = args.brief.then(|| check_brief::BriefStream::new(true));
        return jsonl(
            &args.common,
            |r: CheckRequest| analyze_check(r, &args.common, p.as_ref(), batch.as_ref()),
            false,
            stream.as_mut(),
        );
    }
    let request = if let Some(path) = args.request {
        json_file(&path)?
    } else {
        let query = if let Some(path) = args.file {
            String::from_utf8(bytes(&path, MAX_REQUEST_BYTES)?)
                .map_err(|_| input_error("CQL must be UTF-8."))?
        } else {
            let s = args.query.unwrap();
            if s == "-" {
                String::from_utf8(bytes(Path::new("-"), MAX_REQUEST_BYTES)?)
                    .map_err(|_| input_error("CQL must be UTF-8."))?
            } else {
                if let Some(error) = file_name_query_error(&s) {
                    return Err(error);
                }
                s
            }
        };
        CheckRequest {
            schema_version: 1,
            id: None,
            query,
            context: Context::default(),
            parameters: {
                let mut parameters = BTreeMap::new();
                for pair in args.param {
                    let Some((name, value)) = pair.split_once('=') else {
                        return Err(input_error("Pass --param NAME=VALUE."));
                    };
                    if name.is_empty() {
                        return Err(input_error("Pass a nonempty name in --param NAME=VALUE."));
                    }
                    if parameters
                        .insert(name.to_owned(), value.to_owned())
                        .is_some()
                    {
                        return Err(input_error("Pass --param only once for each name."));
                    }
                }
                parameters
            },
        }
    };
    let analysis = analyze_check(request, &args.common, p.as_ref(), batch.as_ref());
    if args.brief {
        let compact = check_brief::BriefStream::new(false).render(&analysis);
        output(&compact, false)?;
        Ok(analysis.exit_code(args.common.fail_on_warning))
    } else {
        emit_analysis(&analysis, &args.common, false)
    }
}
fn emit_assessment(result: &AssessResult, json: bool) -> Result<i32, Diagnostic> {
    if json {
        output(result, false)?;
    } else {
        for finding in &result.findings {
            let text = format!(
                "{} ({}): {}",
                human(&finding.code),
                match finding.severity {
                    Severity::Error => "error",
                    Severity::Warning => "warning",
                    Severity::Info => "info",
                },
                about_query(&finding.message)
            );
            if finding.severity == Severity::Warning {
                terminal::warning_stdout(&text).map_err(|_| {
                    Diagnostic::error("OUTPUT_IO", "Cannot write assessment warning.")
                })?;
            } else {
                line(&text)?;
            }
        }
        line(&format!(
            "{}: {} row(s), {} finding(s)",
            match result.outcome {
                AssessOutcome::NoFindings => "no-findings",
                AssessOutcome::Advisory => "advisory",
                AssessOutcome::Inconclusive => "inconclusive",
                AssessOutcome::Error => "error",
            },
            result.rows,
            result.findings.len()
        ))?;
    }
    Ok(match result.outcome {
        AssessOutcome::NoFindings => 0,
        AssessOutcome::Advisory | AssessOutcome::Inconclusive => 1,
        AssessOutcome::Error => 2,
    })
}
fn failed_assessment(id: Option<String>, query: &str, diagnostic: Diagnostic) -> AssessResult {
    AssessResult {
        schema_version: 1,
        id,
        outcome: AssessOutcome::Error,
        query_sha256: sha256_hex(query.as_bytes()),
        rows: 0,
        caps: vec![],
        columns: Default::default(),
        findings: vec![diagnostic],
    }
}
fn parse_assess_request(raw: &[u8]) -> Result<AssessRequest, Diagnostic> {
    // Reject duplicate keys before result becomes a Value and loses them.
    mcp::parse_saved_result(raw).map_err(|_| {
        Diagnostic::error(
            "REQUEST_JSON",
            "Invalid request: expected valid JSON with unique object keys.",
        )
    })?;
    // Saved results accept identical host repeats; requests still require one document.
    serde_json::from_slice(raw)
        .map_err(|e| Diagnostic::error("REQUEST_JSON", format!("Invalid request: {e}")))
}
fn analyze_assess(
    mut request: AssessRequest,
    args: &AssessArgs,
    pack: Option<&Pack>,
) -> AssessResult {
    if let Some(identity) = &request.context.environment
        && let Err(diagnostic) = environment::validate_identity(identity)
    {
        return failed_assessment(request.id, &request.query, diagnostic);
    }
    let (quick, target_applied, notice) =
        match select_inventory(args.inventory_state.as_deref(), &mut request.context, pack) {
            Ok((quick, applied)) => (quick, applied, None),
            Err(d) => {
                let notice = inventory_notice(d);
                if notice.severity == Severity::Error {
                    return failed_assessment(request.id, &request.query, notice);
                }
                (None, false, Some(notice))
            }
        };
    let primary = pack.or_else(|| quick.as_ref().and_then(|quick| quick.active_pack.as_ref()));
    let mut result = assess::assess(request, primary);
    if target_applied && let Some(quick) = &quick {
        result.findings.push(inventory_info(
            "CQL_QUICK_TARGET",
            format!(
                "Confirmed {} inventory supplied the otherwise unspecified assessment target.",
                quick.mode_name()
            ),
        ));
    }
    if let Some(notice) = notice {
        if result.outcome == AssessOutcome::NoFindings {
            result.outcome = AssessOutcome::Advisory;
        }
        result.findings.push(notice);
    }
    result
}

fn assess_jsonl(args: &AssessArgs, pack: Option<&Pack>) -> Result<i32, Diagnostic> {
    let mut reader = io::stdin().lock();
    let mut exit = 0;
    let mut row = 0;
    while let Some((line, oversized)) =
        next_line(&mut reader).map_err(|_| input_error("Cannot read request stream."))?
    {
        row += 1;
        let line = if row == 1 {
            storage::text_input(&line)?
        } else {
            &line
        };
        if !oversized && line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let result = if oversized {
            failed_assessment(
                None,
                "",
                input_error("Request line exceeds 1 MiB.").at(&format!("/line/{row}")),
            )
        } else {
            match parse_assess_request(line) {
                Ok(request) => analyze_assess(request, args, pack),
                Err(mut diagnostic) => {
                    diagnostic.message = format!("Line {row}: {}", diagnostic.message);
                    failed_assessment(None, "", diagnostic.at(&format!("/line/{row}")))
                }
            }
        };
        exit = exit.max(emit_assessment(&result, true)?);
    }
    Ok(exit)
}
fn assess(args: AssessArgs) -> Result<i32, Diagnostic> {
    if args.query_file.is_some() != args.result.is_some() {
        return Err(input_error(
            "--query-file and --result must be used together.",
        ));
    }
    let modes = usize::from(args.request.is_some())
        + usize::from(args.jsonl)
        + usize::from(args.query_file.is_some());
    if modes != 1 {
        return Err(input_error(
            "Choose exactly one of --request, --jsonl, or --query-file with --result.",
        ));
    }
    let pack = args.pack.as_deref().map(storage::read_pack).transpose()?;
    if args.jsonl {
        return assess_jsonl(&args, pack.as_ref());
    }
    let result = if let Some(path) = &args.request {
        let raw = bytes(path, MAX_REQUEST_BYTES)?;
        analyze_assess(parse_assess_request(&raw)?, &args, pack.as_ref())
    } else {
        let query = String::from_utf8(bytes(args.query_file.as_ref().unwrap(), MAX_REQUEST_BYTES)?)
            .map_err(|_| input_error("CQL must be UTF-8."))?;
        let raw = bytes(args.result.as_ref().unwrap(), mcp::MAX_RESULT_BYTES)?;
        match mcp::parse_saved_result(&raw) {
            Ok(result) => analyze_assess(
                AssessRequest {
                    schema_version: 1,
                    id: None,
                    query,
                    result,
                    context: Context::default(),
                },
                &args,
                pack.as_ref(),
            ),
            Err(diagnostic) if diagnostic.code == "MCP_TOO_LARGE" => {
                failed_assessment(None, &query, diagnostic)
            }
            Err(_) => failed_assessment(
                None,
                &query,
                Diagnostic::error("RESULT_JSON", "Saved MCP result must be valid JSON."),
            ),
        }
    };
    emit_assessment(&result, args.json)
}
fn catalog(args: CatalogArgs) -> Result<i32, Diagnostic> {
    let flags = u8::from(args.functions)
        + u8::from(args.recipes)
        + u8::from(args.profile)
        + u8::from(args.standard.is_some());
    if flags > 1 {
        return Err(input_error("Choose one catalog category."));
    }
    if let Some(standard) = args.standard {
        let (records, total) = catalog::standard(
            match standard {
                Standard::Cps => "cps",
                Standard::Ecs => "ecs",
            },
            &args.term,
            args.limit as usize,
        );
        output(&records, true)?;
        if records.len() < total {
            let advice = if args.limit == MAX_CATALOG_LIMIT {
                "Narrow the search."
            } else {
                "Increase --limit or narrow the search."
            };
            eprintln!(
                "Showing {} of {total} matching standard records. {advice}",
                records.len()
            );
        }
    } else if args.profile {
        output(
            &json!({"profile_id":PROFILE,"assurance":"bounded offline syntax, signature and placement checks; no execution proof","max_query_utf16":MAX_QUERY_UTF16,"max_request_bytes":MAX_REQUEST_BYTES,"max_depth":MAX_DEPTH,"max_nodes":MAX_NODES,"regex":"bounded CQL regex syntax and capture analysis; literal flags g, m, i, d and F; function flags i, m, d and F","offsets":"zero-based UTF-8 bytes; end exclusive; one-based Unicode line/column","knowledge_revision":environment::KNOWLEDGE_REVISION,"functions":catalog::FUNCTIONS.len(),"function_scope_counts":catalog::function_scope()["counts"],"form_assessments":catalog::function_scope()["assessment_summary"],"scope_reviewed_at":catalog::function_scope()["reviewed_at"],"analyst_workflow":"cql:workflow:analyst","knowledge_records":catalog::records().len()}),
            true,
        )?;
    } else if args.recipes {
        output(&app::recipe_catalog(), true)?;
    } else if args.functions {
        let exact = catalog::function(&args.term);
        let needle = args.term.to_lowercase();
        let partial = catalog::FUNCTIONS.iter().filter(|f| {
            exact.is_none_or(|exact| exact.name != f.name)
                && f.name.to_lowercase().contains(&needle)
        });
        let matches = exact
            .into_iter()
            .chain(partial)
            .take(args.limit as usize)
            .map(|f| {
                let mut value = serde_json::to_value(f).expect("function serializes");
                value["scalar_computation"] = json!(f.scalar_computation());
                value["requirements"] = json!(f.requirements());
                value["parameters"] = json!(catalog::parameter_rules(f.name));
                value["scope"] = json!(catalog::scope_entry(f.name));
                if f.name == "readFile" {
                    value["variadic_argument"] = json!("file");
                }
                value
            })
            .collect::<Vec<_>>();
        output(&matches, true)?;
    } else {
        let limit = args.limit as usize;
        let mut matches = catalog::search(&args.term, limit, args.full);
        if let Some(function) = catalog::function(&args.term)
            && let Some(exact) = catalog::search(function.reference_id, 1, args.full).pop()
        {
            matches.retain(|row| row["id"] != function.reference_id);
            matches.insert(0, exact);
            matches.truncate(limit);
        }
        output(&matches, args.full)?;
    }
    Ok(0)
}
/// What a reader has to know about the evidence of a source before trusting its field list.
fn source_notes(
    pack: &Pack,
    state: Option<&InventoryState>,
) -> BTreeMap<String, Map<String, Value>> {
    let mut notes = BTreeMap::<String, Map<String, Value>>::new();
    for (id, window) in discovery::sampled_listings(pack) {
        let note = notes.entry(id).or_default();
        note.insert("field_listing".into(), json!("sampled"));
        note.insert("field_listing_window".into(), json!(window));
    }
    for (id, last) in inventory::last_events(pack, state) {
        notes
            .entry(id)
            .or_default()
            .insert("last_event".into(), json!(last));
    }
    // The inventory can hold a newer text than the map, which the next reconcile updates.
    let recorded = state.map(InventoryState::descriptions).unwrap_or_default();
    for source in &pack.data.sources {
        let text = inventory::source_id(&source["selectors"])
            .and_then(|id| recorded.get(id.as_str()).map(String::as_str))
            .or(source["description"].as_str());
        if let (Some(id), Some(text)) = (source["id"].as_str(), text) {
            notes
                .entry(id.into())
                .or_default()
                .insert("description".into(), json!(text));
        }
    }
    notes
}
fn add_source_notes(row: &mut Value, notes: &BTreeMap<String, Map<String, Value>>) {
    if let Some(note) = row["id"].as_str().and_then(|id| notes.get(id))
        && let Some(row) = row.as_object_mut()
    {
        row.extend(note.clone());
    }
}
fn add_inventory_source_id(row: &mut Value) {
    if let Some(id) = inventory::source_id(&row["selectors"]) {
        row["inventory_source_id"] = json!(id);
    }
}

fn prospective_path(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut ancestor = absolute.as_path();
    let mut suffix = Vec::new();
    let mut resolved = loop {
        match std::fs::canonicalize(ancestor) {
            Ok(existing) => break existing,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let Some(parent) = ancestor.parent() else {
                    return Err(error);
                };
                suffix.extend(ancestor.components().next_back());
                ancestor = parent;
            }
            Err(error) => return Err(error),
        }
    };
    for component in suffix.into_iter().rev() {
        if component == Component::ParentDir {
            // The resolved path is absolute. Parent steps at its root stay there.
            resolved.pop();
        } else {
            resolved.push(component.as_os_str());
            // Traversing ".." can bring the suffix back to an existing directory.
            match std::fs::canonicalize(&resolved) {
                Ok(existing) => resolved = existing,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(resolved)
}

fn protect_import_inputs(
    out: &Path,
    from: &Path,
    descriptor: Option<&Path>,
    legacy: bool,
) -> Result<(), Diagnostic> {
    let destination = prospective_path(out).map_err(|error| {
        input_error(&format!(
            "Cannot resolve output path {out:?}: {error}. Choose an accessible output path."
        ))
    })?;
    let mut inputs: Vec<_> = descriptor
        .filter(|path| *path != Path::new("-"))
        .map(Path::to_path_buf)
        .into_iter()
        .collect();
    if legacy {
        // Match the directory and component names read by storage::legacy_data.
        let dir = storage::import::legacy_directory(from);
        inputs.extend(
            ["sources", "fields", "provenance", "values", "annotations"]
                .map(|name| dir.join(format!("{name}.jsonl"))),
        );
    } else {
        inputs.push(from.to_path_buf());
    }
    for input in inputs {
        let original = prospective_path(&input).map_err(|error| {
            input_error(&format!(
                "Cannot resolve import input {input:?}: {error}. Check the input path and retry."
            ))
        })?;
        if destination == original {
            return Err(input_error(&format!(
                "Output resolves to import input {input:?}. Choose a separate output path."
            )));
        }
    }
    Ok(())
}

fn env(command: EnvCommand) -> Result<i32, Diagnostic> {
    match command {
        EnvCommand::Inventory(args) => inventory_cli::run(args),
        EnvCommand::Capture(args) => capture_cli::run(args),
        EnvCommand::PassThrough(args) => pass_through_cli::run(args),
        EnvCommand::Identity {
            cloud,
            view,
            credentials_file,
            _json: _,
        } => {
            let identity =
                network::Credentials::identity(credentials_file.as_deref(), cloud, view)?;
            output(&identity, true)?;
            Ok(0)
        }
        EnvCommand::Inspect {
            file,
            state,
            summary,
            full,
            field,
            source,
            limit,
            offset,
            continuation,
            _json: _,
        } => {
            inspect_paging::validate_flags(&inspect_paging::InspectPagingFlags {
                summary,
                full,
                source: source.as_deref(),
                field: field.as_deref(),
                offset,
                continuation: continuation.as_deref(),
            })?;
            // An explicit pack is read alone; otherwise the inventory's saved observations
            // add the value shapes they saw.
            let input = match (&file, &state) {
                (Some(file), _) => format!(" {}", capture_cli::shell_word(&file.to_string_lossy())),
                (None, Some(state)) => format!(
                    " {}",
                    capture_cli::shell_flag("--state", &state.to_string_lossy())
                ),
                (None, None) => String::new(),
            };
            let (state, mut p) = match file {
                Some(file) => (None, storage::read_pack(&file)?),
                None => {
                    let (state, pack) = inventory_active_pack(state)?;
                    (Some(state), pack)
                }
            };
            if let Some(warning) = inventory_cli::selectors::notice(&p)? {
                json_stderr(&json!(warning).to_string());
            }
            let shapes = || derived_value_shapes(&p, state.as_ref());
            let source_matches = |row: &Value| {
                source.as_deref().is_none_or(|q| {
                    row["id"].as_str() == Some(q)
                        || row["name"].as_str() == Some(q)
                        || row.pointer("/selectors/repo").and_then(Value::as_str) == Some(q)
                })
            };
            let field_matches = |row: &Value| {
                field
                    .as_deref()
                    .is_none_or(|q| inspect_paging::field_matches(row, q))
            };
            if summary {
                if full || field.is_some() || source.is_some() {
                    return Err(input_error(
                        "--summary is an overview; use --full, --field, or --source for details.",
                    ));
                }
                let notes = source_notes(&p, state.as_ref());
                let mut field_counts = BTreeMap::<&str, usize>::new();
                for id in p.data.fields.iter().filter_map(|f| f["source_id"].as_str()) {
                    *field_counts.entry(id).or_default() += 1;
                }
                let sources = p
                    .data
                    .sources
                    .iter()
                    .map(|source| {
                        let id = source["id"].as_str().unwrap_or("");
                        let mut row = json!({"id":id,"name":source["name"],"selectors":source["selectors"],
                            "inventory_status":source["inventory_status"],
                            "field_count":field_counts.get(id).copied().unwrap_or(0)});
                        add_inventory_source_id(&mut row);
                        add_source_notes(&mut row, &notes);
                        row
                    })
                    .collect::<Vec<_>>();
                output(
                    &json!({"summary":true,"format_version":p.format_version,
                    "environment":p.environment,"pack_id":p.content_digest,"created_at":p.created_at,
                    "counts":{"sources":sources.len(),"fields":p.data.fields.len(),
                        "values":p.data.values.len(),"provenance":p.data.provenance.len(),
                        "annotations":p.data.annotations.len()},"sources":sources}),
                    true,
                )?;
            } else if full {
                let shapes = shapes();
                if source.is_some() || field.is_some() {
                    p.data.sources.retain(source_matches);
                    let source_hits = p.data.sources.len();
                    let ids = p
                        .data
                        .sources
                        .iter()
                        .filter_map(|s| s["id"].as_str().map(str::to_owned))
                        .collect::<BTreeSet<_>>();
                    p.data.fields.retain(|f| {
                        f["source_id"].as_str().is_some_and(|id| ids.contains(id))
                            && field_matches(f)
                    });
                    if field.is_some() {
                        let with_fields = p
                            .data
                            .fields
                            .iter()
                            .filter_map(|f| f["source_id"].as_str())
                            .collect::<BTreeSet<_>>();
                        p.data.sources.retain(|s| {
                            s["id"].as_str().is_some_and(|id| with_fields.contains(id))
                        });
                    }
                    let fids = p
                        .data
                        .fields
                        .iter()
                        .filter_map(|f| f["id"].as_str())
                        .collect::<BTreeSet<_>>();
                    p.data
                        .values
                        .retain(|v| v["field_id"].as_str().is_some_and(|id| fids.contains(id)));
                    let ids = p
                        .data
                        .sources
                        .iter()
                        .filter_map(|s| s["id"].as_str())
                        .collect::<BTreeSet<_>>();
                    p.data
                        .annotations
                        .retain(|a| a["source_id"].as_str().is_some_and(|id| ids.contains(id)));
                    let provenance_ids = p
                        .data
                        .sources
                        .iter()
                        .chain(&p.data.fields)
                        .chain(&p.data.values)
                        .chain(&p.data.annotations)
                        .filter_map(|item| item["provenance_ids"].as_array())
                        .flat_map(|ids| ids.iter().filter_map(Value::as_str).map(str::to_owned))
                        .collect::<BTreeSet<_>>();
                    p.data.provenance.retain(|prov| {
                        prov["id"]
                            .as_str()
                            .is_some_and(|id| provenance_ids.contains(id))
                    });
                    let matched_sources = if source.is_some() {
                        source_hits
                    } else {
                        p.data.sources.len()
                    };
                    let matched_fields = p.data.fields.len();
                    let enriched = enrich_fields(&mut p.data.fields, &shapes);
                    let mut view = serde_json::to_value(&p).expect("pack serializes");
                    let object = view.as_object_mut().expect("pack serializes as an object");
                    object.remove("content_digest");
                    object.extend([
                        ("source_pack_digest".into(), json!(p.content_digest)),
                        ("filtered".into(), json!(true)),
                        ("filter".into(), json!({"source":source,"field":field})),
                        ("matched_sources".into(), json!(matched_sources)),
                        ("matched_fields".into(), json!(matched_fields)),
                    ]);
                    if enriched {
                        object.insert("enriched".into(), json!(true));
                    }
                    output(&view, true)?;
                    return Ok(0);
                }
                // The stored snapshot, unless derived hints add to it: then a view that names the
                // snapshot it came from and carries no digest of its own.
                if enrich_fields(&mut p.data.fields, &shapes) {
                    let mut view = serde_json::to_value(&p).expect("pack serializes");
                    let object = view.as_object_mut().expect("pack serializes as an object");
                    object.remove("content_digest");
                    object.extend([
                        ("source_pack_digest".into(), json!(p.content_digest)),
                        ("enriched".into(), json!(true)),
                    ]);
                    output(&view, true)?;
                    return Ok(0);
                }
                output(&p, true)?;
            } else if field.is_some() || source.is_some() {
                let shapes = shapes();
                let mut view = inspect_paging::build_filtered_page(
                    &p,
                    &shapes,
                    inspect_paging::Selection {
                        input: &input,
                        source: source.as_deref(),
                        field: field.as_deref(),
                    },
                    limit,
                    offset.unwrap_or(0),
                    continuation.as_deref(),
                )?;
                // The notes of the sources of this page, or of the named source if it has no field.
                let notes = source_notes(&p, state.as_ref());
                let fields = view["fields"].as_array().filter(|page| !page.is_empty());
                let shown = |row: &Value| match fields {
                    Some(fields) => fields.iter().any(|f| f["source_id"] == row["id"]),
                    None => source.is_some() && source_matches(row),
                };
                let noted = p.data.sources.iter().filter(|row| shown(row));
                let noted = noted.filter_map(|row| {
                    let mut noted = json!({"id":row["id"],"selectors":row["selectors"]});
                    noted
                        .as_object_mut()?
                        .extend(notes.get(row["id"].as_str()?)?.clone());
                    Some(noted)
                });
                let noted: Vec<_> = noted.take(limit as usize).collect();
                if !noted.is_empty() {
                    view["sources"] = json!(noted);
                }
                output(&view, true)?;
            } else {
                let notes = source_notes(&p, state.as_ref());
                for row in &mut p.data.sources {
                    add_inventory_source_id(row);
                    add_source_notes(row, &notes);
                }
                output(
                    &json!({"format_version":p.format_version,"environment":p.environment,"pack_id":p.content_digest,"created_at":p.created_at,"sources":p.data.sources,"field_count":p.data.fields.len(),"value_count":p.data.values.len(),"annotations":p.data.annotations}),
                    true,
                )?;
            }
            Ok(0)
        }
        EnvCommand::Import {
            from,
            out,
            check,
            repair_out,
            unknown_properties,
            unknown_property,
            environment,
            replace,
            _json: _,
        } => {
            let (explicit, identity_error): (Option<EnvironmentId>, _) =
                match environment.as_deref().map(json_file).transpose() {
                    Ok(identity) => (identity, None),
                    Err(error) if check => (None, Some(error)),
                    Err(error) => return Err(error),
                };
            let legacy = from.is_dir();
            let preserve = unknown_properties.is_some();
            if preserve && repair_out.is_none() && !check {
                return Err(input_error(
                    "--unknown-properties preserve requires --repair-out DIR or --check.",
                ));
            }
            let allow_unknown = preserve || repair_out.is_some();
            let mut input = if legacy {
                storage::import::Input::legacy(&from)
            } else {
                match storage::import::Input::native(&from) {
                    Ok(input) => input,
                    Err(error) if check => {
                        output(&storage::import::Input::failure(&from, &error), true)?;
                        return Ok(2);
                    }
                    Err(error) => return Err(error),
                }
            };
            if let Some(error) = identity_error {
                input.pack_error(&error);
            }
            if check {
                if input.require_valid(allow_unknown).is_ok()
                    && (!legacy || explicit.is_some() || preserve)
                {
                    match input.pack(explicit, discovery::timestamp(), allow_unknown) {
                        Ok(pack) if preserve => {
                            input.pack_validated();
                            if let Err(error) = input.copy_files(&pack, true, &unknown_property) {
                                input.pack_error(&error);
                            }
                        }
                        Ok(_) => input.pack_validated(),
                        Err(error) => input.pack_error(&error),
                    }
                }
                let report = input.report(allow_unknown);
                let code = if report.error_count == 0 { 0 } else { 2 };
                output(&report, true)?;
                return Ok(code);
            }
            let p = input.pack(explicit, discovery::timestamp(), allow_unknown)?;
            input.pack_validated();
            if let Some(directory) = repair_out {
                let destination = prospective_path(&directory).map_err(|error| {
                    input_error(&format!("Cannot resolve repair output: {error}"))
                })?;
                let original = prospective_path(&from).map_err(|error| {
                    input_error(&format!("Cannot resolve import input: {error}"))
                })?;
                let selected = if legacy {
                    prospective_path(&storage::import::legacy_directory(&from)).map_err(
                        |error| {
                            input_error(&format!(
                                "Cannot resolve selected legacy input directory: {error}"
                            ))
                        },
                    )?
                } else {
                    original.clone()
                };
                if [original, selected]
                    .iter()
                    .any(|input| destination.starts_with(input) || input.starts_with(&destination))
                {
                    return Err(input_error(
                        "Repair output must be a fresh directory disjoint from the input.",
                    ));
                }
                if let Some(descriptor) = environment
                    .as_deref()
                    .filter(|path| *path != Path::new("-"))
                {
                    let descriptor = prospective_path(descriptor).map_err(|error| {
                        input_error(&format!("Cannot resolve environment input: {error}"))
                    })?;
                    if descriptor.starts_with(&destination) || destination.starts_with(&descriptor)
                    {
                        return Err(input_error(
                            "Repair output must be disjoint from the environment descriptor.",
                        ));
                    }
                }
                match std::fs::symlink_metadata(&directory) {
                    Ok(_) => return Err(input_error("Repair output must be a fresh directory.")),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(input_error(&format!(
                            "Cannot inspect repair output: {error}"
                        )));
                    }
                }
                let files = input.copy_files(&p, preserve, &unknown_property)?;
                let error = match input.publish_copy(&directory, &files) {
                    Ok(()) => None,
                    Err(error) if error.code == "PACK_DURABILITY" => Some(error),
                    Err(error) => return Err(error),
                };
                output(
                    &json!({"status":if preserve {"preserved"} else {"repaired"},"directory":directory,"pack":directory.join("pack.json"),"pack_id":p.content_digest,"activated":false,"source_files_modified":false,"durability":if error.is_some() {"unconfirmed"} else {"confirmed"},"diagnostics":error,"validation":input.report(true)}),
                    true,
                )?;
                return Ok(if error.is_some() { 2 } else { 0 });
            }
            let out = out.ok_or_else(|| {
                input_error("Import requires --out FILE, --check, or --repair-out DIR.")
            })?;
            protect_import_inputs(&out, &from, environment.as_deref(), legacy)?;
            let writer = storage::Writer::acquire(&out)?;
            if out.exists() && !replace {
                return Err(input_error(
                    "Output exists. Use a new path or explicitly pass --replace.",
                ));
            }
            let (mut report, code) =
                import_commit_result(&out, &p.content_digest, writer.commit(&p))?;
            let validation = input.report(false);
            if validation.warning_count > 0 {
                report["validation"] =
                    serde_json::to_value(validation).expect("import report serializes");
            }
            output(&report, true)?;
            Ok(code)
        }
        EnvCommand::Discover {
            inventory_state,
            request,
            execute,
            mcp: mcp_mode,
            state,
            answers,
            cancel,
            resume,
            max_seconds,
            dispatch,
            settle_cancelled,
            cleanup_status,
            audit_correlation,
            no_audit_correlation,
            write_lookup,
            settle_native,
            pack,
            credentials_file,
            receipt,
            _json: _,
        } => {
            let admit = |request: &discovery::DiscoverRequest| {
                let inventory = inventory_state
                    .as_deref()
                    .map(|named| {
                        let selected =
                            inventory_cli::default_inventory::follow(named.to_path_buf())?;
                        read_inventory_state(&selected)
                    })
                    .transpose()?;
                if let Some(target) = inventory.as_ref().and_then(|state| state.target.as_ref())
                    && environment::normalize_identity(target.environment.clone())?
                        != environment::normalize_identity(request.environment.clone())?
                {
                    return Err(input_error(
                        "Selector review inventory belongs to a different environment.",
                    ));
                }
                let active = inventory
                    .as_ref()
                    .map(load_active_pack)
                    .transpose()?
                    .flatten();
                inventory_cli::ensure_reviewed_sources(inventory.as_ref(), active.as_ref(), request)
            };
            let controls = usize::from(cancel)
                + usize::from(resume)
                + usize::from(dispatch.is_some())
                + usize::from(settle_cancelled.is_some())
                + usize::from(cleanup_status)
                + usize::from(write_lookup.is_some())
                + usize::from(settle_native.is_some());
            if (audit_correlation || no_audit_correlation)
                && (!execute || state.is_none() || mcp_mode || controls > usize::from(resume))
            {
                return Err(input_error(
                    "Use --audit-correlation or --no-audit-correlation only when executing or resuming a native --execute --state run.",
                ));
            }
            if controls > 1
                || (controls > 0
                    && (request.is_some()
                        || !answers.is_empty()
                        || pack.is_some()
                        || receipt.is_some()))
            {
                return Err(input_error(
                    "Use one discovery control with an existing --state, without initialization or answers.",
                ));
            }
            if max_seconds.is_some() && !mcp_mode {
                return Err(input_error(
                    "Use --max-seconds only with --mcp --state PATH --resume.",
                ));
            }
            if cleanup_status || write_lookup.is_some() || settle_native.is_some() {
                if !execute || mcp_mode {
                    return Err(input_error(
                        "Native cleanup status, protected lookup, and native settlement require --execute --state PATH (never --mcp).",
                    ));
                }
                if credentials_file.is_some() {
                    return Err(input_error(
                        "Offline native cleanup status, lookup export, and settlement do not contact the API or accept --credentials-file.",
                    ));
                }
                let path = state
                    .as_deref()
                    .ok_or_else(|| input_error("Discovery controls require --state PATH."))?;
                if cleanup_status {
                    let report = mcp::native_cleanup_status(path)?;
                    output(&report, false)?;
                    return Ok(0);
                }
                if let Some(out) = write_lookup {
                    let summary = mcp::write_native_lookup(path, &out)?;
                    output(&summary, false)?;
                    return Ok(0);
                }
                let file = settle_native.expect("control checked");
                return emit_native_discovery(path, mcp::settle_native(path, &file)?);
            }
            if cancel || dispatch.is_some() || settle_cancelled.is_some() || (resume && mcp_mode) {
                if mcp_mode == execute || (mcp_mode && credentials_file.is_some()) {
                    return Err(input_error(
                        "Choose --mcp or --execute for the saved discovery control.",
                    ));
                }
                let path = state
                    .as_deref()
                    .ok_or_else(|| input_error("Discovery controls require --state PATH."))?;
                let result = if cancel {
                    mcp::pause(path).map_err(|mut diagnostic| {
                        if diagnostic.code == "PACK_BUSY" {
                            diagnostic.message = "Discovery is owned by another process. Use Ctrl-C in its terminal; this action did not signal it.".into();
                        }
                        diagnostic
                    })?
                } else if resume {
                    admit(&mcp::resumable_request(path)?)?;
                    mcp::resume_with(path, max_seconds)?
                } else if let Some(id) = dispatch {
                    if !mcp_mode {
                        return Err(input_error(
                            "--dispatch is owned by the MCP host; native execution reserves its own attempts.",
                        ));
                    }
                    admit(&mcp::resumable_request(path)?)?;
                    mcp::dispatch(path, &id)?
                } else {
                    if !mcp_mode {
                        return Err(input_error(
                            "--settle-cancelled is for hosted --mcp checkpoints. Use --execute --state STATE --resume to recover a native attempt.",
                        ));
                    }
                    let pair = settle_cancelled.expect("control checked");
                    let (id, file) = pair
                        .split_once('=')
                        .filter(|(id, file)| id.starts_with("p-") && !file.is_empty())
                        .ok_or_else(|| input_error("Use --settle-cancelled PROBE_ID=FILE."))?;
                    mcp::settle_cancelled(path, id, Path::new(file))?
                };
                let result = if mcp_mode { result.for_relay() } else { result };
                let code = result.exit_code();
                output(&result, false)?;
                return Ok(code);
            }
            if mcp_mode {
                if execute || credentials_file.is_some() {
                    return Err(input_error(
                        "--mcp cannot use --execute or --credentials-file.",
                    ));
                }
                let state = state.ok_or_else(|| input_error("--mcp requires --state PATH."))?;
                let result = if let Some(request) = request {
                    if !answers.is_empty() {
                        return Err(input_error(
                            "--answer is only accepted after initialization.",
                        ));
                    }
                    let pack =
                        pack.ok_or_else(|| input_error("--mcp init requires --pack PATH."))?;
                    let receipt = receipt
                        .ok_or_else(|| input_error("--mcp init requires --receipt PATH."))?;
                    let request: discovery::DiscoverRequest = json_file(&request)?;
                    admit(&request)?;
                    mcp::init_resumable(request, &state, &pack, &receipt, mcp::Transport::Mcp)?
                } else {
                    if pack.is_some() || receipt.is_some() {
                        return Err(input_error(
                            "--pack and --receipt are only accepted at --mcp init.",
                        ));
                    }
                    let answers = answers
                        .iter()
                        .map(|pair| {
                            let (id, path) = pair
                                .split_once('=')
                                .ok_or_else(|| input_error("Use --answer PROBE_ID=FILE."))?;
                            if !id.starts_with("p-") || path.is_empty() {
                                return Err(input_error("Use --answer PROBE_ID=FILE."));
                            }
                            Ok((id.into(), PathBuf::from(path)))
                        })
                        .collect::<Result<Vec<_>, Diagnostic>>()?;
                    mcp::step(&state, &answers)?
                }
                .for_relay();
                let code = result.exit_code();
                output(&result, false)?;
                return Ok(code);
            }
            if let Some(state) = state {
                if !execute || !answers.is_empty() {
                    return Err(input_error(
                        "Native resumable discovery requires --execute --state; MCP answers require --mcp.",
                    ));
                }
                let initializing = request.is_some();
                let request = if let Some(request) = request {
                    let request: discovery::DiscoverRequest = json_file(&request)?;
                    let pack = pack.ok_or_else(|| {
                        input_error("Native discovery initialization requires --pack PATH.")
                    })?;
                    let receipt = receipt.ok_or_else(|| {
                        input_error("Native discovery initialization requires --receipt PATH.")
                    })?;
                    admit(&request)?;
                    mcp::init_resumable(
                        request.clone(),
                        &state,
                        &pack,
                        &receipt,
                        mcp::Transport::Native,
                    )?;
                    request
                } else {
                    if pack.is_some() || receipt.is_some() {
                        return Err(input_error(
                            "--pack and --receipt are only accepted at initialization.",
                        ));
                    }
                    match mcp::resumable_request(&state) {
                        Ok(request) => request,
                        Err(diagnostic) => {
                            return emit_native_discovery(
                                &state,
                                mcp::native_checkpoint_error(&state, diagnostic)?,
                            );
                        }
                    }
                };
                let info = match mcp::resumable_info(&state) {
                    Ok(info) => info,
                    Err(diagnostic) => {
                        return emit_native_discovery(
                            &state,
                            mcp::native_checkpoint_error(&state, diagnostic)?,
                        );
                    }
                };
                if info["transport"] != "native" {
                    return Err(input_error(
                        "This discovery belongs to the MCP host; use --mcp.",
                    ));
                }
                let mut in_flight = info["in_flight"] == true;
                if !initializing {
                    let offline = run_offline_native_state(&state, resume).and_then(|step| {
                        if step.is_none() && in_flight {
                            in_flight = mcp::resumable_info(&state)?["in_flight"] == true;
                        }
                        Ok(step)
                    });
                    match offline {
                        Ok(Some(step)) => return emit_native_discovery(&state, step),
                        Ok(None) => {}
                        Err(diagnostic) => {
                            return emit_native_discovery(
                                &state,
                                mcp::native_checkpoint_error(&state, diagnostic)?,
                            );
                        }
                    }
                }
                if !initializing && !in_flight {
                    admit(&request)?;
                }
                install_cancel()?;
                let credentials = match network::Credentials::load(
                    credentials_file.as_deref(),
                    &request.environment,
                ) {
                    Ok(credentials) => credentials,
                    Err(diagnostic) if resume || in_flight => {
                        let step = mcp::native_resume_sign_in_error(&state, diagnostic)
                            .or_else(|d| mcp::native_checkpoint_error(&state, d))?;
                        return emit_native_discovery(&state, step);
                    }
                    Err(diagnostic) => return Err(diagnostic),
                };
                let mut client = saved_run_client(
                    &request.environment,
                    credentials,
                    audit_correlation,
                    no_audit_correlation,
                )?;
                let result = if resume || in_flight {
                    resume_native_discovery(&state, in_flight, &mut client, || admit(&request))?
                } else {
                    mcp::run_native(&state, &mut client)?
                };
                return emit_native_discovery(&state, result);
            }
            if resume {
                return Err(input_error("--resume requires --state PATH."));
            }
            if !answers.is_empty() {
                return Err(input_error("--state and --answer require --mcp."));
            }
            let request =
                request.ok_or_else(|| input_error("Discovery requires --request FILE."))?;
            let r: discovery::DiscoverRequest = json_file(&request)?;
            discovery::validate_new_request(&r)?;
            let r = r.normalize_inputs()?;
            if !execute {
                output(&discovery::initial_plan(&r)?, true)?;
                return Ok(0);
            }
            discovery::refuse_unusable_names(&r)?;
            admit(&r)?;
            let path = pack.ok_or_else(|| input_error("--execute requires --pack PATH."))?;
            let receipt =
                receipt.ok_or_else(|| input_error("--execute requires a new --receipt PATH."))?;
            if receipt.exists() {
                return Err(input_error(
                    "Receipt already exists; choose a new run path.",
                ));
            }
            if receipt == path {
                return Err(input_error("Pack and receipt paths must be different."));
            }
            let writer = storage::Writer::acquire(&path)?;
            let old = writer.existing()?;
            let predecessor_pack_sha256 = old
                .as_ref()
                .map(|_| {
                    storage::read_bytes(&path, environment::MAX_PACK_BYTES)
                        .map(|bytes| sha256_hex(&bytes))
                })
                .transpose()?;
            if old.as_ref().is_some_and(|p| p.environment != r.environment) {
                return Err(input_error(
                    "Active pack belongs to a different cloud/account/view.",
                ));
            }
            let receipt_file = storage::reserve_receipt(&receipt)?;
            if path.exists()
                && std::fs::canonicalize(&path).ok() == std::fs::canonicalize(&receipt).ok()
            {
                drop(receipt_file);
                #[expect(
                    clippy::disallowed_methods,
                    reason = "Discovery exclusively created this empty receipt and rejected the paths before running."
                )]
                let _ = std::fs::remove_file(&receipt);
                return Err(input_error("Pack and receipt resolve to the same file."));
            }
            let (receipt_file, mut client) = reserved_preflight(receipt_file, &receipt, || {
                install_cancel()?;
                let credentials =
                    network::Credentials::load(credentials_file.as_deref(), &r.environment)?;
                network::FalconClient::new(&r.environment, credentials)
            })?;
            let (candidate, mut report) = mcp::execute_native_one_shot(&r, &mut client);
            let mut proof_output = None;
            if let Some(candidate) = candidate {
                proof_output = mcp::apply_one_shot_merge(
                    &writer,
                    &path,
                    old.as_ref(),
                    predecessor_pack_sha256.as_deref(),
                    &candidate,
                    r.skip_conflicts,
                    &mut report,
                );
            }
            if let Err(diagnostic) = mcp::bind_native_one_shot(
                &mut report,
                predecessor_pack_sha256,
                proof_output.as_ref(),
            ) {
                report.status = "error".into();
                report.diagnostics.push(diagnostic);
            }
            persist_discovery(receipt_file, &mut report);
            output(&report, false).map_err(|_|Diagnostic::error("OUTPUT_IO",format!("Cannot emit discovery report; active_pack_updated={}. Inspect the reserved receipt path for persisted evidence.",report.active_pack_updated)))?;
            Ok(
                if (report.active_pack_updated && report.status == "complete")
                    || report.status == cqlmatic::census_conflicts::NO_CHANGE_STATUS
                    || (r.scout_only && report.status == "complete")
                {
                    0
                } else {
                    2
                },
            )
        }
        EnvCommand::Parsers {
            environment,
            credentials_file,
            id,
            template,
            offset,
            limit,
            _json: _,
        } => {
            let e: EnvironmentId = json_file(&environment)?;
            let credentials = network::Credentials::load(credentials_file.as_deref(), &e)?;
            let mut client = network::FalconClient::new(&e, credentials)?;
            let deadline = Instant::now() + Duration::from_secs(30);
            match (id, template) {
                (Some(id), false) => output(&client.raw_parser(&id, deadline)?, true)?,
                (Some(id), true) => output(&client.parser(&id, true, deadline)?, true)?,
                (None, false) => output(&client.list_parsers(offset, limit, deadline)?, true)?,
                (None, true) => return Err(input_error("--template requires --id.")),
            }
            Ok(0)
        }
    }
}

struct OfflineNativeGuard;

impl network::SearchBackend for OfflineNativeGuard {
    fn start(
        &mut self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        Err(Diagnostic::error(
            "AUTH_MISSING",
            "Authenticated Falcon credentials are required before starting a native search.",
        ))
    }

    fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
        Err(Diagnostic::error(
            "AUTH_MISSING",
            "Authenticated Falcon credentials are required before polling a native search.",
        ))
    }

    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        Err(Diagnostic::error(
            "AUTH_MISSING",
            "Authenticated Falcon credentials are required before stopping a native search.",
        ))
    }
}

/// Handle native checkpoint states where no authenticated API action is possible, so a known
/// pending unknown-job cleanup or terminal/local-only state is reported before credential checks.
/// Returns `Ok(None)` whenever authenticated cleanup, resume, or search execution is required.
fn run_offline_native_state(
    state: &Path,
    resume: bool,
) -> Result<Option<mcp::StepOutput>, Diagnostic> {
    let cleanup = mcp::native_cleanup_status(state)?;
    let status = cleanup["status"].as_str().unwrap_or("");
    let pending_total = cleanup["cleanup_summary"]["pending_total"]
        .as_u64()
        .unwrap_or(0);
    let automatic = cleanup["cleanup_summary"]["automatic_cleanup_available"]
        .as_u64()
        .unwrap_or(0);
    let manual = cleanup["cleanup_summary"]["manual_settlement_required"]
        .as_u64()
        .unwrap_or(0);

    let expires = cleanup["cleanup_summary"]["start_expiry_available"]
        .as_u64()
        .unwrap_or(0);
    if resume && automatic == 0 && expires > 0 {
        install_cancel()?;
        let mut guard = OfflineNativeGuard;
        let step = mcp::recover_native_cleanup(state, &mut guard)?;
        if step.status != "paused" || network::CANCELLED.load(Ordering::Relaxed) {
            return Ok(Some(step));
        }
        if step.cost.searches.used >= step.cost.searches.limit as usize {
            return resume_native_discovery(state, false, &mut guard, || Ok(())).map(Some);
        }
        return Ok(None);
    }

    if resume && status == "failed" && manual > 0 && automatic == 0 {
        let guidance = cleanup["next_action"]
            .as_str()
            .filter(|text| !text.is_empty())
            .unwrap_or(
                "Inspect --cleanup-status, export a protected lookup record with --write-lookup PATH, correlate and stop the exact provider job outside CQLmatic if it started, and attach bound provider evidence with --settle-native FILE.",
            );
        return Err(Diagnostic::error(
            "DISCOVERY_CLEANUP_PENDING",
            format!(
                "The pending native attempt has no saved job ID; automatic API cleanup or retry is unsafe and no authenticated action can run. {guidance}"
            ),
        ));
    }

    let offline_step_only = (pending_total > 0 && automatic == 0)
        || (!resume && status == "paused")
        || matches!(status, "activated" | "activating" | "activation-blocked")
        || (status == "failed" && pending_total == 0);
    if !offline_step_only {
        return Ok(None);
    }

    let mut guard = OfflineNativeGuard;
    mcp::run_native(state, &mut guard).map(Some)
}

/// The searches of a saved run carry a tag unless the user asks for none.
fn saved_run_client(
    environment: &EnvironmentId,
    credentials: network::Credentials,
    audit_correlation: bool,
    no_audit_correlation: bool,
) -> Result<network::FalconClient, Diagnostic> {
    let mut client = network::FalconClient::new(environment, credentials)?;
    if no_audit_correlation {
        client.disable_audit_correlation();
    } else if audit_correlation {
        client.enable_audit_correlation();
    }
    Ok(client)
}

fn resume_native_discovery(
    state: &Path,
    in_flight: bool,
    backend: &mut impl network::SearchBackend,
    admit: impl FnOnce() -> Result<(), Diagnostic>,
) -> Result<mcp::StepOutput, Diagnostic> {
    if in_flight {
        let result = match mcp::recover_native_cleanup(state, backend) {
            Ok(result) => result,
            Err(diagnostic) => return mcp::native_checkpoint_error(state, diagnostic),
        };
        if matches!(result.status, "cleanup-pending" | "failed")
            || network::CANCELLED.load(Ordering::Relaxed)
        {
            return Ok(result);
        }
        admit()?;
        if network::CANCELLED.load(Ordering::Relaxed) {
            return Ok(result);
        }
    }
    match mcp::resume(state) {
        Ok(result) if result.status == "activation-blocked" => return Ok(result),
        Ok(_) => {}
        Err(diagnostic) => return mcp::native_checkpoint_error(state, diagnostic),
    }
    mcp::run_native(state, backend)
}

fn emit_native_discovery(state: &Path, step: mcp::StepOutput) -> Result<i32, Diagnostic> {
    let code = step.exit_code();
    if code == 2 {
        if let Some(diagnostic) = step.diagnostics.first() {
            emit_failure(diagnostic);
        }
        let _ = output(&mcp::native_failure_report(state, json!(step)), false);
    } else {
        output(&step, false)?;
    }
    Ok(code)
}

fn emit_failure(diagnostic: &Diagnostic) {
    json_stderr(
        &serde_json::to_string(diagnostic).unwrap_or_else(|_| "{\"code\":\"ERROR\"}".into()),
    );
}

fn install_cancel() -> Result<(), Diagnostic> {
    // ctrlc accepts one handler per process; installing once and reusing it keeps repeated
    // discovery calls in one process (for example in-process retries) from failing spuriously.
    static INSTALLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    network::CANCELLED.store(false, Ordering::Relaxed);
    let installed = *INSTALLED.get_or_init(|| {
        ctrlc::set_handler(|| {
            network::CANCELLED.store(true, Ordering::Relaxed);
        })
        .is_ok()
    });
    if installed {
        Ok(())
    } else {
        Err(Diagnostic::error(
            "SIGNAL_HANDLER",
            "Cannot install cancellation handler.",
        ))
    }
}
fn main() -> ExitCode {
    let cli = Cli::parse();
    let native_state = match &cli.command {
        Some(Command::Env {
            command:
                EnvCommand::Discover {
                    execute: true,
                    mcp: false,
                    state: Some(path),
                    ..
                },
        }) => Some(path.clone()),
        _ => None,
    };
    let brief = matches!(
        &cli.command,
        Some(Command::Status(inventory_cli::StatusArgs {
            brief: true,
            ..
        })) | Some(Command::Env {
            command: EnvCommand::Inventory(inventory_cli::InventoryArgs { brief: true, .. })
        })
    );
    let result = if cli.schema.is_some() && cli.command.is_some() {
        Err(input_error("--schema cannot be combined with a command."))
    } else if let Some(schema) = cli.schema {
        let text = match schema {
            Schema::Generate => include_str!("../schemas/generate.json"),
            Schema::Check => include_str!("../schemas/check.json"),
            Schema::Pack => include_str!("../schemas/pack.json"),
            Schema::Discovery => include_str!("../schemas/discovery.json"),
            Schema::Result => include_str!("../schemas/result.json"),
            Schema::Assess => include_str!("../schemas/assess.json"),
            Schema::Setup => include_str!("../schemas/setup.json"),
            Schema::Inventory => include_str!("../schemas/inventory.json"),
            Schema::Status => include_str!("../schemas/status.json"),
        };
        line(text).map(|_| 0)
    } else {
        match cli.command {
            Some(Command::Setup(args)) => setup_cli::run(args),
            Some(Command::Status(args)) => inventory_cli::status(args),
            Some(Command::Generate(args)) => generate(args),
            Some(Command::Check(args)) => check(args),
            Some(Command::Assess(args)) => assess(args),
            Some(Command::Catalog(args)) => catalog(args),
            Some(Command::Env { command }) => env(command),
            Some(Command::Skill { command }) => skill_cli::run(command),
            None => Err(input_error(
                "Choose setup, status, generate, check, assess, catalog, env, skill, or --schema. Use --help for details.",
            )),
        }
    };
    match result {
        Ok(code) => ExitCode::from(code as u8),
        Err(d) => {
            let d = if brief {
                inventory_cli::brief_failure_for(&d)
            } else {
                d
            };
            emit_failure(&d);
            if let Some(path) = native_state
                && d.code != "OUTPUT_IO"
            {
                let report = json!({"mode": "native", "status": "error", "diagnostics": [d]});
                let _ = output(&mcp::native_failure_report(&path, report), false);
            }
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    #[test]
    fn escaped_json_text_is_ascii_and_holds_the_same_values() {
        let value = json!({"José":["Müller","😀\n\"","plain"],"n":1});
        for pretty in [false, true] {
            let written = |escape| {
                let mut text = JsonText {
                    out: Vec::new(),
                    escape,
                };
                if pretty {
                    serde_json::to_writer_pretty(&mut text, &value).unwrap();
                } else {
                    serde_json::to_writer(&mut text, &value).unwrap();
                }
                text.out
            };
            assert!(written(true).is_ascii());
            assert_eq!(
                serde_json::from_slice::<Value>(&written(true)).unwrap(),
                value
            );
            let plain = if pretty {
                serde_json::to_vec_pretty(&value)
            } else {
                serde_json::to_vec(&value)
            };
            assert_eq!(written(false), plain.unwrap());
        }
    }

    fn parsed_discovery(args: Vec<OsString>) -> Result<i32, Diagnostic> {
        let cli = Cli::try_parse_from(args).map_err(|e| input_error(&e.to_string()))?;
        match cli.command {
            Some(Command::Env {
                command: command @ EnvCommand::Discover { .. },
            }) => env(command),
            _ => panic!("expected parsed env discover command"),
        }
    }

    fn exit_code(result: &Result<i32, Diagnostic>) -> i32 {
        result.as_ref().copied().unwrap_or(2)
    }

    fn parsed_mcp_control(
        state: &Path,
        control: &str,
        value: Option<&str>,
    ) -> Result<i32, Diagnostic> {
        let mut args = vec![
            "cqlmatic".into(),
            "env".into(),
            "discover".into(),
            "--mcp".into(),
            "--state".into(),
            state.as_os_str().to_owned(),
            control.into(),
        ];
        if let Some(value) = value {
            args.push(value.into());
        }
        parsed_discovery(args)
    }

    fn test_directory() -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-cli-boundary-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, AtomicOrdering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn native_resume_reports_failed_delete_before_admission_or_search() {
        struct Backend {
            starts: usize,
            deletes: usize,
            deny_delete: bool,
        }

        impl network::SearchBackend for Backend {
            fn start(
                &mut self,
                _: &str,
                _: &str,
                _: &str,
                _: &str,
                _: Instant,
            ) -> Result<String, Diagnostic> {
                self.starts += 1;
                Ok("example-job".into())
            }
            fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
                Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":[{"events":"5"}]}))
            }
            fn stop(&mut self, _: &str, job: &str, _: Instant) -> Result<(), Diagnostic> {
                assert_eq!(job, "example-job");
                self.deletes += 1;
                if self.deny_delete {
                    return Err(Diagnostic::error("STOP_DENIED", "Synthetic reason"));
                }
                Ok(())
            }
        }

        let dir = test_directory();
        let state = dir.join("state.json");
        let mut request: discovery::DiscoverRequest =
            serde_json::from_str(include_str!("../examples/mcp/discover.request.json")).unwrap();
        request.depth = discovery::DiscoveryDepth::SourcesOnly;
        request.value_fields.clear();
        request.max_queries = 2;
        request
            .sources
            .push(serde_json::from_value(json!({"repo":"synthetic_second"})).unwrap());
        mcp::init_resumable(
            request,
            &state,
            &dir.join("pack.json"),
            &dir.join("receipt.json"),
            mcp::Transport::Native,
        )
        .unwrap();
        let mut backend = Backend {
            starts: 0,
            deletes: 0,
            deny_delete: true,
        };
        assert_eq!(
            mcp::run_native(&state, &mut backend).unwrap().status,
            "cleanup-pending"
        );
        let pending = resume_native_discovery(&state, true, &mut backend, || {
            panic!("Admission must follow confirmed cleanup")
        })
        .unwrap();
        assert_eq!(pending.exit_code(), 3);
        let report = serde_json::to_value(&pending).unwrap();
        assert_eq!(report["status"], "cleanup-pending");
        assert!(
            report["diagnostics"][0]["message"]
                .as_str()
                .unwrap()
                .contains("STOP_DENIED")
        );
        assert_eq!((backend.starts, backend.deletes), (1, 2));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let blocked = std::fs::write(dir.join("probe.tmp"), []).is_err();
            let result = blocked.then(|| {
                resume_native_discovery(&state, true, &mut backend, || {
                    panic!("Admission must follow confirmed cleanup")
                })
            });
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            if let Some(result) = result {
                let reply = result.unwrap();
                assert_eq!((reply.exit_code(), reply.status), (3, "cleanup-pending"));
                let message = &reply.diagnostics[0].message;
                assert!(
                    message.contains("state.json") && message.contains("--resume"),
                    "{message}"
                );
            }

            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o000)).unwrap();
            let unreadable = std::fs::File::open(&state).is_err();
            let blocked = unreadable.then(|| {
                parsed_discovery(vec![
                    "cqlmatic".into(),
                    "env".into(),
                    "discover".into(),
                    "--execute".into(),
                    "--state".into(),
                    state.as_os_str().to_owned(),
                    "--resume".into(),
                ])
            });
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o600)).unwrap();
            if let Some(blocked) = blocked {
                assert_eq!(blocked.unwrap(), 3);
            }
        }

        let deletes = backend.deletes;
        backend.deny_delete = false;
        let interrupted = resume_native_discovery(&state, true, &mut backend, || {
            network::CANCELLED.store(true, Ordering::Relaxed);
            Ok(())
        });
        network::CANCELLED.store(false, Ordering::Relaxed);
        let interrupted = interrupted.unwrap();
        assert_eq!((interrupted.status, interrupted.answered), ("paused", 1));
        assert_eq!((backend.starts, backend.deletes), (1, deletes + 1));
        let complete = resume_native_discovery(&state, false, &mut backend, || Ok(())).unwrap();
        assert_eq!((complete.status, complete.exit_code()), ("complete", 0));
        assert_eq!((backend.starts, backend.deletes), (2, deletes + 2));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn receipt_failure_keeps_activation_state_and_marks_operation_failed() {
        let file = std::fs::File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
        let mut report = discovery::DiscoverReport {
            schema_version: 1,
            environment: EnvironmentId {
                cloud: Cloud::Us1,
                tenant: "0".repeat(32),
                view: "search-all".into(),
            },
            status: "complete".into(),
            active_pack_updated: true,
            captures: vec![],
            diagnostics: vec![],
            native_proof: None,
        };
        persist_discovery(file, &mut report);
        assert!(report.active_pack_updated);
        assert_eq!(report.status, "error");
        assert_eq!(report.diagnostics.len(), 1);
    }

    #[test]
    fn missing_credentials_release_preflight_receipt_for_retry() {
        let dir = test_directory();
        let request = dir.join("request.json");
        std::fs::write(
            &request,
            include_str!("../examples/mcp/discover.request.json"),
        )
        .unwrap();
        let pack = dir.join("pack.json");
        let receipt = dir.join("receipt.json");
        for attempt in 0..2 {
            let result = parsed_discovery(vec![
                "cqlmatic".into(),
                "env".into(),
                "discover".into(),
                "--execute".into(),
                "--request".into(),
                request.clone().into_os_string(),
                "--pack".into(),
                pack.clone().into_os_string(),
                "--receipt".into(),
                receipt.clone().into_os_string(),
                "--credentials-file".into(),
                dir.join("missing-credentials").into_os_string(),
            ]);
            assert_eq!(exit_code(&result), 2, "attempt {attempt}");
            assert_eq!(result.unwrap_err().code, "AUTH_FILE", "attempt {attempt}");
            assert!(!receipt.exists());
            assert!(!pack.exists());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn saved_native_searches_are_tagged_unless_the_user_opts_out() {
        use cqlmatic::network::SearchBackend;
        let dir = test_directory();
        let file = dir.join("credentials.json");
        let secret = json!({"client_id": "synthetic", "client_secret": "synthetic"});
        std::fs::write(&file, secret.to_string()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let request: discovery::DiscoverRequest =
            serde_json::from_str(include_str!("../examples/mcp/discover.request.json")).unwrap();
        for (flag, tagged) in [
            (None, true),
            (Some("--audit-correlation"), true),
            (Some("--no-audit-correlation"), false),
        ] {
            let words = "cqlmatic env discover --execute --state state.json".split(' ');
            let Some(Command::Env {
                command:
                    EnvCommand::Discover {
                        audit_correlation,
                        no_audit_correlation,
                        ..
                    },
            }) = Cli::try_parse_from(words.chain(flag)).unwrap().command
            else {
                panic!("expected parsed env discover command")
            };
            let mut client = saved_run_client(
                &request.environment,
                network::Credentials::load(Some(&file), &request.environment).unwrap(),
                audit_correlation,
                no_audit_correlation,
            )
            .unwrap();
            assert_eq!(client.stage_audit_key(&"0".repeat(64)), tagged, "{flag:?}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mcp_cli_dispatch_initializes_and_repeats_a_pending_step_offline() {
        let dir = test_directory();
        let request = dir.join("request.json");
        std::fs::write(
            &request,
            include_str!("../examples/mcp/discover.request.json"),
        )
        .unwrap();
        let state = dir.join("state.json");
        let pack = dir.join("pack.json");
        let receipt = dir.join("receipt.json");
        let first = env(EnvCommand::Discover {
            inventory_state: None,
            request: Some(request),
            execute: false,
            mcp: true,
            state: Some(state.clone()),
            answers: vec![],
            cancel: false,
            resume: false,
            max_seconds: None,
            dispatch: None,
            settle_cancelled: None,
            cleanup_status: false,
            audit_correlation: false,
            no_audit_correlation: false,
            write_lookup: None,
            settle_native: None,
            pack: Some(pack.clone()),
            credentials_file: None,
            receipt: Some(receipt.clone()),
            _json: AlwaysJson::default(),
        })
        .unwrap();
        assert_eq!(first, 3);
        assert!(state.exists());
        assert!(!pack.exists());
        assert!(!receipt.exists());
        let pending = env(EnvCommand::Discover {
            inventory_state: None,
            request: None,
            execute: false,
            mcp: true,
            state: Some(state),
            answers: vec![],
            cancel: false,
            resume: false,
            max_seconds: None,
            dispatch: None,
            settle_cancelled: None,
            cleanup_status: false,
            audit_correlation: false,
            no_audit_correlation: false,
            write_lookup: None,
            settle_native: None,
            pack: None,
            credentials_file: None,
            receipt: None,
            _json: AlwaysJson::default(),
        })
        .unwrap();
        assert_eq!(pending, 3);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parsed_mcp_cli_steps_accept_relative_and_absolute_answers_and_reject_bad_flags() {
        let dir = test_directory();
        let request = dir.join("request.json");
        std::fs::write(
            &request,
            include_str!("../examples/mcp/discover.request.json"),
        )
        .unwrap();
        let state = dir.join("state.json");
        let pack = dir.join("pack.json");
        let receipt = dir.join("receipt.json");
        let init = || {
            vec![
                OsString::from("cqlmatic"),
                "env".into(),
                "discover".into(),
                "--mcp".into(),
                "--request".into(),
                request.clone().into_os_string(),
                "--state".into(),
                state.clone().into_os_string(),
                "--pack".into(),
                pack.clone().into_os_string(),
                "--receipt".into(),
                receipt.clone().into_os_string(),
            ]
        };
        for flag in ["--execute", "--credentials-file"] {
            let mut args = init();
            args.push(flag.into());
            if flag == "--credentials-file" {
                args.push(dir.join("missing-credentials").into_os_string());
            }
            let result = parsed_discovery(args);
            assert_eq!(exit_code(&result), 2);
            assert_eq!(result.unwrap_err().code, "CLI_INPUT");
            assert!(!state.exists());
        }
        assert_eq!(parsed_discovery(init()).unwrap(), 3);
        let first = mcp::step(&state, &[]).unwrap();
        assert_eq!(first.status, "needs-probes");
        let run_step = |pair: &str| {
            parsed_discovery(vec![
                "cqlmatic".into(),
                "env".into(),
                "discover".into(),
                "--mcp".into(),
                "--state".into(),
                state.clone().into_os_string(),
                "--answer".into(),
                pair.into(),
            ])
        };
        let malformed = run_step("p-bad");
        assert_eq!(exit_code(&malformed), 2);
        assert_eq!(malformed.unwrap_err().code, "CLI_INPUT");
        for (index, relative) in [(0, true), (1, false)] {
            // The volume and datasets come first; the next search is the field listing.
            let pending = mcp::step(&state, &[]).unwrap();
            let p = &pending.probes[0];
            let answer = dir.join(format!("answer-{index}.json"));
            let (fixture, body) = if p["kind"] == "volume-dataset" {
                (
                    "examples/mcp/volume-dataset.json",
                    include_str!("../examples/mcp/volume-dataset.json"),
                )
            } else {
                (
                    "examples/mcp/fieldset.json",
                    include_str!("../examples/mcp/fieldset.json"),
                )
            };
            std::fs::write(&answer, body).unwrap();
            let path = if relative {
                PathBuf::from(fixture)
            } else {
                answer
            };
            let pair = format!("{}={}", p["probe_id"].as_str().unwrap(), path.display());
            assert_eq!(
                parsed_mcp_control(&state, "--dispatch", p["probe_id"].as_str()).unwrap(),
                3
            );
            assert_eq!(run_step(&pair).unwrap(), 3);
        }
        assert_eq!(mcp::step(&state, &[]).unwrap().answered, 2);
        assert!(!receipt.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parsed_mcp_cli_rejected_result_preserves_pack_and_unresolved_attempt() {
        let dir = test_directory();
        let request = dir.join("request.json");
        std::fs::write(
            &request,
            include_str!("../examples/mcp/discover.request.json"),
        )
        .unwrap();
        let state = dir.join("state.json");
        let pack = dir.join("pack.json");
        let receipt = dir.join("receipt.json");
        let environment =
            serde_json::from_slice::<discovery::DiscoverRequest>(&std::fs::read(&request).unwrap())
                .unwrap()
                .environment;
        let old = Pack::new(
            environment,
            discovery::timestamp(),
            environment::PackData::default(),
        )
        .unwrap();
        storage::Writer::acquire(&pack)
            .unwrap()
            .commit(&old)
            .unwrap();
        let before = std::fs::read(&pack).unwrap();
        assert_eq!(
            parsed_discovery(vec![
                "cqlmatic".into(),
                "env".into(),
                "discover".into(),
                "--mcp".into(),
                "--request".into(),
                request.into_os_string(),
                "--state".into(),
                state.clone().into_os_string(),
                "--pack".into(),
                pack.clone().into_os_string(),
                "--receipt".into(),
                receipt.clone().into_os_string(),
            ])
            .unwrap(),
            3
        );
        let id = mcp::step(&state, &[]).unwrap().probes[0]["probe_id"]
            .as_str()
            .unwrap()
            .to_string();
        let answer = dir.join("error.json");
        std::fs::write(&answer, r#"{"result":[],"error":"synthetic tool error"}"#).unwrap();
        assert_eq!(
            parsed_mcp_control(&state, "--dispatch", Some(&id)).unwrap(),
            3
        );
        let result = parsed_discovery(vec![
            "cqlmatic".into(),
            "env".into(),
            "discover".into(),
            "--mcp".into(),
            "--state".into(),
            state.clone().into_os_string(),
            "--answer".into(),
            format!("{}={}", id, answer.display()).into(),
        ]);
        assert_eq!(exit_code(&result), 3);
        assert_eq!(mcp::step(&state, &[]).unwrap().status, "cleanup-pending");
        assert_eq!(mcp::resumable_info(&state).unwrap()["in_flight"], true);
        assert_eq!(
            parsed_mcp_control(&state, "--resume", None)
                .unwrap_err()
                .code,
            "DISCOVERY_CLEANUP_PENDING"
        );
        assert_eq!(std::fs::read(&pack).unwrap(), before);
        assert!(!receipt.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parsed_mcp_cancel_waits_for_the_current_result_and_resumes_without_replaying_it() {
        let dir = test_directory();
        let state = dir.join("state.json");
        let pack = dir.join("pack.json");
        let receipt = dir.join("receipt.json");
        let request: discovery::DiscoverRequest =
            serde_json::from_str(include_str!("../examples/mcp/discover.request.json")).unwrap();
        mcp::init_resumable(request, &state, &pack, &receipt, mcp::Transport::Mcp).unwrap();
        assert_eq!(parsed_mcp_control(&state, "--cancel", None).unwrap(), 3);
        assert_eq!(mcp::resumable_info(&state).unwrap()["status"], "paused");
        assert_eq!(parsed_mcp_control(&state, "--resume", None).unwrap(), 3);
        let output = mcp::step(&state, &[]).unwrap();
        let id = output.probes[0]["probe_id"].as_str().unwrap();
        assert_eq!(
            parsed_mcp_control(&state, "--dispatch", Some(id)).unwrap(),
            3
        );
        assert_eq!(parsed_mcp_control(&state, "--cancel", None).unwrap(), 3);
        assert_eq!(
            mcp::resumable_info(&state).unwrap()["status"],
            "cancel-requested"
        );
        assert_eq!(
            parsed_mcp_control(&state, "--resume", None)
                .unwrap_err()
                .code,
            "DISCOVERY_CLEANUP_PENDING"
        );
        let result = dir.join("result.json");
        std::fs::write(&result, include_str!("../examples/mcp/volume-dataset.json")).unwrap();
        assert_eq!(
            parsed_mcp_control(
                &state,
                "--answer",
                Some(&format!("{id}={}", result.display()))
            )
            .unwrap(),
            3
        );
        assert_eq!(mcp::resumable_info(&state).unwrap()["status"], "paused");
        assert!(!pack.exists());
        assert!(!receipt.exists());
        assert_eq!(parsed_mcp_control(&state, "--resume", None).unwrap(), 3);
        let output = mcp::step(&state, &[]).unwrap();
        assert_eq!(output.answered, 1);
        assert!(!output.probes.iter().any(|probe| probe["probe_id"] == id));
        assert_eq!(mcp::resumable_info(&state).unwrap()["attempts"], 1);
        let before = std::fs::read(&state).unwrap();
        let incompatible = parsed_discovery(vec![
            "cqlmatic".into(),
            "env".into(),
            "discover".into(),
            "--mcp".into(),
            "--state".into(),
            state.into_os_string(),
            "--cancel".into(),
            "--resume".into(),
        ]);
        assert_eq!(incompatible.unwrap_err().code, "CLI_INPUT");
        assert_eq!(std::fs::read(dir.join("state.json")).unwrap(), before);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parsed_native_cancel_does_not_signal_a_locked_owner() {
        let dir = test_directory();
        let state = dir.join("state.json");
        let request: discovery::DiscoverRequest =
            serde_json::from_str(include_str!("../examples/mcp/discover.request.json")).unwrap();
        mcp::init_resumable(
            request,
            &state,
            &dir.join("pack.json"),
            &dir.join("receipt.json"),
            mcp::Transport::Native,
        )
        .unwrap();
        let before = std::fs::read(&state).unwrap();
        let owner = storage::Writer::acquire(&state).unwrap();
        let result = parsed_discovery(vec![
            "cqlmatic".into(),
            "env".into(),
            "discover".into(),
            "--execute".into(),
            "--state".into(),
            state.clone().into_os_string(),
            "--cancel".into(),
        ]);
        let diagnostic = result.unwrap_err();
        assert_eq!(diagnostic.code, "PACK_BUSY");
        assert!(diagnostic.message.contains("Ctrl-C"));
        assert_eq!(std::fs::read(&state).unwrap(), before);
        drop(owner);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn import_durability_report_preserves_updated_state_and_exit_two() {
        let d = Diagnostic::error("PACK_DURABILITY", "injected directory sync failure");
        let (report, code) =
            import_commit_result(Path::new("active.json"), "fixture-digest", Err(d)).unwrap();
        assert_eq!(code, 2);
        assert_eq!(report["status"], "error");
        assert_eq!(report["active_pack_updated"], true);
        assert_eq!(report["durability_confirmed"], false);
        assert_eq!(report["diagnostics"][0]["code"], "PACK_DURABILITY");
    }

    #[test]
    fn hint_save_merges_a_refresh_import_after_an_earlier_inventory_read() {
        let dir = test_directory();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        setup_cli::protect_directory(&dir).unwrap();
        let path = dir.join("inventory.json");
        let now = discovery::timestamp();
        let target = EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "search-all".into(),
        };
        let mut initial = InventoryState::new(&now).unwrap();
        initial
            .confirm(
                target.clone(),
                inventory::TargetScope::SelectedSources,
                "Synthetic target".into(),
                vec![Scope {
                    repo: Some("sample".into()),
                    ..Scope::default()
                }],
                &now,
            )
            .unwrap();
        let earlier = SavedInventory {
            selected: Selected::given(path.clone()),
            state: initial.clone(),
            active_pack: None,
        };
        let mut imported = initial;
        let host = serde_json::to_vec(&json!({"schema_version":1,"environment":target,
            "session_id":"synthetic-session","verified_at":now,"mechanism":"provider-enforced-search-lifetime",
            "max_search_seconds":300,"capability_reference":"Synthetic provider capability",
            "verification_evidence":"Synthetic session verification of provider search lifetime"})).unwrap();
        let id = imported
            .prepare_refresh("synthetic-session".into(), &host, false, &now)
            .unwrap();
        let arguments = imported
            .dispatch_refresh(&id, "synthetic-session", &now)
            .unwrap();
        let result = br##"{"result":[{"#repo":"imported","events":1}]}"##;
        let settlement = serde_json::to_vec(&json!({"schema_version":1,"attempt_id":id,
            "environment":target,"session_id":"synthetic-session","arguments":arguments,
            "termination":"completed","recorded_at":now,"result_sha256":sha256_hex(result),
            "evidence":"Synthetic exact-attempt completion evidence"}))
        .unwrap();
        imported.settle_refresh(&id, &settlement, &now).unwrap();
        imported.import_refresh(&id, result, &now).unwrap();
        storage::Writer::acquire(&path)
            .unwrap()
            .commit_bytes(
                &serde_json::to_vec(&imported).unwrap(),
                inventory::MAX_STATE_BYTES,
            )
            .unwrap();

        let (added, notifications) = save_inventory_hints(
            &earlier,
            vec![],
            vec![InventoryHint {
                source: Scope {
                    repo: Some("query-hint".into()),
                    ..Scope::default()
                },
                fields: vec!["user".into()],
            }],
        )
        .unwrap();
        assert_eq!((added, notifications), (0, 2));
        let saved = read_inventory_state(&Selected::given(path.clone())).unwrap();
        assert_eq!(
            serde_json::to_value(&saved.refresh_attempts).unwrap(),
            serde_json::to_value(&imported.refresh_attempts).unwrap()
        );
        assert_eq!(saved.pending_inventory.len(), 2);
        assert!(
            saved
                .pending_inventory
                .iter()
                .all(|work| work.notified_revision == 0)
        );
        for repo in ["imported", "query-hint"] {
            assert!(
                saved
                    .pending_inventory
                    .iter()
                    .any(|work| work.source.repo.as_deref() == Some(repo))
            );
        }
        let before = std::fs::read(&path).unwrap();
        assert_eq!(
            save_inventory_hints(&earlier, vec![], vec![]).unwrap(),
            (0, 2)
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
