//! Writes the user-level hooks for clients with a supported settings file.
use super::{CaptureArgs, Client, GUARD_EVENT, HookName};
use crate::{inventory_cli, setup_cli};
use clap::ValueEnum;
use cqlmatic::{
    contracts::{Context, Diagnostic},
    mcp,
    setup::SEARCH_TOOL,
    storage,
};
use serde::Serialize;
use serde_json::{Value, json, value::RawValue};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    process::{self, Stdio},
    sync::mpsc,
    time::{Duration, Instant, SystemTime},
};

const MAX_SETTINGS_BYTES: u64 = 8 * 1024 * 1024;
const POST_TOOL_USE: &str = "PostToolUse";
const POST_TOOL_USE_FAILURE: &str = "PostToolUseFailure";
const COPILOT_EVENT: &str = "postToolUse";
/// Long enough for a check against a large map; after it the client runs the search unchecked.
const GUARD_TIMEOUT_SECONDS: u64 = 5;
const MAX_GUARD_TIMEOUT_SECONDS: u64 = 600;
const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const CHECK_REPOSITORY: &str = "cqlmatic-guard-health-check";
const CHECK_QUERY: &str = "#repo=synthetic | sort(_count) | head(10)";
const CHECK_CODE: &str = "CQL_SORT_HEAD";
const MAX_ANSWER_BYTES: u64 = 65_536;

#[derive(Clone, Copy)]
struct HandlerPolicy {
    client: Client,
    shell: Shell,
    is_guard: bool,
}

struct Managed {
    name: &'static str,
    event: &'static str,
    entry: Value,
    previous_matcher: Option<String>,
    wanted: bool,
    policy: Option<HandlerPolicy>,
}

/// A hook with entries under several events has the greatest of their statuses.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Absent,
    Present,
    Removed,
    Added,
    Manual,
}

pub(super) fn run(args: &CaptureArgs) -> Result<i32, Diagnostic> {
    if args.server.is_empty() {
        return Err(crate::input_error("--server must be non-empty."));
    }
    let client = args.client;
    let name = client
        .to_possible_value()
        .expect("A capture client has a name");
    let (capture, guard) = chosen(&args.hooks, client)?;
    let removing = !capture && !guard;
    let mut next_actions = Vec::new();
    let mut refusal = None;
    let _lock;
    let (path, events, command, entry, statuses, installed, changed) = if let Some(path) =
        config_path(client)?
    {
        let copilot = is_copilot(client);
        let (command, managed, launches, legacy) = if copilot {
            // The Copilot clients read the same file and send the same payload, so they share
            // one entry. A second entry would run the capture twice for every search.
            let shared = Client::CopilotCli
                .to_possible_value()
                .expect("A capture client has a name");
            let bash = command(args, shared.get_name(), Shell::Bash)?;
            let powershell = command(args, shared.get_name(), Shell::PowerShell)?;
            let launches = vec![
                Launch::new(args, shared.get_name(), Shell::Bash, &bash)?,
                Launch::new(args, shared.get_name(), Shell::PowerShell, &powershell)?,
            ];
            (
                json!({"bash": bash, "powershell": powershell}),
                vec![Managed {
                    name: "capture",
                    event: COPILOT_EVENT,
                    entry: json!({"type": "command", "bash": bash, "powershell": powershell}),
                    previous_matcher: None,
                    wanted: capture,
                    policy: None,
                }],
                launches,
                None,
            )
        } else {
            let shell = Shell::for_client(client);
            let direct = command(args, name.get_name(), shell)?;
            let command = shell.fail_open(&direct, args.program.is_none());
            let launches = vec![Launch::new(args, name.get_name(), shell, &direct)?];
            let legacy = legacy_launch(args, client, name.get_name());
            let server = super::codex_server(client, &args.server);
            let matcher = matcher("mcp__", &server, "__.*");
            let mut guard_entry = json!({"matcher": matcher, "hooks": [{
                "type": "command", "command": command, "timeout": GUARD_TIMEOUT_SECONDS,
            }]});
            if client == Client::ClaudeCode {
                guard_entry["hooks"][0]["onFailure"] = json!("continue");
            }
            let capture_matcher = format!("mcp__.+__({SEARCH_TOOL}|execute_tool)$");
            let mut entries = [matcher_hook(&capture_matcher, &command, true), guard_entry];
            // Claude Code on Windows would otherwise pick Git Bash whenever it is installed.
            if cfg!(windows) && client == Client::ClaudeCode {
                for entry in &mut entries {
                    entry["hooks"][0]["shell"] = json!("powershell");
                }
            }
            let [capture_entry, guard_entry] = entries;
            let capture_policy = Some(HandlerPolicy {
                client,
                shell,
                is_guard: false,
            });
            // Claude Code reports a failed call as an event of its own, not as PostToolUse. Only
            // the hook of the search's own server counts it.
            let mut failure_entry = capture_entry.clone();
            failure_entry["matcher"] = json!(matcher);
            let failures = (client == Client::ClaudeCode).then_some(Managed {
                name: "capture",
                event: POST_TOOL_USE_FAILURE,
                entry: failure_entry,
                previous_matcher: None,
                wanted: capture,
                policy: capture_policy,
            });
            let mut managed = vec![Managed {
                name: "capture",
                event: POST_TOOL_USE,
                entry: capture_entry,
                previous_matcher: Some(matcher),
                wanted: capture,
                policy: capture_policy,
            }];
            managed.extend(failures);
            managed.push(Managed {
                name: "guard",
                event: GUARD_EVENT,
                entry: guard_entry,
                previous_matcher: None,
                wanted: guard,
                policy: Some(HandlerPolicy {
                    client,
                    shell,
                    is_guard: true,
                }),
            });
            (json!(command), managed, launches, legacy)
        };
        let mut entry = json!({"hooks": {}});
        for hook in managed.iter().filter(|hook| hook.wanted) {
            entry["hooks"][hook.event] = json!([&hook.entry]);
        }
        if copilot {
            entry["version"] = json!(1);
        }
        let events: Vec<_> = managed
            .iter()
            .filter(|hook| hook.wanted)
            .map(|hook| hook.event)
            .collect();

        let destination = path
            .to_str()
            .ok_or_else(|| {
                file_error(
                    "LOCAL_PATH",
                    &path,
                    "Cannot report a non-Unicode settings path",
                )
            })?
            .to_owned();
        // A settings file kept elsewhere and linked into place, as dotfile managers do, is
        // edited where it really is. The link itself is left alone.
        let configured = path;
        #[cfg(unix)]
        let path = match fs::symlink_metadata(&configured) {
            Ok(meta) if meta.file_type().is_symlink() => {
                fs::canonicalize(&configured).unwrap_or_else(|_| configured.clone())
            }
            _ => configured.clone(),
        };
        #[cfg(not(unix))]
        let path = configured.clone();
        // A reason names the real file, and the link that led to it.
        let location = match path.to_str() {
            Some(real) if path != configured => format!("{real}, linked from {destination}"),
            Some(_) => destination.clone(),
            None => {
                return Err(file_error(
                    "LOCAL_PATH",
                    &path,
                    "Cannot use a non-Unicode settings path",
                ));
            }
        };
        let user = current_user()?;
        let manual = |reason: String| Plan {
            edit: Edit::Manual(reason),
            statuses: vec![Status::Manual; managed.len()],
            others: Vec::new(),
            servers: BTreeMap::new(),
        };
        let plan = |settings: &Settings| {
            match settings {
            Settings::Missing => Plan {
                edit: if events.is_empty() {
                    Edit::Unchanged
                } else {
                    let mut bytes = serde_json::to_vec_pretty(&entry).expect("JSON serializes");
                    bytes.push(b'\n');
                    Edit::Write(bytes)
                },
                statuses: managed
                    .iter()
                    .map(|hook| {
                        if hook.wanted {
                            Status::Added
                        } else {
                            Status::Absent
                        }
                    })
                    .collect(),
                others: Vec::new(),
                servers: BTreeMap::new(),
            },
            // Clients fail to read a settings file that starts with a byte order mark.
            Settings::File(snapshot) if snapshot.bytes.starts_with(b"\xEF\xBB\xBF") => manual(
                "Settings start with a byte order mark. Save the file as UTF-8 without it, then retry".into(),
            ),
            Settings::File(snapshot) => {
                match edit(&snapshot.bytes, &managed, &launches, legacy.as_ref()) {
                    // A file its owner made read-only is theirs to change.
                    Ok(Plan {
                        edit: Edit::Write(_),
                        ..
                    }) if snapshot.read_only() => manual("Settings are read-only".into()),
                    Ok(plan) => plan,
                    Err(reason) => manual(reason),
                }
            }
            Settings::Manual(reason) => manual((*reason).into()),
            Settings::NonRegular => manual("Settings must be a regular file".into()),
        }
        };
        let read = || {
            read_settings(&path, &user).map_err(|mut error| {
                if !args.dry_run {
                    match mark(args, &path, &[], |_| true) {
                        Ok(true) => error.message.push_str(" Removed the inventory hook note because the installed hooks could not be confirmed."),
                        Err(marker_error) => error.message.push_str(&format!(" Could not update the inventory hook note. {}", marker_error.message)),
                        Ok(false) => {}
                    }
                }
                error
            })
        };
        let mut settings = read()?;
        let mut planned = plan(&settings);
        let mut failure = None;
        if !args.dry_run && matches!(planned.edit, Edit::Write(_)) {
            // The lock stays beside the configured path, in the client's own folder.
            match lock_installation(&configured, &path) {
                Ok(Some(lock)) => {
                    _lock = lock;
                    if let Settings::File(snapshot) = &settings {
                        for name in leftover_names(&path, snapshot.stamp.identity) {
                            #[expect(
                                clippy::disallowed_methods,
                                reason = "The name has the hook installer's own temporary form and leads to the settings file, which keeps its other name."
                            )]
                            let _ = fs::remove_file(name);
                        }
                    }
                    // Another installation may have written while this one waited for the lock.
                    settings = read()?;
                    planned = plan(&settings);
                }
                Ok(None) => {
                    return Err(Diagnostic::error(
                        "LOCAL_IO",
                        "Another hook installation is running. Retry.",
                    ));
                }
                Err(error) => failure = Some(error),
            }
        }
        if matches!(settings, Settings::NonRegular) {
            refusal = Some(file_error(
                "LOCAL_FILE_TYPE",
                &path,
                "Settings must be a regular file",
            ));
        }
        let Plan {
            edit,
            statuses,
            others,
            servers,
        } = planned;
        let settled = !statuses.contains(&Status::Manual);
        let mut by_name = BTreeMap::new();
        for (hook, status) in managed.iter().zip(statuses) {
            let strongest = by_name.entry(hook.name).or_insert(status);
            *strongest = status.max(*strongest);
        }
        for other in others {
            next_actions.push(format!("{other} ({location})."));
        }
        let shell = Shell::for_client(client);
        let own = super::codex_server(client, &args.server);
        let program = args.program.as_ref().map_or_else(String::new, |program| {
            format!(" {}", shell.argument("--program", program))
        });
        for (server, same_program) in servers {
            if super::codex_server(client, &server) == own {
                continue;
            }
            let other = CaptureArgs {
                server: server.clone(),
                ..args.clone()
            };
            let (program, hint) = if same_program {
                (program.as_str(), "")
            } else {
                ("", " If that install used --program, add the same one.")
            };
            next_actions.push(format!(
                "Hooks for this client and inventory are also installed under another server name, {}. If the client does not use that name, remove them with `cqlmatic{} --install --hooks none{program}`.{hint}",
                shell.quote(&server),
                arguments(&other, name.get_name(), shell)?
            ));
        }
        if !events.is_empty()
            && let Settings::File(snapshot) = &settings
            && settings_value(&snapshot.bytes, []).is_ok_and(|value| switched_off(client, &value))
        {
            next_actions.push(format!(
                "Every hook of this client is switched off ({OFF_SWITCH} in {location}), so these do not run. Remove that setting or set it to false."
            ));
        }
        let by_hand = if removing {
            let registered = if copilot { Client::CopilotCli } else { client };
            let registered = registered
                .to_possible_value()
                .expect("A capture client has a name");
            format!(
                "delete by hand the entries whose command contains `env capture --client {}` and names the server {own} and the state file {}. Keep the entries of other servers and state files",
                registered.get_name(),
                inventory_cli::state_location(args.state.clone())?.display()
            )
        } else {
            "merge the reported entry by hand".into()
        };
        let (installed, changed) = match edit {
            Edit::Manual(reason) => {
                next_actions.push(if removing {
                    format!("{reason} ({location}). Nothing was removed. To remove the hooks, {by_hand}.")
                } else {
                    format!("{reason} ({location}). Review and {by_hand}.")
                });
                (false, false)
            }
            Edit::Unchanged => (settled, false),
            Edit::Write(bytes) => {
                if bytes.len() as u64 > MAX_SETTINGS_BYTES {
                    return Err(file_error(
                        "LOCAL_SIZE",
                        &path,
                        "Updated settings exceed the byte limit",
                    ));
                }
                if args.dry_run {
                    (false, true)
                } else {
                    let outcome = match failure.take() {
                        Some(error) => Err(error),
                        None => replace(&path, settings, &user, &bytes),
                    };
                    match outcome {
                        Ok(warning) => {
                            next_actions.extend(warning);
                            (settled, true)
                        }
                        // The entry is still reported, so it can be added by hand.
                        Err(error) => {
                            next_actions
                                .push(format!("{} If this persists, {by_hand}.", error.message));
                            refusal = Some(error);
                            (false, false)
                        }
                    }
                }
            }
        };
        if client == Client::Codex && !events.is_empty() {
            next_actions.push("Review and trust the hooks with /hooks before they run.".into());
        }
        if !args.dry_run {
            let certain = settled && refusal.is_none();
            let hooks: Vec<_> = by_name
                .iter()
                .filter(|(_, status)| certain && matches!(status, Status::Present | Status::Added))
                .map(|(name, _)| *name)
                .collect();
            match mark(args, &path, &hooks, |server| match read_settings(&path, &user) {
                Ok(Settings::File(snapshot)) => has_capture(args, server, &snapshot.bytes),
                Ok(Settings::Missing) => false,
                _ => true,
            }) {
                Ok(_) if !certain => next_actions.push(
                    "The inventory hook note could not confirm the installed hooks. Review the settings before relying on capture."
                        .into(),
                ),
                Ok(_) => {}
                Err(error) => next_actions.push(format!(
                    "Could not update the inventory hook note. {}",
                    error.message
                )),
            }
        }
        let statuses: serde_json::Map<_, _> = by_name
            .into_iter()
            .map(|(name, status)| (name.to_owned(), json!(status)))
            .collect();
        (
            Some(destination),
            events,
            command,
            entry,
            statuses,
            installed,
            changed,
        )
    } else {
        if !capture {
            return Err(crate::input_error(
                "This client's hook is added by hand, so --hooks must include capture.",
            ));
        }
        let command = command(args, name.get_name(), Shell::for_client(client))?;
        let (path, event, entry) = manual_entry(client, &args.server, &command);
        next_actions.push(match client {
            Client::Cline => "Add the reported script as an executable PostToolUse file. The editor extension uses ~/Documents/Cline/Hooks/PostToolUse.".into(),
            Client::Generic => "Run the command after a tool call and pass a JSON object with tool_name, tool_input and tool_response on stdin.".into(),
            _ => format!("Merge the reported entry into {}.", path.expect("A documented settings path")),
        });
        (
            path.map(str::to_owned),
            event.into_iter().collect(),
            json!(command),
            entry,
            serde_json::Map::from_iter([("capture".to_owned(), json!(Status::Manual))]),
            false,
            false,
        )
    };
    if guard {
        next_actions.push("The pre-search guard can deny queries with unresolved blocking warnings. For result capture alone, use --hooks capture instead.".into());
    }
    if !removing {
        next_actions.push(spelling(client, &args.server));
    }
    let kept = removing
        && statuses
            .values()
            .any(|status| *status == json!(Status::Manual));
    crate::output(
        &json!({
            "path": path, "events": events, "command": command, "entry": entry,
            "hooks": statuses, "installed": installed, "changed": changed,
            "dry_run": args.dry_run, "next_actions": next_actions,
        }),
        false,
    )?;
    refusal.map_or(Ok(i32::from(kept)), Err)
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Health {
    Ok,
    NoSettings,
    UnreadableSettings,
    NotInstalled,
    WrongMatcher,
    Unusable,
    Outdated,
    Unverifiable,
    Disabled,
    LaunchFailed,
    Timeout,
    NoAnswer,
    InvalidAnswer,
    WrongAnswer,
    CheckFailed,
}

impl Health {
    fn needs_upgrade(self, installed_version: Option<&str>) -> bool {
        match self {
            Self::WrongMatcher
            | Self::Unusable
            | Self::Outdated
            | Self::NoAnswer
            | Self::InvalidAnswer
            | Self::WrongAnswer => true,
            Self::Unverifiable => installed_version
                .and_then(|found| compare_versions(found, CURRENT_VERSION))
                .is_none_or(|ord| ord.is_lt()),
            Self::Ok
            | Self::NoSettings
            | Self::UnreadableSettings
            | Self::NotInstalled
            | Self::Disabled
            | Self::LaunchFailed
            | Self::CheckFailed
            | Self::Timeout => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum MapHealth {
    Ready,
    None,
    Unreadable,
}

struct RegisteredGuard {
    command: String,
    invocation: &'static str,
    timeout_seconds: u64,
    launcher: Option<Vec<String>>,
    switched_off: bool,
}

pub(super) fn check(args: &CaptureArgs) -> Result<i32, Diagnostic> {
    if args.server.is_empty() {
        return Err(crate::input_error("--server must be non-empty."));
    }
    let client = args.client;
    if !super::guards(client) {
        return Err(crate::input_error(
            "Only claude-code and codex have the guard hook.",
        ));
    }
    let name = client
        .to_possible_value()
        .expect("A capture client has a name");
    let client_name = name.get_name();
    let path = config_path(client)?.expect("A client with the guard has a settings file");
    let shell = Shell::for_client(client);
    let direct = command(args, client_name, shell)?;
    let launches = [Launch::new(args, client_name, shell, &direct)?];
    let legacy = legacy_launch(args, client, client_name);
    let server = super::codex_server(client, &args.server);
    let location = inventory_cli::state_location(args.state.clone())?;
    let inventory = inventory_cli::default_inventory::follow(location.clone());
    let state = match &inventory {
        Ok(selected) => selected.path.clone(),
        Err(_) => location,
    };
    let registered = registered_guard(
        &path,
        client,
        shell,
        &launches,
        legacy.as_ref(),
        &shell.fail_open(&direct, true),
        &matcher("mcp__", &server, "__.*"),
    );
    let (guard, reason, installed_version, timeout_seconds, elapsed_ms) = match &registered {
        Ok(reg) => {
            let payload = json!({
                "hook_event_name": GUARD_EVENT,
                "session_id": CHECK_REPOSITORY,
                "tool_use_id": CHECK_REPOSITORY,
                "tool_name": format!("mcp__{server}__{SEARCH_TOOL}"),
                "tool_input": {"repository": CHECK_REPOSITORY, "query_string": CHECK_QUERY},
            });
            let started = Instant::now();
            let deadline = started + Duration::from_secs(reg.timeout_seconds);
            let functional = run_registered(&reg.command, payload.to_string().as_bytes(), deadline)
                .map_or_else(|health| health, |answer| judge(&answer));
            let (health, reason, installed_version) = if functional == Health::Ok {
                verify_launcher_version(shell, reg.launcher.as_deref(), deadline)
            } else {
                (functional, None, None)
            };
            let (health, reason) = if health == Health::Ok && reg.switched_off {
                (
                    Health::Disabled,
                    Some(format!("the settings hold {OFF_SWITCH}")),
                )
            } else {
                (health, reason)
            };
            let elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
            (
                health,
                reason,
                installed_version,
                reg.timeout_seconds,
                Some(elapsed_ms),
            )
        }
        Err((health, reason)) => (*health, reason.clone(), None, GUARD_TIMEOUT_SECONDS, None),
    };
    let read = inventory.and_then(|selected| {
        if !setup_cli::private_input_exists(&selected.path)
            .map_err(|error| selected.explain(error))?
        {
            return Ok(None);
        }
        Ok(crate::read_inventory(&selected, true, &mut Context::default(), None)?.0)
    });
    let (map, map_error) = match read {
        Ok(Some(saved)) if saved.active_pack.is_some() => (MapHealth::Ready, None),
        Ok(_) => (MapHealth::None, None),
        Err(error) => (MapHealth::Unreadable, Some(error)),
    };
    let healthy = guard == Health::Ok;
    let needs_upgrade = guard.needs_upgrade(installed_version.as_deref());
    if args.json {
        let mut report = json!({
            "healthy": healthy,
            "guard": guard,
            "reason": reason,
            "needs_upgrade": needs_upgrade,
            "installed_version": installed_version,
            "expected_version": CURRENT_VERSION,
            "map": map,
            "client": client_name,
            "command": registered.as_ref().ok().map(|reg| reg.command.as_str()),
            "invocation": registered.as_ref().ok().map(|reg| reg.invocation),
            "timeout_seconds": registered.as_ref().ok().map(|reg| reg.timeout_seconds),
            "elapsed_ms": elapsed_ms,
            "settings_path": path,
            "state_path": state,
        });
        if let Some(error) = &map_error {
            report["map_reason"] = json!(error.message);
        }
        crate::output(&report, false)?;
    } else {
        let settings = path.display();
        let install = format!(
            "cqlmatic env capture --install --client {client_name} --server {server} (and the same --state)"
        );
        let install = if registered
            .as_ref()
            .is_ok_and(|reg| reg.invocation != "direct")
        {
            format!("{install} and the intended --program launcher")
        } else {
            install
        };
        let guard = match guard {
            Health::Ok => {
                format!(
                    "the {client_name} guard in {settings} blocked a synthetic search with {CHECK_CODE} (cqlmatic {CURRENT_VERSION})"
                )
            }
            Health::NoSettings => {
                format!("{settings} does not exist; install the {client_name} guard with {install}")
            }
            Health::UnreadableSettings => match reason.as_deref() {
                Some(detail) => {
                    format!("{settings} cannot be read as {client_name} hook settings ({detail})")
                }
                None => format!("{settings} cannot be read as {client_name} hook settings"),
            },
            Health::NotInstalled => format!(
                "{settings} has no CQLmatic guard for {client_name} with this server and state; install it with {install}"
            ),
            Health::WrongMatcher => format!(
                "the {client_name} guard in {settings} does not match the tool names mcp__{server}__*; install it again with {install}"
            ),
            Health::Unusable => match reason.as_deref() {
                Some(detail) => format!(
                    "the {client_name} guard in {settings} cannot block searches safely ({detail}); install it again with {install}"
                ),
                None => format!(
                    "the {client_name} guard in {settings} cannot block searches safely; install it again with {install}"
                ),
            },
            Health::Outdated => format!(
                "the {client_name} guard in {settings} runs cqlmatic {}, older than {CURRENT_VERSION}; upgrade {client_name} with {install}",
                installed_version.as_deref().unwrap_or("unknown")
            ),
            Health::Unverifiable => {
                let detail = reason.as_deref().unwrap_or("unknown version");
                let action = if !needs_upgrade {
                    "run --check with the installed version".to_owned()
                } else if registered.is_err() {
                    "review custom or duplicate guard registrations and their --program launchers"
                        .to_owned()
                } else {
                    format!("verify the launcher or upgrade {client_name} with {install}")
                };
                format!(
                    "the {client_name} guard in {settings} could not be verified for cqlmatic {CURRENT_VERSION} ({detail}); {action}"
                )
            }
            Health::Disabled => format!(
                "the {client_name} guard is installed, but every hook is switched off in {settings} ({OFF_SWITCH}); remove that setting or set it to false"
            ),
            Health::CheckFailed => format!(
                "the {client_name} guard reported a failed check; verify the configured executable and any --program launcher"
            ),
            Health::LaunchFailed => {
                format!("the shell that runs the {client_name} guard command could not start")
            }
            Health::Timeout => {
                format!(
                    "the {client_name} guard command gave no answer within {timeout_seconds} seconds"
                )
            }
            Health::NoAnswer => format!(
                "the guard command printed nothing for {client_name}, so its program is missing, failing or older than the guard; install it again with {install}"
            ),
            Health::InvalidAnswer => format!(
                "the {client_name} guard command printed something other than a hook answer; install it again with {install}"
            ),
            Health::WrongAnswer => format!(
                "the {client_name} guard command did not block the synthetic search, so its program may be older than this release; install it again with {install}"
            ),
        };
        let map = match map {
            MapHealth::Ready => "map=ready".to_owned(),
            MapHealth::None => "map=none".into(),
            MapHealth::Unreadable
                if let Some(error) = map_error
                    .as_ref()
                    .filter(|error| inventory_cli::default_inventory::is_explained(error)) =>
            {
                format!(
                    "map=unreadable (the guard checks without the map: {})",
                    error.message
                )
            }
            MapHealth::Unreadable => format!(
                "map=unreadable ({} cannot be read, so the guard checks without the map)",
                state.display()
            ),
        };
        let verdict = if healthy { "ok" } else { "failed" };
        crate::line(&crate::human(&format!("{verdict}: {guard}; {map}")))?;
    }
    Ok(if healthy { 0 } else { 1 })
}

const OFF_SWITCH: &str = r#""disableAllHooks": true"#;

/// Whether the client's own setting keeps every hook in these settings from running.
fn switched_off(client: Client, settings: &Value) -> bool {
    client == Client::ClaudeCode && settings["disableAllHooks"] == true
}

fn validate_guard_handler(
    client: Client,
    shell: Shell,
    handler: &Value,
    wrapper_kind: WrapperKind,
) -> Result<u64, String> {
    match wrapper_kind {
        WrapperKind::Direct | WrapperKind::Wrapped => {}
        WrapperKind::LegacyWrapped => {
            return Err("legacy shell wrapper can leak failure output".into());
        }
        WrapperKind::Bare => {
            return Err("command is missing the fail-open shell wrapper".into());
        }
    }
    if handler.get("type").and_then(Value::as_str) != Some("command") {
        return Err("handler type must be \"command\"".into());
    }
    match handler.get("async") {
        None | Some(Value::Bool(false)) => {}
        Some(_) => return Err("handler must run synchronously without async=true".into()),
    }
    let shell_ok = match (client, shell, handler.get("shell")) {
        (Client::ClaudeCode, Shell::PowerShell, Some(Value::String(value))) => {
            value == "powershell"
        }
        (Client::ClaudeCode, Shell::Bash, None) => true,
        (Client::ClaudeCode, Shell::Bash, Some(Value::String(value))) => value == "bash",
        (Client::Codex, _, None) => true,
        _ => false,
    };
    if !shell_ok {
        return Err(match (client, shell) {
            (Client::ClaudeCode, Shell::PowerShell) => {
                "Windows Claude Code guard requires shell \"powershell\"".into()
            }
            (Client::ClaudeCode, Shell::Bash) => {
                "Unix Claude Code guard allows only absent shell or \"bash\"".into()
            }
            _ => "guard handler has an unsupported shell setting".into(),
        });
    }
    let failure_policy_ok = match (client, handler.get("onFailure")) {
        (Client::ClaudeCode, Some(Value::String(value))) => value == "continue",
        (Client::Codex, None) => true,
        _ => false,
    };
    if !failure_policy_ok {
        return Err(if client == Client::ClaudeCode {
            "Claude Code guard requires onFailure \"continue\"".into()
        } else {
            "Codex guard does not accept an onFailure override".into()
        });
    }
    let Some(seconds) = handler
        .get("timeout")
        .and_then(Value::as_u64)
        .filter(|&seconds| (1..=MAX_GUARD_TIMEOUT_SECONDS).contains(&seconds))
    else {
        return Err(format!(
            "timeout must be an integer between 1 and {MAX_GUARD_TIMEOUT_SECONDS} seconds"
        ));
    };
    Ok(seconds.min(GUARD_TIMEOUT_SECONDS))
}

fn registered_guard(
    path: &Path,
    client: Client,
    shell: Shell,
    launches: &[Launch],
    legacy: Option<&Launch>,
    installed: &str,
    expected: &str,
) -> Result<RegisteredGuard, (Health, Option<String>)> {
    let real = fs::canonicalize(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            match fs::symlink_metadata(path) {
                Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound => {
                    (Health::NoSettings, None)
                }
                _ => (
                    Health::UnreadableSettings,
                    Some("settings path is a broken symbolic link".into()),
                ),
            }
        } else {
            (Health::UnreadableSettings, None)
        }
    })?;
    let bytes = storage::read_bytes(&real, MAX_SETTINGS_BYTES)
        .map_err(|_| (Health::UnreadableSettings, None))?;
    let settings = settings_value(&bytes, [GUARD_EVENT])
        .map_err(|reason| (Health::UnreadableSettings, Some(reason)))?;
    let entries = settings["hooks"][GUARD_EVENT].as_array();
    let mut valid = Vec::new();
    let mut unusable_reasons = Vec::new();
    let mut wrong_matcher = 0usize;
    let mut unverifiable = 0usize;

    for entry in entries.into_iter().flatten() {
        let Some(entry_obj) = entry.as_object() else {
            return Err((
                Health::UnreadableSettings,
                Some("hooks.PreToolUse entries must be JSON objects".into()),
            ));
        };
        let Some(hooks_value) = entry_obj.get("hooks") else {
            continue;
        };
        let Some(handlers) = hooks_value.as_array() else {
            return Err((
                Health::UnreadableSettings,
                Some("hooks.PreToolUse entry hooks must be a JSON array".into()),
            ));
        };
        for handler in handlers {
            if !handler.is_object() {
                return Err((
                    Health::UnreadableSettings,
                    Some("hook handlers must be JSON objects".into()),
                ));
            }
            let Some(command) = handler.get("command").and_then(Value::as_str) else {
                continue;
            };
            let current = launches
                .first()
                .and_then(|launch| launch.check_cqlmatic_launcher(command, installed));
            let old_shell =
                current.is_none() && legacy.is_some_and(|launch| owns_legacy(launch, &[command]));
            let custom_target = current.is_none()
                && !old_shell
                && launches
                    .iter()
                    .chain(legacy)
                    .any(|launch| launch.mentions_target(command));
            if current.is_none() && !old_shell && !custom_target {
                continue;
            }
            if custom_target {
                unverifiable += 1;
                continue;
            }
            if entry_obj.get("matcher").and_then(Value::as_str) != Some(expected) {
                wrong_matcher += 1;
                continue;
            }
            if old_shell {
                unusable_reasons
                    .push("legacy cmd.exe wrapper must be upgraded to PowerShell".into());
                continue;
            }
            let (wrapper_kind, launcher) = current.expect("checked current launcher");
            match validate_guard_handler(client, shell, handler, wrapper_kind) {
                Ok(timeout_seconds) => valid.push(RegisteredGuard {
                    command: command.to_owned(),
                    invocation: wrapper_kind.as_str(),
                    timeout_seconds,
                    launcher,
                    switched_off: switched_off(client, &settings),
                }),
                Err(reason) => unusable_reasons.push(reason),
            }
        }
    }

    let total = valid.len() + unusable_reasons.len() + wrong_matcher + unverifiable;
    if total == 0 {
        return Err((Health::NotInstalled, None));
    }
    if valid.len() == 1 && total == 1 {
        return Ok(valid.pop().expect("single valid guard"));
    }
    if total > 1 {
        if let Some(detail) = unusable_reasons.into_iter().next() {
            return Err((
                Health::Unusable,
                Some(format!(
                    "duplicate CQLmatic guard handlers are registered ({detail})"
                )),
            ));
        }
        if valid.len() + wrong_matcher > 1 {
            return Err((
                Health::Unusable,
                Some("duplicate CQLmatic guard handlers are registered".into()),
            ));
        }
        return Err((
            Health::Unverifiable,
            Some(
                "multiple or custom guard handlers for this server and state cannot be verified"
                    .into(),
            ),
        ));
    }
    if let Some(detail) = unusable_reasons.into_iter().next() {
        Err((Health::Unusable, Some(detail)))
    } else if wrong_matcher > 0 {
        Err((Health::WrongMatcher, None))
    } else {
        Err((
            Health::Unverifiable,
            Some("custom launcher is not a recognized CQLmatic command".into()),
        ))
    }
}

#[cfg(unix)]
fn launcher(command: &str) -> process::Command {
    use std::os::unix::process::CommandExt;
    let mut shell = process::Command::new("/bin/sh");
    shell.args(["-c", command]).process_group(0);
    shell
}

#[cfg(windows)]
fn launcher(command: &str) -> process::Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let program = env::var_os("SystemRoot")
        .map(|root| PathBuf::from(root).join("System32/WindowsPowerShell/v1.0/powershell.exe"))
        .unwrap_or_else(|| PathBuf::from("powershell.exe"));
    let mut powershell = process::Command::new(program);
    // The clients pass the text itself. A method call around it fails in Constrained Language Mode,
    // where the guard works.
    powershell
        .creation_flags(CREATE_NO_WINDOW)
        .env_remove("PSModulePath")
        .args(["-NoProfile", "-NonInteractive", "-Command", command]);
    powershell
}

fn terminate_child_tree(child: &mut process::Child) {
    #[cfg(unix)]
    let _ = process::Command::new("/bin/sh")
        .args(["-c", r#"kill -KILL -"$1""#, "sh", &child.id().to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    #[cfg(windows)]
    if child.try_wait().ok().flatten().is_none() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let taskkill = env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join("System32/taskkill.exe"))
            .unwrap_or_else(|| PathBuf::from("taskkill.exe"));
        let _ = process::Command::new(taskkill)
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/F", "/T", "/PID", &child.id().to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn run_registered(command: &str, payload: &[u8], deadline: Instant) -> Result<Vec<u8>, Health> {
    let mut child = launcher(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Health::LaunchFailed)?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload);
    }
    let stdout = child.stdout.take().expect("A piped standard output");
    let (sender, receiver) = mpsc::channel();
    // A program the shell started can hold the pipe open after the shell is stopped, so the
    // reader is left to finish on its own.
    std::thread::spawn(move || {
        let mut answer = Vec::new();
        let read = stdout.take(MAX_ANSWER_BYTES + 1).read_to_end(&mut answer);
        let _ = sender.send(read.map(|_| answer));
    });
    let read = receiver.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    terminate_child_tree(&mut child);
    match read {
        Ok(Ok(answer)) if answer.len() as u64 <= MAX_ANSWER_BYTES => Ok(answer),
        Ok(_) => Err(Health::InvalidAnswer),
        Err(_) => Err(Health::Timeout),
    }
}

fn version_command(shell: Shell, words: &[String]) -> Option<String> {
    if words.is_empty() {
        return None;
    }
    match shell {
        Shell::Bash => {
            let mut parts: Vec<String> = words.iter().map(|w| Shell::Bash.quote(w)).collect();
            parts.push("--version".to_owned());
            Some(parts.join(" "))
        }
        Shell::PowerShell => {
            let mut parts = vec![format!("& {}", Shell::PowerShell.quote(&words[0]))];
            for word in &words[1..] {
                parts.push(Shell::PowerShell.quote(word));
            }
            parts.push(Shell::PowerShell.quote("--version"));
            Some(parts.join(" "))
        }
        Shell::Cmd => None,
    }
}

fn run_version_probe(command: &str, deadline: Instant) -> Result<(Vec<u8>, bool), Health> {
    if Instant::now() >= deadline {
        return Err(Health::Timeout);
    }
    let mut child = launcher(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Health::LaunchFailed)?;
    let stdout = child.stdout.take().expect("A piped standard output");
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut answer = Vec::new();
        let read = stdout.take(MAX_ANSWER_BYTES + 1).read_to_end(&mut answer);
        let _ = sender.send(read.map(|_| answer));
    });
    let read = receiver.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    let Ok(Ok(answer)) = read else {
        terminate_child_tree(&mut child);
        return Err(if read.is_err() {
            Health::Timeout
        } else {
            Health::InvalidAnswer
        });
    };
    if answer.len() as u64 > MAX_ANSWER_BYTES {
        terminate_child_tree(&mut child);
        return Err(Health::InvalidAnswer);
    }
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => break None,
        }
    };
    let Some(status) = status else {
        terminate_child_tree(&mut child);
        return Err(Health::Timeout);
    };
    Ok((answer, status.success()))
}

fn parse_semver(version: &str) -> Option<(u64, u64, u64, Option<&str>)> {
    let (core, _) = version.split_once('+').unwrap_or((version, ""));
    let (numbers, prerelease) = match core.split_once('-') {
        Some((nums, pre)) if !pre.is_empty() => (nums, Some(pre)),
        Some(_) => return None,
        None => (core, None),
    };
    let mut parts = numbers.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, prerelease))
}

fn compare_versions(left: &str, right: &str) -> Option<std::cmp::Ordering> {
    let (lmaj, lmin, lpat, lpre) = parse_semver(left)?;
    let (rmaj, rmin, rpat, rpre) = parse_semver(right)?;
    let ord = (lmaj, lmin, lpat).cmp(&(rmaj, rmin, rpat));
    if !ord.is_eq() {
        return Some(ord);
    }
    match (lpre, rpre) {
        (None, None) => Some(std::cmp::Ordering::Equal),
        (Some(_), None) => Some(std::cmp::Ordering::Less),
        (None, Some(_)) => Some(std::cmp::Ordering::Greater),
        (Some(a), Some(b)) => Some(a.cmp(b)),
    }
}

fn parse_cqlmatic_version(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.contains(['\r', '\n']) {
        return None;
    }
    let version = trimmed.strip_prefix("cqlmatic ")?.trim();
    parse_semver(version)?;
    Some(version.to_owned())
}

fn verify_launcher_version(
    shell: Shell,
    launcher: Option<&[String]>,
    deadline: Instant,
) -> (Health, Option<String>, Option<String>) {
    let Some(words) = launcher else {
        return (
            Health::Unverifiable,
            Some("registered launcher cannot be verified for version".into()),
            None,
        );
    };
    let Some(cmd) = version_command(shell, words) else {
        return (
            Health::Unverifiable,
            Some("registered launcher cannot be probed for version".into()),
            None,
        );
    };
    match run_version_probe(&cmd, deadline) {
        Ok((bytes, true)) => match parse_cqlmatic_version(&bytes) {
            Some(found) if found == CURRENT_VERSION => (Health::Ok, None, Some(found)),
            Some(found) => match compare_versions(&found, CURRENT_VERSION) {
                Some(std::cmp::Ordering::Less) => (
                    Health::Outdated,
                    Some(format!(
                        "installed cqlmatic {found} is older than {CURRENT_VERSION}"
                    )),
                    Some(found),
                ),
                _ => (
                    Health::Unverifiable,
                    Some(format!(
                        "installed cqlmatic {found} does not match this cqlmatic {CURRENT_VERSION} binary"
                    )),
                    Some(found),
                ),
            },
            None => (
                Health::Unverifiable,
                Some("registered command did not report a valid cqlmatic version".into()),
                None,
            ),
        },
        Ok((_, false)) => (
            Health::Unverifiable,
            Some("registered command failed --version".into()),
            None,
        ),
        Err(health) => (
            health,
            Some("Could not complete the registered launcher version check.".into()),
            None,
        ),
    }
}

fn judge(answer: &[u8]) -> Health {
    if answer.iter().all(u8::is_ascii_whitespace) {
        return Health::NoAnswer;
    }
    let Ok(answer) = serde_json::from_slice::<Value>(answer) else {
        return Health::InvalidAnswer;
    };
    let output = &answer["hookSpecificOutput"];
    if output["hookEventName"] == GUARD_EVENT
        && output["additionalContext"]
            .as_str()
            .is_some_and(|text| text.starts_with(super::GUARD_FAILURE_START))
        && output.get("permissionDecision").is_none()
    {
        return Health::CheckFailed;
    }
    if output["hookEventName"] == GUARD_EVENT
        && output["permissionDecision"] == "deny"
        && output["permissionDecisionReason"]
            .as_str()
            .is_some_and(|reason| reason.contains(CHECK_CODE))
    {
        Health::Ok
    } else {
        Health::WrongAnswer
    }
}

/// Whether an installation in the hook note is one of `client`. The Copilot clients share theirs.
pub(super) fn same_client(note: &Value, client: Client) -> bool {
    note["client"]
        .as_str()
        .and_then(|name| Client::from_str(name, false).ok())
        .is_some_and(|noted| noted == client || is_copilot(noted) && is_copilot(client))
}

/// Whether an installation in the hook note is in the settings file that this process would use
/// for `client`. A note or a client without a settings file cannot tell, and counts as the same.
pub(super) fn same_profile(note: &Value, client: Client) -> bool {
    let settings = config_path(client).ok().flatten();
    let noted = note["settings_path"].as_str().map(Path::new);
    noted
        .zip(settings)
        .is_none_or(|(noted, settings)| noted == settings || same_existing_path(noted, &settings))
}

/// Note the hooks that this run left in `settings`. The note holds the latest installation, and
/// under `others` those of other clients, profiles and servers for the same inventory. Returns
/// whether a run that left no capture hook dropped an installation from it.
fn mark(
    args: &CaptureArgs,
    settings: &Path,
    hooks: &[&str],
    has_registration: impl Fn(&str) -> bool,
) -> Result<bool, Diagnostic> {
    let client = args.client;
    let name = client
        .to_possible_value()
        .expect("A capture client has a name");
    let server = super::codex_server(client, &args.server);
    let state = inventory_cli::state_location(args.state.clone())?;
    let directory = super::captures_directory(&state)
        .ok_or_else(|| crate::input_error("--state must name the inventory state file."))?;
    let marker = directory.join("hooks.json");
    let Some(settings) = fs::canonicalize(settings)
        .ok()
        .or_else(|| resolved_parent_path(settings))
    else {
        return Ok(false);
    };
    let installed = hooks.contains(&"capture");
    if installed {
        setup_cli::protect_directory(&directory)?;
    } else if !marker.is_file() {
        return Ok(false);
    }
    let writer = storage::Writer::acquire(&marker)?;
    let mut notes = Vec::new();
    if let Some(mut latest) = storage::read_bytes(&marker, super::MAX_HOOK_NOTE_BYTES)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Map<_, _>>(&bytes).ok())
    {
        let others = latest.remove("others");
        notes.push(Value::Object(latest));
        notes.extend(others.iter().filter_map(Value::as_array).flatten().cloned());
    }
    let noted = notes.len();
    notes.retain(|note| {
        let Some(noted_path) = note["settings_path"].as_str().map(Path::new) else {
            // Earlier notes have no profile binding and are replaced on the next install.
            return !installed;
        };
        if !same_client(note, client)
            || noted_path != settings && !same_existing_path(noted_path, &settings)
        {
            return noted_path.is_file();
        }
        note["server"].as_str().is_some_and(|name| {
            super::codex_server(client, name) != server && has_registration(name)
        })
    });
    let dropped = notes.len() < noted;
    if installed {
        notes.insert(
            0,
            json!({
                "client": name.get_name(), "server": args.server, "hooks": hooks,
                "settings_path": settings
            }),
        );
    } else if !dropped {
        return Ok(false);
    }
    if notes.is_empty() {
        #[expect(
            clippy::disallowed_methods,
            reason = "Capture owns this hook note and verified its binding to the client settings under the writer lock."
        )]
        fs::remove_file(&marker)
            .map_err(|e| io_error(&marker, "Cannot remove the hook note", e))?;
        return Ok(true);
    }
    let mut latest = notes.remove(0);
    if !notes.is_empty() {
        latest["others"] = json!(notes);
    }
    let bytes = serde_json::to_vec_pretty(&latest).expect("A note serializes");
    writer.commit_bytes(&bytes, super::MAX_HOOK_NOTE_BYTES)?;
    Ok(!installed)
}

fn has_capture(args: &CaptureArgs, server: &str, bytes: &[u8]) -> bool {
    let args = CaptureArgs {
        server: server.into(),
        ..args.clone()
    };
    let copilot = is_copilot(args.client);
    let event = if copilot {
        COPILOT_EVENT
    } else {
        POST_TOOL_USE
    };
    let Ok(settings) = settings_value(bytes, [event]) else {
        return false;
    };
    let Some(entries) = settings["hooks"][event].as_array() else {
        return false;
    };
    let (client, shells): (Client, &[_]) = if copilot {
        (Client::CopilotCli, &[Shell::Bash, Shell::PowerShell])
    } else {
        (args.client, &[Shell::for_client(args.client)])
    };
    let name = client
        .to_possible_value()
        .expect("A capture client has a name");
    let mut launches = Vec::new();
    for &shell in shells {
        let Ok(direct) = command(&args, name.get_name(), shell) else {
            return false;
        };
        let Ok(launch) = Launch::new(&args, name.get_name(), shell, &direct) else {
            return false;
        };
        launches.push(launch);
    }
    let matches_target = |launch: &Launch, command: &str| {
        launch
            .prefix(&launch.unwrap(command))
            .is_some_and(|program| !program.trim().is_empty())
    };
    entries.iter().any(|entry| {
        if copilot {
            let [Some(bash), Some(powershell)] =
                [entry["bash"].as_str(), entry["powershell"].as_str()]
            else {
                return false;
            };
            matches_target(&launches[0], bash) && matches_target(&launches[1], powershell)
        } else {
            entry["hooks"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|handler| {
                    handler["command"]
                        .as_str()
                        .is_some_and(|command| matches_target(&launches[0], command))
                })
        }
    })
}

/// The tool name the hook matches for a search on `server`, so a misspelled server shows.
fn spelling(client: Client, server: &str) -> String {
    let server = super::codex_server(client, server);
    let named = |name: String| {
        format!(
            "The hook records a search whose tool name is {name}, or the same server's execute_tool. If the client's tool names spell the server another way, install again with that spelling as --server."
        )
    };
    match client {
        Client::Cursor | Client::GeminiCli => format!(
            "The hook records a search of {SEARCH_TOOL}, or execute_tool, that the client reports from the server named {server}. If the client names the server another way, install again with that name as --server."
        ),
        Client::CopilotApp | Client::CopilotCli | Client::CopilotVscode => {
            named(format!("{server}-{SEARCH_TOOL}"))
        }
        Client::Cline => named(format!("{server}__{SEARCH_TOOL}")),
        Client::Kiro => named(format!(
            "mcp_{server}_{SEARCH_TOOL} or @{server}/{SEARCH_TOOL}"
        )),
        Client::ClaudeCode | Client::Codex | Client::Generic | Client::QwenCode => {
            named(format!("mcp__{server}__{SEARCH_TOOL}"))
        }
    }
}

/// Which hooks an installation leaves in place: capture and guard.
fn chosen(hooks: &[HookName], client: Client) -> Result<(bool, bool), Diagnostic> {
    let guarded = super::guards(client);
    let (capture, guard) = match hooks {
        [] => (true, guarded),
        [HookName::None] => (false, false),
        _ if hooks.contains(&HookName::None) => {
            return Err(crate::input_error(
                "--hooks none cannot be combined with another hook.",
            ));
        }
        _ => (
            hooks.contains(&HookName::Capture),
            hooks.contains(&HookName::Guard),
        ),
    };
    if guard && !guarded {
        return Err(crate::input_error(
            "Only claude-code and codex have the guard hook.",
        ));
    }
    Ok((capture, guard))
}

fn is_copilot(client: Client) -> bool {
    matches!(
        client,
        Client::CopilotCli | Client::CopilotApp | Client::CopilotVscode
    )
}

fn config_path(client: Client) -> Result<Option<PathBuf>, Diagnostic> {
    let (variable, directory, file) = match client {
        Client::ClaudeCode => ("CLAUDE_CONFIG_DIR", ".claude", "settings.json"),
        Client::Codex => ("CODEX_HOME", ".codex", "hooks.json"),
        client if is_copilot(client) => ("COPILOT_HOME", ".copilot", "hooks/cqlmatic-capture.json"),
        _ => return Ok(None),
    };
    let root = match env::var_os(variable).filter(|value| !value.is_empty()) {
        Some(root) => PathBuf::from(root),
        None => env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .filter(|value| !value.is_empty())
            .map(|home| PathBuf::from(home).join(directory))
            .ok_or_else(|| {
                Diagnostic::error(
                    "LOCAL_PATH",
                    format!("Home directory is unavailable. Set {variable}."),
                )
            })?,
    };
    let path = root.join(file);
    std::path::absolute(&path)
        .map(Some)
        .map_err(|_| file_error("LOCAL_PATH", &path, "Cannot resolve settings path"))
}

fn manual_entry(
    client: Client,
    server: &str,
    command: &str,
) -> (Option<&'static str>, Option<&'static str>, Value) {
    match client {
        Client::Cline => (
            Some("~/.cline/hooks/PostToolUse"),
            Some(POST_TOOL_USE),
            json!(format!("#!/bin/sh\n{command}\necho '{{}}'\n")),
        ),
        Client::Cursor => (
            Some("~/.cursor/hooks.json"),
            Some("afterMCPExecution"),
            json!({"version": 1, "hooks": {"afterMCPExecution": [{"command": command}]}}),
        ),
        Client::GeminiCli => (
            Some("~/.gemini/settings.json"),
            Some("AfterTool"),
            json!({"hooks": {"AfterTool": [matcher_hook(&matcher("mcp_", server, "_.*"), command, false)]}}),
        ),
        Client::Kiro => (
            Some("~/.kiro/hooks/cqlmatic-capture.json"),
            Some(POST_TOOL_USE),
            json!({"version": "v1", "hooks": [{
                "name": "cqlmatic-capture", "trigger": POST_TOOL_USE, "matcher": format!("@{server}"),
                "action": {"type": "command", "command": command}
            }]}),
        ),
        Client::QwenCode => (
            Some("~/.qwen/settings.json"),
            Some(POST_TOOL_USE),
            json!({"hooks": {POST_TOOL_USE: [matcher_hook(&matcher("mcp__", server, "__.*"), command, true)]}}),
        ),
        Client::Generic => (None, None, Value::Null),
        _ => unreachable!("Only manual clients need a manual entry"),
    }
}

fn matcher(prefix: &str, server: &str, suffix: &str) -> String {
    let mut matcher = String::from(prefix);
    for c in server.chars() {
        if ".^$*+?()[]{}|\\".contains(c) {
            matcher.push('\\');
        }
        matcher.push(c);
    }
    matcher.push_str(suffix);
    matcher
}

fn matcher_hook(matcher: &str, command: &str, asynchronous: bool) -> Value {
    let mut hook = json!({"type": "command", "command": command});
    if asynchronous {
        hook["async"] = json!(true);
    }
    json!({"matcher": matcher, "hooks": [hook]})
}

// PowerShell is that shell's name.
#[allow(clippy::enum_variant_names)]
#[derive(Clone, Copy)]
enum Shell {
    Bash,
    Cmd,
    PowerShell,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WrapperKind {
    Direct,
    Wrapped,
    LegacyWrapped,
    Bare,
}

impl WrapperKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Wrapped => "wrapped",
            Self::LegacyWrapped => "legacy-wrapped",
            Self::Bare => "bare",
        }
    }
}

fn unescape_bash(inner: &str) -> Option<String> {
    let mut out = String::with_capacity(inner.len());
    let mut rest = inner;
    while let Some(index) = rest.find('\'') {
        out.push_str(&rest[..index]);
        rest = rest[index..].strip_prefix("'\\''")?;
        out.push('\'');
    }
    out.push_str(rest);
    Some(out)
}

fn unescape_powershell(inner: &str) -> Option<String> {
    let mut text = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if is_powershell_quote(c) && chars.next() != Some(c) {
            return None;
        }
        text.push(c);
    }
    Some(text)
}

/// `text` as one word of a printed command, quoted only where the shell needs it.
pub(crate) fn shell_word(text: &str) -> String {
    if is_plain_word(text) {
        text.to_owned()
    } else {
        Shell::local().quote(text)
    }
}

/// `flag` with its value for a printed command. A value that starts with a dash is joined to it.
pub(crate) fn shell_flag(flag: &str, value: &str) -> String {
    if is_plain_word(value) {
        format!("{flag} {value}")
    } else {
        Shell::local().argument(flag, value)
    }
}

fn is_plain_word(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with('-')
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
}

impl Shell {
    fn for_client(client: Client) -> Self {
        if !cfg!(windows) || client == Client::Cline {
            Self::Bash
        } else {
            Self::PowerShell
        }
    }

    fn quote(self, text: &str) -> String {
        match self {
            // The program splits its own command line, where backslashes before a quote
            // count as escapes, so those before the closing quote are doubled.
            Self::Cmd => {
                let slashes = text.len() - text.trim_end_matches('\\').len();
                format!("\"{text}{}\"", "\\".repeat(slashes))
            }
            Self::Bash | Self::PowerShell => format!("'{}'", self.escape(text)),
        }
    }

    /// `text` as it is written inside this shell's single quotes. `cmd.exe` has none, so for it
    /// the text is unchanged.
    fn escape(self, text: &str) -> String {
        match self {
            Self::Bash => text.replace('\'', "'\\''"),
            Self::Cmd => text.to_owned(),
            Self::PowerShell => {
                let mut escaped = String::new();
                for c in text.chars() {
                    if "'\u{2018}\u{2019}\u{201a}\u{201b}".contains(c) {
                        escaped.push(c);
                    }
                    escaped.push(c);
                }
                escaped
            }
        }
    }

    /// The shell in which a person or an agent runs a command that this program prints.
    fn local() -> Self {
        if cfg!(windows) {
            Self::PowerShell
        } else {
            Self::Bash
        }
    }

    fn argument(self, flag: &str, value: &str) -> String {
        if value.is_empty() || value.starts_with('-') {
            self.quote(&format!("{flag}={value}"))
        } else {
            format!("{flag} {}", self.quote(value))
        }
    }

    /// Runs `command` so that every failure, including one to start it, ends with exit status
    /// 0 and nothing printed: a client refuses the tool call on exit status 2.
    ///
    /// When `direct_executable` is true, `command` was assembled from CQLmatic's own quoted
    /// executable path and arguments, avoiding extra nested shell / `Invoke-Expression` hops
    /// while keeping fail-open semantics. Custom `--program` prefixes keep the nested wrapper
    /// so syntax errors inside the prefix still fail open. Both direct and wrapped forms buffer
    /// standard output and discard it on failure, staying silent for unrelated tools too.
    fn fail_open(self, command: &str, direct_executable: bool) -> String {
        if direct_executable && let Some((before, after)) = self.direct_fail_open_parts() {
            return format!("{before}{command}{after}");
        }
        let (before, after) = self.fail_open_parts();
        format!("{before}{}{after}", self.escape(command))
    }

    fn direct_fail_open_parts(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Bash => Some((
                "if out=$(",
                r#" 2>/dev/null) && [ -n "$out" ]; then printf '%s\n' "$out"; fi; exit 0"#,
            )),
            Self::PowerShell => Some((
                "try { $o = ",
                " 2>$null; if ($LASTEXITCODE -eq 0 -and $o) { $o } } catch {}; exit 0",
            )),
            Self::Cmd => None,
        }
    }

    fn fail_open_parts(self) -> (String, &'static str) {
        match self {
            // The command reaches a second parser as data, so text it cannot parse fails there
            // and not in the client's shell. The script around it always exits 0, so an option
            // such as errexit in the client's shell has no failure to act on, and it prints the
            // command's output only when the command succeeded.
            Self::Bash => (
                format!(
                    "/bin/sh -c {} sh '",
                    self.quote(
                        r#"if out=$(/bin/sh -c "$1") && [ -n "$out" ]; then printf '%s\n' "$out"; fi; exit 0"#
                    )
                ),
                "' 2>/dev/null; exit 0",
            ),
            // Native processes update the global exit code. Assigning a local
            // variable in the client's script block would hide a failed launch.
            Self::PowerShell => (
                "try { $global:LASTEXITCODE = 0; $o = Invoke-Expression '".into(),
                "' 2>$null; if ($global:LASTEXITCODE -eq 0 -and $o) { $o } } catch {}; exit 0",
            ),
            Self::Cmd => (String::new(), " 2>nul & exit 0"),
        }
    }

    /// Earlier unbuffered wrappers that could leak output printed before a failure.
    fn legacy_fail_open_parts(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Bash => Some(("/bin/sh -c '", "' 2>/dev/null; exit 0")),
            Self::PowerShell => Some(("try { Invoke-Expression '", "' 2>$null } catch {}; exit 0")),
            Self::Cmd => None,
        }
    }

    fn unwrap_with_kind<'a>(self, command: &'a str) -> (WrapperKind, std::borrow::Cow<'a, str>) {
        if let Some((head, tail)) = self.direct_fail_open_parts()
            && let Some(inner) = command
                .strip_prefix(head)
                .and_then(|text| text.strip_suffix(tail))
        {
            return (WrapperKind::Direct, inner.into());
        }
        let (head, tail) = self.fail_open_parts();
        if let Some(inner) = command
            .strip_prefix(&head)
            .and_then(|text| text.strip_suffix(tail))
        {
            match self {
                Self::Bash => {
                    if let Some(unescaped) = unescape_bash(inner) {
                        return (WrapperKind::Wrapped, unescaped.into());
                    }
                }
                Self::PowerShell => {
                    if let Some(unescaped) = unescape_powershell(inner) {
                        return (WrapperKind::Wrapped, unescaped.into());
                    }
                }
                Self::Cmd => return (WrapperKind::LegacyWrapped, inner.into()),
            }
        }
        if let Some((head, tail)) = self.legacy_fail_open_parts()
            && let Some(inner) = command
                .strip_prefix(head)
                .and_then(|text| text.strip_suffix(tail))
        {
            let unescaped = match self {
                Self::Bash => unescape_bash(inner),
                Self::PowerShell => unescape_powershell(inner),
                Self::Cmd => None,
            };
            if let Some(unescaped) = unescaped {
                return (WrapperKind::LegacyWrapped, unescaped.into());
            }
        }
        (WrapperKind::Bare, command.into())
    }
}

struct Launch {
    shell: Shell,
    direct: Option<String>,
    arguments: String,
    argument_prefix: String,
    state_identity: Option<PathBuf>,
}

impl Launch {
    fn new(
        args: &CaptureArgs,
        client: &str,
        shell: Shell,
        direct: &str,
    ) -> Result<Self, Diagnostic> {
        Self::with_optional_direct(args, client, shell, Some(direct.into()))
    }

    fn with_optional_direct(
        args: &CaptureArgs,
        client: &str,
        shell: Shell,
        direct: Option<String>,
    ) -> Result<Self, Diagnostic> {
        let arguments = arguments(args, client, shell)?;
        let state = inventory_cli::state_location(args.state.clone())?;
        let quoted_state = shell.quote(state.to_str().expect("A resolved state path is Unicode"));
        let argument_prefix = arguments
            .strip_suffix(&quoted_state)
            .expect("Generated arguments end with the quoted absolute state path")
            .to_owned();
        Ok(Self {
            shell,
            direct,
            arguments,
            argument_prefix,
            state_identity: resolved_parent_path(&state),
        })
    }

    fn mentions_target(&self, command: &str) -> bool {
        command.contains(&self.arguments)
            || command.contains(&self.shell.escape(&self.arguments))
            || self.prefix(&self.unwrap(command)).is_some()
    }

    /// The server that `command` was registered for, if its client and state are this launch's.
    fn server(&self, command: &str) -> Option<String> {
        // Up to the space after ` env capture --client NAME`.
        let (end, _) = self.arguments.match_indices(' ').nth(4)?;
        let direct = self.unwrap(command);
        let (_, registered) = direct.rsplit_once(&self.arguments[..=end])?;
        let words = literal_words(self.shell, registered)?;
        let words: Vec<_> = words.iter().map(String::as_str).collect();
        let (server, state) = match words[..] {
            ["--server", server, "--state", state] => (server, state),
            [server, "--state", state] => (server.strip_prefix("--server=")?, state),
            _ => return None,
        };
        same_state(
            self.state_identity.as_deref()?,
            &resolved_parent_path(Path::new(state))?,
        )
        .then(|| server.to_owned())
    }

    /// Whether `command` starts the same program as this launch.
    fn starts(&self, command: &str) -> bool {
        self.direct
            .as_deref()
            .and_then(|direct| direct.strip_suffix(&self.arguments))
            .is_some_and(|program| {
                self.unwrap(command)
                    .strip_prefix(program)
                    .is_some_and(|rest| rest.starts_with(" env capture "))
            })
    }

    fn unwrap_with_kind<'a>(&self, command: &'a str) -> (WrapperKind, std::borrow::Cow<'a, str>) {
        self.shell.unwrap_with_kind(command)
    }

    fn unwrap<'a>(&self, command: &'a str) -> std::borrow::Cow<'a, str> {
        self.unwrap_with_kind(command).1
    }

    fn prefix<'a>(&self, direct: &'a str) -> Option<&'a str> {
        if let Some(prefix) = direct.strip_suffix(&self.arguments) {
            return Some(prefix);
        }
        let (prefix, argument) = direct.rsplit_once(&self.argument_prefix)?;
        let words;
        let state = if matches!(self.shell, Shell::Cmd) {
            // Decode the installer's state operand. Unlike shell launchers it may contain '!'.
            let state = argument.strip_prefix('"')?.strip_suffix('"')?;
            if state.contains(['"', '%']) {
                return None;
            }
            state
        } else {
            words = literal_words(self.shell, argument)?;
            let [state] = words.as_slice() else {
                return None;
            };
            state
        };
        // Historical commands must have the installer's exact argument spelling.
        if self.shell.quote(state) != argument
            || !same_state(
                self.state_identity.as_deref()?,
                &resolved_parent_path(Path::new(state))?,
            )
        {
            return None;
        }
        Some(prefix)
    }

    fn raw_words(&self, command: &str) -> Option<Vec<String>> {
        let direct = self.unwrap(command);
        literal_words(self.shell, self.prefix(&direct)?)
    }

    fn program(&self, command: &str) -> Option<Vec<String>> {
        let mut words = self.raw_words(command)?;
        if !cqlmatic_program(self.shell, &words) {
            return None;
        }
        if cfg!(windows) {
            for word in &mut words {
                *word = word.replace('\\', "/");
            }
        }
        Some(words)
    }

    fn observer(&self, command: &str) -> Option<ObserverLauncher> {
        let words = self.raw_words(command)?;
        observer_launcher(self.shell, &words)
    }

    fn check_cqlmatic_launcher(
        &self,
        command: &str,
        exact_installed: &str,
    ) -> Option<(WrapperKind, Option<Vec<String>>)> {
        let (kind, direct) = self.unwrap_with_kind(command);
        if let Some(prefix) = self.prefix(&direct) {
            if let Some(words) = literal_words(self.shell, prefix) {
                if cqlmatic_program(self.shell, &words) {
                    return Some((kind, Some(words)));
                }
                if let Some(obs) = observer_launcher(self.shell, &words) {
                    return Some((kind, Some(obs.cqlmatic_words)));
                }
                if command == exact_installed
                    || self.direct.as_deref().is_some_and(|expected| {
                        expected.strip_suffix(&self.arguments) == Some(prefix)
                    })
                {
                    return Some((kind, Some(words)));
                }
            }
            if command == exact_installed
                || self.direct.as_deref() == Some(direct.as_ref())
                || self
                    .direct
                    .as_deref()
                    .is_some_and(|expected| expected.strip_suffix(&self.arguments) == Some(prefix))
            {
                return Some((kind, None));
            }
        }
        if command == exact_installed {
            return Some((kind, None));
        }
        None
    }
}

fn resolved_parent_path(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let parent = path.parent()?;
    let name = path.file_name()?;
    match fs::canonicalize(parent) {
        Ok(parent) => Some(parent.join(name)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // Resolve existing ancestors before reducing the remaining components, so
            // a symlink followed by ".." keeps the same meaning as it has on disk.
            let mut missing = Vec::new();
            let mut existing = parent;
            let mut resolved = loop {
                match fs::canonicalize(existing) {
                    Ok(path) => break path,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        missing.push(existing.components().next_back()?);
                        existing = existing.parent()?;
                    }
                    Err(_) => return None,
                }
            };
            for component in missing.into_iter().rev() {
                match component {
                    Component::ParentDir => {
                        resolved.pop();
                    }
                    Component::Normal(part) => resolved.push(part),
                    _ => {}
                }
            }
            Some(resolved.join(name))
        }
        Err(_) => None,
    }
}

/// Whether two paths name one inventory state file, also through a link or other letter case.
pub(crate) fn same_state_file(left: &Path, right: &Path) -> bool {
    let resolved = |path| resolved_parent_path(&std::path::absolute(path).ok()?);
    left == right
        || resolved(left)
            .is_some_and(|left| resolved(right).is_some_and(|right| same_state(&left, &right)))
}

fn same_state(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    let (Some(left_captures), Some(right_captures)) = (
        super::captures_directory(left),
        super::captures_directory(right),
    ) else {
        return false;
    };
    let both_missing = |a: &Path, b: &Path| {
        [a, b].into_iter().all(|path| {
            fs::metadata(path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
        })
    };
    let same_lock = || {
        storage::writer_lock_path(left).is_ok_and(|left| {
            storage::writer_lock_path(right).is_ok_and(|right| same_existing_path(&left, &right))
        })
    };
    // Equivalent filenames must refer to the same capture directory when one exists.
    (same_existing_path(left, right)
        && (same_existing_path(&left_captures, &right_captures)
            || both_missing(&left_captures, &right_captures)))
        || (both_missing(left, right)
            && (same_existing_path(&left_captures, &right_captures) || same_lock()))
}

#[cfg(unix)]
fn same_existing_path(left: &Path, right: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    fs::metadata(left).is_ok_and(|left| {
        fs::metadata(right)
            .is_ok_and(|right| left.dev() == right.dev() && left.ino() == right.ino())
    })
}

#[cfg(not(unix))]
fn same_existing_path(left: &Path, right: &Path) -> bool {
    fs::canonicalize(left)
        .is_ok_and(|left| fs::canonicalize(right).is_ok_and(|right| left == right))
}

fn owns_commands(launches: &[Launch], current: &[&str], old: &[&str]) -> bool {
    if current.len() != old.len() || launches.len() != old.len() || old.is_empty() {
        return false;
    }
    if current == old || matches!(old, [single] if launches[0].direct.as_deref() == Some(*single)) {
        return true;
    }
    if launches.iter().zip(old).all(|(launch, command)| {
        launch.direct.as_deref().is_some_and(|direct| {
            launch
                .prefix(&launch.unwrap(command))
                .is_some_and(|prefix| Some(prefix) == direct.strip_suffix(&launch.arguments))
        })
    }) {
        return true;
    }
    if launches.len() == 1
        && let Some(direct) = launches[0].direct.as_deref()
        && let Some(new_obs) = launches[0].observer(direct)
        && let Some(old_obs) = launches[0].observer(old[0])
        && new_obs.same_binding(&old_obs)
    {
        return true;
    }
    let programs = launches
        .iter()
        .zip(old)
        .map(|(launch, command)| launch.program(command))
        .collect::<Option<Vec<_>>>();
    programs.is_some_and(|programs| programs.len() == 1 || programs[0] == programs[1])
}

#[cfg(test)]
fn invocation_kind(shell: Shell, command: &str) -> &'static str {
    shell.unwrap_with_kind(command).0.as_str()
}

fn owns_legacy(launch: &Launch, old: &[&str]) -> bool {
    let [command] = old else {
        return false;
    };
    if let Some(direct) = launch.direct.as_deref() {
        let installed = launch.shell.fail_open(direct, false);
        if owns_commands(std::slice::from_ref(launch), &[installed.as_str()], old) {
            return true;
        }
    }
    launch.program(command).is_some() || legacy_cmd_cqlmatic_executable(launch, command)
}

/// Earlier Windows `cmd.exe` installers wrote a single double-quoted absolute executable path
/// ending in `cqlmatic.exe` that could contain `!` (which `literal_words` rejects for general
/// `cmd.exe` launchers). Recognize only that exact form when upgrading or removing from another
/// path so relative or `.cmd` wrappers stay manual.
fn legacy_cmd_cqlmatic_executable(launch: &Launch, command: &str) -> bool {
    if !matches!(launch.shell, Shell::Cmd) {
        return false;
    }
    let direct = launch.unwrap(command);
    let Some(prefix) = launch.prefix(&direct) else {
        return false;
    };
    let Some(program) = prefix.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return false;
    };
    !program.contains(['"', '%'])
        && launch.shell.quote(program) == prefix
        && is_windows_absolute_cqlmatic_exe(program)
}

fn is_windows_absolute_cqlmatic_exe(path: &str) -> bool {
    let bytes = path.as_bytes();
    let drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    let unc = path
        .strip_prefix(r"\\")
        .is_some_and(|rest| !rest.starts_with('\\') && rest.contains('\\'));
    (drive || unc)
        && path
            .rsplit(['\\', '/'])
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case("cqlmatic.exe"))
}

fn is_powershell_quote(c: char) -> bool {
    "'\u{2018}\u{2019}\u{201a}\u{201b}".contains(c)
}

struct ObserverLauncher {
    script: String,
    log_path: String,
    cqlmatic_words: Vec<String>,
}

impl ObserverLauncher {
    fn same_binding(&self, other: &Self) -> bool {
        let normalize = |text: &str| {
            if cfg!(windows) {
                text.replace('\\', "/").to_ascii_lowercase()
            } else {
                text.to_owned()
            }
        };
        normalize(&self.script) == normalize(&other.script)
            && normalize(&self.log_path) == normalize(&other.log_path)
    }
}

fn strip_bash_env_prefix(shell: Shell, words: &[String]) -> (&[String], &[String]) {
    if matches!(shell, Shell::Bash)
        && let [env_word, assignments @ ..] = words
        && env_word == "env"
    {
        let count = assignments
            .iter()
            .take_while(|word| {
                word.split_once('=').is_some_and(|(key, _)| {
                    !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })
            })
            .count();
        return (&words[..=count], &assignments[count..]);
    }
    (&[], words)
}

fn word_basename(shell: Shell, word: &str) -> String {
    let windows = cfg!(windows) || matches!(shell, Shell::Cmd | Shell::PowerShell);
    let name = if windows {
        word.rsplit(['/', '\\'])
            .next()
            .expect("At least one path component")
    } else {
        word.rsplit('/')
            .next()
            .expect("At least one path component")
    };
    if windows {
        name.to_ascii_lowercase()
    } else {
        name.to_owned()
    }
}

fn is_python_executable(shell: Shell, word: &str) -> bool {
    let name = word_basename(shell, word);
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    if matches!(stem, "python" | "python3" | "py") {
        return true;
    }
    stem.strip_prefix("python3.")
        .is_some_and(|minor| !minor.is_empty() && minor.bytes().all(|b| b.is_ascii_digit()))
}

fn is_safe_python_flag(shell: Shell, python_word: &str, flag: &str) -> bool {
    if matches!(flag, "-I" | "-u" | "-B" | "-s" | "-S" | "-E") {
        return true;
    }
    let py_name = word_basename(shell, python_word);
    if matches!(py_name.as_str(), "py" | "py.exe")
        && let Some(rest) = flag.strip_prefix("-3")
    {
        return rest.is_empty()
            || rest
                .strip_prefix('.')
                .is_some_and(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()));
    }
    false
}

fn observer_launcher(shell: Shell, words: &[String]) -> Option<ObserverLauncher> {
    let (env_prefix, rest) = strip_bash_env_prefix(shell, words);
    let python = rest.first()?;
    if !is_python_executable(shell, python) {
        return None;
    }
    let mut index = 1;
    while let Some(flag) = rest.get(index)
        && is_safe_python_flag(shell, python, flag)
    {
        index += 1;
    }
    let script = rest.get(index)?;
    if word_basename(shell, script) != "guard_observer.py" {
        return None;
    }
    let log_path = rest.get(index + 1)?;
    if log_path.is_empty() || log_path.starts_with('-') {
        return None;
    }
    let inner = rest.get(index + 2..)?;
    if inner.is_empty() || !cqlmatic_program(shell, inner) {
        return None;
    }
    let mut cqlmatic_words = Vec::new();
    if !env_prefix.is_empty() {
        cqlmatic_words.extend(env_prefix.iter().cloned());
        if inner.first().map(String::as_str) == Some("env") {
            cqlmatic_words.extend(inner[1..].iter().cloned());
        } else {
            cqlmatic_words.extend(inner.iter().cloned());
        }
    } else {
        cqlmatic_words.extend(inner.iter().cloned());
    }
    Some(ObserverLauncher {
        script: script.clone(),
        log_path: log_path.clone(),
        cqlmatic_words,
    })
}

fn cqlmatic_program(shell: Shell, words: &[String]) -> bool {
    let (_, launcher) = strip_bash_env_prefix(shell, words);
    let basename = |word: &str| word_basename(shell, word);
    if let [program] = launcher {
        return matches!(
            basename(program).as_str(),
            "cqlmatic"
                | "cqlmatic.exe"
                | "cqlmatic.cmd"
                | "cqlmatic.cjs"
                | "cqlmatic-linux-x86_64"
                | "cqlmatic-macos-arm64"
        );
    }
    match launcher {
        [program, script] if matches!(basename(program).as_str(), "node" | "node.exe") => {
            basename(script) == "cqlmatic.cjs"
        }
        [program, package] | [program, _, package] => {
            matches!(basename(program).as_str(), "npx" | "npx.cmd")
                && (launcher.len() == 2 || matches!(launcher[1].as_str(), "--yes" | "-y"))
                && (package == "cqlmatic"
                    || package.strip_prefix("cqlmatic@").is_some_and(|version| {
                        !version.is_empty()
                            && version
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
                    }))
        }
        _ => false,
    }
}

/// Read literal launch words without interpreting shell expressions or running a program.
fn literal_words(shell: Shell, prefix: &str) -> Option<Vec<String>> {
    let (prefix, call) = if matches!(shell, Shell::PowerShell) {
        prefix
            .trim_start()
            .strip_prefix("& ")
            .map_or((prefix, false), |text| (text, true))
    } else {
        (prefix, false)
    };
    let mut chars = prefix.chars().peekable();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut started = false;
    while let Some(c) = chars.next() {
        let quote = if matches!(shell, Shell::Cmd) {
            '"'
        } else {
            '\''
        };
        match c {
            c if c == quote => {
                started = true;
                loop {
                    let quoted = chars.next()?;
                    if quoted == quote {
                        if matches!(shell, Shell::PowerShell) && chars.next_if_eq(&quote).is_some()
                        {
                            word.push(quote);
                            continue;
                        }
                        break;
                    }
                    if matches!(shell, Shell::PowerShell)
                        && is_powershell_quote(quoted)
                        && chars.next() != Some(quoted)
                    {
                        return None;
                    }
                    if matches!(shell, Shell::Cmd) && matches!(quoted, '%' | '!') {
                        return None;
                    }
                    word.push(quoted);
                }
            }
            '"' if matches!(shell, Shell::Bash | Shell::PowerShell) => {
                started = true;
                loop {
                    let quoted = chars.next()?;
                    if quoted == '"' {
                        break;
                    }
                    if matches!(quoted, '$' | '`')
                        || (matches!(shell, Shell::Bash) && quoted == '\\')
                    {
                        return None;
                    }
                    word.push(quoted);
                }
            }
            ' ' | '\t' => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            '\\' if matches!(shell, Shell::Bash) && chars.next_if_eq(&'\'').is_some() => {
                started = true;
                word.push('\'');
            }
            c if c.is_alphanumeric()
                || "_./:@+=,-\\".contains(c) && !(c == '\\' && matches!(shell, Shell::Bash)) =>
            {
                started = true;
                word.push(c);
            }
            _ => return None,
        }
    }
    if started {
        words.push(word);
    }
    if call && words.is_empty() {
        return None;
    }
    Some(words)
}

fn command(args: &CaptureArgs, client: &str, shell: Shell) -> Result<String, Diagnostic> {
    let program = if let Some(program) = &args.program {
        if program.trim().is_empty() || program.chars().any(char::is_control) {
            return Err(crate::input_error(
                "--program must be non-empty and contain no control characters.",
            ));
        }
        // cmd.exe would read the rest of the command line as part of the quoted text.
        if matches!(shell, Shell::Cmd) && program.matches('"').count() % 2 == 1 {
            return Err(crate::input_error(
                "This client starts hooks with cmd.exe. --program has a double quote that is not closed.",
            ));
        }
        program.clone()
    } else {
        let path = env::current_exe().map_err(|_| {
            Diagnostic::error(
                "LOCAL_PATH",
                "Cannot locate the running executable. Supply --program.",
            )
        })?;
        if args.install
            && args.hooks != [HookName::None]
            && path
                .ancestors()
                .any(|p| p.ends_with("node_modules/cqlmatic/native"))
            && path.ancestors().any(|p| p.ends_with("_npx"))
        {
            return Err(crate::input_error(
                "The npx cache can expire and leave hooks pointing at a missing program. Run --install from a permanent CQLmatic installation or pass --program with a trusted, stable command. See https://docs.cqlmatic.dev/setup/#check-each-search-before-it-runs.",
            ));
        }
        let text = path.to_str().ok_or_else(|| {
            Diagnostic::error(
                "LOCAL_PATH",
                "The running executable path is not Unicode. Supply --program.",
            )
        })?;
        // Neither shell runs a path that keeps the Windows verbatim prefix.
        #[cfg(windows)]
        let text = &match text.get(..8) {
            Some(prefix) if prefix.eq_ignore_ascii_case(r"\\?\UNC\") => {
                format!(r"\\{}", &text[8..])
            }
            _ => text.strip_prefix(r"\\?\").unwrap_or(text).to_owned(),
        };
        cmd_text(shell, "executable path", text)?;
        match shell {
            Shell::Bash if cfg!(windows) => shell.quote(&text.replace('\\', "/")),
            Shell::Bash | Shell::Cmd => shell.quote(text),
            Shell::PowerShell => format!("& {}", shell.quote(text)),
        }
    };
    Ok(program + &arguments(args, client, shell)?)
}

fn arguments(args: &CaptureArgs, client: &str, shell: Shell) -> Result<String, Diagnostic> {
    // One spelling per server, so installing under either leaves one entry.
    let server = super::codex_server(args.client, &args.server);
    cmd_text(shell, "server name", &server)?;
    let server = shell.argument("--server", &server);
    // The client may start the hook in another directory and with another environment, so
    // register the state this installation resolves, default or not. The default location stays
    // registered as itself, so the hook follows a later choice of another default inventory.
    let state = inventory_cli::state_location(args.state.clone())?;
    if state.file_name().is_none() || state.is_dir() {
        return Err(crate::input_error(
            "--state must name the inventory state file, not a directory.",
        ));
    }
    let state = state.to_str().expect("A resolved state path is Unicode");
    cmd_text(shell, "state path", state)?;
    let state = shell.argument("--state", state);
    Ok(format!(" env capture --client {client} {server} {state}"))
}

/// `cmd.exe` expands `%NAME%` inside quotes and has no escape for a quote within them.
fn cmd_text(shell: Shell, what: &str, text: &str) -> Result<(), Diagnostic> {
    if matches!(shell, Shell::Cmd) && text.contains(['"', '%']) {
        return Err(crate::input_error(&format!(
            "This client starts hooks with cmd.exe, which cannot pass a double quote and may expand a percent sign. The {what} cannot contain either."
        )));
    }
    Ok(())
}

enum Settings {
    Missing,
    Manual(&'static str),
    NonRegular,
    File(Snapshot),
}

struct Snapshot {
    bytes: Vec<u8>,
    stamp: Stamp,
    // Keep the inode alive until the final comparison so its identity cannot be reused.
    file: fs::File,
}

#[derive(PartialEq, Eq)]
struct Stamp {
    identity: (u64, u64),
    mode: u32,
    length: u64,
    modified: SystemTime,
    #[cfg(unix)]
    group: u32,
}

impl Snapshot {
    fn read_only(&self) -> bool {
        if cfg!(unix) {
            self.stamp.mode & 0o200 == 0
        } else {
            self.stamp.mode != 0
        }
    }
}

fn read_options() -> fs::OpenOptions {
    let mut options = fs::File::options();
    options.read(true);
    #[cfg(windows)]
    options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    options
}

/// One installation at a time edits a settings file. The lock file stays beside the configured
/// path, so every installer of that path meets the same lock. `None` means another installation
/// is running.
fn lock_installation(settings: &Path, real: &Path) -> Result<Option<Vec<fs::File>>, Diagnostic> {
    let parent = settings_directory(settings);
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .create(parent)
        .map_err(|e| io_error(parent, "Cannot create settings directory", e))?;
    let name = settings
        .file_name()
        .and_then(|n| n.to_str())
        .expect("A known settings filename");
    let path = parent.join(format!(".{name}.cqlmatic.lock"));
    if fs::symlink_metadata(&path).is_ok_and(|meta| is_link(&meta) || !meta.is_file()) {
        return Err(file_error(
            "LOCAL_FILE_TYPE",
            &path,
            "Hook installation lock must be a regular file",
        ));
    }
    // The file is only ever locked. Nothing reads or writes its content.
    let mut options = read_options();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    options.mode(0o600);
    let lock = options
        .open(&path)
        .map_err(|e| io_error(&path, "Cannot open hook installation lock", e))?;
    match lock.try_lock() {
        Ok(()) => {}
        // Another installation holds it.
        Err(fs::TryLockError::WouldBlock) => return Ok(None),
        Err(fs::TryLockError::Error(e)) => {
            return Err(io_error(&path, "Cannot lock hook installation lock", e));
        }
    }
    // A settings file can be reached by more than one path: through different links, or
    // through a link and directly. Those installers have different lock files, so every
    // installer of an existing file also meets the others on the file itself.
    #[cfg(unix)]
    let locks = {
        let mut locks = vec![lock];
        if fs::symlink_metadata(real).is_ok_and(|meta| meta.is_file()) {
            let file =
                fs::File::open(real).map_err(|e| io_error(real, "Cannot open settings", e))?;
            match file.try_lock() {
                Ok(()) => {}
                Err(fs::TryLockError::WouldBlock) => return Ok(None),
                Err(fs::TryLockError::Error(e)) => {
                    return Err(io_error(real, "Cannot lock settings", e));
                }
            }
            // An installation that finished while this one waited swapped in a new file.
            let current =
                fs::metadata(real).map_err(|e| io_error(real, "Cannot inspect settings", e))?;
            let locked = file
                .metadata()
                .map_err(|e| io_error(real, "Cannot inspect settings", e))?;
            if unix_identity(&current) != unix_identity(&locked) {
                return Err(settings_changed());
            }
            locks.push(file);
        }
        locks
    };
    // Elsewhere the lock file is the only lock.
    #[cfg(not(unix))]
    let locks = {
        let _ = real;
        vec![lock]
    };
    Ok(Some(locks))
}

/// The account running the installer. Windows settings keep the access rules of their
/// folder, so ownership is inspected only on Unix.
struct User(#[cfg(unix)] u32);

fn current_user() -> Result<User, Diagnostic> {
    #[cfg(unix)]
    return setup_cli::current_unix_uid().map(User);
    #[cfg(windows)]
    Ok(User())
}

fn settings_directory(path: &Path) -> &Path {
    path.parent()
        .expect("An absolute settings path has a parent")
}

fn permission_issue(metadata: &fs::Metadata, user: &User) -> Option<&'static str> {
    #[cfg(unix)]
    let (owned, shared) = (metadata.uid() == user.0, mode(metadata) & 0o002 != 0);
    #[cfg(windows)]
    let (owned, shared) = {
        let User() = user;
        (true, false)
    };
    match (metadata.is_dir(), owned, shared) {
        (true, false, _) => Some("Settings directory is owned by another user"),
        (false, false, _) => Some("Settings file is owned by another user"),
        (true, true, true) => Some("Settings directory is writable by everyone"),
        (false, true, true) => Some("Settings file is writable by everyone"),
        (_, true, false) => None,
    }
}

fn directory_issue(path: &Path, user: &User) -> Result<Option<&'static str>, Diagnostic> {
    // If the directory is missing, check where it would be created. Directory aliases are allowed.
    for directory in settings_directory(path).ancestors() {
        match fs::metadata(directory) {
            Ok(meta) if meta.is_dir() => return Ok(permission_issue(&meta, user)),
            Ok(_) => {
                return Err(file_error(
                    "LOCAL_FILE_TYPE",
                    directory,
                    "Settings parent must be a directory",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_error(directory, "Cannot inspect settings directory", e)),
        }
    }
    Err(file_error(
        "LOCAL_IO",
        path,
        "Cannot locate settings directory",
    ))
}

fn mode(metadata: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    return metadata.permissions().mode() & 0o7777;
    #[cfg(windows)]
    return u32::from(metadata.permissions().readonly());
}

#[cfg(unix)]
fn unix_identity(metadata: &fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

const LINK_REASON: &str = if cfg!(windows) {
    "Settings path is a symbolic link or reparse point"
} else {
    "Settings path is a symbolic link whose target is missing or cannot be followed"
};

fn read_settings(path: &Path, user: &User) -> Result<Settings, Diagnostic> {
    let inspected = match fs::symlink_metadata(path) {
        Ok(meta) if is_link(&meta) => return Ok(Settings::Manual(LINK_REASON)),
        Ok(meta) if meta.is_file() => Some(meta),
        Ok(_) => return Ok(Settings::NonRegular),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(io_error(path, "Cannot inspect settings", e)),
    };
    if let Some(meta) = &inspected
        && let Some(reason) = permission_issue(meta, user)
    {
        return Ok(Settings::Manual(reason));
    }
    if let Some(reason) = directory_issue(path, user)? {
        return Ok(Settings::Manual(reason));
    }
    let Some(inspected) = inspected else {
        return Ok(Settings::Missing);
    };

    let file = read_options()
        .open(path)
        .map_err(|e| io_error(path, "Cannot open settings", e))?;
    let metadata = file
        .metadata()
        .map_err(|e| io_error(path, "Cannot inspect open settings", e))?;
    if is_link(&metadata) {
        return Ok(Settings::Manual(LINK_REASON));
    }
    if !metadata.is_file() {
        return Err(settings_changed());
    }
    // Swapping in a new file would leave the other names pointing at the old one.
    #[cfg(unix)]
    let links = metadata.nlink();
    #[cfg(windows)]
    let links = setup_cli::windows_link_count(&file)
        .map_err(|_| file_error("LOCAL_IO", path, "Cannot identify open settings"))?;
    #[cfg(unix)]
    let identity = unix_identity(&metadata);
    #[cfg(windows)]
    let identity = setup_cli::windows_file_identity(&file)
        .map_err(|_| file_error("LOCAL_IO", path, "Cannot identify open settings"))?;
    if links > 1 && links as usize > 1 + leftover_names(path, identity).len() {
        return Ok(Settings::Manual(
            "Settings file has more than one hard link, and replacing it would separate them",
        ));
    }
    #[cfg(unix)]
    {
        let current = fs::symlink_metadata(path)
            .map_err(|e| io_error(path, "Cannot re-inspect settings", e))?;
        if is_link(&current) {
            return Ok(Settings::Manual(LINK_REASON));
        }
        if !current.is_file() || unix_identity(&current) != unix_identity(&metadata) {
            return Err(settings_changed());
        }
        if let Some(reason) = permission_issue(&current, user) {
            return Ok(Settings::Manual(reason));
        }
    }
    if let Some(reason) = permission_issue(&metadata, user) {
        return Ok(Settings::Manual(reason));
    }
    let modified = |meta: &fs::Metadata| {
        meta.modified()
            .map_err(|e| io_error(path, "Cannot read settings modification time", e))
    };
    let stamp = Stamp {
        identity,
        mode: mode(&metadata),
        length: metadata.len(),
        modified: modified(&metadata)?,
        #[cfg(unix)]
        group: metadata.gid(),
    };
    if inspected.len() != stamp.length
        || mode(&inspected) != stamp.mode
        || modified(&inspected)? != stamp.modified
    {
        return Err(settings_changed());
    }
    #[cfg(unix)]
    if unix_identity(&inspected) != stamp.identity || inspected.gid() != stamp.group {
        return Err(settings_changed());
    }
    if stamp.length > MAX_SETTINGS_BYTES {
        return Err(file_error(
            "LOCAL_SIZE",
            path,
            "Settings exceed the byte limit",
        ));
    }
    let mut bytes = Vec::new();
    (&file)
        .take(MAX_SETTINGS_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io_error(path, "Cannot read settings", e))?;
    if bytes.len() as u64 > MAX_SETTINGS_BYTES {
        return Err(file_error(
            "LOCAL_SIZE",
            path,
            "Settings exceed the byte limit",
        ));
    }
    if bytes.len() as u64 != stamp.length {
        return Err(settings_changed());
    }
    Ok(Settings::File(Snapshot { bytes, stamp, file }))
}

/// Temporary names that still lead to this settings file. A first installation that was stopped
/// after it published the file, and before it removed the temporary name, leaves one.
fn leftover_names(path: &Path, identity: (u64, u64)) -> Vec<PathBuf> {
    let name = path.file_name().and_then(|name| name.to_str());
    let prefix = format!(".{}.cqlmatic.", name.unwrap_or_default());
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let is_temporary = |name: &str| {
        name.strip_prefix(&prefix)
            .and_then(|name| name.strip_suffix(".tmp")?.split_once('.'))
            .is_some_and(|(process, counter)| is_number(process) && is_number(counter))
    };
    let same_file = |path: &Path| {
        #[cfg(unix)]
        let found = fs::symlink_metadata(path).ok().map(|m| unix_identity(&m));
        #[cfg(windows)]
        let found = read_options()
            .open(path)
            .ok()
            .and_then(|file| setup_cli::windows_file_identity(&file).ok());
        found == Some(identity)
    };
    fs::read_dir(settings_directory(path))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_name().to_str().is_some_and(is_temporary))
        .map(|entry| entry.path())
        .filter(|path| same_file(path))
        .collect()
}

fn is_link(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

enum Edit {
    Write(Vec<u8>),
    Unchanged,
    Manual(String),
}

struct Plan {
    edit: Edit,
    statuses: Vec<Status>,
    others: Vec<String>,
    /// Servers with an entry for this client and state, and whether every such entry starts the
    /// program that this installation would write.
    servers: BTreeMap<String, bool>,
}

#[derive(PartialEq)]
enum HandlerEdit {
    Preserve,
    Update,
    Remove,
}

/// Earlier Windows releases wrote Codex hook commands for `cmd.exe`, so upgrading,
/// removing or checking them still recognizes those entries when the server and state fit `cmd.exe`.
fn legacy_launch(args: &CaptureArgs, client: Client, name: &str) -> Option<Launch> {
    if !(cfg!(windows) && client == Client::Codex) {
        return None;
    }
    Launch::with_optional_direct(args, name, Shell::Cmd, command(args, name, Shell::Cmd).ok()).ok()
}

fn edit(
    bytes: &[u8],
    managed: &[Managed],
    launches: &[Launch],
    legacy_cmd: Option<&Launch>,
) -> Result<Plan, String> {
    let settings = settings_value(bytes, managed.iter().map(|hook| hook.event))?;
    let mut servers = BTreeMap::new();
    for command in managed
        .iter()
        .filter_map(|hook| settings["hooks"][hook.event].as_array())
        .flatten()
        .flat_map(commands)
    {
        if let Some(server) = launches.iter().find_map(|launch| launch.server(command)) {
            *servers.entry(server).or_insert(true) &=
                launches.iter().any(|launch| launch.starts(command));
        }
    }
    let mut output = bytes.to_vec();
    let mut statuses = Vec::new();
    let mut others = Vec::new();
    let mut before = Vec::new();
    for (index, hook) in managed.iter().enumerate() {
        let first = managed[..index]
            .iter()
            .position(|earlier| earlier.name == hook.name)
            .unwrap_or(index);
        if first == index {
            before.clone_from(&output);
        }
        let copilot = hook.event == COPILOT_EVENT;
        let installed = commands(&hook.entry);
        let mut found = BTreeSet::new();
        let mut legacy = false;
        let mut ambiguous = false;
        let mut changes = Vec::new();
        let mut inspect = |fields: &[&RawValue], matcher: &str| {
            let old = fields
                .iter()
                .map(|field| serde_json::from_str::<String>(field.get()).ok())
                .collect::<Option<Vec<_>>>();
            let Some(old) = old else {
                return HandlerEdit::Preserve;
            };
            let old: Vec<_> = old.iter().map(String::as_str).collect();
            let owned_current = owns_commands(launches, &installed, &old);
            let owned_legacy =
                !owned_current && legacy_cmd.is_some_and(|launch| owns_legacy(launch, &old));
            if !owned_current && !owned_legacy {
                if old.iter().any(|command| {
                    launches
                        .iter()
                        .chain(legacy_cmd)
                        .any(|launch| launch.mentions_target(command))
                }) {
                    ambiguous = true;
                    others.push(format!(
                        "hooks.{} holds a different hook entry that runs CQLmatic for this server and state: {}. If an install wrote it, repeat this with the --program of that install. Otherwise review it by hand",
                        hook.event, old.join(" | ")
                    ));
                }
                return HandlerEdit::Preserve;
            }
            if !found.insert(matcher.to_owned()) || !hook.wanted {
                return HandlerEdit::Remove;
            }
            legacy |= owned_legacy
                || (!copilot && old != installed && old[0].ends_with(&launches[0].arguments));
            HandlerEdit::Update
        };
        let mut removals = Vec::new();
        if let Some(array) = raw_member(&output, &["hooks", hook.event]) {
            let entries: Vec<&RawValue> =
                serde_json::from_str(array.get()).expect("A checked array");
            let mut gone = Vec::new();
            for entry in &entries {
                if copilot {
                    let fields = ["bash", "powershell"]
                        .map(|key| raw_member(entry.get().as_bytes(), &[key]));
                    let action = if let [Some(bash), Some(powershell)] = fields {
                        let action = inspect(&[bash, powershell], "");
                        if action == HandlerEdit::Update {
                            changes.extend(
                                [bash, powershell].into_iter().zip(&installed).filter_map(
                                    |(field, replacement)| {
                                        replace_string(&output, field, replacement)
                                    },
                                ),
                            );
                        }
                        action
                    } else if let Some(command) = fields.into_iter().flatten().next() {
                        // A hook can run on only one shell. Leave it with its owner.
                        inspect(&[command], "")
                    } else {
                        HandlerEdit::Preserve
                    };
                    gone.push(action == HandlerEdit::Remove);
                } else if let Some(handlers) = raw_member(entry.get().as_bytes(), &["hooks"])
                    && let Ok(items) = serde_json::from_str::<Vec<&RawValue>>(handlers.get())
                {
                    let matcher = raw_member(entry.get().as_bytes(), &["matcher"]);
                    let old_matcher =
                        matcher.and_then(|raw| serde_json::from_str::<String>(raw.get()).ok());
                    // A pre-search guard has one server matcher, even when a legacy
                    // registration used a different spelling. Capture can have several.
                    let repair_matcher = hook.wanted
                        && (old_matcher.is_none()
                            || hook.event == GUARD_EVENT
                                && old_matcher.as_deref() != hook.entry["matcher"].as_str());
                    let upgrade = repair_matcher
                        || (hook.previous_matcher.is_some()
                            && old_matcher == hook.previous_matcher);
                    let effective_matcher = if upgrade {
                        hook.entry["matcher"]
                            .as_str()
                            .expect("The stock matcher is a string")
                    } else {
                        old_matcher.as_deref().unwrap_or_default()
                    };
                    let mut keep = None;
                    let mut removed = Vec::new();
                    for (index, item) in items.iter().enumerate() {
                        let action = raw_member(item.get().as_bytes(), &["command"]).map_or(
                            HandlerEdit::Preserve,
                            |field| {
                                let action = inspect(&[field], effective_matcher);
                                if action == HandlerEdit::Update {
                                    keep = Some((index, field));
                                }
                                action
                            },
                        );
                        removed.push(action == HandlerEdit::Remove);
                    }
                    if let Some((index, field)) = keep {
                        let item = items[index];
                        if upgrade
                            && removed
                                .iter()
                                .enumerate()
                                .any(|(i, gone)| i != index && !gone)
                        {
                            // Keep the old matcher and unrelated handlers in place.
                            let handler =
                                reconcile_handler_text(item, field, installed[0], hook.policy);
                            removed[index] = true;
                            let end = offset(&output, entry) + entry.get().len();
                            changes.push((
                                end..end,
                                format!(
                                    ",{{\"matcher\":{},\"hooks\":[{handler}]}}",
                                    hook.entry["matcher"]
                                ),
                            ));
                        } else {
                            changes.extend(reconcile_handler_edit(
                                &output,
                                item,
                                field,
                                installed[0],
                                hook.policy,
                            ));
                            if upgrade {
                                if let Some(matcher) = matcher {
                                    changes.extend(replace_string(
                                        &output,
                                        matcher,
                                        effective_matcher,
                                    ));
                                } else {
                                    let (pos, add) = insertion(
                                        &output,
                                        entry,
                                        true,
                                        &format!(
                                            "\"matcher\": {}",
                                            serde_json::to_string(effective_matcher)
                                                .expect("JSON serializes")
                                        ),
                                    );
                                    changes.push((pos..pos, add));
                                }
                            }
                        }
                    }
                    let all = !removed.is_empty() && removed.iter().all(|gone| *gone);
                    if !all {
                        removals.extend(remove_ranges(&output, handlers, &items, &removed));
                    }
                    gone.push(all);
                } else {
                    gone.push(false);
                }
            }
            removals.extend(remove_ranges(&output, array, &entries, &gone));
        }
        changes.extend(removals.into_iter().map(|range| (range, String::new())));
        changes.sort_by_key(|(range, _)| range.start);
        for (range, replacement) in changes.into_iter().rev() {
            output.splice(range, replacement.bytes());
        }
        let status = if ambiguous {
            Status::Manual
        } else if hook.wanted && found.is_empty() {
            output = insert(&output, hook.event, &hook.entry);
            Status::Added
        } else if hook.wanted && legacy {
            Status::Added
        } else if hook.wanted {
            Status::Present
        } else if !found.is_empty() {
            Status::Removed
        } else {
            Status::Absent
        };
        statuses.push(status);
        // The entries of one hook start the same program, so none changes when one is unclear.
        if first < index && statuses[first..].contains(&Status::Manual) {
            output.clone_from(&before);
        }
    }
    Ok(Plan {
        edit: if output == bytes {
            Edit::Unchanged
        } else {
            Edit::Write(output)
        },
        statuses,
        others,
        servers,
    })
}

fn settings_value<'a>(
    bytes: &[u8],
    events: impl IntoIterator<Item = &'a str>,
) -> Result<Value, String> {
    let invalid = || String::from("Settings must contain strict JSON with unique keys");
    // Require a single JSON value. The shared parser additionally checks for duplicate keys.
    serde_json::from_slice::<&RawValue>(bytes).map_err(|_| invalid())?;
    let value = mcp::parse_saved_result(bytes).map_err(|_| {
        // Distinguish duplicate keys from values outside the parser's representation limits.
        match serde_json::from_slice::<Value>(bytes) {
            Ok(_) => invalid(),
            Err(e) => format!("Cannot read settings JSON: {e}"),
        }
    })?;
    let root = value
        .as_object()
        .ok_or("Settings must contain a JSON object")?;
    let hooks = root
        .get("hooks")
        .map(|hooks| {
            hooks
                .as_object()
                .ok_or("Expected hooks to be a JSON object")
        })
        .transpose()?;
    for event in events {
        if event == COPILOT_EVENT && root.get("version").is_some_and(|version| version != 1) {
            return Err("Expected hook configuration version 1".into());
        }
        if hooks
            .and_then(|hooks| hooks.get(event))
            .is_some_and(|entries| !entries.is_array())
        {
            return Err(format!("Expected hooks.{event} to be a JSON array"));
        }
    }
    Ok(value)
}

fn commands(entry: &Value) -> Vec<&str> {
    entry["hooks"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|hook| &hook["command"])
        .chain([&entry["command"], &entry["bash"], &entry["powershell"]])
        .filter_map(Value::as_str)
        .collect()
}

fn raw_member<'a>(bytes: &'a [u8], path: &[&str]) -> Option<&'a RawValue> {
    let mut raw: &RawValue = serde_json::from_slice(bytes).ok()?;
    for key in path {
        let fields: BTreeMap<String, &RawValue> = serde_json::from_str(raw.get()).ok()?;
        raw = fields.get(*key).copied()?;
    }
    Some(raw)
}

fn offset(bytes: &[u8], raw: &RawValue) -> usize {
    raw.get().as_ptr().addr() - bytes.as_ptr().addr()
}

fn replace_string(
    bytes: &[u8],
    field: &RawValue,
    value: &str,
) -> Option<(std::ops::Range<usize>, String)> {
    if serde_json::from_str::<String>(field.get()).is_ok_and(|old| old == value) {
        return None;
    }
    let start = offset(bytes, field);
    Some((
        start..start + field.get().len(),
        serde_json::to_string(value).expect("JSON serializes"),
    ))
}

struct OrderedEntries<'a>(Vec<(String, &'a RawValue)>);

impl<'de: 'a, 'a> serde::Deserialize<'de> for OrderedEntries<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = OrderedEntries<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, &'de RawValue>()? {
                    entries.push((key, value));
                }
                Ok(OrderedEntries(entries))
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

fn format_ordered_object(original: &str, pairs: &[(String, String)]) -> String {
    if !original.contains('\n') {
        let body = pairs
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}: {v}",
                    serde_json::to_string(k).expect("JSON serializes")
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        return format!("{{{body}}}");
    }
    let newline = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let closing_indent = original
        .rsplit_once('\n')
        .and_then(|(_, tail)| tail.trim_end().strip_suffix('}'))
        .filter(|indent| indent.chars().all(|c| c == ' ' || c == '\t'))
        .unwrap_or("");
    let member_indent = original
        .lines()
        .skip(1)
        .find_map(|line| {
            let trimmed = line.trim_start_matches([' ', '\t']);
            if trimmed.starts_with('"') {
                Some(&line[..line.len() - trimmed.len()])
            } else {
                None
            }
        })
        .map_or_else(|| format!("{closing_indent}  "), str::to_owned);
    let body = pairs
        .iter()
        .map(|(k, v)| {
            format!(
                "{member_indent}{}: {v}",
                serde_json::to_string(k).expect("JSON serializes")
            )
        })
        .collect::<Vec<_>>()
        .join(&format!(",{newline}"));
    format!("{{{newline}{body}{newline}{closing_indent}}}")
}

fn reconcile_handler_object(
    item: &RawValue,
    installed_cmd: &str,
    policy: HandlerPolicy,
) -> Option<String> {
    let OrderedEntries(entries) = serde_json::from_str(item.get()).ok()?;
    let mut needs_rebuild = false;
    let mut saw_type = false;
    let mut saw_timeout = false;
    let mut saw_async = false;
    let mut saw_on_failure = false;
    let mut saw_shell = false;
    let mut out: Vec<(String, String)> = Vec::with_capacity(entries.len() + 3);
    let cmd_json = serde_json::to_string(installed_cmd).expect("JSON serializes");
    let require_ps_shell =
        policy.client == Client::ClaudeCode && matches!(policy.shell, Shell::PowerShell);
    let allow_bash_shell =
        policy.client == Client::ClaudeCode && matches!(policy.shell, Shell::Bash);

    for (key, raw) in entries {
        let parsed: Value = serde_json::from_str(raw.get()).ok()?;
        match key.as_str() {
            "command" => out.push((key, cmd_json.clone())),
            "type" => {
                saw_type = true;
                if parsed.as_str() == Some("command") {
                    out.push((key, raw.get().to_owned()));
                } else {
                    needs_rebuild = true;
                    out.push((key, "\"command\"".to_owned()));
                }
            }
            "timeout" if policy.is_guard => {
                saw_timeout = true;
                if parsed
                    .as_u64()
                    .is_some_and(|s| (1..=MAX_GUARD_TIMEOUT_SECONDS).contains(&s))
                {
                    out.push((key, raw.get().to_owned()));
                } else {
                    needs_rebuild = true;
                    out.push((key, GUARD_TIMEOUT_SECONDS.to_string()));
                }
            }
            "async" => {
                saw_async = true;
                if policy.is_guard {
                    if parsed == Value::Bool(false) {
                        out.push((key, raw.get().to_owned()));
                    } else {
                        needs_rebuild = true;
                    }
                } else if parsed.is_boolean() {
                    out.push((key, raw.get().to_owned()));
                } else {
                    needs_rebuild = true;
                    out.push((key, "true".to_owned()));
                }
            }
            "onFailure" if policy.is_guard => {
                saw_on_failure = true;
                if policy.client == Client::ClaudeCode {
                    if parsed.as_str() == Some("continue") {
                        out.push((key, raw.get().to_owned()));
                    } else {
                        needs_rebuild = true;
                        out.push((key, "\"continue\"".to_owned()));
                    }
                } else {
                    needs_rebuild = true;
                }
            }
            "shell" => {
                saw_shell = true;
                if require_ps_shell {
                    if parsed.as_str() == Some("powershell") {
                        out.push((key, raw.get().to_owned()));
                    } else {
                        needs_rebuild = true;
                        out.push((key, "\"powershell\"".to_owned()));
                    }
                } else if allow_bash_shell && parsed.as_str() == Some("bash") {
                    out.push((key, raw.get().to_owned()));
                } else {
                    needs_rebuild = true;
                }
            }
            _ => out.push((key, raw.get().to_owned())),
        }
    }

    if !saw_type {
        needs_rebuild = true;
        out.insert(0, ("type".to_owned(), "\"command\"".to_owned()));
    }
    if policy.is_guard {
        if !saw_timeout {
            needs_rebuild = true;
            out.push(("timeout".to_owned(), GUARD_TIMEOUT_SECONDS.to_string()));
        }
        if policy.client == Client::ClaudeCode && !saw_on_failure {
            needs_rebuild = true;
            out.push(("onFailure".to_owned(), "\"continue\"".to_owned()));
        }
    } else if !saw_async {
        needs_rebuild = true;
        out.push(("async".to_owned(), "true".to_owned()));
    }
    if require_ps_shell && !saw_shell {
        needs_rebuild = true;
        out.push(("shell".to_owned(), "\"powershell\"".to_owned()));
    }

    needs_rebuild.then(|| format_ordered_object(item.get(), &out))
}

fn reconcile_handler_edit(
    bytes: &[u8],
    item: &RawValue,
    command_field: &RawValue,
    installed_cmd: &str,
    policy: Option<HandlerPolicy>,
) -> Option<(std::ops::Range<usize>, String)> {
    if let Some(policy) = policy
        && let Some(rebuilt) = reconcile_handler_object(item, installed_cmd, policy)
    {
        let start = offset(bytes, item);
        return Some((start..start + item.get().len(), rebuilt));
    }
    replace_string(bytes, command_field, installed_cmd)
}

fn reconcile_handler_text(
    item: &RawValue,
    command_field: &RawValue,
    installed_cmd: &str,
    policy: Option<HandlerPolicy>,
) -> String {
    if let Some(policy) = policy
        && let Some(rebuilt) = reconcile_handler_object(item, installed_cmd, policy)
    {
        return rebuilt;
    }
    let mut handler = item.get().to_owned();
    if let Some((range, replacement)) =
        replace_string(item.get().as_bytes(), command_field, installed_cmd)
    {
        handler.replace_range(range, &replacement);
    }
    handler
}

fn remove_ranges(
    bytes: &[u8],
    array: &RawValue,
    items: &[&RawValue],
    gone: &[bool],
) -> Vec<std::ops::Range<usize>> {
    let start = |item: &RawValue| offset(bytes, item);
    let end = |item: &RawValue| offset(bytes, item) + item.get().len();
    let mut ranges = Vec::new();
    if !gone.is_empty() && gone.iter().all(|gone| *gone) {
        ranges.push(offset(bytes, array) + 1..end(items[items.len() - 1]));
    } else {
        let mut first = 0;
        while first < items.len() {
            if !gone[first] {
                first += 1;
                continue;
            }
            let mut last = first;
            while gone.get(last + 1) == Some(&true) {
                last += 1;
            }
            ranges.push(if first == 0 {
                start(items[0])..start(items[last + 1])
            } else {
                end(items[first - 1])..end(items[last])
            });
            first = last + 1;
        }
    }
    ranges
}

fn insert(bytes: &[u8], event: &str, entry: &Value) -> Vec<u8> {
    let raw: &RawValue = serde_json::from_slice(bytes).expect("Checked settings");
    let root: BTreeMap<String, &RawValue> =
        serde_json::from_str(raw.get()).expect("A checked object");
    let mut root_additions = json!({});
    if event == COPILOT_EVENT && !root.contains_key("version") {
        root_additions["version"] = json!(1);
    }
    let mut inner = None;
    if let Some(raw_hooks) = root.get("hooks") {
        let hooks: BTreeMap<String, &RawValue> =
            serde_json::from_str(raw_hooks.get()).expect("A checked object");
        inner = Some(match hooks.get(event) {
            Some(entries) => (
                *entries,
                !serde_json::from_str::<Vec<&RawValue>>(entries.get())
                    .expect("A checked array")
                    .is_empty(),
                serde_json::to_string_pretty(entry).expect("JSON serializes"),
            ),
            None => (
                *raw_hooks,
                !hooks.is_empty(),
                members(&json!({event: [entry]})),
            ),
        });
    } else {
        root_additions["hooks"] = json!({event: [entry]});
    }
    let mut additions = Vec::new();
    if root_additions != json!({}) {
        additions.push(insertion(
            bytes,
            raw,
            !root.is_empty(),
            &members(&root_additions),
        ));
    }
    if let Some((container, nonempty, text)) = inner {
        additions.push(insertion(bytes, container, nonempty, &text));
    }
    let mut output = bytes.to_vec();
    // Outer containers end later, so their insertions leave inner byte offsets valid.
    for (offset, addition) in additions {
        output.splice(offset..offset, addition.bytes());
    }
    output
}

fn members(object: &Value) -> String {
    let text = serde_json::to_string_pretty(object).expect("JSON serializes");
    text[2..text.len() - 2]
        .lines()
        .map(|line| line.strip_prefix("  ").unwrap_or(line))
        .collect::<Vec<_>>()
        .join("\n")
}

fn insertion(bytes: &[u8], raw: &RawValue, nonempty: bool, text: &str) -> (usize, String) {
    let raw = raw.get();
    let before_close = &raw[..raw.len() - 1];
    let end = before_close.trim_end().len();
    // RawValue borrows the exact container from the input byte slice.
    let offset = raw.as_ptr().addr() - bytes.as_ptr().addr() + end;
    let comma = if nonempty { "," } else { "" };
    let closing_indent = before_close[end..]
        .rsplit_once('\n')
        .map_or("", |(_, indent)| indent);
    let newline = if bytes.windows(2).any(|pair| pair == b"\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let prefix = format!("{newline}{closing_indent}  ");
    (
        offset,
        format!("{comma}{prefix}{}", text.replace('\n', &prefix)),
    )
}

#[cfg(windows)]
fn guard_settings_for_comparison(path: &Path) -> io::Result<fs::File> {
    read_options()
        .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
        .open(path)
}

/// Publishes the new settings. A returned warning does not undo the installation.
fn replace(
    path: &Path,
    settings: Settings,
    user: &User,
    bytes: &[u8],
) -> Result<Option<String>, Diagnostic> {
    let snapshot = match settings {
        Settings::Missing => None,
        Settings::File(snapshot) => Some(snapshot),
        _ => unreachable!("Only writable settings reach replacement"),
    };
    let parent = settings_directory(path);

    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .expect("A known settings filename");
    let prefix = format!(".{name}.cqlmatic.");
    let (temporary, file) = create_candidate(parent, &prefix)?;
    let commit = (|| {
        write_candidate(path, file, snapshot.as_ref().map(|s| &s.stamp), bytes)?;
        if let Some(original) = snapshot {
            let mut handle = Some(original.file);
            let mut delays = [10, 20, 40, 80, 160].into_iter();
            let mut retry = |error: &io::Error| {
                if cfg!(windows)
                    && matches!(error.raw_os_error(), Some(5 | 32))
                    && let Some(delay) = delays.next()
                {
                    std::thread::sleep(Duration::from_millis(delay));
                    return true;
                }
                false
            };
            loop {
                // Wait for an open writer before checking the bytes. Otherwise it
                // can finish saving and release its handle just before rename.
                #[cfg(windows)]
                let guard = match guard_settings_for_comparison(path) {
                    Ok(file) => file,
                    Err(error) if retry(&error) => continue,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        return Err(settings_changed());
                    }
                    Err(error) => return Err(io_error(path, "Cannot open settings", error)),
                };
                let current = read_settings(path, user).map_err(|error| {
                    if error.code == "LOCAL_SIZE" {
                        settings_changed()
                    } else {
                        error
                    }
                })?;
                if !matches!(current, Settings::File(ref s) if s.stamp == original.stamp && s.bytes == original.bytes)
                {
                    return Err(settings_changed());
                }
                drop(current);
                drop(handle.take());
                // Windows requires closing the destination before replacement.
                // A new client save can still race the rename.
                #[cfg(windows)]
                drop(guard);
                #[expect(
                    clippy::disallowed_methods,
                    reason = "The hook installer synced the candidate and rechecked that the client settings still match their original snapshot."
                )]
                match fs::rename(&temporary, path) {
                    Ok(()) => return Ok(None),
                    Err(error) if retry(&error) => continue,
                    Err(error) => return Err(io_error(path, "Cannot replace settings", error)),
                }
            }
        } else {
            fs::hard_link(&temporary, path).map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists || fs::symlink_metadata(path).is_ok() {
                    file_error(
                        "LOCAL_IO",
                        path,
                        "Settings appeared during installation. Retry",
                    )
                } else {
                    io_error(path, "Cannot publish new settings", e)
                }
            })?;
            #[expect(
                clippy::disallowed_methods,
                reason = "The hook installer owns the temporary name and the hard link now holds the installed settings."
            )]
            Ok(fs::remove_file(&temporary).err().map(|e| {
                format!("Warning. The hook was installed, but the temporary file could not be removed ({}). {e}", temporary.display())
            }))
        }
    })();
    commit.map_err(|error| cleanup_failed_install(&temporary, error))
}

fn create_candidate(parent: &Path, prefix: &str) -> Result<(PathBuf, fs::File), Diagnostic> {
    // A new name is never an existing file or link. On Windows it takes the folder's access rules.
    let mut options = fs::File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    for counter in 0..u64::MAX {
        let path = parent.join(format!("{prefix}{}.{counter}.tmp", std::process::id()));
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io_error(&path, "Cannot create temporary settings", e)),
        }
    }
    Err(file_error(
        "LOCAL_IO",
        parent,
        "Cannot find a fresh temporary settings name",
    ))
}

fn write_candidate(
    path: &Path,
    file: fs::File,
    previous: Option<&Stamp>,
    bytes: &[u8],
) -> Result<(), Diagnostic> {
    let inspect = || {
        file.metadata()
            .map_err(|e| io_error(path, "Cannot inspect temporary settings", e))
    };
    (&file)
        .write_all(bytes)
        .map_err(|e| io_error(path, "Cannot write temporary settings", e))?;
    #[cfg(unix)]
    let expected = match previous {
        None => 0o600,
        Some(previous) => {
            let kept = inspect()?.gid() == previous.group
                || std::os::unix::fs::fchown(&file, None, Some(previous.group)).is_ok();
            if kept {
                previous.mode
            } else {
                // The user is not in the old group, so the file takes the folder's group,
                // which gets no more access than everyone already had.
                previous.mode & !0o070 | (previous.mode & 0o007) << 3
            }
        }
    };
    #[cfg(windows)]
    let expected = previous.map_or(0, |s| s.mode);
    #[cfg(unix)]
    let permissions = fs::Permissions::from_mode(expected);
    #[cfg(windows)]
    let permissions = {
        let mut permissions = inspect()?.permissions();
        permissions.set_readonly(expected != 0);
        permissions
    };
    file.set_permissions(permissions)
        .map_err(|e| io_error(path, "Cannot set temporary settings permissions", e))?;
    let actual = inspect()?;
    if mode(&actual) != expected {
        return Err(file_error(
            "LOCAL_IO",
            path,
            "Cannot verify temporary settings permissions",
        ));
    }
    file.sync_all()
        .map_err(|e| io_error(path, "Cannot sync temporary settings", e))
}

fn cleanup_failed_install(temporary: &Path, mut error: Diagnostic) -> Diagnostic {
    #[expect(
        clippy::disallowed_methods,
        reason = "The hook installer created this candidate for the failed installation."
    )]
    if let Err(cleanup) = fs::remove_file(temporary) {
        error.message.push_str(&format!(
            " Cannot remove the temporary file ({}). {cleanup}",
            temporary.display()
        ));
    }
    error
}

fn settings_changed() -> Diagnostic {
    Diagnostic::error("LOCAL_IO", "Settings changed during installation. Retry.")
}

fn file_error(code: &str, path: &Path, message: &str) -> Diagnostic {
    Diagnostic::error(code, format!("{message} ({}).", path.display()))
}

fn io_error(path: &Path, message: &str, error: io::Error) -> Diagnostic {
    file_error("LOCAL_IO", path, &format!("{message}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(PathBuf);
    impl Temp {
        fn new(name: &str) -> Self {
            let path =
                env::temp_dir().join(format!("cqlmatic-install-{}-{name}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn observer_failure_is_neither_a_successful_probe_nor_version_evidence() {
        let notice = crate::capture_cli::guard_failure_answer();
        let health = judge(notice.as_bytes());
        assert_eq!(health, Health::CheckFailed);
        // The installed guard can be of a release with other advice after the first sentence.
        let other = notice.replace("do not treat this as a clean check", "synthetic advice");
        assert_ne!(other, notice);
        assert_eq!(judge(other.as_bytes()), Health::CheckFailed);
        assert!(!health.needs_upgrade(None));
    }

    #[test]
    fn printed_commands_quote_only_what_the_shell_would_change() {
        assert_eq!(shell_word("maps/pack-1.json"), "maps/pack-1.json");
        assert_eq!(shell_word("my $maps/pack.json"), "'my $maps/pack.json'");
        assert_eq!(shell_word("#type"), "'#type'");
        assert_eq!(shell_word(""), "''");
        assert_eq!(shell_flag("--field", "user.name"), "--field user.name");
        assert_eq!(shell_flag("--field", "a b"), "--field 'a b'");
        assert_eq!(shell_flag("--field", "-dash"), "'--field=-dash'");
        let quoted = if cfg!(windows) {
            "'it''s'"
        } else {
            r"'it'\''s'"
        };
        assert_eq!(shell_word("it's"), quoted);
    }

    #[test]
    fn quotes_for_cmd_and_refuses_what_it_cannot_carry() {
        let shell = Shell::Cmd;
        assert_eq!(
            shell.quote(r"C:\Users\A & B\it's $x (1); ^.exe"),
            r#""C:\Users\A & B\it's $x (1); ^.exe""#
        );
        // A backslash before the closing quote would otherwise escape it.
        assert_eq!(shell.quote(r"name\"), r#""name\\""#);
        assert_eq!(shell.argument("--server", "-dash"), r#""--server=-dash""#);
        assert_eq!(shell.argument("--server", "name"), r#"--server "name""#);
        for text in [r#"a"b"#, "100%"] {
            let error = cmd_text(shell, "server name", text).unwrap_err();
            assert_eq!(error.code, "CLI_INPUT");
            assert!(error.message.contains("server name"), "{error:?}");
            assert!(cmd_text(Shell::PowerShell, "server name", text).is_ok());
            assert!(cmd_text(Shell::Bash, "server name", text).is_ok());
        }
        assert!(cmd_text(shell, "server name", "it's $x & (1)").is_ok());

        // The whole command is refused for each part cmd.exe cannot carry.
        let build = |server: &str, state: &str| {
            let args = CaptureArgs {
                client: Client::Codex,
                server: server.into(),
                state: Some(env::temp_dir().join(state).join("state.json")),
                install: true,
                dry_run: true,
                program: Some("launcher".into()),
                hooks: Vec::new(),
                check: false,
                guard_events: None,
                json: false,
            };
            command(&args, "codex", shell)
        };
        assert!(
            build("a-b", "plain")
                .unwrap()
                .starts_with(r#"launcher env capture --client codex --server "a_b" --state ""#)
        );
        for (server, state, what) in [
            ("100%", "plain", "server name"),
            ("a", "100%", "state path"),
        ] {
            let error = build(server, state).unwrap_err();
            assert!(error.message.contains(what), "{error:?}");
        }

        // An unclosed double quote in a program prefix would carry the rest of the command
        // line, including the part that turns a failure into exit status 0, into its text.
        let with_program = |program: &str, shell: Shell| {
            let args = CaptureArgs {
                client: Client::Codex,
                server: "a".into(),
                state: Some(env::temp_dir().join("plain").join("state.json")),
                install: true,
                dry_run: true,
                program: Some(program.into()),
                hooks: Vec::new(),
                check: false,
                guard_events: None,
                json: false,
            };
            command(&args, "codex", shell)
        };
        let unclosed = r#""C:\copy\cqlmatic.exe"#;
        let error = with_program(unclosed, shell).unwrap_err();
        assert_eq!(error.code, "CLI_INPUT");
        assert!(error.message.contains("double quote"), "{error:?}");
        assert!(with_program(r#""C:\copy\cqlmatic.exe" --flag"#, shell).is_ok());
        // The other shells receive the command as quoted text.
        assert!(with_program(unclosed, Shell::Bash).is_ok());
        assert!(with_program(unclosed, Shell::PowerShell).is_ok());
    }

    #[test]
    fn cmd_hook_ownership_recognizes_exact_bang_commands() {
        let shell = Shell::Cmd;
        let args = CaptureArgs {
            client: Client::Codex,
            server: "synthetic".into(),
            state: Some(env::temp_dir().join("inventory !").join("state.json")),
            install: true,
            dry_run: true,
            program: Some(r#""C:\Tools With A Bang!\cqlmatic.exe""#.into()),
            hooks: Vec::new(),
            check: false,
            guard_events: None,
            json: false,
        };
        let direct = command(&args, "codex", shell).unwrap();
        let launch = Launch::new(&args, "codex", shell, &direct).unwrap();
        let launches = [launch];
        for command in [shell.fail_open(&direct, false), direct] {
            let mut hook = Managed {
                name: "capture",
                event: POST_TOOL_USE,
                entry: matcher_hook(".*", &command, true),
                previous_matcher: None,
                wanted: true,
                policy: None,
            };
            let settings = json!({"hooks": {POST_TOOL_USE: [&hook.entry]}}).to_string();
            let present = edit(
                settings.as_bytes(),
                std::slice::from_ref(&hook),
                &launches,
                None,
            )
            .unwrap();
            assert!(present.statuses == [Status::Present]);
            assert!(matches!(present.edit, Edit::Unchanged));
            hook.wanted = false;
            let removed = edit(settings.as_bytes(), &[hook], &launches, None).unwrap();
            assert!(removed.statuses == [Status::Removed]);
        }
    }

    #[test]
    fn cmd_hook_ownership_updates_and_removes_an_aliased_bang_path() {
        let temp = Temp::new("cmd-alias");
        let directory = temp.0.join("Inventory !");
        let child = directory.join("child");
        fs::create_dir_all(&child).unwrap();
        let state = directory.join("state.json");
        fs::write(&state, b"{}").unwrap();
        let shell = Shell::Cmd;
        let args = CaptureArgs {
            client: Client::Codex,
            server: "synthetic".into(),
            state: Some(state),
            install: true,
            dry_run: true,
            program: Some(r#""C:\Tools With A Bang!\cqlmatic.exe""#.into()),
            hooks: Vec::new(),
            check: false,
            guard_events: None,
            json: false,
        };
        let old = shell.fail_open(&command(&args, "codex", shell).unwrap(), false);
        let settings = json!({"hooks": {POST_TOOL_USE: [matcher_hook(".*", &old, true)]}});
        #[cfg(windows)]
        let alias = directory.join("STATE.JSON");
        #[cfg(not(windows))]
        let alias = child.join("../state.json");
        let args = CaptureArgs {
            state: Some(alias),
            ..args
        };
        let direct = command(&args, "codex", shell).unwrap();
        let launches = [Launch::new(&args, "codex", shell, &direct).unwrap()];
        let mut hook = Managed {
            name: "capture",
            event: POST_TOOL_USE,
            entry: matcher_hook(".*", &shell.fail_open(&direct, false), true),
            previous_matcher: None,
            wanted: true,
            policy: None,
        };
        let updated = edit(
            settings.to_string().as_bytes(),
            std::slice::from_ref(&hook),
            &launches,
            None,
        )
        .unwrap();
        assert_eq!(json!(updated.statuses[0]), "present");
        let Edit::Write(bytes) = updated.edit else {
            panic!("Expected updated command bytes");
        };
        let saved: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(saved["hooks"][POST_TOOL_USE], json!([hook.entry]));
        hook.wanted = false;
        let removed = edit(&bytes, &[hook], &launches, None).unwrap();
        assert_eq!(json!(removed.statuses[0]), "removed");
        let Edit::Write(bytes) = removed.edit else {
            panic!("Expected the command to be removed");
        };
        let saved: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(saved["hooks"][POST_TOOL_USE], json!([]));
    }

    #[test]
    fn powershell_codex_install_upgrades_removes_and_flags_legacy_cmd_entries() {
        let temp = Temp::new("codex-cmd-to-ps");
        let state = temp.0.join("state.json");
        let settings_path = temp.0.join("hooks.json");
        let args = CaptureArgs {
            client: Client::Codex,
            server: "synthetic-server".into(),
            state: Some(state),
            install: true,
            dry_run: true,
            program: Some("launcher".into()),
            hooks: Vec::new(),
            check: false,
            guard_events: None,
            json: false,
        };
        let ps_direct = command(&args, "codex", Shell::PowerShell).unwrap();
        let ps_installed = Shell::PowerShell.fail_open(&ps_direct, false);
        let launches = [Launch::new(&args, "codex", Shell::PowerShell, &ps_direct).unwrap()];

        let cmd_direct = command(&args, "codex", Shell::Cmd).unwrap();
        let cmd_installed = Shell::Cmd.fail_open(&cmd_direct, false);
        let legacy = Launch::new(&args, "codex", Shell::Cmd, &cmd_direct).unwrap();

        let guard_matcher = matcher("mcp__", "synthetic_server", "__.*");
        let capture_matcher = format!("mcp__.+__({SEARCH_TOOL}|execute_tool)$");
        let old_settings = json!({
            "hooks": {
                POST_TOOL_USE: [matcher_hook(&capture_matcher, &cmd_installed, true)],
                GUARD_EVENT: [{
                    "matcher": guard_matcher,
                    "hooks": [{"type": "command", "command": cmd_installed, "timeout": 9}]
                }]
            }
        });
        fs::write(&settings_path, old_settings.to_string()).unwrap();

        // --check flags a pre-PowerShell cmd.exe Codex guard as unusable instead of healthy.
        assert!(matches!(
            registered_guard(
                &settings_path,
                Client::Codex,
                Shell::PowerShell,
                &launches,
                Some(&legacy),
                &ps_installed,
                &guard_matcher,
            ),
            Err((Health::Unusable, _))
        ));

        let managed = |wanted: bool| {
            vec![
                Managed {
                    name: "capture",
                    event: POST_TOOL_USE,
                    entry: matcher_hook(&capture_matcher, &ps_installed, true),
                    previous_matcher: Some(guard_matcher.clone()),
                    wanted,
                    policy: Some(HandlerPolicy {
                        client: Client::Codex,
                        shell: Shell::PowerShell,
                        is_guard: false,
                    }),
                },
                Managed {
                    name: "guard",
                    event: GUARD_EVENT,
                    entry: json!({
                        "matcher": guard_matcher,
                        "hooks": [{"type": "command", "command": ps_installed, "timeout": GUARD_TIMEOUT_SECONDS}]
                    }),
                    previous_matcher: None,
                    wanted,
                    policy: Some(HandlerPolicy {
                        client: Client::Codex,
                        shell: Shell::PowerShell,
                        is_guard: true,
                    }),
                },
            ]
        };

        // Reinstalling upgrades both legacy cmd.exe entries in place to PowerShell and keeps custom timeout.
        let upgraded = edit(
            old_settings.to_string().as_bytes(),
            &managed(true),
            &launches,
            Some(&legacy),
        )
        .unwrap();
        assert!(upgraded.statuses == [Status::Added, Status::Added]);
        assert!(upgraded.others.is_empty(), "{:?}", upgraded.others);
        let Edit::Write(bytes) = upgraded.edit else {
            panic!("Expected upgraded PowerShell settings");
        };
        let saved: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            saved["hooks"][POST_TOOL_USE][0]["hooks"][0]["command"],
            ps_installed
        );
        assert_eq!(
            saved["hooks"][GUARD_EVENT][0]["hooks"][0]["command"],
            ps_installed
        );
        assert_eq!(saved["hooks"][GUARD_EVENT][0]["hooks"][0]["timeout"], 9);
        assert_eq!(saved["hooks"][POST_TOOL_USE].as_array().unwrap().len(), 1);
        assert_eq!(saved["hooks"][GUARD_EVENT].as_array().unwrap().len(), 1);

        // Once upgraded, registered_guard accepts the PowerShell entry and caps timeout at 5s.
        fs::write(&settings_path, &bytes).unwrap();
        let reg = registered_guard(
            &settings_path,
            Client::Codex,
            Shell::PowerShell,
            &launches,
            Some(&legacy),
            &ps_installed,
            &guard_matcher,
        )
        .expect("Upgraded PowerShell guard should be registered");
        assert_eq!(reg.command, ps_installed);
        assert_eq!(reg.timeout_seconds, GUARD_TIMEOUT_SECONDS);

        // --hooks none removes legacy cmd.exe entries directly without requiring an upgrade first.
        let removed = edit(
            old_settings.to_string().as_bytes(),
            &managed(false),
            &launches,
            Some(&legacy),
        )
        .unwrap();
        assert!(removed.statuses == [Status::Removed, Status::Removed]);
        let Edit::Write(bytes) = removed.edit else {
            panic!("Expected legacy cmd.exe entries to be removed");
        };
        let saved: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(saved["hooks"][POST_TOOL_USE], json!([]));
        assert_eq!(saved["hooks"][GUARD_EVENT], json!([]));
    }

    #[test]
    fn legacy_cmd_detection_works_when_current_program_cannot_fit_cmd() {
        let temp = Temp::new("codex-cmd-percent-exe");
        let state = temp.0.join("state.json");
        let settings_path = temp.0.join("hooks.json");
        let new_args = CaptureArgs {
            client: Client::Codex,
            server: "synthetic-server".into(),
            state: Some(state.clone()),
            install: true,
            dry_run: true,
            program: Some(r#"& 'C:\Tools\100%\cqlmatic.exe'"#.into()),
            hooks: Vec::new(),
            check: false,
            guard_events: None,
            json: false,
        };
        let ps_direct = command(&new_args, "codex", Shell::PowerShell).unwrap();
        let ps_installed = Shell::PowerShell.fail_open(&ps_direct, false);
        let launches = [Launch::new(&new_args, "codex", Shell::PowerShell, &ps_direct).unwrap()];

        // Mirrors a new executable path containing '%', where cmd.exe rejects current_exe()
        // so Launch has direct=None while server and state still fit cmd.exe.
        let legacy = Launch::with_optional_direct(&new_args, "codex", Shell::Cmd, None).unwrap();

        let old_args = CaptureArgs {
            program: Some(r#""C:\Tools\cqlmatic.exe""#.into()),
            ..new_args.clone()
        };
        let old_bang_args = CaptureArgs {
            program: Some(r#""C:\Tools!\cqlmatic.exe""#.into()),
            ..new_args.clone()
        };
        let old_unc_bang_args = CaptureArgs {
            program: Some(r#""\\fileserver\tools!\cqlmatic.exe""#.into()),
            ..new_args.clone()
        };
        for old_args in [old_args, old_bang_args, old_unc_bang_args] {
            let old_cmd =
                Shell::Cmd.fail_open(&command(&old_args, "codex", Shell::Cmd).unwrap(), false);
            let guard_matcher = matcher("mcp__", "synthetic_server", "__.*");
            let capture_matcher = format!("mcp__.+__({SEARCH_TOOL}|execute_tool)$");
            let old_settings = json!({
                "hooks": {
                    POST_TOOL_USE: [matcher_hook(&capture_matcher, &old_cmd, true)],
                    GUARD_EVENT: [{
                        "matcher": guard_matcher,
                        "hooks": [{"type": "command", "command": old_cmd, "timeout": 5}]
                    }]
                }
            });
            fs::write(&settings_path, old_settings.to_string()).unwrap();

            assert!(matches!(
                registered_guard(
                    &settings_path,
                    Client::Codex,
                    Shell::PowerShell,
                    &launches,
                    Some(&legacy),
                    &ps_installed,
                    &guard_matcher,
                ),
                Err((Health::Unusable, _))
            ));

            let managed = |wanted: bool| {
                vec![
                    Managed {
                        name: "capture",
                        event: POST_TOOL_USE,
                        entry: matcher_hook(&capture_matcher, &ps_installed, true),
                        previous_matcher: Some(guard_matcher.clone()),
                        wanted,
                        policy: Some(HandlerPolicy {
                            client: Client::Codex,
                            shell: Shell::PowerShell,
                            is_guard: false,
                        }),
                    },
                    Managed {
                        name: "guard",
                        event: GUARD_EVENT,
                        entry: json!({
                            "matcher": guard_matcher,
                            "hooks": [{"type": "command", "command": ps_installed, "timeout": GUARD_TIMEOUT_SECONDS}]
                        }),
                        previous_matcher: None,
                        wanted,
                        policy: Some(HandlerPolicy {
                            client: Client::Codex,
                            shell: Shell::PowerShell,
                            is_guard: true,
                        }),
                    },
                ]
            };

            let upgraded = edit(
                old_settings.to_string().as_bytes(),
                &managed(true),
                &launches,
                Some(&legacy),
            )
            .unwrap();
            assert!(upgraded.statuses == [Status::Added, Status::Added]);
            let Edit::Write(bytes) = upgraded.edit else {
                panic!("Expected legacy cmd.exe entries to upgrade");
            };
            let saved: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                saved["hooks"][POST_TOOL_USE][0]["hooks"][0]["command"],
                ps_installed
            );
            assert_eq!(
                saved["hooks"][GUARD_EVENT][0]["hooks"][0]["command"],
                ps_installed
            );
            assert_eq!(saved["hooks"][POST_TOOL_USE].as_array().unwrap().len(), 1);
            assert_eq!(saved["hooks"][GUARD_EVENT].as_array().unwrap().len(), 1);

            let removed = edit(
                old_settings.to_string().as_bytes(),
                &managed(false),
                &launches,
                Some(&legacy),
            )
            .unwrap();
            assert!(removed.statuses == [Status::Removed, Status::Removed]);
            let Edit::Write(bytes) = removed.edit else {
                panic!("Expected legacy cmd.exe entries to be removed");
            };
            let saved: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(saved["hooks"][POST_TOOL_USE], json!([]));
            assert_eq!(saved["hooks"][GUARD_EVENT], json!([]));
        }

        // Custom wrappers and relative or .cmd launchers with '!' are not misclassified as an
        // installer-generated executable: removal preserves them and reports Manual.
        let wrapper_cmd = format!(
            r#""C:\Tools!\wrapper.cmd" & "C:\Tools!\cqlmatic.exe"{} 2>nul & exit 0"#,
            legacy.arguments
        );
        assert!(!owns_legacy(&legacy, &[wrapper_cmd.as_str()]));
        let non_cqlmatic_cmd = format!(
            r#""C:\Tools!\other.exe"{} 2>nul & exit 0"#,
            legacy.arguments
        );
        assert!(!owns_legacy(&legacy, &[non_cqlmatic_cmd.as_str()]));
        let relative_cmd_wrapper = format!(
            r#"".\tools!\cqlmatic.cmd"{} 2>nul & exit 0"#,
            legacy.arguments
        );
        assert!(!owns_legacy(&legacy, &[relative_cmd_wrapper.as_str()]));
        let relative_settings = json!({
            "hooks": {
                POST_TOOL_USE: [matcher_hook(
                    &format!("mcp__.+__({SEARCH_TOOL}|execute_tool)$"),
                    &relative_cmd_wrapper,
                    true,
                )]
            }
        });
        let removal_plan = edit(
            relative_settings.to_string().as_bytes(),
            &[Managed {
                name: "capture",
                event: POST_TOOL_USE,
                entry: matcher_hook(
                    &format!("mcp__.+__({SEARCH_TOOL}|execute_tool)$"),
                    &ps_installed,
                    true,
                ),
                previous_matcher: None,
                wanted: false,
                policy: Some(HandlerPolicy {
                    client: Client::Codex,
                    shell: Shell::PowerShell,
                    is_guard: false,
                }),
            }],
            &launches,
            Some(&legacy),
        )
        .unwrap();
        assert!(removal_plan.statuses == [Status::Manual]);
        assert!(matches!(removal_plan.edit, Edit::Unchanged));
        assert!(!removal_plan.others.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn skips_occupied_candidate_names_and_removes_only_its_own_file() {
        let temp = Temp::new("candidates");
        let path = temp.0.join("hooks.json");
        let prefix = format!(".hooks.json.cqlmatic.{}", std::process::id());
        let symlink = temp.0.join(format!("{prefix}.0.tmp"));
        let regular = temp.0.join(format!("{prefix}.1.tmp"));
        let leftover = temp.0.join(".hooks.json.cqlmatic.123.4.tmp");
        let sentinel = temp.0.join("sentinel");
        let unrelated = temp.0.join(".hooks.json.cqlmatic.tmp");
        fs::write(&sentinel, b"sentinel").unwrap();
        fs::write(&leftover, b"leftover").unwrap();
        fs::write(&unrelated, b"unrelated").unwrap();
        std::os::unix::fs::symlink(&sentinel, &symlink).unwrap();
        fs::hard_link(&sentinel, &regular).unwrap();

        let result = replace(&path, Settings::Missing, &current_user().unwrap(), b"{}").unwrap();
        assert_eq!(result, None);
        assert_eq!(fs::read(&path).unwrap(), b"{}");
        assert_eq!(fs::read_link(&symlink).unwrap(), sentinel);
        assert_eq!(fs::read(sentinel).unwrap(), b"sentinel");
        assert_eq!(fs::read(unrelated).unwrap(), b"unrelated");
        assert_eq!(fs::read(regular).unwrap(), b"sentinel");
        assert_eq!(fs::read(leftover).unwrap(), b"leftover");
        assert!(!temp.0.join(format!("{prefix}.2.tmp")).exists());
    }

    #[cfg(unix)]
    #[test]
    fn reports_settings_owned_by_another_user() {
        let temp = Temp::new("owner");
        let path = temp.0.join("hooks.json");
        fs::write(&path, b"{}").unwrap();
        let User(own) = current_user().unwrap();
        let Settings::Manual(reason) = read_settings(&path, &User(own + 1)).unwrap() else {
            panic!("Expected a manual report");
        };
        assert_eq!(reason, "Settings file is owned by another user");
    }

    #[cfg(unix)]
    #[test]
    fn a_group_the_user_is_not_in_gives_way_to_the_group_of_the_folder() {
        let temp = Temp::new("group");
        let path = temp.0.join("hooks.json");
        for (mode, limited) in [(0o640, 0o600), (0o664, 0o644), (0o604, 0o644)] {
            let (temporary, file) = create_candidate(&temp.0, ".hooks.json.cqlmatic.").unwrap();
            let previous = Stamp {
                identity: (0, 0),
                mode,
                length: 0,
                modified: SystemTime::now(),
                group: u32::MAX - 2,
            };
            write_candidate(&path, file, Some(&previous), b"{}").unwrap();
            let written = fs::metadata(&temporary).unwrap();
            // Only a privileged user can hand the file to a group it is not in.
            let expected = if written.gid() == previous.group {
                mode
            } else {
                limited
            };
            assert_eq!(written.permissions().mode() & 0o777, expected);
            fs::remove_file(temporary).unwrap();
        }
    }

    #[test]
    fn detects_a_different_file_with_identical_bytes_and_metadata() {
        let temp = Temp::new("identity");
        let path = temp.0.join("hooks.json");
        fs::write(&path, b"{}").unwrap();
        let user = current_user().unwrap();
        let Settings::File(original) = read_settings(&path, &user).unwrap() else {
            panic!("Expected regular settings");
        };
        let away = temp.0.join("old");
        fs::rename(&path, &away).unwrap();
        fs::write(&path, b"{}").unwrap();
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(original.stamp.modified)
            .unwrap();
        let Settings::File(current) = read_settings(&path, &user).unwrap() else {
            panic!("Expected regular replacement");
        };
        assert_eq!(original.stamp.modified, current.stamp.modified);
        assert_eq!(original.stamp.mode, current.stamp.mode);
        assert_eq!(original.bytes, current.bytes);
        drop(current);
        let result = replace(&path, Settings::File(original), &user, br#"{"hook":true}"#);
        assert_eq!(
            result.err().unwrap().message,
            "Settings changed during installation. Retry."
        );
        assert_eq!(fs::read(&path).unwrap(), b"{}");
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 2);
    }

    #[test]
    fn creation_keeps_settings_that_appeared_after_the_read() {
        let temp = Temp::new("appeared");
        let path = temp.0.join("hooks.json");
        let user = current_user().unwrap();
        let settings = read_settings(&path, &user).unwrap();
        assert!(matches!(settings, Settings::Missing));
        fs::write(&path, br#"{"keep":true}"#).unwrap();
        let result = replace(&path, settings, &user, br#"{"hook":true}"#);
        assert!(
            result
                .err()
                .unwrap()
                .message
                .contains("Settings appeared during installation")
        );
        assert_eq!(fs::read(&path).unwrap(), br#"{"keep":true}"#);
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn windows_settings_replace_leaves_an_open_writer_and_its_file_intact() {
        let temp = Temp::new("writer");
        let path = temp.0.join("hooks.json");
        let user = current_user().unwrap();
        fs::write(&path, b"{}").unwrap();
        let original = read_settings(&path, &user).unwrap();
        let mut writer = fs::File::options().write(true).open(&path).unwrap();
        assert_eq!(
            guard_settings_for_comparison(&path)
                .unwrap_err()
                .raw_os_error(),
            Some(32)
        );
        let result = replace(&path, original, &user, br#"{"hook":true}"#);
        assert!(result.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"{}");
        writer.write_all(br#"{"client":true}"#).unwrap();
        drop(writer);
        let _guard = guard_settings_for_comparison(&path).unwrap();
        assert!(fs::File::options().write(true).open(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), br#"{"client":true}"#);
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn windows_settings_replace_waits_for_a_reader_and_preserves_concurrent_edits() {
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

        let temp = Temp::new("reader");
        let path = temp.0.join("hooks.json");
        let user = current_user().unwrap();
        for edit in [false, true] {
            fs::write(&path, b"{}").unwrap();
            let original = read_settings(&path, &user).unwrap();
            let mut reader = fs::File::options()
                .read(true)
                .write(edit)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .open(&path)
                .unwrap();
            let release = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(40));
                if edit {
                    reader.write_all(br#"{"client":true}"#).unwrap();
                }
                drop(reader);
            });
            let result = replace(&path, original, &user, br#"{"hook":true}"#);
            release.join().unwrap();
            if edit {
                assert_eq!(result.unwrap_err().message, settings_changed().message);
                assert_eq!(fs::read(&path).unwrap(), br#"{"client":true}"#);
            } else {
                result.unwrap();
                assert_eq!(fs::read(&path).unwrap(), br#"{"hook":true}"#);
            }
            assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 1);
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_check_stops_a_stalled_command_and_every_program_it_started() {
        let temp = Temp::new("stalled");
        let pid = temp.0.join("pid");
        let stalled = format!("echo $$ > '{}'; exec sleep 30", pid.display());
        assert!(matches!(
            run_registered(
                &Shell::Bash.fail_open(&stalled, false),
                b"",
                Instant::now() + Duration::from_secs(GUARD_TIMEOUT_SECONDS)
            ),
            Err(Health::Timeout)
        ));
        let pid = fs::read_to_string(&pid).unwrap();
        let gone = (0..50).any(|_| {
            let status = process::Command::new("ps")
                .args(["-o", "stat=", "-p", pid.trim()])
                .output()
                .unwrap()
                .stdout;
            let status = status.trim_ascii();
            let gone = status.is_empty() || status.starts_with(b"Z");
            if !gone {
                std::thread::sleep(Duration::from_millis(100));
            }
            gone
        });
        assert!(gone, "process {} outlived the timeout", pid.trim());
    }

    #[cfg(windows)]
    #[test]
    fn the_check_starts_a_guard_where_powershell_refuses_method_calls() {
        let guard = launcher("'guard ran'");
        let arguments: Vec<_> = guard
            .get_args()
            .map(|argument| argument.to_str().unwrap())
            .collect();
        let (text, options) = arguments.split_last().unwrap();
        let mut constrained = process::Command::new(guard.get_program());
        for (name, value) in guard.get_envs() {
            match value {
                Some(value) => constrained.env(name, value),
                None => constrained.env_remove(name),
            };
        }
        let output = constrained
            .args(options)
            .arg(format!(
                "$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'; {text}"
            ))
            .output()
            .unwrap();
        assert_eq!(output.stdout.trim_ascii(), b"guard ran", "{output:?}");
    }

    #[test]
    fn direct_and_wrapped_fail_open_upgrade_remove_and_preserve_manual_entries() {
        let temp = Temp::new("direct-wrapped-migration");
        let state = temp.0.join("folder's $data").join("state.json");
        let settings_path = temp.0.join("settings.json");

        for (shell, client, client_name, old_prog, new_prog, manual_prog) in [
            (
                Shell::Bash,
                Client::ClaudeCode,
                "claude-code",
                "'/opt/old/cqlmatic'",
                "'/opt/new/cqlmatic'",
                "'/opt/custom/my-wrapper'",
            ),
            (
                Shell::PowerShell,
                Client::Codex,
                "codex",
                r"& 'C:\Tools\old\cqlmatic.exe'",
                r"& 'C:\Tools\new\cqlmatic.exe'",
                r"& 'C:\Tools\custom\wrapper.ps1'",
            ),
        ] {
            let old_args = CaptureArgs {
                client,
                server: "synthetic-server".into(),
                state: Some(state.clone()),
                install: true,
                dry_run: true,
                program: Some(old_prog.into()),
                hooks: Vec::new(),
                check: false,
                guard_events: None,
                json: false,
            };
            let new_args = CaptureArgs {
                program: Some(new_prog.into()),
                ..old_args.clone()
            };
            let manual_args = CaptureArgs {
                program: Some(manual_prog.into()),
                ..old_args.clone()
            };

            let old_direct = command(&old_args, client_name, shell).unwrap();
            let old_wrapped = shell.fail_open(&old_direct, false);
            assert_eq!(invocation_kind(shell, &old_wrapped), "wrapped");

            let new_direct = command(&new_args, client_name, shell).unwrap();
            let new_streamlined = shell.fail_open(&new_direct, true);
            assert_eq!(invocation_kind(shell, &new_streamlined), "direct");
            assert!(!new_streamlined.contains("Invoke-Expression"));
            assert!(!new_streamlined.contains("/bin/sh -c"));

            let launches = [Launch::new(&new_args, client_name, shell, &new_direct).unwrap()];
            let server = super::super::codex_server(client, &new_args.server);
            let guard_matcher = matcher("mcp__", &server, "__.*");
            let capture_matcher = format!("mcp__.+__({SEARCH_TOOL}|execute_tool)$");

            // Pre-existing wrapped hook + unrelated user hook (Claude Code deliberately missing
            // onFailure to prove --check flags it and upgrade backfills it).
            let existing = json!({
                "hooks": {
                    POST_TOOL_USE: [
                        {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo keep"}]},
                        matcher_hook(&capture_matcher, &old_wrapped, true)
                    ],
                    GUARD_EVENT: [{
                        "matcher": guard_matcher,
                        "hooks": [{"type": "command", "command": old_wrapped, "timeout": 9}]
                    }]
                }
            });
            fs::write(&settings_path, existing.to_string()).unwrap();

            if client == Client::ClaudeCode {
                // Missing onFailure on Claude Code is flagged unhealthy before upgrade.
                assert!(matches!(
                    registered_guard(
                        &settings_path,
                        client,
                        shell,
                        &launches,
                        None,
                        &new_streamlined,
                        &guard_matcher,
                    ),
                    Err((Health::Unusable, _))
                ));
            } else {
                // Codex buffered wrapped hook with valid timeout is recognized as usable.
                let reg = registered_guard(
                    &settings_path,
                    client,
                    shell,
                    &launches,
                    None,
                    &new_streamlined,
                    &guard_matcher,
                )
                .expect("Wrapped Codex guard should stay recognized by --check");
                assert_eq!(reg.command, old_wrapped);
                assert_eq!(reg.invocation, "wrapped");
                assert_eq!(reg.timeout_seconds, GUARD_TIMEOUT_SECONDS);
            }

            let managed = |wanted: bool| {
                let mut guard_handler = json!({
                    "type": "command",
                    "command": new_streamlined,
                    "timeout": GUARD_TIMEOUT_SECONDS
                });
                if client == Client::ClaudeCode {
                    guard_handler["onFailure"] = json!("continue");
                }
                vec![
                    Managed {
                        name: "capture",
                        event: POST_TOOL_USE,
                        entry: matcher_hook(&capture_matcher, &new_streamlined, true),
                        previous_matcher: Some(guard_matcher.clone()),
                        wanted,
                        policy: Some(HandlerPolicy {
                            client,
                            shell,
                            is_guard: false,
                        }),
                    },
                    Managed {
                        name: "guard",
                        event: GUARD_EVENT,
                        entry: json!({
                            "matcher": guard_matcher,
                            "hooks": [guard_handler]
                        }),
                        previous_matcher: None,
                        wanted,
                        policy: Some(HandlerPolicy {
                            client,
                            shell,
                            is_guard: true,
                        }),
                    },
                ]
            };

            // Upgrading migrates wrapped -> direct in place, backfills onFailure on Claude Code,
            // and keeps custom timeout and unrelated hook.
            let upgraded = edit(
                existing.to_string().as_bytes(),
                &managed(true),
                &launches,
                None,
            )
            .unwrap();
            assert!(upgraded.statuses == [Status::Present, Status::Present]);
            assert!(upgraded.others.is_empty(), "{:?}", upgraded.others);
            let Edit::Write(bytes) = upgraded.edit else {
                panic!("Expected wrapped -> direct migration write");
            };
            let saved: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(saved["hooks"][POST_TOOL_USE].as_array().unwrap().len(), 2);
            assert_eq!(
                saved["hooks"][POST_TOOL_USE][0]["hooks"][0]["command"],
                "echo keep"
            );
            assert_eq!(
                saved["hooks"][POST_TOOL_USE][1]["hooks"][0]["command"],
                new_streamlined
            );
            assert_eq!(
                saved["hooks"][GUARD_EVENT][0]["hooks"][0]["command"],
                new_streamlined
            );
            assert_eq!(saved["hooks"][GUARD_EVENT][0]["hooks"][0]["timeout"], 9);
            if client == Client::ClaudeCode {
                assert_eq!(
                    saved["hooks"][GUARD_EVENT][0]["hooks"][0]["onFailure"],
                    "continue"
                );
            } else {
                assert!(
                    saved["hooks"][GUARD_EVENT][0]["hooks"][0]
                        .get("onFailure")
                        .is_none()
                );
            }

            // Second install is idempotent.
            let repeat = edit(&bytes, &managed(true), &launches, None).unwrap();
            assert!(matches!(repeat.edit, Edit::Unchanged));

            // --check recognizes the upgraded direct hook.
            fs::write(&settings_path, &bytes).unwrap();
            let reg = registered_guard(
                &settings_path,
                client,
                shell,
                &launches,
                None,
                &new_streamlined,
                &guard_matcher,
            )
            .expect("Upgraded direct guard should be recognized");
            assert_eq!(reg.invocation, "direct");

            // --hooks none removes the direct hook and preserves the unrelated hook.
            let removed = edit(&bytes, &managed(false), &launches, None).unwrap();
            assert!(removed.statuses == [Status::Removed, Status::Removed]);
            let Edit::Write(removed_bytes) = removed.edit else {
                panic!("Expected removal write");
            };
            let removed_json: Value = serde_json::from_slice(&removed_bytes).unwrap();
            assert_eq!(
                removed_json["hooks"][POST_TOOL_USE],
                json!([{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo keep"}]}])
            );
            assert_eq!(removed_json["hooks"][GUARD_EVENT], json!([]));

            // A custom manual wrapper that runs CQLmatic arguments stays Manual and untouched.
            let manual_cmd =
                shell.fail_open(&command(&manual_args, client_name, shell).unwrap(), true);
            let manual_settings = json!({
                "hooks": {
                    GUARD_EVENT: [{
                        "matcher": guard_matcher,
                        "hooks": [{"type": "command", "command": manual_cmd, "timeout": 5}]
                    }]
                }
            });
            let manual_plan = edit(
                manual_settings.to_string().as_bytes(),
                &[managed(false).pop().unwrap()],
                &launches,
                None,
            )
            .unwrap();
            assert!(manual_plan.statuses == [Status::Manual]);
            assert!(matches!(manual_plan.edit, Edit::Unchanged));
            assert!(!manual_plan.others.is_empty());
        }
    }

    #[test]
    fn windows_buffered_powershell_wrapper_legacy_recognition_and_backfill() {
        let temp = Temp::new("ps-buffered-legacy");
        let state = temp.0.join("dir's state").join("state.json");
        let settings_path = temp.0.join("settings.json");

        let args = CaptureArgs {
            client: Client::ClaudeCode,
            server: "synthetic-server".into(),
            state: Some(state),
            install: true,
            dry_run: true,
            program: Some(r"& 'C:\Tools\cqlmatic.exe'".into()),
            hooks: Vec::new(),
            check: false,
            guard_events: None,
            json: false,
        };
        let ps_direct = command(&args, "claude-code", Shell::PowerShell).unwrap();
        let ps_buffered = Shell::PowerShell.fail_open(&ps_direct, false);
        assert!(
            ps_buffered.contains("$global:LASTEXITCODE = 0; $o = Invoke-Expression")
                && ps_buffered.contains("if ($global:LASTEXITCODE -eq 0 -and $o) { $o }"),
            "{ps_buffered}"
        );
        assert_eq!(invocation_kind(Shell::PowerShell, &ps_buffered), "wrapped");

        // Pre-0.1.20 unbuffered PowerShell wrapper is recognized as LegacyWrapped.
        let legacy_ps = format!(
            "try {{ Invoke-Expression '{}' 2>$null }} catch {{}}; exit 0",
            Shell::PowerShell.escape(&ps_direct)
        );
        let (kind, unwrapped) = Shell::PowerShell.unwrap_with_kind(&legacy_ps);
        assert_eq!(kind, WrapperKind::LegacyWrapped);
        assert_eq!(unwrapped.as_ref(), ps_direct);

        // Pre-buffering Bash wrapper is also recognized as LegacyWrapped and rejects broken quotes.
        let bash_direct = command(&args, "claude-code", Shell::Bash).unwrap();
        let legacy_bash = format!(
            "/bin/sh -c '{}' 2>/dev/null; exit 0",
            Shell::Bash.escape(&bash_direct)
        );
        let (bkind, bunwrapped) = Shell::Bash.unwrap_with_kind(&legacy_bash);
        assert_eq!(bkind, WrapperKind::LegacyWrapped);
        assert_eq!(bunwrapped.as_ref(), bash_direct);
        let injected = "/bin/sh -c 'echo x' ; evil ; 'y' 2>/dev/null; exit 0";
        assert_eq!(Shell::Bash.unwrap_with_kind(injected).0, WrapperKind::Bare);

        // Windows Claude Code entry using legacy unbuffered wrapper and missing shell + onFailure
        // must fail registered_guard and be upgraded + backfilled cleanly while preserving timeout=9.
        let launches = [Launch::new(&args, "claude-code", Shell::PowerShell, &ps_direct).unwrap()];
        let guard_matcher = matcher("mcp__", "synthetic-server", "__.*");
        let capture_matcher = format!("mcp__.+__({SEARCH_TOOL}|execute_tool)$");
        let old_settings = json!({
            "hooks": {
                POST_TOOL_USE: [{
                    "matcher": capture_matcher,
                    "hooks": [{"type": "command", "command": legacy_ps, "async": true}]
                }],
                GUARD_EVENT: [{
                    "matcher": guard_matcher,
                    "hooks": [{"type": "command", "command": legacy_ps, "timeout": 9}]
                }]
            }
        });
        fs::write(&settings_path, old_settings.to_string()).unwrap();

        assert!(matches!(
            registered_guard(
                &settings_path,
                Client::ClaudeCode,
                Shell::PowerShell,
                &launches,
                None,
                &ps_buffered,
                &guard_matcher,
            ),
            Err((Health::Unusable, _))
        ));

        let managed = |wanted: bool| {
            vec![
                Managed {
                    name: "capture",
                    event: POST_TOOL_USE,
                    entry: json!({
                        "matcher": capture_matcher,
                        "hooks": [{"type": "command", "command": ps_buffered, "async": true, "shell": "powershell"}]
                    }),
                    previous_matcher: Some(guard_matcher.clone()),
                    wanted,
                    policy: Some(HandlerPolicy {
                        client: Client::ClaudeCode,
                        shell: Shell::PowerShell,
                        is_guard: false,
                    }),
                },
                Managed {
                    name: "guard",
                    event: GUARD_EVENT,
                    entry: json!({
                        "matcher": guard_matcher,
                        "hooks": [{"type": "command", "command": ps_buffered, "timeout": GUARD_TIMEOUT_SECONDS, "onFailure": "continue", "shell": "powershell"}]
                    }),
                    previous_matcher: None,
                    wanted,
                    policy: Some(HandlerPolicy {
                        client: Client::ClaudeCode,
                        shell: Shell::PowerShell,
                        is_guard: true,
                    }),
                },
            ]
        };

        let upgraded = edit(
            old_settings.to_string().as_bytes(),
            &managed(true),
            &launches,
            None,
        )
        .unwrap();
        let Edit::Write(bytes) = upgraded.edit else {
            panic!("Expected legacy PowerShell wrapper to upgrade");
        };
        let saved: Value = serde_json::from_slice(&bytes).unwrap();
        let cap = &saved["hooks"][POST_TOOL_USE][0]["hooks"][0];
        let grd = &saved["hooks"][GUARD_EVENT][0]["hooks"][0];
        assert_eq!(cap["command"], ps_buffered);
        assert_eq!(cap["shell"], "powershell");
        assert_eq!(grd["command"], ps_buffered);
        assert_eq!(grd["timeout"], 9);
        assert_eq!(grd["onFailure"], "continue");
        assert_eq!(grd["shell"], "powershell");

        // Second upgrade is idempotent, and registered_guard accepts it now.
        let repeat = edit(&bytes, &managed(true), &launches, None).unwrap();
        assert!(matches!(repeat.edit, Edit::Unchanged));
        fs::write(&settings_path, &bytes).unwrap();
        let reg = registered_guard(
            &settings_path,
            Client::ClaudeCode,
            Shell::PowerShell,
            &launches,
            None,
            &ps_buffered,
            &guard_matcher,
        )
        .expect("Upgraded Windows Claude Code guard should be valid");
        assert_eq!(reg.invocation, "wrapped");
        assert_eq!(reg.timeout_seconds, GUARD_TIMEOUT_SECONDS);

        // Removal also removes legacy PowerShell entries directly.
        let removed = edit(
            old_settings.to_string().as_bytes(),
            &managed(false),
            &launches,
            None,
        )
        .unwrap();
        assert!(removed.statuses == [Status::Removed, Status::Removed]);
        let Edit::Write(removed_bytes) = removed.edit else {
            panic!("Expected legacy PowerShell entries to be removed");
        };
        let removed_json: Value = serde_json::from_slice(&removed_bytes).unwrap();
        assert_eq!(removed_json["hooks"][POST_TOOL_USE], json!([]));
        assert_eq!(removed_json["hooks"][GUARD_EVENT], json!([]));
    }

    #[test]
    fn parses_versions_and_supported_observer_launchers() {
        assert_eq!(
            parse_cqlmatic_version(b"cqlmatic 0.1.20\n").as_deref(),
            Some("0.1.20")
        );
        assert_eq!(
            parse_cqlmatic_version(b"cqlmatic 0.1.19\r\n").as_deref(),
            Some("0.1.19")
        );
        assert_eq!(parse_cqlmatic_version(b"cqlmatic 0.1.20\nextra\n"), None);
        assert_eq!(parse_cqlmatic_version(b"other 0.1.20\n"), None);
        assert_eq!(
            compare_versions("0.1.19", "0.1.20"),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            compare_versions("0.1.20", "0.1.20"),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            compare_versions("0.1.21", "0.1.20"),
            Some(std::cmp::Ordering::Greater)
        );
        assert_eq!(
            compare_versions("0.1.20-rc.1", "0.1.20"),
            Some(std::cmp::Ordering::Less)
        );

        let obs = observer_launcher(
            Shell::Bash,
            &[
                "env".into(),
                "FOO=1".into(),
                "python3".into(),
                "-u".into(),
                "/opt/cqlmatic/guard_observer.py".into(),
                "/var/log/events.jsonl".into(),
                "node".into(),
                "/opt/cqlmatic/cqlmatic.cjs".into(),
            ],
        )
        .expect("supported observer launcher");
        assert_eq!(
            obs.cqlmatic_words,
            vec!["env", "FOO=1", "node", "/opt/cqlmatic/cqlmatic.cjs"]
        );

        let win_obs = observer_launcher(
            Shell::PowerShell,
            &[
                "py".into(),
                "-3".into(),
                r"C:\opt\guard_observer.py".into(),
                r"C:\logs\events.jsonl".into(),
                r"C:\opt\cqlmatic.exe".into(),
            ],
        )
        .expect("supported Windows py launcher");
        assert_eq!(win_obs.cqlmatic_words, vec![r"C:\opt\cqlmatic.exe"]);

        // Rejects python -c, arbitrary scripts, and non-cqlmatic inner binaries.
        assert!(
            observer_launcher(
                Shell::Bash,
                &[
                    "python3".into(),
                    "-c".into(),
                    "guard_observer.py".into(),
                    "/log".into(),
                    "/opt/cqlmatic".into(),
                ],
            )
            .is_none()
        );
        assert!(
            observer_launcher(
                Shell::Bash,
                &[
                    "python3".into(),
                    "/opt/guard_observer.py".into(),
                    "/log".into(),
                    "/opt/not-cqlmatic".into(),
                ],
            )
            .is_none()
        );
    }
}
