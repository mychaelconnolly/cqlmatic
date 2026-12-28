//! Terminal and local-I/O adapter for setup; native clients own OAuth and MCP.
use crate::terminal::TerminalInput;
use clap::Args;
use cqlmatic::{
    contracts::{Cloud as FalconCloud, Diagnostic},
    mcp, network,
    setup::{self, *},
    sha256_hex, storage,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env, fs,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant, SystemTime},
};

const MAX_CONFIG_BYTES: u64 = 8 * 1024 * 1024;
const MAX_EXECUTABLE_BYTES: u64 = 1024 * 1024 * 1024;
const PROBE_TIMEOUT: u32 = 10;
const SETUP_WORDMARK: &str = r"   ______ ____    __                      __  _
  / ____// __ \  / /   ____ ___   ____ _  / /_(_)____
 / /    / / / / / /   / __ `__ \ / __ `/ / __/ // ___/
/ /___ / /_/ / / /___/ / / / / // /_/ / / /_/ // /__
\____/ \___\_\/_____/_/ /_/ /_/ \__,_/  \__/_/ \___/
";

#[derive(Args)]
pub struct SetupArgs {
    #[arg(
        long,
        value_name = "FILE",
        help = "One strict v1 SetupRequest; '-' reads bounded stdin"
    )]
    pub request: Option<PathBuf>,
    #[arg(
        long,
        value_name = "FILE",
        help = "Protected setup state in a dedicated private directory"
    )]
    pub state: Option<PathBuf>,
    #[arg(long, help = "Emit one structured result; never prompt on stdin")]
    pub json: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredState {
    schema_version: u32,
    state_sha256: String,
    state: SetupState,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeRegistrationReceipt {
    schema_version: u32,
    selection_sha256: String,
    /// Recorded, not compared: both change when the client updates itself.
    client_sha256: String,
    commands_sha256: String,
    confirmation_sha256: String,
    baseline: ConfigBaseline,
    #[serde(default)]
    provenance: RegistrationProvenance,
}
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RegistrationProvenance {
    #[default]
    ReviewedAddition,
    ReviewedCimdLogin,
}

pub(crate) fn default_state_path() -> Result<PathBuf, Diagnostic> {
    // An empty or relative value names no folder; treat it as unset.
    let folder = |name| {
        env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    #[cfg(windows)]
    let root = folder("LOCALAPPDATA");
    #[cfg(not(windows))]
    let root =
        folder("XDG_STATE_HOME").or_else(|| folder("HOME").map(|home| home.join(".local/state")));
    root.map(|p| p.join("cqlmatic/setup/state.json")).ok_or_else(|| err("SETUP_STATE_PATH", "Cannot determine OS-local setup storage; use --state with a dedicated private directory."))
}
pub fn run(args: SetupArgs) -> Result<i32, Diagnostic> {
    let custom_state = args.state.is_some();
    let state_path = absolute(match args.state {
        Some(path) => path,
        None => default_state_path()?,
    })?;
    let connections =
        connections_command(custom_state.then_some(state_path.as_path()), cfg!(windows));
    if let Some(request_path) = args.request {
        let raw = read_request(&request_path)?;
        let request: SetupRequest = serde_json::from_slice(&raw).map_err(|_| err("SETUP_REQUEST_JSON", "Expected one strict v1 SetupRequest JSON object; unknown fields and secrets are rejected."))?;
        request.validate()?;
        crate::install_cancel()?;
        let outcome = with_state(&state_path, |state, runner, writer| {
            perform(
                state,
                request.action,
                &state_path,
                runner,
                writer,
                !args.json && io::stdin().is_terminal(),
            )
        })?;
        emit(
            setup::result_with_connections(outcome, request.id, &connections),
            args.json,
        )
    } else if args.json || !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        // Status never probes clients, reads client configs, or waits on stdin.
        emit(
            setup::result_with_connections(load_state(&state_path)?, None, &connections),
            args.json,
        )
    } else {
        crate::install_cancel()?;
        interactive(&state_path, &connections)
    }
}

fn connections_command(custom_state: Option<&Path>, windows: bool) -> String {
    let Some(path) = custom_state else {
        return "cqlmatic status --connections".into();
    };
    let Some(path) = path
        .to_str()
        .filter(|path| !path.chars().any(char::is_control))
    else {
        return "cqlmatic status --connections --setup-state SETUP_FILE (use the file passed to setup --state)".into();
    };
    if windows && !path.contains(['$', '`']) {
        return format!("cqlmatic status --connections --setup-state \"{path}\"");
    }
    let quoted = if windows {
        path.replace('\'', "''")
            .replace('‘', "‘‘")
            .replace('’', "’’")
    } else {
        path.replace('\'', "'\"'\"'")
    };
    format!("cqlmatic status --connections --setup-state '{quoted}'")
}
fn err(code: &str, message: impl Into<String>) -> Diagnostic {
    Diagnostic::error(code, message)
}
fn absolute(path: PathBuf) -> Result<PathBuf, Diagnostic> {
    std::path::absolute(path).map_err(|_| err("SETUP_PATH", "Cannot resolve local path."))
}
fn parent(path: &Path) -> Result<&Path, Diagnostic> {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            err(
                "SETUP_PATH",
                "Setup state requires a dedicated parent directory.",
            )
        })
}
#[cfg(unix)]
pub(crate) fn current_unix_uid() -> Result<u32, Diagnostic> {
    let output = Command::new("/usr/bin/id")
        .arg("-u")
        .env_clear()
        .env("LC_ALL", "C")
        .output()
        .map_err(|_| unknown_user())?;
    if !output.status.success() {
        return Err(unknown_user());
    }
    std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .ok_or_else(unknown_user)
}
#[cfg(unix)]
fn unknown_user() -> Diagnostic {
    err(
        "SETUP_PROTECTION",
        "Cannot determine the current user account.",
    )
}

/// Create missing storage, owner-only on Unix. An existing directory is used as it is.
pub(crate) fn protect_directory(path: &Path) -> Result<(), Diagnostic> {
    storage_directory(path, true)
}

/// Confirm storage exists without creating missing directories.
pub(crate) fn verify_directory(path: &Path) -> Result<(), Diagnostic> {
    storage_directory(path, false)
}

fn storage_directory(path: &Path, create: bool) -> Result<(), Diagnostic> {
    match fs::metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(err(
            "SETUP_STORAGE",
            "Private setup storage must be a directory.",
        )),
        Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(path).map_err(|error| {
                storage::access_error("SETUP_STORAGE", "cannot be created", path, &error)
            })
        }
        Err(error) => Err(storage::access_error(
            "SETUP_STORAGE",
            "cannot be read",
            path,
            &error,
        )),
    }
}
#[cfg(windows)]
fn powershell() -> Result<Command, Diagnostic> {
    use std::os::windows::process::CommandExt;
    let root = env::var_os("SystemRoot").ok_or_else(|| {
        err(
            "SETUP_PROTECTION",
            "SystemRoot is unavailable for starting PowerShell.",
        )
    })?;
    let mut command =
        Command::new(PathBuf::from(root).join("System32/WindowsPowerShell/v1.0/powershell.exe"));
    command.creation_flags(0x0800_0000);
    command.env_remove("PSModulePath");
    Ok(command)
}
/// Missing files are distinguished from inaccessible ones.
pub(crate) fn private_input_exists(path: &Path) -> Result<bool, Diagnostic> {
    match fs::symlink_metadata(path) {
        Ok(_) => verify_private_file(path).map(|()| true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(storage::access_error(
            "SETUP_STORAGE",
            "cannot be read",
            path,
            &error,
        )),
    }
}
pub(crate) fn load_state(path: &Path) -> Result<SetupState, Diagnostic> {
    if !private_input_exists(path)? {
        return Ok(SetupState::default());
    }
    let raw = storage::read_bytes(path, MAX_STATE_BYTES)?;
    let stored: StoredState = serde_json::from_slice(&raw).map_err(|_| {
        err(
            "SETUP_STATE",
            "Setup state is malformed. Preserve it for local review; setup will not overwrite it.",
        )
    })?;
    let bytes = serde_json::to_vec(&stored.state)
        .map_err(|_| err("SETUP_STATE", "Cannot inspect setup state."))?;
    if stored.schema_version != SCHEMA_VERSION || sha256_hex(&bytes) != stored.state_sha256 {
        return Err(err(
            "SETUP_STATE_INTEGRITY",
            "Setup state fingerprint does not match. Preserve it for local review; no native action was run.",
        ));
    }
    stored.state.validate()?;
    Ok(stored.state)
}
fn save_state(writer: &storage::Writer, state: &SetupState) -> Result<(), Diagnostic> {
    state.validate()?;
    let bytes = serde_json::to_vec(state)
        .map_err(|_| err("SETUP_SERIALIZATION", "Cannot serialize setup state."))?;
    let stored = StoredState {
        schema_version: SCHEMA_VERSION,
        state_sha256: sha256_hex(&bytes),
        state: state.clone(),
    };
    let raw = serde_json::to_vec_pretty(&stored).map_err(|_| {
        err(
            "SETUP_SERIALIZATION",
            "Cannot serialize protected setup state.",
        )
    })?;
    writer.commit_bytes(&raw, MAX_STATE_BYTES)
}
fn with_state(
    path: &Path,
    action: impl FnOnce(&mut SetupState, &mut NativeRunner, &storage::Writer) -> Result<(), Diagnostic>,
) -> Result<SetupState, Diagnostic> {
    protect_directory(parent(path)?)?;
    let writer = storage::Writer::acquire(path)?;
    protect_directory(parent(path)?)?;
    let mut state = load_state(path)?;
    let mut runner = NativeRunner;
    let result = action(&mut state, &mut runner, &writer);
    save_state(&writer, &state)?;
    result?;
    Ok(state)
}
fn read_request(path: &Path) -> Result<Vec<u8>, Diagnostic> {
    if path != Path::new("-") {
        return storage::read_text(path, MAX_STATE_BYTES);
    }
    let mut raw = Vec::new();
    io::stdin()
        .take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| err("SETUP_REQUEST", "Cannot read setup request from stdin."))?;
    if raw.len() as u64 > MAX_STATE_BYTES {
        return Err(err(
            "SETUP_REQUEST",
            "Setup request exceeds its byte budget.",
        ));
    }
    storage::text_input(&raw).map(<[u8]>::to_vec)
}

#[derive(Debug)]
struct CommandOutput {
    success: bool,
    stdout: Vec<u8>,
}
trait Runner {
    fn run(&mut self, command: &NativeCommand) -> Result<CommandOutput, Diagnostic>;
    fn detect(
        &mut self,
        selected: Option<ClientKind>,
    ) -> Result<Vec<ClientObservation>, Diagnostic>;
    fn config_path(&self, client: ClientKind) -> Result<PathBuf, Diagnostic>;
}
struct NativeRunner;
impl Runner for NativeRunner {
    fn run(&mut self, command: &NativeCommand) -> Result<CommandOutput, Diagnostic> {
        run_native(command)
    }
    fn detect(
        &mut self,
        selected: Option<ClientKind>,
    ) -> Result<Vec<ClientObservation>, Diagnostic> {
        detect_clients(self, selected, discover_executable)
    }
    fn config_path(&self, client: ClientKind) -> Result<PathBuf, Diagnostic> {
        client_config_path(client)
    }
}
fn run_native(native: &NativeCommand) -> Result<CommandOutput, Diagnostic> {
    let path = Path::new(&native.program);
    if !path.is_absolute() {
        return Err(err(
            "SETUP_EXECUTABLE",
            "Native executable must be an absolute discovered path.",
        ));
    }
    let command = if path
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("ps1"))
    {
        #[cfg(windows)]
        {
            let mut command = powershell()?;
            const INVOKE: &str = "$ErrorActionPreference='Stop'; $a=[string[]](ConvertFrom-Json $env:CQLMATIC_NATIVE_ARGV); & $env:CQLMATIC_NATIVE_PROGRAM @a; if($null -ne $LASTEXITCODE){exit $LASTEXITCODE}";
            command
                .args([
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    INVOKE,
                ])
                .env("CQLMATIC_NATIVE_PROGRAM", &native.program)
                .env(
                    "CQLMATIC_NATIVE_ARGV",
                    serde_json::to_string(&native.args)
                        .map_err(|_| err("SETUP_COMMAND", "Cannot encode native argv."))?,
                );
            command
        }
        #[cfg(not(windows))]
        {
            return Err(err(
                "SETUP_EXECUTABLE",
                "PowerShell scripts are supported only by the Windows adapter.",
            ));
        }
    } else if path
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("cmd") || s.eq_ignore_ascii_case("bat"))
    {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // Native npm/VS Code shims forward %*. Preserve CRT JSON quotes through cmd.
            // Our typed adapter generates only this bounded alphabet; shell metacharacters
            // and expansion characters are refused rather than interpreted.
            let program = native
                .program
                .strip_prefix(r"\\?\")
                .unwrap_or(&native.program);
            if program.chars().any(|c| "%!&|<>^\"\r\n".contains(c))
                || native.args.iter().any(|a| {
                    a.chars()
                        .any(|c| !(c.is_ascii_alphanumeric() || " -_./:\\{}[],\"".contains(c)))
                })
            {
                return Err(err(
                    "SETUP_CMD_ARGUMENT",
                    "The reviewed Windows shim path or argv contains unsupported shell characters. Use a native executable or PowerShell shim; no command was run.",
                ));
            }
            let mut args = String::new();
            for arg in &native.args {
                args.push(' ');
                args.push('"');
                args.push_str(&arg.replace('"', "\\\""));
                args.push('"');
            }
            let root = env::var_os("SystemRoot").ok_or_else(|| {
                err(
                    "SETUP_EXECUTABLE",
                    "SystemRoot is unavailable for the Windows shim adapter.",
                )
            })?;
            let mut command = Command::new(PathBuf::from(root).join("System32").join("cmd.exe"));
            command
                .args(["/d", "/s", "/c"])
                .raw_arg(format!("\"\"{program}\"{args}\""));
            command
        }
        #[cfg(not(windows))]
        {
            return Err(err(
                "SETUP_EXECUTABLE",
                "Windows batch shims are supported only on Windows.",
            ));
        }
    } else {
        let mut command = Command::new(path);
        command.args(&native.args);
        command
    };
    run_bounded_command(
        command,
        native.interactive,
        native.timeout_seconds,
        MAX_COMMAND_BYTES,
    )
}
fn run_bounded_command(
    mut command: Command,
    interactive: bool,
    timeout_seconds: u32,
    max_output_bytes: usize,
) -> Result<CommandOutput, Diagnostic> {
    command.stdin(if interactive {
        Stdio::inherit()
    } else {
        Stdio::null()
    });
    if interactive {
        command.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    } else {
        command.stdout(Stdio::piped()).stderr(Stdio::null());
    }
    let mut child = command.spawn().map_err(|_| err("SETUP_NATIVE_START", "Cannot start the reviewed native-client command. No output or credentials were captured in setup state."))?;
    let output_thread = child.stdout.take().map(|stdout| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout
                .take(max_output_bytes as u64 + 1)
                .read_to_end(&mut bytes);
            (result.is_ok(), bytes)
        })
    });
    let deadline = Instant::now() + Duration::from_secs(u64::from(timeout_seconds));
    let status = loop {
        if network::CANCELLED.load(Ordering::Relaxed) || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            drop(output_thread);
            return Err(err(
                if network::CANCELLED.load(Ordering::Relaxed) {
                    "SETUP_CANCELLED"
                } else {
                    "SETUP_TIMEOUT"
                },
                "Native command stopped or timed out; it may have partially changed client configuration. Inspect it before retrying.",
            ));
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err(
                    "SETUP_NATIVE_WAIT",
                    "Cannot determine native command outcome. Inspect the client before another attempt.",
                ));
            }
        }
    };
    let stdout = if let Some(output) = output_thread {
        while !output.is_finished() {
            if Instant::now() >= deadline || network::CANCELLED.load(Ordering::Relaxed) {
                return Err(err(
                    "SETUP_TIMEOUT",
                    "Native output did not close before the command deadline. Inspect the client before retrying.",
                ));
            }
            thread::sleep(Duration::from_millis(20));
        }
        let (ok, bytes) = output.join().map_err(|_| {
            err(
                "SETUP_NATIVE_OUTPUT",
                "Cannot capture bounded native output.",
            )
        })?;
        if !ok || bytes.len() > max_output_bytes {
            return Err(err(
                "SETUP_NATIVE_OUTPUT",
                "Native output exceeded its byte budget or could not be read. No output was persisted.",
            ));
        }
        bytes
    } else {
        Vec::new()
    };
    Ok(CommandOutput {
        success: status.success(),
        stdout,
    })
}
fn probe(runner: &mut impl Runner, program: &Path, args: &[&str]) -> Result<Vec<u8>, Diagnostic> {
    let output = runner.run(&NativeCommand {
        program: program.to_string_lossy().into_owned(),
        args: args.iter().map(|a| (*a).into()).collect(),
        interactive: false,
        timeout_seconds: PROBE_TIMEOUT,
    })?;
    if !output.success {
        return Err(err(
            "SETUP_PROBE",
            "Native client capability probe failed. Update or inspect the client; no fallback command was attempted.",
        ));
    }
    Ok(output.stdout)
}
fn discover_executable(client: ClientKind) -> Option<PathBuf> {
    let paths = env::var_os("PATH")?;
    #[cfg(windows)]
    let names: &[&str] = match client {
        ClientKind::Codex => &["codex.exe", "codex.cmd", "codex.ps1"],
        ClientKind::VsCode => &["code.exe", "code.cmd", "code.ps1"],
        ClientKind::ClaudeCode => &["claude.exe", "claude.cmd", "claude.ps1"],
        _ => return None,
    };
    #[cfg(not(windows))]
    let names: &[&str] = match client {
        ClientKind::Codex => &["codex"],
        ClientKind::VsCode => &["code"],
        ClientKind::ClaudeCode => &["claude"],
        _ => return None,
    };
    for directory in env::split_paths(&paths).filter(|p| p.is_absolute()) {
        for name in names {
            let path = directory.join(name);
            if !path.is_file() {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if fs::metadata(&path).ok()?.permissions().mode() & 0o111 == 0 {
                    continue;
                }
            }
            if let Ok(path) = fs::canonicalize(path) {
                return Some(path);
            }
        }
    }
    None
}
#[derive(Debug, PartialEq)]
struct ExecutableFingerprint {
    identity: (u64, u64),
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    changed: (i64, i64),
    #[cfg(windows)]
    attributes: u32,
}
fn executable_error() -> Diagnostic {
    err(
        "SETUP_EXECUTABLE_CHANGED",
        "Discovered executable must remain the same regular file throughout capability detection and fingerprinting. Inspect the client and detect again.",
    )
}
#[cfg(windows)]
#[repr(C)]
struct WindowsFileInformation {
    attributes: u32,
    creation_time: [u32; 2],
    access_time: [u32; 2],
    write_time: [u32; 2],
    volume: u32,
    size_high: u32,
    size_low: u32,
    links: u32,
    index_high: u32,
    index_low: u32,
}
#[cfg(windows)]
#[allow(unsafe_code)]
fn windows_file_information(file: &fs::File) -> Result<WindowsFileInformation, Diagnostic> {
    use std::{ffi::c_void, os::windows::io::AsRawHandle};
    type FileInformation = WindowsFileInformation;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(handle: *mut c_void, info: *mut FileInformation) -> i32;
    }
    let mut info = std::mem::MaybeUninit::<FileInformation>::uninit();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
        return Err(executable_error());
    }
    // The successful Windows call initialized the complete fixed-layout structure.
    Ok(unsafe { info.assume_init() })
}
#[cfg(windows)]
pub(crate) fn windows_file_identity(file: &fs::File) -> Result<(u64, u64), Diagnostic> {
    let info = windows_file_information(file)?;
    Ok((
        u64::from(info.volume),
        (u64::from(info.index_high) << 32) | u64::from(info.index_low),
    ))
}
/// How many names the open file has.
#[cfg(windows)]
pub(crate) fn windows_link_count(file: &fs::File) -> Result<u32, Diagnostic> {
    Ok(windows_file_information(file)?.links)
}
fn executable_fingerprint(file: &fs::File) -> Result<ExecutableFingerprint, Diagnostic> {
    let meta = file.metadata().map_err(|_| executable_error())?;
    if !meta.is_file() {
        return Err(executable_error());
    }
    if meta.len() > MAX_EXECUTABLE_BYTES {
        return Err(err(
            "SETUP_EXECUTABLE_SIZE",
            "Discovered executable exceeds the 1 GiB fingerprint byte budget.",
        ));
    }
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    #[cfg(windows)]
    use std::os::windows::fs::MetadataExt;
    #[cfg(windows)]
    if meta.file_attributes() & 0x400 != 0 {
        return Err(executable_error());
    }
    Ok(ExecutableFingerprint {
        #[cfg(unix)]
        identity: (meta.dev(), meta.ino()),
        #[cfg(windows)]
        identity: windows_file_identity(file)?,
        len: meta.len(),
        modified: meta.modified().map_err(|_| executable_error())?,
        #[cfg(unix)]
        changed: (meta.ctime(), meta.ctime_nsec()),
        #[cfg(windows)]
        attributes: meta.file_attributes(),
    })
}
/// Options that open the named file itself, never the target of a link at that name.
fn executable_open_options() -> fs::OpenOptions {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0x100 | 0x4); // O_NOFOLLOW | O_NONBLOCK
    }
    // The value of O_NOFOLLOW on Linux depends on the architecture. Elsewhere the identity
    // comparison in open_executable is the check.
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0x20000 | 0x800); // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0x8000 | 0x800); // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1).custom_flags(0x0020_0000); // Read sharing only; open reparse point itself.
    }
    options
}
fn open_executable(path: &Path) -> Result<(fs::File, ExecutableFingerprint), Diagnostic> {
    let meta = fs::symlink_metadata(path).map_err(|_| executable_error())?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(executable_error());
    }
    if meta.len() > MAX_EXECUTABLE_BYTES {
        return Err(err(
            "SETUP_EXECUTABLE_SIZE",
            "Discovered executable exceeds the 1 GiB fingerprint byte budget.",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(executable_error());
        }
    }
    let file = executable_open_options()
        .open(path)
        .map_err(|_| executable_error())?;
    let fingerprint = executable_fingerprint(&file)?;
    if meta.len() != fingerprint.len || meta.modified().ok() != Some(fingerprint.modified) {
        return Err(executable_error());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != fingerprint.identity
            || (meta.ctime(), meta.ctime_nsec()) != fingerprint.changed
        {
            return Err(executable_error());
        }
    }
    Ok((file, fingerprint))
}
fn hash_executable_bytes(reader: &mut impl Read, limit: u64) -> Result<(String, u64), Diagnostic> {
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let available = buffer.len().min((limit - total + 1) as usize);
        let read = match reader.read(&mut buffer[..available]) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(executable_error()),
        };
        total += read as u64;
        if total > limit {
            return Err(err(
                "SETUP_EXECUTABLE_SIZE",
                "Discovered executable grew beyond the 1 GiB fingerprint byte budget.",
            ));
        }
        hash.update(&buffer[..read]);
    }
    Ok((
        hash.finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        total,
    ))
}
fn hash_executable(
    path: &Path,
    mut file: fs::File,
    before: ExecutableFingerprint,
) -> Result<String, Diagnostic> {
    let (digest, count) = hash_executable_bytes(&mut file, MAX_EXECUTABLE_BYTES)?;
    let (_, named) = open_executable(path)?;
    if count != before.len || executable_fingerprint(&file)? != before || named != before {
        return Err(executable_error());
    }
    Ok(digest)
}
fn detect_clients(
    runner: &mut impl Runner,
    selected: Option<ClientKind>,
    mut discover: impl FnMut(ClientKind) -> Option<PathBuf>,
) -> Result<Vec<ClientObservation>, Diagnostic> {
    let mut clients = Vec::new();
    for client in [
        ClientKind::Codex,
        ClientKind::VsCode,
        ClientKind::ClaudeCode,
    ] {
        if selected.is_some_and(|selected| selected != client) {
            continue;
        }
        let Some(program) = discover(client) else {
            continue;
        };
        match detect_client(runner, client, &program) {
            Ok(observation) => clients.push(observation),
            Err(diagnostic) if selected == Some(client) => {
                return Err(err(
                    "SETUP_CLIENT_DETECT",
                    format!(
                        "Cannot verify selected {}: {} ({})",
                        client.label(),
                        diagnostic.message,
                        diagnostic.code
                    ),
                ));
            }
            Err(_) => {}
        }
    }
    Ok(clients)
}
fn detect_client(
    runner: &mut impl Runner,
    client: ClientKind,
    program: &Path,
) -> Result<ClientObservation, Diagnostic> {
    let (file, fingerprint) = open_executable(program)?;
    let version = probe(runner, program, &["--version"])?;
    let help = probe(runner, program, &["--help"])?;
    let mut capability = help;
    let (supports_http, supports_cimd, supports_manual, supports_login) = match client {
        ClientKind::Codex => {
            let add = probe(runner, program, &["mcp", "add", "--help"])?;
            let login = probe(runner, program, &["mcp", "login", "--help"])?;
            let add_text = String::from_utf8_lossy(&add);
            let login_text = String::from_utf8_lossy(&login);
            let http = add_text.contains("--url");
            let cimd = add_text.contains("--oauth-client-registration")
                && add_text.contains("cimd")
                && login_text.contains("--oauth-client-registration")
                && login_text.contains("cimd");
            capability.extend(add);
            capability.extend(login);
            let manual = String::from_utf8_lossy(&capability).contains("--oauth-client-id");
            (http, cimd, manual, true)
        }
        ClientKind::VsCode => {
            let http = String::from_utf8_lossy(&capability).contains("--add-mcp");
            (
                http,
                http && setup::vscode_supports_cimd(&String::from_utf8_lossy(&version)),
                http,
                false,
            )
        }
        ClientKind::ClaudeCode => {
            let add = probe(runner, program, &["mcp", "add", "--help"])?;
            let add_text = String::from_utf8_lossy(&add);
            let http = add_text.contains("--transport")
                && add_text.contains("http")
                && add_text.contains("--scope");
            let cimd = http && setup::claude_supports_cimd(&String::from_utf8_lossy(&version));
            let manual = http && add_text.contains("--client-id");
            capability.extend(add);
            (http, cimd, manual, false)
        }
        _ => {
            return Err(err(
                "SETUP_EXECUTABLE",
                "This host requires no executable detection.",
            ));
        }
    };
    let version = String::from_utf8_lossy(&version)
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect();
    let executable = program.to_string_lossy().into_owned();
    let executable_sha256 = hash_executable(program, file, fingerprint)?;
    Ok(ClientObservation {
        client,
        executable,
        executable_sha256,
        version,
        supports_http,
        supports_cimd,
        supports_manual,
        supports_login,
        capability_sha256: sha256_hex(&capability),
    })
}
fn client_config_path(client: ClientKind) -> Result<PathBuf, Diagnostic> {
    let home = || {
        env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .map(PathBuf::from)
            .ok_or_else(|| {
                err(
                    "SETUP_CONFIG_PATH",
                    "Home directory is unavailable; use the client's native configuration UI.",
                )
            })
    };
    let path = match client {
        ClientKind::Codex => env::var_os("CODEX_HOME")
            .map(PathBuf::from)
            .unwrap_or(home()?.join(".codex"))
            .join("config.toml"),
        ClientKind::VsCode => {
            if env::var_os("VSCODE_PORTABLE").is_some() {
                return Err(err(
                    "SETUP_PROFILE",
                    "Portable VS Code requires manual review in the native UI; this adapter targets the default user profile.",
                ));
            }
            #[cfg(windows)]
            let root = env::var_os("APPDATA").map(PathBuf::from).ok_or_else(|| {
                err(
                    "SETUP_CONFIG_PATH",
                    "APPDATA is unavailable for the default VS Code user profile.",
                )
            })?;
            #[cfg(target_os = "macos")]
            let root = home()?.join("Library/Application Support");
            #[cfg(all(not(windows), not(target_os = "macos")))]
            let root = env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .unwrap_or(home()?.join(".config"));
            root.join("Code/User/mcp.json")
        }
        ClientKind::ClaudeCode => {
            let root = match env::var_os("CLAUDE_CONFIG_DIR").filter(|root| !root.is_empty()) {
                Some(root) => PathBuf::from(root),
                None => home()?,
            };
            root.join(".claude.json")
        }
        ClientKind::CopilotCli | ClientKind::CopilotApp | ClientKind::CopilotVscode => {
            let root = match env::var_os("COPILOT_HOME").filter(|root| !root.is_empty()) {
                Some(root) => PathBuf::from(root),
                None => home()?.join(".copilot"),
            };
            root.join("mcp-config.json")
        }
        _ => {
            return Err(err(
                "SETUP_HOST_MANAGED",
                "This host owns its MCP configuration; CQLmatic does not inspect it.",
            ));
        }
    };
    if !path.is_absolute() {
        return Err(err(
            "SETUP_CONFIG_PATH",
            "Native configuration root must be absolute.",
        ));
    }
    Ok(path)
}
fn config_hash(path: &Path) -> Result<Option<String>, Diagnostic> {
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(sha256_hex(&storage::read_bytes(
        path,
        MAX_CONFIG_BYTES,
    )?)))
}
/// Client configuration can be linked into place by a dotfile manager. Follow that link
/// for inspection only. Protected files and native write paths use their own checks.
fn read_client_config(path: &Path) -> Result<Option<Vec<u8>>, Diagnostic> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let target = fs::canonicalize(path).map_err(|error| {
                let reason = if error.kind() == io::ErrorKind::NotFound {
                    "MCP configuration is a broken link."
                } else {
                    "Cannot resolve the MCP configuration link."
                };
                err("SETUP_NATIVE_CONFIG", reason)
            })?;
            storage::read_bytes(&target, MAX_CONFIG_BYTES).map(Some)
        }
        Ok(_) => storage::read_bytes(path, MAX_CONFIG_BYTES).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(err(
            "SETUP_NATIVE_CONFIG",
            "Cannot inspect the MCP configuration file.",
        )),
    }
}
fn client_config_hash(path: &Path) -> Result<Option<String>, Diagnostic> {
    Ok(read_client_config(path)?.map(|bytes| sha256_hex(&bytes)))
}
/// Hosts read their MCP files as JSON with comments and trailing commas. Remove both outside
/// strings so setup can read such a file; anything else that is not JSON still fails to parse.
fn strip_jsonc(raw: &[u8]) -> Result<Vec<u8>, Diagnostic> {
    let mut plain = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match (raw[i], raw.get(i + 1)) {
            (b'"', _) => {
                let start = i;
                i += 1;
                while i < raw.len() && raw[i] != b'"' {
                    i += if raw[i] == b'\\' { 2 } else { 1 };
                }
                i = (i + 1).min(raw.len());
                plain.extend_from_slice(&raw[start..i]);
            }
            (b'/', Some(b'/')) => {
                while i < raw.len() && raw[i] != b'\n' {
                    i += 1;
                }
            }
            (b'/', Some(b'*')) => {
                i += 2;
                while i < raw.len() && !(raw[i] == b'*' && raw.get(i + 1) == Some(&b'/')) {
                    i += 1;
                }
                if i == raw.len() {
                    return Err(err(
                        "SETUP_NATIVE_CONFIG",
                        "MCP configuration contains an unterminated block comment.",
                    ));
                }
                i += 2;
                plain.push(b' ');
            }
            (byte, _) => {
                plain.push(byte);
                i += 1;
            }
        }
    }
    let mut out = Vec::with_capacity(plain.len());
    let mut i = 0;
    while i < plain.len() {
        if plain[i] == b'"' {
            let start = i;
            i += 1;
            while i < plain.len() && plain[i] != b'"' {
                i += if plain[i] == b'\\' { 2 } else { 1 };
            }
            i = (i + 1).min(plain.len());
            out.extend_from_slice(&plain[start..i]);
            continue;
        }
        let trailing = plain[i] == b','
            && plain[i + 1..]
                .iter()
                .find(|byte| !byte.is_ascii_whitespace())
                .is_some_and(|byte| matches!(byte, b'}' | b']'));
        if !trailing {
            out.push(plain[i]);
        }
        i += 1;
    }
    Ok(out)
}
fn strict_json(raw: &[u8]) -> bool {
    serde_json::from_slice::<serde::de::IgnoredAny>(raw).is_ok()
}
fn read_json_config(path: &Path) -> Result<Value, Diagnostic> {
    let Some(raw) = read_client_config(path)? else {
        return Ok(serde_json::json!({}));
    };
    let raw = if strict_json(&raw) {
        raw
    } else {
        strip_jsonc(&raw)?
    };
    let invalid = || {
        err(
            "SETUP_NATIVE_CONFIG",
            "MCP configuration has duplicate keys or invalid JSON; inspect it in the host before changing it.",
        )
    };
    // Require one JSON value as well as unique keys. Saved MCP results can contain repeats.
    if !strict_json(&raw) {
        return Err(invalid());
    }
    let value = mcp::parse_saved_result(&raw).map_err(|_| invalid())?;
    if !value.is_object() {
        return Err(err(
            "SETUP_NATIVE_CONFIG",
            "MCP configuration must be a JSON object.",
        ));
    }
    Ok(value)
}
fn server_entry<'a>(
    config: &'a Value,
    key: &str,
    name: &str,
) -> Result<Option<&'a Value>, Diagnostic> {
    let servers = config
        .get(key)
        .map(|value| {
            value.as_object().ok_or_else(|| {
                err(
                    "SETUP_NATIVE_CONFIG",
                    "MCP server collection must be a JSON object.",
                )
            })
        })
        .transpose()?;
    Ok(servers.and_then(|servers| servers.get(name)))
}
fn copilot_entry(selection: &Selection) -> Result<Value, Diagnostic> {
    let RegistrationMode::Manual { client_id, .. } = &selection.registration else {
        return Err(err(
            "SETUP_REGISTRATION_MODE",
            "Copilot requires a pre-registered OAuth client ID.",
        ));
    };
    Ok(
        serde_json::json!({"type":"http","url":selection.cloud.endpoint(),"tools":setup::SEARCH_TOOLS,"oauthClientId":client_id}),
    )
}
/// A missing tool list offers every tool of the server.
fn copilot_offers_search(entry: &Value) -> bool {
    entry["tools"].as_array().is_none_or(|tools| {
        tools
            .iter()
            .any(|tool| matches!(tool.as_str(), Some("*" | SEARCH_TOOL | "execute_tool")))
    })
}
fn copilot_config_bytes(selection: &Selection, path: &Path) -> Result<Vec<u8>, Diagnostic> {
    if path.exists() {
        return Err(err(
            "SETUP_EXISTING_CONFIG",
            format!(
                "Copilot already has a configuration file, and setup does not change it. Add this server under mcpServers through Copilot's configuration flow, then preview again. The tools list may be wider. \"{}\": {}",
                selection.server_name,
                copilot_entry(selection)?
            ),
        ));
    }
    let mut config = read_json_config(path)?;
    let root = config.as_object_mut().expect("checked above");
    let servers = root
        .entry("mcpServers")
        .or_insert_with(|| serde_json::json!({}));
    let servers = servers.as_object_mut().ok_or_else(|| {
        err(
            "SETUP_NATIVE_CONFIG",
            "Copilot mcpServers must be a JSON object.",
        )
    })?;
    if servers.contains_key(&selection.server_name) {
        return Err(err(
            "SETUP_COLLISION",
            "Copilot server already exists; setup will not overwrite it.",
        ));
    }
    servers.insert(selection.server_name.clone(), copilot_entry(selection)?);
    let mut bytes = serde_json::to_vec_pretty(&config).map_err(|_| {
        err(
            "SETUP_SERIALIZATION",
            "Cannot serialize Copilot MCP configuration.",
        )
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}
fn write_new_copilot_config(
    path: &Path,
    bytes: &[u8],
    private_dir: &Path,
) -> Result<(), Diagnostic> {
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(err(
            "SETUP_NATIVE_CONFIG",
            "Copilot configuration exceeds its size limit.",
        ));
    }
    protect_directory(private_dir)?;
    let _writer = storage::Writer::acquire(path)?;
    if config_hash(path)?.is_some() {
        return Err(err(
            "SETUP_BASELINE_CHANGED",
            "Copilot configuration appeared before the reviewed write. Inspect it and preview again.",
        ));
    }
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().ok_or_else(|| {
        err(
            "SETUP_CONFIG_PATH",
            "Copilot configuration needs a parent directory.",
        )
    })?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // Stage beside the setup state, which setup has already created.
    let (temp, mut file) = storage::create_numbered(&NEXT, |n| {
        let temp = private_dir.join(format!(".cqlmatic-setup-{}-{n}.tmp", std::process::id()));
        options.open(&temp).map(|file| (temp, file))
    })
    .map_err(|_| {
        err(
            "SETUP_NATIVE_CONFIG",
            "Cannot create a private Copilot configuration candidate.",
        )
    })?;
    let result = (|| {
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| {
                err(
                    "SETUP_NATIVE_CONFIG",
                    "Cannot durably write the private Copilot configuration candidate.",
                )
            })?;
        fs::hard_link(&temp, path).map_err(|cause| {
            if cause.kind() == io::ErrorKind::AlreadyExists {
                err(
                    "SETUP_BASELINE_CHANGED",
                    "Copilot configuration appeared before activation. Inspect it and preview again.",
                )
            } else {
                err(
                    "SETUP_NATIVE_CONFIG",
                    "Cannot atomically create Copilot configuration from protected setup storage. Keep both paths on one volume or add the entry through Copilot's configuration flow.",
                )
            }
        })?;
        drop(file);
        #[expect(
            clippy::disallowed_methods,
            reason = "Setup owns the temporary name and the hard link now holds the published configuration."
        )]
        fs::remove_file(&temp).map_err(|_| err("SETUP_DURABILITY", "Copilot configuration is visible, but candidate cleanup failed. Inspect it before retrying."))?;
        sync_directory(private_dir)?;
        sync_directory(parent)?;
        if config_hash(path)?.as_deref() != Some(sha256_hex(bytes).as_str()) {
            return Err(err(
                "SETUP_POSTCONDITION",
                "Copilot configuration bytes changed after activation. Inspect the host before retrying.",
            ));
        }
        verify_private_file(path)?;
        Ok(())
    })();
    if temp.exists() {
        #[expect(
            clippy::disallowed_methods,
            reason = "Setup exclusively created this configuration candidate for the current write."
        )]
        let _ = fs::remove_file(&temp);
    }
    result
}
fn check_portable_shadow(name: &str, copilot: bool) -> Result<(), Diagnostic> {
    let cwd = env::current_dir()
        .map_err(|_| err("SETUP_PATH", "Cannot inspect the current host workspace."))?;
    check_portable_shadow_from(&cwd, name, copilot)
}
fn workspace_mcp_paths(copilot: bool) -> &'static [&'static str] {
    if copilot {
        &[".mcp.json", ".github/mcp.json"]
    } else {
        &[".mcp.json"]
    }
}
fn check_portable_shadow_from(cwd: &Path, name: &str, copilot: bool) -> Result<(), Diagnostic> {
    for directory in cwd.ancestors() {
        for relative in workspace_mcp_paths(copilot) {
            let path = directory.join(relative);
            if server_entry(&read_json_config(&path)?, "mcpServers", name)?.is_some() {
                return Err(err(
                    "SETUP_CONFIG_SHADOW",
                    "A workspace MCP server with this name can override the selected user configuration. Choose another name or inspect that host entry.",
                ));
            }
        }
    }
    Ok(())
}
fn check_claude_managed(name: &str) -> Result<(), Diagnostic> {
    #[cfg(target_os = "macos")]
    let root = PathBuf::from("/Library/Application Support/ClaudeCode");
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let root = PathBuf::from("/etc/claude-code");
    #[cfg(windows)]
    let root = env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| {
            err(
                "SETUP_CONFIG_PATH",
                "Windows ProgramFiles is unavailable for Claude managed MCP inspection.",
            )
        })?
        .join("ClaudeCode");
    check_claude_managed_at(&root, name)
}
fn check_claude_managed_at(root: &Path, name: &str) -> Result<(), Diagnostic> {
    if root.join("managed-mcp.json").exists() {
        return Err(err(
            "SETUP_CONFIG_SHADOW",
            "Claude's managed MCP file controls the effective servers; inspect it with your administrator before configuring a user entry.",
        ));
    }
    let settings = root.join("managed-settings.json");
    if settings.exists()
        && server_entry(&read_json_config(&settings)?, "managedMcpServers", name)?.is_some()
    {
        return Err(err(
            "SETUP_CONFIG_SHADOW",
            "A managed Claude MCP server with this name overrides the user entry.",
        ));
    }
    Ok(())
}
fn check_claude_project_shadow(config: &Value, cwd: &Path, name: &str) -> Result<(), Diagnostic> {
    let Some(projects) = config.get("projects") else {
        return Ok(());
    };
    let projects = projects.as_object().ok_or_else(|| {
        err(
            "SETUP_NATIVE_CONFIG",
            "Claude projects must be a JSON object.",
        )
    })?;
    let active = cwd.canonicalize().map_err(|_| {
        err(
            "SETUP_PATH",
            "Cannot inspect the active Claude project path.",
        )
    })?;
    for (root, project) in projects {
        if Path::new(root)
            .canonicalize()
            .is_ok_and(|root| active.starts_with(root))
            && server_entry(project, "mcpServers", name)?.is_some()
        {
            return Err(err(
                "SETUP_CONFIG_SHADOW",
                "A Claude local-scope server in this project overrides user scope. Choose another name or inspect that entry.",
            ));
        }
    }
    Ok(())
}
#[derive(Default)]
struct ServerAdvice {
    usable: Vec<String>,
    skipped: Vec<String>,
    unusable: Vec<String>,
    default_blocked: bool,
    native_shadowed: BTreeSet<String>,
}

impl ServerAdvice {
    fn default_name(&self, client: ClientKind, host_managed: bool) -> Option<&str> {
        self.usable
            .iter()
            .find(|name| {
                self.skipped.is_empty()
                    && (host_managed || !self.native_shadowed.contains(*name))
                    && setup::accepts_server_name(client, name, host_managed)
            })
            .map(String::as_str)
            .or_else(|| {
                (!self.default_blocked
                    && (host_managed || !self.native_shadowed.contains("cs-mcp")))
                .then_some("cs-mcp")
            })
    }

    fn message(&self, client: ClientKind, cloud: Cloud, selected: Option<&str>) -> Option<String> {
        let endpoint = cloud.endpoint();
        let mut lines = Vec::new();
        if self.skipped.is_empty()
            && selected.is_some_and(|name| self.usable.iter().any(|usable| usable == name))
        {
            lines.push(format!(
                "'{}' already points at {endpoint} in {}; the selection uses it.",
                selected.expect("A selected name matched"),
                client.label(),
            ));
        } else if !self.usable.is_empty() {
            let names = self
                .usable
                .iter()
                .map(|name| format!("'{name}'"))
                .collect::<Vec<_>>();
            let verb = if names.len() == 1 { "points" } else { "point" };
            let names = names.join(", ");
            if self.skipped.is_empty() {
                lines.push(format!(
                    "{names} already {verb} at {endpoint} in {}. To use an existing server, select host-managed registration with its server_name.",
                    client.label(),
                ));
            } else {
                lines.push(format!(
                    "{names} {verb} at {endpoint} in the readable configuration. Check the effective server in {} before selecting its name.",
                    client.label(),
                ));
            }
        }
        lines.extend(self.unusable.iter().cloned());
        lines.extend(self.skipped.iter().cloned());
        (!lines.is_empty()).then(|| lines.join(" "))
    }
}

/// Advice is based on all readable scopes. A same-name entry that points elsewhere
/// can override an otherwise matching server, so leave that name for manual inspection.
fn servers_at_endpoint(
    client: ClientKind,
    cloud: Cloud,
    codex: Option<&ClientObservation>,
    runner: &mut impl Runner,
) -> ServerAdvice {
    struct ServerEntry {
        endpoint_matches: bool,
        enabled: bool,
        search_allowed: bool,
        shadows_native: bool,
    }
    let copilot = matches!(
        client,
        ClientKind::CopilotCli | ClientKind::CopilotApp | ClientKind::CopilotVscode
    );
    let mut advice = ServerAdvice::default();
    let mut seen = std::collections::BTreeMap::<String, Vec<ServerEntry>>::new();
    let endpoint = cloud.endpoint();
    let mut disabled = BTreeSet::new();
    let vscode = client == ClientKind::VsCode;
    let matches_endpoint = |entry: &Value, pointer: &str| {
        entry
            .pointer(pointer)
            .and_then(Value::as_str)
            .is_some_and(|url| url.trim_end_matches('/') == endpoint)
    };
    let mut collect = |name: &str, entry: &Value, pointer: &str, shadows_native, rejected: bool| {
        let entries = seen.entry(name.to_owned()).or_default();
        // In VS Code, the nearest workspace entry replaces the same name in the user profile.
        if vscode && !entries.is_empty() {
            return;
        }
        let search_allowed = !copilot || copilot_offers_search(entry);
        entries.push(ServerEntry {
            endpoint_matches: matches_endpoint(entry, pointer),
            enabled: !rejected && entry["enabled"] != false && entry["disabled"] != true,
            search_allowed,
            shadows_native,
        });
    };
    let cwd = env::current_dir().ok();
    match client {
        ClientKind::Codex => {
            let Some(codex) = codex else { return advice };
            let list = probe(
                runner,
                Path::new(&codex.executable),
                &["mcp", "list", "--json"],
            )
            .ok()
            .and_then(|raw| serde_json::from_slice::<Vec<Value>>(&raw).ok());
            if let Some(list) = list {
                for entry in list {
                    if let Some(name) = entry["name"].as_str() {
                        collect(name, &entry, "/transport/url", false, false);
                    }
                }
            }
        }
        ClientKind::External => return advice,
        _ => {
            let collection = if vscode { "servers" } else { "mcpServers" };
            let user_config = runner.config_path(client);
            let mut rejected = BTreeSet::new();
            let mut read_disabled =
                |path: &Path, key: &str, names: &mut BTreeSet<String>| match read_json_config(path)
                {
                    Ok(value) => extend_disabled(names, &value[key]),
                    Err(error) => advice.skipped.push(skipped_mcp_configuration(path, &error)),
                };
            if client == ClientKind::CopilotCli
                && let Ok(path) = &user_config
            {
                read_disabled(
                    &path.with_file_name("settings.json"),
                    "disabledMcpServers",
                    &mut disabled,
                );
            }
            for directory in cwd.iter().flat_map(|path| path.ancestors()) {
                match client {
                    ClientKind::ClaudeCode => read_disabled(
                        &directory.join(".claude/settings.local.json"),
                        "disabledMcpjsonServers",
                        &mut rejected,
                    ),
                    ClientKind::CopilotCli => read_disabled(
                        &directory.join(".github/copilot/settings.json"),
                        "disabledMcpServers",
                        &mut disabled,
                    ),
                    _ => {}
                }
            }

            let active = cwd.as_ref().and_then(|path| path.canonicalize().ok());
            let mut inspect = |path: &Path, workspace: bool, farther_workspace: bool| {
                let result = read_json_config(path).and_then(|value| {
                    let mut scopes = vec![(&value, workspace)];
                    if client == ClientKind::ClaudeCode && !workspace {
                        let projects = value["projects"].as_object().into_iter().flatten();
                        let matching_projects = projects.filter_map(|(root, project)| {
                            let root = Path::new(root).canonicalize().ok()?;
                            active.as_ref().filter(|path| path.starts_with(&root))?;
                            Some((root, project))
                        });
                        let mut active_project = None;
                        for (root, project) in matching_projects {
                            let depth = root.components().count();
                            if active_project.is_none_or(|(previous, _)| depth > previous) {
                                active_project = Some((depth, project));
                            }
                            scopes.push((project, true));
                        }
                        if let Some((_, project)) = active_project {
                            extend_disabled(&mut disabled, &project["disabledMcpServers"]);
                        }
                    }
                    for (scope, shadows_native) in scopes {
                        if let Some(entries) = scope.get(collection) {
                            let entries = entries.as_object().ok_or_else(|| {
                                err(
                                    "SETUP_NATIVE_CONFIG",
                                    "MCP server collection must be a JSON object.",
                                )
                            })?;
                            for (name, entry) in entries {
                                if farther_workspace {
                                    advice.default_blocked |= name == "cs-mcp";
                                    if matches_endpoint(entry, "/url")
                                        && setup::accepts_server_name(client, name, true)
                                        && entry["enabled"] != false
                                        && entry["disabled"] != true
                                    {
                                        advice.unusable.push(format!(
                                            "'{name}' points at {endpoint} in {}. Open that workspace in VS Code to use its server.",
                                            path.display(),
                                        ));
                                    }
                                } else {
                                    collect(
                                        name,
                                        entry,
                                        "/url",
                                        shadows_native,
                                        workspace && rejected.contains(name),
                                    );
                                }
                            }
                        }
                    }
                    Ok(())
                });
                if let Err(error) = result {
                    let notice = skipped_mcp_configuration(path, &error);
                    if farther_workspace {
                        advice.unusable.push(notice);
                    } else {
                        advice.skipped.push(notice);
                    }
                }
            };
            if vscode {
                let mut nearest_found = false;
                for path in cwd
                    .iter()
                    .flat_map(|dir| dir.ancestors())
                    .map(|dir| dir.join(".vscode/mcp.json"))
                {
                    if matches!(fs::symlink_metadata(&path), Err(e) if e.kind() == io::ErrorKind::NotFound)
                    {
                        continue;
                    }
                    inspect(&path, true, nearest_found);
                    nearest_found = true;
                }
            }
            if let Ok(path) = &user_config {
                inspect(path, false, false);
            }
            if !vscode {
                for directory in cwd.iter().flat_map(|path| path.ancestors()) {
                    for file in workspace_mcp_paths(copilot) {
                        inspect(&directory.join(file), true, false);
                    }
                }
            }
            if let Err(error) = user_config {
                advice.skipped.push(error.message);
            }
        }
    }
    advice.default_blocked |= disabled.contains("cs-mcp");
    for (name, entries) in seen {
        if entries.iter().any(|entry| entry.shadows_native) {
            advice.native_shadowed.insert(name.clone());
        }
        if !entries.iter().any(|entry| entry.endpoint_matches) {
            advice.default_blocked |= name == "cs-mcp";
            continue;
        }
        let reason = if !setup::accepts_server_name(client, &name, true) {
            "has an invalid name for setup"
        } else if entries.iter().any(|entry| !entry.endpoint_matches) {
            "may be overridden by a same-name entry for another endpoint or transport"
        } else if disabled.contains(&name) || entries.iter().any(|entry| !entry.enabled) {
            "is disabled in the client configuration"
        } else if entries.iter().any(|entry| !entry.search_allowed) {
            "has a tool allowlist that excludes the NG-SIEM search tool"
        } else {
            advice.usable.push(name);
            continue;
        };
        advice.default_blocked |= name == "cs-mcp";
        advice.unusable.push(format!("Found '{}' at {endpoint}, but it {reason}. Check the server in the client before selecting it.", name.escape_debug()));
    }
    if vscode {
        advice
            .usable
            .sort_by_key(|name| !advice.native_shadowed.contains(name));
    }
    advice
}
fn extend_disabled(disabled: &mut BTreeSet<String>, value: &Value) {
    disabled.extend(
        value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned),
    );
}

fn skipped_mcp_configuration(path: &Path, error: &Diagnostic) -> String {
    format!(
        "Skipped MCP configuration at {}. {}",
        path.display(),
        error.message
    )
}

fn configured_fingerprint(
    selection: &Selection,
    path: &Path,
) -> Result<Option<String>, Diagnostic> {
    if !matches!(
        selection.client,
        ClientKind::ClaudeCode
            | ClientKind::CopilotCli
            | ClientKind::CopilotApp
            | ClientKind::CopilotVscode
    ) {
        return client_config_hash(path);
    }
    let config = read_json_config(path)?;
    let entry = server_entry(&config, "mcpServers", &selection.server_name)?;
    entry
        .map(|entry| {
            serde_json::to_vec(&(path.to_string_lossy(), entry))
                .map(|bytes| sha256_hex(&bytes))
                .map_err(|_| {
                    err(
                        "SETUP_SERIALIZATION",
                        "Cannot fingerprint native server entry.",
                    )
                })
        })
        .transpose()
}
fn inspect_baseline(
    state: &SetupState,
    state_path: &Path,
    runner: &mut impl Runner,
) -> Result<ConfigBaseline, Diagnostic> {
    inspect_baseline_for(state, state_path, runner, BaselineInspection::Reuse)
}
fn inspect_operation_baseline(
    state: &SetupState,
    state_path: &Path,
    runner: &mut impl Runner,
    operation: PlanOperation,
) -> Result<ConfigBaseline, Diagnostic> {
    if operation != PlanOperation::Recover {
        return inspect_baseline(state, state_path, runner);
    }
    state.validate()?;
    if state.recovery_origin.is_none() {
        return Err(err(
            "SETUP_RECOVERY_ORIGIN",
            "Inspect and acknowledge the pending fresh Codex CIMD add plan before previewing recovery. Recovery cannot adopt an existing or manual entry; to use a server already configured in Codex, select host-managed.",
        ));
    }
    let baseline = inspect_baseline_for(state, state_path, runner, BaselineInspection::Structural)?;
    if matching_registration_receipt(state, state_path, &baseline)? == Some(false) {
        return Err(err(
            "SETUP_REGISTRATION_RECEIPT",
            "Existing registration provenance does not match the current client and configuration. Inspect it before recovery; no native login was attempted.",
        ));
    }
    Ok(baseline)
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum BaselineInspection {
    Reuse,
    Structural,
}
fn inspect_baseline_for(
    state: &SetupState,
    state_path: &Path,
    runner: &mut impl Runner,
    inspection: BaselineInspection,
) -> Result<ConfigBaseline, Diagnostic> {
    let selected = state
        .selection
        .as_ref()
        .ok_or_else(|| err("SETUP_SELECTION", "Choose a client and cloud first."))?;
    if selected.host_managed() {
        return Err(err(
            "SETUP_HOST_MANAGED",
            "This host owns its MCP configuration; no native baseline is inspected.",
        ));
    }
    let config = runner.config_path(selected.client)?;
    let sha256 = client_config_hash(&config)?;
    let empty_headers = |entry: &Value, key: &str| {
        entry
            .get(key)
            .is_none_or(|headers| headers.as_object().is_some_and(|map| map.is_empty()))
    };
    let server = match selected.client {
        ClientKind::Codex => {
            let client = state
                .clients
                .iter()
                .find(|c| c.client == selected.client)
                .ok_or_else(|| {
                    err(
                        "SETUP_INSTALL",
                        "Install the selected native client and detect again.",
                    )
                })?;
            let raw = probe(
                runner,
                Path::new(&client.executable),
                &["mcp", "list", "--json"],
            )?;
            let list: Value = serde_json::from_slice(&raw).map_err(|_| err("SETUP_NATIVE_CONFIG", "Native MCP list did not return a JSON array. No configuration change was attempted."))?;
            let list = list.as_array().ok_or_else(|| {
                err(
                    "SETUP_NATIVE_CONFIG",
                    "Native MCP list did not return a JSON array.",
                )
            })?;
            let matching: Vec<_> = list
                .iter()
                .filter(|entry| {
                    entry.get("name").and_then(Value::as_str) == Some(&selected.server_name)
                })
                .collect();
            if matching.len() > 1 {
                ExistingServer::Collision
            } else if let Some(entry) = matching.first() {
                let transport = &entry["transport"];
                if transport["url"].as_str() == Some(selected.cloud.endpoint())
                    && matches!(transport["type"].as_str(), Some("streamable_http" | "http"))
                    && entry["enabled"].as_bool() == Some(true)
                    && (transport["http_headers"].is_null()
                        || empty_headers(transport, "http_headers"))
                    && transport
                        .get("bearer_token_env_var")
                        .is_none_or(Value::is_null)
                    && transport.get("env_http_headers").is_none_or(Value::is_null)
                    && transport
                        .get("http_headers_helper")
                        .is_none_or(Value::is_null)
                {
                    let baseline = ConfigBaseline {
                        path: config.to_string_lossy().into_owned(),
                        sha256: sha256.clone(),
                        server: ExistingServer::Same,
                    };
                    if inspection == BaselineInspection::Reuse
                        && !has_registration_receipt(state, state_path, &baseline)?
                    {
                        return Err(err(
                            "SETUP_REGISTRATION_UNINSPECTABLE",
                            if state.configured && registration_receipt_path(state_path)?.exists() {
                                "The sign-in settings of this server in Codex's config.toml changed since setup added it, or they can no longer be confirmed. To use the server as it is now, select host-managed registration with this server name. No native change was attempted."
                            } else {
                                "Codex MCP list does not expose the selected OAuth registration. A matching URL cannot confirm the manual client ID or CIMD identity. Review this server's registration and authenticate in Codex, select host-managed registration with this server name to use the server as configured, or select an unused server name. This registration mode will not reuse or overwrite this entry; no native change was attempted."
                            },
                        ));
                    }
                    ExistingServer::Same
                } else {
                    ExistingServer::Collision
                }
            } else {
                ExistingServer::Absent
            }
        }
        ClientKind::VsCode => {
            if sha256.is_none() {
                ExistingServer::Absent
            } else {
                let value = read_json_config(&config)?;
                let object = value.as_object().ok_or_else(|| {
                    err(
                        "SETUP_NATIVE_CONFIG",
                        "VS Code MCP configuration must be an object.",
                    )
                })?;
                let servers = object
                    .get("servers")
                    .map(|v| {
                        v.as_object().ok_or_else(|| {
                            err("SETUP_NATIVE_CONFIG", "VS Code servers must be an object.")
                        })
                    })
                    .transpose()?;
                match servers.and_then(|servers| servers.get(&selected.server_name)) {
                    None => ExistingServer::Absent,
                    Some(entry) => {
                        let expected_id = match &selected.registration {
                            RegistrationMode::Manual { client_id, .. } => Some(client_id.as_str()),
                            _ => None,
                        };
                        if entry["type"].as_str() == Some("http")
                            && entry["url"].as_str() == Some(selected.cloud.endpoint())
                            && entry.pointer("/oauth/clientId").and_then(Value::as_str)
                                == expected_id
                            && empty_headers(entry, "headers")
                        {
                            ExistingServer::Same
                        } else {
                            ExistingServer::Collision
                        }
                    }
                }
            }
        }
        ClientKind::ClaudeCode => {
            check_claude_managed(&selected.server_name)?;
            check_portable_shadow(&selected.server_name, false)?;
            let value = read_json_config(&config)?;
            check_claude_project_shadow(
                &value,
                &env::current_dir().map_err(|_| {
                    err(
                        "SETUP_PATH",
                        "Cannot inspect the active Claude project path.",
                    )
                })?,
                &selected.server_name,
            )?;
            match server_entry(&value, "mcpServers", &selected.server_name)? {
                None => ExistingServer::Absent,
                Some(entry)
                    if entry["type"] == "http"
                        && entry["url"] == selected.cloud.endpoint()
                        && entry["oauth"].is_null()
                        && entry["headersHelper"].is_null()
                        && empty_headers(entry, "headers") =>
                {
                    ExistingServer::Same
                }
                Some(_) => ExistingServer::Collision,
            }
        }
        ClientKind::CopilotCli | ClientKind::CopilotApp | ClientKind::CopilotVscode => {
            check_portable_shadow(&selected.server_name, true)?;
            let value = read_json_config(&config)?;
            let expected = copilot_entry(selected)?;
            match server_entry(&value, "mcpServers", &selected.server_name)? {
                None => ExistingServer::Absent,
                Some(entry)
                    if ["type", "url", "oauthClientId"]
                        .iter()
                        .all(|key| entry[key] == expected[key])
                        && entry["enabled"] != false
                        && entry["disabled"] != true
                        && copilot_offers_search(entry)
                        && empty_headers(entry, "headers") =>
                {
                    ExistingServer::Same
                }
                Some(_) => ExistingServer::Collision,
            }
        }
        _ => {
            return Err(err(
                "SETUP_HOST_MANAGED",
                "This host owns its MCP configuration; no native baseline is inspected.",
            ));
        }
    };
    Ok(ConfigBaseline {
        path: config.to_string_lossy().into_owned(),
        sha256,
        server,
    })
}
fn registration_receipt_path(state_path: &Path) -> Result<PathBuf, Diagnostic> {
    let mut name = state_path
        .file_name()
        .ok_or_else(|| err("SETUP_PATH", "Setup state requires a filename."))?
        .to_os_string();
    name.push(".registration.json");
    Ok(parent(state_path)?.join(name))
}
fn registration_digest(value: &impl Serialize) -> Result<String, Diagnostic> {
    serde_json::to_vec(value)
        .map(|bytes| sha256_hex(&bytes))
        .map_err(|_| {
            err(
                "SETUP_REGISTRATION_RECEIPT",
                "Cannot fingerprint native registration provenance.",
            )
        })
}
fn has_registration_receipt(
    state: &SetupState,
    state_path: &Path,
    baseline: &ConfigBaseline,
) -> Result<bool, Diagnostic> {
    Ok(state.configured
        && matching_registration_receipt(state, state_path, baseline)? == Some(true))
}
/// The OAuth client ID that Codex saved for a server: `Some(None)` when the server has none, and
/// `None` when the file is not written the way `codex mcp add` writes it.
fn codex_client_id(config: &[u8], name: &str) -> Option<Option<String>> {
    let quoted = |value: &str| {
        let quote = value.chars().next().filter(|c| "\"'".contains(*c))?;
        let (text, rest) = value[1..].split_once(quote)?;
        let rest = rest.trim_start();
        (rest.is_empty() || rest.starts_with('#')).then(|| text.to_owned())
    };
    let (mut table, mut found, mut client_id) = (Vec::new(), false, None);
    for line in std::str::from_utf8(config).ok()?.lines().map(str::trim) {
        if let Some(header) = line.strip_prefix('[') {
            table = header
                .split(']')
                .next()?
                .split('.')
                .map(|part| part.trim().trim_matches(['"', '\'']))
                .collect();
            found |= table == ["mcp_servers", name];
        } else if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            let first = key.split('.').next()?.trim().trim_matches(['"', '\'']);
            if table == ["mcp_servers", name] && (first == "oauth" || first.contains('\\')) {
                return None;
            }
            if table == ["mcp_servers", name, "oauth"] {
                if key.contains('\\') {
                    return None;
                }
                if key.trim_matches(['"', '\'']) == "client_id" {
                    client_id = Some(quoted(value.trim())?);
                }
            }
        }
    }
    found.then_some(client_id)
}
fn matching_registration_receipt(
    state: &SetupState,
    state_path: &Path,
    baseline: &ConfigBaseline,
) -> Result<Option<bool>, Diagnostic> {
    let path = registration_receipt_path(state_path)?;
    if !private_input_exists(&path)? {
        return Ok(None);
    }
    let raw = storage::read_bytes(&path, MAX_STATE_BYTES)?;
    let receipt: NativeRegistrationReceipt = serde_json::from_slice(&raw).map_err(|_| {
        err("SETUP_REGISTRATION_RECEIPT", "Native registration provenance is malformed. Review this server in Codex; no native change was attempted.")
    })?;
    if receipt.schema_version != SCHEMA_VERSION
        || !setup::is_digest(&receipt.selection_sha256)
        || !setup::is_digest(&receipt.client_sha256)
        || !setup::is_digest(&receipt.commands_sha256)
        || !setup::is_digest(&receipt.confirmation_sha256)
        || receipt.baseline.server != ExistingServer::Same
        || !Path::new(&receipt.baseline.path).is_absolute()
        || receipt
            .baseline
            .sha256
            .as_deref()
            .is_none_or(|hash| !setup::is_digest(hash))
    {
        return Err(err(
            "SETUP_REGISTRATION_RECEIPT",
            "Native registration provenance is invalid. Inspect it in protected local storage before continuing.",
        ));
    }
    let Some(selection) = &state.selection else {
        return Ok(Some(false));
    };
    if receipt.baseline.path != baseline.path
        || receipt.selection_sha256 != registration_digest(selection)?
    {
        return Ok(Some(false));
    }
    let expected = match &selection.registration {
        RegistrationMode::Manual { client_id, .. } => Some(client_id.as_str()),
        _ => None,
    };
    let saved = read_client_config(Path::new(&baseline.path))?
        .and_then(|config| codex_client_id(&config, &selection.server_name));
    Ok(Some(match saved {
        Some(saved) if saved.is_some() || expected.is_none() => saved.as_deref() == expected,
        // Codex does not show the registration, so only an unchanged file is known to hold it.
        _ => receipt.baseline == *baseline,
    }))
}
fn save_registration_receipt(
    state_path: &Path,
    plan: &SetupPlan,
    baseline: &ConfigBaseline,
) -> Result<(), Diagnostic> {
    let path = registration_receipt_path(state_path)?;
    if path.exists() {
        verify_private_file(&path)?;
    }
    let receipt = NativeRegistrationReceipt {
        schema_version: SCHEMA_VERSION,
        selection_sha256: registration_digest(&plan.selection)?,
        client_sha256: registration_digest(&plan.client)?,
        commands_sha256: registration_digest(&plan.commands)?,
        confirmation_sha256: plan.confirmation_sha256.clone(),
        baseline: baseline.clone(),
        provenance: match plan.operation {
            PlanOperation::Configure => RegistrationProvenance::ReviewedAddition,
            PlanOperation::Recover => RegistrationProvenance::ReviewedCimdLogin,
            PlanOperation::Authenticate => {
                return Err(err(
                    "SETUP_REGISTRATION_RECEIPT",
                    "Ordinary authentication cannot create registration provenance.",
                ));
            }
        },
    };
    let raw = serde_json::to_vec_pretty(&receipt).map_err(|_| {
        err("SETUP_REGISTRATION_RECEIPT", "Cannot save native registration provenance. Inspect the pending native command before continuing.")
    })?;
    storage::Writer::acquire(&path)?.commit_bytes(&raw, MAX_STATE_BYTES)?;
    verify_private_file(&path)
}
fn backup_path(state_path: &Path, baseline: &ConfigBaseline) -> Result<Option<String>, Diagnostic> {
    baseline
        .sha256
        .as_ref()
        .map(|digest| {
            parent(state_path).map(|p| {
                p.join("backups")
                    .join(format!("{digest}.original"))
                    .to_string_lossy()
                    .into_owned()
            })
        })
        .transpose()
}
fn protect_backup(plan: &SetupPlan) -> Result<(), Diagnostic> {
    let Some(path) = plan.backup_path.as_deref() else {
        return Ok(());
    };
    let path = Path::new(path);
    protect_directory(parent(path)?)?;
    let bytes = storage::read_bytes(Path::new(&plan.baseline.path), MAX_CONFIG_BYTES)?;
    if Some(sha256_hex(&bytes)) != plan.baseline.sha256 {
        return Err(err(
            "SETUP_BASELINE_CHANGED",
            "Client configuration changed since preview. Preview again; nothing was applied.",
        ));
    }
    // Backups are create-only and byte-exact; Writer snapshots intentionally add a newline.
    if path.exists() {
        verify_private_file(path)?;
        if config_hash(path)? != plan.baseline.sha256 {
            return Err(err(
                "SETUP_BACKUP",
                "Existing protected backup differs from the reviewed baseline. Preserve it and inspect locally.",
            ));
        }
        return Ok(());
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|_| {
        err(
            "SETUP_BACKUP",
            "Cannot create the protected, byte-exact backup. No native command was run.",
        )
    })?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| {
            err(
                "SETUP_BACKUP",
                "Cannot durably write the protected backup. No native command was run.",
            )
        })?;
    sync_directory(parent(path)?)?;
    verify_private_file(path)?;
    if config_hash(path)? != plan.baseline.sha256 {
        return Err(err(
            "SETUP_BACKUP",
            "Backup verification failed. No native command was run.",
        ));
    }
    Ok(())
}
fn sync_directory(path: &Path) -> Result<(), Diagnostic> {
    #[cfg(windows)]
    let result = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(0x0200_0000)
            .open(path)
            .and_then(|f| f.sync_all())
    };
    #[cfg(not(windows))]
    let result = fs::File::open(path).and_then(|f| f.sync_all());
    result.map_err(|_| {
        err(
            "SETUP_DURABILITY",
            "Cannot confirm directory durability. Inspect the local files before retrying.",
        )
    })
}
/// Storage files are regular files; a link in their place is not followed.
pub(crate) fn verify_private_file(path: &Path) -> Result<(), Diagnostic> {
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        return Err(err(
            "SETUP_PROTECTION",
            "Protected setup input must be a regular file.",
        ));
    }
    Ok(())
}
fn mark_configuration_drift(state: &mut SetupState, notice: &str) {
    state.clear_authentication_evidence();
    state.phase = SetupPhase::ReviewRequired;
    state.last_notice = Some(notice.into());
}

fn perform(
    state: &mut SetupState,
    action: SetupAction,
    state_path: &Path,
    runner: &mut impl Runner,
    writer: &storage::Writer,
    interactive: bool,
) -> Result<(), Diagnostic> {
    if network::CANCELLED.load(Ordering::Relaxed) {
        state.cancel();
        return Ok(());
    }
    match action {
        SetupAction::Status {} => Ok(()),
        SetupAction::Detect {} => {
            let clients = runner.detect(None)?;
            if state.phase == SetupPhase::CommandPending {
                return Err(err(
                    "SETUP_PENDING",
                    "Inspect and acknowledge the pending native command before re-detecting.",
                ));
            }
            state.invalidate_plan();
            state.clients = clients;
            if matches!(
                state.phase,
                SetupPhase::Selected
                    | SetupPhase::ReviewRequired
                    | SetupPhase::InstallationRequired
            ) {
                state.resume();
            }
            Ok(())
        }
        SetupAction::Select { selection } => {
            let revision = state.revision;
            state.select(selection)?;
            if let Some(s) = state.selection.clone().filter(|s| {
                state.revision != revision
                    && s.host_managed()
                    && s.client.is_native()
                    && s.client != ClientKind::Codex
            }) {
                // Advice only: name servers at the endpoint so the report can use the right name.
                state.last_notice = servers_at_endpoint(s.client, s.cloud, None, runner).message(
                    s.client,
                    s.cloud,
                    Some(&s.server_name),
                );
            }
            Ok(())
        }
        SetupAction::Preview { operation } => {
            if state
                .selection
                .as_ref()
                .is_some_and(|s| matches!(s.registration, RegistrationMode::ApiClient { .. }))
            {
                return Err(err(
                    "SETUP_ADVANCED_PENDING",
                    "Configure and sign in through the approved service plugin, then choose host-managed with the same client, cloud and server name. No native preview is available for pending API-client mode.",
                ));
            }
            if state.selection.as_ref().is_some_and(|s| s.host_managed()) {
                return Err(err(
                    "SETUP_HOST_MANAGED",
                    "This host uses its own MCP configuration. Save and import a host tool-discovery report; no native preview is available.",
                ));
            }
            if state.phase == SetupPhase::CommandPending {
                return Err(err(
                    "SETUP_PENDING",
                    "Inspect and acknowledge the pending native command before previewing another operation.",
                ));
            }
            if state
                .selection
                .as_ref()
                .is_some_and(|s| s.client.needs_executable())
            {
                let selected = state.selection.as_ref().map(|selection| selection.client);
                let clients = runner.detect(selected)?;
                state
                    .clients
                    .retain(|client| Some(client.client) != selected);
                state.clients.extend(clients);
            }
            state.invalidate_plan();
            let selected = state
                .selection
                .clone()
                .ok_or_else(|| err("SETUP_SELECTION", "Choose a client and cloud first."))?;
            let codex = state
                .clients
                .iter()
                .find(|client| client.client == ClientKind::Codex)
                .cloned();
            // Name a server already at the endpoint before adding another or refusing a collision.
            let find_advice = |runner: &mut _| {
                servers_at_endpoint(selected.client, selected.cloud, codex.as_ref(), runner)
                    .message(selected.client, selected.cloud, None)
            };
            let with_advice = |mut diagnostic: Diagnostic, advice: &Option<String>| {
                if let Some(advice) = advice {
                    diagnostic.message = format!("{} {advice}", diagnostic.message);
                }
                diagnostic
            };
            let baseline = inspect_operation_baseline(state, state_path, runner, operation)
                .map_err(|diagnostic| {
                    if state.configured && matches!(
                        diagnostic.code.as_str(),
                        "SETUP_REGISTRATION_UNINSPECTABLE" | "SETUP_CONFIG_SHADOW"
                    ) {
                        mark_configuration_drift(state, "Setup could not confirm the selected server's configuration. Inspect the client, then preview again.");
                    }
                    if selected.client != ClientKind::Codex
                        && matches!(
                            diagnostic.code.as_str(),
                            "SETUP_NATIVE_CONFIG"
                                | "SETUP_CONFIG_SHADOW"
                                | "LOCAL_IO"
                                | "LOCAL_FILE_TYPE"
                                | "LOCAL_SIZE"
                        )
                    {
                        with_advice(diagnostic, &find_advice(runner))
                    } else {
                        diagnostic
                    }
                })?;
            let configuration_drift = state.configured && baseline.server != ExistingServer::Same;
            if configuration_drift {
                let notice = if baseline.server == ExistingServer::Absent {
                    "The client no longer has the selected server. Preview and apply the configuration, then import a fresh report."
                } else {
                    "The server name now points to a different configuration. Inspect the client, then preview again."
                };
                mark_configuration_drift(state, notice);
            }
            let backup = if operation == PlanOperation::Configure
                && baseline.server != ExistingServer::Same
            {
                backup_path(state_path, &baseline)?
            } else {
                None
            };
            let mut plan = match setup::build_plan(state, operation, baseline, backup) {
                Err(diagnostic) if diagnostic.code == "SETUP_COLLISION" => {
                    return Err(with_advice(diagnostic, &find_advice(runner)));
                }
                plan => plan?,
            };
            let adding = operation == PlanOperation::Configure
                && plan.baseline.server == ExistingServer::Absent;
            let advice = if adding { find_advice(runner) } else { None };
            if adding
                && matches!(
                    plan.selection.client,
                    ClientKind::VsCode | ClientKind::ClaudeCode
                )
                && config_hash(Path::new(&plan.baseline.path))?.is_some()
                && !strict_json(&storage::read_bytes(
                    Path::new(&plan.baseline.path),
                    MAX_CONFIG_BYTES,
                )?)
            {
                // The client's own add command rewrites this file; do not risk its comments.
                return Err(with_advice(
                    err(
                        "SETUP_NATIVE_CONFIG",
                        format!(
                            "{}'s MCP configuration has comments or trailing commas, and adding the server would have the client rewrite it. Add the server in the client, then preview again, or select host-managed to use a server already configured there; nothing was changed.",
                            plan.selection.client.label()
                        ),
                    ),
                    &advice,
                ));
            }
            if let Some(advice) = &advice {
                plan.changes.push(advice.clone());
            }
            if operation == PlanOperation::Configure
                && !plan.selection.client.needs_executable()
                && plan.baseline.server == ExistingServer::Absent
            {
                let bytes = copilot_config_bytes(&plan.selection, Path::new(&plan.baseline.path))
                    .map_err(|diagnostic| {
                    if diagnostic.code == "SETUP_EXISTING_CONFIG" {
                        with_advice(diagnostic, &advice)
                    } else {
                        diagnostic
                    }
                })?;
                plan.config_write_sha256 = Some(sha256_hex(&bytes));
                if let RegistrationMode::Manual { client_id, .. } = &plan.selection.registration {
                    plan.changes.push(format!(
                        "Effective OAuth client ID to configure: {client_id}"
                    ));
                }
            }
            if let RegistrationMode::Manual { callback_url, .. } = &plan.selection.registration {
                plan.changes.push(format!("Expected host callback (operator supplied; setup does not set it): {callback_url}"));
            }
            plan.changes
                .push(format!("Protected setup state: {}", state_path.display()));
            if plan.backup_path.is_some() && plan.runs_something() {
                plan.changes.push("The original client configuration may contain secrets. Its exact backup remains private; setup never prints config bytes or stores native output.".into());
            }
            plan.confirmation_sha256 = plan.digest()?;
            state.plan = Some(plan);
            if !state.configured {
                state.phase = SetupPhase::ReviewRequired;
            } else if !configuration_drift
                && matches!(
                    state.phase,
                    SetupPhase::ReviewRequired
                        | SetupPhase::Cancelled
                        | SetupPhase::InstallationRequired
                )
            {
                state.resume();
            }
            Ok(())
        }
        SetupAction::Apply {
            confirmation_sha256,
        } => {
            if state.selection.as_ref().is_some_and(|s| s.host_managed()) {
                return Err(err(
                    "SETUP_HOST_MANAGED",
                    "This host uses its own MCP configuration. No native plan can be applied.",
                ));
            }
            if state.phase == SetupPhase::CommandPending {
                return Err(err(
                    "SETUP_PENDING",
                    "A previous native command may have changed client configuration. Inspect and acknowledge it; automatic retries are blocked.",
                ));
            }
            let plan = state.plan.clone().ok_or_else(|| {
                err(
                    "SETUP_PREVIEW_REQUIRED",
                    "Preview local changes and review the exact command before apply.",
                )
            })?;
            plan.validate()?;
            if confirmation_sha256 != plan.confirmation_sha256
                || plan.state_revision != state.revision
            {
                return Err(err(
                    "SETUP_CONFIRMATION",
                    "Confirmation does not match the current reviewed plan. Preview again.",
                ));
            }
            if plan.selection.client.needs_executable() {
                let current = runner.detect(Some(plan.selection.client))?;
                if !current
                    .iter()
                    .any(|client| Some(client) == plan.client.as_ref())
                {
                    return Err(err(
                        "SETUP_CLIENT_CHANGED",
                        "The selected executable or capabilities changed since review. Detect and preview again.",
                    ));
                }
            }
            let baseline = inspect_operation_baseline(state, state_path, runner, plan.operation)?;
            if baseline != plan.baseline {
                return Err(err(
                    "SETUP_BASELINE_CHANGED",
                    "Client configuration changed since preview. No native change was attempted; preview again.",
                ));
            }
            if plan.commands.iter().any(|c| c.interactive) && !interactive {
                return Err(err(
                    "SETUP_INTERACTIVE_REQUIRED",
                    "Native browser consent requires a terminal. Run cqlmatic setup interactively; JSON mode never waits for login input.",
                ));
            }
            // Rebuild executable argv from trusted selection/capability data; state is not a command input format.
            let expected =
                setup::build_plan(state, plan.operation, baseline, plan.backup_path.clone())?;
            // Earlier no-op previews recorded the derived backup path even though apply
            // never writes it. Accept that exact path on an already reviewed plan.
            let expected_backup = if plan.operation == PlanOperation::Configure
                && (plan.baseline.server != ExistingServer::Same || plan.backup_path.is_some())
            {
                backup_path(state_path, &plan.baseline)?
            } else {
                None
            };
            if expected.commands != plan.commands
                || expected.client != plan.client
                || plan.backup_path != expected_backup
            {
                return Err(err(
                    "SETUP_PLAN_INTEGRITY",
                    "Stored command or backup target differs from the native adapter's derived plan. Preview again.",
                ));
            }
            let expected_write = if plan.operation == PlanOperation::Configure
                && !plan.selection.client.needs_executable()
                && plan.baseline.server == ExistingServer::Absent
            {
                let bytes = copilot_config_bytes(&plan.selection, Path::new(&plan.baseline.path))?;
                if plan.config_write_sha256.as_deref() != Some(sha256_hex(&bytes).as_str()) {
                    return Err(err(
                        "SETUP_PLAN_INTEGRITY",
                        "Reviewed Copilot configuration differs from the derived write. Preview again.",
                    ));
                }
                Some(bytes)
            } else {
                if plan.config_write_sha256.is_some() {
                    return Err(err(
                        "SETUP_PLAN_INTEGRITY",
                        "Stored configuration write is not part of this plan. Preview again.",
                    ));
                }
                None
            };
            if state.configured && !plan.runs_something() {
                state.invalidate_plan();
                state.last_notice = Some(if plan.operation == PlanOperation::Configure {
                    "The server is already configured. Setup ran nothing and changed nothing."
                } else {
                    "Setup ran nothing. Sign in through the client's MCP settings if you need to, then import a saved host tool-discovery report."
                }.into());
                return Ok(());
            }
            if plan.operation == PlanOperation::Configure && plan.runs_something() {
                protect_backup(&plan)?;
            }
            state.phase = SetupPhase::CommandPending;
            state.last_notice = Some("Native configuration action is pending. If interrupted, inspect the client; no rollback or automatic retry is assumed.".into());
            save_state(writer, state).map_err(|_| {
                err(
                    "SETUP_STATE_SAVE",
                    "Cannot durably save pending setup state; no native action was started.",
                )
            })?;
            for command in &plan.commands {
                match runner.run(command) {
                    Ok(output) if output.success => {}
                    Ok(_) => {
                        return Err(err(
                            "SETUP_NATIVE_FAILED",
                            "Native command failed and may have partially changed configuration. Inspect the client, preserve the protected backup, and review the current baseline before another attempt. No rollback was performed.",
                        ));
                    }
                    Err(diagnostic) => return Err(diagnostic),
                }
            }
            if let Some(bytes) = expected_write {
                let path = Path::new(&plan.baseline.path);
                if config_hash(path)? != plan.baseline.sha256 {
                    return Err(err(
                        "SETUP_BASELINE_CHANGED",
                        "Copilot configuration changed before the reviewed write. Inspect it before retrying.",
                    ));
                }
                write_new_copilot_config(path, &bytes, parent(state_path)?)?;
            }
            if plan.operation == PlanOperation::Configure {
                // Only a fresh reviewed add supplies registration arguments itself.
                // Native list output can establish the HTTP entry, never OAuth identity.
                let inspection = if plan.selection.client == ClientKind::Codex
                    && plan.baseline.server == ExistingServer::Absent
                    && !plan.commands.is_empty()
                {
                    BaselineInspection::Structural
                } else {
                    BaselineInspection::Reuse
                };
                let actual = inspect_baseline_for(state, state_path, runner, inspection)?;
                if actual.server != ExistingServer::Same
                    || (inspection == BaselineInspection::Structural && actual.sha256.is_none())
                {
                    return Err(err(
                        "SETUP_POSTCONDITION",
                        "Native command returned success but the desired server was not observed. Configuration remains pending for review; no authentication is claimed.",
                    ));
                }
                if inspection == BaselineInspection::Structural {
                    save_registration_receipt(state_path, &plan, &actual)?;
                }
                state.recovery_origin = None;
                state.configured = true;
                state.configured_sha256 =
                    configured_fingerprint(&plan.selection, Path::new(&actual.path))?;
                state.clear_authentication_evidence();
                state.last_notice = Some(if plan.selection.client == ClientKind::Codex {
                    "Configured HTTP entry matches protected provenance for reviewed native registration arguments and unchanged local configuration. Codex list output does not independently inspect OAuth identity or attest authentication."
                } else if matches!(plan.selection.client, ClientKind::ClaudeCode | ClientKind::CopilotCli | ClientKind::CopilotApp | ClientKind::CopilotVscode) {
                    "Configured the selected host's HTTP entry. Its effective session source and OAuth client identity still require host-session confirmation; configuration does not attest authentication."
                } else {
                    "Configured the selected native client; authentication is still required. Native list/config output does not attest authentication."
                }.into());
            } else if plan.operation == PlanOperation::Recover {
                let actual = inspect_operation_baseline(state, state_path, runner, plan.operation)?;
                if actual != plan.baseline {
                    return Err(err(
                        "SETUP_POSTCONDITION",
                        "Native CIMD login completed but configuration changed. Recovery remains pending for inspection; no authentication is claimed.",
                    ));
                }
                save_registration_receipt(state_path, &plan, &actual)?;
                state.recovery_origin = None;
                state.configured = true;
                state.configured_sha256 = actual.sha256;
                state.clear_authentication_evidence();
                state.last_notice = Some("The reviewed explicit Codex CIMD login completed with unchanged HTTP configuration. Its protected receipt records that login, not a completed add or authentication attestation. Import a saved host tool-discovery report next.".into());
            } else {
                state.clear_authentication_evidence();
                state.last_notice = Some("Native authentication command completed, or native UI steps are pending. Its exit status does not attest authentication. Import a saved host tool-discovery report next.".into());
            }
            state.invalidate_plan();
            state.phase = SetupPhase::AuthenticationRequired;
            Ok(())
        }
        SetupAction::ConfirmAuthentication {} => {
            if state
                .selection
                .as_ref()
                .is_some_and(|s| matches!(s.registration, RegistrationMode::ApiClient { .. }))
            {
                return Err(err(
                    "SETUP_ADVANCED_PENDING",
                    "Configure and sign in through the approved service plugin, then select host-managed with the same client, cloud and server name before importing discovery. API-client mode has no native sign-in confirmation.",
                ));
            }
            if state.selection.as_ref().is_some_and(|s| s.host_managed()) {
                return Err(err(
                    "SETUP_HOST_MANAGED",
                    "This host owns sign-in and consent. Import its saved tool-discovery report instead of confirming native sign-in.",
                ));
            }
            if !state.configured || state.phase == SetupPhase::CommandPending {
                return Err(err(
                    "SETUP_NOT_CONFIGURED",
                    "Configure the selected server and inspect pending native actions first.",
                ));
            }
            if state.phase == SetupPhase::ToolDiscoveryVerified {
                state.last_notice = Some("The saved report already shows the sign-in and the search tool. Nothing was changed.".into());
                return Ok(());
            }
            if state.preview_can_resume()
                && state.authentication_evidence == AuthenticationEvidence::SavedHostToolDiscovery
            {
                state.last_notice = Some("Setup kept the saved host report. Preview again to return to the saved result.".into());
                return Ok(());
            }
            state.invalidate_plan();
            state.authentication_evidence = AuthenticationEvidence::UserConfirmed;
            state.search_tool_available = None;
            state.phase = SetupPhase::AuthenticationRequired;
            state.last_notice = Some("User confirmed native-client sign-in. This is user confirmation, not tool-discovery or independent authentication evidence.".into());
            Ok(())
        }
        SetupAction::ImportDiscovery { file } => {
            if state
                .selection
                .as_ref()
                .is_some_and(|s| matches!(s.registration, RegistrationMode::ApiClient { .. }))
            {
                return Err(err(
                    "SETUP_ADVANCED_PENDING",
                    "Configure and sign in through the approved service plugin, then select host-managed with the same client, cloud and server name before importing discovery. No report was read.",
                ));
            }
            if state.selection.as_ref().is_some_and(|s| !s.host_managed())
                && (!state.configured || state.phase == SetupPhase::CommandPending)
            {
                return Err(err(
                    "SETUP_NOT_CONFIGURED",
                    "Complete configuration and inspect any pending native command before importing discovery evidence. Acknowledge its exact reviewed hash, then preview recovery for an eligible Codex CIMD add; importing a report does not recover registration provenance.",
                ));
            }
            let raw = storage::read_text(Path::new(&file), MAX_DISCOVERY_BYTES)?;
            let report: HostToolDiscovery = serde_json::from_slice(&raw).map_err(|_| err("SETUP_DISCOVERY_JSON", "Expected a strict v1 saved HostToolDiscovery report. No query or network call was run."))?;
            if state.selection.as_ref().is_some_and(|s| !s.host_managed()) {
                let baseline = inspect_baseline(state, state_path, runner).map_err(|mut diagnostic| {
                    if diagnostic.code == "SETUP_NATIVE_START" {
                        diagnostic.message.push_str(" Run the detect setup action, or choose 1 in cqlmatic setup, then import the report again.");
                    }
                    diagnostic
                })?;
                if baseline.server != ExistingServer::Same {
                    return Err(err(
                        "SETUP_BASELINE_CHANGED",
                        "The selected server's entry in the client changed after setup: it is gone, or its address or sign-in settings differ from the selection. Review it in the client. To use it as it is now, select host-managed registration with this server name.",
                    ));
                }
            }
            setup::verify_discovery(state, &report, sha256_hex(&raw))
        }
        SetupAction::AcknowledgePending {
            confirmation_sha256,
        } => {
            if state.phase != SetupPhase::CommandPending
                || state
                    .plan
                    .as_ref()
                    .is_none_or(|p| p.confirmation_sha256 != confirmation_sha256)
            {
                return Err(err(
                    "SETUP_CONFIRMATION",
                    "Acknowledging a pending command requires its previously reviewed plan hash after inspecting the native client.",
                ));
            }
            let pending = state.plan.as_ref().expect("checked above").clone();
            let mut reviewed = state.clone();
            let mut restored = None;
            if pending.selection.client == ClientKind::Codex {
                let clients = runner.detect(Some(ClientKind::Codex))?;
                reviewed
                    .clients
                    .retain(|client| client.client != ClientKind::Codex);
                reviewed.clients.extend(clients);
                let baseline = inspect_baseline_for(
                    &reviewed,
                    state_path,
                    runner,
                    BaselineInspection::Structural,
                )?;
                match matching_registration_receipt(&reviewed, state_path, &baseline)? {
                    Some(true) => restored = Some(baseline),
                    Some(false) => {
                        return Err(err(
                            "SETUP_REGISTRATION_RECEIPT",
                            "Existing registration provenance does not match the current client and configuration. Inspect it before acknowledging this pending action; no native login was attempted.",
                        ));
                    }
                    None => {
                        if reviewed.recovery_origin.is_none()
                            && baseline.server == ExistingServer::Same
                            && baseline.sha256.is_some()
                            && baseline.path == pending.baseline.path
                            && pending.validate_recovery_origin().is_ok()
                        {
                            reviewed.recovery_origin = Some(pending);
                        }
                    }
                }
            }
            reviewed.invalidate_plan();
            reviewed.phase = SetupPhase::Selected;
            reviewed.configured = false;
            reviewed.configured_sha256 = None;
            reviewed.discovery_sha256 = None;
            reviewed.search_tool_available = None;
            reviewed.authentication_evidence = AuthenticationEvidence::None;
            reviewed.last_notice = Some("User acknowledged inspecting the pending native command. Preview the current configuration baseline before any further native action; no rollback was claimed.".into());
            if let Some(baseline) = restored {
                reviewed.recovery_origin = None;
                reviewed.configured = true;
                reviewed.configured_sha256 = baseline.sha256;
                reviewed.phase = SetupPhase::AuthenticationRequired;
                reviewed.last_notice = Some("The existing protected registration receipt matches the current client and unchanged HTTP configuration. Configuration state was restored without a native add or login; authentication still requires a saved host report.".into());
            } else if reviewed.recovery_origin.is_some() {
                reviewed.last_notice = Some("Acknowledged the pending command without retrying it. The HTTP entry has no registration receipt; the original reviewed fresh Codex CIMD add is retained as recovery eligibility, not proof it ran. Preview recovery for a fresh explicit CIMD login.".into());
            }
            *state = reviewed;
            Ok(())
        }
        SetupAction::Cancel {} => {
            state.cancel();
            Ok(())
        }
    }
}
fn format_plan_preview(plan: &SetupPlan) -> String {
    let mut text = String::from("\nReview local changes:\n");
    for change in &plan.changes {
        text.push_str(&format!("- {change}\n"));
    }
    for command in &plan.commands {
        text.push_str(&format!(
            "- Command executable: {}\n  Exact argv JSON: {}\n",
            command.program,
            serde_json::to_string(&command.args).unwrap_or_default()
        ));
    }
    if let Some(hash) = &plan.config_write_sha256 {
        text.push_str(&format!("- Copilot config write SHA256: {hash}\n"));
    }
    text.push_str(&format!(
        "Confirmation SHA256: {}\n",
        plan.confirmation_sha256
    ));
    text
}
fn emit_diagnostics(diagnostics: &[Diagnostic]) -> Result<(), Diagnostic> {
    for diagnostic in diagnostics {
        let message = format!("{}: {}", diagnostic.code, diagnostic.message);
        if diagnostic.severity == cqlmatic::contracts::Severity::Warning {
            crate::terminal::warning_stdout(&message)
                .map_err(|_| err("SETUP_OUTPUT", "Cannot write setup warning."))?;
        } else {
            writeln!(io::stdout().lock(), "{}", crate::human(&message))
                .map_err(|_| err("SETUP_OUTPUT", "Cannot write setup diagnostic."))?;
        }
    }
    Ok(())
}
fn emit(result: SetupResult, json: bool) -> Result<i32, Diagnostic> {
    let code = if result.state.phase == SetupPhase::ToolDiscoveryVerified {
        0
    } else {
        1
    };
    let text = if json {
        serde_json::to_string(&result)
            .map_err(|_| err("SETUP_OUTPUT", "Cannot serialize setup result."))?
    } else {
        let mut text = format!(
            "CQLmatic setup: {:?}\nConfigured: {}\nAuthentication evidence: {:?}\n",
            result.state.phase, result.state.configured, result.state.authentication_evidence
        );
        if let Some(notice) = &result.state.last_notice {
            text.push_str(notice);
            text.push('\n');
        }
        if let Some(plan) = &result.state.plan {
            text.push_str(&format_plan_preview(plan));
        }
        for action in &result.next_actions {
            text.push_str(&format!("- {action}\n"));
        }
        if let Some(handoff) = &result.handoff {
            text.push_str(&format!("\nReady-to-send host agent handoff:\n{handoff}\n"));
        }
        text
    };
    let mut out = crate::json_stdout();
    out.escape &= json;
    writeln!(out, "{text}").map_err(|_| err("SETUP_OUTPUT", "Cannot write setup result."))?;
    if !json {
        emit_diagnostics(&result.diagnostics)?;
    }
    Ok(code)
}
fn short_skill_command(client: ClientKind) -> &'static str {
    match client {
        ClientKind::Codex => "cqlmatic skill install --client codex",
        ClientKind::VsCode => "cqlmatic skill install --client vs-code",
        ClientKind::ClaudeCode => "cqlmatic skill install --client claude-code",
        ClientKind::CopilotCli => "cqlmatic skill install --client copilot-cli",
        ClientKind::CopilotApp => "cqlmatic skill install --client copilot-app",
        ClientKind::CopilotVscode => "cqlmatic skill install --client copilot-vscode",
        ClientKind::External => "cqlmatic skill install --dir <skill-dir>",
    }
}
fn phase_heading(state: &SetupState) -> &'static str {
    match state.phase {
        SetupPhase::New => "Not started",
        SetupPhase::InstallationRequired => "Install client",
        SetupPhase::CommandPending => "Pending command",
        SetupPhase::AdvancedPending => "Service setup pending",
        SetupPhase::ReviewRequired => "Review plan",
        SetupPhase::AuthenticationRequired => "Sign in required",
        SetupPhase::Authenticated => "Verify search tool",
        SetupPhase::ToolDiscoveryVerified => "Verified",
        SetupPhase::Cancelled => "Paused",
        SetupPhase::Selected => {
            if state.selection.as_ref().is_some_and(|s| s.host_managed()) {
                "Ready for host report"
            } else if state.recovery_origin.is_some() {
                "Recovery review"
            } else if state.plan_needs_apply() {
                "Review plan"
            } else {
                "Ready to configure"
            }
        }
    }
}
fn selection_summary(selection: &Selection) -> String {
    let host = selection
        .host_id
        .as_deref()
        .unwrap_or(selection.client.label());
    let mode = match selection.registration {
        RegistrationMode::Cimd { .. } => "CIMD",
        RegistrationMode::Manual { .. } => "manual",
        RegistrationMode::HostManaged {} => "host-managed",
        RegistrationMode::ApiClient { .. } => "api-client",
    };
    format!(
        "{host} / {} / {}, {mode}",
        selection.cloud.label(),
        selection.server_name
    )
}
fn detected_clients_summary(clients: &[ClientObservation]) -> String {
    clients
        .iter()
        .map(|client| format!("{} ({})", client.client.label(), client.version))
        .collect::<Vec<_>>()
        .join(", ")
}
fn interactive_phase_hint(state: &SetupState) -> String {
    let selected = state.selection.as_ref();
    match state.phase {
        SetupPhase::New => "Choose how to get started.".into(),
        SetupPhase::InstallationRequired => {
            if let Some(s) = selected
                && let Some(url) = s.client.install_url()
            {
                format!(
                    "Setup has not found {}. If it is installed, choose 1 to look for it.\nOtherwise install it from {url} first. No installer runs automatically.",
                    s.client.label()
                )
            } else {
                "Install the selected client, then detect it here. No installer runs automatically."
                    .into()
            }
        }
        SetupPhase::CommandPending => {
            format!("The last native command stopped or failed and may have changed client config.\nInspect the client first, then acknowledge the pending SHA256 above.\n{MCP_SIGN_IN_CID_GUIDANCE}")
        }
        SetupPhase::AdvancedPending => {
            "Configure and sign in through your client's approved service plugin UI,\nthen choose host-managed with the same client, cloud, and server name."
                .into()
        }
        SetupPhase::ReviewRequired if state.preview_can_resume() => {
            "Preview again to return to the saved result.".into()
        }
        SetupPhase::ReviewRequired if state.configured && state.plan.is_none() => {
            "Inspect the selected server in the client, then preview its configuration again.".into()
        }
        SetupPhase::Selected | SetupPhase::ReviewRequired | SetupPhase::Cancelled => {
            if selected.is_none() {
                format!("Next, choose your agent and hosted Falcon cloud ({}).", Cloud::ALL.map(Cloud::label).join(", "))
            } else if let Some(s) = selected.filter(|s| s.host_managed()) {
                if s.client.is_native() {
                    format!(
                        "Uses the server already configured in {} without changing it.\nSign in there, save a v1 HostToolDiscovery report, and import it.\n{MCP_SIGN_IN_CID_GUIDANCE}",
                        s.client.label()
                    )
                } else {
                    format!(
                        "Configure '{}' at {} in {}.\nSign in there, save a v1 HostToolDiscovery report, and import it.\n{MCP_SIGN_IN_CID_GUIDANCE}",
                        s.server_name,
                        s.cloud.endpoint(),
                        s.host_id.as_deref().unwrap_or(s.client.label())
                    )
                }
            } else if state.recovery_origin.is_some() {
                if state.plan.is_some() {
                    "Review the recovery plan above, then apply with its confirmation SHA256."
                        .into()
                } else {
                    format!("Preview CIMD recovery to review a fresh Codex login without re-adding.\n{MCP_SIGN_IN_CID_GUIDANCE}")
                }
            } else if state.plan_needs_apply() {
                "Review the exact changes and command above before applying.".into()
            } else if state.configured {
                format!("Sign in through your agent, then import its saved report.\n{MCP_SIGN_IN_CID_GUIDANCE}")
            } else {
                "Next: preview the exact configuration changes before anything is written.".into()
            }
        }
        SetupPhase::AuthenticationRequired => {
            if state.plan_needs_apply() {
                "Review the plan above, then apply with its confirmation SHA256.".into()
            } else {
                format!("Sign in and consent in your client, then import a saved host report.\nConfiguration alone does not prove sign-in.\n{MCP_SIGN_IN_CID_GUIDANCE}")
            }
        }
        SetupPhase::Authenticated if state.search_tool_available.is_none() => {
            format!("Sign-in was recorded. The report does not show whether the server offers search.\nType ? to see how your agent checks it, then import the report again.\n{MCP_SIGN_IN_CID_GUIDANCE}")
        }
        SetupPhase::Authenticated => {
            format!("Sign-in was recorded, but falcon_search_ngsiem is not verified yet.\nCheck roles, enabled tools, and consent in your client, then re-import.\n{MCP_SIGN_IN_CID_GUIDANCE}")
        }
        SetupPhase::ToolDiscoveryVerified => {
            let skill = selected
                .map(|s| format!(" Install skill: {}", short_skill_command(s.client)))
                .unwrap_or_default();
            format!(
                "Search tool verified.{skill}\nNext: open full agent handoff (h) to paste into your agent, or quit (q)."
            )
        }
    }
}
fn interactive_menu_items(
    state: &SetupState,
    has_handoff: bool,
) -> Vec<(&'static str, &'static str)> {
    let advanced_pending = state
        .selection
        .as_ref()
        .is_some_and(|s| matches!(s.registration, RegistrationMode::ApiClient { .. }));
    if advanced_pending {
        return vec![(
            "2",
            "Choose agent and cloud (switch to host-managed when ready)",
        )];
    }
    let host_managed = state.selection.as_ref().is_some_and(|s| s.host_managed());
    let mut items = Vec::new();
    match state.phase {
        SetupPhase::CommandPending => {
            items.push(("9", "Acknowledge inspected pending command"));
        }
        SetupPhase::InstallationRequired => {
            items.push(("1", "Detect installed clients"));
            items.push(("2", "Choose a different agent or cloud"));
        }
        SetupPhase::New => {
            items.push(("1", "Find installed agents"));
            items.push(("2", "Connect to CrowdStrike's MCP server"));
        }
        SetupPhase::ToolDiscoveryVerified => {
            if state.plan_needs_apply() {
                items.push(("5", "Apply reviewed plan"));
            }
            if has_handoff {
                items.push(("h", "Show full agent handoff"));
            }
            items.push(("2", "Change agent or cloud"));
        }
        _ if host_managed => {
            items.push(("7", "Import saved host report"));
            if has_handoff {
                items.push(("h", "Show full agent handoff"));
            }
            items.push(("2", "Choose agent and cloud"));
            items.push(("1", "Detect installed clients"));
        }
        SetupPhase::ReviewRequired if state.preview_can_resume() => {
            items.push(("3", "Preview again to return to the saved result"));
            items.push(("2", "Choose agent and cloud"));
        }
        SetupPhase::ReviewRequired
            if state.configured && state.plan.is_none() && state.recovery_origin.is_none() =>
        {
            items.push(("3", "Preview configuration"));
            items.push(("2", "Choose agent and cloud"));
        }
        _ if state.recovery_origin.is_some() => {
            if state.plan.is_some() {
                items.push(("5", "Apply reviewed plan"));
                items.push(("10", "Preview CIMD recovery again"));
            } else {
                items.push(("10", "Preview CIMD recovery"));
            }
            items.push(("2", "Choose agent and cloud"));
        }
        _ if state.plan_needs_apply() => {
            items.push(("5", "Apply reviewed plan"));
            match state.plan.as_ref().map(|p| p.operation) {
                Some(PlanOperation::Authenticate) => items.push(("4", "Preview login again")),
                Some(PlanOperation::Recover) => items.push(("10", "Preview CIMD recovery again")),
                _ => items.push(("3", "Preview configuration again")),
            }
            if state.phase == SetupPhase::AuthenticationRequired {
                items.push(("7", "Import saved host report"));
            }
            if has_handoff {
                items.push(("h", "Show full agent handoff"));
            }
            items.push(("2", "Choose agent and cloud"));
        }
        SetupPhase::AuthenticationRequired => {
            items.push(("4", "Preview login"));
            items.push(("6", "Confirm sign-in"));
            items.push(("7", "Import saved host report"));
            if has_handoff {
                items.push(("h", "Show full agent handoff"));
            }
        }
        SetupPhase::Authenticated => {
            items.push(("7", "Import saved host report"));
            if has_handoff {
                items.push(("h", "Show full agent handoff"));
            }
            items.push(("2", "Choose agent and cloud"));
        }
        SetupPhase::Selected | SetupPhase::ReviewRequired | SetupPhase::Cancelled => {
            if state.selection.is_none() {
                items.push(("2", "Choose agent and cloud"));
                items.push(("1", "Detect installed clients"));
            } else if state.configured {
                items.push(("4", "Preview login"));
                items.push(("6", "Confirm sign-in"));
                items.push(("7", "Import saved host report"));
                if has_handoff {
                    items.push(("h", "Show full agent handoff"));
                }
            } else {
                items.push(("3", "Preview configuration"));
                items.push(("2", "Choose agent and cloud"));
                items.push(("1", "Detect installed clients"));
            }
        }
        SetupPhase::AdvancedPending => {
            items.push((
                "2",
                "Choose agent and cloud (switch to host-managed when ready)",
            ));
        }
    }
    items
}
fn format_interactive_screen(
    state: &SetupState,
    result: &SetupResult,
    connections: &str,
) -> String {
    let mut out = String::new();
    match &state.selection {
        Some(selection) => out.push_str(&format!(
            "Setup  /  {}  ({})\n",
            phase_heading(state),
            selection_summary(selection)
        )),
        None => out.push_str(&format!("Setup  /  {}\n", phase_heading(state))),
    }
    out.push_str(connections);
    out.push('\n');
    if let Some(notice) = &state.last_notice {
        out.push_str(&format!("\nNote: {notice}\n"));
    }
    if let Some(plan) = &state.plan {
        out.push_str(&format_plan_preview(plan));
        if state.phase != SetupPhase::CommandPending && !state.plan_needs_apply() {
            out.push_str("\nThis plan changes nothing. There is nothing to apply.\n");
        }
    }
    if state.phase == SetupPhase::New {
        out.push('\n');
    } else {
        out.push_str(&format!("\n{}\n\n", interactive_phase_hint(state)));
    }
    for (key, label) in interactive_menu_items(state, result.handoff.is_some()) {
        out.push_str(&format!("{key:>3}  {label}\n"));
    }
    out.push_str("  k  Set up the CrowdStrike API (optional - recommended)\n");
    let quit_label = if state.phase == SetupPhase::ToolDiscoveryVerified {
        "Quit (done)"
    } else {
        "Quit (saved)"
    };
    out.push_str(&format!(
        "  a  More actions    ?  Help    q  {quit_label}\n"
    ));
    out
}
fn format_interactive_help(state: &SetupState, result: &SetupResult) -> String {
    let mut out = String::from(
        "\nSetup help\nYour agent handles sign-in. Check the OAuth identity. There is no DCR fallback.\n",
    );
    for action in &result.next_actions {
        out.push_str(&format!("- {action}\n"));
    }
    if !state.clients.is_empty() {
        out.push_str(&format!(
            "- Detected local clients: {}\n",
            detected_clients_summary(&state.clients)
        ));
    }
    out.push_str(
        "- Press k for the default inventory. For another inventory, run cqlmatic env inventory --setup-key --state FILE in your own terminal. Save securely, use once, or choose Later.\n",
    );
    out.push_str(
        "- Shortcuts: numeric steps 1-10 remain active; a shows all actions, h shows the full agent handoff when ready, Enter refreshes, q or 8 quits with progress saved.\n",
    );
    out.push_str("- Guide: https://docs.cqlmatic.dev/setup/\n");
    out
}
fn format_interactive_advanced(state: &SetupState, has_handoff: bool) -> String {
    let mut out = String::from(concat!(
        "\nAll setup actions (existing numeric shortcuts stay active):\n",
        "  1  Detect installed native clients\n",
        "  2  Choose agent and cloud\n",
        "  3  Preview configuration\n",
        "  4  Preview login\n",
        "  5  Apply reviewed plan\n",
        "  6  Confirm sign-in\n",
        "  7  Import saved host report\n",
        "  8  Quit (progress saved; same as q)\n",
        "  k  Set up the CrowdStrike API for the default inventory\n",
        "  9  Acknowledge inspected pending command\n",
        " 10  Preview CIMD recovery\n",
    ));
    if has_handoff {
        out.push_str("  h  Show full agent handoff\n");
    } else {
        out.push_str("  h  Show full agent handoff (available after configuration or host-managed selection)\n");
    }
    out.push_str("  ?  Help and full phase notes\n");
    if state
        .selection
        .as_ref()
        .is_some_and(|s| matches!(s.registration, RegistrationMode::ApiClient { .. }))
    {
        out.push_str(
            "Note: service setup is pending; only 2 (switch to host-managed) and 8/q apply.\n",
        );
    } else if state.selection.as_ref().is_some_and(|s| s.host_managed()) {
        out.push_str(
            "Note: host-managed selection; steps 3-6, 9, and 10 apply only to native-configured clients.\n",
        );
    }
    out
}
fn format_interactive_handoff(result: &SetupResult) -> String {
    if let Some(handoff) = &result.handoff {
        format!("\nReady-to-send host agent handoff:\n{handoff}\n")
    } else {
        "\nNo agent handoff is ready yet. Complete the current step first (or type ? for details).\n"
            .into()
    }
}
fn banner_uses_color(terminal: bool, term: Option<&str>, no_color: bool) -> bool {
    crate::terminal::uses_color(terminal, term, no_color)
}
fn write_setup_banner(output: &mut impl Write, color: bool) -> Result<(), Diagnostic> {
    (if color {
        write!(output, "\x1b[31m{SETUP_WORDMARK}\x1b[0m")
    } else {
        write!(output, "{SETUP_WORDMARK}")
    })
    .and_then(|()| writeln!(output, "CQLmatic v{}\n", env!("CARGO_PKG_VERSION")))
    .map_err(|_| err("SETUP_OUTPUT", "Cannot write setup banner."))
}
fn fatal_interactive_error(code: &str) -> bool {
    matches!(
        code,
        "SETUP_STATE"
            | "SETUP_STATE_INTEGRITY"
            | "SETUP_PLAN_INTEGRITY"
            | "SETUP_STATE_SAVE"
            | "SETUP_SERIALIZATION"
            | "SETUP_OUTPUT"
            | "SETUP_INPUT"
    )
}
fn interactive_action(
    state_path: &Path,
    action: SetupAction,
) -> Result<Option<SetupState>, Diagnostic> {
    let mut action_error = None;
    let state = with_state(state_path, |state, runner, writer| {
        match perform(state, action, state_path, runner, writer, true) {
            Err(diagnostic) if !fatal_interactive_error(&diagnostic.code) => {
                action_error = Some(diagnostic);
                Ok(())
            }
            result => result,
        }
    })?;
    if let Some(diagnostic) = action_error {
        writeln!(
            io::stderr().lock(),
            "{}: {}",
            diagnostic.code,
            diagnostic.message
        )
        .map_err(|_| err("SETUP_OUTPUT", "Cannot write setup action error."))?;
        Ok(None)
    } else {
        Ok(Some(state))
    }
}
fn interactive_registration_preflight(
    state: &mut SetupState,
    client: ClientKind,
    mode: &str,
    runner: &mut impl Runner,
) -> Result<(), Diagnostic> {
    if !client.needs_executable() || !matches!(mode, "cimd" | "manual") {
        return Ok(());
    }
    if state.phase == SetupPhase::CommandPending {
        return Err(err(
            "SETUP_PENDING",
            "Inspect and acknowledge the pending native command before changing selection.",
        ));
    }
    let clients = runner.detect(Some(client))?;
    let observation = clients.iter().find(|c| c.client == client).ok_or_else(|| err(
        "SETUP_INSTALL", format!("Install {} from {}, then choose this registration again. No installer is run automatically. Choose host-managed only for a server already configured in the client.", client.label(), client.install_url().unwrap_or("its official site"))
    ))?;
    if !observation.supports_http
        || (mode == "cimd" && !observation.supports_cimd)
        || (mode == "manual" && !observation.supports_manual)
    {
        return Err(err(
            "SETUP_CAPABILITY",
            "The installed client does not advertise the selected HTTP MCP registration flow. Update it and choose again, select another supported registration, or use host-managed for an already configured server. No Falcon registration work or native configuration change is needed for this unsupported choice; no DCR fallback is attempted.",
        ));
    }
    state.clients.retain(|c| c.client != client);
    state.clients.extend(clients);
    Ok(())
}

fn interactive(state_path: &Path, connections: &str) -> Result<i32, Diagnostic> {
    write_setup_banner(
        &mut io::stdout().lock(),
        banner_uses_color(
            io::stdout().is_terminal(),
            env::var("TERM").ok().as_deref(),
            env::var_os("NO_COLOR").is_some(),
        ),
    )?;
    let rx = TerminalInput::new();
    let mut show_screen = true;
    loop {
        let state = load_state(state_path)?;
        let result = setup::result_with_connections(state.clone(), None, connections);
        if show_screen {
            let connections = crate::inventory_cli::connections::ParserAccess::read(None)
                .with_setup(Some(&state));
            write!(
                io::stdout().lock(),
                "{}",
                format_interactive_screen(&state, &result, &connections)
            )
            .map_err(|_| err("SETUP_OUTPUT", "Cannot write setup screen."))?;
            emit_diagnostics(&result.diagnostics)?;
            show_screen = false;
        }
        let host_managed = state.selection.as_ref().is_some_and(|s| s.host_managed());
        let advanced_pending = state
            .selection
            .as_ref()
            .is_some_and(|s| matches!(s.registration, RegistrationMode::ApiClient { .. }));
        let Some(choice) = prompt(&rx, "> ")? else {
            return Ok(1);
        };
        let command = choice.to_ascii_lowercase();
        match command.as_str() {
            "" => {
                show_screen = true;
                continue;
            }
            "8" | "q" | "quit" => {
                return Ok(if state.phase == SetupPhase::ToolDiscoveryVerified {
                    0
                } else {
                    1
                });
            }
            "k" | "key" => {
                if let Err(error) = crate::inventory_cli::setup_default_parser_key() {
                    println!("{}", crate::human(&error.message));
                }
                show_screen = true;
                continue;
            }
            "?" | "help" => {
                write!(
                    io::stdout().lock(),
                    "{}",
                    format_interactive_help(&state, &result)
                )
                .map_err(|_| err("SETUP_OUTPUT", "Cannot write setup help."))?;
                continue;
            }
            "a" | "advanced" | "more" => {
                write!(
                    io::stdout().lock(),
                    "{}",
                    format_interactive_advanced(&state, result.handoff.is_some())
                )
                .map_err(|_| err("SETUP_OUTPUT", "Cannot write setup actions."))?;
                continue;
            }
            "h" | "handoff" => {
                write!(
                    io::stdout().lock(),
                    "{}",
                    format_interactive_handoff(&result)
                )
                .map_err(|_| err("SETUP_OUTPUT", "Cannot write setup handoff."))?;
                continue;
            }
            _ => {}
        }
        if advanced_pending && command != "2" {
            println!(
                "MCP service setup remains pending. Configure the service in the client's protected UI, then select host-managed with the same client, cloud and server name before importing a report."
            );
            continue;
        }
        if host_managed && matches!(command.as_str(), "3" | "4" | "5" | "6" | "9" | "10") {
            println!(
                "This agent uses its own MCP configuration and sign-in. Import a saved host tool-discovery report after configuring it."
            );
            continue;
        }
        let action = match command.as_str() {
            "1" => SetupAction::Detect {},
            "2" => {
                let Some(client) = prompt(
                    &rx,
                    "Agent [codex/vs-code/claude-code/copilot-cli/copilot-app/copilot-vscode/external]: ",
                )?
                else {
                    continue;
                };
                let client = match client.as_str() {
                    "codex" => ClientKind::Codex,
                    "vs-code" => ClientKind::VsCode,
                    "claude-code" => ClientKind::ClaudeCode,
                    "copilot-cli" | "copilot" | "gh copilot" => ClientKind::CopilotCli,
                    "copilot-app" => ClientKind::CopilotApp,
                    "copilot-vscode" => ClientKind::CopilotVscode,
                    "external" => ClientKind::External,
                    _ => {
                        println!("Choose one listed agent or external.");
                        continue;
                    }
                };
                let host_id = if client == ClientKind::External {
                    loop {
                        let Some(id) = prompt(&rx, "Host ID (1-64 ASCII letters/digits/_/-): ")?
                        else {
                            return Ok(1);
                        };
                        if setup::accepts_host_id(&id) {
                            break Some(id);
                        }
                        println!("Enter a host ID starting with an ASCII letter or digit.");
                    }
                } else {
                    None
                };
                let labels = Cloud::ALL.map(Cloud::label);
                let cloud_prompt = format!("Falcon cloud [{}]: ", labels.join("/"));
                let cloud = loop {
                    let Some(answer) = prompt(&rx, &cloud_prompt)? else {
                        return Ok(1);
                    };
                    let Some(region) = FalconCloud::parse_name(&answer) else {
                        println!("Choose a hosted cloud from {}.", labels.join(", "));
                        continue;
                    };
                    if let Some(hosted) = Cloud::ALL
                        .into_iter()
                        .find(|cloud| cloud.falcon_cloud() == region)
                    {
                        break hosted;
                    }
                    println!(
                        "CrowdStrike's hosted MCP server is unavailable in {}. Use cqlmatic env discover --execute with an API client, or connect your own MCP server and follow https://docs.cqlmatic.dev/environment/#mcp-discovery.",
                        region.label()
                    );
                };
                // Advice uses file inspection here. The client executable is needed only for
                // a native registration, after the mode has been chosen.
                let found = servers_at_endpoint(client, cloud, None, &mut NativeRunner);
                if let Some(advice) = found.message(client, cloud, None) {
                    println!("{advice}");
                }
                let mode = if !client.is_native() {
                    "host-managed".to_owned()
                } else {
                    println!(
                        "Already connected? Choose host-managed to keep your server.\nFor a new connection, choose a method below."
                    );
                    let modes: &[&str] = match client {
                        ClientKind::ClaudeCode => &["cimd", "host-managed", "api-client"],
                        ClientKind::CopilotCli
                        | ClientKind::CopilotApp
                        | ClientKind::CopilotVscode => &["manual", "host-managed", "api-client"],
                        _ => &["cimd", "manual", "host-managed", "api-client"],
                    };
                    for mode in modes {
                        let description = match *mode {
                            "manual" => "I have a registered MCP client ID.",
                            "cimd" => {
                                "Use the app’s metadata URL (recommended for a new connection)."
                            }
                            "host-managed" => "My agent manages the connection.",
                            _ => "I use a service plugin (separate from parser access).",
                        };
                        println!("  {mode:<13} {description}");
                    }
                    let Some(mode) = prompt(&rx, "Registration: ")? else {
                        continue;
                    };
                    if !modes.contains(&mode.as_str()) {
                        println!("Choose one of the listed registrations.");
                        continue;
                    }
                    mode
                };
                // Check local availability and the chosen adapter before asking for Falcon
                // registration work. Host-managed and service-plugin modes do not probe clients.
                let preflight = with_state(state_path, |s, runner, _| {
                    interactive_registration_preflight(s, client, &mode, runner)
                });
                if let Err(diagnostic) = preflight {
                    if fatal_interactive_error(&diagnostic.code) {
                        return Err(diagnostic);
                    }
                    println!("{}: {}", diagnostic.code, diagnostic.message);
                    continue;
                }
                let default = found.default_name(client, mode == "host-managed");
                let label = default.map_or_else(
                    || "Server name: ".to_owned(),
                    |name| format!("Server name [{name}]: "),
                );
                let server_name = loop {
                    let Some(answer) = prompt(&rx, &label)? else {
                        break None;
                    };
                    let name = if answer.is_empty() {
                        let Some(name) = default else {
                            println!(
                                "Enter a server name. The default name is unavailable for this selection."
                            );
                            continue;
                        };
                        name.to_owned()
                    } else {
                        answer
                    };
                    if setup::accepts_server_name(client, &name, mode == "host-managed") {
                        break Some(name);
                    }
                    println!(
                        "Use 1 to 64 ASCII letters, digits, underscores or hyphens, starting with a letter or digit."
                    );
                };
                let Some(server_name) = server_name else {
                    continue;
                };
                if mode != "api-client" {
                    println!(
                        "For user sign-in, choose the intended Falcon CID. Use a role that allows CrowdStrike MCP (prefer read-only) and a Falcon role that allows event searches in that CID."
                    );
                }
                let registration = match mode.as_str() {
                    "host-managed" => {
                        println!(
                            "Your server stays unchanged. Sign in through your agent and import its report."
                        );
                        RegistrationMode::HostManaged {}
                    }
                    "cimd" => {
                        let url = if client == ClientKind::ClaudeCode {
                            "https://claude.ai/oauth/claude-code-client-metadata".into()
                        } else if client == ClientKind::VsCode {
                            "https://vscode.dev/oauth/client-metadata.json".into()
                        } else {
                            println!(
                                "If you already have a sign-in request, read its client_id locally. Keep the request, codes and tokens private. Press Enter if you need to sign in for the first time."
                            );
                            let Some(url) = prompt(
                                &rx,
                                "Exact current Codex metadata URL (Enter for first sign-in): ",
                            )?
                            else {
                                continue;
                            };
                            if url.is_empty() {
                                let args = setup::codex_add_args(&server_name, cloud, None);
                                println!(
                                    "Run this command in your terminal and complete consent in Codex.\n  codex {}\nThen choose host-managed in setup with the same cloud and server name ('{server_name}').",
                                    args.join(" ")
                                );
                                continue;
                            }
                            url
                        };
                        println!(
                            "Metadata identity: {url}\nCanonical endpoint: {}\nCrowdStrike decides which applications may use CIMD. Claude Code, Codex and VS Code sign in this way without registering a client in Falcon.",
                            cloud.endpoint()
                        );
                        RegistrationMode::Cimd {
                            metadata_url: url,
                            allowlist_confirmed: true,
                        }
                    }
                    "manual" => {
                        println!(
                            "Before asking a Falcon administrator to register a manual client, inspect the installed client's MCP OAuth help/settings and current documentation for its exact redirect_uri. If necessary, inspect the redirect_uri in its authorization request privately; never share tokens or authorization codes. Loopback ports can vary: confirm whether the client can pin its callback and whether Falcon accepts that behavior. If the exact URI cannot be established, stop or choose a supported CIMD/host-managed flow; do not invent a callback. Then register that URI in Falcon MCP Client Management. Enter only the generated client ID here; optional secrets belong solely in the native client's protected UI. Setup records the expected callback but cannot set it for every host."
                        );
                        let Some(client_id) = prompt(&rx, "Generated manual MCP client ID: ")?
                        else {
                            continue;
                        };
                        let Some(callback_url) = prompt(&rx, "Exact native-client callback URI: ")?
                        else {
                            continue;
                        };
                        RegistrationMode::Manual {
                            client_id,
                            callback_url,
                        }
                    }
                    "api-client" => {
                        println!(
                            "Advanced service mode requires a native client's approved service plugin and a role or scope that may start searches. Confirm support before obtaining credentials. Store credentials through its protected UI. This wizard records only a file reference, does not open it, and leaves service setup pending. After configuration and sign-in, choose agent/cloud again and select host-managed with the same client, cloud and server name before importing discovery."
                        );
                        let Some(credentials_file) =
                            prompt(&rx, "Absolute protected credential-file reference: ")?
                        else {
                            continue;
                        };
                        RegistrationMode::ApiClient { credentials_file }
                    }
                    _ => unreachable!("Selected a listed registration mode"),
                };
                SetupAction::Select {
                    selection: Selection {
                        client,
                        host_id,
                        cloud,
                        server_name,
                        registration,
                    },
                }
            }
            "3" => SetupAction::Preview {
                operation: PlanOperation::Configure,
            },
            "4" => SetupAction::Preview {
                operation: PlanOperation::Authenticate,
            },
            "10" => SetupAction::Preview {
                operation: PlanOperation::Recover,
            },
            "5" => {
                let Some(plan) = &state.plan else {
                    println!("Preview a plan first.");
                    continue;
                };
                if !state.plan_needs_apply() {
                    println!("This plan changes nothing. There is nothing to apply.");
                    continue;
                }
                println!(
                    "Review the displayed exact executable, argv, config target and backup path before continuing."
                );
                let Some(hash) = prompt(
                    &rx,
                    "Paste the displayed confirmation SHA256 to apply (blank cancels): ",
                )?
                else {
                    continue;
                };
                if hash.is_empty() {
                    continue;
                }
                if hash != plan.confirmation_sha256 {
                    println!("Confirmation does not match; no command ran.");
                    continue;
                }
                SetupAction::Apply {
                    confirmation_sha256: hash,
                }
            }
            "6" => SetupAction::ConfirmAuthentication {},
            "7" => {
                let file = loop {
                    let Some(answer) = prompt(&rx, "Saved HostToolDiscovery JSON file: ")? else {
                        return Ok(1);
                    };
                    if answer.is_empty() {
                        break None;
                    }
                    match crate::terminal::file_answer(&answer) {
                        Ok(file) => match file.into_os_string().into_string() {
                            Ok(file) => break Some(file),
                            Err(_) => {
                                println!("Use a file path that can be represented as Unicode.")
                            }
                        },
                        Err(error) => println!("{}", crate::human(&error.to_string())),
                    }
                };
                let Some(file) = file else { continue };
                SetupAction::ImportDiscovery { file }
            }
            "9" => {
                println!(
                    "Inspect the native client's current configuration and authentication UI first. The previous command may have partially changed them. This acknowledges your review; it does not retry or restore configuration."
                );
                let Some(hash) = prompt(
                    &rx,
                    "Paste the pending plan's confirmation SHA256 after inspection: ",
                )?
                else {
                    continue;
                };
                SetupAction::AcknowledgePending {
                    confirmation_sha256: hash,
                }
            }
            _ => {
                println!(
                    "Choose a listed step, or type a for all actions, ? for help, or q to quit."
                );
                continue;
            }
        };
        let is_detect = matches!(action, SetupAction::Detect {});
        if let Some(updated) = interactive_action(state_path, action)? {
            if is_detect {
                if updated.clients.is_empty() {
                    println!("No supported local client executables found on PATH.\n");
                } else {
                    println!(
                        "Detected local clients: {}\n",
                        detected_clients_summary(&updated.clients)
                    );
                }
            } else {
                println!();
            }
            show_screen = true;
        }
    }
}
fn prompt(rx: &TerminalInput, label: &str) -> Result<Option<String>, Diagnostic> {
    print!("{label}");
    io::stdout()
        .flush()
        .map_err(|_| err("SETUP_OUTPUT", "Cannot write prompt."))?;
    match rx.read() {
        Ok(answer) => Ok(answer),
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(None),
        Err(_) => Err(err("SETUP_INPUT", "Cannot read terminal input.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    #[test]
    fn handoff_quotes_ordinary_and_powershell_sensitive_windows_paths() {
        for (path, quoted) in [
            (
                r"C:\user's config\state.json",
                r#""C:\user's config\state.json""#,
            ),
            (
                r"C:\$folder's config\state.json",
                r"'C:\$folder''s config\state.json'",
            ),
            (r"C:\folder`name\state.json", r"'C:\folder`name\state.json'"),
        ] {
            assert_eq!(
                connections_command(Some(Path::new(path)), true),
                format!("cqlmatic status --connections --setup-state {quoted}"),
            );
        }
    }

    #[test]
    fn setup_banner_is_compact_ascii_with_plain_version() {
        let mut plain = Vec::new();
        write_setup_banner(&mut plain, false).unwrap();
        let plain = String::from_utf8(plain).unwrap();
        assert!(plain.is_ascii());
        assert!(plain.lines().all(|line| line.len() <= 78));
        assert_eq!(SETUP_WORDMARK.lines().count(), 5);
        assert_eq!(
            plain,
            format!(
                "{SETUP_WORDMARK}CQLmatic v{}\n\n",
                env!("CARGO_PKG_VERSION")
            )
        );
        assert!(!plain.contains('\x1b'));
        let mut colored = Vec::new();
        write_setup_banner(&mut colored, true).unwrap();
        assert_eq!(
            String::from_utf8(colored).unwrap(),
            format!(
                "\x1b[31m{SETUP_WORDMARK}\x1b[0mCQLmatic v{}\n\n",
                env!("CARGO_PKG_VERSION")
            )
        );
    }

    #[test]
    fn setup_banner_color_requires_known_terminal_and_no_opt_out() {
        for term in [None, Some(""), Some("dumb"), Some("unknown")] {
            assert!(!banner_uses_color(true, term, false));
        }
        assert!(!banner_uses_color(false, Some("xterm-256color"), false));
        assert!(!banner_uses_color(true, Some("xterm-256color"), true));
        assert_eq!(
            banner_uses_color(true, Some("xterm-256color"), false),
            cfg!(not(windows))
        );
    }

    #[test]
    fn setup_banner_reports_wordmark_and_version_write_errors() {
        struct FailingWriter(usize);
        impl Write for FailingWriter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "synthetic failure",
                    ));
                }
                let written = bytes.len().min(self.0);
                self.0 -= written;
                Ok(written)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        for available in [0, SETUP_WORDMARK.len()] {
            let diagnostic = write_setup_banner(&mut FailingWriter(available), false).unwrap_err();
            assert_eq!(diagnostic.code, "SETUP_OUTPUT");
        }
    }

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = env::temp_dir().join(format!(
                "cqlmatic-setup-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, AtomicOrdering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct ProbeRunner {
        failing_program: Option<PathBuf>,
        calls: Vec<String>,
    }
    impl Runner for ProbeRunner {
        fn run(&mut self, command: &NativeCommand) -> Result<CommandOutput, Diagnostic> {
            self.calls.push(command.program.clone());
            if self.failing_program.as_deref() == Some(Path::new(&command.program)) {
                return Err(err("SETUP_PROBE", "Synthetic capability probe failure."));
            }
            Ok(CommandOutput {
                success: true,
                stdout: if command.args == ["--version"] {
                    b"2.2.0\n".to_vec()
                } else {
                    b"--url --add-mcp --transport http --scope --oauth-client-registration cimd --oauth-client-id".to_vec()
                },
            })
        }
        fn detect(&mut self, _: Option<ClientKind>) -> Result<Vec<ClientObservation>, Diagnostic> {
            unreachable!("Probe tests supply synthetic executable paths directly")
        }
        fn config_path(&self, _: ClientKind) -> Result<PathBuf, Diagnostic> {
            unreachable!("Capability detection must not inspect configuration")
        }
    }
    #[test]
    fn setup_detect_streams_executable_larger_than_256_mib() {
        let temp = Temp::new();
        let path = temp.0.join("synthetic-large-client");
        fs::File::create(&path)
            .unwrap()
            .set_len(256 * 1024 * 1024 + 1)
            .unwrap();
        let mut runner = ProbeRunner {
            failing_program: None,
            calls: Vec::new(),
        };
        let client = detect_client(&mut runner, ClientKind::ClaudeCode, &path).unwrap();
        assert_eq!(
            client.executable_sha256,
            "da6ce8755151acd05195db67ebce3ee0fb5f4012e71e821cc5750f3304eaf41e"
        );
        assert!(client.supports_cimd);
    }
    #[test]
    fn setup_executable_byte_budget_checks_metadata_and_stream_growth() {
        let temp = Temp::new();
        let path = temp.0.join("oversized-client");
        fs::File::create(&path)
            .unwrap()
            .set_len(MAX_EXECUTABLE_BYTES + 1)
            .unwrap();
        assert_eq!(
            open_executable(&path).unwrap_err().code,
            "SETUP_EXECUTABLE_SIZE"
        );
        let (digest, count) = hash_executable_bytes(&mut io::Cursor::new([0_u8; 32]), 32).unwrap();
        assert_eq!(count, 32);
        assert_eq!(digest, sha256_hex(&[0_u8; 32]));
        assert_eq!(
            hash_executable_bytes(&mut io::Cursor::new([0_u8; 33]), 32)
                .unwrap_err()
                .code,
            "SETUP_EXECUTABLE_SIZE"
        );
        assert_eq!(
            open_executable(&temp.0).unwrap_err().code,
            "SETUP_EXECUTABLE_CHANGED"
        );
    }
    #[cfg(unix)]
    #[test]
    fn setup_executable_fingerprint_rejects_growth_replacement_and_links() {
        use std::os::unix::fs::symlink;
        let temp = Temp::new();
        let path = temp.0.join("client");
        fs::write(&path, b"original").unwrap();
        let (file, before) = open_executable(&path).unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"grew")
            .unwrap();
        assert_eq!(
            hash_executable(&path, file, before).unwrap_err().code,
            "SETUP_EXECUTABLE_CHANGED"
        );
        fs::write(&path, b"original").unwrap();
        let (file, before) = open_executable(&path).unwrap();
        let replacement = temp.0.join("replacement");
        fs::write(&replacement, b"replaced").unwrap();
        fs::File::open(&replacement)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(before.modified))
            .unwrap();
        fs::rename(&replacement, &path).unwrap();
        assert_eq!(
            hash_executable(&path, file, before).unwrap_err().code,
            "SETUP_EXECUTABLE_CHANGED"
        );
        let linked = temp.0.join("linked");
        symlink(&path, &linked).unwrap();
        assert_eq!(
            open_executable(&linked).unwrap_err().code,
            "SETUP_EXECUTABLE_CHANGED"
        );
        // Where the open carries a no-follow flag, the open alone refuses the link.
        #[cfg(any(
            target_os = "macos",
            all(
                target_os = "linux",
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "aarch64",
                    target_arch = "arm"
                )
            )
        ))]
        assert!(executable_open_options().open(&linked).is_err());
        assert!(executable_open_options().open(&path).is_ok());
    }
    #[test]
    fn setup_detect_isolates_failing_clients_and_reports_selected_failure() {
        let temp = Temp::new();
        let codex = temp.0.join("codex");
        let code = temp.0.join("code");
        fs::write(&codex, b"synthetic codex").unwrap();
        fs::File::create(&code)
            .unwrap()
            .set_len(MAX_EXECUTABLE_BYTES + 1)
            .unwrap();
        let paths = |client| match client {
            ClientKind::Codex => Some(codex.clone()),
            ClientKind::VsCode => Some(code.clone()),
            _ => None,
        };
        let mut runner = ProbeRunner {
            failing_program: None,
            calls: Vec::new(),
        };
        let clients = detect_clients(&mut runner, None, paths).unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].client, ClientKind::Codex);
        runner.calls.clear();
        let diagnostic = detect_clients(&mut runner, Some(ClientKind::VsCode), paths).unwrap_err();
        assert_eq!(diagnostic.code, "SETUP_CLIENT_DETECT");
        assert!(diagnostic.message.contains(ClientKind::VsCode.label()));
        assert!(diagnostic.message.contains("SETUP_EXECUTABLE_SIZE"));
        assert!(runner.calls.is_empty());
        fs::write(&code, b"synthetic code").unwrap();
        runner.failing_program = Some(code.clone());
        assert_eq!(detect_clients(&mut runner, None, paths).unwrap().len(), 1);
        assert_eq!(
            detect_clients(&mut runner, Some(ClientKind::Codex), paths)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            detect_clients(&mut runner, Some(ClientKind::VsCode), paths)
                .unwrap_err()
                .code,
            "SETUP_CLIENT_DETECT"
        );
    }
    #[test]
    fn setup_interactive_action_errors_resume_but_invalid_state_is_fatal() {
        assert!(fatal_interactive_error("SETUP_PLAN_INTEGRITY"));
        assert!(!fatal_interactive_error("SETUP_DISCOVERY_INPUT"));
        let temp = Temp::new();
        let path = temp.0.join("private/state.json");
        let selection = Selection {
            client: ClientKind::External,
            host_id: Some("invalid host".into()),
            cloud: Cloud::Us1,
            server_name: "cs-mcp".into(),
            registration: RegistrationMode::HostManaged {},
        };
        assert!(
            interactive_action(&path, SetupAction::Select { selection })
                .unwrap()
                .is_none()
        );
        assert!(
            interactive_action(
                &path,
                SetupAction::ImportDiscovery {
                    file: temp.0.join("absent-report").to_string_lossy().into_owned()
                }
            )
            .unwrap()
            .is_none()
        );
        assert!(
            interactive_action(&path, SetupAction::Status {})
                .unwrap()
                .is_some()
        );
        let mut stored: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        stored["state_sha256"] = json!("0".repeat(64));
        fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
        assert_eq!(
            interactive_action(&path, SetupAction::Status {})
                .unwrap_err()
                .code,
            "SETUP_STATE_INTEGRITY"
        );
    }
    struct FakeRunner {
        config: PathBuf,
        state_path: PathBuf,
        observations: Vec<ClientObservation>,
        native_calls: usize,
        fail_after_mutation: bool,
        error_after_mutation: Option<&'static str>,
        mutate_on_login: bool,
        no_mutation: bool,
        saw_durable_pending: bool,
        commands: Vec<NativeCommand>,
        detection_scopes: Vec<Option<ClientKind>>,
    }
    impl Runner for FakeRunner {
        fn run(&mut self, command: &NativeCommand) -> Result<CommandOutput, Diagnostic> {
            if command.args == ["mcp", "list", "--json"] {
                let config: Value = if self.config.exists() {
                    serde_json::from_slice(&fs::read(&self.config).unwrap()).unwrap()
                } else {
                    json!({"servers": {}})
                };
                let entries: Vec<Value> = config["servers"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(name, entry)| {
                        json!({
                            "name": name,
                            "enabled": entry.get("enabled").cloned().unwrap_or(json!(true)),
                            "transport": {
                                "type": entry.get("type").cloned().unwrap_or(json!("streamable_http")),
                                "url": entry["url"],
                                "http_headers": entry.get("http_headers").or_else(|| entry.get("headers")),
                                "bearer_token_env_var": entry.get("bearer_token_env_var"),
                                "env_http_headers": entry.get("env_http_headers"),
                                "http_headers_helper": entry.get("http_headers_helper")
                            }
                        })
                    })
                    .collect();
                return Ok(CommandOutput {
                    success: true,
                    stdout: serde_json::to_vec(&entries).unwrap(),
                });
            }
            let claude = command
                .args
                .starts_with(&["mcp".into(), "add".into(), "--scope".into()]);
            let codex = command.args.starts_with(&["mcp".into(), "add".into()]) && !claude;
            let login = command.args.starts_with(&["mcp".into(), "login".into()]);
            if login {
                assert_eq!(
                    command.args,
                    [
                        "mcp",
                        "login",
                        "cs-mcp",
                        "--oauth-client-registration",
                        "cimd"
                    ]
                );
            } else if !codex && !claude {
                assert_eq!(command.args.first().map(String::as_str), Some("--add-mcp"));
            }
            self.native_calls += 1;
            self.commands.push(command.clone());
            self.saw_durable_pending =
                load_state(&self.state_path)?.phase == SetupPhase::CommandPending;
            if !self.no_mutation && !login {
                let mut value: Value = if self.config.exists() {
                    serde_json::from_slice(&fs::read(&self.config).unwrap()).unwrap()
                } else if claude {
                    json!({"mcpServers":{}})
                } else {
                    json!({"servers":{}})
                };
                let entry: Value = if claude {
                    assert_eq!(
                        &command.args[2..6],
                        ["--scope", "user", "--transport", "http"]
                    );
                    json!({"name":command.args[6],"type":"http","url":command.args[7]})
                } else if codex {
                    assert_eq!(command.args[3], "--url");
                    let mut entry = json!({
                        "name": command.args[2],
                        "type": "http",
                        "url": command.args[4]
                    });
                    if command.args[5] == "--oauth-client-id" {
                        entry["oauth"] = json!({"clientId": command.args[6]});
                    } else {
                        assert_eq!(&command.args[5..], ["--oauth-client-registration", "cimd"]);
                    }
                    entry
                } else {
                    serde_json::from_str(&command.args[1]).unwrap()
                };
                let name = entry["name"].as_str().unwrap().to_owned();
                let mut entry = entry.as_object().unwrap().clone();
                entry.remove("name");
                value[if claude { "mcpServers" } else { "servers" }][&name] = Value::Object(entry);
                fs::write(&self.config, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
            } else if login && self.mutate_on_login {
                let mut value: Value =
                    serde_json::from_slice(&fs::read(&self.config).unwrap()).unwrap();
                value["changed_during_login"] = json!(true);
                fs::write(&self.config, serde_json::to_vec(&value).unwrap()).unwrap();
            }
            if let Some(code) = self.error_after_mutation {
                return Err(err(code, "Synthetic interrupted native command."));
            }
            Ok(CommandOutput {
                success: !self.fail_after_mutation,
                stdout: b"synthetic-sensitive-native-output-never-persist".to_vec(),
            })
        }
        fn detect(
            &mut self,
            selected: Option<ClientKind>,
        ) -> Result<Vec<ClientObservation>, Diagnostic> {
            self.detection_scopes.push(selected);
            Ok(self
                .observations
                .iter()
                .filter(|observation| selected.is_none_or(|client| observation.client == client))
                .cloned()
                .collect())
        }
        fn config_path(&self, client: ClientKind) -> Result<PathBuf, Diagnostic> {
            assert!(
                client.is_native(),
                "host-managed setup must not inspect native config"
            );
            Ok(self.config.clone())
        }
    }
    struct Harness {
        _temp: Temp,
        path: PathBuf,
        state: SetupState,
        runner: FakeRunner,
    }
    impl Harness {
        fn new() -> Self {
            let temp = Temp::new();
            let directory = temp.0.join("private");
            protect_directory(&directory).unwrap();
            let path = directory.join("state.json");
            let config = temp.0.join("synthetic-mcp.json");
            let executable = temp.0.join("synthetic-client.exe");
            fs::write(&executable, b"synthetic; never executed").unwrap();
            let client = ClientObservation {
                client: ClientKind::VsCode,
                executable: executable.to_string_lossy().into_owned(),
                executable_sha256: sha256_hex(b"synthetic; never executed"),
                version: "synthetic 1".into(),
                supports_http: true,
                supports_cimd: true,
                supports_manual: true,
                supports_login: false,
                capability_sha256: sha256_hex(b"synthetic capability"),
            };
            let mut state = SetupState {
                clients: vec![client.clone()],
                ..SetupState::default()
            };
            state
                .select(Selection {
                    client: ClientKind::VsCode,
                    host_id: None,
                    cloud: Cloud::Us1,
                    server_name: "cs-mcp".into(),
                    registration: RegistrationMode::Cimd {
                        metadata_url: "https://vscode.dev/oauth/client-metadata.json".into(),
                        allowlist_confirmed: true,
                    },
                })
                .unwrap();
            let runner = FakeRunner {
                config,
                state_path: path.clone(),
                observations: vec![client],
                native_calls: 0,
                fail_after_mutation: false,
                error_after_mutation: None,
                mutate_on_login: false,
                no_mutation: false,
                saw_durable_pending: false,
                commands: Vec::new(),
                detection_scopes: Vec::new(),
            };
            Self {
                _temp: temp,
                path,
                state,
                runner,
            }
        }
        fn codex(registration: RegistrationMode) -> Self {
            let mut h = Self::new();
            h.state.clients[0].client = ClientKind::Codex;
            h.state.clients[0].supports_login = true;
            h.runner.observations = h.state.clients.clone();
            h.state
                .select(Selection {
                    client: ClientKind::Codex,
                    host_id: None,
                    cloud: Cloud::Us1,
                    server_name: "cs-mcp".into(),
                    registration,
                })
                .unwrap();
            h
        }
        fn claude() -> Self {
            let mut h = Self::new();
            h.state.clients[0].client = ClientKind::ClaudeCode;
            h.runner.observations = h.state.clients.clone();
            h.state
                .select(Selection {
                    client: ClientKind::ClaudeCode,
                    host_id: None,
                    cloud: Cloud::Us1,
                    server_name: "cs-mcp".into(),
                    registration: RegistrationMode::Cimd {
                        metadata_url: "https://claude.ai/oauth/claude-code-client-metadata".into(),
                        allowlist_confirmed: true,
                    },
                })
                .unwrap();
            h
        }
        fn copilot(client: ClientKind) -> Self {
            let mut h = Self::new();
            h.runner.observations.clear();
            h.state.clients.clear();
            h.state
                .select(Selection {
                    client,
                    host_id: None,
                    cloud: Cloud::Us1,
                    server_name: "cs-mcp".into(),
                    registration: manual_registration("synthetic-copilot-id"),
                })
                .unwrap();
            h
        }
        fn action(&mut self, action: SetupAction) -> Result<(), Diagnostic> {
            let writer = storage::Writer::acquire(&self.path)?;
            let result = perform(
                &mut self.state,
                action,
                &self.path,
                &mut self.runner,
                &writer,
                false,
            );
            save_state(&writer, &self.state)?;
            result
        }
        fn preview(&mut self) -> String {
            self.preview_operation(PlanOperation::Configure)
        }
        fn preview_operation(&mut self, operation: PlanOperation) -> String {
            self.action(SetupAction::Preview { operation }).unwrap();
            self.state
                .plan
                .as_ref()
                .unwrap()
                .confirmation_sha256
                .clone()
        }
        fn acknowledge(&mut self) -> Result<(), Diagnostic> {
            self.action(SetupAction::AcknowledgePending {
                confirmation_sha256: self
                    .state
                    .plan
                    .as_ref()
                    .unwrap()
                    .confirmation_sha256
                    .clone(),
            })
        }
        fn apply(&mut self, hash: String) -> Result<(), Diagnostic> {
            self.action(SetupAction::Apply {
                confirmation_sha256: hash,
            })
        }
        fn apply_in_terminal(&mut self, hash: String) -> Result<(), Diagnostic> {
            let writer = storage::Writer::acquire(&self.path)?;
            let result = perform(
                &mut self.state,
                SetupAction::Apply {
                    confirmation_sha256: hash,
                },
                &self.path,
                &mut self.runner,
                &writer,
                true,
            );
            save_state(&writer, &self.state)?;
            result
        }
    }
    fn manual_registration(client_id: &str) -> RegistrationMode {
        RegistrationMode::Manual {
            client_id: client_id.into(),
            callback_url: "http://127.0.0.1:1234/callback".into(),
        }
    }
    fn codex_cimd_registration() -> RegistrationMode {
        RegistrationMode::Cimd {
            metadata_url: "https://chatgpt.com/oauth/codex/synthetic/client.json".into(),
            allowlist_confirmed: true,
        }
    }
    fn interrupted_codex_add(code: &'static str) -> Harness {
        let mut h = Harness::codex(codex_cimd_registration());
        let hash = h.preview();
        h.runner.error_after_mutation = Some(code);
        assert_eq!(h.apply_in_terminal(hash).unwrap_err().code, code);
        assert_eq!(h.state.phase, SetupPhase::CommandPending);
        assert!(h.runner.config.exists());
        assert!(!registration_receipt_path(&h.path).unwrap().exists());
        h.runner.error_after_mutation = None;
        h
    }
    fn codex_discovery_file(h: &Harness) -> String {
        let path = h._temp.0.join("synthetic-discovery.json");
        fs::write(
            &path,
            serde_json::to_vec(&HostToolDiscovery {
                schema_version: SCHEMA_VERSION,
                client: ClientKind::Codex,
                host_id: None,
                server_name: "cs-mcp".into(),
                endpoint: Cloud::Us1.endpoint().into(),
                authenticated: true,
                effective_oauth_client_id: None,
                effective_config_source: None,
                tools: vec![DiscoveryTool {
                    name: SEARCH_TOOL.into(),
                    available: true,
                }],
            })
            .unwrap(),
        )
        .unwrap();
        path.to_string_lossy().into_owned()
    }
    #[test]
    fn setup_codex_interrupted_add_recovers_only_through_fresh_reviewed_cimd_login() {
        for code in ["SETUP_TIMEOUT", "SETUP_NATIVE_WAIT"] {
            let mut h = interrupted_codex_add(code);
            let original = h.state.plan.clone().unwrap();
            assert_eq!(original.baseline.server, ExistingServer::Absent);
            assert!(original.baseline.sha256.is_none());
            let before = fs::read(&h.runner.config).unwrap();
            let stored = fs::read_to_string(&h.path).unwrap();
            assert!(!stored.contains("recovery_origin"));
            h.state = load_state(&h.path).unwrap();
            assert_eq!(
                h.state.plan.as_ref().unwrap().confirmation_sha256,
                original.confirmation_sha256
            );
            assert_eq!(
                h.action(SetupAction::ImportDiscovery {
                    file: h
                        ._temp
                        .0
                        .join("absent-report")
                        .to_string_lossy()
                        .into_owned()
                })
                .unwrap_err()
                .code,
                "SETUP_NOT_CONFIGURED"
            );
            assert_eq!(
                h.apply_in_terminal(original.confirmation_sha256.clone())
                    .unwrap_err()
                    .code,
                "SETUP_PENDING"
            );
            h.acknowledge().unwrap();
            assert_eq!(h.state.recovery_origin.as_ref(), Some(&original));
            assert!(!h.state.configured);
            assert_eq!(h.runner.native_calls, 1);
            assert_eq!(fs::read(&h.runner.config).unwrap(), before);
            assert_eq!(
                h.action(SetupAction::ImportDiscovery {
                    file: codex_discovery_file(&h)
                })
                .unwrap_err()
                .code,
                "SETUP_NOT_CONFIGURED"
            );
            let hash = h.preview_operation(PlanOperation::Recover);
            let recovery = h.state.plan.clone().unwrap();
            assert_eq!(recovery.commands.len(), 1);
            assert_eq!(
                recovery.commands[0].args,
                [
                    "mcp",
                    "login",
                    "cs-mcp",
                    "--oauth-client-registration",
                    "cimd"
                ]
            );
            assert!(recovery.commands[0].interactive);
            assert_eq!(recovery.commands[0].timeout_seconds, 300);
            assert!(recovery.backup_path.is_none());
            assert_eq!(recovery.baseline.sha256, Some(sha256_hex(&before)));
            assert_eq!(
                h.apply_in_terminal(original.confirmation_sha256.clone())
                    .unwrap_err()
                    .code,
                "SETUP_CONFIRMATION"
            );
            assert_eq!(
                h.apply(hash.clone()).unwrap_err().code,
                "SETUP_INTERACTIVE_REQUIRED"
            );
            h.apply_in_terminal(hash).unwrap();
            assert_eq!(h.runner.native_calls, 2);
            assert_eq!(h.runner.commands[1], recovery.commands[0]);
            assert!(h.runner.saw_durable_pending);
            assert_eq!(fs::read(&h.runner.config).unwrap(), before);
            assert!(h.state.recovery_origin.is_none());
            assert!(h.state.configured);
            assert_eq!(h.state.phase, SetupPhase::AuthenticationRequired);
            assert_eq!(
                h.state.authentication_evidence,
                AuthenticationEvidence::None
            );
            assert!(h.state.discovery_sha256.is_none());
            let receipt: Value = serde_json::from_slice(
                &fs::read(registration_receipt_path(&h.path).unwrap()).unwrap(),
            )
            .unwrap();
            assert_eq!(receipt["provenance"], "reviewed-cimd-login");
            assert_eq!(
                receipt["commands_sha256"],
                registration_digest(&recovery.commands).unwrap()
            );
            assert_eq!(receipt["confirmation_sha256"], recovery.confirmation_sha256);
            let hash = h.preview();
            assert!(h.state.plan.as_ref().unwrap().commands.is_empty());
            h.apply(hash).unwrap();
            h.action(SetupAction::ImportDiscovery {
                file: codex_discovery_file(&h),
            })
            .unwrap();
            assert_eq!(h.state.phase, SetupPhase::ToolDiscoveryVerified);
            assert_eq!(h.runner.native_calls, 2);
        }
    }
    #[test]
    fn setup_codex_receipt_before_configured_save_restores_without_native_action() {
        for legacy_receipt in [false, true] {
            let mut h = Harness::codex(codex_cimd_registration());
            let hash = h.preview();
            let mut interrupted = h.state.clone();
            interrupted.phase = SetupPhase::CommandPending;
            h.apply_in_terminal(hash).unwrap();
            let receipt_path = registration_receipt_path(&h.path).unwrap();
            let mut receipt: Value =
                serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
            assert_eq!(receipt["provenance"], "reviewed-addition");
            if legacy_receipt {
                receipt.as_object_mut().unwrap().remove("provenance");
                fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
            }
            h.state = interrupted;
            assert!(!h.state.configured);
            assert!(h.state.configured_sha256.is_none());
            h.acknowledge().unwrap();
            assert!(h.state.configured);
            assert!(h.state.plan.is_none());
            assert!(h.state.recovery_origin.is_none());
            assert_eq!(h.state.phase, SetupPhase::AuthenticationRequired);
            assert_eq!(
                h.state.authentication_evidence,
                AuthenticationEvidence::None
            );
            assert_eq!(h.runner.native_calls, 1);
            h.action(SetupAction::ImportDiscovery {
                file: codex_discovery_file(&h),
            })
            .unwrap();
            assert_eq!(h.state.phase, SetupPhase::ToolDiscoveryVerified);
        }
    }
    #[test]
    fn setup_codex_authenticate_timeout_keeps_matching_prior_provenance() {
        let mut h = Harness::codex(codex_cimd_registration());
        let hash = h.preview();
        h.apply_in_terminal(hash).unwrap();
        let receipt = fs::read(registration_receipt_path(&h.path).unwrap()).unwrap();
        let hash = h.preview_operation(PlanOperation::Authenticate);
        h.runner.error_after_mutation = Some("SETUP_TIMEOUT");
        assert_eq!(h.apply_in_terminal(hash).unwrap_err().code, "SETUP_TIMEOUT");
        h.runner.error_after_mutation = None;
        h.acknowledge().unwrap();
        assert!(h.state.configured);
        assert!(h.state.recovery_origin.is_none());
        assert_eq!(h.state.phase, SetupPhase::AuthenticationRequired);
        assert_eq!(
            h.state.authentication_evidence,
            AuthenticationEvidence::None
        );
        assert_eq!(h.runner.native_calls, 2);
        assert_eq!(
            fs::read(registration_receipt_path(&h.path).unwrap()).unwrap(),
            receipt
        );
    }
    #[test]
    fn setup_codex_repeated_recovery_timeouts_preserve_original_origin_and_pending_hash() {
        let mut h = interrupted_codex_add("SETUP_TIMEOUT");
        let original = h.state.plan.clone().unwrap();
        h.acknowledge().unwrap();
        for _ in 0..3 {
            let hash = h.preview_operation(PlanOperation::Recover);
            h.runner.error_after_mutation = Some("SETUP_TIMEOUT");
            assert_eq!(
                h.apply_in_terminal(hash.clone()).unwrap_err().code,
                "SETUP_TIMEOUT"
            );
            assert_eq!(h.state.recovery_origin.as_ref(), Some(&original));
            assert_eq!(h.state.phase, SetupPhase::CommandPending);
            assert_eq!(h.state.plan.as_ref().unwrap().confirmation_sha256, hash);
            h.action(SetupAction::Cancel {}).unwrap();
            assert_eq!(h.state.phase, SetupPhase::CommandPending);
            assert_eq!(
                h.action(SetupAction::AcknowledgePending {
                    confirmation_sha256: original.confirmation_sha256.clone()
                })
                .unwrap_err()
                .code,
                "SETUP_CONFIRMATION"
            );
            h.runner.error_after_mutation = None;
            h.acknowledge().unwrap();
            assert_eq!(h.state.recovery_origin.as_ref(), Some(&original));
            assert_eq!(
                fs::read_to_string(&h.path)
                    .unwrap()
                    .matches("\"recovery_origin\"")
                    .count(),
                1
            );
        }
        let hash = h.preview_operation(PlanOperation::Recover);
        let mut interrupted = h.state.clone();
        interrupted.phase = SetupPhase::CommandPending;
        h.apply_in_terminal(hash).unwrap();
        h.state = interrupted;
        let calls = h.runner.native_calls;
        h.acknowledge().unwrap();
        assert!(h.state.configured);
        assert!(h.state.recovery_origin.is_none());
        assert_eq!(h.runner.native_calls, calls);
    }
    #[test]
    fn setup_codex_recovery_binds_fresh_client_config_and_derived_argv() {
        for change in ["client", "config", "path", "argv"] {
            let mut h = interrupted_codex_add("SETUP_TIMEOUT");
            h.acknowledge().unwrap();
            let mut hash = h.preview_operation(PlanOperation::Recover);
            let expected = match change {
                "client" => {
                    h.runner.observations[0].executable_sha256 = sha256_hex(b"updated executable");
                    "SETUP_CLIENT_CHANGED"
                }
                "config" => {
                    let mut config: Value =
                        serde_json::from_slice(&fs::read(&h.runner.config).unwrap()).unwrap();
                    config["unrelated_preference"] = json!(true);
                    fs::write(&h.runner.config, serde_json::to_vec(&config).unwrap()).unwrap();
                    "SETUP_BASELINE_CHANGED"
                }
                "path" => {
                    let next = h._temp.0.join("other-config.json");
                    fs::copy(&h.runner.config, &next).unwrap();
                    h.runner.config = next;
                    "SETUP_BASELINE_CHANGED"
                }
                "argv" => {
                    let plan = h.state.plan.as_mut().unwrap();
                    plan.commands[0].args = vec!["mcp".into(), "add".into(), "unreviewed".into()];
                    plan.confirmation_sha256 = plan.digest().unwrap();
                    hash = plan.confirmation_sha256.clone();
                    "SETUP_PLAN_INTEGRITY"
                }
                _ => unreachable!(),
            };
            assert_eq!(h.apply_in_terminal(hash).unwrap_err().code, expected);
            assert_eq!(h.runner.native_calls, 1);
            assert!(h.state.recovery_origin.is_some());
            if change == "path" {
                assert_eq!(
                    h.action(SetupAction::Preview {
                        operation: PlanOperation::Recover
                    })
                    .unwrap_err()
                    .code,
                    "SETUP_RECOVERY_BASELINE"
                );
            }
        }
    }
    #[test]
    fn setup_codex_recovery_rejects_other_auth_disabled_entries_and_post_login_drift() {
        for (key, value) in [
            ("enabled", json!(false)),
            ("type", json!("stdio")),
            ("headers", json!({"Authorization":"synthetic"})),
            ("bearer_token_env_var", json!("SYNTHETIC_TOKEN")),
            (
                "env_http_headers",
                json!({"Authorization":"SYNTHETIC_TOKEN"}),
            ),
            ("http_headers_helper", json!("synthetic-helper")),
        ] {
            let mut h = interrupted_codex_add("SETUP_TIMEOUT");
            h.acknowledge().unwrap();
            let mut config: Value =
                serde_json::from_slice(&fs::read(&h.runner.config).unwrap()).unwrap();
            config["servers"]["cs-mcp"][key] = value;
            fs::write(&h.runner.config, serde_json::to_vec(&config).unwrap()).unwrap();
            assert_eq!(
                h.action(SetupAction::Preview {
                    operation: PlanOperation::Recover
                })
                .unwrap_err()
                .code,
                "SETUP_COLLISION"
            );
            assert_eq!(h.runner.native_calls, 1);
        }
        let mut h = interrupted_codex_add("SETUP_TIMEOUT");
        h.acknowledge().unwrap();
        let original = h.state.recovery_origin.clone();
        let hash = h.preview_operation(PlanOperation::Recover);
        h.runner.mutate_on_login = true;
        assert_eq!(
            h.apply_in_terminal(hash).unwrap_err().code,
            "SETUP_POSTCONDITION"
        );
        assert_eq!(h.state.phase, SetupPhase::CommandPending);
        assert_eq!(h.state.recovery_origin, original);
        assert!(!h.state.configured);
        assert!(!registration_receipt_path(&h.path).unwrap().exists());
    }
    #[test]
    fn setup_codex_manual_preexisting_and_reselected_entries_cannot_gain_recovery_origin() {
        let mut h = Harness::codex(manual_registration("synthetic-id"));
        let hash = h.preview();
        h.runner.error_after_mutation = Some("SETUP_TIMEOUT");
        assert_eq!(h.apply_in_terminal(hash).unwrap_err().code, "SETUP_TIMEOUT");
        h.runner.error_after_mutation = None;
        h.acknowledge().unwrap();
        assert!(h.state.recovery_origin.is_none());
        assert_eq!(
            h.action(SetupAction::Preview {
                operation: PlanOperation::Recover
            })
            .unwrap_err()
            .code,
            "SETUP_RECOVERY_ORIGIN"
        );
        assert_eq!(h.runner.native_calls, 1);

        let mut h = Harness::codex(codex_cimd_registration());
        fs::write(
            &h.runner.config,
            serde_json::to_vec(
                &json!({"servers":{"cs-mcp":{"type":"http","url":Cloud::Us1.endpoint()}}}),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            h.action(SetupAction::Preview {
                operation: PlanOperation::Recover
            })
            .unwrap_err()
            .code,
            "SETUP_RECOVERY_ORIGIN"
        );
        assert_eq!(h.runner.native_calls, 0);

        let mut h = interrupted_codex_add("SETUP_TIMEOUT");
        h.acknowledge().unwrap();
        h.action(SetupAction::Cancel {}).unwrap();
        assert!(h.state.recovery_origin.is_some());
        let mut selection = h.state.selection.clone().unwrap();
        selection.cloud = Cloud::Us2;
        h.action(SetupAction::Select { selection }).unwrap();
        assert!(h.state.recovery_origin.is_none());
        assert_eq!(
            h.action(SetupAction::Preview {
                operation: PlanOperation::Recover
            })
            .unwrap_err()
            .code,
            "SETUP_RECOVERY_ORIGIN"
        );
    }
    #[test]
    fn setup_codex_pending_acknowledgement_and_recovery_reject_malformed_receipts() {
        let mut h = interrupted_codex_add("SETUP_TIMEOUT");
        let receipt = registration_receipt_path(&h.path).unwrap();
        storage::Writer::acquire(&receipt)
            .unwrap()
            .commit_bytes(b"{}", MAX_STATE_BYTES)
            .unwrap();
        assert_eq!(
            h.acknowledge().unwrap_err().code,
            "SETUP_REGISTRATION_RECEIPT"
        );
        assert_eq!(h.state.phase, SetupPhase::CommandPending);
        assert!(h.state.recovery_origin.is_none());
        assert_eq!(h.runner.native_calls, 1);
        fs::remove_file(&receipt).unwrap();
        h.acknowledge().unwrap();
        storage::Writer::acquire(&receipt)
            .unwrap()
            .commit_bytes(b"{\"provenance\":\"unreviewed\"}", MAX_STATE_BYTES)
            .unwrap();
        assert_eq!(
            h.action(SetupAction::Preview {
                operation: PlanOperation::Recover
            })
            .unwrap_err()
            .code,
            "SETUP_REGISTRATION_RECEIPT"
        );
        assert_eq!(h.runner.native_calls, 1);
    }
    #[test]
    fn setup_codex_preexisting_manual_registration_is_not_inferred_from_url() {
        for existing_id in [Some("synthetic-a"), Some("synthetic-b"), None] {
            let mut h = Harness::codex(manual_registration("synthetic-b"));
            let mut config = json!({"servers":{
                "cs-mcp":{"type":"http","url":Cloud::Us1.endpoint()},
                "unrelated":{"type":"http","url":"https://synthetic.example/mcp","headers":{"Authorization":"synthetic-secret"}}
            }});
            if let Some(client_id) = existing_id {
                config["servers"]["cs-mcp"]["oauth"] = json!({"clientId":client_id});
            }
            let original = serde_json::to_vec(&config).unwrap();
            fs::write(&h.runner.config, &original).unwrap();
            // Legacy configured state without provenance must also fail closed.
            h.state.configured = true;
            h.state.configured_sha256 = config_hash(&h.runner.config).unwrap();
            let diagnostic = h
                .action(SetupAction::Preview {
                    operation: PlanOperation::Configure,
                })
                .unwrap_err();
            assert_eq!(diagnostic.code, "SETUP_REGISTRATION_UNINSPECTABLE");
            assert!(diagnostic.message.contains("unused server name"));
            assert!(!diagnostic.message.contains("synthetic-secret"));
            assert_eq!(fs::read(&h.runner.config).unwrap(), original);
            assert_eq!(h.runner.native_calls, 0);
            assert!(h.state.plan.is_none());
            assert!(
                !fs::read_to_string(&h.path)
                    .unwrap()
                    .contains("synthetic-secret")
            );
        }
    }
    #[test]
    fn setup_codex_cimd_requires_capability_and_registration_provenance() {
        let mut h = Harness::codex(codex_cimd_registration());
        h.runner.observations[0].supports_cimd = false;
        assert_eq!(
            h.action(SetupAction::Preview {
                operation: PlanOperation::Configure,
            })
            .unwrap_err()
            .code,
            "SETUP_CAPABILITY"
        );
        assert_eq!(h.runner.native_calls, 0);
        assert!(!h.runner.config.exists());

        h.runner.observations[0].supports_cimd = true;
        fs::write(
            &h.runner.config,
            serde_json::to_vec(&json!({"servers":{
                "cs-mcp":{"type":"http","url":Cloud::Us1.endpoint()}
            }}))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            h.action(SetupAction::Preview {
                operation: PlanOperation::Configure,
            })
            .unwrap_err()
            .code,
            "SETUP_REGISTRATION_UNINSPECTABLE"
        );
        assert_eq!(h.runner.native_calls, 0);
    }
    #[test]
    fn setup_codex_fresh_add_receipt_allows_resume_and_bound_discovery() {
        for registration in [
            manual_registration("synthetic-b"),
            codex_cimd_registration(),
        ] {
            let mut h = Harness::codex(registration);
            let original = json!({"servers":{
                "unrelated":{"type":"http","url":"https://synthetic.example/mcp","headers":{"Authorization":"synthetic-secret"}}
            }});
            fs::write(&h.runner.config, serde_json::to_vec(&original).unwrap()).unwrap();
            let hash = h.preview();
            let reviewed = h.state.plan.as_ref().unwrap().commands.clone();
            h.apply_in_terminal(hash).unwrap();
            assert!(h.runner.saw_durable_pending);
            assert_eq!(h.runner.commands, reviewed);
            assert!(h.state.configured);
            assert_eq!(h.state.phase, SetupPhase::AuthenticationRequired);
            assert_eq!(
                h.state.authentication_evidence,
                AuthenticationEvidence::None
            );
            let receipt = registration_receipt_path(&h.path).unwrap();
            let stored = fs::read_to_string(receipt).unwrap();
            assert!(!stored.contains("synthetic-secret"));
            assert!(!stored.contains("synthetic-sensitive-native-output"));
            let config: Value =
                serde_json::from_slice(&fs::read(&h.runner.config).unwrap()).unwrap();
            assert_eq!(
                config["servers"]["unrelated"],
                original["servers"]["unrelated"]
            );
            h.state = load_state(&h.path).unwrap();
            let hash = h.preview();
            assert!(h.state.plan.as_ref().unwrap().commands.is_empty());
            h.apply(hash).unwrap();
            assert_eq!(h.runner.native_calls, 1);

            let report_path = h._temp.0.join("synthetic-discovery.json");
            let report = HostToolDiscovery {
                schema_version: SCHEMA_VERSION,
                client: ClientKind::Codex,
                host_id: None,
                server_name: "cs-mcp".into(),
                endpoint: Cloud::Us1.endpoint().into(),
                authenticated: true,
                effective_oauth_client_id: None,
                effective_config_source: None,
                tools: vec![DiscoveryTool {
                    name: SEARCH_TOOL.into(),
                    available: true,
                }],
            };
            fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
            h.action(SetupAction::ImportDiscovery {
                file: report_path.to_string_lossy().into_owned(),
            })
            .unwrap();
            assert_eq!(h.state.phase, SetupPhase::ToolDiscoveryVerified);
            assert_eq!(h.runner.native_calls, 1);
        }
    }
    #[test]
    fn setup_codex_registration_receipt_does_not_survive_id_change_or_config_drift() {
        let mut h = Harness::codex(manual_registration("synthetic-a"));
        let hash = h.preview();
        h.apply_in_terminal(hash).unwrap();
        let mut selection = h.state.selection.clone().unwrap();
        selection.registration = manual_registration("synthetic-b");
        h.action(SetupAction::Select { selection }).unwrap();
        assert_eq!(
            h.action(SetupAction::Preview {
                operation: PlanOperation::Configure,
            })
            .unwrap_err()
            .code,
            "SETUP_REGISTRATION_UNINSPECTABLE"
        );
        assert!(!h.state.configured);
        assert_eq!(h.runner.native_calls, 1);

        let mut h = Harness::codex(codex_cimd_registration());
        let hash = h.preview();
        h.apply_in_terminal(hash).unwrap();
        let mut config: Value =
            serde_json::from_slice(&fs::read(&h.runner.config).unwrap()).unwrap();
        config["servers"]["cs-mcp"]["oauth"] = json!({"clientId":"synthetic-changed"});
        fs::write(&h.runner.config, serde_json::to_vec(&config).unwrap()).unwrap();
        assert_eq!(
            h.action(SetupAction::Preview {
                operation: PlanOperation::Configure,
            })
            .unwrap_err()
            .code,
            "SETUP_REGISTRATION_UNINSPECTABLE"
        );
        assert_eq!(h.runner.native_calls, 1);
    }
    #[test]
    fn setup_codex_manual_reauthentication_is_guided_and_cimd_is_explicit() {
        let mut h = Harness::codex(manual_registration("synthetic-a"));
        let hash = h.preview();
        h.apply_in_terminal(hash).unwrap();
        assert_eq!(
            h.action(SetupAction::Preview {
                operation: PlanOperation::Authenticate,
            })
            .unwrap_err()
            .code,
            "SETUP_CAPABILITY"
        );
        assert_eq!(h.runner.native_calls, 1);

        let mut h = Harness::codex(codex_cimd_registration());
        let hash = h.preview();
        h.apply_in_terminal(hash).unwrap();
        h.action(SetupAction::Preview {
            operation: PlanOperation::Authenticate,
        })
        .unwrap();
        assert_eq!(
            h.state.plan.unwrap().commands[0].args,
            [
                "mcp",
                "login",
                "cs-mcp",
                "--oauth-client-registration",
                "cimd"
            ]
        );
        assert_eq!(h.runner.native_calls, 1);
    }
    #[test]
    fn setup_apply_backs_up_exact_bytes_preserves_other_servers_and_stays_unauthenticated() {
        let mut h = Harness::new();
        let original = br#"{"servers":{"unrelated":{"type":"http","url":"https://synthetic.example/mcp","headers":{"Authorization":"synthetic-secret"}}}}"#;
        fs::write(&h.runner.config, original).unwrap();
        let hash = h.preview();
        assert_eq!(h.runner.native_calls, 0);
        assert_eq!(fs::read(&h.runner.config).unwrap(), original);
        let plan = h.state.plan.clone().unwrap();
        assert!(!Path::new(plan.backup_path.as_ref().unwrap()).exists());
        h.apply(hash).unwrap();
        assert!(h.runner.saw_durable_pending);
        assert_eq!(h.runner.native_calls, 1);
        assert_eq!(fs::read(plan.backup_path.unwrap()).unwrap(), original);
        let config: Value = serde_json::from_slice(&fs::read(&h.runner.config).unwrap()).unwrap();
        assert_eq!(
            config["servers"]["unrelated"]["headers"]["Authorization"],
            "synthetic-secret"
        );
        assert_eq!(config["servers"]["cs-mcp"]["url"], Cloud::Us1.endpoint());
        assert_eq!(h.state.phase, SetupPhase::AuthenticationRequired);
        assert!(h.state.configured);
        assert_eq!(
            h.state.authentication_evidence,
            AuthenticationEvidence::None
        );
        let stored = fs::read_to_string(&h.path).unwrap();
        assert!(!stored.contains("synthetic-secret"));
        assert!(!stored.contains("synthetic-sensitive-native-output"));
        assert_eq!(
            load_state(&h.path).unwrap().phase,
            SetupPhase::AuthenticationRequired
        );
    }
    #[test]
    fn setup_repeated_desired_configuration_is_idempotent() {
        let mut h = Harness::new();
        let hash = h.preview();
        h.apply(hash).unwrap();
        let hash = h.preview();
        assert!(h.state.plan.as_ref().unwrap().commands.is_empty());
        h.apply(hash).unwrap();
        assert_eq!(h.runner.native_calls, 1);
        assert_eq!(h.state.phase, SetupPhase::AuthenticationRequired);
    }
    #[test]
    fn setup_selected_preview_and_apply_preserve_other_clients_without_probing_them() {
        let mut h = Harness::new();
        let mut unrelated = h.state.clients[0].clone();
        unrelated.client = ClientKind::Codex;
        h.state.clients.push(unrelated.clone());
        let hash = h.preview();
        assert_eq!(h.state.clients.len(), 2);
        assert!(h.state.clients.contains(&unrelated));
        h.apply(hash).unwrap();
        assert_eq!(h.runner.detection_scopes, vec![Some(ClientKind::VsCode); 2]);
        assert!(h.state.clients.contains(&unrelated));
    }
    #[test]
    fn setup_stale_hash_changed_executable_and_modified_baseline_prevent_native_mutation() {
        let mut h = Harness::new();
        let hash = h.preview();
        assert_eq!(
            h.apply("0".repeat(64)).unwrap_err().code,
            "SETUP_CONFIRMATION"
        );
        h.runner.observations[0].executable_sha256 = sha256_hex(b"updated executable");
        assert_eq!(h.apply(hash).unwrap_err().code, "SETUP_CLIENT_CHANGED");
        let hash = h.preview();
        fs::write(&h.runner.config, br#"{"servers":{},"changed":true}"#).unwrap();
        assert_eq!(h.apply(hash).unwrap_err().code, "SETUP_BASELINE_CHANGED");
        assert_eq!(h.runner.native_calls, 0);
    }
    #[test]
    fn setup_collision_is_an_error_and_preserves_original_bytes() {
        let mut h = Harness::new();
        let original =
            br#"{"servers":{"cs-mcp":{"type":"http","url":"https://synthetic.example/other"}}}"#;
        fs::write(&h.runner.config, original).unwrap();
        assert_eq!(
            h.action(SetupAction::Preview {
                operation: PlanOperation::Configure
            })
            .unwrap_err()
            .code,
            "SETUP_COLLISION"
        );
        assert_eq!(fs::read(&h.runner.config).unwrap(), original);
        assert_eq!(h.runner.native_calls, 0);
    }
    /// Host-managed setup must neither run nor detect a client; reading its files is allowed.
    struct PanicRunner(PathBuf);
    impl Runner for PanicRunner {
        fn run(&mut self, command: &NativeCommand) -> Result<CommandOutput, Diagnostic> {
            panic!("host-managed setup ran a client command: {command:?}")
        }
        fn detect(&mut self, _: Option<ClientKind>) -> Result<Vec<ClientObservation>, Diagnostic> {
            panic!("host-managed setup detected clients")
        }
        fn config_path(&self, _: ClientKind) -> Result<PathBuf, Diagnostic> {
            Ok(self.0.clone())
        }
    }
    #[test]
    fn setup_registration_preflight_checks_capabilities_before_falcon_work() {
        let mut h = Harness::new();
        h.runner.observations.clear();
        let original = h.state.clone();
        assert_eq!(
            interactive_registration_preflight(
                &mut h.state,
                ClientKind::VsCode,
                "cimd",
                &mut h.runner
            )
            .unwrap_err()
            .code,
            "SETUP_INSTALL"
        );
        assert_eq!(h.state.revision, original.revision);
        assert_eq!(h.runner.detection_scopes, [Some(ClientKind::VsCode)]);
        h.runner.detection_scopes.clear();
        h.runner.observations = original.clients;
        h.runner.observations[0].supports_cimd = false;
        assert_eq!(
            interactive_registration_preflight(
                &mut h.state,
                ClientKind::VsCode,
                "cimd",
                &mut h.runner
            )
            .unwrap_err()
            .code,
            "SETUP_CAPABILITY"
        );
        assert_eq!(h.runner.native_calls, 0);
        h.runner.observations[0].supports_cimd = true;
        interactive_registration_preflight(&mut h.state, ClientKind::VsCode, "cimd", &mut h.runner)
            .unwrap();
        assert_eq!(h.state.clients.len(), 1);
        assert!(h.state.clients[0].supports_cimd);
        for mode in ["host-managed", "api-client"] {
            interactive_registration_preflight(
                &mut h.state,
                ClientKind::Codex,
                mode,
                &mut PanicRunner(PathBuf::new()),
            )
            .unwrap();
        }
    }

    #[test]
    fn setup_wizard_defaults_respect_registration_mode_and_configuration() {
        let temp = Temp::new();
        let config = temp.0.join("client-config");
        let mut runner = PanicRunner(config.clone());
        let endpoint = Cloud::Us1.endpoint();
        let client = ClientKind::ClaudeCode;
        let inspect =
            |runner: &mut PanicRunner| servers_at_endpoint(client, Cloud::Us1, None, runner);

        fs::write(
            &config,
            json!({"mcpServers": {
                "_soc": {"url":endpoint},
                "aaa-disabled": {"url":endpoint,"enabled":false},
                "z-enabled": {"url":endpoint}
            }})
            .to_string(),
        )
        .unwrap();
        let advice = inspect(&mut runner);
        assert_eq!(advice.default_name(client, true), Some("_soc"));
        assert_eq!(advice.default_name(client, false), Some("z-enabled"));

        for entry in [
            json!({"url":endpoint,"disabled":true}),
            json!({"url":Cloud::Eu1.endpoint()}),
        ] {
            fs::write(&config, json!({"mcpServers":{"cs-mcp":entry}}).to_string()).unwrap();
            let advice = inspect(&mut runner);
            assert_eq!(advice.default_name(client, true), None);
            assert_eq!(advice.default_name(client, false), None);
        }
    }

    #[test]
    fn setup_host_managed_named_clients_use_the_existing_server_unchanged() {
        let endpoint = Cloud::Us1.endpoint();
        for client in [
            ClientKind::ClaudeCode,
            ClientKind::Codex,
            ClientKind::VsCode,
            ClientKind::CopilotCli,
            ClientKind::CopilotApp,
            ClientKind::CopilotVscode,
        ] {
            let config = match client {
                ClientKind::ClaudeCode => format!(
                    "{{\"numStartups\":3,\"mcpServers\":{{\"crowdstrike\":{{\"type\":\"http\",\"url\":\"{endpoint}\",\"oauth\":{{\"clientId\":\"registered-app\"}},\"headers\":{{}}}}}}}}"
                ),
                ClientKind::Codex => format!(
                    "[mcp_servers.crowdstrike]\nurl = \"{endpoint}\"\n# signed in with codex mcp login\n"
                ),
                ClientKind::VsCode => format!(
                    "{{\n  // servers\n  \"servers\": {{\n    \"crowdstrike\": {{\"type\": \"http\", \"url\": \"{endpoint}/\"}},\n  }},\n}}\n"
                ),
                _ => format!(
                    "{{\"mcpServers\":{{\"crowdstrike\":{{\"type\":\"http\",\"url\":\"{endpoint}\",\"tools\":[\"*\"],\"oauthClientId\":\"registered-app\"}}}}}}"
                ),
            };
            let temp = Temp::new();
            let directory = temp.0.join("private");
            protect_directory(&directory).unwrap();
            let path = directory.join("state.json");
            let config_path = temp.0.join("client-config");
            fs::write(&config_path, &config).unwrap();
            let mut runner = PanicRunner(config_path.clone());
            let mut state = SetupState::default();
            let mut act = |state: &mut SetupState, action| {
                let writer = storage::Writer::acquire(&path)?;
                let result = perform(state, action, &path, &mut runner, &writer, false);
                save_state(&writer, state)?;
                result
            };
            act(
                &mut state,
                SetupAction::Select {
                    selection: Selection {
                        client,
                        host_id: None,
                        cloud: Cloud::Us1,
                        server_name: "crowdstrike".into(),
                        registration: RegistrationMode::HostManaged {},
                    },
                },
            )
            .unwrap();
            assert_eq!(state.phase, SetupPhase::Selected);
            // Codex lists servers only by running its executable, which this path never does.
            assert_eq!(
                state.last_notice.is_some(),
                client != ClientKind::Codex,
                "{client:?}"
            );
            if client != ClientKind::Codex {
                assert!(
                    state
                        .last_notice
                        .as_ref()
                        .unwrap()
                        .contains("'crowdstrike' already points at")
                );
            }
            for action in [
                SetupAction::Preview {
                    operation: PlanOperation::Configure,
                },
                SetupAction::Apply {
                    confirmation_sha256: "a".repeat(64),
                },
                SetupAction::ConfirmAuthentication {},
            ] {
                assert_eq!(
                    act(&mut state.clone(), action).unwrap_err().code,
                    "SETUP_HOST_MANAGED"
                );
            }
            let report = temp.0.join("report.json");
            fs::write(
                &report,
                json!({"schema_version":1,"client":client,"server_name":"crowdstrike","endpoint":endpoint,"authenticated":true,"tools":[{"name":SEARCH_TOOL,"available":true}]}).to_string(),
            )
            .unwrap();
            act(
                &mut state,
                SetupAction::ImportDiscovery {
                    file: report.to_string_lossy().into_owned(),
                },
            )
            .unwrap();
            assert_eq!(state.phase, SetupPhase::ToolDiscoveryVerified, "{client:?}");
            assert_eq!(fs::read_to_string(&config_path).unwrap(), config);
        }
    }
    #[test]
    fn setup_native_preview_names_a_server_already_at_the_endpoint() {
        let endpoint = Cloud::Us1.endpoint();
        let mut h = Harness::claude();
        fs::write(
            &h.runner.config,
            json!({"mcpServers":{"crowdstrike":{"type":"http","url":endpoint,"oauth":{"clientId":"registered-app"}}}}).to_string(),
        )
        .unwrap();
        h.preview();
        let changes = h.state.plan.as_ref().unwrap().changes.join(" ");
        assert!(
            changes.contains("'crowdstrike' already points at"),
            "{changes}"
        );
        assert!(changes.contains("select host-managed registration"));
        let mut h = Harness::claude();
        let collided =
            json!({"mcpServers":{"cs-mcp":{"type":"http","url":endpoint,"headers":{"X-Team":"soc"}}}}).to_string();
        fs::write(&h.runner.config, &collided).unwrap();
        let refused = h
            .action(SetupAction::Preview {
                operation: PlanOperation::Configure,
            })
            .unwrap_err();
        assert_eq!(refused.code, "SETUP_COLLISION");
        assert!(refused.message.contains("'cs-mcp' already points at"));
        // Following the advice reaches verified discovery with the file untouched.
        h.action(SetupAction::Select {
            selection: Selection {
                client: ClientKind::ClaudeCode,
                host_id: None,
                cloud: Cloud::Us1,
                server_name: "cs-mcp".into(),
                registration: RegistrationMode::HostManaged {},
            },
        })
        .unwrap();
        let report = h._temp.0.join("report.json");
        fs::write(
            &report,
            json!({"schema_version":1,"client":"claude-code","server_name":"cs-mcp","endpoint":endpoint,"authenticated":true,"tools":[{"name":SEARCH_TOOL,"available":true}]}).to_string(),
        )
        .unwrap();
        h.action(SetupAction::ImportDiscovery {
            file: report.to_string_lossy().into_owned(),
        })
        .unwrap();
        assert_eq!(h.state.phase, SetupPhase::ToolDiscoveryVerified);
        assert_eq!(fs::read_to_string(&h.runner.config).unwrap(), collided);
        let mut h = Harness::claude();
        fs::write(
            &h.runner.config,
            json!({"mcpServers":{"other":{"type":"http","url":"https://synthetic.example/v1"}}})
                .to_string(),
        )
        .unwrap();
        h.preview();
        let changes = h.state.plan.as_ref().unwrap().changes.join(" ");
        assert!(!changes.contains("already points at"), "{changes}");
        assert_eq!(h.runner.native_calls, 0);
        let mut h = Harness::codex(manual_registration("synthetic-b"));
        fs::write(
            &h.runner.config,
            json!({"servers":{"cs-mcp":{"type":"http","url":endpoint}}}).to_string(),
        )
        .unwrap();
        let refused = h
            .action(SetupAction::Preview {
                operation: PlanOperation::Configure,
            })
            .unwrap_err();
        assert_eq!(refused.code, "SETUP_REGISTRATION_UNINSPECTABLE");
        assert!(refused.message.contains("select host-managed registration"));
    }
    #[test]
    fn setup_vscode_comments_refuse_only_an_add_the_client_would_write() {
        let endpoint = Cloud::Us1.endpoint();
        let mut h = Harness::new();
        let same = format!(
            "{{\n  // mine\n  \"servers\": {{\n    \"cs-mcp\": {{\"type\": \"http\", \"url\": \"{endpoint}\"}},\n  }},\n}}\n"
        );
        fs::write(&h.runner.config, &same).unwrap();
        let hash = h.preview();
        assert!(h.state.plan.as_ref().unwrap().commands.is_empty());
        assert_eq!(
            h.state.plan.as_ref().unwrap().baseline.server,
            ExistingServer::Same
        );
        h.apply(hash).unwrap();
        assert_eq!(h.state.phase, SetupPhase::AuthenticationRequired);
        assert_eq!(fs::read_to_string(&h.runner.config).unwrap(), same);
        let mut h = Harness::new();
        let unrelated = "{\n  // mine\n  \"servers\": {\"files\": {\"type\": \"stdio\", \"command\": \"files\"},},\n}\n";
        fs::write(&h.runner.config, unrelated).unwrap();
        let refused = h
            .action(SetupAction::Preview {
                operation: PlanOperation::Configure,
            })
            .unwrap_err();
        assert_eq!(refused.code, "SETUP_NATIVE_CONFIG");
        assert!(refused.message.contains("comments or trailing commas"));
        assert!(refused.message.contains("select host-managed"));
        assert_eq!(fs::read_to_string(&h.runner.config).unwrap(), unrelated);
        assert_eq!(h.runner.native_calls, 0);
    }
    #[test]
    fn setup_preview_mentions_a_backup_only_when_it_writes() {
        let endpoint = Cloud::Us1.endpoint();
        let mut h = Harness::claude();
        fs::write(
            &h.runner.config,
            json!({"mcpServers":{"cs-mcp":{"type":"http","url":endpoint}}}).to_string(),
        )
        .unwrap();
        h.preview();
        let plan = h.state.plan.as_ref().unwrap();
        assert!(plan.commands.is_empty());
        assert_eq!(plan.backup_path, None);
        assert!(
            !plan
                .changes
                .iter()
                .any(|change| change.contains("backup remains private")),
            "{:?}",
            plan.changes
        );
        let mut h = Harness::claude();
        fs::write(&h.runner.config, json!({"mcpServers":{}}).to_string()).unwrap();
        h.preview();
        let plan = h.state.plan.as_ref().unwrap();
        assert_eq!(plan.commands.len(), 1);
        assert!(plan.changes.join(" ").contains("backup remains private"));
    }
    #[test]
    fn setup_applies_a_previously_reviewed_noop_with_a_derived_backup_path() {
        let mut h = Harness::claude();
        let endpoint = Cloud::Us1.endpoint();
        let original = json!({"mcpServers":{"cs-mcp":{"type":"http","url":endpoint}}}).to_string();
        fs::write(&h.runner.config, &original).unwrap();
        h.preview();
        let plan = h.state.plan.as_mut().unwrap();
        let path = backup_path(&h.path, &plan.baseline).unwrap().unwrap();
        plan.backup_path = Some(path.clone());
        let hash = plan.digest().unwrap();
        plan.confirmation_sha256.clone_from(&hash);

        h.apply(hash).unwrap();
        assert_eq!(h.runner.native_calls, 0);
        assert_eq!(fs::read_to_string(&h.runner.config).unwrap(), original);
        assert!(!Path::new(&path).exists());
    }
    #[test]
    fn setup_reads_comments_and_trailing_commas_outside_strings() {
        let raw = br#"{ // note
          "a": "x // kept, /* kept */",
          /* block */ "b": [1, 2,],
          "c": "quote \" and comma,}",
        }"#;
        let value: Value = serde_json::from_slice(&strip_jsonc(raw).unwrap()).unwrap();
        assert_eq!(
            value,
            json!({"a":"x // kept, /* kept */","b":[1,2],"c":"quote \" and comma,}"})
        );
        assert!(serde_json::from_slice::<Value>(&strip_jsonc(b"{\"a\": }").unwrap()).is_err());
    }
    #[test]
    fn setup_partial_failure_is_durable_pending_and_never_blind_retried() {
        let mut h = Harness::new();
        let original = br#"{"servers":{}}"#;
        fs::write(&h.runner.config, original).unwrap();
        let hash = h.preview();
        let backup = h.state.plan.as_ref().unwrap().backup_path.clone().unwrap();
        h.runner.fail_after_mutation = true;
        assert_eq!(
            h.apply(hash.clone()).unwrap_err().code,
            "SETUP_NATIVE_FAILED"
        );
        assert_eq!(h.state.phase, SetupPhase::CommandPending);
        assert_eq!(
            load_state(&h.path).unwrap().phase,
            SetupPhase::CommandPending
        );
        assert_ne!(fs::read(&h.runner.config).unwrap(), original);
        assert_eq!(fs::read(backup).unwrap(), original);
        assert_eq!(h.apply(hash.clone()).unwrap_err().code, "SETUP_PENDING");
        assert_eq!(h.runner.native_calls, 1);
        h.action(SetupAction::AcknowledgePending {
            confirmation_sha256: hash,
        })
        .unwrap();
        assert_eq!(h.state.phase, SetupPhase::Selected);
        let hash = h.preview();
        assert!(h.state.plan.as_ref().unwrap().commands.is_empty());
        h.apply(hash).unwrap();
        assert_eq!(h.runner.native_calls, 1);
    }
    #[test]
    fn setup_native_exit_zero_without_config_is_not_success() {
        let mut h = Harness::new();
        h.runner.no_mutation = true;
        let hash = h.preview();
        assert_eq!(h.apply(hash).unwrap_err().code, "SETUP_POSTCONDITION");
        assert!(!h.state.configured);
        assert_eq!(h.state.phase, SetupPhase::CommandPending);
    }
    #[test]
    fn setup_user_confirmation_is_distinct_from_host_evidence() {
        let mut h = Harness::new();
        let hash = h.preview();
        h.apply(hash).unwrap();
        h.action(SetupAction::ConfirmAuthentication {}).unwrap();
        assert_eq!(h.state.phase, SetupPhase::AuthenticationRequired);
        assert_eq!(
            h.state.authentication_evidence,
            AuthenticationEvidence::UserConfirmed
        );
        assert!(h.state.discovery_sha256.is_none());
    }
    #[test]
    fn setup_external_import_never_uses_native_adapter() {
        let mut h = Harness::new();
        h.state
            .select(Selection {
                client: ClientKind::External,
                host_id: Some("synthetic-host".into()),
                cloud: Cloud::Us1,
                server_name: "cs-mcp".into(),
                registration: RegistrationMode::HostManaged {},
            })
            .unwrap();
        h.runner.observations.clear();
        h.action(SetupAction::Detect {}).unwrap();
        assert_eq!(h.state.phase, SetupPhase::Selected);
        for action in [
            SetupAction::Preview {
                operation: PlanOperation::Configure,
            },
            SetupAction::Apply {
                confirmation_sha256: "a".repeat(64),
            },
            SetupAction::ConfirmAuthentication {},
        ] {
            assert_eq!(h.action(action).unwrap_err().code, "SETUP_HOST_MANAGED");
        }
        let report_path = h._temp.0.join("synthetic-host-report.json");
        fs::write(
            &report_path,
            serde_json::to_vec(&HostToolDiscovery {
                schema_version: SCHEMA_VERSION,
                client: ClientKind::External,
                host_id: Some("synthetic-host".into()),
                server_name: "cs-mcp".into(),
                endpoint: Cloud::Us1.endpoint().into(),
                authenticated: true,
                effective_oauth_client_id: None,
                effective_config_source: None,
                tools: vec![DiscoveryTool {
                    name: SEARCH_TOOL.into(),
                    available: true,
                }],
            })
            .unwrap(),
        )
        .unwrap();
        h.action(SetupAction::ImportDiscovery {
            file: report_path.to_string_lossy().into_owned(),
        })
        .unwrap();
        assert_eq!(h.state.phase, SetupPhase::ToolDiscoveryVerified);
        assert_eq!(h.runner.native_calls, 0);
        assert!(!h.runner.config.exists());
    }
    #[test]
    fn setup_claude_native_add_and_session_identity_survive_unrelated_config_change() {
        let mut h = Harness::claude();
        let hash = h.preview();
        assert_eq!(h.state.plan.as_ref().unwrap().commands.len(), 1);
        h.apply(hash).unwrap();
        assert!(h.runner.saw_durable_pending);
        assert_eq!(h.state.phase, SetupPhase::AuthenticationRequired);
        let mut config: Value =
            serde_json::from_slice(&fs::read(&h.runner.config).unwrap()).unwrap();
        assert_eq!(
            config["mcpServers"]["cs-mcp"],
            json!({"type":"http","url":Cloud::Us1.endpoint()})
        );
        config["unrelatedPreference"] = json!(true);
        fs::write(&h.runner.config, serde_json::to_vec(&config).unwrap()).unwrap();
        let report_path = h._temp.0.join("claude-report.json");
        let mut report = HostToolDiscovery {
            schema_version: SCHEMA_VERSION,
            client: ClientKind::ClaudeCode,
            host_id: None,
            server_name: "cs-mcp".into(),
            endpoint: Cloud::Us1.endpoint().into(),
            authenticated: true,
            effective_oauth_client_id: Some("wrong-id".into()),
            effective_config_source: Some("user".into()),
            tools: vec![DiscoveryTool {
                name: SEARCH_TOOL.into(),
                available: true,
            }],
        };
        fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
        assert_eq!(
            h.action(SetupAction::ImportDiscovery {
                file: report_path.to_string_lossy().into_owned()
            })
            .unwrap_err()
            .code,
            "SETUP_DISCOVERY_IDENTITY"
        );
        report.effective_oauth_client_id =
            Some("https://claude.ai/oauth/claude-code-client-metadata".into());
        fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
        h.action(SetupAction::ImportDiscovery {
            file: report_path.to_string_lossy().into_owned(),
        })
        .unwrap();
        assert_eq!(h.state.phase, SetupPhase::ToolDiscoveryVerified);
        config["mcpServers"]["cs-mcp"]["oauth"] = json!({"clientId": "other-id"});
        fs::write(&h.runner.config, config.to_string()).unwrap();
        let refusal = h
            .action(SetupAction::ImportDiscovery {
                file: report_path.to_string_lossy().into_owned(),
            })
            .unwrap_err();
        assert_eq!(refusal.code, "SETUP_BASELINE_CHANGED");
    }
    #[test]
    fn setup_copilot_surfaces_write_shared_native_config_without_executable() {
        for client in [
            ClientKind::CopilotCli,
            ClientKind::CopilotApp,
            ClientKind::CopilotVscode,
        ] {
            let mut h = Harness::copilot(client);
            let hash = h.preview();
            let plan = h.state.plan.as_ref().unwrap();
            assert!(plan.client.is_none());
            assert!(plan.commands.is_empty());
            let write_hash = plan.config_write_sha256.clone().unwrap();
            assert!(plan.backup_path.is_none());
            h.apply(hash).unwrap();
            assert_eq!(h.runner.native_calls, 0);
            verify_private_file(&h.runner.config).unwrap();
            let bytes = fs::read(&h.runner.config).unwrap();
            assert_eq!(sha256_hex(&bytes), write_hash);
            assert_eq!(bytes.last(), Some(&b'\n'));
            let config: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                config["mcpServers"]["cs-mcp"],
                json!({"type":"http","url":Cloud::Us1.endpoint(),"tools":[SEARCH_TOOL,"search_tools","execute_tool"],"oauthClientId":"synthetic-copilot-id"})
            );
            assert_eq!(h.state.phase, SetupPhase::AuthenticationRequired);
        }
    }
    #[test]
    fn setup_existing_copilot_config_is_preserved_and_verified_after_host_update() {
        let mut h = Harness::copilot(ClientKind::CopilotCli);
        let mut config = json!({"mcpServers":{"unrelated":{"type":"http","url":"https://synthetic.example/mcp","tools":["*"]}},"preference":true});
        let original = serde_json::to_vec(&config).unwrap();
        fs::write(&h.runner.config, &original).unwrap();
        assert_eq!(
            h.action(SetupAction::Preview {
                operation: PlanOperation::Configure
            })
            .unwrap_err()
            .code,
            "SETUP_EXISTING_CONFIG"
        );
        assert_eq!(fs::read(&h.runner.config).unwrap(), original);
        config["mcpServers"]["cs-mcp"] =
            copilot_entry(h.state.selection.as_ref().unwrap()).unwrap();
        let updated = serde_json::to_vec(&config).unwrap();
        fs::write(&h.runner.config, &updated).unwrap();
        let hash = h.preview();
        assert!(h.state.plan.as_ref().unwrap().config_write_sha256.is_none());
        h.apply(hash).unwrap();
        assert_eq!(fs::read(&h.runner.config).unwrap(), updated);
        assert_eq!(h.state.phase, SetupPhase::AuthenticationRequired);
        fs::write(&h.runner.config, b"{\"mcpServers\":{},\"mcpServers\":{}}").unwrap();
        assert_eq!(
            h.action(SetupAction::Preview {
                operation: PlanOperation::Configure
            })
            .unwrap_err()
            .code,
            "SETUP_NATIVE_CONFIG"
        );
    }
    #[test]
    fn setup_copilot_create_never_replaces_a_racing_file() {
        let temp = Temp::new();
        let path = temp.0.join("mcp-config.json");
        let private = temp.0.join("private");
        fs::write(&path, b"synthetic host update").unwrap();
        assert_eq!(
            write_new_copilot_config(&path, b"reviewed cqlmatic config\n", &private)
                .unwrap_err()
                .code,
            "SETUP_BASELINE_CHANGED"
        );
        assert_eq!(fs::read(&path).unwrap(), b"synthetic host update");
    }
    #[test]
    fn setup_copilot_new_file_stages_outside_host_directory() {
        let temp = Temp::new();
        let host = temp.0.join("host");
        fs::create_dir(&host).unwrap();
        let path = host.join("mcp-config.json");
        let private = temp.0.join("private");
        let bytes = b"reviewed cqlmatic config\n";
        write_new_copilot_config(&path, bytes, &private).unwrap();
        assert_eq!(fs::read(&path).unwrap(), bytes);
        verify_private_file(&path).unwrap();
        assert_eq!(fs::read_dir(&private).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&host).unwrap().count(), 2); // config and its writer lock
    }
    #[test]
    fn setup_copilot_new_file_passes_leftover_candidates() {
        let temp = Temp::new();
        let path = temp.0.join("mcp-config.json");
        let private = temp.0.join("private");
        fs::create_dir(&private).unwrap();
        for n in 0..100 {
            let name = format!(".cqlmatic-setup-{}-{n}.tmp", std::process::id());
            fs::write(private.join(name), b"half").unwrap();
        }
        let bytes = b"reviewed cqlmatic config\n";
        write_new_copilot_config(&path, bytes, &private).unwrap();
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(fs::read_dir(&private).unwrap().count(), 100);
    }
    #[test]
    fn setup_copilot_rejects_collision_and_stale_preview_without_write() {
        let mut h = Harness::copilot(ClientKind::CopilotCli);
        let conflicting = json!({"mcpServers":{"cs-mcp":{"type":"http","url":Cloud::Us1.endpoint(),"tools":[SEARCH_TOOL],"oauthClientId":"wrong-id"}}});
        let original = serde_json::to_vec(&conflicting).unwrap();
        fs::write(&h.runner.config, &original).unwrap();
        assert_eq!(
            h.action(SetupAction::Preview {
                operation: PlanOperation::Configure
            })
            .unwrap_err()
            .code,
            "SETUP_COLLISION"
        );
        assert_eq!(fs::read(&h.runner.config).unwrap(), original);
        fs::remove_file(&h.runner.config).unwrap();
        let hash = h.preview();
        fs::write(&h.runner.config, b"{\"mcpServers\":{}}").unwrap();
        assert_eq!(h.apply(hash).unwrap_err().code, "SETUP_BASELINE_CHANGED");
        assert_eq!(fs::read(&h.runner.config).unwrap(), b"{\"mcpServers\":{}}");
        assert_eq!(h.runner.native_calls, 0);
    }
    #[test]
    fn setup_checks_known_workspace_and_managed_shadows() {
        let temp = Temp::new();
        let nested = temp.0.join("nested");
        fs::create_dir(&nested).unwrap();
        fs::write(
            temp.0.join(".mcp.json"),
            b"{\"mcpServers\":{\"cs-mcp\":{}}}",
        )
        .unwrap();
        assert_eq!(
            check_portable_shadow_from(&nested, "cs-mcp", true)
                .unwrap_err()
                .code,
            "SETUP_CONFIG_SHADOW"
        );
        fs::remove_file(temp.0.join(".mcp.json")).unwrap();
        fs::write(
            temp.0.join("managed-settings.json"),
            b"{\"managedMcpServers\":{\"cs-mcp\":{}}}",
        )
        .unwrap();
        assert_eq!(
            check_claude_managed_at(&temp.0, "cs-mcp").unwrap_err().code,
            "SETUP_CONFIG_SHADOW"
        );
        fs::remove_file(temp.0.join("managed-settings.json")).unwrap();
        fs::write(temp.0.join("managed-mcp.json"), b"{\"mcpServers\":{}}").unwrap();
        assert_eq!(
            check_claude_managed_at(&temp.0, "cs-mcp").unwrap_err().code,
            "SETUP_CONFIG_SHADOW"
        );
    }
    #[test]
    fn setup_claude_project_shadow_applies_only_to_active_project() {
        let temp = Temp::new();
        let old = temp.0.join("old");
        let active = temp.0.join("active");
        let nested = active.join("nested");
        fs::create_dir(&old).unwrap();
        fs::create_dir_all(&nested).unwrap();
        let old_key = old.to_string_lossy().into_owned();
        let config = json!({"projects": {old_key: {"mcpServers": {"cs-mcp": {}}}}});
        check_claude_project_shadow(&config, &nested, "cs-mcp").unwrap();
        let active_key = active.to_string_lossy().into_owned();
        let config = json!({"projects": {active_key: {"mcpServers": {"cs-mcp": {}}}}});
        assert_eq!(
            check_claude_project_shadow(&config, &nested, "cs-mcp")
                .unwrap_err()
                .code,
            "SETUP_CONFIG_SHADOW"
        );
    }
    #[cfg(windows)]
    #[test]
    fn setup_windows_native_shims_preserve_exact_json_argv() {
        let temp = Temp::new();
        let shim_directory = temp.0.join("native client");
        fs::create_dir(&shim_directory).unwrap();
        let payload =
            r#"{"name":"synthetic-mcp","type":"http","url":"https://mcp.us-2.crowdstrike.com/v1"}"#;
        let script = shim_directory.join("synthetic.ps1");
        fs::write(&script, "[Console]::Write($args[1])\n").unwrap();
        let output = run_native(&NativeCommand {
            program: script.to_string_lossy().into_owned(),
            args: vec!["--add-mcp".into(), payload.into()],
            interactive: false,
            timeout_seconds: 300,
        })
        .unwrap();
        assert!(output.success);
        assert_eq!(output.stdout, payload.as_bytes());
        let script = shim_directory.join("synthetic.cmd");
        fs::write(&script, "@echo off\r\n\"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoLogo -NoProfile -NonInteractive -File \"%~dp0synthetic.ps1\" %*\r\n").unwrap();
        let output = run_native(&NativeCommand {
            program: script.to_string_lossy().into_owned(),
            args: vec!["--add-mcp".into(), payload.into()],
            interactive: false,
            timeout_seconds: 300,
        })
        .unwrap();
        assert!(output.success);
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), payload);
    }
    #[test]
    fn setup_tampered_state_fails_closed_before_native_operation() {
        let mut h = Harness::new();
        h.preview();
        let mut stored: Value = serde_json::from_slice(&fs::read(&h.path).unwrap()).unwrap();
        stored["state"]["configured"] = json!(true);
        fs::write(&h.path, serde_json::to_vec(&stored).unwrap()).unwrap();
        assert_eq!(
            load_state(&h.path).unwrap_err().code,
            "SETUP_STATE_INTEGRITY"
        );
        assert_eq!(h.runner.native_calls, 0);
    }
    #[test]
    fn private_read_verification_does_not_create_directories() {
        let temp = Temp::new();
        let missing = temp.0.join("missing/nested");
        assert!(verify_directory(&missing).is_err());
        assert!(!private_input_exists(&missing.join("state.json")).unwrap());
        assert!(!temp.0.join("missing").exists());
    }

    #[cfg(windows)]
    #[test]
    fn setup_state_works_in_a_folder_other_accounts_can_change() {
        let temp = Temp::new();
        let shared = temp.0.join("shared");
        fs::create_dir(&shared).unwrap();
        let acl = Command::new("icacls")
            .arg(&shared)
            .args(["/grant", "*S-1-1-0:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)M"])
            .output()
            .unwrap();
        assert!(acl.status.success());
        let path = shared.join("nested/state.json");
        with_state(&path, |_, _, _| Ok(())).unwrap();
        assert!(private_input_exists(&path).unwrap());
        load_state(&path).unwrap();
        // The new folder takes the access rules of the folder it was made in.
        let listed = Command::new("icacls")
            .arg(shared.join("nested"))
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&listed.stdout).contains("Everyone:(I)"));
        let directory = shared.join("not-a-file");
        fs::create_dir(&directory).unwrap();
        assert_eq!(
            private_input_exists(&directory).unwrap_err().message,
            "Protected setup input must be a regular file."
        );
    }
    #[cfg(windows)]
    #[test]
    fn setup_windows_executable_identity_and_read_sharing_are_stable() {
        let temp = Temp::new();
        let path = temp.0.join("client.exe");
        let other = temp.0.join("other.exe");
        fs::write(&path, b"synthetic executable").unwrap();
        fs::write(&other, b"synthetic executable").unwrap();
        let (file, fingerprint) = open_executable(&path).unwrap();
        let (_, other_fingerprint) = open_executable(&other).unwrap();
        assert_ne!(fingerprint.identity, other_fingerprint.identity);
        assert!(fs::OpenOptions::new().write(true).open(&path).is_err());
        assert!(fs::rename(&other, &path).is_err());
        assert_eq!(
            hash_executable(&path, file, fingerprint).unwrap(),
            sha256_hex(b"synthetic executable")
        );
    }
    #[cfg(windows)]
    #[test]
    fn setup_windows_helper_output_is_capped() {
        let mut command = powershell().unwrap();
        command.args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::Write(('x' * 65))",
        ]);
        assert_eq!(
            run_bounded_command(command, false, 300, 64)
                .unwrap_err()
                .code,
            "SETUP_NATIVE_OUTPUT"
        );
    }
    #[cfg(windows)]
    #[test]
    fn setup_resolves_drive_relative_state_paths() {
        let drive = env::current_dir()
            .unwrap()
            .to_string_lossy()
            .chars()
            .next()
            .unwrap();
        let path = absolute(PathBuf::from(format!("{drive}:private\\state.json"))).unwrap();
        assert!(path.is_absolute());
    }
    #[cfg(unix)]
    #[test]
    fn setup_state_works_in_a_shared_directory_reached_through_a_link() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let temp = Temp::new();
        let shared = temp.0.join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        let linked = temp.0.join("linked");
        symlink(&shared, &linked).unwrap();
        let path = linked.join("nested/state.json");
        with_state(&path, |_, _, _| Ok(())).unwrap();
        assert!(private_input_exists(&path).unwrap());
        load_state(&path).unwrap();
        // An existing directory keeps its mode; what setup creates is owner-only.
        assert_eq!(mode(&shared), 0o777);
        assert_eq!(mode(&shared.join("nested")), 0o700);
        assert_eq!(mode(&shared.join("nested/state.json")), 0o600);
        // A state file readable by others is still read.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        load_state(&path).unwrap();
        // The file itself is not followed when it is a link.
        let alias = shared.join("alias.json");
        symlink(&path, &alias).unwrap();
        assert_eq!(load_state(&alias).unwrap_err().code, "SETUP_PROTECTION");
    }
    #[cfg(unix)]
    #[test]
    fn setup_names_the_storage_location_it_cannot_create() {
        use std::os::unix::fs::PermissionsExt;
        let temp = Temp::new();
        let blocked = temp.0.join("blocked");
        fs::create_dir(&blocked).unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o500)).unwrap();
        let wanted = blocked.join("setup");
        let diagnostic = with_state(&wanted.join("state.json"), |_, _, _| Ok(())).unwrap_err();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(diagnostic.code, "SETUP_STORAGE");
        assert!(
            diagnostic
                .message
                .starts_with(&format!("Storage location {wanted:?} cannot be created: ")),
            "{}",
            diagnostic.message
        );
        assert!(diagnostic.message.ends_with(
            "If a sandbox or device policy blocks this location, allow it there or choose another location."
        ));
    }

    #[test]
    fn interactive_screens_surface_phase_relevant_actions_and_preserve_plan_preview() {
        let temp = Temp::new();
        let connections = "   CrowdStrike MCP server   Finish setup for search\n   CrowdStrike API          Read parsers for Full (optional - recommended)";
        let keys = |state: &SetupState, has_handoff: bool| -> Vec<&'static str> {
            interactive_menu_items(state, has_handoff)
                .into_iter()
                .map(|(k, _)| k)
                .collect()
        };

        // Cancelled without a selection must not suggest previewing configuration.
        let mut cancelled_empty = SetupState::default();
        cancelled_empty.cancel();
        assert_eq!(keys(&cancelled_empty, false), vec!["2", "1"]);

        // AdvancedPending exposes only 2 (+ utility footer).
        let mut advanced = SetupState::default();
        advanced
            .select(Selection {
                client: ClientKind::VsCode,
                host_id: None,
                cloud: Cloud::Eu1,
                server_name: "cs-mcp".into(),
                registration: RegistrationMode::ApiClient {
                    credentials_file: temp
                        .0
                        .join("never-opened.json")
                        .to_string_lossy()
                        .into_owned(),
                },
            })
            .unwrap();
        assert_eq!(keys(&advanced, false), vec!["2"]);
        let adv_menu = format_interactive_advanced(&advanced, false);
        assert!(adv_menu.contains("only 2 (switch to host-managed) and 8/q apply"));

        // CommandPending surfaces 9 and renders exact plan preview with Confirmation SHA256.
        let mut pending = SetupState::default();
        let selection = Selection {
            client: ClientKind::CopilotCli,
            host_id: None,
            cloud: Cloud::Us1,
            server_name: "cs-mcp".into(),
            registration: RegistrationMode::Manual {
                client_id: "synthetic-id".into(),
                callback_url: "http://127.0.0.1:1234/callback".into(),
            },
        };
        pending.select(selection.clone()).unwrap();
        let mut plan = build_plan(
            &pending,
            PlanOperation::Configure,
            ConfigBaseline {
                path: temp
                    .0
                    .join("synthetic-copilot/mcp-config.json")
                    .to_string_lossy()
                    .into_owned(),
                sha256: None,
                server: ExistingServer::Absent,
            },
            None,
        )
        .unwrap();
        plan.config_write_sha256 = Some("a".repeat(64));
        plan.confirmation_sha256 = plan.digest().unwrap();
        let hash = plan.confirmation_sha256.clone();
        pending.plan = Some(plan.clone());
        pending.phase = SetupPhase::CommandPending;
        assert_eq!(keys(&pending, false), vec!["9"]);
        let pending_result = setup::result(pending.clone(), None);
        let pending_screen = format_interactive_screen(&pending, &pending_result, connections);
        assert!(pending_screen.contains("Review local changes:"));
        assert!(pending_screen.contains(&format!("Confirmation SHA256: {hash}")));
        assert!(pending_screen.contains("9  Acknowledge inspected pending command"));

        // Recovery-eligible state surfaces 10 without the full 10-action wall.
        let mut recovery = pending.clone();
        recovery.phase = SetupPhase::Selected;
        recovery.plan = None;
        recovery.recovery_origin = Some(plan);
        assert_eq!(keys(&recovery, false), vec!["10", "2"]);

        // AuthenticationRequired and Authenticated surface relevant next steps + handoff.
        let mut auth_req = SetupState::default();
        auth_req.select(selection).unwrap();
        auth_req.configured = true;
        auth_req.phase = SetupPhase::AuthenticationRequired;
        assert_eq!(keys(&auth_req, true), vec!["4", "6", "7", "h"]);
        auth_req.phase = SetupPhase::Authenticated;
        assert_eq!(keys(&auth_req, true), vec!["7", "h", "2"]);

        // Verified screen stays compact, hides handoff until explicit h, and shows Quit (done).
        let mut verified = SetupState::default();
        verified
            .select(Selection {
                client: ClientKind::External,
                host_id: Some("synthetic-host".into()),
                cloud: Cloud::Us1,
                server_name: "cs-mcp".into(),
                registration: RegistrationMode::HostManaged {},
            })
            .unwrap();
        verified.configured = true;
        verified.authentication_evidence = AuthenticationEvidence::SavedHostToolDiscovery;
        verified.discovery_sha256 = Some("b".repeat(64));
        verified.search_tool_available = Some(true);
        verified.phase = SetupPhase::ToolDiscoveryVerified;
        let verified_result = setup::result(verified.clone(), None);
        let screen = format_interactive_screen(&verified, &verified_result, connections);
        assert!(screen.contains("Quit (done)"));
        assert!(!screen.contains("Ready-to-send host agent handoff:"));
        let handoff = format_interactive_handoff(&verified_result);
        assert!(handoff.contains("Ready-to-send host agent handoff:"));
        assert!(handoff.contains("search-all"));
    }
}
