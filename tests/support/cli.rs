#![allow(dead_code)]

use std::{
    ffi::OsStr,
    fs,
    io::Write,
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

/// Runs `env capture --check`. On Windows it runs again when the registered guard gave no answer
/// within its five seconds, because a busy machine can need longer than that to start PowerShell.
/// The tests that expect a timeout are for Unix.
pub fn guard_check(command: &mut Command) -> Output {
    let mut output = command.output().unwrap();
    for _ in 0..4 {
        let text = String::from_utf8_lossy(&output.stdout);
        let timed_out =
            text.contains(r#""guard":"timeout""#) || text.contains("gave no answer within");
        if !cfg!(windows) || !timed_out {
            break;
        }
        output = command.output().unwrap();
    }
    output
}

/// Drain the response while writing requests, since JSONL responds before input reaches EOF.
pub fn run_with_input(command: &mut Command, input: &[u8]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || stdin.write_all(input));
        let output = child.wait_with_output().unwrap();
        writer.join().unwrap().unwrap();
        output
    })
}

/// Environment variables that select a user profile, local data, state, or config root.
pub const PROFILE_DIR_VARS: &[&str] = &[
    "HOME",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "XDG_STATE_HOME",
    "XDG_DATA_HOME",
    "XDG_CONFIG_HOME",
];

/// Environment variables that supply credentials or override client configuration paths.
pub const REMOVED_OVERRIDE_VARS: &[&str] = &[
    "FALCON_CLIENT_ID",
    "FALCON_CLIENT_SECRET",
    "FALCON_MEMBER_CID",
    "FALCON_BASE_URL",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "COPILOT_HOME",
    "VSCODE_PORTABLE",
];

/// An isolated synthetic profile root removed on drop.
pub struct IsolatedProfile(PathBuf);

impl IsolatedProfile {
    pub fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-test-profile-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create isolated test profile");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("restrict isolated test profile permissions");
        }
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn command(&self) -> Command {
        command_in(&self.0)
    }

    pub fn binary(&self, program: impl AsRef<OsStr>) -> Command {
        binary_in(program, &self.0)
    }
}

impl Drop for IsolatedProfile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A child command bound to a disposable isolated profile root.
pub struct IsolatedCommand {
    command: Command,
    _profile: IsolatedProfile,
}

impl IsolatedCommand {
    pub fn profile_path(&self) -> &Path {
        self._profile.path()
    }
}

impl Deref for IsolatedCommand {
    type Target = Command;

    fn deref(&self) -> &Self::Target {
        &self.command
    }
}

impl DerefMut for IsolatedCommand {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.command
    }
}

/// Isolate a child process from the parent user's profile, local inventories, client overrides,
/// and credential environment variables.
pub fn isolate<'a>(command: &'a mut Command, profile: &Path) -> &'a mut Command {
    let profile = std::path::absolute(profile).expect("resolve isolated profile path");
    for key in PROFILE_DIR_VARS {
        command.env(key, &profile);
    }
    for key in REMOVED_OVERRIDE_VARS {
        command.env_remove(key);
    }
    command
}

/// Build an isolated command for the compiled `cqlmatic` test binary using `profile`.
pub fn command_in(profile: &Path) -> Command {
    binary_in(env!("CARGO_BIN_EXE_cqlmatic"), profile)
}

/// Build an isolated command for `program` using `profile`.
pub fn binary_in(program: impl AsRef<OsStr>, profile: &Path) -> Command {
    let mut command = Command::new(program);
    isolate(&mut command, profile);
    command
}

/// Copies the built executable to `executable` and returns once it can be run.
pub fn copy_runner(executable: &Path) {
    fs::copy(env!("CARGO_BIN_EXE_cqlmatic"), executable).unwrap();
    wait_until_runnable(executable);
}

/// Another test's child process, started while `executable` was written, can hold it open for
/// writing for a moment, and Linux will not run a file in that state.
pub fn wait_until_runnable(executable: &Path) {
    if cfg!(target_os = "macos") {
        return;
    }
    while let Err(error) = Command::new(executable).arg("--version").output() {
        assert_eq!(error.kind(), std::io::ErrorKind::ExecutableFileBusy);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Build a command for the compiled `cqlmatic` test binary with its own disposable profile root.
pub fn isolated_command() -> IsolatedCommand {
    isolated_binary(env!("CARGO_BIN_EXE_cqlmatic"))
}

/// Build a command for `program` with its own disposable profile root.
pub fn isolated_binary(program: impl AsRef<OsStr>) -> IsolatedCommand {
    let profile = IsolatedProfile::new("cmd");
    let command = binary_in(program, profile.path());
    IsolatedCommand {
        command,
        _profile: profile,
    }
}

/// Lock the process-wide cancel signal, and reset it after a test that failed while holding it.
pub fn lock_signal(signal: &std::sync::Mutex<()>) -> std::sync::MutexGuard<'_, ()> {
    signal.lock().unwrap_or_else(|error| {
        let guard = error.into_inner();
        cqlmatic::network::CANCELLED.store(false, Ordering::Relaxed);
        guard
    })
}
