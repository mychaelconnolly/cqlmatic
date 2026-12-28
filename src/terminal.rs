use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::{sync::mpsc, thread, time::Duration};

/// The longest line accepted at an interactive prompt, with room for a pasted list of field names.
const MAX_PROMPT_BYTES: u64 = 1_048_576;

pub(crate) fn file_answer(answer: &str) -> io::Result<PathBuf> {
    let answer = ['"', '\'']
        .into_iter()
        .find_map(|quote| answer.strip_prefix(quote)?.strip_suffix(quote))
        .unwrap_or(answer);
    let path = answer
        .strip_prefix("~/")
        .and_then(|suffix| {
            let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })?;
            let home = PathBuf::from(home);
            home.is_absolute().then(|| home.join(suffix))
        })
        .unwrap_or_else(|| PathBuf::from(answer));
    let check = |path: &Path| {
        let metadata = std::fs::metadata(path)?;
        if metadata.is_file() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected a regular file.",
            ))
        }
    };
    match check(&path) {
        Ok(()) => return Ok(path),
        #[cfg(unix)]
        Err(error) if error.kind() == io::ErrorKind::NotFound && answer.contains("\\ ") => {
            if let Some(text) = path.to_str() {
                let unescaped = PathBuf::from(text.replace("\\ ", " "));
                if check(&unescaped).is_ok() {
                    return Ok(unescaped);
                }
            }
            Err(error)
        }
        Err(error) => Err(error),
    }
    .map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("Cannot use file \"{}\". {error}", path.display()),
        )
    })
}

/// Reads one line typed at a prompt, refusing a line longer than the limit.
pub(crate) fn read_line(input: &mut impl BufRead, line: &mut String) -> io::Result<usize> {
    #[expect(clippy::disallowed_methods, reason = "`take` limits this read")]
    let read = input.by_ref().take(MAX_PROMPT_BYTES + 1).read_line(line)?;
    if read as u64 > MAX_PROMPT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "The line exceeds the prompt limit.",
        ));
    }
    Ok(read)
}

pub(crate) struct TerminalInput {
    requests: mpsc::Sender<()>,
    lines: mpsc::Receiver<io::Result<Option<String>>>,
}

impl TerminalInput {
    pub(crate) fn new() -> Self {
        let (requests, pending) = mpsc::channel();
        let (answers, lines) = mpsc::channel();
        thread::spawn(move || {
            // Read on demand so native client prompts and hidden input keep stdin.
            while pending.recv().is_ok() {
                let mut line = String::new();
                let answer = read_line(&mut io::stdin().lock(), &mut line)
                    .map(|count| (count != 0).then(|| line.trim().to_owned()));
                if answers.send(answer).is_err() {
                    break;
                }
            }
        });
        Self { requests, lines }
    }

    pub(crate) fn read(&self) -> io::Result<Option<String>> {
        let cancelled = || io::Error::new(io::ErrorKind::Interrupted, "Cancelled.");
        if private_cancelled() {
            return Err(cancelled());
        }
        self.requests
            .send(())
            .map_err(|_| io::Error::other("Terminal input ended unexpectedly."))?;
        loop {
            let result = self.lines.recv_timeout(Duration::from_millis(100));
            if private_cancelled() {
                return Err(cancelled());
            }
            match result {
                Ok(answer) => return answer,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::other("Terminal input ended unexpectedly."));
                }
            }
        }
    }
}

/// Reads a hidden terminal line. The caller must not hold the stdin lock.
pub(crate) fn read_private(prompt: &str) -> io::Result<String> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::other(
            "Private input requires terminal stdin and stdout.",
        ));
    }
    crate::install_cancel()
        .map_err(|_| io::Error::other("Cannot install cancellation handler."))?;
    private::read(prompt)
}

fn private_cancelled() -> bool {
    crate::network::CANCELLED.load(std::sync::atomic::Ordering::Relaxed)
}
fn private_cancel() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "Private input cancelled.")
}
fn private_prompt(prompt: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(prompt.as_bytes())?;
    out.flush()
}
fn private_unit(line: &mut Vec<u16>, unit: u16, utf8: bool) -> io::Result<bool> {
    match unit {
        3 | 4 | 26 | 27 => return Err(private_cancel()),
        10 | 13 => return Ok(true),
        8 | 127 => {
            if let Some(last) = line.pop() {
                if utf8 && last & 0xc0 == 0x80 {
                    while line.pop().is_some_and(|unit| unit & 0xc0 == 0x80) {}
                } else if !utf8
                    && (0xdc00..=0xdfff).contains(&last)
                    && line
                        .last()
                        .is_some_and(|unit| (0xd800..=0xdbff).contains(unit))
                {
                    line.pop();
                }
            }
        }
        21 => line.clear(),
        _ => {
            if line.len() >= MAX_PROMPT_BYTES as usize / 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "The line exceeds the prompt limit.",
                ));
            }
            line.push(unit);
        }
    }
    Ok(false)
}

#[cfg(unix)]
mod private {
    use super::*;
    use std::process::{Command, Stdio};
    #[cfg(target_os = "macos")]
    const STTY: &str = "/bin/stty";
    #[cfg(not(target_os = "macos"))]
    const STTY: &str = "/usr/bin/stty";
    fn stty(args: &[&str]) -> io::Result<Vec<u8>> {
        let run = |path| {
            Command::new(path)
                .args(args)
                .stdin(Stdio::inherit())
                .output()
        };
        let output = match run(STTY) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => run("/bin/stty")?,
            result => result?,
        };
        if !output.status.success() {
            return Err(io::Error::other("Cannot configure private terminal input."));
        }
        Ok(output.stdout)
    }
    struct Mode(Option<String>);
    impl Mode {
        fn restore(&mut self) -> io::Result<()> {
            if let Some(saved) = &self.0 {
                stty(&[saved])?;
                self.0 = None;
            }
            Ok(())
        }
    }
    impl Drop for Mode {
        fn drop(&mut self) {
            let _ = self.restore();
        }
    }
    // pollfd has a C int followed by two C shorts on macOS and Linux.
    #[allow(unsafe_code)]
    fn hung_up() -> io::Result<bool> {
        #[repr(C)]
        struct PollFd {
            fd: std::ffi::c_int,
            events: std::ffi::c_short,
            revents: std::ffi::c_short,
        }
        #[cfg(target_os = "macos")]
        type Nfds = std::ffi::c_uint;
        #[cfg(not(target_os = "macos"))]
        type Nfds = std::ffi::c_ulong;
        unsafe extern "C" {
            fn poll(fds: *mut PollFd, nfds: Nfds, timeout: std::ffi::c_int) -> std::ffi::c_int;
        }
        let mut fd = PollFd {
            fd: 0,
            events: 1,
            revents: 0,
        };
        // The pointer addresses one initialized pollfd for the duration of the call.
        if unsafe { poll(&mut fd, 1, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd.revents & (8 | 16 | 32) != 0)
    }
    pub(super) fn read(prompt: &str) -> io::Result<String> {
        let saved = stty(&["-g"])?;
        let mut mode = Mode(Some(
            String::from_utf8(saved)
                .map_err(|_| io::Error::other("Cannot save terminal mode."))?
                .trim()
                .to_owned(),
        ));
        // Consume Ctrl-C as cancellation even without a controlling terminal.
        stty(&[
            "-echo", "-echonl", "-icanon", "-isig", "min", "0", "time", "1",
        ])?;
        let result = (|| {
            private_prompt(prompt)?;
            let mut input = io::stdin().lock();
            let mut line = Vec::new();
            loop {
                if private_cancelled() {
                    return Err(private_cancel());
                }
                let mut byte = [0];
                match input.read(&mut byte) {
                    Ok(0) => {
                        if hung_up()? {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "Private input ended.",
                            ));
                        }
                    }
                    Ok(_) => {
                        if private_unit(&mut line, u16::from(byte[0]), true)? {
                            let bytes: Vec<u8> = line.into_iter().map(|v| v as u8).collect();
                            return String::from_utf8(bytes).map_err(|_| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "Private input is not UTF-8.",
                                )
                            });
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        })();
        mode.restore()?;
        let _ = writeln!(io::stdout());
        result
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod private {
    use super::*;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{
        Foundation::{HANDLE, WAIT_FAILED, WAIT_TIMEOUT},
        System::{Console::*, Threading::WaitForSingleObject},
    };
    struct Mode {
        handle: HANDLE,
        saved: Option<u32>,
    }
    impl Mode {
        fn restore(&mut self) -> io::Result<()> {
            let Some(saved) = self.saved else {
                return Ok(());
            };
            // The process owns this stdin handle throughout the guard's lifetime.
            if unsafe { SetConsoleMode(self.handle, saved) } == 0 {
                return Err(io::Error::last_os_error());
            }
            self.saved = None;
            Ok(())
        }
    }
    impl Drop for Mode {
        fn drop(&mut self) {
            let _ = self.restore();
        }
    }
    pub(super) fn read(prompt: &str) -> io::Result<String> {
        let input = io::stdin();
        let handle = input.as_raw_handle();
        let mut saved = 0;
        // A successful GetConsoleMode initializes saved for this live console handle.
        if unsafe { GetConsoleMode(handle, &mut saved) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut mode = Mode {
            handle,
            saved: Some(saved),
        };
        if unsafe {
            SetConsoleMode(
                handle,
                saved & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            private_prompt(prompt)?;
            let mut line = Vec::new();
            loop {
                if private_cancelled() {
                    return Err(private_cancel());
                }
                match unsafe { WaitForSingleObject(handle, 100) } {
                    WAIT_TIMEOUT => continue,
                    WAIT_FAILED => return Err(io::Error::last_os_error()),
                    _ => {}
                }
                let mut event = INPUT_RECORD::default();
                let mut count = 0;
                // Read one initialized console record after readiness.
                if unsafe { ReadConsoleInputW(handle, &mut event, 1, &mut count) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                if count == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Private input ended.",
                    ));
                }
                if u32::from(event.EventType) != KEY_EVENT {
                    continue;
                }
                // KEY_EVENT selects this union member; uChar holds a UTF-16 unit.
                let key = unsafe { event.Event.KeyEvent };
                let unit = unsafe { key.uChar.UnicodeChar };
                if key.bKeyDown == 0 || unit == 0 {
                    continue;
                }
                for _ in 0..key.wRepeatCount {
                    if private_unit(&mut line, unit, false)? {
                        return String::from_utf16(&line).map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Private input is not valid Unicode.",
                            )
                        });
                    }
                }
            }
        })();
        mode.restore()?;
        let _ = writeln!(io::stdout());
        result
    }
}

#[cfg(not(any(unix, windows)))]
mod private {
    pub(super) fn read(_: &str) -> std::io::Result<String> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Private terminal input is unavailable.",
        ))
    }
}

pub(crate) fn uses_color(terminal: bool, term: Option<&str>, no_color: bool) -> bool {
    // IsTerminal and TERM do not establish Windows console ANSI processing.
    cfg!(not(windows))
        && terminal
        && !no_color
        && term.is_some_and(|term| {
            matches!(
                term,
                "ansi" | "linux" | "xterm" | "screen" | "tmux" | "rxvt"
            ) || ["xterm-", "screen-", "tmux-", "rxvt-"]
                .iter()
                .any(|prefix| term.starts_with(prefix))
        })
}

fn enabled(terminal: bool) -> bool {
    uses_color(
        terminal,
        std::env::var("TERM").ok().as_deref(),
        std::env::var_os("NO_COLOR").is_some(),
    )
}

fn write_warning(out: &mut impl Write, message: &str, color: bool) -> io::Result<()> {
    let message = crate::human(message);
    if color {
        writeln!(out, "\x1b[33mWarning: {message}\x1b[0m")
    } else {
        writeln!(out, "Warning: {message}")
    }
}

fn write_secondary(out: &mut impl Write, message: &str, color: bool) -> io::Result<()> {
    let message = crate::human(message);
    if color {
        writeln!(out, "\x1b[2m{message}\x1b[0m")
    } else {
        writeln!(out, "{message}")
    }
}

pub(crate) fn secondary(out: &mut impl Write, message: &str, terminal: bool) -> io::Result<()> {
    write_secondary(out, message, enabled(terminal))
}

pub(crate) fn warning_stdout(message: &str) -> io::Result<()> {
    let out = io::stdout();
    write_warning(&mut out.lock(), message, enabled(out.is_terminal()))
}

pub(crate) fn warning_stderr(message: &str) -> io::Result<()> {
    let out = io::stderr();
    write_warning(&mut out.lock(), message, enabled(out.is_terminal()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_path_displays_its_literal_backslashes() {
        let path = std::env::temp_dir()
            .join(format!("missing-folder-{}", std::process::id()))
            .join(if cfg!(windows) {
                "example.json"
            } else {
                "a\\b.json"
            });
        let message = file_answer(path.to_str().unwrap()).unwrap_err().to_string();
        assert!(
            message.contains(&format!("\"{}\"", path.display())),
            "{message}"
        );
    }

    #[test]
    fn private_line_cancels_edits_and_stops_at_newline() {
        let mut line = Vec::new();
        assert!(!private_unit(&mut line, 97, true).unwrap());
        assert!(private_unit(&mut line, 13, true).unwrap());
        assert_eq!(line, [97]);
        for unit in [3, 4, 26, 27] {
            assert_eq!(
                private_unit(&mut line, unit, true).unwrap_err().kind(),
                io::ErrorKind::Interrupted
            );
        }
        let mut unicode = vec![0xc3, 0xa9];
        private_unit(&mut unicode, 127, true).unwrap();
        assert!(unicode.is_empty());
        let mut utf16 = vec![0xd83d, 0xde00];
        private_unit(&mut utf16, 8, false).unwrap();
        assert!(utf16.is_empty());
        assert!(private_unit(&mut utf16, 10, false).unwrap());
        let mut full = vec![97; MAX_PROMPT_BYTES as usize / 2];
        assert_eq!(
            private_unit(&mut full, 98, true).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn prompt_line_is_read_whole_or_refused_at_the_limit() {
        let mut line = String::new();
        let mut input = "yes\nnext\n".as_bytes();
        assert_eq!(read_line(&mut input, &mut line).unwrap(), 4);
        assert_eq!(line, "yes\n");
        assert_eq!(input, b"next\n");
        assert_eq!(read_line(&mut "".as_bytes(), &mut line).unwrap(), 0);

        let limit = MAX_PROMPT_BYTES as usize;
        for longest in [format!("{}\n", "a".repeat(limit - 1)), "a".repeat(limit)] {
            line.clear();
            assert_eq!(
                read_line(&mut longest.as_bytes(), &mut line).unwrap(),
                limit
            );
        }
        assert_eq!(limit, 1_048_576);
        let too_long = "a".repeat(limit + 10);
        let mut input = too_long.as_bytes();
        line.clear();
        assert_eq!(
            read_line(&mut input, &mut line).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        // The read stops one byte past the limit and leaves the rest unread.
        assert_eq!(input.len(), 9);
    }

    #[test]
    fn warning_color_follows_its_own_stream_and_opt_out() {
        let expected = cfg!(not(windows));
        for (stdout_tty, stderr_tty) in [(false, true), (true, false)] {
            assert_eq!(
                uses_color(stdout_tty, Some("xterm"), false),
                expected && stdout_tty
            );
            assert_eq!(
                uses_color(stderr_tty, Some("xterm"), false),
                expected && stderr_tty
            );
        }
        assert!(!uses_color(true, Some("xterm"), true));
        assert!(!uses_color(true, Some("dumb"), false));
        assert!(!uses_color(true, None, false));
    }

    #[test]
    fn warnings_remain_labelled_escape_controls_and_reset_color() {
        let mut out = Vec::new();
        write_warning(&mut out, "new\nsource\x1b[0m", true).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\x1b[33mWarning: new\\nsource\\u{1b}[0m\x1b[0m\n"
        );
        let mut out = Vec::new();
        write_warning(&mut out, "refresh disabled", false).unwrap();
        assert_eq!(out, b"Warning: refresh disabled\n");
    }

    #[test]
    fn secondary_text_preserves_controls_and_resets_muted_style() {
        let mut out = Vec::new();
        write_secondary(&mut out, "phase\n\x1b[0m", true).unwrap();
        assert_eq!(out, b"\x1b[2mphase\\n\\u{1b}[0m\x1b[0m\n");
        let mut out = Vec::new();
        write_secondary(
            &mut out,
            "Recorded inventory refresh phase: prepared",
            false,
        )
        .unwrap();
        assert_eq!(out, b"Recorded inventory refresh phase: prepared\n");
    }
}
