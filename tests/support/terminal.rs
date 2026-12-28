use std::process::Command;

/// Plays each `(text, keys)` step in a terminal of its own: waits until `text` appears after the
/// previous step, then types `keys`. Returns the exit code and everything the terminal showed.
/// A program that still runs 20 seconds after the last step is stopped, with exit code -9.
pub fn play(command: &Command, steps: &[(&str, &str)]) -> (i32, String) {
    const SCRIPT: &str = r#"
import json, os, pty, select, signal, sys, time
steps, changes, folder = json.loads(sys.argv[1]), json.loads(sys.argv[2]), sys.argv[3]
environment = {k: v for k, v in {**os.environ, **changes}.items() if v is not None}
pid, terminal = pty.fork()
if pid == 0:
    if folder: os.chdir(folder)
    os.execve(sys.argv[4], sys.argv[4:], environment)
log, seen = b'', 0
def read():
    global log
    if not select.select([terminal], [], [], .1)[0]: return True
    try: data = os.read(terminal, 65536)
    except OSError: data = b''
    log += data
    return data != b''
def wait(text):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if text and text in log[seen:]: return 'shown'
        if not read(): return 'ended'
    return 'silent'
for text, keys in steps:
    text = text.encode()
    if wait(text) != 'shown':
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        sys.exit(f'No {text} after:\n{log.decode("utf-8", "replace")}')
    seen = log.index(text, seen) + len(text)
    os.write(terminal, keys.encode())
if wait(b'') == 'silent':
    os.kill(pid, signal.SIGKILL)
code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
print(json.dumps([code, log.decode('utf-8', 'replace').replace('\r\n', '\n')]))
"#;
    let environment: serde_json::Map<_, _> = command
        .get_envs()
        .map(|(name, value)| {
            let value = value.map(|value| value.to_str().unwrap());
            (name.to_str().unwrap().to_owned(), value.into())
        })
        .collect();
    let output = Command::new("python3")
        .args(["-c", SCRIPT])
        .arg(serde_json::to_string(steps).unwrap())
        .arg(serde_json::to_string(&environment).unwrap())
        .arg(command.get_current_dir().unwrap_or("".as_ref()))
        .arg(command.get_program())
        .args(command.get_args())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
