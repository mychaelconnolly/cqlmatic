use std::process::Command;

/// Plays each `(text, keys)` step in a terminal of its own: waits until `text` appears after the
/// previous step, then types `keys`. Returns the exit code and everything the terminal showed.
/// A program that still runs 20 seconds after the last step is stopped, with exit code -9.
pub fn play(command: &Command, steps: &[(&str, &str)]) -> (i32, String) {
    let environment: serde_json::Map<_, _> = command
        .get_envs()
        .map(|(name, value)| {
            let value = value.map(|value| value.to_str().unwrap());
            (name.to_str().unwrap().to_owned(), value.into())
        })
        .collect();
    let output = Command::new(if cfg!(windows) { "python" } else { "python3" })
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/terminal.py"))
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
