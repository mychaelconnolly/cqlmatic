"""Tries the interactive questions, the hidden key entry, the saved key and the hooks on Windows."""

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests/support"))
import terminal  # noqa: E402

exe = str(Path(sys.argv[1]).resolve())
root = Path(tempfile.mkdtemp(prefix="it's a test "))
failed = []


def report(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name, flush=True)
    if not ok:
        failed.append(name)
        print("      " + str(detail).replace("\n", "\n      "), flush=True)


def profile(name):
    folder = root / name
    folder.mkdir(exist_ok=True)
    keys = ("HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME")
    return folder, {key: str(folder) for key in keys} | {"CLAUDE_CONFIG_DIR": None, "CODEX_HOME": None, "COPILOT_HOME": None}


def play(name, steps, arguments, folder, changes):
    try:
        return terminal.play(steps, changes, str(folder), arguments)
    except SystemExit as error:
        report(name, False, error)
        return None


def attempt(name, check):
    try:
        check()
    except Exception as error:  # a broken check must not hide the others
        report(name, False, repr(error))


def ctrl_c():
    for label, arguments, steps, code in [
        ("inventory question", ["env", "inventory"], [["Choose:", "scout\n"], ["Falcon cloud", "\x03"]], 2),
        ("first menu", ["env", "inventory"], [["Choose:", "\x03"]], 2),
        ("key menu", ["env", "inventory", "--setup-key"], [["Choose:", "\x03"]], 2),
        ("setup", ["setup"], [["> ", "\x03"]], 1),
        ("setup, key menu", ["setup"], [["> ", "k\n"], ["Choose:", "\x03"]], 1),
    ]:
        folder, changes = profile("ctrl-c")
        state = folder / "state.json"
        done = play(label, steps, [exe, *arguments, "--state", str(state)], folder, changes)
        if done:
            ok = done[0] == code and "Cancelled" in done[1] and not state.exists()
            report(f"Ctrl+C leaves the {label}", ok, done)


AGAIN = "import subprocess,sys; c=subprocess.call(sys.argv[1:]); print('code',c); print('typed',input('again: '))"


def hidden():
    for label, last, wanted in [
        ("Ctrl+C", "\x03", "Cancelled. Nothing saved."),
        ("Escape", "\x1b", "Cancelled. Nothing saved."),
        ("an empty answer", "\n", "Nothing saved."),
    ]:
        folder, changes = profile("hidden")
        steps = [["Choose:", "1\n"], ["Client ID:", "made-up-client\n"], ["Client secret:", last], ["again: ", "next\n"]]
        arguments = [sys.executable, "-c", AGAIN, exe, "env", "inventory", "--setup-key", "--state", str(folder / "state.json")]
        done = play(f"hidden input, {label}", steps, arguments, folder, changes)
        if done:
            code, text = done
            report(f"hidden input ends with {label}", wanted in text, text)
            report(f"hidden input is not shown ({label})", "made-up-client" not in text, text)
            report(f"typed text is shown again afterwards ({label})", text.count("next") == 2, text)


def saved_key():
    folder, changes = profile("saved key")
    state = str(folder / "state.json")
    enter = [
        ["Choose:", "1\n"], ["Client ID:", "made-up-client\n"], ["Client secret:", "made-up-value\n"],
        ["Base URL", "us1\n"],
    ]  # fmt: skip
    command = [exe, "env", "inventory", "--setup-key", "--state"]
    done = play("saving a key", enter, [*command, state], folder, changes)
    if not done:
        return
    report("a key is saved in Windows Credential Manager", done[0] == 0 and "Key saved" in done[1], done)
    listed = subprocess.run(["cmdkey", "/list"], capture_output=True, text=True).stdout
    print("      entries:", re.findall(r"\S*parser-\w{8}", listed))
    again = [["Choose:", "1\n"], ["Replace the saved key", "n\n"]]
    done = play("the saved key is found", again, [*command, state], folder, changes)
    if done:
        report("the saved key is found with the same path", "Saved key unchanged." in done[1], done)
    for label, path in [("capital letters", state.upper()), ("forward slashes", state.replace("\\", "/"))]:
        done = play(f"the saved key is found ({label})", again, [*command, path], folder, changes)
        if done:
            report(f"the saved key is found with {label}", "Saved key unchanged." in done[1], done)


def quoted_path():
    folder, changes = profile("quoted path")
    request = folder / "saved inventory request.json"
    request.write_bytes(Path("examples/inventory/init.request.json").read_bytes())
    for quote in ('"', "'", ""):
        state = folder / f"state-{ord(quote or '-')}.json"
        steps = [["Choose:", "request\n"], ["Inventory request file:", "missing.json\n"],
                 ["Inventory request file:", f"{quote}{request}{quote}\n"]]  # fmt: skip
        done = play("a pasted path", steps, [exe, "env", "inventory", "--state", str(state)], folder, changes)
        if done:
            report(f"a pasted path works with quote {quote!r}", done[0] == 0 and state.exists(), done)


def hooks():
    folder, changes = profile("hooks")
    environment = {k: v for k, v in {**os.environ, **changes}.items() if v is not None}
    state = folder / "inventory of o'brien" / "state.json"
    state.parent.mkdir()
    request = {"schema_version": 1, "action": {
        "kind": "confirm-target", "environment": {"cloud": "us1", "tenant": "0" * 32, "view": "search-all"},
        "scope": "selected-sources", "context": "Synthetic", "expected_sources": [{"repo": "alpha", "type": "logs"}],
    }}  # fmt: skip
    done = subprocess.run(
        [exe, "env", "inventory", "--state", str(state), "--request", "-", "--json"],
        input=json.dumps(request).encode(), capture_output=True, env=environment,
    )  # fmt: skip
    report("an inventory in a folder with an apostrophe", done.returncode == 0, done)
    query = 'user.name="José Müller" | count() | sort(host.name)'
    payload = {
        "session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "mcp__cs-mcp__falcon_search_ngsiem",
        "tool_input": {"repository": "search-all", "query_string": query, "start": "2026-01-01T00:00:00Z", "end": "2026-01-01T01:00:00Z"},
    }  # fmt: skip
    after = payload | {
        "hook_event_name": "PostToolUse", "tool_input": payload["tool_input"] | {"query_string": '#repo=alpha #type=logs | user.name="José" | head(5)'},
        "tool_response": {"content": [{"type": "text", "text": json.dumps({"result": [{"user.name": "José", "n": 1}]})}]},
    }  # fmt: skip
    for client in ("claude-code", "codex"):
        base = [exe, "env", "capture", "--client", client, "--server", "cs-mcp", "--state", str(state)]
        done = subprocess.run([*base, "--install"], capture_output=True, env=environment)
        report(f"{client}: install", done.returncode == 0, done)
        command = json.loads(done.stdout)["command"]
        for shell in ("powershell", "pwsh"):
            for name, sent in (("guard", payload), ("capture", after)):
                done = subprocess.run(
                    [shell, "-NoProfile", "-NonInteractive", "-Command", command],
                    input=json.dumps(sent, ensure_ascii=False).encode(), capture_output=True, env=environment,
                )  # fmt: skip
                print(f"      {client}, {shell}, {name}: exit {done.returncode}, {len(done.stdout)} bytes, stderr {done.stderr[:200]!r}")
                if name == "guard":
                    text = done.stdout.decode("utf-8", "replace")
                    report(f"{client}: the guard answers in {shell}", '"hookSpecificOutput"' in text, text)
                    if text:
                        print("      " + json.dumps(json.loads(text))[:600])
        done = subprocess.run([*base, "--check", "--json"], capture_output=True, env=environment)
        report(f"{client}: check", done.returncode == 0, done.stdout.decode())
    tally = list(state.parent.rglob("tally.json"))
    print("      tally:", [json.loads(path.read_text()) for path in tally])
    saved = json.loads(state.read_text(encoding="utf-8"))
    report("the capture hook records a search", bool(saved.get("captured_observations")), sorted(saved))


ECHO = r"""
import json, sys
for line in sys.stdin:
    message = json.loads(line)
    if message.get("method") == "tools/call":
        rows = json.dumps({"result": [{"user.name": "José", "n": 1}]})
        answer = {"jsonrpc": "2.0", "id": message["id"], "result": {"content": [{"type": "text", "text": rows}]}}
    else:
        answer = {"jsonrpc": "2.0", "id": message.get("id"), "result": {}}
    sys.stdout.buffer.write((json.dumps(answer, ensure_ascii=False) + "\n").encode()); sys.stdout.buffer.flush()
"""


def pass_through():
    folder, changes = profile("pass-through")
    environment = {k: v for k, v in {**os.environ, **changes}.items() if v is not None}
    state = folder / "state.json"
    request = {"schema_version": 1, "action": {
        "kind": "confirm-target", "environment": {"cloud": "us1", "tenant": "0" * 32, "view": "search-all"},
        "scope": "selected-sources", "context": "Synthetic", "expected_sources": [{"repo": "alpha", "type": "logs"}],
    }}  # fmt: skip
    subprocess.run(
        [exe, "env", "inventory", "--state", str(state), "--request", "-", "--json"],
        input=json.dumps(request).encode(), capture_output=True, env=environment, check=True,
    )  # fmt: skip
    server = folder / "server.py"
    server.write_text(ECHO, encoding="utf-8")
    batch = folder / "server.cmd"
    batch.write_text(f'@"{sys.executable}" "%~dp0server.py"\r\n')
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "falcon_search_ngsiem", "arguments": {
        "repository": "search-all", "query_string": '#repo=alpha #type=logs | user.name="José" | head(5)',
        "start": "2026-01-01T00:00:00Z", "end": "2026-01-01T01:00:00Z",
    }}}  # fmt: skip
    lines = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, call]
    sent = "".join(json.dumps(line, ensure_ascii=False) + "\n" for line in lines).encode()
    for label, command in [("python", [sys.executable, str(server)]), ("a .cmd file", [str(batch)])]:
        done = subprocess.run(
            [exe, "env", "pass-through", "--state", str(state), "--", *command], input=sent, capture_output=True,
            env=environment, timeout=60,
        )  # fmt: skip
        answers = [json.loads(line) for line in done.stdout.decode().splitlines()]
        report(f"the pass-through relays with {label}", done.returncode == 0 and len(answers) == 2, done)
    saved = json.loads(state.read_text(encoding="utf-8"))
    report("the pass-through records the search", bool(saved.get("captured_observations")), sorted(saved))


for name, check in [
    ("Ctrl+C", ctrl_c), ("hidden input", hidden), ("saved key", saved_key), ("quoted path", quoted_path),
    ("hooks", hooks), ("pass-through", pass_through),
]:  # fmt: skip
    print(f"== {name}", flush=True)
    attempt(name, check)
print(f"{len(failed)} failed")
