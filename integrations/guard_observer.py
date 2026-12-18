"""Optional host observer for the paired Claude Code or Codex hooks. See docs/SETUP.md."""

import datetime
import hashlib
import json
import os
import stat
import subprocess
import sys
import time

LIMIT = 16 * 1024 * 1024
CLIENTS = ("claude-code", "codex")
SEARCH = "falcon_search_ngsiem"


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def header(client):
    # A hook process cannot observe a host that skipped it or killed it before startup.
    return encode(dict(record="header", format="cqlmatic-guard-events-v1", schema_version=1,
                       client=client, hook_scope="paired-hooks", rotated=False, incomplete=True)) + b"\n"


def initialize(path, client):
    with open(path, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as out:
        out.write(header(client))


def append(path, client, event):
    flags = os.O_RDWR | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "r+b", buffering=0) as log:
        if not stat.S_ISREG(os.fstat(log.fileno()).st_mode):
            return
        # Serialize concurrent hook processes without spending the guard deadline on a busy log.
        for attempt in range(5):
            try:
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(log.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(log, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if attempt == 4:
                    return
                time.sleep(0.005)
        expected = header(client)
        line = encode(event) + b"\n"
        if log.read(len(expected)) == expected and log.seek(0, os.SEEK_END) + len(line) <= LIMIT:
            log.write(line)


def identity(value):
    if isinstance(value, str) and value.strip():
        return hashlib.sha256(value.encode()).hexdigest()
    return None


def record(path, client, hook, result, elapsed):
    phase = hook.get("hook_event_name")
    if phase not in ("PreToolUse", "PostToolUse"):
        return
    session = hook.get("session_id")
    call = hook.get("tool_use_id") or hook.get("call_id")
    if session == call == "cqlmatic-guard-health-check":
        return
    tool = hook["tool_name"]
    args = hook["tool_input"]
    if tool.endswith("__execute_tool") and args.get("name") == SEARCH:
        args = args["arguments"]
    elif not tool.endswith("__" + SEARCH):
        return
    if not tool.startswith("mcp__") or not isinstance(args, dict):
        return
    event = dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                 session_id=identity(session), call_id=identity(call), tool_name=tool,
                 arguments_sha256=hashlib.sha256(encode(args)).hexdigest())
    if phase == "PreToolUse":
        event.update(event="guard_outcome", outcome=result, duration_ms=elapsed)
    else:
        event.update(event="tool_call", executed=True)
    append(path, client, event)


def outcome(process):
    if process.returncode:
        return "hook_failed"
    if not process.stdout.strip():
        return "unknown"
    reply = json.loads(process.stdout)["hookSpecificOutput"]
    if reply.get("permissionDecision") == "deny":
        return "denied"
    return "advisory" if reply.get("additionalContext") else "unknown"


def forward(path, command, data):
    started = time.monotonic()
    try:
        hook = json.loads(data)
        guard = hook.get("hook_event_name") == "PreToolUse"
    except (ValueError, AttributeError, RecursionError):
        return b""
    output = b""
    try:
        proc = subprocess.run(command, input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=4 if guard else None)
        output = proc.stdout
        result = outcome(proc)
    except subprocess.TimeoutExpired:
        result = "timeout"
    except OSError:
        result = "launch_failed"
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        result = "hook_failed"
    try:
        client = command[command.index("--client") + 1]
        record(path, client, hook, result, int((time.monotonic() - started) * 1000))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError):
        pass  # Losing an observation must never suppress the guard's denial or change its output.
    return output


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--init" and sys.argv[3] in CLIENTS:
        initialize(sys.argv[2], sys.argv[3])
    elif sys.argv[3:5] == ["env", "capture"]:
        payload = sys.stdin.buffer.read(LIMIT + 1)
        if len(payload) <= LIMIT:
            sys.stdout.buffer.write(forward(sys.argv[1], sys.argv[2:], payload))
    else:
        sys.exit("Use --init FILE CLIENT or FILE EXECUTABLE env capture --client CLIENT --server NAME")
