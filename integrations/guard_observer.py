"""Optional host observer for the paired Claude Code or Codex hooks. See docs/SETUP.md.

Boundary: a hook process that never starts or is killed externally cannot report its own failure,
so observer logs always declare `incomplete: true`. For recognized pre-search calls that reach
this wrapper, child launch errors, timeouts, nonzero exits, oversized stdout, and invalid reply
envelopes are never forwarded; instead the wrapper logs the failure (when opted in via `--init`)
and emits one fixed, redacted `additionalContext` notice with no permission decision.
"""

import datetime
import hashlib
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time

LIMIT = 16 * 1024 * 1024
MAX_OUTPUT_BYTES = 64 * 1024
GUARD_TIMEOUT_SECONDS = 3.0 if os.name == "nt" else 4.0
CAPTURE_TIMEOUT_SECONDS = 30.0
CLIENTS = ("claude-code", "codex")
SEARCH = "falcon_search_ngsiem"
GUARD_EVENT = "PreToolUse"
POST_EVENTS = ("PostToolUse", "PostToolUseFailure")
PROBE_ID = "cqlmatic-guard-health-check"
# The first sentence is the same in every release. The guard can be of another one.
GUARD_FAILURE_START = "CQLmatic pre-search check failed and did not verify this search."
GUARD_FAILURE_NOTICE = (
    f"{GUARD_FAILURE_START} "
    "The search was not blocked; do not treat this as a clean check. "
    "Run `cqlmatic check` on the query. To inspect the guard, run "
    "`cqlmatic env capture --client CLIENT --server SERVER --check` with the --client, --server "
    "and, if set, --state values of this hook's command in the client's hook settings."
)
FAILURE_ENVELOPE = (
    json.dumps(
        {
            "hookSpecificOutput": {
                "additionalContext": GUARD_FAILURE_NOTICE,
                "hookEventName": GUARD_EVENT,
            }
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    + b"\n"
)


def encode(obj):
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def header(client):
    if client not in CLIENTS:
        raise ValueError(f"Unsupported client: {client!r}")
    # A hook process cannot observe a host that skipped it or killed it before startup.
    return (
        encode(
            dict(
                record="header",
                format="cqlmatic-guard-events-v1",
                schema_version=1,
                client=client,
                hook_scope="paired-hooks",
                rotated=False,
                incomplete=True,
            )
        )
        + b"\n"
    )


def initialize(path, client):
    if client not in CLIENTS:
        raise ValueError(f"Unsupported client: {client!r}")
    with open(path, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as out:
        out.write(header(client))


def append(path, client, event):
    if not path or client not in CLIENTS:
        return
    flags = (
        os.O_RDWR
        | os.O_APPEND
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    with os.fdopen(os.open(path, flags), "r+b", buffering=0) as log:
        if not stat.S_ISREG(os.fstat(log.fileno()).st_mode):
            return
        locked = False
        # Serialize concurrent hook processes without spending the guard deadline on a busy log.
        for attempt in range(5):
            try:
                if os.name == "nt":
                    import msvcrt

                    log.seek(0)
                    msvcrt.locking(log.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(log, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError:
                if attempt == 4:
                    return
                time.sleep(0.005)
        try:
            expected = header(client)
            line = encode(event) + b"\n"
            log.seek(0)
            if (
                log.read(len(expected)) == expected
                and log.seek(0, os.SEEK_END) + len(line) <= LIMIT
            ):
                log.write(line)
        finally:
            if locked and os.name == "nt":
                try:
                    import msvcrt

                    log.seek(0)
                    msvcrt.locking(log.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass


def identity(value):
    if isinstance(value, str) and value.strip():
        return hashlib.sha256(value.encode("utf-8")).hexdigest()
    return None


def _has_control_char(text):
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _parse_capture_flags(tail):
    client = None
    server = None
    state = None
    idx = 0
    while idx < len(tail):
        token = tail[idx]
        if token in ("--client", "--server", "--state"):
            if idx + 1 >= len(tail):
                return None
            flag, value = token, tail[idx + 1]
            idx += 2
        elif token.startswith(("--client=", "--server=", "--state=")):
            flag, value = token.split("=", 1)
            idx += 1
        else:
            return None
        if flag == "--client":
            if client is not None or value not in CLIENTS:
                return None
            client = value
        elif flag == "--server":
            if server is not None or not value or _has_control_char(value):
                return None
            server = value
        elif flag == "--state":
            if state is not None or _has_control_char(value):
                return None
            state = value
    if client is None or server is None:
        return None
    return client, server


def parse_capture_command(command):
    """Validate `[launcher..., 'env', 'capture', --client ..., --server ..., [--state ...]]`.

    Supports single executables (including paths with spaces) and documented multi-token launchers
    such as `node .../cqlmatic.cjs`, `npx [--yes] cqlmatic[@ver]`, `npm --silent run NAME --`, and
    `env [VAR=VAL ...] <launcher>`, while rejecting missing/unsupported clients, missing servers,
    or non-hook capture modes (`--install`, `--check`, `--guard-events`).
    """
    if not isinstance(command, (list, tuple)) or len(command) < 4:
        return None
    if not all(isinstance(tok, str) and "\x00" not in tok for tok in command):
        return None
    matches = [
        i
        for i in range(1, len(command) - 1)
        if command[i] == "env" and command[i + 1] == "capture"
    ]
    for idx in reversed(matches):
        launcher = command[:idx]
        if not launcher[0] or not launcher[0].strip():
            continue
        parsed = _parse_capture_flags(command[idx + 2 :])
        if parsed is not None:
            client, server = parsed
            return list(command), client, server
    return None


def expected_server_token(client, server):
    return server.replace("-", "_") if client == "codex" else server


def extract_search(hook, client, server):
    """Return `(tool_name, search_arguments)` if `hook` is a recognized search for `(client, server)`."""
    tool = hook.get("tool_name")
    tool_input = hook.get("tool_input")
    if not isinstance(tool, str) or not isinstance(tool_input, dict):
        return None
    token = expected_server_token(client, server)
    direct_name = f"mcp__{token}__{SEARCH}"
    gateway_name = f"mcp__{token}__execute_tool"
    if tool == direct_name:
        search_args = tool_input
    elif tool == gateway_name:
        if tool_input.get("name") != SEARCH:
            return None
        search_args = tool_input.get("arguments")
        if not isinstance(search_args, dict):
            return None
    else:
        return None
    if not isinstance(search_args.get("query_string"), str):
        return None
    return tool, search_args


def _is_synthetic_probe(hook):
    session = hook.get("session_id")
    call = hook.get("tool_use_id") or hook.get("call_id")
    return session == PROBE_ID and call == PROBE_ID


def record(path, client, hook, tool, search_args, phase, result, elapsed):
    if _is_synthetic_probe(hook):
        return
    session = hook.get("session_id")
    call = hook.get("tool_use_id") or hook.get("call_id")
    event = dict(
        timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        session_id=identity(session),
        call_id=identity(call),
        tool_name=tool,
        arguments_sha256=hashlib.sha256(encode(search_args)).hexdigest(),
    )
    if phase == GUARD_EVENT:
        event.update(event="guard_outcome", outcome=result, duration_ms=max(0, int(elapsed)))
    elif phase in POST_EVENTS:
        event.update(event="tool_call", executed=True)
    else:
        return
    append(path, client, event)


def _reject_constant(value):
    raise ValueError(f"Unsupported JSON constant: {value}")


def _strict_object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def validate_guard_output(returncode, stdout, oversized=False):
    """Validate child exit and complete PreToolUse envelope before forwarding.

    Returns `(outcome, bytes_to_forward)`. Failed, oversized, nonzero, or malformed child bytes
    are discarded and replaced with `FAILURE_ENVELOPE`.
    """
    if oversized or returncode != 0:
        return "hook_failed", FAILURE_ENVELOPE
    if not stdout or not stdout.strip():
        return "unknown", b""
    try:
        text = stdout.decode("utf-8")
        envelope = json.loads(
            text,
            parse_constant=_reject_constant,
            object_pairs_hook=_strict_object_pairs,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        return "hook_failed", FAILURE_ENVELOPE
    if not isinstance(envelope, dict) or set(envelope.keys()) != {"hookSpecificOutput"}:
        return "hook_failed", FAILURE_ENVELOPE
    reply = envelope["hookSpecificOutput"]
    if not isinstance(reply, dict) or reply.get("hookEventName") != GUARD_EVENT:
        return "hook_failed", FAILURE_ENVELOPE
    keys = set(reply.keys())
    if keys == {"hookEventName", "permissionDecision", "permissionDecisionReason"}:
        reason = reply.get("permissionDecisionReason")
        if (
            reply.get("permissionDecision") == "deny"
            and isinstance(reason, str)
            and reason.strip()
        ):
            return "denied", stdout
        return "hook_failed", FAILURE_ENVELOPE
    if keys == {"hookEventName", "additionalContext"}:
        context = reply.get("additionalContext")
        if isinstance(context, str) and context.strip():
            if context.startswith(GUARD_FAILURE_START):
                return "hook_failed", stdout
            return "advisory", stdout
        return "hook_failed", FAILURE_ENVELOPE
    return "hook_failed", FAILURE_ENVELOPE


def _terminate_tree(proc):
    if os.name == "nt":
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=0.5,
                creationflags=flags,
            )
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass


def _run_child(command, data, timeout):
    cmd = list(command)
    if (
        os.name == "nt"
        and not os.path.isabs(cmd[0])
        and os.sep not in cmd[0]
        and "/" not in cmd[0]
    ):
        resolved = shutil.which(cmd[0])
        if resolved:
            cmd[0] = resolved
    popen_kwargs = dict(
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    if os.name == "nt":
        popen_kwargs["creationflags"] = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
    else:
        popen_kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
    except OSError:
        return "launch_failed", None, b""

    def _write_stdin():
        stream = proc.stdin
        if stream is None:
            return
        try:
            stream.write(data)
            stream.flush()
        except OSError:
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    chunks = []
    oversized = threading.Event()
    stdout_done = threading.Event()

    def _read_stdout():
        stream = proc.stdout
        if stream is None:
            stdout_done.set()
            return
        total = 0
        try:
            while True:
                chunk = stream.read(min(8192, MAX_OUTPUT_BYTES + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_OUTPUT_BYTES:
                    oversized.set()
                    break
                chunks.append(chunk)
        except OSError:
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass
            stdout_done.set()

    writer = threading.Thread(target=_write_stdin, daemon=True)
    reader = threading.Thread(target=_read_stdout, daemon=True)
    writer.start()
    reader.start()

    deadline = time.monotonic() + timeout
    timed_out = False
    if not stdout_done.wait(timeout=max(0.0, deadline - time.monotonic())):
        timed_out = True
    elif not oversized.is_set():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = proc.poll() is None
        else:
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True

    if oversized.is_set():
        _terminate_tree(proc)
        try:
            proc.wait(timeout=0.2)
        except subprocess.TimeoutExpired:
            pass
        return "oversized", None, b""

    if timed_out:
        _terminate_tree(proc)
        try:
            proc.wait(timeout=0.2)
        except subprocess.TimeoutExpired:
            pass
        return "timeout", None, b""

    reader.join(timeout=0.1)
    writer.join(timeout=0.1)
    if proc.returncode is None:
        try:
            proc.wait(timeout=0.1)
        except subprocess.TimeoutExpired:
            _terminate_tree(proc)
            return "timeout", None, b""
    return "completed", proc.returncode, b"".join(chunks)


def forward(path, command, data, timeout=None):
    parsed = parse_capture_command(command)
    if parsed is None:
        return b""
    validated_command, client, server = parsed
    if not isinstance(data, (bytes, bytearray)) or len(data) > LIMIT:
        return b""
    data = bytes(data)
    try:
        hook = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return b""
    if not isinstance(hook, dict):
        return b""
    phase = hook.get("hook_event_name")
    if phase not in (GUARD_EVENT, *POST_EVENTS):
        return b""

    search = extract_search(hook, client, server)
    if phase == GUARD_EVENT:
        if search is None:
            return b""
        tool, search_args = search
        started = time.monotonic()
        budget = GUARD_TIMEOUT_SECONDS if timeout is None else float(timeout)
        status, returncode, stdout = _run_child(validated_command, data, budget)
        if status == "timeout":
            result, reply = "timeout", FAILURE_ENVELOPE
        elif status == "launch_failed":
            result, reply = "launch_failed", FAILURE_ENVELOPE
        elif status == "oversized":
            result, reply = "hook_failed", FAILURE_ENVELOPE
        else:
            result, reply = validate_guard_output(returncode, stdout)
        elapsed_ms = int((time.monotonic() - started) * 1000)
        try:
            record(path, client, hook, tool, search_args, phase, result, elapsed_ms)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            pass  # Losing an observation must never suppress the guard's denial or change its output.
        return reply

    # PostToolUse / PostToolUseFailure: run child capture bounded, never forward stdout or emit a PreToolUse notice.
    budget = CAPTURE_TIMEOUT_SECONDS if timeout is None else float(timeout)
    if search is not None:
        tool, search_args = search
        try:
            record(path, client, hook, tool, search_args, phase, None, 0)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            pass
    _run_child(validated_command, data, budget)
    return b""


if __name__ == "__main__":
    if (
        len(sys.argv) == 4
        and sys.argv[1] == "--init"
        and sys.argv[2]
        and sys.argv[3] in CLIENTS
    ):
        initialize(sys.argv[2], sys.argv[3])
    elif (
        len(sys.argv) >= 3
        and sys.argv[1]
        and parse_capture_command(sys.argv[2:]) is not None
    ):
        payload = sys.stdin.buffer.read(LIMIT + 1)
        if len(payload) <= LIMIT:
            sys.stdout.buffer.write(forward(sys.argv[1], sys.argv[2:], payload))
    else:
        sys.exit(
            "Use --init FILE CLIENT or FILE LAUNCHER... env capture --client CLIENT --server NAME [--state FILE]"
        )
