import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "integrations" / "guard_observer.py"
SPEC = importlib.util.spec_from_file_location("guard_observer", SCRIPT)
observer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observer)

FAILURE_NOTICE = (
    "CQLmatic pre-search check failed and did not verify this search. "
    "The search was not blocked; do not treat this as a clean check. "
    "Run `cqlmatic check` on the query. To inspect the guard, run "
    "`cqlmatic env capture --client CLIENT --server SERVER --check` with the --client, --server "
    "and, if set, --state values of this hook's command in the client's hook settings."
)
EARLIER_NOTICE = (
    "CQLmatic pre-search check failed and did not verify this search. "
    "The search was not blocked; do not treat this as a clean check. "
    "Run cqlmatic check on the query and cqlmatic env capture --check to inspect the guard."
)

VALID_DENY = json.dumps(
    {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": "CQLmatic check blocked this search:\n- CQL_SORT_HEAD: synthetic",
        }
    }
).encode("ascii") + b"\n"

VALID_ADVISORY = json.dumps(
    {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext": "CQLmatic check found the issues below and did not block this search.\n- CQL_GROUPBY_LIMIT: synthetic",
        }
    }
).encode("ascii") + b"\n"

VALID_FAILURE_ENVELOPE = json.dumps(
    {
        "hookSpecificOutput": {
            "additionalContext": FAILURE_NOTICE,
            "hookEventName": "PreToolUse",
        }
    }
).encode("ascii") + b"\n"

FAKE_CHILD_CODE = r'''
import json, os, subprocess, sys, time

mode = sys.argv[1]
extra = sys.argv[2] if len(sys.argv) > 2 else ""
_ = sys.stdin.buffer.read()

if mode == "deny":
    sys.stdout.buffer.write(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": "CQLmatic check blocked this search:\n- CQL_SORT_HEAD: synthetic",
        }
    }).encode("ascii") + b"\n")
elif mode == "advisory":
    sys.stdout.buffer.write(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext": "CQLmatic check found the issues below and did not block this search.\n- CQL_GROUPBY_LIMIT: synthetic",
        }
    }).encode("ascii") + b"\n")
elif mode == "guard_failure_notice":
    sys.stdout.buffer.write(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext": extra,
        }
    }).encode("ascii") + b"\n")
elif mode == "silent":
    pass
elif mode == "whitespace":
    sys.stdout.buffer.write(b"   \n\t ")
elif mode == "invalid_json":
    sys.stdout.buffer.write(b"{not-valid-json\n")
elif mode == "raw_payload":
    sys.stdout.buffer.write(extra.encode("utf-8"))
elif mode == "non_utf8":
    sys.stdout.buffer.write(b"\xff\xfe{\"hookSpecificOutput\":{}}\n")
elif mode == "oversized":
    sys.stdout.buffer.write(b" " * (70 * 1024))
elif mode == "nonzero_with_deny":
    sys.stdout.buffer.write(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": "CQL_SORT_HEAD",
        }
    }).encode("ascii") + b"\n")
    sys.stdout.buffer.flush()
    sys.exit(1)
elif mode == "nonzero_with_garbage":
    sys.stdout.buffer.write(b"panic: leaked internal path /secret/state.json\n")
    sys.stdout.buffer.flush()
    sys.exit(101)
elif mode == "timeout_with_grandchild":
    subprocess.Popen(
        [sys.executable, "-c",
         "import os, pathlib, sys, time; pathlib.Path(sys.argv[1]).write_text(str(os.getpid()), encoding='utf-8'); time.sleep(30)",
         extra],
        stdin=subprocess.DEVNULL,
        stdout=sys.stdout,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(30)
elif mode == "exit_leaving_grandchild":
    subprocess.Popen(
        [sys.executable, "-c",
         "import os, pathlib, sys, time; pathlib.Path(sys.argv[1]).write_text(str(os.getpid()), encoding='utf-8'); time.sleep(30)",
         extra],
        stdin=subprocess.DEVNULL,
        stdout=sys.stdout,
        stderr=subprocess.DEVNULL,
    )
    sys.exit(0)
elif mode == "post_noisy":
    sys.stdout.buffer.write(b"unexpected post stdout\n")
elif mode == "post_fail":
    sys.stdout.buffer.write(b"post crash bytes\n")
    sys.stdout.buffer.flush()
    sys.exit(2)
'''


def _pid_alive(pid):
    if pid <= 0:
        return False
    if os.name == "nt":
        proc = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return f'"{pid}"' in proc.stdout
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class ObserverRealChildren(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.path = self.root / "host events.jsonl"
        observer.initialize(self.path, "claude-code")
        self.child = self.root / "fake child.py"
        self.child.write_text(FAKE_CHILD_CODE, encoding="utf-8")

    def make_hook(
        self,
        phase="PreToolUse",
        client="claude-code",
        server="sample",
        gateway=True,
        session="private-session",
        call="private-call",
        query="private-query",
    ):
        token = server.replace("-", "_") if client == "codex" else server
        search_args = {"query_string": query, "repository": "synthetic-view"}
        if gateway:
            tool_name = f"mcp__{token}__execute_tool"
            tool_input = {"name": "falcon_search_ngsiem", "arguments": search_args}
        else:
            tool_name = f"mcp__{token}__falcon_search_ngsiem"
            tool_input = search_args
        hook = {
            "hook_event_name": phase,
            "session_id": session,
            "tool_use_id": call,
            "tool_name": tool_name,
            "tool_input": tool_input,
        }
        if phase == "PostToolUse":
            hook["tool_response"] = json.dumps({"result": []})
        elif phase == "PostToolUseFailure":
            hook["error"] = "synthetic failure"
        return hook

    def child_command(
        self,
        mode,
        extra="",
        client="claude-code",
        server="sample",
        state=None,
    ):
        cmd = [sys.executable, str(self.child), mode]
        if extra != "":
            cmd.append(extra)
        cmd.extend(["env", "capture", "--client", client, "--server", server])
        if state is not None:
            cmd.extend(["--state", str(state)])
        return cmd

    def run_observer_cli(self, log_path, command, payload_bytes):
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(log_path), *command],
            input=payload_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )

    def events(self, path=None):
        target = path or self.path
        raw = target.read_text(encoding="utf-8")
        self.assertNotIn("private-", raw)
        lines = raw.splitlines()
        hdr = json.loads(lines[0])
        self.assertEqual(hdr["incomplete"], True)
        return [json.loads(line) for line in lines[1:]]

    def assert_failure_notice(self, out_bytes):
        parsed = json.loads(out_bytes.decode("ascii"))
        self.assertEqual(set(parsed.keys()), {"hookSpecificOutput"})
        inner = parsed["hookSpecificOutput"]
        self.assertEqual(set(inner.keys()), {"hookEventName", "additionalContext"})
        self.assertEqual(inner["hookEventName"], "PreToolUse")
        self.assertEqual(inner["additionalContext"], FAILURE_NOTICE)
        self.assertNotIn("private-", out_bytes.decode("ascii"))

    def test_invalid_json_wrong_shape_nonzero_oversized_and_non_utf8_never_forward(self):
        wrong_shapes = [
            json.dumps([]),
            json.dumps({}),
            json.dumps({"hookSpecificOutput": {}}),
            json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse"}}),
            json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": "hi"}}),
            json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}}),
            json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny"}}),
            json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "   "}}),
            json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "ok", "additionalContext": "extra"}}),
            json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": "   "}}),
            json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": "ok", "extra": 1}}),
            json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": "ok"}, "topExtra": True}),
            '{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"ok","additionalContext":"dup"}}',
            '{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"ok"}} trailing',
        ]
        cases = [("invalid_json", ""), ("non_utf8", ""), ("oversized", ""),
                 ("nonzero_with_deny", ""), ("nonzero_with_garbage", "")] + [
            ("raw_payload", shape) for shape in wrong_shapes
        ]
        for idx, (mode, extra) in enumerate(cases):
            with self.subTest(mode=mode, idx=idx, extra=extra[:40]):
                hook = self.make_hook(call=f"private-call-{idx}")
                out = observer.forward(
                    self.path,
                    self.child_command(mode, extra),
                    json.dumps(hook).encode("utf-8"),
                )
                self.assert_failure_notice(out)
        events = self.events()
        self.assertEqual(len(events), len(cases))
        self.assertTrue(all(e["outcome"] == "hook_failed" for e in events), events)

    def test_timeout_kills_owned_process_tree_within_budget_and_emits_failure_notice(self):
        pid_file = self.root / "grandchild.pid"
        hook = self.make_hook(call="private-call-timeout")
        started = time.monotonic()
        out = observer.forward(
            self.path,
            self.child_command("timeout_with_grandchild", str(pid_file)),
            json.dumps(hook).encode("utf-8"),
            timeout=0.8,
        )
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 3.0, f"observer blocked too long: {elapsed:.2f}s")
        self.assert_failure_notice(out)
        self.assertEqual([e["outcome"] for e in self.events()], ["timeout"])
        self.assertTrue(pid_file.exists(), "grandchild did not write PID before timeout")
        grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 1.0
        while _pid_alive(grandchild_pid) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertFalse(
            _pid_alive(grandchild_pid),
            f"grandchild PID {grandchild_pid} survived observer timeout",
        )

        # On POSIX, even if the direct launcher exits immediately leaving a grandchild holding
        # stdout open, timeout must still terminate the process group cleanly.
        if os.name != "nt":
            orphan_pid_file = self.root / "orphan.pid"
            hook2 = self.make_hook(call="private-call-orphan-timeout")
            started2 = time.monotonic()
            out2 = observer.forward(
                self.path,
                self.child_command("exit_leaving_grandchild", str(orphan_pid_file)),
                json.dumps(hook2).encode("utf-8"),
                timeout=0.8,
            )
            self.assertLess(time.monotonic() - started2, 3.0)
            self.assert_failure_notice(out2)
            self.assertTrue(orphan_pid_file.exists(), "orphan grandchild did not write PID")
            orphan_pid = int(orphan_pid_file.read_text(encoding="utf-8").strip())
            deadline = time.monotonic() + 1.0
            while _pid_alive(orphan_pid) and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertFalse(
                _pid_alive(orphan_pid),
                f"orphan grandchild PID {orphan_pid} survived observer timeout",
            )

    def test_launch_failure_silent_unknown_advisory_and_failure_notice_classification(self):
        # 1. Missing executable -> launch_failed + failure notice.
        missing = self.root / "does-not-exist-cqlmatic"
        hook1 = self.make_hook(call="private-call-launch")
        out1 = observer.forward(
            self.path,
            [str(missing), "env", "capture", "--client", "claude-code", "--server", "sample"],
            json.dumps(hook1).encode("utf-8"),
        )
        self.assert_failure_notice(out1)

        # 2. Silent exit 0 -> empty output + unknown.
        hook2 = self.make_hook(call="private-call-silent")
        out2 = observer.forward(
            self.path,
            self.child_command("silent"),
            json.dumps(hook2).encode("utf-8"),
        )
        self.assertEqual(out2, b"")

        # 3. Whitespace-only exit 0 -> empty output + unknown.
        hook3 = self.make_hook(call="private-call-ws")
        out3 = observer.forward(
            self.path,
            self.child_command("whitespace"),
            json.dumps(hook3).encode("utf-8"),
        )
        self.assertEqual(out3, b"")

        # 4. Valid advisory -> forwarded unchanged + advisory.
        hook4 = self.make_hook(call="private-call-adv")
        out4 = observer.forward(
            self.path,
            self.child_command("advisory"),
            json.dumps(hook4).encode("utf-8"),
        )
        self.assertEqual(out4, VALID_ADVISORY)

        # 5. Child itself emits the fixed failure notice with exit 0 -> forwarded AND logged as hook_failed (not advisory!).
        hook5 = self.make_hook(call="private-call-self-fail")
        out5 = observer.forward(
            self.path,
            self.child_command("guard_failure_notice", FAILURE_NOTICE),
            json.dumps(hook5).encode("utf-8"),
        )
        self.assert_failure_notice(out5)

        # 6. A guard of another release words its advice differently -> still a failure.
        out6 = observer.forward(
            self.path,
            self.child_command("guard_failure_notice", EARLIER_NOTICE),
            json.dumps(self.make_hook(call="private-call-earlier")).encode("utf-8"),
        )
        self.assertIn(EARLIER_NOTICE, out6.decode("ascii"))

        self.assertEqual(
            [e["outcome"] for e in self.events()],
            ["launch_failed", "unknown", "unknown", "advisory", "hook_failed", "hook_failed"],
        )

    def test_valid_denial_forwarded_even_with_unusable_or_missing_log(self):
        hook = self.make_hook(call="private-call-deny")
        data = json.dumps(hook).encode("utf-8")
        self.assertEqual(
            observer.forward(self.path, self.child_command("deny"), data),
            VALID_DENY,
        )
        self.assertEqual(self.events()[0]["outcome"], "denied")

        # Corrupted/unrelated log file must not block denial or be overwritten.
        self.path.write_bytes(b"unrelated")
        self.assertEqual(
            observer.forward(self.path, self.child_command("deny"), data),
            VALID_DENY,
        )
        self.assertEqual(self.path.read_bytes(), b"unrelated")

        # Missing log file must not block denial and must not create the file (logging is opt-in).
        missing_log = self.root / "never-created.jsonl"
        self.assertEqual(
            observer.forward(missing_log, self.child_command("deny"), data),
            VALID_DENY,
        )
        self.assertFalse(missing_log.exists())

        # Symlink log on POSIX must be refused without suppressing valid denial.
        if os.name != "nt":
            target = self.root / "real-target.jsonl"
            observer.initialize(target, "claude-code")
            link = self.root / "link.jsonl"
            link.symlink_to(target)
            self.assertEqual(
                observer.forward(link, self.child_command("deny"), data),
                VALID_DENY,
            )
            self.assertEqual(self.events(target), [])

        # Oversized stdin (> LIMIT) must stay bounded and silent without running child or logging.
        oversized_in = b"x" * (observer.LIMIT + 1)
        self.assertEqual(
            observer.forward(self.path, self.child_command("deny"), oversized_in),
            b"",
        )

        with self.assertRaises(FileExistsError):
            observer.initialize(self.path, "codex")

    def test_post_event_is_durable_before_waiting_for_capture(self):
        data = json.dumps(self.make_hook(phase="PostToolUse")).encode()
        def verify_event(*_):
            self.assertEqual([event["event"] for event in self.events()], ["tool_call"])
        with patch.object(observer, "_run_child", side_effect=verify_event) as capture:
            self.assertEqual(observer.forward(self.path, self.child_command("silent"), data), b"")
            capture.assert_called_once()

    def test_direct_and_gateway_codex_and_failure_phase_events(self):
        codex_log = self.root / "codex.jsonl"
        observer.initialize(codex_log, "codex")
        for idx, gateway in enumerate([False, True]):
            call_id = f"private-codex-{idx}"
            pre = self.make_hook(
                phase="PreToolUse",
                client="codex",
                server="my-srv",
                gateway=gateway,
                call=call_id,
            )
            post_fail = self.make_hook(
                phase="PostToolUseFailure",
                client="codex",
                server="my-srv",
                gateway=gateway,
                call=call_id,
            )
            out_pre = observer.forward(
                codex_log,
                self.child_command("silent", client="codex", server="my-srv"),
                json.dumps(pre).encode("utf-8"),
            )
            self.assertEqual(out_pre, b"")
            # Even if child writes stdout or fails on PostToolUseFailure, observer emits b"" and logs executed=True!
            out_post = observer.forward(
                codex_log,
                self.child_command("post_fail", client="codex", server="my-srv"),
                json.dumps(post_fail).encode("utf-8"),
            )
            self.assertEqual(out_post, b"")
        events = self.events(codex_log)
        self.assertEqual(len(events), 4)
        self.assertEqual([e["event"] for e in events], ["guard_outcome", "tool_call", "guard_outcome", "tool_call"])
        self.assertEqual([e["outcome"] for e in events[::2]], ["unknown", "unknown"])
        self.assertTrue(all(e["executed"] is True for e in events[1::2]))
        self.assertEqual(len({e["arguments_sha256"] for e in events}), 1)

        # PostToolUse with noisy child stdout never forwards stdout.
        post_ok = self.make_hook(phase="PostToolUse", client="codex", server="my-srv", call="private-post-ok")
        self.assertEqual(
            observer.forward(
                codex_log,
                self.child_command("post_noisy", client="codex", server="my-srv"),
                json.dumps(post_ok).encode("utf-8"),
            ),
            b"",
        )

    def test_unrecognized_server_tool_phase_probe_and_missing_query_stay_silent(self):
        missing_exe = str(self.root / "missing-exe")
        cmd = [missing_exe, "env", "capture", "--client", "claude-code", "--server", "sample"]

        # Unrelated server, unrelated tool, gateway to unrelated tool, missing/non-string query_string, unknown phase:
        # NONE may emit the failure notice or log an event.
        other_server = self.make_hook(server="other-server")
        other_tool = self.make_hook(gateway=False)
        other_tool["tool_name"] = "mcp__sample__list_repositories"
        other_gateway = self.make_hook(gateway=True)
        other_gateway["tool_input"]["name"] = "list_repositories"
        missing_query = self.make_hook(gateway=True)
        del missing_query["tool_input"]["arguments"]["query_string"]
        non_string_query = self.make_hook(gateway=False)
        non_string_query["tool_input"]["query_string"] = 42
        other_phase = self.make_hook(phase="Notification")

        for payload in (
            other_server,
            other_tool,
            other_gateway,
            missing_query,
            non_string_query,
            other_phase,
        ):
            self.assertEqual(
                observer.forward(self.path, cmd, json.dumps(payload).encode("utf-8")),
                b"",
            )
        # Invalid JSON and non-object JSON stay silent.
        self.assertEqual(observer.forward(self.path, cmd, b"{bad"), b"")
        self.assertEqual(observer.forward(self.path, cmd, b"[]"), b"")
        # Synthetic probe still runs child & forwards denial, but is excluded from log.
        probe = self.make_hook(
            session="cqlmatic-guard-health-check",
            call="cqlmatic-guard-health-check",
        )
        self.assertEqual(
            observer.forward(self.path, self.child_command("deny"), json.dumps(probe).encode("utf-8")),
            VALID_DENY,
        )
        self.assertEqual(self.events(), [])

        # Missing call_id records None rather than inventing one.
        no_call = self.make_hook()
        del no_call["tool_use_id"]
        self.assertEqual(
            observer.forward(self.path, self.child_command("silent"), json.dumps(no_call).encode("utf-8")),
            b"",
        )
        self.assertIsNone(self.events()[0]["call_id"])

    def test_multi_token_launcher_parsing_and_cli_execution(self):
        valid_commands = [
            (["/opt/cqlmatic/cqlmatic", "env", "capture", "--client", "claude-code", "--server", "sample"],
             "claude-code", "sample"),
            (["program with spaces", "env", "capture", "--client", "claude-code", "--server", "sample"],
             "claude-code", "sample"),
            (["node", "/opt/cqlmatic/cqlmatic.cjs", "env", "capture", "--client", "claude-code", "--server", "sample", "--state", "/tmp/s.json"],
             "claude-code", "sample"),
            (["npx", "--yes", "cqlmatic@0.1.20", "env", "capture", "--client=codex", "--server=my-srv"],
             "codex", "my-srv"),
            (["npm", "--silent", "run", "cqlmatic", "--", "env", "capture", "--client", "claude-code", "--server", "sample"],
             "claude-code", "sample"),
            (["env", "CQLMATIC_TEST=1", "/opt/cqlmatic/cqlmatic", "env", "capture", "--client", "claude-code", "--server", "sample"],
             "claude-code", "sample"),
        ]
        for command, want_client, want_server in valid_commands:
            parsed = observer.parse_capture_command(command)
            self.assertIsNotNone(parsed, command)
            self.assertEqual(parsed[1:], (want_client, want_server))

        invalid_commands = [
            ["env", "capture", "--client", "claude-code", "--server", "sample"],
            ["cqlmatic", "env", "capture", "--client", "cursor", "--server", "sample"],
            ["cqlmatic", "env", "capture", "--client", "claude-code"],
            ["cqlmatic", "env", "capture", "--client", "claude-code", "--server", ""],
            ["cqlmatic", "env", "capture", "--client", "claude-code", "--server", "sample", "--install"],
            ["cqlmatic", "env", "capture", "--client", "claude-code", "--server", "sample", "--check"],
            ["cqlmatic", "check", "--json"],
        ]
        for command in invalid_commands:
            self.assertIsNone(observer.parse_capture_command(command), command)
            # Direct forward refuses unvalidated commands without running or emitting a failure notice.
            self.assertEqual(
                observer.forward(self.path, command, json.dumps(self.make_hook()).encode("utf-8")),
                b"",
            )

        # Real CLI invocation with multi-token launcher (`python3 fake_child.py deny env capture ...`).
        proc = self.run_observer_cli(
            self.path,
            self.child_command("deny"),
            json.dumps(self.make_hook(call="private-cli-multi")).encode("utf-8"),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, VALID_DENY)
        self.assertEqual(self.events()[0]["outcome"], "denied")

        # Real CLI invocation rejects invalid client cleanly.
        bad = self.run_observer_cli(
            self.path,
            [sys.executable, str(self.child), "deny", "env", "capture", "--client", "cursor", "--server", "sample"],
            b"{}",
        )
        self.assertNotEqual(bad.returncode, 0)

        # Mode check on POSIX for initialized log.
        if os.name != "nt":
            mode = stat.S_IMODE(self.path.stat().st_mode)
            self.assertEqual(mode, 0o600)
