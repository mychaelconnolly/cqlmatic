import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "integrations" / "guard_observer.py"
SPEC = importlib.util.spec_from_file_location("guard_observer", SCRIPT)
observer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observer)


class Observer(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = pathlib.Path(tmp.name, "host events.jsonl")
        observer.initialize(self.path, "claude-code")
        self.hook = dict(hook_event_name="PreToolUse", session_id="private-session",
                         tool_use_id="private-id", tool_name="mcp__sample__execute_tool",
                         tool_input=dict(name="falcon_search_ngsiem",
                                         arguments={"query_string": "private-query"}))

    def observe(self, phase="PreToolUse", output=b"", failure=None):
        self.hook["hook_event_name"] = phase
        data = json.dumps(self.hook).encode()
        with patch.object(subprocess, "run", side_effect=failure,
                          return_value=subprocess.CompletedProcess([], 0, output)) as run:
            result = observer.forward(self.path, ["program with spaces", "env", "capture",
                                      "--client", "claude-code", "--server", "sample"], data)
            self.assertEqual(data, run.call_args.kwargs["input"])
            self.assertEqual("program with spaces", run.call_args.args[0][0])
            return result

    def events(self):
        raw = self.path.read_text()
        self.assertNotIn("private-", raw)
        return [json.loads(line) for line in raw.splitlines()[1:]]

    def test_timeout_launch_failure_unknown_and_actual_execution(self):
        for failure in (subprocess.TimeoutExpired("program", 4), FileNotFoundError(), None):
            self.assertEqual(self.observe(failure=failure), b"")
            self.observe("PostToolUse")
        events = self.events()
        self.assertEqual([e["outcome"] for e in events[::2]], ["timeout", "launch_failed", "unknown"])
        self.assertTrue(all(e["executed"] for e in events[1::2]))
        self.assertEqual(len({e["arguments_sha256"] for e in events}), 1)

    def test_deny_is_forwarded_even_with_unusable_log(self):
        denied = b'{"hookSpecificOutput":{"permissionDecision":"deny"}}\n'
        self.assertEqual(self.observe(output=denied), denied)
        self.assertEqual(self.events()[0]["outcome"], "denied")
        self.path.write_bytes(b"unrelated")
        self.assertEqual(self.observe(output=denied), denied)
        self.assertEqual(self.path.read_bytes(), b"unrelated")
        with self.assertRaises(FileExistsError):
            observer.initialize(self.path, "codex")

    def test_no_synthetic_probe_or_unrelated_tool_and_no_invented_identity(self):
        self.hook["tool_input"]["name"] = "other"
        self.observe()
        self.hook["tool_input"]["name"] = "falcon_search_ngsiem"
        self.hook["session_id"] = self.hook["tool_use_id"] = "cqlmatic-guard-health-check"
        self.observe()
        self.assertEqual(self.events(), [])
        del self.hook["tool_use_id"]
        self.observe()
        self.assertIsNone(self.events()[0]["call_id"])
