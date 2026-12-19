#!/usr/bin/env python3
"""`changeset = false` turns off the Stop audit and nothing else."""

import json
import os
import pathlib
import subprocess
import tempfile
import unittest

from hook_support import PLUGIN_ROOT as PLUGIN
from hook_support import run_hook, stub_mise

OFF = {"AGENT_GUARD_CHANGESET": "0"}


def git(root, *args):
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


class ChangesetSwitchTests(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        base = pathlib.Path(holder.name)
        self.root = base / "repo"
        self.ran = base / "ran"
        for folder in (self.root, base / "home", self.ran):
            folder.mkdir()
        jscpd = base / "jscpd"
        jscpd.write_text(f'#!/bin/sh\ntouch "{self.ran}/analysis"\n', encoding="utf-8")
        jscpd.chmod(0o755)
        mise = stub_mise(base / "mise", {"jscpd": jscpd, "node": jscpd})
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
        self.env.update(
            HOME=str(base / "home"),
            XDG_STATE_HOME=str(base / "state"),
            AGENT_GUARD_CONFIG_DIR=str(PLUGIN),
            AGENT_GUARD_LOG="0",
            PATH=f"{mise}{os.pathsep}{self.env['PATH']}",
        )
        git(self.root, "init", "--quiet")
        git(self.root, "config", "user.email", "agent-guard@example.com")
        git(self.root, "config", "user.name", "Agent Guard Test")
        git(self.root, "config", "commit.gpgSign", "false")
        (self.root / "seed.py").write_text("x = 1\n", encoding="utf-8")
        git(self.root, "add", "-A")
        git(self.root, "commit", "--quiet", "-m", "base")
        (self.root / "seed.py").write_text("x = 2\n", encoding="utf-8")
        self.guard = self.root / ".agents" / "plugins" / "agent-guard"
        self.guard.mkdir(parents=True)
        self.configure("")
        self.add_check(
            "changeset_checks",
            f"import pathlib\npathlib.Path({str(self.ran / 'check')!r}).touch()\n"
            "print('  seed.py  the changeset check spoke')\n",
        )
        self.add_check("tool_checks", "print('the tool check spoke')\n")
        self.add_check("checks", "print('  seed.py:1  [file-rule] the file check spoke')\n")

    def configure(self, top):
        body = f"{top}fallow = false\n\n[python]\njscpd = true\n"
        (self.guard / "config.toml").write_text(body, encoding="utf-8")

    def add_check(self, layer, script):
        (self.guard / layer).mkdir()
        (self.guard / layer / "speak.py").write_text(script, encoding="utf-8")

    def run_guard(self, payload, args=(), env=None):
        return run_hook(
            payload,
            args=args,
            capture_output=True,
            text=True,
            cwd=self.root,
            env={**self.env, **(env or {})},
            timeout=90,
        )

    def report(self, event, env=None, **fields):
        """What one hook event tells the model, or "" when it stays silent."""
        payload = {"session_id": event, "cwd": str(self.root), "hook_event_name": event, **fields}
        result = self.run_guard(json.dumps(payload), env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        if not result.stdout:
            return ""
        return json.loads(result.stdout)["hookSpecificOutput"]["additionalContext"]

    def steps_that_ran(self):
        return sorted(path.name for path in self.ran.iterdir())

    def assert_stop_audit_is_off(self, env=None):
        for event in ("Stop", "SubagentStop"):
            with self.subTest(event=event):
                self.assertEqual(self.report(event, env), "")
                self.assertEqual(self.steps_that_ran(), [])

    def test_the_audit_runs_with_the_key_unset(self):
        self.assertIn("the changeset check spoke", self.report("Stop"))
        self.assertEqual(self.steps_that_ran(), ["analysis", "check"])

    def test_the_environment_turns_the_stop_audit_off(self):
        self.assert_stop_audit_is_off(OFF)

    def test_a_config_file_turns_the_stop_audit_off(self):
        self.configure("changeset = false\n")
        self.assert_stop_audit_is_off()

    def test_the_other_layers_report_with_the_audit_off(self):
        before = self.report("PreToolUse", OFF, tool_name="Bash", tool_input={"command": "true"})
        edit = {"file_path": str(self.root / "seed.py")}
        after = self.report("PostToolUse", OFF, tool_name="Edit", tool_input=edit)

        self.assertIn("the tool check spoke", before)
        self.assertIn("the file check spoke", after)

    def test_the_audit_command_reports_with_the_stop_audit_off(self):
        result = self.run_guard(None, args=("audit", str(self.root)), env=OFF)

        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("the changeset check spoke", result.stdout)
        self.assertEqual(self.steps_that_ran(), ["analysis", "check"])

    def test_doctor_shows_the_switch(self):
        self.assertIn("changeset        : on", self.run_guard(None, args=("doctor",)).stdout)
        off = self.run_guard(None, args=("doctor",), env=OFF)
        self.assertIn("changeset        : off", off.stdout)


if __name__ == "__main__":
    unittest.main()
