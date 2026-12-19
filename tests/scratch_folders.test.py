#!/usr/bin/env python3
"""A killed audit's temp folders go at the next audit. A live audit's stay."""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

from hook_support import HOOK, stub_mise
from hook_support import PLUGIN_ROOT as PLUGIN

WAIT_SECONDS = 15

# Both stand-ins say that they run, then wait until the test releases them.
HOLDING_CHECK = textwrap.dedent(
    """\
    import pathlib
    import time

    signals = pathlib.Path({signals!r})
    (signals / "held").touch()
    stop = time.monotonic() + {wait}
    while not (signals / "release").exists() and time.monotonic() < stop:
        time.sleep(0.02)
    print("  seed.py  the check spoke")
    """
)
HOLDING_JSCPD = textwrap.dedent(
    """\
    #!/bin/sh
    touch "{signals}/held"
    tries=0
    while [ ! -e "{signals}/release" ] && [ "$tries" -lt 300 ]; do
      sleep 0.05
      tries=$((tries + 1))
    done
    """
)


def git(root, *args):
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


class ScratchFolderTests(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        base = pathlib.Path(holder.name)
        self.root = base / "repo"
        self.state = base / "state" / "agent-guard"
        self.signals = base / "signals"
        self.mise = base / "mise"
        for folder in (self.root, base / "home", self.signals):
            folder.mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_")}
        self.env.update(
            HOME=str(base / "home"),
            XDG_STATE_HOME=str(base / "state"),
            AGENT_GUARD_CONFIG_DIR=str(PLUGIN),
            AGENT_GUARD_LOG="0",
        )
        git(self.root, "init", "--quiet")
        git(self.root, "config", "user.email", "agent-guard@example.com")
        git(self.root, "config", "user.name", "Agent Guard Test")
        git(self.root, "config", "commit.gpgSign", "false")
        (self.root / "seed.py").write_text("x = 1\n", encoding="utf-8")
        git(self.root, "add", "-A")
        git(self.root, "commit", "--quiet", "-m", "base")
        (self.root / "seed.py").write_text("x = 2\n", encoding="utf-8")

    def enable(self, config, check=None):
        guard = self.root / ".agents" / "plugins" / "agent-guard"
        guard.mkdir(parents=True)
        (guard / "config.toml").write_text(config, encoding="utf-8")
        if check is not None:
            (guard / "changeset_checks").mkdir()
            (guard / "changeset_checks" / "hold.py").write_text(check, encoding="utf-8")

    def enable_holding_check(self):
        self.enable(
            "fallow = false\nbase_copy = true\n",
            HOLDING_CHECK.format(signals=str(self.signals), wait=WAIT_SECONDS),
        )

    def enable_holding_jscpd(self):
        tool = self.signals / "jscpd"
        tool.write_text(HOLDING_JSCPD.format(signals=self.signals), encoding="utf-8")
        tool.chmod(0o755)
        stub_mise(self.mise, {"jscpd": tool, "node": tool})
        self.env["PATH"] = f"{self.mise}{os.pathsep}{self.env['PATH']}"
        self.enable("fallow = false\n\n[python]\njscpd = true\n")

    def start_audit(self, session):
        """A Stop audit that runs until it ends or the test kills it."""
        audit = subprocess.Popen(
            HOOK,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=self.root,
            env=self.env,
        )
        self.addCleanup(audit.communicate)
        self.addCleanup(audit.kill)
        assert audit.stdin is not None
        audit.stdin.write(
            json.dumps({"session_id": session, "cwd": str(self.root), "hook_event_name": "Stop"})
        )
        audit.stdin.close()
        audit.stdin = None
        return audit

    def start_held_audit(self, session):
        audit = self.start_audit(session)
        stop = time.monotonic() + WAIT_SECONDS
        while not (self.signals / "held").exists():
            self.assertLess(time.monotonic(), stop, "the audit never reached the held step")
            time.sleep(0.02)
        return audit

    def release(self):
        (self.signals / "release").touch()

    def kill_held_audit(self, session):
        audit = self.start_held_audit(session)
        audit.kill()
        audit.wait()
        self.release()

    def finish(self, audit):
        """The report of one audit, or "" when it stays silent."""
        stdout, stderr = audit.communicate(timeout=90)
        self.assertEqual(audit.returncode, 0, stderr)
        if not stdout:
            return ""
        return json.loads(stdout)["hookSpecificOutput"]["additionalContext"]

    def folders(self, prefix):
        return sorted(path for path in self.state.glob(f"{prefix}*") if path.is_dir())

    def test_the_next_audit_deletes_the_base_copy_of_a_killed_audit(self):
        self.enable_holding_check()
        self.kill_held_audit("killed")
        self.assertEqual(len(self.folders("changeset-base-")), 1)

        report = self.finish(self.start_audit("next"))

        self.assertIn("the check spoke", report)
        self.assertEqual(self.folders("changeset-base-"), [])

    def test_the_next_audit_deletes_the_jscpd_folder_of_a_killed_audit(self):
        self.enable_holding_jscpd()
        self.kill_held_audit("killed")
        self.assertEqual(len(self.folders("jscpd-")), 1)

        self.finish(self.start_audit("next"))

        self.assertEqual(self.folders("jscpd-"), [])

    def test_an_audit_keeps_the_base_copy_of_a_live_audit(self):
        self.enable_holding_check()
        live = self.start_held_audit("live")
        [copy] = self.folders("changeset-base-")
        # The live audit already runs its check. The other one must not wait.
        check = self.root / ".agents/plugins/agent-guard/changeset_checks/hold.py"
        check.write_text("print('  seed.py  the other check spoke')\n", encoding="utf-8")

        other = self.finish(self.start_audit("other"))

        self.assertIn("the other check spoke", other)
        self.assertEqual(self.folders("changeset-base-"), [copy])
        self.assertEqual((copy / "repo" / "seed.py").read_text(encoding="utf-8"), "x = 1\n")
        self.release()
        self.assertIn("the check spoke", self.finish(live))
        self.assertEqual(list(self.state.glob("changeset-base-*")), [])

    @unittest.skipIf(
        sys.platform == "win32" or os.geteuid() == 0, "needs a folder this user cannot delete"
    )
    def test_a_failed_delete_does_not_change_the_report(self):
        self.enable_holding_check()
        self.kill_held_audit("killed")
        [copy] = self.folders("changeset-base-")
        (copy / "repo").chmod(0o500)
        self.addCleanup(lambda: copy.exists() and (copy / "repo").chmod(0o700))

        blocked = self.finish(self.start_audit("blocked"))

        self.assertEqual(self.folders("changeset-base-"), [copy])
        (copy / "repo").chmod(0o700)
        clean = self.finish(self.start_audit("clean"))
        self.assertIn("the check spoke", clean)
        self.assertEqual(blocked, clean)
        self.assertEqual(self.folders("changeset-base-"), [])

    def test_an_old_folder_with_no_lock_file_is_deleted(self):
        self.enable_holding_check()
        self.release()
        old = self.state / "changeset-base-old"
        old.mkdir(parents=True)
        two_hours_ago = time.time() - 7200
        os.utime(old, (two_hours_ago, two_hours_ago))

        self.finish(self.start_audit("next"))

        self.assertEqual(self.folders("changeset-base-"), [])

    def test_a_recent_folder_with_no_lock_file_stays(self):
        self.enable_holding_check()
        self.release()
        recent = self.state / "changeset-base-recent"
        recent.mkdir(parents=True)

        self.finish(self.start_audit("next"))

        self.assertEqual(self.folders("changeset-base-"), [recent])


if __name__ == "__main__":
    unittest.main()
