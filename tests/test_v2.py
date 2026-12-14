#!/usr/bin/env python3
"""v2 tests, runnable on Linux: profile generation, tier mapping,
argument validation, core-op gate (mock osascript), fail-closed sandbox
(mock sandbox-exec), audit fields. Real Seatbelt enforcement can only be
verified on the owner's Mac via bin/selfcheck.py.

Run: python3 tests/test_v2.py   (from the connector dir)
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import server  # noqa: E402


class V2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="mac-terminal-test-"))
        cls.proj = cls.tmp / "proj"
        (cls.proj / "game" / "build").mkdir(parents=True)
        (cls.proj / "src").mkdir()
        (cls.proj / "src" / "a.txt").write_text("hello\nworld\n")
        (cls.proj / "game" / "build" / "out.js").write_text("x")
        subprocess.run(["git", "init", "-q"], cwd=cls.proj, check=True)
        subprocess.run(["git", "config", "user.email", "t@t"], cwd=cls.proj)
        subprocess.run(["git", "config", "user.name", "t"], cwd=cls.proj)

        # Mock sandbox-exec: record profile, then exec the real command.
        cls.profile_out = cls.tmp / "profile.txt"
        mock_sb = cls.tmp / "sandbox-exec"
        mock_sb.write_text(
            "#!/bin/sh\n"
            "printf '%s' \"$2\" > \"$MOCK_PROFILE_OUT\"\n"
            "shift 3\n"
            "exec \"$@\"\n")
        mock_sb.chmod(0o755)
        os.environ["MAC_TERMINAL_SANDBOX_EXEC"] = str(mock_sb)
        os.environ["MOCK_PROFILE_OUT"] = str(cls.profile_out)

        # Mock osascript: record argv.
        cls.notify_out = cls.tmp / "notify.txt"
        mock_osa = cls.tmp / "osascript"
        mock_osa.write_text(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$MOCK_NOTIFY_OUT\"\n")
        mock_osa.chmod(0o755)
        os.environ["MAC_TERMINAL_OSASCRIPT"] = str(mock_osa)
        os.environ["MOCK_NOTIFY_OUT"] = str(cls.notify_out)

        cls.log = cls.tmp / "audit.log"
        cfg = {
            "bind": "127.0.0.1", "port": 18931,
            "token": "x" * 40,
            "roots": [str(cls.proj)],
            "log_path": str(cls.log),
            "sandbox": {"enabled": True,
                        "build_write_subdirs": ["game/build", "build"],
                        "cache_dirs": [str(cls.tmp / "cache")]},
            "permission_mode": "relaxed",
            "deletion": {"trash_dir": str(cls.tmp / "Trash"),
                         "confirm_timeout_seconds": 5},
            "core_ops": {"notify": True, "delay_seconds": 0,
                         "require_confirm": False,
                         "confirm_timeout_seconds": 5,
                         "confirm_dir": str(cls.tmp / "confirm")},
            "commands": {
                "git": {"subcommands": ["status", "log", "diff", "branch",
                                        "pull", "add", "commit",
                                        "checkout", "stash"],
                        "timeout": 60, "write_timeout": 600},
                "npm": {"run_scripts": ["test"], "timeout": 600},
                "ls": {}, "stat": {}, "cat": {}, "head": {}, "tail": {},
                "wc": {}, "grep": {}, "mkdir": {}, "touch": {},
                "cp": {}, "mv": {}, "rm": {},
            },
        }
        cfg_path = cls.tmp / "config.json"
        cfg_path.write_text(json.dumps(cfg))
        server.CFG = server.Config(str(cfg_path))
        cls.cfg = server.CFG

    def validate(self, argv):
        return server._validate(argv, self.proj)

    def run_cmd(self, argv):
        result = server._run_command({"argv": argv, "cwd": str(self.proj)},
                                     "test-peer")
        text = result["content"][0]["text"]
        return result["isError"], text

    # ---------------------------------------------------------- profiles
    def test_profile_tiers(self):
        roots = [self.proj]
        caches = [self.tmp / "cache"]
        ro = server.build_profile("readonly", roots, [], caches,
                                  ["game/build"])
        self.assertIn("(deny default)", ro)
        self.assertIn("(deny network*)", ro)
        self.assertNotIn("network-outbound", ro)
        # v3.1 base layer: process-startup essentials (2026-12-14 Mac
        # selfcheck: missing these => every process SIGABRTs).
        for essential in (
                "(allow process-exec*)", "(allow process-fork)",
                "(allow process-info* (target same-sandbox))",
                "(allow signal (target same-sandbox))",
                "(allow mach-priv-task-port (target same-sandbox))",
                "(allow mach-lookup)", "(allow ipc-posix-shm)",
                "(allow ipc-posix-sem)", "(allow iokit-open",
                "(allow iokit-get-properties)",
                "(allow system-socket",
                "(allow user-preference-read)",
                "file-map-executable",
                '(allow file-read* (literal "/"))',
                "(allow file-read-metadata (vnode-type DIRECTORY))",
                # symlink path components (/var->/private/var etc.) are
                # not DIRECTORY vnodes; kernel log 2026-12-14 curl DNS
                '(allow file-read-metadata (literal "/var") '
                '(literal "/etc") (literal "/tmp") (literal "/home"))',
                '(literal "/dev/null")', '(literal "/dev/ptmx")'):
            self.assertIn(essential, ro)
        # Base must NOT open home contents or network in readonly.
        self.assertNotIn('(subpath "%s")' % Path.home(), ro)
        # Deny rules still last, after every base allow.
        self.assertGreater(ro.index("(deny file-read*"),
                           ro.index("file-map-executable"))
        self.assertGreater(ro.index("(deny file-write*"),
                           ro.index("(allow file-write*"))
        # v3: ~/.ssh appears only in the trailing DENY rule.
        self.assertIn('(deny file-read* file-map-executable (subpath "'
                      + str(Path.home() / ".ssh"), ro)
        self.assertIn(str(self.proj), ro)
        # readonly writes only /tmp + /dev/null
        write_line = [l for l in ro.splitlines()
                      if l.startswith("(allow file-write*")][0]
        self.assertIn("/private/tmp", write_line)
        self.assertNotIn(str(self.proj), write_line)

        build = server.build_profile("build", roots, [], caches,
                                     ["game/build"])
        self.assertIn("(deny network*)", build)
        self.assertIn(str(self.proj / "game" / "build"), build)
        self.assertIn(str(self.tmp / "cache"), build)

        # v3.2: /tmp readable in every tier (write-only tmp EPERMs on
        # touch; Codex/srt get this from global file-read*).
        for prof in (ro, build):
            self.assertIn('(allow file-read* (literal "/private/tmp")',
                          prof)
            self.assertIn('(subpath "/private/tmp")', prof)

        net = server.build_profile("network", roots, [], caches,
                                   ["game/build"])
        self.assertIn("(allow network-outbound)", net)
        # v3.2: DNS via mDNSResponder Unix socket, network tier only.
        self.assertIn('(allow network-outbound '
                      '(literal "/private/var/run/mDNSResponder"))', net)
        self.assertNotIn("mDNSResponder", ro)
        self.assertNotIn("mDNSResponder", build)
        self.assertNotIn("(deny network*)", net)
        self.assertIn(str(self.proj / ".git"), net)

    # ------------------------------------------------------- tier mapping
    def test_tier_mapping(self):
        (self.proj / "game" / "build" / "out.js").write_text("x")
        cases = [
            (["git", "status"], "readonly", False),
            (["git", "log", "--oneline", "-5"], "readonly", False),
            (["git", "pull"], "network", True),
            (["git", "add", "-A"], "build", False),
            (["git", "commit", "-m", "msg; with semicolon"], "build", True),
            (["git", "checkout", "feature/x-1"], "build", True),
            (["git", "stash", "list"], "readonly", False),
            (["git", "stash", "push", "-m", "wip"], "build", True),
            (["npm", "run", "test"], "build", False),
            (["cat", "src/a.txt"], "readonly", False),
            (["grep", "-rn", "hello|world", "src"], "readonly", False),
            (["mkdir", "-p", "src/sub"], "build", True),
            (["rm", "-rf", "game/build/out.js"], "build", True),
        ]
        for argv, tier, core in cases:
            v = self.validate(argv)
            self.assertNotIn("deny", v, argv)
            self.assertEqual((v["tier"], v["core"]), (tier, core), argv)

    def test_denials(self):
        cases = [
            ["git", "push"], ["git", "reset", "--hard"],
            ["git", "commit", "--amend", "-m", "x"],
            ["git", "commit", "--no-verify", "-m", "x"],
            ["git", "checkout", "--", "src/a.txt"],
            ["git", "checkout", "../evil"],
            ["git", "stash", "drop"],
            ["git", "diff", "--output=/tmp/x"],
            ["git", "pull", "https://example.com/r.git"],
            ["npm", "install"], ["npm", "run", "evil"],
            ["cat", "/etc/passwd"], ["cat", "~/.ssh/id_rsa"],
            ["grep", "-r", "x", "/etc"],
            ["tail", "-f", "src/a.txt"],
            ["rm", "-rf", "src"],                 # source: manual only
            ["rm", "-rf", "game/build"],          # the dir itself
            ["cp", "src/a.txt", "/tmp/escape.txt"],
            ["mv", "src/a.txt", "../escape.txt"],
            ["mkdir", "/tmp/escape"],
        ]
        for argv in cases:
            v = self.validate(argv)
            self.assertIn("deny", v, argv)

    # ------------------------------------------------------------ running
    def test_run_readonly_through_mock_sandbox(self):
        err, text = self.run_cmd(["cat", "src/a.txt"])
        self.assertFalse(err, text)
        summary = json.loads(text)
        self.assertEqual(summary["sandbox"], "readonly")
        self.assertIn("hello", summary["stdout_tail"])
        profile = self.profile_out.read_text()
        self.assertIn("tier=readonly", profile)

    def test_run_core_op_notifies_and_audits(self):
        err, text = self.run_cmd(["touch", "src/new.txt"])
        self.assertFalse(err, text)
        self.assertTrue((self.proj / "src" / "new.txt").exists())
        notify_argv = self.notify_out.read_text()
        self.assertIn("Mac Terminal 核心操作", notify_argv)
        self.assertIn("touch src/new.txt", notify_argv)
        log = self.log.read_text()
        self.assertIn('"decision": "core_pending"', log)
        self.assertIn('"profile_sha256"', log)
        self.assertIn('"notify": "sent"', log)
        self.assertIn('"core": true', log)

    def test_rm_artifact_only(self):
        # v3: deletion always requires local confirm and lands in Trash.
        target = self.proj / "game" / "build" / "out.js"
        target.write_text("x")
        result = {}
        t = threading.Thread(target=lambda: result.update(
            r=self.run_cmd(["rm", "game/build/out.js"])))
        t.start()
        deadline = time.time() + 5
        pending = []
        while time.time() < deadline:
            pending = list(self.cfg.confirm_dir.glob("*.json"))
            if pending:
                break
            time.sleep(0.05)
        self.assertTrue(pending, "deletion confirm never appeared")
        (self.cfg.confirm_dir / (pending[0].stem + ".ok")).touch()
        t.join(timeout=10)
        err, text = result["r"]
        self.assertFalse(err, text)
        self.assertFalse(target.exists())
        summary = json.loads(text)
        self.assertTrue(summary["deletion"])
        self.assertFalse(summary["permanent_delete"])
        landed = Path(summary["records"][0]["trash_path"])
        self.assertTrue(landed.exists())

    def test_fail_closed_without_sandbox_exec(self):
        os.environ["MAC_TERMINAL_SANDBOX_EXEC"] = "/nonexistent/sandbox-exec"
        try:
            err, text = self.run_cmd(["ls"])
            self.assertTrue(err)
            self.assertIn("fail closed", text)
            with self.assertRaises(SystemExit):
                server.check_sandbox_available(self.cfg)
        finally:
            os.environ["MAC_TERMINAL_SANDBOX_EXEC"] = str(
                self.tmp / "sandbox-exec")

    def test_confirm_gate_approve_and_timeout(self):
        self.cfg.core_require_confirm = True
        self.cfg.core_confirm_timeout = 5
        result = {}

        def runner():
            result["r"] = self.run_cmd(["touch", "src/confirmed.txt"])

        t = threading.Thread(target=runner)
        t.start()
        # Wait for pending file, approve via marker (what confirm.py does).
        deadline = time.time() + 5
        pending = []
        while time.time() < deadline:
            pending = list(self.cfg.confirm_dir.glob("*.json"))
            if pending:
                break
            time.sleep(0.05)
        self.assertTrue(pending, "pending confirm file never appeared")
        pid = pending[0].stem
        (self.cfg.confirm_dir / (pid + ".ok")).touch()
        t.join(timeout=10)
        self.assertFalse(result["r"][0], result["r"][1])
        self.assertTrue((self.proj / "src" / "confirmed.txt").exists())

        # Timeout path: no approval => blocked, file not created.
        self.cfg.core_confirm_timeout = 1
        err, text = self.run_cmd(["touch", "src/never.txt"])
        self.assertTrue(err)
        self.assertIn("confirm-timeout", text)
        self.assertFalse((self.proj / "src" / "never.txt").exists())
        self.cfg.core_require_confirm = False

    def test_notify_argv_no_injection(self):
        argv = server.build_notify_argv(
            "/usr/bin/osascript", 'title "quoted"',
            'body"; do shell script "rm -rf /')
        # Title/body are separate argv items, never inside the script.
        self.assertNotIn("rm -rf", argv[2])
        self.assertEqual(argv[-1], 'body"; do shell script "rm -rf /')


if __name__ == "__main__":
    unittest.main(verbosity=2)
