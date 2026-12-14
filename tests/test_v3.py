#!/usr/bin/env python3
"""v3 tests, runnable on Linux (mock sandbox-exec/osascript/trash):
deny-beats-allow, deletion plan/trash/confirm/caps, overwrite trashing,
permission modes. Real Seatbelt enforcement: bin/selfcheck.py on Mac.

Run: python3 tests/test_v3.py   (from the connector dir)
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


class V3Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="mac-terminal-v3-"))
        cls.proj = cls.tmp / "proj"
        (cls.proj / "build" / "sub").mkdir(parents=True)
        (cls.proj / "src").mkdir()
        (cls.proj / "src" / "a.txt").write_text("hello\n")
        subprocess.run(["git", "init", "-q"], cwd=cls.proj, check=True)

        mock_sb = cls.tmp / "sandbox-exec"
        mock_sb.write_text("#!/bin/sh\nshift 3\nexec \"$@\"\n")
        mock_sb.chmod(0o755)
        os.environ["MAC_TERMINAL_SANDBOX_EXEC"] = str(mock_sb)
        cls.notify_out = cls.tmp / "notify.txt"
        mock_osa = cls.tmp / "osascript"
        mock_osa.write_text(
            "#!/bin/sh\nprintf '%s\n' \"$@\" > \"$MOCK_NOTIFY_OUT\"\n")
        mock_osa.chmod(0o755)
        os.environ["MAC_TERMINAL_OSASCRIPT"] = str(mock_osa)
        os.environ["MOCK_NOTIFY_OUT"] = str(cls.notify_out)
        cls.log = cls.tmp / "audit.log"
        cls.trash = cls.tmp / "Trash"

    def make_cfg(self, **over):
        raw = {
            "bind": "127.0.0.1", "token": "x" * 40,
            "roots": [str(self.proj)], "log_path": str(self.log),
            "permission_mode": "relaxed",
            "sandbox": {"enabled": True,
                        "build_write_subdirs": ["build"],
                        "cache_dirs": [str(self.tmp / "cache")]},
            "deletion": {"trash_dir": str(self.trash),
                         "confirm_timeout_seconds": 5},
            "core_ops": {"notify": True, "delay_seconds": 0,
                         "require_confirm": False,
                         "confirm_timeout_seconds": 5,
                         "confirm_dir": str(self.tmp / "confirm")},
            "commands": {
                "git": {"subcommands": ["status", "add", "commit", "pull"]},
                "ls": {}, "cat": {}, "grep": {}, "mkdir": {},
                "touch": {}, "cp": {}, "mv": {}, "rm": {},
            },
        }
        raw.update(over)
        server.CFG = server.Config(raw=raw)
        return server.CFG

    def setUp(self):
        self.cfg = self.make_cfg()
        for f in self.cfg.confirm_dir.glob("*"):
            f.unlink()

    def validate(self, argv):
        return server._validate(argv, self.proj)

    def run_cmd(self, argv):
        r = server._run_command({"argv": argv, "cwd": str(self.proj)}, "t")
        return r["isError"], r["content"][0]["text"]

    def run_with_approve(self, argv):
        result = {}
        t = threading.Thread(
            target=lambda: result.update(r=self.run_cmd(argv)))
        t.start()
        deadline = time.time() + 5
        pending = []
        while time.time() < deadline:
            pending = list(self.cfg.confirm_dir.glob("*.json"))
            if pending:
                break
            time.sleep(0.05)
        self.assertTrue(pending, "confirm pending never appeared: %r" % argv)
        info = json.loads(pending[0].read_text())
        (self.cfg.confirm_dir / (pending[0].stem + ".ok")).touch()
        t.join(timeout=10)
        return result["r"], info

    # ------------------------------------------------------- deny rules
    def test_profile_deny_rules_last(self):
        prof = server.build_profile(
            "build", [self.proj], [str(self.proj)], [], ["build"],
            self.cfg.deny_read_paths(), self.cfg.deny_write_paths())
        self.assertIn("(deny file-read*", prof)
        self.assertIn(str(Path.home() / ".ssh"), prof)
        self.assertIn(str(self.proj / ".git" / "hooks"), prof)
        self.assertIn(str(self.proj / ".git" / "config"), prof)
        # Deny lines come after the allow-write line (last match wins).
        self.assertGreater(prof.index("(deny file-write*"),
                           prof.index("(allow file-write*"))

    def test_deny_beats_allow_validation(self):
        for argv in (["cat", ".git/hooks/pre-commit"],
                     ["cp", "src/a.txt", ".git/hooks/pre-commit"],
                     ["mv", "src/a.txt", ".git/config"],
                     ["touch", ".git/hooks/x"],
                     ["git", "add", ".git/hooks/pre-commit"],
                     ["rm", ".git/config"],
                     ["rm", "-rf", ".git"]):
            # cat of hooks: deny_write only, read allowed by design;
            # skip that one from deny expectation.
            if argv[0] == "cat":
                continue
            self.assertIn("deny", self.validate(argv), argv)

    def test_config_deny_only_adds(self):
        cfg = self.make_cfg(deny={"read": ["src/secret"],
                                  "write": ["src/locked"]})
        self.assertTrue(cfg.is_denied_read(Path.home() / ".ssh" / "id"))
        self.assertTrue(cfg.is_denied_read(self.proj / "src" / "secret"))
        self.assertTrue(cfg.is_denied_write(
            self.proj / ".git" / "hooks" / "x"))
        self.assertIn("deny", self.validate(["cat", "src/secret"]))

    # --------------------------------------------------------- deletion
    def test_deletion_plan_rules(self):
        (self.proj / "build" / "a.zz").write_text("a")
        (self.proj / "build" / "b.zz").write_text("bb")
        v = self.validate(["rm", "build/*.zz"])
        self.assertIn("deletion", v)
        self.assertEqual(v["deletion"]["total_files"], 2)
        self.assertEqual(v["deletion"]["total_bytes"], 3)
        # Mixed batch: one bad target rejects everything.
        self.assertIn("deny", self.validate(
            ["rm", "build/a.zz", "src/a.txt"]))
        self.assertIn("deny", self.validate(["rm", "src/a.txt"]))
        self.assertIn("deny", self.validate(["rm", "build"]))
        self.assertIn("deny", self.validate(["rm", "build/nope.js"]))
        self.assertIn("deny", self.validate(["rm", "build/*.nope"]))
        self.assertIn("deny", self.validate(["rm", "build/sub"]))  # no -r
        v = self.validate(["rm", "-rf", "build/sub"])
        self.assertIn("deletion", v)

    def test_deletion_caps(self):
        self.make_cfg(deletion={"trash_dir": str(self.trash),
                                "max_files": 1, "max_total_bytes": 10})
        (self.proj / "build" / "c.js").write_text("12345678901")
        self.assertIn("deny", self.validate(["rm", "build/a.zz",
                                             "build/b.zz"]))
        self.assertIn("deny", self.validate(["rm", "build/c.js"]))

    def test_deletion_symlink_not_followed(self):
        link = self.proj / "build" / "link.txt"
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(self.proj / "src" / "a.txt")
        v = self.validate(["rm", "build/link.txt"])
        self.assertIn("deletion", v, v)
        records, err = server.execute_deletion(v["deletion"])
        self.assertIsNone(err)
        self.assertTrue(Path(records[0]["trash_path"]).is_symlink())
        self.assertTrue((self.proj / "src" / "a.txt").exists())

    def test_deletion_forced_confirm_and_trash(self):
        # relaxed mode + delay 0: still must confirm, popup lists paths.
        target = self.proj / "build" / "del.js"
        target.write_text("bye")
        (err, text), info = self.run_with_approve(["rm", "build/del.js"])
        self.assertFalse(err, text)
        self.assertEqual(info["kind"], "deletion")
        self.assertTrue(any("del.js" in line
                            for line in info["detail"]), info)
        self.assertIn("删除确认", self.notify_out.read_text())
        self.assertFalse(target.exists())
        summary = json.loads(text)
        landed = Path(summary["records"][0]["trash_path"])
        self.assertTrue(landed.exists())
        self.assertEqual(landed.read_text(), "bye")
        log = self.log.read_text()
        self.assertIn('"kind": "deletion"', log)
        self.assertIn('"deletion_records"', log)
        self.assertIn(str(landed), log)

    def test_deletion_confirm_timeout_blocks(self):
        self.make_cfg(deletion={"trash_dir": str(self.trash),
                                "confirm_timeout_seconds": 1})
        target = self.proj / "build" / "keep.js"
        target.write_text("keep")
        err, text = self.run_cmd(["rm", "build/keep.js"])
        self.assertTrue(err)
        self.assertIn("confirm-timeout", text)
        self.assertTrue(target.exists())

    def test_permanent_delete_opt_in(self):
        self.make_cfg(deletion={"trash_dir": str(self.trash),
                                "permanent_delete": True,
                                "confirm_timeout_seconds": 5})
        target = self.proj / "build" / "perm.js"
        target.write_text("x")
        (err, text), info = self.run_with_approve(["rm", "build/perm.js"])
        self.assertFalse(err, text)
        summary = json.loads(text)
        self.assertTrue(summary["permanent_delete"])
        self.assertIsNone(summary["records"][0]["trash_path"])
        self.assertFalse(target.exists())
        self.assertIn("真删", self.notify_out.read_text())

    # -------------------------------------------------------- overwrite
    def test_overwrite_trashes_old_file(self):
        dest = self.proj / "src" / "dest.txt"
        dest.write_text("OLD")
        src = self.proj / "src" / "new.txt"
        src.write_text("NEW")
        (err, text), info = self.run_with_approve(
            ["cp", "src/new.txt", "src/dest.txt"])
        self.assertFalse(err, text)
        self.assertEqual(info["kind"], "overwrite")
        self.assertEqual(dest.read_text(), "NEW")
        summary = json.loads(text)
        landed = Path(summary["overwrite_records"][0]["trash_path"])
        self.assertEqual(landed.read_text(), "OLD")
        # -n: no overwrite, no confirm gate.
        err, text = self.run_cmd(["cp", "-n", "src/new.txt", "src/dest.txt"])
        self.assertFalse(err, text)

    # ------------------------------------------------------------- modes
    def test_gate_policy_modes(self):
        for mode, core_exp, ro_exp in (
                ("strict", "confirm", "confirm"),
                ("standard", "confirm", "none"),
                ("relaxed", "delay", "none")):
            self.make_cfg(permission_mode=mode)
            self.assertEqual(server.gate_policy(True, False), core_exp, mode)
            self.assertEqual(server.gate_policy(False, False), ro_exp, mode)
            # Deletion always confirm.
            self.assertEqual(server.gate_policy(True, True), "confirm", mode)
            self.assertEqual(server.gate_policy(False, True), "confirm", mode)

    def test_standard_mode_core_confirms(self):
        self.make_cfg(permission_mode="standard")
        (err, text), info = self.run_with_approve(["touch", "src/std.txt"])
        self.assertFalse(err, text)
        self.assertEqual(info["mode"], "confirm")

    def test_bad_mode_rejected(self):
        with self.assertRaises(SystemExit):
            self.make_cfg(permission_mode="yolo")


if __name__ == "__main__":
    unittest.main(verbosity=2)
