#!/usr/bin/env python3
"""Directory-access request tests (Linux, mocks): validation rejects,
forced local confirm, temporary grant takes effect in validation +
sandbox profile, deny/timeout, TTL expiry, audit fields.

Run: python3 tests/test_access.py   (from the connector dir)
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import server  # noqa: E402


class AccessTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="mac-terminal-access-"))
        cls.proj = cls.tmp / "proj"
        cls.proj.mkdir()
        cls.other = cls.tmp / "other"
        cls.other.mkdir()
        (cls.other / "hello.txt").write_text("hi\n")
        cls.secret = cls.tmp / "secret"
        cls.secret.mkdir()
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

    def make_cfg(self, **over):
        raw = {
            "bind": "127.0.0.1", "token": "x" * 40,
            "roots": [str(self.proj)], "log_path": str(self.log),
            "permission_mode": "relaxed",
            "sandbox": {"enabled": True, "build_write_subdirs": ["build"],
                        "cache_dirs": []},
            "deletion": {"trash_dir": str(self.tmp / "Trash")},
            "core_ops": {"notify": True, "delay_seconds": 0,
                         "require_confirm": False,
                         "confirm_dir": str(self.tmp / "confirm")},
            "deny": {"read": [str(self.secret)]},
            "access_requests": {"enabled": True, "ttl_seconds": 3600,
                                "confirm_timeout_seconds": 5},
            "commands": {"ls": {}, "cat": {}},
        }
        raw.update(over)
        server.CFG = server.Config(raw=raw)
        server._access_requests.clear()
        return server.CFG

    def setUp(self):
        self.cfg = self.make_cfg()
        self.cfg.confirm_dir.mkdir(parents=True, exist_ok=True)
        for f in self.cfg.confirm_dir.glob("*"):
            f.unlink()
        if self.log.exists():
            self.log.unlink()

    def request(self, path, reason="need it for the build"):
        r = server._request_directory_access(
            {"path": str(path), "reason": reason}, "t")
        return r["isError"], json.loads(r["content"][0]["text"])

    def status(self, rid):
        r = server._get_directory_access_request({"request_id": rid}, "t")
        return json.loads(r["content"][0]["text"])

    def wait_status(self, rid, want, timeout=10):
        deadline = time.time() + timeout
        while time.time() < deadline:
            s = self.status(rid)
            if s["status"] == want:
                return s
            time.sleep(0.05)
        self.fail("status never became %s: %s" % (want, s))

    def wait_pending_file(self, rid):
        f = self.cfg.confirm_dir / (rid + ".json")
        deadline = time.time() + 5
        while time.time() < deadline:
            if f.exists():
                return json.loads(f.read_text())
            time.sleep(0.05)
        self.fail("pending confirm file never appeared for %s" % rid)

    # ------------------------------------------------------- validation
    def test_validation_rejects(self):
        cases = [
            ("/usr", "system"),
            (str(Path.home()), "home"),
            ("/", "root"),
            (str(self.secret), "deny-configured"),
            (str(self.tmp), "contains confirm/trash/audit"),
            (str(self.tmp / "nope"), "nonexistent"),
            (str(self.other / "hello.txt"), "not a directory"),
        ]
        for path, label in cases:
            err, body = self.request(path)
            self.assertTrue(err, (label, body))
            self.assertEqual(body["status"], "rejected", (label, body))
        # Relative path + missing reason.
        r = server._request_directory_access(
            {"path": "relative/dir", "reason": "x"}, "t")
        self.assertTrue(r["isError"])
        r = server._request_directory_access(
            {"path": str(self.other), "reason": "  "}, "t")
        self.assertTrue(r["isError"])
        log = self.log.read_text()
        self.assertIn('"decision": "access_rejected"', log)

    def test_already_covered(self):
        err, body = self.request(self.proj)
        self.assertFalse(err)
        self.assertEqual(body["status"], "already_covered")
        err, body = self.request(self.proj / ".")
        self.assertEqual(body["status"], "already_covered")

    def test_disabled(self):
        self.make_cfg(access_requests={"enabled": False})
        err, _ = self.request(self.other)
        self.assertTrue(err)

    # ------------------------------------------------------------ grant
    def test_approve_grants_temporarily(self):
        # Before grant: cwd outside roots is denied.
        r = server._run_command({"argv": ["ls"], "cwd": str(self.other)},
                                "t")
        self.assertTrue(r["isError"])
        err, body = self.request(self.other, "read the hello file")
        self.assertFalse(err)
        self.assertEqual(body["status"], "pending")
        rid = body["request_id"]
        # Duplicate pending request returns the same id.
        err, dup = self.request(self.other, "again")
        self.assertEqual(dup["request_id"], rid)
        # Pending doc + confirm.py list label the type, path, reason.
        info = self.wait_pending_file(rid)
        self.assertEqual(info["kind"], "directory_access")
        self.assertEqual(info["path"], str(self.other))
        out = subprocess.run(
            [sys.executable, str(ROOT / "confirm.py"),
             "--dir", str(self.cfg.confirm_dir), "list"],
            capture_output=True, text=True)
        self.assertIn("[directory_access/confirm]", out.stdout)
        self.assertIn(str(self.other), out.stdout)
        self.assertIn("read the hello file", out.stdout)
        self.assertIn("目录访问申请", self.notify_out.read_text())
        # Approve locally -> grant effective in validation + profile.
        (self.cfg.confirm_dir / (rid + ".ok")).touch()
        s = self.wait_status(rid, "approved")
        self.assertTrue(s["expires_at"])
        self.assertTrue(self.cfg.inside_roots(self.other))
        r = server._run_command({"argv": ["ls"], "cwd": str(self.other)},
                                "t")
        self.assertFalse(r["isError"], r)
        prof = server.build_profile(
            "readonly", self.cfg.effective_roots(), [], [], ["build"],
            self.cfg.deny_read_paths(), self.cfg.deny_write_paths())
        self.assertIn(str(self.other), prof)
        self.assertIn(r"/\.git/(hooks|config)", prof)
        # list_directory_roots shows the grant; audit has the trail.
        r = server._list_directory_roots({}, "t")
        payload = json.loads(r["content"][0]["text"])
        self.assertEqual(payload["static_roots"], [str(self.proj)])
        self.assertEqual(payload["temporary_grants"][0]["path"],
                         str(self.other))
        log = self.log.read_text()
        for decision in ("access_request", "access_approved",
                         "access_duplicate"):
            self.assertIn('"decision": "%s"' % decision, log)
        self.assertIn(rid, log)
        self.assertIn("read the hello file", log)
        # Already-covered now that the grant is live.
        err, body = self.request(self.other)
        self.assertEqual(body["status"], "already_covered")

    def test_deny_locally(self):
        err, body = self.request(self.other)
        rid = body["request_id"]
        self.wait_pending_file(rid)
        (self.cfg.confirm_dir / (rid + ".deny")).touch()
        self.wait_status(rid, "denied")
        self.assertFalse(self.cfg.inside_roots(self.other))
        self.assertIn('"decision": "access_denied"', self.log.read_text())

    def test_confirm_timeout(self):
        err, body = self.request(self.other)
        rid = body["request_id"]
        self.wait_status(rid, "timeout", timeout=15)
        self.assertFalse(self.cfg.inside_roots(self.other))
        self.assertIn('"decision": "access_timeout"', self.log.read_text())

    def test_ttl_expiry(self):
        err, body = self.request(self.other)
        rid = body["request_id"]
        self.wait_pending_file(rid)
        (self.cfg.confirm_dir / (rid + ".ok")).touch()
        self.wait_status(rid, "approved")
        # Force expiry (config TTL floor is 60s; don't wait it out).
        with self.cfg._grants_lock:
            self.cfg._grants[0]["expires_mono"] = time.monotonic() - 1
        self.assertFalse(self.cfg.inside_roots(self.other))
        self.assertEqual(self.status(rid)["status"], "expired")
        self.assertIn('"decision": "access_expired"', self.log.read_text())
        r = server._run_command({"argv": ["ls"], "cwd": str(self.other)},
                                "t")
        self.assertTrue(r["isError"])

    def test_unknown_request_id(self):
        r = server._get_directory_access_request(
            {"request_id": "deadbeef"}, "t")
        self.assertTrue(r["isError"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
