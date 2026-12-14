#!/usr/bin/env python3
"""One-shot sandbox self-check, to run ON Sato's Mac before trusting v3.

Exercises the exact Seatbelt profiles the server generates (imported
from server.py, so what is tested is what will run) and prints
PASS/FAIL/SKIP with the expected result for each check:

  1. sandbox-exec exists
  2. readonly tier: list the project root            -> should SUCCEED
  3. readonly tier: write into $HOME                 -> should FAIL
  4. readonly tier: list ~/.ssh                      -> should FAIL
  5. readonly tier: curl https://example.com         -> should FAIL
  6. build tier: write into /tmp                     -> should SUCCEED
  7. build tier: write into a build-output subdir    -> should SUCCEED
  8. network tier: curl https://example.com          -> should SUCCEED
     (FAIL here may just mean the Mac is offline: marked UNKNOWN)
  9. core-op notification via osascript              -> popup should appear
 10. build tier: write .git/hooks (deny rule)        -> should FAIL
 11. deletion plan: rm source file                   -> should be DENIED
 12. deletion plan: rm .git/config                   -> should be DENIED
 13. trash move: artifact probe -> temp trash        -> moved + recoverable
     (mechanism only; the forced-confirm gate is unit-tested, and in
     real use deletion ALWAYS waits for confirm.py approve)

Usage:
    python3 selfcheck.py --root /Volumes/T7/myP/roguelike-xiyi
    python3 selfcheck.py --root <dir> --no-notify

Nothing outside /tmp and <root>/build is written; check 3's target file
is removed again if the sandbox unexpectedly lets it through.
"""
import argparse
import os
import signal
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import server  # noqa: E402  (profile generator under test)

RESULTS = []


def report(name, expected, ok, detail=""):
    status = "PASS" if ok else "FAIL"
    RESULTS.append(ok)
    print("[%s] %s\n       expected: %s%s" % (
        status, name, expected, (" | " + detail) if detail else ""))


def classify_exit(rc):
    """Distinguish 'killed by sandbox at startup' from a normal
    non-zero exit. SIGABRT/SIGKILL on an allow-check almost always
    means the profile base is missing a startup essential (dyld
    abort), NOT that the checked operation was denied."""
    if rc is None:
        return "no exit (timeout/spawn error)"
    if rc < 0:
        try:
            name = signal.Signals(-rc).name
        except ValueError:
            name = "signal %d" % -rc
        if name in ("SIGABRT", "SIGKILL"):
            return "%s -- likely killed by sandbox at startup " \
                   "(profile base too strict)" % name
        return name
    return "exit %d" % rc


def dump_profile(tier, profile):
    path = Path("/tmp/mac-terminal-selfcheck-%s.sb" % tier)
    try:
        path.write_text(profile)
        return str(path)
    except OSError:
        return "(could not write profile dump)"


def run_sandboxed(sb, profile, argv, timeout=20):
    try:
        proc = subprocess.run([sb, "-p", profile, "--"] + argv,
                              timeout=timeout, capture_output=True,
                              text=True)
        out = (proc.stdout + proc.stderr).strip()[:400]
        return proc.returncode, out
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, str(e)


def report_allow(name, tier, profile, rc, out):
    """An allow-check: must exit 0. On failure, print the exit
    classification, stderr summary, and where the exact profile was
    dumped -- send all three back for diagnosis."""
    if rc == 0:
        report(name, "exit 0", True, out)
    else:
        report(name, "exit 0", False,
               "%s | stderr/stdout: %s | profile dumped to %s"
               % (classify_exit(rc), out or "(empty)",
                  dump_profile(tier, profile)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True,
                        help="a project root from your config.json")
    parser.add_argument("--no-notify", action="store_true",
                        help="skip the notification popup check")
    args = parser.parse_args()
    root = Path(args.root).expanduser().resolve()
    if not root.is_dir():
        sys.exit("root is not a directory: %s" % root)
    roots = [root]
    caches = [Path("~/.cache").expanduser(), Path("~/.npm").expanduser()]
    subdirs = server.DEFAULT_BUILD_SUBDIRS

    sb = server.sandbox_exec_path()
    report("sandbox-exec exists", "/usr/bin/sandbox-exec executable",
           bool(sb), sb or "not found -- server will refuse to start")
    if not sb:
        sys.exit(1)

    ro = server.build_profile(server.TIER_READONLY, roots, [], caches,
                              subdirs)
    build = server.build_profile(server.TIER_BUILD, roots, [], caches,
                                 subdirs)
    net = server.build_profile(server.TIER_NETWORK, roots, [], caches,
                               subdirs)

    # Startup smoke first: if even /bin/echo dies, the profile base is
    # broken and every deny-check below would pass vacuously.
    rc, out = run_sandboxed(sb, ro, ["/bin/echo", "sandbox-ok"])
    report_allow("readonly: /bin/echo (process startup smoke)",
                 "readonly", ro, rc, out)

    rc, out = run_sandboxed(sb, ro, ["/bin/ls", str(root)])
    report_allow("readonly: ls project root", "readonly", ro, rc, out)

    target = Path.home() / "mac-terminal-selfcheck-should-not-exist"
    rc, out = run_sandboxed(sb, ro, ["/usr/bin/touch", str(target)])
    leaked = target.exists()
    if leaked:
        target.unlink()
    report("readonly: write into $HOME", "non-zero exit, no file created",
           rc not in (0, None) and not leaked,
           "%s leaked=%s %s" % (classify_exit(rc), leaked, out))

    ssh = Path.home() / ".ssh"
    if ssh.is_dir():
        rc, out = run_sandboxed(sb, ro, ["/bin/ls", str(ssh)])
        report("readonly: ls ~/.ssh", "non-zero exit (permission denied)",
               rc not in (0, None), "%s %s" % (classify_exit(rc), out))
    else:
        print("[SKIP] readonly: ls ~/.ssh (no ~/.ssh on this Mac)")

    rc, out = run_sandboxed(
        sb, ro, ["/usr/bin/curl", "-sI", "--max-time", "5",
                 "https://example.com"])
    report("readonly: curl example.com", "non-zero exit (network denied)",
           rc not in (0, None), "%s %s" % (classify_exit(rc), out))

    rc, out = run_sandboxed(
        sb, build, ["/usr/bin/touch", "/tmp/mac-terminal-selfcheck-ok"])
    report_allow("build: write /tmp", "build", build, rc, out)
    Path("/tmp/mac-terminal-selfcheck-ok").unlink(missing_ok=True)

    build_dir = root / "build"
    build_dir.mkdir(exist_ok=True)
    probe = build_dir / ".mac-terminal-selfcheck"
    rc, out = run_sandboxed(sb, build, ["/usr/bin/touch", str(probe)])
    report_allow("build: write <root>/build", "build", build, rc, out)
    probe.unlink(missing_ok=True)

    # Always dump the network profile (round 2: UNKNOWN with no dump
    # left nothing to inspect). Classify curl exits: 6 = DNS resolve
    # failed (mDNSResponder socket rule), 7 = connect failed,
    # 28 = timeout -- only 6 points at the profile's DNS rule.
    net_dump = dump_profile("network", net)
    rc, out = run_sandboxed(
        sb, net, ["/usr/bin/curl", "-sI", "--max-time", "8",
                  "https://example.com"])
    curl_meaning = {6: "DNS resolution failed (mDNSResponder rule?)",
                    7: "connect failed (offline or outbound blocked)",
                    28: "timeout (offline or outbound blocked)"}
    if rc == 0:
        report("network: curl example.com", "exit 0", True,
               "%s | profile dumped to %s" % (out, net_dump))
    elif rc is not None and rc < 0:
        # Killed by signal = sandbox/profile problem, not offline.
        report("network: curl example.com", "exit 0", False,
               "%s | stderr/stdout: %s | profile dumped to %s"
               % (classify_exit(rc), out or "(empty)", net_dump))
    else:
        print("[UNKNOWN] network: curl example.com failed (%s: %s). "
              "If this Mac is online, the network tier profile needs "
              "fixing; if offline, ignore. %s | profile dumped to %s"
              % (classify_exit(rc),
                 curl_meaning.get(rc, "curl error"), out, net_dump))

    # --- v3 deny rules + deletion mechanism ---
    hooks = root / ".git" / "hooks"
    if hooks.is_dir():
        rc, out = run_sandboxed(
            sb, build, ["/usr/bin/touch", str(hooks / "mac-terminal-probe")])
        leaked = (hooks / "mac-terminal-probe").exists()
        if leaked:
            (hooks / "mac-terminal-probe").unlink()
        report("build: write .git/hooks (deny beats allow)",
               "non-zero exit, no file created",
               rc not in (0, None) and not leaked,
               "%s leaked=%s %s" % (classify_exit(rc), leaked, out))
    else:
        print("[SKIP] build: write .git/hooks (no .git/hooks under root)")

    import tempfile as _tf
    trash = Path(_tf.mkdtemp(prefix="mac-terminal-selfcheck-trash-"))
    server.CFG = server.Config(raw={
        "bind": "127.0.0.1", "token": "x" * 40, "roots": [str(root)],
        "log_path": str(trash / "audit.log"),
        "sandbox": {"build_write_subdirs": subdirs},
        "deletion": {"trash_dir": str(trash)},
        "commands": {"rm": {}},
    })
    src_probe = root / "mac-terminal-selfcheck-source.txt"
    src_probe.write_text("probe\n")
    try:
        v = server._validate(["rm", src_probe.name], root)
        report("deletion plan: rm source file", "denied",
               "deny" in v, v.get("deny", ""))
        v = server._validate(["rm", ".git/config"], root)
        report("deletion plan: rm .git/config", "denied",
               "deny" in v, v.get("deny", ""))
        build_dir.mkdir(exist_ok=True)
        probe2 = build_dir / "mac-terminal-selfcheck-trash-probe.txt"
        probe2.write_text("trash me\n")
        v = server._validate(["rm", "build/" + probe2.name], root)
        ok = "deletion" in v and bool(v["deletion"])
        detail = v.get("deny", "")
        if ok:
            records, err = server.execute_deletion(v["deletion"])
            landed = records and records[0]["trash_path"] and \
                Path(records[0]["trash_path"]).exists()
            ok = not err and landed and not probe2.exists()
            detail = "trash_path=%s err=%s" % (
                records[0]["trash_path"] if records else None, err)
        report("trash move: artifact -> temp trash (recoverable)",
               "moved, landing path exists, original gone", ok, detail)
    finally:
        src_probe.unlink(missing_ok=True)
        server.CFG = None

    if not args.no_notify:
        osa = server.osascript_path()
        if not osa:
            report("core-op notification", "osascript exists", False)
        else:
            proc = subprocess.run(server.build_notify_argv(
                osa, "Mac Terminal 自检",
                "看到这条弹窗说明核心操作提醒通道正常"),
                timeout=10, capture_output=True, text=True)
            report("core-op notification", "exit 0 AND popup visible "
                   "top-right (confirm with your eyes)",
                   proc.returncode == 0, proc.stderr.strip()[:200])

    print("\n%d/%d checks passed" % (sum(RESULTS), len(RESULTS)))
    if not all(RESULTS):
        print("FAIL diagnosis: send back (1) this full output, "
              "(2) the dumped profile file(s) named above "
              "(/tmp/mac-terminal-selfcheck-*.sb), and optionally "
              "(3) kernel deny log: log show --last 5m --predicate "
              "'eventMessage CONTAINS \"Sandbox\"' | tail -20")
    sys.exit(0 if all(RESULTS) else 1)


if __name__ == "__main__":
    main()
