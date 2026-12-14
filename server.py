#!/usr/bin/env python3
"""Mac-side terminal service for Muse (v3: Claude-Code-aligned sandbox).

Runs on the owner's Mac, started and stopped by him manually. Exposes MCP
tools over Streamable HTTP: `run_command`, plus directory-access
request tools (`request_directory_access`,
`get_directory_access_request`, `list_directory_roots`). This is NOT a general
terminal: only pre-approved commands may run, inside pre-approved project
directories, each wrapped in a macOS Seatbelt sandbox (sandbox-exec),
with every call (allowed or rejected) written to an audit log.

v2 (2026-12-14, the owner's request): sandbox isolation lets the allowlist be
wider. Three sandbox tiers, generated per command as a Seatbelt profile:
  * readonly -- deny default; read roots + system; no writes; no network.
  * build    -- read roots + system; write only build-output subdirs,
                /tmp and configured caches (plus command-specific write
                targets validated inside roots); no network.
  * network  -- read roots + system; write .git dirs + /tmp; network
                allowed. Seatbelt network control is coarse (all-or-
                nothing, no per-host rules), so this tier is only ever
                granted to `git pull`, whose own allowlist validation
                (no URLs, no dangerous flags) constrains the target.
"Core" operations (file writes, git commit/pull/checkout/stash, network,
deletions) additionally fire a local macOS notification before running,
with an optional delay/cancel window or a local confirm step
(bin/confirm.py). Sandbox unavailable => fail closed: the server refuses
to start (or the call is denied); it never silently runs unsandboxed.
Sandbox can be disabled only explicitly in config, and then every audit
entry and notification is stamped SANDBOX-DISABLED.

Guardrails carried from v1 (all fail closed):
  * Policy in a JSON config (config.example.json): bind, port, token,
    roots, command allowlist, sandbox tiers, core-op behaviour, log path.
  * Bearer token >= 32 chars, config or MAC_TERMINAL_TOKEN env (env wins).
  * Binds only to 127.0.0.1 or a 100.64.0.0/10 tailnet IP;
    bind "tailscale" auto-detects this machine's own tailnet IP.
  * No shell, ever: argv exec; per-argument validation (shell
    metacharacters, `..` traversal, paths escaping roots, URLs rejected;
    commit messages and grep patterns are exempt from the metacharacter
    check because argv exec makes them inert).
  * cwd inside a configured root; one command at a time; tiered timeouts
    (caller may only shorten); output tails capped; timeout kills the
    process group; token never printed/logged/passed to children.

Allowlist (config can only narrow git subcommands / npm scripts):
  git   status/log/diff/branch (readonly), pull (network, core),
        add (build), commit/checkout/stash (build, core).
        push/reset/clean/rebase/--amend/--no-verify etc. unreachable.
  npm   `npm run <config-listed script>` only (build). No install.
  autoninja  build targets, -C inside roots (build).
  ls/stat/cat/head/tail/wc/grep  read-only inside roots (readonly).
  mkdir/touch/cp/mv  inside roots (build, core).
  rm    ONLY inside configured build-output subdirs (build, core);
        deleting source stays manual. See README for the reasoning.
Long-running servers (serve.mjs) deliberately excluded.

v3 (2026-12-14, the owner: align with Claude Code's sandbox scheme; deletion
above all must be cautious):
  * Deny rules beat allow rules (Claude Code permission semantics):
    ~/.ssh, ~/.aws, ~/.gnupg unreadable; .git/hooks, .git/config and
    LaunchAgents/LaunchDaemons unwritable -- explicit Seatbelt deny
    rules appended AFTER every allow, plus validation-layer checks.
    Config `deny.read` / `deny.write` can only ADD entries.
  * Deletion is never a plain `rm`: targets are expanded (globs too),
    validated one by one (roots + build-output dirs only; .git and
    source denied; batch file/byte caps), listed in the local popup,
    and REQUIRE local confirm in every permission mode. Approved
    deletions are moved by the server into a timestamped subdir of
    ~/.Trash (recoverable; audit records every landing path).
    Permanent deletion exists only behind explicit config
    `deletion.permanent_delete=true` (default false, audit-stamped).
    Overwriting via cp/mv is deletion-class too: the old file is
    trashed first, after the same forced confirm.
  * Permission modes (config `permission_mode`): strict = confirm
    everything; standard = confirm core ops; relaxed = core ops
    notify+delay, sandboxed rest automatic. Deletion/overwrite
    always confirm, mode-independent.
  * Network: Seatbelt cannot filter by domain. Claude Code uses a
    proxy; we deliberately keep the simpler bound -- network tier
    only for parameter-locked `git pull` (see README for the proxy
    cost/benefit analysis).

Directory-access requests (2026-12-14, the owner: configured roots
are the standing roots; anything else needs a separate application):
  * `request_directory_access(path, reason)` -- same bearer token.
    Sensitive targets (home itself, ~/.ssh/.aws/.gnupg, system dirs,
    the confirm/trash/audit locations, anything containing them) are
    rejected before the owner is even asked; already-covered paths return
    immediately. Everything else requires the owner's local confirm
    (deletion-grade: popup with path+reason, confirm.py approve,
    timeout rejects -- never delay/notify-only).
  * Approval grants a TEMPORARY runtime root: in-memory only, TTL
    from config `access_requests.ttl_seconds` (default 24h), and gone
    on server restart, whichever comes first. Permanent roots are
    the owner hand-editing config `roots`. Grants feed path validation,
    sandbox profiles and deny paths exactly like static roots.
  * Request/approve/deny/timeout/expiry all audited with request_id.

Stdlib only. Python 3.9+. Start: python3 server.py --config config.json
Stop with Ctrl-C. Nothing installed, no launchd, no autostart.
"""

import argparse
import glob
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

def load_env_file():
    """Load KEY=VALUE lines from .env (beside this file, then cwd).

    Personal deployment values (host, token, config path) live in .env
    or the real environment -- never in source. .env is gitignored;
    see .env.example. Existing environment variables win.
    """
    for cand in (Path(__file__).resolve().parent / ".env",
                 Path.cwd() / ".env"):
        try:
            lines = cand.read_text("utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                os.environ.setdefault(key, value)
        break


PROTOCOLS = {"2025-11-25", "2025-06-18", "2025-03-26"}
MAX_ARGV = 64
MAX_ARG_LEN = 4096
BAD_CHARS = set(";&|`$<>\n\r\x00")
GIT_BAD_FLAGS = ("-c", "--config", "--upload-pack", "--receive-pack",
                 "--exec", "--exec-path", "--git-dir", "--work-tree",
                 "-C", "--namespace", "--super-prefix", "--output",
                 "--ext-diff", "--textconv", "--no-index")
BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@{}~^-]*$")
STASH_RE = re.compile(r"^stash@\{\d+\}$")

# Sandbox tiers. "core" is an orthogonal flag (notification), not a tier.
TIER_READONLY = "readonly"
TIER_BUILD = "build"
TIER_NETWORK = "network"

# System paths every tier may read (binaries, dylibs, dyld cache, tzdata,
# DNS config). Deliberately NOT the home directory: ~/.ssh, ~/Documents
# etc. stay unreadable. ~/.gitconfig is added separately (git identity).
SYSTEM_READ = [
    "/usr", "/bin", "/sbin", "/System", "/Library", "/opt/homebrew",
    "/usr/local", "/opt/local",
    # App bundles (CocosCreator/Electron frameworks must map-exec);
    # read-only, home stays shut.
    "/Applications",
    "/private/etc", "/private/var/db/dyld", "/private/var/db/timezone",
    "/private/var/select",
    "/dev/null", "/dev/zero", "/dev/random", "/dev/urandom",
]
DEFAULT_BUILD_SUBDIRS = [
    "game/build", "game/library", "game/temp", "build", "out",
    "coverage", ".tmp", "library", "temp",
]
DEFAULT_CACHE_DIRS = ["~/.cache", "~/.npm"]

# Deny rules (v3, Claude Code semantics: deny beats allow). Built-ins
# cannot be removed by config; config `deny.read`/`deny.write` only add.
# Entries starting with / or ~ are absolute; other entries are relative
# to EACH root (e.g. ".git/hooks").
DEFAULT_DENY_READ = ["~/.ssh", "~/.aws", "~/.gnupg"]
DEFAULT_DENY_WRITE = ["~/Library/LaunchAgents", "/Library/LaunchAgents",
                      "/Library/LaunchDaemons"]
DEFAULT_DENY_READ_REL = []
DEFAULT_DENY_WRITE_REL = [".git/hooks", ".git/config"]
PERMISSION_MODES = ("strict", "standard", "relaxed")


def _split_deny(entries):
    absolute, relative = [], []
    for e in entries:
        e = str(e)
        if e.startswith("/") or e.startswith("~"):
            absolute.append(Path(e).expanduser())
        else:
            if ".." in Path(e).parts:
                _fail("deny entries must not contain ..: %r" % e)
            relative.append(e)
    return absolute, relative


def _fail(msg):
    raise SystemExit("mac-terminal: " + msg)


TAILNET = ipaddress.ip_network("100.64.0.0/10")


def _parse_tailnet_addresses(text):
    """100.64.0.0/10 IPv4 addresses from `ifconfig` output, in order."""
    found = []
    for m in re.finditer(r"\binet (\d{1,3}(?:\.\d{1,3}){3})\b", text or ""):
        addr = m.group(1)
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if ip in TAILNET and addr not in found:
            found.append(addr)
    return found


def _tailnet_addresses():
    """This machine's own tailnet IPv4 addresses (usually 0 or 1).

    getaddrinfo alone misses the utun interface on macOS, so also parse
    ifconfig (fixed argv, no shell). Only 100.64.0.0/10 counts, so a LAN
    or public address can never be picked up by auto-detection.
    """
    found = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None,
                                       socket.AF_INET):
            addr = info[4][0]
            if ipaddress.ip_address(addr) in TAILNET \
                    and addr not in found:
                found.append(addr)
    except (OSError, ValueError):
        pass
    ifconfig = "/sbin/ifconfig" if os.path.exists("/sbin/ifconfig") \
        else shutil.which("ifconfig")
    if ifconfig:
        try:
            out = subprocess.run([ifconfig], capture_output=True,
                                 text=True, timeout=5)
            for addr in _parse_tailnet_addresses(out.stdout):
                if addr not in found:
                    found.append(addr)
        except (OSError, subprocess.TimeoutExpired):
            pass
    return found


def _resolve_bind(raw_bind):
    """Config bind -> concrete IP. "tailscale" auto-detects this
    machine's own tailnet address, so nobody has to look up (or
    mistype, or copy another device's) 100.x address by hand."""
    if raw_bind == "tailscale":
        addrs = _tailnet_addresses()
        if not addrs:
            _fail("bind is \"tailscale\" but no 100.64.0.0/10 address "
                  "exists on this machine yet -- install Tailscale, "
                  "log in to the same account and connect first "
                  "(menu-bar icon shows this Mac's own 100.x address), "
                  "then start again")
        if len(addrs) > 1:
            _fail("bind is \"tailscale\" but this machine has several "
                  "tailnet addresses %s -- set bind to the one to use"
                  % ", ".join(addrs))
        return addrs[0]
    try:
        ip = ipaddress.ip_address(raw_bind)
    except ValueError:
        _fail("bind is not an IP address or \"tailscale\": %r" % raw_bind)
    if not (ip.is_loopback or (ip.version == 4 and ip in TAILNET)):
        _fail("bind must be 127.0.0.1, a tailnet 100.64.0.0/10 "
              "address, or \"tailscale\", not %s "
              "(never 0.0.0.0 / LAN address)" % raw_bind)
    return raw_bind


class Config:
    def __init__(self, path=None, raw=None):
        if raw is None:
            try:
                raw = json.loads(Path(path).expanduser().read_text("utf-8"))
            except (OSError, ValueError) as e:
                _fail("cannot read config %s: %s" % (path, e))
        if not isinstance(raw, dict):
            _fail("config must be a JSON object")

        self.bind = _resolve_bind(raw.get("bind", "127.0.0.1"))
        self.port = int(raw.get("port", 8931))

        self.token = os.environ.get("MAC_TERMINAL_TOKEN") or raw.get("token", "")
        if not self.token or "CHANGE_ME" in str(self.token):
            # Fall back to ~/mac-terminal-token.txt (the owner's token file,
            # chmod 600) and export it as MAC_TERMINAL_TOKEN for this
            # process. Child commands never see it (env is scrubbed).
            token_file = Path("~/mac-terminal-token.txt").expanduser()
            try:
                file_token = token_file.read_text("utf-8").strip()
            except OSError:
                file_token = ""
            if file_token:
                self.token = file_token
                os.environ["MAC_TERMINAL_TOKEN"] = file_token
        if not isinstance(self.token, str) or len(self.token) < 32 \
                or "CHANGE_ME" in self.token:
            _fail("token missing/too short/placeholder: set a >=32 char "
                  "token in config, MAC_TERMINAL_TOKEN env, or "
                  "~/mac-terminal-token.txt "
                  "(generate: openssl rand -hex 32)")

        roots = raw.get("roots") or []
        if not roots:
            _fail("config roots must list at least one project directory")
        self.roots = []
        for r in roots:
            p = Path(str(r)).expanduser().resolve()
            if not p.is_dir():
                _fail("root is not a directory: %s" % r)
            self.roots.append(p)
        # Temporary directory-access grants (approved at runtime).
        # In-memory only: restart drops them. See request tools below.
        self._grants = []  # {path, request_id, reason, expires_mono,
        #                     expires_at (iso), ttl_seconds}
        self._grants_lock = threading.Lock()

        self.log_path = Path(
            raw.get("log_path", "~/mac-terminal-audit.log")).expanduser()
        self.max_output = int(raw.get("max_output_chars", 65536))
        self.commands = raw.get("commands") or {}
        if not self.commands:
            _fail("config commands allowlist is empty")

        sb = raw.get("sandbox") or {}
        self.sandbox_enabled = bool(sb.get("enabled", True))
        self.build_subdirs = [str(s) for s in
                              sb.get("build_write_subdirs",
                                     DEFAULT_BUILD_SUBDIRS)]
        for s in self.build_subdirs:
            if s.startswith("/") or ".." in Path(s).parts:
                _fail("sandbox.build_write_subdirs must be relative "
                      "subdirs without ..: %r" % s)
        self.cache_dirs = [Path(str(s)).expanduser()
                           for s in sb.get("cache_dirs", DEFAULT_CACHE_DIRS)]

        co = raw.get("core_ops") or {}
        self.core_notify = bool(co.get("notify", True))
        self.core_delay = max(0.0, float(co.get("delay_seconds", 5)))
        self.core_require_confirm = bool(co.get("require_confirm", False))
        self.core_confirm_timeout = max(
            5.0, float(co.get("confirm_timeout_seconds", 120)))
        self.confirm_dir = Path(
            co.get("confirm_dir", "~/mac-terminal-confirm")).expanduser()

        # Permission mode (v3). Explicit config wins; otherwise derive
        # from legacy core_ops so v2 configs keep their behaviour
        # (require_confirm -> standard, delay -> relaxed).
        mode = raw.get("permission_mode")
        if mode is None:
            mode = "standard" if self.core_require_confirm else "relaxed"
        if mode not in PERMISSION_MODES:
            _fail("permission_mode must be one of %s, not %r"
                  % (PERMISSION_MODES, mode))
        self.permission_mode = mode

        # Deny rules: built-ins + config additions (never removable).
        deny = raw.get("deny") or {}
        dr_abs, dr_rel = _split_deny(
            DEFAULT_DENY_READ + list(deny.get("read") or []))
        dw_abs, dw_rel = _split_deny(
            DEFAULT_DENY_WRITE + list(deny.get("write") or []))
        self.deny_read_abs = dr_abs
        self.deny_write_abs = dw_abs
        self.deny_read_rel = DEFAULT_DENY_READ_REL + dr_rel
        self.deny_write_rel = DEFAULT_DENY_WRITE_REL + dw_rel

        # Deletion policy (v3): trash by default, permanent only by
        # explicit opt-in, batch caps fail closed.
        dl = raw.get("deletion") or {}
        self.trash_dir = Path(
            dl.get("trash_dir", "~/.Trash")).expanduser()
        if self.inside_roots(self.trash_dir.resolve()):
            _fail("deletion.trash_dir must be outside roots: %s"
                  % self.trash_dir)
        self.permanent_delete = bool(dl.get("permanent_delete", False))
        self.delete_max_files = int(dl.get("max_files", 500))
        self.delete_max_bytes = int(dl.get("max_total_bytes", 1 << 30))
        if self.delete_max_files <= 0 or self.delete_max_bytes <= 0:
            _fail("deletion caps must be positive")
        self.delete_confirm_timeout = max(
            5.0, float(dl.get("confirm_timeout_seconds",
                              self.core_confirm_timeout)))

        # Directory-access requests: temporary grants only. Permanent
        # roots stay a hand edit of config `roots` by the owner.
        ar = raw.get("access_requests") or {}
        self.access_requests_enabled = bool(ar.get("enabled", True))
        self.access_ttl = max(60.0, float(ar.get("ttl_seconds", 86400)))
        self.access_confirm_timeout = max(
            5.0, float(ar.get("confirm_timeout_seconds", 300)))
        self.access_max_pending = max(1, int(ar.get("max_pending", 8)))

    # ------------------------------------------------ temporary grants
    def effective_roots(self):
        """Static roots + unexpired approved grants. Expired grants are
        pruned (and audited) lazily on any roots check."""
        now = time.monotonic()
        expired = []
        with self._grants_lock:
            keep = []
            for g in self._grants:
                (keep if g["expires_mono"] > now else expired).append(g)
            self._grants = keep
            grants = [g["path"] for g in keep]
        for g in expired:
            rec = _access_requests.get(g["request_id"])
            if rec is not None and rec["status"] == "approved":
                rec["status"] = "expired"
            audit({"decision": "access_expired",
                   "request_id": g["request_id"], "path": str(g["path"]),
                   "reason": g["reason"], "ttl_seconds": g["ttl_seconds"],
                   "expires_at": g["expires_at"]})
        return list(self.roots) + grants

    def active_grants(self):
        self.effective_roots()  # prune first
        with self._grants_lock:
            return [dict(g) for g in self._grants]

    def add_grant(self, path, request_id, reason):
        grant = {
            "path": path, "request_id": request_id, "reason": reason,
            "ttl_seconds": self.access_ttl,
            "expires_mono": time.monotonic() + self.access_ttl,
            "expires_at": datetime.fromtimestamp(
                time.time() + self.access_ttl, timezone.utc).isoformat(),
        }
        with self._grants_lock:
            self._grants = [g for g in self._grants
                            if g["path"] != path]
            self._grants.append(grant)
        return grant

    def inside_roots(self, p):
        return any(p == r or p.is_relative_to(r)
                   for r in self.effective_roots())

    def artifact_dirs(self):
        """Build-output dirs (the only places rm may touch)."""
        return [(r / s).resolve() for r in self.effective_roots()
                for s in self.build_subdirs]

    def deny_read_paths(self):
        return list(self.deny_read_abs) + [
            r / rel for r in self.effective_roots()
            for rel in self.deny_read_rel]

    def deny_write_paths(self):
        return list(self.deny_write_abs) + [
            r / rel for r in self.effective_roots()
            for rel in self.deny_write_rel]

    @staticmethod
    def _under(p, dirs):
        return any(p == d or p.is_relative_to(d) for d in dirs)

    def is_denied_read(self, p):
        return self._under(p, self.deny_read_paths())

    def is_denied_write(self, p):
        # Any nested repo's .git/hooks|config too, not just a root's
        # own: with broad roots (configured roots) the repos
        # that matter are nested well below the root.
        parts = Path(p).parts
        for i, part in enumerate(parts[:-1]):
            if part == ".git" and parts[i + 1] in ("hooks", "config"):
                return True
        return self._under(p, self.deny_write_paths())


CFG = None  # set in main()
_run_lock = threading.Lock()
_log_lock = threading.Lock()
# Directory-access request registry: request_id -> record dict.
# In-memory like the grants themselves; restart forgets both.
_access_requests = {}
_access_lock = threading.Lock()


def audit(entry):
    entry = dict(entry)
    entry["ts"] = datetime.now(timezone.utc).isoformat()
    if CFG is not None and not CFG.sandbox_enabled:
        entry["sandbox"] = "DISABLED-BY-CONFIG"
    line = json.dumps(entry, ensure_ascii=False)
    with _log_lock:
        try:
            with open(CFG.log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError as e:
            sys.stderr.write("audit log write failed: %s\n" % e)
        # Terminal echo: every operation with its cmd + args, so the owner
        # watching the server console sees exactly what ran.
        argv = entry.get("argv")
        cmd = shlex.join([str(a) for a in argv]) if argv else \
            entry.get("path") or entry.get("tool") or ""
        extra = ""
        if entry.get("cwd"):
            extra += "  cwd=%s" % entry["cwd"]
        if entry.get("exit_code") is not None:
            extra += "  exit=%s" % entry["exit_code"]
        if entry.get("reason"):
            extra += "  reason=%s" % entry["reason"]
        if entry.get("request_id"):
            extra += "  id=%s" % entry["request_id"]
        print("[%s] %s  %s%s" % (
            datetime.now().strftime("%H:%M:%S"),
            entry.get("decision", "?"), cmd, extra), flush=True)


def _tail(path, limit):
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            if size > limit:
                fh.seek(size - limit)
                return fh.read().decode("utf-8", "replace"), True, size
            return fh.read().decode("utf-8", "replace"), False, size
    except OSError:
        return "", False, 0


def _err(text):
    return {"content": [{"type": "text", "text": text}], "isError": True}


# ---------------------------------------------------------------- sandbox

def sandbox_exec_path():
    """Locate sandbox-exec. Env override exists for tests/mocks and for
    the owner to pin an explicit path; it is set by whoever launches the
    server (the owner), never by the caller."""
    override = os.environ.get("MAC_TERMINAL_SANDBOX_EXEC")
    if override:
        return override if os.access(override, os.X_OK) else None
    for cand in ("/usr/bin/sandbox-exec", shutil.which("sandbox-exec")):
        if cand and os.access(cand, os.X_OK):
            return cand
    return None


def check_sandbox_available(cfg):
    """Fail closed: sandbox on but sandbox-exec missing => refuse."""
    if cfg.sandbox_enabled and not sandbox_exec_path():
        _fail("sandbox enabled but sandbox-exec not found; refusing to "
              "start unsandboxed (set sandbox.enabled=false in config "
              "only if you accept running without isolation)")


def _sbpl_str(path):
    return '"' + str(path).replace("\\", "\\\\").replace('"', '\\"') + '"'


def default_deny_paths(roots):
    """(deny_read, deny_write) built-ins for given roots; used by
    selfcheck and as build_profile defaults."""
    read = [Path(p).expanduser() for p in DEFAULT_DENY_READ] + [
        Path(r) / rel for r in roots for rel in DEFAULT_DENY_READ_REL]
    write = [Path(p).expanduser() for p in DEFAULT_DENY_WRITE] + [
        Path(r) / rel for r in roots for rel in DEFAULT_DENY_WRITE_REL]
    return read, write


def build_profile(tier, roots, write_paths, cache_dirs, build_subdirs,
                  deny_read=None, deny_write=None, git_init=False):
    """Generate a Seatbelt (SBPL) profile for one command. Pure function
    so it can be unit-tested off-Mac. Readable on purpose: the owner should be
    able to see exactly what each tier allows."""
    # Base layer (v3.1 fix, 2026-12-14 selfcheck on the owner's Mac: every
    # allow-check died SIGABRT -- the base was missing process-startup
    # essentials, so nothing could run at all and the deny-checks
    # "passed" vacuously). Modeled on Codex's seatbelt_base_policy.sbpl
    # (Apache-2.0) and Anthropic sandbox-runtime's macOS profile, minus
    # their global file-read*: reads stay scoped to system + roots.
    # Nothing here opens $HOME contents or the network.
    lines = [
        "; mac-terminal sandbox profile, tier=%s" % tier,
        "(version 1)",
        "(deny default)",
        "; run the command and its children (Codex base policy)",
        "(allow process-exec*)",
        "(allow process-fork)",
        "(allow process-info* (target same-sandbox))",
        "(allow signal (target same-sandbox))",
        "(allow mach-priv-task-port (target same-sandbox))",
        "(allow sysctl-read)",
        "; Java CPU probe / V8 thread sizing (Codex + sandbox-runtime)",
        "(allow sysctl-write (sysctl-name \"kern.grade_cputype\") "
        "(sysctl-name \"kern.tcsm_enable\"))",
        "(allow user-preference-read)",
        "(allow distributed-notification-post)",
        "; mach services (logger, DNS resolver, ...) -- Seatbelt cannot",
        "; usefully whitelist these per-service for CLI tools",
        "(allow mach-lookup)",
        "(allow ipc-posix-shm)",
        "(allow ipc-posix-sem)",
        "; IOKit: power/GPU user clients libSystem touches at startup",
        "(allow iokit-open "
        "(iokit-registry-entry-class \"RootDomainUserClient\") "
        "(iokit-registry-entry-class \"IOSurfaceRootUserClient\") "
        "(iokit-user-client-class \"IOSurfaceSendRight\"))",
        "(allow iokit-get-properties)",
        "; AF_SYSTEM socket (route table queries); NOT network access",
        "(allow system-socket (require-all (socket-domain AF_SYSTEM) "
        "(socket-protocol 2)))",
        "(allow pseudo-tty)",
        "; device nodes: null/zero/random/tty/ptmx + slave ttys",
        "(allow file-read-data file-write-data file-ioctl "
        "(literal \"/dev/null\") (literal \"/dev/zero\") "
        "(literal \"/dev/random\") (literal \"/dev/urandom\") "
        "(literal \"/dev/tty\") (literal \"/dev/ptmx\") "
        "(literal \"/dev/dtracehelper\"))",
        "(allow file-read-data file-write-data file-ioctl "
        "(regex #\"^/dev/ttys[0-9]+\"))",
        "; root inode itself: dyld aborts before exec without it",
        "; (sandbox-runtime #190). Exposes `ls /` names, no subtree.",
        "(allow file-read* (literal \"/\"))",
        "; stat/lstat on directories anywhere: realpath() must traverse",
        "; path components (e.g. /Users, /Volumes) to reach the roots.",
        "; Metadata only -- no listing, no contents. The trailing deny",
        "; rules still override this for ~/.ssh etc. (last match wins).",
        "(allow file-read-metadata (vnode-type DIRECTORY))",
        "; /var, /etc, /tmp, /home are symlinks (to /private/var etc.),",
        "; so their vnode type is not DIRECTORY and the rule above does",
        "; not cover them. Kernel log 2026-12-14: curl in network tier",
        "; denied file-read-metadata /var and /etc during DNS path",
        "; traversal -> exit 6. Metadata (stat/readlink) only, no data.",
        "(allow file-read-metadata (literal \"/var\") (literal \"/etc\") "
        "(literal \"/tmp\") (literal \"/home\"))",
        "; system binaries/libraries/dyld cache/tzdata/DNS config.",
        "; file-map-executable is REQUIRED for dyld to mmap dylibs;",
        "; without it every process dies SIGABRT at startup.",
        "(allow file-read* file-map-executable %s)" % " ".join(
            "(subpath %s)" % _sbpl_str(p) for p in SYSTEM_READ),
        "; git identity only -- NOT the rest of $HOME (~/.ssh stays shut)",
        "(allow file-read* (literal %s) (subpath %s))" % (
            _sbpl_str(Path.home() / ".gitconfig"),
            _sbpl_str(Path.home() / ".config" / "git")),
    ]
    # Metadata on ancestor dirs so path traversal into roots works.
    ancestors = set()
    for r in roots:
        p = Path(r)
        while p.parent != p:
            ancestors.add(str(p.parent))
            p = p.parent
    if ancestors:
        lines.append("(allow file-read-metadata %s)" % " ".join(
            "(literal %s)" % _sbpl_str(a) for a in sorted(ancestors)))
    lines.append("; project roots: read (+ map-exec so tools/binaries "
                 "inside the project, e.g. node_modules/.bin, can run)")
    lines.append("(allow file-read* file-map-executable %s)" % " ".join(
        "(subpath %s)" % _sbpl_str(r) for r in roots))

    # Seatbelt matches resolved paths: /tmp is /private/tmp, and the
    # per-user $TMPDIR lives under /private/var/folders/... -- write
    # both spellings or temp files fail. $TMPDIR is scoped to this
    # user's own temp dir, not all of /private/var/folders.
    writes = ["/private/tmp", "/tmp"]
    # tmp must also be READABLE (v3.2 fix, 2026-12-14 selfcheck round 2:
    # build-tier `touch /tmp/...` EPERM despite file-write* subpath).
    # Codex/sandbox-runtime get this free via global file-read*; our
    # scoped reads left /tmp as the only write-only tree -- every other
    # write target (roots, caches, $TMPDIR) is also read-allowed, and
    # only /tmp failed. touch/tools stat + read back temp files, so
    # file-write* alone is not enough. Literal covers the dir vnode
    # itself (subpath matches descendants). /tmp is world-readable
    # sticky-bit territory anyway; home stays shut.
    lines.append("; tmp read+write (tools stat/read back temp files)")
    lines.append("(allow file-read* (literal \"/private/tmp\") "
                 "(literal \"/tmp\") (subpath \"/private/tmp\") "
                 "(subpath \"/tmp\"))")
    tmpdir = os.environ.get("TMPDIR")
    if tmpdir:
        resolved_tmp = str(Path(tmpdir).resolve())
        if resolved_tmp.startswith(("/private/var/folders/",
                                    "/private/tmp/")):
            writes.append(resolved_tmp)
            lines.append("(allow file-read* (subpath %s))"
                         % _sbpl_str(resolved_tmp))
    if tier == TIER_BUILD:
        lines.append("; build tier: write build outputs + caches + tmp; "
                     "NO network")
        for r in roots:
            for s in build_subdirs:
                writes.append(str(Path(r) / s))
        for c in cache_dirs:
            writes.append(str(c))
            lines.append("(allow file-read* (subpath %s))" % _sbpl_str(c))
    elif tier == TIER_NETWORK:
        lines.append("; network tier: write .git + tmp; network ALLOWED "
                     "(Seatbelt is all-or-nothing per host; only "
                     "`git pull` ever gets this tier)")
        for r in roots:
            writes.append(str(Path(r) / ".git"))
        lines.append("(allow network-outbound)")
        # DNS on macOS is NOT port 53 from the process: getaddrinfo
        # talks to mDNSResponder over a Unix socket, and unfiltered
        # network-outbound only covers IP sockets -- the socket path
        # needs its own literal rule (Codex seatbelt_network_policy,
        # sandbox-runtime, and every published profile do this).
        # Without it: curl exit 6 (couldn't resolve) even online
        # (2026-12-14 selfcheck round 2). Network tier only, so
        # readonly/build DNS exfiltration stays shut.
        lines.append("(allow network-outbound "
                     "(literal \"/private/var/run/mDNSResponder\"))")
        lines.append("(allow network-bind (local ip \"*:*\"))")
        lines.append("(allow network-inbound (local ip \"*:*\"))")
    else:
        lines.append("; readonly tier: no writes except /tmp, no network")
    for w in write_paths or []:
        writes.append(str(w))
    lines.append("(allow file-write* (literal \"/dev/null\") "
                 "(literal \"/private/tmp\") (literal \"/tmp\") %s)" % " ".join(
        "(subpath %s)" % _sbpl_str(w) for w in writes))
    if tier != TIER_NETWORK:
        lines.append("(deny network*)")
    # Deny rules LAST (v3): Seatbelt applies the last matching rule, so
    # these override every allow above -- Claude Code's deny-beats-allow.
    # This is what stops a build script (or git commit -a) from writing
    # .git/hooks even though the build tier may write the whole root.
    if deny_read is None or deny_write is None:
        d_read, d_write = default_deny_paths(roots)
        deny_read = d_read if deny_read is None else deny_read
        deny_write = d_write if deny_write is None else deny_write
    if deny_read:
        lines.append("; DENY read (overrides allows above, incl. the "
                     "directory-metadata and map-exec base allows)")
        lines.append("(deny file-read* file-map-executable %s)" % " ".join(
            "(subpath %s)" % _sbpl_str(p) for p in deny_read))
    if git_init:
        # git init must create .git/hooks templates + .git/config;
        # exempt only this command (core-confirmed) from those denies.
        deny_write = [p for p in (deny_write or [])
                      if ".git" not in str(p)]
    if deny_write:
        lines.append("; DENY write (overrides allows above)")
        lines.append("(deny file-write* %s)" % " ".join(
            "(subpath %s)" % _sbpl_str(p) for p in deny_write))
        # Nested repos too: with broad roots the .git that matters is
        # rarely the root's own. Regex deny covers any depth.
        if not git_init:
            lines.append("; DENY write any nested .git/hooks|config")
            lines.append('(deny file-write* '
                         '(regex #"/\\.git/(hooks|config)(/|$)"))')
    return "\n".join(lines) + "\n"


def profile_sha(profile):
    return hashlib.sha256(profile.encode("utf-8")).hexdigest()[:16]


# ------------------------------------------------------------- validation
# _validate returns a dict: {tier, core, timeout_cap, write_paths} or
# {deny: reason}. write_paths = extra sandbox write targets (validated
# inside roots) for file-operation commands.

def _deny(reason):
    return {"deny": reason}


def _ok(tier, core, cap, write_paths=None, deletion=None, overwrite=None,
        git_init=False):
    return {"tier": tier, "core": core, "timeout_cap": cap,
            "write_paths": write_paths or [],
            "deletion": deletion, "overwrite": overwrite or [],
            "git_init": git_init}


def _resolve_in_roots(cwd, arg):
    p = Path(arg).expanduser()
    if not p.is_absolute():
        p = cwd / p
    p = p.resolve()
    return p if CFG.inside_roots(p) else None


def _validate(argv, cwd):
    cmd = argv[0]
    spec = CFG.commands.get(cmd)
    if spec is None or "/" in cmd:
        return _deny("command not allowed: %r (allowlist: %s)" % (
            cmd, sorted(CFG.commands)))
    args = argv[1:]

    # Determine args exempt from metacharacter hygiene (inert under argv
    # exec): git commit/stash messages, grep pattern.
    exempt = set()
    if cmd == "git" and len(args) >= 2 and args[0] in ("commit", "stash"):
        for i, a in enumerate(args):
            if a in ("-m", "--message") and i + 1 < len(args):
                exempt.add(i + 1)
    if cmd == "git" and len(args) >= 4 and args[0] == "remote" \
            and args[1] in ("add", "set-url"):
        exempt.add(3)
    if cmd == "git" and len(args) >= 2 and args[0] == "clone":
        # URL positional is validated strictly in _validate_git
        # (github.com https/ssh only); exempt it from URL hygiene.
        for i, a in enumerate(args[1:], start=1):
            if not a.startswith("-"):
                exempt.add(i)
                break
    if cmd == "grep":
        seen_flag_value = False
        for i, a in enumerate(args):
            if seen_flag_value:
                seen_flag_value = False
                continue
            if a.startswith("-"):
                if a in ("--include", "--exclude"):
                    seen_flag_value = True
                continue
            exempt.add(i)  # first non-flag arg is the pattern
            break

    for i, a in enumerate(args):
        if i in exempt:
            if "\x00" in a:
                return _deny("argument rejected (NUL): %r" % a)
            continue
        if any(c in BAD_CHARS for c in a) or "$(" in a or "${" in a:
            return _deny("argument rejected (shell metacharacter): %r" % a)
        if "://" in a:
            return _deny("argument rejected (URL): %r" % a)
        if a == ".." or a.startswith("../") or "/../" in a \
                or a.endswith("/.."):
            return _deny("argument rejected (path traversal): %r" % a)
        if a.startswith("/") or a.startswith("~"):
            if not CFG.inside_roots(Path(a).expanduser().resolve()):
                return _deny("argument rejected (path outside roots): %r" % a)

    if cmd == "git":
        return _validate_git(spec, args, cwd)
    if cmd == "npm":
        scripts = spec.get("run_scripts", [])
        if len(args) != 2 or args[0] != "run" or args[1] not in scripts:
            return _deny("only `npm run <script>` allowed, script in %s; "
                         "got %r" % (scripts, argv))
        return _ok(TIER_BUILD, False, spec.get("timeout", 600))
    if cmd == "autoninja":
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-C":
                if i + 1 >= len(args):
                    return _deny("autoninja -C requires a directory")
                if _resolve_in_roots(cwd, args[i + 1]) is None:
                    return _deny("autoninja -C outside roots: %r"
                                 % args[i + 1])
                i += 2
            elif a.startswith("-"):
                if a not in ("-v", "--verbose", "-n", "--dry-run",
                             "-j", "-l", "-k"):
                    return _deny("autoninja flag not allowed: %r" % a)
                i += 2 if a in ("-j", "-l", "-k") else 1
            else:
                i += 1
        return _ok(TIER_BUILD, False, spec.get("max_timeout", 21600))
    if cmd in ("ls", "stat", "cat", "head", "tail", "wc"):
        return _validate_read_paths(cmd, spec, args, cwd)
    if cmd == "grep":
        return _validate_grep(spec, args, cwd)
    if cmd in ("mkdir", "touch", "cp", "mv", "rm"):
        return _validate_file_op(cmd, spec, args, cwd)

    # Unknown config-listed command: readonly, non-core, paths in roots.
    return _validate_read_paths(cmd, spec, args, cwd)


GIT_READONLY = ("status", "log", "diff", "branch")
GIT_FLAGS = {
    "status": {"-s", "--short", "--porcelain", "-b", "--branch",
               "--ignored", "-u", "--untracked-files"},
    "log": {"--oneline", "--stat", "--name-only", "--name-status",
            "--graph", "--decorate", "-p", "--patch", "--all", "-n"},
    "diff": {"--stat", "--name-only", "--name-status", "--cached",
             "--staged", "--check", "-w", "--ignore-all-space"},
    "branch": {"-a", "-r", "-v", "-vv", "--list", "--all", "--remotes",
               "--verbose", "--show-current"},
    "pull": {"--ff-only", "--rebase", "--no-rebase", "-v", "--verbose",
             "--tags", "--no-tags"},
    "add": {"-A", "--all", "-u", "--update", "-v", "--verbose",
            "-n", "--dry-run"},
    "commit": {"-m", "--message", "-a", "--all", "-v", "--verbose",
               "--dry-run"},
    "checkout": {"-b"},
    "stash": {"push", "pop", "list", "show", "apply", "-m", "--message",
              "-u", "--include-untracked", "-p", "--patch"},
    # rm is index-only: --cached is mandatory (enforced below), so the
    # working-tree file is never deleted by this channel.
    "rm": {"--cached", "-r", "--recursive", "-n", "--dry-run",
           "-q", "--quiet"},
    "init": {"-b", "--initial-branch", "-q", "--quiet"},
    "clone": {"--depth", "-b", "--branch", "-q", "--quiet"},
    # push: no --force/--force-with-lease/--delete (GIT_BAD_FLAGS too).
    "push": {"-u", "--set-upstream", "-v", "--verbose", "--tags"},
    "remote": {"-v", "--verbose"},
    "fetch": {"-v", "--verbose", "--tags", "--no-tags"},
    # reset: --mixed only (index alignment, worktree untouched);
    # --hard/--soft stay unreachable.
    "reset": {"--mixed", "-q", "--quiet"},
}


def _validate_git(spec, args, cwd):
    if not args:
        return _deny("git requires a subcommand")
    sub = args[0]
    allowed = spec.get("subcommands", [])
    if sub not in allowed:
        return _deny("git subcommand not allowed: %r (allowed: %s)"
                     % (sub, allowed))
    rest = args[1:]
    for a in rest:
        for bad in GIT_BAD_FLAGS:
            if a == bad or a.startswith(bad + "="):
                return _deny("git flag not allowed: %r" % a)
    flags = GIT_FLAGS.get(sub, set())
    positional = []
    i = 0
    while i < len(rest):
        a = rest[i]
        if a in ("-m", "--message"):
            if i + 1 >= len(rest):
                return _deny("git %s %s requires a message" % (sub, a))
            i += 2
            continue
        if a == "-n" and sub == "log":
            i += 2  # -n <count>
            continue
        if a in ("-b", "--branch", "--initial-branch", "--depth") \
                and sub in ("clone", "init"):
            i += 2  # flag value, not positional
            continue
        if a.startswith("-") and a != "-":
            base = a.split("=", 1)[0]
            if base not in flags and not (
                    sub == "log" and re.fullmatch(r"-\d+", a)):
                return _deny("git %s flag not allowed: %r" % (sub, a))
            i += 1
            continue
        positional.append(a)
        i += 1

    ro_cap = spec.get("timeout", 60)
    wr_cap = spec.get("write_timeout", 600)
    roots_write = [str(r) for r in CFG.effective_roots()]

    if sub in GIT_READONLY:
        for p in positional:
            if not REF_RE.match(p) and _resolve_in_roots(cwd, p) is None:
                return _deny("git %s argument rejected: %r" % (sub, p))
        return _ok(TIER_READONLY, False, ro_cap)
    if sub == "pull":
        for p in positional:
            if not REF_RE.match(p):
                return _deny("git pull argument rejected "
                             "(remote/branch names only): %r" % p)
        return _ok(TIER_NETWORK, True, wr_cap)
    if sub == "add":
        for p in positional:
            if p == ".":
                continue
            rp = _resolve_in_roots(cwd, p)
            if rp is None:
                return _deny("git add path outside roots: %r" % p)
            if CFG.is_denied_write(rp):
                return _deny("git add path denied by deny rule: %s" % rp)
        return _ok(TIER_BUILD, False, wr_cap, roots_write)
    if sub == "commit":
        if positional:
            return _deny("git commit pathspec not allowed: %r" % positional)
        return _ok(TIER_BUILD, True, wr_cap, roots_write)
    if sub == "checkout":
        if len(positional) != 1:
            return _deny("git checkout takes exactly one branch name "
                         "(pathspec checkout discards work: not allowed)")
        name = positional[0]
        if name != "-" and (not BRANCH_RE.match(name) or ".." in name
                            or name.endswith("/") or name.endswith(".lock")):
            return _deny("git checkout branch name rejected: %r" % name)
        return _ok(TIER_BUILD, True, wr_cap, roots_write)
    if sub == "stash":
        action = positional[0] if positional else "push"
        if action not in ("push", "pop", "list", "show", "apply"):
            return _deny("git stash action not allowed: %r "
                         "(drop/clear stay manual)" % action)
        for p in positional[1:]:
            if not STASH_RE.match(p):
                return _deny("git stash argument rejected: %r" % p)
        if action in ("list", "show"):
            return _ok(TIER_READONLY, False, ro_cap)
        return _ok(TIER_BUILD, True, wr_cap, roots_write)
    if sub == "rm":
        if "--cached" not in rest:
            return _deny("git rm requires --cached (index only; "
                         "working-tree deletion stays manual)")
        if not positional:
            return _deny("git rm requires at least one path")
        for p in positional:
            if _resolve_in_roots(cwd, p) is None:
                return _deny("git rm path outside roots: %r" % p)
        return _ok(TIER_BUILD, True, wr_cap, roots_write)
    if sub == "init":
        if len(positional) > 1:
            return _deny("git init takes at most one path")
        if positional and _resolve_in_roots(cwd, positional[0]) is None:
            return _deny("git init path outside roots: %r" % positional[0])
        return _ok(TIER_BUILD, True, wr_cap, roots_write, git_init=True)
    if sub == "clone":
        if not 1 <= len(positional) <= 2:
            return _deny("git clone takes <url> [dir]")
        url = positional[0]
        if not re.fullmatch(
                r"(https://github\.com/|git@github\.com:)"
                r"[\w.-]+/[\w.-]+(\.git)?", url):
            return _deny("git clone url rejected "
                         "(github.com https/ssh only): %r" % url)
        if len(positional) == 2 and \
                _resolve_in_roots(cwd, positional[1]) is None:
            return _deny("git clone dir outside roots: %r" % positional[1])
        return _ok(TIER_NETWORK, True, wr_cap, roots_write)
    if sub == "remote":
        if not positional:
            return _ok(TIER_READONLY, False, ro_cap)
        if positional[0] in ("add", "set-url") and len(positional) == 3:
            name, url = positional[1], positional[2]
            if name != "origin":
                return _deny("git remote add name must be origin")
            if not re.fullmatch(
                    r"(https://github\.com/|git@github\.com:)"
                    r"[\w.-]+/[\w.-]+(\.git)?", url):
                return _deny("git remote url rejected "
                             "(github.com https/ssh only): %r" % url)
            return _ok(TIER_BUILD, True, wr_cap, roots_write,
                       git_init=True)
        return _deny("git remote action not allowed: %r "
                     "(add origin <github url> only)" % positional)
    if sub == "fetch":
        if len(positional) > 2:
            return _deny("git fetch takes [remote] [branch]")
        for p in positional:
            if not REF_RE.match(p):
                return _deny("git fetch argument rejected: %r" % p)
        return _ok(TIER_NETWORK, True, wr_cap, roots_write)
    if sub == "reset":
        if "--mixed" not in rest:
            return _deny("git reset requires --mixed "
                         "(--hard/--soft stay manual)")
        if len(positional) != 1 or not REF_RE.match(positional[0]):
            return _deny("git reset takes exactly one ref")
        return _ok(TIER_BUILD, True, wr_cap, roots_write)
    if sub == "push":
        if len(positional) > 2:
            return _deny("git push takes [remote] [branch]")
        for p in positional:
            if not REF_RE.match(p):
                return _deny("git push argument rejected "
                             "(remote/branch names only): %r" % p)
        return _ok(TIER_NETWORK, True, wr_cap, roots_write)
    return _deny("git subcommand not implemented: %r" % sub)



def _flag_ok(flags, a):
    """True if flag arg is allowlisted, incl. combined short flags (-rn)."""
    if a in flags:
        return True
    if re.fullmatch(r"-[A-Za-z]+", a):
        singles = {f[1] for f in flags if re.fullmatch(r"-[A-Za-z]", f)}
        return all(c in singles for c in a[1:])
    return False

READ_FLAGS = {
    "ls": {"-l", "-a", "-h", "-t", "-r", "-S", "-1", "-la", "-al", "-lh",
           "-lah"},
    "stat": {"-f", "-x", "-s"},
    "cat": {"-n", "-b"},
    "head": {"-n", "-c"},
    "tail": {"-n", "-c"},  # -f excluded: long-running
    "wc": {"-l", "-w", "-c", "-m"},
}


def _validate_read_paths(cmd, spec, args, cwd):
    flags = READ_FLAGS.get(cmd, set())
    paths = []
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-") and a != "-":
            if not _flag_ok(flags, a) and not re.fullmatch(r"-\d+", a):
                return _deny("%s flag not allowed: %r" % (cmd, a))
            if a in ("-n", "-c") and cmd in ("head", "tail"):
                i += 2
                continue
            i += 1
            continue
        paths.append(a)
        i += 1
    if cmd in ("cat", "head", "tail", "wc") and not paths:
        return _deny("%s requires a path inside roots (no stdin)" % cmd)
    for p in paths:
        rp = _resolve_in_roots(cwd, p)
        if rp is None:
            return _deny("path outside roots: %r" % p)
        if CFG.is_denied_read(rp):
            return _deny("path denied by deny rule: %s "
                         "(deny beats allow)" % rp)
    return _ok(TIER_READONLY, False, spec.get("timeout", 60))


def _validate_grep(spec, args, cwd):
    flags = {"-r", "-R", "-n", "-i", "-l", "-c", "-E", "-F", "-w", "-v",
             "--include", "--exclude", "--exclude-dir"}
    positional = []
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-") and a != "-" and not positional:
            base = a.split("=", 1)[0]
            if not _flag_ok(flags, base):
                return _deny("grep flag not allowed: %r" % a)
            if base in ("--include", "--exclude", "--exclude-dir") \
                    and "=" not in a:
                i += 2
                continue
            i += 1
            continue
        positional.append(a)
        i += 1
    if len(positional) < 2:
        return _deny("grep requires a pattern and at least one path "
                     "inside roots (no stdin)")
    for p in positional[1:]:
        rp = _resolve_in_roots(cwd, p)
        if rp is None:
            return _deny("grep path outside roots: %r" % p)
        if CFG.is_denied_read(rp):
            return _deny("grep path denied by deny rule: %s" % rp)
    return _ok(TIER_READONLY, False, spec.get("timeout", 60))


FILE_OP_FLAGS = {
    "mkdir": {"-p", "-v"},
    "touch": {"-c", "-m", "-a"},
    "cp": {"-r", "-R", "-v", "-n"},
    "mv": {"-v", "-n"},
    "rm": {"-r", "-R", "-f", "-rf", "-fr", "-v"},
}


def _measure(p):
    """(file_count, total_bytes) under p, never following symlinks."""
    st = os.lstat(p)
    if not os.path.isdir(p) or os.path.islink(p):
        return 1, st.st_size
    files, total = 0, 0
    for dirpath, dirnames, filenames in os.walk(p, followlinks=False):
        # Symlinked dirs are counted as one entry, never descended into.
        for d in list(dirnames):
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                files += 1
                total += os.lstat(full).st_size
                dirnames.remove(d)
        for f in filenames:
            files += 1
            try:
                total += os.lstat(os.path.join(dirpath, f)).st_size
            except OSError:
                pass
    return files, total


def _plan_deletion(path_args, cwd, recursive):
    """Expand + validate deletion targets one by one (v3 core).

    Returns a plan dict or {"deny": reason}. Rules, deny-first:
    every expanded target must be inside roots AND inside a configured
    build-output subdir (source and .git are denied), must exist, must
    not be a build-output dir itself; directories need -r; batch caps
    on file count and total bytes. Any single bad target rejects the
    whole batch -- no partial deletion of a mixed list.
    """
    targets, seen = [], set()
    for arg in path_args:
        if any(c in arg for c in "*?["):
            matches = sorted(glob.glob(arg, root_dir=str(cwd)))
            if not matches:
                return _deny("rm glob matched nothing: %r" % arg)
            candidates = [cwd / m for m in matches]
        else:
            cand = Path(arg).expanduser()
            candidates = [cand if cand.is_absolute() else cwd / cand]
        for cand in candidates:
            # Resolve the parent only: a symlink target is trashed as a
            # link, never followed to whatever it points at.
            p = cand.parent.resolve() / cand.name
            if p in seen:
                continue
            seen.add(p)
            if CFG.is_denied_write(p) or ".git" in p.parts:
                return _deny("rm denied by deny rule / .git protection: %s "
                             "(deny beats allow)" % p)
            if not CFG.inside_roots(p):
                return _deny("rm path outside roots: %s" % p)
            if not any(p.is_relative_to(d) and p != d
                       for d in CFG.artifact_dirs()):
                return _deny(
                    "rm only allowed inside build-output dirs %s; got %s "
                    "(deleting source stays manual)"
                    % (CFG.build_subdirs, p))
            if not os.path.lexists(p):
                return _deny("rm target does not exist: %s" % p)
            if p.is_dir() and not p.is_symlink() and not recursive:
                return _deny("rm of a directory requires -r: %s" % p)
            files, size = _measure(p)
            targets.append({"path": str(p), "files": files, "bytes": size})
    total_files = sum(t["files"] for t in targets)
    total_bytes = sum(t["bytes"] for t in targets)
    if total_files > CFG.delete_max_files:
        return _deny("rm batch too large: %d files > cap %d; "
                     "delete manually or raise deletion.max_files"
                     % (total_files, CFG.delete_max_files))
    if total_bytes > CFG.delete_max_bytes:
        return _deny("rm batch too large: %d bytes > cap %d; "
                     "delete manually or raise deletion.max_total_bytes"
                     % (total_bytes, CFG.delete_max_bytes))
    return {"targets": targets, "total_files": total_files,
            "total_bytes": total_bytes,
            "permanent": CFG.permanent_delete}


def execute_deletion(plan, kind="rm"):
    """Move planned targets to a timestamped trash subdir (default) or
    permanently delete (explicit config only). Returns (records, error).
    Runs in the server process: the plan was validated + locally
    confirmed before this is called; every landing path is recorded so
    the audit log is a recovery map."""
    records = []
    batch = None
    if not plan["permanent"]:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        batch = CFG.trash_dir / ("mac-terminal-%s-%s"
                                 % (stamp, secrets.token_hex(3)))
        try:
            batch.mkdir(parents=True, exist_ok=False)
        except OSError as e:
            return records, "cannot create trash batch dir %s: %s" % (batch, e)
    for i, t in enumerate(plan["targets"]):
        src = Path(t["path"])
        rec = {"path": t["path"], "files": t["files"], "bytes": t["bytes"],
               "kind": kind, "permanent": plan["permanent"],
               "trash_path": None}
        try:
            if plan["permanent"]:
                if src.is_dir() and not src.is_symlink():
                    import shutil as _sh
                    _sh.rmtree(src)
                else:
                    src.unlink()
            else:
                dest = batch / ("%03d-%s" % (i, src.name))
                shutil.move(str(src), str(dest))
                rec["trash_path"] = str(dest)
        except OSError as e:
            records.append(rec)
            return records, "failed on %s: %s (earlier targets already %s)" % (
                src, e, "deleted" if plan["permanent"] else "in trash")
        records.append(rec)
    return records, None


def _validate_file_op(cmd, spec, args, cwd):
    flags = FILE_OP_FLAGS[cmd]
    paths = []
    seen_flags = set()
    for a in args:
        if a.startswith("-") and a != "-":
            if not _flag_ok(flags, a):
                return _deny("%s flag not allowed: %r" % (cmd, a))
            seen_flags.add(a)
            continue
        paths.append(a)
    if cmd in ("cp", "mv") and len(paths) < 2:
        return _deny("%s requires source(s) and destination" % cmd)
    if cmd in ("mkdir", "touch", "rm") and not paths:
        return _deny("%s requires at least one path" % cmd)

    if cmd == "rm":
        recursive = any("r" in f or "R" in f for f in seen_flags)
        plan = _plan_deletion(paths, cwd, recursive)
        if "deny" in plan:
            return plan
        # Deletion is core + forced-confirm (gate policy), executed by
        # the server as a trash move, not by exec-ing rm.
        return _ok(TIER_BUILD, True, spec.get("timeout", 120),
                   deletion=plan)

    resolved = []
    for p in paths:
        rp = _resolve_in_roots(cwd, p)
        if rp is None:
            return _deny("%s path outside roots: %r" % (cmd, p))
        resolved.append(rp)
    # Deny rules beat allow (v3): sources must not be deny-read,
    # destinations must not be deny-write.
    if cmd in ("cp", "mv"):
        for src in resolved[:-1]:
            if CFG.is_denied_read(src):
                return _deny("%s source denied by deny rule: %s"
                             % (cmd, src))
        dests = [resolved[-1]]
    else:
        dests = resolved
    for d in dests:
        if CFG.is_denied_write(d):
            return _deny("%s destination denied by deny rule: %s "
                         "(deny beats allow)" % (cmd, d))
    # Overwrite is deletion-class (v3): cp/mv onto an existing file
    # trashes the old file first, after forced local confirm. -n
    # (no-clobber) opts out because nothing gets overwritten.
    overwrite = []
    if cmd in ("cp", "mv") and "-n" not in seen_flags:
        dest = resolved[-1]
        for src in resolved[:-1]:
            victim = dest / src.name if dest.is_dir() else dest
            if os.path.lexists(victim) and victim.resolve() != src:
                if CFG.is_denied_write(victim):
                    return _deny("%s would overwrite deny-rule path: %s"
                                 % (cmd, victim))
                files, size = _measure(victim)
                overwrite.append({"path": str(victim), "files": files,
                                  "bytes": size})
    # Sandbox write targets: parent dirs of every touched path (rename /
    # create need dir write), all already validated inside roots.
    write_paths = sorted({str(p.parent) for p in resolved})
    return _ok(TIER_BUILD, True, spec.get("timeout", 120), write_paths,
               overwrite=overwrite)


# ------------------------------------------------------- core-op alerts

def osascript_path():
    override = os.environ.get("MAC_TERMINAL_OSASCRIPT")
    if override:
        return override if os.access(override, os.X_OK) else None
    return shutil.which("osascript") or (
        "/usr/bin/osascript" if os.access("/usr/bin/osascript", os.X_OK)
        else None)


def build_notify_argv(osa, title, body):
    # Title/body passed as argv, never interpolated into the script:
    # no AppleScript injection from command text.
    script = ("on run argv\n"
              "display notification (item 2 of argv) "
              "with title (item 1 of argv)\n"
              "end run")
    return [osa, "-e", script, "--", title, body]


def notify(title, body):
    """Best-effort local notification. Returns result string for audit;
    failure never blocks execution (audit still records it)."""
    if not CFG.core_notify:
        return "disabled-by-config"
    osa = osascript_path()
    if not osa:
        return "unavailable: osascript not found"
    try:
        proc = subprocess.run(build_notify_argv(osa, title, body),
                              timeout=10, capture_output=True)
        return "sent" if proc.returncode == 0 else \
            "failed: exit %d" % proc.returncode
    except (OSError, subprocess.TimeoutExpired) as e:
        return "failed: %s" % e


def gate_policy(core, deletion):
    """Permission-mode gate decision (v3). Deletion/overwrite ALWAYS
    confirm, in every mode -- no delay/notify-only downgrade."""
    if deletion:
        return "confirm"
    mode = CFG.permission_mode
    if mode == "strict":
        return "confirm"
    if mode == "standard":
        return "confirm" if core else "none"
    # relaxed: sandboxed non-core runs automatically; core notifies
    # with a delay/cancel window (legacy require_confirm still wins).
    if core and CFG.core_require_confirm:
        return "confirm"
    return "delay" if core else "none"


def core_gate(argv, cwd, tier, policy="delay", detail=None,
              kind="core", force_notify=False, pending_id=None,
              confirm_timeout_override=None, pending_extra=None):
    """Notification + gate for core/deletion operations per policy:
    confirm (local approve required, timeout rejects), delay (notify
    + cancel window), notify-only. Returns (proceed, info for audit).
    detail = extra popup lines (e.g. deletion target list)."""
    summary = " ".join(argv)[:140]
    title = "Mac Terminal 删除确认" if kind in ("deletion", "overwrite") \
        else "Mac Terminal 目录访问申请" if kind == "directory_access" \
        else "Mac Terminal 核心操作"
    if not CFG.sandbox_enabled:
        title += " [无沙箱!]"
    if kind == "deletion" and CFG.permanent_delete:
        title += " [真删!不进废纸篓]"
    info = {"core": True, "kind": kind, "policy": policy,
            "permission_mode": CFG.permission_mode}
    confirm_timeout = confirm_timeout_override or (
        CFG.delete_confirm_timeout
        if kind in ("deletion", "overwrite")
        else CFG.core_confirm_timeout)
    need_gate = policy in ("confirm", "delay") and (
        policy == "confirm" or CFG.core_delay > 0)
    pending_file = None
    if need_gate:
        try:
            CFG.confirm_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(CFG.confirm_dir, 0o700)
        except OSError as e:
            info["gate"] = "confirm-dir-error: %s" % e
            return False, info  # fail closed: gate configured but broken
        pending_id = pending_id or secrets.token_hex(6)
        pending_file = CFG.confirm_dir / (pending_id + ".json")
        pending_doc = {
            "id": pending_id, "argv": argv, "cwd": str(cwd), "tier": tier,
            "ts": datetime.now(timezone.utc).isoformat(),
            "mode": policy, "kind": kind, "detail": detail or [],
        }
        pending_doc.update(pending_extra or {})
        # Atomic publish: confirm.py list must never read a half-written
        # pending doc.
        tmp_file = CFG.confirm_dir / (pending_id + ".tmp")
        tmp_file.write_text(json.dumps(pending_doc, ensure_ascii=False),
                            "utf-8")
        os.replace(tmp_file, pending_file)
        info["pending_id"] = pending_id

    lines = [summary] + list(detail or [])
    if policy == "confirm":
        lines.append("等待本地确认: confirm.py approve %s "
                     "(超时 %ds 自动拒绝)" % (pending_id, confirm_timeout))
    elif policy == "delay" and CFG.core_delay > 0:
        lines.append("%d 秒后执行; 取消: confirm.py deny %s"
                     % (CFG.core_delay, pending_id))
    if force_notify and not CFG.core_notify:
        # Deletion popup cannot be configured away.
        saved, CFG.core_notify = CFG.core_notify, True
        try:
            info["notify"] = notify(title, "\n".join(lines))
        finally:
            CFG.core_notify = saved
    else:
        info["notify"] = notify(title, "\n".join(lines))
    audit({"decision": "core_pending", "argv": argv, "cwd": str(cwd),
           "tier": tier, "core": True, "kind": kind, "policy": policy,
           "permission_mode": CFG.permission_mode,
           "detail": detail or [], "notify": info["notify"],
           "pending_id": pending_id})

    proceed = True
    if need_gate:
        deadline = time.monotonic() + (
            confirm_timeout if policy == "confirm" else CFG.core_delay)
        ok_file = CFG.confirm_dir / (pending_id + ".ok")
        deny_file = CFG.confirm_dir / (pending_id + ".deny")
        while time.monotonic() < deadline:
            if deny_file.exists():
                proceed = False
                info["gate"] = "denied-locally"
                break
            if policy == "confirm" and ok_file.exists():
                info["gate"] = "approved-locally"
                break
            time.sleep(0.25)
        else:
            if policy == "confirm":
                proceed = False
                info["gate"] = "confirm-timeout"
            else:
                info["gate"] = "delay-elapsed"
        for f in (pending_file, ok_file, deny_file):
            try:
                f.unlink()
            except OSError:
                pass
    else:
        info["gate"] = "notify-only"
    audit({"decision": "core_proceed" if proceed else "core_blocked",
           "argv": argv, "cwd": str(cwd), "tier": tier, "core": True,
           "kind": kind, "policy": policy,
           "gate": info.get("gate"), "pending_id": pending_id})
    return proceed, info


# ------------------------------------------------- directory access API
# Standing roots come from config (the owner: configured roots).
# Anything else goes through here: validate -> the owner local confirm
# (deletion-grade) -> temporary in-memory grant (TTL, restart drops it).

SYSTEM_DIRS = ["/System", "/usr", "/bin", "/sbin", "/etc", "/private/etc",
               "/Library", "/Applications", "/private/var/db"]


def _contains(parent, child):
    return child == parent or child.is_relative_to(parent)


def _access_reject_reason(p):
    """Why p can never be granted, or None. Checked before the owner is
    asked, and again after approval (the fs may have changed)."""
    home = Path.home().resolve()
    if p == Path("/"):
        return "the filesystem root is never grantable"
    if p == home or _contains(p, home):
        return "home directory (or an ancestor of it) is never grantable; " \
               "request a specific subdirectory instead"
    for s in SYSTEM_DIRS:
        sp = Path(s).resolve()
        if _contains(sp, p) or _contains(p, sp):
            return "system directory is never grantable: %s" % s
    if p in (Path("/Users"), Path("/Volumes"), Path("/private")):
        return "container directory is never grantable: %s; request a " \
               "specific subdirectory" % p
    # Deny-rule territory, in either direction: granting ~/.ssh itself
    # or a parent that contains it would defeat the deny rules.
    for d in CFG.deny_read_abs + CFG.deny_write_abs:
        d = d.resolve()
        if _contains(d, p) or _contains(p, d):
            return "sensitive directory (deny rule) is never grantable: %s" % d
    # The server's own control/audit locations: a grant covering the
    # confirm dir would let the caller approve its own requests.
    for label, loc in (("confirm dir", CFG.confirm_dir),
                       ("trash dir", CFG.trash_dir),
                       ("audit log", CFG.log_path)):
        loc = loc.resolve()
        if _contains(loc, p) or _contains(p, loc):
            return "%s location is never grantable: %s" % (label, loc)
    return None


def _access_result(record):
    return {"content": [{"type": "text", "text": json.dumps(
        {k: record[k] for k in
         ("request_id", "status", "path", "reason", "ttl_seconds",
          "expires_at", "detail") if k in record},
        ensure_ascii=False)}],
        "isError": record["status"] in ("rejected", "denied", "timeout")}


def _access_gate_thread(record, peer):
    """Wait for the owner's local confirm, then grant or record refusal.
    Runs in its own thread so the request call returns immediately
    with a request_id to poll."""
    p = Path(record["path"])
    detail = ["申请目录: %s" % p,
              "理由: %s" % record["reason"],
              "批准后临时授权 %.0f 小时 (服务重启即失效); 永久授权请手改 "
              "config roots" % (CFG.access_ttl / 3600.0)]
    proceed, info = core_gate(
        ["request_directory_access", str(p)], p, "access",
        policy="confirm", detail=detail, kind="directory_access",
        force_notify=True, pending_id=record["request_id"],
        confirm_timeout_override=CFG.access_confirm_timeout,
        pending_extra={"path": str(p), "reason": record["reason"],
                       "request_id": record["request_id"]})
    if not proceed:
        record["status"] = ("timeout" if info.get("gate") == "confirm-timeout"
                            else "denied")
        record["detail"] = info.get("gate")
        audit({"peer": peer, "decision": "access_" + record["status"],
               "request_id": record["request_id"], "path": str(p),
               "reason": record["reason"], "gate": info.get("gate"),
               "notify": info.get("notify")})
        return
    # Re-validate after approval: path may have been swapped meanwhile.
    reject = None
    if not p.is_dir():
        reject = "path no longer a directory at approval time"
    elif CFG.inside_roots(p):
        record["status"] = "already_covered"
        audit({"peer": peer, "decision": "access_already_covered",
               "request_id": record["request_id"], "path": str(p),
               "reason": record["reason"]})
        return
    else:
        reject = _access_reject_reason(p)
    if reject:
        record["status"] = "rejected"
        record["detail"] = reject
        audit({"peer": peer, "decision": "access_rejected",
               "request_id": record["request_id"], "path": str(p),
               "reason": record["reason"], "detail": reject})
        return
    grant = CFG.add_grant(p, record["request_id"], record["reason"])
    record["status"] = "approved"
    record["expires_at"] = grant["expires_at"]
    record["ttl_seconds"] = grant["ttl_seconds"]
    audit({"peer": peer, "decision": "access_approved",
           "request_id": record["request_id"], "path": str(p),
           "reason": record["reason"], "ttl_seconds": grant["ttl_seconds"],
           "expires_at": grant["expires_at"],
           "gate": info.get("gate"), "notify": info.get("notify")})


def _request_directory_access(arguments, peer):
    if not CFG.access_requests_enabled:
        audit({"peer": peer, "decision": "access_rejected",
               "detail": "access_requests disabled in config"})
        return _access_result({
            "request_id": None, "status": "rejected",
            "path": str(arguments.get("path")),
            "reason": str(arguments.get("reason")),
            "detail": "directory access requests are disabled in config "
                      "(access_requests.enabled=false)"})
    raw_path = arguments.get("path")
    reason = arguments.get("reason")
    if not isinstance(raw_path, str) or not raw_path \
            or len(raw_path) > 1024 or "\x00" in raw_path:
        return _err("path must be an absolute directory path string")
    if not isinstance(reason, str) or not reason.strip() \
            or len(reason) > 500 or "\x00" in reason:
        return _err("reason is required (non-empty, <=500 chars): "
                    "say what the directory is needed for")
    expanded = Path(raw_path).expanduser()
    if not expanded.is_absolute():
        audit({"peer": peer, "decision": "access_rejected",
               "path": raw_path, "reason": reason,
               "detail": "relative path"})
        return _err("path must be absolute: %r" % raw_path)
    p = expanded.resolve()
    record = {"request_id": secrets.token_hex(6), "status": "pending",
              "path": str(p), "reason": reason.strip(),
              "ttl_seconds": CFG.access_ttl, "expires_at": None,
              "detail": None}
    if not p.is_dir():
        record["status"] = "rejected"
        record["detail"] = "not an existing directory"
        audit({"peer": peer, "decision": "access_rejected",
               "request_id": record["request_id"], "path": str(p),
               "reason": record["reason"], "detail": record["detail"]})
        return _access_result(record)
    if CFG.inside_roots(p):
        record["status"] = "already_covered"
        record["detail"] = "already inside an effective root"
        audit({"peer": peer, "decision": "access_already_covered",
               "request_id": record["request_id"], "path": str(p),
               "reason": record["reason"]})
        return _access_result(record)
    reject = _access_reject_reason(p)
    if reject:
        record["status"] = "rejected"
        record["detail"] = reject
        audit({"peer": peer, "decision": "access_rejected",
               "request_id": record["request_id"], "path": str(p),
               "reason": record["reason"], "detail": reject})
        return _access_result(record)
    with _access_lock:
        pending = [r for r in _access_requests.values()
                   if r["status"] == "pending"]
        for r in pending:
            if r["path"] == str(p):
                audit({"peer": peer, "decision": "access_duplicate",
                       "request_id": r["request_id"], "path": str(p),
                       "reason": record["reason"]})
                return _access_result(r)
        if len(pending) >= CFG.access_max_pending:
            record["status"] = "rejected"
            record["detail"] = "too many pending requests (%d)" % len(pending)
            audit({"peer": peer, "decision": "access_rejected",
                   "request_id": record["request_id"], "path": str(p),
                   "reason": record["reason"], "detail": record["detail"]})
            return _access_result(record)
        _access_requests[record["request_id"]] = record
    audit({"peer": peer, "decision": "access_request",
           "request_id": record["request_id"], "path": str(p),
           "reason": record["reason"], "ttl_seconds": CFG.access_ttl,
           "confirm_timeout_seconds": CFG.access_confirm_timeout})
    threading.Thread(target=_access_gate_thread, args=(record, peer),
                     daemon=True).start()
    record = dict(record)
    record["detail"] = ("pending the owner local confirm: confirm.py approve %s "
                        "(timeout %.0fs auto-rejects); poll "
                        "get_directory_access_request"
                        % (record["request_id"],
                           CFG.access_confirm_timeout))
    return _access_result(record)


def _get_directory_access_request(arguments, peer):
    rid = arguments.get("request_id")
    record = _access_requests.get(rid) if isinstance(rid, str) else None
    if record is None:
        return _err("unknown request_id: %r (requests are in-memory; "
                    "a server restart forgets them)" % (rid,))
    CFG.effective_roots()  # prune -> may flip approved to expired
    return _access_result(record)


def _list_directory_roots(arguments, peer):
    grants = CFG.active_grants()
    payload = {
        "static_roots": [str(r) for r in CFG.roots],
        "temporary_grants": [
            {"path": str(g["path"]), "request_id": g["request_id"],
             "reason": g["reason"], "expires_at": g["expires_at"]}
            for g in grants],
        "access_requests_enabled": CFG.access_requests_enabled,
        "grant_ttl_seconds": CFG.access_ttl,
    }
    return {"content": [{"type": "text",
                         "text": json.dumps(payload, ensure_ascii=False)}],
            "isError": False}


# ------------------------------------------------------------------- run

def _run_command(arguments, peer):
    argv = arguments.get("argv")
    if not isinstance(argv, list) or not argv or len(argv) > MAX_ARGV \
            or any(not isinstance(a, str) or not a
                   or len(a) > MAX_ARG_LEN for a in argv):
        audit({"peer": peer, "decision": "deny",
               "reason": "malformed argv", "argv": repr(argv)[:200]})
        return _err("argv must be a non-empty list of short strings")

    cwd_arg = arguments.get("cwd") or str(CFG.roots[0])
    try:
        cwd = Path(str(cwd_arg)).expanduser().resolve()
    except (OSError, RuntimeError):
        cwd = None
    if cwd is None or not CFG.inside_roots(cwd) or not cwd.is_dir():
        audit({"peer": peer, "decision": "deny", "argv": argv,
               "cwd": str(cwd_arg), "reason": "cwd outside roots"})
        return _err("cwd must be a directory inside one of: %s"
                    % [str(r) for r in CFG.effective_roots()])

    verdict = _validate(argv, cwd)
    if "deny" in verdict:
        audit({"peer": peer, "decision": "deny", "argv": argv,
               "cwd": str(cwd), "reason": verdict["deny"]})
        return _err(verdict["deny"])
    tier, core, cap = verdict["tier"], verdict["core"], verdict["timeout_cap"]
    deletion = verdict.get("deletion")
    overwrite = verdict.get("overwrite") or []
    is_deletion_class = bool(deletion or overwrite)

    spec = CFG.commands[argv[0]]
    default_timeout = spec.get("timeout", 60 if tier == TIER_READONLY else 600)
    timeout = arguments.get("timeout_seconds", default_timeout)
    if not isinstance(timeout, (int, float)) or timeout <= 0:
        timeout = default_timeout
    timeout = min(float(timeout), float(cap))

    # Sandbox wrapping, fail closed.
    profile = None
    exec_argv = list(argv)
    if CFG.sandbox_enabled:
        sb = sandbox_exec_path()
        if not sb:
            audit({"peer": peer, "decision": "deny", "argv": argv,
                   "cwd": str(cwd), "tier": tier, "core": core,
                   "reason": "sandbox-exec unavailable; fail closed"})
            return _err("sandbox-exec unavailable; refusing to run "
                        "unsandboxed (fail closed)")
        profile = build_profile(tier, CFG.effective_roots(), verdict["write_paths"],
                                CFG.cache_dirs, CFG.build_subdirs,
                                CFG.deny_read_paths(),
                                CFG.deny_write_paths(),
                                git_init=verdict.get("git_init", False))
        exec_argv = [sb, "-p", profile, "--"] + list(argv)

    if not _run_lock.acquire(blocking=False):
        audit({"peer": peer, "decision": "deny", "argv": argv,
               "cwd": str(cwd), "tier": tier, "core": core,
               "reason": "busy"})
        return _err("busy: another command is still running; "
                    "wait for it to finish")
    start = time.monotonic()
    try:
        gate_info = {}
        policy = gate_policy(core, is_deletion_class)
        if policy != "none" or core:
            detail, kind = [], "core"
            if deletion:
                kind = "deletion"
                detail = ["将%s %d 个目标 / %d 文件 / %d 字节:" % (
                    "永久删除" if deletion["permanent"] else "移入废纸篓",
                    len(deletion["targets"]), deletion["total_files"],
                    deletion["total_bytes"])]
                detail += ["  %s (%d 文件, %d 字节)"
                           % (t["path"], t["files"], t["bytes"])
                           for t in deletion["targets"][:10]]
                if len(deletion["targets"]) > 10:
                    detail.append("  …等共 %d 个目标"
                                  % len(deletion["targets"]))
            elif overwrite:
                kind = "overwrite"
                detail = ["将覆盖以下文件(旧文件先移入废纸篓):"] + [
                    "  %s (%d 字节)" % (t["path"], t["bytes"])
                    for t in overwrite[:10]]
            proceed, gate_info = core_gate(
                argv, cwd, tier, policy=policy, detail=detail, kind=kind,
                force_notify=is_deletion_class)
            if not proceed:
                return _err("operation blocked locally (%s)"
                            % gate_info.get("gate"))

        if deletion:
            # Server-side trash move (or permanent delete if explicitly
            # configured). rm itself is never exec'd.
            records, del_err = execute_deletion(deletion, kind="rm")
            duration = round(time.monotonic() - start, 1)
            summary = {
                "command": argv, "cwd": str(cwd), "tier": tier,
                "core": True, "deletion": True,
                "permanent_delete": deletion["permanent"],
                "trash_dir": None if deletion["permanent"]
                else str(CFG.trash_dir),
                "records": records,
                "exit_code": 1 if del_err else 0,
                "error": del_err, "duration_seconds": duration,
            }
            audit({"peer": peer, "decision": "allow", "argv": argv,
                   "cwd": str(cwd), "tier": tier, "core": True,
                   "kind": "deletion",
                   "permission_mode": CFG.permission_mode,
                   "permanent_delete": deletion["permanent"],
                   "deletion_records": records,
                   "gate": gate_info.get("gate"),
                   "notify": gate_info.get("notify"),
                   "error": del_err, "duration_seconds": duration})
            return {"content": [{"type": "text", "text": json.dumps(
                summary, ensure_ascii=False)}], "isError": bool(del_err)}

        overwrite_records = []
        if overwrite:
            ow_plan = {"targets": overwrite, "permanent": False}
            overwrite_records, ow_err = execute_deletion(
                ow_plan, kind="overwrite")
            if ow_err:
                audit({"peer": peer, "decision": "deny", "argv": argv,
                       "cwd": str(cwd), "tier": tier, "core": True,
                       "kind": "overwrite",
                       "deletion_records": overwrite_records,
                       "reason": "pre-trash of overwrite victim failed: %s"
                       % ow_err})
                return _err("overwrite aborted, old file not safely "
                            "trashed: %s" % ow_err)
        env = dict(os.environ)
        env.pop("MAC_TERMINAL_TOKEN", None)
        env["TMPDIR"] = "/tmp"
        with tempfile.NamedTemporaryFile(mode="w+b") as out_f, \
                tempfile.NamedTemporaryFile(mode="w+b") as err_f:
            proc = subprocess.Popen(exec_argv, cwd=str(cwd), shell=False,
                                    env=env, stdout=out_f, stderr=err_f,
                                    start_new_session=True)
            timed_out = False
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    proc.kill()
                proc.wait()
            out_f.flush()
            err_f.flush()
            stdout, out_cut, out_size = _tail(out_f.name, CFG.max_output)
            stderr, err_cut, err_size = _tail(err_f.name, CFG.max_output)
        duration = round(time.monotonic() - start, 1)
        summary = {
            "command": argv, "cwd": str(cwd), "tier": tier, "core": core,
            "sandbox": tier if CFG.sandbox_enabled else "DISABLED-BY-CONFIG",
            "exit_code": None if timed_out else proc.returncode,
            "timed_out": timed_out, "timeout_seconds": timeout,
            "duration_seconds": duration,
            "overwrite_records": overwrite_records,
            "stdout_tail": stdout, "stdout_truncated": out_cut,
            "stderr_tail": stderr, "stderr_truncated": err_cut,
        }
        audit({"peer": peer, "decision": "allow", "argv": argv,
               "cwd": str(cwd), "tier": tier, "core": core,
               "sandbox_tier": tier if CFG.sandbox_enabled else "disabled",
               "profile_sha256": profile_sha(profile) if profile else None,
               "notify": gate_info.get("notify"),
               "gate": gate_info.get("gate"),
               "permission_mode": CFG.permission_mode,
               "overwrite_records": overwrite_records,
               "exit_code": summary["exit_code"],
               "timed_out": timed_out, "duration_seconds": duration,
               "stdout_bytes": out_size, "stderr_bytes": err_size,
               "stdout_sha256": hashlib.sha256(
                   stdout.encode("utf-8", "replace")).hexdigest()[:16]})
        return {"content": [{"type": "text",
                             "text": json.dumps(summary, ensure_ascii=False)}],
                "isError": timed_out or proc.returncode != 0}
    finally:
        _run_lock.release()


TOOL_DEF = {
    "name": "run_command",
    "description": "Run one allowlisted command inside a configured "
                   "project root, wrapped in a Seatbelt sandbox tier "
                   "(readonly/build/network). Git subcommands, npm run "
                   "<listed script>, autoninja, read-only inspection "
                   "(ls/stat/cat/head/tail/wc/grep), file ops inside "
                   "roots (mkdir/touch/cp/mv; rm only in build-output "
                   "dirs, moved to Trash after forced local confirm -- "
                   "never permanent unless the owner configured it; cp/mv "
                   "overwrite trashes the old file first). Deny rules "
                   "beat allow. No shell.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "argv": {"type": "array", "items": {"type": "string"},
                     "description": "Command and arguments, e.g. "
                                    "[\"git\", \"pull\"]"},
            "cwd": {"type": "string",
                    "description": "Working directory inside a project "
                                   "root; defaults to the first root"},
            "timeout_seconds": {"type": "number",
                                "description": "Kill after this many "
                                               "seconds (capped per "
                                               "command tier)"},
        },
        "required": ["argv"],
    },
}

ACCESS_TOOL_DEFS = [
    {
        "name": "request_directory_access",
        "description": "Apply for temporary access to a directory "
                       "outside the standing roots. Requires the owner's "
                       "local confirm (popup shows path+reason; "
                       "timeout rejects). Approval grants an in-memory "
                       "root for access_requests.ttl_seconds (default "
                       "24h; server restart drops it). Sensitive dirs "
                       "(home, ~/.ssh, system, confirm/trash/audit) "
                       "are rejected outright. Returns request_id; "
                       "poll get_directory_access_request.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string",
                         "description": "Absolute directory path"},
                "reason": {"type": "string",
                           "description": "Why access is needed "
                                          "(shown to the owner, audited)"},
            },
            "required": ["path", "reason"],
        },
    },
    {
        "name": "get_directory_access_request",
        "description": "Status of a directory-access request: "
                       "pending/approved/denied/timeout/rejected/"
                       "already_covered/expired.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "request_id": {"type": "string"},
            },
            "required": ["request_id"],
        },
    },
    {
        "name": "list_directory_roots",
        "description": "Standing roots from config plus active "
                       "temporary grants with expiry.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]
TOOL_DEFS = [TOOL_DEF] + ACCESS_TOOL_DEFS
TOOL_HANDLERS = {
    "run_command": _run_command,
    "request_directory_access": _request_directory_access,
    "get_directory_access_request": _get_directory_access_request,
    "list_directory_roots": _list_directory_roots,
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send_json(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _rpc_error(self, req_id, code, message):
        self._send_json(200, {"jsonrpc": "2.0", "id": req_id,
                              "error": {"code": code, "message": message}})

    def _rpc_result(self, req_id, result):
        self._send_json(200, {"jsonrpc": "2.0", "id": req_id,
                              "result": result})

    def do_GET(self):
        self._send_json(405, {"error": "use POST /mcp"})

    def do_POST(self):
        if self.path != "/mcp":
            self._send_json(404, {"error": "not found: %s" % self.path})
            return
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or not hmac.compare_digest(
                auth[len("Bearer "):], CFG.token):
            audit({"peer": self.address_string(), "decision": "deny",
                   "reason": "bad or missing bearer token"})
            self._send_json(401, {"error": "bad or missing bearer token"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, OSError):
            self._send_json(400, {"error": "invalid JSON"})
            return
        method = body.get("method")
        req_id = body.get("id")
        params = body.get("params") or {}
        if not isinstance(params, dict):
            params = {}

        if method == "initialize":
            version = params.get("protocolVersion")
            self._rpc_result(req_id, {
                "protocolVersion": version if version in PROTOCOLS
                else "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mac-terminal", "version": "0.5.0"},
            })
        elif method == "notifications/initialized":
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif method == "tools/list":
            self._rpc_result(req_id, {"tools": TOOL_DEFS})
        elif method == "tools/call":
            handler = TOOL_HANDLERS.get(params.get("name"))
            if handler is None:
                self._rpc_error(req_id, -32602,
                                "unknown tool: %r" % params.get("name"))
                return
            args = params.get("arguments") or {}
            if not isinstance(args, dict):
                self._rpc_error(req_id, -32602, "arguments must be an object")
                return
            self._rpc_result(req_id,
                             handler(args, self.address_string()))
        elif method is None:
            self._rpc_error(req_id, -32600, "missing method")
        else:
            self._rpc_error(req_id, -32601, "unknown method: %r" % method)


def main():
    global CFG
    load_env_file()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--config",
        default=os.environ.get("MAC_TERMINAL_CONFIG", "config.json"),
        help="path to config JSON (default $MAC_TERMINAL_CONFIG "
             "or config.json)")
    args = parser.parse_args()
    CFG = Config(args.config)
    check_sandbox_available(CFG)
    try:
        server = ThreadingHTTPServer((CFG.bind, CFG.port), Handler)
    except OSError as e:
        if e.errno in (49, 99):  # EADDRNOTAVAIL: macOS / Linux
            _fail("bind address %s is not assigned to this machine -- "
                  "it is probably another device's tailnet address. "
                  "Set \"bind\": \"tailscale\" in config.json to "
                  "auto-detect this Mac's own address, then start again"
                  % CFG.bind)
        if e.errno in (48, 98):  # EADDRINUSE
            _fail("%s:%d is already in use -- an old mac-terminal is "
                  "probably still running; stop it (Ctrl-C in its "
                  "terminal) and start again" % (CFG.bind, CFG.port))
        raise
    server.daemon_threads = True
    print("mac-terminal v3 listening on %s:%d" % (CFG.bind, CFG.port),
          flush=True)
    print("roots: %s" % [str(r) for r in CFG.roots], flush=True)
    print("allowlist: %s" % sorted(CFG.commands), flush=True)
    if CFG.sandbox_enabled:
        print("sandbox: ON (Seatbelt tiers readonly/build/network), "
              "sandbox-exec: %s" % sandbox_exec_path(), flush=True)
    else:
        print("sandbox: *** DISABLED BY CONFIG -- commands run with "
              "allowlist+audit only, NO isolation ***", flush=True)
    print("permission_mode: %s (deletion/overwrite always confirm)"
          % CFG.permission_mode, flush=True)
    print("deletion: %s, caps %d files / %d bytes, trash %s" % (
        "PERMANENT (explicit config!)" if CFG.permanent_delete
        else "move to Trash", CFG.delete_max_files,
        CFG.delete_max_bytes, CFG.trash_dir), flush=True)
    print("core ops: notify=%s delay=%ss require_confirm=%s" % (
        CFG.core_notify, CFG.core_delay, CFG.core_require_confirm),
        flush=True)
    print("directory access requests: %s (temporary grants, TTL %.0fh, "
          "confirm timeout %.0fs; restart drops grants)" % (
              "ON" if CFG.access_requests_enabled else "OFF",
              CFG.access_ttl / 3600.0, CFG.access_confirm_timeout),
          flush=True)
    print("audit log: %s" % CFG.log_path, flush=True)
    print("Stop with Ctrl-C. Token is NOT printed.", flush=True)
    audit({"decision": "start", "bind": CFG.bind, "port": CFG.port,
           "roots": [str(r) for r in CFG.roots],
           "allowlist": sorted(CFG.commands),
           "sandbox_enabled": CFG.sandbox_enabled,
           "core_notify": CFG.core_notify,
           "core_delay_seconds": CFG.core_delay,
           "core_require_confirm": CFG.core_require_confirm,
           "permission_mode": CFG.permission_mode,
           "permanent_delete": CFG.permanent_delete,
           "access_requests_enabled": CFG.access_requests_enabled,
           "access_ttl_seconds": CFG.access_ttl})
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
