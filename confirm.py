#!/usr/bin/env python3
"""Local confirm/cancel helper for mac-terminal core operations.

When the server is configured with core_ops.require_confirm=true, a core
operation (file write, git commit/pull/checkout/stash, deletion) waits
for the owner to approve it locally. Directory-access requests always wait
(kind=directory_access; approve grants a temporary root). With delay mode, deny cancels inside the
delay window. Mechanism: pending JSON files in the confirm dir; this
helper writes <id>.ok / <id>.deny marker files the server polls for.
Timeout on the server side auto-rejects. Stdlib only.

Usage:
    python3 confirm.py list
    python3 confirm.py approve <id>
    python3 confirm.py deny <id>
    python3 confirm.py --dir ~/mac-terminal-confirm list
"""
import argparse
import json
import re
import sys
from pathlib import Path

ID_RE = re.compile(r"^[0-9a-f]{6,32}$")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", default="~/mac-terminal-confirm",
                        help="confirm dir (must match server config "
                             "core_ops.confirm_dir)")
    parser.add_argument("action", choices=["list", "approve", "deny"])
    parser.add_argument("id", nargs="?", help="pending operation id")
    args = parser.parse_args()
    d = Path(args.dir).expanduser()

    if args.action == "list":
        if not d.is_dir():
            print("no pending operations (confirm dir does not exist)")
            return
        pending = sorted(d.glob("*.json"))
        if not pending:
            print("no pending operations")
        for f in pending:
            try:
                info = json.loads(f.read_text("utf-8"))
            except (OSError, ValueError):
                print("%s  (unreadable)" % f.stem)
                continue
            if info.get("kind") == "directory_access":
                print("%s  [directory_access/%s] 申请目录 %s  理由: %s  "
                      "since %s" % (
                          info.get("id"), info.get("mode"),
                          info.get("path"), info.get("reason"),
                          info.get("ts")))
            else:
                print("%s  [%s/%s] %s  cwd=%s  since %s" % (
                    info.get("id"), info.get("kind", "core"),
                    info.get("mode"),
                    " ".join(info.get("argv", [])), info.get("cwd"),
                    info.get("ts")))
            for line in info.get("detail") or []:
                print("    %s" % line)
        return

    if not args.id or not ID_RE.match(args.id):
        sys.exit("invalid id: %r (see `confirm.py list`)" % args.id)
    if not (d / (args.id + ".json")).exists():
        sys.exit("no pending operation with id %s (already done/timed out?)"
                 % args.id)
    marker = d / (args.id + (".ok" if args.action == "approve" else ".deny"))
    marker.touch()
    print("%s: %s" % (args.action, args.id))


if __name__ == "__main__":
    main()
