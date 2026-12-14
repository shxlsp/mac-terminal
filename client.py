#!/usr/bin/env python3
"""Client for the mac-terminal MCP server.

Deployment values come from the environment (or a gitignored .env
beside this file / in cwd -- see .env.example), never from source:

    MAC_TERMINAL_HOST   MagicDNS host of the Mac, e.g.
                        your-mac.your-tailnet.ts.net (required)
    MAC_TERMINAL_TOKEN  bearer token; if unset, falls back to the
                        Muse Secure Vault surrogate named by
                        MAC_TERMINAL_VAULT_CONNECTOR
                        (default custom.mac-terminal), which swaps in
                        the real token only on https requests to
                        MAC_TERMINAL_HOST.

Calls go through the Tailscale tunnel proxy when HTTPS_PROXY is set
(port rewritten to 3130).

Usage:
    python3 client.py list-tools
    python3 client.py call-tool --name run_command --arguments-file args.json
    args.json e.g. {"argv": ["git", "status"], "cwd": "/path/to/project"}

No retries: if a call times out or drops, check state with a read-only
command before deciding whether it is still running.
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

def _load_env_file():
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
            if key.replace("_", "").isalnum() and not key[0].isdigit():
                os.environ.setdefault(key, value)
        break


_load_env_file()
HOST = os.environ.get("MAC_TERMINAL_HOST", "").strip()
TOKEN = os.environ.get("MAC_TERMINAL_TOKEN", "").strip()
VAULT_CONNECTOR = os.environ.get("MAC_TERMINAL_VAULT_CONNECTOR",
                                 "custom.mac-terminal").strip()
DEFAULT_SERVER = "https://%s/mcp" % HOST if HOST else ""

PROTOCOL = "2025-06-18"
ALLOWED_TOOLS = {"run_command", "request_directory_access",
                 "get_directory_access_request", "list_directory_roots"}


class McpError(RuntimeError):
    pass


def _tunnel_proxy(explicit):
    if explicit:
        return explicit
    if os.environ.get("TAILSCALE_TUNNEL_PROXY"):
        return os.environ["TAILSCALE_TUNNEL_PROXY"]
    https_proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if https_proxy:
        parts = urllib.parse.urlsplit(https_proxy)
        host = parts.hostname or ""
        # Same proxy host, port 3130 selects Tailscale (connector doc).
        return "http://%s:3130" % host if host else None
    return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise McpError("redirect refused, verify the endpoint")


class Client:
    def __init__(self, server, proxy):
        parts = urllib.parse.urlsplit(server)
        if (parts.scheme != "https" or parts.hostname != HOST
                or parts.path != "/mcp"):
            raise McpError("server must be %s" % DEFAULT_SERVER)
        self.server = server
        handlers = [_NoRedirect()]
        if proxy:
            handlers.append(urllib.request.ProxyHandler({"https": proxy}))
        else:
            handlers.append(urllib.request.ProxyHandler({}))
        self.opener = urllib.request.build_opener(*handlers)
        self.sequence = 0

    def _post(self, method, params, *, notification=False, timeout=60):
        self.sequence += 1
        body = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notification:
            body["id"] = self.sequence
        req = urllib.request.Request(
            self.server, data=json.dumps(body).encode(), method="POST",
            headers={"Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream",
                     "MCP-Protocol-Version": PROTOCOL})
        if TOKEN:
            req.add_header("Authorization", "Bearer " + TOKEN)
        else:
            # Optional Muse Secure Vault surrogate path.
            sys.path.insert(
                0, "/opt/muse/skills/custom-connector-setup/bin")
            from dynamic_credentials import add_surrogate_to_request
            add_surrogate_to_request(req, VAULT_CONNECTOR,
                                     allowed_hosts=[HOST])
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                if notification:
                    if resp.status != 202:
                        raise McpError("server did not accept notification")
                    return None
                return self._read_result(resp, self.sequence)
        except urllib.error.HTTPError as err:
            raise McpError("MCP returned HTTP %d; not replayed"
                           % err.code) from None
        except (urllib.error.URLError, TimeoutError, OSError) as err:
            raise McpError("MCP request did not complete (%s); check state "
                           "before retrying" % err) from None

    @staticmethod
    def _decode(payload, request_id):
        msg = json.loads(payload)
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            raise McpError("invalid JSON-RPC message")
        if msg.get("id") != request_id:
            return None
        if "error" in msg:
            raise McpError("MCP error: %s" % msg["error"])
        if not isinstance(msg.get("result"), dict):
            raise McpError("no result object")
        return msg["result"]

    def _read_result(self, resp, request_id):
        ctype = resp.headers.get_content_type()
        if ctype == "application/json":
            result = self._decode(resp.read(), request_id)
            if result is None:
                raise McpError("wrong request ID in response")
            return result
        if ctype != "text/event-stream":
            raise McpError("unsupported content type: %s" % ctype)
        data = []
        while True:
            line = resp.readline()
            if not line:
                raise McpError("event stream ended before the result")
            line = line.rstrip(b"\r\n")
            if line.startswith(b"data:"):
                data.append(line[5:].lstrip(b" "))
            elif not line and data:
                result = self._decode(b"\n".join(data), request_id)
                data.clear()
                if result is not None:
                    return result

    def initialize(self):
        result = self._post("initialize", {
            "protocolVersion": PROTOCOL, "capabilities": {},
            "clientInfo": {"name": "muse-mac-terminal-client",
                           "version": "0.1.0"}})
        if result.get("protocolVersion") != PROTOCOL:
            raise McpError("server negotiated %r, expected %r"
                           % (result.get("protocolVersion"), PROTOCOL))
        self._post("notifications/initialized", {}, notification=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", default=DEFAULT_SERVER,
                        help="default: https://$MAC_TERMINAL_HOST/mcp")
    parser.add_argument("--proxy", help="tunnel proxy URL (see docstring)")
    parser.add_argument("--timeout", type=float, default=7200,
                        help="seconds to wait for a tool call (default 7200)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list-tools")
    call = sub.add_parser("call-tool")
    call.add_argument("--name", required=True)
    call.add_argument("--arguments-file", type=Path, required=True)
    args = parser.parse_args()

    if args.command == "call-tool":
        if args.name not in ALLOWED_TOOLS:
            parser.error("tool %r is not allowlisted here" % args.name)
        arguments = json.loads(args.arguments_file.read_bytes())
        if not isinstance(arguments, dict):
            parser.error("arguments must be a JSON object")

    if not HOST:
        parser.error("MAC_TERMINAL_HOST is not set: export it or put "
                     "it in .env (see .env.example)")
    client = Client(args.server, _tunnel_proxy(args.proxy))
    client.initialize()
    if args.command == "list-tools":
        result = client._post("tools/list", {})
    else:
        result = client._post("tools/call",
                              {"name": args.name, "arguments": arguments},
                              timeout=args.timeout)
    print(json.dumps(result, ensure_ascii=False))
    return 1 if result.get("isError") else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (McpError, ValueError, OSError) as err:
        print("error: %s" % err, file=sys.stderr)
        raise SystemExit(1)
