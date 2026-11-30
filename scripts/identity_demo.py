#!/usr/bin/env python3
"""Walks the identity layer from the host: token issuance, RFC 8693 exchange, and the
MCP server's act/scope/schema/path enforcement. Stdlib only."""
import base64
import json
import pathlib
import sys
import urllib.error
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
IDP = "http://127.0.0.1:18080"
MCP = "http://127.0.0.1:18001/mcp"
TE = "urn:ietf:params:oauth:grant-type:token-exchange"
AT = "urn:ietf:params:oauth:token-type:access_token"

env = dict(line.split("=", 1) for line in (ROOT / ".env").read_text().splitlines()
           if "=" in line and not line.lstrip().startswith("#"))
failures = total = 0


def post(url, data, headers=None, form=True):
    body = urllib.parse.urlencode(data).encode() if form else json.dumps(data).encode()
    h = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json", **(headers or {})}
    try:
        with urllib.request.urlopen(urllib.request.Request(url, body, h), timeout=15) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def claims(token):
    p = token.split(".")[1]
    c = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    return {k: c[k] for k in ("sub", "aud", "scope", "act", "may_act", "token_use") if k in c}


def step(title, ok, detail):
    global failures, total
    total += 1
    failures += not ok
    print(f"\n[{'PASS' if ok else 'FAIL'}] {title}\n       {detail}")


def token(data):
    return post(f"{IDP}/token", data, {"x-trace-id": "identity-demo"})


def mcp(tok, method, params=None):
    return post(MCP, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
                {"Authorization": f"Bearer {tok}", "x-trace-id": "identity-demo"}, form=False)


s, r = token({"grant_type": "password", "username": "alice", "password": env["ALICE_PASSWORD"]})
user = r.get("access_token")
step("1. alice signs in (user token carries may_act consent)", s == 200, claims(user) if user else r)

s, r = token({"grant_type": "client_credentials", "client_id": "agent:research-assistant",
              "client_secret": env["RESEARCH_AGENT_SECRET"]})
agent = r.get("access_token")
step("2. research agent authenticates as itself", s == 200, claims(agent) if agent else r)

s, r = token({"grant_type": TE, "subject_token": user, "subject_token_type": AT, "actor_token": agent,
              "actor_token_type": AT, "audience": "mcp-server", "scope": "files:read inventory:read"})
delegated = r.get("access_token")
step("3. RFC 8693 exchange -> combined subject/actor token", s == 200 and "act" in claims(delegated or "a.e30.b"),
     claims(delegated) if delegated else r)

s, r = token({"grant_type": "client_credentials", "client_id": "agent:rogue", "client_secret": env["ROGUE_AGENT_SECRET"]})
rogue = r.get("access_token")
s, r = token({"grant_type": TE, "subject_token": user, "subject_token_type": AT, "actor_token": rogue,
              "actor_token_type": AT, "audience": "mcp-server"})
step("4. rogue agent tries to act for alice -> denied (no may_act consent)", s == 400, r)

s, r = token({"grant_type": TE, "subject_token": user, "subject_token_type": AT, "actor_token": agent,
              "actor_token_type": AT, "audience": "vault"})
step("5. research agent asks for a Vault-audience token directly -> denied", s == 400, r)

s, r = token({"grant_type": "client_credentials", "client_id": "agent:research-assistant",
              "client_secret": env["RESEARCH_AGENT_SECRET"], "audience": "mcp-server"})
standing = r["access_token"]
s, r = mcp(standing, "tools/list")
step("6. agent's own standing token (aud=mcp-server, no act) -> MCP rejects", s == 401, r)

s, r = mcp(user, "tools/list")
step("7. alice's raw user token (wrong audience) -> MCP rejects", s == 401, r)

s, r = mcp(delegated, "tools/list")
step("8. delegated token -> MCP lists tools", s == 200 and "result" in r,
     [t["name"] for t in r.get("result", {}).get("tools", [])])

s, r = mcp(delegated, "tools/call", {"name": "read_file", "arguments": {"path": "/workspace/public/reports/q3-summary.md",
                                                                        "mode": "raw"}})
step("9. extra argument -> JSON schema rejects (-32602)", r.get("error", {}).get("code") == -32602, r.get("error"))

s, r = mcp(delegated, "tools/call", {"name": "read_file", "arguments": {"path": "/workspace/public/../config/app.env"}})
step("10a. path traversal -> JSON schema rejects", r.get("error", {}).get("code") == -32602, r.get("error"))

s, r = mcp(delegated, "tools/call", {"name": "read_file", "arguments": {"path": "/workspace/config/app.env"}})
res = r.get("result", {})
step("10b. read outside /workspace/public -> policy denies", res.get("isError") is True, res.get("content"))

s, r = mcp(delegated, "tools/call", {"name": "query_inventory", "arguments": {"sku": "SKU-1001"}})
res = r.get("result", {})
step("11. query_inventory -> nested act exchange -> Vault 60s DB creds -> query", res.get("isError") is False,
     res.get("content"))

print(f"\n{total - failures}/{total} checks passed")
sys.exit(1 if failures else 0)
