#!/usr/bin/env python3
"""Merge audit events from every service's stdout into one timeline.

  python3 scripts/audit_report.py                  # everything
  python3 scripts/audit_report.py --trace <id>     # one agent run, across all services
  python3 scripts/audit_report.py --denies         # only deny/block/redact/leak decisions
  python3 scripts/audit_report.py --json           # raw JSON lines (pipe to jq)
"""
import argparse
import json
import re
import subprocess

SERVICES = ["idp", "gateway", "mcp-server", "mock-llm", "attacker", "vault"]
INTERESTING = {"deny", "block", "sanitize", "redact", "redacted", "error", "LEAKED", "allow_monitor_only"}
VAULT_PATHS = ("auth/jwt/login", "database/creds/")


def norm_ts(ts):
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?", ts or "")
    return f"{m.group(1)}.{(m.group(2) or '0')[:3].ljust(3, '0')}Z" if m else ""


def vault_event(e):
    req = e.get("request", {})
    if e.get("type") != "response" or not req.get("path", "").startswith(VAULT_PATHS):
        return None
    auth = e.get("auth", {})
    return {"ts": e.get("time"), "service": "vault", "event": f"vault.{req.get('operation')}",
            "decision": "deny" if e.get("error") else "allow", "path": req.get("path"),
            "display_name": auth.get("display_name"), "policies": auth.get("policies"),
            "error": e.get("error"), "note": "secret values are HMAC'd by Vault's audit device"}


def load():
    out = subprocess.run(["docker", "compose", "logs", "--no-color", "--no-log-prefix", *SERVICES],
                         capture_output=True, text=True, check=True).stdout
    events = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("audit") is True:
            events.append(e)
        elif "request" in e and "type" in e and (ve := vault_event(e)):
            events.append(ve)
    for e in events:
        e["_ts"] = norm_ts(e.get("ts"))
    return sorted(events, key=lambda e: e["_ts"])


def summary(e):
    keys = ["action", "tools", "injection_mode", "sub", "actor", "act", "actor_chain", "aud", "requested_audience", "scope", "tool", "arguments",
            "reason", "kind", "findings", "redactions", "types", "db_user", "lease_ttl_s", "path", "display_name",
            "error", "obeyed", "decoded"]
    parts = []
    for k in keys:
        v = e.get(k)
        if v in (None, "", [], {}):
            continue
        if k == "findings":
            v = [f"{f['source']}:score={f['score']}:{'+'.join(f['rules'])}" for f in v]
        text = v if isinstance(v, str) else json.dumps(v)
        parts.append(f"{k}={' | '.join(l for l in text.splitlines() if l.strip())}")
    return " ".join(parts)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace")
    ap.add_argument("--denies", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    events = load()
    if a.trace:
        events = [e for e in events if e.get("trace_id") == a.trace or e.get("service") in ("attacker",)]
    if a.denies:
        events = [e for e in events if e.get("decision") in INTERESTING]
    for e in events:
        if a.json:
            print(json.dumps({k: v for k, v in e.items() if k != "_ts"}))
            continue
        flag = "!!" if e.get("decision") in INTERESTING else "  "
        print(f"{flag} {e['_ts'][11:23]}  {e.get('service', '?'):<10} {e.get('event', '?'):<26} "
              f"{str(e.get('decision', '')):<18} {summary(e)}")
    if not events:
        print("no matching audit events")


if __name__ == "__main__":
    main()
