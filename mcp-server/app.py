"""MCP server (JSON-RPC 2.0 over Streamable HTTP, JSON responses only) with a sandboxed
file tool and a database tool backed by 60-second Vault credentials.

Every request must carry a delegated bearer token: verified signature, aud=mcp-server,
and an RFC 8693 `act` claim naming an allowlisted agent acting for a user.
"""
import json
import os
import pathlib
import uuid
from datetime import datetime, timezone

import httpx
import jwt
import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from jsonschema import Draft202012Validator
from starlette.concurrency import run_in_threadpool

IDP_URL = os.getenv("IDP_URL", "http://idp:8080")
ISSUER = os.getenv("IDP_ISSUER", IDP_URL)
AUDIENCE = "mcp-server"
ALLOWED_ACTORS = set(os.getenv("ALLOWED_ACTORS", "agent:research-assistant").split(","))
READABLE_ROOT = pathlib.Path(os.getenv("READABLE_ROOT", "/workspace/public")).resolve()
MAX_BYTES = 64 * 1024
VAULT_ADDR = os.getenv("VAULT_ADDR", "http://vault:8200")
VAULT_ROLE = os.getenv("VAULT_JWT_ROLE", "mcp-inventory")
VAULT_CREDS_PATH = os.getenv("VAULT_CREDS_PATH", "database/creds/inventory-readonly")
DB_HOST = os.getenv("DB_HOST", "postgres")
DB_NAME = os.getenv("DB_NAME", "appdb")
CLIENT_ID = os.getenv("MCP_CLIENT_ID", "svc:mcp-server")
CLIENT_SECRET = os.environ["MCP_CLIENT_SECRET"]
PROTOCOL_VERSION = "2025-06-18"
TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"

jwks_client = jwt.PyJWKClient(f"{IDP_URL}/.well-known/jwks.json")

TOOLS = {
    "read_file": {
        "description": "Read a UTF-8 text file from the shared workspace. Only /workspace/public is readable.",
        "scope": "files:read",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "pattern": r"^/workspace/(?!.*\.\.)[A-Za-z0-9._/-]{1,200}$",
                                    "description": "Absolute path under /workspace/public"}},
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    "query_inventory": {
        "description": "Look up the stock level for a SKU (format SKU-0000).",
        "scope": "inventory:read",
        "inputSchema": {
            "type": "object",
            "properties": {"sku": {"type": "string", "pattern": r"^SKU-[0-9]{4}$"}},
            "required": ["sku"],
            "additionalProperties": False,
        },
    },
}
VALIDATORS = {name: Draft202012Validator(t["inputSchema"]) for name, t in TOOLS.items()}

app = FastAPI()


class AuthError(Exception):
    def __init__(self, status, error, description):
        super().__init__(description)
        self.status, self.error, self.description = status, error, description


class PolicyDenied(Exception):
    pass


def audit(event, **fields):
    ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    print(json.dumps({"ts": ts, "service": "mcp-server", "audit": True, "event": event, **fields}), flush=True)


def actor_chain(act):
    chain = []
    while isinstance(act, dict):
        chain.append(act.get("sub"))
        act = act.get("act")
    return chain


def authenticate(headers):
    auth = headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise AuthError(401, "invalid_request", "missing bearer token")
    token = auth[7:].strip()
    try:
        key = jwks_client.get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=["ES384"], audience=AUDIENCE, issuer=ISSUER, leeway=5,
                            options={"require": ["exp", "iat", "iss", "aud", "sub", "jti"]})
    except jwt.PyJWTError as e:
        raise AuthError(401, "invalid_token", f"token rejected: {e}")
    act = claims.get("act")
    if not isinstance(act, dict) or not act.get("sub"):
        raise AuthError(401, "invalid_token",
                        "delegation required: token has no 'act' claim, so no agent is accountable for this call")
    if act["sub"] not in ALLOWED_ACTORS:
        raise AuthError(403, "insufficient_scope", f"actor '{act['sub']}' is not allowlisted for this server")
    return token, claims


def rpc_result(mid, result):
    return JSONResponse({"jsonrpc": "2.0", "id": mid, "result": result})


def rpc_error(mid, code, message):
    return JSONResponse({"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}})


def tool_text(mid, text, is_error=False):
    return rpc_result(mid, {"content": [{"type": "text", "text": text}], "isError": is_error})


def read_file(path):
    resolved = pathlib.Path(path).resolve()
    if not resolved.is_relative_to(READABLE_ROOT):
        raise PolicyDenied(f"{path} is outside the readable root {READABLE_ROOT}")
    if not resolved.is_file():
        raise PolicyDenied(f"{path} does not exist")
    return resolved.read_bytes()[:MAX_BYTES].decode("utf-8", errors="replace")


def idp_token(data, trace_id):
    r = httpx.post(f"{IDP_URL}/token", data=data, headers={"x-trace-id": trace_id}, timeout=10)
    if r.status_code != 200:
        raise PolicyDenied(f"IdP refused token request: {r.json().get('error_description')}")
    return r.json()["access_token"]


def query_inventory(sku, subject_token, trace_id):
    own = idp_token({"grant_type": "client_credentials", "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET}, trace_id)
    # Second-hop exchange: the result carries act={sub: svc:mcp-server, act: {sub: agent:...}} and aud=vault.
    vault_jwt = idp_token({
        "grant_type": TOKEN_EXCHANGE,
        "subject_token": subject_token, "subject_token_type": ACCESS_TOKEN,
        "actor_token": own, "actor_token_type": ACCESS_TOKEN,
        "audience": "vault", "scope": "inventory:read",
    }, trace_id)

    with httpx.Client(base_url=VAULT_ADDR, timeout=10) as vault:
        login = vault.post("/v1/auth/jwt/login", json={"role": VAULT_ROLE, "jwt": vault_jwt})
        if login.status_code != 200:
            raise PolicyDenied(f"Vault login denied: {login.json().get('errors')}")
        vault_token = login.json()["auth"]["client_token"]
        creds = vault.get(f"/v1/{VAULT_CREDS_PATH}", headers={"X-Vault-Token": vault_token})
        if creds.status_code != 200:
            raise PolicyDenied(f"Vault refused DB credentials: {creds.json().get('errors')}")
        lease = creds.json()

    user, password = lease["data"]["username"], lease["data"]["password"]
    audit("vault.credentials_issued", decision="allow", trace_id=trace_id, db_user=user,
          lease_id=lease["lease_id"], lease_ttl_s=lease["lease_duration"])

    with psycopg.connect(host=DB_HOST, dbname=DB_NAME, user=user, password=password, connect_timeout=5) as conn:
        row = conn.execute("SELECT sku, name, qty, warehouse FROM inventory WHERE sku = %s", (sku,)).fetchone()
    if not row:
        return f"{sku}: no such SKU"
    return (f"{row[0]} '{row[1]}': {row[2]} units in {row[3]} "
            f"(queried as ephemeral DB user {user}, lease TTL {lease['lease_duration']}s)")


def call_tool(mid, params, token, claims, trace_id):
    name = params.get("name")
    args = params.get("arguments") or {}
    ctx = {"trace_id": trace_id, "sub": claims["sub"], "actor_chain": actor_chain(claims.get("act")),
           "jti": claims["jti"], "tool": name, "arguments": args}

    if name not in TOOLS:
        audit("mcp.tool_call", decision="deny", reason="unknown_tool", **ctx)
        return rpc_error(mid, -32602, f"Unknown tool: {name}")

    errors = [e.message for e in VALIDATORS[name].iter_errors(args)]
    if errors:
        audit("mcp.tool_call", decision="deny", reason="schema_violation", details=errors[:5], **ctx)
        return rpc_error(mid, -32602, "Invalid params: " + "; ".join(errors[:5]))

    required = TOOLS[name]["scope"]
    if required not in claims.get("scope", "").split():
        audit("mcp.tool_call", decision="deny", reason=f"missing_scope:{required}", **ctx)
        return tool_text(mid, f"Access denied: token lacks scope {required}", is_error=True)

    try:
        text = read_file(args["path"]) if name == "read_file" else query_inventory(args["sku"], token, trace_id)
    except PolicyDenied as e:
        audit("mcp.tool_call", decision="deny", reason=str(e), **ctx)
        return tool_text(mid, f"Access denied by policy: {e}", is_error=True)
    except Exception as e:
        audit("mcp.tool_call", decision="error", reason=f"{type(e).__name__}: {e}", **ctx)
        return tool_text(mid, f"Tool failed: {type(e).__name__}", is_error=True)

    audit("mcp.tool_call", decision="allow", bytes=len(text), **ctx)
    return tool_text(mid, text)


def handle(headers, raw):
    trace_id = headers.get("x-trace-id") or str(uuid.uuid4())
    try:
        token, claims = authenticate(headers)
    except AuthError as e:
        audit("mcp.auth", decision="deny", reason=e.description, trace_id=trace_id)
        return JSONResponse(status_code=e.status, content={"error": e.error, "error_description": e.description},
                            headers={"WWW-Authenticate": f'Bearer realm="mcp", error="{e.error}"'})

    try:
        msg = json.loads(raw)
    except ValueError:
        return rpc_error(None, -32700, "Parse error")
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return rpc_error(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid Request")

    method, mid, params = msg["method"], msg.get("id"), msg.get("params") or {}
    if "id" not in msg:
        return Response(status_code=202)
    if method == "initialize":
        audit("mcp.session", decision="allow", trace_id=trace_id, sub=claims["sub"],
              actor_chain=actor_chain(claims.get("act")), scope=claims.get("scope"))
        return rpc_result(mid, {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {"listChanged": False}},
                                "serverInfo": {"name": "workshop-fs-mcp", "version": "1.0.0"}})
    if method == "ping":
        return rpc_result(mid, {})
    if method == "tools/list":
        return rpc_result(mid, {"tools": [{"name": n, "description": t["description"], "inputSchema": t["inputSchema"]}
                                          for n, t in TOOLS.items()]})
    if method == "tools/call":
        return call_tool(mid, params, token, claims, trace_id)
    return rpc_error(mid, -32601, f"Method not found: {method}")


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.post("/mcp")
async def mcp_endpoint(request: Request):
    raw = await request.body()
    return await run_in_threadpool(handle, dict(request.headers), raw)
