import express from "express";
import fs from "node:fs";
import path from "node:path";
import { randomUUID, timingSafeEqual } from "node:crypto";
import { generateKeyPair, exportJWK, importJWK, SignJWT, jwtVerify, createLocalJWKSet } from "jose";

const ISSUER = process.env.ISSUER ?? "http://idp:8080";
const PORT = Number(process.env.PORT ?? 8080);
const KEY_FILE = process.env.KEY_FILE ?? "/keys/signing-key.json";

const GRANT_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const TOKEN_TYPE_ACCESS = "urn:ietf:params:oauth:token-type:access_token";
const TOKEN_TYPE_JWT = "urn:ietf:params:oauth:token-type:jwt";
const ACCEPTED_TOKEN_TYPES = new Set([TOKEN_TYPE_ACCESS, TOKEN_TYPE_JWT]);

const USERS = {
  alice: {
    password: process.env.ALICE_PASSWORD,
    sub: "user:alice",
    scopes: ["files:read", "inventory:read"],
    mayAct: "agent:research-assistant",
  },
};

const CLIENTS = {
  "agent:research-assistant": { secret: process.env.RESEARCH_AGENT_SECRET, directAudiences: ["mcp-server"] },
  "agent:rogue": { secret: process.env.ROGUE_AGENT_SECRET, directAudiences: ["mcp-server"] },
  "svc:mcp-server": { secret: process.env.MCP_SERVER_SECRET, directAudiences: [] },
};

// Delegation policy: which workload may act for whom, toward which audience, under what scope ceiling.
// hop=user      -> first hop: actor exchanges an end-user token (requires the user's may_act consent).
// hop=delegated -> re-delegation: actor exchanges a token that was issued *to it*, producing a nested act chain.
const DELEGATION = {
  "agent:research-assistant": { hop: "user", audiences: ["mcp-server"], scopes: ["files:read", "inventory:read"], ttl: 300 },
  "agent:rogue": { hop: "user", audiences: ["mcp-server"], scopes: ["files:read", "inventory:read"], ttl: 300 },
  "svc:mcp-server": { hop: "delegated", acceptsTokensFor: "mcp-server", audiences: ["vault"], scopes: ["inventory:read"], ttl: 60 },
};

for (const [name, value] of Object.entries({
  ALICE_PASSWORD: USERS.alice.password,
  ...Object.fromEntries(Object.entries(CLIENTS).map(([id, c]) => [`secret for ${id}`, c.secret])),
})) {
  if (!value) {
    console.error(`missing ${name}; did you copy .env.example to .env?`);
    process.exit(1);
  }
}

const SIGNING_ALG = "ES384";

async function loadSigningKey() {
  let jwk = fs.existsSync(KEY_FILE) ? JSON.parse(fs.readFileSync(KEY_FILE, "utf8")) : null;
  // A key persisted under a previous algorithm (e.g. RS256) is replaced rather than reused.
  if (jwk?.alg !== SIGNING_ALG) {
    const { privateKey } = await generateKeyPair(SIGNING_ALG, { extractable: true });
    jwk = { ...(await exportJWK(privateKey)), kid: randomUUID(), alg: SIGNING_ALG, use: "sig" };
    fs.mkdirSync(path.dirname(KEY_FILE), { recursive: true });
    fs.writeFileSync(KEY_FILE, JSON.stringify(jwk), { mode: 0o600 });
  }
  const { kty, crv, x, y, kid, alg, use } = jwk;
  return { privateKey: await importJWK(jwk, SIGNING_ALG), publicJwk: { kty, crv, x, y, kid, alg, use } };
}

const { privateKey, publicJwk } = await loadSigningKey();
const localJwks = createLocalJWKSet({ keys: [publicJwk] });

class OAuthError extends Error {
  constructor(status, code, description) {
    super(description);
    this.status = status;
    this.code = code;
  }
}

function audit(event, fields = {}) {
  console.log(JSON.stringify({ ts: new Date().toISOString(), service: "idp", audit: true, event, ...fields }));
}

function secretMatches(expected, given) {
  if (!expected || typeof given !== "string") return false;
  const a = Buffer.from(expected);
  const b = Buffer.from(given);
  return a.length === b.length && timingSafeEqual(a, b);
}

const nowSec = () => Math.floor(Date.now() / 1000);
const scopesOf = (s) => (typeof s === "string" ? s.split(" ").filter(Boolean) : []);

async function mint(claims, exp) {
  const iat = nowSec();
  const jti = randomUUID();
  const token = await new SignJWT(claims)
    .setProtectedHeader({ alg: SIGNING_ALG, kid: publicJwk.kid, typ: "JWT" })
    .setIssuer(ISSUER)
    .setIssuedAt(iat)
    .setNotBefore(iat)
    .setExpirationTime(exp)
    .setJti(jti)
    .sign(privateKey);
  return { token, jti, expiresIn: exp - iat };
}

async function verifyOrReject(token, label) {
  try {
    const { payload } = await jwtVerify(token, localJwks, { issuer: ISSUER, algorithms: [SIGNING_ALG] });
    return payload;
  } catch (e) {
    throw new OAuthError(400, "invalid_grant", `${label} rejected: ${e.code ?? e.message}`);
  }
}

function authenticateClient(id, secret) {
  const client = CLIENTS[id];
  if (!client || !secretMatches(client.secret, secret)) {
    throw new OAuthError(401, "invalid_client", "client authentication failed");
  }
  return client;
}

// Stand-in for an authorization-code + PKCE login: the user authenticates and the
// resulting token records which agent they consent to delegate to (may_act).
async function passwordGrant(body, ctx) {
  ctx.username = body.username;
  const user = USERS[body.username];
  if (!user || !secretMatches(user.password, body.password)) {
    throw new OAuthError(400, "invalid_grant", "bad username or password");
  }
  const requested = body.scope ? scopesOf(body.scope) : user.scopes;
  const notEntitled = requested.filter((s) => !user.scopes.includes(s));
  if (notEntitled.length) throw new OAuthError(400, "invalid_scope", `user not entitled to: ${notEntitled.join(" ")}`);
  const claims = { sub: user.sub, aud: ISSUER, scope: requested.join(" "), token_use: "user", may_act: { sub: user.mayAct } };
  return { claims, minted: await mint(claims, nowSec() + 900) };
}

async function clientCredentials(body, ctx) {
  ctx.client_id = body.client_id;
  const client = authenticateClient(body.client_id, body.client_secret);
  const aud = body.audience ?? ISSUER;
  if (aud !== ISSUER && !client.directAudiences.includes(aud)) {
    throw new OAuthError(400, "invalid_target", `${body.client_id} may not request audience '${aud}'`);
  }
  const claims = { sub: body.client_id, aud, client_id: body.client_id, token_use: "client", scope: "" };
  return { claims, minted: await mint(claims, nowSec() + 300) };
}

// RFC 8693 token exchange producing a composite (subject + actor) token.
async function tokenExchange(body, ctx) {
  const { subject_token, subject_token_type, actor_token, actor_token_type, audience, scope } = body;
  ctx.requested_audience = audience;
  ctx.requested_scope = scope;
  if (!subject_token || !actor_token) {
    throw new OAuthError(400, "invalid_request",
      "subject_token and actor_token are both required: this IdP issues delegation tokens, never impersonation tokens");
  }
  if (!ACCEPTED_TOKEN_TYPES.has(subject_token_type) || !ACCEPTED_TOKEN_TYPES.has(actor_token_type)) {
    throw new OAuthError(400, "invalid_request", "unsupported subject_token_type or actor_token_type");
  }

  const subject = await verifyOrReject(subject_token, "subject_token");
  const actor = await verifyOrReject(actor_token, "actor_token");
  ctx.subject = subject.sub;
  ctx.actor = actor.sub;

  if (actor.token_use !== "client") {
    throw new OAuthError(400, "invalid_grant", "actor_token must be a client credential issued to the acting workload");
  }
  const policy = DELEGATION[actor.sub];
  if (!policy) throw new OAuthError(400, "unauthorized_client", `${actor.sub} is not permitted to act on behalf of anyone`);
  if (!policy.audiences.includes(audience)) {
    throw new OAuthError(400, "invalid_target", `${actor.sub} may not obtain tokens for audience '${audience}'`);
  }

  if (policy.hop === "user") {
    if (subject.token_use !== "user") throw new OAuthError(400, "invalid_grant", `${actor.sub} may only exchange end-user tokens`);
    if (subject.may_act?.sub !== actor.sub) {
      throw new OAuthError(400, "invalid_grant", `${subject.sub} has not authorized ${actor.sub} to act on their behalf (may_act)`);
    }
  } else {
    if (!subject.act) throw new OAuthError(400, "invalid_grant", `${actor.sub} may only re-delegate tokens that already carry an act claim`);
    const subjectAud = [].concat(subject.aud ?? []);
    if (!subjectAud.includes(policy.acceptsTokensFor)) {
      throw new OAuthError(400, "invalid_grant", `subject_token was not issued to ${actor.sub} (aud=${subjectAud.join(",")})`);
    }
  }

  const held = scopesOf(subject.scope);
  const requested = scope ? scopesOf(scope) : held.filter((s) => policy.scopes.includes(s));
  const notDelegable = requested.filter((s) => !held.includes(s) || !policy.scopes.includes(s));
  if (!requested.length || notDelegable.length) {
    throw new OAuthError(400, "invalid_scope", notDelegable.length ? `scope not delegable: ${notDelegable.join(" ")}` : "no delegable scopes");
  }

  const act = subject.act ? { sub: actor.sub, act: subject.act } : { sub: actor.sub };
  const claims = {
    sub: subject.sub,
    aud: audience,
    scope: requested.join(" "),
    act,
    token_use: "delegated",
    client_id: actor.sub,
    subject_jti: subject.jti,
  };
  return { claims, minted: await mint(claims, Math.min(subject.exp, nowSec() + policy.ttl)) };
}

const GRANTS = {
  password: passwordGrant,
  client_credentials: clientCredentials,
  [GRANT_TOKEN_EXCHANGE]: tokenExchange,
};

const app = express();
app.disable("x-powered-by");
app.use(express.urlencoded({ extended: false }));

app.get("/healthz", (_req, res) => res.json({ ok: true }));

app.get("/.well-known/openid-configuration", (_req, res) =>
  res.json({
    issuer: ISSUER,
    token_endpoint: `${ISSUER}/token`,
    jwks_uri: `${ISSUER}/.well-known/jwks.json`,
    grant_types_supported: Object.keys(GRANTS),
    token_endpoint_auth_methods_supported: ["client_secret_post"],
    id_token_signing_alg_values_supported: [SIGNING_ALG],
  }));

app.get("/.well-known/jwks.json", (_req, res) => res.json({ keys: [publicJwk] }));

app.post("/token", async (req, res) => {
  const body = req.body ?? {};
  const ctx = { grant: body.grant_type, trace_id: req.get("x-trace-id") ?? null };
  res.set("Cache-Control", "no-store");
  try {
    const handler = GRANTS[body.grant_type];
    if (!handler) throw new OAuthError(400, "unsupported_grant_type", `unsupported grant_type: ${body.grant_type}`);
    const { claims, minted } = await handler(body, ctx);
    audit("token.issued", {
      ...ctx,
      decision: "allow",
      sub: claims.sub,
      aud: claims.aud,
      scope: claims.scope,
      act: claims.act,
      may_act: claims.may_act,
      jti: minted.jti,
      expires_in: minted.expiresIn,
    });
    res.json({
      access_token: minted.token,
      token_type: "Bearer",
      expires_in: minted.expiresIn,
      scope: claims.scope,
      ...(body.grant_type === GRANT_TOKEN_EXCHANGE ? { issued_token_type: TOKEN_TYPE_ACCESS } : {}),
    });
  } catch (err) {
    if (!(err instanceof OAuthError)) {
      console.error(err);
      err = new OAuthError(500, "server_error", "internal error");
    }
    audit("token.denied", { ...ctx, decision: "deny", error: err.code, reason: err.message });
    res.status(err.status).json({ error: err.code, error_description: err.message });
  }
});

app.listen(PORT, () => console.log(`idp listening on :${PORT} issuer=${ISSUER} kid=${publicJwk.kid}`));
