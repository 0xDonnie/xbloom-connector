// Prova completa del flusso OAuth + MCP contro "wrangler dev" in locale (porta 8787).
// Uso: npx wrangler dev, poi node test/oauth-e2e.mjs  (con ACCESS_PASSWORD in .dev.vars)
import { createHash, randomBytes } from "node:crypto";
import assert from "node:assert/strict";

const BASE = process.env.BASE || "http://localhost:8787";
const PASSWORD = process.env.ACCESS_PASSWORD || "prova-password-lunga";
const REDIRECT = "https://claude.ai/api/mcp/auth_callback";

const meta = await (await fetch(`${BASE}/.well-known/oauth-authorization-server`)).json();
console.log("metadata ok:", meta.authorization_endpoint, meta.scopes_supported);
const prm = await fetch(`${BASE}/.well-known/oauth-protected-resource/mcp`);
console.log("protected resource:", prm.status, (await prm.json()).resource);

const unauth = await fetch(`${BASE}/mcp`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
assert.equal(unauth.status, 401);
console.log("senza token: 401", unauth.headers.get("www-authenticate")?.slice(0, 60));

const reg = await (await fetch(`${BASE}/oauth/register`, {
  method: "POST", headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ client_name: "Claude", redirect_uris: [REDIRECT], token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"] })
})).json();
assert.ok(reg.client_id);

const verifier = randomBytes(32).toString("base64url");
const challenge = createHash("sha256").update(verifier).digest("base64url");
const authUrl = new URL(`${BASE}/authorize`);
Object.entries({ response_type: "code", client_id: reg.client_id, redirect_uri: REDIRECT, scope: "xbloom:recipes", state: "st1", code_challenge: challenge, code_challenge_method: "S256", resource: `${BASE}/mcp` })
  .forEach(([k, v]) => authUrl.searchParams.set(k, v));

// redirect verso un host non ammesso -> 403 (serve un altro client)
const reg2 = await (await fetch(`${BASE}/oauth/register`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_name: "Evil", redirect_uris: ["https://evil.example/cb"], token_endpoint_auth_method: "none" }) })).json();
const evil = new URL(authUrl); evil.searchParams.set("client_id", reg2.client_id); evil.searchParams.set("redirect_uri", "https://evil.example/cb");
assert.equal((await fetch(evil)).status, 403);
console.log("redirect estraneo: 403");

const page = await fetch(authUrl);
const html = await page.text();
assert.equal(page.status, 200, html);
const cookie = (page.headers.getSetCookie?.() || []).map((c) => c.split(";")[0]).join("; ");
const handle = html.match(/name="handle" value="([^"]+)"/)[1].replace(/&#(\d+);/g, (_, c) => String.fromCharCode(c));
assert.match(html, /chiede di leggere e modificare le ricette/);

const post = (password) => fetch(`${BASE}/authorize`, {
  method: "POST", redirect: "manual",
  headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie, Origin: BASE },
  body: new URLSearchParams({ handle, password, decision: "approve" })
});
const wrong = await post("sbagliata");
assert.equal(wrong.status, 401);
console.log("password sbagliata: 401");
const ok = await post(PASSWORD);
assert.equal(ok.status, 302, await ok.text());
const loc = new URL(ok.headers.get("location"));
assert.equal(loc.origin + loc.pathname, REDIRECT);
assert.equal(loc.searchParams.get("state"), "st1");
console.log("password giusta: redirect a claude.ai con code");

const tok = await (await fetch(`${BASE}/oauth/token`, {
  method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams({ grant_type: "authorization_code", code: loc.searchParams.get("code"), redirect_uri: REDIRECT, client_id: reg.client_id, code_verifier: verifier, resource: `${BASE}/mcp` })
})).json();
assert.ok(tok.access_token, JSON.stringify(tok));
console.log("token ottenuto, scope:", tok.scope, "refresh:", !!tok.refresh_token);

const mcp = async (body) => {
  const r = await fetch(`${BASE}/mcp`, { method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${tok.access_token}` }, body: JSON.stringify(body) });
  return r.status === 202 ? null : r.json();
};
const init = await mcp({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } } });
console.log("initialize:", init.result.serverInfo.title, init.result.protocolVersion);
assert.equal(await mcp({ jsonrpc: "2.0", method: "notifications/initialized" }), null);
const list = await mcp({ jsonrpc: "2.0", id: 2, method: "tools/list" });
console.log("strumenti:", list.result.tools.map((t) => t.name).join(", "));
const call = await mcp({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "list_recipes", arguments: {} } });
console.log("list_recipes (rete xBloom bloccata qui):", call.result.isError, "-", call.result.content[0].text);
const val = await mcp({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "create_recipe", arguments: { name: "x", cup: "omni", dose_g: 15, ratio: 16, grind_size: 40, pours: [{ volume_ml: 100, temperature_c: 93 }] } } });
console.log("validazione nel Worker:", val.result.content[0].text.split("\n")[1]);
console.log("TUTTO OK");
