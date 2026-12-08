// Connettore MCP "xBloom" per Claude: le ricette di un account xBloom (elenco, lettura, creazione,
// modifica, cancellazione), i link di condivisione e la community delle ricette.
// Accesso OAuth con una password unica (ACCESS_PASSWORD), token consegnato solo a claude.ai / claude.com.
// Le credenziali xBloom sono segreti del Worker: XBLOOM_EMAIL, XBLOOM_PASSWORD.
// Il token di sessione xBloom resta in KV e si rinnova da solo.
// Non comanda la macchina: l'estrazione parte dall'app o dalla macchina, via Bluetooth.
import { OAuthProvider, AuthorizationError, CimdFetchError, insufficientScope } from "@cloudflare/workers-oauth-provider";
import { rpc } from "./tools.js";

const SCOPE = "xbloom:recipes";
const ALLOWED_REDIRECT_HOSTS = ["claude.ai", "claude.com"];


const mcpHandler = {
  async fetch(request, env, ctx) {
    if (!ctx.auth?.scope?.includes(SCOPE)) return insufficientScope(ctx.auth, [SCOPE]);
    if (request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "POST" } });
    let payload;
    try {
      payload = await request.json();
    } catch {
      return Response.json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, { status: 400 });
    }
    const headers = { "Cache-Control": "no-store" };
    if (Array.isArray(payload)) {
      const out = [];
      for (const m of payload) {
        const r = await rpc(m, env);
        if (r) out.push(r);
      }
      return out.length ? Response.json(out, { headers }) : new Response(null, { status: 202, headers });
    }
    const r = await rpc(payload, env);
    return r ? Response.json(r, { headers }) : new Response(null, { status: 202, headers });
  }
};

// ---------------------------------------------------------------- pagina di accesso
const esc = (v) => String(v).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
function respond(status, title, inner, extraHeaders) {
  const headers = new Headers(extraHeaders || {});
  headers.set("Content-Type", "text/html; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("X-Robots-Tag", "noindex");
  headers.set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://claude.ai https://claude.com; frame-ancestors 'none'; base-uri 'none'");
  const html = `<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<style>body{font:16px/1.5 system-ui,sans-serif;background:#0b0b0c;color:#f2f2ee;margin:0;padding:24px}main{max-width:420px;margin:8vh auto}h1{font-size:22px}p{color:#c9c9c4}
input[type=password]{width:100%;box-sizing:border-box;padding:12px;font-size:16px;background:#17181c;color:#fff;border:1px solid #444;margin:8px 0 16px}
button{padding:12px 18px;font-size:15px;border:1px solid #666;background:#17181c;color:#fff;cursor:pointer;margin-right:8px}button.go{background:#b5793b;border-color:#b5793b}
.err{color:#ff8a98}</style></head><body><main>${inner}</main></body></html>`;
  return new Response(html, { status, headers });
}
function form(handle, intro, error) {
  return `<h1>xBloom - accesso</h1>${intro}${error ? `<p class="err">${esc(error)}</p>` : ""}
<form method="post" action="/authorize" autocomplete="off">
<input type="hidden" name="handle" value="${esc(handle)}">
<label for="pw">Password di accesso</label>
<input id="pw" type="password" name="password" required autofocus autocomplete="current-password">
<button class="go" name="decision" value="approve">Consenti</button><button name="decision" value="deny" formnovalidate>Nega</button>
</form>`;
}
async function sha256(s) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
}
async function passwordOk(given, env) {
  const real = env.ACCESS_PASSWORD;
  if (!real || real.length < 12) return false; // fallisce chiuso: senza password vera non entra nessuno
  const [a, b] = await Promise.all([sha256(given), sha256(real)]);
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
const LOCK_KEY = "xb:access-failures";
async function lockState(env) {
  return (await env.OAUTH_KV.get(LOCK_KEY, "json")) || { count: 0, until: 0 };
}
async function recordFailure(env) {
  const s = await lockState(env);
  s.count = (s.count || 0) + 1;
  if (s.count >= 5) {
    s.until = Date.now() + 15 * 60 * 1000;
    s.count = 0;
  }
  await env.OAUTH_KV.put(LOCK_KEY, JSON.stringify(s), { expirationTtl: 3600 });
}
async function authorize(request, env) {
  const oauth = env.OAUTH_PROVIDER;
  try {
    if (request.method === "GET") {
      const authRequest = await oauth.parseAuthRequest(request);
      const details = await oauth.describeConsent(authRequest);
      if (details.redirectIsLoopback || !ALLOWED_REDIRECT_HOSTS.includes(details.redirectHost)) {
        return respond(403, "Accesso negato", `<h1>Accesso negato</h1><p>Questo servizio si collega solo a Claude. Destinazione richiesta: <strong>${esc(details.redirectHost)}</strong>.</p>`);
      }
      const consent = await oauth.beginConsent(authRequest);
      const intro = `<p><strong>${esc(details.clientName)}</strong> chiede di leggere e modificare le ricette del tuo account xBloom. L'accesso verra' consegnato a <strong>${esc(details.redirectHost)}</strong>.</p>`;
      return respond(200, "xBloom - accesso", form(consent.handle, intro), consent.headers);
    }
    if (request.method === "POST") {
      const data = await request.formData();
      const handle = String(data.get("handle") || "");
      if (data.get("decision") !== "approve") {
        const denied = await oauth.denyConsent(request, handle);
        return new Response(null, { status: 302, headers: denied.headers });
      }
      const lock = await lockState(env);
      if (lock.until && lock.until > Date.now()) {
        return respond(429, "Accesso bloccato", "<h1>Accesso bloccato</h1><p>Troppi tentativi sbagliati. Riprova tra 15 minuti, ripartendo da Claude.</p>");
      }
      if (!(await passwordOk(String(data.get("password") || ""), env))) {
        await recordFailure(env);
        return respond(401, "xBloom - accesso", form(handle, "", "Password sbagliata. Dopo 5 errori l'accesso si blocca per 15 minuti."));
      }
      const approved = await oauth.approveConsent(request, handle, { scope: [SCOPE] });
      const { redirectTo } = await oauth.completeAuthorization({
        request: approved.request,
        userId: "owner",
        metadata: { label: "xBloom" },
        scope: [SCOPE],
        props: { user: "owner" }
      });
      await env.OAUTH_KV.delete(LOCK_KEY);
      approved.headers.set("Location", redirectTo);
      return new Response(null, { status: 302, headers: approved.headers });
    }
    return new Response(null, { status: 405, headers: { Allow: "GET, POST" } });
  } catch (error) {
    if (error instanceof AuthorizationError && error.redirectTo) return Response.redirect(error.redirectTo, 302);
    if (error instanceof AuthorizationError || error instanceof CimdFetchError) {
      const message = error instanceof AuthorizationError ? error.description : "Non e' stato possibile verificare l'applicazione che chiede l'accesso.";
      return respond(400, "Richiesta non valida", `<h1>Richiesta non valida</h1><p>${esc(message || "La pagina e' scaduta o e' gia' stata usata.")}</p><p>Riparti da Claude.</p>`);
    }
    throw error;
  }
}
const defaultHandler = {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (pathname === "/authorize") return authorize(request, env);
    if (pathname === "/") return new Response("xBloom connector. Accesso riservato.\n", { headers: { "Content-Type": "text/plain; charset=utf-8", "X-Robots-Tag": "noindex" } });
    return new Response("Not found\n", { status: 404 });
  }
};

// L'indirizzo pubblico arriva da BASE_URL (wrangler.toml). Se manca, vale l'indirizzo
// workers.dev da cui arriva la richiesta (Cloudflare instrada solo il suo nome, non uno a caso).
const providers = new Map();
function baseFor(env, request) {
  const set = String(env.BASE_URL || "").replace(/\/+$/, "");
  if (set) return /^https?:\/\/[a-z0-9.-]+(:\d+)?$/i.test(set) ? set : null;
  const u = new URL(request.url);
  return u.protocol === "https:" && u.hostname.endsWith(".workers.dev") ? u.origin : null;
}
function providerFor(base) {
  if (!providers.has(base)) {
    providers.set(base, new OAuthProvider({
      apiRoute: "/mcp",
      apiHandler: mcpHandler,
      defaultHandler,
      authorizeEndpoint: "/authorize",
      tokenEndpoint: "/oauth/token",
      clientRegistrationEndpoint: "/oauth/register",
      scopesSupported: [SCOPE],
      requiredScopes: [SCOPE],
      resourceMetadata: {
        resource: `${base}/mcp`,
        authorization_servers: [base],
        bearer_methods_supported: ["header"],
        resource_name: "xBloom"
      },
      clientIdMetadataDocumentEnabled: true,
      accessTokenTTL: 3600,
      refreshTokenTTL: 90 * 24 * 3600,
      refreshTokenIdleTTL: 90 * 24 * 3600
    }));
  }
  return providers.get(base);
}
export default {
  fetch(request, env, ctx) {
    const base = baseFor(env, request);
    if (!base) return new Response("Servizio non configurato: BASE_URL mancante.\n", { status: 503 });
    return providerFor(base).fetch(request, env, ctx);
  }
};

