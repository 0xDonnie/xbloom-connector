// Client per l'account cloud xBloom, scritto per Cloudflare Workers.
// Protocollo ricavato dalla libreria open source xbloom-py 0.6.1 (cloud.py, client.py,
// community.py, spec.py, recipe_validate.py), che lo ha verificato su account reali.
//
//  * client-api.xbloom.com: login in chiaro (tMemberLogin.thtml), poi gli endpoint tu*.tuhtml
//    vogliono tutto il corpo JSON cifrato RSA PKCS#1 v1.5 con la chiave pubblica delle app,
//    a blocchi da 117 byte, concatenati e in base64, spediti come stringa JSON.
//    memberId e token viaggiano dentro il corpo cifrato.
//  * RecipeDetail.html: lettura di una ricetta da un link di condivisione, senza login.
//  * collective-api.xbloom.com: la community delle ricette, sola lettura, senza login.

export const API_BASE = "https://client-api.xbloom.com";
export const HUB_BASE = "https://collective-api.xbloom.com";
export const XBLOOM_RSA_KEY_B64 =
  "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC4LF40GZ72SdhMyl765K/i4nY5CPcHz2Q1IKWKZ9S79xmK7G8pUhbVf4EZLvnNF1+9IvOFQUKV5Z7ZNNviqSpnql9tAT+8+J/He0R7pcirvVSxgdr2i9V/C/gmqAEZ5qVTzRnd3uWdFoKzPdEBxP0IporJ1VBbCv90yBSOhVxO+QIDAQAB";

const ENVELOPE = { interfaceVersion: 20240918, skey: "testskey", clientType: 2, phoneType: "Android", languageType: 0 };
const HEADERS = {
  "Content-Type": "application/json",
  Referer: "https://share-h5.xbloom.com/",
  "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)"
};
const EXPIRED_CODES = new Set([10001, 20003]);
const TIMEOUT_MS = 15000;
const SESSION_KEY = "xb:session";
const LOGIN_FAIL_KEY = "xb:login-blocked";

export class XBloomError extends Error {}
class ExpiredError extends XBloomError {}

// ---------------------------------------------------------------- JSON come Python
// json.dumps di Python (ensure_ascii) scrive i caratteri non ASCII come \uXXXX. Lo facciamo
// anche noi: cosi' i blocchi da 117 byte non tagliano mai a meta' un carattere accentato.
export function asciiJson(value) {
  return JSON.stringify(value).replace(/[\u0080-￿]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

// ---------------------------------------------------------------- RSA PKCS#1 v1.5
// WebCrypto non cifra in PKCS#1 v1.5 (solo OAEP): leggiamo n ed e dalla chiave e facciamo
// l'esponenziazione modulare con BigInt. Il padding e' quello standard di tipo 2.
const b64ToBytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
const b64urlToBigInt = (s) => {
  const bytes = b64ToBytes(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "="));
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
};
function bytesToB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function modPow(base, exp, mod) {
  let r = 1n;
  base %= mod;
  while (exp > 0n) {
    if (exp & 1n) r = (r * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return r;
}
const keyCache = new Map();
async function rsaKey(spkiB64) {
  if (!keyCache.has(spkiB64)) {
    keyCache.set(spkiB64, (async () => {
      const key = await crypto.subtle.importKey("spki", b64ToBytes(spkiB64), { name: "RSA-OAEP", hash: "SHA-256" }, true, ["encrypt"]);
      const jwk = await crypto.subtle.exportKey("jwk", key);
      const n = b64urlToBigInt(jwk.n);
      return { n, e: b64urlToBigInt(jwk.e), k: Math.ceil(n.toString(16).length / 2) };
    })());
  }
  return keyCache.get(spkiB64);
}
function encryptBlock(msg, { n, e, k }) {
  const psLen = k - 3 - msg.length;
  if (psLen < 8) throw new XBloomError("blocco RSA troppo lungo");
  const ps = new Uint8Array(psLen);
  crypto.getRandomValues(ps);
  for (let i = 0; i < psLen; i++) {
    while (ps[i] === 0) ps[i] = crypto.getRandomValues(new Uint8Array(1))[0];
  }
  let m = 0n;
  for (const b of [0, 2, ...ps, 0, ...msg]) m = (m << 8n) | BigInt(b);
  let c = modPow(m, e, n);
  const out = new Uint8Array(k);
  for (let i = k - 1; i >= 0; i--) {
    out[i] = Number(c & 0xffn);
    c >>= 8n;
  }
  return out;
}
// Solo per i test: cifra con una chiave di prova di cui si ha la privata.
let activeKey = XBLOOM_RSA_KEY_B64;
export const _useKeyForTests = (k) => { activeKey = k || XBLOOM_RSA_KEY_B64; };
export async function rsaEncryptPayload(payload, spkiB64 = activeKey) {
  const key = await rsaKey(spkiB64);
  const plain = new TextEncoder().encode(asciiJson(payload));
  const chunk = key.k - 11;
  const blocks = new Uint8Array(Math.ceil(plain.length / chunk) * key.k);
  for (let i = 0, j = 0; i < plain.length; i += chunk, j += key.k) {
    blocks.set(encryptBlock(plain.subarray(i, i + chunk), key), j);
  }
  return bytesToB64(blocks);
}

// ---------------------------------------------------------------- regole della macchina
// Da spec.py / recipe_validate.py di xbloom-py.
export const CUPS = { xpod: 1, omni: 2, other: 3, tea: 4 };
const CUP_NAMES = { 1: "xpod", 2: "omni", 3: "other", 4: "tea" };
const CUP_DOSE = { 1: [15, 15], 2: [5, 18], 3: [5, 25], 4: [1, 5] };
export const PATTERNS = { centered: 1, spiral: 2, circular: 3 };
const PATTERN_NAMES = { 1: "centered", 2: "spiral", 3: "circular" };
const RANGES = {
  ratio: [5, 25], grind_size: [1, 80], rpm: [60, 120], pour_count: [1, 9],
  volume_ml: [0, 240], temperature_c: [20, 98], flow_rate: [3.0, 3.5], pause_s: [0, 59],
  bypass_volume_ml: [5, 100], bypass_temp_c: [20, 98]
};
const isNum = (v) => typeof v === "number" && Number.isFinite(v);
const inRange = (v, [lo, hi]) => isNum(v) && v >= lo && v <= hi;
const onStep = (v, step) => Math.abs(v / step - Math.round(v / step)) < 1e-9;
const round1 = (v) => Math.round(v * 10) / 10;

// Ricetta "pulita" (quella che vede Claude) -> lista di errori in italiano. Vuota = valida.
export function validateRecipe(r) {
  const errs = [];
  if (typeof r.name !== "string" || !r.name.trim()) errs.push("name: il nome e' obbligatorio");
  else if (r.name.trim().length > 60) errs.push("name: massimo 60 caratteri");
  const cup = CUPS[r.cup];
  if (!cup) errs.push(`cup: deve essere uno di ${Object.keys(CUPS).join(", ")}`);
  const dr = CUP_DOSE[cup] || [1, 25];
  if (!inRange(r.dose_g, dr) || !onStep(r.dose_g, 0.5)) errs.push(`dose_g: per la tazza "${r.cup}" va da ${dr[0]} a ${dr[1]} g, a passi di 0,5`);
  if (!inRange(r.ratio, RANGES.ratio) || !onStep(r.ratio, 0.5)) errs.push("ratio: e' il denominatore di 1:N, da 5 a 25 a passi di 0,5 (es. 16 per 1:16)");
  if (!inRange(r.grind_size, RANGES.grind_size) || !Number.isInteger(r.grind_size)) errs.push("grind_size: intero da 1 a 80");
  if (!inRange(r.rpm, RANGES.rpm) || r.rpm % 10 !== 0) errs.push("rpm: da 60 a 120 a passi di 10");
  const pours = Array.isArray(r.pours) ? r.pours : [];
  if (!inRange(pours.length, RANGES.pour_count)) errs.push("pours: da 1 a 9 versate");
  pours.forEach((p, i) => {
    const at = `pours[${i}]`;
    if (!p || typeof p !== "object") return errs.push(`${at}: deve essere un oggetto`);
    if (!inRange(p.volume_ml, RANGES.volume_ml) || p.volume_ml <= 0) errs.push(`${at}.volume_ml: da 1 a 240 ml`);
    if (!inRange(p.temperature_c, RANGES.temperature_c) || !Number.isInteger(p.temperature_c)) errs.push(`${at}.temperature_c: intero da 20 (RT) a 98 (BP)`);
    if (!inRange(p.flow_rate, RANGES.flow_rate)) errs.push(`${at}.flow_rate: da 3.0 a 3.5`);
    if (!inRange(p.pause_s, RANGES.pause_s) || !Number.isInteger(p.pause_s)) errs.push(`${at}.pause_s: intero da 0 a 59 secondi`);
    if (!PATTERNS[p.pattern]) errs.push(`${at}.pattern: centered, spiral o circular`);
    if (typeof p.agitate_before !== "boolean" || typeof p.agitate_after !== "boolean") errs.push(`${at}: agitate_before e agitate_after devono essere true/false`);
    if (typeof p.name !== "string" || !p.name.trim() || p.name.length > 30) errs.push(`${at}.name: da 1 a 30 caratteri`);
  });
  if (isNum(r.dose_g) && isNum(r.ratio) && pours.length && pours.every((p) => p && isNum(p.volume_ml))) {
    const expected = round1(r.dose_g * r.ratio);
    const actual = round1(pours.reduce((s, p) => s + p.volume_ml, 0));
    if (Math.abs(actual - expected) > 0.5) errs.push(`pours: la somma delle versate deve fare dose x ratio = ${expected} ml, adesso fa ${actual} ml`);
  }
  if (r.bypass != null) {
    if (typeof r.bypass !== "object") errs.push("bypass: oggetto {volume_ml, temperature_c} oppure null");
    else {
      if (!inRange(r.bypass.volume_ml, RANGES.bypass_volume_ml)) errs.push("bypass.volume_ml: da 5 a 100 ml");
      if (!inRange(r.bypass.temperature_c, RANGES.bypass_temp_c) || !Number.isInteger(r.bypass.temperature_c)) errs.push("bypass.temperature_c: intero da 20 a 98");
    }
  }
  if (r.color != null && !/^#[0-9A-Fa-f]{6}$/.test(r.color)) errs.push("color: formato #RRGGBB");
  return errs;
}

// Completa i campi facoltativi delle versate con i valori predefiniti dell'app.
export function withPourDefaults(pours) {
  return (Array.isArray(pours) ? pours : []).map((p, i) => ({
    name: p?.name ?? (i === 0 ? "Bloom" : `Pour ${i + 1}`),
    volume_ml: p?.volume_ml,
    temperature_c: p?.temperature_c,
    pattern: p?.pattern ?? "spiral",
    flow_rate: p?.flow_rate ?? 3.0,
    pause_s: p?.pause_s ?? 0,
    agitate_before: p?.agitate_before ?? false,
    agitate_after: p?.agitate_after ?? false
  }));
}

// ---------------------------------------------------------------- conversioni
const num = (v, d = 0) => (v === null || v === undefined || v === "" || !Number.isFinite(Number(v)) ? d : Number(v));
export const repairName = (s) => String(s ?? "").replace(/Â /g, " ").replace(/Â /g, " ").split(/\s+/).filter(Boolean).join(" ");
// Testo scritto da terzi (community, link): una riga stampabile e corta.
export const cleanText = (s, max = 200) => String(s ?? "").replace(/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩]/g, " ").replace(/\s+/g, " ").trim().slice(0, max);

// Ratio: grandWater e' il denominatore di 1:N; valori > 25 sono acqua totale (vecchie ricette).
function ratioOf(raw) {
  const water = num(raw.grandWater);
  const dose = num(raw.dose);
  if (water <= 0) return 16;
  if (water <= 25 || dose <= 0) return round1(water);
  return round1(water / dose);
}

// Ricetta grezza dal server -> forma interna (conserva i campi che servono per riscriverla).
export function parseRecipe(raw) {
  if (!raw || typeof raw !== "object" || raw.tableId == null) return null;
  const pours = (Array.isArray(raw.pourList) ? raw.pourList : []).map((p) => ({
    name: repairName(p.theName) || "Pour",
    volume_ml: num(p.volume),
    temperature_c: Math.round(num(p.temperature, 92)),
    pattern: PATTERN_NAMES[num(p.pattern, 2)] || "spiral",
    flow_rate: num(p.flowRate, 3.0),
    pause_s: Math.round(num(p.pausing)),
    agitate_before: num(p.isEnableVibrationBefore, 2) === 1,
    agitate_after: num(p.isEnableVibrationAfter, 2) === 1
  }));
  const bypassOn = num(raw.isEnableBypassWater, 2) === 1;
  const r = {
    id: String(raw.tableId),
    name: repairName(raw.theName),
    cup: CUP_NAMES[num(raw.cupType, 2)] || "other",
    dose_g: num(raw.dose),
    ratio: ratioOf(raw),
    grind_size: num(raw.grinderSize, 40),
    rpm: num(raw.rpm, 90),
    pours,
    bypass: bypassOn ? { volume_ml: num(raw.bypassVolume, 5), temperature_c: Math.round(num(raw.bypassTemp, 85)) } : null,
    color: /^#[0-9A-Fa-f]{6}$/.test(String(raw.theColor || "")) ? String(raw.theColor) : "#C9D5B8",
    share_url: String(raw.shareRecipeLink || ""),
    _keep: {
      adaptedModel: num(raw.adaptedModel, 1),
      isSetGrinderSize: num(raw.isSetGrinderSize, 1) || 1,
      theSubsetId: num(raw.theSubsetId),
      subSetType: num(raw.subSetType, 2) || 2,
      isShortcuts: num(raw.isShortcuts, 2) || 2,
      createTimeStamp: num(raw.createTimeStamp) || Date.now(),
      bypassVolume: raw.bypassVolume != null ? num(raw.bypassVolume) : null,
      bypassTemp: raw.bypassTemp != null ? num(raw.bypassTemp) : null
    }
  };
  const pod = raw.podsVo;
  if (pod && typeof pod === "object" && Object.keys(pod).length) {
    r.pod = { name: cleanText(pod.theName, 80), origin: cleanText(pod.origin, 80), process: cleanText(pod.process, 80) };
  }
  return r;
}

// Forma interna -> quello che vede Claude.
export function recipeView(r, extra = {}) {
  const v = {
    id: r.id,
    name: r.name,
    cup: r.cup,
    dose_g: r.dose_g,
    ratio: r.ratio,
    ratio_label: `1:${r.ratio}`,
    total_water_ml: round1(r.dose_g * r.ratio),
    grind_size: r.grind_size,
    rpm: r.rpm,
    pours: r.pours,
    bypass: r.bypass,
    color: r.color
  };
  if (r.pod) v.pod = r.pod;
  if (r.share_url) v.share_url = r.share_url;
  return { ...v, ...extra };
}

// Ricetta pulita (+ campi conservati) -> corpo per tuRecipeAdd / tuRecipeUpdate.
export function toCloudBody(r, keep = {}) {
  const pours = r.pours.map((p) => ({
    theName: p.name.trim(),
    volume: Number(p.volume_ml),
    temperature: Number(p.temperature_c),
    flowRate: Number(p.flow_rate),
    pattern: PATTERNS[p.pattern],
    pausing: Number(p.pause_s),
    isEnableVibrationBefore: p.agitate_before ? 1 : 2,
    isEnableVibrationAfter: p.agitate_after ? 1 : 2
  }));
  const body = {
    theName: r.name.trim(),
    dose: Number(r.dose_g),
    grandWater: Number(r.ratio),
    grinderSize: Number(r.grind_size),
    rpm: Number(r.rpm),
    cupType: CUPS[r.cup],
    adaptedModel: keep.adaptedModel ?? 1,
    isEnableBypassWater: r.bypass ? 1 : 2,
    isSetGrinderSize: keep.isSetGrinderSize ?? 1,
    theColor: r.color || "#C9D5B8",
    theSubsetId: keep.theSubsetId ?? 0,
    subSetType: keep.subSetType ?? 2,
    appPlace: [4],
    createTimeStamp: keep.createTimeStamp ?? Date.now(),
    isShortcuts: keep.isShortcuts ?? 2,
    pourDataJSONStr: asciiJson(pours)
  };
  // L'app conserva i valori del bypass anche a bypass spento: toglierli li cancellerebbe.
  if (r.bypass) {
    body.bypassVolume = Number(r.bypass.volume_ml);
    body.bypassTemp = Number(r.bypass.temperature_c);
  } else {
    if (keep.bypassVolume != null) body.bypassVolume = keep.bypassVolume;
    if (keep.bypassTemp != null) body.bypassTemp = keep.bypassTemp;
  }
  return body;
}

// ---------------------------------------------------------------- trasporto
function findCode(resp) {
  for (const k of ["code", "errorCode", "resultCode", "result", "status"]) {
    const v = resp?.[k];
    if (v !== null && v !== undefined && v !== "" && Number.isInteger(Number(v))) return Number(v);
  }
  return null;
}
function errorMessage(resp) {
  for (const k of ["msg", "message", "errorMsg", "errorMessage", "error", "reason", "tips", "info"]) {
    if (resp?.[k]) return cleanText(resp[k], 200);
  }
  return "richiesta non riuscita";
}
function checkResult(resp, action) {
  if (resp?.result === "success") return;
  if (EXPIRED_CODES.has(findCode(resp))) throw new ExpiredError(`${action}: sessione scaduta`);
  throw new XBloomError(`${action}: xBloom ha risposto "${errorMessage(resp)}"`);
}

export class XBloomClient {
  constructor({ email, password, kv, fetchImpl }) {
    this.email = email;
    this.password = password;
    this.kv = kv;
    this.fetch = fetchImpl || ((...a) => fetch(...a));
  }

  async post(url, body, headers = HEADERS) {
    let resp;
    try {
      resp = await this.fetch(url, { method: "POST", headers, body, signal: AbortSignal.timeout(TIMEOUT_MS) });
    } catch {
      throw new XBloomError("xBloom non e' raggiungibile (errore di rete o tempo scaduto).");
    }
    if (!resp.ok) throw new XBloomError(`xBloom ha risposto con HTTP ${resp.status}.`);
    const text = await resp.text();
    try {
      return JSON.parse(text);
    } catch {
      throw new XBloomError("xBloom ha mandato una risposta non leggibile.");
    }
  }

  // ---- sessione: token in KV, nuovo login solo quando serve
  async login() {
    if (!this.email || !this.password) throw new XBloomError("Servizio non configurato: mancano i segreti XBLOOM_EMAIL o XBLOOM_PASSWORD.");
    const blocked = await this.kv.get(LOGIN_FAIL_KEY);
    if (blocked) throw new XBloomError("Il login xBloom e' fallito da poco: per non bloccare l'account non riprovo per 30 minuti. Controlla XBLOOM_EMAIL e XBLOOM_PASSWORD.");
    const resp = await this.post(`${API_BASE}/tMemberLogin.thtml`, asciiJson({ ...ENVELOPE, email: this.email, password: this.password }));
    const memberId = resp?.member?.tableId;
    if (resp?.result !== "success" || memberId == null || !resp.token) {
      await this.kv.put(LOGIN_FAIL_KEY, "1", { expirationTtl: 1800 });
      throw new XBloomError(`Login xBloom non riuscito: ${errorMessage(resp)}. Per 30 minuti non riprovo.`);
    }
    const session = { memberId: Number(memberId), token: String(resp.token) };
    await this.kv.put(SESSION_KEY, JSON.stringify(session));
    return session;
  }
  async session(fresh = false) {
    if (!fresh) {
      const saved = await this.kv.get(SESSION_KEY, "json");
      if (saved?.memberId != null && saved?.token) return saved;
    }
    return this.login();
  }
  async authCall(endpoint, extra, action) {
    for (let attempt = 0; ; attempt++) {
      const s = await this.session(attempt > 0);
      const payload = { ...ENVELOPE, memberId: s.memberId, token: s.token, ...extra };
      const body = JSON.stringify(await rsaEncryptPayload(payload));
      const resp = await this.post(`${API_BASE}/${endpoint}`, body);
      try {
        checkResult(resp, action);
        return resp;
      } catch (e) {
        if (e instanceof ExpiredError && attempt === 0) {
          await this.kv.delete(SESSION_KEY);
          continue;
        }
        throw e;
      }
    }
  }

  // ---- ricette dell'account
  async listRecipes() {
    const page = { pageNumber: 1, countPerPage: 100, adaptedModel: 1 };
    const mine = await this.authCall("tuMyTeaRecipeCreated.tuhtml", page, "elenco ricette");
    const out = [];
    const seen = new Set();
    for (const raw of mine.list || []) {
      const r = parseRecipe(raw);
      if (r && !seen.has(r.id)) {
        seen.add(r.id);
        out.push({ ...r, saved_from_link: false });
      }
    }
    let sharedNote = null;
    try {
      const shared = await this.authCall("tuMyRecipeShared.tuhtml", page, "elenco ricette salvate da link");
      for (const raw of shared.list || []) {
        const r = parseRecipe(raw);
        if (r && !seen.has(r.id)) {
          seen.add(r.id);
          out.push({ ...r, saved_from_link: true });
        }
      }
    } catch (e) {
      sharedNote = "Le ricette salvate da link non sono state lette: " + e.message;
    }
    return { recipes: out, note: sharedNote };
  }
  async getRecipe(id) {
    const { recipes } = await this.listRecipes();
    return recipes.find((r) => r.id === String(id)) || null;
  }
  async createRecipe(recipe, keep) {
    const resp = await this.authCall("tuRecipeAdd.tuhtml", toCloudBody(recipe, keep), "creazione ricetta");
    return resp.tableId != null ? String(resp.tableId) : "";
  }
  async updateRecipe(id, recipe, keep) {
    await this.authCall("tuRecipeUpdate.tuhtml", { tableId: String(id), ...toCloudBody(recipe, keep) }, "modifica ricetta");
  }
  async deleteRecipe(id) {
    await this.authCall("tuRecipeDelete.tuhtml", { tableId: String(id) }, "cancellazione ricetta");
  }

  // ---- link di condivisione (senza login)
  static shareIdFromUrl(url) {
    let u;
    try {
      u = new URL(String(url).trim());
    } catch {
      return null;
    }
    if (u.protocol !== "https:" || u.hostname !== "share-h5.xbloom.com") return null;
    return u.searchParams.get("id") || null; // searchParams decodifica gia' una volta
  }
  async recipeFromShareId(shareId) {
    const resp = await this.post(
      `${API_BASE}/RecipeDetail.html`,
      asciiJson({ tableIdOfRSA: shareId, interfaceVersion: 19700101, skey: "testskey" }),
      { "Content-Type": "application/json; charset=utf-8", Accept: "*/*" }
    );
    if (resp?.result !== "success") throw new XBloomError(`Link non valido: xBloom ha risposto "${errorMessage(resp)}"`);
    const r = parseRecipe(resp.recipeVo);
    if (!r) throw new XBloomError("Il link non contiene una ricetta leggibile.");
    r.name = cleanText(r.name, 60);
    r.pours.forEach((p) => (p.name = cleanText(p.name, 30) || "Pour"));
    return r;
  }

  // ---- community (sola lettura, senza login)
  async hub(endpoint, body) {
    const data = await this.post(`${HUB_BASE}/${endpoint}`, asciiJson(body), { "Content-Type": "application/json;charset=utf-8", LanguageType: "0" });
    if (data?.code !== 200) throw new XBloomError(`Community xBloom: ${cleanText(data?.msg || data?.code || "errore", 200)}`);
    return data.data;
  }
  async hubCriteria() {
    if (!this._criteria) {
      const raw = await this.hub("communityRecipe/recipe/criteria", {});
      const out = {};
      for (const [k, items] of Object.entries(raw || {})) {
        if (Array.isArray(items)) out[k] = items.filter((x) => x && typeof x === "object").map((x) => ({ name: String(x.name ?? ""), value: String(x.value ?? "") }));
      }
      this._criteria = out;
    }
    return this._criteria;
  }
  async hubResolve(listName, names, label) {
    const options = (await this.hubCriteria())[listName] || [];
    const by = new Map(options.map((o) => [o.name.toLowerCase(), o.value]));
    const values = [];
    const unknown = [];
    for (const n of names) {
      const v = by.get(String(n).trim().toLowerCase());
      if (v === undefined) unknown.push(String(n));
      else values.push(v);
    }
    if (unknown.length) throw new XBloomError(`${label}: "${unknown.join('", "')}" non esiste nella community. Valori ammessi: ${options.map((o) => o.name).join(", ")}`);
    return values;
  }
  async hubSearch(a) {
    const SORTS = { date: 1, likes: 2, downloads: 3 };
    const body = {
      pageIndex: a.page || 1,
      pageSize: a.page_size || 10,
      keyword: (a.keyword || "").trim() || null,
      recipeType: a.kind ? { coffee: 1, tea: 2 }[a.kind] : null,
      recipeUserType: a.source ? { official: 1, community: 2 }[a.source] : null,
      sort: SORTS[a.sort || "likes"],
      sortType: 2
    };
    if (a.machine) body.machineList = await this.hubResolve("machineList", [a.machine], "machine");
    const filters = [
      ["origins", "originList", "originIds"], ["varietals", "varietalList", "varietalIds"],
      ["processes", "processingList", "processIds"], ["roasts", "roastList", "roastList"],
      ["flavors", "flavorList", "flavorIds"]
    ];
    for (const [arg, list, field] of filters) {
      const names = (a[arg] || []).filter((n) => String(n).trim());
      if (names.length) body[field] = (await this.hubResolve(list, names, arg)).map(Number);
    }
    const raw = await this.hub("communityRecipe/index/page", body);
    const recipes = [];
    for (const r of raw?.list || []) recipes.push(await this.hubView(r));
    return { page: num(raw?.pageIndex, body.pageIndex), total_pages: num(raw?.totalPage), total: num(raw?.total), recipes };
  }
  async hubDetail(id) {
    const raw = await this.hub("communityRecipe/recipe/detail", { id: Number(id), type: 1 });
    if (!raw || typeof raw !== "object") throw new XBloomError(`La community non ha la ricetta ${id}.`);
    const v = await this.hubView(raw);
    v.description = cleanText(raw.introduce, 600);
    v.uploaded_on = cleanText(raw.uploadDate, 30);
    v.pours = (raw.pourList || []).filter((p) => p && typeof p === "object").map((p) => ({
      name: cleanText(p.theName, 30), volume_ml: num(p.volume), temperature_c: num(p.temperature),
      pattern: PATTERN_NAMES[num(p.pattern)] || null, pause_s: num(p.pausing)
    }));
    return v;
  }
  async hubView(r) {
    const list = (x) => (Array.isArray(x) ? x.map((s) => cleanText(s, 40)) : []);
    let roast = null;
    if (r.roast) roast = ((await this.hubCriteria()).roastList || []).find((o) => o.value === String(r.roast))?.name || null;
    const share = String(r.shareRecipeLink || "");
    return {
      id: num(r.communityRecipeId),
      name: cleanText(r.recipeName, 80),
      author: cleanText(r.userName, 60),
      official: r.official === 1,
      machine: cleanText(r.model, 30),
      cup: CUP_NAMES[num(r.cupTypeInt)] || null,
      coffee_type: cleanText(r.type, 40),
      origin: list(r.origin), varietal: list(r.varietal), process: list(r.process), flavor: list(r.flavor),
      roast,
      dose_g: num(r.dose, null),
      ratio: num(r.grandWater, null),
      grind_size: num(r.grinderSize, null),
      rpm: num(r.rpm),
      pour_count: num(r.pourCount) || (r.pourList || []).length,
      cup_volume: cleanText(r.volume, 20),
      likes: num(r.likesCount),
      share_url: XBloomClient.shareIdFromUrl(share) ? share : ""
    };
  }
}
