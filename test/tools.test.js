// Prove degli strumenti contro un server xBloom finto che decifra davvero i corpi RSA.
// Node 22 non decifra piu' PKCS#1 v1.5 lato privato, quindi il server finto lo fa a mano.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { rpc } from "../src/tools.js";
import { _useKeyForTests } from "../src/xbloom.js";

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 1024 });
_useKeyForTests(publicKey.export({ type: "spki", format: "der" }).toString("base64"));

const jwk = privateKey.export({ format: "jwk" });
const big = (s) => BigInt("0x" + Buffer.from(s, "base64url").toString("hex"));
const N = big(jwk.n), D = big(jwk.d);
const modPow = (b, e, m) => { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = (r * b) % m; e >>= 1n; b = (b * b) % m; } return r; };
function decrypt(b64) {
  const ct = Buffer.from(b64, "base64");
  assert.equal(ct.length % 128, 0);
  const parts = [];
  for (let i = 0; i < ct.length; i += 128) {
    const em = Buffer.from(modPow(big(ct.subarray(i, i + 128).toString("base64url")), D, N).toString(16).padStart(256, "0"), "hex");
    assert.equal(em[0], 0); assert.equal(em[1], 2);
    const sep = em.indexOf(0, 2);
    assert.ok(sep >= 10, "padding PKCS#1 v1.5 troppo corto");
    parts.push(em.subarray(sep + 1));
  }
  const text = Buffer.concat(parts).toString("utf8");
  assert.ok(/^[\x20-\x7e]*$/.test(text), "il JSON cifrato deve essere tutto ASCII come in Python");
  return JSON.parse(text);
}

class FakeKV {
  constructor() { this.m = new Map(); }
  async get(k, type) { const v = this.m.get(k); return v === undefined ? null : type === "json" ? JSON.parse(v) : v; }
  async put(k, v) { this.m.set(k, v); }
  async delete(k) { this.m.delete(k); }
}

let S; // stato del server finto
const rawRecipe = (id, o = {}) => ({
  tableId: id, theName: o.name || `Ricetta ${id}`, dose: o.dose ?? 15, grandWater: o.ratio ?? 16, grinderSize: 50, isSetGrinderSize: 1,
  rpm: 90, pourCount: 2, cupType: 2, cupTypeName: "Omni", isEnableBypassWater: 2, bypassTemp: 85, bypassVolume: 20, theColor: "#AABBCC",
  adaptedModel: 1, createTimeStamp: 1700000000000, isShortcuts: 2, subSetType: 2, theSubsetId: 9, shareRecipeLink: `https://share-h5.xbloom.com/?id=S${id}`,
  pourList: [
    { tableId: 1, recipeId: id, theName: "Bloom", volume: 45, temperature: 93, pattern: 1, flowRate: 3, pausing: 30, isEnableVibrationBefore: 2, isEnableVibrationAfter: 1 },
    { tableId: 2, recipeId: id, theName: "Pour 2", volume: (o.dose ?? 15) * (o.ratio ?? 16) - 45, temperature: 92, pattern: 2, flowRate: 3.2, pausing: 0, isEnableVibrationBefore: 2, isEnableVibrationAfter: 2 }
  ],
  ...o.raw
});

function fromBody(id, b) {
  const pours = JSON.parse(b.pourDataJSONStr).map((p, i) => ({ tableId: i + 1, recipeId: id, ...p }));
  return { ...b, tableId: id, pourList: pours, pourCount: pours.length, cupTypeName: "x", shareRecipeLink: "" };
}

async function fakeFetch(url, init) {
  const u = new URL(url);
  const path = u.pathname.slice(1);
  S.calls.push(`${u.hostname}/${path}`);
  const reply = (obj) => new Response(JSON.stringify(obj), { status: 200 });
  if (u.hostname === "client-api.xbloom.com") {
    if (path === "tMemberLogin.thtml") {
      const b = JSON.parse(init.body);
      assert.equal(b.skey, "testskey");
      if (b.email !== "user@example.com" || b.password !== "giusta") return reply({ result: "fail", info: "Wrong password" });
      S.token = `T${++S.logins}`;
      return reply({ result: "success", token: S.token, member: { tableId: 77 } });
    }
    if (path === "RecipeDetail.html") {
      const b = JSON.parse(init.body);
      if (b.tableIdOfRSA !== "abc+def==") return reply({ result: "fail", info: "not exist" });
      return reply({ result: "success", recipeVo: rawRecipe(555, { name: "Kenya Â AA" }) });
    }
    const b = decrypt(JSON.parse(init.body));
    S.last = b;
    if (S.expireNext) { S.expireNext = false; return reply({ resultCode: 20003, info: "token expired" }); }
    if (b.memberId !== 77 || b.token !== S.token) return reply({ code: 10001, msg: "expired" });
    switch (path) {
      case "tuMyTeaRecipeCreated.tuhtml": return reply({ result: "success", list: [...S.recipes.values()] });
      case "tuMyRecipeShared.tuhtml": return reply({ result: "success", list: S.shared });
      case "tuRecipeAdd.tuhtml": { const id = S.nextId++; S.recipes.set(String(id), fromBody(id, b)); return reply({ result: "success", tableId: id }); }
      case "tuRecipeUpdate.tuhtml": { S.recipes.set(String(b.tableId), fromBody(Number(b.tableId), b)); return reply({ result: "success" }); }
      case "tuRecipeDelete.tuhtml": { S.recipes.delete(String(b.tableId)); return reply({ result: "success" }); }
    }
  }
  if (u.hostname === "collective-api.xbloom.com") {
    const b = JSON.parse(init.body);
    if (path === "communityRecipe/recipe/criteria") return reply({ code: 200, data: { originList: [{ name: "Ethiopia", value: "3" }, { name: "Kenya", value: "4" }], machineList: [{ name: "Studio", value: "J15" }], roastList: [{ name: "Light", value: "1" }] } });
    if (path === "communityRecipe/index/page") {
      S.hubBody = b;
      return reply({ code: 200, data: { pageIndex: 1, totalPage: 1, total: 1, list: [{ communityRecipeId: 9, recipeName: "Guji‮ evil\nline", userName: "anna", official: 2, model: "Studio", cupTypeInt: 2, origin: ["Ethiopia"], roast: 1, dose: 15, grandWater: 16, likesCount: 12, shareRecipeLink: "https://share-h5.xbloom.com/?id=zz" }] } });
    }
    if (path === "communityRecipe/recipe/detail") return reply({ code: 200, data: { communityRecipeId: b.id, recipeName: "Guji", introduce: "Bella", pourList: [{ theName: "Bloom", volume: 40, temperature: 94, pattern: 3, pausing: 20 }], shareRecipeLink: "https://evil.example/?id=1" } });
  }
  return new Response("no", { status: 404 });
}

let env;
beforeEach(() => {
  S = { calls: [], logins: 0, token: null, nextId: 1000, recipes: new Map([["101", rawRecipe(101)]]), shared: [rawRecipe(202, { name: "Da link" })] };
  globalThis.fetch = fakeFetch;
  env = { XBLOOM_EMAIL: "user@example.com", XBLOOM_PASSWORD: "giusta", OAUTH_KV: new FakeKV() };
});

let n = 0;
async function call(name, args = {}) {
  const r = await rpc({ jsonrpc: "2.0", id: ++n, method: "tools/call", params: { name, arguments: args } }, env);
  assert.ok(r.result, JSON.stringify(r));
  const text = r.result.content[0].text;
  return { isError: r.result.isError, text, json: r.result.isError ? null : JSON.parse(text) };
}
const goodRecipe = () => ({
  name: "Etiopia Guji – caffè", cup: "omni", dose_g: 15, ratio: 16, grind_size: 48, rpm: 100,
  pours: [{ name: "Bloom", volume_ml: 45, temperature_c: 94, pattern: "centered", pause_s: 30, agitate_after: true }, { volume_ml: 100, temperature_c: 93 }, { volume_ml: 95, temperature_c: 92, pattern: "circular", flow_rate: 3.5 }]
});

test("initialize e tools/list", async () => {
  const i = await rpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } }, env);
  assert.equal(i.result.protocolVersion, "2025-06-18");
  const l = await rpc({ jsonrpc: "2.0", id: 2, method: "tools/list" }, env);
  assert.equal(l.result.tools.length, 8);
});

test("elenco: login una volta sola, sessione riusata, ricette proprie e da link", async () => {
  const a = await call("list_recipes");
  assert.equal(a.json.count, 2);
  assert.deepEqual(a.json.recipes.map((r) => [r.id, r.saved_from_link]), [["101", false], ["202", true]]);
  assert.equal(a.json.recipes[0].ratio, "1:16");
  await call("list_recipes");
  assert.equal(S.logins, 1);
});

test("token scaduto: nuovo login e nuova richiesta, trasparente", async () => {
  await call("list_recipes");
  S.expireNext = true;
  const r = await call("get_recipe", { id: "101" });
  assert.equal(r.isError, false);
  assert.equal(S.logins, 2);
  assert.equal(r.json.pours[0].pattern, "centered");
  assert.equal(r.json.pours[0].agitate_after, true);
  assert.equal(r.json.pours[1].flow_rate, 3.2);
});

test("crea: valori convertiti correttamente e ricetta riletta", async () => {
  const r = await call("create_recipe", goodRecipe());
  assert.equal(r.isError, false, r.text);
  assert.equal(r.json.recipe.id, "1000");
  assert.equal(r.json.recipe.name, "Etiopia Guji – caffè");
  const sent = S.last; // ultima chiamata = rilettura elenco; il corpo di add e' nella mappa
  const raw = S.recipes.get("1000");
  assert.equal(raw.grandWater, 16);
  assert.equal(raw.cupType, 2);
  assert.equal(raw.isEnableBypassWater, 2);
  assert.deepEqual(raw.pourList.map((p) => [p.pattern, p.isEnableVibrationAfter, p.flowRate, p.pausing]), [[1, 1, 3, 30], [2, 2, 3, 0], [3, 2, 3.5, 0]]);
  assert.deepEqual(raw.pourList.map((p) => p.theName), ["Bloom", "Pour 2", "Pour 3"]);
  assert.ok(sent.memberId === 77);
});

test("crea: errori di validazione e nessuna chiamata di scrittura", async () => {
  const bad = goodRecipe();
  bad.pours[2].volume_ml = 50;
  bad.grind_size = 90;
  bad.rpm = 95;
  const r = await call("create_recipe", bad);
  assert.equal(r.isError, true);
  assert.match(r.text, /somma delle versate deve fare dose x ratio = 240 ml, adesso fa 195 ml/);
  assert.match(r.text, /grind_size/);
  assert.match(r.text, /rpm/);
  assert.ok(!S.calls.some((c) => c.includes("tuRecipeAdd")));
  const xpod = { ...goodRecipe(), cup: "xpod", dose_g: 18 };
  assert.match((await call("create_recipe", xpod)).text, /dose_g: per la tazza "xpod" va da 15 a 15/);
});

test("modifica: cambia solo la macinatura e conserva il resto", async () => {
  const r = await call("update_recipe", { id: "101", grind_size: 55 });
  assert.equal(r.isError, false, r.text);
  assert.equal(r.json.before.grind_size, 50);
  assert.equal(r.json.after.grind_size, 55);
  const raw = S.recipes.get("101");
  assert.equal(raw.theColor, "#AABBCC");
  assert.equal(raw.createTimeStamp, 1700000000000);
  assert.equal(raw.theSubsetId, 9);
  assert.equal(raw.bypassVolume, 20); // valori bypass conservati a bypass spento
  assert.equal(raw.pourList.length, 2);
  assert.equal(raw.pourList[0].pausing, 30);
});

test("modifica: dose cambiata senza versate viene rifiutata", async () => {
  const r = await call("update_recipe", { id: "101", dose_g: 18 });
  assert.equal(r.isError, true);
  assert.match(r.text, /288 ml/);
  assert.ok(!S.calls.some((c) => c.includes("tuRecipeUpdate")));
});

test("modifica e cancellazione di un id inesistente", async () => {
  assert.match((await call("update_recipe", { id: "999", grind_size: 40 })).text, /Nessuna ricetta con id 999/);
  assert.match((await call("delete_recipe", { id: "999" })).text, /Nulla e' stato cancellato/);
  assert.equal((await call("delete_recipe", { id: "../x" })).isError, true);
});

test("cancella", async () => {
  const r = await call("delete_recipe", { id: "101" });
  assert.equal(r.json.deleted, true);
  assert.equal(r.json.name, "Ricetta 101");
  assert.ok(!S.recipes.has("101"));
});

test("link: lettura, salvataggio, host estranei rifiutati", async () => {
  const url = "https://share-h5.xbloom.com/?id=abc%2Bdef%3D%3D";
  const r = await call("read_share_link", { url });
  assert.equal(r.json.recipe.name, "Kenya AA");
  assert.equal(r.json.recipe.id, undefined);
  assert.equal(S.logins, 0); // la lettura non richiede login
  const s = await call("read_share_link", { url, save_to_account: true, name: "Kenya del mattino" });
  assert.equal(s.json.saved, true);
  assert.equal(s.json.recipe.name, "Kenya del mattino");
  assert.equal((await call("read_share_link", { url: "https://evil.example/?id=abc" })).isError, true);
  assert.equal((await call("read_share_link", { url: "http://share-h5.xbloom.com/?id=abc" })).isError, true);
  assert.match((await call("read_share_link", { url: "https://share-h5.xbloom.com/?id=nope" })).text, /not exist/);
});

test("community: filtri risolti, testo ripulito, nomi sconosciuti spiegati", async () => {
  const r = await call("search_community", { machine: "studio", origins: ["ethiopia"], roasts: ["Light"] });
  assert.deepEqual(S.hubBody.machineList, ["J15"]);
  assert.deepEqual(S.hubBody.originIds, [3]);
  assert.equal(S.hubBody.sort, 2);
  const rec = r.json.recipes[0];
  assert.equal(rec.name, "Guji evil line");
  assert.equal(rec.roast, "Light");
  const bad = await call("search_community", { origins: ["Marte"] });
  assert.match(bad.text, /Valori ammessi: Ethiopia, Kenya/);
  const d = await call("get_community_recipe", { id: 9 });
  assert.equal(d.json.pours[0].pattern, "circular");
  assert.equal(d.json.share_url, ""); // link non xBloom scartato
});

test("password xBloom sbagliata: un solo tentativo, poi blocco di 30 minuti", async () => {
  env.XBLOOM_PASSWORD = "sbagliata";
  const a = await call("list_recipes");
  assert.match(a.text, /Login xBloom non riuscito: Wrong password/);
  assert.doesNotMatch(a.text, /sbagliata/);
  const b = await call("list_recipes");
  assert.match(b.text, /non riprovo per 30 minuti/);
  assert.equal(S.calls.filter((c) => c.endsWith("tMemberLogin.thtml")).length, 1);
});

test("parametri sconosciuti e segreti mancanti", async () => {
  assert.match((await call("list_recipes", { foo: 1 })).text, /Parametri sconosciuti: foo/);
  delete env.XBLOOM_EMAIL;
  assert.match((await call("list_recipes")).text, /mancano i segreti/);
});
