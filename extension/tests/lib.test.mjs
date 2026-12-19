// node --test extension/tests/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";

globalThis.chrome = {
  i18n: { getMessage: (k, subs) => k + (subs?.length ? ":" + subs.join("|") : ""), getUILanguage: () => "en" },
  storage: { local: { _d: {}, async get(keys) { return Object.fromEntries(keys.filter((k) => k in this._d).map((k) => [k, this._d[k]])); }, async set(v) { Object.assign(this._d, v); } } },
};
const lib = await import("../lib.js");

test("siteHost", () => {
  assert.equal(lib.siteHost("https://www.cewe.de/login?x=1"), "cewe.de");
  assert.equal(lib.siteHost("http://shop.example.co.uk:8080/"), "shop.example.co.uk");
  assert.equal(lib.siteHost("about:blank"), null);
  assert.equal(lib.siteHost("chrome://extensions"), null);
  assert.equal(lib.siteHost("file:///etc/passwd"), null);
  assert.equal(lib.siteHost("not a url"), null);
});

test("normalizeServer", () => {
  assert.equal(lib.normalizeServer("alias.example.com/"), "https://alias.example.com");
  assert.equal(lib.normalizeServer("https://alias.example.com/ui/x"), "https://alias.example.com");
  assert.equal(lib.normalizeServer("http://localhost:8000"), "http://localhost:8000");
  assert.equal(lib.normalizeServer(""), "");
  assert.throws(() => lib.normalizeServer("http://alias.example.com"));
});

test("settings stay local with defaults", async () => {
  assert.deepEqual(await lib.getSettings(), { server: "", apiKey: "", domain: "", autoFill: true });
  await lib.saveSettings({ server: "https://a.example", apiKey: "k" });
  assert.equal((await lib.getSettings()).apiKey, "k");
});

test("api sends the key, maps errors", async () => {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push([url, init]);
    if (url.endsWith("/401")) return new Response("{}", { status: 401 });
    if (url.endsWith("/html")) return new Response("<html>login</html>", { status: 200 });
    return new Response(JSON.stringify({ data: [{ email: "a@b" }] }), { status: 200 });
  };
  const s = { server: "https://a.example", apiKey: "secret" };
  assert.deepEqual(await lib.listForSite("cewe.de", s), [{ email: "a@b" }]);
  assert.equal(calls[0][0], "https://a.example/api/v1/aliases?site=cewe.de");
  assert.equal(calls[0][1].headers.Authorization, "Bearer secret");
  assert.equal(calls[0][1].credentials, "omit");
  await assert.rejects(lib.api("/401", { settings: s }), (e) => e.status === 401);
  await assert.rejects(lib.api("/html", { settings: s }), /errHttp/);
  await assert.rejects(lib.api("/x", { settings: { server: "", apiKey: "" } }), (e) => e.status === 0);
  await lib.createAlias("cewe.de", "alias.example", "", s);
  const body = JSON.parse(calls.at(-1)[1].body);
  assert.deepEqual(body, { site: "cewe.de", domain: "alias.example", description: "defaultNote:cewe.de" });
});
