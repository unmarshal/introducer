import { test as base, expect } from "@playwright/test";
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { once } from "node:events";
import { mnemonicToEntropy } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { trust as referenceTrust, evaluate as referenceEvaluate } from "../../interop/history.mjs";

const root = resolve(".."), binary = resolve("coordinator/target/debug/introducer-local");
const vectors = JSON.parse(readFileSync(resolve("../interop/history-vectors.json")));
const identityVectors = JSON.parse(readFileSync(resolve("../interop/vectors.json")));
const test = base.extend({
  app: async ({}, use, info) => {
    const state = info.outputPath("state"); mkdirSync(state, { recursive: true });
    const env = { ...process.env, INTRODUCER_STATE: state, INTRODUCER_DIST: resolve("test-dist") };
    delete env.INTRODUCER_FAILPOINT;
    const command = (...args) => {
      const p = spawnSync(binary, args, { env, encoding: "utf8", timeout: 30000 });
      if (p.status !== 0) throw Error(p.stderr || String(p.error));
      return JSON.parse(p.stdout);
    };
    command("init");
    const cards = command("mint", "browser", "4");
    const port = 18987 + info.workerIndex, url = `http://127.0.0.1:${port}`;
    const server = spawn(binary, ["serve", String(port)], { env, stdio: ["ignore", "pipe", "pipe"] });
    await Promise.race([
      once(server.stdout, "data"),
      once(server, "exit").then(() => { throw Error("server exited before listening"); })
    ]);
    try { await use({ command, cards, url, state }); }
    finally { server.kill(); await once(server, "exit"); }
  }
});
async function setup(page, app, code = "") {
  await page.goto(`${app.url}/#f=${app.cards.fingerprint}&code=${code}`);
  await expect(page).toHaveURL(app.url + "/");
  await page.getByRole("button", { name: "Verify manifest" }).click();
  await expect(page.getByRole("status")).toContainText("Manifest authenticated");
}
async function restore(page, phrase) {
  await page.locator("#phraseInput").fill(phrase);
  await page.getByRole("button", { name: "Confirm / restore identity" }).click();
  await expect(page.getByRole("status")).toContainText("Identity ready");
}
test("full enrollment, hidden phrase confirmation, signed inclusion, restart and device-loss restoration", async ({ page, browser, app }, info) => {
  await setup(page, app, app.cards.codes[0]);
  await page.getByRole("button", { name: "Generate phrase" }).click();
  const phrase = await page.locator("#phrase").textContent();
  expect(phrase.split(" ")).toHaveLength(12);
  await expect(page.locator("#confirm")).toBeDisabled();
  await page.getByRole("button", { name: "I've saved it" }).click();
  await expect(page.locator("#phrase")).toHaveText("");
  await page.locator("#phraseInput").fill(identityVectors.identities[0].phrase);
  await page.locator("#confirm").click();
  await expect(page.getByRole("status")).toContainText("Phrase does not match");
  await restore(page, phrase);
  const own = (await page.locator("#commitment").textContent()).replace("Commitment: ", "");
  await page.locator("#redeem").click();
  await expect(page.getByRole("status")).toContainText("Redemption: accepted");
  await page.locator("#verify").click();
  await expect(page.getByRole("status")).toContainText("Not yet sealed");
  const beforeSeal = app.command("snapshot");
  expect(app.command("seal").sealed).toBe(1);
  const snapshot = app.command("snapshot");
  // The Rust signer/JSON encoder must interoperate with the reviewed Node verifier.
  const ctx = referenceTrust(Buffer.from(snapshot.manifest), app.cards.fingerprint);
  const result = referenceEvaluate(ctx, Buffer.from(snapshot.history), Buffer.from(snapshot.checkpoint), null, null, own);
  expect(result.status).toBe("advanced"); expect(result.included).toBe(true);
  await page.locator("#verify").click();
  await expect(page.getByRole("status")).toContainText("Enrollment complete");
  await expect(page.getByRole("status")).toContainText("pin persisted");
  await page.locator("#displayId").fill(beforeSeal.checkpointId);
  await page.locator("#displayCheckpoint").fill(beforeSeal.checkpoint);
  await page.locator("#verify").click();
  await expect(page.getByRole("status")).toContainText("included only in a later checkpoint");
  await page.locator("#displayId").fill(snapshot.checkpointId);
  await page.locator("#displayCheckpoint").fill(snapshot.checkpoint);
  await page.locator("#verify").click();
  await expect(page.getByRole("status")).toContainText("displayed checkpoint confirmed");
  await expect(page.getByRole("status")).toContainText("included at displayed checkpoint");
  const stored = await page.evaluate(() => new Promise((resolve, reject) => {
    const request = indexedDB.open("introducer-pins-v1");
    request.onsuccess = () => {
      const db = request.result, tx = db.transaction("pins", "readonly"), get = tx.objectStore("pins").getAll();
      let values; get.onsuccess = () => { values = get.result; };
      tx.oncomplete = () => { db.close(); resolve(JSON.stringify({ values, local: { ...localStorage }, session: { ...sessionStorage } })); };
      tx.onabort = reject;
    };
  }));
  expect(stored).not.toContain(phrase);
  expect(stored).not.toContain(Buffer.from(mnemonicToEntropy(phrase, wordlist)).toString("hex"));
  for (const code of app.cards.codes) expect(stored).not.toContain(code);
  await page.screenshot({ path: info.outputPath("enrolled.png"), fullPage: true });
  await page.reload();
  await page.locator("#fingerprint").fill(app.cards.fingerprint);
  await page.locator("#trust").click();
  await restore(page, phrase);
  await page.locator("#verify").click();
  await expect(page.getByRole("status")).toContainText("pin unchanged");
  // New browser storage: restoration needs the phrase and external trust, not code.
  const fresh = await browser.newContext();
  try {
    const restored = await fresh.newPage();
    await setup(restored, app);
    await restore(restored, phrase);
    await restored.locator("#verify").click();
    await expect(restored.getByRole("status")).toContainText("Enrollment complete");
    await expect(restored.locator("#code")).toHaveValue("");
  } finally { await fresh.close(); }
});
test("browser verifier matches frozen history and identity vectors and rejects adversarial inputs", async ({ page, app }) => {
  await page.goto(app.url + "/test.html");
  await page.waitForFunction(() => !!window.testApi);
  const result = await page.evaluate(async ({ vectors: v, identities }) => {
    const a = window.testApi, m = JSON.stringify(v.manifest), ctx = a.trust(m, v.fingerprint);
    const bundle = name => ({ history: JSON.stringify(v.snapshots[name].entries), checkpoint: JSON.stringify(v.snapshots[name].checkpoint) });
    const statuses = [];
    for (const s of Object.keys(v.snapshots)) statuses.push(a.evaluate(ctx, bundle(s)).status);
    const cp = bundle("two").checkpoint;
    statuses.push(a.evaluate(ctx, bundle("one"), cp).status);
    statuses.push(a.evaluate(ctx, bundle("fork"), cp).status);
    statuses.push(a.evaluate(ctx, bundle("longerFork"), cp).status);
    statuses.push(a.evaluate(ctx, bundle("recovery"), "[]").status);
    for (const bad of v.malformedEntries)
      statuses.push(a.evaluate(ctx, { history: JSON.stringify(bad.entries), checkpoint: JSON.stringify(bad.checkpoint) }).status);
    for (const sig of [...v.badSignatures, v.identityR])
      statuses.push(a.evaluate(ctx, { ...bundle("two"), checkpoint: JSON.stringify([v.snapshots.two.checkpoint[0], sig]) }).status);
    let rejectedKeys = 0;
    for (const key of v.invalidKeys) {
      const manifest = JSON.stringify([...v.manifest.slice(0, 3), key]);
      try { a.trust(manifest, a.digest(manifest)); } catch { rejectedKeys++; }
    }
    const commitments = [];
    for (const vector of identities) commitments.push(await a.derive(vector.phrase, vector.deployment));
    return { statuses, rejectedKeys, commitments };
  }, { vectors, identities: identityVectors.identities });
  expect(result.statuses.slice(0, 8)).toEqual(Array(8).fill("advanced"));
  expect(result.statuses.slice(8, 12)).toEqual(["stale", "fork", "fork", "pin-invalid"]);
  expect(result.statuses.slice(12).every(s => s === "malformed")).toBe(true);
  expect(result.rejectedKeys).toBe(vectors.invalidKeys.length);
  expect(result.commitments).toEqual(identityVectors.identities.map(v => v.commitment));
});
test("IndexedDB compare-and-swap rejects first-use and longer-fork races across tabs", async ({ page, context, app }) => {
  await page.goto(app.url + "/test.html"); await page.waitForFunction(() => !!window.testApi);
  const other = await context.newPage();
  await other.goto(app.url + "/test.html"); await other.waitForFunction(() => !!window.testApi);
  const prepare = (p, name) => p.evaluate(async ({ v, name }) => {
    const a = window.testApi, c = a.trust(JSON.stringify(v.manifest), v.fingerprint);
    const snapshot = v.snapshots[name];
    const old = await a.loadPin(c.d);
    const decision = a.evaluate(c, { history: JSON.stringify(snapshot.entries), checkpoint: JSON.stringify(snapshot.checkpoint) }, old?.checkpoint ?? null);
    window.prepared = { c, old, decision };
    return decision.status;
  }, { v: vectors, name });
  const commit = p => p.evaluate(() => {
    const { c, old, decision } = window.prepared;
    return window.testApi.savePin(c.d, c.f, old, decision);
  });
  expect(await prepare(page, "one")).toBe("advanced");
  expect(await prepare(other, "fork")).toBe("advanced");
  expect(await commit(page)).toBe("persisted");
  expect(await commit(other)).toBe("retry");
  expect(await prepare(page, "two")).toBe("advanced");
  expect(await prepare(other, "longerFork")).toBe("advanced");
  expect(await commit(page)).toBe("persisted");
  expect(await commit(other)).toBe("retry");
  expect(await prepare(other, "longerFork")).toBe("fork");
  // Close a writing tab and re-read from the other tab.
  await page.close();
  const final = await other.evaluate(async () => {
    const { c } = window.prepared; return window.testApi.loadPin(c.d);
  });
  expect(final.checkpoint).toBe(JSON.stringify(vectors.snapshots.two.checkpoint));
});
test("UI rejects rollback and malformed stored pin without silently resetting it", async ({ page, app }) => {
  await setup(page, app, app.cards.codes[0]);
  await restore(page, identityVectors.identities[0].phrase);
  const before = app.command("snapshot");
  await page.locator("#redeem").click();
  await expect(page.getByRole("status")).toContainText("accepted");
  app.command("seal");
  await page.locator("#verify").click();
  await expect(page.getByRole("status")).toContainText("Enrollment complete");
  await page.route("**/api/history", route => route.fulfill({ json: before }));
  await page.locator("#verify").click();
  await expect(page.getByRole("status")).toContainText("History rejected: stale");
  await page.unroute("**/api/history");
  await page.evaluate(() => new Promise((resolve, reject) => {
    const r = indexedDB.open("introducer-pins-v1");
    r.onsuccess = () => {
      const db = r.result, tx = db.transaction("pins", "readwrite");
      const get = tx.objectStore("pins").get("introducer-local-dev");
      get.onsuccess = () => tx.objectStore("pins").put({ ...get.result, checkpoint: "[]" }, "introducer-local-dev");
      tx.oncomplete = () => { db.close(); resolve(); }; tx.onerror = reject;
    };
  }));
  await page.locator("#verify").click();
  await expect(page.getByRole("status")).toContainText("pin-invalid");
  const kept = await page.evaluate(() => new Promise(resolve => {
    const r = indexedDB.open("introducer-pins-v1");
    r.onsuccess = () => {
      const db = r.result, tx = db.transaction("pins", "readonly"), get = tx.objectStore("pins").get("introducer-local-dev");
      get.onsuccess = () => { db.close(); resolve(get.result.checkpoint); };
    };
  }));
  expect(kept).toBe("[]");
  await page.evaluate(() => new Promise(resolve => {
    const r = indexedDB.open("introducer-pins-v1");
    r.onsuccess = () => {
      const db = r.result, tx = db.transaction("pins", "readwrite");
      tx.objectStore("pins").put({ fingerprint: "f".repeat(64), checkpoint: "[]" }, "introducer-local-dev");
      tx.oncomplete = () => { db.close(); resolve(); };
    };
  }));
  await page.locator("#verify").click();
  await expect(page.getByRole("status")).toContainText("Stored trust/pin conflict");
});
test("storage-unavailable verification is explicitly nonpersistent; malformed local records fail closed", async ({ browser, app }) => {
  const phrase = identityVectors.identities[1].phrase;
  const context = await browser.newContext();
  await context.addInitScript(() => Object.defineProperty(window, "indexedDB", {
    get() { throw Error("simulated unavailable storage"); }
  }));
  try {
    const page = await context.newPage();
    await setup(page, app, app.cards.codes[0]);
    await expect(page.getByRole("status")).toContainText("trust not persisted");
    await restore(page, phrase);
    await page.locator("#redeem").click();
    await expect(page.getByRole("status")).toContainText("accepted");
    app.command("seal");
    await page.locator("#verify").click();
    await expect(page.getByRole("status")).toContainText("Enrollment complete");
    await expect(page.getByRole("status")).toContainText("not persisted");
  } finally { await context.close(); }
  const normal = await browser.newContext();
  try {
    const page = await normal.newPage();
    await page.goto(app.url + "/test.html"); await page.waitForFunction(() => !!window.testApi);
    await page.evaluate(async () => {
      await window.testApi.bindTrust("introducer-local-dev", "a".repeat(64));
      await new Promise((resolve, reject) => {
        const r = indexedDB.open("introducer-pins-v1");
        r.onsuccess = () => {
          const db = r.result, tx = db.transaction("pins", "readwrite");
          tx.objectStore("pins").put(null, "introducer-local-dev");
          tx.oncomplete = () => { db.close(); resolve(); }; tx.onabort = reject;
        };
      });
    });
    await page.goto(`${app.url}/#f=${app.cards.fingerprint}`);
    await page.locator("#trust").click();
    await expect(page.getByRole("status")).toContainText("explicit recovery required");
    await expect(page.locator("#generate")).toBeDisabled();
  } finally { await normal.close(); }
});
test("external fingerprint and persisted deployment binding cannot be silently replaced", async ({ page, app }) => {
  await page.goto(`${app.url}/#f=${"f".repeat(64)}`);
  await page.locator("#trust").click();
  await expect(page.getByRole("status")).toContainText("fingerprint mismatch");
  await expect(page.locator("#generate")).toBeDisabled();
  await page.goto(app.url + "/test.html"); await page.waitForFunction(() => !!window.testApi);
  expect(await page.evaluate(() => window.testApi.bindTrust("introducer-local-dev", "a".repeat(64)))).toBe("bound");
  await page.goto(`${app.url}/#f=${app.cards.fingerprint}`);
  await page.locator("#trust").click();
  await expect(page.getByRole("status")).toContainText("trust conflicts");
  await expect(page.locator("#generate")).toBeDisabled();
});
test("strict durability unsupported is explicitly nonpersistent", async ({ browser, app }) => {
  const context = await browser.newContext();
  await context.addInitScript(() => {
    const original = IDBDatabase.prototype.transaction;
    IDBDatabase.prototype.transaction = function (...args) {
      const tx = original.apply(this, args);
      if (args[1] === "readwrite") Object.defineProperty(tx, "durability", { value: "default" });
      return tx;
    };
  });
  try {
    const page = await context.newPage();
    await setup(page, app, app.cards.codes[0]);
    await restore(page, identityVectors.identities[0].phrase);
    await page.locator("#redeem").click(); await expect(page.getByRole("status")).toContainText("accepted");
    app.command("seal");
    await page.locator("#verify").click();
    await expect(page.getByRole("status")).toContainText("Enrollment complete");
    await expect(page.getByRole("status")).toContainText("Strict persistence unsupported");
    await expect(page.getByRole("status")).toContainText("no cross-session rollback protection");
    await expect(page.getByRole("status")).not.toContainText("pin persisted");
  } finally { await context.close(); }
});
test("present null and undefined pins cannot be mistaken for a missing record", async ({ page, app }) => {
  await page.goto(app.url + "/test.html"); await page.waitForFunction(() => !!window.testApi);
  for (const kind of ["null", "undefined"]) {
    const result = await page.evaluate(async ({ v, kind }) => {
      const a = window.testApi, c = a.trust(JSON.stringify(v.manifest), v.fingerprint);
      await a.bindTrust(c.d, c.f);
      await new Promise((resolve, reject) => {
        const r = indexedDB.open("introducer-pins-v1");
        r.onsuccess = () => {
          const db = r.result, tx = db.transaction("pins", "readwrite");
          tx.objectStore("pins").put(kind === "null" ? null : undefined, c.d);
          tx.oncomplete = () => { db.close(); resolve(); }; tx.onabort = reject;
        };
      });
      let readError;
      try { await a.loadPin(c.d); } catch (e) { readError = e.name; }
      const s = v.snapshots.two;
      const decision = a.evaluate(c, { history: JSON.stringify(s.entries), checkpoint: JSON.stringify(s.checkpoint) });
      return { readError, bind: await a.bindTrust(c.d, c.f), save: await a.savePin(c.d, c.f, null, decision) };
    }, { v: vectors, kind });
    expect(result).toEqual({ readError: "PinInvalidError", bind: "trust-conflict", save: "pin-invalid" });
  }
});
test("browser/reference differential covers display, retries, caches and unsigned suffixes", async ({ page, app }) => {
  await page.goto(app.url + "/test.html"); await page.waitForFunction(() => !!window.testApi);
  const snapshot = name => ({ history: JSON.stringify(vectors.snapshots[name].entries),
    checkpoint: JSON.stringify(vectors.snapshots[name].checkpoint) });
  const cp = name => snapshot(name).checkpoint;
  const display = { id: vectors.checkpointId, checkpoint: cp("two") };
  const displayFork = { id: await page.evaluate(s => window.testApi.digest(s), JSON.stringify(vectors.snapshots.fork.checkpoint[0])),
    checkpoint: cp("fork") };
  const cases = [
    { bundle: snapshot("two"), pin: cp("two") },
    { bundle: { ...snapshot("two"), checkpoint: JSON.stringify(vectors.alternateCheckpoint) }, pin: cp("two") },
    { bundle: snapshot("recovery"), display, own: "1" },
    { bundle: snapshot("recovery"), display, own: "4" },
    { bundle: snapshot("one"), display },
    { bundle: snapshot("longerFork"), display },
    { bundle: snapshot("fork"), pin: cp("recovery"), display },
    { bundle: snapshot("one"), pin: cp("two"), display: displayFork },
    { bundle: snapshot("two"), display: { ...display, id: "0".repeat(64) } },
    { bundle: { ...snapshot("two"), members: ["2", "1", "3"] } },
    { bundle: { ...snapshot("two"), checkpoint: cp("one") } },
    { bundle: { ...snapshot("one"), checkpoint: cp("two") } },
    { bundle: snapshot("two"), own: "01" },
  ];
  const fields = ["status", "included", "displayedConfirmed", "includedAtDisplay", "checkpointId"];
  const summarize = r => Object.fromEntries(fields.map(k => [k, r[k] ?? null]));
  const ctx = referenceTrust(Buffer.from(JSON.stringify(vectors.manifest)), vectors.fingerprint);
  const expected = cases.map(c => summarize(referenceEvaluate(ctx, Buffer.from(c.bundle.history),
    Buffer.from(c.bundle.checkpoint), c.pin ? Buffer.from(c.pin) : null,
    c.display ? { id: c.display.id, bytes: Buffer.from(c.display.checkpoint) } : null,
    c.own ?? null, c.bundle.members ? Buffer.from(JSON.stringify(c.bundle.members)) : null)));
  const actual = await page.evaluate(({ cases, v, fields }) => {
    const a = window.testApi, c = a.trust(JSON.stringify(v.manifest), v.fingerprint);
    return cases.map(t => {
      const r = a.evaluate(c, t.bundle, t.pin ?? null, t.display ?? null, t.own ?? null);
      return Object.fromEntries(fields.map(k => [k, r[k] ?? null]));
    });
  }, { cases, v: vectors, fields });
  expect(actual).toEqual(expected);
});
test("HTTP boundary rejects malformed/cross-origin writes and reports operational errors as uncertain", async ({ page, app }) => {
  const snapshot = app.command("snapshot");
  for (const origin of [null, "http://localhost:18987", "https://untrusted.invalid"]) {
    const response = await fetch(app.url + "/api/redeem", {
      method: "POST", headers: origin ? { Origin: origin } : {},
      body: JSON.stringify({ code: app.cards.codes[0], commitment: "1" })
    });
    expect(response.status).toBe(400);
  }
  for (const value of ["0", "01", "21888242871839275222246405745257275088548364400416034343698204186575808495617"]) {
    const response = await fetch(app.url + "/api/redeem", {
      method: "POST", headers: { Origin: app.url },
      body: JSON.stringify({ code: app.cards.codes[0], commitment: value })
    });
    expect(response.status).toBe(400);
  }
  for (const code of ["A".repeat(32), "ab"]) {
    const response = await fetch(app.url + "/api/redeem", {
      method: "POST", headers: { Origin: app.url }, body: JSON.stringify({ code, commitment: "1" })
    });
    expect(response.status).toBe(400);
  }
  expect((await fetch(app.url + "/api/redeem", {
    method: "POST", headers: { Origin: app.url }, body: " ".repeat(4097)
  })).status).toBe(400);
  expect((await fetch(app.url + "/api/redeem")).status).toBe(404);
  expect(app.command("snapshot")).toEqual(snapshot);
  await setup(page, app, app.cards.codes[0]);
  await restore(page, identityVectors.identities[0].phrase);
  // Network interruption after server commit is tested separately by Python.
  await page.route("**/api/redeem", route => route.fulfill({ status: 503, json: { error: "temporarily unavailable" } }));
  await page.locator("#redeem").click();
  await expect(page.getByRole("status")).toContainText("outcome uncertain; retry the same code and identity");
  await page.unroute("**/api/redeem");
  await page.route("**/api/redeem", route => route.fulfill({ status: 200, contentType: "application/json", body: '{"result":' }));
  await page.locator("#redeem").click();
  await expect(page.getByRole("status")).toContainText("outcome uncertain; retry the same code and identity");
  await page.unroute("**/api/redeem");
  await page.locator("#redeem").click();
  await expect(page.getByRole("status")).toContainText("accepted");
});

async function reloadAndUnlock(page, app, commitment) {
  await page.reload();
  await expect(page.locator("#unlockCustody")).toBeDisabled();
  await page.locator("#fingerprint").fill(app.cards.fingerprint);
  await page.locator("#trust").click();
  await expect(page.getByRole("status")).toContainText("Manifest authenticated");
  await page.getByRole("button", { name: "Unlock saved identity" }).click();
  await expect(page.getByRole("status")).toContainText("Identity unlocked");
  await expect(page.locator("#commitment")).toHaveText(commitment);
}

test("local wrap saves no plaintext and unlocks the sealed identity after reload", async ({ page, app }) => {
  await setup(page, app, app.cards.codes[0]);
  await page.locator("#generate").click();
  const phrase = await page.locator("#phrase").textContent();
  await page.locator("#hide").click();
  await restore(page, phrase);
  const commitment = await page.locator("#commitment").textContent();
  await page.getByRole("button", { name: "Save with Local Wrap Key" }).click();
  await expect(page.getByRole("status")).toContainText("Identity saved");
  await expect(page.locator("#savePrf")).toBeDisabled();
  await page.locator("#redeem").click();
  await expect(page.getByRole("status")).toContainText("Redemption: accepted");
  expect(app.command("seal").sealed).toBe(1);
  await page.locator("#verify").click();
  await expect(page.getByRole("status")).toContainText("pin persisted");
  const entropyHex = Buffer.from(mnemonicToEntropy(phrase, wordlist)).toString("hex");
  for (const [name, store] of [["introducer-custody-v1", "records"], ["introducer-pins-v1", "pins"]]) {
    const persisted = await page.evaluate(([name, store]) => new Promise((resolve, reject) => {
      const req = indexedDB.open(name);
      req.onerror = () => reject(req.error);
      req.onsuccess = () => {
        const db = req.result, tx = db.transaction(store), records = tx.objectStore(store);
        const keys = records.getAllKeys(), values = records.getAll();
        tx.onabort = () => reject(tx.error);
        tx.oncomplete = () => {
          db.close();
          resolve(JSON.stringify([keys.result, values.result], (_, value) => {
            if (value instanceof ArrayBuffer) value = new Uint8Array(value);
            if (ArrayBuffer.isView(value)) value = Array.from(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
            if (Array.isArray(value) && value.every(Number.isInteger))
              return value.map(v => v.toString(16).padStart(2, "0")).join("");
            return value;
          }));
        };
      };
    }), [name, store]);
    expect(persisted).toContain("introducer-local-dev");
    expect(persisted).not.toContain(phrase);
    expect(persisted).not.toContain(entropyHex);
  }
  await reloadAndUnlock(page, app, commitment);
  await page.locator("#verify").click();
  await expect(page.getByRole("status")).toContainText("verified sealed inclusion. pin unchanged");
  await page.locator("#clearCustody").click();
  await expect(page.getByRole("status")).toContainText("Saved identity cleared");
  await page.locator("#unlockCustody").click();
  await expect(page.getByRole("status")).toContainText("Custody missing");
});

for (const twoTap of [false, true]) {
  test(`PRF ${twoTap ? "two-tap" : "single-tap"} save, duplicate check and unlock`, async ({ page, app }) => {
    await page.addInitScript(twoTap => {
      window.calls = { create: 0, get: 0 };
      const rawId = new Uint8Array([1, 2, 3]).buffer;
      const credential = prf => ({ type: "public-key", rawId, getClientExtensionResults: () => ({ prf }) });
      const first = new Uint8Array(48).subarray(8, 40);
      first.fill(42);
      Object.defineProperty(navigator, "credentials", { value: {
        async create() {
          window.calls.create++;
          return credential(twoTap ? { enabled: true } : { results: { first } });
        },
        async get() {
          window.calls.get++;
          return credential({ results: { first: first.slice().buffer } });
        }
      } });
    }, twoTap);
    await setup(page, app);
    const phrase = identityVectors.identities[0].phrase;
    await restore(page, phrase);
    const commitment = await page.locator("#commitment").textContent();
    await expect(page.locator("#completePrf")).toBeHidden();
    await page.getByRole("button", { name: "Save with Passkey (PRF)" }).click();
    if (twoTap) {
      await expect(page.getByRole("status")).toContainText("Tap again");
      expect(await page.evaluate(() => window.calls)).toEqual({ create: 1, get: 0 });
      await page.getByRole("button", { name: "Tap again to complete PRF" }).click();
    }
    await expect(page.getByRole("status")).toContainText("Identity saved");
    await expect(page.locator("#completePrf")).toBeHidden();
    await expect(page.locator("#saveLocal")).toBeDisabled();
    await restore(page, phrase);
    await page.locator("#savePrf").click();
    await expect(page.getByRole("status")).toContainText("Custody already exists");
    expect(await page.evaluate(() => window.calls)).toEqual({ create: 1, get: Number(twoTap) });
    await reloadAndUnlock(page, app, commitment);
    expect(await page.evaluate(() => window.calls)).toEqual({ create: 0, get: 1 });
  });
}

test("present null and undefined custody records fail closed", async ({ page, app }) => {
  await page.goto(app.url + "/test.html");
  await page.waitForFunction(() => !!window.testApi);
  const errors = await page.evaluate(async () => {
    const api = window.testApi, deployment = "corrupt-custody";
    await api.clearCustody(deployment);
    const errors = [];
    for (const value of [null, undefined]) {
      await new Promise((resolve, reject) => {
        const req = indexedDB.open("introducer-custody-v1");
        req.onerror = () => reject(req.error);
        req.onsuccess = () => {
          const db = req.result, tx = db.transaction("records", "readwrite");
          tx.objectStore("records").put(value, deployment);
          tx.oncomplete = () => { db.close(); resolve(); }; tx.onabort = () => reject(tx.error);
        };
      });
      try { await api.unlockEntropy(deployment); }
      catch (error) { errors.push(error.message); }
    }
    return errors;
  });
  expect(errors).toEqual(["Invalid custody record", "Invalid custody record"]);
});
