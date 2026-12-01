import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { LeanIMT } from "@zk-kit/lean-imt";
import { poseidon2 } from "poseidon-lite";
import { ed25519 } from "@noble/curves/ed25519.js";
const { PROFILE, FIELD, canonical, digest, parse, trust, checkpoint, replay, evaluate, persist } =
  await import(process.env.HISTORY_MODULE ?? "./history.mjs");

// Public fixture key material, NEVER an operator credential.
const fixtureSeed = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const key = createPrivateKey({ key: Buffer.concat([
  Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(fixtureSeed, "hex")
]), format: "der", type: "pkcs8" });
const publicKey = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
const manifest = ["introducer-manifest-v1", "introducer-history-test", PROFILE, publicKey];
const manifestBytes = canonical(manifest), fingerprint = digest(manifestBytes);
const ctx = trust(manifestBytes, fingerprint);
const signature = payload => sign(null, canonical(payload), key).toString("hex");
const envelope = payload => [payload, signature(payload)];
const checkpointPayload = entries => {
  const last = entries.at(-1);
  return ["introducer-checkpoint-v1", fingerprint, ctx.deployment, PROFILE,
    String(entries.length), last ? digest(canonical(last)) : ctx.genesis,
    last?.[11] ?? "0", last?.[10] ?? "0", last?.[8] ?? "0", last?.[9] ?? "0"];
};
function append(entries, kind, batch, minted) {
  const leaves = [...entries.flatMap(e => e[7]), ...batch].map(BigInt);
  const tree = new LeanIMT((a, b) => poseidon2([a, b]), leaves);
  return [...entries, ["introducer-log-entry-v1", fingerprint, ctx.deployment, PROFILE,
    String(entries.length + 1), entries.length ? digest(canonical(entries.at(-1))) : ctx.genesis,
    kind, batch, minted, String(leaves.length), String(leaves.length), (tree.root ?? 0n).toString()]];
}
const empty = [];
const mint = append(empty, "mint", [], "4");
const one = append(mint, "append", ["1"], "4");
const two = append(one, "append", ["2", "3"], "4");
const moreMint = append(two, "mint", [], "6");
const recovery = append(moreMint, "append", ["4"], "6");
const fork = append(one, "append", ["5"], "4");
const longerFork = append(fork, "mint", [], "8");
const snapshots = Object.fromEntries(Object.entries({ empty, mint, one, two, moreMint, recovery, fork, longerFork })
  .map(([name, entries]) => [name, { entries, checkpoint: envelope(checkpointPayload(entries)) }]));
const bytes = name => canonical(snapshots[name].checkpoint);
let checks = 0;
function expect(name, expected, result) {
  assert.equal(result.status, expected, name); checks++;
  return result;
}
function run(name, pin = null, displayed = null, member = "1", cache = null) {
  return evaluate(ctx, canonical(snapshots[name].entries), bytes(name), pin, displayed, member, cache);
}
assert(!expect("empty", "advanced", run("empty")).included);
assert(expect("signed inclusion", "advanced", run("one")).included);
assert(!expect("missing member", "advanced", run("one", null, null, "2")).included);
expect("retry", "same", run("one", bytes("one")));
expect("extension", "advanced", run("recovery", bytes("one")));
expect("rollback", "stale", run("one", bytes("two")));
const forkResult = expect("fork", "fork", run("fork", bytes("two")));
assert(forkResult.evidence.prior.equals(bytes("two")));
assert(forkResult.evidence.candidate.equals(bytes("fork")));
assert(forkResult.evidence.history.equals(canonical(fork)));
expect("longer fork", "fork", run("longerFork", bytes("two")));
const displayed = { id: digest(canonical(snapshots.two.checkpoint[0])), bytes: bytes("two") };
const afterDisplay = expect("recovery extends display", "advanced", run("recovery", null, displayed, "4"));
assert(afterDisplay.included && afterDisplay.displayedConfirmed && !afterDisplay.includedAtDisplay);
assert(run("recovery", null, displayed, "1").includedAtDisplay);
expect("display rollback", "stale", run("one", null, displayed));
expect("display fork", "fork", run("longerFork", null, displayed));
const stalePinDisplayFork = expect("fork against display not masked by longer pin", "fork",
  run("fork", bytes("recovery"), displayed));
assert(stalePinDisplayFork.evidence.prior.equals(bytes("two")));
assert(stalePinDisplayFork.evidence.candidate.equals(bytes("fork")));
assert(stalePinDisplayFork.evidence.history.equals(canonical(fork)));
const displayedFork = { id: digest(canonical(snapshots.fork.checkpoint[0])), bytes: bytes("fork") };
const pinDisplayFork = expect("same-length pin/display conflict not masked by shorter candidate", "fork",
  run("one", bytes("two"), displayedFork));
assert(pinDisplayFork.evidence.prior.equals(bytes("two")));
assert(pinDisplayFork.evidence.candidate.equals(bytes("fork")));
expect("wrong display digest", "display-invalid", run("two", null, { ...displayed, id: "0".repeat(64) }));
expect("cache exact", "advanced", run("two", null, null, "1", canonical(["1", "2", "3"])));
expect("cache reorder", "malformed", run("two", null, null, "1", canonical(["2", "1", "3"])));
expect("unsigned suffix", "malformed", evaluate(ctx, canonical(two), bytes("one")));
expect("short history", "malformed", evaluate(ctx, canonical(one), bytes("two")));
expect("bad pin", "pin-invalid", run("two", Buffer.from("[]")));
expect("bad member", "malformed", run("two", null, null, "01"));

// Two-phase persistence: never accept decisions made against a superseded pin.
const store = { pin: bytes("one") };
const a = run("two", store.pin), b = run("longerFork", store.pin);
assert.equal(persist(store, a), "advanced");
assert.equal(persist(store, b), "retry");
expect("concurrent longer fork on restart", "fork", run("longerFork", store.pin));
const old = run("moreMint", store.pin), newer = run("recovery", store.pin);
assert.equal(persist(store, newer), "advanced");
assert.equal(persist(store, old), "retry");
expect("concurrent stale on restart", "stale", run("moreMint", store.pin));
const priorBytes = Buffer.from(store.pin);
assert.equal(persist(store, run("recovery", store.pin)), "same");
assert(store.pin.equals(priorBytes));
const firstUse = { pin: null };
const firstA = run("two"), firstB = run("longerFork");
assert.equal(persist(firstUse, firstA), "advanced");
assert.equal(persist(firstUse, firstB), "retry");
expect("first-use fork on restart", "fork", run("longerFork", firstUse.pin));

// Corruptions are re-signed with the trusted test key, so signatures cannot
// mask semantic checks. Leaf-set cases additionally repair root/count fields
// to isolate the admission rule; ordinary corruptions isolate individual fields.
const malformedEntries = [];
function corrupt(name, entries, mutate, repairTree = false) {
  const changed = structuredClone(entries);
  mutate(changed);
  if (repairTree) {
    const leaves = [];
    for (const entry of changed) {
      leaves.push(...entry[7].map(BigInt));
      entry[9] = entry[10] = String(leaves.length);
      entry[11] = (new LeanIMT((a, b) => poseidon2([a, b]), leaves).root ?? 0n).toString();
    }
  }
  for (let i = 1; i < changed.length; i++) changed[i][5] = digest(canonical(changed[i - 1]));
  const cp = envelope(checkpointPayload(changed));
  expect(name, "malformed", evaluate(ctx, canonical(changed), canonical(cp)));
  malformedEntries.push({ name, entries: changed, checkpoint: cp });
}
corrupt("sequence", recovery, e => e[2][4] = "2");
corrupt("first predecessor", recovery, e => e[0][5] = "0".repeat(64));
corrupt("early root", recovery, e => e[1][11] = "7");
corrupt("root outside field", recovery, e => e[1][11] = FIELD.toString());
corrupt("deployment", recovery, e => e[1][2] = "other");
corrupt("profile", recovery, e => e[1][3] = "other");
corrupt("fingerprint", recovery, e => e[1][1] = "0".repeat(64));
corrupt("kind", recovery, e => e[1][6] = "zero");
corrupt("early count", recovery, e => e[1][10] = "2");
corrupt("spent", recovery, e => e[1][9] = "2");
corrupt("zero mint", recovery, e => e[3][8] = "4");
corrupt("decreasing mint", recovery, e => e[3][8] = "3");
corrupt("append inflates mint", recovery, e => e[2][8] = "5");
corrupt("append deflates mint", recovery, e => e[2][8] = "3");
corrupt("empty append", recovery, e => e[1][7] = [], true);
corrupt("mint with leaves", recovery, e => e[0][7] = ["9"]);
corrupt("duplicate existing", recovery, e => e[2][7] = ["1", "3"], true);
corrupt("duplicate batch", recovery, e => e[2][7] = ["2", "2"], true);
corrupt("zero leaf isolated", recovery, e => e[1][7] = ["0"], true);
// Poseidon reduces its inputs; use a multi-leaf batch so the invalid leaf is
// hashed away, leaving an in-range root. Removing the leaf range rule must fail.
corrupt("field leaf isolated", two, e => e[2][7] = [FIELD.toString(), "3"], true);
for (const value of ["0", "01", "-1", "1 ", FIELD.toString(), 1, null]) {
  corrupt(`bad leaf ${JSON.stringify(value)}`, recovery, e => e[1][7][0] = value);
}
corrupt("overspend", append(mint, "append", ["1", "2", "3", "4", "5"], "4"), () => {});
corrupt("numeric count", recovery, e => e[1][10] = 1);
corrupt("overflow count", recovery, e => e[1][8] = "9007199254740992");
corrupt("extra entry field", recovery, e => e[1].push("extra"));
// No separate smaller batch cap: one seal must take the whole pending pool.
const largeBatch = append(append([], "mint", [], "1001"), "append",
  Array.from({ length: 1001 }, (_, i) => String(i + 1)), "1001");
expect("whole-pool batch above 1000", "advanced",
  evaluate(ctx, canonical(largeBatch), canonical(envelope(checkpointPayload(largeBatch)))));

const badWire = [
  Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), canonical(two)]),
  Buffer.from(canonical(two).toString() + "\n"),
  Buffer.from(canonical(two).toString().replace("introducer", "\\u0069ntroducer")),
  Buffer.from(canonical(two).toString().replace('","', '", "')),
  Buffer.from([0xff]), Buffer.alloc(8 * 1024 * 1024 + 1, 32),
  canonical(Array.from({ length: 10001 }, () => [])),
];
for (const [i, value] of badWire.entries())
  expect(`bad wire ${i}`, "malformed", evaluate(ctx, value, bytes("two")));
const goodCP = snapshots.two.checkpoint;
const badSignatures = [goodCP[1].toUpperCase(), goodCP[1].slice(2), "00".repeat(64)];
const malleated = Buffer.from(goodCP[1], "hex");
const scalar = BigInt("0x" + Buffer.from(malleated.subarray(32)).reverse().toString("hex"));
const order = 2n ** 252n + 27742317777372353535851937790883648493n;
Buffer.from((scalar + order).toString(16).padStart(64, "0"), "hex").reverse().copy(malleated, 32);
badSignatures.push(malleated.toString("hex"));
// These signatures pass all structural/scalar/point gates; only the signature
// equation can reject them.
const flippedS = Buffer.from(goodCP[1], "hex");
flippedS[32] ^= 1;
assert(BigInt("0x" + Buffer.from(flippedS.subarray(32)).reverse().toString("hex")) < order);
const otherKey = createPrivateKey({ key: Buffer.concat([
  Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, 42)
]), format: "der", type: "pkcs8" });
badSignatures.push(flippedS.toString("hex"), snapshots.one.checkpoint[1],
  sign(null, canonical(goodCP[0]), otherKey).toString("hex"),
  sign(null, Buffer.from(JSON.stringify(goodCP[0], null, 1)), key).toString("hex"));
for (const sig of badSignatures)
  expect("bad signature", "malformed", evaluate(ctx, canonical(two), canonical([goodCP[0], sig])));
// Construct deliberate alternate-nonce signatures solely for adversarial tests.
const sha512 = b => createHash("sha512").update(b).digest();
const little = b => BigInt("0x" + Buffer.from(b).reverse().toString("hex"));
const le32 = n => Buffer.from(n.toString(16).padStart(64, "0"), "hex").reverse();
const expanded = sha512(Buffer.from(fixtureSeed, "hex")).subarray(0, 32);
expanded[0] &= 248; expanded[31] &= 63; expanded[31] |= 64;
const privateScalar = little(expanded);
function alternateSignature(payload, nonce) {
  const R = nonce === 0n ? Buffer.from("01" + "00".repeat(31), "hex")
    : Buffer.from(ed25519.Point.BASE.multiply(nonce).toBytes());
  const challenge = little(sha512(Buffer.concat([R, Buffer.from(publicKey, "hex"), canonical(payload)]))) % order;
  return Buffer.concat([R, le32((nonce + challenge * privateScalar) % order)]);
}
const identityR = alternateSignature(goodCP[0], 0n);
const identityChallenge = little(sha512(Buffer.concat([
  identityR.subarray(0, 32), Buffer.from(publicKey, "hex"), canonical(goodCP[0])
]))) % order;
assert(ed25519.Point.BASE.multiplyUnsafe(little(identityR.subarray(32))).equals(
  ed25519.Point.fromBytes(Buffer.from(publicKey, "hex")).multiplyUnsafe(identityChallenge)),
  "identity-R vector must satisfy the cofactorless group equation");
// This OpenSSL runtime also rejects identity R; the explicit point guard is
// defense in depth, not an independently necessary rejection on this runtime.
expect("identity R", "malformed", evaluate(ctx, canonical(two),
  canonical([goodCP[0], identityR.toString("hex")])));
const alternate = canonical([goodCP[0], alternateSignature(goodCP[0], 1n).toString("hex")]);
assert(!alternate.equals(bytes("two")));
const samePayload = expect("different signature same payload", "same",
  evaluate(ctx, canonical(two), alternate, bytes("two")));
const keepEnvelope = { pin: bytes("two") };
assert.equal(persist(keepEnvelope, samePayload), "same");
assert(keepEnvelope.pin.equals(bytes("two")));
for (const i of [1, 2, 3, 4, 5, 6, 7, 8, 9]) {
  const payload = [...goodCP[0]];
  payload[i] = i <= 3 ? "substituted" : "0";
  expect(`wrong signed checkpoint field ${i}`, "malformed",
    evaluate(ctx, canonical(two), canonical(envelope(payload))));
}
const invalidKeys = ["00".repeat(32), "01" + "00".repeat(31),
  "ed" + "ff".repeat(30) + "7f", publicKey.toUpperCase(), publicKey.slice(2)];
const torsion = ed25519.Point.fromBytes(Buffer.alloc(32));
const mixedKey = ed25519.Point.fromBytes(Buffer.from(publicKey, "hex")).add(torsion);
assert(!mixedKey.isSmallOrder() && !mixedKey.isTorsionFree());
invalidKeys.push(Buffer.from(mixedKey.toBytes()).toString("hex"));
for (const k of invalidKeys) {
  const m = canonical([...manifest.slice(0, 3), k]);
  assert.throws(() => trust(m, digest(m)));
}
assert.throws(() => trust(manifestBytes, "0".repeat(64)));
assert.throws(() => parse(Buffer.alloc(4097)));
for (const deployment of ["", "x".repeat(129), "é", "x\n"]) {
  const bad = canonical([manifest[0], deployment, PROFILE, publicKey]);
  assert.throws(() => trust(bad, digest(bad)));
}
const maxDeployment = canonical([manifest[0], "x".repeat(128), PROFILE, publicKey]);
trust(maxDeployment, digest(maxDeployment));

// Content limits: valid at the boundary, otherwise valid one past it. Tests
// call replay/checkpoint separately where each independently owns a limit.
// Mutant runs can select their relevant expensive boundary group.
const boundary = name => !process.env.HISTORY_BOUNDARY || process.env.HISTORY_BOUNDARY === name;
if (boundary("counts")) {
  const atMax = append([], "mint", [], "9007199254740991");
  expect("max integer", "advanced", evaluate(ctx, canonical(atMax), canonical(envelope(checkpointPayload(atMax)))));
  const aboveMax = append([], "mint", [], "9007199254740992");
  expect("over max integer", "malformed", evaluate(ctx, canonical(aboveMax), canonical(envelope(checkpointPayload(aboveMax)))));
  const cp = [...goodCP[0]];
  cp[4] = "10000"; cp[7] = cp[8] = cp[9] = "10000";
  checkpoint(ctx, canonical(envelope(cp)));
  const tooLong = [...cp]; tooLong[4] = "10001";
  assert.throws(() => checkpoint(ctx, canonical(envelope(tooLong))), "checkpoint length cap");
  const tooMany = [...cp]; tooMany[7] = tooMany[8] = tooMany[9] = "10001";
  assert.throws(() => checkpoint(ctx, canonical(envelope(tooMany))), "checkpoint member cap");
  const edge = append(mint, "append", [(FIELD - 1n).toString()], "4");
  expect("field minus one leaf and root", "advanced",
    evaluate(ctx, canonical(edge), canonical(envelope(checkpointPayload(edge)))));
}
if (boundary("bytes")) {
  for (const limit of [4096, 8 * 1024 * 1024]) {
    // Syntactically canonical JSON at the exact raw byte limit. This isolates
    // the pre-parse guard; it is not a valid history/manifest.
    parse(canonical("a".repeat(limit - 2)), limit);
    assert.throws(() => parse(canonical("a".repeat(limit - 1)), limit), "raw byte cap");
  }
}
if (boundary("entries")) {
  const entries = [];
  let previous = ctx.genesis;
  for (let i = 1; i <= 10001; i++) {
    const entry = ["introducer-log-entry-v1", fingerprint, ctx.deployment, PROFILE,
      String(i), previous, "mint", [], String(i), "0", "0", "0"];
    entries.push(entry); previous = digest(canonical(entry));
  }
  assert.equal(replay(ctx, canonical(entries.slice(0, 10000))).states.length, 10001);
  assert.throws(() => replay(ctx, canonical(entries)), "entry cap");
}
if (boundary("leaves")) {
  // Build each prefix once. Mint allows one more than the leaf limit so only
  // the total-leaf check can reject the last otherwise valid Append.
  const entries = append([], "mint", [], "10001");
  const tree = new LeanIMT((a, b) => poseidon2([a, b]));
  let used = 0;
  while (used < 10001) {
    const count = Math.min(1000, 10001 - used);
    const batch = Array.from({ length: count }, (_, i) => String(used + i + 1));
    tree.insertMany(batch.map(BigInt)); used += count;
    entries.push(["introducer-log-entry-v1", fingerprint, ctx.deployment, PROFILE,
      String(entries.length + 1), digest(canonical(entries.at(-1))), "append", batch,
      "10001", String(used), String(used), tree.root.toString()]);
    if (used === 1000) assert.equal(replay(ctx, canonical(entries)).leaves.length, 1000);
    if (used === 10000) assert.equal(replay(ctx, canonical(entries)).leaves.length, 10000);
  }
  assert.throws(() => replay(ctx, canonical(entries)), "total leaf cap");
}
// The RFC 8032 empty-message vector independently anchors OpenSSL semantics.
const rfcPublic = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"),
  Buffer.from("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "hex")]), format: "der", type: "spki" });
assert(verify(null, Buffer.alloc(0), rfcPublic, Buffer.from(
  "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f" +
  "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", "hex")));
const vectors = { fixtureSeed, manifest, manifestHex: manifestBytes.toString("hex"),
  fingerprint, genesis: ctx.genesis, snapshots,
  payloadHex: canonical(goodCP[0]).toString("hex"), checkpointId: digest(canonical(goodCP[0])),
  entryHashes: recovery.map(e => digest(canonical(e))), malformedEntries, invalidKeys, badSignatures,
  identityR: identityR.toString("hex"), alternateCheckpoint: JSON.parse(alternate.toString()) };
const file = new URL("./history-vectors.json", import.meta.url);
if (process.argv.includes("--generate")) writeFileSync(file, JSON.stringify(vectors, null, 2) + "\n");
else assert.deepEqual(vectors, JSON.parse(readFileSync(file, "utf8")));
console.log(`PASS history: ${Object.keys(snapshots).length} signed snapshots; ${checks} outcome checks; strict Ed25519; canonical bytes; simulated two-phase pin races`);
