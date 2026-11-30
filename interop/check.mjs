import assert from "node:assert/strict";
import { createHash, hkdfSync, webcrypto } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { entropyToMnemonic, mnemonicToEntropy } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { Identity } from "@semaphore-protocol/identity";
import { LeanIMT } from "@zk-kit/lean-imt";
import { poseidon2 } from "poseidon-lite";

const p = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const hex = bytes => Buffer.from(bytes).toString("hex");
const hash = (a, b) => poseidon2([a, b]);
const normalize = phrase => phrase.normalize("NFKD").trim().toLowerCase().replace(/\s+/gu, " ");
function decode(phrase) {
  const normalized = normalize(phrase);
  assert.match(normalized, /^[a-z]+(?: [a-z]+){11}$/);
  assert.equal(normalized.split(" ").length, 12);
  const entropy = mnemonicToEntropy(normalized, wordlist);
  assert.equal(entropy.length, 16);
  return entropy;
}
function commitment(text) {
  assert.equal(typeof text, "string");
  assert.match(text, /^[1-9][0-9]*$/);
  const value = BigInt(text);
  assert(value < p);
  return value;
}
function members(values) {
  const parsed = values.map(commitment);
  assert.equal(new Set(parsed).size, parsed.length);
  return parsed;
}
function identity(key) {
  assert(key instanceof Uint8Array && key.length === 32);
  return new Identity(key);
}
function infoFor(deployment) {
  assert.match(deployment, /^[\x20-\x7e]{1,128}$/);
  return Buffer.from(JSON.stringify([deployment, "membership", 1]), "utf8");
}
// Independent level-by-level tree construction, not LeanIMT internals.
function layers(leaves) {
  const levels = [leaves];
  while (levels.at(-1).length > 1) {
    const previous = levels.at(-1), next = [];
    for (let i = 0; i < previous.length; i += 2)
      next.push(i + 1 < previous.length ? hash(previous[i], previous[i + 1]) : previous[i]);
    levels.push(next);
  }
  return levels;
}
// Bind compressed paths to the original position and authenticated leaf count.
function verifyPath(leaf, leafIndex, count, proof, root) {
  if (!Number.isSafeInteger(leafIndex) || !Number.isSafeInteger(count) ||
      leafIndex < 0 || leafIndex >= count || count < 1 ||
      !Number.isSafeInteger(proof.index) || proof.index < 0) return false;
  let at = leafIndex, width = count, expectedIndex = 0, length = 0;
  while (width > 1) {
    if (at % 2 === 1 || at + 1 < width) {
      expectedIndex += (at % 2) * 2 ** length++;
    }
    at = Math.floor(at / 2); width = Math.ceil(width / 2);
  }
  if (proof.index !== expectedIndex || proof.siblings.length !== length) return false;
  let value = leaf;
  for (let bit = 0; bit < length; bit++)
    value = Math.floor(proof.index / 2 ** bit) % 2
      ? hash(proof.siblings[bit], value) : hash(value, proof.siblings[bit]);
  return value === root;
}
const salt = createHash("sha256").update("introducer/hkdf/v1").digest();
const identities = [];
for (const [entropyHex, deployment] of [
  ["00000000000000000000000000000000", "introducer-test"],
  ["000102030405060708090a0b0c0d0e0f", "introducer-test"],
  ["ffffffffffffffffffffffffffffffff", "introducer-test"],
  ["000102030405060708090a0b0c0d0e0f", 'test "quoted"\\deployment'],
  ["000102030405060708090a0b0c0d0e0f", "other-deployment"],
]) {
  const entropy = Buffer.from(entropyHex, "hex");
  const phrase = entropyToMnemonic(entropy, wordlist);
  assert.equal(hex(decode(phrase)), entropyHex);
  assert.equal(hex(decode(` \t${phrase.toUpperCase().replaceAll(" ", "\n  ")} `)), entropyHex);
  const info = infoFor(deployment);
  const key = Buffer.from(hkdfSync("sha256", entropy, salt, info, 32));
  const material = await webcrypto.subtle.importKey("raw", entropy, "HKDF", false, ["deriveBits"]);
  const browserKey = new Uint8Array(await webcrypto.subtle.deriveBits({
    name: "HKDF", hash: "SHA-256", salt, info
  }, material, 256));
  assert.equal(hex(browserKey), hex(key));
  const id = identity(browserKey);
  assert.equal(id.commitment, poseidon2(id.publicKey));
  assert.notEqual(new Identity(hex(key)).commitment, id.commitment);
  identities.push({ entropyHex, phrase, deployment, infoHex: hex(info), keyHex: hex(key),
    secretScalar: id.secretScalar.toString(), publicKey: id.publicKey.map(String),
    commitment: id.commitment.toString() });
}
assert.notEqual(identities[1].commitment, identities[4].commitment);
// Published BIP-39 zero-entropy example anchors mnemonic encoding independently
// of generating and decoding with the same library.
assert.equal(identities[0].phrase, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
assert.equal(identities[2].phrase, "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong");
for (const phrase of [
  identities[0].phrase.replace("about", "ａｂｏｕｔ"),
  `\ufeff${identities[0].phrase.replaceAll(" ", "\u3000")}\u00a0`,
]) assert.equal(hex(decode(phrase)), identities[0].entropyHex);
const invalidPhrases = ["", "abandon ".repeat(12).trim(),
  identities[0].phrase.replace("about", "notaword"),
  identities[0].phrase.split(" ").slice(1).join(" "),
  entropyToMnemonic(new Uint8Array(32), wordlist)];
for (const value of invalidPhrases) assert.throws(() => decode(value));
for (const key of [new Uint8Array(), new Uint8Array(31), new Uint8Array(33), "a".repeat(32)])
  assert.throws(() => identity(key));
infoFor("x".repeat(128));
for (const deployment of ["", "é", "x\n", "x\u007f", "x".repeat(129)]) assert.throws(() => infoFor(deployment));
const invalidCommitments = ["0", "-1", "+1", "01", " 1", "1 ", "1\n", "0x1", "1.0",
  "1e2", "", p.toString(), (p + 1n).toString(), "９"];
for (const value of [...invalidCommitments, 1, null]) assert.throws(() => commitment(value));
assert.throws(() => members(["1", "1"]));

const trees = [];
const cases = [[], ["1"], ["1", "2"], ["1", "2", "3"], ["3", "2", "1"],
  identities.map(i => i.commitment), Array.from({ length: 9 }, (_, i) => String(i + 1)),
  Array.from({ length: 6 }, (_, i) => String(i + 1)),
  Array.from({ length: 11 }, (_, i) => String(i + 1)),
  ["1", (p - 1n).toString()]];
for (const texts of cases) {
  const leaves = members(texts), batch = new LeanIMT(hash, leaves), incremental = new LeanIMT(hash);
  const prefixRoots = ["0"];
  for (const leaf of leaves) {
    incremental.insert(leaf);
    prefixRoots.push(incremental.root.toString());
  }
  const levels = layers(leaves), root = levels.at(-1)[0] ?? 0n;
  assert.equal(batch.root ?? 0n, root);
  assert.equal(incremental.root ?? 0n, root);
  const proofs = leaves.map((leaf, index) => {
    const proof = batch.generateProof(index);
    assert(batch.verifyProof(proof));
    let value = leaf, at = index, compressedIndex = 0, bit = 0;
    const siblings = [];
    for (const level of levels.slice(0, -1)) {
      const sibling = level[at ^ 1];
      if (sibling !== undefined) {
        siblings.push(sibling);
        if (at & 1) compressedIndex += 2 ** bit;
        value = at & 1 ? hash(sibling, value) : hash(value, sibling);
        bit++;
      }
      at = Math.floor(at / 2);
    }
    assert.equal(value, root);
    assert.deepEqual(proof.siblings, siblings);
    assert.equal(proof.index, compressedIndex);
    assert(!batch.verifyProof({ ...proof, leaf: (leaf + 1n) % p }));
    assert(verifyPath(leaf, index, leaves.length, proof, root));
    assert(!verifyPath((leaf + 1n) % p, index, leaves.length, proof, root));
    assert(!verifyPath(leaf, index, leaves.length, proof, (root + 1n) % p));
    for (const bad of [
      { ...proof, index: proof.index + 2 ** proof.siblings.length },
      { ...proof, index: proof.index + 2 ** 32 },
      { ...proof, siblings: [...proof.siblings, 1n] },
      ...(proof.siblings.length ? [
        { ...proof, siblings: proof.siblings.slice(1) },
        { ...proof, index: proof.index ^ 1 },
        ...proof.siblings.map((_, i) => ({ ...proof, siblings:
          proof.siblings.map((s, j) => j === i ? (s + 1n) % p : s) })),
      ] : []),
      ...(proof.siblings.length > 1 && proof.siblings[0] !== proof.siblings[1]
        ? [{ ...proof, siblings: [proof.siblings[1], proof.siblings[0], ...proof.siblings.slice(2)] }] : []),
    ]) assert(!verifyPath(leaf, index, leaves.length, bad, root));
    return { leafIndex: index, index: compressedIndex, siblings: siblings.map(String) };
  });
  trees.push({ leaves: texts, root: root.toString(), prefixRoots, proofs });
}
assert.notEqual(trees[3].root, trees[4].root);
// Exercise the historical zero-right-child bug outside the event admission profile.
const zeroBatch = new LeanIMT(hash, [1n, 0n]), zeroIncremental = new LeanIMT(hash);
zeroIncremental.insert(1n); zeroIncremental.insert(0n);
assert.equal(zeroBatch.root, hash(1n, 0n));
assert.equal(zeroBatch.root, zeroIncremental.root);
const vectors = { profile: "introducer-identity-tree-v1", fieldModulus: p.toString(),
  saltHex: hex(salt), identities, trees, invalidPhrases, invalidCommitments };
const path = new URL("./vectors.json", import.meta.url);
if (process.argv.includes("--generate")) writeFileSync(path, JSON.stringify(vectors, null, 2) + "\n");
else assert.deepEqual(vectors, JSON.parse(readFileSync(path, "utf8")));
console.log(`PASS JS: ${identities.length} identity vectors; ${trees.length} trees; all paths; negative validation; WebCrypto/OpenSSL HKDF; zero-child regression`);
