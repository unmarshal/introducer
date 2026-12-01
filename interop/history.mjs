// Reference public-history verifier. No network, browser persistence or signing.
import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { TextDecoder } from "node:util";
import { ed25519 } from "@noble/curves/ed25519.js";
import { LeanIMT } from "@zk-kit/lean-imt";
import { poseidon2 } from "poseidon-lite";

export const PROFILE = "introducer-identity-tree-v1";
export const FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const ORDER = 7237005577332262213973186563042994240857116359379907606001950938285454250989n;
const MAX = BigInt(Number.MAX_SAFE_INTEGER);
export const canonical = value => Buffer.from(JSON.stringify(value), "utf8");
export const digest = bytes => createHash("sha256").update(bytes).digest("hex");
const arr = (value, length) => assert(Array.isArray(value) && value.length === length);
const hex = (value, bytes) => {
  assert(typeof value === "string" && new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(value));
  return Buffer.from(value, "hex");
};
function integer(value, max = MAX) {
  assert(typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value));
  assert(value.length <= max.toString().length);
  const number = BigInt(value);
  assert(number <= max);
  return number;
}
function point(bytes) {
  const p = ed25519.Point.fromBytes(bytes);
  assert(Buffer.from(p.toBytes()).equals(bytes));
  assert(!p.is0() && p.isTorsionFree());
}
export function parse(bytes, limit = 4096) {
  assert(Buffer.isBuffer(bytes) && bytes.length <= limit);
  const value = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
  assert(canonical(value).equals(bytes));
  return value;
}
export function trust(manifestBytes, expectedFingerprint) {
  hex(expectedFingerprint, 32);
  assert.equal(digest(manifestBytes), expectedFingerprint);
  const manifest = parse(manifestBytes);
  arr(manifest, 4);
  const [tag, deployment, profile, publicKey] = manifest;
  assert.equal(tag, "introducer-manifest-v1");
  assert(typeof deployment === "string" && /^[\x20-\x7e]{1,128}$/.test(deployment));
  assert.equal(profile, PROFILE);
  const raw = hex(publicKey, 32);
  point(raw);
  const key = createPublicKey({
    key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]),
    format: "der", type: "spki"
  });
  return { fingerprint: expectedFingerprint, deployment, profile, key,
    genesis: digest(canonical(["introducer-genesis-v1", expectedFingerprint])) };
}
function binding(ctx, f, d, p) {
  assert.equal(f, ctx.fingerprint); assert.equal(d, ctx.deployment); assert.equal(p, ctx.profile);
}
export function checkpoint(ctx, bytes) {
  const envelope = parse(bytes);
  arr(envelope, 2);
  const [payload, encodedSignature] = envelope;
  arr(payload, 10);
  const [tag, f, d, p, length, head, root, members, minted, spent] = payload;
  assert.equal(tag, "introducer-checkpoint-v1"); binding(ctx, f, d, p);
  const n = integer(length); hex(head, 32);
  integer(root, FIELD - 1n);
  const count = integer(members), issued = integer(minted), consumed = integer(spent);
  assert(n <= 10000n && count <= 10000n && count === consumed && count <= issued);
  if (n === 0n) {
    assert.equal(head, ctx.genesis);
    assert.equal(root, "0"); assert(count === 0n && issued === 0n);
  }
  const signature = hex(encodedSignature, 64);
  point(signature.subarray(0, 32));
  const s = BigInt(`0x${Buffer.from(signature.subarray(32)).reverse().toString("hex")}`);
  assert(s < ORDER);
  assert(verify(null, canonical(payload), ctx.key, signature));
  return { payload, bytes, id: digest(canonical(payload)), length: Number(n),
    state: { head, root, members, minted, spent } };
}
export function replay(ctx, bytes) {
  const entries = parse(bytes, 8 * 1024 * 1024);
  assert(Array.isArray(entries) && entries.length <= 10000);
  const leaves = [], seen = new Set(), tree = new LeanIMT((a, b) => poseidon2([a, b]));
  const states = [{ head: ctx.genesis, root: "0", members: "0", minted: "0", spent: "0" }];
  for (const entry of entries) {
    arr(entry, 12);
    const [tag, f, d, p, seq, prev, kind, batch, minted, spent, count, root] = entry;
    assert.equal(tag, "introducer-log-entry-v1"); binding(ctx, f, d, p);
    assert.equal(integer(seq), BigInt(states.length)); hex(prev, 32);
    const old = states.at(-1);
    assert.equal(prev, old.head);
    assert(Array.isArray(batch));
    const issued = integer(minted), consumed = integer(spent), members = integer(count);
    integer(root, FIELD - 1n);
    assert(members === consumed && members <= issued && members <= 10000n);
    if (kind === "mint") {
      assert(batch.length === 0 && issued > BigInt(old.minted));
      assert.equal(count, old.members); assert.equal(spent, old.spent);
    } else {
      assert.equal(kind, "append");
      assert(batch.length > 0 && minted === old.minted);
      assert.equal(members, BigInt(old.members) + BigInt(batch.length));
      for (const leaf of batch) {
        const value = integer(leaf, FIELD - 1n);
        assert(value > 0n && !seen.has(leaf));
        seen.add(leaf); leaves.push(leaf); tree.insert(value);
      }
    }
    assert.equal(root, (tree.root ?? 0n).toString());
    states.push({ head: digest(canonical(entry)), root, members: count, minted, spent });
  }
  return { states, leaves };
}
function matches(anchor, state) {
  return state !== undefined && canonical(anchor.state).equals(canonical(state));
}
// Verified local pin is a signed lower bound. Full candidate replay authenticates
// its prefix against that pin; a pin is never an unchecked downloaded structure.
export function evaluate(ctx, historyBytes, checkpointBytes, pinBytes = null,
                         displayed = null, member = null, cache = null) {
  let pin = null, anchor = null;
  try {
    if (pinBytes !== null) pin = checkpoint(ctx, pinBytes);
  } catch { return { status: "pin-invalid" }; }
  try {
    if (displayed !== null) {
      hex(displayed.id, 32);
      anchor = checkpoint(ctx, displayed.bytes);
      assert.equal(anchor.id, displayed.id);
    }
  } catch { return { status: "display-invalid" }; }
  const fork = prior => ({ status: "fork", evidence: {
    prior: Buffer.from(prior), candidate: Buffer.from(checkpointBytes),
    history: Buffer.from(historyBytes)
  } });
  try {
    const candidate = checkpoint(ctx, checkpointBytes);
    const history = replay(ctx, historyBytes);
    assert.equal(candidate.length, history.states.length - 1);
    assert(matches(candidate, history.states.at(-1)));
    if (cache !== null) assert.deepEqual(parse(cache, 8 * 1024 * 1024), history.leaves);
    let status = "advanced";
    for (const [prior, priorBytes] of [[pin, pinBytes], [anchor, displayed?.bytes]]) {
      if (prior !== null && candidate.length >= prior.length &&
          !matches(prior, history.states[prior.length])) return fork(priorBytes);
    }
    if (pin !== null && anchor !== null && pin.length === anchor.length &&
        !canonical(pin.payload).equals(canonical(anchor.payload))) {
      return { status: "fork", evidence: {
        prior: Buffer.from(pinBytes), candidate: Buffer.from(displayed.bytes)
      } };
    }
    if ((pin !== null && candidate.length < pin.length) ||
        (anchor !== null && candidate.length < anchor.length)) return { status: "stale" };
    if (pin !== null && candidate.length === pin.length) {
      assert(canonical(candidate.payload).equals(canonical(pin.payload)));
      status = "same";
    }
    const displayedLength = anchor === null ? null : Number(anchor.state.members);
    if (member !== null) assert(integer(member, FIELD - 1n) > 0n);
    const index = history.leaves.indexOf(member);
    return { status, authentic: true, included: index >= 0,
      displayedConfirmed: displayed !== null,
      includedAtDisplay: displayed !== null && index >= 0 && index < displayedLength,
      expectedPin: pinBytes === null ? null : Buffer.from(pinBytes),
      candidate: Buffer.from(checkpointBytes), checkpointId: candidate.id };
  } catch {
    return { status: "malformed" };
  }
}
// Models only the synchronous compare/write portion of an IndexedDB transaction.
// Caller binds this store to the separately trusted D/F. No awaits belong here.
export function persist(store, decision) {
  assert(["advanced", "same"].includes(decision.status));
  const sameVersion = store.pin === null ? decision.expectedPin === null
    : decision.expectedPin !== null && store.pin.equals(decision.expectedPin);
  if (!sameVersion) return "retry";
  if (decision.status === "same") return "same";
  store.pin = Buffer.from(decision.candidate);
  return "advanced";
}
