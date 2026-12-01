import { sha256 } from "@noble/hashes/sha2.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { LeanIMT } from "@zk-kit/lean-imt";
import { poseidon2 } from "poseidon-lite";

const encoder = new TextEncoder();
const P = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const PROFILE = "introducer-identity-tree-v1";
function check(ok, message = "Malformed signed history") { if (!ok) throw Error(message); }
const canonical = v => JSON.stringify(v);
const toHex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
export const digest = s => toHex(sha256(encoder.encode(s)));
function hex(s, length) {
  check(typeof s === "string" && new RegExp(`^[0-9a-f]{${length * 2}}$`).test(s));
  return Uint8Array.from(s.match(/../g), x => parseInt(x, 16));
}
function parse(s, limit = 4096) {
  check(typeof s === "string" && encoder.encode(s).length <= limit);
  const v = JSON.parse(s); check(canonical(v) === s); return v;
}
function array(v, n) { check(Array.isArray(v) && v.length === n); }
function integer(s, max = BigInt(Number.MAX_SAFE_INTEGER)) {
  check(typeof s === "string" && /^(0|[1-9][0-9]*)$/.test(s) && s.length <= max.toString().length);
  const n = BigInt(s); check(n <= max); return n;
}
export function commitment(s) { check(integer(s, P - 1n) > 0n); return s; }
function point(b) {
  const p = ed25519.Point.fromBytes(b);
  check(toHex(p.toBytes()) === toHex(b) && !p.is0() && p.isTorsionFree());
}
export function trust(manifestText, expectedF) {
  hex(expectedF, 32); check(digest(manifestText) === expectedF, "Manifest fingerprint mismatch");
  const m = parse(manifestText); array(m, 4);
  check(m[0] === "introducer-manifest-v1" && m[2] === PROFILE);
  check(typeof m[1] === "string" && /^[\x20-\x7e]{1,128}$/.test(m[1]));
  const key = hex(m[3], 32); point(key);
  return { f: expectedF, d: m[1], p: PROFILE, key,
    genesis: digest(canonical(["introducer-genesis-v1", expectedF])) };
}
function bound(c, f, d, p) { check(f === c.f && d === c.d && p === c.p); }
export function checkpoint(c, text) {
  const e = parse(text); array(e, 2); const p = e[0]; array(p, 10);
  check(p[0] === "introducer-checkpoint-v1"); bound(c, p[1], p[2], p[3]);
  const n = integer(p[4]), members = integer(p[7]), minted = integer(p[8]), spent = integer(p[9]);
  hex(p[5], 32); integer(p[6], P - 1n);
  check(n <= 10000n && members <= 10000n && members === spent && members <= minted);
  if (n === 0n) check(p[5] === c.genesis && p[6] === "0" && members === 0n && minted === 0n);
  const sig = hex(e[1], 64); point(sig.slice(0, 32));
  check(BigInt("0x" + toHex(sig.slice(32).reverse())) < L);
  // Noble uses a cofactored equation. Requiring prime-order K and R above makes
  // it equivalent here to the profile's cofactorless equation; do not remove it.
  check(ed25519.verify(sig, encoder.encode(canonical(p)), c.key, { zip215: false }), "Invalid checkpoint signature");
  return { payload: p, length: Number(n), id: digest(canonical(p)),
    state: [p[5], p[6], p[7], p[8], p[9]] };
}
export function replay(c, text) {
  const entries = parse(text, 8 * 1024 * 1024);
  check(Array.isArray(entries) && entries.length <= 10000);
  const states = [[c.genesis, "0", "0", "0", "0"]], leaves = [], seen = new Set();
  const tree = new LeanIMT((a, b) => poseidon2([a, b]));
  for (const e of entries) {
    array(e, 12);
    check(e[0] === "introducer-log-entry-v1"); bound(c, e[1], e[2], e[3]);
    check(integer(e[4]) === BigInt(states.length)); hex(e[5], 32);
    const old = states.at(-1); check(e[5] === old[0]);
    check(Array.isArray(e[7]));
    const minted = integer(e[8]), spent = integer(e[9]), count = integer(e[10]);
    integer(e[11], P - 1n);
    check(spent === count && count <= minted && count <= 10000n);
    if (e[6] === "mint") {
      check(e[7].length === 0 && minted > BigInt(old[3]) && e[9] === old[4] && e[10] === old[2]);
    } else {
      check(e[6] === "append" && e[7].length > 0 && e[8] === old[3]);
      check(count === BigInt(old[2]) + BigInt(e[7].length));
      for (const value of e[7]) {
        commitment(value); check(!seen.has(value)); seen.add(value); leaves.push(value); tree.insert(BigInt(value));
      }
    }
    check(e[11] === (tree.root ?? 0n).toString());
    states.push([digest(canonical(e)), e[11], e[10], e[8], e[9]]);
  }
  return { states, leaves };
}
export function evaluate(c, bundle, pin = null, display = null, own = null) {
  let previous, anchor;
  try { previous = pin === null ? null : checkpoint(c, pin); }
  catch { return { status: "pin-invalid" }; }
  try {
    anchor = display === null ? null : checkpoint(c, display.checkpoint);
    if (anchor) { hex(display.id, 32); check(anchor.id === display.id); }
  } catch { return { status: "display-invalid" }; }
  try {
    const candidate = checkpoint(c, bundle.checkpoint), history = replay(c, bundle.history);
    check(candidate.length === history.states.length - 1);
    check(canonical(candidate.state) === canonical(history.states.at(-1)));
    if (bundle.members !== undefined) check(canonical(bundle.members) === canonical(history.leaves));
    let status = "advanced";
    for (const [prior, raw] of [[previous, pin], [anchor, display?.checkpoint]]) {
      if (prior && candidate.length >= prior.length &&
          canonical(prior.state) !== canonical(history.states[prior.length])) {
        return { status: "fork", evidence: { prior: raw, candidate: bundle.checkpoint,
          history: bundle.history } };
      }
    }
    if (previous && anchor && previous.length === anchor.length &&
        canonical(previous.payload) !== canonical(anchor.payload)) {
      return { status: "fork", evidence: { prior: pin, candidate: display.checkpoint } };
    }
    if ((previous && candidate.length < previous.length) ||
        (anchor && candidate.length < anchor.length)) return { status: "stale" };
    if (previous?.length === candidate.length) {
      check(canonical(previous.payload) === canonical(candidate.payload)); status = "same";
    }
    if (own !== null) commitment(own);
    const position = history.leaves.indexOf(own);
    return { status, authentic: true, included: position >= 0, displayedConfirmed: !!anchor,
      includedAtDisplay: !!anchor && position >= 0 && position < Number(anchor.state[2]),
      expectedPin: pin, candidate: bundle.checkpoint, checkpointId: candidate.id };
  } catch { return { status: "malformed" }; }
}
