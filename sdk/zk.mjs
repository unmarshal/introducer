import { Group } from '@semaphore-protocol/group';
import { generateProof, verifyProof } from '@semaphore-protocol/proof';
import { hashValue, membershipIdentity, requireValue } from './crypto.mjs';

export const ZK_DEPTH = 16;
export const RATE_LIMITS = Object.freeze({
  request: { scope: 'request', slots: 4 },
  respond: { scope: 'respond', slots: 8 },
  enter: { scope: 'enter', slots: 8 },
  poll_create: { scope: 'poll_create', slots: 8 },
  post: { scope: 'post', slots: 8 },
  comment: { scope: 'comment', slots: 30 },
});
export const slotLimits = Object.freeze(Object.fromEntries(Object.entries(RATE_LIMITS).map(([kind, policy]) => [kind, policy.slots])));
export const utcPeriod = () => new Date().toISOString().slice(0, 10);

// Semaphore serializes the input integers as decimals. It hashes them with Keccak inside Groth16.
const signal = value => BigInt('0x' + hashValue(value)).toString();
export const scopeHash = (D, epoch, kind, period, slot) =>
  signal(['intro-scope-v2', D, String(epoch), kind, period, String(slot)]);
export const pollScope = (D, epoch, pollId) => signal(['intro-poll-v1', D, String(epoch), pollId]);
export const messageHash = (D, epoch, kind, payloadDigest) =>
  signal(['intro-msg-v2', D, String(epoch), kind, payloadDigest]);
export const voteMessage = (D, epoch, pollId, optionIndex) =>
  signal(['intro-vote-v1', D, String(epoch), pollId, String(optionIndex)]);

function isNodeRuntime() {
  return import.meta.url.startsWith('file:') && Boolean(globalThis.process?.getBuiltinModule);
}

function artifactPath(extension) {
  const file = 'artifacts/semaphore-16.' + extension;
  if (isNodeRuntime()) {
    const directory = globalThis.process.env.PROXENY_ZK_ARTIFACTS;
    if (directory !== undefined) {
      return globalThis.process.getBuiltinModule('node:path').resolve(directory, 'semaphore-16.' + extension);
    }
    return globalThis.process.getBuiltinModule('node:url').fileURLToPath(new URL('../pwa/' + file, import.meta.url));
  }
  return './' + file;
}

let browserArtifactsPromise;

async function fetchArtifactBytes(url) {
  // Send same-origin cookies so static ZK artifacts load behind access-gated PWA origins
  // without ever sending credentials cross-origin.
  const response = await fetch(url, { credentials: 'same-origin', redirect: 'error' });
  requireValue(response.ok, 'Unable to load proof artifact');
  return new Uint8Array(await response.arrayBuffer());
}

async function resolveArtifacts() {
  if (isNodeRuntime()) {
    return { wasm: artifactPath('wasm'), zkey: artifactPath('zkey') };
  }
  if (!browserArtifactsPromise) {
    browserArtifactsPromise = Promise.all([
      fetchArtifactBytes(artifactPath('wasm')),
      fetchArtifactBytes(artifactPath('zkey')),
    ]).then(([wasm, zkey]) => ({ wasm, zkey })).catch(error => {
      browserArtifactsPromise = undefined;
      throw error;
    });
  }
  return browserArtifactsPromise;
}

export function prewarmZkArtifacts() {
  if (isNodeRuntime()) return;
  void resolveArtifacts().catch(() => {
    // Background warm-up is best-effort; proveMembership retries on demand.
  });
}

const groupCache = new Map();

function cachedGroup(D, epoch, members) {
  const key = [D, epoch, members.length, members[0] ?? '', members.at(-1) ?? ''].join(':');
  let group = groupCache.get(key);
  if (group) return group;
  group = new Group(members);
  if (groupCache.size >= 4) groupCache.delete(groupCache.keys().next().value);
  groupCache.set(key, group);
  return group;
}

export async function proveMembership(entropy, D, epoch, members, message, scope) {
  const identity = membershipIdentity(entropy, D, epoch);
  const group = cachedGroup(D, epoch, members);
  requireValue(group.indexOf(identity.commitment) >= 0, 'Membership is absent from the sealed epoch');
  const artifacts = await resolveArtifacts();
  return generateProof(identity, group, message, scope, ZK_DEPTH, artifacts);
}

export { verifyProof };
export async function terminateZk() {
  await globalThis.curve_bn128?.terminate?.();
}

export const personaSlotScope = (D, epoch, slot) =>
  signal(['proxeny-persona-slot-v1', D, String(epoch), String(slot)]);
export const personaClaimMessage = (D, epoch, personaPkHash, handleHash, ciphertextDigest) =>
  signal(['proxeny-persona-claim-v1', D, String(epoch), personaPkHash, handleHash, ciphertextDigest]);
export const personaActivateMessage = (D, epoch, personaPkHash) =>
  signal(['proxeny-persona-activate-v1', D, String(epoch), personaPkHash]);
