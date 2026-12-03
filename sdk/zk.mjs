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

function artifactPath(extension) {
  const file = 'artifacts/semaphore-16.' + extension;
  if (import.meta.url.startsWith('file:') && globalThis.process?.getBuiltinModule) {
    const directory = globalThis.process.env.PROXENY_ZK_ARTIFACTS;
    if (directory !== undefined) {
      return globalThis.process.getBuiltinModule('node:path').resolve(directory, 'semaphore-16.' + extension);
    }
    return globalThis.process.getBuiltinModule('node:url').fileURLToPath(new URL('../pwa/' + file, import.meta.url));
  }
  return './' + file;
}

export async function proveMembership(entropy, D, epoch, members, message, scope) {
  const identity = membershipIdentity(entropy, D, epoch);
  const group = new Group(members);
  requireValue(group.indexOf(identity.commitment) >= 0, 'Membership is absent from the sealed epoch');
  return generateProof(identity, group, message, scope, ZK_DEPTH, {
    wasm: artifactPath('wasm'), zkey: artifactPath('zkey'),
  });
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
