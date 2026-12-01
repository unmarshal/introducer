import { Base8, addPoint, inCurve, mulPointEscalar, r, subOrder as q } from '../../interop/node_modules/@zk-kit/baby-jubjub/dist/index.js';
import { sha256, sha512 } from '../../interop/node_modules/@noble/hashes/sha2.js';
import {
  canonical, concatBytes, digest, hex, integerBytes, integerFrom, isHex, modPow,
  randomBytes, requireValue, unhex, unsigned, utf8ToBytes,
} from './crypto.mjs';

const neutral = [0n, 1n];
const equals = (a, b) => a[0] === b[0] && a[1] === b[1];
const mod = value => (value % q + q) % q;
const encodePoint = point => point.map(String);
const pointBytes = point => concatBytes(...point.map(x => integerBytes(x, 32)));
export const newPseudonym = () => hex(randomBytes(16));

function randomScalar(min = 1n) {
  for (;;) {
    const bytes = randomBytes(32);
    bytes[0] &= 0x07;
    const scalar = integerFrom(bytes);
    if (scalar >= min && scalar < q) return scalar;
  }
}
function decodePoint(point) {
  requireValue(Array.isArray(point) && point.length === 2, 'Invalid Baby Jubjub point');
  const coordinates = point.map(x => unsigned(x, r - 1n));
  requireValue(!equals(coordinates, neutral) && inCurve(coordinates) &&
    equals(mulPointEscalar(coordinates, q), neutral), 'Invalid Baby Jubjub subgroup point');
  return coordinates;
}
export function createStewards() {
  for (;;) {
    const secret = randomScalar();
    // Shamir's linear coefficient is allowed to be zero. The quadratic
    // coefficient is nonzero to enforce the chosen threshold.
    const linear = randomScalar(0n);
    const quadratic = randomScalar();
    const shares = Array.from({ length: 5 }, (_, offset) => {
      const index = offset + 1;
      const x = BigInt(index);
      const scalar = mod(secret + linear * x + quadratic * x * x);
      return { index, scalar: String(scalar), publicShare: encodePoint(mulPointEscalar(Base8, scalar)) };
    });
    if (shares.every(share => share.scalar !== '0')) {
      return { PK_stewards: encodePoint(mulPointEscalar(Base8, secret)), shares };
    }
  }
}
export function validateEscrow(blob) {
  requireValue(isHex(blob.blob_id, 16) && isHex(blob.iv_hex, 12), 'Invalid escrow identifiers');
  const size = blob.ciphertext_hex?.length / 2;
  requireValue(size >= 16 && size <= 4096 && isHex(blob.ciphertext_hex, size), 'Invalid escrow ciphertext');
  return decodePoint([blob.c1_x, blob.c1_y]);
}
async function aesKey(shared, usages) {
  const bytes = sha256(concatBytes(utf8ToBytes('introducer/escrow-v1'), pointBytes(shared)));
  return crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, usages);
}
const additionalData = (D, id) => canonical(['introducer-escrow-v1', D, id]);
export async function encryptEscrow(D, publicKey, { person_ref, pseudonym_id }) {
  requireValue(typeof person_ref === 'string' && person_ref.length > 0 && person_ref.length <= 256 &&
    isHex(pseudonym_id, 16), 'Invalid onboarding details');
  const pk = decodePoint(publicKey);
  const scalar = randomScalar();
  const [c1_x, c1_y] = encodePoint(mulPointEscalar(Base8, scalar));
  const blob_id = hex(randomBytes(16));
  const iv = randomBytes(12);
  const key = await aesKey(mulPointEscalar(pk, scalar), ['encrypt']);
  const plaintext = canonical({ person_ref, pseudonym_id });
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: additionalData(D, blob_id) },
    key, plaintext);
  return { blob_id, c1_x, c1_y, iv_hex: hex(iv), ciphertext_hex: hex(new Uint8Array(ciphertext)) };
}
function dleqChallenge(D, blob, c1, index, publicShare, partial, t1, t2) {
  const binding = canonical(['introducer-escrow-dleq-v1', D, blob.blob_id, blob.iv_hex,
    digest(unhex(blob.ciphertext_hex, blob.ciphertext_hex.length / 2)), String(index)]);
  return mod(integerFrom(sha512(concatBytes(binding, ...[Base8, c1, publicShare, partial, t1, t2].map(pointBytes)))));
}
export function makeDecryptionShare(D, blob, steward) {
  requireValue(Number.isInteger(steward.index) && steward.index >= 1 && steward.index <= 5, 'Invalid steward index');
  const c1 = validateEscrow(blob);
  const secret = unsigned(steward.scalar, q - 1n, 1n);
  const publicShare = decodePoint(steward.publicShare);
  requireValue(equals(mulPointEscalar(Base8, secret), publicShare), 'Steward share key mismatch');
  const partial = mulPointEscalar(c1, secret);
  const nonce = randomScalar();
  const t1 = mulPointEscalar(Base8, nonce);
  const t2 = mulPointEscalar(c1, nonce);
  const c = dleqChallenge(D, blob, c1, steward.index, publicShare, partial, t1, t2);
  return { index: steward.index, partial: encodePoint(partial), t1: encodePoint(t1), t2: encodePoint(t2),
    z: String(mod(nonce + c * secret)) };
}
function verifiedPartial(D, blob, c1, proof, publicShares) {
  try {
    const { index } = proof;
    const publicShare = decodePoint(publicShares.get(index));
    const [partial, t1, t2] = [proof.partial, proof.t1, proof.t2].map(decodePoint);
    const z = unsigned(proof.z, q - 1n);
    const c = dleqChallenge(D, blob, c1, index, publicShare, partial, t1, t2);
    requireValue(equals(mulPointEscalar(Base8, z), addPoint(t1, mulPointEscalar(publicShare, c))) &&
      equals(mulPointEscalar(c1, z), addPoint(t2, mulPointEscalar(partial, c))), 'Proof equation failed');
    return partial;
  } catch {
    throw new Error('Invalid DLEQ proof');
  }
}
export async function decryptEscrow(D, blob, proofs, stewards) {
  requireValue(proofs.length >= 3 && proofs.length <= 5, 'At least three steward shares are required');
  const indices = proofs.map(({ index }) => index);
  requireValue(new Set(indices).size === proofs.length, 'Duplicate steward');
  const c1 = validateEscrow(blob);
  const publicShares = new Map(stewards.map(({ index, publicShare }) => [index, publicShare]));
  const partials = proofs.map(proof => verifiedPartial(D, blob, c1, proof, publicShares));
  const shared = partials.reduce((sum, partial, i) => {
    const x = BigInt(indices[i]);
    let numerator = 1n;
    let denominator = 1n;
    for (const index of indices) {
      if (index === indices[i]) continue;
      numerator = mod(numerator * -BigInt(index));
      denominator = mod(denominator * (x - BigInt(index)));
    }
    const weight = mod(numerator * modPow(denominator, q - 2n, q));
    return addPoint(sum, mulPointEscalar(partial, weight));
  }, neutral);
  const key = await aesKey(shared, ['decrypt']);
  const plaintext = await crypto.subtle.decrypt({
    name: 'AES-GCM', iv: unhex(blob.iv_hex, 12), additionalData: additionalData(D, blob.blob_id),
  }, key, unhex(blob.ciphertext_hex, blob.ciphertext_hex.length / 2));
  const result = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
  requireValue(typeof result.person_ref === 'string' && isHex(result.pseudonym_id, 16), 'Invalid escrow plaintext');
  return result;
}
function revokeChallenge(D, pseudonym_id, index, publicShare, rPoint) {
  const binding = canonical(['introducer-revoke-v1', D, pseudonym_id, String(index)]);
  return mod(integerFrom(sha512(concatBytes(binding, ...[Base8, publicShare, rPoint].map(pointBytes)))));
}
export function signRevocation(D, pseudonym_id, steward) {
  requireValue(isHex(pseudonym_id, 16) && Number.isInteger(steward.index) && steward.index >= 1 && steward.index <= 5,
    'Invalid revocation signing input');
  const secret = unsigned(steward.scalar, q - 1n, 1n);
  const publicShare = decodePoint(steward.publicShare);
  requireValue(equals(mulPointEscalar(Base8, secret), publicShare), 'Steward share key mismatch');
  const nonce = randomScalar();
  const rPoint = mulPointEscalar(Base8, nonce);
  const c = revokeChallenge(D, pseudonym_id, steward.index, publicShare, rPoint);
  return { index: steward.index, r: encodePoint(rPoint), z: String(mod(nonce + c * secret)) };
}
export function verifyRevocationQuorum(D, pseudonym_id, signatures, stewards) {
  requireValue(isHex(pseudonym_id, 16) && Array.isArray(signatures) && signatures.length >= 3 && signatures.length <= 5,
    'At least three steward revocation signatures are required');
  const indices = signatures.map(sig => sig?.index);
  requireValue(new Set(indices).size === signatures.length, 'Duplicate steward signature');
  const publicShares = new Map(stewards.map(({ index, publicShare }) => [index, publicShare]));
  for (const sig of signatures) {
    try {
      const publicShare = decodePoint(publicShares.get(sig.index));
      const rPoint = decodePoint(sig.r);
      const z = unsigned(sig.z, q - 1n);
      const c = revokeChallenge(D, pseudonym_id, sig.index, publicShare, rPoint);
      requireValue(equals(mulPointEscalar(Base8, z), addPoint(rPoint, mulPointEscalar(publicShare, c))),
        'Revocation signature equation failed');
    } catch {
      throw new Error('Invalid steward revocation signature');
    }
  }
}
