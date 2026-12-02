import { Base8, addPoint, inCurve, mulPointEscalar, r, subOrder as q } from '../../interop/node_modules/@zk-kit/baby-jubjub/dist/index.js';
import { sha256, sha512 } from '../../interop/node_modules/@noble/hashes/sha2.js';
import {
  canonical, concatBytes, digest, hex, integerBytes, integerFrom, isHex, modPow,
  randomBytes, requireValue, unhex, unsigned, utf8ToBytes,
} from './crypto.mjs';

const NEUTRAL = [0n, 1n];

const pointsEqual = (a, b) => a[0] === b[0] && a[1] === b[1];
const modQ = value => ((value % q) + q) % q;
const encodePoint = point => point.map(String);
const pointBytes = point => concatBytes(...point.map(coord => integerBytes(coord, 32)));

export const newPseudonym = () => hex(randomBytes(16));

function randomScalar(min = 1n) {
  // Rejection sampling over [min, q); q is 251 bits.
  for (;;) {
    const bytes = randomBytes(32);
    bytes[0] &= 0x07;
    const scalar = integerFrom(bytes);
    if (scalar >= min && scalar < q) {
      return scalar;
    }
  }
}

function decodeSubgroupPoint(point) {
  requireValue(Array.isArray(point) && point.length === 2, 'Invalid Baby Jubjub point');
  const coords = point.map(coord => unsigned(coord, r - 1n));
  const valid = !pointsEqual(coords, NEUTRAL)
    && inCurve(coords)
    && pointsEqual(mulPointEscalar(coords, q), NEUTRAL);
  requireValue(valid, 'Invalid Baby Jubjub subgroup point');
  return coords;
}

// --- 3-of-5 Shamir key generation (demo dealer) ---

export function createStewards() {
  for (;;) {
    const secret = randomScalar();
    // Linear coefficient may be zero; quadratic coefficient must be nonzero to preserve degree 2.
    const linear = randomScalar(0n);
    const quadratic = randomScalar();

    const shares = Array.from({ length: 5 }, (_, offset) => {
      const index = offset + 1;
      const x = BigInt(index);
      const scalar = modQ(secret + linear * x + quadratic * x * x);
      return {
        index,
        scalar: String(scalar),
        publicShare: encodePoint(mulPointEscalar(Base8, scalar)),
      };
    });

    if (shares.every(share => share.scalar !== '0')) {
      return {
        PK_stewards: encodePoint(mulPointEscalar(Base8, secret)),
        shares,
      };
    }
  }
}

// --- Threshold hybrid encryption of { person_ref, pseudonym_id } ---

export function validateEscrow(blob) {
  requireValue(isHex(blob.blob_id, 16), 'Invalid escrow blob_id');
  requireValue(isHex(blob.iv_hex, 12), 'Invalid escrow IV');

  const size = blob.ciphertext_hex?.length / 2;
  requireValue(size >= 16 && size <= 4096 && isHex(blob.ciphertext_hex, size), 'Invalid escrow ciphertext');
  return decodeSubgroupPoint([blob.c1_x, blob.c1_y]);
}

async function deriveEscrowAesKey(sharedPoint, usages) {
  const keyBytes = sha256(concatBytes(utf8ToBytes('introducer/escrow-v1'), pointBytes(sharedPoint)));
  return crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, usages);
}

function escrowAad(D, blobId) {
  return canonical(['introducer-escrow-v1', D, blobId]);
}

export async function encryptEscrow(D, publicKey, { person_ref, pseudonym_id }) {
  requireValue(typeof person_ref === 'string' && person_ref.length > 0 && person_ref.length <= 256, 'Invalid person_ref');
  requireValue(isHex(pseudonym_id, 16), 'Invalid pseudonym_id');

  const pk = decodeSubgroupPoint(publicKey);
  const ephemeral = randomScalar();
  const [c1_x, c1_y] = encodePoint(mulPointEscalar(Base8, ephemeral));
  const blob_id = hex(randomBytes(16));
  const iv = randomBytes(12);

  const key = await deriveEscrowAesKey(mulPointEscalar(pk, ephemeral), ['encrypt']);
  const plaintext = canonical({ person_ref, pseudonym_id });
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: escrowAad(D, blob_id) },
    key,
    plaintext,
  );

  return {
    blob_id,
    c1_x,
    c1_y,
    iv_hex: hex(iv),
    ciphertext_hex: hex(new Uint8Array(ciphertext)),
  };
}

// --- Chaum-Pedersen DLEQ decryption shares ---

function dleqChallenge(D, blob, c1, index, publicShare, partial, t1, t2) {
  const ciphertextDigest = digest(unhex(blob.ciphertext_hex, blob.ciphertext_hex.length / 2));
  const binding = canonical([
    'introducer-escrow-dleq-v1',
    D,
    blob.blob_id,
    blob.iv_hex,
    ciphertextDigest,
    String(index),
  ]);
  const transcript = concatBytes(binding, ...[Base8, c1, publicShare, partial, t1, t2].map(pointBytes));
  return modQ(integerFrom(sha512(transcript)));
}

export function makeDecryptionShare(D, blob, steward) {
  requireValue(Number.isInteger(steward.index) && steward.index >= 1 && steward.index <= 5, 'Invalid steward index');
  const c1 = validateEscrow(blob);
  const secret = unsigned(steward.scalar, q - 1n, 1n);
  const publicShare = decodeSubgroupPoint(steward.publicShare);
  requireValue(pointsEqual(mulPointEscalar(Base8, secret), publicShare), 'Steward share key mismatch');

  const partial = mulPointEscalar(c1, secret);
  const nonce = randomScalar();
  const t1 = mulPointEscalar(Base8, nonce);
  const t2 = mulPointEscalar(c1, nonce);
  const challenge = dleqChallenge(D, blob, c1, steward.index, publicShare, partial, t1, t2);

  return {
    index: steward.index,
    partial: encodePoint(partial),
    t1: encodePoint(t1),
    t2: encodePoint(t2),
    z: String(modQ(nonce + challenge * secret)),
  };
}

function verifyDecryptionShare(D, blob, c1, proof, publicShares) {
  try {
    const publicShare = decodeSubgroupPoint(publicShares.get(proof.index));
    const partial = decodeSubgroupPoint(proof.partial);
    const t1 = decodeSubgroupPoint(proof.t1);
    const t2 = decodeSubgroupPoint(proof.t2);
    const z = unsigned(proof.z, q - 1n);

    const challenge = dleqChallenge(D, blob, c1, proof.index, publicShare, partial, t1, t2);
    const leftEq = pointsEqual(mulPointEscalar(Base8, z), addPoint(t1, mulPointEscalar(publicShare, challenge)));
    const rightEq = pointsEqual(mulPointEscalar(c1, z), addPoint(t2, mulPointEscalar(partial, challenge)));
    requireValue(leftEq && rightEq, 'DLEQ verification equation failed');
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
  const partials = proofs.map(proof => verifyDecryptionShare(D, blob, c1, proof, publicShares));

  // Lagrange interpolation at x = 0 over the Baby Jubjub prime-order subgroup.
  const shared = partials.reduce((sum, partial, i) => {
    const xi = BigInt(indices[i]);
    let numerator = 1n;
    let denominator = 1n;
    for (const otherIndex of indices) {
      if (otherIndex === indices[i]) continue;
      numerator = modQ(numerator * -BigInt(otherIndex));
      denominator = modQ(denominator * (xi - BigInt(otherIndex)));
    }
    const weight = modQ(numerator * modPow(denominator, q - 2n, q));
    return addPoint(sum, mulPointEscalar(partial, weight));
  }, NEUTRAL);

  const key = await deriveEscrowAesKey(shared, ['decrypt']);
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: unhex(blob.iv_hex, 12), additionalData: escrowAad(D, blob.blob_id) },
    key,
    unhex(blob.ciphertext_hex, blob.ciphertext_hex.length / 2),
  );

  const result = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
  requireValue(typeof result.person_ref === 'string' && isHex(result.pseudonym_id, 16), 'Invalid escrow plaintext');
  return result;
}

// --- 3-of-5 Baby Jubjub Schnorr quorum revocation signatures ---

function revokeChallenge(D, pseudonymId, index, publicShare, rPoint) {
  const binding = canonical(['introducer-revoke-v1', D, pseudonymId, String(index)]);
  const transcript = concatBytes(binding, ...[Base8, publicShare, rPoint].map(pointBytes));
  return modQ(integerFrom(sha512(transcript)));
}

export function signRevocation(D, pseudonymId, steward) {
  requireValue(isHex(pseudonymId, 16), 'Invalid pseudonym_id');
  requireValue(Number.isInteger(steward.index) && steward.index >= 1 && steward.index <= 5, 'Invalid steward index');

  const secret = unsigned(steward.scalar, q - 1n, 1n);
  const publicShare = decodeSubgroupPoint(steward.publicShare);
  requireValue(pointsEqual(mulPointEscalar(Base8, secret), publicShare), 'Steward share key mismatch');

  const nonce = randomScalar();
  const rPoint = mulPointEscalar(Base8, nonce);
  const challenge = revokeChallenge(D, pseudonymId, steward.index, publicShare, rPoint);
  return {
    index: steward.index,
    r: encodePoint(rPoint),
    z: String(modQ(nonce + challenge * secret)),
  };
}

export function verifyRevocationQuorum(D, pseudonymId, signatures, stewards) {
  requireValue(isHex(pseudonymId, 16), 'Invalid pseudonym_id');
  requireValue(
    Array.isArray(signatures) && signatures.length >= 3 && signatures.length <= 5,
    'At least three steward revocation signatures are required',
  );

  const indices = signatures.map(sig => sig?.index);
  requireValue(new Set(indices).size === signatures.length, 'Duplicate steward signature');

  const publicShares = new Map(stewards.map(({ index, publicShare }) => [index, publicShare]));
  for (const sig of signatures) {
    try {
      const publicShare = decodeSubgroupPoint(publicShares.get(sig.index));
      const rPoint = decodeSubgroupPoint(sig.r);
      const z = unsigned(sig.z, q - 1n);
      const challenge = revokeChallenge(D, pseudonymId, sig.index, publicShare, rPoint);
      const valid = pointsEqual(mulPointEscalar(Base8, z), addPoint(rPoint, mulPointEscalar(publicShare, challenge)));
      requireValue(valid, 'Revocation signature equation failed');
    } catch {
      throw new Error('Invalid steward revocation signature');
    }
  }
}
