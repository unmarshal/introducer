import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  canonical, concatBytes, digest, hex, isHex, MLDSA65_PUBLIC_KEY_BYTES as MLDSA_PUBLIC_KEY_BYTES,
  MLDSA65_SEED_BYTES as MLDSA_SEED_BYTES, MLDSA65_SIGNATURE_BYTES as MLDSA_SIGNATURE_BYTES, publicKey, randomBytes,
  requireValue, signValue, unhex, validPublicKey, verifyValue,
} from './crypto.mjs';

export const MAX_STEWARDS = 15;
export const ESCROW_VERSION = 2;

const DEK_BYTES = 32;
const KEM_SEED_BYTES = 32;
const KEM_PUBLIC_KEY_BYTES = 1216;
const KEM_CIPHERTEXT_BYTES = 1120;
const WRAPPED_SHARE_BYTES = DEK_BYTES + 16; // 32-byte GF(256) share + 16-byte AES-GCM tag

export function parseQuorumPolicy({ threshold = 3, total = 5 } = {}) {
  requireValue(Number.isInteger(threshold), 'Invalid steward threshold: expected an integer');
  requireValue(Number.isInteger(total), 'Invalid steward total: expected an integer');
  requireValue(threshold >= 1, 'Invalid steward threshold: must be at least 1');
  requireValue(threshold <= total, 'Invalid steward quorum: threshold exceeds total');
  requireValue(total <= MAX_STEWARDS, 'Invalid steward total: exceeds ' + MAX_STEWARDS);
  return { threshold, total };
}

export function parseStewardQuorum(quorum) {
  // Verification must never infer a missing threshold from the dealer defaults.
  requireValue(quorum?.version === ESCROW_VERSION, 'Unsupported steward quorum version');
  requireValue(Number.isInteger(quorum?.threshold), 'Invalid steward quorum: explicit threshold required');
  requireValue(Array.isArray(quorum.shares), 'Invalid steward quorum shares');
  const { threshold, total } = parseQuorumPolicy({ threshold: quorum.threshold, total: quorum.shares.length });
  const indices = new Set();
  for (const share of quorum.shares) {
    requireValue(Number.isInteger(share?.index), 'Invalid steward index');
    requireValue(share.index >= 1 && share.index <= total, 'Invalid steward index');
    requireValue(!indices.has(share.index), 'Duplicate steward in quorum');
    requireValue(isHex(share.kem_pk, KEM_PUBLIC_KEY_BYTES), 'Invalid steward KEM public key');
    requireValue(validPublicKey(share.ed25519_pk), 'Invalid steward Ed25519 public key');
    requireValue(isHex(share.mldsa_pk, MLDSA_PUBLIC_KEY_BYTES), 'Invalid steward ML-DSA public key');
    indices.add(share.index);
  }
  return { version: ESCROW_VERSION, threshold, total, shares: quorum.shares };
}

function parseEscrowPublicKey(pkStewards) {
  requireValue(pkStewards?.version === ESCROW_VERSION, 'Unsupported escrow public key version');
  requireValue(Array.isArray(pkStewards.stewards), 'Invalid escrow steward keys');
  const { threshold, total } = parseQuorumPolicy({
    threshold: pkStewards.threshold,
    total: pkStewards.stewards.length,
  });
  requireValue(pkStewards.total === total, 'Escrow steward count mismatch');
  const indices = new Set();
  for (const steward of pkStewards.stewards) {
    requireValue(Number.isInteger(steward?.index), 'Invalid steward index');
    requireValue(steward.index >= 1 && steward.index <= total, 'Invalid steward index');
    requireValue(!indices.has(steward.index), 'Duplicate steward in escrow key');
    requireValue(isHex(steward.kem_pk, KEM_PUBLIC_KEY_BYTES), 'Invalid steward KEM public key');
    indices.add(steward.index);
  }
  return { threshold, total, stewards: pkStewards.stewards };
}

export const newPseudonym = () => hex(randomBytes(16));

// --- Pure GF(256) Shamir secret sharing (AES polynomial x^8 + x^4 + x^3 + x + 1) ---

function gfMul(a, b) {
  let result = 0;
  let lhs = a & 0xff;
  let rhs = b & 0xff;
  for (let bit = 0; bit < 8; bit++) {
    if (rhs & 1) result ^= lhs;
    const carry = lhs & 0x80;
    lhs = (lhs << 1) & 0xff;
    if (carry) lhs ^= 0x1b;
    rhs >>= 1;
  }
  return result;
}

function gfInv(value) {
  requireValue(value !== 0, 'GF(256) zero has no multiplicative inverse');
  // By Fermat's little theorem in GF(2^8)*, x^254 = x^-1.
  let result = 1;
  let base = value & 0xff;
  let exponent = 254;
  while (exponent > 0) {
    if (exponent & 1) result = gfMul(result, base);
    base = gfMul(base, base);
    exponent >>= 1;
  }
  return result;
}

function evalPolynomial(coefficients, x) {
  let acc = 0;
  for (let i = coefficients.length - 1; i >= 0; i--) {
    acc = gfMul(acc, x) ^ coefficients[i];
  }
  return acc;
}

function splitSecret(secret, threshold, total) {
  requireValue(secret instanceof Uint8Array && secret.length === DEK_BYTES, 'Invalid secret length');
  const shares = Array.from({ length: total }, (_, offset) => ({
    index: offset + 1,
    bytes: new Uint8Array(DEK_BYTES),
  }));
  const coeffs = new Uint8Array(threshold);
  try {
    for (let byteIndex = 0; byteIndex < DEK_BYTES; byteIndex++) {
      coeffs[0] = secret[byteIndex];
      if (threshold > 1) {
        const random = randomBytes(threshold - 1);
        coeffs.set(random, 1);
        random.fill(0);
      }
      for (const share of shares) {
        share.bytes[byteIndex] = evalPolynomial(coeffs, share.index);
      }
    }
    return shares;
  } finally {
    coeffs.fill(0);
  }
}

function lagrangeAt(points, targetX) {
  let acc = 0;
  for (let i = 0; i < points.length; i++) {
    const xi = points[i].x;
    const yi = points[i].y;
    let numerator = 1;
    let denominator = 1;
    for (let j = 0; j < points.length; j++) {
      if (i === j) continue;
      const xj = points[j].x;
      numerator = gfMul(numerator, targetX ^ xj);
      denominator = gfMul(denominator, xi ^ xj);
    }
    acc ^= gfMul(yi, gfMul(numerator, gfInv(denominator)));
  }
  return acc;
}

function combineShares(shares, threshold) {
  requireValue(shares.length >= threshold, 'At least ' + threshold + ' steward shares are required');
  const basis = shares.slice(0, threshold);
  const extras = shares.slice(threshold);
  const secret = new Uint8Array(DEK_BYTES);
  for (let byteIndex = 0; byteIndex < DEK_BYTES; byteIndex++) {
    const basisPoints = basis.map(({ index, bytes }) => ({ x: index, y: bytes[byteIndex] }));
    secret[byteIndex] = lagrangeAt(basisPoints, 0);
    // Confirm any extra shares lie on the exact same degree-(t-1) polynomial.
    for (const extra of extras) {
      requireValue(lagrangeAt(basisPoints, extra.index) === extra.bytes[byteIndex], 'Inconsistent steward share');
    }
  }
  return secret;
}

// --- Post-quantum t-of-n steward key generation ---

export function createStewards(policy = {}) {
  const { threshold, total } = parseQuorumPolicy(policy);
  const shares = Array.from({ length: total }, (_, offset) => {
    const index = offset + 1;
    const kemSeed = randomBytes(KEM_SEED_BYTES);
    const edSeed = randomBytes(32);
    const mldsaSeed = randomBytes(MLDSA_SEED_BYTES);
    let mldsaSecret;
    try {
      const kem = ml_kem768_x25519.keygen(kemSeed);
      const edPk = publicKey(edSeed);
      const mldsa = ml_dsa65.keygen(mldsaSeed);
      mldsaSecret = mldsa.secretKey;
      return {
        index,
        kem_seed: hex(kemSeed),
        kem_pk: hex(kem.publicKey),
        ed25519_seed: hex(edSeed),
        ed25519_pk: edPk,
        mldsa_seed: hex(mldsaSeed),
        mldsa_pk: hex(mldsa.publicKey),
      };
    } finally {
      kemSeed.fill(0);
      edSeed.fill(0);
      mldsaSeed.fill(0);
      mldsaSecret?.fill(0);
    }
  });

  const PK_stewards = {
    version: ESCROW_VERSION,
    threshold,
    total,
    stewards: shares.map(({ index, kem_pk }) => ({ index, kem_pk })),
  };

  return {
    version: ESCROW_VERSION,
    threshold,
    total,
    PK_stewards,
    shares,
  };
}

// --- Post-quantum threshold hybrid encryption of { person_ref, pseudonym_id } ---

export function validateEscrow(blob) {
  requireValue(blob && typeof blob === 'object' && !Array.isArray(blob), 'Invalid escrow blob');
  requireValue(blob.version === ESCROW_VERSION, 'Unsupported escrow version');
  requireValue(isHex(blob.blob_id, 16), 'Invalid escrow blob_id');
  requireValue(isHex(blob.iv_hex, 12), 'Invalid escrow IV');

  const size = blob.ciphertext_hex?.length / 2;
  requireValue(size >= 16 && size <= 4096 && isHex(blob.ciphertext_hex, size), 'Invalid escrow ciphertext');
  requireValue(Array.isArray(blob.wrapped_shares), 'Invalid escrow wrapped_shares');
  const { threshold, total } = parseQuorumPolicy({
    threshold: blob.threshold,
    total: blob.wrapped_shares.length,
  });

  const indices = new Set();
  for (const entry of blob.wrapped_shares) {
    requireValue(entry && typeof entry === 'object' && !Array.isArray(entry), 'Invalid wrapped share');
    requireValue(Number.isInteger(entry.index) && entry.index >= 1 && entry.index <= total, 'Invalid wrapped share index');
    requireValue(!indices.has(entry.index), 'Duplicate wrapped share index');
    requireValue(isHex(entry.kem_ct_hex, KEM_CIPHERTEXT_BYTES), 'Invalid wrapped share KEM ciphertext');
    requireValue(isHex(entry.wrap_iv_hex, 12), 'Invalid wrapped share IV');
    requireValue(isHex(entry.wrapped_share_hex, WRAPPED_SHARE_BYTES), 'Invalid wrapped share ciphertext');
    requireValue(isHex(entry.share_commit, 32), 'Invalid wrapped share commitment');
    indices.add(entry.index);
  }
  return { version: ESCROW_VERSION, threshold, total };
}

function escrowAad(D, blobId) {
  return canonical(['proxeny-escrow-v2', D, blobId]);
}

function payloadDigest(blob) {
  return digest(unhex(blob.ciphertext_hex, blob.ciphertext_hex.length / 2));
}

function shareWrapAad(D, blobId, index, ivHex, ciphertextDigest) {
  return canonical(['proxeny-escrow-share-v2', D, blobId, String(index), ivHex, ciphertextDigest]);
}

function shareCommitment(D, blobId, index, ivHex, ciphertextDigest, shareBytes) {
  const binding = canonical(['proxeny-escrow-commit-v2', D, blobId, String(index), ivHex, ciphertextDigest]);
  return hex(sha256(concatBytes(binding, shareBytes)));
}

async function importAesKey(rawBytes, usages) {
  return crypto.subtle.importKey('raw', rawBytes, 'AES-GCM', false, usages);
}

function deriveShareWrapKeyBytes(D, blobId, index, kemCtBytes, sharedSecret) {
  const binding = canonical(['proxeny-escrow-wrap-v2', D, blobId, String(index)]);
  return sha256(concatBytes(binding, kemCtBytes, sharedSecret));
}

export async function encryptEscrow(D, publicKeyBundle, { person_ref, pseudonym_id }) {
  requireValue(typeof D === 'string' && D.length > 0, 'Invalid deployment ID');
  requireValue(typeof person_ref === 'string' && person_ref.length > 0 && person_ref.length <= 256, 'Invalid person_ref');
  requireValue(isHex(pseudonym_id, 16), 'Invalid pseudonym_id');

  const { threshold, total, stewards } = parseEscrowPublicKey(publicKeyBundle);
  const blob_id = hex(randomBytes(16));
  const iv = randomBytes(12);
  const iv_hex = hex(iv);
  const dek = randomBytes(DEK_BYTES);
  let shares = [];

  try {
    const dekKey = await importAesKey(dek, ['encrypt']);
    const plaintext = canonical({ person_ref, pseudonym_id });
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: escrowAad(D, blob_id) },
      dekKey,
      plaintext,
    ));
    const ciphertext_hex = hex(ciphertext);
    const ciphertextDigest = digest(ciphertext);

    shares = splitSecret(dek, threshold, total);
    const shareByIndex = new Map(shares.map(entry => [entry.index, entry.bytes]));
    const wrapped_shares = [];

    for (const steward of stewards) {
      const shareBytes = shareByIndex.get(steward.index);
      const kemPk = unhex(steward.kem_pk, KEM_PUBLIC_KEY_BYTES);
      const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(kemPk);
      const wrapIv = randomBytes(12);
      const wrapKeyBytes = deriveShareWrapKeyBytes(D, blob_id, steward.index, cipherText, sharedSecret);
      try {
        const wrapKey = await importAesKey(wrapKeyBytes, ['encrypt']);
        const wrapped = new Uint8Array(await crypto.subtle.encrypt(
          {
            name: 'AES-GCM',
            iv: wrapIv,
            additionalData: shareWrapAad(D, blob_id, steward.index, iv_hex, ciphertextDigest),
          },
          wrapKey,
          shareBytes,
        ));
        wrapped_shares.push({
          index: steward.index,
          kem_ct_hex: hex(cipherText),
          wrap_iv_hex: hex(wrapIv),
          wrapped_share_hex: hex(wrapped),
          share_commit: shareCommitment(D, blob_id, steward.index, iv_hex, ciphertextDigest, shareBytes),
        });
      } finally {
        sharedSecret.fill(0);
        wrapKeyBytes.fill(0);
      }
    }

    return {
      version: ESCROW_VERSION,
      blob_id,
      threshold,
      iv_hex,
      ciphertext_hex,
      wrapped_shares,
    };
  } finally {
    dek.fill(0);
    for (const share of shares) share.bytes.fill(0);
  }
}

// --- Post-quantum verifiable decryption shares ---

export async function makeDecryptionShare(D, blob, steward) {
  requireValue(typeof D === 'string' && D.length > 0, 'Invalid deployment ID');
  requireValue(Number.isInteger(steward?.index) && steward.index >= 1 && steward.index <= MAX_STEWARDS, 'Invalid steward index');
  validateEscrow(blob);
  requireValue(isHex(steward.kem_seed, KEM_SEED_BYTES), 'Invalid steward KEM seed');
  requireValue(isHex(steward.kem_pk, KEM_PUBLIC_KEY_BYTES), 'Invalid steward KEM public key');

  const entry = blob.wrapped_shares.find(item => item.index === steward.index);
  requireValue(entry, 'Escrow blob does not contain a share for this steward');

  const kemSeed = unhex(steward.kem_seed, KEM_SEED_BYTES);
  let sharedSecret;
  let wrapKeyBytes;
  let shareBytes;
  try {
    const derived = ml_kem768_x25519.keygen(kemSeed);
    requireValue(hex(derived.publicKey) === steward.kem_pk, 'Steward share key mismatch');

    const kemCt = unhex(entry.kem_ct_hex, KEM_CIPHERTEXT_BYTES);
    sharedSecret = ml_kem768_x25519.decapsulate(kemCt, kemSeed);
    wrapKeyBytes = deriveShareWrapKeyBytes(D, blob.blob_id, steward.index, kemCt, sharedSecret);
    const wrapKey = await importAesKey(wrapKeyBytes, ['decrypt']);
    const ciphertextDigest = payloadDigest(blob);

    shareBytes = new Uint8Array(await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: unhex(entry.wrap_iv_hex, 12),
        additionalData: shareWrapAad(D, blob.blob_id, steward.index, blob.iv_hex, ciphertextDigest),
      },
      wrapKey,
      unhex(entry.wrapped_share_hex, WRAPPED_SHARE_BYTES),
    ));
    requireValue(shareBytes.length === DEK_BYTES, 'Invalid unwrapped share length');

    const expectedCommit = shareCommitment(D, blob.blob_id, steward.index, blob.iv_hex, ciphertextDigest, shareBytes);
    requireValue(expectedCommit === entry.share_commit, 'Invalid decryption share commitment');

    return {
      version: ESCROW_VERSION,
      index: steward.index,
      share_hex: hex(shareBytes),
    };
  } finally {
    kemSeed.fill(0);
    sharedSecret?.fill(0);
    wrapKeyBytes?.fill(0);
    shareBytes?.fill(0);
  }
}

export async function decryptEscrow(D, blob, proofs, quorum) {
  const { threshold, total, shares } = parseStewardQuorum(quorum);
  requireValue(Array.isArray(proofs), 'Invalid steward decryption shares');
  requireValue(proofs.length >= threshold, 'At least ' + threshold + ' steward shares are required');
  requireValue(proofs.length <= total, 'Too many steward shares');

  const indices = proofs.map(proof => proof?.index);
  requireValue(new Set(indices).size === proofs.length, 'Duplicate steward');

  const meta = validateEscrow(blob);
  requireValue(meta.threshold === threshold && meta.total === total, 'Escrow quorum mismatch');

  const knownIndices = new Set(shares.map(({ index }) => index));
  const wrappedByIndex = new Map(blob.wrapped_shares.map(entry => [entry.index, entry]));
  const ciphertextDigest = payloadDigest(blob);

  const verifiedShares = [];
  let dek;
  try {
    for (const proof of proofs) {
      try {
        requireValue(proof?.version === ESCROW_VERSION, 'Invalid share version');
        requireValue(knownIndices.has(proof.index), 'Unknown steward index');
        const wrapped = wrappedByIndex.get(proof.index);
        requireValue(wrapped, 'Missing wrapped share');
        const bytes = unhex(proof.share_hex, DEK_BYTES);
        const computed = shareCommitment(D, blob.blob_id, proof.index, blob.iv_hex, ciphertextDigest, bytes);
        requireValue(computed === wrapped.share_commit, 'Share commitment mismatch');
        verifiedShares.push({ index: proof.index, bytes });
      } catch {
        throw new Error('Invalid decryption share');
      }
    }

    dek = combineShares(verifiedShares, threshold);
    const dekKey = await importAesKey(dek, ['decrypt']);
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: unhex(blob.iv_hex, 12), additionalData: escrowAad(D, blob.blob_id) },
      dekKey,
      unhex(blob.ciphertext_hex, blob.ciphertext_hex.length / 2),
    );

    const result = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
    requireValue(typeof result.person_ref === 'string' && isHex(result.pseudonym_id, 16), 'Invalid escrow plaintext');
    return result;
  } finally {
    dek?.fill(0);
    for (const entry of verifiedShares) entry.bytes.fill(0);
  }
}

// --- Post-quantum hybrid (Ed25519 + ML-DSA-65) quorum revocation signatures ---

function revokeValue(D, pseudonymId, index) {
  return ['proxeny-revoke-v2', D, pseudonymId, String(index)];
}

export function signRevocation(D, pseudonymId, steward) {
  requireValue(typeof D === 'string' && D.length > 0, 'Invalid deployment ID');
  requireValue(isHex(pseudonymId, 16), 'Invalid pseudonym_id');
  requireValue(Number.isInteger(steward?.index) && steward.index >= 1 && steward.index <= MAX_STEWARDS, 'Invalid steward index');
  requireValue(isHex(steward.ed25519_seed, 32) && validPublicKey(steward.ed25519_pk), 'Invalid steward Ed25519 key');
  requireValue(isHex(steward.mldsa_seed, MLDSA_SEED_BYTES) && isHex(steward.mldsa_pk, MLDSA_PUBLIC_KEY_BYTES), 'Invalid steward ML-DSA key');

  const edSeed = unhex(steward.ed25519_seed, 32);
  const mldsaSeed = unhex(steward.mldsa_seed, MLDSA_SEED_BYTES);
  let mldsaSecret;
  try {
    requireValue(publicKey(edSeed) === steward.ed25519_pk, 'Steward share key mismatch');
    const mldsa = ml_dsa65.keygen(mldsaSeed);
    mldsaSecret = mldsa.secretKey;
    requireValue(hex(mldsa.publicKey) === steward.mldsa_pk, 'Steward share key mismatch');

    const value = revokeValue(D, pseudonymId, steward.index);
    const ed25519_sig = signValue(edSeed, value);
    const mldsa_sig = hex(ml_dsa65.sign(canonical(value), mldsaSecret));
    return {
      version: ESCROW_VERSION,
      index: steward.index,
      ed25519_sig,
      mldsa_sig,
    };
  } finally {
    edSeed.fill(0);
    mldsaSeed.fill(0);
    mldsaSecret?.fill(0);
  }
}

export function verifyRevocationQuorum(D, pseudonymId, signatures, quorum) {
  const { threshold, total, shares } = parseStewardQuorum(quorum);
  requireValue(isHex(pseudonymId, 16), 'Invalid pseudonym_id');
  requireValue(Array.isArray(signatures), 'Invalid steward revocation signatures');
  requireValue(signatures.length >= threshold, 'At least ' + threshold + ' steward revocation signatures are required');
  requireValue(signatures.length <= total, 'Too many steward revocation signatures');

  const indices = signatures.map(sig => sig?.index);
  requireValue(new Set(indices).size === signatures.length, 'Duplicate steward signature');

  const stewardsByIndex = new Map(shares.map(share => [share.index, share]));
  for (const sig of signatures) {
    try {
      requireValue(sig?.version === ESCROW_VERSION, 'Invalid signature version');
      const steward = stewardsByIndex.get(sig.index);
      requireValue(steward, 'Unknown steward');
      requireValue(isHex(sig.ed25519_sig, 64), 'Invalid Ed25519 signature');
      requireValue(isHex(sig.mldsa_sig, MLDSA_SIGNATURE_BYTES), 'Invalid ML-DSA signature');

      const value = revokeValue(D, pseudonymId, sig.index);
      const edValid = verifyValue(steward.ed25519_pk, value, sig.ed25519_sig);
      const mldsaValid = ml_dsa65.verify(
        unhex(sig.mldsa_sig, MLDSA_SIGNATURE_BYTES),
        canonical(value),
        unhex(steward.mldsa_pk, MLDSA_PUBLIC_KEY_BYTES),
      );
      requireValue(edValid && mldsaValid, 'Hybrid revocation signature verification failed');
    } catch {
      throw new Error('Invalid steward revocation signature');
    }
  }
}
