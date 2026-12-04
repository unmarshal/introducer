import { entropyToMnemonic, mnemonicToEntropy } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { Identity } from '@semaphore-protocol/identity';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256, sha384 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';

export { bytesToHex as hex, concatBytes, utf8ToBytes };

export const RSA_BYTES = 384;
export const RSA_SUITE = 'RSABSSA-SHA384-PSS-Deterministic';
export const HYBRID_KEM_SEED_BYTES = 32;
export const HYBRID_KEM_PUBLIC_KEY_BYTES = 1216;
export const HYBRID_KEM_CIPHERTEXT_BYTES = 1120;
export const HYBRID_KEM_RAND_BYTES = 64;
export const MLDSA65_SEED_BYTES = 32;
export const MLDSA65_PUBLIC_KEY_BYTES = 1952;
export const MLDSA65_SIGNATURE_BYTES = 3309;

const HASH_BYTES = 48;
const HKDF_SALT = sha256(utf8ToBytes('introducer/hkdf/v1'));

// --- Encoding & validation primitives ---

export const canonical = value => utf8ToBytes(JSON.stringify(value));
export const digest = bytes => bytesToHex(sha256(bytes));
export const hashValue = value => digest(canonical(value));
export const randomBytes = size => crypto.getRandomValues(new Uint8Array(size));

export function requireValue(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

export function isHex(value, size) {
  return typeof value === 'string'
    && Number.isInteger(size)
    && size >= 0
    && value.length === size * 2
    && !/[^0-9a-f]/u.test(value);
}

export function unhex(value, size) {
  requireValue(isHex(value, size), 'Invalid hex encoding');
  return hexToBytes(value);
}

export function base64(bytes) {
  requireValue(bytes instanceof Uint8Array, 'Invalid binary value');
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function unbase64(value, expectedBytes) {
  requireValue(
    typeof value === 'string' && !/\s/u.test(value) && /^[A-Za-z0-9+/]+={0,2}$/u.test(value),
    'Invalid base64 encoding',
  );
  let binary;
  try {
    binary = atob(value);
  } catch {
    throw new Error('Invalid base64 encoding');
  }
  requireValue(binary.length === expectedBytes, 'Invalid base64 byte length');
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  requireValue(base64(out) === value, 'Noncanonical base64 encoding');
  return out;
}

export function isValidHybridKemPub(value) {
  try {
    const bytes = unbase64(value, HYBRID_KEM_PUBLIC_KEY_BYTES);
    // X-Wing places the 32-byte X25519 public key at bytes [1184..1216].
    return bytes.subarray(HYBRID_KEM_PUBLIC_KEY_BYTES - 32).some(byte => byte !== 0);
  } catch {
    return false;
  }
}

export function isValidHybridKemCiphertext(value) {
  if (!isHex(value, HYBRID_KEM_CIPHERTEXT_BYTES)) return false;
  // X-Wing appends the 32-byte X25519 ephemeral public key at bytes [1088..1120].
  return /[^0]/u.test(value.slice((HYBRID_KEM_CIPHERTEXT_BYTES - 32) * 2));
}

export function unsigned(value, max, min = 0n) {
  const validFormat = typeof value === 'string'
    && value.length <= max.toString().length
    && /^(?:0|[1-9][0-9]*)$/u.test(value)
    && !/\s/u.test(value);
  requireValue(validFormat, 'Invalid decimal encoding');

  const integer = BigInt(value);
  requireValue(integer >= min && integer <= max, 'Decimal value out of range');
  return integer;
}

export function validDeployment(value) {
  return typeof value === 'string'
    && value.length >= 1
    && value.length <= 128
    && !/[^\x20-\x7e]/u.test(value);
}

export function validEpoch(value) {
  return Number.isSafeInteger(value) && value > 0;
}

// --- BIP-39 phrase & HKDF key hierarchy ---

export function decodePhrase(phrase) {
  const normalized = phrase
    .normalize('NFKD')
    .trim()
    .toLowerCase()
    .replace(/\s+/gu, ' ');
  requireValue(/^[a-z]+(?: [a-z]+){11}$/u.test(normalized), 'Enter 12 English BIP-39 words');
  return mnemonicToEntropy(normalized, wordlist);
}

export const encodePhrase = entropy => entropyToMnemonic(entropy, wordlist);
export const generatePhrase = () => encodePhrase(randomBytes(16));

export function derive(ikm, info, length) {
  return hkdf(sha256, ikm, HKDF_SALT, canonical(info), length);
}

function memberKey(entropy, D, purpose, length, epoch) {
  requireValue(entropy instanceof Uint8Array && entropy.length === 16, 'Invalid entropy');
  requireValue(validDeployment(D), 'Invalid deployment ID');
  if (epoch === undefined) {
    return derive(entropy, [D, purpose, 1], length);
  }
  requireValue(validEpoch(epoch), 'Invalid epoch');
  return derive(entropy, [D, purpose, 1, epoch], length);
}

export function directoryIdentity(entropy, D) {
  const seed = memberKey(entropy, D, 'directory-auth', 32);
  return { seed, auth_pubkey: publicKey(seed) };
}

export function membershipIdentity(entropy, D, epoch) {
  return new Identity(memberKey(entropy, D, 'membership-epoch', 32, epoch));
}

export function membershipCommitment(entropy, D, epoch) {
  return membershipIdentity(entropy, D, epoch).commitment.toString();
}

// --- Strict Ed25519 signing & verification ---

export const publicKey = seed => bytesToHex(ed25519.getPublicKey(seed));
export const signValue = (seed, value) => bytesToHex(ed25519.sign(canonical(value), seed));

export function signAdminRequest(seed, { deploymentId, method, path, timestamp, nonce, body }) {
  requireValue(validDeployment(deploymentId), 'Invalid deployment ID');
  requireValue(method === 'POST', 'Invalid administrator method');
  requireValue(typeof path === 'string', 'Invalid administrator path');
  const adminPath = path.match(/^\/v1(?:\/c\/((?:[a-zA-Z0-9._~-]|%[0-9a-fA-F]{2})+))?\/admin\/(?:epochs|seal|hide|mute-persona|unmute-persona|policy)$/u);
  requireValue(adminPath, 'Invalid administrator path');
  if (adminPath[1] !== undefined) {
    let decodedDeployment;
    try {
      decodedDeployment = decodeURIComponent(adminPath[1]);
    } catch {
      throw new Error('Invalid administrator path');
    }
    requireValue(decodedDeployment === deploymentId, 'Administrator path belongs to a different deployment');
  }
  requireValue(validEpoch(timestamp), 'Invalid administrator timestamp');
  requireValue(isHex(nonce, 16), 'Invalid administrator nonce');
  requireValue(typeof body === 'string', 'Expected serialized request body');
  const time = String(timestamp);
  // The reference Coordinator namespaces its deployment scope with `steward:`.
  // Hash the exact bytes sent on the wire; reserializing could change the digest.
  const payload = ['proxeny-admin-v1', 'steward:' + deploymentId, method, path, time, nonce, digest(utf8ToBytes(body))];
  return {
    'x-admin-timestamp': time,
    'x-admin-nonce': nonce,
    'x-admin-sig': signValue(seed, payload),
  };
}

function isStrictEd25519Point(bytes) {
  const point = ed25519.Point.fromBytes(bytes);
  const isCanonical = bytesToHex(point.toBytes()) === bytesToHex(bytes);
  return isCanonical && !point.is0() && point.isTorsionFree();
}

export function validPublicKey(key) {
  try {
    return isStrictEd25519Point(unhex(key, 32));
  } catch {
    return false;
  }
}

export function verifyValue(key, value, signature) {
  try {
    const pub = unhex(key, 32);
    const sig = unhex(signature, 64);
    if (!isStrictEd25519Point(pub) || !isStrictEd25519Point(sig.subarray(0, 32))) {
      return false;
    }
    // Noble enforces canonical S < L. With both K and R in the prime-order
    // subgroup, verification is equivalent to cofactorless RFC 8032.
    return ed25519.verify(sig, canonical(value), pub, { zip215: false });
  } catch {
    return false;
  }
}

export const validMldsa65PublicKey = key => isHex(key, MLDSA65_PUBLIC_KEY_BYTES);

export function mldsa65PublicKey(seed) {
  requireValue(seed instanceof Uint8Array && seed.length === MLDSA65_SEED_BYTES, 'Invalid ML-DSA-65 seed');
  let secretKey;
  try {
    const pair = ml_dsa65.keygen(seed);
    secretKey = pair.secretKey;
    return bytesToHex(pair.publicKey);
  } finally {
    secretKey?.fill(0);
  }
}

export function signMldsa65Value(seed, value) {
  requireValue(seed instanceof Uint8Array && seed.length === MLDSA65_SEED_BYTES, 'Invalid ML-DSA-65 seed');
  let secretKey;
  try {
    const pair = ml_dsa65.keygen(seed);
    secretKey = pair.secretKey;
    return bytesToHex(ml_dsa65.sign(canonical(value), secretKey, { extraEntropy: false }));
  } finally {
    secretKey?.fill(0);
  }
}

export function verifyMldsa65Value(key, value, signature) {
  try {
    const pub = unhex(key, MLDSA65_PUBLIC_KEY_BYTES);
    const sig = unhex(signature, MLDSA65_SIGNATURE_BYTES);
    return ml_dsa65.verify(sig, canonical(value), pub);
  } catch {
    return false;
  }
}

export function inviteCodeHash(D, code) {
  requireValue(validDeployment(D), 'Invalid deployment ID');
  requireValue(isHex(code, 16), 'Invalid invite code');
  return hashValue(['proxeny-invite-v1', D, code]);
}

export function claimRequest(D, codeHash, authPubkey) {
  requireValue(validDeployment(D), 'Invalid deployment ID');
  requireValue(isHex(codeHash, 32), 'Invalid invite hash');
  requireValue(validPublicKey(authPubkey), 'Invalid directory public key');
  return ['proxeny-invite-claim-v1', D, codeHash, authPubkey];
}

export const lookupRequest = (D, authPubkey, nonce) =>
  ['renewal-lookup-v1', D, authPubkey, nonce];

export const issueRequest = (D, epoch, keyId, pseudonym, blind) =>
  ['renewal-issue-v1', D, String(epoch), keyId, pseudonym, blind];

// --- BigInt modular arithmetic & RFC 9474 blind RSA ---

export const integerFrom = bytes => BigInt('0x' + bytesToHex(bytes));

export function integerBytes(value, size) {
  requireValue(value >= 0n && value < (1n << BigInt(8 * size)), 'Integer does not fit');
  return hexToBytes(value.toString(16).padStart(2 * size, '0'));
}

export function modPow(base, exponent, modulus) {
  let result = 1n;
  let current = base;
  let power = exponent;
  while (power > 0n) {
    if (power & 1n) {
      result = (result * current) % modulus;
    }
    current = (current * current) % modulus;
    power >>= 1n;
  }
  return result;
}

export function gcd(a, b) {
  let left = a;
  let right = b;
  while (right !== 0n) {
    [left, right] = [right, left % right];
  }
  return left;
}

function modInverse(value, modulus) {
  let [a, b] = [modulus, value];
  let [x, y] = [0n, 1n];
  while (b !== 0n) {
    const quotient = a / b;
    [a, b] = [b, a - quotient * b];
    [x, y] = [y, x - quotient * y];
  }
  requireValue(a === 1n, 'RSA blind is not invertible');
  return (x % modulus + modulus) % modulus;
}

function pssEncode(message, salt) {
  const hash = sha384(concatBytes(new Uint8Array(8), sha384(message), salt));
  const db = new Uint8Array(RSA_BYTES - HASH_BYTES - 1);
  db[db.length - salt.length - 1] = 1;
  db.set(salt, db.length - salt.length);

  // MGF1-SHA384 mask generation
  for (let offset = 0; offset < db.length; offset += HASH_BYTES) {
    const counter = integerBytes(BigInt(offset / HASH_BYTES), 4);
    const mask = sha384(concatBytes(hash, counter));
    const chunkLen = Math.min(HASH_BYTES, db.length - offset);
    for (let i = 0; i < chunkLen; i++) {
      db[offset + i] ^= mask[i];
    }
  }

  db[0] &= 0x7f; // emBits = 3071 for a 3072-bit RSA modulus
  return concatBytes(db, hash, Uint8Array.of(0xbc));
}

export async function importEpochKey(spki, keyId) {
  requireValue(typeof spki === 'string' && spki.length <= 1024, 'Invalid RSA SPKI');
  const bytes = unhex(spki, spki.length / 2);
  requireValue(digest(bytes) === keyId, 'Epoch RSA fingerprint mismatch');

  const key = await crypto.subtle.importKey(
    'spki',
    bytes,
    { name: 'RSA-PSS', hash: 'SHA-384' },
    true,
    ['verify'],
  );
  const { modulusLength, publicExponent } = key.algorithm;
  requireValue(modulusLength === 3072 && integerFrom(publicExponent) === 65537n, 'Invalid epoch RSA parameters');

  const { n } = await crypto.subtle.exportKey('jwk', key);
  const nBytes = Uint8Array.from(atob(n.replaceAll('-', '+').replaceAll('_', '/')), ch => ch.charCodeAt(0));
  return { key, keyId, modulus: integerFrom(nBytes) };
}

export function blindRenewal(entropy, D, epoch, { keyId, modulus }) {
  const randomness = memberKey(entropy, D, 'renewal-blind', 112, epoch);
  const message = randomness.subarray(0, 32);
  const pssSalt = randomness.subarray(32, 80);
  const blindSeed = randomness.subarray(80);

  const m = integerFrom(pssEncode(message, pssSalt));
  requireValue(m > 0n && m < modulus && gcd(m, modulus) === 1n, 'Invalid PSS representative');

  // Deterministic rejection sampling over Z*_n so lost replies produce an identical retry.
  for (let counter = 0; counter <= 0xffffffff; counter++) {
    const candidate = integerFrom(derive(blindSeed, ['renewal-blind-r-v1', keyId, counter], RSA_BYTES));
    if (candidate > 0n && candidate < modulus && gcd(candidate, modulus) === 1n) {
      const blinded = (m * modPow(candidate, 65537n, modulus)) % modulus;
      return {
        token_msg: bytesToHex(message),
        blinded_msg: bytesToHex(integerBytes(blinded, RSA_BYTES)),
        blind: candidate,
      };
    }
  }
  throw new Error('RSA blinding exhausted');
}

export async function unblindRenewal({ token_msg, blind }, blindSig, { key, modulus }) {
  const blinded = integerFrom(unhex(blindSig, RSA_BYTES));
  requireValue(blinded > 0n && blinded < modulus, 'Invalid blind signature');

  const unblinded = (blinded * modInverse(blind, modulus)) % modulus;
  const signature = integerBytes(unblinded, RSA_BYTES);
  const valid = await crypto.subtle.verify(
    { name: 'RSA-PSS', saltLength: HASH_BYTES },
    key,
    signature,
    unhex(token_msg, 32),
  );
  requireValue(valid, 'Unblinded RSA-PSS signature failed verification');
  return bytesToHex(signature);
}

export const communityAdminSigValue = (D, path, timestamp, nonce, payload) =>
  ['proxeny-community-admin-v1', D, path, String(timestamp), nonce, hashValue(payload)];

export const claimAdminGrantSigValue = (D, codeHash, timestamp, nonce) =>
  ['proxeny-claim-admin-v1', D, codeHash, String(timestamp), nonce];
