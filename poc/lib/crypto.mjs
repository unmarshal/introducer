import { entropyToMnemonic, mnemonicToEntropy } from '../../interop/node_modules/@scure/bip39/index.js';
import { wordlist } from '../../interop/node_modules/@scure/bip39/wordlists/english.js';
import { Identity } from '../../interop/node_modules/@semaphore-protocol/identity/dist/index.js';
import { ed25519 } from '../../interop/node_modules/@noble/curves/ed25519.js';
import { hkdf } from '../../interop/node_modules/@noble/hashes/hkdf.js';
import { sha256, sha384 } from '../../interop/node_modules/@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, concatBytes, utf8ToBytes } from '../../interop/node_modules/@noble/hashes/utils.js';

export { bytesToHex as hex, concatBytes, utf8ToBytes };
export const canonical = value => utf8ToBytes(JSON.stringify(value));
export const digest = bytes => bytesToHex(sha256(bytes));
export const hashValue = value => digest(canonical(value));
export const randomBytes = size => crypto.getRandomValues(new Uint8Array(size));

export function requireValue(condition, message) {
  if (!condition) throw new Error(message);
}
export function isHex(value, size) {
  return typeof value === 'string' && value.length === size * 2 && !/[^0-9a-f]/u.test(value);
}
export function unhex(value, size) {
  requireValue(isHex(value, size), 'Invalid hex encoding');
  return hexToBytes(value);
}
export function unsigned(value, max, min = 0n) {
  requireValue(typeof value === 'string' && value.length <= max.toString().length &&
    /^(?:0|[1-9][0-9]*)$/u.test(value) && !/\s/u.test(value), 'Invalid decimal encoding');
  const integer = BigInt(value);
  requireValue(integer >= min && integer <= max, 'Decimal value out of range');
  return integer;
}
export const validDeployment = value => typeof value === 'string' && value.length >= 1 &&
  value.length <= 128 && !/[^\x20-\x7e]/u.test(value);
export const validEpoch = value => Number.isSafeInteger(value) && value > 0;

export function decodePhrase(phrase) {
  const normalized = phrase.normalize('NFKD').trim().toLowerCase().replace(/\s+/gu, ' ');
  requireValue(/^[a-z]+(?: [a-z]+){11}$/u.test(normalized), 'Enter 12 English BIP-39 words');
  return mnemonicToEntropy(normalized, wordlist);
}
export const encodePhrase = entropy => entropyToMnemonic(entropy, wordlist);
export const generatePhrase = () => encodePhrase(randomBytes(16));

const hkdfSalt = sha256(utf8ToBytes('introducer/hkdf/v1'));
export const derive = (ikm, info, length) => hkdf(sha256, ikm, hkdfSalt, canonical(info), length);
function memberKey(entropy, D, purpose, length, epoch) {
  requireValue(entropy instanceof Uint8Array && entropy.length === 16 && validDeployment(D), 'Invalid member key context');
  if (epoch === undefined) return derive(entropy, [D, purpose, 1], length);
  requireValue(validEpoch(epoch), 'Invalid epoch');
  return derive(entropy, [D, purpose, 1, epoch], length);
}
export function directoryIdentity(entropy, D) {
  const seed = memberKey(entropy, D, 'directory-auth', 32);
  return { seed, auth_pubkey: publicKey(seed) };
}
export const membershipIdentity = (entropy, D, epoch) =>
  new Identity(memberKey(entropy, D, 'membership-epoch', 32, epoch));
export const membershipCommitment = (entropy, D, epoch) => membershipIdentity(entropy, D, epoch).commitment.toString();
export const publicKey = seed => bytesToHex(ed25519.getPublicKey(seed));
export const signValue = (seed, value) => bytesToHex(ed25519.sign(canonical(value), seed));
function strictPoint(bytes) {
  const point = ed25519.Point.fromBytes(bytes);
  return bytesToHex(point.toBytes()) === bytesToHex(bytes) && !point.is0() && point.isTorsionFree();
}
export function validPublicKey(key) {
  try { return strictPoint(unhex(key, 32)); } catch { return false; }
}
export function verifyValue(key, value, signature) {
  try {
    const pub = unhex(key, 32);
    const sig = unhex(signature, 64);
    // Noble checks canonical S. With both points in the prime-order subgroup,
    // its verification equation is equivalent to cofactorless verification.
    return strictPoint(pub) && strictPoint(sig.subarray(0, 32)) &&
      ed25519.verify(sig, canonical(value), pub, { zip215: false });
  } catch {
    return false;
  }
}
export const lookupRequest = (D, authPubkey, nonce) => ['renewal-lookup-v1', D, authPubkey, nonce];
export const issueRequest = (D, epoch, keyId, pseudonym, blind) =>
  ['renewal-issue-v1', D, String(epoch), keyId, pseudonym, blind];

export const integerFrom = bytes => BigInt('0x' + bytesToHex(bytes));
export function integerBytes(value, size) {
  requireValue(value >= 0n && value < 1n << BigInt(8 * size), 'Integer does not fit');
  return hexToBytes(value.toString(16).padStart(2 * size, '0'));
}
export function modPow(base, exponent, modulus) {
  let result = 1n;
  while (exponent > 0n) {
    if (exponent & 1n) result = (result * base) % modulus;
    base = (base * base) % modulus;
    exponent >>= 1n;
  }
  return result;
}
export function gcd(a, b) {
  while (b !== 0n) [a, b] = [b, a % b];
  return a;
}
function inverse(value, modulus) {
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

export const RSA_BYTES = 384;
export const RSA_SUITE = 'RSABSSA-SHA384-PSS-Deterministic';
const HASH_BYTES = 48;
function pssEncode(message, salt) {
  const hash = sha384(concatBytes(new Uint8Array(8), sha384(message), salt));
  const db = new Uint8Array(RSA_BYTES - HASH_BYTES - 1);
  db[db.length - salt.length - 1] = 1;
  db.set(salt, db.length - salt.length);
  for (let offset = 0; offset < db.length; offset += HASH_BYTES) {
    const mask = sha384(concatBytes(hash, integerBytes(BigInt(offset / HASH_BYTES), 4)));
    for (let i = 0; i < Math.min(HASH_BYTES, db.length - offset); i++) db[offset + i] ^= mask[i];
  }
  db[0] &= 0x7f; // emBits = 3071
  return concatBytes(db, hash, Uint8Array.of(0xbc));
}
export async function importEpochKey(spki, keyId) {
  requireValue(typeof spki === 'string' && spki.length <= 1024, 'Invalid RSA SPKI');
  const bytes = unhex(spki, spki.length / 2);
  requireValue(digest(bytes) === keyId, 'Epoch RSA fingerprint mismatch');
  const key = await crypto.subtle.importKey('spki', bytes, { name: 'RSA-PSS', hash: 'SHA-384' }, true, ['verify']);
  const { modulusLength, publicExponent } = key.algorithm;
  requireValue(modulusLength === 3072 && integerFrom(publicExponent) === 65537n, 'Invalid epoch RSA parameters');
  const { n } = await crypto.subtle.exportKey('jwk', key);
  const modulus = integerFrom(Uint8Array.from(atob(n.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0)));
  return { key, keyId, modulus };
}
export function blindRenewal(entropy, D, epoch, { keyId, modulus }) {
  const randomness = memberKey(entropy, D, 'renewal-blind', 112, epoch);
  const message = randomness.subarray(0, 32);
  const m = integerFrom(pssEncode(message, randomness.subarray(32, 80)));
  requireValue(m > 0n && m < modulus && gcd(m, modulus) === 1n, 'Invalid PSS representative');
  for (let counter = 0; counter <= 0xffffffff; counter++) {
    const blind = integerFrom(derive(randomness.subarray(80), ['renewal-blind-r-v1', keyId, counter], RSA_BYTES));
    if (blind > 0n && blind < modulus && gcd(blind, modulus) === 1n) {
      const b = m * modPow(blind, 65537n, modulus) % modulus;
      return { token_msg: bytesToHex(message), blinded_msg: bytesToHex(integerBytes(b, RSA_BYTES)), blind };
    }
  }
  throw new Error('RSA blinding exhausted');
}
export async function unblindRenewal({ token_msg, blind }, blindSig, { key, modulus }) {
  const blinded = integerFrom(unhex(blindSig, RSA_BYTES));
  requireValue(blinded > 0n && blinded < modulus, 'Invalid blind signature');
  const signature = integerBytes(blinded * inverse(blind, modulus) % modulus, RSA_BYTES);
  requireValue(await crypto.subtle.verify({ name: 'RSA-PSS', saltLength: HASH_BYTES },
    key, signature, unhex(token_msg, 32)), 'Unblinded RSA-PSS signature failed verification');
  return bytesToHex(signature);
}
