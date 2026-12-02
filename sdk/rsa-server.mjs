import { constants, createPublicKey, generateKeyPairSync, privateEncrypt, publicDecrypt, verify } from 'node:crypto';
import { digest, gcd, integerFrom, requireValue, RSA_BYTES, unhex } from './crypto.mjs';

export function generateEpochKey() {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 3072, publicExponent: 65537,
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { spki: publicKey.toString('hex'), privateKey, key_id: digest(publicKey) };
}
export function parseEpochKey(spki) {
  const bytes = Buffer.from(unhex(spki, spki.length / 2));
  const key = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
  const { modulusLength, publicExponent } = key.asymmetricKeyDetails;
  requireValue(key.asymmetricKeyType === 'rsa' && modulusLength === 3072 && publicExponent === 65537n &&
    bytes.equals(key.export({ format: 'der', type: 'spki' })), 'Expected a canonical 3072-bit RSA SPKI');
  return { key, key_id: digest(bytes), modulus: integerFrom(Buffer.from(key.export({ format: 'jwk' }).n, 'base64url')) };
}
export function blindSign(blindedMessage, { key, modulus }, privateKey) {
  const b = Buffer.from(unhex(blindedMessage, RSA_BYTES));
  const representative = integerFrom(b);
  requireValue(representative > 0n && representative < modulus && gcd(representative, modulus) === 1n,
    'Invalid blinded RSA representative');
  const raw = { padding: constants.RSA_NO_PADDING };
  const signature = privateEncrypt({ key: privateKey, ...raw }, b);
  requireValue(publicDecrypt({ key, ...raw }, signature).equals(b), 'RSA signing fault check failed');
  return signature.toString('hex');
}
export const verifyRenewal = (message, signature, key) => verify('sha384', unhex(message, 32), {
  key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 48,
}, unhex(signature, RSA_BYTES));
