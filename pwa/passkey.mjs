import { canonical, hex, isHex, randomBytes, requireValue, unhex } from '../sdk/crypto.mjs';

export const PasskeyPrfState = Object.freeze({
  OutputReady: 'output_ready',
  EnabledNeedsAssertion: 'enabled_needs_assertion',
  Unsupported: 'unsupported',
});

export function passkeyWrapContext(deploymentId, manifestFingerprint, credentialIdHex) {
  requireValue(typeof deploymentId === 'string' && deploymentId.length > 0, 'Invalid deployment ID');
  requireValue(isHex(manifestFingerprint, 32), 'Invalid manifest fingerprint');
  requireValue(typeof credentialIdHex === 'string' && credentialIdHex.length >= 2 && credentialIdHex.length <= 1024
    && credentialIdHex.length % 2 === 0 && /^[0-9a-f]+$/u.test(credentialIdHex), 'Invalid credential ID');
  return canonical(['proxeny-device-passkey-wrap-v1', deploymentId, manifestFingerprint, credentialIdHex]);
}

export function parsePasskeyWrap(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (raw.v !== 1) return null;
  if (typeof raw.credential_id !== 'string' || raw.credential_id.length < 2 || raw.credential_id.length > 1024
    || raw.credential_id.length % 2 !== 0 || !/^[0-9a-f]+$/u.test(raw.credential_id)) {
    return null;
  }
  if (!isHex(raw.prf_salt, 32) || !isHex(raw.hkdf_salt, 16) || !isHex(raw.iv, 12) || !isHex(raw.wrapped, 32)) {
    return null;
  }
  return {
    v: 1,
    credential_id: raw.credential_id,
    prf_salt: raw.prf_salt,
    hkdf_salt: raw.hkdf_salt,
    iv: raw.iv,
    wrapped: raw.wrapped,
  };
}

export function inspectPrfExtensionResult(extensionResults) {
  const prf = extensionResults?.prf;
  const first = prf?.results?.first;
  if (first instanceof ArrayBuffer || ArrayBuffer.isView(first)) {
    const bytes = first instanceof ArrayBuffer
      ? new Uint8Array(first)
      : new Uint8Array(first.buffer, first.byteOffset, first.byteLength);
    if (bytes.length === 32) {
      return { state: PasskeyPrfState.OutputReady, output: bytes.slice() };
    }
  }
  if (prf?.enabled === true) {
    return { state: PasskeyPrfState.EnabledNeedsAssertion, output: null };
  }
  return { state: PasskeyPrfState.Unsupported, output: null };
}

async function derivePasskeyAesKey(prfOutput, hkdfSalt, context, usage) {
  requireValue(prfOutput instanceof Uint8Array && prfOutput.length === 32, 'Invalid PRF output');
  requireValue(hkdfSalt instanceof Uint8Array && hkdfSalt.length === 16, 'Invalid HKDF salt');
  const baseKey = await crypto.subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: hkdfSalt, info: context },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

export async function wrapEntropyWithPrf({
  entropy, prfOutput, deploymentId, manifestFingerprint, credentialIdHex, prfSalt,
  hkdfSalt = randomBytes(16), iv = randomBytes(12),
}) {
  requireValue(entropy instanceof Uint8Array && entropy.length === 16, 'Invalid recovery entropy');
  requireValue(prfSalt instanceof Uint8Array && prfSalt.length === 32, 'Invalid PRF salt');
  const context = passkeyWrapContext(deploymentId, manifestFingerprint, credentialIdHex);
  const key = await derivePasskeyAesKey(prfOutput, hkdfSalt, context, 'encrypt');
  const wrapped = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: context },
    key,
    entropy,
  ));
  return {
    v: 1,
    credential_id: credentialIdHex,
    prf_salt: hex(prfSalt),
    hkdf_salt: hex(hkdfSalt),
    iv: hex(iv),
    wrapped: hex(wrapped),
  };
}

export async function unwrapEntropyWithPrf({ record, prfOutput, deploymentId, manifestFingerprint }) {
  const clean = parsePasskeyWrap(record);
  requireValue(clean !== null, 'Invalid saved passkey record');
  const context = passkeyWrapContext(deploymentId, manifestFingerprint, clean.credential_id);
  const key = await derivePasskeyAesKey(prfOutput, unhex(clean.hkdf_salt, 16), context, 'decrypt');
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: unhex(clean.iv, 12), additionalData: context },
    key,
    unhex(clean.wrapped, 32),
  );
  return new Uint8Array(plain);
}

export function isIosNonStandalone({ userAgent = '', maxTouchPoints = 0, standalone = false, matchStandalone = false } = {}) {
  const ios = /iPhone|iPad|iPod/iu.test(userAgent) || (/Macintosh/iu.test(userAgent) && maxTouchPoints > 1);
  return ios && !standalone && !matchStandalone;
}

export function passkeyApiAvailable() {
  return Boolean(
    typeof window !== 'undefined'
    && window.isSecureContext
    && typeof PublicKeyCredential !== 'undefined'
    && navigator.credentials
    && typeof navigator.credentials.create === 'function'
    && typeof navigator.credentials.get === 'function',
  );
}

async function assertPasskeyPrf(rpId, credentialId, prfSalt) {
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: randomBytes(32),
      rpId,
      allowCredentials: [{ type: 'public-key', id: credentialId }],
      userVerification: 'required',
      extensions: { prf: { eval: { first: prfSalt } } },
    },
  });
  const prf = inspectPrfExtensionResult(assertion?.getClientExtensionResults?.());
  if (prf.state !== PasskeyPrfState.OutputReady) {
    throw new Error('Passkey did not return a PRF encryption key.');
  }
  return prf.output;
}

export async function createLocalPasskeyWrap({ config, entropy, rpId = window.location.hostname }) {
  requireValue(passkeyApiAvailable(), 'Passkey unlock requires HTTPS and a WebAuthn-capable browser.');
  const prfSalt = randomBytes(32);
  const credential = await navigator.credentials.create({
    publicKey: {
      rp: { id: rpId, name: config.communityName },
      // Use a fresh random handle so OS keychains never store directory or board identifiers.
      user: {
        id: randomBytes(16),
        name: config.deploymentId,
        displayName: config.communityName + ' member',
      },
      challenge: randomBytes(32),
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        residentKey: 'preferred',
        userVerification: 'required',
      },
      extensions: { prf: { eval: { first: prfSalt } } },
    },
  });
  if (!credential?.rawId) throw new Error('Passkey creation was cancelled.');
  const credentialId = new Uint8Array(credential.rawId);
  const credentialIdHex = hex(credentialId);
  const prf = inspectPrfExtensionResult(credential.getClientExtensionResults?.());
  let prfOutput;
  try {
    if (prf.state === PasskeyPrfState.OutputReady) {
      prfOutput = prf.output;
    } else if (prf.state === PasskeyPrfState.EnabledNeedsAssertion) {
      prfOutput = await assertPasskeyPrf(rpId, credentialId, prfSalt);
    } else {
      throw new Error('This passkey provider did not return an encryption key (WebAuthn PRF). On iPhone, choose Apple Passwords or 1Password when prompted — or use a device passphrase instead.');
    }
    return await wrapEntropyWithPrf({
      entropy,
      prfOutput,
      deploymentId: config.deploymentId,
      manifestFingerprint: config.manifestFingerprint,
      credentialIdHex,
      prfSalt,
    });
  } finally {
    prfOutput?.fill(0);
  }
}

export async function unlockLocalPasskeyWrap({ config, record, rpId = window.location.hostname }) {
  requireValue(passkeyApiAvailable(), 'Passkey unlock is unavailable in this browser.');
  const clean = parsePasskeyWrap(record);
  requireValue(clean !== null, 'Saved passkey record is invalid.');
  const credentialId = unhex(clean.credential_id, clean.credential_id.length / 2);
  const prfSalt = unhex(clean.prf_salt, 32);
  let prfOutput;
  try {
    prfOutput = await assertPasskeyPrf(rpId, credentialId, prfSalt);
    return await unwrapEntropyWithPrf({
      record: clean,
      prfOutput,
      deploymentId: config.deploymentId,
      manifestFingerprint: config.manifestFingerprint,
    });
  } finally {
    prfOutput?.fill(0);
  }
}
