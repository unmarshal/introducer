import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import {
  base64, derive, digest, hashValue, isHex, isValidHybridKemPub, publicKey, requireValue,
  unhex, utf8ToBytes, validDeployment, validPublicKey, verifyValue,
} from './crypto.mjs';

export const MAX_PERSONA_SLOTS = 2;

const adjectives = Object.freeze([
  'iron', 'ash', 'slate', 'amber', 'frost', 'cedar', 'flint', 'silver',
  'golden', 'copper', 'bronze', 'steel', 'oak', 'pine', 'birch', 'elm',
  'alder', 'maple', 'willow', 'yew', 'stone', 'granite', 'marble', 'onyx',
  'opal', 'jade', 'pearl', 'ivory', 'azure', 'indigo', 'cobalt', 'russet',
  'ochre', 'sage', 'moss', 'fern', 'reed', 'heather', 'laurel', 'olive',
  'quiet', 'steady', 'patient', 'keen', 'bold', 'calm', 'clear', 'bright',
  'fair', 'stout', 'true', 'swift', 'fleet', 'noble', 'royal', 'grand',
  'north', 'south', 'east', 'west', 'dawn', 'dusk', 'winter', 'summer',
  'ashen', 'basalt', 'brisk', 'candid', 'cinder', 'coastal', 'crisp', 'deep',
  'distant', 'drift', 'dry', 'dusty', 'eager', 'elder', 'emerald', 'even',
  'faint', 'far', 'firm', 'first', 'flat', 'fond', 'frank', 'free',
  'fresh', 'gentle', 'glacial', 'gilded', 'gray', 'green', 'halcyon', 'hardy',
  'hazy', 'high', 'hollow', 'honest', 'humble', 'hushed', 'idle', 'inland',
  'jasper', 'kind', 'lapis', 'late', 'lean', 'level', 'light', 'linden',
  'lone', 'long', 'low', 'lucid', 'vernal', 'mellow', 'mild', 'misty',
  'modest', 'molten', 'morning', 'muted', 'narrow', 'native', 'plain', 'polar',
]);
const nouns = Object.freeze([
  'kestrel', 'anvil', 'harbor', 'beacon', 'cairn', 'forge', 'guild', 'haven',
  'tower', 'gate', 'bridge', 'anchor', 'compass', 'lantern', 'shield', 'helm',
  'falcon', 'eagle', 'osprey', 'heron', 'raven', 'rook', 'wren', 'lark',
  'finch', 'swift', 'owl', 'tern', 'swan', 'crane', 'hart', 'stag',
  'fox', 'wolf', 'lynx', 'otter', 'badger', 'marten', 'sable', 'bison',
  'ridge', 'vale', 'grove', 'glen', 'brook', 'river', 'fjord', 'shore',
  'isle', 'cape', 'cliff', 'peak', 'crag', 'heath', 'moor', 'field',
  'meadow', 'garden', 'orchard', 'bower', 'quill', 'loom', 'spindle', 'chisel',
  'acorn', 'arch', 'arrow', 'atlas', 'basin', 'barge', 'belfry', 'bell',
  'bench', 'berry', 'bluff', 'boat', 'bough', 'branch', 'breeze', 'briar',
  'buckle', 'cable', 'canal', 'canyon', 'caravan', 'castle', 'cavern', 'channel',
  'chapel', 'cipher', 'citadel', 'clearing', 'clock', 'cloud', 'clover', 'column',
  'cone', 'copse', 'coral', 'courtyard', 'cove', 'creek', 'crest', 'croft',
  'crown', 'current', 'cypress', 'dell', 'delta', 'depot', 'dock', 'dome',
  'dove', 'dune', 'eddy', 'ember', 'estuary', 'ferry', 'fiddle', 'fieldstone',
  'flame', 'flock', 'flume', 'fountain', 'furrow', 'gable', 'gale', 'glacier',
]);

export function normalizeHandle(raw) {
  requireValue(typeof raw === 'string', 'Invalid handle');
  const handle = raw.trim().toLowerCase();
  requireValue(/^[a-z0-9](?:[a-z0-9-]{1,22}[a-z0-9])$/u.test(handle), 'Invalid handle');
  requireValue(!handle.includes('--'), 'Invalid handle');
  return handle;
}

export function rollHandle(personaPk, attempt = 0) {
  requireValue(validPublicKey(personaPk), 'Invalid persona public key');
  requireValue(Number.isSafeInteger(attempt) && attempt >= 0, 'Invalid handle attempt');
  const bytes = unhex(hashValue(['proxeny-roll-handle-v1', personaPk, String(attempt)]), 32);
  const adjective = adjectives[bytes[0] % adjectives.length];
  const noun = nouns[bytes[1] % nouns.length];
  return normalizeHandle(adjective + '-' + noun);
}

export function derivePersonaKey(entropy, deploymentId, generation) {
  requireValue(validDeployment(deploymentId), 'Invalid deployment ID');
  requireValue(Number.isSafeInteger(generation) && generation >= 0, 'Invalid persona generation');
  const seed = derive(entropy, ['proxeny-persona-v1', deploymentId, String(generation)], 32);
  const persona_pk = publicKey(seed);
  return { seed, persona_pk, persona_pk_hash: digest(unhex(persona_pk, 32)) };
}

export function derivePersonaDmKem(entropy, deploymentId, generation) {
  requireValue(validDeployment(deploymentId), 'Invalid deployment ID');
  requireValue(Number.isSafeInteger(generation) && generation >= 0, 'Invalid persona generation');
  const seed = derive(entropy, ['proxeny-persona-dm-kem-v1', deploymentId, String(generation)], 32);
  try {
    const keys = ml_kem768_x25519.keygen(seed);
    return { dm_pq_kem_pub: base64(keys.publicKey), secretKey: keys.secretKey };
  } finally {
    seed.fill(0);
  }
}

function validateLogInputs(deploymentId, handleSalt) {
  requireValue(validDeployment(deploymentId), 'Invalid deployment ID');
  requireValue(isHex(handleSalt, 32), 'Invalid handle salt');
}

export function deriveHandleHash(deploymentId, handleSalt, handle) {
  validateLogInputs(deploymentId, handleSalt);
  return hashValue(['proxeny-handle-id-v1', deploymentId, handleSalt, normalizeHandle(handle)]);
}

export function derivePersonaLogKey(deploymentId, handleSalt) {
  validateLogInputs(deploymentId, handleSalt);
  return derive(unhex(handleSalt, 32), ['proxeny-persona-log-v1', deploymentId], 32);
}

export const personaClaimAad = (D, personaPkHash, handleHash) =>
  ['proxeny-persona-claim-v1', D, personaPkHash, handleHash];
export const personaClaimSigValue = (D, epoch, personaPk, handleHash, ciphertextDigest) =>
  ['proxeny-persona-claim-sig-v1', D, String(epoch), personaPk, handleHash, ciphertextDigest];
export const personaActivateSigValue = (D, epoch, personaPk) =>
  ['proxeny-persona-activate-v1', D, String(epoch), personaPk];
export const personaBurnSigValue = (D, personaPk) => ['proxeny-persona-burn-v1', D, personaPk];
export const boardPersonaSigValue = (D, epoch, postId, ciphertextDigest) =>
  ['proxeny-board-persona-v1', D, String(epoch), postId, ciphertextDigest];
export const boardPersonaPayloadDigest = (postId, personaPkHash, ciphertextDigest) =>
  hashValue(['proxeny-board-post-v1', postId, personaPkHash, ciphertextDigest]);

// Pure boundary check shared by member and steward decryption shells.
export function parsePersonaRecord(D, handleSalt, row, payload) {
  requireValue(validPublicKey(payload?.persona_pk), 'Invalid persona public key');
  requireValue(digest(unhex(payload.persona_pk, 32)) === row.persona_pk_hash, 'Persona key hash mismatch');
  const handle = normalizeHandle(payload.handle);
  requireValue(payload.handle === handle, 'Noncanonical persona handle');
  requireValue(deriveHandleHash(D, handleSalt, handle) === row.handle_hash, 'Persona handle hash mismatch');
  requireValue(['active', 'burned', 'muted'].includes(row.status), 'Invalid persona status');
  requireValue([0, 1, false, true].includes(row.active_in_epoch), 'Invalid persona epoch membership');
  if (payload.dm_pq_kem_pub !== undefined) {
    requireValue(isValidHybridKemPub(payload.dm_pq_kem_pub), 'Invalid persona PQ KEM public key');
  }
  return {
    persona_pk_hash: row.persona_pk_hash,
    persona_pk: payload.persona_pk,
    handle,
    status: row.status,
    active_in_epoch: Boolean(row.active_in_epoch),
    ...(payload.dm_pq_kem_pub === undefined ? {} : { dm_pq_kem_pub: payload.dm_pq_kem_pub }),
  };
}

export const modHideSigValue = (D, epoch, objectType, objectId, timestamp, nonce) =>
  ['proxeny-mod-hide-v1', D, String(epoch), objectType, objectId, String(timestamp), nonce];
export const modMuteSigValue = (D, epoch, targetPersonaPkHash, timestamp, nonce) =>
  ['proxeny-mod-mute-v1', D, String(epoch), targetPersonaPkHash, String(timestamp), nonce];
export const modUnmuteSigValue = (D, epoch, targetPersonaPkHash, timestamp, nonce) =>
  ['proxeny-mod-unmute-v1', D, String(epoch), targetPersonaPkHash, String(timestamp), nonce];

export const ResponseAttributionState = Object.freeze({
  Anonymous: 'anonymous',
  Verified: 'verified',
  Invalid: 'invalid',
});

// Binding post, response, intro keys and message digest prevents handle impersonation and signature transplantation.
export const responsePersonaSigValue = (
  D, epoch, postId, responseId, responderIntroKemPub, responderIntroSigPub, text, responderIntroPqKemPub,
) => responderIntroPqKemPub === undefined
  ? [
    'proxeny-response-persona-v1', D, String(epoch), postId, responseId,
    responderIntroKemPub, responderIntroSigPub, digest(utf8ToBytes(text)),
  ]
  : [
    'proxeny-response-persona-v2', D, String(epoch), postId, responseId,
    responderIntroKemPub, responderIntroSigPub, responderIntroPqKemPub, digest(utf8ToBytes(text)),
  ];

// Fail closed on any partial, unknown, inactive-in-epoch, or invalidly signed attribution.
export function verifyResponsePersona(D, epoch, value, authorsByHash) {
  const hasKey = value.persona_pk !== undefined;
  const hasSig = value.persona_sig !== undefined;
  if (!hasKey && !hasSig) {
    return { state: ResponseAttributionState.Anonymous, author: null };
  }
  if (!hasKey || !hasSig) {
    return { state: ResponseAttributionState.Invalid, author: null };
  }
  if (!validPublicKey(value.persona_pk) || !isHex(value.persona_sig, 64)) {
    return { state: ResponseAttributionState.Invalid, author: null };
  }
  if (value.responder_intro_pq_kem_pub !== undefined && !isValidHybridKemPub(value.responder_intro_pq_kem_pub)) {
    return { state: ResponseAttributionState.Invalid, author: null };
  }
  const personaPkHash = digest(unhex(value.persona_pk, 32));
  const persona = authorsByHash.get(personaPkHash);
  if (!persona || !persona.active_in_epoch || persona.persona_pk !== value.persona_pk) {
    return { state: ResponseAttributionState.Invalid, author: null };
  }
  const signed = responsePersonaSigValue(
    D, epoch, value.post_id, value.response_id,
    value.responder_intro_kem_pub, value.responder_intro_sig_pub, value.text,
    value.responder_intro_pq_kem_pub,
  );
  if (!verifyValue(value.persona_pk, signed, value.persona_sig)) {
    return { state: ResponseAttributionState.Invalid, author: null };
  }
  return {
    state: ResponseAttributionState.Verified,
    author: {
      handle: persona.handle,
      status: persona.status,
      persona_pk_hash: persona.persona_pk_hash,
      own: persona.own,
    },
  };
}
