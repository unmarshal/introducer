import { ed25519 } from '@noble/curves/ed25519.js';
import {
  derive, digest, hashValue, hex, isHex, isValidHybridKemPub, requireValue, unhex, utf8ToBytes,
  validDeployment, validEpoch, validPublicKey, verifyValue,
} from './crypto.mjs';

export const ConversationKind = Object.freeze({
  PostIntro: 'post_intro',
  Direct: 'direct',
});

export const MessageVerificationState = Object.freeze({
  Verified: 'verified',
  Invalid: 'invalid',
});

const isNonEmptyText = value => typeof value === 'string' && value.trim().length > 0;
const isValidKemPub = value => isHex(value, 32) && value !== '00'.repeat(32);

// Matches crates/proxeny-core/src/protocol/community.rs (`ObjectKind::Mailbox` / `ObjectKind::Response`).
export const mailboxPayloadDigest = (msgId, tagHex, box, deletePubkeyHash) => hashValue(
  deletePubkeyHash === undefined
    ? ['intro-mailbox-v1', msgId, tagHex, box.ephem_pub, box.iv_hex, box.ciphertext_hex]
    : ['intro-mailbox-v2', msgId, tagHex, box.ephem_pub, box.iv_hex, box.ciphertext_hex, deletePubkeyHash],
);

export const responsePayloadDigest = (responseId, ciphertextDigest, deletePubkeyHash) =>
  deletePubkeyHash === undefined
    ? ciphertextDigest
    : hashValue(['proxeny-response-v2', responseId, deletePubkeyHash, ciphertextDigest]);

export const responseDeleteSigValue = (D, epoch, responseId) => [
  'proxeny-response-delete-v1', D, String(epoch), responseId,
];

export const mailboxDeleteSigValue = (D, epoch, msgId) => [
  'proxeny-mailbox-delete-v1', D, String(epoch), msgId,
];

export function deriveResponseDeleteSeed(sharedSecret, D, epoch, responseId) {
  return derive(sharedSecret, ['proxeny-response-delete-key-v1', D, String(epoch), responseId], 32);
}

export function deriveIntroMessageDeleteSeed(sharedSecret, D, epoch, tagHex, msgId, ephemPub) {
  return derive(sharedSecret, ['proxeny-intro-msg-delete-key-v1', D, String(epoch), tagHex, msgId, ephemPub], 32);
}

export function deriveDmDeleteSeed(sharedSecret, D, epoch, tagHex, msgId, ephemPub) {
  return derive(sharedSecret, ['proxeny-dm-delete-key-v1', D, String(epoch), tagHex, msgId, ephemPub], 32);
}

export const mailboxAad = (D, epoch, msgId, tagHex, ephemPub) => [
  'proxeny-mailbox-v1', D, String(epoch), msgId, tagHex, ephemPub,
];

export function introChatTag(D, epoch, hid) {
  requireValue(validDeployment(D), 'Invalid deployment ID');
  requireValue(validEpoch(epoch), 'Invalid epoch');
  requireValue(isHex(hid, 32), 'Invalid introduction ID');
  return hashValue(['proxeny-intro-chat-tag-v1', D, String(epoch), hid]);
}

export const introMessageSigValue = (D, epoch, hid, msgId, role, text) => [
  'proxeny-intro-msg-v1', D, String(epoch), hid, msgId, role, digest(utf8ToBytes(text)),
];

export function deriveIntroMessageKey(sharedSecret, D, epoch, tagHex, msgId, ephemPub) {
  return derive(sharedSecret, ['proxeny-intro-msg-key-v1', D, String(epoch), tagHex, msgId, ephemPub], 32);
}

export function dmInboxTag(D, epoch, recipientPersonaPkHash) {
  requireValue(validDeployment(D), 'Invalid deployment ID');
  requireValue(validEpoch(epoch), 'Invalid epoch');
  requireValue(isHex(recipientPersonaPkHash, 32), 'Invalid recipient persona hash');
  return hashValue(['proxeny-dm-inbox-v1', D, String(epoch), recipientPersonaPkHash]);
}

export function dmPairId(D, epoch, pkHashA, pkHashB) {
  requireValue(validDeployment(D), 'Invalid deployment ID');
  requireValue(validEpoch(epoch), 'Invalid epoch');
  requireValue(isHex(pkHashA, 32) && isHex(pkHashB, 32), 'Invalid persona hash');
  requireValue(pkHashA !== pkHashB, 'Cannot open a direct thread with yourself');
  const [first, second] = pkHashA < pkHashB ? [pkHashA, pkHashB] : [pkHashB, pkHashA];
  return {
    pairId: hashValue(['proxeny-dm-intro-v1', D, String(epoch), first, second]).slice(0, 32),
    first,
    second,
  };
}

export const dmMessageSigValue = (
  D, epoch, msgId, senderPersonaPk, recipientPersonaPkHash, introKemPub, introSigPub, text, introPqKemPub,
) => introPqKemPub === undefined
  ? [
    'proxeny-dm-msg-v1', D, String(epoch), msgId, senderPersonaPk,
    recipientPersonaPkHash, introKemPub, introSigPub, digest(utf8ToBytes(text)),
  ]
  : [
    'proxeny-dm-msg-v2', D, String(epoch), msgId, senderPersonaPk,
    recipientPersonaPkHash, introKemPub, introSigPub, introPqKemPub, digest(utf8ToBytes(text)),
  ];

export function personaKemPublicKey(personaPk) {
  requireValue(validPublicKey(personaPk), 'Invalid persona public key');
  return hex(ed25519.utils.toMontgomery(unhex(personaPk, 32)));
}

export function personaKemSecretKey(personaSeed) {
  requireValue(personaSeed instanceof Uint8Array && personaSeed.length === 32, 'Invalid persona seed');
  return ed25519.utils.toMontgomerySecret(personaSeed);
}

// Deterministic 64-byte hybrid randomness (32 ML-KEM coins + 32 X25519 scalar) lets senders re-derive and decrypt sent ciphertexts on any device.
export function deriveDmKemRand(senderPersonaSeed, D, epoch, recipientPersonaPkHash, msgId) {
  requireValue(senderPersonaSeed instanceof Uint8Array && senderPersonaSeed.length === 32, 'Invalid persona seed');
  requireValue(validDeployment(D), 'Invalid deployment ID');
  requireValue(validEpoch(epoch), 'Invalid epoch');
  requireValue(isHex(recipientPersonaPkHash, 32), 'Invalid recipient persona hash');
  requireValue(isHex(msgId, 16), 'Invalid message ID');
  return derive(senderPersonaSeed, ['proxeny-dm-kem-rand-v2', D, String(epoch), recipientPersonaPkHash, msgId], 64);
}

export function deriveIntroMsgKemRand(ownPqSeed, D, epoch, tagHex, msgId) {
  requireValue(ownPqSeed instanceof Uint8Array && ownPqSeed.length === 32, 'Invalid PQ seed');
  requireValue(validDeployment(D), 'Invalid deployment ID');
  requireValue(validEpoch(epoch), 'Invalid epoch');
  requireValue(isHex(tagHex, 32), 'Invalid mailbox tag');
  requireValue(isHex(msgId, 16), 'Invalid message ID');
  return derive(ownPqSeed, ['proxeny-intro-msg-kem-rand-v2', D, String(epoch), tagHex, msgId], 64);
}
export function deriveDmEphemeral(senderPersonaSeed, D, epoch, recipientPersonaPkHash, msgId) {
  requireValue(senderPersonaSeed instanceof Uint8Array && senderPersonaSeed.length === 32, 'Invalid persona seed');
  requireValue(validDeployment(D), 'Invalid deployment ID');
  requireValue(validEpoch(epoch), 'Invalid epoch');
  requireValue(isHex(recipientPersonaPkHash, 32), 'Invalid recipient persona hash');
  requireValue(isHex(msgId, 16), 'Invalid message ID');
  return derive(senderPersonaSeed, ['proxeny-dm-ephem-v1', D, String(epoch), recipientPersonaPkHash, msgId], 32);
}

// Fail closed on any role mismatch, forged signature, or cross-thread transplant.
export function verifyIntroMessage(D, epoch, intro, row, payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { state: MessageVerificationState.Invalid, message: null };
  }
  if (payload.kind !== ConversationKind.PostIntro || payload.hid !== intro.hid || payload.msg_id !== row.msg_id) {
    return { state: MessageVerificationState.Invalid, message: null };
  }
  if (payload.role !== 'requester' && payload.role !== 'responder') {
    return { state: MessageVerificationState.Invalid, message: null };
  }
  if (!isNonEmptyText(payload.text) || !isHex(payload.sender_sig, 64)) {
    return { state: MessageVerificationState.Invalid, message: null };
  }
  const expectedSigPub = payload.role === 'requester' ? intro.req_sig_pub : intro.resp_sig_pub;
  const signed = introMessageSigValue(D, epoch, intro.hid, row.msg_id, payload.role, payload.text);
  if (!verifyValue(expectedSigPub, signed, payload.sender_sig)) {
    return { state: MessageVerificationState.Invalid, message: null };
  }
  return {
    state: MessageVerificationState.Verified,
    message: {
      msg_id: row.msg_id,
      kind: ConversationKind.PostIntro,
      hid: intro.hid,
      role: payload.role,
      own: payload.role === intro.role,
      text: payload.text,
      created_at: row.created_at,
    },
  };
}

// Fail closed unless sender_persona_pk is active in this epoch and signed all message and intro key fields.
export function verifyDirectMessage(D, epoch, expectedRecipientHash, row, payload, authorsByHash) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { state: MessageVerificationState.Invalid, message: null };
  }
  if (payload.kind !== ConversationKind.Direct || payload.msg_id !== row.msg_id) {
    return { state: MessageVerificationState.Invalid, message: null };
  }
  if (payload.recipient_persona_pk_hash !== expectedRecipientHash) {
    return { state: MessageVerificationState.Invalid, message: null };
  }
  if (!isNonEmptyText(payload.text) || !validPublicKey(payload.sender_persona_pk)
    || !isValidKemPub(payload.intro_kem_pub) || !validPublicKey(payload.intro_sig_pub)
    || !isHex(payload.sender_sig, 64)) {
    return { state: MessageVerificationState.Invalid, message: null };
  }
  if (payload.intro_pq_kem_pub !== undefined && !isValidHybridKemPub(payload.intro_pq_kem_pub)) {
    return { state: MessageVerificationState.Invalid, message: null };
  }
  const senderHash = digest(unhex(payload.sender_persona_pk, 32));
  if (senderHash === expectedRecipientHash) {
    return { state: MessageVerificationState.Invalid, message: null };
  }
  const sender = authorsByHash.get(senderHash);
  if (!sender || !sender.active_in_epoch || sender.persona_pk !== payload.sender_persona_pk) {
    return { state: MessageVerificationState.Invalid, message: null };
  }
  const signed = dmMessageSigValue(
    D, epoch, row.msg_id, payload.sender_persona_pk, expectedRecipientHash,
    payload.intro_kem_pub, payload.intro_sig_pub, payload.text, payload.intro_pq_kem_pub,
  );
  if (!verifyValue(payload.sender_persona_pk, signed, payload.sender_sig)) {
    return { state: MessageVerificationState.Invalid, message: null };
  }
  return {
    state: MessageVerificationState.Verified,
    message: {
      msg_id: row.msg_id,
      kind: ConversationKind.Direct,
      sender: {
        handle: sender.handle,
        status: sender.status,
        persona_pk_hash: sender.persona_pk_hash,
        own: sender.own,
      },
      recipient_persona_pk_hash: expectedRecipientHash,
      intro_kem_pub: payload.intro_kem_pub,
      intro_sig_pub: payload.intro_sig_pub,
      ...(payload.intro_pq_kem_pub === undefined ? {} : { intro_pq_kem_pub: payload.intro_pq_kem_pub }),
      text: payload.text,
      created_at: row.created_at,
    },
  };
}

export function contactsVaultStorageKey(deploymentId, authPubkey) {
  requireValue(validDeployment(deploymentId), 'Invalid deployment ID');
  requireValue(validPublicKey(authPubkey), 'Invalid member key');
  return 'proxeny-vault:' + hashValue(['proxeny-local-contacts-v1', deploymentId, authPubkey]);
}

export function emptyContactsVault() {
  return {
    contacts: [],
    ignored: [],
    deleted: { responses: [], messages: [] },
    seen: { responses: [], threads: {} },
    responded: {},
    dmPeers: {},
  };
}

function parseEpochIdMap(raw, hexBytes) {
  const result = {};
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return result;
  for (const [epochKey, list] of Object.entries(raw)) {
    if (!/^[1-9]\d*$/u.test(epochKey) || !Array.isArray(list)) continue;
    const clean = [...new Set(list.filter(item => isHex(item, hexBytes)))];
    if (clean.length) result[epochKey] = clean;
  }
  return result;
}

export function parseContactsVault(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return emptyContactsVault();
  }
  const contacts = [];
  const seenHashes = new Set();
  if (Array.isArray(raw.contacts)) {
    for (const item of raw.contacts) {
      if (!item || typeof item !== 'object') continue;
      if (!isHex(item.persona_pk_hash, 32) || seenHashes.has(item.persona_pk_hash)) continue;
      if (!isNonEmptyText(item.handle)) continue;
      seenHashes.add(item.persona_pk_hash);
      contacts.push({
        persona_pk_hash: item.persona_pk_hash,
        handle: item.handle.trim().toLowerCase().slice(0, 24),
      });
    }
  }
  const ignored = Array.isArray(raw.ignored)
    ? [...new Set(raw.ignored.filter(id => typeof id === 'string' && id.length > 0 && id.length <= 128))]
    : [];
  const rawDeleted = raw.deleted && typeof raw.deleted === 'object' && !Array.isArray(raw.deleted) ? raw.deleted : {};
  const deleted = {
    responses: Array.isArray(rawDeleted.responses)
      ? [...new Set(rawDeleted.responses.filter(id => isHex(id, 16)))]
      : [],
    messages: Array.isArray(rawDeleted.messages)
      ? [...new Set(rawDeleted.messages.filter(id => isHex(id, 16)))]
      : [],
  };
  const rawSeen = raw.seen && typeof raw.seen === 'object' && !Array.isArray(raw.seen) ? raw.seen : {};
  const responses = Array.isArray(rawSeen.responses)
    ? [...new Set(rawSeen.responses.filter(id => isHex(id, 16)))]
    : [];
  const threads = {};
  if (rawSeen.threads && typeof rawSeen.threads === 'object' && !Array.isArray(rawSeen.threads)) {
    for (const [conversationId, watermark] of Object.entries(rawSeen.threads)) {
      if (typeof conversationId !== 'string' || conversationId.length === 0 || conversationId.length > 128) continue;
      if (typeof watermark !== 'string' || watermark.length === 0 || watermark.length > 128) continue;
      threads[conversationId] = watermark;
    }
  }
  const responded = parseEpochIdMap(raw.responded, 16);
  const dmPeers = parseEpochIdMap(raw.dmPeers, 32);
  return { contacts, ignored, deleted, seen: { responses, threads }, responded, dmPeers };
}
