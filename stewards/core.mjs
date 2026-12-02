import { isHex, validEpoch, validPublicKey } from '../sdk/crypto.mjs';
import { MAX_LEAVES } from '../sdk/history.mjs';
import { validateEscrow } from '../sdk/escrow.mjs';
import { demand, fields, validated } from '../sdk/http.mjs';

export function parseHideRequest(raw) {
  const { epoch, object_type: objectType, object_id } = fields(raw, ['epoch', 'object_type', 'object_id']);
  demand(validEpoch(epoch), 'Invalid epoch');
  demand(isHex(object_id, 16), 'Invalid object ID');
  // Keep the existing wire spelling available to older steward clients.
  switch (objectType) {
    case 'board':
    case 'board_post':
      return { epoch, object_type: 'board_post', object_id };
    case 'board_comment':
      return { epoch, object_type: 'board_comment', object_id };
    case 'poll':
      return { epoch, object_type: 'poll', object_id };
    default:
      demand(false, 'Invalid object type');
  }
}

export function summarizeEpochSeal({ activeEpoch, issuedCount, sealedCount, activeMembersCount }) {
  if (activeEpoch === null || activeEpoch === undefined) return null;
  demand(validEpoch(activeEpoch), 'Invalid epoch');
  for (const [name, value] of [
    ['issuedCount', issuedCount],
    ['sealedCount', sealedCount],
    ['activeMembersCount', activeMembersCount],
  ]) {
    demand(Number.isSafeInteger(value) && value >= 0, 'Invalid ' + name);
  }
  return {
    epoch: activeEpoch,
    issued_count: issuedCount,
    sealed_count: sealedCount,
    awaiting_seal: Math.max(0, issuedCount - sealedCount),
    unissued_active: Math.max(0, activeMembersCount - issuedCount),
  };
}

/**
 * Pure lookup decision given a saved challenge row, signature validity, and member row.
 */
export function decideLookup({ challenge, authPubkey, now, signatureValid, member }) {
  demand(challenge?.auth_pubkey === authPubkey && challenge.expires > now, 'Challenge expired or used', 401);
  demand(signatureValid, 'Directory signature is invalid', 401);

  return {
    deleteNonce: challenge.nonce,
    result: member ?? { pseudonym_id: null, standing: 'unregistered' },
  };
}

/**
 * Pure 1-per-epoch blind issuance decision.
 * Enforces active standing, active epoch window, idempotent retry on matching blind,
 * rejection on conflicting blind, and per-epoch capacity.
 */
export function decideIssuance({
  member,
  signatureValid,
  epoch,
  activeEpoch,
  epochKey,
  keyId,
  now,
  savedLedgerRow,
  blindedHash,
  issuedCount,
}) {
  demand(member && signatureValid, 'Directory signature is invalid', 401);
  demand(member.standing === 'active', 'revoked', 403);

  const validWindow = epochKey
    && epoch === activeEpoch
    && epochKey.key_id === keyId
    && epochKey.opens <= now
    && now < epochKey.closes;
  demand(validWindow, 'Epoch is outside issuance or key does not match', 409);

  if (savedLedgerRow) {
    demand(savedLedgerRow.blinded_msg_hash === blindedHash, 'A different blind was already issued this epoch', 409);
    return {
      action: 'retry',
      blind_sig: savedLedgerRow.blind_sig,
      board_key: epochKey.board_key,
    };
  }

  demand(issuedCount < MAX_LEAVES, 'Epoch issuance budget exhausted', 409);
  return {
    action: 'sign',
    board_key: epochKey.board_key,
  };
}

/**
 * Pure onboarding uniqueness and field validation.
 */
export function decideOnboard({ pseudonymId, authPubkey, authKeyExists, pseudonymExists, blobIdExists }) {
  demand(isHex(pseudonymId, 16) && validPublicKey(authPubkey), 'Invalid pseudonym or directory public key');
  demand(!authKeyExists, 'Directory public key already registered', 409);
  demand(!pseudonymExists, 'Pseudonym collision', 409);
  demand(!blobIdExists, 'Escrow ID collision', 409);
  return { pseudonym_id: pseudonymId, standing: 'active' };
}

/**
 * Pure epoch-opening eligibility check against the Coordinator's manifest.
 */
export function decideOpenEpoch({ remoteD, D, remoteActiveEpoch, epoch, hasLocalKey }) {
  demand(validEpoch(epoch), 'Invalid epoch');
  const canOpen = remoteD === D
    && (epoch === (remoteActiveEpoch ?? 0) + 1 || (epoch === remoteActiveEpoch && hasLocalKey));
  demand(canOpen, 'Only the next epoch can be opened', 409);
  return { needsKeyGeneration: !hasLocalKey };
}

export function parseMintInvitesRequest(body) {
  fields(body, [], ['count', 'named', 'expires_in_hours']);
  const expiresInHours = body.expires_in_hours ?? 168;
  demand(body.expires_in_hours !== null, 'Invalid expiry hours');
  demand(Number.isInteger(expiresInHours), 'Invalid expiry hours');
  demand(expiresInHours >= 1 && expiresInHours <= 8760, 'Invalid expiry hours');
  if (Object.hasOwn(body, 'named')) {
    demand(!Object.hasOwn(body, 'count'), 'Specify count or named, never both');
    demand(Array.isArray(body.named), 'Invalid named invites');
    demand(body.named.length >= 1 && body.named.length <= 200, 'Invalid invite count');
    const pseudonyms = new Set();
    const blobs = new Set();
    const named = body.named.map(entry => {
      fields(entry, ['pseudonym_id', 'escrow']);
      demand(isHex(entry.pseudonym_id, 16), 'Invalid pseudonym');
      fields(entry.escrow, ['blob_id', 'c1_x', 'c1_y', 'iv_hex', 'ciphertext_hex']);
      validated(() => validateEscrow(entry.escrow));
      demand(!pseudonyms.has(entry.pseudonym_id), 'Duplicate pseudonym');
      demand(!blobs.has(entry.escrow.blob_id), 'Duplicate escrow ID');
      pseudonyms.add(entry.pseudonym_id);
      blobs.add(entry.escrow.blob_id);
      return { pseudonym_id: entry.pseudonym_id, escrow: { ...entry.escrow } };
    });
    return { kind: 'named', named, expiresInHours };
  }
  demand(Number.isInteger(body.count), 'Invalid invite count');
  demand(body.count >= 1 && body.count <= 200, 'Invalid invite count');
  return { kind: 'bearer', count: body.count, expiresInHours };
}

export function parseRevokeBatchRequest(body) {
  const { batch_id } = fields(body, ['batch_id']);
  demand(isHex(batch_id, 16), 'Invalid batch ID');
  return batch_id;
}

export function decideClaim({ invite, authPubkey, existingMember, signatureValid, now }) {
  demand(validPublicKey(authPubkey), 'Directory signature is invalid', 401);
  demand(signatureValid === true, 'Directory signature is invalid', 401);
  // A committed claim remains retryable after expiry or a later standing change.
  if (invite?.status === 'claimed' && invite.claimed_auth_pubkey === authPubkey) {
    demand(existingMember, 'Claimed invite has no member', 409);
    return { action: 'retry', pseudonym_id: invite.pseudonym_id, standing: existingMember.standing };
  }
  demand(!existingMember, 'Directory public key already registered', 409);
  demand(invite, 'Invite invalid or expired', 403);
  demand(invite.status !== 'revoked', 'Invite invalid or expired', 403);
  demand(invite.expires_at > now, 'Invite invalid or expired', 403);
  demand(invite.status !== 'claimed', 'Invite already used', 409);
  demand(invite.status === 'open', 'Invite invalid or expired', 403);
  return { action: 'claim', kind: invite.pseudonym_id ? 'named' : 'bearer', pseudonym_id: invite.pseudonym_id };
}

export function parseAutoSealInterval(value) {
  if (value === undefined) return 0;
  const text = String(value);
  demand(typeof value === 'string' || typeof value === 'number', 'Invalid AUTO_SEAL_INTERVAL_SECONDS');
  demand(/^(?:0|[1-9][0-9]*)$/u.test(text), 'Invalid AUTO_SEAL_INTERVAL_SECONDS');
  demand(!/\s/u.test(text), 'Invalid AUTO_SEAL_INTERVAL_SECONDS');
  const seconds = Number(text);
  demand(Number.isSafeInteger(seconds), 'Invalid AUTO_SEAL_INTERVAL_SECONDS');
  demand(seconds === 0 || seconds >= 5, 'Invalid AUTO_SEAL_INTERVAL_SECONDS: minimum is 5');
  // Node clamps overflowing timer delays to 1ms.
  demand(seconds <= Math.floor(2147483647 / 1000), 'Invalid AUTO_SEAL_INTERVAL_SECONDS: timer overflow');
  return seconds;
}

export function requireInviteSlotsAvailable({ pseudonymExists, blobIdExists }) {
  demand(!pseudonymExists, 'Pseudonym collision', 409);
  demand(!blobIdExists, 'Escrow ID collision', 409);
}

export function parseMutePersonaRequest(body) {
  const { persona_pk_hash } = fields(body, ['persona_pk_hash']);
  demand(isHex(persona_pk_hash, 32), 'Invalid persona public key hash');
  return { persona_pk_hash };
}
