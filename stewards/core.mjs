import { isHex, validEpoch, validPublicKey } from '../sdk/crypto.mjs';
import { MAX_LEAVES } from '../sdk/history.mjs';
import { demand } from '../sdk/http.mjs';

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
