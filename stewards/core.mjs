import { isHex, validEpoch, validPublicKey } from '../sdk/crypto.mjs';
import { OnboardingMode } from '../sdk/config.mjs';
import { MAX_LEAVES } from '../sdk/history.mjs';
import { validateEscrow } from '../sdk/escrow.mjs';
import { demand, fields, HttpError, validated } from '../sdk/http.mjs';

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
export function decideLookup({ challenge, authPubkey, now, signatureValid, member, role = DirectoryRole.Member }) {
  demand(challenge?.auth_pubkey === authPubkey && challenge.expires > now, 'Challenge expired or used', 401);
  demand(signatureValid, 'Directory signature is invalid', 401);
  demand(Object.values(DirectoryRole).includes(role), 'Invalid directory role');

  return {
    deleteNonce: challenge.nonce,
    result: member ? { ...member, role } : { pseudonym_id: null, standing: 'unregistered' },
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
      fields(entry.escrow, ['version', 'blob_id', 'threshold', 'iv_hex', 'ciphertext_hex', 'wrapped_shares']);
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

export const PostingPolicy = Object.freeze({
  HandleRequired: 'handle_required',
  AllowAnonymous: 'allow_anonymous',
});

export function parsePostingPolicyRequest(body) {
  const { posting_policy } = fields(body, ['posting_policy']);
  demand(Object.values(PostingPolicy).includes(posting_policy), 'Invalid posting policy');
  return { posting_policy };
}

export const ModRole = Object.freeze({ Member: 'member', Moderator: 'moderator' });
export const PersonaLifecycle = Object.freeze({ Active: 'active', Muted: 'muted', Burned: 'burned' });
export const EpochActivity = Object.freeze({ ActiveInEpoch: 'active_in_epoch', InactiveInEpoch: 'inactive_in_epoch' });

function parseModCredentials(raw, actionFields) {
  fields(raw, ['epoch', 'persona_pk', 'timestamp', 'nonce', 'signature', ...actionFields]);
  demand(validEpoch(raw.epoch), 'Invalid epoch');
  demand(validPublicKey(raw.persona_pk), 'Invalid persona public key');
  demand(Number.isSafeInteger(raw.timestamp), 'Invalid timestamp');
  demand(isHex(raw.nonce, 16), 'Invalid nonce');
  demand(isHex(raw.signature, 64), 'Invalid signature');
}

export function parseModHideRequest(raw) {
  parseModCredentials(raw, ['object_type', 'object_id']);
  demand(['board_post', 'board_comment', 'poll'].includes(raw.object_type), 'Invalid object type');
  demand(isHex(raw.object_id, 16), 'Invalid object ID');
  return { ...raw };
}

export function parseModMuteRequest(raw) {
  parseModCredentials(raw, ['persona_pk_hash']);
  demand(isHex(raw.persona_pk_hash, 32), 'Invalid persona public key hash');
  return { ...raw };
}

export function parseModeratorGrant(raw) {
  return parseMutePersonaRequest(raw);
}

// Unknown or absent persona state fails closed at this boundary.
export function parseModActor(persona) {
  demand(persona, 'Moderator persona not found', 403);
  demand(Object.values(PersonaLifecycle).includes(persona.status), 'Invalid persona status', 502);
  demand([0, 1, false, true].includes(persona.active_in_epoch), 'Invalid persona epoch activity', 502);
  return {
    actorStatus: persona.status,
    actorEpochActivity: persona.active_in_epoch ? EpochActivity.ActiveInEpoch : EpochActivity.InactiveInEpoch,
  };
}

export const ModEpochScope = Object.freeze({ ActiveOnly: 'active_only', ActiveOrArchived: 'active_or_archived' });

export function decideModAction(
  { actorRole, actorStatus, actorEpochActivity, activeEpoch, requestEpoch },
  epochScope = ModEpochScope.ActiveOnly,
) {
  demand(actorRole === ModRole.Moderator, 'Moderator role required', 403);
  demand(actorStatus === PersonaLifecycle.Active, 'Moderator persona must be active', 403);
  demand(actorEpochActivity === EpochActivity.ActiveInEpoch, 'Moderator must be active in this epoch', 403);
  demand(validEpoch(activeEpoch), 'No active epoch', 403);
  demand(validEpoch(requestEpoch), 'Invalid epoch', 403);
  switch (epochScope) {
    case ModEpochScope.ActiveOnly:
      demand(requestEpoch === activeEpoch, 'Moderation requires the active epoch', 403);
      break;
    case ModEpochScope.ActiveOrArchived:
      demand(requestEpoch <= activeEpoch, 'Moderation cannot target a future epoch', 403);
      break;
    default:
      throw new HttpError(500, 'Invalid moderation epoch scope');
  }
}

export function decideModHide(state) {
  decideModAction(state, ModEpochScope.ActiveOrArchived);
  return { action: 'hide' };
}

export function decideModMute({ actorPkHash, targetPkHash, targetRole, ...state }) {
  decideModAction(state);
  demand(actorPkHash !== targetPkHash, 'Cannot mute yourself', 409);
  demand(targetRole !== ModRole.Moderator, 'Cannot mute another moderator', 403);
  demand(targetRole === ModRole.Member, 'Invalid target role', 403);
  return { action: 'mute' };
}

export function requireModTimestamp(timestamp, now) {
  demand(Math.abs(timestamp - now) <= 300, 'Moderation timestamp outside allowed window', 403);
}

export function decideModMuteTarget(target) {
  demand(target, 'Persona not found', 404);
  switch (target.status) {
    case PersonaLifecycle.Active:
      return { action: 'mute' };
    case PersonaLifecycle.Muted:
      throw new HttpError(409, 'Persona is muted');
    case PersonaLifecycle.Burned:
      throw new HttpError(409, 'Persona is burned');
    default:
      throw new HttpError(502, 'Invalid persona status');
  }
}

export function decideModUnmuteTarget(target) {
  demand(target, 'Persona not found', 404);
  switch (target.status) {
    case PersonaLifecycle.Muted:
      return { action: 'unmute' };
    case PersonaLifecycle.Active:
      throw new HttpError(409, 'Persona is already active');
    case PersonaLifecycle.Burned:
      throw new HttpError(409, 'Persona is burned');
    default:
      throw new HttpError(502, 'Invalid persona status');
  }
}

export const DirectoryRole = Object.freeze({ Member: 'member', Admin: 'admin' });
export const AdminGrantStatus = Object.freeze({ Open: 'open', Claimed: 'claimed' });
export const AdminGrantAction = Object.freeze({ Noop: 'noop', Grant: 'grant' });

function parseAdminCredentials(raw, actionFields) {
  fields(raw, ['auth_pubkey', 'timestamp', 'nonce', 'signature', ...actionFields]);
  demand(validPublicKey(raw.auth_pubkey), 'Invalid directory public key');
  demand(Number.isSafeInteger(raw.timestamp), 'Invalid timestamp');
  demand(isHex(raw.nonce, 16), 'Invalid nonce');
  demand(isHex(raw.signature, 64), 'Invalid signature');
}

export function parseCommunityAdminEnvelope(raw) {
  parseAdminCredentials(raw, ['payload']);
  demand(raw.payload !== null && typeof raw.payload === 'object', 'Invalid payload');
  demand(Object.getPrototypeOf(raw.payload) === Object.prototype, 'Invalid payload');
  return { ...raw };
}

export function parseMintAdminGrantPayload(payload) {
  fields(payload, [], ['label', 'expires_in_hours']);
  const label = payload.label === undefined ? '' : payload.label;
  demand(typeof label === 'string', 'Invalid label');
  demand(label.trim().length <= 64, 'Invalid label');
  const hours = payload.expires_in_hours === undefined ? 48 : payload.expires_in_hours;
  demand(Number.isInteger(hours), 'Invalid expiry hours');
  demand(hours >= 1 && hours <= 720, 'Invalid expiry hours');
  return { label: label.trim(), expires_in_hours: hours };
}

export function parseClaimAdminRequest(raw) {
  parseAdminCredentials(raw, ['code']);
  demand(isHex(raw.code, 16), 'Invalid admin grant code');
  return { ...raw };
}

export function parseRevokeAdminPayload(payload) {
  fields(payload, ['pseudonym_id']);
  demand(isHex(payload.pseudonym_id, 16), 'Invalid pseudonym');
  return { pseudonym_id: payload.pseudonym_id };
}

export function decideCommunityAdminAction({ member, isAdmin }) {
  demand(member?.standing === 'active', 'Active membership required', 403);
  demand(isAdmin === true, 'Admin role required', 403);
}

export function decideRevokeAdmin({ targetMember, targetIsAdmin, activeAdminCount }) {
  demand(targetMember, 'Member not found', 404);
  demand(targetIsAdmin === true, 'Admin not found', 404);
  demand(activeAdminCount > 1, 'Cannot remove the last active admin', 409);
}

export function decideClaimAdminGrant({ grant, member, alreadyAdmin, now }) {
  demand(member?.standing === 'active', 'Active membership required', 403);
  demand(grant, 'Admin grant invalid or expired', 403);
  demand(grant.expires_at > now, 'Admin grant invalid or expired', 403);
  demand(grant.status !== AdminGrantStatus.Claimed, 'Admin grant already used', 409);
  demand(grant.status === AdminGrantStatus.Open, 'Admin grant invalid or expired', 403);
  return { action: alreadyAdmin === true ? AdminGrantAction.Noop : AdminGrantAction.Grant };
}

export function decideRevokeMemberStanding({ targetMember, targetIsAdmin, activeAdminCount }) {
  demand(targetMember, 'Unknown pseudonym', 404);
  if (targetMember.standing !== 'active') return;
  if (targetIsAdmin !== true) return;
  decideRevokeAdmin({ targetMember, targetIsAdmin, activeAdminCount });
}

export function parseOnboardingModeRequest(raw) {
  const { onboarding_mode } = fields(raw, ['onboarding_mode']);
  demand(
    [OnboardingMode.InviteOnly, OnboardingMode.Manual].includes(onboarding_mode),
    'Invalid onboarding mode',
  );
  return { onboarding_mode };
}

export function decideBootstrapInvite({ activeAdminCount }) {
  demand(Number.isInteger(activeAdminCount) && activeAdminCount >= 0, 'Invalid admin count');
  demand(activeAdminCount === 0, 'Active administrator already exists', 409);
}
