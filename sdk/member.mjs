import {
  blindRenewal, claimRequest, inviteCodeHash, directoryIdentity, importEpochKey, isHex, issueRequest, lookupRequest, membershipCommitment, requireValue, signValue,
  unblindRenewal, communityAdminSigValue, claimAdminGrantSigValue, digest, hex, randomBytes, unhex,
} from './crypto.mjs';
import { trustManifest, verifying, verifySnapshot } from './history.mjs';

// Reject URL parser repairs that could move a request outside its tenant prefix.
function requireEndpointPath(path) {
  for (const segment of path.split('/')) {
    let decoded;
    try {
      decoded = decodeURIComponent(segment);
    } catch {
      throw new Error('Invalid coordinator path encoding');
    }
    requireValue(decoded !== '.' && decoded !== '..', 'Invalid coordinator path segment');
    requireValue(!/[/\\\x00-\x1f\x7f]/u.test(decoded), 'Invalid coordinator path segment');
  }
}

export function coordinatorEndpoint(baseUrl, route) {
  requireValue(typeof baseUrl === 'string', 'Invalid coordinator base URL');
  const baseParts = baseUrl.match(/^https?:\/\/[^/?#]+(\/[^?#]*)?$/iu);
  requireValue(baseParts, 'Invalid coordinator base URL');
  requireValue(!/[\\\s\x00-\x1f\x7f]/u.test(baseUrl), 'Invalid coordinator base URL');
  let base;
  try {
    base = new URL(baseUrl);
  } catch {
    throw new Error('Invalid coordinator base URL');
  }
  requireValue(!base.username && !base.password, 'Coordinator base URL must not contain credentials');
  requireEndpointPath(baseParts[1] ?? '');

  requireValue(typeof route === 'string', 'Invalid coordinator route');
  requireValue(route.startsWith('/') && !route.startsWith('//'), 'Expected version-relative coordinator route');
  requireValue(!/[#\\\s\x00-\x1f\x7f]/u.test(route), 'Invalid coordinator route');
  requireValue(!/%(?![0-9a-f]{2})/iu.test(route), 'Invalid coordinator route encoding');
  const path = route.split('?')[0];
  requireValue(path !== '/v1' && !path.startsWith('/v1/'), 'Expected version-relative coordinator route');
  requireEndpointPath(path);

  const prefix = base.pathname.replace(/\/+$/u, '') || '/v1';
  return new URL(base.origin + prefix + route).href;
}

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}
export async function api(base, path, body, fetcher = fetch, headers = {}) {
  const response = await fetcher(base + path, {
    headers,
    ...(body === undefined ? {} : {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body),
    }),
    cache: 'no-store', credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(10000),
  });
  const text = await response.text();
  let result;
  try {
    result = JSON.parse(text);
  } catch {
    if (!response.ok) throw new ApiError('Request failed (' + response.status + ')', response.status);
    throw new ApiError('Unexpected non-JSON response', response.status);
  }
  if (!response.ok) throw new ApiError(result.error ?? 'Request failed', response.status);
  return result;
}

export async function apiConditional(base, path, fetcher = fetch, headers = {}, etag = undefined) {
  const requestHeaders = etag ? { ...headers, 'If-None-Match': etag } : headers;
  const response = await fetcher(base + path, {
    headers: requestHeaders,
    cache: 'no-store', credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(10000),
  });
  const responseEtag = response.headers?.get?.('etag') ?? etag ?? null;
  if (response.status === 304) {
    return { notModified: true, etag: responseEtag, data: undefined };
  }
  const text = await response.text();
  let result;
  try {
    result = JSON.parse(text);
  } catch {
    if (!response.ok) throw new ApiError('Request failed (' + response.status + ')', response.status);
    throw new ApiError('Unexpected non-JSON response', response.status);
  }
  if (!response.ok) throw new ApiError(result.error ?? 'Request failed', response.status);
  return { notModified: false, etag: responseEtag, data: result };
}

export const getManifest = async (config, fetcher) =>
  trustManifest(config, await api(coordinatorEndpoint(config.coordinatorUrl, '/manifest'), '', undefined, fetcher));

export async function getManifestConditional(config, cached, fetcher = fetch) {
  const result = await apiConditional(
    coordinatorEndpoint(config.coordinatorUrl, '/manifest'),
    '',
    fetcher,
    {},
    cached?.etag,
  );
  if (result.notModified && cached?.manifest) {
    return { manifest: cached.manifest, etag: result.etag, notModified: true };
  }
  return { manifest: verifying(() => trustManifest(config, result.data)), etag: result.etag, notModified: false };
}

export async function getDirectoryStatusConditional(config, fetcher = fetch, etag = undefined) {
  return apiConditional(config.directoryUrl, '/api/directory/status', fetcher, {}, etag);
}

export async function lookupMember(config, entropy, fetcher, { knownCopyVersion } = {}) {
  const { seed, auth_pubkey } = directoryIdentity(entropy, config.deploymentId);
  try {
    const { nonce } = await api(config.directoryUrl, '/api/directory/challenge', { auth_pubkey }, fetcher);
    const auth_sig = signValue(seed, lookupRequest(config.deploymentId, auth_pubkey, nonce));
    return await api(config.directoryUrl, '/api/directory/lookup', {
      auth_pubkey,
      nonce,
      auth_sig,
      ...(knownCopyVersion === undefined ? {} : { known_copy_version: knownCopyVersion }),
    }, fetcher);
  } finally {
    seed.fill(0);
  }
}
export function parseEpochKeysMap(raw, activeEpoch, activeBoardKey) {
  const result = {};
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    for (const [key, value] of Object.entries(raw)) {
      if (!/^[1-9]\d*$/u.test(key)) continue;
      const num = Number(key);
      if (!Number.isSafeInteger(num) || num > activeEpoch) continue;
      if (!isHex(value, 32)) continue;
      result[key] = value;
    }
  }
  result[String(activeEpoch)] = activeBoardKey;
  return result;
}
export async function issueMember(config, manifest, entropy, pseudonym, fetcher) {
  const { active_epoch: epoch, D } = manifest;
  const { spki, key_id } = manifest.epochs[epoch - 1];
  const key = await importEpochKey(spki, key_id);
  const blinded = blindRenewal(entropy, D, epoch, key);
  const request = issueRequest(D, epoch, key_id, pseudonym, blinded.blinded_msg);
  const { seed } = directoryIdentity(entropy, D);
  const auth_sig = signValue(seed, request);
  seed.fill(0);
  const { blind_sig, board_key, epoch_keys, handle_salt } = await api(config.directoryUrl, '/api/directory/issue', { request, auth_sig }, fetcher);
  requireValue(isHex(board_key, 32), 'Invalid epoch board key');
  requireValue(isHex(handle_salt, 32), 'Invalid handle salt');
  const token_sig = await unblindRenewal(blinded, blind_sig, key);
  return {
    token_msg: blinded.token_msg,
    token_sig,
    board_key,
    epoch_keys: parseEpochKeysMap(epoch_keys, epoch, board_key),
    handle_salt,
  };
}
export async function enrollMember(config, manifest, entropy, pseudonym, fetcher) {
  const { active_epoch: epoch, D } = manifest;
  const { token_msg, token_sig, board_key, epoch_keys, handle_salt } = await issueMember(config, manifest, entropy, pseudonym, fetcher);
  const result = await api(coordinatorEndpoint(config.coordinatorUrl, '/redeem'), '', {
    epoch, token_msg, token_sig, commitment: membershipCommitment(entropy, D, epoch),
  }, fetcher);
  return { ...result, board_key, epoch_keys, handle_salt };
}
export async function checkMembership(config, manifest, entropy, epoch, pin, fetcher) {
  const snapshot = await api(coordinatorEndpoint(config.coordinatorUrl, '/epochs/' + epoch + '/snapshot'), '', undefined, fetcher);
  return { ...verifySnapshot(manifest, epoch, snapshot, membershipCommitment(entropy, manifest.D, epoch), pin),
    members: snapshot.members };
}

export async function checkMembershipConditional(config, manifest, entropy, epoch, pin, cached, fetcher = fetch) {
  const result = await apiConditional(
    coordinatorEndpoint(config.coordinatorUrl, '/epochs/' + epoch + '/snapshot'),
    '',
    fetcher,
    {},
    cached?.etag,
  );
  if (result.notModified && cached?.verified) {
    return { ...cached.verified, etag: result.etag };
  }
  const verified = {
    ...verifying(() => verifySnapshot(manifest, epoch, result.data, membershipCommitment(entropy, manifest.D, epoch), pin)),
    members: result.data.members,
  };
  return { ...verified, etag: result.etag };
}

export const RedemptionCodeKind = Object.freeze({
  Invite: 'invite',
  AdminGrant: 'admin_grant',
});

export function extractInviteCode(hash) {
  if (typeof hash !== 'string') return null;
  const code = hash.startsWith('#invite=') ? hash.slice(8) : null;
  return isHex(code, 16) ? code : null;
}

export function extractAdminGrantCode(hash) {
  if (typeof hash !== 'string') return null;
  const code = hash.startsWith('#admin=') ? hash.slice(7) : null;
  return isHex(code, 16) ? code : null;
}

export function parseRedemptionCode(raw, { defaultKind } = {}) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  let fragment = trimmed;
  if (/^https?:\/\//iu.test(trimmed)) {
    try {
      fragment = new URL(trimmed).hash;
    } catch {
      return null;
    }
  }
  const normalized = fragment.toLowerCase();
  if (normalized.startsWith('#invite=') || normalized.startsWith('invite=')) {
    const code = normalized.slice(normalized.indexOf('=') + 1);
    return isHex(code, 16) ? { kind: RedemptionCodeKind.Invite, code } : null;
  }
  if (normalized.startsWith('#admin=') || normalized.startsWith('admin=')) {
    const code = normalized.slice(normalized.indexOf('=') + 1);
    return isHex(code, 16) ? { kind: RedemptionCodeKind.AdminGrant, code } : null;
  }
  if (isHex(normalized, 16) && Object.values(RedemptionCodeKind).includes(defaultKind)) {
    return { kind: defaultKind, code: normalized };
  }
  return null;
}

export async function claimInvite(config, entropy, inviteCode, fetcher) {
  const { seed, auth_pubkey } = directoryIdentity(entropy, config.deploymentId);
  try {
    const codeHash = inviteCodeHash(config.deploymentId, inviteCode);
    const auth_sig = signValue(seed, claimRequest(config.deploymentId, codeHash, auth_pubkey));
    return await api(config.directoryUrl, '/api/directory/claim', { invite_code: inviteCode, auth_pubkey, auth_sig }, fetcher);
  } finally {
    seed.fill(0);
  }
}

export async function claimAdminGrant(config, entropy, code, fetcher) {
  const { seed, auth_pubkey } = directoryIdentity(entropy, config.deploymentId);
  try {
    const timestamp = Math.floor(Date.now() / 1000);
    const nonce = hex(randomBytes(16));
    const codeHash = digest(unhex(code, 16));
    const signature = signValue(seed, claimAdminGrantSigValue(config.deploymentId, codeHash, timestamp, nonce));
    return await api(config.directoryUrl, '/api/directory/claim-admin', { code, auth_pubkey, timestamp, nonce, signature }, fetcher);
  } finally { seed.fill(0); }
}

export async function adminCall(config, entropy, path, payload, fetcher) {
  requireValue(/^\/api\/admin\/[a-z/-]+$/u.test(path), 'Invalid community admin path');
  const { seed, auth_pubkey } = directoryIdentity(entropy, config.deploymentId);
  try {
    const timestamp = Math.floor(Date.now() / 1000);
    const nonce = hex(randomBytes(16));
    const signature = signValue(seed, communityAdminSigValue(config.deploymentId, path, timestamp, nonce, payload));
    return await api(config.directoryUrl, path, { auth_pubkey, timestamp, nonce, signature, payload }, fetcher);
  } finally { seed.fill(0); }
}

// Directory authority is independent of epoch enrollment and persona roles.
export function adminClient(config, entropy, fetcher) {
  const call = (route, payload = {}) => adminCall(config, entropy, '/api/admin/' + route, payload, fetcher);
  return {
    adminSetup: () => call('setup'),
    adminMembers: () => call('members'),
    adminQuorum: () => call('quorum'),
    adminContent: () => call('content'),
    adminSeal: epoch => call('seal', { epoch }),
    adminOpenEpoch: epoch => call('epochs/open', { epoch }),
    adminMintInvites: options => call('invites/mint', options),
    adminRevokeBatch: batch_id => call('invites/revoke', { batch_id }),
    adminOnboard: ({ pseudonym_id, auth_pubkey, escrow }) => call('onboard', { pseudonym_id, auth_pubkey, escrow }),
    adminEscrow: () => call('escrow'),
    adminRevokeStanding: ({ pseudonym_id, signatures }) => call('revoke', { pseudonym_id, signatures }),
    adminGrantModerator: persona_pk_hash => call('moderators/grant', { persona_pk_hash }),
    adminRevokeModerator: persona_pk_hash => call('moderators/revoke', { persona_pk_hash }),
    adminHide: async ({ epoch, objectType, objectId }) => {
      const activeEpoch = epoch ?? (await call('setup')).active_epoch;
      return call('hide', { epoch: activeEpoch, object_type: objectType, object_id: objectId });
    },
    adminMutePersona: persona_pk_hash => call('mute-persona', { persona_pk_hash }),
    adminUnmutePersona: persona_pk_hash => call('unmute-persona', { persona_pk_hash }),
    adminUpdatePolicy: posting_policy => call('policy', { posting_policy }),
    adminUpdateOnboardingMode: onboarding_mode => call('onboarding-mode', { onboarding_mode }),
    adminUpdateGuide: ({ front_door, member_guide, motd }) => call('guide', { front_door, member_guide, motd }),
    adminMintGrant: options => call('grants/mint', options),
    adminRevokeAdmin: pseudonym_id => call('admins/revoke', { pseudonym_id }),
  };
}
