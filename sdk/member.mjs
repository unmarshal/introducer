import {
  blindRenewal, claimRequest, inviteCodeHash, directoryIdentity, importEpochKey, isHex, issueRequest, lookupRequest, membershipCommitment, requireValue, signValue,
  unblindRenewal,
} from './crypto.mjs';
import { trustManifest, verifySnapshot } from './history.mjs';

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
export const getManifest = async (config, fetcher) =>
  trustManifest(config, await api(coordinatorEndpoint(config.coordinatorUrl, '/manifest'), '', undefined, fetcher));

export async function lookupMember(config, entropy, fetcher) {
  const { seed, auth_pubkey } = directoryIdentity(entropy, config.deploymentId);
  try {
    const { nonce } = await api(config.directoryUrl, '/api/directory/challenge', { auth_pubkey }, fetcher);
    const auth_sig = signValue(seed, lookupRequest(config.deploymentId, auth_pubkey, nonce));
    return await api(config.directoryUrl, '/api/directory/lookup', { auth_pubkey, nonce, auth_sig }, fetcher);
  } finally {
    seed.fill(0);
  }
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
  const { blind_sig, board_key, handle_salt } = await api(config.directoryUrl, '/api/directory/issue', { request, auth_sig }, fetcher);
  requireValue(isHex(board_key, 32), 'Invalid epoch board key');
  requireValue(isHex(handle_salt, 32), 'Invalid handle salt');
  const token_sig = await unblindRenewal(blinded, blind_sig, key);
  return { token_msg: blinded.token_msg, token_sig, board_key, handle_salt };
}
export async function enrollMember(config, manifest, entropy, pseudonym, fetcher) {
  const { active_epoch: epoch, D } = manifest;
  const { token_msg, token_sig, board_key, handle_salt } = await issueMember(config, manifest, entropy, pseudonym, fetcher);
  const result = await api(coordinatorEndpoint(config.coordinatorUrl, '/redeem'), '', {
    epoch, token_msg, token_sig, commitment: membershipCommitment(entropy, D, epoch),
  }, fetcher);
  return { ...result, board_key, handle_salt };
}
export async function checkMembership(config, manifest, entropy, epoch, pin, fetcher) {
  const snapshot = await api(coordinatorEndpoint(config.coordinatorUrl, '/epochs/' + epoch + '/snapshot'), '', undefined, fetcher);
  return { ...verifySnapshot(manifest, epoch, snapshot, membershipCommitment(entropy, manifest.D, epoch), pin),
    members: snapshot.members };
}

export function extractInviteCode(hash) {
  if (typeof hash !== 'string') return null;
  const code = hash.startsWith('#invite=') ? hash.slice(8) : null;
  return isHex(code, 16) ? code : null;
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
