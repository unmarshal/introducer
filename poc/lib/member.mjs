import {
  blindRenewal, directoryIdentity, importEpochKey, isHex, issueRequest, lookupRequest, membershipCommitment, requireValue, signValue,
  unblindRenewal,
} from './crypto.mjs';
import { trustManifest, verifySnapshot } from './history.mjs';

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}
export async function api(base, path, body, fetcher = fetch) {
  const response = await fetcher(base + path, {
    ...(body === undefined ? {} : {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    }),
    cache: 'no-store', credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(10000),
  });
  const result = await response.json();
  if (!response.ok) throw new ApiError(result.error ?? 'Request failed', response.status);
  return result;
}
export const getManifest = async (config, fetcher) =>
  trustManifest(config, await api(config.coordinatorUrl, '/api/manifest', undefined, fetcher));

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
  const { blind_sig, board_key } = await api(config.directoryUrl, '/api/directory/issue', { request, auth_sig }, fetcher);
  requireValue(isHex(board_key, 32), 'Invalid epoch board key');
  const token_sig = await unblindRenewal(blinded, blind_sig, key);
  return { token_msg: blinded.token_msg, token_sig, board_key };
}
export async function enrollMember(config, manifest, entropy, pseudonym, fetcher) {
  const { active_epoch: epoch, D } = manifest;
  const { token_msg, token_sig, board_key } = await issueMember(config, manifest, entropy, pseudonym, fetcher);
  const result = await api(config.coordinatorUrl, '/api/redeem', {
    epoch, token_msg, token_sig, commitment: membershipCommitment(entropy, D, epoch),
  }, fetcher);
  return { ...result, board_key };
}
export async function checkMembership(config, manifest, entropy, epoch, pin, fetcher) {
  const snapshot = await api(config.coordinatorUrl, '/api/epochs/' + epoch + '/snapshot', undefined, fetcher);
  return { ...verifySnapshot(manifest, epoch, snapshot, membershipCommitment(entropy, manifest.D, epoch), pin),
    members: snapshot.members };
}
