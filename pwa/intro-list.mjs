import { hashValue, isHex, requireValue, validDeployment, validEpoch, validPublicKey } from '../sdk/crypto.mjs';

export function respondedStorageKey(deploymentId, epoch, authPubkey) {
  requireValue(validDeployment(deploymentId), 'Invalid deployment');
  requireValue(validEpoch(epoch), 'Invalid epoch');
  requireValue(validPublicKey(authPubkey), 'Invalid member key');
  return 'proxeny-responses:' + JSON.stringify([deploymentId, epoch, hashValue(authPubkey)]);
}

export function parseRespondedPosts(raw) {
  requireValue(Array.isArray(raw), 'Invalid responded posts');
  requireValue(raw.every(id => isHex(id, 16)), 'Invalid responded post ID');
  return [...new Set(raw)];
}

export function introductionId(post, response) {
  return response ? 'requester:' + response.response_id : 'responder:' + post.post_id;
}

// Inputs are already decrypted domain objects. Hidden or absent posts cannot produce entries.
export function buildIntroductionList(posts, responses, respondedPostIds) {
  const byPost = new Map(posts.map(post => [post.post_id, post]));
  const entries = new Map();
  for (const response of responses) {
    const post = byPost.get(response.post_id);
    if (!post?.own) continue;
    const id = introductionId(post, response);
    entries.set(id, { id, role: 'requester', post, response, title: post.title, preview: response.text });
  }
  for (const postId of respondedPostIds) {
    const post = byPost.get(postId);
    if (!post || post.own) continue;
    const id = introductionId(post);
    entries.set(id, { id, role: 'responder', post, title: post.title, preview: 'Private response sent' });
  }
  return [...entries.values()];
}

export function selectIntroduction(entries, selectedId) {
  return entries.find(entry => entry.id === selectedId) ?? entries[0] ?? null;
}
