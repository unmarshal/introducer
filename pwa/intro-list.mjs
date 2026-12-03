import { hashValue, isHex, requireValue, validDeployment, validEpoch, validPublicKey } from '../sdk/crypto.mjs';
import { ConversationKind } from '../sdk/messages.mjs';

export function respondedStorageKey(deploymentId, epoch, authPubkey) {
  requireValue(validDeployment(deploymentId), 'Invalid deployment');
  requireValue(validEpoch(epoch), 'Invalid epoch');
  requireValue(validPublicKey(authPubkey), 'Invalid member key');
  return 'proxeny-responses:' + JSON.stringify([deploymentId, epoch, hashValue(authPubkey)]);
}

export function dmPeersStorageKey(deploymentId, epoch, authPubkey) {
  requireValue(validDeployment(deploymentId), 'Invalid deployment');
  requireValue(validEpoch(epoch), 'Invalid epoch');
  requireValue(validPublicKey(authPubkey), 'Invalid member key');
  return 'proxeny-dm-peers:' + JSON.stringify([deploymentId, epoch, hashValue(authPubkey)]);
}

export function parseRespondedPosts(raw) {
  requireValue(Array.isArray(raw), 'Invalid responded posts');
  requireValue(raw.every(id => isHex(id, 16)), 'Invalid responded post ID');
  return [...new Set(raw)];
}

export function parseDmPeers(raw) {
  requireValue(Array.isArray(raw), 'Invalid direct message peers');
  requireValue(raw.every(hash => isHex(hash, 32)), 'Invalid direct message peer hash');
  return [...new Set(raw)];
}

export function introductionId(post, response) {
  return response ? 'requester:' + response.response_id : 'responder:' + post.post_id;
}

export function directConversationId(peerPersonaPkHash) {
  requireValue(isHex(peerPersonaPkHash, 32), 'Invalid peer persona hash');
  return 'direct:' + peerPersonaPkHash;
}

// Inputs are already decrypted domain objects. Hidden or absent posts cannot produce entries.
export function buildIntroductionList(posts, responses, respondedPostIds, directThreads = [], ignoredIds = []) {
  const ignoredSet = new Set(ignoredIds);
  const byPost = new Map(posts.map(post => [post.post_id, post]));
  const entries = new Map();
  for (const response of responses) {
    const post = byPost.get(response.post_id);
    if (!post?.own) continue;
    const id = introductionId(post, response);
    entries.set(id, {
      id,
      kind: ConversationKind.PostIntro,
      role: 'requester',
      post,
      response,
      title: post.title,
      preview: response.text,
      ignored: ignoredSet.has(id),
    });
  }
  for (const postId of respondedPostIds) {
    const post = byPost.get(postId);
    if (!post || post.own) continue;
    const id = introductionId(post);
    entries.set(id, {
      id,
      kind: ConversationKind.PostIntro,
      role: 'responder',
      post,
      title: post.title,
      preview: 'Private response sent',
      ignored: ignoredSet.has(id),
    });
  }
  for (const thread of directThreads) {
    const latest = thread.messages.at(-1);
    entries.set(thread.id, {
      id: thread.id,
      kind: ConversationKind.Direct,
      peer: thread.peer,
      ownPersona: thread.ownPersona,
      messages: thread.messages,
      intro: thread.intro,
      title: '@' + thread.peer.handle,
      preview: latest ? latest.text : 'Direct message',
      ignored: ignoredSet.has(thread.id),
    });
  }
  return [...entries.values()];
}

export function selectIntroduction(entries, selectedId) {
  return entries.find(entry => entry.id === selectedId) ?? entries[0] ?? null;
}
