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

export const RevealActionState = Object.freeze({
  None: 'none',
  PeerDeposited: 'peer_deposited',
  AwaitingYourAccept: 'awaiting_your_accept',
  ReadyToReveal: 'ready_to_reveal',
});

export function selectIntroduction(entries, selectedId) {
  return entries.find(entry => entry.id === selectedId) ?? entries[0] ?? null;
}

export function revealActionState(role, state) {
  if (!state || typeof state !== 'object' || (role !== 'requester' && role !== 'responder')) {
    return RevealActionState.None;
  }
  const own = role === 'requester' ? 'req' : 'resp';
  const peer = role === 'requester' ? 'resp' : 'req';
  const ownDeposited = Boolean(state['has_' + own + '_deposit']);
  const peerDeposited = Boolean(state['has_' + peer + '_deposit']);
  const ownAccepted = Boolean(state[own + '_accepted']);
  const committed = Boolean(state.committed);
  const ownAcked = Boolean(state[own + '_acked']);
  if (committed) {
    return ownAcked ? RevealActionState.None : RevealActionState.ReadyToReveal;
  }
  if (ownDeposited && peerDeposited && !ownAccepted) {
    return RevealActionState.AwaitingYourAccept;
  }
  if (!ownDeposited && peerDeposited) {
    return RevealActionState.PeerDeposited;
  }
  return RevealActionState.None;
}

// Computes a deterministic watermark for incoming peer activity only (never marks own outgoing actions unread).
export function conversationWatermark(entry, introMessages = [], revealState = null) {
  if (!entry) return '';
  const role = entry.kind === ConversationKind.Direct ? entry.intro?.role : entry.role;
  const reveal = revealActionState(role, revealState);
  const parts = [];
  if (entry.kind === ConversationKind.Direct) {
    const incoming = (entry.messages ?? []).filter(msg => !msg.own);
    const lastIncoming = incoming.at(-1);
    if (lastIncoming?.msg_id) parts.push('dm:' + lastIncoming.msg_id);
  } else {
    if (entry.role === 'requester' && entry.response?.response_id) {
      parts.push('resp:' + entry.response.response_id);
    }
    const incoming = (introMessages ?? []).filter(msg => !msg.own);
    const lastIncoming = incoming.at(-1);
    if (lastIncoming?.msg_id) parts.push('im:' + lastIncoming.msg_id);
  }
  if (reveal !== RevealActionState.None) {
    parts.push('rev:' + reveal);
  }
  return parts.join('|');
}

export function computeActivityCounts({ replies = [], introductions = [], vault, introActivity = new Map() }) {
  const ignoredSet = new Set(vault?.ignored ?? []);
  const deletedResponses = new Set(vault?.deleted?.responses ?? []);
  const seenResponses = new Set(vault?.seen?.responses ?? []);
  const seenThreads = vault?.seen?.threads ?? {};

  const unreadResponseIds = new Set();
  for (const response of replies) {
    if (!response?.response_id) continue;
    if (deletedResponses.has(response.response_id)) continue;
    const convId = 'requester:' + response.response_id;
    if (ignoredSet.has(convId)) continue;
    if (!seenResponses.has(response.response_id)) unreadResponseIds.add(response.response_id);
  }

  const unreadThreadIds = new Set();
  for (const entry of introductions) {
    if (entry.ignored || ignoredSet.has(entry.id)) continue;
    const detail = introActivity.get(entry.id);
    const watermark = conversationWatermark(entry, detail?.messages, detail?.state);
    if (watermark && seenThreads[entry.id] !== watermark) {
      unreadThreadIds.add(entry.id);
    }
  }

  return {
    boardUnread: unreadResponseIds.size,
    messagesUnread: unreadThreadIds.size,
    unreadResponseIds,
    unreadThreadIds,
  };
}

export function filterDirectMessagePeers(personas, query = '', savedHashes = new Set()) {
  const normalized = String(query ?? '').trim().replace(/^@+/u, '').toLowerCase();
  const candidates = (personas ?? []).filter(item =>
    item && item.status === 'active' && !item.own && typeof item.handle === 'string'
    && (!normalized || item.handle.toLowerCase().includes(normalized)));
  return candidates.sort((a, b) => {
    const aSaved = savedHashes.has(a.persona_pk_hash) ? 0 : 1;
    const bSaved = savedHashes.has(b.persona_pk_hash) ? 0 : 1;
    if (aSaved !== bSaved) return aSaved - bSaved;
    const aActive = a.active_in_epoch ? 0 : 1;
    const bActive = b.active_in_epoch ? 0 : 1;
    if (aActive !== bActive) return aActive - bActive;
    return a.handle.localeCompare(b.handle);
  });
}
