import { canonical, derive, digest, hashValue, hex, isHex, publicKey, requireValue, unhex, validDeployment, validEpoch, validPublicKey } from './crypto.mjs';

import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';

export const paddedSizes = Object.freeze({
  persona: 256,
  personaPq: 2048,
  comment: 2048,
  mailbox: 2048,
  mailboxPq: 4096,
  board: 4096,
  boardPq: 8192,
  response: 1024,
  responsePq: 4096,
  contact: 1024,
  poll: 2048,
});

export const packageHash = ({ ephem_pub, iv_hex, ciphertext_hex }) =>
  hashValue(['intro-pkg-v1', ephem_pub, iv_hex, ciphertext_hex]);
export const depositValue = (D, epoch, hid, role, ownSigPub, pkgHash) =>
  ['intro-deposit-v1', D, String(epoch), hid, role, ownSigPub, pkgHash];
export const acceptValue = (D, epoch, hid, role, { req_pkg_hash, resp_pkg_hash }) =>
  ['intro-accept-v1', D, String(epoch), hid, role, req_pkg_hash, resp_pkg_hash];
export const ackValue = (D, epoch, hid, role) => ['intro-ack-v1', D, String(epoch), hid, role];

export const MAX_POST_REVISIONS = 20;
export const editPubkeyHash = editPubkey => digest(unhex(editPubkey, 32));
export const boardEditSigValue = (D, epoch, postId, revision, ciphertextDigest) =>
  ['proxeny-board-edit-v1', D, String(epoch), postId, String(revision), ciphertextDigest];
export const boardDeleteSigValue = (D, epoch, postId) =>
  ['proxeny-board-delete-v1', D, String(epoch), postId];
export const boardPersonaV2SigValue = (D, epoch, postId, editKeyHash, ciphertextDigest) =>
  ['proxeny-board-persona-v3', D, String(epoch), postId, editKeyHash, ciphertextDigest];
export const boardPersonaV2PayloadDigest = (postId, personaPkHash, editKeyHash, ciphertextDigest) =>
  hashValue(['proxeny-board-post-v3', postId, personaPkHash, editKeyHash, ciphertextDigest]);
export const boardAnonV2PayloadDigest = (postId, editKeyHash, ciphertextDigest) =>
  hashValue(['proxeny-board-anon-v3', postId, editKeyHash, ciphertextDigest]);


function commentContext(deploymentId, epoch, id) {
  requireValue(validDeployment(deploymentId), 'Invalid deployment ID');
  requireValue(validEpoch(epoch), 'Invalid epoch');
  requireValue(isHex(id, 16), 'Invalid object ID');
}

export function deriveThreadTag(boardKey, deploymentId, epoch, postId) {
  commentContext(deploymentId, epoch, postId);
  const key = unhex(boardKey, 32);
  try {
    return hex(hmac(sha256, key, canonical(['proxeny-thread-tag-v1', deploymentId, String(epoch), postId])));
  } finally { key.fill(0); }
}

export function commentEditKeyPair(entropy, deploymentId, epoch, commentId) {
  commentContext(deploymentId, epoch, commentId);
  requireValue(entropy instanceof Uint8Array && entropy.length === 16, 'Invalid entropy');
  const seed = derive(entropy, ['proxeny-comment-edit-v1', deploymentId, String(epoch), commentId], 32);
  return { seed, publicKey: publicKey(seed) };
}

export function commentPayload(postId, body, { parentId, author } = {}) {
  requireValue(isHex(postId, 16), 'Invalid post ID');
  requireValue(typeof body === 'string' && body.trim().length > 0, 'Enter a reply');
  requireValue(parentId === undefined || isHex(parentId, 16), 'Invalid parent comment ID');
  requireValue(author === undefined || author === null || validPublicKey(author.persona_pk), 'Invalid comment author');
  return { post_id: postId, body: body.trim(),
    ...(parentId === undefined ? {} : { parent_id: parentId }),
    ...(author == null ? {} : { author: { persona_pk: author.persona_pk } }) };
}

export function parseCommentPayload(raw, expectedPostId) {
  requireValue(raw !== null && typeof raw === 'object' && !Array.isArray(raw), 'Invalid comment payload');
  requireValue(raw.post_id === expectedPostId, 'Comment belongs to another post');
  return commentPayload(raw.post_id, raw.body, { parentId: raw.parent_id, author: raw.author });
}

export const commentPayloadDigest = (id, tag, box, editKeyHash) => hashValue(editKeyHash === undefined
  ? ['intro-comment-v1', id, tag, box.iv_hex, box.ciphertext_hex]
  : ['intro-comment-v3', id, tag, box.iv_hex, box.ciphertext_hex, editKeyHash]);
export const commentPersonaSigValue = (D, epoch, id, tag, ciphertextDigest, editKeyHash) => editKeyHash === undefined
  ? ['proxeny-persona-comment-v1', D, String(epoch), id, tag, ciphertextDigest]
  : ['proxeny-persona-comment-v3', D, String(epoch), id, tag, ciphertextDigest, editKeyHash];
export const commentEditSigValue = (D, epoch, id, revision, ciphertextDigest) =>
  ['proxeny-comment-edit-v1', D, String(epoch), id, String(revision), ciphertextDigest];
export const commentDeleteSigValue = (D, epoch, id) =>
  ['proxeny-comment-delete-v1', D, String(epoch), id];
