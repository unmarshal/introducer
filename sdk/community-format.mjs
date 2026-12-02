import { hashValue } from './crypto.mjs';

export const paddedSizes = Object.freeze({ persona: 256, board: 4096, response: 1024, contact: 1024, poll: 2048 });

export const packageHash = ({ ephem_pub, iv_hex, ciphertext_hex }) =>
  hashValue(['intro-pkg-v1', ephem_pub, iv_hex, ciphertext_hex]);
export const depositValue = (D, epoch, hid, role, ownSigPub, pkgHash) =>
  ['intro-deposit-v1', D, String(epoch), hid, role, ownSigPub, pkgHash];
export const acceptValue = (D, epoch, hid, role, { req_pkg_hash, resp_pkg_hash }) =>
  ['intro-accept-v1', D, String(epoch), hid, role, req_pkg_hash, resp_pkg_hash];
export const ackValue = (D, epoch, hid, role) => ['intro-ack-v1', D, String(epoch), hid, role];

export const MAX_POST_REVISIONS = 20;
export const boardEditSigValue = (D, epoch, postId, revision, ciphertextDigest) =>
  ['proxeny-board-edit-v1', D, String(epoch), postId, String(revision), ciphertextDigest];
export const boardDeleteSigValue = (D, epoch, postId) =>
  ['proxeny-board-delete-v1', D, String(epoch), postId];
export const boardPersonaV2SigValue = (D, epoch, postId, editPubkey, ciphertextDigest) =>
  ['proxeny-board-persona-v2', D, String(epoch), postId, editPubkey, ciphertextDigest];
export const boardPersonaV2PayloadDigest = (postId, personaPkHash, editPubkey, ciphertextDigest) =>
  hashValue(['proxeny-board-post-v2', postId, personaPkHash, editPubkey, ciphertextDigest]);
export const boardAnonV2PayloadDigest = (postId, editPubkey, ciphertextDigest) =>
  hashValue(['proxeny-board-anon-v2', postId, editPubkey, ciphertextDigest]);
