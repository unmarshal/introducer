import { hashValue } from './crypto.mjs';

export const paddedSizes = Object.freeze({ persona: 256, board: 4096, response: 1024, contact: 1024, poll: 2048 });

export const packageHash = ({ ephem_pub, iv_hex, ciphertext_hex }) =>
  hashValue(['intro-pkg-v1', ephem_pub, iv_hex, ciphertext_hex]);
export const depositValue = (D, epoch, hid, role, ownSigPub, pkgHash) =>
  ['intro-deposit-v1', D, String(epoch), hid, role, ownSigPub, pkgHash];
export const acceptValue = (D, epoch, hid, role, { req_pkg_hash, resp_pkg_hash }) =>
  ['intro-accept-v1', D, String(epoch), hid, role, req_pkg_hash, resp_pkg_hash];
export const ackValue = (D, epoch, hid, role) => ['intro-ack-v1', D, String(epoch), hid, role];
