import { x25519 } from '../../interop/node_modules/@noble/curves/ed25519.js';
import {
  canonical, derive, digest, hashValue, hex, isHex, publicKey, randomBytes, requireValue, signValue, unhex, validPublicKey,
} from './crypto.mjs';
import { api, checkMembership } from './member.mjs';
import { ackValue, acceptValue, depositValue, packageHash, paddedSizes } from './community-format.mjs';
import { messageHash, pollScope, proveMembership, scopeHash, slotLimits, utcPeriod, voteMessage } from './zk.mjs';

export async function encryptPadded(secret, value, size, aad) {
  const encoded = canonical(value);
  requireValue(encoded.length <= size - 4, 'Text is too long for the encrypted package');
  const padded = new Uint8Array(size);
  new DataView(padded.buffer).setUint32(0, encoded.length);
  padded.set(encoded, 4);
  const iv = randomBytes(12);
  const key = await crypto.subtle.importKey('raw', secret, 'AES-GCM', false, ['encrypt']);
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: canonical(aad) }, key, padded);
  return { iv_hex: hex(iv), ciphertext_hex: hex(new Uint8Array(ciphertext)) };
}

export async function decryptPadded(secret, envelope, size, aad) {
  const key = await crypto.subtle.importKey('raw', secret, 'AES-GCM', false, ['decrypt']);
  const padded = await crypto.subtle.decrypt({
    name: 'AES-GCM', iv: unhex(envelope.iv_hex, 12), additionalData: canonical(aad),
  }, key, unhex(envelope.ciphertext_hex, size + 16));
  const length = new DataView(padded).getUint32(0);
  requireValue(length <= size - 4, 'Invalid encrypted package length');
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(padded, 4, length)));
}

function boxKey(secret, pub, aad) {
  const shared = x25519.getSharedSecret(secret, unhex(pub, 32));
  try { return derive(shared, aad, 32); }
  finally { shared.fill(0); }
}

async function sealBox(to, value, size, context) {
  const ephemeral = randomBytes(32);
  try {
    const ephem_pub = hex(x25519.getPublicKey(ephemeral));
    const aad = [...context, ephem_pub];
    const key = boxKey(ephemeral, to, aad);
    try { return { ephem_pub, ...await encryptPadded(key, value, size, aad) }; }
    finally { key.fill(0); }
  } finally {
    ephemeral.fill(0);
  }
}
async function openBox(secret, envelope, size, context) {
  const aad = [...context, envelope.ephem_pub];
  const key = boxKey(secret, envelope.ephem_pub, aad);
  try { return await decryptPadded(key, envelope, size, aad); }
  finally { key.fill(0); }
}

function phraseKeys(entropy, D, epoch, purpose, postId, ...role) {
  const kem = derive(entropy, [D, purpose + '-kem', 1, epoch, postId, ...role], 32);
  const sig = derive(entropy, [D, purpose + '-sig', 1, epoch, postId, ...role], 32);
  return { kem, sig, kemPub: hex(x25519.getPublicKey(kem)), sigPub: publicKey(sig) };
}
function clearKeys(keys) {
  keys.kem.fill(0);
  keys.sig.fill(0);
}
const payloadHash = (box, size) => digest(unhex(box.ciphertext_hex, size + 16));
const text = value => typeof value === 'string' && value.trim().length > 0;
const kemPub = value => isHex(value, 32) && value !== '00'.repeat(32);
const pollDefinition = (question, options) => text(question) && Array.isArray(options) &&
  options.length >= 2 && options.length <= 10 && options.every(text);

export function communityClient(config, manifest, entropy, boardKey, fetcher, {
  epoch = manifest.active_epoch, membership = () => checkMembership(config, manifest, entropy, epoch, null, fetcher),
} = {}) {
  const { D } = manifest;
  const path = '/api/epochs/' + epoch + '/';
  const call = (route, body) => api(config.coordinatorUrl, route, body, fetcher);
  const domain = (tag, ...values) => [tag, D, String(epoch), ...values];
  const withBoardKey = async action => {
    requireValue(boardKey, 'The epoch board key is unavailable');
    const key = unhex(boardKey, 32);
    try { return await action(key); }
    finally { key.fill(0); }
  };
  const requestKeys = postId => phraseKeys(entropy, D, epoch, 'request', postId);
  const introKeys = (postId, role) => phraseKeys(entropy, D, epoch, 'intro', postId, role);
  const introContext = (hid, role) => domain('introducer-contact-v1', hid, role);
  const slots = new Map();

  async function submitProof(route, body, message, scope, group) {
    const sign = async members => {
      const proof = await proveMembership(entropy, D, epoch, members, message, scope);
      return call(route, { ...body, epoch, proof });
    };
    try { return await sign(group.members); }
    catch (error) {
      if (error.status !== 403 || error.message !== 'Proof must use the latest sealed root') throw error;
      return sign((await membership()).members);
    }
  }

  async function submitLimited(route, body, kind, digest) {
    const period = utcPeriod();
    const index = kind + ':' + period;
    const group = await membership();
    for (let slot = slots.get(index) ?? 0; slot < slotLimits[kind]; slot++) {
      try {
        const result = await submitProof(route, { ...body, period, slot },
          messageHash(D, epoch, kind, digest), scopeHash(D, epoch, kind, period, slot), group);
        slots.set(index, slot + 1);
        return result;
      } catch (error) {
        if (error.status !== 409 || error.message !== 'Already spent') throw error;
        slots.set(index, slot + 1);
      }
    }
    throw new Error('Daily limit reached for this action');
  }

  async function postBoard({ category, title, body }) {
    requireValue(config.categories.includes(category) && text(title) && text(body), 'Enter a category, title and post');
    const post_id = hex(randomBytes(16));
    const request = requestKeys(post_id);
    const intro = introKeys(post_id, 'requester');
    const field = { category, title, body, request_kem_pub: request.kemPub, request_sig_pub: request.sigPub,
      req_intro_kem_pub: intro.kemPub, req_intro_sig_pub: intro.sigPub };
    clearKeys(request);
    clearKeys(intro);
    const box = await withBoardKey(key => encryptPadded(key, field, paddedSizes.board, domain('introducer-board-v1', post_id)));
    return submitLimited('/api/board/posts', { post_id, ...box }, 'request', payloadHash(box, paddedSizes.board));
  }

  async function board() {
    const rows = await call(path + 'board');
    return withBoardKey(async key => {
      const posts = [];
      for (const row of rows) {
        try {
          const { post_id, created_at } = row;
          const post = await decryptPadded(key, row, paddedSizes.board, domain('introducer-board-v1', post_id));
          if (!text(post.category) || !text(post.title) || !text(post.body) ||
            !kemPub(post.request_kem_pub) || !kemPub(post.req_intro_kem_pub) ||
            !validPublicKey(post.request_sig_pub) || !validPublicKey(post.req_intro_sig_pub)) continue;
          const request = requestKeys(post_id);
          const intro = introKeys(post_id, 'requester');
          const own = request.kemPub === post.request_kem_pub && request.sigPub === post.request_sig_pub &&
            intro.kemPub === post.req_intro_kem_pub && intro.sigPub === post.req_intro_sig_pub;
          clearKeys(request);
          clearKeys(intro);
          posts.push({ ...post, post_id, created_at, own });
        } catch { /* Ignore undecryptable rows. */ }
      }
      return posts;
    });
  }

  async function respond(post, responseText) {
    requireValue(text(responseText), 'Enter a response');
    const { post_id, request_kem_pub } = post;
    const response_id = hex(randomBytes(16));
    const intro = introKeys(post_id, 'responder');
    const value = { post_id, response_id, text: responseText,
      responder_intro_kem_pub: intro.kemPub, responder_intro_sig_pub: intro.sigPub };
    clearKeys(intro);
    const box = await sealBox(request_kem_pub, value, paddedSizes.response, domain('introducer-response-v1', response_id));
    return submitLimited('/api/responses', { response_id, ...box }, 'respond', payloadHash(box, paddedSizes.response));
  }

  async function responses(posts) {
    const requests = posts.filter(post => post.own).map(post => ({ post, keys: requestKeys(post.post_id) }));
    const results = [];
    try {
      const rows = await call(path + 'responses');
      for (const row of rows) {
        for (const { post, keys } of requests) {
          try {
            const value = await openBox(keys.kem, row, paddedSizes.response, domain('introducer-response-v1', row.response_id));
            if (value.post_id !== post.post_id || value.response_id !== row.response_id ||
              !text(value.text) || !kemPub(value.responder_intro_kem_pub) || !validPublicKey(value.responder_intro_sig_pub)) continue;
            results.push({ ...value, created_at: row.created_at });
            break;
          } catch { /* Continue trial decryption. */ }
        }
      }
    } finally {
      for (const { keys } of requests) clearKeys(keys);
    }
    return results;
  }

  function introduction(post, response) {
    const role = response ? 'requester' : 'responder';
    const { post_id, req_intro_kem_pub, req_intro_sig_pub } = post;
    requireValue(response ? post.own && response.post_id === post_id : !post.own, 'Introduction role does not match this post');
    const keys = introKeys(post_id, role);
    const req_sig_pub = req_intro_sig_pub;
    const resp_sig_pub = response?.responder_intro_sig_pub ?? keys.sigPub;
    const respKemPub = response?.responder_intro_kem_pub ?? keys.kemPub;
    clearKeys(keys);
    const hid = hashValue(domain('intro-hid-v1', post_id, req_intro_kem_pub, req_sig_pub, respKemPub, resp_sig_pub));
    return { hid, role, post_id, req_sig_pub, resp_sig_pub, peerKemPub: response ? respKemPub : req_intro_kem_pub };
  }

  async function deposit(intro, contact) {
    requireValue(text(contact), 'Enter the contact details you want to share');
    const { hid, role, req_sig_pub, resp_sig_pub, peerKemPub, post_id } = intro;
    const box = await sealBox(peerKemPub, { contact }, paddedSizes.contact, introContext(hid, role));
    const pkg_hash = packageHash(box);
    const keys = introKeys(post_id, role);
    const signature = signValue(keys.sig, depositValue(D, epoch, hid, role, keys.sigPub, pkg_hash));
    clearKeys(keys);
    const body = { epoch, hid, role, req_sig_pub, resp_sig_pub, pkg_hash, signature, ...box };
    return role === 'responder'
      ? submitLimited('/api/intros/deposit', body, 'enter', hashValue([hid, pkg_hash]))
      : call('/api/intros/deposit', body);
  }

  function signIntro(intro, action, value) {
    const { hid, role, post_id } = intro;
    const keys = introKeys(post_id, role);
    const signature = signValue(keys.sig, value);
    clearKeys(keys);
    return call('/api/intros/' + action, { epoch, hid, role, signature });
  }

  async function reveal({ hid, role, post_id }, status) {
    const fromRequester = role === 'responder';
    const pkg = fromRequester ? status.req_package : status.resp_package;
    const hash = fromRequester ? status.req_pkg_hash : status.resp_pkg_hash;
    requireValue(status.hid === hid && status.committed === 1 && pkg && packageHash(pkg) === hash,
      'A committed contact package is unavailable');
    const keys = introKeys(post_id, role);
    try {
      const value = await openBox(keys.kem, pkg, paddedSizes.contact, introContext(hid, fromRequester ? 'requester' : 'responder'));
      requireValue(text(value.contact), 'Invalid contact package');
      return value.contact;
    } finally {
      clearKeys(keys);
    }
  }

  async function createPoll(question, options) {
    requireValue(pollDefinition(question, options), 'Enter a question and 2 to 10 options');
    const poll_id = hex(randomBytes(16));
    const box = await withBoardKey(key => encryptPadded(key, { poll_id, question, options }, paddedSizes.poll,
      domain('introducer-poll-v1', poll_id)));
    return submitLimited('/api/polls', { poll_id, option_count: options.length, ...box }, 'poll_create',
      payloadHash(box, paddedSizes.poll));
  }

  async function polls() {
    const rows = await call(path + 'polls');
    return withBoardKey(async key => {
      const results = [];
      for (const { poll_id, option_count, tallies, total_votes, ...row } of rows) {
        try {
          const value = await decryptPadded(key, row, paddedSizes.poll, domain('introducer-poll-v1', poll_id));
          if (value.poll_id === poll_id && pollDefinition(value.question, value.options) && value.options.length === option_count) {
            results.push({ ...value, tallies, total_votes });
          }
        } catch { /* Ignore undecryptable rows. */ }
      }
      return results;
    });
  }
  async function vote(poll_id, option_index) {
    return submitProof('/api/polls/vote', { poll_id, option_index }, voteMessage(D, epoch, poll_id, option_index),
      pollScope(D, epoch, poll_id), await membership());
  }

  return { postBoard, board, respond, responses, introduction, deposit, reveal, createPoll, polls, vote,
    status: ({ hid }) => call(path + 'intros/' + hid),
    accept: (intro, status) => signIntro(intro, 'accept', acceptValue(D, epoch, intro.hid, intro.role, status)),
    ack: intro => signIntro(intro, 'ack', ackValue(D, epoch, intro.hid, intro.role)),
  };
}
