import { x25519 } from '@noble/curves/ed25519.js';
import {
  canonical, derive, digest, directoryIdentity, hashValue, hex, isHex, publicKey, randomBytes, requireValue, signValue, unhex, validDeployment, validEpoch, validPublicKey,
} from './crypto.mjs';
import {
  MAX_PERSONA_SLOTS, normalizeHandle, rollHandle, derivePersonaKey, deriveHandleHash,
  derivePersonaLogKey, personaClaimAad, personaClaimSigValue, personaActivateSigValue,
  personaBurnSigValue, parsePersonaRecord, modHideSigValue, modMuteSigValue,
  ResponseAttributionState, responsePersonaSigValue, verifyResponsePersona,
} from './persona.mjs';
import {
  ConversationKind, MessageVerificationState, mailboxPayloadDigest, mailboxAad,
  introChatTag, introMessageSigValue, deriveIntroMessageKey,
  dmInboxTag, dmPairId, dmMessageSigValue, personaKemPublicKey, personaKemSecretKey,
  deriveDmEphemeral, verifyIntroMessage, verifyDirectMessage,
  contactsVaultStorageKey, parseContactsVault,
} from './messages.mjs';
import { api, checkMembership, coordinatorEndpoint } from './member.mjs';
import { ackValue, acceptValue, depositValue, packageHash, paddedSizes, MAX_POST_REVISIONS,
  deriveThreadTag, commentEditKeyPair, commentPayload, parseCommentPayload, commentPayloadDigest,
  commentPersonaSigValue, commentEditSigValue, commentDeleteSigValue,
  boardEditSigValue, boardDeleteSigValue, boardPersonaV2SigValue, boardPersonaV2PayloadDigest, boardAnonV2PayloadDigest } from './community-format.mjs';

export { deriveThreadTag, commentEditKeyPair, commentPayload, parseCommentPayload } from './community-format.mjs';

export function deriveReadToken(deploymentId, epoch, boardKey) {
  requireValue(validDeployment(deploymentId), 'Invalid deployment ID');
  requireValue(validEpoch(epoch), 'Invalid epoch');
  requireValue(isHex(boardKey, 32), 'Invalid board key');
  return hashValue(['proxeny-read-v1', deploymentId, String(epoch), boardKey]);
}

export function deriveReadTokenHash(deploymentId, epoch, boardKey) {
  return digest(unhex(deriveReadToken(deploymentId, epoch, boardKey), 32));
}

// --- Fixed-size padded AES-256-GCM & ephemeral X25519 sealing ---

export async function encryptPadded(secret, value, size, aad) {
  const encoded = canonical(value);
  requireValue(encoded.length <= size - 4, 'Text is too long for the encrypted package');

  const padded = new Uint8Array(size);
  new DataView(padded.buffer).setUint32(0, encoded.length);
  padded.set(encoded, 4);

  const iv = randomBytes(12);
  const key = await crypto.subtle.importKey('raw', secret, 'AES-GCM', false, ['encrypt']);
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: canonical(aad) },
    key,
    padded,
  );
  return { iv_hex: hex(iv), ciphertext_hex: hex(new Uint8Array(ciphertext)) };
}

export async function decryptPadded(secret, envelope, size, aad) {
  const key = await crypto.subtle.importKey('raw', secret, 'AES-GCM', false, ['decrypt']);
  const padded = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: unhex(envelope.iv_hex, 12), additionalData: canonical(aad) },
    key,
    unhex(envelope.ciphertext_hex, size + 16),
  );

  const length = new DataView(padded).getUint32(0);
  requireValue(length <= size - 4, 'Invalid encrypted package length');
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(padded, 4, length)));
}

function deriveBoxKey(secret, peerPublicHex, aad) {
  const shared = x25519.getSharedSecret(secret, unhex(peerPublicHex, 32));
  try {
    return derive(shared, aad, 32);
  } finally {
    shared.fill(0);
  }
}

async function sealBox(recipientPubHex, value, size, context) {
  const ephemeral = randomBytes(32);
  try {
    const ephem_pub = hex(x25519.getPublicKey(ephemeral));
    const aad = [...context, ephem_pub];
    const key = deriveBoxKey(ephemeral, recipientPubHex, aad);
    try {
      return { ephem_pub, ...(await encryptPadded(key, value, size, aad)) };
    } finally {
      key.fill(0);
    }
  } finally {
    ephemeral.fill(0);
  }
}

async function openBox(recipientSecret, envelope, size, context) {
  const aad = [...context, envelope.ephem_pub];
  const key = deriveBoxKey(recipientSecret, envelope.ephem_pub, aad);
  try {
    return await decryptPadded(key, envelope, size, aad);
  } finally {
    key.fill(0);
  }
}

// --- Deterministic phrase-derived request & introduction keys ---

function deriveRoleKeys(entropy, D, epoch, purpose, postId, ...role) {
  const kem = derive(entropy, [D, purpose + '-kem', 1, epoch, postId, ...role], 32);
  const sig = derive(entropy, [D, purpose + '-sig', 1, epoch, postId, ...role], 32);
  return {
    kem,
    sig,
    kemPub: hex(x25519.getPublicKey(kem)),
    sigPub: publicKey(sig),
  };
}

function zeroizeKeys(keys) {
  keys.kem.fill(0);
  keys.sig.fill(0);
}

const ciphertextDigest = (box, size) => digest(unhex(box.ciphertext_hex, size + 16));
const isNonEmptyText = value => typeof value === 'string' && value.trim().length > 0;
const isValidKemPub = value => isHex(value, 32) && value !== '00'.repeat(32);

function isValidPollDefinition(question, options) {
  return isNonEmptyText(question)
    && Array.isArray(options)
    && options.length >= 2
    && options.length <= 10
    && options.every(isNonEmptyText);
}

// --- High-level community client ---

export function communityClient(config, manifest, entropy, boardKey, fetcher, {
  epoch = manifest.active_epoch,
  handleSalt,
  membership = () => checkMembership(config, manifest, entropy, epoch, null, fetcher),
} = {}) {
  const { D } = manifest;
  const epochPrefix = '/epochs/' + epoch + '/';
  const callCoordinator = (route, body) => api(coordinatorEndpoint(config.coordinatorUrl, route), '', body, fetcher);
  const readHeaders = { 'X-Proxeny-Read-Token': deriveReadToken(D, epoch, boardKey) };
  const readCoordinator = route => api(coordinatorEndpoint(config.coordinatorUrl, route), '', undefined, fetcher, readHeaders);
  const domainTag = (tag, ...values) => [tag, D, String(epoch), ...values];

  const requestKeys = postId => deriveRoleKeys(entropy, D, epoch, 'request', postId);
  const introKeys = (postId, role) => deriveRoleKeys(entropy, D, epoch, 'intro', postId, role);
  const introContext = (hid, role) => domainTag('proxeny-contact-v1', hid, role);
  const usedSlots = new Map();

  async function withBoardKey(action) {
    requireValue(boardKey, 'The epoch board key is unavailable');
    const keyBytes = unhex(boardKey, 32);
    try {
      return await action(keyBytes);
    } finally {
      keyBytes.fill(0);
    }
  }

  async function submitWithProof(route, body, message, scope, group) {
    // Decryption-only clients (including stewards) must not initialize proof WASM.
    const { proveMembership } = await import('./zk.mjs');
    const proveAndPost = async members => {
      const proof = await proveMembership(entropy, D, epoch, members, message, scope);
      return callCoordinator(route, { ...body, epoch, proof });
    };

    try {
      return await proveAndPost(group.members);
    } catch (error) {
      // Retry once if a rolling Append seal advanced the root between fetch and submit.
      if (error.status !== 403 || error.message !== 'Proof must use the latest sealed root') {
        throw error;
      }
      const refreshed = await membership();
      return proveAndPost(refreshed.members);
    }
  }

  async function submitRateLimited(route, body, kind, payloadHash) {
    const { messageHash, scopeHash, slotLimits, utcPeriod } = await import('./zk.mjs');
    const period = utcPeriod();
    const slotKey = kind + ':' + period;
    const group = await membership();

    for (let slot = usedSlots.get(slotKey) ?? 0; slot < slotLimits[kind]; slot++) {
      try {
        const result = await submitWithProof(
          route,
          { ...body, period, slot },
          messageHash(D, epoch, kind, payloadHash),
          scopeHash(D, epoch, kind, period, slot),
          group,
        );
        usedSlots.set(slotKey, slot + 1);
        return result;
      } catch (error) {
        if (error.status !== 409 || error.message !== 'Already spent') {
          throw error;
        }
        usedSlots.set(slotKey, slot + 1);
      }
    }
    throw new Error('Daily limit reached for this action');
  }

  // --- Personas ---

  async function personas() {
    if (handleSalt === undefined) return [];
    const key = derivePersonaLogKey(D, handleSalt);
    try {
      const rows = await readCoordinator(epochPrefix + 'personas');
      const owned = new Map();
      const claimed = new Set(rows.map(row => row.persona_pk_hash));
      // Every generation requires a permanent claim row, so the log length bounds discovery.
      for (let generation = 0; generation <= rows.length; generation++) {
        const derived = derivePersonaKey(entropy, D, generation);
        owned.set(derived.persona_pk_hash, generation);
        derived.seed.fill(0);
        if (!claimed.has(derived.persona_pk_hash)) break;
      }
      const result = [];
      for (const row of rows) {
        try {
          const payload = await decryptPadded(key, row, paddedSizes.persona,
            personaClaimAad(D, row.persona_pk_hash, row.handle_hash));
          const persona = parsePersonaRecord(D, handleSalt, row, payload);
          const generation = owned.get(persona.persona_pk_hash);
          result.push({ ...persona, own: generation !== undefined, generation });
        } catch {
          // An invalid encrypted record cannot supply an author identity.
        }
      }
      return result;
    } finally {
      key.fill(0);
    }
  }

  function nextPersona(list) {
    const claimed = new Set(list.map(persona => persona.persona_pk_hash));
    const takenHandles = new Set(list.map(persona => persona.handle));
    for (let generation = 0; generation <= list.length; generation++) {
      const key = derivePersonaKey(entropy, D, generation);
      key.seed.fill(0);
      if (!claimed.has(key.persona_pk_hash)) {
        let attempt = 0;
        let handle = rollHandle(key.persona_pk, attempt);
        while (takenHandles.has(handle)) {
          attempt += 1;
          handle = rollHandle(key.persona_pk, attempt);
        }
        return { persona_pk: key.persona_pk, persona_pk_hash: key.persona_pk_hash,
          generation, handle, status: 'unclaimed',
          active_in_epoch: false, own: true };
      }
    }
    throw new Error('Persona generation unavailable');
  }

  async function myPersona(list) {
    list ??= await personas();
    const active = list.filter(persona => persona.own && persona.status === 'active')
      .sort((left, right) => left.generation - right.generation);
    return active.findLast(persona => persona.active_in_epoch) ?? active.at(-1) ?? nextPersona(list);
  }

  function ownPersonaKey(persona) {
    requireValue(persona && Number.isSafeInteger(persona.generation), 'Persona is not owned by this member');
    const key = derivePersonaKey(entropy, D, persona.generation);
    if (key.persona_pk !== persona.persona_pk || key.persona_pk_hash !== persona.persona_pk_hash) {
      key.seed.fill(0);
      throw new Error('Persona is not owned by this member');
    }
    return key;
  }

  async function submitPersona(route, body, message, slot) {
    const { personaSlotScope } = await import('./zk.mjs');
    requireValue(slot === undefined || slot === 0 || slot === 1, 'Invalid persona slot');
    const group = await membership();
    const slots = slot === undefined ? Array.from({ length: MAX_PERSONA_SLOTS }, (_, index) => index) : [slot];
    for (const candidate of slots) {
      try {
        return await submitWithProof(route, { ...body, slot: candidate }, message,
          personaSlotScope(D, epoch, candidate), group);
      } catch (error) {
        if (error.status !== 409 || error.message !== 'Already spent') throw error;
        if (candidate === slots.at(-1)) throw error;
      }
    }
  }

  async function claimPersona({ handle, slot } = {}) {
    const { personaClaimMessage } = await import('./zk.mjs');
    const next = nextPersona(await personas());
    const normalized = normalizeHandle(handle ?? next.handle);
    const key = ownPersonaKey(next);
    let logKey;
    try {
      logKey = derivePersonaLogKey(D, handleSalt);
      const handle_hash = deriveHandleHash(D, handleSalt, normalized);
      const box = await encryptPadded(logKey, { handle: normalized, persona_pk: key.persona_pk },
        paddedSizes.persona, personaClaimAad(D, key.persona_pk_hash, handle_hash));
      const ciphertextHash = ciphertextDigest(box, paddedSizes.persona);
      const persona_sig = signValue(key.seed,
        personaClaimSigValue(D, epoch, key.persona_pk, handle_hash, ciphertextHash));
      await submitPersona('/personas/claim', { persona_pk: key.persona_pk, handle_hash, ...box, persona_sig },
        personaClaimMessage(D, epoch, key.persona_pk_hash, handle_hash, ciphertextHash), slot);
      return { ...next, handle: normalized, status: 'active', active_in_epoch: true };
    } finally {
      key.seed.fill(0);
      logKey?.fill(0);
    }
  }

  async function activatePersona(persona, { slot } = {}) {
    const { personaActivateMessage } = await import('./zk.mjs');
    const key = ownPersonaKey(persona);
    try {
      const persona_sig = signValue(key.seed, personaActivateSigValue(D, epoch, key.persona_pk));
      await submitPersona('/personas/activate', { persona_pk: key.persona_pk, persona_sig },
        personaActivateMessage(D, epoch, key.persona_pk_hash), slot);
      return { ...persona, active_in_epoch: true };
    } finally {
      key.seed.fill(0);
    }
  }

  async function burnPersona(persona) {
    const key = ownPersonaKey(persona);
    try {
      const persona_sig = signValue(key.seed, personaBurnSigValue(D, key.persona_pk));
      return await callCoordinator('/personas/burn', { persona_pk: key.persona_pk, persona_sig });
    } finally {
      key.seed.fill(0);
    }
  }

  async function moderators() {
    if (!config.directoryUrl) return [];
    try {
      const result = await api(config.directoryUrl, '/api/directory/moderators', undefined, fetcher);
      requireValue(Array.isArray(result.moderators), 'Invalid moderators');
      requireValue(result.moderators.every(hash => isHex(hash, 32)), 'Invalid moderator hash');
      return result.moderators;
    } catch (error) {
      if (error.status === 404) return [];
      throw error;
    }
  }

  async function modHide(persona, { objectType, objectId }) {
    requireValue(config.directoryUrl, 'Community server is not configured');
    const key = ownPersonaKey(persona);
    try {
      const timestamp = Math.floor(Date.now() / 1000);
      const nonce = hex(randomBytes(16));
      const signature = signValue(key.seed, modHideSigValue(D, epoch, objectType, objectId, timestamp, nonce));
      return await api(config.directoryUrl, '/api/mod/hide', {
        epoch, object_type: objectType, object_id: objectId, persona_pk: key.persona_pk, timestamp, nonce, signature,
      }, fetcher);
    } finally { key.seed.fill(0); }
  }

  async function modMutePersona(persona, targetPersonaPkHash) {
    requireValue(config.directoryUrl, 'Community server is not configured');
    const key = ownPersonaKey(persona);
    try {
      const timestamp = Math.floor(Date.now() / 1000);
      const nonce = hex(randomBytes(16));
      const signature = signValue(key.seed, modMuteSigValue(D, epoch, targetPersonaPkHash, timestamp, nonce));
      return await api(config.directoryUrl, '/api/mod/mute-persona', {
        epoch, persona_pk_hash: targetPersonaPkHash, persona_pk: key.persona_pk, timestamp, nonce, signature,
      }, fetcher);
    } finally { key.seed.fill(0); }
  }

  async function resolveAttribution(attribution) {
    if (attribution === undefined) {
      const persona = handleSalt === undefined ? null : await myPersona();
      return persona?.status === 'active' && persona.active_in_epoch ? persona : null;
    }
    const mode = typeof attribution === 'string' ? attribution : attribution?.mode;
    requireValue(mode === 'persona' || mode === 'anonymous', 'Invalid post attribution');
    if (mode === 'anonymous') return null;
    const persona = attribution?.persona ?? await myPersona();
    requireValue(persona?.status !== 'unclaimed', 'Claim a persona first');
    return persona;
  }

  // --- Board ---

  async function postBoard({ category, title, body, attribution }) {
    requireValue(config.categories.includes(category) && isNonEmptyText(title) && isNonEmptyText(body), 'Enter a category, title and post');

    const persona = await resolveAttribution(attribution);
    const post_id = hex(randomBytes(16));
    const reqKeys = requestKeys(post_id);
    const intro = introKeys(post_id, 'requester');
    const payload = {
      ...(persona ? { persona_pk: persona.persona_pk } : {}),
      category,
      title,
      body,
      request_kem_pub: reqKeys.kemPub,
      request_sig_pub: reqKeys.sigPub,
      req_intro_kem_pub: intro.kemPub,
      req_intro_sig_pub: intro.sigPub,
    };
    zeroizeKeys(reqKeys);
    zeroizeKeys(intro);

    const box = await withBoardKey(key =>
      encryptPadded(key, payload, paddedSizes.board, domainTag('proxeny-board-v1', post_id)),
    );
    const ciphertextHash = ciphertextDigest(box, paddedSizes.board);
    if (!persona) return submitRateLimited('/board/posts', { post_id, ...box, edit_pubkey: reqKeys.sigPub },
      'request', boardAnonV2PayloadDigest(post_id, reqKeys.sigPub, ciphertextHash));
    const key = ownPersonaKey(persona);
    try {
      const persona_sig = signValue(key.seed, boardPersonaV2SigValue(D, epoch, post_id, reqKeys.sigPub, ciphertextHash));
      return await submitRateLimited('/board/posts', { post_id, ...box, edit_pubkey: reqKeys.sigPub, persona_pk: key.persona_pk, persona_sig },
        'request', boardPersonaV2PayloadDigest(post_id, key.persona_pk_hash, reqKeys.sigPub, ciphertextHash));
    } finally {
      key.seed.fill(0);
    }
  }

  async function board(knownPersonas) {
    const rows = await readCoordinator(epochPrefix + 'board');
    const authors = new Map((knownPersonas ?? await personas()).map(persona => [persona.persona_pk_hash, persona]));
    return withBoardKey(async key => {
      const posts = [];
      for (const row of rows) {
        try {
          const { post_id, created_at } = row;
          const post = await decryptPadded(key, row, paddedSizes.board, domainTag('proxeny-board-v1', post_id));
          const validPost = isNonEmptyText(post.category)
            && isNonEmptyText(post.title)
            && isNonEmptyText(post.body)
            && isValidKemPub(post.request_kem_pub)
            && isValidKemPub(post.req_intro_kem_pub)
            && validPublicKey(post.request_sig_pub)
            && validPublicKey(post.req_intro_sig_pub);
          if (!validPost) continue;

          const reqKeys = requestKeys(post_id);
          const intro = introKeys(post_id, 'requester');
          const own = reqKeys.kemPub === post.request_kem_pub
            && reqKeys.sigPub === post.request_sig_pub
            && intro.kemPub === post.req_intro_kem_pub
            && intro.sigPub === post.req_intro_sig_pub;
          zeroizeKeys(reqKeys);
          zeroizeKeys(intro);

          let author = null;
          if (row.persona_pk_hash != null) {
            if (!validPublicKey(post.persona_pk)) continue;
            if (digest(unhex(post.persona_pk, 32)) !== row.persona_pk_hash) continue;
            const persona = authors.get(row.persona_pk_hash);
            if (!persona) continue;
            author = { handle: persona.handle, status: persona.status,
              persona_pk_hash: persona.persona_pk_hash, own: persona.own };
          }
          const revision = row.revision ?? 0;
          posts.push({ ...post, post_id, created_at, own, author,
            revision, updated_at: row.updated_at ?? null,
            editable: own && row.edit_pubkey === reqKeys.sigPub && revision < MAX_POST_REVISIONS && (!author || author.status === 'active'),
            deletable: own && row.edit_pubkey === reqKeys.sigPub });
        } catch {
          // Ignore undecryptable rows.
        }
      }
      return posts;
    });
  }

  async function editBoard(post, { category, title, body }) {
    requireValue(config.categories.includes(category) && isNonEmptyText(title) && isNonEmptyText(body), 'Enter a category, title and post');
    requireValue(post.own && post.editable, 'Post cannot be edited');
    const reqKeys = requestKeys(post.post_id);
    let intro;
    try {
      intro = introKeys(post.post_id, 'requester');
      // Keep the original attribution and deterministic keys: existing responses and intros remain usable.
      const payload = {
        ...(post.persona_pk ? { persona_pk: post.persona_pk } : {}),
        category, title, body,
        request_kem_pub: reqKeys.kemPub, request_sig_pub: reqKeys.sigPub,
        req_intro_kem_pub: intro.kemPub, req_intro_sig_pub: intro.sigPub,
      };
      const box = await withBoardKey(key =>
        encryptPadded(key, payload, paddedSizes.board, domainTag('proxeny-board-v1', post.post_id)));
      const revision = (post.revision ?? 0) + 1;
      const edit_sig = signValue(reqKeys.sig,
        boardEditSigValue(D, epoch, post.post_id, revision, ciphertextDigest(box, paddedSizes.board)));
      return await callCoordinator('/board/posts/edit', { epoch, post_id: post.post_id, revision, ...box, edit_sig });
    } finally {
      zeroizeKeys(reqKeys);
      if (intro) zeroizeKeys(intro);
    }
  }

  async function deleteBoard(post) {
    const reqKeys = requestKeys(post.post_id);
    try {
      const edit_sig = signValue(reqKeys.sig, boardDeleteSigValue(D, epoch, post.post_id));
      return await callCoordinator('/board/posts/delete', { epoch, post_id: post.post_id, edit_sig });
    } finally {
      zeroizeKeys(reqKeys);
    }
  }

  // --- Threaded board comments ---

  const threadTag = postId => deriveThreadTag(boardKey, D, epoch, postId);
  const commentCounts = () => readCoordinator(epochPrefix + 'comment-counts');
  const commentAad = (id, tag) => domainTag('board-comment-v1', id, tag);

  async function comments(post, knownPersonas) {
    const tag = threadTag(post.post_id);
    const [rows, personaList] = await Promise.all([
      readCoordinator(epochPrefix + 'comments?tag=' + tag),
      knownPersonas === undefined ? personas() : Promise.resolve(knownPersonas),
    ]);
    const authors = new Map(personaList.map(persona => [persona.persona_pk_hash, persona]));
    return withBoardKey(async key => {
      const result = [];
      for (const row of rows) {
        try {
          requireValue(row.thread_tag === tag, 'Comment belongs to another thread');
          const payload = parseCommentPayload(await decryptPadded(key, row, paddedSizes.comment,
            commentAad(row.comment_id, tag)), post.post_id);
          let author = null;
          if (row.persona_pk_hash != null) {
            requireValue(validPublicKey(payload.author?.persona_pk), 'Invalid comment author');
            requireValue(digest(unhex(payload.author.persona_pk, 32)) === row.persona_pk_hash, 'Invalid comment attribution');
            const persona = authors.get(row.persona_pk_hash);
            requireValue(persona, 'Unknown comment author');
            author = { ...payload.author, handle: persona.handle, status: persona.status,
              persona_pk_hash: persona.persona_pk_hash, own: persona.own };
          } else {
            requireValue(payload.author === undefined, 'Unbound comment author');
          }
          const editKey = commentEditKeyPair(entropy, D, epoch, row.comment_id);
          const own = row.edit_pubkey === editKey.publicKey;
          editKey.seed.fill(0);
          const revision = row.revision ?? 0;
          const personaBlocked = author !== null && author.status !== 'active';
          result.push({ ...payload, comment_id: row.comment_id, thread_tag: tag, author, own,
            revision, created_at: row.created_at, updated_at: row.updated_at ?? null,
            editable: own && revision < MAX_POST_REVISIONS && !personaBlocked, deletable: own });
        } catch {
          // Authentication, attribution and post binding must all succeed before rendering.
        }
      }
      return result;
    });
  }

  async function postComment(post, { body, parentId, attribution }) {
    const persona = await resolveAttribution(attribution);
    const payload = commentPayload(post.post_id, body, { parentId, author: persona });
    const comment_id = hex(randomBytes(16));
    const thread_tag = threadTag(post.post_id);
    const editKey = commentEditKeyPair(entropy, D, epoch, comment_id);
    const edit_pubkey = editKey.publicKey;
    editKey.seed.fill(0);
    const box = await withBoardKey(key => encryptPadded(key, payload, paddedSizes.comment,
      commentAad(comment_id, thread_tag)));
    const request = { comment_id, thread_tag, ...box, edit_pubkey };
    if (persona) {
      const key = ownPersonaKey(persona);
      try {
        request.persona_pk = key.persona_pk;
        request.persona_sig = signValue(key.seed, commentPersonaSigValue(D, epoch, comment_id,
          thread_tag, ciphertextDigest(box, paddedSizes.comment), edit_pubkey));
      } finally { key.seed.fill(0); }
    }
    return submitRateLimited('/board/comments', request, 'comment',
      commentPayloadDigest(comment_id, thread_tag, box, edit_pubkey));
  }

  async function editComment(post, comment, { body }) {
    requireValue(comment.post_id === post.post_id, 'Comment belongs to another post');
    const payload = commentPayload(comment.post_id, body, { parentId: comment.parent_id, author: comment.author });
    const key = commentEditKeyPair(entropy, D, epoch, comment.comment_id);
    try {
      const tag = threadTag(post.post_id);
      const box = await withBoardKey(secret => encryptPadded(secret, payload, paddedSizes.comment,
        commentAad(comment.comment_id, tag)));
      const revision = comment.revision + 1;
      const edit_sig = signValue(key.seed, commentEditSigValue(D, epoch, comment.comment_id,
        revision, ciphertextDigest(box, paddedSizes.comment)));
      return await callCoordinator('/board/comments/edit', { epoch, comment_id: comment.comment_id, revision, ...box, edit_sig });
    } finally { key.seed.fill(0); }
  }

  async function deleteComment(comment) {
    const key = commentEditKeyPair(entropy, D, epoch, comment.comment_id);
    try {
      const edit_sig = signValue(key.seed, commentDeleteSigValue(D, epoch, comment.comment_id));
      return await callCoordinator('/board/comments/delete', { epoch, comment_id: comment.comment_id, edit_sig });
    } finally { key.seed.fill(0); }
  }

  // --- Responses ---

  async function respond(post, responseText, { attribution } = {}) {
    requireValue(isNonEmptyText(responseText), 'Enter a response');
    const persona = await resolveAttribution(attribution);
    if (persona) {
      requireValue(persona.status === 'active' && persona.active_in_epoch, 'Persona is not active in this epoch');
    }
    const { post_id, request_kem_pub } = post;
    const response_id = hex(randomBytes(16));
    const intro = introKeys(post_id, 'responder');
    const payload = {
      post_id,
      response_id,
      text: responseText,
      responder_intro_kem_pub: intro.kemPub,
      responder_intro_sig_pub: intro.sigPub,
    };
    zeroizeKeys(intro);
    if (persona) {
      const key = ownPersonaKey(persona);
      try {
        payload.persona_pk = key.persona_pk;
        payload.persona_sig = signValue(key.seed, responsePersonaSigValue(
          D, epoch, post_id, response_id,
          payload.responder_intro_kem_pub, payload.responder_intro_sig_pub, responseText,
        ));
      } finally {
        key.seed.fill(0);
      }
    }

    const box = await sealBox(request_kem_pub, payload, paddedSizes.response, domainTag('proxeny-response-v1', response_id));
    return submitRateLimited('/responses', { response_id, ...box }, 'respond', ciphertextDigest(box, paddedSizes.response));
  }

  async function responses(posts, knownPersonas) {
    const ownPosts = posts.filter(post => post.own).map(post => ({ post, keys: requestKeys(post.post_id) }));
    const results = [];
    try {
      const [rows, personaList] = await Promise.all([
        readCoordinator(epochPrefix + 'responses'),
        knownPersonas === undefined ? personas() : Promise.resolve(knownPersonas),
      ]);
      const authors = new Map(personaList.map(persona => [persona.persona_pk_hash, persona]));
      for (const row of rows) {
        for (const { post, keys } of ownPosts) {
          try {
            const value = await openBox(keys.kem, row, paddedSizes.response, domainTag('proxeny-response-v1', row.response_id));
            const validReply = value.post_id === post.post_id
              && value.response_id === row.response_id
              && isNonEmptyText(value.text)
              && isValidKemPub(value.responder_intro_kem_pub)
              && validPublicKey(value.responder_intro_sig_pub);
            if (!validReply) continue;

            const verified = verifyResponsePersona(D, epoch, value, authors);
            if (verified.state === ResponseAttributionState.Invalid) continue;

            results.push({ ...value, author: verified.author, created_at: row.created_at });
            break;
          } catch {
            // Trial-decrypt against next own post.
          }
        }
      }
    } finally {
      for (const { keys } of ownPosts) {
        zeroizeKeys(keys);
      }
    }
    return results;
  }

  // --- Fair double-opt-in introductions & E2EE messaging ---

  const introKeysFor = intro => intro.kind === ConversationKind.Direct
    ? deriveRoleKeys(entropy, D, epoch, 'dm-intro', intro.pair_id, intro.role)
    : introKeys(intro.post_id, intro.role);

  function introduction(post, response) {
    const role = response ? 'requester' : 'responder';
    const { post_id, req_intro_kem_pub, req_intro_sig_pub } = post;
    requireValue(response ? post.own && response.post_id === post_id : !post.own, 'Introduction role does not match this post');

    const keys = introKeys(post_id, role);
    const req_sig_pub = req_intro_sig_pub;
    const resp_sig_pub = response?.responder_intro_sig_pub ?? keys.sigPub;
    const respKemPub = response?.responder_intro_kem_pub ?? keys.kemPub;
    zeroizeKeys(keys);

    const hid = hashValue(domainTag('intro-hid-v1', post_id, req_intro_kem_pub, req_sig_pub, respKemPub, resp_sig_pub));
    return {
      kind: ConversationKind.PostIntro,
      hid,
      role,
      post_id,
      req_sig_pub,
      resp_sig_pub,
      peerKemPub: response ? respKemPub : req_intro_kem_pub,
    };
  }

  function directIntroduction(ownPersona, peerPersona, peerIntroKeys) {
    requireValue(ownPersona?.own && validPublicKey(ownPersona.persona_pk), 'Own persona is required');
    requireValue(peerPersona && validPublicKey(peerPersona.persona_pk), 'Peer persona is required');
    requireValue(isValidKemPub(peerIntroKeys?.intro_kem_pub) && validPublicKey(peerIntroKeys?.intro_sig_pub),
      'Peer must reply once before exchanging contact details');
    const { pairId, first } = dmPairId(D, epoch, ownPersona.persona_pk_hash, peerPersona.persona_pk_hash);
    const role = ownPersona.persona_pk_hash === first ? 'requester' : 'responder';
    const ownKeys = deriveRoleKeys(entropy, D, epoch, 'dm-intro', pairId, role);
    const reqKemPub = role === 'requester' ? ownKeys.kemPub : peerIntroKeys.intro_kem_pub;
    const req_sig_pub = role === 'requester' ? ownKeys.sigPub : peerIntroKeys.intro_sig_pub;
    const respKemPub = role === 'responder' ? ownKeys.kemPub : peerIntroKeys.intro_kem_pub;
    const resp_sig_pub = role === 'responder' ? ownKeys.sigPub : peerIntroKeys.intro_sig_pub;
    zeroizeKeys(ownKeys);
    const hid = hashValue(domainTag('intro-hid-v1', pairId, reqKemPub, req_sig_pub, respKemPub, resp_sig_pub));
    return {
      kind: ConversationKind.Direct,
      hid,
      role,
      pair_id: pairId,
      req_sig_pub,
      resp_sig_pub,
      peerKemPub: peerIntroKeys.intro_kem_pub,
    };
  }

  async function deposit(intro, contact) {
    requireValue(isNonEmptyText(contact), 'Enter the contact details you want to share');
    const { hid, role, req_sig_pub, resp_sig_pub, peerKemPub } = intro;
    const box = await sealBox(peerKemPub, { contact }, paddedSizes.contact, introContext(hid, role));
    const pkg_hash = packageHash(box);

    const keys = introKeysFor(intro);
    const signature = signValue(keys.sig, depositValue(D, epoch, hid, role, keys.sigPub, pkg_hash));
    zeroizeKeys(keys);

    const body = { epoch, hid, role, req_sig_pub, resp_sig_pub, pkg_hash, signature, ...box };
    if (role === 'responder') {
      return submitRateLimited('/intros/deposit', body, 'enter', hashValue([hid, pkg_hash]));
    }
    return callCoordinator('/intros/deposit', body);
  }

  function signIntroAction(intro, action, payload) {
    const { hid, role } = intro;
    const keys = introKeysFor(intro);
    const signature = signValue(keys.sig, payload);
    zeroizeKeys(keys);
    return callCoordinator('/intros/' + action, { epoch, hid, role, signature });
  }

  async function reveal(intro, status) {
    const { hid, role } = intro;
    const fromRequester = role === 'responder';
    const pkg = fromRequester ? status.req_package : status.resp_package;
    const expectedHash = fromRequester ? status.req_pkg_hash : status.resp_pkg_hash;
    requireValue(
      status.hid === hid && status.committed === 1 && pkg && packageHash(pkg) === expectedHash,
      'A committed contact package is unavailable',
    );

    const keys = introKeysFor(intro);
    try {
      const peerRole = fromRequester ? 'requester' : 'responder';
      const value = await openBox(keys.kem, pkg, paddedSizes.contact, introContext(hid, peerRole));
      requireValue(isNonEmptyText(value.contact), 'Invalid contact package');
      return value.contact;
    } finally {
      zeroizeKeys(keys);
    }
  }

  // --- Pairwise E2EE mailbox messages ---

  function mailbox(tag) {
    if (tag !== undefined) requireValue(isHex(tag, 32), 'Invalid mailbox tag');
    return readCoordinator(epochPrefix + 'mailbox' + (tag === undefined ? '' : '?tag=' + tag));
  }

  async function sendIntroMessage(intro, text) {
    requireValue(isNonEmptyText(text), 'Enter a message');
    const cleanText = text.trim();
    const tag_hex = introChatTag(D, epoch, intro.hid);
    const msg_id = hex(randomBytes(16));
    const ephem = randomBytes(32);
    const keys = introKeysFor(intro);
    let shared;
    let msgKey;
    try {
      const ephem_pub = hex(x25519.getPublicKey(ephem));
      shared = x25519.getSharedSecret(keys.kem, unhex(intro.peerKemPub, 32));
      msgKey = deriveIntroMessageKey(shared, D, epoch, tag_hex, msg_id, ephem_pub);
      const sender_sig = signValue(keys.sig, introMessageSigValue(D, epoch, intro.hid, msg_id, intro.role, cleanText));
      const payload = { kind: ConversationKind.PostIntro, hid: intro.hid, msg_id, role: intro.role, text: cleanText, sender_sig };
      const aad = mailboxAad(D, epoch, msg_id, tag_hex, ephem_pub);
      const encrypted = await encryptPadded(msgKey, payload, paddedSizes.mailbox, aad);
      const box = { ephem_pub, ...encrypted };
      return await submitRateLimited('/mailbox', { msg_id, tag_hex, ...box }, 'post', mailboxPayloadDigest(msg_id, tag_hex, box));
    } finally {
      ephem.fill(0);
      zeroizeKeys(keys);
      shared?.fill(0);
      msgKey?.fill(0);
    }
  }

  async function introMessages(intro) {
    const tag_hex = introChatTag(D, epoch, intro.hid);
    const rows = await mailbox(tag_hex);
    const keys = introKeysFor(intro);
    let shared;
    const messages = [];
    try {
      shared = x25519.getSharedSecret(keys.kem, unhex(intro.peerKemPub, 32));
      for (const row of rows) {
        if (!isHex(row.msg_id, 16) || !isValidKemPub(row.ephem_pub)) continue;
        const msgKey = deriveIntroMessageKey(shared, D, epoch, tag_hex, row.msg_id, row.ephem_pub);
        try {
          const aad = mailboxAad(D, epoch, row.msg_id, tag_hex, row.ephem_pub);
          const payload = await decryptPadded(msgKey, row, paddedSizes.mailbox, aad);
          const verified = verifyIntroMessage(D, epoch, intro, row, payload);
          if (verified.state === MessageVerificationState.Verified) messages.push(verified.message);
        } catch {
          // Drop undecryptable or forged mailbox rows fail-closed.
        } finally {
          msgKey.fill(0);
        }
      }
    } finally {
      zeroizeKeys(keys);
      shared?.fill(0);
    }
    return messages.sort((left, right) => left.created_at - right.created_at || left.msg_id.localeCompare(right.msg_id));
  }

  async function sendDirectMessage(recipientPersona, text) {
    requireValue(isNonEmptyText(text), 'Enter a message');
    requireValue(recipientPersona && validPublicKey(recipientPersona.persona_pk) && recipientPersona.active_in_epoch,
      'Recipient persona is not active in this epoch');
    const ownPersona = await resolveAttribution('persona');
    requireValue(ownPersona.status === 'active' && ownPersona.active_in_epoch, 'Active handle required for direct messages');
    requireValue(ownPersona.persona_pk_hash !== recipientPersona.persona_pk_hash, 'Cannot message your own handle');

    const cleanText = text.trim();
    const { pairId, first } = dmPairId(D, epoch, ownPersona.persona_pk_hash, recipientPersona.persona_pk_hash);
    const role = ownPersona.persona_pk_hash === first ? 'requester' : 'responder';
    const dmIntro = deriveRoleKeys(entropy, D, epoch, 'dm-intro', pairId, role);
    const intro_kem_pub = dmIntro.kemPub;
    const intro_sig_pub = dmIntro.sigPub;
    zeroizeKeys(dmIntro);

    const msg_id = hex(randomBytes(16));
    const tag_hex = dmInboxTag(D, epoch, recipientPersona.persona_pk_hash);
    const key = ownPersonaKey(ownPersona);
    let ephem;
    let msgKey;
    try {
      ephem = deriveDmEphemeral(key.seed, D, epoch, recipientPersona.persona_pk_hash, msg_id);
      const ephem_pub = hex(x25519.getPublicKey(ephem));
      const aad = mailboxAad(D, epoch, msg_id, tag_hex, ephem_pub);
      msgKey = deriveBoxKey(ephem, personaKemPublicKey(recipientPersona.persona_pk), aad);
      const sender_sig = signValue(key.seed, dmMessageSigValue(
        D, epoch, msg_id, key.persona_pk, recipientPersona.persona_pk_hash, intro_kem_pub, intro_sig_pub, cleanText,
      ));
      const payload = {
        kind: ConversationKind.Direct,
        msg_id,
        sender_persona_pk: key.persona_pk,
        recipient_persona_pk_hash: recipientPersona.persona_pk_hash,
        intro_kem_pub,
        intro_sig_pub,
        text: cleanText,
        sender_sig,
      };
      const encrypted = await encryptPadded(msgKey, payload, paddedSizes.mailbox, aad);
      const box = { ephem_pub, ...encrypted };
      return await submitRateLimited('/mailbox', { msg_id, tag_hex, ...box }, 'post', mailboxPayloadDigest(msg_id, tag_hex, box));
    } finally {
      key.seed.fill(0);
      ephem?.fill(0);
      msgKey?.fill(0);
    }
  }

  async function directMessages(knownPersonas, peerHashes = []) {
    const personaList = knownPersonas === undefined ? await personas() : knownPersonas;
    const authors = new Map(personaList.map(persona => [persona.persona_pk_hash, persona]));
    const ownActive = personaList.filter(persona => persona.own && persona.active_in_epoch);
    if (!ownActive.length) return [];

    const threadsByPeer = new Map();
    const ensureThread = (ownPersona, peer) => {
      const id = 'direct:' + peer.persona_pk_hash;
      let thread = threadsByPeer.get(id);
      if (!thread) {
        thread = { id, kind: ConversationKind.Direct, ownPersona, peer, messages: [], peerIntroKeys: null };
        threadsByPeer.set(id, thread);
      }
      return thread;
    };

    for (const me of ownActive) {
      const meKey = ownPersonaKey(me);
      const meKemPriv = personaKemSecretKey(meKey.seed);
      try {
        const incomingTag = dmInboxTag(D, epoch, me.persona_pk_hash);
        const incomingRows = await mailbox(incomingTag);
        const discoveredPeers = new Set(peerHashes.filter(hash => isHex(hash, 32) && hash !== me.persona_pk_hash));
        for (const row of incomingRows) {
          if (!isHex(row.msg_id, 16) || !isValidKemPub(row.ephem_pub)) continue;
          const aad = mailboxAad(D, epoch, row.msg_id, incomingTag, row.ephem_pub);
          let msgKey;
          try {
            msgKey = deriveBoxKey(meKemPriv, row.ephem_pub, aad);
            const payload = await decryptPadded(msgKey, row, paddedSizes.mailbox, aad);
            const verified = verifyDirectMessage(D, epoch, me.persona_pk_hash, row, payload, authors);
            if (verified.state !== MessageVerificationState.Verified) continue;
            const peer = authors.get(verified.message.sender.persona_pk_hash);
            if (!peer) continue;
            discoveredPeers.add(peer.persona_pk_hash);
            const thread = ensureThread(me, peer);
            thread.messages.push({ ...verified.message, own: false });
            thread.peerIntroKeys = {
              intro_kem_pub: verified.message.intro_kem_pub,
              intro_sig_pub: verified.message.intro_sig_pub,
            };
          } catch {
            // Drop undecryptable or forged incoming DMs fail-closed.
          } finally {
            msgKey?.fill(0);
          }
        }

        for (const peerHash of discoveredPeers) {
          const peer = authors.get(peerHash);
          if (!peer || !peer.active_in_epoch || peer.own) continue;
          const peerTag = dmInboxTag(D, epoch, peerHash);
          const peerKemPub = personaKemPublicKey(peer.persona_pk);
          const peerRows = await mailbox(peerTag);
          for (const row of peerRows) {
            if (!isHex(row.msg_id, 16) || !isValidKemPub(row.ephem_pub)) continue;
            const ephem = deriveDmEphemeral(meKey.seed, D, epoch, peerHash, row.msg_id);
            let msgKey;
            try {
              if (hex(x25519.getPublicKey(ephem)) !== row.ephem_pub) continue;
              const aad = mailboxAad(D, epoch, row.msg_id, peerTag, row.ephem_pub);
              msgKey = deriveBoxKey(ephem, peerKemPub, aad);
              const payload = await decryptPadded(msgKey, row, paddedSizes.mailbox, aad);
              const verified = verifyDirectMessage(D, epoch, peerHash, row, payload, authors);
              if (verified.state !== MessageVerificationState.Verified) continue;
              const thread = ensureThread(me, peer);
              thread.messages.push({ ...verified.message, own: true });
            } catch {
              // Ignore malformed rows.
            } finally {
              ephem.fill(0);
              msgKey?.fill(0);
            }
          }
        }
      } finally {
        meKey.seed.fill(0);
        meKemPriv.fill(0);
      }
    }

    return [...threadsByPeer.values()]
      .filter(thread => thread.messages.length > 0)
      .map(thread => {
        thread.messages.sort((left, right) => left.created_at - right.created_at || left.msg_id.localeCompare(right.msg_id));
        const intro = thread.peerIntroKeys ? directIntroduction(thread.ownPersona, thread.peer, thread.peerIntroKeys) : null;
        return {
          id: thread.id,
          kind: ConversationKind.Direct,
          ownPersona: thread.ownPersona,
          peer: {
            handle: thread.peer.handle,
            status: thread.peer.status,
            persona_pk: thread.peer.persona_pk,
            persona_pk_hash: thread.peer.persona_pk_hash,
            active_in_epoch: thread.peer.active_in_epoch,
            own: thread.peer.own,
          },
          messages: thread.messages,
          intro,
        };
      })
      .sort((left, right) => (right.messages.at(-1)?.created_at ?? 0) - (left.messages.at(-1)?.created_at ?? 0));
  }

  // --- Device-local encrypted contacts & ignored threads vault ---

  async function withVaultCrypto(fn) {
    const identity = directoryIdentity(entropy, D);
    const keyBytes = derive(entropy, ['proxeny-local-contacts-v1', D], 32);
    try {
      const storageKey = contactsVaultStorageKey(D, identity.auth_pubkey);
      const aad = canonical(['proxeny-local-contacts-v1', D, identity.auth_pubkey]);
      return await fn({ keyBytes, storageKey, aad });
    } finally {
      identity.seed.fill(0);
      keyBytes.fill(0);
    }
  }

  async function loadLocalVault(storage = globalThis.localStorage) {
    if (!storage) return { contacts: [], ignored: [] };
    return withVaultCrypto(async ({ keyBytes, storageKey, aad }) => {
      const raw = storage.getItem(storageKey);
      if (!raw) return { contacts: [], ignored: [] };
      try {
        const parsed = JSON.parse(raw);
        const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
        const plain = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: unhex(parsed.iv_hex, 12), additionalData: aad },
          key,
          unhex(parsed.ciphertext_hex, parsed.ciphertext_hex.length / 2),
        );
        return parseContactsVault(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain)));
      } catch {
        return { contacts: [], ignored: [] };
      }
    });
  }

  async function saveLocalVault(vault, storage = globalThis.localStorage) {
    if (!storage) return;
    const clean = parseContactsVault(vault);
    await withVaultCrypto(async ({ keyBytes, storageKey, aad }) => {
      const iv = randomBytes(12);
      const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
      const ciphertext = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: aad },
        key,
        canonical(clean),
      );
      storage.setItem(storageKey, JSON.stringify({
        iv_hex: hex(iv),
        ciphertext_hex: hex(new Uint8Array(ciphertext)),
      }));
    });
  }

  // --- Anonymous 1-member-1-vote polls ---

  async function createPoll(question, options) {
    requireValue(isValidPollDefinition(question, options), 'Enter a question and 2 to 10 options');
    const poll_id = hex(randomBytes(16));
    const box = await withBoardKey(key =>
      encryptPadded(key, { poll_id, question, options }, paddedSizes.poll, domainTag('proxeny-poll-v1', poll_id)),
    );
    return submitRateLimited(
      '/polls',
      { poll_id, option_count: options.length, ...box },
      'poll_create',
      ciphertextDigest(box, paddedSizes.poll),
    );
  }

  async function polls() {
    const rows = await readCoordinator(epochPrefix + 'polls');
    return withBoardKey(async key => {
      const results = [];
      for (const { poll_id, option_count, tallies, total_votes, ...row } of rows) {
        try {
          const value = await decryptPadded(key, row, paddedSizes.poll, domainTag('proxeny-poll-v1', poll_id));
          if (value.poll_id === poll_id && isValidPollDefinition(value.question, value.options) && value.options.length === option_count) {
            results.push({ ...value, tallies, total_votes });
          }
        } catch {
          // Ignore undecryptable rows.
        }
      }
      return results;
    });
  }

  async function vote(poll_id, option_index) {
    const { pollScope, voteMessage } = await import('./zk.mjs');
    return submitWithProof(
      '/polls/vote',
      { poll_id, option_index },
      voteMessage(D, epoch, poll_id, option_index),
      pollScope(D, epoch, poll_id),
      await membership(),
    );
  }

  return {
    personas,
    moderators,
    modHide,
    modMutePersona,
    myPersona,
    claimPersona,
    activatePersona,
    burnPersona,
    threadTag,
    commentCounts,
    comments,
    postComment,
    editComment,
    deleteComment,
    postBoard,
    editBoard,
    deleteBoard,
    board,
    respond,
    responses,
    introduction,
    directIntroduction,
    deposit,
    reveal,
    sendIntroMessage,
    introMessages,
    sendDirectMessage,
    directMessages,
    loadLocalVault,
    saveLocalVault,
    createPoll,
    polls,
    vote,
    mailbox,
    status: ({ hid }) => readCoordinator(epochPrefix + 'intros/' + hid),
    accept: (intro, status) => signIntroAction(intro, 'accept', acceptValue(D, epoch, intro.hid, intro.role, status)),
    ack: intro => signIntroAction(intro, 'ack', ackValue(D, epoch, intro.hid, intro.role)),
  };
}
