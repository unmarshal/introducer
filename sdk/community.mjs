import { x25519 } from '@noble/curves/ed25519.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import {
  base64, canonical, derive, digest, directoryIdentity, hashValue, hex,
  HYBRID_KEM_CIPHERTEXT_BYTES, HYBRID_KEM_PUBLIC_KEY_BYTES,
  isHex, isValidHybridKemCiphertext, isValidHybridKemPub, publicKey, randomBytes,
  requireValue, signValue, unbase64, unhex, validDeployment, validEpoch, validPublicKey,
} from './crypto.mjs';
import {
  MAX_PERSONA_SLOTS, normalizeHandle, rollHandle, derivePersonaKey, derivePersonaDmKem,
  deriveHandleHash, derivePersonaLogKey, personaClaimAad, personaClaimSigValue,
  personaActivateSigValue, personaBurnSigValue, parsePersonaRecord, modHideSigValue,
  modMuteSigValue, modUnmuteSigValue, ResponseAttributionState, responsePersonaSigValue,
  verifyResponsePersona,
} from './persona.mjs';
import {
  ConversationKind, MessageVerificationState, mailboxPayloadDigest, mailboxAad,
  responsePayloadDigest, responseDeleteSigValue, mailboxDeleteSigValue,
  deriveResponseDeleteSeed, deriveIntroMessageDeleteSeed, deriveDmDeleteSeed,
  deriveDmKemRand, deriveIntroMsgKemRand,
  introChatTag, introMessageSigValue, deriveIntroMessageKey,
  dmInboxTag, dmPairId, dmMessageSigValue, personaKemPublicKey, personaKemSecretKey,
  deriveDmEphemeral, verifyIntroMessage, verifyDirectMessage,
  contactsVaultStorageKey, emptyContactsVault, parseContactsVault,
} from './messages.mjs';
import { api, apiConditional, checkMembership, coordinatorEndpoint } from './member.mjs';
import { jobCategoryForKind, parseJobPayload } from './jobs.mjs';
import { ackValue, acceptValue, depositValue, packageHash, paddedSizes, MAX_POST_REVISIONS,
  deriveThreadTag, editPubkeyHash, commentEditKeyPair, commentPayload, parseCommentPayload, commentPayloadDigest,
  commentPersonaSigValue, commentEditSigValue, commentDeleteSigValue,
  boardEditSigValue, boardDeleteSigValue, boardPersonaV2SigValue, boardPersonaV2PayloadDigest, boardAnonV2PayloadDigest } from './community-format.mjs';

export { deriveThreadTag, editPubkeyHash, commentEditKeyPair, commentPayload, parseCommentPayload } from './community-format.mjs';

export function deriveReadToken(deploymentId, epoch, boardKey) {
  requireValue(validDeployment(deploymentId), 'Invalid deployment ID');
  requireValue(validEpoch(epoch), 'Invalid epoch');
  requireValue(isHex(boardKey, 32), 'Invalid board key');
  return hashValue(['proxeny-read-v1', deploymentId, String(epoch), boardKey]);
}

export function deriveReadTokenHash(deploymentId, epoch, boardKey) {
  return digest(unhex(deriveReadToken(deploymentId, epoch, boardKey), 32));
}

// --- Fixed-size padded AES-256-GCM & hybrid PQ (X-Wing) / legacy X25519 sealing ---

const KemMode = Object.freeze({
  HybridXWing: 'xwing',
  LegacyX25519: 'x25519',
});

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

const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

export async function decryptPadded(secretOrKey, envelope, sizeOrSizes, aad) {
  const allowedSizes = Array.isArray(sizeOrSizes) ? sizeOrSizes : [sizeOrSizes];
  requireValue(typeof envelope?.ciphertext_hex === 'string' && envelope.ciphertext_hex.length >= 32,
    'Invalid encrypted package ciphertext');
  const byteLength = envelope.ciphertext_hex.length / 2;
  const matchedSize = allowedSizes.find(size => byteLength === size + 16);
  requireValue(matchedSize !== undefined, 'Invalid encrypted package size');

  const key = secretOrKey instanceof Uint8Array
    ? await crypto.subtle.importKey('raw', secretOrKey, 'AES-GCM', false, ['decrypt'])
    : secretOrKey;
  const padded = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: unhex(envelope.iv_hex, 12), additionalData: canonical(aad) },
    key,
    unhex(envelope.ciphertext_hex, matchedSize + 16),
  );

  const length = new DataView(padded).getUint32(0);
  requireValue(length <= matchedSize - 4, 'Invalid encrypted package length');
  return JSON.parse(utf8Decoder.decode(new Uint8Array(padded, 4, length)));
}

function resolveKemMode(ephemPub) {
  if (isValidHybridKemCiphertext(ephemPub)) return KemMode.HybridXWing;
  if (isValidKemPub(ephemPub)) return KemMode.LegacyX25519;
  return null;
}

function deriveBoxKey(secret, peerPublicHex, aad) {
  const shared = x25519.getSharedSecret(secret, unhex(peerPublicHex, 32));
  try {
    return derive(shared, aad, 32);
  } finally {
    shared.fill(0);
  }
}

function encapsulateShared(peerPqKemPubB64, msgRand) {
  const recipientPub = unbase64(peerPqKemPubB64, HYBRID_KEM_PUBLIC_KEY_BYTES);
  const { cipherText, sharedSecret } = msgRand === undefined
    ? ml_kem768_x25519.encapsulate(recipientPub)
    : ml_kem768_x25519.encapsulate(recipientPub, msgRand);
  return {
    ephem_pub: hex(cipherText),
    sharedSecret,
  };
}

function decapsulateShared(secretKey, cipherTextHex) {
  return ml_kem768_x25519.decapsulate(unhex(cipherTextHex, HYBRID_KEM_CIPHERTEXT_BYTES), secretKey);
}

async function decapsulateBox(secretKey, envelope, sizeOrSizes, context) {
  const aad = [...context, envelope.ephem_pub];
  const shared = decapsulateShared(secretKey, envelope.ephem_pub);
  let key;
  try {
    key = derive(shared, aad, 32);
    return await decryptPadded(key, envelope, sizeOrSizes, aad);
  } finally {
    shared.fill(0);
    key?.fill(0);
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

async function openBox(recipientSecret, envelope, sizeOrSizes, context) {
  const aad = [...context, envelope.ephem_pub];
  const key = deriveBoxKey(recipientSecret, envelope.ephem_pub, aad);
  try {
    return await decryptPadded(key, envelope, sizeOrSizes, aad);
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

function deriveHybridKemKeys(entropy, D, epoch, purpose, postId, ...role) {
  const seed = derive(entropy, [D, purpose + '-xwing', 1, epoch, postId, ...role], 32);
  const { publicKey: kemPk, secretKey } = ml_kem768_x25519.keygen(seed);
  return {
    seed,
    secretKey,
    kemPub: base64(kemPk),
  };
}

function zeroizeKeys(keys) {
  keys?.kem?.fill(0);
  keys?.sig?.fill(0);
}

function zeroizeHybridKeys(keys) {
  keys?.seed?.fill(0);
  keys?.secretKey?.fill(0);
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
  archiveKeys,
  membership = () => checkMembership(config, manifest, entropy, epoch, null, fetcher),
} = {}) {
  const { D } = manifest;
  const epochKeyMap = new Map();
  if (isHex(boardKey, 32)) epochKeyMap.set(epoch, boardKey);
  if (archiveKeys instanceof Map) {
    for (const [k, v] of archiveKeys.entries()) {
      const num = Number(k);
      if (validEpoch(num) && num < epoch && isHex(v, 32)) epochKeyMap.set(num, v);
    }
  } else if (archiveKeys && typeof archiveKeys === 'object') {
    for (const [k, v] of Object.entries(archiveKeys)) {
      if (!/^[1-9]\d*$/u.test(k)) continue;
      const num = Number(k);
      if (validEpoch(num) && num < epoch && isHex(v, 32)) epochKeyMap.set(num, v);
    }
  }
  const readEpochs = [...epochKeyMap.keys()].sort((a, b) => b - a);
  const epochPrefix = '/epochs/' + epoch + '/';
  const callCoordinator = (route, body) => api(coordinatorEndpoint(config.coordinatorUrl, route), '', body, fetcher);
  const readTokenCache = new Map();
  const readHeadersFor = targetEpoch => {
    let token = readTokenCache.get(targetEpoch);
    if (!token) {
      const key = epochKeyMap.get(targetEpoch);
      requireValue(isHex(key, 32), 'The epoch board key is unavailable');
      token = deriveReadToken(D, targetEpoch, key);
      readTokenCache.set(targetEpoch, token);
    }
    return { 'X-Proxeny-Read-Token': token };
  };
  const httpCache = new Map();
  async function readConditionalUrl(url, headers) {
    const cached = httpCache.get(url);
    const result = await apiConditional(url, '', fetcher, headers, cached?.etag ?? undefined);
    if (result.notModified && cached) return cached.data;
    if (result.etag) httpCache.set(url, { etag: result.etag, data: result.data });
    else httpCache.delete(url);
    return result.data;
  }
  const readEpochCoordinator = (targetEpoch, suffix) => readConditionalUrl(
    coordinatorEndpoint(config.coordinatorUrl, '/epochs/' + targetEpoch + '/' + suffix),
    readHeadersFor(targetEpoch),
  );
  const readCoordinator = route => readConditionalUrl(
    coordinatorEndpoint(config.coordinatorUrl, route),
    readHeadersFor(epoch),
  );
  const domainTagFor = (targetEpoch, tag, ...values) => [tag, D, String(targetEpoch), ...values];
  const domainTag = (tag, ...values) => domainTagFor(epoch, tag, ...values);

  const requestKeysFor = (targetEpoch, postId) => deriveRoleKeys(entropy, D, targetEpoch, 'request', postId);
  const requestKeys = postId => requestKeysFor(epoch, postId);
  const introKeysForEpoch = (targetEpoch, postId, role) => deriveRoleKeys(entropy, D, targetEpoch, 'intro', postId, role);
  const introKeys = (postId, role) => introKeysForEpoch(epoch, postId, role);
  const introContextFor = (targetEpoch, hid, role) => domainTagFor(targetEpoch, 'proxeny-contact-v1', hid, role);
  const usedSlots = new Map();

  // Instance-scoped decrypt key & verified-ciphertext caches (wiped automatically on lock).
  const epochDecryptKeys = new Map();
  let personaDecryptKeyPromise;
  const personaRecordCache = new Map();
  const ownedPersonaGenerations = new Map();
  const postRecordCache = new Map();
  const commentRecordCache = new Map();
  const responseTrialCache = new Map();
  const dmDecryptCache = new Map();
  const pollRecordCache = new Map();

  function epochDecryptKey(targetEpoch) {
    let promise = epochDecryptKeys.get(targetEpoch);
    if (promise) return promise;
    const hexKey = epochKeyMap.get(targetEpoch);
    requireValue(hexKey, 'The epoch board key is unavailable');
    const keyBytes = unhex(hexKey, 32);
    promise = crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']).finally(() => keyBytes.fill(0));
    epochDecryptKeys.set(targetEpoch, promise);
    return promise;
  }

  function personaDecryptKey() {
    if (personaDecryptKeyPromise) return personaDecryptKeyPromise;
    const keyBytes = derivePersonaLogKey(D, handleSalt);
    personaDecryptKeyPromise = crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt'])
      .finally(() => keyBytes.fill(0));
    return personaDecryptKeyPromise;
  }

  async function withEpochBoardKey(targetEpoch, action) {
    const hexKey = epochKeyMap.get(targetEpoch);
    requireValue(hexKey, 'The epoch board key is unavailable');
    const keyBytes = unhex(hexKey, 32);
    try {
      return await action(keyBytes);
    } finally {
      keyBytes.fill(0);
    }
  }
  const withBoardKey = action => withEpochBoardKey(epoch, action);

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

  async function personas(targetEpoch = epoch) {
    if (handleSalt === undefined) return [];
    const [key, rows] = await Promise.all([
      personaDecryptKey(),
      readEpochCoordinator(targetEpoch, 'personas'),
    ]);
    const claimed = new Set(rows.map(row => row.persona_pk_hash));
    // Every generation requires a permanent claim row, so the log length bounds discovery.
    // Cache owned generation -> hash mappings because they depend only on (entropy, D).
    for (let generation = 0; generation <= rows.length; generation++) {
      let hash = ownedPersonaGenerations.get(generation);
      if (hash === undefined) {
        const derived = derivePersonaKey(entropy, D, generation);
        hash = derived.persona_pk_hash;
        derived.seed.fill(0);
        ownedPersonaGenerations.set(generation, hash);
      }
      if (!claimed.has(hash)) break;
    }
    const owned = new Map();
    for (const [generation, hash] of ownedPersonaGenerations.entries()) owned.set(hash, generation);

    const result = [];
    for (const row of rows) {
      const cacheKey = `${row.persona_pk_hash}:${row.handle_hash}:${row.iv_hex}:${row.ciphertext_hex}`;
      let base = personaRecordCache.get(cacheKey);
      if (base === undefined) {
        try {
          const payload = await decryptPadded(key, row, [paddedSizes.persona, paddedSizes.personaPq],
            personaClaimAad(D, row.persona_pk_hash, row.handle_hash));
          const parsed = parsePersonaRecord(D, handleSalt, row, payload);
          base = {
            persona_pk_hash: parsed.persona_pk_hash,
            handle_hash: row.handle_hash,
            persona_pk: parsed.persona_pk,
            handle: parsed.handle,
            ...(parsed.dm_pq_kem_pub === undefined ? {} : { dm_pq_kem_pub: parsed.dm_pq_kem_pub }),
          };
          personaRecordCache.set(cacheKey, base);
        } catch {
          personaRecordCache.set(cacheKey, null);
          base = null;
        }
      }
      if (!base) continue;
      if (!['active', 'muted', 'burned'].includes(row.status)) continue;
      const generation = owned.get(base.persona_pk_hash);
      result.push({
        ...base,
        status: row.status,
        active_in_epoch: Boolean(row.active_in_epoch),
        created_at: row.created_at,
        own: generation !== undefined,
        generation,
      });
    }
    return result;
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
    const dmKem = derivePersonaDmKem(entropy, D, next.generation);
    let logKey;
    try {
      logKey = derivePersonaLogKey(D, handleSalt);
      const handle_hash = deriveHandleHash(D, handleSalt, normalized);
      const box = await encryptPadded(
        logKey,
        { handle: normalized, persona_pk: key.persona_pk, dm_pq_kem_pub: dmKem.dm_pq_kem_pub },
        paddedSizes.personaPq,
        personaClaimAad(D, key.persona_pk_hash, handle_hash),
      );
      const ciphertextHash = ciphertextDigest(box, paddedSizes.personaPq);
      const persona_sig = signValue(key.seed,
        personaClaimSigValue(D, epoch, key.persona_pk, handle_hash, ciphertextHash));
      await submitPersona('/personas/claim', { persona_pk: key.persona_pk, handle_hash, ...box, persona_sig },
        personaClaimMessage(D, epoch, key.persona_pk_hash, handle_hash, ciphertextHash), slot);
      return {
        ...next,
        handle: normalized,
        status: 'active',
        active_in_epoch: true,
        dm_pq_kem_pub: dmKem.dm_pq_kem_pub,
      };
    } finally {
      key.seed.fill(0);
      dmKem.secretKey.fill(0);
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
      const url = config.directoryUrl.replace(/\/+$/u, '') + '/api/directory/moderators';
      const result = await readConditionalUrl(url, {});
      requireValue(Array.isArray(result.moderators), 'Invalid moderators');
      requireValue(result.moderators.every(hash => isHex(hash, 32)), 'Invalid moderator hash');
      return result.moderators;
    } catch (error) {
      if (error.status === 404) return [];
      throw error;
    }
  }

  async function modHide(persona, { objectType, objectId, objectEpoch = epoch }) {
    requireValue(config.directoryUrl, 'Community server is not configured');
    requireValue(validEpoch(objectEpoch) && objectEpoch <= epoch, 'Invalid moderation epoch');
    const key = ownPersonaKey(persona);
    try {
      const timestamp = Math.floor(Date.now() / 1000);
      const nonce = hex(randomBytes(16));
      const signature = signValue(key.seed, modHideSigValue(D, objectEpoch, objectType, objectId, timestamp, nonce));
      return await api(config.directoryUrl, '/api/mod/hide', {
        epoch: objectEpoch, object_type: objectType, object_id: objectId, persona_pk: key.persona_pk, timestamp, nonce, signature,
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

  async function modUnmutePersona(persona, targetPersonaPkHash) {
    requireValue(config.directoryUrl, 'Community server is not configured');
    const key = ownPersonaKey(persona);
    try {
      const timestamp = Math.floor(Date.now() / 1000);
      const nonce = hex(randomBytes(16));
      const signature = signValue(key.seed, modUnmuteSigValue(D, epoch, targetPersonaPkHash, timestamp, nonce));
      return await api(config.directoryUrl, '/api/mod/unmute-persona', {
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

  async function postBoard({ category, title, body, attribution, job }) {
    const parsedJob = job === undefined ? undefined : parseJobPayload(job);
    const effectiveCategory = parsedJob ? jobCategoryForKind(parsedJob.kind) : category;
    if (!parsedJob) {
      requireValue(config.categories.includes(effectiveCategory), 'Enter a category, title and post');
    }
    requireValue(isNonEmptyText(title) && isNonEmptyText(body), 'Enter a category, title and post');

    const persona = await resolveAttribution(attribution);
    const post_id = hex(randomBytes(16));
    const reqKeys = requestKeys(post_id);
    const intro = introKeys(post_id, 'requester');
    const reqPq = deriveHybridKemKeys(entropy, D, epoch, 'request', post_id);
    const introPq = deriveHybridKemKeys(entropy, D, epoch, 'intro', post_id, 'requester');
    let payload;
    let edit_pubkey_hash;
    try {
      payload = {
        ...(persona ? { persona_pk: persona.persona_pk } : {}),
        ...(parsedJob ? { job: parsedJob } : {}),
        category: effectiveCategory,
        title,
        body,
        request_kem_pub: reqKeys.kemPub,
        request_sig_pub: reqKeys.sigPub,
        req_intro_kem_pub: intro.kemPub,
        req_intro_sig_pub: intro.sigPub,
        request_pq_kem_pub: reqPq.kemPub,
        req_intro_pq_kem_pub: introPq.kemPub,
      };
      edit_pubkey_hash = editPubkeyHash(reqKeys.sigPub);
    } finally {
      zeroizeKeys(reqKeys);
      zeroizeKeys(intro);
      zeroizeHybridKeys(reqPq);
      zeroizeHybridKeys(introPq);
    }

    const box = await withBoardKey(key =>
      encryptPadded(key, payload, paddedSizes.boardPq, domainTag('proxeny-board-v1', post_id)),
    );
    const ciphertextHash = ciphertextDigest(box, paddedSizes.boardPq);
    if (!persona) return submitRateLimited('/board/posts', { post_id, ...box, edit_pubkey_hash },
      'request', boardAnonV2PayloadDigest(post_id, edit_pubkey_hash, ciphertextHash));
    const key = ownPersonaKey(persona);
    try {
      const persona_sig = signValue(key.seed, boardPersonaV2SigValue(D, epoch, post_id, edit_pubkey_hash, ciphertextHash));
      return await submitRateLimited('/board/posts', { post_id, ...box, edit_pubkey_hash, persona_pk: key.persona_pk, persona_sig },
        'request', boardPersonaV2PayloadDigest(post_id, key.persona_pk_hash, edit_pubkey_hash, ciphertextHash));
    } finally {
      key.seed.fill(0);
    }
  }

  async function board(knownPersonas) {
    const [personaList, epochBatches] = await Promise.all([
      knownPersonas === undefined ? personas() : Promise.resolve(knownPersonas),
      Promise.all(readEpochs.map(async targetEpoch => {
        const [rows, key] = await Promise.all([
          readEpochCoordinator(targetEpoch, 'board'),
          epochDecryptKey(targetEpoch),
        ]);
        return { targetEpoch, rows, key };
      })),
    ]);
    const authors = new Map(personaList.map(persona => [persona.persona_pk_hash, persona]));
    const perEpoch = await Promise.all(epochBatches.map(async ({ targetEpoch, rows, key }) => {
      const posts = [];
      for (const row of rows) {
        try {
          const { post_id, created_at } = row;
          const revision = row.revision ?? 0;
          const cacheKey = `${targetEpoch}:${post_id}:${revision}:${row.iv_hex}:${row.ciphertext_hex}`;
          let cached = postRecordCache.get(cacheKey);
          if (cached === undefined) {
            const post = await decryptPadded(
              key,
              row,
              [paddedSizes.board, paddedSizes.boardPq],
              domainTagFor(targetEpoch, 'proxeny-board-v1', post_id),
            );
            let parsedJob;
            if (post.job !== undefined) {
              try {
                parsedJob = parseJobPayload(post.job);
              } catch {
                postRecordCache.set(cacheKey, null);
                continue;
              }
            }
            const hasPqPair = post.request_pq_kem_pub !== undefined || post.req_intro_pq_kem_pub !== undefined;
            const validPq = !hasPqPair
              || (isValidHybridKemPub(post.request_pq_kem_pub) && isValidHybridKemPub(post.req_intro_pq_kem_pub));
            const validPost = isNonEmptyText(post.category)
              && isNonEmptyText(post.title)
              && isNonEmptyText(post.body)
              && isValidKemPub(post.request_kem_pub)
              && isValidKemPub(post.req_intro_kem_pub)
              && validPublicKey(post.request_sig_pub)
              && validPublicKey(post.req_intro_sig_pub)
              && validPq;
            if (!validPost) {
              postRecordCache.set(cacheKey, null);
              continue;
            }
            const validatedPost = parsedJob ? { ...post, job: parsedJob } : post;
            const reqKeys = requestKeysFor(targetEpoch, post_id);
            const reqSigPubHash = editPubkeyHash(reqKeys.sigPub);
            let own = reqKeys.kemPub === validatedPost.request_kem_pub && reqKeys.sigPub === validatedPost.request_sig_pub;
            zeroizeKeys(reqKeys);
            if (own) {
              const intro = introKeysForEpoch(targetEpoch, post_id, 'requester');
              own = intro.kemPub === validatedPost.req_intro_kem_pub && intro.sigPub === validatedPost.req_intro_sig_pub;
              zeroizeKeys(intro);
            }
            if (own && hasPqPair) {
              const reqPq = deriveHybridKemKeys(entropy, D, targetEpoch, 'request', post_id);
              const introPq = deriveHybridKemKeys(entropy, D, targetEpoch, 'intro', post_id, 'requester');
              own = reqPq.kemPub === validatedPost.request_pq_kem_pub
                && introPq.kemPub === validatedPost.req_intro_pq_kem_pub;
              zeroizeHybridKeys(reqPq);
              zeroizeHybridKeys(introPq);
            }
            cached = { post: validatedPost, own, reqSigPubHash };
            postRecordCache.set(cacheKey, cached);
          }
          if (!cached) continue;
          const { post, own, reqSigPubHash } = cached;

          let author = null;
          if (row.persona_pk_hash != null) {
            if (!validPublicKey(post.persona_pk)) continue;
            if (digest(unhex(post.persona_pk, 32)) !== row.persona_pk_hash) continue;
            const persona = authors.get(row.persona_pk_hash);
            if (!persona) continue;
            author = { handle: persona.handle, status: persona.status,
              persona_pk_hash: persona.persona_pk_hash, own: persona.own };
          }
          const active = targetEpoch === epoch;
          const canEditKey = row.edit_pubkey_hash === reqSigPubHash;
          posts.push({ ...post, post_id, epoch: targetEpoch, archived: !active, created_at, own, author,
            revision, updated_at: row.updated_at ?? null,
            editable: active && own && canEditKey && revision < MAX_POST_REVISIONS && (!author || author.status === 'active'),
            deletable: active && own && canEditKey });
        } catch {
          // Ignore undecryptable rows.
        }
      }
      return posts;
    }));
    return perEpoch.flat();
  }

  async function editBoard(post, { category, title, body, job }) {
    const nextJob = job !== undefined
      ? parseJobPayload(job)
      : post.job !== undefined
        ? parseJobPayload(post.job)
        : undefined;
    const effectiveCategory = nextJob ? jobCategoryForKind(nextJob.kind) : category;
    if (!nextJob) {
      requireValue(config.categories.includes(effectiveCategory), 'Enter a category, title and post');
    }
    requireValue(isNonEmptyText(title) && isNonEmptyText(body), 'Enter a category, title and post');
    requireValue(post.own && post.editable, 'Post cannot be edited');
    const postEpoch = post.epoch ?? epoch;
    const reqKeys = requestKeys(post.post_id);
    let intro;
    let reqPq;
    let introPq;
    try {
      intro = introKeys(post.post_id, 'requester');
      reqPq = deriveHybridKemKeys(entropy, D, postEpoch, 'request', post.post_id);
      introPq = deriveHybridKemKeys(entropy, D, postEpoch, 'intro', post.post_id, 'requester');
      // Keep the original attribution and deterministic keys: existing responses and intros remain usable.
      const payload = {
        ...(post.persona_pk ? { persona_pk: post.persona_pk } : {}),
        ...(nextJob ? { job: nextJob } : {}),
        category: effectiveCategory, title, body,
        request_kem_pub: reqKeys.kemPub, request_sig_pub: reqKeys.sigPub,
        req_intro_kem_pub: intro.kemPub, req_intro_sig_pub: intro.sigPub,
        ...(isValidHybridKemPub(post.request_pq_kem_pub)
          ? { request_pq_kem_pub: reqPq.kemPub, req_intro_pq_kem_pub: introPq.kemPub }
          : {}),
      };
      const paddedSize = isValidHybridKemPub(post.request_pq_kem_pub) ? paddedSizes.boardPq : paddedSizes.board;
      const box = await withBoardKey(key =>
        encryptPadded(key, payload, paddedSize, domainTag('proxeny-board-v1', post.post_id)));
      const revision = (post.revision ?? 0) + 1;
      const edit_sig = signValue(reqKeys.sig,
        boardEditSigValue(D, epoch, post.post_id, revision, ciphertextDigest(box, paddedSize)));
      return await callCoordinator('/board/posts/edit', {
        epoch, post_id: post.post_id, revision, ...box, edit_pubkey: reqKeys.sigPub, edit_sig,
      });
    } finally {
      zeroizeKeys(reqKeys);
      zeroizeKeys(intro);
      zeroizeHybridKeys(reqPq);
      zeroizeHybridKeys(introPq);
    }
  }

  async function deleteBoard(post) {
    const reqKeys = requestKeys(post.post_id);
    try {
      const edit_sig = signValue(reqKeys.sig, boardDeleteSigValue(D, epoch, post.post_id));
      return await callCoordinator('/board/posts/delete', {
        epoch, post_id: post.post_id, edit_pubkey: reqKeys.sigPub, edit_sig,
      });
    } finally {
      zeroizeKeys(reqKeys);
    }
  }

  // --- Threaded board comments ---

  const threadTagCache = new Map();
  const threadTagFor = (targetEpoch, postId) => {
    const key = `${targetEpoch}:${postId}`;
    let tag = threadTagCache.get(key);
    if (!tag) {
      tag = deriveThreadTag(epochKeyMap.get(targetEpoch), D, targetEpoch, postId);
      threadTagCache.set(key, tag);
    }
    return tag;
  };
  const threadTag = postId => threadTagFor(epoch, postId);
  async function commentCounts() {
    const maps = await Promise.all(readEpochs.map(targetEpoch => readEpochCoordinator(targetEpoch, 'comment-counts')));
    return Object.assign({}, ...maps);
  }
  function postCommentCount(post, counts) {
    const startEpoch = post?.epoch ?? epoch;
    let total = 0;
    for (const targetEpoch of readEpochs) {
      if (targetEpoch < startEpoch) continue;
      total += counts[threadTagFor(targetEpoch, post.post_id)] ?? 0;
    }
    return total;
  }
  const commentAadFor = (targetEpoch, id, tag) => domainTagFor(targetEpoch, 'board-comment-v1', id, tag);
  const commentAad = (id, tag) => commentAadFor(epoch, id, tag);

  async function comments(post, knownPersonas) {
    const startEpoch = post.epoch ?? epoch;
    const relevantEpochs = [...readEpochs].filter(targetEpoch => targetEpoch >= startEpoch).sort((a, b) => a - b);
    const [personaList, epochBatches] = await Promise.all([
      knownPersonas === undefined ? personas() : Promise.resolve(knownPersonas),
      Promise.all(relevantEpochs.map(async targetEpoch => {
        const tag = threadTagFor(targetEpoch, post.post_id);
        const [rows, key] = await Promise.all([
          readEpochCoordinator(targetEpoch, 'comments?tag=' + tag),
          epochDecryptKey(targetEpoch),
        ]);
        return { targetEpoch, tag, rows, key };
      })),
    ]);
    const authors = new Map(personaList.map(persona => [persona.persona_pk_hash, persona]));
    const result = [];
    for (const { targetEpoch, tag, rows, key } of epochBatches) {
      for (const row of rows) {
        try {
          requireValue(row.thread_tag === tag, 'Comment belongs to another thread');
          const revision = row.revision ?? 0;
          const cacheKey = `${targetEpoch}:${row.comment_id}:${revision}:${row.iv_hex}:${row.ciphertext_hex}`;
          let cached = commentRecordCache.get(cacheKey);
          if (cached === undefined) {
            const payload = parseCommentPayload(await decryptPadded(key, row, paddedSizes.comment,
              commentAadFor(targetEpoch, row.comment_id, tag)), post.post_id);
            const editKey = commentEditKeyPair(entropy, D, targetEpoch, row.comment_id);
            const editPubHash = editPubkeyHash(editKey.publicKey);
            editKey.seed.fill(0);
            cached = { payload, editPubHash };
            commentRecordCache.set(cacheKey, cached);
          }
          const { payload, editPubHash } = cached;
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
          const own = row.edit_pubkey_hash === editPubHash;
          const personaBlocked = author !== null && author.status !== 'active';
          const active = targetEpoch === epoch;
          result.push({ ...payload, comment_id: row.comment_id, epoch: targetEpoch, archived: !active,
            thread_tag: tag, author, own,
            revision, created_at: row.created_at, updated_at: row.updated_at ?? null,
            editable: active && own && revision < MAX_POST_REVISIONS && !personaBlocked,
            deletable: active && own });
        } catch {
          // Authentication, attribution and post binding must all succeed before rendering.
        }
      }
    }
    return result;
  }

  async function postComment(post, { body, parentId, attribution }) {
    const persona = await resolveAttribution(attribution);
    const payload = commentPayload(post.post_id, body, { parentId, author: persona });
    const comment_id = hex(randomBytes(16));
    const thread_tag = threadTag(post.post_id);
    const editKey = commentEditKeyPair(entropy, D, epoch, comment_id);
    const edit_pubkey_hash = editPubkeyHash(editKey.publicKey);
    editKey.seed.fill(0);
    const box = await withBoardKey(key => encryptPadded(key, payload, paddedSizes.comment,
      commentAad(comment_id, thread_tag)));
    const request = { comment_id, thread_tag, ...box, edit_pubkey_hash };
    if (persona) {
      const key = ownPersonaKey(persona);
      try {
        request.persona_pk = key.persona_pk;
        request.persona_sig = signValue(key.seed, commentPersonaSigValue(D, epoch, comment_id,
          thread_tag, ciphertextDigest(box, paddedSizes.comment), edit_pubkey_hash));
      } finally { key.seed.fill(0); }
    }
    return submitRateLimited('/board/comments', request, 'comment',
      commentPayloadDigest(comment_id, thread_tag, box, edit_pubkey_hash));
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
      return await callCoordinator('/board/comments/edit', {
        epoch, comment_id: comment.comment_id, revision, ...box, edit_pubkey: key.publicKey, edit_sig,
      });
    } finally { key.seed.fill(0); }
  }

  async function deleteComment(comment) {
    const key = commentEditKeyPair(entropy, D, epoch, comment.comment_id);
    try {
      const edit_sig = signValue(key.seed, commentDeleteSigValue(D, epoch, comment.comment_id));
      return await callCoordinator('/board/comments/delete', {
        epoch, comment_id: comment.comment_id, edit_pubkey: key.publicKey, edit_sig,
      });
    } finally { key.seed.fill(0); }
  }

  // --- Responses ---

  async function respond(post, responseText, { attribution } = {}) {
    requireValue(isNonEmptyText(responseText), 'Enter a response');
    const persona = await resolveAttribution(attribution);
    if (persona) {
      requireValue(persona.status === 'active' && persona.active_in_epoch, 'Persona is not active in this epoch');
    }
    const { post_id, request_kem_pub, request_pq_kem_pub } = post;
    const useHybrid = isValidHybridKemPub(request_pq_kem_pub);
    const response_id = hex(randomBytes(16));
    const intro = introKeys(post_id, 'responder');
    const introPq = useHybrid ? deriveHybridKemKeys(entropy, D, epoch, 'intro', post_id, 'responder') : null;
    const payload = {
      post_id,
      response_id,
      text: responseText,
      responder_intro_kem_pub: intro.kemPub,
      responder_intro_sig_pub: intro.sigPub,
      ...(introPq ? { responder_intro_pq_kem_pub: introPq.kemPub } : {}),
    };
    zeroizeKeys(intro);
    zeroizeHybridKeys(introPq);
    if (persona) {
      const key = ownPersonaKey(persona);
      try {
        payload.persona_pk = key.persona_pk;
        payload.persona_sig = signValue(key.seed, responsePersonaSigValue(
          D, epoch, post_id, response_id,
          payload.responder_intro_kem_pub, payload.responder_intro_sig_pub, responseText,
          payload.responder_intro_pq_kem_pub,
        ));
      } finally {
        key.seed.fill(0);
      }
    }

    let ephemeral;
    let shared;
    let boxKey;
    let deleteSeed;
    try {
      let ephem_pub;
      if (useHybrid) {
        const enc = encapsulateShared(request_pq_kem_pub);
        ephem_pub = enc.ephem_pub;
        shared = enc.sharedSecret;
      } else {
        ephemeral = randomBytes(32);
        ephem_pub = hex(x25519.getPublicKey(ephemeral));
        shared = x25519.getSharedSecret(ephemeral, unhex(request_kem_pub, 32));
      }
      const paddedSize = useHybrid ? paddedSizes.responsePq : paddedSizes.response;
      const aad = [...domainTag('proxeny-response-v1', response_id), ephem_pub];
      boxKey = derive(shared, aad, 32);
      deleteSeed = deriveResponseDeleteSeed(shared, D, epoch, response_id);
      const delete_pubkey_hash = editPubkeyHash(publicKey(deleteSeed));
      const encrypted = await encryptPadded(boxKey, payload, paddedSize, aad);
      const box = { ephem_pub, ...encrypted };
      return await submitRateLimited(
        '/responses',
        { response_id, ...box, delete_pubkey_hash },
        'respond',
        responsePayloadDigest(response_id, ciphertextDigest(box, paddedSize), delete_pubkey_hash),
      );
    } finally {
      ephemeral?.fill(0);
      shared?.fill(0);
      boxKey?.fill(0);
      deleteSeed?.fill(0);
    }
  }

  async function deleteResponse(post, response) {
    requireValue(post?.own, 'Only the post author can delete received responses');
    requireValue(response && response.post_id === post.post_id, 'Response belongs to another post');
    const mode = resolveKemMode(response?.ephem_pub);
    requireValue(isHex(response?.response_id, 16) && mode !== null, 'Invalid response reference');
    const postEpoch = post.epoch ?? epoch;
    const targetEpoch = response.epoch ?? epoch;
    let reqKeys;
    let reqPq;
    let shared;
    let deleteSeed;
    try {
      if (mode === KemMode.HybridXWing) {
        reqPq = deriveHybridKemKeys(entropy, D, postEpoch, 'request', post.post_id);
        shared = decapsulateShared(reqPq.secretKey, response.ephem_pub);
      } else {
        reqKeys = requestKeysFor(postEpoch, post.post_id);
        shared = x25519.getSharedSecret(reqKeys.kem, unhex(response.ephem_pub, 32));
      }
      deleteSeed = deriveResponseDeleteSeed(shared, D, targetEpoch, response.response_id);
      const delete_sig = signValue(deleteSeed, responseDeleteSigValue(D, targetEpoch, response.response_id));
      return await callCoordinator('/responses/delete', {
        epoch: targetEpoch,
        response_id: response.response_id,
        delete_pubkey: publicKey(deleteSeed),
        delete_sig,
      });
    } finally {
      zeroizeKeys(reqKeys);
      zeroizeHybridKeys(reqPq);
      shared?.fill(0);
      deleteSeed?.fill(0);
    }
  }

  async function responses(postsOrPromise, knownPersonas) {
    // Always start fetching /responses immediately (in parallel with board/personas)
    // so the coordinator cannot distinguish post authors from non-authors by read-traffic
    // shape, and so callers avoid an extra sequential RTT before trial decryption.
    const [resolvedPosts, rawEpochRows] = await Promise.all([
      Promise.resolve(postsOrPromise),
      Promise.all(readEpochs.map(async targetEpoch => ({
        targetEpoch,
        rows: await readEpochCoordinator(targetEpoch, 'responses'),
      }))),
    ]);
    const ownPostRows = resolvedPosts.filter(post => post.own);
    if (!ownPostRows.length) return [];
    const ownPostsSig = ownPostRows.map(post => `${post.epoch ?? epoch}:${post.post_id}`).sort().join(',');
    let ownPosts;
    const ensureOwnPostKeys = () => {
      ownPosts ??= ownPostRows.map(post => {
        const postEpoch = post.epoch ?? epoch;
        return {
          post,
          postEpoch,
          keys: requestKeysFor(postEpoch, post.post_id),
          pqKeys: isValidHybridKemPub(post.request_pq_kem_pub)
            ? deriveHybridKemKeys(entropy, D, postEpoch, 'request', post.post_id)
            : null,
        };
      });
      return ownPosts;
    };
    const results = [];
    try {
      const epochData = await Promise.all(rawEpochRows.map(async ({ targetEpoch, rows }) => {
        const personaList = targetEpoch === epoch && knownPersonas !== undefined
          ? await Promise.resolve(knownPersonas)
          : await personas(targetEpoch);
        return { targetEpoch, rows, authors: new Map(personaList.map(persona => [persona.persona_pk_hash, persona])) };
      }));
      for (const { targetEpoch, rows, authors } of epochData) {
        for (const row of rows) {
          const mode = resolveKemMode(row.ephem_pub);
          if (mode === null) continue;
          const cacheKey = `${targetEpoch}:${row.response_id}:${row.ephem_pub}:${row.iv_hex}:${row.ciphertext_hex}:${ownPostsSig}`;
          let value = responseTrialCache.get(cacheKey);
          if (value === undefined) {
            value = null;
            for (const { post, postEpoch, keys, pqKeys } of ensureOwnPostKeys()) {
              if (postEpoch > targetEpoch) continue;
              if (mode === KemMode.HybridXWing && !pqKeys) continue;
              try {
                const context = domainTagFor(targetEpoch, 'proxeny-response-v1', row.response_id);
                const candidate = mode === KemMode.HybridXWing
                  ? await decapsulateBox(pqKeys.secretKey, row, [paddedSizes.response, paddedSizes.responsePq], context)
                  : await openBox(keys.kem, row, [paddedSizes.response, paddedSizes.responsePq], context);
                const validPq = candidate.responder_intro_pq_kem_pub === undefined
                  || isValidHybridKemPub(candidate.responder_intro_pq_kem_pub);
                const validReply = candidate.post_id === post.post_id
                  && candidate.response_id === row.response_id
                  && isNonEmptyText(candidate.text)
                  && isValidKemPub(candidate.responder_intro_kem_pub)
                  && validPublicKey(candidate.responder_intro_sig_pub)
                  && validPq;
                if (!validReply) continue;
                value = candidate;
                break;
              } catch {
                // Trial-decrypt against next own post.
              }
            }
            responseTrialCache.set(cacheKey, value);
          }
          if (!value) continue;

          const verified = verifyResponsePersona(D, targetEpoch, value, authors);
          if (verified.state === ResponseAttributionState.Invalid) continue;

          results.push({
            ...value,
            epoch: targetEpoch,
            archived: targetEpoch < epoch,
            author: verified.author,
            created_at: row.created_at,
            ephem_pub: row.ephem_pub,
            deletable: isHex(row.delete_pubkey_hash, 32),
          });
        }
      }
    } finally {
      if (ownPosts) {
        for (const { keys, pqKeys } of ownPosts) {
          zeroizeKeys(keys);
          zeroizeHybridKeys(pqKeys);
        }
      }
    }
    return results;
  }

  // --- Fair double-opt-in introductions & E2EE messaging ---

  const introKeysFor = intro => intro.kind === ConversationKind.Direct
    ? deriveRoleKeys(entropy, D, intro.epoch ?? epoch, 'dm-intro', intro.pair_id, intro.role)
    : introKeysForEpoch(intro.role === 'requester' ? (intro.post_epoch ?? intro.epoch ?? epoch) : (intro.epoch ?? epoch), intro.post_id, intro.role);

  const introPqKeysFor = intro => intro.kind === ConversationKind.Direct
    ? deriveHybridKemKeys(entropy, D, intro.epoch ?? epoch, 'dm-intro', intro.pair_id, intro.role)
    : deriveHybridKemKeys(
      entropy,
      D,
      intro.role === 'requester' ? (intro.post_epoch ?? intro.epoch ?? epoch) : (intro.epoch ?? epoch),
      'intro',
      intro.post_id,
      intro.role,
    );

  function introduction(post, response, responseEpoch) {
    const role = response ? 'requester' : 'responder';
    const { post_id, req_intro_kem_pub, req_intro_sig_pub } = post;
    requireValue(response ? post.own && response.post_id === post_id : !post.own, 'Introduction role does not match this post');

    const postEpoch = post.epoch ?? epoch;
    const introEpoch = response?.epoch ?? responseEpoch ?? epoch;
    const keyEpoch = role === 'requester' ? postEpoch : introEpoch;
    const keys = introKeysForEpoch(keyEpoch, post_id, role);
    const req_sig_pub = req_intro_sig_pub;
    const resp_sig_pub = response?.responder_intro_sig_pub ?? keys.sigPub;
    const respKemPub = response?.responder_intro_kem_pub ?? keys.kemPub;
    zeroizeKeys(keys);

    const hasPq = isValidHybridKemPub(post.req_intro_pq_kem_pub)
      && (response ? isValidHybridKemPub(response.responder_intro_pq_kem_pub) : true);
    let peerPqKemPub;
    let intro_salt;
    if (hasPq) {
      const pqKeys = deriveHybridKemKeys(entropy, D, keyEpoch, 'intro', post_id, role);
      const respPqKemPub = response?.responder_intro_pq_kem_pub ?? pqKeys.kemPub;
      peerPqKemPub = response ? respPqKemPub : post.req_intro_pq_kem_pub;
      zeroizeHybridKeys(pqKeys);
      intro_salt = hashValue(domainTagFor(
        introEpoch, 'intro-context-v2', post_id, req_intro_kem_pub, respKemPub,
        post.req_intro_pq_kem_pub, respPqKemPub,
      ));
    } else {
      intro_salt = hashValue(domainTagFor(introEpoch, 'intro-context-v1', post_id, req_intro_kem_pub, respKemPub));
    }
    const hid = hashValue(domainTagFor(introEpoch, 'intro-hid-v2', intro_salt, req_sig_pub, resp_sig_pub));
    return {
      kind: ConversationKind.PostIntro,
      epoch: introEpoch,
      post_epoch: postEpoch,
      hid,
      intro_salt,
      role,
      post_id,
      req_sig_pub,
      resp_sig_pub,
      peerKemPub: response ? respKemPub : req_intro_kem_pub,
      ...(peerPqKemPub === undefined ? {} : { peerPqKemPub }),
    };
  }

  function directIntroduction(ownPersona, peerPersona, peerIntroKeys, introEpoch = epoch) {
    requireValue(ownPersona?.own && validPublicKey(ownPersona.persona_pk), 'Own persona is required');
    requireValue(peerPersona && validPublicKey(peerPersona.persona_pk), 'Peer persona is required');
    requireValue(isValidKemPub(peerIntroKeys?.intro_kem_pub) && validPublicKey(peerIntroKeys?.intro_sig_pub),
      'Peer must reply once before exchanging contact details');
    const { pairId, first } = dmPairId(D, introEpoch, ownPersona.persona_pk_hash, peerPersona.persona_pk_hash);
    const role = ownPersona.persona_pk_hash === first ? 'requester' : 'responder';
    const ownKeys = deriveRoleKeys(entropy, D, introEpoch, 'dm-intro', pairId, role);
    const reqKemPub = role === 'requester' ? ownKeys.kemPub : peerIntroKeys.intro_kem_pub;
    const req_sig_pub = role === 'requester' ? ownKeys.sigPub : peerIntroKeys.intro_sig_pub;
    const respKemPub = role === 'responder' ? ownKeys.kemPub : peerIntroKeys.intro_kem_pub;
    const resp_sig_pub = role === 'responder' ? ownKeys.sigPub : peerIntroKeys.intro_sig_pub;
    zeroizeKeys(ownKeys);

    const hasPq = isValidHybridKemPub(peerIntroKeys?.intro_pq_kem_pub);
    let peerPqKemPub;
    let intro_salt;
    if (hasPq) {
      const ownPq = deriveHybridKemKeys(entropy, D, introEpoch, 'dm-intro', pairId, role);
      const reqPqKemPub = role === 'requester' ? ownPq.kemPub : peerIntroKeys.intro_pq_kem_pub;
      const respPqKemPub = role === 'responder' ? ownPq.kemPub : peerIntroKeys.intro_pq_kem_pub;
      peerPqKemPub = peerIntroKeys.intro_pq_kem_pub;
      zeroizeHybridKeys(ownPq);
      intro_salt = hashValue(domainTagFor(
        introEpoch, 'intro-context-v2', pairId, reqKemPub, respKemPub, reqPqKemPub, respPqKemPub,
      ));
    } else {
      intro_salt = hashValue(domainTagFor(introEpoch, 'intro-context-v1', pairId, reqKemPub, respKemPub));
    }
    const hid = hashValue(domainTagFor(introEpoch, 'intro-hid-v2', intro_salt, req_sig_pub, resp_sig_pub));
    return {
      kind: ConversationKind.Direct,
      epoch: introEpoch,
      hid,
      intro_salt,
      role,
      pair_id: pairId,
      req_sig_pub,
      resp_sig_pub,
      peerKemPub: peerIntroKeys.intro_kem_pub,
      ...(peerPqKemPub === undefined ? {} : { peerPqKemPub }),
    };
  }

  async function deposit(intro, contact) {
    requireValue(isNonEmptyText(contact), 'Enter the contact details you want to share');
    const introEpoch = intro.epoch ?? epoch;
    const { hid, intro_salt, role, req_sig_pub, resp_sig_pub, peerKemPub, peerPqKemPub } = intro;
    let box;
    if (isValidHybridKemPub(peerPqKemPub)) {
      const enc = encapsulateShared(peerPqKemPub);
      const aad = [...introContextFor(introEpoch, hid, role), enc.ephem_pub];
      let boxKey;
      try {
        boxKey = derive(enc.sharedSecret, aad, 32);
        box = { ephem_pub: enc.ephem_pub, ...(await encryptPadded(boxKey, { contact }, paddedSizes.contact, aad)) };
      } finally {
        enc.sharedSecret.fill(0);
        boxKey?.fill(0);
      }
    } else {
      box = await sealBox(peerKemPub, { contact }, paddedSizes.contact, introContextFor(introEpoch, hid, role));
    }
    const pkg_hash = packageHash(box);

    const keys = introKeysFor(intro);
    const signature = signValue(keys.sig, depositValue(D, introEpoch, hid, role, keys.sigPub, pkg_hash));
    zeroizeKeys(keys);

    const body = { epoch: introEpoch, hid, intro_salt, role, req_sig_pub, resp_sig_pub, pkg_hash, signature, ...box };
    return submitRateLimited('/intros/deposit', body, 'enter', hashValue([hid, pkg_hash]));
  }

  function signIntroAction(intro, action, payload) {
    const introEpoch = intro.epoch ?? epoch;
    const { hid, role } = intro;
    const keys = introKeysFor(intro);
    const signature = signValue(keys.sig, payload);
    zeroizeKeys(keys);
    return callCoordinator('/intros/' + action, { epoch: introEpoch, hid, role, signature });
  }

  async function reveal(intro, status) {
    const introEpoch = intro.epoch ?? epoch;
    const { hid, role } = intro;
    const fromRequester = role === 'responder';
    const pkg = fromRequester ? status.req_package : status.resp_package;
    const expectedHash = fromRequester ? status.req_pkg_hash : status.resp_pkg_hash;
    requireValue(
      status.hid === hid && status.committed === 1 && pkg && packageHash(pkg) === expectedHash,
      'A committed contact package is unavailable',
    );

    const mode = resolveKemMode(pkg.ephem_pub);
    requireValue(mode !== null, 'Invalid contact package ephemeral key');
    const peerRole = fromRequester ? 'requester' : 'responder';
    const context = introContextFor(introEpoch, hid, peerRole);
    let keys;
    let pqKeys;
    try {
      const value = mode === KemMode.HybridXWing
        ? await decapsulateBox((pqKeys = introPqKeysFor(intro)).secretKey, pkg, paddedSizes.contact, context)
        : await openBox((keys = introKeysFor(intro)).kem, pkg, paddedSizes.contact, context);
      requireValue(isNonEmptyText(value.contact), 'Invalid contact package');
      return value.contact;
    } finally {
      zeroizeKeys(keys);
      zeroizeHybridKeys(pqKeys);
    }
  }

  // --- Pairwise E2EE mailbox messages ---

  function mailboxFor(targetEpoch, tag) {
    if (tag !== undefined) requireValue(isHex(tag, 32), 'Invalid mailbox tag');
    return readEpochCoordinator(targetEpoch, 'mailbox' + (tag === undefined ? '' : '?tag=' + tag));
  }
  const mailbox = tag => mailboxFor(epoch, tag);

  async function sendIntroMessage(intro, text) {
    requireValue(isNonEmptyText(text), 'Enter a message');
    const cleanText = text.trim();
    const introEpoch = intro.epoch ?? epoch;
    requireValue(introEpoch === epoch, 'Archived conversations are read-only');
    const tag_hex = introChatTag(D, introEpoch, intro.hid);
    const msg_id = hex(randomBytes(16));
    const useHybrid = isValidHybridKemPub(intro.peerPqKemPub);
    const keys = introKeysFor(intro);
    const pqKeys = useHybrid ? introPqKeysFor(intro) : null;
    let ephem;
    let msgRand;
    let shared;
    let msgKey;
    let deleteSeed;
    try {
      let ephem_pub;
      if (useHybrid) {
        msgRand = deriveIntroMsgKemRand(pqKeys.seed, D, introEpoch, tag_hex, msg_id);
        const enc = encapsulateShared(intro.peerPqKemPub, msgRand);
        ephem_pub = enc.ephem_pub;
        shared = enc.sharedSecret;
      } else {
        ephem = randomBytes(32);
        ephem_pub = hex(x25519.getPublicKey(ephem));
        shared = x25519.getSharedSecret(keys.kem, unhex(intro.peerKemPub, 32));
      }
      const paddedSize = useHybrid ? paddedSizes.mailboxPq : paddedSizes.mailbox;
      msgKey = deriveIntroMessageKey(shared, D, introEpoch, tag_hex, msg_id, ephem_pub);
      deleteSeed = deriveIntroMessageDeleteSeed(shared, D, introEpoch, tag_hex, msg_id, ephem_pub);
      const delete_pubkey_hash = editPubkeyHash(publicKey(deleteSeed));
      const sender_sig = signValue(keys.sig, introMessageSigValue(D, introEpoch, intro.hid, msg_id, intro.role, cleanText));
      const payload = { kind: ConversationKind.PostIntro, hid: intro.hid, msg_id, role: intro.role, text: cleanText, sender_sig };
      const aad = mailboxAad(D, introEpoch, msg_id, tag_hex, ephem_pub);
      const encrypted = await encryptPadded(msgKey, payload, paddedSize, aad);
      const box = { ephem_pub, ...encrypted };
      return await submitRateLimited(
        '/mailbox',
        { msg_id, tag_hex, ...box, delete_pubkey_hash },
        'post',
        mailboxPayloadDigest(msg_id, tag_hex, box, delete_pubkey_hash),
      );
    } finally {
      ephem?.fill(0);
      msgRand?.fill(0);
      zeroizeKeys(keys);
      zeroizeHybridKeys(pqKeys);
      shared?.fill(0);
      msgKey?.fill(0);
      deleteSeed?.fill(0);
    }
  }

  function recoverIntroMessageShared(intro, introEpoch, tag_hex, msg_id, ephem_pub, mode, legacyShared, pqKeys) {
    if (mode === KemMode.LegacyX25519) return { shared: legacyShared, ownedSecret: false };
    if (!pqKeys) return { shared: null, ownedSecret: false };
    if (isValidHybridKemPub(intro.peerPqKemPub)) {
      const msgRand = deriveIntroMsgKemRand(pqKeys.seed, D, introEpoch, tag_hex, msg_id);
      try {
        const enc = encapsulateShared(intro.peerPqKemPub, msgRand);
        if (enc.ephem_pub === ephem_pub) return { shared: enc.sharedSecret, ownedSecret: true };
        enc.sharedSecret.fill(0);
      } finally {
        msgRand.fill(0);
      }
    }
    try {
      return { shared: decapsulateShared(pqKeys.secretKey, ephem_pub), ownedSecret: true };
    } catch {
      return { shared: null, ownedSecret: false };
    }
  }

  async function introMessages(intro) {
    const introEpoch = intro.epoch ?? epoch;
    const tag_hex = introChatTag(D, introEpoch, intro.hid);
    const rows = await mailboxFor(introEpoch, tag_hex);
    const keys = introKeysFor(intro);
    const pqKeys = isValidHybridKemPub(intro.peerPqKemPub) ? introPqKeysFor(intro) : null;
    let legacyShared;
    const messages = [];
    try {
      legacyShared = x25519.getSharedSecret(keys.kem, unhex(intro.peerKemPub, 32));
      for (const row of rows) {
        const mode = resolveKemMode(row.ephem_pub);
        if (!isHex(row.msg_id, 16) || mode === null) continue;
        const recovered = recoverIntroMessageShared(
          intro, introEpoch, tag_hex, row.msg_id, row.ephem_pub, mode, legacyShared, pqKeys,
        );
        if (!recovered.shared) continue;
        const msgKey = deriveIntroMessageKey(recovered.shared, D, introEpoch, tag_hex, row.msg_id, row.ephem_pub);
        try {
          const aad = mailboxAad(D, introEpoch, row.msg_id, tag_hex, row.ephem_pub);
          const payload = await decryptPadded(msgKey, row, [paddedSizes.mailbox, paddedSizes.mailboxPq], aad);
          const verified = verifyIntroMessage(D, introEpoch, intro, row, payload);
          if (verified.state === MessageVerificationState.Verified) {
            messages.push({
              ...verified.message,
              epoch: introEpoch,
              tag_hex,
              ephem_pub: row.ephem_pub,
              server_deletable: isHex(row.delete_pubkey_hash, 32),
            });
          }
        } catch {
          // Drop undecryptable or forged mailbox rows fail-closed.
        } finally {
          msgKey.fill(0);
          if (recovered.ownedSecret) recovered.shared.fill(0);
        }
      }
    } finally {
      zeroizeKeys(keys);
      zeroizeHybridKeys(pqKeys);
      legacyShared?.fill(0);
    }
    return messages.sort((left, right) => left.created_at - right.created_at || left.msg_id.localeCompare(right.msg_id));
  }

  async function deleteIntroMessage(intro, message) {
    const mode = resolveKemMode(message?.ephem_pub);
    requireValue(intro && isHex(message?.msg_id, 16) && mode !== null, 'Invalid intro message reference');
    const msgEpoch = message.epoch ?? intro.epoch ?? epoch;
    const tag_hex = message.tag_hex ?? introChatTag(D, msgEpoch, intro.hid);
    const keys = mode === KemMode.LegacyX25519 ? introKeysFor(intro) : null;
    const pqKeys = mode === KemMode.HybridXWing ? introPqKeysFor(intro) : null;
    let legacyShared;
    let recovered = { shared: null, ownedSecret: false };
    let deleteSeed;
    try {
      if (mode === KemMode.LegacyX25519) {
        legacyShared = x25519.getSharedSecret(keys.kem, unhex(intro.peerKemPub, 32));
      }
      recovered = recoverIntroMessageShared(
        intro, msgEpoch, tag_hex, message.msg_id, message.ephem_pub, mode, legacyShared, pqKeys,
      );
      requireValue(recovered.shared instanceof Uint8Array, 'Unable to derive intro message delete key');
      deleteSeed = deriveIntroMessageDeleteSeed(
        recovered.shared, D, msgEpoch, tag_hex, message.msg_id, message.ephem_pub,
      );
      const delete_sig = signValue(deleteSeed, mailboxDeleteSigValue(D, msgEpoch, message.msg_id));
      return await callCoordinator('/mailbox/delete', {
        epoch: msgEpoch,
        msg_id: message.msg_id,
        delete_pubkey: publicKey(deleteSeed),
        delete_sig,
      });
    } finally {
      zeroizeKeys(keys);
      zeroizeHybridKeys(pqKeys);
      legacyShared?.fill(0);
      if (recovered.ownedSecret) recovered.shared?.fill(0);
      deleteSeed?.fill(0);
    }
  }

  async function sendDirectMessage(recipientPersona, text) {
    requireValue(isNonEmptyText(text), 'Enter a message');
    requireValue(recipientPersona && validPublicKey(recipientPersona.persona_pk) && recipientPersona.status === 'active',
      'Recipient handle is not active');
    const ownPersona = await resolveAttribution('persona');
    requireValue(ownPersona.status === 'active' && ownPersona.active_in_epoch, 'Active handle required for direct messages');
    requireValue(ownPersona.persona_pk_hash !== recipientPersona.persona_pk_hash, 'Cannot message your own handle');

    const cleanText = text.trim();
    const { pairId, first } = dmPairId(D, epoch, ownPersona.persona_pk_hash, recipientPersona.persona_pk_hash);
    const role = ownPersona.persona_pk_hash === first ? 'requester' : 'responder';
    const dmIntro = deriveRoleKeys(entropy, D, epoch, 'dm-intro', pairId, role);
    const dmIntroPq = deriveHybridKemKeys(entropy, D, epoch, 'dm-intro', pairId, role);
    const intro_kem_pub = dmIntro.kemPub;
    const intro_sig_pub = dmIntro.sigPub;
    const intro_pq_kem_pub = dmIntroPq.kemPub;
    zeroizeKeys(dmIntro);
    zeroizeHybridKeys(dmIntroPq);

    const useHybrid = isValidHybridKemPub(recipientPersona.dm_pq_kem_pub);
    const msg_id = hex(randomBytes(16));
    const tag_hex = dmInboxTag(D, epoch, recipientPersona.persona_pk_hash);
    const key = ownPersonaKey(ownPersona);
    let ephem;
    let msgRand;
    let shared;
    let msgKey;
    let deleteSeed;
    try {
      let ephem_pub;
      if (useHybrid) {
        msgRand = deriveDmKemRand(key.seed, D, epoch, recipientPersona.persona_pk_hash, msg_id);
        const enc = encapsulateShared(recipientPersona.dm_pq_kem_pub, msgRand);
        ephem_pub = enc.ephem_pub;
        shared = enc.sharedSecret;
      } else {
        ephem = deriveDmEphemeral(key.seed, D, epoch, recipientPersona.persona_pk_hash, msg_id);
        ephem_pub = hex(x25519.getPublicKey(ephem));
        shared = x25519.getSharedSecret(ephem, unhex(personaKemPublicKey(recipientPersona.persona_pk), 32));
      }
      const aad = mailboxAad(D, epoch, msg_id, tag_hex, ephem_pub);
      msgKey = derive(shared, aad, 32);
      deleteSeed = deriveDmDeleteSeed(shared, D, epoch, tag_hex, msg_id, ephem_pub);
      const delete_pubkey_hash = editPubkeyHash(publicKey(deleteSeed));
      const sender_sig = signValue(key.seed, dmMessageSigValue(
        D, epoch, msg_id, key.persona_pk, recipientPersona.persona_pk_hash,
        intro_kem_pub, intro_sig_pub, cleanText, intro_pq_kem_pub,
      ));
      const payload = {
        kind: ConversationKind.Direct,
        msg_id,
        sender_persona_pk: key.persona_pk,
        recipient_persona_pk_hash: recipientPersona.persona_pk_hash,
        intro_kem_pub,
        intro_sig_pub,
        intro_pq_kem_pub,
        text: cleanText,
        sender_sig,
      };
      const encrypted = await encryptPadded(msgKey, payload, paddedSizes.mailboxPq, aad);
      const box = { ephem_pub, ...encrypted };
      return await submitRateLimited(
        '/mailbox',
        { msg_id, tag_hex, ...box, delete_pubkey_hash },
        'post',
        mailboxPayloadDigest(msg_id, tag_hex, box, delete_pubkey_hash),
      );
    } finally {
      key.seed.fill(0);
      ephem?.fill(0);
      msgRand?.fill(0);
      shared?.fill(0);
      msgKey?.fill(0);
      deleteSeed?.fill(0);
    }
  }

  async function directMessages(knownPersonas, peerHashes = []) {
    const activePersonaList = knownPersonas === undefined ? await personas(epoch) : knownPersonas;
    const activeAuthors = new Map(activePersonaList.map(persona => [persona.persona_pk_hash, persona]));
    const ownCandidates = activePersonaList.filter(persona => persona.own && (persona.active_in_epoch || persona.status === 'active'));
    if (!ownCandidates.length) return [];

    // Verify each epoch's DMs against that exact epoch's active persona roster (fail-closed across rollovers).
    const orderedEpochs = [...readEpochs].sort((a, b) => a - b);
    const epochAuthorEntries = await Promise.all(orderedEpochs.map(async targetEpoch => {
      const list = targetEpoch === epoch ? activePersonaList : await personas(targetEpoch);
      return [targetEpoch, new Map(list.map(persona => [persona.persona_pk_hash, persona]))];
    }));
    const authorsByEpoch = new Map(epochAuthorEntries);

    const threadsByPeer = new Map();
    const ensureThread = (ownPersona, peer) => {
      const id = 'direct:' + peer.persona_pk_hash;
      let thread = threadsByPeer.get(id);
      if (!thread) {
        const latestPeer = activeAuthors.get(peer.persona_pk_hash) ?? peer;
        thread = { id, kind: ConversationKind.Direct, ownPersona, peer: latestPeer, messages: [], peerIntro: null };
        threadsByPeer.set(id, thread);
      }
      return thread;
    };

    for (const me of ownCandidates) {
      const meKey = ownPersonaKey(me);
      const meKemPriv = personaKemSecretKey(meKey.seed);
      const mePqKem = derivePersonaDmKem(entropy, D, me.generation);
      try {
        const discoveredPeers = new Set(peerHashes.filter(hash => isHex(hash, 32) && hash !== me.persona_pk_hash));
        const incomingBatches = await Promise.all(orderedEpochs.map(async targetEpoch => {
          const incomingTag = dmInboxTag(D, targetEpoch, me.persona_pk_hash);
          const incomingRows = await mailboxFor(targetEpoch, incomingTag);
          return { targetEpoch, incomingTag, incomingRows };
        }));
        for (const { targetEpoch, incomingTag, incomingRows } of incomingBatches) {
          const epochAuthors = authorsByEpoch.get(targetEpoch);
          for (const row of incomingRows) {
            const mode = resolveKemMode(row.ephem_pub);
            if (!isHex(row.msg_id, 16) || mode === null) continue;
            const cacheKey = `in:${targetEpoch}:${me.persona_pk_hash}:${row.msg_id}:${row.ephem_pub}:${row.iv_hex}:${row.ciphertext_hex}`;
            let payload = dmDecryptCache.get(cacheKey);
            if (payload === undefined) {
              const aad = mailboxAad(D, targetEpoch, row.msg_id, incomingTag, row.ephem_pub);
              let shared;
              let msgKey;
              try {
                if (mode === KemMode.HybridXWing) {
                  shared = decapsulateShared(mePqKem.secretKey, row.ephem_pub);
                  msgKey = derive(shared, aad, 32);
                } else {
                  msgKey = deriveBoxKey(meKemPriv, row.ephem_pub, aad);
                }
                payload = await decryptPadded(msgKey, row, [paddedSizes.mailbox, paddedSizes.mailboxPq], aad);
              } catch {
                payload = null;
              } finally {
                shared?.fill(0);
                msgKey?.fill(0);
              }
              dmDecryptCache.set(cacheKey, payload);
            }
            if (!payload) continue;
            const verified = verifyDirectMessage(D, targetEpoch, me.persona_pk_hash, row, payload, epochAuthors);
            if (verified.state !== MessageVerificationState.Verified) continue;
            const peer = activeAuthors.get(verified.message.sender.persona_pk_hash) ?? epochAuthors.get(verified.message.sender.persona_pk_hash);
            if (!peer) continue;
            discoveredPeers.add(peer.persona_pk_hash);
            const thread = ensureThread(me, peer);
            thread.messages.push({
              ...verified.message,
              epoch: targetEpoch,
              own: false,
              tag_hex: incomingTag,
              ephem_pub: row.ephem_pub,
              server_deletable: isHex(row.delete_pubkey_hash, 32),
            });
            if (!thread.peerIntro || targetEpoch >= thread.peerIntro.epoch) {
              thread.peerIntro = {
                epoch: targetEpoch,
                intro_kem_pub: verified.message.intro_kem_pub,
                intro_sig_pub: verified.message.intro_sig_pub,
                ...(verified.message.intro_pq_kem_pub === undefined
                  ? {}
                  : { intro_pq_kem_pub: verified.message.intro_pq_kem_pub }),
              };
            }
          }
        }

        const peerList = [...discoveredPeers]
          .map(peerHash => ({ peerHash, peer: activeAuthors.get(peerHash) }))
          .filter(({ peer }) => Boolean(peer && !peer.own));
        const outgoingBatches = await Promise.all(peerList.flatMap(({ peerHash, peer }) => {
          const peerKemPub = personaKemPublicKey(peer.persona_pk);
          return orderedEpochs.map(async targetEpoch => {
            const peerTag = dmInboxTag(D, targetEpoch, peerHash);
            const peerRows = await mailboxFor(targetEpoch, peerTag);
            return { peerHash, peer, peerKemPub, targetEpoch, peerTag, peerRows };
          });
        }));
        for (const { peerHash, peer, peerKemPub, targetEpoch, peerTag, peerRows } of outgoingBatches) {
          const epochAuthors = authorsByEpoch.get(targetEpoch);
          for (const row of peerRows) {
            const mode = resolveKemMode(row.ephem_pub);
            if (!isHex(row.msg_id, 16) || mode === null) continue;
            if (mode === KemMode.HybridXWing && !isValidHybridKemPub(peer.dm_pq_kem_pub)) continue;
            const cacheKey = `out:${targetEpoch}:${me.persona_pk_hash}:${peerHash}:${row.msg_id}:${row.ephem_pub}:${row.iv_hex}:${row.ciphertext_hex}`;
            let payload = dmDecryptCache.get(cacheKey);
            if (payload === undefined) {
              let ephem;
              let msgRand;
              let shared;
              let msgKey;
              try {
                const aad = mailboxAad(D, targetEpoch, row.msg_id, peerTag, row.ephem_pub);
                if (mode === KemMode.HybridXWing) {
                  msgRand = deriveDmKemRand(meKey.seed, D, targetEpoch, peerHash, row.msg_id);
                  const enc = encapsulateShared(peer.dm_pq_kem_pub, msgRand);
                  shared = enc.sharedSecret;
                  if (enc.ephem_pub !== row.ephem_pub) {
                    payload = null;
                  } else {
                    msgKey = derive(shared, aad, 32);
                    payload = await decryptPadded(msgKey, row, [paddedSizes.mailbox, paddedSizes.mailboxPq], aad);
                  }
                } else {
                  ephem = deriveDmEphemeral(meKey.seed, D, targetEpoch, peerHash, row.msg_id);
                  if (hex(x25519.getPublicKey(ephem)) !== row.ephem_pub) {
                    payload = null;
                  } else {
                    msgKey = deriveBoxKey(ephem, peerKemPub, aad);
                    payload = await decryptPadded(msgKey, row, [paddedSizes.mailbox, paddedSizes.mailboxPq], aad);
                  }
                }
              } catch {
                payload = null;
              } finally {
                ephem?.fill(0);
                msgRand?.fill(0);
                shared?.fill(0);
                msgKey?.fill(0);
              }
              dmDecryptCache.set(cacheKey, payload);
            }
            if (!payload) continue;
            const verified = verifyDirectMessage(D, targetEpoch, peerHash, row, payload, epochAuthors);
            if (verified.state !== MessageVerificationState.Verified) continue;
            const thread = ensureThread(me, peer);
            thread.messages.push({
              ...verified.message,
              epoch: targetEpoch,
              own: true,
              tag_hex: peerTag,
              ephem_pub: row.ephem_pub,
              server_deletable: isHex(row.delete_pubkey_hash, 32),
            });
          }
        }
      } finally {
        meKey.seed.fill(0);
        meKemPriv.fill(0);
        mePqKem.secretKey.fill(0);
      }
    }

    return [...threadsByPeer.values()]
      .filter(thread => thread.messages.length > 0)
      .map(thread => {
        thread.messages.sort((left, right) => left.created_at - right.created_at || left.msg_id.localeCompare(right.msg_id));
        const intro = thread.peerIntro
          ? directIntroduction(thread.ownPersona, thread.peer, thread.peerIntro, thread.peerIntro.epoch)
          : null;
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
            ...(thread.peer.dm_pq_kem_pub === undefined ? {} : { dm_pq_kem_pub: thread.peer.dm_pq_kem_pub }),
          },
          messages: thread.messages,
          intro,
        };
      })
      .sort((left, right) => (right.messages.at(-1)?.created_at ?? 0) - (left.messages.at(-1)?.created_at ?? 0));
  }

  async function deleteDirectMessage(ownPersona, peerPersona, message) {
    const mode = resolveKemMode(message?.ephem_pub);
    requireValue(ownPersona?.own, 'Own persona is required');
    requireValue(peerPersona && validPublicKey(peerPersona.persona_pk), 'Peer persona is required');
    requireValue(isHex(message?.msg_id, 16) && mode !== null, 'Invalid direct message reference');
    const msgEpoch = message.epoch ?? epoch;
    const isSender = message.sender?.persona_pk_hash
      ? message.sender.persona_pk_hash === ownPersona.persona_pk_hash
      : Boolean(message.own);
    const tag_hex = message.tag_hex ?? dmInboxTag(
      D,
      msgEpoch,
      isSender ? peerPersona.persona_pk_hash : ownPersona.persona_pk_hash,
    );
    const meKey = ownPersonaKey(ownPersona);
    let mePqKem;
    let ephem;
    let msgRand;
    let meKemPriv;
    let shared;
    let deleteSeed;
    try {
      if (mode === KemMode.HybridXWing) {
        if (isSender) {
          requireValue(isValidHybridKemPub(peerPersona.dm_pq_kem_pub), 'Peer PQ DM key unavailable');
          msgRand = deriveDmKemRand(meKey.seed, D, msgEpoch, peerPersona.persona_pk_hash, message.msg_id);
          const enc = encapsulateShared(peerPersona.dm_pq_kem_pub, msgRand);
          shared = enc.sharedSecret;
          requireValue(enc.ephem_pub === message.ephem_pub, 'Sent DM key mismatch');
        } else {
          mePqKem = derivePersonaDmKem(entropy, D, ownPersona.generation);
          shared = decapsulateShared(mePqKem.secretKey, message.ephem_pub);
        }
      } else if (isSender) {
        ephem = deriveDmEphemeral(meKey.seed, D, msgEpoch, peerPersona.persona_pk_hash, message.msg_id);
        shared = x25519.getSharedSecret(ephem, unhex(personaKemPublicKey(peerPersona.persona_pk), 32));
      } else {
        meKemPriv = personaKemSecretKey(meKey.seed);
        shared = x25519.getSharedSecret(meKemPriv, unhex(message.ephem_pub, 32));
      }
      deleteSeed = deriveDmDeleteSeed(shared, D, msgEpoch, tag_hex, message.msg_id, message.ephem_pub);
      const delete_sig = signValue(deleteSeed, mailboxDeleteSigValue(D, msgEpoch, message.msg_id));
      return await callCoordinator('/mailbox/delete', {
        epoch: msgEpoch,
        msg_id: message.msg_id,
        delete_pubkey: publicKey(deleteSeed),
        delete_sig,
      });
    } finally {
      meKey.seed.fill(0);
      mePqKem?.secretKey?.fill(0);
      ephem?.fill(0);
      msgRand?.fill(0);
      meKemPriv?.fill(0);
      shared?.fill(0);
      deleteSeed?.fill(0);
    }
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
    if (!storage) return emptyContactsVault();
    return withVaultCrypto(async ({ keyBytes, storageKey, aad }) => {
      const raw = storage.getItem(storageKey);
      if (!raw) return emptyContactsVault();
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
        return emptyContactsVault();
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
    const perEpoch = await Promise.all(readEpochs.map(async targetEpoch => {
      const [rows, key] = await Promise.all([
        readEpochCoordinator(targetEpoch, 'polls'),
        epochDecryptKey(targetEpoch),
      ]);
      const results = [];
      for (const { poll_id, option_count, tallies, total_votes, ...row } of rows) {
        const cacheKey = `${targetEpoch}:${poll_id}:${row.iv_hex}:${row.ciphertext_hex}`;
        let value = pollRecordCache.get(cacheKey);
        if (value === undefined) {
          try {
            const decrypted = await decryptPadded(key, row, paddedSizes.poll, domainTagFor(targetEpoch, 'proxeny-poll-v1', poll_id));
            value = decrypted.poll_id === poll_id
              && isValidPollDefinition(decrypted.question, decrypted.options)
              && decrypted.options.length === option_count
              ? decrypted
              : null;
          } catch {
            value = null;
          }
          pollRecordCache.set(cacheKey, value);
        }
        if (value) {
          results.push({ ...value, epoch: targetEpoch, archived: targetEpoch < epoch, tallies, total_votes });
        }
      }
      return results;
    }));
    return perEpoch.flat();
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
    modUnmutePersona,
    myPersona,
    claimPersona,
    activatePersona,
    burnPersona,
    threadTag,
    commentCounts,
    postCommentCount,
    comments,
    postComment,
    editComment,
    deleteComment,
    postBoard,
    editBoard,
    deleteBoard,
    board,
    respond,
    deleteResponse,
    responses,
    introduction,
    directIntroduction,
    deposit,
    reveal,
    sendIntroMessage,
    introMessages,
    deleteIntroMessage,
    sendDirectMessage,
    directMessages,
    deleteDirectMessage,
    loadLocalVault,
    saveLocalVault,
    createPoll,
    polls,
    vote,
    mailbox,
    status: intro => readEpochCoordinator(intro.epoch ?? epoch, 'intros/' + intro.hid),
    accept: (intro, status) => signIntroAction(intro, 'accept', acceptValue(D, intro.epoch ?? epoch, intro.hid, intro.role, status)),
    ack: intro => signIntroAction(intro, 'ack', ackValue(D, intro.epoch ?? epoch, intro.hid, intro.role)),
  };
}
