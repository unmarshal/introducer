import { LeanIMT } from '@zk-kit/lean-imt';
import { poseidon2 } from 'poseidon-lite/poseidon2';
import {
  digest, hashValue, isHex, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, requireValue, RSA_SUITE, signValue,
  unhex, unsigned, validDeployment, validEpoch, validMldsa65PublicKey, validPublicKey, verifyMldsa65Value, verifyValue,
} from './crypto.mjs';

export const PROFILE = 'epoch-derived-v1';
export const MAX_LEAVES = 5000;
export const FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export const PostingPolicy = Object.freeze({
  HandleRequired: 'handle_required',
  AllowAnonymous: 'allow_anonymous',
});
// A record served by the Coordinator that this device could not accept. Kept apart from
// transport and service errors so the client never presents tampering as a lost connection.
export const VerificationFailure = Object.freeze({
  // Shorter than the record already pinned here: a rollback, a stale replica or a restore.
  Older: 'older',
  // Diverges from the record already pinned here: two histories exist for one term.
  Conflicting: 'conflicting',
  // Signatures, bindings, replay or proofs do not hold.
  Invalid: 'invalid',
});

export class VerificationError extends Error {
  constructor(message, failure) {
    super(message);
    this.name = 'VerificationError';
    this.failure = failure;
  }
}

// Runs a pure verification step and types any assertion it fails as Invalid.
export function verifying(check) {
  try {
    return check();
  } catch (error) {
    if (error instanceof VerificationError) throw error;
    throw new VerificationError(error.message, VerificationFailure.Invalid);
  }
}

export const ManifestPqMode = Object.freeze({
  PinnedRequired: 'pinned_required',
  OpportunisticVerify: 'opportunistic_verify',
  LegacyClassical: 'legacy_classical',
});

const MAX_ENTRIES = 10000;
const hashNode = (left, right) => poseidon2([left, right]);
const isArrayOf = (value, size) => Array.isArray(value) && value.length === size;
const sameArray = (left, right) => JSON.stringify(left) === JSON.stringify(right);

export const commitmentValue = value => unsigned(value, FIELD - 1n, 1n);

export const deploymentManifest = (D, K) =>
  ['introducer-manifest-v1', D, 'introducer-identity-tree-v1', K];

export const pqDeploymentManifest = (D, K, K_pq) =>
  ['introducer-manifest-pq-v1', D, 'introducer-identity-tree-v1', K, K_pq];

export const pqKeyBindingPayload = (D, F, F_pq) =>
  ['proxeny-pq-key-binding-v1', D, F, F_pq];

export const epochManifest = (D, K, { epoch, key_id, opens, closes }) => [
  'epoch-manifest-v2', D, String(epoch), PROFILE, K, RSA_SUITE, key_id, String(opens), String(closes),
];

function rosterPayload(F, active, epochs) {
  return ['proxeny-epoch-roster-v1', F, String(active ?? 0), epochs.map(({ fingerprint }) => fingerprint)];
}

export function pqRosterPayload(F, F_pq, active, postingPolicy, epochs) {
  return ['proxeny-epoch-roster-pq-v1', F, F_pq, String(active ?? 0), postingPolicy, epochs.map(({ fingerprint }) => fingerprint)];
}

export const pqCheckpointPayload = (mldsaPubkeyHash, payload) =>
  ['proxeny-checkpoint-mldsa65-v1', mldsaPubkeyHash, payload];

export const signRoster = (seed, F, active, epochs) =>
  signValue(seed, rosterPayload(F, active, epochs));

export function resolveManifestPqMode(config, manifest) {
  if (config?.pqManifestFingerprint !== undefined) return ManifestPqMode.PinnedRequired;
  if (manifest?.K_pq !== undefined || manifest?.F_pq !== undefined
    || manifest?.pq_key_binding_sig !== undefined || manifest?.roster_mldsa_sig !== undefined) {
    return ManifestPqMode.OpportunisticVerify;
  }
  return ManifestPqMode.LegacyClassical;
}

// --- Manifest & epoch roster authentication ---

export function trustManifest(config, manifest) {
  const { D, K, F, active_epoch, epochs, roster_signature } = manifest;

  requireValue(validDeployment(D) && D === config.deploymentId, 'Deployment ID mismatch');
  requireValue(validPublicKey(K), 'Invalid Coordinator public key');
  requireValue(isHex(F, 32) && F === config.manifestFingerprint, 'Manifest fingerprint mismatch');
  requireValue(hashValue(deploymentManifest(D, K)) === F, 'Deployment manifest fingerprint mismatch');

  const validActive = active_epoch === null || (validEpoch(active_epoch) && active_epoch <= epochs.length);
  requireValue(Array.isArray(epochs) && epochs.length <= MAX_ENTRIES && validActive, 'Invalid epoch roster');

  for (const [i, epoch] of epochs.entries()) {
    const { key_id, opens, closes, fingerprint, spki } = epoch;
    requireValue(epoch.epoch === i + 1, 'Invalid epoch manifest: sequence gap');
    requireValue(isHex(key_id, 32), 'Invalid epoch manifest: key ID');
    requireValue(typeof spki === 'string' && spki.length > 0 && spki.length <= 1024 && isHex(spki, spki.length / 2), 'Invalid epoch manifest: RSA SPKI');
    requireValue(digest(unhex(spki, spki.length / 2)) === key_id, 'Invalid epoch manifest: RSA SPKI digest mismatch');
    requireValue(validEpoch(opens) && validEpoch(closes) && opens < closes, 'Invalid epoch manifest: validity window');
    requireValue(isHex(fingerprint, 32) && hashValue(epochManifest(D, K, epoch)) === fingerprint, 'Invalid epoch manifest');
  }

  requireValue(
    manifest.posting_policy === undefined || Object.values(PostingPolicy).includes(manifest.posting_policy),
    'Invalid Coordinator posting policy',
  );
  requireValue(verifyValue(K, rosterPayload(F, active_epoch, epochs), roster_signature), 'Invalid epoch roster signature');

  switch (resolveManifestPqMode(config, manifest)) {
    case ManifestPqMode.PinnedRequired:
    case ManifestPqMode.OpportunisticVerify: {
      const { K_pq, F_pq, pq_key_binding_sig, roster_mldsa_sig, posting_policy } = manifest;
      requireValue(validMldsa65PublicKey(K_pq), 'Invalid Coordinator ML-DSA-65 public key');
      requireValue(
        isHex(F_pq, 32) && hashValue(pqDeploymentManifest(D, K, K_pq)) === F_pq,
        'PQ manifest fingerprint mismatch',
      );
      if (config.pqManifestFingerprint !== undefined) {
        requireValue(F_pq === config.pqManifestFingerprint, 'Pinned PQ manifest fingerprint mismatch');
      }
      requireValue(
        verifyValue(K, pqKeyBindingPayload(D, F, F_pq), pq_key_binding_sig),
        'Invalid Coordinator PQ key binding signature',
      );
      requireValue(Object.values(PostingPolicy).includes(posting_policy), 'Invalid Coordinator posting policy');
      requireValue(
        verifyMldsa65Value(K_pq, pqRosterPayload(F, F_pq, active_epoch, posting_policy, epochs), roster_mldsa_sig),
        'Invalid PQ epoch roster signature',
      );
      break;
    }
    case ManifestPqMode.LegacyClassical:
      break;
  }
  return manifest;
}

export function verifyRosterPinTransition(config, previousManifest, nextManifest) {
  const verifiedNext = trustManifest(config, nextManifest);
  if (previousManifest !== null && previousManifest !== undefined) {
    let pin;
    switch (resolveManifestPqMode({ ...config, pqManifestFingerprint: undefined }, previousManifest)) {
      case ManifestPqMode.LegacyClassical:
        // Allow an already-trusted classical local roster pin to upgrade cleanly when pqManifestFingerprint is pinned.
        pin = trustManifest({ ...config, pqManifestFingerprint: undefined }, previousManifest);
        break;
      case ManifestPqMode.OpportunisticVerify:
      case ManifestPqMode.PinnedRequired:
        pin = trustManifest(config, previousManifest);
        if (verifiedNext.F_pq !== pin.F_pq) {
          throw new VerificationError('Deployment or epoch roster cannot change or downgrade post-quantum identity behind a local pin.',
            VerificationFailure.Conflicting);
        }
        break;
    }
    const nextEpochs = verifiedNext.epochs;
    if (pin.epochs.some(({ fingerprint }, i) => nextEpochs[i] !== undefined && fingerprint !== nextEpochs[i].fingerprint)) {
      throw new VerificationError('Deployment or epoch roster changed behind a local pin.', VerificationFailure.Conflicting);
    }
    if ((pin.active_epoch ?? 0) > (verifiedNext.active_epoch ?? 0) || pin.epochs.length > nextEpochs.length) {
      throw new VerificationError('Epoch roster is older than the one pinned on this device.', VerificationFailure.Older);
    }
  }
  return verifiedNext;
}

// --- Append-only history replay & checkpoints ---

export function newEpochState(fingerprint) {
  return {
    head: hashValue(['epoch-genesis-v2', fingerprint]),
    length: 0,
    root: '0',
    minted: 0,
    count: 0,
    tree: new LeanIMT(hashNode),
    seen: new Set(),
    members: [],
  };
}

function stateRecord(state) {
  return [
    String(state.length),
    state.head,
    state.root,
    String(state.count),
    String(state.minted),
    String(state.count),
  ];
}

function batchRoot(leaves, batch) {
  const tree = new LeanIMT(hashNode, [...leaves, ...batch].map(commitmentValue));
  return (tree.root ?? 0n).toString();
}

export function makeEntry(D, fingerprint, state, kind, batch, minted = state.minted) {
  const count = state.count + batch.length;
  const root = batch.length ? batchRoot(state.members, batch) : state.root;
  return [
    'epoch-entry-v2', fingerprint, D, PROFILE, String(state.length + 1), state.head,
    kind, batch, String(minted), String(count), String(count), root,
  ];
}

export function applyEntry(D, fingerprint, state, entry) {
  requireValue(isArrayOf(entry, 12), 'Invalid history entry shape');
  const [tag, f, d, profile, sequence, previous, kind, batch, minted, spent, count, root] = entry;

  requireValue(tag === 'epoch-entry-v2' && f === fingerprint && d === D && profile === PROFILE, 'History entry binding mismatch');
  requireValue(sequence === String(state.length + 1) && previous === state.head, 'History entry order mismatch');
  requireValue(Array.isArray(batch), 'Invalid history batch');

  const issued = Number(unsigned(minted, BigInt(MAX_LEAVES)));
  const memberCount = Number(unsigned(count, BigInt(MAX_LEAVES)));
  requireValue(spent === count && memberCount <= issued, 'Invalid history counts');

  if (kind === 'mint') {
    requireValue(batch.length === 0 && issued > state.minted && memberCount === state.count, 'Invalid Mint');
  } else {
    requireValue(kind === 'append' && batch.length > 0 && issued === state.minted, 'Invalid Append');
    requireValue(memberCount === state.count + batch.length, 'Invalid Append member count');
    for (const leaf of batch) {
      const value = commitmentValue(leaf);
      requireValue(!state.seen.has(leaf), 'Duplicate commitment in history');
      state.tree.insert(value);
      state.seen.add(leaf);
      state.members.push(leaf);
    }
  }

  requireValue(root === (state.tree.root ?? 0n).toString(), 'History LeanIMT root mismatch');
  Object.assign(state, {
    head: hashValue(entry),
    length: state.length + 1,
    root,
    minted: issued,
    count: memberCount,
  });
}

export function checkpointPayload(D, fingerprint, state) {
  return ['epoch-checkpoint-v2', fingerprint, D, PROFILE, ...stateRecord(state)];
}

function verifyCheckpointEnvelope(D, K, fingerprint, checkpoint) {
  requireValue(isArrayOf(checkpoint, 2) && isArrayOf(checkpoint[0], 10), 'Invalid checkpoint envelope');
  const [payload, signature] = checkpoint;
  const [tag, f, d, profile, length, head, root, count, minted, spent] = payload;

  requireValue(tag === 'epoch-checkpoint-v2' && f === fingerprint && d === D && profile === PROFILE, 'Invalid signed checkpoint');
  requireValue(isHex(head, 32) && count === spent, 'Invalid signed checkpoint');
  requireValue(verifyValue(K, payload, signature), 'Invalid signed checkpoint');

  unsigned(root, FIELD - 1n);
  const seqLength = Number(unsigned(length, BigInt(MAX_ENTRIES)));
  requireValue(unsigned(count, BigInt(MAX_LEAVES)) <= unsigned(minted, BigInt(MAX_LEAVES)), 'Invalid checkpoint counts');
  return seqLength;
}

export function replayHistory(D, fingerprint, log, atLength) {
  requireValue(Array.isArray(log) && log.length <= MAX_ENTRIES, 'Invalid history length');
  const state = newEpochState(fingerprint);
  let prefix;

  if (atLength === 0) {
    prefix = checkpointPayload(D, fingerprint, state);
  }
  for (const entry of log) {
    applyEntry(D, fingerprint, state, entry);
    if (state.length === atLength) {
      prefix = checkpointPayload(D, fingerprint, state);
    }
  }
  return { state, prefix };
}

export function verifySnapshot(manifest, epoch, snapshot, commitment, pin = null) {
  const { D, K } = manifest;
  const config = manifest.epochs.find(item => item.epoch === epoch);
  requireValue(config && snapshot.epoch === epoch, 'Wrong snapshot epoch');

  const { fingerprint } = config;
  const length = verifyCheckpointEnvelope(D, K, fingerprint, snapshot.checkpoint);
  if (manifest.K_pq !== undefined) {
    requireValue(validMldsa65PublicKey(manifest.K_pq), 'Invalid Coordinator ML-DSA-65 public key');
    const kPqHash = digest(unhex(manifest.K_pq, MLDSA65_PUBLIC_KEY_BYTES));
    requireValue(
      isHex(snapshot.checkpoint_mldsa_sig, MLDSA65_SIGNATURE_BYTES)
        && verifyMldsa65Value(manifest.K_pq, pqCheckpointPayload(kPqHash, snapshot.checkpoint[0]), snapshot.checkpoint_mldsa_sig),
      'Invalid PQ signed checkpoint',
    );
  }
  const pinnedLength = pin ? verifyCheckpointEnvelope(D, K, fingerprint, pin) : undefined;
  const { state, prefix } = replayHistory(D, fingerprint, snapshot.log, pinnedLength);

  requireValue(
    length === state.length && sameArray(checkpointPayload(D, fingerprint, state), snapshot.checkpoint[0]),
    'Checkpoint does not match replayed history',
  );
  if (pin && !prefix) {
    throw new VerificationError('Checkpoint is older than the one pinned on this device.', VerificationFailure.Older);
  }
  if (pin && !sameArray(prefix, pin[0])) {
    throw new VerificationError('Checkpoint diverges from the one pinned on this device.', VerificationFailure.Conflicting);
  }
  requireValue(sameArray(snapshot.members, state.members), 'Ordered members do not match the log');

  const index = state.members.indexOf(commitment);
  const proof = index === -1 ? null : state.tree.generateProof(index);
  requireValue(!proof || state.tree.verifyProof(proof), 'LeanIMT inclusion proof failed');

  return {
    included: Boolean(proof),
    proof,
    root: state.root,
    count: state.count,
    length,
    members: state.members,
    checkpointId: hashValue(snapshot.checkpoint[0]),
    checkpoint: snapshot.checkpoint,
  };
}
