import { LeanIMT } from '../../interop/node_modules/@zk-kit/lean-imt/dist/index.js';
import { poseidon2 } from '../../interop/node_modules/poseidon-lite/poseidon2.js';
import {
  digest, hashValue, isHex, requireValue, RSA_SUITE, signValue, unhex, unsigned, validDeployment, validEpoch,
  validPublicKey, verifyValue,
} from './crypto.mjs';

export const PROFILE = 'epoch-derived-v1';
export const MAX_LEAVES = 5000;
export const FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const MAX_TIME = BigInt(Number.MAX_SAFE_INTEGER);
const hashNode = (left, right) => poseidon2([left, right]);
export const commitmentValue = value => unsigned(value, FIELD - 1n, 1n);
export const deploymentManifest = (D, K) => ['introducer-manifest-v1', D, 'introducer-identity-tree-v1', K];
export const epochManifest = (D, K, { epoch, key_id, opens, closes }) =>
  ['epoch-manifest-v2', D, String(epoch), PROFILE, K, RSA_SUITE, key_id, String(opens), String(closes)];
const rosterPayload = (F, active, epochs) =>
  ['introducer-epoch-roster-v1', F, String(active ?? 0), epochs.map(({ fingerprint }) => fingerprint)];
export const signRoster = (seed, F, active, epochs) => signValue(seed, rosterPayload(F, active, epochs));

const isArray = (value, size) => Array.isArray(value) && value.length === size;
const sameArray = (left, right) => JSON.stringify(left) === JSON.stringify(right);

export function trustManifest(config, manifest) {
  const { D, K, F, active_epoch, epochs, roster_signature } = manifest;
  requireValue(validDeployment(D) && D === config.deploymentId && validPublicKey(K) &&
    isHex(F, 32) && F === config.manifestFingerprint && hashValue(deploymentManifest(D, K)) === F,
  'Deployment manifest fingerprint mismatch');
  requireValue(Array.isArray(epochs) && epochs.length <= 10000 &&
    (active_epoch === null || (validEpoch(active_epoch) && active_epoch <= epochs.length)),
  'Invalid epoch roster');
  for (const [i, epoch] of epochs.entries()) {
    const { key_id, opens, closes, fingerprint, spki } = epoch;
    requireValue(epoch.epoch === i + 1 && isHex(key_id, 32) && typeof spki === 'string' &&
      spki.length <= 1024 && spki.length > 0 && isHex(spki, spki.length / 2) &&
      digest(unhex(spki, spki.length / 2)) === key_id &&
      isHex(fingerprint, 32) && validEpoch(opens) && validEpoch(closes) && opens < closes &&
      hashValue(epochManifest(D, K, epoch)) === fingerprint, 'Invalid epoch manifest');
  }
  requireValue(verifyValue(K, rosterPayload(F, active_epoch, epochs), roster_signature), 'Invalid epoch roster signature');
  return manifest;
}

export const newEpochState = fingerprint => ({
  head: hashValue(['epoch-genesis-v2', fingerprint]), length: 0, root: '0',
  minted: 0, count: 0, tree: new LeanIMT(hashNode), seen: new Set(), members: [],
});
function stateRecord(state) {
  return [String(state.length), state.head, state.root, String(state.count), String(state.minted), String(state.count)];
}
function batchRoot(leaves, batch) {
  const tree = new LeanIMT(hashNode, [...leaves, ...batch].map(commitmentValue));
  return (tree.root ?? 0n).toString();
}
export function makeEntry(D, fingerprint, state, kind, batch, minted = state.minted) {
  const count = state.count + batch.length;
  const root = batch.length ? batchRoot(state.members, batch) : state.root;
  return ['epoch-entry-v2', fingerprint, D, PROFILE, String(state.length + 1), state.head,
    kind, batch, String(minted), String(count), String(count), root];
}
export function applyEntry(D, fingerprint, state, entry) {
  requireValue(isArray(entry, 12), 'Invalid history entry shape');
  const [tag, f, d, profile, sequence, previous, kind, batch, minted, spent, count, root] = entry;
  requireValue(tag === 'epoch-entry-v2' && f === fingerprint && d === D && profile === PROFILE &&
    sequence === String(state.length + 1) && previous === state.head && Array.isArray(batch),
  'History entry binding or order mismatch');
  const issued = Number(unsigned(minted, BigInt(MAX_LEAVES)));
  const memberCount = Number(unsigned(count, BigInt(MAX_LEAVES)));
  requireValue(spent === count && memberCount <= issued, 'Invalid history counts');
  if (kind === 'mint') {
    requireValue(batch.length === 0 && issued > state.minted && memberCount === state.count, 'Invalid Mint');
  } else {
    requireValue(kind === 'append' && batch.length > 0 && issued === state.minted &&
      memberCount === state.count + batch.length, 'Invalid Append');
    for (const leaf of batch) {
      const value = commitmentValue(leaf);
      requireValue(!state.seen.has(leaf), 'Duplicate commitment in history');
      state.tree.insert(value);
      state.seen.add(leaf);
      state.members.push(leaf);
    }
  }
  requireValue(root === (state.tree.root ?? 0n).toString(), 'History LeanIMT root mismatch');
  Object.assign(state, { head: hashValue(entry), length: state.length + 1, root, minted: issued, count: memberCount });
}
export function checkpointPayload(D, fingerprint, state) {
  return ['epoch-checkpoint-v2', fingerprint, D, PROFILE, ...stateRecord(state)];
}
function checkedCheckpoint(D, K, fingerprint, checkpoint) {
  requireValue(isArray(checkpoint, 2) && isArray(checkpoint[0], 10), 'Invalid checkpoint envelope');
  const [payload, signature] = checkpoint;
  const [tag, f, d, profile, length, head, root, count, minted, spent] = payload;
  requireValue(tag === 'epoch-checkpoint-v2' && f === fingerprint && d === D && profile === PROFILE &&
    isHex(head, 32) && count === spent && verifyValue(K, payload, signature), 'Invalid signed checkpoint');
  unsigned(root, FIELD - 1n);
  const n = Number(unsigned(length, 10000n));
  requireValue(unsigned(count, BigInt(MAX_LEAVES)) <= unsigned(minted, BigInt(MAX_LEAVES)), 'Invalid checkpoint counts');
  return n;
}
export function replayHistory(D, fingerprint, log, atLength) {
  requireValue(Array.isArray(log) && log.length <= 10000, 'Invalid history length');
  const state = newEpochState(fingerprint);
  let prefix;
  if (atLength === 0) prefix = checkpointPayload(D, fingerprint, state);
  for (const entry of log) {
    applyEntry(D, fingerprint, state, entry);
    if (state.length === atLength) prefix = checkpointPayload(D, fingerprint, state);
  }
  return { state, prefix };
}
export function verifySnapshot(manifest, epoch, snapshot, commitment, pin = null) {
  const { D, K } = manifest;
  const config = manifest.epochs.find(item => item.epoch === epoch);
  requireValue(config && snapshot.epoch === epoch, 'Wrong snapshot epoch');
  const { fingerprint } = config;
  const length = checkedCheckpoint(D, K, fingerprint, snapshot.checkpoint);
  const pinnedLength = pin ? checkedCheckpoint(D, K, fingerprint, pin) : undefined;
  const { state, prefix } = replayHistory(D, fingerprint, snapshot.log, pinnedLength);
  requireValue(length === state.length && sameArray(checkpointPayload(D, fingerprint, state), snapshot.checkpoint[0]),
    'Checkpoint does not match replayed history');
  requireValue(!pin || (prefix && sameArray(prefix, pin[0])), 'Checkpoint rollback or fork');
  requireValue(sameArray(snapshot.members, state.members), 'Ordered members do not match the log');
  const index = state.members.indexOf(commitment);
  const proof = index === -1 ? null : state.tree.generateProof(index);
  requireValue(!proof || state.tree.verifyProof(proof), 'LeanIMT inclusion proof failed');
  return { included: Boolean(proof), proof, root: state.root, count: state.count, length,
    checkpointId: hashValue(snapshot.checkpoint[0]), checkpoint: snapshot.checkpoint };
}
