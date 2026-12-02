import { hashValue, isHex, validEpoch, validPublicKey } from '../lib/crypto.mjs';
import { applyEntry, checkpointPayload, epochManifest, FIELD, makeEntry, MAX_LEAVES, newEpochState } from '../lib/history.mjs';
import { demand, fields } from '../lib/http.mjs';
import { slotLimits, ZK_DEPTH } from '../lib/zk.mjs';

// BN254 base-field modulus for Groth16 curve coordinates.
const BN254_FQ = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;

export function isWithinWindow({ opens, closes }, now) {
  return opens <= now && now < closes;
}

export function isCanonicalScalar(value, modulus) {
  return typeof value === 'string'
    && /^(0|[1-9][0-9]{0,76})$/u.test(value)
    && value.trim() === value
    && BigInt(value) < modulus;
}

export function validateEncryptedEnvelope(value, paddedSize, requireEphemeralKey = false) {
  demand(isHex(value.iv_hex, 12), 'Invalid encrypted envelope IV');
  demand(isHex(value.ciphertext_hex, paddedSize + 16), 'Invalid encrypted envelope ciphertext');
  if (requireEphemeralKey) {
    demand(
      isHex(value.ephem_pub, 32) && value.ephem_pub !== '00'.repeat(32),
      'Invalid encrypted envelope ephemeral key',
    );
  }
}

// --- Pure redemption & sealing state transitions (EVENT.md precedence) ---

/**
 * Pure first-match redemption decision (EVENT.md).
 * Returns { status, persist } with no I/O or hidden clock reads.
 */
export function decideRedemption({
  epoch,
  activeEpoch,
  config,
  now,
  exactPending,
  commitmentPendingOrSealed,
  tokenSpent,
  spentCount,
  signatureValid,
}) {
  if (exactPending) {
    return { status: 'accepted', persist: false };
  }
  if (commitmentPendingOrSealed) {
    return { status: 'already-enrolled', persist: false };
  }
  if (tokenSpent) {
    return { status: 'used', persist: false };
  }
  const eligible = epoch === activeEpoch
    && isWithinWindow(config, now)
    && spentCount < MAX_LEAVES
    && signatureValid;
  if (!eligible) {
    return { status: 'invalid', persist: false };
  }
  return { status: 'accepted', persist: true };
}

/**
 * Pure epoch registration and cutover planner.
 */
export function planEpochRegistration({
  D,
  K,
  activeEpoch,
  existing,
  epoch,
  spki,
  parsedKey,
  opens,
  closes,
  activate,
  now,
  keyConflict,
}) {
  const active = activeEpoch ?? 0;
  let config = existing;
  let newEpoch = null;
  let mintEntry = null;

  if (config) {
    demand(!parsedKey || config.spki === spki, 'Epoch RSA key is already pinned', 409);
    const windowMatches = (opens === undefined || config.opens === opens)
      && (closes === undefined || config.closes === closes);
    demand(windowMatches, 'Epoch validity window is already pinned', 409);
  } else {
    demand(parsedKey && validEpoch(opens) && validEpoch(closes) && opens < closes, 'Epoch requires RSA SPKI and validity window');
    demand(epoch === active + 1, 'Epochs must open in order', 409);
    demand(!keyConflict, 'RSA key already belongs to another epoch', 409);

    config = { epoch, spki, key_id: parsedKey.key_id, opens, closes };
    config.fingerprint = hashValue(epochManifest(D, K, config));
    newEpoch = config;

    const genesisState = newEpochState(config.fingerprint);
    mintEntry = makeEntry(D, config.fingerprint, genesisState, 'mint', [], MAX_LEAVES);
  }

  let shouldActivate = false;
  let sealOutgoingEpoch = null;
  if (activate && epoch > active) {
    demand(epoch === active + 1 && isWithinWindow(config, now), 'Epoch cannot cut over outside its validity window', 409);
    shouldActivate = true;
    if (active > 0) {
      sealOutgoingEpoch = active;
    }
  }

  return { config, newEpoch, mintEntry, shouldActivate, sealOutgoingEpoch };
}

/**
 * Pure append-seal computation given an already-shuffled batch and replayed state.
 */
export function planSeal({ D, fingerprint, state, shuffledBatch }) {
  if (shuffledBatch.length === 0) {
    return { added: 0, memberRows: [], entry: null, sequence: state.length, payload: checkpointPayload(D, fingerprint, state) };
  }

  const startPos = state.count;
  const memberRows = shuffledBatch.map((commitment, offset) => ({ position: startPos + offset, commitment }));
  const entry = makeEntry(D, fingerprint, state, 'append', shuffledBatch);
  applyEntry(D, fingerprint, state, entry);

  return {
    added: shuffledBatch.length,
    memberRows,
    entry,
    sequence: state.length,
    payload: checkpointPayload(D, fingerprint, state),
  };
}

// --- Pure Semaphore proof & community action validation ---

export function validateProofStatement({ epoch, activeEpoch, sealedRoot, proof, expectedScope, expectedMessage }) {
  demand(validEpoch(epoch) && epoch === activeEpoch, 'Epoch is not active', 409);
  fields(proof, ['merkleTreeDepth', 'merkleTreeRoot', 'nullifier', 'message', 'scope', 'points']);

  demand(proof.merkleTreeDepth === ZK_DEPTH, 'Invalid Semaphore proof depth');
  demand(isCanonicalScalar(proof.merkleTreeRoot, FIELD), 'Invalid Semaphore proof root');
  demand(isCanonicalScalar(proof.nullifier, FIELD), 'Invalid Semaphore proof nullifier');
  demand(
    Array.isArray(proof.points) && proof.points.length === 8 && proof.points.every(pt => isCanonicalScalar(pt, BN254_FQ)),
    'Invalid Semaphore proof encoding',
  );
  demand(proof.merkleTreeRoot !== '0' && sealedRoot === proof.merkleTreeRoot, 'Proof must use the latest sealed root', 403);
  demand(
    proof.scope === expectedScope && proof.message === expectedMessage,
    'Semaphore proof scope or message does not match',
    403,
  );
}

export function validateRateLimitParams({ period, currentPeriod, kind, slot }) {
  demand(period === currentPeriod, 'Invalid UTC period');
  demand(Number.isInteger(slot) && slot >= 0 && slot < slotLimits[kind], 'Invalid slot');
}

// --- Pure introduction escrow state transitions ---

export function formatIntroStatus(row) {
  const {
    hid, epoch, req_pkg_hash, resp_pkg_hash,
    req_accepted, resp_accepted, committed, req_acked, resp_acked,
  } = row;

  const status = {
    hid,
    epoch,
    has_req_deposit: req_pkg_hash !== null,
    has_resp_deposit: resp_pkg_hash !== null,
    req_pkg_hash,
    resp_pkg_hash,
    req_accepted,
    resp_accepted,
    committed,
    req_acked,
    resp_acked,
  };

  // Contact packages are released strictly after both deposits and both acceptances commit.
  if (committed === 1) {
    for (const prefix of ['req', 'resp']) {
      if (row[prefix + '_ciphertext_hex'] !== null) {
        status[prefix + '_package'] = {
          ephem_pub: row[prefix + '_ephem_pub'],
          iv_hex: row[prefix + '_iv_hex'],
          ciphertext_hex: row[prefix + '_ciphertext_hex'],
        };
      }
    }
  }

  return status;
}

export function decideIntroDeposit({ existing, role, reqSigPub, respSigPub, pkgHash }) {
  demand(validPublicKey(reqSigPub) && validPublicKey(respSigPub) && reqSigPub !== respSigPub, 'Invalid introduction keys');
  const prefix = role === 'responder' ? 'resp' : 'req';

  if (existing) {
    demand(existing.req_sig_pub === reqSigPub && existing.resp_sig_pub === respSigPub, 'Introduction keys do not match', 409);
    const savedHash = existing[prefix + '_pkg_hash'];
    demand(savedHash === null || savedHash === pkgHash, 'A package was already deposited for this role', 409);
    if (savedHash === pkgHash) {
      return { action: 'noop', prefix };
    }
    return { action: 'update', prefix };
  }

  return { action: 'insert-and-update', prefix };
}

export function decideIntroAction({ row, role, isAck, signatureValid }) {
  demand(row && row.req_pkg_hash && row.resp_pkg_hash, 'Both parties must deposit first', 409);
  demand(signatureValid, 'Invalid introduction signature', 403);

  const prefix = role === 'requester' ? 'req' : 'resp';
  const peer = role === 'requester' ? 'resp' : 'req';

  if (isAck) {
    demand(row.committed === 1, 'Both parties must accept first', 409);
    return { action: 'ack', prefix, peer };
  }
  return { action: 'accept', prefix, peer };
}

// --- Pure poll tally aggregation ---

export function aggregatePollTallies(pollRows, voteCounts) {
  const polls = pollRows.map(row => ({
    ...row,
    tallies: Array(row.option_count).fill(0),
    total_votes: 0,
  }));
  const byId = new Map(polls.map(poll => [poll.poll_id, poll]));

  for (const { poll_id, option_index, count } of voteCounts) {
    const poll = byId.get(poll_id);
    if (poll) {
      poll.tallies[option_index] = count;
      poll.total_votes += count;
    }
  }
  return polls;
}
