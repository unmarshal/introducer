import assert from 'node:assert/strict';
import {
  aggregatePollTallies, decideIntroAction, decideIntroDeposit, decideRedemption,
  formatIntroStatus, planSeal,
} from './coordinator/core.mjs';
import { newEpochState } from './lib/history.mjs';
import { publicKey, randomBytes } from './lib/crypto.mjs';
import { decideIssuance, decideLookup, decideOpenEpoch } from './stewards/core.mjs';

// 1. Coordinator pure redemption precedence (EVENT.md)
{
  const base = {
    epoch: 1,
    activeEpoch: 1,
    config: { opens: 100, closes: 200 },
    now: 150,
    exactPending: false,
    commitmentPendingOrSealed: false,
    tokenSpent: false,
    spentCount: 0,
    signatureValid: true,
  };

  assert.deepEqual(decideRedemption({ ...base, exactPending: true, now: 999, signatureValid: false }), { status: 'accepted', persist: false });
  assert.deepEqual(decideRedemption({ ...base, commitmentPendingOrSealed: true, tokenSpent: true }), { status: 'already-enrolled', persist: false });
  assert.deepEqual(decideRedemption({ ...base, tokenSpent: true }), { status: 'used', persist: false });
  assert.deepEqual(decideRedemption({ ...base, now: 200 }), { status: 'invalid', persist: false });
  assert.deepEqual(decideRedemption({ ...base, signatureValid: false }), { status: 'invalid', persist: false });
  assert.deepEqual(decideRedemption({ ...base, spentCount: 5000 }), { status: 'invalid', persist: false });
  assert.deepEqual(decideRedemption(base), { status: 'accepted', persist: true });
}

// 2. Coordinator pure seal planner
{
  const state = newEpochState('aa'.repeat(32));
  state.minted = 5000;
  const empty = planSeal({ D: 'test-d', fingerprint: 'aa'.repeat(32), state, shuffledBatch: [] });
  assert.equal(empty.added, 0);
  assert.equal(empty.entry, null);

  const nonEmpty = planSeal({ D: 'test-d', fingerprint: 'aa'.repeat(32), state, shuffledBatch: ['11', '22'] });
  assert.equal(nonEmpty.added, 2);
  assert.deepEqual(nonEmpty.memberRows, [{ position: 0, commitment: '11' }, { position: 1, commitment: '22' }]);
  assert.equal(nonEmpty.entry[6], 'append');
}

// 3. Coordinator pure introduction escrow transitions & package release gating
{
  const reqPub = publicKey(randomBytes(32));
  const respPub = publicKey(randomBytes(32));
  assert.deepEqual(
    decideIntroDeposit({ existing: null, role: 'requester', reqSigPub: reqPub, respSigPub: respPub, pkgHash: '11'.repeat(32) }),
    { action: 'insert-and-update', prefix: 'req' },
  );

  const uncommittedRow = {
    hid: 'aa'.repeat(32),
    epoch: 1,
    req_sig_pub: reqPub,
    resp_sig_pub: respPub,
    req_ephem_pub: 'bb'.repeat(32),
    req_iv_hex: 'cc'.repeat(12),
    req_ciphertext_hex: 'dd'.repeat(40),
    req_pkg_hash: '11'.repeat(32),
    resp_ephem_pub: 'ee'.repeat(32),
    resp_iv_hex: 'ff'.repeat(12),
    resp_ciphertext_hex: '22'.repeat(40),
    resp_pkg_hash: '33'.repeat(32),
    req_accepted: 1,
    resp_accepted: 0,
    committed: 0,
    req_acked: 0,
    resp_acked: 0,
  };
  const beforeCommit = formatIntroStatus(uncommittedRow);
  assert.equal(beforeCommit.req_package, undefined);
  assert.equal(beforeCommit.resp_package, undefined);

  assert.throws(() => decideIntroAction({ row: uncommittedRow, role: 'requester', isAck: true, signatureValid: true }), /accept first/u);
  assert.deepEqual(
    decideIntroAction({ row: { ...uncommittedRow, committed: 1 }, role: 'requester', isAck: true, signatureValid: true }),
    { action: 'ack', prefix: 'req', peer: 'resp' },
  );

  const afterCommit = formatIntroStatus({ ...uncommittedRow, committed: 1 });
  assert.equal(afterCommit.req_package.ephem_pub, 'bb'.repeat(32));
  assert.equal(afterCommit.resp_package.ephem_pub, 'ee'.repeat(32));
}

// 4. Pure poll tally aggregation
{
  const polls = aggregatePollTallies(
    [{ poll_id: 'p1', option_count: 3 }],
    [{ poll_id: 'p1', option_index: 0, count: 2 }, { poll_id: 'p1', option_index: 2, count: 5 }],
  );
  assert.deepEqual(polls[0].tallies, [2, 0, 5]);
  assert.equal(polls[0].total_votes, 7);
}

// 5. Standing Directory pure lookup, issuance, and open-epoch decisions
{
  const pub = publicKey(randomBytes(32));
  assert.deepEqual(
    decideLookup({
      challenge: { nonce: 'n1', auth_pubkey: pub, expires: 200 },
      authPubkey: pub,
      now: 150,
      signatureValid: true,
      member: null,
    }),
    { deleteNonce: 'n1', result: { pseudonym_id: null, standing: 'unregistered' } },
  );
  assert.throws(() => decideLookup({
    challenge: { nonce: 'n1', auth_pubkey: pub, expires: 150 },
    authPubkey: pub,
    now: 150,
    signatureValid: true,
    member: null,
  }), /expired/u);

  const key = { key_id: 'aa'.repeat(32), opens: 100, closes: 200, board_key: 'bb'.repeat(32) };
  assert.throws(() => decideIssuance({
    member: { standing: 'revoked' },
    signatureValid: true,
    epoch: 1,
    activeEpoch: 1,
    epochKey: key,
    keyId: key.key_id,
    now: 150,
    savedLedgerRow: null,
    blindedHash: 'cc'.repeat(32),
    issuedCount: 0,
  }), { status: 403, message: 'revoked' });

  assert.deepEqual(decideIssuance({
    member: { standing: 'active' },
    signatureValid: true,
    epoch: 1,
    activeEpoch: 1,
    epochKey: key,
    keyId: key.key_id,
    now: 150,
    savedLedgerRow: { blinded_msg_hash: 'cc'.repeat(32), blind_sig: 'dd'.repeat(384) },
    blindedHash: 'cc'.repeat(32),
    issuedCount: 1,
  }), { action: 'retry', blind_sig: 'dd'.repeat(384), board_key: key.board_key });

  assert.deepEqual(
    decideOpenEpoch({ remoteD: 'd1', D: 'd1', remoteActiveEpoch: 1, epoch: 2, hasLocalKey: false }),
    { needsKeyGeneration: true },
  );
}

console.log('Pure functional core unit tests passed');
