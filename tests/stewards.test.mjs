import assert from 'node:assert/strict';
import { publicKey, randomBytes } from '../sdk/crypto.mjs';
import { decideIssuance, decideLookup, decideOpenEpoch } from '../stewards/core.mjs';

// Standing Directory pure lookup, issuance, and open-epoch decisions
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
