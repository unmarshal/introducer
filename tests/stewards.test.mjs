import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { digest, hex, publicKey, randomBytes, signAdminRequest, utf8ToBytes, verifyValue } from '../sdk/crypto.mjs';
import { coordinatorEndpoint } from '../sdk/member.mjs';
import { loadAdminKey } from '../stewards/admin-key.mjs';
import { decideIssuance, decideLookup, decideOpenEpoch } from '../stewards/core.mjs';

// Coordinator routes preserve the base path and the exact escaped signing path.
{
  const bases = [
    ['http://127.0.0.1:8787', 'http://127.0.0.1:8787/v1'],
    ['https://coord.example/', 'https://coord.example/v1'],
    ['https://coord.example///', 'https://coord.example/v1'],
    ['https://coord.example/v1', 'https://coord.example/v1'],
    ['https://coord.example/v1///', 'https://coord.example/v1'],
    ['https://coord.proxeny.io/v1/c/community-poc', 'https://coord.proxeny.io/v1/c/community-poc'],
    ['https://coord.proxeny.io/v1/c/community-poc///', 'https://coord.proxeny.io/v1/c/community-poc'],
    ['https://coord.proxeny.io/v1/c/community%2Dpoc/', 'https://coord.proxeny.io/v1/c/community%2Dpoc'],
  ];
  const seed = new Uint8Array(32).fill(1);
  for (const [base, prefix] of bases) {
    for (const route of ['/manifest', '/redeem', '/epochs/1/snapshot', '/board/posts', '/epochs/1/mailbox?tag=abcd']) {
      assert.equal(coordinatorEndpoint(base, route), prefix + route);
    }
    for (const route of ['/admin/epochs', '/admin/seal', '/admin/hide']) {
      const path = new URL(coordinatorEndpoint(base, route)).pathname;
      assert.equal(path, new URL(prefix).pathname + route);
      const body = '{"epoch":1}';
      const nonce = 'ab'.repeat(16);
      const headers = signAdminRequest(seed, { deploymentId: 'community-poc', method: 'POST', path, body, timestamp: 123, nonce });
      const payload = ['proxeny-admin-v1', 'steward:community-poc', 'POST', path, '123', nonce, digest(utf8ToBytes(body))];
      assert(verifyValue(publicKey(seed), payload, headers['x-admin-sig']));
      assert(!verifyValue(publicKey(seed), [...payload.slice(0, 3), '/admin/epochs', ...payload.slice(4)], headers['x-admin-sig']));
    }
  }
  for (const base of [
    undefined, null, 1, '', 'not a URL', '/v1', 'https://', 'https:///coord.example',
    'ftp://coord.example', 'https://user:password@coord.example', 'https://coord.example?x=1',
    'https://coord.example#fragment', ' https://coord.example', 'https://coord.example/\n',
    'https://coord.example/v1/../other', 'https://coord.example/v1/%2e%2e/other',
    'https://coord.example/v1/\\other', 'https://coord.example/v1/%2fother', 'https://coord.example/v1/%zz',
  ]) {
    assert.throws(() => coordinatorEndpoint(base, '/manifest'), /coordinator|credentials/iu);
  }
  for (const route of [
    undefined, null, 1, '', 'manifest', 'https://other.example/manifest', '//other.example/manifest',
    '/v1/manifest', '/v1', '/../manifest', '/epochs/../../manifest', '/%2e%2e/manifest',
    '/%2fmanifest', '/\\manifest', '/manifest#fragment', '/manifest\n', '/manifest?tag=%zz',
  ]) {
    assert.throws(() => coordinatorEndpoint('https://coord.example/v1/c/community-poc', route), /coordinator/iu);
  }
  for (const path of ['/v1/c/other/admin/epochs', '/v1/c/community-poc/admin/delete', '/v1/admin/epochs?x=1']) {
    assert.throws(() => signAdminRequest(seed, {
      deploymentId: 'community-poc', method: 'POST', path, body: '{}', timestamp: 123, nonce: 'ab'.repeat(16),
    }), /path/iu);
  }
}

// Environment aliases and public-key pinning fail before persisting a bad key.
{
  const root = mkdtempSync(join(tmpdir(), 'proxeny-admin-key-'));
  const seed = new Uint8Array(32).fill(1);
  const seedHex = hex(seed);
  const pubkey = publicKey(seed);
  const otherSeed = '02'.repeat(32);
  try {
    for (const [name, environment] of [
      ['seed', { STEWARD_ADMIN_SEED: seedHex }],
      ['hex', { STEWARD_ADMIN_SEED_HEX: seedHex, STEWARD_ADMIN_PUBKEY: pubkey }],
      ['both', { STEWARD_ADMIN_SEED: seedHex, STEWARD_ADMIN_SEED_HEX: seedHex, STEWARD_ADMIN_PUBKEY: pubkey }],
    ]) {
      const dataDir = join(root, name);
      const key = loadAdminKey(dataDir, undefined, environment);
      assert.equal(key.publicKey, pubkey);
      assert.deepEqual(key.seed, seed);
      key.seed.fill(0);
      assert.equal(readFileSync(join(dataDir, 'admin-seed.hex'), 'utf8'), seedHex + '\n');
      const reloaded = loadAdminKey(dataDir, undefined, { STEWARD_ADMIN_PUBKEY: pubkey });
      assert.equal(reloaded.publicKey, pubkey);
      reloaded.seed.fill(0);
      assert.throws(() => loadAdminKey(dataDir, otherSeed, {}), /differs from persisted key/u);
      assert.throws(() => loadAdminKey(dataDir, undefined, { STEWARD_ADMIN_PUBKEY: '00'.repeat(32) }), /STEWARD_ADMIN_PUBKEY/u);
    }
    for (const [name, environment, expected] of [
      ['conflict', { STEWARD_ADMIN_SEED: seedHex, STEWARD_ADMIN_SEED_HEX: otherSeed }, /Conflicting/u],
      ['mismatch', { STEWARD_ADMIN_SEED_HEX: seedHex, STEWARD_ADMIN_PUBKEY: '00'.repeat(32) }, /STEWARD_ADMIN_PUBKEY/u],
      ['invalid-seed', { STEWARD_ADMIN_SEED_HEX: '' }, /Invalid hex/u],
      ['invalid-pubkey', { STEWARD_ADMIN_SEED_HEX: seedHex, STEWARD_ADMIN_PUBKEY: 'bad' }, /Invalid hex/u],
    ]) {
      const dataDir = join(root, name);
      assert.throws(() => loadAdminKey(dataDir, undefined, environment), expected);
      assert(!existsSync(join(dataDir, 'admin-seed.hex')));
    }
    assert.throws(() => loadAdminKey(join(root, 'explicit-conflict'), seedHex, {
      STEWARD_ADMIN_SEED: seedHex, STEWARD_ADMIN_SEED_HEX: otherSeed,
    }), /Conflicting/u);
    const generated = loadAdminKey(join(root, 'generated'), undefined, {});
    const reloaded = loadAdminKey(join(root, 'generated'), undefined, {});
    assert.deepEqual(reloaded, generated);
    generated.seed.fill(0);
    reloaded.seed.fill(0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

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

console.log('Coordinator endpoints, administrator keys, and pure functional core unit tests passed');
