import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { digest, hex, publicKey, randomBytes, signAdminRequest, utf8ToBytes, verifyValue } from '../sdk/crypto.mjs';
import { coordinatorEndpoint } from '../sdk/member.mjs';
import { loadAdminKey } from '../stewards/admin-key.mjs';
import { decideIssuance, decideLookup, decideOpenEpoch } from '../stewards/core.mjs';
import {
  createStewards, decryptEscrow, encryptEscrow, makeDecryptionShare, MAX_STEWARDS,
  parseQuorumPolicy, signRevocation, verifyRevocationQuorum,
} from '../sdk/escrow.mjs';
import { listen, send } from '../sdk/http.mjs';
import { startStewards } from '../stewards/server.mjs';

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

// Policies and quorum inputs are parsed before cryptographic verification.
assert.equal(MAX_STEWARDS, 15);
assert.deepEqual(parseQuorumPolicy(), { threshold: 3, total: 5 });
assert.deepEqual(parseQuorumPolicy({ threshold: 1 }), { threshold: 1, total: 5 });
for (const policy of [
  { threshold: 0, total: 3 }, { threshold: 4, total: 3 }, { threshold: 1, total: 16 },
  { threshold: -1, total: 3 }, { threshold: 1.5, total: 3 }, { threshold: 1, total: 2.5 },
  { threshold: '2', total: 3 }, { threshold: 2, total: '3' }, { threshold: null, total: 3 },
  { threshold: NaN, total: 3 }, { threshold: 1, total: Infinity }, { threshold: 1, total: 0 },
]) {
  assert.throws(() => parseQuorumPolicy(policy), /Invalid steward/u);
  assert.throws(() => createStewards(policy), /Invalid steward/u);
}

const D = 'steward-quorum-test';
const plaintext = { person_ref: 'Alice', pseudonym_id: 'ab'.repeat(16) };
const tamper = proof => ({ ...proof, z: proof.z === '1' ? '2' : '1' });
for (const [threshold, total, subsets] of [
  [1, 1, [[0]]],
  [1, 3, [[0], [1], [2], [0, 1, 2]]],
  [2, 3, [[0, 1], [0, 2], [1, 2], [0, 1, 2]]],
  [3, 5, [[0, 1, 2], [0, 2, 4], [1, 3, 4], [0, 1, 2, 3], [0, 1, 2, 3, 4]]],
  [2, 15, [[0, 14], [7, 14]]],
  [15, 15, [Array.from({ length: 15 }, (_, index) => index)]],
]) {
  const setup = createStewards({ threshold, total });
  assert.equal(setup.threshold, threshold);
  assert.equal(setup.total, total);
  assert.deepEqual(setup.shares.map(share => share.index), Array.from({ length: total }, (_, index) => index + 1));
  assert(setup.shares.every(share => BigInt(share.scalar) > 0n));
  if (threshold === 1) {
    for (const share of setup.shares) {
      assert.equal(share.scalar, setup.shares[0].scalar);
      assert.deepEqual(share.publicShare, setup.PK_stewards);
    }
  }
  const quorum = { threshold, shares: setup.shares.map(({ index, publicShare }) => ({ index, publicShare })) };
  const blob = await encryptEscrow(D, setup.PK_stewards, plaintext);
  const proofs = setup.shares.map(share => makeDecryptionShare(D, blob, share));
  const signatures = setup.shares.map(share => signRevocation(D, plaintext.pseudonym_id, share));
  for (const subset of subsets) {
    assert.deepEqual(await decryptEscrow(D, blob, subset.map(i => proofs[i]), quorum), plaintext);
    verifyRevocationQuorum(D, plaintext.pseudonym_id, subset.map(i => signatures[i]), quorum);
  }
  // Every single share is insufficient in 2-of-3, and every t-1 set is insufficient generally.
  for (let offset = 0; offset <= total - threshold + 1; offset++) {
    await assert.rejects(decryptEscrow(D, blob, proofs.slice(offset, offset + threshold - 1), quorum), /At least/u);
    assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id,
      signatures.slice(offset, offset + threshold - 1), quorum), /At least/u);
  }
  const chosenProofs = proofs.slice(0, threshold);
  const chosenSignatures = signatures.slice(0, threshold);
  await assert.rejects(decryptEscrow(D, blob, [tamper(proofs[0]), ...chosenProofs.slice(1)], quorum), /Invalid DLEQ/u);
  assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id,
    [tamper(signatures[0]), ...chosenSignatures.slice(1)], quorum), /Invalid steward revocation signature/u);
  await assert.rejects(decryptEscrow(D + '-other', blob, chosenProofs, quorum), /Invalid DLEQ/u);
  assert.throws(() => verifyRevocationQuorum(D, 'cd'.repeat(16), chosenSignatures, quorum), /Invalid steward revocation signature/u);
  if (threshold >= 2) {
    await assert.rejects(decryptEscrow(D, blob, [proofs[0], ...chosenProofs.slice(0, -1)], quorum), /Duplicate steward/u);
    assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id,
      [signatures[0], ...chosenSignatures.slice(0, -1)], quorum), /Duplicate steward/u);
  }
  await assert.rejects(decryptEscrow(D, blob, [...proofs, proofs[0]], quorum), /Too many/u);
  assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id, [...signatures, signatures[0]], quorum), /Too many/u);

  if (threshold === 2 && total === 3) {
    for (const invalid of [
      undefined, setup.shares, {}, { shares: quorum.shares }, { threshold, shares: null },
      { threshold: 0, shares: quorum.shares }, { threshold: 4, shares: quorum.shares },
      { threshold: 1.5, shares: quorum.shares }, { threshold: '2', shares: quorum.shares },
      { threshold, shares: [] }, { threshold, shares: [quorum.shares[0], quorum.shares[0], quorum.shares[2]] },
      ...[0, 4, 16, 1.5, '1'].map(index => ({ threshold, shares: [{ ...quorum.shares[0], index }, ...quorum.shares.slice(1)] })),
      { threshold: 1, shares: Array.from({ length: 16 }, (_, index) => ({ ...quorum.shares[0], index: index + 1 })) },
    ]) {
      await assert.rejects(decryptEscrow(D, blob, chosenProofs, invalid), /steward/iu);
      assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id, chosenSignatures, invalid), /steward/iu);
    }
    for (const index of [0, 4, 16, 1.5, '1']) {
      await assert.rejects(decryptEscrow(D, blob, [{ ...proofs[0], index }, proofs[1]], quorum), /Invalid DLEQ/u);
      assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id,
        [{ ...signatures[0], index }, signatures[1]], quorum), /Invalid steward revocation signature/u);
    }
    for (const index of [0, 16, 1.5, '1']) {
      const invalid = { ...setup.shares[0], index };
      assert.throws(() => makeDecryptionShare(D, blob, invalid), /Invalid steward index/u);
      assert.throws(() => signRevocation(D, plaintext.pseudonym_id, invalid), /Invalid steward index/u);
    }
    for (const invalid of [undefined, null, {}]) {
      await assert.rejects(decryptEscrow(D, blob, invalid, quorum), /Invalid steward/u);
      assert.throws(() => verifyRevocationQuorum(D, plaintext.pseudonym_id, invalid, quorum), /Invalid steward/u);
    }
    // Quorum order is immaterial: indices, not array positions, bind shares.
    assert.deepEqual(await decryptEscrow(D, blob, chosenProofs, { threshold, shares: [...quorum.shares].reverse() }), plaintext);
  }
}
console.log('Configurable quorum encryption, DLEQ, revocation, and boundary tests passed');

// Startup reads explicit options/environment, pins persisted policy, and exposes it via HTTP.
{
  const root = mkdtempSync(join(tmpdir(), 'proxeny-steward-quorum-'));
  const savedEnvironment = {
    STEWARD_THRESHOLD: process.env.STEWARD_THRESHOLD,
    STEWARD_COUNT: process.env.STEWARD_COUNT,
  };
  function setEnvironment(threshold, total) {
    for (const [name, value] of Object.entries({ STEWARD_THRESHOLD: threshold, STEWARD_COUNT: total })) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
  const coordinator = await listen(0, (_req, res) => send(res, { active_epoch: null }));
  const options = { port: 0, D, coordinatorUrl: coordinator.url };
  async function readSetup(dataDir, policy = {}) {
    const service = await startStewards({ ...options, dataDir, ...policy });
    try {
      const response = await fetch(service.url + '/api/stewards/setup');
      assert.equal(response.status, 200);
      return await response.json();
    } finally {
      await new Promise(resolve => service.server.close(resolve));
      service.db.close();
    }
  }
  try {
    for (const [threshold, total] of [[2, 3], [1, 1]]) {
      const dataDir = join(root, threshold + '-of-' + total);
      setEnvironment(String(threshold), String(total));
      const setup = await readSetup(dataDir);
      assert.equal(setup.threshold, threshold);
      assert.equal(setup.total, total);
      assert.equal(setup.shares.length, total);
      const path = join(dataDir, 'steward-shares.json');
      const original = readFileSync(path, 'utf8');
      assert.deepEqual(JSON.parse(original), {
        threshold, total, PK_stewards: setup.PK_stewards, shares: setup.shares,
      });
      assert.deepEqual(await readSetup(dataDir), setup);
      setEnvironment(undefined, undefined);
      assert.deepEqual(await readSetup(dataDir), setup);
      // An omitted setting uses persisted metadata, even when the default would differ.
      assert.deepEqual(await readSetup(dataDir, { total }), setup);
      assert.deepEqual(await readSetup(dataDir, { threshold }), setup);
      for (const mismatch of [{ threshold: threshold + 1 }, { total: total + 1 }]) {
        await assert.rejects(startStewards({ ...options, dataDir, ...mismatch }), /differs from persisted/u);
      }
      setEnvironment(String(threshold + 1), undefined);
      await assert.rejects(startStewards({ ...options, dataDir }), /differs from persisted/u);
      setEnvironment(undefined, String(total + 1));
      await assert.rejects(startStewards({ ...options, dataDir }), /differs from persisted/u);
      assert.equal(readFileSync(path, 'utf8'), original);
      // Explicit options take precedence over environment fallbacks.
      setEnvironment('3', '5');
      assert.deepEqual(await readSetup(dataDir, { threshold, total }), setup);
      setEnvironment(undefined, undefined);
      for (const corrupt of [
        { ...JSON.parse(original), threshold: 0 },
        { ...JSON.parse(original), total: total + 1 },
        { ...JSON.parse(original), shares: [] },
        { PK_stewards: setup.PK_stewards, shares: setup.shares },
      ]) {
        writeFileSync(path, JSON.stringify(corrupt));
        await assert.rejects(startStewards({ ...options, dataDir }), /Invalid steward/u);
        assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), corrupt);
      }
      writeFileSync(path, original);
    }
    setEnvironment(undefined, undefined);
    const defaults = await readSetup(join(root, 'defaults'));
    assert.equal(defaults.threshold, 3);
    assert.equal(defaults.total, 5);
    const explicit = await readSetup(join(root, 'explicit'), { threshold: 2, total: 3 });
    assert.equal(explicit.threshold, 2);
    assert.equal(explicit.total, 3);
    for (const [threshold, total] of [['1', undefined], [undefined, '3']]) {
      setEnvironment(threshold, total);
      const partial = await readSetup(join(root, 'partial-' + threshold + '-' + total));
      assert.equal(partial.threshold, Number(threshold ?? 3));
      assert.equal(partial.total, Number(total ?? 5));
    }
    for (const value of ['abc', '2.5', '0', '-1', '+2', '02', ' 2', '2 ', '2\n', '', '2e0', '0x2', '9007199254740993']) {
      for (const [threshold, total] of [[value, '3'], ['1', value]]) {
        setEnvironment(threshold, total);
        await assert.rejects(startStewards({ ...options, dataDir: join(root, 'invalid-env') }), /Invalid STEWARD_/u);
        assert(!existsSync(join(root, 'invalid-env', 'steward-shares.json')));
      }
    }
    for (const [threshold, total] of [['4', '3'], ['1', '16']]) {
      setEnvironment(threshold, total);
      await assert.rejects(startStewards({ ...options, dataDir: join(root, 'invalid-policy') }), /Invalid steward/u);
      assert(!existsSync(join(root, 'invalid-policy', 'steward-shares.json')));
    }
    setEnvironment(undefined, undefined);
    for (const policy of [{ threshold: '2', total: 3 }, { threshold: 1, total: 2.5 }, { threshold: 0, total: 3 }]) {
      await assert.rejects(startStewards({ ...options, dataDir: join(root, 'invalid-options'), ...policy }), /Invalid/u);
    }
  } finally {
    setEnvironment(savedEnvironment.STEWARD_THRESHOLD, savedEnvironment.STEWARD_COUNT);
    await new Promise(resolve => coordinator.server.close(resolve));
    rmSync(root, { recursive: true, force: true });
  }
}
console.log('Steward startup, persistence, environment parsing, and policy mismatch tests passed');
console.log('Coordinator endpoints, administrator keys, and pure functional core unit tests passed');
