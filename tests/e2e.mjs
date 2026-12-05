import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { DatabaseSync } from 'node:sqlite';
import { createServer } from 'node:net';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { build, communityConfig } from '../scripts/build.mjs';
import { startCoordinator } from './coordinator-process.mjs';
import { startStewards } from '../stewards/server.mjs';
import { startPwa } from '../pwa/serve.mjs';
import { x25519 } from '@noble/curves/ed25519.js';
import {
  blindRenewal, derive, inviteCodeHash, decodePhrase, digest, directoryIdentity, generatePhrase, hashValue, hex, importEpochKey,
  issueRequest, lookupRequest, membershipCommitment, publicKey, randomBytes, signAdminRequest, signValue, unblindRenewal, unhex, verifyValue,
} from '../sdk/crypto.mjs';
import { listen, send } from '../sdk/http.mjs';
import { decryptEscrow, encryptEscrow, makeDecryptionShare, newPseudonym, signRevocation } from '../sdk/escrow.mjs';
import { trustManifest, VerificationError, VerificationFailure, verifySnapshot } from '../sdk/history.mjs';
import { api, adminCall, adminClient, claimAdminGrant, claimInvite, checkMembership, enrollMember, getManifest, issueMember, lookupMember } from '../sdk/member.mjs';
import { communityClient, deriveReadToken, deriveReadTokenHash, encryptPadded } from '../sdk/community.mjs';
import { commentPayloadDigest, paddedSizes } from '../sdk/community-format.mjs';
import { dmInboxTag, mailboxAad, mailboxPayloadDigest, personaKemPublicKey } from '../sdk/messages.mjs';
import { messageHash, pollScope, proveMembership, scopeHash, terminateZk, utcPeriod, verifyProof, voteMessage } from '../sdk/zk.mjs';

assert.equal(process.versions.node.split('.')[0], '24', 'Use Node 24');
for (const [name, version] of Object.entries({
  '@scure/bip39': '2.0.1', '@semaphore-protocol/identity': '4.14.0', '@zk-kit/lean-imt': '2.2.5',
  '@noble/curves': '2.0.1', '@noble/hashes': '2.0.1', '@noble/post-quantum': '0.7.1', 'poseidon-lite': '0.3.0',
})) {
  const file = new URL('../node_modules/' + name + '/package.json', import.meta.url);
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).version, version, name);
}
for (const name of ['proof', 'group']) {
  const file = new URL('../node_modules/@semaphore-protocol/' + name + '/package.json', import.meta.url);
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).version, '4.14.0');
}
const root = mkdtempSync(join(process.env.TMPDIR ?? tmpdir(), 'proxeny-e2e-'));
process.on('exit', () => rmSync(root, { recursive: true, force: true }));
process.once('SIGINT', () => process.exit(130));
process.once('SIGTERM', () => process.exit(143));
const services = [];
const adminSeed = randomBytes(32);
const D = 'introducer-e2e';
const zeroSignature = '00'.repeat(384);

function expectHttp(status, message) {
  return error => {
    assert.equal(error.status, status);
    assert.match(error.message, message);
    return true;
  };
}
async function unusedPort() {
  const socket = createServer();
  socket.listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const { port } = socket.address();
  await new Promise(resolve => socket.close(resolve));
  return port;
}
function inspectDb(path, expectedColumns, forbidden) {
  const db = new DatabaseSync(path);
  try {
    assert.equal(db.prepare('PRAGMA journal_mode').get().journal_mode, 'wal');
    const tables = db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name").all();
    assert.deepEqual(tables.map(({ name }) => name), Object.keys(expectedColumns).sort());
    for (const { name } of tables) {
      const columns = db.prepare('PRAGMA table_info(' + name + ')').all();
      assert.deepEqual(columns.map(column => column.name), expectedColumns[name]);
      const rows = JSON.stringify(db.prepare('SELECT * FROM ' + name).all());
      for (const secret of forbidden) assert(!rows.includes(secret), name + ' contains cross-boundary data');
    }
    for (const raw of [path, path + '-wal']) {
      // A raw descriptor close in this process can release SQLite's POSIX locks.
      // Inspect bytes in a separate process while the WAL keeper retains its locks.
      const bytes = execFileSync(process.execPath, ['--input-type=module', '-e',
        "import { readFileSync } from 'node:fs'; process.stdout.write(readFileSync(process.argv[1]));", raw],
      { maxBuffer: 16 * 1024 * 1024 });
      assert(bytes.length > 32, raw + ' must contain persisted data');
      for (const secret of forbidden) {
        assert(!bytes.includes(secret), raw + ' contains cross-boundary data');
        if (/^[a-f0-9]{64}$/u.test(secret)) {
          assert(!bytes.includes(Buffer.from(secret, 'hex')), raw + ' contains raw secret bytes');
        }
      }
    }
  } finally {
    db.close();
  }
}

try {
  const branding = { favicon: './brand/mark.svg', image: './brand/mark.svg', imageAlt: 'Sample mark' };
  mkdirSync(join(root, 'pwa', 'brand'), { recursive: true });
  const mark = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 60"><rect width="120" height="60" rx="8" fill="#235a97"/><path d="M40 30h40M60 10v40" stroke="white" stroke-width="4"/></svg>';
  writeFileSync(join(root, 'pwa', 'brand', 'mark.svg'), mark);
  const template = JSON.parse(readFileSync(new URL('../pwa/community.json', import.meta.url), 'utf8'));
  writeFileSync(join(root, 'pwa', 'community.json'), JSON.stringify({ ...template, branding }));
  const buildPaths = await build({ pwaDir: join(root, 'pwa') });
  assert.equal(readFileSync(join(buildPaths.pwaDir, 'brand', 'mark.svg'), 'utf8'), mark);
  for (const file of ['index.html', 'member.js', 'community.json', 'manifest.webmanifest']) assert(existsSync(join(buildPaths.pwaDir, file)));
  const builtIndex = readFileSync(join(buildPaths.pwaDir, 'index.html'), 'utf8');
  assert(builtIndex.includes('<title>' + template.communityName + '</title>'));
  assert(!builtIndex.includes('<title>Member · Proxeny</title>'));
  assert(builtIndex.includes('<meta name="apple-mobile-web-app-title" content="' + template.communityName + '">'));
  const builtManifest = JSON.parse(readFileSync(join(buildPaths.pwaDir, 'manifest.webmanifest'), 'utf8'));
  assert.equal(builtManifest.name, template.communityName);
  assert.equal(builtManifest.short_name, template.communityName.slice(0, 24));

  const pwa = await startPwa({ port: 0, dist: buildPaths.pwaDir });
  services.push(pwa);
  const stewardPort = await unusedPort();
  const coord = await startCoordinator({
    dataDir: join(root, 'coordinator'), D, clientOrigin: pwa.url,
    stewardOrigin: 'http://127.0.0.1:' + stewardPort, stewardPubkey: publicKey(adminSeed),
  });
  services.push(coord);
  const directory = await startStewards({
    port: stewardPort, dataDir: join(root, 'directory'), D, clientOrigin: pwa.url, coordinatorUrl: coord.url,
    adminSeed: hex(adminSeed),
  });
  services.push(directory);
  assert.equal(new Set(services.map(service => service.url)).size, 3);

  const operatorEntropy = randomBytes(16);
  const operatorIdentity = directoryIdentity(operatorEntropy, D);
  const bootstrapAdminKey = (dataDir, authPubkey, label = 'Operator') => JSON.parse(execFileSync(process.execPath,
    ['stewards/server.mjs', 'bootstrap-admin', '--data-dir', dataDir, authPubkey, label], { encoding: 'utf8' }));
  bootstrapAdminKey(join(root, 'directory'), operatorIdentity.auth_pubkey, 'Operator');

  // Verify the actual request target and body, including a percent-escaped tenant.
  const signingProbe = await listen(0, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const payload = ['proxeny-admin-v1', 'steward:' + D, req.method, req.url,
      req.headers['x-admin-timestamp'], req.headers['x-admin-nonce'], digest(body)];
    send(res, { path: req.url, body: JSON.parse(body), valid: verifyValue(publicKey(adminSeed), payload, req.headers['x-admin-sig']) });
  });
  services.push(signingProbe);
  for (const [index, prefix] of ['/v1', '/v1/c/introducer-e2e', '/v1/c/introducer%2De2e'].entries()) {
    const probeDir = join(root, 'signing-probe-' + index);
    const scopedDirectory = await startStewards({
      port: 0, dataDir: probeDir, D, clientOrigin: pwa.url,
      coordinatorUrl: signingProbe.url + prefix + '/', adminSeed: hex(adminSeed),
    });
    services.push(scopedDirectory);
    bootstrapAdminKey(probeDir, operatorIdentity.auth_pubkey, 'Probe');
    const result = await adminClient({ deploymentId: D, directoryUrl: scopedDirectory.url }, operatorEntropy).adminSeal(1);
    assert.deepEqual(result, { path: prefix + '/admin/seal', body: { epoch: 1 }, valid: true });
  }
  console.log('Versioned and tenant coordinator URLs preserve signed HTTP paths');

  const memberFetch = async (url, options) => {
    const response = await fetch(url, { ...options, headers: { ...options.headers, Origin: pwa.url } });
    assert.equal(response.headers.get('Access-Control-Allow-Origin'), pwa.url, url);
    return response;
  };
  const adminConfig = { deploymentId: D, directoryUrl: directory.url };
  const steward = async (path, body) => {
    if (path === 'setup') {
      const [setupInfo, quorumInfo] = await Promise.all([
        adminCall(adminConfig, operatorEntropy, '/api/admin/setup', {}, memberFetch),
        adminCall(adminConfig, operatorEntropy, '/api/admin/quorum', {}, memberFetch),
      ]);
      return { ...setupInfo, ...quorumInfo };
    }
    if (path === 'invites' && body === undefined) {
      return (await adminCall(adminConfig, operatorEntropy, '/api/admin/setup', {}, memberFetch)).invites;
    }
    const routeMap = {
      'invites': '/api/admin/invites/mint',
      'invites/revoke-batch': '/api/admin/invites/revoke',
      'open-epoch': '/api/admin/epochs/open',
    };
    return adminCall(adminConfig, operatorEntropy, routeMap[path] ?? '/api/admin/' + path, body ?? {}, memberFetch);
  };
  const memberAPI = (origin, route, body) => api(origin, route, body, memberFetch);
  const dir = (path, body) => memberAPI(directory.url, '/api/directory/' + path, body);
  const redeem = async body => (await memberAPI(coord.url, '/v1/redeem', body)).status;
  const snapshot = async epoch => {
    const result = await memberAPI(coord.url, '/v1/epochs/' + epoch + '/snapshot');
    assert(!JSON.stringify(result).includes('read_token_hash'));
    return result;
  };
  const communityRoutes = ['personas', 'board', 'comments', 'comment-counts', 'responses', 'mailbox', 'polls', 'intros/' + '12'.repeat(32)];
  const assertAnonymousReadsDenied = async epoch => {
    for (const route of communityRoutes) {
      await assert.rejects(memberAPI(coord.url, '/v1/epochs/' + epoch + '/' + route),
        expectHttp(401, /^Read token required$/u));
    }
  };
  const coordinatorAdmin = (path, body, origin = directory.url) => api(coord.url, '/v1/admin/' + path, body,
    (url, options) => fetch(url, { ...options, headers: { ...options.headers, Origin: origin,
      ...signAdminRequest(adminSeed, {
        deploymentId: D, method: 'POST', path: new URL(url).pathname, body: options.body,
        timestamp: Math.floor(Date.now() / 1000), nonce: hex(randomBytes(16)),
      }),
    } }));
  const seal = epoch => steward('seal', { epoch });

  assert((await api(coord.url, '/v1/health')).ok && (await api(directory.url, '/api/health')).ok);
  assert.equal((await api(coord.url, '/v1/manifest')).active_epoch, null);
  const initialContent = await steward('content');
  const handleSalt = initialContent.handle_salt;
  assert.match(handleSalt, /^[a-f0-9]{64}$/u);
  assert.deepEqual(initialContent, { epoch: null, board_key: null, handle_salt: handleSalt, moderators: [], personas: [], posts: [], comments: [], polls: [] });
  await steward('open-epoch', { epoch: 1 });
  const manifest = await memberAPI(coord.url, '/v1/manifest');
  assert(!JSON.stringify(manifest).includes('read_token_hash'));
  await assertAnonymousReadsDenied(1);
  const config = communityConfig(manifest, coord.url, directory.url);
  writeFileSync(join(buildPaths.pwaDir, 'community.json'), JSON.stringify(config));
  const epoch1 = await getManifest(config, memberFetch);
  assert.equal(epoch1.active_epoch, 1);
  const emptyContent = await steward('content');
  assert.equal(emptyContent.epoch, 1);
  assert.match(emptyContent.board_key, /^[0-9a-f]{64}$/u);
  assert.deepEqual(emptyContent.posts, []);
  assert.deepEqual(emptyContent.polls, []);
  for (const legacy of ['/', '/ui.html', '/stewards.js', '/api/stewards/setup', '/api/stewards/content', '/api/stewards/invites']) {
    const response = await fetch(directory.url + legacy);
    assert.equal(response.status, 404, legacy);
  }
  for (const origin of ['https://other.example', coord.url]) {
    const response = await fetch(directory.url + '/api/admin/content', {
      method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/json' }, body: '{}',
    });
    assert.equal(response.status, 403);
    assert(!JSON.stringify(await response.json()).includes(emptyContent.board_key));
  }
  assert.throws(() => trustManifest({ ...config, manifestFingerprint: '00'.repeat(32) }, manifest), /fingerprint/iu);
  assert(manifest.K_pq && manifest.F_pq && manifest.pq_key_binding_sig && manifest.roster_mldsa_sig);
  const pqConfig = { ...config, pqManifestFingerprint: manifest.F_pq };
  assert.equal(trustManifest(pqConfig, manifest).F_pq, manifest.F_pq);
  assert.throws(() => trustManifest({ ...config, pqManifestFingerprint: '00'.repeat(32) }, manifest), /PQ manifest/iu);
  assert.throws(() => trustManifest(pqConfig, { ...manifest, roster_mldsa_sig: '00'.repeat(3309) }), /PQ epoch roster/iu);
  assert.throws(() => trustManifest(pqConfig, { ...manifest, posting_policy: 'allow_anonymous' }), /PQ epoch roster/iu);
  const wrongSpki = structuredClone(manifest);
  wrongSpki.epochs[0].spki = wrongSpki.epochs[0].spki.replace(/^../u, '00');
  assert.throws(() => trustManifest(config, wrongSpki), /epoch manifest/iu);

  for (const [url, mime, text] of [
    [pwa.url, 'text/html', 'Community membership'],
    [pwa.url + '/member.js', 'text/javascript'],
    [pwa.url + '/community.json', 'application/json', manifest.F],
    [pwa.url + '/manifest.webmanifest', 'application/manifest+json', 'standalone'],
    [pwa.url + '/sw.js', 'text/javascript', 'proxeny-shell'],
    [pwa.url + '/brand/mark.svg', 'image/svg+xml', 'viewBox'],
  ]) {
    const response = await fetch(url);
    assert.equal(response.status, 200);
    assert(response.headers.get('Content-Type').includes(mime));
    const content = await response.text();
    assert(content.length > 100);
    if (text) assert(content.includes(text));
  }
  for (const [file, mime, size, hash] of [
    ['semaphore-16.wasm', 'application/wasm', 1843806, '06df31461d17db86897fc234f0e6e5f5e2f6add1b8c821b5c6ae75030b3e0d7c'],
    ['semaphore-16.zkey', 'application/octet-stream', 3408199, '948763c7315a337b7722c0344a28af4be66fbbc618474d6dbe9036e799d1a3b5'],
  ]) {
    const response = await fetch(pwa.url + '/artifacts/' + file);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('Content-Type'), mime);
    const bytes = new Uint8Array(await response.arrayBuffer());
    assert.equal(bytes.length, size);
    assert.equal(digest(bytes), hash);
  }
  for (const [url, method, origin, status] of [
    [directory.url + '/api/directory/claim', 'POST', pwa.url, 204],
    [directory.url + '/api/directory/claim', 'POST', coord.url, 403],
    [directory.url + '/api/directory/issue', 'POST', pwa.url, 204],
    [directory.url + '/api/directory/issue', 'POST', coord.url, 403],
    [directory.url + '/api/admin/setup', 'POST', pwa.url, 204],
    [directory.url + '/api/admin/setup', 'POST', coord.url, 403],
    [coord.url + '/v1/redeem', 'POST', pwa.url, 204],
    [coord.url + '/v1/redeem', 'POST', directory.url, 403],
    [coord.url + '/v1/admin/seal', 'POST', directory.url, 204],
    [coord.url + '/v1/admin/seal', 'POST', pwa.url, 403],
    [coord.url + '/v1/board/posts', 'POST', pwa.url, 204],
    [coord.url + '/v1/board/posts', 'POST', directory.url, 403],
    [coord.url + '/v1/epochs/1/polls', 'GET', pwa.url, 204],
    [coord.url + '/v1/epochs/1/polls', 'GET', directory.url, 403],
  ]) {
    const response = await fetch(url, {
      method: 'OPTIONS', headers: { Origin: origin, 'Access-Control-Request-Method': method },
    });
    assert.equal(response.status, status, url);
    assert.equal(response.headers.get('Access-Control-Allow-Origin'), status === 204 ? origin : null);
  }
  await assert.rejects(api(coord.url, '/v1/admin/seal', { epoch: 1 }), expectHttp(403, /Administrator/u));
  await assert.rejects(coordinatorAdmin('seal', { epoch: 1 }, pwa.url), expectHttp(403, /Origin/u));

  const adminPath = '/v1/admin/seal';
  const adminBody = JSON.stringify({ epoch: 1 });
  const signedHeaders = signAdminRequest(adminSeed, {
    deploymentId: D, method: 'POST', path: adminPath, body: adminBody,
    timestamp: Math.floor(Date.now() / 1000), nonce: hex(randomBytes(16)),
  });
  const signedSeal = body => fetch(coord.url + adminPath, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Origin: directory.url, ...signedHeaders }, body,
  });
  // A changed byte must fail before nonce consumption; the original request still succeeds.
  const tampered = await signedSeal(adminBody + ' ');
  assert.equal(tampered.status, 403);
  assert.match((await tampered.json()).error, /signature/u);
  const signed = await signedSeal(adminBody);
  assert.equal(signed.status, 200);
  assert.equal((await signed.json()).added, 0);
  const replay = await signedSeal(adminBody);
  assert.equal(replay.status, 403);
  assert.match((await replay.json()).error, /nonce already used/u);
  console.log('Three origins, static bundles, signed deployment roster and route-specific CORS passed');

  const setup = await steward('setup');
  assert.equal(setup.deploymentId, D);
  assert.equal(setup.admin_pubkey, publicKey(adminSeed));
  assert.equal(setup.shares.length, 5);
  const directoryPath = join(root, 'directory', 'directory.sqlite');
  const coordinatorPath = join(root, 'coordinator', 'coordinator.sqlite');
  const people = [];
  const communitySecrets = [];
  const inviteCodes = [];
  async function mint(body) {
    const result = await steward('invites', body);
    inviteCodes.push(...result.invites.map(invite => invite.code));
    for (const invite of result.invites) {
      assert.match(invite.code, /^[0-9a-f]{32}$/u);
      assert.equal(invite.url, pwa.url + '/#invite=' + invite.code);
    }
    return result;
  }
  const batch = await mint({ count: 3 });
  assert.equal(batch.expires_at - batch.created_at, 168 * 3600);
  const revokedBatch = await mint({ count: 2, expires_in_hours: 1 });
  assert.deepEqual(await steward('invites/revoke-batch', { batch_id: revokedBatch.batch_id }),
    { batch_id: revokedBatch.batch_id, revoked: 2 });
  assert.deepEqual(await steward('invites/revoke-batch', { batch_id: revokedBatch.batch_id }),
    { batch_id: revokedBatch.batch_id, revoked: 0 });
  await assert.rejects(claimInvite(config, randomBytes(16), revokedBatch.invites[0].code, memberFetch),
    expectHttp(403, /^Invite invalid or expired$/u));
  await assert.rejects(claimInvite(config, randomBytes(16), '00'.repeat(16), memberFetch),
    expectHttp(403, /^Invite invalid or expired$/u));
  const unsignedKey = publicKey(randomBytes(32));
  await assert.rejects(dir('claim', { invite_code: batch.invites[0].code, auth_pubkey: unsignedKey, auth_sig: '00'.repeat(64) }),
    expectHttp(401, /signature/u));
  await assert.rejects(dir('claim', { invite_code: batch.invites[0].code, auth_pubkey: {}, auth_sig: null }),
    expectHttp(401, /signature/u));
  for (const body of [{ count: 0 }, { count: 201 }, { count: 1, named: [] }]) {
    await assert.rejects(steward('invites', body), expectHttp(400, /count|both/u));
  }

  async function onboard(person_ref, kind = 'manual') {
    const phrase = generatePhrase();
    const entropy = decodePhrase(phrase);
    assert.equal(entropy.length, 16);
    const { seed, auth_pubkey } = directoryIdentity(entropy, D);
    const pseudonym_id = newPseudonym();
    const escrow = await encryptEscrow(D, setup.PK_stewards, { person_ref, pseudonym_id });
    assert(!escrow.ciphertext_hex.includes(Buffer.from(person_ref).toString('hex')));
    await assert.rejects(steward('onboard', { pseudonym_id, auth_pubkey, escrow, person_ref }), expectHttp(400, /fields/u));
    if (kind === 'named') {
      const named = await mint({ named: [{ pseudonym_id, escrow }] });
      await assert.rejects(steward('onboard', { pseudonym_id, auth_pubkey, escrow }), expectHttp(409, /Pseudonym collision/u));
      assert.deepEqual(await claimInvite(config, entropy, named.invites[0].code, memberFetch), { pseudonym_id, standing: 'active' });
    } else {
      assert.deepEqual(await steward('onboard', { pseudonym_id, auth_pubkey, escrow }), { pseudonym_id, standing: 'active' });
    }
    const person = { person_ref, phrase, entropy, seed, auth_pubkey, pseudonym_id, escrow };
    people.push(person);
    assert.deepEqual(await lookupMember(config, entropy, memberFetch), { pseudonym_id, standing: 'active', role: 'member' });
    return person;
  }
  const alice = await onboard('Alice Example');
  const bob = await onboard('Bob Example', 'named');
  const bootstrapAdmin = person => JSON.parse(execFileSync(process.execPath,
    ['stewards/server.mjs', 'grant-admin', '--data-dir', join(root, 'directory'), person.pseudonym_id, 'Primary'], { encoding: 'utf8' }));
  bootstrapAdmin(alice);
  directory.db.prepare('DELETE FROM admins WHERE auth_pubkey = ?').run(operatorIdentity.auth_pubkey);
  const aliceAdmin = adminClient(config, alice.entropy, memberFetch);
  const bobAdmin = adminClient(config, bob.entropy, memberFetch);
  assert.equal((await lookupMember(config, alice.entropy, memberFetch)).role, 'admin');
  await assert.rejects(bobAdmin.adminSetup(), expectHttp(403, /Admin role/u));
  await assert.rejects(aliceAdmin.adminRevokeAdmin(alice.pseudonym_id), expectHttp(409, /last active admin/u));
  const promotion = await aliceAdmin.adminMintGrant({ label: 'Second' });
  assert.equal((await claimAdminGrant(config, bob.entropy, promotion.code, memberFetch)).role, 'admin');
  assert.equal((await bobAdmin.adminSetup()).admins.length, 2);
  await assert.rejects(claimAdminGrant(config, bob.entropy, promotion.code, memberFetch), expectHttp(409, /already used/u));
  await aliceAdmin.adminRevokeAdmin(bob.pseudonym_id);
  // Restore operator admin for the rest of the E2E harness; Alice starts non-admin in browser checks.
  bootstrapAdminKey(join(root, 'directory'), operatorIdentity.auth_pubkey, 'Operator');
  directory.db.prepare('DELETE FROM admins WHERE auth_pubkey = ?').run(alice.auth_pubkey);
  assert.equal((await steward('escrow')).length, 2);
  assert.equal(directory.db.prepare('SELECT COUNT(*) AS n FROM members').get().n, 3);
  const unusedCode = batch.invites[1].code;
  directory.db.prepare('UPDATE invites SET expires_at = 0 WHERE code_hash = ?').run(inviteCodeHash(D, unusedCode));
  await assert.rejects(claimInvite(config, randomBytes(16), unusedCode, memberFetch), expectHttp(403, /^Invite invalid or expired$/u));
  directory.db.prepare('UPDATE invites SET expires_at = ? WHERE code_hash = ?').run(batch.expires_at, inviteCodeHash(D, unusedCode));


  const { nonce } = await dir('challenge', { auth_pubkey: alice.auth_pubkey });
  const lookup = { auth_pubkey: alice.auth_pubkey, nonce };
  const lookupMsg = lookupRequest(D, alice.auth_pubkey, nonce);
  await assert.rejects(dir('lookup', { ...lookup, auth_sig: signValue(bob.seed, lookupMsg) }), expectHttp(401, /signature/u));
  lookup.auth_sig = signValue(alice.seed, lookupMsg);
  assert.equal((await dir('lookup', lookup)).pseudonym_id, alice.pseudonym_id);
  await assert.rejects(dir('lookup', lookup), expectHttp(401, /expired or used/u));

  function privacy() {
    const names = people.map(person => person.person_ref);
    const fingerprints = people.flatMap(person => [person.phrase, hex(person.entropy)]);
    const directoryForbidden = [...inviteCodes, ...names, ...fingerprints,
      ...people.flatMap(person => [1, 2].map(epoch => membershipCommitment(person.entropy, D, epoch)))];
    inspectDb(directoryPath, {
      settings: ['name', 'value'], members: ['pseudonym_id', 'auth_pubkey', 'standing', 'created_at'],
      issuance_ledger: ['pseudonym_id', 'epoch', 'blinded_msg_hash', 'blind_sig'],
      escrow_blobs: ['blob_id', 'version', 'envelope_json', 'created_at'],
      epoch_keys: ['epoch', 'spki', 'private_key', 'key_id', 'opens', 'closes', 'board_key'],
      challenges: ['nonce', 'auth_pubkey', 'expires'],
      moderators: ['persona_pk_hash', 'granted_at'],
      mod_nonces: ['nonce', 'expires'],
      admins: ['auth_pubkey', 'label', 'granted_at'],
      admin_grants: ['code_hash', 'label', 'status', 'created_at', 'expires_at', 'claimed_at', 'claimed_auth_pubkey'],
      admin_nonces: ['nonce', 'expires'],
      invites: ['code_hash', 'batch_id', 'status', 'pseudonym_id', 'escrow_blob_id', 'claimed_auth_pubkey', 'created_at', 'expires_at', 'claimed_at'],
      bootstrap_invites: ['code_hash', 'label'],
    }, directoryForbidden);
    const epochKeys = directory.db.prepare('SELECT epoch, board_key FROM epoch_keys').all();
    const boardKeys = epochKeys.map(row => row.board_key);
    const readTokens = epochKeys.map(row => deriveReadToken(D, row.epoch, row.board_key));
    for (const row of epochKeys) {
      assert.equal(coord.query('SELECT token_hash FROM epoch_read_tokens WHERE epoch = ?', row.epoch).token_hash,
        deriveReadTokenHash(D, row.epoch, row.board_key));
    }
    inspectDb(coordinatorPath, {
      admin_nonces: ['scope', 'nonce', 'expires'],
      settings: ['name', 'value'], epochs: ['epoch', 'spki', 'key_id', 'opens', 'closes', 'fingerprint'],
      epoch_read_tokens: ['epoch', 'token_hash'],
      spent: ['epoch', 'token_hash'], pending: ['epoch', 'token_hash', 'commitment'],
      members: ['epoch', 'position', 'commitment'], history: ['epoch', 'sequence', 'entry'],
      checkpoints: ['epoch', 'sequence', 'envelope', 'mldsa_sig'],
      nullifiers: ['epoch', 'scope_hash', 'nullifier'],
      personas: ['persona_pk_hash', 'handle_hash', 'status', 'iv_hex', 'ciphertext_hex', 'created_at'],
      persona_epochs: ['epoch', 'persona_pk_hash'],
      board_comments: ['comment_id', 'thread_tag', 'persona_pk_hash', 'edit_pubkey_hash', 'revision', 'updated_at', 'epoch', 'iv_hex', 'ciphertext_hex', 'created_at', 'hidden'],
      board_posts: ['post_id', 'persona_pk_hash', 'edit_pubkey_hash', 'revision', 'updated_at', 'epoch', 'iv_hex', 'ciphertext_hex', 'created_at', 'hidden'],
      responses: ['response_id', 'epoch', 'ephem_pub', 'iv_hex', 'ciphertext_hex', 'created_at', 'delete_pubkey_hash'],
      mailbox: ['msg_id', 'epoch', 'tag_hex', 'ephem_pub', 'iv_hex', 'ciphertext_hex', 'created_at', 'delete_pubkey_hash'],
      intros: ['hid', 'epoch', 'req_sig_pub', 'resp_sig_pub', 'req_ephem_pub', 'req_iv_hex', 'req_ciphertext_hex',
        'req_pkg_hash', 'resp_ephem_pub', 'resp_iv_hex', 'resp_ciphertext_hex', 'resp_pkg_hash', 'req_accepted',
        'resp_accepted', 'committed', 'req_acked', 'resp_acked', 'created_at'],
      polls: ['poll_id', 'epoch', 'option_count', 'iv_hex', 'ciphertext_hex', 'created_at', 'hidden'],
      votes: ['epoch', 'poll_id', 'nullifier', 'option_index'],
    }, [...inviteCodes, ...names, ...fingerprints, ...people.flatMap(person => [person.pseudonym_id, person.auth_pubkey]),
      ...communitySecrets, ...boardKeys, ...readTokens, handleSalt, 'handle_salt']);
  }
  privacy();
  console.log('Onboarded Alice and Bob. Database schemas, rows and WAL files preserve the role boundaries');

  async function issuance(person, manifest, entropy = person.entropy) {
    const { active_epoch: epoch } = manifest;
    const { spki, key_id } = manifest.epochs[epoch - 1];
    const key = await importEpochKey(spki, key_id);
    const blind = blindRenewal(entropy, D, epoch, key);
    const request = issueRequest(D, epoch, key_id, person.pseudonym_id, blind.blinded_msg);
    return { epoch, key, blind, request, auth_sig: signValue(person.seed, request) };
  }
  const sendIssue = ({ request, auth_sig }) => dir('issue', { request, auth_sig });
  const redemption = async (person, { epoch, key, blind }, blind_sig) => ({
    epoch, token_msg: blind.token_msg, token_sig: await unblindRenewal(blind, blind_sig, key),
    commitment: membershipCommitment(person.entropy, D, epoch),
  });

  const aliceIssue = await issuance(alice, epoch1);
  // Simulate losing the reply after the server has committed the signed response.
  const discarded = await memberFetch(directory.url + '/api/directory/issue', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ request: aliceIssue.request, auth_sig: aliceIssue.auth_sig }),
  });
  assert.equal(discarded.status, 200);
  await discarded.body.cancel();
  const saved = directory.db.prepare('SELECT blinded_msg_hash, blind_sig FROM issuance_ledger WHERE epoch = 1 AND pseudonym_id = ?')
    .get(alice.pseudonym_id);
  assert.equal(saved.blinded_msg_hash, digest(unhex(aliceIssue.blind.blinded_msg, 384)));
  const [retry, concurrentRetry] = await Promise.all([sendIssue(aliceIssue), sendIssue(aliceIssue)]);
  assert.equal(retry.blind_sig, saved.blind_sig);
  assert.equal(retry.handle_salt, handleSalt);
  assert.deepEqual(concurrentRetry, retry);
  const otherBlind = await issuance(alice, epoch1, randomBytes(16));
  await assert.rejects(sendIssue(otherBlind), expectHttp(409, /different blind/u));
  const bobIssue = await issuance(bob, epoch1);
  await assert.rejects(sendIssue({ ...bobIssue, auth_sig: aliceIssue.auth_sig }), expectHttp(401, /signature/u));
  const bobSigned = await sendIssue(bobIssue);
  assert.match(retry.board_key, /^[a-f0-9]{64}$/u);
  assert.equal(bobSigned.board_key, retry.board_key);
  await assert.rejects(unblindRenewal(aliceIssue.blind, bobSigned.blind_sig, aliceIssue.key), /verification/u);
  const alice1 = await redemption(alice, aliceIssue, retry.blind_sig);
  const bob1 = await redemption(bob, bobIssue, bobSigned.blind_sig);

  const hypothetical = '123456';
  const unknown = { epoch: 1, token_msg: 'aa'.repeat(32), token_sig: zeroSignature, commitment: hypothetical };
  assert.equal(await redeem(unknown), 'invalid');
  assert.equal(await redeem({ ...alice1, token_sig: zeroSignature }), 'invalid');
  assert.equal(await redeem(alice1), 'accepted');
  assert.equal(await redeem({ ...alice1, token_sig: zeroSignature }), 'accepted');
  assert.equal(await redeem({ ...unknown, commitment: alice1.commitment }), 'already-enrolled');
  assert.equal(await redeem({ ...alice1, commitment: hypothetical }), 'used');
  assert.equal(await redeem(bob1), 'accepted');
  assert.equal(await redeem({ ...alice1, commitment: bob1.commitment }), 'already-enrolled');
  await assert.rejects(redeem({ ...alice1, commitment: '01' }), expectHttp(400, /^Invalid commitment$/u));
  assert.equal((await snapshot(1)).members.length, 0);
  assert.deepEqual((await steward('setup')).epoch_counts, {
    epoch: 1, issued_count: 2, sealed_count: 0, awaiting_seal: 2, unissued_active: 1,
  });

  assert.equal((await seal(1)).added, 2);
  assert.deepEqual((await steward('setup')).epoch_counts, {
    epoch: 1, issued_count: 2, sealed_count: 2, awaiting_seal: 0, unissued_active: 1,
  });
  const first = await snapshot(1);
  assert.deepEqual(new Set(first.members), new Set([alice1.commitment, bob1.commitment]));
  for (const { commitment } of [alice1, bob1]) {
    assert(verifySnapshot(epoch1, 1, first, commitment).proof);
  }
  const emptySeal = await seal(1);
  assert.equal(emptySeal.added, 0);
  assert.deepEqual(emptySeal.checkpoint, first.checkpoint);
  assert.equal(emptySeal.checkpoint_mldsa_sig, first.checkpoint_mldsa_sig);
  assert.equal(coord.query('SELECT COUNT(*) AS n FROM pending').n, 0);
  assert.equal(await redeem(alice1), 'already-enrolled');
  assert.equal(coord.query('SELECT COUNT(*) AS n FROM spent').n, 2);
  // Rust commits history and its checkpoint atomically; verify the durable envelope.
  const savedCheckpoint = coord.query('SELECT envelope, mldsa_sig FROM checkpoints WHERE epoch = 1 AND sequence = ?', first.log.length);
  assert.deepEqual(JSON.parse(savedCheckpoint.envelope), first.checkpoint);
  assert.equal(savedCheckpoint.mldsa_sig, first.checkpoint_mldsa_sig);
  const rereadFirst = await snapshot(1);
  assert.deepEqual(rereadFirst.checkpoint, first.checkpoint);
  assert.equal(rereadFirst.checkpoint_mldsa_sig, first.checkpoint_mldsa_sig);
  console.log('Epoch 1 RSA-PSS blind issuance, lost reply, retry priority, shuffled seal and committed checkpoint passed');

  const carolPhrase = generatePhrase();
  const carolEntropy = decodePhrase(carolPhrase);
  const carolIdentity = directoryIdentity(carolEntropy, D);
  const carolInvite = batch.invites[0].code;
  const [claimed, retried] = await Promise.all([
    claimInvite(config, carolEntropy, carolInvite, memberFetch),
    claimInvite(config, carolEntropy, carolInvite, memberFetch),
  ]);
  assert.deepEqual(retried, claimed);
  assert.equal(claimed.standing, 'active');
  assert.match(claimed.pseudonym_id, /^[0-9a-f]{32}$/u);
  const carol = { person_ref: 'Carol Example', phrase: carolPhrase, entropy: carolEntropy,
    ...carolIdentity, pseudonym_id: claimed.pseudonym_id };
  people.push(carol);
  await assert.rejects(claimInvite(config, randomBytes(16), carolInvite, memberFetch), expectHttp(409, /^Invite already used$/u));
  await assert.rejects(claimInvite(config, carolEntropy, batch.invites[1].code, memberFetch), expectHttp(409, /already registered/u));
  // Retry remains valid after invite expiry and reflects current standing.
  directory.db.prepare('UPDATE invites SET expires_at = 0 WHERE code_hash = ?').run(inviteCodeHash(D, carolInvite));
  assert.deepEqual(await claimInvite(config, carolEntropy, carolInvite, memberFetch), claimed);
  directory.db.prepare('UPDATE invites SET expires_at = ? WHERE code_hash = ?').run(batch.expires_at, inviteCodeHash(D, carolInvite));
  const batches = await steward('invites');
  assert.deepEqual(batches.find(row => row.batch_id === batch.batch_id), {
    batch_id: batch.batch_id, created_at: batch.created_at, expires_at: batch.expires_at,
    total: 3, open: 2, claimed: 1, revoked: 0,
  });
  assert.equal(batches.find(row => row.batch_id === revokedBatch.batch_id).revoked, 2);
  for (const code of inviteCodes) assert(!JSON.stringify(batches).includes(code));
  assert(batches.every((row, index) => index === 0 || batches[index - 1].created_at >= row.created_at));
  assert.deepEqual(await steward('invites/revoke-batch', { batch_id: batch.batch_id }), { batch_id: batch.batch_id, revoked: 2 });
  assert.deepEqual(await claimInvite(config, carolEntropy, carolInvite, memberFetch), claimed);

  // A conflict in the second named entry rolls back the first invite and escrow too.
  const reserved = { pseudonym_id: newPseudonym() };
  reserved.escrow = await encryptEscrow(D, setup.PK_stewards, { ...reserved, person_ref: 'Reserved member' });
  const before = directory.db.prepare('SELECT COUNT(*) AS n FROM invites').get().n;
  await assert.rejects(steward('invites', { named: [reserved, { pseudonym_id: bob.pseudonym_id, escrow: bob.escrow }] }),
    expectHttp(409, /Pseudonym collision/u));
  assert.equal(directory.db.prepare('SELECT COUNT(*) AS n FROM invites').get().n, before);
  assert.equal(directory.db.prepare('SELECT 1 FROM escrow_blobs WHERE blob_id = ?').get(reserved.escrow.blob_id), undefined);
  console.log('Bearer and named invites, revocation, atomic rollback, concurrent retry, expiry and double-spend checks passed');
  assert.equal((await enrollMember(config, epoch1, carol.entropy, carol.pseudonym_id, memberFetch)).status, 'accepted');
  assert.equal((await seal(1)).added, 1);
  const rolling = await snapshot(1);
  const carol1 = membershipCommitment(carol.entropy, D, 1);
  assert.deepEqual(rolling.log.slice(0, first.log.length), first.log);
  assert.deepEqual(rolling.members, [...first.members, carol1]);
  assert.equal(rolling.log.at(-1)[6], 'append');
  assert(verifySnapshot(epoch1, 1, rolling, carol1, first.checkpoint).included);
  assert.throws(() => verifySnapshot(epoch1, 1, first, carol1, rolling.checkpoint),
    error => error instanceof VerificationError && error.failure === VerificationFailure.Older);
  const shifted = structuredClone(rolling);
  shifted.members.reverse();
  assert.throws(() => verifySnapshot(epoch1, 1, shifted, carol1), /Ordered members/u);
  const forgedCheckpoint = structuredClone(rolling);
  forgedCheckpoint.checkpoint[1] = '00'.repeat(64);
  assert.throws(() => verifySnapshot(epoch1, 1, forgedCheckpoint, carol1), /signed checkpoint/u);
  const forgedPqCheckpoint = structuredClone(rolling);
  forgedPqCheckpoint.checkpoint_mldsa_sig = '00'.repeat(3309);
  assert.throws(() => verifySnapshot(epoch1, 1, forgedPqCheckpoint, carol1), /PQ signed checkpoint/u);
  const strippedPqCheckpoint = structuredClone(rolling);
  delete strippedPqCheckpoint.checkpoint_mldsa_sig;
  assert.throws(() => verifySnapshot(epoch1, 1, strippedPqCheckpoint, carol1), /PQ signed checkpoint/u);
  console.log('Carol enrolled mid-epoch. Rolling Append, signed prefix, rollback and tamper checks passed');

  const requests = new Map();
  const communityFetch = async (url, options) => {
    if (options.body) {
      const body = JSON.parse(options.body);
      assert(!Object.hasOwn(body, 'board_key'));
      assert(!Object.hasOwn(body, 'read_token'));
      assert.equal(new Headers(options.headers).get('X-Proxeny-Read-Token'), null);
      requests.set(new URL(url).pathname, body);
    }
    return memberFetch(url, options);
  };
  const boardKey1 = retry.board_key;
  const aliceCommunity = communityClient(config, epoch1, alice.entropy, boardKey1, communityFetch);
  const bobCommunity = communityClient(config, epoch1, bob.entropy, bobSigned.board_key, communityFetch);
  const carolBoardKey = (await issueMember(config, epoch1, carol.entropy, carol.pseudonym_id, memberFetch)).board_key;
  const carolCommunity = communityClient(config, epoch1, carol.entropy, carolBoardKey, communityFetch);
  const readToken1 = deriveReadToken(D, 1, boardKey1);
  const coordinator = (route, body) => api(coord.url, '/v1/' + route, body, memberFetch,
    body === undefined ? { 'X-Proxeny-Read-Token': readToken1 } : {});
  assert.equal(epoch1.posting_policy, 'handle_required');
  assert.deepEqual(await aliceCommunity.mailbox(), []);
  const postFields = { category: 'Mentorship', title: 'Portfolio critique circle', body: 'Trade feedback on three draft case studies.' };
  communitySecrets.push(...Object.values(postFields));
  await assert.rejects(aliceCommunity.postBoard(postFields), expectHttp(403, /handle is required/u));
  assert.equal(coord.query('SELECT COUNT(*) AS n FROM nullifiers').n, 0);
  assert.deepEqual(await steward('policy', { posting_policy: 'allow_anonymous' }), { posting_policy: 'allow_anonymous' });
  assert.equal((await getManifest(config, memberFetch)).posting_policy, 'allow_anonymous');
  const { post_id } = await aliceCommunity.postBoard(postFields);
  const postRequest = requests.get('/v1/board/posts');
  assert(await verifyProof(postRequest.proof));
  let [alicePost] = await aliceCommunity.board();
  const [bobPost] = await bobCommunity.board();
  assert.deepEqual(alicePost, { ...bobPost, own: true, editable: true, deletable: true });
  assert.equal(bobPost.own, false);
  assert.equal(alicePost.post_id, post_id);
  for (const [key, value] of Object.entries(postFields)) assert.equal(alicePost[key], value);

  const rejectPost = (changes, status, message) =>
    assert.rejects(coordinator('board/posts', { ...postRequest, ...changes }), expectHttp(status, message));
  await rejectPost({ proof: { ...postRequest.proof, points: Array(8).fill('0') } }, 403, /Invalid Semaphore proof/u);
  await rejectPost({ proof: { ...postRequest.proof, scope: '1' } }, 403, /scope or message/u);
  await rejectPost({ proof: { ...postRequest.proof, message: '1' } }, 403, /scope or message/u);
  await rejectPost({ slot: 4 }, 400, /slot/u);
  await rejectPost({ period: '2000-01-01' }, 400, /period/u);
  await rejectPost({ ciphertext_hex: (postRequest.ciphertext_hex[0] === '0' ? '1' : '0') + postRequest.ciphertext_hex.slice(1) },
    403, /scope or message/u);
  const staleProof = await proveMembership(alice.entropy, D, 1, first.members, postRequest.proof.message, postRequest.proof.scope);
  assert(await verifyProof(staleProof));
  await rejectPost({ proof: staleProof }, 403, /latest sealed root/u);
  await rejectPost({}, 409, /^Already spent$/u);
  assert.equal((await coordinator('epochs/1/board')).length, 1);

  // A duplicate object ID rolls back the nullifier claimed for the unused slot.
  const nextScope = scopeHash(D, 1, 'request', postRequest.period, 1);
  const nextProof = await proveMembership(alice.entropy, D, 1, rolling.members, postRequest.proof.message, nextScope);
  await rejectPost({ slot: 1, proof: nextProof }, 409, /Object ID/u);
  assert.equal(coord.query('SELECT COUNT(*) AS n FROM nullifiers').n, 1);
  const parentBody = 'Encrypted parent comment marker';
  const childBody = 'Encrypted nested comment marker';
  const editedBody = 'Encrypted edited comment marker';
  communitySecrets.push(parentBody, childBody, editedBody);
  const parentResult = await aliceCommunity.postComment(alicePost, { body: parentBody, attribution: 'anonymous' });
  const commentRequest = requests.get('/v1/board/comments');
  assert(await verifyProof(commentRequest.proof));
  assert.equal(commentRequest.slot, 0);
  assert.equal(commentRequest.thread_tag, aliceCommunity.threadTag(post_id));
  const childResult = await bobCommunity.postComment(bobPost, { body: childBody, parentId: parentResult.comment_id, attribution: 'anonymous' });
  let thread = await aliceCommunity.comments(alicePost);
  assert.equal(thread.length, 2);
  assert.equal(thread.find(row => row.comment_id === childResult.comment_id).parent_id, parentResult.comment_id);
  const parentComment = thread.find(row => row.comment_id === parentResult.comment_id);
  assert.equal(parentComment.own, true);
  assert.equal(parentComment.author, null);
  assert.equal(thread.find(row => row.comment_id === childResult.comment_id).own, false);
  assert.deepEqual(await aliceCommunity.commentCounts(), { [commentRequest.thread_tag]: 2 });
  assert.equal((await coordinator('epochs/1/comments')).length, 2);
  assert.equal((await coordinator('epochs/1/comments?tag=' + commentRequest.thread_tag)).length, 2);
  assert.deepEqual(await coordinator('epochs/1/comments?tag=' + 'ff'.repeat(32)), []);
  await assert.rejects(coordinator('epochs/1/comments?tag=bad'), expectHttp(400, /tag/u));
  for (const change of [{ thread_tag: 'ff'.repeat(32) }, { iv_hex: '00'.repeat(12) }, { edit_pubkey_hash: digest(randomBytes(32)) }]) {
    await assert.rejects(coordinator('board/comments', { ...commentRequest, ...change }), expectHttp(403, /signal|message|proof/iu));
  }
  const nullifiersBeforeEdit = coord.query('SELECT count(*) AS n FROM nullifiers').n;
  await aliceCommunity.editComment(alicePost, parentComment, { body: editedBody });
  assert.equal(coord.query('SELECT count(*) AS n FROM nullifiers').n, nullifiersBeforeEdit);
  const editRequest = requests.get('/v1/board/comments/edit');
  await assert.rejects(coordinator('board/comments/edit', editRequest), expectHttp(409, /revision conflict/u));
  await assert.rejects(coordinator('board/comments/edit', { ...editRequest, edit_sig: '00'.repeat(64) }), expectHttp(403, /signature/u));
  thread = await aliceCommunity.comments(alicePost);
  assert.equal(thread.find(row => row.comment_id === parentResult.comment_id).body, editedBody);
  assert.equal(thread.find(row => row.comment_id === parentResult.comment_id).revision, 1);
  await aliceCommunity.deleteComment(parentComment);
  await aliceCommunity.deleteComment(parentComment);
  assert.deepEqual(await aliceCommunity.commentCounts(), { [commentRequest.thread_tag]: 1 });
  assert.equal((await aliceCommunity.comments(alicePost))[0].parent_id, parentResult.comment_id);
  // Authenticated ciphertext carrying another post_id must be dropped by every reader.
  const spliceId = hex(randomBytes(16));
  const spliceBox = await encryptPadded(unhex(boardKey1, 32), { post_id: 'ff'.repeat(16), body: childBody },
    paddedSizes.comment, ['board-comment-v1', D, '1', spliceId, commentRequest.thread_tag]);
  const spliceProof = await proveMembership(alice.entropy, D, 1,
    (await checkMembership(config, epoch1, alice.entropy, 1, null, communityFetch)).members,
    messageHash(D, 1, 'comment', commentPayloadDigest(spliceId, commentRequest.thread_tag, spliceBox)),
    scopeHash(D, 1, 'comment', utcPeriod(), 29));
  await coordinator('board/comments', { epoch: 1, period: utcPeriod(), slot: 29,
    comment_id: spliceId, thread_tag: commentRequest.thread_tag, ...spliceBox, proof: spliceProof });
  assert.equal((await coordinator('epochs/1/comments')).length, 2);
  assert.equal((await aliceCommunity.comments(alicePost)).length, 1);
  await steward('hide', { epoch: 1, object_type: 'board_comment', object_id: spliceId });
  const commentModeration = await steward('content');
  assert.deepEqual(commentModeration.comments, await coordinator('epochs/1/comments'));
  await steward('hide', { epoch: 1, object_type: 'board_comment', object_id: childResult.comment_id });
  assert.deepEqual(await aliceCommunity.commentCounts(), {});
  assert.deepEqual(await aliceCommunity.comments(alicePost), []);
  await assert.rejects(bobCommunity.editComment(bobPost, thread.find(row => row.comment_id === childResult.comment_id), { body: childBody }), expectHttp(409, /hidden/u));
  privacy();
  console.log('Comments: anonymous proofs, nested ancestry, tag binding, counts, atomic edits, author deletion, moderation and encrypted storage passed');
  console.log('Real Groth16 board proof, encrypted reads, forged signals, stale roots and atomic nullifier rollback passed');

  const responseText = 'I can review the interaction design case study Wednesday.';
  communitySecrets.push(responseText);
  const { response_id } = await bobCommunity.respond(bobPost, responseText);
  const responseRequest = requests.get('/v1/responses');
  assert(await verifyProof(responseRequest.proof));
  assert(!Object.hasOwn(responseRequest, 'post_id'));
  const [responseRow] = await coordinator('epochs/1/responses');
  assert.equal(responseRow.response_id, response_id);
  assert.equal(responseRow.ephem_pub.length, 1120 * 2);
  assert.equal(responseRow.ciphertext_hex.length, (paddedSizes.responsePq + 16) * 2);
  assert(!Object.hasOwn(responseRow, 'post_id'));
  assert(!JSON.stringify(responseRow).includes(post_id));
  assert(!Object.hasOwn(coord.query('SELECT * FROM responses'), 'post_id'));
  const [response] = await aliceCommunity.responses([alicePost]);
  assert.equal(response.post_id, post_id);
  assert.equal(response.response_id, response_id);
  assert.equal(response.text, responseText);
  assert.deepEqual(await carolCommunity.responses([{ ...alicePost, own: true }]), []);

  const originalPost = alicePost;
  const editedFields = { ...postFields, title: 'Revised critique circle', body: 'Updated encrypted anonymous post.' };
  communitySecrets.push(editedFields.title, editedFields.body);
  await aliceCommunity.editBoard(alicePost, editedFields);
  [alicePost] = await aliceCommunity.board();
  assert.equal(alicePost.title, editedFields.title);
  assert.equal(alicePost.body, editedFields.body);
  assert.equal(alicePost.revision, 1);
  assert(Number.isInteger(alicePost.updated_at));
  for (const field of [
    'request_kem_pub', 'request_sig_pub', 'req_intro_kem_pub', 'req_intro_sig_pub',
    'request_pq_kem_pub', 'req_intro_pq_kem_pub',
  ]) {
    assert.equal(alicePost[field], originalPost[field]);
  }
  assert.deepEqual(await aliceCommunity.responses([alicePost]), [response]);
  await assert.rejects(aliceCommunity.editBoard(originalPost, postFields), expectHttp(409, /revision conflict/u));
  await assert.rejects(bobCommunity.deleteBoard(bobPost), expectHttp(403, /Invalid delete signature/u));
  const requester = aliceCommunity.introduction(alicePost, response);
  const responder = bobCommunity.introduction(bobPost);
  assert.equal(requester.hid, responder.hid);
  assert(requester.peerPqKemPub && responder.peerPqKemPub);
  const introMsg1 = 'Before we exchange emails, does Wednesday afternoon work?';
  const introMsg2 = 'Wednesday 3pm works great, ready to swap contacts.';
  communitySecrets.push(introMsg1, introMsg2);
  await aliceCommunity.sendIntroMessage(requester, introMsg1);
  await bobCommunity.sendIntroMessage(responder, introMsg2);
  const aliceIntroMsgs = await aliceCommunity.introMessages(requester);
  const bobIntroMsgs = await bobCommunity.introMessages(responder);
  assert(aliceIntroMsgs.every(m => m.ephem_pub.length === 1120 * 2));
  assert.deepEqual(new Set(aliceIntroMsgs.map(m => `${m.own}:${m.text}`)), new Set([`true:${introMsg1}`, `false:${introMsg2}`]));
  assert.deepEqual(new Set(bobIntroMsgs.map(m => `${m.own}:${m.text}`)), new Set([`false:${introMsg1}`, `true:${introMsg2}`]));
  const contacts = ['alice@example.com', 'bob@example.com'];
  communitySecrets.push(...contacts);
  const noPackages = async (expected) => {
    const status = await aliceCommunity.status(requester);
    assert.equal(status.committed, 0);
    assert(!Object.hasOwn(status, 'req_package'));
    assert(!Object.hasOwn(status, 'resp_package'));
    for (const [field, value] of Object.entries(expected)) assert.equal(status[field], value);
    return status;
  };
  // M1 regression checks: unauthenticated requester deposit and targeted hid poisoning are both rejected.
  {
    const attackerSig = randomBytes(32);
    const attackerPub = publicKey(attackerSig);
    const fakeEphem = randomBytes(32);
    const fakeEphemPub = hex(x25519.getPublicKey(fakeEphem));
    const fakeAad = ['proxeny-intro-v1', D, '1', requester.hid, 'requester', fakeEphemPub];
    const fakeShared = x25519.getSharedSecret(fakeEphem, unhex(requester.peerKemPub, 32));
    const fakeKey = derive(fakeShared, fakeAad, 32);
    const fakeBox = { ephem_pub: fakeEphemPub, ...(await encryptPadded(fakeKey, { contact: 'spam' }, paddedSizes.contact, fakeAad)) };
    const fakePkgHash = hashValue(['intro-pkg-v1', fakeBox.ephem_pub, fakeBox.iv_hex, fakeBox.ciphertext_hex]);
    const fakeSig = signValue(attackerSig, ['intro-deposit-v1', D, '1', requester.hid, 'requester', attackerPub, fakePkgHash]);
    // 1. Unauthenticated requester deposit without ZK proof must fail with 400 (no disk write).
    await assert.rejects(coordinator('intros/deposit', {
      epoch: 1, hid: requester.hid, intro_salt: requester.intro_salt, role: 'requester',
      req_sig_pub: attackerPub, resp_sig_pub: requester.resp_sig_pub,
      pkg_hash: fakePkgHash, signature: fakeSig, ...fakeBox,
    }), expectHttp(400, /fields/u));
    // 2. Targeted poisoning with a valid member's ZK proof but attacker keys targeting honest hid must fail with 400.
    const period = utcPeriod();
    const poisonProof = await proveMembership(carol.entropy, D, 1,
      (await checkMembership(config, epoch1, carol.entropy, 1, null, communityFetch)).members,
      messageHash(D, 1, 'enter', hashValue([requester.hid, fakePkgHash])),
      scopeHash(D, 1, 'enter', period, 7));
    await assert.rejects(coordinator('intros/deposit', {
      epoch: 1, hid: requester.hid, intro_salt: requester.intro_salt, role: 'requester',
      req_sig_pub: attackerPub, resp_sig_pub: requester.resp_sig_pub,
      pkg_hash: fakePkgHash, signature: fakeSig, ...fakeBox,
      period, slot: 7, proof: poisonProof,
    }), expectHttp(400, /Introduction ID does not match keys/u));
    assert.equal(coord.query('SELECT COUNT(*) AS n FROM intros').n, 0);
  }
  assert.equal((await aliceCommunity.deposit(requester, contacts[0])).committed, 0);
  const reqEnter = requests.get('/v1/intros/deposit');
  assert(await verifyProof(reqEnter.proof));
  assert(!Object.hasOwn(reqEnter, 'post_id'));
  const halfDeposit = await noPackages({ has_req_deposit: true, has_resp_deposit: false });
  await assert.rejects(aliceCommunity.accept(requester, halfDeposit), expectHttp(409, /must deposit/u));
  assert.equal((await bobCommunity.deposit(responder, contacts[1])).committed, 0);
  const enter = requests.get('/v1/intros/deposit');
  assert(await verifyProof(enter.proof));
  assert(!Object.hasOwn(enter, 'post_id'));
  const bothDeposited = await noPackages({ has_req_deposit: true, has_resp_deposit: true });
  await assert.rejects(bobCommunity.ack(responder), expectHttp(409, /must accept/u));
  assert.equal((await aliceCommunity.accept(requester, bothDeposited)).committed, 0);
  const halfAccept = await noPackages({ req_accepted: 1, resp_accepted: 0 });
  await assert.rejects(coordinator('intros/accept', { ...requests.get('/v1/intros/accept'), role: 'responder' }),
    expectHttp(403, /signature/u));
  assert.equal((await bobCommunity.accept(responder, halfAccept)).committed, 1);
  const committed = await aliceCommunity.status(requester);
  assert.equal(committed.committed, 1);
  assert.equal(committed.req_package.ephem_pub.length, 1120 * 2);
  assert.equal(committed.resp_package.ephem_pub.length, 1120 * 2);
  assert.equal(await aliceCommunity.reveal(requester, committed), contacts[1]);
  assert.equal(await bobCommunity.reveal(responder, committed), contacts[0]);
  privacy();
  await aliceCommunity.ack(requester);
  const ackedOnce = await bobCommunity.status(responder);
  assert.equal(ackedOnce.req_acked, 1);
  assert(ackedOnce.req_package);
  assert(!Object.hasOwn(ackedOnce, 'resp_package'));
  await bobCommunity.ack(responder);
  const acked = await aliceCommunity.status(requester);
  assert.equal(acked.resp_acked, 1);
  assert(!Object.hasOwn(acked, 'req_package'));
  assert(!Object.hasOwn(acked, 'resp_package'));
  const escrowed = coord.query('SELECT * FROM intros WHERE hid = ?', requester.hid);
  for (const role of ['req', 'resp']) {
    for (const field of ['ephem_pub', 'iv_hex', 'ciphertext_hex']) assert.equal(escrowed[role + '_' + field], null);
  }
  console.log('Anonymous response, trial decryption, mutual introduction commitment and signed package deletion passed');

  const question = 'Which space should host our next meetup?';
  const options = ['Rooftop greenhouse', 'Library makerspace'];
  communitySecrets.push(question, ...options);
  const { poll_id } = await aliceCommunity.createPoll(question, options);
  assert(await verifyProof(requests.get('/v1/polls').proof));
  assert.deepEqual(await bobCommunity.polls(), [{ poll_id, question, options, epoch: 1, archived: false, tallies: [0, 0], total_votes: 0 }]);
  await aliceCommunity.vote(poll_id, 0);
  const aliceVote = requests.get('/v1/polls/vote');
  assert(await verifyProof(aliceVote.proof));
  await assert.rejects(coordinator('polls/vote', { ...aliceVote, option_index: 1 }), expectHttp(403, /scope or message/u));
  await assert.rejects(coordinator('polls/vote', { ...aliceVote, option_index: 2 }), expectHttp(400, /out of range/u));
  const bobVote = { epoch: 1, poll_id, option_index: 1, proof: await proveMembership(bob.entropy, D, 1, rolling.members,
    voteMessage(D, 1, poll_id, 1), pollScope(D, 1, poll_id)) };
  const bobVotes = await Promise.allSettled([coordinator('polls/vote', bobVote), coordinator('polls/vote', bobVote)]);
  assert.equal(bobVotes.filter(result => result.status === 'fulfilled').length, 1);
  expectHttp(409, /^Already spent$/u)(bobVotes.find(result => result.status === 'rejected').reason);
  assert(await verifyProof(bobVote.proof));
  assert.notEqual(aliceVote.proof.nullifier, bobVote.proof.nullifier);
  await assert.rejects(aliceCommunity.vote(poll_id, 1), expectHttp(409, /^Already spent$/u));
  assert.equal(requests.get('/v1/polls/vote').proof.nullifier, aliceVote.proof.nullifier);
  assert.deepEqual(await bobCommunity.polls(), [{ poll_id, question, options, epoch: 1, archived: false, tallies: [1, 1], total_votes: 2 }]);
  assert.equal(coord.query('SELECT COUNT(*) AS n FROM votes').n, 2);
  privacy();
  console.log('Encrypted poll definitions, anonymous votes, stable per-poll nullifiers and live tallies passed');

  const moderation = await steward('content');
  assert.equal(moderation.epoch, 1);
  assert.equal(moderation.board_key, boardKey1);
  assert.deepEqual(moderation.posts, await coordinator('epochs/1/board'));
  assert.deepEqual(moderation.polls, await coordinator('epochs/1/polls'));
  assert.equal(moderation.posts[0].post_id, post_id);
  assert.equal(moderation.polls[0].poll_id, poll_id);
  for (const [object_type, object_id, field, route] of [
    ['board', post_id, 'posts', 'board'], ['poll', poll_id, 'polls', 'polls'],
  ]) {
    assert.equal((await steward('hide', { epoch: 1, object_type, object_id })).hidden, true);
    assert.deepEqual((await steward('content'))[field], []);
    assert.deepEqual(await coordinator('epochs/1/' + route), []);
  }
  assert.deepEqual(await bobCommunity.board(), []);
  assert.deepEqual(await bobCommunity.polls(), []);
  console.log('Steward content key, ciphertext lists, cross-origin rejection and board/poll hiding passed');

  // Persona lifecycle uses the same Groth16 verifier and the two epoch-wide slots.
  const personaOptions = { handleSalt };
  const alicePersonas = communityClient(config, epoch1, alice.entropy, boardKey1, communityFetch, personaOptions);
  const bobPersonas = communityClient(config, epoch1, bob.entropy, boardKey1, communityFetch, personaOptions);
  const carolPersonas = communityClient(config, epoch1, carol.entropy, boardKey1, communityFetch, personaOptions);
  const suggestion = await alicePersonas.myPersona();
  const alicePersona = await alicePersonas.claimPersona({ handle: suggestion.handle });
  communitySecrets.push(alicePersona.handle);
  assert.equal(alicePersona.generation, 0);
  assert.equal(alicePersona.handle, suggestion.handle);
  assert(await verifyProof(requests.get('/v1/personas/claim').proof));
  const attributed = await alicePersonas.postBoard(postFields);
  assert(await verifyProof(requests.get('/v1/board/posts').proof));
  const viewed = (await bobPersonas.board()).find(post => post.post_id === attributed.post_id);
  assert.deepEqual(viewed.author, { handle: alicePersona.handle, status: 'active',
    persona_pk_hash: alicePersona.persona_pk_hash, own: false });
  const attributedOwn = (await alicePersonas.board()).find(post => post.post_id === attributed.post_id);
  const attributedFields = { ...postFields, title: 'Revised attributed title', body: 'Updated encrypted attributed body.' };
  communitySecrets.push(attributedFields.title, attributedFields.body);
  await alicePersonas.editBoard(attributedOwn, attributedFields);
  const attributedEdited = (await alicePersonas.board()).find(post => post.post_id === attributed.post_id);
  assert.equal(attributedEdited.persona_pk, attributedOwn.persona_pk);
  assert.deepEqual(attributedEdited.author, attributedOwn.author);
  assert.equal(attributedEdited.title, attributedFields.title);
  assert.equal(attributedEdited.body, attributedFields.body);
  assert.equal(attributedEdited.revision, 1);
  assert(Number.isInteger(attributedEdited.updated_at));
  const spentBeforeCollision = coord.query('SELECT count(*) AS n FROM nullifiers').n;
  await assert.rejects(bobPersonas.claimPersona({ handle: alicePersona.handle }), expectHttp(409, /Handle already taken/u));
  assert.equal(coord.query('SELECT count(*) AS n FROM nullifiers').n, spentBeforeCollision);
  const personaCommentBody = 'Attributed encrypted reply marker';
  communitySecrets.push(personaCommentBody);
  const personaReply = await alicePersonas.postComment(attributedOwn, { body: personaCommentBody });
  const ownedReply = (await alicePersonas.comments(attributedOwn)).find(row => row.comment_id === personaReply.comment_id);
  assert.equal(ownedReply.author.handle, alicePersona.handle);
  await alicePersonas.editComment(attributedOwn, ownedReply, { body: personaCommentBody + ' revised' });
  communitySecrets.push(personaCommentBody + ' revised');
  await alicePersonas.burnPersona(alicePersona);
  await alicePersonas.burnPersona(alicePersona);
  await assert.rejects(alicePersonas.editComment(attributedOwn, ownedReply, { body: personaCommentBody }), expectHttp(403, /burned/u));
  const burnedReply = (await alicePersonas.comments(attributedOwn)).find(row => row.comment_id === personaReply.comment_id);
  assert.equal(burnedReply.editable, false);
  assert.equal(burnedReply.deletable, true);
  await alicePersonas.deleteComment(burnedReply);
  await assert.rejects(alicePersonas.editBoard(attributedEdited, postFields), expectHttp(403, /Persona is burned/u));
  await assert.rejects(alicePersonas.activatePersona(alicePersona), expectHttp(403, /Persona is burned/u));
  await assert.rejects(alicePersonas.postBoard({ ...postFields, attribution: { mode: 'persona', persona: alicePersona } }),
    expectHttp(403, /Persona is burned/u));
  await assert.rejects(alicePersonas.claimPersona({ handle: alicePersona.handle }), expectHttp(409, /Handle already taken/u));
  const rotatedPersona = await alicePersonas.claimPersona({ handle: 'cedar-harbor' });
  communitySecrets.push(rotatedPersona.handle);
  assert.equal(rotatedPersona.generation, 1);
  assert.equal(requests.get('/v1/personas/claim').slot, 1);
  await assert.rejects(alicePersonas.claimPersona({ handle: 'spare-kestrel' }), expectHttp(409, /^Already spent$/u));
  const rotatedPost = await alicePersonas.postBoard(postFields);
  const retired = (await alicePersonas.board()).find(post => post.post_id === attributed.post_id);
  assert.equal(retired.author.status, 'burned');
  assert.equal((await alicePersonas.board()).find(post => post.post_id === rotatedPost.post_id).author.handle, 'cedar-harbor');

  const bobPersona = await bobPersonas.claimPersona({ handle: 'slate-beacon' });
  const carolPersona = await carolPersonas.claimPersona({ handle: 'amber-cairn' });
  communitySecrets.push(bobPersona.handle, carolPersona.handle);
  // Attributed private responses bind @handle to the response & intro keys; forged impersonation is dropped fail-closed.
  const aliceRotatedOwn = (await alicePersonas.board()).find(post => post.post_id === rotatedPost.post_id);
  const aliceRotatedForBob = (await bobPersonas.board()).find(post => post.post_id === rotatedPost.post_id);
  const attributedReplyText = 'Happy to trade feedback as slate-beacon.';
  const anonymousReplyText = 'Anonymous reply to rotated post.';
  const forgedReplyText = 'Impersonated response claiming slate-beacon.';
  communitySecrets.push(attributedReplyText, anonymousReplyText, forgedReplyText);
  const bobReply = await bobPersonas.respond(aliceRotatedForBob, attributedReplyText);
  const carolAnonReply = await carolPersonas.respond(aliceRotatedForBob, anonymousReplyText, { attribution: 'anonymous' });
  {
    const forgedId = hex(randomBytes(16));
    const ephem = randomBytes(32);
    const ephem_pub = hex(x25519.getPublicKey(ephem));
    const aad = ['proxeny-response-v1', D, '1', forgedId, ephem_pub];
    const shared = x25519.getSharedSecret(ephem, unhex(aliceRotatedOwn.request_kem_pub, 32));
    const boxKey = derive(shared, aad, 32);
    const forgedPayload = {
      post_id: aliceRotatedOwn.post_id,
      response_id: forgedId,
      text: forgedReplyText,
      responder_intro_kem_pub: hex(x25519.getPublicKey(randomBytes(32))),
      responder_intro_sig_pub: publicKey(randomBytes(32)),
      persona_pk: bobPersona.persona_pk,
      persona_sig: '11'.repeat(64),
    };
    const forgedBox = { ephem_pub, ...(await encryptPadded(boxKey, forgedPayload, paddedSizes.response, aad)) };
    const forgedProof = await proveMembership(carol.entropy, D, 1,
      (await checkMembership(config, epoch1, carol.entropy, 1, null, communityFetch)).members,
      messageHash(D, 1, 'respond', digest(unhex(forgedBox.ciphertext_hex, paddedSizes.response + 16))),
      scopeHash(D, 1, 'respond', utcPeriod(), 5));
    await coordinator('responses', {
      epoch: 1, period: utcPeriod(), slot: 5, response_id: forgedId, ...forgedBox, proof: forgedProof,
    });
  }
  const receivedPersonaReplies = await alicePersonas.responses([aliceRotatedOwn]);
  assert.equal(receivedPersonaReplies.length, 2);
  const verifiedBobReply = receivedPersonaReplies.find(item => item.response_id === bobReply.response_id);
  assert.deepEqual(verifiedBobReply.author, {
    handle: 'slate-beacon', status: 'active', persona_pk_hash: bobPersona.persona_pk_hash, own: false,
  });
  const verifiedAnonReply = receivedPersonaReplies.find(item => item.response_id === carolAnonReply.response_id);
  assert.equal(verifiedAnonReply.author, null);

  // Direct @handle DMs: encrypted inbox discovery, deterministic sent recovery, forged DM rejection, and blind double-opt-in reveal.
  const dmText1 = 'Hey slate-beacon, want to compare design notes privately?';
  const dmText2 = 'Sure cedar-harbor, let us swap Signal handles.';
  const forgedDmText = 'Impersonated DM pretending to be cedar-harbor.';
  const dmContacts = ['cedar@signal.example', 'slate@signal.example'];
  communitySecrets.push(dmText1, dmText2, forgedDmText, ...dmContacts);
  await alicePersonas.sendDirectMessage(bobPersona, dmText1);
  // Carol forges a DM into Bob's inbox impersonating Alice's handle; Bob must drop it fail-closed.
  {
    const forgedId = hex(randomBytes(16));
    const bobTag = dmInboxTag(D, 1, bobPersona.persona_pk_hash);
    const ephem = randomBytes(32);
    const ephem_pub = hex(x25519.getPublicKey(ephem));
    const aad = mailboxAad(D, 1, forgedId, bobTag, ephem_pub);
    const shared = x25519.getSharedSecret(ephem, unhex(personaKemPublicKey(bobPersona.persona_pk), 32));
    const boxKey = derive(shared, aad, 32);
    const forgedPayload = {
      kind: 'direct', msg_id: forgedId,
      sender_persona_pk: rotatedPersona.persona_pk,
      recipient_persona_pk_hash: bobPersona.persona_pk_hash,
      intro_kem_pub: hex(x25519.getPublicKey(randomBytes(32))),
      intro_sig_pub: publicKey(randomBytes(32)),
      text: forgedDmText,
      sender_sig: '22'.repeat(64),
    };
    const forgedBox = { ephem_pub, ...(await encryptPadded(boxKey, forgedPayload, paddedSizes.mailbox, aad)) };
    const forgedProof = await proveMembership(carol.entropy, D, 1,
      (await checkMembership(config, epoch1, carol.entropy, 1, null, communityFetch)).members,
      messageHash(D, 1, 'post', mailboxPayloadDigest(forgedId, bobTag, forgedBox)),
      scopeHash(D, 1, 'post', utcPeriod(), 4));
    await coordinator('mailbox', {
      epoch: 1, period: utcPeriod(), slot: 4, msg_id: forgedId, tag_hex: bobTag, ...forgedBox, proof: forgedProof,
    });
  }
  const bobDmsBeforeReply = await bobPersonas.directMessages();
  assert.equal(bobDmsBeforeReply.length, 1);
  assert.equal(bobDmsBeforeReply[0].peer.handle, 'cedar-harbor');
  assert.deepEqual(bobDmsBeforeReply[0].messages.map(m => [m.own, m.text]), [[false, dmText1]]);
  await bobPersonas.sendDirectMessage(rotatedPersona, dmText2);
  // Alice recovers both her own sent DM and Bob's reply purely from her recovery phrase (no peerHashes cache).
  const [aliceDmThread] = await alicePersonas.directMessages();
  const [bobDmThread] = await bobPersonas.directMessages();
  assert(aliceDmThread.messages.every(m => m.ephem_pub.length === 1120 * 2));
  assert(aliceDmThread.intro.peerPqKemPub && bobDmThread.intro.peerPqKemPub);
  assert.deepEqual(new Set(aliceDmThread.messages.map(m => `${m.own}:${m.text}`)), new Set([`true:${dmText1}`, `false:${dmText2}`]));
  assert.deepEqual(new Set(bobDmThread.messages.map(m => `${m.own}:${m.text}`)), new Set([`false:${dmText1}`, `true:${dmText2}`]));
  assert.equal(aliceDmThread.intro.hid, bobDmThread.intro.hid);
  assert.notEqual(aliceDmThread.intro.req_sig_pub, rotatedPersona.persona_pk);
  assert.notEqual(aliceDmThread.intro.resp_sig_pub, bobPersona.persona_pk);
  await alicePersonas.deposit(aliceDmThread.intro, dmContacts[0]);
  await bobPersonas.deposit(bobDmThread.intro, dmContacts[1]);
  const dmBothDeposited = await alicePersonas.status(aliceDmThread.intro);
  await alicePersonas.accept(aliceDmThread.intro, dmBothDeposited);
  await bobPersonas.accept(bobDmThread.intro, dmBothDeposited);
  const dmCommitted = await alicePersonas.status(aliceDmThread.intro);
  assert.equal(await alicePersonas.reveal(aliceDmThread.intro, dmCommitted), dmContacts[1]);
  assert.equal(await bobPersonas.reveal(bobDmThread.intro, dmCommitted), dmContacts[0]);
  await alicePersonas.ack(aliceDmThread.intro);
  await bobPersonas.ack(bobDmThread.intro);
  const tempDmAlice = 'Temporary Alice DM to delete from sender side.';
  const tempDmBob = 'Temporary Bob DM to delete from recipient side.';
  communitySecrets.push(tempDmAlice, tempDmBob);
  await alicePersonas.sendDirectMessage(bobPersona, tempDmAlice);
  await bobPersonas.sendDirectMessage(rotatedPersona, tempDmBob);
  const [aliceWithTemp] = await alicePersonas.directMessages();
  const aliceSentTemp = aliceWithTemp.messages.find(m => m.own && m.text === tempDmAlice);
  const bobSentTemp = aliceWithTemp.messages.find(m => !m.own && m.text === tempDmBob);
  assert(aliceSentTemp && aliceSentTemp.server_deletable === true);
  assert(bobSentTemp && bobSentTemp.server_deletable === true);
  await alicePersonas.deleteDirectMessage(aliceWithTemp.ownPersona, aliceWithTemp.peer, aliceSentTemp);
  await alicePersonas.deleteDirectMessage(aliceWithTemp.ownPersona, aliceWithTemp.peer, bobSentTemp);
  const [aliceAfterTempDelete] = await alicePersonas.directMessages();
  assert.equal(aliceAfterTempDelete.messages.length, 2);
  const carolPost = await carolPersonas.postBoard(postFields);
  const contentWithPersonas = await steward('content');
  assert.equal(contentWithPersonas.handle_salt, handleSalt);
  assert.deepEqual(contentWithPersonas.personas, await coordinator('epochs/1/personas'));
  const carolOwn = (await carolPersonas.board()).find(post => post.post_id === carolPost.post_id);
  const mutedReplyResult = await carolPersonas.postComment(carolOwn, { body: personaCommentBody });
  const replyBeforeMute = (await carolPersonas.comments(carolOwn)).find(row => row.comment_id === mutedReplyResult.comment_id);
  // Role changes stay entirely on the Community Server; actions use existing admin routes.
  await steward('moderators/grant', { persona_pk_hash: rotatedPersona.persona_pk_hash });
  assert.deepEqual(await alicePersonas.moderators(), [rotatedPersona.persona_pk_hash]);
  await assert.rejects(alicePersonas.modMutePersona(rotatedPersona, rotatedPersona.persona_pk_hash), expectHttp(409, /yourself/u));
  await steward('moderators/grant', { persona_pk_hash: bobPersona.persona_pk_hash });
  await assert.rejects(alicePersonas.modMutePersona(rotatedPersona, bobPersona.persona_pk_hash), expectHttp(403, /another moderator/u));
  await steward('moderators/revoke', { persona_pk_hash: bobPersona.persona_pk_hash });
  const modPost = await bobPersonas.postBoard({ ...postFields, title: 'Moderator post removal' });
  const modPostRow = (await bobPersonas.board()).find(row => row.post_id === modPost.post_id);
  const modComment = await bobPersonas.postComment(modPostRow, { body: 'Moderator comment removal' });
  const modPoll = await bobPersonas.createPoll('Moderator poll removal', ['One', 'Two']);
  await alicePersonas.modHide(rotatedPersona, { objectType: 'board_comment', objectId: modComment.comment_id });
  assert.equal((await bobPersonas.comments(modPostRow)).length, 0);
  await alicePersonas.modHide(rotatedPersona, { objectType: 'board_post', objectId: modPost.post_id });
  assert(!(await bobPersonas.board()).some(row => row.post_id === modPost.post_id));
  await alicePersonas.modHide(rotatedPersona, { objectType: 'poll', objectId: modPoll.poll_id });
  assert(!(await bobPersonas.polls()).some(row => row.poll_id === modPoll.poll_id));
  await alicePersonas.modMutePersona(rotatedPersona, carolPersona.persona_pk_hash);
  await assert.rejects(alicePersonas.modMutePersona(rotatedPersona, carolPersona.persona_pk_hash), expectHttp(409, /muted/u));
  await steward('moderators/revoke', { persona_pk_hash: rotatedPersona.persona_pk_hash });
  assert.deepEqual(await alicePersonas.moderators(), []);
  await assert.rejects(alicePersonas.modHide(rotatedPersona, { objectType: 'board_post', objectId: rotatedPost.post_id }), expectHttp(403, /Moderator/u));
  await assert.rejects(alicePersonas.modMutePersona(rotatedPersona, bobPersona.persona_pk_hash), expectHttp(403, /Moderator/u));

  await assert.rejects(carolPersonas.editBoard(carolOwn, postFields), expectHttp(403, /Persona is muted/u));
  await assert.rejects(carolPersonas.editComment(carolOwn, replyBeforeMute, { body: personaCommentBody }), expectHttp(403, /muted/u));
  const mutedReply = (await carolPersonas.comments(carolOwn)).find(row => row.comment_id === mutedReplyResult.comment_id);
  assert.equal(mutedReply.author.status, 'muted');
  assert.equal(mutedReply.editable, false);
  assert.equal(mutedReply.deletable, true);
  await carolPersonas.deleteComment(mutedReply);
  const beforeMuteRejection = coord.query('SELECT count(*) AS n FROM nullifiers').n;
  await assert.rejects(carolPersonas.postBoard({ ...postFields, attribution: { mode: 'persona', persona: carolPersona } }),
    expectHttp(403, /Persona is muted/u));
  await assert.rejects(carolPersonas.respond(aliceRotatedForBob, 'Muted persona reply',
    { attribution: { mode: 'persona', persona: { ...carolPersona, status: 'muted' } } }), /not active/u);
  assert.equal(coord.query('SELECT count(*) AS n FROM nullifiers').n, beforeMuteRejection);
  const anonymousPost = await carolPersonas.postBoard({ ...postFields, attribution: 'anonymous' });
  await steward('policy', { posting_policy: 'handle_required' });
  await assert.rejects(
    carolPersonas.postBoard({ ...postFields, attribution: 'anonymous' }),
    expectHttp(403, /handle is required/u),
  );
  await steward('policy', { posting_policy: 'allow_anonymous' });
  const carolRows = await carolPersonas.board();
  assert.equal(carolRows.find(post => post.post_id === anonymousPost.post_id).author, null);
  assert.equal(carolRows.find(post => post.post_id === carolPost.post_id).author.status, 'muted');
  const mutedPost = carolRows.find(post => post.post_id === carolPost.post_id);
  assert.equal(mutedPost.editable, false);
  assert.equal(mutedPost.deletable, true);
  await carolPersonas.deleteBoard(mutedPost);
  await carolPersonas.deleteBoard(mutedPost);
  assert(!(await carolPersonas.board()).some(post => post.post_id === carolPost.post_id));
  await assert.rejects(carolPersonas.editBoard(carolOwn, postFields), expectHttp(409, /Post is hidden/u));
  await alicePersonas.deleteBoard(retired);
  assert(!(await alicePersonas.board()).some(post => post.post_id === retired.post_id));
  await carolPersonas.burnPersona(carolPersona);
  await assert.rejects(steward('mute-persona', { persona_pk_hash: carolPersona.persona_pk_hash }),
    expectHttp(409, /Persona is burned/u));
  privacy();
  // Keep the existing hidden-content checks independent of the new lifecycle posts.
  for (const post of await coordinator('epochs/1/board')) {
    await steward('hide', { epoch: 1, object_type: 'board', object_id: post.post_id });
  }
  // Seed one unhidden Epoch 1 post + comment and one Epoch 1 poll to verify multi-epoch rollover continuity.
  const archivePostFields = { category: config.categories[0], title: 'Epoch 1 archive ladder loan', body: 'Step ladder available to borrow.' };
  const archiveCommentBody = 'Epoch 1 comment preserved across rollover.';
  const archivePollQuestion = 'Epoch 1 archive meetup day?';
  const archivePollOptions = ['Saturday', 'Sunday'];
  communitySecrets.push(...Object.values(archivePostFields), archiveCommentBody, archivePollQuestion, ...archivePollOptions);
  const archivePostCreated = await alicePersonas.postBoard(archivePostFields);
  const archivePostRow = (await alicePersonas.board()).find(post => post.post_id === archivePostCreated.post_id);
  await alicePersonas.postComment(archivePostRow, { body: archiveCommentBody });
  const archiveAnonFields = {
    category: config.categories[0],
    title: 'Epoch 1 anonymous archive post',
    body: 'Archived anonymous post for moderator hiding.',
  };
  communitySecrets.push(...Object.values(archiveAnonFields));
  await bobPersonas.postBoard({ ...archiveAnonFields, attribution: 'anonymous' });
  const archivePollCreated = await alicePersonas.createPoll(archivePollQuestion, archivePollOptions);
  await alicePersonas.vote(archivePollCreated.poll_id, 0);
  console.log('Personas: encrypted claims, reserved handles, permanent burns, immediate rotation, mute and anonymous fallback passed');

  const escrow = (await steward('escrow')).find(blob => blob.blob_id === bob.escrow.blob_id);
  const proofs = await Promise.all(setup.shares.map(share => makeDecryptionShare(D, escrow, share)));
  const publicQuorum = {
    version: setup.version,
    threshold: setup.threshold,
    shares: setup.shares.map(({ index, kem_pk, ed25519_pk, mldsa_pk }) => ({ index, kem_pk, ed25519_pk, mldsa_pk })),
  };
  await assert.rejects(decryptEscrow(D, escrow, proofs.slice(0, 2), publicQuorum), /3 steward shares/u);
  const expected = { person_ref: bob.person_ref, pseudonym_id: bob.pseudonym_id };
  for (const [i, firstShare] of proofs.entries()) {
    for (const [offset, secondShare] of proofs.slice(i + 1).entries()) {
      for (const thirdShare of proofs.slice(i + offset + 2)) {
        assert.deepEqual(await decryptEscrow(D, escrow, [firstShare, secondShare, thirdShare], publicQuorum), expected);
      }
    }
  }
  const quorum = [proofs[0], proofs[2], proofs[4]];
  const recovered = await decryptEscrow(D, escrow, quorum, publicQuorum);
  const forgedShare = {
    ...quorum[0],
    share_hex: (quorum[0].share_hex.startsWith('00') ? 'ff' : '00') + quorum[0].share_hex.slice(2),
  };
  await assert.rejects(decryptEscrow(D, escrow, [forgedShare, ...quorum.slice(1)], publicQuorum), /Invalid decryption share/u);
  await assert.rejects(decryptEscrow(D, escrow, [quorum[0], quorum[0], quorum[1]], publicQuorum), /Duplicate steward/u);
  const changedCiphertext = { ...escrow, iv_hex: escrow.iv_hex === '00'.repeat(12) ? '11'.repeat(12) : '00'.repeat(12) };
  await assert.rejects(decryptEscrow(D, changedCiphertext, quorum, publicQuorum), /Invalid decryption share/u);
  const quorumShares = [setup.shares[0], setup.shares[2], setup.shares[4]];
  const revokeSigs = quorumShares.map(share => signRevocation(D, recovered.pseudonym_id, share));
  await assert.rejects(steward('revoke', { pseudonym_id: recovered.pseudonym_id }), expectHttp(400, /fields/u));
  await assert.rejects(steward('revoke', { pseudonym_id: recovered.pseudonym_id, signatures: revokeSigs.slice(0, 2) }),
    expectHttp(403, /3 steward revocation signatures/u));
  await assert.rejects(steward('revoke', { pseudonym_id: recovered.pseudonym_id, signatures: [revokeSigs[0], revokeSigs[0], revokeSigs[1]] }),
    expectHttp(403, /Duplicate steward/u));
  await assert.rejects(steward('revoke', {
    pseudonym_id: recovered.pseudonym_id,
    signatures: [{ ...revokeSigs[0], mldsa_sig: (revokeSigs[0].mldsa_sig.startsWith('00') ? 'ff' : '00') + revokeSigs[0].mldsa_sig.slice(2) }, ...revokeSigs.slice(1)],
  }), expectHttp(403, /Invalid steward revocation signature/u));
  await assert.rejects(steward('revoke', { pseudonym_id: alice.pseudonym_id, signatures: revokeSigs }),
    expectHttp(403, /Invalid steward revocation signature/u));
  await steward('revoke', { pseudonym_id: recovered.pseudonym_id, signatures: revokeSigs });
  await assert.rejects(sendIssue(bobIssue), expectHttp(403, /^revoked$/u));
  console.log('All ten PQ steward quorums recovered Bob. Two shares, duplicates, forged shares and forged hybrid revocations were rejected');

  const opened = await steward('open-epoch', { epoch: 2 });
  assert.deepEqual(await steward('open-epoch', { epoch: 2 }), opened);
  const epoch2 = await getManifest(config, memberFetch);
  assert.equal(epoch2.active_epoch, 2);
  assert(!JSON.stringify(epoch2).includes('read_token_hash'));
  await assertAnonymousReadsDenied(2);
  for (const route of communityRoutes) {
    await assert.rejects(coordinator('epochs/2/' + route), expectHttp(401, /^Invalid read token$/u));
  }
  assert.notEqual(epoch2.epochs[1].key_id, epoch2.epochs[0].key_id);
  await assert.rejects(coordinatorAdmin('epochs', { epoch: 2, spki: epoch2.epochs[0].spki }),
    expectHttp(409, /already pinned/u));
  const epoch1AfterCutover = await snapshot(1);
  assert.deepEqual(epoch1AfterCutover.checkpoint, rolling.checkpoint);
  assert.equal(epoch1AfterCutover.checkpoint_mldsa_sig, rolling.checkpoint_mldsa_sig);
  assert.equal(await redeem({ ...alice1, epoch: 2 }), 'invalid');
  assert.equal(await redeem(alice1), 'already-enrolled');

  for (const person of [alice, carol]) {
    const member = await lookupMember(config, person.entropy, memberFetch);
    assert.equal(member.standing, 'active');
    assert.notEqual(membershipCommitment(person.entropy, D, 2), membershipCommitment(person.entropy, D, 1));
    assert.equal((await enrollMember(config, epoch2, person.entropy, member.pseudonym_id, memberFetch)).status, 'accepted');
  }
  assert.equal((await lookupMember(config, bob.entropy, memberFetch)).standing, 'revoked');
  await assert.rejects(enrollMember(config, epoch2, bob.entropy, bob.pseudonym_id, memberFetch), expectHttp(403, /^revoked$/u));
  assert.equal((await seal(2)).added, 2);
  assert.equal((await checkMembership(config, epoch2, alice.entropy, 2, null, memberFetch)).included, true);
  assert.equal((await checkMembership(config, epoch2, carol.entropy, 2, null, memberFetch)).included, true);
  const excluded = await checkMembership(config, epoch2, bob.entropy, 2, null, memberFetch);
  assert.equal(excluded.included, false);
  assert.equal(excluded.count, 2);
  const issuedEpoch2 = await issueMember(config, epoch2, alice.entropy, alice.pseudonym_id, memberFetch);
  const boardKey2 = issuedEpoch2.board_key;
  assert.equal(issuedEpoch2.epoch_keys['1'], boardKey1);
  assert.equal(issuedEpoch2.epoch_keys['2'], boardKey2);
  assert.notEqual(boardKey2, boardKey1);
  await assert.rejects(issueMember(config, epoch2, bob.entropy, bob.pseudonym_id, memberFetch), expectHttp(403, /^revoked$/u));
  await assert.rejects(aliceCommunity.editBoard(alicePost, postFields), expectHttp(409, /Epoch is not active/u));
  await assert.rejects(aliceCommunity.deleteBoard(alicePost), expectHttp(409, /Epoch is not active/u));
  await assert.rejects(aliceCommunity.editComment(alicePost, parentComment, { body: parentBody }), expectHttp(409, /Epoch is not active/u));
  await assert.rejects(aliceCommunity.deleteComment(parentComment), expectHttp(409, /Epoch is not active/u));
  const alice2Community = communityClient(config, epoch2, alice.entropy, boardKey2, communityFetch, personaOptions);
  assert.equal((await alice2Community.myPersona()).handle, rotatedPersona.handle);
  assert.equal((await alice2Community.myPersona()).active_in_epoch, false);
  await alice2Community.activatePersona(rotatedPersona);
  assert.equal((await alice2Community.myPersona()).active_in_epoch, true);
  await assert.rejects(alice2Community.activatePersona(rotatedPersona),
    expectHttp(409, /already active in this epoch/u));
  const bob2Community = communityClient(config, epoch2, bob.entropy, boardKey1, communityFetch);
  await assert.rejects(bob2Community.activatePersona(bobPersona), /absent from the sealed epoch/u);
  const nextPost = { category: 'Housing', title: 'October short-term sublet', body: 'A quiet furnished room near the green line.' };
  communitySecrets.push(...Object.values(nextPost));
  await alice2Community.postBoard(nextPost);
  assert.equal((await alice2Community.board())[0].title, nextPost.title);
  assert.equal((await alice2Community.board())[0].author.handle, rotatedPersona.handle);
  for (const read of [() => bob2Community.board(), () => bob2Community.responses([]),
    () => bob2Community.mailbox(), () => bob2Community.polls(),
    () => bob2Community.status({ hid: '12'.repeat(32) })]) {
    await assert.rejects(read, expectHttp(401, /^Invalid read token$/u));
  }
  const epoch2Content = await steward('content');
  assert.equal(epoch2Content.epoch, 2);
  assert.equal(epoch2Content.board_key, boardKey2);
  assert.equal(epoch2Content.posts.length, 1);
  await assert.rejects(bob2Community.postBoard(nextPost), /absent from the sealed epoch/u);
  await assert.rejects(bob2Community.postBoard({ ...nextPost, attribution: { mode: 'persona', persona: bobPersona } }),
    /absent from the sealed epoch/u);
  const { members: members2 } = await snapshot(2);
  const period2 = utcPeriod();
  await assert.rejects(proveMembership(bob.entropy, D, 2, members2, messageHash(D, 2, 'request', 'x'),
    scopeHash(D, 2, 'request', period2, 0)), /absent from the sealed epoch/u);
  await rejectPost({}, 409, /Epoch is not active/u);
  const directoryRows = await steward('members');
  assert.deepEqual(directoryRows.find(person => person.pseudonym_id === bob.pseudonym_id).issued_epochs, [1]);
  assert.deepEqual(directoryRows.find(person => person.pseudonym_id === carol.pseudonym_id).issued_epochs, [1, 2]);
  const alice2Archive = communityClient(config, epoch2, alice.entropy, boardKey2, communityFetch,
    { ...personaOptions, archiveKeys: issuedEpoch2.epoch_keys });
  const archivePosts = await alice2Archive.board();
  assert(archivePosts.some(post => post.epoch === 2 && !post.archived && post.title === nextPost.title));
  const archivedEpoch1Post = archivePosts.find(post => post.post_id === archivePostCreated.post_id);
  assert(archivedEpoch1Post && archivedEpoch1Post.epoch === 1 && archivedEpoch1Post.archived === true,
    'Epoch 1 posts should roll over into multi-epoch board archive');
  assert.equal(archivedEpoch1Post.editable, false);
  assert.equal(archivedEpoch1Post.deletable, false);
  const beforeCrossEpochComments = await alice2Archive.comments(archivedEpoch1Post);
  assert.equal(beforeCrossEpochComments.length, 1);
  assert.equal(beforeCrossEpochComments[0].body, archiveCommentBody);
  assert.equal(beforeCrossEpochComments[0].epoch, 1);
  const crossEpochReplyText = 'Cross-epoch follow-up reply in Epoch 2.';
  communitySecrets.push(crossEpochReplyText);
  await alice2Archive.postComment(archivedEpoch1Post, { body: crossEpochReplyText });
  const afterCrossEpochComments = await alice2Archive.comments(archivedEpoch1Post);
  assert.equal(afterCrossEpochComments.length, 2);
  assert.equal(afterCrossEpochComments[0].epoch, 1);
  assert.equal(afterCrossEpochComments[1].body, crossEpochReplyText);
  assert.equal(afterCrossEpochComments[1].epoch, 2);
  assert.equal(alice2Archive.postCommentCount(archivedEpoch1Post, await alice2Archive.commentCounts()), 2);
  const archivePolls = await alice2Archive.polls();
  const archivedEpoch1Poll = archivePolls.find(poll => poll.poll_id === archivePollCreated.poll_id);
  assert(archivedEpoch1Poll && archivedEpoch1Poll.epoch === 1 && archivedEpoch1Poll.archived === true,
    'Epoch 1 polls should roll over as closed archive');
  assert.deepEqual(archivedEpoch1Poll.tallies, [1, 0]);
  // Epoch 1 DM history with Bob rolls over into Epoch 2 even after Bob is excluded from Epoch 2.
  const archiveDms = await alice2Archive.directMessages();
  const rolledOverBobDm = archiveDms.find(thread => thread.peer.handle === 'slate-beacon');
  assert(rolledOverBobDm, 'Epoch 1 DM history should roll over into Epoch 2');
  assert.deepEqual(new Set(rolledOverBobDm.messages.map(m => `${m.epoch}:${m.own}:${m.text}`)),
    new Set([`1:true:${dmText1}`, `1:false:${dmText2}`]));
  assert.equal(rolledOverBobDm.intro.epoch, 1);
  assert.equal((await alice2Archive.status(rolledOverBobDm.intro)).committed, 1);

  console.log('Epoch 2 cutover, pinned distinct RSA key, multi-epoch archive/reply/poll/DM continuity, and Bob’s exclusion passed');

  await coord.close();
  services[1] = await startCoordinator({
    dataDir: join(root, 'coordinator'), D, clientOrigin: pwa.url, stewardOrigin: directory.url,
    stewardPubkey: publicKey(adminSeed), bind: new URL(coord.url).host,
  });
  const epoch1AfterRestart = await snapshot(1);
  assert.deepEqual(epoch1AfterRestart.checkpoint, rolling.checkpoint);
  assert.equal(epoch1AfterRestart.checkpoint_mldsa_sig, rolling.checkpoint_mldsa_sig);
  const restored = decodePhrase(alice.phrase);
  assert.equal(directoryIdentity(restored, D).auth_pubkey, alice.auth_pubkey);
  assert.equal((await lookupMember(config, restored, memberFetch)).pseudonym_id, alice.pseudonym_id);
  for (const epoch of [1, 2]) assert((await checkMembership(config, epoch2, restored, epoch, null, memberFetch)).included);
  assert.equal((await issuance({ ...alice, entropy: restored }, epoch1)).blind.blinded_msg, aliceIssue.blind.blinded_msg);
  const restoredKey = (await issueMember(config, epoch2, restored, alice.pseudonym_id, memberFetch)).board_key;
  assert.equal(restoredKey, boardKey2);
  const restoredCommunity = communityClient(config, epoch2, restored, restoredKey, communityFetch, personaOptions);
  assert.equal((await restoredCommunity.board())[0].own, true);
  assert.equal((await restoredCommunity.myPersona()).generation, 1);
  for (const [object_type, object_id, route, idField] of [
    ['board_post', post_id, 'board', 'post_id'], ['poll', poll_id, 'polls', 'poll_id'],
  ]) {
    const hidden = await steward('hide', { epoch: 1, object_type, object_id });
    assert.equal(hidden.hidden, true);
    assert(!(await coordinator('epochs/1/' + route)).some(row => row[idField] === object_id));
  }
  const invitedCommunity = communityClient(config, epoch2, carol.entropy, boardKey2, communityFetch, personaOptions);
  const invitedPost = { category: 'Mentorship', title: 'Invited member offering feedback', body: 'Bring a draft to discuss.' };
  communitySecrets.push(...Object.values(invitedPost));
  const invitedResult = await invitedCommunity.postBoard(invitedPost);
  assert(await verifyProof(requests.get('/v1/board/posts').proof));
  assert((await invitedCommunity.board()).some(post => post.post_id === invitedResult.post_id && post.own));
  console.log('Bearer invite to blind issuance, redemption, seal and real Groth16 board post passed');

  // Verify real coordinator deletion for responses, intro mailbox messages, and archived Epoch 1 DMs.
  const invitedBoardPost = (await invitedCommunity.board()).find(post => post.post_id === invitedResult.post_id);
  const alicePeerBoardPost = (await restoredCommunity.board()).find(post => post.post_id === invitedResult.post_id);
  const deletableRespText = 'Private response ready to be deleted.';
  const deletableIntroMsgText = 'Temporary intro message to delete.';
  communitySecrets.push(deletableRespText, deletableIntroMsgText);
  const { response_id: deletableRespId } = await restoredCommunity.respond(alicePeerBoardPost, deletableRespText);
  const carolReceived = (await invitedCommunity.responses(invitedCommunity.board())).find(r => r.response_id === deletableRespId);
  assert(carolReceived && carolReceived.deletable === true);
  const aliceRespIntro = restoredCommunity.introduction(alicePeerBoardPost);
  const carolReqIntro = invitedCommunity.introduction(invitedBoardPost, carolReceived);
  await restoredCommunity.sendIntroMessage(aliceRespIntro, deletableIntroMsgText);
  const [introMsgRow] = await invitedCommunity.introMessages(carolReqIntro);
  assert(introMsgRow && introMsgRow.server_deletable === true);
  await restoredCommunity.deleteIntroMessage(aliceRespIntro, introMsgRow);
  assert.equal((await invitedCommunity.introMessages(carolReqIntro)).length, 0);
  assert.equal(coord.query('SELECT COUNT(*) AS n FROM mailbox WHERE msg_id = ?', introMsgRow.msg_id).n, 0);
  await invitedCommunity.deleteResponse(invitedBoardPost, carolReceived);
  assert(!(await invitedCommunity.responses(invitedCommunity.board())).some(r => r.response_id === deletableRespId));
  assert.equal(coord.query('SELECT COUNT(*) AS n FROM responses WHERE response_id = ?', deletableRespId).n, 0);

  // Also test deleting a rolled-over Epoch 1 DM message from Epoch 2.
  assert(rolledOverBobDm.messages.every(m => m.server_deletable === true));
  await alice2Archive.deleteDirectMessage(rolledOverBobDm.ownPersona, rolledOverBobDm.peer, rolledOverBobDm.messages[0]);
  const afterArchivedDmDelete = await alice2Archive.directMessages();
  const rolledAfter = afterArchivedDmDelete.find(thread => thread.peer.handle === 'slate-beacon');
  assert.equal(rolledAfter.messages.length, 1);
  console.log('Response, intro mailbox, and bidirectional active/archived DM server deletions passed');

  privacy();
  console.log('Coordinator restart, phrase-only restore, signed moderation and final schema, row and WAL privacy checks passed');
  if (process.env.PROXENY_PLAYWRIGHT_MODULE) {
    const { browserChecks } = await import('./browser.mjs');
    const operatorAdmin = adminClient(config, operatorEntropy, memberFetch);
    await browserChecks({
      pwaUrl: pwa.url, config, branding, alice, carol, handleSalt,
      aliceClient: restoredCommunity, peerClient: invitedCommunity,
      operatorAdmin,
      bootstrapAdmin: person => {
        bootstrapAdmin(person);
        directory.db.prepare('DELETE FROM admins WHERE auth_pubkey = ?').run(operatorIdentity.auth_pubkey);
      },
      outputDir: process.env.PROXENY_BROWSER_OUTPUT ?? join(root, 'browser-output'),
    });
  }
  console.log('All end-to-end assertions passed');
} finally {
  try {
    await Promise.all(services.map(service => service.close ? service.close() : new Promise(resolve => {
      service.server.close(() => {
        service.db?.close();
        resolve();
      });
      service.server.closeAllConnections();
    })));
  } finally {
    await terminateZk();
  }
}
