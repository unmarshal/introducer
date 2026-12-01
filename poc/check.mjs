import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:net';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, communityConfig } from './build.mjs';
import { startCoordinator } from './coordinator/server.mjs';
import { startStewards } from './stewards/server.mjs';
import { startPwa } from './pwa/serve.mjs';
import {
  blindRenewal, decodePhrase, digest, directoryIdentity, generatePhrase, hex, importEpochKey,
  issueRequest, lookupRequest, membershipCommitment, randomBytes, signValue, unblindRenewal, unhex,
} from './lib/crypto.mjs';
import { decryptEscrow, encryptEscrow, makeDecryptionShare, newPseudonym, signRevocation } from './lib/escrow.mjs';
import { trustManifest, verifySnapshot } from './lib/history.mjs';
import { api, checkMembership, enrollMember, getManifest, lookupMember } from './lib/member.mjs';

assert.equal(process.versions.node.split('.')[0], '24', 'Use Node 24');
for (const [name, version] of Object.entries({
  '@scure/bip39': '2.0.1', '@semaphore-protocol/identity': '4.14.0', '@zk-kit/lean-imt': '2.2.5',
  '@zk-kit/baby-jubjub': '1.0.3', '@noble/curves': '2.0.1', '@noble/hashes': '2.0.1', 'poseidon-lite': '0.3.0',
})) {
  const file = new URL('../interop/node_modules/' + name + '/package.json', import.meta.url);
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).version, version, name);
}
const root = mkdtempSync(fileURLToPath(new URL('./.check-', import.meta.url)));
process.on('exit', () => rmSync(root, { recursive: true, force: true }));
process.once('SIGINT', () => process.exit(130));
process.once('SIGTERM', () => process.exit(143));
const services = [];
const adminToken = hex(randomBytes(32));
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
function inspectDb(service, path, expectedColumns, forbidden) {
  assert.equal(service.db.prepare('PRAGMA journal_mode').get().journal_mode, 'wal');
  const tables = service.db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name").all();
  assert.deepEqual(tables.map(({ name }) => name), Object.keys(expectedColumns).sort());
  for (const { name } of tables) {
    const columns = service.db.prepare('PRAGMA table_info(' + name + ')').all();
    assert.deepEqual(columns.map(column => column.name), expectedColumns[name]);
    const rows = JSON.stringify(service.db.prepare('SELECT * FROM ' + name).all());
    for (const secret of forbidden) assert(!rows.includes(secret), name + ' contains cross-boundary data');
  }
  for (const raw of [path, path + '-wal']) {
    const bytes = readFileSync(raw);
    for (const secret of forbidden) assert(!bytes.includes(secret), raw + ' contains cross-boundary data');
  }
}

try {
  const buildPaths = build({ pwaDir: join(root, 'pwa'), stewardDir: join(root, 'stewards-ui') });
  for (const file of ['index.html', 'member.js', 'community.json']) assert(existsSync(join(buildPaths.pwaDir, file)));

  const pwa = await startPwa({ port: 0, dist: buildPaths.pwaDir });
  services.push(pwa);
  const stewardPort = await unusedPort();
  const coord = await startCoordinator({
    port: 0, dataDir: join(root, 'coordinator'), D, clientOrigin: pwa.url,
    stewardOrigin: 'http://127.0.0.1:' + stewardPort, adminToken,
  });
  services.push(coord);
  const directory = await startStewards({
    port: stewardPort, dataDir: join(root, 'directory'), D, clientOrigin: pwa.url, coordinatorUrl: coord.url,
    adminToken, bundleFile: buildPaths.stewardBundle,
  });
  services.push(directory);
  assert.equal(new Set(services.map(service => service.url)).size, 3);
  const steward = (path, body) => api(directory.url, '/api/stewards/' + path, body);
  const memberFetch = async (url, options) => {
    const response = await fetch(url, { ...options, headers: { ...options.headers, Origin: pwa.url } });
    assert.equal(response.headers.get('Access-Control-Allow-Origin'), pwa.url, url);
    return response;
  };
  const memberAPI = (origin, route, body) => api(origin, route, body, memberFetch);
  const dir = (path, body) => memberAPI(directory.url, '/api/directory/' + path, body);
  const redeem = async body => (await memberAPI(coord.url, '/api/redeem', body)).status;
  const snapshot = epoch => memberAPI(coord.url, '/api/epochs/' + epoch + '/snapshot');
  const coordinatorAdmin = (path, body, origin = directory.url) => api(coord.url, '/api/admin/' + path, body,
    (url, options) => fetch(url, { ...options, headers: { ...options.headers, Origin: origin, 'X-Demo-Admin': adminToken } }));
  const seal = epoch => steward('seal', { epoch });

  assert((await api(coord.url, '/api/health')).ok && (await api(directory.url, '/api/health')).ok);
  assert.equal((await api(coord.url, '/api/manifest')).active_epoch, null);
  await steward('open-epoch', { epoch: 1 });
  const manifest = await memberAPI(coord.url, '/api/manifest');
  const config = communityConfig(manifest, coord.url, directory.url);
  writeFileSync(join(buildPaths.pwaDir, 'community.json'), JSON.stringify(config));
  const epoch1 = await getManifest(config, memberFetch);
  assert.equal(epoch1.active_epoch, 1);
  assert.throws(() => trustManifest({ ...config, manifestFingerprint: '00'.repeat(32) }, manifest), /fingerprint/iu);
  const wrongSpki = structuredClone(manifest);
  wrongSpki.epochs[0].spki = wrongSpki.epochs[0].spki.replace(/^../u, '00');
  assert.throws(() => trustManifest(config, wrongSpki), /epoch manifest/iu);

  for (const [url, mime, text] of [
    [pwa.url, 'text/html', 'Community membership'],
    [pwa.url + '/member.js', 'text/javascript'],
    [pwa.url + '/community.json', 'application/json', manifest.F],
    [pwa.url + '/manifest.webmanifest', 'application/manifest+json', 'standalone'],
    [pwa.url + '/sw.js', 'text/javascript', 'introducer-shell'],
    [directory.url, 'text/html', 'Steward console'],
    [directory.url + '/stewards.js', 'text/javascript'],
  ]) {
    const response = await fetch(url);
    assert.equal(response.status, 200);
    assert(response.headers.get('Content-Type').includes(mime));
    const content = await response.text();
    assert(content.length > 100);
    if (text) assert(content.includes(text));
  }
  for (const [url, method, origin, status] of [
    [directory.url + '/api/directory/issue', 'POST', pwa.url, 204],
    [directory.url + '/api/directory/issue', 'POST', coord.url, 403],
    [directory.url + '/api/stewards/setup', 'GET', pwa.url, 405],
    [coord.url + '/api/redeem', 'POST', pwa.url, 204],
    [coord.url + '/api/redeem', 'POST', directory.url, 403],
    [coord.url + '/api/admin/seal', 'POST', directory.url, 204],
    [coord.url + '/api/admin/seal', 'POST', pwa.url, 403],
  ]) {
    const response = await fetch(url, {
      method: 'OPTIONS', headers: { Origin: origin, 'Access-Control-Request-Method': method },
    });
    assert.equal(response.status, status, url);
    assert.equal(response.headers.get('Access-Control-Allow-Origin'), status === 204 ? origin : null);
  }
  await assert.rejects(api(directory.url, '/api/stewards/setup', undefined,
    (url, options) => fetch(url, { ...options, headers: { Origin: pwa.url } })), expectHttp(403, /Steward origin/u));
  await assert.rejects(api(coord.url, '/api/admin/seal', { epoch: 1 }), expectHttp(403, /Administrator/u));
  await assert.rejects(coordinatorAdmin('seal', { epoch: 1 }, pwa.url), expectHttp(403, /Origin/u));
  console.log('Three origins, static bundles, signed deployment roster and route-specific CORS passed');

  const setup = await steward('setup');
  assert.equal(setup.deploymentId, D);
  assert.equal(setup.shares.length, 5);
  const directoryPath = join(root, 'directory', 'directory.sqlite');
  const coordinatorPath = join(root, 'coordinator', 'coordinator.sqlite');
  const people = [];
  async function onboard(person_ref) {
    const phrase = generatePhrase();
    const entropy = decodePhrase(phrase);
    assert.equal(entropy.length, 16);
    const { seed, auth_pubkey } = directoryIdentity(entropy, D);
    const pseudonym_id = newPseudonym();
    const escrow = await encryptEscrow(D, setup.PK_stewards, { person_ref, pseudonym_id });
    assert(!escrow.ciphertext_hex.includes(Buffer.from(person_ref).toString('hex')));
    await assert.rejects(steward('onboard', { pseudonym_id, auth_pubkey, escrow, person_ref }), expectHttp(400, /fields/u));
    assert.deepEqual(await steward('onboard', { pseudonym_id, auth_pubkey, escrow }), { pseudonym_id, standing: 'active' });
    const person = { person_ref, phrase, entropy, seed, auth_pubkey, pseudonym_id, escrow };
    people.push(person);
    assert.deepEqual(await lookupMember(config, entropy, memberFetch), { pseudonym_id, standing: 'active' });
    return person;
  }
  const alice = await onboard('Alice Example');
  const bob = await onboard('Bob Example');
  assert.equal((await steward('escrow')).length, 2);
  assert.equal(directory.db.prepare('SELECT COUNT(*) AS n FROM members').get().n, 2);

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
    const directoryForbidden = [...names, ...fingerprints,
      ...people.flatMap(person => [1, 2].map(epoch => membershipCommitment(person.entropy, D, epoch)))];
    inspectDb(directory, directoryPath, {
      settings: ['name', 'value'], members: ['pseudonym_id', 'auth_pubkey', 'standing', 'created_at'],
      issuance_ledger: ['pseudonym_id', 'epoch', 'blinded_msg_hash', 'blind_sig'],
      escrow_blobs: ['blob_id', 'c1_x', 'c1_y', 'iv_hex', 'ciphertext_hex', 'created_at'],
      epoch_keys: ['epoch', 'spki', 'private_key', 'key_id', 'opens', 'closes'],
      challenges: ['nonce', 'auth_pubkey', 'expires'],
    }, directoryForbidden);
    inspectDb(coord, coordinatorPath, {
      settings: ['name', 'value'], epochs: ['epoch', 'spki', 'key_id', 'opens', 'closes', 'fingerprint'],
      spent: ['epoch', 'token_hash'], pending: ['epoch', 'token_hash', 'commitment'],
      members: ['epoch', 'position', 'commitment'], history: ['epoch', 'sequence', 'entry'],
      checkpoints: ['epoch', 'sequence', 'envelope'],
    }, [...names, ...fingerprints, ...people.flatMap(person => [person.pseudonym_id, person.auth_pubkey])]);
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
  assert.deepEqual(concurrentRetry, retry);
  const otherBlind = await issuance(alice, epoch1, randomBytes(16));
  await assert.rejects(sendIssue(otherBlind), expectHttp(409, /different blind/u));
  const bobIssue = await issuance(bob, epoch1);
  await assert.rejects(sendIssue({ ...bobIssue, auth_sig: aliceIssue.auth_sig }), expectHttp(401, /signature/u));
  const bobSigned = await sendIssue(bobIssue);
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
  await assert.rejects(redeem({ ...alice1, commitment: '01' }), expectHttp(400, /decimal/iu));
  assert.equal((await snapshot(1)).members.length, 0);

  assert.equal((await seal(1)).added, 2);
  const first = await snapshot(1);
  assert.deepEqual(new Set(first.members), new Set([alice1.commitment, bob1.commitment]));
  for (const { commitment } of [alice1, bob1]) {
    assert(verifySnapshot(epoch1, 1, first, commitment).proof);
  }
  const emptySeal = await seal(1);
  assert.equal(emptySeal.added, 0);
  assert.deepEqual(emptySeal.checkpoint, first.checkpoint);
  assert.equal(coord.db.prepare('SELECT COUNT(*) AS n FROM pending').get().n, 0);
  assert.equal(await redeem(alice1), 'already-enrolled');
  assert.equal(coord.db.prepare('SELECT COUNT(*) AS n FROM spent').get().n, 2);
  // Simulate a halt before first publication. The same committed state is re-signed.
  coord.db.prepare('DELETE FROM checkpoints WHERE epoch = 1 AND sequence = ?').run(first.log.length);
  assert.deepEqual((await snapshot(1)).checkpoint, first.checkpoint);
  console.log('Epoch 1 RSA-PSS blind issuance, lost reply, retry priority, shuffled seal and committed checkpoint passed');

  const carol = await onboard('Carol Example');
  assert.equal((await enrollMember(config, epoch1, carol.entropy, carol.pseudonym_id, memberFetch)).status, 'accepted');
  assert.equal((await seal(1)).added, 1);
  const rolling = await snapshot(1);
  const carol1 = membershipCommitment(carol.entropy, D, 1);
  assert.deepEqual(rolling.log.slice(0, first.log.length), first.log);
  assert.deepEqual(rolling.members, [...first.members, carol1]);
  assert.equal(rolling.log.at(-1)[6], 'append');
  assert(verifySnapshot(epoch1, 1, rolling, carol1, first.checkpoint).included);
  assert.throws(() => verifySnapshot(epoch1, 1, first, carol1, rolling.checkpoint), /rollback or fork/u);
  const shifted = structuredClone(rolling);
  shifted.members.reverse();
  assert.throws(() => verifySnapshot(epoch1, 1, shifted, carol1), /Ordered members/u);
  const forgedCheckpoint = structuredClone(rolling);
  forgedCheckpoint.checkpoint[1] = '00'.repeat(64);
  assert.throws(() => verifySnapshot(epoch1, 1, forgedCheckpoint, carol1), /signed checkpoint/u);
  console.log('Carol enrolled mid-epoch. Rolling Append, signed prefix, rollback and tamper checks passed');

  const escrow = (await steward('escrow')).find(blob => blob.blob_id === bob.escrow.blob_id);
  const proofs = setup.shares.map(share => makeDecryptionShare(D, escrow, share));
  const publicShares = setup.shares.map(({ index, publicShare }) => ({ index, publicShare }));
  await assert.rejects(decryptEscrow(D, escrow, proofs.slice(0, 2), publicShares), /three steward shares/u);
  const expected = { person_ref: bob.person_ref, pseudonym_id: bob.pseudonym_id };
  for (const [i, firstShare] of proofs.entries()) {
    for (const [offset, secondShare] of proofs.slice(i + 1).entries()) {
      for (const thirdShare of proofs.slice(i + offset + 2)) {
        assert.deepEqual(await decryptEscrow(D, escrow, [firstShare, secondShare, thirdShare], publicShares), expected);
      }
    }
  }
  const quorum = [proofs[0], proofs[2], proofs[4]];
  const recovered = await decryptEscrow(D, escrow, quorum, publicShares);
  const forgedShare = { ...quorum[0], z: quorum[0].z === '1' ? '2' : '1' };
  await assert.rejects(decryptEscrow(D, escrow, [forgedShare, ...quorum.slice(1)], publicShares), /Invalid DLEQ proof/u);
  await assert.rejects(decryptEscrow(D, escrow, [quorum[0], quorum[0], quorum[1]], publicShares), /Duplicate steward/u);
  const changedCiphertext = { ...escrow, iv_hex: escrow.iv_hex === '00'.repeat(12) ? '11'.repeat(12) : '00'.repeat(12) };
  await assert.rejects(decryptEscrow(D, changedCiphertext, quorum, publicShares), /Invalid DLEQ proof/u);
  const quorumShares = [setup.shares[0], setup.shares[2], setup.shares[4]];
  const revokeSigs = quorumShares.map(share => signRevocation(D, recovered.pseudonym_id, share));
  await assert.rejects(steward('revoke', { pseudonym_id: recovered.pseudonym_id }), expectHttp(400, /fields/u));
  await assert.rejects(steward('revoke', { pseudonym_id: recovered.pseudonym_id, signatures: revokeSigs.slice(0, 2) }),
    expectHttp(403, /three steward revocation signatures/u));
  await assert.rejects(steward('revoke', { pseudonym_id: recovered.pseudonym_id, signatures: [revokeSigs[0], revokeSigs[0], revokeSigs[1]] }),
    expectHttp(403, /Duplicate steward/u));
  await assert.rejects(steward('revoke', { pseudonym_id: recovered.pseudonym_id, signatures: [{ ...revokeSigs[0], z: revokeSigs[0].z === '1' ? '2' : '1' }, ...revokeSigs.slice(1)] }),
    expectHttp(403, /Invalid steward revocation signature/u));
  await assert.rejects(steward('revoke', { pseudonym_id: alice.pseudonym_id, signatures: revokeSigs }),
    expectHttp(403, /Invalid steward revocation signature/u));
  await steward('revoke', { pseudonym_id: recovered.pseudonym_id, signatures: revokeSigs });
  await assert.rejects(sendIssue(bobIssue), expectHttp(403, /^revoked$/u));
  console.log('All ten steward quorums recovered Bob. Two shares, duplicates, forged DLEQ and unsigned revocations were rejected');

  const opened = await steward('open-epoch', { epoch: 2 });
  assert.deepEqual(await steward('open-epoch', { epoch: 2 }), opened);
  const epoch2 = await getManifest(config, memberFetch);
  assert.equal(epoch2.active_epoch, 2);
  assert.notEqual(epoch2.epochs[1].key_id, epoch2.epochs[0].key_id);
  await assert.rejects(coordinatorAdmin('epochs', { epoch: 2, spki: epoch2.epochs[0].spki }),
    expectHttp(409, /already pinned/u));
  assert.deepEqual((await snapshot(1)).checkpoint, rolling.checkpoint);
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
  const directoryRows = await steward('members');
  assert.deepEqual(directoryRows.find(person => person.pseudonym_id === bob.pseudonym_id).issued_epochs, [1]);
  assert.deepEqual(directoryRows.find(person => person.pseudonym_id === carol.pseudonym_id).issued_epochs, [1, 2]);
  console.log('Epoch 2 cutover, pinned distinct RSA key, independent commitments and Bob’s exclusion passed');

  const restored = decodePhrase(alice.phrase);
  assert.equal(directoryIdentity(restored, D).auth_pubkey, alice.auth_pubkey);
  assert.equal((await lookupMember(config, restored, memberFetch)).pseudonym_id, alice.pseudonym_id);
  for (const epoch of [1, 2]) assert((await checkMembership(config, epoch2, restored, epoch, null, memberFetch)).included);
  assert.equal((await issuance({ ...alice, entropy: restored }, epoch1)).blind.blinded_msg, aliceIssue.blind.blinded_msg);
  privacy();
  console.log('Phrase-only restore verified Alice in both epochs. Final schema, row and WAL privacy checks passed');
  console.log('All end-to-end assertions passed');
} finally {
  await Promise.all(services.map(service => new Promise(resolve => {
    service.server.close(() => {
      service.db?.close();
      resolve();
    });
    service.server.closeAllConnections();
  })));
}
