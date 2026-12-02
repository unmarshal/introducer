import { digest, hashValue, isHex, unhex, validEpoch, validPublicKey, verifyValue } from '../lib/crypto.mjs';
import { FIELD } from '../lib/history.mjs';
import { cors, demand, fields, readJson, send, transaction } from '../lib/http.mjs';
import { messageHash, pollScope, scopeHash, slotLimits, utcPeriod, verifyProof, voteMessage, ZK_DEPTH } from '../lib/zk.mjs';
import { ackValue, acceptValue, depositValue, packageHash, paddedSizes } from '../lib/community-format.mjs';

export const communitySchema = `
  CREATE TABLE IF NOT EXISTS nullifiers (
    epoch INTEGER NOT NULL REFERENCES epochs, scope_hash TEXT NOT NULL, nullifier TEXT NOT NULL,
    PRIMARY KEY (epoch, scope_hash, nullifier)
  ) STRICT;
  CREATE TABLE IF NOT EXISTS board_posts (
    post_id TEXT PRIMARY KEY, epoch INTEGER NOT NULL REFERENCES epochs,
    iv_hex TEXT NOT NULL, ciphertext_hex TEXT NOT NULL, created_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS responses (
    response_id TEXT PRIMARY KEY, epoch INTEGER NOT NULL REFERENCES epochs,
    ephem_pub TEXT NOT NULL, iv_hex TEXT NOT NULL, ciphertext_hex TEXT NOT NULL, created_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS intros (
    hid TEXT PRIMARY KEY, epoch INTEGER NOT NULL REFERENCES epochs, req_sig_pub TEXT NOT NULL, resp_sig_pub TEXT NOT NULL,
    req_ephem_pub TEXT, req_iv_hex TEXT, req_ciphertext_hex TEXT, req_pkg_hash TEXT,
    resp_ephem_pub TEXT, resp_iv_hex TEXT, resp_ciphertext_hex TEXT, resp_pkg_hash TEXT,
    req_accepted INTEGER NOT NULL DEFAULT 0, resp_accepted INTEGER NOT NULL DEFAULT 0,
    committed INTEGER NOT NULL DEFAULT 0, req_acked INTEGER NOT NULL DEFAULT 0,
    resp_acked INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS polls (
    poll_id TEXT PRIMARY KEY, epoch INTEGER NOT NULL REFERENCES epochs, option_count INTEGER NOT NULL,
    iv_hex TEXT NOT NULL, ciphertext_hex TEXT NOT NULL, created_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS votes (
    epoch INTEGER NOT NULL REFERENCES epochs, poll_id TEXT NOT NULL REFERENCES polls,
    nullifier TEXT NOT NULL, option_index INTEGER NOT NULL,
    PRIMARY KEY (epoch, poll_id, nullifier)
  ) STRICT;
  CREATE INDEX IF NOT EXISTS board_posts_by_epoch ON board_posts (epoch, created_at, post_id);
  CREATE INDEX IF NOT EXISTS responses_by_epoch ON responses (epoch, created_at, response_id);
  CREATE INDEX IF NOT EXISTS polls_by_epoch ON polls (epoch, created_at, poll_id);
`;

const reads = /^\/api\/epochs\/([1-9][0-9]*)\/(?:(board|responses|polls)|intros\/([a-f0-9]{64}))$/u;
const proofFields = ['epoch', 'period', 'slot', 'proof'];
const envelopeFields = ['iv_hex', 'ciphertext_hex'];
const sealedFields = ['ephem_pub', ...envelopeFields];
const introFields = ['epoch', 'hid', 'role', 'signature'];

const fq = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const scalar = (value, modulus) => typeof value === 'string' && /^(0|[1-9][0-9]{0,76})$/u.test(value) &&
  value.trim() === value && BigInt(value) < modulus;

function checkEnvelope(value, paddedSize, sealed = false) {
  demand(isHex(value.iv_hex, 12) && isHex(value.ciphertext_hex, paddedSize + 16) &&
    (!sealed || (isHex(value.ephem_pub, 32) && value.ephem_pub !== '00'.repeat(32))), 'Invalid encrypted envelope');
}

function introStatus(row) {
  const { hid, epoch, req_pkg_hash, resp_pkg_hash, req_accepted, resp_accepted, committed, req_acked, resp_acked } = row;
  const result = { hid, epoch, has_req_deposit: req_pkg_hash !== null, has_resp_deposit: resp_pkg_hash !== null,
    req_pkg_hash, resp_pkg_hash, req_accepted, resp_accepted, committed, req_acked, resp_acked };
  for (const prefix of ['req', 'resp']) {
    if (committed && row[prefix + '_ciphertext_hex'] !== null) {
      result[prefix + '_package'] = {
        ephem_pub: row[prefix + '_ephem_pub'], iv_hex: row[prefix + '_iv_hex'], ciphertext_hex: row[prefix + '_ciphertext_hex'],
      };
    }
  }
  return result;
}

export function communityRoutes({ db, D, clientOrigin, activeEpoch, epochRow, sealedRoot, now }) {
  const introRow = (epoch, hid) => db.prepare('SELECT * FROM intros WHERE epoch = ? AND hid = ?').get(epoch, hid);
  const demandActive = epoch => demand(validEpoch(epoch) && epoch === activeEpoch(), 'Epoch is not active', 409);
  const demandRoot = (epoch, root) => demand(root !== '0' && sealedRoot(epoch) === root, 'Proof must use the latest sealed root', 403);
  // snarkjs caches its worker-backed curve after initialization finishes.
  let verification = Promise.resolve();
  async function withProof({ epoch, proof }, scope, message, action) {
    demandActive(epoch);
    fields(proof, ['merkleTreeDepth', 'merkleTreeRoot', 'nullifier', 'message', 'scope', 'points']);
    demand(proof.merkleTreeDepth === ZK_DEPTH &&
      scalar(proof.merkleTreeRoot, FIELD) && scalar(proof.nullifier, FIELD) &&
      Array.isArray(proof.points) && proof.points.length === 8 && proof.points.every(point => scalar(point, fq)),
    'Invalid Semaphore proof encoding');
    demandRoot(epoch, proof.merkleTreeRoot);
    demand(proof.scope === scope && proof.message === message, 'Semaphore proof scope or message does not match', 403);
    const verified = verification.then(() => verifyProof(proof)).catch(() => false);
    verification = verified;
    demand(await verified, 'Invalid Semaphore proof', 403);
    return transaction(db, () => {
      demandActive(epoch);
      demandRoot(epoch, proof.merkleTreeRoot);
      const spent = db.prepare('INSERT INTO nullifiers VALUES (?, ?, ?) ON CONFLICT DO NOTHING')
        .run(epoch, scope, proof.nullifier);
      demand(spent.changes === 1, 'Already spent', 409);
      return action();
    });
  }
  function rateLimited(body, kind, payloadDigest, action) {
    const { epoch, period, slot } = body;
    demand(period === utcPeriod() && Number.isInteger(slot) && slot >= 0 && slot < slotLimits[kind],
      'Invalid UTC period or slot');
    return withProof(body, scopeHash(D, epoch, kind, period, slot), messageHash(D, epoch, kind, payloadDigest), () => {
      demand(period === utcPeriod(), 'UTC period expired', 409);
      return action();
    });
  }
  function storeEncrypted(body, kind, idField, table, extraFields, size) {
    fields(body, [...proofFields, idField, ...envelopeFields, ...extraFields]);
    const id = body[idField];
    demand(isHex(id, 16), 'Invalid object ID');
    checkEnvelope(body, size, kind === 'respond');
    if (kind === 'poll_create') {
      demand(Number.isInteger(body.option_count) && body.option_count >= 2 && body.option_count <= 10,
        'Invalid poll option count');
    }
    return rateLimited(body, kind, digest(unhex(body.ciphertext_hex, size + 16)), () => {
      const params = [id, body.epoch, ...extraFields.map(field => body[field]), body.iv_hex, body.ciphertext_hex, now()];
      const result = db.prepare(`INSERT INTO ${table} VALUES (${params.map(() => '?').join(', ')}) ON CONFLICT DO NOTHING`)
        .run(...params);
      demand(result.changes === 1, 'Object ID already exists', 409);
      return { [idField]: id };
    });
  }
  function deposit(body) {
    const responder = body?.role === 'responder';
    fields(body, ['hid', 'role', 'signature', 'req_sig_pub', 'resp_sig_pub', 'pkg_hash', ...sealedFields,
      ...(responder ? proofFields : ['epoch'])]);
    const { epoch, hid, role, req_sig_pub, resp_sig_pub, pkg_hash, ephem_pub, iv_hex, ciphertext_hex, signature } = body;
    demandActive(epoch);
    checkEnvelope(body, paddedSizes.contact, true);
    demand(isHex(hid, 32) && (responder || role === 'requester') && validPublicKey(req_sig_pub) &&
      validPublicKey(resp_sig_pub) && req_sig_pub !== resp_sig_pub, 'Invalid introduction');
    demand(pkg_hash === packageHash(body), 'Package hash does not match');
    const ownPub = responder ? resp_sig_pub : req_sig_pub;
    demand(verifyValue(ownPub, depositValue(D, epoch, hid, role, ownPub, pkg_hash), signature), 'Invalid deposit signature', 403);
    const prefix = responder ? 'resp' : 'req';
    const store = () => {
      demandActive(epoch);
      const row = introRow(epoch, hid);
      if (row) {
        demand(row.req_sig_pub === req_sig_pub && row.resp_sig_pub === resp_sig_pub, 'Introduction keys do not match', 409);
        const saved = row[prefix + '_pkg_hash'];
        demand(saved === null || saved === pkg_hash, 'A package was already deposited for this role', 409);
        if (saved === pkg_hash) return introStatus(row);
      } else {
        const result = db.prepare('INSERT INTO intros (hid, epoch, req_sig_pub, resp_sig_pub, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING')
          .run(hid, epoch, req_sig_pub, resp_sig_pub, now());
        demand(result.changes === 1, 'Introduction ID already exists', 409);
      }
      db.prepare(`UPDATE intros SET ${prefix}_ephem_pub = ?, ${prefix}_iv_hex = ?, ${prefix}_ciphertext_hex = ?,
        ${prefix}_pkg_hash = ? WHERE hid = ?`).run(ephem_pub, iv_hex, ciphertext_hex, pkg_hash, hid);
      return introStatus(introRow(epoch, hid));
    };
    return responder ? rateLimited(body, 'enter', hashValue([hid, pkg_hash]), store) : transaction(db, store);
  }
  function actOnIntro(body, ack) {
    const { epoch, hid, role, signature } = fields(body, introFields);
    demand(validEpoch(epoch) && isHex(hid, 32) && ['requester', 'responder'].includes(role), 'Invalid introduction');
    const prefix = role === 'requester' ? 'req' : 'resp';
    const peer = role === 'requester' ? 'resp' : 'req';
    return transaction(db, () => {
      const row = introRow(epoch, hid);
      demand(row && row.req_pkg_hash && row.resp_pkg_hash, 'Both parties must deposit first', 409);
      const value = ack ? ackValue(D, epoch, hid, role) : acceptValue(D, epoch, hid, role, row);
      demand(verifyValue(row[prefix + '_sig_pub'], value, signature), 'Invalid introduction signature', 403);
      if (ack) {
        demand(row.committed === 1, 'Both parties must accept first', 409);
        db.prepare(`UPDATE intros SET ${prefix}_acked = 1, ${peer}_ephem_pub = NULL,
          ${peer}_iv_hex = NULL, ${peer}_ciphertext_hex = NULL WHERE hid = ?`).run(hid);
      } else {
        db.prepare(`UPDATE intros SET ${prefix}_accepted = 1, committed = ${peer}_accepted WHERE hid = ?`).run(hid);
      }
      return introStatus(introRow(epoch, hid));
    });
  }
  function vote(body) {
    const { epoch, poll_id, option_index, proof } = fields(body, ['epoch', 'poll_id', 'option_index', 'proof']);
    demandActive(epoch);
    demand(isHex(poll_id, 16) && Number.isInteger(option_index), 'Invalid vote encoding');
    const poll = db.prepare('SELECT option_count FROM polls WHERE epoch = ? AND poll_id = ?').get(epoch, poll_id);
    demand(poll, 'Poll not found', 404);
    demand(option_index >= 0 && option_index < poll.option_count, 'Poll option is out of range');
    return withProof(body, pollScope(D, epoch, poll_id), voteMessage(D, epoch, poll_id, option_index), () => {
      db.prepare('INSERT INTO votes VALUES (?, ?, ?, ?)').run(epoch, poll_id, proof.nullifier, option_index);
      return { poll_id };
    });
  }
  function read(epoch, type, hid) {
    demand(validEpoch(epoch), 'Invalid epoch');
    demand(epochRow(epoch), 'Unknown epoch', 404);
    if (hid) {
      const row = introRow(epoch, hid);
      demand(row, 'Introduction not found', 404);
      return introStatus(row);
    }
    if (type === 'board') return db.prepare('SELECT * FROM board_posts WHERE epoch = ? ORDER BY created_at DESC, post_id').all(epoch);
    if (type === 'responses') return db.prepare('SELECT * FROM responses WHERE epoch = ? ORDER BY created_at DESC, response_id').all(epoch);
    const polls = db.prepare('SELECT * FROM polls WHERE epoch = ? ORDER BY created_at DESC, poll_id').all(epoch)
      .map(row => ({ ...row, tallies: Array(row.option_count).fill(0), total_votes: 0 }));
    const byId = new Map(polls.map(poll => [poll.poll_id, poll]));
    for (const { poll_id, option_index, count } of db.prepare(
      'SELECT poll_id, option_index, COUNT(*) AS count FROM votes WHERE epoch = ? GROUP BY poll_id, option_index').all(epoch)) {
      const poll = byId.get(poll_id);
      poll.tallies[option_index] = count;
      poll.total_votes += count;
    }
    return polls;
  }
  const handlers = new Map([
    ['/api/board/posts', body => storeEncrypted(body, 'request', 'post_id', 'board_posts', [], paddedSizes.board)],
    ['/api/responses', body => storeEncrypted(body, 'respond', 'response_id', 'responses', ['ephem_pub'], paddedSizes.response)],
    ['/api/polls', body => storeEncrypted(body, 'poll_create', 'poll_id', 'polls', ['option_count'], paddedSizes.poll)],
    ['/api/polls/vote', vote],
    ['/api/intros/deposit', deposit],
    ['/api/intros/accept', body => actOnIntro(body, false)],
    ['/api/intros/ack', body => actOnIntro(body, true)],
  ]);
  return async (req, res, path) => {
    const write = handlers.get(path);
    const match = reads.exec(path);
    if (!write && !match) return false;
    if (!cors(req, res, { origins: [clientOrigin], methods: [write ? 'POST' : 'GET'] })) {
      send(res, write ? await write(await readJson(req)) : read(Number(match[1]), match[2], match[3]));
    }
    return true;
  };
}
