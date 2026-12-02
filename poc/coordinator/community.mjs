import { digest, hashValue, isHex, unhex, validEpoch, validPublicKey, verifyValue } from '../lib/crypto.mjs';
import { FIELD } from '../lib/history.mjs';
import { cors, demand, fields, readJson, send, transaction } from '../lib/http.mjs';
import { messageHash, pollScope, scopeHash, slotLimits, utcPeriod, verifyProof, voteMessage, ZK_DEPTH } from '../lib/zk.mjs';
import { ackValue, acceptValue, depositValue, packageHash, paddedSizes } from '../lib/community-format.mjs';

export const communitySchema = `
  CREATE TABLE IF NOT EXISTS nullifiers (
    epoch INTEGER NOT NULL REFERENCES epochs,
    scope_hash TEXT NOT NULL,
    nullifier TEXT NOT NULL,
    PRIMARY KEY (epoch, scope_hash, nullifier)
  ) STRICT;
  CREATE TABLE IF NOT EXISTS board_posts (
    post_id TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL REFERENCES epochs,
    iv_hex TEXT NOT NULL,
    ciphertext_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS responses (
    response_id TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL REFERENCES epochs,
    ephem_pub TEXT NOT NULL,
    iv_hex TEXT NOT NULL,
    ciphertext_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS intros (
    hid TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL REFERENCES epochs,
    req_sig_pub TEXT NOT NULL,
    resp_sig_pub TEXT NOT NULL,
    req_ephem_pub TEXT,
    req_iv_hex TEXT,
    req_ciphertext_hex TEXT,
    req_pkg_hash TEXT,
    resp_ephem_pub TEXT,
    resp_iv_hex TEXT,
    resp_ciphertext_hex TEXT,
    resp_pkg_hash TEXT,
    req_accepted INTEGER NOT NULL DEFAULT 0,
    resp_accepted INTEGER NOT NULL DEFAULT 0,
    committed INTEGER NOT NULL DEFAULT 0,
    req_acked INTEGER NOT NULL DEFAULT 0,
    resp_acked INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS polls (
    poll_id TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL REFERENCES epochs,
    option_count INTEGER NOT NULL,
    iv_hex TEXT NOT NULL,
    ciphertext_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS votes (
    epoch INTEGER NOT NULL REFERENCES epochs,
    poll_id TEXT NOT NULL REFERENCES polls,
    nullifier TEXT NOT NULL,
    option_index INTEGER NOT NULL,
    PRIMARY KEY (epoch, poll_id, nullifier)
  ) STRICT;
  CREATE INDEX IF NOT EXISTS board_posts_by_epoch ON board_posts (epoch, created_at, post_id);
  CREATE INDEX IF NOT EXISTS responses_by_epoch ON responses (epoch, created_at, response_id);
  CREATE INDEX IF NOT EXISTS polls_by_epoch ON polls (epoch, created_at, poll_id);
`;

const READ_ROUTE = /^\/api\/epochs\/([1-9][0-9]*)\/(?:(board|responses|polls)|intros\/([a-f0-9]{64}))$/u;
const PROOF_FIELDS = ['epoch', 'period', 'slot', 'proof'];
const ENVELOPE_FIELDS = ['iv_hex', 'ciphertext_hex'];
const SEALED_FIELDS = ['ephem_pub', ...ENVELOPE_FIELDS];
const INTRO_ACTION_FIELDS = ['epoch', 'hid', 'role', 'signature'];

// BN254 base-field modulus for Groth16 curve coordinates.
const BN254_FQ = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;

function isCanonicalScalar(value, modulus) {
  return typeof value === 'string'
    && /^(0|[1-9][0-9]{0,76})$/u.test(value)
    && value.trim() === value
    && BigInt(value) < modulus;
}

function validateEncryptedEnvelope(value, paddedSize, requireEphemeralKey = false) {
  demand(isHex(value.iv_hex, 12), 'Invalid encrypted envelope IV');
  demand(isHex(value.ciphertext_hex, paddedSize + 16), 'Invalid encrypted envelope ciphertext');
  if (requireEphemeralKey) {
    demand(isHex(value.ephem_pub, 32) && value.ephem_pub !== '00'.repeat(32), 'Invalid encrypted envelope ephemeral key');
  }
}

function formatIntroStatus(row) {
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

export function communityRoutes({ db, D, clientOrigin, activeEpoch, epochRow, sealedRoot, now }) {
  const getIntro = (epoch, hid) => db.prepare('SELECT * FROM intros WHERE epoch = ? AND hid = ?').get(epoch, hid);
  const demandActiveEpoch = epoch => demand(validEpoch(epoch) && epoch === activeEpoch(), 'Epoch is not active', 409);
  const demandLatestRoot = (epoch, root) =>
    demand(root !== '0' && sealedRoot(epoch) === root, 'Proof must use the latest sealed root', 403);

  // Serialize snarkjs verification initialization cleanly across concurrent requests.
  let verificationQueue = Promise.resolve();

  async function withVerifiedProof({ epoch, proof }, expectedScope, expectedMessage, commitAction) {
    demandActiveEpoch(epoch);
    fields(proof, ['merkleTreeDepth', 'merkleTreeRoot', 'nullifier', 'message', 'scope', 'points']);

    demand(proof.merkleTreeDepth === ZK_DEPTH, 'Invalid Semaphore proof depth');
    demand(isCanonicalScalar(proof.merkleTreeRoot, FIELD), 'Invalid Semaphore proof root');
    demand(isCanonicalScalar(proof.nullifier, FIELD), 'Invalid Semaphore proof nullifier');
    demand(
      Array.isArray(proof.points) && proof.points.length === 8 && proof.points.every(pt => isCanonicalScalar(pt, BN254_FQ)),
      'Invalid Semaphore proof encoding',
    );
    demandLatestRoot(epoch, proof.merkleTreeRoot);
    demand(
      proof.scope === expectedScope && proof.message === expectedMessage,
      'Semaphore proof scope or message does not match',
      403,
    );

    const verified = verificationQueue.then(() => verifyProof(proof)).catch(() => false);
    verificationQueue = verified;
    demand(await verified, 'Invalid Semaphore proof', 403);

    // Re-check epoch and root inside the write transaction to prevent TOCTOU races across seals/cutovers.
    return transaction(db, () => {
      demandActiveEpoch(epoch);
      demandLatestRoot(epoch, proof.merkleTreeRoot);
      const inserted = db.prepare('INSERT INTO nullifiers VALUES (?, ?, ?) ON CONFLICT DO NOTHING')
        .run(epoch, expectedScope, proof.nullifier);
      demand(inserted.changes === 1, 'Already spent', 409);
      return commitAction();
    });
  }

  function withRateLimit(body, kind, payloadDigest, commitAction) {
    const { epoch, period, slot } = body;
    demand(period === utcPeriod(), 'Invalid UTC period');
    demand(Number.isInteger(slot) && slot >= 0 && slot < slotLimits[kind], 'Invalid slot');

    const scope = scopeHash(D, epoch, kind, period, slot);
    const message = messageHash(D, epoch, kind, payloadDigest);
    return withVerifiedProof(body, scope, message, () => {
      demand(period === utcPeriod(), 'UTC period expired', 409);
      return commitAction();
    });
  }

  function handleEncryptedWrite(body, kind, idField, table, extraFields, paddedSize) {
    fields(body, [...PROOF_FIELDS, idField, ...ENVELOPE_FIELDS, ...extraFields]);
    const id = body[idField];
    demand(isHex(id, 16), 'Invalid object ID');
    validateEncryptedEnvelope(body, paddedSize, kind === 'respond');

    if (kind === 'poll_create') {
      demand(Number.isInteger(body.option_count) && body.option_count >= 2 && body.option_count <= 10, 'Invalid poll option count');
    }

    const payloadDigest = digest(unhex(body.ciphertext_hex, paddedSize + 16));
    return withRateLimit(body, kind, payloadDigest, () => {
      const params = [id, body.epoch, ...extraFields.map(field => body[field]), body.iv_hex, body.ciphertext_hex, now()];
      const placeholders = params.map(() => '?').join(', ');
      const inserted = db.prepare(`INSERT INTO ${table} VALUES (${placeholders}) ON CONFLICT DO NOTHING`).run(...params);
      demand(inserted.changes === 1, 'Object ID already exists', 409);
      return { [idField]: id };
    });
  }

  function handleIntroDeposit(body) {
    const isResponder = body?.role === 'responder';
    const required = [
      'hid', 'role', 'signature', 'req_sig_pub', 'resp_sig_pub', 'pkg_hash',
      ...SEALED_FIELDS,
      ...(isResponder ? PROOF_FIELDS : ['epoch']),
    ];
    fields(body, required);

    const { epoch, hid, role, req_sig_pub, resp_sig_pub, pkg_hash, ephem_pub, iv_hex, ciphertext_hex, signature } = body;
    demandActiveEpoch(epoch);
    validateEncryptedEnvelope(body, paddedSizes.contact, true);
    demand(isHex(hid, 32) && (isResponder || role === 'requester'), 'Invalid introduction');
    demand(validPublicKey(req_sig_pub) && validPublicKey(resp_sig_pub) && req_sig_pub !== resp_sig_pub, 'Invalid introduction keys');
    demand(pkg_hash === packageHash(body), 'Package hash does not match');

    const ownPub = isResponder ? resp_sig_pub : req_sig_pub;
    demand(verifyValue(ownPub, depositValue(D, epoch, hid, role, ownPub, pkg_hash), signature), 'Invalid deposit signature', 403);

    const prefix = isResponder ? 'resp' : 'req';
    const commitDeposit = () => {
      demandActiveEpoch(epoch);
      const existing = getIntro(epoch, hid);
      if (existing) {
        demand(existing.req_sig_pub === req_sig_pub && existing.resp_sig_pub === resp_sig_pub, 'Introduction keys do not match', 409);
        const savedHash = existing[prefix + '_pkg_hash'];
        demand(savedHash === null || savedHash === pkg_hash, 'A package was already deposited for this role', 409);
        if (savedHash === pkg_hash) {
          return formatIntroStatus(existing);
        }
      } else {
        const inserted = db.prepare(
          'INSERT INTO intros (hid, epoch, req_sig_pub, resp_sig_pub, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING',
        ).run(hid, epoch, req_sig_pub, resp_sig_pub, now());
        demand(inserted.changes === 1, 'Introduction ID already exists', 409);
      }

      db.prepare(`
        UPDATE intros
        SET ${prefix}_ephem_pub = ?, ${prefix}_iv_hex = ?, ${prefix}_ciphertext_hex = ?, ${prefix}_pkg_hash = ?
        WHERE hid = ?
      `).run(ephem_pub, iv_hex, ciphertext_hex, pkg_hash, hid);

      return formatIntroStatus(getIntro(epoch, hid));
    };

    if (isResponder) {
      return withRateLimit(body, 'enter', hashValue([hid, pkg_hash]), commitDeposit);
    }
    return transaction(db, commitDeposit);
  }

  function handleIntroAction(body, isAck) {
    const { epoch, hid, role, signature } = fields(body, INTRO_ACTION_FIELDS);
    demand(validEpoch(epoch) && isHex(hid, 32) && ['requester', 'responder'].includes(role), 'Invalid introduction');

    const prefix = role === 'requester' ? 'req' : 'resp';
    const peer = role === 'requester' ? 'resp' : 'req';

    return transaction(db, () => {
      const row = getIntro(epoch, hid);
      demand(row && row.req_pkg_hash && row.resp_pkg_hash, 'Both parties must deposit first', 409);

      const expectedPayload = isAck ? ackValue(D, epoch, hid, role) : acceptValue(D, epoch, hid, role, row);
      demand(verifyValue(row[prefix + '_sig_pub'], expectedPayload, signature), 'Invalid introduction signature', 403);

      if (isAck) {
        demand(row.committed === 1, 'Both parties must accept first', 409);
        db.prepare(`
          UPDATE intros
          SET ${prefix}_acked = 1, ${peer}_ephem_pub = NULL, ${peer}_iv_hex = NULL, ${peer}_ciphertext_hex = NULL
          WHERE hid = ?
        `).run(hid);
      } else {
        db.prepare(`UPDATE intros SET ${prefix}_accepted = 1, committed = ${peer}_accepted WHERE hid = ?`).run(hid);
      }
      return formatIntroStatus(getIntro(epoch, hid));
    });
  }

  function handlePollVote(body) {
    const { epoch, poll_id, option_index, proof } = fields(body, ['epoch', 'poll_id', 'option_index', 'proof']);
    demandActiveEpoch(epoch);
    demand(isHex(poll_id, 16) && Number.isInteger(option_index), 'Invalid vote encoding');

    const poll = db.prepare('SELECT option_count FROM polls WHERE epoch = ? AND poll_id = ?').get(epoch, poll_id);
    demand(poll, 'Poll not found', 404);
    demand(option_index >= 0 && option_index < poll.option_count, 'Poll option is out of range');

    const scope = pollScope(D, epoch, poll_id);
    const message = voteMessage(D, epoch, poll_id, option_index);
    return withVerifiedProof(body, scope, message, () => {
      db.prepare('INSERT INTO votes VALUES (?, ?, ?, ?)').run(epoch, poll_id, proof.nullifier, option_index);
      return { poll_id };
    });
  }

  function handleRead(epoch, type, hid) {
    demand(validEpoch(epoch), 'Invalid epoch');
    demand(epochRow(epoch), 'Unknown epoch', 404);

    if (hid) {
      const row = getIntro(epoch, hid);
      demand(row, 'Introduction not found', 404);
      return formatIntroStatus(row);
    }
    if (type === 'board') {
      return db.prepare('SELECT * FROM board_posts WHERE epoch = ? ORDER BY created_at DESC, post_id').all(epoch);
    }
    if (type === 'responses') {
      return db.prepare('SELECT * FROM responses WHERE epoch = ? ORDER BY created_at DESC, response_id').all(epoch);
    }

    const polls = db.prepare('SELECT * FROM polls WHERE epoch = ? ORDER BY created_at DESC, poll_id')
      .all(epoch)
      .map(row => ({ ...row, tallies: Array(row.option_count).fill(0), total_votes: 0 }));
    const pollsById = new Map(polls.map(poll => [poll.poll_id, poll]));
    const counts = db.prepare(
      'SELECT poll_id, option_index, COUNT(*) AS count FROM votes WHERE epoch = ? GROUP BY poll_id, option_index',
    ).all(epoch);

    for (const { poll_id, option_index, count } of counts) {
      const poll = pollsById.get(poll_id);
      poll.tallies[option_index] = count;
      poll.total_votes += count;
    }
    return polls;
  }

  const writeHandlers = new Map([
    ['/api/board/posts', body => handleEncryptedWrite(body, 'request', 'post_id', 'board_posts', [], paddedSizes.board)],
    ['/api/responses', body => handleEncryptedWrite(body, 'respond', 'response_id', 'responses', ['ephem_pub'], paddedSizes.response)],
    ['/api/polls', body => handleEncryptedWrite(body, 'poll_create', 'poll_id', 'polls', ['option_count'], paddedSizes.poll)],
    ['/api/polls/vote', handlePollVote],
    ['/api/intros/deposit', handleIntroDeposit],
    ['/api/intros/accept', body => handleIntroAction(body, false)],
    ['/api/intros/ack', body => handleIntroAction(body, true)],
  ]);

  return async (req, res, path) => {
    const writeHandler = writeHandlers.get(path);
    const readMatch = READ_ROUTE.exec(path);
    if (!writeHandler && !readMatch) {
      return false;
    }

    if (cors(req, res, { origins: [clientOrigin], methods: [writeHandler ? 'POST' : 'GET'] })) {
      return true;
    }

    const result = writeHandler
      ? await writeHandler(await readJson(req))
      : handleRead(Number(readMatch[1]), readMatch[2], readMatch[3]);
    send(res, result);
    return true;
  };
}
