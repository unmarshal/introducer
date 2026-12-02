import { digest, hashValue, isHex, unhex, validEpoch, verifyValue } from '../lib/crypto.mjs';
import { cors, demand, fields, readJson, send, transaction } from '../lib/http.mjs';
import { messageHash, pollScope, scopeHash, utcPeriod, verifyProof, voteMessage } from '../lib/zk.mjs';
import { ackValue, acceptValue, depositValue, packageHash, paddedSizes } from '../lib/community-format.mjs';
import {
  aggregatePollTallies, decideIntroAction, decideIntroDeposit, formatIntroStatus,
  validateEncryptedEnvelope, validateProofStatement, validateRateLimitParams,
} from './core.mjs';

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

export function communityRoutes({ db, D, clientOrigin, activeEpoch, epochRow, sealedRoot, now }) {
  const getIntro = (epoch, hid) => db.prepare('SELECT * FROM intros WHERE epoch = ? AND hid = ?').get(epoch, hid);
  const demandActiveEpoch = epoch => demand(validEpoch(epoch) && epoch === activeEpoch(), 'Epoch is not active', 409);

  // Serialize snarkjs verification initialization cleanly across concurrent requests.
  let verificationQueue = Promise.resolve();

  async function withVerifiedProof({ epoch, proof }, expectedScope, expectedMessage, commitAction) {
    validateProofStatement({
      epoch,
      activeEpoch: activeEpoch(),
      sealedRoot: validEpoch(epoch) && epoch === activeEpoch() ? sealedRoot(epoch) : '0',
      proof,
      expectedScope,
      expectedMessage,
    });

    const verified = verificationQueue.then(() => verifyProof(proof)).catch(() => false);
    verificationQueue = verified;
    demand(await verified, 'Invalid Semaphore proof', 403);

    // Re-check epoch and root inside the write transaction to prevent TOCTOU races across seals/cutovers.
    return transaction(db, () => {
      demandActiveEpoch(epoch);
      demand(proof.merkleTreeRoot !== '0' && sealedRoot(epoch) === proof.merkleTreeRoot, 'Proof must use the latest sealed root', 403);
      const inserted = db.prepare('INSERT INTO nullifiers VALUES (?, ?, ?) ON CONFLICT DO NOTHING')
        .run(epoch, expectedScope, proof.nullifier);
      demand(inserted.changes === 1, 'Already spent', 409);
      return commitAction();
    });
  }

  function withRateLimit(body, kind, payloadDigest, commitAction) {
    const { epoch, period, slot } = body;
    validateRateLimitParams({ period, currentPeriod: utcPeriod(), kind, slot });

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
    fields(body, [
      'hid', 'role', 'signature', 'req_sig_pub', 'resp_sig_pub', 'pkg_hash',
      ...SEALED_FIELDS,
      ...(isResponder ? PROOF_FIELDS : ['epoch']),
    ]);

    const { epoch, hid, role, req_sig_pub, resp_sig_pub, pkg_hash, ephem_pub, iv_hex, ciphertext_hex, signature } = body;
    demandActiveEpoch(epoch);
    validateEncryptedEnvelope(body, paddedSizes.contact, true);
    demand(isHex(hid, 32) && (isResponder || role === 'requester'), 'Invalid introduction');
    demand(pkg_hash === packageHash(body), 'Package hash does not match');

    const ownPub = isResponder ? resp_sig_pub : req_sig_pub;
    demand(verifyValue(ownPub, depositValue(D, epoch, hid, role, ownPub, pkg_hash), signature), 'Invalid deposit signature', 403);

    const commitDeposit = () => {
      demandActiveEpoch(epoch);
      const existing = getIntro(epoch, hid);
      const decision = decideIntroDeposit({
        existing,
        role,
        reqSigPub: req_sig_pub,
        respSigPub: resp_sig_pub,
        pkgHash: pkg_hash,
      });

      if (decision.action === 'noop') {
        return formatIntroStatus(existing);
      }
      if (decision.action === 'insert-and-update') {
        const inserted = db.prepare(
          'INSERT INTO intros (hid, epoch, req_sig_pub, resp_sig_pub, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING',
        ).run(hid, epoch, req_sig_pub, resp_sig_pub, now());
        demand(inserted.changes === 1, 'Introduction ID already exists', 409);
      }

      const { prefix } = decision;
      db.prepare(`
        UPDATE intros
        SET ${prefix}_ephem_pub = ?, ${prefix}_iv_hex = ?, ${prefix}_ciphertext_hex = ?, ${prefix}_pkg_hash = ?
        WHERE hid = ?
      `).run(ephem_pub, iv_hex, ciphertext_hex, pkg_hash, hid);
      return formatIntroStatus(getIntro(epoch, hid));
    };

    return isResponder
      ? withRateLimit(body, 'enter', hashValue([hid, pkg_hash]), commitDeposit)
      : transaction(db, commitDeposit);
  }

  function handleIntroAction(body, isAck) {
    const { epoch, hid, role, signature } = fields(body, INTRO_ACTION_FIELDS);
    demand(validEpoch(epoch) && isHex(hid, 32) && ['requester', 'responder'].includes(role), 'Invalid introduction');

    return transaction(db, () => {
      const row = getIntro(epoch, hid);
      const prefix = role === 'requester' ? 'req' : 'resp';
      const signatureValid = Boolean(row && row.req_pkg_hash && row.resp_pkg_hash)
        && verifyValue(
          row[prefix + '_sig_pub'],
          isAck ? ackValue(D, epoch, hid, role) : acceptValue(D, epoch, hid, role, row),
          signature,
        );

      const decision = decideIntroAction({ row, role, isAck, signatureValid });
      if (decision.action === 'ack') {
        db.prepare(`
          UPDATE intros
          SET ${decision.prefix}_acked = 1, ${decision.peer}_ephem_pub = NULL, ${decision.peer}_iv_hex = NULL, ${decision.peer}_ciphertext_hex = NULL
          WHERE hid = ?
        `).run(hid);
      } else {
        db.prepare(`UPDATE intros SET ${decision.prefix}_accepted = 1, committed = ${decision.peer}_accepted WHERE hid = ?`).run(hid);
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

    return withVerifiedProof(body, pollScope(D, epoch, poll_id), voteMessage(D, epoch, poll_id, option_index), () => {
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

    const pollRows = db.prepare('SELECT * FROM polls WHERE epoch = ? ORDER BY created_at DESC, poll_id').all(epoch);
    const voteCounts = db.prepare(
      'SELECT poll_id, option_index, COUNT(*) AS count FROM votes WHERE epoch = ? GROUP BY poll_id, option_index',
    ).all(epoch);
    return aggregatePollTallies(pollRows, voteCounts);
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
