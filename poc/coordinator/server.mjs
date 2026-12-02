import { randomInt, timingSafeEqual } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  digest, hashValue, hex, isHex, publicKey, randomBytes, RSA_BYTES, signValue, unhex, validDeployment, validEpoch,
} from '../lib/crypto.mjs';
import { checkpointPayload, commitmentValue, deploymentManifest, replayHistory, signRoster } from '../lib/history.mjs';
import {
  announce, CLIENT_ORIGIN, cors, demand, DEMO_TOKEN, DEPLOYMENT, fields, listen, openDb, readJson, send,
  STEWARD_ORIGIN, transaction, validated,
} from '../lib/http.mjs';
import { parseEpochKey, verifyRenewal } from '../lib/rsa-server.mjs';
import { terminateZk } from '../lib/zk.mjs';
import { communityRoutes, communitySchema } from './community.mjs';
import { decideRedemption, planEpochRegistration, planSeal } from './core.mjs';

const COORDINATOR_SCHEMA = `
  CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
  CREATE TABLE IF NOT EXISTS epochs (
    epoch INTEGER PRIMARY KEY,
    spki TEXT NOT NULL,
    key_id TEXT UNIQUE NOT NULL,
    opens INTEGER NOT NULL,
    closes INTEGER NOT NULL,
    fingerprint TEXT UNIQUE NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS spent (
    epoch INTEGER NOT NULL REFERENCES epochs,
    token_hash TEXT NOT NULL,
    PRIMARY KEY (epoch, token_hash)
  ) STRICT;
  CREATE TABLE IF NOT EXISTS pending (
    epoch INTEGER NOT NULL,
    token_hash TEXT NOT NULL,
    commitment TEXT NOT NULL,
    PRIMARY KEY (epoch, token_hash),
    UNIQUE (epoch, commitment),
    FOREIGN KEY (epoch, token_hash) REFERENCES spent (epoch, token_hash)
  ) STRICT;
  CREATE TABLE IF NOT EXISTS members (
    epoch INTEGER NOT NULL REFERENCES epochs,
    position INTEGER NOT NULL,
    commitment TEXT NOT NULL,
    PRIMARY KEY (epoch, position),
    UNIQUE (epoch, commitment)
  ) STRICT;
  CREATE TABLE IF NOT EXISTS history (
    epoch INTEGER NOT NULL REFERENCES epochs,
    sequence INTEGER NOT NULL,
    entry TEXT NOT NULL,
    PRIMARY KEY (epoch, sequence)
  ) STRICT;
  CREATE TABLE IF NOT EXISTS checkpoints (
    epoch INTEGER NOT NULL REFERENCES epochs,
    sequence INTEGER NOT NULL,
    envelope TEXT NOT NULL,
    PRIMARY KEY (epoch, sequence)
  ) STRICT;
${communitySchema}
`;

const SNAPSHOT_ROUTE = /^\/api\/epochs\/([1-9][0-9]*)\/snapshot$/u;
const nowSeconds = () => Math.floor(Date.now() / 1000);

function shuffleInPlace(values) {
  for (let i = values.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [values[i], values[j]] = [values[j], values[i]];
  }
  return values;
}

function constantTimeEquals(given, expected) {
  const a = Buffer.from(given ?? '');
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

export async function startCoordinator({
  port = Number(process.env.PORT ?? 8787),
  dataDir = process.env.DATA_DIR ?? fileURLToPath(new URL('../.demo-data/coordinator/', import.meta.url)),
  D = process.env.DEPLOYMENT_ID ?? DEPLOYMENT,
  clientOrigin = process.env.COORDINATOR_CLIENT_ORIGIN ?? CLIENT_ORIGIN,
  stewardOrigin = process.env.STEWARD_ORIGIN ?? STEWARD_ORIGIN,
  adminToken = process.env.DEMO_ADMIN_TOKEN ?? DEMO_TOKEN,
} = {}) {
  demand(validDeployment(D), 'Invalid deployment ID');
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });

  const db = openDb(join(dataDir, 'coordinator.sqlite'), COORDINATOR_SCHEMA);

  const getSetting = name => db.prepare('SELECT value FROM settings WHERE name = ?').get(name)?.value;
  const setSetting = (name, value) => db.prepare('INSERT OR REPLACE INTO settings VALUES (?, ?)').run(name, value);

  transaction(db, () => {
    if (!getSetting('seed')) {
      setSetting('seed', hex(randomBytes(32)));
      setSetting('deployment', D);
    }
    demand(getSetting('deployment') === D, 'Coordinator database belongs to a different deployment');
  });

  const seed = unhex(getSetting('seed'), 32);
  const K = publicKey(seed);
  const F = hashValue(deploymentManifest(D, K));

  const getEpoch = epoch => db.prepare('SELECT * FROM epochs WHERE epoch = ?').get(epoch);
  const getActiveEpoch = () => Number(getSetting('active_epoch') ?? 0) || null;
  const listEpochs = () => db.prepare('SELECT * FROM epochs ORDER BY epoch').all();
  const getLog = epoch => db.prepare('SELECT entry FROM history WHERE epoch = ? ORDER BY sequence')
    .all(epoch)
    .map(({ entry }) => JSON.parse(entry));
  const insertLogEntry = (epoch, seq, entry) =>
    db.prepare('INSERT INTO history VALUES (?, ?, ?)').run(epoch, seq, JSON.stringify(entry));

  const latestEntryStmt = db.prepare('SELECT entry FROM history WHERE epoch = ? ORDER BY sequence DESC LIMIT 1');
  const getSealedRoot = epoch => JSON.parse(latestEntryStmt.get(epoch).entry)[11];

  const handleCommunityRoute = communityRoutes({
    db,
    D,
    clientOrigin,
    activeEpoch: getActiveEpoch,
    epochRow: getEpoch,
    sealedRoot: getSealedRoot,
    now: nowSeconds,
  });

  // --- Effect executors ---

  function getOrSignCheckpoint(epoch, payload) {
    const sequence = Number(payload[4]);
    const saved = db.prepare('SELECT envelope FROM checkpoints WHERE epoch = ? AND sequence = ?').get(epoch, sequence);
    if (saved) {
      return JSON.parse(saved.envelope);
    }
    const envelope = [payload, signValue(seed, payload)];
    db.prepare('INSERT OR IGNORE INTO checkpoints VALUES (?, ?, ?)').run(epoch, sequence, JSON.stringify(envelope));
    return envelope;
  }

  function buildSnapshot(epoch) {
    const config = getEpoch(epoch);
    demand(config, 'Unknown epoch', 404);

    const log = getLog(epoch);
    const { state } = replayHistory(D, config.fingerprint, log);
    const checkpoint = getOrSignCheckpoint(epoch, checkpointPayload(D, config.fingerprint, state));
    return { epoch, log, members: state.members, checkpoint };
  }

  function applySealInTx(config) {
    const { epoch, fingerprint } = config;
    const { state } = replayHistory(D, fingerprint, getLog(epoch));
    const pendingRows = db.prepare('SELECT commitment FROM pending WHERE epoch = ?').all(epoch);
    const shuffledBatch = shuffleInPlace(pendingRows.map(row => row.commitment));

    const plan = planSeal({ D, fingerprint, state, shuffledBatch });
    if (plan.added > 0) {
      const insertMember = db.prepare('INSERT INTO members VALUES (?, ?, ?)');
      for (const row of plan.memberRows) {
        insertMember.run(epoch, row.position, row.commitment);
      }
      insertLogEntry(epoch, plan.sequence, plan.entry);
      db.prepare('DELETE FROM pending WHERE epoch = ?').run(epoch);
    }
    return { added: plan.added, payload: plan.payload };
  }

  // --- Route handlers ---

  function handleManifest() {
    const epochs = listEpochs();
    const active_epoch = getActiveEpoch();
    return { D, K, F, active_epoch, epochs, roster_signature: signRoster(seed, F, active_epoch, epochs) };
  }

  function handleRegisterEpoch(body) {
    const { epoch, spki, opens, closes, activate = true } = fields(body, ['epoch'], ['spki', 'opens', 'closes', 'activate']);
    demand(validEpoch(epoch) && typeof activate === 'boolean', 'Invalid epoch registration');

    const parsedKey = spki === undefined ? null : validated(() => parseEpochKey(spki));

    const { config, previous } = transaction(db, () => {
      const existing = getEpoch(epoch);
      const keyConflict = parsedKey
        ? Boolean(db.prepare('SELECT 1 FROM epochs WHERE key_id = ?').get(parsedKey.key_id))
        : false;

      const plan = planEpochRegistration({
        D,
        K,
        activeEpoch: getActiveEpoch(),
        existing,
        epoch,
        spki,
        parsedKey,
        opens,
        closes,
        activate,
        now: nowSeconds(),
        keyConflict,
      });

      if (plan.newEpoch) {
        const { spki: s, key_id, opens: o, closes: c, fingerprint } = plan.newEpoch;
        db.prepare('INSERT INTO epochs VALUES (?, ?, ?, ?, ?, ?)').run(epoch, s, key_id, o, c, fingerprint);
        insertLogEntry(epoch, 1, plan.mintEntry);
      }

      let outgoing = null;
      if (plan.sealOutgoingEpoch !== null) {
        outgoing = { epoch: plan.sealOutgoingEpoch, ...applySealInTx(getEpoch(plan.sealOutgoingEpoch)) };
      }
      if (plan.shouldActivate) {
        setSetting('active_epoch', String(epoch));
      }
      return { config: plan.config, previous: outgoing };
    });

    if (previous) {
      getOrSignCheckpoint(previous.epoch, previous.payload);
    }
    return { ...config, active_epoch: getActiveEpoch() };
  }

  function handleRedeem(body) {
    const { epoch, token_msg, token_sig, commitment } = fields(body, ['epoch', 'token_msg', 'token_sig', 'commitment']);
    demand(validEpoch(epoch) && isHex(token_msg, 32) && isHex(token_sig, RSA_BYTES), 'Invalid redemption encoding');
    validated(() => commitmentValue(commitment));

    const config = getEpoch(epoch);
    demand(config, 'Unknown epoch', 404);

    const tokenHash = digest(unhex(token_msg, 32));
    const epochPublicKey = parseEpochKey(config.spki).key;

    return transaction(db, () => {
      const exactPending = Boolean(db.prepare('SELECT 1 FROM pending WHERE epoch = ? AND token_hash = ? AND commitment = ?')
        .get(epoch, tokenHash, commitment));
      const commitmentPendingOrSealed = Boolean(
        db.prepare('SELECT 1 FROM pending WHERE epoch = ? AND commitment = ?').get(epoch, commitment)
        || db.prepare('SELECT 1 FROM members WHERE epoch = ? AND commitment = ?').get(epoch, commitment),
      );
      const tokenSpent = Boolean(db.prepare('SELECT 1 FROM spent WHERE epoch = ? AND token_hash = ?').get(epoch, tokenHash));
      const spentCount = db.prepare('SELECT COUNT(*) AS n FROM spent WHERE epoch = ?').get(epoch).n;

      const decision = decideRedemption({
        epoch,
        activeEpoch: getActiveEpoch(),
        config,
        now: nowSeconds(),
        exactPending,
        commitmentPendingOrSealed,
        tokenSpent,
        spentCount,
        signatureValid: !exactPending && !commitmentPendingOrSealed && !tokenSpent
          ? verifyRenewal(token_msg, token_sig, epochPublicKey)
          : false,
      });

      if (decision.persist) {
        db.prepare('INSERT INTO spent VALUES (?, ?)').run(epoch, tokenHash);
        db.prepare('INSERT INTO pending VALUES (?, ?, ?)').run(epoch, tokenHash, commitment);
      }
      return decision.status;
    });
  }

  function handleSeal(body) {
    const { epoch } = fields(body, ['epoch']);
    demand(validEpoch(epoch), 'Invalid epoch');

    const config = getEpoch(epoch);
    demand(config, 'Unknown epoch', 404);

    const { added, payload } = transaction(db, () => applySealInTx(config));
    return { epoch, added, checkpoint: getOrSignCheckpoint(epoch, payload) };
  }

  // --- HTTP server dispatch ---

  try {
    const service = await listen(port, async (req, res, path) => {
      if (path === '/api/health') {
        return send(res, { service: 'coordinator', ok: true });
      }
      if (await handleCommunityRoute(req, res, path)) {
        return;
      }

      const isAdmin = path === '/api/admin/epochs' || path === '/api/admin/seal';
      const isRedeem = path === '/api/redeem';
      const snapshotMatch = SNAPSHOT_ROUTE.exec(path);
      demand(isAdmin || isRedeem || snapshotMatch || path === '/api/manifest', 'Route not found', 404);

      const allowedOrigins = isAdmin ? [stewardOrigin] : isRedeem ? [clientOrigin] : [clientOrigin, stewardOrigin];
      const allowedMethods = isAdmin || isRedeem ? ['POST'] : ['GET'];
      const allowedHeaders = isAdmin ? ['Content-Type', 'X-Demo-Admin'] : ['Content-Type'];
      if (cors(req, res, { origins: allowedOrigins, methods: allowedMethods, headers: allowedHeaders })) {
        return;
      }

      if (isAdmin) {
        demand(constantTimeEquals(req.headers['x-demo-admin'], adminToken), 'Administrator authentication required', 403);
      }

      if (path === '/api/manifest') return send(res, handleManifest());
      if (snapshotMatch) {
        const epoch = Number(snapshotMatch[1]);
        demand(validEpoch(epoch), 'Invalid epoch');
        return send(res, buildSnapshot(epoch));
      }

      const body = await readJson(req);
      if (isRedeem) return send(res, { status: handleRedeem(body) });
      if (path === '/api/admin/epochs') return send(res, handleRegisterEpoch(body));
      return send(res, handleSeal(body));
    });

    return { ...service, db };
  } catch (error) {
    db.close();
    throw error;
  }
}

if (import.meta.main) {
  announce('Coordinator', await startCoordinator(), terminateZk);
}
