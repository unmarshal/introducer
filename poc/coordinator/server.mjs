import { randomInt, timingSafeEqual } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  digest, hashValue, hex, isHex, publicKey, randomBytes, RSA_BYTES, signValue, unhex, validDeployment, validEpoch,
} from '../lib/crypto.mjs';
import {
  applyEntry, checkpointPayload, commitmentValue, deploymentManifest, epochManifest, makeEntry, MAX_LEAVES,
  newEpochState, replayHistory, signRoster,
} from '../lib/history.mjs';
import {
  announce, CLIENT_ORIGIN, cors, demand, DEMO_TOKEN, DEPLOYMENT, fields, listen, openDb, readJson, send,
  STEWARD_ORIGIN, transaction, validated,
} from '../lib/http.mjs';
import { parseEpochKey, verifyRenewal } from '../lib/rsa-server.mjs';
import { terminateZk } from '../lib/zk.mjs';
import { communityRoutes, communitySchema } from './community.mjs';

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

  const isWithinWindow = ({ opens, closes }) => {
    const t = nowSeconds();
    return opens <= t && t < closes;
  };

  const handleCommunityRoute = communityRoutes({
    db,
    D,
    clientOrigin,
    activeEpoch: getActiveEpoch,
    epochRow: getEpoch,
    sealedRoot: getSealedRoot,
    now: nowSeconds,
  });

  // --- Checkpoints & sealing ---

  function getOrSignCheckpoint(epoch, payload) {
    const sequence = Number(payload[4]);
    const saved = db.prepare('SELECT envelope FROM checkpoints WHERE epoch = ? AND sequence = ?').get(epoch, sequence);
    if (saved) {
      return JSON.parse(saved.envelope);
    }
    // Only committed history is ever signed; re-signing after a crash is idempotent.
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

  function sealPendingInTx(config) {
    const { epoch, fingerprint } = config;
    const { state } = replayHistory(D, fingerprint, getLog(epoch));
    const pendingRows = db.prepare('SELECT commitment FROM pending WHERE epoch = ?').all(epoch);
    const batch = shuffleInPlace(pendingRows.map(row => row.commitment));

    if (batch.length > 0) {
      const insertMember = db.prepare('INSERT INTO members VALUES (?, ?, ?)');
      batch.forEach((member, index) => insertMember.run(epoch, state.count + index, member));

      const entry = makeEntry(D, fingerprint, state, 'append', batch);
      applyEntry(D, fingerprint, state, entry);
      insertLogEntry(epoch, state.length, entry);
      db.prepare('DELETE FROM pending WHERE epoch = ?').run(epoch);
    }

    return { added: batch.length, payload: checkpointPayload(D, fingerprint, state) };
  }

  // --- Route handlers ---

  function handleManifest() {
    const epochs = listEpochs();
    const active_epoch = getActiveEpoch();
    const roster_signature = signRoster(seed, F, active_epoch, epochs);
    return { D, K, F, active_epoch, epochs, roster_signature };
  }

  function handleRegisterEpoch(body) {
    const { epoch, spki, opens, closes, activate = true } = fields(body, ['epoch'], ['spki', 'opens', 'closes', 'activate']);
    demand(validEpoch(epoch) && typeof activate === 'boolean', 'Invalid epoch registration');

    const parsedKey = spki === undefined ? null : validated(() => parseEpochKey(spki));

    const { config, previous } = transaction(db, () => {
      const active = getActiveEpoch() ?? 0;
      let config = getEpoch(epoch);

      if (config) {
        demand(!parsedKey || config.spki === spki, 'Epoch RSA key is already pinned', 409);
        const windowMatches = (opens === undefined || config.opens === opens)
          && (closes === undefined || config.closes === closes);
        demand(windowMatches, 'Epoch validity window is already pinned', 409);
      } else {
        demand(parsedKey && validEpoch(opens) && validEpoch(closes) && opens < closes, 'Epoch requires RSA SPKI and validity window');
        demand(epoch === active + 1, 'Epochs must open in order', 409);
        demand(!db.prepare('SELECT 1 FROM epochs WHERE key_id = ?').get(parsedKey.key_id), 'RSA key already belongs to another epoch', 409);

        config = { epoch, spki, key_id: parsedKey.key_id, opens, closes };
        config.fingerprint = hashValue(epochManifest(D, K, config));
        db.prepare('INSERT INTO epochs VALUES (?, ?, ?, ?, ?, ?)').run(
          epoch, spki, parsedKey.key_id, opens, closes, config.fingerprint,
        );

        const state = newEpochState(config.fingerprint);
        const mint = makeEntry(D, config.fingerprint, state, 'mint', [], MAX_LEAVES);
        insertLogEntry(epoch, 1, mint);
      }

      let outgoing = null;
      if (activate && epoch > active) {
        demand(epoch === active + 1 && isWithinWindow(config), 'Epoch cannot cut over outside its validity window', 409);
        if (active > 0) {
          outgoing = { epoch: active, ...sealPendingInTx(getEpoch(active)) };
        }
        setSetting('active_epoch', String(epoch));
      }
      return { config, previous: outgoing };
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

    // Evaluate EVENT.md ordered first-match redemption precedence inside one serialized transaction.
    return transaction(db, () => {
      const exactPending = db.prepare('SELECT 1 FROM pending WHERE epoch = ? AND token_hash = ? AND commitment = ?');
      if (exactPending.get(epoch, tokenHash, commitment)) {
        return 'accepted';
      }

      const pendingCommit = db.prepare('SELECT 1 FROM pending WHERE epoch = ? AND commitment = ?');
      const sealedCommit = db.prepare('SELECT 1 FROM members WHERE epoch = ? AND commitment = ?');
      if (pendingCommit.get(epoch, commitment) || sealedCommit.get(epoch, commitment)) {
        return 'already-enrolled';
      }

      const alreadySpent = db.prepare('SELECT 1 FROM spent WHERE epoch = ? AND token_hash = ?');
      if (alreadySpent.get(epoch, tokenHash)) {
        return 'used';
      }

      const spentCount = db.prepare('SELECT COUNT(*) AS n FROM spent WHERE epoch = ?').get(epoch).n;
      const validSig = epoch === getActiveEpoch()
        && isWithinWindow(config)
        && spentCount < MAX_LEAVES
        && verifyRenewal(token_msg, token_sig, parseEpochKey(config.spki).key);
      if (!validSig) {
        return 'invalid';
      }

      db.prepare('INSERT INTO spent VALUES (?, ?)').run(epoch, tokenHash);
      db.prepare('INSERT INTO pending VALUES (?, ?, ?)').run(epoch, tokenHash, commitment);
      return 'accepted';
    });
  }

  function handleSeal(body) {
    const { epoch } = fields(body, ['epoch']);
    demand(validEpoch(epoch), 'Invalid epoch');

    const config = getEpoch(epoch);
    demand(config, 'Unknown epoch', 404);

    const { added, payload } = transaction(db, () => sealPendingInTx(config));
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

      if (path === '/api/manifest') {
        return send(res, handleManifest());
      }
      if (snapshotMatch) {
        const epoch = Number(snapshotMatch[1]);
        demand(validEpoch(epoch), 'Invalid epoch');
        return send(res, buildSnapshot(epoch));
      }

      const body = await readJson(req);
      if (isRedeem) {
        return send(res, { status: handleRedeem(body) });
      }
      if (path === '/api/admin/epochs') {
        return send(res, handleRegisterEpoch(body));
      }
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
