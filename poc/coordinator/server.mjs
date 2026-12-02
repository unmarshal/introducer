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

const schema = `
  CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
  CREATE TABLE IF NOT EXISTS epochs (
    epoch INTEGER PRIMARY KEY, spki TEXT NOT NULL, key_id TEXT UNIQUE NOT NULL,
    opens INTEGER NOT NULL, closes INTEGER NOT NULL, fingerprint TEXT UNIQUE NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS spent (
    epoch INTEGER NOT NULL REFERENCES epochs, token_hash TEXT NOT NULL,
    PRIMARY KEY (epoch, token_hash)
  ) STRICT;
  CREATE TABLE IF NOT EXISTS pending (
    epoch INTEGER NOT NULL, token_hash TEXT NOT NULL, commitment TEXT NOT NULL,
    PRIMARY KEY (epoch, token_hash), UNIQUE (epoch, commitment),
    FOREIGN KEY (epoch, token_hash) REFERENCES spent (epoch, token_hash)
  ) STRICT;
  CREATE TABLE IF NOT EXISTS members (
    epoch INTEGER NOT NULL REFERENCES epochs, position INTEGER NOT NULL, commitment TEXT NOT NULL,
    PRIMARY KEY (epoch, position), UNIQUE (epoch, commitment)
  ) STRICT;
  CREATE TABLE IF NOT EXISTS history (
    epoch INTEGER NOT NULL REFERENCES epochs, sequence INTEGER NOT NULL, entry TEXT NOT NULL,
    PRIMARY KEY (epoch, sequence)
  ) STRICT;
  CREATE TABLE IF NOT EXISTS checkpoints (
    epoch INTEGER NOT NULL REFERENCES epochs, sequence INTEGER NOT NULL, envelope TEXT NOT NULL,
    PRIMARY KEY (epoch, sequence)
  ) STRICT;
${communitySchema}
`;
const now = () => Math.floor(Date.now() / 1000);
function shuffle(values) {
  for (let i = values.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [values[i], values[j]] = [values[j], values[i]];
  }
  return values;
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
  const db = openDb(join(dataDir, 'coordinator.sqlite'), schema);
  const setting = name => db.prepare('SELECT value FROM settings WHERE name = ?').get(name)?.value;
  const set = (name, value) => db.prepare('INSERT OR REPLACE INTO settings VALUES (?, ?)').run(name, value);
  transaction(db, () => {
    if (!setting('seed')) {
      set('seed', hex(randomBytes(32)));
      set('deployment', D);
    }
    demand(setting('deployment') === D, 'Coordinator database belongs to a different deployment');
  });
  const seed = unhex(setting('seed'), 32);
  const K = publicKey(seed);
  const F = hashValue(deploymentManifest(D, K));
  const epochRow = epoch => db.prepare('SELECT * FROM epochs WHERE epoch = ?').get(epoch);
  const activeEpoch = () => Number(setting('active_epoch') ?? 0) || null;
  const rows = () => db.prepare('SELECT * FROM epochs ORDER BY epoch').all();
  const logFor = epoch => db.prepare('SELECT entry FROM history WHERE epoch = ? ORDER BY sequence').all(epoch)
    .map(({ entry }) => JSON.parse(entry));
  const addEntry = (epoch, seq, entry) => db.prepare('INSERT INTO history VALUES (?, ?, ?)').run(epoch, seq, JSON.stringify(entry));
  const latestEntry = db.prepare('SELECT entry FROM history WHERE epoch = ? ORDER BY sequence DESC LIMIT 1');
  const sealedRoot = epoch => JSON.parse(latestEntry.get(epoch).entry)[11];
  const routeCommunity = communityRoutes({ db, D, clientOrigin, activeEpoch, epochRow, sealedRoot, now });

  function signedCheckpoint(epoch, payload) {
    const sequence = Number(payload[4]);
    const saved = db.prepare('SELECT envelope FROM checkpoints WHERE epoch = ? AND sequence = ?').get(epoch, sequence);
    if (saved) return JSON.parse(saved.envelope);
    const envelope = [payload, signValue(seed, payload)];
    // History and pool changes have committed before any signature is published.
    db.prepare('INSERT OR IGNORE INTO checkpoints VALUES (?, ?, ?)').run(epoch, sequence, JSON.stringify(envelope));
    return envelope;
  }
  function snapshot(epoch) {
    const config = epochRow(epoch);
    demand(config, 'Unknown epoch', 404);
    const log = logFor(epoch);
    const { state } = replayHistory(D, config.fingerprint, log);
    return { epoch, log, members: state.members, checkpoint: signedCheckpoint(epoch, checkpointPayload(D, config.fingerprint, state)) };
  }
  function seal(config) {
    const { epoch, fingerprint } = config;
    const { state } = replayHistory(D, fingerprint, logFor(epoch));
    const batch = shuffle(db.prepare('SELECT commitment FROM pending WHERE epoch = ?').all(epoch).map(row => row.commitment));
    if (batch.length) {
      const insert = db.prepare('INSERT INTO members VALUES (?, ?, ?)');
      batch.forEach((member, index) => insert.run(epoch, state.count + index, member));
      const entry = makeEntry(D, fingerprint, state, 'append', batch);
      applyEntry(D, fingerprint, state, entry);
      addEntry(epoch, state.length, entry);
      db.prepare('DELETE FROM pending WHERE epoch = ?').run(epoch);
    }
    return { added: batch.length, payload: checkpointPayload(D, fingerprint, state) };
  }
  function registerEpoch(body) {
    const { epoch, spki, opens, closes, activate = true } = fields(body, ['epoch'], ['spki', 'opens', 'closes', 'activate']);
    demand(validEpoch(epoch) && typeof activate === 'boolean', 'Invalid epoch registration');
    const key = spki === undefined ? null : validated(() => parseEpochKey(spki));
    const { config, previous } = transaction(db, () => {
      const active = activeEpoch() ?? 0;
      let config = epochRow(epoch);
      if (config) {
        demand(!key || config.spki === spki, 'Epoch RSA key is already pinned', 409);
        demand((opens === undefined || config.opens === opens) && (closes === undefined || config.closes === closes),
          'Epoch validity window is already pinned', 409);
      } else {
        demand(key && validEpoch(opens) && validEpoch(closes) && opens < closes, 'Epoch requires RSA SPKI and validity window');
        demand(epoch === active + 1, 'Epochs must open in order', 409);
        demand(!db.prepare('SELECT 1 FROM epochs WHERE key_id = ?').get(key.key_id), 'RSA key already belongs to another epoch', 409);
        config = { epoch, spki, key_id: key.key_id, opens, closes };
        config.fingerprint = hashValue(epochManifest(D, K, config));
        db.prepare('INSERT INTO epochs VALUES (?, ?, ?, ?, ?, ?)').run(epoch, spki, key.key_id, opens, closes, config.fingerprint);
        const state = newEpochState(config.fingerprint);
        const mint = makeEntry(D, config.fingerprint, state, 'mint', [], MAX_LEAVES);
        addEntry(epoch, 1, mint);
      }
      let previous;
      if (activate && epoch > active) {
        demand(epoch === active + 1 && opensForWrite(config), 'Epoch cannot cut over outside its validity window', 409);
        if (active) previous = { epoch: active, ...seal(epochRow(active)) };
        set('active_epoch', String(epoch));
      }
      return { config, previous };
    });
    if (previous) signedCheckpoint(previous.epoch, previous.payload);
    return { ...config, active_epoch: activeEpoch() };
  }
  const opensForWrite = ({ opens, closes }) => {
    const time = now();
    return opens <= time && time < closes;
  };

  function redeem(body) {
    const { epoch, token_msg, token_sig, commitment } = fields(body, ['epoch', 'token_msg', 'token_sig', 'commitment']);
    demand(validEpoch(epoch) && isHex(token_msg, 32) && isHex(token_sig, RSA_BYTES), 'Invalid redemption encoding');
    validated(() => commitmentValue(commitment));
    const config = epochRow(epoch);
    demand(config, 'Unknown epoch', 404);
    const token = digest(unhex(token_msg, 32));
    return transaction(db, () => {
      const exact = db.prepare('SELECT 1 FROM pending WHERE epoch = ? AND token_hash = ? AND commitment = ?');
      if (exact.get(epoch, token, commitment)) return 'accepted';
      const pending = db.prepare('SELECT 1 FROM pending WHERE epoch = ? AND commitment = ?');
      const sealed = db.prepare('SELECT 1 FROM members WHERE epoch = ? AND commitment = ?');
      if (pending.get(epoch, commitment) || sealed.get(epoch, commitment)) return 'already-enrolled';
      const spent = db.prepare('SELECT 1 FROM spent WHERE epoch = ? AND token_hash = ?');
      if (spent.get(epoch, token)) return 'used';
      if (epoch !== activeEpoch() || !opensForWrite(config) ||
          !verifyRenewal(token_msg, token_sig, parseEpochKey(config.spki).key) ||
          db.prepare('SELECT COUNT(*) AS n FROM spent WHERE epoch = ?').get(epoch).n >= MAX_LEAVES) return 'invalid';
      db.prepare('INSERT INTO spent VALUES (?, ?)').run(epoch, token);
      db.prepare('INSERT INTO pending VALUES (?, ?, ?)').run(epoch, token, commitment);
      return 'accepted';
    });
  }

  try {
    const service = await listen(port, async (req, res, path) => {
      if (path === '/api/health') return send(res, { service: 'coordinator', ok: true });
      if (await routeCommunity(req, res, path)) return;
      const admin = path === '/api/admin/epochs' || path === '/api/admin/seal';
      const redeemPath = path === '/api/redeem';
      const match = path.match(/^\/api\/epochs\/([1-9][0-9]*)\/snapshot$/u);
      demand(admin || redeemPath || match || path === '/api/manifest', 'Route not found', 404);
      if (cors(req, res, {
        origins: admin ? [stewardOrigin] : redeemPath ? [clientOrigin] : [clientOrigin, stewardOrigin],
        methods: admin || redeemPath ? ['POST'] : ['GET'],
        headers: admin ? ['Content-Type', 'X-Demo-Admin'] : ['Content-Type'],
      })) return;
      if (admin) {
        const given = Buffer.from(req.headers['x-demo-admin'] ?? '');
        const expected = Buffer.from(adminToken);
        demand(given.length === expected.length && timingSafeEqual(given, expected), 'Administrator authentication required', 403);
      }
      if (path === '/api/manifest') {
        const epochs = rows();
        const active_epoch = activeEpoch();
        return send(res, { D, K, F, active_epoch, epochs, roster_signature: signRoster(seed, F, active_epoch, epochs) });
      }
      if (match) {
        const epoch = Number(match[1]);
        demand(validEpoch(epoch), 'Invalid epoch');
        return send(res, snapshot(epoch));
      }
      const body = await readJson(req);
      if (redeemPath) return send(res, { status: redeem(body) });
      if (path === '/api/admin/epochs') return send(res, registerEpoch(body));
      const { epoch } = fields(body, ['epoch']);
      demand(validEpoch(epoch), 'Invalid epoch');
      const config = epochRow(epoch);
      demand(config, 'Unknown epoch', 404);
      const { added, payload } = transaction(db, () => seal(config));
      return send(res, { epoch, added, checkpoint: signedCheckpoint(epoch, payload) });
    });
    return { ...service, db };
  } catch (error) {
    db.close();
    throw error;
  }
}

if (import.meta.main) announce('Coordinator', await startCoordinator(), terminateZk);
