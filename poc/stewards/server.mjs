import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  digest, hex, isHex, lookupRequest, randomBytes, RSA_BYTES, unhex, validDeployment, validEpoch,
  validPublicKey, verifyValue,
} from '../lib/crypto.mjs';
import { createStewards, validateEscrow, verifyRevocationQuorum } from '../lib/escrow.mjs';
import { MAX_LEAVES } from '../lib/history.mjs';
import {
  announce, CLIENT_ORIGIN, COORDINATOR_ORIGIN, cors, demand, DEMO_TOKEN, DEPLOYMENT, fields, HttpError,
  listen, openDb, readJson, send, sendFile, transaction, validated,
} from '../lib/http.mjs';
import { blindSign, generateEpochKey, parseEpochKey } from '../lib/rsa-server.mjs';

const DIRECTORY_SCHEMA = `
  CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
  CREATE TABLE IF NOT EXISTS members (
    pseudonym_id TEXT PRIMARY KEY,
    auth_pubkey TEXT UNIQUE NOT NULL,
    standing TEXT NOT NULL CHECK (standing IN ('active', 'revoked')),
    created_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS issuance_ledger (
    pseudonym_id TEXT NOT NULL REFERENCES members,
    epoch INTEGER NOT NULL REFERENCES epoch_keys,
    blinded_msg_hash TEXT NOT NULL,
    blind_sig TEXT NOT NULL,
    PRIMARY KEY (pseudonym_id, epoch)
  ) STRICT;
  CREATE TABLE IF NOT EXISTS escrow_blobs (
    blob_id TEXT PRIMARY KEY,
    c1_x TEXT NOT NULL,
    c1_y TEXT NOT NULL,
    iv_hex TEXT NOT NULL,
    ciphertext_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS epoch_keys (
    epoch INTEGER PRIMARY KEY,
    spki TEXT UNIQUE NOT NULL,
    private_key TEXT NOT NULL,
    key_id TEXT UNIQUE NOT NULL,
    opens INTEGER NOT NULL,
    closes INTEGER NOT NULL,
    board_key TEXT NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS challenges (
    nonce TEXT PRIMARY KEY,
    auth_pubkey TEXT NOT NULL,
    expires INTEGER NOT NULL
  ) STRICT;
`;

const STATIC_ASSETS = new Map([
  ['/', ['ui.html', 'text/html; charset=utf-8']],
  ['/ui.html', ['ui.html', 'text/html; charset=utf-8']],
  ['/stewards.js', ['dist/stewards.js', 'text/javascript; charset=utf-8']],
  ['/style.css', ['../pwa/style.css', 'text/css; charset=utf-8']],
]);

const PUBLIC_DIRECTORY_ROUTES = new Map([
  ['/api/directory/challenge', 'POST'],
  ['/api/directory/lookup', 'POST'],
  ['/api/directory/issue', 'POST'],
  ['/api/directory/status', 'GET'],
]);

const STEWARD_ADMIN_ROUTES = new Map([
  ['/api/stewards/setup', 'GET'],
  ['/api/stewards/members', 'GET'],
  ['/api/stewards/escrow', 'GET'],
  ['/api/stewards/onboard', 'POST'],
  ['/api/stewards/revoke', 'POST'],
  ['/api/stewards/open-epoch', 'POST'],
  ['/api/stewards/seal', 'POST'],
]);

const nowSeconds = () => Math.floor(Date.now() / 1000);

function loadOrCreateDemoShares(dataDir) {
  const path = join(dataDir, 'steward-shares.json');
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    if (error.code !== 'ENOENT') {
      throw error;
    }
    const setup = createStewards();
    writeFileSync(path, JSON.stringify(setup), { mode: 0o600, flag: 'wx' });
    return setup;
  }
}

export async function startStewards({
  port = Number(process.env.PORT ?? 8790),
  dataDir = process.env.DATA_DIR ?? fileURLToPath(new URL('../.demo-data/stewards/', import.meta.url)),
  D = process.env.DEPLOYMENT_ID ?? DEPLOYMENT,
  clientOrigin = process.env.COORDINATOR_CLIENT_ORIGIN ?? CLIENT_ORIGIN,
  coordinatorUrl = process.env.COORDINATOR_URL ?? COORDINATOR_ORIGIN,
  adminToken = process.env.DEMO_ADMIN_TOKEN ?? DEMO_TOKEN,
  bundleFile = fileURLToPath(new URL('./dist/stewards.js', import.meta.url)),
} = {}) {
  demand(validDeployment(D), 'Invalid deployment ID');
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });

  const setup = loadOrCreateDemoShares(dataDir);
  const db = openDb(join(dataDir, 'directory.sqlite'), DIRECTORY_SCHEMA);

  // Backward-compatible migration for reused demo databases created before board_key existed.
  transaction(db, () => {
    const hasBoardKey = db.prepare("SELECT 1 FROM pragma_table_info('epoch_keys') WHERE name = 'board_key'").get();
    if (!hasBoardKey) {
      db.exec("ALTER TABLE epoch_keys ADD COLUMN board_key TEXT NOT NULL DEFAULT ''");
      db.exec('UPDATE epoch_keys SET board_key = lower(hex(randomblob(32)))');
    }
  });

  db.prepare('INSERT OR IGNORE INTO settings VALUES (?, ?)').run('deployment', D);
  demand(
    db.prepare('SELECT value FROM settings WHERE name = ?').get('deployment').value === D,
    'Directory database belongs to a different deployment',
  );

  const getActiveEpoch = () => Number(db.prepare('SELECT value FROM settings WHERE name = ?').get('active_epoch')?.value ?? 0) || null;
  const getEpochKey = epoch => db.prepare('SELECT * FROM epoch_keys WHERE epoch = ?').get(epoch);

  async function callCoordinator(path, body) {
    let response;
    try {
      response = await fetch(coordinatorUrl + path, {
        ...(body === undefined ? {} : {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Demo-Admin': adminToken },
          body: JSON.stringify(body),
        }),
        signal: AbortSignal.timeout(5000),
        redirect: 'error',
      });
    } catch {
      throw new HttpError(502, 'Coordinator is unavailable');
    }
    const result = await response.json();
    demand(response.ok, result.error ?? 'Coordinator request failed', response.status);
    return result;
  }

  // --- Public Standing Directory handlers ---

  function handleChallenge(body) {
    const { auth_pubkey } = fields(body, ['auth_pubkey']);
    demand(validPublicKey(auth_pubkey), 'Invalid directory public key');

    const nonce = hex(randomBytes(32));
    transaction(db, () => {
      const time = nowSeconds();
      db.prepare('DELETE FROM challenges WHERE expires <= ?').run(time);
      db.prepare('INSERT INTO challenges VALUES (?, ?, ?)').run(nonce, auth_pubkey, time + 120);
    });
    return { nonce };
  }

  function handleLookup(body) {
    const { auth_pubkey, nonce, auth_sig } = fields(body, ['auth_pubkey', 'nonce', 'auth_sig']);
    demand(isHex(auth_pubkey, 32) && isHex(nonce, 32) && isHex(auth_sig, 64), 'Invalid lookup encoding');

    return transaction(db, () => {
      const savedChallenge = db.prepare('SELECT * FROM challenges WHERE nonce = ?').get(nonce);
      demand(savedChallenge?.auth_pubkey === auth_pubkey && savedChallenge.expires > nowSeconds(), 'Challenge expired or used', 401);
      demand(verifyValue(auth_pubkey, lookupRequest(D, auth_pubkey, nonce), auth_sig), 'Directory signature is invalid', 401);

      db.prepare('DELETE FROM challenges WHERE nonce = ?').run(nonce);
      return db.prepare('SELECT pseudonym_id, standing FROM members WHERE auth_pubkey = ?').get(auth_pubkey)
        ?? { pseudonym_id: null, standing: 'unregistered' };
    });
  }

  function handleIssue(body) {
    const { request, auth_sig } = fields(body, ['request', 'auth_sig']);
    demand(Array.isArray(request) && request.length === 6 && isHex(auth_sig, 64), 'Invalid issuance request');

    const [tag, deployment, epochStr, keyId, pseudonym, blinded] = request;
    const epoch = Number(epochStr);
    demand(tag === 'renewal-issue-v1' && deployment === D, 'Invalid issuance domain');
    demand(validEpoch(epoch) && epochStr === String(epoch), 'Invalid issuance epoch');
    demand(isHex(keyId, 32) && isHex(pseudonym, 16) && isHex(blinded, RSA_BYTES), 'Invalid issuance encoding');

    return transaction(db, () => {
      const member = db.prepare('SELECT auth_pubkey, standing FROM members WHERE pseudonym_id = ?').get(pseudonym);
      demand(member && verifyValue(member.auth_pubkey, request, auth_sig), 'Directory signature is invalid', 401);
      demand(member.standing === 'active', 'revoked', 403);

      const key = getEpochKey(epoch);
      const time = nowSeconds();
      const validWindow = key && epoch === getActiveEpoch() && key.key_id === keyId && key.opens <= time && time < key.closes;
      demand(validWindow, 'Epoch is outside issuance or key does not match', 409);

      const blindedHash = digest(unhex(blinded, RSA_BYTES));
      const saved = db.prepare('SELECT blinded_msg_hash, blind_sig FROM issuance_ledger WHERE pseudonym_id = ? AND epoch = ?')
        .get(pseudonym, epoch);
      if (saved) {
        demand(saved.blinded_msg_hash === blindedHash, 'A different blind was already issued this epoch', 409);
        return { blind_sig: saved.blind_sig, board_key: key.board_key };
      }

      const issuedCount = db.prepare('SELECT COUNT(*) AS n FROM issuance_ledger WHERE epoch = ?').get(epoch).n;
      demand(issuedCount < MAX_LEAVES, 'Epoch issuance budget exhausted', 409);

      const blind_sig = validated(() => blindSign(blinded, parseEpochKey(key.spki), key.private_key));
      db.prepare('INSERT INTO issuance_ledger VALUES (?, ?, ?, ?)').run(pseudonym, epoch, blindedHash, blind_sig);
      return { blind_sig, board_key: key.board_key };
    });
  }

  // --- Steward & Onboarding Admin handlers ---

  async function handleOpenEpoch(body) {
    const { epoch } = fields(body, ['epoch']);
    demand(validEpoch(epoch), 'Invalid epoch');

    const remote = await callCoordinator('/api/manifest');
    const canOpen = remote.D === D
      && (epoch === (remote.active_epoch ?? 0) + 1 || (epoch === remote.active_epoch && getEpochKey(epoch)));
    demand(canOpen, 'Only the next epoch can be opened', 409);

    let keys = getEpochKey(epoch);
    if (!keys) {
      const { spki, privateKey, key_id } = generateEpochKey();
      const opens = nowSeconds();
      const closes = opens + 365 * 24 * 60 * 60;
      const boardKey = hex(randomBytes(32));
      db.prepare('INSERT INTO epoch_keys VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(epoch, spki, privateKey, key_id, opens, closes, boardKey);
      keys = getEpochKey(epoch);
    }

    const { spki, opens, closes } = keys;
    const synced = await callCoordinator('/api/admin/epochs', { epoch, spki, opens, closes, activate: true });
    demand(synced.active_epoch === epoch && synced.key_id === keys.key_id, 'Coordinator epoch sync failed', 502);

    if (epoch > (getActiveEpoch() ?? 0)) {
      db.prepare('INSERT OR REPLACE INTO settings VALUES (?, ?)').run('active_epoch', String(epoch));
    }
    return { epoch, key_id: keys.key_id };
  }

  function handleOnboard(body) {
    const { pseudonym_id, auth_pubkey, escrow } = fields(body, ['pseudonym_id', 'auth_pubkey', 'escrow']);
    demand(isHex(pseudonym_id, 16) && validPublicKey(auth_pubkey), 'Invalid pseudonym or directory public key');
    fields(escrow, ['blob_id', 'c1_x', 'c1_y', 'iv_hex', 'ciphertext_hex']);
    validated(() => validateEscrow(escrow));

    return transaction(db, () => {
      demand(!db.prepare('SELECT 1 FROM members WHERE auth_pubkey = ?').get(auth_pubkey), 'Directory public key already registered', 409);
      demand(!db.prepare('SELECT 1 FROM members WHERE pseudonym_id = ?').get(pseudonym_id), 'Pseudonym collision', 409);

      const { blob_id, c1_x, c1_y, iv_hex, ciphertext_hex } = escrow;
      demand(!db.prepare('SELECT 1 FROM escrow_blobs WHERE blob_id = ?').get(blob_id), 'Escrow ID collision', 409);

      const created = nowSeconds();
      db.prepare('INSERT INTO members VALUES (?, ?, ?, ?)').run(pseudonym_id, auth_pubkey, 'active', created);
      db.prepare('INSERT INTO escrow_blobs VALUES (?, ?, ?, ?, ?, ?)').run(blob_id, c1_x, c1_y, iv_hex, ciphertext_hex, created);
      return { pseudonym_id, standing: 'active' };
    });
  }

  function handleRevoke(body) {
    const { pseudonym_id, signatures } = fields(body, ['pseudonym_id', 'signatures']);
    demand(isHex(pseudonym_id, 16), 'Invalid pseudonym');

    try {
      verifyRevocationQuorum(D, pseudonym_id, signatures, setup.shares);
    } catch (error) {
      throw new HttpError(403, error.message);
    }

    const updated = db.prepare("UPDATE members SET standing = 'revoked' WHERE pseudonym_id = ?").run(pseudonym_id);
    demand(updated.changes === 1, 'Unknown pseudonym', 404);
    return { pseudonym_id, standing: 'revoked' };
  }

  function handleListMembers() {
    const issuedStmt = db.prepare('SELECT epoch FROM issuance_ledger WHERE pseudonym_id = ? ORDER BY epoch');
    const rows = db.prepare('SELECT pseudonym_id, auth_pubkey, standing FROM members ORDER BY created_at, pseudonym_id').all();
    return rows.map(row => ({
      ...row,
      issued_epochs: issuedStmt.all(row.pseudonym_id).map(item => item.epoch),
    }));
  }

  // --- HTTP server dispatch ---

  try {
    const service = await listen(port, async (req, res, path) => {
      if (path === '/api/health') {
        return send(res, { service: 'stewards', ok: true });
      }

      if (req.method === 'GET' && STATIC_ASSETS.has(path)) {
        const [file, contentType] = STATIC_ASSETS.get(path);
        res.setHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
        const resolved = path === '/stewards.js' ? bundleFile : new URL(file, import.meta.url);
        return sendFile(res, resolved, contentType);
      }

      if (PUBLIC_DIRECTORY_ROUTES.has(path)) {
        if (cors(req, res, { origins: [clientOrigin], methods: [PUBLIC_DIRECTORY_ROUTES.get(path)] })) {
          return;
        }
        if (path === '/api/directory/status') {
          return send(res, { active_epoch: getActiveEpoch() });
        }
        const body = await readJson(req);
        if (path === '/api/directory/challenge') return send(res, handleChallenge(body));
        if (path === '/api/directory/lookup') return send(res, handleLookup(body));
        return send(res, handleIssue(body));
      }

      demand(STEWARD_ADMIN_ROUTES.has(path), 'Route not found', 404);
      demand(req.method === STEWARD_ADMIN_ROUTES.get(path), 'Method is not allowed', 405);

      const { origin, 'sec-fetch-site': fetchSite } = req.headers;
      const sameOrigin = (origin === undefined || origin === 'http://' + req.headers.host)
        && (fetchSite === undefined || ['same-origin', 'none'].includes(fetchSite));
      demand(sameOrigin, 'Steward origin required', 403);

      if (path === '/api/stewards/setup') {
        const remote = await callCoordinator('/api/manifest');
        return send(res, { deploymentId: D, ...setup, active_epoch: remote.active_epoch, directory_epoch: getActiveEpoch() });
      }
      if (path === '/api/stewards/members') {
        return send(res, handleListMembers());
      }
      if (path === '/api/stewards/escrow') {
        return send(res, db.prepare('SELECT * FROM escrow_blobs ORDER BY created_at, blob_id').all());
      }

      const body = await readJson(req);
      if (path === '/api/stewards/open-epoch') return send(res, await handleOpenEpoch(body));
      if (path === '/api/stewards/seal') {
        const { epoch } = fields(body, ['epoch']);
        demand(validEpoch(epoch), 'Invalid epoch');
        return send(res, await callCoordinator('/api/admin/seal', { epoch }));
      }
      if (path === '/api/stewards/onboard') return send(res, handleOnboard(body), 201);
      return send(res, handleRevoke(body));
    });

    return { ...service, db };
  } catch (error) {
    db.close();
    throw error;
  }
}

if (import.meta.main) {
  announce('Steward app', await startStewards());
}
