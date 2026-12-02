import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  digest, hex, isHex, lookupRequest, randomBytes, RSA_BYTES, unhex, validDeployment, validEpoch,
  signAdminRequest, validPublicKey, verifyValue,
} from '../sdk/crypto.mjs';
import { createStewards, parseQuorumPolicy, parseStewardQuorum, validateEscrow, verifyRevocationQuorum } from '../sdk/escrow.mjs';
import {
  announce, CLIENT_ORIGIN, COORDINATOR_ORIGIN, cors, demand, DEPLOYMENT, fields, HttpError,
  listen, openDb, readJson, send, sendFile, transaction, validated,
} from '../sdk/http.mjs';
import { blindSign, generateEpochKey, parseEpochKey } from '../sdk/rsa-server.mjs';
import { decideIssuance, decideLookup, decideOnboard, decideOpenEpoch } from './core.mjs';
import { loadAdminKey } from './admin-key.mjs';
import { coordinatorEndpoint } from '../sdk/member.mjs';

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
  ['/api/stewards/hide', 'POST'],
]);

const nowSeconds = () => Math.floor(Date.now() / 1000);

function configuredInteger(option, environmentValue, name) {
  if (option !== undefined) {
    demand(Number.isInteger(option), 'Invalid ' + name + ': expected an integer');
    return option;
  }
  if (environmentValue === undefined) return undefined;
  demand(/^[1-9][0-9]*$/u.test(environmentValue), 'Invalid ' + name + ': expected a canonical positive integer');
  const value = Number(environmentValue);
  demand(Number.isSafeInteger(value), 'Invalid ' + name + ': expected a safe integer');
  demand(String(value) === environmentValue, 'Invalid ' + name + ': expected a canonical positive integer');
  return value;
}

function parsePersistedSetup(setup, configured) {
  demand(Number.isInteger(setup?.threshold), 'Invalid steward-shares.json: explicit threshold required');
  demand(Number.isInteger(setup.total), 'Invalid steward-shares.json: explicit total required');
  const { threshold, total } = parseQuorumPolicy(setup);
  const quorum = parseStewardQuorum(setup);
  demand(quorum.total === total, 'Invalid steward-shares.json: total differs from share count');
  for (const name of ['threshold', 'total']) {
    if (configured[name] === undefined) continue;
    demand(configured[name] === setup[name], 'Configured steward ' + name + ' differs from persisted steward-shares.json');
  }
  return { threshold, total, PK_stewards: setup.PK_stewards, shares: quorum.shares };
}

function loadOrCreateDemoShares(dataDir, configured) {
  const path = join(dataDir, 'steward-shares.json');
  try {
    return parsePersistedSetup(JSON.parse(readFileSync(path, 'utf8')), configured);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    const setup = createStewards(configured);
    writeFileSync(path, JSON.stringify(setup), { mode: 0o600, flag: 'wx' });
    return setup;
  }
}

export async function startStewards({
  port = Number(process.env.PORT ?? 8790),
  dataDir = process.env.DATA_DIR ?? fileURLToPath(new URL('../.demo-data/stewards/', import.meta.url)),
  D = process.env.DEPLOYMENT_ID ?? DEPLOYMENT,
  clientOrigin = process.env.COORDINATOR_CLIENT_ORIGIN ?? CLIENT_ORIGIN,
  stewardOrigin = process.env.STEWARD_ORIGIN,
  coordinatorUrl = process.env.COORDINATOR_URL ?? COORDINATOR_ORIGIN,
  adminSeed = process.env.STEWARD_ADMIN_SEED ?? process.env.STEWARD_ADMIN_SEED_HEX,
  threshold,
  total,
  bundleFile = fileURLToPath(new URL('./dist/stewards.js', import.meta.url)),
} = {}) {
  demand(validDeployment(D), 'Invalid deployment ID');
  const configured = {
    threshold: configuredInteger(threshold, process.env.STEWARD_THRESHOLD, 'STEWARD_THRESHOLD'),
    total: configuredInteger(total, process.env.STEWARD_COUNT, 'STEWARD_COUNT'),
  };
  if (configured.threshold !== undefined && configured.total !== undefined) {
    parseQuorumPolicy(configured);
  }

  const adminKey = loadAdminKey(dataDir, adminSeed);
  const setup = loadOrCreateDemoShares(dataDir, configured);
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });

  const db = openDb(join(dataDir, 'directory.sqlite'), DIRECTORY_SCHEMA);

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

  async function callCoordinator(route, body) {
    const endpointUrl = coordinatorEndpoint(coordinatorUrl, route);
    const rawBody = body === undefined ? undefined : JSON.stringify(body);
    const headers = rawBody === undefined ? {} : {
      'Content-Type': 'application/json',
      ...signAdminRequest(adminKey.seed, {
        deploymentId: D, method: 'POST', path: new URL(endpointUrl).pathname, body: rawBody,
        timestamp: nowSeconds(), nonce: hex(randomBytes(16)),
      }),
    };
    let response;
    try {
      response = await fetch(endpointUrl, {
        ...(body === undefined ? {} : {
          method: 'POST',
          headers,
          body: rawBody,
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
      const signatureValid = verifyValue(auth_pubkey, lookupRequest(D, auth_pubkey, nonce), auth_sig);
      const member = db.prepare('SELECT pseudonym_id, standing FROM members WHERE auth_pubkey = ?').get(auth_pubkey);

      const decision = decideLookup({
        challenge: savedChallenge,
        authPubkey: auth_pubkey,
        now: nowSeconds(),
        signatureValid,
        member,
      });

      db.prepare('DELETE FROM challenges WHERE nonce = ?').run(decision.deleteNonce);
      return decision.result;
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
      const signatureValid = Boolean(member) && verifyValue(member.auth_pubkey, request, auth_sig);
      const epochKey = getEpochKey(epoch);
      const savedLedgerRow = db.prepare('SELECT blinded_msg_hash, blind_sig FROM issuance_ledger WHERE pseudonym_id = ? AND epoch = ?')
        .get(pseudonym, epoch);
      const blindedHash = digest(unhex(blinded, RSA_BYTES));
      const issuedCount = db.prepare('SELECT COUNT(*) AS n FROM issuance_ledger WHERE epoch = ?').get(epoch).n;

      const decision = decideIssuance({
        member,
        signatureValid,
        epoch,
        activeEpoch: getActiveEpoch(),
        epochKey,
        keyId,
        now: nowSeconds(),
        savedLedgerRow,
        blindedHash,
        issuedCount,
      });

      if (decision.action === 'retry') {
        return { blind_sig: decision.blind_sig, board_key: decision.board_key };
      }

      const blind_sig = validated(() => blindSign(blinded, parseEpochKey(epochKey.spki), epochKey.private_key));
      db.prepare('INSERT INTO issuance_ledger VALUES (?, ?, ?, ?)').run(pseudonym, epoch, blindedHash, blind_sig);
      return { blind_sig, board_key: decision.board_key };
    });
  }

  // --- Steward & Onboarding Admin handlers ---

  async function handleOpenEpoch(body) {
    const { epoch } = fields(body, ['epoch']);
    const remote = await callCoordinator('/manifest');

    const plan = decideOpenEpoch({
      remoteD: remote.D,
      D,
      remoteActiveEpoch: remote.active_epoch,
      epoch,
      hasLocalKey: Boolean(getEpochKey(epoch)),
    });

    if (plan.needsKeyGeneration) {
      const { spki, privateKey, key_id } = generateEpochKey();
      const opens = nowSeconds();
      const closes = opens + 365 * 24 * 60 * 60;
      const boardKey = hex(randomBytes(32));
      db.prepare('INSERT INTO epoch_keys VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(epoch, spki, privateKey, key_id, opens, closes, boardKey);
    }

    const keys = getEpochKey(epoch);
    const synced = await callCoordinator('/admin/epochs', {
      epoch,
      spki: keys.spki,
      opens: keys.opens,
      closes: keys.closes,
      activate: true,
    });
    demand(synced.active_epoch === epoch && synced.key_id === keys.key_id, 'Coordinator epoch sync failed', 502);

    if (epoch > (getActiveEpoch() ?? 0)) {
      db.prepare('INSERT OR REPLACE INTO settings VALUES (?, ?)').run('active_epoch', String(epoch));
    }
    return { epoch, key_id: keys.key_id };
  }

  function handleOnboard(body) {
    const { pseudonym_id, auth_pubkey, escrow } = fields(body, ['pseudonym_id', 'auth_pubkey', 'escrow']);
    fields(escrow, ['blob_id', 'c1_x', 'c1_y', 'iv_hex', 'ciphertext_hex']);
    validated(() => validateEscrow(escrow));

    return transaction(db, () => {
      const result = decideOnboard({
        pseudonymId: pseudonym_id,
        authPubkey: auth_pubkey,
        authKeyExists: Boolean(db.prepare('SELECT 1 FROM members WHERE auth_pubkey = ?').get(auth_pubkey)),
        pseudonymExists: Boolean(db.prepare('SELECT 1 FROM members WHERE pseudonym_id = ?').get(pseudonym_id)),
        blobIdExists: Boolean(db.prepare('SELECT 1 FROM escrow_blobs WHERE blob_id = ?').get(escrow.blob_id)),
      });

      const created = nowSeconds();
      const { blob_id, c1_x, c1_y, iv_hex, ciphertext_hex } = escrow;
      db.prepare('INSERT INTO members VALUES (?, ?, ?, ?)').run(pseudonym_id, auth_pubkey, 'active', created);
      db.prepare('INSERT INTO escrow_blobs VALUES (?, ?, ?, ?, ?, ?)').run(blob_id, c1_x, c1_y, iv_hex, ciphertext_hex, created);
      return result;
    });
  }

  function handleRevoke(body) {
    const { pseudonym_id, signatures } = fields(body, ['pseudonym_id', 'signatures']);
    demand(isHex(pseudonym_id, 16), 'Invalid pseudonym');

    try {
      verifyRevocationQuorum(D, pseudonym_id, signatures, { threshold: setup.threshold, shares: setup.shares });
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
        if (path === '/api/directory/status') return send(res, { active_epoch: getActiveEpoch() });
        const body = await readJson(req);
        if (path === '/api/directory/challenge') return send(res, handleChallenge(body));
        if (path === '/api/directory/lookup') return send(res, handleLookup(body));
        return send(res, handleIssue(body));
      }

      demand(STEWARD_ADMIN_ROUTES.has(path), 'Route not found', 404);
      demand(req.method === STEWARD_ADMIN_ROUTES.get(path), 'Method is not allowed', 405);

      const { origin, 'sec-fetch-site': fetchSite } = req.headers;
      const allowedStewardOrigin = origin === undefined
        || origin === 'http://' + req.headers.host
        || (stewardOrigin !== undefined && origin === stewardOrigin);
      const sameOrigin = allowedStewardOrigin
        && (fetchSite === undefined || ['same-origin', 'none'].includes(fetchSite));
      demand(sameOrigin, 'Steward origin required', 403);

      if (path === '/api/stewards/setup') {
        const remote = await callCoordinator('/manifest');
        return send(res, { deploymentId: D, admin_pubkey: adminKey.publicKey, ...setup,
          active_epoch: remote.active_epoch, directory_epoch: getActiveEpoch() });
      }
      if (path === '/api/stewards/members') return send(res, handleListMembers());
      if (path === '/api/stewards/escrow') {
        return send(res, db.prepare('SELECT * FROM escrow_blobs ORDER BY created_at, blob_id').all());
      }

      const body = await readJson(req);
      if (path === '/api/stewards/open-epoch') return send(res, await handleOpenEpoch(body));
      if (path === '/api/stewards/seal') {
        const { epoch } = fields(body, ['epoch']);
        demand(validEpoch(epoch), 'Invalid epoch');
        return send(res, await callCoordinator('/admin/seal', { epoch }));
      }
      if (path === '/api/stewards/onboard') return send(res, handleOnboard(body), 201);
      if (path === '/api/stewards/hide') {
        fields(body, ['epoch', 'object_type', 'object_id']);
        return send(res, await callCoordinator('/admin/hide', body));
      }
      return send(res, handleRevoke(body));
    });

    service.server.once('close', () => adminKey.seed.fill(0));
    return { ...service, db, adminPublicKey: adminKey.publicKey };
  } catch (error) {
    db.close();
    throw error;
  }
}

if (import.meta.main) {
  announce('Steward app', await startStewards());
}
