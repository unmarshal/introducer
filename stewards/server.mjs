import { copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  claimRequest, inviteCodeHash, digest, hex, isHex, lookupRequest, randomBytes, RSA_BYTES, unhex, validDeployment, validEpoch,
  signAdminRequest, validPublicKey, verifyValue, communityAdminSigValue, claimAdminGrantSigValue,
} from '../sdk/crypto.mjs';
import { createStewards, ESCROW_VERSION, parseQuorumPolicy, parseStewardQuorum, validateEscrow, verifyRevocationQuorum } from '../sdk/escrow.mjs';
import {
  announce, CLIENT_ORIGIN, COORDINATOR_ORIGIN, cors, demand, DEPLOYMENT, fields, HttpError,
  listen, openDb, readJson, send, sendConditional, transaction, validated,
} from '../sdk/http.mjs';
import { blindSign, generateEpochKey, parseEpochKey } from '../sdk/rsa-server.mjs';
import { decideClaim, parseMintInvitesRequest, parseRevokeBatchRequest, parseAutoSealInterval, requireInviteSlotsAvailable,
  decideIssuance, decideLookup, decideOnboard, decideOpenEpoch, parseHideRequest, parseMutePersonaRequest,
  PostingPolicy, parsePostingPolicyRequest, summarizeEpochSeal } from './core.mjs';
import { ModRole, PersonaLifecycle, parseModActor, parseModHideRequest, parseModMuteRequest,
  parseModeratorGrant, decideModHide, decideModMute, decideModMuteTarget, decideModUnmuteTarget, requireModTimestamp } from './core.mjs';
import { modHideSigValue, modMuteSigValue, modUnmuteSigValue } from '../sdk/persona.mjs';
import { DirectoryRole, AdminGrantAction, parseCommunityAdminEnvelope, parseMintAdminGrantPayload,
  parseClaimAdminRequest, parseRevokeAdminPayload, decideCommunityAdminAction, decideRevokeAdmin,
  decideClaimAdminGrant, decideRevokeMemberStanding, parseOnboardingModeRequest, decideBootstrapInvite } from './core.mjs';
import { OnboardingMode } from '../sdk/config.mjs';
import { loadAdminKey } from './admin-key.mjs';
import { coordinatorEndpoint } from '../sdk/member.mjs';
import { deriveReadToken, deriveReadTokenHash } from '../sdk/community.mjs';
import {
  emptyCommunityCopy, hasFrontDoorContent, parseCommunityCopyUpdate, parseStoredCommunityCopy,
} from '../sdk/guide.mjs';

const DIRECTORY_SCHEMA = `
  CREATE TABLE IF NOT EXISTS admins (auth_pubkey TEXT PRIMARY KEY, label TEXT NOT NULL DEFAULT '', granted_at INTEGER NOT NULL) STRICT;
  CREATE TABLE IF NOT EXISTS admin_grants (
    code_hash TEXT PRIMARY KEY, label TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('open', 'claimed')),
    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, claimed_at INTEGER, claimed_auth_pubkey TEXT
  ) STRICT;
  CREATE TABLE IF NOT EXISTS admin_nonces (nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL) STRICT;

  CREATE TABLE IF NOT EXISTS moderators (persona_pk_hash TEXT PRIMARY KEY, granted_at INTEGER NOT NULL) STRICT;
  CREATE TABLE IF NOT EXISTS mod_nonces (nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL) STRICT;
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
    version INTEGER NOT NULL DEFAULT 2,
    envelope_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS invites (
    code_hash TEXT PRIMARY KEY,
    batch_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open', 'claimed', 'revoked')),
    pseudonym_id TEXT UNIQUE,
    escrow_blob_id TEXT REFERENCES escrow_blobs(blob_id),
    claimed_auth_pubkey TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    claimed_at INTEGER
  ) STRICT;
  CREATE TABLE IF NOT EXISTS bootstrap_invites (
    code_hash TEXT PRIMARY KEY REFERENCES invites(code_hash),
    label TEXT NOT NULL DEFAULT ''
  ) STRICT;
  CREATE INDEX IF NOT EXISTS invites_by_batch ON invites (batch_id, created_at);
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

const PUBLIC_DIRECTORY_ROUTES = new Map([
  ['/api/directory/claim', 'POST'],
  ['/api/directory/claim-admin', 'POST'],
  ['/api/directory/challenge', 'POST'],
  ['/api/directory/lookup', 'POST'],
  ['/api/directory/issue', 'POST'],
  ['/api/directory/status', 'GET'],
  ['/api/directory/moderators', 'GET'],
  ['/api/mod/hide', 'POST'],
  ['/api/mod/mute-persona', 'POST'],
  ['/api/mod/unmute-persona', 'POST'],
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
  return { version: ESCROW_VERSION, threshold, total, PK_stewards: setup.PK_stewards, shares: quorum.shares };
}

function loadOrCreateDemoShares(dataDir, configured) {
  const path = join(dataDir, 'steward-shares.json');
  try {
    const raw = JSON.parse(readFileSync(path, 'utf8'));
    if (raw?.version !== ESCROW_VERSION && Array.isArray(raw?.PK_stewards)) {
      // One-time clean cutover from legacy v1 Baby Jubjub shares to post-quantum v2
      // while preserving the existing quorum policy and keeping a local backup.
      const { threshold, total } = parseQuorumPolicy(raw);
      for (const name of ['threshold', 'total']) {
        if (configured[name] === undefined) continue;
        demand(configured[name] === raw[name], 'Configured steward ' + name + ' differs from persisted steward-shares.json');
      }
      const backup = join(dataDir, 'steward-shares.v1.bak.json');
      if (!existsSync(backup)) copyFileSync(path, backup);
      const migrated = createStewards({ threshold, total });
      const tmp = path + '.tmp';
      writeFileSync(tmp, JSON.stringify(migrated), { mode: 0o600 });
      renameSync(tmp, path);
      return migrated;
    }
    return parsePersistedSetup(raw, configured);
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
  coordinatorUrl = process.env.COORDINATOR_URL ?? COORDINATOR_ORIGIN,
  adminSeed = process.env.STEWARD_ADMIN_SEED ?? process.env.STEWARD_ADMIN_SEED_HEX,
  threshold,
  total,
  autoSealIntervalSeconds = process.env.AUTO_SEAL_INTERVAL_SECONDS,
} = {}) {
  demand(validDeployment(D), 'Invalid deployment ID');
  const sealInterval = parseAutoSealInterval(autoSealIntervalSeconds);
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
    const hasEnvelopeJson = db.prepare("SELECT 1 FROM pragma_table_info('escrow_blobs') WHERE name = 'envelope_json'").get();
    if (!hasEnvelopeJson) {
      // Preserve legacy v1 rows so foreign-key references from invites remain valid.
      db.exec('ALTER TABLE escrow_blobs ADD COLUMN version INTEGER NOT NULL DEFAULT 1');
      db.exec('ALTER TABLE escrow_blobs ADD COLUMN envelope_json TEXT');
    }
  });
  const hasLegacyEscrowColumns = Boolean(
    db.prepare("SELECT 1 FROM pragma_table_info('escrow_blobs') WHERE name = 'c1_x'").get(),
  );

  db.prepare('INSERT OR IGNORE INTO settings VALUES (?, ?)').run('deployment', D);
  demand(
    db.prepare('SELECT value FROM settings WHERE name = ?').get('deployment').value === D,
    'Directory database belongs to a different deployment',
  );
  db.prepare('INSERT OR REPLACE INTO settings VALUES (?, ?)').run('client_origin', clientOrigin);

  db.exec("INSERT OR IGNORE INTO settings VALUES ('handle_salt', lower(hex(randomblob(32))))");
  const handleSalt = db.prepare("SELECT value FROM settings WHERE name = 'handle_salt'").get().value;
  demand(isHex(handleSalt, 32), 'Invalid stored handle salt');

  const getActiveEpoch = () => Number(db.prepare('SELECT value FROM settings WHERE name = ?').get('active_epoch')?.value ?? 0) || null;
  const getEpochKey = epoch => db.prepare('SELECT * FROM epoch_keys WHERE epoch = ?').get(epoch);
  const readOnboardingMode = () => {
    const value = db.prepare('SELECT value FROM settings WHERE name = ?').get('onboarding_mode')?.value;
    return [OnboardingMode.InviteOnly, OnboardingMode.Manual].includes(value) ? value : null;
  };
  const writeOnboardingMode = mode => {
    db.prepare('INSERT OR REPLACE INTO settings (name, value) VALUES (?, ?)').run('onboarding_mode', mode);
  };
  const readCommunityCopy = () => {
    const row = db.prepare('SELECT value FROM settings WHERE name = ?').get('community_copy');
    return row ? parseStoredCommunityCopy(JSON.parse(row.value)) : emptyCommunityCopy();
  };
  const writeCommunityCopy = copy => {
    db.prepare('INSERT OR REPLACE INTO settings (name, value) VALUES (?, ?)').run('community_copy', JSON.stringify(copy));
  };

  async function callCoordinator(route, body, extraHeaders = {}) {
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
        headers: { ...headers, ...extraHeaders },
        ...(body === undefined ? {} : {
          method: 'POST',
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

  const listModerators = () => db.prepare('SELECT persona_pk_hash FROM moderators ORDER BY persona_pk_hash')
    .all().map(row => row.persona_pk_hash);
  const moderatorRole = hash => db.prepare('SELECT 1 FROM moderators WHERE persona_pk_hash = ?').get(hash)
    ? ModRole.Moderator : ModRole.Member;

  async function activePersonas() {
    const epoch = getActiveEpoch();
    demand(epoch !== null, 'No active epoch', 403);
    const key = getEpochKey(epoch);
    demand(key, 'Active epoch key is unavailable', 409);
    const personas = await callCoordinator('/epochs/' + epoch + '/personas', undefined,
      { 'X-Proxeny-Read-Token': deriveReadToken(D, epoch, key.board_key) });
    demand(Array.isArray(personas), 'Invalid Coordinator personas', 502);
    return { epoch, personas };
  }

  async function handleGrantModerator(body, authorize = () => {}) {
    const { persona_pk_hash } = parseModeratorGrant(body);
    const { epoch, personas } = await activePersonas();
    demand(epoch === getActiveEpoch(), 'Active epoch changed', 409);
    const persona = personas.find(row => row.persona_pk_hash === persona_pk_hash);
    demand(persona?.status === PersonaLifecycle.Active, 'Moderator persona must be active', 403);
    transaction(db, () => {
      // A directory role can be revoked while the Coordinator lookup is in flight.
      authorize();
      db.prepare('INSERT OR IGNORE INTO moderators VALUES (?, ?)').run(persona_pk_hash, nowSeconds());
    });
    return { persona_pk_hash, role: ModRole.Moderator };
  }

  function handleRevokeModerator(body) {
    const { persona_pk_hash } = parseModeratorGrant(body);
    db.prepare('DELETE FROM moderators WHERE persona_pk_hash = ?').run(persona_pk_hash);
    return { persona_pk_hash, role: ModRole.Member };
  }

  function consumeModCredentials(request, value) {
    const now = nowSeconds();
    requireModTimestamp(request.timestamp, now);
    demand(verifyValue(request.persona_pk, value, request.signature), 'Invalid moderation signature', 403);
    transaction(db, () => {
      // The inclusive timestamp window requires retaining a nonce through timestamp + 300.
      db.prepare('DELETE FROM mod_nonces WHERE expires < ?').run(now);
      const inserted = db.prepare('INSERT OR IGNORE INTO mod_nonces VALUES (?, ?)')
        .run(request.nonce, request.timestamp + 300);
      demand(inserted.changes === 1, 'Moderation nonce already used', 403);
    });
  }

  async function modContext(request) {
    const actorPkHash = digest(unhex(request.persona_pk, 32));
    const { epoch, personas } = await activePersonas();
    demand(epoch === getActiveEpoch(), 'Active epoch changed', 403);
    // Read roles after the network await: an intervening revocation must take effect.
    return {
      personas,
      actor: {
        actorPkHash, actorRole: moderatorRole(actorPkHash), activeEpoch: epoch, requestEpoch: request.epoch,
        ...parseModActor(personas.find(row => row.persona_pk_hash === actorPkHash)),
      },
    };
  }

  async function handleModHide(body) {
    const request = parseModHideRequest(body);
    const { epoch, object_type, object_id, timestamp, nonce } = request;
    consumeModCredentials(request, modHideSigValue(D, epoch, object_type, object_id, timestamp, nonce));
    const { actor } = await modContext(request);
    decideModHide(actor);
    return callCoordinator('/admin/hide', { epoch, object_type, object_id });
  }

  async function handleModMute(body) {
    const request = parseModMuteRequest(body);
    const { epoch, persona_pk_hash, timestamp, nonce } = request;
    consumeModCredentials(request, modMuteSigValue(D, epoch, persona_pk_hash, timestamp, nonce));
    const { actor, personas } = await modContext(request);
    decideModMute({ ...actor, targetPkHash: persona_pk_hash, targetRole: moderatorRole(persona_pk_hash) });
    decideModMuteTarget(personas.find(row => row.persona_pk_hash === persona_pk_hash));
    return callCoordinator('/admin/mute-persona', { persona_pk_hash });
  }

  async function handleModUnmute(body) {
    const request = parseModMuteRequest(body);
    const { epoch, persona_pk_hash, timestamp, nonce } = request;
    consumeModCredentials(request, modUnmuteSigValue(D, epoch, persona_pk_hash, timestamp, nonce));
    const { actor, personas } = await modContext(request);
    decideModMute({ ...actor, targetPkHash: persona_pk_hash, targetRole: moderatorRole(persona_pk_hash) });
    decideModUnmuteTarget(personas.find(row => row.persona_pk_hash === persona_pk_hash));
    return callCoordinator('/admin/unmute-persona', { persona_pk_hash });
  }

  const isAdmin = key => Boolean(db.prepare('SELECT 1 FROM admins WHERE auth_pubkey = ?').get(key));
  const activeAdminCount = () => countActiveAdmins(db);

  function consumeAdminNonce(request, now) {
    // Keep nonces through the inclusive signature window, including future timestamps.
    db.prepare('DELETE FROM admin_nonces WHERE expires < ?').run(now);
    const inserted = db.prepare('INSERT OR IGNORE INTO admin_nonces VALUES (?, ?)')
      .run(request.nonce, request.timestamp + 300);
    demand(inserted.changes === 1, 'Admin nonce already used', 403);
  }

  function requireCommunityAdmin(authPubkey) {
    decideCommunityAdminAction({
      member: db.prepare('SELECT standing FROM members WHERE auth_pubkey = ?').get(authPubkey),
      isAdmin: isAdmin(authPubkey),
    });
  }

  function consumeCommunityAdmin(path, body) {
    const request = parseCommunityAdminEnvelope(body);
    const { auth_pubkey, timestamp, nonce, signature, payload } = request;
    const now = nowSeconds();
    requireModTimestamp(timestamp, now);
    demand(verifyValue(auth_pubkey, communityAdminSigValue(D, path, timestamp, nonce, payload), signature),
      'Invalid community admin signature', 403);
    transaction(db, () => consumeAdminNonce(request, now));
    requireCommunityAdmin(auth_pubkey);
    return request;
  }

  function handleClaimAdmin(body) {
    const request = parseClaimAdminRequest(body);
    const { code, auth_pubkey, timestamp, nonce, signature } = request;
    const now = nowSeconds();
    const codeHash = digest(unhex(code, 16));
    requireModTimestamp(timestamp, now);
    demand(verifyValue(auth_pubkey, claimAdminGrantSigValue(D, codeHash, timestamp, nonce), signature),
      'Invalid admin grant signature', 403);
    return transaction(db, () => {
      consumeAdminNonce(request, now);
      const grant = db.prepare('SELECT * FROM admin_grants WHERE code_hash = ?').get(codeHash);
      const member = db.prepare('SELECT standing FROM members WHERE auth_pubkey = ?').get(auth_pubkey);
      const decision = decideClaimAdminGrant({ grant, member, alreadyAdmin: isAdmin(auth_pubkey), now });
      // Claim and role assignment share the write lock: a code can promote only one identity.
      db.prepare("UPDATE admin_grants SET status = 'claimed', claimed_at = ?, claimed_auth_pubkey = ? WHERE code_hash = ?")
        .run(now, auth_pubkey, codeHash);
      if (decision.action === AdminGrantAction.Grant) {
        db.prepare('INSERT INTO admins VALUES (?, ?, ?)').run(auth_pubkey, grant.label, now);
      }
      return { role: DirectoryRole.Admin, label: db.prepare('SELECT label FROM admins WHERE auth_pubkey = ?').get(auth_pubkey).label };
    });
  }

  function handleMintAdminGrant(payload) {
    const { label, expires_in_hours } = parseMintAdminGrantPayload(payload);
    const now = nowSeconds();
    const expires_at = now + expires_in_hours * 3600;
    const code = hex(randomBytes(16));
    db.prepare("INSERT INTO admin_grants (code_hash, label, status, created_at, expires_at) VALUES (?, ?, 'open', ?, ?)")
      .run(digest(unhex(code, 16)), label, now, expires_at);
    return { code, label, expires_at };
  }

  async function epochSetup() {
    const remote = await callCoordinator('/manifest');
    let epoch_counts = null;
    if (remote.active_epoch !== null) {
      const snapshot = await callCoordinator('/epochs/' + remote.active_epoch + '/snapshot');
      epoch_counts = summarizeEpochSeal({
        activeEpoch: remote.active_epoch,
        issuedCount: db.prepare('SELECT COUNT(*) AS n FROM issuance_ledger WHERE epoch = ?').get(remote.active_epoch).n,
        sealedCount: Array.isArray(snapshot?.members) ? snapshot.members.length : 0,
        activeMembersCount: db.prepare("SELECT COUNT(*) AS n FROM members WHERE standing = 'active'").get().n,
      });
    }
    return {
      active_epoch: remote.active_epoch,
      epoch_counts,
      posting_policy: remote.posting_policy ?? PostingPolicy.HandleRequired,
    };
  }

  async function handleCommunityAdmin(path, payload, authorize) {
    switch (path) {
      case '/api/admin/setup': {
        fields(payload, []);
        const epoch = await epochSetup();
        authorize();
        return {
          deploymentId: D, admin_pubkey: adminKey.publicKey,
          PK_stewards: setup.PK_stewards, threshold: setup.threshold, total: setup.total,
          ...epoch, directory_epoch: getActiveEpoch(),
          invites: handleListInvites(), moderators: listModerators(), admins: listAdmins(db),
          community_copy: readCommunityCopy(),
          onboarding_mode: readOnboardingMode(),
        };
      }
      case '/api/admin/onboarding-mode': {
        const { onboarding_mode } = validated(() => parseOnboardingModeRequest(payload));
        transaction(db, () => {
          authorize();
          writeOnboardingMode(onboarding_mode);
        });
        return { onboarding_mode };
      }
      case '/api/admin/guide': {
        const parsed = validated(() => parseCommunityCopyUpdate(payload));
        const next = transaction(db, () => {
          authorize();
          const prev = readCommunityCopy();
          const updated = {
            version: prev.version + 1,
            updated_at: nowSeconds(),
            ...parsed,
          };
          writeCommunityCopy(updated);
          return updated;
        });
        return { community_copy: next };
      }
      case '/api/admin/members': {
        fields(payload, []);
        return handleListMembers();
      }
      case '/api/admin/quorum': {
        fields(payload, []);
        return { version: setup.version, threshold: setup.threshold, total: setup.total, shares: setup.shares };
      }
      case '/api/admin/content': {
        fields(payload, []);
        const epoch = getActiveEpoch();
        if (epoch === null) {
          return {
            epoch: null, board_key: null, handle_salt: handleSalt,
            moderators: listModerators(), personas: [], posts: [], comments: [], polls: [],
          };
        }
        const epochKey = getEpochKey(epoch);
        demand(epochKey, 'Active epoch key is unavailable', 409);
        const headers = { 'X-Proxeny-Read-Token': deriveReadToken(D, epoch, epochKey.board_key) };
        const [posts, polls, personas, comments] = await Promise.all([
          callCoordinator('/epochs/' + epoch + '/board', undefined, headers),
          callCoordinator('/epochs/' + epoch + '/polls', undefined, headers),
          callCoordinator('/epochs/' + epoch + '/personas', undefined, headers),
          callCoordinator('/epochs/' + epoch + '/comments', undefined, headers),
        ]);
        authorize();
        return {
          epoch, board_key: epochKey.board_key, handle_salt: handleSalt,
          moderators: listModerators(), personas, posts, comments, polls,
        };
      }
      case '/api/admin/seal': {
        const { epoch } = fields(payload, ['epoch']);
        demand(validEpoch(epoch), 'Invalid epoch');
        return callCoordinator('/admin/seal', { epoch });
      }
      case '/api/admin/epochs/open': return handleOpenEpoch(payload, authorize);
      case '/api/admin/invites/mint': return handleMintInvites(payload);
      case '/api/admin/invites/revoke': return handleRevokeBatch(payload);
      case '/api/admin/onboard': return handleOnboard(payload);
      case '/api/admin/escrow': {
        fields(payload, []);
        return db.prepare('SELECT envelope_json, created_at FROM escrow_blobs WHERE version = ? AND envelope_json IS NOT NULL ORDER BY created_at, blob_id')
          .all(ESCROW_VERSION)
          .map(row => ({ ...JSON.parse(row.envelope_json), created_at: row.created_at }));
      }
      case '/api/admin/revoke': return handleRevoke(payload);
      case '/api/admin/moderators/grant': return handleGrantModerator(payload, authorize);
      case '/api/admin/moderators/revoke': return handleRevokeModerator(payload);
      case '/api/admin/hide': return callCoordinator('/admin/hide', parseHideRequest(payload));
      case '/api/admin/mute-persona': return callCoordinator('/admin/mute-persona', parseMutePersonaRequest(payload));
      case '/api/admin/unmute-persona': return callCoordinator('/admin/unmute-persona', parseMutePersonaRequest(payload));
      case '/api/admin/policy': return callCoordinator('/admin/policy', parsePostingPolicyRequest(payload));
      case '/api/admin/grants/mint': return handleMintAdminGrant(payload);
      case '/api/admin/admins/revoke': return revokeAdmin(db, parseRevokeAdminPayload(payload).pseudonym_id);
      default: throw new HttpError(404, 'Unknown admin route');
    }
  }

  // --- Public Standing Directory handlers ---

  const pseudonymExists = id => Boolean(
    db.prepare('SELECT 1 FROM members WHERE pseudonym_id = ? UNION ALL SELECT 1 FROM invites WHERE pseudonym_id = ?').get(id, id),
  );

  function handleClaim(body) {
    const { invite_code, auth_pubkey, auth_sig } = fields(body, ['invite_code', 'auth_pubkey', 'auth_sig']);
    const codeHash = validated(() => inviteCodeHash(D, invite_code));
    const signatureValid = validPublicKey(auth_pubkey)
      && verifyValue(auth_pubkey, claimRequest(D, codeHash, auth_pubkey), auth_sig);
    if (!signatureValid) decideClaim({ authPubkey: auth_pubkey, signatureValid });
    return transaction(db, () => {
      const invite = db.prepare('SELECT * FROM invites WHERE code_hash = ?').get(codeHash);
      const existingMember = db.prepare('SELECT pseudonym_id, standing FROM members WHERE auth_pubkey = ?').get(auth_pubkey);
      const now = nowSeconds();
      const decision = decideClaim({ invite, authPubkey: auth_pubkey, existingMember, signatureValid, now });
      if (decision.action === 'retry') {
        return {
          pseudonym_id: decision.pseudonym_id,
          standing: decision.standing,
          ...(isAdmin(auth_pubkey) ? { role: DirectoryRole.Admin } : {}),
        };
      }
      let pseudonym = decision.pseudonym_id;
      if (decision.kind === 'bearer') {
        do { pseudonym = hex(randomBytes(16)); } while (pseudonymExists(pseudonym));
      }
      // The member insert and invite consumption commit together under the write lock.
      db.prepare('INSERT INTO members VALUES (?, ?, ?, ?)').run(pseudonym, auth_pubkey, 'active', now);
      db.prepare("UPDATE invites SET status = 'claimed', pseudonym_id = ?, claimed_auth_pubkey = ?, claimed_at = ? WHERE code_hash = ?")
        .run(pseudonym, auth_pubkey, now, codeHash);
      const bootstrap = db.prepare('SELECT label FROM bootstrap_invites WHERE code_hash = ?').get(codeHash);
      let grantedRole;
      if (bootstrap) {
        db.prepare('DELETE FROM bootstrap_invites WHERE code_hash = ?').run(codeHash);
        // Re-check inside the write transaction so only a 0-admin directory promotes via bootstrap invite.
        if (countActiveAdmins(db) === 0) {
          db.prepare('INSERT OR REPLACE INTO admins VALUES (?, ?, ?)').run(auth_pubkey, bootstrap.label, now);
          grantedRole = DirectoryRole.Admin;
        }
      }
      return {
        pseudonym_id: pseudonym,
        standing: 'active',
        ...(grantedRole ? { role: grantedRole } : {}),
      };
    });
  }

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
    const { auth_pubkey, nonce, auth_sig, known_copy_version } = fields(
      body, ['auth_pubkey', 'nonce', 'auth_sig'], ['known_copy_version'],
    );
    demand(isHex(auth_pubkey, 32) && isHex(nonce, 32) && isHex(auth_sig, 64), 'Invalid lookup encoding');
    if (known_copy_version !== undefined) {
      demand(Number.isInteger(known_copy_version) && known_copy_version >= 0, 'Invalid copy version');
    }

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
        role: isAdmin(auth_pubkey) ? DirectoryRole.Admin : DirectoryRole.Member,
      });

      db.prepare('DELETE FROM challenges WHERE nonce = ?').run(decision.deleteNonce);
      const result = decision.result;
      // Only active members receive member-only guide and MOTD copy, and only when stale.
      if (result.standing === 'active' && known_copy_version !== undefined) {
        const copy = readCommunityCopy();
        if (copy.version !== known_copy_version) {
          return {
            ...result,
            copy_version: copy.version,
            member_guide: copy.member_guide,
            motd: copy.motd,
          };
        }
      }
      return result;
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

      const epochKeyRows = db.prepare('SELECT epoch, board_key FROM epoch_keys WHERE epoch <= ? ORDER BY epoch').all(epoch);
      const epoch_keys = Object.fromEntries(epochKeyRows.map(row => [String(row.epoch), row.board_key]));
      if (decision.action === 'retry') {
        return { blind_sig: decision.blind_sig, board_key: decision.board_key, epoch_keys, handle_salt: handleSalt };
      }

      const blind_sig = validated(() => blindSign(blinded, parseEpochKey(epochKey.spki), epochKey.private_key));
      db.prepare('INSERT INTO issuance_ledger VALUES (?, ?, ?, ?)').run(pseudonym, epoch, blindedHash, blind_sig);
      return { blind_sig, board_key: decision.board_key, epoch_keys, handle_salt: handleSalt };
    });
  }

  // --- Steward & Onboarding Admin handlers ---

  function saveEscrow(escrow, created) {
    const envelopeJson = JSON.stringify(escrow);
    if (hasLegacyEscrowColumns) {
      db.prepare(`INSERT INTO escrow_blobs
        (blob_id, c1_x, c1_y, iv_hex, ciphertext_hex, created_at, version, envelope_json)
        VALUES (?, '', '', ?, ?, ?, ?, ?)`)
        .run(escrow.blob_id, escrow.iv_hex, escrow.ciphertext_hex, created, ESCROW_VERSION, envelopeJson);
      return;
    }
    db.prepare('INSERT INTO escrow_blobs (blob_id, version, envelope_json, created_at) VALUES (?, ?, ?, ?)')
      .run(escrow.blob_id, ESCROW_VERSION, envelopeJson, created);
  }

  function handleMintInvites(body) {
    const plan = parseMintInvitesRequest(body);
    return transaction(db, () => {
      const created_at = nowSeconds();
      const expires_at = created_at + plan.expiresInHours * 3600;
      let batch_id;
      do { batch_id = hex(randomBytes(16)); }
      while (db.prepare('SELECT 1 FROM invites WHERE batch_id = ?').get(batch_id));
      const entries = plan.kind === 'named' ? plan.named : Array.from({ length: plan.count }, () => ({}));
      const invites = entries.map(entry => {
        if (plan.kind === 'named') {
          requireInviteSlotsAvailable({
            pseudonymExists: pseudonymExists(entry.pseudonym_id),
            blobIdExists: Boolean(db.prepare('SELECT 1 FROM escrow_blobs WHERE blob_id = ?').get(entry.escrow.blob_id)),
          });
          saveEscrow(entry.escrow, created_at);
        }
        let code;
        let codeHash;
        do {
          code = hex(randomBytes(16));
          codeHash = inviteCodeHash(D, code);
        } while (db.prepare('SELECT 1 FROM invites WHERE code_hash = ?').get(codeHash));
        // Persist only the domain-separated hash; raw bearer secrets exist only in this response.
        db.prepare(`INSERT INTO invites
          (code_hash, batch_id, status, pseudonym_id, escrow_blob_id, created_at, expires_at)
          VALUES (?, ?, 'open', ?, ?, ?, ?)`).run(
          codeHash, batch_id, entry.pseudonym_id ?? null, entry.escrow?.blob_id ?? null, created_at, expires_at,
        );
        return { code, url: clientOrigin + '/#invite=' + code };
      });
      return { batch_id, created_at, expires_at, invites };
    });
  }

  function handleListInvites() {
    return db.prepare(`SELECT batch_id, created_at, expires_at, COUNT(*) AS total,
      SUM(status = 'open') AS open, SUM(status = 'claimed') AS claimed, SUM(status = 'revoked') AS revoked
      FROM invites GROUP BY batch_id ORDER BY created_at DESC, batch_id DESC`).all();
  }

  function handleRevokeBatch(body) {
    const batch_id = parseRevokeBatchRequest(body);
    return transaction(db, () => {
      const result = db.prepare("UPDATE invites SET status = 'revoked' WHERE batch_id = ? AND status = 'open'").run(batch_id);
      return { batch_id, revoked: result.changes };
    });
  }

  async function handleOpenEpoch(body, authorize = () => {}) {
    const { epoch } = fields(body, ['epoch']);
    const remote = await callCoordinator('/manifest');
    authorize();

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
      read_token_hash: deriveReadTokenHash(D, epoch, keys.board_key),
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
    fields(escrow, ['version', 'blob_id', 'threshold', 'iv_hex', 'ciphertext_hex', 'wrapped_shares']);
    validated(() => validateEscrow(escrow));

    return transaction(db, () => {
      const result = decideOnboard({
        pseudonymId: pseudonym_id,
        authPubkey: auth_pubkey,
        authKeyExists: Boolean(db.prepare('SELECT 1 FROM members WHERE auth_pubkey = ?').get(auth_pubkey)),
        pseudonymExists: pseudonymExists(pseudonym_id),
        blobIdExists: Boolean(db.prepare('SELECT 1 FROM escrow_blobs WHERE blob_id = ?').get(escrow.blob_id)),
      });

      const created = nowSeconds();
      db.prepare('INSERT INTO members VALUES (?, ?, ?, ?)').run(pseudonym_id, auth_pubkey, 'active', created);
      saveEscrow(escrow, created);
      return result;
    });
  }

  function handleRevoke(body) {
    const { pseudonym_id, signatures } = fields(body, ['pseudonym_id', 'signatures']);
    demand(isHex(pseudonym_id, 16), 'Invalid pseudonym');

    try {
      verifyRevocationQuorum(D, pseudonym_id, signatures, {
        version: setup.version,
        threshold: setup.threshold,
        shares: setup.shares,
      });
    } catch (error) {
      throw new HttpError(403, error.message);
    }

    return transaction(db, () => {
      const targetMember = db.prepare('SELECT * FROM members WHERE pseudonym_id = ?').get(pseudonym_id);
      decideRevokeMemberStanding({ targetMember,
        targetIsAdmin: targetMember ? isAdmin(targetMember.auth_pubkey) : false,
        activeAdminCount: activeAdminCount() });
      db.prepare("UPDATE members SET standing = 'revoked' WHERE pseudonym_id = ?").run(pseudonym_id);
      return { pseudonym_id, standing: 'revoked' };
    });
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

      if (path.startsWith('/api/admin/')) {
        if (cors(req, res, { origins: [clientOrigin], methods: ['POST'] })) return;
        const limit = path === '/api/admin/invites/mint'
          ? 4 * 1024 * 1024
          : (path === '/api/admin/onboard' || path === '/api/admin/revoke')
            ? 256 * 1024
            : path === '/api/admin/guide'
              ? 32 * 1024
              : 24 * 1024;
        const request = consumeCommunityAdmin(path, await readJson(req, limit));
        return send(res, await handleCommunityAdmin(path, request.payload,
          () => requireCommunityAdmin(request.auth_pubkey)));
      }

      if (PUBLIC_DIRECTORY_ROUTES.has(path)) {
        const method = PUBLIC_DIRECTORY_ROUTES.get(path);
        const corsOptions = method === 'GET'
          ? { origins: [clientOrigin], methods: [method], headers: ['Content-Type', 'If-None-Match'], exposeHeaders: ['ETag'] }
          : { origins: [clientOrigin], methods: [method] };
        if (cors(req, res, corsOptions)) {
          return;
        }
        if (path === '/api/directory/status') {
          const copy = readCommunityCopy();
          const onboardingMode = readOnboardingMode();
          return sendConditional(req, res, {
            active_epoch: getActiveEpoch(),
            ...(hasFrontDoorContent(copy.front_door) ? { front_door: copy.front_door } : {}),
            ...(copy.version > 0 ? { copy_version: copy.version } : {}),
            ...(onboardingMode ? { onboarding_mode: onboardingMode } : {}),
          });
        }
        if (path === '/api/directory/moderators') return sendConditional(req, res, { moderators: listModerators() });
        const body = await readJson(req);
        if (path === '/api/mod/hide') return send(res, await handleModHide(body));
        if (path === '/api/mod/mute-persona') return send(res, await handleModMute(body));
        if (path === '/api/mod/unmute-persona') return send(res, await handleModUnmute(body));
        if (path === '/api/directory/claim-admin') return send(res, handleClaimAdmin(body));
        if (path === '/api/directory/claim') return send(res, handleClaim(body));
        if (path === '/api/directory/challenge') return send(res, handleChallenge(body));
        if (path === '/api/directory/lookup') return send(res, handleLookup(body));
        return send(res, handleIssue(body));
      }

      throw new HttpError(404, 'Route not found');
    });

    let sealInFlight = false;
    let sealTimer;
    if (sealInterval > 0) {
      sealTimer = setInterval(async () => {
        if (sealInFlight) return;
        sealInFlight = true;
        try {
          const epoch = getActiveEpoch();
          if (!epoch) return;
          await callCoordinator('/admin/seal', { epoch });
        } catch (error) {
          console.error('Auto-seal failed: ' + error.message);
        } finally {
          sealInFlight = false;
        }
      }, sealInterval * 1000);
      sealTimer.unref();
    }
    service.server.once('close', () => {
      clearInterval(sealTimer);
      adminKey.seed.fill(0);
    });
    return { ...service, db, adminPublicKey: adminKey.publicKey };
  } catch (error) {
    db.close();
    throw error;
  }
}

function countActiveAdmins(db) {
  return db.prepare("SELECT COUNT(*) AS n FROM admins JOIN members USING (auth_pubkey) WHERE standing = 'active'").get().n;
}

function listAdmins(db) {
  return db.prepare(`SELECT pseudonym_id, label, standing, granted_at
    FROM admins JOIN members USING (auth_pubkey) ORDER BY granted_at, pseudonym_id`).all();
}

function revokeAdmin(db, pseudonym_id) {
  return transaction(db, () => {
    const targetMember = db.prepare('SELECT * FROM members WHERE pseudonym_id = ?').get(pseudonym_id);
    const targetIsAdmin = Boolean(targetMember && db.prepare('SELECT 1 FROM admins WHERE auth_pubkey = ?').get(targetMember.auth_pubkey));
    decideRevokeAdmin({ targetMember, targetIsAdmin, activeAdminCount: countActiveAdmins(db) });
    db.prepare('DELETE FROM admins WHERE auth_pubkey = ?').run(targetMember.auth_pubkey);
    return { pseudonym_id, role: DirectoryRole.Member };
  });
}

function runAdminCli(args) {
  const [command, ...options] = args;
  let dataDir = process.env.DATA_DIR ?? fileURLToPath(new URL('../.demo-data/stewards/', import.meta.url));
  let clientOriginOverride;
  const positional = [];
  for (let i = 0; i < options.length; i++) {
    if (options[i] === '--data-dir') {
      demand(options[i + 1] && !options[i + 1].startsWith('--'), 'Missing data directory');
      dataDir = options[++i];
    } else if (options[i] === '--client-origin') {
      demand(options[i + 1] && !options[i + 1].startsWith('--'), 'Missing client origin');
      clientOriginOverride = options[++i];
    } else positional.push(options[i]);
  }
  demand(['bootstrap-admin', 'bootstrap-invite', 'grant-admin', 'revoke-admin', 'list-admins'].includes(command), 'Unknown command');
  if (command === 'bootstrap-invite') {
    demand(positional.length <= 1, 'Invalid command arguments');
  } else {
    const acceptsLabel = command === 'grant-admin' || command === 'bootstrap-admin';
    const expected = command === 'list-admins' ? 0 : 1;
    demand(positional.length >= expected && positional.length <= expected + (acceptsLabel ? 1 : 0), 'Invalid command arguments');
    if (command === 'bootstrap-admin') {
      demand(validPublicKey(positional[0]), 'Invalid member public key');
    } else if (expected) {
      parseRevokeAdminPayload({ pseudonym_id: positional[0] });
    }
  }
  const db = openDb(join(dataDir, 'directory.sqlite'), DIRECTORY_SCHEMA);
  try {
    if (command === 'list-admins') return listAdmins(db);
    if (command === 'bootstrap-invite') {
      const { label } = parseMintAdminGrantPayload({ label: positional[0] });
      return transaction(db, () => {
        decideBootstrapInvite({ activeAdminCount: countActiveAdmins(db) });
        const now = nowSeconds();
        const deploymentRow = db.prepare('SELECT value FROM settings WHERE name = ?').get('deployment');
        const deploymentId = deploymentRow?.value ?? process.env.DEPLOYMENT_ID ?? DEPLOYMENT;
        demand(validDeployment(deploymentId), 'Invalid deployment');
        if (!deploymentRow) db.prepare('INSERT OR IGNORE INTO settings VALUES (?, ?)').run('deployment', deploymentId);
        const storedOrigin = db.prepare('SELECT value FROM settings WHERE name = ?').get('client_origin')?.value;
        const origin = (clientOriginOverride ?? storedOrigin ?? process.env.COORDINATOR_CLIENT_ORIGIN ?? CLIENT_ORIGIN).replace(/\/+$/u, '');
        let batch_id;
        do { batch_id = hex(randomBytes(16)); }
        while (db.prepare('SELECT 1 FROM invites WHERE batch_id = ?').get(batch_id));
        let code;
        let codeHash;
        do {
          code = hex(randomBytes(16));
          codeHash = inviteCodeHash(deploymentId, code);
        } while (db.prepare('SELECT 1 FROM invites WHERE code_hash = ?').get(codeHash));
        const expires_at = now + 24 * 3600;
        db.prepare(`INSERT INTO invites
          (code_hash, batch_id, status, pseudonym_id, escrow_blob_id, created_at, expires_at)
          VALUES (?, ?, 'open', NULL, NULL, ?, ?)`).run(codeHash, batch_id, now, expires_at);
        db.prepare('INSERT INTO bootstrap_invites (code_hash, label) VALUES (?, ?)').run(codeHash, label);
        return { code, url: origin + '/#invite=' + code, batch_id, label, expires_at };
      });
    }
    if (command === 'bootstrap-admin') {
      const [auth_pubkey, rawLabel] = positional;
      const { label } = parseMintAdminGrantPayload({ label: rawLabel });
      return transaction(db, () => {
        const now = nowSeconds();
        let member = db.prepare('SELECT pseudonym_id, standing FROM members WHERE auth_pubkey = ?').get(auth_pubkey);
        if (member) {
          demand(member.standing === 'active', 'Active membership required', 403);
        } else {
          let pseudonym_id;
          do { pseudonym_id = hex(randomBytes(16)); }
          while (db.prepare('SELECT 1 FROM members WHERE pseudonym_id = ?').get(pseudonym_id));
          db.prepare('INSERT INTO members VALUES (?, ?, ?, ?)').run(pseudonym_id, auth_pubkey, 'active', now);
          member = { pseudonym_id, standing: 'active' };
        }
        db.prepare('INSERT OR REPLACE INTO admins VALUES (?, ?, ?)').run(auth_pubkey, label, now);
        return { pseudonym_id: member.pseudonym_id, auth_pubkey, role: DirectoryRole.Admin, label };
      });
    }
    const [pseudonym_id, rawLabel] = positional;
    if (command === 'revoke-admin') return revokeAdmin(db, pseudonym_id);
    const { label } = parseMintAdminGrantPayload({ label: rawLabel });
    return transaction(db, () => {
      const member = db.prepare('SELECT auth_pubkey, standing FROM members WHERE pseudonym_id = ?').get(pseudonym_id);
      demand(member, 'Member not found', 404);
      demand(member.standing === 'active', 'Active membership required', 403);
      db.prepare('INSERT OR REPLACE INTO admins VALUES (?, ?, ?)').run(member.auth_pubkey, label, nowSeconds());
      return { pseudonym_id, role: DirectoryRole.Admin, label };
    });
  } finally { db.close(); }
}

if (import.meta.main) {
  if (process.argv.length === 2) announce('Steward app', await startStewards());
  else {
    try { console.log(JSON.stringify(runAdminCli(process.argv.slice(2)))); }
    catch (error) {
      console.error(JSON.stringify({ error: error.message, status: error.status ?? 500 }));
      process.exitCode = 1;
    }
  }
}
