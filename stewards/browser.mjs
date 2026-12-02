import { inviteQrSvg } from '../sdk/qr.mjs';
import { api, ApiError } from '../sdk/member.mjs';
import { decryptEscrow, encryptEscrow, makeDecryptionShare, newPseudonym, signRevocation } from '../sdk/escrow.mjs';
import { digest, unhex, validPublicKey } from '../sdk/crypto.mjs';
import { decryptPadded } from '../sdk/community.mjs';
import { derivePersonaLogKey, personaClaimAad, parsePersonaRecord } from '../sdk/persona.mjs';
import { paddedSizes } from '../sdk/community-format.mjs';
import { byId, message, node } from '../sdk/ui.mjs';

// Steward console endpoints sit behind same-origin reverse-proxy auth (Basic Auth / Access).
// Member SDK calls keep credentials: 'omit'; only same-origin steward calls opt in.
const stewardFetch = (url, options) => fetch(url, { ...options, credentials: 'same-origin' });
const get = (path, body) => api('', '/api/stewards/' + path, body, stewardFetch);
let setup;
let mintedBatch;
let selected = new Set();
let opened = [];
let busy = false;

function updateControls() {
  const active = setup?.active_epoch;
  const outOfSync = active && active !== setup.directory_epoch;
  const counts = setup?.epoch_counts;
  const awaiting = counts?.awaiting_seal ?? 0;
  const epochBadge = byId('epoch-badge');
  epochBadge.textContent = !active ? 'No active epoch'
    : awaiting > 0 ? 'Epoch ' + active + ' · ' + awaiting + ' awaiting seal'
      : 'Epoch ' + active + ' active';
  epochBadge.classList.toggle('warn', awaiting > 0);
  byId('seal-summary').textContent = !counts ? 'No active epoch' : [
    counts.sealed_count + ' sealed',
    counts.awaiting_seal + ' awaiting seal',
    ...(counts.unissued_active > 0 ? [counts.unissued_active + ' active not yet issued'] : []),
  ].join(' · ');
  byId('open').textContent = outOfSync ? 'Resync Active Epoch Key' : 'Open Next Epoch & Sync Key to Coordinator';
  byId('open').disabled = busy || !setup;
  byId('mint-invites').querySelector('button').disabled = busy || !setup;
  for (const button of byId('invite-batches').querySelectorAll('button')) button.disabled = busy;
  const sealButton = byId('seal');
  sealButton.textContent = awaiting > 0 ? 'Trigger Coordinator Seal (' + awaiting + ' awaiting)' : 'Trigger Coordinator Seal';
  sealButton.classList.toggle('secondary', awaiting === 0);
  sealButton.disabled = busy || !active;
  byId('load-content').disabled = busy || !setup;
  byId('hide-content').querySelector('button').disabled = busy || !active;
  for (const button of byId('moderation-section').querySelectorAll('#moderation-content button, #moderators-list button')) button.disabled = busy;
  byId('onboard').querySelector('button').disabled = busy || !setup;
  byId('decrypt').disabled = busy || !setup || selected.size !== setup.threshold;
  byId('clear').disabled = busy || opened.length === 0;
  byId('quorum-count').textContent = setup ? selected.size + ' of ' + setup.threshold + ' selected' : 'Loading quorum';
  for (const input of byId('shares').querySelectorAll('input')) {
    input.disabled = busy || (selected.size === setup?.threshold && !input.checked);
  }
  for (const button of byId('revealed').querySelectorAll('button')) button.disabled = busy;
}
async function action(fn) {
  if (busy) return;
  busy = true;
  updateControls();
  message('');
  try { await fn(); } catch (error) { message(error.message, true); }
  finally {
    busy = false;
    updateControls();
  }
}
async function loadSetup() {
  const previousEpoch = setup?.active_epoch;
  setup = await get('setup');
  if (previousEpoch !== undefined && previousEpoch !== setup.active_epoch) {
    byId('moderation-content').replaceChildren();
    byId('moderators-list').replaceChildren();
    byId('moderation-status').textContent = 'Epoch changed. Load active content to review it locally.';
  }
  byId('deployment').textContent = setup.deploymentId;
  byId('public-key').textContent = setup.PK_stewards.join(' · ');
  byId('quorum-hint').textContent = 'Choose any ' + setup.threshold + ' of ' + setup.total
    + ' demo shares to open an escrow record in this browser.';
  if (byId('shares').children.length > 1) {
    updateControls();
    return;
  }
  for (const share of setup.shares) {
    const card = node('div', undefined, 'share');
    const label = node('label', ' Steward ' + share.index);
    const pick = node('input');
    pick.type = 'checkbox';
    label.prepend(pick);
    pick.addEventListener('change', () => {
      if (pick.checked) selected.add(share.index);
      else selected.delete(share.index);
      opened = [];
      renderRevealed();
      updateControls();
    });
    const copy = node('button', 'Export share', 'secondary compact');
    copy.type = 'button';
    copy.setAttribute('aria-label', 'Export steward ' + share.index + ' share');
    copy.addEventListener('click', () => action(async () => {
      await navigator.clipboard.writeText(JSON.stringify(share));
      message('Steward ' + share.index + ' share copied.');
    }));
    card.append(label, copy);
    byId('shares').append(card);
  }
}
async function loadMembers() {
  const members = await get('members');
  byId('members').replaceChildren(...members.map(member => {
    const row = node('tr');
    for (const [index, value] of [member.pseudonym_id, member.auth_pubkey, member.standing,
      member.issued_epochs.join(', ') || '—'].entries()) {
      const cell = node('td');
      cell.append(node(index < 2 ? 'code' : 'span', value,
        index === 2 ? 'badge' + (value === 'revoked' ? ' warn' : '') : undefined));
      row.append(cell);
    }
    return row;
  }));
  if (!members.length) {
    const row = node('tr');
    const cell = node('td', 'No members registered.', 'muted');
    cell.colSpan = 4;
    row.append(cell);
    byId('members').append(row);
  }
}

async function hideContent(epoch, objectType, objectId) {
  await get('hide', { epoch, object_type: objectType, object_id: objectId });
  await loadContent();
  message('Item hidden.');
}

async function loadContent() {
  // Clear stale previews before fetching so a failed refresh cannot target the wrong epoch.
  byId('moderation-content').replaceChildren();
  byId('moderators-list').replaceChildren();
  byId('moderation-status').textContent = 'Loading active content…';
  let content;
  try { content = await get('content'); }
  catch (error) {
    byId('moderation-status').textContent = 'Content could not be loaded. Try again.';
    throw error;
  }
  const { epoch, board_key: boardKey, handle_salt: handleSalt, personas, moderators, posts, comments, polls } = content;
  byId('load-content').textContent = 'Refresh';
  if (epoch === null) {
    byId('moderation-status').textContent = 'No active epoch.';
    return;
  }
  const authors = new Map();
  const logKey = derivePersonaLogKey(setup.deploymentId, handleSalt);
  try {
    for (const row of personas) {
      try {
        const payload = await decryptPadded(logKey, row, paddedSizes.persona,
          personaClaimAad(setup.deploymentId, row.persona_pk_hash, row.handle_hash));
        const persona = parsePersonaRecord(setup.deploymentId, handleSalt, row, payload);
        authors.set(persona.persona_pk_hash, persona);
      } catch { /* Invalid records cannot supply moderation identities. */ }
    }
  } finally { logKey.fill(0); }
  const moderatorHashes = new Set(moderators);
  function roleButton(author) {
    const operation = moderatorHashes.has(author.persona_pk_hash) ? 'revoke' : 'grant';
    const control = node('button', operation === 'grant' ? 'Make moderator' : 'Revoke moderator', 'secondary compact');
    control.type = 'button';
    control.disabled = busy;
    control.addEventListener('click', () => action(async () => {
      await get('moderators/' + operation, { persona_pk_hash: author.persona_pk_hash });
      await loadContent();
    }));
    return control;
  }
  const moderatorRows = moderators.map(hash => {
    const author = authors.get(hash);
    const row = node('article', undefined, 'feed-item moderation-item');
    row.append(node('span', author ? '@' + author.handle + ' · ' + author.status : hash + ' · unavailable'),
      roleButton({ persona_pk_hash: hash }));
    return row;
  });
  byId('moderators-list').replaceChildren(...(moderatorRows.length ? moderatorRows : [node('p', 'No moderators.', 'hint')]));
  const key = unhex(boardKey, 32);
  const cards = [];
  try {
    for (const { objectType, rows, idField, titleField, tag } of [
      { objectType: 'board', rows: posts, idField: 'post_id', titleField: 'title', tag: 'proxeny-board-v1' },
      { objectType: 'comment', rows: comments, idField: 'comment_id', titleField: 'body', tag: 'board-comment-v1' },
      { objectType: 'poll', rows: polls, idField: 'poll_id', titleField: 'question', tag: 'proxeny-poll-v1' },
    ]) {
      for (const row of rows) {
        const objectId = row[idField];
        let label = { board: 'Board post', comment: 'Comment', poll: 'Poll' }[objectType];
        let preview = 'Unable to decrypt this item';
        let detail = '';
        let author;
        try {
          const aad = [tag, setup.deploymentId, String(epoch), objectId];
          if (objectType === 'comment') aad.push(row.thread_tag);
          const value = await decryptPadded(key, row, paddedSizes[objectType], aad);
          if (typeof value?.[titleField] === 'string') preview = value[titleField].slice(0, 160);
          if (objectType === 'board' || objectType === 'comment') {
            const personaPk = objectType === 'comment' ? value.author?.persona_pk : value.persona_pk;
            if (validPublicKey(personaPk) && digest(unhex(personaPk, 32)) === row.persona_pk_hash) {
              author = authors.get(row.persona_pk_hash);
            }
            if (typeof value?.category === 'string') label += ' · ' + value.category.slice(0, 80);
            if (objectType === 'board' && typeof value?.body === 'string') detail = value.body.slice(0, 160);
          } else if (Array.isArray(value?.options)) {
            detail = value.options.filter(option => typeof option === 'string').join(' · ').slice(0, 160);
          }
        } catch { /* Malformed items remain available for moderation by ID. */ }
        const card = node('article', undefined, 'feed-item moderation-item');
        const details = node('div');
        const id = node('code', objectId, 'muted');
        id.title = objectId;
        details.append(node('small', label, 'muted'), node('p', preview));
        if (objectType === 'board' || objectType === 'comment') {
          const attribution = author ? '@' + author.handle + (author.status === 'active' ? '' : ' (' + author.status + ')') : 'Anonymous';
          if (objectType === 'comment') details.firstChild.textContent = 'Comment · ' + attribution;
          else details.append(node('small', attribution, 'muted'));
        }
        if (detail) details.append(node('small', detail, 'muted'));
        details.append(id);
        const hide = node('button', 'Hide', 'danger compact');
        hide.type = 'button';
        hide.disabled = busy;
        hide.addEventListener('click', () => action(() => hideContent(epoch, objectType === 'comment' ? 'board_comment' : objectType, objectId)));
        card.append(details, hide);
        if (author?.status === 'active') {
          card.append(roleButton(author));
          const mute = node('button', 'Mute persona', 'danger compact');
          mute.type = 'button';
          mute.disabled = busy;
          mute.addEventListener('click', () => action(async () => {
            await get('mute-persona', { persona_pk_hash: author.persona_pk_hash });
            await loadContent();
            message('@' + author.handle + ' muted.');
          }));
          card.append(mute);
        }
        cards.push(card);
      }
    }
  } finally { key.fill(0); }
  byId('moderation-content').replaceChildren(...cards);
  byId('moderation-status').textContent = 'Epoch ' + epoch + ' · ' + cards.length + ' visible item(s)';
}

byId('load-content').addEventListener('click', () => action(loadContent));
byId('hide-content').addEventListener('submit', event => {
  event.preventDefault();
  const form = event.currentTarget;
  action(async () => {
    // Resolve the active epoch at submission time, even if the setup card is stale.
    await loadSetup();
    const epoch = setup.active_epoch;
    if (epoch === null) throw new Error('No active epoch.');
    await hideContent(epoch, form.elements.object_type.value, form.elements.object_id.value.toLowerCase());
    form.reset();
  });
});
function renderRevealed() {
  byId('revealed').replaceChildren(...opened.map(record => {
    const row = node('li');
    const identity = node('div');
    identity.append(node('strong', record.person_ref, 'wrap'), node('small', record.pseudonym_id, 'mono muted'));
    const revoke = node('button', 'Revoke Standing', 'danger');
    revoke.type = 'button';
    revoke.addEventListener('click', () => action(async () => {
      const shares = setup.shares.filter(share => selected.has(share.index));
      const signatures = shares.map(share => signRevocation(setup.deploymentId, record.pseudonym_id, share));
      await get('revoke', { pseudonym_id: record.pseudonym_id, signatures });
      await loadMembers();
      opened = opened.filter(item => item !== record);
      renderRevealed();
      message('Standing revoked for ' + record.person_ref + ' with ' + setup.threshold + '-of-' + setup.total + ' steward signatures.');
    }));
    row.append(identity, revoke);
    return row;
  }));
}

async function loadInvites() {
  const batches = await get('invites');
  byId('invite-batches').replaceChildren(...batches.map(batch => {
    const row = node('tr');
    for (const value of [batch.batch_id.slice(0, 12), new Date(batch.expires_at * 1000).toLocaleString(),
      batch.open, batch.claimed, batch.revoked]) row.append(node('td', String(value)));
    row.firstChild.title = batch.batch_id;
    const cell = node('td');
    if (batch.open > 0) {
      const revoke = node('button', 'Revoke unused', 'secondary compact');
      revoke.disabled = busy;
      revoke.addEventListener('click', () => action(async () => {
        const result = await get('invites/revoke-batch', { batch_id: batch.batch_id });
        if (mintedBatch?.batch_id === batch.batch_id) clearMintedCodes();
        await loadInvites();
        message('Revoked ' + result.revoked + ' unused invitation(s).');
      }));
      cell.append(revoke);
    }
    row.append(cell);
    return row;
  }));
}
function clearMintedCodes() {
  mintedBatch = undefined;
  byId('qr-cards').replaceChildren();
  byId('minted-batch').hidden = true;
}
function renderMintedCards() {
  byId('qr-cards').replaceChildren(...mintedBatch.invites.map(({ url }, index) => {
    const card = node('article', undefined, 'qr-card');
    const qr = node('div', undefined, 'invite-qr');
    qr.innerHTML = inviteQrSvg(url);
    card.append(node('strong', setup.deploymentId, 'wrap'), qr,
      node('p', 'Scan to join. Save your 12-word recovery phrase.'),
      node('small', 'Card ' + mintedBatch.batch_id.slice(0, 8) + ' · ' + (index + 1)),
      node('small', 'Expires ' + new Date(mintedBatch.expires_at * 1000).toLocaleDateString()));
    return card;
  }));
  byId('minted-batch').hidden = false;
}
byId('mint-invites').addEventListener('submit', event => {
  event.preventDefault();
  action(async () => {
    mintedBatch = await get('invites', {
      count: Number(byId('invite-count').value), expires_in_hours: Number(byId('invite-expiry').value),
    });
    renderMintedCards();
    await loadInvites();
  });
});
byId('print-invites').addEventListener('click', () => window.print());
byId('clear-invites').addEventListener('click', clearMintedCodes);
byId('download-invites').addEventListener('click', () => {
  if (!mintedBatch) return;
  const blob = new Blob([mintedBatch.invites.map(invite => invite.url).join('\n') + '\n'], { type: 'text/plain' });
  const url = URL.createObjectURL(blob);
  const link = node('a');
  link.href = url;
  link.download = 'invites-' + mintedBatch.batch_id.slice(0, 12) + '.txt';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

byId('open').addEventListener('click', () => action(async () => {
  const active = setup.active_epoch;
  const epoch = active && active !== setup.directory_epoch ? active : (active ?? 0) + 1;
  await get('open-epoch', { epoch });
  await loadSetup();
  message('Epoch ' + epoch + ' is active. The Coordinator has pinned its renewal key.');
}));
byId('seal').addEventListener('click', () => action(async () => {
  const { epoch, added } = await get('seal', { epoch: setup.active_epoch });
  await Promise.all([loadSetup(), loadMembers()]);
  message(added ? 'Sealed ' + added + ' pending member' + (added === 1 ? '' : 's') + ' in Epoch ' + epoch + '.' :
    'No pending members in Epoch ' + epoch + '.');
}));
byId('onboard').addEventListener('submit', event => {
  event.preventDefault();
  action(async () => {
    const person_ref = byId('person').value.trim();
    const auth_pubkey = byId('auth-key').value.trim().toLowerCase();
    if (!validPublicKey(auth_pubkey)) throw new Error('Paste a valid 32-byte member public key.');
    for (;;) {
      const pseudonym_id = newPseudonym();
      const escrow = await encryptEscrow(setup.deploymentId, setup.PK_stewards, { person_ref, pseudonym_id });
      try {
        await get('onboard', { pseudonym_id, auth_pubkey, escrow });
        break;
      } catch (error) {
        if (!(error instanceof ApiError) || !['Pseudonym collision', 'Escrow ID collision'].includes(error.message)) throw error;
      }
    }
    event.target.reset();
    await loadMembers();
    message('Member registered. Their person reference is in encrypted escrow.');
  });
});
byId('decrypt').addEventListener('click', () => action(async () => {
  const blobs = await get('escrow');
  const shares = setup.shares.filter(share => selected.has(share.index));
  const records = [];
  for (const blob of blobs) {
    const proofs = shares.map(share => makeDecryptionShare(setup.deploymentId, blob, share));
    records.push(await decryptEscrow(setup.deploymentId, blob, proofs, { threshold: setup.threshold, shares: setup.shares }));
  }
  opened = records;
  renderRevealed();
  message(blobs.length ? 'Opened ' + blobs.length + ' escrow record(s) with ' + setup.threshold + ' verified share(s) each.' : 'No escrow records.');
}));
byId('clear').addEventListener('click', () => {
  opened = [];
  renderRevealed();
  updateControls();
  message('');
});
byId('refresh').addEventListener('click', () => action(() => Promise.all([loadSetup(), loadMembers(), loadInvites()])));
await action(() => Promise.all([loadSetup(), loadMembers(), loadInvites()]));
setInterval(() => {
  if (!busy) Promise.all([loadSetup(), loadMembers(), loadInvites()]).catch(() => {}); // Explicit refresh reports service errors.
}, 5000);
