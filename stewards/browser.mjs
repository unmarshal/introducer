import { api, ApiError } from '../sdk/member.mjs';
import { decryptEscrow, encryptEscrow, makeDecryptionShare, newPseudonym, signRevocation } from '../sdk/escrow.mjs';
import { validPublicKey } from '../sdk/crypto.mjs';
import { byId, message, node } from '../sdk/ui.mjs';

// Steward console endpoints sit behind same-origin reverse-proxy auth (Basic Auth / Access).
// Member SDK calls keep credentials: 'omit'; only same-origin steward calls opt in.
const stewardFetch = (url, options) => fetch(url, { ...options, credentials: 'same-origin' });
const get = (path, body) => api('', '/api/stewards/' + path, body, stewardFetch);
let setup;
let selected = new Set();
let opened = [];
let busy = false;

function updateControls() {
  const active = setup?.active_epoch;
  const outOfSync = active && active !== setup.directory_epoch;
  byId('epoch-badge').textContent = active ? 'Epoch ' + active + ' active' : 'No active epoch';
  byId('open').textContent = outOfSync ? 'Resync Active Epoch Key' : 'Open Next Epoch & Sync Key to Coordinator';
  byId('open').disabled = busy || !setup;
  byId('seal').disabled = busy || !active;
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
  setup = await get('setup');
  byId('deployment').textContent = setup.deploymentId;
  byId('public-key').textContent = setup.PK_stewards.join(' · ');
  byId('quorum-hint').textContent = 'Choose any ' + setup.threshold + ' of ' + setup.total
    + ' demo shares to open an escrow record in this browser.';
  if (byId('shares').children.length > 1) return;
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

byId('open').addEventListener('click', () => action(async () => {
  const active = setup.active_epoch;
  const epoch = active && active !== setup.directory_epoch ? active : (active ?? 0) + 1;
  await get('open-epoch', { epoch });
  await loadSetup();
  message('Epoch ' + epoch + ' is active. The Coordinator has pinned its renewal key.');
}));
byId('seal').addEventListener('click', () => action(async () => {
  const { epoch, added } = await get('seal', { epoch: setup.active_epoch });
  await loadMembers();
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
byId('refresh').addEventListener('click', () => action(() => Promise.all([loadSetup(), loadMembers()])));
await action(() => Promise.all([loadSetup(), loadMembers()]));
setInterval(() => {
  if (!busy) loadMembers().catch(() => {}); // Explicit refresh reports service errors.
}, 5000);
