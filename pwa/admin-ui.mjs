import { hashValue, validPublicKey } from '../sdk/crypto.mjs';
import { decryptEscrow, encryptEscrow, makeDecryptionShare, newPseudonym, signRevocation } from '../sdk/escrow.mjs';
import { ApiError } from '../sdk/member.mjs';
import { renderQrSvg } from '../sdk/qr.mjs';
import { byId, node, renderGuideBlocks } from '../sdk/ui.mjs';
import {
  emptyCommunityCopy, parseFrontDoor, parseGuideBlocks, parseMemberGuide, parseMotd,
} from '../sdk/guide.mjs';
import { reviewAct } from './guard.mjs';
import { formatInviteCsv } from './onboarding.mjs';
import { createQrScanner } from './qr-scanner.mjs';

// The Directory's standing values, in the words members read.
function standingLabel(standing) {
  switch (standing) {
    case 'active': return 'in good standing';
    case 'revoked': return 'withdrawn';
    default: return standing;
  }
}

function button(text, action, className = 'secondary compact') {
  const result = node('button', text, className);
  result.type = 'button';
  result.addEventListener('click', action);
  return result;
}

function emptyRow(columns, text) {
  const row = node('tr');
  const cell = node('td', text, 'muted');
  cell.colSpan = columns;
  row.append(cell);
  return row;
}

// DOM and network shell. All authority remains in signed server decisions.
export function adminUi({
  run, getAdmin, getCommunity, refreshMembership,
  onPolicyChange = () => {}, onCopyChange = () => {},
  defaultOnboardingMode = 'manual', onOnboardingModeChange = () => {},
}) {
  let setup;
  let quorum;
  let mintedBatch;
  let selectedShares = new Set();
  let openedEscrow = [];
  let copyDirty = false;
  const qrScanner = byId('qr-scanner-dialog') ? createQrScanner({
    dialog: byId('qr-scanner-dialog'),
    video: byId('qr-scanner-video'),
    statusEl: byId('qr-scanner-status'),
    closeBtn: byId('qr-scanner-close'),
    photoBtn: byId('qr-scanner-photo'),
    fileInput: byId('qr-scanner-file'),
    onScanned(pubkey) {
      const keyInput = byId('admin-onboard-key');
      if (keyInput) keyInput.value = pubkey;
      const form = byId('admin-onboard');
      const nameInput = form?.querySelector('input[name="person_ref"]');
      if (nameInput && !nameInput.value.trim()) nameInput.focus();
      else form?.querySelector('button[type="submit"]')?.focus();
      void run(async () => {}, '', 'Member key scanned. Enter their name to register.');
    },
  }) : undefined;

  function confirm(host, text, action, successMessage) {
    host.replaceChildren(
      node('span', text),
      button('Confirm', () => void run(async () => {
        await action();
        host.replaceChildren();
        await load();
        refreshMembership();
      }, 'Applying…', successMessage)),
      button('Cancel', () => host.replaceChildren()),
    );
  }

  function submit(id, action, progress, success) {
    byId(id).addEventListener('submit', event => {
      event.preventDefault();
      const form = event.currentTarget;
      const data = Object.fromEntries(new FormData(form));
      void run(async () => {
        await action(data, form);
      }, progress, success);
    });
  }

  function clearMintedCodes() {
    mintedBatch = undefined;
    byId('admin-qr-cards').replaceChildren();
    byId('admin-minted-batch').hidden = true;
  }

  function renderMintedCards() {
    byId('admin-qr-cards').replaceChildren(...mintedBatch.invites.map(({ url }, index) => {
      const card = node('article', undefined, 'qr-card');
      const qr = node('div', undefined, 'invite-qr');
      qr.innerHTML = renderQrSvg(url);
      const meta = node('span', 'Card ' + mintedBatch.batch_id.slice(0, 8) + ' · ' + (index + 1)
        + ' · Expires ' + new Date(mintedBatch.expires_at * 1000).toLocaleDateString(), 'qr-meta');
      const copy = button('Copy link', () => void run(async () => {
        await navigator.clipboard.writeText(url);
      }, '', 'Invitation link copied.'), 'secondary compact no-print');
      card.append(
        node('strong', setup.deploymentId, 'wrap'),
        qr,
        node('p', 'Scan to join. You will be given a recovery phrase to keep.'),
        meta,
        node('small', url, 'wrap'),
        copy,
      );
      return card;
    }));
    byId('admin-minted-batch').hidden = false;
  }

  function updateQuorumControls() {
    const threshold = setup?.threshold ?? 0;
    byId('admin-quorum-count').textContent = setup
      ? selectedShares.size + ' of ' + threshold + ' selected'
      : 'Loading quorum';
    byId('admin-decrypt').disabled = !setup || selectedShares.size !== threshold;
    byId('admin-clear').disabled = openedEscrow.length === 0;
    for (const input of byId('admin-shares').querySelectorAll('input')) {
      input.disabled = selectedShares.size === threshold && !input.checked;
    }
  }

  function renderRevealed() {
    byId('admin-revealed').replaceChildren(...openedEscrow.map(record => {
      const row = node('li');
      const identity = node('div');
      identity.append(node('strong', record.person_ref, 'wrap'), node('small', record.pseudonym_id, 'mono muted'));
      const review = node('div', undefined, 'inline-composer');
      const withdraw = () => void run(async () => {
        const shares = quorum.shares.filter(share => selectedShares.has(share.index));
        const signatures = shares.map(share => signRevocation(setup.deploymentId, record.pseudonym_id, share));
        await getAdmin().adminRevokeStanding({ pseudonym_id: record.pseudonym_id, signatures });
        openedEscrow = openedEscrow.filter(item => item !== record);
        renderRevealed();
        updateQuorumControls();
        await load();
        refreshMembership();
      }, 'Withdrawing standing…', 'Standing withdrawn for ' + record.person_ref + '.');
      const revoke = button('Withdraw standing…', () => reviewAct(review, {
        title: 'Withdraw standing',
        does: 'Withdraws the standing of ' + record.person_ref + ' (' + record.pseudonym_id + ') at the Directory.',
        affects: 'They remain on the roll for the present term. The Directory will not renew them into the next.',
        final: 'This application offers no way to restore standing.',
      }, 'Withdraw standing of ' + record.person_ref, withdraw, button), 'danger compact');
      row.append(identity, revoke, review);
      return row;
    }));
  }

  function renderShares() {
    const host = byId('admin-shares');
    if (host.dataset.deployment === setup.deploymentId && host.children.length > 1) {
      updateQuorumControls();
      return;
    }
    host.dataset.deployment = setup.deploymentId;
    host.replaceChildren(node('legend', 'Demo steward shares', 'sr-only'));
    selectedShares = new Set();
    openedEscrow = [];
    renderRevealed();
    for (const share of quorum?.shares ?? []) {
      const card = node('div', undefined, 'share');
      const label = node('label', ' Steward ' + share.index);
      const pick = node('input');
      pick.type = 'checkbox';
      label.prepend(pick);
      pick.addEventListener('change', () => {
        if (pick.checked) selectedShares.add(share.index);
        else selectedShares.delete(share.index);
        openedEscrow = [];
        renderRevealed();
        updateQuorumControls();
      });
      const copy = button('Export share', () => void run(async () => {
        await navigator.clipboard.writeText(JSON.stringify(share));
      }, '', 'Steward ' + share.index + ' share copied.'));
      copy.setAttribute('aria-label', 'Export steward ' + share.index + ' share');
      card.append(label, copy);
      host.append(card);
    }
    updateQuorumControls();
  }

  function renderEpochControls() {
    const active = setup.active_epoch;
    const outOfSync = active && active !== setup.directory_epoch;
    const counts = setup.epoch_counts;
    const awaiting = counts?.awaiting_seal ?? 0;

    byId('admin-deployment').textContent = setup.deploymentId;
    const epochBadge = byId('admin-epoch');
    epochBadge.textContent = active ? 'Term ' + active + ' open' : 'No term open';
    epochBadge.classList.toggle('warn', awaiting > 0);
    byId('admin-counts').textContent = !counts ? 'No term open' : [
      counts.sealed_count + ' on the roll',
      // Passes issued less entries added: an upper bound on members waiting, not a count of people.
      counts.awaiting_seal + ' issued, not yet on the roll',
      ...(counts.unissued_active > 0 ? [counts.unissued_active + ' in good standing, not yet issued'] : []),
    ].join(' · ');
    const pkNode = byId('admin-public-key');
    if (setup.PK_stewards?.version === 2) {
      const fingerprint = hashValue(setup.PK_stewards);
      pkNode.textContent = 'PQ-v2 (ML-KEM-768+X25519 · ' + setup.PK_stewards.threshold + '-of-' + setup.PK_stewards.total
        + ') · ' + fingerprint.slice(0, 16) + '…';
      pkNode.title = fingerprint;
    } else {
      pkNode.textContent = '—';
      pkNode.title = '';
    }
    byId('admin-open').textContent = outOfSync ? 'Send this term’s key to the Coordinator again' : 'Open the next term';
    const sealButton = byId('admin-seal');
    sealButton.textContent = 'Add waiting members to the roll';
    sealButton.classList.toggle('secondary', awaiting === 0);
    sealButton.disabled = active === null;
    const policySelect = byId('admin-posting-policy');
    if (policySelect && document.activeElement !== policySelect) {
      policySelect.value = setup.posting_policy ?? 'handle_required';
    }
    onPolicyChange(setup.posting_policy ?? 'handle_required');
    const onboardingMode = setup.onboarding_mode ?? defaultOnboardingMode;
    const onboardingSelect = byId('admin-onboarding-mode');
    if (onboardingSelect && document.activeElement !== onboardingSelect) {
      onboardingSelect.value = onboardingMode;
    }
    onOnboardingModeChange(onboardingMode);
  }

  function renderInvites(admin) {
    const rows = setup.invites.map(batch => {
      const row = node('tr');
      const idCell = node('td');
      const code = node('code', batch.batch_id.slice(0, 12));
      code.title = batch.batch_id;
      idCell.append(code);
      row.append(idCell);
      for (const value of [
        new Date(batch.expires_at * 1000).toLocaleString(),
        batch.open, batch.claimed, batch.revoked,
      ]) row.append(node('td', String(value)));
      const actions = node('td');
      if (batch.open > 0) {
        actions.append(button('Cancel unused', () => confirm(
          byId('admin-invite-confirm'),
          'Cancel ' + batch.open + (batch.open === 1 ? ' unused invitation' : ' unused invitations') + ' in batch ' + batch.batch_id.slice(0, 12) + '?',
          async () => {
            await admin.adminRevokeBatch(batch.batch_id);
            if (mintedBatch?.batch_id === batch.batch_id) clearMintedCodes();
          },
          'Unused invitations cancelled.',
        )));
      }
      row.append(actions);
      return row;
    });
    byId('admin-batches').replaceChildren(...(rows.length ? rows : [emptyRow(6, 'No invitations issued yet.')]));
  }

  function renderAdmins(admin) {
    const activeCount = setup.admins.filter(item => item.standing === 'active').length;
    const rows = setup.admins.map(item => {
      const row = node('div', undefined, 'feed-item moderation-item');
      const info = node('div', undefined, 'admin-row-meta');
      info.append(
        node('strong', item.label || 'Administrator'),
        node('code', item.pseudonym_id, 'muted'),
        node('span', standingLabel(item.standing), 'badge' + (item.standing === 'revoked' ? ' warn' : '')),
      );
      const revoke = button('Remove from office', () => confirm(
        byId('admin-member-confirm'),
        'Remove this administrator from office?',
        () => admin.adminRevokeAdmin(item.pseudonym_id),
        'Administrator removed from office.',
      ), 'danger compact');
      revoke.disabled = activeCount <= 1;
      row.append(info, revoke);
      return row;
    });
    byId('admin-members').replaceChildren(...rows);
  }

  function renderDirectory(members) {
    byId('admin-member-count').textContent = members.length + (members.length === 1 ? ' member' : ' members');
    const rows = members.map(member => {
      const row = node('tr');
      for (const [index, value] of [
        member.pseudonym_id,
        member.auth_pubkey,
        standingLabel(member.standing),
        member.issued_epochs.map(epoch => 'Term ' + epoch).join(', ') || '—',
      ].entries()) {
        const cell = node('td');
        cell.append(node(index < 2 ? 'code' : 'span', value,
          index === 2 ? 'badge' + (member.standing === 'revoked' ? ' warn' : '') : undefined));
        row.append(cell);
      }
      return row;
    });
    byId('admin-directory').replaceChildren(...(rows.length ? rows : [emptyRow(4, 'No members registered.')]));
  }

  function renderGuidePreview() {
    const preview = byId('admin-guide-preview');
    const body = byId('admin-guide-body')?.value ?? '';
    renderGuideBlocks(preview, parseGuideBlocks(body), 'No guide published yet.');
  }

  function renderCopyEditor() {
    if (copyDirty) return;
    const copy = setup?.community_copy ?? emptyCommunityCopy();
    if (byId('admin-motd')) byId('admin-motd').value = copy.motd ?? '';
    if (byId('admin-welcome-heading')) byId('admin-welcome-heading').value = copy.front_door?.welcome_heading ?? '';
    if (byId('admin-welcome-body')) byId('admin-welcome-body').value = copy.front_door?.welcome_body ?? '';
    if (byId('admin-invite-only-note')) byId('admin-invite-only-note').value = copy.front_door?.invite_only_note ?? '';
    if (byId('admin-guide-title')) byId('admin-guide-title').value = copy.member_guide?.title ?? 'About';
    if (byId('admin-guide-body')) byId('admin-guide-body').value = copy.member_guide?.body ?? '';
    renderGuidePreview();
  }

  async function load() {
    const admin = getAdmin();
    if (!admin) return;
    const [next, members, nextQuorum] = await Promise.all([
      admin.adminSetup(),
      admin.adminMembers(),
      admin.adminQuorum(),
    ]);
    if (getAdmin() !== admin) return;
    setup = next;
    quorum = nextQuorum;
    renderEpochControls();
    renderInvites(admin);
    renderAdmins(admin);
    renderCopyEditor();
    renderDirectory(members);
    if (quorum.threshold && quorum.total) {
      // Custody is not separated in this release: say so wherever the stewards' functions are offered.
      byId('admin-quorum-hint').textContent = 'Custody is not separated in this community. All ' + quorum.total
        + ' stewards’ shares are held by the Directory and sent to the browser of any administrator, so what the design '
        + 'assigns to stewards acting together is done here by one administrator alone. Choose any ' + quorum.threshold
        + ' shares to open the sealed name records.';
      renderShares();
    }

    const community = getCommunity();
    const personas = community ? await community.personas() : [];
    if (getAdmin() !== admin) return;
    const modRows = personas
      .filter(item => item.status === 'active' && setup.moderators.includes(item.persona_pk_hash))
      .map(item => {
        const row = node('div', undefined, 'feed-item moderation-item');
        row.append(
          node('p', '@' + item.handle),
          button('Revoke moderator', () => confirm(
            byId('admin-mod-confirm'),
            'Revoke @' + item.handle + '?',
            () => admin.adminRevokeModerator(item.persona_pk_hash),
            'Moderator revoked.',
          )),
        );
        return row;
      });
    byId('admin-moderators').replaceChildren(...(modRows.length ? modRows : [node('p', 'No moderators.', 'hint')]));
    const mutedRows = personas
      .filter(item => item.status === 'muted')
      .map(item => {
        const row = node('div', undefined, 'feed-item moderation-item');
        row.append(
          node('p', '@' + item.handle),
          button('Unmute', () => confirm(
            byId('admin-mod-confirm'),
            'Unmute @' + item.handle + '?',
            () => admin.adminUnmutePersona(item.persona_pk_hash),
            'Handle unmuted.',
          )),
        );
        return row;
      });
    byId('admin-muted')?.replaceChildren(...(mutedRows.length ? mutedRows : [node('p', 'No muted handles.', 'hint')]));
    byId('admin-mod-note').textContent = community ? '' : 'Handles become available once you are on the roll.';
  }

  byId('admin-refresh').addEventListener('click', () => void run(load, 'Refreshing Administration…'));
  byId('admin-seal').addEventListener('click', () => void run(async () => {
    await getAdmin().adminSeal(setup.active_epoch);
    await load();
    refreshMembership();
  }, 'Adding waiting members to the roll…', 'Waiting members added to the roll.'));
  byId('admin-open').addEventListener('click', () => {
    const active = setup?.active_epoch;
    const outOfSync = active && active !== setup.directory_epoch;
    const epoch = outOfSync ? active : (active ?? 0) + 1;
    const prompt = outOfSync
      ? 'Send the Term ' + epoch + ' key to the Coordinator again?'
      : active
        ? 'Open Term ' + epoch + '? Every member in good standing is renewed under a fresh entry, writing pauses for each '
          + 'member until their renewal is on the roll, and posts from Term ' + active + ' can no longer be edited or deleted.'
        : 'Open Term ' + epoch + '? Registered members in good standing will be able to join the roll.';
    confirm(byId('admin-epoch-confirm'), prompt, () => getAdmin().adminOpenEpoch(epoch), 'Term ' + epoch + ' is open.');
  });

  byId('admin-copy-form')?.addEventListener('input', event => {
    copyDirty = true;
    if (event.target === byId('admin-guide-body')) renderGuidePreview();
  });
  byId('admin-motd-clear')?.addEventListener('click', () => {
    const motdField = byId('admin-motd');
    if (motdField) {
      motdField.value = '';
      copyDirty = true;
    }
  });
  submit('admin-copy-form', async data => {
    const update = {
      front_door: parseFrontDoor({
        welcome_heading: data.welcome_heading ?? '',
        welcome_body: data.welcome_body ?? '',
        invite_only_note: data.invite_only_note ?? '',
      }),
      member_guide: parseMemberGuide({
        title: data.guide_title ?? '',
        body: data.guide_body ?? '',
      }),
      motd: parseMotd(data.motd ?? ''),
    };
    const saved = await getAdmin().adminUpdateGuide(update);
    copyDirty = false;
    setup = { ...setup, community_copy: saved.community_copy };
    renderCopyEditor();
    onCopyChange(saved.community_copy);
  }, 'Saving community copy…', 'Community copy saved.');

  submit('admin-policy-form', async data => {
    await getAdmin().adminUpdatePolicy(data.posting_policy);
    onPolicyChange(data.posting_policy);
    await load();
    refreshMembership();
  }, 'Updating posting policy…', 'Posting policy updated.');

  submit('admin-onboarding-form', async data => {
    const saved = await getAdmin().adminUpdateOnboardingMode(data.onboarding_mode);
    onOnboardingModeChange(saved.onboarding_mode);
    await load();
  }, 'Updating admission mode…', 'Admission mode updated.');

  byId('admin-scan-key')?.addEventListener('click', () => qrScanner?.open());

  submit('admin-onboard', async (data, form) => {
    const person_ref = data.person_ref.trim();
    const auth_pubkey = data.auth_pubkey.trim().toLowerCase();
    if (!validPublicKey(auth_pubkey)) throw new Error('Paste a valid 32-byte member public key.');
    for (;;) {
      const pseudonym_id = newPseudonym();
      const escrow = await encryptEscrow(setup.deploymentId, setup.PK_stewards, { person_ref, pseudonym_id });
      try {
        await getAdmin().adminOnboard({ pseudonym_id, auth_pubkey, escrow });
        break;
      } catch (error) {
        if (!(error instanceof ApiError) || !['Pseudonym collision', 'Escrow ID collision'].includes(error.message)) {
          throw error;
        }
      }
    }
    form.reset();
    await load();
  }, 'Registering member…', 'Member registered. Their name is held in a sealed record.');

  submit('admin-mint-invites', async data => {
    mintedBatch = await getAdmin().adminMintInvites({
      count: Number(data.count), expires_in_hours: Number(data.expires_in_hours),
    });
    renderMintedCards();
    await load();
  }, 'Issuing invitations…', 'Invitations issued.');
  byId('admin-print').addEventListener('click', () => window.print());
  byId('admin-clear-invites').addEventListener('click', clearMintedCodes);
  byId('admin-download-invites').addEventListener('click', () => {
    if (!mintedBatch) return;
    const blob = new Blob([mintedBatch.invites.map(invite => invite.url).join('\n') + '\n'], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const link = node('a');
    link.href = url;
    link.download = 'invites-' + mintedBatch.batch_id.slice(0, 12) + '.txt';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  byId('admin-download-csv')?.addEventListener('click', () => {
    if (!mintedBatch) return;
    const blob = new Blob([formatInviteCsv(mintedBatch)], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = node('a');
    link.href = url;
    link.download = 'invites-' + mintedBatch.batch_id.slice(0, 12) + '.csv';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  submit('admin-mint-grant', async (data, form) => {
    const grant = await getAdmin().adminMintGrant({ label: data.label, expires_in_hours: Number(data.expires_in_hours) });
    byId('admin-promotion-link').value = window.location.origin + window.location.pathname + '#admin=' + grant.code;
    byId('admin-promotion-result').hidden = false;
    form.reset();
  }, 'Creating appointment link…', 'Appointment link created.');
  byId('admin-copy-link').addEventListener('click', () => void run(async () => {
    await navigator.clipboard.writeText(byId('admin-promotion-link').value);
  }, '', 'Appointment link copied.'));

  submit('admin-hide', async (data, form) => {
    await getAdmin().adminHide({
      epoch: setup.active_epoch,
      objectType: data.object_type,
      objectId: data.object_id.toLowerCase(),
    });
    form.reset();
  }, 'Hiding item…', 'Item hidden.');

  const openRecords = () => void run(async () => {
    const blobs = await getAdmin().adminEscrow();
    const shares = quorum.shares.filter(share => selectedShares.has(share.index));
    const records = [];
    for (const blob of blobs) {
      const proofs = await Promise.all(shares.map(share => makeDecryptionShare(setup.deploymentId, blob, share)));
      records.push(await decryptEscrow(setup.deploymentId, blob, proofs, {
        version: quorum.version, threshold: quorum.threshold, shares: quorum.shares,
      }));
    }
    openedEscrow = records;
    renderRevealed();
    updateQuorumControls();
  }, 'Opening name records…', 'Name records opened.');
  byId('admin-decrypt').addEventListener('click', () => reviewAct(byId('admin-decrypt-confirm'), {
    title: 'Open name records',
    does: 'Opens the sealed name record of every member with the selected shares, and shows each name beside its Directory ID.',
    affects: 'The names are shown in this browser only. Members are not told.',
    final: 'Clearing removes the names from this page; it cannot make them unseen.',
  }, 'Open all name records', openRecords, button));

  byId('admin-clear').addEventListener('click', () => {
    openedEscrow = [];
    renderRevealed();
    updateQuorumControls();
  });

  return {
    load,
    clear() {
      qrScanner?.stop();
      setup = undefined;
      quorum = undefined;
      mintedBatch = undefined;
      selectedShares = new Set();
      openedEscrow = [];
      copyDirty = false;
      byId('admin-copy-form')?.reset();
      byId('admin-guide-preview')?.replaceChildren();
      for (const id of [
        'admin-qr-cards', 'admin-members', 'admin-moderators', 'admin-muted', 'admin-batches', 'admin-directory',
        'admin-revealed', 'admin-epoch-confirm', 'admin-invite-confirm', 'admin-member-confirm', 'admin-mod-confirm', 'admin-decrypt-confirm',
      ]) byId(id)?.replaceChildren();
      byId('admin-shares').replaceChildren(node('legend', 'Demo steward shares', 'sr-only'));
      delete byId('admin-shares').dataset.deployment;
      byId('admin-promotion-link').value = '';
      byId('admin-promotion-result').hidden = true;
      byId('admin-minted-batch').hidden = true;
    },
  };
}
