import { byId, node } from '../sdk/ui.mjs';
import { renderQrSvg } from '../sdk/qr.mjs';

function button(text, action, className = 'secondary compact') {
  const result = node('button', text, className);
  result.type = 'button';
  result.addEventListener('click', action);
  return result;
}

// DOM and network shell. All authority remains in signed server decisions.
export function adminUi({ run, getAdmin, getCommunity, refreshMembership }) {
  let setup;
  function confirm(host, text, action) {
    host.replaceChildren(node('span', text),
      button('Confirm', () => void run(async () => {
        await action();
        host.replaceChildren();
        await load();
        refreshMembership();
      })), button('Cancel', () => host.replaceChildren()));
  }
  function submit(id, action) {
    byId(id).addEventListener('submit', event => {
      event.preventDefault();
      const data = Object.fromEntries(new FormData(event.currentTarget));
      void run(() => action(data));
    });
  }
  async function load() {
    const admin = getAdmin();
    if (!admin) return;
    const next = await admin.adminSetup();
    if (getAdmin() !== admin) return;
    setup = next;
    byId('admin-epoch').textContent = 'Active epoch: ' + (setup.active_epoch ?? 'none');
    const counts = setup.epoch_counts;
    byId('admin-counts').textContent = counts
      ? counts.awaiting_seal + ' awaiting seal · ' + counts.unissued_active + ' unissued active members' : 'No active epoch';
    byId('admin-seal').disabled = setup.active_epoch === null;
    byId('admin-batches').replaceChildren(...setup.invites.map(batch => {
      const row = node('tr');
      for (const value of [batch.batch_id, batch.open, batch.claimed, batch.revoked]) row.append(node('td', String(value)));
      const actions = node('td');
      const revoke = button('Revoke', () => confirm(byId('admin-invite-confirm'), 'Revoke unused invites in this batch?',
        () => admin.adminRevokeBatch(batch.batch_id)));
      revoke.disabled = batch.open === 0;
      actions.append(revoke);
      row.append(actions);
      return row;
    }));
    const activeCount = setup.admins.filter(item => item.standing === 'active').length;
    byId('admin-members').replaceChildren(...setup.admins.map(item => {
      const row = node('div', undefined, 'moderation-item');
      const text = node('p', (item.label || 'Admin') + ' · ' + item.pseudonym_id + ' · ' + item.standing, 'wrap');
      const revoke = button('Revoke', () => confirm(byId('admin-member-confirm'), 'Revoke this admin role?',
        () => admin.adminRevokeAdmin(item.pseudonym_id)));
      revoke.disabled = activeCount <= 1;
      row.append(text, revoke);
      return row;
    }));
    const community = getCommunity();
    const personas = community ? await community.personas() : [];
    if (getAdmin() !== admin) return;
    byId('admin-moderators').replaceChildren(...personas
      .filter(item => item.status === 'active' && setup.moderators.includes(item.persona_pk_hash))
      .map(item => {
        const row = node('div', undefined, 'moderation-item');
        row.append(node('p', '@' + item.handle), button('Revoke moderator', () =>
          confirm(byId('admin-mod-confirm'), 'Revoke @' + item.handle + '?', () => admin.adminRevokeModerator(item.persona_pk_hash))));
        return row;
      }));
    byId('admin-mod-note').textContent = community ? '' : 'Handles become available after enrollment and sealing.';
  }
  byId('admin-refresh').addEventListener('click', () => void run(load));
  byId('admin-seal').addEventListener('click', () => void run(async () => {
    await getAdmin().adminSeal(setup.active_epoch);
    await load();
    refreshMembership();
  }));
  byId('admin-open').addEventListener('click', () => {
    const epoch = (setup?.active_epoch ?? 0) + 1;
    confirm(byId('admin-epoch-confirm'), 'Open epoch ' + epoch + '?', () => getAdmin().adminOpenEpoch(epoch));
  });
  submit('admin-mint-invites', async data => {
    const batch = await getAdmin().adminMintInvites({ count: Number(data.count), expires_in_hours: Number(data.expires_in_hours) });
    byId('admin-qr-cards').replaceChildren(...batch.invites.map(({ url }, index) => {
      const card = node('article', undefined, 'qr-card');
      const qr = node('div', undefined, 'invite-qr');
      qr.innerHTML = renderQrSvg(url);
      card.append(node('strong', setup.deploymentId), qr, node('p', 'Invitation ' + (index + 1)), node('small', url, 'wrap'));
      return card;
    }));
    byId('admin-print').hidden = false;
    await load();
  });
  byId('admin-print').addEventListener('click', () => window.print());
  submit('admin-mint-grant', async data => {
    const grant = await getAdmin().adminMintGrant({ label: data.label, expires_in_hours: Number(data.expires_in_hours) });
    byId('admin-promotion-link').value = window.location.origin + window.location.pathname + '#admin=' + grant.code;
    byId('admin-promotion-result').hidden = false;
  });
  byId('admin-copy-link').addEventListener('click', () => void run(async () => {
    await navigator.clipboard.writeText(byId('admin-promotion-link').value);
  }, '', 'Admin promotion link copied.'));
  submit('admin-hide', async data => {
    await getAdmin().adminHide({ epoch: setup.active_epoch, objectType: data.object_type, objectId: data.object_id });
  });
  return {
    load,
    clear() {
      setup = undefined;
      for (const id of ['admin-qr-cards', 'admin-members', 'admin-moderators', 'admin-batches',
        'admin-epoch-confirm', 'admin-invite-confirm', 'admin-member-confirm', 'admin-mod-confirm']) byId(id).replaceChildren();
      byId('admin-promotion-link').value = '';
      byId('admin-promotion-result').hidden = true;
      byId('admin-print').hidden = true;
    },
  };
}
