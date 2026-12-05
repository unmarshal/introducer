import assert from 'node:assert/strict';
import { mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { decodePhrase, generatePhrase } from '../sdk/crypto.mjs';

import { adminClient } from '../sdk/member.mjs';

// Optional: point PROXENY_PLAYWRIGHT_MODULE at an existing Playwright installation.
// No browser automation dependency is added to the SDK or production bundles.
export async function browserChecks({ pwaUrl, config, branding, alice, carol, handleSalt, aliceClient, peerClient, operatorAdmin, bootstrapAdmin, outputDir }) {
  const playwright = await import(process.env.PROXENY_PLAYWRIGHT_MODULE);
  const engine = process.env.PROXENY_BROWSER_ENGINE === 'webkit' ? 'webkit' : 'chromium';
  const executablePath = engine === 'webkit' ? process.env.PROXENY_WEBKIT_BIN : process.env.PROXENY_CHROMIUM_BIN;
  const browser = await playwright[engine].launch({ headless: true, ...(executablePath ? { executablePath } : {}) });
  const errors = [];
  mkdirSync(outputDir, { recursive: true });
  try {
    const context = await browser.newContext({ serviceWorkers: 'block', viewport: { width: 1100, height: 850 } });
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    let themeConfig = { ...config, communityName: 'Sample community', tagline: 'Connect and exchange.',
      theme: { mode: 'dark', accent: '#7045aa', accentDark: '#c5a0ee' },
      branding };
    await page.route('**/community.json', route => route.fulfill({ json: themeConfig }));
    await page.clock.install();
    await page.goto(pwaUrl);
    await page.locator('#generate:enabled').waitFor();
    assert.equal(await page.locator('#auth-screen').isVisible(), true);
    assert.equal(await page.locator('#board-panel').isVisible(), false);
    assert.equal(await page.locator('#membership-panel').isVisible(), false);
    assert.equal(await page.locator('#manage-handle').count(), 0);
    assert.equal(await page.title(), 'Sample community · Proxeny');
    assert.match(await page.locator('meta[name=viewport]').getAttribute('content'), /viewport-fit=cover/u);
    assert.equal(await page.locator('meta[name=apple-mobile-web-app-capable]').getAttribute('content'), 'yes');
    assert.equal(await page.locator('link[rel=apple-touch-icon]').getAttribute('href'), './icon-192.png');
    assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark');
    assert.equal(await page.locator('#tagline').textContent(), 'Connect and exchange.');
    assert.equal(await page.locator('#community-image').getAttribute('alt'), 'Sample mark');
    assert.equal(await page.locator('#community-favicon').getAttribute('href'), branding.favicon);
    await page.waitForFunction(() => document.querySelector('#community-image').naturalWidth > 0);
    const styles = () => page.evaluate(() => ({
      background: getComputedStyle(document.documentElement).backgroundColor,
      accent: getComputedStyle(document.documentElement).getPropertyValue('--accent').trim(),
      font: getComputedStyle(document.querySelector('h1')).fontFamily,
      overflow: document.documentElement.scrollWidth > innerWidth,
    }));
    assert.equal((await styles()).background, 'rgb(11, 12, 14)');
    assert.equal((await styles()).accent, '#c5a0ee');
    assert(!/(?:^|,\s*)serif(?:,|$)/u.test((await styles()).font));
    await page.screenshot({ path: join(outputDir, 'pwa-dark.png'), fullPage: true });
    themeConfig = { ...themeConfig, theme: { ...themeConfig.theme, mode: 'light' } };
    await page.reload();
    await page.locator('#generate:enabled').waitFor();
    assert.equal((await styles()).background, 'rgb(247, 246, 244)');
    assert.equal((await styles()).accent, '#7045aa');
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal((await styles()).overflow, false);
    const mobileInputFontSize = await page.locator('#phrase').evaluate(el => parseFloat(getComputedStyle(el).fontSize));
    assert(mobileInputFontSize >= 16, 'Mobile input font-size must be >= 16px to prevent iOS Safari zoom');
    await page.screenshot({ path: join(outputDir, 'pwa-light-mobile.png'), fullPage: true });
    themeConfig = { ...config };
    await page.emulateMedia({ colorScheme: 'light' });
    await page.reload();
    await page.locator('#generate:enabled').waitFor();
    assert.equal(await page.locator('html').getAttribute('data-theme'), null);
    assert.equal(await page.locator('#community-image').isVisible(), false);
    assert.equal((await styles()).background, 'rgb(247, 246, 244)');
    await page.emulateMedia({ colorScheme: 'dark' });
    assert.equal((await styles()).background, 'rgb(11, 12, 14)');
    await page.locator('#theme-toggle').click();
    assert.equal((await styles()).background, 'rgb(247, 246, 244)');
    await page.locator('#theme-toggle').click();
    assert.equal((await styles()).background, 'rgb(11, 12, 14)');
    await page.evaluate(() => localStorage.clear());
    console.log('Chromium: explicit/automatic themes, custom accents, branding and mobile layout passed');

    // Observe real controls during delayed network responses, including locking mid-refresh.
    await page.evaluate(() => {
      window.disabledChanges = [];
      for (const id of ['renew', 'lock']) new MutationObserver(records => {
        for (const record of records) window.disabledChanges.push({ id, old: record.oldValue, disabled: record.target.disabled });
      }).observe(document.getElementById(id), { attributes: true, attributeFilter: ['disabled'], attributeOldValue: true });
    });
    await page.locator('#phrase').fill(generatePhrase());
    await page.locator('#restore button[type=submit]').click();
    await page.getByText('Not yet registered', { exact: true }).waitFor();
    await page.evaluate(() => { window.disabledChanges = []; });
    let manifestRequests = 0;
    let release;
    let hold = false;
    await page.route('**/manifest', async route => {
      manifestRequests++;
      if (hold) await new Promise(resolve => { release = resolve; });
      await route.continue();
    });
    await page.clock.fastForward(9_000);
    assert.equal(manifestRequests, 0);
    hold = true;
    await page.clock.fastForward(1_001);
    await page.waitForFunction(() => !document.querySelector('#renew').disabled && !document.querySelector('#lock').disabled);
    await waitUntil(() => release !== undefined);
    assert.equal(manifestRequests, 1);
    assert.deepEqual(await page.evaluate(() => window.disabledChanges), []);
    await page.locator('#lock').click();
    hold = false;
    release();
    await page.getByText('Locked', { exact: true }).waitFor();
    await page.clock.fastForward(10_001);
    assert.equal(await page.locator('#identity').isVisible(), false);
    assert.equal(manifestRequests, 1);

    await page.locator('#phrase').fill(alice.phrase);
    await page.locator('#restore button[type=submit]').click();
    await page.waitForFunction(() => document.querySelector('#new-post button[type=submit]').disabled === false);
    // Enrolled members land straight on 1 Boards with the dedicated login screen hidden.
    assert.equal(await page.locator('#auth-screen').isVisible(), false);
    assert.equal(await page.locator('#tab-board').getAttribute('aria-selected'), 'true');
    await page.locator('#tab-membership').click();
    await page.locator('#pin-note').getByText('This device keeps the records it has verified and rejects any that contradict them.', { exact: true }).waitFor();
    await page.locator('#lock:enabled').waitFor();
    const verifiedRequests = manifestRequests;
    await page.evaluate(() => { window.disabledChanges = []; });
    await page.clock.fastForward(59_000);
    assert.equal(manifestRequests, verifiedRequests);
    await page.clock.fastForward(1_001);
    await waitUntil(() => manifestRequests > verifiedRequests);
    assert.deepEqual(await page.evaluate(() => window.disabledChanges), []);
    const manualRequests = manifestRequests;
    await page.locator('#renew').click();
    await waitUntil(() => manifestRequests > manualRequests);
    await page.locator('#renew:enabled').waitFor();
    console.log('Chromium: 10s onboarding / 60s pinned polling, immediate manual refresh, no button flicker and lock during fetch passed');

    // Seed two incoming introductions with real encrypted responses in the active epoch.
    const owned = (await aliceClient.board()).find(post => post.own);
    await peerClient.respond({ ...owned, own: false }, 'First private preview');
    await aliceClient.postBoard({ category: config.categories[0], title: 'Second exchange', body: 'Share a draft.' });
    const second = (await peerClient.board()).find(post => post.title === 'Second exchange');
    await peerClient.respond(second, 'Second private preview');
    await page.locator('#tab-introductions').click();
    // Alice has 2 new Epoch 2 post responses plus her rolled-over Epoch 1 DM thread with @slate-beacon.
    await page.waitForFunction(() => document.querySelectorAll('#intro-list button').length === 3);
    await page.locator('#intro-list button').filter({ hasText: '@slate-beacon' }).waitFor();
    await page.locator('#intro-detail h3').waitFor();
    const secondIntro = page.locator('#intro-list button').filter({ hasText: 'Second private preview' });
    await secondIntro.click();
    await page.locator('#intro-detail h3').getByText('Second exchange', { exact: true }).waitFor();
    assert.equal(await secondIntro.getAttribute('aria-pressed'), 'true');
    assert.match(await page.locator('#intro-detail').textContent(), /Your details/u);
    await page.locator('#intro-list button').filter({ hasText: 'First private preview' }).click();
    await page.locator('#intro-detail h3').getByText(owned.title, { exact: true }).waitFor();
    await page.locator('#tab-membership').click();
    await page.getByText('Posting as @cedar-harbor', { exact: true }).waitFor();
    await page.locator('#tab-board').click();
    assert.equal(await page.locator('#post-attribution').inputValue(), 'persona');
    await page.locator('#toggle-compose').click();
    await page.locator('#post-attribution').selectOption('anonymous');
    assert.equal(await page.locator('#post-attribution').inputValue(), 'anonymous');
    await page.locator('#close-compose').click();
    assert.equal(await page.locator('#compose-panel').isVisible(), false);
    const ownPostCard = page.locator('#board-posts article').filter({ hasText: owned.title });
    await ownPostCard.locator('.post-toggle').click();
    assert.equal(await ownPostCard.getByRole('button', { name: 'Private reply', exact: true }).count(), 0);
    assert.equal(await ownPostCard.locator('.handle-trigger').count(), 0);
    await ownPostCard.locator('.post-toggle').click();
    const peerPost = (await aliceClient.board()).find(post => !post.own);
    const card = page.locator('#board-posts article').filter({ hasText: peerPost.title });
    await card.waitFor();
    assert.equal(await card.getByRole('button', { name: 'Open conversation' }).count(), 0);
    assert.equal(await card.locator('.post-toggle').getAttribute('aria-expanded'), 'false');
    await card.locator('.post-toggle').click();
    await page.getByText('No replies yet.', { exact: true }).waitFor();
    // Private response lives inside the author's @handle / Anonymous person menu, never on the post footer;
    // Open introduction lives strictly in Messages.
    assert.equal(await card.getByRole('button', { name: 'Private reply', exact: true }).count(), 0);
    await card.locator('.handle-trigger').click();
    await card.locator('textarea').fill('A private outgoing response');
    await card.getByRole('button', { name: 'Send private reply' }).click();
    await page.locator('#community-status').getByText(/Private reply sent/u).waitFor({ timeout: 60_000 });
    assert.equal(await card.locator(':scope > .outline-footer').getByRole('button', { name: 'Open conversation' }).count(), 0);
    assert.match(await page.locator('#community-status').textContent(), /Private reply sent/u);
    // Collapsible thread controls, anonymous nested replies, edits and deleted-parent stubs.
    await card.getByRole('button', { name: 'Reply', exact: true }).click();
    await card.locator('.reply-form select').selectOption('persona');
    await card.locator('.reply-form textarea').fill('Parent reply from the outline');
    await card.getByRole('button', { name: 'Post reply', exact: true }).click();
    await page.getByText('Reply posted.', { exact: true }).waitFor({ timeout: 60_000 });
    assert.match(await card.locator('.post-toggle').textContent(), /\(1\)/u);
    let parent = card.locator('.comment-item').filter({ hasText: 'Parent reply from the outline' });
    assert.equal(await parent.locator('.comment-toggle').getAttribute('aria-expanded'), 'false');
    await parent.locator('.comment-toggle').click();
    await parent.getByRole('button', { name: 'Reply', exact: true }).click();
    await parent.locator('.reply-form select').selectOption('anonymous');
    await parent.locator('.reply-form textarea').fill('Nested anonymous reply from the outline');
    await parent.getByRole('button', { name: 'Post reply', exact: true }).click();
    await page.getByText('Reply posted.', { exact: true }).waitFor({ timeout: 60_000 });
    assert.match(await card.locator('.post-toggle').textContent(), /\(2\)/u);
    const nested = card.locator('.comment-item').filter({ hasText: 'Nested anonymous reply from the outline' });
    await nested.locator('.comment-toggle').click();
    await nested.getByRole('button', { name: 'Edit', exact: true }).click();
    await nested.locator('.edit-comment-form textarea').fill('Edited nested reply from the outline');
    await nested.getByRole('button', { name: 'Save changes', exact: true }).click();
    await page.getByText('Reply updated.', { exact: true }).waitFor();
    const editedReply = card.locator('.comment-item').filter({ hasText: 'Edited nested reply from the outline' });
    assert.match(await editedReply.textContent(), /A member · Edited/u);
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal((await styles()).overflow, false);
    await page.screenshot({ path: join(outputDir, 'board-thread-mobile.png'), fullPage: true });
    await page.setViewportSize({ width: 1100, height: 850 });
    await page.screenshot({ path: join(outputDir, 'board-thread-desktop.png'), fullPage: true });
    parent = card.locator('.comment-item').filter({ hasText: 'Parent reply from the outline' });
    await parent.getByRole('button', { name: 'Delete', exact: true }).click();
    await parent.getByRole('button', { name: 'Confirm delete', exact: true }).click();
    await page.getByText('Deleted.', { exact: true }).waitFor();
    await card.getByText('[deleted]', { exact: true }).waitFor();
    assert.equal(await editedReply.isVisible(), true);
    assert.match(await card.locator('.post-toggle').textContent(), /\(1\)/u);
    const thread = await aliceClient.comments(peerPost);
    assert.equal(thread.length, 1);
    assert(thread[0].parent_id);
    await card.locator('.post-toggle').click();
    assert.equal(await card.locator('.thread-rail').count(), 0);
    await card.locator('.post-toggle').click();
    await card.getByText('[deleted]', { exact: true }).waitFor();
    // Open introduction never appears on the board; outgoing responses open in the Messages tab.
    assert.equal(await card.getByRole('button', { name: 'Open conversation' }).count(), 0);
    await page.locator('#tab-introductions').click();
    await page.waitForFunction(() => document.querySelectorAll('#intro-list button').length === 4);
    await page.locator('#intro-list button').filter({ hasText: peerPost.title }).click();
    await page.locator('#intro-detail h3').getByText(peerPost.title, { exact: true }).waitFor();
    const saved = await page.evaluate(() => Object.entries(sessionStorage).filter(([key]) => key.startsWith('proxeny-responses:')));
    assert.equal(saved.length, 1);
    assert.deepEqual(JSON.parse(saved[0][1]), [peerPost.post_id]);
    assert(!saved[0][0].includes(alice.auth_pubkey));
    await page.screenshot({ path: join(outputDir, 'introductions.png'), fullPage: true });
    await page.reload();
    await page.waitForFunction(() => document.querySelector('#new-post button[type=submit]').disabled === false);
    assert.equal(await page.locator('#tab-introductions').getAttribute('aria-selected'), 'true');
    await page.waitForFunction(() => document.querySelectorAll('#intro-list button').length === 4);
    await page.locator('#intro-detail h3').waitFor();
    await page.locator('#intro-list button').filter({ hasText: 'Your private reply' }).click();
    await page.locator('#intro-detail h3').getByText(peerPost.title, { exact: true }).waitFor();
    // Outgoing responded posts survive even if sessionStorage response keys are evicted (via encrypted localStorage vault).
    await page.evaluate(() => {
      for (const key of Object.keys(sessionStorage)) if (key.startsWith('proxeny-responses:')) sessionStorage.removeItem(key);
    });
    await page.reload();
    await page.waitForFunction(() => document.querySelector('#new-post button[type=submit]').disabled === false);
    await page.waitForFunction(() => document.querySelectorAll('#intro-list button').length === 4);
    console.log(engine + ': multiple incoming/outgoing introductions, switching, response gating and reload/vault persistence passed');

    await aliceClient.createPoll('Choose a workshop format', ['Pair review', 'Group review']);
    const [commentToHide] = await aliceClient.comments(peerPost);
    await operatorAdmin.adminHide({ epoch: 2, objectType: 'board_comment', objectId: commentToHide.comment_id });
    assert.deepEqual(await aliceClient.comments(peerPost), []);
    await page.locator('#tab-board').click();
    await page.locator('#lock:enabled').waitFor();
    await card.locator('.post-toggle').waitFor();
    if (await card.locator('.post-toggle').getAttribute('aria-expanded') === 'false') await card.locator('.post-toggle').click();
    await card.getByText('No replies yet.', { exact: true }).waitFor();
    assert.match(await card.locator('.post-toggle').textContent(), /\(0\)/u);
    await page.keyboard.press('?');
    assert.equal(await page.locator('#board-shortcuts').isVisible(), true);
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('#board-shortcuts').isVisible(), false);
    await page.keyboard.press('g');
    await page.keyboard.press('g');
    await page.keyboard.press('j');
    await page.keyboard.press('r');
    await page.locator('.reply-form textarea').waitFor();
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('.reply-form').count(), 0);
    await page.keyboard.press('3');
    assert.equal(await page.locator('#tab-polls').getAttribute('aria-selected'), 'true');
    await page.keyboard.press('1');
    assert.equal(await page.locator('#tab-board').getAttribute('aria-selected'), 'true');
    console.log('Chromium: collapsible outline, nested replies, edits, deleted-parent stub, Vim hotkeys, moderation and mobile layout passed');
    await operatorAdmin.adminHide({ epoch: 2, objectType: 'board_post', objectId: second.post_id });
    assert(!(await aliceClient.board()).some(post => post.title === 'Second exchange'));
    // Grant a handle-bound role, then moderate all content types from the member PWA.
    await page.locator('#tab-board').click();
    await page.locator('#refresh-board:enabled').click();
    await page.locator('#refresh-board:enabled').waitFor();
    assert.equal(await page.locator('.mod-control').count(), 0);
    const moderator = await aliceClient.myPersona();
    await operatorAdmin.adminGrantModerator(moderator.persona_pk_hash);
    await page.locator('#tab-membership').click();
    await page.locator('#persona-bar .mod-tag').getByText('moderator', { exact: true }).waitFor();
    const target = await peerClient.claimPersona({ handle: 'willow-anchor' });
    const targetPost = await peerClient.postBoard({ category: config.categories[0], title: 'Member moderation exercise', body: 'A post for inline moderation.' });
    const targetRow = (await peerClient.board()).find(row => row.post_id === targetPost.post_id);
    const targetComment = await peerClient.postComment(targetRow, { body: 'A reply for inline moderation.' });
    await aliceClient.postComment(targetRow, { body: 'A moderator reply.' });
    const targetPoll = await peerClient.createPoll('Inline poll moderation', ['First', 'Second']);
    await page.locator('#tab-board').click();
    const targetCard = page.locator('[data-post-id="' + targetPost.post_id + '"]');
    await targetCard.locator('.post-toggle').click();
    await targetCard.locator('.comment-author').filter({ hasText: '@cedar-harbor · moderator' }).waitFor();
    await page.locator('.post-meta').filter({ hasText: '@cedar-harbor · moderator' }).first().waitFor();
    const targetReply = targetCard.locator('[data-comment-id="' + targetComment.comment_id + '"]');
    await targetReply.locator('.comment-toggle').click();
    // Person actions live inside the @handle menu, never cluttering the post/comment footer.
    assert.equal(await targetReply.locator(':scope > .outline-footer').getByRole('button', { name: 'Mute @willow-anchor', exact: true }).count(), 0);
    assert.equal(await targetCard.locator(':scope > .outline-footer').getByRole('button', { name: 'Mute @willow-anchor', exact: true }).count(), 0);
    await targetReply.locator(':scope > .outline-footer .handle-trigger').click();
    await targetReply.locator('.person-menu').getByRole('button', { name: 'Mute @willow-anchor', exact: true }).waitFor();
    assert.equal(await page.getByRole('button', { name: 'Mute @cedar-harbor', exact: true }).count(), 0);
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal((await styles()).overflow, false);
    await page.screenshot({ path: join(outputDir, 'moderator-controls-mobile.png'), fullPage: true });
    await page.setViewportSize({ width: 1100, height: 850 });
    await page.screenshot({ path: join(outputDir, 'moderator-controls.png'), fullPage: true });
    await targetReply.locator('.person-menu').getByRole('button', { name: 'Close', exact: true }).click();
    await targetReply.getByRole('button', { name: 'Hide', exact: true }).click();
    await targetReply.getByRole('button', { name: 'Cancel', exact: true }).click();
    assert.equal((await aliceClient.comments(targetRow)).length, 2);
    await targetReply.getByRole('button', { name: 'Hide', exact: true }).click();
    await targetReply.getByRole('button', { name: 'Confirm hide', exact: true }).click();
    await targetReply.waitFor({ state: 'detached' });
    assert(!(await aliceClient.comments(targetRow)).some(row => row.comment_id === targetComment.comment_id));
    await targetCard.locator(':scope > .outline-footer .handle-trigger').click();
    await targetCard.locator(':scope > .inline-composer .person-menu').getByRole('button', { name: 'Mute @willow-anchor', exact: true }).click();
    await targetCard.locator(':scope > .inline-composer .person-menu').getByRole('button', { name: 'Confirm mute', exact: true }).click();
    await targetCard.locator('.post-meta').filter({ hasText: '@willow-anchor (muted)' }).waitFor();
    assert.equal((await peerClient.personas()).find(row => row.persona_pk_hash === target.persona_pk_hash).status, 'muted');
    assert.equal(await targetCard.getByRole('button', { name: 'Mute @willow-anchor', exact: true }).count(), 0);
    // Moderator can also unmute a muted non-moderator via their @handle menu and re-mute them.
    await targetCard.locator(':scope > .outline-footer .handle-trigger').click();
    await targetCard.locator(':scope > .inline-composer .person-menu').getByRole('button', { name: 'Unmute @willow-anchor', exact: true }).click();
    await targetCard.locator(':scope > .inline-composer .person-menu').getByRole('button', { name: 'Confirm unmute', exact: true }).click();
    await targetCard.locator('.post-meta').filter({ hasText: '@willow-anchor (muted)' }).waitFor({ state: 'detached' });
    await targetCard.locator('.post-meta').filter({ hasText: 'Hiring · @willow-anchor' }).waitFor();
    assert.equal((await peerClient.personas()).find(row => row.persona_pk_hash === target.persona_pk_hash).status, 'active');
    await targetCard.locator(':scope > .outline-footer .handle-trigger').click();
    await targetCard.locator(':scope > .inline-composer .person-menu').getByRole('button', { name: 'Mute @willow-anchor', exact: true }).click();
    await targetCard.locator(':scope > .inline-composer .person-menu').getByRole('button', { name: 'Confirm mute', exact: true }).click();
    await targetCard.locator('.post-meta').filter({ hasText: '@willow-anchor (muted)' }).waitFor();
    assert.equal((await peerClient.personas()).find(row => row.persona_pk_hash === target.persona_pk_hash).status, 'muted');
    await targetCard.locator(':scope > .outline-footer').getByRole('button', { name: 'Hide', exact: true }).click();
    await targetCard.locator(':scope > .inline-composer').getByRole('button', { name: 'Confirm hide', exact: true }).click();
    await targetCard.waitFor({ state: 'detached' });
    assert(!(await aliceClient.board()).some(row => row.post_id === targetPost.post_id));
    // Active Epoch-2 moderator can also see and use Hide on archived Epoch-1 anonymous posts.
    const archivedAnonCard = page.locator('#board-posts article').filter({ hasText: 'Epoch 1 anonymous archive post' });
    await archivedAnonCard.locator('.post-toggle').click();
    await archivedAnonCard.locator(':scope > .outline-footer').getByRole('button', { name: 'Hide', exact: true }).click();
    await archivedAnonCard.locator(':scope > .inline-composer').getByRole('button', { name: 'Confirm hide', exact: true }).click();
    await archivedAnonCard.waitFor({ state: 'detached' });
    assert(!(await aliceClient.board()).some(row => row.title === 'Epoch 1 anonymous archive post'));
    await page.locator('#tab-polls').click();
    const targetPollCard = page.locator('#poll-list article').filter({ hasText: 'Inline poll moderation' });
    await targetPollCard.getByRole('button', { name: 'Hide poll', exact: true }).click();
    await targetPollCard.getByRole('button', { name: 'Confirm hide', exact: true }).click();
    await targetPollCard.waitFor({ state: 'detached' });
    assert(!(await aliceClient.polls()).some(row => row.poll_id === targetPoll.poll_id));
    await operatorAdmin.adminRevokeModerator(moderator.persona_pk_hash);
    await page.locator('#tab-board').click();
    await page.locator('#persona-bar .mod-tag').waitFor({ state: 'detached' });
    await page.waitForFunction(() => document.querySelectorAll('.mod-control').length === 0);
    assert.equal(await page.locator('.mod-control').count(), 0);
    assert.equal(await page.locator('#persona-bar .mod-tag').count(), 0);
    await assert.rejects(aliceClient.modHide(moderator, { objectType: 'poll', objectId: targetPoll.poll_id }), { status: 403 });
    await assert.rejects(aliceClient.modMutePersona(moderator, target.persona_pk_hash), { status: 403 });
    await peerClient.burnPersona(target);
    console.log('Chromium: grant @cedar-harbor, Mod tags, inline comment/post/poll hides, persona mute, revoke and 403 enforcement passed');

    // Mute through admin API, then retire and rotate the muted persona from the PWA.
    await operatorAdmin.adminMutePersona(moderator.persona_pk_hash);
    await page.locator('#tab-board').click();
    await page.locator('#board-posts .post-meta').filter({ hasText: '@cedar-harbor (muted)' }).first().waitFor();
    assert.equal(await page.locator('#post-attribution').inputValue(), 'anonymous');
    await page.locator('#tab-membership').click();
    assert.equal(await page.locator('#tab-membership').getAttribute('aria-selected'), 'true');
    await page.locator('#persona-bar summary').click();
    await page.locator('#persona-bar input').fill('quiet-foundry');
    await page.getByRole('button', { name: 'Retire and take a new handle', exact: true }).click();
    await page.getByRole('button', { name: /^Retire @/u }).click();
    await page.getByText('Posting as @quiet-foundry', { exact: true }).waitFor({ timeout: 60_000 });
    assert.equal((await aliceClient.myPersona()).handle, 'quiet-foundry');
    assert.equal(await page.locator('#post-attribution').inputValue(), 'persona');
    await page.screenshot({ path: join(outputDir, 'persona-rotation.png'), fullPage: true });

    // A newly unclaimed member lands on Boards when enrolled, and claims/rerolls a handle in Membership.
    const newcomer = await context.newPage();
    newcomer.on('pageerror', error => errors.push(error.message));
    await newcomer.goto(pwaUrl);
    await newcomer.locator('#phrase').fill(carol.phrase);
    await newcomer.locator('#restore button[type=submit]').click();
    await newcomer.waitForFunction(() => document.querySelector('#new-post button[type=submit]').disabled === false);
    assert.equal(await newcomer.locator('#tab-board').getAttribute('aria-selected'), 'true');
    await newcomer.locator('#tab-membership').click();
    await newcomer.getByRole('button', { name: 'Claim handle', exact: true }).waitFor();
    assert.equal(await newcomer.locator('#tab-membership').getAttribute('aria-selected'), 'true');
    const suggestion = await newcomer.locator('#persona-bar input').inputValue();
    await newcomer.getByRole('button', { name: 'Reroll', exact: true }).click();
    assert.notEqual(await newcomer.locator('#persona-bar input').inputValue(), suggestion);
    await newcomer.locator('#persona-bar input').fill('patient-kestrel');
    await newcomer.getByRole('button', { name: 'Claim handle', exact: true }).click();
    await newcomer.getByText('Posting as @patient-kestrel', { exact: true }).waitFor({ timeout: 60_000 });
    await peerClient.respond({ ...owned, own: false }, 'Attributed private response from kestrel');
    await page.locator('#tab-introductions').click();
    await page.locator('#badge-board').waitFor({ state: 'visible' });
    await page.locator('#tab-board').click();
    await page.locator('#lock:enabled').waitFor();
    const kestrelReplyCard = page.locator('#board-responses article').filter({ hasText: 'Attributed private response from kestrel' });
    await kestrelReplyCard.waitFor();
    await kestrelReplyCard.getByText('From @patient-kestrel', { exact: true }).waitFor();
    await kestrelReplyCard.getByText('New', { exact: true }).waitFor();
    assert.equal(await page.locator('#badge-board').isVisible(), false);
    assert.equal(await page.locator('#badge-messages').isVisible(), true);
    await kestrelReplyCard.getByRole('button', { name: 'Open conversation', exact: true }).click();
    await page.locator('#intro-detail').getByText(/Reply to your post · With @patient-kestrel · Term 2/u).waitFor();
    await page.locator('#intro-list button').filter({ hasText: 'With @patient-kestrel' }).waitFor();
    // Pre-reveal encrypted chat inside a post conversation.
    await page.locator('#chat-form textarea').fill('Does Thursday evening work for a quick chat?');
    await page.locator('#chat-form button[type=submit]').click();
    await page.locator('#chat-messages').getByText('Does Thursday evening work for a quick chat?', { exact: true }).waitFor({ timeout: 60_000 });
    // Start a brand-new direct @handle DM from Messages using the searchable @handle picker.
    const kestrelPersona = (await peerClient.personas()).find(item => item.handle === 'patient-kestrel');
    const quietPersona = (await aliceClient.personas()).find(item => item.handle === 'quiet-foundry');
    assert(kestrelPersona && quietPersona);
    await page.locator('#toggle-new-dm').click();
    await page.locator('#dm-peer-search').fill('kestrel');
    assert.equal(await page.locator('#dm-peer-list button').filter({ hasText: '@quiet-foundry' }).count(), 0);
    const kestrelOption = page.locator('#dm-peer-list button').filter({ hasText: '@patient-kestrel' });
    await kestrelOption.waitFor();
    await kestrelOption.click();
    await page.screenshot({ path: join(outputDir, 'messages-new-dm.png'), fullPage: true });
    await page.locator('#new-dm-form textarea').fill('Direct ping from quiet-foundry');
    await page.locator('#new-dm-form button[type=submit]').click();
    await page.locator('#chat-messages').getByText('Direct ping from quiet-foundry', { exact: true }).waitFor({ timeout: 60_000 });
    assert.equal(await page.locator('#new-dm-panel').isVisible(), false);
    // Peer replies while Alice is on Board -> local unread counter lights up on Messages tab, then clears when read.
    await page.locator('#tab-board').click();
    await page.locator('#lock:enabled').waitFor();
    await peerClient.sendDirectMessage(quietPersona, 'Reply from patient-kestrel');
    await page.locator('#refresh-board:enabled').click();
    await page.locator('#badge-messages').waitFor({ state: 'visible' });
    await page.locator('#tab-introductions').click();
    const dmBtn = page.locator('#intro-list button').filter({ hasText: '@patient-kestrel' }).filter({ hasText: 'Direct' });
    await dmBtn.waitFor();
    await dmBtn.click();
    await page.locator('#chat-messages').getByText('Direct ping from quiet-foundry', { exact: true }).waitFor();
    await page.locator('#chat-messages').getByText('Reply from patient-kestrel', { exact: true }).waitFor();
    assert.equal(await dmBtn.locator('.unread-dot').count(), 0);
    const [dmThreadPeer] = await peerClient.directMessages();
    const [dmThreadAlice] = await aliceClient.directMessages();
    assert(dmThreadPeer.intro && dmThreadAlice.intro);
    await peerClient.deposit(dmThreadPeer.intro, 'kestrel@signal.example');
    await aliceClient.deposit(dmThreadAlice.intro, 'foundry@signal.example');
    const dmState = await peerClient.status(dmThreadPeer.intro);
    await peerClient.accept(dmThreadPeer.intro, dmState);
    await aliceClient.accept(dmThreadAlice.intro, dmState);
    await page.locator('#refresh-intro:enabled').click();
    await page.locator('#intro-detail').getByRole('button', { name: 'Show released details', exact: true }).waitFor();
    await page.locator('#intro-detail').getByRole('button', { name: 'Show released details', exact: true }).click();
    await page.locator('#intro-detail .contact-value').getByText('kestrel@signal.example', { exact: true }).waitFor();
    assert.equal(await page.locator('#intro-detail').getByRole('button', { name: 'Copy details', exact: true }).isVisible(), true);
    // Save only the @handle (never real-world contact details) into local encrypted Contacts.
    await page.locator('#intro-detail').getByRole('button', { name: 'Save @patient-kestrel', exact: true }).click();
    await page.locator('#contacts-list').getByText('@patient-kestrel', { exact: true }).waitFor();
    assert.equal((await page.locator('#contacts-list').textContent()).includes('kestrel@signal.example'), false);
    assert.equal(await page.locator('#contacts-list').getByRole('button', { name: 'Message', exact: true }).isEnabled(), true);
    await page.locator('#contacts-count').getByText('1 saved handle', { exact: true }).waitFor();
    // Verify saved handles are encrypted in localStorage and contain zero real-world contact details.
    const vaultRaw = await page.evaluate(() => Object.entries(localStorage).filter(([k]) => k.startsWith('proxeny-vault:')));
    assert(vaultRaw.length >= 1);
    for (const [, value] of vaultRaw) {
      assert(!value.includes('kestrel@signal.example'));
      assert(!value.includes('patient-kestrel'));
    }
    await page.screenshot({ path: join(outputDir, 'messages-desktop.png'), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal((await styles()).overflow, false);
    await page.screenshot({ path: join(outputDir, 'messages-mobile.png'), fullPage: true });
    await page.setViewportSize({ width: 1100, height: 850 });
    // Ignore and restore conversation cleanly.
    await page.locator('#intro-detail').getByRole('button', { name: 'Set aside', exact: true }).click();
    await page.locator('#toggle-ignored').getByText('Show set aside (1)', { exact: true }).waitFor();
    await page.locator('#toggle-ignored').click();
    await page.locator('#intro-list button').filter({ hasText: 'Set aside' }).click();
    await page.locator('#intro-detail').getByRole('button', { name: 'Return to view', exact: true }).click();
    await page.locator('#toggle-ignored').waitFor({ state: 'hidden' });
    await newcomer.locator('#tab-board').click();
    await newcomer.locator('#lock:enabled').waitFor();
    await newcomer.locator('#toggle-compose').click();
    await newcomer.locator('#new-post select[name=category]').selectOption(config.categories[0]);
    await newcomer.locator('#new-post input[name=title]').fill('Persona UI post');
    await newcomer.locator('#new-post textarea').fill('Posted through the member controls.');
    await newcomer.locator('#new-post button[type=submit]').click();
    await newcomer.getByText('Post published.', { exact: true }).waitFor({ timeout: 60_000 });
    assert.equal(await newcomer.locator('#compose-panel').isVisible(), false);
    assert.equal((await peerClient.board()).find(post => post.title === 'Persona UI post').author.handle, 'patient-kestrel');

    const ownCard = newcomer.locator('#board-posts article').filter({ hasText: 'Persona UI post' });
    await ownCard.locator('.post-toggle').click();
    await ownCard.getByRole('button', { name: 'Edit', exact: true }).click();
    const edit = ownCard.locator('.edit-post-form');
    assert.equal(await edit.locator('input[name=title]').inputValue(), 'Persona UI post');
    await edit.locator('input[name=title]').fill('Edited UI post');
    await edit.locator('textarea[name=body]').fill('Changed through the member edit form.');
    await edit.getByRole('button', { name: 'Save changes', exact: true }).click();
    await newcomer.getByText('Post updated.', { exact: true }).waitFor();
    const editedCard = newcomer.locator('#board-posts article').filter({ hasText: 'Edited UI post' });
    assert.match(await editedCard.textContent(), /@patient-kestrel .* · Edited/u);
    const editedPost = (await peerClient.board()).find(post => post.title === 'Edited UI post');
    assert.equal(editedPost.body, 'Changed through the member edit form.');
    assert.equal(editedPost.revision, 1);
    // Another member clicking @patient-kestrel on this attributed post gets the inline private contact composer (DM / private response).
    await page.locator('#tab-board').click();
    await page.locator('#lock:enabled').waitFor();
    const attributedCardOnAlice = page.locator('#board-posts article').filter({ hasText: 'Edited UI post' });
    await attributedCardOnAlice.locator('.post-toggle').click();
    assert.equal(await attributedCardOnAlice.getByRole('button', { name: 'Private reply', exact: true }).count(), 0);
    assert.equal(await attributedCardOnAlice.getByRole('button', { name: 'Message @patient-kestrel', exact: true }).count(), 0);
    await attributedCardOnAlice.locator('.handle-trigger').filter({ hasText: '@patient-kestrel' }).click();
    await attributedCardOnAlice.locator('.private-contact-form select[name=channel]').waitFor();
    await attributedCardOnAlice.locator('.person-menu').getByRole('button', { name: 'Close', exact: true }).click();
    assert.equal(await attributedCardOnAlice.locator('.person-menu').count(), 0);
    await editedCard.getByRole('button', { name: 'Delete', exact: true }).click();
    await editedCard.getByRole('button', { name: 'Confirm delete', exact: true }).click();
    await newcomer.getByText('Deleted.', { exact: true }).waitFor();
    assert.equal(await editedCard.count(), 0);
    assert(!(await peerClient.board()).some(post => post.post_id === editedPost.post_id));

    // Device storage contains only encrypted salt; deleting its cache recovers it through issuance.
    await newcomer.locator('#tab-membership').click();
    await newcomer.locator('#save-passphrase').fill('persona-test-device-passphrase');
    await newcomer.locator('#save button').click();
    await newcomer.getByText('A locked copy of your membership is saved on this device.', { exact: true }).waitFor();
    const cache = await newcomer.evaluate(() => Object.entries(localStorage).filter(([key]) => key.includes(':handle-salt:')));
    assert.equal(cache.length, 1);
    assert(!cache[0][1].includes(handleSalt));
    let issues = 0;
    await newcomer.route('**/api/directory/issue', route => { issues++; return route.continue(); });
    await newcomer.locator('#lock').click();
    assert.equal(await newcomer.locator('#auth-screen').isVisible(), true);
    assert.equal(await newcomer.locator('#persona-card').isVisible(), false);
    await newcomer.reload();
    await newcomer.locator('#unlock-passphrase').fill('persona-test-device-passphrase');
    await newcomer.locator('#unlock button').click();
    await newcomer.waitForFunction(() => document.querySelector('#new-post button[type=submit]').disabled === false);
    assert.equal(await newcomer.locator('#tab-board').getAttribute('aria-selected'), 'true');
    assert.equal(issues, 0);
    await newcomer.locator('#telemetry-handle').getByText('HANDLE @patient-kestrel', { exact: true }).waitFor();
    await newcomer.locator('#lock:enabled').waitFor();
    await newcomer.evaluate(() => {
      for (const key of Object.keys(localStorage)) if (key.includes(':handle-salt:')) localStorage.removeItem(key);
    });
    await newcomer.locator('#lock').click();
    assert.equal(await newcomer.locator('#persona-card').isVisible(), false);
    await newcomer.reload();
    await newcomer.locator('#unlock-passphrase').fill('persona-test-device-passphrase');
    await newcomer.locator('#unlock button').click();
    await newcomer.waitForFunction(() => document.querySelector('#new-post button[type=submit]').disabled === false);
    assert.equal(issues, 1);
    await newcomer.locator('#telemetry-handle').getByText('HANDLE @patient-kestrel', { exact: true }).waitFor();
    await newcomer.locator('#lock:enabled').waitFor();

    // Passkey (WebAuthn PRF) local wrap, 1-tap unlock, and removal with zero server footprint.
    await newcomer.addInitScript(() => {
      const credId = new Uint8Array(16).fill(0x5a);
      const prfKey = new Uint8Array(32).fill(0xa5);
      Object.defineProperty(window, 'PublicKeyCredential', { configurable: true, value: function PublicKeyCredential() {} });
      Object.defineProperty(navigator, 'credentials', {
        configurable: true,
        value: {
          create: async () => ({
            rawId: credId.buffer.slice(0),
            getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: prfKey.buffer.slice(0) } } }),
          }),
          get: async () => ({
            rawId: credId.buffer.slice(0),
            getClientExtensionResults: () => ({ prf: { results: { first: prfKey.buffer.slice(0) } } }),
          }),
        },
      });
    });
    await newcomer.reload();
    await newcomer.locator('#lock:enabled').waitFor();
    await newcomer.locator('#tab-membership').click();
    await newcomer.locator('#save-passkey').waitFor({ state: 'visible' });
    await newcomer.locator('#save-passkey').click();
    await newcomer.getByText(/Passkey saved on this device/u).waitFor();
    await newcomer.locator('#passkey-status').getByText('Passkey saved', { exact: true }).waitFor();
    const passkeyRaw = await newcomer.evaluate(() => Object.entries(localStorage).filter(([k]) => k.startsWith('proxeny-passkey-wrap:')));
    assert.equal(passkeyRaw.length, 1);
    await newcomer.locator('#lock').click();
    await newcomer.locator('#unlock-passkey-btn').waitFor({ state: 'visible' });
    await newcomer.locator('#unlock-passkey-btn').click();
    await newcomer.waitForFunction(() => document.querySelector('#new-post button[type=submit]').disabled === false);
    assert.equal(await newcomer.locator('#tab-board').getAttribute('aria-selected'), 'true');
    await newcomer.locator('#tab-membership').click();
    await newcomer.getByText('Posting as @patient-kestrel', { exact: true }).waitFor();
    await newcomer.locator('#remove-passkey').click();
    await newcomer.locator('#passkey-status').getByText('Not configured', { exact: true }).waitFor();
    await newcomer.evaluate(() => sessionStorage.clear());
    console.log(engine + ': Persona claim/reroll, signed post, anonymous toggle, passkey PRF wrap/unlock, steward mute, permanent burn/rotation and encrypted salt cache recovery passed');
    // Bootstrap the existing member through the CLI; no browser Basic Auth is configured.
    assert.equal(await page.locator('#tab-admin').isVisible(), false);
    assert.equal(await newcomer.locator('#tab-admin').isVisible(), false);
    const ordinaryAdmin = adminClient(config, carol.entropy);
    await assert.rejects(ordinaryAdmin.adminSetup(), { status: 403 });
    bootstrapAdmin(alice);
    await page.locator('#tab-membership').click();
    await page.locator('#renew').click();
    await page.locator('#tab-admin').waitFor({ state: 'visible' });
    await page.locator('#tab-admin').focus();
    await page.keyboard.press('5');
    await page.locator('#admin-epoch').getByText('Term 2 open', { exact: true }).waitFor();
    assert.equal(await page.locator('#admin-deployment').textContent(), config.deploymentId);
    assert(await page.locator('#admin-directory tr').count() >= 3);
    await page.locator('#admin-shares input[type=checkbox]').nth(0).check();
    await page.locator('#admin-shares input[type=checkbox]').nth(1).check();
    await page.locator('#admin-shares input[type=checkbox]').nth(2).check();
    await page.locator('#admin-decrypt:enabled').click();
    await page.getByRole('button', { name: 'Open all name records', exact: true }).click();
    await page.locator('#admin-revealed li').first().waitFor();
    await page.locator('#admin-clear:enabled').click();
    assert.equal(await page.locator('#admin-revealed li').count(), 0);
    assert.equal(await page.locator('#admin-members button').isDisabled(), true);
    await page.locator('#admin-open').click();
    await page.locator('#admin-epoch-confirm').getByText(/^Open Term 3?/u).waitFor();
    await page.locator('#admin-epoch-confirm').getByRole('button', { name: 'Cancel', exact: true }).click();
    const poll = (await aliceClient.polls()).find(item => item.question === 'Choose a workshop format');
    await page.locator('#admin-panel details summary', { hasText: 'Hide by ID' }).click();
    await page.locator('#admin-hide select[name=object_type]').selectOption('poll');
    await page.locator('#admin-hide input[name=object_id]').fill(poll.poll_id);
    await page.locator('#admin-hide button[type=submit]').click();
    await page.getByText('Item hidden.', { exact: true }).waitFor();
    assert(!(await aliceClient.polls()).some(item => item.poll_id === poll.poll_id));
    await page.locator('#admin-mint-invites input[name=count]').fill('6');
    await page.locator('#admin-mint-invites button').click();
    await page.waitForFunction(() => document.querySelectorAll('#admin-qr-cards .qr-card').length === 6);
    assert.equal(await page.locator('#admin-download-invites').isVisible(), true);
    assert.equal(await page.locator('#admin-download-csv').isVisible(), true);
    assert.equal(await page.locator('#admin-clear-invites').isVisible(), true);
    const csvDownloadPromise = page.waitForEvent('download');
    await page.locator('#admin-download-csv').click();
    const csvDownload = await csvDownloadPromise;
    const csvText = readFileSync(await csvDownload.path(), 'utf8');
    const csvLines = csvText.trim().split('\n');
    assert.equal(csvLines[0], 'card_number,code,url,batch_id,expires_at');
    assert.equal(csvLines.length, 7);
    await page.locator('#admin-batches button', { hasText: 'Cancel unused' }).first().waitFor();
    const inviteUrl = await page.locator('#admin-qr-cards small').first().textContent();
    assert.equal(await page.locator('#admin-qr-cards svg').count(), 6);
    await page.emulateMedia({ media: 'print' });
    assert.equal(await page.locator('#admin-mint-invites').isVisible(), false);
    assert.equal(await page.locator('#admin-qr-cards').isVisible(), true);
    assert.equal(await page.locator('#admin-qr-cards button').first().isVisible(), false);
    assert.equal(await page.locator('#member-tabs').isVisible(), false);
    const print = await page.locator('#admin-qr-cards').evaluate(grid => ({
      columns: getComputedStyle(grid).gridTemplateColumns.split(' ').length,
      widths: [...grid.querySelectorAll('.invite-qr')].map(qr => getComputedStyle(qr).width),
      visibleCards: [...grid.children].filter(card => card.getBoundingClientRect().height > 0).length,
    }));
    assert.equal(print.columns, 3);
    assert.equal(print.visibleCards, 6);
    assert(print.widths.every(width => Math.abs(parseFloat(width) - 42 * 96 / 25.4) < 1));
    await page.screenshot({ path: join(outputDir, 'admin-qr-print.png'), fullPage: true });
    if (engine === 'chromium') {
      await page.pdf({ path: join(outputDir, 'qr-print.pdf'), format: 'A4', preferCSSPageSize: true });
    }
    await page.emulateMedia({ media: 'screen' });
    await page.screenshot({ path: join(outputDir, 'admin-desktop.png'), fullPage: true });
    await page.locator('#admin-clear-invites').click();
    assert.equal(await page.locator('#admin-qr-cards .qr-card').count(), 0);

    const bobPhrase = generatePhrase();
    const bobPage = await context.newPage();
    bobPage.on('pageerror', error => errors.push(error.message));
    await bobPage.goto(inviteUrl);
    await bobPage.locator('#onboarding-wizard').waitFor({ state: 'visible' });
    await bobPage.locator('#onboarding-signin-link').click();
    await bobPage.locator('#phrase').fill(bobPhrase);
    await bobPage.locator('#restore button[type=submit]').click();
    await bobPage.getByText('Awaiting the roll · Term 2', { exact: true }).waitFor({ timeout: 60_000 });
    assert.equal(await bobPage.locator('#tab-admin').isVisible(), false);
    await page.locator('#admin-seal').click();
    await page.locator('#lock:enabled').waitFor();
    await bobPage.locator('#renew').click();
    await bobPage.waitForFunction(() => document.querySelector('#new-post button[type=submit]').disabled === false);

    // Admin cannot mute or revoke mod on themselves (even if also a mod), and all person actions live inside @handle menu.
    const adminOwnPost = await aliceClient.postBoard({ category: config.categories[0], title: 'Admin own self-check',
      body: 'Verify admins never see self-mute or self-revoke-mod.', attribution: 'persona' });
    const adminPost = await peerClient.postBoard({ category: config.categories[0], title: 'Admin inline actions',
      body: 'An attributed post for role management.', attribution: 'persona' });
    await page.locator('#tab-board').click();
    const adminOwnCard = page.locator('#board-posts article').filter({ hasText: 'Admin own self-check' });
    await adminOwnCard.locator('.post-toggle').click();
    assert.equal(await adminOwnCard.locator('.handle-trigger').count(), 0);
    assert.equal(await adminOwnCard.getByRole('button', { name: 'Mute @quiet-foundry', exact: true }).count(), 0);
    assert.equal(await adminOwnCard.getByRole('button', { name: 'Appoint moderator', exact: true }).count(), 0);
    assert.equal(await adminOwnCard.getByRole('button', { name: 'Remove moderator', exact: true }).count(), 0);
    await aliceClient.deleteBoard((await aliceClient.board()).find(row => row.post_id === adminOwnPost.post_id));
    const adminCard = page.locator('#board-posts article').filter({ hasText: 'Admin inline actions' });
    await adminCard.locator('.post-toggle').click();
    assert.equal(await adminCard.locator(':scope > .outline-footer').getByRole('button', { name: 'Appoint moderator', exact: true }).count(), 0);
    assert.equal(await adminCard.locator(':scope > .outline-footer').getByRole('button', { name: 'Mute @patient-kestrel', exact: true }).count(), 0);
    await adminCard.locator(':scope > .outline-footer .handle-trigger').click();
    await adminCard.locator('.person-menu').getByRole('button', { name: 'Appoint moderator', exact: true }).click();
    await adminCard.locator('.person-menu').getByRole('button', { name: 'Confirm appointment', exact: true }).click();
    await adminCard.locator('.post-meta').filter({ hasText: '@patient-kestrel · moderator' }).waitFor();
    await adminCard.locator(':scope > .outline-footer .handle-trigger').click();
    await adminCard.locator('.person-menu').getByRole('button', { name: 'Remove moderator', exact: true }).waitFor();
    assert.equal(await adminCard.locator('.person-menu').getByRole('button', { name: 'Mute @patient-kestrel', exact: true }).isVisible(), true);
    assert.equal(await page.locator('#persona-bar .mod-tag').count(), 0);
    // Admin mutes @patient-kestrel from their @handle menu, then unmutes from Admin -> Muted handles.
    await adminCard.locator('.person-menu').getByRole('button', { name: 'Mute @patient-kestrel', exact: true }).click();
    await adminCard.locator('.person-menu').getByRole('button', { name: 'Confirm mute', exact: true }).click();
    await adminCard.locator('.post-meta').filter({ hasText: '@patient-kestrel (muted)' }).waitFor();
    await page.locator('#tab-admin').click();
    await page.locator('#admin-muted').getByText('@patient-kestrel', { exact: true }).waitFor();
    await page.locator('#admin-muted').getByRole('button', { name: 'Unmute', exact: true }).click();
    await page.locator('#admin-mod-confirm').getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.getByText('Handle unmuted.', { exact: true }).waitFor();
    await page.locator('#admin-moderators').getByText('@patient-kestrel', { exact: true }).waitFor();
    await page.locator('#admin-mint-grant input[name=label]').fill('Second admin');
    await page.locator('#admin-mint-grant button').click();
    await page.locator('#admin-promotion-result').waitFor({ state: 'visible' });
    const promotionLink = await page.locator('#admin-promotion-link').inputValue();
    assert.match(promotionLink, /#admin=[0-9a-f]{32}$/u);
    await page.evaluate(() => {
      window.copiedAdminLink = null;
      Object.defineProperty(navigator.clipboard, 'writeText', { configurable: true, value: async text => { window.copiedAdminLink = text; } });
    });
    await page.locator('#admin-copy-link').click();
    await page.waitForFunction(() => window.copiedAdminLink !== null);
    assert.equal(await page.evaluate(() => window.copiedAdminLink), promotionLink);
    await bobPage.locator('#lock').click();
    await bobPage.goto(promotionLink);
    await bobPage.locator('#admin-invite-banner').waitFor({ state: 'visible' });
    assert.equal(new URL(bobPage.url()).hash, '');
    await bobPage.locator('#phrase').fill(bobPhrase);
    await bobPage.locator('#restore button[type=submit]').click();
    await bobPage.locator('#tab-admin').waitFor({ state: 'visible' });
    assert.equal(await bobPage.locator('#admin-invite-banner').isVisible(), false);
    await bobPage.locator('#tab-admin').click();
    await bobPage.locator('#admin-members').getByText(/Second admin/u).waitFor();
    const bobAdminClient = adminClient(config, decodePhrase(bobPhrase));
    const aliceAdmin = adminClient(config, alice.entropy);
    const adminSetup = await bobAdminClient.adminSetup();
    assert.equal(adminSetup.admins.length, 2);
    await page.locator('#tab-board').click();
    await page.locator('#lock:enabled').waitFor();
    await adminCard.getByRole('button', { name: 'Hide', exact: true }).click();
    await adminCard.getByRole('button', { name: 'Confirm hide', exact: true }).click();
    await adminCard.waitFor({ state: 'detached' });
    assert(!(await peerClient.board()).some(post => post.post_id === adminPost.post_id));
    await aliceAdmin.adminRevokeAdmin(adminSetup.admins.find(item => item.label === 'Second admin').pseudonym_id);
    await assert.rejects(aliceAdmin.adminRevokeAdmin(alice.pseudonym_id), { status: 409 });
    await assert.rejects(bobAdminClient.adminSetup(), { status: 403 });
    await bobPage.locator('#tab-membership').click();
    await bobPage.locator('#renew').click();
    await bobPage.locator('#tab-admin').waitFor({ state: 'hidden' });
    await page.locator('#tab-admin').click();
    await page.locator('#lock:enabled').waitFor();
    await page.locator('#admin-members button:disabled').waitFor();
    // Admin can switch community posting policy back to handle_required from Setup & epoch controls.
    assert.equal(await page.locator('#admin-posting-policy').inputValue(), 'allow_anonymous');
    await page.locator('#admin-posting-policy').selectOption('handle_required');
    await page.locator('#admin-policy-form button[type=submit]').click();
    await page.getByText('Posting policy updated.', { exact: true }).waitFor();
    assert.equal(await page.locator('#admin-posting-policy').inputValue(), 'handle_required');
    await page.waitForFunction(() => document.querySelectorAll('#post-attribution option').length === 1);
    await page.locator('#tab-board').click();
    assert.deepEqual(
      await page.locator('#post-attribution option').evaluateAll(options => options.map(opt => opt.value)),
      ['persona'],
    );
    await assert.rejects(
      aliceClient.postBoard({ category: config.categories[0], title: 'Blocked anon post', body: 'Should be rejected.', attribution: 'anonymous' }),
      { status: 403 },
    );

    // First-unlock handle onboarding banner right on 1 Boards under handle_required policy.
    await bobPage.locator('#tab-membership').click();
    await bobPage.locator('#renew').click();
    await bobPage.locator('#tab-board').click();
    await bobPage.locator('#handle-onboarding-banner').waitFor({ state: 'visible' });
    assert.match(await bobPage.locator('#handle-onboarding-banner').textContent(), /Choose your @handle to participate/u);
    assert.equal(await bobPage.locator('#new-post button[type=submit]').isDisabled(), true);
    const bobSuggested = await bobPage.locator('#handle-onboarding-banner input').inputValue();
    await bobPage.locator('#handle-onboarding-banner').getByRole('button', { name: 'Reroll', exact: true }).click();
    assert.notEqual(await bobPage.locator('#handle-onboarding-banner input').inputValue(), bobSuggested);
    await bobPage.locator('#handle-onboarding-banner input').fill('harbor-cedar');
    await bobPage.locator('#handle-onboarding-banner').getByRole('button', { name: 'Claim handle', exact: true }).click();
    await bobPage.locator('#handle-onboarding-banner').waitFor({ state: 'hidden', timeout: 60_000 });
    await bobPage.locator('#telemetry-handle').getByText('HANDLE @harbor-cedar', { exact: true }).waitFor();
    assert.equal(await bobPage.locator('#new-post button[type=submit]').isDisabled(), false);

    // In-PWA admin code redemption (no URL hash navigation needed — solves iOS Home Screen handoff).
    const inAppGrant = await aliceAdmin.adminMintGrant({ label: 'In-PWA admin', expires_in_hours: 48 });
    await bobPage.locator('#tab-membership').click();
    await bobPage.locator('#redeem-code-input').fill(pwaUrl + '#admin=' + inAppGrant.code);
    await bobPage.locator('#redeem-code-form button[type=submit]').click();
    await bobPage.locator('#tab-admin').waitFor({ state: 'visible', timeout: 30_000 });
    const afterInAppSetup = await aliceAdmin.adminSetup();
    await aliceAdmin.adminRevokeAdmin(afterInAppSetup.admins.find(item => item.label === 'In-PWA admin').pseudonym_id);
    await bobPage.locator('#renew').click();
    await bobPage.locator('#tab-admin').waitFor({ state: 'hidden' });

    // Invite-only onboardingMode hides Generate a phrase until a valid invite code is applied.
    const inviteOnlyPage = await context.newPage();
    inviteOnlyPage.on('pageerror', error => errors.push(error.message));
    await inviteOnlyPage.route('**/community.json', async route => {
      const response = await route.fetch();
      const json = await response.json();
      await route.fulfill({ response, body: JSON.stringify({ ...json, onboardingMode: 'invite-only' }) });
    });
    await inviteOnlyPage.goto(pwaUrl);
    await inviteOnlyPage.locator('#invite-only-note').waitFor({ state: 'visible' });
    assert.equal(await inviteOnlyPage.locator('#generate').isVisible(), false);
    await inviteOnlyPage.locator('#redeem-invite-input').fill('ab'.repeat(16));
    await inviteOnlyPage.locator('#redeem-invite-form button[type=submit]').click();
    await inviteOnlyPage.locator('#onboarding-wizard').waitFor({ state: 'visible' });
    await inviteOnlyPage.locator('#onboarding-signin-link').click();
    await inviteOnlyPage.locator('#invite-banner').waitFor({ state: 'visible' });
    assert.equal(await inviteOnlyPage.locator('#copy-invite-code').isVisible(), true);
    assert.equal(await inviteOnlyPage.locator('#invite-only-note').isVisible(), false);
    assert.equal(await inviteOnlyPage.locator('#generate').isVisible(), true);
    await inviteOnlyPage.close();

    await page.locator('#tab-admin').click();
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal((await styles()).overflow, false);
    await page.screenshot({ path: join(outputDir, 'admin-mobile.png'), fullPage: true });
    console.log(engine + ': auth-key Admin tab, invites/QR printing, seal, inline Make mod, promotion link redemption, admin Hide and last-admin protection passed');

    // End-to-end zero-intervention Epoch 3 rollover in the browser:
    // Admin opens Epoch 3 -> Carol auto-enrolls -> Admin seals -> Carol's @patient-kestrel auto-activates
    // and prior-epoch Board posts, Polls, and DM history remain seamlessly intact & writable across epochs.
    await page.setViewportSize({ width: 1100, height: 850 });
    await page.locator('#admin-open').click();
    await page.locator('#admin-epoch-confirm').getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.locator('#admin-epoch').getByText('Term 3 open', { exact: true }).waitFor({ timeout: 60_000 });
    await newcomer.locator('#tab-membership').click();
    await newcomer.locator('#renew').click();
    await newcomer.getByText('Awaiting the roll · Term 3', { exact: true }).waitFor({ timeout: 60_000 });
    await page.locator('#admin-seal').click();
    await page.getByText('Waiting members added to the roll.', { exact: true }).waitFor({ timeout: 60_000 });
    await newcomer.locator('#renew').click();
    await newcomer.getByText('Enrolled · Term 3', { exact: true }).waitFor({ timeout: 60_000 });
    // Existing @patient-kestrel handle activates automatically in Epoch 3 with zero clicks.
    await newcomer.getByText('Posting as @patient-kestrel', { exact: true }).waitFor({ timeout: 60_000 });
    await newcomer.locator('#tab-board').click();
    const rolledEpoch1Card = newcomer.locator('#board-posts article').filter({ hasText: 'Epoch 1 archive ladder loan' });
    await rolledEpoch1Card.waitFor();
    assert.match(await rolledEpoch1Card.locator('.post-meta').textContent(), /Term 1/u);
    const rolledEpoch2Card = newcomer.locator('#board-posts article').filter({ hasText: 'Invited member offering feedback' });
    await rolledEpoch2Card.waitFor();
    assert.match(await rolledEpoch2Card.locator('.post-meta').textContent(), /Term 2/u);
    await newcomer.locator('#tab-polls').click();
    const rolledEpoch1Poll = newcomer.locator('#poll-list article').filter({ hasText: 'Epoch 1 archive meetup day?' });
    await rolledEpoch1Poll.waitFor();
    assert.match(await rolledEpoch1Poll.textContent(), /Term 1 · closed/u);
    assert.equal(await rolledEpoch1Poll.locator('.poll-option button').first().isDisabled(), true);
    await rolledEpoch1Poll.getByRole('button', { name: 'Hide poll', exact: true }).waitFor();
    await newcomer.locator('#tab-introductions').click();
    await newcomer.locator('#lock:enabled').waitFor();
    const rolledDmBtn = newcomer.locator('#intro-list button').filter({ hasText: '@quiet-foundry' }).filter({ hasText: 'Direct' });
    await rolledDmBtn.waitFor();
    await rolledDmBtn.click();
    await newcomer.locator('#chat-messages').getByText('Direct ping from quiet-foundry', { exact: true }).waitFor();
    await newcomer.locator('#chat-messages').getByText('Reply from patient-kestrel', { exact: true }).waitFor();
    // Send a new Epoch 3 DM in the same continuous thread even before @quiet-foundry enters Epoch 3.
    await newcomer.locator('#chat-form textarea').fill('Still rolling smoothly into Epoch 3!');
    await newcomer.locator('#chat-form button[type=submit]').click();
    await newcomer.locator('#chat-messages').getByText('Still rolling smoothly into Epoch 3!', { exact: true }).waitFor({ timeout: 60_000 });
    await newcomer.screenshot({ path: join(outputDir, 'epoch3-rollover-messages.png'), fullPage: true });
    console.log(engine + ': seamless Epoch 3 rollover (auto-handle activation, rolled-over Board/Polls/DMs, cross-epoch DM send) passed');

    // iOS-first 4-step QR business-card onboarding wizard on 390x844 mobile viewport.
    const qrBatch = await aliceAdmin.adminMintInvites({ count: 2, expires_in_hours: 24 });
    const mobileContext = await browser.newContext({
      serviceWorkers: 'block',
      viewport: { width: 390, height: 844 },
      permissions: engine === 'chromium' ? ['clipboard-read', 'clipboard-write'] : [],
    });
    const qrPage = await mobileContext.newPage();
    qrPage.on('pageerror', error => errors.push(error.message));
    const assertMobileNoOverflow = async () => {
      const overflow = await qrPage.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
      assert.equal(overflow, false);
    };
    await qrPage.goto(qrBatch.invites[0].url);
    await qrPage.locator('#onboarding-step-welcome').waitFor({ state: 'visible' });
    assert.equal(await qrPage.locator('#auth-screen').isVisible(), false);
    assert.equal(await qrPage.locator('#member-tabs').isVisible(), false);
    assert.equal(await qrPage.evaluate(() => window.location.hash), '');
    await assertMobileNoOverflow();
    await qrPage.screenshot({ path: join(outputDir, 'qr-onboarding-step1-welcome.png'), fullPage: true });

    await qrPage.locator('#onboarding-accept').click();
    await qrPage.locator('#onboarding-step-backup').waitFor({ state: 'visible' });
    assert.equal(await qrPage.locator('#onboarding-words li').count(), 12);
    assert.equal(await qrPage.locator('#onboarding-backup-continue').isDisabled(), true);
    if (engine === 'chromium') {
      await qrPage.locator('#onboarding-copy-phrase').click();
      await qrPage.locator('#onboarding-copy-phrase').getByText('Copied ✓', { exact: true }).waitFor();
    }
    await assertMobileNoOverflow();
    await qrPage.screenshot({ path: join(outputDir, 'qr-onboarding-step2-backup.png'), fullPage: true });
    await qrPage.locator('#onboarding-saved-check').check();
    assert.equal(await qrPage.locator('#onboarding-backup-continue').isDisabled(), false);

    await qrPage.locator('#onboarding-backup-continue').click();
    await qrPage.locator('#onboarding-step-unlock').waitFor({ state: 'visible' });
    await assertMobileNoOverflow();
    await qrPage.screenshot({ path: join(outputDir, 'qr-onboarding-step3-unlock.png'), fullPage: true });
    if (!(await qrPage.locator('#onboarding-passphrase-details').evaluate(el => el.open))) {
      await qrPage.locator('#onboarding-passphrase-details summary').click();
    }
    await qrPage.locator('#onboarding-passphrase').fill('qr-mobile-passphrase-1');
    await qrPage.locator('#onboarding-passphrase-form button[type=submit]').click();

    await qrPage.locator('#onboarding-step-activating').waitFor({ state: 'visible' });
    await assertMobileNoOverflow();
    await qrPage.screenshot({ path: join(outputDir, 'qr-onboarding-step4a-activating.png'), fullPage: true });

    // Wait briefly for the background claim + blind enrollment before admin seals Epoch 3.
    await qrPage.waitForFunction(() => document.querySelector('#badge')?.textContent?.includes('Awaiting the roll'), { timeout: 30_000 });
    await aliceAdmin.adminSeal(3);
    await qrPage.locator('#onboarding-step-handle').waitFor({ state: 'visible', timeout: 30_000 });
    const suggestedHandle = await qrPage.locator('#onboarding-handle-input').inputValue();
    assert.match(suggestedHandle, /^[a-z]+-[a-z]+$/u);
    await qrPage.locator('#onboarding-reroll-handle').click();
    const rerolledHandle = await qrPage.locator('#onboarding-handle-input').inputValue();
    assert.notEqual(rerolledHandle, suggestedHandle);
    assert.match(rerolledHandle, /^[a-z]+-[a-z]+$/u);
    await qrPage.locator('#onboarding-handle-input').fill('civic-harbor');
    await assertMobileNoOverflow();
    await qrPage.screenshot({ path: join(outputDir, 'qr-onboarding-step4b-handle.png'), fullPage: true });

    await qrPage.locator('#onboarding-claim-handle').click();
    await qrPage.locator('#onboarding-wizard').waitFor({ state: 'hidden', timeout: 30_000 });
    await qrPage.locator('#board-panel').waitFor({ state: 'visible', timeout: 30_000 });
    await qrPage.locator('#telemetry-handle').getByText('HANDLE @civic-harbor', { exact: true }).waitFor();
    await assertMobileNoOverflow();
    await qrPage.screenshot({ path: join(outputDir, 'qr-onboarding-landed-board.png'), fullPage: true });

    // Reload after lock confirms quick device-passphrase unlock drops directly back onto 1 Boards.
    await qrPage.locator('#lock:enabled').waitFor();
    await qrPage.locator('#lock').click();
    await qrPage.locator('#auth-screen').waitFor({ state: 'visible' });
    await qrPage.reload();
    await qrPage.locator('#unlock-passphrase').fill('qr-mobile-passphrase-1');
    await qrPage.locator('#unlock button[type=submit]').click();
    await qrPage.locator('#board-panel').waitFor({ state: 'visible', timeout: 30_000 });
    await qrPage.locator('#telemetry-handle').getByText('HANDLE @civic-harbor', { exact: true }).waitFor();
    await qrPage.close();

    // Hung passkey prompt (e.g. iOS Chrome password store cancelled) followed by Skip must NEVER freeze seal polling.
    const stalledContext = await browser.newContext({
      serviceWorkers: 'block',
      viewport: { width: 390, height: 844 },
    });
    const stalledPage = await stalledContext.newPage();
    stalledPage.on('pageerror', error => errors.push(error.message));
    await stalledPage.addInitScript(() => {
      Object.defineProperty(window, 'PublicKeyCredential', { configurable: true, value: function PublicKeyCredential() {} });
      Object.defineProperty(navigator, 'credentials', {
        configurable: true,
        value: {
          create: () => new Promise(() => {}),
          get: () => new Promise(() => {}),
        },
      });
    });
    await stalledPage.goto(qrBatch.invites[1].url);
    await stalledPage.locator('#onboarding-accept').click();
    await stalledPage.locator('#onboarding-saved-check').check();
    await stalledPage.locator('#onboarding-backup-continue').click();
    await stalledPage.locator('#onboarding-step-unlock').waitFor({ state: 'visible' });
    await stalledPage.locator('#onboarding-enable-passkey').click();
    await stalledPage.locator('#onboarding-skip-unlock').click();
    await stalledPage.locator('#onboarding-step-activating').waitFor({ state: 'visible' });
    await stalledPage.waitForFunction(() => document.querySelector('#badge')?.textContent?.includes('Awaiting the roll'), { timeout: 30_000 });
    await aliceAdmin.adminSeal(3);
    await stalledPage.locator('#onboarding-step-handle').waitFor({ state: 'visible', timeout: 30_000 });
    await stalledPage.locator('#onboarding-claim-handle').click();
    await stalledPage.locator('#board-panel').waitFor({ state: 'visible', timeout: 30_000 });
    await stalledPage.locator('#lock:enabled').waitFor();
    await stalledPage.close();
    await stalledContext.close();

    // Cancelled passkey rejection surfaces a clear message and opens the passphrase fallback.
    const cancelBatch = await aliceAdmin.adminMintInvites({ count: 1, expires_in_hours: 24 });
    const cancelContext = await browser.newContext({
      serviceWorkers: 'block',
      viewport: { width: 390, height: 844 },
    });
    const cancelPage = await cancelContext.newPage();
    cancelPage.on('pageerror', error => errors.push(error.message));
    await cancelPage.addInitScript(() => {
      Object.defineProperty(window, 'PublicKeyCredential', { configurable: true, value: function PublicKeyCredential() {} });
      Object.defineProperty(navigator, 'credentials', {
        configurable: true,
        value: {
          create: async () => {
            throw Object.assign(new Error('The operation either timed out or was not allowed.'), { name: 'NotAllowedError' });
          },
          get: async () => {
            throw Object.assign(new Error('The operation either timed out or was not allowed.'), { name: 'NotAllowedError' });
          },
        },
      });
    });
    await cancelPage.goto(cancelBatch.invites[0].url);
    await cancelPage.locator('#onboarding-accept').click();
    await cancelPage.locator('#onboarding-saved-check').check();
    await cancelPage.locator('#onboarding-backup-continue').click();
    await cancelPage.locator('#onboarding-enable-passkey').click();
    await cancelPage.locator('#onboarding-passkey-error').waitFor({ state: 'visible' });
    assert.match(await cancelPage.locator('#onboarding-passkey-error').textContent(), /cancelled/iu);
    assert.equal(await cancelPage.locator('#onboarding-passphrase-details').evaluate(el => el.open), true);
    await cancelPage.close();
    await cancelContext.close();

    // Terminal bad invite code displays an error inside the wizard instead of hanging.
    const badInvitePage = await mobileContext.newPage();
    badInvitePage.on('pageerror', error => errors.push(error.message));
    await badInvitePage.goto(pwaUrl + '#invite=' + '00'.repeat(16));
    await badInvitePage.locator('#onboarding-accept').click();
    await badInvitePage.locator('#onboarding-saved-check').check();
    await badInvitePage.locator('#onboarding-backup-continue').click();
    await badInvitePage.locator('#onboarding-error').waitFor({ state: 'visible', timeout: 30_000 });
    await badInvitePage.locator('#onboarding-error-exit').click();
    await badInvitePage.locator('#auth-screen').waitFor({ state: 'visible' });
    await badInvitePage.close();
    await mobileContext.close();
    console.log(engine + ': mobile 390x844 QR business-card 4-step onboarding wizard, CSV card export, and invalid-invite guard passed');

    // Jobs & Blind Talent Pool module: hidden by default, end-to-end anonymous talent discovery -> pitch -> structured reveal when enabled.
    assert.equal(await page.locator('#tab-jobs').count() === 0 || !(await page.locator('#tab-jobs').isVisible()), true);
    const jobsBatch = await aliceAdmin.adminMintInvites({ count: 2, expires_in_hours: 24 });
    const createJobsContext = async viewport => {
      const ctx = await browser.newContext({ serviceWorkers: 'block', viewport });
      await ctx.route('**/community.json', async route => {
        const response = await route.fetch();
        const json = await response.json();
        await route.fulfill({
          response,
          body: JSON.stringify({ ...json, features: { jobs: true } }),
        });
      });
      return ctx;
    };
    const candidatePhrase = generatePhrase();
    const candidateCtx = await createJobsContext({ width: 390, height: 844 });
    const candidatePage = await candidateCtx.newPage();
    candidatePage.on('pageerror', error => errors.push(error.message));
    await candidatePage.goto(jobsBatch.invites[0].url);
    await candidatePage.locator('#onboarding-signin-link').click();
    await candidatePage.locator('#phrase').fill(candidatePhrase);
    await candidatePage.locator('#restore button[type=submit]').click();
    await candidatePage.getByText('Awaiting the roll · Term 3', { exact: true }).waitFor({ timeout: 60_000 });

    const recruiterPhrase = generatePhrase();
    const recruiterCtx = await createJobsContext({ width: 1100, height: 850 });
    const recruiterPage = await recruiterCtx.newPage();
    recruiterPage.on('pageerror', error => errors.push(error.message));
    await recruiterPage.goto(jobsBatch.invites[1].url);
    await recruiterPage.locator('#onboarding-signin-link').click();
    await recruiterPage.locator('#phrase').fill(recruiterPhrase);
    await recruiterPage.locator('#restore button[type=submit]').click();
    await recruiterPage.getByText('Awaiting the roll · Term 3', { exact: true }).waitFor({ timeout: 60_000 });

    await aliceAdmin.adminSeal(3);
    await candidatePage.locator('#renew').click();
    await candidatePage.getByText('Enrolled · Term 3', { exact: true }).waitFor({ timeout: 60_000 });
    await candidatePage.locator('#tab-board').click();
    await candidatePage.locator('#handle-onboarding-banner input').fill('signal-wren');
    await candidatePage.locator('#handle-onboarding-banner').getByRole('button', { name: 'Claim handle', exact: true }).click();
    await candidatePage.locator('#handle-onboarding-banner').waitFor({ state: 'hidden', timeout: 60_000 });

    await recruiterPage.locator('#renew').click();
    await recruiterPage.getByText('Enrolled · Term 3', { exact: true }).waitFor({ timeout: 60_000 });
    await recruiterPage.locator('#tab-board').click();
    await recruiterPage.locator('#handle-onboarding-banner input').fill('iron-beacon');
    await recruiterPage.locator('#handle-onboarding-banner').getByRole('button', { name: 'Claim handle', exact: true }).click();
    await recruiterPage.locator('#handle-onboarding-banner').waitFor({ state: 'hidden', timeout: 60_000 });

    // Candidate publishes an anonymous (or handle-bound per policy) Talent Card on Jobs tab.
    await candidatePage.locator('#tab-jobs').click();
    await candidatePage.locator('#toggle-talent-compose').click();
    await candidatePage.locator('#talent-compose-panel input[name=title]').fill('Senior Campaign Data Director');
    await candidatePage.locator('#talent-compose-panel select[name=track]').selectOption('Data & Tech');
    await candidatePage.locator('#talent-compose-panel input[name=location]').fill('Remote (US)');
    await candidatePage.locator('#talent-compose-panel input[name=skills]').fill('python, polling, sql');
    await candidatePage.locator('#talent-compose-panel textarea[name=body]').fill('Led 20-person voter analytics pipeline.');
    await candidatePage.locator('#talent-compose-panel button[type=submit]').click();
    await candidatePage.locator('#jobs-list article').filter({ hasText: 'Senior Campaign Data Director' }).waitFor({ timeout: 60_000 });
    assert.equal(await candidatePage.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1), false);
    await candidatePage.screenshot({ path: join(outputDir, 'jobs-mobile.png'), fullPage: true });

    // Confirm Talent Card does NOT clutter regular 1 Boards.
    await candidatePage.locator('#tab-board').click();
    assert.equal(await candidatePage.locator('#board-posts article').filter({ hasText: 'Senior Campaign Data Director' }).count(), 0);
    await candidatePage.locator('#tab-jobs').click();

    // Recruiter filters locally and sends a blind pitch.
    await recruiterPage.locator('#tab-jobs').click();
    await recruiterPage.locator('#jobs-list article').filter({ hasText: 'Senior Campaign Data Director' }).waitFor({ timeout: 60_000 });
    await recruiterPage.locator('#jobs-filter-track').selectOption('Legal');
    assert.equal(await recruiterPage.locator('#jobs-list article').filter({ hasText: 'Senior Campaign Data Director' }).count(), 0);
    await recruiterPage.locator('#jobs-filter-track').selectOption('Data & Tech');
    await recruiterPage.locator('#jobs-search').fill('polling');
    const recruiterCard = recruiterPage.locator('#jobs-list article').filter({ hasText: 'Senior Campaign Data Director' });
    await recruiterCard.waitFor();
    await recruiterPage.screenshot({ path: join(outputDir, 'jobs-desktop.png'), fullPage: true });
    await recruiterCard.getByRole('button', { name: 'Reach out privately', exact: true }).click();
    await recruiterCard.locator('.inline-composer textarea').fill('Confidential VP Data role for Nov cycle.');
    await recruiterCard.locator('.inline-composer button[type=submit]').click();
    await recruiterCard.locator('.inline-composer form').waitFor({ state: 'detached', timeout: 60_000 });
    await recruiterPage.locator('#community-status').getByText(/Private reply sent/u).waitFor({ timeout: 60_000 });
    await recruiterCard.getByText('Private reply sent', { exact: true }).waitFor();
    await recruiterCard.getByRole('button', { name: 'Open in Messages', exact: true }).waitFor();
    assert.equal(await recruiterCard.getByRole('button', { name: 'Reach out privately', exact: true }).count(), 0);

    // Candidate opens pitch from Jobs and exchanges structured Name + Contact + Resume reveal packet.
    await candidatePage.locator('#refresh-jobs').click();
    const pitchItem = candidatePage.locator('#jobs-responses article').filter({ hasText: 'Senior Campaign Data Director' });
    await pitchItem.waitFor({ timeout: 60_000 });
    await pitchItem.getByRole('button', { name: 'Open conversation', exact: true }).click();
    await candidatePage.locator('#introductions-panel').waitFor({ state: 'visible' });
    await candidatePage.locator('#intro-reveal-section input[name=name]').fill('Jordan Smith · Data Lead');
    await candidatePage.locator('#intro-reveal-section textarea[name=contact]').fill('@jordansmith on Signal');
    await candidatePage.locator('#intro-reveal-section textarea[name=resume]').fill('Former national analytics director; Python & Bayesian MRP.');
    await candidatePage.locator('#intro-reveal-section button[type=submit]').click();
    await candidatePage.getByText('Your details are sealed.', { exact: true }).waitFor({ timeout: 60_000 });

    await recruiterPage.locator('#tab-introductions').click();
    await recruiterPage.locator('#intro-reveal-section input[name=name]').fill('Taylor Reed · Chief of Staff');
    await recruiterPage.locator('#intro-reveal-section textarea[name=contact]').fill('taylor@campaign.example');
    await recruiterPage.locator('#intro-reveal-section textarea[name=resume]').fill('Hiring for Civic Analytics Action Fund.');
    await recruiterPage.locator('#intro-reveal-section button[type=submit]').click();
    await recruiterPage.getByText('Your details are sealed.', { exact: true }).waitFor({ timeout: 60_000 });
    await recruiterPage.getByRole('button', { name: 'Agree to release…', exact: true }).click();
    await recruiterPage.getByRole('button', { name: 'Agree and release my details', exact: true }).click();
    await recruiterPage.getByText('Acceptance recorded.', { exact: true }).waitFor({ timeout: 60_000 });

    await candidatePage.locator('#intro-list button').first().click();
    await candidatePage.getByRole('button', { name: 'Agree to release…', exact: true }).click();
    await candidatePage.getByRole('button', { name: 'Agree and release my details', exact: true }).click();
    await candidatePage.getByRole('button', { name: 'Show released details', exact: true }).click();
    await candidatePage.locator('.reveal-packet').getByText('Taylor Reed · Chief of Staff', { exact: true }).waitFor();
    await candidatePage.locator('.reveal-packet').getByText('taylor@campaign.example', { exact: true }).waitFor();

    await recruiterPage.getByRole('button', { name: 'Show released details', exact: true }).click();
    await recruiterPage.locator('.reveal-packet').getByText('Jordan Smith · Data Lead', { exact: true }).waitFor();
    await recruiterPage.locator('.reveal-packet').getByText(/Bayesian MRP/u).waitFor();

    // Candidate pauses profile in 1 click and verifies visibility toggle; Recruiter posts Role and marks filled.
    await candidatePage.locator('#tab-jobs').click();
    const ownTalent = candidatePage.locator('#jobs-list article').filter({ hasText: 'Senior Campaign Data Director' });
    await ownTalent.getByRole('button', { name: 'Pause profile', exact: true }).click();
    await candidatePage.getByText('Status updated.', { exact: true }).waitFor({ timeout: 60_000 });
    assert.equal(await candidatePage.locator('#jobs-list article').filter({ hasText: 'Senior Campaign Data Director' }).count(), 0);
    await candidatePage.locator('#jobs-show-closed').check();
    await candidatePage.locator('#jobs-list article').filter({ hasText: 'Senior Campaign Data Director' }).getByText('Paused', { exact: true }).waitFor();

    await recruiterPage.locator('#tab-jobs').click();
    await recruiterPage.locator('#jobs-search').fill('');
    await recruiterPage.locator('#jobs-filter-track').selectOption('');
    await recruiterPage.locator('#toggle-role-compose').click();
    await recruiterPage.locator('#role-compose-panel input[name=title]').fill('General Counsel');
    await recruiterPage.locator('#role-compose-panel select[name=track]').selectOption('Legal');
    await recruiterPage.locator('#role-compose-panel input[name=compensation]').fill('$160k–$185k');
    await recruiterPage.locator('#role-compose-panel input[name=location]').fill('Washington, DC');
    await recruiterPage.locator('#role-compose-panel input[name=skills]').fill('fec compliance, nonprofit law');
    await recruiterPage.locator('#role-compose-panel textarea[name=body]').fill('Advise 501(c)(4) coalition.');
    await recruiterPage.locator('#role-compose-panel button[type=submit]').click();
    const ownRole = recruiterPage.locator('#jobs-list article').filter({ hasText: 'General Counsel' });
    await ownRole.waitFor({ timeout: 60_000 });
    await ownRole.getByRole('button', { name: 'Mark filled', exact: true }).click();
    await recruiterPage.getByText('Status updated.', { exact: true }).waitFor({ timeout: 60_000 });
    assert.equal(await recruiterPage.locator('#jobs-list article').filter({ hasText: 'General Counsel' }).count(), 0);

    // Recruiter deletes a single message in Messages, then deletes the conversation cleanly (not ignored).
    await recruiterPage.locator('#tab-introductions').click();
    await recruiterPage.locator('#chat-form textarea').fill('Can we schedule Thursday morning?');
    await recruiterPage.locator('#chat-form button[type=submit]').click();
    const sentBubble = recruiterPage.locator('#chat-messages .chat-bubble').filter({ hasText: 'Can we schedule Thursday morning?' });
    await sentBubble.waitFor({ timeout: 60_000 });
    await sentBubble.getByRole('button', { name: 'Delete message', exact: true }).click();
    await sentBubble.getByRole('button', { name: 'Confirm delete', exact: true }).click();
    await recruiterPage.getByText('Deleted.', { exact: true }).waitFor({ timeout: 60_000 });
    assert.equal(await recruiterPage.locator('#chat-messages .chat-bubble').filter({ hasText: 'Can we schedule Thursday morning?' }).count(), 0);

    await recruiterPage.locator('#intro-detail .chat-header').getByRole('button', { name: 'Delete', exact: true }).click();
    await recruiterPage.locator('.chat-header-confirm').getByRole('button', { name: 'Confirm delete', exact: true }).click();
    await recruiterPage.getByText('Deleted.', { exact: true }).waitFor({ timeout: 60_000 });
    assert.equal(await recruiterPage.locator('#intro-list li').count(), 0);
    await recruiterPage.locator('#refresh-intro').click();
    assert.equal(await recruiterPage.locator('#intro-list li').count(), 0);
    assert.equal(await recruiterPage.locator('#toggle-ignored').isVisible(), false);

    // Candidate deletes the received pitch from Jobs & verifies it vanishes from Messages too.
    const candidatePitchCard = candidatePage.locator('#jobs-responses article').filter({ hasText: 'Senior Campaign Data Director' });
    await candidatePitchCard.waitFor();
    await candidatePitchCard.getByRole('button', { name: 'Delete', exact: true }).click();
    await candidatePitchCard.getByRole('button', { name: 'Confirm delete', exact: true }).click();
    await candidatePage.getByText('Deleted.', { exact: true }).waitFor({ timeout: 60_000 });
    assert.equal(await candidatePage.locator('#jobs-responses article').filter({ hasText: 'Senior Campaign Data Director' }).count(), 0);
    await candidatePage.locator('#tab-introductions').click();
    await candidatePage.locator('#refresh-intro').click();
    assert.equal(await candidatePage.locator('#intro-list li').count(), 0);

    await candidatePage.close();
    await candidateCtx.close();
    await recruiterPage.close();
    await recruiterCtx.close();
    console.log(engine + ': Jobs & Blind Talent Pool (talent filter, blind pitch, structured reveal packet, pause/filled) passed');

    assert.deepEqual(errors, []);
    console.log(engine + ': local moderation decryption, Hide and Hide by ID, clean three-column QR print layout passed');
  } finally { await browser.close(); }
}

async function waitUntil(predicate) {
  const deadline = Date.now() + 10_000;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error('Browser request observation timed out');
    await new Promise(resolve => setTimeout(resolve, 20));
  }
}
