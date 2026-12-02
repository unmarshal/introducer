import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { generatePhrase } from '../sdk/crypto.mjs';

// Optional: point PROXENY_PLAYWRIGHT_MODULE at an existing Playwright installation.
// No browser automation dependency is added to the SDK or production bundles.
export async function browserChecks({ pwaUrl, stewardUrl, config, branding, alice, carol, aliceClient, peerClient, outputDir }) {
  const { chromium } = await import(process.env.PROXENY_PLAYWRIGHT_MODULE);
  const browser = await chromium.launch({ headless: true, executablePath: process.env.PROXENY_CHROMIUM_BIN });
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
    assert.equal(await page.title(), 'Sample community · Proxeny');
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
    await page.getByText('Awaiting onboarding', { exact: true }).waitFor();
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
    await page.locator('#pin-note').getByText('Verified checkpoints are pinned on this device.', { exact: true }).waitFor();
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
    await page.waitForFunction(() => document.querySelectorAll('#intro-list button').length === 2);
    await page.locator('#intro-detail h3').waitFor();
    const secondIntro = page.locator('#intro-list button').filter({ hasText: 'Second private preview' });
    await secondIntro.click();
    await page.locator('#intro-detail h3').getByText('Second exchange', { exact: true }).waitFor();
    assert.equal(await secondIntro.getAttribute('aria-pressed'), 'true');
    assert.match(await page.locator('#intro-detail').textContent(), /Your deposit/u);
    await page.locator('#intro-list button').filter({ hasText: 'First private preview' }).click();
    await page.locator('#intro-detail h3').getByText(owned.title, { exact: true }).waitFor();
    await page.locator('#tab-membership').click();
    await page.getByText('Posting as @cedar-harbor', { exact: true }).waitFor();
    await page.locator('#tab-board').click();
    assert.equal(await page.locator('#post-attribution').inputValue(), 'persona');
    await page.locator('#post-attribution').selectOption('anonymous');
    assert.equal(await page.locator('#post-attribution').inputValue(), 'anonymous');
    const peerPost = (await aliceClient.board()).find(post => !post.own);
    const card = page.locator('#board-posts article').filter({ hasText: peerPost.title });
    await card.waitFor();
    assert.equal(await card.getByRole('button', { name: 'Open introduction' }).count(), 0);
    assert.equal(await card.locator('.post-toggle').getAttribute('aria-expanded'), 'false');
    await card.locator('.post-toggle').click();
    await page.getByText('No replies yet.', { exact: true }).waitFor();
    await card.getByRole('button', { name: 'Private response', exact: true }).click();
    await card.locator('textarea').fill('A private outgoing response');
    await card.getByRole('button', { name: 'Send encrypted response' }).click();
    await card.getByRole('button', { name: 'Open introduction' }).waitFor({ timeout: 60_000 });
    assert.match(await page.locator('#community-status').textContent(), /Response sent/u);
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
    assert.match(await editedReply.textContent(), /Anonymous · Edited/u);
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
    await card.getByRole('button', { name: 'Open introduction' }).click();
    await page.waitForFunction(() => document.querySelectorAll('#intro-list button').length === 3);
    await page.locator('#intro-detail h3').getByText(peerPost.title, { exact: true }).waitFor();
    const saved = await page.evaluate(() => Object.entries(sessionStorage).filter(([key]) => key.startsWith('proxeny-responses:')));
    assert.equal(saved.length, 1);
    assert.deepEqual(JSON.parse(saved[0][1]), [peerPost.post_id]);
    assert(!saved[0][0].includes(alice.auth_pubkey));
    await page.screenshot({ path: join(outputDir, 'introductions.png'), fullPage: true });
    await page.reload();
    await page.waitForFunction(() => document.querySelector('#new-post button[type=submit]').disabled === false);
    assert.equal(await page.locator('#tab-introductions').getAttribute('aria-selected'), 'true');
    await page.waitForFunction(() => document.querySelectorAll('#intro-list button').length === 3);
    await page.locator('#intro-detail h3').waitFor();
    await page.locator('#intro-list button').filter({ hasText: 'Responder' }).click();
    await page.locator('#intro-detail h3').getByText(peerPost.title, { exact: true }).waitFor();
    console.log('Chromium: multiple incoming/outgoing introductions, switching, response gating and reload persistence passed');

    await aliceClient.createPoll('Choose a workshop format', ['Pair review', 'Group review']);
    const steward = await context.newPage();
    steward.on('pageerror', error => errors.push(error.message));
    await steward.goto(stewardUrl);
    await steward.locator('#load-content:enabled').waitFor();
    await steward.locator('#load-content').click();
    await steward.getByText('Choose a workshop format', { exact: true }).waitFor();
    const moderationReply = steward.locator('#moderation-content article').filter({ hasText: 'Edited nested reply from the outline' });
    await moderationReply.getByText('Comment · Anonymous', { exact: true }).waitFor();
    await moderationReply.getByRole('button', { name: 'Hide', exact: true }).click();
    await moderationReply.waitFor({ state: 'detached' });
    assert.deepEqual(await aliceClient.comments(peerPost), []);
    await page.locator('#tab-board').click();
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
    await page.keyboard.press('4');
    assert.equal(await page.locator('#tab-polls').getAttribute('aria-selected'), 'true');
    await page.keyboard.press('2');
    assert.equal(await page.locator('#tab-board').getAttribute('aria-selected'), 'true');
    console.log('Chromium: collapsible outline, nested replies, edits, deleted-parent stub, Vim hotkeys, moderation and mobile layout passed');
    const moderationPost = steward.locator('#moderation-content article').filter({ hasText: 'Second exchange' });
    await moderationPost.waitFor();
    await steward.screenshot({ path: join(outputDir, 'moderation.png'), fullPage: true });
    await moderationPost.getByRole('button', { name: 'Hide', exact: true }).click();
    await moderationPost.waitFor({ state: 'detached' });
    assert(!(await aliceClient.board()).some(post => post.title === 'Second exchange'));
    const poll = (await aliceClient.polls()).find(item => item.question === 'Choose a workshop format');
    await steward.locator('#moderation-section summary').click();
    await steward.locator('#hide-content select').selectOption('poll');
    await steward.locator('#hide-content input').fill(poll.poll_id);
    await steward.locator('#hide-content button').click();
    await steward.getByText('Choose a workshop format', { exact: true }).waitFor({ state: 'detached' });
    assert(!(await aliceClient.polls()).some(item => item.poll_id === poll.poll_id));
    await steward.locator('#invite-count').fill('6');
    await steward.locator('#mint-invites button').click();
    await steward.waitForFunction(() => document.querySelectorAll('.qr-card').length === 6);
    await steward.emulateMedia({ media: 'print' });
    assert.equal(await steward.locator('#moderation-section').isVisible(), false);
    assert.equal(await steward.locator('header').isVisible(), false);
    const print = await steward.locator('#qr-cards').evaluate(grid => ({
      columns: getComputedStyle(grid).gridTemplateColumns.split(' ').length,
      widths: [...grid.querySelectorAll('.invite-qr')].map(qr => getComputedStyle(qr).width),
      visibleCards: [...grid.children].filter(card => card.getBoundingClientRect().height > 0).length,
    }));
    assert.equal(print.columns, 3);
    assert.equal(print.visibleCards, 6);
    assert(print.widths.every(width => Math.abs(parseFloat(width) - 42 * 96 / 25.4) < 1));
    await steward.screenshot({ path: join(outputDir, 'qr-print.png'), fullPage: true });
    await steward.pdf({ path: join(outputDir, 'qr-print.pdf'), format: 'A4', preferCSSPageSize: true });
    await steward.emulateMedia({ media: 'screen' });
    // Mute through the console, then retire and rotate the muted persona from the PWA.
    const personaCard = steward.locator('#moderation-content article').filter({ hasText: owned.title });
    await personaCard.getByRole('button', { name: 'Mute persona', exact: true }).click();
    await steward.getByText('@cedar-harbor muted.', { exact: true }).waitFor();
    await page.locator('#tab-board').click();
    await page.locator('#board-posts .post-meta').filter({ hasText: '@cedar-harbor (muted)' }).first().waitFor();
    assert.equal(await page.locator('#post-attribution').inputValue(), 'anonymous');
    await page.locator('#manage-handle').click();
    assert.equal(await page.locator('#tab-membership').getAttribute('aria-selected'), 'true');
    await page.locator('#persona-bar summary').click();
    await page.locator('#persona-bar input').fill('quiet-foundry');
    await page.getByRole('button', { name: 'Burn and claim new handle', exact: true }).click();
    await page.getByText('Posting as @quiet-foundry', { exact: true }).waitFor({ timeout: 60_000 });
    assert.equal((await aliceClient.myPersona()).handle, 'quiet-foundry');
    assert.equal(await page.locator('#post-attribution').inputValue(), 'persona');
    await page.screenshot({ path: join(outputDir, 'persona-rotation.png'), fullPage: true });

    // A newly unclaimed member gets an editable rolled suggestion and a working reroll.
    const newcomer = await context.newPage();
    newcomer.on('pageerror', error => errors.push(error.message));
    await newcomer.goto(pwaUrl);
    await newcomer.locator('#phrase').fill(carol.phrase);
    await newcomer.locator('#restore button[type=submit]').click();
    await newcomer.waitForFunction(() => document.querySelector('#new-post button[type=submit]').disabled === false);
    await newcomer.getByRole('button', { name: 'Claim handle', exact: true }).waitFor();
    assert.equal(await newcomer.locator('#tab-membership').getAttribute('aria-selected'), 'true');
    const suggestion = await newcomer.locator('#persona-bar input').inputValue();
    await newcomer.getByRole('button', { name: 'Reroll', exact: true }).click();
    assert.notEqual(await newcomer.locator('#persona-bar input').inputValue(), suggestion);
    await newcomer.locator('#persona-bar input').fill('patient-kestrel');
    await newcomer.getByRole('button', { name: 'Claim handle', exact: true }).click();
    await newcomer.getByText('Posting as @patient-kestrel', { exact: true }).waitFor({ timeout: 60_000 });
    await newcomer.locator('#tab-board').click();
    await newcomer.locator('#new-post select[name=category]').selectOption(config.categories[0]);
    await newcomer.locator('#new-post input[name=title]').fill('Persona UI post');
    await newcomer.locator('#new-post textarea').fill('Posted through the member controls.');
    await newcomer.locator('#new-post button[type=submit]').click();
    await newcomer.getByText('Post published.', { exact: true }).waitFor({ timeout: 60_000 });
    assert.equal((await peerClient.board()).find(post => post.title === 'Persona UI post').author.handle, 'patient-kestrel');

    const ownCard = newcomer.locator('#board-posts article').filter({ hasText: 'Persona UI post' });
    await ownCard.locator('.post-toggle').click();
    await ownCard.getByText('Edit post', { exact: true }).click();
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
    await editedCard.getByText('Delete post', { exact: true }).click();
    await editedCard.getByRole('button', { name: 'Confirm delete', exact: true }).click();
    await newcomer.getByText('Deleted.', { exact: true }).waitFor();
    assert.equal(await editedCard.count(), 0);
    assert(!(await peerClient.board()).some(post => post.post_id === editedPost.post_id));

    // Device storage contains only encrypted salt; deleting its cache recovers it through issuance.
    await newcomer.locator('#tab-membership').click();
    await newcomer.locator('#save-passphrase').fill('persona-test-device-passphrase');
    await newcomer.locator('#save button').click();
    await newcomer.getByText('Encrypted membership saved on this device.', { exact: true }).waitFor();
    const cache = await newcomer.evaluate(() => Object.entries(localStorage).filter(([key]) => key.includes(':handle-salt:')));
    assert.equal(cache.length, 1);
    const contentResponse = await fetch(stewardUrl + '/api/stewards/content');
    const salt = (await contentResponse.json()).handle_salt;
    assert(!cache[0][1].includes(salt));
    let issues = 0;
    await newcomer.route('**/api/directory/issue', route => { issues++; return route.continue(); });
    await newcomer.locator('#lock').click();
    assert.equal(await newcomer.locator('#persona-card').isVisible(), false);
    await newcomer.reload();
    await newcomer.locator('#unlock-passphrase').fill('persona-test-device-passphrase');
    await newcomer.locator('#unlock button').click();
    await newcomer.waitForFunction(() => document.querySelector('#new-post button[type=submit]').disabled === false);
    assert.equal(issues, 0);
    await newcomer.getByText('Posting as @patient-kestrel', { exact: true }).waitFor();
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
    await newcomer.getByText('Posting as @patient-kestrel', { exact: true }).waitFor();
    console.log('Chromium: Persona claim/reroll, signed post, anonymous toggle, steward mute, permanent burn/rotation and encrypted salt cache recovery passed');
    assert.deepEqual(errors, []);
    console.log('Chromium: local moderation decryption, Hide and Hide by ID, clean three-column QR print layout passed');
  } finally { await browser.close(); }
}

async function waitUntil(predicate) {
  const deadline = Date.now() + 10_000;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error('Browser request observation timed out');
    await new Promise(resolve => setTimeout(resolve, 20));
  }
}
