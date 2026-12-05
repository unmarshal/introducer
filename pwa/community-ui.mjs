import { adminUi } from './admin-ui.mjs';
import { availablePersonActions, PersonActionKind } from './author-actions.mjs';
import { LinkPolicy } from '../sdk/config.mjs';
import { PostingPolicy, VerificationError } from '../sdk/history.mjs';
import { formatRevealPacket, JobCardKind, parseRevealPacket } from '../sdk/jobs.mjs';
import { jobsUi } from './jobs-ui.mjs';
import { classifyCheckFailure, describeCheckFailure } from './check-failure.mjs';
import { ActTone, reviewAct } from './guard.mjs';
import { attachLinkGuard } from './link-guard.mjs';
import { LinkSurface } from '../sdk/links.mjs';
import { ConversationKind, emptyContactsVault } from '../sdk/messages.mjs';
import { normalizeHandle, rollHandle } from '../sdk/persona.mjs';
import { byId, node } from '../sdk/ui.mjs';
import {
  buildIntroductionList, computeActivityCounts, conversationWatermark, directConversationId,
  dmPeersStorageKey, filterDirectMessagePeers, introductionId, parseDmPeers, parseRespondedPosts,
  respondedStorageKey, selectIntroduction,
} from './intro-list.mjs';

function authorLabel(author) {
  if (!author) return 'A member';
  if (author.status === 'burned') return '@' + author.handle + ' (retired)';
  if (author.status === 'muted') return '@' + author.handle + ' (muted)';
  return '@' + author.handle;
}

// Missing parents remain structural nodes. Break hostile cycles deterministically
// at the first edge that would close one, retaining every visible comment once.
export function buildCommentTree(comments) {
  const nodes = new Map();
  for (const comment of comments) {
    if (!nodes.has(comment.comment_id)) nodes.set(comment.comment_id,
      { comment_id: comment.comment_id, comment, children: [] });
  }
  for (const comment of comments) {
    if (comment.parent_id && !nodes.has(comment.parent_id)) nodes.set(comment.parent_id,
      { comment_id: comment.parent_id, comment: null, children: [] });
  }
  const parents = new Map();
  const roots = [];
  for (const item of nodes.values()) {
    const parentId = item.comment?.parent_id;
    let ancestor = parentId;
    while (ancestor !== undefined && ancestor !== item.comment_id) ancestor = parents.get(ancestor);
    if (parentId && ancestor !== item.comment_id) {
      parents.set(item.comment_id, parentId);
      nodes.get(parentId).children.push(item);
    } else roots.push(item);
  }
  return roots;
}

const sections = ['board', 'introductions', 'polls', 'membership', 'admin', 'jobs'];
const enable = (id, value) => { byId(id).querySelector('button[type=submit]').disabled = !value; };
function isTypingTarget(target) {
  if (!(target instanceof Element)) return false;
  return Boolean(target.closest('input, textarea, select, [contenteditable=""], [contenteditable="true"]'));
}
export function nextOutlineIndex(length, current, move) {
  if (length <= 0) return -1;
  switch (move) {
    case 'first': return 0;
    case 'last': return length - 1;
    case 'down': return current < 0 ? 0 : Math.min(length - 1, current + 1);
    case 'up': return current < 0 ? 0 : Math.max(0, current - 1);
    default: return current;
  }
}
function button(label, handler, className = 'secondary compact') {
  const control = node('button', label, className);
  control.type = 'button';
  control.addEventListener('click', handler);
  return control;
}
function formText(labelText, name, rows = 2) {
  const label = node('label', labelText);
  const input = node('textarea');
  Object.assign(input, { name, rows, required: true });
  label.append(input);
  return label;
}

// Why writing is held while a newer term is open and this member is not yet on its roll.
export const TermHold = Object.freeze({
  Renewing: 'renewing',
  NotRenewed: 'not_renewed',
});

export function communityUi(
  config,
  changeBusy,
  refreshMembership,
  { onCopyChange = () => {}, onOnboardingModeChange = () => {} } = {},
) {
  let selected = 'board';
  let userNavigated = false;
  let memberRole = 'member';
  let admin;
  const adminPanel = adminUi({
    run,
    getAdmin: () => admin,
    getCommunity: () => client,
    refreshMembership,
    onPolicyChange: nextPolicy => applyPostingPolicy(nextPolicy),
    onCopyChange,
    defaultOnboardingMode: config.onboardingMode,
    onOnboardingModeChange,
  });
  const linkPolicy = config.links ?? LinkPolicy.Plain;
  const jobsEnabled = Boolean(config.features?.jobs);
  if (byId('tab-jobs')) byId('tab-jobs').hidden = !jobsEnabled;
  const jobsPanel = jobsEnabled
    ? jobsUi({
      run: (...args) => run(...args),
      getClient: () => client,
      getVisibleEpoch: () => visibleEpoch,
      linkPolicy,
      reloadBoard: () => loadBoard(),
      openIntro: (post, response) => openIntro(post, response),
      allowsAnonymousPosts: () => allowsAnonymousPosts(),
      hasActivePersona: () => hasActivePersona(),
      getPersona: () => persona,
      moderatedAuthorLabel: author => moderatedAuthorLabel(author),
      contentModerationControls: (...args) => contentModerationControls(...args),
      personActionsFor: args => personActionsFor(args),
      authorActionMenu: args => authorActionMenu(args),
      deleteConfirmation: (...args) => deleteConfirmation(...args),
      composer: (...args) => composer(...args),
      responseAttributionSelect: () => responseAttributionSelect(),
      recordResponded: (active, postId) => rememberRespondedPost(active, postId),
      onDeleteResponse: (post, response) => deleteReceivedResponse(post, response),
      canWrite: () => canWrite(),
    })
    : null;
  let client;
  let introductions = [];
  let selectedIntroId;
  let authPubkey;
  let responseStorageKey;
  let dmPeersKey;
  let responded = [];
  const respondedEpochs = new Map();
  let dmPeers = [];
  let directThreads = [];
  let vault = emptyContactsVault();
  const introActivity = new Map();
  let selectedDmPeerHash;
  let dmSearchQuery = '';
  let showIgnored = false;
  let storageNotice = '';
  let posts = [];
  let commentCounts = {};
  const expandedPosts = new Set();
  const expandedComments = new Set();
  const threads = new Map();
  let cursorKey;
  let pendingCursorAction;
  let pendingG = false;
  let pendingGTimer;
  let persona;
  let personasByHash = new Map();
  let moderatorHashes = new Set();
  let takenHandles = new Set();
  const autoActivatedHandles = new Set();
  let rerollAttempt = 0;
  let replies = [];
  let boardVersion = '';
  let introDetailVersion = '';
  let pollVersion = '';
  let pollRefreshInFlight = false;
  let messagesRefreshInFlight = false;
  let running = false;
  let activeRefresh = null;
  let reloadSelected = false;
  let reloadIntro = false;
  let unlocked = false;
  let visibleEpoch;
  // Set while a newer term is open and this member's renewal is not yet on its roll. Reading continues
  // with the previous term's client; writing waits, because anything written now would land in a closed term.
  let writesHeldForTerm;
  let termHold = TermHold.Renewing;
  let postingPolicy = PostingPolicy.HandleRequired;
  const allowsAnonymousPosts = () => postingPolicy === PostingPolicy.AllowAnonymous;
  const hasActivePersona = () => Boolean(persona?.status === 'active' && persona.active_in_epoch);
  const canWrite = () => Boolean(client) && writesHeldForTerm === undefined;
  const canPostWithPolicy = () => canWrite() && (allowsAnonymousPosts() || hasActivePersona());
  const heldForTermText = () => {
    switch (termHold) {
      case TermHold.Renewing:
        return 'Term ' + writesHeldForTerm + ' has opened. Your membership is being renewed; reading continues. '
          + 'Writing resumes once your renewal is on the roll.';
      case TermHold.NotRenewed:
        return 'Term ' + writesHeldForTerm + ' has opened and your membership was not renewed into it. '
          + 'What was loaded from the previous term stays readable here; nothing new can be written.';
    }
    throw new Error('Unknown term hold');
  };
  function applyPostingPolicy(nextPolicy) {
    const normalized = nextPolicy === PostingPolicy.AllowAnonymous
      ? PostingPolicy.AllowAnonymous
      : PostingPolicy.HandleRequired;
    if (postingPolicy === normalized) return;
    postingPolicy = normalized;
    renderPersona();
  }
  const voted = new Set();
  const filters = new Set(config.categories);
  const tabs = sections.map(section => byId('tab-' + section));
  const introDetail = byId('intro-detail');
  const tabStorageKey = 'proxeny-tab:' + config.deploymentId;

  function readSavedTab() {
    try {
      const saved = sessionStorage.getItem(tabStorageKey);
      return sections.includes(saved) ? saved : 'board';
    } catch {
      return 'board';
    }
  }
  function status(text, error = false) {
    const notice = byId('community-status');
    notice.textContent = text;
    notice.hidden = !text;
    notice.classList.toggle('error', error);
  }
  // The term notice has its own line so that results of the member's own acts are never overwritten by it.
  function termNotice(text) {
    const notice = byId('term-notice');
    notice.textContent = text;
    notice.hidden = !text;
  }
  function select(section, focus = false) {
    if (!unlocked) {
      for (const [index, item] of sections.entries()) {
        tabs[index].tabIndex = -1;
        tabs[index].setAttribute('aria-selected', 'false');
        byId(item + '-panel').hidden = true;
      }
      status('');
      return;
    }
    if (section === 'admin' && memberRole !== 'admin') section = 'board';
    if (section === 'jobs' && !jobsEnabled) section = 'board';
    selected = section;
    try { sessionStorage.setItem(tabStorageKey, section); }
    catch { /* Ignore unavailable sessionStorage. */ }
    for (const [index, item] of sections.entries()) {
      const active = item === section;
      tabs[index].tabIndex = active ? 0 : -1;
      tabs[index].setAttribute('aria-selected', active);
      byId(item + '-panel').hidden = !active;
      if (focus && active) tabs[index].focus();
    }
    status('');
    if (running || activeRefresh) {
      reloadSelected = true;
      return;
    }
    if (section === 'admin') void runRefresh(adminPanel.load);
    if (section === 'membership' && client) void runRefresh(loadPersonas);
    if (section === 'board' || section === 'jobs') void runRefresh(loadBoard);
    if (section === 'polls') void runRefresh(loadPolls);
    if (section === 'introductions') void runRefresh(loadIntroductions);
  }
  for (const [index, tab] of tabs.entries()) {
    tab.addEventListener('click', () => {
      userNavigated = true;
      select(sections[index]);
    });
    tab.addEventListener('keydown', event => {
      const visibleTabs = tabs.filter(item => !item.hidden);
      const visibleIndex = visibleTabs.indexOf(tab);
      if (visibleIndex < 0) return;
      const offsets = { ArrowRight: 1, ArrowLeft: -1 };
      let nextTab;
      if (Object.hasOwn(offsets, event.key)) {
        nextTab = visibleTabs[(visibleIndex + offsets[event.key] + visibleTabs.length) % visibleTabs.length];
      } else if (event.key === 'Home') {
        nextTab = visibleTabs[0];
      } else if (event.key === 'End') {
        nextTab = visibleTabs.at(-1);
      } else {
        return;
      }
      event.preventDefault();
      userNavigated = true;
      const nextSection = sections[tabs.indexOf(nextTab)];
      select(nextSection, true);
    });
  }
  const category = byId('new-post').elements.category;
  for (const name of config.categories) {
    const option = node('option', name);
    option.value = name;
    category.append(option);
    const pill = button(name, () => {
      if (filters.has(name)) filters.delete(name);
      else filters.add(name);
      pill.setAttribute('aria-pressed', filters.has(name));
      renderBoard();
    });
    pill.setAttribute('aria-pressed', 'true');
    byId('category-filters').append(pill);
  }

  function runRefresh(action) {
    if (running || activeRefresh || !unlocked) return;
    changeBusy(true);
    const task = (async () => {
      try {
        await action();
      } catch (error) {
        status(error.message, true);
      } finally {
        if (activeRefresh === task) activeRefresh = null;
        changeBusy(running || Boolean(activeRefresh));
        if (!running && reloadSelected) {
          reloadSelected = false;
          reloadIntro = false;
          select(selected);
        }
      }
    })();
    activeRefresh = task;
    return task;
  }

  // Every act that proves membership re-verifies the record first, so a rejected record stops the act
  // before anything is sent. Say so in the same words as the status line, not as a raw assertion.
  function actFailureText(error) {
    if (!(error instanceof VerificationError)) return error.message;
    return describeCheckFailure(classifyCheckFailure(error), error, undefined).text + ' Nothing was sent.';
  }

  async function run(action, progress = '', success = '') {
    if (running || !unlocked) return;
    running = true;
    changeBusy(true);
    if (progress) status(progress);
    try {
      // Wait for any in-flight tab refresh instead of dropping an explicit user action.
      if (activeRefresh) await activeRefresh.catch(() => {});
      if (!unlocked) return;
      await action();
      if (progress || success) status(success);
    } catch (error) {
      status(actFailureText(error), true);
    } finally {
      running = false;
      changeBusy(Boolean(activeRefresh));
      if (reloadSelected) {
        reloadSelected = false;
        reloadIntro = false;
        select(selected);
      } else if (reloadIntro && selected === 'introductions') {
        reloadIntro = false;
        void run(loadIntro);
      }
    }
  }
  function onSubmit(form, action, progress, success) {
    form.addEventListener('submit', event => {
      event.preventDefault();
      const data = Object.fromEntries(new FormData(form));
      const submit = form.querySelector('button[type=submit]');
      const wasDisabled = Boolean(submit?.disabled);
      void run(async () => {
        if (submit) submit.disabled = true;
        try {
          await action(data);
          form.reset();
        } finally {
          if (submit) submit.disabled = wasDisabled;
        }
      }, progress, success);
    });
  }
  function openIntro(post, response) {
    if (!client || running) return;
    selectedIntroId = introductionId(post, response);
    select('introductions', true);
  }

  function composer(host, form) {
    const submit = form.querySelector('button[type=submit]');
    const cancel = button('Cancel', () => host.replaceChildren());
    if (submit) {
      const actions = node('div', undefined, 'actions');
      submit.replaceWith(actions);
      actions.append(submit, cancel);
    } else {
      form.append(cancel);
    }
    host.replaceChildren(form);
    form.querySelector('textarea, input')?.focus();
  }

  function replyForm(post, parent, host) {
    const active = client;
    if (!canPostWithPolicy()) {
      const box = node('div', undefined, 'stack reply-form');
      if (writesHeldForTerm !== undefined) {
        box.append(node('p', heldForTermText(), 'hint'));
        composer(host, box);
        return;
      }
      const notice = persona?.status === 'muted'
        ? 'Your handle @' + persona.handle + ' is muted. You cannot reply while muted.'
        : 'A handle is required to reply in this community. Claim or activate one in Membership.';
      box.append(node('p', notice, 'hint'));
      if (persona?.status !== 'muted') {
        box.append(button('Manage handle', () => select('membership', true)));
      }
      composer(host, box);
      return;
    }
    const form = node('form', undefined, 'stack reply-form');
    const attribution = node('label', 'Post as');
    // Named apart from the outer select() so the muted/handle-required branch above can still switch tabs.
    const attributionSelect = byId('post-attribution').cloneNode(true);
    attributionSelect.removeAttribute('id');
    attributionSelect.name = 'attribution';
    attribution.append(attributionSelect);
    const bodyField = formText('Reply', 'body', 3);
    const submit = node('button', 'Post reply');
    submit.type = 'submit';
    form.append(attribution, bodyField, submit);
    const linkGuard = attachLinkGuard({
      form,
      fields: [bodyField.querySelector('textarea')],
      policy: linkPolicy,
      surface: LinkSurface.Board,
      insertBefore: submit,
    });
    onSubmit(form, async ({ body, attribution }) => {
      linkGuard.assertAllowed();
      await active.postComment(post, { body, parentId: parent?.comment_id, attribution });
      await loadBoard();
    }, 'Posting reply…', 'Reply posted.');
    composer(host, form);
  }

  function responseAttributionSelect() {
    const select = node('select');
    select.name = 'attribution';
    const available = hasActivePersona();
    if (available) {
      const option = node('option', 'Respond as @' + persona.handle);
      option.value = 'persona';
      option.defaultSelected = true;
      select.append(option);
    }
    if (!available || allowsAnonymousPosts()) {
      const anonymous = node('option', 'No handle');
      anonymous.value = 'anonymous';
      anonymous.defaultSelected = !available;
      select.append(anonymous);
    }
    return select;
  }

  function canModerate() {
    if (memberRole === 'admin') return true;
    return persona?.status === 'active' && persona.active_in_epoch
      && moderatorHashes.has(persona.persona_pk_hash);
  }

  function moderatedAuthorLabel(author) {
    return authorLabel(author) + (moderatorHashes.has(author?.persona_pk_hash) ? ' · moderator' : '');
  }

  function contentModerationControls(footer, host, { objectType, objectId, objectEpoch = visibleEpoch }) {
    if (!canModerate()) return;
    const active = client;
    const actor = persona;
    const refresh = objectType === 'poll' ? loadPolls : loadBoard;
    function confirm(label, action) {
      const controls = node('div', undefined, 'actions inline-confirmation mod-confirmation');
      controls.append(button('Confirm ' + label, () => void run(async () => {
        try { await action(); }
        finally { await refresh(); }
      }, 'Applying moderation…', 'Moderation applied.'), 'danger compact'),
      button('Cancel', () => host.replaceChildren()));
      host.replaceChildren(controls);
    }
    footer.append(button(objectType === 'poll' ? 'Hide poll' : 'Hide', () => confirm('hide',
      () => memberRole === 'admin'
        ? admin.adminHide({ epoch: objectEpoch, objectType, objectId })
        : active.modHide(actor, { objectType, objectId, objectEpoch })), 'secondary compact mod-control'));
  }

  function deleteConfirmation(host, action, label) {
    const form = node('div', undefined, 'actions inline-confirmation');
    form.append(node('span', 'Delete this ' + label + '?'),
      button('Confirm delete', () => void run(action, 'Deleting…', 'Deleted.'), 'danger compact'),
      button('Cancel', () => host.replaceChildren()));
    host.replaceChildren(form);
  }

  function editPostForm(post, host) {
    const active = client;
    const form = node('form', undefined, 'stack edit-post-form');
    const categoryLabel = node('label', 'Category');
    const category = node('select');
    category.name = 'category';
    for (const name of config.categories) {
      const option = node('option', name);
      option.value = name;
      category.append(option);
    }
    category.value = post.category;
    categoryLabel.append(category);
    const titleLabel = node('label', 'Title');
    const title = node('input');
    Object.assign(title, { name: 'title', value: post.title, maxLength: 160, required: true });
    titleLabel.append(title);
    const body = formText('Post', 'body', 4);
    const bodyInput = body.querySelector('textarea');
    bodyInput.value = post.body;
    const save = node('button', 'Save changes');
    save.type = 'submit';
    form.append(categoryLabel, titleLabel, body, save);
    const linkGuard = attachLinkGuard({
      form,
      fields: [title, bodyInput],
      policy: linkPolicy,
      surface: LinkSurface.Board,
      insertBefore: save,
    });
    onSubmit(form, async data => {
      linkGuard.assertAllowed();
      await active.editBoard(post, data);
      await loadBoard();
    }, 'Saving changes…', 'Post updated.');
    composer(host, form);
  }

  function editCommentForm(post, comment, host) {
    const active = client;
    const form = node('form', undefined, 'stack edit-comment-form');
    const body = formText('Reply', 'body', 3);
    const bodyInput = body.querySelector('textarea');
    bodyInput.value = comment.body;
    const save = node('button', 'Save changes');
    save.type = 'submit';
    form.append(body, save);
    const linkGuard = attachLinkGuard({
      form,
      fields: [bodyInput],
      policy: linkPolicy,
      surface: LinkSurface.Board,
      insertBefore: save,
    });
    onSubmit(form, async data => {
      linkGuard.assertAllowed();
      await active.editComment(post, comment, data);
      await loadBoard();
    }, 'Saving reply…', 'Reply updated.');
    composer(host, form);
  }

  function buildPrivateResponseForm(post, active) {
    if (!canWrite()) {
      const box = node('div', undefined, 'stack');
      box.append(node('p', heldForTermText(), 'hint'));
      return box;
    }
    const form = node('form', undefined, 'stack private-response-form');
    const attributionLabel = node('label', 'Post as');
    attributionLabel.append(responseAttributionSelect());
    const textField = formText('Private reply', 'text');
    const textInput = textField.querySelector('textarea');
    textInput.maxLength = 400;
    const submit = node('button', 'Send private reply');
    submit.type = 'submit';
    form.append(attributionLabel, textField, audienceLine(replyAudienceText), submit);
    const linkGuard = attachLinkGuard({
      form,
      fields: [textInput],
      policy: linkPolicy,
      surface: LinkSurface.Message,
      insertBefore: submit,
    });
    onSubmit(form, async ({ text, attribution }) => {
      linkGuard.assertAllowed();
      await active.respond(post, text.trim(), { attribution });
      if (client !== active) return;
      if (!post.own) await rememberRespondedPost(active, post.post_id);
      form.closest('.inline-composer')?.replaceChildren();
      await loadBoard();
    }, 'Proving membership…', 'Private reply sent. The conversation continues in Messages.');
    return form;
  }

  // Who can read what is sent from a composer, stated where it is written.
  const replyAudienceText = 'Readable by the author of this post alone.';
  const directAudienceText = handle => 'Readable by @' + handle + ' and you. The community’s service can tell '
    + 'that your two handles exchange messages.';
  const audienceLine = text => node('p', text, 'hint audience');

  function buildDirectMessageForm(author, peerPersona, active) {
    if (!canWrite()) {
      const box = node('div', undefined, 'stack');
      box.append(node('p', heldForTermText(), 'hint'));
      return box;
    }
    if (!hasActivePersona()) {
      const box = node('div', undefined, 'stack direct-message-form');
      box.append(
        node('p', 'Claim or activate a handle in Membership first to send direct messages.', 'hint'),
        button('Manage handle', () => select('membership', true)),
      );
      return box;
    }
    const form = node('form', undefined, 'stack direct-message-form');
    const textField = formText('Direct message to @' + author.handle, 'text', 2);
    const textInput = textField.querySelector('textarea');
    textInput.maxLength = 1200;
    const submit = node('button', 'Send direct message');
    submit.type = 'submit';
    form.append(textField, audienceLine(directAudienceText(author.handle)), submit);
    const linkGuard = attachLinkGuard({
      form,
      fields: [textInput],
      policy: linkPolicy,
      surface: LinkSurface.Message,
      insertBefore: submit,
    });
    onSubmit(form, async ({ text }) => {
      linkGuard.assertAllowed();
      await active.sendDirectMessage(peerPersona, text.trim());
      if (client !== active) return;
      await rememberDmPeer(peerPersona.persona_pk_hash);
      selectedIntroId = directConversationId(peerPersona.persona_pk_hash);
      select('introductions', true);
    }, 'Sending direct message…', 'Direct message sent.');
    return form;
  }

  function buildDualContactForm(post, peerPersona, active) {
    if (!canWrite()) {
      const box = node('div', undefined, 'stack');
      box.append(node('p', heldForTermText(), 'hint'));
      return box;
    }
    const form = node('form', undefined, 'stack private-contact-form');
    const modeLabel = node('label', 'Private message mode');
    const modeSelect = node('select');
    modeSelect.name = 'channel';
    const dmOpt = node('option', 'Direct message to @' + post.author.handle);
    dmOpt.value = 'direct';
    const respOpt = node('option', 'Private reply to this post');
    respOpt.value = 'response';
    modeSelect.append(dmOpt, respOpt);
    modeLabel.append(modeSelect);

    const attributionLabel = node('label', 'Post as');
    attributionLabel.append(responseAttributionSelect());
    attributionLabel.hidden = true;

    const textField = formText('Message', 'text', 2);
    const textarea = textField.querySelector('textarea');
    textarea.maxLength = 1200;
    const submit = node('button', 'Send direct message');
    submit.type = 'submit';
    const audience = audienceLine(directAudienceText(post.author.handle));
    modeSelect.addEventListener('change', () => {
      const isResponse = modeSelect.value === 'response';
      attributionLabel.hidden = !isResponse;
      textarea.maxLength = isResponse ? 400 : 1200;
      submit.textContent = isResponse ? 'Send private reply' : 'Send direct message';
      audience.textContent = isResponse ? replyAudienceText : directAudienceText(post.author.handle);
    });
    form.append(modeLabel, attributionLabel, textField, audience, submit);
    const linkGuard = attachLinkGuard({
      form,
      fields: [textarea],
      policy: linkPolicy,
      surface: LinkSurface.Message,
      insertBefore: submit,
    });
    onSubmit(form, async ({ channel, text, attribution }) => {
      linkGuard.assertAllowed();
      if (channel === 'response') {
        await active.respond(post, text.trim(), { attribution });
        if (client !== active) return;
        if (!post.own) await rememberRespondedPost(active, post.post_id);
        form.closest('.inline-composer')?.replaceChildren();
        await loadBoard();
        return;
      }
      await active.sendDirectMessage(peerPersona, text.trim());
      if (client !== active) return;
      await rememberDmPeer(peerPersona.persona_pk_hash);
      form.closest('.inline-composer')?.replaceChildren();
      selectedIntroId = directConversationId(peerPersona.persona_pk_hash);
      select('introductions', true);
    }, 'Sending message…', 'Message sent.');
    return form;
  }

  function personActionsFor({ post = null, author }) {
    return availablePersonActions({
      author,
      actor: persona,
      memberRole,
      moderatorHashes,
      hasPost: Boolean(post),
      postOwn: Boolean(post?.own),
      peerKnown: Boolean(author?.persona_pk_hash && personasByHash.has(author.persona_pk_hash)),
    });
  }

  function authorActionMenu({ post = null, author, host }) {
    if (host.querySelector('.person-menu')) {
      host.replaceChildren();
      return;
    }
    const active = client;
    const actor = persona;
    if (!active) return;
    const actions = personActionsFor({ post, author });
    if (!actions.length) return;

    const menu = node('div', undefined, 'stack person-menu');
    const head = node('div', undefined, 'person-menu-head');
    head.append(
      node('strong', moderatedAuthorLabel(author)),
      button('Close', () => host.replaceChildren(), 'ghost compact'),
    );
    menu.append(head);

    const modKinds = actions.filter(kind => [
      PersonActionKind.GrantModerator,
      PersonActionKind.RevokeModerator,
      PersonActionKind.MutePersona,
      PersonActionKind.UnmutePersona,
    ].includes(kind));
    if (modKinds.length) {
      const modBar = node('div', undefined, 'actions person-mod-actions');
      const modConfirm = node('div', undefined, 'inline-confirmation mod-confirmation');
      const confirmPersonMod = (label, action) => {
        modConfirm.replaceChildren(
          button('Confirm ' + label, () => void run(async () => {
            try { await action(); }
            finally {
              host.replaceChildren();
              await loadBoard();
            }
          }, 'Applying moderation…', 'Moderation applied.'), 'danger compact'),
          button('Cancel', () => modConfirm.replaceChildren()),
        );
      };
      for (const kind of modKinds) {
        switch (kind) {
          case PersonActionKind.GrantModerator:
            modBar.append(button('Appoint moderator', () => confirmPersonMod('appointment',
              () => admin.adminGrantModerator(author.persona_pk_hash)), 'secondary compact mod-control'));
            break;
          case PersonActionKind.RevokeModerator:
            modBar.append(button('Remove moderator', () => confirmPersonMod('removal',
              () => admin.adminRevokeModerator(author.persona_pk_hash)), 'secondary compact mod-control'));
            break;
          case PersonActionKind.MutePersona:
            modBar.append(button('Mute @' + author.handle, () => confirmPersonMod('mute',
              () => memberRole === 'admin'
                ? admin.adminMutePersona(author.persona_pk_hash)
                : active.modMutePersona(actor, author.persona_pk_hash)), 'secondary compact mod-control'));
            break;
          case PersonActionKind.UnmutePersona:
            modBar.append(button('Unmute @' + author.handle, () => confirmPersonMod('unmute',
              () => memberRole === 'admin'
                ? admin.adminUnmutePersona(author.persona_pk_hash)
                : active.modUnmutePersona(actor, author.persona_pk_hash)), 'secondary compact mod-control'));
            break;
          default:
            break;
        }
      }
      menu.append(modBar, modConfirm);
    }

    const peerPersona = author?.persona_pk_hash ? personasByHash.get(author.persona_pk_hash) : undefined;
    const hasResponse = actions.includes(PersonActionKind.PrivateResponse);
    const hasDm = actions.includes(PersonActionKind.DirectMessage);

    if (hasResponse && hasDm && post && peerPersona && hasActivePersona()) {
      menu.append(buildDualContactForm(post, peerPersona, active));
    } else {
      if (hasDm && peerPersona) menu.append(buildDirectMessageForm(author, peerPersona, active));
      if (hasResponse && post) menu.append(buildPrivateResponseForm(post, active));
    }

    host.replaceChildren(menu);
    menu.querySelector('textarea, input')?.focus();
  }

  async function rememberRespondedPost(active, postId) {
    responded = parseRespondedPosts([...responded, postId]);
    if (visibleEpoch) respondedEpochs.set(postId, visibleEpoch);
    if (responseStorageKey) {
      try { sessionStorage.setItem(responseStorageKey, JSON.stringify(responded)); }
      catch { storageNotice = 'This browser could not keep your private replies across a reload.'; }
    }
    if (visibleEpoch) {
      const key = String(visibleEpoch);
      const epochResponded = parseRespondedPosts([...(vault.responded[key] ?? []), postId]);
      vault = {
        ...vault,
        responded: { ...vault.responded, [key]: epochResponded },
      };
      await persistVaultQuietly(active);
    }
  }

  async function forgetRespondedPost(active, postId) {
    responded = responded.filter(id => id !== postId);
    respondedEpochs.delete(postId);
    if (responseStorageKey) {
      try { sessionStorage.setItem(responseStorageKey, JSON.stringify(responded)); }
      catch { /* Best-effort sessionStorage sync. */ }
    }
    const nextResponded = {};
    for (const [epochKey, ids] of Object.entries(vault.responded)) {
      const remaining = ids.filter(id => id !== postId);
      if (remaining.length) nextResponded[epochKey] = remaining;
    }
    vault = { ...vault, responded: nextResponded };
    await persistVaultQuietly(active);
  }

  async function rememberDmPeer(peerHash, active = client) {
    dmPeers = parseDmPeers([...dmPeers, peerHash]);
    if (dmPeersKey) {
      try { sessionStorage.setItem(dmPeersKey, JSON.stringify(dmPeers)); }
      catch { /* Unavailable sessionStorage still keeps the thread for the current view. */ }
    }
    if (visibleEpoch) {
      const key = String(visibleEpoch);
      const epochPeers = parseDmPeers([...(vault.dmPeers[key] ?? []), peerHash]);
      vault = {
        ...vault,
        dmPeers: { ...vault.dmPeers, [key]: epochPeers },
      };
      await persistVaultQuietly(active);
    }
  }

  async function forgetDmPeer(peerHash, active = client) {
    dmPeers = dmPeers.filter(hash => hash !== peerHash);
    if (dmPeersKey) {
      try { sessionStorage.setItem(dmPeersKey, JSON.stringify(dmPeers)); }
      catch { /* Best-effort sessionStorage sync. */ }
    }
    const nextPeers = {};
    for (const [epochKey, hashes] of Object.entries(vault.dmPeers)) {
      const remaining = hashes.filter(hash => hash !== peerHash);
      if (remaining.length) nextPeers[epochKey] = remaining;
    }
    vault = { ...vault, dmPeers: nextPeers };
    await persistVaultQuietly(active);
  }

  function ignoreNotFound(promise) {
    return promise.catch(error => {
      if (error?.status === 404) return null;
      throw error;
    });
  }

  function pruneConversationMetadata(conversationId, { responseId = null, extraDeletedMessages = [], extraDeletedResponse = null } = {}) {
    const nextThreads = { ...vault.seen.threads };
    delete nextThreads[conversationId];
    const nextSeenResponses = responseId
      ? vault.seen.responses.filter(id => id !== responseId)
      : vault.seen.responses;
    const deletedResponses = extraDeletedResponse
      ? [...new Set([...vault.deleted.responses, extraDeletedResponse])]
      : vault.deleted.responses;
    const deletedMessages = extraDeletedMessages.length
      ? [...new Set([...vault.deleted.messages, ...extraDeletedMessages])]
      : vault.deleted.messages;
    vault = {
      ...vault,
      ignored: vault.ignored.filter(id => id !== conversationId),
      deleted: { responses: deletedResponses, messages: deletedMessages },
      seen: { responses: nextSeenResponses, threads: nextThreads },
    };
    introActivity.delete(conversationId);
    if (selectedIntroId === conversationId) selectedIntroId = undefined;
    introDetailVersion = '';
    boardVersion = '';
  }

  async function deleteReceivedResponse(post, response) {
    const active = client;
    if (!active || !post?.own || !response?.response_id) return;
    const data = active.introduction(post, response);
    const untrackableMsgs = [];
    if (data) {
      const chatMsgs = await active.introMessages(data).catch(() => []);
      for (const msg of chatMsgs) {
        if (msg.server_deletable) {
          await ignoreNotFound(active.deleteIntroMessage(data, msg));
        } else {
          untrackableMsgs.push(msg.msg_id);
        }
      }
    }
    if (response.deletable) {
      await ignoreNotFound(active.deleteResponse(post, response));
    }
    if (client !== active) return;
    const convId = introductionId(post, response);
    pruneConversationMetadata(convId, {
      responseId: response.response_id,
      extraDeletedMessages: untrackableMsgs,
      extraDeletedResponse: response.response_id,
    });
    await active.saveLocalVault(vault);
    await loadIntroductions();
  }

  async function deleteConversation(current, data, chatMessages) {
    const active = client;
    if (!active || !current) return;
    if (current.kind === ConversationKind.PostIntro && current.role === 'requester') {
      await deleteReceivedResponse(current.post, current.response);
      return;
    }
    const untrackableMsgs = [];
    if (current.kind === ConversationKind.PostIntro) {
      for (const msg of chatMessages) {
        if (msg.server_deletable && data) {
          await ignoreNotFound(active.deleteIntroMessage(data, msg));
        } else {
          untrackableMsgs.push(msg.msg_id);
        }
      }
      if (client !== active) return;
      pruneConversationMetadata(current.id, { extraDeletedMessages: untrackableMsgs });
      await forgetRespondedPost(active, current.post.post_id);
      await loadIntroductions();
      return;
    }
    for (const msg of current.messages) {
      if (msg.server_deletable) {
        await ignoreNotFound(active.deleteDirectMessage(current.ownPersona, current.peer, msg));
      } else {
        untrackableMsgs.push(msg.msg_id);
      }
    }
    if (client !== active) return;
    pruneConversationMetadata(current.id, { extraDeletedMessages: untrackableMsgs });
    await forgetDmPeer(current.peer.persona_pk_hash, active);
    await loadIntroductions();
  }

  async function deleteSingleMessage(current, data, msg) {
    const active = client;
    if (!active || !current || !msg?.msg_id) return;
    if (current.kind === ConversationKind.Direct) {
      if (msg.server_deletable) {
        await ignoreNotFound(active.deleteDirectMessage(current.ownPersona, current.peer, msg));
      } else {
        vault = {
          ...vault,
          deleted: { ...vault.deleted, messages: [...new Set([...vault.deleted.messages, msg.msg_id])] },
        };
        await active.saveLocalVault(vault);
      }
      if (client !== active) return;
      introDetailVersion = '';
      await loadIntroductions();
      return;
    }
    if (msg.server_deletable && data) {
      await ignoreNotFound(active.deleteIntroMessage(data, msg));
    } else {
      vault = {
        ...vault,
        deleted: { ...vault.deleted, messages: [...new Set([...vault.deleted.messages, msg.msg_id])] },
      };
      await active.saveLocalVault(vault);
    }
    if (client !== active) return;
    introDetailVersion = '';
    await loadIntro();
  }

  function renderThread(post) {
    const active = client;
    const rail = node('div', undefined, 'thread-rail');
    const comments = threads.get(post.post_id);
    if (!comments) {
      rail.append(node('p', 'Replies have not loaded.', 'hint'), button('Load replies', () => void run(async () => {
        const known = personasByHash.size ? [...personasByHash.values()] : undefined;
        const rows = await active.comments(post, known);
        if (client !== active) return;
        threads.set(post.post_id, rows);
        renderBoard();
      })));
      return rail;
    }
    // Flatten only for presentation so arbitrary ancestry never nests the DOM deeply.
    const pending = buildCommentTree(comments).map(item => ({ item, depth: 0 })).reverse();
    while (pending.length) {
      const { item, depth } = pending.pop();
      for (const child of [...item.children].reverse()) pending.push({ item: child, depth: depth + 1 });
      const row = node('div', undefined, 'comment-item');
      row.dataset.commentId = item.comment_id;
      row.style.setProperty('--depth', Math.min(depth, 2));
      row.style.setProperty('--mobile-depth', Math.min(depth, 1));
      if (!item.comment) {
        row.append(node('span', '[deleted]', 'muted deleted-comment'));
        rail.append(row);
        continue;
      }
      const comment = item.comment;
      const expanded = expandedComments.has(comment.comment_id);
      const itemKey = 'comment:' + comment.comment_id;
      row.classList.toggle('is-expanded', expanded);
      row.classList.toggle('is-cursor', cursorKey === itemKey);
      const toggle = button('', () => {
        cursorKey = itemKey;
        if (expandedComments.has(comment.comment_id)) expandedComments.delete(comment.comment_id);
        else expandedComments.add(comment.comment_id);
        renderBoard();
      }, 'comment-toggle outline-toggle');
      toggle.dataset.cursorKey = itemKey;
      toggle.setAttribute('aria-expanded', String(expanded));
      if (expanded) {
        const heading = moderatedAuthorLabel(comment.author) + (comment.revision > 0 ? ' · Edited' : '');
        toggle.append(node('span', heading, 'comment-author'));
      } else {
        toggle.append(node('span', moderatedAuthorLabel(comment.author), 'comment-author'),
          node('span', comment.body.replace(/\s+/gu, ' '), 'comment-preview'));
      }
      if (item.children.length > 0) toggle.append(node('span', '(' + item.children.length + ')', 'muted reply-count'));
      row.append(toggle);
      if (expanded) {
        row.append(node('p', comment.body, 'outline-body'));
        const footer = node('div', undefined, 'outline-footer');
        const host = node('div', undefined, 'inline-composer');
        const commentPersonActions = personActionsFor({ author: comment.author });
        if (commentPersonActions.length) {
          const meta = node('span', undefined, 'outline-meta');
          const authorText = moderatedAuthorLabel(comment.author);
          const trigger = button(authorText, () => authorActionMenu({ author: comment.author, host }), 'handle-trigger');
          trigger.title = 'Click for actions on ' + authorText;
          trigger.setAttribute('aria-label', 'Actions for ' + authorText);
          meta.append(trigger);
          footer.append(meta);
        }
        footer.append(button('Reply', () => replyForm(post, comment, host)));
        if (comment.editable) footer.append(button('Edit', () => editCommentForm(post, comment, host)));
        if (comment.deletable) footer.append(button('Delete', () => deleteConfirmation(host, async () => {
          await active.deleteComment(comment);
          await loadBoard();
        }, 'reply')));
        contentModerationControls(footer, host, {
          objectType: 'board_comment', objectId: comment.comment_id,
          objectEpoch: comment.epoch ?? visibleEpoch,
        });
        row.append(footer, host);
      }
      rail.append(row);
    }
    if (!comments.length) rail.append(node('p', 'No replies yet.', 'hint'));
    return rail;
  }

  function renderBoard() {
    const active = client;
    const counts = computeActivityCounts({ replies, introductions, vault, introActivity });
    const version = JSON.stringify([
      Boolean(active),
      visibleEpoch ?? 0,
      memberRole,
      persona?.persona_pk_hash ?? null,
      persona?.status ?? null,
      Boolean(persona?.active_in_epoch),
      postingPolicy,
      storageNotice,
      [...moderatorHashes].sort(),
      [...filters].sort(),
      [...expandedPosts].sort(),
      [...expandedComments].sort(),
      posts,
      commentCounts,
      [...threads.entries()].sort(([a], [b]) => a.localeCompare(b)),
      replies,
      [...responded].sort(),
      [...counts.unreadResponseIds].sort(),
    ]);
    if (version === boardVersion) return;
    boardVersion = version;
    const cards = posts.filter(post => !post.job && filters.has(post.category)).map(post => {
      const expanded = expandedPosts.has(post.post_id);
      const itemKey = 'post:' + post.post_id;
      const card = node('article', undefined, 'board-item');
      card.dataset.postId = post.post_id;
      card.classList.toggle('is-expanded', expanded);
      card.classList.toggle('is-cursor', cursorKey === itemKey);
      const toggle = button('', () => {
        cursorKey = itemKey;
        if (expandedPosts.has(post.post_id)) {
          expandedPosts.delete(post.post_id);
          renderBoard();
          return;
        }
        expandedPosts.add(post.post_id);
        renderBoard();
        void run(async () => {
          const known = personasByHash.size ? [...personasByHash.values()] : undefined;
          const rows = await active.comments(post, known);
          if (client !== active) return;
          threads.set(post.post_id, rows);
          renderBoard();
          if (pendingCursorAction?.key === itemKey) {
            const action = pendingCursorAction.actionName;
            pendingCursorAction = undefined;
            clickCursorFooterButton(action);
          }
        }, threads.has(post.post_id) ? '' : 'Loading replies…');
      }, 'post-toggle outline-toggle');
      toggle.dataset.cursorKey = itemKey;
      toggle.setAttribute('aria-expanded', String(expanded));
      const title = node('span', undefined, 'post-subject');
      const count = active.postCommentCount ? active.postCommentCount(post, commentCounts) : (commentCounts[active.threadTag(post.post_id)] ?? 0);
      title.append(node('strong', post.title), node('span', ' (' + count + ')', 'muted reply-count'));
      const metaText = [
        post.category,
        moderatedAuthorLabel(post.author),
        ...(post.archived ? ['Term ' + post.epoch] : []),
      ].join(' · ');
      toggle.append(title, node('span', metaText, 'post-meta muted'));
      card.append(toggle);
      if (expanded) {
        card.append(node('p', post.body, 'outline-body'));
        const footer = node('div', undefined, 'outline-footer');
        const host = node('div', undefined, 'inline-composer');
        const metaParts = [
          post.category,
          ...(post.archived ? ['Term ' + post.epoch] : []),
          ...(post.revision > 0 ? ['Edited'] : []),
          ...(post.own ? ['Your post'] : []),
        ];
        const postPersonActions = personActionsFor({ post, author: post.author });
        if (postPersonActions.length) {
          const meta = node('span', undefined, 'outline-meta');
          const authorText = moderatedAuthorLabel(post.author);
          const trigger = button(authorText, () => authorActionMenu({ post, author: post.author, host }), 'handle-trigger');
          trigger.title = 'Click for actions on ' + authorText;
          trigger.setAttribute('aria-label', 'Actions for ' + authorText);
          meta.append(trigger, node('span', ' · ' + metaParts.join(' · ')));
          footer.append(meta);
        } else {
          footer.append(node('small', [moderatedAuthorLabel(post.author), ...metaParts].join(' · '), 'muted'));
        }
        footer.append(button('Reply', () => replyForm(post, null, host)));
        if (post.editable) footer.append(button('Edit', () => editPostForm(post, host)));
        if (post.deletable) footer.append(button('Delete', () => deleteConfirmation(host, async () => {
          await active.deleteBoard(post);
          await loadBoard();
        }, 'post')));
        contentModerationControls(footer, host, {
          objectType: 'board_post', objectId: post.post_id,
          objectEpoch: post.epoch ?? visibleEpoch,
        });
        card.append(footer, host);
        if (storageNotice) card.append(node('p', storageNotice, 'hint'));
        card.append(renderThread(post));
      }
      return card;
    });
    byId('board-posts').replaceChildren(...(cards.length ? cards : [node('p',
      active ? 'No posts in the selected categories.' : 'The board opens once your entry is on the roll.', 'hint')]));
    const byPost = new Map(posts.map(post => [post.post_id, post]));
    const responses = replies.map(response => {
      const post = byPost.get(response.post_id);
      if (!post || post.job) return null;
      const card = node('article', undefined, 'feed-item');
      const heading = node('div', undefined, 'admin-row-meta');
      heading.append(node('h3', post.title));
      if (counts.unreadResponseIds.has(response.response_id)) {
        heading.append(node('span', 'New', 'badge'));
      }
      const confirmHost = node('div', undefined, 'inline-composer');
      const actions = node('div', undefined, 'actions');
      actions.append(
        button('Open conversation', () => openIntro(post, response)),
        button(
          'Delete',
          () => deleteConfirmation(confirmHost, () => deleteReceivedResponse(post, response), 'response'),
          'danger compact',
        ),
      );
      card.append(
        heading,
        node('small', 'From ' + moderatedAuthorLabel(response.author), 'muted'),
        node('p', response.text),
        actions,
        confirmHost,
      );
      return card;
    }).filter(Boolean);
    byId('board-responses').replaceChildren(...(responses.length ? responses : [node('p', 'No private replies yet.', 'hint')]));
    jobsPanel?.render({
      posts,
      replies,
      unreadResponseIds: counts.unreadResponseIds,
      respondedPostIds: new Set(responded),
    });
  }
  function renderHandleOnboarding() {
    const banner = byId('handle-onboarding-banner');
    if (!banner) return;
    const needsHandle = Boolean(
      unlocked
      && client
      && persona
      && !allowsAnonymousPosts()
      && (persona.status === 'unclaimed' || (persona.status === 'active' && !persona.active_in_epoch)),
    );
    banner.hidden = !needsHandle;
    if (!needsHandle) {
      banner.replaceChildren();
      return;
    }
    const active = client;
    const current = persona;
    const head = node('div', undefined, 'panel-head');
    head.append(node('h3', current.status === 'unclaimed'
      ? 'Choose your @handle to participate'
      : 'Carry @' + current.handle + ' into Term ' + visibleEpoch));
    const body = node('div', undefined, 'panel-body');
    if (current.status === 'unclaimed') {
      body.append(node('p',
        'This community asks for a handle on posts and replies. The Directory cannot tell which handle is yours.',
        'hint'));
      const label = node('label', 'Handle');
      const input = node('input');
      Object.assign(input, { value: current.handle, maxLength: 24, minLength: 3, autocomplete: 'off' });
      label.append(input);
      const actions = node('div', undefined, 'actions');
      actions.append(
        button('Reroll', () => {
          let candidate = rollHandle(current.persona_pk, ++rerollAttempt);
          while (takenHandles.has(candidate) || candidate === input.value) candidate = rollHandle(current.persona_pk, ++rerollAttempt);
          input.value = candidate;
        }, 'secondary'),
        button('Claim handle', () => void run(async () => {
          await active.claimPersona({ handle: input.value });
          await loadBoard();
        }, 'Claiming handle…', 'Handle claimed.')),
      );
      body.append(label, actions);
    } else {
      body.append(
        node('p', 'Carry your handle into this term to post, reply and send direct messages.', 'hint'),
        button('Carry @' + current.handle + ' into Term ' + visibleEpoch, () => void run(async () => {
          await active.activatePersona(current);
          await loadBoard();
        }, 'Activating handle…', 'Handle activated.')),
      );
    }
    banner.replaceChildren(head, body);
  }

  function renderPersona() {
    byId('persona-card').hidden = !unlocked || !client;
    renderHandleOnboarding();
    const telemetryHandle = byId('telemetry-handle');
    const bar = byId('persona-bar');
    const attribution = byId('post-attribution');
    bar.replaceChildren();
    attribution.replaceChildren();
    const available = hasActivePersona();
    if (telemetryHandle) {
      if (!unlocked || !client) {
        telemetryHandle.hidden = true;
        telemetryHandle.textContent = '';
      } else {
        telemetryHandle.hidden = false;
        telemetryHandle.textContent = available
          ? 'HANDLE @' + persona.handle
          : persona?.status === 'muted'
            ? 'HANDLE @' + persona.handle + ' (MUTED)'
            : allowsAnonymousPosts() ? 'IDENTITY ANONYMOUS' : 'HANDLE REQUIRED';
      }
    }
    if (available) {
      const option = node('option', 'Post as @' + persona.handle);
      option.value = 'persona';
      option.defaultSelected = true;
      attribution.append(option);
    }
    if (allowsAnonymousPosts()) {
      const anonymous = node('option', 'No handle');
      anonymous.value = 'anonymous';
      anonymous.defaultSelected = !available;
      attribution.append(anonymous);
    }
    const attributionLabel = attribution.closest('label');
    if (attributionLabel) attributionLabel.hidden = attribution.options.length === 0;
    const policyNote = byId('post-policy-note');
    if (policyNote) {
      if (client && !available && !allowsAnonymousPosts()) {
        policyNote.textContent = persona?.status === 'muted'
          ? 'Your handle @' + persona.handle + ' is muted. You cannot post while muted.'
          : 'A handle is required to post in this community. Claim or activate one in Membership.';
        policyNote.hidden = false;
      } else {
        policyNote.textContent = '';
        policyNote.hidden = true;
      }
    }
    enable('new-post', canPostWithPolicy());
    if (!client || !persona) return;

    const active = client;
    const current = persona;
    const handleInput = value => {
      const label = node('label', 'Handle');
      const input = node('input');
      Object.assign(input, { value, maxLength: 24, minLength: 3, autocomplete: 'off' });
      label.append(input);
      return { label, input };
    };
    if (current.status === 'unclaimed') {
      const { label, input } = handleInput(current.handle);
      const actions = node('div', undefined, 'actions');
      actions.append(
        button('Reroll', () => {
          let candidate = rollHandle(current.persona_pk, ++rerollAttempt);
          while (takenHandles.has(candidate) || candidate === input.value) candidate = rollHandle(current.persona_pk, ++rerollAttempt);
          input.value = candidate;
        }, 'secondary'),
        button('Claim handle', () => void run(async () => {
          await active.claimPersona({ handle: input.value });
          await loadBoard();
        }, 'Claiming handle…')));
      bar.append(label, actions);
      return;
    }
    if (current.status === 'active' && !current.active_in_epoch) {
      bar.append(button('Carry @' + current.handle + ' into Term ' + visibleEpoch, () => void run(async () => {
        await active.activatePersona(current);
        await loadBoard();
      }, 'Carrying handle into this term…')));
    } else {
      bar.append(node('span', available ? 'Posting as @' + current.handle : '@' + current.handle + ' (muted)', 'badge'));
    }
    if (moderatorHashes.has(current.persona_pk_hash)) bar.append(node('span', 'moderator', 'mod-tag'));
    const details = node('details');
    details.append(node('summary', 'Retire this handle'));
    const body = node('div', undefined, 'stack details-body');
    body.append(node('p', 'Retiring @' + current.handle + ' is permanent: no one can take it again, including you. You can take or carry two handles each term; taking a replacement fails if both are used.', 'hint'));
    const { label, input } = handleInput('');
    input.placeholder = 'Optional new handle';
    const burnReview = node('div', undefined, 'inline-composer');
    const burnAndRotate = () => void run(async () => {
      const handle = input.value.trim() ? normalizeHandle(input.value) : undefined;
      if (handle && (await active.personas()).some(item => item.handle === handle)) {
        throw new Error('Handle already taken');
      }
      await active.burnPersona(current);
      try {
        await active.claimPersona({ handle });
      } finally {
        // A failed replacement must still show that the old persona was permanently burned.
        await loadBoard();
      }
    }, 'Retiring handle and taking a new one…');
    body.append(label, button('Retire and take a new handle', () => reviewAct(burnReview, {
      title: 'Retire handle',
      does: 'Retires @' + current.handle + ' permanently and claims a new handle.',
      affects: 'Members will see @' + current.handle + ' as retired. No one can take it again, including you.',
      final: 'Retiring cannot be undone.',
    }, 'Retire @' + current.handle, burnAndRotate, button), 'danger compact'), burnReview);
    details.append(body);
    bar.append(details);
  }

  async function loadPersonas() {
    const active = client;
    if (!active) { renderPersona(); return []; }
    let [personas, moderators] = await Promise.all([
      active.personas(),
      active.moderators().catch(() => []),
    ]);
    let nextPersona = await active.myPersona(personas);
    if (client !== active) return [];
    // Seamlessly carry an existing active @handle into a newly opened epoch with zero clicks.
    if (nextPersona.status === 'active' && !nextPersona.active_in_epoch && visibleEpoch) {
      const activationKey = visibleEpoch + ':' + nextPersona.persona_pk_hash;
      if (!autoActivatedHandles.has(activationKey)) {
        autoActivatedHandles.add(activationKey);
        try {
          await active.activatePersona(nextPersona);
          if (client !== active) return [];
          personas = await active.personas();
          nextPersona = await active.myPersona(personas);
        } catch {
          // Leave the manual Activate fallback button visible if auto-activation cannot complete.
        }
      }
    }
    if (client !== active) return [];
    moderatorHashes = new Set(moderators);
    takenHandles = new Set(personas.map(item => item.handle));
    personasByHash = new Map(personas.map(item => [item.persona_pk_hash, item]));
    persona = nextPersona;
    if (persona.status === 'unclaimed') {
      persona = personas.findLast(item => item.own && item.status === 'muted') ?? persona;
    }
    renderPersona();
    if (!canModerate()) {
      // Remove controls from inactive tabs too, including any pending confirmation.
      for (const control of document.querySelectorAll('.mod-control, .mod-confirmation')) control.remove();
    }
    return personas;
  }

  function renderActivityCounters() {
    const counts = computeActivityCounts({ replies, introductions, vault, introActivity });
    const byPost = new Map(posts.map(post => [post.post_id, post]));
    let boardUnread = 0;
    let jobsUnread = 0;
    for (const response of replies) {
      if (!counts.unreadResponseIds.has(response.response_id)) continue;
      const post = byPost.get(response.post_id);
      if (jobsEnabled && post?.job) jobsUnread += 1;
      else boardUnread += 1;
    }
    const boardBadge = byId('badge-board');
    if (boardBadge) {
      boardBadge.textContent = boardUnread > 0 ? String(boardUnread) : '';
      boardBadge.hidden = boardUnread === 0;
    }
    const jobsBadge = byId('badge-jobs');
    if (jobsBadge) {
      jobsBadge.textContent = jobsUnread > 0 ? String(jobsUnread) : '';
      jobsBadge.hidden = !jobsEnabled || jobsUnread === 0;
    }
    const messagesBadge = byId('badge-messages');
    if (messagesBadge) {
      messagesBadge.textContent = counts.messagesUnread > 0 ? String(counts.messagesUnread) : '';
      messagesBadge.hidden = counts.messagesUnread === 0;
    }
    return counts;
  }

  async function persistVaultQuietly(active) {
    if (!active || client !== active) return;
    try { await active.saveLocalVault(vault); }
    catch { /* Unavailable localStorage still keeps read state for the active session. */ }
  }

  async function markBoardResponsesSeen(active, mode = 'board') {
    const counts = computeActivityCounts({ replies, introductions, vault, introActivity });
    if (!counts.unreadResponseIds.size) return;
    const byPost = new Map(posts.map(post => [post.post_id, post]));
    const matchingIds = [];
    for (const response of replies) {
      if (!counts.unreadResponseIds.has(response.response_id)) continue;
      const isJob = Boolean(jobsEnabled && byPost.get(response.post_id)?.job);
      if ((mode === 'jobs') === isJob) matchingIds.push(response.response_id);
    }
    if (!matchingIds.length) return;
    vault = {
      ...vault,
      seen: {
        ...vault.seen,
        responses: [...new Set([...vault.seen.responses, ...matchingIds])],
      },
    };
    await persistVaultQuietly(active);
    renderActivityCounters();
  }

  async function markConversationSeen(active, entry, messages, state) {
    const watermark = conversationWatermark(entry, messages, state);
    let changed = false;
    const nextThreads = { ...vault.seen.threads };
    let nextResponses = vault.seen.responses;
    if (watermark && nextThreads[entry.id] !== watermark) {
      nextThreads[entry.id] = watermark;
      changed = true;
    }
    if (entry.kind === ConversationKind.PostIntro && entry.role === 'requester' && entry.response?.response_id
      && !nextResponses.includes(entry.response.response_id)) {
      nextResponses = [...nextResponses, entry.response.response_id];
      changed = true;
    }
    if (!changed) return;
    vault = { ...vault, seen: { responses: nextResponses, threads: nextThreads } };
    await persistVaultQuietly(active);
    renderIntroductions();
  }

  async function refreshIntroStatuses(active, entries) {
    const activeEntries = entries.filter(entry => !entry.ignored).slice(0, 20);
    await Promise.allSettled(activeEntries.map(async entry => {
      const data = entry.kind === ConversationKind.Direct
        ? entry.intro
        : active.introduction(entry.post, entry.response, respondedEpochs.get(entry.post.post_id));
      if (!data) return;
      const state = await active.status(data).catch(error => {
        if (error.status !== 404) throw error;
        return {};
      });
      if (client !== active) return;
      const prev = introActivity.get(entry.id);
      introActivity.set(entry.id, { messages: prev?.messages ?? [], state });
    }));
  }

  async function loadBoard() {
    const active = client;
    if (!active) { renderPersona(); renderContacts(); renderActivityCounters(); return renderBoard(); }
    // Wave 1: launch personas, moderators, vault, comment counts, board, responses,
    // and any already-expanded post threads concurrently in a single RTT.
    const personasPromise = loadPersonas();
    const boardPromise = active.board(personasPromise);
    const responsesPromise = active.responses(boardPromise, personasPromise);
    const expandedBefore = posts.filter(post => expandedPosts.has(post.post_id));
    const preloadedThreadsPromise = Promise.all(expandedBefore.map(async post =>
      [post.post_id, await active.comments(post, personasPromise)]));
    const [personas, loadedVault, counts, current, received, preloadedThreads] = await Promise.all([
      personasPromise,
      active.loadLocalVault(),
      active.commentCounts(),
      boardPromise,
      responsesPromise,
      preloadedThreadsPromise,
    ]);
    if (client !== active) return;
    const loadedByPostId = new Map(preloadedThreads);
    const missingExpanded = current.filter(post => expandedPosts.has(post.post_id) && !loadedByPostId.has(post.post_id));
    if (missingExpanded.length) {
      const extra = await Promise.all(missingExpanded.map(async post =>
        [post.post_id, await active.comments(post, personas)]));
      if (client !== active) return;
      for (const [id, comments] of extra) loadedByPostId.set(id, comments);
    }
    vault = loadedVault;
    if (visibleEpoch) {
      const respondedEntries = Object.entries(vault.responded)
        .map(([key, ids]) => [Number(key), ids])
        .filter(([epochNum]) => epochNum <= visibleEpoch)
        .sort((left, right) => left[0] - right[0]);
      const vaultResponded = [];
      for (const [epochNum, ids] of respondedEntries) {
        for (const id of ids) {
          vaultResponded.push(id);
          respondedEpochs.set(id, epochNum);
        }
      }
      const vaultPeers = Object.entries(vault.dmPeers)
        .filter(([key]) => Number(key) <= visibleEpoch)
        .flatMap(([, hashes]) => hashes);
      responded = parseRespondedPosts([...responded, ...vaultResponded]);
      dmPeers = parseDmPeers([...dmPeers, ...vaultPeers]);
    }
    const discoveryPeers = parseDmPeers([
      ...dmPeers,
      ...vault.contacts.map(item => item.persona_pk_hash),
    ]);
    const deletedResponses = new Set(vault.deleted.responses);
    const deletedMessages = new Set(vault.deleted.messages);
    posts = current;
    commentCounts = counts;
    threads.clear();
    for (const [id, comments] of loadedByPostId) threads.set(id, comments);
    replies = received.filter(item => !deletedResponses.has(item.response_id));
    // Paint Boards immediately after 1 RTT before waiting on DM mailbox fan-out.
    if (selected === 'board') {
      renderBoard();
    }
    const dms = await active.directMessages(personas, discoveryPeers);
    if (client !== active) return;
    directThreads = dms
      .map(thread => ({
        ...thread,
        messages: thread.messages.filter(msg => !deletedMessages.has(msg.msg_id)),
      }))
      .filter(thread => thread.messages.length > 0);
    introductions = buildIntroductionList(posts, replies, responded, directThreads, vault.ignored);
    if (selected === 'introductions') {
      await refreshIntroStatuses(active, introductions);
      if (client !== active) return;
    } else {
      // Refresh intro statuses quietly in the background to update unread badges.
      void refreshIntroStatuses(active, introductions).then(() => {
        if (client !== active) return;
        renderActivityCounters();
      });
    }
    renderBoard();
    renderContacts();
    updateIntroductions();
    if (selected === 'board') await markBoardResponsesSeen(active, 'board');
    else if (selected === 'jobs') await markBoardResponsesSeen(active, 'jobs');
  }

  function visibleIntroductions() {
    return showIgnored ? introductions : introductions.filter(entry => !entry.ignored);
  }

  function updateIntroductions() {
    introductions = buildIntroductionList(posts, replies, responded, directThreads, vault.ignored);
    const ignoredCount = introductions.filter(entry => entry.ignored).length;
    const toggle = byId('toggle-ignored');
    toggle.hidden = ignoredCount === 0;
    toggle.textContent = showIgnored ? 'Hide set aside' : 'Show set aside (' + ignoredCount + ')';
    const visible = visibleIntroductions();
    selectedIntroId = selectIntroduction(visible, selectedIntroId)?.id;
    renderIntroductions();
  }

  function introPeerAuthor(entry) {
    if (entry.kind === ConversationKind.Direct) return entry.peer;
    return entry.role === 'requester' ? entry.response.author : entry.post.author;
  }

  async function toggleIgnoreConversation(conversationId) {
    const active = client;
    if (!active) return;
    const nextIgnored = vault.ignored.includes(conversationId)
      ? vault.ignored.filter(id => id !== conversationId)
      : [...vault.ignored, conversationId];
    vault = { ...vault, ignored: nextIgnored };
    await active.saveLocalVault(vault);
    updateIntroductions();
    await loadIntro();
  }

  async function saveHandleContact(peerAuthor) {
    const active = client;
    if (!active || !peerAuthor?.persona_pk_hash || !peerAuthor.handle) return;
    const filtered = vault.contacts.filter(item => item.persona_pk_hash !== peerAuthor.persona_pk_hash);
    vault = {
      ...vault,
      contacts: [{ persona_pk_hash: peerAuthor.persona_pk_hash, handle: peerAuthor.handle }, ...filtered],
    };
    await active.saveLocalVault(vault);
    renderContacts();
  }

  async function removeContactFromVault(personaPkHash) {
    const active = client;
    if (!active) return;
    vault = { ...vault, contacts: vault.contacts.filter(item => item.persona_pk_hash !== personaPkHash) };
    await active.saveLocalVault(vault);
    renderContacts();
  }

  function renderContacts() {
    const list = byId('contacts-list');
    const count = vault.contacts.length;
    byId('contacts-count').textContent = count + (count === 1 ? ' saved handle' : ' saved handles');
    if (!count) {
      list.replaceChildren(node('p', 'No saved handles yet. Save a @handle from any conversation to message them quickly later.', 'hint'));
      return;
    }
    list.replaceChildren(...vault.contacts.map(item => {
      const live = personasByHash.get(item.persona_pk_hash);
      const card = node('article', undefined, 'contact-card');
      const head = node('div', undefined, 'contact-card-head');
      const title = node('div', undefined, 'admin-row-meta');
      const handleLabel = live ? moderatedAuthorLabel(live) : '@' + item.handle;
      title.append(node('strong', handleLabel));
      if (!live || live.status !== 'active') {
        title.append(node('span', !live ? 'Unknown' : live.status === 'burned' ? 'Retired' : 'Muted', 'muted'));
      }
      const actions = node('div', undefined, 'actions');
      const host = node('div', undefined, 'inline-composer');
      const canMessage = Boolean(live && live.status === 'active' && !live.own);
      const messageBtn = button('Message', () => {
        const directId = directConversationId(item.persona_pk_hash);
        if (directThreads.some(thread => thread.id === directId)) {
          selectedIntroId = directId;
          void run(loadIntro);
          return;
        }
        host.replaceChildren(buildDirectMessageForm(live, live, client));
      });
      messageBtn.disabled = !canMessage;
      actions.append(
        messageBtn,
        button('Remove', () => {
          host.replaceChildren(
            node('span', 'Remove @' + item.handle + ' from saved handles?'),
            button('Confirm remove', () => void run(() => removeContactFromVault(item.persona_pk_hash), 'Removing contact…', 'Contact removed.'), 'danger compact'),
            button('Cancel', () => host.replaceChildren()),
          );
        }, 'danger compact'),
      );
      head.append(title, actions);
      card.append(head, host);
      return card;
    }));
  }

  function renderIntroductions() {
    const counts = renderActivityCounters();
    const visible = visibleIntroductions();
    byId('intro-list').replaceChildren(...visible.map(entry => {
      const row = node('li');
      const unread = counts.unreadThreadIds.has(entry.id);
      const control = button('', () => {
        selectedIntroId = entry.id;
        if (running) {
          reloadIntro = true;
          return;
        }
        void run(loadIntro);
      }, unread ? 'is-unread' : '');
      control.setAttribute('aria-pressed', entry.id === selectedIntroId);
      const subtitle = entry.kind === ConversationKind.Direct
        ? 'Direct' + (entry.ignored ? ' · Set aside' : '') + ' · ' + entry.preview.slice(0, 140)
        : (entry.role === 'requester' ? 'Reply to your post' : 'Your private reply')
          + (entry.ignored ? ' · Set aside' : '')
          + ' · With ' + moderatedAuthorLabel(introPeerAuthor(entry)) + ' · ' + entry.preview.slice(0, 140);
      const titleRow = node('span', undefined, 'intro-title-row');
      if (unread) {
        const dot = node('span', undefined, 'unread-dot');
        dot.setAttribute('aria-label', 'Unread');
        titleRow.append(dot);
      }
      titleRow.append(node('strong', entry.title));
      control.append(titleRow, node('small', subtitle));
      row.append(control);
      return row;
    }));
  }

  function toggleNewDm(force) {
    const panel = byId('new-dm-panel');
    const toggle = byId('toggle-new-dm');
    if (!panel || !toggle) return;
    const open = force === undefined ? panel.hidden : force;
    panel.hidden = !open;
    toggle.setAttribute('aria-expanded', String(open));
    if (open) {
      dmSearchQuery = '';
      selectedDmPeerHash = undefined;
      renderNewDmPicker();
      byId('dm-peer-search')?.focus();
    } else {
      byId('new-dm-body')?.replaceChildren();
    }
  }

  function renderNewDmCompose(host, peer) {
    const active = client;
    if (!active || !peer) {
      host.replaceChildren();
      return;
    }
    const form = node('form', undefined, 'stack new-dm-form');
    form.id = 'new-dm-form';
    const textField = formText('Direct message to @' + peer.handle, 'text', 2);
    const area = textField.querySelector('textarea');
    area.maxLength = 1200;
    area.placeholder = 'Write a direct message…';
    const submit = node('button', 'Send direct message');
    submit.type = 'submit';
    form.append(textField, audienceLine(directAudienceText(peer.handle)), submit);
    const linkGuard = attachLinkGuard({
      form,
      fields: [area],
      policy: linkPolicy,
      surface: LinkSurface.Message,
      insertBefore: submit,
    });
    onSubmit(form, async ({ text }) => {
      linkGuard.assertAllowed();
      await active.sendDirectMessage(peer, text.trim());
      if (client !== active) return;
      await rememberDmPeer(peer.persona_pk_hash);
      selectedIntroId = directConversationId(peer.persona_pk_hash);
      toggleNewDm(false);
      await loadIntroductions();
    }, 'Sending direct message…', 'Direct message sent.');
    host.replaceChildren(form);
    area.focus();
  }

  function renderDmPeerRows(listHost, composeHost) {
    const savedHashes = new Set(vault.contacts.map(item => item.persona_pk_hash));
    const existingThreads = new Set(directThreads.map(thread => thread.id));
    const peers = filterDirectMessagePeers([...personasByHash.values()], dmSearchQuery, savedHashes);
    if (!peers.length) {
      const text = dmSearchQuery.trim()
        ? 'No active handles match "' + dmSearchQuery.trim() + '".'
        : 'No other handles are in use this term yet.';
      listHost.replaceChildren(node('p', text, 'hint'));
      if (!peers.some(item => item.persona_pk_hash === selectedDmPeerHash)) {
        selectedDmPeerHash = undefined;
        composeHost.replaceChildren();
      }
      return;
    }
    listHost.replaceChildren(...peers.map(peer => {
      const directId = directConversationId(peer.persona_pk_hash);
      const hasThread = existingThreads.has(directId);
      const row = button('', () => {
        if (hasThread) {
          selectedIntroId = directId;
          toggleNewDm(false);
          void run(async () => {
            await loadIntro();
            byId('chat-form')?.querySelector('textarea')?.focus();
          });
          return;
        }
        selectedDmPeerHash = peer.persona_pk_hash;
        renderDmPeerRows(listHost, composeHost);
        renderNewDmCompose(composeHost, peer);
      }, 'dm-peer-row');
      row.setAttribute('aria-pressed', String(peer.persona_pk_hash === selectedDmPeerHash));
      row.append(node('span', '@' + peer.handle));
      const tags = node('span', undefined, 'dm-peer-tags');
      if (moderatorHashes.has(peer.persona_pk_hash)) tags.append(node('span', 'moderator', 'mod-tag'));
      if (savedHashes.has(peer.persona_pk_hash)) tags.append(node('span', 'Saved', 'dm-peer-tag'));
      if (hasThread) tags.append(node('span', 'Open thread', 'dm-peer-tag'));
      row.append(tags);
      return row;
    }));
  }

  function renderNewDmPicker() {
    const body = byId('new-dm-body');
    if (!body) return;
    if (!client || !(persona?.status === 'active' && persona.active_in_epoch)) {
      body.replaceChildren(
        node('p', 'Claim or activate a handle in Membership first to send direct messages.', 'hint'),
        button('Manage handle', () => {
          toggleNewDm(false);
          select('membership', true);
        }),
      );
      return;
    }
    const label = node('label', 'Recipient handle');
    label.htmlFor = 'dm-peer-search';
    const search = node('input');
    search.id = 'dm-peer-search';
    search.type = 'search';
    search.placeholder = 'Search handles in use this term…';
    search.autocomplete = 'off';
    search.spellcheck = false;
    search.value = dmSearchQuery;
    label.append(search);
    const listHost = node('div', undefined, 'dm-picker-list');
    listHost.id = 'dm-peer-list';
    listHost.setAttribute('aria-label', 'Handles in use this term');
    const composeHost = node('div');
    composeHost.id = 'new-dm-compose';
    search.addEventListener('input', () => {
      dmSearchQuery = search.value;
      renderDmPeerRows(listHost, composeHost);
    });
    body.replaceChildren(label, listHost, composeHost);
    renderDmPeerRows(listHost, composeHost);
    if (selectedDmPeerHash) {
      const selectedPeer = personasByHash.get(selectedDmPeerHash);
      if (selectedPeer && selectedPeer.status === 'active') {
        renderNewDmCompose(composeHost, selectedPeer);
      }
    }
  }

  async function loadIntroductions() {
    await loadBoard();
    await loadIntro();
  }

  function renderChatBubble(label, text, own, { onDelete } = {}) {
    const bubble = node('div', undefined, 'chat-bubble' + (own ? ' is-own' : ''));
    const meta = node('span', undefined, 'chat-meta');
    meta.append(node('span', label));
    const confirmHost = node('div', undefined, 'inline-confirmation chat-bubble-confirm');
    if (onDelete) {
      const delBtn = button('Delete', () => deleteConfirmation(confirmHost, onDelete, 'message'), 'ghost compact chat-delete-btn');
      delBtn.setAttribute('aria-label', 'Delete message');
      meta.append(delBtn);
    }
    bubble.append(meta, node('p', text));
    if (onDelete) bubble.append(confirmHost);
    return bubble;
  }

  function revealStages(data, state) {
    const requester = data?.role === 'requester';
    const own = requester ? 'req' : 'resp';
    const peer = requester ? 'resp' : 'req';
    const ownDep = Boolean(state['has_' + own + '_deposit']);
    const peerDep = Boolean(state['has_' + peer + '_deposit']);
    const ownAcc = Boolean(state[own + '_accepted']);
    const peerAcc = Boolean(state[peer + '_accepted']);
    const committed = Boolean(state.committed);
    const acked = Boolean(state[own + '_acked']);
    const stages = [
      { num: '01', name: 'Your details', done: ownDep, note: ownDep ? 'Sealed' : 'Not sealed' },
      { num: '02', name: 'Their details', done: peerDep, note: peerDep ? 'Sealed' : 'Not sealed' },
      { num: '03', name: 'Agreement', done: committed, note: committed ? 'Both agreed' : ownAcc ? 'You agreed' : peerAcc ? 'They agreed' : 'Not agreed' },
      { num: '04', name: 'Release', done: acked, note: acked ? 'Cleared' : committed ? 'Released' : 'Not released' },
    ];
    const currentIndex = stages.findIndex(stage => !stage.done);
    return { own, peer, ownDep, peerDep, ownAcc, peerAcc, committed, acked, stages, currentIndex };
  }

  function renderRevealControls(host, {
    service, epoch, data, state, isDirect = false, peerLabel = 'the other member', jobKind = null,
  }) {
    const requester = data.role === 'requester';
    const { own, peer, ownDep, peerDep, committed, acked, stages, currentIndex } = revealStages(data, state);
    const bothDeposited = ownDep && peerDep;
    const includeRecruitingFields = jobsEnabled || Boolean(jobKind);
    const grid = node('div', undefined, 'stage-grid');
    for (const [index, stage] of stages.entries()) {
      const cell = node('div', undefined, 'stage-cell' + (stage.done ? ' is-done' : index === currentIndex ? ' is-current' : ''));
      cell.append(
        node('span', 'Stage ' + stage.num, 'stage-num'),
        node('span', stage.name, 'stage-name'),
        node('span', stage.note, 'stage-note'),
      );
      grid.append(cell);
    }
    host.append(grid);
    if (!requester && !state.has_req_deposit && epoch === visibleEpoch) {
      host.append(node('p', 'You can seal your contact details now, or wait for the other member to seal theirs first.', 'hint'));
    }
    if (!ownDep && epoch === visibleEpoch && client) {
      const form = node('form', undefined, 'stack');
      if (includeRecruitingFields) {
        const nameLabel = node('label', 'Name / Role (optional)');
        const nameInput = node('input');
        Object.assign(nameInput, {
          name: 'name',
          maxLength: 100,
          autocomplete: 'off',
          placeholder: 'e.g. Jordan Smith · Data Director',
        });
        nameLabel.append(nameInput);
        form.append(nameLabel);
      }
      const contactField = formText('Contact details to share', 'contact');
      form.append(contactField);
      if (includeRecruitingFields) {
        const resumeField = formText('Background / Resume summary or link (optional)', 'resume', 3);
        const resumeArea = resumeField.querySelector('textarea');
        resumeArea.required = false;
        resumeArea.maxLength = 500;
        resumeArea.placeholder = 'Recent experience, organizations, or a private resume link (shared only if both accept)';
        form.append(resumeField);
      }
      const submit = node('button', 'Seal my contact details');
      submit.type = 'submit';
      form.append(node('p', 'Your details are released to ' + peerLabel + ' only if you both agree. Until then neither '
        + 'of you can read what the other sealed. To decline later, do nothing.', 'hint'), submit);
      host.append(form);
      onSubmit(form, async ({ name = '', contact, resume = '' }) => {
        const payload = formatRevealPacket({ name, contact, resume });
        await service.deposit(data, payload);
        await loadIntro();
      }, 'Sealing your details…', 'Your details are sealed.');
    } else if (!committed) {
      if (bothDeposited && !state[own + '_accepted']) {
        const review = node('div', undefined, 'inline-composer');
        host.append(button('Agree to release…', () => reviewAct(review, {
          title: 'Agree to release',
          does: 'Agrees to release the details you sealed for ' + peerLabel + '. Release happens once you have both agreed.',
          affects: (state[peer + '_accepted'] ? peerLabel.charAt(0).toUpperCase() + peerLabel.slice(1) + ' has already agreed, so '
            + 'your details are released as soon as you confirm.' : 'If ' + peerLabel + ' never agrees, nothing is released.'),
          final: 'Released details cannot be recalled.',
        }, 'Agree and release my details', () => void run(async () => {
          await service.accept(data, state);
          await loadIntro();
        }, 'Signing acceptance…', 'Acceptance recorded.'), button, ActTone.Normal)), review);
      } else {
        const note = !ownDep
          ? (isDirect
            ? 'Once ' + peerLabel + ' replies in Term ' + visibleEpoch + ', you can start a contact exchange here.'
            : 'This conversation is from an earlier term; contact details can no longer be sealed in it.')
          : bothDeposited ? 'Waiting for the other member to accept.' : 'Waiting for the other member to seal theirs.';
        host.append(node('p', note, 'hint'));
      }
    } else if (acked) {
      host.append(node('p', 'The details you received have been cleared from the community’s service.', 'hint'));
    } else {
      const actions = node('div', undefined, 'actions');
      const value = node('div', undefined, 'contact-value');
      value.hidden = true;
      let revealedContact = '';
      const copyContact = button('Copy details', () => void run(async () => {
        await navigator.clipboard.writeText(revealedContact);
      }, '', 'Details copied. Keep them somewhere of your own, then clear them here.'));
      copyContact.hidden = true;
      const ackReview = node('div', undefined, 'inline-composer');
      const acknowledge = button('Clear received details…', () => reviewAct(ackReview, {
        title: 'Delete received details',
        does: 'Deletes the details ' + peerLabel + ' released to you from the community’s service.',
        final: 'This application will not show them again. Copy them first.',
      }, 'Delete the received details', () => void run(async () => {
        await service.ack(data);
        await loadIntro();
      }, 'Deleting received package…', 'Contact package deleted.'), button), 'danger compact');
      acknowledge.disabled = true;
      const reveal = button('Show released details', () => void run(async () => {
        revealedContact = await service.reveal(data, state);
        const packet = parseRevealPacket(revealedContact);
        if (packet.structured) {
          value.className = 'reveal-packet';
          const rows = [
            ...(packet.name ? [['Name / Role', packet.name]] : []),
            ['Contact', packet.contact],
            ...(packet.resume ? [['Background / Resume', packet.resume]] : []),
          ].map(([labelText, bodyText]) => {
            const row = node('div', undefined, 'reveal-packet-row');
            row.append(node('span', labelText, 'eyebrow'), node('p', bodyText));
            return row;
          });
          value.replaceChildren(...rows);
        } else {
          value.className = 'contact-value';
          value.textContent = packet.contact;
        }
        value.hidden = false;
        reveal.hidden = true;
        copyContact.hidden = false;
        acknowledge.disabled = false;
      }));
      actions.append(reveal, copyContact, acknowledge);
      host.append(node('p', 'Both of you agreed and the details are released. Keep what you received somewhere of your own, then clear it here.', 'hint'), actions, ackReview, value);
    }
  }

  async function loadIntro() {
    const visible = visibleIntroductions();
    const current = selectIntroduction(visible, selectedIntroId);
    selectedIntroId = current?.id;
    renderIntroductions();
    if (!current) {
      if (introDetailVersion === 'empty') return;
      introDetailVersion = 'empty';
      introDetail.replaceChildren(node('p', 'No conversations. One begins when you reply privately to a post, or write to a handle.', 'hint'));
      return;
    }
    const service = client;
    const epoch = visibleEpoch;
    const peerAuthor = introPeerAuthor(current);
    const peerLabel = moderatedAuthorLabel(peerAuthor);
    const isDirect = current.kind === ConversationKind.Direct;
    const data = isDirect
      ? current.intro
      : service.introduction(current.post, current.response, respondedEpochs.get(current.post.post_id));

    let state = {};
    let chatMessages = [];
    if (data) {
      const [statusResult, introMsgs] = await Promise.all([
        service.status(data).catch(error => {
          if (error.status !== 404) throw error;
          return {};
        }),
        isDirect ? Promise.resolve([]) : service.introMessages(data),
      ]);
      const deletedMessages = new Set(vault.deleted.messages);
      state = statusResult;
      chatMessages = introMsgs.filter(msg => !deletedMessages.has(msg.msg_id));
    }
    if (client !== service || selectedIntroId !== current.id || visibleEpoch !== epoch) return;
    introActivity.set(current.id, { messages: chatMessages, state });
    await markConversationSeen(service, current, chatMessages, state);
    if (client !== service || selectedIntroId !== current.id || visibleEpoch !== epoch) return;

    const alreadySaved = Boolean(peerAuthor?.persona_pk_hash && !peerAuthor.own
      && vault.contacts.some(item => item.persona_pk_hash === peerAuthor.persona_pk_hash));
    const introEpoch = data?.epoch ?? current.response?.epoch ?? current.post?.epoch ?? epoch;
    const nextVersion = JSON.stringify([
      current.id,
      current.kind,
      current.title,
      current.ignored,
      epoch,
      introEpoch,
      peerLabel,
      alreadySaved,
      persona?.persona_pk_hash ?? null,
      persona?.status ?? null,
      Boolean(persona?.active_in_epoch),
      canWrite(),
      Boolean(data),
      state,
      isDirect ? current.messages : chatMessages,
    ]);
    if (nextVersion === introDetailVersion) return;

    const detailNodes = [];
    const header = node('div', undefined, 'chat-header');
    const heading = node('div');
    const jobKind = current.post?.job?.kind ?? null;
    const introArchived = !isDirect && introEpoch < visibleEpoch;
    const jobTag = jobKind === JobCardKind.Talent ? 'Talent Pool' : jobKind === JobCardKind.Role ? 'Open Role' : '';
    const subtitle = isDirect
      ? 'Direct message · With ' + peerLabel + ' · Term ' + epoch
      : [
        ...(jobTag ? [jobTag] : []),
        current.role === 'requester' ? 'Reply to your post' : 'Your private reply',
        'With ' + peerLabel,
        'Term ' + introEpoch,
        ...(introArchived ? ['Archived'] : []),
      ].join(' · ');
    heading.append(node('h3', current.title), node('p', subtitle, 'muted'));
    const headerActions = node('div', undefined, 'actions');
    if (peerAuthor?.persona_pk_hash && !peerAuthor.own) {
      const saveBtn = button(alreadySaved ? 'Handle saved ✓' : 'Save @' + peerAuthor.handle, () => void run(async () => {
        await saveHandleContact(peerAuthor);
        saveBtn.textContent = 'Handle saved ✓';
        saveBtn.disabled = true;
      }, 'Saving handle…', '@' + peerAuthor.handle + ' saved to contacts.'));
      saveBtn.disabled = alreadySaved;
      headerActions.append(saveBtn);
    }
    const headerConfirm = node('div', undefined, 'chat-header-confirm');
    headerActions.append(
      button(current.ignored ? 'Return to view' : 'Set aside', () => void run(
        () => toggleIgnoreConversation(current.id),
        'Updating conversation…',
        current.ignored ? 'Conversation returned to view.' : 'Conversation set aside on this device. The other member is not told.',
      )),
      button('Delete', () => deleteConfirmation(
        headerConfirm,
        () => deleteConversation(current, data, chatMessages),
        'conversation',
      ), 'danger compact'),
    );
    header.append(heading, headerActions);
    detailNodes.push(header, headerConfirm);

    const revealSection = node('details', undefined, 'reveal-section');
    revealSection.id = 'intro-reveal-section';
    const hasActivity = Boolean(state.has_req_deposit || state.has_resp_deposit || state.committed);
    revealSection.open = !isDirect || hasActivity;
    const summary = node('summary');
    const summaryLeft = node('span', undefined, 'reveal-summary-left');
    const summaryLabel = state.committed ? 'Exchange real contact · Committed'
      : hasActivity ? 'Exchange real contact · In progress'
        : 'Exchange real contact (double opt-in)';
    summaryLeft.append(node('span', summaryLabel));
    if (data) {
      const { stages, currentIndex } = revealStages(data, state);
      const meter = node('span', undefined, 'meter');
      meter.setAttribute('aria-hidden', 'true');
      for (const [index, stage] of stages.entries()) {
        const seg = node('i');
        if (stage.done) seg.className = 'done';
        else if (index === currentIndex && hasActivity) seg.className = 'active';
        meter.append(seg);
      }
      summaryLeft.append(meter);
    }
    summary.append(summaryLeft);
    revealSection.append(summary);
    const revealBody = node('div', undefined, 'details-body');
    if (data) {
      renderRevealControls(revealBody, {
        service, epoch: data.epoch ?? epoch, data, state, isDirect, peerLabel, jobKind,
      });
    } else {
      revealBody.append(node('p', 'Once ' + peerLabel + ' replies, you can start a double-opt-in contact exchange here.', 'hint'));
    }
    revealSection.append(revealBody);
    detailNodes.push(revealSection);

    const thread = node('div', undefined, 'chat-thread');
    thread.id = 'chat-messages';
    if (isDirect) {
      for (const msg of current.messages) {
        const senderLabel = msg.own ? 'You (@' + msg.sender.handle + ')' : moderatedAuthorLabel(msg.sender);
        thread.append(renderChatBubble(senderLabel, msg.text, msg.own, {
          onDelete: () => deleteSingleMessage(current, data, msg),
        }));
      }
    } else {
      if (current.role === 'requester') {
        thread.append(renderChatBubble(peerLabel + ' · Private reply', current.response.text, false));
      } else {
        thread.append(node('p', 'Your private reply opened this conversation. You can talk here before deciding on a contact exchange.', 'hint'));
      }
      for (const msg of chatMessages) {
        thread.append(renderChatBubble(msg.own ? 'You' : peerLabel, msg.text, msg.own, {
          onDelete: () => deleteSingleMessage(current, data, msg),
        }));
      }
    }
    detailNodes.push(thread);

    const canSendDirect = !isDirect || (persona?.status === 'active' && persona.active_in_epoch);
    const canSendInThread = isDirect ? canSendDirect : introEpoch === visibleEpoch;
    if (epoch === visibleEpoch && client && canSendInThread) {
      const chatForm = node('form', undefined, 'stack chat-form');
      chatForm.id = 'chat-form';
      const field = formText('Message', 'text', 2);
      const area = field.querySelector('textarea');
      area.maxLength = 1200;
      area.placeholder = 'Write a message (up to 8 per day)…';
      const sendBtn = node('button', 'Send message');
      sendBtn.type = 'submit';
      sendBtn.disabled = !canWrite();
      chatForm.append(field, sendBtn);
      detailNodes.push(chatForm);
      const linkGuard = attachLinkGuard({
        form: chatForm,
        fields: [area],
        policy: linkPolicy,
        surface: LinkSurface.Message,
        insertBefore: sendBtn,
      });
      onSubmit(chatForm, async ({ text }) => {
        linkGuard.assertAllowed();
        if (isDirect) {
          await service.sendDirectMessage(current.peer, text.trim());
          await rememberDmPeer(current.peer.persona_pk_hash);
          await loadIntroductions();
        } else {
          await service.sendIntroMessage(data, text.trim());
          await loadIntro();
        }
      }, 'Sending message…', 'Message sent.');
    } else if (isDirect) {
      detailNodes.push(node('p', 'Claim or activate a handle in Membership to reply in direct messages.', 'hint'));
    } else if (introArchived) {
      detailNodes.push(node('p', 'This conversation is from Term ' + introEpoch + ' and can no longer be written in. Send a direct message to continue.', 'hint'));
    }
    introDetailVersion = nextVersion;
    introDetail.replaceChildren(...detailNodes);
  }

  async function loadPolls() {
    const active = client;
    const [, polls] = active ? await Promise.all([loadPersonas(), active.polls()]) : [null, []];
    if (client !== active) return;
    const version = JSON.stringify([polls, canModerate(), persona?.persona_pk_hash, canWrite()]);
    if (version === pollVersion) return;
    pollVersion = version;
    const cards = polls.map(poll => {
      const card = node('article', undefined, 'feed-item');
      const heading = node('div', undefined, 'admin-row-meta');
      heading.append(node('h3', poll.question));
      if (poll.archived) {
        heading.append(node('span', 'Term ' + poll.epoch + ' · closed', 'badge neutral'));
      }
      card.append(heading, node('p', poll.total_votes + ' total votes', 'muted'));
      const footer = node('div', undefined, 'outline-footer');
      const host = node('div', undefined, 'inline-composer');
      contentModerationControls(footer, host, {
        objectType: 'poll', objectId: poll.poll_id, objectEpoch: poll.epoch ?? visibleEpoch,
      });
      card.append(footer, host);
      poll.options.forEach((option, index) => {
        const row = node('div', undefined, 'poll-option');
        const castVote = () => void run(async () => {
          try { await active.vote(poll.poll_id, index); }
          catch (error) {
            if (error.status !== 409 || error.message !== 'Already spent') throw error;
            voted.add(poll.poll_id);
            pollVersion = '';
            await loadPolls();
            throw new Error('You already voted in this poll.');
          }
          voted.add(poll.poll_id);
          pollVersion = '';
          await loadPolls();
        }, 'Proving membership…', 'Vote counted.');
        const vote = button(option, () => reviewAct(host, {
          title: 'Cast vote',
          does: 'Casts your one vote in “' + poll.question + '” for “' + option + '”.',
          affects: 'It is counted with a proof of membership that does not identify you.',
          final: 'A vote cannot be changed or withdrawn.',
        }, 'Cast vote for ' + option, castVote, button, ActTone.Normal));
        vote.disabled = Boolean(poll.archived) || voted.has(poll.poll_id) || !canWrite();
        vote.setAttribute('aria-label', 'Vote for ' + option);
        const count = poll.tallies[index];
        const meter = node('progress');
        meter.max = Math.max(poll.total_votes, 1);
        meter.value = count;
        meter.setAttribute('aria-label', option + ' tally');
        row.append(vote, node('small', count + (count === 1 ? ' vote' : ' votes'), 'muted'), meter);
        card.append(row);
      });
      return card;
    });
    byId('poll-list').replaceChildren(...(cards.length ? cards : [node('p',
      active ? 'No polls yet.' : 'Polls open once your entry is on the roll.', 'hint')]));
  }

  byId('toggle-new-dm')?.addEventListener('click', () => toggleNewDm());
  byId('close-new-dm')?.addEventListener('click', () => toggleNewDm(false));
  byId('toggle-ignored').addEventListener('click', () => {
    showIgnored = !showIgnored;
    updateIntroductions();
    void run(loadIntro);
  });
  byId('refresh-board').addEventListener('click', () => void run(loadBoard, 'Refreshing board…'));
  byId('refresh-intro').addEventListener('click', () => void run(loadIntroductions, 'Refreshing conversations…'));
  byId('refresh-polls').addEventListener('click', () => void run(loadPolls, 'Refreshing tallies…'));
  function toggleCompose(force) {
    const panel = byId('compose-panel');
    const toggle = byId('toggle-compose');
    if (!panel || !toggle) return;
    const open = force === undefined ? panel.hidden : force;
    panel.hidden = !open;
    toggle.setAttribute('aria-expanded', String(open));
    if (open) byId('new-post')?.elements?.title?.focus();
  }
  byId('toggle-compose')?.addEventListener('click', () => toggleCompose());
  byId('close-compose')?.addEventListener('click', () => toggleCompose(false));
  const newPostForm = byId('new-post');
  const newPostLinkGuard = attachLinkGuard({
    form: newPostForm,
    fields: [newPostForm.elements.title, newPostForm.elements.body],
    policy: linkPolicy,
    surface: LinkSurface.Board,
  });
  onSubmit(newPostForm, async ({ category, title, body, attribution }) => {
    if (!client) throw new Error('Board access is unavailable');
    newPostLinkGuard.assertAllowed();
    await client.postBoard({ category, title: title.trim(), body: body.trim(), attribution });
    toggleCompose(false);
    await loadBoard();
  }, 'Generating post proof…', 'Post published.');
  const newPollForm = byId('new-poll');
  const newPollLinkGuard = attachLinkGuard({
    form: newPollForm,
    fields: [newPollForm.elements.question, newPollForm.elements.options],
    policy: linkPolicy,
    surface: LinkSurface.Board,
  });
  onSubmit(newPollForm, async ({ question, options }) => {
    if (!client) throw new Error('Poll access is unavailable');
    newPollLinkGuard.assertAllowed();
    await client.createPoll(question.trim(), options.split('\n').map(option => option.trim()).filter(Boolean));
    await loadPolls();
  }, 'Generating poll proof…', 'Poll published.');

  function toggleShortcuts(force) {
    const panel = byId('board-shortcuts');
    const toggle = byId('toggle-shortcuts');
    if (!panel || !toggle) return;
    const open = force === undefined ? panel.hidden : force;
    panel.hidden = !open;
    toggle.setAttribute('aria-expanded', String(open));
  }
  byId('toggle-shortcuts')?.addEventListener('click', () => toggleShortcuts());

  function syncCursorHighlight(scroll = false) {
    const toggles = [...byId('board-posts').querySelectorAll('.outline-toggle')];
    for (const toggle of toggles) {
      const active = toggle.dataset.cursorKey === cursorKey;
      toggle.parentElement?.classList.toggle('is-cursor', active);
      if (active && scroll) toggle.parentElement?.scrollIntoView({ block: 'nearest' });
    }
    return toggles;
  }

  function moveCursor(move) {
    const toggles = [...byId('board-posts').querySelectorAll('.outline-toggle')];
    const current = toggles.findIndex(toggle => toggle.dataset.cursorKey === cursorKey);
    const next = nextOutlineIndex(toggles.length, current, move);
    if (next < 0) return;
    cursorKey = toggles[next].dataset.cursorKey;
    syncCursorHighlight(true);
  }

  function activeCursorToggle() {
    const toggles = [...byId('board-posts').querySelectorAll('.outline-toggle')];
    if (!toggles.length) return null;
    const found = toggles.find(toggle => toggle.dataset.cursorKey === cursorKey);
    if (found) return found;
    cursorKey = toggles[0].dataset.cursorKey;
    syncCursorHighlight(true);
    return toggles[0];
  }

  function clickCursorFooterButton(actionName) {
    const refreshed = activeCursorToggle();
    const container = refreshed?.parentElement;
    if (!container) return;
    const buttonMatch = [...container.querySelectorAll(':scope > .outline-footer button')]
      .find(control => control.textContent === actionName);
    buttonMatch?.click();
  }

  function openCursorAction(actionName) {
    const toggle = activeCursorToggle();
    if (!toggle) return;
    if (toggle.classList.contains('post-toggle') && toggle.getAttribute('aria-expanded') !== 'true') {
      pendingCursorAction = { key: toggle.dataset.cursorKey, actionName };
      toggle.click();
      return;
    }
    if (toggle.getAttribute('aria-expanded') !== 'true') toggle.click();
    clickCursorFooterButton(actionName);
  }

  function clearPendingG() {
    pendingG = false;
    clearTimeout(pendingGTimer);
  }

  document.addEventListener('keydown', event => {
    if (!unlocked || event.metaKey || event.ctrlKey || event.altKey) return;
    if (event.key === 'Escape') {
      clearPendingG();
      if (isTypingTarget(event.target)) {
        const composerHost = event.target.closest('.inline-composer');
        const insideBoardCompose = Boolean(event.target.closest('#compose-panel'));
        const insideNewDm = Boolean(event.target.closest('#new-dm-panel'));
        event.target.blur();
        if (composerHost) composerHost.replaceChildren();
        if (insideBoardCompose) toggleCompose(false);
        if (insideNewDm) toggleNewDm(false);
        return;
      }
      const newDm = byId('new-dm-panel');
      if (newDm && !newDm.hidden) {
        toggleNewDm(false);
        return;
      }
      const compose = byId('compose-panel');
      if (compose && !compose.hidden) {
        toggleCompose(false);
        return;
      }
      const panel = byId('board-shortcuts');
      if (panel && !panel.hidden) {
        toggleShortcuts(false);
        return;
      }
      for (const host of byId('board-posts').querySelectorAll('.inline-composer')) host.replaceChildren();
      return;
    }
    if (isTypingTarget(event.target)) return;

    if (event.key === 'g') {
      if (selected !== 'board') return;
      event.preventDefault();
      if (pendingG) {
        clearPendingG();
        moveCursor('first');
      } else {
        pendingG = true;
        clearTimeout(pendingGTimer);
        pendingGTimer = setTimeout(clearPendingG, 800);
      }
      return;
    }
    clearPendingG();

    if (/^[1-6]$/u.test(event.key)) {
      if (event.key === '5' && memberRole !== 'admin') return;
      if (event.key === '6' && !jobsEnabled) return;
      event.preventDefault();
      userNavigated = true;
      select(sections[Number(event.key) - 1], true);
      return;
    }
    if (event.key === '?') {
      if (selected !== 'board') select('board');
      event.preventDefault();
      toggleShortcuts();
      return;
    }
    if (selected !== 'board') return;

    switch (event.key) {
      case 'j':
      case 'ArrowDown':
        event.preventDefault();
        moveCursor('down');
        break;
      case 'k':
      case 'ArrowUp':
        event.preventDefault();
        moveCursor('up');
        break;
      case 'G':
        event.preventDefault();
        moveCursor('last');
        break;
      case 'o':
      case 'l':
      case 'Enter': {
        if (event.key === 'Enter' && event.target instanceof Element && event.target.closest('button, a')) return;
        const toggle = activeCursorToggle();
        if (!toggle) return;
        if (event.key === 'l' && toggle.getAttribute('aria-expanded') === 'true') return;
        event.preventDefault();
        toggle.click();
        break;
      }
      case 'h': {
        const toggle = activeCursorToggle();
        if (!toggle) return;
        event.preventDefault();
        if (toggle.getAttribute('aria-expanded') === 'true') {
          toggle.click();
        } else if (toggle.classList.contains('comment-toggle')) {
          const parentToggle = toggle.closest('.board-item')?.querySelector(':scope > .post-toggle');
          if (parentToggle) {
            cursorKey = parentToggle.dataset.cursorKey;
            syncCursorHighlight(true);
          }
        }
        break;
      }
      case 'r':
        event.preventDefault();
        openCursorAction('Reply');
        break;
      case 'e': {
        const toggle = activeCursorToggle();
        if (!toggle) return;
        event.preventDefault();
        openCursorAction('Edit');
        break;
      }
      case 'n':
        event.preventDefault();
        toggleCompose(true);
        break;
      case 'R':
        event.preventDefault();
        byId('refresh-board')?.click();
        break;
      default:
        break;
    }
  });

  function hasUnsavedMessageDraft() {
    if (isTypingTarget(document.activeElement)) return true;
    const picker = byId('new-dm-panel');
    if (picker && !picker.hidden) return true;
    for (const field of introDetail.querySelectorAll('textarea, input')) {
      if (typeof field.value === 'string' && field.value.trim().length > 0) return true;
    }
    return false;
  }

  setInterval(() => {
    if (!unlocked || selected !== 'polls' || !client || running || pollRefreshInFlight) return;
    if (document.visibilityState === 'hidden') return;
    // Background tally refresh must not disable lock or block an imminent vote click.
    pollRefreshInFlight = true;
    void loadPolls().catch(() => {}).finally(() => { pollRefreshInFlight = false; });
  }, 5000);

  setInterval(() => {
    if (!unlocked || selected !== 'introductions' || !client || running || messagesRefreshInFlight) return;
    if (document.visibilityState === 'hidden' || hasUnsavedMessageDraft()) return;
    messagesRefreshInFlight = true;
    void loadIntroductions().catch(() => {}).finally(() => { messagesRefreshInFlight = false; });
  }, 10_000);

  return {
    refreshVisible() {
      if (!unlocked || !client || running) return;
      if (selected === 'introductions') {
        if (messagesRefreshInFlight || hasUnsavedMessageDraft()) return;
        messagesRefreshInFlight = true;
        void loadIntroductions().catch(() => {}).finally(() => { messagesRefreshInFlight = false; });
      } else if (selected === 'polls') {
        if (pollRefreshInFlight) return;
        pollRefreshInFlight = true;
        void loadPolls().catch(() => {}).finally(() => { pollRefreshInFlight = false; });
      } else if (selected === 'board'
        && !isTypingTarget(document.activeElement)
        && byId('compose-panel')?.hidden
        && !byId('board-posts').querySelector('.inline-composer > *')) {
        void run(loadBoard);
      } else if (selected === 'jobs'
        && !isTypingTarget(document.activeElement)
        && byId('talent-compose-panel')?.hidden
        && byId('role-compose-panel')?.hidden
        && !byId('jobs-list')?.querySelector('.inline-composer > *')) {
        void run(loadBoard);
      }
    },
    setMemberRole(role, nextAdmin) {
      const changed = memberRole !== role;
      memberRole = role;
      // Preserve the client reference during background membership refreshes.
      if (changed || !admin) admin = nextAdmin;
      byId('tab-admin').hidden = memberRole !== 'admin';
      if (changed) {
        if (role !== 'admin') {
          adminPanel.clear();
          for (const control of document.querySelectorAll('.mod-control, .mod-confirmation')) control.remove();
        }
        select(selected);
      }
    },
    setPostingPolicy(nextPolicy) {
      applyPostingPolicy(nextPolicy);
    },
    selectIfIdle(section) {
      if (!unlocked || userNavigated) return;
      select(section);
    },
    unlock(memberAuthPubkey, tab = 'board') {
      authPubkey = memberAuthPubkey;
      unlocked = true;
      userNavigated = false;
      byId('member-tabs').hidden = false;
      byId('lock').hidden = false;
      select(tab === 'restore' ? readSavedTab() : tab);
    },
    lock() {
      memberRole = 'member';
      admin = undefined;
      postingPolicy = PostingPolicy.HandleRequired;
      byId('tab-admin').hidden = true;
      adminPanel.clear();
      jobsPanel?.clear();
      unlocked = false;
      try { sessionStorage.removeItem(tabStorageKey); }
      catch { /* Ignore unavailable sessionStorage. */ }
      client = visibleEpoch = authPubkey = responseStorageKey = dmPeersKey = selectedIntroId = undefined;
      introductions = [];
      responded = [];
      respondedEpochs.clear();
      dmPeers = [];
      directThreads = [];
      vault = emptyContactsVault();
      introActivity.clear();
      selectedDmPeerHash = undefined;
      dmSearchQuery = '';
      showIgnored = false;
      storageNotice = '';
      posts = [];
      commentCounts = {};
      expandedPosts.clear();
      expandedComments.clear();
      threads.clear();
      cursorKey = undefined;
      pendingCursorAction = undefined;
      clearPendingG();
      toggleCompose(false);
      toggleNewDm(false);
      toggleShortcuts(false);
      replies = [];
      boardVersion = '';
      introDetailVersion = '';
      pollVersion = '';
      voted.clear();
      for (const id of ['new-post', 'new-poll']) byId(id).reset();
      enable('new-post', false);
      enable('new-poll', false);
      persona = undefined;
      personasByHash = new Map();
      moderatorHashes = new Set();
      takenHandles = new Set();
      autoActivatedHandles.clear();
      rerollAttempt = 0;
      renderPersona();
      renderContacts();
      renderActivityCounters();
      byId('toggle-ignored').hidden = true;
      for (const id of ['board-posts', 'board-responses', 'intro-list', 'intro-detail', 'poll-list']) byId(id).replaceChildren();
      select('membership');
      byId('member-tabs').hidden = true;
      byId('lock').hidden = true;
      writesHeldForTerm = undefined;
      termHold = TermHold.Renewing;
      termNotice('');
    },
    holdForTerm(epoch, reason) {
      if (!client || visibleEpoch === epoch) return;
      if (writesHeldForTerm === epoch && termHold === reason) return;
      writesHeldForTerm = epoch;
      termHold = reason;
      enable('new-post', false);
      enable('new-poll', false);
      for (const control of document.querySelectorAll(
        '#poll-list .poll-option button, #chat-form button[type=submit], #talent-compose-body button[type=submit], #role-compose-body button[type=submit]',
      )) {
        control.disabled = true;
      }
      termNotice(heldForTermText());
    },
    update(next, epoch) {
      if (client === next && visibleEpoch === epoch) return;
      // A renewal into a later term replaces the client but keeps what the member was writing.
      const renewedFrom = client && next && visibleEpoch !== undefined && epoch > visibleEpoch ? visibleEpoch : undefined;
      const keepComposer = renewedFrom !== undefined && !byId('compose-panel').hidden;
      writesHeldForTerm = undefined;
      client = next;
      persona = undefined;
      personasByHash = new Map();
      moderatorHashes = new Set();
      takenHandles = new Set();
      autoActivatedHandles.clear();
      rerollAttempt = 0;
      renderPersona();
      visibleEpoch = epoch;
      selectedIntroId = undefined;
      introductions = [];
      responded = [];
      respondedEpochs.clear();
      dmPeers = [];
      directThreads = [];
      vault = emptyContactsVault();
      introActivity.clear();
      selectedDmPeerHash = undefined;
      dmSearchQuery = '';
      showIgnored = false;
      storageNotice = '';
      responseStorageKey = undefined;
      dmPeersKey = undefined;
      byId('intro-list').replaceChildren();
      introDetail.replaceChildren();
      byId('toggle-ignored').hidden = true;
      toggleNewDm(false);
      renderContacts();
      renderActivityCounters();
      if (client) {
        responseStorageKey = respondedStorageKey(config.deploymentId, epoch, authPubkey);
        dmPeersKey = dmPeersStorageKey(config.deploymentId, epoch, authPubkey);
        try { responded = parseRespondedPosts(JSON.parse(sessionStorage.getItem(responseStorageKey) ?? '[]')); }
        catch { storageNotice = 'This browser cannot keep your private replies across a reload.'; }
        try { dmPeers = parseDmPeers(JSON.parse(sessionStorage.getItem(dmPeersKey) ?? '[]')); }
        catch { dmPeers = []; }
      }
      posts = [];
      commentCounts = {};
      expandedPosts.clear();
      expandedComments.clear();
      threads.clear();
      cursorKey = undefined;
      pendingCursorAction = undefined;
      clearPendingG();
      if (!keepComposer) toggleCompose(false);
      toggleShortcuts(false);
      replies = [];
      boardVersion = '';
      introDetailVersion = '';
      pollVersion = '';
      voted.clear();
      enable('new-post', canPostWithPolicy());
      enable('new-poll', canWrite());
      if (renewedFrom !== undefined) {
        termNotice('Renewed for Term ' + epoch + '. Posts from Term ' + renewedFrom + ' remain readable but can no longer be '
          + 'edited or deleted. Daily allowances restart with the term.' + (keepComposer ? ' Your draft post was kept.' : ''));
      } else if (!client) termNotice('');
      if (!client) select(selected);
      else if (unlocked) {
        if (running) reloadSelected = true;
        else void run(async () => {
          await loadBoard();
          if (selected !== 'membership' && selected !== 'board') reloadSelected = true;
        });
      }
    },
  };
}
