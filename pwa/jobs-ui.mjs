import { LinkPolicy } from '../sdk/config.mjs';
import {
  Availability, availabilityLabel, ExperienceBand, experienceLabel, filterJobCards, isJobActive,
  JOB_TRACKS, JobCardKind, JobStatus, jobStatusLabel, JobVisibility, parseJobPayload,
  WorkType, workTypeLabel,
} from '../sdk/jobs.mjs';
import { LinkSurface } from '../sdk/links.mjs';
import { byId, node } from '../sdk/ui.mjs';
import { attachLinkGuard } from './link-guard.mjs';

function button(label, handler, className = 'secondary compact') {
  const control = node('button', label, className);
  control.type = 'button';
  control.addEventListener('click', handler);
  return control;
}

function selectField(labelText, name, options, selectedValue = '') {
  const label = node('label', labelText);
  const select = node('select');
  select.name = name;
  for (const [value, text] of options) {
    const option = node('option', text);
    option.value = value;
    if (value === selectedValue) option.selected = true;
    select.append(option);
  }
  label.append(select);
  return { label, select };
}

function inputField(labelText, name, { value = '', placeholder = '', required = false, maxLength = 160 } = {}) {
  const label = node('label', labelText);
  const input = node('input');
  Object.assign(input, { name, value, placeholder, required, maxLength });
  label.append(input);
  return { label, input };
}

function textareaField(labelText, name, { value = '', placeholder = '', rows = 4, required = true, maxLength = 2000 } = {}) {
  const label = node('label', labelText);
  const area = node('textarea');
  Object.assign(area, { name, value, placeholder, rows, required, maxLength });
  label.append(area);
  return { label, area };
}

function populateSelect(select, options, includeAllLabel) {
  const previous = select.value;
  const items = [];
  if (includeAllLabel) {
    const all = node('option', includeAllLabel);
    all.value = '';
    items.push(all);
  }
  for (const [value, label] of options) {
    const option = node('option', label);
    option.value = value;
    items.push(option);
  }
  select.replaceChildren(...items);
  if (previous && items.some(opt => opt.value === previous)) {
    select.value = previous;
  }
}

export function jobsUi({
  run,
  getClient,
  getVisibleEpoch,
  linkPolicy = LinkPolicy.Plain,
  reloadBoard,
  openIntro,
  allowsAnonymousPosts,
  hasActivePersona,
  getPersona,
  moderatedAuthorLabel,
  contentModerationControls,
  personActionsFor,
  authorActionMenu,
  deleteConfirmation,
  composer,
  responseAttributionSelect,
  recordResponded,
  onDeleteResponse,
}) {
  let subview = JobCardKind.Talent;
  let activeComposer = null; // null | JobCardKind.Talent | JobCardKind.Role
  let filterTrack = '';
  let filterExperience = '';
  let filterWorkType = '';
  let filterQuery = '';
  let showClosed = false;
  let lastSnapshot = { posts: [], replies: [], unreadResponseIds: new Set(), respondedPostIds: new Set() };
  let lastVersion = '';

  const trackOptions = JOB_TRACKS.map(track => [track, track]);
  const experienceOptions = Object.values(ExperienceBand).map(value => [value, experienceLabel(value)]);
  const workTypeOptions = Object.values(WorkType).map(value => [value, workTypeLabel(value)]);
  const availabilityOptions = Object.values(Availability).map(value => [value, availabilityLabel(value)]);

  populateSelect(byId('jobs-filter-track'), trackOptions, 'All tracks');
  populateSelect(byId('jobs-filter-experience'), experienceOptions, 'All experience');
  populateSelect(byId('jobs-filter-work-type'), workTypeOptions, 'All types');

  function setComposePanel(kind) {
    activeComposer = activeComposer === kind ? null : kind;
    const talentPanel = byId('talent-compose-panel');
    const rolePanel = byId('role-compose-panel');
    const talentBody = byId('talent-compose-body');
    const roleBody = byId('role-compose-body');
    byId('toggle-talent-compose')?.setAttribute('aria-expanded', String(activeComposer === JobCardKind.Talent));
    byId('toggle-role-compose')?.setAttribute('aria-expanded', String(activeComposer === JobCardKind.Role));
    if (talentPanel) talentPanel.hidden = activeComposer !== JobCardKind.Talent;
    if (rolePanel) rolePanel.hidden = activeComposer !== JobCardKind.Role;
    if (activeComposer === JobCardKind.Talent && talentBody) {
      renderComposeForm(talentBody, JobCardKind.Talent);
      subview = JobCardKind.Talent;
      render(lastSnapshot);
    } else {
      talentBody?.replaceChildren();
    }
    if (activeComposer === JobCardKind.Role && roleBody) {
      renderComposeForm(roleBody, JobCardKind.Role);
      subview = JobCardKind.Role;
      render(lastSnapshot);
    } else {
      roleBody?.replaceChildren();
    }
  }

  function buildJobForm({ kind, initialPost = null, submitLabel, onCancel, onSave }) {
    const form = node('form', undefined, 'stack');
    const isTalent = kind === JobCardKind.Talent;
    const initialJob = initialPost?.job;

    if (isTalent) {
      form.append(node(
        'p',
        'Readable by every member of this community, past and future, and by whoever runs its Directory. Do not include your name, current employer, or identifying dates; share your full resume only after a contact exchange.',
        'hint',
      ));
    }

    const titleObj = inputField(isTalent ? 'Headline' : 'Role title', 'title', {
      value: initialPost?.title ?? '',
      placeholder: isTalent
        ? 'e.g. Senior Campaign Data Director · Quantitative & Polling'
        : 'e.g. Deputy Research Director',
      required: true,
      maxLength: 160,
    });
    const grid = node('div', undefined, 'compose-grid');
    grid.append(
      selectField('Track', 'track', trackOptions, initialJob?.track ?? JOB_TRACKS[0]).label,
      selectField('Experience', 'experience', experienceOptions, initialJob?.experience ?? ExperienceBand.Senior).label,
      selectField('Work type', 'work_type', workTypeOptions, initialJob?.work_type ?? WorkType.FullTime).label,
      isTalent
        ? selectField('Availability', 'availability', availabilityOptions, initialJob?.availability ?? Availability.Active).label
        : inputField('Compensation (optional)', 'compensation', {
          value: initialJob?.compensation ?? '',
          placeholder: 'e.g. \$120k–\$145k',
          maxLength: 80,
        }).label,
    );
    const metaGrid = node('div', undefined, 'compose-grid');
    metaGrid.append(
      inputField('Location / Remote', 'location', {
        value: initialJob?.location ?? '',
        placeholder: 'e.g. Remote (US) or Washington, DC',
        required: true,
        maxLength: 80,
      }).label,
      inputField('Skills (comma-separated)', 'skills', {
        value: initialJob?.skills?.join(', ') ?? '',
        placeholder: 'e.g. python, polling, campaign finance',
        required: true,
        maxLength: 240,
      }).label,
    );
    const bodyObj = textareaField(isTalent ? 'Anonymized background' : 'Role description', 'body', {
      value: initialPost?.body ?? '',
      placeholder: isTalent
        ? 'Summarize your experience, notable projects, and what roles fit best without identifying yourself…'
        : 'Describe the team, responsibilities, clearance/background expectations, and timeline…',
      rows: 4,
      required: true,
    });

    form.append(titleObj.label, grid, metaGrid);

    if (!initialPost) {
      const attrLabel = node('label', 'Posting identity');
      const attrSelect = node('select');
      attrSelect.name = 'attribution';
      const activePersona = hasActivePersona();
      if (allowsAnonymousPosts()) {
        const anon = node('option', isTalent
          ? 'Post anonymously (recommended — unlinkable from @handle)'
          : 'Post anonymously');
        anon.value = 'anonymous';
        anon.selected = isTalent || !activePersona;
        attrSelect.append(anon);
      }
      if (activePersona) {
        const named = node('option', 'Post as @' + getPersona().handle);
        named.value = 'persona';
        named.selected = !isTalent && !allowsAnonymousPosts();
        if (!allowsAnonymousPosts() && isTalent) {
          form.append(node('p', 'Note: this community requires handles for posts. Your Talent Card will carry your @handle.', 'hint'));
        }
        attrSelect.append(named);
      }
      if (attrSelect.options.length > 0) {
        attrLabel.append(attrSelect);
        form.append(attrLabel);
      } else {
        form.append(node('p', 'Claim or activate an @handle in Membership first to post.', 'hint'));
      }
    }

    const errBox = node('p', '', 'notice error');
    errBox.setAttribute('role', 'alert');
    errBox.hidden = true;
    form.append(bodyObj.label, errBox);
    const submit = node('button', submitLabel);
    submit.type = 'submit';
    const actions = node('div', undefined, 'actions');
    actions.append(submit);
    if (onCancel) actions.append(button('Cancel', onCancel));
    form.append(actions);
    const linkGuard = attachLinkGuard({
      form,
      fields: [titleObj.input, bodyObj.area],
      policy: linkPolicy,
      surface: LinkSurface.Board,
      insertBefore: errBox,
    });

    form.addEventListener('submit', event => {
      event.preventDefault();
      const data = Object.fromEntries(new FormData(form));
      errBox.hidden = true;
      errBox.textContent = '';
      void run(async () => {
        submit.disabled = true;
        submit.textContent = 'Saving…';
        try {
          linkGuard.assertAllowed();
          const job = parseJobPayload({
            v: 1,
            kind,
            track: data.track,
            experience: data.experience,
            work_type: data.work_type,
            location: data.location,
            skills: data.skills,
            status: initialJob?.status ?? JobStatus.Open,
            ...(isTalent ? { availability: data.availability } : { compensation: data.compensation }),
          });
          await onSave({
            title: data.title,
            body: data.body,
            attribution: data.attribution,
            job,
          });
        } catch (error) {
          errBox.textContent = error.message || 'Could not save.';
          errBox.hidden = false;
          submit.disabled = false;
          submit.textContent = submitLabel;
          throw error;
        }
      }, 'Encrypting & publishing…', isTalent ? 'Talent profile saved.' : 'Role saved.');
    });

    return form;
  }

  function renderComposeForm(host, kind) {
    const active = getClient();
    const canSubmit = Boolean(active) && (allowsAnonymousPosts() || hasActivePersona());
    const form = buildJobForm({
      kind,
      submitLabel: kind === JobCardKind.Talent ? 'Publish talent profile' : 'Publish open role',
      onCancel: () => setComposePanel(null),
      onSave: async ({ title, body, attribution, job }) => {
        const current = getClient();
        if (!current) throw new Error('Unlock membership to post');
        await current.postBoard({ title, body, attribution, job });
        setComposePanel(null);
        await reloadBoard();
      },
    });
    const submitBtn = form.querySelector('button[type=submit]');
    if (submitBtn) submitBtn.disabled = !canSubmit;
    host.replaceChildren(form);
  }

  function renderOutreachForm(post, host) {
    const active = getClient();
    if (!active) return;
    const isTalent = post.job.kind === JobCardKind.Talent;
    const submitLabel = isTalent ? 'Send private pitch' : 'Send private inquiry';
    const form = node('form', undefined, 'stack');
    const attrLabel = node('label', 'Your identity');
    attrLabel.append(responseAttributionSelect());
    const noteField = textareaField(
      isTalent ? 'Private pitch to candidate' : 'Private application / inquiry',
      'text',
      {
        rows: 3,
        maxLength: 400,
        placeholder: isTalent
          ? 'Share role scope, timeline, and why their background matches. Neither identity is revealed unless you both accept later.'
          : 'Share relevant experience and availability. Your name/resume stays private until mutual introduction.',
      },
    );
    const errBox = node('p', '', 'notice error');
    errBox.setAttribute('role', 'alert');
    errBox.hidden = true;
    const submit = node('button', submitLabel);
    submit.type = 'submit';
    form.append(attrLabel, noteField.label, errBox, submit);
    const linkGuard = attachLinkGuard({
      form,
      fields: [noteField.area],
      policy: linkPolicy,
      surface: LinkSurface.Message,
      insertBefore: errBox,
    });
    form.addEventListener('submit', event => {
      event.preventDefault();
      const data = Object.fromEntries(new FormData(form));
      errBox.hidden = true;
      errBox.textContent = '';
      void run(async () => {
        submit.disabled = true;
        submit.textContent = 'Sending…';
        try {
          linkGuard.assertAllowed();
          await active.respond(post, data.text.trim(), { attribution: data.attribution });
          if (!post.own) await recordResponded(active, post.post_id);
          // Close the inline composer immediately so a slow refresh cannot invite duplicate submits.
          host.replaceChildren();
          await reloadBoard();
        } catch (error) {
          errBox.textContent = error.message || 'Could not send message.';
          errBox.hidden = false;
          submit.disabled = false;
          submit.textContent = submitLabel;
          throw error;
        }
      }, 'Encrypting private message…', 'Sent privately. Track replies and resume reveal inside Messages.');
    });
    composer(host, form);
  }

  function renderEditForm(post, host) {
    const active = getClient();
    if (!active) return;
    const form = buildJobForm({
      kind: post.job.kind,
      initialPost: post,
      submitLabel: 'Save changes',
      onCancel: () => host.replaceChildren(),
      onSave: async ({ title, body, job }) => {
        await active.editBoard(post, { title, body, job });
        host.replaceChildren();
        await reloadBoard();
      },
    });
    host.replaceChildren(form);
  }

  function toggleStatus(post) {
    const active = getClient();
    if (!active) return;
    const nextStatus = isJobActive(post.job)
      ? (post.job.kind === JobCardKind.Talent ? JobStatus.Paused : JobStatus.Filled)
      : JobStatus.Open;
    void run(async () => {
      await active.editBoard(post, {
        title: post.title,
        body: post.body,
        job: { ...post.job, status: nextStatus },
      });
      await reloadBoard();
    }, 'Updating status…', 'Status updated.');
  }

  function renderCard(post, respondedPostIds = new Set()) {
    const active = getClient();
    const job = post.job;
    const isTalent = job.kind === JobCardKind.Talent;
    const isOpen = isJobActive(job);
    const card = node('article', undefined, 'card job-card' + (isOpen ? '' : ' is-closed'));
    const bodyWrap = node('div', undefined, 'panel-body');

    const head = node('div', undefined, 'job-card-head');
    head.append(
      node('h3', post.title),
      node('span', jobStatusLabel(job), 'badge' + (isOpen ? '' : ' neutral')),
    );

    const chips = node('div', undefined, 'job-chips');
    for (const text of [
      job.track,
      experienceLabel(job.experience),
      workTypeLabel(job.work_type),
      job.location,
      ...(job.compensation ? [job.compensation] : []),
      ...(post.archived ? ['Epoch ' + post.epoch] : []),
    ]) {
      chips.append(node('span', text, 'job-chip'));
    }

    const skills = node('div', undefined, 'job-skills');
    for (const skill of job.skills) {
      skills.append(node('span', skill, 'job-skill'));
    }

    const summary = node('p', post.body, 'job-summary');
    const footer = node('div', undefined, 'outline-footer');
    const host = node('div', undefined, 'inline-composer');

    const personActions = personActionsFor({ post, author: post.author });
    const authorText = moderatedAuthorLabel(post.author);
    if (personActions.length) {
      const meta = node('span', undefined, 'outline-meta');
      const trigger = button(authorText, () => authorActionMenu({ post, author: post.author, host }), 'handle-trigger');
      trigger.setAttribute('aria-label', 'Actions for ' + authorText);
      meta.append(trigger, ...(post.own ? [node('span', ' · Your listing')] : []));
      footer.append(meta);
    } else {
      footer.append(node('small', post.own ? authorText + ' · Your listing' : authorText, 'muted'));
    }

    if (!post.own && isOpen) {
      if (respondedPostIds.has(post.post_id)) {
        footer.append(
          node('span', isTalent ? 'Pitch sent ✓' : 'Inquiry sent ✓', 'badge'),
          button('Open in Messages', () => openIntro(post), 'secondary compact'),
        );
      } else {
        footer.append(button(
          isTalent ? 'Reach out privately' : 'Apply / Inquire privately',
          () => renderOutreachForm(post, host),
          'compact',
        ));
      }
    }
    if (post.editable) {
      footer.append(
        button('Edit', () => renderEditForm(post, host)),
        button(
          isOpen
            ? (isTalent ? 'Pause profile' : 'Mark filled')
            : (isTalent ? 'Reopen profile' : 'Reopen role'),
          () => toggleStatus(post),
        ),
      );
    }
    if (post.deletable) {
      footer.append(button('Delete', () => deleteConfirmation(host, async () => {
        await active.deleteBoard(post);
        await reloadBoard();
      }, isTalent ? 'talent profile' : 'role')));
    }
    contentModerationControls(footer, host, {
      objectType: 'board_post',
      objectId: post.post_id,
      objectEpoch: post.epoch ?? getVisibleEpoch(),
    });

    bodyWrap.append(head, chips, skills, summary, footer, host);
    card.append(bodyWrap);
    return card;
  }

  function render({
    posts = [],
    replies = [],
    unreadResponseIds = new Set(),
    respondedPostIds = new Set(),
  } = lastSnapshot) {
    lastSnapshot = { posts, replies, unreadResponseIds, respondedPostIds };
    const jobPosts = posts.filter(post => Boolean(post.job));
    const talentTotal = jobPosts.filter(post => post.job.kind === JobCardKind.Talent && isJobActive(post.job)).length;
    const roleTotal = jobPosts.filter(post => post.job.kind === JobCardKind.Role && isJobActive(post.job)).length;

    const talentTab = byId('jobs-subview-talent');
    const rolesTab = byId('jobs-subview-roles');
    if (talentTab) {
      talentTab.textContent = 'Talent Pool (' + talentTotal + ')';
      talentTab.setAttribute('aria-pressed', String(subview === JobCardKind.Talent));
    }
    if (rolesTab) {
      rolesTab.textContent = 'Open Roles (' + roleTotal + ')';
      rolesTab.setAttribute('aria-pressed', String(subview === JobCardKind.Role));
    }

    const version = JSON.stringify([
      subview, filterTrack, filterExperience, filterWorkType, filterQuery, showClosed,
      jobPosts, replies, [...unreadResponseIds].sort(), [...respondedPostIds].sort(),
    ]);
    if (version === lastVersion) return;
    lastVersion = version;

    const matching = filterJobCards(jobPosts, {
      kind: subview,
      track: filterTrack,
      experience: filterExperience,
      workType: filterWorkType,
      query: filterQuery,
      visibility: showClosed ? JobVisibility.IncludeClosed : JobVisibility.ActiveOnly,
    });

    const cards = matching.map(post => renderCard(post, respondedPostIds));
    const emptyText = subview === JobCardKind.Talent
      ? 'No matching anonymous talent profiles yet.'
      : 'No matching open roles yet.';
    byId('jobs-list')?.replaceChildren(...(cards.length ? cards : [node('p', emptyText, 'hint')]));

    const byPost = new Map(jobPosts.map(post => [post.post_id, post]));
    const jobResponses = replies.map(response => {
      const post = byPost.get(response.post_id);
      if (!post) return null;
      const card = node('article', undefined, 'feed-item');
      const heading = node('div', undefined, 'admin-row-meta');
      heading.append(
        node('span', post.job.kind === JobCardKind.Talent ? 'Pitch' : 'Application', 'badge neutral'),
        node('h3', post.title),
      );
      if (unreadResponseIds.has(response.response_id)) {
        heading.append(node('span', 'New', 'badge'));
      }
      const confirmHost = node('div', undefined, 'inline-composer');
      const actions = node('div', undefined, 'actions');
      actions.append(button('Open introduction', () => openIntro(post, response)));
      if (onDeleteResponse) {
        actions.append(button(
          'Delete',
          () => deleteConfirmation(
            confirmHost,
            () => onDeleteResponse(post, response),
            post.job.kind === JobCardKind.Talent ? 'pitch' : 'application',
          ),
          'danger compact',
        ));
      }
      card.append(
        heading,
        node('small', 'From ' + moderatedAuthorLabel(response.author), 'muted'),
        node('p', response.text),
        actions,
        confirmHost,
      );
      return card;
    }).filter(Boolean);
    byId('jobs-responses')?.replaceChildren(...(jobResponses.length
      ? jobResponses
      : [node('p', 'No private pitches or applications yet.', 'hint')]));
  }

  byId('jobs-subview-talent')?.addEventListener('click', () => {
    subview = JobCardKind.Talent;
    render(lastSnapshot);
  });
  byId('jobs-subview-roles')?.addEventListener('click', () => {
    subview = JobCardKind.Role;
    render(lastSnapshot);
  });
  byId('toggle-talent-compose')?.addEventListener('click', () => setComposePanel(JobCardKind.Talent));
  byId('toggle-role-compose')?.addEventListener('click', () => setComposePanel(JobCardKind.Role));
  byId('refresh-jobs')?.addEventListener('click', () => void run(reloadBoard, 'Refreshing jobs board…'));

  byId('jobs-search')?.addEventListener('input', event => {
    filterQuery = event.currentTarget.value;
    render(lastSnapshot);
  });
  byId('jobs-filter-track')?.addEventListener('change', event => {
    filterTrack = event.currentTarget.value;
    render(lastSnapshot);
  });
  byId('jobs-filter-experience')?.addEventListener('change', event => {
    filterExperience = event.currentTarget.value;
    render(lastSnapshot);
  });
  byId('jobs-filter-work-type')?.addEventListener('change', event => {
    filterWorkType = event.currentTarget.value;
    render(lastSnapshot);
  });
  byId('jobs-show-closed')?.addEventListener('change', event => {
    showClosed = event.currentTarget.checked;
    render(lastSnapshot);
  });

  return {
    render,
    clear() {
      subview = JobCardKind.Talent;
      filterTrack = '';
      filterExperience = '';
      filterWorkType = '';
      filterQuery = '';
      showClosed = false;
      lastVersion = '';
      lastSnapshot = { posts: [], replies: [], unreadResponseIds: new Set(), respondedPostIds: new Set() };
      setComposePanel(null);
      if (byId('jobs-search')) byId('jobs-search').value = '';
      if (byId('jobs-filter-track')) byId('jobs-filter-track').value = '';
      if (byId('jobs-filter-experience')) byId('jobs-filter-experience').value = '';
      if (byId('jobs-filter-work-type')) byId('jobs-filter-work-type').value = '';
      if (byId('jobs-show-closed')) byId('jobs-show-closed').checked = false;
      byId('jobs-list')?.replaceChildren();
      byId('jobs-responses')?.replaceChildren();
    },
  };
}
