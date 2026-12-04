import {
  assertLinksAllowed, cleanTrackingParamsInText, ComposerLinkStatus, inspectComposerFields,
} from '../sdk/links.mjs';
import { node } from '../sdk/ui.mjs';

/**
 * Attach a non-blocking privacy guardrail (or disallow notice) to a composer form.
 */
export function attachLinkGuard({ form, fields, policy, surface, insertBefore = null }) {
  const watched = fields.filter(Boolean);
  const box = node('div', undefined, 'link-guard');
  box.setAttribute('role', 'status');
  box.setAttribute('aria-live', 'polite');
  box.hidden = true;

  const textEl = node('p', '', 'link-guard-text');
  const actionsEl = node('div', undefined, 'link-guard-actions');
  actionsEl.hidden = true;

  const cleanBtn = node('button', 'Clean tracking params', 'secondary compact');
  cleanBtn.type = 'button';
  actionsEl.append(cleanBtn);
  box.append(textEl, actionsEl);

  const anchor = insertBefore
    ?? form.querySelector(':scope > .actions')
    ?? form.querySelector(':scope > button[type="submit"]')
    ?? form.querySelector('button[type="submit"]');
  if (anchor?.parentElement) {
    anchor.parentElement.insertBefore(box, anchor);
  } else {
    form.append(box);
  }

  function currentValues() {
    return watched.map(field => (typeof field.value === 'string' ? field.value : ''));
  }

  function refresh() {
    const result = inspectComposerFields({
      fields: currentValues(),
      policy,
      surface,
    });
    if (result.status === ComposerLinkStatus.Clear) {
      box.hidden = true;
      box.classList.remove('is-blocked');
      textEl.textContent = '';
      actionsEl.hidden = true;
      return result;
    }
    box.hidden = false;
    box.classList.toggle('is-blocked', result.status === ComposerLinkStatus.Blocked);
    textEl.textContent = result.message;
    actionsEl.hidden = !(result.status === ComposerLinkStatus.Warn && result.removableParamCount > 0);
    return result;
  }

  cleanBtn.addEventListener('click', () => {
    for (const field of watched) {
      if (typeof field.value !== 'string') continue;
      const cleaned = cleanTrackingParamsInText(field.value);
      if (cleaned.text !== field.value) {
        field.value = cleaned.text;
      }
    }
    refresh();
  });

  for (const field of watched) {
    field.addEventListener('input', refresh);
  }
  form.addEventListener('reset', () => {
    setTimeout(refresh, 0);
  });

  refresh();

  return {
    element: box,
    refresh,
    assertAllowed: () => assertLinksAllowed({ fields: currentValues(), policy, surface }),
  };
}
