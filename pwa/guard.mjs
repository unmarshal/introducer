import { node } from '../sdk/ui.mjs';

// Whether an irreversible act is ordinary (casting a vote, agreeing to release) or destructive.
export const ActTone = Object.freeze({
  Normal: 'normal',
  Destructive: 'destructive',
});

// One review for every act that cannot be undone. It states what the act does, whom it
// affects and that it is final, and its confirming control repeats the act by name, so
// that no grave act happens on a single press of a control labelled with a noun.
//
// `review` is { title, does, affects, final }: plain sentences, each optional except `does`.
// `makeButton(label, onClick, className)` is the caller's button factory, so the confirm
// runs through the caller's own busy/notice handling.
export function reviewAct(host, review, confirmLabel, onConfirm, makeButton, tone = ActTone.Destructive) {
  const box = node(
    'div',
    undefined,
    'stack inline-confirmation act-review' + (tone === ActTone.Destructive ? ' is-destructive' : ''),
  );
  box.setAttribute('role', 'group');
  if (review.title) box.setAttribute('aria-label', review.title);
  for (const sentence of [review.does, review.affects, review.final]) {
    if (sentence) box.append(node('p', sentence));
  }
  const actions = node('div', undefined, 'actions');
  const confirm = makeButton(confirmLabel, () => {
    host.replaceChildren();
    onConfirm();
  }, tone === ActTone.Destructive ? 'danger' : '');
  actions.append(confirm, makeButton('Cancel', () => host.replaceChildren(), 'secondary'));
  box.append(actions);
  host.replaceChildren(box);
  confirm.focus();
}
