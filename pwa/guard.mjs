import { node } from '../sdk/ui.mjs';

// One review for every act that cannot be undone. It states what the act does, whom it
// affects and that it is final, and its confirming control repeats the act by name, so
// that no grave act happens on a single press of a control labelled with a noun.
//
// `review` is { title, does, affects, final }: plain sentences, each optional except `does`.
// `makeButton(label, onClick, className)` is the caller's button factory, so the confirm
// runs through the caller's own busy/notice handling.
export function reviewAct(host, review, confirmLabel, onConfirm, makeButton) {
  const box = node('div', undefined, 'stack inline-confirmation act-review');
  box.setAttribute('role', 'group');
  if (review.title) box.setAttribute('aria-label', review.title);
  for (const sentence of [review.does, review.affects, review.final]) {
    if (sentence) box.append(node('p', sentence));
  }
  const actions = node('div', undefined, 'actions');
  const confirm = makeButton(confirmLabel, () => {
    host.replaceChildren();
    onConfirm();
  }, 'danger');
  actions.append(confirm, makeButton('Cancel', () => host.replaceChildren(), 'secondary'));
  box.append(actions);
  host.replaceChildren(box);
  confirm.focus();
}
