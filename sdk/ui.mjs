import { GuideBlockKind } from './guide.mjs';

export const byId = id => document.getElementById(id);
export function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}
export function message(text, error = false) {
  const element = byId('message');
  element.textContent = text;
  element.hidden = !text;
  element.classList.toggle('error', error);
}

/** Render parsed plain-text guide blocks into a container using textContent only. */
export function renderGuideBlocks(container, blocks, emptyText = '') {
  if (!container) return;
  if (!blocks || blocks.length === 0) {
    if (emptyText) container.replaceChildren(node('p', emptyText, 'hint'));
    else container.replaceChildren();
    return;
  }
  const elements = blocks.map(block => {
    switch (block.kind) {
      case GuideBlockKind.Heading:
        return node('h4', block.text);
      case GuideBlockKind.List: {
        const list = node('ul');
        for (const item of block.items) list.append(node('li', item));
        return list;
      }
      case GuideBlockKind.Paragraph:
        return node('p', block.text);
      default:
        throw new Error('Unknown guide block kind: ' + block.kind);
    }
  });
  container.replaceChildren(...elements);
}
