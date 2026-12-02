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
