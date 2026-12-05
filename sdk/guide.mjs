import { hashValue, requireValue, validDeployment } from './crypto.mjs';

export const GuideBlockKind = Object.freeze({
  Heading: 'heading',
  Paragraph: 'paragraph',
  List: 'list',
});

export const MAX_FRONT_DOOR_HEADING = 120;
export const MAX_FRONT_DOOR_BODY = 1200;
export const MAX_INVITE_ONLY_NOTE = 400;
export const MAX_GUIDE_TITLE = 80;
export const MAX_GUIDE_BODY = 16000;
export const MAX_MOTD = 600;
export const DEFAULT_GUIDE_TITLE = 'About';

function expectPlainRecord(raw, allowedKeys, label) {
  requireValue(raw !== null && typeof raw === 'object' && !Array.isArray(raw), 'Invalid ' + label);
  for (const key of Object.keys(raw)) {
    requireValue(allowedKeys.includes(key), 'Unknown ' + label + ' key: ' + key);
  }
  return raw;
}

function cleanText(raw, label, maxLength, { multiline = false, fallback = '' } = {}) {
  if (raw === undefined) return fallback;
  requireValue(typeof raw === 'string', 'Invalid ' + label);
  const normalized = raw.replace(/\r\n?/gu, '\n').trim();
  // Reject ASCII control bytes (C0 + DEL); multiline fields permit LF (\x0a) only.
  const controlPattern = multiline ? /[\x00-\x09\x0b-\x1f\x7f]/u : /[\x00-\x1f\x7f]/u;
  requireValue(!controlPattern.test(normalized), 'Invalid ' + label);
  requireValue(normalized.length <= maxLength, label + ' exceeds maximum length');
  return normalized || fallback;
}

/** Validate pre-unlock front-door copy. Intentionally compact so stewards keep private details inside the Member Guide. */
export function parseFrontDoor(raw) {
  const input = expectPlainRecord(raw ?? {}, ['welcome_heading', 'welcome_body', 'invite_only_note'], 'front door');
  return {
    welcome_heading: cleanText(input.welcome_heading, 'welcome heading', MAX_FRONT_DOOR_HEADING),
    welcome_body: cleanText(input.welcome_body, 'welcome body', MAX_FRONT_DOOR_BODY, { multiline: true }),
    invite_only_note: cleanText(input.invite_only_note, 'invite-only notice', MAX_INVITE_ONLY_NOTE, { multiline: true }),
  };
}

/** Validate the member-only guide/charter payload. */
export function parseMemberGuide(raw) {
  const input = expectPlainRecord(raw ?? {}, ['title', 'body'], 'member guide');
  return {
    title: cleanText(input.title, 'guide title', MAX_GUIDE_TITLE, { fallback: DEFAULT_GUIDE_TITLE }),
    body: cleanText(input.body, 'guide body', MAX_GUIDE_BODY, { multiline: true }),
  };
}

/** Validate the member-only Message of the Day (empty string clears it). */
export function parseMotd(raw) {
  return cleanText(raw, 'message of the day', MAX_MOTD, { multiline: true });
}

/** Validate an admin copy update payload. */
export function parseCommunityCopyUpdate(raw) {
  const input = expectPlainRecord(raw, ['front_door', 'member_guide', 'motd'], 'community copy update');
  return {
    front_door: parseFrontDoor(input.front_door),
    member_guide: parseMemberGuide(input.member_guide),
    motd: parseMotd(input.motd),
  };
}

/** Canonical empty copy document used before an administrator publishes anything. */
export function emptyCommunityCopy() {
  return {
    version: 0,
    updated_at: null,
    front_door: { welcome_heading: '', welcome_body: '', invite_only_note: '' },
    member_guide: { title: DEFAULT_GUIDE_TITLE, body: '' },
    motd: '',
  };
}

/** Parse persisted copy from Directory settings storage. */
export function parseStoredCommunityCopy(raw) {
  if (raw === undefined || raw === null) return emptyCommunityCopy();
  const input = expectPlainRecord(raw, ['version', 'updated_at', 'front_door', 'member_guide', 'motd'], 'stored community copy');
  requireValue(Number.isInteger(input.version) && input.version >= 0, 'Invalid copy version');
  requireValue(
    input.updated_at === null || (Number.isInteger(input.updated_at) && input.updated_at >= 0),
    'Invalid copy timestamp',
  );
  return {
    version: input.version,
    updated_at: input.updated_at,
    front_door: parseFrontDoor(input.front_door),
    member_guide: parseMemberGuide(input.member_guide),
    motd: parseMotd(input.motd),
  };
}

export function hasFrontDoorContent(frontDoor) {
  return Boolean(frontDoor && (frontDoor.welcome_heading || frontDoor.welcome_body || frontDoor.invite_only_note));
}

export function hasMemberGuideContent(guide) {
  return Boolean(guide && guide.body);
}

/**
 * Parse plain-text guide prose into structured heading, list, and paragraph blocks.
 * Renders as plain text only (no HTML or link interpretation).
 */
export function parseGuideBlocks(body) {
  if (!body) return [];
  const normalized = cleanText(body, 'guide body', MAX_GUIDE_BODY, { multiline: true });
  if (!normalized) return [];

  const blocks = [];
  let paragraphLines = [];
  let listItems = [];

  const flushParagraph = () => {
    if (paragraphLines.length === 0) return;
    blocks.push({ kind: GuideBlockKind.Paragraph, text: paragraphLines.join('\n') });
    paragraphLines = [];
  };
  const flushList = () => {
    if (listItems.length === 0) return;
    blocks.push({ kind: GuideBlockKind.List, items: listItems });
    listItems = [];
  };

  for (const rawLine of normalized.split('\n')) {
    const line = rawLine.trim();
    if (!line) {
      flushParagraph();
      flushList();
      continue;
    }
    if (line.startsWith('## ')) {
      flushParagraph();
      flushList();
      const headingText = line.slice(3).trim();
      if (headingText) blocks.push({ kind: GuideBlockKind.Heading, text: headingText });
      continue;
    }
    if (line.startsWith('- ')) {
      flushParagraph();
      const itemText = line.slice(2).trim();
      if (itemText) listItems.push(itemText);
      continue;
    }
    flushList();
    paragraphLines.push(line);
  }
  flushParagraph();
  flushList();
  return blocks;
}

/** Compute the local dismissal key for an active MOTD so revised notices reappear automatically. */
export function motdDismissalKey(deploymentId, motd) {
  requireValue(validDeployment(deploymentId), 'Invalid deploymentId');
  const normalized = parseMotd(motd);
  requireValue(normalized.length > 0, 'Empty MOTD has no dismissal key');
  const digest = hashValue(['proxeny-motd-v1', deploymentId, normalized]);
  return 'proxeny-motd-dismissed:' + deploymentId + ':' + digest.slice(0, 16);
}
