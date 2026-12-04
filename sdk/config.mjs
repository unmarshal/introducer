import { isHex, requireValue, validDeployment } from './crypto.mjs';
import { coordinatorEndpoint } from './member.mjs';

export const OnboardingMode = Object.freeze({
  InviteOnly: 'invite-only',
  Manual: 'manual',
  Open: 'open',
});

export const LinkPolicy = Object.freeze({
  Plain: 'plain',
  Disallow: 'disallow',
});

export function canGenerateNewPhrase({ onboardingMode, hasPendingInvite }) {
  switch (onboardingMode) {
    case OnboardingMode.InviteOnly:
      return Boolean(hasPendingInvite);
    case OnboardingMode.Manual:
    case OnboardingMode.Open:
      return true;
    default:
      throw new Error('Invalid onboardingMode');
  }
}

function object(raw, keys, label) {
  requireValue(raw !== null && typeof raw === 'object' && !Array.isArray(raw), 'Invalid ' + label);
  for (const key of Object.keys(raw)) requireValue(keys.includes(key), 'Unknown ' + label + ' key: ' + key);
  return raw;
}

function text(raw, label, min, max) {
  requireValue(typeof raw === 'string', 'Invalid ' + label);
  const value = raw.trim();
  requireValue(value.length >= min && value.length <= max, 'Invalid ' + label + ' length');
  requireValue(!/[\x00-\x1f\x7f]/u.test(value), 'Invalid ' + label);
  return value;
}

function color(raw, label) {
  requireValue(typeof raw === 'string' && raw.length === 7 && /^#[0-9a-f]{6}$/iu.test(raw), 'Invalid ' + label);
  return raw;
}

function imagePath(raw, extensions, label) {
  requireValue(typeof raw === 'string', 'Invalid ' + label);
  // A restricted literal path also rules out encoded traversal and URL parser repairs.
  requireValue(/^\.\/(?:[a-z0-9_-]+\/)*[a-z0-9_-][a-z0-9_.-]*$/iu.test(raw), 'Unsafe ' + label + ' path');
  requireValue(!raw.includes('..'), 'Unsafe ' + label + ' path');
  requireValue(extensions.includes(raw.split('.').at(-1).toLowerCase()), 'Invalid ' + label + ' extension');
  return raw;
}

export function parseCommunityConfig(raw) {
  object(raw, ['deploymentId', 'communityName', 'coordinatorUrl', 'directoryUrl', 'manifestFingerprint',
    'pqManifestFingerprint', 'categories', 'unlockMethods', 'onboardingMode', 'links', 'tagline', 'theme', 'branding', 'features'], 'community config');
  requireValue(validDeployment(raw.deploymentId), 'Invalid deploymentId');
  const communityName = text(raw.communityName, 'communityName', 1, 160);
  coordinatorEndpoint(raw.coordinatorUrl, '/manifest');
  coordinatorEndpoint(raw.directoryUrl, '/api/directory/status');
  const directoryUrl = raw.directoryUrl.replace(/\/+$/u, '');
  requireValue(isHex(raw.manifestFingerprint, 32), 'Invalid manifestFingerprint');
  if (raw.pqManifestFingerprint !== undefined) {
    requireValue(isHex(raw.pqManifestFingerprint, 32), 'Invalid pqManifestFingerprint');
  }
  requireValue(Array.isArray(raw.categories) && raw.categories.length > 0, 'Invalid categories');
  const categories = raw.categories.map(value => text(value, 'category', 1, 160));
  requireValue(new Set(categories).size === categories.length, 'Duplicate categories');
  const unlockMethods = raw.unlockMethods === undefined ? ['password'] : raw.unlockMethods;
  requireValue(Array.isArray(unlockMethods), 'Invalid unlockMethods');
  requireValue(unlockMethods.every(value => ['passkey', 'password'].includes(value)), 'Invalid unlockMethods');
  requireValue(new Set(unlockMethods).size === unlockMethods.length, 'Duplicate unlockMethods');
  const onboardingMode = raw.onboardingMode === undefined ? OnboardingMode.Manual : raw.onboardingMode;
  requireValue(Object.values(OnboardingMode).includes(onboardingMode), 'Invalid onboardingMode');
  const links = raw.links === undefined ? LinkPolicy.Plain : raw.links;
  requireValue(Object.values(LinkPolicy).includes(links), 'Invalid links policy');

  const theme = raw.theme === undefined ? {} : object(raw.theme, ['mode', 'accent', 'accentDark'], 'theme');
  const mode = theme.mode === undefined ? 'auto' : theme.mode;
  requireValue(['auto', 'dark', 'light'].includes(mode), 'Invalid theme mode');
  const branding = raw.branding === undefined ? {} : object(raw.branding, ['favicon', 'image', 'imageAlt'], 'branding');
  const features = raw.features === undefined ? {} : object(raw.features, ['jobs'], 'features');
  const jobs = features.jobs === undefined ? false : features.jobs;
  requireValue(typeof jobs === 'boolean', 'Invalid features.jobs');
  return {
    deploymentId: raw.deploymentId, communityName,
    coordinatorUrl: raw.coordinatorUrl, directoryUrl,
    manifestFingerprint: raw.manifestFingerprint,
    ...(raw.pqManifestFingerprint === undefined ? {} : { pqManifestFingerprint: raw.pqManifestFingerprint }),
    categories, unlockMethods: [...unlockMethods], onboardingMode, links,
    ...(raw.tagline === undefined ? {} : { tagline: text(raw.tagline, 'tagline', 1, 160) }),
    theme: {
      mode,
      accent: color(theme.accent === undefined ? '#235a97' : theme.accent, 'theme accent'),
      accentDark: color(theme.accentDark === undefined ? '#6ea8e5' : theme.accentDark, 'theme accentDark'),
    },
    branding: {
      ...(branding.favicon === undefined ? {} : { favicon: imagePath(branding.favicon, ['svg', 'png', 'ico', 'webp'], 'favicon') }),
      ...(branding.image === undefined ? {} : { image: imagePath(branding.image, ['svg', 'png', 'jpg', 'jpeg', 'webp'], 'image') }),
      imageAlt: branding.imageAlt === undefined ? communityName : text(branding.imageAlt, 'imageAlt', 0, 120),
    },
    features: { jobs },
  };
}
