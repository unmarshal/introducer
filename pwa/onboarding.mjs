// Pure core for iOS-first QR invite onboarding & card-printing CSV export.
// Zero DOM, storage, clock, or network access.

export const OnboardingStep = Object.freeze({
  Inactive: 'inactive',
  Welcome: 'welcome',
  Backup: 'backup',
  QuickUnlock: 'quick_unlock',
  Activating: 'activating',
  Handle: 'handle',
});

export const InAppBrowserKind = Object.freeze({
  None: 'none',
  Instagram: 'instagram',
  Facebook: 'facebook',
  Signal: 'signal',
  WhatsApp: 'whatsapp',
  X: 'x',
  LinkedIn: 'linkedin',
  IosWebView: 'ios_webview',
});

export const PasskeyFailureKind = Object.freeze({
  Cancelled: 'cancelled',
  Stalled: 'stalled',
  PrfUnsupported: 'prf_unsupported',
  Other: 'other',
});

export function classifyPasskeyFailure({ errorName = '', errorMessage = '', stalled = false } = {}) {
  if (stalled) {
    return {
      kind: PasskeyFailureKind.Stalled,
      message: 'Passkey setup did not finish. Try again with Apple Passwords, use a device passphrase below, or skip for now.',
    };
  }
  if (errorName === 'NotAllowedError' || errorName === 'AbortError') {
    return {
      kind: PasskeyFailureKind.Cancelled,
      message: 'Face ID / passkey setup was cancelled. You can try again, use a device passphrase below, or skip for now.',
    };
  }
  if (/WebAuthn PRF/iu.test(String(errorMessage))) {
    return {
      kind: PasskeyFailureKind.PrfUnsupported,
      message: String(errorMessage),
    };
  }
  return {
    kind: PasskeyFailureKind.Other,
    message: errorMessage || 'Could not save passkey on this device. Use a device passphrase below or skip for now.',
  };
}

/**
 * Identify embedded social/messaging webviews (where WebAuthn PRF and persistent
 * storage are typically restricted) while returning `None` for real Safari,
 * iOS browsers, and Home Screen standalone PWAs.
 */
export function detectInAppBrowser({
  userAgent = '',
  maxTouchPoints = 0,
  standalone = false,
  matchStandalone = false,
} = {}) {
  if (standalone || matchStandalone) return InAppBrowserKind.None;
  const ua = String(userAgent);
  if (/Instagram/iu.test(ua)) return InAppBrowserKind.Instagram;
  if (/FBAN|FBAV|FBIOS|Messenger/iu.test(ua)) return InAppBrowserKind.Facebook;
  if (/Signal/iu.test(ua)) return InAppBrowserKind.Signal;
  if (/WhatsApp/iu.test(ua)) return InAppBrowserKind.WhatsApp;
  if (/Twitter|XApp/iu.test(ua)) return InAppBrowserKind.X;
  if (/LinkedInApp/iu.test(ua)) return InAppBrowserKind.LinkedIn;

  const isIos = /iPhone|iPad|iPod/iu.test(ua) || (/Macintosh/iu.test(ua) && maxTouchPoints > 1);
  if (isIos && /AppleWebKit/iu.test(ua) && !/(Safari|CriOS|FxiOS|EdgiOS)\//iu.test(ua)) {
    return InAppBrowserKind.IosWebView;
  }
  return InAppBrowserKind.None;
}

export function inAppBrowserLabel(kind) {
  switch (kind) {
    case InAppBrowserKind.Instagram:
      return 'Instagram';
    case InAppBrowserKind.Facebook:
      return 'Facebook / Messenger';
    case InAppBrowserKind.Signal:
      return 'Signal';
    case InAppBrowserKind.WhatsApp:
      return 'WhatsApp';
    case InAppBrowserKind.X:
      return 'X';
    case InAppBrowserKind.LinkedIn:
      return 'LinkedIn';
    case InAppBrowserKind.IosWebView:
      return 'an in-app browser';
    case InAppBrowserKind.None:
      return '';
    default:
      throw new Error('Unknown InAppBrowserKind: ' + kind);
  }
}

export function onboardingProgress(step) {
  switch (step) {
    case OnboardingStep.Inactive:
      return { index: 0, total: 4, label: '' };
    case OnboardingStep.Welcome:
      return { index: 1, total: 4, label: 'Step 1 of 4 · Invitation' };
    case OnboardingStep.Backup:
      return { index: 2, total: 4, label: 'Step 2 of 4 · Recovery phrase' };
    case OnboardingStep.QuickUnlock:
      return { index: 3, total: 4, label: 'Step 3 of 4 · Quick unlock' };
    case OnboardingStep.Activating:
      return { index: 4, total: 4, label: 'Step 4 of 4 · Activating pass' };
    case OnboardingStep.Handle:
      return { index: 4, total: 4, label: 'Step 4 of 4 · Choose @handle' };
    default:
      throw new Error('Unknown OnboardingStep: ' + step);
  }
}

export function nextStepAfterQuickUnlock({ sealed, hasActiveHandle }) {
  if (!sealed) return OnboardingStep.Activating;
  if (hasActiveHandle) return OnboardingStep.Inactive;
  return OnboardingStep.Handle;
}

export function recoveryKeyFilename(communityName) {
  const normalized = String(communityName ?? '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, '-')
    .replace(/^-+|-+$/gu, '');
  const trimmed = normalized.slice(0, 40).replace(/-+$/u, '');
  const prefix = trimmed || 'community';
  return prefix + '-recovery-key.txt';
}

function csvEscape(value) {
  const text = String(value ?? '');
  if (/[",\r\n]/u.test(text)) return '"' + text.replace(/"/gu, '""') + '"';
  return text;
}

function extractInviteCodeFromUrl(url) {
  const match = /#invite=([0-9a-f]{32})/iu.exec(String(url ?? ''));
  return match ? match[1].toLowerCase() : '';
}

/**
 * Format a minted invite batch as RFC-4180 CSV for variable-data card printing
 * (e.g. Moo, Vistaprint, GotPrint, InDesign Data Merge, Canva Bulk Create).
 */
export function formatInviteCsv(batch) {
  if (!batch || !Array.isArray(batch.invites)) {
    throw new Error('Invalid invite batch');
  }
  const expiresAt = Number.isFinite(batch.expires_at)
    ? new Date(batch.expires_at * 1000).toISOString()
    : '';
  const rows = ['card_number,code,url,batch_id,expires_at'];
  for (const [index, invite] of batch.invites.entries()) {
    const code = invite.code || extractInviteCodeFromUrl(invite.url);
    rows.push([
      index + 1,
      code,
      invite.url ?? '',
      batch.batch_id ?? '',
      expiresAt,
    ].map(csvEscape).join(','));
  }
  return rows.join('\n') + '\n';
}
