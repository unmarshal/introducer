import jsQR from 'jsqr';
import qrcode from 'qrcode-generator';
import { requireValue, validPublicKey } from './crypto.mjs';

const decodeQrMatrix = typeof jsQR === 'function' ? jsQR : jsQR?.default;

export const ScannedPubkeyStatus = Object.freeze({
  Valid: 'valid',
  Invalid: 'invalid',
});

function qrSvg(data, label) {
  const qr = qrcode(0, 'M');
  qr.addData(data, 'Byte');
  qr.make();
  const size = qr.getModuleCount();
  const quiet = 4;
  const extent = size + quiet * 2;
  const cells = [];
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (qr.isDark(y, x)) cells.push(`M${x + quiet} ${y + quiet}h1v1h-1z`);
    }
  }
  // Only integer module coordinates enter markup; no caller text is interpolated.
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${extent} ${extent}" role="img" aria-label="${label}" shape-rendering="crispEdges"><rect width="${extent}" height="${extent}" fill="white"/><path d="${cells.join('')}" fill="black"/></svg>`;
}

export function inviteQrSvg(url) {
  requireValue(typeof url === 'string', 'Invalid invite URL');
  const parsed = new URL(url);
  requireValue(['http:', 'https:'].includes(parsed.protocol), 'Invalid invite URL');
  requireValue(/^#invite=[0-9a-f]{32}$/u.test(parsed.hash), 'Invalid invite URL');
  return qrSvg(parsed.href, 'Scan invitation');
}

export function authPubkeyQrSvg(pubkeyHex) {
  requireValue(validPublicKey(pubkeyHex), 'Invalid onboarding public key');
  return qrSvg(pubkeyHex, 'Onboarding public key QR code');
}

/**
 * Parse a decoded QR payload as a member onboarding public key (raw 64-hex or `#register=<64-hex>` URL).
 */
export function parseScannedAuthPubkey(raw) {
  if (typeof raw !== 'string') {
    return { status: ScannedPubkeyStatus.Invalid, reason: 'No onboarding public key found in QR code.' };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { status: ScannedPubkeyStatus.Invalid, reason: 'No onboarding public key found in QR code.' };
  }

  let candidate = '';
  if (/^[0-9a-fA-F]{64}$/u.test(trimmed)) {
    candidate = trimmed.toLowerCase();
  } else {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        const match = /^#register=([0-9a-fA-F]{64})$/u.exec(parsed.hash);
        if (match) candidate = match[1].toLowerCase();
      }
    } catch {
      // Non-URL payloads are already checked against raw 64-hex above.
    }
  }

  if (!validPublicKey(candidate)) {
    return { status: ScannedPubkeyStatus.Invalid, reason: 'QR code does not contain a valid onboarding public key.' };
  }
  return { status: ScannedPubkeyStatus.Valid, pubkey: candidate };
}

/**
 * Decode UTF-8 text from an RGBA image buffer, returning null when no QR code is detected.
 */
export function decodeQrText(rgba, width, height) {
  requireValue(rgba instanceof Uint8ClampedArray, 'Invalid RGBA buffer');
  requireValue(Number.isInteger(width) && width > 0, 'Invalid image width');
  requireValue(Number.isInteger(height) && height > 0, 'Invalid image height');
  requireValue(rgba.length === width * height * 4, 'Invalid RGBA buffer length');
  const result = decodeQrMatrix(rgba, width, height, { inversionAttempts: 'attemptBoth' });
  return typeof result?.data === 'string' ? result.data : null;
}

export const renderQrSvg = inviteQrSvg;
