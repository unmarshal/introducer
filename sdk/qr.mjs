import qrcode from 'qrcode-generator';
import { requireValue, validPublicKey } from './crypto.mjs';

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

export const renderQrSvg = inviteQrSvg;
