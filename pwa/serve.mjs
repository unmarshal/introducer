import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, posix } from 'node:path';
import { fileURLToPath } from 'node:url';
import { announce, demand, listen, sendFile } from '../sdk/http.mjs';
import { parseCommunityConfig } from '../sdk/config.mjs';
import { validateThemeAssetPath } from '../scripts/theme.mjs';

const staticTypes = new Map([
  ['index.html', 'text/html; charset=utf-8'], ['style.css', 'text/css; charset=utf-8'],
  ['member.js', 'text/javascript; charset=utf-8'], ['community.json', 'application/json; charset=utf-8'],
  ['sw.js', 'text/javascript; charset=utf-8'], ['manifest.webmanifest', 'application/manifest+json'],
  ['icon-192.png', 'image/png'], ['icon-512.png', 'image/png'],
  ['artifacts/semaphore-16.wasm', 'application/wasm'], ['artifacts/semaphore-16.zkey', 'application/octet-stream'],
]);

function registerThemeTypes(types, themeDir, relativeDir = '') {
  if (!existsSync(themeDir)) return;
  for (const entry of readdirSync(themeDir, { withFileTypes: true })) {
    const relativePath = relativeDir ? posix.join(relativeDir, entry.name) : entry.name;
    const fullPath = join(themeDir, entry.name);
    if (entry.isDirectory()) {
      registerThemeTypes(types, fullPath, relativePath);
    } else if (entry.isFile()) {
      const { path, mimeType } = validateThemeAssetPath(relativePath);
      types.set('theme/' + path, mimeType);
    }
  }
}

export async function startPwa({
  port = Number(process.env.PORT ?? 5173),
  dist = process.env.PWA_DIST ?? fileURLToPath(new URL('./dist/', import.meta.url)),
} = {}) {
  demand(existsSync(join(dist, 'index.html')), 'Build the PWA with node scripts/build.mjs');
  const types = new Map(staticTypes);
  registerThemeTypes(types, join(dist, 'theme'));
  const { branding } = parseCommunityConfig(JSON.parse(readFileSync(join(dist, 'community.json'), 'utf8')));
  const imageTypes = { svg: 'image/svg+xml', png: 'image/png', ico: 'image/x-icon', webp: 'image/webp', jpg: 'image/jpeg', jpeg: 'image/jpeg' };
  for (const path of [branding.favicon, branding.image].filter(Boolean)) {
    types.set(path.slice(2), imageTypes[path.split('.').at(-1).toLowerCase()]);
  }
  return listen(port, (req, res, path) => {
    const file = path === '/' ? 'index.html' : path.slice(1);
    demand(req.method === 'GET', 'Method is not allowed', 405);
    demand(types.has(file), 'Static file not found', 404);
    return sendFile(res, join(dist, file), types.get(file));
  });
}

if (import.meta.main) announce('Member PWA', await startPwa());
