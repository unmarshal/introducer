import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { announce, demand, listen, sendFile } from '../sdk/http.mjs';

const staticTypes = new Map([
  ['index.html', 'text/html; charset=utf-8'], ['style.css', 'text/css; charset=utf-8'],
  ['member.js', 'text/javascript; charset=utf-8'], ['community.json', 'application/json; charset=utf-8'],
  ['sw.js', 'text/javascript; charset=utf-8'], ['manifest.webmanifest', 'application/manifest+json'],
  ['icon-192.png', 'image/png'], ['icon-512.png', 'image/png'],
  ['artifacts/semaphore-16.wasm', 'application/wasm'], ['artifacts/semaphore-16.zkey', 'application/octet-stream'],
]);

export async function startPwa({
  port = Number(process.env.PORT ?? 5173),
  dist = process.env.PWA_DIST ?? fileURLToPath(new URL('./dist/', import.meta.url)),
} = {}) {
  demand(existsSync(join(dist, 'index.html')), 'Build the PWA with node scripts/build.mjs');
  return listen(port, (req, res, path) => {
    const file = path === '/' ? 'index.html' : path.slice(1);
    demand(req.method === 'GET', 'Method is not allowed', 405);
    demand(staticTypes.has(file), 'Static file not found', 404);
    return sendFile(res, join(dist, file), staticTypes.get(file));
  });
}

if (import.meta.main) announce('Member PWA', await startPwa());
