import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('./', import.meta.url));
const rolldown = resolve(root, '../app/node_modules/.bin/rolldown');
const staticFiles = ['index.html', 'style.css', 'community.json', 'manifest.webmanifest', 'sw.js', 'icon-192.png', 'icon-512.png'];

export function build({
  pwaDir = resolve(root, 'pwa/dist'),
  stewardDir = resolve(root, 'stewards/dist'),
} = {}) {
  mkdirSync(pwaDir, { recursive: true });
  mkdirSync(stewardDir, { recursive: true });
  for (const file of staticFiles) {
    const destination = resolve(pwaDir, file);
    if (file !== 'community.json' || !existsSync(destination)) {
      copyFileSync(resolve(root, 'pwa', file), destination);
    }
  }
  for (const [entry, directory, name] of [
    ['pwa/browser.mjs', pwaDir, 'member.js'], ['stewards/browser.mjs', stewardDir, 'stewards.js'],
  ]) {
    execFileSync(rolldown, [entry, '--platform', 'browser', '--format', 'esm', '--minify', '--file', resolve(directory, name)],
      { cwd: root, stdio: 'inherit' });
  }
  return { pwaDir, stewardBundle: resolve(stewardDir, 'stewards.js') };
}
export function communityConfig(manifest, coordinatorUrl, directoryUrl) {
  const source = JSON.parse(readFileSync(resolve(root, 'pwa/community.json'), 'utf8'));
  return { ...source, deploymentId: manifest.D, coordinatorUrl, directoryUrl, manifestFingerprint: manifest.F };
}
if (import.meta.main) build();
