import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('./', import.meta.url));
const rolldown = resolve(root, '../app/node_modules/.bin/rolldown');
const staticFiles = ['index.html', 'style.css', 'community.json', 'manifest.webmanifest', 'sw.js', 'icon-192.png', 'icon-512.png'];
const artifacts = {
  'semaphore-16.wasm': '06df31461d17db86897fc234f0e6e5f5e2f6add1b8c821b5c6ae75030b3e0d7c',
  'semaphore-16.zkey': '948763c7315a337b7722c0344a28af4be66fbbc618474d6dbe9036e799d1a3b5',
};

export function build({
  pwaDir = resolve(root, 'pwa/dist'),
  stewardDir = resolve(root, 'stewards/dist'),
} = {}) {
  mkdirSync(pwaDir, { recursive: true });
  mkdirSync(stewardDir, { recursive: true });
  mkdirSync(resolve(pwaDir, 'artifacts'), { recursive: true });
  for (const [file, expected] of Object.entries(artifacts)) {
    const bytes = readFileSync(resolve(root, 'artifacts', file));
    if (createHash('sha256').update(bytes).digest('hex') !== expected) throw new Error('Artifact SHA-256 mismatch for ' + file);
    writeFileSync(resolve(pwaDir, 'artifacts', file), bytes);
  }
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
