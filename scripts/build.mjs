import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseCommunityConfig } from '../sdk/config.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const staticFiles = ['index.html', 'style.css', 'community.json', 'manifest.webmanifest', 'sw.js', 'icon-192.png', 'icon-512.png'];
const artifacts = {
  'semaphore-16.wasm': '06df31461d17db86897fc234f0e6e5f5e2f6add1b8c821b5c6ae75030b3e0d7c',
  'semaphore-16.zkey': '948763c7315a337b7722c0344a28af4be66fbbc618474d6dbe9036e799d1a3b5',
};

function bundle(args) {
  const candidates = [...new Set([
    process.env.ROLLDOWN_BIN ?? 'rolldown', 'rolldown', resolve(root, 'node_modules/.bin/rolldown'),
  ])];
  for (const [index, binary] of candidates.entries()) {
    try {
      execFileSync(binary, args, { cwd: root, stdio: 'inherit' });
      return;
    } catch (error) {
      // Only a missing executable permits fallback; compilation failures must surface.
      if (error.code !== 'ENOENT') throw error;
      if (index === candidates.length - 1) throw error;
    }
  }
}

export async function build({
  pwaDir = resolve(root, 'pwa/dist'),
  stewardDir = resolve(root, 'stewards/dist'),
} = {}) {
  mkdirSync(pwaDir, { recursive: true });
  mkdirSync(stewardDir, { recursive: true });
  mkdirSync(resolve(pwaDir, 'artifacts'), { recursive: true });
  const artifactDirectory = process.env.PROXENY_ZK_ARTIFACTS;
  for (const [file, expected] of Object.entries(artifacts)) {
    const cached = resolve(artifactDirectory ?? resolve(root, 'pwa/artifacts'), file);
    let bytes;
    if (artifactDirectory !== undefined || existsSync(cached)) {
      bytes = readFileSync(cached);
    } else {
      const response = await fetch('https://snark-artifacts.pse.dev/semaphore/4.13.0/' + file);
      if (!response.ok) throw new Error('Artifact download failed for ' + file);
      bytes = new Uint8Array(await response.arrayBuffer());
    }
    if (createHash('sha256').update(bytes).digest('hex') !== expected) throw new Error('Artifact SHA-256 mismatch for ' + file);
    if (artifactDirectory === undefined && !existsSync(cached)) {
      mkdirSync(resolve(root, 'pwa/artifacts'), { recursive: true });
      writeFileSync(cached, bytes);
    }
    writeFileSync(resolve(pwaDir, 'artifacts', file), bytes);
  }
  for (const file of staticFiles) {
    const destination = resolve(pwaDir, file);
    if (file !== 'community.json' || !existsSync(destination)) {
      // Generated files must remain writable even when the source is in the Nix store.
      writeFileSync(destination, readFileSync(resolve(root, 'pwa', file)));
    }
  }
  const { branding } = parseCommunityConfig(JSON.parse(readFileSync(resolve(pwaDir, 'community.json'), 'utf8')));
  for (const file of new Set([branding.favicon, branding.image].filter(Boolean))) {
    const source = resolve(root, 'pwa', file);
    const destination = resolve(pwaDir, file);
    // Operators may supply branding directly in an existing deployment directory.
    if (!existsSync(source) && existsSync(destination)) continue;
    mkdirSync(dirname(destination), { recursive: true });
    writeFileSync(destination, readFileSync(source));
  }
  for (const [entry, directory, name] of [
    ['pwa/browser.mjs', pwaDir, 'member.js'], ['stewards/browser.mjs', stewardDir, 'stewards.js'],
  ]) {
    bundle([entry, '--platform', 'browser', '--format', 'esm', '--minify', '--no-codeSplitting', '--file', resolve(directory, name)]);
  }
  return { pwaDir, stewardBundle: resolve(stewardDir, 'stewards.js') };
}
export function communityConfig(manifest, coordinatorUrl, directoryUrl) {
  const source = JSON.parse(readFileSync(resolve(root, 'pwa/community.json'), 'utf8'));
  return { ...source, deploymentId: manifest.D, coordinatorUrl, directoryUrl, manifestFingerprint: manifest.F };
}
if (import.meta.main) await build();
