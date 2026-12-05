import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseCommunityConfig } from '../sdk/config.mjs';
import { renderServiceWorker, validateThemeAssetPath, validateThemeCss } from './theme.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const staticFiles = ['index.html', 'style.css', 'community.json', 'manifest.webmanifest', 'icon-192.png', 'icon-512.png'];
const artifacts = {
  'semaphore-16.wasm': '06df31461d17db86897fc234f0e6e5f5e2f6add1b8c821b5c6ae75030b3e0d7c',
  'semaphore-16.zkey': '948763c7315a337b7722c0344a28af4be66fbbc618474d6dbe9036e799d1a3b5',
};

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/** Rewrite static shell chrome metadata (<title>, iOS web-app title, manifest) for the configured community. */
export function applyBrandingToChrome({ indexHtml, manifestText, communityName }) {
  const escapedName = escapeHtml(communityName);
  const nextIndexHtml = indexHtml
    .replace('<title>Member · Proxeny</title>', '<title>' + escapedName + '</title>')
    .replace('<meta name="apple-mobile-web-app-title" content="Proxeny">', '<meta name="apple-mobile-web-app-title" content="' + escapedName + '">');
  const webManifest = JSON.parse(manifestText);
  webManifest.name = communityName;
  webManifest.short_name = communityName.slice(0, 24);
  return {
    indexHtml: nextIndexHtml,
    manifestText: JSON.stringify(webManifest, null, 2) + '\n',
  };
}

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

function collectThemeFiles(themeRoot) {
  if (!existsSync(themeRoot)) {
    throw new Error('Theme directory does not exist: ' + themeRoot);
  }
  const realRoot = realpathSync(themeRoot);
  const files = [];
  function walk(currentDir, relativeDir) {
    const entries = readdirSync(currentDir, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const fullPath = resolve(currentDir, entry.name);
      const realEntry = realpathSync(fullPath);
      if (realEntry !== realRoot && !realEntry.startsWith(realRoot + '/')) {
        throw new Error('Theme path escapes theme directory: ' + fullPath);
      }
      const relativePath = relativeDir ? posix.join(relativeDir, entry.name) : entry.name;
      if (entry.isDirectory()) {
        walk(fullPath, relativePath);
      } else if (entry.isFile() || entry.isSymbolicLink()) {
        const validated = validateThemeAssetPath(relativePath);
        files.push({ fullPath: realEntry, ...validated });
      }
    }
  }
  walk(realRoot, '');
  if (!files.some(file => file.path === 'tokens.css')) {
    throw new Error('Theme directory must contain tokens.css at its root: ' + themeRoot);
  }
  return files;
}

function parseCliArgs(argv) {
  const options = {};
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const value = argv[i + 1];
    if (flag === '--theme' && value) {
      options.themeDir = resolve(value);
      i += 1;
    } else if (flag === '--out' && value) {
      options.pwaDir = resolve(value);
      i += 1;
    } else if (flag === '--community' && value) {
      options.communityJsonPath = resolve(value);
      i += 1;
    } else {
      throw new Error('Unknown or incomplete argument: ' + flag);
    }
  }
  return options;
}

export async function build({
  pwaDir = resolve(root, 'pwa/dist'),
  themeDir = process.env.PROXENY_THEME_DIR ?? resolve(root, 'pwa/theme'),
  communityJsonPath = process.env.PROXENY_COMMUNITY_JSON,
} = {}) {
  mkdirSync(pwaDir, { recursive: true });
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
    if (file === 'community.json' && communityJsonPath) {
      writeFileSync(destination, readFileSync(communityJsonPath));
    } else if (file !== 'community.json' || !existsSync(destination)) {
      // Generated files must remain writable even when the source is in the Nix store.
      writeFileSync(destination, readFileSync(resolve(root, 'pwa', file)));
    }
  }
  const { communityName, branding } = parseCommunityConfig(JSON.parse(readFileSync(resolve(pwaDir, 'community.json'), 'utf8')));
  const indexPath = resolve(pwaDir, 'index.html');
  const manifestPath = resolve(pwaDir, 'manifest.webmanifest');
  const brandedChrome = applyBrandingToChrome({
    indexHtml: readFileSync(indexPath, 'utf8'),
    manifestText: readFileSync(manifestPath, 'utf8'),
    communityName,
  });
  writeFileSync(indexPath, brandedChrome.indexHtml);
  writeFileSync(manifestPath, brandedChrome.manifestText);

  const brandingRoot = communityJsonPath ? dirname(communityJsonPath) : resolve(root, 'pwa');
  for (const file of new Set([branding.favicon, branding.image].filter(Boolean))) {
    const candidate = resolve(brandingRoot, file);
    const source = existsSync(candidate) ? candidate : resolve(root, 'pwa', file);
    const destination = resolve(pwaDir, file);
    // Operators may supply branding directly in an existing deployment directory.
    if (!existsSync(source) && existsSync(destination)) continue;
    mkdirSync(dirname(destination), { recursive: true });
    writeFileSync(destination, readFileSync(source));
  }

  const themeOutputDir = resolve(pwaDir, 'theme');
  rmSync(themeOutputDir, { recursive: true, force: true });
  const themeFiles = collectThemeFiles(themeDir);
  for (const file of themeFiles) {
    const bytes = readFileSync(file.fullPath);
    if (file.path.endsWith('.css')) {
      validateThemeCss(bytes.toString('utf8'));
    }
    const destination = resolve(themeOutputDir, file.path);
    mkdirSync(dirname(destination), { recursive: true });
    writeFileSync(destination, bytes);
  }

  bundle(['pwa/browser.mjs', '--platform', 'browser', '--format', 'esm', '--minify', '--no-codeSplitting', '--file', resolve(pwaDir, 'member.js')]);

  // Derive the service worker cache name from the built shell + theme bytes so upgrades purge old caches.
  const shellHash = createHash('sha256');
  const shellFilePaths = [
    'index.html',
    'member.js',
    'style.css',
    'manifest.webmanifest',
    'icon-192.png',
    'icon-512.png',
    ...themeFiles.map(file => 'theme/' + file.path),
  ].sort();
  for (const relPath of shellFilePaths) {
    shellHash.update(relPath + '\0');
    shellHash.update(readFileSync(resolve(pwaDir, relPath)));
  }
  const shellName = 'proxeny-shell-' + shellHash.digest('hex').slice(0, 8);
  const swTemplate = readFileSync(resolve(root, 'pwa/sw.js'), 'utf8');
  const swRendered = renderServiceWorker(swTemplate, {
    shellName,
    extraShellAssets: themeFiles.map(file => './theme/' + file.path),
  });
  writeFileSync(resolve(pwaDir, 'sw.js'), swRendered);

  return { pwaDir };
}
export function communityConfig(manifest, coordinatorUrl, directoryUrl) {
  const source = JSON.parse(readFileSync(resolve(root, 'pwa/community.json'), 'utf8'));
  return { ...source, deploymentId: manifest.D, coordinatorUrl, directoryUrl, manifestFingerprint: manifest.F };
}
if (import.meta.main) await build(parseCliArgs(process.argv.slice(2)));
