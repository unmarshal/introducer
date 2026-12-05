// Pure theme contract validation and service-worker template rendering.
// Zero filesystem, clock, or network access.

export const THEME_ASSET_TYPES = new Map([
  ['.css', 'text/css; charset=utf-8'],
  ['.woff2', 'font/woff2'],
  ['.woff', 'font/woff'],
  ['.ttf', 'font/ttf'],
  ['.otf', 'font/otf'],
  ['.svg', 'image/svg+xml'],
  ['.png', 'image/png'],
  ['.jpg', 'image/jpeg'],
  ['.jpeg', 'image/jpeg'],
  ['.webp', 'image/webp'],
  ['.ico', 'image/x-icon'],
  ['.txt', 'text/plain; charset=utf-8'],
]);

export function validateThemeAssetPath(relativePath) {
  if (typeof relativePath !== 'string' || relativePath.length === 0) {
    throw new Error('Theme asset path must be a non-empty string');
  }
  if (/[\x00-\x1f\x7f]/u.test(relativePath) || relativePath.includes('\\')) {
    throw new Error('Invalid theme asset path: ' + relativePath);
  }
  if (relativePath.startsWith('/') || relativePath.endsWith('/')) {
    throw new Error('Theme asset path must be relative: ' + relativePath);
  }
  const segments = relativePath.split('/');
  for (const segment of segments) {
    if (!segment || segment === '.' || segment === '..') {
      throw new Error('Unsafe theme asset path segment: ' + relativePath);
    }
  }
  const base = segments.at(-1);
  const dot = base.lastIndexOf('.');
  if (dot <= 0) {
    throw new Error('Theme asset must have an allowed file extension: ' + relativePath);
  }
  const ext = base.slice(dot).toLowerCase();
  const mimeType = THEME_ASSET_TYPES.get(ext);
  if (!mimeType) {
    throw new Error('Disallowed theme asset extension ' + ext + ' in ' + relativePath);
  }
  return { path: segments.join('/'), mimeType };
}

export function validateThemeCss(cssText) {
  if (typeof cssText !== 'string') {
    throw new Error('Theme CSS must be a string');
  }
  // Strip comments so prose notes mentioning URLs or @import do not trigger false positives.
  const uncommented = cssText.replace(/\/\*[\s\S]*?\*\//gu, '');
  if (/@import\b/iu.test(uncommented)) {
    throw new Error('Theme CSS cannot use @import');
  }
  const urlPattern = /url\(\s*(?:"([^"]*)"|'([^']*)'|([^)\s]+))\s*\)/giu;
  for (const match of uncommented.matchAll(urlPattern)) {
    const target = (match[1] ?? match[2] ?? match[3] ?? '').trim();
    if (/^(?:https?:)?\/\//iu.test(target)) {
      throw new Error('Theme CSS cannot reference external URLs: ' + target);
    }
    if (/^javascript:/iu.test(target)) {
      throw new Error('Theme CSS cannot reference javascript: URLs');
    }
  }
}

export function renderServiceWorker(templateSource, { shellName, extraShellAssets = [] } = {}) {
  if (typeof templateSource !== 'string') {
    throw new Error('Service worker template must be a string');
  }
  if (typeof shellName !== 'string' || !/^proxeny-shell-[0-9a-z-]+$/u.test(shellName)) {
    throw new Error('Invalid service worker shell cache name: ' + shellName);
  }
  const shellPattern = /^const SHELL = '[^']*';/mu;
  if (!shellPattern.test(templateSource)) {
    throw new Error('Service worker template is missing const SHELL declaration');
  }
  const marker = '/* THEME_ASSETS */';
  if (!templateSource.includes(marker)) {
    throw new Error('Service worker template is missing THEME_ASSETS marker');
  }
  const normalizedAssets = [...new Set(extraShellAssets)]
    .map(asset => {
      if (typeof asset !== 'string' || !asset.startsWith('./theme/')) {
        throw new Error('Theme shell asset must sit under ./theme/: ' + asset);
      }
      validateThemeAssetPath(asset.slice('./theme/'.length));
      return asset;
    })
    .sort();
  const formattedAssets = normalizedAssets.map(asset => `  '${asset}',`).join('\n');
  return templateSource
    .replace(shellPattern, `const SHELL = '${shellName}';`)
    .replace(marker, formattedAssets);
}
