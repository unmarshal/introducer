# Proxeny Theme Contract

The Member PWA separates audited protocol logic and DOM structure (in `proxeny`) from community visual identity (a static theme directory).

## Directory layout

A theme directory contains:

- `tokens.css` (required at the theme root): `@font-face` rules (self-hosted files only) and CSS custom properties on `:root` / `:root[data-theme="dark"]` / `@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) { ... } }`.
- Optional local assets under `fonts/`, `assets/`, or similar subdirectories.

Allowed file extensions inside a theme directory: `.css`, `.woff2`, `.woff`, `.ttf`, `.otf`, `.svg`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.ico`, `.txt`.

## Privacy and security invariants

The build (`scripts/build.mjs` and `scripts/theme.mjs`) enforces:

- **No executable code or markup:** `.js`, `.mjs`, `.cjs`, `.html`, `.htm`, and `.wasm` files are rejected from theme directories.
- **No external network requests:** `@import` and `url(http:...)` / `url(https:...)` / `url(//...)` are rejected in theme CSS so member visits never leak to third-party font or asset CDNs.
- **No path escapes:** symlinks or relative paths resolving outside the theme directory are rejected.
- **Content-addressed Service Worker cache:** `scripts/build.mjs` injects all theme files into `./theme/...` in `sw.js` and derives `SHELL` (`proxeny-shell-<hash>`) from the combined shell + theme bytes so upgrades replace cached assets atomically.

## Token contract

Component styles (`pwa/style.css`) consume the following tokens from `theme/tokens.css`:

| Category | Tokens |
|---|---|
| Typography | `--font-text`, `--font-code`, `--weight-regular`, `--weight-strong`, `--weight-code-strong`, `--figures-text`, `--figures-table` |
| Surfaces & ink | `--ground`, `--surface`, `--well`, `--input-ground`, `--ink`, `--ink-2`, `--ink-3`, `--ink-held`, `--on-ink`, `--rule`, `--rule-strong` |
| Shape & rules | `--radius`, `--radius-lg`, `--radius-badge`, `--rule-hair`, `--rule-fine`, `--rule-heavy`, `--rule-region`, `--card-border-top` |
| Brand & controls | `--accent-light`, `--accent-dark`, `--accent`, `--accent-2`, `--on-accent`, `--accent-tint`, `--accent-line`, `--control-primary`, `--control-primary-ink`, `--control-primary-hover`, `--focus`, `--focus-width`, `--focus-offset` |
| Semantic & badges | `--alarm`, `--on-alarm`, `--alarm-tint`, `--alarm-line`, `--warn`, `--warn-tint`, `--warn-line`, `--badge-bg`, `--badge-border`, `--badge-ink` |

The application updates `<meta name="theme-color">` at runtime from the computed `--ground` token, and applies `community.json` `theme.accent` / `theme.accentDark` to `--accent-light` / `--accent-dark`.

## Building with a theme

- **Node CLI:**
  ```sh
  node scripts/build.mjs --theme /path/to/theme --community /path/to/community.json --out /path/to/dist
  ```
- **Nix flake (`proxeny.lib.<system>.mkPwa`):**
  ```nix
  proxeny.lib.${system}.mkPwa {
    theme = ./theme;
    communityJson = ./community.json;
  }
  ```
