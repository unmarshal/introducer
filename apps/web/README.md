# Browser enrollment

Preact + TypeScript + Vite, using plain CSS. Static deployment; no SSR or runtime
Node server is required. Run commands from the repository root:

```sh
npm --prefix apps/web ci
npm --prefix apps/web run dev
npm --prefix apps/web run check
npm --prefix apps/web test
npm --prefix apps/web run build
npm --prefix apps/web run preview
```

`dist/` contains the production assets. Vite's preview server is for local build
verification, not production hosting.

## Current scope

This prototype generates deployment-scoped P-256 keys locally, displays a 12-word
recovery phrase, confirms three words, downloads an AES-GCM-encrypted vault and
restores the same identity from that file and phrase. It does not redeem
invitations or issue memberships. Keys are held in memory only; no browser storage
or server is used. Keep both the phrase and backup file.

The phrase can be copied as numbered lines into secure notes; restoration accepts
numbered or plain words. Browsers that deny clipboard access get a selectable
text fallback. Confirmation words remain visible while typing. Backup selection
does not filter file types; the contents are validated before restoration.

Crypto lives in `src/identity/vault.ts`, separately from Preact. After review of
the TLA+ contracts, next are daily unlock, protected server backup and a versioned
Rust issuer interface. Do not persist raw secrets
in UI state storage, URLs or logs. No analytics,
external fonts or third-party runtime scripts are included.

See [the enrollment plan](../../specs/ENROLLMENT.md).
See [the vault format](../../specs/IDENTITY_VAULT.md) for algorithms and boundaries.

Copy `.env.example` to `.env.local` to configure a community. These values are
public build-time settings, not secrets. Choose a stable unique deployment ID
before real enrollment.

Browser tests, from the repository root:

```sh
just install-browser
just test-web-browser
```

Tests use disposable generated identities; traces, screenshots and video are
disabled to avoid recording recovery phrases.
