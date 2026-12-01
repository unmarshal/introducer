# Split-origin custody spike

Four integration artifacts; the existing event client and local coordinator are unmodified. Example deployment: `A = https://client.example.org` (independent publisher), `B = https://api.example.net` (operator). These are exact origins, without trailing slashes.

## HTTP contract

Serve the entire static client, including dependencies, manifest and root-scoped `/sw.js`, from A. Link `<link rel="manifest" href="/manifest.webmanifest">` in A's HTML. Cards open **A**, which extracts the invitation fragment and removes it with `history.replaceState`. Pin B and the expected manifest fingerprint for each deployment at A or import from an independent trusted channel. Never take B from B's reply. On A send:

```http
Content-Security-Policy: default-src 'self'; script-src 'self'; worker-src 'self'; style-src 'self'; connect-src 'self' https://api.example.net; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
```

Use absolute B URLs in the three `app/web/main.js` fetches; set `mode: "cors"`, `credentials: "omit"`, `redirect: "error"`. `GET /api/history` needs no custom headers; parse as data, replay the full snapshot and verify against A's local pins before checking inclusion. `POST /api/redeem` sends `{code,commitment}`, `POST /api/cancel` sends `{code}`, both JSON with `Content-Type: application/json`. No cookies, client identifiers or phrase material.

**Changes needed at B** (`app/coordinator/src/main.rs`, proposed only):

1. Keep `serve` bound to loopback behind a TLS proxy exposing only the three API routes. Use a real deployment key, never the fixture key. In the split-origin configuration replace `expected_origin: format!("http://{address}")` with `expected_origin: "https://client.example.org".to_owned()`. This singleton is the entire browser write allow-list. Keep `origins.len() == 1 && origins[0] == state.expected_origin.as_bytes()` on actual POSTs, before reading the body; use the same predicate for preflight. Reject missing, duplicate, `null`, suffix matches and unexpected ports. Never infer A from `Host` or forwarded headers.
2. In `handle_request`, capture the origin match before `request.into_body()`. Before routing GET/POST, handle `OPTIONS` for each listed route. Require A, a single `Access-Control-Request-Method` exactly `GET` for history or `POST` for the other two, and only `content-type` (case-insensitive, trim comma-separated header names) or no requested headers. Reject other combinations with 403, no allow headers, no DB operation. Ordinary history GET without an Origin remains public. For POST require JSON media type in addition to existing size, timeout and input validation.
3. Valid preflight: **204**, empty body, `Cache-Control: no-store`, plus exactly the following CORS policy (on history use `GET` instead of `POST`):

   ```http
   Access-Control-Allow-Origin: https://client.example.org
   Access-Control-Allow-Methods: POST
   Access-Control-Allow-Headers: Content-Type
   Vary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers
   ```

4. At the final `http_response` return in `handle_request`, add `Vary: Origin` to actual API replies including errors; add `Access-Control-Allow-Origin: https://client.example.org` only for the exact A match. Preserve `no-store`, `nosniff` and `no-referrer`; omit `Access-Control-Allow-Credentials`. B's current `connect-src 'self'` need not change: the **document on A** controls its own connections. Preflight must not stand in for the actual POST origin check.

CORS controls browsers; any direct HTTP client can forge Origin. Invitation possession still authorizes writes. B can observe IP/code/C, withhold responses, mint, and serve forks consistent with previously shared history. B alone cannot read A's IDB or replace its JS. Compromise of A's host, DNS/TLS delivery or release credentials can replace the page **and its worker** and steal entropy on the next use. CSP and published reproducible hashes do not independently authenticate the next load. A signed extension/native client instead places updates behind store/package signature verification or a pinned signed updater; that still trusts its signing authority, update policy and runtime.

## Custody and recovery

Install A via Safari → Share → Add to Home Screen, then enroll **in the installed app**. Its IDB is isolated from the same URL in Safari; do not expect prior tab custody or pins to migrate. Safari tab storage can be removed after seven days of browser use without interaction; the Home Screen first-party domain is exempt from that ITP rule. During setup check `await navigator.storage?.persisted?.()` and, if false/absent, request `await navigator.storage?.persist?.()`. WebKit grants heuristically. A false result, missing API or exception means treat storage as best-effort; pressure can evict it. Persistent mode is no backup against deletion, reinstall or device loss. Strict IDB write durability concerns transaction completion, not future eviction. [WebKit ITP](https://webkit.org/tracking-prevention/) · [storage policy](https://webkit.org/blog/14403/updates-to-storage-policy/).

Use the existing hide-and-reenter confirmation and `identity.js` BIP-39 decoder. On a tap, call `storeEntropy(deployment, confirmedBytes, "prf")`. If registration returns PRF bytes, that tap completes the save. If it throws the exported `PRFAssertionRequired`, nothing was stored: keep `error.credentialId` and the confirmed bytes in memory and offer a **second tap** that calls `completePRFStore(deployment, confirmedBytes, error.credentialId)`. This evaluates the same credential without creating another. Wipe caller-owned bytes when the flow finishes or is abandoned.

`detectPRFSupport()` returns a **browser hint** (`supported`, `unsupported`, `unknown`); the selected provider must actually return a 32-byte result. If unavailable, explicitly offer `storeEntropy(deployment, confirmedBytes, "local")`. Cancellation is not consent to a downgrade. Registration checks for an existing record first; atomic `add` prevents overwrite even if two tabs race. A lost race or abandoned registration can leave an unused passkey in the manager.

`unlockEntropy(deployment)` returns a fresh 16-byte `Uint8Array`. Feed it directly into EVENT's unchanged membership HKDF (factor the byte-input step out of `identity.js` for integration); zero it in `finally` after use. The module accepts no phrase strings. JS wiping is best-effort, not guaranteed forensic erasure. `clearCustody(deployment)` deletes only the IDB record; it cannot revoke a passkey or clear another tab's live memory.

| Boundary | PRF wrap | Local WebCrypto wrap |
|---|---|---|
| At rest | IDB contains credential ID, IV, version/mode and ciphertext. Each unlock requests user verification (UV) for a credential scoped to A's host; the PRF result derives a non-extractable AES key. Ciphertext alone is insufficient. | IDB stores the structured-cloned, non-extractable AES key **with** the ciphertext. Non-extractable blocks raw key export through WebCrypto; it promises neither hardware backing nor resistance to a full profile/OS compromise. |
| Lost, unlocked phone | While app custody is locked, the thief must still satisfy authenticator UV (possibly device passcode; not necessarily biometrics or a fresh biometric prompt). No protection for already-unlocked plaintext. | No second gate. Anyone able to operate A in the unlocked profile can decrypt immediately. |
| XSS or malicious A update | Can capture enrollment/plaintext after unlock or induce a UV request and steal the PRF result. UV impedes unattended decryption; it does not attest to the JS receiving the bytes. | Same-origin code can retrieve the key handle and call `decrypt` without a prompt. |
| Another device | Apple Passwords/iCloud Keychain can sync a PRF-capable passkey; the local ciphertext and pins **do not sync**. Neither a synced passkey alone nor an unrelated new credential restores custody. | No application key sync or export. Restore with phrase. |

Use iOS 18.4+ / macOS 15.4+ Apple Passwords, Google Password Manager, 1Password, or a CTAP2 `hmac-secret` security key as PRF-capable providers. Earlier iOS 18.0–18.3 cross-device authentication (CDA/QR) could yield different PRF bytes for the same credential. Chromium's built-in local profile authenticator and some third-party managers (e.g. Bitwarden/Vaultwarden extension on macOS Chromium) omit PRF on creation/assertion. The spike omits `authenticatorAttachment: "platform"` and `transports` so Chromium/Brave let the user pick a PRF-capable provider instead of silently trapping them in the local profile store, and requires precisely 32 assertion bytes. A missing output or GCM authentication failure is an unlock failure, never a reason to replace a record automatically. [Apple engineer's CDA report](https://developer.apple.com/forums/thread/764730) · [WebAuthn PRF](https://www.w3.org/TR/webauthn-3/#prf-extension).

**Recovery:** after eviction, first check that the user opened the right install. If pins are missing, reimport the authentic fingerprint and independently published checkpoint; do not trust B's current head as a replacement pin. From the cold 12 words recover the same 16 bytes and C; verify full history and sealed inclusion. A pending admission may require waiting/retrying the original invitation, not minting a new identity. Rewrap verified entropy locally; clear a broken existing record only after explicit recovery. No server reset or vault.

## Visible push

Register `/sw.js` at A. In the installed app (iOS 16.4+), wait for the registration to be ready **before enabling** an opt-in button. On its tap request notification permission; if granted, call `registration.pushManager.subscribe({userVisibleOnly: true, applicationServerKey: vapidPublicKeyBytes})`. For an iOS 18.4+ root-scope install, `window.pushManager` can also manage the subscription. On denial keep manual refresh. Send only subscription delivery details to the broadcaster; never attach commitments, invitation codes or per-user topics.

Broadcast the same encrypted Web Push message to all subscribers on a coarse schedule:

```json
{"web_push":8030,"notification":{"title":"Introducer","body":"New board segment available — open to check.","navigate":"https://client.example.org/"}}
```

Supporting WebKit can show this declaratively even without worker execution. When a `push` event is dispatched, the worker always passes the `showNotification` promise to `waitUntil`, including for absent or malformed data. Failure propagates; valid declarative content supplies the UA fallback. Legacy Web Push has no guaranteed fallback if the OS refuses display. No background fetch, trial decryption or silent no-match path. [WebKit's payload and fallback semantics](https://webkit.org/blog/16535/meet-declarative-web-push/).

**Verification:** Both scripts passed `node --check`. Headless Chrome with real IndexedDB/WebCrypto and mocked WebAuthn passed single-tap create/unlock (ArrayBuffer and offset Uint8Array, original buffers unchanged), two-tap continuation, wrong-length rejection, duplicate prevention before registration, corrupt null/undefined versus missing records, and local-key wrap/unlock/delete. Live manual testing in Brave on macOS (`http://localhost:8788/` via `index.html`) confirmed full round-trip across reload for 1Password PRF, Apple Passwords (iCloud Keychain) PRF, and the local wrap-key fallback, while confirming Vaultwarden/Bitwarden extension and Brave's local profile store lack PRF provider support. Physical iOS Home Screen gesture and push delivery remain to be tested.
