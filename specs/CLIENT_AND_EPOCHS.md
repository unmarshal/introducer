# Signed Client, Local Custody, and Epoch Membership — Investigation Spec

Status: **non-normative investigation draft**, updated 2026-12-01. Does not modify
[EVENT.md](EVENT.md) (the sole normative specification for the late-December
milestone), [HISTORY.md](HISTORY.md), or the locked `interop` v1 profile.

## Problem statement

Two structural gaps exist between the current web-delivered architecture in
[DESIGN.md](DESIGN.md) and a viable real-world referral community:

1. **Threat-model / UX mismatch.** Serving the client from the operator's web
   origin caps security at an honest-but-curious operator (a malicious or
   coerced origin can push phrase-stealing JS on the next load), while still
   charging an active-adversary UX tax: repeated 12-word phrase handling,
   manual fingerprint/checkpoint entry, and pull-only weekly checks with no
   notifications.
2. **No expulsion mechanism.** Permanent leaves with no person-to-leaf link
   leave no way to remove a bad actor (scraper, leaker, harasser) without
   abandoning the community tree and re-enrolling everyone.

This spec scopes two candidate mechanisms to investigate before adopting
post-event features (proving, discovery, introductions):

1. An **off-coordinator client boundary** (signed desktop extension/wrapper
   and/or split-origin mobile Home Screen PWA) with local keystore/passkey
   custody and metadata-minimal notifications.
2. **Epoch-bound membership** (and optional escalation paths) for expulsion
   without introducing a central operator roster.

---

## Part 1: Off-coordinator client boundary, daily custody, and notifications

### 1.1 Client trust boundary (replacing origin-served JS)

Move all phrase handling, key derivation, log replay, pin storage, proving,
and decryption out of the coordinator's web origin into a client with an
independent update boundary.

Candidate packaging options to evaluate:

| Option | Distribution / update trust | Platform reach | Notes |
|---|---|---|---|
| **Browser extension (WebExtension MV3)** | Store-signed + reproducible source/hash; optional independent co-signer | Desktop Chrome/Firefox/Safari; limited iOS/Android | Smallest build; shares browser WebCrypto/IndexedDB; background `alarms` API for polling |
| **Split-origin Home Screen PWA (no App Store)** | Static bundle hosted on a **separate origin** controlled by the independent party (or reproducible static host/Pages repo with published hashes), calling the coordinator via CORS | iOS (`Share → Add to Home Screen`), Android, desktop | Eliminates App Store gatekeeping and blocks a solo coordinator operator from swapping JS; weaker than a signed local binary if the static host itself is compromised (browsers do not cryptographically verify Service Worker updates). Isolated IndexedDB storage on iOS Home Screen PWAs is exempt from Safari's 7-day tab eviction, though OS disk pressure can still reclaim it |
| **Native desktop/mobile wrapper (e.g. Tauri)** | Co-signed release artifacts; pinned updater public key(s) | macOS/Windows/Linux; mobile requires separate store pipelines | OS keychain access, full background control; heavier release engineering |
| **Hybrid: signed desktop extension/wrapper + split-origin mobile PWA** | Strongest boundary on desktop; split-origin separation on iOS/Android without App Store | Broadest | Practical path if attendees are mobile-heavy and App Store distribution is undesirable |

Required invariants for any chosen client:
- Coordinator is treated strictly as an untrusted JSON API; client never
  executes server-supplied code.
- Manifest fingerprint `F` and coordinator base URL are pinned in client
  configuration or explicitly imported once; updates cannot silently swap `F`
  for an existing deployment `D`.
- Build outputs are reproducible (or independently attestable) with published
  SHA-256 hashes.

### 1.2 Daily key custody (phrase as cold backup, not login UX)

Preserve the frozen 16-byte entropy / 12-word BIP-39 phrase as the sole
**portable recovery secret** (no server vault), while eliminating routine
phrase entry:

1. **Enrollment / restore:** User generates or enters the 12-word phrase once
   and passes the existing hide-and-reenter entropy confirmation (`EVENT.md`).
2. **Local wrap:** Client wraps the 16-byte entropy locally using one of:
   - **WebAuthn PRF** (when supported by platform/authenticator): derive a
     32-byte wrapping key via `prf` with a fixed deployment-bound salt and
     AEAD-encrypt (AES-256-GCM) the 16-byte entropy in local storage.
     *Platform status (2026):* works reliably with platform passkeys on
     iOS 18.4+ / macOS 15+ (Apple Passwords / iCloud Keychain; avoid relying on
     cross-device flows on iOS 18.0–18.3 due to earlier CDA bugs) and Android
     Chrome (Google Password Manager). Third-party credential managers,
     Windows Hello, and roaming hardware keys on iOS remain partial or buggy—
     treat PRF as an enhancement with mandatory fallback, never a hard
     requirement.
   - **OS keychain / non-extractable WebCrypto wrap key:** wrap the 16-byte
     entropy in IndexedDB (or OS keychain in a native wrapper), unlocked via
     OS session/biometrics.
3. **Zero-retention invariant:** Never store raw phrase text; wipe decrypted
   entropy after deriving subkeys or closing the unlocked session.
4. **Cold-backup ergonomics:** Support optional printable recovery card / QR
   encoding of the 12-word phrase alongside the manual word list.

### 1.3 Metadata-minimal notifications (local polling vs. iOS Home Screen PWA)

Notification mechanics depend on platform background-execution rules:

- **Desktop extension / native wrapper — client-local polling (zero push state):**
  - Client wakes on a coarse, randomized schedule (e.g., every 6–24 hours plus
    random jitter; optionally only while the browser/app is open) and downloads
    the same full public board/mailbox segments as every other client.
  - All category filtering, trial decryption of responses, and introduction-state
    checks run locally, firing a **local OS/browser notification** only on a
    match.
  - **Privacy properties:** No push tokens, no per-member notification roster,
    no per-category audience counts, and no per-item fetches. Network timing
    still reveals coarse polling cadence unless routed through a relay.
- **iOS Home Screen PWA — topic-blind Declarative Web Push digests:**
  - *Hard platform constraint:* WebKit on iOS does **not** implement `Periodic
    Background Sync` or `Background Sync` (Chromium-only). The only background
    wake-up for a Home Screen web app is **Web Push** (iOS 16.4+; **Declarative
    Web Push** since iOS 18.4; requires no Apple Developer Program membership).
  - WebKit strictly enforces `userVisibleOnly: true`: every push must display a
    visible notification within ~30 seconds, and the third silent push
    permanently revokes the origin's push subscription. Silent "wake,
    trial-decrypt, stay quiet if nothing matched" pushes are therefore not
    viable on iOS.
  - *Workaround:* Send **coarse, topic-blind global broadcast digests** via
    Declarative Web Push (e.g., on a published weekly cadence or when a new
    board segment posts: *"New board segment available — open to check"*).
  - **Privacy tradeoff:** Preserves zero linkage between push endpoints and
    commitments `C` and zero per-category subscriptions, while introducing an
    unlinked list of `*.push.apple.com` device endpoints on the push
    broadcaster and exposing broadcast timing to APNs. Opt-in only; users who
    decline push still work via manual refresh on launch.

---

## Part 2: Epoch-bound membership and expulsion

Expulsion splits into two distinct problems:

- **Case A (Known bad actor):** The community knows *who* to remove (real-world
  misconduct or misconduct after contact exchange) and must revoke their
  credential without the operator normally holding a `person -> C` roster.
- **Case B (Anonymous bad actor):** A member posts abusive/spam/bait traffic
  anonymously without revealing their real-world identity.

### 2.1 Primary mechanism: Epoch-bound membership (Case A, zero circuit changes)

Replace permanent membership with **time-bounded epochs** (e.g., 6 or 12
months):

- **Separate tree per epoch (or epoch-scoped root):** Each epoch `e` has its
  own enrollment window, public log/tree (or epoch-tagged genesis/rollover
  entry), and expiration timestamp.
- **Renewal:** Prior to epoch `e + 1`, the operator (or sponsor group) issues
  renewal invitations to members in good standing using the existing bearer
  invitation/redemption/sealing protocol (`EVENT.md`).
- **Expulsion:** Silent non-renewal. An expelled person simply receives no
  epoch `e + 1` invitation. When epoch `e` ends (after a short grace overlap
  for in-flight introductions), epoch `e` roots are no longer accepted for
  new board requests, responses, or messages.
- **Credential derivation choice (open decision):**
  - *Option 1 — Reuse `C`:* Keep `[deployment, "membership", 1]` across epochs.
    Simplest, zero derivation change, but publicly links membership longevity
    across epochs (two epochs contain the same leaf `C`).
  - *Option 2 — Epoch-derived `C_e`:* Keep `[deployment, "membership", 1]` for
    epoch 0 (the late-December event), and derive `[deployment, "membership-epoch", 1, e]`
    for epochs `e >= 1` from the **same** 16-byte phrase entropy. Users never
    need a new recovery phrase, while epoch trees remain unlinkable to each
    other.
- **Sponsor accountability:** If sponsor groups (`DESIGN.md`) are adopted,
  revoking a sponsor halts their future mints and renewal grants without
  exposing which prior invitees were theirs.
- **Guarantees preserved:** Strict G1 (no operator roster), strict G2
  (unlinkable proofs), stock Semaphore v4 circuits unchanged.
- **Limitation:** Does not provide immediate mid-epoch removal; relies on
  board moderation and tight per-period budgets during the remainder of an
  epoch.

### 2.2 Optional escalation A: Threshold-escrowed enrollment mapping (immediate Case A)

Only investigate if mid-epoch expulsion of a known person becomes a hard
requirement:

- At enrollment, `(person_ref, C)` is threshold-encrypted (e.g. 3-of-5
  community stewards, excluding a solo operator) and stored off-coordinator
  (or as opaque ciphertexts).
- On a formal expulsion decision, a steward quorum decrypts **only** that
  person's `C` and signs a public `Zero(C)` log entry that zeroes the leaf at
  the next root boundary.
- Operator still holds no plaintext roster, but enrollment loses pure
  blindness (something must attest that the encrypted `person_ref` matches
  the redeemer, which conflicts with shuffled anonymous cards).

### 2.3 Optional escalation B: Threshold-traceable proofs (immediate Case B)

Documented here solely to mark the cost boundary—**not recommended unless
epoch rollover + moderation demonstrably fail**:

- Stock Semaphore v4 proofs are zero-knowledge over `C`; tracing an anonymous
  post back to its leaf is mathematically impossible without modifying the
  circuit.
- Supporting anonymous expulsion requires attaching verifiable threshold
  encryption of `C` (`ElGamal(PK_stewards, C)` on Baby Jubjub) inside the ZK
  circuit. A 3-of-5 steward quorum could decrypt `C` for a specific abusive
  post (recovering the leaf, still not the real-world name) and emit `Zero(C)`.
- **Cost:** Drops stock Semaphore v4 circuits; requires owning a custom circuit,
  trusted setup or universal-SRS proving system, verifier, and cryptographic
  audit.

---

## Investigation plan & open questions

Before committing to implementation, answer these questions with small spikes:

1. **Client form factor & split-origin PWA spike:** Measure attendees' daily
   platform split (desktop vs iOS/Android). If mobile without App Store is a
   requirement, prototype a split-origin iOS Home Screen PWA (CORS/CSP against
   the coordinator, iOS 18.4+ WebAuthn PRF + fallback wrap key, and opt-in
   Declarative Web Push broadcast digests) and confirm storage persistence
   across weeks of real iOS use.
2. **WebAuthn PRF matrix:** Test `prf` extension support and cross-device sync
   behavior on target browsers (Chrome/Safari/Firefox across macOS, iOS 18.4+,
   Android) and verify seamless fallback to a local wrap key when PRF is absent
   or intercepted by a non-PRF password manager.
3. **Code-signing & static-host governance:** Who holds the release co-signing
   key (and/or controls the split-origin static PWA host), how are bundle
   hashes published/checked, and what happens if that key is lost or rotated?
4. **Epoch cadence vs liquidity:** Compare 3-, 6-, and 12-month epochs against
   renewal drop-off, in-flight introduction deadlines across epoch boundaries,
   and whether renewal uses in-person events or remote out-of-band delivery.
5. **Cross-epoch linkability:** Decide between reusing `C` vs deriving
   `[deployment, "membership-epoch", 1, e]` from the same 16-byte entropy
   (note: must stay backward-compatible with epoch-0 event enrollments).
6. **Polling & push footprint:** Measure background bandwidth, battery impact,
   and jitter distribution for desktop local polling (100 / 500 / 2,000
   members) and verify whether a separate push relay should hold iOS broadcast
   endpoints rather than the coordinator.
7. **Moderation policy:** Define what the operator can remove from the public
   board mid-epoch (e.g., abusive/doxxing requests) and how removals are
   represented in immutable board segments without breaking client verification.

## Exit criteria for adoption

- Chosen client packaging validated end-to-end on target devices (pinned `F`,
  local wrap/unlock with PRF fallback, and either local background polling or
  topic-blind Declarative Web Push digests on iOS Home Screen PWA).
- Epoch lifecycle (overlap window, renewal issuance, expiry of prior epoch
  roots, in-flight introductions) modeled in TLA+ before implementation.
- Explicit decision recorded on Option 1 vs Option 2 for epoch commitment
  derivation and whether Escalations A/B remain out of scope.
