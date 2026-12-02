# Proxeny Roadmap & Ideas

This roadmap tracks the path from the verified 3-entity PoC and reference Rust crates to a production multi-community ecosystem ([proxeny.net](https://proxeny.net) open protocol & [proxeny.io](https://proxeny.io) managed hosting).

---

## Completed

- **Epoch-0 Event Enrollment Baseline** ([specs/EVENT.md](../specs/EVENT.md), [app/](../app/README.md), [interop/](../interop/README.md)): Phrase-derived Semaphore v4 identity, bearer invitations, Rust/SQLite coordinator, public LeanIMT log, strict Ed25519 checkpoints, IndexedDB CAS pins, WebAuthn PRF / AES-GCM local custody, and 71/71 TLC checks.
- **3-Entity Split-Origin PoC** ([poc/](../poc/README.md), [poc/ThreeServicePoc.tla](../poc/ThreeServicePoc.tla)):
  - Static `community.json`-driven Member PWA.
  - Blind Coordinator (zero PII/pseudonyms, RSA-PSS-SHA384 token verification, rolling `Append` seals, epoch cutovers, per-epoch E2EE board/responses/mailbox/intros/polls).
  - Standing Directory + Steward Web App (random `pseudonym_id`s, RFC 9474 blind-signed epoch tokens, 3-of-5 Baby Jubjub DLEQ escrow, 3-of-5 Schnorr quorum revocation).
- **Pure-Rust Protocol Core & Single-Tenant Reference Coordinator** ([crates/introducer-core/](../crates/introducer-core/), [crates/introducer-coordinator/](../crates/introducer-coordinator/)):
  - Functional-core Rust library with LeanIMT (`light-poseidon`), strict Ed25519, RFC 9474 RSA-PSS-SHA384, and pure-Rust `ark-groth16` BN254 Semaphore v4 proof verification (no Node sidecar required).
  - Clean Tokio + Axum single-tenant reference Coordinator binary for self-hosted communities.

---

## Next Milestone — Daily-Use Member Primitives

Build the core community workflows on top of the adopted 3-entity stack using stock Semaphore v4 circuits:

1. **Anonymous Board & Local Discovery:** Fixed-size immutable board segments, scoped nullifier rate limits, and client-local category filtering configured via `community.json`.
2. **Encrypted Responses & Pair Mailbox:** HPKE-encrypted responses (with inner membership proof) and pairwise tag-addressed 1-on-1 messaging.
3. **Fair Double-Opt-In Introductions:** Atomic deposit → mutual accept → simultaneous contact-package release (with optional out-of-band transcript code verification).
4. **Anonymous 1-Member-1-Vote Polls:** Reusing scoped Semaphore nullifiers per poll ID (zero extra circuit work).
5. **Opt-In iOS Web Push Digests:** Topic-blind weekly Declarative Web Push broadcast notifications ([spikes/web-push/](../spikes/web-push/README.md)).

---

## Phase 2 — Easy Community Spin-Up & Multi-Tenant Operators

Make standing up a new community a 5-minute, zero-code workflow:

1. **Multi-Tenant Rust Coordinator:** Promote the 3-entity protocol into `app/coordinator/` with `/api/<D>/...` tenant isolation, per-community rate limits/quotas, and configurable epoch lengths (monthly, quarterly, semi-annual, annual).
2. **Single-Binary Steward App + Standing Directory:** Embedded admin UI + SQLite with a browser First-Run Wizard (3-of-5 share card generation/export, automatic epoch RSA key sync).
3. **1-Click Static PWA Hosting & Custom Themes/Branding:** Config generator producing `community.json` (enabled modules, categories, `unlockMethods` such as `passkey` and/or local client-side `password`, custom post/contact fields, theme colors, logo/icons, custom copy, and pinned `F`) with 1-click deploy to the community's own Cloudflare Pages / GitHub Pages origin — plus a clean client JS SDK so communities can build completely custom-skinned frontends without touching any cryptography.
4. **Community-Level Hosting & Billing:** Separate billing/provisioning portal where independent Coordinator operators can bill communities (never individual members) to host blind Coordinator tenants.

---

## Phase 3 — Hardening & Future Ideas

- **Independent Checkpoint Co-Signing:** Allow the community's Standing Directory (or an independent witness) to verify and co-sign Coordinator checkpoints, closing the split-view / equivocation gap.
- **Store-and-Forward Relay:** Mix and batch writes across communities to eliminate IP/timing correlation between Standing Directory token fetch and Coordinator redemption.
- **Configurable Per-Community / Per-Category Identity Modes (`identityMode`):** Let each community (or individual board category) choose between `anonymous` (fully unlinkable Semaphore proofs), `pseudonymous` (persistent phrase-derived Ed25519 `handle_pk` + display handle signed *inside* `K_board_e` ciphertexts for reputation without exposing a user graph to the Coordinator), or `verified-name` (Steward/Directory-signed `(display_name, handle_pk)` certificate verified locally inside `K_board_e` posts while the Coordinator remains 100% blind).
- **Coarse Verified Role Trees:** Optional per-community role trees (e.g., *Founders*, *Investors*, *Hiring Managers*, *Sponsors*) using stock Semaphore v4 so members can prove verified roles anonymously within sufficiently large cohorts (20–50+ members).
- **Rich Vetting Profiles in Steward Escrow:** Configurable onboarding forms stored exclusively inside the 3-of-5 encrypted escrow payload (never visible to Standing Directory or Coordinator).
- **Signed Client Boundary:** Reproducible, co-signed browser extension or native mobile wrapper to remove static-host JavaScript code-delivery trust.
- **External Security Audit:** Independent cryptography and integration review (constant-time blind signing, proof verification glue, IndexedDB/WebCrypto custody, CORS/CSP boundaries) ahead of high-stakes deployments.
