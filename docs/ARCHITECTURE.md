# Proxeny Architecture

Proxeny deploys three services with four trust boundaries. The [Member PWA](../pwa/), [Standing Directory and Steward Console](../stewards/), and [Rust Coordinator](../crates/proxeny-coordinator/) communicate across separate origins. Steward threshold custody is a fourth boundary. Shared browser and service cryptography lives in [sdk/](../sdk/); pure Rust protocol decisions live in [proxeny-core](../crates/proxeny-core/).

## State boundaries

| Boundary | Holds |
|---|---|
| Member device | Phrase entropy, derived membership and authentication keys, board key, local filters, checkpoint pins |
| Coordinator | Commitments, public signed history, spent token digests, scoped nullifiers and encrypted community objects |
| Standing Directory | Random pseudonyms, authentication public keys, standing, blind-issuance ledger, epoch RSA keys and board keys, encrypted escrow |
| Steward quorum | Shares permitting t-of-n (default 3-of-5) escrow recovery and quorum-signed standing revocation (Directory-held in the reference release; separate custody is not yet implemented) |

The Coordinator holds no names, pseudonyms, directory authentication keys or board keys. The Directory holds no membership commitments or community activity. Its epoch board keys do permit board and poll decryption if the corresponding ciphertexts are obtained. The current reference release generates and stores all steward shares on the Directory and sends them to administrators; independent share custody is not yet separated.

## Member client and key hierarchy

[pwa/community.json](../pwa/community.json) selects the deployment ID, origins, pinned manifest fingerprint, enabled modules, link policy (`links`: `"plain"` default or `"disallow"`), and categories. The PWA uses the shared [member client](../sdk/member.mjs) for enrollment/history and [community client](../sdk/community.mjs) for encrypted activity. User-authored posts, comments, polls and messages render strictly as plain text with zero link previews; [links.mjs](../sdk/links.mjs) provides pure client-side URL detection and tracking-parameter cleanup for composer privacy guardrails. Password-based AES-GCM wrapping and phrase confirmation are implemented in [browser.mjs](../pwa/browser.mjs); [pins.mjs](../pwa/pins.mjs) advances IndexedDB checkpoint pins using compare-and-swap.

A twelve-word English BIP-39 phrase encodes 16 entropy bytes. HKDF-SHA256 uses the existing salt `SHA256(UTF8("introducer/hkdf/v1"))` and compact JSON context arrays:

| Purpose | Context | Output |
|---|---|---|
| Frozen event membership *(interop v1)* | `[D, "membership", 1]` | 32 B |
| Epoch membership | `[D, "membership-epoch", 1, e]` | 32 B |
| Directory authentication | `[D, "directory-auth", 1]` | 32 B |
| Deterministic renewal blind | `[D, "renewal-blind", 1, e]` | 112 B (`token_msg` 32 ‖ `pss_salt` 48 ‖ `blind_seed` 32) |

[sdk/crypto.mjs](../sdk/crypto.mjs) derives and signs these values. Deterministic blinding makes retries reconstructible from the phrase. The [interop suite](../interop/README.md) retains the locked identity/tree and public-history profiles.

## Enrollment and cutover

1. The Console registers a random pseudonym, its directory authentication public key, and encrypted `{person_ref, pseudonym_id}` escrow.
2. The Directory signs one blinded token per active pseudonym per epoch. An exact retry returns the recorded signature; a different blind is rejected.
3. The member unblinds and verifies the RSA-PSS-SHA384 signature, then redeems it with an independently derived epoch commitment at the Coordinator.
4. The Coordinator records the spent token digest and pending commitment atomically. Sealing shuffles and appends pending commitments to the LeanIMT and signs the public checkpoint.
5. At cutover, the Directory activates a distinct pinned RSA key. Revoked members cannot obtain fresh issuance; existing tokens cannot be selectively cancelled.

Rolling appends admit members during an epoch. Clients replay ordered history and verify signed checkpoints before using a sealed root. [ThreeService.tla](../specs/ThreeService.tla) models issuance, redemption, quorum revocation and cutover; [tests/e2e.mjs](../tests/e2e.mjs) exercises these flows against the Rust binary.

## Coordinator transport and administration

The single-tenant binary exposes `/v1/health`, `/v1/manifest`, epoch snapshots, redemption, board posts, responses, mailbox, introductions and polls. [http.rs](../crates/proxeny-coordinator/src/http.rs) defines the routes; [transport.rs](../crates/proxeny-coordinator/src/transport.rs) enforces request limits, canonical paths, origin policies and security headers.

Member writes allow only the configured Member origin. Administration allows only the configured Steward origin when an Origin header is present and always requires a signature. Server-to-server requests may omit Origin.

The Steward service signs `/v1/admin/epochs`, `/v1/admin/seal`, `/v1/admin/hide`, `/v1/admin/mute-persona`, `/v1/admin/unmute-persona` and `/v1/admin/policy` with a persisted Ed25519 key. The pure `signAdminRequest` helper accepts explicit timestamps, nonces and the exact serialized body. The existing signed array is:

```text
["proxeny-admin-v1", "steward:" + D, method, path, timestamp_string, nonce_hex, sha256(raw_body)]
```

Headers are `x-admin-timestamp`, `x-admin-nonce` and `x-admin-sig`. Rust enforces the 300-second window and consumes valid nonces once, including when an authenticated operation is rejected. The Coordinator public signing key and the Steward administration key serve distinct roles.

Protocol domain tags, including `introducer-manifest-v1`, `introducer-identity-tree-v1`, `epoch-manifest-v2` and `proxeny-epoch-roster-v1`, retain their existing encodings.

## Anonymous community activity

Semaphore v4 depth-16 Groth16 membership proofs authorize board posts, encrypted responses, mailbox writes, introduction deposits and polls. The Rust core verifies proofs using `ark-groth16`; unique nullifier inserts and object writes occur in the same SQLite transaction. Clients perform category filtering and decrypt content locally.

Contact packages become available only after both parties deposit and accept. Signed acknowledgements remove the corresponding retained ciphertext packages. Poll votes use a stable per-member, per-poll nullifier. The Coordinator can hide board posts, comments and polls through signed administration requests, and enforces each community's `posting_policy` (`handle_required` by default, or `allow_anonymous` opt-in via `/v1/admin/policy`) on board posts and comments while keeping polls anonymous. Persona reads (`GET /v1/epochs/{epoch}/personas`) are cohort-scoped to personas claimed in `<= epoch`.

## Implementation discipline

The Rust core receives explicit state and time and returns decisions or effect plans. The Axum/SQLite shell reads inputs, invokes that core and applies effects transactionally. Shared JS cryptographic helpers remain separate from HTTP, storage and browser shells. See the [glossary](UBIQUITOUS_LANGUAGE.md) and [threat model](THREAT_MODEL.md) for terminology and limits.
