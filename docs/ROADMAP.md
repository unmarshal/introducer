# Proxeny Roadmap

## Implemented reference stack

- [Pure Rust core](../crates/proxeny-core/) and [single-tenant Coordinator](../crates/proxeny-coordinator/): strict Ed25519, LeanIMT/Poseidon, RSA-PSS renewal verification, signed history, atomic nullifier use and native Groth16 verification.
- [Shared SDK](../sdk/), [Member PWA](../pwa/) and [Standing Directory / Steward Console](../stewards/): phrase-derived identities, blind issuance, local history verification, encrypted board and responses, mutual introductions, anonymous polls and quorum recovery/revocation.
- [Three-service E2E suite](../tests/e2e.mjs) against the real Rust Coordinator; [Directory unit tests](../tests/stewards.test.mjs).
- [Event models](../specs/MODEL.md), [ThreeService model](../specs/ThreeService.tla), and locked [interop vectors](../interop/README.md).
- [Build and demo scripts](../scripts/) with pinned browser dependencies and SHA-256-verified Semaphore artifacts.

The earlier implementation is preserved at `epoch-0-archive`. Current paths and commands are documented in the [README](../README.md).

## Next work

1. Separate steward share custody and recovery ceremonies from the disposable local demo setup.
2. Harden the Member PWA's local custody, browser lifecycle and accessibility; add browser-driven regression coverage alongside the HTTP E2E suite.
3. Complete pairwise mailbox user flows and validate them under reconnects and interrupted delivery.
4. Make community configuration and static deployment reproducible, including authenticated distribution of the deployment fingerprint.
5. Define explicit epoch scheduling and introduction-completion policy before adding automatic cutover operations.

## Hardening and research

- Independent checkpoint comparison or co-signing to expose split views.
- Store-and-forward relay experiments to reduce issuance/redemption timing correlation.
- Topic-blind push notifications without uploading category subscriptions.
- Signed client distribution and reproducible bundle verification.
- Independent review of blind signing, proof verification, browser custody, origin boundaries and transactional behavior.

[THREAT_MODEL.md](THREAT_MODEL.md) distinguishes implemented guarantees from assumptions. Proposed protocol mechanisms remain in [DESIGN.md](../specs/DESIGN.md); the [event baseline](../specs/EVENT.md) and locked wire profiles remain compatible.
