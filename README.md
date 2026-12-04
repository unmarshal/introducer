# Proxeny

An operator-blind referral protocol for private discovery and mutually consented introductions. Members use a static PWA, a separate Standing Directory, and a Rust Coordinator. A twelve-word recovery phrase derives directory authentication and independent epoch membership identities.

The Directory issues blind-signed renewal tokens to members in good standing. The Coordinator redeems tokens, seals commitments into a signed LeanIMT history, and verifies anonymous Semaphore v4 proofs for encrypted community activity. Three of five stewards can recover an escrowed person reference and authorize revocation of standing for future renewals.

Protocol documentation: [proxeny.net](https://proxeny.net). See the [architecture](docs/ARCHITECTURE.md) and [threat model](docs/THREAT_MODEL.md) for boundaries and limits.

## Repository

| Path | Purpose |
|---|---|
| [crates/proxeny-core/](crates/proxeny-core/) | Pure Rust validation, cryptography, protocol decisions and Groth16 verification |
| [crates/proxeny-coordinator/](crates/proxeny-coordinator/) | Single-tenant Axum/SQLite reference Coordinator |
| [sdk/](sdk/) | Shared JS protocol client, cryptography, history verification and proofs |
| [pwa/](pwa/) | Static Member PWA configured by `community.json` |
| [stewards/](stewards/) | Headless Standing Directory and signed Community Admin API |
| [scripts/](scripts/) | Build, bootstrap and three-service demo |
| [tests/](tests/) | Directory unit tests and E2E tests against the real Rust binary |
| [specs/](specs/) | Protocol specifications, 71-check event suite and ThreeService model |
| [interop/](interop/) | Locked JS/Python/Rust cryptographic and LeanIMT vectors |
| [docs/](docs/) | Architecture, threat model, roadmap and glossary |
| [site/](site/) | Static protocol website |
| [nix/](nix/) | Rust/Web builds, hermetic checks and pinned development tools |

The pre-cleanup implementation is retained at Git tag `epoch-0-archive`. The root Cargo workspace and lockfile cover the two current crates; `interop/rust` retains its independent manifest and lockfile. Existing protocol wire tags remain unchanged.

## Local demo

```sh
nix develop
npm ci --ignore-scripts
just demo
```

The demo builds `target/debug/proxeny-coordinator` and starts the Member PWA at `http://127.0.0.1:5173`, Coordinator at `http://127.0.0.1:8787`, and Directory API at `http://127.0.0.1:8790`, printing a bootstrapped Admin recovery phrase. Ports can be overridden with `DEMO_CLIENT_PORT`, `DEMO_COORDINATOR_PORT`, and `DEMO_STEWARD_PORT`.

1. Unlock the Member PWA with the printed Admin phrase to access the **Admin** tab (or run `proxeny-stewards bootstrap-admin <auth_pubkey> [label]` / `grant-admin <pseudonym_id> [label]`).
2. Mint bearer invite links/QR cards or register a member's public key in the **Admin** tab.
3. Seal the Coordinator's pending admissions and verify inclusion in the PWA.
4. To exercise exclusion, recover the member's escrow with three steward shares in the **Admin** tab, revoke standing, and open the next epoch.

For QR onboarding, mint a bearer batch in **Bearer invites & QR cards**, then print the cut-out sheet or download its URLs. The default is 20 cards expiring in 168 hours. Opening a card's URL removes its secret fragment from browser history immediately; after phrase confirmation, the PWA claims the invitation and proceeds through blind issuance and redemption to **Awaiting seal**. Codes remain only in the current browser session and are returned once; **Clear minted codes** removes them from the page, while **Revoke unused** invalidates unclaimed cards in a batch.

`POST /api/admin/invites/mint` also accepts `{ named: [{ pseudonym_id, escrow }], expires_in_hours }` instead of `count` to reserve pseudonyms with encrypted escrow. Bearer invitations create pseudonyms at claim time and have no person-reference escrow. The Directory stores only deployment-bound invite hashes; retries by the claiming key remain valid after expiry and return current standing.

Auto-seal is opt-in: set `AUTO_SEAL_INTERVAL_SECONDS=30` on the Steward service (or pass `autoSealIntervalSeconds: 30` to `startStewards`). Unset or `0` disables it. Enabled intervals must be canonical integers from 5 through 2147483 seconds. The timer seals the active epoch, skips overlapping timer requests, logs failures, and stops when the server closes. Invite URLs use `COORDINATOR_CLIENT_ORIGIN`; redemption uses the PWA's configured `coordinatorUrl`, including tenant paths.

`just demo --reuse` retains state under `.demo-data/reuse`; the default fresh run removes its temporary state on exit. The demo persists the Coordinator administration key in the Steward data directory and pins its public key at Coordinator startup. `STEWARD_ADMIN_SEED` can supply a 32-byte lowercase hex seed; it must match any previously persisted key.

The demo stores all five disposable steward shares together. Independent steward custody is required outside this local demonstration. The current PWA supports local password wrapping; recovery requires the phrase and an authenticated deployment configuration.

`just web-build` bundles the Member PWA using the pure-JS root lockfile and Nix-provided `rolldown`. Inside `nix develop`, `PROXENY_ZK_ARTIFACTS` supplies immutable, hash-pinned Semaphore artifacts from the Nix store without runtime downloads. Outside the shell, missing artifacts are downloaded into `pwa/artifacts/`; all artifacts are SHA-256 verified before bundling. `ROLLDOWN_BIN` can override the bundler, and `PROXENY_COORDINATOR_BIN` can select a prebuilt Coordinator for the demo and E2E tests. Generated bundles and artifacts are ignored by Git.

`nix build .#pwa` produces the self-contained static Member PWA in `result/`, including its ZK artifacts.

## Verification

```sh
nix develop --command just check
nix develop --command just e2e
nix develop --command just interop
nix develop --command just models
nix flake check -L
```

`check` runs Rust/Nix formatting, strict Clippy, workspace tests and script lint. `e2e` builds and spawns the Rust Coordinator, checks three origins and SQLite/WAL privacy, exercises real Groth16 proofs, blind issuance and redemption, encrypted responses, mutual introductions, polls, quorum recovery and revocation, epoch cutover and phrase-only restore. `models` runs the 71 event checks followed by [ThreeService.tla](specs/ThreeService.tla).

`just check-nix` (`nix flake check -L`) runs the hermetic Rust build, formatting, Clippy and workspace tests, PWA build, Steward tests, E2E tests against the Nix-built Coordinator, and ThreeService TLC model check. npm lifecycle scripts are disabled during dependency installation.

`just fmt` formats Rust and Nix. `just site` serves the website at `http://127.0.0.1:8080`.

## Documentation

- [Architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), [roadmap](docs/ROADMAP.md), [domain glossary](docs/UBIQUITOUS_LANGUAGE.md).
- [Post-quantum readiness](site/post-quantum.html): hybrid X-Wing confidentiality, ML-DSA-65 + Ed25519 manifests/checkpoints, steward custody, and phased migration roadmap.
- [Event baseline](specs/EVENT.md), [public history formats](specs/HISTORY.md), [model scope](specs/MODEL.md), [protocol design](specs/DESIGN.md), [client and epoch investigation](specs/CLIENT_AND_EPOCHS.md).
- [Interop profile and checks](interop/README.md).

Licensed under [Apache-2.0](LICENSE).
