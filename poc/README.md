# Introducer local proof of concept

Run from the repository root with Node 24 and the existing installs in `interop/node_modules` and `app/node_modules`.

```sh
bash poc/demo.sh
node poc/check.mjs
```

The demo installs locked Semaphore v4 proving dependencies (`poc/package-lock.json`) and fetches the SHA-256-pinned depth-16 Semaphore `.wasm`/`.zkey` artifacts once into `poc/artifacts/` (served locally from the static PWA origin so the browser never hits an external CDN), builds both browser bundles with Rolldown, opens Epoch 1, and starts three loopback servers. The default creates a fresh deployment and removes its databases on shutdown. Use `bash poc/demo.sh --reuse` to keep the same keys, epoch, roster and databases in `poc/.demo-data/reuse/`. Ctrl-C stops all three processes. The test suite uses ephemeral ports and separate disposable state.

### Community features included in the PoC

- **Membership & Zero-Tap Renewal:** 12-word phrase, RFC 9474 blind-signed epoch tokens, rolling `Append` seals, and 3-of-5 Baby Jubjub DLEQ escrow + Schnorr quorum revocation.
- **E2EE Board (`K_board_e`) + Local Category Filtering:** Per-epoch symmetric board key delivered only to active members by the Standing Directory (never sent to Coordinator; withheld from revoked members next epoch). Posts are padded 4 KiB AES-256-GCM ciphertexts authorized by real Semaphore v4 depth-16 Groth16 proofs with scoped nullifiers.
- **E2EE Responses:** Padded 1 KiB ephemeral X25519 + AES-256-GCM replies encrypted directly to the requester's key (zero `post_id` in cleartext; requesters trial-decrypt locally).
- **Fair Double-Opt-In Introductions:** Deposit → Mutual Accept → Atomic Joint Release → Signed Acknowledge/Delete.
- **Anonymous 1-Member-1-Vote Polls:** E2EE poll definitions under `K_board_e` with one Semaphore nullifier per `(epoch, poll_id)` and live tallies.

If a default port is taken, set `DEMO_CLIENT_PORT`, `DEMO_COORDINATOR_PORT`, or `DEMO_STEWARD_PORT` before launching. For example, `DEMO_COORDINATOR_PORT=8788 bash poc/demo.sh` updates both CORS and the generated community config.

| Origin | Role |
| --- | --- |
| [Member PWA](http://127.0.0.1:5173/) | Holds the recovery entropy on-device, derives directory and epoch identities, blinds and unblinds renewal tokens, and verifies signed inclusion. Optional passphrase wrapping uses PBKDF2-SHA256 and AES-256-GCM. |
| [Coordinator manifest](http://127.0.0.1:8787/api/manifest) | Pins the Directory’s epoch RSA keys, accepts anonymous redemptions, shuffles sealed batches, and publishes Ed25519 checkpoints over ordered LeanIMT history. |
| [Steward console](http://127.0.0.1:8790/) | Encrypts identities in the browser, manages pseudonymous standing and blind issuance, and opens escrow in the browser with three verified Baby Jubjub shares. |

Generate and confirm a phrase in the Member PWA, then copy its onboarding public key into the Steward registrar. Once the PWA displays **Awaiting seal**, trigger a seal and watch the PWA verify inclusion. Repeat in another browser profile to create a second member. Select any three demo stewards, decrypt escrow, and revoke one member. Open the next epoch, let the unlocked clients check for renewal, then seal again. The revoked member’s prior inclusion remains in the signed history. Restore from the same 12 words to recover the directory identity and check every epoch again.

## Static deployment

Publish the contents of `poc/pwa/dist/` on an independent HTTPS origin. Edit its `community.json` with the deployment ID, display name, Coordinator and Directory URLs, trusted Coordinator manifest fingerprint, and categories. Build with `node poc/build.mjs` before applying the deployment’s config. Set `COORDINATOR_CLIENT_ORIGIN` on both API services to the static origin and `STEWARD_ORIGIN` on the Coordinator to the Steward origin. The bundle reads the JSON at runtime and uses relative asset URLs.

## Demo protocol choices

- Opening an epoch pins its RSA key and reserves 5,000 admissions in its initial Mint. That count is a capacity allocation. The Directory inspector shows actual issuance while signed Append entries show actual sealed spends.
- Epochs use the renewal spike’s versioned manifest and the epoch spike’s separate log formats. A signed roster binds the immediate demo cutover and ordered epoch fingerprints to the pinned deployment. Cutover seals outgoing pending redemptions before activating the successor. The full scheduled overlap and grace policy is outside this demo.
- The Steward console has all five disposable shares for convenience. It keeps them in a separate local file and opens escrow in the browser. The local Steward origin has demo administrator authority. The Coordinator’s admin API uses a server-side credential.
- The PWA checks for renewal while unlocked and pins verified checkpoints with IndexedDB when strict durability is available. A fresh browser bootstraps from the configured fingerprint and the current signed snapshot. Demo traffic uses loopback HTTP and the two APIs observe network timing.
