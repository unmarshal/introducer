# Proxeny Architecture

Proxeny *(formerly Introducer)* has standardized on a **3-entity split-origin architecture** (implemented and verified end-to-end in [poc/](../poc/README.md) with the pure-Rust protocol core and single-tenant reference Coordinator in [crates/](../crates/)), built on top of the frozen Epoch-0 event enrollment baseline ([specs/EVENT.md](../specs/EVENT.md), [app/](../app/README.md)).

---

## 1. Three Deployed Services & Four Trust Boundaries

Rather than concentrating accounts, keys, and content on one server, Proxeny splits state across four independent boundaries (deployed as three separate services plus offline/threshold-encrypted steward custody):

| Boundary | Reference Implementation | Holds | Never Sees |
|---|---|---|---|
| **1. Community Member PWA** *(100% static files + `community.json`)* | `app/web/`, `poc/pwa/` | 12-word BIP-39 phrase (wrapped locally), derived keys, IndexedDB checkpoint pins, local category filters & enabled UI modules | Other members' private keys or identities |
| **2. Blind Coordinator** *(single-tenant or multi-tenant by `D`)* | `app/coordinator/`, `poc/coordinator/` | Public commitments `C_e`, LeanIMT membership log, scoped nullifiers, encrypted board/mailbox/introduction rows, spent token digests | Names, emails, pseudonyms, `auth_pubkey`, phrase entropy, category opt-ins, message plaintext |
| **3. Standing Directory & Steward Web App** | `poc/stewards/` | Random 128-bit `pseudonym_id`, phrase-derived `auth_pubkey`, `standing` (`active \| revoked`), per-epoch blind-signature ledger, opaque 3-of-5 encrypted escrow blobs | Plaintext names/emails, email hashes, commitments `C_e`, board/mailbox/intro activity |
| **4. Steward Quorum (3-of-5)** | `poc/lib/escrow.mjs` | 5 Baby Jubjub key shares (`PK_stewards`); any 3 shares decrypt `{ person_ref, pseudonym_id }` with Chaum–Pedersen DLEQ proofs and co-sign `introducer-revoke-v1` Schnorr revocations | Coordinator DB, commitments `C_e`, proofs, nullifiers, board/mailbox activity |

### Easy Community Spin-Up & Shared Coordinators
- **Static PWA (`community.json`):** Every community can deploy the exact same audited static PWA bundle (GitHub Pages, Cloudflare Pages, Netlify, S3) and customize only a single `community.json` (`deploymentId`, `communityName`, `coordinatorUrl`, `directoryUrl`, `manifestFingerprint`, enabled modules, categories).
- **Multi-tenant Coordinator:** Because every HKDF context, manifest, log entry, checkpoint, and epoch RSA key is domain-separated by Deployment ID `D`, a neutral Coordinator host can serve multiple independent communities while each community retains full sovereignty over its PWA, Standing Directory, epoch cadence, and 3-of-5 stewards.

---

## 2. Single-Phrase Key Hierarchy

Every member backs up **one 12-word English BIP-39 phrase** encoding 16 random bytes of entropy (decoded directly to 16 entropy bytes — no BIP-39 PBKDF2 seed step). All keys derive via **HKDF-SHA256** with fixed salt `SHA256(UTF8("introducer/hkdf/v1"))` and canonical compact JSON `info` arrays:

| Purpose | HKDF `info` | Output / Conversion | Status |
|---|---|---|---|
| **Epoch 0 membership** | `[D, "membership", 1]` | 32 bytes → `@semaphore-protocol/identity@4.14.0` → `C_0 = poseidon2(A_0)` | **Frozen (`EVENT.md`)** |
| **Epoch `e >= 1` membership** | `[D, "membership-epoch", 1, e]` | 32 bytes → Semaphore `Identity` → unlinkable `C_e` | Spiked (`spikes/epochs/`) |
| **Directory authentication** | `[D, "directory-auth", 1]` | 32-byte Ed25519 seed → `auth_pubkey` for Standing Directory lookup & signing | Spiked (`spikes/renewal-directory/`) |
| **Deterministic renewal blind** | `[D, "renewal-blind", 1, e]` | 112 bytes → 32B `token_msg` + 48B PSS salt + 32B blinding seed | Spiked (`spikes/renewal-directory/`) |
| **Board / response / intro keys** | `[D, "request-kem" \| "respond-kem" \| "intro-kem" \| ..., 1, ...]` | HPKE X25519 & Ed25519 keys | Proposed (`DESIGN.md`) |

**Why deterministic derivation matters:**
- **Daily UX:** The 16-byte entropy is wrapped locally behind Face ID / Touch ID (`app/web/custody.js`), so users never type their phrase in day-to-day use.
- **Zero-vault recovery:** Losing a phone requires only the 12 words (plus the authenticated deployment fingerprint/checkpoint) to restore current-epoch membership, directory authentication, and exact idempotent retry requests if a renewal was interrupted mid-flight.

---

## 3. Core Cryptographic Profile (Frozen for Event Baseline)

Verified across JavaScript, Python, and Rust in [interop/](../interop/README.md):

- **Mnemonic:** English BIP-39 12 words (`@scure/bip39@2.0.1`), NFKD-normalized, strict checksum + hide-and-reenter entropy confirmation.
- **Identity:** `@semaphore-protocol/identity@4.14.0` (`@zk-kit/eddsa-poseidon@1.0.4`, Baby Jubjub subgroup order `q = order >> 3`, `C = poseidon2(A)` in BN254 `Fr`).
- **Membership Tree:** Ordered binary LeanIMT (`@zk-kit/lean-imt@2.2.5`) with two-input original Poseidon (`poseidon-lite@0.3.0` / `light-poseidon@0.3.0`), empty root explicitly `"0"`.
- **Public History & Checkpoints:** Canonical JSON-array byte encodings, domain-separated SHA-256 hash chain, strict cofactorless Ed25519 signatures rejecting small-order/identity points, and IndexedDB compare-and-swap (`durability: "strict"`) client pin advancement ([specs/HISTORY.md](../specs/HISTORY.md)).

---

## 4. Configurable Epochs & Zero-Tap Blind Renewal

To support bad-actor removal without an operator roster or custom ZK circuits, membership rolls over on a **community-chosen cadence** (e.g., monthly, quarterly *(recommended default)*, semi-annual, or annual; modeled in `spikes/epochs/`, `spikes/renewal-directory/`, and `poc/ThreeServicePoc.tla`):

```mermaid
sequenceDiagram
    participant PWA as Split-Origin PWA
    participant Dir as Standing Directory (Zero PII)
    participant Coord as Blind Coordinator

    Note over PWA,Coord: Renewal window opens (1–2 weeks before cutover T)
    PWA->>Dir: Signed lookup / issue(epoch=e+1, blinded_msg) using auth_pubkey
    Dir->>Dir: Check standing == active & 1-per-epoch ledger
    Dir-->>PWA: RFC 9474 blind_sig (idempotent on exact retry)
    PWA->>PWA: Unblind locally → verify native RSA-PSS-SHA384
    Note over PWA: Randomized delay / relay (anti-correlation)
    PWA->>Coord: Redeem(e+1, token_msg, token_sig, C_{e+1})
    Coord->>Coord: Verify PK_{e+1}, mark H(token_msg) spent, enqueue C_{e+1}
    Coord->>Coord: Shuffled Append seal → signed checkpoint
    Note over PWA,Coord: Cutover T — Epoch e stops new writes, grace [T, U) finishes in-flight intros
```

Key properties:
- **Rolling mid-epoch onboarding:** Newcomers can join mid-quarter via rolling `Append` seals without waiting for the next quarter and without resetting existing members' nullifier budgets (verified in [EpochMembership.tla](../spikes/epochs/EpochMembership.tla)).
- **Unlinkable across epochs:** `C_e` and `C_{e+1}` share no public link; blind signatures (`RFC 9474 RSABSSA-SHA384-PSS-Deterministic`, 3072-bit RSA, one key per epoch pinned in `epoch-manifest-v2`) break the link between `pseudonym_id` and `C_{e+1}` (verified in [RenewalDirectory.tla](../spikes/renewal-directory/RenewalDirectory.tla) and [spikes/renewal-directory/check.mjs](../spikes/renewal-directory/check.mjs)).

---

## 5. Bad-Actor Removal Ladder

Bad-actor removal cleanly separates **Case A (known person)** from **Case B (anonymous abuser)** ([spikes/revocation/README.md](../spikes/revocation/README.md)):

1. **Option 1 — Default (zero custom circuits):**
   - Moderate harmful board content, revoke sponsor grant if applicable, and flip `standing = revoked` on the person's `pseudonym_id` in the Standing Directory.
   - At the next quarterly cutover `T`, their old leaf expires and they receive no Epoch `e + 1` renewal token.
2. **Option 2 — Escalation for immediate mid-epoch Case A (only if quarterly lag proves unacceptable):**
   - Require check-in registrar attestation binding `person_ref → C` under 3-of-5 steward threshold encryption, then publish a steward-signed `Zero(C)` entry with immediate invalidation of all pre-`Zero` roots (no root grace window across `Zero`).
3. **Option 3 — Escalation for anonymous Case B (only if moderation + budgets fail):**
   - Extend the Semaphore v4 circuit to include verifiable Baby Jubjub ElGamal encryption of `A` under a 3-of-5 steward key (`C1 = k·G`, `C2 = A + k·PK_stewards`, recovering `C = poseidon2(A)` off-circuit with Chaum–Pedersen DLEQ proofs on steward shares). Measured depth-16 cost: **5,447 → 8,757 R1CS** (crossing `2^13 → 2^14`), dropping stock audited Semaphore artifacts.
