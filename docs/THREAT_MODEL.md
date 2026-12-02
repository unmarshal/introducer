# Proxeny Threat Model & Guarantees

This document summarizes what Proxeny *(formerly Introducer)* cryptographically guarantees, what happens under each partial or joint compromise, and what it **explicitly does not guarantee**.

---

## 1. Core Guarantees

| ID | Guarantee | Cryptographic / Architectural Basis |
|---|---|---|
| **G1** | **No coordinator roster:** Coordinator durable state holds no names, emails, handles, pseudonyms, or `person → leaf` mappings. | Data model + separation from Standing Directory & Steward Escrow; assumes coordinator does not secretly log redemption IPs/cards. |
| **G2** | **Unlinkable authorization:** From protocol data, nobody can tell which leaf `C_e` authored an action or link two actions by the same member (except inside one introduction or one request's introductions). | Stock Semaphore v4 Groth16 zero-knowledge proofs + Poseidon nullifiers; epoch-derived `C_e` prevents cross-epoch leaf joins. |
| **G3** | **Members-only, rate-limited actions:** Only sealed members of the active epoch can act, bounded per budget period. | LeanIMT membership proof + atomic unique `(D, e, scope, nullifier)` insertion. |
| **G4** | **Fair, mutually consented disclosure:** Contact packages release jointly only after both sides deposit and accept; cannot be retracted after commit. | Coordinator atomic transaction + HPKE recipient encryption. |
| **G5** | **Private discovery:** Category opt-in never leaves the device; no audience counts exist. | Client-local filtering of full board/mailbox downloads + topic-blind global push digests on iOS (`spikes/web-push/`). |
| **G6** | **Auditable membership growth:** Member counts rise only through logged mints and sealed appends. | Append-only public log, strict Ed25519 checkpoints, full client replay, and IndexedDB compare-and-swap pins (`specs/HISTORY.md`). |

> **Important distinction:** Roster privacy (**G1**) and activity privacy (**G2**) are independent. Even if an adversary learns which person owns leaf `C_e` (for example, by watching the room at an event), **G2 still holds**: knowing `C_e` does not reveal which zero-knowledge proofs or nullifiers it produced.

---

## 2. Compromise & Subpoena Blast Radius

| Compromised Component | What the Attacker Learns / Can Do | What Remains Protected |
|---|---|---|
| **Coordinator only** | Commitments `C_e`, nullifiers, encrypted payloads, public counts; can deny service, mint self-invitations (visible in counts), or record redemption IPs/timing. | Real names, emails, pseudonyms, category interests (G5), message plaintext, and which leaf made which proof (G2). |
| **Standing Directory only** | Random `pseudonym_id`s, `auth_pubkey`s, `active \| revoked` standing, and which pseudonyms fetched a renewal in each epoch; can deny renewals or rogue-mint epoch tokens (visible in coordinator counts once redeemed). | Real names/emails (none stored), email hashes (none stored), commitments `C_e`, and all board/response/intro activity. |
| **Onboarding / Steward Escrow only** | `person_ref → pseudonym_id` mapping (requires 3-of-5 stewards if threshold-encrypted). | Commitments `C_e`, proofs, nullifiers, and all protocol activity. |
| **Escrow + Standing Directory** | Real people, standing, and whether they renewed each quarter. | **Still no cryptographic link to `C_e` or protocol activity** (broken by RFC 9474 blind signatures). |
| **Standing Directory + Coordinator** | Can pool issuance and redemption timestamps/IPs (if unjittered/unrelayed) or restrict issuance to a singleton cohort to correlate `pseudonym_id → C_e`. | Algebraic RSA blind transcripts remain unlinkable across same-key cohorts; G2 still hides which proofs `C_e` made. |
| **Static PWA Host (Code Delivery)** | Malicious replacement JS can steal phrases or skip log verification on next load. | Split-origin hosting blocks a solo coordinator operator from tampering with JS; reproducible builds and published bundle hashes allow independent verification, though full code-delivery hardening requires signed native/extension binaries. |

---

## 3. Explicit Non-Guarantees & Residual Risks

Proxeny intentionally avoids claiming guarantees it cannot enforce:

1. **Quarterly cutoff lag (Option 1 removal):** Flipping `standing = revoked` stops future renewals, but a revoked person's current-quarter leaf remains valid until cutover `T` (plus fixed grace `[T, U)` for pre-existing introduction tickets). Rely on board moderation, tight per-period budgets, and sponsor revocation during the remainder of the quarter.
2. **Pre-cut revocation race:** If a member fetches their blind-signed Epoch `e + 1` token during the renewal window *before* being revoked, that blind token cannot be selectively cancelled (by design of blindness). Keep the renewal window tight (1–2 weeks before `T`).
3. **Anonymous within-budget misconduct (Case B):** Stock Semaphore proofs cannot be traced to a leaf. Moderation can hide content, and budgets cap volume, but revoking an anonymous author requires escalating to in-circuit threshold traceability (Option 3 in [spikes/revocation/README.md](../spikes/revocation/README.md)).
4. **Network metadata without a relay:** Without an independent store-and-forward relay, IP addresses and request timing can link actions or correlate blind-token fetch with redemption. Decouple fetch from redeem with randomized delay, route writes through a relay when responses go live, and seal in shuffled batches.
5. **Split-view / equivocation without comparison:** A single operator signature proves authenticity against a pinned key, not a unique global view. Comparing checkpoints across an independent channel or co-signer is required to detect equivocation; conflicting signed heads are retained as cryptographic evidence.
6. **Phrase compromise & device seizure:** Whoever obtains a 12-word phrase can recompute all derived keys (`C_e`, `auth_pubkey`, nullifiers, and phrase-derived decrypt keys). There is no operator reset.
7. **Per-membership, not per-human:** Limits apply per credential. A person who obtains multiple invitations holds multiple memberships.

---

## 4. Formal & Executable Verification

Security-critical state machines and cryptographic primitives are backed by automated verification rather than prose alone:

- **3-service end-to-end architecture:** [poc/ThreeServicePoc.tla](../poc/ThreeServicePoc.tla) (52,121 distinct states, 0 errors) & [poc/check.mjs](../poc/check.mjs) (3 origins, split-origin CORS, SQLite + WAL role-separation checks, RFC 9474 blind RSA-PSS-SHA384, 3-of-5 Baby Jubjub DLEQ escrow & Schnorr quorum revocation, rolling `Append`, Epoch 2 cutover, phrase-only restore).
- **Event enrollment & log verification:** [specs/Enrollment.tla](../specs/Enrollment.tla) & [specs/LogVerification.tla](../specs/LogVerification.tla) (71/71 TLC checks in [specs/MODEL.md](../specs/MODEL.md)), plus 13/13 history mutation checks in [interop/](../interop/README.md).
- **Epochs & rolling onboarding:** [spikes/epochs/EpochMembership.tla](../spikes/epochs/EpochMembership.tla) (545,903 distinct states, 0 errors).
- **Standing directory & blind-signed renewal:** [spikes/renewal-directory/RenewalDirectory.tla](../spikes/renewal-directory/RenewalDirectory.tla) (76,608 distinct states, 0 errors) & [spikes/renewal-directory/check.mjs](../spikes/renewal-directory/check.mjs).
- **Revocation escalation primitives:** [spikes/revocation/check.mjs](../spikes/revocation/check.mjs) (`@zk-kit/lean-imt@2.2.5` `Zero(C)` + 3-of-5 Baby Jubjub ElGamal & Chaum–Pedersen DLEQ).
