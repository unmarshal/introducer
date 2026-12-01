# Introducer

**An operator-blind referral network for private discovery and mutually consented introductions.**

Introducer lets members of a trusted community post opportunities, respond privately, and exchange contact details only on mutual consent — **without the server ever knowing who the members are, what topics they follow, or which member took which action**.

---

## Why Introducer?

Traditional private communities force a tradeoff: either a central server holds the member directory, interests, and message metadata, or the group has no way to enforce membership, rate limits, and bad-actor removal.

Introducer separates **identity custody**, **membership standing**, and **anonymous protocol execution** across independent boundaries:

```mermaid
flowchart LR
    subgraph Client["Split-Origin PWA (Device)"]
        Phrase["12-word BIP-39 phrase\n(Face ID / passkey wrapped)"]
        ZK["Semaphore v4 ZK proofs\nLocal filtering & HPKE"]
    end

    subgraph Escrow["Onboarding / Steward Escrow\n(Offline or 3-of-5)"]
        Map["person_ref → pseudonym_id"]
    end

    subgraph Dir["Standing Directory\n(Separate Origin · Zero PII)"]
        Standing["pseudonym_id → active | revoked\nRFC 9474 blind-signed epoch tokens"]
    end

    subgraph Coord["Coordinator\n(Blind State Machine)"]
        Tree["LeanIMT membership log\nNullifiers · Board · Fair escrow"]
    end

    Escrow -. "onboarding / expulsion only" .-> Dir
    Client -- "auth_pubkey\n(quarterly blind token)" --> Dir
    Client -- "unblinded token + C_e\nanonymous ZK proofs" --> Coord
```

### How It Works in Practice

1. **One recovery phrase, zero server vault:** Your device generates 12 BIP-39 words (16 bytes of entropy) and wraps them locally behind Face ID / Touch ID (WebAuthn PRF, with non-extractable AES-256-GCM fallback). Every cryptographic key derives deterministically from that single phrase.
2. **Enrolling without a roster:** At an event, attendees draw shuffled bearer invitation cards and submit only a public Semaphore commitment `C` to the coordinator. Pending admissions are shuffled, sealed into a public append-only LeanIMT membership log, and signed with strict Ed25519 checkpoints that clients verify and pin locally.
3. **Private discovery & fair introductions *(proposed post-event)*:** Clients download full board/mailbox segments and filter categories locally (no audience counts exist). Every write carries an anonymous Semaphore v4 zero-knowledge proof with scoped nullifier rate limits. Contact packages release atomically only when both sides commit.
4. **Seamless quarterly renewal & bad-actor removal *(spiked & modeled)*:** Each quarter, the tree rolls over to a new epoch with fresh unlinkable commitments `C_e` derived from the same 12-word phrase. A separate, PII-free **Standing Directory** issues one blind-signed renewal token per active random `pseudonym_id`, letting the PWA renew automatically while keeping the coordinator completely blind. To expel a known bad actor, stewards look up `person_ref → pseudonym_id` in offline/escrowed onboarding records and flip `standing = revoked`, silently excluding them from the next quarter without exposing a roster or leaf.

---

## Project Status: Built vs. Spiked

| Area | Status | Location |
|---|---|---|
| **Event Enrollment Baseline** (phrase derivation, bearer invites, Rust/SQLite coordinator, public log, Ed25519 checkpoints, browser verifier & IndexedDB CAS pins) | **Normative & Built** (71/71 TLC checks, 240 coordinator tests, 14/14 Playwright tests, JS/Python/Rust interop vectors) | [specs/EVENT.md](specs/EVENT.md), [specs/HISTORY.md](specs/HISTORY.md), [app/](app/README.md), [interop/](interop/README.md) |
| **Local Key Custody & Split-Origin CORS** (WebAuthn PRF + AES-GCM fallback, PWA manifest, `INTRODUCER_CLIENT_ORIGIN`) | **Built & Verified** | [app/web/custody.js](app/web/custody.js), [spikes/pwa-custody/](spikes/pwa-custody/README.md) |
| **iOS Home Screen Web Push** (topic-blind weekly Declarative Web Push digests) | **Spiked** | [spikes/web-push/](spikes/web-push/README.md) |
| **Quarterly Epochs & Rolling Onboarding** (epoch-derived `C_e`, rolling `Append` seals, grace window) | **Spiked & TLC-Verified** (545,903 distinct states) | [spikes/epochs/](spikes/epochs/README.md) |
| **Bad-Actor Removal Ladder** (Case A/B analysis, LeanIMT `Zero(C)`, 3-of-5 Baby Jubjub ElGamal/DLEQ sizing) | **Spiked & Crypto-Verified** | [spikes/revocation/](spikes/revocation/README.md) |
| **Zero-Tap Renewal Directory** (generated pseudonyms + RFC 9474 blind-signed renewal tokens) | **Spiked, TLC- & Crypto-Verified** (76,608 distinct states) | [spikes/renewal-directory/](spikes/renewal-directory/README.md) |
| **3-Service End-to-End PoC** (static `community.json` PWA + Blind Coordinator + Steward App & Standing Directory with 3-of-5 quorum revocation) | **Built, E2E- & TLC-Verified** (52,121 distinct states) | [poc/](poc/README.md), [poc/ThreeServicePoc.tla](poc/ThreeServicePoc.tla) |
| **Board, Responses, Introductions, Payment & Relay** | **Proposed** (not yet adopted into `app/`) | [specs/DESIGN.md](specs/DESIGN.md) |

> **Note:** [specs/EVENT.md](specs/EVENT.md) is the sole normative specification for the late-December event milestone. Everything under `spikes/` and [specs/DESIGN.md](specs/DESIGN.md) / [specs/CLIENT_AND_EPOCHS.md](specs/CLIENT_AND_EPOCHS.md) is exploratory until explicitly promoted.

---

## Security & Threat Model at a Glance

- **G1 — No coordinator roster:** The coordinator stores no names, emails, handles, or `person → leaf` links.
- **G2 — Unlinkable authorization:** Zero-knowledge Semaphore v4 proofs and Poseidon nullifiers prevent linking a leaf `C_e` to its actions (and epoch-derived `C_e` prevents linking across quarters).
- **G3 — Members-only rate limits:** Merkle membership proofs + single-use scoped nullifiers enforce per-period budgets without accounts.
- **G4 — Fair mutual disclosure:** Contact packages release jointly only after both parties deposit and accept.
- **G5 — Private discovery:** Category filtering runs locally on full downloads; no server-side topic subscriptions or audience counts.
- **G6 — Auditable membership:** Append-only, client-replayed LeanIMT history with strict Ed25519 checkpoints and compare-and-swap local pins.

For the full compromise blast-radius table and explicit non-guarantees (mid-epoch cutoff lag, anonymous Case B abuse, IP/timing metadata without a relay, and code-delivery trust), see **[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)** and **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

---

## Documentation Map

- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — End-to-end system overview, 4-boundary design, key hierarchy, and renewal/removal flows.
- **[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)** — Guarantees, compromise blast-radius matrix, and honest limits.
- **[UBIQUITOUS_LANGUAGE.md](UBIQUITOUS_LANGUAGE.md)** — Canonical domain glossary.
- **[specs/EVENT.md](specs/EVENT.md)** — Sole normative specification for the event enrollment milestone.
- **[specs/HISTORY.md](specs/HISTORY.md)** — Public-history byte formats, Ed25519 checkpoint rules, and pin CAS semantics.
- **[specs/MODEL.md](specs/MODEL.md)** — Formal TLA+ model scope and 71-check baseline evidence.
- **[specs/DESIGN.md](specs/DESIGN.md)** — Full proposed post-event protocol (board, responses, introductions, blind-RSA vouchers, relay).
- **[specs/CLIENT_AND_EPOCHS.md](specs/CLIENT_AND_EPOCHS.md)** — Investigation spec for off-coordinator clients, local custody, and epoch membership.
- **[app/README.md](app/README.md)** — Local enrollment app walkthrough, operator CLI, and launch checklist.
- **[interop/README.md](interop/README.md)** — Locked JS/Python/Rust cryptographic and tree test vectors.

---

## Local Demo & Verification

### Run the local enrollment demo

```sh
bash app/demo.sh
```

Starts a localhost demo coordinator (`http://127.0.0.1:8787`) with a public fixture key and development invitations. See [app/README.md](app/README.md) for the full walkthrough (manifest verification, phrase confirmation, redemption, `bash app/operator.sh seal`, and phrase-only restore).

### Run all automated checks

```sh
nix develop
just models      # 71/71 event TLA+ safety, recovery, reachability & mutation checks
just lint        # nixfmt, shellcheck, python syntax checks
just interop     # JS/Python/Rust identity, LeanIMT & history vectors (13/13 mutations)
just app-check   # 240 coordinator assertions, 14/14 Playwright tests, demo smoke test
```

### Run the 3-service local PoC

```sh
bash poc/demo.sh        # Launches Member PWA (:5173), Coordinator (:8787), Steward App (:8790)
node poc/check.mjs      # End-to-end automated crypto, CORS, WAL-privacy, quorum & epoch tests
```

### Run spike & PoC formal verifications

```sh
node spikes/revocation/check.mjs
node spikes/renewal-directory/check.mjs
nix develop --command tlc -workers 1 -metadir "$(mktemp -d)" spikes/epochs/EpochMembership.tla
nix develop --command tlc -workers 1 -metadir "$(mktemp -d)" spikes/renewal-directory/RenewalDirectory.tla
nix develop --command tlc -workers 1 -metadir "$(mktemp -d)" poc/ThreeServicePoc.tla
```

*(Note: `./run.sh` enters the Nix shell automatically if TLC is unavailable. Historical pre-event prototypes are preserved at tag `pre-event-archive` (`34fc879`).)*

---

## License

Licensed under the [Apache License 2.0](LICENSE) (`Apache-2.0`).
