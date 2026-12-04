# Proxeny Threat Model

The reference implementation separates member devices, the Coordinator, the Standing Directory and steward custody. These boundaries describe protocol state; they do not prevent an operator from collecting network metadata or replacing code it serves. See [ARCHITECTURE.md](ARCHITECTURE.md).

## Guarantees and assumptions

| Property | Mechanism and limit |
|---|---|
| No Coordinator roster | The schema stores no names, pseudonyms, directory authentication keys or person-to-leaf mapping. Covert network logging is outside that guarantee. |
| Anonymous authorization | Stock Semaphore v4 Groth16 proofs hide the authorizing leaf. Scoped nullifiers enforce budgets and identify duplicate spends within their scope. |
| Atomic admission and budgets | Spent-token records, pending commitments, nullifiers and associated writes are committed transactionally by the Rust Coordinator. |
| Mutually consented contact release | Both parties must deposit and accept before release commits. Correct Coordinator execution is required; release cannot be undone. |
| Private category selection | The Member PWA downloads content and filters locally. Category preferences are not sent to the Coordinator. |
| Auditable membership history | Clients replay ordered LeanIMT history, verify strict Ed25519 checkpoints and advance local pins using compare-and-swap. Detecting split views requires independent comparison. |
| Plain-text content rendering | User-authored posts, comments, polls and messages render strictly as plain text (`textContent`) with no auto-linkification, no client- or server-side link previews, and `Referrer-Policy: no-referrer`. |

## Compromise boundaries

| Component | Exposure or authority |
|---|---|
| Coordinator | Commitments, nullifiers, encrypted objects and public counts; can deny service or record timing. It lacks directory identities and epoch board keys. |
| Standing Directory | Pseudonyms, authentication keys, standing, issuance records, epoch RSA private keys and board keys. A compromise can issue unauthorized tokens and decrypt board/poll content obtained from the Coordinator. It has no stored person-to-leaf mapping. |
| Independent steward quorum | Three shares can recover `{person_ref, pseudonym_id}` and authorize standing revocation. This does not reveal a cryptographic link to a membership commitment. |
| Directory plus Coordinator | Can correlate timing, IPs or restricted issuance cohorts. Algebraic blind transcripts remain unlinkable within a same-key cohort; traffic patterns may identify members. |
| Member device / phrase | The phrase reconstructs authentication, membership and phrase-derived decryption keys. Local password wrapping protects stored entropy only to the strength of its password and implementation. |
| Static code host | Replacement JavaScript can steal secrets or skip verification. Separate origins prevent the Coordinator alone from changing the Member bundle. |
| Steward administration key | Can register/activate epoch keys, seal admissions and hide objects. Rust verifies signed raw-body digests and rejects reused or expired nonces. |

The local demo stores all five disposable steward shares in one data directory. Compromise of that directory defeats threshold separation in the demo. Separate custody and an independently reviewed ceremony are deployment work.

## Residual risks

- Revocation stops new issuance. It does not retract existing blind tokens or immediately invalidate an already sealed current-epoch membership. Cutover excludes a revoked member only if they have not already obtained the next epoch's token.
- Persona listing (`GET /v1/epochs/{epoch}/personas`) is scoped to personas first claimed in `<= epoch`, preventing past-epoch read tokens from enumerating handles claimed in future epochs. For personas that already existed in `<= epoch`, the returned `status` field (`active` / `muted` / `burned`) reflects current lifecycle state rather than a historical snapshot.
- By default, communities enforce `posting_policy = "handle_required"` at the Coordinator so board posts and comments carry a valid active persona signature (preventing muted personas from bypassing mutes anonymously), while polls remain anonymous. Communities that opt into `allow_anonymous` accept that anonymous misconduct cannot be muted or attributed to a person from a stock Semaphore proof; content hiding and per-credential budgets do not establish unique personhood.
- Direct network connections expose IP addresses and request timing. Blind signing alone does not hide these observations.
- A pinned Coordinator signature authenticates a history but does not prove that all members received the same history.
- Contact disclosure depends on correct transactional execution and can be retained by recipients after release.
- Phrase-only restoration still requires an authenticated deployment configuration and public history. There is no operator phrase reset.
- Copying and opening an external URL from boards or messages exposes the visitor's IP address, user-agent and existing destination cookies (a deanonymization or canary-trap vector, especially in 1-to-1 messages). Client-side composer warnings, tracking-parameter cleanup ([sdk/links.mjs](../sdk/links.mjs)), and the optional `links: "disallow"` setting in [community.json](../pwa/community.json) are privacy guardrails and community norms rather than server-enforced restrictions, because the Coordinator only sees encrypted fixed-size payloads.

## Verification evidence

- [tests/e2e.mjs](../tests/e2e.mjs) builds browser bundles and runs three services with the real Rust Coordinator. It checks origin restrictions, SQLite rows and WAL bytes, blind issuance/redemption, signed history, real Groth16 board authorization, encrypted responses, introductions, polls, all ten 3-of-5 recovery quorums, revocation, cutover and restore.
- [Coordinator integration tests](../crates/proxeny-coordinator/tests/coordinator.rs) cover Rust transport and transactional behavior; [proxeny-core](../crates/proxeny-core/) tests pure validation and cryptography.
- [ThreeService.tla](../specs/ThreeService.tla) models issuance, revocation, redemption and cutover. The [event suite](../specs/MODEL.md) retains 71 safety, recovery, reachability and mutation checks.
- [interop/](../interop/README.md) checks locked identity/tree vectors and signed public-history encodings across JS, Python and Rust.

These tests cover their specified models and scenarios; they are not a proof of the complete implementation.
