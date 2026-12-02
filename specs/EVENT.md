# Event enrollment — current specification

Status: event subset adopted; model awaiting review. Sole normative specification
for the late-December milestone. Model details/evidence: [MODEL.md](MODEL.md).
Everything else in [DESIGN.md](DESIGN.md) remains proposed.

## Terms used here

The [shared glossary](../docs/UBIQUITOUS_LANGUAGE.md) defines the domain vocabulary.
The **operator** is the issuing authority; the **coordinator** is its service.
An **invitation** is a bearer authorization: possession of its secret code permits
redemption, without identifying the person presenting it. **Admission** is the
durable acceptance of a new commitment into the pending pool. **Sealing** durably
appends that commitment to the membership list and log; publication follows commit.
**Enrollment completion** is the
client's verification of its sealed inclusion—not merely an `accepted` reply.

**C** denotes the public membership commitment, a hash of an identity public key;
**H(code)** denotes the invitation-code digest, whose concrete hash/encoding is
still deferred. A **transaction commit** is a database state change, unrelated to
the cryptographic meaning of commitment. **Atomic** means its changes occur
all together or not at all; **durable** means committed changes survive the
specified crashes; **volatile** state can disappear on a crash. The
**serialization point** is the logical instant at which a transaction takes
effect relative to competing transactions.

A **checkpoint** is the signed statement of a particular log head, root and count;
a **pin** is a trusted key or checkpoint retained for later comparisons.
**Canonical encoding** means exactly one permitted byte/text representation for
a value, so equivalent spellings cannot be treated as different values or identifiers.

## Scope and trust

Phrase-derived membership, operator-minted bearer invitations, transactional
redemption, atomic sealing, public log verification and phrase-only restoration.
No server vault, recovery address, member handle, sponsor allowance, targeted
expulsion, rotation, payment, discovery, introductions or membership proofs.
No application implementation until the model is reviewed.

One operator/coordinator and one durable transactional database. The operator
can deny service and mint invitations for itself; published counts expose growth,
not whether invitations went to distinct people. A public log proves internal
consistency relative to a trusted checkpoint, not honest issuance or a unique
global view. Hash collision resistance and checkpoint signature unforgeability
are assumptions. No claim of anonymity follows from this model.
**Collision resistance** means finding different inputs with the same hash is
infeasible; **signature unforgeability** means an attacker cannot feasibly produce
a valid signature on a new statement without the signing authority's secret key.
The operator also serves the browser code: malicious replacement JavaScript can
steal a phrase or skip verification. In-browser checks are not protection against
that code origin. A key fingerprint printed on a card or placed in its URL fragment
provides a separate expected value, but only a trustworthy verifier can enforce it.
The [public-history profile](HISTORY.md) defines checkpoint authentication and
independent verification; concrete distribution logistics remain launch work.

## Identity and recovery

Generate 16 random entropy bytes locally; **entropy** here is BIP-39's term for
these random bytes, carrying 128 bits of unpredictability that derivation does
not increase. Encode them as 12 English
**BIP-39** words, the standard mnemonic encoding with a checksum.
Decode words back to entropy, **not** BIP-39's PBKDF2 seed derivation.
**PBKDF2** is BIP-39's separate PBKDF2-HMAC-SHA512 mnemonic-and-optional-passphrase
to seed step; we do not use it or its optional passphrase.
Re-enter the phrase before sending a redemption; derive:

- **HKDF-SHA256**: the extract-and-expand key derivation function based on
  HMAC-SHA256; **IKM** means input keying material, here the 16 entropy bytes.
- Salt: SHA-256 of UTF-8 `introducer/hkdf/v1`.
- Info: UTF-8 JSON array `[deployment,"membership",1]`, no whitespace.
- Length: 32 bytes; pass the bytes as `Uint8Array` to Semaphore `Identity`.
- C: the resulting commitment, encoded as a canonical unsigned decimal JSON
  string with `0 < C < r`: no sign, leading zeros, whitespace or alternate bases.

**Salt** is HKDF's extraction parameter; **info** is its context label, which
separates this deployment and key purpose from others. Neither is secret.
**UTF-8** is the text-to-byte encoding; a **field element** here is an integer
from zero up to, but excluding, the BN254 scalar-field modulus (also Baby Jubjub's
base-field modulus), the field used by Semaphore's Poseidon.

These derivation choices are selected in the
[identity/tree compatibility profile](../interop/README.md), not a shipped release.
The **credential profile** covers identity derivation and encoding; the broader
**protocol profile** also covers the tree, log and checkpoint algorithms and formats.
The **dependency closure** includes a library and all its transitive dependencies;
**test vectors** are fixed inputs and expected outputs shared across implementations.
Freeze the deployment string/encoding, exact dependency closure and shared
phrase → entropy → info → HKDF → public key → commitment test vectors before
shipping. Restrict the deployment ID to 1–128 printable ASCII characters to eliminate Unicode
normalization ambiguity. Strings containing JSON escapes use standard JSON
escaping. The deployment ID is stable and independent of the HTTPS origin.

Phrase confirmation hides the initially displayed words and compares the
re-entered phrase's decoded entropy with the generated entropy. A valid checksum
alone is insufficient: twelve words have four checksum bits, and a random
replacement with another valid wordlist word passes with probability roughly
1/16. Reject unknown words and bad checksums; normalize English input with
Unicode NFKD, trimming, lowercasing and whitespace collapsing as specified in
the compatibility profile. Require twelve ASCII lowercase words after
normalization, and disable automatic text correction.
Blocking paste is not proof of phrase custody and is not required.
Require the final derivation input to be exactly 32 bytes before constructing
`Identity`; the library accepts other lengths, including an empty byte array.

Exact direct dependency pins do not freeze transitive dependency ranges. The
release must include a committed dependency lockfile with integrity hashes and a
verified browser bundle. The interoperability harness now locks its reference
closure; the application bundle and release closure remain outstanding.
WebCrypto HKDF requires a secure context (HTTPS, with loopback development
exceptions); fail before enrollment if the necessary cryptographic APIs are absent.

Source inspection (2026-11-29; high confidence about source behavior):

- [Semaphore v4.14.0 identity source](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/identity/src/index.ts):
  constructor passes private-key bytes to EdDSAPoseidon and commits with
  `poseidon2(publicKey)`.
- [v4.14.0 package manifest](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/identity/package.json):
  exact direct dependencies: `@zk-kit/eddsa-poseidon` 1.0.4,
  `@zk-kit/baby-jubjub` 1.0.3, `@zk-kit/utils` 1.3.0, `poseidon-lite` 0.3.0.
  Candidate identity pin is **4.14.0**, not a floating `4.14.x`.
- [published eddsa-poseidon 1.0.4 source](https://unpkg.com/@zk-kit/eddsa-poseidon@1.0.4/dist/index.js):
  `checkPrivateKey` uses `Buffer.from(privateKey)`; strings are UTF-8 text,
  not hex decoding. The scalar uses Blake-512, pruning, little-endian conversion,
  shift by three and reduction modulo subgroup order. This is not Ed25519.
- [BIP-39 specification](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
  and [HKDF RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) define the encodings
  and KDF. Implementations and cross-language vectors remain review obligations.

No reliance on DESIGN's Semaphore circuit-security/version floor, snarkjs license
or blind-RSA version claims: those components are outside enrollment, and must be
source-verified separately before later adoption. Identity source inspection is
not an audit or an interoperability test.

Phrase-only restore recomputes C and downloads the full public log. Completion
requires verified sealed inclusion; local cache is optional. Losing the phrase
loses control; there is no operator reset. Registering somebody else's commitment
or a commitment without a known secret grants the submitter no key control.

## Invitations

Operator generates random 128-bit codes; deliver in URL fragments (the part after
`#`, not automatically included in the HTTP request) on shuffled
cards without recording recipients. The fragment must not enter page telemetry.
After extracting the code into transient client state, remove it from the visible
URL/history entry with `history.replaceState`; this does not erase prior copies.
Client submits the code only to redemption/cancellation over HTTPS.
Store only code digest, expiry and status; never publish codes or digests.
The [local application profile](https://github.com/unmarshal/proxeny/blob/epoch-0-archive/app/README.md#implemented-boundaries) selects
32-character lowercase hex codes, domain-separated SHA-256 digests and
`/api/redeem` / `/api/cancel`. Public deployment configuration remains a launch gate.

Minting durably creates invitation records and a public Mint entry atomically,
before cards are handed out. Repeated presentation never remints a code.
Cancellation by a code holder only changes an unused invitation; cancellation
and expiry do not undo admission or refund issuance. A cancellation response
must not reveal whether the code was spent. This does not hide spent status from
a code holder: redemption rows 3–4 deliberately distinguish `used` from `invalid`.
Expiry is checked at commit.
Keep spent tombstones throughout the event retry window, even after expiry.
**Spent tombstones** are retained consumed-code markers, not code-to-member
pairings; the **retry window** is the promised interval for recognizing old spends.

## Redemption: ordered, first-match result

Reject malformed code/commitment encodings before state lookup; these are request
errors outside the following table. For structurally valid `(code,C)`, evaluate
the following in one serialized transaction:

| Priority | Predicate | Result | Durable change |
|---|---|---|---|
| 1 | Exact `(H(code),C)` is pending | `accepted` | None (retry), even after expiry |
| 2 | C is pending with another code, or sealed | `already-enrolled` | None, regardless of code validity |
| 3 | Code spent | `used` | None, even after expiry |
| 4 | Code unknown, cancelled or expired | `invalid` | None |
| 5 | Otherwise | `accepted` | Mark spent and insert pending pair atomically |

In particular: an unknown/expired/cancelled code plus an existing C returns
`already-enrolled`; a spent code plus a different pending C also returns
`already-enrolled`; a second live code for an existing C stays live.
Pending membership lookup is an accepted information leak. No key-control proof
is required. Enforce unique commitment across pending and sealed state and
single consumption per code. An accepted reply is advisory, never final enrollment.

Lost replies: repeat the same pair; before sealing get `accepted`; after sealing
get `already-enrolled`. Restoration needs only the phrase once sealed.
Before sealing, retaining the invitation permits an exact retry; losing it does
not remove a durably accepted pending commitment.

## Sealing and durability

Earlier operator-triggered seals are permitted. After the shared invitation
expiry, the operator must perform a final seal of any remaining pending admissions
by a published UTC completion deadline. After that deadline, sealing is for
recovery of unfinished work; crashes do not cancel the obligation. No fresh
admissions are possible after expiry, but existing-pair retries still work.
The exact expiry and completion deadline remain launch configuration blockers.
Minimum batch size one. Include all pending commitments at the transaction's
serialization point, shuffle their order, append them to the membership list,
write one Append log entry and delete all included pending pairings **atomically**.
No Zero entries or leaf updates in this milestone. Concurrent redemptions are
serialized before or after the seal. Empty sealing is a no-op.

Preparation is volatile. A batch prepared outside the commit transaction must,
at commit, still equal the whole pending set and extend the current log head;
otherwise discard and re-prepare it. Crash before commit leaves pending work
intact; crash after commit leaves the complete log/list and no included pairings.
Publication and signing may resume from durable log data after restart.
Publishing occurs only after commit. Recover with intact durable storage, not disk loss or rollback.
Transactional durability must be validated against the chosen SQLite journal/
synchronous settings during implementation, rather than inferred from TLA+.

Pair deletion is logical non-retention, not forensic erasure of journals,
snapshots, SSD blocks or operator recordings. No access/IP logs, per-recipient
card records, names or phrase material are protocol state. The operator sees
code, C and IP during redemption and can record that association.

## Public membership log and verification

Public full log, member list and manifest; no reader authentication is required,
but clients still authenticate and verify the contents. They are identical for all
clients. Encodings, log hashes, manifest fingerprints, Ed25519 checkpoints and
pin comparison follow [HISTORY.md](HISTORY.md).
The **manifest** describes the selected deployment/profile and verification
material. The **log head** is the latest entry identified by position and hash;
the **tree root** summarizes the ordered membership list. The log contains no
pending pairings or invitation identifiers.
Every entry binds deployment/profile version, sequence number, previous-entry
hash, entry kind, ordered new commitments, cumulative minted count, cumulative
**sealed spent count**, resulting ordered-tree root and member count.

- **Mint:** positive mint-count delta; no new commitments; sealed count unchanged.
- **Append:** positive unique commitment batch; minted count unchanged; sealed
  spent count and member count each increase by the batch size.

Unsealed spends remain private until Append. Thus sealed spent = member count
at every public prefix and sealed spent ≤ minted. These are counts attested by
the operator, not public proofs of possession of secret invitation codes.
Clients verify entry hashes and linkage from pinned genesis/checkpoint, sequence,
deployment/profile, permitted entry kind, count transitions, uniqueness, and
reconstruct the ordered list and root. A supplied member-list cache must equal
that reconstruction. Check C's inclusion before declaring enrollment complete.
At redemption and when replaying Append entries, validate each C as a canonical
integer satisfying `0 < C < r`, where r is the field modulus defined above, and
check uniqueness on these integers before passing them to a tree library.
Never silently reduce an out-of-range value modulo r. LeanIMT's root alone does
not bind the leaf count or distinguish leaf boundaries: for example
`root([a,b,c]) = root([H(a,b),c])`. The logged ordered list and signed count are
therefore mandatory verification inputs, not redundant metadata.
Reject rollback below a pin and any non-extending history. A new client needs
an authenticated genesis/checkpoint; a self-consistent log alone is insufficient.

Operator signs a checkpoint binding deployment/profile, log length/head hash,
root and count. Publish/display it at the event; clients pin it with the
operator key from the trusted manifest. Pins persist locally when possible.
After device loss obtain the checkpoint through a trusted event/public channel.
Signing is repeatable after a crash; it must never sign uncommitted state.
No independent co-signer is required for this event. Conflicting signed heads
are evidence of equivocation if compared, not prevented by a single signature.
**Equivocation** is attesting to incompatible histories; **rollback** is presenting
older history; a **prefix** is the initial sequence of entries that an extending
history must preserve exactly. **Genesis** is the agreed initial history/configuration.

The [compatibility profile](../interop/README.md) selects ordered LeanIMT,
two-input original Poseidon and an explicit empty root of decimal string `"0"`,
with JS/Rust root and path vectors. There is no extra tree hash domain tag:
compatibility uses Semaphore's untagged Poseidon construction.
[HISTORY.md](HISTORY.md) selects domain-separated SHA-256 log hashes, canonical
array encodings, Ed25519 checkpoints and fingerprint-based key bootstrap.
Concrete distribution channels and browser persistence remain launch work.
The TLA+ root/hash abstractions do not select or verify a concrete implementation.
**LeanIMT** means Lean Incremental Merkle Tree: an ordered hash tree that promotes
an unpaired child instead of filling the missing branch with zero leaves.
**Domain separation** gives hashes or derived keys different context labels so
one protocol purpose cannot accidentally reuse another purpose's inputs.
**Format freeze** is the decision to stabilize these bytes and algorithms before
issuing credentials that must remain recoverable across releases.

The identity pin does not select the tree package. The reference tree package is
separately pinned to `@zk-kit/lean-imt` **2.2.5**.
In [2.2.4](https://unpkg.com/@zk-kit/lean-imt@2.2.4/src/lean-imt.ts), batch operations
mistake a zero right child for an absent child; [2.2.5](https://unpkg.com/@zk-kit/lean-imt@2.2.5/src/lean-imt.ts)
uses an explicit `undefined` check. Nonzero admission and no rotation limit the
event's exposure; the compatibility vectors cover batch versus incremental
construction and rejection of zero/noncanonical inputs. Raw LeanIMT's empty root
is undefined; the selected profile explicitly maps it to `"0"`.

## Review and launch gates

Resolved with operator: retry precedence above; any-code membership priority;
spent tombstones through retry window; manual nonempty sealing plus recovery;
operator-signed displayed checkpoint; phrase-only recovery, no targeted expulsion.
Also resolved in the follow-up audit: retain code-holder cancellation and require
a final post-expiry seal by a published deadline, while permitting earlier seals.
Mint batches are publicly logged at issuance; spent counts report sealed
redemptions only. Concrete formats and issuance delivery recovery are explicitly
deferred until after model review, as agreed with the operator.

Explicitly deferred values: deployment ID, HTTPS origin, event date/UTC expiry,
final-seal completion deadline and retry retention deadline. The retry window must
extend at least through invitation expiry and the final-seal completion deadline;
retain spent records until unfinished admissions are sealed after an interruption.
Tombstone deletion is outside the current model; expiry does not itself authorize
deletion. Before shipping also validate application dependency closure and
bundle hashes against the reference vectors, finalize redemption/cancellation
wire formats, operator key distribution logistics, invitation generation/delivery
recovery and a crash-tested storage implementation.
Recommendation for uncertain card delivery: a mint operation ID must recover the
same issued batch, never silently create a fresh batch on retry; card secrets
should stay in an operator-controlled issuance workflow. Model assumes mint is
an authenticated one-time operation, and does not model printers/card delivery.

The operator approved the 71-check model baseline at `b35bba4`; see
[the approval and evidence](MODEL.md#baseline-approval).
Before application implementation, resolve these gates in order:

1. **Identity/tree interoperability — established:** the
   [locked harness](../interop/README.md) defines normalization, commitment
   encoding, tree/hash profile and empty root, with JS/Python/Rust vectors and
   negative checks. `semaphore-rs` is reference-only. Application integration
   must preserve these results and lock its own release dependencies.
2. **Public-history format — reference implementation:** [HISTORY.md](HISTORY.md)
   defines bytes, hashes, signatures, trust bootstrap and pin compare-and-swap.
   Its executable vectors cover replay, rollback and forks. Browser persistence
   and operational key/checkpoint distribution still require implementation.
3. **Operational profile:** supply deployment/origin/deadlines and resolve
   recoverable invitation issuance, then implement and crash-test enrollment.
   Set an issuance budget within HISTORY.md's capacity reservation before minting.

Future scope requires separate adoption; the entire historical E1–E19 register
is non-normative. The future verification architecture in
[DESIGN.md](DESIGN.md#server) does not add anonymous authorization to this event.
