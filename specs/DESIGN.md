# Operator-blind design: stateless client

Status: non-normative future proposal, 2026-11-29. The event enrollment subset
has been adopted and refined in [EVENT.md](EVENT.md), the sole current
specification. Its explicit redemption precedence overrides the overlapping
table below. Everything beyond that subset remains proposed; cryptographic
claims here are not launch requirements or verified dependency selections.
Historical models and decision registers are preserved in Git at `34fc879`.

Terminology: see the [shared glossary](../docs/UBIQUITOUS_LANGUAGE.md) for identity,
admission, enrollment, roots, scopes and nullifiers, and the
[Semaphore guide](https://github.com/unmarshal/proxeny/blob/epoch-0-archive/reports/Semaphore%20ownership%20guide.md#reading-the-cryptography)
for cryptographic abbreviations. A **board request** is a posted opportunity or need;
a **board response** is a member's reply; an **introduction** is the proposed
pair-specific contact exchange. A **contact package** is the encrypted data
chosen for that exchange, not a real-world identity certification.
A **relay** forwards traffic between clients and coordinator to reduce direct
network linkage. A **voucher** is a purchased bearer entitlement exchanged for
request tokens; a **blind signature** signs a hidden token so issuance cannot
ordinarily be linked to its later presentation. These are future concepts, not
event enrollment requirements.
Where context is ambiguous, qualify board requests/responses separately from HTTP
requests and protocol responses such as redemption results.

A referral network for private discovery and introductions. Client keys derive
from a recovery phrase; every action is authorized by an anonymous membership
proof; contact details are exchanged only by mutual consent. The operator sees
commitments and protocol activity but cannot link them from protocol data.
Network metadata, content, code delivery, inconsistent roots and an operator that
records redemptions remain risks; see [Limits](#limits).

## Guarantees

| ID | Guarantee | Basis |
|---|---|---|
| G1 | No roster: operator durable state holds no names, contacts, handles or per-member records, only commitments, nullifiers and ciphertexts | Data model; assumes the operator does not record redemptions (see Limits) |
| G2 | Unlinkable authorization: from protocol data the operator cannot tell which member acted, or that two actions came from the same member, except inside one introduction and among one request's introductions | Groth16 zero knowledge (perfect, given a verified CRS); nullifier unlinkability (computational: Poseidon as a PRF) |
| G3 | Members only, rate limited per membership per budget period | Merkle membership proof plus nullifier uniqueness |
| G4 | Pair-scoped, mutually consented, joint release of contact packages that cannot be retracted once committed | Coordinator transaction; recipient encryption |
| G5 | Category opt-in never leaves the device; no audience counts exist | Client-local filtering of a full download |
| G6 | Auditable growth: the member count only rises through logged mints and redemptions | Append-only, client-checked log |

Roster privacy (G1) and activity privacy (G2) are distinct. G2 holds even if the
operator knows which person owns a commitment, for example from watching the room
at an event, because proofs hide the leaf and nullifiers cannot be computed from
a commitment.

## Limits

Declared non-guarantees:

- **Active operator.** It can mint invitations for itself (visible as a count in
  the log), post bait requests, and man-in-the-middle an introduction unless the
  parties compare a transcript code. It can refuse service.
- **Recording operator.** At redemption the operator sees the code, the commitment
  and the client's IP address. Deleting the pairing at sealing is a non-retention
  policy, not protection against an operator that records it. Such an operator
  holds a person-to-commitment link wherever it can tie a code or IP to a person.
  G2 still holds: knowing who owns a commitment does not reveal which proofs it made.
- **Code delivery.** Whoever serves the HTML and JavaScript can steal phrases. A
  service worker can display the running version and control when updates
  install, but it is not a boundary against its own origin, which can serve a
  replacement worker. Published bundle hashes let careful members check by hand.
- **Inconsistent roots.** An operator that shows different roots to different
  clients can partition them. Co-signing by the independent party and clients
  checking the log reduce this; before the independent party exists, it is open.
- **Network.** Without a relay the operator sees IP addresses. With a relay,
  relay–operator collusion or joint compulsion re-links requests. The relay sees
  which IP addresses use the community.
- **Timing and content.** Writes in one session can be linked by timing in a small
  community; free text and rare combinations identify people.
- **Per person.** Limits are per membership. One person holding several invitations
  has several memberships.
- **Truthfulness.** Contact packages and requester self-identification are
  self-asserted and unverified.
- **Phrase compromise.** Whoever holds a phrase can recompute that member's
  nullifiers and decrypt anything addressed to keys derived from it. Members can
  archive every ciphertext they download, so one later device compromise exposes
  that member's history for as long as such an archive exists. See open decision 7.
- **No expulsion.** The operator cannot remove a specific person, because nothing
  links a person to a leaf. A stolen phrase cannot be revoked by anyone else.

## Client state

### One secret

The 12-word phrase encodes 128 random bits (the existing BIP-39 encoding, not
BIP-39 seed derivation). Every key is one HKDF-SHA256 output:

- **IKM:** the 16 entropy bytes.
- **Salt:** SHA-256 of the UTF-8 string `introducer/hkdf/v1`.
- **Info:** canonical JSON of an array of strings and non-negative integers: no
  whitespace, UTF-8, integers in decimal. The first two elements are always the
  deployment ID and the key's purpose.
- **Length:** 32 bytes.

| Key | Info | Conversion |
|---|---|---|
| Membership identity | `[deployment, "membership", 1]` | 32 bytes to `new Identity(Uint8Array)` |
| Request KEM | `[deployment, "request-kem", 1, period, k]` | HPKE `DeriveKeyPair` (RFC 9180), X25519 |
| Request signing | `[deployment, "request-sig", 1, period, k]` | Ed25519 seed (RFC 8032) |
| Response KEM | `[deployment, "respond-kem", 1, request_id]` | HPKE `DeriveKeyPair`, X25519 |
| Response signing | `[deployment, "respond-sig", 1, request_id]` | Ed25519 seed |
| Introduction KEM | `[deployment, "intro-kem", 1, request_id, role]` | HPKE `DeriveKeyPair`, X25519 |
| Introduction signing | `[deployment, "intro-sig", 1, request_id, role]` | Ed25519 seed |

KEM and signing keys never share a derivation. Message tags derive from the
introduction KEM shared secret, not from the phrase. `request_id` is the
SHA-256 of the posted request record.

Pass bytes, never a string: the Semaphore identity constructor treats a string as
text and derives a different key. Pin `@semaphore-protocol/identity` 4.14.x and
`@zk-kit/eddsa-poseidon`.

Shared test vectors cover every row: phrase to entropy, the exact info bytes,
HKDF output, the converted key in each library's import format (including the
PKCS#8 wrapping WebCrypto needs for Ed25519), and the resulting public key or
commitment. Each client/server implementation runs the vectors relevant to its
cryptographic boundary. Salt, info
encoding, labels and conversions are frozen before the first event; the values
above are proposals.

### Rediscovery

After a restore the client:

1. Rebuilds its membership identity and checks its commitment is in the sealed list.
2. Downloads the board and mailbox segments in the retention window.
3. Recomputes its keys for every request seen and trial-matches its own requests,
   responses and introductions.
4. Recomputes its nullifiers for the current period and checks them against the
   published sets to find spent slots.

### What cannot be derived

- **Received contact packages.** Kept on the device; re-fetchable from the
  coordinator until the member acknowledges receipt.
- **Category choices.** Kept on the device only; re-selected after a restore.

### Persistence

Local storage (IndexedDB under a non-extractable wrap key) saves retyping the
phrase. Nothing depends on it. There is no server-held vault.

## Enrollment

### Invitations

- An invitation is a 128-bit code carried in a URL fragment.
- Only the operator mints invitations. The coordinator stores `H(code)`, an expiry
  period and a status. The log records how many were minted per batch.
- At the first event, cards are drawn from a shuffled pile and nobody records which
  card went to whom.
- Selective member allowances (agreed E2) come later through a sponsor group; see
  [Later: sponsor group](#later-sponsor-group).
- Whoever holds a code can cancel it by presenting it.

### Redemption

1. The member re-enters the phrase; the client recomputes the commitment C.
2. The client sends `(code, C)`.
3. In one transaction the coordinator checks the code and C, marks the code spent
   and adds C to the pending pool.

Results, defined so that a retry gets a meaningful answer after the pairing is
deleted at sealing:

| State | Result | Code consumed |
|---|---|---|
| Code live, C new | `accepted` | Yes |
| C already pending or sealed (any code) | `already-enrolled` | No |
| Code spent, C pending with this code | `accepted` (retry) | Already |
| Code spent, C not pending or sealed | `used` | Already |
| Code unknown, expired or cancelled | `invalid` | No |

After sealing the server cannot tell which code admitted a sealed C, and does not
need to: `already-enrolled` is the right answer for every retry. A duplicate
commitment never consumes a second code.

Responses are advisory. Enrollment is complete when C appears in a sealed list
that the client has checked against the log. No proof of key control is required:
registering a commitment whose secret nobody holds only wastes the invitation,
because a commitment grants nothing except the ability to make proofs.

### Sealing

At fixed times (daily; once per event at an event) one transaction shuffles the
pending commitments, appends them to the tree, writes a log entry and deletes the
pending code-to-commitment pairs. Spent invitation codes are not published, so the
log is not a redemption oracle.

The log, not the member list, is the append-only object, because rotation zeroes
leaves. Each entry carries the previous entry's hash and one of:

- **Append:** `(batch, commitments, minted count, spent count)`;
- **Zero:** the leaf indices zeroed at a period boundary, with the signed rotation
  requests that justify them.

Every entry also states the resulting root, member count and period. Clients pin
the latest entry hash, verify the chain from their last pinned entry, rebuild the
tree from the log and check that the stated root matches, and check that their own
commitment is present and not zeroed. At the event the root and count are
displayed until the independent party exists.

Shuffling buys little at an event, where the operator can watch who joins, but it
costs nothing and matters for later remote enrollment.

### Later: sponsor group

A selected member gives the operator the commitment of a phrase-derived sponsor
key, `[deployment, "sponsor", 1, i]`, which the operator adds to a second Semaphore
group. The member mints invitations with proofs against the sponsor root, scope
`(deployment, "invite", i, k)`. Invitation codes derive from
`[deployment, "invite", 1, i, k]`, so they survive device loss. The operator knows
who holds sponsor grants but not which invitations or invitees are theirs.
Revoking a sponsor removes its commitment; its outstanding invitations die at expiry.

### Rotation

Optional, not needed for the event. The old identity signs
`H("rotate", deployment, C_old, C_new, p + 1)`. The first sealed root of period
p + 1 zeroes C_old and inserts C_new, so rotation cannot reset a period's budget.
The operator learns that two commitments belong to one member, which is harmless
under zero knowledge. Roots carry their period and the root grace window never
crosses a period boundary. Whoever holds a compromised phrase can race the owner;
the first rotation sealed wins.

## Authorization

Every write carries a stock Semaphore v4 proof.

### Parameters

- Semaphore 4.13.0 or later (binary-merkle-root 2.0.0). Earlier verification keys
  accept forged membership.
- Fixed tree depth 16 for every proof. The library's default depth reveals the
  prover's position in the tree.
- Proving artifacts served from the app origin, pinned by SHA-256, verified once
  with `snarkjs zkey verify`. Never fetched from the library's default host.
- `message` = SHA-256 of the full request body; `scope` = SHA-256 of
  `(deployment, class, period, k)`; both reduced as the library does
  (keccak256, shifted right 8 bits), which the verification integration reproduces
  exactly and binds to the coordinator's expected action and scope.

### Classes

| Class | Scope | Limit | Nullifiers published |
|---|---|---|---|
| `request` | `(deployment, "request", period, k)` | Per period, plus a paid token | Yes |
| `respond` | `(deployment, "respond", period, k)` | Per period | Yes |
| `post` | `(deployment, "post", period, k)` | Mailbox messages per period | Yes |
| `enter` | `(deployment, "enter", period, k)` | Responder-side introductions per period: the disclosure budget | Yes |
| read | random, not stored | One proof per download | No |

The client draws k uniformly from its unused slots, never sequentially, and treats
an equal `(nullifier, message hash)` as its own earlier success.

### Verifier rules

The coordinator, not the library, enforces:

- the root is the latest sealed root, or the previous one within a short grace
  window that never crosses a period boundary; root 0 is always rejected;
- the scope is recomputed from cleartext `(class, period, k)` and k is within the limit;
- public inputs are canonical field elements;
- the nullifier is inserted in the same SQLite transaction as the action;
- deduplication uses the nullifier, never proof bytes.

Verification is Groth16 over BN254 with `ark-groth16` and `ark-bn254`, tested
against proofs generated by the JavaScript library.

## Discovery

- **Categories.** 8 to 12 broad categories, fixed in the static bundle and versioned.
- **Requests.** Fixed-size records (4 KiB proposed): one category, text, request
  KEM and signing public keys, optional self-identification, a `request` proof and
  a paid token. Posting to a second category costs a second request.
- **Board.** Immutable daily segments. Every client downloads the whole retention
  window and filters locally.
- **Live cap.** A per-category cap on live requests (default 10).
- **What a requester sees.** The category catalog, the member count in the sealed
  list, and its own responses. No audience counts exist anywhere.

Bandwidth estimates at about five responses per request: 0.26 MiB per member per
week at 100 members, 2.4 MiB at 1,000. The mailbox stops scaling at roughly 3,000
to 5,000 members.

## Responses and conversation

- **Response.** A fixed-size row (1 KiB proposed) encrypted to the request key.
  The outer `respond` proof uses a per-period budget scope with no request id, so
  the coordinator cannot count responses per request. Inside the ciphertext, a
  second proof with scope `(deployment, "respond", request_id)` lets the requester
  verify membership and discard duplicates. Rows carry no request id; requesters
  trial-decrypt.
- **Messages.** Fixed-size rows (2 KiB proposed) with an outer `post` proof,
  addressed by a tag derived per message from the pair's shared secret, so
  observers cannot group a thread.

Conversation is where most identifying detail is exchanged, and the `enter`
budget does not meter it. The `post` budget bounds its volume, not its content.

## Introduction

For a request R and a responder:

1. **Handshake id.** Each client computes
   `hid = H(deployment, request digest, both sides' introduction KEM and signing public keys)`.
   Neither accepts an hid from the coordinator. Each checks the counterparty's
   signing key against the hid preimage.
2. **Enter and deposit.** Each side submits, in one request, a fixed-size
   HPKE-sealed contact package and an authorization over
   `H("enter", hid, role, deadline, own signing key, H(own ciphertext))`:
   - the responder uses an `enter` proof (its disclosure budget);
   - the requester uses a signature by its request key, capped at M
     introductions per request, so the requester's activity never touches the
     shared budget classes.

   The coordinator verifies the deposit signature against the stated key, requires
   both sides' deadlines to match, and is idempotent on `(hid, role)` before
   burning a nullifier. Nullifiers are never refunded.
3. **Accept.** Each side signs `H("accept", hid, H(package_a), H(package_b))`.
4. **Commit.** When both deposits and both acceptances are present before the
   deadline, one transaction marks the introduction committed and makes both
   packages available together.
5. **Retrieve.** Each package is deleted only after its own recipient signs an
   acknowledgment. Unacknowledged packages are kept; they are small.
6. **Abort.** Uncommitted deposits are deleted at the deadline.

Optional: both clients show a short code derived from the transcript, compared
when the parties first talk, which detects an operator in the middle.

This keeps the order in historical `Introductions.tla` (Git `34fc879:specs/Introductions.tla`): deposits,
consent over both package commitments, then commit and joint availability.

## Payment

Payment buys request tokens, never an attribute of a member or a leaf.

1. **Vouchers.** A billing side, on a separate origin, mints a 128-bit voucher worth
   N credits on any rail: hosted card checkout, invoice with bank transfer, or cash
   cards at events. The coordinator stores `H(voucher)`, N and a spent flag. Anyone
   may buy; membership is checked only when a token is spent.
2. **Exchange.** The client sends the voucher and N blinded messages; the
   coordinator returns N blind signatures (RFC 9474
   RSABSSA-SHA384-PSS-Deterministic, laid out as RFC 9578 type 2). One key per
   quarter, its hash pinned in the co-signed manifest.
   - The first exchange spends the voucher and stores the hash of the blinded set
     and the signatures, in one transaction.
   - A retry with the identical blinded set returns the stored signatures, so a
     lost response loses no credits.
   - A retry with a different blinded set is rejected, so a voucher never yields
     more than N signatures.
   - The client derives its blinding inputs from the voucher, so it can rebuild the
     identical set after a crash.
3. **Spend.** A request carries its `request` proof and one token; the token's
   nonce hash is recorded in the same transaction as the board insert.

The coordinator then holds no payer-to-request edge, and one buyer's requests are
not linked to each other. With few payers per quarter and request text often
naming the requester, this is weak anonymity; card payers are known to the
operator as payers. Refunds: vouchers until exchanged; tokens are non-refundable
and expire with their key.

Libraries: `blind-rsa-signatures` 0.19 or later in Rust, which requires `rsa`
0.10, the first release RustSec lists as patched for RUSTSEC-2023-0071 (checked
against the advisory database); `@cloudflare/blindrsa-ts` 0.4.6 in the browser.
Interoperability against the RFC test vectors is untested.

## Transport

- **Event milestone.** None needed; enrollment is in person.
- **Before responses go live.** A store-and-forward relay run by an independent
  party: it acknowledges immediately and forwards writes at fixed global flush
  times, mixing them. Clients confirm on their next pull. Without a relay, state
  that responses link an IP address to a category's request.
- **Always.** Full downloads instead of per-item reads; fixed-size padding for every
  request and response; relay key configuration pinned in the static bundle.

## Roles beyond the coordinator

- **Code host.** The operator serves the static bundle and proving artifacts; it is
  already trusted for release.
- **Independent party.** Runs the relay and co-signs each sealed root, member count,
  artifact hashes, token key hash and relay key configuration hash. It does not
  serve code. Clients require both signatures.

## Notifications

Pull only, on a published cadence (for example weekly). Deadlines span at least
two cadences. No push subscriptions.

## Server

A Rust coordinator owns the SQLite state. For future anonymous authorization,
the agreed initial architecture uses official Semaphore JavaScript packages for
browser proving and an internal Node service for server-side proof verification.
Future features and concrete dependency/artifact profiles still require adoption
and validation.

The Node service verifies proofs against the supplied public statement using
pinned verification artifacts. Rust owns accepted-root policy, expected
message/scope binding, quotas, and atomic nullifier consumption with the action.
Successful proof verification alone is not authorization: Rust binds the result
to the exact request and rechecks transactional policy before committing.
Verifier failure must not permit the action.

`semaphore-rs` is reference-only, not a planned runtime dependency. A narrow
Arkworks Groth16 verifier is a possible later replacement if operational benefits
justify owning encoding, point-validation and interoperability work; it is not
an already-validated substitute. Rotation signatures remain a separate decision.

| Endpoint | Checks |
|---|---|
| Redeem | Code live and unspent; idempotent on `(code, C)` |
| Cancel invitation | Code presented |
| Rotate (later) | Old leaf-key signature |
| Exchange voucher | Voucher unspent |
| Post request | `request` proof, token, category cap, size |
| Respond | `respond` proof, size |
| Post message | `post` proof, size |
| Enter and deposit | `enter` proof or request-key signature; deposit signature; matching deadline |
| Accept | Introduction-key signature over both package hashes |
| Acknowledge | Recipient introduction-key signature |
| Board, mailbox, packages | Fresh membership proof per download |
| Log, member list, manifest, artifacts, bundle | None: public, identical for every client |

Background jobs: sealing; period rollover (purge expired nullifiers, apply
rotations); retention (expire segments, uncommitted deposits, invitations).

| Table | Contents | Retention |
|---|---|---|
| Invitations | `H(code)`, expiry, status | Until expiry |
| Pending pool | `(H(code), C)` | Until sealing |
| Members | Commitments in sealed order | Permanent |
| Log | Batch entries | Permanent |
| Nullifiers | Per class and period | Until the period ends |
| Vouchers, tokens | `H(voucher)`, spent nonce hashes | Until the token key expires |
| Board, mailbox | Fixed-size rows | Retention window |
| Introductions | Packages, signatures, committed flag | Until each recipient acknowledges |

SQLite with `synchronous=EXTRA` (or WAL with `synchronous=FULL`) and
`secure_delete=ON`. These reduce residual copies; they are not forensic erasure.
In WAL mode deleted content stays in WAL frames until a checkpoint completes and
the frames are overwritten or truncated, active readers can block checkpoints,
and SSDs and copy-on-write filesystems keep old blocks. No timestamps finer than
a period; no IP or access logs; no backups of the board, mailbox or introduction
tables.

The server stack needs Groth16 verification (initially via Node), Ed25519 verification and a LeanIMT root
that matches the JavaScript library bit for bit. Rotation also needs EdDSA-Poseidon
verification. [`semaphore-protocol` 0.1.0](https://crates.io/crates/semaphore-protocol/0.1.0)
contains identity/signature code, but full input-validation and signature
equivalence with `@zk-kit/eddsa-poseidon` is not established by matching a few
identity commitments. Dependency suitability and maintenance require evaluation;
this remains deferred with rotation.

## Changes to agreed decisions

If adopted:

| Decision | Change |
|---|---|
| E1 invitation suffices | Kept; no separate key-control proof is needed |
| E2 operator-selected allowances | Kept: operator-minted cards now, sponsor group later |
| E3 sponsor revocation | Changed: revocation stops future mints; outstanding invitations die at expiry |
| E4 expiry and cancellation | Kept; expiry is a period number |
| E5 lost issuance response | Simplified: inclusion in a sealed batch is success |
| E6 referral privacy | Strengthened: no sponsor attribution; pairing deleted at sealing |
| E7 server backup before admission | Dropped |
| E8 compare-and-swap backup writes | Dropped |
| E9 key rotation | Changed: commitment swap at a period boundary; optional |
| E10 no operator-assisted recovery | Kept, strictly |
| E11 provenance | Batch-level counts by mint source |
| E12 member handle | Dropped |
| E13 no refunds | Kept |
| E14–E17 backup attestation, pinning, lookup address, tombstones | Dropped |
| E18 rotation races | Kept: first sealed rotation wins |
| E19 revoked member cannot rotate | Moot: no per-member revocation |

Also affected:

- Historical `Introductions.tla` (Git `34fc879:specs/Introductions.tla`): opt-in becomes client-local, so
  `VoluntaryResponses` is vacuous; `paid` becomes tokens rather than a set of
  people; limits are per membership; self-response cannot be prevented; the model
  lacks the enter budget, deadlines, hid binding, root versions and mailbox.
- Historical `Enrollment.tla` (Git `34fc879:specs/Enrollment.tla`) was replaced for
  the event by invitations, pending pool and sealing only; boundary rotation
  remains proposed. `Vault.tla` is obsolete and removed (Git `34fc879:specs/Vault.tla`).
- Historical `TOPOLOGY.md` (Git `34fc879:specs/TOPOLOGY.md`): issuer and coordinator are one process; the
  independent party is a new role and does not serve code.
- Historical `IDENTITY_VAULT.md` (Git `34fc879:specs/IDENTITY_VAULT.md`) and the removed
  `apps/web/src/identity/vault.ts`: the random P-256 key is not the event credential.

## Adoption

Adopt the event subset first and keep the rest proposed. Before replacing the
existing enrollment implementation, model redemption, retry, sealing and log
verification (a revised `Enrollment.tla`), including lost responses, duplicate
commitments and crashes around sealing.

### Fixed before the first event

1. Deployment ID and app origin.
2. The complete key derivation above: salt, info encoding, labels, lengths and
   conversions, with shared test vectors.
3. Semaphore identity library pins and identity from bytes.
4. Invitation code format, card expiry, the redemption endpoint, its result table
   and the pending pool.
5. Sealing schedule, minimum batch size and log format; how the event root is
   attested before the independent party exists.
6. Public, unauthenticated serving of the log, member list, manifest and artifacts,
   since a new client must read them before it can prove anything.

Proving, discovery, introductions, payment, the relay and notifications can follow
without re-enrollment. A later change of labels, tree or proof system can migrate
by a handoff signed by the old identity, as long as members keep their phrases.

## Open decisions

1. **Expulsion.** Must the operator ever remove a specific person? If yes, someone
   must hold a person-to-leaf link, recorded at enrollment; it cannot be recovered later.
2. **Requester anonymity.** If requesters are businesses that identify themselves,
   spending vouchers directly (no blind tokens) is simpler.
3. **Payers as a list.** Card and invoice rails give the operator a list of
   identified payers. Accept it, or limit to cash cards.
4. **Responses before a relay.** Launch them, or wait.
5. **Values.** Budgets per class, M per request, period length, retention windows,
   deadlines, category list and live cap.
6. **Independent party.** Who it is, for the first deployment and for forks.
7. **Forward secrecy.** Deriving introduction keys from the phrase lets a restored
   client recover conversations, but lets one later compromise decrypt archived
   ones. Ephemeral per-introduction keys held only on the device fix that and lose
   conversations on restore.
8. **Licence.** snarkjs, in the client bundle, is GPL-3.0.
