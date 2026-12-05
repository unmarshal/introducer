# Public-history profile v1 — reference profile

Concrete companion to [EVENT.md](EVENT.md). This profile does not change enrollment
semantics. Deployment ID, origin, live signing key and deadlines remain unset.
The identity/tree profile is [interop v1](../interop/README.md).

> **Scope note:** This document specifies the frozen **v1 single-epoch interop profile** (`introducer-*-v1`, 10,000-leaf cap) retained by [`interop/`](../interop/README.md). The shipped multi-epoch Coordinator enforces `epoch-genesis-v2`, `epoch-entry-v2`, `epoch-checkpoint-v2`, and a 5,000-leaf / 10,000-entry cap **per epoch history** ([`crates/proxeny-core/src/tree.rs`](../crates/proxeny-core/src/tree.rs), [`sdk/history.mjs`](../sdk/history.mjs)).

## Canonical bytes

Every signed/hashed value is a JSON array, encoded as UTF-8 with no BOM,
whitespace or trailing newline. Strings use ECMAScript `JSON.stringify`
escaping. No objects, floating-point numbers or JSON numeric values occur.
Deployment identifiers are 1–128 printable ASCII characters. Fixed tags are
case-sensitive. Integers are canonical unsigned decimal **strings** (`"0"` or
`[1-9][0-9]*`), bounded to `2^53-1` for sequence/count fields. Field values
use the interop profile's range instead: roots permit `0 <= root < r`,
commitments require `0 < C < r`. Hashes and keys are lowercase hex.
Reject malformed UTF-8, noncanonical bytes, incorrect array length, extra fields
and nonconforming types before use. Parse, validate, re-encode, and require
byte equality against the raw received bytes, including any BOM. Never normalize
received signed material. Pre-parse resource guards are 8 MiB per history
envelope and 4 KiB per manifest/checkpoint; valid content under the following
limits fits below those byte guards. Content limits are 10,000 entries and
10,000 total leaves, not variable verifier policy. There is no smaller per-Append
limit: a seal must take the whole pending pool.

Before launch, set and enforce a cumulative invitation issuance budget no greater
than 5,000, including cancelled/expired codes. Every Mint issues at least one
invitation and every Append seals at least one spend, so at most twice that
budget's number of entries are needed. This reserves room for every admitted
commitment and a final whole-pool seal. The operator's mint operation must reject
issuance exceeding this budget; do not discover capacity exhaustion after admission.
Capacity is a new implementation/launch obligation, not a theorem of the model.

Arrays below specify exact field order. `D` is the deployment ID; `P` is the
literal `"introducer-identity-tree-v1"`. Domain tags double as format versions.
`SHA256(bytes)` means lowercase hex of the 32-byte digest.

## Trust anchor and genesis

The trusted manifest is:

```text
["introducer-manifest-v1", D, P, K]
```

`K` is the raw 32-byte Ed25519 public key in lowercase hex, dedicated exclusively
to `introducer-checkpoint-v1` payloads. No key rotation or
algorithm negotiation in this milestone. Manifest fingerprint:

```text
F = SHA256(canonical manifest bytes)
```

Obtain `F` from the operator's printed event material/card, independently of
fetching the website. The card may carry it in the URL fragment beside the
invitation; the fragment is removed after extraction. A downloaded manifest
is trusted only if its canonical bytes hash to the externally supplied F.
Do not silently trust the site's current manifest or replace an existing F.
The operator also displays F and publishes the final signed checkpoint through
a separately hosted channel. Concrete channel and distribution logistics remain
launch configuration requirements; hosting independence is not independent
co-signing. A malicious operator-served application can bypass all of this;
these rules assume a trustworthy verifier.

```text
G = SHA256(["introducer-genesis-v1", F] encoded canonically)
```

Empty history has length 0, head G, root `"0"`, and all counts zero. Genesis
is a synthetic anchor, not a log entry. The manifest fingerprint binds key,
deployment and profile into the entire history.

## Log entries

```text
["introducer-log-entry-v1", F, D, P, sequence, previousHash,
 kind, batch, minted, sealedSpent, memberCount, root]
```

`sequence` starts at `"1"`. `previousHash` is G for the first entry, otherwise
SHA256 of the preceding entry's canonical bytes. `kind` is `"mint"` or
`"append"`. `batch` is an array of canonical nonzero decimal commitments.
Each entry's hash is SHA256 of its full canonical bytes; its tag separates
it from manifests, genesis and checkpoints.

Replay from empty state, validating every entry:

- Exact F/D/P match; next sequence number; exact predecessor hash.
- Mint: empty batch; minted strictly increases; other counts unchanged.
- Append: nonempty batch; minted unchanged; no commitment previously seen or
  repeated within the batch; sealedSpent and memberCount increase by batch size.
- Always `sealedSpent = memberCount <= minted`. Counts never overflow.
- Reconstruct the ordered tree from all appended leaves and compare root.
  Even Mint entries must carry the exact unchanged root.

Transport uses a JSON array of entry arrays; this outer envelope is not signed.
The reference profile requires canonical encoding for the envelope as well.
The complete history is replayed on each verification; suffix proofs and
serialized tree caches are not trusted. Member-list caches must match the
reconstructed list exactly in order and value.

## Checkpoints

Payload:

```text
["introducer-checkpoint-v1", F, D, P, length, headHash,
 root, memberCount, minted, sealedSpent]
```

Envelope:

```text
[payload, signature]
```

Sign **canonical payload bytes directly** using pure Ed25519 (RFC 8032),
not Ed25519ph and not a separately prehashed message. The signature is 64
bytes encoded as 128 lowercase hex characters. The verification key is K
from the trusted manifest. No timestamp is authenticated by this format.
Verify signature, fields and exact agreement with the fully replayed history.
The history length must **equal** the checkpoint length. An unsigned suffix is
rejected, never used for inclusion. Publishers must serve a snapshot matching
the checkpoint while signing catches up. `headHash` is the hash of entry
`length`, or G when length is zero.
An empty-history checkpoint is allowed; it does not establish anyone's enrollment.
Only committed history may be signed. Signing can be repeated after a crash.

Accept only canonical compressed Ed25519 points for K and signature R, in the
prime-order subgroup and not the identity. Reject signature scalars S >= L.
Require cofactorless Ed25519 verification. These stricter point rules avoid
small-order and mixed-torsion ambiguities; they intentionally reject identity R,
even though some generic Ed25519 verifiers accept it. The reference uses
`@noble/curves` 2.0.1 for explicit point checks and Node/OpenSSL for signature
verification. This is not yet a cross-language signature interoperability claim.
The identity-R fixture satisfies the cofactorless group equation but is rejected
by this Node/OpenSSL runtime too. Thus the explicit R guard is defense in depth;
its removal need not change this runtime's result. With prime-order K,
mixed-torsion R also fails the signature equation.

## Client pins and confirmation

A pin is the trusted manifest plus the last fully verified checkpoint envelope.
The expected manifest fingerprint is retained separately as trust configuration.
Before verifying a candidate, revalidate the stored pin's canonical format,
signature, F/D/P, lengths and internal count relationships. Treat malformed pins
as an error requiring explicit recovery, never as permission to start fresh.

Candidate histories must reach at least the pinned length, and their prefix at
that length must have exactly the pinned head, root and counts. A matching root
alone is insufficient. Same-length identical checkpoints are accepted as retries;
shorter or divergent candidates are rejected. Compare same-length retries by
canonical payload bytes, not signature bytes; keep the old envelope on a retry.
Reject untrusted manifest changes. Bind one F per D in local trust configuration;
a different F for a known D requires explicit out-of-band recovery.

Before persistence, fully validate the stored pin and candidate outside the
transaction. Capture the exact stored bytes (or absence) as the expected version.
Inside the transaction compare the current record with those expected bytes;
if they differ, abort with `retry` and restart full verification against the new
pin. Never use length alone to resolve a concurrent update: a longer candidate
may fork from the new pin. Only unchanged expected bytes permit replacement.
A failed fetch, verification or persistence attempt preserves the old pin and
does not report a durable pin advance.

The browser implementation will use one IndexedDB transaction with
`durability: "strict"` for compare and replace, scoped to D and its bound F.
No WebCrypto awaits occur inside that transaction: it only compares stored bytes
and writes the already verified envelope. Unsupported strict durability must be
reported rather than silently advertised as durable persistence.
Until that is implemented and crash-tested, the reference
harness demonstrates the decision rule, not browser persistence durability.
With storage unavailable, allow verification but explicitly report that the pin
is not persisted; no silent claim of rollback protection across sessions.

Report authenticity/inclusion separately from persistence. Enrollment completion
requires authentic signed inclusion; storage failure does not make an authentic
membership false. A nonpersisted result lacks cross-session rollback protection.

First use needs trusted F and a signed checkpoint; acquiring only F establishes
authenticity, not freshness. The displayed checkpoint identifier is the complete
64-character lowercase SHA256 of canonical payload bytes, independent of the
signature. Fetch its envelope and match that identifier before using it as a pin.
A candidate must extend the displayed checkpoint; recovery may advance it.
Final-event verification requires this extension and C's inclusion in the signed
candidate. Report separately whether C was already included in the displayed
checkpoint or only in a later recovery checkpoint. After device loss, restore F and a
checkpoint through the trusted event/public channel, then require extensions of
that restored checkpoint. Signatures alone cannot detect replay of an older
valid checkpoint or global equivocation.
Missing/evicted storage invokes these same first-use rules, not trust-on-first-use
of the site's current key or a claim of freshness.

Reference outcomes: `advanced`, `same`, `stale`, `fork`, `malformed`, `pin-invalid`,
`display-invalid`, or `retry` on a persistence version conflict.
`pin-invalid` requires explicit local recovery; `display-invalid` requires fixing
the supplied anchor, whereas `malformed` describes candidate data.
None of these error outcomes replaces the pin. On a fork the reference returns
both signed envelopes and the candidate history as evidence for the caller to
retain; it does not persist evidence itself. The conflicting
signed heads and replayed prefix provide evidence when compared. Transport or
resource failures are not evidence of equivocation.

## Required executable evidence

Freeze test manifests, genesis, both entry kinds, root/count transitions,
checkpoint payload bytes/signatures and their hashes. Verify clean replay,
same-checkpoint retry, prefix advancement, empty history and inclusion.
Reject noncanonical encodings, malformed counts/commitments, duplicate leaves,
wrong links/roots/counts, signature/key/deployment substitutions, rollback,
forks and corrupted pins. Demonstrate two competing pin advances cannot replace
the later pin with an earlier candidate. Fixture keys are public test material.
