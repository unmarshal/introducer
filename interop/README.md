# Cryptographic compatibility reference profiles

Identity/tree profile v1 and the [public-history profile](../specs/HISTORY.md)
share this locked harness.

Run from the repository root:

```sh
just interop
# Equivalent without just:
bash interop/check.sh
```

Requires Node 24, npm, Python 3 and Rust/Cargo (validated with Node 24.22.2
and Rust 1.91.1). Initial execution needs registry access; subsequent executions
use the package-manager caches. `npm ci --ignore-scripts` and `cargo --locked`
consume the committed integrity/checksum lockfiles. Neither regenerates vectors.
This is an interoperability harness, not application code or a browser bundle.

## Selected profile

- English BIP-39, exactly 12 words / 16 entropy bytes, using
  `@scure/bip39` 2.0.1. Normalize with ECMAScript `normalize("NFKD")`, `trim()`,
  `toLowerCase()`, then replace each run matching `/\s+/gu` with an ASCII space.
  Require exactly twelve space-separated ASCII lowercase words after normalization.
  Compatibility spellings such as fullwidth letters are accepted when NFKD maps
  them to valid words. Reject any
  non-word, wrong word count or bad checksum. No BIP-39 seed/passphrase step.
- HKDF-SHA256, 32 output bytes. Salt is SHA-256 of UTF-8
  `introducer/hkdf/v1`; info is UTF-8 `JSON.stringify([deployment,"membership",1])`.
  Deployment IDs are 1–128 printable ASCII characters (0x20–0x7e). Fixtures use test
  IDs, including JSON escaping; no live deployment ID has been selected.
- `@semaphore-protocol/identity` 4.14.0, passed exactly 32 bytes, not hex text.
  Fixtures retain the derived scalar, public-key coordinates and commitment.
- Commitments are JSON **strings** containing canonical unsigned base-10 integers:
  no signs, whitespace, exponent, hex or leading zeros; `0 < C < r`, with
  `r = 21888242871839275222246405745257275088548364400416034343698204186575808495617`.
  Reject duplicates before tree construction; never reduce input modulo r.
- Ordered binary LeanIMT, `@zk-kit/lean-imt` 2.2.5 with
  `poseidon-lite` 0.3.0 two-input original Poseidon. Unpaired children are
  promoted unchanged. Empty root is explicitly **`"0"`** in this profile;
  a singleton root equals its leaf. Roots/coordinates use canonical decimal
  strings with zero permitted. Membership leaves still forbid zero.
- Rust hash: `light-poseidon` 0.3.0 `Poseidon::<ark_bn254::Fr>::new_circom(2)`,
  with Arkworks 0.5.0. The small tree implementation in `rust/src/main.rs`
  specifies both level-by-level construction and an append-only frontier.
  It does not depend on `semaphore-rs` or its proving stack.
- Inclusion paths omit absent siblings. `leafIndex` is the original list
  position; `index` packs only directions for actual hash steps, least
  significant bit first. Paths are fixture representations, not frozen
  public-history/proof wire formats.

`package-lock.json` pins the whole JS closure. Its `ws` 8.21.0 override replaces
a vulnerable transitive version brought in through LeanIMT → utils → ethers;
the harness never opens WebSocket connections. `Cargo.lock` pins the Rust
closure with registry checksums. Application lockfiles and browser bundle hashes
will need their own release verification.

## Public-history profile

`history.mjs` implements canonical parsing, manifest trust against an externally
supplied fingerprint, log replay, strict Ed25519 checkpoint validation, displayed
checkpoint anchoring and pin comparison. It uses Node/OpenSSL for signature
verification and explicitly validates canonical prime-order nonidentity points
with pinned `@noble/curves` 2.0.1. The test signer exists only in
`check_history.mjs`; its seed is public fixture data.

`history-vectors.json` freezes eight signed snapshots, manifest/genesis bytes and
hashes, checkpoint bytes/identifiers, and signed malformed histories. Tests cover
canonical raw bytes, earlier-entry tampering, count transitions, signature
malleation, key encodings, cache disagreement, unsigned suffixes, rollback/forks,
and displayed-checkpoint recovery extensions. Negative semantic histories are
re-signed so a bad signature cannot mask an untested validator condition.
Leaf-set tests repair root/count fields to isolate duplicate, nonzero, range
and nonempty-Append rules. Well-formed invalid signatures exercise the signature
equation. Valid-at-limit and one-past-limit cases cover integer, entry, leaf and
checkpoint limits; raw-byte guards use canonical JSON independently of schemas.
`check_history_mutations.mjs` requires 13 missing-defense variants to fail, including
signature verification, leaf eligibility, capacity guards and prime-subgroup checks.

`persist` simulates only the synchronous compare-and-write decision: the stored
pin must equal the previously validated version byte for byte. Two-tab stale
and longer-fork races must abort and reverify. This is not an IndexedDB adapter
or a test of browser crash durability. Corrupted local pins and display anchors
have distinct error outcomes; fork results carry evidence for the caller to retain.
No signature interoperability claim for
Rust is made. RFC 8032's empty-message verification vector independently anchors
the Node/OpenSSL verifier. Python independently checks canonical bytes, genesis,
entry hashes and checkpoint IDs; Rust independently checks every signed snapshot's
tree roots. Frozen JSON/signatures remain regression fixtures, not an independent
proof of the whole verifier.

Regenerate only after intentional profile review with `npm run history-vectors`;
ordinary `npm test` compares regenerated values against the frozen file.

## Identity/tree evidence and boundaries

`vectors.json` contains five identity derivations and ten trees (42 inclusion
paths), including odd trees, reversed order, field boundary values, identity
commitments and every incremental prefix. JavaScript regression-checks the frozen
identity values using the same packages that generated them; scalar/public-key
derivation does not have a second implementation here. Published zero and all-ones
BIP-39 vectors anchor mnemonic encoding. JavaScript compares WebCrypto HKDF with
Node's OpenSSL HKDF, and checks an
independent level-by-level tree against LeanIMT. Python independently implements
HKDF extract/expand. Rust checks public-key-to-commitment hashing, every tree and
prefix root and path siblings/directions. Both languages strictly bind compressed
paths to leaf position and leaf count, rejecting changed leaves/roots, replaced
or swapped siblings, dropped/extra siblings, flipped directions and unused high
index bits. LeanIMT's raw verifier does not enforce these shape constraints;
do not copy it unchanged into a production path verifier. The six- and eleven-leaf
cases exercise absent levels between actual hash steps.

Negative cases cover malformed phrases, bad checksum, wrong phrase/key lengths,
invalid deployment strings, noncanonical/out-of-range/zero commitments and
duplicates. A separate zero-child regression exercises the corrected library
behavior without permitting zero enrollment leaves.

Rust does **not** derive Semaphore identities; the browser does. No signature or
SNARK interoperability claim follows from the identity/tree vectors. The separate
history checks exercise signed authentication and log/checkpoint encodings;
browser integration, persistent storage and deployment values remain subsequent
work. Matching finite vectors is evidence, not a proof of
equivalence for every input.

To intentionally update fixtures after reviewing a profile change:

```sh
cd interop
npm run vectors
```

Review the JSON diff and rerun `just interop` from the root. Ordinary verification
must never invoke generation. Fixture phrases and secret values are public test
data and must never be used as credentials.
