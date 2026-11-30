# Semaphore v4.14.0 mechanics for Introducer

## What are identity and group, and what has Introducer actually adopted?

### Takeaway

Semaphore separates a deterministic cryptographic identity, an ordered public membership tree, and anonymous membership proofs. Introducer's adopted event milestone uses phrase-derived commitments and public membership-log verification; membership proofs are explicitly out of scope, and the concrete tree implementation remains a format-freeze decision. Confidence: high, based on pinned upstream source and the local normative specification. [EVENT.md](../../specs/EVENT.md)

### Cited Findings

**Read the local boundary first.** `specs/EVENT.md` is the sole normative event specification; `DESIGN.md` remains proposed. Event enrollment has no membership proofs, targeted expulsion, rotation, discovery, introductions, payments, or server recovery vault. The operator can mint invitations for itself and correlate code, commitment, and IP at redemption. This model makes no anonymity claim. [Local EVENT, lines 1–20, 125–128](../../specs/EVENT.md)

**Three independent pieces:**

- `@semaphore-protocol/identity`: derives and holds key material, exposes the public commitment, supports export/import and optional ordinary EdDSA signatures. No tree, proving artifact, blockchain, or transaction is needed to create an identity. [Identity v4.14.0](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/identity/src/index.ts)
- `@semaphore-protocol/group`: wraps `LeanIMT` with `Poseidon2(left,right)` and membership-management methods. It holds public commitments and produces ordinary Merkle paths; it does not hold member secrets or generate zero-knowledge proofs. [Group v4.14.0](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/group/src/index.ts)
- `@semaphore-protocol/proof`: takes an identity and group/path, computes a witness and Groth16 proof with snarkjs, and verifies proofs using bundled verification keys. Its JS verifier needs no Ethereum RPC, wallet, gas, or contract. `ethers` is used for conversions and Keccak; importing it does not imply a blockchain interaction. [Generate](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts), [Verify](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts), [Hash](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/hash.ts)

**Exact identity derivation.** Distinguish seed/private-key bytes `k`, secret scalar `s`, public key `A`, and commitment `C`:

```text
b = first 32 bytes of BLAKE-512(k)
b[0]  &= 0xf8
b[31] &= 0x7f
b[31] |= 0x40
s = (little_endian_integer(b) >> 3) mod l
A = [s] Base8                     // Baby Jubjub subgroup point (Ax, Ay)
C = Poseidon2(Ax, Ay)
l = 2736030358979909402780800718157159386076813972158567259200215660948447373041
```

The pinned `Identity` constructor delegates to `EdDSAPoseidon`, then computes `poseidon2(publicKey)`. The EdDSA dependency performs exactly the byte operations above. This is original BLAKE-512, not BLAKE2b, SHA-512, or Ed25519. The circuit receives `s`, not `k`, and therefore does not prove the BLAKE derivation itself. [Identity](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/identity/src/index.ts), [Published eddsa-poseidon 1.0.4, deriveSecretScalar/derivePublicKey](https://unpkg.com/@zk-kit/eddsa-poseidon@1.0.4/dist/index.js), [Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom)

Strings passed to the identity constructor become UTF-8 bytes via `Buffer.from(privateKey)`; `"0xabcd"` is not hex decoding. Without an argument the dependency generates 32 random bytes. `Identity.export()` is base64 encoding of private-key material, not encryption; `Identity.import()` decodes it to bytes. [EdDSA dependency](https://unpkg.com/@zk-kit/eddsa-poseidon@1.0.4/dist/index.js), [Identity](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/identity/src/index.ts)

`Identity.signMessage()` is ordinary identity-linked EdDSA-Poseidon signing, distinct from `generateProof()`. Semaphore's membership circuit performs scalar multiplication and hashes but does **not** verify an EdDSA signature. Revealing the public key permits computing the public membership commitment, so ordinary signature authentication is not the anonymous membership protocol. [Identity](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/identity/src/index.ts), [Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom)

**Introducer's derivation before Semaphore:**

```text
16 random bytes → 12 English BIP-39 words
restore: words → original 16 entropy bytes (NOT BIP-39 PBKDF2 seed)
k = HKDF-SHA256(
  IKM = entropy,
  salt = SHA256(UTF8("introducer/hkdf/v1")),
  info = UTF8(JSON.stringify([deployment, "membership", 1])),
  length = 32
)
Identity(Uint8Array(k)) → C
```

Deployment ID is stable, printable ASCII and independent of HTTPS origin. The profile and exact dependency closure/test vectors must be frozen before shipping. Pin candidate is `@semaphore-protocol/identity` **4.14.0**, whose exact direct dependencies are baby-jubjub 1.0.3, eddsa-poseidon 1.0.4, utils 1.3.0, poseidon-lite 0.3.0. [EVENT lines 22–61](../../specs/EVENT.md), [Identity manifest](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/identity/package.json)

**Ordered LeanIMT, not a sorted set or fixed-depth zero-padded tree.** Parent = `H(left,right)` when both children exist. A lone left child is promoted unchanged. Depth grows with leaf count (`ceil(log2(n))` for nonempty trees); an individual path can contain fewer hash steps because promotions omit nonexistent siblings. `Group.root` is `0n` for an empty group; a singleton root is its commitment. [Group](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/group/src/index.ts), [LeanIMT 2.2.4](https://unpkg.com/@zk-kit/lean-imt@2.2.4/dist/index.js)

Symbolic root examples (derived directly from that algorithm, `H = Poseidon2`):

```text
[]          → 0                    // Group wrapper convention
[a]         → a
[a,b]       → H(a,b)
[a,b,c]     → H(H(a,b),c)
[a,b,c,d]   → H(H(a,b),H(c,d))
[a,b,c,d,e] → H(H(H(a,b),H(c,d)),e)
```

Ordering is cryptographic input: sorting or reshuffling an existing list changes the root. Introducer shuffles each pending seal batch and then appends it; clients must replay that exact ordered list. [LeanIMT](https://unpkg.com/@zk-kit/lean-imt@2.2.4/dist/index.js), [EVENT lines 109–164](../../specs/EVENT.md)

A LeanIMT path returns `{root, leaf, index, siblings}`. `index` encodes **only the included hash-step direction bits**, so it need not equal the original leaf position. For `[a,b,c]`, `c` is leaf position 2 but has one sibling `H(a,b)` and compressed proof index 1. Verification folds siblings left/right according to successive index bits. Ordinary Merkle paths reveal the leaf; the SNARK keeps the path and selected commitment hidden. [LeanIMT generateProof/verifyProof](https://unpkg.com/@zk-kit/lean-imt@2.2.4/dist/index.js), [Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom)

`Group` does not enforce unique commitments. Removal replaces a leaf with `0n`, not list compaction; size remains the number of slots. Import trusts serialized nodes without recomputing hashes. Introducer separately requires uniqueness and reconstructed-list/cache equality, and adopts neither removals nor updates for this milestone. [Group](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/group/src/index.ts), [LeanIMT](https://unpkg.com/@zk-kit/lean-imt@2.2.4/dist/index.js), [EVENT](../../specs/EVENT.md)

### Inferences

- Treat phrase, HKDF output, and `secretScalar` as control-equivalent for membership proving: possession of `s` is sufficient to produce a witness even without the phrase or seed. The commitment is public, not a bearer credential. [Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom)
- Public-log inclusion is an authenticated data-reconstruction problem, not a zero-knowledge proof problem. A malicious operator can produce a self-consistent alternate group; the checkpoint/log trust model is what identifies Introducer's accepted group. [EVENT](../../specs/EVENT.md)

### Gaps

- Concrete event tree pin, canonical encodings, genesis/checkpoint bytes and cross-language identity/root vectors are explicitly not frozen. Do not describe upstream Group semantics as already adopted wire-format requirements. [EVENT lines 160–179](../../specs/EVENT.md)
- These are source-derived symbolic examples, not executed numeric interoperability vectors.

## What exactly does the proof assert, and what do nullifier, message and scope mean?

### Takeaway

A proof says: “I know a canonical secret scalar whose derived commitment belongs under root R; my scope-specific nullifier is N; this proof is bound to public message m and scope q.” It does not say “I have not acted before,” “the root is authorized,” or “this message has application meaning”: those are verifier/application responsibilities. [Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom), [Verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts)

### Cited Findings

**Exact relation and interface**, with `P = Poseidon2`, `s` the scalar, `q` the circuit scope, and `m` the circuit message:

```text
Private witness:
  secret s
  merkleProofLength L
  merkleProofIndex i               // compressed direction bitfield
  merkleProofSiblings[MAX_DEPTH]

Public inputs:
  message m
  scope q

Public outputs:
  merkleRoot R
  nullifier N

Constraints:
  0 <= s < l                      // range bound + BabyPbk bit decomposition
  A = [s] Base8
  C = P(Ax, Ay)
  R = MerkleFold(C, L, i, siblings)
  N = P(q, s)                     // ORDER MATTERS: scope first
  dummySquare = m * m
```

The prover's seed, identity commitment, public key, leaf position and siblings are not public proof signals. The verification signal order is **`[R, N, hash(message), hash(scope)]`**. The template declaration alone is insufficient to identify public inputs; `circuits.json` explicitly declares `message` and `scope` public, while outputs are public by Circom convention. [Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom), [Circuit configuration](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/circuits.json), [Verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts), [BabyPbk](https://unpkg.com/circomlib@2.0.5/circuits/babyjub.circom)

**API values are not raw circuit inputs.** The JS package first converts message and scope to integers, then uses:

```text
hash(x) = integer(Keccak256(unsigned_big_endian_32_bytes(x))) >> 8
m = hash(message_integer)
q = hash(scope_integer)
N = Poseidon2(q, s)
```

This discards the low 8 bits of the Keccak digest, yielding 248 bits within the circuit field; it is not modulo reduction and not SHA3-256. Proof JSON returns the original message/scope integers as decimal strings, not these hashes. Verification hashes them again. Hashing happens outside the circuit. [Hash helper](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/hash.ts), [Generate](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts), [Verify](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts)

Conversion tries ethers `toBigInt` first; if that fails for a string, it tries `encodeBytes32String`, then integer conversion. Thus numeric-looking text is interpreted numerically, ordinary text is a bytes32 string representation, and this is not an arbitrary-length string hash API. A full application payload should have a deliberately specified canonical encoding/digest rather than rely on coercion. [Conversion source](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/to-bigint.ts)

**Nullifier mechanics:**

- The same secret and circuit scope produce the same nullifier regardless of message, group root, Merkle path, or fresh proof randomness. Neither root nor message is part of `Poseidon2([scope, secret])`. [Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom)
- Anyone knowing `s` can make multiple valid proofs in the same scope; they all carry the same `N`. The library verifier is stateless and does not maintain spent nullifiers. “One proof per scope” in prose means an application can accept at most one action by checking and consuming `N`, not that the prover is cryptographically unable to generate another proof. [Generator](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts), [Verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts)
- The scalar bound matters: `[s+l]Base8 = [s]Base8`, but hashing `s+l` would generally give a different nullifier. Restricting `s` to its canonical subgroup representative prevents that particular way of getting multiple nullifiers for the same key. Pinned tests reject `s=l` and `s=r-1`. [Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom), [Circuit tests](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/tests/semaphore.test.ts)

**How message binding actually works.** There is no EdDSA signature on the message, and the nullifier does not hash it. `message` is a public input to the Groth16 statement. The circuit adds the nonlinear constraint `dummySquare <== message * message`; its own comment explicitly identifies this as forcing a constraint to prevent changing the message. The verifier incorporates the independently recomputed message hash in the ordered public-input vector. The square is not encryption, a signature, or the public message digest; `dummySquare` is internal. Any message is allowed by the relation, but proof generation still requires the membership witness. An existing proof is bound to its public statement, subject to the hash/security assumptions. [Circuit, final lines](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom), [Verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts)

**The proof isn't an API authorization policy.** `verifyProof(proof)` takes the root, message, and scope from the proof object itself. It does not take an expected root or expected action. A valid proof for an attacker-created singleton group is still mathematically valid. Application code must compare the supplied statement with its accepted group roots and expected scope/message, then atomically consume the nullifier with the protected action. [Verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts)

### Inferences

- Scope is an application-defined linkability/reuse domain. Reusing the same secret and scope in two groups produces equal nullifiers and cross-group linkability. Include deployment, action kind, group identifier, epoch, etc. only as required by the intended policy; Semaphore does not include them automatically. Changing a root does not reset nullifiers unless the application changes scope or storage policy. [Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom)
- Bind every action-relevant parameter to canonical message bytes (or their digest), then compare that digest during verification. Otherwise a proof can be valid while unbound HTTP fields are changed. Exact copies of a valid proof are replayable until the application marks their nullifier spent; binding does not stop copying. [Verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts)
- Nullifier is a deterministic scope pseudonym, not a globally stable member ID. Repeated proofs in one scope are deliberately linkable; unlinkability across distinct scopes is a cryptographic property, not a defense against network metadata or small anonymity sets. [Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom), [Generator warning about tiny groups](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts)
- The proof establishes knowledge of a secret matching a listed commitment, not unique humanity, legitimate invitation issuance, or ownership of only one identity. Those remain enrollment-policy questions. [Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom), [EVENT trust model](../../specs/EVENT.md)

### Gaps

- Pinned docs incorrectly name `merkleProofIndices[MAX_DEPTH]`; the actual v4.14.0 circuit/API use scalar `merkleProofIndex`. Prefer source when teaching the exact interface. [Pinned documentation](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/apps/docs/versioned_docs/version-V4/technical-reference/circuits.md), [Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom)
- The geometry.xyz Groth16-malleability article linked by the circuit currently returns a generic company homepage. The source directly confirms the square's intent, but this research did not independently reproduce an algebraic malleability attack or verify compiled R1CS. Avoid presenting this source inspection as a formal security proof.

## What do Groth16, BN254, artifacts, and implementation boundaries contribute?

### Takeaway

Baby Jubjub is the identity curve inside the computation; BN254 is the pairing curve underlying the Groth16 proof system. Production proving needs a compatible circuit, witness generator, proving key and verification key; none of this requires Ethereum, and none of it is needed merely to derive Introducer's event commitment. [Circuit configuration](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/circomkit.json), [Identity](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/identity/src/index.ts), [Generation](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts)

### Cited Findings

**The mathematical layers:**

- Baby Jubjub is a twisted Edwards curve over `F_r`, with `r = 21888242871839275222246405745257275088548364400416034343698204186575808495617`. This is the BN254 scalar field, also the arithmetic field for this circuit. Baby Jubjub's subgroup order `l` is different from `r`. Using a curve whose coordinates lie in the circuit field makes its arithmetic efficient inside the circuit. [Baby Jubjub definition](https://eips.ethereum.org/EIPS/eip-2494), [Pinned circuit tests' field constants](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/tests/semaphore.test.ts)
- Poseidon is the in-circuit hash used for public-key commitment, pairwise tree hashing and scope/secret nullifier. Keccak is the outside-circuit message/scope preprocessing hash; BLAKE-512 is the outside-circuit identity scalar derivation hash. They are not interchangeable. [Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom), [Hash helper](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/hash.ts), [EdDSA dependency](https://unpkg.com/@zk-kit/eddsa-poseidon@1.0.4/dist/index.js)
- Groth16 is the proving system; `bn128` in snarkjs/configuration denotes the BN254 family used here, not Baby Jubjub. Bundled keys explicitly declare `protocol: "groth16"`, `curve: "bn128"`, `nPublic: 4`. [Verification keys](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verification-keys.json), [Build configuration](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/circomkit.json), [Curve naming/context](https://eips.ethereum.org/EIPS/eip-2494)

**Proof generation pipeline.** `generateProof(identity, groupOrMerkleProof, message, scope, merkleTreeDepth?, snarkArtifacts?)` finds the commitment's path if given a whole group; otherwise uses the provided path. It converts values, hashes message/scope, pads the sibling array, and invokes `groth16.fullProve(inputs, wasm, zkey)`. WASM supplies witness computation; the zkey is proving material. The return object contains depth, root, nullifier, normalized message, normalized scope, and packed Groth16 points. A verifier only needs the verification key and public proof, not the witness or proving key. [Generator](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts), [Verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts)

**Subtle pinned-version fact:** proof package v4.14.0 automatically requests proving artifacts with **`version: "4.13.0"`**, not `"4.14.0"`. It selects by depth. Explicit artifact paths can be supplied instead. The verifier selects depth-specific `vk_delta_2` and `IC` from bundled keys. Do not infer artifact versions from npm version strings. [Generator](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts), [Verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts)

Supported artifact depths are 1–32. If depth is omitted, generation picks the number of **actual path siblings**, with zero promoted to 1; that is not necessarily the group's full depth. A fixed-size circuit array is padded with zero siblings and the private `merkleProofLength` selects which computed node is the root. Padding unused sibling slots is different from zero-padding the actual tree. The binary-root circuit still computes all its fixed hash stages but selects only the requested stage as output. [Constants](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/utils/src/constants.ts), [Generator](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts), [BinaryMerkleRoot 2.0.0](https://unpkg.com/@zk-kit/binary-merkle-root.circom@2.0.0/src/binary-merkle-root.circom)

**Concrete boundary worth retaining for future proof adoption:** BinaryMerkleRoot 2.0.0 explicitly warns that `depth > MAX_DEPTH` produces `out = 0` successfully and requires an external bound. Its selector also only recognizes lengths 0 through MAX_DEPTH. Never authorize root zero as an actual proof-bearing group; enforce expected nonempty roots and appropriate proof-length/artifact handling. This is not relevant to current event enrollment, which accepts no SNARKs. [Dependency circuit, warning and implementation](https://unpkg.com/@zk-kit/binary-merkle-root.circom@2.0.0/src/binary-merkle-root.circom), [Pinned circuit dependency manifest](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/package.json), [EVENT scope](../../specs/EVENT.md)

### Inferences

- Proof-bearing applications need to pin circuit source/dependencies, compile settings, artifact bytes and bundled verification keys as one compatible set; pinning only `@semaphore-protocol/identity` does not establish anything about proof-system security. The 4.14.0/4.13.0 artifact split is a concrete reason to inspect the closure rather than assume version equality. [Generator](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts), [EVENT source-inspection boundary](../../specs/EVENT.md)
- Auto-selecting depth from compressed path length can reveal a path-length class through the public `merkleTreeDepth`. Applications concerned about this metadata should choose one adequate artifact depth for their group/profile instead of accepting the default. This is a direct information-flow inference, not a measured deanonymization claim. [Generator](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts), [LeanIMT proof compression](https://unpkg.com/@zk-kit/lean-imt@2.2.4/dist/index.js)
- A future non-Ethereum Introducer verifier can perform the same root policy, message/scope validation, mathematical verification and transactional nullifier consumption in a conventional server/database. Ethereum is one possible state machine, not a prerequisite of these libraries. [JS verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts)

### Gaps

- This pass did not download/reproduce proving artifacts, verify ceremony transcripts or establish artifact-to-source reproducibility. The pinned source establishes which files/version the library requests; it does not by itself authenticate the downloaded artifact bytes or prove trusted-setup provenance.
- No numeric proof-size, latency, memory, or security-bit estimates are asserted; those require explicit encodings, platforms and assumptions.
- Source verification is high confidence for the described API behavior; cryptographic security beyond those source facts is not independently audited here. No license research was performed.
