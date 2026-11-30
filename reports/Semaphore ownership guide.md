# Own Semaphore by separating its guarantees

**Semaphore lets someone prove “I control a member of this public group” without disclosing which member, while producing a deterministic, scope-specific identifier that an application can use to reject duplicate actions.** It supplies neither admission policy nor a transactional rate limiter, and it requires no blockchain. Introducer's adopted event milestone uses only deterministic identities and authenticated public membership reconstruction; anonymous proofs, payments, discovery and introductions remain proposals. Owning this project means understanding three distinct systems: the credential that survives device loss, the public history that establishes membership, and the future proof-and-transaction protocol that authorizes actions. Their boundaries matter more than knowing every pairing equation: a correct proof against an unauthorized root, an unbound request, or a replayable “fresh read” is still an application failure. Factoring one RSA-2048 modulus would not automatically break Semaphore; a general RSA-specific attack threatens the proposed payment tokens, whereas a sufficiently capable Shor attack threatens the wider elliptic-curve proving and encryption stack. The immediate ownership work is to freeze the event's credential and log formats after model review, then treat proof adoption as a separate release with its own artifacts, interoperability tests and security review. ([Current event contract](../specs/EVENT.md), [future proposal](../specs/DESIGN.md), [Semaphore circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom))

*Evidence boundary, 2026-11-29:* This report synthesizes source inspection of Semaphore **v4.14.0**, its pinned dependencies, upstream vulnerability and artifact history, and Introducer's local specifications. Confidence is **high** in the explicitly cited source behavior. Numeric JS/Rust identity vectors, proof interoperability, artifact reproduction, ceremony verification and target-device performance were **not executed** in this research. Security implications below distinguish source facts from engineering deductions; this is not an audit of the complete application.

## Reading the cryptography

The [shared glossary](../UBIQUITOUS_LANGUAGE.md) defines the project vocabulary:
identity, admission, enrollment completion, sealing, checkpoint, scope and
nullifier. This section defines the mathematical and library terms used below.
Definitions explain the cited constructions; they do not select additional
algorithms for the event.

### Keys, hashes and arithmetic

| Term | Meaning |
|---|---|
| **Entropy** | Unpredictability in a secret; the phrase starts with 128 randomly generated bits, even when derived outputs are longer. |
| **BIP-39** | The mnemonic standard used here only to encode random bytes as twelve words with a checksum. |
| **KDF / HKDF** | A key derivation function / the HMAC-based extract-and-expand KDF used to derive context-specific keys from the phrase's entropy. |
| **HMAC / SHA-256** | A keyed hash construction / the 256-bit hash underlying this HKDF profile. |
| **IKM / salt / info** | HKDF's input keying material / extraction parameter / application-context label. |
| **Domain separation** | Distinct context labels or encodings that separate cryptographic uses, such as deployments or key purposes. |
| **Digest / hash** | The fixed-size result of a hash function / that function, which maps inputs to digest values. |
| **Collision resistance** | Difficulty of finding two different inputs with the same hash output. |
| **Preimage resistance** | Difficulty of finding an input matching a given hash output. |
| **Poseidon** | A family of hashes designed for efficient arithmetic-circuit evaluation. |
| **`poseidon2()`** | The `poseidon-lite` export for original Poseidon over two inputs, not the separate Poseidon2 hash design. |
| **BLAKE-512** | The original 512-bit BLAKE hash used inside this identity derivation, distinct from BLAKE2b. |
| **Keccak-256** | The 256-bit Keccak hash used in Semaphore's message/scope preprocessing, distinct from standardized SHA3-256. |
| **Finite field** | A finite set of values with addition, subtraction, multiplication and division by nonzero values, following field arithmetic. |
| **Field element** | One value in a specified field; the particular field and canonical encoding matter. |
| **Elliptic-curve point** | A value in a curve's algebraic group, usually encoded using coordinates. |
| **Scalar multiplication `[s]P`** | Repeated group addition of a point `P` as specified by integer `s`, not ordinary coordinate multiplication. |
| **Generator / subgroup order** | A point generating the chosen subgroup / the number of elements in that subgroup. |
| **Discrete logarithm** | Recovery of `s` from `P` and `[s]P`, the hard problem underlying the relevant curve assumptions. |
| **Baby Jubjub / Base8** | The curve used for Semaphore identity arithmetic / its selected prime-order subgroup generator. |
| **EdDSA-Poseidon** | The Baby Jubjub signature construction used by the identity library, distinct from Ed25519 and from anonymous membership proofs. |
| **BN254 / `bn128`** | Names used here for the specific Barreto–Naehrig pairing curve supporting this Groth16 proof system; the name is not a claim of 128-bit security. |
| **Base field / scalar field** | The field for curve coordinates / the field associated with its prime-order subgroup scalars. |
| **Canonical encoding** | One permitted representation per value, preventing alternate spellings from becoming different protocol identifiers. |
| **Big-endian / little-endian** | Integer byte order with the most significant / least significant byte first. |
| **Pruning** | The prescribed bit masking of the intermediate identity hash before scalar conversion. |
| **UTF-8 / ASCII / base64 / hex** | A Unicode text encoding / its basic character subset / a byte-to-text encoding / hexadecimal notation. |
| **Test vector** | A fixed input and expected output for checking identical behavior across implementations. |

### Proofs and setup

| Term | Meaning |
|---|---|
| **Merkle tree / Merkle path** | A hash tree summarizing leaves / the sibling hashes and directions needed to reconstruct a root from one leaf. |
| **LeanIMT** | Lean Incremental Merkle Tree, which promotes an unpaired child instead of filling a missing branch with zero leaves. |
| **Circuit** | The arithmetic constraints defining the statement the proof system checks, not the whole application. |
| **Witness** | The private inputs and intermediate values satisfying those constraints. |
| **Public input / public signal** | A value exposed to the verifier as part of the statement being proved. |
| **Zero knowledge (ZK)** | The property that the proof reveals no witness information beyond its public statement, under the stated construction assumptions. |
| **Soundness** | The property preventing acceptance of false statements, under the proof system's attack assumptions. |
| **Knowledge soundness** | The stronger formal guarantee tying a successful prover to knowledge of a satisfying witness, expressed through an extraction argument. |
| **SNARK** | Succinct Non-interactive Argument of Knowledge: a compact argument whose verification needs no interactive challenge exchange with the prover. |
| **Groth16** | The particular pairing-based SNARK construction used by Semaphore v4. |
| **Pairing** | A bilinear map between curve groups and a target group that lets the verifier check algebraic relations in a proof. |
| **Circom / R1CS** | The circuit-description language / Rank-1 Constraint System, an arithmetic constraint representation produced by compilation. |
| **WASM witness generator** | Compiled WebAssembly code calculating the witness from inputs; it does not replace the verifier's constraint checks. |
| **Proving key / verification key** | Public parameters used to construct a proof / check it for one circuit profile. |
| **Artifact** | A versioned cryptographic build output such as a witness-generator WASM file, zkey or verification key. |
| **zkey** | The snarkjs file containing proving/verification material and setup-contribution metadata. |
| **CRS** | Common Reference String, the shared public setup parameters assumed by the proof construction. |
| **Trusted setup / ceremony** | Parameter generation with secrecy assumptions / the coordinated contribution process intended to distribute that trust. |
| **MPC** | Multi-party computation, here the protocol for combining setup contributions without exposing each participant's secret contribution. |
| **Powers of Tau / phase one** | The reusable structured setup material and contribution process preceding circuit-specific setup. |
| **Phase two** | The circuit-specific parameter-generation and contribution stage using phase-one material. |
| **Toxic waste / trapdoor** | Secret setup values whose retention or recovery can undermine proof soundness; these are not the public proving key. |
| **Transcript** | The recorded messages of a proof or ceremony; specify which when discussing verification. |
| **Beacon** | A public randomness contribution used at a specified ceremony stage, not a substitute for unknown secret contributions. |
| **snarkjs / arkworks** | JavaScript tooling for SNARK setup/proving/verification / Rust libraries for cryptographic arithmetic and proof systems. |
| **Unforgeability** | Difficulty of creating a valid signature or credential without the authority required by its security model. |

### Attacks and security claims

| Term | Meaning |
|---|---|
| **Replay** | Presentation of an already-used or captured authorization again. |
| **Front-running** | Submission of a copied authorization before its intended sender's submission takes effect. |
| **Metadata / side channel** | Information about activity rather than its intended payload / an observable that leaks information outside the intended protocol statement. |
| **Perfect zero knowledge** | Real proofs have the same distribution as proofs simulated without the witness using the setup trapdoor, an exact property of the ideal construction rather than a whole-application anonymity guarantee. |
| **Computational security** | A claim limited by the attacker's feasible resources and specified hardness assumptions. |
| **Security bits** | A logarithmic estimate of attack cost under a particular attack model, not a key-size measurement or runtime promise. |
| **RSA modulus / factoring** | The public composite integer in an RSA key / recovery of its prime factors. |
| **Shor's algorithm** | A quantum algorithm for factoring and discrete logarithms that threatens RSA and the relevant elliptic-curve assumptions. |
| **Post-quantum** | Designed to resist known attacks using both classical and quantum computation, rather than merely increasing a conventional key's size. |
| **exTNFS** | Extended Tower Number Field Sieve, a family of classical target-field discrete-log attacks relevant to pairing-security estimates. |
| **Ed25519 / X25519** | A signature scheme / a Diffie–Hellman key-agreement function used in the future proposal, not Semaphore's Baby Jubjub identity scheme. |
| **HPKE / KEM** | Hybrid Public Key Encryption / a key-encapsulation mechanism used to establish encryption key material for a recipient. |
| **Forward secrecy** | Protection of earlier session secrets against later compromise of long-term keys when the required ephemeral secrets were erased. |

### Notation used below

| Symbol | Meaning |
|---|---|
| `E`, `k`, `s` | Original phrase entropy, HKDF private-key input bytes, and derived secret scalar, respectively. |
| `A = (Ax, Ay)`, `C` | Identity public-key point and its public membership commitment. |
| `H(x,y)` | The two-input Poseidon hash in the identity/tree/proof formulas, not the still-unselected event invitation digest. |
| `l`, `r` | Baby Jubjub subgroup order and the circuit field modulus, respectively. |
| `R`, `N` | Membership-tree root and scope-specific nullifier. |
| `M`, `Q` / `m`, `q` | Raw message/scope integers / their processed values used inside the circuit. |
| `D`, `L`, `i` | Circuit path capacity, actual number of included path hash steps, and compressed direction index. |
| `LE_integer`, `BE_integer`, `BE32` | Little-endian byte-to-integer conversion, big-endian conversion, and exactly 32-byte big-endian encoding. |
| `mod`, `>>`, `&=`, `\|=` | Remainder, right bit shift, bitwise AND assignment and bitwise OR assignment. |

The later proof-packing section reuses `A`, `B`, `C` for **Groth16 proof points**;
those are different objects from the identity public key and commitment.
An **identity commitment** is public cryptographic data; a **transaction commit**
is a durable state transition; a **code release** is a software publication.

## 1. The event owns a recoverable credential and public history, not anonymous authorization

### The current contract is smaller than the proposed product

`specs/EVENT.md` is the sole normative milestone specification. Its flow is: generate a phrase locally, derive a public membership commitment, redeem an operator-issued invitation, wait for atomic sealing, then verify inclusion in an authenticated public log. There is no membership proof, server recovery vault, recovery address, member handle, sponsor allowance, targeted expulsion, rotation, payment, discovery or introduction protocol in this milestone. `specs/DESIGN.md` describes the potential later product; it does not override the event's exact retry rules or turn proposed cryptographic choices into shipped requirements. **Model signoff remains pending:** independent review identified verification gaps, and model strengthening is being handled separately. Application implementation remains gated on review; consult `MODEL.md` for current evidence rather than treating a previously reported check count as signoff. ([Event scope and launch gates](../specs/EVENT.md), [current model evidence](../specs/MODEL.md), [proposal status](../specs/DESIGN.md))

The useful division of responsibility is concrete. The browser owns phrase generation, confirmation, deterministic derivation and verification of public history. The coordinator owns invitation issuance, serialized redemption, durable pending state and sealing. The public log authenticates an ordered membership history relative to a trusted checkpoint. The later prover would use that history to construct a private witness; a later server verifier would combine proof verification with application policy and database state. None of those roles requires a wallet, Ethereum RPC, gas or a contract. Semaphore's JavaScript verifier is an ordinary function operating on a proof and verification key; `ethers` appears in the proof package for conversions and Keccak, not as an obligation to contact Ethereum. ([Event contract](../specs/EVENT.md), [JavaScript verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts), [hash helper](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/hash.ts))

### Follow one credential from random bytes to a public commitment

Keep four objects separate: the phrase's entropy `E`, Semaphore private-key input bytes `k`, the secret scalar `s`, and the public commitment `C`. Introducer's proposed-to-be-frozen event encoding is:

```text
E = 16 cryptographically random bytes
phrase = BIP39_English_Encode(E)                   // 12 words
restore(phrase) = BIP39_DecodeToEntropy(phrase)     // E, not PBKDF2 seed

salt = SHA256(UTF8("introducer/hkdf/v1"))
info = UTF8(JSON.stringify([deployment, "membership", 1]))
k = HKDF_SHA256(IKM=E, salt=salt, info=info, length=32)

identity = new Identity(Uint8Array(k))
C = identity.commitment
```

The 12 words encode **128 random bits plus four checksum bits**. HKDF's 32-byte output does not increase that original entropy to 256 bits. These are machine-generated words, not a user-composed passphrase; the BIP-39 PBKDF2 mnemonic-to-seed function is deliberately not used. `deployment` is stable printable ASCII, independent of the website's HTTPS origin, and JSON escaping is part of the derivation. Changing it, the labels, version, encoding or dependency behavior creates a different credential. ([Event identity profile](../specs/EVENT.md), [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki), [HKDF §4](https://www.rfc-editor.org/rfc/rfc5869#section-4))

Inside the pinned identity dependency, the derivation is:

```text
b = first_32_bytes(BLAKE512(k))
b[0]  &= 0xf8
b[31] &= 0x7f
b[31] |= 0x40
s = (LE_integer(b) >> 3) mod l

A = [s]Base8 = (Ax, Ay)              // Baby Jubjub subgroup point
C = H(Ax, Ay)                       // two-input Poseidon, poseidon2()

l = 2736030358979909402780800718157159386076813972158567259200215660948447373041
```

This is **original BLAKE-512**, not BLAKE2b or SHA-512, and this is not Ed25519. The subgroup order `l` bounds the scalar. The public key `A` is a curve point; `C` is one field element obtained by hashing its coordinates. The identity constructor delegates key derivation to `EdDSAPoseidon` and then computes `poseidon2(publicKey)`. Passing `"abcd"` gives UTF-8 text bytes, not hex-decoded bytes. `Identity.export()` produces base64 private-key material, not encrypted backup; `Identity.import()` decodes that material. ([Identity v4.14.0](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/identity/src/index.ts), [EdDSA-Poseidon 1.0.4 implementation](https://unpkg.com/@zk-kit/eddsa-poseidon@1.0.4/dist/index.js))

The phrase, `k`, and `s` are all sensitive, but not identical. The phrase recovers all keys derived from Introducer's key schedule; `k` recovers this identity; **`s` alone is enough to construct this identity's membership-proof witness**. The circuit does not prove that the prover ran BIP-39, HKDF or BLAKE correctly: it starts from `s`. Conversely, `C` is public and does not grant key control. Submitting somebody else's commitment does not give the submitter that person's secret. An ordinary `Identity.signMessage()` operation is a separate, identity-linked EdDSA-Poseidon signature: exposing its public key permits computing `C`, so it is not the anonymous membership protocol. ([Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom), [identity methods](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/identity/src/index.ts), [event key-control boundary](../specs/EVENT.md))

### Admission is a durable state transition, not proof generation

The event's invitation is a random 128-bit bearer code. Minting atomically creates its durable record and a public count-only Mint entry before delivery. Redemption submits `(code,C)` and uses ordered, first-match semantics: the exact pending pair returns `accepted`, including after expiry; an already-pending or sealed `C` returns `already-enrolled`, regardless of code validity; otherwise a spent code returns `used`; an unknown, cancelled or expired code returns `invalid`; otherwise the transaction spends the code and inserts the pending pair. This order is intentional. A second live code submitted for an existing `C` stays live. An `accepted` response is advisory, not final enrollment. ([Event invitations and redemption](../specs/EVENT.md))

At sealing, one transaction takes all pending commitments at its serialization point, shuffles their order, appends them to the membership list, writes an Append entry and deletes their pending pairings. Empty sealing is a no-op; the minimum nonempty batch is one. A crash before commit leaves the pending state; a crash after commit leaves the complete sealed result. Publication and signatures follow committed state. The phrase holder reaches enrollment completion only after checking an extending authenticated history and finding `C` in the sealed list. ([Event sealing and verification](../specs/EVENT.md))

Deleting pairings is a non-retention policy, not proof that the operator forgot them. At redemption it sees code, commitment and IP and can record their association. It can also mint invitations for itself. The public count proves neither unique humans nor honest distribution. **The event expressly makes no anonymity claim.** Its useful guarantee is auditable, internally consistent enrollment relative to a checkpoint, under the specified operator and storage assumptions. ([Event trust model](../specs/EVENT.md))

### Vaultless recovery reconstructs control, not history

On a fresh device, the phrase regenerates `C`; the client downloads and verifies the full public log and checks sealed inclusion. The server never needs the phrase, scalar or a secret recovery address. But the phrase does not authenticate the server's history: the client still needs a trusted genesis/checkpoint and operator key. A self-consistent alternate history is not made authoritative by containing the right commitment. Losing the phrase loses control; there is no operator reset in the event. Before sealing, retaining the invitation enables exact retries; after sealing, phrase-only restoration suffices given authentic public history. ([Event recovery and checkpoint distribution](../specs/EVENT.md))

Vaultless is therefore not “no durable infrastructure.” The membership log and invitation state must survive the promised failure model, and trusted checkpoint distribution must remain available. Nor does deterministic key recovery recreate deleted ciphertexts, contact packages or local preferences. The future design's deterministic encryption keys trade restoration against forward secrecy: later phrase compromise can expose retained historical ciphertexts and let an attacker recompute nullifiers for known scopes. That is a property of the proposed key schedule and retention model, not an encryption service furnished by Semaphore. ([Event durability](../specs/EVENT.md), [proposal recovery and compromise limits](../specs/DESIGN.md), [nullifier circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom))

## 2. The tree becomes a hidden witness to one precise mathematical statement

### The group is an ordered public data structure

Semaphore's `Group` wraps a Lean Incremental Merkle Tree, or LeanIMT, using the two-input Poseidon hash `H(left,right)`. Unlike a conventional fixed-depth tree padded with zero subtrees, it promotes a lone left child unchanged. Order matters. For symbolic commitments:

```text
[]          -> 0                         // Group wrapper's empty-root convention
[a]         -> a
[a,b]       -> H(a,b)
[a,b,c]     -> H(H(a,b),c)
[a,b,c,d]   -> H(H(a,b),H(c,d))
[a,b,c,d,e] -> H(H(H(a,b),H(c,d)),e)
```

These examples are deductions from the source, not executed numeric interoperability vectors. For nonempty groups, tree depth grows as `ceil(log2(n))`, but an individual leaf can have fewer hash steps because missing siblings are omitted. Introducer's ordered sealed list must be replayed exactly; sorting the same commitments produces a different root. The event recommends Semaphore-compatible LeanIMT but leaves the concrete tree pin and wire format as explicit freeze decisions. ([Group source](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/group/src/index.ts), [LeanIMT 2.2.4](https://unpkg.com/@zk-kit/lean-imt@2.2.4/src/lean-imt.ts), [event format blockers](../specs/EVENT.md))

An ordinary Merkle path contains `{root, leaf, index, siblings}`. Start with the leaf, combine it with each sibling on the correct side, and obtain the root. In LeanIMT, `index` encodes only the directions of the included hash steps; it need not equal the leaf's original list position. For `[a,b,c]`, leaf `c` is at position 2, but its path has the single sibling `H(a,b)` and compressed index 1: compute `H(sibling,c)`. Passing a list position where the compressed index is required is a cross-language compatibility bug. ([LeanIMT proof generation and verification](https://unpkg.com/@zk-kit/lean-imt@2.2.4/src/lean-imt.ts))

The group holds no secrets. It can produce public inclusion paths, but those paths disclose the chosen leaf. The SNARK is what hides that choice. `Group` does not enforce uniqueness; Introducer must. In v4.14.0 its constructor and insertion methods refuse literal `0n` or `"0"`, but equivalent encodings can bypass this check; the constructor check was removed in v4.14.1. Neither version substitutes for application validation of canonical nonzero field integers. `removeMember()` deliberately replaces a leaf with zero rather than compacting the list, and import trusts serialized node layers rather than rehashing them. For the event, neither removal nor leaf update is adopted. Rebuild the tree from the verified ordered log and compare any member-list cache with that reconstruction; serialized tree state is not an authentication mechanism. ([Group v4.14.0](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/group/src/index.ts), [Group v4.14.1](https://github.com/semaphore-protocol/semaphore/blob/v4.14.1/packages/group/src/index.ts), [LeanIMT import](https://unpkg.com/@zk-kit/lean-imt@2.2.4/src/lean-imt.ts), [event log validation](../specs/EVENT.md))

The root also does not uniquely commit to the number or boundaries of leaves:
`root([a,b,c]) = root([H(a,b),c])`. The event's authenticated ordered log and
member count are essential; a matching root alone is not a complete history check.

### The proof says exactly what the circuit constrains

Use `s` for the secret scalar, `R` for the root, `N` for the nullifier, and lower-case `m,q` for the **already-preprocessed circuit** message and scope. The statement is:

> I know a canonical scalar and a Merkle path such that its derived public-key commitment belongs under root `R`, and `N` is the prescribed hash of that scalar with scope `q`; this proof is bound to public message `m`.

In compact form:

```text
Private witness:
    s
    L = number of actual Merkle hash steps
    i = compressed path-direction bitfield
    siblings[D] = path siblings, padded to circuit capacity D

Public statement, in verifier order:
    [R, N, m, q]

Constrained relation:
    0 <= s < l
    A = [s]Base8
    C = H(Ax, Ay)
    R = MerkleFold(C, L, i, siblings)
    N = H(q, s)                         // scope first, secret second
    dummySquare = m * m
```

The circuit declares root and nullifier as outputs; the circuit build configuration declares message and scope public. The phrase, private-key bytes, scalar, public key, commitment and selected path are not public proof signals. Public/private here refers to the statement submitted to the verifier, not to whether the public group contains the commitment somewhere. The scalar bound matters because `[s+l]Base8 = [s]Base8`, whereas hashing `s+l` would generally yield a different nullifier: canonicalizing `s` prevents that route to multiple nullifiers for the same key. ([Circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom), [public-input configuration](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/circuits.json), [scalar-bound tests](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/tests/semaphore.test.ts))

The upstream comment explicitly intends the `m*m` line as a message-binding safeguard. **The binding relied upon is verification of the complete Groth16 public statement containing `m`, not a standalone cryptographic property of squaring.** The square is neither a signature nor encryption nor a message digest. The verifier independently supplies the message's preprocessed value as part of the statement. The circuit permits arbitrary message values; it does not parse a request, decide what the request means or check a deadline. This report source-verifies the line, its stated intent and the verifier's public-input handling, not a formal proof of the compiler's resulting constraints. ([Circuit's message-binding constraint](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom), [verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts))

### Bytes, integers and field elements are different protocol types

At the JavaScript API, message and scope are not passed directly into those circuit slots. Let `M` and `Q` be their original unsigned integer values. Semaphore computes:

```text
h(x) = BE_integer(Keccak256(BE32(x))) >> 8
m = h(M)
q = h(Q)
N = H(q, s)

verification public signals = [R, N, h(M), h(Q)]
```

`BE32(x)` is exactly 32 unsigned big-endian bytes. The right shift discards the low eight digest bits, yielding 248 bits; it is **not modular reduction**, SHA3-256, hashing decimal text, or hashing an arbitrary string. Proof JSON contains original normalized `M` and `Q` as decimal strings, and verification hashes them again. The input helper first attempts integer conversion and then, for otherwise unconvertible strings, a bytes32-string encoding. Numeric-looking text therefore behaves differently from ordinary text. Freeze explicit numeric encodings instead of inheriting this convenience API as a network protocol. ([Hash helper](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/hash.ts), [input conversion](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/to-bigint.ts), [proof generation](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts))

The arithmetic field for the circuit is:

```text
r = 21888242871839275222246405745257275088548364400416034343698204186575808495617
```

Baby Jubjub's coordinates lie in this field; it is also BN254's scalar field. It is not the subgroup order `l` above, and it is not the BN254 base field used for Groth16 point coordinates. A future SHA-256 action digest can occupy all 256 bits as raw `M`; only after Semaphore's Keccak-and-shift does it become the circuit field value `m`. Consequently, the proposal's phrase “public inputs are canonical field elements” needs typed precision: roots/nullifiers/circuit signals, raw message/scope integers, and proof coordinates have different bounds. Rejecting raw 256-bit digests for exceeding `r`, or silently reducing coordinates modulo a field, changes the protocol. ([Baby Jubjub definition](https://eips.ethereum.org/EIPS/eip-2494), [circuit tests](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/tests/semaphore.test.ts), [hash helper](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/hash.ts))

### Groth16 compresses witness checking; it does not run the application

Circom describes arithmetic constraints. Compilation produces a constraint system and a witness generator; the latter calculates the intermediate values satisfying those constraints from private and public inputs. Groth16 lets the prover use a proving key and witness to produce a compact proof that the verifier checks using a verification key and the public statement. The verifier does not receive the witness or replay the private computation. Baby Jubjub is the curve used **inside** this computation for the identity; BN254, called `bn128` in this toolchain, is the pairing curve used by the **outer** proof system. Conflating them obscures both compatibility and security assumptions. ([Circuit and build configuration](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/circomkit.json), [verification keys](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verification-keys.json), [snarkjs workflow](https://github.com/iden3/snarkjs/blob/master/README.md))

The actual call is `generateProof(identity, groupOrMerkleProof, message, scope, merkleTreeDepth?, snarkArtifacts?)`. It finds or accepts the path, preprocesses inputs, pads the witness array, and calls `groth16.fullProve(inputs, wasm, zkey)`. The returned object contains depth, root, nullifier, normalized message/scope and packed proof points. The WASM computes the witness; the zkey provides proving material; the verifier uses its own matching key. This is the full operational chain:

```text
phrase -> entropy -> private-key bytes -> secret scalar
                                          |
                                          v
                                    public key -> commitment
                                                     |
public ordered membership log -> reconstructed tree -> Merkle path
                                          \              /
                                           private witness
canonical action -> M -> h(M) ------------------|
approved scope   -> Q -> h(Q) ------------------|
                                               v
                                WASM + proving key -> Groth16 proof
                                               |
                                               v
                         public proof + [R,N,h(M),h(Q)] + verification key
                                               |
                                               v
                          application policy + atomic nullifier/action commit
```

Everything before the private-witness/proving branch can exist without a SNARK deployment. Everything after mathematical verification still belongs to Introducer. ([Generator](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts), [verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts))

When a Merkle proof is supplied directly, its `root` is **untrusted, prover-reported data**. The generator feeds the scalar, path index and siblings into the circuit, but populates the returned `merkleTreeRoot` from `merkleProof.root`, rather than the circuit's root output. Successful generation therefore does not authenticate that reported root. Verification checks the proof against the reported public statement; application policy must additionally check that root against the community's authenticated accepted history. ([Generator's supplied-path branch and return object](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts), [verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts))

## 3. Application policy turns a reusable proof capability into bounded anonymous actions

### A nullifier is a scope pseudonym, not a one-use proof

**The same scalar and scope always produce the same nullifier, regardless of message, root, path or proof randomness.** A member can generate many valid proofs in one scope; it is the application that accepts at most one effect. A nullifier is not the commitment, a global account identifier or proof that someone has not acted before. It is a deterministic identifier for that secret in that particular scope. Repeated uses within the scope are deliberately linkable. Reusing the same identity and scope across groups also reuses the nullifier, because group ID, deployment, root and message are absent from `H(q,s)` unless the application incorporates context into `q`. ([Nullifier circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom), [stateless verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts))

For a future quota of `K` actions per membership per period, the proposal assigns `K` allowed slots. An illustrative policy is `Q = SHA256(canonical([deployment, actionClass, period, k]))`, interpreted as an unsigned big-endian integer, with `0 <= k < K`. The server determines the allowed period/class/slot and recomputes `Q`; each slot yields one spendable nullifier. Allowing arbitrary client-selected scopes gives arbitrary fresh quota. Including the current root or request payload in this quota scope would also reset quota when the tree or payload changes. Include a request ID only when per-request uniqueness is actually the desired policy, such as the proposal's inner responder proof. ([Proposed authorization and response scopes](../specs/DESIGN.md), [nullifier formula](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom))

The quota is **per membership, not per person**. A person with several independently admitted identities gets several budgets; somebody sharing a phrase shares its budget. Semaphore does not establish unique humanity, honest issuance or truthfulness of contact details. Likewise, a sponsor-group proof would establish sponsor membership, not the sponsor's allowed invitation count or an invitation's expiry. Those remain application policies. ([Proposal limits and sponsor group](../specs/DESIGN.md), [event issuance trust](../specs/EVENT.md))

### Verification must compare the proof with the intended action

`verifyProof(proof)` takes root, message and scope from the proof itself. It does not receive an expected community root or an expected HTTP operation. An attacker can make a completely valid proof for a singleton group containing its own identity. The application must authenticate the root independently, reject root zero, require the adopted depth/profile, recompute the expected scope, and recompute the message from the action it will actually perform. Only then does a successful Groth16 check mean something useful for authorization. ([Verifier implementation](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts), [proposal verifier rules](../specs/DESIGN.md))

The action encoding should be a canonical, versioned **unsigned authorization envelope**, including every effect-bearing parameter: deployment, action type, relevant period/slot, target, recipient or return key, ciphertext/body digest, deadline and token reference where applicable. It must exclude the proof itself to avoid hashing a self-referential “full request body.” If the application uses SHA-256, it sends that digest as raw `M`; Semaphore applies its own Keccak preprocessing exactly once. The server derives the digest from parsed, validated action data rather than trusting `proof.message`. Duplicate keys and alternative encodings need a defined rejection or canonicalization rule. These are engineering requirements inferred from the circuit's exact binding boundary; the future proposal has not frozen that envelope. ([Proposal parameters](../specs/DESIGN.md), [hash implementation](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/hash.ts), [verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts))

After cryptographic verification, a database transaction must recheck mutable eligibility, insert a unique spend key such as `(deployment,scope,nullifier)`, perform the action and store its result atomically. Verification can occur outside the write transaction, but a root/period/capacity check performed before a concurrent rollover is not sufficient at commit. Two different proofs with the same nullifier must not produce two effects. Deduplicating proof bytes fails because a member can generate another proof of the same statement. ([Stateless verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts), [proposal atomicity requirement](../specs/DESIGN.md))

**Database uniqueness must refer to the numeric nullifier verified by the proof, not its untrusted input spelling.** Equivalent decimal, hexadecimal or leading-zero representations must never become separate spends. The adopted wire format should require one canonical encoding, and the database key must use the same validated numeric value in one canonical representation; apply the same discipline to any numeric scope component of the key. This is an integration requirement, not a claim that a particular untested parser accepts those aliases. A text-column uniqueness constraint alone does not establish numeric uniqueness. ([Numeric public signals in the verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts), [proposed canonical-input and nullifier rules](../specs/DESIGN.md))

Persisting the request digest alongside the spent nullifier distinguishes an identical retry from a conflict. The same spend key and digest returns the original durable result without another effect; the same spend key with a different digest fails. Root and proof bytes should not define the action's identity. The owner must decide how long successful results remain retrievable after authorization expires. Clearing spend records is safe only after their scopes can never authorize new effects again: reusing a purged scope or reopening an old period permits another spend. These later retry semantics must not replace the event's already-adopted, different redemption table. ([Event retries](../specs/EVENT.md), [proposed nullifier retention and idempotency](../specs/DESIGN.md))

### Root policy controls both membership and linkability

A root identifies a particular ordered group state, not “the community” in the abstract. A proof does not establish who authorized that state, when it was current or whether everyone saw it. The event requires reconstruction from a trusted genesis/checkpoint, validated entry linkage and counts, uniqueness, exact cache equality and rejection of non-extending histories. A fresh client without an authenticated checkpoint cannot distinguish a consistent fake history merely by checking hashes. ([Event log verification](../specs/EVENT.md))

In the later design, accepting the latest root plus a short previous-root grace window tolerates in-flight proofs. It also delays revocation: a member removed from the latest tree can generate a **new** proof using an old accepted root until grace expires. Proofs do not carry a trusted generation timestamp. Rotation and period boundaries therefore need an explicit policy; the proposal disallows grace across a period boundary. Zeroing a leaf is a tree operation, not immediate revocation while historical roots remain accepted. ([Group removal](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/group/src/index.ts), [verifier public inputs](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts), [proposed rotation and grace](../specs/DESIGN.md))

Forking is also a privacy problem. An operator can show different clients different internally consistent histories, even using different orders of the same commitments. Since proofs publish their root, that root becomes a cohort or client tag. Local pins detect rollback or departure from an already-pinned prefix, but do not establish global agreement or prevent two different valid extensions from being shown to isolated clients. Comparing independently authenticated checkpoints, gossiping conflicting heads, or requiring an independent signer that enforces one history addresses this boundary. Merely requiring two signatures does not specify that consistency policy. The event uses one operator-signed checkpoint and explicitly only detects conflicting signed heads **if compared**. ([Event checkpoint limits](../specs/EVENT.md), [public root in verification](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts), [proposed independent party](../specs/DESIGN.md))

### Hidden witness does not mean hidden activity

A correct zero-knowledge proof hides the selected witness relative to its public statement, under the relevant protocol assumptions. It does not hide the root, scope, nullifier, message, IP address, connection reuse, timing, request size or identifiable content. Knowing a person's commitment is not by itself a method for finding their proofs; knowing their scalar is, because known scopes yield recomputable nullifiers. The effective anonymity set consists of plausible candidates from the observer's perspective, not simply the leaf count. An operator can exclude its own identities, known compromised accounts and candidates inconsistent with timing or content. A tree containing one unknown person and many operator-controlled leaves offers little practical anonymity. ([Circuit public/private boundary](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom), [event issuance limits](../specs/EVENT.md), [proposal metadata and compromise limits](../specs/DESIGN.md))

There is a concrete SDK side channel to avoid. By default, proof generation selects circuit depth from the path's actual sibling count, with zero promoted to one, and publishes that depth. For `[a,b,c,d,e]`, the first four leaves have three siblings, but `e` has one: default depths identify the last leaf's class uniquely in that tree. In a complete tree all paths have equal length, so it is inaccurate to say default depth universally reveals the exact position. An explicitly fixed circuit capacity, such as the proposed 16, removes this variability without changing the LeanIMT root or padding the actual tree to 65,536 leaves. All clients and the verifier must enforce the selected profile; capacity migration must be decided before it is exceeded. Fixed depth does not solve root tagging, tiny candidate sets or network correlation. ([Generator depth selection](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts), [LeanIMT paths](https://unpkg.com/@zk-kit/lean-imt@2.2.4/src/lean-imt.ts), [proposed fixed depth](../specs/DESIGN.md))

**The proposal's random read scope does not establish freshness.** A client-generated random scope that is never stored prevents deliberate scope reuse by an honest client, but a copied proof contains that same scope and remains replayable whenever its statement is eligible. The proposal simultaneously describes these downloads as requiring fresh proofs. Resolve that mismatch with an explicit challenge/expiry and replay-consumption policy if freshness matters, or state that replay is harmless because the response is only public ciphertext. Where a response contains a secret, bind its encryption/return key into the message; returning a secret to whichever connection first presents a transferable proof invites a replay race. ([Proposed read scope and download requirement](../specs/DESIGN.md), [stateless verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts))

The same distinction applies to writes: message binding prevents changing bound effects, not copying and submitting an identical authorization first. Atomic idempotency can preserve one effect and return the original result, but does not convert the proof into a private authenticated transport session. Full downloads, padding, batching and relays address separate metadata channels. A malicious code origin can instead steal the phrase directly; a service worker and artifact hashes embedded in replaceable JavaScript do not create an independent trust boundary against that origin. ([Proposal transport and code-delivery limits](../specs/DESIGN.md), [proof format](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/types/index.ts))

## 4. The trust chain includes circuit constraints, setup artifacts and the cryptographic attack model

### Trusted setup is about preventing false proofs

Groth16 uses public parameters constructed through a setup: reusable phase-one Powers of Tau material, then circuit-specific phase two. Setup randomness that must not remain known is called toxic waste; retaining the relevant trapdoor can enable false proofs. The MPC trust condition applies **separately to phase one and each relevant circuit-specific phase two**: each needs at least one honest contribution generated with secret randomness and subsequently securely erased, together with valid transcripts and the protocol's cryptographic/beacon assumptions. Different people can supply the honest contributions in different phases; an honest phase-two contributor does not repair untrustworthy phase-one parameters. This is not an honest-majority requirement. Public proving and verification keys are supposed to be public; they are not themselves toxic waste. ([Bowe–Gabizon–Miers, introduction and §7](https://eprint.iacr.org/2017/1050.pdf), [PSE explanation of secret destruction](https://paragraph.com/@privacy-scaling-explorations/retrospective-trusted-setups-and-p0tion-project))

The release trust chain is **reviewed source and compiler → R1CS constraints → ceremony-derived zkey → exported verification key → deployed verifier**, alongside a separately authenticated WASM witness generator. There are two separate transcript checks:

```text
snarkjs powersoftau verify phase1.ptau
snarkjs zkey verify reviewed.r1cs phase1.ptau final.zkey
```

The first verifies the phase-one contribution transcript. The second verifies phase-two contributions and correspondence with the supplied R1CS and phase-one material; it is not a substitute for independently verifying phase one. `powersoftau prepare phase2` prepares parameters, rather than performing the circuit-specific contribution ceremony. `zkey export verificationkey` extracts the verifier material. A successful check against the wrong R1CS does not establish that the intended circuit was reviewed, its constraints are sufficient, the served WASM matches, or the Rust server loaded the exported key. Neither command proves entropy quality, secure erasure, source provenance or application correctness. A public beacon does not replace the required unknown secret contribution. ([snarkjs v0.7.5 guide, §§5–8 and 15–22](https://github.com/iden3/snarkjs/blob/v0.7.5/README.md), [zkey verification entry point](https://github.com/iden3/snarkjs/blob/v0.7.5/src/zkey_verify_fromr1cs.js), [Bowe–Gabizon–Miers §2](https://eprint.iacr.org/2017/1050.pdf), [upstream artifact verification instructions](https://github.com/privacy-ethereum/snark-artifacts/pull/148))

Artifact hashes preserve a trusted release decision; they do not make that decision. Publish an authenticated versioned manifest tying source/compiler/dependencies, depth, WASM, zkey and verification-key hashes together, and authenticate the distribution channel. A hash obtained alongside an artifact from the same untrusted mutable source is no independent anchor. Self-hosting explicit artifacts avoids default third-party fetches and their availability/metadata implications, but does not remove trust in the code release channel. The research did not reproduce this chain or verify production ceremony transcripts for Introducer. ([Artifact resolution](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts), [upstream artifact review](https://github.com/privacy-ethereum/snark-artifacts/pull/148), [proposal release trust](../specs/DESIGN.md))

At the mathematical construction level, the distinction is stronger than merely saying a curve break “might affect privacy.” **With correctly generated parameters and correctly randomized proofs as specified by Groth16, the proof transcript is perfectly zero knowledge: it adds no witness information beyond the public statement.** Groth's Theorem 2 establishes this property; its zero-knowledge definition even gives the distinguisher the setup trapdoor. Knowledge soundness is a separate result against polynomially bounded generic bilinear-group adversaries. Breaking the BN254 discrete-log assumptions threatens soundness and permits proof forgery; it does not by itself reveal the private witnesses from old correctly generated proofs. Knowing a correctly generated setup's trapdoor permits simulation/forgery, not universal witness extraction. ([Groth 2016, §2.2 and §§3.1–3.2](https://eprint.iacr.org/2016/260.pdf))

That theorem does **not** establish implementation-level or whole-application anonymity. Arbitrarily malformed parameters, broken prover randomness, modified code and side channels are outside the stated honest-setup/honest-prover guarantee. Public commitments and nullifiers, ciphertexts, exposed identity keys, devices and metadata have separate security assumptions. Algebraic transcript verification does not certify all of those conditions, so “perfect zero knowledge given a verified CRS” is operationally incomplete. This research did not establish that Semaphore/snarkjs realizes the ideal construction without implementation leakage or that the complete Introducer composition is secure. ([Groth's construction and simulator](https://eprint.iacr.org/2016/260.pdf), [Semaphore public statement](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom))

### The forged-membership bug is real; the version claim needs precision

The upstream BinaryMerkleRoot vulnerability allowed proofs for leaves outside the tree because selectors used in a multiplexer were insufficiently constrained to binary values. That is a circuit soundness failure, not a broken Poseidon hash. Semaphore acknowledged its use of the vulnerable dependency in issue 999 in July 2025. The fixed dependency, `binary-merkle-root.circom` **2.0.0**, takes a single index and constrains its binary decomposition with `Num2Bits(MAX_DEPTH)`. Semaphore **v4.13.0**, released August 27, 2025, introduced the production artifacts following the **Semaphore Binary Merkle Root Fix** ceremony. ([ZK-Kit issue 24](https://github.com/zk-kit/zk-kit.circom/issues/24), [Semaphore issue 999](https://github.com/semaphore-protocol/semaphore/issues/999), [fixed circuit](https://github.com/zk-kit/zk-kit.circom/blob/binary-merkle-root.circom-v2.0.0/packages/binary-merkle-root/src/binary-merkle-root.circom), [production-artifact PR](https://github.com/semaphore-protocol/semaphore/pull/1037), [v4.13.0 release](https://github.com/semaphore-protocol/semaphore/releases/tag/v4.13.0))

The supported ownership rule is: **use the fixed circuit and corresponding production artifacts with matching pinned verification keys; do not retain acceptance of vulnerable-circuit keys.** The proposal's blanket statement that “earlier verification keys accept forged membership” is too broad: patched prereleases/custom circuits are distinct, and this research did not establish an affected range across earlier major versions. Updating browser npm dependencies cannot repair a server that still accepts an old vulnerable key. Conversely, correcting a Merkle-path constraint does not inherently change identity commitments or require re-enrollment. ([Fixed dependency pin](https://github.com/semaphore-protocol/semaphore/blob/v4.13.0/packages/circuits/package.json), [upstream fix history](https://github.com/semaphore-protocol/semaphore/issues/999), [proposal parameters](../specs/DESIGN.md))

There is a second source-verified boundary in the fixed dependency: a private path length outside its supported selector range can produce output root zero. Checking the public maximum-depth field does not constrain an adversarial private witness. **Never authorize root zero as a proof-bearing group.** Require authenticated real nonempty roots and the reviewed artifact profile. The warning does not imply that every nonzero-root proof is vulnerable, and it is irrelevant to event enrollment's current absence of SNARK verification. ([Fixed circuit warning](https://github.com/zk-kit/zk-kit.circom/blob/binary-merkle-root.circom-v2.0.0/packages/binary-merkle-root/src/binary-merkle-root.circom), [event scope](../specs/EVENT.md))

The March 2024 PSE audit covered **v4.0.0-beta.1**, not this complete release/integration. Its reported findings included access-control and scalar-range problems, and it predates the 2025 disclosure. An audit badge therefore cannot be extended to “4.14.0 plus Introducer's Rust verifier is audited.” The published advisory endpoint returning no entries during research does not contradict the vulnerability documented in upstream issues. This research establishes source and release history, not successful exploit reproduction, a comprehensive current dependency audit or production artifact authentication. ([PSE v4 audit](https://semaphore.pse.dev/Semaphore_4.0.0_Audit.pdf), [upstream vulnerability record](https://github.com/semaphore-protocol/semaphore/issues/999), [repository advisories endpoint](https://api.github.com/repos/semaphore-protocol/semaphore/security-advisories))

### Package version is not artifact version

Semaphore proof package **4.14.0 explicitly requests artifact version 4.13.0** by default. Browser resolution produces depth-specific WASM and zkey URLs under `snark-artifacts.pse.dev/semaphore/4.13.0/`; the verifier instead imports bundled verification-key JSON and selects the depth-specific data. The production-artifact boundary is deliberate, not evidence that the fetch is stale. Explicit `snarkArtifacts` lets the application supply its own authenticated locations. Never infer artifact identity from an npm version string alone. ([Generator](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts), [artifact URL construction](https://unpkg.com/@zk-kit/artifacts@2.0.1/src/download/urls.ts), [bundled-key verifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts))

For ownership, record compatible sets rather than “Semaphore v4.” The identity candidate is exactly 4.14.0, with the full transitive closure still to be locked: exact direct pins do not eliminate transitive version ranges. At upstream v4.14.0, Group pins LeanIMT 2.2.4, the proof package pins snarkjs 0.7.5 and its own dependency/peer versions, and the circuits pin BinaryMerkleRoot 2.0.0 and circomlib 2.0.5. These source facts identify what must be reproduced and tested, not a guarantee that another implementation with the same curve name will interoperate. ([Identity manifest](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/identity/package.json), [group manifest](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/group/package.json), [proof manifest](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/package.json), [circuit manifest](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/package.json))

The tree must be selected separately from identity. LeanIMT 2.2.4's batch
insertion/update paths mistake a zero right child for an absent child; 2.2.5
corrects the test to `rightNode !== undefined`. Group picks up 2.2.5 in v4.14.3.
The event requires nonzero commitments and no leaf removal, but a new profile
should evaluate the corrected tree rather than inherit 2.2.4 from the identity
version number. Identity source and dependencies remain unchanged through
4.14.5; that does not make all Group behavior unchanged. These findings were
source-checked and the zero-child discrepancy reproduced in a follow-up review;
the frozen event's full browser/Rust vectors remain outstanding.
([LeanIMT 2.2.4](https://unpkg.com/@zk-kit/lean-imt@2.2.4/src/lean-imt.ts),
[LeanIMT 2.2.5](https://unpkg.com/@zk-kit/lean-imt@2.2.5/src/lean-imt.ts),
[Group v4.14.3 manifest](https://github.com/semaphore-protocol/semaphore/blob/v4.14.3/packages/group/package.json),
[Identity v4.14.5](https://github.com/semaphore-protocol/semaphore/blob/v4.14.5/packages/identity/src/index.ts))

### BN254's classical margin is not a 128-bit guarantee

BN254 should not be described as providing 128-bit classical security. The **November 2026 CFRG pairing-friendly-curves draft** summarizes historical post-exTNFS estimates as **approximately 100 bits**, citing Barbulescu–Duquesne's 2018 *Updating Key Size Estimations for Pairings*. Pairing security includes attacks in the target finite field as well as source-group elliptic-curve discrete logs; it is not simply half the curve's field-bit length. This is an attributed attack-cost estimate under the cited models, not a measured break, an exact current work factor or a lifetime forecast. The source is an informational Internet-Draft, not a finalized standard, and this research did not rerun a parameter-specific estimator. Confidence is high in the attribution, but only moderate in treating the historical estimate as a real-world work factor. Do not transfer the pairing-target-field estimate automatically to the distinct Baby Jubjub identity group. ([CFRG draft-16, §§1.3, 3.2 and security considerations](https://www.ietf.org/archive/id/draft-irtf-cfrg-pairing-friendly-curves-16.txt), [Barbulescu–Duquesne 2018](https://doi.org/10.1007/s00145-018-9280-5))

### Factoring RSA-2048 does not name one failure scenario

**One particular 2048-bit modulus factored:** that breaks the RSA key using that modulus. It does not by itself establish a practical attack on independently generated RSA keys, and says nothing automatic about elliptic-curve discrete logarithms. Unless Introducer depends on that key or the reason it was factorable applies to its keys, there is no direct inference that the project fails. A weak-key incident, an exceptional computation and a general algorithm are different hypotheses. ([NIST explanation of factoring and discrete-log foundations](https://csrc.nist.gov/CSRC/media/Presentations/A-Quantum-World-and-how-NIST-is-preparing-for-fut/images-media/day1_research_200-250pt3.pdf))

**A practical general RSA-specific factoring attack:** the proposed blind-RSA payment-token mechanism needs replacement if its signing keys fall within the attack's reach. Recovering a token signing key permits token forgery. That mechanism is outside the adopted event, and neither Baby Jubjub identities nor BN254/Groth16 is an RSA construction; an RSA-specific breakthrough does not demonstrate their failure. **However, the event's checkpoint-signature algorithm is still unchosen, and transport/certificate dependencies have not been inspected. RSA-specific exposure of the event as a whole cannot be excluded until that profile is frozen and inspected.** The future proposal's Ed25519 uses do not select the normative event checkpoint algorithm. The project is not automatically dead, but assessing only payment tokens would miss a potential authentication dependency. This report also did not verify the proposal's payment-library version assertions. ([Proposed blind-RSA payments](../specs/DESIGN.md), [event checkpoint format blockers](../specs/EVENT.md), [Semaphore circuit](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom))

**A cryptographically relevant quantum capability using Shor:** this attacks both integer factorization and discrete logarithms. A practical Shor-based RSA-2048 break on a fault-tolerant general-purpose platform would be strong evidence of a serious threat to 254/256-bit elliptic-curve systems, not grounds to dismiss ECC because it is “different from RSA.” Historical resource studies support that concern: Roetteler et al. (2017) compare P-256 with **RSA-3072**, finding ECC easier at comparable classical security levels; Häner et al. (2020) improve the P-256 logical-circuit estimates. Those comparisons are not a current apples-to-apples RSA-2048 versus BN254/Baby Jubjub physical-resource budget. No verified ratio or deadline for these exact targets is asserted here. Confidence in the broad engineering inference is moderate; the demonstrated machine's architecture, error correction and attack resources still matter. ([2017 resource study](https://arxiv.org/html/1706.06752v3), [2020 resource study](https://arxiv.org/html/2001.09580v1), [NIST migration perspective](https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=936706))

The consequences differ by layer. For BN254/Groth16, a discrete-log break threatens **membership-proof soundness and forgery**, not retrospective extraction of witnesses from correctly generated, randomized proofs. An exposed Baby Jubjub identity point `A = [s]Base8` provides a discrete-log target from which `s` could be recovered; a public commitment `C = H(Ax,Ay)` is a hash, not that exposed point. **Shor does not directly invert Poseidon**, recover `A` from `C`, or reconstruct the original phrase from the member list. Public nullifiers are separate hash-based objects too. That distinction does not rescue authorization if proofs themselves can be forged. ([Groth's perfect-ZK result](https://eprint.iacr.org/2016/260.pdf), [Semaphore identity and nullifier relation](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom))

The proposed Ed25519 signatures and X25519 encryption introduce different exposure. A capable discrete-log attacker threatens signatures on exposed keys; harvested X25519-based encrypted traffic with the necessary public key material is a retrospective confidentiality target, unlike the witness-hiding claim for old Groth16 transcripts. Thus a Shor-capable attack requires reassessment/replacement across the proposed cryptographic profile, not merely a payment-token swap, while keeping proof forgery, secret-scalar recovery and historical ciphertext decryption conceptually separate. ([NIST quantum migration perspective](https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=936706), [proposal's X25519/Ed25519 key schedule and encryption](../specs/DESIGN.md))

The operational consequence is to ask **which primitive, which keys and which capability were broken**, not whether a headline contains “2048.” Preserve cryptographic profile versions and migration options now. A later migration authenticated only by a signature whose security has already failed would not establish legitimate ownership; migration planning has to account for the failure scenario, rather than assuming an old-key handoff always works.

## 5. Ownership becomes concrete through frozen formats and adversarial acceptance tests

### Finish the event's compatibility contract before implementation

The credential profile is a persistent user-facing format. Freeze deployment ID, BIP-39 interpretation, salt/info bytes, exact dependency closure and canonical commitment encoding. Demand shared JS/Rust vectors that expose entropy, words/checksum, info bytes, HKDF output, scalar, public key and commitment. Include leading-zero entropy, printable ASCII deployment IDs requiring JSON escapes, bytes versus hex-text inputs, invalid checksums and fresh-device restoration. The event server need not derive secret identities in production; an independent utility is useful for validating the format. Preserve restoration of old profiles across upgrades rather than silently moving existing members to a new identity. ([Event identity and launch gates](../specs/EVENT.md), [identity implementation](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/identity/src/index.ts))

Then freeze tree/log/checkpoint formats. Golden roots should cover empty, singleton, two-, three- and five-leaf trees and power-of-two boundaries, reordered leaves and batch versus incremental construction. Fix canonical field parsing, duplicate handling, log domain separation, entry bytes, signature/checkpoint encoding and operator-key distribution. Test wrong deployment, altered counts/root, malformed integers, inconsistent cache, rollback and non-extending history. These are the tests that connect the abstract model to real hashes and bytes; none was executed by this research. ([Event public log requirements](../specs/EVENT.md), [LeanIMT implementation](https://unpkg.com/@zk-kit/lean-imt@2.2.4/src/lean-imt.ts), [model abstraction](../specs/MODEL.md))

Invitation/storage tests must exercise the adopted precedence and commit boundaries: same code with different commitments, same commitment with different codes, expired exact retries, cancellation against spending, redemption against sealing, replies lost before and after sealing, and process interruption around every durable transition. Repeated issuance operation IDs should recover the same minted batch instead of minting another one when printing/delivery is uncertain. Pin expiry and retry-retention deadlines. Test actual SQLite journal/synchronous settings and restart behavior; do not infer storage durability or disk-loss recovery from an atomic TLA+ step. ([Event invitation, sealing and launch rules](../specs/EVENT.md), [model assumptions and unmodeled issuance delivery](../specs/MODEL.md))

The model's intended obligations include single use, no double charge, conservation, atomic log transitions, retry precedence and verified confirmation. **Independent review found verification gaps; signoff is pending, and the current evidence belongs in `MODEL.md`.** A previous passing check count must not be treated as establishing expiry/cancellation defenses or closure of the review findings. Evaluate the strengthened assertions, adversarial cases and their recorded results at signoff. Separately, the model abstracts commitments, roots, hashes and authentication: even adequate finite checks do not prove that BLAKE/Poseidon implementations, canonical encodings, checkpoint signatures or storage durability refine those abstractions. ([Current model obligations and evidence](../specs/MODEL.md), [event review gate](../specs/EVENT.md))

### Treat Rust verification as a cryptographic adapter, not JSON plumbing

When proofs are adopted, the stock JavaScript proof is not an arkworks serialized proof. Its packed coordinates are:

```text
[A.x, A.y, B.x[1], B.x[0], B.y[1], B.y[0], C.x, C.y]
```

Here `A,B,C` name the Groth16 proof points, not the identity public key and commitment used earlier. Packing swaps each snarkjs Fq2 coordinate pair. Rust must undo that convention, construct correctly typed BN254 points, validate canonical coordinate bounds and curve/subgroup membership, and map the verification key fields correctly: `vk_alpha_1`, `vk_beta_2`, `vk_gamma_2`, `vk_delta_2`, `IC` correspond to arkworks' `alpha_g1`, `beta_g2`, `gamma_g2`, `delta_g2`, `gamma_abc_g1`. Avoid unchecked constructors and permissive modular reduction. Arkworks' verifier accepts typed points and scalar inputs, not Semaphore JSON. ([Proof packing](https://unpkg.com/@zk-kit/utils@1.3.0/src/proof-packing.ts), [Semaphore key selection](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts), [ark-groth16 v0.5.0 verifier](https://github.com/arkworks-rs/groth16/blob/v0.5.0/src/verifier.rs))

The acceptance evidence should start with stock JS-generated proofs for every leaf of an odd-sized tree at one fixed adopted depth, accepted by both JS and Rust. Negative cases must change each of root, nullifier, message and scope; change the key/depth or public-input order; swap G2 components; and submit noncanonical, out-of-range, malformed, infinite, off-curve or non-subgroup point encodings according to the adopted rejection profile. Rejection must not crash the server. Separately demonstrate the five-leaf default-depth leak and its removal under fixed depth. **JS/Rust interoperability remains untested here**, so the proposed use of `ark-groth16` is an implementation plan, not a demonstrated integration. ([Generator](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts), [packing](https://unpkg.com/@zk-kit/utils@1.3.0/src/proof-packing.ts), [proposed Rust integration](../specs/DESIGN.md))

Before enabling authorization, resolve artifact provenance and vulnerability history for the exact deployed profile. Rebuild the selected circuit, verify the appropriate setup/zkey chain, compare the exported verification key with deployed constants, authenticate WASM separately and pin the distribution manifest. The relevant replacement ceremony is the **2025 Binary Merkle Root Fix**, not merely the initial 2024 Semaphore V4 ceremony. Upstream review reports artifact verification, but Introducer has not reproduced it in this research; even a reproducibility recipe needs immutable source/build references. ([Replacement ceremony](https://ceremony.pse.dev/projects/Semaphore%20Binary%20Merkle%20Root%20Fix), [production-artifact integration](https://github.com/semaphore-protocol/semaphore/pull/1037), [artifact verification PR](https://github.com/privacy-ethereum/snark-artifacts/pull/148))

### Prove the transaction policy with failures, not only happy-path proofs

The future authorization test suite must distinguish cryptographic validity from eligibility and effects. Exercise regenerated proofs yielding the same nullifier, identical retries, changed-message conflicts and simultaneous competing submissions. Test alternative numeric spellings of the same nullifier: noncanonical inputs must be rejected under the adopted format, never create another database spend. Attempt cross-deployment/action/period/slot reuse, unauthorized slots and attacker-created roots; a supplied path's reported root must not bypass verification or root authorization. Switch roots while verification runs; commit exactly at grace expiry; remove a member while its old root remains accepted; cross a period boundary; purge state and attempt to revive the old scope. A crash should leave neither spend nor effect, or both plus a retrievable result. Those tests establish the application behavior that no Groth16 verifier can provide. ([Circuit's deterministic nullifier](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom), [stateless verification](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/verify-proof.ts), [proposal authorization rules](../specs/DESIGN.md))

Resolve the actual policy values before those tests become assertions: quota classes and limits, period computation, fixed depth/capacity migration, accepted-root lineage and grace, retry-result retention, spend cleanup, read replay semantics and response-key binding. These are current proposal decisions, not missing features promised by event enrollment. The event's no-reset/no-targeted-expulsion stance also means credential compromise has no adopted operator recovery path; adding one changes the trust model rather than merely adding a support screen. ([Event scope and recovery](../specs/EVENT.md), [proposal authorization and open decisions](../specs/DESIGN.md))

Finally, benchmark the shipped profile on actual supported phones and browsers. Separate cold artifact transfer, cached proving, peak memory, worker/main-thread effects, server verification and end-to-end transaction latency. Record environments and distributions rather than transferring a desktop median to mobile. Test pre-cached/offline artifact behavior, tampered artifact rejection and the absence of unintended third-party fetches. Official upstream benchmarks identify their platform and depth; they do not establish Introducer's fixed-depth-16 phone performance or Rust throughput. No runtime or memory estimate is claimed in this report. ([Upstream benchmark context](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/apps/docs/versioned_docs/version-V4/benchmarks.md), [default artifact resolution](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/proof/src/generate-proof.ts))

## Conclusion

The durable ownership abstraction is **a private capability anchored in public history, with deliberately scoped linkability and application-owned effects**. That lets you diagnose failures by layer: wrong restored commitment means a credential-format problem; wrong root means ordering/history/authentication; proof rejection means witness/artifact/encoding compatibility; duplicate effects mean transaction policy; identity leakage can arise from root selection or metadata even when the proof is mathematically correct. Keeping those distinctions visible makes both implementation and incident response tractable.

The most consequential early commitment is the credential and checkpoint format that people will depend on after losing their devices. Freeze and test that now, after the model review; keep the later proof profile separately versioned and independently reviewable. This preserves a narrow, understandable event launch while leaving room to replace a circuit, verifier or payment primitive without pretending that every cryptographic change has the same impact on membership, recovery or privacy.
