# Targeted security-review corrections

2026-11-29. Final targeted round for the ownership-guide reviewer. No report, specification or application changes. “Verified” below means supported by the cited paper/source, not independently reproduced cryptanalysis or ceremony validation.

## 1. Both setup phases need their own honest contribution

**Verified — high confidence.** Bowe–Gabizon–Miers explicitly require “at least one of the participants in each phase” to follow the protocol honestly and not collude; they explicitly permit different participants in different phases. For the operational secure-erasure claim, require at least one properly generated, secret, subsequently erased contribution in **phase one and in each relevant circuit-specific phase two**, together with transcript verification and the protocol's beacon/cryptographic assumptions. An honest phase-two participant is not a replacement for trustworthy phase-one parameters. [Original paper, introduction and §7](https://eprint.iacr.org/2017/1050.pdf); [PSE team's explanation of secret destruction](https://paragraph.com/@privacy-scaling-explorations/retrospective-trusted-setups-and-p0tion-project).

**Verified — high confidence.** These are separate checks:

```text
snarkjs powersoftau verify phase1.ptau
snarkjs zkey verify reviewed.r1cs phase1.ptau final.zkey
```

The first checks the phase-one contribution transcript. The second checks phase-two contributions and correspondence with the supplied circuit/phase-one material. The upstream guide explicitly prescribes both. Do not describe `zkey verify` alone as having independently validated the entire phase-one ceremony. `powersoftau prepare phase2` is a preparation step, not the circuit-specific contribution ceremony. [Version-pinned snarkjs v0.7.5 guide, §§5–8 and 15–22](https://github.com/iden3/snarkjs/blob/v0.7.5/README.md); [zkey verification entry point](https://github.com/iden3/snarkjs/blob/v0.7.5/src/zkey_verify_fromr1cs.js).

**Limit:** neither command proves entropy quality, secret erasure, reviewed-source provenance, or application correctness. A public beacon rerandomizes parameters but does not replace an unknown secret contribution: Bowe–Gabizon–Miers explicitly explain why using the public beacon alone to select the secret would be insufficient. [Original paper §2](https://eprint.iacr.org/2017/1050.pdf).

## 2. BN254 soundness failure is not retrospective proof decryption

**Verified — high confidence at the mathematical construction level.** Groth's Theorem 2 states perfect zero knowledge; knowledge soundness is proved against polynomially bounded generic bilinear-group adversaries. The proof's randomizers make A and B uniformly distributed, and C is determined by the verification equation. The simulation depends on the public statement and setup trapdoor, not on the witness. Importantly, the paper's perfect-ZK definition even gives the distinguisher the setup trapdoor. [Groth 2016, §2.2 and §§3.1–3.2, Theorems 1–2](https://eprint.iacr.org/2016/260.pdf).

**Recommended wording:**

> With correctly generated parameters and correctly randomized proofs, Groth16's proof transcript is perfectly zero knowledge: it adds no witness information beyond the public statement. Breaking the BN254 discrete-log assumptions threatens proof soundness and permits forgery; it does not by itself reveal the private witnesses used in old correctly generated proofs.

This is stronger and more precise than merely saying a curve break “might threaten privacy.” Perfect ZK is information-theoretic equality of distributions in the specified model; solving discrete logs of the proof points does not undo the independent proof randomization. **Do not extrapolate this into information-theoretic anonymity of the whole application.** Public commitments/nullifiers, ciphertexts, exposed identity public keys, metadata, and compromised devices have separate assumptions. [Groth definitions/construction](https://eprint.iacr.org/2016/260.pdf); [Semaphore public outputs and nullifier construction](https://github.com/semaphore-protocol/semaphore/blob/v4.14.0/packages/circuits/src/semaphore.circom).

**CRS/toxic-waste nuance:** knowledge of a correctly generated setup's trapdoor enables simulation/forgery; it is not a universal witness-extraction key. Arbitrarily malformed/adversarial parameters, broken prover randomness, modified proving code and side channels are outside the quoted honest-setup/honest-prover guarantee. “A verified CRS” is operationally ambiguous: successful algebraic transcript checks do not certify every setup and implementation condition. [Groth setup, simulator and ZK definition](https://eprint.iacr.org/2016/260.pdf).

**Unknown:** no implementation-level proof that Semaphore/snarkjs realizes the ideal randomized construction without side channels was established here. No specific malformed-CRS witness-extraction attack is asserted.

## 3. Classical BN254 security after exTNFS

**Verified — high confidence that this is the cited estimate; moderate confidence as an exact real-world work factor.** The current retrieved CFRG document, **draft-irtf-cfrg-pairing-friendly-curves-16, dated 16 November 2026**, says BN254 is estimated at **approximately 100 bits** following exTNFS (§1.3, §3.2 and security considerations), citing Barbulescu–Duquesne, *Updating Key Size Estimations for Pairings* (Journal of Cryptology, 2018). It evaluates both source-group ECDLP and target-field FFDLP; pairing security is not simply half the curve's field-bit length. [Current draft](https://www.ietf.org/archive/id/draft-irtf-cfrg-pairing-friendly-curves-16.txt); [underlying cited research](https://doi.org/10.1007/s00145-018-9280-5).

**Recommended wording:** “BN254 should not be described as providing 128-bit classical security. The current CFRG pairing-curves draft summarizes post-exTNFS estimates as approximately 100 bits; these are attack-cost estimates under the cited models, not a measured break or a precise lifetime forecast.”

**Limits/unknown:** this is an informational **Internet-Draft/work in progress**, not a finalized standard. The draft says its literature review does not cover work after August 2026. This round did not independently rerun a parameter-specific NFS estimator, validate its hardware/memory/precomputation cost model, or establish a defensible **100–110-bit interval** for Ethereum's exact BN254 parameters. Prefer the attributed “approximately 100” over inventing a range or lower bound. Do not apply the pairing-target-field estimate automatically to the distinct Baby Jubjub identity group. [Draft §§3–5 and curve naming discussion](https://www.ietf.org/archive/id/draft-irtf-cfrg-pairing-friendly-curves-16.txt).

## 4. Quantum RSA break: ECC concern is substantial, not merely theoretical

**Verified — high confidence.** Roetteler, Naehrig, Svore and Lauter (2017) estimate **2,330 logical qubits and about 1.26 × 10^11 Toffoli gates for P-256**, and compare this with **RSA-3072**, not RSA-2048: 6,146 qubits and 1.86 × 10^13 Toffoli gates in their referenced/interpolated factoring model. Their conclusion is that ECC is an easier quantum target at comparable classical security levels. [Original 2017 paper, introduction/results](https://arxiv.org/html/1706.06752v3).

**Verified — high confidence.** Häner, Jaques, Naehrig, Roetteler and Soeken (2020) improve the P-256 logical-circuit estimates: their low-width option uses **2,124 logical qubits**; other options trade width against T-count/depth. They explicitly distinguish logical resource estimates from physical qubits, error correction, architecture and elapsed time. Their introduction also compares against **RSA-3072**. [Original 2020 paper, §§1, 3 and 6/Table 1](https://arxiv.org/html/2001.09580v1).

**Recommended inference — moderate confidence:** a genuine practical Shor-based RSA-2048 break on a fault-tolerant general-purpose quantum platform would be strong evidence of a serious threat to 254/256-bit elliptic-curve systems; saying “RSA and ECC are different, so ECC is unaffected” would be misleading. These papers support that concern, but do **not** establish that any particular RSA-2048 demonstration immediately breaks every target curve on the same hardware and runtime budget.

**Unknown/omit:** no apples-to-apples current RSA-2048 versus BN254/Baby Jubjub physical-resource ratio or deadline was verified. The historical numbers above are sufficient to verify the named papers, not to claim current best estimates. Do not compare Toffoli counts directly with T-gate counts or logical qubits with physical qubits. A classical RSA-specific factoring advance remains a different scenario from demonstrated Shor capability.

## 5. Event checkpoint signing algorithm is still unchosen

**Verified — high confidence.** EVENT assumes checkpoint signature unforgeability and requires operator-signed checkpoints, but does not name the signing algorithm. Its format/key-distribution freeze remains outstanding. [Local EVENT, lines 15–20 and 152–164](../../specs/EVENT.md).

**Required correction:** “The event's Semaphore identity derivation is not RSA-based, and blind-RSA payment tokens are outside the event scope. However, the event checkpoint signature algorithm is not yet chosen, and transport/certificate dependencies have not been inspected. RSA-specific exposure of the event as a whole therefore cannot yet be excluded.”

**Unknown:** the eventual checkpoint algorithm, RSA key sizes if any, and actual TLS/certificate configuration. Do not silently substitute DESIGN's future Ed25519 usage for a normative event checkpoint selection. [EVENT](../../specs/EVENT.md); [non-normative DESIGN](../../specs/DESIGN.md).
