# Issuer-certified category predicate — minimal Arkworks PoC

Small standalone experiments with issuer-certified attributes; no service or
application integration. These do not select a production anonymous-credential
or identity-escrow construction.

- `just predicates`: the original two-record category-membership circuit below.
- `just demo`: [end-to-end hiring demo](demo/README.md) with editable attributes,
  a typed industry/experience query, keys, signatures and resume encryption.
- `just demo-no-match`: an applicant declining an unsatisfied query.
- `just demo-no-consent`: a matching applicant declining the reciprocal disclosure.

## Run

From the repository root, inside `nix develop`:

```sh
just demo
just test-predicates
```

Without entering the shell: `nix develop -c just demo`.

The demo reports constraint count, setup/proving/verification times and proof size.
Use release mode: SHA-256 circuits are expensive. Setup and issuance are freshly
generated in memory on every run. The category-only experiment writes no artifacts;
the end-to-end demo temporarily persists opaque release packages and signed consent
in SQLite, as described in its README.

## Original category-only experiment (`just predicates`)

### Statement

> I know a salted category record in this issuer-signed batch, and its category
> equals one of the two public allowed categories.

- **Public:** Issuer-signed batch root, requested allowed categories, Groth16 proof.
- **Private:** category, 32-byte salt, sibling commitment and position.
- **Verifier configuration:** expected issuer public key and circuit verifying key.

The issuer signs a common root rather than each participant presenting a distinct
signed commitment. A per-participant public commitment would be a stable
identifier. A shared root still reveals **batch membership**; a batch of two is
only a tiny functional fixture, not a useful anonymity guarantee.

## Construction

1. `leaf = SHA256(leaf-domain || category-byte || random-salt)`.
2. `root = SHA256(node-domain || left-leaf || right-leaf)`.
3. Issuer signs `signature-domain || root` with Ed25519.
4. Holder uses Arkworks Groth16 over BLS12-381 to prove root membership and the
   allowed-category predicate together.
5. Verifier checks the issuer signature outside the circuit, then verifies the
   Groth16 proof against **that exact root and its own requested allowed set**.

The signature and circuit are bound through the root public input. This avoids
writing a custom private signature-verification gadget. It is a signed batch
membership experiment, not a demonstration of a hidden signature on a credential.

The two-leaf tree is intentionally fixed, with domain-separated standard hashes.
There is no general tree service, parameter framework, custom hash configuration,
or proof server. Verification receives no witness.

## What is checked

- Both leaf positions satisfy the circuit.
- A certified category outside the allowed set fails.
- Replacing the category with a different allowed value fails membership.
- Wrong salt, sibling or leaf position fails membership.
- A real proof verifies with the expected issuer, root and predicate.
- Changed predicates, substituted signed roots, wrong issuers and forged root
  attestations fail verification.

Negative witness checks inspect constraint satisfaction rather than asking a
prover to produce invalid proofs. The integration test also generates and verifies
a real Groth16 proof.

## Deliberately unresolved

- Production setup: Groth16 requires circuit-specific trusted setup. Fresh local
  setup here is for the demo only; there is no ceremony or deployment key policy.
- Credential expiry/revocation, holder binding, replay/session binding, accounting.
- Arbitrary predicates, larger batches, issuance privacy and root publication.
- Identity encryption, conditional release, and fair exchange.
- Network anonymity, browser performance, memory erasure and operational
  non-retention. In-memory code alone does not establish those guarantees.

Root and allowed-set changes are bound by the proof; freshness is not. A proof can
be replayed for the same public inputs. Allowed sets can themselves reveal a
category by elimination. No privacy property is claimed against the issuer that
observed attributes during issuance.

Arkworks 0.5 is an experimental dependency choice, pinned by `Cargo.lock`, not a
security endorsement. Tests use deterministic seeds; the demo uses OS randomness.
