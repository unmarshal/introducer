# End-to-end CLI hiring demo

From the repository root:

```sh
just demo
just demo-no-consent
just demo-no-match
```

Without entering a shell: `nix develop -c just demo`.

## Editable inputs

| File | Audience before acceptance |
|---|---|
| `attributes.json` | Applicant and simulated issuer |
| `policy.json` | Public company query |
| `resume.txt` | Applicant; company receives only ciphertext |
| `position.json` | Applicant reviews this anonymous job description |
| `company.json` | Simulated issuer; applicant receives only ciphertext |

Change these files and rerun. Alternatively:

```sh
just demo attributes.json policy.json resume.txt position.json company.json
```

The fixed Rust hiring predicate in `src/hiring.rs` is:

```text
industry ∈ allowed_industries
AND experience_months >= minimum_experience_months
```

Industries are `software`, `healthcare`, and `manufacturing`; months are unsigned
16-bit integers measuring experience in the stated industry. The allowed set has
two slots; repeat a value for a singleton. Unknown JSON fields are rejected.

`src/opportunity.rs` separates the anonymous position from company identity.
The position contains role, responsibilities, coarse industry, working arrangement
and annual base compensation with explicit currency. There is no company-name or
domain field. Free text can still identify the employer; schema validation is not
an anonymity guarantee.

## Walkthrough

1. Generate issuer signing keys, fresh applicant/company signing aliases and separate
   recipient encryption keypairs.
2. The simulated issuer loads synthetic attributes and company identity instead of
   conducting real vetting or HTTPS domain verification.
3. Applicant encrypts the resume under a fresh ChaCha20-Poly1305 key. The key is
   HPKE-wrapped to the company. The trusted issuer constructs the equivalent
   encrypted identity package for the applicant and attests its binding.
4. Each recipient gets the counterparty's ciphertext, nonce and wrapped-key
   commitment. The coordinator holds both wrapped keys. Neither recipient can decrypt
   yet, even with its own private key.
5. Company signs authorization for reciprocal disclosure of these exact packages
   and this exact opportunity. Applicant submission is signed but is not acceptance.
6. Applicant reviews the anonymous position and proves the public hiring query.
   Company verifies the applicant signature, issuer credential root and ZK proof.
7. Applicant signs acceptance bound to both packages and the canonical position/query
   digest. The coordinator commits one consent record authorizing **both** immutable
   prepared packages in a local SQLite transaction.
8. Coordinator makes the applicant resume key available first. Company decrypts it.
9. Demo drops the company's private keys and reopens the coordinator store,
   simulating company disconnection and coordinator restart between releases.
10. Applicant retrieves the already-authorized reciprocal key and decrypts the
    Issuer-attested company name and domain. No further company message is needed.

`just demo-no-consent` still produces and verifies a valid predicate proof but
declines acceptance, leaving both keys withheld. `just demo-no-match` submits no
proof or consent and releases neither identity.

## Binding and release semantics

Each package binding covers its sender alias, recipient encryption key, nonce,
ciphertext and wrapped-key commitment. The exchange ID binds both package bindings
and the complete opportunity digest. Company authorization and applicant acceptance
use distinct signature domains. The issuer separately attests the company package.

The opportunity digest includes the structured position and predicate query.
JSON whitespace and object-key order are canonicalized by typed serialization;
actual field contents are preserved. Changed terms, packages, recipients or
queries cannot reuse the same exchange authorization.

The resume predicate proof binds its certified attributes to its encrypted
application. It does not prove that prose in the resume is true, and it does not
authorize disclosure.

The local store contains only opaque exchange/offer digests, the applicant alias,
two recipient-encrypted key packages, signed authorizations and a release marker.
It contains no plaintext identities, resumes, private recipient keys or resume keys.
SQLite uses `synchronous=FULL`, `fullfsync=ON` and a rollback journal.

Company identity release is unavailable before the resume-availability marker.
That marker is persisted before returning the first key; retry after interruption
returns the same material. Availability is not a recipient acknowledgment or proof
that the resume was read. The coordinator can execute both release steps itself;
it does not wait for company cooperation.

## Experimental boundary

- All roles run in one process. Fixtures and the typed position are demonstrations,
  not real vetting, identity validation, or anonymous transport.
- The issuer constructs and signs the company package while it transiently knows
  the identity. It is trusted to do that correctly. No new ZK identity circuit is
  introduced.
- The applicant's privately constructed resume-key package has a signed commitment,
  but its correctness is **not proven**. A malicious applicant could deposit a
  consistently committed unusable package. Full fair exchange against such a
  participant remains unestablished.
- A coordinator-store compromise plus a recipient private key bypasses the release gate.
  The gate assumes the trusted coordinator keeps unreleased packages private.
- There are no expiry/revocation checks, disclosure budgets, posting deadlines,
  or integrated TLA+ refinement checks in this gate.
- Groth16 parameters and role keys are fresh in memory on every invocation.
  This is not a persistent multi-command client or production setup ceremony.
- A private temporary directory under `runs/` holds the coordinator database and
  is removed on normal exit. An interrupted run may leave it. Reopening the store
  tests local recovery, not arbitrary power-loss or filesystem failure.

## Tests

`just test-predicates` checks proof/ciphertext binding, threshold boundaries,
wrong recipients, swapped key packages, and signature rejection. Reciprocal-gate
tests check:

- Both keys are withheld before acceptance.
- Invalid company authorization or issuer attestation prevents preparation.
- Changed opportunities and misbound applicant consent are rejected.
- Company identity cannot be released first.
- Both obligations survive reopening before and between releases.
- Reciprocal release needs no new company authorization.
- Releases are idempotent and replay cannot overwrite prepared packages.
