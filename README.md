# Introducer

**Find a relevant opportunity before revealing who you are.**

Introducer explores hiring within a vetted community without building a
searchable directory of its applicants and employers. Participants establish
whether there is a potential match while remaining anonymous to one another,
then authorize a pair-specific exchange of identities.

**Status:** executable TLA+ protocol models and a Rust command-line proof of
concept. There is no deployed service, and the full design is not implemented.

## The problem

Hiring usually starts with identification: a named employer posts a job, an
applicant sends an identifying resume, and a platform accumulates both. For a
community whose members do not want their participation exposed, that creates a
problem before anyone has established whether the opportunity is relevant.

Simply hiding names is not enough. Applicants need useful information about the
position. Employers need credible evidence that applicants meet their criteria.
Neither side should have to trust an anonymous stranger's claims, and access to
the network should not grant access to everyone's identity.

Disclosure itself needs a rule, too: once the company can obtain an applicant's
resume, it must not be able to withhold its own identity by walking away.

## The proposed exchange

1. **Get vetted.** A trusted operator—**The Party**—verifies participants and
   certifies relevant attributes. It may see identities during verification but
   must not retain them on disk.
2. **Explore anonymously.** An applicant reviews a position's role,
   responsibilities, compensation, working arrangements and coarse industry.
   The company name and domain remain hidden.
3. **Establish a match.** The applicant proves that certified attributes satisfy
   the company's query without disclosing the underlying values. For example:
   experience in an allowed industry and at least three years in that industry.
4. **Choose disclosure.** The company preauthorizes reciprocal disclosure.
   The applicant then accepts the exact position and exchange. A successful
   predicate proof alone is not consent.
5. **Exchange identities.** The Party durably commits both releases before
   making the applicant's resume available to the company. The applicant then
   obtains the company identity without another company approval—even if the
   company disconnects.

Participants retain their private keys. The coordinator holds recipient-encrypted
release packages, not the private keys needed to open them.

## What privacy means here

The goal is **no bulk identity discovery**: every identity disclosure requires a
separately authorized exchange with that participant. The board should not become
a recoverable plaintext directory of the community.

This does not stop someone from retaining identities learned through legitimate
exchanges. Nor does it prevent identifying clues in a job description, compromised
participant devices, or traffic analysis. Anonymity is broader than encrypting
names.

The Party is explicitly trusted to vet honestly and enforce release rules.
Introducer is not trustless: a company that obtains its withheld key package can
decrypt it. Keeping those packages private until authorization is part of the
coordinator's responsibility.

## What works today

The CLI demo combines Party-signed attribute batches, Arkworks zero-knowledge
predicate proofs, encrypted resumes and company identities, and a SQLite-backed
reciprocal release gate. It exercises matching, refusal of consent, and recovery
between the two releases.

Vetting uses synthetic fixtures, and all roles run in one process. The Party
constructs the company identity package; correctness of the applicant's privately
constructed resume-key package is still assumed, not proven. A malicious applicant
could submit unusable release material. Production credential issuance, revocation,
disclosure budgets, anonymous transport and persistent clients remain future work.

The TLA+ models check coordination and recovery properties under their stated
assumptions; they do not establish correctness of the cryptography or prove that
the Rust implementation refines the models.

## Design constraints

Build the simplest system that provides the stated guarantees: one trusted
operator, one machine, a small community, and straightforward maintenance.
Recovery covers process crashes and reboots with intact durable storage, not disk
loss or lost participant keys.

The eventual aim is for independent operators to run Introducer for their own
communities. Hiring is the first application; a general-purpose matchmaking
framework is not a prerequisite.

## Design and implementation

- [`specs/SPEC.md`](specs/SPEC.md): design, threat model, decisions and open questions.
- [`specs/Hiring.tla`](specs/Hiring.tla): coordination state machine.
- [`specs/Hiring.cfg`](specs/Hiring.cfg): base finite model and checked properties.
- [`specs/Recovery.tla`](specs/Recovery.tla): local durable commitment, crashes,
  restarts and idempotent release retries.
- [`specs/Recovery.cfg`](specs/Recovery.cfg): recovery safety and liveness checks.
- [`specs/MODEL.md`](specs/MODEL.md): model scope, assumptions and verification limits.
- [`poc/predicates/`](poc/predicates/): standalone Arkworks predicate experiments.
- [`poc/predicates/demo/`](poc/predicates/demo/README.md): end-to-end CLI demo
  with editable attributes, hiring queries and an encrypted resume.

## Development

```sh
direnv allow
just
just demo
```

Or, without direnv:

```sh
nix develop -c just demo
```

| Command | Purpose |
|---|---|
| `just` | List experiments and checks |
| `just demo` | Review anonymous job, prove predicates, consent and reveal both sides |
| `just demo-no-match` | Exercise an unsatisfied hiring query |
| `just demo-no-consent` | Match the query but keep both disclosures locked |
| `just predicates` | Run the Arkworks predicate demo, with timings and proof size |
| `just test-predicates` | Test the predicate proof and rejection cases |
| `just models` | Run all TLA+ checks |
| `just lint` | Check formatting and lints |
| `just check` | Run all checks |

The first Rust run compiles dependencies and generates demo proving parameters.
No service, account, or external prover is needed.

Edit the fixtures under `poc/predicates/demo/`: `attributes.json`, `policy.json`,
`resume.txt`, `position.json` (anonymous job) and `company.json` (sealed identity).
The demo simulates all roles in one process with fresh in-memory keys and a
temporary local SQLite gate. It commits both releases and demonstrates the
applicant obtaining the company identity after the company disconnects.

`./run.sh` also enters the flake automatically when TLC is unavailable.
All model checks go through this runner; timestamped snapshots, logs and
counterexamples are written to `runs/` (ignored by Git).

The suite checks the base protocol in three small configurations, recovery safety
under arbitrary crashes, and recovery liveness under eventual continuous uptime.
Eight expected counterexamples demonstrate important reachable situations.
An expected counterexample is a passing reachability check, not a protocol failure.

`TLC_WORKERS` (default `1`) and `TLC_HEAP` (default `2g`) configure the runner.
