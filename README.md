# Introducer

**Find a relevant opportunity before revealing who you are.**

Introducer is a private discovery and introductions platform for referral-based
communities. Members explore opportunities without publishing identifying
profiles, then authorize pair-specific exchanges of contact information.
Each deployment is an independent network; there is no pooled global directory.

**Status:** a browser key-generation/recovery prototype, executable TLA+ protocol models and
a Rust command-line proof of concept. There is no deployed service, and the full
design is not implemented.

## The problem

Finding candidates, collaborators or expertise often starts with a public profile
or identifying outreach. That exposes participation before either side knows
whether a connection would be useful.

Referrals establish admission to a community. They do not certify qualifications
or make every claim true. Members need enough information to judge a potential
connection without granting the network access to everyone's identity.

Disclosure itself needs a rule: after both participants commit to exchange contact
packages, neither can obtain the other's package and withhold their own.

## The proposed exchange

1. **Join by referral.** A valid invitation authorizes membership, including for
   paying requesters. Client-generated keys control the account.
2. **Discover opportunities.** Paid requests reach broad categories that members
   privately opt into. Requesters receive no subscriber lists or exact counts.
3. **Respond voluntarily.** Interested members reply privately under fresh aliases.
   Requesters may identify themselves upfront; doing so never authorizes the
   respondent's disclosure.
4. **Choose disclosure.** Both participants authorize an exchange of their chosen
   contact packages. Names and legal identities are optional; claims are self-asserted.
5. **Exchange contact information.** The coordinator durably commits both release
   obligations before either package becomes available. Subsequent disconnection
   cannot retract a committed obligation.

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

The operator is explicitly trusted to enforce admission and release rules.
Introducer is not trustless: a recipient that obtains its withheld key package can
decrypt it. Keeping those packages private until authorization is part of the
coordinator's responsibility.

## What works today

The browser prototype generates deployment-scoped keys, confirms a 12-word
recovery phrase and restores the same fingerprint from an encrypted backup file.
It supports numbered phrase copying and a manual-copy fallback. Server backup,
invitation redemption and credential issuance are not implemented yet.

The historical hiring CLI demo combines issuer-signed attribute batches, Arkworks zero-knowledge
predicate proofs, encrypted resumes and company identities, and a SQLite-backed
reciprocal release gate. It exercises matching, refusal of consent, and recovery
between the two releases.

Vetting uses synthetic fixtures, and all roles run in one process. The issuer
constructs the company identity package; correctness of the applicant's privately
constructed resume-key package is still assumed, not proven. A malicious applicant
could submit unusable release material. Production credential issuance, revocation,
disclosure budgets, anonymous transport and persistent clients remain future work.

The current TLA+ models cover enrollment, protected backups, authorization and
general introductions. Certified hiring claims are not part of the initial
product; stock Semaphore is a candidate, not yet an integrated membership layer.
The models check coordination and recovery properties under their stated
assumptions; they do not establish correctness of the cryptography or prove that
the Rust implementation refines the models.

## Design constraints

Build the simplest system that provides the stated guarantees: one trusted
operator, a single-system matchmaking coordinator, a small community, and
straightforward maintenance. Public web infrastructure may be distributed;
credential issuance is isolated from public-facing hosts.
Recovery covers process crashes and reboots with intact durable storage, not disk
loss or lost participant keys.

The aim is for independent operators to run Introducer for their own communities.
Discovery customers pay within a specific network, and must also be referred
members. Pricing and billing mechanics remain open. Hiring is one use case, not
the protocol's domain model; a configurable workflow framework is not a prerequisite.

## Design and implementation

This is a Rust-first monorepo: the root `Cargo.toml` defines the Cargo workspace
and `Cargo.lock` pins its Rust dependencies. The frontend has its own npm manifest
and lockfile under `apps/web/`. The immediate milestone is browser-based, referral-only
membership enrollment; the hiring experiments remain independently runnable.

| Directory | Purpose |
|---|---|
| [`apps/web/`](apps/web/) | Preact + TypeScript + Vite enrollment UI |
| [`experiments/predicates/`](experiments/predicates/) | Standalone Rust/Arkworks hiring and disclosure experiments |
| [`specs/`](specs/) | Enrollment plan, topology, hiring design and TLA+ models |

The private Rust issuer will live in `apps/issuer/`; shared identity protocol code
will live in `crates/identity/` when implemented. Those services are not scaffolded
yet. See [`specs/ENROLLMENT.md`](specs/ENROLLMENT.md) for the next milestone and
[`specs/TOPOLOGY.md`](specs/TOPOLOGY.md) for the deployment boundaries.

- [`specs/SPEC.md`](specs/SPEC.md): design, threat model, decisions and open questions.
- [`specs/Enrollment.tla`](specs/Enrollment.tla): admission, rotation and pinned backup recovery.
- [`specs/Vault.tla`](specs/Vault.tla): concurrent vault updates and revision checks.
- [`specs/Authorization.tla`](specs/Authorization.tla): deployment/key/purpose binding and replay.
- [`specs/Introductions.tla`](specs/Introductions.tla): discovery and reciprocal contact release.
- [`specs/HIRING_MODELS.md`](specs/HIRING_MODELS.md): historical hiring/recovery models.
- [`specs/MODEL.md`](specs/MODEL.md): model scope, assumptions and verification limits.
- [`experiments/predicates/`](experiments/predicates/): standalone Arkworks predicate experiments.
- [`experiments/predicates/demo/`](experiments/predicates/demo/README.md): end-to-end CLI demo
  with editable attributes, hiring queries and an encrypted resume.

## Development

### Browser frontend

With Node.js 22.12+ (provided by the Nix shell):

```sh
just install
just web
```

Open the local address printed by Vite. `just check-web` type-checks the app and
tests the vault and produces static files in `apps/web/dist/`. Without `just`, use
`npm --prefix apps/web ci` and `npm --prefix apps/web run dev`. The prototype
generates keys locally and restores them using a recovery phrase and downloaded
encrypted backup; it does not issue memberships yet. See
[`specs/IDENTITY_VAULT.md`](specs/IDENTITY_VAULT.md) for the exact scope.

### Rust experiments and protocol models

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
| `just install` | Install locked frontend dependencies |
| `just web` | Start the Preact frontend |
| `just check-web` | Type-check and build the frontend |
| `just install-browser` | Install Chromium for browser tests |
| `just test-web-browser` | Exercise creation, backup and fresh-context restoration |
| `just demo` | Review anonymous job, prove predicates, consent and reveal both sides |
| `just demo-no-match` | Exercise an unsatisfied hiring query |
| `just demo-no-consent` | Match the query but keep both disclosures locked |
| `just predicates` | Run the Arkworks predicate demo, with timings and proof size |
| `just test-predicates` | Test the predicate proof and rejection cases |
| `just models` | Run current TLA+ checks |
| `just models-legacy` | Run historical hiring TLA+ checks |
| `just lint` | Check formatting and lints |
| `just check` | Run lint, Rust tests, current models and frontend checks |

The first Rust run compiles dependencies and generates demo proving parameters.
No service, account, or external prover is needed.

Edit the fixtures under `experiments/predicates/demo/`: `attributes.json`, `policy.json`,
`resume.txt`, `position.json` (anonymous job) and `company.json` (sealed identity).
The demo simulates all roles in one process with fresh in-memory keys and a
temporary local SQLite gate. It commits both releases and demonstrates the
applicant obtaining the company identity after the company disconnects.

`./run.sh` also enters the flake automatically when TLC is unavailable.
All model checks go through this runner; timestamped snapshots, logs and
counterexamples are written to `runs/` (ignored by Git).

The current suite checks safety under arbitrary crashes and conditional liveness
under eventual continuous uptime. Expected counterexamples establish reachability;
mutation checks verify that removing authorization, consent, revision or
single-use checks breaks the corresponding safety invariant.

The rebuilt suite passed **24/24 checks**: ten positive configurations, nine
reachability checks and five mutation checks. See [`specs/MODEL.md`](specs/MODEL.md)
for evidence, finite bounds and explicit limits. Cryptographic soundness and
anonymity are assumptions, not established by these checks.

`TLC_WORKERS` (default `1`) and `TLC_HEAP` (default `2g`) configure the runner.
