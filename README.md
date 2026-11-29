# Introducer

**The simplest system that provides the stated privacy and exchange guarantees.**
Simplicity is a design requirement: every mechanism must justify its complexity
against a named guarantee or demonstrated operational need.

A privacy-preserving hiring network coordinated by a trusted introducer.
Current work is limited to executable protocol models and minimal standalone
proofs of concept, not a deployed service.

Designed for a small community on one machine, with simple operation and
maintenance. Intended for eventual open-source use by independent operators of
anonymous matchmaking sites. Recovery covers process crashes and reboots with
intact durable storage.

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
