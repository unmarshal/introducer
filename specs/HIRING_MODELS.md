# Executable model

Historical hiring models. Run with `./run.sh legacy`. Current model documentation
is in [`MODEL.md`](MODEL.md).

`Hiring.tla` implements the coordination layer of `HIRING_DESIGN.md`, using its proposed
defaults. `Recovery.tla` extends it with single-machine crash/restart behavior.
Run these historical checks from the repository root with `./run.sh legacy`.
The pinned Nix development shell provides
TLC, Java, and Python. Results are saved in `runs/`.

## State and abstraction

- Actor constants are opaque accounting principals, not plaintext identities.
- Handshake IDs are tuples `(applicant, company, attempt)` visible to the model,
  not wire encodings. Their tuple structure is not a proposed public alias format.
- A handshake ID is single-use. Multiple attempts exercise alias-independent caps.
- `consent[h]` records authorizations; company consent occurs at interest.
- `prepared` abstracts successfully verified, recipient-bound identity packages
  available despite sender withdrawal. Invalid proofs cannot enter this set.
- Membership in `committed` is the atomic creation of BOTH disclosure entitlements.
- `released[h]` contains recipients who can retrieve the opposite identity.
- `learned[h]` contains recipients who have actually retrieved it.
- Retrieval is optional and has no fairness assumption.
- `spent` is a per-principal budget counter. Commit charges both principals.
- Contacts are abstract pair-scoped single-use capabilities, not phone numbers.
- Expiry is automatic via `now < expires[x]`; renewal cannot undo revocation.
- Close is an abort before commitment and cleanup after commitment. It does not
  delete consent, charges, entitlements, release availability, or knowledge.

## Bounded time and accounting

This first model covers **one accounting epoch** with a bounded number of attempts.
The clock reaches `MaxTime`, after which enrollment and new handshakes stop.
All handshake deadlines are clamped to that horizon. Credentials can be renewed
within the horizon, without resetting counters.

Weak fairness advances time, closes eligible handshakes, and executes both release
steps. It does not force participant cooperation. With the finite horizon,
eventual cleanup is checked; this is not a proof of bounded latency in a perpetually
running deployment. Multi-epoch transitions and clock rollback resistance are
future model work. The recovery extension keeps the same bounded clock.

Release remains enabled even after revocation, expiry, or operational closure.
The model preserves availability indefinitely. It does not model deletion policy,
storage loss, or key recovery.

## Single-machine recovery extension

`Recovery.tla` reuses the base actions and invariants. It introduces one volatile
worker; no queues, replicas or distributed coordination are required.

| State | Meaning and crash behavior |
|---|---|
| `running`, `work` | Volatile process status and current commit/send/record operation; crash clears work |
| `Durable` | Local credential, handshake, consent, budget, commitment, contact, release-material and completion records; survives crash |
| `released`, `learned` | Recipient-visible effects; crashing the coordinator cannot undo them |
| `now` | External clock; continues advancing while the coordinator is down |
| `retries`, `lostIntents` | Ghost history for reachability checks, not production storage |

`BeginCommit` creates only a volatile intent. `FlushCommit` executes the base
commit atomically: it rechecks live credentials, consent, deadlines, available
budgets and durable release material before persisting commitment and both charges.
A crash either precedes or follows that transaction's durable linearization point.
Partial database writes are excluded by the assumed transactional store.

Release material is abstract, recipient-bound and persisted at preparation. It
does not represent escrow of complete identity-decryption keys. The model assumes
the client already durably holds its private key and verified encrypted package.

Each release has separate start, delivery and durable-record steps. A crash after
delivery but before recording loses the in-flight operation, not its external
effect. On restart the worker discovers the unrecorded obligation and delivers
again to the same recipient. Duplicate delivery is allowed; duplicate charging
and disclosure to a different recipient are not.

Company identity release waits for the durable completion marker for applicant
identity release. This marker is internal bookkeeping, not a new company consent
or acknowledgment that could block reciprocal disclosure. Actual reading remains
optional. `Deliver` abstracts a successful, persistent recipient-visible release;
it does not model TCP delivery, mailboxes, or acknowledgments. The implementation
must establish what makes that abstract effect durable before recording it.

Closure, revocation and expiry do not suppress committed release work. Restart
does not restore a volatile queue: obligations are reconstructed from durable
commitments and completion markers.

### Recovery checks and assumptions

`RecoverySafetySpec` permits arbitrary crashes and downtime, including infinite
crash/restart loops. Inherited safety properties plus the following are checked:

- Committed release material remains durable.
- Completion markers follow delivery and preserve applicant-first order.
- Crashes and restarts preserve all durable state.
- Only commitment changes charge budgets; delivery, recording and retries do not.
- Every new disclosure has a commitment already flushed in the preceding state.
- Release material and completion markers never regress.
- A stopped process has no volatile work; retries remain pair-scoped.

`RecoverySpec` adds weak fairness for recovery work and **eventually always
running** (`<>[]running`). Under this explicit availability assumption, all
inherited termination/release properties and eventual durable recording of both
deliveries are checked. There is no bound on the number of crashes in a finite
prefix; liveness does not claim progress during perpetual crashes.

Both recovery configurations use two attempts sharing one applicant and company,
with one disclosure budget, so recovery/retries coexist with capacity reuse and
budget exhaustion.

Additional required counterexamples demonstrate loss of a volatile commit intent,
a crash between delivery and recording, an actual duplicate delivery after
restart, and a crash between the two identity releases.

Disk failure, storage corruption, stale-backup restore, client-state loss, and
cryptographic recovery are excluded. Durability/atomicity of the local database
and persistence of recipient-visible effects are assumptions, not verified
database or transport implementations.

## What the checks establish

The base configuration exercises repeated attempts between one applicant and one
company, including capacity reuse and exhausted budgets. Additional generated
configurations exercise shared company and shared applicant capacity.

State invariants check typing, vetting, pair scoping, consent/preparation,
commitment-gated disclosure, release ordering, caps, budgets, contact prerequisites,
and freed slots.

Temporal safety checks inspect the *pre-state* of each commitment, rather than
incorrectly requiring credentials to remain live after release. They also enforce
monotonic revocation, charges, entitlements, knowledge, terminal contacts and
closure, plus strictly separate applicant-first release transitions.

Liveness checks cover accepted-handshake resolution, revoked/deadline cleanup,
reciprocal release, contact death and eventual closure.

Expected-failure reachability checks require TLC counterexamples showing:

1. A revoked participant and an available release can coexist.
2. Closure with an outstanding committed release is reachable.
3. Contact consumption is reachable.
4. A second prepared handshake can be blocked by an exhausted disclosure budget.

These are witnesses, not bugs. The runner checks the exact expected invariant
violation and fails on unrelated errors. They prevent a vacuous success in which
the happy path or important exceptional schedules are unreachable.

## Not established

There is no cryptographic implementation or proof here. In particular, the model
does not establish anonymous credential security, package binding, offline guessing
resistance, identity non-retention, unlinkability, traffic anonymity, or TEE
security. They are assumptions or future verification obligations, not invariants
made true by omitting identity variables.

An untrusted board's dropping/replaying messages is abstracted by stuttering and
guarded single-use actions. An active cryptographic/network adversary is not modeled.
No modeled action lets that adversary forge consent or valid prepared packages.

Enrollment uniqueness is assumed at the opaque-principal boundary. The model
does not prevent Sybils. Budgets are per principal, never a coalition-wide bound.

Neither module has public board state, opportunity/predicate matching, or a
verification-memory lifecycle. Recovery models an abstract atomic durable store;
it does not implement SQLite or verify filesystem durability settings.
