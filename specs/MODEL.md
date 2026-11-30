# Event enrollment model — review packet

Contract: [EVENT.md](EVENT.md). Run `bash ./run.sh` or `just models`.
No application code implements this model; implementation waits for review.
Superseded models were removed and remain available in Git at `34fc879`.

## Reading the model

Domain terms are in the [shared glossary](../UBIQUITOUS_LANGUAGE.md).
The following terms describe verification, not extra production components:

| Term | Meaning here |
|---|---|
| **TLA+** | Temporal Logic of Actions, the language used to describe states, transitions and properties over executions. |
| **TLC** | The model checker that explores the finite configured TLA+ state space. |
| **State / state space** | One assignment of all model variables / the set of assignments reachable under the configured rules. |
| **Action / transition** | A permitted change from one state to the next. |
| **Pre-state / post-state** | The variable values immediately before / after an action; a prime, as in `d'`, denotes the post-state. |
| **Predicate / guard** | A true-or-false condition / the condition allowing an action. |
| **Invariant** | A condition that must hold in every reachable state. |
| **Action property** | A condition required of every transition, such as exact preservation of unaffected durable state. |
| **Safety** | The requirement that an execution never reaches a forbidden state or transition. |
| **Liveness** | The requirement that a specified result eventually occurs under the stated assumptions. |
| **Weak fairness** | The assumption that an action continuously enabled from some point is eventually taken. |
| **Interleaving** | One possible ordering of competing atomic actions. |
| **Stuttering step** | A step with no change to the modeled variables. |
| **Deadlock** | A reachable state with no enabled next action, treated as an error unless explicitly allowed by the check. |
| **Monotone** | Changing only in one direction; here expiry can become true but never become false. |
| **Ghost state** | History or observations kept only to express checks, not records the application should store. |
| **Oracle** | An independently stated expected condition used to check the modeled behavior. |
| **Counterexample / trace** | An execution demonstrating a property failure / its sequence of states and actions. |
| **Reachability witness** | A trace showing that a scenario can actually occur, often found by deliberately asserting that it never occurs. |
| **Mutation check** | A deliberately broken model variant that must fail a specified property to show the check detects that fault. |
| **Vacuous check** | A check that passes without exercising the intended obligation, for example because its trigger is unreachable. |
| **Finite configuration** | The selected bounded sets of codes and commitments explored by TLC. |
| **Abstraction** | A simplified representation, such as treating hashes as collision-free structural values. |
| **Implementation refinement** | The requirement that concrete application executions correspond to behaviors allowed by the abstract specification. |
| **Quiet window** | An interval with no mint or admission commit between seal preparation and seal commit. |

An expected counterexample is a successful **test of the checker**, not a failure
of the correct protocol: reachability checks negate a desired scenario, while
mutation checks deliberately introduce a fault. Finite exploration is not a
mathematical proof for every population size.

Notation in the `.tla` files:

| Notation | Read as |
|---|---|
| `/\`, `\/`, `~`, `=>` | And, or, not, implies. |
| `\A`, `\E`, `\in` | For every, there exists, is a member of. |
| `[]P`, `<>P` | P always holds, P eventually holds. |
| `P ~> Q` | Whenever P holds, Q eventually holds. |
| `[A]_vars` | Action A occurs, or all variables in `vars` stay unchanged. |
| `WF_vars(A)` | Weak fairness of action A with respect to those variables. |
| `UNCHANGED`, `EXCEPT` | Variables keep their values, a function/record is updated at specified locations. |
| `<<...>>`, `{...}` | An ordered sequence, an unordered set. |

## State and abstraction

`Enrollment.tla` explores two invitations and two commitments. All combinations
of codes/commitments can be submitted repeatedly, including an unknown code.
This covers same-code/different-commitment races, same-commitment/different-code
races, unknown/cancelled/expired codes, and identical retries before/after sealing.
Every transaction is one atomic step; interleaving enumerates all serial orders.
Expiry is one monotone shared event deadline, not per-card clocks.

- `d`: durable invitation status, pending pairs, ordered sealed membership, log.
- `up`, `preparing`, `reply`: server availability and volatile work/delivery.
- `pin`, `confirmed`: one client's durable verified view.
- `audit`, `lost`, `recovered`, `rx`, `row`: specification-only history and
  per-redemption observations; never implement them as server records.

Mint creates one code plus a count-only public entry. This models batch size one;
multi-code mint allocation/delivery and mint operation-ID retries are not checked.
Prepare snapshots every permutation of the current pending set together with the
log head it extends. Mint/redemption can interleave before commit. Seal commits
only if the snapshot still equals the whole pending set and the head is unchanged,
building the entry from the prepared head; otherwise Discard drops it for a fresh
Prepare. This preserves EVENT's all-pending-at-commit rule. A seal computed inside
the write transaction (e.g. SQLite `BEGIN IMMEDIATE`) is fresh by construction:
an implementation alternative, not separately modeled.
Crash discards preparation/reply, not durable state.
No rollback, storage corruption, physical erasure or malicious server writes
are assumed in the enrollment transition system.

Commitments are opaque constants: phrase confirmation, deterministic derivation,
canonical field encoding, collisions and possession of secrets are assumptions.
No encryption, private vaults, member handles or key rotation are modeled.

## Properties

| Check | Obligation |
|---|---|
| TypeOK | Basic durable state domains |
| OneUse | No invitation admits two different commitments |
| NoDoubleCharge | No commitment consumes two invitations |
| Conservation | Spent invitations = pending pairs + sealed memberships; no lost or duplicated admission |
| AtomicLog | Log reconstructs list and public minted count exactly |
| PairErasure | Logical deletion: no pending pairing survives sealing its commitment |
| VerifiedOnly | Client confirmation follows the durable log (honest server here) |
| AppendOnly | Durable log never truncates or rewrites a prefix |
| ResultSemantics | Each reply's pre-state condition and exact durable effect |
| CommitEligible | Every fresh admission has a live code and new C at commit |
| SealTakesAll | A seal appends exactly the whole pending set and clears it |

`ResultSemantics`, `CommitEligible` and `SealTakesAll` are action properties
written over raw state fields. They share no operator with the server's `Result`
ladder or `Live`, so mutating those cannot also weaken the oracle.
`ResultSemantics` gives, per reply, a disjoint pre-state guard plus its effect
(`accepted`: unchanged retry or exactly one spend/pair insert; others: no change),
so it determines the table without restating its precedence ladder.
`VerifiedOnly` is weak here because the modeled server never publishes an invalid
log; adversarial views are checked in `LogVerification`. `SealTakesAll` encodes the
adopted semantics, not safety: a subset seal violates nothing else.
Conservation uses the private total of spent invitations; the public sealed spent
count excludes pending admissions. `confirmed` contains every commitment verified
in the client's accepted log, not just its own; its own inclusion establishes
enrollment completion.

Safety allows arbitrary crashes and lost responses. Recovery additionally assumes
eventual continuous uptime and weak fairness of Prepare, Seal, Discard and Read.
Under these assumptions every accepted pending C eventually seals and every
sealed C eventually reaches the client's verified view. This does not promise
fresh admission before expiry, service during permanent outage, or automatic
receipt by a client that never reads.
Seal also needs a **quiet window**: no mint or admission commits between
Prepare and Seal. The model gets this from bounded growth (finitely many codes, so
mints and admissions stop). A deployment gets it from expiry, the end of minting,
or by preparing under the transaction lock; continuous concurrent commits could
otherwise starve an out-of-transaction seal indefinitely.

Row witnesses label each redemption by its raw pre-state and must each be reached:
exact pending retry before/after expiry (R1/R1x); existing C with: the same pair
admitted, its accepted reply lost and then sealed, from ghost `audit`/`lost`
(R2own), unknown code (R2unknown), live code that stays live (R2live), spent code
with a different pending C (R2spent), cancelled/expired code (R2dead); spent code
with new C before/after expiry (R3/R3x); unknown/cancelled/expired code (R4*);
fresh admission (R5). Further witnesses reach recovery of a lost accepted reply,
crashes with pending work, crashes after sealing, two separate nonempty seals, and
a prepared snapshot made stale by a concurrent commit.

## Adversarial log checks

`LogVerification.tla` checks a finite set of public views against a pinned
nonempty prefix: valid extension, rollback, a consistent fork off the pin,
wrong root, wrong count, broken predecessor link, inconsistent minted count
and duplicate commitment. A positive extension witness prevents a reject-all
validator from passing unnoticed.

Root is the exact ordered leaf sequence, and hash is the exact structural
predecessor log. These ideal collision-free abstractions check consistency and
pin extension, not LeanIMT/Poseidon/SHA correctness. Sequence positions stand
for entry numbers; empty/nonempty batches stand for Mint/Append; count stands
for both sealed-spent/member counts. Fixed deployment/profile and authenticated
checkpoint availability are assumptions, not parsed wire fields or signatures.
The model does not detect a consistent fork presented to a client without a pin.
It does not model the server signature publication job or tree capacity.

## Negative checks

Generated mutation modules are checked against only the named property and must
violate it exactly: an invariant with TLC exit 12 and `Invariant X is violated.`,
an action property with exit 13 and `Action property X is violated.`. Any other
exit, message, parse error, exception, deadlock or timeout fails the run.

| Mutation | Required violation |
|---|---|
| Reuse spent code | OneUse |
| Consume another code for existing C | NoDoubleCharge |
| Generic membership result before exact pending retry | ResultSemantics |
| Reject exact pending retry after expiry | ResultSemantics |
| `used` before existing-C check (rows 2/3 swapped) | ResultSemantics |
| `invalid` before spent check (rows 3/4 swapped) | ResultSemantics |
| Admit expired code (shared `Live`) | CommitEligible |
| Admit cancelled code (shared `Live`) | CommitEligible |
| Admit unissued/unknown code (shared `Live`) | CommitEligible |
| Append list without log in seal | AtomicLog |
| Keep pending pairings at seal | PairErasure |
| Discard pending work on crash | Conservation |
| Seal stale batch (head checked only) | Conservation |
| Seal against stale log head (batch checked only) | AtomicLog |
| Seal prepared subset, delete only its pairs | SealTakesAll |
| Trust an extending log without validating contents | RejectTampering |
| Ignore pinned prefix | RejectTampering |

The runner snapshots all model inputs, generated mutants/configurations,
SHA-256 digests, Java/TLC location, Git HEAD/status, complete logs and traces
under ignored `runs/`. Evidence below records completed checks, not an
unbounded proof or implementation refinement.

## Review questions

1. Are transaction boundaries and expiry/duplicate/retry semantics appropriate?
2. Is conditional liveness's operator sealing/read fairness and seal quiet window
   (or sealing under the transaction lock) acceptable operationally?
3. Is the privacy limit of public commitments, any-code lookup of pending C,
   event observation and logical pairing deletion understood and accepted?
4. Resolve concrete identity/tree/log/checkpoint formats, operator key distribution,
   deployment/origin/deadlines and retryable card issuance next. These remain
   explicit launch blockers, as agreed, rather than implied implementation choices.

## Verification evidence

Completed run: `runs/20261130T042645Z-event-0coiX0/summary.txt`.
**39/39 passed**: 3 positive configurations, 19 reachability witnesses
(13 table rows, 5 state, 1 log extension) and 17 mutation checks. TLC 2.19
(rev `5a47802`), one worker, 2 GiB requested heap.

| Positive configuration | Generated states | Distinct states | Queue remaining |
|---|---:|---:|---:|
| Safety | 864,099 | 109,428 | 0 |
| Recovery | 864,099 | 109,428 | 0 |
| LogVerification | 111 | 11 | 0 |

Safety/recovery graph depth: 17. Recovery completed all four temporal-property
branches. Superseded run `runs/20261130T035916Z-event-442yy8` (18/18) predates the
independent semantic properties and prepared-snapshot model. Source digests and per-check counterexample traces are in the run
directory; rerun the checked-in runner to reproduce evidence. Nix formatting,
ShellCheck and Python compilation passed. `git diff --check` passed.

Earlier development runs contain syntax/initialization failures; they are retained
as local history, not counted as successful verification. The completed run above
uses the final model sources. Later documentation-only edits do not alter them.
