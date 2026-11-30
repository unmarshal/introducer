# Current executable protocol models

Run `just models` or `./run.sh`. The runner snapshots source, configurations,
environment and Git state under `runs/` and writes each TLC log plus `summary.txt`.
`./run.sh legacy` runs the historical hiring/recovery suite described in
[`HIRING_MODELS.md`](HIRING_MODELS.md).

## Verified run

`runs/20261130T021323Z-pikOmb/summary.txt`: **24/24 checks passed**:
10 positive safety/liveness configurations, 9 expected reachability counterexamples
and 5 guard-removal mutation checks. ShellCheck also passed for `run.sh`.

Completed safety-state counts (zero states left on each queue):

| Configuration | Distinct states |
|---|---:|
| EnrollmentSafety | 5,960 |
| RotationSafety | 60,280 |
| IntroductionsSafety | 232 |
| RequestLimit | 616 |
| VaultSafety | 1,672 |
| Authorization | 196 |

The run directory is ignored by Git; rerun `./run.sh` to regenerate evidence.

## Modules

| Module | Scope | Finite configuration |
|---|---|---|
| `Enrollment.tla` | Bounded invitation grants, cancellation, expiry, sponsor revocation, pinned backups, atomic admission, retry recovery, key rotation, revocation and cleanup | Two enrollment attempts race for one token; separate scenario has enrollment plus two competing rotations |
| `Vault.tla` | Independent immutable uploads, conditional revision advancement, conflict/reconciliation, persistence acknowledgments, old-key invalidation and deletion | Two devices, at most one successful write per device |
| `Authorization.tla` | Captured proof replay with substituted deployment, owner key or operation purpose; challenge expiry and revoked keys | Two challenges, two deployments, two keys and two purposes |
| `Introductions.tla` | Paid member requests, category opt-in, voluntary responses, immutable packages, mutual consent, durable commitment and recovery of joint availability | Two members, one category/epoch and one slot per member; one request normally, two in the limit/race scenario |

These are decomposed contracts, not a mechanically checked composition or
implementation refinement. For example, enrollment abstracts a valid key-possession
check; `Authorization` checks binding/replay rules separately. Cryptographic
soundness, unguessability, client correctness and authenticated private-service
communication remain assumptions.

## Safety

Enrollment checks grant bounds, one admission per invitation, stable principal
identity, active backup custody, no early credential result, terminal decisions,
single winning rotation and preservation of pending storage pins. Eligibility is
rechecked at commit; old verification observations do not override later expiry,
revocation or competing rotation. Temporal safety properties explicitly check
commit-time eligibility and non-refunding allowance history.

Vault checks compare-and-swap through distinct accepted base revisions, one revision
advance per committed proposal, durable head custody, pending pins and no receipt
before commitment. Reconciliation reads the latest revision; because ciphertext
contents are abstract, semantic merging of key sets remains a client obligation.

Authorization enumerates attempted substitutions of deployment/key/purpose.
Only signatures for issued challenges are available (signature unforgeability
assumption). Accepting a captured proof consumes its challenge once. It does not
model a concrete signature format or network implementation.
Expiry and revocation are explicitly rechecked at acceptance. Deadlock detection
is disabled only for this finite authorization model, where exhausting/expiring
all challenges is legitimate quiescence; no liveness claim is made for it.

Introductions checks that requests require paid membership, slot limits cannot
be exceeded, responses are voluntary, both consents and both packages precede
commitment, and disclosure is pair-scoped. Closing before commitment deletes
deposits; closing after commitment preserves release obligations. Upfront voluntary
identity text is outside the gated package and is not modeled as secret.

## Crashes and liveness

Safety permits arbitrary crash/restart schedules. Crashes clear volatile issuer
checks, not protected storage or committed decisions. A committed issuance can
be retrieved without reusing its invitation. Storage persistence/pinning, issuer
commit and storage finalization are distinct actions; no cross-service atomic
transaction is assumed.

Liveness additionally assumes eventual continuous service availability and weak
fairness of explicitly named recovery actions. Pending enrollment/rotation
operations eventually resolve, but may abort; this does not promise admission
under arbitrary delay. Committed credential results are eventually obtainable
unless the membership is revoked. Pending vault saves resolve; committed saves
can recover their acknowledgment. Committed introductions eventually become
available without participant cooperation. Actual reads remain voluntary.

Finite models do not include disk loss, restoring stale server snapshots,
permanent network suppression or lost client recovery secrets.

## Negative checks

Expected counterexamples establish reachability of admission, rotation, lost
replies, physical cleanup, stale-write conflict, successful reconciliation,
disclosure and closure after commitment. These are intentionally false `Never*`
invariants, not rejected protocol safety properties.

Generated mutation models remove:

- Spent-invitation checking: `OneAdmission` must fail.
- Mutual-consent checking: `MutualConsent` must fail.
- Atomic slot consumption checking: `BoundedRequests` must fail.
- Vault revision comparison: `DistinctBases` must fail.
- Authorization deployment/key/purpose binding: `BoundAuthorization` must fail.

The runner requires the expected TLC exit code and exact invariant name. Any
other error is a failure, not a passing counterexample.

## Data minimization and anonymity limits

Model variables describing enrollment origin, participant ownership and history
are ghost/specification knowledge, not proposed production graph records.
No anonymity/noninterference theorem has been checked. In particular, hiding a
referral field does not establish privacy against journals or timing; invitation
owners can probe bearer tokens. Admission does not establish unique personhood.

Subscription category privacy, aggregate-count leakage, malicious root selection,
OHTTP assumptions and report-based identity disclosure require separate work.
No model equates a public API acknowledgment with protected persistence.

## Implementation obligations

- Canonically bind deployment, operation, key generation, revision and package
  commitments in signed messages; prove control of replacement keys as needed.
- Authenticate private storage acknowledgments and pin exact immutable versions.
- Retain old needed exchange keys in replacement vaults before deleting old ones.
- Make challenge consumption/action commitment and slot consumption/post creation
  locally atomic. Enforce purpose and expected-root checks outside proof verification.
- Provide durable decisions for idempotent replay and reconciliation.
- Do not implement the ghost referral graph or log private recovery material.

New enrollment implementation remains gated on review of these models and their
assumptions. The existing browser key-custody prototype is not a conforming issuer.
