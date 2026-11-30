# Introducer: anonymous hiring network

Historical design and experiment scope. The current product specification is
[`SPEC.md`](SPEC.md); operator vetting and certified qualifications below are not
requirements of the initial introductions product.

Revised specification — 2026-11-29.

## Purpose

Vetted applicants and vetted companies within a trusted community can find each
other without creating a recoverable directory of participants.

**No bulk identity discovery:** learning an identity requires a separately
authorized, pair-specific disclosure. A vetted spy can accumulate identities
through legitimate exchanges over time. There is no lifetime enumeration bound.

The operator is the vetting authority, credential issuer and revocation authority,
and trusted exchange coordinator. It is not a persistent identity custodian.

## Deployment and project scope

**Governing design principle: build the simplest system that provides the stated
guarantees.** Simplicity is a requirement, not a preference. Preserve the guarantees
while minimizing components, persistent state, dependencies, configuration,
deployment steps and operator responsibilities.

Every added mechanism must be justified by a named guarantee or a demonstrated
operational need. Prefer established primitives and straightforward implementations
over custom cryptography, speculative abstractions or infrastructure for hypothetical
scale. Do not weaken a guarantee silently to simplify implementation: identify
the conflict and obtain an explicit decision to change the guarantee.

The reference deployment should have one documented operating path. Alternative
backends, distributed services, plugin systems and generalized policy engines are
not requirements merely because the project will be open source.

The initial deployment serves a small community with a single-system matchmaking
coordinator. Simple operation and maintenance are explicit design constraints;
distributed matchmaking coordination and replicated consensus are out of scope.
Public web infrastructure may be distributed, with credential issuance isolated
from public-facing hosts. See `TOPOLOGY.md` and `ENROLLMENT.md` for the browser
enrollment milestone and deployment boundaries.

The project is intended for eventual open-source release so other operators can
run independent anonymous matchmaking sites for their own communities and purposes.
Each deployment has its own trusted operator, not a required
central authority for other deployments. Keep the coordination protocol separate
from hiring-specific policy, without building a generic policy framework upfront.
Each deployment has its own trust anchor; federation is not a requirement.

## Decision status

Agreed:

- Fresh aliases for individual handshakes; fresh aliases for new postings.
- Operator-verified HTTPS domain-control challenges for companies.
- Binding between the verified domain and the company identity package.
- Applicant-first identity release.
- Reciprocal release cannot depend on company cooperation after applicant release.
- Before acceptance, applicants review an anonymous position description, not the
  company name or domain. Acceptance binds that exact description and authorizes
  the reciprocal exchange. Company identity release follows applicant resume
  availability without another company approval.
- The operator may see identity during verification but cannot retain it on disk.
- No bulk enumeration, rather than prevention of cumulative legitimate disclosure.
- Recovery covers coordinator crashes, not loss of participant keys or packages.
  Participants must retain their private keys and prepositioned packages;
  client-controlled encrypted backups may support that responsibility.
- Single-system matchmaking. Coordinator recovery covers process crashes and reboots
  with intact durable storage, not machine/disk loss or stale-backup restoration.
  Commitments, budget charges and release material must be durably committed
  locally before either identity is released.

Proposed defaults, not yet individually approved:

- Check credential validity at an atomic disclosure commitment.
- Preserve committed reciprocal release after revocation or expiry.
- Impose deadlines on handshakes.
- Revocation disables unused board-mediated contact capabilities.
- Separate concurrent caps from per-period disclosure budgets.
- Optionally use a TEE as defense in depth for transient verification.

The behavioral model uses these proposed defaults. It does not validate a
cryptographic construction.

## Threat model and trust

Attackers can read, copy, modify, replay, suppress, or delete board data; control
ordinary board infrastructure; observe network metadata; enroll if they pass
vetting; collude; abort; and retain all legitimately received identities.

The trusted verifier and coordinator execute the approved protocol correctly.
They are separate trust boundaries from the untrusted board. TEE protection,
if selected, additionally trusts hardware, attestation infrastructure, and the
approved software. Permanent denial of service defeats delivery guarantees.

Outside the guarantee:

- Disclosures by a participant following an authorized exchange.
- Compromised participant devices or malicious client delivery.
- Identity inference from resumes, descriptions, or rare attributes.
- Traffic correlation not prevented by the deployment's anonymity system.
- Plaintext exposure inside a compromised trusted verification boundary.
- Making a previously learned identity unknown again.

## Data custody and non-retention

| Component | Permitted persistent state |
|---|---|
| Participant client | Own identity, credentials and keys; pair-specific packages and disclosures |
| Operator verifier | Issuer keys, public parameters, opaque credential and revocation records |
| Coordinator | Opaque consent, handshake, deadline, accounting and release records |
| Board | Fresh posting aliases, approved public attributes, opaque encrypted messages |
| Observer | Public contents and observable network metadata |

The verifier retains no identity or domain. This restriction includes logs,
telemetry, traces, crash dumps, swap, backups, and request metadata under operator
control. Deterministic hashes of predictable identities are not anonymous records.

Coordinator release material plus obtainable board contents must not enable
identity reconstruction. Full-key escrow alongside accessible ciphertext fails
this requirement. A recipient-bound conditional-release construction is required
but has not been selected or validated.

## Enrollment

The issuer transiently verifies eligibility and identity, issues a credential bound
to a client-held secret or hiding commitment, then discards identifying data.

For a company, the issuer also issues a random expiring challenge, verifies its
publication at an agreed HTTPS location, and binds the verified domain into the
credential. Domain control does not itself establish legal ownership, employer
legitimacy, or recruiter authorization; those are separate vetting claims.

The verification path must address DNS, destination-address and TLS metadata.
Putting the verifier inside a TEE alone does not hide its outbound destination.

Credential presentations prove eligibility, relevant certified attributes,
validity, non-revocation, and identity-package binding without exposing a globally
linkable identifier to the board or counterparties.

The trusted coordinator may use opaque accounting handles. Alias rotation and
credential renewal must not reset the same principal's accounting. Preventing
duplicate enrollment without retaining identities remains an open design problem.
Organization-wide limits depend on solving that problem for organizations.

## Discovery and aliases

Each new posting and each handshake uses fresh scoped aliases; each handshake
also uses fresh keys. Aliases are not reused in unrelated interactions.
Interactions with the same posting may be linkable to that posting.

Public attributes should be coarse and minimal. Private attributes and credential
claims are proved or exchanged within the relevant interaction. ZK does not hide
identifying information deliberately disclosed by a statement.

Matching does not authorize identity disclosure. Predictable attributes must not
be used directly as encryption keys: captured data must not permit offline
attribute guessing to recover identities.

### Anonymous opportunity disclosure

Before accepting, the applicant receives the role, responsibilities, compensation,
working arrangements and coarse industry. The description excludes company name,
domain, identifying links and contact information. Free text and rare combinations
can still identify an employer; a typed schema cannot eliminate that inference.

Both company authorization and applicant acceptance bind the exact structured
description and predicate query. Changing either requires new authorization.
Compensation carries explicit currency and period/basis rather than unqualified
numbers.

## Handshake lifecycle

For a unique handshake between applicant a and company c:

1. **Interest:** company presents the opportunity and reserves its concurrent slot.
2. **Accepted:** applicant accepts and reserves its concurrent slot.
3. **Prepared:** both verified, recipient-bound identity packages are ready for
   release without further sender cooperation.
4. **Committed:** coordinator atomically checks both consents, live credentials,
   package readiness and disclosure budgets; charges both budgets; and creates
   irrevocable reciprocal disclosure entitlements.
5. **Applicant released:** company can retrieve the applicant identity.
6. **Company released:** applicant can retrieve the company identity.
7. **Contact:** a pair-specific, expiring, single-use capability may be enabled.
8. **Closed:** concurrent slots are freed.

Consent binds the handshake, counterpart aliases, opportunity digest, disclosures,
release policy and deadline. Before commitment, abort is permitted.

Applicant-first describes release availability, not actual reading order.
Company release does not wait for a company acknowledgment.

Closure and revocation cannot cancel committed disclosure obligations. Release
may therefore occur after operational closure. Closing does not refund disclosure
charges or erase learned identities.

## Recovery boundary

Agreed: reciprocal retrieval must survive coordinator crashes, provided recipients
retain their private keys and prepositioned identity packages. Loss of client
keys or packages is outside this guarantee. Client-controlled encrypted backups
are compatible with it; the operator is not a client-key recovery authority.

Agreed storage failure scope: process crashes and reboots, conditional on intact
durable storage. Before either identity is released, the commitment, both budget
charges and sufficient release material must be committed atomically and flushed
to local durable storage. Recovery must preserve acknowledged commitments and
resume outstanding releases idempotently. There is no replication requirement.

Disk loss, storage corruption, and rollback to a stale backup are outside the
reciprocal-release guarantee. Backups may help restore service, but cannot promise
completion of commitments absent from the restored state.

Proposed custody and recovery design, pending further decisions:

- Before commitment, each recipient durably holds the counterparty's verified
  identity package. Recipient-only encryption prevents coordinator decryption; a separate
  coordinator-controlled release condition prevents premature recipient decryption.
- The coordinator durably retains opaque consent, commitment and release records
  plus the conditional release material. The exact cryptographic construction
  remains unselected.
- No identity release precedes durable commitment. Recovery may abort an exchange
  with no durable commitment.
- Once committed, recovery must finish both releases, including after revocation
  or operational closure. Release retries are idempotent and recipient-bound.
- A single local transactional store should hold opaque coordination state.
  SQLite is the proposed default, not yet a selected implementation. Transaction
  durability settings, restart recovery and deletion policy remain to be specified.

`Recovery.tla` models volatile commit/release work, atomic local durable
commitment, crash/restart, and idempotent retries. Safety is checked under arbitrary
crashes; eventual release additionally assumes the coordinator eventually stays
running and schedules recovery work fairly. Database and transport durability
remain implementation obligations; see `MODEL.md`.

## Limits, expiry and revocation

`OpenCap(x)` bounds concurrent reserved handshakes. Company reservation begins at
interest; applicant reservation begins at acceptance; both end at closure.

`DisclosureBudget(x, epoch)` bounds committed exchanges per accounting principal
and period. Renewal within a period, alias rotation and abort do not reset or
refund it. Coalitions receive their combined budgets, not a global coalition cap.

Before commitment, revocation or expiry blocks commitment. Deadlines ensure
uncommitted handshakes eventually release their slots.

After commitment, reciprocal release remains authorized. Revocation blocks new
exchanges and disables unused board-mediated contacts. External contact details
already learned cannot be invalidated by the protocol.

## Safety invariants

| Name | Meaning |
|---|---|
| VettedParticipation | Every participating credential was issued after vetting |
| NoPersistentIdentityDirectory | Persistent operator state cannot reconstruct an identity directory |
| BoardIdentityConfidentiality | Board contents alone do not reveal identities, subject to declared leakage |
| FreshScopedAliases | Aliases are scoped and never reused elsewhere |
| CredentialPackageBinding | Prepared packages contain the identity/domain certified in the credential |
| PairScopedDisclosure | Only the designated counterparty can decrypt a release |
| DisclosureRequiresCommitment | Each identity release has a commitment for that exact pair |
| CommitmentRequiresMutualConsent | Commitment has both handshake-bound authorizations |
| CommitmentRequiresLiveCredentials | Both credentials are live at commitment |
| AtomicReciprocalEntitlement | Both entitlements are created together and cannot be canceled separately |
| ApplicantFirstRelease | Company identity release follows applicant identity release |
| OpenCapHolds | Reserved slots do not exceed concurrent caps |
| DisclosureBudgetHolds | Commitments do not exceed principal-period budgets |
| ContactAfterBothReleases | A usable contact exists only after both releases |
| ContactPairBinding | A contact belongs only to its handshake and participants |
| NoCrossRoleDirectoryDisclosure | There is no same-role identity-disclosure operation |

Disclosure refers to new protocol-caused knowledge, not preexisting knowledge.

Transition constraints:

- RevocationFinal: revoked credentials never become valid again.
- CommitmentIrrevocable: committed reciprocal entitlements cannot be withdrawn.
- BudgetNoRefund: committed charges cannot be erased.
- ContactSingleUse: consumed contacts never become usable again.
- ClosedHandshakeFinal: closed handshakes cannot reopen.
- ReplaySafe: replays cannot duplicate commitments, redirect releases or reset accounting.
- ExpiryNotRenewal: expiry does not itself restore validity.

The old NoGainWithoutLiveCred is replaced by a commitment-time validity check.
The old cumulative EnumerationBounded is removed.

## Temporal properties

`P ~> Q` means P leads eventually to Q. Delivery obligations assume operational
trusted services, durable commitments, advancing time and fair scheduling.

- Uncommitted and revoked ~> closed.
- Uncommitted and past deadline ~> closed.
- Accepted ~> committed or closed.
- Committed ~> applicant release available.
- Committed ~> company release available.
- Contact minted ~> contact dead.
- Contact revoked ~> contact dead.
- Handshake started ~> closed.
- Closed ~> no reserved slots.
- Verification finished or aborted ~> no transient identity.

Release availability does not mean that an offline recipient reads the identity.
Verification erasure also needs an implementation-level maximum retention time.

Operational closure preserves outstanding release obligations. Indefinite offline
retrieval cannot coexist with unconditional deletion of all recovery material;
retention/recovery policy remains open.

## Beyond ordinary single-trace model checking

User unlinkability, offline guessing resistance, matching-result privacy (if
adopted), identity noninterference, and non-retention under compromise require
cryptographic or relational arguments. Ideal encryption in a state machine does
not establish them.

## Remaining decisions

1. Recipient-bound conditional-release construction.
2. Local transaction durability, restart recovery and deletion policy for
   committed disclosures, within the agreed intact-storage recovery boundary.
3. Credential issuance, revocation and opaque accounting mechanisms.
4. Duplicate-enrollment prevention compatible with non-retention.
5. Budget, epoch, cap and timeout values.
6. TEE adoption and exact trusted boundary.
7. Network anonymity for enrollment, sentinel checks, discovery and retrieval.
8. Allowed public attributes and accepted inference leakage.

## References

- Shin and Gligor, *A New Privacy-Enhanced Matchmaking Protocol*:
  https://www.ndss-symposium.org/wp-content/uploads/2017/09/A-New-Privacy-Enhanced-Matchmaking-Protocol-Ji-Sun-Shin.pdf
  Relevant definitions and anonymous-credential/matchmaker separation; not a
  fair-exchange construction or a proof of hidden participant membership.
- Gunnar Griese, *Confidential Matching*:
  https://gunnargriese.com/posts/confidential-matching/
  Discussion of TEE-based processing; not a proof of non-retention or anonymity.

## Model and checks

Current implementation scope is minimal standalone proofs of concept. The issuer
is the issuer of certified attributes; Arkworks is being evaluated for proving
predicates over those attributes, separately from identity escrow.

`experiments/predicates/` is a two-record signed-batch membership experiment. It binds
an allowed-category predicate to an issuer-authenticated root without exposing the
record. It is not the selected production credential protocol and does not
implement revocation, identity-package binding or conditional release.

The end-to-end CLI experiment (`just demo`) adds a fixed Rust policy for industry
membership AND minimum industry-specific experience, synthetic issuance, fresh
role keys, and consent-gated resume encryption. Its proof binds the certified
attributes to the submitted encrypted resume and application alias. It does not
bind a vetted real identity. A temporary local SQLite gate verifies signed
applicant acceptance for both exact encrypted packages and the anonymous
position/query. It atomically authorizes both releases: the resume to the company
first, then the issuer-attested company identity to the applicant, including after
coordinator reopening and company disconnection. The trusted issuer constructs the
company identity package from a synthetic fixture. Correctness of the privately
constructed applicant resume-key package remains assumed. See
`experiments/predicates/demo/README.md` for the exact experimental boundary.

See `MODEL.md` for the executable abstraction and its limitations.
From the repository root, run every model check through `./run.sh`; results go in `runs/`.
