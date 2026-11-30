# Enrollment protocol — specification draft

Status: specification with executable abstractions in `Enrollment.tla`,
`Vault.tla` and `Authorization.tla`. See `MODEL.md` for configurations, checks and
limits; this is not an implemented issuer protocol. Further enrollment
implementation waits for model review. Existing browser key-custody code remains
a prototype.

## Objective

A referred applicant can obtain one deployment-scoped membership, preserve it
through retries and recovery, and use fresh aliases later. The referrer receives
no resulting membership identifier, redemption receipt or activity signal.

## Established boundaries

- Each community has its own stable deployment ID and issuer authority.
- Referral admission is distinct from qualification verification.
- Discovery requesters must also be referred members initially. Payment grants
  no admission bypass; paid discovery entitlements are separate from membership.
- A valid invitation authorizes admission without separate operator approval.
  Key-possession proof binds that admission to the applicant's client key.
- The operator explicitly grants bounded invitation allowances to selected
  members. Admission does not automatically grant invitation privileges.
- Revoking a sponsor invalidates their unused invitations. Members already
  admitted through those invitations remain unaffected by that revocation.
- Invitation creation consumes allowance. Redemption, expiry and cancellation
  do not refund it; the operator may explicitly grant additional allowance.
- Account ownership follows key possession. Irrecoverable key loss means loss
  of account access; there is no operator reset. Restoring the original key from
  the recovery phrase and encrypted backup is key recovery, not an exception.
- Private client keys are generated locally; encrypted backup storage does not
  grant the operator access to those keys.
- The issuer is trusted; public ingress and queues are not authorization authorities.
- The referrer may know the invitee offline but must not learn the resulting
  membership identity. Timing correlation is accepted.
- Aggregate growth provenance is desired, not a retained member-to-member graph.
- Recovery initially assumes intact durable server storage, not rollback to an
  old backup. Client key/phrase loss is a separate policy question.

## Decision register

These recommendations are NOT approved defaults. Resolve them with the operator
before choosing the corresponding TLA+ transitions.

| ID | Question | Recommendation | Status |
|---|---|---|---|
| E1 | Does possession of a valid invitation suffice for admission? | Yes, with proof of control of the new key; no per-applicant approval queue. Invitations are transferable bearer capabilities. | Agreed |
| E2 | Who may issue invitations, and how many? | Operator explicitly grants bounded invitation allowances to selected members; no automatic invitation grant on admission. | Agreed |
| E3 | What happens when a sponsor is revoked? | Invalidate unused invitations from that sponsor; leave already admitted members unaffected. Retain sponsor association for outstanding invitations, not sponsor-to-admitted-member edges. | Agreed |
| E4 | Can invitations expire or be individually revoked? | Yes: configurable 30-day default validity; operator or issuing member can cancel unused invitations. Recheck expiry/revocation at admission commit. Cancellation acknowledgment does not reveal redemption status. | Agreed |
| E5 | How is lost issuance delivery recovered without referral edges? | Atomically commit membership keyed by deployment/public key plus a spent-invitation marker, with no explicit join; retrieve the caller's own issuance result through fresh key-possession proof. | Agreed |
| E6 | How strong is referral-graph privacy? | Hide mappings from referrers and omit explicit persisted edges; correlation through transaction history/timing by the trusted issuer is accepted initially. This is not cryptographic unlinkability from the operator. | Agreed |
| E7 | Must backup precede admission? | Require phrase confirmation and durable server-held encrypted key backup before invitation consumption. File download is optional. Credentials remain re-fetchable through proof of the backed-up key if a post-issuance vault update fails. Phrase confirmation does not prove continued physical custody. | Agreed |
| E8 | How do concurrent backup writes behave? | Compare-and-swap on a monotonic revision; reject stale writes rather than last-write-wins. A stale client must fetch and reconcile the latest vault before retrying. Never silently overwrite newer keys. | Agreed |
| E9 | Can key rotation create a new principal? | No. The current key authorizes rotation; generate a fresh recovery phrase and durably back up the replacement under it before committing. Preserve membership, handle, allowances and accounting. The old key loses authorization at commit. Old recovery material must not grant access to the new key. | Agreed |
| E10 | What happens without both usable keys and recovery material? | No operator-assisted recovery initially. A recovery phrase plus the encrypted backup restores the existing membership; without the phrase or a usable key, the operator cannot reset access. A new invitation does not restore the original identity. | Agreed |
| E11 | What provenance survives? | Coarse cohort/generation counts; no public per-sponsor counts, redemption status or precise enrollment timestamps. Final bucketing policy remains open. | Open |
| E12 | How are members addressed for administration? | A stable, random, deployment-local member handle, private to its owner and the operator. No public directory or member-to-member functionality. Separate it from rotating signing keys and fresh hiring aliases. | Agreed |
| E13 | Do expired or cancelled invitations refund allowance? | No automatic refunds. Charge allowance at creation, independently of redemption; additional allowance requires an explicit operator grant. | Agreed |
| E14 | Who attests backup durability before admission or rotation? | Public ingress relays requests to protected encrypted-backup storage. The issuer independently checks the stored version; a public API acknowledgment alone is insufficient. The private service controls revision enforcement and authoritative persistence acknowledgments. | Agreed |
| E15 | How are backups retained across issuer/storage interruptions? | Pin the exact pending version until the issuer durably commits or aborts its operation. Reconcile after restart using durable decisions; timeout alone never authorizes deletion. Temporary orphaned ciphertext is acceptable. | Agreed |
| E16 | How does phrase-only recovery locate its backup? | Derive an unguessable, deployment-scoped lookup address from the recovery secret, domain-separated from vault encryption. Address possession permits ciphertext retrieval only, never writes, deletion or account authority. | Agreed |
| E17 | What happens to the old backup after rotation? | Tombstone after durable rotation commitment, then delete asynchronously as soon as no outstanding operation requires it. No grace period or promised recovery window. Replacement custody includes all still-needed keys before retirement. | Agreed |
| E18 | What happens when rotations race? | Bind each rotation to the current key generation and vault revision. Only one can commit; competing stale attempts cannot change the active key or remove the winning backup. | Agreed |
| E19 | Can a revoked membership complete a pending rotation? | No. Recheck active membership at rotation commit. Revocation committed first blocks rotation; rotation committed first does not prevent subsequent revocation of the same membership. | Agreed |

### Recovery lookup

The recovery address is secret-derived addressing, not literally content
addressing: vault ciphertext changes on updates while the lookup address remains
stable for the same recovery secret and deployment. A ciphertext digest can
separately identify an immutable backup version.

Derive the lookup address from the phrase's recovery secret, not the independently
random membership private key stored inside the vault. Otherwise phrase-only
recovery would require decrypting the vault before it could locate the vault.
Use separate derivation domains for lookup and encryption; choose the concrete
construction when refining the cryptographic interface. Never transmit the phrase
or encryption key to perform lookup.

A fresh phrase on rotation yields a new lookup address. New-key backups must not
be published at, or discoverable solely through, the old recovery address.

### Rotation and tombstones

After durable rotation commitment, mark the superseded recovery backup with a
tombstone for eventual deletion. Never tombstone it merely because rotation was
requested. Reconcile tombstone delivery after crashes, without reverting the
committed key rotation.

Physical deletion must respect outstanding pins and required key custody.
Before retiring the old backup, the replacement vault must preserve historical
exchange keys still needed for committed disclosures, encrypted under the new
recovery secret. Tombstones do not revoke previously copied ciphertext or erase
knowledge of old keys.

There is no deletion grace period or promised recovery window. Tombstones support
crash-safe, idempotent cleanup. Physical deletion becomes eligible as soon as no
outstanding operation requires the old version. Any incidental availability before
cleanup is not a recovery guarantee.

Concurrent rotations use the current key generation and vault revision as commit
preconditions. A successful commit invalidates competing stale attempts. Cleanup
of a losing attempt can release only its own pins; it cannot remove a version
required by the winning operation or active membership.

Rotation commit also requires active membership. A queued or prepared rotation
cannot bypass a later revocation. Revocation targets the stable membership,
not only one signing-key generation, so rotation never resets revoked status.

### Encrypted-backup custody

Protected backup storage is a trusted durability/revision boundary, not a holder
of plaintext client keys. It may be separate from the issuer machine. Public
ingress must not have unrestricted overwrite/delete authority.

Admission and rotation require issuer verification of the exact stored backup
version associated with the proposed key and deployment. Model public responses
as untrusted; only protected persistence can establish the backup prerequisite.
Receipt encoding and authentication remain implementation obligations, not
settled wire formats.

Persistence of ciphertext does not prove it contains the correct private key.
The honest-client model includes local decrypt-and-key-possession verification
before submission. Physical custody of the phrase remains an assumption.

Separate backup storage and issuer state cannot be committed in one assumed local
transaction. Model storage acceptance, issuer observation and admission/rotation
commit as distinct actions. Pin the exact pending version until a durable issuer
decision resolves the operation. Commit preserves the required backup; abort
permits removal of the operation's pin, not deletion of a version required by
another operation or active membership. Timeout alone cannot release a pin.

After restart, reconcile pending versions from durable issuer decisions.
Temporarily orphaned ciphertext is acceptable. An abort is terminal for its
operation ID: delayed messages must not resurrect it or permit a later commit.
The model must cover a crash between persistence, pinning, commit and finalization,
and idempotent replay of commit/abort decisions.

### Member addressing

Use an opaque stable membership ID internally and a human-readable random handle
for operator-facing administration. Assign handles independently of sponsors,
invitations, public keys and real names. Enforce uniqueness within the deployment;
handle collisions must not merge memberships or transfer privileges.

The handle is an address, not authentication or a bearer capability. Granting
invitation allowances requires operator authorization. Changing a membership key
must not change its principal or erase allowance/accounting state.

Show the handle to the member after issuance and to the operator when managing
that membership. Do not disclose it in referral receipts or public hiring flows.
A member can choose to share it with the operator when requesting privileges;
sharing it with their referrer necessarily identifies their membership to that
referrer. No protocol can prevent that voluntary disclosure.

There is no member-to-member discovery, messaging or other functionality in this
milestone. User-selected names and public handle lookup are not included.

E5 does not make admission cryptographically unlinkable. Atomically changing a
spent marker and a membership record can correlate them in journals, snapshots or
operational observations even without a foreign key. Do not describe omitting
an explicit edge as eliminating that evidence.

## Model decomposition and remaining refinement

### 1. Admission and issuance

Finite sets of deployments, members, invitations, client keys and challenges.
Separate durable issuer state, volatile worker state, client-held state and
adversary-observable messages.

Candidate actions:

- Grant invitation allowance; issue invitation.
- Prepare client key and backup.
- Request a deployment/key/invitation-bound possession challenge.
- Prove possession; enqueue, duplicate, delay or drop requests.
- Validate and atomically consume invitation/create membership entitlement.
- Produce/deliver a credential for that committed entitlement.
- Recover own result using fresh proof of key control, without re-consuming an
  invitation or disclosing another key's result.
- Expire/revoke invitation or membership.
- Crash/restart issuer; lose volatile request/reply state.

Credential signature bytes need not be identical on retry; membership identity,
key binding, issuance entitlement and accounting must be stable.

Candidate safety properties:

- One invitation admits at most one membership.
- One deployment/key enrollment is idempotent.
- No committed membership lacks a valid admission authorization at commit time.
- Challenges and authorizations cannot cross keys, deployments or protocol roles.
- Lost replies and retries do not create additional memberships or charges.
- No success result is delivered before its issuance entitlement is durable.
- Recovering one key's result cannot return another key's credential.
- Revocation and expiry cannot be bypassed by a previously issued challenge.

Liveness is conditional on eventual issuer availability, eventual successful
message delivery, continued possession of required client secrets and client
retry. No guarantee of enrollment before an invitation expires under arbitrary
delay; committed result recovery is distinct from admission eligibility.

### 2. Vault storage and key lifecycle

Model encrypted contents as opaque values with abstract owner/key binding and
revision, not AES or phrase encoding. Include concurrent clients, interrupted
uploads, lost responses, stale updates, restored backups and key rotation.

Candidate safety properties:

- A stale writer cannot overwrite a newer accepted revision.
- A reply claiming a successful save follows durable persistence.
- Rotation preserves principal identity, budgets and revocation history.
- Old authorization keys cannot perform new privileged actions after rotation,
  except any narrowly defined recovery behavior explicitly chosen.
- Protocol-required key material is durable before operations depending on it.

The last property requires an explicit storage assumption: a checkbox confirming
a written phrase is not evidence that a physical copy exists or will survive.
Distinguish local download, server persistence and successful recovery checks.

### 3. Referrer observations and provenance (not yet model-checked)

Define an explicit referrer view: invitation issuance and allowance responses,
public counters, error responses, and any available status endpoints.

No-referral-field is a structural invariant, not an anonymity proof.
Use a paired-execution/self-composed model to check whether swapping admitted
client keys preserves the referrer's observations under matched schedules.
Scope timing out explicitly; do not claim this covers external knowledge,
traffic correlation, rare cohort inference or malicious frontend delivery.

Adversarial invite probing needs a decision: a referrer knows the bearer token
and may attempt redemption themselves. Distinguish learning that a token was
spent from learning the resulting member's identity. Hiding token-use status
entirely may conflict with useful redemption errors and single-use semantics.

## Planned finite checks

- Two clients race to redeem one invitation.
- Same key retries after a lost post-commit response.
- Same key submits different invitations concurrently.
- Wrong deployment/key replays a valid challenge response.
- Invitation expires or is revoked between challenge and commit.
- Crash before commit, after commit, and during result delivery.
- Two devices upload against one backup revision.
- Stale device acts after membership-key rotation.
- Referrer probes its own token or compares observable growth reports.

Keep expected counterexamples for stronger claims the protocol does not provide:
bearer invitations cannot establish a real-world relationship, referral admission
does not prove one person/one membership, arbitrary client secret loss defeats
recovery, and permanent denial of service defeats delivery.

## Verification boundary

TLA+ can check the abstract protocol under its stated assumptions. It does not
establish signature/AEAD security, secure browser delivery, physical backup
custody, database erasure, or freedom from real-world traffic analysis.
Record implementation obligations and model limits beside each executable model,
as with `MODEL.md`.
