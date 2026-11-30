# Introducer: private discovery and introductions

## Product and trust

Each independently operated community is its own network. Admission requires a
referral invitation, including for paying discovery requesters. Payment does not
buy admission or disclosure. Cross-network discovery is out of scope.

Members privately opt into broad interest categories. Paid discovery requests
reach those categories without exposing subscriber lists or exact audience counts.
Members voluntarily respond under fresh aliases. Private pair-specific conversation
can establish fit before an introduction.

Requesters may identify themselves upfront. Neither participant is required to
disclose legal identity. Accepted introductions exchange mutually authorized,
committed contact packages (contact handles, optional names or supporting material).
Claims are self-asserted; the operator does not verify employer domains,
qualifications or contact claims in the initial product.

The guarantee is release of agreed ciphertext packages, not truthfulness or fair
exchange of genuine legal identities. An unusable or misleading package is possible.
Misconduct reporting and identifying the membership behind anonymous activity are
deferred. No accountability mechanism or counterparty-visible leaf is assumed.

## Membership lifecycle

The agreed decision register is [`ENROLLMENT_PROTOCOL.md`](ENROLLMENT_PROTOCOL.md).
In summary:

- A valid invitation authorizes admission, bound to proof of client-key control.
- The operator grants bounded invitation allowances to selected members. Creation
  consumes allowance; cancellation/expiry never automatically refunds it.
- Invitations expire (30-day configurable default) and can be cancelled by the
  operator or issuing member, without redemption-status feedback.
- Revoking a sponsor invalidates unused invitations, not previously admitted members.
- Handles are stable, random and private to the member/operator. There is no
  member directory or member-to-member functionality outside introductions.
- There is no explicit retained invitation-to-admitted-member edge. Correlation
  by the trusted issuer through transaction history/timing is accepted initially.
- The browser generates keys. Phrase confirmation and protected encrypted backup
  precede admission. Lost response recovery uses fresh key-possession proof.
- Irrecoverable key loss means account loss; no operator reset.
- Current-key-authorized rotation preserves principal, handle and accounting.
  Replacement key and fresh phrase are backed up before commit; the old key loses
  authorization at commit. Revocation blocks a pending rotation.
- Rotation is conditional on current key generation and vault revision. Competing
  stale rotations cannot overwrite the winner or remove its backup.

## Storage and crash recovery

Public ingress is not trusted to acknowledge persistence. The issuer independently
checks protected encrypted backup storage. Backup versions are immutable and writes
use compare-and-swap. Stale writers fetch and reconcile before retrying.

Pending versions are pinned until a durable issuer commit or abort. Timeout alone
cannot justify deletion. Services reconcile after restart; abort is terminal.
After rotation, superseded backups are tombstoned and asynchronously deleted when
unneeded and unpinned, without a grace period. The replacement must carry any
still-needed historical exchange keys.

Phrase-derived deployment-specific lookup addresses locate ciphertext, not account
authority. A ciphertext digest may identify each version. Old recovery material
must not reveal replacement keys or their new lookup address.

The coordinator durably commits both disclosure obligations before release.
Post-commit closure or participant disconnection cannot retract that commitment.
Availability and actual receipt are distinct; no simultaneous-reading guarantee.

The current generalized model uses joint package availability. The historical
hiring experiment uses applicant-first availability. Both require mutual consent
before release; exact wire delivery ordering for the general product is not yet
an implementation decision.

## Architecture and cryptography

Distributed public frontend/API infrastructure, private issuer, protected backup
storage and a single-system matchmaking coordinator. See [`TOPOLOGY.md`](TOPOLOGY.md).
Client delivery remains trusted: a compromised frontend can steal unlocked secrets.

Stock Semaphore is a candidate for anonymous membership proofs, not yet adopted
as a complete protocol. Root consistency, revocation/root freshness, scope design,
rotation-preserving limits and paid entitlement privacy remain unresolved.
The models abstract valid cryptographic authorization and do not prove anonymity.

## Scope and verification

[`MODEL.md`](MODEL.md) describes the executable models, finite configurations,
mutation checks and limitations. They are bounded abstract checks, not proofs that
the browser or Rust experiment implements this protocol.

The hiring-specific design is retained in [`HIRING_DESIGN.md`](HIRING_DESIGN.md);
its executable experiments remain under `experiments/predicates/`.
Billing mechanics, abuse reporting, community merging and sophisticated private
attribute search are out of scope for this model revision.
