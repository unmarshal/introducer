# Browser enrollment milestone

Protocol specification is now the prerequisite for further implementation:
see [`ENROLLMENT_PROTOCOL.md`](ENROLLMENT_PROTOCOL.md) for open decisions,
executable model contracts and verification properties. See `MODEL.md` for the
verified run and the remaining abstraction limits.

## Goal and decisions

Build the trusted network at the upcoming event, approximately a month from the
planning conversation. A specific event date has not yet been recorded.
Enrollment does not depend on completing hiring predicates or reciprocal release.

- Browser-first, for nontechnical participants.
- The operator issues membership credentials; no blockchain identity dependency.
- Applicants join by referral. Referral is admission, not proof of qualifications.
- Discovery requesters must also be referred members initially; payment cannot
  bypass admission.
- Initial discovery uses broad interest categories that members privately opt
  into. Paid requests reach those categories; members choose whether to respond.
  Requesters receive neither subscriber lists nor exact audience counts.
- Requesters may identify themselves or their organization in the initial
  request, or remain anonymous until an accepted introduction. Respondents remain
  anonymous until they authorize disclosure; upfront requester disclosure does
  not authorize respondent disclosure.
- Working direction: interested members send a short private response under a
  fresh alias, with no required identifying fields. Pair-specific messages allow
  both sides to assess fit before authorizing contact disclosure. Treat this as
  provisional pending the first product flow.
- Accepted introductions exchange participant-chosen contact packages: email,
  messaging handle, optional name or supporting material. Legal identity is not
  required. Both participants authorize the exchange before either package becomes
  available. The guarantee is reciprocal release of the committed information,
  not verification of its truth or legal identity.
- No operator verification of profile, qualification or contact claims in the
  initial product. These are self-asserted. Employer domain challenges and
  certified qualification proofs are outside the initial scope; the operator
  manages referral admission and enforces protocol rules.
- Scarce referral admission and paid outreach are intended incentives for honest,
  useful participation, not proof of claim correctness. Misconduct reporting,
  evidence disclosure and linking an anonymous interaction to a revocable
  membership are deferred design questions. Do not assume an implemented
  accountability mechanism or adopt counterparty-visible membership leaves.
- A valid invitation authorizes admission without a separate operator review.
- The operator grants bounded invitation allowances to selected members; new
  members receive no automatic invitation privileges.
- Sponsor revocation invalidates unused invitations but does not revoke members
  already admitted through them.
- Invitations expire (configurable, 30-day default). The operator or issuing
  member can cancel unused invitations without receiving redemption-status feedback.
- Allowance is consumed when an invitation is created; no automatic refunds on
  expiry or cancellation. Additional allowance requires an operator grant.
- Membership private keys are generated client-side.
- Users write down a recovery phrase.
- A referrer must not learn the resulting membership identity or activity.
  Timing correlation is an accepted limitation.
- Growth provenance is useful; a persistent person-to-person referral graph is not
  required.
- Keep membership continuity separate from fresh posting/exchange aliases.

## Target enrollment flow

Invitation → local key generation → recovery phrase and confirmation → durable
server-held encrypted key backup → membership issuance → credential/vault update
→ restore in a fresh browser session. File download is optional.

Further enrollment implementation waits for review of the models. Membership
credentials and vault envelopes need explicit versions for later upgrades.

The web prototype implements local key generation, phrase confirmation, encrypted
backup download and recovery. No invitation redemption, issuer, server backup or
daily unlocking is implemented yet. See `IDENTITY_VAULT.md`.

## Storage decisions and remaining proposals

- Bounded single-use invitations, privately redeemed without referrer feedback.
- Agreed: no explicit persistent invitation-to-new-membership association.
  Admission atomically marks the invitation spent and creates membership.
  Lost issuance responses are recovered through fresh proof of the same key.
  The trusted issuer can correlate transaction history/timing; that boundary is
  accepted initially, not a claim of cryptographic unlinkability or erased history.
- Agreed: server-held encrypted key backup and phrase confirmation precede
  invitation consumption. Private keys and recovery secrets never reach the
  server in plaintext. Credentials can be re-fetched using the backed-up key.
- Agreed: public ingress relays backups to protected storage. The issuer
  independently checks the stored version before admission or rotation; public
  acknowledgment alone does not establish persistence.
- Agreed: retain the exact pending backup version until a durable issuer commit
  or abort; reconcile after restart. Timeout alone does not authorize deletion.
- Proposed: passkey-assisted daily unlocking using WebAuthn PRF where supported. Ordinary
  passkey authentication alone cannot decrypt a vault. Test device support and
  choose a fallback before relying on this.
- Agreed: backup writes use compare-and-swap on a monotonic revision. Reject stale
  writes; clients fetch and reconcile before retrying, never silently overwrite.
  Persist future exchange keys before submitting their public keys or accepting
  disclosure.
- Proposed: aggregate provenance by origin cohort, referral generation and coarse period;
  merge sparse groups. Avoid member-level referral edges and unique branches.
  Metadata propagation and retention still need a concrete design.

## Open decisions

1. Review the implemented vault format in `IDENTITY_VAULT.md` before production
   use and finalize its interoperability with the Rust issuer.
2. Daily unlocking and browser/device fallback. Operator-assisted recovery is
   explicitly excluded, not an open option.
3. Duplicate-enrollment policy: referral admission does not prove unique personhood.
4. How members learn that matching is ready without requiring contact collection.
5. Exact persistent membership, invitation and aggregate records.
6. Semaphore integration, root consistency, anonymous paid entitlements and
   rotation-preserving action limits.

Member addressing is settled: a stable random deployment-local handle, private
to the member and operator. No public directory or general member-to-member
functionality is included.

Recovery of membership authority and recovery of old encrypted exchanges are
different: approving a new membership key cannot decrypt old packages.

Agreed: no operator-assisted recovery initially. Restore using the recovery
phrase and encrypted backup; loss of both the phrase and usable keys cannot be
resolved by an operator reset or treated as recovery through a new invitation.
Irrecoverable key loss means loss of account access.

Agreed: the current key can authorize rotation after the replacement key is
durably backed up under a fresh recovery phrase. Rotation preserves membership,
handle, invitation allowances and accounting; the old key loses authorization
when rotation commits. Old recovery material must not expose the replacement key.
After commitment, tombstone the old backup and delete it asynchronously when no
outstanding operation requires it. There is no grace period; the replacement
vault must already preserve all still-needed keys.

## Event readiness

Verify enrollment, closing/reopening the browser and recovery on another device
on iOS Safari and Android Chrome. Exercise interruption, duplicate redemption,
stale backup writes and key rotation without resetting membership accounting.

Keep the Rust hiring demo independent until integration is justified.
