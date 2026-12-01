# Epoch membership spike

Use **short epochs with rolling Append seals**, **epoch-derived commitments**, and **separate membership logs linked by signed transitions** for a future action service. The final sealed event checkpoint supplies the epoch-0 root. The short-epoch choice is removal Option 1. Stable versus epoch-derived commitments is a separate decision. [Event enrollment](../../specs/EVENT.md), [Bad-actor removal comparison](../revocation/README.md)

## Identity and budgets

Decode the 12 English BIP-39 words exactly as interop v1 does, to the original 16 entropy bytes (no PBKDF2). Both options use HKDF-SHA256 with that IKM, salt `SHA256(UTF8("introducer/hkdf/v1"))`, and 32 output bytes passed as a `Uint8Array` to the pinned Semaphore Identity. Compare:

| | Stable C | Epoch-derived C (selected) |
|---|---|---|
| HKDF info | `UTF8(JSON.stringify([D,"membership",1]))` always | Same bytes for epoch 0. For `1 <= e <= 2^53-1`, `UTF8(JSON.stringify([D,"membership-epoch",1,e]))`. Both integers are JSON **numbers** here; no spaces, BOM or newline. Same printable ASCII D. |
| Public history | Equality of leaves reveals which credentials renewed or disappeared, even if batches are shuffled. | Distinct HKDF contexts prevent a public equality join under the KDF assumption. No published old/new pairing. Small cohorts, timing, IPs, grant delivery and malicious issuer records can still identify renewals. |
| Recovery | One phrase; compute once, scan each verified tree locally. | Same single backup; enumerate authenticated epoch numbers and compute once per tree. No epoch secret to back up. Phrase compromise exposes every derived identity in either option. Neither phrase restores freshness pins, an unused invitation, or an ephemeral introduction key. |
| Future Semaphore proofs | Same identity and same scope yield the same nullifier even across roots; omitting `e` can link or accidentally charge renewals twice against one allowance. | New identity changes the nullifier even if a scope repeats. Still bind `e` explicitly: key separation is not authorization or replay protection. |

For a one-slot-per-kind allowance, define the scope input as canonical HISTORY-style bytes `["intro-scope-v2",D,e,kind,period,slot]` (`e`, `period`, `slot` decimal strings); use lowercase hex SHA256 of these bytes as the **string** scope input to the pinned proof API. Verifier reconstructs the permitted scope, binds the message to deployment, epoch, operation, exact target, payload digest and participant key, and checks the proof against the selected checkpoint's root. Atomically insert unique `(D,e,scope,nullifier)` with the action. Never let the prover pick an unbounded slot or vary the scope by request ID to renew its budget. Separate Post and Respond only if each has its own allowance. Root/checkpoint changes cannot grant another slot.

Align activation with a budget-period boundary: the last old period ends at the cut, the first new period starts there. No concurrent new-action allowances; a new period deliberately refills. **No lifetime or straddling-period per-person quota** follows from unlinkable credentials. If a weekly allowance must persist across rollover, move the cut to a week boundary or design a separate spend credential. Reusing C while changing scope does not solve that accounting problem either.

## Lifecycle and authorization at commit

Publish UTC cut `T` and grace end `U > T` in authenticated policy before opening renewal. Partition invitation digests, retries, pending rows, uniqueness checks and Mint/Append accounting by epoch. Route a code only to its issuing epoch and use EVENT's ordered redemption outcomes and whole-pending-set seal. Epoch 1 enrollment proceeds while epoch 0 is active and continues after activation. Renewals and first-time invitees redeem the same way. Seal the pending handoff batch before signing the activation checkpoint. Pending acceptance grants no action authority.

| Epoch state | Accepted authority |
|---|---|
| Enrolling | Redeem and seal. Fully replay and pin checkpoints for inclusion. |
| Active | The activation checkpoint starts the epoch. Each verified rolling Append advances its action root. A Respond must target a still-open Post of the same epoch. |
| Overlap/grace `[T,U)` | Epoch 1 alone is active for fresh writes and rolling enrollment. Epoch 0 is completion-only. An old Post without a committed response at `T` cannot acquire one. |
| Retired `>= U` | Reject every epoch-0 write, including an unused completion. Old public inclusion remains verifiable. Epoch 1 continues as active. |

At accepted Respond, persist an introduction ticket bound to `(D,e,checkpointID,postID,responseID,participant keys,deadline)` and the already agreed pair. A completion is a single terminal delivery to that pair, signed by the designated participant's ticket key over the ticket ID and final payload digest. Require the original root reference, outstanding ticket and `now < deadline`; in grace also require `now < U`. Consume by compare-and-set with delivery in one transaction. A retry can retrieve its original receipt, never emit another delivery. No selectable recipient, new thread, child ticket, general message channel or new budget slot. An expelled participant may finish this preauthorized exchange. This does not recall already decrypted contact data.

Serialize policy selection, authoritative time check, ticket/spend check and write together. A request sent before `T` but committed at `T` is late. Freeze the old root and outstanding ticket set against new issuance at the cut. If the successor's activation checkpoint and transition cannot be verified by `T`, old fresh writes still stop; fail closed on successor writes until verified. Never slide `U` on restart or accept a client-supplied clock. Bootstrap trusted time and schedule operationally; a v1 signature authenticates neither.

## Public history and pins

Two candidate formats, both requiring a **new, independently authenticated policy anchor**: v1's key is dedicated to v1 checkpoints, and a separately downloaded manifest is not a successor certificate. Keep the original `D -> F0` trust binding. Pin additionally `H(["epoch-policy-v2",D,F0,K2])` out of band; `K2` is a distinct v2 signing key. Here `H` is SHA256 over HISTORY canonical bytes, checkpoint IDs hash the payload, and every v2 integer on the wire is a canonical bounded decimal **string**. Sign canonical payload bytes under v2 tags using HISTORY's strict Ed25519 rules.

* **Separate logs (selected).** For `e>=1`, manifest `["epoch-manifest-v2",D,e,"epoch-derived-v1",K2]` hashes to `Fe`. Use HISTORY's genesis/entry/checkpoint layouts and transition rules with new tags `epoch-{genesis,entry,checkpoint}-v2`, `Fe` in place of `F`, and `"epoch-derived-v1"` for `P`; reset sequence, counts and tree only at genesis. Declare the signed schedule `["epoch-schedule-v2",D,e,Fe,Fnext,T,U,prevTransitionID]` (UTC Unix seconds; first predecessor is the policy fingerprint). Sign a cut certificate `["epoch-cut-v2",scheduleID,oldFinalCheckpointID,newActivationCheckpointID]`. The schedule and transition IDs hash their respective payloads. Verify consecutive epochs, exact fingerprints, strictly ordered nonoverlapping grace windows and full replays on both sides. For the first cut, bootstrap the previously adopted epoch-0 action checkpoint from the trusted final/recovery event channel. For later cuts, the outgoing final checkpoint must match or extend its activation checkpoint and any later pins by authenticated prefix. A cut closes the outgoing log and starts the successor at its activation checkpoint. Its action and enrollment pins can advance with subsequent Append entries. The bridge keeps event import and epoch capacity independent.
* **Single epoch-tagged log (alternative).** Start a **v2** chain, anchored by `["epoch-chain-genesis-v2",policyFingerprint,finalV1CheckpointID]`, after replaying v1 unchanged. Never append a new kind to v1. Entries `["epoch-chain-entry-v2",D,seq,prev,e,kind,data]` have global contiguous sequence/hash; `open` data `[Fe,T,U]` starts the next enrolling tree and fixes the predecessor's cut/grace times; `mint`/`append` data `[batch,minted,sealedSpent,count,root]` follow HISTORY per-epoch replay; `activate` data `[oldFinalCheckpointID,newActivationRoot,newCount]` closes the outgoing epoch and switches to the successor's current sealed root. The old ID binds the final signed state of the predecessor (v1 final for the first switch). Subsequent Mint and Append entries can advance the active epoch. Reject gaps, duplicate opens or activations, writes to closed trees and actions inconsistent with the schedule. Sign `["epoch-chain-checkpoint-v2",D,genesisHash,length,headHash]`; replay from anchored genesis to recover every epoch's ordered list, counts, state and schedule. The one global prefix orders interleaved renewal and activation, at the cost of growth across epochs: total-chain capacity and snapshot/archival rules would need their own profile before adoption.

For both, pin exact verified payloads, not just a matching Merkle root. In the separate design, keep epoch-local frontiers **and** schedule/cut chain tip; in the single design, retain the v1 anchor and global frontier. Validate the stored pin, replay the candidate through its pinned prefix(es), compare coordinates, heads, counts and payloads, then CAS the whole pin record against the original bytes. On conflict retry from the new pin. Never replace a pin by a longer fork, switch manifest on a redirect, or treat missing storage as freshness. Recover trust fingerprint and a recent checkpoint/transition ID independently after loss. Two incompatible signed schedules for the same predecessor, conflicting cuts, or divergent signed log prefixes are evidence when compared; retain signed envelopes and replay data. Neither design detects an isolated split view without comparison, nor distinguishes silence from an unpublished renewal.

## Short epochs and rolling onboarding

- **Quarterly cuts.** A known person can be denied the next invitation without identifying their old leaf. Their old credential can authorize fresh writes until the cut, a residual window of up to roughly one quarter, plus the fixed grace for previously issued tickets. Align cuts to period boundaries and automate renewal delivery, handoff sealing and pin publication. More frequent cuts increase issuance and recovery work and can shrink the active anonymity set if renewals and batches are small.
- **Active Append seals.** Admit first-time members as well as renewals. A seal adds a new authenticated checkpoint and keeps prior checkpoints available for verifying historical actions and ticket references. Start with latest-root authorization for fresh writes, as modeled. A deployment that needs time to finish proofs may accept the immediate predecessor for a short, fixed interval from supersession, only across authenticated Append-only growth within the active epoch and current period. Expire at the earliest of the interval end, period end or epoch cut. Use a signed checkpoint and committed acceptance policy. A later Append cannot refresh the earlier root's grace. Either eligible root must spend the same slot because the scope and ledger key are independent of the root.
- **Operational sufficiency.** Board moderation can hide content and close associated active workflow where policy permits. Sponsor revocation stops future grants from that sponsor, and issued bearer grants retain their expiry or cancellation rules. Keep the human renewal and rolling issuance decisions aligned so another sponsor cannot simply readmit a known excluded person. This covers visible abuse and renewal exclusion if the remaining quarter of fresh-action authority is acceptable. Within-budget anonymous repeat abuse that evades moderation remains a gap, as does private harm after delivery. Use the [revocation decision and escalation criteria](../revocation/README.md) for those cases.

## Executable evidence

From the repository root:

```sh
nix develop --command tlc -workers 1 -metadir "$(mktemp -d)" spikes/epochs/EpochMembership.tla
```

TLC 2.19 with one worker completed in **25 seconds** with **2,416,301 generated**, **545,903 distinct**, **0 queued**, **depth 25** and **zero errors**. The config checks `ExpelledCannotActInNewEpoch`, `RootPolicyConsistent`, `NoCrossEpochBudgetResetOrLeak`, `InFlightCompletionBounded` and `CompletionCannotSpawn`. Root policy checks both the historical membership of each action's root and the transition that commits it, including append-only checkpoint history and active-root selection. Budget policy checks the slot limit and preserves spend history on every transition.

Run the existential check from the repository root with a separate config.

```sh
witness=$(mktemp -d)
cp spikes/epochs/EpochMembership.tla spikes/epochs/EpochMembership.cfg "$witness/"
printf '\nINVARIANT NeverMixedOutcome\n' >> "$witness/EpochMembership.cfg"
nix develop --command tlc -workers 1 -metadir "$(mktemp -d)" \
  -config "$witness/EpochMembership.cfg" "$witness/EpochMembership.tla"
```

TLC reported the expected `NeverMixedOutcome` violation at **state 16** (exit **12**, **270,257 generated**, **95,841 distinct**, **39,599 queued**, **depth 16**, **3 seconds**). In one trace:

1. Alice and Bob seal into epoch 0. Alice posts and Bob commits a response.
2. Alice alone enrolls in epoch 1 before activation and posts against its activation checkpoint `<<1,1>>`.
3. Carol redeems after activation. A rolling Append changes the epoch-1 set from `{Alice}` to `{Alice, Carol}`. Carol posts against `<<1,2>>`, and Alice's earlier action retains its `<<1,1>>` reference.
4. Bob completes his epoch-0 response ticket during grace. He remains outside epoch 1, and epoch 0 retires.

The model has three ghost actors, up to any two in the imported epoch-0 checkpoint and all three eligible for epoch 1. It batches preactivation enrollment and explores arbitrary rolling batches after activation. It uses one period and one slot per epoch, kind and actor. Checkpoint ordinals and member sets model verified history. Spend and completion ordinals make duplicate acceptance observable, and slot consumption is independent of the root. The finite model covers acceptance and grace while abstracting hashes, proof and ticket-key possession, old-root cache expiry, individual deadlines, invitation delivery, and history forks. Stuttering is allowed.
