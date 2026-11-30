------------------------------- MODULE Vault --------------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Devices
VARIABLES revision, head, base, phase, stored, pinned, tombstones,
          receipts, up, committed, authorized, lost
vars == <<revision, head, base, phase, stored, pinned, tombstones,
          receipts, up, committed, authorized, lost>>
\* One deployment/member, two authenticated writers, one immutable proposal each.
\* The initial durable backup is version "initial"; proposals are device IDs.
Init ==
  /\ revision = 0 /\ head = "initial"
  /\ base = [d \in Devices |-> 0]
  /\ phase = [d \in Devices |-> "new"]
  /\ stored = {"initial"} /\ pinned = {} /\ tombstones = {}
  /\ receipts = {} /\ up = TRUE /\ committed = {}
  /\ authorized = TRUE /\ lost = FALSE
ReadRevision(d) ==
  /\ up /\ phase[d] \in {"new", "rejected"} /\ base[d] # revision
  /\ base' = [base EXCEPT ![d] = revision]
  /\ phase' = [phase EXCEPT ![d] = "new"]
  /\ UNCHANGED <<revision, head, stored, pinned, tombstones, receipts, up,
                 committed, authorized, lost>>
Upload(d) ==
  /\ phase[d] = "new"
  /\ stored' = stored \cup {d} /\ pinned' = pinned \cup {d}
  /\ phase' = [phase EXCEPT ![d] = "pending"]
  /\ UNCHANGED <<revision, head, base, tombstones, receipts, up,
                 committed, authorized, lost>>
Save(d) ==
  /\ up /\ authorized /\ phase[d] = "pending" /\ base[d] = revision
  /\ d \in stored \cap pinned
  /\ revision' = revision + 1 /\ head' = d
  /\ tombstones' = tombstones \cup {head}
  /\ phase' = [phase EXCEPT ![d] = "committed"]
  /\ committed' = committed \cup {d}
  /\ UNCHANGED <<base, stored, pinned, receipts, up, authorized, lost>>
Reject(d) ==
  /\ up /\ phase[d] = "pending" /\ (~authorized \/ base[d] # revision)
  /\ phase' = [phase EXCEPT ![d] = "rejected"]
  /\ UNCHANGED <<revision, head, base, stored, pinned, tombstones, receipts, up,
                 committed, authorized, lost>>
Finalize(d) ==
  /\ up /\ phase[d] \in {"committed", "rejected"} /\ d \in pinned
  /\ pinned' = pinned \ {d}
  /\ UNCHANGED <<revision, head, base, phase, stored, tombstones, receipts, up,
                 committed, authorized, lost>>
Reply(d) ==
  /\ up /\ phase[d] = "committed" /\ d \notin receipts
  /\ receipts' = receipts \cup {d}
  /\ UNCHANGED <<revision, head, base, phase, stored, pinned, tombstones, up,
                 committed, authorized, lost>>
Delete(v) ==
  /\ v \in (stored \cap tombstones) \ pinned /\ v # head
  /\ stored' = stored \ {v}
  /\ UNCHANGED <<revision, head, base, phase, pinned, tombstones, receipts, up,
                 committed, authorized, lost>>
\* Key rotation/revocation makes these old-key writers unauthorized.
DisableOldKey ==
  /\ authorized /\ authorized' = FALSE
  /\ UNCHANGED <<revision, head, base, phase, stored, pinned, tombstones, receipts,
                 up, committed, lost>>
Crash ==
  /\ up /\ up' = FALSE /\ lost' = (lost \/ (committed \ receipts # {}))
  /\ UNCHANGED <<revision, head, base, phase, stored, pinned, tombstones, receipts,
                 committed, authorized>>
Restart ==
  /\ ~up /\ up' = TRUE
  /\ UNCHANGED <<revision, head, base, phase, stored, pinned, tombstones, receipts,
                 committed, authorized, lost>>
Next ==
  \/ \E d \in Devices : ReadRevision(d) \/ Upload(d) \/ Save(d) \/ Reject(d)
                         \/ Finalize(d) \/ Reply(d)
  \/ \E v \in Devices \cup {"initial"} : Delete(v)
  \/ DisableOldKey \/ Crash \/ Restart
SafetySpec == Init /\ [][Next]_vars
Spec == SafetySpec /\ <>[]up
  /\ \A d \in Devices : WF_vars(Save(d)) /\ WF_vars(Reject(d))
                        /\ WF_vars(Finalize(d)) /\ WF_vars(Reply(d))
TypeOK ==
  /\ revision \in 0..Cardinality(Devices)
  /\ head \in stored /\ stored \subseteq Devices \cup {"initial"}
  /\ pinned \subseteq stored /\ tombstones \subseteq Devices \cup {"initial"}
  /\ base \in [Devices -> 0..Cardinality(Devices)]
  /\ phase \in [Devices -> {"new", "pending", "committed", "rejected"}]
  /\ receipts \subseteq committed /\ committed \subseteq Devices
  /\ up \in BOOLEAN /\ authorized \in BOOLEAN /\ lost \in BOOLEAN
NoLostUpdate == revision = Cardinality(committed)
DistinctBases == \A a,b \in committed : base[a] = base[b] => a = b
PinnedPending == \A d \in Devices : phase[d] = "pending" => d \in pinned \cap stored
HeadDurable == head \in stored
NoEarlyReceipt == \A d \in receipts : phase[d] = "committed"
PendingResolves == \A d \in Devices :
  (phase[d] = "pending") ~> (phase[d] # "pending")
ReplyRecoverable == \A d \in Devices : (d \in committed) ~> (d \in receipts)
OnlyCurrentKeyWrites == [][(revision' # revision) => authorized]_vars
NeverConflict == \A d \in Devices : phase[d] # "rejected"
NeverReconcile == revision < 2
NeverLoseReply == ~lost
=============================================================================
