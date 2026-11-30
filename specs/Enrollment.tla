----------------------------- MODULE Enrollment -----------------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Ops, Invites, Grant
Members == {"m1", "m2"}
Keys == {"k1", "k2", "k3", "k4"}
Enrolls == Ops \cap {"e1", "e2"}
Rotations == Ops \cap {"r1", "r2"}
Owner(o) == IF o = "e2" THEN "m2" ELSE "m1"
NewKey(o) == CASE o = "e1" -> "k1" [] o = "e2" -> "k2"
                 [] o = "r1" -> "k3" [] OTHER -> "k4"
\* Both enrollment attempts race for the same invitation.
Invite(o) == "i1"
ExpectedKey(o) == IF o \in Rotations THEN "k1" ELSE "none"
ExpectedHead(o) == IF o \in Rotations THEN "e1" ELSE "none"

VARIABLES issued, cancelled, expired, sponsorRevoked, spent, members, revoked,
          active, head, phase, backups, pins, tombstones, checked, received, up,
          admitted, rotated, lostReply
vars == <<issued, cancelled, expired, sponsorRevoked, spent, members, revoked,
          active, head, phase, backups, pins, tombstones, checked, received, up,
          admitted, rotated, lostReply>>
\* admitted/rotated/lostReply are specification history, NOT retained graph data.
Init ==
  /\ issued = {} /\ cancelled = {} /\ expired = FALSE
  /\ sponsorRevoked = FALSE /\ spent = {} /\ members = {} /\ revoked = {}
  /\ active = [m \in Members |-> "none"]
  /\ head = [m \in Members |-> "none"]
  /\ phase = [o \in Ops |-> "new"]
  /\ backups = {} /\ pins = {} /\ tombstones = {} /\ checked = {}
  /\ received = {} /\ up = TRUE
  /\ admitted = {} /\ rotated = {} /\ lostReply = FALSE

Issue(i) ==
  /\ up /\ ~sponsorRevoked /\ i \notin issued /\ Cardinality(issued) < Grant
  /\ issued' = issued \cup {i}
  /\ UNCHANGED <<cancelled, expired, sponsorRevoked, spent, members, revoked,
       active, head, phase, backups, pins, tombstones, checked, received, up,
       admitted, rotated, lostReply>>
Cancel(i) ==
  /\ up /\ i \in issued /\ i \notin cancelled
  /\ cancelled' = cancelled \cup {i}
  /\ UNCHANGED <<issued, expired, sponsorRevoked, spent, members, revoked,
       active, head, phase, backups, pins, tombstones, checked, received, up,
       admitted, rotated, lostReply>>
Expire ==
  /\ ~expired /\ expired' = TRUE
  /\ UNCHANGED <<issued, cancelled, sponsorRevoked, spent, members, revoked,
       active, head, phase, backups, pins, tombstones, checked, received, up,
       admitted, rotated, lostReply>>
RevokeSponsor ==
  /\ up /\ ~sponsorRevoked /\ sponsorRevoked' = TRUE
  /\ UNCHANGED <<issued, cancelled, expired, spent, members, revoked,
       active, head, phase, backups, pins, tombstones, checked, received, up,
       admitted, rotated, lostReply>>
Revoke(m) ==
  /\ up /\ m \in members \ revoked /\ revoked' = revoked \cup {m}
  /\ UNCHANGED <<issued, cancelled, expired, sponsorRevoked, spent, members,
       active, head, phase, backups, pins, tombstones, checked, received, up,
       admitted, rotated, lostReply>>

\* The honest client has confirmed its fresh phrase and round-tripped ciphertext.
\* Storage persists AND pins exact immutable bytes, separately from issuer commit.
Prepare(o) ==
  /\ phase[o] = "new"
  /\ phase' = [phase EXCEPT ![o] = "prepared"]
  /\ backups' = backups \cup {o} /\ pins' = pins \cup {o}
  /\ UNCHANGED <<issued, cancelled, expired, sponsorRevoked, spent, members,
       revoked, active, head, tombstones, checked, received, up,
       admitted, rotated, lostReply>>
Check(o) ==
  /\ up /\ phase[o] = "prepared" /\ o \in backups \cap pins
  /\ o \notin checked /\ checked' = checked \cup {o}
  /\ UNCHANGED <<issued, cancelled, expired, sponsorRevoked, spent, members,
       revoked, active, head, phase, backups, pins, tombstones, received, up,
       admitted, rotated, lostReply>>
Eligible(o) ==
  IF o \in Enrolls
  THEN /\ Invite(o) \in issued \ (spent \cup cancelled)
       /\ ~expired /\ ~sponsorRevoked /\ Owner(o) \notin members
  ELSE /\ Owner(o) \in members \ revoked
       /\ active[Owner(o)] = ExpectedKey(o)
       /\ head[Owner(o)] = ExpectedHead(o)
Commit(o) ==
  /\ up /\ phase[o] = "prepared" /\ o \in checked /\ Eligible(o)
  /\ o \in backups \cap pins
  /\ phase' = [phase EXCEPT ![o] = "committed"]
  /\ members' = members \cup {Owner(o)}
  /\ active' = [active EXCEPT ![Owner(o)] = NewKey(o)]
  /\ head' = [head EXCEPT ![Owner(o)] = o]
  /\ spent' = IF o \in Enrolls THEN spent \cup {Invite(o)} ELSE spent
  /\ admitted' = IF o \in Enrolls THEN admitted \cup {o} ELSE admitted
  /\ rotated' = IF o \in Rotations THEN rotated \cup {o} ELSE rotated
  /\ UNCHANGED <<issued, cancelled, expired, sponsorRevoked, revoked,
       backups, pins, tombstones, checked, received, up, lostReply>>
Abort(o) ==
  /\ up /\ phase[o] = "prepared"
  /\ phase' = [phase EXCEPT ![o] = "aborted"]
  /\ UNCHANGED <<issued, cancelled, expired, sponsorRevoked, spent, members,
       revoked, active, head, backups, pins, tombstones, checked, received, up,
       admitted, rotated, lostReply>>
\* A durable decision releases only its own pin. Committed head remains protected.
Finalize(o) ==
  /\ up /\ phase[o] \in {"committed", "aborted"} /\ o \in pins
  /\ pins' = pins \ {o}
  /\ tombstones' = IF phase[o] = "aborted" THEN tombstones \cup {o}
       ELSE IF o \in Rotations THEN tombstones \cup {ExpectedHead(o)}
       ELSE tombstones
  /\ UNCHANGED <<issued, cancelled, expired, sponsorRevoked, spent, members,
       revoked, active, head, phase, backups, checked, received, up,
       admitted, rotated, lostReply>>
Delete(o) ==
  /\ o \in (backups \cap tombstones) \ pins
  /\ \A m \in members : head[m] # o
  /\ backups' = backups \ {o}
  /\ UNCHANGED <<issued, cancelled, expired, sponsorRevoked, spent, members,
       revoked, active, head, phase, pins, tombstones, checked, received, up,
       admitted, rotated, lostReply>>
\* Fresh proof of the CURRENT key retrieves own credential, without invitation.
Fetch(m) ==
  /\ up /\ m \in members \ revoked /\ head[m] \notin received
  /\ received' = received \cup {head[m]}
  /\ UNCHANGED <<issued, cancelled, expired, sponsorRevoked, spent, members,
       revoked, active, head, phase, backups, pins, tombstones, checked, up,
       admitted, rotated, lostReply>>
Crash ==
  /\ up /\ up' = FALSE /\ checked' = {}
  /\ lostReply' = (lostReply \/ (\E m \in members : head[m] \notin received))
  /\ UNCHANGED <<issued, cancelled, expired, sponsorRevoked, spent, members,
       revoked, active, head, phase, backups, pins, tombstones, received,
       admitted, rotated>>
Restart ==
  /\ ~up /\ up' = TRUE
  /\ UNCHANGED <<issued, cancelled, expired, sponsorRevoked, spent, members,
       revoked, active, head, phase, backups, pins, tombstones, checked, received,
       admitted, rotated, lostReply>>
Next ==
  \/ \E i \in Invites : Issue(i) \/ Cancel(i)
  \/ Expire \/ RevokeSponsor
  \/ \E m \in Members : Revoke(m) \/ Fetch(m)
  \/ \E o \in Ops : Prepare(o) \/ Check(o) \/ Commit(o) \/ Abort(o)
                      \/ Finalize(o) \/ Delete(o)
  \/ Crash \/ Restart
SafetySpec == Init /\ [][Next]_vars
Spec == SafetySpec /\ <>[]up
        /\ \A o \in Ops : WF_vars(Abort(o)) /\ WF_vars(Finalize(o))
                           /\ WF_vars(Delete(o))
        /\ \A m \in Members : WF_vars(Fetch(m))

TypeOK ==
  /\ issued \subseteq Invites /\ spent \subseteq issued /\ cancelled \subseteq issued
  /\ members \subseteq Members /\ revoked \subseteq members
  /\ active \in [Members -> Keys \cup {"none"}]
  /\ head \in [Members -> Ops \cup {"none"}]
  /\ phase \in [Ops -> {"new", "prepared", "committed", "aborted"}]
  /\ backups \subseteq Ops /\ pins \subseteq backups /\ tombstones \subseteq Ops
  /\ checked \subseteq Ops /\ received \subseteq Ops
  /\ admitted \subseteq Enrolls /\ rotated \subseteq Rotations
  /\ up \in BOOLEAN /\ expired \in BOOLEAN /\ sponsorRevoked \in BOOLEAN
  /\ lostReply \in BOOLEAN
BoundedGrants == Cardinality(issued) <= Grant
OneAdmission == \A a,b \in admitted : Invite(a) = Invite(b) => a = b
StablePrincipal == members = {Owner(o) : o \in admitted}
ActiveBackup == \A m \in members :
  /\ head[m] \in backups /\ phase[head[m]] = "committed"
  /\ active[m] = NewKey(head[m])
NoEarlyReply == \A o \in received : phase[o] = "committed"
NoResurrection == \A o \in admitted \cup rotated : phase[o] = "committed"
SingleRotation == Cardinality(rotated) <= 1
PinSafety == \A o \in Ops : phase[o] = "prepared" => o \in pins \cap backups
PreparedResolves == \A o \in Ops : (phase[o] = "prepared") ~> (phase[o] # "prepared")
Finalized == \A o \in Ops :
  (phase[o] \in {"committed", "aborted"}) ~> (o \notin pins)
ResultRecoverable == \A m \in Members :
  (m \in members) ~> (m \in revoked \/ head[m] \in received)
CommitRechecksEligibility == [][\A o \in Ops :
  (phase[o] # "committed" /\ phase'[o] = "committed") => Eligible(o)]_vars
NoAllowanceRefund == [][issued \subseteq issued']_vars
\* Deliberately false properties: expected witnesses, not guarantees.
NeverAdmit == admitted = {}
NeverRotate == rotated = {}
NeverLoseReply == ~lostReply
NeverDelete == tombstones \subseteq backups
=============================================================================
