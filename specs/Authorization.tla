-------------------------- MODULE Authorization -----------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Challenges, Deployments, Keys
VARIABLES issued, signed, expired, used, accepted, revoked
vars == <<issued, signed, expired, used, accepted, revoked>>
Domain(c) == IF c = "c1" THEN "d1" ELSE "d2"
Owner(c) == IF c = "c1" THEN "k1" ELSE "k2"
Purpose(c) == IF c = "c1" THEN "enroll" ELSE "rotate"
Purposes == {"enroll", "rotate"}
\* Challenge ID also names an immutable request digest in this abstraction.
Init ==
  /\ issued = {} /\ signed = {} /\ expired = {} /\ used = {}
  /\ accepted = {} /\ revoked = {}
Issue(c) ==
  /\ c \notin issued /\ issued' = issued \cup {c}
  /\ UNCHANGED <<signed, expired, used, accepted, revoked>>
Sign(c) ==
  /\ c \in issued \ signed /\ signed' = signed \cup {c}
  /\ UNCHANGED <<issued, expired, used, accepted, revoked>>
Expire(c) ==
  /\ c \in issued \ expired /\ expired' = expired \cup {c}
  /\ UNCHANGED <<issued, signed, used, accepted, revoked>>
Revoke(k) ==
  /\ k \notin revoked /\ revoked' = revoked \cup {k}
  /\ UNCHANGED <<issued, signed, expired, used, accepted>>
\* An adversary may submit any captured signature with any claimed bindings.
Submit(c,d,k,p) ==
  /\ c \in signed \ (expired \cup used) /\ k \notin revoked
  /\ d = Domain(c) /\ k = Owner(c) /\ p = Purpose(c)
  /\ used' = used \cup {c}
  /\ accepted' = accepted \cup {<<c,d,k,p>>}
  /\ UNCHANGED <<issued, signed, expired, revoked>>
Next ==
  \/ \E c \in Challenges : Issue(c) \/ Sign(c) \/ Expire(c)
  \/ \E k \in Keys : Revoke(k)
  \/ \E c \in Challenges, d \in Deployments, k \in Keys, p \in Purposes :
       Submit(c,d,k,p)
Spec == Init /\ [][Next]_vars
TypeOK ==
  /\ issued \subseteq Challenges /\ signed \subseteq issued
  /\ expired \subseteq issued /\ used \subseteq signed /\ revoked \subseteq Keys
  /\ accepted \subseteq (Challenges \X Deployments \X Keys \X Purposes)
BoundAuthorization == \A a \in accepted :
  /\ a[2] = Domain(a[1]) /\ a[3] = Owner(a[1]) /\ a[4] = Purpose(a[1])
NoReplay == Cardinality(accepted) = Cardinality(used)
RecheckAtAcceptance == [][\A a \in accepted' \ accepted :
  a[1] \notin expired /\ a[3] \notin revoked]_vars
NeverAccepted == accepted = {}
=============================================================================
