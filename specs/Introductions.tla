--------------------------- MODULE Introductions ----------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS People, Requests, Limit
Pairs == {<<"a", "b", r>> : r \in Requests}
VARIABLES members, paid, posts, opted, responses, packages, consent,
          committed, available, learned, closed, running, nullifiers
vars == <<members, paid, posts, opted, responses, packages, consent,
          committed, available, learned, closed, running, nullifiers>>
Init ==
  /\ members = People /\ paid = {} /\ posts = {} /\ opted = {}
  /\ responses = {} /\ packages = {} /\ consent = {}
  /\ committed = {} /\ available = {} /\ learned = {} /\ closed = {}
  /\ running = TRUE /\ nullifiers = {}
\* One category/epoch. Tokens abstract a verified member proof with a bounded
\* public slot. Owner identities here are model knowledge, not exposed handles.
Subscribe(p) ==
  /\ p \in members \ paid /\ paid' = paid \cup {p}
  /\ UNCHANGED <<members, posts, opted, responses, packages, consent, committed,
       available, learned, closed, running, nullifiers>>
OptIn(p) ==
  /\ p \in members \ opted /\ opted' = opted \cup {p}
  /\ UNCHANGED <<members, paid, posts, responses, packages, consent, committed,
       available, learned, closed, running, nullifiers>>
Post(p,r,k) ==
  /\ running /\ p \in members \cap paid /\ r \notin {x[2] : x \in posts}
  /\ <<p,k>> \notin nullifiers
  /\ posts' = posts \cup {<<p,r>>}
  /\ nullifiers' = nullifiers \cup {<<p,k>>}
  /\ UNCHANGED <<members, paid, opted, responses, packages, consent, committed,
       available, learned, closed, running>>
Respond(h) ==
  /\ running /\ h \notin responses
  /\ h[2] \in opted \cap members /\ h[1] # h[2]
  /\ <<h[1],h[3]>> \in posts
  /\ responses' = responses \cup {h}
  /\ UNCHANGED <<members, paid, posts, opted, packages, consent, committed,
       available, learned, closed, running, nullifiers>>
Sides(h) == {h[1],h[2]}
Deposit(h,p) ==
  /\ running /\ h \in responses \ closed /\ <<h,p>> \notin packages
  /\ packages' = packages \cup {<<h,p>>}
  /\ UNCHANGED <<members, paid, posts, opted, responses, consent, committed,
       available, learned, closed, running, nullifiers>>
\* Consent authenticates the pair and BOTH immutable package commitments.
Accept(h,p) ==
  /\ running /\ h \in responses \ closed
  /\ \A q \in Sides(h) : <<h,q>> \in packages
  /\ <<h,p>> \notin consent /\ consent' = consent \cup {<<h,p>>}
  /\ UNCHANGED <<members, paid, posts, opted, responses, packages, committed,
       available, learned, closed, running, nullifiers>>
Commit(h) ==
  /\ running /\ h \in responses \ (closed \cup committed)
  /\ \A p \in Sides(h) : <<h,p>> \in consent \cap packages
  /\ committed' = committed \cup {h}
  /\ UNCHANGED <<members, paid, posts, opted, responses, packages, consent,
       available, learned, closed, running, nullifiers>>
\* Atomic authorization is distinct from delivery; both packages become available.
Release(h) ==
  /\ running /\ h \in committed \ available
  /\ available' = available \cup {h}
  /\ UNCHANGED <<members, paid, posts, opted, responses, packages, consent,
       committed, learned, closed, running, nullifiers>>
Read(h,p) ==
  /\ h \in available /\ <<h,p>> \notin learned
  /\ learned' = learned \cup {<<h,p>>}
  /\ UNCHANGED <<members, paid, posts, opted, responses, packages, consent,
       committed, available, closed, running, nullifiers>>
Close(h) ==
  /\ h \in responses \ closed /\ closed' = closed \cup {h}
  /\ packages' = IF h \in committed THEN packages
                ELSE {x \in packages : x[1] # h}
  /\ UNCHANGED <<members, paid, posts, opted, responses, consent, committed,
       available, learned, running, nullifiers>>
Crash ==
  /\ running /\ running' = FALSE
  /\ UNCHANGED <<members, paid, posts, opted, responses, packages, consent,
       committed, available, learned, closed, nullifiers>>
Restart ==
  /\ ~running /\ running' = TRUE
  /\ UNCHANGED <<members, paid, posts, opted, responses, packages, consent,
       committed, available, learned, closed, nullifiers>>
Next ==
  \/ \E p \in People : Subscribe(p) \/ OptIn(p)
  \/ \E p \in People, r \in Requests, k \in 1..Limit : Post(p,r,k)
  \/ \E h \in Pairs : Respond(h) \/ Commit(h) \/ Release(h) \/ Close(h)
       \/ \E p \in Sides(h) : Deposit(h,p) \/ Accept(h,p) \/ Read(h,p)
  \/ Crash \/ Restart
SafetySpec == Init /\ [][Next]_vars
Spec == SafetySpec /\ <>[]running /\ \A h \in Pairs : WF_vars(Release(h))
TypeOK ==
  /\ members \subseteq People /\ paid \subseteq members /\ opted \subseteq members
  /\ posts \subseteq (People \X Requests)
  /\ responses \subseteq Pairs /\ closed \subseteq responses
  /\ committed \subseteq responses /\ available \subseteq committed
  /\ packages \subseteq (Pairs \X People) /\ consent \subseteq (Pairs \X People)
  /\ learned \subseteq (Pairs \X People) /\ running \in BOOLEAN
  /\ nullifiers \subseteq (People \X (1..Limit))
PaidMemberRequests == \A x \in posts : x[1] \in paid \cap members
BoundedRequests == \A p \in People : Cardinality({x \in posts : x[1] = p}) <= Limit
MutualConsent == \A h \in committed : \A p \in Sides(h) : <<h,p>> \in consent
CommittedCustody == \A h \in committed : \A p \in Sides(h) : <<h,p>> \in packages
NoEarlyDisclosure == \A x \in learned : x[1] \in committed \cap available
PairScoped == \A x \in learned : x[2] \in Sides(x[1])
VoluntaryResponses == \A h \in responses : h[2] \in opted
ReleaseSurvivesClose == \A h \in Pairs : (h \in committed) ~> (h \in available)
NeverReveal == learned = {}
NeverCloseCommitted == committed \cap closed = {}
=============================================================================
