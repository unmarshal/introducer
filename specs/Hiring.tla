------------------------------ MODULE Hiring ------------------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Applicants, Companies, Attempts,
          OpenCap, DisclosureBudget, MaxTime, Timeout, CredentialLifetime

Actors == Applicants \cup Companies
Handshakes == Applicants \X Companies \X Attempts
Applicant(h) == h[1]
Company(h) == h[2]
Pair(h) == {Applicant(h), Company(h)}
Phases == {"idle", "interest", "accepted", "prepared", "committed", "closed"}
ContactStates == {"none", "live", "used", "dead"}
Min(x, y) == IF x < y THEN x ELSE y

ASSUME /\ Applicants # {}
       /\ Companies # {}
       /\ Applicants \cap Companies = {}
       /\ Attempts # {}
       /\ OpenCap \in Nat \ {0}
       /\ DisclosureBudget \in Nat \ {0}
       /\ MaxTime \in Nat \ {0}
       /\ Timeout \in Nat \ {0}
       /\ CredentialLifetime \in Nat \ {0}

VARIABLES now, vetted, revoked, expires, phase, deadline,
          consent, prepared, committed, spent,
          released, learned, contact

vars == <<now, vetted, revoked, expires, phase, deadline,
          consent, prepared, committed, spent, released, learned, contact>>

Live(x) == x \in vetted \ revoked /\ now < expires[x]
Open(h) == phase[h] \notin {"idle", "closed"}
Reserved(x, h) ==
    Open(h) /\ (x = Company(h) \/
               (x = Applicant(h) /\ phase[h] # "interest"))
Slots(x) == Cardinality({h \in Handshakes : Reserved(x, h)})
Charges(x) == Cardinality({h \in committed : x \in Pair(h)})
BothReleased(h) == released[h] = Pair(h)
Uncommitted(h) == h \notin committed
Affected(h) == Pair(h) \cap revoked # {}
BeforeDeadline(h) == now < deadline[h]

\* released[h] and learned[h] contain RECIPIENTS, not disclosed subjects.
\* Company(h) in released[h] means the applicant identity is available.
Init ==
    /\ now = 0
    /\ vetted = {}
    /\ revoked = {}
    /\ expires = [x \in Actors |-> 0]
    /\ phase = [h \in Handshakes |-> "idle"]
    /\ deadline = [h \in Handshakes |-> 0]
    /\ consent = [h \in Handshakes |-> {}]
    /\ prepared = {}
    /\ committed = {}
    /\ spent = [x \in Actors |-> 0]
    /\ released = [h \in Handshakes |-> {}]
    /\ learned = [h \in Handshakes |-> {}]
    /\ contact = [h \in Handshakes |-> "none"]

Vet(x) ==
    /\ x \notin vetted
    /\ now < MaxTime
    /\ vetted' = vetted \cup {x}
    /\ expires' = [expires EXCEPT
                      ![x] = Min(now + CredentialLifetime, MaxTime)]
    /\ UNCHANGED <<now, revoked, phase, deadline, consent, prepared,
                   committed, spent, released, learned, contact>>

Renew(x) ==
    /\ x \in vetted \ revoked
    /\ now < MaxTime
    /\ expires[x] < Min(now + CredentialLifetime, MaxTime)
    /\ expires' = [expires EXCEPT
                      ![x] = Min(now + CredentialLifetime, MaxTime)]
    /\ UNCHANGED <<now, vetted, revoked, phase, deadline, consent, prepared,
                   committed, spent, released, learned, contact>>

Revoke(x) ==
    /\ x \in vetted \ revoked
    /\ revoked' = revoked \cup {x}
    \* Make board-mediated contacts unusable atomically with revocation.
    /\ contact' = [h \in Handshakes |->
          IF x \in Pair(h) /\ contact[h] = "live"
          THEN "dead" ELSE contact[h]]
    /\ UNCHANGED <<now, vetted, expires, phase, deadline, consent, prepared,
                   committed, spent, released, learned>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<vetted, revoked, expires, phase, deadline, consent,
                   prepared, committed, spent, released, learned, contact>>

Interest(h) ==
    /\ phase[h] = "idle"
    /\ \A x \in Pair(h) : Live(x)
    /\ Slots(Company(h)) < OpenCap
    /\ phase' = [phase EXCEPT ![h] = "interest"]
    /\ deadline' = [deadline EXCEPT ![h] = Min(now + Timeout, MaxTime)]
    /\ consent' = [consent EXCEPT ![h] = {Company(h)}]
    /\ UNCHANGED <<now, vetted, revoked, expires, prepared,
                   committed, spent, released, learned, contact>>

Accept(h) ==
    /\ phase[h] = "interest"
    /\ BeforeDeadline(h)
    /\ \A x \in Pair(h) : Live(x)
    /\ Slots(Applicant(h)) < OpenCap
    /\ phase' = [phase EXCEPT ![h] = "accepted"]
    /\ consent' = [consent EXCEPT ![h] = Pair(h)]
    /\ UNCHANGED <<now, vetted, revoked, expires, deadline, prepared,
                   committed, spent, released, learned, contact>>

Prepare(h) ==
    /\ phase[h] = "accepted"
    /\ BeforeDeadline(h)
    /\ \A x \in Pair(h) : Live(x)
    \* Ideal proof verification and recipient-bound durable preparation.
    /\ prepared' = prepared \cup {h}
    /\ phase' = [phase EXCEPT ![h] = "prepared"]
    /\ UNCHANGED <<now, vetted, revoked, expires, deadline, consent,
                   committed, spent, released, learned, contact>>

Commit(h) ==
    /\ phase[h] = "prepared"
    /\ h \in prepared
    /\ consent[h] = Pair(h)
    /\ BeforeDeadline(h)
    /\ \A x \in Pair(h) : Live(x) /\ spent[x] < DisclosureBudget
    /\ committed' = committed \cup {h}
    /\ spent' = [x \in Actors |->
                    IF x \in Pair(h) THEN spent[x] + 1 ELSE spent[x]]
    /\ phase' = [phase EXCEPT ![h] = "committed"]
    /\ UNCHANGED <<now, vetted, revoked, expires, deadline, consent,
                   prepared, released, learned, contact>>

ReleaseApplicant(h) ==
    /\ h \in committed
    /\ Company(h) \notin released[h]
    /\ released' = [released EXCEPT ![h] = @ \cup {Company(h)}]
    \* No live-credential, open-phase, or counterparty-cooperation guard.
    /\ UNCHANGED <<now, vetted, revoked, expires, phase, deadline,
                   consent, prepared, committed, spent, learned, contact>>

ReleaseCompany(h) ==
    /\ h \in committed
    /\ Company(h) \in released[h]
    /\ Applicant(h) \notin released[h]
    /\ released' = [released EXCEPT ![h] = @ \cup {Applicant(h)}]
    /\ UNCHANGED <<now, vetted, revoked, expires, phase, deadline,
                   consent, prepared, committed, spent, learned, contact>>

Retrieve(h, x) ==
    /\ x \in released[h] \ learned[h]
    /\ learned' = [learned EXCEPT ![h] = @ \cup {x}]
    /\ UNCHANGED <<now, vetted, revoked, expires, phase, deadline,
                   consent, prepared, committed, spent, released, contact>>

MintContact(h) ==
    /\ phase[h] = "committed"
    /\ BothReleased(h)
    /\ BeforeDeadline(h)
    /\ \A x \in Pair(h) : Live(x)
    /\ contact[h] = "none"
    /\ contact' = [contact EXCEPT ![h] = "live"]
    /\ UNCHANGED <<now, vetted, revoked, expires, phase, deadline,
                   consent, prepared, committed, spent, released, learned>>

UseContact(h) ==
    /\ contact[h] = "live"
    /\ BeforeDeadline(h)
    /\ ~Affected(h)
    /\ contact' = [contact EXCEPT ![h] = "used"]
    /\ UNCHANGED <<now, vetted, revoked, expires, phase, deadline,
                   consent, prepared, committed, spent, released, learned>>

Close(h) ==
    /\ Open(h)
    /\ (Uncommitted(h) \/ Affected(h) \/ ~BeforeDeadline(h) \/
        contact[h] \in {"used", "dead"})
    /\ phase' = [phase EXCEPT ![h] = "closed"]
    /\ contact' = [contact EXCEPT
                     ![h] = IF @ = "live" THEN "dead" ELSE @]
    /\ UNCHANGED <<now, vetted, revoked, expires, deadline,
                   consent, prepared, committed, spent, released, learned>>

Next ==
    \/ Tick
    \/ \E x \in Actors : Vet(x) \/ Renew(x) \/ Revoke(x)
    \/ \E h \in Handshakes :
          Interest(h) \/ Accept(h) \/ Prepare(h) \/ Commit(h) \/
          ReleaseApplicant(h) \/ ReleaseCompany(h) \/
          MintContact(h) \/ UseContact(h) \/ Close(h) \/
          (\E x \in Pair(h) : Retrieve(h, x))

\* Participants need not accept, prepare, retrieve, or use a contact.
\* Trusted release and cleanup are weakly fair, even after closure.
Fairness ==
    /\ WF_vars(Tick)
    /\ \A h \in Handshakes :
          WF_vars(Close(h)) /\
          WF_vars(ReleaseApplicant(h)) /\
          WF_vars(ReleaseCompany(h))

Spec == Init /\ [][Next]_vars /\ Fairness

TypeOK ==
    /\ now \in 0..MaxTime
    /\ vetted \subseteq Actors
    /\ revoked \subseteq vetted
    /\ expires \in [Actors -> 0..MaxTime]
    /\ phase \in [Handshakes -> Phases]
    /\ deadline \in [Handshakes -> 0..MaxTime]
    /\ consent \in [Handshakes -> SUBSET Actors]
    /\ prepared \subseteq Handshakes
    /\ committed \subseteq Handshakes
    /\ spent \in [Actors -> 0..DisclosureBudget]
    /\ released \in [Handshakes -> SUBSET Actors]
    /\ learned \in [Handshakes -> SUBSET Actors]
    /\ contact \in [Handshakes -> ContactStates]

VettedParticipation ==
    \A h \in Handshakes : phase[h] # "idle" => Pair(h) \subseteq vetted
PairScopedDisclosure ==
    \A h \in Handshakes :
        /\ consent[h] \subseteq Pair(h)
        /\ released[h] \subseteq Pair(h)
        /\ learned[h] \subseteq released[h]
DisclosureRequiresCommitment ==
    \A h \in Handshakes : released[h] # {} => h \in committed
CommitmentRequiresMutualConsent ==
    \A h \in committed : consent[h] = Pair(h) /\ h \in prepared
ApplicantFirstRelease ==
    \A h \in Handshakes :
        Applicant(h) \in released[h] => Company(h) \in released[h]
OpenCapHolds == \A x \in Actors : Slots(x) <= OpenCap
DisclosureBudgetHolds ==
    \A x \in Actors :
        spent[x] = Charges(x) /\ spent[x] <= DisclosureBudget
ContactAfterBothReleases ==
    \A h \in Handshakes : contact[h] # "none" => BothReleased(h)
ContactSafety ==
    \A h \in Handshakes :
        contact[h] = "live" => phase[h] = "committed" /\ ~Affected(h)
ClosedSlotsFreed ==
    \A h \in Handshakes :
        phase[h] = "closed" => \A x \in Actors : ~Reserved(x, h)

CommitGate ==
    \A h \in committed' \ committed :
        /\ \A x \in Pair(h) : Live(x) /\ spent[x] < DisclosureBudget
        /\ consent[h] = Pair(h)
        /\ h \in prepared
        /\ BeforeDeadline(h)
CommitmentRequiresLiveCredentials == [][CommitGate]_vars

MonotonicState ==
    /\ revoked \subseteq revoked'
    /\ committed \subseteq committed'
    /\ \A x \in Actors : spent'[x] >= spent[x]
    /\ \A h \in Handshakes :
        /\ released[h] \subseteq released'[h]
        /\ learned[h] \subseteq learned'[h]
        /\ (phase[h] = "closed" => phase'[h] = "closed")
        /\ (contact[h] \in {"used", "dead"} => contact'[h] = contact[h])
IrreversibleState == [][MonotonicState]_vars

OrderedReleaseStep ==
    \A h \in Handshakes :
        Applicant(h) \in released'[h] \ released[h] =>
            Company(h) \in released[h]
StrictApplicantFirst == [][OrderedReleaseStep]_vars

RevokedHandshakesClose ==
    \A h \in Handshakes :
        (Open(h) /\ Affected(h)) ~> (phase[h] = "closed")
ExpiredHandshakesClose ==
    \A h \in Handshakes :
        (Open(h) /\ ~BeforeDeadline(h)) ~> (phase[h] = "closed")
AcceptedHandshakeResolves ==
    \A h \in Handshakes :
        (phase[h] \in {"accepted", "prepared"}) ~>
            (h \in committed \/ phase[h] = "closed")
ReciprocalReleaseCompletes ==
    \A h \in Handshakes : (h \in committed) ~> BothReleased(h)
ContactEventuallyDies ==
    \A h \in Handshakes :
        (contact[h] # "none") ~> (contact[h] \in {"used", "dead"})
StartedHandshakeEnds ==
    \A h \in Handshakes : (phase[h] # "idle") ~> (phase[h] = "closed")

\* Expected-failure checks expose regression-sensitive schedules.
NoReleaseAfterRevocation ==
    \A h \in Handshakes : Affected(h) => released[h] = {}
NoCommittedClosedPending ==
    \A h \in Handshakes :
        ~(h \in committed /\ phase[h] = "closed" /\ ~BothReleased(h))
NeverUseContact ==
    \A h \in Handshakes : contact[h] # "used"
NeverBudgetBlocked ==
    ~(\E h \in Handshakes :
        phase[h] = "prepared" /\ BeforeDeadline(h) /\
        (\A x \in Pair(h) : Live(x)) /\
        (\E x \in Pair(h) : spent[x] = DisclosureBudget))

=============================================================================
