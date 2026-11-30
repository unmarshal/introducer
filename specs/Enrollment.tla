---------------------------- MODULE Enrollment ----------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC
CONSTANTS Codes, Commitments
NoCode == "unknown"
NoRow == "none"
Elems(s) == {s[k] : k \in 1..Len(s)}
Orders(S) == {s \in [1..Cardinality(S) -> S] : Elems(s) = S}

\* Hashes/roots are collision-free structural values, NOT implementations.
RECURSIVE Leaves(_)
Leaves(v) == IF Len(v) = 0 THEN <<>>
             ELSE Leaves(SubSeq(v,1,Len(v)-1)) \o v[Len(v)].batch
Prefix(a,b) == Len(a) <= Len(b) /\ a = SubSeq(b,1,Len(a))
Minted(v) == IF Len(v) = 0 THEN 0 ELSE v[Len(v)].minted
Entry(v,b,m) == [prev |-> v, batch |-> b, minted |-> m,
                count |-> Len(Leaves(v) \o b), root |-> Leaves(v) \o b]
Valid(v) ==
  \A k \in 1..Len(v):
    LET e == v[k] p == SubSeq(v,1,k-1) IN
    /\ e.prev = p
    /\ e.root = Leaves(p) \o e.batch
    /\ e.count = Len(e.root)
    /\ Cardinality(Elems(e.root)) = Len(e.root)
    /\ e.count <= e.minted
    /\ IF Len(e.batch) = 0
       THEN e.minted > Minted(p)
       ELSE e.minted = Minted(p)

VARIABLES d, up, preparing, reply, lost, recovered, pin, confirmed, audit,
          rx, row
vars == <<d, up, preparing, reply, lost, recovered, pin, confirmed, audit,
          rx, row>>
\* d is durable server state; audit is ghost admission history, never stored.
\* pin/confirmed are durable client state. Replies/preparation are volatile.
\* rx/row are specification-only observations of each redemption step.
Pending(s) == {p[2] : p \in s.pending}
Members(s) == Elems(s.members)
Existing(s,c) == c \in Pending(s) \cup Members(s)
Live(s,i) == i \in s.issued \ (s.spent \cup s.cancelled) /\ ~s.expired
\* Server decision ladder: the EVENT table as an implementation would code it.
Result(s,i,c) ==
  IF <<i,c>> \in s.pending THEN "accepted"
  ELSE IF Existing(s,c) THEN "already-enrolled"
  ELSE IF i \in s.spent THEN "used"
  ELSE IF ~Live(s,i) THEN "invalid"
  ELSE "accepted"

\* Independent oracle over raw fields; shares no operator with Result.
RawPending(s) == {p[2] : p \in s.pending}
Seen(s,c) == c \in RawPending(s) \cup Elems(s.members)
RawLive(s,i) ==
  /\ i \in s.issued /\ i \notin s.spent /\ i \notin s.cancelled /\ ~s.expired
Outcome(s,t,i,c,r) ==
  /\ r \in {"accepted","already-enrolled","used","invalid"}
  /\ r = "accepted" =>
       \/ <<i,c>> \in s.pending /\ t = s
       \/ /\ RawLive(s,i) /\ ~Seen(s,c)
          /\ t = [s EXCEPT !.spent = @ \cup {i}, !.pending = @ \cup {<<i,c>>}]
  /\ r = "already-enrolled" => <<i,c>> \notin s.pending /\ Seen(s,c) /\ t = s
  /\ r = "used" => ~Seen(s,c) /\ i \in s.spent /\ t = s
  /\ r = "invalid" => ~Seen(s,c) /\ i \notin s.spent /\ ~RawLive(s,i) /\ t = s
\* Witness label for the pre-state of a redemption. R2own uses ghost history:
\* this exact pair was admitted (audit), its accepted reply lost, then sealed.
RowOf(s,i,c) ==
  CASE <<i,c>> \in s.pending -> IF s.expired THEN "R1x" ELSE "R1"
    [] Seen(s,c) ->
         (CASE <<i,c>> \in lost \cap audit /\ c \in Elems(s.members) -> "R2own"
            [] i \notin s.issued -> "R2unknown"
            [] RawLive(s,i) -> "R2live"
            [] i \in s.spent /\ c \in RawPending(s) -> "R2spent"
            [] i \notin s.spent -> "R2dead"
            [] OTHER -> "R2other")
    [] i \in s.spent -> IF s.expired THEN "R3x" ELSE "R3"
    [] i \notin s.issued -> "R4unknown"
    [] i \in s.cancelled -> "R4cancelled"
    [] s.expired -> "R4expired"
    [] OTHER -> "R5"

\* Volatile seal preparation: shuffled batch plus the log head it extends.
NoPrep == [b |-> <<>>, h |-> 0]
Fresh(s,p) == Elems(p.b) = Pending(s) /\ p.h = Len(s.log)

Init ==
  /\ d = [issued |-> {}, spent |-> {}, cancelled |-> {}, expired |-> FALSE,
          pending |-> {}, members |-> <<>>, log |-> <<>>]
  /\ up = TRUE /\ preparing = NoPrep /\ reply = <<>>
  /\ lost = {} /\ recovered = FALSE /\ pin = <<>> /\ confirmed = {}
  /\ audit = {} /\ rx = FALSE /\ row = NoRow
Mint(i) ==
  /\ up /\ i \notin d.issued
  /\ d' = [d EXCEPT !.issued = @ \cup {i},
       !.log = Append(@,Entry(@,<<>>,Cardinality(d.issued)+1))]
  /\ UNCHANGED <<up,preparing,reply,lost,recovered,pin,confirmed,audit,rx,row>>
Cancel(i) ==
  /\ up /\ i \in d.issued \ (d.spent \cup d.cancelled)
  /\ d' = [d EXCEPT !.cancelled = @ \cup {i}]
  /\ UNCHANGED <<up,preparing,reply,lost,recovered,pin,confirmed,audit,rx,row>>
Expire ==
  /\ ~d.expired /\ d' = [d EXCEPT !.expired = TRUE]
  /\ UNCHANGED <<up,preparing,reply,lost,recovered,pin,confirmed,audit,rx,row>>
Redeem(i,c) ==
  /\ up
  /\ LET r == Result(d,i,c)
         fresh == r = "accepted" /\ <<i,c>> \notin d.pending
     IN
     /\ d' = IF fresh THEN [d EXCEPT !.spent = @ \cup {i},
                                      !.pending = @ \cup {<<i,c>>}] ELSE d
     /\ audit' = IF fresh THEN audit \cup {<<i,c>>} ELSE audit
     /\ reply' = <<i,c,r>>
     /\ recovered' = (recovered \/ (<<i,c>> \in lost /\ Existing(d,c) /\
                           r \in {"accepted","already-enrolled"}))
  /\ rx' = ~rx /\ row' = RowOf(d,i,c)
  /\ UNCHANGED <<up,preparing,lost,pin,confirmed>>
Prepare ==
  /\ up /\ preparing = NoPrep /\ d.pending # {}
  /\ \E b \in Orders(Pending(d)): preparing' = [b |-> b, h |-> Len(d.log)]
  /\ UNCHANGED <<d,up,reply,lost,recovered,pin,confirmed,audit,rx,row>>
\* Commit revalidates the snapshot; the entry is built from the prepared head.
Seal ==
  /\ up /\ preparing # NoPrep /\ d.pending # {} /\ Fresh(d,preparing)
  /\ LET b == preparing.b
         pl == SubSeq(d.log,1,preparing.h)
     IN d' = [d EXCEPT !.members = @ \o b,
              !.log = Append(@,Entry(pl,b,Minted(pl))),
              !.pending = {}]
  /\ preparing' = NoPrep
  /\ UNCHANGED <<up,reply,lost,recovered,pin,confirmed,audit,rx,row>>
Discard ==
  /\ up /\ preparing # NoPrep /\ ~Fresh(d,preparing) /\ preparing' = NoPrep
  /\ UNCHANGED <<d,up,reply,lost,recovered,pin,confirmed,audit,rx,row>>
Crash ==
  /\ up /\ up' = FALSE /\ preparing' = NoPrep
  /\ lost' = IF reply # <<>> THEN
                IF reply[3] = "accepted"
                THEN lost \cup {<<reply[1],reply[2]>>} ELSE lost
             ELSE lost
  /\ reply' = <<>>
  /\ UNCHANGED <<d,recovered,pin,confirmed,audit,rx,row>>
Restart ==
  /\ ~up /\ up' = TRUE
  /\ UNCHANGED <<d,preparing,reply,lost,recovered,pin,confirmed,audit,rx,row>>
DropReply ==
  /\ reply # <<>> /\ reply' = <<>>
  /\ lost' = IF reply[3] = "accepted"
             THEN lost \cup {<<reply[1],reply[2]>>} ELSE lost
  /\ UNCHANGED <<d,up,preparing,recovered,pin,confirmed,audit,rx,row>>
Read ==
  /\ up /\ pin # d.log
  /\ Valid(d.log) /\ Prefix(pin,d.log)
  /\ pin' = d.log /\ confirmed' = Elems(Leaves(d.log))
  /\ UNCHANGED <<d,up,preparing,reply,lost,recovered,audit,rx,row>>
Next ==
  \/ \E i \in Codes: Mint(i) \/ Cancel(i)
  \/ \E i \in Codes \cup {NoCode}, c \in Commitments: Redeem(i,c)
  \/ Expire \/ Prepare \/ Seal \/ Discard \/ Crash \/ Restart \/ DropReply
  \/ Read
SafetySpec == Init /\ [][Next]_vars
\* Earlier manual seals are permitted, but progress is required after expiry.
FinalPrepare == d.expired /\ Prepare
FinalSeal == d.expired /\ Seal
\* Finite Codes bound mints/admissions, so a stable window for Seal follows.
Spec == SafetySpec /\ <>[]up /\ WF_vars(Expire)
        /\ WF_vars(FinalPrepare) /\ WF_vars(FinalSeal)
        /\ WF_vars(Discard) /\ WF_vars(Read)

TypeOK ==
  /\ d.issued \subseteq Codes /\ d.spent \subseteq d.issued
  /\ d.cancelled \subseteq d.issued /\ d.expired \in BOOLEAN
  /\ d.pending \subseteq Codes \X Commitments
  /\ d.members \in Seq(Commitments)
  /\ up \in BOOLEAN /\ rx \in BOOLEAN
  /\ preparing.b \in Seq(Commitments) /\ preparing.h \in Nat
OneUse == \A i \in Codes: Cardinality({p \in audit : p[1] = i}) <= 1
NoDoubleCharge == \A c \in Commitments:
                    Cardinality({p \in audit : p[2] = c}) <= 1
Conservation ==
  /\ Cardinality(d.spent) = Cardinality(d.pending) + Len(d.members)
  /\ Pending(d) \cap Members(d) = {}
  /\ Cardinality(Members(d)) = Len(d.members)
  /\ {p[1] : p \in d.pending} \subseteq d.spent
  /\ {p[2] : p \in audit} = Pending(d) \cup Members(d)
AtomicLog ==
  /\ Valid(d.log)
  /\ Leaves(d.log) = d.members
  /\ Minted(d.log) = Cardinality(d.issued)
PairErasure == \A p \in d.pending: p[2] \notin Members(d)
SpentNotCancelled == d.spent \cap d.cancelled = {}
VerifiedOnly == confirmed \subseteq Members(d) /\ Prefix(pin,d.log)
PinMonotone == [][Prefix(pin,pin')]_vars
ConfirmedFromPin == confirmed = Elems(Leaves(pin))
AppendOnly == [][Prefix(d.log,d.log')]_vars
ResultSemantics ==
  [][rx' # rx => Outcome(d,d',reply'[1],reply'[2],reply'[3])]_vars
CommitEligible == [][\A p \in audit' \ audit:
    /\ p[1] \in d.issued /\ p[1] \notin d.spent \cup d.cancelled
    /\ ~d.expired
    /\ p[2] \notin RawPending(d) \cup Elems(d.members)]_vars
SealTakesAll == [][Len(d'.members) > Len(d.members) =>
    /\ d'.pending = {}
    /\ Elems(SubSeq(d'.members,Len(d.members)+1,Len(d'.members)))
         = RawPending(d)]_vars
AcceptedEventuallySealed == \A c \in Commitments:
                            (c \in Pending(d)) ~> (c \in Members(d))
SealedEventuallyVerified == \A c \in Commitments:
                            (c \in Members(d)) ~> (c \in confirmed)
NeverSeal == d.members = <<>>
NeverRecover == ~recovered
NeverCrashPending == up \/ d.pending = {}
NeverCrashAfterSeal == up \/ d.members = <<>>
NeverSecondBatch == Len(d.members) < 2 \/ Cardinality({k \in 1..Len(d.log):
                                                    d.log[k].batch # <<>>}) < 2
NeverStale == preparing = NoPrep \/ Fresh(d,preparing)
NeverSealBeforeExpiry == [][~d.expired => d'.members = d.members]_vars
NeverSealAfterExpiry == [][d.expired => d'.members = d.members]_vars
=============================================================================
