-------------------------- MODULE LogVerification --------------------------
EXTENDS Enrollment
CONSTANTS c1, c2, c3, c4
\* Public views independent of the honest server. Authentication is assumed.
Good1 == <<Entry(<<>>,<<>>,2)>>
Good2 == Append(Good1,Entry(Good1,<<c1>>,2))
Good3 == Append(Good2,Entry(Good2,<<c2>>,2))
Good4 == Append(Good3,Entry(Good3,<<>>,3))
Good5 == Append(Good4,Entry(Good4,<<c3>>,3))
MintGap == Append(Good3,Entry(Good3,<<>>,4))
\* A valid conflicting extension after Good2 is possible before either is pinned.
Branch == Append(Good2,Entry(Good2,<<c3>>,2))
\* This valid fork diverges before the initial pin despite equal minted counts.
Fork == Append(Good1,Entry(Good1,<<c2>>,2))
WellFormed == {<<>>,Good1,Good2,Good3,Good4,Good5,MintGap,Branch,Fork}

\* Repair later predecessor links after corrupting an entry, so checking only the
\* final entry cannot mask a failure to check an earlier count/root/link.
RECURSIVE RechainFrom(_,_)
RechainFrom(v,k) ==
  IF k = Len(v) THEN v
  ELSE RechainFrom([v EXCEPT ![k+1].prev = SubSeq(v,1,k)],k+1)
RootFault(v,k) ==
  \* c4 never occurs in a valid view: retain length and uniqueness when nonempty.
  RechainFrom([v EXCEPT ![k].root =
    IF Len(@) = 0 THEN <<c4>> ELSE [@ EXCEPT ![1] = c4]],k)
CountFault(v,k) ==
  RechainFrom([v EXCEPT ![k].count = @+1],k)
LinkFault(v,k) ==
  RechainFrom([v EXCEPT ![k].prev = Append(@,Good1[1])],k)
Corruptions(v) ==
  UNION {{RootFault(v,k),CountFault(v,k),LinkFault(v,k)} : k \in 1..Len(v)}
BadRootOrder == [Good3 EXCEPT ![3].root = <<c2,c1>>]
OverSpent == Append(Good2,Entry(Good2,<<c2,c3>>,2))
ZeroMint == Append(Good3,Entry(Good3,<<>>,2))
DecreasingMint == Append(Good4,Entry(Good4,<<>>,2))
InflatedAppend == Append(Good2,Entry(Good2,<<c2>>,3))
DeflatedAppend == Append(MintGap,Entry(MintGap,<<c3>>,3))
Duplicate == Append(Good2,Entry(Good2,<<c1>>,2))
Views == WellFormed \cup UNION {Corruptions(v) : v \in WellFormed}
         \cup {BadRootOrder,OverSpent,ZeroMint,DecreasingMint,
               InflatedAppend,DeflatedAppend,Duplicate}

VARIABLES checkedView, accepted, clientPin, priorPin, verified
vvars == <<vars,checkedView,accepted,clientPin,priorPin,verified>>
VInit ==
  /\ Init /\ checkedView = Good2 /\ accepted = FALSE
  /\ clientPin = Good2 /\ priorPin = Good2 /\ verified = Elems(Leaves(Good2))
Check(v) ==
  /\ checkedView' = v /\ priorPin' = clientPin
  /\ accepted' = (Valid(v) /\ Prefix(clientPin,v))
  /\ clientPin' = IF accepted' THEN v ELSE clientPin
  /\ verified' = IF accepted' THEN Elems(Leaves(v)) ELSE verified
  /\ UNCHANGED vars
VNext == \E v \in Views: Check(v)
VSpec == VInit /\ [][VNext]_vvars
\* Oracle enumerates the independently constructed valid histories, not Valid().
RejectTampering == accepted => checkedView \in WellFormed
AcceptedExtendsPin == accepted => Prefix(priorPin,checkedView)
PinMatchesDecision ==
  clientPin = IF accepted THEN checkedView ELSE priorPin
VerifiedFromPin == verified = Elems(Leaves(clientPin))
ClientPinMonotone == [][Prefix(clientPin,clientPin')]_vvars
NeverAcceptExtension == ~(accepted /\ checkedView = Good3)
NeverAcceptMintExtension == ~(accepted /\ checkedView = Good4)
NeverAdvanceTwice ==
  ~(accepted /\ priorPin \in {Good3,Good4} /\ checkedView = Good5)
NeverAcceptBranch == ~(accepted /\ priorPin = Good2 /\ checkedView = Branch)
NeverRejectOtherBranch ==
  ~(clientPin = Branch /\ checkedView = Good3 /\ ~accepted)
NeverRejectRollback == ~(clientPin = Good3 /\ checkedView = Good2 /\ ~accepted)
NeverRejectFork == ~(clientPin = Good3 /\ checkedView = Branch /\ ~accepted)
=============================================================================
