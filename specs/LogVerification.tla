-------------------------- MODULE LogVerification --------------------------
EXTENDS Enrollment
CONSTANTS c1, c2
\* Finite adversarial public views. No reliance on server-state invariants.
Good1 == <<Entry(<<>>,<<>>,2)>>
Good2 == Append(Good1,Entry(Good1,<<c1>>,2))
Good3 == Append(Good2,Entry(Good2,<<c2>>,2))
BadRoot == [Good3 EXCEPT ![3].root = <<c2,c1>>]
BadCount == [Good3 EXCEPT ![3].count = 1]
BadLink == [Good3 EXCEPT ![3].prev = <<>>]
BadMint == [Good3 EXCEPT ![3].minted = 1]
BadDuplicate == Append(Good2,Entry(Good2,<<c1>>,2))
Fork1 == <<Entry(<<>>,<<>>,3)>>
Fork2 == Append(Fork1,Entry(Fork1,<<c2>>,3))
Views == {<<>>, Good1, Good2, Good3, BadRoot, BadCount, BadLink,
          BadMint, BadDuplicate, Fork2}
Good == {Good2,Good3}
VARIABLES checkedView, accepted
vvars == <<vars,checkedView,accepted>>
VInit == Init /\ checkedView = Good2 /\ accepted = FALSE
Check(v) ==
  /\ checkedView' = v
  /\ accepted' = (Valid(v) /\ Prefix(Good2,v))
  /\ UNCHANGED vars
VNext == \E v \in Views: Check(v)
VSpec == VInit /\ [][VNext]_vvars
RejectTampering == accepted => checkedView \in Good
NeverAcceptExtension == ~(accepted /\ checkedView = Good3)
=============================================================================
