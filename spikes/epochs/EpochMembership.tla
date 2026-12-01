------------------------- MODULE EpochMembership -------------------------
EXTENDS Naturals, FiniteSets, Sequences
CONSTANTS Members, Alice, Bob, Carol
Epochs == 0..1
Kinds == {"Post", "Respond"}
VARIABLES phase, pending, sealed, roots, activationRoot, actions, finished
vars == <<phase, pending, sealed, roots, activationRoot, actions, finished>>

Init ==
  /\ phase = "setup"
  /\ pending = [e \in Epochs |-> {}] /\ sealed = pending
  /\ roots = [e \in Epochs |-> <<>>] /\ activationRoot = 0
  /\ actions = {} /\ finished = {}

SuccessorActive == phase \in {"overlap", "retired"}
\* Epoch 0 imports one final event checkpoint with up to two actors.
\* Batch pre-cut epoch 1 enrollment, then explore arbitrary rolling batches.
Open(e) == IF e = 0 THEN phase = "setup" /\ roots[0] = <<>>
           ELSE (phase = "old" /\ roots[1] = <<>>) \/ SuccessorActive
Admit(e,m) ==
  /\ Open(e) /\ m \notin pending[e] \cup sealed[e]
  /\ e = 0 => Cardinality(pending[0]) < 2
  /\ pending' = [pending EXCEPT ![e] = @ \cup {m}]
  /\ UNCHANGED <<phase,sealed,roots,activationRoot,actions,finished>>
Seal(e) ==
  /\ Open(e) /\ pending[e] # {}
  /\ sealed' = [sealed EXCEPT ![e] = @ \cup pending[e]]
  /\ roots' = [roots EXCEPT ![e] = Append(@, sealed'[e])]
  /\ pending' = [pending EXCEPT ![e] = {}]
  /\ UNCHANGED <<phase,activationRoot,actions,finished>>
Advance ==
  /\ CASE phase = "setup" -> pending[0] = {} /\ phase' = "old"
                               /\ UNCHANGED activationRoot
       [] phase = "old" -> pending[1] = {} /\ phase' = "overlap"
                             /\ activationRoot' = Len(roots[1])
       [] phase = "overlap" -> phase' = "retired" /\ UNCHANGED activationRoot
       [] OTHER -> FALSE
  /\ UNCHANGED <<pending,sealed,roots,actions,finished>>

\* An authenticated checkpoint reference is abstracted as <<epoch, ordinal>>.
\* Members are ghost actors. The verifier sees proofs/nullifiers or ticket signatures.
Root(e) == <<e,Len(roots[e])>>
ActiveEpoch == CASE phase = "old" -> {0}
                 [] SuccessorActive -> {1}
                 [] OTHER -> {}
Spent(e,m,k) == {a \in actions : a.epoch = e /\ a.who = m /\ a.kind = k}
New(e,m,k) ==
  /\ e \in ActiveEpoch /\ m \in sealed[e]
  /\ Spent(e,m,k) = {}
  /\ k = "Respond" => \E a \in actions:
       a.epoch = e /\ a.kind = "Post" /\ a.who # m
  /\ actions' = actions \cup
       {[epoch |-> e, who |-> m, kind |-> k, ref |-> Root(e),
         ordinal |-> 1 + Cardinality(Spent(e,m,k))]}
  /\ UNCHANGED <<phase,pending,sealed,roots,activationRoot,finished>>

\* Each committed old response fixes one ticket and its completion key.
Completions(a) == {f \in finished : f.ticket = a}
Complete(a) ==
  /\ phase = "overlap" /\ a.epoch = 0 /\ a.kind = "Respond"
  /\ Completions(a) = {}
  /\ finished' = finished \cup
       {[ticket |-> a, at |-> phase, ordinal |-> 1 + Cardinality(Completions(a))]}
  /\ UNCHANGED <<phase,pending,sealed,roots,activationRoot,actions>>
Next ==
  \/ \E e \in Epochs, m \in Members : Admit(e,m)
  \/ \E e \in Epochs : Seal(e)
  \/ Advance
  \/ \E e \in Epochs, m \in Members, k \in Kinds : New(e,m,k)
  \/ \E a \in actions : Complete(a)
  \/ UNCHANGED vars  \* quiescence, including terminal states
Spec == Init /\ [][Next]_vars

ExpelledCannotActInNewEpoch ==
  \A a \in actions : a.epoch = 1 => a.who \in sealed[1]

ValidSealedRoots ==
  /\ \A e \in Epochs :
       /\ sealed[e] = IF Len(roots[e]) = 0 THEN {} ELSE roots[e][Len(roots[e])]
       /\ Len(roots[e]) > 0 => roots[e][1] # {}
       /\ \A i \in 1..(Len(roots[e])-1) :
            roots[e][i] \subseteq roots[e][i+1] /\ roots[e][i] # roots[e][i+1]
  /\ \A a \in actions :
       /\ a.ref[1] = a.epoch /\ a.ref[2] \in 1..Len(roots[a.epoch])
       /\ a.who \in roots[a.epoch][a.ref[2]]
       /\ a.epoch = 1 => SuccessorActive /\ a.ref[2] >= activationRoot
RootPolicyStep ==
  /\ SuccessorActive => activationRoot' = activationRoot
  /\ \A e \in Epochs :
       /\ sealed[e] \subseteq sealed'[e]
       /\ Len(roots[e]) <= Len(roots'[e])
       /\ \A i \in 1..Len(roots[e]) : roots[e][i] = roots'[e][i]
  /\ \A a \in actions' \ actions :
       /\ a.epoch \in ActiveEpoch /\ a.ref = Root(a.epoch)
RootPolicyConsistent == []ValidSealedRoots /\ [][RootPolicyStep]_vars

BudgetWithinSlots ==
  \A e \in Epochs, m \in Members, k \in Kinds : Cardinality(Spent(e,m,k)) <= 1
NoCrossEpochBudgetResetOrLeak == []BudgetWithinSlots /\ [][actions \subseteq actions']_vars

InFlightCompletionBounded ==
  \A f \in finished :
    /\ f.at = "overlap" /\ f.ordinal = 1 /\ f.ticket \in actions
    /\ f.ticket.epoch = 0 /\ f.ticket.kind = "Respond"
    /\ f.ticket.ref = Root(0)
CompletionCannotSpawn == [][finished' # finished => actions' = actions]_vars

\* Check this deliberately false invariant to obtain a mixed-cohort witness.
Posted(e,m,i) == \E a \in actions :
  a.epoch = e /\ a.who = m /\ a.kind = "Post" /\ a.ref[2] = i
NeverMixedOutcome ==
  ~( /\ phase = "retired" /\ activationRoot > 0
     /\ Posted(0,Alice,1) /\ Posted(1,Alice,activationRoot)
     /\ Bob \notin sealed[1]
     /\ \E f \in finished : f.ticket.who = Bob
     /\ Carol \notin sealed[0]
     /\ Carol \notin roots[1][activationRoot]
     /\ \E i \in (activationRoot+1)..Len(roots[1]) : Posted(1,Carol,i) )
==========================================================================
