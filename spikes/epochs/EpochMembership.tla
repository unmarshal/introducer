------------------------- MODULE EpochMembership -------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Members
Epochs == 0..1
Kinds == {"Post", "Respond"}
VARIABLES phase, pending, sealed, actions, finished
vars == <<phase, pending, sealed, actions, finished>>
Empty == [e \in Epochs |-> {}]
Init ==
  /\ phase = "setup" /\ pending = Empty /\ sealed = Empty
  /\ actions = {} /\ finished = {}

Open(e) == IF e = 0 THEN phase = "setup" ELSE phase = "old"
Admit(e,m) ==
  /\ Open(e) /\ m \notin pending[e] \cup sealed[e]
  /\ e = 1 => m \in sealed[0]  \* renewal-only cohort
  /\ pending' = [pending EXCEPT ![e] = @ \cup {m}]
  /\ UNCHANGED <<phase,sealed,actions,finished>>
Seal(e) ==
  /\ Open(e) /\ pending[e] # {}
  /\ sealed' = [sealed EXCEPT ![e] = @ \cup pending[e]]
  /\ pending' = [pending EXCEPT ![e] = {}]
  /\ UNCHANGED <<phase,actions,finished>>
Advance ==
  /\ CASE phase = "setup" -> pending[0] = {} /\ phase' = "old"
       [] phase = "old" -> pending[1] = {} /\ phase' = "overlap"
       [] phase = "overlap" -> phase' = "retired"
       [] OTHER -> FALSE
  /\ UNCHANGED <<pending,sealed,actions,finished>>

\* An authenticated checkpoint reference, not a raw tree hash. Members are
\* ghost actors; a verifier learns only a proof/nullifier or a ticket signature.
Root(e) == <<e,sealed[e]>>
NewEpoch == IF phase = "old" THEN {0}
            ELSE IF phase \in {"overlap","retired"} THEN {1} ELSE {}
Spent(e,m,k) == {a \in actions : a.epoch = e /\ a.who = m /\ a.kind = k}
New(e,m,k,r) ==
  /\ e \in NewEpoch /\ r = Root(e) /\ m \in r[2]
  /\ Spent(e,m,k) = {}
  \* One representative request per author; respond to the other actor.
  /\ k = "Respond" => \E a \in actions:
       a.epoch = e /\ a.kind = "Post" /\ a.who # m
  /\ actions' = actions \cup
       {[epoch |-> e, who |-> m, kind |-> k, ref |-> r, at |-> phase,
         ordinal |-> 1 + Cardinality(Spent(e,m,k))]}
  /\ UNCHANGED <<phase,pending,sealed,finished>>

\* Each accepted old response fixes one ticket and its completion key.
Complete(a) ==
  /\ phase = "overlap" /\ a.epoch = 0 /\ a.kind = "Respond"
  /\ a.ref = Root(0) /\ ~(\E f \in finished : f.ticket = a)
  /\ finished' = finished \cup {[ticket |-> a, at |-> phase]}
  /\ UNCHANGED <<phase,pending,sealed,actions>>
Next ==
  \/ \E e \in Epochs, m \in Members : Admit(e,m)
  \/ \E e \in Epochs : Seal(e)
  \/ Advance
  \/ \E e,j \in Epochs, m \in Members, k \in Kinds : New(e,m,k,Root(j))
  \/ \E a \in actions : Complete(a)
  \/ UNCHANGED vars  \* quiescence, including terminal states
Spec == Init /\ [][Next]_vars

ExpelledCannotActInNewEpoch ==
  \A a \in actions :
    a.who \notin sealed[1] =>
      a.epoch # 1 /\ a.at \notin {"overlap","retired"}
RootPolicyConsistent ==
  \A a \in actions :
    /\ a.ref = <<a.epoch,sealed[a.epoch]>> /\ a.who \in a.ref[2]
    /\ IF a.epoch = 0 THEN a.at = "old" ELSE a.at \in {"overlap","retired"}
NoCrossEpochBudgetResetOrLeak ==
  \A e \in Epochs, m \in Members, k \in Kinds : Cardinality(Spent(e,m,k)) <= 1
InFlightCompletionBounded ==
  \A f \in finished :
    /\ f.at = "overlap" /\ f.ticket \in actions
    /\ f.ticket.epoch = 0 /\ f.ticket.at = "old" /\ f.ticket.kind = "Respond"
    /\ f.ticket.ref = Root(0)
CompletionCannotSpawn == [][finished' # finished => actions' = actions]_vars

\* Check this deliberately false invariant to obtain a mixed-cohort witness.
NeverMixedOutcome ==
  ~(phase = "retired" /\ sealed[1] # {} /\
    (\E f \in finished : f.ticket.who \notin sealed[1]) /\
    (\E a \in actions : a.epoch = 1))
==========================================================================
