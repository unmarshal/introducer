------------------------- MODULE RenewalDirectory -------------------------
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS Members, Alice, Bob, Carol, Epoch
VARIABLES active, ledger, lost, received, retried, blocked, open,
          tokens, spent, pending, tree, admissions, race

vars == <<active, ledger, lost, received, retried, blocked, open,
          tokens, spent, pending, tree, admissions, race>>

\* Distinct symbolic domains. The shared p is a ghost witness index.
Blind(p) == <<"blind", p, Epoch>>
DifferentBlind(p) == <<"different-blind", p, Epoch>>
BlindSig(b) == <<"blind-sig", b>>
Token(p) == <<"token", p, Epoch>>
Digest(t) == <<"digest", t>>
Commitments == {<<"commitment", i, Epoch>> : i \in 1..Cardinality(Members)}
TokenDigests == {Digest(Token(p)) : p \in Members}

Row(p, b) == [pseudonym |-> p, epoch |-> Epoch, blinded |-> b, sig |-> BlindSig(b)]
Rows(p) == {row \in ledger : row.pseudonym = p /\ row.epoch = Epoch}
Exact(p, b) == {row \in Rows(p) : row.blinded = b}

Init ==
    /\ active = Members
    /\ ledger = {}
    /\ lost = FALSE
    /\ received = {}
    /\ retried = {}
    /\ blocked = {}
    /\ open = TRUE
    /\ tokens = {}
    /\ spent = {}
    /\ pending = {}
    /\ tree = <<>>
    /\ admissions = [h \in TokenDigests |-> 0]
    /\ race = FALSE

IssueResult(p, b) ==
    IF p \notin active THEN "revoked"
    ELSE IF ~open THEN "closed"
    ELSE IF Exact(p, b) # {} THEN "retry"
    ELSE IF Rows(p) # {} THEN "conflict"
    ELSE "fresh"

Issue(p, dropReply) ==
    LET b == Blind(p)
        row == Row(p, b)
    IN /\ IssueResult(p, b) = "fresh"
       /\ ledger' = ledger \cup {row}
       /\ lost' = (lost \/ (dropReply /\ p = Alice))
       /\ received' = IF dropReply THEN received ELSE received \cup {row}
       /\ UNCHANGED <<active, retried, blocked, open, tokens, spent, pending,
                      tree, admissions, race>>

Retry(p) ==
    /\ IssueResult(p, Blind(p)) = "retry"
    /\ \E row \in Exact(p, Blind(p)) :
        /\ received' = received \cup {row}
        /\ retried' = IF row \in received THEN retried ELSE retried \cup {row}
    /\ UNCHANGED <<active, ledger, lost, blocked, open, tokens, spent, pending,
                   tree, admissions, race>>

Conflict(p) ==
    /\ IssueResult(p, DifferentBlind(p)) = "conflict"
    /\ UNCHANGED vars

Revoke(p) ==
    /\ p \in active
    /\ active' = active \ {p}
    /\ UNCHANGED <<ledger, lost, received, retried, blocked, open, tokens,
                   spent, pending, tree, admissions, race>>

RejectRevoked(p) ==
    /\ IssueResult(p, Blind(p)) = "revoked"
    /\ blocked' = IF p = Bob /\ Rows(p) = {} THEN blocked \cup {p} ELSE blocked
    /\ UNCHANGED <<active, ledger, lost, received, retried, open, tokens,
                   spent, pending, tree, admissions, race>>

Unblind(p) ==
    /\ \E row \in received :
        /\ row = Row(p, Blind(p))
        /\ row.sig = BlindSig(row.blinded)
    /\ tokens' = tokens \cup {Token(p)}
    /\ UNCHANGED <<active, ledger, lost, received, retried, blocked, open,
                   spent, pending, tree, admissions, race>>

Pair(h, c) == [digest |-> h, commitment |-> c]
PendingLeaves == {pair.commitment : pair \in pending}
SealedLeaves == {tree[i] : i \in 1..Len(tree)}

\* tokens abstracts successful signature verification under this epoch's key.
\* No directory lookup, active-standing guard, or issuance-row ID here.
RedeemResult(t, c) ==
    IF Pair(Digest(t), c) \in pending THEN "pending-retry"
    ELSE IF c \in PendingLeaves \cup SealedLeaves THEN "already-enrolled"
    ELSE IF Digest(t) \in spent THEN "used"
    ELSE IF ~open \/ t \notin tokens THEN "invalid"
    ELSE "fresh"

Redeem(t, c) ==
    LET h == Digest(t)
    IN /\ RedeemResult(t, c) = "fresh"
       /\ spent' = spent \cup {h}
       /\ pending' = pending \cup {Pair(h, c)}
       /\ admissions' = [admissions EXCEPT ![h] = @ + 1]
       \* Witness instrumentation only. Admission above never tests standing.
       /\ race' = (race \/ (t = Token(Carol) /\ Carol \notin active))
       /\ UNCHANGED <<active, ledger, lost, received, retried, blocked, open,
                      tokens, tree>>

RECURSIVE Orders(_)
Orders(leaves) ==
    IF leaves = {} THEN {<<>>}
    ELSE UNION {{<<c>> \o tail : tail \in Orders(leaves \ {c})} : c \in leaves}

Seal ==
    /\ pending # {}
    /\ \E batch \in Orders(PendingLeaves) : tree' = tree \o batch
    /\ pending' = {}
    /\ UNCHANGED <<active, ledger, lost, received, retried, blocked, open,
                   tokens, spent, admissions, race>>

Close ==
    /\ open
    /\ open' = FALSE
    /\ UNCHANGED <<active, ledger, lost, received, retried, blocked, tokens,
                   spent, pending, tree, admissions, race>>

Next ==
    \/ \E p \in Members :
        \/ \E dropReply \in BOOLEAN : Issue(p, dropReply)
        \/ Retry(p) \/ Conflict(p) \/ Revoke(p) \/ RejectRevoked(p) \/ Unblind(p)
    \/ \E t \in {Token(p) : p \in Members}, c \in Commitments : Redeem(t, c)
    \/ Seal \/ Close

Spec == Init /\ [][Next]_vars

AtMostOneIssuedPerPseudonym == \A p \in Members : Cardinality(Rows(p)) <= 1
RevokedCannotObtainFreshToken ==
    /\ \A p \in Members \ active : IssueResult(p, Blind(p)) = "revoked"
    /\ \A p \in blocked : p \notin active /\ Rows(p) = {}
SingleSpendPerToken ==
    \A h \in TokenDigests : admissions[h] = IF h \in spent THEN 1 ELSE 0
NoOverAdmission ==
    /\ Cardinality(pending) + Len(tree) <= Cardinality(ledger)
    /\ Cardinality(pending) + Len(tree) = Cardinality(spent)
    /\ Cardinality(PendingLeaves) = Cardinality(pending)
    /\ Cardinality(SealedLeaves) = Len(tree)
    /\ PendingLeaves \cap SealedLeaves = {}
IdempotentRetryPreservesIssuance ==
    /\ retried \subseteq (received \cap ledger)
    /\ \A p \in active :
        (open /\ Rows(p) # {}) =>
            /\ IssueResult(p, Blind(p)) = "retry"
            /\ IssueResult(p, DifferentBlind(p)) = "conflict"

\* Transition checks also catch a write that would be invisible in a set count.
FreshIssueWasActive ==
    [][\A row \in ledger' \ ledger : row.pseudonym \in active /\ open]_vars
IssuanceIsStable ==
    [][/\ ledger \subseteq ledger'
       /\ retried' # retried => ledger' = ledger]_vars
CutoffPreservesAdmissions ==
    [][~open => (~open' /\ UNCHANGED <<spent, admissions>>)]_vars

NeverWitnessScenario ==
    ~(/\ Alice \in active /\ lost
      /\ \E row \in retried : row.pseudonym = Alice
      /\ Digest(Token(Alice)) \in spent
      /\ Bob \in blocked /\ Rows(Bob) = {}
      /\ Carol \notin active /\ race
      /\ Digest(Token(Carol)) \in spent
      /\ pending = {}
      /\ Len(tree) = 2)
=============================================================================
