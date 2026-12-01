------------------------- MODULE ThreeServicePoc -------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS People, Alice, Bob, Stewards
Epochs == {1, 2}
Quorum == 3

VARIABLES
    escrow,            \* SUBSET People: encrypted {person_ref, pseudonym_id} blobs
    standing,          \* [People -> {"unregistered", "active", "revoked"}]
    revokeQuorum,      \* [People -> SUBSET Stewards]
    dirActiveEpoch,    \* 0..2
    dirLedger,         \* SUBSET [pseudo: People, epoch: Epochs]
    delivered,         \* SUBSET [pseudo: People, epoch: Epochs]
    coordActiveEpoch,  \* 0..2
    spent,             \* SUBSET [epoch: Epochs, token: People]
    pending,           \* SUBSET [epoch: Epochs, token: People, leaf: People]
    sealed             \* [Epochs -> SUBSET People]

vars == <<escrow, standing, revokeQuorum, dirActiveEpoch, dirLedger, delivered,
          coordActiveEpoch, spent, pending, sealed>>

PendingFor(e) == {x \in pending : x.epoch = e}
SpentFor(e)   == {x \in spent   : x.epoch = e}
IssuedFor(e)  == {x \in dirLedger : x.epoch = e}
PendingLeaves(e) == {x.leaf : x \in PendingFor(e)}

Init ==
    /\ escrow = {}
    /\ standing = [p \in People |-> "unregistered"]
    /\ revokeQuorum = [p \in People |-> {}]
    /\ dirActiveEpoch = 0
    /\ dirLedger = {}
    /\ delivered = {}
    /\ coordActiveEpoch = 0
    /\ spent = {}
    /\ pending = {}
    /\ sealed = [e \in Epochs |-> {}]

\* Onboarding registrar encrypts {person_ref, pseudonym_id} to 3-of-5 steward key
\* and registers (pseudonym_id, auth_pubkey, active) in Standing Directory.
Onboard(p) ==
    /\ standing[p] = "unregistered"
    /\ escrow' = escrow \cup {p}
    /\ standing' = [standing EXCEPT ![p] = "active"]
    /\ UNCHANGED <<revokeQuorum, dirActiveEpoch, dirLedger, delivered,
                   coordActiveEpoch, spent, pending, sealed>>

\* Open next epoch: Coordinator seals outgoing pending pool before activating e,
\* then Standing Directory syncs active epoch.
OpenEpoch(e) ==
    /\ e \in Epochs
    /\ e = coordActiveEpoch + 1
    /\ IF coordActiveEpoch > 0
       THEN /\ sealed' = [sealed EXCEPT ![coordActiveEpoch] = @ \cup PendingLeaves(coordActiveEpoch)]
            /\ pending' = pending \ PendingFor(coordActiveEpoch)
       ELSE /\ UNCHANGED <<sealed, pending>>
    /\ coordActiveEpoch' = e
    /\ dirActiveEpoch' = e
    /\ UNCHANGED <<escrow, standing, revokeQuorum, dirLedger, delivered, spent>>

\* Standing Directory issues 1 blind signature per (pseudonym, epoch) while active.
\* Reply may be dropped (lost reply) and recovered via RetryIssue while active.
Issue(p, e, dropReply) ==
    LET row == [pseudo |-> p, epoch |-> e]
    IN /\ standing[p] = "active"
       /\ e = dirActiveEpoch /\ e \in Epochs
       /\ row \notin dirLedger
       /\ dirLedger' = dirLedger \cup {row}
       /\ delivered' = IF dropReply THEN delivered ELSE delivered \cup {row}
       /\ UNCHANGED <<escrow, standing, revokeQuorum, dirActiveEpoch,
                      coordActiveEpoch, spent, pending, sealed>>

RetryIssue(p, e) ==
    LET row == [pseudo |-> p, epoch |-> e]
    IN /\ standing[p] = "active"
       /\ e = dirActiveEpoch /\ e \in Epochs
       /\ row \in dirLedger /\ row \notin delivered
       /\ delivered' = delivered \cup {row}
       /\ UNCHANGED <<escrow, standing, revokeQuorum, dirActiveEpoch,
                      dirLedger, coordActiveEpoch, spent, pending, sealed>>

\* 3-of-5 stewards decrypt escrow and submit 3 distinct Schnorr signatures to revoke p.
Revoke(p, Q) ==
    /\ p \in escrow
    /\ standing[p] = "active"
    /\ Q \subseteq Stewards /\ Cardinality(Q) = Quorum
    /\ standing' = [standing EXCEPT ![p] = "revoked"]
    /\ revokeQuorum' = [revokeQuorum EXCEPT ![p] = Q]
    /\ UNCHANGED <<escrow, dirActiveEpoch, dirLedger, delivered,
                   coordActiveEpoch, spent, pending, sealed>>

\* Coordinator verifies unblinded RSA-PSS token for active epoch and admits C_e.
\* Coordinator never checks standing or pseudonym_id.
Redeem(p, e) ==
    LET row == [pseudo |-> p, epoch |-> e]
        tok == [epoch |-> e, token |-> p]
        pair == [epoch |-> e, token |-> p, leaf |-> p]
    IN /\ row \in delivered
       /\ e = coordActiveEpoch /\ e \in Epochs
       /\ tok \notin spent
       /\ p \notin PendingLeaves(e) \cup sealed[e]
       /\ spent' = spent \cup {tok}
       /\ pending' = pending \cup {pair}
       /\ UNCHANGED <<escrow, standing, revokeQuorum, dirActiveEpoch,
                      dirLedger, delivered, coordActiveEpoch, sealed>>

\* Rolling mid-epoch Append seal on Coordinator.
Seal(e) ==
    /\ e \in Epochs
    /\ PendingFor(e) # {}
    /\ sealed' = [sealed EXCEPT ![e] = @ \cup PendingLeaves(e)]
    /\ pending' = pending \ PendingFor(e)
    /\ UNCHANGED <<escrow, standing, revokeQuorum, dirActiveEpoch,
                   dirLedger, delivered, coordActiveEpoch, spent>>

Next ==
    \/ \E p \in People : Onboard(p)
    \/ \E e \in Epochs : OpenEpoch(e)
    \/ \E p \in People, e \in Epochs, drop \in BOOLEAN : Issue(p, e, drop)
    \/ \E p \in People, e \in Epochs : RetryIssue(p, e)
    \/ \E p \in People, Q \in {S \in SUBSET Stewards : Cardinality(S) = Quorum} : Revoke(p, Q)
    \/ \E p \in People, e \in Epochs : Redeem(p, e)
    \/ \E e \in Epochs : Seal(e)

Spec == Init /\ [][Next]_vars

\* --- Safety invariants ---

RevocationRequiresQuorum ==
    \A p \in People :
        standing[p] = "revoked" =>
            /\ p \in escrow
            /\ revokeQuorum[p] \subseteq Stewards
            /\ Cardinality(revokeQuorum[p]) >= Quorum

AtMostOneIssuedPerPseudonymPerEpoch ==
    \A p \in People, e \in Epochs :
        Cardinality({r \in dirLedger : r.pseudo = p /\ r.epoch = e}) <= 1

NoOverAdmission ==
    \A e \in Epochs :
        /\ Cardinality(PendingFor(e)) + Cardinality(sealed[e]) <= Cardinality(IssuedFor(e))
        /\ PendingLeaves(e) \cap sealed[e] = {}

SingleSpendAccounting ==
    \A e \in Epochs :
        Cardinality(PendingFor(e)) + Cardinality(sealed[e]) = Cardinality(SpentFor(e))

CutoverSealsOutgoingPending ==
    coordActiveEpoch = 2 => PendingFor(1) = {}

\* --- Temporal transition properties ---

FreshIssueRequiresActive ==
    [][\A r \in dirLedger' \ dirLedger : standing[r.pseudo] = "active" /\ r.epoch = dirActiveEpoch]_vars

RevocationIsMonotonic ==
    [][\A p \in People : standing[p] = "revoked" => standing'[p] = "revoked"]_vars

SealedIsMonotonic ==
    [][\A e \in Epochs : sealed[e] \subseteq sealed'[e]]_vars

\* Existential witness: Alice renews into Epoch 2, Bob is revoked by 3-of-5 quorum
\* after Epoch 1 and excluded from Epoch 2.
NeverExpectedExclusion ==
    ~(/\ coordActiveEpoch = 2
      /\ Alice \in sealed[1] /\ Bob \in sealed[1]
      /\ standing[Bob] = "revoked"
      /\ Alice \in sealed[2] /\ Bob \notin sealed[2]
      /\ PendingFor(1) = {} /\ PendingFor(2) = {})
=============================================================================
