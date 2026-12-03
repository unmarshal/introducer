--------------------------- MODULE Personas ---------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Members, Alice, Bob, Handles
Epochs == {1, 2}
Gens == {0, 1}
Slots == {0, 1}
PersonaKeys == [member : Members, gen : Gens]

\* Epoch 2 models revocation of Bob: only Alice remains eligible in Epoch 2.
Eligible(e) == IF e = 1 THEN Members ELSE Members \ {Bob}

VARIABLES
    activeEpoch,     \* 1..2
    personaStatus,   \* [PersonaKeys -> {"unclaimed", "active", "burned", "muted"}]
    personaHandle,   \* [PersonaKeys -> Handles \cup {"none"}]
    claimedHandles,  \* SUBSET Handles (permanent reservation, never freed)
    usedSlots,       \* SUBSET [epoch: Epochs, member: Members, slot: Slots]
    epochPersonas,   \* SUBSET [epoch: Epochs, key: PersonaKeys]
    posts            \* SUBSET [epoch: Epochs, author: Members, key: PersonaKeys]

vars == <<activeEpoch, personaStatus, personaHandle, claimedHandles,
          usedSlots, epochPersonas, posts>>

Init ==
    /\ activeEpoch = 1
    /\ personaStatus = [k \in PersonaKeys |-> "unclaimed"]
    /\ personaHandle = [k \in PersonaKeys |-> "none"]
    /\ claimedHandles = {}
    /\ usedSlots = {}
    /\ epochPersonas = {}
    /\ posts = {}

\* Claim a new persona keypair with a globally unique handle and activate it
\* in activeEpoch by spending one epoch persona slot (0 = primary, 1 = rotation).
Claim(m, g, h, s) ==
    LET k == [member |-> m, gen |-> g]
        slotRec == [epoch |-> activeEpoch, member |-> m, slot |-> s]
        epRec == [epoch |-> activeEpoch, key |-> k]
    IN /\ m \in Eligible(activeEpoch)
       /\ personaStatus[k] = "unclaimed"
       /\ h \notin claimedHandles
       /\ slotRec \notin usedSlots
       /\ personaStatus' = [personaStatus EXCEPT ![k] = "active"]
       /\ personaHandle' = [personaHandle EXCEPT ![k] = h]
       /\ claimedHandles' = claimedHandles \cup {h}
       /\ usedSlots' = usedSlots \cup {slotRec}
       /\ epochPersonas' = epochPersonas \cup {epRec}
       /\ UNCHANGED <<activeEpoch, posts>>

\* Carry an existing active persona into a new epoch by proving ownership of k
\* and spending one current-epoch persona slot.
Activate(m, g, s) ==
    LET k == [member |-> m, gen |-> g]
        slotRec == [epoch |-> activeEpoch, member |-> m, slot |-> s]
        epRec == [epoch |-> activeEpoch, key |-> k]
    IN /\ m \in Eligible(activeEpoch)
       /\ personaStatus[k] = "active"
       /\ epRec \notin epochPersonas
       /\ slotRec \notin usedSlots
       /\ usedSlots' = usedSlots \cup {slotRec}
       /\ epochPersonas' = epochPersonas \cup {epRec}
       /\ UNCHANGED <<activeEpoch, personaStatus, personaHandle, claimedHandles, posts>>

\* Owner permanently burns their persona. Handle remains permanently reserved.
Burn(m, g) ==
    LET k == [member |-> m, gen |-> g]
    IN /\ personaStatus[k] \in {"active", "muted"}
       /\ personaStatus' = [personaStatus EXCEPT ![k] = "burned"]
       /\ UNCHANGED <<activeEpoch, personaHandle, claimedHandles,
                      usedSlots, epochPersonas, posts>>

\* Stewards mute an active persona without decrypting escrow.
Mute(k) ==
    /\ personaStatus[k] = "active"
    /\ personaStatus' = [personaStatus EXCEPT ![k] = "muted"]
    /\ UNCHANGED <<activeEpoch, personaHandle, claimedHandles,
                   usedSlots, epochPersonas, posts>>

\* Stewards unmute a muted persona (burned personas remain permanently terminal).
Unmute(k) ==
    /\ personaStatus[k] = "muted"
    /\ personaStatus' = [personaStatus EXCEPT ![k] = "active"]
    /\ UNCHANGED <<activeEpoch, personaHandle, claimedHandles,
                   usedSlots, epochPersonas, posts>>

\* Member posts under their active, epoch-activated persona.
Post(m, g) ==
    LET k == [member |-> m, gen |-> g]
        epRec == [epoch |-> activeEpoch, key |-> k]
        post == [epoch |-> activeEpoch, author |-> m, key |-> k]
    IN /\ m \in Eligible(activeEpoch)
       /\ personaStatus[k] = "active"
       /\ epRec \in epochPersonas
       /\ post \notin posts
       /\ posts' = posts \cup {post}
       /\ UNCHANGED <<activeEpoch, personaStatus, personaHandle, claimedHandles,
                      usedSlots, epochPersonas>>

\* Cutover from Epoch 1 to Epoch 2 (Bob is excluded from Eligible(2)).
AdvanceEpoch ==
    /\ activeEpoch = 1
    /\ activeEpoch' = 2
    /\ UNCHANGED <<personaStatus, personaHandle, claimedHandles,
                   usedSlots, epochPersonas, posts>>

Next ==
    \/ \E m \in Members, g \in Gens, h \in Handles, s \in Slots : Claim(m, g, h, s)
    \/ \E m \in Members, g \in Gens, s \in Slots : Activate(m, g, s)
    \/ \E m \in Members, g \in Gens : Burn(m, g)
    \/ \E k \in PersonaKeys : Mute(k)
    \/ \E k \in PersonaKeys : Unmute(k)
    \/ \E m \in Members, g \in Gens : Post(m, g)
    \/ AdvanceEpoch

Spec == Init /\ [][Next]_vars

\* --- Safety invariants ---

HandleUniqueness ==
    \A k1, k2 \in PersonaKeys :
        (personaHandle[k1] # "none" /\ personaHandle[k1] = personaHandle[k2]) => k1 = k2

ClaimedMatchesAssigned ==
    claimedHandles = {personaHandle[k] : k \in {x \in PersonaKeys : personaHandle[x] # "none"}}

BoundedActivationsPerMemberPerEpoch ==
    \A e \in Epochs, m \in Members :
        Cardinality({ep \in epochPersonas : ep.epoch = e /\ ep.key.member = m}) <= Cardinality(Slots)

EpochActivationsMatchUsedSlots ==
    \A e \in Epochs, m \in Members :
        Cardinality({ep \in epochPersonas : ep.epoch = e /\ ep.key.member = m}) =
            Cardinality({u \in usedSlots : u.epoch = e /\ u.member = m})

PostRequiresActiveOwnerAndEpochActivation ==
    \A p \in posts :
        /\ p.author \in Eligible(p.epoch)
        /\ p.author = p.key.member
        /\ [epoch |-> p.epoch, key |-> p.key] \in epochPersonas

RevokedMemberSilentInEpoch2 ==
    /\ \A ep \in epochPersonas : ep.epoch = 2 => ep.key.member # Bob
    /\ \A p \in posts : p.epoch = 2 => p.author # Bob

\* --- Temporal transition properties ---

ClaimedHandlesArePermanent ==
    [][claimedHandles \subseteq claimedHandles']_vars

HandlesNeverChangeOnceAssigned ==
    [][\A k \in PersonaKeys : personaHandle[k] # "none" => personaHandle'[k] = personaHandle[k]]_vars

BurnIsTerminal ==
    [][\A k \in PersonaKeys : personaStatus[k] = "burned" => personaStatus'[k] = "burned"]_vars

UnmuteRequiresMuted ==
    [][\A k \in PersonaKeys :
        (personaStatus[k] # "active" /\ personaStatus'[k] = "active")
            => personaStatus[k] \in {"unclaimed", "muted"}]_vars

NewPostRequiresActiveStatus ==
    [][\A p \in posts' \ posts : personaStatus[p.key] = "active"]_vars

NewActivationRequiresActiveStatus ==
    [][\A ep \in epochPersonas' \ epochPersonas : personaStatus'[ep.key] = "active"]_vars
=============================================================================
