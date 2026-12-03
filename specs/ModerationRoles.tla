------------------------- MODULE ModerationRoles -------------------------
EXTENDS Naturals
VARIABLES activeEpoch, actorRole, actorStatus, actorInEpoch,
          targetRole, targetStatus, modActions, modMutes
vars == <<activeEpoch, actorRole, actorStatus, actorInEpoch,
          targetRole, targetStatus, modActions, modMutes>>

Init ==
    /\ activeEpoch = 1
    /\ actorRole = "member"
    /\ actorStatus = "active"
    /\ actorInEpoch \in BOOLEAN
    /\ targetRole \in {"member", "moderator"}
    /\ targetStatus \in {"active", "muted", "burned"}
    /\ modActions = 0
    /\ modMutes = 0

GrantMod ==
    /\ actorStatus = "active"
    /\ actorRole = "member"
    /\ actorRole' = "moderator"
    /\ UNCHANGED <<activeEpoch, actorStatus, actorInEpoch, targetRole, targetStatus, modActions, modMutes>>

RevokeMod ==
    /\ actorRole = "moderator"
    /\ actorRole' = "member"
    /\ UNCHANGED <<activeEpoch, actorStatus, actorInEpoch, targetRole, targetStatus, modActions, modMutes>>

MuteActor ==
    /\ actorStatus = "active"
    /\ actorStatus' = "muted"
    /\ UNCHANGED <<activeEpoch, actorRole, actorInEpoch, targetRole, targetStatus, modActions, modMutes>>

UnmuteActor ==
    /\ actorStatus = "muted"
    /\ actorStatus' = "active"
    /\ UNCHANGED <<activeEpoch, actorRole, actorInEpoch, targetRole, targetStatus, modActions, modMutes>>

BurnActor ==
    /\ actorStatus \in {"active", "muted"}
    /\ actorStatus' = "burned"
    /\ UNCHANGED <<activeEpoch, actorRole, actorInEpoch, targetRole, targetStatus, modActions, modMutes>>

AdvanceEpoch ==
    /\ activeEpoch = 1
    /\ activeEpoch' = 2
    /\ actorInEpoch' = FALSE
    /\ UNCHANGED <<actorRole, actorStatus, targetRole, targetStatus, modActions, modMutes>>

ActivateActorInEpoch ==
    /\ actorStatus = "active"
    /\ ~actorInEpoch
    /\ actorInEpoch' = TRUE
    /\ UNCHANGED <<activeEpoch, actorRole, actorStatus, targetRole, targetStatus, modActions, modMutes>>

CanModerate == actorRole = "moderator" /\ actorStatus = "active" /\ actorInEpoch

ModHide ==
    /\ CanModerate
    /\ modActions < 2
    /\ modActions' = modActions + 1
    /\ UNCHANGED <<activeEpoch, actorRole, actorStatus, actorInEpoch, targetRole, targetStatus, modMutes>>

ModMuteTarget ==
    /\ CanModerate
    /\ targetRole = "member"
    /\ targetStatus = "active"
    /\ modMutes < 2
    /\ modMutes' = modMutes + 1
    /\ targetStatus' = "muted"
    /\ UNCHANGED <<activeEpoch, actorRole, actorStatus, actorInEpoch, targetRole, modActions>>

ModUnmuteTarget ==
    /\ CanModerate
    /\ targetRole = "member"
    /\ targetStatus = "muted"
    /\ modActions < 2
    /\ modActions' = modActions + 1
    /\ targetStatus' = "active"
    /\ UNCHANGED <<activeEpoch, actorRole, actorStatus, actorInEpoch, targetRole, modMutes>>

Next == GrantMod \/ RevokeMod \/ MuteActor \/ UnmuteActor \/ BurnActor \/ AdvanceEpoch
        \/ ActivateActorInEpoch \/ ModHide \/ ModMuteTarget \/ ModUnmuteTarget
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ activeEpoch \in 1..2
    /\ actorRole \in {"member", "moderator"}
    /\ actorStatus \in {"active", "muted", "burned"}
    /\ actorInEpoch \in BOOLEAN
    /\ targetRole \in {"member", "moderator"}
    /\ targetStatus \in {"active", "muted", "burned"}
    /\ modActions \in 0..2
    /\ modMutes \in 0..2

BurnIsPermanent == [][actorStatus = "burned" => actorStatus' = "burned"]_vars
ModHideRequiresActiveModInEpoch == [][modActions' > modActions => CanModerate]_vars
ModMuteNeverMutesModerator ==
    [][modMutes' > modMutes => CanModerate /\ targetRole = "member" /\ targetStatus = "active"]_vars
RevokedModCannotAct ==
    [][actorRole = "member" => modActions' = modActions /\ modMutes' = modMutes]_vars
=============================================================================
