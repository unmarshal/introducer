------------------------- MODULE AdminRoles -------------------------
EXTENDS Naturals, FiniteSets
Members == {"M1", "M2"}
VARIABLES standing, isAdmin, grantStatus, adminActions
vars == <<standing, isAdmin, grantStatus, adminActions>>
ActiveAdmins == {m \in Members : standing[m] = "active" /\ isAdmin[m]}
CanAct(m) == m \in ActiveAdmins

Init ==
    /\ standing = [m \in Members |-> "active"]
    /\ isAdmin = [m \in Members |-> m = "M1"]
    /\ grantStatus = "none"
    /\ adminActions = [m \in Members |-> 0]

MintAdminGrant(m) ==
    /\ CanAct(m)
    /\ grantStatus = "none"
    /\ grantStatus' = "open"
    /\ UNCHANGED <<standing, isAdmin, adminActions>>

ClaimAdminGrant(m) ==
    /\ standing[m] = "active"
    /\ ~isAdmin[m]
    /\ grantStatus = "open"
    /\ isAdmin' = [isAdmin EXCEPT ![m] = TRUE]
    /\ grantStatus' = "claimed"
    /\ UNCHANGED <<standing, adminActions>>

RevokeAdmin(actor, target) ==
    /\ CanAct(actor)
    /\ isAdmin[target]
    /\ ActiveAdmins \ {target} # {}
    /\ isAdmin' = [isAdmin EXCEPT ![target] = FALSE]
    /\ UNCHANGED <<standing, grantStatus, adminActions>>

RevokeMemberStanding(target) ==
    /\ standing[target] = "active"
    /\ isAdmin[target] => ActiveAdmins \ {target} # {}
    /\ standing' = [standing EXCEPT ![target] = "revoked"]
    /\ UNCHANGED <<isAdmin, grantStatus, adminActions>>

AdminAction(m) ==
    /\ CanAct(m)
    /\ adminActions[m] < 2
    /\ adminActions' = [adminActions EXCEPT ![m] = @ + 1]
    /\ UNCHANGED <<standing, isAdmin, grantStatus>>

Next ==
    \/ \E m \in Members : MintAdminGrant(m) \/ ClaimAdminGrant(m)
                         \/ RevokeMemberStanding(m) \/ AdminAction(m)
    \/ \E actor, target \in Members : RevokeAdmin(actor, target)
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ standing \in [Members -> {"active", "revoked"}]
    /\ isAdmin \in [Members -> BOOLEAN]
    /\ grantStatus \in {"none", "open", "claimed"}
    /\ adminActions \in [Members -> 0..2]
AtLeastOneActiveAdmin == Cardinality(ActiveAdmins) >= 1
GrantSingleUse ==
    [][/\ (grantStatus = "claimed" => grantStatus' = "claimed")
       /\ (\E m \in Members : ~isAdmin[m] /\ isAdmin'[m]) =>
           grantStatus = "open" /\ grantStatus' = "claimed"
           /\ Cardinality({m \in Members : ~isAdmin[m] /\ isAdmin'[m]}) = 1]_vars
AdminActionRequiresActiveAdmin ==
    [][\A m \in Members : adminActions'[m] > adminActions[m] => CanAct(m)]_vars
RevokedMemberCannotAct ==
    [][\A m \in Members : standing[m] = "revoked" => adminActions'[m] = adminActions[m]]_vars
=============================================================================
