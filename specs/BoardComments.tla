------------------------- MODULE BoardComments -------------------------
EXTENDS Naturals
CONSTANT MaxRevision
CommentEpoch == 1
ThreadTags == {"thread-a", "thread-b"}
VARIABLES activeEpoch, revision, visibility, personaStatus, threadTag, visibleCount
vars == <<activeEpoch, revision, visibility, personaStatus, threadTag, visibleCount>>

Init ==
    /\ activeEpoch = 1
    /\ revision = 0
    /\ visibility = "visible"
    /\ personaStatus \in {"none", "active"}
    /\ threadTag \in ThreadTags
    /\ visibleCount = 1

Edit ==
    /\ activeEpoch = CommentEpoch
    /\ visibility = "visible"
    /\ personaStatus \in {"none", "active"}
    /\ revision < MaxRevision
    /\ revision' = revision + 1
    /\ UNCHANGED <<activeEpoch, visibility, personaStatus, threadTag, visibleCount>>

AuthorDelete ==
    /\ activeEpoch = CommentEpoch
    /\ visibility = "visible"
    /\ visibility' = "author_deleted"
    /\ visibleCount' = visibleCount - 1
    /\ UNCHANGED <<activeEpoch, revision, personaStatus, threadTag>>

StewardHide ==
    /\ visibility = "visible"
    /\ visibility' = "steward_hidden"
    /\ visibleCount' = visibleCount - 1
    /\ UNCHANGED <<activeEpoch, revision, personaStatus, threadTag>>

MutePersona ==
    /\ personaStatus = "active"
    /\ personaStatus' = "muted"
    /\ UNCHANGED <<activeEpoch, revision, visibility, threadTag, visibleCount>>

UnmutePersona ==
    /\ personaStatus = "muted"
    /\ personaStatus' = "active"
    /\ UNCHANGED <<activeEpoch, revision, visibility, threadTag, visibleCount>>

BurnPersona ==
    /\ personaStatus \in {"active", "muted"}
    /\ personaStatus' = "burned"
    /\ UNCHANGED <<activeEpoch, revision, visibility, threadTag, visibleCount>>

AdvanceEpoch ==
    /\ activeEpoch = 1
    /\ activeEpoch' = 2
    /\ UNCHANGED <<revision, visibility, personaStatus, threadTag, visibleCount>>

Next == Edit \/ AuthorDelete \/ StewardHide \/ MutePersona \/ UnmutePersona \/ BurnPersona \/ AdvanceEpoch
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ activeEpoch \in 1..2
    /\ visibility \in {"visible", "author_deleted", "steward_hidden"}
    /\ personaStatus \in {"none", "active", "muted", "burned"}
    /\ threadTag \in ThreadTags
RevisionBounded == revision \in 0..MaxRevision
VisibleCountAccurate == visibleCount = (IF visibility = "visible" THEN 1 ELSE 0)
RevisionMonotonicByOne == [][revision' = revision \/ revision' = revision + 1]_vars
HiddenIsPermanent == [][visibility # "visible" => visibility' = visibility]_vars
AttributionNeverSwaps ==
    [][(personaStatus = "none" <=> personaStatus' = "none") /\ threadTag' = threadTag]_vars
NoEditWhenHidden == [][revision' > revision => visibility = "visible" /\ visibility' = "visible"]_vars
NoEditAfterEpochCutover == [][revision' > revision => activeEpoch = CommentEpoch]_vars
NoEditWhenPersonaMutedOrBurned == [][revision' > revision => personaStatus \in {"none", "active"}]_vars
=============================================================================
