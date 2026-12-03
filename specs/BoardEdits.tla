-------------------------- MODULE BoardEdits --------------------------
EXTENDS Naturals

CONSTANTS MaxRevision
Epochs == {1, 2}
PostEpoch == 1

VARIABLES
    activeEpoch,    \* 1..2
    personaStatus,  \* "none" (anonymous) | "active" | "muted" | "burned"
    revision,       \* 0..MaxRevision
    hidden          \* BOOLEAN (Steward hide or author self-delete)

vars == <<activeEpoch, personaStatus, revision, hidden>>

Init ==
    /\ activeEpoch = 1
    /\ personaStatus \in {"none", "active"}
    /\ revision = 0
    /\ hidden = FALSE

\* Original author edits post with per-post edit_pubkey signature.
\* Allowed only in the post's active epoch, while visible, under revision cap,
\* and (if persona-attributed) while persona remains active.
Edit ==
    /\ activeEpoch = PostEpoch
    /\ ~hidden
    /\ personaStatus \in {"none", "active"}
    /\ revision < MaxRevision
    /\ revision' = revision + 1
    /\ UNCHANGED <<activeEpoch, personaStatus, hidden>>

\* Original author self-deletes post with per-post edit_pubkey signature.
\* Allowed in the post's active epoch even if the author's persona was muted or burned.
AuthorDelete ==
    /\ activeEpoch = PostEpoch
    /\ ~hidden
    /\ hidden' = TRUE
    /\ UNCHANGED <<activeEpoch, personaStatus, revision>>

\* Steward hides post at any time.
StewardHide ==
    /\ ~hidden
    /\ hidden' = TRUE
    /\ UNCHANGED <<activeEpoch, personaStatus, revision>>

\* Steward mutes an active persona (only for persona-attributed posts).
MutePersona ==
    /\ personaStatus = "active"
    /\ personaStatus' = "muted"
    /\ UNCHANGED <<activeEpoch, revision, hidden>>

\* Steward unmutes a muted persona (burned personas remain permanently terminal).
UnmutePersona ==
    /\ personaStatus = "muted"
    /\ personaStatus' = "active"
    /\ UNCHANGED <<activeEpoch, revision, hidden>>

\* Owner permanently burns their persona (from active or muted).
BurnPersona ==
    /\ personaStatus \in {"active", "muted"}
    /\ personaStatus' = "burned"
    /\ UNCHANGED <<activeEpoch, revision, hidden>>

\* Epoch cutover from 1 to 2 freezes Epoch 1 edits and author self-deletes.
AdvanceEpoch ==
    /\ activeEpoch = 1
    /\ activeEpoch' = 2
    /\ UNCHANGED <<personaStatus, revision, hidden>>

Next ==
    \/ Edit
    \/ AuthorDelete
    \/ StewardHide
    \/ MutePersona
    \/ UnmutePersona
    \/ BurnPersona
    \/ AdvanceEpoch

Spec == Init /\ [][Next]_vars

\* --- Safety invariants ---

RevisionBounded ==
    revision \in 0..MaxRevision

\* --- Temporal transition properties ---

RevisionMonotonicByOne ==
    [][revision' = revision \/ revision' = revision + 1]_vars

HiddenIsPermanent ==
    [][hidden => hidden']_vars

AttributionNeverSwaps ==
    [][(personaStatus = "none" => personaStatus' = "none")
       /\ (personaStatus # "none" => personaStatus' # "none")]_vars

NoEditWhenHidden ==
    [][revision' > revision => ~hidden /\ ~hidden']_vars

NoEditAfterEpochCutover ==
    [][revision' > revision => activeEpoch = PostEpoch]_vars

NoEditWhenPersonaMutedOrBurned ==
    [][revision' > revision => personaStatus \in {"none", "active"}]_vars
=============================================================================
