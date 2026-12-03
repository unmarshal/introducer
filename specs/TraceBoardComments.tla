---------------------- MODULE TraceBoardComments ----------------------
EXTENDS Naturals, Sequences, BoardComments, BoardCommentsTraceData

\* Mechanically verifies that a real SQLite execution trace emitted by the Rust
\* Coordinator refines BoardComments.tla:
\*   1. Trace[1] satisfies BoardComments!Init
\*   2. Every real transition Trace[i] -> Trace[i+1] satisfies BoardComments!Next
\*      (or stutters unchanged on a rejected request)
\*   3. Every state and transition satisfies all BoardComments invariants and properties.

VARIABLE idx

traceVars == <<idx, activeEpoch, revision, visibility, personaStatus, threadTag, visibleCount>>

ApplyState(s) ==
    /\ activeEpoch = s.activeEpoch
    /\ revision = s.revision
    /\ visibility = s.visibility
    /\ personaStatus = s.personaStatus
    /\ threadTag = s.threadTag
    /\ visibleCount = s.visibleCount

ApplyNextState(s) ==
    /\ activeEpoch' = s.activeEpoch
    /\ revision' = s.revision
    /\ visibility' = s.visibility
    /\ personaStatus' = s.personaStatus
    /\ threadTag' = s.threadTag
    /\ visibleCount' = s.visibleCount

TraceInit ==
    /\ Len(Trace) >= 1
    /\ idx = 1
    /\ ApplyState(Trace[1])

TraceNext ==
    /\ idx < Len(Trace)
    /\ idx' = idx + 1
    /\ ApplyNextState(Trace[idx + 1])

TraceSpec == TraceInit /\ [][TraceNext]_traceVars

InitialStateValid == idx = 1 => Init
StepRefinesBoardComments == [][Next \/ UNCHANGED vars]_vars
=============================================================================
