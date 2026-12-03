----------------------- MODULE TraceBoardEdits -----------------------
EXTENDS Naturals, Sequences, BoardEdits, BoardEditsTraceData

\* Mechanically verifies that a real SQLite execution trace emitted by the Rust
\* Coordinator refines BoardEdits.tla:
\*   1. Trace[1] satisfies BoardEdits!Init
\*   2. Every real transition Trace[i] -> Trace[i+1] satisfies BoardEdits!Next
\*      (or stutters unchanged on a rejected request)
\*   3. Every state and transition satisfies all BoardEdits invariants and properties.

VARIABLE idx

traceVars == <<idx, activeEpoch, personaStatus, revision, hidden>>

ApplyState(s) ==
    /\ activeEpoch = s.activeEpoch
    /\ personaStatus = s.personaStatus
    /\ revision = s.revision
    /\ hidden = s.hidden

ApplyNextState(s) ==
    /\ activeEpoch' = s.activeEpoch
    /\ personaStatus' = s.personaStatus
    /\ revision' = s.revision
    /\ hidden' = s.hidden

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
StepRefinesBoardEdits == [][Next \/ UNCHANGED vars]_vars
=============================================================================
