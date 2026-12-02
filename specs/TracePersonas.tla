------------------------ MODULE TracePersonas ------------------------
EXTENDS Naturals, Sequences, FiniteSets, Personas, PersonaTraceData

\* Mechanically verifies that a real SQLite execution trace emitted by the Rust
\* Coordinator refines Personas.tla:
\*   1. Trace[1] satisfies Personas!Init
\*   2. Every real transition Trace[i] -> Trace[i+1] satisfies Personas!Next
\*      (or stutters unchanged on a rejected / rolled-back request)
\*   3. Every state in Trace satisfies all Personas!INVARIANT predicates.

VARIABLE idx

traceVars == <<idx, activeEpoch, personaStatus, personaHandle, claimedHandles,
               usedSlots, epochPersonas, posts>>

ApplyState(s) ==
    /\ activeEpoch = s.activeEpoch
    /\ personaStatus = s.personaStatus
    /\ personaHandle = s.personaHandle
    /\ claimedHandles = s.claimedHandles
    /\ usedSlots = s.usedSlots
    /\ epochPersonas = s.epochPersonas
    /\ posts = s.posts

ApplyNextState(s) ==
    /\ activeEpoch' = s.activeEpoch
    /\ personaStatus' = s.personaStatus
    /\ personaHandle' = s.personaHandle
    /\ claimedHandles' = s.claimedHandles
    /\ usedSlots' = s.usedSlots
    /\ epochPersonas' = s.epochPersonas
    /\ posts' = s.posts

TraceInit ==
    /\ Len(Trace) >= 1
    /\ idx = 1
    /\ ApplyState(Trace[1])

TraceNext ==
    /\ idx < Len(Trace)
    /\ idx' = idx + 1
    /\ ApplyNextState(Trace[idx + 1])

TraceSpec == TraceInit /\ [][TraceNext]_traceVars

\* Check that the starting SQLite state matches Personas!Init, and that every
\* subsequent SQLite snapshot transition is permitted by Personas!Next or stuttering.
InitialStateValid == idx = 1 => Init
StepRefinesPersonas == [][Next \/ UNCHANGED vars]_vars
=============================================================================
