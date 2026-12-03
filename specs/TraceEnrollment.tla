----------------------- MODULE TraceEnrollment -----------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC, Enrollment, EnrollmentTraceData

\* Mechanically verifies that a real SQLite execution trace emitted by the Rust
\* Coordinator refines Enrollment.tla:
\*   1. Trace[1] satisfies Enrollment!Init
\*   2. Every real transition Trace[i] -> Trace[i+1] satisfies Enrollment!Next
\*      (or stutters unchanged)
\*   3. Every state and transition satisfies all Enrollment safety invariants and properties.

VARIABLE idx

traceVars == <<idx, d, up, preparing, reply, lost, recovered, pin, confirmed, audit, rx, row>>

ApplyState(s) ==
    /\ d = s.d
    /\ up = s.up
    /\ preparing = s.preparing
    /\ reply = s.reply
    /\ lost = s.lost
    /\ recovered = s.recovered
    /\ pin = s.pin
    /\ confirmed = s.confirmed
    /\ audit = s.audit
    /\ rx = s.rx
    /\ row = s.row

ApplyNextState(s) ==
    /\ d' = s.d
    /\ up' = s.up
    /\ preparing' = s.preparing
    /\ reply' = s.reply
    /\ lost' = s.lost
    /\ recovered' = s.recovered
    /\ pin' = s.pin
    /\ confirmed' = s.confirmed
    /\ audit' = s.audit
    /\ rx' = s.rx
    /\ row' = s.row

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
StepRefinesEnrollment == [][Next \/ UNCHANGED vars]_vars
=============================================================================
