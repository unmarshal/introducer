----------------------------- MODULE Recovery -----------------------------
EXTENDS Hiring

\* One coordinator; intact local durable storage. No replication or rollback.
\* Hiring's atomic Commit is the durable transaction/flush linearization point.
\* A volatile commit intent is NOT authorization to disclose.
VARIABLES running, work, releaseMaterial, recorded, retries, lostIntents

Idle == <<"idle">>
WorkItems ==
    {Idle} \cup (Handshakes \X {"commit"}) \cup
    (Handshakes \X Actors \X {"send", "record"})

\* The first tuple is local persistent state. now is an external clock;
\* released/learned describe recipient-visible effects that a crash cannot undo.
Durable ==
    <<vetted, revoked, expires, phase, deadline, consent, prepared,
      committed, spent, contact, releaseMaterial, recorded>>
External == <<now, released, learned>>
Extra == <<running, work, releaseMaterial, recorded, retries, lostIntents>>
recoveryVars == <<vars, Extra>>

\* retries/lostIntents are monotonic ghost history for reachability checks.
\* They are not production storage requirements.
RecoveryInit ==
    /\ Init
    /\ running = TRUE
    /\ work = Idle
    /\ releaseMaterial = {}
    /\ recorded = [h \in Handshakes |-> {}]
    /\ retries = {}
    /\ lostIntents = {}

Service(Action) ==
    /\ running
    /\ Action
    /\ UNCHANGED Extra

WallClock ==
    /\ Tick
    /\ UNCHANGED Extra

ClientRetrieve(h, x) ==
    /\ Retrieve(h, x)
    /\ UNCHANGED Extra

StorePrepared(h) ==
    /\ running
    /\ Prepare(h)
    \* Abstract verified recipient-bound material, NOT full identity keys.
    /\ releaseMaterial' = releaseMaterial \cup {h}
    /\ UNCHANGED <<running, work, recorded, retries, lostIntents>>

CanCommit(h) ==
    /\ phase[h] = "prepared"
    /\ h \in prepared \cap releaseMaterial
    /\ consent[h] = Pair(h)
    /\ BeforeDeadline(h)
    /\ \A x \in Pair(h) : Live(x) /\ spent[x] < DisclosureBudget

BeginCommit(h) ==
    /\ running
    /\ work = Idle
    /\ CanCommit(h)
    /\ work' = <<h, "commit">>
    /\ UNCHANGED <<vars, running, releaseMaterial, recorded, retries, lostIntents>>

FlushCommit(h) ==
    /\ running
    /\ work = <<h, "commit">>
    /\ h \in releaseMaterial
    \* Rechecks credentials/consent/deadline/budgets at durable commit time.
    /\ Commit(h)
    /\ work' = Idle
    /\ UNCHANGED <<running, releaseMaterial, recorded, retries, lostIntents>>

DiscardInvalidIntent(h) ==
    /\ running
    /\ work = <<h, "commit">>
    /\ ~CanCommit(h)
    /\ work' = Idle
    /\ UNCHANGED <<vars, running, releaseMaterial, recorded, retries, lostIntents>>

BeginRelease(h, x) ==
    /\ running
    /\ work = Idle
    /\ h \in committed \cap releaseMaterial
    /\ x \in Pair(h) \ recorded[h]
    \* Applicant identity first: its recipient is Company(h).
    /\ (x = Applicant(h) => Company(h) \in recorded[h])
    /\ work' = <<h, x, "send">>
    /\ UNCHANGED <<vars, running, releaseMaterial, recorded, retries, lostIntents>>

Deliver(h, x) ==
    /\ running
    /\ work = <<h, x, "send">>
    /\ h \in committed \cap releaseMaterial
    /\ x \in Pair(h)
    \* Retrying the same release is an idempotent recipient-visible effect.
    /\ released' = [released EXCEPT ![h] = @ \cup {x}]
    /\ retries' = IF x \in released[h]
                   THEN retries \cup {<<h, x>>} ELSE retries
    /\ work' = <<h, x, "record">>
    /\ UNCHANGED <<now, vetted, revoked, expires, phase, deadline,
                   consent, prepared, committed, spent, learned, contact,
                   running, releaseMaterial, recorded, lostIntents>>

RecordDelivery(h, x) ==
    /\ running
    /\ work = <<h, x, "record">>
    /\ x \in released[h]
    /\ recorded' = [recorded EXCEPT ![h] = @ \cup {x}]
    /\ work' = Idle
    /\ UNCHANGED <<vars, running, releaseMaterial, retries, lostIntents>>

Crash ==
    /\ running
    /\ running' = FALSE
    /\ work' = Idle
    /\ lostIntents' = lostIntents \cup
          {h \in Handshakes : work = <<h, "commit">>}
    /\ UNCHANGED <<Durable, External, retries>>

Restart ==
    /\ ~running
    /\ running' = TRUE
    /\ work' = Idle
    \* No volatile queue is restored. Durable obligations drive BeginRelease.
    /\ UNCHANGED <<Durable, External, retries, lostIntents>>

RecoveryNext ==
    \/ Crash
    \/ Restart
    \/ WallClock
    \/ \E x \in Actors : Service(Vet(x) \/ Renew(x) \/ Revoke(x))
    \/ \E h \in Handshakes :
        \/ Service(Interest(h) \/ Accept(h) \/ MintContact(h) \/
                   UseContact(h) \/ Close(h))
        \/ StorePrepared(h)
        \/ BeginCommit(h)
        \/ FlushCommit(h)
        \/ DiscardInvalidIntent(h)
        \/ \E x \in Pair(h) :
              BeginRelease(h, x) \/ Deliver(h, x) \/ RecordDelivery(h, x) \/
              ClientRetrieve(h, x)

RecoverySafetySpec == RecoveryInit /\ [][RecoveryNext]_recoveryVars

RecoveryFairness ==
    /\ WF_recoveryVars(WallClock)
    /\ WF_recoveryVars(Restart)
    /\ \A h \in Handshakes :
        /\ WF_recoveryVars(Service(Close(h)))
        /\ WF_recoveryVars(FlushCommit(h))
        /\ WF_recoveryVars(DiscardInvalidIntent(h))
        /\ \A x \in Pair(h) :
            /\ WF_recoveryVars(BeginRelease(h, x))
            /\ WF_recoveryVars(Deliver(h, x))
            /\ WF_recoveryVars(RecordDelivery(h, x))

\* Safety does not assume an end to crashes. Liveness explicitly does.
RecoverySpec ==
    RecoverySafetySpec /\ RecoveryFairness /\ <>[]running

RecoveryTypeOK ==
    /\ TypeOK
    /\ running \in BOOLEAN
    /\ work \in WorkItems
    /\ releaseMaterial \subseteq Handshakes
    /\ recorded \in [Handshakes -> SUBSET Actors]
    /\ retries \subseteq Handshakes \X Actors
    /\ lostIntents \subseteq Handshakes

CommittedMaterialDurable == committed \subseteq releaseMaterial
RecordedOnlyAfterDelivery ==
    \A h \in Handshakes : recorded[h] \subseteq released[h]
RecordedInOrder ==
    \A h \in Handshakes :
        Applicant(h) \in recorded[h] => Company(h) \in recorded[h]
StoppedHasNoVolatileWork == ~running => work = Idle
RetryIsPairScoped ==
    \A r \in retries : r[2] \in Pair(r[1]) /\ r[1] \in committed

CrashRestartPreserveDurable ==
    [][(running' # running => UNCHANGED Durable)]_recoveryVars
OnlyCommitCharges ==
    [][(spent' # spent => committed' # committed)]_recoveryVars
ReleaseNeverCharges ==
    [][((released' # released \/ recorded' # recorded \/ retries' # retries)
        => UNCHANGED <<committed, spent>>)]_recoveryVars
NoReleaseBeforeFlush ==
    [][(\A h \in Handshakes :
          released'[h] \ released[h] # {} =>
            h \in committed \cap releaseMaterial)]_recoveryVars
RecoveryRecordsMonotonic ==
    [][(/\ releaseMaterial \subseteq releaseMaterial'
        /\ \A h \in Handshakes : recorded[h] \subseteq recorded'[h])]_recoveryVars

CommittedDeliveryRecorded ==
    \A h \in Handshakes : (h \in committed) ~> (recorded[h] = Pair(h))

\* Expected failures: each counterexample is a required reachable schedule.
NeverLoseVolatileCommit == lostIntents = {}
NeverCrashInDeliveryWindow ==
    ~(~running /\ \E h \in Handshakes : released[h] \ recorded[h] # {})
NeverRetryDelivery == retries = {}
NeverCrashBetweenReleases ==
    ~(~running /\ \E h \in committed :
        Company(h) \in released[h] /\ Applicant(h) \notin released[h])

=============================================================================
