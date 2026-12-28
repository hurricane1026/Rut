---- MODULE AsyncOwnership ----
EXTENDS Naturals

CONSTANTS
    MaxGen,
    MaxUsers,
    AllowPrematureRecycle,
    AllowCancelImmediateRecycle

VARIABLES
    state,          \* "Idle", "Submitting", "Submitted", "CancelRequested", "Completed"
    gen,            \* 1..MaxGen
    in_flight,      \* BOOLEAN: kernel/backend currently owns storage
    active_users,   \* 0..MaxUsers
    closing,        \* BOOLEAN
    completed_gen,  \* 0..MaxGen: last generation that observed terminal completion
    recycled_unsafe \* BOOLEAN: latched TRUE if storage was recycled while in_flight or users > 0

vars == <<state, gen, in_flight, active_users, closing, completed_gen, recycled_unsafe>>

States == {"Idle", "Submitting", "Submitted", "CancelRequested", "Completed"}

TypeOK ==
    /\ state \in States
    /\ gen \in 1..MaxGen
    /\ in_flight \in BOOLEAN
    /\ active_users \in 0..MaxUsers
    /\ closing \in BOOLEAN
    /\ completed_gen \in 0..MaxGen
    /\ recycled_unsafe \in BOOLEAN

Init ==
    /\ state = "Idle"
    /\ gen = 1
    /\ in_flight = FALSE
    /\ active_users = 0
    /\ closing = FALSE
    /\ completed_gen = 0
    /\ recycled_unsafe = FALSE

SubmitStart ==
    /\ state = "Idle"
    /\ ~closing
    /\ state' = "Submitting"
    /\ in_flight' = TRUE
    /\ UNCHANGED <<gen, active_users, closing, completed_gen, recycled_unsafe>>

SubmitSucceed ==
    /\ state = "Submitting"
    /\ state' = "Submitted"
    /\ UNCHANGED <<gen, in_flight, active_users, closing, completed_gen, recycled_unsafe>>

SubmitFail ==
    /\ state = "Submitting"
    /\ state' = "Idle"
    /\ in_flight' = FALSE
    /\ UNCHANGED <<gen, active_users, closing, completed_gen, recycled_unsafe>>

RequestCancel ==
    /\ state = "Submitted"
    /\ IF AllowCancelImmediateRecycle /\ gen < MaxGen THEN
         /\ recycled_unsafe' = TRUE
         /\ state' = "Idle"
         /\ gen' = gen + 1
         /\ in_flight' = TRUE
         /\ UNCHANGED <<active_users, closing, completed_gen>>
       ELSE
         /\ state' = "CancelRequested"
         /\ UNCHANGED <<gen, in_flight, active_users, closing, completed_gen, recycled_unsafe>>

\* Cancel arriving after terminal completion is a harmless no-op.
CancelAfterComplete ==
    /\ state = "Completed"
    /\ UNCHANGED vars

\* Cancel arriving from any state other than Submitted is a harmless no-op.
CancelNoOp ==
    /\ state # "Submitted"
    /\ UNCHANGED vars

\* Idempotent close when already closing and no Submitted op needs cancelling.
CloseIdempotent ==
    /\ closing
    /\ state # "Submitted"
    /\ UNCHANGED vars

DeliverCompletion ==
    /\ state \in {"Submitted", "CancelRequested"}
    /\ completed_gen # gen
    /\ state' = "Completed"
    /\ in_flight' = FALSE
    /\ completed_gen' = gen
    /\ UNCHANGED <<gen, active_users, closing, recycled_unsafe>>

AcquireUser ==
    /\ ~closing
    /\ active_users < MaxUsers
    /\ active_users' = active_users + 1
    /\ UNCHANGED <<state, gen, in_flight, closing, completed_gen, recycled_unsafe>>

ReleaseUser ==
    /\ active_users > 0
    /\ active_users' = active_users - 1
    /\ UNCHANGED <<state, gen, in_flight, closing, completed_gen, recycled_unsafe>>

RequestClose ==
    /\ (~closing \/ state = "Submitted")
    /\ closing' = TRUE
    /\ state' = IF state = "Submitted" THEN "CancelRequested" ELSE state
    /\ UNCHANGED <<gen, in_flight, active_users, completed_gen, recycled_unsafe>>

ProveQuiescentAndRecycle ==
    /\ gen < MaxGen
    /\ IF AllowPrematureRecycle THEN
         /\ (state \in {"Submitted", "CancelRequested", "Completed"} \/ (state = "Idle" /\ closing))
         /\ recycled_unsafe' = (recycled_unsafe \/ in_flight \/ active_users > 0)
         /\ state' = "Idle"
         /\ gen' = gen + 1
         /\ closing' = FALSE
         /\ UNCHANGED <<in_flight, active_users, completed_gen>>
       ELSE
         /\ state \in {"Idle", "Completed"}
         /\ ~in_flight
         /\ active_users = 0
         /\ state' = "Idle"
         /\ gen' = gen + 1
         /\ closing' = FALSE
         /\ UNCHANGED <<in_flight, active_users, completed_gen, recycled_unsafe>>

\* Terminal settled state once MaxGen is reached and no work remains.
SettledStutter ==
    /\ gen = MaxGen
    /\ ~in_flight
    /\ active_users = 0
    /\ state \in {"Idle", "Completed"}
    /\ UNCHANGED vars

Next ==
    \/ SubmitStart
    \/ SubmitSucceed
    \/ SubmitFail
    \/ RequestCancel
    \/ CancelAfterComplete
    \/ DeliverCompletion
    \/ AcquireUser
    \/ ReleaseUser
    \/ RequestClose
    \/ ProveQuiescentAndRecycle
    \/ SettledStutter

\* Safety invariants
InFlightMatchesState ==
    in_flight = (state \in {"Submitting", "Submitted", "CancelRequested"})

NoUnsafeRecycle ==
    ~recycled_unsafe

NoDoubleCompletion ==
    (state = "Completed") => (completed_gen = gen)

Safety ==
    /\ TypeOK
    /\ NoUnsafeRecycle
    /\ InFlightMatchesState
    /\ NoDoubleCompletion

\* Weak fairness on completion, user release, and submission resolution ensures
\* every in-flight operation eventually settles.
Fairness ==
    /\ WF_vars(SubmitSucceed)
    /\ WF_vars(SubmitFail)
    /\ WF_vars(DeliverCompletion)
    /\ WF_vars(ReleaseUser)

Spec == Init /\ [][Next]_vars /\ Fairness

\* Liveness: every in-flight operation eventually finishes and settles to Idle or Completed.
Settles ==
    [](in_flight => <>(~in_flight))

====
