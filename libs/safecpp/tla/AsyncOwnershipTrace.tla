---- MODULE AsyncOwnershipTrace ----
EXTENDS Naturals, Sequences, AsyncOwnership, AsyncOwnershipTraceData

\* Trace validation module for safecpp::async_slot C++ execution traces.
\* AsyncOwnershipTraceData supplies:
\*   - SlotId: Nat
\*   - Trace: Seq([action, arg0, arg1, slot_id, state, gen, in_flight, active_users, closing, completion_observed])

VARIABLE idx

traceVars == <<vars, idx>>

MatchesRecord(r) ==
    /\ r.slot_id = SlotId
    /\ state = r.state
    /\ gen = r.gen
    /\ in_flight = r.in_flight
    /\ active_users = r.active_users
    /\ closing = r.closing
    /\ (completed_gen = gen) = r.completion_observed

MatchesNextRecord(r) ==
    /\ r.slot_id = SlotId
    /\ state' = r.state
    /\ gen' = r.gen
    /\ in_flight' = r.in_flight
    /\ active_users' = r.active_users
    /\ closing' = r.closing
    /\ (completed_gen' = gen') = r.completion_observed

DeliverCompletionChecked(evSlot, evGen) ==
    /\ evSlot = SlotId
    /\ evGen = gen
    /\ DeliverCompletion

RejectCompletionChecked(evSlot, evGen) ==
    /\ ~(evSlot = SlotId /\ evGen = gen /\ completed_gen # gen /\
         state \in {"Submitted", "CancelRequested"})
    /\ UNCHANGED vars

ProveQuiescentAndRecycleChecked(proofSlot, proofGen) ==
    /\ proofSlot = SlotId
    /\ proofGen = gen
    /\ ProveQuiescentAndRecycle

RejectRecycleChecked(proofSlot, proofGen) ==
    /\ ~(proofSlot = SlotId /\ proofGen = gen /\
         ~in_flight /\ active_users = 0 /\ state \in {"Idle", "Completed"})
    /\ UNCHANGED vars

RequestCloseTrace ==
    IF (~closing \/ state = "Submitted") THEN RequestClose ELSE CloseIdempotent

ActionMatches(r) ==
    CASE r.action = "SubmitStart" -> SubmitStart
      [] r.action = "SubmitSucceed" -> SubmitSucceed
      [] r.action = "SubmitFail" -> SubmitFail
      [] r.action = "RequestCancel" -> RequestCancel
      [] r.action = "CancelNoOp" -> CancelNoOp
      [] r.action = "CancelAfterComplete" -> CancelAfterComplete
      [] r.action = "DeliverCompletion" -> DeliverCompletionChecked(r.arg0, r.arg1)
      [] r.action = "RejectCompletion" -> RejectCompletionChecked(r.arg0, r.arg1)
      [] r.action = "AcquireUser" -> AcquireUser
      [] r.action = "ReleaseUser" -> ReleaseUser
      [] r.action = "RequestClose" -> RequestCloseTrace
      [] r.action = "ProveQuiescentAndRecycle" -> ProveQuiescentAndRecycleChecked(r.arg0, r.arg1)
      [] r.action = "RejectRecycle" -> RejectRecycleChecked(r.arg0, r.arg1)
      [] r.action = "Stutter" -> UNCHANGED vars
      [] r.action = "SettledStutter" -> SettledStutter
      [] OTHER -> FALSE

TraceInit ==
    /\ Len(Trace) >= 1
    /\ Trace[1].action = "Init"
    /\ Init
    /\ idx = 1
    /\ MatchesRecord(Trace[1])

TraceStep ==
    /\ idx < Len(Trace)
    /\ idx' = idx + 1
    /\ ActionMatches(Trace[idx + 1])
    /\ MatchesNextRecord(Trace[idx + 1])

TraceDone ==
    /\ idx = Len(Trace)
    /\ UNCHANGED traceVars

TraceSpec ==
    /\ TraceInit
    /\ [][TraceStep \/ TraceDone]_traceVars
    /\ WF_traceVars(TraceStep)

TraceSafety ==
    /\ idx \in 1..Len(Trace)
    /\ Safety
    /\ MatchesRecord(Trace[idx])

TraceCompletes ==
    <>(idx = Len(Trace))

====
