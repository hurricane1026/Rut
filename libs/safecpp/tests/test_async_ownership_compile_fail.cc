#include "safecpp/async_ownership.h"

void leak_submission_ticket(safecpp::async_slot& slot, bool ok) {
    auto ticket = slot.try_begin_submit();
    if (!ticket.is_valid()) return;
    if (ok) {
        (void)slot.on_submit_ok(static_cast<safecpp::submission_ticket&&>(ticket));
    }
    // expected-error@+1 {{invalid invocation of method '~submission_ticket' on object 'ticket' while it is in the 'unknown' state}}
}

void leak_quiescent_proof(safecpp::async_slot& slot) {
    auto proof = slot.try_prove_quiescent();
    if (!proof.is_valid()) return;
    // expected-error@+1 {{invalid invocation of method '~quiescent_proof' on object 'proof' while it is in the 'unconsumed' state}}
}

void double_consume_proof(safecpp::async_slot& slot) {
    auto proof = slot.try_prove_quiescent();
    if (!proof.is_valid()) return;
    (void)slot.try_recycle(static_cast<safecpp::quiescent_proof&&>(proof));
    // expected-error@+1 {{argument not in expected state; expected 'unconsumed', observed 'consumed'}}
    (void)slot.try_recycle(static_cast<safecpp::quiescent_proof&&>(proof));
}

void leak_user_lease(safecpp::async_slot& slot) {
    auto lease = slot.try_acquire_user();
    if (!lease.is_valid()) return;
    // expected-error@+1 {{invalid invocation of method '~async_user_lease' on object 'lease' while it is in the 'unconsumed' state}}
}

void reject_double_release_user_lease(safecpp::async_slot& slot) {
    auto lease = slot.try_acquire_user();
    if (!lease.is_valid()) return;
    (void)slot.release_user(static_cast<safecpp::async_user_lease&&>(lease));
    // expected-error@+1 {{argument not in expected state; expected 'unconsumed', observed 'consumed'}}
    (void)slot.release_user(static_cast<safecpp::async_user_lease&&>(lease));
}

void reject_double_submit_ticket_consume(safecpp::async_slot& slot) {
    auto ticket = slot.try_begin_submit();
    if (!ticket.is_valid()) return;
    (void)slot.on_submit_ok(static_cast<safecpp::submission_ticket&&>(ticket));
    // expected-error@+1 {{argument not in expected state; expected 'unconsumed', observed 'consumed'}}
    (void)slot.on_submit_failed(static_cast<safecpp::submission_ticket&&>(ticket));
}

void forge_quiescent_proof() {
    // expected-error@+1 {{calling a private constructor of class 'safecpp::quiescent_proof'}}
    safecpp::quiescent_proof forged(1, 1, true);
    (void)forged;
}

void reject_slot_copy(safecpp::async_slot& slot) {
    // expected-error@+1 {{call to deleted constructor}}
    safecpp::async_slot copy(slot);
    (void)copy;
}
