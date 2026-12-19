#pragma once

#include "rut/runtime/flight_ledger.h"

namespace rut {

// Synthetic events exercise the same validation and one-shot claim as dispatch.
class CompletionDispatchFixture {
    CompletionDispatch dispatch;

public:
    explicit CompletionDispatchFixture(const IoEvent& event) : dispatch(event) {}

    RUT_RETURN_TYPESTATE(unconsumed)
    [[nodiscard]] CompletionProof claim() { return dispatch.claim(); }
};

}  // namespace rut
