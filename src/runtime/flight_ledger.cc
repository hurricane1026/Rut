#include "rut/runtime/flight_ledger.h"

namespace rut {

// Keep the compile-time proof mandatory without repeating its exhaustive
// evaluation in every translation unit that includes the ledger interface.
static_assert(verify_flight_state_model_exhaustive(),
              "FlightStateModel exhaustive safety/conservation/liveness proof failed");

}  // namespace rut
