#include "safecpp/object_lifetime.h"
#include "safecpp/range_int.h"
#include "safecpp/shard_affinity.h"

#include <stdio.h>
#include <string.h>

using namespace safecpp;

namespace {

int run_ok() noexcept {
    constexpr auto s1 = shard_id::constant<1>();
    shard_local<int> local(s1, 42);
    if (local.access_or_trap(s1) != 42) return 2;

    typed_slot<int> slot;
    if (!slot.try_emplace(7)) return 3;
    if (slot.get_or_trap() != 7) return 4;
    const typed_slot<int>& cslot = slot;
    if (cslot.get_or_trap() != 7) return 5;
    if (!slot.try_destroy()) return 6;

    range_int<0, 3> r;
    if (!r.try_set(1)) return 7;
    ++r;
    if (r.value() != 2) return 8;
    --r;
    if (r.value() != 1) return 9;
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) return 99;
    const char* mode = argv[1];

    if (::strcmp(mode, "ok") == 0) return run_ok();

    if (::strcmp(mode, "shard_wrong") == 0) {
        shard_local<int> local(shard_id::constant<1>(), 10);
        return local.access_or_trap(shard_id::constant<2>());
    }
    if (::strcmp(mode, "shard_invalid_const") == 0) {
        const shard_local<int> local(shard_id::constant<1>(), 10);
        return local.access_or_trap(shard_id::invalid());
    }
    if (::strcmp(mode, "slot_unconstructed") == 0) {
        typed_slot<int> slot;
        return slot.get_or_trap();
    }
    if (::strcmp(mode, "slot_after_destroy_const") == 0) {
        typed_slot<int> slot;
        (void)slot.try_emplace(5);
        (void)slot.try_destroy();
        const typed_slot<int>& cslot = slot;
        return cslot.get_or_trap();
    }
    if (::strcmp(mode, "range_inc_oob") == 0) {
        range_int<0, 2> r;
        (void)r.try_set(1);
        ++r;
        return static_cast<int>(r.value());
    }
    if (::strcmp(mode, "range_dec_oob") == 0) {
        range_int<0, 2> r;
        (void)r.try_set(0);
        --r;
        return static_cast<int>(r.value());
    }

    ::fprintf(stderr, "unknown mode: %s\n", mode);
    return 98;
}
