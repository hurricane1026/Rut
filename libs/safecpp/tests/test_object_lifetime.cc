#include "safecpp/object_lifetime.h"

#include <stdio.h>
#include <stdlib.h>

using namespace safecpp;

namespace {

void expect(bool cond, const char* expr, int line) {
    if (!cond) {
        ::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        ::exit(1);
    }
}

#define EXPECT(expr) expect((expr), #expr, __LINE__)

struct PacketHeader {
    u32 magic;
    u32 length;
};

struct TrackedOwner {
    int* destroy_count;
    int value;

    TrackedOwner(int* counter, int v) noexcept : destroy_count(counter), value(v) {}
    TrackedOwner(const TrackedOwner&) = delete;
    TrackedOwner& operator=(const TrackedOwner&) = delete;
    ~TrackedOwner() noexcept { ++(*destroy_count); }
};

enum class SampleTag : u8 { A = 1, B = 2 };

struct Agg {
    int x;
};

struct DefaultedDtorAgg {
    int x;
    ~DefaultedDtorAgg() = default;
};

struct UserDtorAgg {
    int x;
    ~UserDtorAgg() {}
};

struct DelDtorAgg {
    int x;
    ~DelDtorAgg() = delete;
};

struct NonAggCodex {
    int x;
    NonAggCodex(int v) : x(v) {}
    NonAggCodex(const NonAggCodex&) = delete;
    NonAggCodex(NonAggCodex&&) = delete;
    NonAggCodex& operator=(const NonAggCodex&) = default;
};

struct NonAggTrivDefault {
    int x;
    NonAggTrivDefault() = default;
    NonAggTrivDefault(int v) : x(v) {}
    NonAggTrivDefault(const NonAggTrivDefault&) = delete;
    NonAggTrivDefault(NonAggTrivDefault&&) = delete;
};

struct NonAggTrivCopy {
    int x;
    NonAggTrivCopy(int v) : x(v) {}
    NonAggTrivCopy(const NonAggTrivCopy&) = default;
    NonAggTrivCopy(NonAggTrivCopy&&) = delete;
};

struct NonAggTrivMove {
    int x;
    NonAggTrivMove(int v) : x(v) {}
    NonAggTrivMove(const NonAggTrivMove&) = delete;
    NonAggTrivMove(NonAggTrivMove&&) = default;
};

struct NonAggDelDtor {
    int x;
    NonAggDelDtor() = default;
    ~NonAggDelDtor() = delete;
};

struct NonAggUserDtor {
    int x;
    NonAggUserDtor() = default;
    ~NonAggUserDtor() {}
};

struct NonAggUserDefault {
    int x;
    NonAggUserDefault() : x(0) {}
    NonAggUserDefault(const NonAggUserDefault&) = delete;
    NonAggUserDefault(NonAggUserDefault&&) = delete;
};

// Verify ImplicitLifetimeObject concept accuracy.
static_assert(ImplicitLifetimeObject<int>);
static_assert(ImplicitLifetimeObject<int*>);
static_assert(ImplicitLifetimeObject<SampleTag>);
static_assert(ImplicitLifetimeObject<int[4]>);
static_assert(ImplicitLifetimeObject<Agg>);
static_assert(ImplicitLifetimeObject<Agg[2]>);
static_assert(ImplicitLifetimeObject<DefaultedDtorAgg>);
static_assert(ImplicitLifetimeObject<NonAggTrivDefault>);
static_assert(ImplicitLifetimeObject<NonAggTrivCopy>);
static_assert(ImplicitLifetimeObject<NonAggTrivMove>);

static_assert(TriviallyCopyableObject<NonAggCodex>);
static_assert(!ImplicitLifetimeObject<NonAggCodex>);
static_assert(!ImplicitLifetimeObject<NonAggDelDtor>);
static_assert(!ImplicitLifetimeObject<UserDtorAgg>);
static_assert(!ImplicitLifetimeObject<NonAggUserDtor>);
static_assert(!ImplicitLifetimeObject<NonAggUserDefault>);
#if defined(__has_builtin) && __has_builtin(__builtin_is_implicit_lifetime)
static_assert(detail::is_implicit_lifetime_v<DelDtorAgg>);
#endif

// Directly exercise the freestanding fallback used on GCC 14 / Clang 22.
static_assert(detail::is_implicit_lifetime_fallback_v<int>);
static_assert(detail::is_implicit_lifetime_fallback_v<int*>);
static_assert(detail::is_implicit_lifetime_fallback_v<SampleTag>);
static_assert(detail::is_implicit_lifetime_fallback_v<int[4]>);
static_assert(detail::is_implicit_lifetime_fallback_v<Agg>);
static_assert(detail::is_implicit_lifetime_fallback_v<Agg[2]>);
static_assert(detail::is_implicit_lifetime_fallback_v<DefaultedDtorAgg>);
static_assert(detail::is_implicit_lifetime_fallback_v<NonAggTrivDefault>);
static_assert(detail::is_implicit_lifetime_fallback_v<NonAggTrivCopy>);
static_assert(detail::is_implicit_lifetime_fallback_v<NonAggTrivMove>);
static_assert(!detail::is_implicit_lifetime_fallback_v<NonAggCodex>);
static_assert(!detail::is_implicit_lifetime_fallback_v<NonAggCodex[2]>);
static_assert(!detail::is_implicit_lifetime_fallback_v<NonAggDelDtor>);
static_assert(!detail::is_implicit_lifetime_fallback_v<UserDtorAgg>);
static_assert(!detail::is_implicit_lifetime_fallback_v<NonAggUserDtor>);
static_assert(!detail::is_implicit_lifetime_fallback_v<NonAggUserDefault>);
static_assert(!detail::is_implicit_lifetime_fallback_v<int[]>);
static_assert(!detail::is_implicit_lifetime_fallback_v<void()>);

void test_byte_load_store() {
    PacketHeader in{0x12345678u, 64u};
    u8 exact[sizeof(PacketHeader)]{};
    store_exact_bytes(exact, in);

    PacketHeader out = load_exact_bytes<PacketHeader>(exact);
    EXPECT(out.magic == 0x12345678u && out.length == 64u);

    u8 small[4]{};
    EXPECT(!try_store_bytes(small, in));
    EXPECT(!try_load_bytes(small, &out));
    EXPECT(!try_load_bytes<PacketHeader>(nullptr, sizeof(PacketHeader), &out));
    EXPECT(!try_store_bytes<PacketHeader>(nullptr, sizeof(PacketHeader), in));

    u8 padded[sizeof(PacketHeader) + 3]{};
    EXPECT(try_store_bytes(padded + 1, sizeof(PacketHeader), in));
    PacketHeader unaligned_out{0, 0};
    EXPECT(try_load_bytes(padded + 1, sizeof(PacketHeader), &unaligned_out));
    EXPECT(unaligned_out.magic == in.magic && unaligned_out.length == in.length);
}

void test_start_lifetime_as() {
    alignas(PacketHeader) u8 buf[sizeof(PacketHeader) + 4]{};
    PacketHeader orig{0xCAFEBABEu, 128u};
    EXPECT(try_store_bytes(buf, sizeof(buf), orig));

    PacketHeader* live = try_start_lifetime_as<PacketHeader>(buf, sizeof(buf));
    EXPECT(live != nullptr);
    EXPECT(live->magic == 0xCAFEBABEu && live->length == 128u);

    // Unaligned address must be rejected.
    EXPECT(try_start_lifetime_as<PacketHeader>(buf + 1, sizeof(PacketHeader)) == nullptr);
    // Undersized buffer must be rejected.
    EXPECT(try_start_lifetime_as<PacketHeader>(buf, sizeof(PacketHeader) - 1) == nullptr);
    // Null buffer must be rejected.
    EXPECT(try_start_lifetime_as<PacketHeader>(static_cast<void*>(nullptr), sizeof(PacketHeader)) ==
           nullptr);

    PacketHeader cload{0, 0};
    const u8* cbuf = buf;
    EXPECT(try_load_bytes(cbuf, sizeof(buf), &cload));
    EXPECT(cload.length == 128u);

    alignas(NonAggTrivCopy) u8 copy_buf[sizeof(NonAggTrivCopy)]{};
    auto* copy_live = try_start_lifetime_as<NonAggTrivCopy>(copy_buf, sizeof(copy_buf));
    EXPECT(copy_live != nullptr);

    alignas(Agg) u8 agg_buf[sizeof(Agg)]{};
    auto* agg_live = try_start_lifetime_as<Agg>(agg_buf, sizeof(agg_buf));
    EXPECT(agg_live != nullptr);
}

void test_typed_slot() {
    int destroyed = 0;
    {
        typed_slot<TrackedOwner> slot;
        EXPECT(!slot.is_constructed());
        EXPECT(slot.try_get() == nullptr);
        EXPECT(!slot.try_destroy());

        EXPECT(slot.try_emplace(&destroyed, 99));
        EXPECT(slot.is_constructed());
        EXPECT(slot.try_get() != nullptr && slot.try_get()->value == 99);
        // Second emplace must fail while live to prevent overwriting an owner.
        EXPECT(!slot.try_emplace(&destroyed, 100));
        EXPECT(slot.try_get()->value == 99);
        EXPECT(destroyed == 0);

        EXPECT(slot.try_destroy());
        EXPECT(destroyed == 1);
        EXPECT(!slot.is_constructed());
        EXPECT(slot.try_get() == nullptr);

        // Re-construct and let RAII destructor clean up.
        EXPECT(slot.try_emplace(&destroyed, 7));
        EXPECT(slot.get_or_trap().value == 7);
    }
    EXPECT(destroyed == 2);
}

struct OverloadedAddrOf {
    int v = 0;

    OverloadedAddrOf* operator&() noexcept { return __builtin_addressof(decoy()); }
    const OverloadedAddrOf* operator&() const noexcept { return __builtin_addressof(decoy()); }

    static OverloadedAddrOf& decoy() noexcept {
        static OverloadedAddrOf d{99};
        return d;
    }
};

static_assert(TriviallyCopyableObject<OverloadedAddrOf>);

void test_overloaded_address_of() {
    OverloadedAddrOf::decoy().v = 99;
    OverloadedAddrOf in{42};
    EXPECT((&in)->v == 99);

    u8 exact[sizeof(OverloadedAddrOf)]{};
    store_exact_bytes(exact, in);
    OverloadedAddrOf out = load_exact_bytes<OverloadedAddrOf>(exact);
    EXPECT(out.v == 42);
    EXPECT(OverloadedAddrOf::decoy().v == 99);

    u8 dyn[sizeof(OverloadedAddrOf)]{};
    EXPECT(try_store_bytes(dyn, sizeof(dyn), in));
    OverloadedAddrOf dyn_out{0};
    EXPECT(try_load_bytes(dyn, sizeof(dyn), __builtin_addressof(dyn_out)));
    EXPECT(dyn_out.v == 42);
    EXPECT(OverloadedAddrOf::decoy().v == 99);

    typed_slot<OverloadedAddrOf> slot;
    EXPECT(slot.try_emplace(OverloadedAddrOf{42}));
    EXPECT(slot.try_get() != nullptr);
    EXPECT(slot.try_get()->v == 42);
    const typed_slot<OverloadedAddrOf>& cslot = slot;
    EXPECT(cslot.try_get() != nullptr);
    EXPECT(cslot.try_get()->v == 42);
}

}  // namespace

int main() {
    test_byte_load_store();
    test_start_lifetime_as();
    test_typed_slot();
    test_overloaded_address_of();
    return 0;
}
