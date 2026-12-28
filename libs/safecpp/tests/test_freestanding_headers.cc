// Compile-and-symbol verification that all freestanding safecpp headers build
// cleanly under -ffreestanding -fno-exceptions -fno-rtti with zero C++ stdlib,
// heap allocation, exception, or RTTI dependencies.

#include "safecpp/async_ownership.h"
#include "safecpp/bounded_io.h"
#include "safecpp/byte_span.h"
#include "safecpp/checked_arithmetic.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/complete_reset.h"
#include "safecpp/cstring_view.h"
#include "safecpp/initialized_memory.h"
#include "safecpp/integer_conversion.h"
#include "safecpp/integer_conversion_base.h"
#include "safecpp/integer_types.h"
#include "safecpp/linear_type.h"
#include "safecpp/modular_int.h"
#include "safecpp/object_lifetime.h"
#include "safecpp/range_int.h"
#include "safecpp/semantic_int.h"
#include "safecpp/sensitive_context.h"
#include "safecpp/shard_affinity.h"
#include "safecpp/trap.h"
#include "safecpp/validated_view.h"

namespace freestanding_probe {

struct OverloadedAddrOf {
    safecpp::u32 x = 0;
    OverloadedAddrOf* operator&() = delete;
    const OverloadedAddrOf* operator&() const = delete;
};

struct TagA {};

// Constexpr checks across primitives.
static_assert(safecpp::range_int{safecpp::u8{42}}.value() == 42);
static_assert((safecpp::ModularBits<safecpp::u32>{0xFFFFFFFFu} +
               safecpp::ModularBits<safecpp::u32>{1u})
                  .bits() == 0u);
static_assert(safecpp::shard_id::constant<3>().is_valid());
static_assert(safecpp::shard_id::constant<3>().raw() == 3u);
static_assert(!safecpp::shard_id::invalid().is_valid());
static_assert(safecpp::origin_authority{2, 0x1234u, 443}.is_valid());
static_assert(!safecpp::origin_authority{0, 0x1234u, 443}.is_valid());
static_assert(safecpp::identity_digest::anonymous().is_valid());
static_assert(safecpp::ImplicitLifetimeObject<safecpp::u64>);
static_assert(safecpp::ImplicitLifetimeObject<OverloadedAddrOf>);
static_assert(safecpp::byte_count::constant<16>().raw() == 16);
static_assert(safecpp::input_version::initial().is_valid());
static_assert(safecpp::policy_epoch::initial().is_valid());

extern "C" int safecpp_freestanding_exercise(safecpp::u8 (&buf)[32]) noexcept {
    // bounded_io
    safecpp::bounded_writer writer(buf);
    const safecpp::u8 hdr[4]{1, 2, 3, 4};
    if (!writer.try_write(hdr, 4)) return -2;
    safecpp::bounded_reader reader(buf);
    if (!reader.try_limit(4)) return -3;
    safecpp::u8 out[4]{};
    if (!reader.try_read(out, 4)) return -4;

    // object_lifetime + overloaded operator&
    alignas(OverloadedAddrOf) safecpp::u8 raw[sizeof(OverloadedAddrOf)]{};
    OverloadedAddrOf* obj = safecpp::try_start_lifetime_as<OverloadedAddrOf>(raw, sizeof(raw));
    if (obj == nullptr) return -5;
    obj->x = 7;

    safecpp::typed_slot<OverloadedAddrOf> slot;
    if (!slot.try_emplace(OverloadedAddrOf{9})) return -6;
    if (!slot.is_constructed() || slot.try_get() == nullptr) return -7;
    if (!slot.try_destroy()) return -8;

    // shard_affinity
    constexpr auto s1 = safecpp::shard_id::constant<1>();
    constexpr auto s2 = safecpp::shard_id::constant<2>();
    safecpp::shard_local<OverloadedAddrOf> local(s1, OverloadedAddrOf{11});
    if (local.try_access(s2) != nullptr) return -9;
    if (local.try_access(s1) == nullptr) return -10;
    safecpp::shard_message<safecpp::u64> msg;
    if (!safecpp::shard_message<safecpp::u64>::try_make(s1, s2, 99u, &msg)) return -11;
    if (msg.try_open(s2) == nullptr) return -12;

    // sensitive_context
    safecpp::secret_buffer<16> secret;
    if (!secret.try_assign(out, 4)) return -13;
    auto sv = secret.as_sensitive<TagA>();
    auto red = sv.redact();
    if (red.original_size != 4) return -14;
    secret.wipe();

    // semantic_int
    safecpp::byte_count bc{};
    if (!safecpp::byte_count::try_from(16, &bc)) return -15;
    safecpp::byte_count sum{};
    if (!safecpp::byte_count::try_add(bc, bc, &sum) || sum.raw() != 32) return -16;

    // async_ownership
    safecpp::async_slot aslot(1);
    auto ticket = aslot.try_begin_submit();
    if (ticket.is_valid()) {
        if (!aslot.on_submit_ok(static_cast<safecpp::submission_ticket&&>(ticket))) return -17;
        safecpp::completion_evidence ev(1, aslot.generation(), 0);
        if (!aslot.on_terminal_completion(ev)) return -18;
    }

    // validated_view
    safecpp::input_version ver = safecpp::input_version::initial();
    safecpp::policy_epoch ep = safecpp::policy_epoch::initial();
    auto cont = safecpp::suspend_decision(123, ver, ep);
    int resumed = 0;
    if (!cont.try_resume(ver, ep, &resumed) || resumed != 123) return -19;

    // cstring_view + bounded_cstring_writer + TLV bounded_io
    char cbuf[8]{};
    safecpp::bounded_cstring_writer cw(cbuf);
    if (!cw.try_append_chars("ok", 2) || !cw.try_push_char('!')) return -20;
    if (cw.view().size() != 3) return -21;
    safecpp::bounded_reader tlv_r(buf);
    safecpp::u16 be16 = 0;
    if (!tlv_r.try_read_be16(&be16)) return -22;

    return static_cast<int>(out[0] + obj->x);
}

}  // namespace freestanding_probe
