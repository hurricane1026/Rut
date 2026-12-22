#include "rut/runtime/rsa_crypto_worker.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/runtime/crypto_c.h"
#include <new>

#include <errno.h>
#include <openssl/crypto.h>
#include <time.h>

namespace rut {
namespace {
[[nodiscard]] bool try_compute_deadline(u64 now_ms, u64* deadline) {
    const u64 timeout_ms = range_constant<RsaCryptoWorker::kDefaultTimeoutMs>().to_u64();
    if (add_overflow(now_ms, timeout_ms, deadline)) return false;
    return true;
}
}  // namespace

i64 RsaCryptoWorker::op_output_limit(RsaCryptoOp op) {
    switch (op) {
        case RsaCryptoOp::OaepEncrypt:
        case RsaCryptoOp::OaepDecrypt:
            return kMaxOaepOutputBytes;
        case RsaCryptoOp::JweEncrypt:
            return kMaxOutputBytes;
        case RsaCryptoOp::JweDecrypt:
            return kMaxJwePlaintextBytes;
    }
    return 0;
}

bool RsaCryptoWorker::within_deadline(u64 now_ms, u64 deadline_ms) {
    return now_ms != 0 && deadline_ms != 0 && now_ms < deadline_ms;
}

void RsaCryptoWorker::wipe(Slot& slot) {
    OPENSSL_cleanse(slot.pem, sizeof(slot.pem));
    OPENSSL_cleanse(slot.input, sizeof(slot.input));
    OPENSSL_cleanse(slot.output, sizeof(slot.output));
    slot.connection_id = 0;
    slot.request_generation = 0;
    slot.slot_generation = 0;
    slot.deadline_ms = 0;
    slot.succeeded = 0;
    slot.pem_len = 0;
    slot.input_len = 0;
    slot.output_len = 0;
}

void RsaCryptoWorker::cancel_slot(Slot& slot) {
    AtomicState state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
    for (;;) {
        AtomicState next = Empty;
        if (state == Queued) {
            next = CancelQueued;
        } else if (state == Running) {
            next = CancelRunning;
        } else if (state == Done) {
            wipe(slot);
            __atomic_store_n(&slot.state, Empty, __ATOMIC_RELEASE);
            return;
        } else {
            return;
        }
        if (__atomic_compare_exchange_n(
                &slot.state, &state, next, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return;
    }
}

core::Expected<void, Error> RsaCryptoWorker::start() {
    static_assert(kCapacity > 0);
    using SlotIndex = range_int<0, kCapacity>;
    if (started) return core::make_unexpected(Error::make(EALREADY, Error::Source::Thread));
    constexpr auto kStorageSize =
        range_int<sizeof(Slot), sizeof(Slot) + 1>{}.scaled_by<kCapacity>() +
        range_int<sizeof(Scratch), sizeof(Scratch) + 1>{} + range_int<128, 129>{};
    auto allocated = storage.init(kStorageSize.to_u64());
    if (!allocated) return allocated;
    slots = storage.alloc_array<Slot>(range_constant<kCapacity>());
    jwe_scratch = storage.alloc_t<Scratch>();
    if (!slots || !jwe_scratch) {
        storage.destroy();
        slots = nullptr;
        jwe_scratch = nullptr;
        return core::make_unexpected(Error::make(ENOMEM, Error::Source::Mmap));
    }
    SlotIndex i;
    for (;;) {
        ::new (&slots[i.index()]) Slot();
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    __atomic_store_n(&stopping, 0u, __ATOMIC_RELEASE);
    const int rc = pthread_create(&thread, nullptr, entry, this);
    if (rc != 0) {
        storage.destroy();
        slots = nullptr;
        jwe_scratch = nullptr;
        return core::make_unexpected(Error::make(rc, Error::Source::Thread));
    }
    started = true;
    return {};
}

void RsaCryptoWorker::stop() {
    static_assert(kCapacity > 0);
    using SlotIndex = range_int<0, kCapacity>;
    if (!started) return;
    __atomic_store_n(&stopping, 1u, __ATOMIC_RELEASE);
    if (const int error = pthread_join(thread, nullptr); error != 0)
        RUT_TRAP("RsaCryptoWorker::stop: pthread_join failed (error=%d)", error);
    started = false;
    SlotIndex i;
    for (;;) {
        wipe(slots[i.index()]);
        __atomic_store_n(&slots[i.index()].state, Empty, __ATOMIC_RELEASE);
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    OPENSSL_cleanse(jwe_scratch->bytes, sizeof(jwe_scratch->bytes));
    storage.destroy();
    slots = nullptr;
    jwe_scratch = nullptr;
}

RsaCryptoStatus RsaCryptoWorker::call(bool first_call,
                                      ConnectionId connection_id,
                                      u64 generation,
                                      RsaCryptoOp op,
                                      Str pem,
                                      Str input,
                                      u64 now_ms,
                                      u8* output,
                                      i64 output_cap,
                                      i64* output_len,
                                      i64* retry_ms) {
    static_assert(kCapacity > 0);
    using SlotIndex = range_int<0, kCapacity>;
    if (retry_ms) *retry_ms = 0;
    if (!output_len) return RsaCryptoStatus::Invalid;
    *output_len = 0;
    if (!started || !generation || !now_ms || !output) return RsaCryptoStatus::Invalid;
    const i64 cap_limit = op_output_limit(op);
    if (cap_limit <= 0 || output_cap < cap_limit) return RsaCryptoStatus::Invalid;

    if (first_call) {
        range_int<1, kMaxPemBytes + 1> pem_size;
        range_int<0, kMaxInputBytes + 1> input_size;
        if (!pem.ptr || !pem_size.try_set(pem.len.value()) ||
            !input_size.try_set(input.len.value()) || (input_size.value() > 0 && !input.ptr))
            return RsaCryptoStatus::Failed;
        u64 deadline = 0;
        if (!try_compute_deadline(now_ms, &deadline)) return RsaCryptoStatus::Failed;
        SlotIndex i;
        for (;;) {
            auto& slot = slots[i.index()];
            if (__atomic_load_n(&slot.state, __ATOMIC_ACQUIRE) != Empty) {
                if (!i.try_set((i + range_constant<1>()).value())) break;
                continue;
            }
            __builtin_memcpy(slot.pem, pem.ptr, pem_size.to_u64());
            if (input_size.value() > 0)
                __builtin_memcpy(slot.input, input.ptr, input_size.to_u64());
            slot.connection_id = connection_id;
            slot.request_generation = generation;
            slot.slot_generation = next_generation == 0 ? u64{1} : next_generation;
            next_generation = wrap_seq<GenerationSeqTag>(slot.slot_generation).next().raw();
            slot.deadline_ms = deadline;
            slot.op = op;
            slot.succeeded = 0;
            slot.pem_len = pem_size.value();
            slot.input_len = input_size.value();
            slot.output_len = 0;
            __atomic_store_n(&slot.state, Queued, __ATOMIC_RELEASE);
            if (retry_ms) *retry_ms = 1;
            return RsaCryptoStatus::Pending;
        }
        return RsaCryptoStatus::Failed;
    }

    SlotIndex i;
    for (;;) {
        auto& slot = slots[i.index()];
        const AtomicState state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
        if ((state == Queued || state == Running || state == Done) &&
            slot.connection_id == connection_id && slot.request_generation == generation &&
            slot.op == op) {
            if (state == Queued || state == Running) {
                if (!within_deadline(now_ms, slot.deadline_ms)) {
                    cancel_slot(slot);
                    return RsaCryptoStatus::Failed;
                }
                if (retry_ms) *retry_ms = 1;
                return RsaCryptoStatus::Pending;
            }
            const bool ok = slot.succeeded != 0;
            range_int<0, kMaxOutputBytes + 1> produced;
            const bool valid_len =
                produced.try_set(slot.output_len) && produced.value() <= output_cap;
            if (ok && valid_len && produced.value() > 0)
                __builtin_memcpy(output, slot.output, produced.to_u64());
            wipe(slot);
            __atomic_store_n(&slot.state, Empty, __ATOMIC_RELEASE);
            if (!ok || !valid_len) return RsaCryptoStatus::Failed;
            *output_len = produced.value();
            return RsaCryptoStatus::Succeeded;
        }
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    return RsaCryptoStatus::Failed;
}

void RsaCryptoWorker::cancel(ConnectionId connection_id) {
    static_assert(kCapacity > 0);
    using SlotIndex = range_int<0, kCapacity>;
    if (!started) return;
    SlotIndex i;
    for (;;) {
        auto& slot = slots[i.index()];
        const AtomicState state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
        if ((state == Queued || state == Running || state == Done) &&
            slot.connection_id == connection_id)
            cancel_slot(slot);
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
}

void RsaCryptoWorker::cancel(ConnectionId connection_id, u64 generation) {
    static_assert(kCapacity > 0);
    using SlotIndex = range_int<0, kCapacity>;
    if (!started || !generation) return;
    SlotIndex i;
    for (;;) {
        auto& slot = slots[i.index()];
        const AtomicState state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
        if ((state == Queued || state == Running || state == Done) &&
            slot.connection_id == connection_id && slot.request_generation == generation)
            cancel_slot(slot);
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
}

void* RsaCryptoWorker::entry(void* self) {
    reinterpret_cast<RsaCryptoWorker*>(self)->run();
    return nullptr;
}

void RsaCryptoWorker::run() {
    static_assert(kCapacity > 0);
    using SlotIndex = range_int<0, kCapacity>;
    const timespec idle{0, 1000000};
    while (!__atomic_load_n(&stopping, __ATOMIC_ACQUIRE)) {
        bool worked = false;
        SlotIndex i;
        for (;;) {
            if (__atomic_load_n(&stopping, __ATOMIC_ACQUIRE)) break;
            auto& slot = slots[i.index()];
            AtomicState state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
            if (state == CancelQueued) {
                wipe(slot);
                __atomic_store_n(&slot.state, Empty, __ATOMIC_RELEASE);
                worked = true;
                if (!i.try_set((i + range_constant<1>()).value())) break;
                continue;
            }
            state = Queued;
            if (!__atomic_compare_exchange_n(
                    &slot.state, &state, Running, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                if (!i.try_set((i + range_constant<1>()).value())) break;
                continue;
            }
            range_int<1, kMaxPemBytes + 1> pem_size;
            range_int<0, kMaxInputBytes + 1> input_size;
            rut_crypto_size_v1 produced = 0;
            rut_crypto_flag_v1 ok = 0;
            if (pem_size.try_set(slot.pem_len) && input_size.try_set(slot.input_len)) {
                const auto* pem_u8 = reinterpret_cast<const uint8_t*>(slot.pem);
                const auto pem_len = pem_size.to<rut_crypto_size_v1>();
                const auto input_len = input_size.to<rut_crypto_size_v1>();
                if (slot.op == RsaCryptoOp::OaepEncrypt) {
                    ok = rut_crypto_rsa_oaep_encrypt_v1(pem_u8,
                                                        pem_len,
                                                        slot.input,
                                                        input_len,
                                                        slot.output,
                                                        kMaxOaepOutputBytes,
                                                        &produced);
                } else if (slot.op == RsaCryptoOp::OaepDecrypt) {
                    ok = rut_crypto_rsa_oaep_decrypt_v1(pem_u8,
                                                        pem_len,
                                                        slot.input,
                                                        input_len,
                                                        slot.output,
                                                        kMaxOaepOutputBytes,
                                                        &produced);
                } else if (slot.op == RsaCryptoOp::JweEncrypt) {
                    ok = rut_crypto_jwe_encrypt_with_scratch_v1(pem_u8,
                                                                pem_len,
                                                                slot.input,
                                                                input_len,
                                                                jwe_scratch->bytes,
                                                                kJweScratchBytes,
                                                                slot.output,
                                                                kMaxOutputBytes,
                                                                &produced);
                } else {
                    ok = rut_crypto_jwe_decrypt_with_scratch_v1(pem_u8,
                                                                pem_len,
                                                                slot.input,
                                                                input_len,
                                                                jwe_scratch->bytes,
                                                                kJweScratchBytes,
                                                                slot.output,
                                                                kMaxJwePlaintextBytes,
                                                                &produced);
                }
            }
            OPENSSL_cleanse(slot.pem, sizeof(slot.pem));
            OPENSSL_cleanse(slot.input, sizeof(slot.input));
            OPENSSL_cleanse(jwe_scratch->bytes, sizeof(jwe_scratch->bytes));
            slot.pem_len = 0;
            slot.input_len = 0;
            range_int<0, kMaxOutputBytes + 1> checked_out;
            if (ok && checked_out.try_set(produced)) {
                slot.succeeded = 1;
                slot.output_len = checked_out.value();
            } else {
                OPENSSL_cleanse(slot.output, sizeof(slot.output));
                slot.succeeded = 0;
                slot.output_len = 0;
            }
            state = Running;
            if (!__atomic_compare_exchange_n(
                    &slot.state, &state, Done, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
                wipe(slot);
                __atomic_store_n(&slot.state, Empty, __ATOMIC_RELEASE);
            }
            worked = true;
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
        if (!worked) nanosleep(&idle, nullptr);
    }
}

}  // namespace rut
