#include "rut/runtime/http_call.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/runtime/json.h"
#include <new>

#include <errno.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <time.h>

namespace rut {
namespace {
[[nodiscard]] bool batch_shape(const HttpCallWorker::BatchReservation& reservation,
                               HttpCallWorker* owner) {
    if (reservation.owner != owner || reservation.count < 2 ||
        reservation.count > HttpCallWorker::kMaxBatchArms || reservation.generation == 0 ||
        reservation.race_epoch == 0)
        return false;
    for (u8 i = 0; i < reservation.count; ++i) {
        if (reservation.slots[i] >= HttpCallWorker::kCapacity) return false;
        for (u8 j = 0; j < i; ++j)
            if (reservation.slots[i] == reservation.slots[j]) return false;
    }
    return true;
}
[[nodiscard]] u8 batch_arm_bit(u8 arm) {
    if (arm == 0) return 1;
    if (arm == 1) return 2;
    if (arm == 2) return 4;
    if (arm == 3) return 8;
    return 0;
}
[[nodiscard]] bool slot_within_timeout(u64 now, u64 started, HttpCallWorker::TimeoutMs timeout_ms) {
    u64 elapsed = 0;
    if (sub_overflow(now, started, &elapsed)) return false;
    range_int<0, HttpCallWorker::kMaxTimeoutMs> elapsed_ms;
    return elapsed_ms.try_set(elapsed) && elapsed_ms.value() < timeout_ms.value();
}
bool same(Str a, Str b) {
    return http_header_name_eq_ci(a.ptr, a.len.value(), b.ptr, b.len.value());
}
[[nodiscard]] bool decoded(json::Document& doc, i64 node, char* out, i64 cap, i64* length) {
    if (!length) return false;
    json::Writer writer{out, cap};
    if (!doc.string(node, writer) || !writer.ok) return false;
    *length = writer.len;
    return true;
}
bool header_allowed(Str name) {
    if (!name.ptr || name.len.value() <= 0 || name.len.value() > 128 ||
        validate_response_header(name.ptr, name.len, "", StrLength{}) != HttpHeaderValidation::Ok)
        return false;
    constexpr Str forbidden[] = {lit_str("Host"),
                                 lit_str("Content-Length"),
                                 lit_str("Transfer-Encoding"),
                                 lit_str("Connection"),
                                 lit_str("Keep-Alive"),
                                 lit_str("Upgrade"),
                                 lit_str("TE"),
                                 lit_str("Trailer"),
                                 lit_str("Proxy-Connection"),
                                 lit_str("Accept-Encoding")};
    for (auto field : forbidden)
        if (same(name, field)) return false;
    return true;
}
bool response_document(HttpsFetch& fetch, HttpCallReply& reply) {
    ParsedResponse response{};
    if (!fetch.headers(response)) return false;
    json::Writer out{reply.document, sizeof(reply.document)};
    char status[4];
    const int size = snprintf(status, sizeof(status), "%u", fetch.status());
    if (size != 3) return false;
    out.text(lit_str("{\"ok\":true,\"status\":"));
    out.text({status, 3});
    out.text(lit_str(",\"headers\":{"));
    bool first = true;
    for (u32 i = 0; i < response.header_count; ++i) {
        const auto name = response.headers[i].name;
        bool seen = false;
        for (u32 j = 0; j < i; ++j)
            if (same(name, response.headers[j].name)) seen = true;
        if (seen) continue;
        if (!first) out.put(',');
        first = false;
        u8 lower[128];
        if (name.len.value() > range_constant<sizeof(lower)>().value()) return false;
        for (i64 j = 0; j < name.len.value(); ++j) {
            const u8 byte = byte_value(name.ptr[j]);
            using Uppercase = range_int<'A', 'Z' + 1>;
            Uppercase upper;
            lower[j] = upper.try_set(byte)
                           ? (upper + range_int<'a' - 'A', 'a' - 'A' + 1>{}).to<u8>()
                           : byte;
        }
        if (!json::quote({reinterpret_cast<const char*>(lower), name.len.value()}, out))
            return false;
        out.text(lit_str(":["));
        bool value_first = true;
        for (u32 j = i; j < response.header_count; ++j) {
            if (!same(name, response.headers[j].name)) continue;
            if (!value_first) out.put(',');
            value_first = false;
            if (!json::quote(response.headers[j].value, out)) return false;
        }
        out.put(']');
    }
    out.text(lit_str("},\"body\":"));
    if (!json::quote(fetch.body(), out)) return false;
    out.put('}');
    if (!out.ok) return false;
    if (!range_int{out.len}.to(&reply.length)) return false;
    reply.status = 0;
    return true;
}
}  // namespace

bool http_call_policy(Str configuration, HttpsEndpoint& endpoint) {
    endpoint = {};
    endpoint.tls.enabled = true;
    if (!configuration.ptr || configuration.len.value() <= 0 || configuration.len.value() > 2048)
        return false;
    thread_local json::Document doc;
    if (!doc.parse(configuration) || doc.nodes[0].kind != json::Kind::Object) return false;
    u32 seen = 0;
    for (i64 n = doc.nodes[0].child; n != json::kNone; n = doc.nodes[n].next) {
        json::Writer key{doc.scratch};
        if (!doc.string(doc.nodes[n].key, key)) return false;
        const Str name{doc.scratch, key.len};
        u32 bit = 0, cap = 0;
        char* value = nullptr;
        if (name.eq(lit_str("address"))) {
            bit = 1;
            value = endpoint.address;
            cap = sizeof(endpoint.address);
        } else if (name.eq(lit_str("serverName"))) {
            bit = 2;
            value = endpoint.tls.server_name;
            cap = sizeof(endpoint.tls.server_name);
        } else if (name.eq(lit_str("caFile"))) {
            bit = 4;
            value = endpoint.tls.ca;
            cap = sizeof(endpoint.tls.ca);
        } else if (name.eq(lit_str("certFile"))) {
            bit = 64;
            value = endpoint.tls.cert;
            cap = sizeof(endpoint.tls.cert);
        } else if (name.eq(lit_str("keyFile"))) {
            bit = 128;
            value = endpoint.tls.key;
            cap = sizeof(endpoint.tls.key);
        } else if (name.eq(lit_str("path"))) {
            bit = 8;
            value = endpoint.path;
            cap = sizeof(endpoint.path);
        } else if (name.eq(lit_str("port"))) {
            i64 port = 0;
            if ((seen & 16u) || doc.nodes[n].kind != json::Kind::Number ||
                !json::integer(doc.raw(n), port) || port == 0 ||
                !range_int{port}.to(&endpoint.port))
                return false;
            seen |= 16u;
            continue;
        } else if (name.eq(lit_str("tls"))) {
            if ((seen & 32u) || doc.nodes[n].kind != json::Kind::Boolean) return false;
            endpoint.tls.enabled = doc.raw(n).eq(lit_str("true"));
            seen |= 32u;
            continue;
        } else
            return false;
        i64 length = 0;
        u32 value_capacity;
        if ((seen & bit) || !(range_int{cap} - range_int<1, 2>{}).to(&value_capacity) ||
            !decoded(doc, n, value, value_capacity, &length) || !length)
            return false;
        for (i64 i = 0; i < length; ++i)
            if (!value[i]) return false;
        value[length] = 0;
        seen |= bit;
    }
    if (((seen & 64u) != 0) != ((seen & 128u) != 0)) return false;
    if (!endpoint.tls.enabled && (seen & (64u | 128u)) != 0) return false;
    const u64 required = endpoint.tls.enabled ? 15u : (1u | 8u | 16u);
    return (seen & required) == required && endpoint.valid();
}

bool http_call_request(const HttpsEndpoint& endpoint, Str input, char* out, u32 cap, u32& length) {
    length = 0;
    if (!endpoint.valid() || !input.ptr || input.len.value() <= 0 || !out || !cap ||
        input.len.value() > json::kMaxBytes)
        return false;
    thread_local json::Document doc;
    if (!doc.parse(input) || doc.nodes[0].kind != json::Kind::Object) return false;
    char method[8]{}, body[4096];
    i64 method_len = 0, body_len = 0, headers = json::kNone;
    u32 seen = 0;
    for (i64 n = doc.nodes[0].child; n != json::kNone; n = doc.nodes[n].next) {
        json::Writer key{doc.scratch};
        if (!doc.string(doc.nodes[n].key, key)) return false;
        const Str name{doc.scratch, key.len};
        u32 bit = 0;
        if (name.eq(lit_str("method"))) {
            bit = 1;
            if (!decoded(doc, n, method, sizeof(method), &method_len)) return false;
        } else if (name.eq(lit_str("headers"))) {
            bit = 2;
            headers = n;
            if (doc.nodes[n].kind != json::Kind::Object) return false;
        } else if (name.eq(lit_str("body"))) {
            bit = 4;
            if (!decoded(doc, n, body, sizeof(body), &body_len)) return false;
        } else
            return false;
        if (seen & bit) return false;
        seen |= bit;
    }
    const Str verb{method, method_len};
    constexpr Str methods[] = {lit_str("GET"),
                               lit_str("HEAD"),
                               lit_str("POST"),
                               lit_str("PUT"),
                               lit_str("PATCH"),
                               lit_str("DELETE"),
                               lit_str("OPTIONS")};
    const char* verb_text = nullptr;
    for (auto allowed : methods)
        if (allowed.eq(verb)) verb_text = allowed.ptr;
    if (!verb_text || !(seen & 1u)) return false;
    if (verb.eq(lit_str("HEAD")) && body_len != 0) return false;
    char port_suffix[7]{};
    const u16 default_port = endpoint.tls.enabled ? 443 : 80;
    if (endpoint.port != default_port)
        snprintf(port_suffix, sizeof(port_suffix), ":%u", range_int{endpoint.port}.to<u32>());
    const char* host_header =
        endpoint.tls.server_name[0] ? endpoint.tls.server_name : endpoint.address;
    u32 physical_body_length;
    if (!range_int{body_len}.to(&physical_body_length)) return false;
    const int prefix = snprintf(out,
                                cap,
                                "%s %s HTTP/1.1\r\nHost: %s%s\r\nAccept-Encoding: "
                                "identity\r\nConnection: close\r\nContent-Length: %u\r\n",
                                verb_text,
                                endpoint.path,
                                host_header,
                                port_suffix,
                                physical_body_length);
    u32 prefix_size;
    if (prefix == 0 || !range_int{prefix}.to(&prefix_size) || prefix_size >= cap) return false;
    json::Writer wire{out, cap, prefix_size};
    if (headers != json::kNone) {
        char names[16][128]{};
        i64 sizes[16]{};
        range_int<0, 17> count;
        for (i64 n = doc.nodes[headers].child; n != json::kNone; n = doc.nodes[n].next) {
            range_int<0, 16> slot;
            if (!slot.try_set(count.value())) return false;
            json::Writer key{names[slot.index()], 128};
            if (!doc.string(doc.nodes[n].key, key)) return false;
            sizes[slot.index()] = key.len;
            const Str name{names[slot.index()], sizes[slot.index()]};
            if (!header_allowed(name)) return false;
            for (i64 i = 0; i < count.value(); ++i)
                if (same(name, {names[i], sizes[i]})) return false;
            auto emit_header_value = [&](i64 value_node) -> bool {
                char value[2048];
                i64 size = 0;
                StrLength checked_value_length;
                if (!decoded(doc, value_node, value, sizeof(value), &size) ||
                    !checked_value_length.try_set(size) ||
                    validate_response_header(name.ptr, name.len, value, checked_value_length) !=
                        HttpHeaderValidation::Ok)
                    return false;
                wire.text(name);
                wire.text(lit_str(": "));
                wire.text(Str{value, checked_value_length});
                wire.text(lit_str("\r\n"));
                return wire.ok;
            };
            if (doc.nodes[n].kind == json::Kind::Array) {
                if (doc.nodes[n].child == json::kNone) return false;
                for (i64 v = doc.nodes[n].child; v != json::kNone; v = doc.nodes[v].next)
                    if (!emit_header_value(v)) return false;
            } else if (!emit_header_value(n)) {
                return false;
            }
            count = slot + range_constant<1>();
        }
    }
    wire.text(lit_str("\r\n"));
    wire.text({body, body_len});
    if (!wire.ok) return false;
    return range_int{wire.len}.to(&length);
}

core::Expected<void, Error> HttpCallWorker::start() {
    if (started) return core::make_unexpected(Error::make(EALREADY, Error::Source::Thread));
    constexpr auto kStorageSize =
        range_int<sizeof(Slot), sizeof(Slot) + 1>{}.scaled_by<kCapacity>() + range_int<64, 65>{};
    auto allocated = storage.init(kStorageSize.to_u64());
    if (!allocated) return allocated;
    slots = storage.alloc_array<Slot>(kCapacity);
    if (!slots) {
        storage.destroy();
        return core::make_unexpected(Error::make(ENOMEM, Error::Source::Mmap));
    }
    for (u32 i = 0; i < kCapacity; ++i) ::new (&slots[i]) Slot();
    __atomic_store_n(&stopping, 0u, __ATOMIC_RELEASE);
    const int code = pthread_create(&thread, nullptr, entry, this);
    if (code) {
        storage.destroy();
        slots = nullptr;
        return core::make_unexpected(Error::make(code, Error::Source::Thread));
    }
    started = true;
    return {};
}
void HttpCallWorker::stop() {
    if (!started) return;
    __atomic_store_n(&stopping, 1u, __ATOMIC_RELEASE);
    if (const int error = pthread_join(thread, nullptr); error != 0)
        RUT_TRAP("HttpCallWorker::stop: pthread_join failed (error=%d)", error);
    started = false;
    OPENSSL_cleanse(slots, sizeof(Slot) * kCapacity);
    storage.destroy();
    slots = nullptr;
}
void HttpCallWorker::cancel(ConnectionId connection_id, u64 generation) {
    if (!started) return;
    for (i64 i = 0; i < range_constant<kCapacity>().value(); ++i) {
        auto& slot = slots[i];
        i64 state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
        if (state == kEmpty || state == kReserved || state == kConsuming ||
            slot.connection_id.value() != connection_id.value() ||
            (generation && slot.generation != generation))
            continue;
        while (state != kEmpty && state != kCancelled &&
               !__atomic_compare_exchange_n(
                   &slot.state, &state, kCancelled, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        }
    }
}
HttpCallWorker::BatchReservation HttpCallWorker::reserve_batch(ConnectionId connection_id,
                                                               u64 generation,
                                                               u64 race_epoch,
                                                               u8 target_count) {
    BatchReservation reservation{this, connection_id, generation, race_epoch, 0, {}};
    if (!started || !generation || !race_epoch || target_count < 2 || target_count > kMaxBatchArms)
        return {};
    range_int<0, range_constant<kMaxBatchArms>().value() + 1> count;
    for (range_int<0, __int128_t{kCapacity} + 1> i;
         i < kCapacity && count.value() < range_int{target_count}.value();
         ++i) {
        range_int<0, kCapacity> worker_slot;
        range_int<0, kMaxBatchArms> arm;
        if (!worker_slot.try_set(i.value()) || !arm.try_set(count.value())) break;
        auto& slot = slots[worker_slot.index()];
        i64 expected = kEmpty;
        if (!__atomic_compare_exchange_n(
                &slot.state, &expected, kReserved, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            continue;
        slot.connection_id = connection_id;
        slot.generation = generation;
        slot.race_epoch = race_epoch;
        slot.arm = arm.to<decltype(slot.arm)>();
        slot.batch_count = 0;
        for (u8 k = 0; k < kMaxBatchArms; ++k) slot.batch_slots[k] = 0xff;
        if (!worker_slot.to(&reservation.slots[arm.index()])) break;
        count = arm + range_constant<1>();
        reservation.count = count.to<decltype(reservation.count)>();
    }
    if (reservation.count == target_count) return reservation;
    [[maybe_unused]] const bool kReleased = release_batch(reservation);
    return {};
}
bool HttpCallWorker::release_batch(BatchReservation reservation) {
    if (!reservation.valid() || reservation.owner != this) return false;
    for (u8 n = 0; n < reservation.count; ++n) {
        if (reservation.slots[n] >= kCapacity) return false;
        for (u8 prev = 0; prev < n; ++prev)
            if (reservation.slots[n] == reservation.slots[prev]) return false;
    }
    for (u8 n = 0; n < reservation.count; ++n) {
        auto& slot = slots[reservation.slots[n]];
        const auto state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
        if (state != kReserved || slot.connection_id.value() != reservation.connection_id.value() ||
            slot.generation != reservation.generation ||
            slot.race_epoch != reservation.race_epoch || slot.arm != n)
            return false;
    }
    bool released = true;
    for (u8 n = 0; n < reservation.count; ++n) {
        auto& slot = slots[reservation.slots[n]];
        i64 expected = kReserved;
        if (!__atomic_compare_exchange_n(
                &slot.state, &expected, kEmpty, false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE))
            released = false;
    }
    return released;
}
bool HttpCallWorker::publish_batch(BatchReservation reservation,
                                   const HttpsEndpoint* endpoints,
                                   const Str* requests,
                                   u64 now,
                                   const TimeoutMs* timeout_ms) {
    if (!batch_shape(reservation, this) || !endpoints || !requests || !timeout_ms || !now)
        return false;
    for (u8 n = 0; n < reservation.count; ++n) {
        auto& slot = slots[reservation.slots[n]];
        if (__atomic_load_n(&slot.state, __ATOMIC_ACQUIRE) != kReserved ||
            slot.connection_id.value() != reservation.connection_id.value() ||
            slot.generation != reservation.generation ||
            slot.race_epoch != reservation.race_epoch || slot.arm != n)
            return false;
    }
    // Validate and serialize both arms before publishing either one.
    for (u8 n = 0; n < reservation.count; ++n) {
        auto& slot = slots[reservation.slots[n]];
        if (!http_call_request(
                endpoints[n], requests[n], slot.request, sizeof(slot.request), slot.length)) {
            for (u8 clear = 0; clear < reservation.count; ++clear) {
                auto& abandoned = slots[reservation.slots[clear]];
                OPENSSL_cleanse(abandoned.request, sizeof(abandoned.request));
                __atomic_store_n(&abandoned.state, kEmpty, __ATOMIC_RELEASE);
            }
            return false;
        }
        slot.endpoint = endpoints[n];
        slot.started = now;
        slot.timeout_ms = timeout_ms[n];
        slot.reply = {};
        slot.batch_count = reservation.count;
        for (u8 k = 0; k < kMaxBatchArms; ++k)
            slot.batch_slots[k] = k < reservation.count ? reservation.slots[k] : u8{0xff};
    }
    for (u8 n = 0; n < reservation.count; ++n)
        __atomic_store_n(&slots[reservation.slots[n]].state, kQueued, __ATOMIC_RELEASE);
    return true;
}
bool HttpCallWorker::publish_batch(BatchReservation reservation,
                                   const HttpsEndpoint* endpoints,
                                   const Str* requests,
                                   u64 now,
                                   TimeoutMs timeout) {
    const TimeoutMs timeouts[kMaxBatchArms] = {timeout, timeout, timeout, timeout};
    return publish_batch(reservation, endpoints, requests, now, timeouts);
}
HttpCallWorker::BatchPoll HttpCallWorker::inspect_batch_arm(BatchReservation reservation,
                                                            u8 arm,
                                                            HttpCallReply& reply,
                                                            u64 now) {
    reply = {};
    if (!batch_shape(reservation, this) || arm >= reservation.count) return BatchPoll::Invalid;
    auto& slot = slots[reservation.slots[arm]];
    const auto state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
    if (slot.connection_id.value() != reservation.connection_id.value() ||
        slot.generation != reservation.generation || slot.race_epoch != reservation.race_epoch ||
        slot.arm != arm)
        return BatchPoll::Invalid;
    if (state == kCancelled) return BatchPoll::Cancelled;
    if (state == kEmpty) return BatchPoll::Invalid;
    if ((state == kQueued || state == kRunning || state == kDone) && now == 0)
        now = jwt_monotonic_ms();
    if (state == kQueued || state == kRunning || state == kDone) {
        u64 elapsed = 0;
        range_int<0, kMaxTimeoutMs> elapsed_ms;
        if (sub_overflow(now, slot.started, &elapsed) || !elapsed_ms.try_set(elapsed) ||
            elapsed_ms.value() >= slot.timeout_ms.value()) {
            reply.status = -2;
            return BatchPoll::TimedOut;
        }
    }
    if (state == kDone) {
        reply = slot.reply;
        return BatchPoll::Ready;
    }
    if (state != kDone) return state == kEmpty ? BatchPoll::Invalid : BatchPoll::Pending;
    return BatchPoll::Pending;
}
HttpCallWorker::BatchPoll HttpCallWorker::poll_race(BatchReservation reservation,
                                                    u64 now,
                                                    u8* winner,
                                                    HttpCallReply& reply) {
    reply = {};
    if (!winner) return BatchPoll::Invalid;
    *winner = 0xff;
    if (!batch_shape(reservation, this) || reservation.count != 2 || !now)
        return BatchPoll::Invalid;
    i64 states[2];
    bool expired[2]{};
    bool cancelled = false;
    bool retired_cancel = false;
    for (u8 arm = 0; arm < 2; ++arm) {
        auto& slot = slots[reservation.slots[arm]];
        states[arm] = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
        if (states[arm] == kCancelled) cancelled = true;
        if (states[arm] == kEmpty) retired_cancel = true;
        if (slot.connection_id.value() != reservation.connection_id.value() ||
            slot.generation != reservation.generation ||
            slot.race_epoch != reservation.race_epoch || slot.arm != arm)
            return BatchPoll::Invalid;
        if (states[arm] == kQueued || states[arm] == kRunning || states[arm] == kDone)
            expired[arm] = !slot_within_timeout(now, slot.started, slot.timeout_ms);
    }
    if (cancelled || retired_cancel) {
        for (u8 arm = 0; arm < 2; ++arm) {
            if (states[arm] != kCancelled && states[arm] != kEmpty) {
                [[maybe_unused]] const bool kCancelledArm = cancel_batch_arm(reservation, arm);
            }
        }
        return BatchPoll::Cancelled;
    }
    for (u8 arm = 0; arm < 2; ++arm) {
        if (expired[arm] || states[arm] == kDone) {
            *winner = arm;
            break;
        }
    }
    if (*winner == 0xff) return BatchPoll::Pending;
    const u8 loser = *winner == 0 ? 1 : 0;
    if (expired[*winner]) {
        [[maybe_unused]] const bool kCancelledWinner = cancel_batch_arm(reservation, *winner);
        [[maybe_unused]] const bool kCancelledLoser = cancel_batch_arm(reservation, loser);
        reply.status = -2;
        return BatchPoll::TimedOut;
    }
    // The source-order winner is consumed exactly once; a Done loser is
    // discarded by cancel_batch_arm, including its owned response bytes.
    auto& winning_slot = slots[reservation.slots[*winner]];
    i64 expected_done = kDone;
    if (!__atomic_compare_exchange_n(&winning_slot.state,
                                     &expected_done,
                                     kConsuming,
                                     false,
                                     __ATOMIC_ACQ_REL,
                                     __ATOMIC_ACQUIRE))
        return BatchPoll::Pending;
    reply = winning_slot.reply;
    OPENSSL_cleanse(&winning_slot.reply, sizeof(winning_slot.reply));
    __atomic_store_n(&winning_slot.state, kEmpty, __ATOMIC_RELEASE);
    [[maybe_unused]] const bool kCancelledLoser = cancel_batch_arm(reservation, loser);
    return BatchPoll::Ready;
}
HttpCallWorker::BatchPoll HttpCallWorker::poll_all(BatchReservation reservation,
                                                   u64 now,
                                                   u8* timed_out_mask,
                                                   HttpCallReply* replies,
                                                   i64* retry_ms) {
    if (!timed_out_mask || !replies || !retry_ms) return BatchPoll::Invalid;
    *retry_ms = 10;
    if (!batch_shape(reservation, this) || !now) return BatchPoll::Invalid;
    i64 states[kMaxBatchArms]{};
    bool cancelled = false;
    bool all_terminal = true;
    i64 min_remaining = 10;
    for (u8 arm = 0; arm < reservation.count; ++arm) {
        const u8 bit = batch_arm_bit(arm);
        if ((*timed_out_mask & bit) != 0) continue;
        auto& slot = slots[reservation.slots[arm]];
        states[arm] = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
        if (slot.connection_id.value() != reservation.connection_id.value() ||
            slot.generation != reservation.generation ||
            slot.race_epoch != reservation.race_epoch || slot.arm != arm)
            return BatchPoll::Invalid;
        if (states[arm] == kCancelled || states[arm] == kEmpty) {
            cancelled = true;
            continue;
        }
        if (states[arm] == kDone) continue;
        if (!slot_within_timeout(now, slot.started, slot.timeout_ms)) {
            [[maybe_unused]] const bool kCancelledArm = cancel_batch_arm(reservation, arm);
            *timed_out_mask |= bit;
            continue;
        }
        all_terminal = false;
        u64 elapsed = 0;
        if (sub_overflow(now, slot.started, &elapsed)) return BatchPoll::Invalid;
        range_int<0, kMaxTimeoutMs> elapsed_ms;
        if (elapsed_ms.try_set(elapsed) && elapsed_ms.value() < slot.timeout_ms.value()) {
            const auto remaining = slot.timeout_ms - elapsed_ms;
            const auto clamped =
                remaining.min(range_int<10, 11>{}).max(range_int<1, 2>{}).to<i64>();
            if (clamped < min_remaining) min_remaining = clamped;
        }
    }
    if (cancelled) {
        for (u8 arm = 0; arm < reservation.count; ++arm) {
            const u8 bit = batch_arm_bit(arm);
            if ((*timed_out_mask & bit) != 0) continue;
            if (states[arm] != kCancelled && states[arm] != kEmpty) {
                [[maybe_unused]] const bool kCancelledArm = cancel_batch_arm(reservation, arm);
            }
        }
        return BatchPoll::Cancelled;
    }
    if (!all_terminal) {
        *retry_ms = min_remaining;
        return BatchPoll::Pending;
    }
    for (u8 arm = 0; arm < reservation.count; ++arm) {
        replies[arm] = {};
        const u8 bit = batch_arm_bit(arm);
        if ((*timed_out_mask & bit) != 0) {
            replies[arm].status = -2;
            continue;
        }
        auto& slot = slots[reservation.slots[arm]];
        i64 expected_done = kDone;
        if (!__atomic_compare_exchange_n(&slot.state,
                                         &expected_done,
                                         kConsuming,
                                         false,
                                         __ATOMIC_ACQ_REL,
                                         __ATOMIC_ACQUIRE)) {
            replies[arm].status = -1;
            continue;
        }
        replies[arm] = slot.reply;
        OPENSSL_cleanse(&slot.reply, sizeof(slot.reply));
        __atomic_store_n(&slot.state, kEmpty, __ATOMIC_RELEASE);
    }
    return BatchPoll::Ready;
}
bool HttpCallWorker::cancel_batch_arm(BatchReservation reservation, u8 arm) {
    if (!batch_shape(reservation, this) || arm >= reservation.count) return false;
    auto& slot = slots[reservation.slots[arm]];
    i64 state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
    if (slot.connection_id.value() != reservation.connection_id.value() ||
        slot.generation != reservation.generation || slot.race_epoch != reservation.race_epoch ||
        slot.arm != arm)
        return false;
    for (;;) {
        if (state == kReserved || state == kEmpty || state == kConsuming) return false;
        if (state == kDone) {
            i64 expected_done = kDone;
            if (!__atomic_compare_exchange_n(&slot.state,
                                             &expected_done,
                                             kConsuming,
                                             false,
                                             __ATOMIC_ACQ_REL,
                                             __ATOMIC_ACQUIRE))
                return expected_done == kCancelled;
            OPENSSL_cleanse(&slot.reply, sizeof(slot.reply));
            __atomic_store_n(&slot.state, kEmpty, __ATOMIC_RELEASE);
            return true;
        }
        if (state == kCancelled) return true;
        if (__atomic_compare_exchange_n(
                &slot.state, &state, kCancelled, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return true;
    }
}
bool HttpCallWorker::cancel_batch(BatchReservation reservation) {
    if (!batch_shape(reservation, this)) return false;
    bool result = true;
    for (u8 arm = 0; arm < reservation.count; ++arm) result &= cancel_batch_arm(reservation, arm);
    return result;
}
bool HttpCallWorker::retire_batch(BatchReservation reservation) {
    if (!batch_shape(reservation, this)) return false;
    for (u8 arm = 0; arm < reservation.count; ++arm) {
        auto& slot = slots[reservation.slots[arm]];
        const auto state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
        if (state != kEmpty || slot.connection_id.value() != reservation.connection_id.value() ||
            slot.generation != reservation.generation ||
            slot.race_epoch != reservation.race_epoch || slot.arm != arm)
            return false;
    }
    return true;
}
[[nodiscard]] HttpCallReply HttpCallWorker::call(ConnectionId connection_id,
                                                 u64 generation,
                                                 const HttpsEndpoint& endpoint,
                                                 Str request,
                                                 u64 now,
                                                 TimeoutMs timeout_ms) {
    HttpCallReply reply;
    if (!started || !generation || !now) return reply;
    Slot* found = nullptr;
    for (u32 i = 0; i < kCapacity; ++i) {
        auto& slot = slots[i];
        const auto state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
        if (state == kEmpty || state == kReserved || state == kCancelled || slot.race_epoch != 0 ||
            slot.connection_id.value() != connection_id.value())
            continue;
        if (slot.generation == generation)
            found = &slot;
        else
            cancel(connection_id, slot.generation);
    }
    range_int<0, kMaxTimeoutMs> elapsed_ms;
    if (found) {
        u64 elapsed;
        if (sub_overflow(now, found->started, &elapsed) || !elapsed_ms.try_set(elapsed) ||
            elapsed_ms.value() >= found->timeout_ms.value()) {
            cancel(connection_id, generation);
            reply.status = -2;
            return reply;
        }
        if (__atomic_load_n(&found->state, __ATOMIC_ACQUIRE) == kDone) {
            reply = found->reply;
            OPENSSL_cleanse(&found->reply, sizeof(found->reply));
            __atomic_store_n(&found->state, kEmpty, __ATOMIC_RELEASE);
            return reply;
        }
    } else {
        for (u32 i = 0; i < kCapacity; ++i) {
            auto& slot = slots[i];
            if (__atomic_load_n(&slot.state, __ATOMIC_ACQUIRE) != kEmpty) continue;
            if (!http_call_request(
                    endpoint, request, slot.request, sizeof(slot.request), slot.length)) {
                OPENSSL_cleanse(slot.request, sizeof(slot.request));
                reply.status = -4;
                return reply;
            }
            slot.endpoint = endpoint;
            slot.connection_id = connection_id;
            slot.generation = generation;
            slot.race_epoch = 0;
            slot.arm = 0;
            slot.batch_count = 0;
            for (u8 k = 0; k < kMaxBatchArms; ++k) slot.batch_slots[k] = 0xff;
            slot.started = now;
            slot.timeout_ms = timeout_ms;
            slot.reply = {};
            found = &slot;
            __atomic_store_n(&slot.state, kQueued, __ATOMIC_RELEASE);
            break;
        }
    }
    if (!found) {
        reply.status = -3;
        return reply;
    }
    reply.status = INT32_MIN;
    // Any existing slot with elapsed >= timeout returned above.
    const auto kRemaining = found->timeout_ms - elapsed_ms;
    reply.retry_ms = kRemaining.min(range_int<10, 11>{}).max(range_int<0, 1>{}).to<u32>();
    return reply;
}
void* HttpCallWorker::entry(void* self) {
    static_cast<HttpCallWorker*>(self)->run();
    return nullptr;
}
void HttpCallWorker::run() {
    HttpsFetch fetches[kCapacity];
    const timespec idle{0, 1000000};
    while (!__atomic_load_n(&stopping, __ATOMIC_ACQUIRE)) {
        for (u32 i = 0; i < kCapacity; ++i) {
            auto& slot = slots[i];
            auto& fetch = fetches[i];
            auto state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
            bool batch_claimed = false;
            if (state == kEmpty || state == kReserved || state == kDone || state == kConsuming)
                continue;
            if (state == kCancelled) {
                fetch.~HttpsFetch();
                ::new (&fetch) HttpsFetch();
                OPENSSL_cleanse(slot.request, sizeof(slot.request));
                OPENSSL_cleanse(&slot.reply, sizeof(slot.reply));
                __atomic_store_n(&slot.state, kEmpty, __ATOMIC_RELEASE);
                continue;
            }
            if (state == kQueued && slot.race_epoch != 0) {
                if (slot.batch_count < 2 || slot.batch_count > kMaxBatchArms ||
                    slot.arm >= slot.batch_count || slot.batch_slots[slot.arm] != i)
                    continue;
                i64 expected = kQueued;
                if (!__atomic_compare_exchange_n(&slot.state,
                                                 &expected,
                                                 kRunning,
                                                 false,
                                                 __ATOMIC_ACQ_REL,
                                                 __ATOMIC_ACQUIRE))
                    continue;
                // Claim any surviving queued peers; expired/cancelled or already-claimed
                // siblings must not prevent this arm from starting.
                for (u8 a = 0; a < slot.batch_count; ++a) {
                    if (a == slot.arm) continue;
                    const u8 peer_idx = slot.batch_slots[a];
                    if (peer_idx >= kCapacity || peer_idx == i) continue;
                    auto& peer = slots[peer_idx];
                    if (__atomic_load_n(&peer.state, __ATOMIC_ACQUIRE) != kQueued) continue;
                    if (peer.batch_count != slot.batch_count || peer.batch_slots[slot.arm] != i ||
                        peer.connection_id.value() != slot.connection_id.value() ||
                        peer.generation != slot.generation || peer.race_epoch != slot.race_epoch ||
                        peer.arm != a)
                        continue;
                    expected = kQueued;
                    [[maybe_unused]] const bool kClaimedPeer =
                        __atomic_compare_exchange_n(&peer.state,
                                                    &expected,
                                                    kRunning,
                                                    false,
                                                    __ATOMIC_ACQ_REL,
                                                    __ATOMIC_ACQUIRE);
                }
                state = kRunning;
                batch_claimed = true;
            }
            if (state == kQueued || batch_claimed) {
                i64 expected = kQueued;
                if (!batch_claimed && !__atomic_compare_exchange_n(&slot.state,
                                                                   &expected,
                                                                   kRunning,
                                                                   false,
                                                                   __ATOMIC_ACQ_REL,
                                                                   __ATOMIC_ACQUIRE))
                    continue;
                fetch.~HttpsFetch();
                ::new (&fetch) HttpsFetch();
                if (!fetch.init_callout(slot.endpoint, {slot.request, slot.length}) ||
                    !fetch.start(slot.started, slot.timeout_ms.value()))
                    fetch.cancel();
            } else if (state == kRunning && slot.race_epoch != 0 &&
                       fetch.state() == HttpsFetch::State::Idle) {
                if (!fetch.init_callout(slot.endpoint, {slot.request, slot.length}) ||
                    !fetch.start(slot.started, slot.timeout_ms.value()))
                    fetch.cancel();
            }
            const u64 advance_now = jwt_monotonic_ms();
            fetch.advance(advance_now);
            if (fetch.state() == HttpsFetch::State::Busy) continue;
            slot.reply = {};
            if (fetch.state() == HttpsFetch::State::Done) {
                if (!response_document(fetch, slot.reply)) slot.reply = {};
            } else if (!slot_within_timeout(advance_now, slot.started, slot.timeout_ms)) {
                slot.reply.status = -2;
            }
            OPENSSL_cleanse(slot.request, sizeof(slot.request));
            fetch.~HttpsFetch();
            ::new (&fetch) HttpsFetch();
            i64 expected = kRunning;
            __atomic_compare_exchange_n(
                &slot.state, &expected, kDone, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
        }
        nanosleep(&idle, nullptr);
    }
}

[[nodiscard]] core::Expected<void, Error> HttpFireWorker::start() {
    static_assert(kCapacity > 0);
    using SlotIndex = range_int<0, kCapacity>;
    if (started) return core::make_unexpected(Error::make(EALREADY, Error::Source::Thread));
    constexpr auto kStorageSize =
        range_int<sizeof(Slot), sizeof(Slot) + 1>{}.scaled_by<kCapacity>() +
        range_int<sizeof(HttpsFetch), sizeof(HttpsFetch) + 1>{}.scaled_by<kCapacity>() +
        range_int<128, 129>{};
    auto allocated = storage.init(kStorageSize.to_u64());
    if (!allocated) return allocated;
    slots = storage.alloc_array<Slot>(kCapacity);
    fetches = storage.alloc_array<HttpsFetch>(kCapacity);
    if (!slots || !fetches) {
        storage.destroy();
        slots = nullptr;
        fetches = nullptr;
        return core::make_unexpected(Error::make(ENOMEM, Error::Source::Mmap));
    }
    {
        SlotIndex i;
        do {
            ::new (&slots[i.index()]) Slot();
            ::new (&fetches[i.index()]) HttpsFetch();
        } while (i.try_set((i + range_constant<1>()).value()));
    }
    constexpr i64 kStopClear = 0;
    __atomic_store_n(&stopping, kStopClear, __ATOMIC_RELEASE);
    const int code = pthread_create(&thread, nullptr, entry, this);
    if (code) {
        SlotIndex i;
        do {
            fetches[i.index()].~HttpsFetch();
        } while (i.try_set((i + range_constant<1>()).value()));
        storage.destroy();
        slots = nullptr;
        fetches = nullptr;
        return core::make_unexpected(Error::make(code, Error::Source::Thread));
    }
    started = true;
    return {};
}
void HttpFireWorker::stop() {
    static_assert(kCapacity > 0);
    using SlotIndex = range_int<0, kCapacity>;
    if (!started) return;
    constexpr i64 kStopRequested = 1;
    __atomic_store_n(&stopping, kStopRequested, __ATOMIC_RELEASE);
    if (const int error = pthread_join(thread, nullptr); error != 0)
        RUT_TRAP("HttpFireWorker::stop: pthread_join failed (error=%d)", error);
    started = false;
    SlotIndex i;
    do {
        fetches[i.index()].~HttpsFetch();
    } while (i.try_set((i + range_constant<1>()).value()));
    OPENSSL_cleanse(slots, sizeof(Slot) * kCapacity);
    storage.destroy();
    slots = nullptr;
    fetches = nullptr;
}
bool HttpFireWorker::enqueue(const HttpsEndpoint& endpoint,
                             Str request,
                             u64 now_ms,
                             TimeoutMs timeout_ms) {
    static_assert(kCapacity > 0);
    using SlotIndex = range_int<0, kCapacity>;
    if (!started || !now_ms) {
        __atomic_add_fetch(&dropped_count, 1u, __ATOMIC_RELAXED);
        return false;
    }
    SlotIndex i;
    do {
        auto& slot = slots[i.index()];
        i64 expected = kEmpty;
        if (!__atomic_compare_exchange_n(
                &slot.state, &expected, kClaimed, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            continue;
        decltype(HttpCallReply::length) request_length = 0;
        if (!http_call_request(
                endpoint, request, slot.request, sizeof(slot.request), request_length)) {
            OPENSSL_cleanse(slot.request, sizeof(slot.request));
            __atomic_store_n(&slot.state, kEmpty, __ATOMIC_RELEASE);
            __atomic_add_fetch(&dropped_count, 1u, __ATOMIC_RELAXED);
            return false;
        }
        slot.length = request_length;
        slot.endpoint = endpoint;
        slot.started = now_ms;
        slot.timeout_ms = timeout_ms;
        __atomic_store_n(&slot.state, kQueued, __ATOMIC_RELEASE);
        __atomic_add_fetch(&accepted_count, 1u, __ATOMIC_RELAXED);
        return true;
    } while (i.try_set((i + range_constant<1>()).value()));
    __atomic_add_fetch(&dropped_count, 1u, __ATOMIC_RELAXED);
    return false;
}
[[nodiscard]] void* HttpFireWorker::entry(void* self) {
    reinterpret_cast<HttpFireWorker*>(self)->run();
    return nullptr;
}
void HttpFireWorker::run() {
    static_assert(kCapacity > 0);
    using SlotIndex = range_int<0, kCapacity>;
    const timespec idle{0, 1000000};
    while (!__atomic_load_n(&stopping, __ATOMIC_ACQUIRE)) {
        SlotIndex i;
        do {
            auto& slot = slots[i.index()];
            auto& fetch = fetches[i.index()];
            const auto state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
            if (state == kEmpty || state == kClaimed) continue;
            if (state == kQueued) {
                i64 expected = kQueued;
                if (!__atomic_compare_exchange_n(&slot.state,
                                                 &expected,
                                                 kRunning,
                                                 false,
                                                 __ATOMIC_ACQ_REL,
                                                 __ATOMIC_ACQUIRE))
                    continue;
                fetch.~HttpsFetch();
                ::new (&fetch) HttpsFetch();
                if (!fetch.init_callout(slot.endpoint, {slot.request, slot.length}) ||
                    !fetch.start(slot.started, slot.timeout_ms.value()))
                    fetch.cancel();
            }
            const u64 now = jwt_monotonic_ms();
            fetch.advance(now);
            if (fetch.state() == HttpsFetch::State::Busy) {
                if (slot_within_timeout(now, slot.started, slot.timeout_ms)) continue;
                fetch.cancel();
                __atomic_add_fetch(&timed_out_count, 1u, __ATOMIC_RELAXED);
            } else if (fetch.state() == HttpsFetch::State::Done) {
                __atomic_add_fetch(&completed_count, 1u, __ATOMIC_RELAXED);
            } else if (!slot_within_timeout(now, slot.started, slot.timeout_ms)) {
                __atomic_add_fetch(&timed_out_count, 1u, __ATOMIC_RELAXED);
            } else {
                __atomic_add_fetch(&failed_count, 1u, __ATOMIC_RELAXED);
            }
            OPENSSL_cleanse(slot.request, sizeof(slot.request));
            fetch.~HttpsFetch();
            ::new (&fetch) HttpsFetch();
            __atomic_store_n(&slot.state, kEmpty, __ATOMIC_RELEASE);
        } while (i.try_set((i + range_constant<1>()).value()));
        nanosleep(&idle, nullptr);
    }
}
}  // namespace rut
