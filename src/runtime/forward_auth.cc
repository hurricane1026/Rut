#include "rut/runtime/forward_auth.h"

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/error.h"
#include "rut/runtime/https_fetch.h"
#include "rut/runtime/json.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/cstring_view.h"
#include <new>
#include <utility>

#include <errno.h>
#include <openssl/crypto.h>
#include <pthread.h>
#include <stdio.h>
#include <time.h>

namespace rut {
namespace {
bool safe_field(Str name) {
    if (!name.ptr || name.len.value() <= 0 || name.len.value() > 128 ||
        validate_response_header(name.ptr, name.len, "", StrLength{}) != HttpHeaderValidation::Ok)
        return false;
    // Neither credentials nor identities may control transport/routing or the
    // trusted context emitted by this callout. Identity fields must be X-*.
    constexpr Str kForbidden[] = {lit_str("Host"),
                                  lit_str("TE"),
                                  lit_str("Trailer"),
                                  lit_str("Upgrade"),
                                  lit_str("Keep-Alive"),
                                  lit_str("Accept-Encoding"),
                                  lit_str("Proxy-Authorization"),
                                  lit_str("Proxy-Authenticate"),
                                  lit_str("X-Original-Method"),
                                  lit_str("X-Original-URI")};
    for (auto value : kForbidden)
        if (http_header_name_eq_ci(name.ptr, name.len.value(), value.ptr, value.len.value()))
            return false;
    return true;
}
[[nodiscard]] bool wire_value(Str value, i64 max) {
    if (max < 0 || !value.ptr || value.len.value() <= 0 || value.len.value() > max) return false;
    for (::safecpp::range_int<0> i; i < value.len.value(); ++i) {
        const u8 byte = byte_value(value.ptr[i.index()]);
        if (byte < 0x21 || byte > 0x7e) return false;
    }
    return true;
}
}  // namespace
bool ForwardAuthPolicy::load(Str configuration) {
    *this = {};
    if (!configuration.ptr || configuration.len.value() <= 0 || configuration.len.value() > 2048)
        return false;
    json::Document document;
    if (!document.parse(configuration) || document.nodes[0].kind != json::Kind::Object)
        return false;
    u32 seen = 0;
    endpoint.tls.enabled = true;
    for (auto n : document.children(0)) {
        json::Writer key{document.scratch};
        if (!document.string(document.nodes[n.index()].key, key)) return false;
        const Str kName{document.scratch, key.len};
        char* out = nullptr;
        i64 cap = 0;
        u64 bit = 0;
        if (kName.eq(lit_str("address"))) {
            out = endpoint.address;
            cap = sizeof(endpoint.address);
            bit = 1;
        } else if (kName.eq(lit_str("serverName"))) {
            out = endpoint.tls.server_name;
            cap = sizeof(endpoint.tls.server_name);
            bit = 2;
        } else if (kName.eq(lit_str("caFile"))) {
            out = endpoint.tls.ca;
            cap = sizeof(endpoint.tls.ca);
            bit = 4;
        } else if (kName.eq(lit_str("path"))) {
            out = endpoint.path;
            cap = sizeof(endpoint.path);
            bit = 8;
        } else if (kName.eq(lit_str("identityHeader"))) {
            out = identity_header;
            cap = sizeof(identity_header);
            bit = 16;
        } else if (kName.eq(lit_str("port"))) {
            i64 port = 0;
            if ((seen & 32u) || document.nodes[n.index()].kind != json::Kind::Number ||
                !json::integer(document.raw(n.value()), port) || port < 1 || port > 65535)
                return false;
            range_int<1, 65536> checked_port;
            if (!checked_port.try_set(port)) return false;
            endpoint.port = checked_port.to<u16>();
            seen |= 32u;
            continue;
        } else
            return false;
        if ((seen & bit) || cap <= 0) return false;
        json::Writer value{out,
                           (range_int{cap}.max(range_constant<1>()) - range_constant<1>()).value()};
        if (!document.string(n.value(), value) || !value.ok || !value.len) return false;
        for (::safecpp::range_int<0> i; i < value.len; ++i)
            if (out[i.index()] == 0) return false;
        out[value.len] = 0;
        seen |= bit;
    }
    return (seen & 31u) == 31u && valid();
}
bool ForwardAuthPolicy::valid() const {
    constexpr i64 kCapacity = range_constant<sizeof(identity_header)>().value();
    range_int<0, kCapacity + 1> length;
    while (length < kCapacity && identity_header[length.index()]) ++length;
    if (length == kCapacity) return false;
    const Str kIdentity{identity_header, length.value()};
    return endpoint.valid() && safe_field(kIdentity) && kIdentity.len.value() > 2 &&
           (kIdentity.ptr[0] == 'X' || kIdentity.ptr[0] == 'x') && kIdentity.ptr[1] == '-';
}

bool forward_auth_policy_valid(Str header, Str configuration, u32 timeout_ms) {
    ForwardAuthPolicy policy;
    size_t identity_bytes = 0;
    StrLength identity_len;
    return safe_field(header) && timeout_ms >= 1 && timeout_ms <= 60000 &&
           policy.load(configuration) &&
           ::safecpp::bounded_strlen(
               policy.identity_header, sizeof(policy.identity_header), &identity_bytes) &&
           identity_len.try_set(identity_bytes) &&
           !http_header_name_eq_ci(
               header.ptr, header.len.value(), policy.identity_header, identity_len.value());
}
core::Expected<void, Error> ForwardAuthWorker::start() {
    if (started) return core::make_unexpected(Error::make(EALREADY, Error::Source::Thread));
    __atomic_store_n(&stopping, 0u, __ATOMIC_RELEASE);
    const auto kResult = pthread_create(&thread, nullptr, entry, this);
    if (kResult) return core::make_unexpected(Error::make(kResult, Error::Source::Thread));
    started = true;
    return {};
}
void ForwardAuthWorker::stop() {
    if (!started) return;
    __atomic_store_n(&stopping, 1u, __ATOMIC_RELEASE);
    if (const int error = pthread_join(thread, nullptr); error != 0)
        RUT_TRAP("ForwardAuthWorker::stop: pthread_join failed (error=%d)", error);
    started = false;
    for (auto& slot : slots) {
        OPENSSL_cleanse(slot.request, sizeof(slot.request));
        OPENSSL_cleanse(&slot.reply, sizeof(slot.reply));
        slot.state = Empty;
    }
}
void ForwardAuthWorker::cancel(u32 connection, u64 generation) {
    for (auto& slot : slots) {
        u32 state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
        if (state == Empty || slot.connection != connection ||
            (generation && slot.generation != generation))
            continue;
        while (state != Empty && state != Cancelled &&
               !__atomic_compare_exchange_n(&slot.state,
                                            &state,
                                            std::to_underlying(Cancelled),
                                            false,
                                            __ATOMIC_ACQ_REL,
                                            __ATOMIC_ACQUIRE)) {
        }
    }
}
ForwardAuthReply ForwardAuthWorker::authorize(u32 connection,
                                              u64 generation,
                                              Str header,
                                              const ForwardAuthPolicy& policy,
                                              Str credential,
                                              Str method,
                                              Str target,
                                              u64 now,
                                              u32 timeout) {
    if (!started || !generation || !now || !timeout || timeout > 60000) return {};
    Slot* found = nullptr;
    for (auto& slot : slots) {
        const u32 kState = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
        if (kState == Empty || kState == Cancelled || slot.connection != connection) continue;
        if (slot.generation == generation)
            found = &slot;
        else
            cancel(connection, slot.generation);
    }
    u64 elapsed = 0;
    if (found) {
        const bool elapsed_invalid = now < found->started_ms ||
                                     sub_overflow(now, found->started_ms, &elapsed) ||
                                     elapsed >= range_int{found->timeout_ms}.to_u64();
        if (elapsed_invalid) {
            cancel(connection, generation);
            ForwardAuthReply reply;
            reply.status = -2;
            return reply;
        }
        if (__atomic_load_n(&found->state, __ATOMIC_ACQUIRE) == Done) {
            const auto kReply = found->reply;
            OPENSSL_cleanse(&found->reply, sizeof(found->reply));
            __atomic_store_n(&found->state, std::to_underlying(Empty), __ATOMIC_RELEASE);
            return kReply;
        }
    } else {
        size_t identity_bytes = 0;
        StrLength identity_len;
        ::safecpp::c_string_view endpoint_path;
        ::safecpp::c_string_view server_name;
        if (!policy.valid() || !safe_field(header) ||
            !::safecpp::bounded_strlen(
                policy.identity_header, sizeof(policy.identity_header), &identity_bytes) ||
            !identity_len.try_set(identity_bytes) ||
            !::safecpp::c_string_view::try_from_array(policy.endpoint.path, &endpoint_path) ||
            !::safecpp::c_string_view::try_from_array(policy.endpoint.tls.server_name,
                                                      &server_name) ||
            http_header_name_eq_ci(
                header.ptr, header.len.value(), policy.identity_header, identity_len.value()) ||
            !wire_value(method, 16) || !wire_value(target, 2048) || target.ptr[0] != '/' ||
            !credential.ptr || credential.len.value() <= 0 || credential.len.value() > 2048 ||
            validate_response_header(header.ptr, header.len, credential.ptr, credential.len) !=
                HttpHeaderValidation::Ok)
            return {};
        int header_length = 0;
        int credential_length = 0;
        int method_length = 0;
        int target_length = 0;
        if (!header.len.to(&header_length) || !credential.len.to(&credential_length) ||
            !method.len.to(&method_length) || !target.len.to(&target_length) || header_length < 0 ||
            credential_length < 0 || method_length < 0 || target_length < 0)
            return {};
        for (auto& slot : slots) {
            if (__atomic_load_n(&slot.state, __ATOMIC_ACQUIRE) != Empty) continue;
            const int kLength =
                snprintf(slot.request,
                         sizeof(slot.request),
                         "GET %s HTTP/1.1\r\nHost: %s:%u\r\n%.*s: %.*s\r\nX-Original-Method: "
                         "%.*s\r\nX-Original-URI: %.*s\r\nAccept-Encoding: identity\r\nConnection: "
                         "close\r\n\r\n",
                         endpoint_path.c_str(),
                         server_name.c_str(),
                         policy.endpoint.port,
                         header_length >= 0 ? header_length : 0,
                         header.ptr,
                         credential_length >= 0 ? credential_length : 0,
                         credential.ptr,
                         method_length >= 0 ? method_length : 0,
                         method.ptr,
                         target_length >= 0 ? target_length : 0,
                         target.ptr);
            range_int<1, sizeof(slot.request)> request_length;
            if (!request_length.try_set(kLength)) {
                OPENSSL_cleanse(slot.request, sizeof(slot.request));
                return {};
            }
            slot.request_length = request_length.to<decltype(slot.request_length)>();
            slot.policy = policy;
            slot.connection = connection;
            slot.generation = generation;
            slot.started_ms = now;
            slot.timeout_ms = timeout;
            slot.reply = {};
            __atomic_store_n(&slot.state, std::to_underlying(Queued), __ATOMIC_RELEASE);
            found = &slot;
            break;
        }
    }
    if (!found) return {};
    ForwardAuthReply reply;
    reply.status = INT32_MIN;
    // Any existing slot with elapsed >= timeout returned above.
    range_int<0, kI64ExclusiveEnd> elapsed_ms;
    if (!elapsed_ms.try_set(elapsed)) elapsed_ms = {};
    const auto kRemaining =
        (range_int(found->timeout_ms) - elapsed_ms.min(range_int(found->timeout_ms)));
    reply.retry_ms =
        kRemaining.min(range_int<10, 11>{}).max(range_int<0, 1>{}).to<decltype(reply.retry_ms)>();
    return reply;
}
void* ForwardAuthWorker::entry(void* self) {
    static_cast<ForwardAuthWorker*>(self)->run();
    return nullptr;
}
void ForwardAuthWorker::run() {
    HttpsFetch fetches[kCapacity];
    const timespec kIdle{0, 1000000};
    while (!__atomic_load_n(&stopping, __ATOMIC_ACQUIRE)) {
        for (::safecpp::range_int<0, __int128_t{kCapacity} + 1> i; i < kCapacity; ++i) {
            auto& slot = slots[i.index()];
            auto& fetch = fetches[i.index()];
            auto state = __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE);
            if (state == Empty || state == Done) continue;
            if (state == Cancelled) {
                fetch.~HttpsFetch();
                ::new (&fetch) HttpsFetch();
                OPENSSL_cleanse(slot.request, sizeof(slot.request));
                OPENSSL_cleanse(&slot.reply, sizeof(slot.reply));
                __atomic_store_n(&slot.state, std::to_underlying(Empty), __ATOMIC_RELEASE);
                continue;
            }
            if (state == Queued) {
                u32 expected = Queued;
                if (!__atomic_compare_exchange_n(&slot.state,
                                                 &expected,
                                                 std::to_underlying(Running),
                                                 false,
                                                 __ATOMIC_ACQ_REL,
                                                 __ATOMIC_ACQUIRE))
                    continue;
                fetch.~HttpsFetch();
                ::new (&fetch) HttpsFetch();
                if (!fetch.init_authorization(slot.policy.endpoint,
                                              {slot.request, slot.request_length}) ||
                    !fetch.start(slot.started_ms, slot.timeout_ms)) {
                    slot.reply = {};
                    OPENSSL_cleanse(slot.request, sizeof(slot.request));
                    fetch.~HttpsFetch();
                    ::new (&fetch) HttpsFetch();
                    expected = Running;
                    __atomic_compare_exchange_n(&slot.state,
                                                &expected,
                                                std::to_underlying(Done),
                                                false,
                                                __ATOMIC_RELEASE,
                                                __ATOMIC_RELAXED);
                    continue;
                }
            }
            fetch.advance(jwt_monotonic_ms());
            if (fetch.state() == HttpsFetch::State::Busy) continue;
            slot.reply = {};
            if (fetch.state() == HttpsFetch::State::Done) {
                if (fetch.status() == 401)
                    slot.reply.status = 0;
                else if (fetch.status() == 403)
                    slot.reply.status = -3;
                else if (fetch.status() == 200) {
                    size_t identity_header_len = 0;
                    if (!::safecpp::bounded_strlen(slot.policy.identity_header,
                                                   sizeof(slot.policy.identity_header),
                                                   &identity_header_len))
                        identity_header_len = 0;
                    const Str kName{slot.policy.identity_header, identity_header_len};
                    const auto kIdentity = fetch.unique_header(kName);
                    if (kIdentity.ptr && kIdentity.len.value() &&
                        kIdentity.len.value() <=
                            range_constant<sizeof(slot.reply.identity)>().value() &&
                        validate_response_header(
                            kName.ptr, kName.len, kIdentity.ptr, kIdentity.len) ==
                            HttpHeaderValidation::Ok) {
                        u32 identity_length = 0;
                        if (kIdentity.len.to(&identity_length)) {
                            __builtin_memcpy(
                                slot.reply.identity, kIdentity.ptr, kIdentity.len.to_u64());
                            slot.reply.identity_length = identity_length;
                            slot.reply.status = 1;
                        }
                    }
                }
            }
            OPENSSL_cleanse(slot.request, sizeof(slot.request));
            fetch.~HttpsFetch();
            ::new (&fetch) HttpsFetch();
            u32 expected = Running;
            __atomic_compare_exchange_n(&slot.state,
                                        &expected,
                                        std::to_underlying(Done),
                                        false,
                                        __ATOMIC_RELEASE,
                                        __ATOMIC_RELAXED);
        }
        nanosleep(&kIdle, nullptr);
    }
}
}  // namespace rut
