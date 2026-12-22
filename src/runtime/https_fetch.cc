#include "rut/runtime/https_fetch.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/platform/socket.h"

#include <arpa/inet.h>
#include <errno.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>
#include <poll.h>
#include <stdio.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

namespace rut {
namespace {
constexpr u32 kMaxStrongEtagLength = 128;
using EtagLength = range_int<0, range_int{kMaxStrongEtagLength}.template to<i64>() + 1>;

template <size_t N>
[[nodiscard]] bool terminated(const char (&value)[N]) {
    for (char byte : value)
        if (!byte) return true;
    return false;
}
bool equal_ci(Str a, Str b) {
    return a.len.value() == b.len.value() &&
           http_header_name_eq_ci(a.ptr, a.len.value(), b.ptr, b.len.value());
}
bool retry_ssl(SSL* ssl, int result) {
    const int kError = SSL_get_error(ssl, result);
    return kError == SSL_ERROR_WANT_READ || kError == SSL_ERROR_WANT_WRITE;
}
}  // namespace

[[nodiscard]] u64 jwt_monotonic_ms() {
    using WholeSeconds = range_int<0, (UINT64_MAX - 999) / 1000 + 1>;
    using Nanoseconds = range_int<0, 1'000'000'000>;
    timespec now{};
    WholeSeconds seconds;
    Nanoseconds nanos;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || !seconds.try_set(now.tv_sec) ||
        !nanos.try_set(now.tv_nsec))
        return 0;
    u64 result = 0;
    if (mul_overflow(seconds.to_u64(), u64{1000}, &result)) return 0;
    if (!try_add_to(&result, nanos.divided_by<1'000'000>().to_u64())) return 0;
    return result;
}

bool HttpsEndpoint::valid() const {
    sockaddr_storage parsed{};
    if (!port || (tls.enabled && !valid_upstream_tls(tls)) || !terminated(address) ||
        !platform::ip_socket_address(address, port, parsed) ||
        (!allow_ipv6 && parsed.ss_family == AF_INET6) || path[0] != '/')
        return false;
    for (char byte : path) {
        if (!byte) return true;
        const u8 kByte = byte_value(byte);
        if (kByte <= 32 || kByte >= 127 || kByte == '#' || kByte == '\\') return false;
    }
    return false;
}

void BoundedJsonResponse::reset(bool authorization) {
    authorization_ = authorization;
    callout_ = false;
    head_request_ = false;
    conditional_jwks_ = false;
    retry_after_jwks_ = false;
    dns_ = false;
    status_ = 0;
    wire_len_ = body_len_ = offset_ = expected_ = 0;
    headers_ = chunked_ = sized_ = false;
    interim_count_ = 0;
    chunks_.reset();
    result_ = Result::More;
}
void BoundedJsonResponse::reset_callout(bool head_request) {
    reset(true);
    callout_ = true;
    head_request_ = head_request;
}
void BoundedJsonResponse::reset_jwks(bool conditional, bool retry_after) {
    reset();
    conditional_jwks_ = conditional;
    retry_after_jwks_ = retry_after;
}
void BoundedJsonResponse::reset_dns() {
    reset();
    dns_ = true;
}

bool strong_etag_valid(Str value) {
    range_int<2, range_int{kMaxStrongEtagLength}.template to<i64>() + 1> length;
    if (!value.ptr || !length.try_set(value.len.value()) || value.ptr[0] != '"') return false;
    const auto last = length - range_int<1, 2>{};
    if (value.ptr[last.index()] != '"') return false;
    for (i64 i = 1; i < last.value(); ++i) {
        const auto kByte = byte_value(value.ptr[i]);
        if (kByte != 0x21 && (kByte < 0x23 || kByte > 0x7e)) return false;
    }
    return true;
}

BoundedJsonResponse::Result BoundedJsonResponse::append(Str bytes) {
    const auto cursor = range_int{wire_len_};
    using WireLength = range_int<0, range_int{kMaxWire}.template to<i64>() + 1>;
    WireLength end;
    using AppendedLength = range_int<0, range_int{kMaxWire}.template to<i64>() + 1>;
    AppendedLength appended;
    if (result_ != Result::More || (bytes.len.value() && !bytes.ptr) ||
        !appended.try_set(bytes.len.value()) || !end.try_set((cursor + appended).value()))
        return result_ = Result::Error;
    if (bytes.len.value()) {
        const auto start = cursor.min(range_constant<__int128_t{kMaxWire} - 1>());
        __builtin_memcpy(wire_ + start.index(), bytes.ptr, appended.to_u64());
    }
    wire_len_ = end.to<u32>();
    return result_ = consume();
}

BoundedJsonResponse::Result BoundedJsonResponse::consume() {
    const auto body_limit = range_int{dns_ ? kJwksDnsMessageLimit : kMaxBody};
    while (!headers_) {
        HttpResponseParser parser{};
        ParsedResponse response{};
        response.reset();
        const auto kStatus = parser.parse(reinterpret_cast<const u8*>(wire_), wire_len_, &response);
        if (kStatus == ParseStatus::Error) return Result::Error;
        if (kStatus == ParseStatus::Incomplete)
            return wire_len_ >= 8192 ? Result::Error : Result::More;
        if (callout_ && response.status_code >= 100 && response.status_code <= 199 &&
            response.status_code != 101) {
            range_int<0, kMaxInterimResponses> count;
            range_int<1, 8193> header_len;
            range_int<0, __int128_t{kMaxWire} + 1> wire_total;
            if (parser.header_end > 8192 || response.headers_truncated ||
                response.has_content_length || !count.try_set(interim_count_) ||
                !header_len.try_set(parser.header_end) || !wire_total.try_set(wire_len_) ||
                header_len.value() > wire_total.value())
                return Result::Error;
            range_int<0, __int128_t{kMaxHeaders} + 1> hdr_count;
            if (!hdr_count.try_set(response.header_count)) return Result::Error;
            for (range_int<0, kMaxHeaders> i; i.value() < hdr_count.value();) {
                if (equal_ci(i.at(response.headers).name, lit_str("Transfer-Encoding")))
                    return Result::Error;
                if (!i.try_set((i + range_constant<1>()).value())) break;
            }
            range_int<0, __int128_t{kMaxWire} + 1> tail;
            if (!tail.try_set((wire_total - header_len).value())) return Result::Error;
            if (tail.value() > 0) {
                constexpr auto last_byte = range_constant<__int128_t{kMaxWire} - 1>();
                __builtin_memmove(wire_, wire_ + header_len.min(last_byte).index(), tail.to_u64());
            }
            wire_len_ = tail.to<decltype(wire_len_)>();
            interim_count_ = (count + range_constant<1>()).to<u8>();
            continue;
        }
        const bool kNotModified = conditional_jwks_ && response.status_code == 304;
        const bool kThrottled =
            retry_after_jwks_ && (response.status_code == 429 || response.status_code == 503);
        const bool kNeedsType = !authorization_ && !kNotModified && !kThrottled;
        if (parser.header_end > 8192 || (kNeedsType && response.status_code != 200) ||
            (callout_ && (response.status_code < 200 || response.status_code > 599)) ||
            (authorization_ && !callout_ && response.status_code != 200 &&
             response.status_code != 401 && response.status_code != 403) ||
            response.headers_truncated || response.content_length_count > 1 ||
            (response.content_length > body_limit.value() &&
             !((callout_ || conditional_jwks_) && response.status_code == 304) &&
             !(callout_ && head_request_)))
            return Result::Error;
        range_int<0, 3> transfer_count, type_count, encoding_count;
        for (u32 i = 0; i < response.header_count; ++i) {
            const auto& header = response.headers[i];
            if (authorization_ && equal_ci(header.name, lit_str("Connection")) &&
                !equal_ci(header.value, lit_str("close")) &&
                !equal_ci(header.value, lit_str("keep-alive")))
                return Result::Error;
            if (equal_ci(header.name, lit_str("Transfer-Encoding"))) {
                if ((++transfer_count).value() != 1 || !equal_ci(header.value, lit_str("chunked")))
                    return Result::Error;
            } else if (equal_ci(header.name, lit_str("Content-Encoding"))) {
                if ((++encoding_count).value() != 1 || !equal_ci(header.value, lit_str("identity")))
                    return Result::Error;
            } else if (equal_ci(header.name, lit_str("Content-Type"))) {
                if ((++type_count).value() != 1) return Result::Error;
                i64 end = 0;
                while (end < header.value.len.value() && header.value.ptr[end] != ';') ++end;
                while (end) {
                    range_int<1, kI64ExclusiveEnd> prefix;
                    if (!prefix.try_set(end)) return Result::Error;
                    const auto last_offset = prefix - range_constant<1>();
                    const char last = header.value.ptr[last_offset.index()];
                    if (last != ' ' && last != '\t') break;
                    end = last_offset.value();
                }
                const Str kType{header.value.ptr, end};
                if (dns_ && !equal_ci(header.value, lit_str("application/dns-message")))
                    return Result::Error;
                if (kNeedsType && !dns_ && !equal_ci(kType, lit_str("application/json")) &&
                    !equal_ci(kType, lit_str("application/jwk-set+json")))
                    return Result::Error;
            }
        }
        if ((kNeedsType && type_count != 1) || (transfer_count != 0 && response.has_content_length))
            return Result::Error;
        status_ = response.status_code;
        headers_ = true;
        chunked_ = transfer_count != 0;
        sized_ = response.has_content_length;
        if ((callout_ && (head_request_ || status_ == 204 || status_ == 205 || status_ == 304)) ||
            (conditional_jwks_ && status_ == 304)) {
            if (head_request_) {
                chunked_ = false;
            } else if (chunked_ || (status_ != 304 && response.content_length != 0)) {
                return Result::Error;
            }
            sized_ = true;
            expected_ = 0;
        } else if (!range_int{response.content_length}.to(&expected_)) {
            return Result::Error;
        }
        offset_ = parser.header_end;
        chunks_.reset();
    }
    const auto wire_size = range_int{wire_len_};
    if (chunked_) {
        // A zero-input step is needed to recognize a just-finished data region.
        for (u32 steps = 0; steps <= kMaxWire; ++steps) {
            const auto cursor = range_int{offset_};
            u32 available;
            if (!(wire_size - cursor).to(&available)) return Result::Error;
            range_int<0, kMaxWire> input_start;
            const char* const input = input_start.try_set(cursor.value())
                                          ? wire_ + input_start.index()
                                          : wire_ + cursor.index();
            i64 consumed = 0, start = 0, length = 0;
            const auto kStatus = chunks_.feed(
                reinterpret_cast<const u8*>(input), available, &consumed, &start, &length);
            if (kStatus == ChunkStatus::Error) return Result::Error;
            range_int<0, range_constant<kMaxWire>().value() + 1> source_start;
            range_int<0, range_constant<kMaxWire>().value() + 1> copied;
            range_int<0, range_constant<kMaxWire>().value() + 1> consumed_bytes;
            if (!source_start.try_set(start) || !copied.try_set(length) ||
                !consumed_bytes.try_set(consumed))
                return Result::Error;
            const auto body_cursor = range_int{body_len_};
            auto next_body = body_cursor;
            auto next_input = cursor;
            const i64 next_body_value = (body_cursor + copied).value();
            const i64 next_input_value = (cursor + consumed_bytes).value();
            if (next_body_value < 0 || next_body_value > body_limit ||
                !next_body.try_set(next_body_value) || next_input_value < 0 ||
                next_input_value > wire_size || !next_input.try_set(next_input_value) ||
                (length && (source_start + copied).value() > consumed))
                return Result::Error;
            if (length) {
                const auto destination =
                    body_cursor.min(range_constant<__int128_t{kMaxBody} - 1>());
                const auto source = source_start.min(range_constant<__int128_t{kMaxWire} - 1>());
                __builtin_memcpy(
                    body_ + destination.index(), input + source.index(), copied.to_u64());
            }
            body_len_ = next_body.to<u32>();
            offset_ = next_input.to<u32>();
            if (kStatus == ChunkStatus::Done)
                return offset_ == wire_len_ ? Result::Complete : Result::Error;
            if (kStatus == ChunkStatus::NeedMore) return Result::More;
            if (!consumed) return Result::Error;
        }
        return Result::Error;
    }
    const auto input_cursor = range_int{offset_};
    const auto body_cursor = range_int{body_len_};
    range_int<0, range_int{kMaxWire}.template to<i64>() + 1> available;
    if (!available.try_set((wire_size - input_cursor).value())) return Result::Error;
    const auto limit = sized_ ? body_limit.min(range_int{expected_}) : body_limit;
    auto next_body = body_cursor;
    const i64 next_body_value = (body_cursor + available).value();
    if (next_body_value < 0 || next_body_value > limit || !next_body.try_set(next_body_value))
        return Result::Error;
    if (available.value() > 0) {
        const auto destination = body_cursor.min(range_constant<__int128_t{kMaxBody} - 1>());
        const auto source = input_cursor.min(range_constant<__int128_t{kMaxWire} - 1>());
        __builtin_memcpy(body_ + destination.index(), wire_ + source.index(), available.to_u64());
    }
    body_len_ = next_body.to<u32>();
    offset_ = wire_len_;
    return sized_ && body_len_ == expected_ ? Result::Complete : Result::More;
}

BoundedJsonResponse::Result BoundedJsonResponse::finish() {
    if (result_ == Result::Complete) return result_;
    return result_ = result_ == Result::More && headers_ && !sized_ && !chunked_ ? Result::Complete
                                                                                 : Result::Error;
}

Str BoundedJsonResponse::unique_header(Str name) const {
    if (result_ != Result::Complete) return {};
    HttpResponseParser parser{};
    ParsedResponse response{};
    response.reset();
    if (parser.parse(reinterpret_cast<const u8*>(wire_), wire_len_, &response) !=
        ParseStatus::Complete)
        return {};
    Str value{};
    range_int<0, __int128_t{UINT32_MAX} + 1> count;
    for (u32 i = 0; i < response.header_count; ++i) {
        if (!equal_ci(response.headers[i].name, name)) continue;
        value = response.headers[i].value;
        ++count;
    }
    return count == 1 ? value : Str{};
}
bool BoundedJsonResponse::headers(ParsedResponse& response) const {
    response.reset();
    HttpResponseParser parser{};
    return result_ == Result::Complete &&
           parser.parse(reinterpret_cast<const u8*>(wire_), wire_len_, &response) ==
               ParseStatus::Complete;
}

HttpsFetch::~HttpsFetch() {
    close();
    destroy_tls_client_context(context_);
    if (authorization_) OPENSSL_cleanse(request_, sizeof(request_));
}
void HttpsFetch::close() {
    ssl_.reset();
    if (fd_ >= 0) ::close(fd_);
    fd_ = -1;
    step_ = nullptr;
}
bool HttpsFetch::fail() {
    close();
    response_.reset();
    state_ = State::Failed;
    return false;
}
bool HttpsFetch::fail_connect(int error) {
    connect_failed_ = error == ECONNREFUSED || error == ECONNRESET || error == ETIMEDOUT ||
                      error == EHOSTUNREACH || error == ENETUNREACH || error == EHOSTDOWN ||
                      error == ENETDOWN;
    return fail();
}
void HttpsFetch::cancel() {
    close();
    response_.reset();
    state_ = State::Cancelled;
}
bool HttpsFetch::init(const HttpsEndpoint& endpoint, bool retry_after_jwks) {
    if (initialized_ || !endpoint.valid()) return false;
    if (endpoint.tls.enabled && !init_tls_client_context(context_, endpoint.tls)) return false;
    endpoint_ = endpoint;
    retry_after_jwks_ = retry_after_jwks;
    if (!prepare_jwks_request({})) {
        if (endpoint.tls.enabled) destroy_tls_client_context(context_);
        return false;
    }
    initialized_ = true;
    return true;
}
bool HttpsFetch::prepare_jwks_request(Str entity_tag) {
    EtagLength tag_length;
    if (!tag_length.try_set(entity_tag.len.value())) return false;
    const int kSize = snprintf(
        request_,
        sizeof(request_),
        "GET %s HTTP/1.1\r\nHost: %s:%u\r\nAccept: application/jwk-set+json, application/json\r\n"
        "Accept-Encoding: identity\r\nConnection: close\r\n%s%.*s%s\r\n",
        endpoint_.path,
        endpoint_.tls.server_name,
        range_int{endpoint_.port}.to<u32>(),
        entity_tag.len.value() ? "If-None-Match: " : "",
        tag_length.to<i32>(),
        entity_tag.ptr ? entity_tag.ptr : "",
        entity_tag.len.value() ? "\r\n" : "");
    using FormattedLength = range_int<1, sizeof(request_)>;
    FormattedLength length;
    if (!length.try_set(kSize)) return false;
    request_len_ = length.to<u32>();
    return true;
}
bool HttpsFetch::set_jwks_condition(Str entity_tag) {
    if (!context_.ssl_ctx || state_ == State::Busy || authorization_ || dns_ ||
        (entity_tag.len.value() && !strong_etag_valid(entity_tag)) ||
        !prepare_jwks_request(entity_tag))
        return false;
    conditional_jwks_ = true;
    return true;
}

bool HttpsFetch::init_authorization(const HttpsEndpoint& endpoint, Str request) {
    range_int<1, __int128_t{sizeof(request_)} + 1> request_length;
    if (!request.ptr || !request_length.try_set(request.len.value()) || !init(endpoint))
        return false;
    __builtin_memcpy(request_, request.ptr, request_length.to<u32>());
    request_len_ = request_length.to<u32>();
    authorization_ = true;
    return true;
}
bool HttpsFetch::init_callout(const HttpsEndpoint& endpoint, Str request) {
    if (!init_authorization(endpoint, request)) return false;
    callout_ = true;
    head_request_ = request.len.value() >= 5 && __builtin_memcmp(request.ptr, "HEAD ", 5) == 0;
    return true;
}
bool HttpsFetch::init_dns(const HttpsEndpoint& endpoint) {
    if (context_.ssl_ctx || !endpoint.valid() || !init_tls_client_context(context_, endpoint.tls))
        return false;
    endpoint_ = endpoint;
    dns_ = true;
    return true;
}
bool HttpsFetch::set_dns_query(Str query) {
    if (!dns_ || state_ == State::Busy || !query.ptr || query.len.value() <= 0 ||
        query.len.value() > range_constant<kJwksDnsMessageLimit>().value())
        return false;
    using QueryLength = range_int<1, __int128_t{kJwksDnsMessageLimit} + 1>;
    QueryLength query_length;
    if (!query_length.try_set(query.len.value())) return false;
    request_len_ = 0;
    const int kHeaderLength = snprintf(
        request_,
        sizeof(request_),
        "POST %s HTTP/1.1\r\nHost: %s:%u\r\nAccept: application/dns-message\r\n"
        "Content-Type: application/dns-message\r\nContent-Length: %u\r\n"
        "Accept-Encoding: identity\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
        endpoint_.path,
        endpoint_.tls.server_name,
        range_int{endpoint_.port}.to<u32>(),
        query_length.to<u32>());
    using HeaderLength = range_int<1, sizeof(request_)>;
    using RequestLength = range_int<1, sizeof(request_) + 1>;
    HeaderLength header;
    RequestLength length;
    if (!header.try_set(kHeaderLength) || !length.try_set((header + query_length).value()))
        return false;
    __builtin_memcpy(request_ + header.index(), query.ptr, query_length.to_u64());
    request_len_ = length.to<u32>();
    return true;
}
bool HttpsFetch::set_address(Str address) {
    if (!context_.ssl_ctx || state_ == State::Busy || !address.ptr || address.len.value() <= 0 ||
        address.len.value() >= range_constant<sizeof(endpoint_.address)>().value())
        return false;
    range_int<1, sizeof(endpoint_.address)> address_length;
    if (!address_length.try_set(address.len.value())) return false;
    for (i64 i = 0; i < address_length.value(); ++i)
        if (!address.ptr[i]) return false;
    HttpsEndpoint candidate = endpoint_;
    __builtin_memcpy(candidate.address, address.ptr, address_length.to<u32>());
    candidate.address[address_length.index()] = 0;
    if (!candidate.valid()) return false;
    endpoint_ = candidate;
    return true;
}

bool HttpsFetch::start(u64 monotonic_ms, i64 timeout_ms) {
    range_int<1, kI64ExclusiveEnd> timeout;
    if ((!initialized_ && !context_.ssl_ctx) || state_ == State::Busy || !request_len_ ||
        !monotonic_ms || !timeout.try_set(timeout_ms))
        return false;
    close();
    response_.reset(authorization_);
    if (callout_) response_.reset_callout(head_request_);
    if (dns_) response_.reset_dns();
    if (conditional_jwks_ || retry_after_jwks_)
        response_.reset_jwks(conditional_jwks_, retry_after_jwks_);
    started_ = monotonic_ms;
    timeout_ms_ = timeout;
    sent_ = 0;
    connect_failed_ = false;
    state_ = State::Busy;
    sockaddr_storage address{};
    const socklen_t length =
        platform::ip_socket_address(endpoint_.address, endpoint_.port, address);
    if (!length) return fail();
    fd_ = platform::stream_socket(address.ss_family);
    if (fd_ < 0) return fail();
    const int kResult = connect(fd_, reinterpret_cast<const sockaddr*>(&address), length);
    if (kResult != 0 && errno != EINPROGRESS) return fail_connect(errno);
    step_ = kResult == 0 ? (endpoint_.tls.enabled ? start_tls : write_plain) : connected;
    return true;
}
void HttpsFetch::advance(u64 monotonic_ms) {
    if (state_ != State::Busy) return;
    u64 elapsed = 0;
    if (!monotonic_ms || monotonic_ms < started_ ||
        sub_overflow(monotonic_ms, started_, &elapsed) || elapsed >= timeout_ms_.to_u64()) {
        fail();
        return;
    }
    for (u32 i = 0; i < 16 && step_; ++i)
        if (!step_(*this)) break;
}
bool HttpsFetch::connected(HttpsFetch& self) {
    pollfd ready{self.fd_, POLLOUT, 0};
    const int kReady = poll(&ready, 1, 0);
    if (kReady < 0) return errno == EINTR ? false : self.fail();
    if (!kReady) return false;
    int error = 0;
    socklen_t length = sizeof(error);
    if (getsockopt(self.fd_, SOL_SOCKET, SO_ERROR, &error, &length) != 0) return self.fail();
    if (error) return self.fail_connect(error);
    if (!self.endpoint_.tls.enabled) {
        self.step_ = write_plain;
        return true;
    }
    return start_tls(self);
}
bool HttpsFetch::start_tls(HttpsFetch& self) {
    auto ssl = create_tls_client_ssl(self.context_, self.fd_, self.endpoint_.tls.server_name);
    if (!ssl) return self.fail();
    self.ssl_ = TlsSessionOwner::adopt(ssl.value());
    static constexpr unsigned char kHttp11[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    if (SSL_set_alpn_protos(self.ssl_.get(), kHttp11, sizeof(kHttp11)) != 0) return self.fail();
    self.step_ = handshake;
    return true;
}
bool HttpsFetch::handshake(HttpsFetch& self) {
    ERR_clear_error();
    const int kResult = SSL_connect(self.ssl_.get());
    if (kResult != 1) return retry_ssl(self.ssl_.get(), kResult) ? false : self.fail();
    const auto kProtocol = tls_negotiated_protocol(self.ssl_.get());
    if (SSL_get_verify_result(self.ssl_.get()) != X509_V_OK ||
        (kProtocol != AlpnProtocol::None && kProtocol != AlpnProtocol::Http11))
        return self.fail();
    self.step_ = write;
    return true;
}
bool HttpsFetch::write(HttpsFetch& self) {
    using RequestLength = range_int<0, sizeof(self.request_) + 1>;
    RequestLength length;
    if (!length.try_set(self.request_len_)) return self.fail();
    const auto cursor = range_int{self.sent_};
    RequestLength remaining;
    if (!remaining.try_set((length - cursor).value()) || remaining.value() == 0) return self.fail();
    ERR_clear_error();
    const auto start = cursor.min(range_constant<sizeof(self.request_) - 1>());
    const int kResult =
        SSL_write(self.ssl_.get(), self.request_ + start.index(), remaining.to<int>());
    if (kResult <= 0) return retry_ssl(self.ssl_.get(), kResult) ? false : self.fail();
    const auto end = cursor + range_int{kResult};
    RequestLength sent;
    if (end.value() < 0 || end.value() > length.value() || !sent.try_set(end.value()))
        return self.fail();
    self.sent_ = sent.to<decltype(self.sent_)>();
    if (self.sent_ == self.request_len_) self.step_ = read;
    return true;
}
bool HttpsFetch::read(HttpsFetch& self) {
    char bytes[4096];
    constexpr auto kCapacity = range_int<sizeof(bytes), sizeof(bytes) + 1>{};
    ERR_clear_error();
    const int kResult = SSL_read(self.ssl_.get(), bytes, kCapacity.to<int>());
    BoundedJsonResponse::Result result;
    if (kResult > 0) {
        using ReadLength = range_int<1, sizeof(bytes) + 1>;
        ReadLength length;
        if (!length.try_set(kResult)) return self.fail();
        result = self.response_.append({bytes, length.to<i64>()});
    } else {
        const int kError = SSL_get_error(self.ssl_.get(), kResult);
        if (kError == SSL_ERROR_WANT_READ || kError == SSL_ERROR_WANT_WRITE) return false;
        if (kError != SSL_ERROR_ZERO_RETURN) return self.fail();
        result = self.response_.finish();
    }
    if (result == BoundedJsonResponse::Result::Error) return self.fail();
    if (result == BoundedJsonResponse::Result::Complete) {
        self.close();
        self.state_ = State::Done;
        return false;
    }
    return true;
}
[[nodiscard]] bool HttpsFetch::write_plain(HttpsFetch& self) {
    using RequestLength = range_int<0, sizeof(self.request_) + 1>;
    RequestLength length;
    if (!length.try_set(self.request_len_)) return self.fail();
    const auto cursor = range_int{self.sent_};
    RequestLength remaining;
    if (!remaining.try_set((length - cursor).value()) || remaining.value() == 0) return self.fail();
    const auto start = cursor.min(range_constant<sizeof(self.request_) - 1>());
    const ssize_t kResult =
        ::send(self.fd_, self.request_ + start.index(), remaining.to_u64(), MSG_NOSIGNAL);
    if (kResult < 0)
        return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? false : self.fail();
    if (kResult == 0) return self.fail();
    RequestLength sent_chunk;
    if (!sent_chunk.try_set(kResult)) return self.fail();
    const auto end = cursor + sent_chunk;
    RequestLength sent;
    if (end.value() < 0 || end.value() > length.value() || !sent.try_set(end.value()))
        return self.fail();
    self.sent_ = sent.to<decltype(self.sent_)>();
    if (self.sent_ == self.request_len_) self.step_ = read_plain;
    return true;
}
[[nodiscard]] bool HttpsFetch::read_plain(HttpsFetch& self) {
    char bytes[4096];
    const ssize_t kResult = ::recv(self.fd_, bytes, sizeof(bytes), 0);
    BoundedJsonResponse::Result result;
    if (kResult > 0) {
        using ReadLength = range_int<1, sizeof(bytes) + 1>;
        ReadLength length;
        if (!length.try_set(kResult)) return self.fail();
        result = self.response_.append({bytes, length.to<i64>()});
    } else if (kResult == 0) {
        result = self.response_.finish();
    } else {
        return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? false : self.fail();
    }
    if (result == BoundedJsonResponse::Result::Error) return self.fail();
    if (result == BoundedJsonResponse::Result::Complete) {
        self.close();
        self.state_ = State::Done;
        return false;
    }
    return true;
}
}  // namespace rut
