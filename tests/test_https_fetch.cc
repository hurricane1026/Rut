#include "es256_fixture.h"
#include "format_precision.h"
#include "posix.h"
#include "rs256_fixture.h"
#include "rut/runtime/es256_policy.h"
#include "rut/runtime/forward_auth.h"
#include "rut/runtime/http_call.h"
#include "rut/runtime/https_fetch.h"
#include "rut/runtime/net_client.h"
#include "rut/runtime/rs256_policy.h"
#include "safecpp/checked_index_range.h"
#include "test_buffer.h"

#include <arpa/inet.h>
#include <errno.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

using namespace rut;

static Str text(const char* value) {
    return {value, static_cast<u32>(strlen(value))};
}

struct TlsOrigin {
    SSL_CTX* context = nullptr;
    int listener = -1;
    u16 port = 0;
    pthread_t thread{};
    bool started = false;
    u32 stop = 0;
    u32 served = 0;
    Str responses[8]{};
    u32 count = 0;
    u32 fragment = 16384;
    bool clean_close = true;
    i64* barrier_arrivals = nullptr;
    i64 barrier_target = 0;
    char request[2048]{};
    bool init(u32 host_address = INADDR_LOOPBACK, u16 bind_port = 0) {
        context = SSL_CTX_new(TLS_server_method());
        if (!context ||
            SSL_CTX_use_certificate_chain_file(context, RUT_TESTDATA_DIR "/localhost_cert.pem") !=
                1 ||
            SSL_CTX_use_PrivateKey_file(
                context, RUT_TESTDATA_DIR "/localhost_key.pem", SSL_FILETYPE_PEM) != 1)
            return false;
        listener = socket(AF_INET, SOCK_STREAM, 0);
        if (listener < 0) return false;
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(host_address);
        address.sin_port = htons(bind_port);
        if (bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
            listen(listener, 8) != 0)
            return false;
        socklen_t length = sizeof(address);
        if (getsockname(listener, reinterpret_cast<sockaddr*>(&address), &length) != 0)
            return false;
        port = ntohs(address.sin_port);
        started = pthread_create(&thread, nullptr, run, this) == 0;
        return started;
    }
    static void* run(void* pointer) {
        auto& self = *static_cast<TlsOrigin*>(pointer);
        while (!__atomic_load_n(&self.stop, __ATOMIC_ACQUIRE)) {
            pollfd ready{self.listener, POLLIN, 0};
            if (poll(&ready, 1, 10) <= 0) continue;
            const int fd = accept(self.listener, nullptr, nullptr);
            if (fd < 0) continue;
            timeval timeout{2, 0};
            (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
            SSL* ssl = SSL_new(self.context);
            if (ssl && SSL_set_fd(ssl, fd) == 1 && SSL_accept(ssl) == 1) {
                u32 length = 0;
                self.request[0] = 0;
                while (length < sizeof(self.request) - 1) {
                    const int n = SSL_read(
                        ssl,
                        self.request + length,
                        test::checked_test_difference<int>(sizeof(self.request) - 1, length));
                    if (n <= 0) break;
                    test::add_test_count(length, n);
                    self.request[length] = 0;
                    if (strstr(self.request, "\r\n\r\n")) break;
                }
                if (self.barrier_arrivals != nullptr) {
                    __atomic_fetch_add(self.barrier_arrivals, 1u, __ATOMIC_ACQ_REL);
                    while (!__atomic_load_n(&self.stop, __ATOMIC_ACQUIRE) &&
                           __atomic_load_n(self.barrier_arrivals, __ATOMIC_ACQUIRE) <
                               self.barrier_target)
                        usleep(1000);
                }
                const u32 index = __atomic_fetch_add(&self.served, 1u, __ATOMIC_ACQ_REL);
                const Str response =
                    self.responses[index < self.count
                                       ? index
                                       : test::checked_test_difference(self.count, 1)];
                for (range_int<0, __int128_t{UINT32_MAX} + 1> offset;
                     offset < response.len.value();) {
                    const auto remaining = test::checked_test_difference<i64>(
                        response.len.value(), offset.to<unsigned>());
                    const u32 size = remaining < self.fragment ? remaining : self.fragment;
                    const int n = SSL_write(ssl,
                                            response.ptr + offset.index(),
                                            ::rut::test::checked_test_integer<int>(size));
                    if (n <= 0) break;
                    if (!offset.try_set(test::checked_test_sum<unsigned>(offset.to<unsigned>(), n)))
                        test::test_arithmetic_failure();
                }
                if (self.clean_close) (void)SSL_shutdown(ssl);
            }
            SSL_free(ssl);
            close(fd);
        }
        return nullptr;
    }
    HttpsEndpoint endpoint() const {
        HttpsEndpoint result{};
        strcpy(result.address, "127.0.0.1");
        strcpy(result.path, "/keys?profile=rs256");
        result.port = port;
        result.tls.enabled = true;
        strcpy(result.tls.server_name, "localhost");
        strcpy(result.tls.ca, RUT_TESTDATA_DIR "/localhost_cert.pem");
        return result;
    }
    ~TlsOrigin() {
        __atomic_store_n(&stop, 1u, __ATOMIC_RELEASE);
        if (started) pthread_join(thread, nullptr);
        if (listener >= 0) close(listener);
        SSL_CTX_free(context);
    }
};

TEST(https_fetch, bounded_json_response_framing_fragmentation_and_limits) {
    const char* valid[] = {
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        ("HTTP/1.1 200 OK\r\nContent-Type: application/jwk-set+json; "
         "charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n1\r\n}\r\n0\r\n\r\n"),
        "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{}",
    };
    for (const char* response : valid) {
        for (::safecpp::range_int<1, 13> fragment; fragment < 12; ++fragment) {
            BoundedJsonResponse parser;
            parser.reset();
            const u32 length = static_cast<u32>(strlen(response));
            for (range_int<0, __int128_t{UINT32_MAX} + 1> offset; offset < length;) {
                const auto size =
                    test::checked_test_difference(length, offset.to<unsigned>()) < fragment
                        ? test::checked_test_difference(length, offset.to<unsigned>())
                        : fragment.to<unsigned>();
                CHECK(parser.append({response + offset.index(), size}) !=
                      BoundedJsonResponse::Result::Error);
                if (!offset.try_set(test::checked_test_sum<unsigned>(offset.to<unsigned>(), size)))
                    test::test_arithmetic_failure();
            }
            CHECK_EQ(parser.finish(), BoundedJsonResponse::Result::Complete);
            CHECK(parser.body().eq(lit_str("{}")));
        }
    }
    const char* invalid[] = {
        "HTTP/1.1 302 Found\r\nLocation: https://elsewhere/keys\r\nContent-Type: "
        "application/json\r\nContent-Length: 2\r\n\r\n{}",
        "HTTP/1.1 304 Not Modified\r\nContent-Type: application/json\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Type: "
        "application/json\r\nContent-Length: 2\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: "
        "gzip\r\nContent-Length: 2\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: "
        "2\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
        "2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: gzip, "
        "chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8193\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}extra",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: "
        "chunked\r\n\r\n3\r\n{}\r\n0\r\n\r\n",
    };
    for (const char* response : invalid) {
        BoundedJsonResponse parser;
        parser.reset();
        (void)parser.append(text(response));
        CHECK_EQ(parser.finish(), BoundedJsonResponse::Result::Error);
        CHECK(parser.body().ptr == nullptr);
    }
    BoundedJsonResponse parser;
    parser.reset();
    char too_large[BoundedJsonResponse::kMaxWire + 1]{};
    CHECK_EQ(parser.append({too_large, sizeof(too_large)}), BoundedJsonResponse::Result::Error);
}

TEST(https_fetch, authenticated_tls_fetch_and_wrong_hostname_rejection) {
    const char* response =
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
        "11\r\n\r\n{\"keys\":[]}";
    TlsOrigin origin;
    origin.responses[0] = text(response);
    origin.count = 1;
    origin.fragment = 7;
    REQUIRE(origin.init());
    HttpsFetch fetch;
    REQUIRE(fetch.init(origin.endpoint()));
    const u64 now = jwt_monotonic_ms();
    REQUIRE(fetch.start(now, 5000));
    for (::safecpp::range_int<0, 5001> i; i < 5000 && fetch.state() == HttpsFetch::State::Busy;
         ++i) {
        ERR_put_error(ERR_LIB_USER, 0, 1, __FILE__, __LINE__);
        fetch.advance(jwt_monotonic_ms());
        usleep(1000);
    }
    REQUIRE_EQ(fetch.state(), HttpsFetch::State::Done);
    CHECK(fetch.body().eq(lit_str("{\"keys\":[]}")));
    fetch.cancel();
    CHECK(fetch.body().ptr == nullptr);
    CHECK(!fetch.start(0, 1000));
    auto endpoint = origin.endpoint();
    strcpy(endpoint.tls.server_name, "wrong.example");
    HttpsFetch wrong;
    REQUIRE(wrong.init(endpoint));
    REQUIRE(wrong.start(jwt_monotonic_ms(), 5000));
    for (::safecpp::range_int<0, 5001> i; i < 5000 && wrong.state() == HttpsFetch::State::Busy;
         ++i) {
        wrong.advance(jwt_monotonic_ms());
        usleep(1000);
    }
    CHECK_EQ(wrong.state(), HttpsFetch::State::Failed);
    CHECK(wrong.body().ptr == nullptr);
}

TEST(https_fetch, cancellation_timeout_clock_failure_and_endpoint_validation) {
    TlsOrigin origin;
    origin.responses[0] = lit_str("HTTP/1.1 500 Error\r\n\r\n");
    origin.count = 1;
    REQUIRE(origin.init());
    HttpsFetch fetch;
    REQUIRE(fetch.init(origin.endpoint()));
    CHECK(!fetch.start(100, -1));
    CHECK(!fetch.start(100, 0));
    REQUIRE(fetch.start(100, 1000));
    CHECK(!fetch.start(100, 1000));
    fetch.cancel();
    CHECK_EQ(fetch.state(), HttpsFetch::State::Cancelled);
    CHECK(fetch.body().ptr == nullptr);
    REQUIRE(fetch.start(100, 1000));
    fetch.advance(1100);
    CHECK_EQ(fetch.state(), HttpsFetch::State::Failed);
    REQUIRE(fetch.start(100, 1000));
    fetch.advance(99);
    CHECK_EQ(fetch.state(), HttpsFetch::State::Failed);
    REQUIRE(fetch.start(100, 1000));
    fetch.advance(0);
    CHECK_EQ(fetch.state(), HttpsFetch::State::Failed);
    constexpr i64 kLongTimeoutMs = 1LL << 32;
    REQUIRE(fetch.start(100, kLongTimeoutMs));
    fetch.advance(100 + kLongTimeoutMs);
    CHECK_EQ(fetch.state(), HttpsFetch::State::Failed);
    auto bad = origin.endpoint();
    strcpy(bad.path, "/keys\r\nX: injected");
    CHECK(!bad.valid());
    bad = origin.endpoint();
    memset(bad.path, 'a', sizeof(bad.path));
    bad.path[0] = '/';
    CHECK(!bad.valid());
    bad = origin.endpoint();
    memset(bad.address, '1', sizeof(bad.address));
    CHECK(!bad.valid());
    bad = origin.endpoint();
    strcpy(bad.address, "hostname");
    CHECK(!bad.valid());
    bad = origin.endpoint();
    strcpy(bad.tls.ca, "/missing/ca.pem");
    HttpsFetch no_ca;
    CHECK(!no_ca.init(bad));
}

template <typename Fixture>
static int print_remote_fixture(bool discovery = false, bool access = false) {
    Fixture first, second;
    if (!first.init() || !second.init()) return 2;
    char access_claims[512];
    const time_t now = time(nullptr);
    const int claims_size =
        access
            ? snprintf(
                  access_claims,
                  sizeof(access_claims),
                  R"({"sub":"alice","iss":"https://localhost","aud":"gateway","iat":%lld,"exp":%lld,"client_id":"orders-web","jti":"access-1","scope":"orders:read"})",
                  static_cast<long long>(now),
                  test::checked_test_integer<long long>(test::checked_test_sum<i64>(now, 600)))
            : 0;
    if (access && (claims_size <= 0 || claims_size >= static_cast<int>(sizeof(access_claims))))
        return 2;
    const Str claims =
        access ? Str{access_claims, static_cast<u32>(strlen(access_claims))}
        : discovery
            ? lit_str(
                  R"({"sub":"alice","iss":"https://localhost","aud":"gateway","exp":4102444800})")
            : Fixture::claims;
    if (discovery || access) {
        Fixture* fixtures[] = {&first, &second};
        for (Fixture* fixture : fixtures) {
            json::Document document;
            if (!document.parse(fixture->policy)) return 2;
            const i64 node = document.pointer(lit_str("/jwks"));
            if (node == json::kNone) return 2;
            char keys[4096];
            const Str raw = document.raw(node);
            if (raw.len.value() >= sizeof(keys)) return 2;
            memcpy(keys, raw.ptr, raw.len.value());
            const int size = snprintf(
                fixture->policy_bytes,
                sizeof(fixture->policy_bytes),
                "{\"issuer\":\"https://"
                "localhost\",\"audience\":\"gateway\",\"kids\":[\"current\"],\"jwks\":%.*s}",
                test::format_precision(raw.len.value()),
                keys);
            if (size <= 0 || static_cast<u32>(size) >= sizeof(fixture->policy_bytes)) return 2;
            fixture->policy = {fixture->policy_bytes, static_cast<u32>(size)};
        }
    }
    char a_bytes[4096], b_bytes[4096];
    const Str header = access ? Fixture::access_header : Fixture::header;
    const Str a = first.sign(header, claims, a_bytes);
    const Str b = second.sign(header, claims, b_bytes);
    if (!a.len.value() || !b.len.value()) return 2;
    printf("{\"first\":%.*s,\"second\":%.*s,\"a\":\"%.*s\",\"b\":\"%.*s\"",
           test::format_precision(first.policy.len.value()),
           first.policy.ptr,
           test::format_precision(second.policy.len.value()),
           second.policy.ptr,
           test::format_precision(a.len.value()),
           a.ptr,
           test::format_precision(b.len.value()),
           b.ptr);
    if (access) {
        char altered[512];
        char bad_client_bytes[4096], bad_scope_bytes[4096], bad_iat_bytes[4096];
        char bad_jti_bytes[4096], bad_kid_bytes[4096], bad_type_bytes[4096];
        int length = snprintf(
            altered,
            sizeof(altered),
            R"({"sub":"alice","iss":"https://localhost","aud":"gateway","iat":%lld,"exp":%lld,"client_id":"other-client","jti":"access-bad-client","scope":"orders:read"})",
            static_cast<long long>(now),
            test::checked_test_integer<long long>(test::checked_test_sum<i64>(now, 600)));
        if (length <= 0 || length >= static_cast<int>(sizeof(altered))) return 2;
        const Str bad_client =
            first.sign(header, {altered, static_cast<u32>(length)}, bad_client_bytes);
        length = snprintf(
            altered,
            sizeof(altered),
            R"({"sub":"alice","iss":"https://localhost","aud":"gateway","iat":%lld,"exp":%lld,"client_id":"orders-web","jti":"access-bad-scope","scope":"orders:write"})",
            static_cast<long long>(now),
            test::checked_test_integer<long long>(test::checked_test_sum<i64>(now, 600)));
        if (length <= 0 || length >= static_cast<int>(sizeof(altered))) return 2;
        const Str bad_scope =
            first.sign(header, {altered, static_cast<u32>(length)}, bad_scope_bytes);
        length = snprintf(
            altered,
            sizeof(altered),
            R"({"sub":"alice","iss":"https://localhost","aud":"gateway","iat":%lld,"exp":%lld,"client_id":"orders-web","jti":"access-bad-iat","scope":"orders:read"})",
            test::checked_test_integer<long long>(test::checked_test_sum<i64>(now, 301)),
            test::checked_test_integer<long long>(test::checked_test_sum<i64>(now, 600)));
        if (length <= 0 || length >= static_cast<int>(sizeof(altered))) return 2;
        const Str bad_iat = first.sign(header, {altered, static_cast<u32>(length)}, bad_iat_bytes);
        length = snprintf(
            altered,
            sizeof(altered),
            R"({"sub":"alice","iss":"https://localhost","aud":"gateway","iat":%lld,"exp":%lld,"client_id":"orders-web","jti":"","scope":"orders:read"})",
            static_cast<long long>(now),
            test::checked_test_integer<long long>(test::checked_test_sum<i64>(now, 600)));
        if (length <= 0 || length >= static_cast<int>(sizeof(altered))) return 2;
        const Str bad_jti = first.sign(header, {altered, static_cast<u32>(length)}, bad_jti_bytes);
        const Str bad_kid = first.sign(Fixture::unapproved_access_header, claims, bad_kid_bytes);
        const Str bad_type = first.sign(Fixture::wrong_type_access_header, claims, bad_type_bytes);
        if (!bad_client.len.value() || !bad_scope.len.value() || !bad_iat.len.value() ||
            !bad_jti.len.value() || !bad_kid.len.value() || !bad_type.len.value())
            return 2;
        printf(
            ",\"badClient\":\"%.*s\",\"badScope\":\"%.*s\",\"badIat\":\"%.*s\",\"badJti\":\"%.*s\","
            "\"badKid\":\"%.*s\",\"badType\":\"%.*s\"",
            test::format_precision(bad_client.len.value()),
            bad_client.ptr,
            test::format_precision(bad_scope.len.value()),
            bad_scope.ptr,
            test::format_precision(bad_iat.len.value()),
            bad_iat.ptr,
            test::format_precision(bad_jti.len.value()),
            bad_jti.ptr,
            test::format_precision(bad_kid.len.value()),
            bad_kid.ptr,
            test::format_precision(bad_type.len.value()),
            bad_type.ptr);
    }
    puts("}");
    return 0;
}

int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc == 2 && strcmp(argv[1], "--fixture") == 0)
        return print_remote_fixture<test::Rs256Fixture>();
    if (argc == 2 && strcmp(argv[1], "--fixture-es256") == 0)
        return print_remote_fixture<test::Es256Fixture>();
    if (argc == 2 && strcmp(argv[1], "--fixture-discovery") == 0)
        return print_remote_fixture<test::Rs256Fixture>(true);
    if (argc == 2 && strcmp(argv[1], "--fixture-es256-discovery") == 0)
        return print_remote_fixture<test::Es256Fixture>(true);
    if (argc == 2 && strcmp(argv[1], "--fixture-access") == 0)
        return print_remote_fixture<test::Rs256Fixture>(false, true);
    if (argc == 2 && strcmp(argv[1], "--fixture-es256-access") == 0)
        return print_remote_fixture<test::Es256Fixture>(false, true);
    if (argc == 2 && strcmp(argv[1], "--fixture-access-discovery") == 0)
        return print_remote_fixture<test::Rs256Fixture>(true, true);
    if (argc == 2 && strcmp(argv[1], "--fixture-es256-access-discovery") == 0)
        return print_remote_fixture<test::Es256Fixture>(true, true);
    return rut::test::run_all(argc, argv);
}

static Str json_response(Str body, char* output, u32 capacity) {
    u32 body_length = 0;
    if (!body.len.to(&body_length)) return {};
    const int size = snprintf(
        output,
        capacity,
        "HTTP/1.1 200 OK\r\nContent-Type: application/jwk-set+json\r\nContent-Length: %u\r\n\r\n",
        body_length);
    u32 header_length = 0;
    if (size <= 0 || !range_int{size}.to(&header_length) || header_length > capacity ||
        body_length > test::checked_test_difference(capacity, header_length))
        return {};
    memcpy(output + header_length, body.ptr, body_length);
    return {output, (range_int{header_length} + range_int{body_length}).to<i64>()};
}

template <typename Fixture>
static Str fixture_jwks(Fixture& fixture, json::Document& document) {
    if (!document.parse(fixture.policy)) return {};
    for (auto n : document.children(0)) {
        json::Writer name{document.scratch};
        if (!document.string(document.nodes[n.index()].key, name)) return {};
        if (Str{document.scratch, name.len}.eq(lit_str("jwks"))) return document.raw(n.value());
    }
    return {};
}

template <typename Fixture, typename Policies>
static void remote_rotation(test::TestCase* _tc) {
    Fixture first, second;
    REQUIRE(first.init());
    REQUIRE(second.init());
    json::Document document;
    char good[8192], rotated[8192], malformed[8192], empty[8192];
    const Str original = json_response(fixture_jwks(first, document), good, sizeof(good));
    const Str replacement = json_response(fixture_jwks(second, document), rotated, sizeof(rotated));
    REQUIRE(original.len.value() && replacement.len.value());
    TlsOrigin origin;
    origin.count = 7;
    origin.responses[0] = original;
    origin.responses[1] = lit_str("HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n");
    origin.responses[2] = json_response(lit_str("{bad"), malformed, sizeof(malformed));
    origin.responses[3] = original;
    origin.responses[4] = json_response(lit_str("{\"keys\":[]}"), empty, sizeof(empty));
    origin.responses[5] = replacement;
    origin.responses[6] = replacement;
    REQUIRE(origin.init());
    char configuration[8192];
    const int size = snprintf(
        configuration,
        sizeof(configuration),
        "%.*s,\"remoteJwks\":{\"address\":\"127.0.0.1\",\"port\":%u,\"serverName\":\"localhost\","
        "\"ca\":\"%s\",\"path\":\"/"
        "keys\",\"refreshSeconds\":1,\"maxAgeSeconds\":2,\"timeoutSeconds\":5}}",
        test::format_precision(::rut::test::checked_test_difference(first.policy.len.value(), 1)),
        first.policy.ptr,
        origin.port,
        RUT_TESTDATA_DIR "/localhost_cert.pem");
    REQUIRE(size > 0 && static_cast<u32>(size) < sizeof(configuration));
    const Str policy{configuration, static_cast<u32>(size)};
    Policies policies;
    REQUIRE(policies.load(&policy, 1));
    REQUIRE(policies.activate(0));
    REQUIRE(policies.activate(1));
    char a_bytes[4096], b_bytes[4096], payload[8192];
    const Str a = first.sign(Fixture::header, Fixture::claims, a_bytes);
    const Str b = second.sign(Fixture::header, Fixture::claims, b_bytes);
    REQUIRE(a.len.value() && b.len.value());
    i64 length = 7;
    const auto verify = [&](u32 shard, Str token, u64 now) {
        const bool valid = policies.verify(
            shard, policy, document, token, 100, payload, sizeof(payload), &length, now);
        if (!valid) {
            CHECK_EQ(length, 0u);
            CHECK(!document.valid);
            CHECK_EQ(document.count, 0u);
            CHECK(document.source.ptr == nullptr);
        }
        return valid;
    };
    CHECK(!verify(0, a, 100));  // Bootstrap is not an offline remote cache.
    CHECK_EQ(length, 0u);
    const auto refresh = [&](u32 shard, u64 now, u32 expected_requests) {
        u32 completed = 0;
        for ([[maybe_unused]] const auto i :
             ::safecpp::checked_index_range<3000>::constant<3000>()) {
            policies.maintain(shard, now);
            if (__atomic_load_n(&origin.served, __ATOMIC_ACQUIRE) >= expected_requests) {
                test::add_test_count(completed);
                if (completed == 100) return true;
            }
            usleep(1000);
        }
        return false;
    };
    REQUIRE(refresh(0, 100, 1));
    REQUIRE(verify(0, a, 100));
    CHECK(!verify(1, a, 100));
    CHECK(!verify(0, b, 100));
    CHECK(verify(0, a, 2099));
    CHECK(!verify(0, a, 2100));
    REQUIRE(refresh(0, 1100, 2));  // HTTP failure does not renew the lease.
    CHECK(verify(0, a, 1100));
    CHECK(!verify(0, a, 2100));
    REQUIRE(refresh(0, 2100, 3));  // Malformed JSON does not renew it either.
    CHECK(!verify(0, a, 2100));
    REQUIRE(refresh(0, 3100, 4));
    CHECK(verify(0, a, 3100));
    REQUIRE(refresh(0, 4100, 5));  // Authoritative empty set removes keys immediately.
    CHECK(!verify(0, a, 4100));
    REQUIRE(refresh(0, 5100, 6));  // Same approved kid now owns a different signing key.
    CHECK(!verify(0, a, 5100));
    CHECK(verify(0, b, 5100));
    CHECK(!verify(1, b, 5100));
    REQUIRE(refresh(1, 5100, 7));
    CHECK(verify(1, b, 5100));
    const u32 requests = __atomic_load_n(&origin.served, __ATOMIC_ACQUIRE);
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<10>::constant<10>())
        CHECK(!verify(0, a, 5100));
    CHECK_EQ(__atomic_load_n(&origin.served, __ATOMIC_ACQUIRE), requests);
    policies.cancel(0);
    CHECK(verify(1, b, 5100));
    policies.maintain(0, 0);  // Failed clock invalidates its cache, not another shard.
    CHECK(!verify(0, b, 5100));
    CHECK(verify(1, b, 5100));
}

TEST(https_fetch, remote_jwks_rotation_failure_expiry_empty_set_and_shard_isolation) {
    remote_rotation<test::Rs256Fixture, Rs256Policies>(_tc);
}

TEST(https_fetch, es256_remote_jwks_rotation_failure_expiry_empty_set_and_shard_isolation) {
    remote_rotation<test::Es256Fixture, Es256Policies>(_tc);
}

template <typename Fixture, typename Policy, typename Keys>
static void remote_key_import(test::TestCase* _tc) {
    Fixture fixture;
    REQUIRE(fixture.init());
    Policy policy;
    REQUIRE(policy.load(fixture.policy));
    const Str bad[] = {
        lit_str("null"),
        lit_str("{}"),
        lit_str(R"({"keys":{}})"),
        lit_str(R"({"keys":[{}]})"),
        lit_str(R"({"keys":[{"kid":"current","kty":"EC"}]})"),
        lit_str(R"({"keys":[{"kid":"same"},{"kid":"s\u0061me"}]})"),
        lit_str(R"({"keys":[{"kid":"current","kid":"other"}]})"),
    };
    for (Str value : bad) {
        Keys keys;
        CHECK_EQ(policy.prepare_refresh(value, keys), Policy::Refresh::Invalid);
        CHECK(!keys.valid());
    }
    Keys keys;
    CHECK_EQ(policy.prepare_refresh(lit_str(R"({"keys":[]})"), keys), Policy::Refresh::Empty);
    CHECK_EQ(policy.prepare_refresh(lit_str(R"({"keys":[{"kid":"unapproved","kty":"EC"}]})"), keys),
             Policy::Refresh::Empty);
    json::Document document;
    REQUIRE_EQ(policy.prepare_refresh(fixture_jwks(fixture, document), keys),
               Policy::Refresh::Ready);
    CHECK_EQ(keys.size(), 1u);
    CHECK(keys.kid_at(0).eq(lit_str("current")));
    CHECK(keys.kid_at(1).ptr == nullptr);
}

TEST(https_fetch, remote_key_import_checks_complete_set_and_never_expands_approved_ids) {
    remote_key_import<test::Rs256Fixture, Rs256Policy, Rs256KeySet>(_tc);
}

TEST(https_fetch, es256_remote_key_import_checks_complete_set_and_never_expands_approved_ids) {
    remote_key_import<test::Es256Fixture, Es256Policy, Es256KeySet>(_tc);
}

static Str replace_once(Str input, Str from, Str to, char* output, u32 capacity) {
    if (!from.len.value() || input.len.value() < from.len.value()) return {};
    u32 position = 0;
    bool found = false;
    for (::safecpp::range_int<0> i;
         test::checked_test_sum<i64>(i.value(), from.len.value()) <= input.len.value();
         ++i) {
        bool match = true;
        for (::safecpp::range_int<0> j; j < from.len.value(); ++j) {
            if (input.ptr[test::checked_test_sum(i.value(), j.value())] != from.ptr[j.index()]) {
                match = false;
                break;
            }
        }
        if (match) {
            position = i.value();
            found = true;
            break;
        }
    }
    if (!found) return {};
    const auto size = test::checked_test_sum(
        ::rut::test::checked_test_difference<long>(input.len.value(), from.len.value()),
        to.len.value());
    if (size > capacity) return {};
    __builtin_memcpy(output, input.ptr, position);
    __builtin_memcpy(output + position, to.ptr, to.len.value());
    __builtin_memcpy(output + position + to.len.value(),
                     input.ptr + position + from.len.value(),
                     test::checked_test_difference<size_t>(
                         ::rut::test::checked_test_difference<long>(input.len.value(), position),
                         from.len.value()));
    return {output, size};
}

template <typename Fixture, typename Policy, typename Policies>
static void remote_new_kid_admission(test::TestCase* _tc) {
    Fixture rotated;
    REQUIRE(rotated.init());
    json::Document document;
    char renamed[4096], mixed[4096], response[8192], configuration[8192];
    char malformed[8192], empty[8192];
    const Str jwks = fixture_jwks(rotated, document);
    REQUIRE(jwks.len.value());
    const Str renamed_jwks = replace_once(jwks,
                                          lit_str(R"("kid":"current")"),
                                          lit_str(R"("kid":"rotated")"),
                                          renamed,
                                          sizeof(renamed));
    REQUIRE(renamed_jwks.len.value());
    // A provider set may carry another algorithm for unrelated consumers. It
    // must neither enter this policy nor fail an otherwise valid refresh.
    const Str mixed_jwks =
        replace_once(renamed_jwks,
                     lit_str("]}"),
                     lit_str(R"(,{"kid":"unrelated","kty":"oct","alg":"HS256","k":"AA"}]})"),
                     mixed,
                     sizeof(mixed));
    REQUIRE(mixed_jwks.len.value());
    const Str body = json_response(mixed_jwks, response, sizeof(response));
    REQUIRE(body.len.value());
    TlsOrigin origin;
    origin.count = 3;
    origin.responses[0] = body;
    origin.responses[1] = json_response(lit_str("{bad"), malformed, sizeof(malformed));
    origin.responses[2] = json_response(lit_str(R"({"keys":[]})"), empty, sizeof(empty));
    REQUIRE(origin.responses[1].len.value() && origin.responses[2].len.value());
    REQUIRE(origin.init());
    const int size =
        snprintf(configuration,
                 sizeof(configuration),
                 R"({"issuer":"issuer","audience":"gateway","kids":[],"jwks":{"keys":[]},)"
                 R"("remoteJwks":{"address":"127.0.0.1","port":%u,"serverName":"localhost",)"
                 R"("ca":"%s","path":"/keys","refreshSeconds":1,"maxAgeSeconds":2,)"
                 R"("timeoutSeconds":5,"admitNewKids":true}})",
                 origin.port,
                 RUT_TESTDATA_DIR "/localhost_cert.pem");
    REQUIRE(size > 0 && static_cast<u32>(size) < sizeof(configuration));
    const Str policy_bytes{configuration, static_cast<u32>(size)};
    Policy policy;
    REQUIRE(policy.load(policy_bytes));
    CHECK(!policy.keys().valid());
    Policies policies;
    REQUIRE(policies.load(&policy_bytes, 1));
    REQUIRE(policies.activate(0));
    char token_bytes[4096], payload[8192], admitted_header[128];
    const Str admitted_header_bytes = replace_once(Fixture::header,
                                                   lit_str(R"("kid":"current")"),
                                                   lit_str(R"("kid":"rotated")"),
                                                   admitted_header,
                                                   sizeof(admitted_header));
    REQUIRE(admitted_header_bytes.len.value());
    const Str admitted = rotated.sign(admitted_header_bytes, Fixture::claims, token_bytes);
    REQUIRE(admitted.len.value());
    char stale_bytes[4096];
    const Str stale = rotated.sign(Fixture::header, Fixture::claims, stale_bytes);
    REQUIRE(stale.len.value());
    i64 length = 9;
    CHECK(!policies.verify(
        0, policy_bytes, document, admitted, 100, payload, sizeof(payload), &length, 100));
    CHECK_EQ(length, 0u);
    const auto refresh = [&](u64 now, u32 expected) {
        u32 completed = 0;
        for ([[maybe_unused]] const auto i :
             ::safecpp::checked_index_range<3000>::constant<3000>()) {
            policies.maintain(0, now);
            if (__atomic_load_n(&origin.served, __ATOMIC_ACQUIRE) >= expected) {
                test::add_test_count(completed);
                if (completed == 100) return true;
            }
            usleep(1000);
        }
        return false;
    };
    REQUIRE(refresh(100, 1));
    CHECK(policies.verify(
        0, policy_bytes, document, admitted, 100, payload, sizeof(payload), &length, 100));
    CHECK(!policies.verify(
        0, policy_bytes, document, stale, 100, payload, sizeof(payload), &length, 100));
    // A malformed refresh keeps the admitted bank only within its original age.
    REQUIRE(refresh(1100, 2));
    CHECK(policies.verify(
        0, policy_bytes, document, admitted, 1100, payload, sizeof(payload), &length, 1100));
    CHECK(!policies.verify(
        0, policy_bytes, document, admitted, 2100, payload, sizeof(payload), &length, 2100));
    // An authoritative empty set removes the admitted keys immediately.
    REQUIRE(refresh(2100, 3));
    CHECK(!policies.verify(
        0, policy_bytes, document, admitted, 2100, payload, sizeof(payload), &length, 2100));
    policies.cancel(0);
}

TEST(https_fetch, remote_new_kid_admission_installs_only_authenticated_matching_keys) {
    remote_new_kid_admission<test::Rs256Fixture, Rs256Policy, Rs256Policies>(_tc);
}

TEST(https_fetch, es256_remote_new_kid_admission_installs_only_authenticated_matching_keys) {
    remote_new_kid_admission<test::Es256Fixture, Es256Policy, Es256Policies>(_tc);
}

template <typename Policy>
static void remote_admission_configuration(test::TestCase* _tc) {
    const char* configurations[] = {
        R"({"issuer":"issuer","audience":"gateway","kids":[],"jwks":{"keys":[]},)"
        R"("remoteJwks":{"address":"127.0.0.1","port":443,"serverName":"localhost",)"
        R"("ca":"ca.pem","path":"/keys","refreshSeconds":1,"maxAgeSeconds":2,)"
        R"("timeoutSeconds":5}})",
        R"({"issuer":"issuer","audience":"gateway","kids":[],"jwks":{"keys":[]},)"
        R"("remoteJwks":{"address":"127.0.0.1","port":443,"serverName":"localhost",)"
        R"("ca":"ca.pem","path":"/keys","refreshSeconds":1,"maxAgeSeconds":2,)"
        R"("timeoutSeconds":5,"admitNewKids":true}})",
        R"({"issuer":"issuer","audience":"gateway","kids":[],"jwks":{"keys":[]},)"
        R"("remoteJwks":{"address":"127.0.0.1","port":443,"serverName":"localhost",)"
        R"("ca":"ca.pem","path":"/keys","refreshSeconds":1,"maxAgeSeconds":2,)"
        R"("timeoutSeconds":5,"admitNewKids":1}})",
        R"({"issuer":"issuer","audience":"gateway","kids":[],"jwks":{"keys":[]},)"
        R"("remoteJwks":{"address":"127.0.0.1","port":443,"serverName":"localhost",)"
        R"("ca":"ca.pem","path":"/keys","refreshSeconds":1,"maxAgeSeconds":2,)"
        R"("timeoutSeconds":5,"admitNewKids":false}})",
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
         i < sizeof(configurations) / sizeof(configurations[0]);
         ++i) {
        Policy policy;
        const char* value = configurations[i.index()];
        CHECK_EQ(policy.load({value, ::rut::test::checked_test_integer<unsigned>(strlen(value))}),
                 i.to<unsigned>() == 1);
    }
}

TEST(https_fetch, remote_new_kid_admission_requires_explicit_boolean_opt_in) {
    remote_admission_configuration<Rs256Policy>(_tc);
}

TEST(https_fetch, es256_remote_new_kid_admission_requires_explicit_boolean_opt_in) {
    remote_admission_configuration<Es256Policy>(_tc);
}

TEST(https_fetch, es256_refresh_rejects_invalid_selected_key_material) {
    test::Es256Fixture fixture;
    REQUIRE(fixture.init());
    Es256Policy policy;
    REQUIRE(policy.load(fixture.policy));
    json::Document document;
    const Str jwks = fixture_jwks(fixture, document);
    REQUIRE(jwks.len.value());
    const char* fields[] = {R"("alg":"ES384")",
                            R"("crv":"P-384")",
                            R"("d":"AA")",
                            R"("x":"AA")",
                            R"("key_ops":["sign"])"};
    // Duplicate members are rejected too, even if the original valid member
    // would otherwise make the selected key appear usable.
    for (const char* field : fields) {
        char bytes[4096];
        const int size = snprintf(
            bytes,
            sizeof(bytes),
            "%.*s,%s}]}",
            test::format_precision(::rut::test::checked_test_difference<long>(jwks.len.value(), 3)),
            jwks.ptr,
            field);
        REQUIRE(size > 0 && static_cast<u32>(size) < sizeof(bytes));
        Es256KeySet keys;
        CHECK_EQ(policy.prepare_refresh({bytes, static_cast<u32>(size)}, keys),
                 Es256Policy::Refresh::Invalid);
        CHECK(!keys.valid());
    }
}

TEST(https_fetch, es256_separate_import_clears_failed_policy_extensions) {
    test::Es256Fixture fixture;
    REQUIRE(fixture.init());
    Es256Policy policy;
    CHECK(!policy.load(lit_str(
        R"({"issuer":"issuer","audience":"gateway","revokedJtis":[],"issuedAfter":50,"remoteJwks":{"address":"127.0.0.1","port":443,"serverName":"localhost","ca":"ca.pem","path":"/keys","refreshSeconds":1,"maxAgeSeconds":2,"timeoutSeconds":1},"kids":["current"],"jwks":{"keys":[]}})")));
    CHECK(policy.remote().enabled());
    json::Document document;
    const Str approved[] = {lit_str("current")};
    REQUIRE(policy.load_jwks(
        fixture_jwks(fixture, document), lit_str("issuer"), lit_str("gateway"), approved, 1));
    CHECK(!policy.remote().enabled());
    REQUIRE(document.parse(test::Es256Fixture::claims));
    CHECK(policy.permits(document));
}

template <typename Fixture, typename Policy>
static void remote_configuration(test::TestCase* _tc) {
    Fixture fixture;
    REQUIRE(fixture.init());
    const char* options[] = {
        R"({})",
        R"({"address":"127.0.0.1","port":443,"serverName":"localhost","ca":"ca.pem","path":"/keys","refreshSeconds":1,"maxAgeSeconds":2,"timeoutSeconds":5})",
        R"({"address":"127.0.0.1","port":0,"serverName":"localhost","ca":"ca.pem","path":"/keys","refreshSeconds":1,"maxAgeSeconds":2,"timeoutSeconds":5})",
        R"({"address":"localhost","port":443,"serverName":"localhost","ca":"ca.pem","path":"/keys","refreshSeconds":1,"maxAgeSeconds":2,"timeoutSeconds":5})",
        R"({"address":"127.0.0.1","port":443,"serverName":"localhost","ca":"ca.pem","path":"/keys\r\nX: injected","refreshSeconds":1,"maxAgeSeconds":2,"timeoutSeconds":5})",
        R"({"address":"127.0.0.1","port":443,"serverName":"localhost","ca":"ca.pem","path":"/keys\u0000tail","refreshSeconds":1,"maxAgeSeconds":2,"timeoutSeconds":5})",
        R"({"address":"127.0.0.1","port":443,"serverName":"localhost","ca":"ca.pem","path":"/keys","refreshSeconds":2,"maxAgeSeconds":2,"timeoutSeconds":5})",
        R"({"address":"127.0.0.1","port":443,"serverName":"localhost","ca":"ca.pem","path":"/keys","refreshSeconds":1,"maxAgeSeconds":2,"timeoutSeconds":61})",
        R"({"address":"127.0.0.1","port":443,"serverName":"localhost","ca":"ca.pem","path":"/keys","refreshSeconds":1,"maxAgeSeconds":2,"timeoutSeconds":5,"url":"http://evil"})",
        R"({"address":"127.0.0.1","port":443,"serverName":"localhost","ca":"ca.pem","path":"/keys","refreshSeconds":1,"refreshSeconds":2,"maxAgeSeconds":3,"timeoutSeconds":5})",
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(options) / sizeof(options[0]);
         ++i) {
        char bytes[8192];
        const int length = snprintf(bytes,
                                    sizeof(bytes),
                                    "%.*s,\"remoteJwks\":%s}",
                                    test::format_precision(::rut::test::checked_test_difference(
                                        fixture.policy.len.value(), 1)),
                                    fixture.policy.ptr,
                                    options[i.index()]);
        REQUIRE(length > 0 && static_cast<u32>(length) < sizeof(bytes));
        Policy policy;
        CHECK_EQ(policy.load({bytes, ::rut::test::checked_test_integer<unsigned>(length)}),
                 i.to<unsigned>() == 1);
    }
}

TEST(https_fetch, remote_endpoint_configuration_rejects_unbounded_or_ambiguous_inputs) {
    remote_configuration<test::Rs256Fixture, Rs256Policy>(_tc);
}

TEST(https_fetch, es256_remote_endpoint_configuration_rejects_unbounded_or_ambiguous_inputs) {
    remote_configuration<test::Es256Fixture, Es256Policy>(_tc);
}

template <typename Fixture, typename Policies>
static void failed_remote_activation(test::TestCase* _tc) {
    Fixture fixture;
    REQUIRE(fixture.init());
    char bytes[8192];
    const int size = snprintf(
        bytes,
        sizeof(bytes),
        "%.*s,\"remoteJwks\":{\"address\":\"127.0.0.1\",\"port\":443,\"serverName\":\"localhost\","
        "\"ca\":\"/missing/rut-test-ca.pem\",\"path\":\"/"
        "keys\",\"refreshSeconds\":1,\"maxAgeSeconds\":2,\"timeoutSeconds\":5}}",
        test::format_precision(::rut::test::checked_test_difference(fixture.policy.len.value(), 1)),
        fixture.policy.ptr);
    REQUIRE(size > 0 && static_cast<u32>(size) < sizeof(bytes));
    const Str policy{bytes, static_cast<u32>(size)};
    Policies policies;
    REQUIRE(policies.load(&policy, 1));
    CHECK(!policies.activate(0));
    CHECK(!policies.activate(0));
    char token_bytes[4096], payload[8192];
    const Str token = fixture.sign(Fixture::header, Fixture::claims, token_bytes);
    json::Document document;
    i64 length = 99;
    CHECK(
        !policies.verify(0, policy, document, token, 100, payload, sizeof(payload), &length, 100));
    CHECK_EQ(length, 0u);
    CHECK(!document.valid);
    policies.maintain(0, 100);
    policies.cancel(0);
    CHECK(
        !policies.verify(0, policy, document, token, 100, payload, sizeof(payload), &length, 100));
}

TEST(https_fetch, failed_tls_activation_cannot_serve_bootstrap_or_initialize_on_verification) {
    failed_remote_activation<test::Rs256Fixture, Rs256Policies>(_tc);
}

TEST(https_fetch,
     es256_failed_tls_activation_cannot_serve_bootstrap_or_initialize_on_verification) {
    failed_remote_activation<test::Es256Fixture, Es256Policies>(_tc);
}

template <typename Fixture, typename Policies>
static void failed_dns_tls_activation(test::TestCase* _tc) {
    Fixture fixture;
    REQUIRE(fixture.init());
    char bytes[8192];
    const int size = snprintf(
        bytes,
        sizeof(bytes),
        "%.*s,\"remoteJwks\":{\"address\":\"127.0.0.1\",\"port\":443,"
        "\"serverName\":\"localhost\",\"ca\":\"ca.pem\",\"path\":\"/keys\","
        "\"refreshSeconds\":1,\"maxAgeSeconds\":2,\"timeoutSeconds\":5,"
        "\"dnsTransport\":\"tls\",\"dnsAddress\":\"127.0.0.1\","
        "\"allowedAddresses\":[\"127.0.0.1\"],\"dnsTlsPort\":853,"
        "\"dnsTlsServerName\":\"localhost\",\"dnsTlsCa\":\"/missing/rut-test-ca.pem\"}}",
        test::format_precision(::rut::test::checked_test_difference(fixture.policy.len.value(), 1)),
        fixture.policy.ptr);
    REQUIRE(size > 0 && static_cast<u32>(size) < sizeof(bytes));
    const Str policy{bytes, static_cast<u32>(size)};
    Policies policies;
    REQUIRE(policies.load(&policy, 1));
    CHECK(!policies.activate(0));
    CHECK(!policies.activate(0));
}

TEST(https_fetch, failed_dns_tls_trust_context_prevents_activation) {
    failed_dns_tls_activation<test::Rs256Fixture, Rs256Policies>(_tc);
}

TEST(https_fetch, es256_failed_dns_tls_trust_context_prevents_activation) {
    failed_dns_tls_activation<test::Es256Fixture, Es256Policies>(_tc);
}

TEST(https_fetch, only_authenticated_tls_eof_completes_a_close_delimited_body) {
    const bool clean[] = {true, false};
    for (bool close_notify : clean) {
        TlsOrigin origin;
        origin.responses[0] = lit_str(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: "
            "close\r\n\r\n{\"keys\":[]}");
        origin.count = 1;
        origin.clean_close = close_notify;
        REQUIRE(origin.init());
        HttpsFetch fetch;
        REQUIRE(fetch.init(origin.endpoint()));
        REQUIRE(fetch.start(jwt_monotonic_ms(), 3000));
        for (::safecpp::range_int<0, 3001> i; i < 3000 && fetch.state() == HttpsFetch::State::Busy;
             ++i) {
            fetch.advance(jwt_monotonic_ms());
            usleep(1000);
        }
        CHECK_EQ(fetch.state(), close_notify ? HttpsFetch::State::Done : HttpsFetch::State::Failed);
        if (close_notify)
            CHECK(fetch.body().eq(lit_str("{\"keys\":[]}")));
        else
            CHECK(fetch.body().ptr == nullptr);
    }
}

TEST(https_fetch, authorization_profile_is_bounded_and_does_not_relax_jwks) {
    const char* valid[] = {
        "HTTP/1.1 200 OK\r\nX-Consumer-ID: alice\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    };
    for (const auto* response : valid) {
        BoundedJsonResponse auth, jwks;
        auth.reset(true);
        jwks.reset();
        CHECK_EQ(auth.append(text(response)), BoundedJsonResponse::Result::Complete);
        CHECK_EQ(jwks.append(text(response)), BoundedJsonResponse::Result::Error);
    }
    const char* invalid[] = {
        "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 8193\r\n\r\n",
        "HTTP/1.1 200 OK\r\nConnection: X-Consumer-ID\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n",
    };
    for (const auto* response : invalid) {
        BoundedJsonResponse auth;
        auth.reset(true);
        CHECK_EQ(auth.append(text(response)), BoundedJsonResponse::Result::Error);
    }
    BoundedJsonResponse duplicate;
    duplicate.reset(true);
    REQUIRE_EQ(duplicate.append(lit_str("HTTP/1.1 200 OK\r\nX-Consumer-ID: a\r\nx-consumer-id: "
                                        "b\r\nContent-Length: 0\r\n\r\n")),
               BoundedJsonResponse::Result::Complete);
    CHECK_EQ(duplicate.unique_header(lit_str("X-Consumer-ID")).len.value(), 0u);
}

TEST(https_fetch, forward_auth_policy_rejects_unsafe_identity_and_endpoint) {
    char bytes[2048];
    const char* identities[] = {"X-Consumer-ID",
                                "Authorization",
                                "Host",
                                "Connection",
                                "X-Original-URI",
                                "X-Original-Method",
                                "X-Bad Header",
                                "X-"};
    for (const char* identity : identities) {
        const int length =
            snprintf(bytes,
                     sizeof(bytes),
                     "{\"address\":\"127.0.0.1\",\"serverName\":\"localhost\",\"caFile\":\"/"
                     "ca.pem\",\"path\":\"/auth\",\"identityHeader\":\"%s\"}",
                     identity);
        CHECK_EQ(forward_auth_policy_valid(
                     lit_str("Authorization"), {bytes, static_cast<u32>(length)}, 5000),
                 __builtin_strcmp(identity, "X-Consumer-ID") == 0);
    }
    const Str policy = lit_str(
        R"json({"address":"127.0.0.1","serverName":"localhost","caFile":"/ca.pem","path":"/auth","identityHeader":"X-Consumer-ID"})json");
    CHECK(forward_auth_policy_valid(lit_str("Authorization"), policy, 5000));
    CHECK(!forward_auth_policy_valid(lit_str("Authorization"), policy, 0));
    CHECK(!forward_auth_policy_valid(lit_str("Authorization"), policy, 60001));
    CHECK(!forward_auth_policy_valid(lit_str("x-consumer-id"), policy, 5000));
    ForwardAuthPolicy config;
    CHECK(!config.load(lit_str(
        R"json({"address":"127.0.0.1","address":"127.0.0.2","serverName":"localhost","caFile":"/ca.pem","path":"/auth","identityHeader":"X-Consumer-ID"})json")));
    CHECK(!config.load(lit_str(
        R"json({"address":"127.0.0.1","serverName":"localhost","caFile":"/ca.pem","path":"/auth\u0000ignored","identityHeader":"X-Consumer-ID"})json")));
}

TEST(https_fetch, forward_auth_worker_bounds_deadline_cancellation_and_generation) {
    TlsOrigin origin;
    origin.responses[0] =
        lit_str("HTTP/1.1 200 OK\r\nX-Consumer-ID: alice\r\nContent-Length: 0\r\n\r\n");
    origin.count = 1;
    REQUIRE(origin.init());
    ForwardAuthPolicy policy;
    policy.endpoint = origin.endpoint();
    __builtin_memcpy(policy.identity_header, "X-Consumer-ID", 14);
    ForwardAuthWorker worker;
    REQUIRE(worker.start().has_value());
    const auto now = jwt_monotonic_ms();
    for (::safecpp::range_int<0, __int128_t{ForwardAuthWorker::kCapacity} + 1> i;
         i < ForwardAuthWorker::kCapacity;
         ++i) {
        auto reply = worker.authorize(test::checked_test_sum(i.to<unsigned>(), 1),
                                      1,
                                      lit_str("Authorization"),
                                      policy,
                                      lit_str("Bearer secret"),
                                      lit_str("GET"),
                                      lit_str("/resource"),
                                      now,
                                      3000);
        CHECK_EQ(reply.status, static_cast<i32>(0x80000000u));
    }
    CHECK_EQ(worker
                 .authorize(100,
                            1,
                            lit_str("Authorization"),
                            policy,
                            lit_str("x"),
                            lit_str("GET"),
                            lit_str("/"),
                            now,
                            3000)
                 .status,
             -1);
    // Expiry wins over a queued/running/completed authorization decision.
    CHECK_EQ(worker
                 .authorize(
                     1, 1, {}, policy, {}, {}, {}, test::checked_test_sum<size_t>(now, 3000), 60000)
                 .status,
             -2);
    for (::safecpp::range_int<2, __int128_t{ForwardAuthWorker::kCapacity} + 2> i;
         i <= ForwardAuthWorker::kCapacity;
         ++i)
        worker.cancel(i.to<unsigned>());
    ForwardAuthReply reply;
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<3000>::constant<3000>()) {
        reply = worker.authorize(1,
                                 2,
                                 lit_str("Authorization"),
                                 policy,
                                 lit_str("Bearer fresh"),
                                 lit_str("GET"),
                                 lit_str("/new"),
                                 jwt_monotonic_ms(),
                                 3000);
        if (reply.status == 1) break;
        CHECK(reply.status == -1 || reply.status == static_cast<i32>(0x80000000u));
        usleep(1000);
    }
    CHECK_EQ(reply.status, 1);
    CHECK((Str{reply.identity, reply.identity_length}.eq(lit_str("alice"))));
    worker.stop();
    CHECK_EQ(worker.authorize(1, 3, {}, policy, {}, {}, {}, jwt_monotonic_ms(), 3000).status, -1);
    REQUIRE(worker.start().has_value());
    worker.cancel(1);
    worker.stop();
}

TEST(https_fetch, forward_auth_worker_crosses_signed_time_range_without_overflow) {
    TlsOrigin origin;
    origin.count = 0;
    REQUIRE(origin.init());
    ForwardAuthPolicy policy;
    policy.endpoint = origin.endpoint();
    __builtin_memcpy(policy.identity_header, "X-Consumer-ID", 14);
    ForwardAuthWorker worker;
    REQUIRE(worker.start().has_value());
    constexpr u64 kStart = static_cast<u64>(INT64_MAX);
    const auto initial = worker.authorize(1,
                                          6,
                                          lit_str("Authorization"),
                                          policy,
                                          lit_str("Bearer fixture"),
                                          lit_str("GET"),
                                          lit_str("/"),
                                          kStart,
                                          1);
    CHECK_EQ(initial.status, static_cast<i32>(0x80000000u));
    CHECK_EQ(initial.retry_ms, 1u);
    const auto expired = worker.authorize(1, 6, {}, policy, {}, {}, {}, kStart + 1, 1);
    CHECK_EQ(expired.status, -2);
    worker.stop();
}

TEST(https_fetch, callout_request_rejects_transport_injection_and_preserves_body) {
    HttpsEndpoint endpoint;
    REQUIRE(http_call_policy(
        lit_str(
            R"({"address":"127.0.0.1","serverName":"localhost","caFile":"/ca.pem","path":"/check?x=1"})"),
        endpoint));
    char wire[6144];
    u32 length = 0;
    REQUIRE(http_call_request(
        endpoint,
        lit_str(
            R"({"method":"POST","headers":{"Authorization":"Bearer secret","Content-Type":"application/json"},"body":"{\"user\":\"alice\"}"})"),
        wire,
        sizeof(wire),
        length));
    wire[length] = 0;
    CHECK(strstr(wire, "POST /check?x=1 HTTP/1.1\r\n") != nullptr);
    CHECK(strstr(wire, "\r\nHost: localhost\r\n") != nullptr);
    CHECK(strstr(wire, "Content-Length: 16\r\n") != nullptr);
    CHECK(strstr(wire, "\r\n\r\n{\"user\":\"alice\"}") != nullptr);
    const Str bad[] = {lit_str(R"({"method":"CONNECT"})"),
                       lit_str(R"({"method":"GET","url":"http://attacker"})"),
                       lit_str(R"({"method":"GET","headers":{"Host":"attacker"}})"),
                       lit_str(R"({"method":"GET","headers":{"Content-Length":"99"}})"),
                       lit_str(R"({"method":"GET","headers":{"X-A":"one","x-a":"two"}})"),
                       lit_str(R"({"method":"GET","headers":{"X-A":"one\r\nInjected: yes"}})"),
                       lit_str(R"({"method":"GET","method":"POST"})")};
    for (auto input : bad) CHECK(!http_call_request(endpoint, input, wire, sizeof(wire), length));
    CHECK(!http_call_policy(
        lit_str(
            R"({"address":"example.com","serverName":"localhost","caFile":"/ca.pem","path":"/"})"),
        endpoint));
}

TEST(https_fetch, callout_profile_admits_http_errors_but_not_ambiguous_or_partial_messages) {
    BoundedJsonResponse response;
    response.reset_callout();
    CHECK(response.append(lit_str(
              "HTTP/1.1 403 Forbidden\r\nContent-Length: 3\r\nX-A: one\r\nX-A: two\r\n\r\nno!")) ==
          BoundedJsonResponse::Result::Complete);
    CHECK_EQ(response.status(), 403u);
    CHECK(response.body().eq(lit_str("no!")));
    ParsedResponse headers{};
    REQUIRE(response.headers(headers));
    CHECK_EQ(headers.header_count, 3u);
    response.reset_callout();
    CHECK(response.append(lit_str(
              "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n")) ==
          BoundedJsonResponse::Result::Complete);
    CHECK(response.body().eq(lit_str("ok")));
    const Str bad[] = {
        lit_str("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"),
        lit_str("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\nx"),
        lit_str("HTTP/1.1 101 Switching Protocols\r\nContent-Length: 0\r\n\r\n"),
        lit_str("HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\nx")};
    for (auto message : bad) {
        response.reset_callout();
        CHECK(response.append(message) == BoundedJsonResponse::Result::Error);
    }
    response.reset_callout();
    CHECK(response.append(lit_str("HTTP/1.1 204 No Content\r\n\r\n")) ==
          BoundedJsonResponse::Result::Complete);
    response.reset_callout();
    CHECK(response.append(lit_str("HTTP/1.1 304 Not Modified\r\nContent-Length: 100000\r\n\r\n")) ==
          BoundedJsonResponse::Result::Complete);
    CHECK(response.body().empty());
    response.reset_callout();
    CHECK(
        response.append(lit_str("HTTP/1.1 304 Not Modified\r\nContent-Length: 100000\r\n\r\nx")) ==
        BoundedJsonResponse::Result::Error);
    response.reset_callout();
    CHECK(response.append(lit_str("HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")) ==
          BoundedJsonResponse::Result::Error);
    response.reset_callout();
    CHECK(response.append(lit_str("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nx")) ==
          BoundedJsonResponse::Result::More);
    CHECK(response.finish() == BoundedJsonResponse::Result::Error);
    // Existing authorization and JWKS profiles retain their narrower domains.
    response.reset(true);
    CHECK(response.append(lit_str("HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n")) ==
          BoundedJsonResponse::Result::Error);
}

TEST(https_fetch, callout_304_accepts_content_length_exceeding_u32_without_body) {
    BoundedJsonResponse response;
    response.reset_callout();
    CHECK(response.append(
              lit_str("HTTP/1.1 304 Not Modified\r\nContent-Length: 4294967296\r\n\r\n")) ==
          BoundedJsonResponse::Result::Complete);
    CHECK_EQ(response.status(), 304u);
    CHECK(response.body().empty());
    response.reset_callout();
    CHECK(response.append(
              lit_str("HTTP/1.1 304 Not Modified\r\nContent-Length: 4294967296\r\n\r\nx")) ==
          BoundedJsonResponse::Result::Error);
    // Non-304 bodyless callout responses still reject non-zero Content-Length.
    response.reset_callout();
    CHECK(
        response.append(lit_str("HTTP/1.1 204 No Content\r\nContent-Length: 4294967296\r\n\r\n")) ==
        BoundedJsonResponse::Result::Error);
}

TEST(https_fetch, callout_worker_deadline_capacity_cancellation_and_owned_results) {
    TlsOrigin origin;
    origin.responses[0] = lit_str(
        "HTTP/1.1 403 Forbidden\r\nX-User: alice\r\nX-Role: reader\r\nX-Role: "
        "writer\r\nContent-Length: 2\r\n\r\n{}");
    origin.count = 1;
    REQUIRE(origin.init());
    HttpCallWorker worker;
    REQUIRE(worker.start().has_value());
    const auto endpoint = origin.endpoint();
    const auto request = lit_str(R"({"method":"GET"})");
    const auto now = jwt_monotonic_ms();
    using ConnectionId = HttpCallWorker::ConnectionId;
    using TimeoutMs = HttpCallWorker::TimeoutMs;
    constexpr auto kFirst = ConnectionId::constant<1>();
    constexpr auto kTimeout = TimeoutMs::constant<3000>();
    for (::safecpp::range_int<1, __int128_t{HttpCallWorker::kCapacity} + 2> i;
         i <= HttpCallWorker::kCapacity;
         ++i) {
        ConnectionId connection_id;
        REQUIRE(connection_id.try_set(i.to<unsigned>()));
        CHECK_EQ(worker.call(connection_id, 1, endpoint, request, now, kTimeout).status,
                 static_cast<i32>(0x80000000u));
    }
    CHECK_EQ(worker.call(ConnectionId::constant<100>(), 1, endpoint, request, now, kTimeout).status,
             -3);
    CHECK_EQ(worker
                 .call(kFirst,
                       1,
                       endpoint,
                       {},
                       test::checked_test_sum<size_t>(now, 3000),
                       TimeoutMs::constant<HttpCallWorker::kMaxTimeoutMs>())
                 .status,
             -2);
    for (::safecpp::range_int<2, __int128_t{HttpCallWorker::kCapacity} + 2> i;
         i <= HttpCallWorker::kCapacity;
         ++i) {
        ConnectionId connection_id;
        REQUIRE(connection_id.try_set(i.to<unsigned>()));
        worker.cancel(connection_id);
    }
    HttpCallReply reply;
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<3000>::constant<3000>()) {
        reply = worker.call(kFirst, 2, endpoint, request, jwt_monotonic_ms(), kTimeout);
        if (reply.status == 0) break;
        CHECK(reply.status == -3 || reply.status == static_cast<i32>(0x80000000u));
        usleep(1000);
    }
    CHECK_EQ(reply.status, 0);
    reply.document[reply.length] = 0;
    CHECK(strstr(reply.document, "\"status\":403") != nullptr);
    CHECK(strstr(reply.document, "\"x-role\":[\"reader\",\"writer\"]") != nullptr);
    worker.stop();
    CHECK_EQ(worker.call(kFirst, 3, endpoint, request, jwt_monotonic_ms(), kTimeout).status, -1);
    REQUIRE(worker.start().has_value());
    worker.stop();
}

TEST(https_fetch, callout_worker_batch_reservation_is_atomic_and_epoch_bound) {
    TlsOrigin origin;
    origin.responses[0] =
        lit_str("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}");
    origin.count = 1;
    REQUIRE(origin.init());
    HttpCallWorker worker;
    REQUIRE(worker.start().has_value());
    using ConnectionId = HttpCallWorker::ConnectionId;
    constexpr auto kConnection = ConnectionId::constant<1>();
    auto first = worker.reserve_batch(kConnection, 11, 101);
    REQUIRE(first.valid());
    CHECK_EQ(first.count, 2);
    CHECK(!worker.cancel_batch_arm(first, 0));
    auto forged = first;
    forged.slots[0] = 255;
    CHECK(!worker.release_batch(forged));
    HttpCallReply forged_reply;
    CHECK(worker.inspect_batch_arm(forged, 0, forged_reply) == HttpCallWorker::BatchPoll::Invalid);
    CHECK(!worker.cancel_batch_arm(forged, 0));
    CHECK(!worker.retire_batch(forged));
    forged = first;
    forged.slots[1] = forged.slots[0];
    CHECK(!worker.release_batch(forged));
    auto second = worker.reserve_batch(kConnection, 11, 102);
    REQUIRE(second.valid());
    auto filled = worker.reserve_batch(kConnection, 11, 103);
    REQUIRE(filled.valid());
    auto full = worker.reserve_batch(kConnection, 11, 104);
    REQUIRE(full.valid());
    auto rejected = worker.reserve_batch(kConnection, 11, 105);
    CHECK(!rejected.valid());
    CHECK(worker.release_batch(second));
    CHECK(worker.release_batch(filled));
    CHECK(worker.release_batch(full));
    CHECK(worker.release_batch(first));
    auto third = worker.reserve_batch(kConnection, 11, 103);
    REQUIRE(third.valid());
    forged = third;
    forged.race_epoch = 104;
    CHECK(!worker.release_batch(forged));
    CHECK(worker.release_batch(third));
    auto invalid = worker.reserve_batch(kConnection, 12, 105);
    REQUIRE(invalid.valid());
    HttpsEndpoint endpoints[2]{};
    const Str requests[2] = {lit_str(R"({"method":"GET"})"), lit_str(R"({"method":"GET"})")};
    CHECK(!worker.publish_batch(invalid,
                                endpoints,
                                requests,
                                jwt_monotonic_ms(),
                                HttpCallWorker::TimeoutMs::constant<1000>()));
    auto after_invalid = worker.reserve_batch(kConnection, 12, 106);
    REQUIRE(after_invalid.valid());
    CHECK(worker.release_batch(after_invalid));
    const auto valid_endpoint = origin.endpoint();
    const Str request = lit_str(R"({"method":"GET"})");
    const auto occupied = worker.call(ConnectionId::constant<20>(),
                                      20,
                                      valid_endpoint,
                                      request,
                                      jwt_monotonic_ms(),
                                      HttpCallWorker::TimeoutMs::constant<3000>());
    CHECK_EQ(occupied.status, INT32_MIN);
    auto seven_a = worker.reserve_batch(ConnectionId::constant<21>(), 21, 201);
    auto seven_b = worker.reserve_batch(ConnectionId::constant<22>(), 22, 202);
    auto seven_c = worker.reserve_batch(ConnectionId::constant<23>(), 23, 203);
    REQUIRE(seven_a.valid() && seven_b.valid() && seven_c.valid());
    auto no_partial = worker.reserve_batch(ConnectionId::constant<24>(), 24, 204);
    CHECK(!no_partial.valid());
    const auto last = worker.call(ConnectionId::constant<25>(),
                                  25,
                                  valid_endpoint,
                                  request,
                                  jwt_monotonic_ms(),
                                  HttpCallWorker::TimeoutMs::constant<3000>());
    CHECK_EQ(last.status, INT32_MIN);
    worker.cancel(ConnectionId::constant<20>());
    worker.cancel(ConnectionId::constant<25>());
    CHECK(worker.release_batch(seven_a));
    CHECK(worker.release_batch(seven_b));
    CHECK(worker.release_batch(seven_c));
    worker.stop();
}

TEST(https_fetch, callout_worker_batch_publishes_and_consumes_both_arms) {
    TlsOrigin origin;
    origin.responses[0] =
        lit_str("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}");
    origin.count = 1;
    REQUIRE(origin.init());
    HttpCallWorker worker;
    REQUIRE(worker.start().has_value());
    using ConnectionId = HttpCallWorker::ConnectionId;
    using TimeoutMs = HttpCallWorker::TimeoutMs;
    const auto reservation = worker.reserve_batch(ConnectionId::constant<2>(), 21, 201);
    REQUIRE(reservation.valid());
    const auto endpoint = origin.endpoint();
    const HttpsEndpoint endpoints[2] = {endpoint, endpoint};
    const Str requests[2] = {lit_str(R"({"method":"GET"})"), lit_str(R"({"method":"GET"})")};
    REQUIRE(worker.publish_batch(
        reservation, endpoints, requests, jwt_monotonic_ms(), TimeoutMs::constant<3000>()));
    u8 winner = 0xff;
    HttpCallReply reply;
    auto race_state = HttpCallWorker::BatchPoll::Pending;
    for (::safecpp::range_int<0, 5001> attempt;
         attempt < 5000 && race_state == HttpCallWorker::BatchPoll::Pending;
         ++attempt) {
        race_state = worker.poll_race(reservation, jwt_monotonic_ms(), &winner, reply);
        if (race_state == HttpCallWorker::BatchPoll::Pending) usleep(1000);
    }
    CHECK(race_state == HttpCallWorker::BatchPoll::Ready);
    CHECK_EQ(reply.status, 0);
    [[maybe_unused]] const bool kCancelledLeftover = worker.cancel_batch(reservation);
    bool initial_retired = false;
    for (::safecpp::range_int<0, 5001> attempt; attempt < 5000 && !initial_retired; ++attempt) {
        initial_retired = worker.retire_batch(reservation);
        if (!initial_retired) usleep(1000);
    }
    CHECK(initial_retired);
    const auto cancelled = worker.reserve_batch(ConnectionId::constant<2>(), 21, 202);
    REQUIRE(cancelled.valid());
    REQUIRE(worker.publish_batch(
        cancelled, endpoints, requests, jwt_monotonic_ms(), TimeoutMs::constant<3000>()));
    CHECK(worker.cancel_batch_arm(cancelled, 0));
    HttpCallReply cancelled_observed;
    HttpCallWorker::BatchPoll cancelled_state = HttpCallWorker::BatchPoll::Cancelled;
    for (::safecpp::range_int<0, 5001> attempt;
         attempt < 5000 && cancelled_state != HttpCallWorker::BatchPoll::Invalid;
         ++attempt) {
        cancelled_state = worker.inspect_batch_arm(cancelled, 0, cancelled_observed);
        if (cancelled_state != HttpCallWorker::BatchPoll::Invalid) usleep(1000);
    }
    CHECK(cancelled_state == HttpCallWorker::BatchPoll::Invalid);
    u8 cancelled_winner = 0xff;
    HttpCallReply cancelled_reply;
    CHECK(worker.poll_race(cancelled, jwt_monotonic_ms(), &cancelled_winner, cancelled_reply) ==
          HttpCallWorker::BatchPoll::Cancelled);
    bool retired = false;
    for (::safecpp::range_int<0, 5001> attempt; attempt < 5000 && !retired; ++attempt) {
        retired = worker.retire_batch(cancelled);
        if (!retired) usleep(1000);
    }
    CHECK(retired);
    const auto scalar_now = __atomic_load_n(&origin.served, __ATOMIC_ACQUIRE);
    const auto scalar_first = worker.call(ConnectionId::constant<2>(),
                                          22,
                                          endpoint,
                                          requests[0],
                                          jwt_monotonic_ms(),
                                          TimeoutMs::constant<3000>());
    const auto scalar_repoll = worker.call(ConnectionId::constant<2>(),
                                           22,
                                           endpoint,
                                           requests[0],
                                           jwt_monotonic_ms(),
                                           TimeoutMs::constant<3000>());
    CHECK_EQ(scalar_first.status, INT32_MIN);
    CHECK(scalar_repoll.status == INT32_MIN || scalar_repoll.status == 0);
    HttpCallReply scalar_reply;
    scalar_reply = scalar_repoll;
    if (scalar_reply.status != 0) {
        for ([[maybe_unused]] const auto attempt :
             ::safecpp::checked_index_range<5000>::constant<5000>()) {
            scalar_reply = worker.call(ConnectionId::constant<2>(),
                                       22,
                                       endpoint,
                                       requests[0],
                                       jwt_monotonic_ms(),
                                       TimeoutMs::constant<3000>());
            if (scalar_reply.status == 0) break;
            usleep(1000);
        }
    }
    CHECK_EQ(scalar_reply.status, 0);
    CHECK_EQ(__atomic_load_n(&origin.served, __ATOMIC_ACQUIRE),
             test::checked_test_sum(scalar_now, 1));
    worker.stop();
}

TEST(https_fetch, callout_worker_batch_timeout_uses_original_start_deadline) {
    TlsOrigin origin;
    origin.responses[0] =
        lit_str("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}");
    origin.count = 1;
    REQUIRE(origin.init());
    HttpCallWorker worker;
    REQUIRE(worker.start().has_value());
    using ConnectionId = HttpCallWorker::ConnectionId;
    using TimeoutMs = HttpCallWorker::TimeoutMs;
    const auto reservation = worker.reserve_batch(ConnectionId::constant<3>(), 31, 301);
    REQUIRE(reservation.valid());
    const auto endpoint = origin.endpoint();
    const HttpsEndpoint endpoints[2] = {endpoint, endpoint};
    const Str requests[2] = {lit_str(R"({"method":"GET"})"), lit_str(R"({"method":"GET"})")};
    const u64 started = jwt_monotonic_ms();
    REQUIRE(
        worker.publish_batch(reservation, endpoints, requests, started, TimeoutMs::constant<1>()));
    HttpCallReply reply;
    u8 winner = 0xff;
    CHECK(
        worker.poll_race(reservation, test::checked_test_sum<size_t>(started, 1), &winner, reply) ==
        HttpCallWorker::BatchPoll::TimedOut);
    CHECK_EQ(reply.status, -2);
    bool retired = false;
    for (::safecpp::range_int<0, 5001> attempt; attempt < 5000 && !retired; ++attempt) {
        retired = worker.retire_batch(reservation);
        if (!retired) usleep(1000);
    }
    CHECK(retired);
    worker.stop();
}

TEST(https_fetch, callout_worker_batch_reaches_two_origins_before_reply) {
    TlsOrigin first;
    TlsOrigin second;
    const Str response =
        lit_str("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}");
    first.responses[0] = response;
    second.responses[0] = response;
    first.count = second.count = 1;
    i64 arrivals = 0;
    first.barrier_arrivals = &arrivals;
    second.barrier_arrivals = &arrivals;
    first.barrier_target = second.barrier_target = 2;
    REQUIRE(first.init());
    REQUIRE(second.init());
    HttpCallWorker worker;
    REQUIRE(worker.start().has_value());
    using ConnectionId = HttpCallWorker::ConnectionId;
    using TimeoutMs = HttpCallWorker::TimeoutMs;
    const auto reservation = worker.reserve_batch(ConnectionId::constant<5>(), 51, 501);
    REQUIRE(reservation.valid());
    const HttpsEndpoint endpoints[2] = {first.endpoint(), second.endpoint()};
    const Str requests[2] = {lit_str(R"({"method":"GET"})"), lit_str(R"({"method":"GET"})")};
    const u64 started = jwt_monotonic_ms();
    REQUIRE(worker.publish_batch(
        reservation, endpoints, requests, started, TimeoutMs::constant<3000>()));
    for (const auto arm : ::safecpp::checked_index_range<2>::constant<2>()) {
        HttpCallReply observed;
        HttpCallWorker::BatchPoll observed_state = HttpCallWorker::BatchPoll::Pending;
        for (::safecpp::range_int<0, 5001> attempt;
             attempt < 5000 && observed_state == HttpCallWorker::BatchPoll::Pending;
             ++attempt) {
            observed_state =
                worker.inspect_batch_arm(reservation, arm.to<::safecpp::u8>(), observed);
            if (observed_state == HttpCallWorker::BatchPoll::Pending) usleep(1000);
        }
        CHECK(observed_state == HttpCallWorker::BatchPoll::Ready);
        CHECK_EQ(observed.status, 0);
    }
    u8 winner = 0xff;
    HttpCallReply reply;
    const auto state = worker.poll_race(reservation, started, &winner, reply);
    CHECK_EQ(__atomic_load_n(&arrivals, __ATOMIC_ACQUIRE), 2);
    CHECK(state == HttpCallWorker::BatchPoll::Ready);
    CHECK_EQ(winner, 0);
    CHECK(worker.inspect_batch_arm(reservation, 0, reply) == HttpCallWorker::BatchPoll::Invalid);
    bool retired = false;
    for (::safecpp::range_int<0, 5001> attempt; attempt < 5000 && !retired; ++attempt) {
        retired = worker.retire_batch(reservation);
        if (!retired) usleep(1000);
    }
    CHECK(retired);
    worker.stop();
}

TEST(https_fetch, callout_worker_batch_poll_race_orders_timeout) {
    TlsOrigin origin;
    origin.responses[0] =
        lit_str("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}");
    origin.count = 1;
    REQUIRE(origin.init());
    HttpCallWorker worker;
    REQUIRE(worker.start().has_value());
    using ConnectionId = HttpCallWorker::ConnectionId;
    using TimeoutMs = HttpCallWorker::TimeoutMs;
    const auto reservation = worker.reserve_batch(ConnectionId::constant<4>(), 41, 401);
    REQUIRE(reservation.valid());
    const auto endpoint = origin.endpoint();
    const HttpsEndpoint endpoints[2] = {endpoint, endpoint};
    const Str requests[2] = {lit_str(R"({"method":"GET"})"), lit_str(R"({"method":"GET"})")};
    const TimeoutMs timeouts[2] = {TimeoutMs::constant<3000>(), TimeoutMs::constant<1>()};
    const u64 started = jwt_monotonic_ms();
    REQUIRE(worker.publish_batch(reservation, endpoints, requests, started, timeouts));
    u8 winner = 0xff;
    HttpCallReply reply;
    CHECK(worker.poll_race(reservation, started, &winner, reply) ==
          HttpCallWorker::BatchPoll::Pending);
    CHECK(
        worker.poll_race(reservation, test::checked_test_sum<size_t>(started, 1), &winner, reply) ==
        HttpCallWorker::BatchPoll::TimedOut);
    CHECK_EQ(winner, 1);
    CHECK_EQ(reply.status, -2);
    bool retired = false;
    for (::safecpp::range_int<0, 5001> attempt; attempt < 5000 && !retired; ++attempt) {
        retired = worker.retire_batch(reservation);
        if (!retired) usleep(1000);
    }
    CHECK(retired);
    worker.stop();
}

TEST(https_fetch, callout_worker_batch_poll_all_preserves_queued_sibling_on_arm0_timeout) {
    TlsOrigin first;
    TlsOrigin second;
    const Str response =
        lit_str("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}");
    first.responses[0] = response;
    second.responses[0] = response;
    first.count = second.count = 1;
    REQUIRE(first.init());
    REQUIRE(second.init());
    HttpCallWorker worker;
    REQUIRE(worker.start().has_value());
    using ConnectionId = HttpCallWorker::ConnectionId;
    using TimeoutMs = HttpCallWorker::TimeoutMs;
    const auto reservation = worker.reserve_batch(ConnectionId::constant<6>(), 61, 601);
    REQUIRE(reservation.valid());
    const HttpsEndpoint endpoints[2] = {first.endpoint(), second.endpoint()};
    const Str requests[2] = {lit_str(R"({"method":"GET"})"), lit_str(R"({"method":"GET"})")};
    const TimeoutMs timeouts[2] = {TimeoutMs::constant<1>(), TimeoutMs::constant<3000>()};
    const u64 started = jwt_monotonic_ms();
    REQUIRE(worker.publish_batch(reservation, endpoints, requests, started, timeouts));
    u8 timed_out_mask = 0;
    HttpCallReply replies[HttpCallWorker::kMaxBatchArms]{};
    i64 retry_ms = 0;
    CHECK(worker.poll_all(reservation,
                          test::checked_test_sum<size_t>(started, 1),
                          &timed_out_mask,
                          replies,
                          &retry_ms) == HttpCallWorker::BatchPoll::Pending);
    CHECK_EQ(timed_out_mask, 1);
    auto poll = HttpCallWorker::BatchPoll::Pending;
    for (::safecpp::range_int<0, 5001> attempt;
         attempt < 5000 && poll == HttpCallWorker::BatchPoll::Pending;
         ++attempt) {
        poll = worker.poll_all(reservation,
                               test::checked_test_sum<size_t>(started, 2),
                               &timed_out_mask,
                               replies,
                               &retry_ms);
        if (poll == HttpCallWorker::BatchPoll::Pending) usleep(1000);
    }
    CHECK(poll == HttpCallWorker::BatchPoll::Ready);
    CHECK_EQ(replies[0].status, -2);
    CHECK_EQ(replies[1].status, 0);
    CHECK_EQ(__atomic_load_n(&second.served, __ATOMIC_ACQUIRE), 1);
    bool retired = false;
    for (::safecpp::range_int<0, 5001> attempt; attempt < 5000 && !retired; ++attempt) {
        retired = worker.retire_batch(reservation);
        if (!retired) usleep(1000);
    }
    CHECK(retired);
    worker.stop();
}

TEST(net_client, fixed_endpoint_policy_rejects_unknown_duplicate_and_unsafe_tls_fields) {
    NetEndpoint endpoint;
    CHECK(net_endpoint(lit_str(R"({"address":"127.0.0.1","port":6379})"), false, endpoint));
    CHECK(!endpoint.tls.enabled);
    CHECK(net_endpoint(
        lit_str(
            R"({"address":"127.0.0.1","port":6379,"tls":true,"caFile":"/ca.pem","serverName":"localhost"})"),
        false,
        endpoint));
    CHECK(endpoint.tls.enabled);
    const char* invalid[] = {
        "{}",
        R"({"address":"bad..host","port":1})",
        R"({"address":"127.0.0.1","port":0})",
        R"({"address":"127.0.0.1","port":65536})",
        R"({"address":"127.0.0.1","port":1,"p\u006frt":2})",
        R"({"address":"127.0.0.1","port":1,"tls":true})",
        R"({"address":"127.0.0.1","port":1,"caFile":"/ca.pem"})",
        R"({"address":"127.0.0.1","port":1,"path":"/"})",
        R"({"address":"127.0.0.1","port":1,"tls":"false"})",
        R"({"address":"127.0.0.1\u0000","port":1})",
    };
    for (const char* input : invalid) CHECK(!net_endpoint(text(input), false, endpoint));
    CHECK(
        !net_endpoint(lit_str(R"({"address":"127.0.0.1","port":1,"tls":false})"), true, endpoint));
}

TEST(net_client, endpoint_decoded_text_capacity_reserves_terminator) {
    char path[257];
    memset(path, 'a', sizeof(path));
    char config[512];
    NetEndpoint endpoint;
    const char* format =
        "{\"address\":\"127.0.0.1\",\"port\":1,\"tls\":true,"
        "\"serverName\":\"localhost\",\"caFile\":\"\\u0061%.*s\"}";
    snprintf(config, sizeof(config), format, 254, path);
    REQUIRE(net_endpoint(text(config), false, endpoint));
    CHECK_EQ(strlen(endpoint.tls.ca), 255u);
    CHECK_EQ(endpoint.tls.ca[254], 'a');
    CHECK_EQ(endpoint.tls.ca[255], 0);
    snprintf(config, sizeof(config), format, 255, path);
    CHECK_FALSE(net_endpoint(text(config), false, endpoint));
}

TEST(net_client, bounded_sessions_validate_owner_generation_close_and_cancel) {
    NetClientWorker worker;
    REQUIRE(worker.start().has_value());
    NetEndpoint endpoint;
    REQUIRE(net_endpoint(lit_str(R"({"address":"127.0.0.1","port":6379})"), true, endpoint));
    u32 handles[NetClientWorker::kCapacity]{};
    for (::safecpp::range_int<0, __int128_t{NetClientWorker::kCapacity} + 1> i;
         i < NetClientWorker::kCapacity;
         ++i) {
        NetReply reply;
        for ([[maybe_unused]] const auto attempt :
             ::safecpp::checked_index_range<1000>::constant<1000>()) {
            reply = worker.call(test::checked_test_sum(i.to<unsigned>(), 1),
                                1,
                                NetOp::Udp,
                                0,
                                &endpoint,
                                {},
                                0,
                                jwt_monotonic_ms(),
                                3000);
            if (reply.status != NetReply::kPending) break;
            usleep(1000);
        }
        REQUIRE(reply.status == 0);
        REQUIRE(reply.scalar != 0);
        handles[i.index()] = reply.scalar;
    }
    CHECK_EQ(worker.call(100, 1, NetOp::Udp, 0, &endpoint, {}, 0, jwt_monotonic_ms(), 3000).status,
             -3);
    CHECK_EQ(
        worker.call(100, 1, NetOp::Close, handles[0], nullptr, {}, 0, jwt_monotonic_ms(), 1).status,
        -4);
    CHECK_EQ(
        worker.call(1, 2, NetOp::Close, handles[0], nullptr, {}, 0, jwt_monotonic_ms(), 1).status,
        -4);
    const auto closed =
        worker.call(1, 1, NetOp::Close, handles[0], nullptr, {}, 0, jwt_monotonic_ms(), 1);
    CHECK_EQ(closed.status, 0);
    CHECK_EQ(closed.scalar, 1u);
    CHECK_EQ(
        worker
            .call(1, 1, NetOp::Send, handles[0], nullptr, lit_str("x"), 0, jwt_monotonic_ms(), 100)
            .status,
        -4);
    for (::safecpp::range_int<1, __int128_t{NetClientWorker::kCapacity} + 1> i;
         i < NetClientWorker::kCapacity;
         ++i)
        worker.cancel(test::checked_test_sum(i.value(), 1), 1);
    NetReply reply;
    for ([[maybe_unused]] const auto attempt :
         ::safecpp::checked_index_range<1000>::constant<1000>()) {
        reply = worker.call(1, 2, NetOp::Udp, 0, &endpoint, {}, 0, jwt_monotonic_ms(), 3000);
        if (reply.status == 0) break;
        CHECK(reply.status == -3 || reply.status == NetReply::kPending);
        usleep(1000);
    }
    CHECK_EQ(reply.status, 0);
    CHECK(reply.scalar != handles[0]);
    CHECK_EQ(
        worker.call(1, 2, NetOp::Receive, reply.scalar, nullptr, {}, 8193, jwt_monotonic_ms(), 100)
            .status,
        -4);
    worker.stop();
    REQUIRE(worker.start().has_value());
    worker.stop();
}

namespace {
struct PoolOrigin {
    int listener = -1;
    int peers[64]{};
    u32 count = 0;
    u16 port = 0;
    PoolOrigin() {
        for (auto& peer : peers) peer = -1;
    }
    ~PoolOrigin() {
        for (auto peer : peers)
            if (peer >= 0) ::close(peer);
        if (listener >= 0) ::close(listener);
    }
    bool init() {
        listener = rut::test::cloexec_socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (listener < 0 ||
            bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) ||
            listen(listener, 32))
            return false;
        socklen_t size = sizeof(address);
        if (getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size)) return false;
        port = ntohs(address.sin_port);
        return true;
    }
    int accept_one() {
        pollfd ready{listener, POLLIN, 0};
        if (count == 64 || poll(&ready, 1, 1000) != 1) return -1;
        const int fd = accept(listener, nullptr, nullptr);
        if (fd >= 0) test::append_test_byte(peers, count) = fd;
        return fd;
    }
    bool no_connect() {
        pollfd ready{listener, POLLIN, 0};
        return poll(&ready, 1, 0) == 0;
    }
};
NetReply pool_call(NetClientWorker& worker,
                   NetOp op,
                   u32 owner,
                   u64 generation,
                   u32 handle,
                   const NetEndpoint* endpoint = nullptr,
                   const void* config = nullptr,
                   i32 amount = 0) {
    NetReply reply;
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<2000>::constant<2000>()) {
        reply = worker.call(
            owner, generation, op, handle, endpoint, {}, amount, jwt_monotonic_ms(), 1500, config);
        if (reply.status != NetReply::kPending) return reply;
        usleep(1000);
    }
    return reply;
}
}  // namespace

TEST(net_client, explicit_pool_leases_fence_aliases_and_retired_configuration) {
    PoolOrigin origin;
    REQUIRE(origin.init());
    NetClientWorker worker;
    REQUIRE(worker.start().has_value());
    NetEndpoint endpoint;
    REQUIRE(net_endpoint(
        lit_str(R"({"address":"127.0.0.1","port":1,"poolIdleMs":1000})"), false, endpoint));
    endpoint.port = origin.port;
    int config_a = 0, config_b = 0;
    worker.adopt_config(&config_a);
    auto first = pool_call(worker, NetOp::Tcp, 1, 1, 0, &endpoint, &config_a);
    REQUIRE(first.status == 0);
    REQUIRE(origin.accept_one() >= 0);
    auto released = pool_call(worker, NetOp::Release, 1, 1, first.scalar);
    CHECK_EQ(released.status, 0);
    CHECK_EQ(released.scalar, 1u);
    CHECK_EQ(pool_call(worker, NetOp::Send, 1, 1, first.scalar).status, -4);
    worker.cancel(1, 1);  // completion must not kill a detached pooled transport
    auto second = pool_call(worker, NetOp::Tcp, 2, 7, 0, &endpoint, &config_a);
    REQUIRE(second.status == 0);
    CHECK(second.scalar != first.scalar);
    CHECK(origin.no_connect());
    CHECK_EQ(pool_call(worker, NetOp::Close, 1, 1, second.scalar).status, -4);
    CHECK_EQ(pool_call(worker, NetOp::Close, 2, 8, second.scalar).status, -4);
    worker.adopt_config(&config_b);
    // An active request under the retired config can finish, but cannot park.
    CHECK_EQ(pool_call(worker, NetOp::Release, 2, 7, second.scalar).scalar, 0u);
    auto third = pool_call(worker, NetOp::Tcp, 3, 1, 0, &endpoint, &config_b);
    REQUIRE(third.status == 0);
    REQUIRE(origin.accept_one() >= 0);
    CHECK_EQ(pool_call(worker, NetOp::Release, 3, 1, third.scalar).scalar, 1u);
    worker.adopt_config(&config_a);
    auto fourth = pool_call(worker, NetOp::Tcp, 4, 1, 0, &endpoint, &config_a);
    REQUIRE(fourth.status == 0);
    REQUIRE(origin.accept_one() >= 0);
    worker.cancel(4, 1);  // cancellation never implicitly returns an active lease
    usleep(10000);
    auto fifth = pool_call(worker, NetOp::Tcp, 5, 1, 0, &endpoint, &config_a);
    REQUIRE(fifth.status == 0);
    REQUIRE(origin.accept_one() >= 0);
    worker.stop();
}

TEST(net_client, pool_discards_buffered_eof_expired_and_unconfigured_transports) {
    PoolOrigin origin;
    REQUIRE(origin.init());
    NetClientWorker worker;
    REQUIRE(worker.start().has_value());
    NetEndpoint endpoint;
    REQUIRE(net_endpoint(
        lit_str(R"({"address":"127.0.0.1","port":1,"poolIdleMs":20})"), false, endpoint));
    endpoint.port = origin.port;
    auto first = pool_call(worker, NetOp::Tcp, 1, 1, 0, &endpoint);
    REQUIRE(first.status == 0);
    const int peer = origin.accept_one();
    REQUIRE(peer >= 0);
    REQUIRE(send(peer, "OK\r\nJUNK", 8, MSG_NOSIGNAL) == 8);
    auto line = pool_call(worker, NetOp::ReadLine, 1, 1, first.scalar, nullptr, nullptr, 64);
    REQUIRE(line.status == 0);
    CHECK_EQ(line.length, 4u);
    CHECK_EQ(pool_call(worker, NetOp::Release, 1, 1, first.scalar).scalar, 0u);
    auto second = pool_call(worker, NetOp::Tcp, 2, 1, 0, &endpoint);
    REQUIRE(second.status == 0);
    REQUIRE(origin.accept_one() >= 0);
    CHECK_EQ(pool_call(worker, NetOp::Release, 2, 1, second.scalar).scalar, 1u);
    usleep(40000);
    auto third = pool_call(worker, NetOp::Tcp, 3, 1, 0, &endpoint);
    REQUIRE(third.status == 0);
    REQUIRE(origin.accept_one() >= 0);
    CHECK_EQ(pool_call(worker, NetOp::Release, 3, 1, third.scalar).scalar, 1u);
    ::close(origin.peers[2]);
    origin.peers[2] = -1;
    usleep(5000);
    auto fourth = pool_call(worker, NetOp::Tcp, 4, 1, 0, &endpoint);
    REQUIRE(fourth.status == 0);
    REQUIRE(origin.accept_one() >= 0);
    CHECK_EQ(pool_call(worker, NetOp::Release, 4, 1, fourth.scalar).scalar, 1u);
    endpoint.pool_idle_ms = 0;
    auto fifth = pool_call(worker, NetOp::Tcp, 5, 1, 0, &endpoint);
    REQUIRE(fifth.status == 0);
    REQUIRE(origin.accept_one() >= 0);
    CHECK_EQ(pool_call(worker, NetOp::Release, 5, 1, fifth.scalar).scalar, 0u);
    worker.stop();
}

TEST(net_client, pool_policy_is_tcp_only_strict_and_bounded) {
    NetEndpoint endpoint;
    const char* invalid[] = {R"({"address":"127.0.0.1","port":1,"poolIdleMs":0})",
                             R"({"address":"127.0.0.1","port":1,"poolIdleMs":60001})",
                             R"({"address":"127.0.0.1","port":1,"poolIdleMs":1.5})",
                             R"({"address":"127.0.0.1","port":1,"poolIdleMs":"1000"})",
                             R"({"address":"127.0.0.1","port":1,"poolIdleMs":1,"poolIdleMs":2})"};
    for (const char* input : invalid) CHECK(!net_endpoint(text(input), false, endpoint));
    CHECK(!net_endpoint(
        lit_str(R"({"address":"127.0.0.1","port":1,"poolIdleMs":1})"), true, endpoint));
    CHECK(net_endpoint(
        lit_str(R"({"address":"127.0.0.1","port":1,"poolIdleMs":60000})"), false, endpoint));
}

TEST(net_client, idle_pool_capacity_does_not_consume_live_lease_slots) {
    PoolOrigin origin;
    REQUIRE(origin.init());
    NetClientWorker worker;
    REQUIRE(worker.start().has_value());
    NetEndpoint endpoint;
    REQUIRE(net_endpoint(
        lit_str(R"({"address":"127.0.0.1","port":1,"poolIdleMs":5000})"), false, endpoint));
    endpoint.port = origin.port;
    u32 handles[NetClientWorker::kCapacity]{};
    for (::safecpp::range_int<0, __int128_t{NetClientWorker::kCapacity} + 1> i;
         i < NetClientWorker::kCapacity;
         ++i) {
        auto result = pool_call(
            worker, NetOp::Tcp, test::checked_test_sum(i.to<unsigned>(), 1), 1, 0, &endpoint);
        REQUIRE(result.status == 0);
        handles[i.index()] = result.scalar;
        REQUIRE(origin.accept_one() >= 0);
    }
    for (::safecpp::range_int<0, __int128_t{NetClientWorker::kCapacity} + 1> i;
         i < NetClientWorker::kCapacity;
         ++i)
        CHECK_EQ(pool_call(worker,
                           NetOp::Release,
                           test::checked_test_sum(i.to<unsigned>(), 1),
                           1,
                           handles[i.index()])
                     .scalar,
                 1u);
    // Change an endpoint-key component: all parked entries remain in their own
    // pool while all sixteen live slots can still be independently leased.
    endpoint.pool_idle_ms = 4000;
    for (::safecpp::range_int<0, __int128_t{NetClientWorker::kCapacity} + 1> i;
         i < NetClientWorker::kCapacity;
         ++i) {
        auto result = pool_call(
            worker, NetOp::Tcp, test::checked_test_sum(i.to<unsigned>(), 1), 2, 0, &endpoint);
        REQUIRE(result.status == 0);
        handles[i.index()] = result.scalar;
        REQUIRE(origin.accept_one() >= 0);
    }
    for (::safecpp::range_int<0, __int128_t{NetClientWorker::kCapacity} + 1> i;
         i < NetClientWorker::kCapacity;
         ++i)
        CHECK_EQ(pool_call(worker,
                           NetOp::Release,
                           test::checked_test_sum(i.to<unsigned>(), 1),
                           2,
                           handles[i.index()])
                     .scalar,
                 0u);
    worker.stop();
}

namespace {
struct DnsOrigin {
    int fd = -1;
    u16 port = 0;
    bool init() {
        fd = test::cloexec_socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) return false;
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (fd < 0 || bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
            return false;
        socklen_t size = sizeof(address);
        if (getsockname(fd, reinterpret_cast<sockaddr*>(&address), &size) != 0) return false;
        port = ntohs(address.sin_port);
        return true;
    }
    bool reply(u8 first, u8 second, int wait_ms = 1000) {
        pollfd ready{fd, POLLIN, 0};
        if (poll(&ready, 1, wait_ms) != 1 || !(ready.revents & POLLIN)) return false;
        u8 packet[512]{};
        sockaddr_in peer{};
        socklen_t size = sizeof(peer);
        const auto length =
            recvfrom(fd, packet, sizeof(packet) - 32, 0, reinterpret_cast<sockaddr*>(&peer), &size);
        if (length < 0) return false;
        packet[2] = 0x81;
        packet[3] = 0x80;
        packet[7] = second ? 2 : 1;
        u8 answer[] = {0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, first};
        __builtin_memcpy(packet + length, answer, sizeof(answer));
        if (second) {
            answer[sizeof(answer) - 1] = second;
            __builtin_memcpy(packet + length + sizeof(answer), answer, sizeof(answer));
        }
        const auto kResponseSize = test::checked_test_sum<i64>(
            length, test::checked_test_product<i64>(packet[7], sizeof(answer)));
        return sendto(fd,
                      packet,
                      static_cast<u32>(kResponseSize),
                      0,
                      reinterpret_cast<sockaddr*>(&peer),
                      size) == kResponseSize;
    }
    bool no_query() const {
        pollfd ready{fd, POLLIN, 0};
        return poll(&ready, 1, 25) == 0;
    }
    ~DnsOrigin() {
        if (fd >= 0) close(fd);
    }
};
void complete_jwks(JwksFetch& fetch, DnsOrigin* resolver = nullptr, u8 first = 1, u8 second = 0) {
    for (::safecpp::range_int<0, 3001> i; i < 3000 && fetch.state() == JwksFetch::State::Busy;
         ++i) {
        if (resolver) resolver->reply(first, second, 0);
        fetch.advance(jwt_monotonic_ms());
        usleep(1000);
    }
}
}  // namespace

TEST(https_fetch, jwks_dns_query_label_boundaries) {
    DnsOrigin dns;
    REQUIRE(dns.init());
    RemoteJwks configuration;
    strcpy(configuration.endpoint.address, "127.0.0.1");
    strcpy(configuration.endpoint.path, "/keys");
    configuration.endpoint.port = 1;
    configuration.endpoint.tls.enabled = true;
    strcpy(configuration.endpoint.tls.ca, RUT_TESTDATA_DIR "/localhost_cert.pem");
    strcpy(configuration.dns_address, "127.0.0.1");
    configuration.dns_port = dns.port;

    char label_63[64]{};
    memset(label_63, 'a', 63);
    char name_253[254]{};
    memset(name_253, 'a', 63);
    name_253[63] = '.';
    memset(name_253 + 64, 'b', 63);
    name_253[127] = '.';
    memset(name_253 + 128, 'c', 63);
    name_253[191] = '.';
    memset(name_253 + 192, 'd', 61);
    struct Question {
        const char* name;
        u8 label_lengths[4];
        u8 type;
        i64 wire_size;
    };
    const Question questions[] = {{label_63, {63}, 1, 81}, {name_253, {63, 63, 63, 61}, 28, 271}};
    for (const auto& question : questions) {
        strcpy(configuration.endpoint.tls.server_name, question.name);
        configuration.dns_aaaa = question.type == 28;
        JwksFetch fetch;
        REQUIRE(fetch.init(configuration));
        REQUIRE(fetch.start(jwt_monotonic_ms(), 1000));

        pollfd ready{dns.fd, POLLIN, 0};
        REQUIRE_EQ(poll(&ready, 1, 1000), 1);
        REQUIRE(ready.revents & POLLIN);
        u8 packet[512];
        const i64 received = recv(dns.fd, packet, sizeof(packet), 0);
        constexpr u8 kHeader[] = {1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
        constexpr i64 kHeaderSize = 12;
        const u8 tail[] = {0, 0, question.type, 0, 1};
        REQUIRE_EQ(received, question.wire_size);
        CHECK_EQ(memcmp(packet + 2, kHeader, sizeof(kHeader)), 0);
        const u8* label = packet + kHeaderSize;
        const char* name = question.name;
        for (const u8 length : question.label_lengths) {
            if (!length) break;
            CHECK_EQ(*label, length);
            CHECK_EQ(memcmp(label + 1, name, length), 0);
            const auto label_length = range_int{length};
            label += (label_length + range_constant<1>()).index();
            name += label_length.index();
            if (*name == '.') name += range_constant<1>().index();
        }
        CHECK_EQ(*name, '\0');
        CHECK_EQ(memcmp(label, tail, sizeof(tail)), 0);
    }

    char label_64[65]{};
    memset(label_64, 'a', 64);
    const char* const invalid[] = {label_64, ".leading", "double..dot", "trailing."};
    for (const char* name : invalid) {
        strcpy(configuration.endpoint.tls.server_name, name);
        JwksFetch fetch;
        REQUIRE(fetch.init(configuration));
        CHECK_FALSE(fetch.start(jwt_monotonic_ms(), 1000));
        CHECK_EQ(fetch.state(), JwksFetch::State::Failed);
        CHECK(dns.no_query());
    }
}

TEST(https_fetch, separate_discovery_origin_uses_its_own_fixed_endpoint) {
    signal(SIGPIPE, SIG_IGN);
    TlsOrigin keys_origin;
    TlsOrigin discovery_origin;
    REQUIRE(keys_origin.init());
    REQUIRE(discovery_origin.init());
    char metadata[2048];
    const int metadata_length =
        snprintf(metadata,
                 sizeof(metadata),
                 "{\"issuer\":\"https://localhost/tenant\",\"jwks_uri\":\"https://localhost:%u/"
                 "keys?profile=rs256\"}",
                 keys_origin.port);
    REQUIRE(metadata_length > 0);
    char discovery_response[4096];
    const int discovery_size = snprintf(
        discovery_response,
        sizeof(discovery_response),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
        metadata_length,
        metadata);
    REQUIRE(discovery_size > 0);
    discovery_origin.responses[0] = {discovery_response, static_cast<u32>(discovery_size)};
    discovery_origin.count = 1;
    keys_origin.responses[0] = lit_str(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
        "11\r\n\r\n{\"keys\":[]}");
    keys_origin.count = 1;
    RemoteJwks configuration;
    configuration.endpoint = keys_origin.endpoint();
    configuration.discovery_endpoint = discovery_origin.endpoint();
    strcpy(configuration.discovery_endpoint.path, "/metadata");
    configuration.discovery_separate = true;
    strcpy(configuration.discovery_path, "/metadata");
    strcpy(configuration.discovery_issuer, "https://localhost/tenant");
    JwksFetch fetch;
    REQUIRE(fetch.init(configuration));
    REQUIRE(fetch.start(jwt_monotonic_ms(), 3000));
    complete_jwks(fetch);
    REQUIRE_EQ(fetch.state(), JwksFetch::State::Done);
    CHECK(fetch.body().eq(lit_str("{\"keys\":[]}")));
    CHECK_EQ(__atomic_load_n(&discovery_origin.served, __ATOMIC_ACQUIRE), 1u);
    CHECK_EQ(__atomic_load_n(&keys_origin.served, __ATOMIC_ACQUIRE), 1u);
    CHECK(strstr(discovery_origin.request, "GET /metadata HTTP/1.1") != nullptr);
    CHECK(strstr(keys_origin.request, "GET /keys?profile=rs256 HTTP/1.1") != nullptr);
}
TEST(https_fetch, jwks_stage_deadlines_preserve_total_timeout_and_cancel) {
    DnsOrigin dns;
    PoolOrigin stalled_tls;
    REQUIRE(dns.init());
    REQUIRE(stalled_tls.init());
    RemoteJwks configuration;
    configuration.endpoint = TlsOrigin{}.endpoint();
    configuration.endpoint.port = stalled_tls.port;
    strcpy(configuration.discovery_path, "/discovery");
    strcpy(configuration.discovery_issuer, "https://localhost");
    strcpy(configuration.dns_address, "127.0.0.1");
    strcpy(configuration.allowed_addresses[0], "127.0.0.1");
    configuration.allowed_count = 1;
    configuration.dns_port = dns.port;
    configuration.dns_timeout_seconds = 1;
    configuration.discovery_timeout_seconds = 1;

    JwksFetch fetch;
    REQUIRE(fetch.init(configuration));
    const auto reach_discovery = [&](u64 now) {
        // Keep the stage clock fixed until the DNS response actually opens a TLS connection.
        for ([[maybe_unused]] const auto attempt :
             ::safecpp::checked_index_range<1000>::constant<1000>()) {
            fetch.advance(now);
            if (fetch.state() != JwksFetch::State::Busy) return false;
            if (!stalled_tls.no_connect()) return stalled_tls.accept_one() >= 0;
            usleep(1000);
        }
        return false;
    };
    REQUIRE(fetch.start(1000, 6000));
    fetch.advance(1999);
    CHECK_EQ(fetch.state(), JwksFetch::State::Busy);
    fetch.advance(2000);
    CHECK_EQ(fetch.state(), JwksFetch::State::Failed);
    CHECK(stalled_tls.no_connect());
    REQUIRE(dns.reply(1, 0));  // Drain the expired query.

    REQUIRE(fetch.start(3000, 6000));
    REQUIRE(dns.reply(1, 0));
    REQUIRE(reach_discovery(3500));
    fetch.advance(4499);
    REQUIRE_EQ(fetch.state(), JwksFetch::State::Busy);
    fetch.advance(4500);
    CHECK_EQ(fetch.state(), JwksFetch::State::Failed);

    REQUIRE(fetch.start(5000, 800));
    REQUIRE(dns.reply(1, 0));
    REQUIRE(reach_discovery(5600));
    fetch.advance(5799);
    REQUIRE_EQ(fetch.state(), JwksFetch::State::Busy);
    fetch.advance(5800);
    CHECK_EQ(fetch.state(), JwksFetch::State::Failed);

    REQUIRE(fetch.start(6000, 6000));
    REQUIRE(dns.reply(1, 0));
    REQUIRE(reach_discovery(6500));
    fetch.cancel();
    fetch.advance(7500);
    CHECK_EQ(fetch.state(), JwksFetch::State::Cancelled);
}

TEST(https_fetch, jwks_dns_discovery_lifecycle_and_recovery) {
    signal(SIGPIPE, SIG_IGN);
    DnsOrigin dns;
    REQUIRE(dns.init());
    TlsOrigin origin;
    REQUIRE(origin.init());
#ifdef __linux__
    // Reserve the first destination without listening so its TCP connection is refused.
    struct RefusingSocket {
        int fd = test::cloexec_socket(AF_INET, SOCK_STREAM, 0);
        ~RefusingSocket() {
            if (fd >= 0) close(fd);
        }
    } unavailable;
    REQUIRE(unavailable.fd >= 0);
    sockaddr_in refused{};
    refused.sin_family = AF_INET;
    refused.sin_addr.s_addr = htonl(INADDR_LOOPBACK + 1);
    refused.sin_port = htons(origin.port);
    REQUIRE(bind(unavailable.fd, reinterpret_cast<sockaddr*>(&refused), sizeof(refused)) == 0);
    constexpr u8 kFirst = 2;
    constexpr u8 kSecond = 1;
#else
    // Additional addresses in 127/8 can require interface aliases on macOS.
    constexpr u8 kFirst = 1;
    constexpr u8 kSecond = 0;
#endif
    char discovery[2048];
    char body[1024];
    const int body_length =
        snprintf(body,
                 sizeof(body),
                 "{\"issuer\":\"https://localhost/tenant\",\"jwks_uri\":\"https://localhost:%u/"
                 "keys?profile=rs256\"}",
                 origin.port);
    const int size = snprintf(
        discovery,
        sizeof(discovery),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
        body_length,
        body);
    REQUIRE(size > 0);
    const Str keys = lit_str(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
        "11\r\n\r\n{\"keys\":[]}");
    origin.responses[0] = {discovery, static_cast<u32>(size)};
    origin.responses[1] = keys;
    origin.count = 2;
    RemoteJwks configuration;
    configuration.endpoint = origin.endpoint();
    strcpy(configuration.discovery_path, "/.well-known/openid-configuration");
    strcpy(configuration.discovery_issuer, "https://localhost/tenant");
    strcpy(configuration.dns_address, "127.0.0.1");
    strcpy(configuration.allowed_addresses[0], "127.0.0.1");
    strcpy(configuration.allowed_addresses[1], "127.0.0.2");
    configuration.allowed_count = 2;
    configuration.dns_port = dns.port;
    JwksFetch fetch;
    REQUIRE(fetch.init(configuration));
    CHECK(!fetch.start(0, 1000));
    CHECK(!fetch.start(jwt_monotonic_ms(), 0));
    REQUIRE(fetch.start(jwt_monotonic_ms(), 3000));
    CHECK(!fetch.init(RemoteJwks{}));
    CHECK(!fetch.start(jwt_monotonic_ms(), 3000));
    CHECK(fetch.body().len.value() == 0);
    complete_jwks(fetch, &dns, kFirst, kSecond);
    REQUIRE_EQ(fetch.state(), JwksFetch::State::Done);
    CHECK(fetch.body().eq(lit_str("{\"keys\":[]}")));
    CHECK_EQ(__atomic_load_n(&origin.served, __ATOMIC_ACQUIRE), 2u);
    fetch.advance(0);  // A completed result is stable until explicit restart/cancel.
    CHECK_EQ(fetch.state(), JwksFetch::State::Done);
    REQUIRE(fetch.start(jwt_monotonic_ms(), 3000));
    complete_jwks(fetch, &dns, 1, 3);
    CHECK_EQ(fetch.state(), JwksFetch::State::Failed);
    CHECK_EQ(fetch.body().len.value(), 0u);
    CHECK_EQ(__atomic_load_n(&origin.served, __ATOMIC_ACQUIRE), 2u);
    const u64 now = jwt_monotonic_ms();
    REQUIRE(fetch.start(now, 100));
    REQUIRE(dns.reply(kFirst, kSecond));
    fetch.advance(test::checked_test_sum<size_t>(now, 99));
    fetch.advance(test::checked_test_sum<size_t>(now, 99));
    fetch.advance(test::checked_test_sum<size_t>(now, 100));
    CHECK_EQ(fetch.state(), JwksFetch::State::Failed);
    REQUIRE(fetch.start(now, 100));
    fetch.advance(test::checked_test_difference<size_t>(now, 1));
    CHECK_EQ(fetch.state(), JwksFetch::State::Failed);
    REQUIRE(fetch.start(now, 100));
    fetch.cancel();
    CHECK_EQ(fetch.state(), JwksFetch::State::Cancelled);
    fetch.advance(test::checked_test_sum<size_t>(now, 1));
    CHECK_EQ(fetch.state(), JwksFetch::State::Cancelled);
}
#ifdef __linux__
TEST(https_fetch, jwks_dns_http_failure_does_not_try_another_address) {
    signal(SIGPIPE, SIG_IGN);
    DnsOrigin dns;
    REQUIRE(dns.init());
    TlsOrigin primary;
    primary.responses[0] = lit_str("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n");
    primary.count = 1;
    REQUIRE(primary.init(INADDR_LOOPBACK + 1));
    TlsOrigin alternative;
    alternative.responses[0] = lit_str(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
        "11\r\n\r\n{\"keys\":[]}");
    alternative.count = 1;
    REQUIRE(alternative.init(INADDR_LOOPBACK, primary.port));
    RemoteJwks configuration;
    configuration.endpoint = alternative.endpoint();
    strcpy(configuration.dns_address, "127.0.0.1");
    strcpy(configuration.allowed_addresses[0], "127.0.0.1");
    strcpy(configuration.allowed_addresses[1], "127.0.0.2");
    configuration.allowed_count = 2;
    configuration.dns_port = dns.port;
    JwksFetch fetch;
    REQUIRE(fetch.init(configuration));
    REQUIRE(fetch.start(jwt_monotonic_ms(), 3000));
    complete_jwks(fetch, &dns, 2, 1);
    CHECK_EQ(fetch.state(), JwksFetch::State::Failed);
    CHECK_EQ(fetch.body().len.value(), 0u);
    CHECK_EQ(__atomic_load_n(&primary.served, __ATOMIC_ACQUIRE), 1u);
    CHECK_EQ(__atomic_load_n(&alternative.served, __ATOMIC_ACQUIRE), 0u);
}
#endif
TEST(https_fetch, jwks_discovery_rejects_mismatched_origin_and_uninitialized_fetch) {
    signal(SIGPIPE, SIG_IGN);
    TlsOrigin origin;
    origin.responses[0] =
        lit_str("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}");
    origin.count = 1;
    REQUIRE(origin.init());
    RemoteJwks configuration;
    configuration.endpoint = origin.endpoint();
    strcpy(configuration.discovery_path, "/discovery");
    strcpy(configuration.discovery_issuer, "https://localhost");
    JwksFetch fetch;
    REQUIRE(fetch.init(configuration));
    REQUIRE(fetch.start(jwt_monotonic_ms(), 2000));
    complete_jwks(fetch);
    CHECK_EQ(fetch.state(), JwksFetch::State::Failed);
    CHECK_EQ(fetch.body().len.value(), 0u);
    JwksFetch uninitialized;
    CHECK(!uninitialized.start(jwt_monotonic_ms(), 1000));
    CHECK_EQ(uninitialized.state(), JwksFetch::State::Idle);
    configuration.discovery_path[0] = 'x';  // keys init succeeds, discovery init rejects.
    JwksFetch partial;
    CHECK(!partial.init(configuration));
    CHECK(!partial.start(jwt_monotonic_ms(), 1000));
    CHECK_EQ(partial.state(), JwksFetch::State::Idle);
}

TEST(https_fetch, jwks_dns_https_requires_resolver_ca_and_hostname) {
    signal(SIGPIPE, SIG_IGN);
    TlsOrigin origin;
    origin.responses[0] = lit_str("HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n");
    origin.count = 1;
    REQUIRE(origin.init());
    RemoteJwks configuration;
    configuration.endpoint = origin.endpoint();
    strcpy(configuration.dns_address, configuration.endpoint.address);
    strcpy(configuration.allowed_addresses[0], configuration.endpoint.address);
    configuration.allowed_count = 1;
    configuration.dns_transport = RemoteJwks::DnsTransport::Https;
    configuration.dns_https_port = origin.port;
    strcpy(configuration.dns_https_path, "/dns-query");
    configuration.dns_tls = configuration.endpoint.tls;
    strcpy(configuration.dns_tls.server_name, "wrong-resolver.example");

    JwksFetch wrong_name;
    REQUIRE(wrong_name.init(configuration));
    REQUIRE(wrong_name.start(jwt_monotonic_ms(), 2000));
    complete_jwks(wrong_name);
    CHECK_EQ(wrong_name.state(), JwksFetch::State::Failed);
    CHECK_EQ(__atomic_load_n(&origin.served, __ATOMIC_ACQUIRE), 0u);

    strcpy(configuration.dns_tls.ca, "/missing/rut-test-ca.pem");
    JwksFetch missing_ca;
    CHECK(!missing_ca.init(configuration));
    CHECK(!missing_ca.start(jwt_monotonic_ms(), 2000));
}

TEST(https_fetch, jwks_dns_cache_owns_answers_until_cap_and_cancel) {
    signal(SIGPIPE, SIG_IGN);
    DnsOrigin dns;
    REQUIRE(dns.init());
    TlsOrigin origin;
    origin.responses[0] = lit_str(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
        "11\r\n\r\n{\"keys\":[]}");
    origin.count = 1;
    REQUIRE(origin.init());
    RemoteJwks configuration;
    configuration.endpoint = origin.endpoint();
    strcpy(configuration.dns_address, "127.0.0.1");
    strcpy(configuration.allowed_addresses[0], "127.0.0.1");
    configuration.allowed_count = 1;
    configuration.dns_port = dns.port;
    configuration.dns_cache_seconds = 2;
    JwksFetch fetch;
    REQUIRE(fetch.init(configuration));
    const u64 kNow = jwt_monotonic_ms();
    const auto complete = [&](u64 time) {
        for (::safecpp::range_int<0, 1501> i; i < 1500 && fetch.state() == JwksFetch::State::Busy;
             ++i) {
            fetch.advance(time);
            usleep(1000);
        }
        return fetch.state() == JwksFetch::State::Done;
    };
    REQUIRE(fetch.start(kNow, 3000));
    REQUIRE(dns.reply(1, 0));
    REQUIRE(complete(kNow));
    fetch.finish_attempt();
    REQUIRE(fetch.start(test::checked_test_sum<size_t>(kNow, 1999), 3000));
    CHECK(dns.no_query());
    REQUIRE(complete(test::checked_test_sum<size_t>(kNow, 1999)));
    fetch.finish_attempt();
    REQUIRE(fetch.start(test::checked_test_sum<size_t>(kNow, 2000), 3000));
    REQUIRE(dns.reply(1, 0));
    REQUIRE(complete(test::checked_test_sum<size_t>(kNow, 2000)));
    fetch.cancel();
    REQUIRE(fetch.start(test::checked_test_sum<size_t>(kNow, 2001), 3000));
    REQUIRE(dns.reply(1, 0));
    REQUIRE(complete(test::checked_test_sum<size_t>(kNow, 2001)));
    fetch.finish_attempt();
    REQUIRE(fetch.start(test::checked_test_sum<size_t>(kNow, 2000), 3000));
    REQUIRE(dns.reply(1, 0));
}

TEST(https_fetch, jwks_discovery_cache_and_etag_are_independent_and_cancelled) {
    signal(SIGPIPE, SIG_IGN);
    TlsOrigin origin;
    char discovery[1024];
    REQUIRE(origin.init());
    char body[512];
    const int body_length = snprintf(body,
                                     sizeof(body),
                                     "{\"issuer\":\"https://localhost\",\"jwks_uri\":\"https://"
                                     "localhost:%u/keys?profile=rs256\"}",
                                     origin.port);
    REQUIRE(body_length > 0 && static_cast<u32>(body_length) < sizeof(body));
    const int length = snprintf(discovery,
                                sizeof(discovery),
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                "ETag: \"metadata\"\r\nContent-Length: %d\r\n\r\n%s",
                                body_length,
                                body);
    REQUIRE(length > 0 && static_cast<u32>(length) < sizeof(discovery));
    const Str metadata{discovery, static_cast<u32>(length)};
    const Str keys = lit_str(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n"
        "\r\n{\"keys\":[]}");
    const Str revalidated = lit_str("HTTP/1.1 304 Not Modified\r\nETag: \"metadata\"\r\n\r\n");
    origin.responses[0] = metadata;
    origin.responses[1] = keys;
    origin.responses[2] = keys;
    origin.responses[3] = revalidated;
    origin.responses[4] = keys;
    origin.responses[5] = keys;
    origin.responses[6] = metadata;
    origin.responses[7] = keys;
    origin.count = 8;

    RemoteJwks configuration;
    configuration.endpoint = origin.endpoint();
    strcpy(configuration.discovery_path, "/discovery");
    strcpy(configuration.discovery_issuer, "https://localhost");
    configuration.max_age_seconds = 5;
    configuration.discovery_cache_seconds = 2;
    configuration.conditional_discovery = true;
    JwksFetch fetch;
    REQUIRE(fetch.init(configuration));
    const auto complete = [&](u64 now) {
        if (!fetch.start(now, 3000)) return false;
        for (::safecpp::range_int<0, 1501> i; i < 1500 && fetch.state() == JwksFetch::State::Busy;
             ++i) {
            fetch.advance(now);
            usleep(1000);
        }
        return fetch.state() == JwksFetch::State::Done && fetch.body().eq(lit_str("{\"keys\":[]}"));
    };
    REQUIRE(complete(1000));
    CHECK_EQ(__atomic_load_n(&origin.served, __ATOMIC_ACQUIRE), 2u);
    REQUIRE(complete(2999));
    CHECK_EQ(__atomic_load_n(&origin.served, __ATOMIC_ACQUIRE), 3u);
    REQUIRE(complete(3000));
    CHECK_EQ(__atomic_load_n(&origin.served, __ATOMIC_ACQUIRE), 5u);
    REQUIRE(complete(4999));
    CHECK_EQ(__atomic_load_n(&origin.served, __ATOMIC_ACQUIRE), 6u);
    fetch.cancel();
    REQUIRE(complete(4999));  // Still fresh without cancellation.
    CHECK_EQ(__atomic_load_n(&origin.served, __ATOMIC_ACQUIRE), 8u);
}

TEST(https_fetch, conditional_jwks_bodyless_profile_is_opt_in) {
    const Str not_modified = lit_str(
        "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n"
        "Content-Length: 100000\r\n\r\n");
    BoundedJsonResponse normal, authorization, conditional;
    authorization.reset(true);
    conditional.reset_jwks(true);
    CHECK(normal.append(not_modified) == BoundedJsonResponse::Result::Error);
    CHECK(authorization.append(not_modified) == BoundedJsonResponse::Result::Error);
    CHECK(conditional.append(not_modified) == BoundedJsonResponse::Result::Complete);
    CHECK_EQ(conditional.status(), 304u);
    CHECK(!conditional.body().len.value());
    const Str invalid[] = {
        lit_str("HTTP/1.1 304 Not Modified\r\n\r\nbody"),
        lit_str("HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        lit_str("HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"),
        lit_str("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"),
        lit_str("HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n")};
    for (Str message : invalid) {
        conditional.reset_jwks(true);
        CHECK(conditional.append(message) == BoundedJsonResponse::Result::Error);
    }
    conditional.reset_jwks(true);
    CHECK(conditional.append(lit_str("HTTP/1.1 304 Not Modified\r\n\r\n")) ==
          BoundedJsonResponse::Result::Complete);
    conditional.reset();
    CHECK(conditional.append(lit_str("HTTP/1.1 304 Not Modified\r\n\r\n")) ==
          BoundedJsonResponse::Result::Error);
}
