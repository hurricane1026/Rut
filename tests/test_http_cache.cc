#include "rut/common/checked_index_range.h"
#include "rut/common/mapped_unique.h"
#include "rut/runtime/http_cache.h"
#include "rut/runtime/http_parser.h"
#include "safecpp/checked_index_range.h"
#include "test.h"
#include <cstdio>
#include <cstring>
#include <string>

using namespace rut;
namespace {
constexpr u64 kWall = 1792972800ull * 1000000;  // Mon, 26 Oct 2026 00:00:00 GMT
HttpCache::Key key(const char* headers = "",
                   u64 config = 1,
                   const char* path = "/asset",
                   u32 route = 0) {
    std::string request =
        std::string("GET ") + path + " HTTP/1.1\r\nHost: example.com\r\n" + headers + "\r\n";
    HttpCache::Key result;
    [[maybe_unused]] const bool parsed =
        HttpCache::make_key(reinterpret_cast<const u8*>(request.data()),
                            request.size(),
                            config,
                            route,
                            false,
                            0,
                            result);
    return result;
}
std::string response(const char* headers = "Cache-Control: max-age=60\r\n",
                     const char* body = "hello") {
    return std::string(
               "HTTP/1.1 200 OK\r\nDate: Mon, 26 Oct 2026 00:00:00 GMT\r\nContent-Length: ") +
           std::to_string(std::strlen(body)) + "\r\n" + headers + "\r\n" + body;
}
template <typename Store>
bool store(HttpResponseCache<Store>& cache,
           const HttpCache::Key& request,
           const std::string& wire,
           u32 ttl = 60,
           u64 time = 1000000) {
    u8 output[HttpCache::kMaxResponse];
    i64 written = 0;
    HttpCache::Token token;
    if (cache.begin(request, ttl, time, true, output, sizeof(output), &written, token) !=
        HttpCache::Result::Miss)
        return false;
    return cache.commit(token, reinterpret_cast<const u8*>(wire.data()), wire.size(), time, kWall);
}
template <typename Store>
HttpCache::Result lookup(HttpResponseCache<Store>& cache,
                         const HttpCache::Key& request,
                         u64 now,
                         std::string* wire = nullptr) {
    u8 output[HttpCache::kMaxResponse];
    i64 written = 0;
    HttpCache::Token token;
    auto result = cache.begin(request, 60, now, true, output, sizeof(output), &written, token);
    if (wire) wire->assign(reinterpret_cast<const char*>(output), written);
    cache.cancel(token);
    return result;
}
}  // namespace

TEST(http_cache, hit_age_expiry_and_owned_copy) {
    auto cache = rut::make_mapped<HttpCache>();
    auto request = key();
    REQUIRE(request.eligible);
    REQUIRE(store(*cache, request, response()));
    std::string wire;
    CHECK(lookup(*cache, request, 4000000, &wire) == HttpCache::Result::Hit);
    CHECK(wire.find("Age: 3\r\n") != std::string::npos);
    CHECK(wire.ends_with("hello"));
    cache->invalidate_host(request.config, request.host);
    CHECK(wire.ends_with("hello"));  // no cache view retained by downstream I/O
    CHECK(lookup(*cache, request, 4000000) == HttpCache::Result::Miss);
    REQUIRE(store(*cache, request, response()));
    CHECK(lookup(*cache, request, 60999999) == HttpCache::Result::Hit);
    CHECK(lookup(*cache, request, 61000000) == HttpCache::Result::Miss);
    CHECK(lookup(*cache, request, 999999) == HttpCache::Result::Miss);
}
TEST(http_cache, conditional_get_weak_match_and_no_fill_on_miss) {
    auto cache = rut::make_mapped<HttpCache>();
    REQUIRE(store(*cache,
                  key(),
                  response("Cache-Control: max-age=60\r\nETag: \"a,b\"\r\nContent-Location: "
                           "/asset\r\nVary: Accept-Language\r\n")));
    std::string wire;
    CHECK(lookup(*cache, key("If-None-Match: W/\"a,b\"\r\n"), 2000000, &wire) ==
          HttpCache::Result::NotModified);
    CHECK(wire.starts_with("HTTP/1.1 304 Not Modified\r\n"));
    CHECK(wire.find("ETag: \"a,b\"\r\n") != std::string::npos);
    CHECK(wire.find("Content-Location: /asset\r\n") != std::string::npos);
    CHECK(wire.find("Age: 1\r\n") != std::string::npos);
    CHECK(wire.find("Content-Length:") == std::string::npos);
    CHECK(wire.ends_with("\r\n\r\n"));
    CHECK(lookup(*cache, key("If-None-Match: \"other\"\r\n"), 2000000, &wire) ==
          HttpCache::Result::Hit);
    CHECK(wire.ends_with("hello"));
    CHECK(lookup(*cache, key("If-None-Match: \"A,b\"\r\n"), 2000000) == HttpCache::Result::Hit);
    CHECK(lookup(*cache, key("If-None-Match: \"a,b\"\r\n"), 61000000) == HttpCache::Result::Bypass);
    CHECK(lookup(*cache,
                 key("If-None-Match: \"a,b\"\r\nCache-Control: only-if-cached\r\n"),
                 61000000) == HttpCache::Result::OnlyCachedMiss);
    auto request = key("If-None-Match: \"x\"\r\n", 1, "/missing");
    u8 output[HttpCache::kMaxResponse];
    i64 written = 0;
    HttpCache::Token token;
    CHECK(cache->begin(request, 60, 2000000, true, output, sizeof(output), &written, token) ==
          HttpCache::Result::Bypass);
    CHECK_EQ(token.generation, 0u);
    CHECK(!cache->pending(token));
}

TEST(http_cache, conditional_invalid_validators_and_vary_bypass) {
    auto cache = rut::make_mapped<HttpCache>();
    const std::string maximum = "If-None-Match: \"" + std::string(1022, 'x') + "\"\r\n";
    const std::string oversized = "If-None-Match: \"" + std::string(1023, 'x') + "\"\r\n";
    CHECK(key(maximum.c_str()).eligible);
    CHECK(!key(oversized.c_str()).eligible);
    CHECK(!key("If-None-Match: *\r\n").eligible);
    CHECK(!key("If-None-Match: \"a\", \"b\"\r\n").eligible);
    CHECK(!key("If-None-Match: \"a\"\r\nIf-None-Match: \"a\"\r\n").eligible);
    CHECK(!key("If-Modified-Since: Mon, 26 Oct 2026 00:00:00 GMT\r\n").eligible);
    CHECK(!store(*cache, key(), response("Vary: If-None-Match\r\n")));
    for (const char* headers : {"Cache-Control: max-age=60\r\n",
                                "Cache-Control: max-age=60\r\nETag: invalid\r\n",
                                "Cache-Control: max-age=60\r\nETag: \"a\"\r\nETag: \"a\"\r\n"}) {
        auto request = key();
        cache->invalidate_host(request.config, request.host);
        REQUIRE(store(*cache, request, response(headers)));
        CHECK(lookup(*cache, key("If-None-Match: \"a\"\r\n"), 2000000) ==
              HttpCache::Result::Bypass);
        CHECK(lookup(*cache,
                     key("If-None-Match: \"a\"\r\nCache-Control: only-if-cached\r\n"),
                     2000000) == HttpCache::Result::OnlyCachedMiss);
    }
    auto request = key();
    cache->invalidate_host(request.config, request.host);
    REQUIRE(store(*cache, request, response("Cache-Control: max-age=60\r\nETag: W/\"a\"\r\n")));
    CHECK(lookup(*cache, key("If-None-Match: \"a\"\r\n"), 2000000) ==
          HttpCache::Result::NotModified);
}

TEST(http_cache, credentials_ranges_conditionals_and_controls_bypass) {
    const char* denied[] = {"Authorization: Bearer secret\r\n",
                            "X-API-Key: secret\r\n",
                            "authorization:\r\n",
                            "Cookie: a=b\r\n",
                            "Proxy-Authorization: x\r\n",
                            "Range: bytes=0-3\r\n",
                            "If-None-Match: x\r\n",
                            "Cache-Control: no-store\r\n",
                            "Cache-Control: no-cache\r\n",
                            "Pragma: no-cache\r\n",
                            "Cache-Control: max-age=1, max-age=2\r\n",
                            "Transfer-Encoding: chunked\r\n",
                            "Content-Length: 1\r\n"};
    for (const char* headers : denied) CHECK(!key(headers).eligible);
}
TEST(http_cache, cache_control_age_date_and_vary_are_not_ignored) {
    auto cache = rut::make_mapped<HttpCache>();
    const char* denied[] = {"Cache-Control: private\r\n",
                            "Content-Length: 4\r\n",
                            "Transfer-Encoding: identity\r\n",
                            "Upgrade: websocket\r\n",
                            "Cache-Control: no-store\r\n",
                            "Cache-Control: no-cache\r\n",
                            "Set-Cookie: a=b\r\n",
                            "Vary: *\r\n",
                            "Vary: Cache-Control\r\n",
                            "Cache-Control: max-age=0\r\n",
                            "Cache-Control: max-age=1, max-age=2\r\n",
                            "Cache-Control: max-age=-1\r\n",
                            "Age: 60\r\n",
                            "Age: 9999999999999999999999999\r\n",
                            "Connection: cache-control\r\n",
                            "Date: invalid\r\n",
                            "Expires: Sun, 25 Oct 2026 00:00:00 GMT\r\n"};
    for (const char* headers : denied) CHECK(!store(*cache, key(), response(headers)));
    REQUIRE(store(*cache, key(), response("Cache-Control: max-age=60, s-maxage=5\r\nAge: 2\r\n")));
    CHECK(lookup(*cache, key(), 3999999) == HttpCache::Result::Hit);
    CHECK(lookup(*cache, key(), 4000000) == HttpCache::Result::Miss);
}
TEST(http_cache, expires_across_leap_day_uses_calendar_seconds) {
    constexpr u64 kLeapWall = 951868799ull * 1000000;  // Tue, 29 Feb 2000 23:59:59 GMT
    const char wire[] =
        "HTTP/1.1 200 OK\r\n"
        "Date: Tue, 29 Feb 2000 23:59:59 GMT\r\n"
        "Expires: Wed, 01 Mar 2000 00:00:01 GMT\r\n"
        "Content-Length: 1\r\n\r\nx";
    HttpCachePolicy::Fill fill{};
    fill.ttl = 60;
    HttpCachePolicy::Record record{};
    REQUIRE(HttpCachePolicy::prepare_record(
        fill, reinterpret_cast<const u8*>(wire), sizeof(wire) - 1, 0, kLeapWall, record));
    CHECK_EQ(record.expires_us, 2000000u);
}
TEST(http_cache, cache_control_max_age_saturates_without_narrowing_wrap) {
    const auto max = key("Cache-Control: max-age=4294967295\r\n");
    const auto just_over = key("Cache-Control: max-age=4294967296\r\n");
    const auto long_over =
        key("Cache-Control: max-age=999999999999999999999999999999999999999999999999999999\r\n");
    CHECK(max.eligible);
    CHECK(just_over.eligible);
    CHECK(long_over.eligible);
    CHECK_EQ(max.max_age.value(), UINT32_MAX);
    CHECK_EQ(just_over.max_age.value(), UINT32_MAX);
    CHECK_EQ(long_over.max_age.value(), UINT32_MAX);
}
TEST(http_cache, variants_hosts_queries_routes_and_configurations_are_isolated) {
    auto cache = rut::make_mapped<HttpCache>();
    auto first = key("Accept-Language: en\r\n");
    REQUIRE(store(*cache, first, response("Vary: Accept-Language\r\n")));
    CHECK(lookup(*cache, first, 1000000) == HttpCache::Result::Hit);
    CHECK(lookup(*cache, key("Accept-Language: fr\r\n"), 1000000) == HttpCache::Result::Miss);
    CHECK(lookup(*cache, key("Accept-Language: en\r\n", 2), 1000000) == HttpCache::Result::Miss);
    CHECK(lookup(*cache, key("Accept-Language: en\r\n", 1, "/asset?q=1"), 1000000) ==
          HttpCache::Result::Miss);
    CHECK(lookup(*cache, key("Accept-Language: en\r\n", 1, "/asset", 1), 1000000) ==
          HttpCache::Result::Miss);
    auto collision = key("Accept-Language: xx\r\n");
    collision.hash = first.hash;
    CHECK(lookup(*cache, collision, 1000000) == HttpCache::Result::Miss);
}
TEST(http_cache, request_freshness_and_only_if_cached) {
    auto cache = rut::make_mapped<HttpCache>();
    REQUIRE(store(*cache, key(), response()));
    CHECK(lookup(*cache, key("Cache-Control: max-age=1\r\n"), 2000001) == HttpCache::Result::Miss);
    CHECK(lookup(*cache, key("Cache-Control: min-fresh=60\r\n"), 1000001) ==
          HttpCache::Result::Miss);
    CHECK(lookup(*cache, key("Cache-Control: only-if-cached\r\n"), 2000000) ==
          HttpCache::Result::Hit);
    CHECK(lookup(*cache, key("Cache-Control: only-if-cached\r\n", 1, "/missing"), 2000000) ==
          HttpCache::Result::OnlyCachedMiss);
}
TEST(http_cache, incomplete_cancelled_evicted_and_invalidated_fills_cannot_publish) {
    auto cache = rut::make_mapped<HttpCache>();
    u8 out[HttpCache::kMaxResponse];
    i64 written;
    HttpCache::Token token;
    auto request = key();
    REQUIRE(cache->begin(request, 60, 1, true, out, sizeof(out), &written, token) ==
            HttpCache::Result::Miss);
    const auto wire = response();
    CHECK(!cache->commit(token,
                         reinterpret_cast<const u8*>(wire.data()),
                         test::checked_test_difference<i64>(wire.size(), 1),
                         1,
                         kWall));
    REQUIRE(cache->begin(request, 60, 1, true, out, sizeof(out), &written, token) ==
            HttpCache::Result::Miss);
    cache->invalidate_host(request.config, request.host);
    CHECK(!cache->commit(token, reinterpret_cast<const u8*>(wire.data()), wire.size(), 1, kWall));
    REQUIRE(cache->begin(request, 60, 1, true, out, sizeof(out), &written, token) ==
            HttpCache::Result::Miss);
    cache->cancel(token);
    CHECK(!cache->commit(token, reinterpret_cast<const u8*>(wire.data()), wire.size(), 1, kWall));
    REQUIRE(cache->begin(request, 60, 1, true, out, sizeof(out), &written, token) ==
            HttpCache::Result::Miss);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < MemoryHttpCacheStore::kCapacity + 1;
         ++i) {
        auto another = request;
        another.bytes[0] = test::checked_test_sum<char>(i.to<unsigned>(), 1);
        HttpCache::Token ignored;
        [[maybe_unused]] const auto result =
            cache->begin(another, 60, 1, true, out, sizeof(out), &written, ignored);
    }
    CHECK(!cache->commit(token, reinterpret_cast<const u8*>(wire.data()), wire.size(), 1, kWall));
}
TEST(http_cache, response_delay_ttl_cap_and_overflow) {
    auto cache = rut::make_mapped<HttpCache>();
    auto request = key();
    u8 out[HttpCache::kMaxResponse];
    i64 written;
    HttpCache::Token token;
    const auto wire = response();
    REQUIRE(cache->begin(request, 5, 1000000, true, out, sizeof(out), &written, token) ==
            HttpCache::Result::Miss);
    REQUIRE(cache->commit(
        token, reinterpret_cast<const u8*>(wire.data()), wire.size(), 3500000, kWall));
    CHECK(lookup(*cache, request, 5999999) == HttpCache::Result::Hit);
    CHECK(lookup(*cache, request, 6000000) == HttpCache::Result::Miss);
    REQUIRE(cache->begin(request, 60, ~u64{0} - 1, true, out, sizeof(out), &written, token) ==
            HttpCache::Result::Miss);
    CHECK(!cache->commit(
        token, reinterpret_cast<const u8*>(wire.data()), wire.size(), ~u64{0} - 1, kWall));
}

namespace {
// Exercise the policy without the memory store's layout or generation counter.
struct UnavailableStore : HttpCacheStorage {
    bool find(KeyView, Record&) const { return false; }
    Token reserve(KeyView, i64, u64) { return {}; }
    bool inspect(Token, Fill&) const { return false; }
    bool publish(Token, const Record&) { return false; }
    void cancel(Token) {}
    void discard(Token) {}
    void invalidate_host(u64, u64) {}
};
// An independent read-only backend with no slots or memory-store inheritance.
struct SnapshotStore : UnavailableStore {
    bool find(KeyView view, Record& record) const {
        const auto expected = key();
        if (view.config != expected.config || view.hash != expected.hash ||
            view.len != expected.len || std::memcmp(view.bytes, expected.bytes, view.len) != 0)
            return false;
        static constexpr u8 kWire[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        record = {View::borrowed(kWire, sizeof(kWire) - 1), 1000000, 6000000, 2000000};
        return true;
    }
};
struct RejectingStore : MemoryHttpCacheStore {
    bool publish(Token, const Record&) { return false; }
};
}  // namespace

TEST(http_cache, unavailable_storage_bypasses_origin_except_only_if_cached) {
    HttpResponseCache<UnavailableStore> cache;
    CHECK(lookup(cache, key(), 1000000) == HttpCache::Result::Bypass);
    CHECK(lookup(cache, key("Cache-Control: only-if-cached\r\n"), 1000000) ==
          HttpCache::Result::OnlyCachedMiss);
    CHECK(!store(cache, key(), response()));
    CHECK(!cache.pending({}));
    cache.cancel({});
    cache.invalidate_host(1, 1);
}
TEST(http_cache, alternative_storage_uses_the_same_http_freshness_and_serialization) {
    HttpResponseCache<SnapshotStore> cache;
    std::string wire;
    CHECK(lookup(cache, key(), 3000000, &wire) == HttpCache::Result::Hit);
    CHECK(wire.ends_with("hello") && wire.find("Age: 4\r\n") != std::string::npos);
    const auto request = key();
    HttpCacheStorage::Record record;
    REQUIRE(SnapshotStore{}.find(
        {request.bytes, request.len, request.hash, request.config, request.host}, record));
    u8 output[128]{};
    i64 written = -1;
    CHECK_FALSE(
        HttpCachePolicy::read_response(request, record, 3000000, true, output, -1, &written));
    CHECK_EQ(written, 0);
    REQUIRE(HttpCachePolicy::read_response(
        request, record, 3000000, true, output, sizeof(output), &written));
    const i64 exact = written;
    REQUIRE(exact > 0);
    CHECK_FALSE(HttpCachePolicy::read_response(request,
                                               record,
                                               3000000,
                                               true,
                                               output,
                                               test::checked_test_difference<i64>(exact, 1),
                                               &written));
    CHECK_EQ(written, 0);
    REQUIRE(
        HttpCachePolicy::read_response(request, record, 3000000, true, output, exact, &written));
    CHECK_EQ(written, exact);
    CHECK(lookup(cache, key(), 6000000) == HttpCache::Result::Bypass);
    CHECK(lookup(cache, key("Cache-Control: max-age=1\r\n"), 3000000) == HttpCache::Result::Bypass);
    CHECK(lookup(cache, key("Cache-Control: only-if-cached\r\n"), 6000000) ==
          HttpCache::Result::OnlyCachedMiss);
}
TEST(http_cache, max_age_age_text_and_exact_output_capacity) {
    static constexpr u8 kWire[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    const auto request = key();
    const HttpCacheStorage::Record record{
        View::borrowed(kWire, (range_constant<sizeof(kWire)>() - range_constant<1>()).value()),
        123,
        124,
        u64{UINT32_MAX} * 1'000'000ull};
    u8 probe[HttpCacheStorage::kMaxResponse]{};
    i64 exact = -1;
    REQUIRE(HttpCachePolicy::read_response(
        request, record, record.stored_us, true, probe, sizeof(probe), &exact));
    REQUIRE(exact > 0);
    const std::string wire(reinterpret_cast<const char*>(probe), exact);
    CHECK(wire.find("Age: 4294967295\r\n") != std::string::npos);

    struct Output {
        u8 before;
        u8 bytes[HttpCacheStorage::kMaxResponse];
        u8 after;
    } output{'L', {}, 'R'};
    std::memset(output.bytes, 0xa5, sizeof(output.bytes));
    i64 written = -1;
    REQUIRE(HttpCachePolicy::read_response(
        request, record, record.stored_us, true, output.bytes, exact, &written));
    CHECK_EQ(written, exact);
    CHECK_EQ(output.before, 'L');
    CHECK_EQ(output.after, 'R');
    CHECK_EQ(output.bytes[exact], 0xa5u);

    std::memset(output.bytes, 0xa5, sizeof(output.bytes));
    written = -1;
    CHECK_FALSE(HttpCachePolicy::read_response(request,
                                               record,
                                               record.stored_us,
                                               true,
                                               output.bytes,
                                               test::checked_test_difference<i64>(exact, 1),
                                               &written));
    CHECK_EQ(written, 0);
    CHECK_EQ(output.before, 'L');
    CHECK_EQ(output.after, 'R');
    CHECK_EQ(output.bytes[test::checked_test_difference<i64>(exact, 1)], 0xa5u);
    CHECK_EQ(output.bytes[exact], 0xa5u);
}
TEST(http_cache, header_range_reaches_last_slot_and_rejects_truncation) {
    const auto make_wire = [](i64 custom_headers) {
        std::string wire = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n";
        checked_index_range<kMaxHeaders> indices;
        if (!checked_index_range<kMaxHeaders>::try_make(custom_headers, &indices))
            return std::string{};
        for (const auto index : indices)
            wire += "X-Cache-" + std::to_string(index.index()) + ": v\r\n";
        wire += "\r\nhello";
        return wire;
    };
    const auto request = key();
    constexpr i64 kExactCustom = range_constant<kMaxHeaders - 1>().value();
    constexpr i64 kTruncatedCustom = range_constant<kMaxHeaders>().value();
    const auto exact_wire = make_wire(kExactCustom);
    range_int<1, HttpCacheStorage::kMaxResponse + 1> exact_length;
    REQUIRE(exact_length.try_set(exact_wire.size()));
    const HttpCacheStorage::Record exact_record{
        View::borrowed(reinterpret_cast<const u8*>(exact_wire.data()), exact_length.value()),
        100,
        200,
        0};
    u8 output[HttpCacheStorage::kMaxResponse]{};
    i64 written = -1;
    REQUIRE(HttpCachePolicy::read_response(
        request, exact_record, 100, true, output, sizeof(output), &written));
    const std::string exact_text(reinterpret_cast<const char*>(output), written);
    const std::string last_header =
        "X-Cache-" + std::to_string(range_constant<kMaxHeaders - 2>().value()) + ": v\r\n";
    CHECK(exact_text.find(last_header) != std::string::npos);

    const auto truncated_wire = make_wire(kTruncatedCustom);
    range_int<1, HttpCacheStorage::kMaxResponse + 1> truncated_length;
    REQUIRE(truncated_length.try_set(truncated_wire.size()));
    const HttpCacheStorage::Record truncated_record{
        View::borrowed(reinterpret_cast<const u8*>(truncated_wire.data()),
                       truncated_length.value()),
        100,
        200,
        0};
    written = -1;
    CHECK_FALSE(HttpCachePolicy::read_response(
        request, truncated_record, 100, true, output, sizeof(output), &written));
    CHECK_EQ(written, 0);
}
TEST(http_cache, invalid_storage_records_cannot_read_past_the_payload) {
    const u8 truncated[] = "HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nhello";
    u8 output[HttpCache::kMaxResponse];
    i64 written;
    HttpCacheStorage::Record record{
        View::borrowed(truncated, sizeof(truncated) - 1), 1, 10000000, 0};
    CHECK(!HttpCachePolicy::read_response(
        key(), record, 100, true, output, sizeof(output), &written));
    record.response = View{};
    CHECK(!HttpCachePolicy::read_response(
        key(), record, 100, true, output, sizeof(output), &written));
    record.response = View::borrowed(truncated, HttpCache::kMaxResponse + 1);
    CHECK(!HttpCachePolicy::read_response(
        key(), record, 100, true, output, sizeof(output), &written));
}
TEST(http_cache, rejected_storage_write_cannot_leave_a_published_response) {
    auto cache = rut::make_mapped<HttpResponseCache<RejectingStore>>();
    CHECK(!store(*cache, key(), response()));
    CHECK(lookup(*cache, key(), 1000000) == HttpCache::Result::Miss);
}
TEST(http_cache, storage_owns_bytes_and_rejects_stale_operations) {
    auto storage = rut::make_mapped<MemoryHttpCacheStore>();
    char bytes[] = "key";
    HttpCacheStorage::KeyView view{bytes, 3, 42, 1, 2};
    CHECK_EQ(storage->reserve(view, -1, 100).generation, 0u);
    CHECK_EQ(storage->reserve(view, i64{UINT32_MAX} + 1, 100).generation, 0u);
    const auto token = storage->reserve(view, 30, 100);
    HttpCacheStorage::Fill fill;
    REQUIRE(storage->inspect(token, fill));
    CHECK(fill.ttl == 30 && fill.started_us == 100);
    bytes[0] = 'x';
    u8 payload[] = {1, 2, 3};
    const HttpCacheStorage::Record record{View::borrowed(payload, 3), 200, 300, 0};
    REQUIRE(storage->publish(token, record));
    payload[0] = 9;
    view.bytes = "key";  // Lookup remains valid after the caller reuses its key buffer.
    HttpCacheStorage::Record found;
    REQUIRE(storage->find(view, found));
    CHECK(found.response.valid() && found.response.data()[0] == 1 && found.response.len() == 3);
    CHECK(!storage->inspect(token, fill));
    CHECK(!storage->publish(token, record));
    const auto replacement = storage->reserve(view, 30, 400);
    storage->cancel(token);
    storage->discard(token);
    CHECK(storage->inspect(replacement, fill));
    REQUIRE(storage->find(view, found));
    storage->cancel(replacement);
    CHECK(!storage->inspect(replacement, fill));
    REQUIRE(storage->find(view, found));
    const auto invalidated = storage->reserve(view, 30, 500);
    storage->invalidate_host(1, 2);
    CHECK(!storage->find(view, found));
    CHECK(!storage->inspect(invalidated, fill));
    CHECK(!storage->publish(invalidated, record));
    const auto current = storage->reserve(view, 30, 600);
    storage->cancel(invalidated);
    storage->discard(invalidated);
    CHECK(storage->inspect(current, fill));
    CHECK(storage->publish(current, record));
    const auto discarded = storage->reserve(view, 30, 700);
    storage->discard(discarded);
    CHECK(!storage->find(view, found));
}
int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(http_cache, buffered_length_checks_exact_limit_before_publication) {
    constexpr u32 cap = HttpCacheStorage::kMaxResponse - 256;
    char wire[128]{};
    const int header_len =
        std::snprintf(wire, sizeof(wire), "HTTP/1.1 200 OK\r\nContent-Length: %05u\r\n\r\n", 0u);
    REQUIRE(header_len > 0);
    const u32 bounded_header_len = range_int{header_len}.max(range_int<0, 1>{}).to<u32>();
    const auto body_len = (range_constant<cap>() - range_int{bounded_header_len})
                              .max(range_constant<0>())
                              .to<unsigned>();
    REQUIRE(std::snprintf(
                wire, sizeof(wire), "HTTP/1.1 200 OK\r\nContent-Length: %05u\r\n\r\n", body_len) ==
            header_len);
    i64 total = 99;
    CHECK(!HttpCachePolicy::response_can_buffer(reinterpret_cast<const u8*>(wire), -1, &total));
    CHECK_EQ(total, 99);
    CHECK(!HttpCachePolicy::response_can_buffer(
        reinterpret_cast<const u8*>(wire), 1LL << 32, &total));
    CHECK_EQ(total, 99);
    CHECK(HttpCachePolicy::response_can_buffer(
        reinterpret_cast<const u8*>(wire), header_len, &total));
    CHECK_EQ(total, cap);
    REQUIRE(std::snprintf(wire,
                          sizeof(wire),
                          "HTTP/1.1 200 OK\r\nContent-Length: %05u\r\n\r\n",
                          test::checked_test_sum(body_len, 1)) == header_len);
    total = 99;
    CHECK(!HttpCachePolicy::response_can_buffer(
        reinterpret_cast<const u8*>(wire), header_len, &total));
    CHECK_EQ(total, 99u);
    constexpr char negative[] = "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n";
    CHECK(!HttpCachePolicy::response_can_buffer(
        reinterpret_cast<const u8*>(negative), sizeof(negative) - 1, &total));
    CHECK_EQ(total, 99u);
}

TEST(http_cache, configurable_store_capacity_and_high_tokens) {
    MappedArray<MemoryHttpCacheStore> stores;
    REQUIRE(stores.init(1));
    auto& store = stores[0];
    CHECK(!store.init(3));
    CHECK(!store.init(5));
    CHECK(!store.init(2048));
    REQUIRE(store.init(1024));
    CHECK(!store.init(64));
    HttpCacheStorage::KeyView key{"key", 3, 255, 1, 2};
    auto token = store.reserve(key, 10, 1);
    CHECK(token.slot >= 1020);
    HttpCacheStorage::Fill fill;
    REQUIRE(store.inspect(token, fill));
    store.cancel(token);
    CHECK(!store.inspect(token, fill));
    token = store.reserve(key, 10, 1);
    store.invalidate_host(1, 2);
    CHECK(!store.inspect(token, fill));
    HttpCacheStorage::Token invalid{1, 1024};
    CHECK(!store.inspect(invalid, fill));
}

TEST(http_cache, four_way_conflict_evicts_oldest) {
    MappedArray<MemoryHttpCacheStore> stores;
    REQUIRE(stores.init(1));
    auto& store = stores[0];
    REQUIRE(store.init(4));
    const u8 payload[] = {1};
    const HttpCacheStorage::Record record{View::borrowed(payload, 1), 1, 2, 0};
    const char* keys[] = {"0", "1", "2", "3", "4"};
    for (auto i = range_int<0, 6>::constant<0>(); i < 5; ++i) {
        HttpCacheStorage::KeyView key{keys[i.index()], 1, i.to_u64(), 1, 2};
        REQUIRE(store.publish(store.reserve(key, 10, 1), record));
    }
    HttpCacheStorage::Record found;
    for (auto i = range_int<0, 6>::constant<0>(); i < 5; ++i) {
        HttpCacheStorage::KeyView key{keys[i.index()], 1, i.to_u64(), 1, 2};
        CHECK(store.find(key, found) == (i != 0));
    }
}
