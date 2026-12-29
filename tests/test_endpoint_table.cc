#include "rut/common/checked_index_range.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/runtime/endpoint_table.h"
#include "rut/runtime/mapped_array.h"
#include "test.h"
#include <atomic>
#include <utility>

#include <arpa/inet.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace rut;

namespace {

[[nodiscard]] u64 to_u64_len(i64 value) noexcept {
    range_int<0, __int128_t{kMaxEndpointSnapshotFileBytes} + 1> checked{};
    if (!checked.try_set(value)) return 0u;
    return checked.to_u64();
}

[[nodiscard]] u16 port_offset(u16 base, u64 delta) noexcept {
    range_int<0, 65536> total{};
    if (!total.try_set((range_int{base} + bounded_remainder<1000>(delta)).value())) return base;
    return total.to<u16>();
}

[[nodiscard]] bool write_all_file(const char* path, const u8* data, u64 len) {
    range_int<0, __int128_t{kMaxEndpointSnapshotFileBytes} + 1> total{};
    if (!total.try_set(len)) return false;
    const int kFd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (kFd < 0) return false;
    range_int<0, __int128_t{kMaxEndpointSnapshotFileBytes} + 1> written{};
    while (written.value() < total.value()) {
        range_int<1, __int128_t{kMaxEndpointSnapshotFileBytes} + 1> remaining{};
        if (!remaining.try_set((total - written).value())) {
            [[maybe_unused]] const int kClosed = close(kFd);
            return false;
        }
        const ssize_t kN = write(kFd, data + written.index(), remaining.to_u64());
        if (kN <= 0) {
            [[maybe_unused]] const int kClosed = close(kFd);
            return false;
        }
        range_int<1, __int128_t{kMaxEndpointSnapshotFileBytes} + 1> chunk{};
        if (!chunk.try_set(kN) || !written.try_set((written + chunk).value())) {
            [[maybe_unused]] const int kClosed = close(kFd);
            return false;
        }
    }
    return close(kFd) == 0;
}

[[nodiscard]] MappedUnique<EndpointTableSnapshot> make_valid_snapshot(u64 generation,
                                                                      u16 port_base) {
    const u8 kV4[4] = {10, 0, 1, 7};
    const u8 kV6[16] = {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0x42};
    EndpointAddr eps[2]{
        EndpointAddr::make_ipv4(kV4, port_base, 100u, 1u, 0u),
        EndpointAddr::make_ipv6(kV6, port_offset(port_base, 1u), 200u, 2u, 0u),
    };
    EndpointGroupSlice groups[1]{
        {.upstream_id = 42, .offset = 0, .count = 2},
    };
    u8 buf[512]{};
    auto encoded = encode_endpoint_snapshot(generation, groups, 1, eps, 2, buf, sizeof(buf));
    if (!encoded) return {};
    auto loaded = load_endpoint_snapshot_from_bytes(buf, to_u64_len(encoded.value()));
    if (!loaded) return {};
    return loaded.value().take();
}

struct ReaderContext {
    EndpointTableStore* store = nullptr;
    std::atomic<bool>* stop = nullptr;
    std::atomic<u64> quiescent_count{0};
    std::atomic<u64> reads_completed{0};
    std::atomic<bool> failed{false};
};

[[nodiscard]] void* reader_thread_main(void* arg) {
    auto* ctx = reinterpret_cast<ReaderContext*>(arg);
    u64 last_gen = 0;
    while (!ctx->stop->load(std::memory_order_acquire)) {
        const EndpointTableSnapshot* snap = ctx->store->acquire();
        if (snap != nullptr) {
            const u64 kGen = snap->generation;
            if (kGen < last_gen) {
                ctx->failed.store(true, std::memory_order_release);
                break;
            }
            last_gen = kGen;
            const EndpointAddr* eps = nullptr;
            i64 count = 0;
            if (!snap->find_group(42, &eps, &count) || count != 2 || eps == nullptr) {
                ctx->failed.store(true, std::memory_order_release);
                break;
            }
            const u16 kExpectedPort = port_offset(10000u, kGen);
            if (eps[0].port != kExpectedPort || eps[1].port != port_offset(kExpectedPort, 1u)) {
                ctx->failed.store(true, std::memory_order_release);
                break;
            }
            ctx->reads_completed.fetch_add(1u, std::memory_order_relaxed);
        }
        ctx->quiescent_count.fetch_add(1u, std::memory_order_release);
    }
    ctx->quiescent_count.fetch_add(1u, std::memory_order_release);
    return nullptr;
}

}  // namespace

TEST(endpoint_table, dual_stack_encode_decode_lookup_and_sockaddr) {
    const u8 kIp4[4] = {10, 244, 3, 19};
    const u8 kIp6[16] = {0x20,
                         0x01,
                         0x0d,
                         0xb8,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x09};

    EndpointAddr endpoints[3]{
        EndpointAddr::make_ipv4(kIp4, 8080u, 100u, 1u, 0u),
        EndpointAddr::make_ipv6(kIp6, 8443u, 250u, 2u, std::to_underlying(EndpointFlags::Draining)),
        EndpointAddr::make_ipv4(
            kIp4, 9090u, 50u, 1u, std::to_underlying(EndpointFlags::Terminating)),
    };
    EndpointGroupSlice groups[2]{
        {.upstream_id = 10, .offset = 0, .count = 2},
        {.upstream_id = 25, .offset = 2, .count = 1},
    };

    u8 buf[1024]{};
    auto enc = encode_endpoint_snapshot(7u, groups, 2, endpoints, 3, buf, sizeof(buf));
    CHECK(enc.has_value());
    CHECK_EQ(enc.value(), endpoint_snapshot_encoded_size(2, 3));

    auto loaded = load_endpoint_snapshot_from_bytes(buf, to_u64_len(enc.value()));
    CHECK(loaded.has_value());
    const EndpointTableSnapshot* snap = loaded.value().get();
    CHECK_EQ(snap->generation, 7u);
    CHECK_EQ(snap->group_count, 2);
    CHECK_EQ(snap->endpoint_count, 3);

    const EndpointAddr* found = nullptr;
    i64 count = 0;
    CHECK(snap->find_group(10, &found, &count));
    CHECK_EQ(count, 2);
    CHECK(found != nullptr);
    CHECK_EQ(std::to_underlying(found[0].family), std::to_underlying(EndpointFamily::IPv4));
    CHECK_EQ(found[0].port, 8080u);
    CHECK_EQ(found[0].weight, 100u);
    CHECK_EQ(found[0].zone_id, 1u);
    CHECK(found[0].is_eligible());

    CHECK_EQ(std::to_underlying(found[1].family), std::to_underlying(EndpointFamily::IPv6));
    CHECK_EQ(found[1].port, 8443u);
    CHECK_EQ(found[1].weight, 250u);
    CHECK_EQ(found[1].zone_id, 2u);
    CHECK(found[1].is_draining());
    CHECK(!found[1].is_eligible());

    // sockaddr conversions for IPv4 and IPv6
    sockaddr_storage ss4{};
    i64 len4 = 0;
    CHECK(found[0].to_sockaddr(&ss4, &len4));
    CHECK_EQ(len4, range_constant<sizeof(sockaddr_in)>().value());
    sockaddr_in sin4{};
    CHECK(found[0].to_sockaddr_in(&sin4));
    CHECK_EQ(sin4.sin_family, AF_INET);
    CHECK_EQ(ntohs(sin4.sin_port), 8080u);
    CHECK_EQ(memcmp(&sin4.sin_addr, kIp4, 4u), 0);
    sockaddr_in6 wrong6{};
    CHECK(!found[0].to_sockaddr_in6(&wrong6));

    sockaddr_storage ss6{};
    i64 len6 = 0;
    CHECK(found[1].to_sockaddr(&ss6, &len6));
    CHECK_EQ(len6, range_constant<sizeof(sockaddr_in6)>().value());
    sockaddr_in6 sin6{};
    CHECK(found[1].to_sockaddr_in6(&sin6));
    CHECK_EQ(sin6.sin6_family, AF_INET6);
    CHECK_EQ(ntohs(sin6.sin6_port), 8443u);
    CHECK_EQ(memcmp(&sin6.sin6_addr, kIp6, 16u), 0);
    sockaddr_in wrong4{};
    CHECK(!found[1].to_sockaddr_in(&wrong4));

    // Identity equality compares (family, addr, port) only, ignoring weight/zone/flags.
    EndpointAddr same_id = EndpointAddr::make_ipv4(
        kIp4, 8080u, 999u, 9u, std::to_underlying(EndpointFlags::Terminating));
    CHECK(found[0] == same_id);
    CHECK(found[0].same_identity(same_id));
    EndpointAddr diff_port = EndpointAddr::make_ipv4(kIp4, 8081u, 100u, 1u, 0u);
    CHECK(found[0] != diff_port);
    CHECK(found[0] != found[1]);

    // Missing group lookup
    CHECK(!snap->find_group(999, &found, &count));
    CHECK(found == nullptr);
    CHECK_EQ(count, 0);
}

TEST(endpoint_table, scale_256_plus_endpoints_and_256_plus_upstreams) {
    constexpr i64 kGroups = 300;
    constexpr i64 kLargeGroupEps = 300;
    constexpr i64 kTotalEps = kLargeGroupEps + (kGroups - 1);

    MappedArray<EndpointGroupSlice> groups{};
    MappedArray<EndpointAddr> endpoints{};
    using MappedSize = decltype(groups.size());
    CHECK(groups.init(range_constant<kGroups>().to<MappedSize>()).has_value());
    CHECK(endpoints.init(range_constant<kTotalEps>().to<MappedSize>()).has_value());

    // Group 0 (upstream_id = 1000) has 300 endpoints (dual-stack).
    groups.data()[0] = {.upstream_id = 1000, .offset = 0, .count = kLargeGroupEps};
    constexpr auto kLargeGroupIndices =
        checked_index_range<kLargeGroupEps>::constant<kLargeGroupEps>();
    for (const auto i : kLargeGroupIndices) {
        const u64 kU = i.to_u64();
        const u8 kHi = bounded_remainder<256>(shift_right_bits<8u>(kU)).to<u8>();
        const u8 kLo = bounded_remainder<256>(kU).to<u8>();
        const u16 kZone = (bounded_remainder<3>(kU) + range_constant<1>()).to<u16>();
        if ((kU & 1u) == 0u) {
            const u8 kIp[4] = {10, 1, kHi, kLo};
            endpoints.data()[i.index()] =
                EndpointAddr::make_ipv4(kIp, port_offset(8000u, kU), 100u, kZone);
        } else {
            u8 ip6[16]{0xfd, 0x10};
            ip6[14] = kHi;
            ip6[15] = kLo;
            endpoints.data()[i.index()] =
                EndpointAddr::make_ipv6(ip6, port_offset(9000u, kU), 100u, kZone);
        }
    }

    // Remaining 299 groups (upstream_id = 1002, 1004, ..., 1598) each have 1 endpoint.
    constexpr auto kGroupIndices = checked_index_range<kGroups>::constant<kGroups>();
    for (const auto g : kGroupIndices) {
        if (g.value() == 0) continue;
        range_int<0, kTotalEps> ep_idx{};
        CHECK(ep_idx.try_set((range_constant<kLargeGroupEps>() + g - range_constant<1>()).value()));
        const u64 kGu = g.to_u64();
        const i64 kUpstreamId = (range_constant<1000>() + g * range_constant<2>()).value();
        groups.data()[g.index()] = {
            .upstream_id = kUpstreamId, .offset = ep_idx.value(), .count = 1};
        const u8 kIp[4] = {10,
                           2,
                           bounded_remainder<256>(shift_right_bits<8u>(kGu)).to<u8>(),
                           bounded_remainder<256>(kGu).to<u8>()};
        endpoints.data()[ep_idx.index()] =
            EndpointAddr::make_ipv4(kIp, port_offset(20000u, kGu), 1u, 1u);
    }

    const i64 kBufSize = endpoint_snapshot_encoded_size(kGroups, kTotalEps);
    range_int<0, __int128_t{kMaxEndpointSnapshotFileBytes} + 1> buf_size{};
    CHECK(buf_size.try_set(kBufSize));
    MappedArray<u8> buf{};
    CHECK(buf.init(buf_size.to<MappedSize>()).has_value());

    auto enc = encode_endpoint_snapshot(
        99u, groups.data(), kGroups, endpoints.data(), kTotalEps, buf.data(), buf_size.to_u64());
    CHECK(enc.has_value());
    CHECK_EQ(enc.value(), kBufSize);

    auto loaded = load_endpoint_snapshot_from_bytes(buf.data(), to_u64_len(enc.value()));
    CHECK(loaded.has_value());
    const EndpointTableSnapshot* snap = loaded.value().get();

    const EndpointAddr* eps = nullptr;
    i64 count = 0;
    CHECK(snap->find_group(1000, &eps, &count));
    CHECK_EQ(count, kLargeGroupEps);
    CHECK_EQ(eps[0].port, 8000u);
    CHECK_EQ(eps[299].port, 9299u);
    CHECK_EQ(std::to_underlying(eps[299].family), std::to_underlying(EndpointFamily::IPv6));

    for (const auto g : kGroupIndices) {
        if (g.value() == 0) continue;
        const auto kId = range_constant<1000>() + g * range_constant<2>();
        CHECK(snap->find_group(kId.value(), &eps, &count));
        CHECK_EQ(count, 1);
        CHECK_EQ(eps[0].port, port_offset(20000u, g.to_u64()));
        // Odd IDs in between must miss.
        CHECK(!snap->find_group((kId - range_constant<1>()).value(), &eps, &count));
    }
}

TEST(endpoint_table, zone_aware_filtering_and_flags) {
    const u8 kIp[4] = {10, 0, 0, 1};
    EndpointAddr eps[6]{
        EndpointAddr::make_ipv4(kIp, 8001u, 1u, 1u, 0u),
        EndpointAddr::make_ipv4(kIp, 8002u, 1u, 1u, std::to_underlying(EndpointFlags::Draining)),
        EndpointAddr::make_ipv4(kIp, 8003u, 1u, 1u, std::to_underlying(EndpointFlags::Terminating)),
        EndpointAddr::make_ipv4(kIp, 8004u, 1u, 1u, kValidEndpointFlagsMask),
        EndpointAddr::make_ipv4(kIp, 8005u, 1u, 1u, 0u),
        EndpointAddr::make_ipv4(kIp, 8006u, 1u, 2u, 0u),
    };

    CHECK_EQ(EndpointTableSnapshot::count_zone_eligible(eps, 6, 1u), 2);
    CHECK_EQ(EndpointTableSnapshot::count_zone_eligible(eps, 6, 2u), 1);
    CHECK_EQ(EndpointTableSnapshot::count_zone_eligible(eps, 6, 3u), 0);
    CHECK_EQ(EndpointTableSnapshot::count_zone_eligible(eps, 6, 0u), 0);
    CHECK_EQ(EndpointTableSnapshot::count_zone_eligible(nullptr, 6, 1u), 0);
    CHECK_EQ(EndpointTableSnapshot::count_zone_eligible(eps, 0, 1u), 0);
}

TEST(endpoint_table, store_monotonic_publish_retire_reclaim) {
    EndpointTableStore store{};
    CHECK(store.acquire() == nullptr);
    CHECK_EQ(store.current_generation(), 0u);
    CHECK(!store.has_retired());

    // Reject null snapshot
    CHECK(!store.publish({}));
    CHECK(store.acquire() == nullptr);

    // Publish generation 5
    auto s5 = make_valid_snapshot(5u, 8005u);
    CHECK(s5 != nullptr);
    CHECK(store.publish(s5.take()));
    CHECK_EQ(store.current_generation(), 5u);
    CHECK(store.acquire() != nullptr);
    CHECK_EQ(store.acquire()->generation, 5u);
    CHECK(!store.has_retired());

    // Reject stale / equal generation
    auto s5_dup = make_valid_snapshot(5u, 8005u);
    CHECK(!store.publish(s5_dup.take()));
    auto s4 = make_valid_snapshot(4u, 8004u);
    CHECK(!store.publish(s4.take()));
    CHECK_EQ(store.current_generation(), 5u);

    // Publish generation 10 moves gen 5 into retired_
    auto s10 = make_valid_snapshot(10u, 8010u);
    CHECK(store.publish(s10.take()));
    CHECK_EQ(store.current_generation(), 10u);
    CHECK_EQ(store.acquire()->generation, 10u);
    CHECK(store.has_retired());

    // Reject generation 11 while retired_ is still uncollected
    auto s11 = make_valid_snapshot(11u, 8011u);
    CHECK(!store.publish(s11.take()));
    CHECK_EQ(store.current_generation(), 10u);
    CHECK(store.has_retired());

    // Reclaim retired, then publish generation 11 succeeds
    store.reclaim_retired();
    CHECK(!store.has_retired());
    auto s11_retry = make_valid_snapshot(11u, 8011u);
    CHECK(store.publish(s11_retry.take()));
    CHECK_EQ(store.current_generation(), 11u);
    CHECK(store.has_retired());
    store.reclaim_retired();
    CHECK(!store.has_retired());
}

TEST(endpoint_table, concurrent_readers_under_rapid_publication_churn) {
    EndpointTableStore store{};
    auto initial = make_valid_snapshot(1u, 10001u);
    CHECK(store.publish(initial.take()));

    constexpr i64 kNumReaders = 4;
    constexpr auto kReaderIndices = checked_index_range<kNumReaders>::constant<kNumReaders>();
    std::atomic<bool> stop{false};
    ReaderContext contexts[kNumReaders]{};
    pthread_t threads[kNumReaders]{};

    for (const auto i : kReaderIndices) {
        i.at(contexts).store = &store;
        i.at(contexts).stop = &stop;
        CHECK_EQ(pthread_create(&i.at(threads), nullptr, reader_thread_main, &i.at(contexts)), 0);
    }

    constexpr i64 kChurnRounds = 150;
    constexpr auto kChurnSteps =
        checked_index_range<kChurnRounds - 1>::constant<kChurnRounds - 1>();
    for (const auto step : kChurnSteps) {
        const u64 kGen = (step + range_constant<2>()).to_u64();
        auto next = make_valid_snapshot(kGen, port_offset(10000u, kGen));
        CHECK(next != nullptr);
        CHECK(store.publish(next.take()));

        // Wait for an RCU grace period: every reader completes at least 2 quiescent
        // transitions after the atomic release store, guaranteeing no reader still
        // holds a pointer to the retired snapshot.
        u64 targets[kNumReaders]{};
        for (const auto i : kReaderIndices) {
            const u64 kSeen = i.at(contexts).quiescent_count.load(std::memory_order_acquire);
            range_int<0, INT64_MAX - 2> seen{};
            CHECK(seen.try_set(kSeen));
            i.at(targets) = (seen + range_constant<2>()).to_u64();
        }
        for (const auto i : kReaderIndices) {
            while (i.at(contexts).quiescent_count.load(std::memory_order_acquire) < i.at(targets)) {
                sched_yield();
            }
        }
        store.reclaim_retired();
    }

    stop.store(true, std::memory_order_release);
    for (const auto i : kReaderIndices) {
        CHECK_EQ(pthread_join(i.at(threads), nullptr), 0);
        CHECK(!i.at(contexts).failed.load(std::memory_order_acquire));
        CHECK(i.at(contexts).reads_completed.load(std::memory_order_acquire) > 0u);
    }
    CHECK_EQ(store.current_generation(), range_constant<kChurnRounds>().to_u64());
}

TEST(endpoint_table, fail_closed_negative_cases_and_file_loader) {
    const u8 kIp[4] = {127, 0, 0, 1};
    EndpointAddr valid_eps[2]{
        EndpointAddr::make_ipv4(kIp, 8080u, 10u, 1u, 0u),
        EndpointAddr::make_ipv4(kIp, 8081u, 20u, 1u, 0u),
    };
    EndpointGroupSlice valid_groups[1]{
        {.upstream_id = 1, .offset = 0, .count = 2},
    };
    u8 valid_buf[512]{};
    auto enc =
        encode_endpoint_snapshot(1u, valid_groups, 1, valid_eps, 2, valid_buf, sizeof(valid_buf));
    CHECK(enc.has_value());
    range_int<kEndpointSnapshotHeaderBytes, 512> valid_len{};
    CHECK(valid_len.try_set(enc.value()));

    // Null / short header
    CHECK(!load_endpoint_snapshot_from_bytes(nullptr, valid_len.to_u64()).has_value());
    auto short_res = load_endpoint_snapshot_from_bytes(valid_buf, 63u);
    CHECK(!short_res.has_value());
    CHECK_EQ(std::to_underlying(short_res.error()),
             std::to_underlying(EndpointLoadError::InvalidHeader));

    // Bad magic
    {
        u8 mutated[512]{};
        memcpy(mutated, valid_buf, valid_len.to_u64());
        mutated[0] ^= 0xffu;
        auto res = load_endpoint_snapshot_from_bytes(mutated, valid_len.to_u64());
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()), std::to_underlying(EndpointLoadError::BadMagic));
    }

    // Bad schema version
    {
        u8 mutated[512]{};
        memcpy(mutated, valid_buf, valid_len.to_u64());
        mutated[4] = 2u;
        auto res = load_endpoint_snapshot_from_bytes(mutated, valid_len.to_u64());
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()),
                 std::to_underlying(EndpointLoadError::UnsupportedSchemaVersion));
    }

    // Bad SHA-256 (flip payload byte)
    {
        u8 mutated[512]{};
        memcpy(mutated, valid_buf, valid_len.to_u64());
        const auto kLastIdx = valid_len - range_constant<1>();
        mutated[kLastIdx.index()] ^= 0x01u;
        auto res = load_endpoint_snapshot_from_bytes(mutated, valid_len.to_u64());
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()),
                 std::to_underlying(EndpointLoadError::ChecksumMismatch));
    }

    // Truncated payload
    {
        const auto kTruncated = valid_len - range_constant<1>();
        auto res = load_endpoint_snapshot_from_bytes(valid_buf, kTruncated.to_u64());
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()),
                 std::to_underlying(EndpointLoadError::PayloadLengthMismatch));
    }

    // Trailing garbage
    {
        u8 extended[512]{};
        memcpy(extended, valid_buf, valid_len.to_u64());
        extended[valid_len.index()] = 0xAAu;
        const auto kExtended = valid_len + range_constant<1>();
        auto res = load_endpoint_snapshot_from_bytes(extended, kExtended.to_u64());
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()),
                 std::to_underlying(EndpointLoadError::PayloadLengthMismatch));
    }

    // Generation 0
    {
        u8 buf[512]{};
        auto e = encode_endpoint_snapshot(0u, valid_groups, 1, valid_eps, 2, buf, sizeof(buf));
        CHECK(e.has_value());
        auto res = load_endpoint_snapshot_from_bytes(buf, to_u64_len(e.value()));
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()),
                 std::to_underlying(EndpointLoadError::InvalidGeneration));
    }

    // Unsorted upstream_id
    {
        EndpointGroupSlice bad_order[2]{
            {.upstream_id = 20, .offset = 0, .count = 1},
            {.upstream_id = 10, .offset = 1, .count = 1},
        };
        u8 buf[512]{};
        auto e = encode_endpoint_snapshot(2u, bad_order, 2, valid_eps, 2, buf, sizeof(buf));
        CHECK(e.has_value());
        auto res = load_endpoint_snapshot_from_bytes(buf, to_u64_len(e.value()));
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()),
                 std::to_underlying(EndpointLoadError::InvalidGroupOrder));
    }

    // Duplicate upstream_id
    {
        EndpointGroupSlice dup_id[2]{
            {.upstream_id = 10, .offset = 0, .count = 1},
            {.upstream_id = 10, .offset = 1, .count = 1},
        };
        u8 buf[512]{};
        auto e = encode_endpoint_snapshot(2u, dup_id, 2, valid_eps, 2, buf, sizeof(buf));
        CHECK(e.has_value());
        auto res = load_endpoint_snapshot_from_bytes(buf, to_u64_len(e.value()));
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()),
                 std::to_underlying(EndpointLoadError::InvalidGroupOrder));
    }

    // Out-of-bounds slice
    {
        EndpointGroupSlice oob[1]{
            {.upstream_id = 1, .offset = 1, .count = 2},
        };
        u8 buf[512]{};
        auto e = encode_endpoint_snapshot(2u, oob, 1, valid_eps, 2, buf, sizeof(buf));
        CHECK(e.has_value());
        auto res = load_endpoint_snapshot_from_bytes(buf, to_u64_len(e.value()));
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()),
                 std::to_underlying(EndpointLoadError::InvalidGroupRange));
    }

    // Overlapping slices
    {
        EndpointGroupSlice overlap[2]{
            {.upstream_id = 1, .offset = 0, .count = 2},
            {.upstream_id = 2, .offset = 1, .count = 1},
        };
        u8 buf[512]{};
        auto e = encode_endpoint_snapshot(2u, overlap, 2, valid_eps, 2, buf, sizeof(buf));
        CHECK(e.has_value());
        auto res = load_endpoint_snapshot_from_bytes(buf, to_u64_len(e.value()));
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()),
                 std::to_underlying(EndpointLoadError::OverlappingGroupRange));
    }

    // Port 0
    {
        EndpointAddr bad_port[1]{EndpointAddr::make_ipv4(kIp, 0u, 1u, 0u, 0u)};
        EndpointGroupSlice g[1]{{.upstream_id = 1, .offset = 0, .count = 1}};
        u8 buf[512]{};
        auto e = encode_endpoint_snapshot(2u, g, 1, bad_port, 1, buf, sizeof(buf));
        CHECK(e.has_value());
        auto res = load_endpoint_snapshot_from_bytes(buf, to_u64_len(e.value()));
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()),
                 std::to_underlying(EndpointLoadError::InvalidEndpoint));
    }

    // Weight 0
    {
        EndpointAddr bad_weight[1]{EndpointAddr::make_ipv4(kIp, 80u, 0u, 0u, 0u)};
        EndpointGroupSlice g[1]{{.upstream_id = 1, .offset = 0, .count = 1}};
        u8 buf[512]{};
        auto e = encode_endpoint_snapshot(2u, g, 1, bad_weight, 1, buf, sizeof(buf));
        CHECK(e.has_value());
        auto res = load_endpoint_snapshot_from_bytes(buf, to_u64_len(e.value()));
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()),
                 std::to_underlying(EndpointLoadError::InvalidEndpoint));
    }

    // Invalid family (write raw byte 5 into encoded family field and re-sign via memcpy)
    {
        EndpointAddr bad_fam[1]{EndpointAddr::make_ipv4(kIp, 80u, 1u, 0u, 0u)};
        const u8 kInvalidFamilyByte = 5u;
        __builtin_memcpy(&bad_fam[0].family, &kInvalidFamilyByte, sizeof(kInvalidFamilyByte));
        EndpointGroupSlice g[1]{{.upstream_id = 1, .offset = 0, .count = 1}};
        u8 buf[512]{};
        auto e = encode_endpoint_snapshot(2u, g, 1, bad_fam, 1, buf, sizeof(buf));
        CHECK(e.has_value());
        auto res = load_endpoint_snapshot_from_bytes(buf, to_u64_len(e.value()));
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()),
                 std::to_underlying(EndpointLoadError::InvalidEndpoint));
    }

    // Invalid flags mask
    {
        EndpointAddr bad_flags[1]{EndpointAddr::make_ipv4(kIp, 80u, 1u, 0u, 0x04u)};
        EndpointGroupSlice g[1]{{.upstream_id = 1, .offset = 0, .count = 1}};
        u8 buf[512]{};
        auto e = encode_endpoint_snapshot(2u, g, 1, bad_flags, 1, buf, sizeof(buf));
        CHECK(e.has_value());
        auto res = load_endpoint_snapshot_from_bytes(buf, to_u64_len(e.value()));
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()),
                 std::to_underlying(EndpointLoadError::InvalidEndpoint));
    }

    // Non-zero trailing IPv4 bytes
    {
        EndpointAddr bad_v4[1]{EndpointAddr::make_ipv4(kIp, 80u, 1u, 0u, 0u)};
        bad_v4[0].addr[15] = 1u;
        EndpointGroupSlice g[1]{{.upstream_id = 1, .offset = 0, .count = 1}};
        u8 buf[512]{};
        auto e = encode_endpoint_snapshot(2u, g, 1, bad_v4, 1, buf, sizeof(buf));
        CHECK(e.has_value());
        auto res = load_endpoint_snapshot_from_bytes(buf, to_u64_len(e.value()));
        CHECK(!res.has_value());
        CHECK_EQ(std::to_underlying(res.error()),
                 std::to_underlying(EndpointLoadError::InvalidEndpoint));
    }

    // File loader: regular file succeeds, symlink fails closed
    char dir_tmpl[] = "/tmp/rut_ep_test_XXXXXX";
    char* tmp_dir = mkdtemp(dir_tmpl);
    CHECK(tmp_dir != nullptr);

    char file_path[256]{};
    char link_path[256]{};
    snprintf(file_path, sizeof(file_path), "%s/snapshot.bin", tmp_dir);
    snprintf(link_path, sizeof(link_path), "%s/snapshot.link", tmp_dir);

    CHECK(write_all_file(file_path, valid_buf, valid_len.to_u64()));
    auto file_loaded = load_endpoint_snapshot_from_file(file_path);
    CHECK(file_loaded.has_value());
    CHECK_EQ(file_loaded.value()->generation, 1u);
    CHECK_EQ(file_loaded.value()->group_count, 1);
    CHECK_EQ(file_loaded.value()->endpoint_count, 2);

    CHECK_EQ(symlink(file_path, link_path), 0);
    auto link_loaded = load_endpoint_snapshot_from_file(link_path);
    CHECK(!link_loaded.has_value());
    CHECK_EQ(std::to_underlying(link_loaded.error()),
             std::to_underlying(EndpointLoadError::IoError));

    // Directory path fails closed
    auto dir_loaded = load_endpoint_snapshot_from_file(tmp_dir);
    CHECK(!dir_loaded.has_value());
    CHECK_EQ(std::to_underlying(dir_loaded.error()),
             std::to_underlying(EndpointLoadError::IoError));

    // FIFO without a writer fails closed immediately (O_NONBLOCK + S_ISREG) without blocking
    char fifo_path[256]{};
    snprintf(fifo_path, sizeof(fifo_path), "%s/snapshot.fifo", tmp_dir);
    CHECK_EQ(mkfifo(fifo_path, 0600), 0);
    auto fifo_loaded = load_endpoint_snapshot_from_file(fifo_path);
    CHECK(!fifo_loaded.has_value());
    CHECK_EQ(std::to_underlying(fifo_loaded.error()),
             std::to_underlying(EndpointLoadError::IoError));

    [[maybe_unused]] const int kUnlinkFifo = unlink(fifo_path);
    [[maybe_unused]] const int kUnlinkLink = unlink(link_path);
    [[maybe_unused]] const int kUnlinkFile = unlink(file_path);
    [[maybe_unused]] const int kRmdir = rmdir(tmp_dir);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
