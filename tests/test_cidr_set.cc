// Tests for runtime/cidr_set.h: Set<IP> / Set<CIDR> exact IPv4 LPM radix trie
// (eBPF BPF_MAP_TYPE_LPM_TRIE model).
#include "rut/runtime/cidr_set.h"
#include "test.h"

using namespace rut;

static constexpr u64 ipv4(u64 a, u64 b, u64 c, u64 d) {
    return (ModularBits<u64>{a}.shift_left<24>() | ModularBits<u64>{b}.shift_left<16>() |
            ModularBits<u64>{c}.shift_left<8>() | ModularBits<u64>{d})
        .bits();
}

TEST(cidr_set, cidr_parser_valid_and_malformed) {
    u64 prefix = 0;
    i64 plen = 0;
    REQUIRE(CidrSetTable::parse_ipv4_cidr("10.0.0.0/8", 10, &prefix, &plen));
    CHECK_EQ(prefix, ipv4(10, 0, 0, 0));
    CHECK_EQ(plen, 8);

    // Non-canonical host bits are masked cleanly.
    REQUIRE(CidrSetTable::parse_ipv4_cidr("192.168.1.99/24", 15, &prefix, &plen));
    CHECK_EQ(prefix, ipv4(192, 168, 1, 0));
    CHECK_EQ(plen, 24);

    // Bare IPv4 defaults to /32.
    REQUIRE(CidrSetTable::parse_ipv4_cidr("127.0.0.1", 9, &prefix, &plen));
    CHECK_EQ(prefix, ipv4(127, 0, 0, 1));
    CHECK_EQ(plen, 32);

    // /0 matches all IPv4.
    REQUIRE(CidrSetTable::parse_ipv4_cidr("0.0.0.0/0", 9, &prefix, &plen));
    CHECK_EQ(prefix, 0ull);
    CHECK_EQ(plen, 0);

    // Malformed inputs rejected.
    CHECK_FALSE(CidrSetTable::parse_ipv4_cidr("10.0.0.256/8", 12, &prefix, &plen));
    CHECK_FALSE(CidrSetTable::parse_ipv4_cidr("10.0.0.1/33", 11, &prefix, &plen));
    CHECK_FALSE(CidrSetTable::parse_ipv4_cidr("10.0.0.1/", 9, &prefix, &plen));
    CHECK_FALSE(CidrSetTable::parse_ipv4_cidr("01.0.0.1/8", 10, &prefix, &plen));
    CHECK_FALSE(CidrSetTable::parse_ipv4_cidr("10.0.0/8", 8, &prefix, &plen));
    CHECK_FALSE(CidrSetTable::parse_ipv4_cidr("10.0.0.1/8x", 11, &prefix, &plen));
}

TEST(cidr_set, lpm_prefixes_overlapping_and_removal_reclaims_nodes) {
    CidrSetTable s{};
    REQUIRE(s.init(CidrSetKind::Cidr, 4));

    CHECK(s.add_cidr_str("10.0.0.0/8", 10));
    CHECK(s.add_cidr_str("10.1.2.0/24", 11));
    CHECK(s.add_cidr_str("192.168.1.10/32", 15));
    CHECK(s.add_cidr_str("172.16.0.0/12", 13));
    CHECK_EQ(s.count(), 4);

    // Duplicate add succeeds without increasing count.
    CHECK(s.add_cidr_str("10.0.0.0/8", 10));
    CHECK_EQ(s.count(), 4);

    // Full capacity: new prefix rejected visibly without evicting.
    CHECK_FALSE(s.add_cidr_str("8.8.8.0/24", 10));
    CHECK_EQ(s.count(), 4);

    // LPM matching checks.
    CHECK(s.contains_ip(ipv4(10, 99, 1, 2)));
    CHECK(s.contains_ip(ipv4(10, 1, 2, 55)));
    CHECK(s.contains_ip(ipv4(192, 168, 1, 10)));
    CHECK_FALSE(s.contains_ip(ipv4(192, 168, 1, 11)));
    CHECK(s.contains_ip(ipv4(172, 31, 255, 254)));
    CHECK_FALSE(s.contains_ip(ipv4(172, 32, 0, 1)));

    // Remove broader /8 -> narrower /24 remains active!
    CHECK(s.remove_cidr_str("10.0.0.0/8", 10));
    CHECK_FALSE(s.remove_cidr_str("10.0.0.0/8", 10));
    CHECK_EQ(s.count(), 3);
    CHECK_FALSE(s.contains_ip(ipv4(10, 99, 1, 2)));
    CHECK(s.contains_ip(ipv4(10, 1, 2, 55)));

    // Freed slot allows adding 8.8.8.0/24.
    CHECK(s.add_cidr_str("8.8.8.0/24", 10));
    CHECK(s.contains_ip(ipv4(8, 8, 8, 8)));
    CHECK_EQ(s.count(), 4);
    s.destroy();
}

TEST(cidr_set, ip_set_churn_reclaims_nodes_with_zero_leak) {
    CidrSetTable s{};
    // Tiny capacity=8, 200 full insert/delete rounds verify node freelist reclamation.
    REQUIRE(s.init(CidrSetKind::IP, 8));
    for (range_int<0, 201> round; round < 200; ++round) {
        const u64 round_bits = round.to_u64();
        const u64 octet_b =
            (ModularBits<u64>{round_bits}.shift_right<8>() & ModularBits<u64>{0xff}).bits();
        const u64 octet_c = (ModularBits<u64>{round_bits} & ModularBits<u64>{0xff}).bits();
        for (range_int<0, 9> i; i < 8; ++i) {
            const u64 ip = ipv4(10, octet_b, octet_c, (i + range_constant<1>()).to_u64());
            REQUIRE(s.add_prefix(ip, 32));
        }
        CHECK_EQ(s.count(), 8);
        CHECK_FALSE(s.add_prefix(ipv4(1, 1, 1, 1), 32));
        for (range_int<0, 9> i; i < 8; ++i) {
            const u64 ip = ipv4(10, octet_b, octet_c, (i + range_constant<1>()).to_u64());
            CHECK(s.contains_ip(ip));
            REQUIRE(s.remove_prefix(ip, 32));
            CHECK_FALSE(s.contains_ip(ip));
        }
        CHECK_EQ(s.count(), 0);
    }
    s.destroy();
}

TEST(cidr_set, registry_birth_tracks_identity_capacity_kind_and_reappearance) {
    CidrSetRegistry reg{};
    const int owner = 9;
    const u64 id_a = cidr_set_instance_identity("birth-a", 7);
    const u64 id_b = cidr_set_instance_identity("birth-b", 7);
    const i64 first_caps[] = {4, 8};
    const u64 first_ids[] = {id_a, id_b};
    const CidrSetKind first_kinds[] = {CidrSetKind::Cidr, CidrSetKind::IP};
    cidr_set_registry_publish_locked(reg, first_caps, first_ids, first_kinds, 2, &owner);
    const u64 birth_a = reg.birth_generations[0].load();
    const u64 birth_b = reg.birth_generations[1].load();
    REQUIRE(birth_a != 0);
    REQUIRE(birth_b != 0);

    const i64 reordered_caps[] = {8, 2, 4};
    const u64 reordered_ids[] = {id_b, cidr_set_instance_identity("birth-c", 7), id_a};
    const CidrSetKind reordered_kinds[] = {CidrSetKind::IP, CidrSetKind::Cidr, CidrSetKind::Cidr};
    cidr_set_registry_publish_locked(
        reg, reordered_caps, reordered_ids, reordered_kinds, 3, &owner);
    CHECK_EQ(reg.birth_generations[0].load(), birth_b);
    CHECK_EQ(reg.birth_generations[2].load(), birth_a);

    const i64 changed_kind_caps[] = {4};
    const u64 changed_kind_ids[] = {id_a};
    const CidrSetKind changed_kind[] = {CidrSetKind::IP};
    cidr_set_registry_publish_locked(
        reg, changed_kind_caps, changed_kind_ids, changed_kind, 1, &owner);
    const u64 changed_kind_birth = reg.birth_generations[0].load();
    CHECK(changed_kind_birth != birth_a);

    const i64 changed_capacity[] = {5};
    const CidrSetKind same_kind[] = {CidrSetKind::IP};
    cidr_set_registry_publish_locked(reg, changed_capacity, changed_kind_ids, same_kind, 1, &owner);
    const u64 changed_capacity_birth = reg.birth_generations[0].load();
    CHECK(changed_capacity_birth != changed_kind_birth);

    cidr_set_registry_publish_locked(reg, nullptr, nullptr, nullptr, 0, nullptr);
    cidr_set_registry_publish_locked(reg, changed_capacity, changed_kind_ids, same_kind, 1, &owner);
    CHECK(reg.birth_generations[0].load() != changed_capacity_birth);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
