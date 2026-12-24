#include "rut/common/exact_path_view.h"
#include "safecpp/checked_index_range.h"
#include "test.h"

using namespace rut;

namespace {

bool normalized_equals(Str raw, Str expected) {
    char output[kMaxExactPathViewLen]{};
    u32 output_len = 999;
    if (normalize_exact_path_slashes(raw, output, sizeof(output), &output_len) !=
            ExactPathNormalizationResult::Success ||
        output_len != expected.len.value())
        return false;
    return (Str{output, output_len}).eq(expected);
}

bool failure_leaves_output_unchanged(Str raw,
                                     ExactPathNormalizationResult expected,
                                     u32 capacity = kMaxExactPathViewLen) {
    char output[kMaxExactPathViewLen];
    for (::safecpp::range_int<0, __int128_t{sizeof(output)} + 1> i; i < sizeof(output); ++i)
        output[i.index()] = '\x5a';
    u32 output_len = 31337;
    if (normalize_exact_path_slashes(raw, output, capacity, &output_len) != expected ||
        output_len != 31337u)
        return false;
    for (::safecpp::range_int<0, __int128_t{sizeof(output)} + 1> i; i < sizeof(output); ++i)
        if (output[i.index()] != '\x5a') return false;
    return true;
}

}  // namespace

TEST(exact_path_view, enum_is_one_byte_and_raw_is_zero) {
    CHECK_EQ(sizeof(ExactPathView), sizeof(u8));
    CHECK_EQ(static_cast<u8>(ExactPathView::Raw), 0u);
    CHECK_EQ(static_cast<u8>(ExactPathView::SlashNormalized), 1u);
    CHECK_EQ(kMaxExactPathViewLen, 62u);
}

TEST(exact_path_view, root_and_query_boundary) {
    CHECK(normalized_equals(lit_str("/"), lit_str("/")));
    CHECK(normalized_equals(lit_str("/?x=//not-path#also-not-path"), lit_str("/")));
    CHECK(normalized_equals(lit_str("/health//check///?x=//"), lit_str("/health/check/")));

    const char query_control[] = {'/', 'o', 'k', '?', '\x01'};
    CHECK(normalized_equals({query_control, sizeof(query_control)}, lit_str("/ok")));
}

TEST(exact_path_view, collapses_embedded_and_trailing_runs_but_preserves_identity) {
    CHECK(normalized_equals(lit_str("/health/check"), lit_str("/health/check")));
    CHECK(normalized_equals(lit_str("/health/check/"), lit_str("/health/check/")));
    CHECK(normalized_equals(lit_str("/health/check//"), lit_str("/health/check/")));
    CHECK(normalized_equals(lit_str("/a//b///c/"), lit_str("/a/b/c/")));
    CHECK(normalized_equals(lit_str("/a//b///c////"), lit_str("/a/b/c/")));
}

TEST(exact_path_view, percent_and_dot_segments_are_opaque) {
    CHECK(normalized_equals(lit_str("/a/%2F/./../b"), lit_str("/a/%2F/./../b")));
    CHECK(normalized_equals(lit_str("/a//%2f//..//"), lit_str("/a/%2f/../")));
}

TEST(exact_path_view, rejects_non_origin_leading_runs_fragment_and_controls) {
    CHECK(
        failure_leaves_output_unchanged({nullptr, 0}, ExactPathNormalizationResult::InvalidInput));
    CHECK(
        failure_leaves_output_unchanged({nullptr, 1}, ExactPathNormalizationResult::InvalidInput));
    CHECK(failure_leaves_output_unchanged({"", 0}, ExactPathNormalizationResult::InvalidInput));
    CHECK(failure_leaves_output_unchanged(lit_str("?x=1"),
                                          ExactPathNormalizationResult::InvalidInput));
    CHECK(
        failure_leaves_output_unchanged(lit_str("*"), ExactPathNormalizationResult::InvalidInput));
    CHECK(failure_leaves_output_unchanged(lit_str("example.test:443"),
                                          ExactPathNormalizationResult::InvalidInput));
    CHECK(failure_leaves_output_unchanged(lit_str("//health"),
                                          ExactPathNormalizationResult::InvalidInput));
    CHECK(failure_leaves_output_unchanged(lit_str("///?x=1"),
                                          ExactPathNormalizationResult::InvalidInput));
    CHECK(failure_leaves_output_unchanged(lit_str("/health#fragment"),
                                          ExactPathNormalizationResult::InvalidInput));

    const char control[] = {'/', 'a', '\x1f', 'b'};
    const char del[] = {'/', 'a', '\x7f', 'b'};
    CHECK(failure_leaves_output_unchanged({control, sizeof(control)},
                                          ExactPathNormalizationResult::InvalidInput));
    CHECK(failure_leaves_output_unchanged({del, sizeof(del)},
                                          ExactPathNormalizationResult::InvalidInput));
}

TEST(exact_path_view, bound_accepts_62_and_rejects_63_transactionally) {
    char exact[kMaxExactPathViewLen];
    exact[0] = '/';
    for (::safecpp::range_int<1, __int128_t{sizeof(exact)} + 1> i; i < sizeof(exact); ++i)
        exact[i.index()] = 'a';
    CHECK(normalized_equals({exact, sizeof(exact)}, {exact, sizeof(exact)}));

    char too_long[kMaxExactPathViewLen + 1];
    too_long[0] = '/';
    for (::safecpp::range_int<1, __int128_t{sizeof(too_long)} + 1> i; i < sizeof(too_long); ++i)
        too_long[i.index()] = 'b';
    CHECK(failure_leaves_output_unchanged({too_long, sizeof(too_long)},
                                          ExactPathNormalizationResult::OutputOverflow));
    CHECK(failure_leaves_output_unchanged(
        lit_str("/abc"), ExactPathNormalizationResult::OutputOverflow, 3));
}

TEST(exact_path_view, long_raw_slash_run_may_normalize_within_bound) {
    char raw[256];
    raw[0] = '/';
    raw[1] = 'a';
    for (::safecpp::range_int<2, 255> i; i < 254; ++i) raw[i.index()] = '/';
    raw[254] = 'b';
    raw[255] = '/';
    CHECK(normalized_equals({raw, sizeof(raw)}, lit_str("/a/b/")));
}

TEST(exact_path_view, invalid_suffix_precedes_count_overflow) {
    char raw[kMaxExactPathViewLen + 2];
    __builtin_memset(raw, 'a', sizeof(raw));
    raw[0] = '/';
    raw[sizeof(raw) - 1] = '#';
    CHECK(failure_leaves_output_unchanged({raw, sizeof(raw)},
                                          ExactPathNormalizationResult::InvalidInput));
    raw[sizeof(raw) - 1] = '?';
    CHECK(failure_leaves_output_unchanged({raw, sizeof(raw)},
                                          ExactPathNormalizationResult::OutputOverflow));
}

TEST(exact_path_view, input_is_never_mutated) {
    char raw[] = "/a//b///?q=//";
    char before[sizeof(raw)];
    for (::safecpp::range_int<0, __int128_t{sizeof(raw)} + 1> i; i < sizeof(raw); ++i)
        before[i.index()] = raw[i.index()];
    CHECK(normalized_equals({raw, sizeof(raw) - 1}, lit_str("/a/b/")));
    for (::safecpp::range_int<0, __int128_t{sizeof(raw)} + 1> i; i < sizeof(raw); ++i)
        CHECK_EQ(raw[i.index()], before[i.index()]);

    u32 aliased_len = 99;
    CHECK(normalize_exact_path_slashes({raw, sizeof(raw) - 1}, raw, sizeof(raw), &aliased_len) ==
          ExactPathNormalizationResult::InvalidInput);
    CHECK_EQ(aliased_len, 99u);
    for (::safecpp::range_int<0, __int128_t{sizeof(raw)} + 1> i; i < sizeof(raw); ++i)
        CHECK_EQ(raw[i.index()], before[i.index()]);
}

TEST(exact_path_view, invalid_destination_arguments_do_not_read_or_write) {
    char output[kMaxExactPathViewLen]{};
    u32 output_len = 7;
    CHECK(normalize_exact_path_slashes(lit_str("/ok"), nullptr, sizeof(output), &output_len) ==
          ExactPathNormalizationResult::InvalidInput);
    CHECK(normalize_exact_path_slashes(lit_str("/ok"), output, sizeof(output), nullptr) ==
          ExactPathNormalizationResult::InvalidInput);
    CHECK_EQ(output_len, 7u);
}

TEST(exact_path_view, rejects_overflowing_raw_range_before_dereference) {
    char output[kMaxExactPathViewLen];
    for (::safecpp::range_int<0, __int128_t{sizeof(output)} + 1> i; i < sizeof(output); ++i)
        output[i.index()] = '\x5a';
    u32 output_len = 0x12345678u;
    const Str overflowing_raw{reinterpret_cast<const char*>(UINTPTR_MAX - uintptr_t{1}), 3};

    CHECK(normalize_exact_path_slashes(overflowing_raw, output, sizeof(output), &output_len) ==
          ExactPathNormalizationResult::InvalidInput);
    CHECK_EQ(output_len, 0x12345678u);
    for (::safecpp::range_int<0, __int128_t{sizeof(output)} + 1> i; i < sizeof(output); ++i)
        CHECK_EQ(output[i.index()], '\x5a');
}

TEST(exact_path_view, zero_output_capacity_is_transactional) {
    char raw[] = "/a//b";
    char raw_before[sizeof(raw)];
    for (::safecpp::range_int<0, __int128_t{sizeof(raw)} + 1> i; i < sizeof(raw); ++i)
        raw_before[i.index()] = raw[i.index()];
    char output[kMaxExactPathViewLen];
    for (::safecpp::range_int<0, __int128_t{sizeof(output)} + 1> i; i < sizeof(output); ++i)
        output[i.index()] = '\x5a';
    u32 output_len = 0x12345678u;

    CHECK(normalize_exact_path_slashes({raw, sizeof(raw) - 1u}, output, 0, &output_len) ==
          ExactPathNormalizationResult::OutputOverflow);
    CHECK_EQ(output_len, 0x12345678u);
    for (::safecpp::range_int<0, __int128_t{sizeof(raw)} + 1> i; i < sizeof(raw); ++i)
        CHECK_EQ(raw[i.index()], raw_before[i.index()]);
    for (::safecpp::range_int<0, __int128_t{sizeof(output)} + 1> i; i < sizeof(output); ++i)
        CHECK_EQ(output[i.index()], '\x5a');
}

TEST(exact_path_view, rejects_output_length_overlapping_raw_transactionally) {
    alignas(u32) char storage[16];
    for (::safecpp::range_int<0, __int128_t{sizeof(storage)} + 1> i; i < sizeof(storage); ++i)
        storage[i.index()] = '\x33';
    constexpr char kRaw[] = "/a//b///";
    __builtin_memcpy(storage + 2, kRaw, sizeof(kRaw) - 1);
    char storage_before[sizeof(storage)];
    for (::safecpp::range_int<0, __int128_t{sizeof(storage)} + 1> i; i < sizeof(storage); ++i)
        storage_before[i.index()] = storage[i.index()];
    char output[kMaxExactPathViewLen];
    for (::safecpp::range_int<0, __int128_t{sizeof(output)} + 1> i; i < sizeof(output); ++i)
        output[i.index()] = '\x5a';
    // The length object's address precedes raw, but its full four-byte range
    // overlaps raw by two bytes.
    auto* const aliased_len = reinterpret_cast<u32*>(storage);

    CHECK(normalize_exact_path_slashes(
              {storage + 2u, sizeof(kRaw) - 1u}, output, sizeof(output), aliased_len) ==
          ExactPathNormalizationResult::InvalidInput);
    for (::safecpp::range_int<0, __int128_t{sizeof(storage)} + 1> i; i < sizeof(storage); ++i)
        CHECK_EQ(storage[i.index()], storage_before[i.index()]);
    for (::safecpp::range_int<0, __int128_t{sizeof(output)} + 1> i; i < sizeof(output); ++i)
        CHECK_EQ(output[i.index()], '\x5a');
}

TEST(exact_path_view, rejects_output_length_overlapping_output_transactionally) {
    char raw[] = "/a//b///";
    char raw_before[sizeof(raw)];
    for (::safecpp::range_int<0, __int128_t{sizeof(raw)} + 1> i; i < sizeof(raw); ++i)
        raw_before[i.index()] = raw[i.index()];
    alignas(u32) char storage[kMaxExactPathViewLen + 2u];
    for (::safecpp::range_int<0, __int128_t{sizeof(storage)} + 1> i; i < sizeof(storage); ++i)
        storage[i.index()] = '\x5a';
    char output_before[sizeof(storage)];
    for (::safecpp::range_int<0, __int128_t{sizeof(storage)} + 1> i; i < sizeof(storage); ++i)
        output_before[i.index()] = storage[i.index()];
    // The length object's address precedes output, but its full four-byte range
    // overlaps the normalized output write range by two bytes.
    char* const output = storage + 2u;
    auto* const aliased_len = reinterpret_cast<u32*>(storage);

    CHECK(normalize_exact_path_slashes(
              {raw, sizeof(raw) - 1u}, output, kMaxExactPathViewLen, aliased_len) ==
          ExactPathNormalizationResult::InvalidInput);
    for (::safecpp::range_int<0, __int128_t{sizeof(raw)} + 1> i; i < sizeof(raw); ++i)
        CHECK_EQ(raw[i.index()], raw_before[i.index()]);
    for (::safecpp::range_int<0, __int128_t{sizeof(storage)} + 1> i; i < sizeof(storage); ++i)
        CHECK_EQ(storage[i.index()], output_before[i.index()]);
}

TEST(exact_path_view, rejects_overflowing_output_length_range_before_write) {
    char raw[] = "/a//b";
    char raw_before[sizeof(raw)];
    for (::safecpp::range_int<0, __int128_t{sizeof(raw)} + 1> i; i < sizeof(raw); ++i)
        raw_before[i.index()] = raw[i.index()];
    char output[kMaxExactPathViewLen];
    for (::safecpp::range_int<0, __int128_t{sizeof(output)} + 1> i; i < sizeof(output); ++i)
        output[i.index()] = '\x5a';
    auto* const overflowing_len = reinterpret_cast<u32*>(UINTPTR_MAX - uintptr_t{1});

    CHECK(normalize_exact_path_slashes(
              {raw, sizeof(raw) - 1u}, output, sizeof(output), overflowing_len) ==
          ExactPathNormalizationResult::InvalidInput);
    for (::safecpp::range_int<0, __int128_t{sizeof(raw)} + 1> i; i < sizeof(raw); ++i)
        CHECK_EQ(raw[i.index()], raw_before[i.index()]);
    for (::safecpp::range_int<0, __int128_t{sizeof(output)} + 1> i; i < sizeof(output); ++i)
        CHECK_EQ(output[i.index()], '\x5a');
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
