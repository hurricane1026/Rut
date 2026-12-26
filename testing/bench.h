#pragma once

// Lightweight microbenchmark framework — zero stdlib dependency.
// Inspired by nanobench. Uses clock_gettime(CLOCK_MONOTONIC).
//
// Usage:
//   #include "bench.h"
//
//   int main() {
//       rut::bench::Bench b;
//       b.title("HTTP parser");
//       b.min_iterations(1000000);
//       b.warmup(100000);
//
//       b.run("rue_parse", [&] {
//           parser.reset();
//           parser.parse(buf, len, &req);
//           rut::bench::do_not_optimize(&req);
//       });
//
//       b.run("llhttp_parse", [&] { ... });
//   }

#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "test_output.h"

#include <time.h>  // clock_gettime, CLOCK_MONOTONIC

namespace rut::bench {

// ============================================================================
// Prevent dead-code elimination
// ============================================================================

// Force the compiler to keep a value alive (not optimized away).
template <typename T>
inline void do_not_optimize(T const* p) {
    asm volatile("" : : "r"(p) : "memory");
}

inline void clobber() {
    asm volatile("" : : : "memory");
}

// ============================================================================
// Output helpers (no stdlib)
// ============================================================================

inline void out(const char* s) {
    testing::write_stdout(s, __builtin_strlen(s));
}

inline void out_u64(u64 v) {
    constexpr char kDigits[] = "0123456789";
    char buffer[20];
    char* const end = buffer + sizeof(buffer);
    char* cursor = end;
    do {
        *--cursor = kDigits[remainder_const<10>(v)];
        v = divide_const<10>(v);
    } while (v != 0);
    size_t length = 0;
    if (add_overflow(end - cursor, 0, &length)) RUT_TRAP("invalid benchmark output length");
    testing::write_stdout(cursor, length);
}

// Print u64 with commas: 1,234,567
inline void out_u64_comma(u64 v) {
    constexpr char kDigits[] = "0123456789";
    char buffer[26];
    char* const end = buffer + sizeof(buffer);
    char* cursor = end;
    range_int<0, 4> group_digits;
    do {
        if (group_digits == 3) {
            *--cursor = ',';
            group_digits = {};
        }
        *--cursor = kDigits[remainder_const<10>(v)];
        v = divide_const<10>(v);
        if (!group_digits.try_set((group_digits + range_constant<1>()).value()))
            RUT_TRAP("invalid benchmark digit group");
    } while (v != 0);
    size_t length = 0;
    if (add_overflow(end - cursor, 0, &length)) RUT_TRAP("invalid benchmark output length");
    testing::write_stdout(cursor, length);
}

// Print fixed-point: val is in nanoseconds, print as "X ns" or "X.YY us" or "X.YY ms"
inline void out_duration_ns(u64 ns) {
    if (ns < 1000) {
        out_u64(ns);
        out(" ns");
    } else if (ns < 1000000) {
        out_u64(divide_const<1000>(ns));
        out(".");
        u64 frac = divide_const<10>(remainder_const<1000>(ns));  // 2 decimal places
        if (frac < 10) out("0");
        out_u64(frac);
        out(" us");
    } else if (ns < 1000000000ULL) {
        out_u64(divide_const<1000000>(ns));
        out(".");
        u64 frac = divide_const<10000>(remainder_const<1000000>(ns));
        if (frac < 10) out("0");
        out_u64(frac);
        out(" ms");
    } else {
        out_u64(divide_const<1000000000ULL>(ns));
        out(".");
        u64 frac = divide_const<10000000>(remainder_const<1000000000ULL>(ns));
        if (frac < 10) out("0");
        out_u64(frac);
        out(" s");
    }
}

// Print throughput: bytes/sec → "X.YY MB/s" or "X.YY GB/s"
inline void out_throughput(u64 bytes_per_sec) {
    if (bytes_per_sec >= 1000000000ULL) {
        out_u64(divide_const<1000000000ULL>(bytes_per_sec));
        out(".");
        u64 frac = divide_const<10000000ULL>(remainder_const<1000000000ULL>(bytes_per_sec));
        if (frac < 10) out("0");
        out_u64(frac);
        out(" GB/s");
    } else {
        out_u64(divide_const<1000000>(bytes_per_sec));
        out(".");
        u64 frac = divide_const<10000>(remainder_const<1000000>(bytes_per_sec));
        if (frac < 10) out("0");
        out_u64(frac);
        out(" MB/s");
    }
}

// ============================================================================
// Timing
// ============================================================================

inline u64 now_ns() {
    timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) RUT_TRAP("benchmark clock read failed");
    u64 seconds_ns = 0;
    if (mul_overflow(ts.tv_sec, 1000000000ULL, &seconds_ns) || !try_add_to(&seconds_ns, ts.tv_nsec))
        RUT_TRAP("benchmark timestamp exceeds nanosecond capacity");
    return seconds_ns;
}

// ============================================================================
// Sort (for median) — simple insertion sort, N is small
// ============================================================================

inline void sort_u64(u64* arr, i64 n) {
    if (n < 2) return;
    u64* const end = arr + n;
    for (u64* current = arr + 1; current != end; ++current) {
        const u64 key = *current;
        u64* position = current;
        while (position != arr && *(position - 1) > key) {
            *position = *(position - 1);
            --position;
        }
        *position = key;
    }
}

// ============================================================================
// Bench — the main benchmark runner
// ============================================================================

static constexpr i64 kMaxEpochs = 64;

struct Result {
    const char* name;
    u64 median_ns;     // median time per iteration
    u64 min_ns;        // minimum time per iteration
    u64 mean_ns;       // mean time per iteration
    u64 iterations;    // total iterations run
    u64 bytes_per_op;  // bytes processed per operation (for throughput)
};

[[nodiscard]] inline u64 scaled_ratio(u64 numerator, u64 scale, u64 denominator) {
    __uint128_t scaled = 0;
    if (mul_overflow(numerator, scale, &scaled))
        RUT_TRAP("benchmark ratio numerator exceeds its storage");
    u64 ratio = 0;
    if (!safecpp::try_unsigned_divide(scaled, denominator, &ratio))
        RUT_TRAP("benchmark ratio exceeds output capacity");
    return ratio;
}

template <typename Fn>
inline void run_iterations(u64 count, Fn& fn) {
    constexpr i64 kBatch = INT64_MAX;
    const auto batches = bounded_quotient<kBatch>(count);
    checked_index_range<3> batch_count;
    if (!decltype(batch_count)::try_make(batches.value(), &batch_count))
        RUT_TRAP("benchmark batch count exceeds storage");
    constexpr auto full = checked_index_range<kBatch>::constant<kBatch>();
    for ([[maybe_unused]] const auto batch : batch_count)
        for ([[maybe_unused]] const auto iteration : full) {
            fn();
            clobber();
        }
    checked_index_range<kBatch> tail;
    if (!decltype(tail)::try_make(bounded_remainder<kBatch>(count).value(), &tail))
        RUT_TRAP("benchmark tail count exceeds storage");
    for ([[maybe_unused]] const auto iteration : tail) {
        fn();
        clobber();
    }
}

struct Bench {
    const char* title_ = "Benchmark";
    u64 min_iters_ = 100000;
    u64 warmup_iters_ = 10000;
    i64 epochs_ = 11;      // odd number for clean median
    u64 epoch_iters_ = 0;  // 0 = auto (min_iters / epochs)
    u64 bytes_per_op_ = 0;

    Result results_[32];
    u32 result_count_ = 0;

    void title(const char* t) { title_ = t; }
    void min_iterations(u64 n) { min_iters_ = n; }
    void warmup(u64 n) { warmup_iters_ = n; }
    void epochs(u64 n) {
        range_int<1, kMaxEpochs> bounded;
        if (bounded.try_set(n))
            epochs_ = bounded.value() | 1;
        else
            epochs_ = n == 0 ? 1 : kMaxEpochs - 1;
    }
    void bytes_per_op(u64 n) { bytes_per_op_ = n; }

    template <typename Fn>
    Result run(const char* name, Fn&& fn) {
        checked_index_range<kMaxEpochs> epochs;
        if (epochs_ == 0 || !decltype(epochs)::try_make(epochs_, &epochs))
            RUT_TRAP("benchmark epoch count exceeds storage");
        const auto epoch_count = epochs.size();
        u64 iters_per_epoch = epoch_iters_;
        if (iters_per_epoch == 0 &&
            !safecpp::try_unsigned_divide(min_iters_, epoch_count.to_u64(), &iters_per_epoch))
            RUT_TRAP("benchmark could not calculate iterations per epoch");
        if (iters_per_epoch == 0) iters_per_epoch = 1;
        u64 total_iterations = 0;
        if (mul_overflow(iters_per_epoch, epoch_count.to_u64(), &total_iterations))
            RUT_TRAP("benchmark iteration count overflow");

        // Warmup
        run_iterations(warmup_iters_, fn);

        // Collect epoch timings
        u64 epoch_ns[kMaxEpochs];
        u64 total_ns = 0;

        for (const auto epoch : epochs) {
            u64 t0 = now_ns();
            run_iterations(iters_per_epoch, fn);
            const u64 t1 = now_ns();
            u64 elapsed = 0;
            if (sub_overflow(t1, t0, &elapsed) || !try_add_to(&total_ns, elapsed) ||
                !safecpp::try_unsigned_divide(elapsed, iters_per_epoch, &epoch.at(epoch_ns)))
                RUT_TRAP("benchmark elapsed time exceeds its storage");
        }

        // Statistics
        u64 sorted[kMaxEpochs];
        for (const auto epoch : epochs) epoch.at(sorted) = epoch.at(epoch_ns);
        sort_u64(sorted, epoch_count.value());

        Result r;
        r.name = name;
        r.min_ns = sorted[0];
        r.median_ns = epoch_count.divided_by<2>().at(sorted);
        if (!safecpp::try_unsigned_divide(total_ns, total_iterations, &r.mean_ns))
            RUT_TRAP("benchmark cannot calculate a mean without iterations");
        r.iterations = total_iterations;
        r.bytes_per_op = bytes_per_op_;

        // Print result
        out("  ");
        // Pad name to 24 chars
        const size_t name_len = __builtin_strlen(name);
        out(name);
        for (auto i = ::rut::checked_loop_start(name_len); i < 24; ++i) out(" ");

        out("  median: ");
        out_duration_ns(r.median_ns);

        out("  min: ");
        out_duration_ns(r.min_ns);

        out("  mean: ");
        out_duration_ns(r.mean_ns);

        if (bytes_per_op_ > 0 && r.median_ns > 0) {
            const u64 bytes_per_sec = scaled_ratio(bytes_per_op_, 1000000000u, r.median_ns);
            out("  ");
            out_throughput(bytes_per_sec);
        }

        out("  (");
        out_u64_comma(r.iterations);
        out(" iters)\n");

        if (result_count_ < 32) {
            results_[result_count_] = r;
            if (!try_add_to(&result_count_, 1u)) RUT_TRAP("benchmark result count overflow");
        }

        return r;
    }

    // Print comparison table after all runs
    void compare() {
        if (result_count_ < 2) return;

        out("\n  --- Comparison ---\n");
        // Use first result as baseline
        u64 base_ns = results_[0].median_ns;
        if (base_ns == 0) base_ns = 1;  // guard against div-by-zero
        const char* base_name = results_[0].name;

        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < result_count_; ++i) {
            out("  ");
            const size_t name_len = __builtin_strlen(results_[i.index()].name);
            out(results_[i.index()].name);
            for (auto j = ::rut::checked_loop_start(name_len); j < 24; ++j) out(" ");

            if (i.to<unsigned>() == 0) {
                out("  baseline\n");
            } else {
                u64 other_ns = results_[i.index()].median_ns;
                if (other_ns == 0) other_ns = 1;  // guard against div-by-zero
                if (other_ns <= base_ns) {
                    const u64 ratio = scaled_ratio(base_ns, 100u, other_ns);
                    out("  ");
                    out_u64(divide_const<100>(ratio));
                    out(".");
                    u64 frac = remainder_const<100>(ratio);
                    if (frac < 10) out("0");
                    out_u64(frac);
                    out("x faster than ");
                } else {
                    const u64 ratio = scaled_ratio(other_ns, 100u, base_ns);
                    out("  ");
                    out_u64(divide_const<100>(ratio));
                    out(".");
                    u64 frac = remainder_const<100>(ratio);
                    if (frac < 10) out("0");
                    out_u64(frac);
                    out("x slower than ");
                }
                out(base_name);
                out("\n");
            }
        }
    }

    void print_header() {
        out("=== ");
        out(title_);
        out(" ===\n");
    }
};

}  // namespace rut::bench
