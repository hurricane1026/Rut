#pragma once

#include "rut/common/types.h"

namespace rut::ebpf {
// Same-build eBPF instruction encoding. No process addresses or live map FDs.
struct Instruction {
    u8 code;
    u8 registers;
    i16 offset;
    i32 immediate;
};
static_assert(sizeof(Instruction) == 8);
constexpr Instruction instruction(u8 code, u8 dst, u8 src, i16 offset, i32 value) {
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    const auto kShifted = bounded_remainder<16>(dst).scaled_by<16>();
    const u8 kRegisters =
        bounded_remainder<256>(kShifted.to_u64() | range_int{src}.to_u64()).to<u8>();
#else
    const auto kShifted = bounded_remainder<16>(src).scaled_by<16>();
    const u8 kRegisters =
        bounded_remainder<256>(range_int{dst}.to_u64() | kShifted.to_u64()).to<u8>();
#endif
    return {code, kRegisters, offset, value};
}
constexpr u32 kParserInstructions = 22;
constexpr u32 kVerdictInstructions = 31;
constexpr u32 kFrameBytes = 4096;
constexpr u32 kPortRelocation = 3;
constexpr u32 kBudgetMapRelocation = 6;
constexpr u32 kSocketMapRelocation = 22;
// Stable __sk_buff UAPI offsets and helper numbers, not internal kernel layout.
constexpr i16 kLocalPortOffset = 136;
constexpr i32 kMapLookupHelper = 1;
constexpr i32 kSocketRedirectHelper = 52;
struct BodyBytecode {
    Instruction parser[kParserInstructions]{};
    Instruction verdict[kVerdictInstructions]{};
};
inline void emit_body_bytecode(BodyBytecode& out) {
    const Instruction kPrefix[] = {instruction(0xbf, 6, 1, 0, 0),
                                   instruction(0x61, 3, 6, kLocalPortOffset, 0),
                                   instruction(0xb7, 7, 0, 0, 0),
                                   instruction(0x15, 3, 0, 1, 0),
                                   instruction(0xb7, 7, 0, 0, 1),
                                   instruction(0x63, 10, 7, -4, 0),
                                   instruction(0x18, 1, 1, 0, 0),
                                   instruction(0, 0, 0, 0, 0),
                                   instruction(0xbf, 2, 10, 0, 0),
                                   instruction(0x07, 2, 0, 0, -4),
                                   instruction(0x85, 0, 0, 0, kMapLookupHelper),
                                   instruction(0x15, 0, 0, 0, 0),
                                   instruction(0x61, 8, 0, 0, 0)};
    constexpr i64 kPrefixCount = sizeof(kPrefix) / sizeof(kPrefix[0]);
    range_int<0, kPrefixCount> prefix_index;
    do {
        prefix_index.at(out.parser) = prefix_index.at(out.verdict) = prefix_index.at(kPrefix);
    } while (prefix_index.try_set((prefix_index + range_constant<1>()).value()));
    out.parser[11].offset = 8;
    const Instruction kParserTail[] = {instruction(0xb7, 0, 0, 0, kFrameBytes),
                                       instruction(0x15, 8, 0, 3, 0),
                                       instruction(0xbd, 0, 8, 1, 0),
                                       instruction(0xbf, 0, 8, 0, 0),
                                       instruction(0x95, 0, 0, 0, 0),
                                       instruction(0xb7, 0, 0, 0, 1),
                                       instruction(0x95, 0, 0, 0, 0),
                                       instruction(0xb7, 0, 0, 0, -1),
                                       instruction(0x95, 0, 0, 0, 0)};
    constexpr i64 kParserTailCount = sizeof(kParserTail) / sizeof(kParserTail[0]);
    range_int<0, kParserTailCount> parser_index;
    do {
        (parser_index + range_constant<kPrefixCount>()).at(out.parser) =
            parser_index.at(kParserTail);
    } while (parser_index.try_set((parser_index + range_constant<1>()).value()));
    out.verdict[11].offset = 17;
    const Instruction kVerdictTail[] = {instruction(0x15, 8, 0, 13, 0),
                                        instruction(0xb7, 9, 0, 0, kFrameBytes),
                                        instruction(0xbd, 9, 8, 1, 0),
                                        instruction(0xbf, 9, 8, 0, 0),
                                        instruction(0x1f, 8, 9, 0, 0),
                                        instruction(0x63, 0, 8, 0, 0),
                                        instruction(0xbf, 1, 6, 0, 0),
                                        instruction(0xbf, 3, 7, 0, 0),
                                        instruction(0xa7, 3, 0, 0, 1),
                                        instruction(0x18, 2, 1, 0, 0),
                                        instruction(0, 0, 0, 0, 0),
                                        instruction(0xb7, 4, 0, 0, 0),
                                        instruction(0x85, 0, 0, 0, kSocketRedirectHelper),
                                        instruction(0x95, 0, 0, 0, 0),
                                        instruction(0xb7, 0, 0, 0, 1),
                                        instruction(0x95, 0, 0, 0, 0),
                                        instruction(0xb7, 0, 0, 0, 0),
                                        instruction(0x95, 0, 0, 0, 0)};
    constexpr i64 kVerdictTailCount = sizeof(kVerdictTail) / sizeof(kVerdictTail[0]);
    range_int<0, kVerdictTailCount> verdict_index;
    do {
        (verdict_index + range_constant<kPrefixCount>()).at(out.verdict) =
            verdict_index.at(kVerdictTail);
    } while (verdict_index.try_set((verdict_index + range_constant<1>()).value()));
}
}  // namespace rut::ebpf
