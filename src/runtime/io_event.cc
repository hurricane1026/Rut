#include "rut/runtime/io_event.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "safecpp/checked_index_range.h"
#include <utility>

#include <stdint.h>

namespace rut {
namespace {

// Compare to the wire layout independently of the encoder, so a matching
// change in the encoder and decoder cannot silently move a field.
consteval bool upstream_token_matches(IoEventType type, u32 id, u32 episode, u8 aux) {
    const u64 kWire = shift_left_bits<56u>(range_int{aux}.to_u64()) |
                      shift_left_bits<32u>(range_int{episode}.to_u64()) |
                      shift_left_bits<8u>(range_int{id}.to_u64()) | std::to_underlying(type);
    NonUpstreamUserData other{};
    if (decode_non_upstream_user_data(kWire, &other)) return false;
    const auto kCompletion = decode_upstream_completion_token(kWire);
    UpstreamEventToken checked{};
    IoEvent event{};
    event.type = kCompletion.type;
    event.upstream_episode = kCompletion.episode;
    if (kCompletion.type != type || kCompletion.conn_id != id || kCompletion.aux != aux)
        return false;
    if (!episode) {
        return !decode_upstream_event_token(kWire, &checked) &&
               encode_upstream_event_token({id, type, episode, aux}) == kInvalidIoUserData &&
               kCompletion.episode == kInvalidUpstreamEventEpisode &&
               io_event_is_tagged_stale(event, 0) && io_event_is_tagged_stale(event, 1) &&
               io_event_is_tagged_stale(event, kInvalidUpstreamEventEpisode);
    }
    return encode_upstream_event_token({id, type, episode, aux}) == kWire &&
           decode_upstream_event_token(kWire, &checked) && checked.conn_id == id &&
           checked.type == type && checked.aux == aux && checked.episode == episode &&
           kCompletion.episode == episode && !io_event_is_tagged_stale(event, episode) &&
           io_event_is_tagged_stale(event, episode == 1 ? 2 : 1);
}

consteval bool upstream_wire_contract() {
    constexpr IoEventType kTypes[] = {IoEventType::UpstreamConnect,
                                      IoEventType::UpstreamRecv,
                                      IoEventType::UpstreamSend,
                                      IoEventType::RelayRead,
                                      IoEventType::RelayWrite};
    for (auto type : kTypes) {
        if (encode_upstream_event_token({0x1000000, type, 1, 0}) != kInvalidIoUserData ||
            encode_upstream_event_token({0, type, 0x1000000, 0}) != kInvalidIoUserData)
            return false;
        if (!upstream_token_matches(type, 0xffffff, 0xffffff, 0xff) ||
            !upstream_token_matches(type, 0x123456, 0, kUpstreamCloseCancelAux))
            return false;
        for (const auto bit : checked_index_range<24>::constant<24>()) {
            if (!upstream_token_matches(type, bit_mask_at<unsigned>(bit), 1, 0) ||
                !upstream_token_matches(type, 0, bit_mask_at<unsigned>(bit), 0))
                return false;
        }
        for (const auto bit : checked_index_range<8>::constant<8>()) {
            range_int<0, 256> flag;
            if (!flag.try_set(bit_mask_at<unsigned>(bit)) ||
                !upstream_token_matches(type, 0, 1, flag.to<u8>()))
                return false;
        }
    }
    // Every wire tag is either an episode event or must be rejected by this codec.
    for (const auto tag : checked_index_range<256>::constant<256>()) {
        const auto kType = IoEventType{tag.to<u8>()};
        bool expected = false;
        for (auto upstream : kTypes) expected |= kType == upstream;
        if (io_event_uses_upstream_episode(kType) != expected) return false;
        UpstreamEventToken checked{};
        if (decode_upstream_event_token((1ULL << 32u) | tag.to<unsigned>(), &checked) != expected)
            return false;
    }
    return true;
}

static_assert(upstream_wire_contract(),
              "Upstream completion token violates wire or episode contract");

// Compare the observed end to a widened sum, including endpoints that would
// alias a valid buffer position if the sum wrapped in 32 bits.
consteval bool positive_copy_span_contract() {
    constexpr u32 kOffsets[] = {0, 1, 2, UINT32_MAX - 1, UINT32_MAX};
    constexpr i32 kResults[] = {-1, 0, 1, 2, INT32_MAX};
    constexpr IoEventCopyWitness kWitnesses[] = {
        IoEventCopyWitness::None, IoEventCopyWitness::Invalid, IoEventCopyWitness::Full};
    IoEvent event{};
    for (const auto kWitness : kWitnesses) {
        event.copy_witness = kWitness;
        for (const u32 kBegin : kOffsets) {
            event.copy_begin = kBegin;
            for (const u32 kEnd : kOffsets) {
                event.copy_end = kEnd;
                for (const i32 kResult : kResults) {
                    event.result = kResult;
                    for (const u32 kCursor : kOffsets) {
                        const bool kMatches = kWitness == IoEventCopyWitness::Full && kResult > 0 &&
                                              kBegin == kCursor &&
                                              (range_int{kCursor} + range_int{kResult}).value() ==
                                                  range_int{kEnd}.value();
                        if (matches_positive_copy_span(event, kCursor) != kMatches) return false;
                    }
                }
            }
        }
    }
    return true;
}

static_assert(positive_copy_span_contract(), "Response copy violates positive span contract");

}  // namespace
}  // namespace rut
