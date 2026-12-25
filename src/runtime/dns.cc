#include "rut/runtime/dns.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/platform/socket.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/cstring_view.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/poll.h>
#if defined(__linux__)
#include <sys/random.h>
#elif defined(__APPLE__)
#include <sys/random.h>
#endif
#include <sys/socket.h>
#include <unistd.h>

namespace rut {
namespace {
u16 word(const u8* p) {
    return (range_int(p[0]).scaled_by<256>() + range_int(p[1])).to<u16>();
}
u32 number(const u8* p) {
    return (range_int{word(p)}.scaled_by<65536>() + range_int{word(p + 2)}).to<u32>();
}
void put(u8* p, u16 v) {
    p[0] = range_int(v).divided_by<256>().to<u8>();
    p[1] = bounded_remainder<256>(v).to<u8>();
}
[[nodiscard]] u8 lower(u8 c) {
    range_int<'A', 'Z' + 1> upper;
    if (!upper.try_set(c)) return c;
    return (upper + range_int<'a' - 'A', 'a' - 'A' + 1>{}).to<u8>();
}
// Compression pointers must move backwards. Both jumps and expanded names are bounded.
[[nodiscard]] bool name_at(const u8* p, i64 len, i64* offset, char (&out)[254]) {
    using WirePosition = range_int<0, __int128_t{UINT32_MAX} + 1>;
    using WireByteIndex = range_int<0, UINT32_MAX>;
    WirePosition at, compressed_end, wire_size;
    range_int<0, sizeof(out)> used;
    range_int<0, 18> jumps;
    auto* output = reinterpret_cast<u8*>(out);
    if (!wire_size.try_set(len) || !at.try_set(*offset) || at.value() > len) return false;
    const auto wire_last = wire_size - range_constant<1>();
    for ([[maybe_unused]] const auto labels :
         ::safecpp::checked_index_range<128>::constant<128>()) {
        WireByteIndex wire_idx;
        if (!wire_idx.try_set_at_most(at, wire_last)) return false;
        const auto kStart = at;
        const u8 kN = p[wire_idx.index()];
        if (!at.try_set((at + range_constant<1>()).value())) return false;
        if ((kN & 0xc0u) == 0xc0u) {
            if (!wire_idx.try_set_at_most(at, wire_last) ||
                !jumps.try_set((jumps + range_constant<1>()).value()) || jumps > 16)
                return false;
            const auto high = bounded_remainder<64>(kN).scaled_by<256>();
            const auto kTarget = high + range_int{p[wire_idx.index()]};
            if (!at.try_set((at + range_constant<1>()).value())) return false;
            if (kTarget < 12 || kTarget.value() >= kStart.value()) return false;
            if (compressed_end == 0) compressed_end = at;
            at = kTarget;
            continue;
        }
        if ((kN & 0xc0u) != 0u) return false;
        if (!kN) {
            *offset = (compressed_end == 0 ? at : compressed_end).value();
            output[used.index()] = 0;
            return true;
        }
        const auto label = range_int{kN};
        const auto separator = range_int{u8{used != 0}};
        if ((at + label).value() > wire_size.value() ||
            (used + label + separator).value() >= range_constant<sizeof(out)>().value())
            return false;
        if (used != 0) {
            output[used.index()] = '.';
            if (!used.try_set((used + range_constant<1>()).value())) return false;
        }
        for (::safecpp::range_int<0> i; i < range_int{kN}.value(); ++i) {
            if (!wire_idx.try_set_at_most(at, wire_last)) return false;
            const u8 kC = lower(p[wire_idx.index()]);
            if (!at.try_set((at + range_constant<1>()).value())) return false;
            if ((kC < 'a' || kC > 'z') && (kC < '0' || kC > '9') && kC != '-') return false;
            output[used.index()] = kC;
            if (!used.try_set((used + range_constant<1>()).value())) return false;
        }
    }
    return false;
}
bool pending() {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}
template <size_t N>
[[nodiscard]] bool same_dns_name(const char (&lhs)[N], const char (&rhs)[N]) noexcept {
    safecpp::c_string_view left;
    safecpp::c_string_view right;
    return safecpp::c_string_view::try_from_array(lhs, &left) &&
           safecpp::c_string_view::try_from_array(rhs, &right) && left.equals(right);
}
// DNS names have at most 253 characters plus a terminator.
bool copy_dns_name(char (&destination)[254], const char* source) {
    if (!source) return false;
    range_int<0, sizeof(destination)> len;
    if (!len.try_set(strnlen(source, sizeof(destination)))) return false;
    constexpr auto kTerminatorSize = range_int<1, 2>::constant<1>();
    memcpy(destination, source, (len + kTerminatorSize).to_u64());
    return true;
}
}  // namespace
bool dns_hostname(char* name) {
    // Allow one extra character for the final root dot.
    range_int<1, 255> length;
    if (!name || !length.try_set(strnlen(name, 255))) return false;
    const auto kLast = length - range_int<1, 2>{};
    const bool kRootDot = name[kLast.index()] == '.';
    const i64 len = kRootDot ? kLast.value() : length.value();
    if (kRootDot) name[kLast.index()] = 0;
    if (!len || len > 253) return false;
    bool alphabetic = false;
    range_int<0, 256> label;
    auto* bytes = reinterpret_cast<u8*>(name);
    for (range_int<0, 255> i; i <= len;) {
        const u8 kC = lower(bytes[i.index()]);
        bytes[i.index()] = kC;
        if (!kC || kC == '.') {
            if (label == 0 || label > 63 ||
                bytes[(i - range_constant<1>()).max(range_constant<0>()).index()] == '-')
                return false;
            label = {};
        } else {
            if (((kC < 'a' || kC > 'z') && (kC < '0' || kC > '9') && kC != '-') ||
                (label == 0 && kC == '-'))
                return false;
            alphabetic |= kC >= 'a' && kC <= 'z';
            if (!label.try_set((label + range_constant<1>()).value())) return false;
        }
        if (!i.try_set((i + range_constant<1>()).value())) return false;
    }
    // Ambiguous numeric spellings must not become DNS names.
    return alphabetic;
}
[[nodiscard]] i64 dns_question(const char* name, u16 id, u8* p, i64 capacity) {
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_capacity;
    if (!name || !p || !bounded_capacity.try_set(capacity) || capacity < 18) return 0;
    range_int<0, UINT32_MAX + 1LL> name_length;
    if (!name_length.try_set(strnlen(name, bounded_capacity.to_u64())) ||
        (name_length + range_int<18, 19>{}).value() > capacity)
        return 0;
    const i64 kLen = name_length.value();
    memset(p, 0, 12);
    put(p, id);
    put(p + 2, 0x0100);
    put(p + 4, 1);
    const auto limit = bounded_capacity;
    i64 at = 12, start = 0;
    for (::safecpp::range_int<0> i; i <= kLen; ++i) {
        if (name[i.index()] && name[i.index()] != '.') continue;
        range_int<0, __int128_t{UINT32_MAX} + 1> index, source_start;
        if (!index.try_set(i.value()) || !source_start.try_set(start)) return 0;
        range_int<1, 64> label;
        if (!label.try_set((index - source_start).value())) return 0;
        const u8 kN = label.to<u8>();
        range_int<0, UINT32_MAX> cursor;
        if (!cursor.try_set(at)) return 0;
        const auto label_start = cursor + range_int<1, 2>{};
        decltype(bounded_capacity) end;
        const i64 label_end = (label_start + label).value();
        if (label_end < 0 || label_end > limit || !end.try_set(label_end)) return 0;
        p[cursor.index()] = kN;
        memcpy(p + label_start.index(), name + source_start.index(), kN);
        at = end.value();
        start = (index + range_int<1, 2>{}).value();
    }
    range_int<0, __int128_t{UINT32_MAX} + 1> cursor;
    if (!cursor.try_set(at)) return 0;
    auto end = cursor;
    const i64 trailer_end = (cursor + range_int<5, 6>{}).value();
    if (trailer_end < 0 || trailer_end > limit || !end.try_set(trailer_end)) return 0;
    u8* const trailer = p + cursor.index();
    trailer[0] = 0;
    put(trailer + 1, 1);
    put(trailer + 3, 1);
    return end.value();
}
[[nodiscard]] DnsAnswer dns_answer(
    const u8* p, i64 length, const char* name, u16 id, DnsResult& result) {
    result = {};
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_length;
    if (!p || !bounded_length.try_set(length)) return DnsAnswer::Invalid;
    const auto len = bounded_length.value();
    if (len < 12 || word(p) != id || (word(p + 2) & 0xf840u) != 0x8000u || word(p + 4) != 1)
        return DnsAnswer::Invalid;
    i64 at = 12;
    char question[254]{};
    safecpp::c_string_view question_view;
    safecpp::c_string_view expected_name;
    if (!name_at(p, len, &at, question) ||
        !safecpp::c_string_view::try_from_array(question, &question_view) ||
        !safecpp::c_string_view::try_from_buffer(name, sizeof(question), &expected_name) ||
        !question_view.equals(expected_name))
        return DnsAnswer::Invalid;
    range_int<0, __int128_t{UINT32_MAX} + 1> question_at;
    if (!question_at.try_set(at) || (question_at + range_int<4, 5>{}).value() > len ||
        word(p + question_at.index()) != 1 ||
        word(p + (question_at + range_int<2, 3>{}).index()) != 1)
        return DnsAnswer::Invalid;
    at = (question_at + range_int<4, 5>{}).value();
    if ((word(p + 2) & 0x0200u) != 0u) return DnsAnswer::Truncated;
    if ((word(p + 2) & 15u) != 0u) return DnsAnswer::Failure;
    const u16 kAnswers = word(p + 6);
    const auto kCount = range_int(kAnswers) + range_int(word(p + 8)) + range_int(word(p + 10));
    const u32 kTotal = kCount.to<u32>();
    if (kTotal > 64) return DnsAnswer::Invalid;
    using DnsTtlWire = u32;  // RUT_32BIT: PROTOCOL DNS resource record TTL
    struct Record {
        char owner[254]{};
        DnsTtlWire ttl = 0;
        i64 data = 0;
        u16 type = 0, size = 0;
    };
    Record records[64]{};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kTotal; ++i) {
        auto& r = records[i.index()];
        if (!name_at(p, len, &at, r.owner)) return DnsAnswer::Invalid;
        range_int<0, __int128_t{UINT32_MAX} + 1> cursor;
        if (!cursor.try_set(at)) return DnsAnswer::Invalid;
        const auto data = cursor + range_int<10, 11>{};
        if (data.value() > len) return DnsAnswer::Invalid;
        r.data = data.value();
        const u8* const fields = p + cursor.index();
        r.type = word(fields + 2) == 1 ? word(fields) : 0;
        r.ttl = number(fields + 4);
        if (r.ttl & 0x80000000u) r.ttl = 0;
        r.size = word(fields + 8);
        const auto end = data + range_int(r.size);
        if (end.value() > len) return DnsAnswer::Invalid;
        at = end.value();
    }
    if (at != len) return DnsAnswer::Invalid;
    if (!copy_dns_name(result.canonical, name)) return DnsAnswer::Invalid;
    for (::safecpp::range_int<0, 10> depth; depth <= 8; ++depth) {
        bool alias = false;
        char target[254]{};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kAnswers; ++i) {
            const auto& r = records[i.index()];
            if (!same_dns_name(r.owner, result.canonical)) continue;
            if (r.type == 1) {
                if (r.size != 4) return DnsAnswer::Invalid;
                u32 address = 0;
                memcpy(&address, p + r.data, 4);
                bool duplicate = false;
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < result.count; ++j)
                    duplicate |= result.addresses[j.index()] == address;
                if (!duplicate) {
                    if (result.count < kMaxDnsAddresses) {
                        result.addresses[result.count] = address;
                        result.count = (range_int(result.count) + range_int<1, 2>{})
                                           .min(range_constant<kMaxDnsAddresses>())
                                           .to<decltype(result.count)>();
                    } else {
                        result.overflow = true;
                    }
                }
                if (r.ttl < result.ttl) result.ttl = r.ttl;
            } else if (r.type == 5) {
                i64 pos = r.data;
                char candidate[254]{};
                range_int<0, __int128_t{UINT32_MAX} + 1> record_data;
                if (!record_data.try_set(r.data)) return DnsAnswer::Invalid;
                const auto end = record_data + range_int{r.size};
                if (!name_at(p, len, &pos, candidate) || pos != end.value() ||
                    !dns_hostname(candidate) || (alias && !same_dns_name(candidate, target)))
                    return DnsAnswer::Invalid;
                memcpy(target, candidate, sizeof(target));
                alias = true;
                if (r.ttl < result.ttl) result.ttl = r.ttl;
            }
        }
        if (result.count) return alias ? DnsAnswer::Invalid : DnsAnswer::Addresses;
        if (!alias) return depth.to<unsigned>() ? DnsAnswer::Alias : DnsAnswer::Failure;
        if (depth == 8 || same_dns_name(target, result.canonical)) return DnsAnswer::Invalid;
        memcpy(result.canonical, target, sizeof(target));
    }
    return DnsAnswer::Invalid;
}
void DnsQuery::close() {
    if (fd >= 0) ::close(fd);
    fd = -1;
}
void DnsResolver::init() {
    memset(cache, 0, sizeof(cache));
    count = replacement = 0;
    // Cold worker initialization only. No NSS modules, search domains or implicit fallback.
    const int kFd = open("/etc/resolv.conf", O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (kFd < 0) return;
    char contents[4096]{};
    const auto kN = read(kFd, contents, sizeof(contents) - 1);
    ::close(kFd);
    if (kN <= 0) return;
    range_int<1, sizeof(contents)> read_bytes;
    if (!read_bytes.try_set(kN)) return;
    contents[read_bytes.index()] = '\0';
    range_int<0, sizeof(contents)> pos;
    while (pos.value() < read_bytes.value() && count < 3) {
        if (contents[pos.index()] == '\0') break;
        auto line_end = pos;
        while (line_end.value() < read_bytes.value() && contents[line_end.index()] != '\0' &&
               contents[line_end.index()] != '\n') {
            if (!line_end.try_set((line_end + range_constant<1>()).value())) break;
        }
        const bool has_newline =
            line_end.value() < read_bytes.value() && contents[line_end.index()] == '\n';
        if (has_newline) contents[line_end.index()] = '\0';
        char* line = contents + pos.index();
        while (*line == ' ' || *line == '\t') ++line;
        if (!strncmp(line, "nameserver", 10) && (line[10] == ' ' || line[10] == '\t')) {
            line += 10;
            while (*line == ' ' || *line == '\t') ++line;
            char* tail = line;
            while (*tail && *tail != ' ' && *tail != '\t' && *tail != '#') ++tail;
            *tail = 0;
            in_addr ip{};
            if (inet_pton(AF_INET, line, &ip) == 1) {
                range_int<0, sizeof(servers) / sizeof(servers[0])> slot;
                if (!slot.try_set(count)) RUT_TRAP("DNS server count exceeds storage");
                slot.at(servers) = ip.s_addr;
                count = (slot + range_constant<1>()).to<decltype(count)>();
            }
        }
        if (!has_newline) break;
        if (!pos.try_set((line_end + range_constant<1>()).value())) break;
    }
}
[[nodiscard]] int DnsResolver::resolve(DnsQuery& q,
                                       const char* host,
                                       DnsServerIpv4 server,
                                       u16 port,
                                       u64 epoch,
                                       u64 now,
                                       u64* expires) {
    if (!host) return -1;
    if (!q.phase) {
        safecpp::c_string_view host_view;
        if (!safecpp::c_string_view::try_from_buffer(host, sizeof(q.name), &host_view)) return -1;
        constexpr auto kAddressSlots = sizeof(DnsResult::addresses) / sizeof(q.result.addresses[0]);
        for (auto& e : cache) {
            safecpp::c_string_view cached_name;
            if (e.epoch != epoch || e.server != server || e.port != port || e.expires <= now ||
                !safecpp::c_string_view::try_from_array(e.name, &cached_name) ||
                !cached_name.equals(host_view))
                continue;
            range_int<1, __int128_t{kAddressSlots} + 1> cached_count;
            if (!cached_count.try_set(e.result.count)) continue;
            const auto selected = bounded_remainder(e.next, cached_count);
            q.result = e.result;
            e.next = wrap_seq<RingSeqTag>(e.next).next().raw();
            auto& first = range_constant<0>().at(q.result.addresses);
            auto& alternate = selected.at(q.result.addresses);
            const auto kFirst = first;
            first = alternate;
            alternate = kFirst;
            *expires = e.expires;
            return 1;
        }
        if (!copy_dns_name(q.name, host)) return -1;
        u64 next_valid = 0;
        q.valid_until = add_overflow(now, u64{60000}, &next_valid) ? ~u64{0} : next_valid;
        q.phase = 1;
    }
    constexpr i64 kServerSlots = sizeof(servers) / sizeof(servers[0]);
    range_int<1, kServerSlots + 1> available;
    range_int<0, kServerSlots> server_slot;
    if (!available.try_set(server ? 1u : count) || !server_slot.try_set(q.server) ||
        server_slot >= available.value())
        return -1;
    auto retry = [&]() {
        q.close();
        q.sent = q.received = q.size = 0;
        q.phase = 1;
        const auto next = server_slot + range_constant<1>();
        q.server = next.to<decltype(q.server)>();
        return next < available.value() ? 0 : -1;
    };
    u64 attempt_age = 0;
    if (q.fd >= 0 && (sub_overflow(now, q.attempt, &attempt_age) || attempt_age >= 1000))
        return retry();
    if (q.phase == 1) {
#if defined(__linux__)
        if (getrandom(&q.id, sizeof(q.id), GRND_NONBLOCK) != range_constant<sizeof(q.id)>().value())
            return -1;
#else
        if (getentropy(&q.id, sizeof(q.id))) return -1;
#endif
        q.question_size = 0;
        range_int<1, sizeof(q.question) - 1> length;
        if (!length.try_set(dns_question(q.name, q.id, q.question + 2, sizeof(q.question) - 2)))
            return -1;
        q.question_size = length.to<decltype(q.question_size)>();
        put(q.question, length.to<u16>());
        q.fd = platform::datagram_socket();
        if (q.fd < 0) return -1;
        sockaddr_in peer{};
        peer.sin_family = AF_INET;
        peer.sin_port = htons(port);
        peer.sin_addr.s_addr = server ? server : server_slot.at(servers);
        if (connect(q.fd, reinterpret_cast<sockaddr*>(&peer), sizeof(peer))) return retry();
        q.attempt = now;
        q.phase = 2;
    }
    if (q.fd < 0) return -1;
    if (q.phase == 2) {
        const auto kN = send(q.fd, q.question + 2, q.question_size, platform::kSendFlags);
        if (kN < 0 && pending()) return 0;
        if (kN != range_int{q.question_size}.value()) return retry();
        q.phase = 3;
        return 0;
    }
    u32 length = 0;
    if (q.phase == 3) {
        const auto kN = recv(q.fd, q.packet, 4096, MSG_TRUNC);
        if (kN < 0 && pending()) return 0;
        range_int<0, 4097> received;
        if (!received.try_set(kN)) return retry();
        length = received.to<u32>();
    } else if (q.phase == 4) {
        pollfd ready{q.fd, POLLOUT, 0};
        const int kPolled = poll(&ready, 1, 0);
        if (kPolled < 0) return errno == EINTR ? 0 : retry();
        if (!kPolled) return 0;
        int error = 0;
        socklen_t size = sizeof(error);
        if (getsockopt(q.fd, SOL_SOCKET, SO_ERROR, &error, &size) || error) return retry();
        q.phase = 5;
        return 0;
    } else if (q.phase == 5) {
        using QuestionLength = range_int<0, sizeof(q.question) + 1>;
        QuestionLength target;
        QuestionLength pending_bytes;
        const auto sent = range_int{q.sent};
        if (!target.try_set((range_int{q.question_size} + range_int<2, 3>{}).value()))
            return retry();
        const i64 pending_send = (target - sent).value();
        if (pending_send < 0 || pending_send > target || !pending_bytes.try_set(pending_send) ||
            pending_bytes.value() == 0)
            return retry();
        const auto kN =
            send(q.fd, q.question + sent.index(), pending_bytes.to_u64(), platform::kSendFlags);
        if (kN < 0 && pending()) return 0;
        QuestionLength written, next;
        if (kN <= 0 || kN > pending_bytes || !written.try_set(kN)) return retry();
        const i64 next_sent = (sent + written).value();
        if (next_sent < 0 || next_sent > target || !next.try_set(next_sent)) return retry();
        q.sent = next.to<u32>();
        if (range_int{q.sent}.value() == target.value()) q.phase = 6;
        return 0;
    } else if (q.phase == 6) {
        using PacketLength = range_int<0, sizeof(q.packet) + 1>;
        const auto received = range_int{q.received};
        constexpr auto kPrefixSize = range_int<2, 3>{};
        const auto packet_size = range_int{q.size} + kPrefixSize;
        PacketLength target;
        PacketLength pending_bytes;
        if (!target.try_set(q.received < 2 ? kPrefixSize.value() : packet_size.value()))
            return retry();
        const i64 pending_receive = (target - received).value();
        if (pending_receive < 0 || pending_receive > target ||
            !pending_bytes.try_set(pending_receive) || pending_bytes.value() == 0)
            return retry();
        const auto kN = recv(q.fd, q.packet + received.index(), pending_bytes.to_u64(), 0);
        if (kN < 0 && pending()) return 0;
        PacketLength read, next;
        if (kN <= 0 || kN > pending_bytes || !read.try_set(kN)) return retry();
        const i64 next_received = (received + read).value();
        if (next_received < 0 || next_received > target || !next.try_set(next_received))
            return retry();
        q.received = next.to<u32>();
        if (q.received == 2) {
            q.size = word(q.packet);
            if (q.size < 12 || q.size > 4096) return retry();
            return 0;
        }
        if (next.value() != packet_size.value()) return 0;
        length = q.size;
        memmove(q.packet, q.packet + 2, length);
    }
    DnsResult result;
    const auto kAnswer = dns_answer(q.packet, length, q.name, q.id, result);
    if (kAnswer == DnsAnswer::Invalid) return q.phase == 3 ? 0 : retry();
    if (kAnswer == DnsAnswer::Truncated && q.phase == 3) {
        q.close();
        q.fd = platform::stream_socket();
        if (q.fd < 0) return retry();
        sockaddr_in peer{};
        peer.sin_family = AF_INET;
        peer.sin_port = htons(port);
        peer.sin_addr.s_addr = server ? server : server_slot.at(servers);
        if (connect(q.fd, reinterpret_cast<sockaddr*>(&peer), sizeof(peer)) && errno != EINPROGRESS)
            return retry();
        q.phase = 4;
        return 0;
    }
    if (kAnswer != DnsAnswer::Addresses && kAnswer != DnsAnswer::Alias) return retry();
    const u64 ttl_ms = range_int(result.ttl).scaled_by<1000>().to_u64();
    u64 kValidUntil = 0;
    if (add_overflow(now, ttl_ms, &kValidUntil)) kValidUntil = ~u64{0};
    if (kValidUntil < q.valid_until) q.valid_until = kValidUntil;
    if (result.ttl < q.result.ttl) q.result.ttl = result.ttl;
    if (kAnswer == DnsAnswer::Alias) {
        range_int<0, 9> aliases;
        if (!aliases.try_set(q.aliases)) {
            q.close();
            return -1;
        }
        const auto next = aliases + range_constant<1>();
        q.aliases = next.to<decltype(q.aliases)>();
        if (next > 8) {
            q.close();
            return -1;
        }
        memcpy(q.name, result.canonical, sizeof(q.name));
        q.close();
        q.phase = 1;
        q.sent = q.received = q.size = 0;
        return 0;
    }
    result.ttl = q.result.ttl;
    q.result = result;
    q.close();
    *expires = q.valid_until;
    if (result.ttl && *expires > now) {
        constexpr auto kCacheSlots = sizeof(cache) / sizeof(cache[0]);
        auto& e = bounded_remainder<kCacheSlots>(replacement).at(cache);
        replacement = wrap_seq<RingSeqTag>(replacement).next().raw();
        e = {};
        if (copy_dns_name(e.name, host)) {
            e.server = server;
            e.port = port;
            e.epoch = epoch;
            e.expires = *expires;
            e.result = result;
            e.next = 1;
        }
    }
    return 1;
}
}  // namespace rut
