#include "fixture_privileged_listener.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/modular_int.h"
#include "rut/runtime/error.h"
#include "safecpp/checked_index_range.h"
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <limits>
#include <string_view>

namespace rut::test::fixture_privileged_listener {
namespace {

constexpr std::uint8_t kTcpListen = 0x0au;
constexpr std::uint8_t kSocketErrorSource = static_cast<std::uint8_t>(rut::Error::Source::Socket);
constexpr std::size_t kMaxSourceBytes = 256u;
constexpr std::size_t kMaxLineBytes = 512u;
constexpr std::size_t kMaxTokensPerLine = 32u;

void fail(Diagnostic& diagnostic,
          DiagnosticPhase phase,
          std::size_t rows = 0u,
          std::size_t matches = 0u,
          std::size_t owned = 0u,
          int error_number = 0) {
    diagnostic = {phase, rows, matches, owned, error_number};
}

bool is_loopback(std::uint32_t address) {
    return shift_right_bits<24u>(address) == 127u;
}

std::string ipv4_text(std::uint32_t address) {
    return std::to_string(shift_right_bits<24u>(address) & 0xffu) + "." +
           std::to_string(shift_right_bits<16u>(address) & 0xffu) + "." +
           std::to_string(shift_right_bits<8u>(address) & 0xffu) + "." +
           std::to_string(address & 0xffu);
}

bool parse_unsigned(std::string_view value, int base, std::uint64_t maximum, std::uint64_t& out) {
    if (value.empty()) return false;
    std::uint64_t parsed = 0u;
    const char* const begin = value.data();
    const char* const end = begin + value.size();
    const auto result = std::from_chars(begin, end, parsed, base);
    if (result.ec != std::errc{} || result.ptr != end || parsed > maximum) return false;
    out = parsed;
    return true;
}

bool split_tokens(std::string_view line,
                  std::array<std::string_view, kMaxTokensPerLine>& tokens,
                  std::size_t& count) {
    count = 0u;
    ::safecpp::range_int<0> cursor;
    while (cursor < line.size()) {
        while (cursor < line.size() &&
               (line[cursor.index()] == ' ' || line[cursor.index()] == '\t'))
            cursor++;
        if (cursor == line.size()) break;
        const std::size_t begin = cursor.to_u64();
        while (cursor < line.size() && line[cursor.index()] != ' ' && line[cursor.index()] != '\t')
            cursor++;
        std::size_t length = 0;
        if (count == tokens.size() || sub_overflow(cursor.to_u64(), begin, &length) || length > 64u)
            return false;
        tokens[count] = line.substr(begin, length);
        if (!try_add_to(&count, 1u)) return false;
    }
    return true;
}

bool parse_endpoint(std::string_view token, std::uint32_t& ipv4, std::uint16_t& port) {
    if (token.size() != 13u || token[8] != ':') return false;
    std::uint64_t raw_address = 0u;
    std::uint64_t raw_port = 0u;
    if (!parse_unsigned(token.substr(0u, 8u), 16, 0xffffffffu, raw_address) ||
        !parse_unsigned(token.substr(9u, 4u), 16, 0xffffu, raw_port))
        return false;
    const std::uint32_t value = static_cast<std::uint32_t>(raw_address);
    ipv4 = shift_left_bits<24u>(value & 0x000000ffu) | shift_left_bits<8u>(value & 0x0000ff00u) |
           shift_right_bits<8u>(value & 0x00ff0000u) | shift_right_bits<24u>(value & 0xff000000u);
    port = static_cast<std::uint16_t>(raw_port);
    return true;
}

bool valid_owned_inodes(const std::vector<std::uint64_t>& inodes) {
    if (inodes.size() > kMaxOwnedSocketInodes) return false;
    for (auto current = inodes.begin(); current != inodes.end(); ++current)
        if (*current == 0u || std::find(inodes.begin(), current, *current) != current) return false;
    return true;
}

bool take_bounded_line(std::string_view contents, std::size_t& offset, std::string_view& line) {
    const std::size_t newline = contents.find('\n', offset);
    std::size_t length = 0;
    std::size_t next = 0;
    if (newline == std::string_view::npos || sub_overflow(newline, offset, &length) ||
        length > kMaxLineBytes || add_overflow(newline, 1u, &next))
        return false;
    line = contents.substr(offset, length);
    offset = next;
    return true;
}

bool is_owned(std::uint64_t inode, const std::vector<std::uint64_t>& owned) {
    return std::find(owned.begin(), owned.end(), inode) != owned.end();
}

bool safe_text(const std::string& value, std::size_t maximum) {
    if (value.empty() || value.size() > maximum) return false;
    for (const unsigned char byte : value)
        if (byte < 0x20u || byte > 0x7eu) return false;
    return true;
}

}  // namespace

bool validate_listener_plan(const ListenerPlan& plan,
                            ListenerPlanText& text,
                            Diagnostic& diagnostic) {
    text = {};
    diagnostic = {};
    if (plan.port == 0u || plan.port > std::numeric_limits<std::uint16_t>::max() ||
        plan.positive_ipv4 == 0u || plan.guard_ipv4 == 0u ||
        plan.positive_ipv4 == plan.guard_ipv4 || is_loopback(plan.positive_ipv4) ||
        is_loopback(plan.guard_ipv4)) {
        fail(diagnostic, DiagnosticPhase::Plan);
        return false;
    }
    text.positive_ipv4 = ipv4_text(plan.positive_ipv4);
    text.guard_ipv4 = ipv4_text(plan.guard_ipv4);
    const std::string port = std::to_string(plan.port);
    text.positive_endpoint = text.positive_ipv4 + ":" + port;
    text.guard_endpoint = text.guard_ipv4 + ":" + port;
    text.wildcard_endpoint = ":" + port;
    return true;
}

bool build_listener_source(const ListenerPlan& plan,
                           ListenerSourceKind kind,
                           std::string& source,
                           Diagnostic& diagnostic) {
    source.clear();
    ListenerPlanText text;
    if (!validate_listener_plan(plan, text, diagnostic)) return false;
    if (kind != ListenerSourceKind::Exact && kind != ListenerSourceKind::Wildcard) {
        fail(diagnostic, DiagnosticPhase::Source);
        return false;
    }
    const std::string endpoint =
        kind == ListenerSourceKind::Exact ? text.positive_endpoint : text.wildcard_endpoint;
    source = "listen " + endpoint + "\n" + "route GET \"/\" { return 204 }\n";
    if (source.size() > kMaxSourceBytes) {
        fail(diagnostic, DiagnosticPhase::Source);
        return false;
    }
    diagnostic = {};
    return true;
}

bool parse_proc_net_tcp(const std::string& contents, ProcTcpTable& table, Diagnostic& diagnostic) {
    table = {};
    diagnostic = {};
    if (contents.empty() || contents.size() > kMaxProcBytes || contents.back() != '\n' ||
        contents.find('\0') != std::string::npos) {
        fail(diagnostic, DiagnosticPhase::ProcHeader);
        return false;
    }

    std::size_t offset = 0u;
    while (offset < contents.size()) {
        const bool header = offset == 0u;
        std::string_view line;
        if (!take_bounded_line(contents, offset, line)) {
            fail(diagnostic, DiagnosticPhase::ProcRow, table.count);
            return false;
        }
        std::array<std::string_view, kMaxTokensPerLine> tokens{};
        std::size_t token_count = 0u;
        if (!split_tokens(line, tokens, token_count)) {
            fail(diagnostic,
                 header ? DiagnosticPhase::ProcHeader : DiagnosticPhase::ProcRow,
                 table.count);
            return false;
        }
        if (header) {
            static constexpr std::array<std::string_view, 10> kHeader{"sl",
                                                                      "local_address",
                                                                      "rem_address",
                                                                      "st",
                                                                      "tx_queue",
                                                                      "rx_queue",
                                                                      "tr",
                                                                      "tm->when",
                                                                      "retrnsmt",
                                                                      "uid"};
            // Linux prints "tx_queue rx_queue" and "tr tm->when" as header pairs, while data
            // folds each pair into one colon-separated token. Require the stable named prefix
            // through inode, accepting either kernel whitespace grouping.
            const bool canonical =
                token_count >= 12u && tokens[0] == kHeader[0] && tokens[1] == kHeader[1] &&
                tokens[2] == kHeader[2] && tokens[3] == kHeader[3] && tokens[4] == kHeader[4] &&
                tokens[5] == kHeader[5] && tokens[6] == kHeader[6] && tokens[7] == kHeader[7] &&
                tokens[8] == kHeader[8] && tokens[9] == kHeader[9] && tokens[10] == "timeout" &&
                tokens[11] == "inode";
            if (!canonical) {
                fail(diagnostic, DiagnosticPhase::ProcHeader);
                return false;
            }
            continue;
        }
        if (line.empty()) {
            fail(diagnostic, DiagnosticPhase::ProcRow, table.count);
            return false;
        }
        if (token_count < 10u || table.count == table.rows.size()) {
            fail(diagnostic, DiagnosticPhase::ProcRow, table.count);
            return false;
        }
        std::uint64_t slot = 0u;
        auto slot_text = tokens[0];
        if (slot_text.empty() || slot_text.back() != ':') {
            fail(diagnostic, DiagnosticPhase::ProcRow, table.count);
            return false;
        }
        slot_text.remove_suffix(1u);
        if (!parse_unsigned(slot_text, 10, UINT32_MAX, slot)) {
            fail(diagnostic, DiagnosticPhase::ProcRow, table.count);
            return false;
        }
        ProcTcpRecord record{};
        std::uint32_t remote_ipv4 = 0u;
        std::uint16_t remote_port = 0u;
        std::uint64_t state = 0u;
        if (!parse_endpoint(tokens[1], record.local_ipv4, record.local_port) ||
            !parse_endpoint(tokens[2], remote_ipv4, remote_port) || tokens[3].size() != 2u ||
            !parse_unsigned(tokens[3], 16, 0xffu, state) ||
            !parse_unsigned(
                tokens[9], 10, std::numeric_limits<std::uint64_t>::max(), record.inode)) {
            fail(diagnostic, DiagnosticPhase::ProcRow, table.count);
            return false;
        }
        record.remote_ipv4 = remote_ipv4;
        record.remote_port = remote_port;
        record.state = static_cast<std::uint8_t>(state);
        for (::safecpp::range_int<0> i; i < table.count; ++i) {
            const ProcTcpRecord& prior = table.rows[i.index()];
            const bool duplicate_record =
                prior.local_ipv4 == record.local_ipv4 && prior.local_port == record.local_port &&
                prior.state == record.state && prior.inode == record.inode;
            const bool reused_inode = record.inode != 0u && prior.inode == record.inode;
            if (duplicate_record || reused_inode) {
                fail(diagnostic, DiagnosticPhase::ProcRow, table.count);
                return false;
            }
        }
        table.rows[table.count] = record;
        if (!try_add_to(&table.count, 1u)) {
            fail(diagnostic, DiagnosticPhase::ProcRow, table.count);
            return false;
        }
    }
    diagnostic.row_count = table.count;
    return true;
}

bool classify_guard_reservation(const ProcTcpTable& table,
                                const ListenerPlan& plan,
                                std::uint64_t target_owned_socket_inode,
                                GuardReservationEvidence& evidence,
                                Diagnostic& diagnostic) {
    evidence = {};
    diagnostic = {};
    ListenerPlanText text;
    if (!validate_listener_plan(plan, text, diagnostic)) return false;
    if (table.count > table.rows.size() || target_owned_socket_inode == 0u) {
        fail(diagnostic,
             DiagnosticPhase::Ownership,
             table.count,
             0u,
             target_owned_socket_inode == 0u ? 0u : 1u);
        return false;
    }
    const std::uint16_t selected_port = static_cast<std::uint16_t>(plan.port);
    std::size_t port_records = 0u;
    for (::safecpp::range_int<0> i; i < table.count; ++i) {
        const ProcTcpRecord& row = table.rows[i.index()];
        if (row.local_port == selected_port && !try_add_to(&port_records, 1u)) {
            fail(diagnostic, DiagnosticPhase::Evidence, table.count);
            return false;
        }
    }
    if (port_records != 0u) {
        fail(diagnostic, DiagnosticPhase::Evidence, table.count, port_records, 1u);
        return false;
    }
    evidence.target_owned_inode = target_owned_socket_inode;
    diagnostic = {DiagnosticPhase::None, table.count, 0u, 1u, 0};
    return true;
}

bool classify_listener_evidence(const ProcTcpTable& table,
                                const ListenerPlan& plan,
                                const std::vector<std::uint64_t>& child_owned_socket_inodes,
                                ListenerEvidenceKind expected,
                                ListenerEvidence& evidence,
                                Diagnostic& diagnostic) {
    evidence = {};
    diagnostic = {};
    ListenerPlanText text;
    if (!validate_listener_plan(plan, text, diagnostic)) return false;
    if (table.count > table.rows.size() || !valid_owned_inodes(child_owned_socket_inodes)) {
        fail(diagnostic, DiagnosticPhase::Ownership, table.count);
        return false;
    }
    const bool listener_expected = expected == ListenerEvidenceKind::ExactPositive ||
                                   expected == ListenerEvidenceKind::Wildcard;
    if ((listener_expected && child_owned_socket_inodes.size() != 1u) ||
        (expected == ListenerEvidenceKind::PortAbsent && !child_owned_socket_inodes.empty())) {
        fail(diagnostic,
             DiagnosticPhase::Ownership,
             table.count,
             0u,
             child_owned_socket_inodes.size());
        return false;
    }
    if (!listener_expected && expected != ListenerEvidenceKind::PortAbsent) {
        fail(diagnostic, DiagnosticPhase::Evidence, table.count);
        return false;
    }
    const std::uint16_t selected_port = static_cast<std::uint16_t>(plan.port);

    std::size_t listeners = 0u;
    std::size_t port_records = 0u;
    std::size_t positive = 0u;
    std::size_t wildcard = 0u;
    std::size_t guard = 0u;
    std::size_t owned = 0u;
    std::uint64_t selected_inode = 0u;
    for (::safecpp::range_int<0> i; i < table.count; ++i) {
        const ProcTcpRecord& row = table.rows[i.index()];
        if (row.local_port != selected_port) continue;
        if (!try_add_to(&port_records, 1u)) {
            fail(diagnostic, DiagnosticPhase::Evidence, table.count);
            return false;
        }
        if (row.state != kTcpListen) continue;
        const bool belongs_to_child = is_owned(row.inode, child_owned_socket_inodes);
        if (!try_add_to(&listeners, 1u) ||
            !try_add_to(&positive, row.local_ipv4 == plan.positive_ipv4) ||
            !try_add_to(&wildcard, row.local_ipv4 == 0u) ||
            !try_add_to(&guard, row.local_ipv4 == plan.guard_ipv4) ||
            !try_add_to(&owned, belongs_to_child)) {
            fail(diagnostic, DiagnosticPhase::Evidence, table.count);
            return false;
        }
        if (belongs_to_child) selected_inode = row.inode;
    }

    const bool exact_ok = expected == ListenerEvidenceKind::ExactPositive && listeners == 1u &&
                          positive == 1u && wildcard == 0u && guard == 0u && owned == 1u;
    const bool wildcard_ok = expected == ListenerEvidenceKind::Wildcard && listeners == 1u &&
                             positive == 0u && wildcard == 1u && guard == 0u && owned == 1u;
    const bool absent_ok = expected == ListenerEvidenceKind::PortAbsent && port_records == 0u &&
                           listeners == 0u && positive == 0u && wildcard == 0u && guard == 0u &&
                           owned == 0u;
    if (!exact_ok && !wildcard_ok && !absent_ok) {
        fail(diagnostic,
             DiagnosticPhase::Evidence,
             table.count,
             expected == ListenerEvidenceKind::PortAbsent ? port_records : listeners,
             owned);
        return false;
    }
    evidence.kind = expected;
    evidence.guard_covered_by_listener = expected == ListenerEvidenceKind::Wildcard;
    evidence.child_owned_inode = expected == ListenerEvidenceKind::PortAbsent ? 0u : selected_inode;
    diagnostic = {DiagnosticPhase::None,
                  table.count,
                  expected == ListenerEvidenceKind::PortAbsent ? port_records : listeners,
                  owned,
                  0};
    return true;
}

bool classify_collision_log(const std::string& log,
                            const std::string& expected_source_path,
                            std::uint8_t expected_optimization_level,
                            CollisionLogEvidence& evidence,
                            Diagnostic& diagnostic) {
    evidence = {};
    diagnostic = {};
    if (!safe_text(expected_source_path, 256u) || expected_optimization_level > 3u || log.empty() ||
        log.size() > kMaxCollisionLogBytes || log.back() != '\n' ||
        log.find('\0') != std::string::npos ||
        log.find("Listening on port ") != std::string::npos) {
        fail(diagnostic, DiagnosticPhase::CollisionLog);
        return false;
    }

    std::array<std::string_view, 4> lines{};
    std::size_t count = 0u;
    std::size_t offset = 0u;
    while (offset < log.size()) {
        if (count == lines.size() || !take_bounded_line(log, offset, lines[count]) ||
            !try_add_to(&count, 1u)) {
            fail(diagnostic, DiagnosticPhase::CollisionLog, count);
            return false;
        }
    }
    const std::string loaded = "Loaded program: " + expected_source_path + " (opt O" +
                               std::to_string(expected_optimization_level) + ")";
    const std::string failure =
        "Failed to create listen socket for shard 0 (errno=" + std::to_string(EADDRINUSE) +
        ", source=" + std::to_string(kSocketErrorSource) + ")";
    if (count != 3u || lines[0] != loaded || lines[2] != failure) {
        fail(diagnostic, DiagnosticPhase::CollisionLog, count);
        return false;
    }
    if (lines[1] == "Backend: epoll")
        evidence.backend = CollisionBackend::Epoll;
    else if (lines[1] == "Backend: io_uring")
        evidence.backend = CollisionBackend::IoUring;
    else {
        fail(diagnostic, DiagnosticPhase::CollisionLog, count);
        return false;
    }
    evidence.optimization_level = expected_optimization_level;
    evidence.error_number = EADDRINUSE;
    diagnostic = {DiagnosticPhase::None, count, 1u, 0u, EADDRINUSE};
    return true;
}

}  // namespace rut::test::fixture_privileged_listener
