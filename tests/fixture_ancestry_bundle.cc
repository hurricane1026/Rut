#include "fixture_ancestry_bundle.h"

#include "fixture_cmsg_sizes.h"
#include "fixture_wire.h"
#include "rut/common/checked_index_range.h"
#include "safecpp/checked_index_range.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <limits>

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace rut::test::fixture_ancestry_bundle {
namespace {

bool wait_fd(int fd, short events, std::chrono::steady_clock::time_point deadline) {
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                              deadline - std::chrono::steady_clock::now())
                              .count();
        if (left <= 0 || left > std::numeric_limits<int>::max()) return false;
        pollfd descriptor{fd, events, 0};
        const int result = poll(&descriptor, 1, static_cast<int>(left));
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0) return false;
        return (descriptor.revents & events) != 0;
    }
}

bool send_plain(int fd,
                const unsigned char* data,
                size_t size,
                std::chrono::steady_clock::time_point deadline) {
    size_t offset = 0;
    while (offset != size) {
        if (!wait_fd(fd, POLLOUT, deadline)) return false;
        size_t remaining = 0;
        if (sub_overflow(size, offset, &remaining)) return false;
        const ssize_t count = send(fd, data + offset, remaining, MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0 || !try_add_to(&offset, count) || offset > size) return false;
    }
    return true;
}

bool parse_header(const std::array<unsigned char, kHeaderBytes>& wire,
                  size_t& node_count,
                  size_t& fd_count) {
    size_t at = 0;
    u32 magic = 0;
    u16 version = 0;
    u16 type = 0;
    u16 nodes = 0;
    u16 fds = 0;
    u16 flags = 0;
    u16 reserved = 0;
    u16 expected_fds = 0;
    if (!read_fixture_integer(wire.data(), wire.size(), at, magic) ||
        !read_fixture_integer(wire.data(), wire.size(), at, version) ||
        !read_fixture_integer(wire.data(), wire.size(), at, type) ||
        !read_fixture_integer(wire.data(), wire.size(), at, nodes) ||
        !read_fixture_integer(wire.data(), wire.size(), at, fds) ||
        !read_fixture_integer(wire.data(), wire.size(), at, flags) ||
        !read_fixture_integer(wire.data(), wire.size(), at, reserved) || at != wire.size() ||
        magic != kMagic || version != kVersion || type != kType || flags != kAnchorLast ||
        reserved != 0 || nodes == 0 || nodes > kMaxNodes ||
        mul_overflow(nodes, kFdsPerNode, &expected_fds) || fds != expected_fds || fds > kMaxFdCount)
        return false;
    node_count = nodes;
    fd_count = fds;
    return true;
}

void close_raw(std::array<int, kMaxFdCount>& fds) {
    for (int& fd : fds) {
        if (fd >= 0) close(fd);
        fd = -1;
    }
}

void close_rights(const msghdr& message) {
    msghdr copy = message;
    for (cmsghdr* header = CMSG_FIRSTHDR(&copy); header != nullptr;
         header = CMSG_NXTHDR(&copy, header)) {
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
            header->cmsg_len < CMSG_LEN(0) || header->cmsg_len > message.msg_controllen)
            continue;
        size_t bytes = 0;
        if (sub_overflow(header->cmsg_len, CMSG_LEN(0), &bytes)) continue;
        const int* values = reinterpret_cast<const int*>(CMSG_DATA(header));
        for (const int* end = values + divide_const<sizeof(int)>(bytes); values != end; ++values)
            if (*values >= 0) close(*values);
    }
}

bool receive_fragment(int fd,
                      unsigned char* data,
                      size_t size,
                      std::chrono::steady_clock::time_point deadline,
                      std::array<int, kMaxFdCount>& rights,
                      size_t& rights_count,
                      bool expect_rights,
                      ssize_t& count) {
    if (!wait_fd(fd, POLLIN, deadline)) return false;
    alignas(cmsghdr)
        std::array<unsigned char,
                   CMSG_SPACE((kMaxFdCount + 1) * sizeof(int)) + CMSG_SPACE(sizeof(ucred))>
            control{};
    iovec vector{data, size};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    do {
        count = recvmsg(fd, &message, MSG_CMSG_CLOEXEC);
    } while (count < 0 && errno == EINTR);
    if (count <= 0 || (message.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) != 0) {
        close_rights(message);
        return false;
    }
    cmsghdr* only = CMSG_FIRSTHDR(&message);
    if (!expect_rights) {
        if (only != nullptr) {
            close_rights(message);
            return false;
        }
        return true;
    }
    if (only == nullptr || CMSG_NXTHDR(&message, only) != nullptr ||
        only->cmsg_level != SOL_SOCKET || only->cmsg_type != SCM_RIGHTS ||
        only->cmsg_len < CMSG_LEN(0) || only->cmsg_len > message.msg_controllen) {
        close_rights(message);
        return false;
    }
    size_t bytes = 0;
    if (sub_overflow(only->cmsg_len, CMSG_LEN(0), &bytes) || bytes == 0 ||
        remainder_const<sizeof(int)>(bytes) != 0 ||
        divide_const<sizeof(int)>(bytes) > kMaxFdCount) {
        close_rights(message);
        return false;
    }
    rights_count = divide_const<sizeof(int)>(bytes);
    const int* values = reinterpret_cast<const int*>(CMSG_DATA(only));
    checked_index_range<kMaxFdCount> received;
    if (!decltype(received)::try_make(rights_count, &received)) {
        close_rights(message);
        return false;
    }
    for (const auto index : received) {
        if (values[index.index()] < 0) {
            close_rights(message);
            return false;
        }
        rights[index.index()] = values[index.index()];
    }
    return true;
}

bool no_trailing_data(int fd, std::string& error) {
    pollfd descriptor{fd, POLLIN, 0};
    int result;
    do {
        result = poll(&descriptor, 1, 0);
    } while (result < 0 && errno == EINTR);
    if (result < 0) {
        error = "ancestry trailing-data poll failed";
        return false;
    }
    if (result == 0 || (descriptor.revents & POLLIN) == 0) return true;
    unsigned char byte = 0;
    alignas(cmsghdr) std::array<unsigned char, CMSG_SPACE(sizeof(int))> control{};
    iovec vector{&byte, 1};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    ssize_t count;
    do {
        count = recvmsg(fd, &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
    } while (count < 0 && errno == EINTR);
    if (count > 0 || CMSG_FIRSTHDR(&message) != nullptr) {
        close_rights(message);
        error = "ancestry record had trailing data or ancillary";
        return false;
    }
    if (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        error = "ancestry trailing-data receive failed";
        return false;
    }
    return true;
}

}  // namespace

void AncestryBundle::close() {
    for (identity::RoleBundle& node : nodes) node.close();
    nodes.clear();
}

std::vector<unsigned char> encode_header(size_t node_count) {
    u16 nodes = 0;
    u16 fds = 0;
    if (add_overflow(node_count, 0, &nodes) || mul_overflow(nodes, kFdsPerNode, &fds)) return {};
    std::vector<unsigned char> output;
    output.reserve(kHeaderBytes);
    append_fixture_integer(output, kMagic);
    append_fixture_integer(output, kVersion);
    append_fixture_integer(output, kType);
    append_fixture_integer(output, nodes);
    append_fixture_integer(output, fds);
    append_fixture_integer(output, kAnchorLast);
    append_fixture_integer(output, u16{0});
    return output;
}

bool extract_evidence(const AncestryBundle& bundle,
                      std::vector<identity::ProcessIdentityEvidence>& evidence,
                      std::string& error) {
    evidence.clear();
    if (bundle.nodes.empty() || bundle.nodes.size() > kMaxNodes) {
        error = "ancestry node count was out of bounds";
        return false;
    }
    evidence.reserve(bundle.nodes.size());
    for (const identity::RoleBundle& node : bundle.nodes) {
        identity::ProcessIdentityEvidence item;
        if (!identity::extract_process_identity_evidence(
                node, identity::Role::Ancestry, item, error)) {
            evidence.clear();
            return false;
        }
        for (const auto& previous : evidence)
            if (previous.identity.pid == item.identity.pid) {
                error = "ancestry record duplicated a process PID";
                evidence.clear();
                return false;
            }
        evidence.push_back(std::move(item));
    }
    error.clear();
    return true;
}

bool validate_bundle(const AncestryBundle& bundle, std::string& error) {
    std::vector<identity::ProcessIdentityEvidence> ignored;
    if (!extract_evidence(bundle, ignored, error)) return false;
    std::array<int, kMaxFdCount> raw{};
    raw.fill(-1);
    size_t count = 0;
    for (const identity::RoleBundle& node : bundle.nodes)
        for (const int fd : node.fds) {
            for (const int* previous = raw.data(); previous != raw.data() + count; ++previous)
                if (*previous == fd) {
                    error = "ancestry source reused a raw FD";
                    return false;
                }
            if (count >= raw.size()) {
                error = "ancestry source FD count exceeded capacity";
                return false;
            }
            raw[count] = fd;
            if (!try_add_to(&count, 1u)) return false;
        }
    return true;
}

bool send_bundle(int fd,
                 const AncestryBundle& bundle,
                 std::chrono::steady_clock::time_point deadline) {
    std::string error;
    if (fd < 0 || !validate_bundle(bundle, error)) return false;
    const std::vector<unsigned char> wire = encode_header(bundle.nodes.size());
    std::array<int, kMaxFdCount> rights{};
    rights.fill(-1);
    size_t count = 0;
    for (const identity::RoleBundle& node : bundle.nodes)
        for (const int node_fd : node.fds) {
            if (count >= rights.size()) return false;
            rights[count] = node_fd;
            if (!try_add_to(&count, 1u)) return false;
        }
    range_int<0, kMaxFdCount + 1> bounded_count;
    if (!bounded_count.try_set(count)) return false;
    const auto rights_bytes = bounded_count.scaled_by<sizeof(int)>();
    alignas(cmsghdr) std::array<unsigned char, CMSG_SPACE(kMaxFdCount * sizeof(int))> control{};
    iovec vector{const_cast<unsigned char*>(wire.data()), wire.size()};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
    message.msg_control = control.data();
    message.msg_controllen = RightsCmsgSizes<kMaxFdCount>::table.spaces[bounded_count.index()];
    cmsghdr* header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = RightsCmsgSizes<kMaxFdCount>::table.lengths[bounded_count.index()];
    memcpy(CMSG_DATA(header), rights.data(), rights_bytes.to_u64());
    if (!wait_fd(fd, POLLOUT, deadline)) return false;
    ssize_t sent;
    do {
        sent = sendmsg(fd, &message, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    size_t remaining = 0;
    if (sent <= 0 || sub_overflow(wire.size(), sent, &remaining)) return false;
    return send_plain(fd, wire.data() + sent, remaining, deadline);
}

bool receive_bundle(int fd,
                    AncestryBundle& bundle,
                    std::chrono::steady_clock::time_point deadline,
                    std::string& error) {
    bundle.close();
    error.clear();
    std::array<unsigned char, kHeaderBytes> wire{};
    std::array<int, kMaxFdCount> raw{};
    raw.fill(-1);
    size_t rights_count = 0;
    ssize_t received = 0;
    if (fd < 0 || !receive_fragment(
                      fd, wire.data(), wire.size(), deadline, raw, rights_count, true, received)) {
        close_raw(raw);
        error = "ancestry header/rights receive failed";
        return false;
    }
    size_t offset = 0;
    if (add_overflow(received, 0, &offset)) {
        close_raw(raw);
        error = "invalid ancestry header length";
        return false;
    }
    while (offset != wire.size()) {
        size_t remaining = 0;
        if (sub_overflow(wire.size(), offset, &remaining) ||
            !receive_fragment(fd,
                              wire.data() + offset,
                              remaining,
                              deadline,
                              raw,
                              rights_count,
                              false,
                              received) ||
            !try_add_to(&offset, received)) {
            close_raw(raw);
            error = "ancestry fragmented header receive failed";
            return false;
        }
    }
    size_t node_count = 0;
    size_t fd_count = 0;
    if (!parse_header(wire, node_count, fd_count) || rights_count != fd_count) {
        close_raw(raw);
        error = "ancestry header or exact FD count was invalid";
        return false;
    }
    const int* const last = raw.data() + rights_count;
    for (const int* left = raw.data(); left != last; ++left)
        for (const int* right = left + 1; right != last; ++right)
            if (*left == *right) {
                close_raw(raw);
                error = "ancestry receiver observed a duplicate raw FD";
                return false;
            }
    if (!no_trailing_data(fd, error)) {
        close_raw(raw);
        return false;
    }
    bundle.nodes.reserve(node_count);
    int* next_fd = raw.data();
    for (::safecpp::range_int<0> node; node < node_count; ++node) {
        std::array<int, identity::kFdsPerRole> node_fds{};
        for (int& slot : node_fds) {
            slot = *next_fd;
            *next_fd++ = -1;
        }
        identity::RoleBundle adopted;
        if (!identity::adopt_role(identity::Role::Ancestry, node_fds, adopted, error)) {
            close_raw(raw);
            bundle.close();
            return false;
        }
        bundle.nodes.push_back(std::move(adopted));
    }
    close_raw(raw);
    if (!validate_bundle(bundle, error)) {
        bundle.close();
        return false;
    }
    return true;
}

}  // namespace rut::test::fixture_ancestry_bundle
