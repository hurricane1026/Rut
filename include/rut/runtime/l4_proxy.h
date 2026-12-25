#pragma once

#include <netinet/in.h>
#include <signal.h>

namespace rut {
// Takes ownership of listener_fd on every path.
[[nodiscard]] int run_tcp_proxy(int listener_fd,
                                const sockaddr_in& target,
                                bool use_uring,
                                volatile sig_atomic_t* stop,
                                void (*ready)(int, bool));
}  // namespace rut
