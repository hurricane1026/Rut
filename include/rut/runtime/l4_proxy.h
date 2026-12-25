#pragma once

#include "rut/common/types.h"

#include <netinet/in.h>
#include <signal.h>

namespace rut {
struct MqttRoute {
    const char* client_id;
    sockaddr_in target;
};
inline constexpr int kMaxSniTargets = 16;
struct SniTarget {
    char name[254]{};
    sockaddr_in address{};
};
struct SniTargetTable {
    SniTarget entries[kMaxSniTargets]{};
    i64 count = 0;
};
// Takes ownership of listener_fd on every path.
[[nodiscard]] int run_tcp_proxy(int listener_fd,
                                const sockaddr_in& target,
                                bool use_uring,
                                volatile sig_atomic_t* stop,
                                void (*ready)(int, bool));
// routes points to exactly two entries for the duration of this call.
[[nodiscard]] int run_mqtt_proxy(int listener_fd,
                                 const MqttRoute* routes,
                                 bool use_uring,
                                 volatile sig_atomic_t* stop,
                                 void (*ready)(int, bool));
[[nodiscard]] int run_tls_passthrough(int listener_fd,
                                      const SniTargetTable& targets,
                                      bool use_uring,
                                      volatile sig_atomic_t* stop,
                                      void (*ready)(int, bool));
}  // namespace rut
