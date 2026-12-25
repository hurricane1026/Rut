#pragma once

#include <netinet/in.h>
#include <signal.h>

namespace rut {
struct MqttRoute {
    const char* client_id;
    sockaddr_in target;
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
}  // namespace rut
