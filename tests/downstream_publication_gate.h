#pragma once

#include "safecpp/checked_arithmetic_c.h"
#if defined(__cplusplus)
#include "safecpp/checked_arithmetic.h"
#endif

#include <errno.h>
#include <linux/futex.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define RUT_DOWNSTREAM_GATE_MAGIC UINT64_C(0x5255544741544531)
#define RUT_DOWNSTREAM_GATE_VERSION UINT32_C(3)
#define RUT_DOWNSTREAM_GATE_PREFIX_CAPACITY UINT32_C(32)
#define RUT_DOWNSTREAM_GATE_REQUEST_CAPACITY UINT32_C(512)

enum rut_downstream_gate_state {
    RUT_DOWNSTREAM_GATE_DISARMED = 0,
    RUT_DOWNSTREAM_GATE_ARMED = 1,
    RUT_DOWNSTREAM_GATE_HIT = 2,
    RUT_DOWNSTREAM_GATE_R2_SENT = 3,
    RUT_DOWNSTREAM_GATE_R2_ARRIVED = 4,
    RUT_DOWNSTREAM_GATE_RELEASED = 5,
    RUT_DOWNSTREAM_GATE_FAILED = 6,
    RUT_DOWNSTREAM_GATE_INGRESS_HIT = 7,
    RUT_DOWNSTREAM_GATE_INGRESS_RELEASED = 8,
};

enum rut_downstream_gate_mode {
    RUT_DOWNSTREAM_GATE_MODE_NONE = 0,
    RUT_DOWNSTREAM_GATE_MODE_LATE_SUCCESSOR = 1,
    RUT_DOWNSTREAM_GATE_MODE_COALESCED_INGRESS = 2,
};

enum rut_downstream_gate_operation {
    RUT_DOWNSTREAM_GATE_OP_NONE = 0,
    RUT_DOWNSTREAM_GATE_OP_WRITE = 1,
    RUT_DOWNSTREAM_GATE_OP_WRITEV = 2,
    RUT_DOWNSTREAM_GATE_OP_SEND = 3,
    RUT_DOWNSTREAM_GATE_OP_SENDMSG = 4,
    RUT_DOWNSTREAM_GATE_OP_RECV = 5,
};

enum rut_downstream_gate_error {
    RUT_DOWNSTREAM_GATE_ERROR_NONE = 0,
    RUT_DOWNSTREAM_GATE_ERROR_PROTOCOL = 1,
    RUT_DOWNSTREAM_GATE_ERROR_REAL_SYMBOL = 2,
    RUT_DOWNSTREAM_GATE_ERROR_RECURSION = 3,
    RUT_DOWNSTREAM_GATE_ERROR_PEER = 4,
    RUT_DOWNSTREAM_GATE_ERROR_TIMEOUT = 5,
    RUT_DOWNSTREAM_GATE_ERROR_PEEK = 6,
    RUT_DOWNSTREAM_GATE_ERROR_REQUEST_MISMATCH = 7,
    RUT_DOWNSTREAM_GATE_ERROR_TRANSITION = 8,
    RUT_DOWNSTREAM_GATE_ERROR_RECV = 9,
    RUT_DOWNSTREAM_GATE_ERROR_MODE = 10,
};

struct rut_downstream_publication_gate {
    uint64_t magic;
    uint32_t version;
    uint32_t layout_size;
    uint32_t state;
    uint32_t error_code;
    uint32_t mode;
    uint32_t hook_magic_ok;
    uint32_t hook_version;
    uint32_t hook_layout_size;
    uint32_t target_master_pid;
    uint32_t intercepted_pid;
    uint32_t intercepted_ppid;
    uint32_t target_peer_ipv4_be;
    uint16_t target_peer_port_be;
    uint16_t reserved0;
    int32_t intercepted_fd;
    uint32_t intercepted_operation;
    uint64_t intercepted_length;
    uint32_t intercepted_prefix_length;
    // In late-successor mode this is request 2. In coalesced-ingress
    // mode it is the complete expected R1||R2 first-recv payload.
    uint32_t request_two_length;
    uint32_t intercepted_wire_length;
    unsigned char intercepted_prefix[RUT_DOWNSTREAM_GATE_PREFIX_CAPACITY];
    unsigned char request_two[RUT_DOWNSTREAM_GATE_REQUEST_CAPACITY];
    // Exact real-recv bytes, published before INGRESS_HIT.
    unsigned char intercepted_wire[RUT_DOWNSTREAM_GATE_REQUEST_CAPACITY];
};

#if defined(__cplusplus)
static_assert(sizeof(struct rut_downstream_publication_gate) == 1152);
#else
_Static_assert(sizeof(struct rut_downstream_publication_gate) == 1152,
               "downstream publication gate layout drift");
#endif

static inline uint32_t rut_downstream_gate_load(const uint32_t* value) {
    return __atomic_load_n(value, __ATOMIC_ACQUIRE);
}

static inline void rut_downstream_gate_store(uint32_t* value, uint32_t next) {
    __atomic_store_n(value, next, __ATOMIC_RELEASE);
}

static inline int rut_downstream_gate_cas(uint32_t* value, uint32_t expected, uint32_t next) {
    return __atomic_compare_exchange_n(
        value, &expected, next, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

static inline void rut_downstream_gate_wake(uint32_t* state) {
    (void)syscall(SYS_futex, state, FUTEX_WAKE, INT32_MAX, 0, 0, 0);
}

static inline int64_t rut_downstream_gate_now_ms(void) {
    struct timespec now;
    int64_t milliseconds;
#if defined(__cplusplus)
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1000000000L || SAFECPP_MUL_OVERFLOW(now.tv_sec, 1000, &milliseconds) ||
        SAFECPP_ADD_OVERFLOW(
            milliseconds, ::safecpp::divide_const<1000000>(now.tv_nsec), &milliseconds))
        return -1;
#else
    uint64_t nsec_u = 0;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1000000000L || SAFECPP_MUL_OVERFLOW(now.tv_sec, 1000, &milliseconds) ||
        SAFECPP_ADD_OVERFLOW(now.tv_nsec, 0, &nsec_u) ||
        SAFECPP_ADD_OVERFLOW(milliseconds, SAFECPP_DIV_CONST(nsec_u, 1000000u), &milliseconds))
        return -1;
#endif
    return milliseconds;
}

static inline int rut_downstream_gate_wait_until(struct rut_downstream_publication_gate* gate,
                                                 uint32_t wanted,
                                                 int timeout_ms) {
    const int64_t start = rut_downstream_gate_now_ms();
    int64_t deadline;
    if (start < 0 || SAFECPP_ADD_OVERFLOW(start, timeout_ms, &deadline)) return 0;
    for (;;) {
        const uint32_t current = rut_downstream_gate_load(&gate->state);
        if (current == wanted) return 1;
        if (current == RUT_DOWNSTREAM_GATE_FAILED) return 0;
        const int64_t now = rut_downstream_gate_now_ms();
        int64_t remaining;
        struct timespec timeout;
#if defined(__cplusplus)
        if (now < 0 || now >= deadline || SAFECPP_SUB_OVERFLOW(deadline, now, &remaining) ||
            SAFECPP_ADD_OVERFLOW(::safecpp::divide_const<1000>(remaining), 0, &timeout.tv_sec) ||
            SAFECPP_MUL_OVERFLOW(
                ::safecpp::remainder_const<1000>(remaining), 1000000, &timeout.tv_nsec))
            return 0;
#else
        uint64_t remaining_u = 0;
        if (now < 0 || now >= deadline || SAFECPP_SUB_OVERFLOW(deadline, now, &remaining) ||
            SAFECPP_ADD_OVERFLOW(remaining, 0, &remaining_u) ||
            SAFECPP_ADD_OVERFLOW(SAFECPP_DIV_CONST(remaining_u, 1000u), 0, &timeout.tv_sec) ||
            SAFECPP_MUL_OVERFLOW(SAFECPP_REM_CONST(remaining_u, 1000u), 1000000, &timeout.tv_nsec))
            return 0;
#endif
        const long rc = syscall(SYS_futex, &gate->state, FUTEX_WAIT, current, &timeout, 0, 0);
        if (rc == 0 || errno == EAGAIN || errno == EINTR) continue;
        if (errno == ETIMEDOUT) return 0;
        return 0;
    }
}

static inline void rut_downstream_gate_fail(struct rut_downstream_publication_gate* gate,
                                            uint32_t error_code) {
    uint32_t expected = RUT_DOWNSTREAM_GATE_ERROR_NONE;
    (void)__atomic_compare_exchange_n(
        &gate->error_code, &expected, error_code, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    rut_downstream_gate_store(&gate->state, RUT_DOWNSTREAM_GATE_FAILED);
    rut_downstream_gate_wake(&gate->state);
}
