#define _GNU_SOURCE

#include "rut/common/checked_step_c.h"
#include "rut_iouring_gate.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/io_uring.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#if !defined(__x86_64__)
#error "The RUT io_uring gate syscall trampoline currently requires x86-64"
#endif

_Static_assert(sizeof(void*) == sizeof(uint64_t), "gate requires 64-bit pointer representation");

// The gate compares opaque kernel-visible address bits; it does not dereference this value.
static uint64_t gate_pointer_bits(const void* pointer) {
    uint64_t bits = 0;
    memcpy(&bits, &pointer, sizeof(bits));
    return bits;
}

_Static_assert(__NR_io_uring_setup == 425 && __NR_io_uring_enter == 426 &&
                   __NR_io_uring_register == 427,
               "x86-64 io_uring syscall numbers changed");

/*
 * These feature-bit values are stable io_uring UAPI.  Keep private names so
 * the helper also compiles against Linux 6.8 headers, which stop at bit 13,
 * while still recognizing every feature a newer production kernel may return.
 */
#define RUT_GATE_IORING_FEAT_RECVSEND_BUNDLE (UINT32_C(1) << 14)
#define RUT_GATE_IORING_FEAT_MIN_TIMEOUT (UINT32_C(1) << 15)
#define RUT_GATE_IORING_FEAT_RW_ATTR (UINT32_C(1) << 16)
#define RUT_GATE_IORING_FEAT_NO_IOWAIT (UINT32_C(1) << 17)

#ifdef IORING_FEAT_RECVSEND_BUNDLE
_Static_assert(IORING_FEAT_RECVSEND_BUNDLE == RUT_GATE_IORING_FEAT_RECVSEND_BUNDLE,
               "IORING_FEAT_RECVSEND_BUNDLE UAPI value changed");
#endif
#ifdef IORING_FEAT_MIN_TIMEOUT
_Static_assert(IORING_FEAT_MIN_TIMEOUT == RUT_GATE_IORING_FEAT_MIN_TIMEOUT,
               "IORING_FEAT_MIN_TIMEOUT UAPI value changed");
#endif
#ifdef IORING_FEAT_RW_ATTR
_Static_assert(IORING_FEAT_RW_ATTR == RUT_GATE_IORING_FEAT_RW_ATTR,
               "IORING_FEAT_RW_ATTR UAPI value changed");
#endif
#ifdef IORING_FEAT_NO_IOWAIT
_Static_assert(IORING_FEAT_NO_IOWAIT == RUT_GATE_IORING_FEAT_NO_IOWAIT,
               "IORING_FEAT_NO_IOWAIT UAPI value changed");
#endif

/*
 * Linux 6.8 names bytes [16, 40) resv[3]; newer headers split the same stable
 * UAPI bytes into min_left plus resv[5].  Validate the wire layout using only
 * fields common to both declarations, then inspect that tail bytewise.
 */
#define RUT_GATE_PBUF_REG_RESERVED_OFFSET 16U
#define RUT_GATE_PBUF_REG_RESERVED_SIZE 24U
_Static_assert(sizeof(struct io_uring_buf_reg) == 40, "io_uring_buf_reg UAPI size changed");
_Static_assert(offsetof(struct io_uring_buf_reg, ring_addr) == 0,
               "io_uring_buf_reg ring_addr offset changed");
_Static_assert(offsetof(struct io_uring_buf_reg, ring_entries) == 8,
               "io_uring_buf_reg ring_entries offset changed");
_Static_assert(offsetof(struct io_uring_buf_reg, bgid) == 12,
               "io_uring_buf_reg bgid offset changed");
_Static_assert(offsetof(struct io_uring_buf_reg, flags) == 14,
               "io_uring_buf_reg flags offset changed");
_Static_assert(offsetof(struct io_uring_buf_reg, flags) +
                       sizeof(((struct io_uring_buf_reg*)0)->flags) ==
                   RUT_GATE_PBUF_REG_RESERVED_OFFSET,
               "io_uring_buf_reg common prefix size changed");
_Static_assert(RUT_GATE_PBUF_REG_RESERVED_OFFSET + RUT_GATE_PBUF_REG_RESERVED_SIZE ==
                   sizeof(struct io_uring_buf_reg),
               "io_uring_buf_reg reserved tail is out of bounds");

#define RUT_GATE_BUFFER_COUNT 2048U
#define RUT_GATE_BUFFER_SIZE 4096U
#define RUT_GATE_BUFFER_GROUP 0U
/* Runtime's dedicated ring for bounded one-shot upstream recvs (io_backend.h). */
#define RUT_GATE_LARGE_BUFFER_COUNT 1024U
#define RUT_GATE_LARGE_BUFFER_GROUP 1U
/* Bulk-sized (256 KiB) upstream recvs use a direct one-shot IORING_OP_RECV
 * straight into the caller's buffer (no provided buffer, no ring), so the
 * runtime never registers a third ring. */
#define RUT_GATE_RECV_EVENT 1U
#define RUT_GATE_SEND_EVENT 2U
#define RUT_GATE_UPSTREAM_CONNECT_EVENT 3U
#define RUT_GATE_TIMEOUT_EVENT 6U
#define RUT_GATE_TIMER_CONN_ID UINT64_C(0x00FFFFFE)
#define RUT_GATE_PBUF_RING_SIZE \
    (sizeof(struct io_uring_buf_ring) + RUT_GATE_BUFFER_COUNT * sizeof(struct io_uring_buf))
#define RUT_GATE_PBUF_DATA_SIZE sizeof(unsigned char[RUT_GATE_BUFFER_COUNT][RUT_GATE_BUFFER_SIZE])

struct ring_view {
    int fd;
    struct io_uring_params params;
    void* sq_ring;
    size_t sq_ring_length;
    void* cq_ring;
    size_t cq_ring_length;
    struct io_uring_sqe* sqes;
    size_t sqes_length;
    void* buffer_data_mapping;
    size_t buffer_data_length;
    void* buffer_ring_mapping;
    size_t buffer_ring_length;
    struct io_uring_buf_ring* buffer_ring;
    uint32_t buffer_entries;
    uint16_t buffer_group;
    uint64_t target_recv_user_data;
    int setup_valid;
    int pbuf_registered;
    int large_pbuf_registered;
};

static struct rut_iouring_gate* gate;
static struct ring_view ring_view = {.fd = -1};
static int target_process;
static int duplicate_sq_mapping_injected;
static int ready_mask_mutation_injected;
static int duplicate_connect_journal_injected;
static int64_t shutdown_drain_progress;

typedef uint32_t rut_iouring_gate_ring_word;  // RUT_32BIT: ABI io_uring ring word.
typedef uint32_t rut_iouring_gate_enter_arg;  // RUT_32BIT: ABI io_uring_enter argument.

// Kernel ring cursors are sequence numbers modulo 2^32.
static rut_iouring_gate_ring_word ring_advance(rut_iouring_gate_ring_word cursor,
                                               rut_iouring_gate_ring_word count) {
    rut_iouring_gate_ring_word next;
    __attribute__((unused)) const _Bool wrapped = SAFECPP_ADD_OVERFLOW(cursor, count, &next);
    return next;
}

static rut_iouring_gate_ring_word ring_distance(rut_iouring_gate_ring_word last,
                                                rut_iouring_gate_ring_word first) {
    rut_iouring_gate_ring_word distance;
    __attribute__((unused)) const _Bool wrapped = SAFECPP_SUB_OVERFLOW(last, first, &distance);
    return distance;
}

/*
 * Both entry points use the x86-64 SysV variadic syscall ABI.  Define them as
 * file-scope assembly rather than naked C functions: GCC may still emit its
 * variadic register-save sequence around extended asm at -O0, and a naked
 * function has no frame for those compiler-generated stores.  The public
 * syscall symbol either tail-calls the C inspector for the three io_uring
 * calls or forwards all six kernel argument slots directly.  No va_list is
 * formed and unrelated syscall arities are never guessed.
 */
__attribute__((visibility("hidden"))) long rut_gate_kernel_syscall(long number,
                                                                   unsigned long arg1,
                                                                   unsigned long arg2,
                                                                   unsigned long arg3,
                                                                   unsigned long arg4,
                                                                   unsigned long arg5,
                                                                   unsigned long arg6);

__attribute__((visibility("hidden"))) long rut_gate_io_uring_syscall(long number,
                                                                     unsigned long arg1,
                                                                     unsigned long arg2,
                                                                     unsigned long arg3,
                                                                     unsigned long arg4,
                                                                     unsigned long arg5,
                                                                     unsigned long arg6);

__asm__(
    ".text\n"
    ".hidden rut_gate_kernel_syscall\n"
    ".type rut_gate_kernel_syscall,@function\n"
    "rut_gate_kernel_syscall:\n"
    "mov %rdi, %rax\n"
    "mov %rsi, %rdi\n"
    "mov %rdx, %rsi\n"
    "mov %rcx, %rdx\n"
    "mov %r8, %r10\n"
    "mov %r9, %r8\n"
    "mov 8(%rsp), %r9\n"
    "syscall\n"
    "ret\n"
    ".size rut_gate_kernel_syscall,.-rut_gate_kernel_syscall\n"
    ".globl syscall\n"
    ".type syscall,@function\n"
    "syscall:\n"
    "cmp $425, %rdi\n"
    "je rut_gate_io_uring_syscall\n"
    "cmp $426, %rdi\n"
    "je rut_gate_io_uring_syscall\n"
    "cmp $427, %rdi\n"
    "je rut_gate_io_uring_syscall\n"
    "mov %rdi, %rax\n"
    "mov %rsi, %rdi\n"
    "mov %rdx, %rsi\n"
    "mov %rcx, %rdx\n"
    "mov %r8, %r10\n"
    "mov %r9, %r8\n"
    "mov 8(%rsp), %r9\n"
    "syscall\n"
    "cmp $-4095, %rax\n"
    "jae 1f\n"
    "ret\n"
    "1:\n"
    "push %rax\n"
    "call __errno_location@PLT\n"
    "pop %rcx\n"
    "neg %ecx\n"
    "mov %ecx, (%rax)\n"
    "mov $-1, %rax\n"
    "ret\n"
    ".size syscall,.-syscall\n");

// Linux reserves syscall results -4095 through -1 for errors.
static int syscall_failed(long result) {
    return result >= -4095L && result < 0;
}

static long libc_result(long result) {
    if (syscall_failed(result)) {
        int error_number;
        errno = SAFECPP_SUB_OVERFLOW(0, result, &error_number) ? EOVERFLOW : error_number;
        return -1;
    }
    return result;
}

static int protocol_valid(void) {
    return rut_iouring_gate_abi_valid(gate) &&
           rut_downstream_gate_load(&gate->identity_mutex_initialized) == 1;
}

static void lock_identity(void) {
    if (!rut_iouring_gate_lock_identity(gate, 2000))
        (void)rut_gate_kernel_syscall(SYS_exit_group, 125, 0, 0, 0, 0, 0);
}

static void unlock_identity(void) {
    rut_iouring_gate_unlock_identity(gate);
}

static int failed_locked(void) {
    return rut_downstream_gate_load(&gate->state) == RUT_DOWNSTREAM_GATE_FAILED;
}

static void fail_locked(uint32_t error);

static void fail_recv_owner_locked(uint32_t reason,
                                   const struct io_uring_sqe* sqe,
                                   int peer_fd,
                                   uint32_t sq_head,
                                   uint32_t sq_tail,
                                   uint32_t sq_cursor,
                                   uint32_t to_submit) {
    struct rut_iouring_gate_recv_owner_failure failure = {0};
    failure.reason = reason;
    failure.ring_fd = ring_view.fd;
    failure.peer_fd = peer_fd;
    failure.peer_ipv4_be = gate->target_peer_ipv4_be;
    failure.peer_port_be = gate->target_peer_port_be;
    failure.state = rut_downstream_gate_load(&gate->state);
    failure.mode = rut_downstream_gate_load(&gate->mode);
    failure.captured_recv_user_data = ring_view.target_recv_user_data;
    if (sqe != 0) {
        failure.current_sqe_user_data = sqe->user_data;
        failure.current_sqe_opcode = sqe->opcode;
        failure.current_sqe_flags = sqe->flags;
        failure.current_sqe_ioprio = sqe->ioprio;
        failure.current_sqe_buf_group = sqe->buf_group;
        failure.current_sqe_len = sqe->len;
        failure.current_sqe_fd = sqe->fd;
    }
    failure.sq_head = sq_head;
    failure.sq_tail = sq_tail;
    failure.sq_cursor = sq_cursor;
    failure.to_submit = to_submit;
    if (!rut_iouring_gate_publish_recv_owner_failure_locked(gate, &failure)) return;
    fail_locked(RUT_IOURING_GATE_ERROR_RECV_OWNER);
}

static void fail_locked(uint32_t error) {
    uint32_t expected = RUT_IOURING_GATE_ERROR_NONE;
    (void)__atomic_compare_exchange_n(
        &gate->error_code, &expected, error, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    gate->ring_fd = -1;
    gate->intercepted_fd = -1;
    gate->intercepted_opcode = 0;
    gate->intercepted_length = 0;
    gate->intercepted_prefix_length = 0;
    gate->intercepted_user_data = 0;
    gate->recv_user_data = 0;
    gate->sq_head_at_hit = 0;
    gate->sq_tail_at_hit = 0;
    gate->cq_head_at_hit = 0;
    gate->cq_tail_at_arrival = 0;
    gate->witness_fragments = 0;
    gate->witness_length = 0;
    gate->witness_wire_length = 0;
    gate->ingress_recv_sqe_count = 0;
    gate->ingress_send_sqe_count = 0;
    memset(gate->intercepted_prefix, 0, sizeof(gate->intercepted_prefix));
    memset(gate->witness_wire, 0, sizeof(gate->witness_wire));
    rut_downstream_gate_store(&gate->ring_ready, 0);
    rut_downstream_gate_store(&gate->state, RUT_DOWNSTREAM_GATE_FAILED);
}

static void fail(uint32_t error) {
    if (!protocol_valid()) return;
    lock_identity();
    fail_locked(error);
    unlock_identity();
    rut_downstream_gate_wake(&gate->state);
}

static int exact_target_executable(void) {
    const char* target = getenv("RUT_IOURING_GATE_TARGET_EXECUTABLE");
    if (target == 0 || target[0] != '/') return 0;
    char executable[PATH_MAX + 1];
    const long length = rut_gate_kernel_syscall(SYS_readlink,
                                                (unsigned long)"/proc/self/exe",
                                                (unsigned long)executable,
                                                PATH_MAX,
                                                0,
                                                0,
                                                0);
    if (length <= 0 || length > PATH_MAX) return 0;
    executable[length] = '\0';
    return strcmp(executable, target) == 0;
}

__attribute__((constructor)) static void initialize(void) {
    const char* path = getenv("RUT_IOURING_GATE_CONTROL");
    if (path == 0 || path[0] != '/') return;
    const int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size != (off_t)sizeof(*gate)) {
        close(fd);
        return;
    }
    const long mapped = rut_gate_kernel_syscall(
        SYS_mmap, 0, sizeof(*gate), PROT_READ | PROT_WRITE, MAP_SHARED, (unsigned long)fd, 0);
    close(fd);
    if (syscall_failed(mapped)) return;
    gate = (struct rut_iouring_gate*)mapped;
    if (!protocol_valid()) {
        (void)rut_gate_kernel_syscall(SYS_munmap, (unsigned long)gate, sizeof(*gate), 0, 0, 0, 0);
        gate = 0;
        return;
    }
    target_process = exact_target_executable();
    if (!target_process) {
        // Compilation runs in a child of the instrumented server. Its LLVM
        // and linker processes must not mutate the server's ring gate.
        // Keep a mismatched top-level executable fail-closed as before.
        if (gate->target_pid != 0 && (uint32_t)getppid() == gate->target_pid) {
            unsetenv("RUT_IOURING_GATE_CONTROL");
            (void)rut_gate_kernel_syscall(
                SYS_munmap, (unsigned long)gate, sizeof(*gate), 0, 0, 0, 0);
            gate = 0;
            return;
        }
        fail(RUT_IOURING_GATE_ERROR_TARGET);
        return;
    }
    gate->target_pid = (uint32_t)getpid();
    gate->hook_version = RUT_IOURING_GATE_VERSION;
    gate->hook_layout_size = sizeof(*gate);
    rut_downstream_gate_store(&gate->hook_magic_ok, 1);
    rut_downstream_gate_wake(&gate->state);
}

__attribute__((destructor)) static void destroy(void) {
    if (gate != 0)
        (void)rut_gate_kernel_syscall(SYS_munmap, (unsigned long)gate, sizeof(*gate), 0, 0, 0, 0);
    gate = 0;
}

static int target_peer(int fd) {
    struct sockaddr_in peer;
    socklen_t length = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    const long result = rut_gate_kernel_syscall(
        SYS_getpeername, (unsigned long)fd, (unsigned long)&peer, (unsigned long)&length, 0, 0, 0);
    return result == 0 && length >= sizeof(peer) && peer.sin_family == AF_INET &&
           peer.sin_addr.s_addr == gate->target_peer_ipv4_be &&
           peer.sin_port == gate->target_peer_port_be;
}

static int target_upstream_connect(const struct io_uring_sqe* sqe, struct sockaddr_in* address) {
    if (sqe->opcode != IORING_OP_CONNECT) return 0;
    if (sqe->addr == 0 || sqe->off != sizeof(*address)) {
        fail(RUT_IOURING_GATE_ERROR_CONNECT_JOURNAL);
        return -1;
    }
    memcpy(address, (const void*)(uintptr_t)sqe->addr, sizeof(*address));
    if (address->sin_family != AF_INET ||
        address->sin_addr.s_addr != gate->target_upstream_ipv4_be ||
        address->sin_port != gate->target_upstream_port_be)
        return 0;
    if (sqe->flags != 0 || sqe->ioprio != 0 || sqe->len != 0 ||
        (sqe->user_data & 0xffU) != RUT_GATE_UPSTREAM_CONNECT_EVENT ||
        (SAFECPP_SHR_CONST(sqe->user_data, 32u) & 0xffffffU) == 0) {
        fail(RUT_IOURING_GATE_ERROR_CONNECT_JOURNAL);
        return -1;
    }
    return 1;
}

static int append_connect_attempt_locked(const struct io_uring_sqe* sqe,
                                         const struct sockaddr_in* address) {
    for (size_t i = 0; i < gate->connect_attempt_count; rut_advance_index(&i)) {
        if (gate->connect_attempts[i].user_data == sqe->user_data) {
            gate->connect_journal_duplicate = 1;
            fail_locked(RUT_IOURING_GATE_ERROR_CONNECT_JOURNAL);
            return 0;
        }
    }
    if (gate->connect_attempt_count >= RUT_IOURING_GATE_CONNECT_JOURNAL_CAPACITY) {
        gate->connect_journal_overflow = 1;
        fail_locked(RUT_IOURING_GATE_ERROR_CONNECT_JOURNAL);
        return 0;
    }
    const __typeof__(gate->connect_attempt_count) index = gate->connect_attempt_count;
    if (SAFECPP_ADD_OVERFLOW(index, 1u, &gate->connect_attempt_count)) {
        gate->connect_journal_overflow = 1;
        fail_locked(RUT_IOURING_GATE_ERROR_CONNECT_JOURNAL);
        return 0;
    }
    struct rut_iouring_gate_connect_attempt* attempt = &gate->connect_attempts[index];
    attempt->fd = sqe->fd;
    attempt->ipv4_be = address->sin_addr.s_addr;
    attempt->port_be = address->sin_port;
    attempt->address_length = (uint16_t)sqe->off;
    attempt->user_data = sqe->user_data;
    return 1;
}

static int setup_params_valid(const struct io_uring_params* params) {
    const uint32_t known_features =
        IORING_FEAT_SINGLE_MMAP | IORING_FEAT_NODROP | IORING_FEAT_SUBMIT_STABLE |
        IORING_FEAT_RW_CUR_POS | IORING_FEAT_CUR_PERSONALITY | IORING_FEAT_FAST_POLL |
        IORING_FEAT_POLL_32BITS | IORING_FEAT_SQPOLL_NONFIXED | IORING_FEAT_EXT_ARG |
        IORING_FEAT_NATIVE_WORKERS | IORING_FEAT_RSRC_TAGS | IORING_FEAT_CQE_SKIP |
        IORING_FEAT_LINKED_FILE | IORING_FEAT_REG_REG_RING | RUT_GATE_IORING_FEAT_RECVSEND_BUNDLE |
        RUT_GATE_IORING_FEAT_MIN_TIMEOUT | RUT_GATE_IORING_FEAT_RW_ATTR |
        RUT_GATE_IORING_FEAT_NO_IOWAIT;
    const uint32_t required_features = IORING_FEAT_SINGLE_MMAP | IORING_FEAT_NODROP;
    if (params == 0 || gate == 0 || params->sq_entries != gate->expected_sq_entries ||
        params->cq_entries != gate->expected_cq_entries ||
        params->flags !=
            (IORING_SETUP_COOP_TASKRUN | IORING_SETUP_TASKRUN_FLAG | IORING_SETUP_CQSIZE) ||
        params->sq_thread_cpu != 0 || params->sq_thread_idle != 0 || params->wq_fd != 0 ||
        params->resv[0] != 0 || params->resv[1] != 0 || params->resv[2] != 0 ||
        (params->features & required_features) != required_features ||
        (params->features & ~known_features) != 0)
        return 0;

    uint64_t cq_bytes, sq_bytes, cq_size, sq_size;
    if (SAFECPP_MUL_OVERFLOW(params->cq_entries, sizeof(struct io_uring_cqe), &cq_bytes) ||
        SAFECPP_MUL_OVERFLOW(params->sq_entries, sizeof(rut_iouring_gate_ring_word), &sq_bytes) ||
        SAFECPP_ADD_OVERFLOW(params->cq_off.cqes, cq_bytes, &cq_size) ||
        SAFECPP_ADD_OVERFLOW(params->sq_off.array, sq_bytes, &sq_size))
        return 0;
    if (cq_size > SIZE_MAX || sq_size > SIZE_MAX || params->sq_off.head != 0 ||
        params->sq_off.tail != sizeof(uint32_t) ||
        params->sq_off.ring_mask != 4U * sizeof(uint32_t) ||
        params->sq_off.ring_entries != 6U * sizeof(uint32_t) ||
        params->sq_off.dropped != 8U * sizeof(uint32_t) ||
        params->sq_off.flags != 9U * sizeof(uint32_t) || params->sq_off.array != cq_size ||
        params->sq_off.resv1 != 0 || params->sq_off.user_addr != 0 ||
        params->cq_off.head != 2U * sizeof(uint32_t) ||
        params->cq_off.tail != 3U * sizeof(uint32_t) ||
        params->cq_off.ring_mask != 5U * sizeof(uint32_t) ||
        params->cq_off.ring_entries != 7U * sizeof(uint32_t) ||
        params->cq_off.flags != 10U * sizeof(uint32_t) ||
        params->cq_off.overflow != 11U * sizeof(uint32_t) || params->cq_off.cqes != 64U ||
        params->cq_off.resv1 != 0 || params->cq_off.user_addr != 0 ||
        SAFECPP_REM_CONST(params->sq_off.array, _Alignof(rut_iouring_gate_ring_word)) != 0 ||
        SAFECPP_REM_CONST(params->cq_off.cqes, _Alignof(struct io_uring_cqe)) != 0)
        return 0;
    return 1;
}

static int setup_request_valid(const struct io_uring_params* params) {
    struct io_uring_params expected;
    memset(&expected, 0, sizeof(expected));
    expected.flags = IORING_SETUP_COOP_TASKRUN | IORING_SETUP_TASKRUN_FLAG | IORING_SETUP_CQSIZE;
    if (gate == 0) return 0;
    expected.cq_entries = gate->expected_cq_entries;
    return params != 0 && memcmp(params, &expected, sizeof(expected)) == 0;
}

static int range_valid(const void* base, size_t length, size_t offset, size_t field_length) {
    size_t end;
    uintptr_t address;
    return base != 0 && !SAFECPP_ADD_OVERFLOW(offset, field_length, &end) && end <= length &&
           !SAFECPP_ADD_OVERFLOW(gate_pointer_bits(base), offset, &address);
}

static int ranges_disjoint(const void* first,
                           size_t first_length,
                           const void* second,
                           size_t second_length) {
    const uintptr_t first_begin = (uintptr_t)first;
    const uintptr_t second_begin = (uintptr_t)second;
    uintptr_t first_end, second_end;
    return !SAFECPP_ADD_OVERFLOW(first_begin, first_length, &first_end) &&
           !SAFECPP_ADD_OVERFLOW(second_begin, second_length, &second_end) &&
           (first_end <= second_begin || second_end <= first_begin);
}

static int page_aligned(const void* mapping) {
    // Linux's page size is a power of two.
    uint64_t page_size, alignment_mask;
    if (SAFECPP_ADD_OVERFLOW(getpagesize(), 0, &page_size) ||
        SAFECPP_SUB_OVERFLOW(page_size, 1, &alignment_mask) || (alignment_mask & page_size) != 0)
        return 0;
    return (gate_pointer_bits(mapping) & alignment_mask) == 0;
}

static int mapped_ring_identity_valid(void) {
    if (!ring_view.setup_valid || ring_view.sq_ring == 0 || ring_view.cq_ring == 0 ||
        ring_view.sqes == 0 || ring_view.sq_ring_length == 0 || ring_view.cq_ring_length == 0 ||
        ring_view.sqes_length == 0 || !page_aligned(ring_view.sq_ring) ||
        !page_aligned(ring_view.cq_ring) || !page_aligned(ring_view.sqes) ||
        !ranges_disjoint(ring_view.sq_ring,
                         ring_view.sq_ring_length,
                         ring_view.cq_ring,
                         ring_view.cq_ring_length) ||
        !ranges_disjoint(
            ring_view.sq_ring, ring_view.sq_ring_length, ring_view.sqes, ring_view.sqes_length) ||
        !ranges_disjoint(
            ring_view.cq_ring, ring_view.cq_ring_length, ring_view.sqes, ring_view.sqes_length))
        return 0;
    const struct io_uring_params* params = &ring_view.params;
    size_t sq_bytes, cq_bytes, sqes_bytes;
    if (SAFECPP_MUL_OVERFLOW(params->sq_entries, sizeof(rut_iouring_gate_ring_word), &sq_bytes) ||
        SAFECPP_MUL_OVERFLOW(params->cq_entries, sizeof(struct io_uring_cqe), &cq_bytes) ||
        SAFECPP_MUL_OVERFLOW(params->sq_entries, sizeof(struct io_uring_sqe), &sqes_bytes) ||
        !range_valid(ring_view.sq_ring, ring_view.sq_ring_length, params->sq_off.head, 4) ||
        !range_valid(ring_view.sq_ring, ring_view.sq_ring_length, params->sq_off.tail, 4) ||
        !range_valid(ring_view.sq_ring, ring_view.sq_ring_length, params->sq_off.ring_mask, 4) ||
        !range_valid(ring_view.sq_ring, ring_view.sq_ring_length, params->sq_off.ring_entries, 4) ||
        !range_valid(ring_view.sq_ring, ring_view.sq_ring_length, params->sq_off.array, sq_bytes) ||
        !range_valid(ring_view.cq_ring, ring_view.cq_ring_length, params->cq_off.head, 4) ||
        !range_valid(ring_view.cq_ring, ring_view.cq_ring_length, params->cq_off.tail, 4) ||
        !range_valid(ring_view.cq_ring, ring_view.cq_ring_length, params->cq_off.ring_mask, 4) ||
        !range_valid(ring_view.cq_ring, ring_view.cq_ring_length, params->cq_off.ring_entries, 4) ||
        !range_valid(ring_view.cq_ring, ring_view.cq_ring_length, params->cq_off.cqes, cq_bytes) ||
        ring_view.sqes_length != sqes_bytes)
        return 0;

    char* sq = ring_view.sq_ring;
    char* cq = ring_view.cq_ring;
    const uint32_t sq_entries =
        __atomic_load_n((uint32_t*)(sq + params->sq_off.ring_entries), __ATOMIC_ACQUIRE);
    const uint32_t sq_mask =
        __atomic_load_n((uint32_t*)(sq + params->sq_off.ring_mask), __ATOMIC_ACQUIRE);
    const uint32_t cq_entries =
        __atomic_load_n((uint32_t*)(cq + params->cq_off.ring_entries), __ATOMIC_ACQUIRE);
    const uint32_t cq_mask =
        __atomic_load_n((uint32_t*)(cq + params->cq_off.ring_mask), __ATOMIC_ACQUIRE);
    rut_iouring_gate_ring_word expected_sq_mask, expected_cq_mask;
    return sq_entries == params->sq_entries && cq_entries == params->cq_entries &&
           !SAFECPP_SUB_OVERFLOW(sq_entries, 1, &expected_sq_mask) &&
           !SAFECPP_SUB_OVERFLOW(cq_entries, 1, &expected_cq_mask) &&
           (sq_entries & expected_sq_mask) == 0 && (cq_entries & expected_cq_mask) == 0 &&
           sq_mask == expected_sq_mask && cq_mask == expected_cq_mask;
}

static int ring_complete(void) {
    return ring_view.fd >= 0 && mapped_ring_identity_valid() && ring_view.pbuf_registered &&
           ring_view.buffer_data_mapping != 0 && ring_view.buffer_ring != 0 &&
           ring_view.buffer_entries == RUT_GATE_BUFFER_COUNT &&
           ring_view.buffer_group == RUT_GATE_BUFFER_GROUP;
}

static int runtime_ring_complete(void) {
    return rut_downstream_gate_load(&gate->state) != RUT_DOWNSTREAM_GATE_FAILED &&
           rut_downstream_gate_load(&gate->ring_ready) == 1 && ring_complete();
}

static int pbuf_registration_reserved_bytes_zero(const struct io_uring_buf_reg* registration) {
    if (registration == 0) return 0;
    const unsigned char* bytes = (const unsigned char*)registration;
    for (size_t i = RUT_GATE_PBUF_REG_RESERVED_OFFSET;
         i < RUT_GATE_PBUF_REG_RESERVED_OFFSET + RUT_GATE_PBUF_REG_RESERVED_SIZE;
         rut_advance_index(&i))
        if (bytes[i] != 0) return 0;
    return 1;
}

static int pbuf_registration_valid(const struct io_uring_buf_reg* registration) {
    if (registration == 0 || ring_view.buffer_data_mapping == 0 ||
        ring_view.buffer_data_length != RUT_GATE_PBUF_DATA_SIZE ||
        ring_view.buffer_ring_mapping == 0 ||
        ring_view.buffer_ring_length != RUT_GATE_PBUF_RING_SIZE ||
        registration->ring_addr != gate_pointer_bits(ring_view.buffer_ring_mapping) ||
        registration->ring_entries != RUT_GATE_BUFFER_COUNT ||
        registration->bgid != RUT_GATE_BUFFER_GROUP || registration->flags != 0 ||
        !pbuf_registration_reserved_bytes_zero(registration) ||
        !page_aligned(ring_view.buffer_ring_mapping) ||
        !page_aligned(ring_view.buffer_data_mapping) ||
        !range_valid(ring_view.buffer_ring_mapping,
                     ring_view.buffer_ring_length,
                     0,
                     RUT_GATE_PBUF_RING_SIZE) ||
        !range_valid(ring_view.buffer_data_mapping,
                     ring_view.buffer_data_length,
                     0,
                     RUT_GATE_PBUF_DATA_SIZE) ||
        !ranges_disjoint(ring_view.buffer_ring_mapping,
                         ring_view.buffer_ring_length,
                         ring_view.buffer_data_mapping,
                         ring_view.buffer_data_length) ||
        !ranges_disjoint(ring_view.buffer_ring_mapping,
                         ring_view.buffer_ring_length,
                         ring_view.sq_ring,
                         ring_view.sq_ring_length) ||
        !ranges_disjoint(ring_view.buffer_ring_mapping,
                         ring_view.buffer_ring_length,
                         ring_view.cq_ring,
                         ring_view.cq_ring_length) ||
        !ranges_disjoint(ring_view.buffer_ring_mapping,
                         ring_view.buffer_ring_length,
                         ring_view.sqes,
                         ring_view.sqes_length) ||
        !ranges_disjoint(ring_view.buffer_data_mapping,
                         ring_view.buffer_data_length,
                         ring_view.sq_ring,
                         ring_view.sq_ring_length) ||
        !ranges_disjoint(ring_view.buffer_data_mapping,
                         ring_view.buffer_data_length,
                         ring_view.cq_ring,
                         ring_view.cq_ring_length) ||
        !ranges_disjoint(ring_view.buffer_data_mapping,
                         ring_view.buffer_data_length,
                         ring_view.sqes,
                         ring_view.sqes_length))
        return 0;
    return 1;
}

void* mmap(void* address, size_t length, int protection, int flags, int fd, off_t offset) {
    const long result = rut_gate_kernel_syscall(SYS_mmap,
                                                (unsigned long)address,
                                                length,
                                                (unsigned long)protection,
                                                (unsigned long)flags,
                                                (unsigned long)fd,
                                                (unsigned long)offset);
    if (syscall_failed(result)) {
        int error_number;
        errno = SAFECPP_SUB_OVERFLOW(0, result, &error_number) ? EOVERFLOW : error_number;
        return MAP_FAILED;
    }
    void* mapped = (void*)result;
    int inject_duplicate = 0;
    int failed_now = 0;
    if (target_process) lock_identity();
    if (target_process && ring_view.fd >= 0 && fd == ring_view.fd) {
        const char* owner_death = getenv("RUT_IOURING_GATE_INJECT_OWNER_DEATH");
        if ((uint64_t)offset == IORING_OFF_SQ_RING && owner_death != 0 &&
            strcmp(owner_death, "1") == 0)
            (void)rut_gate_kernel_syscall(SYS_exit_group, 86, 0, 0, 0, 0, 0);
        size_t sq_bytes, cq_bytes, expected_sq_length, expected_cq_length, expected_sqes_length;
        if (!ring_view.setup_valid ||
            SAFECPP_MUL_OVERFLOW(
                ring_view.params.sq_entries, sizeof(rut_iouring_gate_ring_word), &sq_bytes) ||
            SAFECPP_MUL_OVERFLOW(
                ring_view.params.cq_entries, sizeof(struct io_uring_cqe), &cq_bytes) ||
            SAFECPP_ADD_OVERFLOW(ring_view.params.sq_off.array, sq_bytes, &expected_sq_length) ||
            SAFECPP_ADD_OVERFLOW(ring_view.params.cq_off.cqes, cq_bytes, &expected_cq_length) ||
            SAFECPP_MUL_OVERFLOW(
                ring_view.params.sq_entries, sizeof(struct io_uring_sqe), &expected_sqes_length) ||
            address != 0 || protection != (PROT_READ | PROT_WRITE) ||
            flags != (MAP_SHARED | MAP_POPULATE)) {
            fail_locked(RUT_IOURING_GATE_ERROR_RING);
            failed_now = 1;
        } else if ((uint64_t)offset == IORING_OFF_SQ_RING && length == expected_sq_length &&
                   ring_view.sq_ring == 0) {
            ring_view.sq_ring = mapped;
            ring_view.sq_ring_length = length;
            const char* inject = getenv("RUT_IOURING_GATE_INJECT_DUPLICATE_SQ");
            if (!duplicate_sq_mapping_injected && inject != 0 && strcmp(inject, "1") == 0) {
                duplicate_sq_mapping_injected = 1;
                inject_duplicate = 1;
            }
        } else if ((uint64_t)offset == IORING_OFF_CQ_RING && length == expected_cq_length &&
                   ring_view.cq_ring == 0) {
            ring_view.cq_ring = mapped;
            ring_view.cq_ring_length = length;
        } else if ((uint64_t)offset == IORING_OFF_SQES && length == expected_sqes_length &&
                   ring_view.sqes == 0) {
            ring_view.sqes = (struct io_uring_sqe*)mapped;
            ring_view.sqes_length = length;
        } else {
            const char* inject = getenv("RUT_IOURING_GATE_INJECT_DUPLICATE_SQ");
            if ((uint64_t)offset == IORING_OFF_SQ_RING && length == expected_sq_length &&
                ring_view.sq_ring != 0 && duplicate_sq_mapping_injected && inject != 0 &&
                strcmp(inject, "1") == 0) {
                __typeof__(gate->duplicate_sq_injection_count) count;
                if (!SAFECPP_ADD_OVERFLOW(gate->duplicate_sq_injection_count, 1u, &count))
                    gate->duplicate_sq_injection_count = count;
            }
            fail_locked(RUT_IOURING_GATE_ERROR_RING);
            failed_now = 1;
        }
        if (!failed_now && ring_view.sq_ring != 0 && ring_view.cq_ring != 0 &&
            ring_view.sqes != 0 && !mapped_ring_identity_valid()) {
            fail_locked(RUT_IOURING_GATE_ERROR_RING);
            failed_now = 1;
        }
    } else if (target_process && fd == -1 && offset == 0 && address == 0 &&
               protection == (PROT_READ | PROT_WRITE) &&
               flags == (MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE) && ring_view.sq_ring != 0 &&
               ring_view.cq_ring != 0 && ring_view.sqes != 0) {
        if (length == RUT_GATE_PBUF_DATA_SIZE && ring_view.buffer_data_mapping == 0) {
            ring_view.buffer_data_mapping = mapped;
            ring_view.buffer_data_length = length;
        } else if (length == RUT_GATE_PBUF_RING_SIZE && ring_view.buffer_ring_mapping == 0) {
            ring_view.buffer_ring_mapping = mapped;
            ring_view.buffer_ring_length = length;
        } else if (length == RUT_GATE_PBUF_DATA_SIZE || length == RUT_GATE_PBUF_RING_SIZE) {
            fail_locked(RUT_IOURING_GATE_ERROR_BUFFER);
            failed_now = 1;
        }
    }
    if (target_process) unlock_identity();
    if (failed_now) rut_downstream_gate_wake(&gate->state);
    if (inject_duplicate) (void)mmap(address, length, protection, flags, fd, offset);
    return mapped;
}

static int inspect_submission(uint32_t to_submit) {
    lock_identity();
    const int complete = runtime_ring_complete();
    unlock_identity();
    if (!complete) {
        fail(RUT_IOURING_GATE_ERROR_RING);
        return 0;
    }
    const char* expected = "HTTP/1.1 502 ";
    char* sq = ring_view.sq_ring;
    uint32_t* head = (uint32_t*)(sq + ring_view.params.sq_off.head);
    uint32_t* tail = (uint32_t*)(sq + ring_view.params.sq_off.tail);
    uint32_t* mask = (uint32_t*)(sq + ring_view.params.sq_off.ring_mask);
    uint32_t* array = (uint32_t*)(sq + ring_view.params.sq_off.array);
    const uint32_t first = __atomic_load_n(head, __ATOMIC_ACQUIRE);
    const uint32_t last = __atomic_load_n(tail, __ATOMIC_ACQUIRE);
    const uint32_t mode = rut_downstream_gate_load(&gate->mode);
    if (mode == RUT_IOURING_GATE_MODE_LATE_SUCCESSOR_200) expected = "HTTP/1.1 200 ";
    const size_t expected_length = 12u;
    const int coalesced_ingress =
        mode == RUT_IOURING_GATE_MODE_COALESCED_INGRESS &&
        rut_downstream_gate_load(&gate->state) == RUT_DOWNSTREAM_GATE_ARMED;
    const struct io_uring_sqe* ingress_recv = 0;
    uint32_t ingress_recv_count = 0;
    uint32_t ingress_send_count = 0;
    const rut_iouring_gate_ring_word queued = ring_distance(last, first);
    if (to_submit > queued || queued > ring_view.params.sq_entries) {
        fail(RUT_IOURING_GATE_ERROR_SQ);
        return 0;
    }
    const rut_iouring_gate_ring_word end = ring_advance(first, to_submit);
    for (rut_iouring_gate_ring_word cursor = first; cursor != end;
         cursor = ring_advance(cursor, 1u)) {
        const uint32_t index = array[cursor & *mask];
        if (index >= ring_view.params.sq_entries) {
            fail(RUT_IOURING_GATE_ERROR_SQ);
            return 0;
        }
        const struct io_uring_sqe* sqe = &ring_view.sqes[index];
        struct sockaddr_in upstream_address;
        const int target_connect =
            gate->target_upstream_ipv4_be != 0 && gate->target_upstream_port_be != 0
                ? target_upstream_connect(sqe, &upstream_address)
                : 0;
        if (target_connect < 0) return 0;
        if (target_connect > 0) {
            lock_identity();
            if (!failed_locked() && !append_connect_attempt_locked(sqe, &upstream_address)) {
                unlock_identity();
                rut_downstream_gate_wake(&gate->state);
                return 0;
            }
            const char* inject = getenv("RUT_IOURING_GATE_INJECT_DUPLICATE_CONNECT_JOURNAL");
            if (!failed_locked() && !duplicate_connect_journal_injected && inject != 0 &&
                strcmp(inject, "1") == 0) {
                duplicate_connect_journal_injected = 1;
                (void)append_connect_attempt_locked(sqe, &upstream_address);
                unlock_identity();
                rut_downstream_gate_wake(&gate->state);
                return 0;
            }
            unlock_identity();
        }
        if (sqe->opcode == IORING_OP_RECV && target_peer(sqe->fd)) {
            if (rut_downstream_gate_load(&gate->state) == RUT_DOWNSTREAM_GATE_ARMED &&
                mode != RUT_IOURING_GATE_MODE_LATE_SUCCESSOR &&
                mode != RUT_IOURING_GATE_MODE_COALESCED_INGRESS &&
                mode != RUT_IOURING_GATE_MODE_LATE_SUCCESSOR_200) {
                fail(RUT_IOURING_GATE_ERROR_PROTOCOL);
                return 0;
            }
            if (!rut_iouring_gate_recv_target_user_data_valid(sqe->user_data) ||
                !rut_iouring_gate_recv_shape_matches(sqe->flags,
                                                     sqe->ioprio,
                                                     sqe->buf_group,
                                                     sqe->len,
                                                     sqe->user_data,
                                                     IOSQE_BUFFER_SELECT,
                                                     IORING_RECV_MULTISHOT,
                                                     RUT_GATE_BUFFER_GROUP,
                                                     RUT_GATE_BUFFER_SIZE,
                                                     RUT_GATE_RECV_EVENT)) {
                lock_identity();
                fail_recv_owner_locked(
                    rut_iouring_gate_recv_owner_reason(0,
                                                       ring_view.target_recv_user_data,
                                                       sqe->user_data,
                                                       sqe->user_data,
                                                       RUT_GATE_SEND_EVENT),
                    sqe,
                    sqe->fd,
                    first,
                    last,
                    cursor,
                    to_submit);
                unlock_identity();
                rut_downstream_gate_wake(&gate->state);
                return 0;
            }
            if (rut_iouring_gate_recv_user_data_changed(ring_view.target_recv_user_data,
                                                        sqe->user_data)) {
                lock_identity();
                fail_recv_owner_locked(
                    rut_iouring_gate_recv_owner_reason(1,
                                                       ring_view.target_recv_user_data,
                                                       sqe->user_data,
                                                       sqe->user_data,
                                                       RUT_GATE_SEND_EVENT),
                    sqe,
                    sqe->fd,
                    first,
                    last,
                    cursor,
                    to_submit);
                unlock_identity();
                rut_downstream_gate_wake(&gate->state);
                return 0;
            }
            ring_view.target_recv_user_data = sqe->user_data;
            if (coalesced_ingress) {
                ingress_recv = sqe;
                if (SAFECPP_ADD_OVERFLOW(ingress_recv_count, 1u, &ingress_recv_count)) {
                    fail(RUT_IOURING_GATE_ERROR_SQ);
                    return 0;
                }
            }
        }
        if (coalesced_ingress && sqe->opcode == IORING_OP_SEND && target_peer(sqe->fd) &&
            SAFECPP_ADD_OVERFLOW(ingress_send_count, 1u, &ingress_send_count)) {
            fail(RUT_IOURING_GATE_ERROR_SQ);
            return 0;
        }
        if (sqe->opcode != IORING_OP_SEND || !target_peer(sqe->fd) || sqe->len < expected_length ||
            sqe->addr == 0 ||
            memcmp((const void*)(uintptr_t)sqe->addr, expected, expected_length) != 0)
            continue;
        if (mode == RUT_IOURING_GATE_MODE_COALESCED_INGRESS) {
            if (rut_downstream_gate_load(&gate->state) == RUT_DOWNSTREAM_GATE_ARMED) {
                fail(RUT_IOURING_GATE_ERROR_SQ);
                return 0;
            }
            continue;
        }
        if (mode != RUT_IOURING_GATE_MODE_LATE_SUCCESSOR &&
            mode != RUT_IOURING_GATE_MODE_LATE_SUCCESSOR_200) {
            if (rut_downstream_gate_load(&gate->state) == RUT_DOWNSTREAM_GATE_ARMED) {
                fail(RUT_IOURING_GATE_ERROR_PROTOCOL);
                return 0;
            }
            continue;
        }
        lock_identity();
        if (failed_locked() ||
            rut_downstream_gate_load(&gate->state) != RUT_DOWNSTREAM_GATE_ARMED) {
            unlock_identity();
            continue;
        }
        if (!rut_iouring_gate_recv_capture_present(ring_view.target_recv_user_data)) {
            fail_recv_owner_locked(
                rut_iouring_gate_recv_owner_reason(1,
                                                   ring_view.target_recv_user_data,
                                                   ring_view.target_recv_user_data,
                                                   sqe->user_data,
                                                   RUT_GATE_SEND_EVENT),
                sqe,
                sqe->fd,
                first,
                last,
                cursor,
                to_submit);
            unlock_identity();
            rut_downstream_gate_wake(&gate->state);
            return 0;
        }
        if (!rut_iouring_gate_send_event_matches(sqe->user_data, RUT_GATE_SEND_EVENT) ||
            !rut_iouring_gate_send_connection_matches(ring_view.target_recv_user_data,
                                                      sqe->user_data)) {
            fail_recv_owner_locked(
                rut_iouring_gate_recv_owner_reason(1,
                                                   ring_view.target_recv_user_data,
                                                   ring_view.target_recv_user_data,
                                                   sqe->user_data,
                                                   RUT_GATE_SEND_EVENT),
                sqe,
                sqe->fd,
                first,
                last,
                cursor,
                to_submit);
            unlock_identity();
            rut_downstream_gate_wake(&gate->state);
            return 0;
        }
        gate->ring_fd = ring_view.fd;
        gate->intercepted_fd = sqe->fd;
        gate->intercepted_opcode = sqe->opcode;
        gate->intercepted_length = sqe->len;
        gate->intercepted_user_data = sqe->user_data;
        gate->recv_user_data = ring_view.target_recv_user_data;
        gate->sq_head_at_hit = first;
        gate->sq_tail_at_hit = last;
        gate->intercepted_prefix_length = expected_length;
        memcpy(gate->intercepted_prefix, expected, expected_length);
        char* cq = ring_view.cq_ring;
        uint32_t* cq_head = (uint32_t*)(cq + ring_view.params.cq_off.head);
        gate->cq_head_at_hit = __atomic_load_n(cq_head, __ATOMIC_ACQUIRE);
        uint32_t armed = RUT_DOWNSTREAM_GATE_ARMED;
        if (!__atomic_compare_exchange_n(&gate->state,
                                         &armed,
                                         RUT_DOWNSTREAM_GATE_HIT,
                                         0,
                                         __ATOMIC_RELEASE,
                                         __ATOMIC_ACQUIRE)) {
            fail_locked(RUT_IOURING_GATE_ERROR_TRANSITION);
            unlock_identity();
            rut_downstream_gate_wake(&gate->state);
            return 0;
        }
        unlock_identity();
        rut_downstream_gate_wake(&gate->state);
        return 2;
    }
    if (coalesced_ingress && ingress_recv_count != 0) {
        lock_identity();
        if (failed_locked() ||
            rut_downstream_gate_load(&gate->state) != RUT_DOWNSTREAM_GATE_ARMED) {
            const int already_failed = failed_locked();
            unlock_identity();
            return already_failed ? 0 : 1;
        }
        if (ingress_recv_count != 1 || ingress_recv == 0 || ingress_send_count != 0 ||
            gate->connect_attempt_count != 0 || gate->connect_journal_overflow != 0 ||
            gate->connect_journal_duplicate != 0 ||
            !rut_iouring_gate_recv_target_user_data_valid(ingress_recv->user_data) ||
            (SAFECPP_SHR_CONST(ingress_recv->user_data, 8u) & 0xffffffU) >=
                RUT_GATE_TIMER_CONN_ID ||
            gate->request_two_length == 0 ||
            gate->request_two_length > RUT_DOWNSTREAM_GATE_REQUEST_CAPACITY) {
            if (ingress_send_count != 0)
                fail_locked(RUT_IOURING_GATE_ERROR_SQ);
            else
                fail_recv_owner_locked(RUT_IOURING_GATE_RECV_OWNER_REASON_INGRESS_CONTRACT,
                                       ingress_recv,
                                       ingress_recv == 0 ? -1 : ingress_recv->fd,
                                       first,
                                       last,
                                       ring_distance(end, 1u),
                                       to_submit);
            unlock_identity();
            rut_downstream_gate_wake(&gate->state);
            return 0;
        }
        gate->ring_fd = ring_view.fd;
        gate->intercepted_fd = ingress_recv->fd;
        gate->intercepted_opcode = ingress_recv->opcode;
        gate->intercepted_length = ingress_recv->len;
        gate->intercepted_user_data = ingress_recv->user_data;
        gate->recv_user_data = ingress_recv->user_data;
        gate->sq_head_at_hit = first;
        gate->sq_tail_at_hit = last;
        gate->ingress_recv_sqe_count = ingress_recv_count;
        gate->ingress_send_sqe_count = ingress_send_count;
        char* cq = ring_view.cq_ring;
        uint32_t* cq_head = (uint32_t*)(cq + ring_view.params.cq_off.head);
        gate->cq_head_at_hit = __atomic_load_n(cq_head, __ATOMIC_ACQUIRE);
        uint32_t armed = RUT_DOWNSTREAM_GATE_ARMED;
        if (!__atomic_compare_exchange_n(&gate->state,
                                         &armed,
                                         RUT_IOURING_GATE_INGRESS_RECV_OWNED,
                                         0,
                                         __ATOMIC_RELEASE,
                                         __ATOMIC_ACQUIRE)) {
            fail_locked(RUT_IOURING_GATE_ERROR_TRANSITION);
            unlock_identity();
            rut_downstream_gate_wake(&gate->state);
            return 0;
        }
        unlock_identity();
        rut_downstream_gate_wake(&gate->state);
        return 3;
    }
    return 1;
}

/* Once a gate has recorded the expected injected failure, the runtime still
 * has to drain the ring during shutdown.  Admit only the two control SQEs
 * used by that drain; all application work remains fail-closed. */
static int shutdown_drain_controls(rut_iouring_gate_enter_arg to_submit,
                                   rut_iouring_gate_enter_arg minimum,
                                   rut_iouring_gate_enter_arg flags) {
    if (to_submit == 0) {
        return shutdown_drain_progress == 2 &&
               (flags == IORING_ENTER_GETEVENTS ||
                flags == (IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG)) &&
               (minimum == 0 ||
                (minimum == 1 && flags == (IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG)));
    }
    if (minimum != 0 || flags != IORING_ENTER_GETEVENTS) return 0;
    /* A startup identity failure can deliberately leave the normal ring
     * contract incomplete; shutdown still needs to inspect the mapped SQ
     * controls without requiring provided-buffer readiness or revalidating
     * the rejected identity. */
    size_t sq_bytes;
    if (ring_view.sq_ring == 0 || ring_view.sqes == 0 || ring_view.sq_ring_length == 0 ||
        ring_view.sqes_length == 0 || ring_view.params.sq_entries == 0 ||
        SAFECPP_MUL_OVERFLOW(
            ring_view.params.sq_entries, sizeof(rut_iouring_gate_ring_word), &sq_bytes) ||
        !range_valid(
            ring_view.sq_ring, ring_view.sq_ring_length, ring_view.params.sq_off.array, sq_bytes))
        return 0;
    char* sq = ring_view.sq_ring;
    void* head_address = sq + ring_view.params.sq_off.head;
    void* tail_address = sq + ring_view.params.sq_off.tail;
    void* mask_address = sq + ring_view.params.sq_off.ring_mask;
    rut_iouring_gate_ring_word* head = head_address;
    rut_iouring_gate_ring_word* tail = tail_address;
    rut_iouring_gate_ring_word* mask = mask_address;
    const rut_iouring_gate_ring_word first = __atomic_load_n(head, __ATOMIC_ACQUIRE);
    const rut_iouring_gate_ring_word last = __atomic_load_n(tail, __ATOMIC_ACQUIRE);
    const rut_iouring_gate_ring_word queued = ring_distance(last, first);
    if (to_submit > queued || queued > ring_view.params.sq_entries) return 0;
    int64_t remaining_controls;
    if (shutdown_drain_progress < 0 ||
        SAFECPP_SUB_OVERFLOW(2, shutdown_drain_progress, &remaining_controls) ||
        to_submit > remaining_controls)
        return 0;
    const rut_iouring_gate_ring_word live_mask = __atomic_load_n(mask, __ATOMIC_ACQUIRE);
    rut_iouring_gate_ring_word expected_mask;
    if (SAFECPP_SUB_OVERFLOW(ring_view.params.sq_entries, 1u, &expected_mask) ||
        live_mask != expected_mask)
        return 0;
    const rut_iouring_gate_ring_word end = ring_advance(first, to_submit);
    for (rut_iouring_gate_ring_word cursor = first; cursor != end;
         cursor = ring_advance(cursor, 1u)) {
        void* array_address = sq + ring_view.params.sq_off.array;
        rut_iouring_gate_ring_word* array = array_address;
        const rut_iouring_gate_ring_word index = array[cursor & live_mask];
        if (index >= ring_view.params.sq_entries) return 0;
        const struct io_uring_sqe* sqe = &ring_view.sqes[index];
        int64_t position;
        if (SAFECPP_ADD_OVERFLOW(shutdown_drain_progress, ring_distance(cursor, first), &position))
            return 0;
        if (position == 0 && sqe->opcode == IORING_OP_ASYNC_CANCEL && sqe->flags == 0 &&
            sqe->fd == -1 && sqe->cancel_flags == IORING_ASYNC_CANCEL_ANY &&
            sqe->user_data == UINT64_MAX) {
            /* The cancel must be submitted before the drain. */
        } else if (position == 1 && sqe->opcode == IORING_OP_NOP && sqe->flags == IOSQE_IO_DRAIN &&
                   sqe->ioprio == 0 && sqe->fd == 0 && sqe->len == 0 && sqe->rw_flags == 0 &&
                   sqe->addr == 0 && sqe->user_data == UINT64_MAX - 1) {
        } else {
            return 0;
        }
    }
    return 1;
}

static void shutdown_drain_commit(int64_t submitted) {
    int64_t next;
    if (submitted < 0 || SAFECPP_ADD_OVERFLOW(shutdown_drain_progress, submitted, &next) ||
        next > 2) {
        fail(RUT_IOURING_GATE_ERROR_RING);
        return;
    }
    shutdown_drain_progress = next;
}

static const unsigned char* buffer_bytes(uint16_t wanted) {
    uint64_t base = ring_view.buffer_ring->bufs[0].addr;
    if (base != gate_pointer_bits(ring_view.buffer_data_mapping)) return 0;
    for (size_t i = 0; i < ring_view.buffer_entries; rut_advance_index(&i)) {
        const struct io_uring_buf* buffer = &ring_view.buffer_ring->bufs[i];
        uint64_t offset, address;
        if (buffer->bid != i || buffer->len != RUT_GATE_BUFFER_SIZE ||
            SAFECPP_MUL_OVERFLOW(i, RUT_GATE_BUFFER_SIZE, &offset) ||
            SAFECPP_ADD_OVERFLOW(base, offset, &address) || buffer->addr != address)
            return 0;
    }
    uint64_t offset;
    if (wanted >= ring_view.buffer_entries ||
        SAFECPP_MUL_OVERFLOW(wanted, RUT_GATE_BUFFER_SIZE, &offset) ||
        offset >= ring_view.buffer_data_length)
        return 0;
    const unsigned char* mapping = ring_view.buffer_data_mapping;
    return mapping + offset;
}

static int witness_request_two(void) {
    const __typeof__(gate->request_two_length) expected_length = gate->request_two_length;
    if (expected_length == 0 || expected_length > RUT_DOWNSTREAM_GATE_REQUEST_CAPACITY) return 0;
    char* cq = ring_view.cq_ring;
    uint32_t* head = (uint32_t*)(cq + ring_view.params.cq_off.head);
    uint32_t* tail = (uint32_t*)(cq + ring_view.params.cq_off.tail);
    uint32_t* mask = (uint32_t*)(cq + ring_view.params.cq_off.ring_mask);
    struct io_uring_cqe* cqes = (struct io_uring_cqe*)(cq + ring_view.params.cq_off.cqes);
    const uint32_t initial_head = gate->cq_head_at_hit;
    uint32_t cursor = initial_head;
    uint32_t copied = 0;
    uint32_t fragments = 0;
    int timer_seen = 0;
    const int64_t start = rut_downstream_gate_now_ms();
    int64_t deadline;
    if (start < 0 || SAFECPP_ADD_OVERFLOW(start, 5000, &deadline)) {
        fail(RUT_IOURING_GATE_ERROR_TIMEOUT);
        return 0;
    }
    while (copied < expected_length) {
        const int64_t now = rut_downstream_gate_now_ms();
        if (now < 0 || now >= deadline) break;
        if (__atomic_load_n(head, __ATOMIC_ACQUIRE) != initial_head) {
            fail(RUT_IOURING_GATE_ERROR_CQ);
            return 0;
        }
        const uint32_t current_tail = __atomic_load_n(tail, __ATOMIC_ACQUIRE);
        if (ring_distance(current_tail, initial_head) > ring_view.params.cq_entries) {
            fail(RUT_IOURING_GATE_ERROR_CQ);
            return 0;
        }
        while (cursor != current_tail) {
            const struct io_uring_cqe* cqe = &cqes[cursor & *mask];
            if (cqe->user_data == ring_view.target_recv_user_data) {
                const uint32_t metadata_mask = (1U << IORING_CQE_BUFFER_SHIFT) - 1U;
                const uint32_t allowed = IORING_CQE_F_BUFFER | IORING_CQE_F_MORE | (1U << 2);
                const uint32_t metadata = cqe->flags & metadata_mask;
                __typeof__(copied) next;
                if (cqe->res <= 0 || (metadata & IORING_CQE_F_BUFFER) == 0 ||
                    (metadata & IORING_CQE_F_MORE) == 0 || (metadata & ~allowed) != 0 ||
                    (uint32_t)cqe->res > RUT_GATE_BUFFER_SIZE ||
                    SAFECPP_ADD_OVERFLOW(copied, cqe->res, &next) || next > expected_length) {
                    fail(RUT_IOURING_GATE_ERROR_CQ);
                    return 0;
                }
                const uint16_t bid = SAFECPP_SHR_CONST(cqe->flags, IORING_CQE_BUFFER_SHIFT);
                const unsigned char* bytes = buffer_bytes(bid);
                if (bytes == 0) {
                    fail(RUT_IOURING_GATE_ERROR_BUFFER);
                    return 0;
                }
                if (memcmp(bytes, gate->request_two + copied, cqe->res) != 0) {
                    fail(RUT_IOURING_GATE_ERROR_REQUEST_MISMATCH);
                    return 0;
                }
                memcpy(gate->witness_wire + copied, bytes, cqe->res);
                copied = next;
                if (SAFECPP_ADD_OVERFLOW(fragments, 1u, &fragments)) {
                    fail(RUT_IOURING_GATE_ERROR_CQ);
                    return 0;
                }
                if (copied < expected_length && (cqe->flags & IORING_CQE_F_MORE) == 0) {
                    fail(RUT_IOURING_GATE_ERROR_CQ);
                    return 0;
                }
            } else {
                const uint64_t timer = (RUT_GATE_TIMER_CONN_ID << 8) | RUT_GATE_TIMEOUT_EVENT;
                if (timer_seen || cqe->user_data != timer || cqe->flags != 0 || cqe->res != 8) {
                    fail(RUT_IOURING_GATE_ERROR_CQ);
                    return 0;
                }
                timer_seen = 1;
            }
            cursor = ring_advance(cursor, 1u);
        }
        if (copied < expected_length)
            (void)rut_gate_kernel_syscall(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
    }
    if (copied != expected_length) {
        fail(RUT_IOURING_GATE_ERROR_TIMEOUT);
        return 0;
    }
    if (__atomic_load_n(head, __ATOMIC_ACQUIRE) != initial_head) {
        fail(RUT_IOURING_GATE_ERROR_CQ);
        return 0;
    }
    lock_identity();
    if (failed_locked()) {
        unlock_identity();
        return 0;
    }
    gate->cq_tail_at_arrival = __atomic_load_n(tail, __ATOMIC_ACQUIRE);
    gate->witness_fragments = fragments;
    gate->witness_length = copied;
    gate->witness_wire_length = copied;
    unlock_identity();
    return 1;
}

static int hold_before_enter(void) {
    if (!rut_iouring_gate_wait_until(gate, RUT_DOWNSTREAM_GATE_R2_SENT, 5000)) {
        if (rut_downstream_gate_load(&gate->state) != RUT_DOWNSTREAM_GATE_FAILED)
            fail(RUT_IOURING_GATE_ERROR_TIMEOUT);
        return 0;
    }
    if (!witness_request_two()) return 0;
    lock_identity();
    if (failed_locked()) {
        unlock_identity();
        return 0;
    }
    if (!rut_downstream_gate_cas(
            &gate->state, RUT_DOWNSTREAM_GATE_R2_SENT, RUT_DOWNSTREAM_GATE_R2_ARRIVED)) {
        fail_locked(RUT_IOURING_GATE_ERROR_TRANSITION);
        unlock_identity();
        rut_downstream_gate_wake(&gate->state);
        return 0;
    }
    unlock_identity();
    rut_downstream_gate_wake(&gate->state);
    if (!rut_iouring_gate_wait_until(gate, RUT_DOWNSTREAM_GATE_RELEASED, 5000)) {
        if (rut_downstream_gate_load(&gate->state) != RUT_DOWNSTREAM_GATE_FAILED)
            fail(RUT_IOURING_GATE_ERROR_TIMEOUT);
        return 0;
    }
    return 1;
}

static int hold_coalesced_ingress_before_dispatch(void) {
    if (!rut_iouring_gate_wait_until(gate, RUT_IOURING_GATE_INGRESS_REQUEST_SENT, 5000)) {
        if (rut_downstream_gate_load(&gate->state) != RUT_DOWNSTREAM_GATE_FAILED)
            fail(RUT_IOURING_GATE_ERROR_TIMEOUT);
        return 0;
    }
    if (rut_downstream_gate_load(&gate->mode) != RUT_IOURING_GATE_MODE_COALESCED_INGRESS) {
        fail(RUT_IOURING_GATE_ERROR_PROTOCOL);
        return 0;
    }
    return 1;
}

static int publish_coalesced_ingress_witness(void) {
    if (rut_downstream_gate_load(&gate->mode) != RUT_IOURING_GATE_MODE_COALESCED_INGRESS) {
        fail(RUT_IOURING_GATE_ERROR_PROTOCOL);
        return 0;
    }
    if (!witness_request_two()) return 0;
    lock_identity();
    if (failed_locked()) {
        unlock_identity();
        return 0;
    }
    if (!rut_downstream_gate_cas(
            &gate->state, RUT_IOURING_GATE_INGRESS_REQUEST_SENT, RUT_IOURING_GATE_INGRESS_HIT)) {
        fail_locked(RUT_IOURING_GATE_ERROR_TRANSITION);
        unlock_identity();
        rut_downstream_gate_wake(&gate->state);
        return 0;
    }
    unlock_identity();
    rut_downstream_gate_wake(&gate->state);
    if (!rut_iouring_gate_wait_until(gate, RUT_IOURING_GATE_INGRESS_RELEASED, 5000)) {
        if (rut_downstream_gate_load(&gate->state) != RUT_DOWNSTREAM_GATE_FAILED)
            fail(RUT_IOURING_GATE_ERROR_TIMEOUT);
        return 0;
    }
    return 1;
}

__attribute__((visibility("hidden"))) long rut_gate_io_uring_syscall(long number,
                                                                     unsigned long arg1,
                                                                     unsigned long arg2,
                                                                     unsigned long arg3,
                                                                     unsigned long arg4,
                                                                     unsigned long arg5,
                                                                     unsigned long arg6) {
    if (!target_process)
        return libc_result(rut_gate_kernel_syscall(number, arg1, arg2, arg3, arg4, arg5, arg6));
    if (number == __NR_io_uring_setup) {
        const struct io_uring_params* parameters = (const struct io_uring_params*)arg2;
        /* io_uring_setup takes a u32 entry count; the upper half of the register is undefined
         * when the caller passes a computed u32 through syscall()'s long varargs. */
        const int production_entries = gate != 0 && (uint32_t)arg1 == gate->expected_sq_entries;
        const int production_request = production_entries && setup_request_valid(parameters);
        const long result = rut_gate_kernel_syscall(number, arg1, arg2, 0, 0, 0, 0);
        int failed_now = 0;
        lock_identity();
        if (!failed_locked()) {
            if (production_entries && !production_request) {
                fail_locked(RUT_IOURING_GATE_ERROR_RING);
                failed_now = 1;
            } else if (result >= 0 && production_request && ring_view.fd < 0 &&
                       setup_params_valid(parameters)) {
                ring_view.fd = (int)result;
                memcpy(&ring_view.params, (const void*)arg2, sizeof(ring_view.params));
                ring_view.setup_valid = 1;
                gate->ring_fd = ring_view.fd;
            } else if (result >= 0 && production_request) {
                fail_locked(RUT_IOURING_GATE_ERROR_RING);
                failed_now = 1;
            }
        }
        unlock_identity();
        if (failed_now) rut_downstream_gate_wake(&gate->state);
        return libc_result(result);
    }
    if (number == __NR_io_uring_register && (int)arg1 == ring_view.fd &&
        arg2 == IORING_REGISTER_PBUF_RING && arg4 == 1 && arg3 != 0) {
        /* After the ordinary ring, accept exactly one registration of the
         * runtime's dedicated upstream ring. It never replaces the gated
         * ordinary ring's identity, entries or group. */
        const struct io_uring_buf_reg* registration = (const struct io_uring_buf_reg*)arg3;
        lock_identity();
        const int large_request =
            !failed_locked() && ring_view.pbuf_registered && !ring_view.large_pbuf_registered &&
            registration->bgid == RUT_GATE_LARGE_BUFFER_GROUP &&
            registration->ring_entries == RUT_GATE_LARGE_BUFFER_COUNT && registration->flags == 0 &&
            registration->ring_addr != 0 && pbuf_registration_reserved_bytes_zero(registration);
        unlock_identity();
        if (large_request) {
            const long result = rut_gate_kernel_syscall(number, arg1, arg2, arg3, arg4, 0, 0);
            lock_identity();
            if (result >= 0) ring_view.large_pbuf_registered = 1;
            unlock_identity();
            return libc_result(result);
        }
    }
    if (number == __NR_io_uring_register && (int)arg1 == ring_view.fd) {
        const struct io_uring_buf_reg* registration = (const struct io_uring_buf_reg*)arg3;
        struct io_uring_buf_reg registration_copy;
        memset(&registration_copy, 0, sizeof(registration_copy));
        lock_identity();
        const int already_failed = failed_locked();
        const int exact_request = !already_failed && arg2 == IORING_REGISTER_PBUF_RING &&
                                  arg4 == 1 && !ring_view.pbuf_registered &&
                                  pbuf_registration_valid(registration);
        if (exact_request) memcpy(&registration_copy, registration, sizeof(registration_copy));
        unlock_identity();
        const long result = rut_gate_kernel_syscall(number, arg1, arg2, arg3, arg4, 0, 0);
        int failed_now = 0;
        lock_identity();
        if (!failed_locked()) {
            if (!exact_request) {
                fail_locked(RUT_IOURING_GATE_ERROR_BUFFER);
                failed_now = 1;
            } else if (result >= 0) {
                ring_view.buffer_ring =
                    (struct io_uring_buf_ring*)(uintptr_t)registration_copy.ring_addr;
                ring_view.buffer_entries = registration_copy.ring_entries;
                ring_view.buffer_group = registration_copy.bgid;
                ring_view.pbuf_registered = 1;
                if (!ring_complete() ||
                    rut_downstream_gate_load(&gate->state) != RUT_DOWNSTREAM_GATE_DISARMED) {
                    fail_locked(RUT_IOURING_GATE_ERROR_BUFFER);
                    failed_now = 1;
                } else {
                    rut_downstream_gate_store(&gate->ring_ready, 1);
                }
            }
        }
        unlock_identity();
        if (failed_now) rut_downstream_gate_wake(&gate->state);
        return libc_result(result);
    }
    if (number == __NR_io_uring_enter && (int)arg1 == ring_view.fd) {
        const char* mutate = getenv("RUT_IOURING_GATE_INJECT_READY_MASK_MUTATION");
        if (!ready_mask_mutation_injected && mutate != 0 && strcmp(mutate, "1") == 0 &&
            rut_downstream_gate_load(&gate->ring_ready) == 1) {
            ready_mask_mutation_injected = 1;
            char* sq = ring_view.sq_ring;
            uint32_t* mask = (uint32_t*)(sq + ring_view.params.sq_off.ring_mask);
            const uint32_t original = __atomic_load_n(mask, __ATOMIC_ACQUIRE);
            __atomic_store_n(mask, original ^ 1U, __ATOMIC_RELEASE);
            lock_identity();
            if (SAFECPP_ADD_OVERFLOW(
                    gate->ready_mask_mutation_count, 1u, &gate->ready_mask_mutation_count))
                fail_locked(RUT_IOURING_GATE_ERROR_RING);
            unlock_identity();
            if (!runtime_ring_complete()) fail(RUT_IOURING_GATE_ERROR_RING);
            __atomic_store_n(mask, original, __ATOMIC_RELEASE);
            lock_identity();
            if (SAFECPP_ADD_OVERFLOW(
                    gate->ready_mask_restoration_count, 1u, &gate->ready_mask_restoration_count))
                fail_locked(RUT_IOURING_GATE_ERROR_RING);
            unlock_identity();
        }
        const rut_iouring_gate_enter_arg submit_count = arg2;
        const rut_iouring_gate_enter_arg minimum_complete = arg3;
        const rut_iouring_gate_enter_arg enter_flags = arg4;
        if (failed_locked() &&
            shutdown_drain_controls(submit_count, minimum_complete, enter_flags)) {
            const long result = rut_gate_kernel_syscall(number, arg1, arg2, arg3, arg4, arg5, arg6);
            if (result > 0) {
                const long submitted = result;
                if (submitted > submit_count) {
                    fail(RUT_IOURING_GATE_ERROR_RING);
                } else {
                    shutdown_drain_commit(submitted);
                }
            }
            return libc_result(result);
        }
        const int inspection = inspect_submission((uint32_t)arg2);
        if (inspection == 0) {
            errno = EPROTO;
            return -1;
        }
        if (inspection == 2 && !hold_before_enter()) {
            errno = EPROTO;
            return -1;
        }
        if (inspection == 3) {
            if (!hold_coalesced_ingress_before_dispatch()) {
                errno = EPROTO;
                return -1;
            }
            const long result = rut_gate_kernel_syscall(number, arg1, arg2, arg3, arg4, arg5, arg6);
            if (syscall_failed(result)) {
                fail(RUT_IOURING_GATE_ERROR_CQ);
                return libc_result(result);
            }
            if (!publish_coalesced_ingress_witness()) {
                errno = EPROTO;
                return -1;
            }
            return result;
        }
    }
    return libc_result(rut_gate_kernel_syscall(number, arg1, arg2, arg3, arg4, arg5, arg6));
}
