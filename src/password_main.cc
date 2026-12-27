#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/platform/write.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/password.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/cstring_view.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

namespace {
using namespace rut;
volatile sig_atomic_t interrupted = 0;
void on_signal(int) {
    interrupted = 1;
}

struct Signals {
    static constexpr int kSignals[] = {SIGINT, SIGTERM, SIGHUP, SIGPIPE};
    struct sigaction previous[4]{};
    range_int<0, 5> installed;
    bool init() {
        for (const auto i : ::safecpp::checked_index_range<4>::constant<4>()) {
            struct sigaction action{};
            action.sa_handler = i.to<unsigned>() == 3 ? SIG_IGN : on_signal;
            sigemptyset(&action.sa_mask);
            if (sigaction(kSignals[i.index()], &action, &previous[i.index()]) != 0) return false;
            ++installed;
        }
        return true;
    }
    ~Signals() {
        while (installed != 0) {
            --installed;
            if (sigaction(kSignals[installed.index()], &previous[installed.index()], nullptr) != 0)
                platform::write_diagnostic("Failed to restore password command signal handler\n");
        }
    }
};

struct Secret {
    char data[kPasswordMaxBytes + 1]{};
    i64 length = 0;
    ~Secret() { rut_crypto_clear_v1(data, sizeof(data)); }
};

[[nodiscard]] bool write_all(int fd, const char* data, i64 length) {
    if (length < 0) return false;
    range_int<0> remaining;
    if (!remaining.try_set(length)) return false;
    while (remaining.value() > 0 && !interrupted) {
        const auto kN = write(fd, data, remaining.to_u64());
        if (kN > 0) {
            range_int<0> written;
            if (!written.try_set(kN) || written.value() > remaining.value()) return false;
            data += written.index();
            if (!remaining.try_set((remaining - written).value())) return false;
        } else if (kN < 0 && errno == EINTR) {
            continue;
        } else {
            return false;
        }
    }
    return remaining.value() == 0;
}
[[nodiscard]] bool message(const char* text SAFECPP_NUL_TERMINATED) {
    StrLength length;
    return length.try_set(strlen(text)) && write_all(STDERR_FILENO, text, length.value());
}
[[nodiscard]] bool arg_eq(const char* a SAFECPP_NUL_TERMINATED,
                          const char* b SAFECPP_NUL_TERMINATED) {
    return strcmp(a, b) == 0;
}
int failure(const char* text) {
    // Diagnostic output must still be attempted after cancellation.
    platform::write_diagnostic(text);
    return 2;
}

struct Terminal {
    struct termios saved{};
    bool active = false;
    bool init() {
        tcflag_t hidden_flags = 0;
        if (!range_constant<ECHO | ECHONL | ICANON>().try_to_unsigned(&hidden_flags)) return false;
        if (tcgetattr(STDIN_FILENO, &saved) != 0) return false;
        active = true;
        auto hidden = saved;
        hidden.c_lflag &= ~hidden_flags;
        hidden.c_cc[VMIN] = 1;
        hidden.c_cc[VTIME] = 0;
        return tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden) == 0;
    }
    bool restore() {
        if (!active) return true;
        int rc = 0;
        do {
            rc = tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved);
        } while (rc < 0 && errno == EINTR);
        if (rc == 0) active = false;
        return rc == 0;
    }
    ~Terminal() {
        if (!restore()) platform::write_diagnostic("Failed to restore terminal settings\n");
    }
};

bool terminal_control_key(const Terminal& terminal, int index, unsigned char byte) {
#ifdef _POSIX_VDISABLE
    if (terminal.saved.c_cc[index] == _POSIX_VDISABLE) return false;
#endif
    return byte == terminal.saved.c_cc[index];
}

bool read_password(Secret& password) {
    constexpr i64 kMaxPasswordBytes = range_constant<kPasswordMaxBytes>().value();
    Terminal terminal;
    const bool kInteractive = isatty(STDIN_FILENO) == 1;
    if (kInteractive && (!terminal.init() || !message("Password: "))) return false;
    bool ok = false;
    range_int<0, sizeof(password.data) + 1> length;
    if (kInteractive) {
        range_int<0, sizeof(password.data)> entered;
        char input[128];
        bool too_long = false;
        while (!interrupted && !ok) {
            const auto kN = read(STDIN_FILENO, input, sizeof(input));
            if (kN < 0 && errno == EINTR) continue;
            if (kN < 0) break;
            if (kN == 0) {
                ok = true;
                break;
            }
            checked_index_range<sizeof(input)> received;
            if (!decltype(received)::try_make(kN, &received)) {
                rut_crypto_clear_v1(input, sizeof(input));
                break;
            }
            for (const auto slot : received) {
                const char received_byte = slot.at(input);
                const auto kByte = byte_value(received_byte);
                if (kByte == '\n' || terminal_control_key(terminal, VEOF, kByte)) {
                    ok = true;
                    break;
                }
                if (too_long) continue;
                if (terminal_control_key(terminal, VERASE, kByte)) {
                    if (entered.value() != 0) {
                        if (!entered.try_set((entered - range_constant<1>()).value())) break;
                        entered.at(password.data) = '\0';
                    }
                    continue;
                }
                if (terminal_control_key(terminal, VKILL, kByte)) {
                    rut_crypto_clear_v1(password.data, entered.to<rut_crypto_size_v1>());
                    entered = {};
                    continue;
                }
                if (entered.value() == kMaxPasswordBytes) {
                    too_long = true;
                    continue;
                }
                entered.at(password.data) = received_byte;
                if (!entered.try_set((entered + range_constant<1>()).value())) {
                    too_long = true;
                    break;
                }
            }
            rut_crypto_clear_v1(input, sizeof(input));
        }
        ok = ok && !too_long;
        length = entered;
    } else {
        constexpr auto kCapacity = range_constant<sizeof(password.data)>();
        while (!interrupted && length.value() < kCapacity.value()) {
            const auto kRemaining = kCapacity - length;
            const auto kN = read(STDIN_FILENO, password.data + length.index(), kRemaining.to_u64());
            if (kN < 0 && errno == EINTR) continue;
            if (kN < 0) break;
            if (kN == 0) {
                ok = true;
                break;
            }
            range_int<0, sizeof(password.data) + 1> chunk;
            if (!chunk.try_set(kN) || !length.try_set((length + chunk).value())) break;
        }
    }
    password.length = length.value();
    if (!terminal.restore()) ok = false;
    if (kInteractive && !message("\n")) ok = false;
    return ok && !interrupted && password.length > 0 && password.length <= kMaxPasswordBytes;
}

bool read_record(const char* path, char (&record)[kPasswordRecordBytes + 2]) {
    constexpr auto kRecordBytes = range_constant<kPasswordRecordBytes>();
    constexpr auto kRecordWithNewlineBytes = kRecordBytes + range_constant<1>();
    const int kFd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (kFd < 0) return false;
    struct stat st{};
    bool ok = fstat(kFd, &st) == 0 && S_ISREG(st.st_mode) &&
              (st.st_size == kRecordBytes.value() || st.st_size == kRecordWithNewlineBytes.value());
    constexpr auto kCapacity = range_constant<sizeof(record)>();
    range_int<0, sizeof(record) + 1> used;
    while (ok && used.value() < kCapacity.value() && !interrupted) {
        const auto kRemaining = kCapacity - used;
        const auto kN = read(kFd, record + used.index(), kRemaining.to_u64());
        if (kN < 0 && errno == EINTR) continue;
        if (kN < 0) {
            ok = false;
            break;
        }
        if (kN == 0) break;
        range_int<0, sizeof(record) + 1> chunk;
        if (!chunk.try_set(kN) || !used.try_set((used + chunk).value())) {
            ok = false;
            break;
        }
    }
    if (close(kFd) != 0) ok = false;
    return ok && !interrupted &&
           (used.value() == kRecordBytes.value() ||
            (used.value() == kRecordWithNewlineBytes.value() &&
             record[kRecordBytes.index()] == '\n')) &&
           password_record_valid({record, kPasswordRecordBytes});
}

bool sync_fd(int fd) {
    int rc = 0;
    do {
        rc = fsync(fd);
    } while (rc < 0 && errno == EINTR);
    return rc == 0;
}

struct Directory {
    int fd = -1;
    const char* name = nullptr;
    [[nodiscard]] bool init(const char* path SAFECPP_NUL_TERMINATED) {
        size_t length = 0;
        if (!safecpp::bounded_strlen(path, 4096, &length) || length == 0) return false;
        char parent[4096];
        const char* slash = strrchr(path, '/');
        const char* basename SAFECPP_NUL_TERMINATED = slash ? slash + 1 : path;
        name = basename;
        if (basename[0] == '\0' || strcmp(basename, ".") == 0 || strcmp(basename, "..") == 0)
            return false;
        if (slash) {
            range_int<1, sizeof(parent)> prefix = range_constant<1>();
            if (slash != path) {
                const i64 diff = slash - path;
                if (!prefix.try_set(diff)) return false;
            }
            __builtin_memcpy(parent, path, prefix.to_u64());
            parent[prefix.index()] = '\0';
        } else {
            parent[0] = '.';
            parent[1] = '\0';
        }
        fd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) return false;
        struct stat st{};
        // Publication uses directory-relative names. Require a parent controlled
        // by this administrative user, without group/other rename access.
        return fstat(fd, &st) == 0 && st.st_uid == geteuid() && (st.st_mode & 0022u) == 0;
    }
    ~Directory() {
        if (fd >= 0) close(fd);
    }
    const char* publish(const char* record) const {
        constexpr auto kPrefix = lit_str("$rut-pbkdf2-sha256$600000$");
        char temporary[64] = ".rut-password-";
        constexpr u32 kOffset = sizeof(".rut-password-") - 1;
        // The newly generated public salt already supplies 128 random bits.
        __builtin_memcpy(temporary + kOffset, record + kPrefix.len.value(), 32);
        temporary[kOffset + 32] = '\0';
        const int kFile =
            openat(fd, temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (kFile < 0) return "cannot create private temporary record\n";
        bool ok = fchmod(kFile, 0600) == 0 && write_all(kFile, record, kPasswordRecordBytes + 1) &&
                  sync_fd(kFile);
        if (close(kFile) != 0) ok = false;
        if (!ok || interrupted) {
            if (unlinkat(fd, temporary, 0) != 0)
                return "record preparation failed and temporary record cleanup failed\n";
            return "record preparation failed or was interrupted\n";
        }
        // Same-directory hard-link publication is atomic and never replaces an
        // existing file, symlink or competing creator's result.
        const int kLinked = linkat(fd, temporary, fd, name, 0);
        const bool kRemoved = unlinkat(fd, temporary, 0) == 0;
        // Once linked, finish the directory commit even if cancellation arrived.
        const bool kSynced = sync_fd(fd);
        if (kLinked != 0) return "record not created: destination exists or publication failed\n";
        if (!kRemoved || !kSynced)
            return "record published, but cleanup/directory sync failed; inspect the destination\n";
        return nullptr;
    }
};

constexpr char kUsage[] =
    "Usage: rut-password hash [--output FILE]\n"
    "       rut-password verify RECORD_FILE\n"
    "       rut-password --help\n"
    "Passwords come only from stdin, never argv or environment.\n"
    "Terminal input hides echo and omits its final Enter; redirected input is\n"
    "1..1024 exact bytes (including NUL/newlines), read to EOF.\n"
    "Hash writes a random-salt canonical record plus LF to stdout, or atomically\n"
    "creates a new 0600 FILE in a private owned directory. Existing paths stay.\n"
    "Verify accepts a canonical regular record file with at most one final LF.\n"
    "Exit: 0 success/match, 1 mismatch, 2 usage/input/OS/crypto failure.\n";
}  // namespace

int main(int argc, char** argv) {
    Signals signals;
    if (!signals.init()) return failure("cannot install input cancellation handlers\n");
    if (argc == 2 && arg_eq(argv[1], "--help"))
        return write_all(STDOUT_FILENO, kUsage, range_constant<sizeof(kUsage) - 1>().value()) ? 0
                                                                                              : 2;
    const bool kHash = argc >= 2 && arg_eq(argv[1], "hash");
    const bool kVerify = argc == 3 && arg_eq(argv[1], "verify");
    const char* output = nullptr;
    if (kHash && argc == 4 && arg_eq(argv[2], "--output")) output = argv[3];
    if ((!kHash && !kVerify) || (kHash && argc != 2 && !output)) return failure(kUsage);
    Directory directory;
    if (output && !directory.init(output))
        return failure("output requires an owned directory without group/other write permission\n");
    char record[kPasswordRecordBytes + 2]{};
    if (kVerify && !read_record(argv[2], record))
        return failure("cannot read a canonical regular record file\n");
    Secret password;
    if (!read_password(password))
        return failure("password input failed, was interrupted, or is outside 1..1024 bytes\n");
    if (kVerify) {
        const bool kMatched =
            password_verify({password.data, password.length}, {record, kPasswordRecordBytes});
        if (interrupted) return failure("verification interrupted\n");
        return kMatched ? 0 : 1;
    }
    u32 length = 0;
    if (!password_hash({password.data, password.length}, record, kPasswordRecordBytes, length) ||
        length != kPasswordRecordBytes || interrupted)
        return failure("password hashing failed or was interrupted\n");
    record[kPasswordRecordBytes] = '\n';
    if (output) {
        if (const char* error = directory.publish(record)) return failure(error);
    } else if (!write_all(
                   STDOUT_FILENO, record, range_constant<kPasswordRecordBytes + 1>().value())) {
        return failure("cannot write the password record\n");
    }
    return 0;
}
