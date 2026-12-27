#include "rut/nginx/converter.h"
#include "rut/runtime/mapped_array.h"
#include "safecpp/cstring_view.h"
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

constexpr rut::i64 kMaxInputBytes = 1'048'576;
using InputLength = rut::range_int<0, kMaxInputBytes + 1>;

[[nodiscard]] bool write_all(int fd, const char* data, size_t length) {
    size_t remaining = length;
    while (remaining != 0u) {
        const ssize_t written = write(fd, data, remaining);
        if (written > 0) {
            const size_t step = rut::range_int{written}.max(rut::range_constant<0>()).to_u64();
            size_t next = 0u;
            if (rut::sub_overflow(remaining, step, &next)) return false;
            data += written;
            remaining = next;
            continue;
        }
        if (written < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

void write_cstr(int fd, SAFECPP_NUL_TERMINATED const char* text) {
    if (!write_all(fd, text, strlen(text))) return;
}

void report(const char* filename, rut::Span span, rut::Str detail, const char* fallback) {
    write_cstr(STDERR_FILENO, filename);
    char coordinates[96];
    const int length = snprintf(coordinates,
                                sizeof(coordinates),
                                ":%u:%u: ",
                                span.line == 0u ? 1u : span.line,
                                span.col == 0u ? 1u : span.col);
    if (length > 0) {
        const size_t bounded = rut::range_int{length}
                                   .max(rut::range_constant<0>())
                                   .min(rut::range_constant<sizeof(coordinates) - 1u>())
                                   .to_u64();
        if (!write_all(STDERR_FILENO, coordinates, bounded)) return;
    }
    if (detail.ptr != nullptr && detail.len.value() != 0) {
        if (!write_all(STDERR_FILENO, detail.ptr, detail.len.to_u64())) return;
    } else {
        write_cstr(STDERR_FILENO, fallback);
    }
    write_cstr(STDERR_FILENO, "\n");
}

int input_error(const char* filename, const char* detail) {
    report(filename, {}, {}, detail);
    return 1;
}

[[nodiscard]] bool read_input(const char* filename,
                              rut::MappedArray<char>& input,
                              InputLength& length,
                              const char** error) {
    length = {};
    *error = nullptr;

    const int fd = open(filename, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        *error = strerror(errno);
        return false;
    }
    struct stat before{};
    if (fstat(fd, &before) != 0) {
        *error = strerror(errno);
        close(fd);
        return false;
    }
    if (!S_ISREG(before.st_mode)) {
        *error = "input is not a regular file";
        close(fd);
        return false;
    }
    if (before.st_size < 0 || before.st_size > kMaxInputBytes) {
        *error = "input exceeds the 1 MiB limit";
        close(fd);
        return false;
    }

    constexpr auto kCapacity = rut::range_constant<kMaxInputBytes + 1>();
    if (!input.init(kCapacity.to<decltype(input.size())>())) {
        *error = "input allocation failed";
        close(fd);
        return false;
    }
    InputLength used;
    for (;;) {
        const auto remaining = kCapacity - used;
        const ssize_t count = read(fd, input.data() + used.index(), remaining.to_u64());
        if (count > 0) {
            rut::range_int<1, kMaxInputBytes + 2> bytes_read;
            if (!bytes_read.try_set(count) || !used.try_set((used + bytes_read).value())) {
                *error = "input exceeds the 1 MiB limit";
                close(fd);
                return false;
            }
            continue;
        }
        if (count == 0) break;
        if (errno == EINTR) continue;
        *error = strerror(errno);
        close(fd);
        return false;
    }
    struct stat after{};
    if (fstat(fd, &after) != 0) {
        *error = strerror(errno);
        close(fd);
        return false;
    }
    const int close_result = close(fd);
    if (close_result != 0) {
        *error = strerror(errno);
        return false;
    }
    if (after.st_size != used.value()) {
        *error = "input changed while it was being read";
        return false;
    }
    length = used;
    return true;
}

enum class Format : std::uint8_t { Server, Http, NginxHttp };

int usage(const char* program) {
    write_cstr(STDERR_FILENO, "usage: ");
    write_cstr(STDERR_FILENO, program);
    write_cstr(STDERR_FILENO, " --format server|http|nginx-http <input-file>\n");
    return 2;
}

}  // namespace

int main(int argc, char** argv) {
    struct sigaction ignore{};
    ignore.sa_handler = SIG_IGN;
    sigemptyset(&ignore.sa_mask);
    if (sigaction(SIGPIPE, &ignore, nullptr) != 0) {
        return input_error(argc > 0 && argv[0] != nullptr ? argv[0] : "rut-nginx-convert",
                           "could not ignore SIGPIPE");
    }

    if (argc != 4) return usage(argv[0]);
    SAFECPP_NUL_TERMINATED const char* const flag = argv[1];
    SAFECPP_NUL_TERMINATED const char* const format_arg = argv[2];
    if (strcmp(flag, "--format") != 0) return usage(argv[0]);
    Format format;
    if (strcmp(format_arg, "server") == 0)
        format = Format::Server;
    else if (strcmp(format_arg, "http") == 0)
        format = Format::Http;
    else if (strcmp(format_arg, "nginx-http") == 0)
        format = Format::NginxHttp;
    else
        return usage(argv[0]);

    rut::MappedArray<char> input;
    InputLength input_length;
    const char* read_error = nullptr;
    if (!read_input(argv[3], input, input_length, &read_error))
        return input_error(argv[3], read_error == nullptr ? "input read failed" : read_error);

    const rut::Str source{input.data(), input_length.value()};
    rut::Str output{};
    bool converted = false;
    rut::nginx::RutSource server_output{};
    rut::nginx::HttpProfileRutSource http_output{};
    if (format == Format::Server) {
        const auto parsed = rut::nginx::parse(source);
        if (!parsed) {
            report(argv[3], parsed.error().span, parsed.error().detail, "conversion failed");
            return 1;
        }
        const auto lowered = rut::nginx::lower_to_rut(parsed.value());
        if (!lowered) {
            report(argv[3], lowered.error().span, lowered.error().detail, "conversion failed");
            return 1;
        }
        server_output = lowered.value();
        output = server_output.view();
        converted = true;
    } else if (format == Format::Http) {
        const auto parsed = rut::nginx::parse_http_profile(source);
        if (!parsed) {
            report(argv[3], parsed.error().span, parsed.error().detail, "conversion failed");
            return 1;
        }
        const auto lowered = rut::nginx::lower_to_rut(parsed.value());
        if (!lowered) {
            report(argv[3], lowered.error().span, lowered.error().detail, "conversion failed");
            return 1;
        }
        http_output = lowered.value();
        output = http_output.view();
        converted = true;
    } else {
        const auto parsed = rut::nginx::parse_nginx_http_config(source);
        if (!parsed) {
            report(argv[3], parsed.error().span, parsed.error().detail, "conversion failed");
            return 1;
        }
        const auto lowered = rut::nginx::lower_to_rut(parsed.value());
        if (!lowered) {
            report(argv[3], lowered.error().span, lowered.error().detail, "conversion failed");
            return 1;
        }
        http_output = lowered.value();
        output = http_output.view();
        converted = true;
    }
    const bool wrote = converted && write_all(STDOUT_FILENO, output.ptr, output.len.to_u64());
    const int output_errno = wrote ? 0 : errno;
    if (!wrote) {
        char output_error[128];
        SAFECPP_NUL_TERMINATED const char* const write_err =
            output_errno == 0 ? "unknown error" : strerror(output_errno);
        snprintf(output_error, sizeof(output_error), "output write failed: %s", write_err);
        report("stdout", {}, {}, output_error);
        return 1;
    }
    return 0;
}
