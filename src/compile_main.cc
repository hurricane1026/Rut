#include "rut/native_artifact.h"
#include "rut/serve_loader.h"
#include "safecpp/cstring_view.h"
#if RUT_ENABLE_EBPF
#include "rut/compiler/ebpf_plan.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
[[nodiscard]] bool write_all(const void* bytes, rut::u64 size) {
    const auto* data = static_cast<const rut::u8*>(bytes);
    while (size) {
        ssize_t n = write(STDOUT_FILENO, data, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        const rut::u64 step = rut::range_int{n}.max(rut::range_constant<0>()).to_u64();
        rut::u64 next_size = 0;
        if (rut::sub_overflow(size, step, &next_size)) return false;
        data += n;
        size = next_size;
    }
    return true;
}
[[nodiscard]] bool arg_eq(const char* a SAFECPP_NUL_TERMINATED,
                          const char* b SAFECPP_NUL_TERMINATED) {
    return strcmp(a, b) == 0;
}
}  // namespace
int main(int argc, char** argv) {
    const bool kEbpfPlan = argc == 4 && arg_eq(argv[3], "--ebpf-plan");
    const bool kRoutesOnly = argc == 4 && arg_eq(argv[3], "--routes-only");
    if ((argc != 3 && !kEbpfPlan && !kRoutesOnly) || argv[2][0] < '0' || argv[2][0] > '3' ||
        argv[2][1] != '\0' || isatty(STDOUT_FILENO)) {
        fprintf(stderr,
                "Internal helper: rut-compile SOURCE OPT_LEVEL(0..3); [--ebpf-plan]; binary output "
                "requires a pipe\n");
        return 2;
    }
#if !RUT_ENABLE_EBPF
    if (kEbpfPlan) {
        fprintf(stderr, "eBPF plans require RUT_ENABLE_EBPF=ON\n");
        return 2;
    }
#endif
    const char* temporary = getenv("TMPDIR");
    if (!temporary || !temporary[0]) temporary = "/tmp";
    char directory[4096];
    safecpp::c_string_view temporary_view;
    // Leave room for program.so and its temporary object file below.
    constexpr rut::i64 kMaxDirectoryLength =
        (rut::range_constant<sizeof(directory)>() - rut::range_constant<16>()).value();
    if (!safecpp::c_string_view::try_from_buffer(temporary, sizeof(directory), &temporary_view) ||
        snprintf(directory, sizeof(directory), "%s/rut-compile-XXXXXX", temporary_view.c_str()) >=
            kMaxDirectoryLength) {
        fprintf(stderr, "rut-compile temporary directory is too long\n");
        return 1;
    }
    if (!mkdtemp(directory)) {
        perror("rut-compile directory");
        return 1;
    }
    safecpp::c_string_view directory_view;
    if (!safecpp::c_string_view::try_from_array(directory, &directory_view)) {
        rmdir(directory);
        return 1;
    }
    char artifact[4096];
    snprintf(artifact, sizeof(artifact), "%s/program.so", directory_view.c_str());
    struct Cleanup {
        const char* artifact;
        const char* directory;
        ~Cleanup() {
            unlink(artifact);
            rmdir(directory);
        }
    } cleanup{artifact, directory};
    static rut::LoadedProgram program;
    rut::LoadError error;
    bool ok = rut::load_rut_program(argv[1],
                                    program,
                                    error,
                                    rut::jit::OptLevel{(rut::range_int{argv[2][0]}
                                                            .max(rut::range_constant<'0'>())
                                                            .min(rut::range_constant<'3'>()) -
                                                        rut::range_constant<'0'>())
                                                           .to<rut::u8>()},
                                    ~rut::u64{0},
                                    true,
                                    true,
                                    kRoutesOnly);
    if (!ok) {
        char message[512];
        rut::format_load_error(error, message, sizeof(message));
        safecpp::c_string_view message_view;
        if (!safecpp::c_string_view::try_from_array(message, &message_view)) {
            message_view = safecpp::c_string_view::empty_view();
        }
        const char* source_path SAFECPP_NUL_TERMINATED = argv[1];
        fprintf(stderr, "%s: %s\n", source_path, message_view.c_str());
    }
#if RUT_ENABLE_EBPF
    if (ok && kEbpfPlan) {
        for (rut::range_int<0, rut::RouteConfig::kMaxUpstreams + 1> i;
             i < program.config.upstream_count;
             ++i) {
            if (program.config.upstreams[i.index()].dns_host[0]) {
                fprintf(stderr, "upstream DNS is unavailable in offline eBPF plans\n");
                ok = false;
                break;
            }
        }
    }
    if (ok && kEbpfPlan) {
        ok = rut::build_ebpf_plan(
            program.rir.module,
            program.config,
            program.has_listener && program.listener.transport == rut::ListenerTransport::Tls,
            program.ebpf_plan);
        program.has_ebpf_plan = ok;
        if (!ok) fprintf(stderr, "Failed to build verified eBPF body plan\n");
    }
#endif
    if (ok) {
        ok = rut::write_native_program(program, artifact);
        if (!ok) fprintf(stderr, "Failed to emit native artifact\n");
    }
    program.destroy();
    if (!ok) return 1;
    int fd = open(artifact, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 1;
    struct stat st{};
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        return 1;
    }
    rut::native::StreamHeader header{};
    header.magic = rut::native::kMagic;
    header.version = rut::native::kVersion;
    memcpy(header.build_id, rut::native::kBuildId, sizeof(header.build_id));
    header.artifact_size = rut::range_int{st.st_size}.max(rut::range_constant<0>()).to_u64();
    ok = write_all(&header, sizeof(header));
    char buffer[65536];
    while (ok) {
        ssize_t n = read(fd, buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            ok = false;
            break;
        }
        if (n == 0) break;
        ok = write_all(buffer, rut::range_int{n}.max(rut::range_constant<0>()).to_u64());
    }
    close(fd);
    return ok ? 0 : 1;
}
