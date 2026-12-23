// Standalone deterministic corpus replay driver for fuzz/*.cc targets.
// Compiled into regular CTest unit binaries (without -fsanitize=fuzzer) so
// every fuzz harness stays compile-clean across Linux/macOS/ASan/UBSan CI and
// replays its checked-in regression corpus on every PR.

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include <dirent.h>
#include <sys/stat.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

namespace {

using namespace rut;

constexpr size_t kMaxFiles = 256;
constexpr size_t kMaxPath = 1024;
constexpr size_t kMaxFileBytes = 131072;

struct PathEntry {
    char path[kMaxPath]{};
};

[[nodiscard]] bool replay_file(const char* path) {
    FILE* f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "fuzz_replay: cannot open %s\n", path);
        return false;
    }
    u8 buf[kMaxFileBytes];
    range_int<0, __int128_t{kMaxFileBytes} + 1> total{};
    for (;;) {
        const auto rem = (range_constant<kMaxFileBytes>() - total).max(range_constant<0>());
        if (rem.value() == 0) {
            u8 extra = 0;
            if (fread(&extra, 1, 1, f) != 0) {
                fclose(f);
                fprintf(stderr, "fuzz_replay: corpus file exceeds cap: %s\n", path);
                return false;
            }
            break;
        }
        const size_t n = fread(buf + total.index(), 1, rem.to_u64(), f);
        range_int<0, __int128_t{kMaxFileBytes} + 1> read_count;
        if (!read_count.try_set(n) || !total.try_set((total + read_count).value())) {
            fclose(f);
            fprintf(stderr, "fuzz_replay: byte count overflow on %s\n", path);
            return false;
        }
        if (n < rem.to_u64()) break;
    }
    const bool io_err = ferror(f) != 0;
    fclose(f);
    if (io_err) {
        fprintf(stderr, "fuzz_replay: read error on %s\n", path);
        return false;
    }
    return LLVMFuzzerTestOneInput(total.value() == 0 ? nullptr : buf, total.to_u64()) == 0;
}

void sort_entries(PathEntry (&entries)[kMaxFiles], checked_index_range<kMaxFiles> count) {
    for (const auto i : count) {
        PathEntry key = i.at(entries);
        range_int<0, __int128_t{kMaxFiles} + 1> pos;
        if (!pos.try_set(i.value())) RUT_TRAP("fuzz_replay: sort index invalid");
        while (pos.value() > 0) {
            range_int<0, kMaxFiles> prev;
            if (!prev.try_set((pos - range_constant<1>()).value()))
                RUT_TRAP("fuzz_replay: sort prev invalid");
            if (strcmp(prev.at(entries).path, key.path) <= 0) break;
            range_int<0, kMaxFiles> dst;
            if (!dst.try_set(pos.value())) RUT_TRAP("fuzz_replay: sort dst invalid");
            dst.at(entries) = prev.at(entries);
            pos = prev;
        }
        range_int<0, kMaxFiles> dst;
        if (!dst.try_set(pos.value())) RUT_TRAP("fuzz_replay: sort final dst invalid");
        dst.at(entries) = key;
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <corpus-dir>...\n", argv[0]);
        return 2;
    }
    range_int<0, __int128_t{INT64_MAX}> replayed{};
    range_int<1, __int128_t{INT32_MAX} + 1> arg_count;
    if (!arg_count.try_set(argc)) return 2;

    PathEntry files[kMaxFiles];
    range_int<1, __int128_t{INT32_MAX} + 1> arg = range_constant<1>();
    while (arg.value() < arg_count.value()) {
        const char* dir_path = argv[arg.index()];
        DIR* dir = opendir(dir_path);
        if (!dir) {
            fprintf(stderr, "fuzz_replay: cannot open directory %s\n", dir_path);
            return 1;
        }
        range_int<0, __int128_t{kMaxFiles} + 1> file_count{};
        while (dirent* ent = readdir(dir)) {
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
            range_int<0, kMaxFiles> slot;
            if (!slot.try_set(file_count.value())) {
                closedir(dir);
                fprintf(stderr, "fuzz_replay: too many files in %s\n", dir_path);
                return 1;
            }
            const int written =
                snprintf(slot.at(files).path, kMaxPath, "%s/%s", dir_path, ent->d_name);
            range_int<0, kMaxPath> path_len;
            if (!path_len.try_set(written)) {
                closedir(dir);
                fprintf(stderr, "fuzz_replay: path too long in %s\n", dir_path);
                return 1;
            }
            struct stat st{};
            if (stat(slot.at(files).path, &st) == 0 && S_ISREG(st.st_mode)) {
                if (!file_count.try_increment()) {
                    closedir(dir);
                    fprintf(stderr, "fuzz_replay: file count overflow in %s\n", dir_path);
                    return 1;
                }
            }
        }
        closedir(dir);

        checked_index_range<kMaxFiles> file_range;
        if (!decltype(file_range)::try_make(file_count.value(), &file_range)) return 1;
        sort_entries(files, file_range);
        for (const auto idx : file_range) {
            if (!replay_file(idx.at(files).path)) return 1;
            if (!replayed.try_increment()) return 1;
        }
        if (!arg.try_increment()) return 1;
    }
    if (replayed.value() == 0) {
        fprintf(stderr, "fuzz_replay: zero corpus files replayed\n");
        return 1;
    }
    printf("fuzz_replay: replayed %" PRId64 " corpus files cleanly\n", replayed.value());
    return 0;
}
