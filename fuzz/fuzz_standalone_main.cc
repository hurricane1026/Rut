// Standalone deterministic corpus replay driver for fuzz/*.cc targets.
// Compiled into regular CTest unit binaries (without -fsanitize=fuzzer) so
// every fuzz harness stays compile-clean across Linux/macOS/ASan/UBSan CI and
// replays its checked-in regression corpus on every PR.

#include "rut/common/range_int.h"
#include <algorithm>
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include <dirent.h>
#include <sys/stat.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

namespace {

[[nodiscard]] bool replay_file(const std::string& path) {
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) {
        fprintf(stderr, "fuzz_replay: cannot open %s\n", path.c_str());
        return false;
    }
    std::vector<uint8_t> buf;
    uint8_t chunk[4096];
    for (;;) {
        const size_t n = fread(chunk, 1, sizeof(chunk), f);
        if (n > 0) buf.insert(buf.end(), chunk, chunk + n);
        if (n < sizeof(chunk)) break;
    }
    const bool io_err = ferror(f) != 0;
    fclose(f);
    if (io_err) {
        fprintf(stderr, "fuzz_replay: read error on %s\n", path.c_str());
        return false;
    }
    (void)LLVMFuzzerTestOneInput(buf.empty() ? nullptr : buf.data(), buf.size());
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <corpus-dir>...\n", argv[0]);
        return 2;
    }
    rut::i64 replayed = 0;
    for (int arg = 1; arg < argc; arg++) {
        const std::string dir_path = argv[arg];
        DIR* dir = opendir(dir_path.c_str());
        if (!dir) {
            fprintf(stderr, "fuzz_replay: cannot open directory %s\n", dir_path.c_str());
            return 1;
        }
        std::vector<std::string> files;
        while (dirent* ent = readdir(dir)) {
            const std::string name = ent->d_name;
            if (name == "." || name == "..") continue;
            const std::string full = dir_path + "/" + name;
            struct stat st{};
            if (stat(full.c_str(), &st) == 0 && S_ISREG(st.st_mode)) files.push_back(full);
        }
        closedir(dir);
        std::sort(files.begin(), files.end());
        for (const auto& file : files) {
            if (!replay_file(file)) return 1;
            replayed++;
        }
    }
    if (replayed == 0) {
        fprintf(stderr, "fuzz_replay: zero corpus files replayed\n");
        return 1;
    }
    printf("fuzz_replay: replayed %" PRId64 " corpus files cleanly\n", replayed);
    return 0;
}
