#include "rut/runtime/jwe_binding.h"
#include "rut/runtime/jwe_startup.h"
#include "test.h"

#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace rut;
namespace {
struct KeyFile {
    char path[32] = "/tmp/rut-jwe-test-XXXXXX";
    int fd = -1;
    bool init() {
        fd = mkstemp(path);
        if (fd < 0) return false;
        const char bytes[32] = {};
        return write(fd, bytes, sizeof(bytes)) == sizeof(bytes);
    }
    ~KeyFile() {
        if (fd >= 0) {
            close(fd);
            unlink(path);
        }
    }
};
struct Worker {
    JweStartupGate* gate;
    bool prebind = false;
    bool entered = false;
};
void* run_worker(void* opaque) {
    auto& worker = *reinterpret_cast<Worker*>(opaque);
    JweThreadBinding existing;
    const char raw[32] = {};
    if (worker.prebind && !existing.bind({raw, 32})) {
        worker.gate->abort();
        return nullptr;
    }
    JweThreadBinding binding;
    worker.entered = worker.gate->enter(binding);
    return nullptr;
}
}  // namespace

TEST(jwe_startup, file_boundaries) {
    KeyFile file;
    REQUIRE(file.init());
    JweStartupKey key;
    CHECK_FALSE(key.configured());
    REQUIRE(key.load(file.path));
    CHECK(key.configured());
    key.clear();
    CHECK_FALSE(key.configured());
    REQUIRE_EQ(fchmod(file.fd, 0644), 0);
    CHECK_FALSE(key.load(file.path));
    REQUIRE_EQ(fchmod(file.fd, 0600), 0);
    REQUIRE_EQ(ftruncate(file.fd, 31), 0);
    CHECK_FALSE(key.load(file.path));
    REQUIRE_EQ(ftruncate(file.fd, 33), 0);
    CHECK_FALSE(key.load(file.path));
    CHECK_FALSE(key.load("/does/not/exist/rut-jwe"));
}

TEST(jwe_startup, two_workers_commit) {
    KeyFile file;
    REQUIRE(file.init());
    JweStartupKey key;
    REQUIRE(key.load(file.path));
    JweStartupGate gate(key, 2);
    Worker a{&gate}, b{&gate};
    pthread_t ta, tb;
    REQUIRE_EQ(pthread_create(&ta, nullptr, run_worker, &a), 0);
    const int second = pthread_create(&tb, nullptr, run_worker, &b);
    if (second != 0) {
        gate.abort();
        pthread_join(ta, nullptr);
        REQUIRE_EQ(second, 0);
    }
    CHECK(gate.finish());
    CHECK_FALSE(key.configured());
    CHECK_EQ(pthread_join(ta, nullptr), 0);
    CHECK_EQ(pthread_join(tb, nullptr), 0);
    CHECK(a.entered);
    CHECK(b.entered);
}

TEST(jwe_startup, failed_worker_aborts_all) {
    KeyFile file;
    REQUIRE(file.init());
    JweStartupKey key;
    REQUIRE(key.load(file.path));
    JweStartupGate gate(key, 2);
    Worker a{&gate}, b{&gate, true};
    pthread_t ta, tb;
    REQUIRE_EQ(pthread_create(&ta, nullptr, run_worker, &a), 0);
    const int second = pthread_create(&tb, nullptr, run_worker, &b);
    if (second != 0) {
        gate.abort();
        pthread_join(ta, nullptr);
        REQUIRE_EQ(second, 0);
    }
    CHECK_FALSE(gate.finish());
    CHECK_EQ(pthread_join(ta, nullptr), 0);
    CHECK_EQ(pthread_join(tb, nullptr), 0);
    CHECK_FALSE(a.entered);
    CHECK_FALSE(b.entered);
    key.clear();
}

TEST(jwe_startup, partial_start_abort) {
    KeyFile file;
    REQUIRE(file.init());
    JweStartupKey key;
    REQUIRE(key.load(file.path));
    JweStartupGate gate(key, 2);
    Worker a{&gate};
    pthread_t thread;
    REQUIRE_EQ(pthread_create(&thread, nullptr, run_worker, &a), 0);
    gate.abort();
    CHECK_EQ(pthread_join(thread, nullptr), 0);
    CHECK_FALSE(a.entered);
    key.clear();
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
