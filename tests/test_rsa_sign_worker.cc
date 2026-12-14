#include "rut/runtime/rsa_sign_worker.h"
#include "test.h"

#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

using namespace rut;
namespace {
struct Fixture {
    char path[64] = "/tmp/rut-rsa-sign-XXXXXX";
    bool ready = false;
    Fixture() {
        int out = mkstemp(path);
        int in = open(RUT_TESTDATA_DIR "/localhost_key.pem", O_RDONLY);
        char bytes[4096];
        ssize_t count = in >= 0 ? read(in, bytes, sizeof(bytes)) : -1;
        ready = out >= 0 && count > 0 && write(out, bytes, static_cast<size_t>(count)) == count;
        if (out >= 0) close(out);
        if (in >= 0) close(in);
    }
    ~Fixture() { unlink(path); }
};
RsaSignStatus await(RsaSignWorker& worker, RsaSignTask task, u8* result, u32& length) {
    for (int i = 0; i < 5000; ++i) {
        const auto status = worker.poll(task, result, RsaSignWorker::kMaxSignatureBytes, length);
        if (status != RsaSignStatus::Pending) return status;
        const timespec pause{0, 1000000};
        nanosleep(&pause, nullptr);
    }
    return RsaSignStatus::Pending;
}
bool verify(Str message, const u8* signature, u32 length) {
    FILE* file = fopen(RUT_TESTDATA_DIR "/localhost_cert.pem", "r");
    X509* certificate = file ? PEM_read_X509(file, nullptr, nullptr, nullptr) : nullptr;
    if (file) fclose(file);
    EVP_PKEY* key = certificate ? X509_get_pubkey(certificate) : nullptr;
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    const bool valid =
        key && context && EVP_DigestVerifyInit(context, nullptr, EVP_sha256(), nullptr, key) == 1 &&
        EVP_DigestVerifyUpdate(context, message.ptr, static_cast<size_t>(message.len.value())) ==
            1 &&
        EVP_DigestVerifyFinal(context, signature, length) == 1;
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(key);
    X509_free(certificate);
    return valid;
}
}  // namespace

TEST(rsa_sign_worker, verifies_and_consumes) {
    Fixture fixture;
    REQUIRE(fixture.ready);
    RsaSignWorker worker;
    REQUIRE(worker.start(fixture.path));
    CHECK(!worker.submit({"x", RsaSignWorker::kMaxMessageBytes + 1}).owner);
    auto task = worker.submit(lit_str("hello"));
    REQUIRE(task.owner);
    u8 signature[RsaSignWorker::kMaxSignatureBytes];
    u32 length = 9;
    CHECK(worker.poll(task, signature, 1, length) == RsaSignStatus::Invalid);
    CHECK_EQ(length, 0u);
    CHECK(await(worker, task, signature, length) == RsaSignStatus::Signed);
    CHECK_EQ(length, 256u);
    CHECK(verify(lit_str("hello"), signature, length));
    CHECK(!verify(lit_str("other"), signature, length));
    CHECK(worker.poll(task, signature, sizeof(signature), length) == RsaSignStatus::Invalid);
    CHECK_EQ(length, 0u);
    worker.stop();
}

TEST(rsa_sign_worker, admission_cancel_and_key_permissions) {
    Fixture fixture;
    REQUIRE(fixture.ready);
    RsaSignWorker worker;
    REQUIRE(chmod(fixture.path, 0644) == 0);
    CHECK(!worker.start(fixture.path));
    REQUIRE(chmod(fixture.path, 0600) == 0);
    REQUIRE(worker.start(fixture.path));
    RsaSignTask tasks[RsaSignWorker::kCapacity];
    for (u32 i = 0; i < RsaSignWorker::kCapacity; ++i) {
        tasks[i] = worker.submit(lit_str("message"));
        REQUIRE(tasks[i].owner);
    }
    CHECK(!worker.submit(lit_str("overflow")).owner);
    CHECK(!worker.submit({}).owner);
    for (auto task : tasks) CHECK(worker.cancel(task));
    RsaSignTask next;
    for (int i = 0; i < 5000 && !next.owner; ++i) {
        next = worker.submit(lit_str("recovered"));
        const timespec pause{0, 1000000};
        if (!next.owner) nanosleep(&pause, nullptr);
    }
    REQUIRE(next.owner);
    u8 signature[RsaSignWorker::kMaxSignatureBytes];
    u32 length = 0;
    CHECK(await(worker, next, signature, length) == RsaSignStatus::Signed);
    CHECK(verify(lit_str("recovered"), signature, length));
    worker.stop();
    CHECK(!worker.cancel(tasks[0]));
    REQUIRE(worker.start(fixture.path));
    CHECK(!worker.cancel(tasks[0]));
    worker.stop();
}
int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
