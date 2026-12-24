// rut-NODE 侧的 musl-static 去风险:只链 vectorscan *runtime*(libhs_runtime.a,无编译器)
// + OpenSSL,验证两者能静态链进一个零 .so 的 musl 二进制,并且**真正跑通** rut-node 的
// 路径:反序列化 master 下发的 DB -> 分配 scratch -> hs_scan 出命中。
//
// DB 由 gen_db(master 侧,完整 libhs)预先编译+序列化,经 argv[1] 传入 —— 精确镜像
// rut-master(编译)/ rut-node(只反序列化+扫描)的拆分。每步 fail-hard:一次成功运行
// 才是真的成功,而不是 -O2 把检查优化掉后照样打印 "derisk ok"。
//
// 头走 Vectorscan 子模块及固定版 OpenSSL 的安装目录,不依赖系统包。
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <hs_common.h>   // hs_valid_platform / hs_deserialize_database / hs_free_database
#include <hs_runtime.h>  // hs_scan / hs_alloc_scratch / hs_free_scratch / hs_scratch_t
#include <openssl/bio.h>  // OpenSSL: mem BIO for the in-process handshake
#include <openssl/rand.h>  // OpenSSL: RAND_bytes (RNG path)
#include <openssl/sha.h>   // OpenSSL
#include <openssl/ssl.h>   // OpenSSL TLS
#include "safecpp/checked_arithmetic_c.h"

static int on_match(unsigned int id, unsigned long long from, unsigned long long to,
                    unsigned int flags, void* ctx) {
    (void)id;
    (void)from;
    (void)to;
    (void)flags;
    int* hits = (int*)ctx;
    int next = 0;
    if (SAFECPP_ADD_OVERFLOW(*hits, 1, &next)) return 1;
    *hits = next;
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: derisk <db.bin>  (master-serialized DB from gen_db)\n");
        return 2;
    }

    // --- OpenSSL: 哈希 + TLS 上下文 (确保链到 crypto + ssl) ---
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char*)"rut", 3, digest);
    // RNG is the most common musl-static TLS failure (entropy/getrandom). Exercise it.
    unsigned char rnd[32];
    if (RAND_bytes(rnd, sizeof(rnd)) != 1) {
        fprintf(stderr, "FAIL: RAND_bytes (OpenSSL RNG)\n");
        return 1;
    }
    SSL_CTX* ctx = SSL_CTX_new(TLS_method());
    if (!ctx) {
        fprintf(stderr, "FAIL: SSL_CTX_new (OpenSSL TLS)\n");
        return 1;
    }
    // Drive a real handshake start, not just ctx alloc: a client SSL over a mem BIO must
    // generate a ClientHello (crypto init + key share + record layer all run). With no server
    // the handshake parks at WANT_READ after writing the ClientHello — that's success here.
    SSL* ssl = SSL_new(ctx);
    if (!ssl) {
        fprintf(stderr, "FAIL: SSL_new\n");
        return 1;
    }
    BIO* rbio = BIO_new(BIO_s_mem());
    BIO* wbio = BIO_new(BIO_s_mem());
    if (!rbio || !wbio) {
        fprintf(stderr, "FAIL: BIO_new\n");
        return 1;
    }
    SSL_set_bio(ssl, rbio, wbio);  // takes ownership; freed by SSL_free
    SSL_set_connect_state(ssl);
    int hr = SSL_do_handshake(ssl);
    int se = SSL_get_error(ssl, hr);
    if (se != SSL_ERROR_WANT_READ) {  // expected: ClientHello sent, waiting for ServerHello
        fprintf(stderr, "FAIL: SSL_do_handshake err=%d (expected WANT_READ=%d)\n", se,
                SSL_ERROR_WANT_READ);
        return 1;
    }
    if (BIO_pending(wbio) <= 0) {  // the ClientHello bytes must have been produced
        fprintf(stderr, "FAIL: no ClientHello emitted (TLS record/crypto path)\n");
        return 1;
    }
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    // --- vectorscan runtime: 当前 CPU 必须被这份 (FAT_RUNTIME=OFF) runtime 支持 ---
    if (hs_valid_platform() != HS_SUCCESS) {
        fprintf(stderr, "FAIL: hs_valid_platform (runtime not usable on this CPU)\n");
        return 1;
    }

    // --- 读 master 下发的序列化 DB ---
    FILE* f = fopen(argv[1], "rb");
    if (!f) {
        fprintf(stderr, "FAIL: open %s\n", argv[1]);
        return 1;
    }
    size_t size = 0;
    if (fseek(f, 0, SEEK_END) != 0 || SAFECPP_ADD_OVERFLOW(ftell(f), 0, &size) ||
        size == 0 || fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "FAIL: invalid DB size for %s\n", argv[1]);
        fclose(f);
        return 1;
    }
    char* buf = (char*)malloc(size);
    if (!buf || fread(buf, 1, size, f) != size) {
        fprintf(stderr, "FAIL: read DB\n");
        return 1;
    }
    fclose(f);

    // --- rut-node 真实路径:反序列化 -> 分配 scratch -> 扫描 ---
    hs_database_t* db = NULL;
    if (hs_deserialize_database(buf, size, &db) != HS_SUCCESS) {
        fprintf(stderr, "FAIL: hs_deserialize_database\n");
        return 1;
    }
    hs_scratch_t* scratch = NULL;
    if (hs_alloc_scratch(db, &scratch) != HS_SUCCESS) {
        fprintf(stderr, "FAIL: hs_alloc_scratch\n");
        return 1;
    }
    int hits = 0;
    const char data[] = "xx foo yy";  // 含模式 "foo"
    if (hs_scan(db, data, sizeof(data) - 1u, 0, scratch, on_match, &hits) != HS_SUCCESS) {
        fprintf(stderr, "FAIL: hs_scan\n");
        return 1;
    }
    if (hits < 1) {
        fprintf(stderr, "FAIL: expected >=1 match for 'foo', got %d\n", hits);
        return 1;
    }

    hs_free_scratch(scratch);
    hs_free_database(db);
    free(buf);
    printf("derisk ok: valid_platform=HS_SUCCESS scan_hits=%d sha256[0]=%02x\n", hits, digest[0]);
    return 0;
}
