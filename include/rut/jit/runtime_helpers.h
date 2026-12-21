#pragma once

#include "rut/common/linear_type.h"
#include "rut/common/types.h"

namespace rut {
template <typename Backend>
struct Arena;
struct SlicePoolBackend;
struct ConnectionBase;
struct HttpCallFrameHeader;
using SliceArena = Arena<SlicePoolBackend>;
// Generated and native HTTP handler/helper calls carry request length as LLVM i32.
using JitIpv4Address = u32;        // RUT_32BIT: PROTOCOL IPv4 network-order address.
using JitCollectionSize = u32;     // RUT_32BIT: ABI generated collection size or offset argument.
using JitCollectionIndex = i32;    // RUT_32BIT: ABI generated signed collection index argument.
using JitCollectionCount = i32;    // RUT_32BIT: ABI generated collection count return.
using JitIntegerWidth = u32;       // RUT_32BIT: ABI generated integer-width i32 argument.
using JitJsonCount = i32;          // RUT_32BIT: ABI generated WebSocket JSON count comparison.
using JitJsonPathLength = u32;     // RUT_32BIT: ABI generated WebSocket JSON path i32 length.
using JitJsonOperandLength = u32;  // RUT_32BIT: ABI generated WebSocket JSON value i32 length.
using JitRequestLength = u32;      // RUT_32BIT: ABI generated HTTP handler request-length argument.
using JitHttpCallTimeoutMs = u32;  // RUT_32BIT: ABI generated HTTP-call timeout argument.
using JitDecompressMaxBytes = i32;  // RUT_32BIT: ABI generated decompress maxBytes i32 argument.
using JitRoutingSelector = i32;     // RUT_32BIT: ABI generated routing-selector i32 argument.
using JitJwtTtlSeconds = i32;       // RUT_32BIT: ABI generated JWT TTL i32 argument.
using JitHeaderCount = i32;         // RUT_32BIT: ABI generated header-count i32 return.
using JitHeaderNameLength = u32;    // RUT_32BIT: ABI generated header-name i32 argument.
using JitLookupNameLength = u32;    // RUT_32BIT: ABI generated lookup-name i32 argument.
using JitFnv32 = i32;               // RUT_32BIT: ABI generated FNV-32 hash return.
using JitStringLength = u32;  // RUT_32BIT: ABI generated helper i32 string-length output slot.
struct CacheLocalState;
struct CacheNotifyMessage;
enum class CacheNotifyApplyResult : u8;
inline constexpr u32 kMaxConstantTimeEqualBytes = 16 * 1024;
// Self-contained serialized regex bytes for native artifacts. The owning
// buffer can outlive the compiled database and releases itself on teardown.
class SerializedRegex {
public:
    SerializedRegex() = default;
    SerializedRegex(const SerializedRegex&) = delete;
    [[nodiscard]] SerializedRegex& operator=(const SerializedRegex&) = delete;
    ~SerializedRegex();

    [[nodiscard]] bool encode(void* database);
    [[nodiscard]] const char* data() const& noexcept RUT_LIFETIMEBOUND { return bytes_; }
    [[nodiscard]] const char* data() const&& = delete;
    [[nodiscard]] u64 size() const noexcept { return length_; }

private:
    void reset() noexcept;

    char* bytes_ = nullptr;
    u64 length_ = 0;
    bool mapped_ = false;
};

}  // namespace rut

// Runtime helper functions callable from JIT'd code.
// All use extern "C" linkage with rut_helper_ prefix to avoid
// C++ name mangling. The JIT engine registers these via a custom
// DefinitionGenerator so they're resolved on first use.
//
// These functions bridge the gap between JIT'd code (which operates
// on raw pointers and primitives) and the runtime's parsed request
// data. JIT'd code passes raw request bytes; helpers parse as needed.

extern "C" {
[[nodiscard]] rut::u8 rut_helper_checked_wide(rut::u8 op,
                                              const __int128* a,
                                              const __int128* b,
                                              __int128* out);
// Strict IPv4 text -> network-order IP; false initializes output to zero.
[[nodiscard]] rut::u8 rut_helper_ip_parse(const char* data,
                                          rut::i64 length,
                                          rut::JitIpv4Address* output);
// Strict IPv4 CIDR membership test (network-order IP against `a.b.c.d/prefix`).
[[nodiscard]] rut::u8 rut_helper_ip_in_cidr(rut::JitIpv4Address ip_net,
                                            const char* cidr,
                                            rut::i64 cidr_len);
// FNV-1a 32-bit and 64-bit hashes over arbitrary byte strings.
[[nodiscard]] rut::JitFnv32 rut_helper_fnv32(const char* data, rut::i64 length);
[[nodiscard]] rut::i64 rut_helper_fnv64(const char* data, rut::i64 length);
// Strict signed decimal parsing. Always initializes output, including on failure.
[[nodiscard]] rut::u8 rut_helper_parse_int(const char* data,
                                           rut::i64 length,
                                           rut::JitIntegerWidth bits,
                                           rut::i64* output);
// Raw byte search; returns an absolute byte offset, or -1 for missing/invalid input.
[[nodiscard]] rut::i32 rut_helper_bytes_find(const char* data,
                                             rut::i64 length,
                                             const char* delimiter,
                                             rut::i64 delimiter_length,
                                             rut::i32 start);
[[nodiscard]] void* rut_helper_http_call_frame(
    void* conn, void* ctx, rut::u64 size, const rut::u8* request, rut::i64 length);
[[nodiscard]] rut::u64 rut_helper_net_call(void* connection,
                                           rut::u32 operation,
                                           rut::u32 handle,
                                           const char* data,
                                           rut::i64 data_length,
                                           rut::i32 amount,
                                           rut::u32 timeout,
                                           rut::u8* has,
                                           rut::u32* scalar,
                                           const char** out,
                                           rut::i64* length);
rut::i32 rut_helper_net_error(void* connection);
[[nodiscard]] rut::u64 rut_helper_http_call(rut::ConnectionBase* conn,
                                            const char* policy,
                                            rut::i64 policy_len,
                                            const char* request,
                                            rut::i64 request_len,
                                            rut::JitHttpCallTimeoutMs timeout,
                                            rut::HttpCallFrameHeader* call_frame,
                                            rut::u8* has,
                                            const char** out,
                                            rut::i64* length);
[[nodiscard]] rut::u64 rut_helper_forward_buffered(rut::ConnectionBase* conn,
                                                   const char* policy,
                                                   rut::i64 policy_len,
                                                   const char* raw_request,
                                                   rut::i64 raw_request_len,
                                                   rut::JitHttpCallTimeoutMs timeout,
                                                   rut::HttpCallFrameHeader* call_frame,
                                                   rut::u8* has,
                                                   const char** out,
                                                   rut::i64* length);
[[nodiscard]] rut::u64 rut_helper_jwt_issue_rs256_async(rut::ConnectionBase*,
                                                        const char*,
                                                        rut::i64,
                                                        const char*,
                                                        rut::i64,
                                                        rut::JitHttpCallTimeoutMs,
                                                        rut::HttpCallFrameHeader*,
                                                        rut::u8*,
                                                        const char**,
                                                        rut::i64*);
[[nodiscard]] rut::u64 rut_helper_jwt_reissue_rs256_async(rut::ConnectionBase*,
                                                          const char*,
                                                          rut::i64,
                                                          const char*,
                                                          rut::i64,
                                                          rut::JitHttpCallTimeoutMs,
                                                          rut::HttpCallFrameHeader*,
                                                          rut::u8*,
                                                          const char**,
                                                          rut::i64*);
using JitHttpRaceScalar = rut::i32;  // RUT_32BIT: ABI HttpRaceResult i32 field.
[[nodiscard]] rut::u64 rut_helper_http_race_two(rut::ConnectionBase* conn,
                                                const char* policy0,
                                                rut::i64 policy0_len,
                                                const char* request0,
                                                rut::i64 request0_len,
                                                rut::JitHttpCallTimeoutMs timeout0,
                                                const char* policy1,
                                                rut::i64 policy1_len,
                                                const char* request1,
                                                rut::i64 request1_len,
                                                rut::JitHttpCallTimeoutMs timeout1,
                                                rut::HttpCallFrameHeader* call_frame,
                                                JitHttpRaceScalar* out_outcome,
                                                JitHttpRaceScalar* out_winner,
                                                rut::u8* has,
                                                const char** out,
                                                rut::i64* length);
[[nodiscard]] rut::u64 rut_helper_http_race_timer(rut::ConnectionBase* conn,
                                                  const char* policy,
                                                  rut::i64 policy_len,
                                                  const char* request,
                                                  rut::i64 request_len,
                                                  rut::JitHttpCallTimeoutMs timeout,
                                                  rut::i64 timer_arm,
                                                  rut::i64 timer_ms,
                                                  rut::HttpCallFrameHeader* call_frame,
                                                  JitHttpRaceScalar* out_outcome,
                                                  JitHttpRaceScalar* out_winner,
                                                  rut::u8* has,
                                                  const char** out,
                                                  rut::i64* length);
[[nodiscard]] rut::u64 rut_helper_http_fanout(rut::ConnectionBase* conn,
                                              rut::i64 count,
                                              const char* const* policies,
                                              const rut::i64* policy_lens,
                                              const char* const* requests,
                                              const rut::i64* request_lens,
                                              const rut::JitHttpCallTimeoutMs* timeouts,
                                              rut::HttpCallFrameHeader* call_frame,
                                              rut::u8* out_has,
                                              const char** out_ptrs,
                                              rut::i64* out_lens);
[[nodiscard]] rut::u8 rut_helper_http_fire(rut::ConnectionBase* conn,
                                           const char* policy,
                                           rut::i64 policy_len,
                                           const char* request,
                                           rut::i64 request_len,
                                           rut::JitHttpCallTimeoutMs timeout);
void rut_helper_http_decompress(rut::ConnectionBase* conn,
                                rut::SliceArena* arena,
                                const char* encoding,
                                rut::i64 encoding_len,
                                const char* data,
                                rut::i64 data_len,
                                rut::JitDecompressMaxBytes max_bytes,
                                rut::u8* has,
                                const char** out_ptr,
                                rut::i64* out_len);
void rut_helper_aes_gcm_encrypt(rut::ConnectionBase* conn,
                                rut::SliceArena* arena,
                                const char* key,
                                rut::i64 key_len,
                                const char* nonce,
                                rut::i64 nonce_len,
                                const char* plaintext,
                                rut::i64 plaintext_len,
                                const char* aad,
                                rut::i64 aad_len,
                                rut::u8* has,
                                const char** out_ptr,
                                rut::i64* out_len);
void rut_helper_aes_gcm_decrypt(rut::ConnectionBase* conn,
                                rut::SliceArena* arena,
                                const char* key,
                                rut::i64 key_len,
                                const char* nonce,
                                rut::i64 nonce_len,
                                const char* ciphertext,
                                rut::i64 ciphertext_len,
                                const char* aad,
                                rut::i64 aad_len,
                                rut::u8* has,
                                const char** out_ptr,
                                rut::i64* out_len);
[[nodiscard]] rut::u64 rut_helper_rsa_oaep_encrypt(rut::ConnectionBase* conn,
                                                   rut::SliceArena* arena,
                                                   const char* pem,
                                                   rut::i64 pem_len,
                                                   const char* data,
                                                   rut::i64 data_len,
                                                   rut::HttpCallFrameHeader* call_frame,
                                                   rut::u8* has,
                                                   const char** out_ptr,
                                                   rut::i64* out_len);
[[nodiscard]] rut::u64 rut_helper_rsa_oaep_decrypt(rut::ConnectionBase* conn,
                                                   rut::SliceArena* arena,
                                                   const char* pem,
                                                   rut::i64 pem_len,
                                                   const char* data,
                                                   rut::i64 data_len,
                                                   rut::HttpCallFrameHeader* call_frame,
                                                   rut::u8* has,
                                                   const char** out_ptr,
                                                   rut::i64* out_len);
[[nodiscard]] rut::u64 rut_helper_jwe_encrypt(rut::ConnectionBase* conn,
                                              rut::SliceArena* arena,
                                              const char* pem,
                                              rut::i64 pem_len,
                                              const char* data,
                                              rut::i64 data_len,
                                              rut::HttpCallFrameHeader* call_frame,
                                              rut::u8* has,
                                              const char** out_ptr,
                                              rut::i64* out_len);
[[nodiscard]] rut::u64 rut_helper_jwe_decrypt(rut::ConnectionBase* conn,
                                              rut::SliceArena* arena,
                                              const char* pem,
                                              rut::i64 pem_len,
                                              const char* data,
                                              rut::i64 data_len,
                                              rut::HttpCallFrameHeader* call_frame,
                                              rut::u8* has,
                                              const char** out_ptr,
                                              rut::i64* out_len);

// ── Request Access ─────────────────────────────────────────────────
[[nodiscard]] rut::u8 rut_helper_sha256_hex_valid(const char* value, rut::i64 len);

[[nodiscard]] rut::u32 rut_helper_crypto_digest_hex_i64(rut::u32 algorithm,
                                                        const rut::u8* data,
                                                        rut::i64 data_len,
                                                        const rut::u8* key,
                                                        rut::i64 key_len,
                                                        rut::u32 keyed,
                                                        rut::u8* output,
                                                        rut::i64 capacity,
                                                        rut::i64* output_len);

// Extract request path from raw HTTP request.
// Sets *out_ptr and *out_len to the path string (points into req_data).
void rut_helper_req_path(const rut::u8* req_data,
                         rut::JitRequestLength req_len,
                         const char** out_ptr,
                         rut::JitStringLength* out_len);

// Extract request path without query or fragment suffix from raw HTTP request.
// Sets *out_ptr and *out_len to a string view pointing into req_data.
void rut_helper_req_path_only(const rut::u8* req_data,
                              rut::JitRequestLength req_len,
                              const char** out_ptr,
                              rut::JitStringLength* out_len);

// Expose only the immutable, verified handshake identity owned by this
// downstream connection; absent for cleartext and ordinary server TLS.
rut::i32 rut_helper_req_connection_scalar(void* conn, rut::i32 selector);
void rut_helper_req_routing_string(void* conn,
                                   const rut::u8* data,
                                   rut::JitRequestLength length,
                                   rut::JitRoutingSelector selector,
                                   rut::u8* has,
                                   const char** out,
                                   rut::JitStringLength* out_length);
void rut_helper_req_tls_client_cert_sha256(void* conn,
                                           rut::u8* out_has,
                                           const char** out_ptr,
                                           rut::JitStringLength* out_len);
void rut_helper_req_tls_field(
    void* conn, rut::i64 field_id, rut::u8* out_has, const char** out_ptr, rut::i64* out_len);
void rut_helper_req_set_backend_index(void* conn, rut::i64 index);
[[nodiscard]] rut::u8 rut_helper_metric_op(
    void* conn, rut::u32 op, const char* name, rut::i64 name_len, rut::i64 value);
[[nodiscard]] rut::u8 rut_helper_log_emit(void* conn,
                                          const char* level,
                                          rut::i64 level_len,
                                          const char* msg,
                                          rut::i64 msg_len,
                                          const char* fields,
                                          rut::i64 fields_len);

// Extract the declared request body bytes, bounded by Content-Length.
// Returns an empty string if headers are incomplete, Content-Length is absent,
// or req_data does not contain the full declared body yet.
void rut_helper_req_body(const rut::u8* req_data,
                         rut::JitRequestLength req_len,
                         const char** out_ptr,
                         rut::JitStringLength* out_len);

// Extract the HTTP version token from the request line as "HTTP/1.0",
// "HTTP/1.1", or an empty string when parsing fails.
void rut_helper_req_http_version(const rut::u8* req_data,
                                 rut::JitRequestLength req_len,
                                 const char** out_ptr,
                                 rut::JitStringLength* out_len);

// Read parsed request flags. flag=0 returns keep-alive, flag=1 returns chunked,
// flag=2 returns whether Content-Length was present, flag=3 returns HTTP/1.0,
// flag=4 returns HTTP/1.1.
[[nodiscard]] rut::u8 rut_helper_req_flag(const rut::u8* req_data,
                                          rut::JitRequestLength req_len,
                                          rut::u8 flag);

// Extract HTTP method from raw request. Returns HttpMethod enum value.
[[nodiscard]] rut::u8 rut_helper_req_method(const rut::u8* req_data, rut::JitRequestLength req_len);

// Look up a request header by name (case-insensitive).
// Returns Optional(Str): *out_has_value = 1 if found, 0 if not.
// If found, *out_ptr / *out_len point into req_data.
void rut_helper_req_header(const rut::u8* req_data,
                           rut::JitRequestLength req_len,
                           const char* name,
                           rut::JitLookupNameLength name_len,
                           rut::u8* out_has_value,
                           const char** out_ptr,
                           rut::JitStringLength* out_len);

// Count original case-insensitive header occurrences, including empty/duplicate
// fields. Returns -1 if request parsing or field-name validation fails.
[[nodiscard]] rut::JitHeaderCount rut_helper_req_header_count(const rut::u8* req_data,
                                                              rut::JitRequestLength req_len,
                                                              const char* name,
                                                              rut::JitLookupNameLength name_len);

// Look up the Nth (0-based) case-insensitive header value in wire order.
// Returns Optional(Str): *out_has_value = 1 if found, 0 if out of range,
// negative index, invalid name, or parse failure.
void rut_helper_req_header_at(const rut::u8* req_data,
                              rut::JitRequestLength req_len,
                              const char* name,
                              rut::JitLookupNameLength name_len,
                              rut::i64 index,
                              rut::u8* out_has_value,
                              const char** out_ptr,
                              rut::JitStringLength* out_len);

// Collect original field values in wire order into the invocation arena.
// Returns null on invalid input, parse failure, or allocation/budget failure.
[[nodiscard]] void* rut_helper_req_header_all(void* conn,
                                              void* arena,
                                              const rut::u8* req_data,
                                              rut::JitRequestLength req_len,
                                              const char* name,
                                              rut::JitLookupNameLength name_len);

// Split bounded byte strings into at most 64 owned fields; null on failure.
[[nodiscard]] rut::u8 rut_helper_str_transform(void* conn,
                                               void* arena,
                                               rut::u32 mode,
                                               const char* text,
                                               rut::i64 length,
                                               const char* needle,
                                               rut::i64 needle_length,
                                               const char* replacement,
                                               rut::i64 replacement_length,
                                               const char** output,
                                               rut::i64* output_length);
[[nodiscard]] rut::u8 rut_helper_regex_replace(void* conn,
                                               void* arena,
                                               const char* text,
                                               rut::i64 length,
                                               void* db,
                                               const char* replacement,
                                               rut::i64 replacement_length,
                                               const char** output,
                                               rut::i64* output_length);

[[nodiscard]] void* rut_helper_str_split(void* conn,
                                         void* arena,
                                         const char* data,
                                         rut::i64 length,
                                         const char* separator,
                                         rut::i64 separator_length);

// Collect at most 64 raw query values; returned strings own request-arena copies.
[[nodiscard]] void* rut_helper_req_query_all(void* conn,
                                             void* arena,
                                             const rut::u8* req_data,
                                             rut::JitRequestLength req_len,
                                             const char* name,
                                             rut::JitLookupNameLength name_len);

// Low 32 bits: 1/0/-1/-2, or 0x80000000 while pending. High 32 bits:
// pending retry milliseconds. The worker owns credential copies across yields.
[[nodiscard]] rut::u64 rut_helper_password_verify_header(void* connection,
                                                         const rut::u8* data,
                                                         rut::u32 length,
                                                         const char* header,
                                                         rut::i64 header_length,
                                                         const char* record,
                                                         rut::i64 record_length,
                                                         rut::u32 timeout_ms);
[[nodiscard]] rut::u64 rut_helper_forward_auth_header(void* connection,
                                                      const rut::u8* data,
                                                      rut::u32 length,
                                                      const char* header,
                                                      rut::i64 header_length,
                                                      const char* record,
                                                      rut::i64 record_length,
                                                      rut::u32 timeout_ms);

// Absent unless exactly one field with this name exists (case-insensitive).
void rut_helper_req_unique_header(const rut::u8* req_data,
                                  rut::JitRequestLength req_len,
                                  const char* name,
                                  rut::JitLookupNameLength name_len,
                                  rut::u8* out_has_value,
                                  const char** out_ptr,
                                  rut::JitStringLength* out_len);

// Look up a cookie by name from the Cookie request header.
// Returns Optional(Str): *out_has_value = 1 if found, 0 if not.
// If found, *out_ptr / *out_len point into req_data.
void rut_helper_req_cookie(const rut::u8* req_data,
                           rut::JitRequestLength req_len,
                           const char* name,
                           rut::JitLookupNameLength name_len,
                           rut::u8* out_has_value,
                           const char** out_ptr,
                           rut::JitStringLength* out_len);

void rut_helper_req_unique_cookie(const rut::u8* req_data,
                                  rut::JitRequestLength req_len,
                                  const char* name,
                                  rut::JitLookupNameLength name_len,
                                  rut::u8* out_has_value,
                                  const char** out_ptr,
                                  rut::JitStringLength* out_len);

// Look up a query value by name from request target.
// Returns Optional(Str): *out_has_value = 1 if found, 0 if not.
// If found, *out_ptr / *out_len point into req_data.
void rut_helper_req_query(const rut::u8* req_data,
                          rut::JitRequestLength req_len,
                          const char* name,
                          rut::JitLookupNameLength name_len,
                          rut::u8* out_has_value,
                          const char** out_ptr,
                          rut::JitStringLength* out_len);

// Count exact query parameter occurrences for a valid query parameter name.
// Returns -1 if request parsing or parameter-name validation fails.
[[nodiscard]] rut::JitHeaderCount rut_helper_req_query_count(const rut::u8* req_data,
                                                             rut::JitRequestLength req_len,
                                                             const char* name,
                                                             rut::JitLookupNameLength name_len);

// Look up the Nth (0-based) query parameter value for a valid parameter name.
// Returns Optional(Str): *out_has_value = 1 if found, 0 if out of range,
// negative index, invalid name, or parse failure.
void rut_helper_req_query_at(const rut::u8* req_data,
                             rut::JitRequestLength req_len,
                             const char* name,
                             rut::JitLookupNameLength name_len,
                             rut::i64 index,
                             rut::u8* out_has_value,
                             const char** out_ptr,
                             rut::JitStringLength* out_len);

// Extract the raw query string from request target, excluding '?' and '#fragment'.
// Returns Optional(Str): *out_has_value = 1 if a query component exists.
// If found, *out_ptr / *out_len point into req_data.
void rut_helper_req_query_string(const rut::u8* req_data,
                                 rut::JitRequestLength req_len,
                                 rut::u8* out_has_value,
                                 const char** out_ptr,
                                 rut::JitStringLength* out_len);

// Look up a route parameter captured by SegmentTrie route matching.
// Returns an empty Str when the parameter is not present.
void rut_helper_req_param(void* ctx,
                          const char* name,
                          rut::JitLookupNameLength name_len,
                          const char** out_ptr,
                          rut::JitStringLength* out_len);

// Get remote address from Connection. Returns IPv4 in network order.
rut::u32 rut_helper_req_remote_addr(void* conn);

// Get parsed Content-Length from request bytes. Returns 0 when absent or malformed.
[[nodiscard]] rut::u64 rut_helper_req_content_length(const rut::u8* req_data,
                                                     rut::JitRequestLength req_len);

// Parse-once: force a fresh parse of (req_data, req_len) into the per-thread
// parse cache. The JIT emits exactly one call to this at handler entry so all
// req_* helpers in that invocation share a single parse instead of each
// re-parsing the request. Priming on every entry also prevents a reused
// request buffer from aliasing a previous request's cached parse.
void rut_helper_parse_prime(const rut::u8* req_data, rut::JitRequestLength req_len);

// Clear the primed parse cache at handler exit so a primed parse never
// outlives its invocation (see rut_helper_parse_prime). The JIT emits one
// call before each terminal return of a request-reading handler.
void rut_helper_parse_unprime();

// UUID v4 from the OS CSPRNG. Outputs nil on entropy, context, or capacity failure.
// Storage shares the existing request-owned JSON arena/budget; no view is retained.
void rut_helper_hash(void* conn,
                     void* arena,
                     rut::u32 operation,
                     const char* a,
                     rut::u32 a_len,
                     const char* b,
                     rut::u32 b_len,
                     rut::u8* has_value,
                     const char** out_ptr,
                     rut::u32* out_len);
// Arena-only adapter for hash results generated by the C crypto ABI.
rut::u8 rut_helper_hash_available(void* conn, void* arena);
void rut_helper_hash_publish(void* conn,
                             void* arena,
                             const char* text,
                             rut::i64 length,
                             rut::i64 computed,
                             rut::u8* has_value,
                             const char** out_ptr,
                             rut::i64* out_len);
void rut_helper_jwt_issue_hs256(void* conn,
                                void* arena,
                                const char* subject,
                                rut::i64 subject_len,
                                const char* issuer,
                                rut::i64 issuer_len,
                                const char* audience,
                                rut::i64 audience_len,
                                const char* key,
                                rut::i64 key_len,
                                rut::JitJwtTtlSeconds ttl_seconds,
                                rut::u8* has_value,
                                const char** out_ptr,
                                rut::i64* out_len);
void rut_helper_jwt_issue_hs256_with_id(void* conn,
                                        void* arena,
                                        const char* subject,
                                        rut::i64 subject_len,
                                        const char* issuer,
                                        rut::i64 issuer_len,
                                        const char* audience,
                                        rut::i64 audience_len,
                                        const char* token_id,
                                        rut::i64 token_id_len,
                                        const char* key,
                                        rut::i64 key_len,
                                        rut::JitJwtTtlSeconds ttl_seconds,
                                        rut::u8* has_value,
                                        const char** out_ptr,
                                        rut::i64* out_len);
void rut_helper_jwt_issue_hs256_with_id_and_scope(void* conn,
                                                  void* arena,
                                                  const char* subject,
                                                  rut::i64 subject_len,
                                                  const char* issuer,
                                                  rut::i64 issuer_len,
                                                  const char* audience,
                                                  rut::i64 audience_len,
                                                  const char* token_id,
                                                  rut::i64 token_id_len,
                                                  const char* scope,
                                                  rut::i64 scope_len,
                                                  const char* key,
                                                  rut::i64 key_len,
                                                  rut::JitJwtTtlSeconds ttl_seconds,
                                                  rut::u8* has_value,
                                                  const char** out_ptr,
                                                  rut::i64* out_len);
void rut_helper_uuid(
    void* conn, void* arena, rut::u8* has_value, const char** out_ptr, rut::i64* out_len);
void rut_helper_random_bytes(void* conn,
                             void* arena,
                             rut::i64 count,
                             rut::u8* has_value,
                             const char** out_ptr,
                             rut::i64* out_len);

// ── String Operations ──────────────────────────────────────────────

// Check if string s has prefix pfx. Returns 1 (true) or 0 (false).
[[nodiscard]] rut::u8 rut_helper_str_has_prefix(const char* s,
                                                rut::i64 s_len,
                                                const char* pfx,
                                                rut::i64 pfx_len);

// Bounded HTTP token subset matching; case_sensitive is a canonical boolean.
[[nodiscard]] rut::u8 rut_helper_http_token_list_allows(const char* allowed,
                                                        rut::i64 allowed_len,
                                                        const char* requested,
                                                        rut::i64 requested_len,
                                                        rut::u8 case_sensitive);
[[nodiscard]] rut::u8 rut_helper_http_origin_list_allows(const char* allowed,
                                                         rut::i64 allowed_len,
                                                         const char* origin,
                                                         rut::i64 origin_len,
                                                         rut::u8 credentials);
[[nodiscard]] rut::u8 rut_helper_bearer_matches(const char* authorization,
                                                rut::i64 authorization_len,
                                                const char* key,
                                                rut::i64 key_len);
[[nodiscard]] rut::u8 rut_helper_standard_webhook_valid(const char* id,
                                                        rut::i64 id_len,
                                                        const char* timestamp,
                                                        rut::i64 timestamp_len,
                                                        const char* signature,
                                                        rut::i64 signature_len,
                                                        const char* body,
                                                        rut::i64 body_len,
                                                        const char* raw_key,
                                                        rut::i64 raw_key_len);
[[nodiscard]] rut::u8 rut_helper_signed_request_valid(rut::u8 method,
                                                      const char* target,
                                                      rut::i64 target_len,
                                                      const char* authorization,
                                                      rut::i64 authorization_len,
                                                      const char* date,
                                                      rut::i64 date_len,
                                                      const char* digest,
                                                      rut::i64 digest_len,
                                                      const char* body,
                                                      rut::i64 body_len,
                                                      const char* key_id,
                                                      rut::i64 key_id_len,
                                                      const char* key,
                                                      rut::i64 key_len);
[[nodiscard]] rut::u8 rut_helper_jwt_claims_valid_with_lifetime(const char* claims,
                                                                rut::i64 claims_len,
                                                                const char* issuer,
                                                                rut::i64 issuer_len,
                                                                const char* audience,
                                                                rut::i64 audience_len,
                                                                rut::i64 max_age_seconds,
                                                                rut::i64 max_lifetime_seconds);

[[nodiscard]] rut::u8 rut_helper_hmac_sha256_matches(const char* message,
                                                     rut::i64 message_len,
                                                     const char* key,
                                                     rut::i64 key_len,
                                                     const char* signature,
                                                     rut::i64 signature_len,
                                                     const char* prefix,
                                                     rut::i64 prefix_len);
[[nodiscard]] rut::u8 rut_helper_basic_matches(const char* authorization,
                                               rut::i64 authorization_len,
                                               const char* credentials,
                                               rut::i64 credentials_len);

// Equal-length content comparison uses OpenSSL CRYPTO_memcmp. Lengths are public.
// Empty spans compare equal; invalid or oversized spans fail closed without reads.
[[nodiscard]] rut::u8 rut_helper_str_constant_time_equal(const char* a,
                                                         rut::i64 a_len,
                                                         const char* b,
                                                         rut::i64 b_len);

// Check if two strings are equal. Returns 1 (true) or 0 (false).
[[nodiscard]] rut::u8 rut_helper_str_eq(const char* a,
                                        rut::i64 a_len,
                                        const char* b,
                                        rut::i64 b_len);
// Byte substring search; empty needles match without accessing either buffer.
[[nodiscard]] rut::u8 rut_helper_str_contains(const char* text,
                                              rut::i64 text_len,
                                              const char* needle,
                                              rut::i64 needle_len);

// Begin a synchronous post-upgrade message evaluation. The previous message's
// temporary values have already been copied into owned send storage.
void rut_helper_ws_begin_message(void* conn);
[[nodiscard]] rut::u32 rut_helper_ws_forward(void* conn,
                                             const char* payload,
                                             rut::i64 len,
                                             rut::u8 opcode);
[[nodiscard]] rut::u32 rut_helper_ws_close(void* conn,
                                           rut::i64 code,
                                           const char* reason,
                                           rut::i64 len);
// Downstream connection metadata, borrowed only during the synchronous message callback.
rut::u32 rut_helper_ws_connection_scalar(void* conn, rut::u32 field);
void rut_helper_ws_close_reason(void* conn,
                                rut::u32 field,
                                const char** out_ptr,
                                rut::i64* out_len);
void rut_helper_ws_connection_subprotocol(void* conn, const char** out_ptr, rut::i64* out_len);

// Validate a bounded complete JSON payload without publishing a document or allocating.
rut::u8 rut_helper_ws_json_valid(const char* payload, rut::u64 len);
[[nodiscard]] rut::u8 rut_helper_ws_json_has_path(const char* payload,
                                                  rut::u64 len,
                                                  const char* path,
                                                  rut::JitJsonPathLength path_len);
[[nodiscard]] rut::u8 rut_helper_ws_json_string_at_path(const char* payload,
                                                        rut::u64 len,
                                                        const char* path,
                                                        rut::JitJsonPathLength path_len);
// 0=no match, 1=match, 2=decode/scan error; callers close on error before negation.
[[nodiscard]] rut::u8 rut_helper_ws_json_string_regex_at_path(const char* payload,
                                                              rut::u64 len,
                                                              const char* path,
                                                              rut::JitJsonPathLength path_len,
                                                              void* database);
[[nodiscard]] rut::u8 rut_helper_ws_json_string_equals_at_path(
    const char* payload,
    rut::u64 len,
    const char* path,
    rut::JitJsonPathLength path_len,
    const char* expected,
    rut::JitJsonOperandLength expected_len);
[[nodiscard]] rut::u8 rut_helper_ws_json_string_matches_at_path(
    const char* payload,
    rut::u64 len,
    const char* path,
    rut::JitJsonPathLength path_len,
    const char* expected,
    rut::JitJsonOperandLength expected_len,
    rut::u8 operation);
[[nodiscard]] rut::u8 rut_helper_ws_json_number_text_at_path(const char* payload,
                                                             rut::u64 len,
                                                             const char* path,
                                                             rut::JitJsonPathLength path_len);
[[nodiscard]] rut::u8 rut_helper_ws_json_number_text_matches_at_path(
    const char* payload,
    rut::u64 len,
    const char* path,
    rut::JitJsonPathLength path_len,
    const char* expected,
    rut::JitJsonOperandLength expected_len,
    rut::u8 operation);
[[nodiscard]] rut::u8 rut_helper_ws_json_stringify_at_path(const char* payload,
                                                           rut::u64 len,
                                                           const char* path,
                                                           rut::JitJsonPathLength path_len);
[[nodiscard]] rut::u8 rut_helper_ws_json_stringify_matches_at_path(
    const char* payload,
    rut::u64 len,
    const char* path,
    rut::JitJsonPathLength path_len,
    const char* expected,
    rut::JitJsonOperandLength expected_len,
    rut::u8 operation);
[[nodiscard]] rut::u8 rut_helper_ws_json_bool_at_path(const char* payload,
                                                      rut::u64 len,
                                                      const char* path,
                                                      rut::JitJsonPathLength path_len);
[[nodiscard]] rut::u8 rut_helper_ws_json_bool_equals_at_path(const char* payload,
                                                             rut::u64 len,
                                                             const char* path,
                                                             rut::JitJsonPathLength path_len,
                                                             rut::u8 expected);
[[nodiscard]] rut::u8 rut_helper_ws_json_int_at_path(const char* payload,
                                                     rut::u64 len,
                                                     const char* path,
                                                     rut::JitJsonPathLength path_len);
[[nodiscard]] rut::u8 rut_helper_ws_json_int_compare_at_path(const char* payload,
                                                             rut::u64 len,
                                                             const char* path,
                                                             rut::JitJsonPathLength path_len,
                                                             rut::i64 expected,
                                                             rut::u8 comparison);
[[nodiscard]] rut::u8 rut_helper_ws_json_kind_equals_at_path(
    const char* payload,
    rut::u64 len,
    const char* path,
    rut::JitJsonPathLength path_len,
    const char* expected,
    rut::JitJsonOperandLength expected_len);
[[nodiscard]] rut::u8 rut_helper_ws_json_count_at_path(const char* payload,
                                                       rut::u64 len,
                                                       const char* path,
                                                       rut::JitJsonPathLength path_len);
[[nodiscard]] rut::u8 rut_helper_ws_json_count_compare_at_path(const char* payload,
                                                               rut::u64 len,
                                                               const char* path,
                                                               rut::JitJsonPathLength path_len,
                                                               rut::JitJsonCount expected,
                                                               rut::u8 comparison);

// Lexicographic string comparison. Returns <0, 0, >0 like strcmp.
[[nodiscard]] rut::i32 rut_helper_str_cmp(const char* a,
                                          rut::i64 a_len,
                                          const char* b,
                                          rut::i64 b_len);

// Compile/free a regular-expression database for full-match scans.
[[nodiscard]] void* rut_helper_regex_compile(const char* pattern, rut::i64 pattern_len);
const char* rut_helper_regex_last_compile_error();
void rut_helper_regex_free(void* db);

// Startup artifact support. adopt takes ownership of an hs_database_t even
// on failure.
void* rut_helper_regex_adopt(void* database);
void* rut_helper_regex_deserialize(const char* bytes, rut::u64 length);

// Full regular-expression match using a precompiled database.
[[nodiscard]] rut::u8 rut_helper_str_regex_match(const char* s, rut::i64 s_len, void* db);

// Full-match tri-state result: 0 no match, 1 match, 2 scan/resource failure.
// Message callbacks must close on failure before applying Boolean operators.
[[nodiscard]] rut::u8 rut_helper_str_regex_result(const char* s, rut::i64 s_len, void* db);

// Returns 1 when the Vectorscan backend is available.
rut::u8 rut_helper_regex_backend_available();
[[nodiscard]] void* rut_helper_regex_capture_compile(const char* pattern, rut::i64 length);
[[nodiscard]] rut::u8 rut_helper_regex_capture(void* connection,
                                               const char* subject,
                                               rut::i64 length,
                                               void* database,
                                               rut::u32 group,
                                               const char** output,
                                               rut::i64* output_length);

// Byte-exact suffix predicate; empty needle matches any valid String.
[[nodiscard]] rut::u8 rut_helper_str_has_suffix(const char* text,
                                                rut::i64 size,
                                                const char* needle,
                                                rut::i64 needle_size);
// Bounded String concatenation into the existing invocation arena. Returns 0
// on invalid carriers or allocation failure, never a fabricated empty result.
[[nodiscard]] rut::u8 rut_helper_str_concat(void* conn,
                                            void* arena,
                                            const rut::RawStr* parts,
                                            rut::i64 count,
                                            const char** out_ptr,
                                            rut::i64* out_size);

// Borrow the span after trimming ASCII HT/LF/VT/FF/CR/SP from both ends.
void rut_helper_str_trim_ascii(const char* s,
                               rut::i64 size,
                               const char** out_ptr,
                               rut::i64* out_size);

// Trim prefix from string. If s starts with pfx, out = remainder.
// Otherwise out = s unchanged.
void rut_helper_str_trim_prefix(const char* s,
                                rut::i64 s_len,
                                const char* pfx,
                                rut::i64 pfx_len,
                                const char** out_ptr,
                                rut::i64* out_len);
// Trim one byte-exact suffix; returns a borrowed view into s.
void rut_helper_str_trim_suffix(const char* s,
                                rut::i64 s_len,
                                const char* suffix,
                                rut::i64 suffix_len,
                                const char** out_ptr,
                                rut::i64* out_len);

// forward(set_path:) request mutation — records a request-path override on the
// connection (a JIT handler calls this before returning forward). `conn` is the
// opaque Connection*; `path` must point at stable memory (a JIT string
// constant), since the proxy reads it later when rewriting the request line.
void rut_helper_req_set_path(void* conn, const char* path, rut::i64 len);
void rut_helper_req_set_owned_path(void* conn, const char* path, rut::i64 len);

// forward(set_body:) request mutation — replaces a fully buffered,
// Content-Length framed request body in place. Unsupported framing or size is
// recorded as a forwarding poison rather than silently keeping the original.
void rut_helper_req_set_body(void* conn, const char* body, rut::i64 len);
void rut_helper_req_set_owned_body(void* conn, const char* body, rut::i64 len);

// Foundation-only target-transform effect. Records one bounded 1-based ID;
// malformed or duplicate effects are retained as a fail-closed sentinel.
rut::u32 rut_helper_req_set_load_balance(void* conn, rut::u32 encoded);
void rut_helper_req_set_hash(void* conn,
                             const char* key,
                             rut::i64 len,
                             const char* seed,
                             rut::i64 seed_len,
                             rut::u32 ip,
                             rut::u32 type,
                             const rut::u8* req_data,
                             rut::u32 req_len);
void rut_helper_req_set_target_transform(void* conn, rut::u32 transform_id);

// Record a forward(set_header:) override. `name`/`val` must point at stable
// memory (JIT string constants); the proxy injects/replaces the header line in
// the outbound request later. Bounded per connection.
void rut_helper_req_set_header(
    void* conn, const char* name, rut::JitHeaderNameLength nlen, const char* val, rut::i64 vlen);
// Copies name/value into the request arena before recording replace semantics.
// Invalid input, exhausted storage or overflow poisons forwarding (fail closed).
void rut_helper_req_set_owned_header(void* conn,
                                     void* arena,
                                     const char* name,
                                     rut::JitHeaderNameLength nlen,
                                     const char* val,
                                     rut::i64 vlen);
void rut_helper_req_add_owned_header(void* conn,
                                     void* arena,
                                     const char* name,
                                     rut::JitHeaderNameLength nlen,
                                     const char* val,
                                     rut::i64 vlen);
void rut_helper_req_add_header(
    void* conn, const char* name, rut::JitHeaderNameLength nlen, const char* val, rut::i64 vlen);
void rut_helper_req_remove_header(void* conn, const char* name, rut::JitHeaderNameLength nlen);
void rut_helper_resp_set_header(
    void* conn, const char* name, rut::JitHeaderNameLength nlen, const char* val, rut::i64 vlen);
// A nil optional removes the field without reading its payload.
void rut_helper_resp_set_optional_header(void* conn,
                                         const char* name,
                                         rut::JitHeaderNameLength nlen,
                                         const char* val,
                                         rut::i64 vlen,
                                         rut::u8 present);
void rut_helper_resp_add_header(
    void* conn, const char* name, rut::JitHeaderNameLength nlen, const char* val, rut::i64 vlen);
void rut_helper_resp_remove_header(void* conn, const char* name, rut::JitHeaderNameLength nlen);
void rut_helper_resp_commit_headers(void* conn);
void rut_helper_resp_header(void* conn,
                            const char* name,
                            rut::JitHeaderNameLength nlen,
                            rut::u8 fallback_has,
                            const char* fallback_ptr,
                            rut::i64 fallback_len,
                            rut::u8* out_has,
                            const char** out_ptr,
                            rut::i64* out_len);

// ── Cache state (DESIGN.md §3.3.6) ──
// Per-shard lossy slot tables; `instance` indexes the process CacheRegistry
// published by the loader. get: *out_has = 1 and *out_val on hit, *out_has =
// 0 on miss (never-seen and evicted are indistinguishable by design). set
// may evict a colliding neighbor. Out-of-range instances: get misses, set is
// a no-op (defensive; analyze bounds the index at compile time).
void rut_helper_cache_get(rut::u32 instance, rut::u32 key_ip, rut::u8* out_has, rut::i64* out_val);
[[nodiscard]] rut::i64 rut_helper_timer_schedule(const char* name, rut::i64 length, rut::i64 delay);
rut::i64 rut_helper_timer_change(rut::i64 handle, rut::i64 delay, rut::u32 cancel);
[[nodiscard]] rut::i64 rut_helper_timer_cancel(const char* name, rut::i64 length);
void rut_helper_cache_set(rut::u32 instance, rut::u32 key_ip, rut::i64 val);
// Compiled handlers bind the declaration identity as well as its original slot.
// A reload may move/remove that name; lookup uses one consistent registry snapshot.
void rut_helper_cache_get_bound(
    rut::u32 instance, rut::u64 identity, rut::u32 key_ip, rut::u8* out_has, rut::i64* out_val);
void rut_helper_cache_set_bound(rut::u32 instance,
                                rut::u64 identity,
                                rut::u32 key_ip,
                                rut::i64 val);
rut::u8 rut_helper_notify_cache_set_to_shard(rut::u64 identity,
                                             rut::u32 key,
                                             rut::i64 value,
                                             rut::i64 target_shard);
rut::CacheNotifyApplyResult rut_helper_apply_cache_notification(
    const rut::CacheNotifyMessage& message);
// Harness hook for multiplexing logical shards on one thread. Production shard
// threads leave the default shard selected. Returns the previously selected shard.
rut::u32 rut_helper_cache_select_local_shard(rut::u32 shard_id);
// Harness hook for selecting an independently owned Cache context. A null
// context selects the production thread-local state. The returned pointer is
// the previously selected context (null means production state).
rut::CacheLocalState* rut_helper_cache_select_local_state(rut::CacheLocalState* state);
rut::CacheLocalState* rut_helper_cache_create_local_state();
void rut_helper_cache_destroy_local_state(rut::CacheLocalState* state);
void rut_helper_cache_reset_state(rut::CacheLocalState* state);
// Harness/shard-lifecycle hook: destroy every logical-shard Cache table owned by
// the current thread. It never mutates the process registry or another thread's state.
void rut_helper_cache_reset_local_state();
// ── Time ──
// Monotonic microseconds (fresh clock_gettime with a thread-local clamp).
// Backs the `time.nowMicros()` builtin.
rut::i64 rut_helper_time_now_micros();

// Wall-clock Unix seconds (`CLOCK_REALTIME`), backing `time.nowUnix() -> i64?`.
// Returns 1 on success and sets *out_sec (> 0); returns 0 and sets *out_sec = 0 on failure.
[[nodiscard]] rut::u8 rut_helper_time_now_unix(rut::i64* out_sec);

// Deterministic wall-clock test hook for `time.nowUnix()`. Passing nullptr restores CLOCK_REALTIME.
[[nodiscard]] const rut::i64* rut_helper_time_set_virtual_unix_sec(const rut::i64* now_sec);

// Install a deterministic clock for the current thread. The pointed-to value
// may advance between handler resumes. Returns the previous source for scoped
// restoration; nullptr selects the production monotonic clock.
const rut::u64* rut_helper_time_set_virtual_clock(const rut::u64* now_us);

// Reset the per-invocation time latch. Normally a side effect of
// parse_prime/unprime; the JIT emits this at the prologue of handlers that
// sample time.nowMicros() without reading the request, so their clock does
// not freeze at the thread's first sampled value.
void rut_helper_time_unlatch();

}  // extern "C"

// Bounded JSON operation ABI. Json uses an opaque validated text view internally;
// the language type is distinct from str. Output bytes are copied into the
// request SliceArena, never borrowed from shared workspace. Failure clears all
// outputs, including allocation/capacity/type failures.
extern "C" void rut_helper_json(void* conn,
                                rut::SliceArena* arena,
                                rut::u32 op,
                                const char* a,
                                rut::i64 a_len,
                                const char* b,
                                rut::i64 b_len,
                                const char* c,
                                rut::i64 c_len,
                                rut::i64 number,
                                rut::u8* has_value,
                                const char** out_ptr,
                                rut::i64* out_len,
                                rut::i64* out_number);
extern "C" void rut_helper_resp_body(
    void* conn, const char* ptr, rut::i64 len, const rut::u8* request, rut::i64 request_len);

extern "C" [[nodiscard]] void* rut_helper_collect_new(void* conn,
                                                      void* arena,
                                                      rut::JitCollectionSize width,
                                                      rut::JitCollectionSize capacity,
                                                      const rut::JitCollectionSize* offsets,
                                                      rut::JitCollectionSize strings);
extern "C" [[nodiscard]] rut::u8 rut_helper_collect_push(void* collection,
                                                         const void* value,
                                                         rut::JitCollectionSize width);
extern "C" [[nodiscard]] rut::JitCollectionCount rut_helper_collect_count(const void* collection);
extern "C" [[nodiscard]] const void* rut_helper_collect_get(const void* collection,
                                                            rut::JitCollectionIndex index,
                                                            rut::JitCollectionSize width);

extern "C" [[nodiscard]] const char* rut_helper_bytes_concat(void* conn,
                                                             void* arena,
                                                             const char* left,
                                                             rut::i64 left_len,
                                                             const char* right,
                                                             rut::i64 right_len,
                                                             rut::i32 limit);

extern "C" [[nodiscard]] rut::u8 rut_helper_format_int(
    void* conn, void* arena, rut::i64 value, const char** out_ptr, rut::i64* out_size);
extern "C" [[nodiscard]] rut::u8 rut_helper_format_wide_int(
    void* conn, void* arena, __int128 value, const char** out_ptr, rut::i64* out_size);
