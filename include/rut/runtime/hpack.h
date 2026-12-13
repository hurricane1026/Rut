#pragma once

#include "rut/common/types.h"

// HPACK (RFC 7541) primitives: prefix integers (§5.1), Huffman coding
// (§5.2 / App. B), and string literals (§5.2). Higher layers (static/dynamic
// table, header-list decode/encode) build on these. All functions are pure and
// allocation-free; callers provide output buffers.
namespace rut::hpack {

// --- Prefix integer (§5.1) ---

// Decode a prefix-encoded integer from in[0..len). prefix_bits in [1,8] is the
// number of bits the integer occupies in the first octet. Stores the value in
// *out and returns the number of octets consumed. Returns 0 on error
// (invalid prefix width, truncated input, or a value exceeding 32 bits).
[[nodiscard]] i64 decode_u32_integer(const u8* in, i64 len, u8 prefix_bits, i64* out);

// Encode `value` with prefix_bits into out (needs up to 6 octets). prefix_top
// supplies the high (8 - prefix_bits) flag bits OR'd into the first octet; its
// low prefix_bits MUST be zero. Returns octets written, or 0 if the prefix
// is outside [1, 8] or value is outside [0, UINT32_MAX].
[[nodiscard]] i64 encode_integer(u8* out, i64 value, u8 prefix_bits, u8 prefix_top);

// --- Huffman (§5.2 / App. B) ---

// Return the padded octet count, or -1 outside [0, INT64_MAX - 7].
[[nodiscard]] constexpr i64 huffman_encoded_bytes_from_bits(i64 bits) {
    range_int<0, INT64_MAX - 6> count;
    if (!count.try_set(bits)) return -1;
    return (count + range_constant<7>()).divided_by<8>().value();
}

// Reject negative lengths and lengths whose worst-case 30-bit codes cannot
// be accumulated safely; return -1 for invalid input.
[[nodiscard]] i64 huffman_encoded_len(const u8* src, i64 len);

// Huffman-encode src[0..len) into out (must hold huffman_encoded_len(src,len)).
// Pads the final octet with the EOS prefix (1-bits). Returns octets written,
// or -1 for an invalid input length or a null nonempty span.
[[nodiscard]] i64 huffman_encode(u8* out, const u8* src, i64 len);

// Huffman-decode src[0..len) into out[0..cap). Returns the decoded length, or
// -1 on error: capacity overflow, an EOS symbol in the stream, padding longer
// than 7 bits, padding that is not the EOS code prefix (§5.2), or an invalid
// signed length or null nonempty span.
[[nodiscard]] i64 huffman_decode(u8* out, i64 cap, const u8* src, i64 len);

// --- String literal (§5.2) ---

// Decode a length-prefixed string from in[0..len): a 1-bit Huffman flag, a
// 7-bit-prefix length, then the data. Writes the literal (Huffman-decoded if
// flagged) into out[0..cap), sets *out_len, and returns octets consumed from
// `in`. Returns 0 on error (truncated, capacity overflow, bad Huffman).
[[nodiscard]] i64 decode_string(const u8* in, i64 len, u8* out, i64 cap, i64* out_len);

// Encode src[0..len) as a string literal into out, choosing Huffman iff it is
// strictly shorter. out must hold worst case (len + 1 + integer prefix).
// Returns octets written, or 0 if len is outside the supported 32-bit prefix range.
[[nodiscard]] i64 encode_string(u8* out, const u8* src, i64 len);

// --- Header field representations (§6) ---

// A decoded header field. name/value are non-owning views: into static storage
// for static-table references, otherwise into the caller's decode output buffer.
struct Header {
    Str name;
    Str value;
};

// Decoder dynamic table (§2.3): a FIFO of recently-seen (name,value) pairs,
// addressable after the 61 static entries. Bounded by the negotiated
// SETTINGS_HEADER_TABLE_SIZE; entry cost is name+value+32 octets (§4.1). Bytes
// are kept packed in insertion order; eviction drops the oldest. Owned per
// connection by the decoder side.
struct DynamicTable {
    static constexpr u32 kHardCap = 4096;      // max table size we ever allow
    static constexpr u32 kByteCap = kHardCap;  // packed name+value storage
    static constexpr u32 kMaxEntries = 128;    // kHardCap / min-entry-size(32)

    u8 buf[kByteCap];
    struct Entry {
        u32 off;   // start of name in buf
        u16 nlen;  // name length
        u16 vlen;  // value length
    };
    Entry ents[kMaxEntries];  // ents[0] = oldest, ents[nent-1] = newest
    u32 nent;
    u32 byte_used;   // packed bytes in buf
    u32 table_size;  // sum of entry costs (name+value+32)
    u32 max_size;    // current limit (<= hard_max)
    u32 hard_max;    // negotiated SETTINGS_HEADER_TABLE_SIZE (<= kHardCap)

    // settings_max = the peer's SETTINGS_HEADER_TABLE_SIZE.
    void init(i64 settings_max);
};

// Decode a complete header block from in[0..len) using/updating `dyn`. Decoded
// names/values are written into out_buf[0..out_cap) (static-table refs are not
// copied — they point at constant storage). Fills headers[0..max_headers] and
// sets *count. Returns true on success, false on any decoding error (bad index,
// truncation, capacity/entry overflow, invalid size update).
[[nodiscard]] bool decode_header_block(DynamicTable& dyn,
                                       const u8* in,
                                       i64 len,
                                       u8* out_buf,
                                       i64 out_cap,
                                       Header* headers,
                                       i64 max_headers,
                                       i64* count);

// Encode one header field into out without indexing (§6.2.2): an exact
// (name,value) static match becomes an indexed field; a name-only static match
// becomes a literal with the static name index; otherwise both are literals.
// Never mutates a dynamic table (we don't index on the encode side). Literal
// strings are Huffman-coded when shorter. Returns octets written. out must hold
// the worst case (~ name.len + value.len + a few prefix octets).
[[nodiscard]] i64 encode_header(u8* out, Str name, Str value);

// Stateful HPACK encoder. Unlike encode_header (which never indexes), this
// indexes into a dynamic table: an exact (name,value) match emits a 1-byte
// index, and every other field is emitted with incremental indexing (§6.2.1)
// and added to the table — so repeated headers compress to an index in steady
// state (matching what nghttp2's deflater does). A standard HPACK decoder (incl.
// rut's decode_header_block) applies the same instructions and stays in sync.
//
// Usage: init(max_size) once per connection, then encode() per header field.
struct Encoder {
    DynamicTable dyn;
    // Armed when the peer's SETTINGS_HEADER_TABLE_SIZE changes: the next header
    // block must begin with a §6.3 dynamic table size update (RFC 7541 §4.2).
    // pending_size_update is the FINAL size to signal; pending_min_size is the
    // smallest size reached since the last emit (could be < final if the peer
    // shrank then grew between blocks — §4.2 requires signalling the minimum
    // first so the decoder evicts in lockstep). -1 = nothing pending.
    i32 pending_size_update;
    i32 pending_min_size;

    void init(i64 max_size) {
        dyn.init(max_size);
        pending_size_update = -1;
        pending_min_size = -1;
    }

    // React to the peer's advertised SETTINGS_HEADER_TABLE_SIZE. Adjusts the
    // dynamic table limit (evicting entries that no longer fit) and arms a size
    // update for the next header block. See hpack.cc for the policy.
    // Returns false if the existing dynamic-table metadata is inconsistent.
    [[nodiscard]] bool set_table_size(i64 settings_max);

    // If a size update is armed, write the §6.3 instruction into out and disarm.
    // Returns octets written (0 if none pending). MUST be called at the very
    // start of each header block, before any field is encoded.
    [[nodiscard]] i64 emit_pending_size_update(u8* out);

    // Encode one header field into out, possibly emitting an index and growing
    // the dynamic table. Returns octets written, or -1 for invalid table metadata.
    // name/value must not alias
    // dyn.buf (callers pass their own header storage, so this always holds).
    [[nodiscard]] i64 encode(u8* out, Str name, Str value);
};

}  // namespace rut::hpack
