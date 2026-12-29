#include "rut/compiler/rir_printer.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/route_method.h"
#include "safecpp/checked_index_range.h"

#include <errno.h>
#include <unistd.h>

namespace rut {
namespace rir {

namespace {

[[nodiscard]] constexpr u64 unsigned_bits(i64 value) {
    if (value >= 0) return range_int{value}.max(range_constant<0>()).to_u64();
    const auto offset = range_int{value}.min(range_constant<-1>()) - range_constant<INT64_MIN>();
    return (u64{1} << 63u) | offset.to_u64();
}

[[nodiscard]] constexpr unsigned low32_bits(i64 value) {
    return bounded_remainder<(u64{1} << 32u)>(unsigned_bits(value)).to<unsigned>();
}

}  // namespace

// ── PrintBuf implementation ─────────────────────────────────────────

void PrintBuf::flush() {
    // When fd < 0 (in-memory mode), don't discard buffered data.
    if (fd < 0) return;
    if (len == 0) return;
    const auto total = range_int{len};
    range_int<0, 0x100000000LL> written{};
    while (written.value() < total.value()) {
        range_int<0, 0x100000000LL> remaining{};
        if (!remaining.try_set((total - written).value())) {
            overflow = true;
            len = 0;
            return;
        }
        auto n = ::write(fd, data + written.index(), remaining.to_u64());
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            // Hard error (EPIPE, EBADF, etc.) — mark overflow, drop buffer
            // to avoid unbounded retry loops.
            overflow = true;
            len = 0;
            return;
        }
        range_int<0, 0x100000000LL> advanced{};
        if (!advanced.try_set(n) || !written.try_set((written + advanced).value())) {
            overflow = true;
            len = 0;
            return;
        }
    }
    len = 0;
}

void PrintBuf::put(char c) {
    if (len >= cap) {
        if (fd < 0) {
            overflow = true;
            return;
        }
        flush();
        if (len >= cap) {
            overflow = true;
            return;
        }
    }
    range_int<0, UINT32_MAX> index;
    if (!index.try_set(len)) {
        overflow = true;
        return;
    }
    len = (index + range_constant<1>()).to<decltype(len)>();
    data[index.index()] = c;
}

void PrintBuf::put_str(const char* s, i64 n) {
    if (n <= 0) return;
    using Length = range_int<0, kI64ExclusiveEnd>;
    Length total;
    if (!total.try_set(n)) {
        overflow = true;
        return;
    }
    Length remaining = total;
    while (remaining > 0) {
        range_int<1, kI64ExclusiveEnd> body;
        if (!body.try_set(remaining.value())) {
            overflow = true;
            return;
        }
        const auto next = body - range_constant<1>();
        Length next_remaining;
        if (!next_remaining.try_set(next.value())) {
            overflow = true;
            return;
        }
        const auto offset_wide = total - remaining;
        range_int<0, INT64_MAX> offset;
        if (!offset.try_set(offset_wide.value())) {
            overflow = true;
            return;
        }
        put(s[offset.index()]);
        remaining = next_remaining;
    }
}

void PrintBuf::put_cstr(const char* s) {
    while (*s) put(*s++);
}

void PrintBuf::put_u32(u32 val) {
    char tmp[kFormatIntegerBufferSize];
    put_str(format_unsigned_integer(val, tmp));
}

void PrintBuf::put_i32(i32 val) {
    put_i64(range_int{val}.to<i64>());
}

void PrintBuf::put_i64(i64 val) {
    char tmp[kFormatIntegerBufferSize];
    put_str(format_integer(val, tmp));
}

void PrintBuf::indent(u32 level) {
    using Count = range_int<0, 0x100000000LL>;
    Count count;
    if (!count.try_set(range_int{level}.scaled_by<2>().value())) {
        overflow = true;
        return;
    }
    if (fd < 0) {
        const auto available = (range_int{cap} - range_int{len}).max(range_constant<0>());
        if (count > available.value()) {
            count = available;
            overflow = true;
        }
    }
    while (count.try_decrement()) put(' ');
}

// ── Opcode names ────────────────────────────────────────────────────

void print_opcode(PrintBuf& buf, Opcode op) {
    switch (op) {
        case Opcode::ConstStr:
            buf.put_cstr("const.str");
            break;
        case Opcode::ConstI32:
            buf.put_cstr("const.i32");
            break;
        case Opcode::ConstI64:
            buf.put_cstr("const.i64");
            break;
        case Opcode::ConstInteger:
            buf.put_cstr("const.integer");
            break;
        case Opcode::IntegerCast:
            buf.put_cstr("integer.cast");
            break;
        case Opcode::TryIntegerCast:
            buf.put_cstr("integer.try_cast");
            break;
        case Opcode::ConstBool:
            buf.put_cstr("const.bool");
            break;
        case Opcode::ConstDuration:
            buf.put_cstr("const.duration");
            break;
        case Opcode::ConstByteSize:
            buf.put_cstr("const.bytesize");
            break;
        case Opcode::ConstMethod:
            buf.put_cstr("const.method");
            break;
        case Opcode::ConstStatus:
            buf.put_cstr("const.status");
            break;
        case Opcode::ReqHeaderAll:
            buf.put_cstr("req.header_all");
            break;
        case Opcode::ReqQueryAll:
            buf.put_cstr("req.query_all");
            break;
        case Opcode::ReqHeaderCount:
            buf.put_cstr("req.header_count");
            break;
        case Opcode::ReqHeaderAt:
            buf.put_cstr("req.header_at");
            break;
        case Opcode::ReqQueryCount:
            buf.put_cstr("req.query_count");
            break;
        case Opcode::ReqQueryAt:
            buf.put_cstr("req.query_at");
            break;
        case Opcode::ReqUniqueHeader:
            buf.put_cstr("req.unique_header");
            break;
        case Opcode::ReqHeader:
            buf.put_cstr("req.header");
            break;
        case Opcode::ReqParam:
            buf.put_cstr("req.param");
            break;
        case Opcode::ReqQuery:
            buf.put_cstr("req.query");
            break;
        case Opcode::ReqQueryString:
            buf.put_cstr("req.queryString");
            break;
        case Opcode::ReqRoutingString:
            buf.put_cstr("req.routingString");
            break;
        case Opcode::ReqConnectionScalar:
            buf.put_cstr("req.connectionScalar");
            break;
        case Opcode::ReqTlsClientCertSha256:
            buf.put_cstr("req.tlsClientCertSha256");
            break;
        case Opcode::ReqMethod:
            buf.put_cstr("req.method");
            break;
        case Opcode::ReqPath:
            buf.put_cstr("req.path");
            break;
        case Opcode::ReqPathOnly:
            buf.put_cstr("req.pathOnly");
            break;
        case Opcode::WsForward:
            buf.put_cstr("ws.forward");
            break;
        case Opcode::WsClose:
            buf.put_cstr("ws.close");
            break;
        case Opcode::WsMessageField:
            buf.put_cstr("ws.message.field");
            break;
        case Opcode::ReqBody:
            buf.put_cstr("req.body");
            break;
        case Opcode::ReqKeepAlive:
            buf.put_cstr("req.keepAlive");
            break;
        case Opcode::ReqChunked:
            buf.put_cstr("req.chunked");
            break;
        case Opcode::ReqHasContentLength:
            buf.put_cstr("req.hasContentLength");
            break;
        case Opcode::ReqHttp10:
            buf.put_cstr("req.http10");
            break;
        case Opcode::ReqHttp11:
            buf.put_cstr("req.http11");
            break;
        case Opcode::ReqHttpVersion:
            buf.put_cstr("req.httpVersion");
            break;
        case Opcode::ResumeEventKind:
            buf.put_cstr("resume.event_kind");
            break;
        case Opcode::ResumeEventResult:
            buf.put_cstr("resume.event_result");
            break;
        case Opcode::CtxSlotCount:
            buf.put_cstr("ctx.slot.count");
            break;
        case Opcode::CtxLoadSlotScalar:
            buf.put_cstr("ctx.slot.scalar.load");
            break;
        case Opcode::CtxStoreSlotScalar:
            buf.put_cstr("ctx.slot.scalar.store");
            break;
        case Opcode::CtxLoadSlotI32:
            buf.put_cstr("ctx.load_slot_i32");
            break;
        case Opcode::ReqRemoteAddr:
            buf.put_cstr("req.remote_addr");
            break;
        case Opcode::ReqContentLength:
            buf.put_cstr("req.content_length");
            break;
        case Opcode::ReqUniqueCookie:
            buf.put_cstr("req.uniqueCookie");
            break;
        case Opcode::ReqCookie:
            buf.put_cstr("req.cookie");
            break;
        case Opcode::ReqSetHeader:
            buf.put_cstr("req.set_header");
            break;
        case Opcode::ReqSetOwnedHeader:
            buf.put_cstr("req.set_owned_header");
            break;
        case Opcode::ReqAddOwnedHeader:
            buf.put_cstr("req.add_owned_header");
            break;
        case Opcode::ReqAddHeader:
            buf.put_cstr("req.add_header");
            break;
        case Opcode::ReqRemoveHeader:
            buf.put_cstr("req.remove_header");
            break;
        case Opcode::RespHeader:
            buf.put_cstr("resp.header");
            break;
        case Opcode::RespSetHeader:
            buf.put_cstr("resp.set_header");
            break;
        case Opcode::RespAddHeader:
            buf.put_cstr("resp.add_header");
            break;
        case Opcode::RespRemoveHeader:
            buf.put_cstr("resp.remove_header");
            break;
        case Opcode::RespCommitHeaders:
            buf.put_cstr("resp.commit_headers");
            break;
        case Opcode::ReqSetHash:
            buf.put_cstr("req.set_hash");
            break;
        case Opcode::ReqSetPath:
            buf.put_cstr("req.set_path");
            break;
        case Opcode::ReqSetBody:
            buf.put_cstr("req.set_body");
            break;
        case Opcode::ReqSetTargetTransform:
            buf.put_cstr("req.set_target_transform");
            break;
        case Opcode::CtxStoreSlotI32:
            buf.put_cstr("ctx.store_slot_i32");
            break;
        case Opcode::BearerMatches:
            buf.put_cstr("auth.bearer_matches");
            break;
        case Opcode::HttpOriginListAllows:
            buf.put_cstr("http.origin_list_allows");
            break;
        case Opcode::HttpTokenListAllows:
            buf.put_cstr("http.token_list_allows");
            break;
        case Opcode::StandardWebhookValid:
            buf.put_cstr("auth.standard_webhook_valid");
            break;
        case Opcode::SignedRequestValid:
            buf.put_cstr("auth.signed_request_valid");
            break;
        case Opcode::JwtClaimsValidWithLifetime:
            buf.put_cstr("auth.jwt_claims_valid_with_lifetime");
            break;
        case Opcode::HmacSha256Matches:
            buf.put_cstr("hash.hmac_sha256_matches");
            break;
        case Opcode::BasicMatches:
            buf.put_cstr("auth.basic_matches");
            break;
        case Opcode::IpParse:
            buf.put_cstr("ip.parse");
            break;
        case Opcode::StrConstantTimeEqual:
            buf.put_cstr("str.constant_time_equal");
            break;
        case Opcode::StrPredicate:
            buf.put_cstr("str.predicate");
            break;
        case Opcode::StrHasPrefix:
            buf.put_cstr("str.has_prefix");
            break;
        case Opcode::StrLength:
            buf.put_cstr("str.length");
            break;
        case Opcode::Fnv32:
            buf.put_cstr("hash.fnv32");
            break;
        case Opcode::Fnv64:
            buf.put_cstr("hash.fnv64");
            break;
        case Opcode::StrTrimPrefix:
            buf.put_cstr("str.trim_prefix");
            break;
        case Opcode::StrTransform:
            buf.put_cstr("str.transform");
            break;
        case Opcode::StrRegexReplace:
            buf.put_cstr("str.regex_replace");
            break;
        case Opcode::StrSplit:
            buf.put_cstr("str.split");
            break;
        case Opcode::StrTrimSuffix:
            buf.put_cstr("str.trim_suffix");
            break;
        case Opcode::StrTrimAscii:
            buf.put_cstr("str.trim_ascii");
            break;
        case Opcode::StrRegexCapture:
            buf.put_cstr("str.regexCapture");
            break;
        case Opcode::StrRegexMatch:
            buf.put_cstr("str.regex_match");
            break;
        case Opcode::StrInterpolate:
            buf.put_cstr("str.interpolate");
            break;
        case Opcode::BitAnd:
            buf.put_cstr("bit.and");
            break;
        case Opcode::BitOr:
            buf.put_cstr("bit.or");
            break;
        case Opcode::BitXor:
            buf.put_cstr("bit.xor");
            break;
        case Opcode::Add:
            buf.put_cstr("arith.add");
            break;
        case Opcode::Sub:
            buf.put_cstr("arith.sub");
            break;
        case Opcode::Mul:
            buf.put_cstr("arith.mul");
            break;
        case Opcode::Div:
            buf.put_cstr("arith.div");
            break;
        case Opcode::Mod:
            buf.put_cstr("arith.mod");
            break;
        case Opcode::ArithmeticOverflow:
            buf.put_cstr("arithmetic.overflow");
            break;
        case Opcode::MaxInt:
            buf.put_cstr("arith.max");
            break;
        case Opcode::MinInt:
            buf.put_cstr("arith.min");
            break;
        case Opcode::SextI64:
            buf.put_cstr("sext.i64");
            break;
        case Opcode::BitShl:
            buf.put_cstr("bit.shl");
            break;
        case Opcode::BitShr:
            buf.put_cstr("bit.shr");
            break;
        case Opcode::CmpEq:
            buf.put_cstr("cmp.eq");
            break;
        case Opcode::CmpNe:
            buf.put_cstr("cmp.ne");
            break;
        case Opcode::CmpLt:
            buf.put_cstr("cmp.lt");
            break;
        case Opcode::CmpGt:
            buf.put_cstr("cmp.gt");
            break;
        case Opcode::CmpLe:
            buf.put_cstr("cmp.le");
            break;
        case Opcode::CmpGe:
            buf.put_cstr("cmp.ge");
            break;
        case Opcode::RespBody:
            buf.put_cstr("resp.body");
            break;
        case Opcode::JsonOp:
            buf.put_cstr("json.op");
            break;
        case Opcode::HashDigest:
            buf.put_cstr("hash.digest");
            break;
        case Opcode::Uuid:
            buf.put_cstr("uuid");
            break;
        case Opcode::JweDecryptDirA256Gcm:
            buf.put_cstr("jwe_decrypt_dir_a256gcm");
            break;
        case Opcode::RandomBytes:
            buf.put_cstr("random_bytes");
            break;
        case Opcode::TimeNowMicros:
            buf.put_cstr("time.now_micros");
            break;
        case Opcode::TimeNowUnix:
            buf.put_cstr("time.now_unix");
            break;
        case Opcode::IpInCidr:
            buf.put_cstr("ip.in_cidr");
            break;
        case Opcode::HashHmacSha256:
            buf.put_cstr("hash.hmac_sha256");
            break;
        case Opcode::BytesHex:
            buf.put_cstr("bytes.hex");
            break;
        case Opcode::CacheGet:
            buf.put_cstr("cache.get");
            break;
        case Opcode::CacheSet:
            buf.put_cstr("cache.set");
            break;
        case Opcode::HashGet:
            buf.put_cstr("hash.get");
            break;
        case Opcode::HashSet:
            buf.put_cstr("hash.set");
            break;
        case Opcode::HashDelete:
            buf.put_cstr("hash.delete");
            break;
        case Opcode::HashCount:
            buf.put_cstr("hash.count");
            break;
        case Opcode::GaugeGet:
            buf.put_cstr("gauge.get");
            break;
        case Opcode::GaugeAcquire:
            buf.put_cstr("gauge.acquire");
            break;
        case Opcode::GaugeCapacity:
            buf.put_cstr("gauge.capacity");
            break;
        case Opcode::SetContains:
            buf.put_cstr("set.contains");
            break;
        case Opcode::SetAdd:
            buf.put_cstr("set.add");
            break;
        case Opcode::SetRemove:
            buf.put_cstr("set.remove");
            break;
        case Opcode::SetCount:
            buf.put_cstr("set.count");
            break;
        case Opcode::TimerSchedule:
            buf.put_cstr("timer.schedule");
            break;
        case Opcode::TimerHandleCancel:
            buf.put_cstr("timer.handle.cancel");
            break;
        case Opcode::TimerHandleReschedule:
            buf.put_cstr("timer.handle.reschedule");
            break;
        case Opcode::TimerCancel:
            buf.put_cstr("timer.cancel");
            break;
        case Opcode::CacheNotify:
            buf.put_cstr("cache.notify");
            break;
        case Opcode::StructField:
            buf.put_cstr("struct.field");
            break;
        case Opcode::StructCreate:
            buf.put_cstr("struct.create");
            break;
        case Opcode::BodyParse:
            buf.put_cstr("body.parse");
            break;
        case Opcode::OptNil:
            buf.put_cstr("opt.nil");
            break;
        case Opcode::OptWrap:
            buf.put_cstr("opt.wrap");
            break;
        case Opcode::ArrayNew:
            buf.put_cstr("array.new");
            break;
        case Opcode::ArrayPush:
            buf.put_cstr("array.push");
            break;
        case Opcode::ArrayLen:
            buf.put_cstr("array.len");
            break;
        case Opcode::ArrayGet:
            buf.put_cstr("array.get");
            break;
        case Opcode::OptIsNil:
            buf.put_cstr("opt.is_nil");
            break;
        case Opcode::OptUnwrap:
            buf.put_cstr("opt.unwrap");
            break;
        case Opcode::Phi:
            buf.put_cstr("phi");
            break;
        case Opcode::Select:
            buf.put_cstr("select");
            break;
        case Opcode::TraceFuncEnter:
            buf.put_cstr("trace.func_enter");
            break;
        case Opcode::TraceFuncExit:
            buf.put_cstr("trace.func_exit");
            break;
        case Opcode::TraceIoStart:
            buf.put_cstr("trace.io_start");
            break;
        case Opcode::TraceIoEnd:
            buf.put_cstr("trace.io_end");
            break;
        case Opcode::MetricHistRecord:
            buf.put_cstr("metric.histogram_record");
            break;
        case Opcode::MetricCounterIncr:
            buf.put_cstr("metric.counter_incr");
            break;
        case Opcode::AccessLogWrite:
            buf.put_cstr("accesslog.write");
            break;
        case Opcode::Br:
            buf.put_cstr("br");
            break;
        case Opcode::Jmp:
            buf.put_cstr("jmp");
            break;
        case Opcode::RetStatus:
            buf.put_cstr("ret.status");
            break;
        case Opcode::RetForward:
            buf.put_cstr("ret.forward");
            break;
        case Opcode::RetForwardBundle:
            buf.put_cstr("ret.forward_bundle");
            break;
        case Opcode::RetRedirect:
            buf.put_cstr("ret.redirect");
            break;
        case Opcode::YieldTimer:
            buf.put_cstr("yield.timer");
            break;
        case Opcode::YieldHttpGet:
            buf.put_cstr("yield.http_get");
            break;
        case Opcode::YieldHttpPost:
            buf.put_cstr("yield.http_post");
            break;
        case Opcode::YieldForward:
            buf.put_cstr("yield.forward");
            break;
        case Opcode::YieldHttpRace:
            buf.put_cstr("yield.http_race");
            break;
        case Opcode::HttpFanout:
            buf.put_cstr("http.fanout");
            break;
    }
}

// ── Type printing ───────────────────────────────────────────────────

static void print_int128(PrintBuf& buf, __int128 value) {
    char tmp[kWideFormatIntegerBufferSize];
    buf.put_str(format_integer_wide(value, tmp));
}

void print_type(PrintBuf& buf, const Type* type) {
    if (!type) {
        buf.put_cstr("void");
        return;
    }
    switch (type->kind) {
        case TypeKind::Void:
            buf.put_cstr("void");
            break;
        case TypeKind::Bool:
            buf.put_cstr("bool");
            break;
        case TypeKind::Int:
            buf.put_cstr("int");
            break;
        case TypeKind::U8:
            buf.put_cstr("u8");
            break;
        case TypeKind::I8:
            buf.put_cstr("i8");
            break;
        case TypeKind::U16:
            buf.put_cstr("u16");
            break;
        case TypeKind::I16:
            buf.put_cstr("i16");
            break;
        case TypeKind::I32:
            buf.put_cstr("i32");
            break;
        case TypeKind::I64:
            buf.put_cstr("i64");
            break;
        case TypeKind::U32:
            buf.put_cstr("u32");
            break;
        case TypeKind::U64:
            buf.put_cstr("u64");
            break;
        case TypeKind::F64:
            buf.put_cstr("f64");
            break;
        case TypeKind::Str:
            buf.put_cstr("str");
            break;
        case TypeKind::ByteSize:
            buf.put_cstr("ByteSize");
            break;
        case TypeKind::Duration:
            buf.put_cstr("Duration");
            break;
        case TypeKind::Time:
            buf.put_cstr("Time");
            break;
        case TypeKind::IP:
            buf.put_cstr("IP");
            break;
        case TypeKind::CIDR:
            buf.put_cstr("CIDR");
            break;
        case TypeKind::MediaType:
            buf.put_cstr("MediaType");
            break;
        case TypeKind::StatusCode:
            buf.put_cstr("StatusCode");
            break;
        case TypeKind::Method:
            buf.put_cstr("Method");
            break;
        case TypeKind::Bytes:
            buf.put_cstr("Bytes");
            break;
        case TypeKind::Optional:
            buf.put_cstr("Optional(");
            print_type(buf, type->inner);
            buf.put(')');
            break;
        case TypeKind::Struct:
            buf.put_cstr("Struct(");
            if (type->struct_def) buf.put_str(type->struct_def->name);
            buf.put(')');
            break;
        case TypeKind::Array:
            buf.put_cstr("Array(");
            print_type(buf, type->inner);
            buf.put(')');
            break;
    }
    if (integer_bits(type->kind) && type->has_int_range) {
        buf.put('<');
        print_int128(buf, type->range.min.value());
        buf.put_cstr("...");
        print_int128(buf, type->range.max.value());
        buf.put('>');
    }
}

// ── Helpers ─────────────────────────────────────────────────────────

static void print_value_ref(PrintBuf& buf, ValueId vid) {
    buf.put('%');
    buf.put_u32(vid.id);
}

static void print_quoted_str(PrintBuf& buf, Str s) {
    buf.put('"');
    for (::safecpp::range_int<0> i; i < s.len.value(); ++i) {
        auto c = byte_value(s.ptr[i.index()]);
        switch (c) {
            case '\\':
                buf.put_cstr("\\\\");
                break;
            case '"':
                buf.put_cstr("\\\"");
                break;
            case '\n':
                buf.put_cstr("\\n");
                break;
            case '\t':
                buf.put_cstr("\\t");
                break;
            default:
                if (c >= 0x20 && c <= 0x7e) {
                    range_int<0x20, 0x7f> printable;
                    if (printable.try_set(c)) buf.put(printable.to<char>());
                } else {
                    const char hex[] = "0123456789ABCDEF";
                    const u64 byte = c;
                    buf.put('\\');
                    buf.put('x');
                    buf.put(hex[shift_right_bits<4u>(byte) & 0x0Fu]);
                    buf.put(hex[byte & 0x0Fu]);
                }
                break;
        }
    }
    buf.put('"');
}

static void print_redirect_body(PrintBuf& buf, Str body) {
    buf.put_cstr("b\"");
    for (::safecpp::range_int<0> i; i < body.len.value(); ++i) {
        const u8 c = byte_value(body.ptr[i.index()]);
        switch (c) {
            case '\\':
                buf.put_cstr("\\\\");
                break;
            case '"':
                buf.put_cstr("\\\"");
                break;
            case '\n':
                buf.put_cstr("\\n");
                break;
            case '\r':
                buf.put_cstr("\\r");
                break;
            case '\t':
                buf.put_cstr("\\t");
                break;
            default: {
                const char hex[] = "0123456789ABCDEF";
                if (c >= 0x20 && c <= 0x7e) {
                    range_int<0x20, 0x7f> printable;
                    if (printable.try_set(c)) buf.put(printable.to<char>());
                } else {
                    const u64 byte = c;
                    buf.put_cstr("\\x");
                    buf.put(hex[shift_right_bits<4u>(byte) & 0x0Fu]);
                    buf.put(hex[byte & 0x0Fu]);
                }
                break;
            }
        }
    }
    buf.put_cstr("\" (len=");
    buf.put_i64(body.len.value());
    buf.put(')');
}

static void print_redirect_scheme(PrintBuf& buf, RedirectPolicyScheme value) {
    if (value == RedirectPolicyScheme::Http)
        buf.put_cstr("http");
    else
        buf.put_cstr("invalid");
}

static void print_redirect_authority(PrintBuf& buf, RedirectPolicyAuthority value) {
    if (value == RedirectPolicyAuthority::RequestHost)
        buf.put_cstr("request_host");
    else
        buf.put_cstr("invalid");
}

static void print_redirect_port(PrintBuf& buf, RedirectPolicyPort value) {
    if (value == RedirectPolicyPort::ActualListener)
        buf.put_cstr("actual_listener");
    else
        buf.put_cstr("invalid");
}

static void print_redirect_path(PrintBuf& buf, RedirectPolicyPath value) {
    if (value == RedirectPolicyPath::Static)
        buf.put_cstr("static");
    else
        buf.put_cstr("invalid");
}

static void print_redirect_query(PrintBuf& buf, RedirectPolicyQuery value) {
    if (value == RedirectPolicyQuery::PreserveRaw)
        buf.put_cstr("preserve_raw");
    else
        buf.put_cstr("invalid");
}

static void print_redirect_date(PrintBuf& buf, RedirectPolicyDate value) {
    if (value == RedirectPolicyDate::Current)
        buf.put_cstr("current");
    else
        buf.put_cstr("invalid");
}

static void print_redirect_connection(PrintBuf& buf, RedirectPolicyConnection value) {
    if (value == RedirectPolicyConnection::Close)
        buf.put_cstr("close");
    else
        buf.put_cstr("invalid");
}

static void print_redirect_header_order(PrintBuf& buf, RedirectPolicyHeaderOrder value) {
    if (value == RedirectPolicyHeaderOrder::LocationThenConnection)
        buf.put_cstr("location_then_connection");
    else if (value == RedirectPolicyHeaderOrder::ConnectionThenLocation)
        buf.put_cstr("connection_then_location");
    else
        buf.put_cstr("invalid");
}

static void print_block_ref(PrintBuf& buf, BlockId bid, const Function& fn) {
    if (bid.id < fn.block_count) {
        buf.put_str(fn.blocks[bid.id].label);
    } else {
        buf.put_cstr("block_?");
    }
}

static void print_source_loc(PrintBuf& buf, SourceLoc loc) {
    if (loc.line > 0) {
        buf.put_cstr("  // line ");
        buf.put_u32(loc.line);
    }
}

// ── Instruction printing ────────────────────────────────────────────

void print_instruction(PrintBuf& buf, const Instruction& inst, const Function& fn) {
    buf.indent(2);

    // Result assignment.
    if (inst.result != kNoValue) {
        print_value_ref(buf, inst.result);
        buf.put_cstr(" = ");
    }

    print_opcode(buf, inst.op);

    // Operands and immediates (opcode-specific formatting).
    switch (inst.op) {
        case Opcode::ConstStr:
            buf.put(' ');
            print_quoted_str(buf, inst.imm.str_val);
            break;
        case Opcode::ConstI32:
        case Opcode::ConstStatus:
        case Opcode::ArrayNew:
            buf.put(' ');
            buf.put_i32(inst.imm.i32_val);
            break;
        case Opcode::ConstInteger: {
            buf.put(' ');
            print_int128(buf, inst.imm.wide_val.value());
            break;
        }
        case Opcode::ConstI64:
        case Opcode::ConstDuration:
        case Opcode::ConstByteSize:
            buf.put(' ');
            buf.put_i64(inst.imm.i64_val);
            break;
        case Opcode::ConstBool:
            buf.put(' ');
            buf.put_cstr(inst.imm.bool_val ? "true" : "false");
            break;
        case Opcode::ConstMethod:
            buf.put(' ');
            buf.put_u32(inst.imm.method_val);
            break;
        case Opcode::ReqHeaderAll:
        case Opcode::ReqQueryAll:
        case Opcode::ReqHeaderCount:
        case Opcode::ReqQueryCount:
        case Opcode::ReqUniqueHeader:
        case Opcode::ReqHeader:
        case Opcode::ReqParam:
        case Opcode::ReqQuery:
        case Opcode::ReqCookie:
        case Opcode::ReqUniqueCookie:
            buf.put(' ');
            print_quoted_str(buf, inst.imm.str_val);
            break;
        case Opcode::ReqHeaderAt:
        case Opcode::ReqQueryAt:
            buf.put(' ');
            print_quoted_str(buf, inst.imm.str_val);
            buf.put_cstr(", ");
            print_value_ref(buf, inst.operands[0]);
            break;
        case Opcode::WsForward:
            buf.put(' ');
            buf.put_i32(inst.imm.i32_val);
            buf.put_cstr(", ");
            print_value_ref(buf, inst.operands[0]);
            break;
        case Opcode::WsClose:
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            buf.put_cstr(", ");
            print_value_ref(buf, inst.operands[1]);
            if (inst.op >= Opcode::Add && inst.op <= Opcode::Mod) {
                if (inst.proven_safe_arithmetic) buf.put_cstr(" [safe]");
                if (inst.compute_in_i64) buf.put_cstr(" [i64]");
            }
            break;
        case Opcode::ReqRoutingString:
        case Opcode::ReqConnectionScalar:
        case Opcode::WsMessageField:
            buf.put(' ');
            buf.put_i32(inst.imm.i32_val);
            break;
        case Opcode::ReqMethod:
        case Opcode::ReqPath:
        case Opcode::ReqPathOnly:
        case Opcode::ReqBody:
        case Opcode::ReqQueryString:
        case Opcode::ReqTlsClientCertSha256:
        case Opcode::ReqHttpVersion:
        case Opcode::ResumeEventKind:
        case Opcode::ResumeEventResult:
        case Opcode::RespCommitHeaders:
            break;
        case Opcode::RespBody:
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            break;
        case Opcode::HashDigest:
        case Opcode::JsonOp:
            buf.put(' ');
            buf.put_i64(inst.imm.i32_val);
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < inst.operand_count; ++i) {
                buf.put_cstr(", ");
                print_value_ref(buf, inst.operand(i.to<unsigned>()));
            }
            break;
        case Opcode::CtxLoadSlotScalar:
        case Opcode::CtxLoadSlotI32:
            buf.put(' ');
            buf.put_i64(range_int{inst.imm.i32_val}.to<i64>());
            if (inst.op == Opcode::CtxLoadSlotScalar && inst.compact_i64_slot) {
                buf.put_cstr(" [i64]");
            }
            break;
        case Opcode::ReqRemoteAddr:
        case Opcode::ReqContentLength:
        case Opcode::Uuid:
        case Opcode::TimeNowMicros:
        case Opcode::TimeNowUnix:
            // No operands.
            break;
        case Opcode::ReqSetHeader:
        case Opcode::ReqSetOwnedHeader:
        case Opcode::ReqAddOwnedHeader:
        case Opcode::ReqAddHeader:
        case Opcode::RespHeader:
        case Opcode::RespSetHeader:
        case Opcode::RespAddHeader:
            buf.put(' ');
            print_quoted_str(buf, inst.imm.str_val);
            buf.put_cstr(", ");
            print_value_ref(buf, inst.operands[0]);
            break;
        case Opcode::ReqRemoveHeader:
        case Opcode::RespRemoveHeader:
            buf.put(' ');
            print_quoted_str(buf, inst.imm.str_val);
            break;
        case Opcode::ReqSetHash:
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            buf.put_cstr(", ");
            print_value_ref(buf, inst.operands[1]);
            if (inst.op >= Opcode::Add && inst.op <= Opcode::Mod) {
                if (inst.proven_safe_arithmetic) buf.put_cstr(" [safe]");
                if (inst.compute_in_i64) buf.put_cstr(" [i64]");
            }
            break;
        case Opcode::ReqSetPath:
        case Opcode::ReqSetBody:
        case Opcode::IntegerCast:
        case Opcode::TryIntegerCast:
        case Opcode::SextI64:
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            if ((inst.op == Opcode::IntegerCast || inst.op == Opcode::TryIntegerCast) &&
                inst.result != kNoValue && inst.result.id < fn.value_count && fn.values &&
                fn.values[inst.result.id].type) {
                buf.put_cstr(" -> ");
                print_type(buf, fn.values[inst.result.id].type);
            }
            if (inst.op == Opcode::IntegerCast && inst.proven_safe_arithmetic) {
                buf.put_cstr(" [safe]");
            }
            if (inst.op == Opcode::TryIntegerCast) {
                if (inst.skip_lower_bound_check) buf.put_cstr(" [skip_lower]");
                if (inst.skip_upper_bound_check) buf.put_cstr(" [skip_upper]");
            }
            break;
        case Opcode::ReqSetTargetTransform:
            buf.put(' ');
            buf.put_i64(range_int{inst.imm.i32_val}.to<i64>());
            break;
        case Opcode::CtxStoreSlotScalar:
        case Opcode::CtxStoreSlotI32:
            buf.put(' ');
            buf.put_i64(range_int{inst.imm.i32_val}.to<i64>());
            buf.put_cstr(", ");
            print_value_ref(buf, inst.operands[0]);
            if (inst.op == Opcode::CtxStoreSlotScalar && inst.compact_i64_slot) {
                buf.put_cstr(" [i64]");
            }
            break;
        case Opcode::StrPredicate:
            buf.put(' ');
            buf.put_i32(inst.imm.i32_val);
            buf.put_cstr(", ");
            print_value_ref(buf, inst.operands[0]);
            buf.put_cstr(", ");
            print_value_ref(buf, inst.operands[1]);
            break;
        case Opcode::HttpOriginListAllows:
        case Opcode::HttpTokenListAllows:
            for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
                buf.put_cstr(i.to<unsigned>() == 0 ? " " : ", ");
                print_value_ref(buf, inst.operand(i.to<unsigned>()));
            }
            break;
        case Opcode::StandardWebhookValid:
            for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
                buf.put_cstr(i.to<unsigned>() == 0 ? " " : ", ");
                print_value_ref(buf, inst.operand(i.to<unsigned>()));
            }
            break;
        case Opcode::SignedRequestValid:
            for (const auto i : ::safecpp::checked_index_range<8>::constant<8>()) {
                buf.put_cstr(i.to<unsigned>() == 0 ? " " : ", ");
                print_value_ref(buf, inst.operand(i.to<unsigned>()));
            }
            break;
        case Opcode::JwtClaimsValidWithLifetime:
            for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
                buf.put_cstr(i.to<unsigned>() == 0 ? " " : ", ");
                print_value_ref(buf, inst.operand(i.to<unsigned>()));
            }
            break;
        case Opcode::HmacSha256Matches:
            for (const auto i : ::safecpp::checked_index_range<4>::constant<4>()) {
                buf.put_cstr(i.to<unsigned>() == 0 ? " " : ", ");
                print_value_ref(buf, inst.operand(i.to<unsigned>()));
            }
            break;
        case Opcode::BearerMatches:
        case Opcode::BasicMatches:
        case Opcode::StrConstantTimeEqual:
        case Opcode::StrHasPrefix:
        case Opcode::StrTrimPrefix:
        case Opcode::StrTrimSuffix:
        case Opcode::CmpEq:
        case Opcode::CmpNe:
        case Opcode::CmpLt:
        case Opcode::CmpGt:
        case Opcode::CmpLe:
        case Opcode::CmpGe:
        case Opcode::BitAnd:
        case Opcode::BitOr:
        case Opcode::BitXor:
        case Opcode::BitShl:
        case Opcode::BitShr:
        case Opcode::Add:
        case Opcode::Sub:
        case Opcode::Mul:
        case Opcode::Div:
        case Opcode::Mod:
        case Opcode::MaxInt:
        case Opcode::MinInt:
            // Binary: %a, %b
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            buf.put_cstr(", ");
            print_value_ref(buf, inst.operands[1]);
            if (inst.op >= Opcode::Add && inst.op <= Opcode::Mod) {
                if (inst.proven_safe_arithmetic) buf.put_cstr(" [safe]");
                if (inst.compute_in_i64) buf.put_cstr(" [i64]");
            }
            break;
        case Opcode::ArithmeticOverflow:
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            break;
        case Opcode::StrRegexReplace:
        case Opcode::StrRegexCapture:
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            buf.put_cstr(", ");
            print_value_ref(buf, inst.operands[1]);
            if (inst.op >= Opcode::Add && inst.op <= Opcode::Mod) {
                if (inst.proven_safe_arithmetic) buf.put_cstr(" [safe]");
                if (inst.compute_in_i64) buf.put_cstr(" [i64]");
            }
            buf.put_cstr(", ");
            print_quoted_str(buf, inst.imm.str_val);
            break;
        case Opcode::StrRegexMatch:
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            buf.put_cstr(", ");
            print_quoted_str(buf, inst.imm.str_val);
            break;
        case Opcode::StrTransform:
            buf.put(' ');
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < inst.operand_count; ++i) {
                if (i.to<unsigned>()) buf.put_cstr(", ");
                print_value_ref(buf, inst.operand(i.to<unsigned>()));
            }
            buf.put_cstr(", mode=");
            buf.put_u32(low32_bits(inst.imm.i32_val));
            break;
        case Opcode::StrInterpolate:
            buf.put_cstr(" [");
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < inst.operand_count; ++i) {
                if (i.to<unsigned>() > 0) buf.put_cstr(", ");
                print_value_ref(buf, inst.operand(i.to<unsigned>()));
            }
            buf.put(']');
            break;
        case Opcode::IpInCidr:
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            buf.put_cstr(", ");
            if (inst.operand_count >= 2)
                print_value_ref(buf, inst.operands[1]);
            else
                print_quoted_str(buf, inst.imm.str_val);
            break;
        case Opcode::StrTrimAscii:
        case Opcode::Fnv32:
        case Opcode::Fnv64:
        case Opcode::RandomBytes:
        case Opcode::JweDecryptDirA256Gcm:
        case Opcode::OptWrap:
        case Opcode::OptIsNil:
        case Opcode::OptUnwrap:
        case Opcode::BytesHex:
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            break;
        case Opcode::Phi:
            buf.put(' ');
            for (const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
                if (i.to<unsigned>() != 0) buf.put_cstr(", ");
                buf.put('[');
                print_value_ref(buf, inst.operands[i.index()]);
                buf.put_cstr(", bb");
                buf.put_u32(inst.imm.block_targets[i.index()].id);
                buf.put(']');
            }
            break;
        case Opcode::Select:
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            buf.put_cstr(", ");
            print_value_ref(buf, inst.operands[1]);
            if (inst.op >= Opcode::Add && inst.op <= Opcode::Mod) {
                if (inst.proven_safe_arithmetic) buf.put_cstr(" [safe]");
                if (inst.compute_in_i64) buf.put_cstr(" [i64]");
            }
            buf.put_cstr(", ");
            print_value_ref(buf, inst.operands[2]);
            break;
        case Opcode::StructCreate:
            buf.put(' ');
            if (inst.imm.struct_ref.type && inst.imm.struct_ref.type->struct_def) {
                buf.put_str(inst.imm.struct_ref.type->struct_def->name);
            }
            if (inst.operand_count > 0) {
                buf.put_cstr(" { ");
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < inst.operand_count; ++i) {
                    if (i.to<unsigned>() > 0) buf.put_cstr(", ");
                    print_value_ref(buf, inst.operand(i.to<unsigned>()));
                }
                buf.put_cstr(" }");
            }
            break;
        case Opcode::StructField:
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            buf.put_cstr(", ");
            print_quoted_str(buf, inst.imm.struct_ref.name);
            break;
        case Opcode::BodyParse:
            buf.put(' ');
            print_type(buf, inst.imm.struct_ref.type);
            break;
        case Opcode::CacheGet:
        case Opcode::CacheSet:
        case Opcode::CacheNotify:
        case Opcode::HashGet:
        case Opcode::HashSet:
        case Opcode::HashDelete:
        case Opcode::HashCount:
        case Opcode::GaugeGet:
        case Opcode::GaugeAcquire:
        case Opcode::GaugeCapacity:
        case Opcode::SetContains:
        case Opcode::SetAdd:
        case Opcode::SetRemove:
        case Opcode::SetCount:
            buf.put(' ');
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < inst.operand_count; ++i) {
                if (i.to<unsigned>() != 0) buf.put_cstr(", ");
                print_value_ref(buf, inst.operand(i.to<unsigned>()));
            }
            buf.put_cstr(", inst=");
            buf.put_i64(range_int{inst.imm.i32_val}.to<i64>());
            break;
        case Opcode::HashHmacSha256:
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            buf.put_cstr(", ");
            print_value_ref(buf, inst.operands[1]);
            if (inst.op >= Opcode::Add && inst.op <= Opcode::Mod) {
                if (inst.proven_safe_arithmetic) buf.put_cstr(" [safe]");
                if (inst.compute_in_i64) buf.put_cstr(" [i64]");
            }
            break;

        // Terminators
        case Opcode::Br:
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            buf.put_cstr(", ");
            print_block_ref(buf, inst.imm.block_targets[0], fn);
            buf.put_cstr(", ");
            print_block_ref(buf, inst.imm.block_targets[1], fn);
            break;
        case Opcode::Jmp:
            buf.put(' ');
            print_block_ref(buf, inst.imm.block_targets[0], fn);
            break;
        case Opcode::RetStatus:
            buf.put(' ');
            if (inst.operand_count > 0) {
                print_value_ref(buf, inst.operands[0]);
            } else {
                // Literal form packs (status | body_idx<<16 |
                // headers_idx<<32) into i64_val; decode all three so
                // human-facing output stays truthful.
                const u64 packed = unsigned_bits(inst.imm.i64_val);
                buf.put_i32(bounded_remainder<0x10000u>(packed).to<int>());
                const auto body_idx =
                    bounded_remainder<0x10000u>(shift_right_bits<16u>(packed)).to<unsigned>();
                if (body_idx != 0) {
                    buf.put_cstr(", body#");
                    buf.put_u32(body_idx);
                }
                const auto headers_idx =
                    bounded_remainder<0x10000u>(shift_right_bits<32u>(packed)).to<unsigned>();
                if (headers_idx != 0) {
                    buf.put_cstr(", headers#");
                    buf.put_u32(headers_idx);
                }
            }
            break;
        case Opcode::RetForward:
        case Opcode::RetForwardBundle:
            buf.put(' ');
            print_value_ref(buf, inst.operands[0]);
            if (inst.imm.i32_val != 0) {
                const auto encoded = low32_bits(inst.imm.i32_val);
                buf.put_cstr((encoded & 255u) == 1 ? ", load_balance: .roundRobin, site#"
                                                   : ", load_balance: .leastRequests, site#");
                buf.put_u32(shift_right_bits<8u>(encoded));
            }
            break;
        case Opcode::RetRedirect:
            buf.put(' ');
            buf.put_i32(inst.imm.i32_val);
            break;

        // Yields
        case Opcode::YieldHttpGet:
            buf.put(' ');
            print_quoted_str(buf, inst.imm.str_val);
            if (inst.operand_count > 0) {
                buf.put_cstr(", ");
                print_value_ref(buf, inst.operands[0]);
            }
            break;
        case Opcode::YieldHttpPost:
            buf.put(' ');
            print_quoted_str(buf, inst.imm.str_val);
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < inst.operand_count; ++i) {
                buf.put_cstr(", ");
                print_value_ref(buf, inst.operand(i.to<unsigned>()));
            }
            break;
        case Opcode::YieldForward:
            buf.put(' ');
            if (inst.operand_count > 0) print_value_ref(buf, inst.operands[0]);
            break;
        case Opcode::YieldTimer: {
            const u64 packed = unsigned_bits(inst.imm.i64_val);
            buf.put(' ');
            buf.put_u32(low32_bits(inst.imm.i64_val));
            buf.put_cstr(", state ");
            buf.put_u32(bounded_remainder<0x10000u>(shift_right_bits<32u>(packed)).to<unsigned>());
            break;
        }
        case Opcode::YieldHttpRace: {
            for (::safecpp::range_int<0> i; i < range_int{inst.operand_count}.value(); ++i) {
                buf.put_cstr(i.value() == 0 ? " " : ", ");
                decltype(inst.operand_count) operand_idx = 0;
                if (range_int{i.value()}.to(&operand_idx))
                    print_value_ref(buf, inst.operand(operand_idx));
            }
            range_int<0, kI64ExclusiveEnd> checked;
            if (checked.try_set(inst.imm.i64_val)) {
                const u64 packed = checked.to_u64();
                const i64 timer_ms = bounded_remainder<0x1000000u>(packed).value();
                const i64 timer_arm =
                    bounded_remainder<0x100u>(checked.divided_by<0x1000000LL>().to_u64()).value();
                const i64 next_state =
                    bounded_remainder<0x10000u>(checked.divided_by<0x100000000LL>().to_u64())
                        .value();
                if (timer_arm <= 1) {
                    buf.put_cstr(", timer_arm ");
                    buf.put_i64(timer_arm);
                    buf.put_cstr(", timer_ms ");
                    buf.put_i64(timer_ms);
                }
                buf.put_cstr(", state ");
                buf.put_i64(next_state);
            } else {
                buf.put_cstr(", state ");
                buf.put_i64(0);
            }
            break;
        }
        case Opcode::HttpFanout: {
            for (::safecpp::range_int<0> i; i < range_int{inst.operand_count}.value(); ++i) {
                buf.put_cstr(i.value() == 0 ? " " : ", ");
                decltype(inst.operand_count) operand_idx = 0;
                if (range_int{i.value()}.to(&operand_idx))
                    print_value_ref(buf, inst.operand(operand_idx));
            }
            buf.put_cstr(", arms ");
            buf.put_i64(inst.imm.i32_val);
            break;
        }

        // Instrumentation
        case Opcode::TraceFuncEnter:
        case Opcode::TraceFuncExit:
        case Opcode::TraceIoStart:
        case Opcode::TraceIoEnd:
        case Opcode::MetricHistRecord:
        case Opcode::MetricCounterIncr:
        case Opcode::AccessLogWrite:
        default:
            // Fallback: print all operands comma-separated for opcodes
            // without specialized formatting (StructCreate, ArrayLen, etc.).
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < inst.operand_count; ++i) {
                if (i.to<unsigned>() == 0) {
                    buf.put(' ');
                } else {
                    buf.put_cstr(", ");
                }
                print_value_ref(buf, inst.operand(i.to<unsigned>()));
            }
            break;
    }

    print_source_loc(buf, inst.loc);
    buf.newline();
}

// ── Block printing ──────────────────────────────────────────────────

void print_block(PrintBuf& buf, const Block& block, const Function& fn) {
    buf.indent(1);
    buf.put_str(block.label);
    buf.put(':');
    buf.newline();

    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < block.inst_count; ++i) {
        print_instruction(buf, block.insts[i.index()], fn);
    }
}

// ── Function printing ───────────────────────────────────────────────

void print_function(PrintBuf& buf, const Function& fn) {
    // Header.
    buf.put_cstr("=== ");
    buf.put_str(fn.name);
    buf.put_cstr(" ===");
    buf.newline();

    // Summary.
    buf.indent(1);
    buf.put_cstr("route: ");
    buf.put_str(fn.route_pattern);
    buf.newline();

    if (fn.forward_post_to_put) {
        buf.indent(1);
        buf.put_cstr("forward_post_to_put: 1");
        buf.newline();
    }

    if (fn.forward_preflight_mode != ForwardPreflightMode::None ||
        fn.preflight_forward_policy_bundle_id != 0) {
        buf.indent(1);
        buf.put_cstr("forward_preflight: ");
        switch (fn.forward_preflight_mode) {
            case ForwardPreflightMode::None:
                buf.put_cstr("none");
                break;
            case ForwardPreflightMode::EagerDirect:
                buf.put_cstr("eager_direct");
                break;
            case ForwardPreflightMode::AfterCanonicalSelection:
                buf.put_cstr("after_canonical_selection");
                break;
            case ForwardPreflightMode::AfterRequestFramingSelection:
                buf.put_cstr("after_request_framing_selection");
                break;
            default:
                buf.put_cstr("invalid");
                break;
        }
        buf.put_cstr(" bundle=");
        buf.put_u32(fn.preflight_forward_policy_bundle_id);
        buf.newline();
    }

    buf.indent(1);
    buf.put_cstr("io_points: ");
    buf.put_u32(fn.yield_count);
    if (fn.yield_count == 0) buf.put_cstr(" (all sync)");
    buf.newline();

    buf.indent(1);
    buf.put_cstr("states: ");
    char count_bytes[kFormatIntegerBufferSize];
    const auto states = range_int{fn.yield_count} + range_constant<1>();
    buf.put_str(format_unsigned_integer(states.to_u64(), count_bytes));
    buf.newline();

    buf.indent(1);
    buf.put_cstr("blocks: ");
    buf.put_u32(fn.block_count);
    buf.newline();

    // A u32 block count bounds the number of u32 instruction counts.
    // The sum fits u64 even at the maximum of both native fields.
    u64 total_insts = 0;
    constexpr auto kLastBlock = range_constant<UINT32_MAX - 1>();
    for (range_int<0, __int128_t{UINT32_MAX} + 1> cursor; cursor < fn.block_count;) {
        const auto i = cursor.min(kLastBlock);
        if (!try_add_to(&total_insts, fn.blocks[i.index()].inst_count)) {
            buf.overflow = true;
            return;
        }
        cursor = i + range_constant<1>();
    }
    buf.indent(1);
    buf.put_cstr("instructions: ");
    buf.put_str(format_unsigned_integer(total_insts, count_bytes));
    buf.newline();
    buf.newline();

    // Blocks.
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < fn.block_count; ++i) {
        print_block(buf, fn.blocks[i.index()], fn);
    }
    buf.flush();
}

// ── Module printing ─────────────────────────────────────────────────

static const char* response_policy_head_mode_name(ResponsePolicyHeadMode mode) {
    switch (mode) {
        case ResponsePolicyHeadMode::Reject:
            return "reject";
        case ResponsePolicyHeadMode::SuppressBody:
            return "suppress_body";
        case ResponsePolicyHeadMode::Invalid:
            break;
    }
    return "invalid";
}

// Codex sweep-7 review (PR #698): `header_order`, `header_names`,
// `connection_header`, and `status_reason` are the Envoy H1 profile's layout
// fields (only meaningful together with `header_order == Upstream`; see the
// comment on the enums in include/rut/common/response_policy.h). `date` and
// `server` are preserved by lower_rir alongside them
// (src/compiler/lower_rir.cc) and also vary between the two profiles
// (`Current`/unset-server default vs. `PreserveOrCurrent`/a configured
// server), so a synthesized and an upstream-order policy that happen to
// share a `head_mode` must still print differently.
static const char* response_policy_header_order_name(ResponsePolicyHeaderOrder order) {
    return order == ResponsePolicyHeaderOrder::Upstream ? "upstream" : "synthesized";
}

static const char* response_policy_header_names_name(ResponsePolicyHeaderNames names) {
    return names == ResponsePolicyHeaderNames::Lowercase ? "lowercase" : "preserve";
}

static const char* response_policy_connection_header_name(
    ResponsePolicyConnectionHeader connection_header) {
    return connection_header == ResponsePolicyConnectionHeader::CloseOnly ? "close_only" : "always";
}

static const char* response_policy_status_reason_name(ResponsePolicyStatusReason status_reason) {
    return status_reason == ResponsePolicyStatusReason::Canonical ? "canonical" : "upstream";
}

static const char* response_policy_date_name(ResponsePolicyDate date) {
    switch (date) {
        case ResponsePolicyDate::Current:
            return "current";
        case ResponsePolicyDate::PreserveOrCurrent:
            return "preserve_or_current";
        case ResponsePolicyDate::Invalid:
            break;
    }
    return "invalid";
}

// Codex round-13 review (PR #698) fixed the same crash class for
// `failure_policies` (see `printable_failure_policy_table` below): a
// hand-built or verifier-rejected module can carry a forged response-policy
// table (an out-of-range count, or a non-owning `server` view like
// `{nullptr, 1}`) that would otherwise crash `print_quoted_str` once this
// section starts printing `server`. Mirror that safety contract here.
static bool printable_response_policy_table(const Module& mod) {
    if (mod.response_policy_count > kMaxResponsePolicies) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.response_policy_count; ++i) {
        if (!response_policy_spec_valid(mod.response_policies[i.index()])) return false;
    }
    return true;
}

static const char* failure_policy_head_mode_name(FailurePolicyHeadMode mode) {
    switch (mode) {
        case FailurePolicyHeadMode::Reject:
            return "reject";
        case FailurePolicyHeadMode::SuppressBody:
            return "suppress_body";
        case FailurePolicyHeadMode::Invalid:
            break;
    }
    return "invalid";
}

static const char* forward_failure_policy_version_name(ForwardFailurePolicyVersion version) {
    return version == ForwardFailurePolicyVersion::Http11 ? "HTTP/1.1" : "invalid";
}

static const char* forward_failure_policy_date_name(ForwardFailurePolicyDate date) {
    return date == ForwardFailurePolicyDate::Current ? "current" : "invalid";
}

static const char* forward_failure_policy_connection_name(
    ForwardFailurePolicyConnection connection) {
    return connection == ForwardFailurePolicyConnection::Request ? "request" : "invalid";
}

// Codex round-11 review: a synthesized 502 and a LengthTypeDateServer 503
// with the same head_mode must remain distinguishable in RIR output, since
// they serialize different statuses, casing, ordering, and bodies at runtime
// (build_bounded_local_response_bytes, include/rut/runtime/callbacks_impl.h).
static const char* failure_policy_header_order_name(FailurePolicyHeaderOrder order) {
    if (order == FailurePolicyHeaderOrder::Synthesized)
        return "synthesized";
    else if (order == FailurePolicyHeaderOrder::LengthTypeDateServer)
        return "length_type_date_server";
    return "invalid";
}

static const char* strict_local_response_head_mode_name(StrictLocalResponseHeadMode mode) {
    switch (mode) {
        case StrictLocalResponseHeadMode::Reject:
            return "reject";
        case StrictLocalResponseHeadMode::SuppressBody:
            return "suppress_body";
        case StrictLocalResponseHeadMode::Invalid:
            break;
    }
    return "invalid";
}

static const char* strict_local_response_version_name(StrictLocalResponseVersion version) {
    return version == StrictLocalResponseVersion::Http11 ? "HTTP/1.1" : "invalid";
}

static const char* strict_local_response_date_name(StrictLocalResponseDate date) {
    return date == StrictLocalResponseDate::Current ? "current" : "invalid";
}

static const char* strict_local_response_connection_name(StrictLocalResponseConnection connection) {
    return connection == StrictLocalResponseConnection::Request ? "request" : "invalid";
}

// Codex round-3 review: a synthesized policy and an Envoy-layout policy with
// otherwise identical values must remain distinguishable in RIR output, since
// they produce different header casing, ordering, and connection headers at
// runtime (build_strict_local_response_bytes,
// include/rut/runtime/callbacks_impl.h).
static const char* strict_local_response_header_order_name(StrictLocalResponseHeaderOrder order) {
    if (order == StrictLocalResponseHeaderOrder::Synthesized)
        return "synthesized";
    else if (order == StrictLocalResponseHeaderOrder::DateServerLength)
        return "date_server_length";
    else if (order == StrictLocalResponseHeaderOrder::LengthTypeDateServer)
        return "length_type_date_server";
    return "invalid";
}

static const char* unmatched_method_name(u32 slot) {
    static constexpr const char* names[kStrictLocalResponseMethodSlots] = {
        "ANY", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE"};
    return slot < kStrictLocalResponseMethodSlots ? names[slot] : "INVALID";
}

static bool has_strict_local_response_metadata(const Module& mod) {
    if (mod.strict_local_response_policy_count != 0) return true;
    for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> slot;
         slot < kStrictLocalResponseMethodSlots;
         ++slot) {
        if (mod.pre_route_policy_ids[slot.index()] != 0) return true;
        if (mod.unmatched_policy_ids[slot.index()] != 0) return true;
    }
    return exact_strict_local_response_inventory_present(
        mod.exact_strict_local_response_bindings, mod.exact_strict_local_response_binding_count);
}

static bool printable_strict_local_response_table(const Module& mod, bool internal_propagation) {
    if (internal_propagation)
        return strict_local_response_source_table_valid_for_internal_propagation(
            mod.strict_local_response_policies,
            mod.strict_local_response_policy_count,
            mod.pre_route_policy_ids,
            mod.unmatched_policy_ids,
            mod.exact_strict_local_response_bindings,
            mod.exact_strict_local_response_binding_count,
            kMaxExactStrictLocalResponseBindings);
    return strict_local_response_source_table_valid(mod.strict_local_response_policies,
                                                    mod.strict_local_response_policy_count,
                                                    mod.pre_route_policy_ids,
                                                    mod.unmatched_policy_ids,
                                                    mod.exact_strict_local_response_bindings,
                                                    mod.exact_strict_local_response_binding_count,
                                                    kMaxExactStrictLocalResponseBindings);
}

// Codex round-13 review: a hand-built or verifier-rejected module can carry a
// forged failure-policy table (an out-of-range count, or a non-owning string
// view like `reason = {nullptr, 1}`) that previously crashed print_quoted_str
// / print_redirect_body. Mirror the strict-local-response section's safety
// contract: bound the count against the array capacity and validate every
// entry's scalar and string fields before any of its views are printed.
static bool printable_failure_policy_table(const Module& mod) {
    if (mod.failure_policy_count > kMaxForwardFailurePolicies) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.failure_policy_count; ++i) {
        if (!forward_failure_policy_table_spec_valid(mod.failure_policies[i.index()])) return false;
    }
    return true;
}

static void print_module_impl(PrintBuf& buf, const Module& mod, bool internal_propagation) {
    const bool has_unmatched_metadata = has_strict_local_response_metadata(mod);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.func_count; ++i) {
        if (i.to<unsigned>() > 0) buf.newline();
        print_function(buf, mod.functions[i.index()]);
    }
    if (mod.response_policy_count != 0) {
        if (mod.func_count != 0) buf.newline();
        if (!printable_response_policy_table(mod)) {
            // Forged metadata must remain visible without using its count as
            // an array bound or touching any possibly-null string storage.
            buf.put_cstr("response_policy_table: <invalid>");
            buf.newline();
        } else {
            buf.put_cstr("response_policies: ");
            buf.put_u32(mod.response_policy_count);
            buf.newline();
            for (range_int<0, __int128_t{UINT32_MAX} + 1> i; i < mod.response_policy_count; ++i) {
                const auto& policy = mod.response_policies[i.index()];
                buf.put_cstr("  response_policy#");
                const auto slot = i.min(range_constant<UINT32_MAX - 1>());
                buf.put_i64((slot + range_constant<1>()).value());
                buf.put_cstr(": head_mode=");
                buf.put_cstr(response_policy_head_mode_name(policy.head_mode));
                buf.put_cstr(", header_order=");
                buf.put_cstr(response_policy_header_order_name(policy.header_order));
                buf.put_cstr(", header_names=");
                buf.put_cstr(response_policy_header_names_name(policy.header_names));
                buf.put_cstr(", connection_header=");
                buf.put_cstr(response_policy_connection_header_name(policy.connection_header));
                buf.put_cstr(", status_reason=");
                buf.put_cstr(response_policy_status_reason_name(policy.status_reason));
                buf.put_cstr(", date=");
                buf.put_cstr(response_policy_date_name(policy.date));
                buf.put_cstr(", server=");
                print_quoted_str(buf, policy.server);
                buf.newline();
            }
        }
    }
    if (mod.failure_policy_count != 0) {
        if (mod.func_count != 0 || mod.response_policy_count != 0) buf.newline();
        if (!printable_failure_policy_table(mod)) {
            // Forged metadata must remain visible without using its count as
            // an array bound or touching any possibly-null string storage.
            buf.put_cstr("failure_policy_table: <invalid>");
            buf.newline();
        } else {
            buf.put_cstr("failure_policies: ");
            buf.put_u32(mod.failure_policy_count);
            buf.newline();
            for (range_int<0, __int128_t{UINT32_MAX} + 1> i; i < mod.failure_policy_count; ++i) {
                const auto& policy = mod.failure_policies[i.index()];
                buf.put_cstr("  failure_policy#");
                const auto slot = i.min(range_constant<UINT32_MAX - 1>());
                buf.put_i64((slot + range_constant<1>()).value());
                buf.put_cstr(": version=");
                buf.put_cstr(forward_failure_policy_version_name(policy.version));
                buf.put_cstr(", status=");
                buf.put_u32(policy.status_code);
                buf.put_cstr(", reason=");
                print_quoted_str(buf, policy.reason);
                buf.put_cstr(", server=");
                print_quoted_str(buf, policy.server);
                buf.put_cstr(", content_type=");
                print_quoted_str(buf, policy.content_type);
                buf.put_cstr(", date=");
                buf.put_cstr(forward_failure_policy_date_name(policy.date));
                buf.put_cstr(", connection=");
                buf.put_cstr(forward_failure_policy_connection_name(policy.connection));
                buf.put_cstr(", head_mode=");
                buf.put_cstr(failure_policy_head_mode_name(policy.head_mode));
                buf.put_cstr(", header_order=");
                buf.put_cstr(failure_policy_header_order_name(policy.header_order));
                buf.put_cstr(", body=");
                print_redirect_body(buf, policy.body);
                buf.newline();
            }
        }
    }
    if (has_unmatched_metadata) {
        if (mod.func_count != 0 || mod.response_policy_count != 0 || mod.failure_policy_count != 0)
            buf.newline();
        if (!printable_strict_local_response_table(mod, internal_propagation)) {
            // Forged metadata must remain visible without using its count as an
            // array bound or touching any possibly-null string storage.
            buf.put_cstr("strict_local_response_table: <invalid>");
            buf.newline();
        } else {
            buf.put_cstr("strict_local_response_policies: ");
            buf.put_u32(mod.strict_local_response_policy_count);
            buf.newline();
            for (range_int<0, __int128_t{UINT32_MAX} + 1> i;
                 i < mod.strict_local_response_policy_count;
                 ++i) {
                const auto& policy = mod.strict_local_response_policies[i.index()];
                buf.put_cstr("  local_response#");
                const auto slot = i.min(range_constant<UINT32_MAX - 1>());
                buf.put_i64((slot + range_constant<1>()).value());
                buf.put_cstr(": version=");
                buf.put_cstr(strict_local_response_version_name(policy.version));
                buf.put_cstr(", status=");
                buf.put_u32(policy.status_code);
                buf.put_cstr(", reason=");
                print_quoted_str(buf, policy.reason);
                buf.put_cstr(", server=");
                print_quoted_str(buf, policy.server);
                buf.put_cstr(", content_type=");
                print_quoted_str(buf, policy.content_type);
                buf.put_cstr(", date=");
                buf.put_cstr(strict_local_response_date_name(policy.date));
                buf.put_cstr(", connection=");
                buf.put_cstr(strict_local_response_connection_name(policy.connection));
                buf.put_cstr(", head_mode=");
                buf.put_cstr(strict_local_response_head_mode_name(policy.head_mode));
                buf.put_cstr(", header_order=");
                buf.put_cstr(strict_local_response_header_order_name(policy.header_order));
                buf.put_cstr(", body=");
                print_redirect_body(buf, policy.body);
                buf.newline();
            }
            bool has_pre_route = false;
            for (::safecpp::range_int<1, __int128_t{kStrictLocalResponseMethodSlots} + 1> slot;
                 slot < kStrictLocalResponseMethodSlots;
                 ++slot)
                has_pre_route |= mod.pre_route_policy_ids[slot.index()] != 0;
            if (has_pre_route) {
                buf.put_cstr("pre_route:");
                buf.newline();
                for (::safecpp::range_int<1, __int128_t{kStrictLocalResponseMethodSlots} + 1> slot;
                     slot < kStrictLocalResponseMethodSlots;
                     ++slot) {
                    if (mod.pre_route_policy_ids[slot.index()] == 0) continue;
                    buf.put_cstr("  ");
                    buf.put_cstr(unmatched_method_name(slot.to<unsigned>()));
                    buf.put_cstr(" -> local_response#");
                    buf.put_u32(mod.pre_route_policy_ids[slot.index()]);
                    buf.newline();
                }
            }
            buf.put_cstr("unmatched:");
            buf.newline();
            for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> slot;
                 slot < kStrictLocalResponseMethodSlots;
                 ++slot) {
                if (mod.unmatched_policy_ids[slot.index()] == 0) continue;
                buf.put_cstr("  ");
                buf.put_cstr(unmatched_method_name(slot.to<unsigned>()));
                buf.put_cstr(" -> local_response#");
                buf.put_u32(mod.unmatched_policy_ids[slot.index()]);
                buf.newline();
            }
            if (mod.exact_strict_local_response_binding_count != 0) {
                buf.put_cstr("exact:");
                buf.newline();
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
                     i < mod.exact_strict_local_response_binding_count;
                     ++i) {
                    const auto& binding = mod.exact_strict_local_response_bindings[i.index()];
                    buf.put_cstr("  ");
                    buf.put_cstr(unmatched_method_name(binding.method));
                    buf.put_cstr(" ");
                    if (binding.path_view == ExactPathView::SlashNormalized)
                        buf.put_cstr("slash_normalized ");
                    print_quoted_str(buf, Str{binding.path, binding.path_len});
                    buf.put_cstr(" -> local_response#");
                    buf.put_u32(binding.policy_id);
                    buf.newline();
                }
            }
        }
    }
    if (mod.redirect_policy_count != 0) {
        if (mod.func_count != 0 || mod.response_policy_count != 0 ||
            mod.failure_policy_count != 0 || has_unmatched_metadata)
            buf.newline();
        buf.put_cstr("redirect_policies: ");
        buf.put_u32(mod.redirect_policy_count);
        buf.newline();
        for (range_int<0, __int128_t{UINT32_MAX} + 1> i; i < mod.redirect_policy_count; ++i) {
            const auto& policy = mod.redirect_policies[i.index()];
            buf.put_cstr("  redirect_policy#");
            const auto slot = i.min(range_constant<UINT32_MAX - 1>());
            buf.put_i64((slot + range_constant<1>()).value());
            buf.put_cstr(": scheme=");
            print_redirect_scheme(buf, policy.scheme);
            buf.put_cstr(", authority=");
            print_redirect_authority(buf, policy.authority);
            buf.put_cstr(", port=");
            print_redirect_port(buf, policy.port);
            buf.put_cstr(", path=");
            print_redirect_path(buf, policy.path);
            buf.put_cstr(", query=");
            print_redirect_query(buf, policy.query);
            buf.put_cstr(", date=");
            print_redirect_date(buf, policy.date);
            buf.put_cstr(", connection=");
            print_redirect_connection(buf, policy.connection);
            buf.put_cstr(", header_order=");
            print_redirect_header_order(buf, policy.header_order);
            buf.put_cstr(", status=");
            buf.put_u32(policy.status_code);
            buf.put_cstr(", reason=");
            print_quoted_str(buf, policy.reason);
            buf.put_cstr(", server=");
            print_quoted_str(buf, policy.server);
            buf.put_cstr(", content_type=");
            print_quoted_str(buf, policy.content_type);
            buf.put_cstr(", static_authority=");
            print_quoted_str(buf, policy.static_authority);
            buf.put_cstr(", target_path=");
            print_quoted_str(buf, policy.target_path);
            buf.put_cstr(", body=");
            print_redirect_body(buf, policy.body);
            buf.newline();
        }
    }
    buf.flush();
}

void print_module(PrintBuf& buf, const Module& mod) {
    print_module_impl(buf, mod, false);
}

void print_module_for_internal_propagation(PrintBuf& buf, const Module& mod) {
    print_module_impl(buf, mod, true);
}

}  // namespace rir
}  // namespace rut
