#pragma once

#include "core/expected.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/types.h"
#include "rut/compiler/diagnostic.h"
#include "rut/runtime/mapped_array.h"
#include <utility>

namespace rut {

// Token types for the .rut language
enum class TokenType : u8 {
    // Literals
    Ident,
    StringLit,
    IntLit,
    FloatLit,
    // Duration literal: digit run + unit suffix (ms, s, m, h). Emitted
    // only when the suffix follows the digits with no whitespace.
    // Value and unit both live in `text`; parser does the conversion.
    DurLit,

    // Keywords
    KwFunc,
    KwLet,
    KwVar,
    KwConst,
    KwGuard,
    KwCase,
    KwError,
    KwProtocol,
    KwImpl,
    KwVariant,
    KwStruct,
    KwRoute,
    KwMatch,
    KwIf,
    KwElse,
    KwFor,
    KwIn,
    KwReturn,
    KwRespond,
    KwUpstream,
    KwDownstream,
    KwListen,
    KwTls,
    KwDefaults,
    KwForward,
    KwWebsocket,
    KwImport,
    KwPackage,
    KwUsing,
    KwAs,
    KwWhere,
    KwFire,
    KwNotify,
    KwDefer,
    KwSubmit,
    KwWait,
    KwTimer,
    KwInit,
    KwShutdown,
    KwFirewall,
    KwThrottle,
    KwPer,
    KwNil,
    KwTrue,
    KwFalse,

    // HTTP methods
    KwGet,
    KwPost,
    KwPut,
    KwDelete,
    KwPatch,
    KwHead,
    KwOptions,

    // Regex literal
    RegexLit,  // re"pattern"

    // Symbols
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Colon,
    Comma,
    Dot,
    DotDotLt,   // ..<
    DotDotDot,  // ...
    Arrow,      // => (single expression, implicit return)
    ThinArrow,  // ->
    Eq,
    EqEq,
    BangEq,
    Lt,
    Gt,
    LtEq,
    GtEq,
    Plus,
    WrappingPlus,  // &+ (wrapping integer addition)
    Minus,
    WrappingMinus,  // &- (wrapping integer subtraction)
    Star,
    WrappingStar,  // &* (wrapping integer multiplication)
    Slash,
    Percent,
    Amp,
    AmpAmp,  // && (logical and — Swift-identical)
    Pipe,
    PipePipe,  // || (logical or — Swift-identical)
    Caret,
    Tilde,
    Bang,  // ! (logical not — Swift-identical)
    Question,
    DoubleQuestion,  // ?? (null coalescing)
    At,
    DoubleStar,  // **
    Underscore,  // _

    // Special
    Eof,
    Error,
};

struct Token {
    TokenType type;
    Str text;
    u32 start;
    u32 end;
    u32 line;
    u32 col;
};

struct LexedTokens {
    // Raised to 16384 to cover 1024-route configs (kMaxRoutes = 1024) plus
    // timers, upstreams, and policy-heavy Envoy/nginx lowerings. Backing
    // storage lives in mmap-backed MappedUnique so LexedTokens itself stays
    // ~24 bytes on the stack.
    static constexpr u64 kMaxTokens = 16384;
    struct TokenBuffer {
        struct Storage {
            Token items[kMaxTokens];
        };
        MappedUnique<Storage> storage{};
        Token* data = nullptr;
        u64 len = 0;

        TokenBuffer() = default;
        TokenBuffer(const TokenBuffer&) = delete;
        [[nodiscard]] TokenBuffer& operator=(const TokenBuffer&) = delete;
        TokenBuffer(TokenBuffer&& other) noexcept
            : storage(std::move(other.storage)), data(other.data), len(other.len) {
            other.data = nullptr;
            other.len = 0;
        }
        [[nodiscard]] TokenBuffer& operator=(TokenBuffer&& other) noexcept {
            if (this != &other) {
                storage = std::move(other.storage);
                data = other.data;
                len = other.len;
                other.data = nullptr;
                other.len = 0;
            }
            return *this;
        }

        [[nodiscard]] bool init_storage() {
            if (data) return true;
            storage = make_mapped<Storage>();
            if (!storage) return false;
            data = storage->items;
            return true;
        }

        [[nodiscard]] bool push(const Token& tok) {
            range_int<0, kMaxTokens> slot;
            if (!slot.try_set(len)) return false;
            if (!init_storage()) return false;
            data[slot.index()] = tok;
            len = (slot + range_constant<1>()).to_u64();
            return true;
        }

        [[nodiscard]] bool empty() const { return len == 0; }
        [[nodiscard]] Token& back() {
            range_int<1, __int128_t{kMaxTokens} + 1> count;
            return data[count.try_set(len) ? (count - range_constant<1>()).index() : 0];
        }
        [[nodiscard]] const Token& back() const {
            range_int<1, __int128_t{kMaxTokens} + 1> count;
            return data[count.try_set(len) ? (count - range_constant<1>()).index() : 0];
        }
        using TokenArray = Token[kMaxTokens];
        [[nodiscard]] TokenArray& array() { return storage->items; }
        [[nodiscard]] const TokenArray& array() const { return storage->items; }

        [[nodiscard]] Token& operator[](i64 i) { return data[i]; }
        [[nodiscard]] const Token& operator[](i64 i) const { return data[i]; }
    };
    TokenBuffer tokens;
};

using LexResult = core::Expected<LexedTokens, Diagnostic>;

// Keep each bounded lexer result object below 256 KiB on every supported data
// model. At capacity 6144 the current LP64 sizes are 245,768 bytes for
// LexedTokens and 245,776 bytes for LexResult. lex() places both its output
// and the returned value on the call stack (~480 KiB before other
// frames/redzones), so it is only for shallow, non-recursive callers (tests,
// tools). Anything that can recurse -- nested `import` analysis re-enters the
// ~1.3 MiB analyzer frame once per level -- or that keeps tokens alive across
// analysis must use lex_mapped() so no token buffer sits in its frame.
static_assert(sizeof(LexedTokens) <= 256uz * 1024uz,
              "LexedTokens exceeds the bounded 256 KiB object size");
static_assert(sizeof(LexResult) <= 256uz * 1024uz,
              "LexResult exceeds the bounded 256 KiB object size");

LexResult lex(Str source);

// Lex `source` into caller-owned storage. Resets `out` first; on error `out`
// holds a partial token stream and must not be parsed.
FrontendResult<void> lex_into(Str source, LexedTokens& out);

// Lex `source` into an mmap-backed LexedTokens owned by `storage` (a
// one-element MappedArray, initialized here if needed). Keeps the ~160 KiB
// token buffer out of the caller's stack frame; the tokens live until
// `storage` is destroyed. mmap failure reports FrontendError::OutOfMemory.
FrontendResult<const LexedTokens*> lex_mapped(Str source, MappedArray<LexedTokens>& storage);

}  // namespace rut
