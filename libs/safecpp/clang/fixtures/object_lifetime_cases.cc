#include "safecpp/object_lifetime.h"

#include <cstddef>
#include <cstring>
#include <typeinfo>

extern "C" {
void bzero(void*, size_t);
void bcopy(const void*, void*, size_t);
}

namespace lifetime_cases {

struct TrivialHeader {
    safecpp::u32 magic;
    safecpp::u32 length;
};

struct alignas(8) AlignedHeader {
    safecpp::u64 id;
    safecpp::u64 flags;
};

struct NonTrivialOwner {
    int fd = -1;
    ~NonTrivialOwner() {}
};

struct PolymorphicBase {
    virtual ~PolymorphicBase() = default;
    int tag = 0;
};

struct BufferHolder {
    alignas(8) unsigned char aligned[16];
    unsigned char small[4];
};

struct ArrayHolder {
    int arr[4];
    int scalar;
};

struct Agg {
    int x;
};

struct DefaultedDtorAgg {
    int x;
    ~DefaultedDtorAgg() = default;
};

struct UserDtorAgg {
    int x;
    ~UserDtorAgg() {}
};

struct DelDtorAgg {
    int x;
    ~DelDtorAgg() = delete;
};

struct NonAggCodex {
    int x;
    NonAggCodex(int v) : x(v) {}
    NonAggCodex(const NonAggCodex&) = delete;
    NonAggCodex(NonAggCodex&&) = delete;
    NonAggCodex& operator=(const NonAggCodex&) = default;
};

struct NonAggTrivDefault {
    int x;
    NonAggTrivDefault() = default;
    NonAggTrivDefault(int v) : x(v) {}
    NonAggTrivDefault(const NonAggTrivDefault&) = delete;
    NonAggTrivDefault(NonAggTrivDefault&&) = delete;
};

struct NonAggTrivCopy {
    int x;
    NonAggTrivCopy(int v) : x(v) {}
    NonAggTrivCopy(const NonAggTrivCopy&) = default;
    NonAggTrivCopy(NonAggTrivCopy&&) = delete;
};

struct NonAggTrivMove {
    int x;
    NonAggTrivMove(int v) : x(v) {}
    NonAggTrivMove(const NonAggTrivMove&) = delete;
    NonAggTrivMove(NonAggTrivMove&&) = default;
};

struct NonAggDelDtor {
    int x;
    NonAggDelDtor() = default;
    ~NonAggDelDtor() = delete;
};

struct NonAggUserDtor {
    int x;
    NonAggUserDtor() = default;
    ~NonAggUserDtor() {}
};

struct NonAggUserDefault {
    int x;
    NonAggUserDefault() : x(0) {}
    NonAggUserDefault(const NonAggUserDefault&) = delete;
    NonAggUserDefault(NonAggUserDefault&&) = delete;
};

template <typename T>
struct ConstrainedCtor {
    int x;
    ConstrainedCtor(int v) : x(v) {}
    ConstrainedCtor() requires (sizeof(T) > 100) = default;
    ConstrainedCtor(const ConstrainedCtor&) = delete;
    ConstrainedCtor(ConstrainedCtor&&) = delete;
};

struct PrivDefaultNonCopy {
    int x;
    PrivDefaultNonCopy(const PrivDefaultNonCopy&) = delete;
    PrivDefaultNonCopy(PrivDefaultNonCopy&&) = delete;
private:
    PrivDefaultNonCopy() = default;
};

class OuterNotIL {
    PrivDefaultNonCopy p;
};

struct OuterBaseNotIL : private PrivDefaultNonCopy {};

struct ProtectedBaseOK {
    int x;
    ProtectedBaseOK(const ProtectedBaseOK&) = delete;
    ProtectedBaseOK(ProtectedBaseOK&&) = delete;
protected:
    ProtectedBaseOK() = default;
};

struct OuterProtBaseIL : private ProtectedBaseOK {};

// Opaque C callback void* context casts must NOT trigger false positives.
NonTrivialOwner* good_c_callback_void_ctx(void* user_ctx, const void* cuser_ctx) {
    auto* a = reinterpret_cast<NonTrivialOwner*>(user_ctx);
    auto* b = (NonTrivialOwner*)user_ctx;
    auto* c = static_cast<NonTrivialOwner*>(user_ctx);
    const auto* d = static_cast<const NonTrivialOwner*>(cuser_ctx);
    (void)d;
    return a ? a : (b ? b : c);
}

void good_implicit_lifetime_casts() {
    alignas(16) unsigned char buf[64]{};
    using AggPair = Agg[2];
    using IntPair = int[2];

    (void)reinterpret_cast<int*>(buf);
    (void)reinterpret_cast<IntPair*>(buf);
    (void)reinterpret_cast<Agg*>(buf);
    (void)reinterpret_cast<AggPair*>(buf);
    (void)reinterpret_cast<DefaultedDtorAgg*>(buf);
    (void)reinterpret_cast<DelDtorAgg*>(buf);
    (void)reinterpret_cast<NonAggTrivDefault*>(buf);
    (void)reinterpret_cast<NonAggTrivCopy*>(buf);
    (void)reinterpret_cast<NonAggTrivMove*>(buf);
    (void)reinterpret_cast<OuterProtBaseIL*>(buf);
}

void bad_implicit_lifetime_casts() {
    alignas(16) unsigned char buf[64]{};
    using BadPair = NonAggCodex[2];

    // expected-warning@+1 {{[lifetime] raw storage cast to non-implicit-lifetime type}}
    (void)reinterpret_cast<NonAggCodex*>(buf);
    // expected-warning@+1 {{[lifetime] raw storage cast to non-implicit-lifetime type}}
    (void)reinterpret_cast<BadPair*>(buf);
    // expected-warning@+1 {{[lifetime] raw storage cast to non-implicit-lifetime type}}
    (void)reinterpret_cast<NonAggDelDtor*>(buf);
    // expected-warning@+1 {{[lifetime] raw storage cast to non-implicit-lifetime type}}
    (void)reinterpret_cast<UserDtorAgg*>(buf);
    // expected-warning@+1 {{[lifetime] raw storage cast to non-implicit-lifetime type}}
    (void)reinterpret_cast<NonAggUserDtor*>(buf);
    // expected-warning@+1 {{[lifetime] raw storage cast to non-implicit-lifetime type}}
    (void)reinterpret_cast<NonAggUserDefault*>(buf);
    (void)sizeof(ConstrainedCtor<int>);
    // expected-warning@+1 {{[lifetime] raw storage cast to non-implicit-lifetime type}}
    (void)reinterpret_cast<ConstrainedCtor<int>*>(buf);
    // expected-warning@+1 {{[lifetime] raw storage cast to non-implicit-lifetime type}}
    (void)reinterpret_cast<OuterNotIL*>(buf);
    // expected-warning@+1 {{[lifetime] raw storage cast to non-implicit-lifetime type}}
    (void)reinterpret_cast<OuterBaseNotIL*>(buf);
}

void array_subscript_and_pointer_offset_cases(ArrayHolder& ah, int* raw_ptr, int dyn_idx) {
    int dst[4]{};  // expected-note 2 {{array 'dst' declared here}}
    int src[4]{1, 2, 3, 4};

    // Valid remaining-extent copies via &arr[k], arr + k, k + arr, &s.arr[k], &s.arr, &s.scalar.
    std::memcpy(&dst[0], &src[0], sizeof(dst));
    std::memcpy(&dst[2], &src[0], 2 * sizeof(int));
    std::memcpy(dst + 2, 2 + src, 2 * sizeof(int));
    std::memcpy(&dst[0] + 2, src + 2, 2 * sizeof(int));
    std::memcpy(&dst[4], &src[0], 0);
    std::memcpy(&ah.arr[0], &src[0], sizeof(ah.arr));
    std::memcpy(&ah.arr, &src[0], sizeof(ah.arr));
    std::memcpy(&ah.scalar, &src[0], sizeof(int));

    // Unknown capacities must not falsely trigger sizeof(elem) warnings.
    std::memcpy(&raw_ptr[0], &src[0], sizeof(src));
    std::memcpy(&dst[dyn_idx], &src[0], sizeof(int));
    // expected-warning@+1 {{array index 5 is past the end of the array}}
    std::memcpy(&dst[5], &src[0], sizeof(int));
    // expected-warning@+1 {{array index -1 is before the beginning of the array}}
    std::memcpy(&dst[-1], &src[0], sizeof(int));
    int matrix[2][4]{};
    std::memcpy(&matrix[0][0], &src[0], sizeof(src));
    std::memcpy(reinterpret_cast<unsigned char*>(dst) + 2, src, 14);

    // Exact overruns past remaining constant-array extent or scalar size.
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    std::memcpy(&dst[2], &src[0], 3 * sizeof(int));
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds source storage}}
    std::memcpy(&dst[0], &src[2], 3 * sizeof(int));
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    std::memcpy(dst + 2, src, 3 * sizeof(int));
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    std::memcpy(2 + dst, src, 3 * sizeof(int));
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    std::memcpy(&dst[4], src, 1);
    // expected-warning@+2 {{[lifetime] bytewise operation size exceeds destination storage}}
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds source storage}}
    std::memcpy(&dst[0], &src[0], sizeof(dst) + sizeof(int));
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    std::memcpy(&ah.arr[2], &src[0], 3 * sizeof(int));
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    std::memcpy(&ah.scalar, &src[0], 2 * sizeof(int));
}

void good_trivial_byte_ops(BufferHolder& holder) {
    TrivialHeader a{1, 2}, b{0, 0};
    std::memcpy(&b, &a, sizeof(TrivialHeader));
    std::memmove(&b, &a, sizeof(TrivialHeader));
    std::memset(&b, 0, sizeof(TrivialHeader));
    __builtin_memcpy(&b, &a, sizeof(TrivialHeader));
    bzero(&b, sizeof(TrivialHeader));
    bcopy(&a, &b, sizeof(TrivialHeader));

    alignas(TrivialHeader) safecpp::u8 aligned_buf[sizeof(TrivialHeader)]{};
    auto* p = reinterpret_cast<TrivialHeader*>(aligned_buf);
    auto* p_static = static_cast<TrivialHeader*>(static_cast<void*>(aligned_buf));
    auto* typed_via_void = static_cast<TrivialHeader*>(static_cast<void*>(&a));
    (void)p;
    (void)p_static;
    (void)typed_via_void;

    // Aligned offset inside an aligned byte buffer is accepted.
    alignas(8) std::byte std_bytes[24]{};
    auto* at_zero = reinterpret_cast<AlignedHeader*>(std_bytes);
    auto* at_eight = reinterpret_cast<AlignedHeader*>(std_bytes + 8);
    const auto* cat_eight =
        static_cast<const AlignedHeader*>(static_cast<const void*>(std_bytes + 8));
    (void)at_zero;
    (void)at_eight;
    (void)cat_eight;

    auto* holder_hdr = reinterpret_cast<AlignedHeader*>(holder.aligned);
    (void)holder_hdr;

    auto* safe = safecpp::try_start_lifetime_as<TrivialHeader>(aligned_buf, sizeof(aligned_buf));
    (void)safe;

    safecpp::typed_slot<NonTrivialOwner> slot;
    if (slot.try_emplace(NonTrivialOwner{42})) {
        (void)slot.try_get();
        (void)slot.try_destroy();
    }
}

template <typename T>
void template_copy(T& dst, const T& src) {
    // expected-warning@+1 {{[lifetime] bytewise copy of non-trivially-copyable type}}
    std::memcpy(&dst, &src, sizeof(T));
}

void instantiate_template_copy() {
    TrivialHeader ta{1, 2}, tb{3, 4};
    template_copy(ta, tb);  // Trivial: clean!
    NonTrivialOwner na{1}, nb{2};
    template_copy(na, nb);  // Non-trivial: flagged!
}

void bad_nontrivial_byte_ops() {
    NonTrivialOwner a{1}, b{2};
    // expected-warning@+1 {{[lifetime] bytewise copy of non-trivially-copyable type}}
    std::memcpy(&b, &a, sizeof(NonTrivialOwner));
    // expected-warning@+1 {{[lifetime] bytewise copy of non-trivially-copyable type}}
    std::memmove(&b, &a, sizeof(NonTrivialOwner));
    // expected-warning@+1 {{[lifetime] bytewise copy of non-trivially-copyable type}}
    __builtin_memcpy(&b, &a, sizeof(NonTrivialOwner));
    // expected-warning@+1 {{[lifetime] bytewise copy of non-trivially-copyable type}}
    bcopy(&a, &b, sizeof(NonTrivialOwner));
    // expected-warning@+1 {{[lifetime] bytewise fill of non-trivially-copyable or polymorphic type}}
    std::memset(&b, 0, sizeof(NonTrivialOwner));
    // expected-warning@+1 {{[lifetime] bytewise fill of non-trivially-copyable or polymorphic type}}
    bzero(&b, sizeof(NonTrivialOwner));
    // Casting through void* does not bypass the gate.
    // expected-warning@+1 {{[lifetime] bytewise copy of non-trivially-copyable type}}
    std::memcpy(static_cast<void*>(&b), static_cast<const void*>(&a), sizeof(NonTrivialOwner));

    PolymorphicBase poly;
    // expected-warning@+1 {{[lifetime] bytewise fill of non-trivially-copyable or polymorphic type}}
    std::memset(&poly, 0, sizeof(PolymorphicBase));
}

void bad_overrun_byte_ops(BufferHolder& holder) {
    TrivialHeader a{1, 2}, b{0, 0};
    // expected-warning@+2 {{[lifetime] bytewise operation size exceeds destination storage}}
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds source storage}}
    std::memcpy(&b, &a, sizeof(TrivialHeader) + 4);
    safecpp::u8 small[4]{};
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    std::memset(small, 0, 8);
    // Member array overrun + reversed bcopy argument order.
    safecpp::u8 eight[8]{};
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    bcopy(eight, holder.small, 8);
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds source storage}}
    bcopy(holder.small, eight, 8);
}

void bad_raw_storage_casts(BufferHolder& holder) {
    alignas(NonTrivialOwner) unsigned char raw_owner[sizeof(NonTrivialOwner)]{};
    // expected-warning@+1 {{[lifetime] raw storage cast to non-implicit-lifetime type}}
    auto* owner = reinterpret_cast<NonTrivialOwner*>(raw_owner);
    (void)owner;

    // Routing raw byte array through void* must still be rejected.
    // expected-warning@+1 {{[lifetime] raw storage cast to non-implicit-lifetime type}}
    auto* owner_via_void = reinterpret_cast<NonTrivialOwner*>(static_cast<void*>(raw_owner));
    (void)owner_via_void;
    // expected-warning@+1 {{[lifetime] raw storage cast to non-implicit-lifetime type}}
    auto* owner_static_void = static_cast<NonTrivialOwner*>(static_cast<void*>(raw_owner));
    (void)owner_static_void;
    // expected-warning@+2 {{[lifetime] raw storage cast to non-implicit-lifetime type}}
    const auto* cowner_static_void =
        static_cast<const NonTrivialOwner*>(static_cast<const void*>(raw_owner));
    (void)cowner_static_void;

    unsigned char unaligned[sizeof(TrivialHeader)]{};
    // expected-warning@+1 {{[lifetime] raw storage cast from under-aligned storage to}}
    auto* hdr = reinterpret_cast<TrivialHeader*>(unaligned);
    (void)hdr;
    // expected-warning@+1 {{[lifetime] raw storage cast from under-aligned storage to}}
    auto* hdr_static_void = static_cast<TrivialHeader*>(static_cast<void*>(unaligned));
    (void)hdr_static_void;

    // Unaligned constant offset inside an aligned buffer.
    alignas(8) unsigned char aligned_big[32]{};
    // expected-warning@+1 {{[lifetime] raw storage cast from under-aligned storage to}}
    auto* misaligned_off = reinterpret_cast<AlignedHeader*>(aligned_big + 1);
    (void)misaligned_off;
    // expected-warning@+1 {{[lifetime] raw storage cast from under-aligned storage to}}
    auto* misaligned_static_off = static_cast<AlignedHeader*>(static_cast<void*>(aligned_big + 1));
    (void)misaligned_static_off;
    // expected-warning@+1 {{[lifetime] raw storage cast from under-aligned storage to}}
    auto* misaligned_sub = reinterpret_cast<AlignedHeader*>(&aligned_big[2]);
    (void)misaligned_sub;

    // Aligned offset but insufficient remaining bytes.
    // expected-warning@+1 {{[lifetime] raw storage cast from undersized storage to}}
    auto* tail_too_small = reinterpret_cast<AlignedHeader*>(aligned_big + 24);
    (void)tail_too_small;
    // expected-warning@+1 {{[lifetime] raw storage cast from undersized storage to}}
    auto* tail_static_small = static_cast<AlignedHeader*>(static_cast<void*>(aligned_big + 24));
    (void)tail_static_small;

    alignas(TrivialHeader) unsigned char undersized[sizeof(TrivialHeader) - 1]{};
    // expected-warning@+1 {{[lifetime] raw storage cast from undersized storage to}}
    auto* small_hdr = (TrivialHeader*)undersized;
    (void)small_hdr;
    // expected-warning@+1 {{[lifetime] raw storage cast from undersized storage to}}
    auto* small_static_hdr = static_cast<TrivialHeader*>(static_cast<void*>(undersized));
    (void)small_static_hdr;
    // expected-warning@+2 {{[lifetime] raw storage cast from undersized storage to}}
    const auto* csmall_static_hdr =
        static_cast<const TrivialHeader*>(static_cast<const void*>(undersized));
    (void)csmall_static_hdr;

    // Member byte array undersized.
    // expected-warning@+1 {{[lifetime] raw storage cast from undersized storage to}}
    auto* member_small = reinterpret_cast<TrivialHeader*>(holder.small);
    (void)member_small;
    // expected-warning@+1 {{[lifetime] raw storage cast from undersized storage to}}
    auto* member_static_small = static_cast<TrivialHeader*>(static_cast<void*>(holder.small));
    (void)member_static_small;
}

struct ByteContainer {
    unsigned char& operator[](size_t);
};

unsigned char& get_byte_ref();
void side_effect();

void indirect_lvalue_storage_capacity_cases(unsigned char* dst, unsigned char* dst2,
                                            unsigned char& byte_ref, TrivialHeader& hdr_ref,
                                            const unsigned char* src, ByteContainer& buf,
                                            bool cond) {
    // Unknown capacities through indirect lvalues must not falsely fall back to sizeof(elem).
    __builtin_memcpy(&*dst, src, 16);
    __builtin_memcpy(&buf[0], src, 16);
    __builtin_memcpy(&get_byte_ref(), src, 16);
    __builtin_memcpy(&byte_ref, src, 16);
    unsigned char& bound_ptr_ref = *dst;
    __builtin_memcpy(&bound_ptr_ref, src, 16);
    __builtin_memcpy(&(cond ? *dst : *dst2), src, 16);
    __builtin_memcpy(&(side_effect(), *dst), src, 16);
    __builtin_memcpy(&const_cast<unsigned char&>(*dst), src, 16);

    // Known array/object capacities through `&*` or non-byte refs must still catch overruns.
    unsigned char arr[8]{};
    __builtin_memcpy(&*(arr + 4), src, 4);
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    __builtin_memcpy(&*arr, src, 16);
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    __builtin_memcpy(&*(arr + 4), src, 8);
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    __builtin_memcpy(&(cond ? *arr : *arr), src, 16);
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    __builtin_memcpy(&(side_effect(), *arr), src, 16);
    unsigned char small_byte = 0;
    unsigned char& bound_local_ref = small_byte;
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    __builtin_memcpy(&bound_local_ref, src, 4);
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    __builtin_memcpy(&hdr_ref, src, sizeof(TrivialHeader) + 4);
    unsigned char a4[4]{};
    __builtin_memcpy(&(cond ? *dst : *a4), src, 16);
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    __builtin_memcpy(&(cond ? *arr : *a4), src, 16);
    // Valid size within max of branches is not falsely rejected.
    __builtin_memcpy(&(cond ? *arr : *a4), src, 8);

    // `__builtin_addressof` follows the same capacity rules as `&`.
    __builtin_memcpy(__builtin_addressof(*dst), src, 16);
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    __builtin_memcpy(__builtin_addressof(hdr_ref), src, sizeof(TrivialHeader) + 4);
    // expected-warning@+1 {{[lifetime] bytewise operation size exceeds destination storage}}
    __builtin_memcpy(__builtin_addressof(*arr), src, 16);
}

template <typename T>
concept UnevaluatedMemcpyConcept = requires {
    __builtin_memcpy(static_cast<T*>(nullptr), static_cast<const T*>(nullptr), sizeof(T));
};

void unevaluated_and_discarded_lifetime_cases(NonTrivialOwner& dst, const NonTrivialOwner& src,
                                              unsigned char* raw) {
    // Exact Codex case and all other unevaluated operand forms must stay clean.
    using CopyRet = decltype(__builtin_memcpy(static_cast<NonTrivialOwner*>(nullptr),
                                              static_cast<const NonTrivialOwner*>(nullptr),
                                              sizeof(NonTrivialOwner)));
    using CastRet = decltype(reinterpret_cast<AlignedHeader*>(raw + 1));
    using TypeOfRet = __typeof__(__builtin_memcpy(static_cast<NonTrivialOwner*>(nullptr),
                                                  static_cast<const NonTrivialOwner*>(nullptr),
                                                  sizeof(NonTrivialOwner)));
    (void)static_cast<CopyRet*>(nullptr);
    (void)static_cast<CastRet*>(nullptr);
    (void)static_cast<TypeOfRet*>(nullptr);

    constexpr size_t copy_size = sizeof(__builtin_memcpy(
        static_cast<NonTrivialOwner*>(nullptr), static_cast<const NonTrivialOwner*>(nullptr),
        sizeof(NonTrivialOwner)));
    constexpr bool copy_noexcept = noexcept(__builtin_memcpy(
        static_cast<NonTrivialOwner*>(nullptr), static_cast<const NonTrivialOwner*>(nullptr),
        sizeof(NonTrivialOwner)));
    constexpr bool copy_requires = requires {
        __builtin_memcpy(static_cast<NonTrivialOwner*>(nullptr),
                         static_cast<const NonTrivialOwner*>(nullptr), sizeof(NonTrivialOwner));
    };
    constexpr bool copy_concept = UnevaluatedMemcpyConcept<NonTrivialOwner>;
    (void)copy_size;
    (void)copy_noexcept;
    (void)copy_requires;
    (void)copy_concept;

    (void)__builtin_constant_p(__builtin_memcpy(&dst, &src, sizeof(NonTrivialOwner)));
    (void)typeid(__builtin_memcpy(&dst, &src, sizeof(NonTrivialOwner)));

    if constexpr (false) {
        __builtin_memcpy(&dst, &src, sizeof(NonTrivialOwner));
        auto* bad_cast = reinterpret_cast<NonTrivialOwner*>(raw);
        (void)bad_cast;
    }

    if constexpr (true) {
        // expected-warning@+1 {{[lifetime] bytewise copy of non-trivially-copyable type}}
        __builtin_memcpy(&dst, &src, sizeof(NonTrivialOwner));
    }

    // Evaluated runtime copy right next to unevaluated uses is still rejected.
    // expected-warning@+1 {{[lifetime] bytewise copy of non-trivially-copyable type}}
    __builtin_memcpy(&dst, &src, sizeof(NonTrivialOwner));
}

}  // namespace lifetime_cases
