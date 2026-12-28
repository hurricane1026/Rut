using Count = unsigned;

unsigned widen(unsigned short n) {
    return n;
}
Count construct(Count n) {
    return Count{n};
}

Count named_cast(int n) {
    // expected-warning@+1 {{static_cast is prohibited}}
    return static_cast<Count>(n);
}

Count c_cast(int n) {
    // expected-warning@+1 {{C-style casts are prohibited}}
    return (Count)n;
}

void discard(int n) {
    // expected-warning@+1 {{C-style casts are prohibited}}
    (void)n;
}

template <typename T>
T dependent(int n) {
    // expected-warning@+1 {{static_cast is prohibited}}
    return static_cast<T>(n);
}

#define CAST_COUNT(n) ((Count)(n))  // expected-warning {{C-style casts are prohibited}}
Count macro_user(int n) {
    return CAST_COUNT(n);
}

#define CAST_NAME static_##cast
Count pasted_macro_user(int n) {
    // expected-warning@+1 {{static_cast is prohibited}}
    return CAST_NAME<Count>(n);
}

using i64 = long long;
using u64 = unsigned long long;
constexpr i64 kSlice = 16384;
constexpr i64 kPayload = 16360;
// expected-warning@+1 {{narrowing numeric functional casts are prohibited}}
constexpr Count kHeader = Count{kSlice - kPayload};
// expected-warning@+2 {{narrowing numeric functional casts are prohibited}}
Count narrow_paren(i64 value) {
    return Count(value);
}
// expected-warning@+2 {{narrowing numeric functional casts are prohibited}}
Count narrow_alias(u64 value) {
    return Count(value);
}
// expected-warning@+2 {{narrowing numeric functional casts are prohibited}}
float narrow_float(double value) {
    return float(value);
}
// expected-warning@+2 {{narrowing numeric functional casts are prohibited}}
int narrow_float_to_int(double value) {
    return int(value);
}
constexpr Count kZero = Count{0};
constexpr Count kAsciiZero = Count{'0'};
constexpr i64 kOne = i64{1};
Count same_width(Count value) {
    return Count{value};
}
i64 widen_signed(int value) {
    // expected-warning@+1 {{widening runtime integer functional casts are prohibited}}
    return i64(value);
}
int widen_braced(unsigned char value) {
    // expected-warning@+1 {{widening runtime integer functional casts are prohibited}}
    return int{value};
}
int ordinary_initialization(unsigned char value) {
    const int widened{value};
    return widened;
}
constexpr unsigned char kByte = 12;
constexpr int kWidened = int{kByte};
struct Box {
    explicit Box(i64) {}
};
Box class_constructor(i64 value) {
    return Box(value);
}

enum class SmallMode : unsigned char { Off = 0, On = 1 };

Count lambda_named_cast(int value) {
    auto fn = [value]() {
        // expected-warning@+1 {{static_cast is prohibited}}
        return static_cast<Count>(value);
    };
    return fn();
}

unsigned char c_style_in_conditional(bool flag, int a, int b) {
    // expected-warning@+1 {{C-style casts are prohibited}}
    return flag ? (unsigned char)a : 0;
}

unsigned same_type_constexpr() {
    constexpr unsigned kVal = unsigned{7};
    return kVal;
}
