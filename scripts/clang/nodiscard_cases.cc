void side_effect();
[[nodiscard]] int result();

// expected-warning@+1 {{non-void functions require [[nodiscard]]}}
void* address();

struct Object {
    Object();
    ~Object();
    [[nodiscard]] bool ready() const;
    // expected-warning@+1 {{non-void functions require [[nodiscard]]}}
    int value() const;
};

template <typename T>
void update(T*);

template <typename T>
// expected-warning@+1 {{non-void functions require [[nodiscard]]}}
T* ref(T* ptr) {
    return ptr;
}

template <typename T>
// expected-warning@+1 {{non-void functions require [[nodiscard]]}}
T identity(T value) {
    return value;
}

[[nodiscard]] int use() {
    return identity(7);
}

struct [[nodiscard]] Status {};
[[nodiscard]] Status make_status();

void discard_results(const Object& object, bool condition) {
    // expected-warning@+1 {{void cast discards a [[nodiscard]] result}}
    (void)result();
    // expected-warning@+1 {{void cast discards a [[nodiscard]] result}}
    static_cast<void>(object.ready());
    // expected-warning@+1 {{void cast discards a [[nodiscard]] result}}
    (void)(condition ? result() : 0);
    // expected-warning@+1 {{void cast discards a [[nodiscard]] result}}
    (void)(side_effect(), result());
    // expected-warning@+1 {{void cast discards a [[nodiscard]] result}}
    (void)make_status();
    // expected-warning@+1 {{void cast discards a [[nodiscard]] result}}
    (void)Status{};
    (void)side_effect();
    (void)condition;
}

using Length = unsigned;
enum class Phase { Ready };
using MutableLength = Length&;

// expected-warning@+1 {{use a pointer for a mutable scalar parameter}}
void consume(MutableLength length);
// expected-warning@+1 {{use a pointer for a mutable scalar parameter}}
void advance(Phase& phase);
// expected-warning@+1 {{use a pointer for a mutable scalar parameter}}
void next(char*& cursor);

void consume(Length* length);
void read(const Length& length);
void copy(Length length);
void reset(Object& object);
[[nodiscard]] Phase& operator++(Phase& phase);
void move(Object&& object);

template <typename T>
// expected-warning@+1 {{use a pointer for a mutable scalar parameter}}
void update_value(T& value) {
    value = {};
}

void exercise_template(Length* length) {
    update_value(*length);
}

// Conventional self-returning counter mutations may discard their old/current value.
struct MethodCounter {
    MethodCounter& operator++();
    MethodCounter operator++(int);
    MethodCounter& operator--();
    MethodCounter operator--(int);
};
struct FreeCounter {};
FreeCounter& operator++(FreeCounter&);
FreeCounter operator++(FreeCounter&, int);
FreeCounter& operator--(FreeCounter&);
FreeCounter operator--(FreeCounter&, int);
void discard_counter_values(MethodCounter& method, FreeCounter& free) {
    ++method;
    method++;
    --method;
    method--;
    ++free;
    free++;
    --free;
    free--;
}
struct CounterStatus {};
struct StatusCounter {
    // expected-warning@+1 {{non-void functions require [[nodiscard]]}}
    bool operator++();
    // expected-warning@+1 {{non-void functions require [[nodiscard]]}}
    CounterStatus operator--(int);
};
struct FunctionalCounter {
    // expected-warning@+1 {{non-void functions require [[nodiscard]]}}
    FunctionalCounter operator++() const;
    // expected-warning@+1 {{non-void functions require [[nodiscard]]}}
    FunctionalCounter operator--(int) const;
};
struct ByValueCounter {};
// expected-warning@+1 {{non-void functions require [[nodiscard]]}}
ByValueCounter operator++(ByValueCounter);
// expected-warning@+1 {{non-void functions require [[nodiscard]]}}
ByValueCounter operator--(const ByValueCounter&, int);

template <typename T>
struct TemplateMethodCounter {
    TemplateMethodCounter& operator++();
    TemplateMethodCounter operator++(int);
    TemplateMethodCounter& operator--();
    TemplateMethodCounter operator--(int);
};
void discard_template_counter_values(TemplateMethodCounter<int>& value) {
    ++value;
    value++;
    --value;
    value--;
}
struct ExplicitCheckedCounter {
    [[nodiscard]] ExplicitCheckedCounter& operator++();
};
void explicit_counter_result_still_checked(ExplicitCheckedCounter& value) {
    // expected-warning@+1 {{ignoring return value of function declared with 'nodiscard' attribute}}
    value.operator++();
    // expected-warning@+1 {{void cast discards a [[nodiscard]] result}}
    (void)value.operator++();
}

struct ExplicitObjectCounter {
    ExplicitObjectCounter& operator++(this ExplicitObjectCounter&);
    ExplicitObjectCounter operator++(this ExplicitObjectCounter&, int);
};
struct ConstObjectCounter {
    // expected-warning@+1 {{non-void functions require [[nodiscard]]}}
    ConstObjectCounter operator++(this const ConstObjectCounter&);
};
struct ValueObjectCounter {
    // expected-warning@+1 {{non-void functions require [[nodiscard]]}}
    ValueObjectCounter operator++(this ValueObjectCounter);
};
