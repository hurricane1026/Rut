#include "rut/common/types.h"
#include <new>

extern "C" {
void* malloc(unsigned long);
void* calloc(unsigned long, unsigned long);
void* realloc(void*, unsigned long);
void* aligned_alloc(unsigned long, unsigned long);
void free(void*);
}

namespace rut {

struct Widget {
    i64 value = 0;
};

struct CustomPool {
    void* malloc(i64) { return nullptr; }
    void free(void*) {}
};

// Allowed: placement new inside Arena/SlicePool/SlabPool storage and member free() methods.
template <typename T>
inline T* legal_template_placement(T* storage) {
    return new (&storage[0]) T{};
}

inline Widget* legal_placement_and_pool(u8* storage, CustomPool& pool) {
    Widget* w = new (storage) Widget{42};
    (void)legal_template_placement(w);
    void* p = pool.malloc(64);
    pool.free(p);
    return w;
}

// Rejected: raw C heap allocator/deallocator calls and non-placement new/delete.
inline void bad_raw_heap() {
    // expected-warning@+1 {{runtime calls raw heap allocator/deallocator}}
    void* a = malloc(64);
    // expected-warning@+1 {{runtime calls raw heap allocator/deallocator}}
    void* b = calloc(1, 64);
    // expected-warning@+1 {{runtime calls raw heap allocator/deallocator}}
    a = realloc(a, 128);
    // expected-warning@+1 {{runtime calls raw heap allocator/deallocator}}
    void* c = aligned_alloc(64, 64);
    // expected-warning@+1 {{runtime calls raw heap allocator/deallocator}}
    free(a);
    // expected-warning@+1 {{runtime calls raw heap allocator/deallocator}}
    free(b);
    // expected-warning@+1 {{runtime calls raw heap allocator/deallocator}}
    free(c);

    // expected-warning@+1 {{runtime uses raw heap new/delete}}
    Widget* w = new Widget{1};
    // expected-warning@+1 {{runtime uses raw heap new/delete}}
    delete w;
    // expected-warning@+1 {{runtime uses raw heap new/delete}}
    Widget* arr = new Widget[2];
    // expected-warning@+1 {{runtime uses raw heap new/delete}}
    delete[] arr;
    // expected-warning@+1 {{runtime uses raw heap new/delete}}
    Widget* nt = new (std::nothrow) Widget{2};
    // expected-warning@+1 {{runtime uses raw heap new/delete}}
    delete nt;
}

template <typename T>
inline T* bad_template_new() {
    // expected-warning@+1 {{runtime uses raw heap new/delete}}
    return new T{};
}

template <typename T>
inline void bad_template_delete(T* p) {
    // expected-warning@+1 {{runtime uses raw heap new/delete}}
    delete p;
}

inline void bad_lambda_and_template_heap() {
    auto alloc = []() -> Widget* {
        // expected-warning@+1 {{runtime uses raw heap new/delete}}
        return new Widget{3};
    };
    Widget* p = alloc();
    bad_template_delete(p);
    Widget* q = bad_template_new<Widget>();
    // expected-warning@+1 {{runtime uses raw heap new/delete}}
    delete q;
}

inline Widget* legal_array_placement(void* storage) {
    return new (storage) Widget[2]{Widget{1}, Widget{2}};
}

}  // namespace rut
