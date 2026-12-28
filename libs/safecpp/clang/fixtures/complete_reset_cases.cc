#include "safecpp/complete_reset.h"

namespace reset_cases {
using Callback = void (*)(void*);

struct SAFECPP_REUSABLE Entry {
    SAFECPP_PRESERVE const int id;
    SAFECPP_GENERATION unsigned generation;
    SAFECPP_RESET_FIELD int size = 0;
    SAFECPP_RESET_CALLBACK(context) Callback callback;
    SAFECPP_RESET_FIELD void* context;
    SAFECPP_RETIRE_FIELD int fd;

    SAFECPP_RETIRES(fd) void close_old();
    SAFECPP_RETIRES(fd) void close_old_noexcept() noexcept;
    SAFECPP_RESETS(callback) SAFECPP_RESETS(context) void clear_callback();
    SAFECPP_PUBLISH void publish() const;
    void release();

    SAFECPP_ACQUIRE bool good(bool available, int length) {
        if (!available) {
            release();
            return false;
        }
        close_old();
        fd = -1;
        ++generation;
        if (length > 0) size = length;
        else size = 0;
        callback = nullptr;
        context = nullptr;
        publish();
        return true;
    }

    SAFECPP_ACQUIRE void good_void_with_noexcept_helper() {
        close_old_noexcept();
        ++generation;
        size = 0;
        clear_callback();
    }

    SAFECPP_ACQUIRE bool missing_context() {
        close_old();
        generation++;
        callback = nullptr;
        size = 0;
        // expected-warning@+1 {{publication may not reset field 'context'}}
        return true;
    }

    SAFECPP_ACQUIRE bool partial(bool overwrite) {
        close_old();
        clear_callback();
        generation += 1;
        if (overwrite) size = 1;
        // expected-warning@+1 {{publication may not reset field 'size'}}
        return true;
    }

    SAFECPP_ACQUIRE bool premature() {
        close_old();
        clear_callback();
        size = 0;
        // expected-warning@+1 {{publication may not advance field 'generation'}}
        publish();
        return false;
    }

    SAFECPP_ACQUIRE bool overwrite() {
        // expected-warning@+1 {{overwrite before retirement of field 'fd'}}
        fd = -1;
        clear_callback();
        ++generation;
        size = 1;
        // expected-warning@+1 {{publication may not retire field 'fd'}}
        return true;
    }
};

struct SAFECPP_REUSABLE Item {
    SAFECPP_RESET_FIELD int value;
    SAFECPP_PRESERVE int shard;
    void unknown();
    SAFECPP_RESETS(value) void reset_value();

    SAFECPP_ACQUIRE void other_instance(Item& other) {
        other.reset_value();
        other.value = 1;
        unknown();
    } // expected-warning {{publication may not reset field 'value'}}

    SAFECPP_ACQUIRE void preserve() {
        reset_value();
        // expected-warning@+1 {{write to preserved field 'shard'}}
        shard = 1;
    }

    SAFECPP_ACQUIRE void loop(bool again) {
        while (again) value = 1;
    } // expected-warning {{publication may not reset field 'value'}}

    SAFECPP_ACQUIRE void once(bool again) {
        do { value = 1; } while (again);
    }

    SAFECPP_ACQUIRE void failure(bool bad) {
        if (bad) throw 1;
        value = 42;
    }
};

SAFECPP_RESETS(value) void refill(Item&);
SAFECPP_PUBLISH void enqueue(const Item&);
SAFECPP_ACQUIRE bool acquire(Item& item, bool ok) {
    if (!ok) return false;
    refill(item);
    enqueue(item);
    return true;
}

SAFECPP_ACQUIRE bool stale(Item& item, bool ok) {
    item.value = item.value + 1;
    // expected-warning@+1 {{publication may not reset field 'value'}}
    return ok;
}

SAFECPP_ACQUIRE bool wrong_owner(Item& item, Item& other) {
    refill(other);
    // expected-warning@+1 {{publication may not reset field 'value'}}
    enqueue(item);
    return false;
}

struct SAFECPP_REUSABLE Incomplete {
    // expected-warning@+1 {{expected exactly one policy for field 'new_field'}}
    int new_field;
    // expected-warning@+1 {{expected exactly one policy for field 'conflict'}}
    SAFECPP_RESET_FIELD SAFECPP_PRESERVE int conflict;
    // expected-warning@+1 {{generation must be an unsigned integer}}
    SAFECPP_GENERATION int serial;
    // expected-warning@+1 {{callback requires a distinct reset context pointer}}
    SAFECPP_RESET_CALLBACK(missing) Callback cb;
    // expected-warning@+1 {{callback must be a paired function pointer}}
    SAFECPP_RESET_FIELD Callback raw;
    // expected-warning@+1 {{unsupported non-scalar}}
    SAFECPP_RESET_FIELD Item nested;
};

// expected-warning@+1 {{reusable records cannot be unions}}
union SAFECPP_REUSABLE BadUnion { int data; };

// expected-warning@+1 {{helper effect does not match field 'shard'}}
SAFECPP_RESETS(shard) void bad_effect(Item&);
// expected-warning@+1 {{invalid reset contract or receiver}}
SAFECPP_RESETS(value) bool conditional(Item&);
// expected-warning@+1 {{invalid reset contract or receiver}}
SAFECPP_ACQUIRE int wrong_result(Item&);

struct Plain { int ignored; };

struct SAFECPP_REUSABLE Status {
    SAFECPP_RESET_FIELD int value;
    SAFECPP_RESET_FIELD int limit;
    SAFECPP_GENERATION unsigned generation;

    SAFECPP_PUBLISH void expose();
    SAFECPP_ADVANCES(generation) void bump();
    SAFECPP_ACQUIRE bool correlated(bool ok) {
        if (ok) {
            value = limit = 0;
            ++generation;
        }
        return ok;
    }
    SAFECPP_ACQUIRE bool negative(int result) {
        bool failed = result < 0;
        if (!failed) {
            value = 1;
            limit = value;
            bump();
        }
        return !failed;
    }
    SAFECPP_ACQUIRE bool changed(bool ok) {
        ++generation;
        limit = 0;
        if (ok) value = 1;
        ok = !ok;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return ok;
    }
    SAFECPP_ACQUIRE bool stale_copy() {
        ++generation;
        value = 1;
        value = limit;
        limit = 2;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }
    SAFECPP_ACQUIRE bool through_alias() {
        auto& ref = *this;
        ref.limit = 1;
        ref.value = 2;
        // expected-warning@+1 {{publication may not advance field 'generation'}}
        ref.expose();
        return false;
    }
    SAFECPP_ACQUIRE bool invalid_generation() {
        // expected-warning@+1 {{generation requires an increment}}
        generation = 0;
        return false;
    }
};

struct SAFECPP_REUSABLE Overwrite {
    SAFECPP_RESET_FIELD int value;
    SAFECPP_ACQUIRE bool all() {
        // expected-warning@+1 {{whole-object overwrite bypasses field policies}}
        *this = {};
        return false;
    }
};

struct SAFECPP_REUSABLE SwitchAndTry {
    SAFECPP_RESET_FIELD int kind;
    SAFECPP_GENERATION unsigned gen;

    void may_throw();

    SAFECPP_ACQUIRE bool switch_complete(int mode) {
        ++gen;
        switch (mode) {
            case 0: kind = 1; break;
            case 1: kind = 2; break;
            default: kind = 0; break;
        }
        return true;
    }

    SAFECPP_ACQUIRE bool switch_missing_default(int mode) {
        ++gen;
        switch (mode) {
            case 0: kind = 1; break;
            case 1: kind = 2; break;
        }
        // expected-warning@+1 {{publication may not reset field 'kind'}}
        return true;
    }

    SAFECPP_ACQUIRE bool try_catch_recovery() {
        ++gen;
        try {
            may_throw();
            kind = 1;
        } catch (...) {
            return false;
        }
        return true;
    }

    SAFECPP_ACQUIRE bool try_catch_publishes_unreset() {
        ++gen;
        try {
            may_throw();
            kind = 1;
        } catch (...) {
            // expected-warning@+1 {{publication may not reset field 'kind'}}
            return true;
        }
        return true;
    }
};

template <typename T>
struct SAFECPP_REUSABLE TemplatedSlot {
    SAFECPP_RESET_FIELD T payload;
    SAFECPP_GENERATION unsigned gen;

    SAFECPP_ACQUIRE bool ok(T v) {
        ++gen;
        payload = v;
        return true;
    }

    SAFECPP_ACQUIRE bool bad() {
        ++gen;
        // expected-warning@+1 {{publication may not reset field 'payload'}}
        return true;
    }
};

void instantiate_templated_slot(TemplatedSlot<int>& s) {
    (void)s.ok(7);
    (void)s.bad();
}

struct SAFECPP_REUSABLE CompoundAssign {
    SAFECPP_RESET_FIELD int value;
    SAFECPP_RESET_FIELD int limit;
    SAFECPP_PRESERVE int preserved_field;
    SAFECPP_GENERATION unsigned generation;

    SAFECPP_ACQUIRE bool stale_rhs_add_assign() {
        value = 0;
        value += limit;
        limit = 0;
        ++generation;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool stale_rhs_bit_or_assign() {
        value = 0;
        value |= limit;
        limit = 0;
        ++generation;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool stale_rhs_shift_assign() {
        value = 0;
        value <<= limit;
        limit = 0;
        ++generation;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool stale_dst_add_assign() {
        value += 1;
        limit = 0;
        ++generation;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool stale_xor_self() {
        value ^= value;
        limit = 0;
        ++generation;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool reset_add_constant() {
        value = 0;
        value += 1;
        limit = 0;
        ++generation;
        return true;
    }

    SAFECPP_ACQUIRE bool reset_add_reset_limit() {
        limit = 0;
        value = 0;
        value += limit;
        ++generation;
        return true;
    }

    SAFECPP_ACQUIRE bool reset_add_preserved() {
        value = 0;
        value += preserved_field;
        limit = 0;
        ++generation;
        return true;
    }

    SAFECPP_ACQUIRE bool generation_add_assign_one() {
        value = 0;
        limit = 0;
        generation += 1;
        return true;
    }
};

struct SAFECPP_REUSABLE CatchAndLocalFlow {
    SAFECPP_RESET_FIELD int value;
    SAFECPP_RETIRE_FIELD int res;
    SAFECPP_PRESERVE int preserved_field;

    SAFECPP_RESETS(value) void reset_value();
    SAFECPP_RETIRES(res) void retire_res();
    void other_throwing_fn();

    SAFECPP_ACQUIRE bool eh_swallow_unreset() {
        retire_res();
        try {
            reset_value();
        } catch (...) {
        }
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool eh_catch_publishes() {
        retire_res();
        try {
            reset_value();
        } catch (...) {
            // expected-warning@+1 {{publication may not reset field 'value'}}
            return true;
        }
        return true;
    }

    SAFECPP_ACQUIRE bool eh_catch_aborts() {
        retire_res();
        try {
            reset_value();
        } catch (...) {
            return false;
        }
        return true;
    }

    SAFECPP_ACQUIRE bool eh_later_call_throws() {
        retire_res();
        try {
            reset_value();
            other_throwing_fn();
        } catch (...) {
        }
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool eh_preserves_prior_stmt() {
        try {
            value = 0;
            retire_res();
        } catch (...) {
        }
        // expected-warning@+1 {{publication may not retire field 'res'}}
        return true;
    }

    SAFECPP_ACQUIRE bool eh_multiple_catches() {
        retire_res();
        try {
            reset_value();
        } catch (int) {
        } catch (...) {
        }
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_saved_init_stale() {
        retire_res();
        int saved = value;
        value = 0;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_saved_assign_stale() {
        retire_res();
        int saved = 0;
        saved = value;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_saved_transitive() {
        retire_res();
        int a = value;
        int b = a;
        value = 0;
        value = b;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_saved_killed() {
        retire_res();
        int saved = value;
        saved = 0;
        value = saved;
        return true;
    }

    SAFECPP_ACQUIRE bool local_saved_branch_join(bool cond) {
        retire_res();
        int saved = 0;
        if (cond) saved = value;
        value = 0;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_saved_after_reset() {
        retire_res();
        value = 0;
        int saved = value;
        value = saved;
        return true;
    }

    SAFECPP_ACQUIRE bool local_saved_via_ref() {
        retire_res();
        int saved = 0;
        int& r = saved;
        r = value;
        value = 0;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_from_preserved() {
        retire_res();
        int p = preserved_field;
        value = p;
        return true;
    }

    SAFECPP_ACQUIRE bool local_saved_compound_keeps_stale() {
        retire_res();
        int saved = value;
        value = 0;
        saved += 1;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_saved_sizeof_clean() {
        retire_res();
        int saved = value;
        value = 0;
        int sz = static_cast<int>(sizeof(saved));
        value = sz;
        return true;
    }

    struct Saved {
        int v = 0;
    };

    struct SmallIntArray {
        int data[2]{};
        int& operator[](int i) { return data[i]; }
        int operator[](int i) const { return data[i]; }
    };

    SAFECPP_ACQUIRE bool local_subobject_clean() {
        retire_res();
        int fresh[1]{};
        fresh[0] = 7;
        value = fresh[0];

        Saved saved{value};
        saved = Saved{7};
        value = saved.v;

        int after_reset[1]{};
        after_reset[0] = value;
        value = after_reset[0];
        return true;
    }

    SAFECPP_ACQUIRE bool local_array_saved_stale() {
        retire_res();
        int saved[1]{};
        saved[0] = value;
        value = saved[0];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_array_weak_update_keeps_stale() {
        retire_res();
        int saved[2]{};
        saved[0] = value;
        saved[1] = 0;
        value = saved[0];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_2d_array_saved_stale() {
        retire_res();
        int saved[1][1]{};
        saved[0][0] = value;
        value = saved[0][0];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_member_saved_stale() {
        retire_res();
        Saved s{};
        s.v = value;
        value = s.v;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_brace_init_saved_stale() {
        retire_res();
        Saved s{value};
        value = s.v;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_array_brace_init_saved_stale() {
        retire_res();
        int saved[1]{value};
        value = saved[0];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_struct_copy_saved_stale() {
        retire_res();
        Saved s1{};
        s1.v = value;
        Saved s2{};
        s2 = s1;
        value = s2.v;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_struct_array_member_saved_stale() {
        retire_res();
        Saved arr[1]{};
        arr[0].v = value;
        value = arr[0].v;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_custom_subscript_saved_stale() {
        retire_res();
        SmallIntArray arr{};
        arr[0] = value;
        value = arr[0];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_array_compound_assign_stale() {
        retire_res();
        int saved[1]{};
        saved[0] += value;
        value = saved[0];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }
};

int reset_throwing_arg();

struct SAFECPP_REUSABLE NoexceptReset {
    SAFECPP_RESET_FIELD int value;
    SAFECPP_RESET_FIELD int other;

    SAFECPP_RESETS(value) void reset_value_noexcept() noexcept;
    SAFECPP_RESETS(value) void reset_value_noexcept_arg(int) noexcept;
    SAFECPP_RESETS(value) void reset_value_default_throwing(int = reset_throwing_arg()) noexcept;
    SAFECPP_RESETS(value) void reset_value_throwing();
    SAFECPP_RESETS(other) void reset_other_noexcept() noexcept;
    void throwing_helper();

    SAFECPP_ACQUIRE bool noexcept_reset_clean() {
        other = 0;
        try {
            reset_value_noexcept();
        } catch (...) {
        }
        return true;
    }

    SAFECPP_ACQUIRE bool noexcept_reset_with_throwing_arg() {
        other = 0;
        try {
            reset_value_noexcept_arg(reset_throwing_arg());
        } catch (...) {
        }
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool noexcept_reset_with_throwing_arg_catch_publish() {
        other = 0;
        try {
            reset_value_noexcept_arg(reset_throwing_arg());
        } catch (...) {
            // expected-warning@+1 {{publication may not reset field 'value'}}
            return true;
        }
        return true;
    }

    SAFECPP_ACQUIRE bool noexcept_reset_with_throwing_default_arg() {
        other = 0;
        try {
            reset_value_default_throwing();
        } catch (...) {
        }
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool throwing_reset_rejected() {
        other = 0;
        try {
            reset_value_throwing();
        } catch (...) {
        }
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool assign_then_other_noexcept_clean() {
        try {
            value = 0;
            reset_other_noexcept();
        } catch (...) {
        }
        return true;
    }

    SAFECPP_ACQUIRE bool noexcept_reset_then_throwing_helper_clean() {
        other = 0;
        try {
            reset_value_noexcept();
            throwing_helper();
        } catch (...) {
        }
        return true;
    }
};

struct SAFECPP_REUSABLE StructuredBindingReset {
    struct Box {
        int saved;
        int other;
    };

    SAFECPP_RESET_FIELD int value;
    SAFECPP_RETIRE_FIELD int res;

    SAFECPP_RETIRES(res) void retire_res();

    SAFECPP_ACQUIRE bool sb_fresh_clean() {
        retire_res();
        auto [fresh, other] = Box{7, 0};
        (void)other;
        value = fresh;
        return true;
    }

    SAFECPP_ACQUIRE bool sb_ref_cleared_clean() {
        retire_res();
        Box s{value, 0};
        auto& [sv, other] = s;
        (void)other;
        s = Box{7, 0};
        value = sv;
        return true;
    }

    SAFECPP_ACQUIRE bool sb_value_stale() {
        retire_res();
        auto [saved, other] = Box{value, 0};
        (void)other;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool sb_ref_read_stale() {
        retire_res();
        Box s{value, 0};
        auto& [sv, other] = s;
        (void)other;
        value = sv;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool sb_ref_write_stale() {
        retire_res();
        Box s{};
        auto& [sv, other] = s;
        (void)other;
        sv = value;
        value = s.saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool sb_array_value_stale() {
        retire_res();
        int arr[1]{value};
        auto [saved] = arr;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool sb_array_ref_write_stale() {
        retire_res();
        int arr[1]{};
        auto& [saved] = arr;
        saved = value;
        value = arr[0];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }
};

struct SAFECPP_REUSABLE ConditionalAndRefReset {
    struct Saved {
        int v;
    };

    struct Accum {
        int v;
        Accum& operator+=(int x) {
            v += x;
            return *this;
        }
    };

    SAFECPP_RESET_FIELD int value;
    SAFECPP_RETIRE_FIELD int res;

    SAFECPP_RETIRES(res) void retire_res();
    void side_effect();

    SAFECPP_ACQUIRE bool cond_write_clean(bool which) {
        retire_res();
        int a = 0, b = 0;
        (which ? a : b) = 7;
        value = a;
        return true;
    }

    SAFECPP_ACQUIRE bool cond_write_cleared_clean(bool which) {
        retire_res();
        int a = 0, b = 0;
        (which ? a : b) = value;
        a = 7;
        value = a;
        return true;
    }

    SAFECPP_ACQUIRE bool ref_alias_cleared_clean() {
        retire_res();
        int saved = 0;
        int& r = saved;
        saved = value;
        saved = 7;
        value = r;
        return true;
    }

    SAFECPP_ACQUIRE bool ref_to_field_reset_clean() {
        retire_res();
        int& rv = value;
        value = 7;
        value = rv;
        return true;
    }

    SAFECPP_ACQUIRE bool cond_write_stale(bool which) {
        retire_res();
        int saved = 0, other = 0;
        (which ? saved : other) = value;
        // Weak update: writing clean data to a conditional lvalue must not clear prior staleness.
        (which ? saved : other) = 7;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool cond_nested_stale(bool c1, bool c2) {
        retire_res();
        int a = 0, b = 0, c = 0;
        (c1 ? a : (c2 ? b : c)) = value;
        value = c;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool cond_subobject_stale(bool which) {
        retire_res();
        Saved s1{}, s2{};
        (which ? s1.v : s2.v) = value;
        value = s1.v;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool cond_dot_stale(bool which) {
        retire_res();
        Saved s1{}, s2{};
        (which ? s1 : s2).v = value;
        value = s2.v;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool comma_lvalue_stale() {
        retire_res();
        int saved = 0;
        (side_effect(), saved) = value;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool cond_deref_stale(bool which) {
        retire_res();
        int a = 0, b = 0;
        *(which ? &a : &b) = value;
        value = a;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_arrow_write_stale() {
        retire_res();
        Saved s{};
        Saved* sp = &s;
        sp->v = value;
        value = sp->v;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ref_alias_read_stale() {
        retire_res();
        int saved = 0;
        int& r = saved;
        saved = value;
        value = r;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ref_alias_write_stale() {
        retire_res();
        int saved = 0;
        int& r = saved;
        r = value;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ref_field_alias_read_stale() {
        retire_res();
        Saved s{};
        int& r = s.v;
        s.v = value;
        value = r;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ref_to_field_stale() {
        retire_res();
        int& rv = value;
        value = rv;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool temp_ref_stale() {
        retire_res();
        const int& tr = value + 0;
        value = 7;
        value = tr;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool overloaded_compound_assign_stale(bool which) {
        retire_res();
        Accum a{}, b{};
        (which ? a : b) += value;
        value = a.v;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool cond_ref_alias_clean(bool which) {
        retire_res();
        int saved = 0, other = 0;
        int& r = which ? saved : other;
        r = 7;
        value = r;
        return true;
    }

    SAFECPP_ACQUIRE bool cond_ref_alias_cleared_clean(bool which) {
        retire_res();
        int saved = 0, other = 0;
        int& r = which ? saved : other;
        saved = value;
        saved = 7;
        value = r;
        return true;
    }

    SAFECPP_ACQUIRE bool cond_ref_alias_write_stale(bool which) {
        retire_res();
        int saved = 0, other = 0;
        int& r = which ? saved : other;
        r = value;
        // Weak update: writing fresh data via conditional ref must not clear saved.
        r = 7;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool cond_ref_alias_read_stale(bool which) {
        retire_res();
        int saved = 0, other = 0;
        int& r = which ? saved : other;
        saved = value;
        value = r;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool mixed_cond_deref_stale(bool which, int* p) {
        retire_res();
        int a = 0;
        *(which ? &a : p) = value;
        value = *p;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool mixed_cond_deref_addr_stale(bool which, int* p) {
        retire_res();
        int a = 0;
        *(which ? &a : p) = value;
        value = a;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }
};

struct SAFECPP_REUSABLE ConditionalMemberTargets {
    SAFECPP_RESET_FIELD int value;
    SAFECPP_RESET_FIELD int reset2;
    SAFECPP_PRESERVE int other;
    SAFECPP_GENERATION unsigned gen;

    void side_effect();

    SAFECPP_ACQUIRE bool cond_both_already_reset_clean(bool which) {
        value = 0;
        reset2 = 0;
        ++gen;
        (which ? value : reset2) = 7;
        return true;
    }

    SAFECPP_ACQUIRE bool comma_member_reset_clean() {
        reset2 = 0;
        ++gen;
        (side_effect(), value) = 7;
        return true;
    }

    SAFECPP_ACQUIRE bool cond_reset_and_preserve_stale(bool which) {
        int saved = value;
        value = 0;
        reset2 = 0;
        ++gen;
        // expected-warning@+1 {{write to preserved field 'other'}}
        (which ? value : other) = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool cond_reset_does_not_establish_reset(bool which) {
        reset2 = 0;
        ++gen;
        (which ? value : reset2) = 7;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool cond_ref_member_stale_and_preserve(bool which) {
        int saved = value;
        value = 0;
        reset2 = 0;
        ++gen;
        int& r = which ? value : other;
        // expected-warning@+1 {{write to preserved field 'other'}}
        r = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool cond_deref_member_stale_and_preserve(bool which) {
        int saved = value;
        value = 0;
        reset2 = 0;
        ++gen;
        // expected-warning@+1 {{write to preserved field 'other'}}
        *(which ? &value : &other) = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool cond_mixed_member_and_local(bool which) {
        int saved = 0;
        reset2 = 0;
        ++gen;
        (which ? value : saved) = value;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool cond_generation_non_increment(bool which) {
        value = 0;
        reset2 = 0;
        unsigned local_gen = 0;
        // expected-warning@+1 {{generation requires an increment}}
        (which ? gen : local_gen) = 7;
        // expected-warning@+1 {{publication may not advance field 'gen'}}
        return true;
    }
};

struct SAFECPP_REUSABLE PointerAliasTargets {
    struct Box {
        int x;
        int y;
    };
    struct ArrBox {
        int arr[2];
    };

    SAFECPP_RESET_FIELD int value;
    SAFECPP_GENERATION unsigned gen;

    int* unknown_ptr();
    Box* unknown_box();

    SAFECPP_ACQUIRE bool const_ptr_alias_stale() {
        gen += 1;
        int saved = 0;
        auto* const alias = &saved;
        *alias = value;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool const_ptr_alias_clean_fresh() {
        gen += 1;
        int saved = 0;
        auto* const alias = &saved;
        *alias = 0;
        value = saved;
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_alias_clean_after_strong_clear() {
        gen += 1;
        int saved = 0;
        int* alias = &saved;
        *alias = value;
        saved = 0;
        value = *alias;
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_alias_null_init_then_assign_clean() {
        gen += 1;
        int saved = 0;
        int* p = nullptr;
        p = &saved;
        *p = value;
        saved = 0;
        value = *p;
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_alias_brace_null_clean(bool cond) {
        gen += 1;
        int saved = 0;
        int* p{};
        if (cond) p = &saved;
        *p = value;
        saved = 0;
        value = *p;
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_alias_cond_null_clean(bool cond) {
        gen += 1;
        int saved = 0;
        int* p = cond ? &saved : nullptr;
        *p = value;
        saved = 0;
        value = *p;
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_reassign_old_target_clean_new_stale() {
        gen += 1;
        int a = 0;
        int b = 0;
        int* p = &a;
        p = &b;
        *p = value;
        value = a;
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_reassign_new_target_stale() {
        gen += 1;
        int a = 0;
        int b = 0;
        int* p = &a;
        p = &b;
        *p = value;
        value = b;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_branch_merge_unknown_stale(bool cond) {
        gen += 1;
        int saved = 0;
        int* p = &saved;
        if (cond) p = unknown_ptr();
        *p = value;
        saved = 0;
        value = *p;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_partial_conditional_unknown_stale(bool cond) {
        gen += 1;
        int saved = 0;
        int* p = cond ? &saved : unknown_ptr();
        *p = value;
        saved = 0;
        value = *p;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_param_unknown_stale(int* p) {
        gen += 1;
        *p = value;
        value = *p;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_param_reassigned_clean(int* p) {
        gen += 1;
        int saved = 0;
        p = &saved;
        *p = value;
        saved = 0;
        value = *p;
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_chained_and_double_deref_stale() {
        gen += 1;
        int saved = 0;
        int* p1 = &saved;
        int* p2 = p1;
        int** pp = &p2;
        **pp = value;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_to_ptr_write_stale() {
        gen += 1;
        int a = 0;
        int b = 0;
        int* p = &a;
        int** pp = &p;
        *pp = &b;
        *p = value;
        value = b;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_arith_array_stale() {
        gen += 1;
        int arr[2]{};
        int* p = &arr[0] + 1;
        *p = value;
        value = arr[1];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_compound_assign_stale() {
        gen += 1;
        int saved = 0;
        auto* const alias = &saved;
        *alias += value;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_read_through_alias_stale() {
        gen += 1;
        int saved = 0;
        auto* const alias = &saved;
        saved = value;
        value = *alias;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_struct_arrow_stale() {
        gen += 1;
        Box box{};
        Box* sp = &box;
        sp->x = value;
        value = box.x;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_struct_arrow_read_stale() {
        gen += 1;
        Box box{};
        Box* sp = &box;
        sp->x = value;
        value = sp->x;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_struct_deref_dot_stale() {
        gen += 1;
        Box box{};
        Box* sp = &box;
        (*sp).x = value;
        value = box.x;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_field_addr_stale() {
        gen += 1;
        Box box{};
        int* fp = &box.x;
        *fp = value;
        value = box.x;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_array_member_decay_stale() {
        gen += 1;
        ArrBox box{};
        ArrBox* sp = &box;
        int* p = sp->arr;
        *p = value;
        value = box.arr[0];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_ref_snapshot_survives_rebind_stale() {
        gen += 1;
        Box a{};
        Box b{};
        Box* sp = &a;
        Box& ref = *sp;
        sp = &b;
        ref.x = value;
        value = a.x;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_ref_snapshot_other_clean() {
        gen += 1;
        Box a{};
        Box b{};
        Box* sp = &a;
        Box& ref = *sp;
        sp = &b;
        ref.x = value;
        value = b.x;
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_structured_binding_ref_snapshot_stale() {
        gen += 1;
        Box a{};
        Box b{};
        Box* sp = &a;
        auto& [rx, ry] = *sp;
        sp = &b;
        rx = value;
        value = a.x;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_structured_binding_ref_read_stale() {
        gen += 1;
        Box a{};
        Box* sp = &a;
        auto& [rx, ry] = *sp;
        a.x = value;
        value = rx;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_ref_to_ptr_snapshot_stale() {
        gen += 1;
        int x = 0;
        int y = 0;
        int* a = &x;
        int* b = &y;
        int** pp = &a;
        int*& rp = *pp;
        pp = &b;
        *rp = value;
        value = x;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_arith_compound_preserves_target_stale() {
        gen += 1;
        int arr[2]{};
        int* p = arr;
        p += 1;
        *p = value;
        value = arr[1];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_increment_preserves_target_stale() {
        gen += 1;
        int arr[2]{};
        int* p = arr;
        ++p;
        *p = value;
        value = arr[1];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_mixed_cond_unknown_write_stale(bool cond) {
        gen += 1;
        int a = 0;
        int* p = unknown_ptr();
        *(cond ? &a : p) = value;
        a = 0;
        value = *p;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_partial_cond_ref_unknown_stale(bool cond) {
        gen += 1;
        int saved = 0;
        int* p = cond ? &saved : unknown_ptr();
        int& r = *p;
        r = value;
        saved = 0;
        value = r;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_unknown_ref_write_stale() {
        gen += 1;
        int& r = *unknown_ptr();
        r = value;
        value = r;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_decayed_array_add_stale() {
        gen += 1;
        int arr[2]{};
        int* p = arr + 1;
        *p = value;
        value = arr[1];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_decayed_array_deref_add_stale() {
        gen += 1;
        int arr[2]{};
        *(arr + 1) = value;
        value = arr[1];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_decayed_array_lhs_offset_stale() {
        gen += 1;
        int arr[2]{};
        int* p = 1 + arr;
        *p = value;
        value = arr[1];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool ptr_decayed_member_array_add_stale() {
        gen += 1;
        ArrBox box{};
        int* p = box.arr + 1;
        *p = value;
        value = box.arr[1];
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }
};

struct SAFECPP_REUSABLE FieldPointerAliasTargets {
    SAFECPP_RESET_FIELD int value;
    SAFECPP_PRESERVE int preserved;
    SAFECPP_GENERATION unsigned gen;

    int* unknown_ptr();

    SAFECPP_ACQUIRE bool field_const_ptr_alias_stale() {
        gen += 1;
        int saved = value;
        value = 0;
        int* const alias = &value;
        *alias = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_preserved_write() {
        gen += 1;
        value = 0;
        int* const alias = &preserved;
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        *alias = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_generation_non_increment() {
        value = 0;
        unsigned* const alias = &gen;
        // expected-warning@+1 {{generation requires an increment}}
        *alias = 7;
        // expected-warning@+1 {{publication may not advance field 'gen'}}
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_cond_value_and_preserved(bool cond) {
        gen += 1;
        int saved = value;
        value = 0;
        int* p = cond ? &value : &preserved;
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        *p = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_cond_value_and_local(bool cond) {
        gen += 1;
        int saved = value;
        value = 0;
        int local = 0;
        int* p = cond ? &value : &local;
        *p = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_addr_of_cond_value_and_local(bool cond) {
        gen += 1;
        int saved = value;
        value = 0;
        int local = 0;
        int* p = &(cond ? value : local);
        *p = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_reassigned_to_local_clean() {
        gen += 1;
        int saved = value;
        value = 0;
        int local = 0;
        int* p = &value;
        p = &local;
        *p = saved;
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_reassigned_to_field_stale() {
        gen += 1;
        int saved = value;
        value = 0;
        int local = 0;
        int* p = &local;
        p = &value;
        *p = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_ptr_to_ptr_stale() {
        gen += 1;
        int saved = value;
        value = 0;
        int local = 0;
        int* p = &local;
        int** pp = &p;
        *pp = &value;
        *p = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_chained_double_deref_stale() {
        gen += 1;
        int saved = value;
        value = 0;
        int* p1 = &value;
        int* p2 = p1;
        int** pp = &p2;
        **pp = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_ref_snapshot_survives_rebind_stale() {
        gen += 1;
        int saved = value;
        value = 0;
        int local = 0;
        int* alias = &value;
        int& r = *alias;
        alias = &local;
        r = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_compound_assign_stale() {
        gen += 1;
        int saved = value;
        value = 0;
        int* const alias = &value;
        *alias += saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_fresh_write_without_direct_reset() {
        gen += 1;
        int* const alias = &value;
        *alias = 0;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_fresh_write_after_direct_reset_clean() {
        gen += 1;
        value = 0;
        int* const alias = &value;
        *alias = 0;
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_read_before_reset_stale() {
        gen += 1;
        int* const p = &value;
        int saved = *p;
        value = 0;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_read_after_reset_clean() {
        gen += 1;
        value = 0;
        int* const p = &value;
        int saved = *p;
        value = saved;
        return true;
    }

    SAFECPP_ACQUIRE bool field_ptr_alias_cond_unknown_write_stale(bool cond) {
        gen += 1;
        int saved = value;
        value = 0;
        int* p = cond ? &value : unknown_ptr();
        *p = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool local_ptr_alias_clean_after_direct_reset() {
        gen += 1;
        int saved = value;
        value = 0;
        int local = 0;
        int* p = &local;
        *p = saved;
        return true;
    }
};

struct SAFECPP_REUSABLE ThrowingAssignEhCases {
    struct Saved {
        int old = 0;
        Saved& operator=(int n) {
            old = n;
            throw 1;
        }
        Saved& operator+=(int n) {
            old = n;
            throw 1;
        }
        void clear_throwing() {
            old = 0;
            throw 1;
        }
    };

    SAFECPP_RESET_FIELD int value;
    SAFECPP_GENERATION unsigned gen;

    SAFECPP_RESETS(value) void reset_value_throwing();
    void may_throw_clean();

    SAFECPP_ACQUIRE bool throwing_operator_assign_preserves_stale() {
        gen += 1;
        Saved saved;
        try {
            saved = value;
        } catch (...) {
            value = saved.old;
            // expected-warning@+1 {{publication may not reset field 'value'}}
            return true;
        }
        value = 0;
        return true;
    }

    SAFECPP_ACQUIRE bool throwing_compound_assign_preserves_stale() {
        gen += 1;
        Saved saved;
        try {
            saved += value;
        } catch (...) {
            value = saved.old;
            // expected-warning@+1 {{publication may not reset field 'value'}}
            return true;
        }
        value = 0;
        return true;
    }

    SAFECPP_ACQUIRE bool throwing_clear_does_not_erase_stale() {
        gen += 1;
        Saved saved;
        try {
            saved = value;
        } catch (...) {
            try {
                saved = 0;
            } catch (...) {
                value = saved.old;
                // expected-warning@+1 {{publication may not reset field 'value'}}
                return true;
            }
            value = 0;
            return true;
        }
        value = 0;
        return true;
    }

    SAFECPP_ACQUIRE bool throwing_reset_helper_still_excluded() {
        gen += 1;
        try {
            reset_value_throwing();
        } catch (...) {
            // expected-warning@+1 {{publication may not reset field 'value'}}
            return true;
        }
        return true;
    }

    SAFECPP_ACQUIRE bool clean_catch_after_direct_reset() {
        gen += 1;
        value = 0;
        try {
            may_throw_clean();
        } catch (...) {
            return true;
        }
        return true;
    }
};

struct SAFECPP_REUSABLE ByteCopyResetEntry {
    SAFECPP_PRESERVE int preserved = 0;
    SAFECPP_RESET_FIELD int value = 0;

    SAFECPP_ACQUIRE bool good_byte_copy_fresh() {
        int fresh = 7;
        int local = 0;
        __builtin_memcpy(&local, &fresh, sizeof local);
        value = 0;
        __builtin_memcpy(&value, &fresh, sizeof value);
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_restores_saved() {
        int saved = value;
        value = 0;
        __builtin_memcpy(&value, &saved, sizeof value);
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memmove_restores_saved() {
        int saved = value;
        value = 0;
        __builtin_memmove(&value, &saved, sizeof value);
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool bad_bcopy_restores_saved() {
        int saved = value;
        value = 0;
        __builtin_bcopy(&saved, &value, sizeof value);
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_into_local_then_restore() {
        int saved = 0;
        __builtin_memcpy(&saved, &value, sizeof saved);
        value = 0;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_via_ptr_alias() {
        int saved = value;
        value = 0;
        int* alias = &value;
        __builtin_memcpy(alias, &saved, sizeof value);
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_via_addressof() {
        int saved = value;
        value = 0;
        __builtin_memcpy(__builtin_addressof(value), __builtin_addressof(saved), sizeof value);
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_overwrites_preserved() {
        int fresh = 1;
        value = 0;
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        __builtin_memcpy(&preserved, &fresh, sizeof preserved);
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memset_overwrites_preserved() {
        value = 0;
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        __builtin_memset(&preserved, 0, sizeof preserved);
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memset_stale_byte() {
        int saved = value;
        value = 0;
        __builtin_memset(&value, saved, sizeof value);
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool bad_bzero_preserved() {
        value = 0;
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        __builtin_bzero(&preserved, sizeof preserved);
        return true;
    }
};

struct SAFECPP_REUSABLE ReceiverAliasEntry {
    SAFECPP_PRESERVE int preserved = 0;
    SAFECPP_RESET_FIELD int value = 0;

    SAFECPP_ACQUIRE bool good_reset_via_self() {
        auto* const self = this;
        self->value = 0;
        return true;
    }

    SAFECPP_ACQUIRE bool good_unrelated_other_ptr() {
        int saved = value;
        ReceiverAliasEntry other{};
        auto* p = &other;
        p->value = saved;
        p->preserved = 1;
        value = 0;
        return true;
    }

    SAFECPP_ACQUIRE bool bad_restore_via_self() {
        int saved = value;
        value = 0;
        auto* const self = this;
        self->value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool bad_cond_ptr_restore(ReceiverAliasEntry& other, bool flag) {
        int saved = value;
        value = 0;
        auto* p = flag ? this : &other;
        p->value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool bad_cond_ptr_cannot_prove_reset(ReceiverAliasEntry& other, bool flag) {
        auto* p = flag ? this : &other;
        p->value = 0;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool bad_preserved_write_via_self() {
        value = 0;
        auto* const self = this;
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        self->preserved = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool bad_preserved_write_via_cond_ptr(ReceiverAliasEntry& other, bool flag) {
        value = 0;
        auto* p = flag ? this : &other;
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        p->preserved = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool bad_preserved_write_via_deref_ref() {
        value = 0;
        auto* self = this;
        auto& r = *self;
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        r.preserved = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool bad_stale_read_via_self() {
        auto* const self = this;
        int saved = self->value;
        value = 0;
        value = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool bad_field_ptr_from_self() {
        int saved = value;
        auto* const self = this;
        int* vp = &self->value;
        value = 0;
        *vp = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memset_self() {
        value = 0;
        auto* const self = this;
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        __builtin_memset(self, 0, sizeof(*self));
        return true;
    }
};

SAFECPP_ACQUIRE bool bad_free_fn_receiver_ptr_restore(ReceiverAliasEntry& slot) {
    int saved = slot.value;
    slot.value = 0;
    auto* p = &slot;
    p->value = saved;
    // expected-warning@+1 {{publication may not reset field 'value'}}
    return true;
}

SAFECPP_ACQUIRE bool bad_free_fn_receiver_ptr_preserved(ReceiverAliasEntry& slot) {
    slot.value = 0;
    auto* p = &slot;
    // expected-warning@+1 {{write to preserved field 'preserved'}}
    p->preserved = 1;
    return true;
}

// Byte-copy / memset overwriting a tracked pointer variable updates alias targets.
struct SAFECPP_REUSABLE ByteCopyPtrAliasEntry {
    SAFECPP_RESET_FIELD int value;
    SAFECPP_PRESERVE int preserved;

    SAFECPP_ACQUIRE bool bad_memcpy_overwrites_ptr_alias() {
        int saved = value;
        value = 0;
        int other = 0;
        int* p = &other;
        int* q = &value;
        __builtin_memcpy(&p, &q, sizeof(p));
        *p = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_overwrites_ptr_to_preserved() {
        value = 0;
        int other = 0;
        int* p = &other;
        int* q = &preserved;
        __builtin_memcpy(&p, &q, sizeof(p));
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        *p = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_overwrites_ptr_from_raw_bytes(const char* raw_ptr_bytes) {
        int saved = value;
        value = 0;
        int* p = &value;
        __builtin_memcpy(&p, raw_ptr_bytes, sizeof(p));
        *p = saved;
        // expected-warning@+1 {{publication may not reset field 'value'}}
        return true;
    }

    SAFECPP_ACQUIRE bool good_memcpy_ptr_between_unrelated_locals() {
        int saved = value;
        value = 0;
        int a = 0;
        int b = 0;
        int* p = &a;
        int* q = &b;
        __builtin_memcpy(&p, &q, sizeof(p));
        *p = saved;
        return true;
    }

    SAFECPP_ACQUIRE bool good_memcpy_zero_bytes_from_preserved_to_other() {
        value = 0;
        int other = 0;
        int* p = &other;
        int* q = &preserved;
        __builtin_memcpy(&p, &q, 0);
        *p = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_zero_bytes_keeps_ptr_to_preserved() {
        value = 0;
        int other = 0;
        int* p = &preserved;
        int* q = &other;
        __builtin_memcpy(&p, &q, 0);
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        *p = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool good_memset_zero_bytes_on_preserved() {
        value = 0;
        __builtin_memset(&preserved, 0, 0);
        return true;
    }

    SAFECPP_ACQUIRE bool good_bzero_zero_bytes_on_preserved() {
        value = 0;
        __builtin_bzero(&preserved, (0));
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_runtime_size_keeps_ptr_to_preserved(__SIZE_TYPE__ n) {
        value = 0;
        int other = 0;
        int* p = &preserved;
        int* q = &other;
        __builtin_memcpy(&p, &q, n);
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        *p = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_runtime_size_may_copy_ptr_to_preserved(__SIZE_TYPE__ n) {
        value = 0;
        int other = 0;
        int* p = &other;
        int* q = &preserved;
        __builtin_memcpy(&p, &q, n);
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        *p = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_partial_size_keeps_ptr_to_preserved() {
        value = 0;
        int other = 0;
        int* p = &preserved;
        int* q = &other;
        __builtin_memcpy(&p, &q, 1);
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        *p = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_partial_copy_poisons_chained_copy() {
        value = 0;
        int a = 0;
        int b = 0;
        int* p = &a;
        int* q = &b;
        int* r = &preserved;
        __builtin_memcpy(&p, &q, 1);
        __builtin_memcpy(&r, &p, sizeof(r));
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        *r = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_oversize_keeps_ptr_to_preserved() {
        value = 0;
        int other = 0;
        int* p = &preserved;
        int* q = &other;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wfortify-source"
        __builtin_memcpy(&p, &q, sizeof(p) + 1);
#pragma clang diagnostic pop
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        *p = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_offset_dst_keeps_ptr_to_preserved() {
        value = 0;
        int other = 0;
        int* p = &preserved;
        int* q = &other;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wfortify-source"
        __builtin_memcpy(reinterpret_cast<char*>(&p) + 1, &q, sizeof(p));
#pragma clang diagnostic pop
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        *p = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool bad_memcpy_offset_src_keeps_ptr_to_preserved() {
        value = 0;
        int other = 0;
        int* p = &preserved;
        int* q = &other;
        __builtin_memcpy(&p, reinterpret_cast<const char*>(&q) + 1, sizeof(p));
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        *p = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool bad_strncpy_keeps_ptr_to_preserved() {
        value = 0;
        int other = 0;
        int* p = &preserved;
        int* q = &other;
        __builtin_strncpy(reinterpret_cast<char*>(&p), reinterpret_cast<const char*>(&q),
                          sizeof(p));
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        *p = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool bad_strncat_zero_limit_keeps_ptr_to_preserved() {
        value = 0;
        int other = 0;
        int* p = &preserved;
        int* q = &other;
        __builtin_strncat(reinterpret_cast<char*>(&p), reinterpret_cast<const char*>(&q), 0);
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        *p = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool good_memcpy_full_size_replaces_ptr_to_preserved() {
        value = 0;
        int other = 0;
        int* p = &preserved;
        int* q = &other;
        __builtin_memcpy(&p, &q, sizeof(p));
        *p = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool good_bcopy_zero_bytes_from_preserved_to_other() {
        value = 0;
        int other = 0;
        int* p = &other;
        int* q = &preserved;
        __builtin_bcopy(&q, &p, 0);
        *p = 1;
        return true;
    }

    SAFECPP_ACQUIRE bool good_bcopy_full_size_replaces_ptr_to_preserved() {
        value = 0;
        int other = 0;
        int* p = &preserved;
        int* q = &other;
        __builtin_bcopy(&q, &p, sizeof(p));
        *p = 1;
        return true;
    }
};
}  // namespace reset_cases

extern "C" wchar_t* wmemcpy(wchar_t*, const wchar_t*, __SIZE_TYPE__);

namespace reset_cases {
struct SAFECPP_REUSABLE WideByteCopyPtrAliasEntry {
    SAFECPP_RESET_FIELD int value;
    SAFECPP_PRESERVE int preserved;

    SAFECPP_ACQUIRE bool good_wmemcpy_zero_wchar_count_from_preserved_to_other() {
        value = 0;
        int other = 0;
        int* p = &other;
        int* q = &preserved;
        wmemcpy(reinterpret_cast<wchar_t*>(&p), reinterpret_cast<const wchar_t*>(&q), 0);
        *p = 1;
        return true;
    }

#if __SIZEOF_POINTER__ > __SIZEOF_WCHAR_T__
    SAFECPP_ACQUIRE bool bad_wmemcpy_partial_wchar_count_keeps_ptr_to_preserved() {
        value = 0;
        int other = 0;
        int* p = &preserved;
        int* q = &other;
        wmemcpy(reinterpret_cast<wchar_t*>(&p), reinterpret_cast<const wchar_t*>(&q), 1);
        // expected-warning@+1 {{write to preserved field 'preserved'}}
        *p = 1;
        return true;
    }
#endif

#if __SIZEOF_POINTER__ % __SIZEOF_WCHAR_T__ == 0
    SAFECPP_ACQUIRE bool good_wmemcpy_full_wchar_count_replaces_ptr_to_preserved() {
        value = 0;
        int other = 0;
        int* p = &preserved;
        int* q = &other;
        wmemcpy(reinterpret_cast<wchar_t*>(&p), reinterpret_cast<const wchar_t*>(&q),
                sizeof(p) / sizeof(wchar_t));
        *p = 1;
        return true;
    }
#endif
};
}  // namespace reset_cases
