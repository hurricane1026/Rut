#pragma once

#include "safecpp/linear_type.h"

#define RUT_CONSUMABLE(state) SAFECPP_CONSUMABLE(state)
#define RUT_RETURN_TYPESTATE(state) SAFECPP_RETURN_TYPESTATE(state)
#define RUT_PARAM_TYPESTATE(state) SAFECPP_PARAM_TYPESTATE(state)
#define RUT_SET_TYPESTATE(state) SAFECPP_SET_TYPESTATE(state)
#define RUT_TEST_TYPESTATE(state) SAFECPP_TEST_TYPESTATE(state)
#define RUT_CALLABLE_WHEN(...) SAFECPP_CALLABLE_WHEN(__VA_ARGS__)
#define RUT_CONSUME_PARAM SAFECPP_CONSUME_PARAM
#define RUT_LIFETIMEBOUND SAFECPP_LIFETIMEBOUND
#define RUT_NOESCAPE SAFECPP_NOESCAPE
#define RUT_ASYNC_RETAINED SAFECPP_ASYNC_RETAINED
#define RUT_LEASE SAFECPP_LEASE
#define RUT_SLOT SAFECPP_SLOT
#define RUT_VIEW SAFECPP_VIEW
#define RUT_POOLED_OBJECT SAFECPP_POOLED_OBJECT
#if defined(__clang__)
#define RUT_EXCLUSIVE_OWNER __attribute__((capability("exclusive owner")))
#define RUT_EXCLUSIVE_GUARD __attribute__((scoped_lockable))
#define RUT_EXCLUSIVE_BEGIN(owner) __attribute__((acquire_capability(owner)))
#define RUT_EXCLUSIVE_END __attribute__((release_capability()))
#else
#define RUT_EXCLUSIVE_OWNER
#define RUT_EXCLUSIVE_GUARD
#define RUT_EXCLUSIVE_BEGIN(owner)
#define RUT_EXCLUSIVE_END
#endif

#define RUT_BORROW_OWNER SAFECPP_BORROW_OWNER
#define RUT_BORROW_GUARD SAFECPP_BORROW_GUARD
#define RUT_BORROW_BEGIN(owner) SAFECPP_BORROW_BEGIN(owner)
#define RUT_BORROW_END SAFECPP_BORROW_END
#define RUT_UNBORROWED(...) SAFECPP_UNBORROWED(__VA_ARGS__)

namespace rut {
template <typename T>
inline constexpr bool kTriviallyDestructible =
#if __has_builtin(__is_trivially_destructible)
    __is_trivially_destructible(T);
#else
    __has_trivial_destructor(T);
#endif
}  // namespace rut
