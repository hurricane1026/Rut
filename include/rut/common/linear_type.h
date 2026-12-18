#pragma once

// Compile-time linear typestate and lifetime annotations for Clang.
//
// With -Wconsumed -Werror=consumed, Clang performs path-sensitive CFG analysis
// over every branch of a function:
//   - A handle annotated RUT_CONSUMABLE(unknown) must be tested via a
//     RUT_TEST_TYPESTATE(unconsumed) predicate before calling any
//     RUT_CALLABLE_WHEN(unconsumed) method.
//   - Any method annotated RUT_SET_TYPESTATE(consumed) (or passing to a
//     RUT_CONSUME_PARAM rvalue-reference parameter) transitions the local
//     handle to `consumed`, so any subsequent use or duplicate release on any
//     control-flow path is a compile error.
//   - A destructor annotated RUT_CALLABLE_WHEN(consumed) makes forgetting to
//     release or transfer ownership on any branch a compile error.

#if defined(__clang__)
#define RUT_CONSUMABLE(state) [[clang::consumable(state)]]
#define RUT_RETURN_TYPESTATE(state) [[clang::return_typestate(state)]]
#define RUT_PARAM_TYPESTATE(state) [[clang::param_typestate(state)]]
#define RUT_SET_TYPESTATE(state) [[clang::set_typestate(state)]]
#define RUT_TEST_TYPESTATE(state) [[clang::test_typestate(state)]]
#define RUT_CALLABLE_WHEN(...) [[clang::callable_when(__VA_ARGS__)]]
#define RUT_CONSUME_PARAM \
    [[clang::param_typestate(unconsumed)]] [[clang::return_typestate(consumed)]]
#define RUT_LIFETIMEBOUND [[clang::lifetimebound]]
#define RUT_NOESCAPE [[clang::noescape]]
// The operation can retain this address until terminal completion.
#define RUT_ASYNC_RETAINED [[clang::annotate("rut.async_retained")]]
#else
#define RUT_CONSUMABLE(state)
#define RUT_RETURN_TYPESTATE(state)
#define RUT_PARAM_TYPESTATE(state)
#define RUT_SET_TYPESTATE(state)
#define RUT_TEST_TYPESTATE(state)
#define RUT_CALLABLE_WHEN(...)
#define RUT_CONSUME_PARAM
#define RUT_LIFETIMEBOUND
#define RUT_NOESCAPE
#define RUT_ASYNC_RETAINED
#endif

// Clang tracks a shared capability for the lifetime of each Borrow guard.
// Reentrancy permits nested readers of one owner. These annotations do not
// introduce locks or change the single-shard ownership contract.
#if defined(__clang__) && __has_attribute(reentrant_capability)
#define RUT_BORROW_OWNER __attribute__((capability("borrow"), reentrant_capability))
#define RUT_BORROW_GUARD __attribute__((scoped_lockable))
#define RUT_BORROW_BEGIN(owner) __attribute__((acquire_shared_capability(owner)))
#define RUT_BORROW_END __attribute__((release_capability()))
#define RUT_UNBORROWED(...) __attribute__((locks_excluded(__VA_ARGS__)))
#else
#define RUT_BORROW_OWNER
#define RUT_BORROW_GUARD
#define RUT_BORROW_BEGIN(owner)
#define RUT_BORROW_END
#define RUT_UNBORROWED(...)
#endif

namespace rut {
// Older GCC versions used by the standalone model build expose only the
// legacy spelling of the trivial destructor query.
template <typename T>
inline constexpr bool kTriviallyDestructible =
#if __has_builtin(__is_trivially_destructible)
    __is_trivially_destructible(T);
#else
    __has_trivial_destructor(T);
#endif
}  // namespace rut
