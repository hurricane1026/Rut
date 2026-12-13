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
#else
#define RUT_CONSUMABLE(state)
#define RUT_RETURN_TYPESTATE(state)
#define RUT_PARAM_TYPESTATE(state)
#define RUT_SET_TYPESTATE(state)
#define RUT_TEST_TYPESTATE(state)
#define RUT_CALLABLE_WHEN(...)
#define RUT_CONSUME_PARAM
#define RUT_LIFETIMEBOUND
#endif
