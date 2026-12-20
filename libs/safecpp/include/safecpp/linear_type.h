#pragma once

// Compile-time linear typestate and lifetime annotations for Clang.
//
// With -Wconsumed -Werror=consumed, Clang performs path-sensitive CFG analysis
// over every branch of a function:
//   - A handle annotated SAFECPP_CONSUMABLE(unknown) must be tested via a
//     SAFECPP_TEST_TYPESTATE(unconsumed) predicate before calling any
//     SAFECPP_CALLABLE_WHEN(unconsumed) method.
//   - Any method annotated SAFECPP_SET_TYPESTATE(consumed) (or passing to a
//     SAFECPP_CONSUME_PARAM rvalue-reference parameter) transitions the local
//     handle to `consumed`, so any subsequent use or duplicate release on any
//     control-flow path is a compile error.
//   - A destructor annotated SAFECPP_CALLABLE_WHEN(consumed) makes forgetting to
//     release or transfer ownership on any branch a compile error.

#if defined(__clang__)
#define SAFECPP_CONSUMABLE(state) [[clang::consumable(state)]]
#define SAFECPP_RETURN_TYPESTATE(state) [[clang::return_typestate(state)]]
#define SAFECPP_PARAM_TYPESTATE(state) [[clang::param_typestate(state)]]
#define SAFECPP_SET_TYPESTATE(state) [[clang::set_typestate(state)]]
#define SAFECPP_TEST_TYPESTATE(state) [[clang::test_typestate(state)]]
#define SAFECPP_CALLABLE_WHEN(...) [[clang::callable_when(__VA_ARGS__)]]
#define SAFECPP_CONSUME_PARAM \
    [[clang::param_typestate(unconsumed)]] [[clang::return_typestate(consumed)]]
#define SAFECPP_LIFETIMEBOUND [[clang::lifetimebound]]
#else
#define SAFECPP_CONSUMABLE(state)
#define SAFECPP_RETURN_TYPESTATE(state)
#define SAFECPP_PARAM_TYPESTATE(state)
#define SAFECPP_SET_TYPESTATE(state)
#define SAFECPP_TEST_TYPESTATE(state)
#define SAFECPP_CALLABLE_WHEN(...)
#define SAFECPP_CONSUME_PARAM
#define SAFECPP_LIFETIMEBOUND
#endif
