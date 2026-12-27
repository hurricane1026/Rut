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

// Clang's -Wconsumed analyzer emits false positives on elidable temporary
// destructors prior to C++17 guaranteed copy elision (P0135R0). Enable linear
// typestate annotations on Clang C++17+ while keeping all safecpp plugin and
// lifetime annotations active across C++14/17/20/23/26.
#if defined(__clang__) && __cplusplus >= 201703L
#define SAFECPP_CONSUMABLE(state) [[clang::consumable(state)]]
#define SAFECPP_RETURN_TYPESTATE(state) [[clang::return_typestate(state)]]
#define SAFECPP_PARAM_TYPESTATE(state) [[clang::param_typestate(state)]]
#define SAFECPP_SET_TYPESTATE(state) [[clang::set_typestate(state)]]
#define SAFECPP_TEST_TYPESTATE(state) [[clang::test_typestate(state)]]
#define SAFECPP_CALLABLE_WHEN(...) [[clang::callable_when(__VA_ARGS__)]]
#define SAFECPP_CONSUME_PARAM \
    [[clang::param_typestate(unconsumed)]] [[clang::return_typestate(consumed)]]
#else
#define SAFECPP_CONSUMABLE(state)
#define SAFECPP_RETURN_TYPESTATE(state)
#define SAFECPP_PARAM_TYPESTATE(state)
#define SAFECPP_SET_TYPESTATE(state)
#define SAFECPP_TEST_TYPESTATE(state)
#define SAFECPP_CALLABLE_WHEN(...)
#define SAFECPP_CONSUME_PARAM
#endif

#if defined(__clang__)
#define SAFECPP_LIFETIMEBOUND [[clang::lifetimebound]]
// Parameter lifetime contracts consumed by the safecpp UAF CFG plugin.
#define SAFECPP_NOESCAPE [[clang::noescape]]
#define SAFECPP_ASYNC_RETAINED [[clang::annotate("safecpp.async_retained")]]
#define SAFECPP_EXCLUSIVE_OWNER __attribute__((capability("exclusive owner")))
#define SAFECPP_EXCLUSIVE_GUARD __attribute__((scoped_lockable))
#define SAFECPP_EXCLUSIVE_BEGIN(owner) __attribute__((acquire_capability(owner)))
#define SAFECPP_EXCLUSIVE_END __attribute__((release_capability()))
// Resource roles and operations for the CFG lifetime analysis.
#define SAFECPP_LEASE [[clang::annotate("safecpp.lease")]]
#define SAFECPP_SLOT [[clang::annotate("safecpp.slot")]]
#define SAFECPP_POOLED_OBJECT [[clang::annotate("safecpp.pooled_object")]]
// Mark the member for a view of its receiver, or each parameter supplying the view.
#define SAFECPP_VIEW [[clang::annotate("safecpp.view")]]
#define SAFECPP_VIEW_REGION(region) [[clang::annotate("safecpp.view_region." #region)]]
#define SAFECPP_INVALIDATES [[clang::annotate("safecpp.invalidates")]]
#define SAFECPP_INVALIDATES_REGION(region) \
    [[clang::annotate("safecpp.invalidates_region." #region)]]
#define SAFECPP_REBINDS [[clang::annotate("safecpp.rebinds")]]
// Reentrant callback analysis contracts (roadmap #8).
#define SAFECPP_OWNER_KIND(kind) [[clang::annotate("safecpp.owner_kind." #kind)]]
#define SAFECPP_MAY_REENTER(kind) [[clang::annotate("safecpp.may_reenter." #kind)]]
#define SAFECPP_MAY_REENTER_ALL [[clang::annotate("safecpp.may_reenter.all")]]
#define SAFECPP_NO_REENTER [[clang::annotate("safecpp.no_reenter")]]
#define SAFECPP_STABLE_LEASE [[clang::annotate("safecpp.stable_lease")]]
#else
#define SAFECPP_LIFETIMEBOUND
#define SAFECPP_NOESCAPE
#define SAFECPP_ASYNC_RETAINED
#define SAFECPP_EXCLUSIVE_OWNER
#define SAFECPP_EXCLUSIVE_GUARD
#define SAFECPP_EXCLUSIVE_BEGIN(owner)
#define SAFECPP_EXCLUSIVE_END
#define SAFECPP_LEASE
#define SAFECPP_SLOT
#define SAFECPP_POOLED_OBJECT
#define SAFECPP_VIEW
#define SAFECPP_VIEW_REGION(region)
#define SAFECPP_INVALIDATES
#define SAFECPP_INVALIDATES_REGION(region)
#define SAFECPP_REBINDS
#define SAFECPP_OWNER_KIND(kind)
#define SAFECPP_MAY_REENTER(kind)
#define SAFECPP_MAY_REENTER_ALL
#define SAFECPP_NO_REENTER
#define SAFECPP_STABLE_LEASE
#endif

// The CFG plugin recognizes the guard independently of Clang's support
// for shared, reentrant capability tracking.
#if defined(__clang__) && __has_attribute(reentrant_capability)
#define SAFECPP_BORROW_OWNER __attribute__((capability("borrow"), reentrant_capability))
#define SAFECPP_BORROW_GUARD __attribute__((scoped_lockable, annotate("safecpp.borrow_guard")))
#define SAFECPP_BORROW_BEGIN(owner) __attribute__((acquire_shared_capability(owner)))
#define SAFECPP_BORROW_END __attribute__((release_capability()))
#define SAFECPP_UNBORROWED(...) __attribute__((locks_excluded(__VA_ARGS__)))
#else
#define SAFECPP_BORROW_OWNER
#if defined(__clang__)
#define SAFECPP_BORROW_GUARD __attribute__((annotate("safecpp.borrow_guard")))
#else
#define SAFECPP_BORROW_GUARD
#endif
#define SAFECPP_BORROW_BEGIN(owner)
#define SAFECPP_BORROW_END
#define SAFECPP_UNBORROWED(...)
#endif
