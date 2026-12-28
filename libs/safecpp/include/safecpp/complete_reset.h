#pragma once

// Contracts for safecpp check --checks reset. No application-side bookkeeping.
#if defined(__clang__) && defined(SAFECPP_ANALYZE_RESET)
#define SAFECPP_REUSABLE [[clang::annotate("safecpp.reusable")]]
#define SAFECPP_RESET_FIELD [[clang::annotate("safecpp.reset.field")]]
#define SAFECPP_PRESERVE [[clang::annotate("safecpp.reset.preserve")]]
#define SAFECPP_GENERATION [[clang::annotate("safecpp.reset.generation")]]
#define SAFECPP_RETIRE_FIELD [[clang::annotate("safecpp.reset.resource")]]
#define SAFECPP_RESET_CALLBACK(ctx) [[clang::annotate("safecpp.reset.callback." #ctx)]]
#define SAFECPP_ACQUIRE [[clang::annotate("safecpp.acquire")]]
#define SAFECPP_PUBLISH [[clang::annotate("safecpp.publish")]]
// Trusted postconditions on successful return from a void helper.
#define SAFECPP_RESETS(field) [[clang::annotate("safecpp.resets." #field)]]
#define SAFECPP_RETIRES(field) [[clang::annotate("safecpp.retires." #field)]]
#define SAFECPP_ADVANCES(field) [[clang::annotate("safecpp.advances." #field)]]
#else
#define SAFECPP_REUSABLE
#define SAFECPP_RESET_FIELD
#define SAFECPP_PRESERVE
#define SAFECPP_GENERATION
#define SAFECPP_RETIRE_FIELD
#define SAFECPP_RESET_CALLBACK(ctx)
#define SAFECPP_ACQUIRE
#define SAFECPP_PUBLISH
#define SAFECPP_RESETS(field)
#define SAFECPP_RETIRES(field)
#define SAFECPP_ADVANCES(field)
#endif
