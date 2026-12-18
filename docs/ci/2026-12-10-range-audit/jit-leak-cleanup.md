# JIT test resource leak cleanup

Input commit `031fcc6f9d4a9ecd219648183e8c6d593a831287`.

The earlier 68-case sanitizer selection reported 1,039,170 leaked bytes in
1,875 allocations. Running each selected case in a separate process isolated
two JWT tests. Both initialized and compiled a JitEngine without calling its
explicit shutdown method. The engine stores an owning LLVM ORC pointer and
requires shutdown before leaving scope. LLVM/libgcc frames in the leak report
were downstream of this missing test cleanup.

A full JIT sanitizer run then identified the same omission in two WebSocket
tests and additional test-owned AST, HIR and MIR allocations without owners.
The change is confined to tests/test_jit.cc and follows existing test patterns.

| Cases | Cleanup added |
| --- | --- |
| JWT certificate binding and all-scopes checks | Close each engine before RIR teardown |
| Explicit and forward WebSocket control graphs | Close each engine after its final handler call |
| Two range protocol conformance cases | Own parsed AST and successful HIR through unique_ptr |
| Two MIR runtime error cases | Own manually allocated HIR/MIR and generated MIR through unique_ptr |

The compiler owners also cover test assertions and early returns in their
scopes. The engine cleanup follows its existing explicit lifetime contract.
No production runtime or engine API behavior changes.

## Verification

The test translation unit was rebuilt and relinked with the same configured
Debug LLVM/JIT library set. The host runtime_helpers.cc object retains address,
undefined behavior and bounds instrumentation from the preceding audit. Other
translation units use Debug objects. LeakSanitizer intercepts allocations
across the executable and libraries. No leak suppression or detect_leaks=0
setting was used.

All eight affected cases pass in one instrumented process. The original
68-case selection now passes 8,578 checks and exits successfully.
Four instrumented shards pass all 762 JIT cases and 69,218 checks, each with
exit status zero and no sanitizer or leak report. The source scan for local
JitEngine declarations without an explicit shutdown finds none in test cases.
Changed-region clang-format, explicit 32-bit and whitespace checks pass.

The [archive](jit-leak-cleanup.tar.gz) contains individual pre-fix leak logs,
the initial full-suite findings, final per-shard output and build commands.
The [manifest](jit-leak-manifest.json) hashes source and evidence. The previous
[span report](jit-helper-spans.md) remains an immutable record of the earlier
unresolved finding. This report resolves that test ownership finding. Hosted
CI is outside these local results.
