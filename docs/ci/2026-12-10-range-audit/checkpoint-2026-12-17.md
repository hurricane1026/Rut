# 2026-12-17 scoped integer-range checkpoint

This audit sampled the rebased input
`e946aa8d04ea36d36569eceba8a54193d496d8d3` against the pre-rebase head
`dff661f928dcc6df623515ed4e157245c46399c4`. Both arithmetic gates reported
zero findings within their configured scope on the input. The hosted run passed
all 12 checks. [CI run 50053362124](https://github.com/hurricane1026/Rut/actions/runs/50053362124)

| Inventory | Input | Changed matches since the pre-rebase head |
| --- | ---: | ---: |
| Three lexical patterns for loop initializers, increment/decrement, and compound arithmetic | 3,597 rows | 27 rows |
| Configured Clang source operator positions | 4,625 | 92 positions |
| Configured Clang header operator positions | 2,498 | 43 positions |

The 27 lexical rows comprise 11 guarded integer steps, five `consteval`
model steps, one checked iterator, one pointer advance with a bounded count,
and nine incidental matches. The 92 source and 43 header changes remain
triage candidates identified by text, position, and operator category.
The inventory counts describe the matched positions. Proof coverage is
recorded for reviewed operations.

The Clang inventory used 114 configured Linux owners. It excluded
`src/compiler/ebpf_plan.cc`, `src/runtime/kqueue_backend.cc`, and the five
separately compiled SIMD sources under `src/runtime/simd/`. Other build
configurations, platforms, and operator forms outside the matchers remain open.

## RIR call liveness

Commit `8352b87c38085e65569cf6b4c3df56ba319f8ed8` makes the two reverse scans in
[call_liveness.h](../../../include/rut/compiler/call_liveness.h) explicit. An
admitted nonempty block count produces a strict block slot in `[0, 4096)`.
A nonempty instruction count retains the full `u32` count domain and produces a
strict slot in `[0, UINT32_MAX)`. Each slot visits zero and stops when `try_decrement()`
rejects the next step. The scans retain descending order, phi edge matching,
and the existing liveness bit reads and writes.

The ordinary and ASan/UBSan models agreed on 83,332 reverse steps and 19 RIR
outcomes. The models exercised the zero, one, two, 4,096, and full-width scalar
boundaries. Two compiler-only fixture comparisons passed 235 checks per
build. Configured Clang compilation and scoped policy checks passed.
The optimized function grew from 4,265 to 4,313 bytes with unchanged
linkable symbols and relocation targets. In the isolated RIR chain model,
the 4,096-block median ran 2.5% faster and the one- and two-block medians
took approximately 5–7 ns longer. These measurements cover isolated compiler analysis.

The [December 15 checkpoint](checkpoint-2026-12-15.md) and its
[JSON provenance](checkpoint-2026-12-15.json) retain the earlier audit record.
