# JIT cache, frame and symbol cardinalities

Base: `b18a0626ef72c83df73d786eaf5d2d1bfa886f6c`. Inventory 217 -> 204
(eight existing annotations, 196 unannotated), zero additions. All twelve
remaining ++ sites in codegen.cc and one native addition are eliminated.

JIT-private type-cache count uses its 256-entry bound; call-frame field indices
include the terminal 1030-field limit after eight reserved fields. Convert to
the original LLVM/native field ABI only at publication. Emitted-block count
retains the full u32 domain. Handler names keep the 254-byte clamp; fixed yield
labels and callback suffixes use literal sizes. WebSocket parent validation
uses a presence marker, rejecting a second parent before emission. The existing
postorder, disjoint operand forest bounds regex sequence IDs by kMaxConditions;
sequential roots include their rejecting event. Public/frame layouts, symbol
bytes, type/field ordering, validation and failure behavior remain unchanged.
The private host Ctx count grows to range_int storage; it is not serialized.

Validation: 30,000 handler and 30,000 callback names match baseline return lengths
and every output byte, including zero/tiny/UINT32_MAX advertised capacities,
null destinations, arbitrary name bytes and unknown callback phases. Ordinary
and ASan/UBSan/bounds/leak runs produce digest 15868761478036685494. All 762 JIT
cases / 69,080 checks pass the ordinary build; the sanitizer build passes all 762 / 69,237 checks (polling-dependent
check totals differ). The generator and test TU are freshly compiled. Earlier
validated compiler/runtime/verifier objects and LLVM/Debug archives are reused,
not a clean full-project rebuild.

The initial manual UBSan run failed before a JIT call: its function-type check
reads the 8-byte Clang metadata prefix, absent from generated code at a mapping
boundary. The predecessor generator reproduces the same crash in the same case;
archive the diagnostic and disassembly instead of calling it a pass. CI already
sets RUT_ENABLE_JIT=OFF for its sanitizer job. The successful additional JIT
sanitizer run disables only `function` checking in the test TU, retaining ASan,
other undefined/bounds checks and leak detection in instrumented host code.
Generated machine code itself is not sanitizer-instrumented. No CI sanitizer
settings or production exception policies change.

Full 103,308 guard endpoints, 150 production TUs and configured header/SIMD scans
pass. Focus, width, changed-line format, exact inventory comparison and evidence
hashes pass, without new annotations or function exemptions.
