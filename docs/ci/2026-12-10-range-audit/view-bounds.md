# Bounded status and buffer endpoint arithmetic

Input commit `2a007c0f8edeb5d88fc9b235658cd02dabaa004d`.

Active and passive health-status membership admit HTTP 200–599 before computing
zero-based offsets. Word positions are admitted into the seven-word bitmap;
bit positions retain the modulo-64 range. Re-anchoring a borrowed buffer view
admits nonnegative destination sizes and offsets before subtracting remaining
capacity. Positive I/O copy witnesses similarly retain nonnegative endpoint
ranges through subtraction. Their range differences fit i64 at both extremes.
Existing status rejection, view clearing, copy-witness and empty-range behavior
is preserved. DESIGN.md records these contracts.

Two bitmap shifts and two endpoint subtractions are removed with zero additions. All three affected
headers have empty configured arithmetic inventories. The project retains 758
entries: eight proof annotations and 750 unannotated candidates. The [site list](view-bound-sites.json)
records coordinates. No gate exceptions or proof annotations are introduced.

## Verification

The configured Debug compiler rebuilds buffer-view and network tests against the
changed inline headers. All five buffer-view cases pass 84 checks. Nine network
selections covering wide copy-span boundaries, passive health and backend health
pass 114 checks. With address, undefined behavior and bounds sanitizers on the
buffer-view test translation unit and its inline header code, all five cases
pass 84 checks with leak detection enabled and no sanitizer/leak report. Other
translation units use Debug objects. No suppression is used.

The full integer gate passes 103,308 fixtures and configured production/cast
scans. A standalone header probe reports zero changed-line arithmetic, checked
result, address, conversion, mixed-sign, nodiscard or parameter warnings.
Changed-region formatting, explicit 32-bit and whitespace checks pass. Hosted
CI is outside these local results. The audit continues in subsequent modules.

The [archive](view-bounds.tar.gz) contains commands, logs and inventories;
the [manifest](view-bound-manifest.json) hashes source and evidence.
