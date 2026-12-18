# JWT token cursor and base64url bounds

Base: `dcefa2d27c651400a64fdad4f93fe36a184e0daa`.

All 16 remaining ES256/RS256 decoder candidates are replaced. Inventory:
326 → 310 entries, including the same eight annotations (302 unannotated).
No additions, new exemptions, size-limit or cryptographic algorithm changes.

Token delimiter positions and decoded-byte counters carry the encoded-input
budget. Signature and payload extraction uses admitted slices. Sextets are
0–63 and pending bits are 0–7. Scaling the bounded accumulator by 64 fits i64;
explicit modulo 2^32 preserves the previous unsigned-32 rolling semantics.
Modulo eight retains pending bits, while unsigned byte-alias output preserves
all eight bits on signed and unsigned plain-char ABIs.

Normal and leak-enabled ASan/UBSan/bounds pass six ES256 cases / 1,737 checks,
20 RS256 cases / 4,331 checks and three JWT-group cases / 1,554 checks. The changed
decoder TUs are freshly compiled, with current validated policy/allocator-related
objects. Other compiler/JIT/native archives and the adjacent rut-compile are
reused build artifacts; this is scoped validation rather than a clean build.

300,000 differential cases compare success/failure, reported lengths and all
partial output bytes with the pinned baseline. Invalid characters, noncanonical
tails and varying/negative output capacities are included, normal and sanitizer.
The two current decoder bodies are checked identical after local variable-name
normalization. A local -O3 decode smoke benchmark records 16/128/1024/8192-byte
inputs with five alternating runs; raw timings are archived. Per-bit admission
checks were removed by retaining the modulo-eight range instead. No end-to-end
performance or CI speed claim is based on this benchmark.

Full policy endpoint fixtures, 150 production TUs and configured header/SIMD
scans pass. Each decoder is separately probed to avoid anonymous-namespace
collisions. Focus, width, changed-line format and zero-addition comparisons pass.
The manifest binds source and evidence hashes.
