# Container cursors, local counts and static helper lengths

Base: `e4cba7ce2913a71ea296bb3d18ef2240d997bd63`. Inventory 188 -> 178
(eight existing annotations, 170 unannotated), zero additions. All ten original
candidates in seven files are removed, without annotations or name exemptions.

MappedArray retains full-u32 construction/destruction snapshots, contiguous
prefix construction and reverse destruction. Packed trie children retain their
native metadata offsets and count publication before the scalar child write;
all len values 128..255 still reject unchanged. The SlicePool study loop includes
its eighth terminal step. Local rate-limit result witnesses use the four-rule
capacity while preserving native byte arrays and publication before validation.
Password signal rollback carries its four-install bound, partial failure and
reverse restoration. The mandatory consteval timer proof retains every original
transition and now verifies all 120 cases were visited; normal proof object has
no undefined symbols (sanitizer adds only its initialization/global symbols).

Native helper lengths are generated from the same macro list and checked for
matching count. One byte per symbol replaces repeated string scans. A length
marker 129 cannot match the already-capped 128-byte query, preserving behavior
for longer identifiers without restricting the exported symbol table or ABI.

Validation: 10,000 mapped-object lifecycles and 768 packed child states match
baseline prefixes, constructor/destructor order, metadata and all data values,
ordinary and full ASan/UBSan/bounds/leak builds (digest 10550956851849317455).
Both builds pass all 1,766 network / 5,286,692 checks; 109 Arena / 1,878,430;
39 trie / 4,651; 11 select / 26; ten routing properties / 103; 30 timer-model /
7,855,181; and 118 native loader cases (9,805 ordinary / 9,950 sanitized,
polling-dependent). Existing registry tests resolve every exported helper and
reject unlisted/null queries. Password CLI tests independently verify PBKDF2,
binary bounds, private atomic files and terminal/signal cleanup in both builds.
Normal and sanitizer test variants run serially.

Changed runtime/helper/CLI TUs, callbacks, both backends, native loader/exporter
and relevant tests are freshly compiled. Other validated compiler/runtime/
verifier objects and static Debug dependencies are reused, not a clean project
rebuild. Main and password CLIs freshly link with -nostdlib++ and pass ELF/no-C++
dependency checks. Build logs retain corrected target/source selection attempts;
the actual root main.cc and test_routing_properties target are used for results.
The CLI itself is not started merely for the ELF check.

Full 103,308 guard endpoints, 150 production TUs and configured header/SIMD scans
pass. Focus, width, changed-line format, exact inventory and evidence hashes pass.
