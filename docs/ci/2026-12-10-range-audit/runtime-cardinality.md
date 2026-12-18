# Runtime cardinalities and full-domain timestamp differences

Base: `4cb7adcb4f66d58183e626e637020f2ff59ef745`. Inventory 237 -> 217
(eight existing annotations, 209 unannotated), zero additions. All twenty
candidates in nine modified files are removed without annotations/exemptions.

Local range_int witnesses cover host/unique-header counts (full u32 domain),
rejecting second duplicate headers, sixteen custom headers, the rejecting
seventeenth webhook signature, password entries, eBPF candidates and TLS issuer
matches (full nonnegative OpenSSL int count). Two-slot HTTP reservations keep
slot metadata and native reservation-count publication in their original order.
SPSC native cursor/record layouts remain unchanged; typed successor/wrap and
bounded drain counts preserve negative/zero limits and publication ordering.
JWT scope indices include the validated terminal delimiter and post-delimiter
position; positive issued/expiry/current dates retain their full i64 domain
through typed subtraction. No public field, ABI or ownership changes.

Validation: baseline/current comparisons agree on 500,000 SPSC operations over
capacities 1/2/3/7/31, 20,000 plan admission/count checks, 50,000 scope-list cases
and 20,000 lifetime cases including signed extrema. Ordinary and ASan/UBSan/
bounds/leak runs produce digest 13389839884471823216. Plan comparisons exercise
header/bytecode validation, not live kernel eBPF loading. The comparison's pinned
51c4d6ad6 predecessor has byte-identical baseline source for these three files.

Ordinary and sanitizer/leak tests pass: 1,766 network / 5,286,692 checks; 49 HTTPS
(the timing-dependent polling yields 1,925 ordinary / 1,929 sanitized checks);
19 JWT / 3,912; five webhook / 685; 30 timer-model / 7,855,181; 55 access-log /
4,375; and 29 H1 TLS / 1,484. These cover both backends, reservation failures,
reset/cancellation isolation and existing TLS integration; no new live CRL CLI
scenario is claimed. Normal/sanitizer test variants run serially to avoid fixed
fixture paths. Changed runtime TUs, callbacks, both backends and relevant test
TUs are freshly compiled. Other validated runtime objects/verifier and static
Debug dependencies are reused, not a clean whole-project build. Gateway cases
belong to test_network; an initial attempt to link a standalone target was
corrected in the build log, and the combined target uses its fresh gateway TU.

Full 103,308 guard endpoints, 150 production TUs and configured headers/SIMD
scans pass. Its changed-line baseline is the broader 51c4d6ad6 predecessor;
exact inventory comparison uses the stated base. Focus, width, changed-line
format and source/evidence hashes pass.
