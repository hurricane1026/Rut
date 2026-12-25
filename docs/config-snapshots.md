# Local configuration snapshots

[config.py](../helpers/config/config.py) manages trusted single-file Rut source
snapshots for the next process start. It is a local CLI and an importable Python
standard-library helper. It does not alter a running gateway or implement decK,
a network control plane, or a generic source dependency graph.

Choose a private store path under a trusted parent and a trusted `rut-compile`
binary. The helper creates the store with mode 0700 or requires an existing
caller-owned directory with exactly that mode. Stored files must be regular,
caller-owned, mode 0600, and have one link. Symlinks are rejected. The store is
a trust boundary, so protect its parent and do not allow other writers. Source
files must be regular single-link files and cannot be symlinks.

```sh
C="python3 helpers/config/config.py --store /private/rut-config --compiler /absolute/path/to/rut-compile"
$C snapshot /path/to/config.rut
$C head
$C list
$C plan SNAPSHOT_ID
$C apply SNAPSHOT_ID --expect-id none --expect-revision 0
$C path SNAPSHOT_ID
$C rollback EARLIER_ID --expect-id CURRENT_ID --expect-revision CURRENT_REVISION
```

Each command returns one JSON object. A snapshot ID is the lowercase SHA-256 of
its exact source bytes. `snapshot` accepts nonempty UTF-8 source of at most
65536 bytes, rejects NUL and conservatively rejects either whole word `import`
or `env` even in comments and strings. It invokes the trusted compiler with an
empty environment and discards its output. A compiler error or timeout leaves
HEAD unchanged. These restrictions keep each version self-contained. No source
or compiler artifact is printed.

`plan` checks both snapshots and reports the base HEAD, candidate, whether the
bytes differ, and aggregate byte and line counts. Added and removed line counts
compare multisets, so moving a line alone changes the digest but contributes no
added or removed lines. The summary reveals sizes and counts but no source text.

HEAD is initially `{ "id": null, "revision": 0 }`. Both `apply` and `rollback`
require the exact observed ID and revision. A lock serializes checks and updates.
A change increments revision even when it returns to an earlier ID, preventing
an old expectation from succeeding after an ABA sequence. Applying the current
ID is a no-op and does not increment revision. Operations verify stored digests,
file type and permissions, use atomic replacements, and fsync written files and
the store directory. An interruption may leave an unreferenced snapshot, which
is safe to list or apply later. Store corruption or a stale expectation fails
closed.

`path` validates the requested stored snapshot and returns its absolute path.
Start a new Rut process with that path to use the version. The caller must keep
the private store protected between validation and the new process opening it.
Durability depends on the underlying filesystem and storage. The example does
not distribute snapshots, reload live processes, authenticate remote callers,
or encrypt source. Avoid placing secrets in these files.
