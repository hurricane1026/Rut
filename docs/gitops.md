# Offline GitOps plans

[gitops.py](../helpers/config/gitops.py) compares one source file in a trusted
local checkout with a [K130 snapshot store](config-snapshots.md). It does not
fetch a repository or deploy a running process. The checkout, plan file,
compiler, store parent and CI runner must be trusted. CI must select the desired
revision and verify the checkout according to its own policy. The tool uses the
file bytes present when it reads them and does not require a clean Git tree.

Initialize the K130 store once with its `head` command. A read-only plan needs
that existing private store and its lock file. Point the tool at a trusted
`rut-compile` binary and a relative source path inside the checkout. Symbolic
links in the selected path are rejected. K130's single-file source restrictions
and 64 KiB limit apply. Reading a checkout source can update its access time.
The compiler receives an empty environment and its
output is discarded. A temporary compile directory is created outside the
checkout and store.

A CI job can generate a reviewable plan as follows.

```sh
python3 helpers/config/config.py --store "$STORE" --compiler "$COMPILER" head
python3 helpers/config/gitops.py --store "$STORE" --compiler "$COMPILER" \
  --checkout "$CHECKOUT" --file config.rut --opt 0 plan > plan.json
```

`plan` emits one canonical version 1 JSON object. It contains `baseId`,
`baseRevision`, `candidateId`, `compilerId`, `opt`, `changed`, and `summary`.
The IDs are SHA-256 digests. The summary reports byte and line counts and
multiset additions and removals, without source text. It reveals these sizes
and counts. Equal inputs produce identical output. Reordering lines can change
the candidate ID even if the multiset counts are unchanged.

For a drift check use the same arguments and replace `plan` with `check`.
Its exit status is 0 for no change, 2 for drift, and 3 for invalid input,
compiler failure, or an unavailable store. `plan` and `check` do not create or
modify store entries or HEAD. Keep the generated plan in a trusted artifact
channel and approve it using the surrounding CI system.

A separate deployment step uses the approved file.

```sh
python3 helpers/config/gitops.py --store "$STORE" --compiler "$COMPILER" \
  --checkout "$CHECKOUT" --file config.rut --opt 0 deploy --plan plan.json
```

`deploy` rereads and compiles the checkout file, identifies the opened compiler,
recomputes the complete plan, and requires a byte-for-byte match with the
trusted canonical plan. It then records the candidate through the K130 snapshot
helper and applies it with both the planned ID and revision as preconditions.
A concurrent update fails the precondition even after an ABA sequence. A failed
race may leave an unreferenced snapshot. Repeated deployment of a freshly
computed no-change plan is a no-op. A stale plan must be regenerated and
reviewed. The helper does not sign plans or authenticate the person approving
them. These are responsibilities of the artifact and CI system.

Only optimization levels 0 and 2 are supported by this interface. The plan
binds the chosen level and compiler digest, while K130 stores source only. A
subsequent process start must use the intended compiler and optimization level.
The source snapshot does not contain the compiled artifact. This example does
not synchronize multiple stores or implement live reload or remote delivery.
