# Offline local site releases

[release.py](../helpers/config/release.py) plans one site at a time using the
[K134 offline plan](gitops.md) and K130 snapshot store. The release directory
contains exactly `source.rut` and `release.json`. Source must satisfy the K130
single-file restrictions. It must be trusted and contain no secrets.

```json
{"version":1,"release":"r1","sourceId":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","targets":["site-a","site-b"]}
```

`sourceId` is the SHA-256 of the exact source bytes. Release and site names use
1 to 32 lowercase letters, digits or hyphens. Targets must be unique. The
release manifest contains no local paths, credentials or compiled artifacts.
The source digest and target membership are checked on every operation.

The operator supplies a trusted fixed site name, store and compiler for each
site. Keep that mapping in protected deployment configuration. Initialize each
store using K130 before planning. The compiler must be trusted. The following
commands plan and deploy site A.

```sh
python3 helpers/config/release.py --release-dir "$RELEASE" --site site-a \
  --store "$SITE_A_STORE" --compiler "$SITE_A_COMPILER" --opt 0 plan > site-a.json
python3 helpers/config/release.py --release-dir "$RELEASE" --site site-a \
  --store "$SITE_A_STORE" --compiler "$SITE_A_COMPILER" --opt 0 deploy --plan site-a.json
```

The canonical plan binds the release manifest, source digest, site name, local
store identity and K134 plan. The latter binds compiler digest, optimization
level and base ID and revision. Keep plans in a trusted review channel. Deploy
recomputes and compares the complete plan before snapshotting and selecting the
source with K130's revision and ID preconditions. A plan for another site or
store, altered release, changed compiler or stale base is rejected. A failed
race can leave an unreferenced snapshot. A site receipt reports its `desired`
HEAD and `live` as `unknown`.

Each command addresses one site. A later failure at another site does not undo
an earlier selection. Review each receipt and use K130 to select a previous
snapshot if rollback is required. Start or restart each site's process with its
selected snapshot and configured compiler and optimization level. Only trusted
sources without side effects should be used for actual runtime probes.

This example performs no remote distribution, managed hosting, live-state
verification, traffic switching or cross-site transaction. The operator manages
trusted site configuration, delivery, review, process lifecycle and recovery.
