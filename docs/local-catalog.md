# Local environment and cluster catalog

The [workspace agent](workspaces.md) accepts an optional `--catalog` path to a
trusted service-owned 0600 JSON file. The manifest explicitly lists API metadata
and observation files. It is loaded at startup, and it does not inspect Rut
routes or discover remote clusters. Entries must reference a configured workspace
and its team. Duplicate team, workspace, environment, cluster, API ID and version
combinations are rejected. At most 64 entries are accepted. Each identifier is
1 to 32 lowercase ASCII letters, digits or hyphens and starts with a letter.

```json
{"version":1,"maxAgeSeconds":300,"entries":[{"team":"red","workspace":"red","environment":"prod","cluster":"east","apiId":"orders","apiVersion":"v1","observation":"/srv/rut/east.json"}]}
```

The observation exporter maintains an independent, trusted local file for each
cluster. A readable observation must be a service-owned 0600 regular single-link
file with no symbolic-link path components. Its contents have this form.

```json
{"id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","observedAt":1700000000}
```

`observedAt` is Unix time in seconds. Missing, malformed, inaccessible, or
future-dated observations produce `unknown` with null observed fields. An
observation older than `maxAgeSeconds` is `stale`. A fresh observation is `match`
when its ID equals the workspace HEAD ID, otherwise it is `drift`. An empty
HEAD with a fresh observation is drift. A stale result includes its validated
observed ID and time. The workspace HEAD provides `desiredId` and
`desiredRevision`. It represents the desired next-start snapshot and makes no
claim about the running process. Trusted exporters and clocks determine the
quality of observations.

Use the existing socket with a single packet such as the following.

```json
{"action":"catalog","workspace":"red","team":"red","requestId":"catalog01"}
```

The agent authorizes the kernel UID and team before reading HEAD or listing
entries. Results are sorted by team, workspace, environment, cluster, API ID and
version. They contain explicit metadata, desired ID and revision, state,
observed ID and time. Filesystem paths and policy are omitted. Each response is
at most 32768 bytes. Clients must provide a receive buffer of at least 32768
bytes for the complete `SOCK_SEQPACKET` message. An oversized result is rejected.
The existing workspace audit records the catalog request.

This is a local, point-in-time catalog. It does not synchronize environments,
verify remote deployments, provide live discovery, or distribute configurations.
Protect the manifest and observation directories from untrusted writers. Deploy
and secure observation exporters separately.
