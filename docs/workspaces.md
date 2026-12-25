# Local workspace isolation

[workspaces.py](../helpers/config/workspaces.py) runs the
[local administration agent](local-admin.md) for several named workspaces. A
trusted static manifest binds each name to a team, K130 snapshot store, policy,
and audit log. A request selects only a logical workspace name. It never supplies
filesystem paths, source, or a compiler. Every workspace has its own store,
lock, policy and audit file. The agent checks the kernel UID and the policy for
that workspace and team before reading its store.

The manifest is a service-owned regular file with mode 0600 and one link. All
configured paths must be absolute and already exist. Stores must be owned by the
service account with mode 0700. Policy and audit files must be owned by that
account, regular, single-link and mode 0600. Create an empty audit file before
starting. Paths and their components cannot be symbolic links. The manifest,
stores, policy files and audit files cannot overlap or alias one another. The
socket must be outside every store. Protect all parent directories and run the
service with exclusive control of these resources.

```json
{"version":1,"workspaces":[{"name":"red","team":"red","store":"/srv/rut/red/store","policy":"/srv/rut/red/policy.json","audit":"/srv/rut/red/audit.jsonl"},{"name":"blue","team":"blue","store":"/srv/rut/blue/store","policy":"/srv/rut/blue/policy.json","audit":"/srv/rut/blue/audit.jsonl"}]}
```

Each policy uses the K126 format. A rule's UID and team grant roles only inside
the workspace containing that policy. `blocked` overrides other roles. The
service binds one configured team to each workspace. Changes to the manifest
or policies require a restart.

```sh
python3 helpers/config/workspaces.py --manifest "$MANIFEST" --compiler "$COMPILER" \
  --socket "$SOCKET"
```

The socket and each request follow the K126 protocol with the additional required
`workspace` field. The following is a `SOCK_SEQPACKET` request.

```json
{"action":"show","workspace":"red","team":"red","requestId":"request01"}
```

For `select`, include the target snapshot ID and the exact `expectedId` and
`expectedRevision` from that workspace. Selection and rollback affect only its
store and become effective on a subsequent process start. Unknown workspaces
and unauthorized callers receive `denied`. A malformed request with no known
workspace cannot be assigned to an individual workspace audit log. Requests
that identify a known workspace use its K126 audit, including the workspace name.
An audit failure disables further requests for that workspace until restart.
The crash and reconciliation rules from K126 apply separately to each log.

Start one Rut process for each workspace using the path returned by that store's
K130 `path` command. Each process listens on its own port. Two processes can
serve the same route with different configurations. A selection does not reload
an already running process. The example separates control-plane state across processes. Single-process RCU
and a distributed workspace controller remain unsupported. All stores run under
the same service UID, so an actor controlling that UID can access all of them.
Use separate operating-system identities and isolation when that boundary matters.
