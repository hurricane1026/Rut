# Local snapshot administration

[admin.py](../helpers/config/admin.py) exposes a local Linux `AF_UNIX`
`SOCK_SEQPACKET` service for an existing [K130 snapshot store](config-snapshots.md).
It selects a previously verified snapshot for the next process start. It does not
change a running gateway, create snapshots from requests, or provide a network
management API.

Run the service as the account that exclusively owns the store, its private
policy, and its audit file. Clients receive access only to the socket. The
socket parent and audit parent must be service-owned directories with no group
or other write permission. The default socket mode is 0600. For a dedicated
client group, arrange group ownership and directory traversal, then use
`--socket-mode 0660`. Protect every ancestor of these paths. The service refuses
to replace an existing socket path. It accepts one packet of at most 2048 bytes
per connection and derives the caller UID from Linux `SO_PEERCRED`.

The trusted startup policy is a service-owned regular JSON file with mode 0600
and one link. It is loaded once at startup. Restart the service to change it.
For example, replace the UID with the client's actual numeric UID.

```json
{"version":1,"rules":[{"uid":1000,"team":"red","roles":["reader","release"]}]}
```

Rules for the same UID and team combine. `reader` permits `show`, `release`
permits `show` and `select`, and `blocked` overrides all other grants for that
UID and team. Every unlisted pair is denied. One service instance binds one
trusted `--team` to one store. A permitted caller for another team receives
`unavailable`. Separate instances and stores are needed for separate teams.
There is no tenant provisioning or dynamic policy administration.

```sh
python3 helpers/config/admin.py --store "$STORE" --compiler "$COMPILER" \
  --policy "$POLICY" --audit "$AUDIT" --socket "$SOCKET" --team red
```

Send one UTF-8 JSON object per connection. Each request needs a team and a
caller-supplied `requestId` of 8 to 64 ASCII letters, digits, underscore or
hyphen. `show` has exactly these fields.

```json
{"action":"show","team":"red","requestId":"request01"}
```

`select` has the following fields. Use a real snapshot ID and the exact current
HEAD ID and revision from `show`. Use null and revision zero for an empty HEAD.

```json
{"action":"select","team":"red","requestId":"request02","target":"SNAPSHOT_ID","expectedId":"CURRENT_ID","expectedRevision":1}
```

Unknown fields, including asserted identity, paths, compiler and source, are
rejected. Responses are JSON with a `status`. Successful selection reports
`selected-for-next-start` and the new ID and revision. Other statuses include
`invalid`, `denied`, `unavailable`, `conflict`, `invalid-snapshot`,
`store-failure`, and `audit-unavailable`. The service validates the target and
compares both expected values before the mutation. K130 repeats that comparison
under its lock, preventing stale and ABA updates.

Every request has a server-generated `eventId`. The audit JSONL records the
kernel UID, team, action, request ID, event ID, expected revision and ID, target,
phase and status. For a valid selection, the service appends and fsyncs an
intent before calling the K130 change, then appends and fsyncs the result. An
audit failure prevents further operations in that process. A failure while
recording the result can occur after HEAD changed. `audit-unavailable` therefore
does not establish whether the selection took effect.

A crash can leave a durable intent without a result. Operators must reconcile
such events against HEAD and their own deployment records before resuming. A
partial final JSONL record causes startup to fail until the log is repaired and
reconciled. Audit storage, backups, retention, monitoring, and recovery are the
operator's responsibility. A local privileged user or an attacker controlling
the service account can bypass this example. The serial service is intended for
trusted local clients and has no rate limiting or remote identity federation.
