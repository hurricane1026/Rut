# Bounded raw query editing

[query-edit.rut](../examples/query-edit.rut) uses the reusable
[query_edit.rut](../examples/middleware/query_edit.rut) helpers with `set_path`
to construct an explicit forwarding target. `GET /edit` removes every `debug`
field, removes every existing `limit` field and appends `limit=20`, then appends
`tag=gateway` without removing earlier `tag` fields. Surviving fields retain
their original order and bytes. `GET /remove` only removes `debug`. When no
fields remain it forwards the path without a question mark.

The input query, excluding `?`, is limited to 1024 bytes and 16 fields. A
longer query receives 414. More than 16 fields, empty segments, empty keys,
semicolon separators or malformed percent escapes receive 400. An absent query
and a bare `?` are both treated as empty. Allocation or split failure receives
503. The validator accepts unreserved ASCII keys (`A–Z`, `a–z`, digits, `_`,
`.`, `~`, `-`), bare keys, and `key=`. Values accept those bytes, `+`, `/`,
`?`, `=`, and well-formed percent triplets. No field is percent-decoded, `+` is
not translated to a space, and key comparison is case-sensitive. For example,
`debugging` and `Debug` are distinct from `debug`. Encoded keys are rejected.

The example appends fixed fields. Callers accepting a dynamic key and value
must first use `validAdded(key, value)` and impose their own length bounds.
This rejects raw `&` and other invalid bytes before assembly. `append`, `keep`
and `target` expect validated inputs and do not themselves sanitize data. The
forwarded path must also satisfy the existing origin-form target constraints
in the [language card](language-card.md#runtime-forwarding-targets).

The example supports the bounded byte-level rules described above. HTTP method
mutation and general URI, form and query mutation APIs remain unavailable.
