# Fixed public developer portal

The [example](../examples/developer-portal.rut) serves a public HTML page at
`GET /portal`, its OpenAPI document at `GET /openapi.json` and the documented
example at `GET /reports`. The report returns `{"orders":12}` as JSON. The
portal links to the document and displays the same title, version, description
and GET operation. Query strings on these routes are rejected.

The page uses no scripts, stylesheets or external assets. Its response sets a
restrictive Content-Security-Policy and `X-Content-Type-Options: nosniff`. The
JSON responses also set `nosniff`, and the report sets `Cache-Control: no-store`.
These routes are public and contain example data. Apply deployment-specific
access controls and transport protection when exposing other data.

The single source is [openapi.json](../examples/portal/openapi.json). After
editing it, run `python3 scripts/generate_developer_portal.py` to regenerate the
Rut example. Run the same command with `--check` to verify that the checked-in
snapshot matches. The CTest integration checks the snapshot and the live HTTP
contract. Generation uses the Python standard library and happens before the Rut
program is loaded. The ordinary build does not rewrite the example.

The generator accepts only OpenAPI 3.0.3 with the documented fixed `/reports`
GET, its one 200 JSON response, the fixed object schema and the `orders: 12`
example. Title, version, description, summary and response description are
bounded strings. Unknown fields, unsupported constraints, duplicate JSON names,
control characters and a different schema or example are rejected. Text is
escaped for HTML and Rut strings. The JSON document is serialized from the same
validated source. Expanding the supported contract requires extending the
validator, generated implementation and tests together.

This is a static example portal. It has no account system, dynamic catalog,
interactive console, arbitrary OpenAPI import or full OpenAPI validator. Tests
use local HTTP and do not contact external services.
