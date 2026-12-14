# Fixed nested JWE authentication

The [example](../examples/jwe-nested-auth.rut) verifies a compact nested token
with `jweNestedIdentity(token, policy) -> str?`. Success returns only the
verified JWT `sub`; failure returns nil. The caller must separately decide
whether that identity may use a route. This profile does not return decrypted
JWTs or claims and does not itself implement scopes, roles, replay prevention or
revocation.

`policy` is a trusted compile/load-time JSON string. Its only top-level members
are `keyFile` and `signing`:

```json
{"keyFile":"/run/secrets/rut-jwe-cek","signing":{"issuer":"https://issuer.example","audience":"gateway","kids":["current"],"jwks":{"keys":[{"kid":"current","kty":"RSA","alg":"RS256","n":"<public-modulus>","e":"AQAB"}]},"requiredType":"JWT"}}
```

Replace the public JWK with valid trusted key material. The signing policy has
exactly the five members shown; remote JWKS, revocation snapshots and other
fields are rejected rather than ignored. The absolute key path identifies exactly
32 raw key bytes, stored in a regular file owned by the gateway's effective user
with no group or other permission bits. The final path component cannot be a
symlink. Protect the containing directories and deployment environment. Invalid,
missing or incorrectly permissioned key files prevent program loading. Replace
the file and deploy a new gateway process to rotate the key. Drain older
instances while they retain their own generation. The CLI does not reload these
keys on SIGHUP. The compiler validates the public policy without reading the CEK.
Native artifacts carry only the path and public policy for this binding.
Offline `--ebpf-plan` and `--emit-ebpf` validate that public policy without
opening the CEK. A diagnostic-loaded program has no JWE sidecar and cannot
authenticate JWE requests; normal serving still requires the private file.
Recompile existing artifacts for native format version 48.

Only a five-segment compact JWE is accepted: the encrypted-key segment must be
empty, and the protected JSON object must have exactly `alg: "dir"`,
`enc: "A256GCM"` and `cty: "JWT"`. The protected segment's original encoded
bytes are AES-GCM additional authenticated data. Base64url must be canonical
and unpadded; the IV is exactly 12 bytes and authentication tag exactly 16.
The core accepts at most 35000 token bytes, decoded header at most 1024 bytes and ciphertext
at most 24576 bytes. Unknown headers, algorithms, compression, key selectors,
noncanonical input and additional segments fail closed.

Use a dedicated HTTPS listener. The example requires TLS and one Authorization
header. Its `bearerToken` extractor accepts at most 24 KiB of token bytes.
The HTTP header limits on the listener and any intermediaries can reduce the
usable size further. Keep headers and decrypted identities out of logs.

Authentication of the GCM tag completes before the plaintext is interpreted.
The plaintext must be a compact RS256 JWS with an approved `kid`, protected
`typ: "JWT"`, and independently valid signature, exact issuer and matching
audience, nonempty subject and valid registered time claims. No JOSE algorithm
is chosen by untrusted input. The encrypted layer does not itself establish
identity. No remote key discovery or unsigned inner token is accepted.

The fixed CEK and cipher context are retained in configuration/shard-owned
memory until generation retirement. Temporary decrypted input, parsed claims,
GCM scratch and key-file staging are cleansed on success and failure. EVP's
per-shard workspace is initialized before request handling. Allocation hooks
exercise successful and rejected warmed decryptions, including maximum bounded
ciphertext and AAD; no OpenSSL allocations occurred in those tests. The returned
subject lives in request-scoped storage; it is application data, not secret key
material. The APIs do not promise that every copy made by the caller or peer is
zeroized.

This is a deliberately narrow interoperability profile, not general JWE, JWK
key management, remote trust discovery or an issuer. Administrators must use a
unique random GCM IV for each encryption under a CEK and manage safe rotation.
