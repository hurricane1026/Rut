# Internal JWE Compact decryption profile

This profile provides synchronous HTTP route decryption for a fixed direct-key
JWE Compact representation through `jweDecryptDirA256Gcm`. The Optional Bytes
helper is registered for both ORC and native symbol resolution. The server
initializes shard contexts from a trusted startup key file; rotation requires a
restart. Keep key material and plaintext out of logs and public responses.

The accepted protected header is exactly the UTF-8 byte sequence
`{"alg":"dir","enc":"A256GCM"}`, encoded canonically as
`eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0`. Other semantically equivalent JSON
representations are outside this profile. The Compact input has exactly five
segments and an empty encrypted-key segment. Only canonical unpadded base64url
is accepted. The IV is 12 bytes and the authentication tag is 16 bytes. The
ciphertext and plaintext limit is 4096 bytes; empty plaintext is supported.
There is no `kid`, compression, critical extension, external AAD, multiple
recipient, JSON serialization, alternate algorithm or dynamic key selection.

A separately provisioned 32-byte key is used with the existing pinned static
crypto library. The original encoded protected-header segment is the
additional authenticated data. The sender must ensure nonce uniqueness for
each key. Successful authenticated decryption alone does not establish a JWT
signature, issuer, audience, authorization, freshness, or replay protection.
Apply those checks independently where required.

The runtime caller owns the output buffer and must respect the API's aliasing,
capacity, context lifetime and thread ownership rules. Initialize the key context
on the actual shard thread that uses it. A context must not be shared across
threads or used reentrantly. Explicit clear and destruction erase its state.
An authentication or
format failure returns failure with length zero and does not publish plaintext
to the caller's buffer. An authenticated empty plaintext is a successful
zero-length result. Sensitive scratch and key state are cleared by the runtime;
the caller remains responsible for clearing any successful plaintext it owns.

## Request arena and thread binding

`JweDirKey::open_in_arena` publishes authenticated plaintext into a `SliceArena`
with a configured pool. The arena has a 256 KiB request budget. An arena without
an active block is initialized only after authentication and budget checks pass
for nonempty plaintext; failures and authenticated empty plaintext acquire no block. On successful
nonempty publication it is marked sensitive and its storage is wiped on reset
or destruction. Authentication, capacity and allocation failures publish no
plaintext. Callers must keep the result view within the arena lifetime and use
independent storage for the output descriptor.

`JweThreadBinding` owns one key context on its executing thread. `bind` installs
it only after initialization succeeds. A second or nested binding on that thread
fails without disturbing the active binding. Destruction removes the binding
before its key is cleared. `open_shard_jwe` uses the current thread's binding
and delegates to the arena operation. It returns failure when no key is bound.
The binding must remain on its owning thread and cannot be used reentrantly.
The thread binding is installed during shard startup.

## Startup key file

`rut --jwe-key-file PATH` reads exactly 32 raw key bytes from a private regular
file owned by a trusted user. The file is opened without following symbolic
links. Store a uniformly generated independent key in the file, protect its
permissions and do not place key material in the command line, environment,
source, compiled artifacts or logs. The process reads the file once at startup.
Every shard initializes its own thread-local context before the process reports
that it is listening. A key read or shard initialization failure prevents
startup. The temporary startup key is erased after all shards have initialized
or startup has failed. Key rotation requires restart.

The synchronous HTTP route builtin `jweDecryptDirA256Gcm(compact)` returns
`Bytes?`. It requires a direct top-level route `let` and one unwrapped `str`.
Bind the result before unwrapping it. It cannot be used in a route with waits,
HTTP callouts or asynchronous authentication helpers. It is unavailable in
helpers, timers and WebSocket callbacks. A missing key prevents activation of
routes that use the builtin. Key reload requires a process restart.

## Internal helper ABI

`rut_helper_jwe_decrypt_dir_a256gcm` uses the current connection's request
arena and the calling thread's key binding. Its output is an optional byte
view. Failure clears the output fields, while authenticated empty plaintext is
a present zero-length value. A missing connection, arena pool or thread binding
fails. The arena is initialized lazily and sensitive allocations are erased
when the arena is reset or destroyed. Callers must keep the returned view within
the request lifetime and use independent output fields. This internal symbol
implements the fixed JWE route builtin.

## Standards and evidence

This deliberately narrow representation follows the direct-key AES-256-GCM
profile of [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516.html) and
[RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html). Exact header bytes are
an additional local restriction, so this does not claim general JWE Compact
interoperability. The RFC 7516 Appendix A.1 example uses RSA-OAEP and is not an
accepted compact token for this profile. RFC 7520 section 5.6 uses A128GCM and
is also outside the accepted profile.

An independently generated fixed dir/A256GCM fixture was checked using Python
cryptography and Node AES-GCM before this implementation. That fixture is test
material, not a deployable key. Runtime tests and allocation behavior require
separate verification; the independent fixture alone does not establish a
complete implementation or provider interoperability. No claim of zero
request-time allocation is made until per-thread library initialization and
allocation tests establish it.
