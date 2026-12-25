# Offline Ingress translation

[ingress.py](../helpers/config/ingress.py) translates a deliberately narrow
`networking.k8s.io/v1` Ingress JSON object into a self-contained Rut source file.
It uses a separate trusted backend table and does not contact Kubernetes. Use a
trusted input and review the generated source before deployment.

```sh
python3 helpers/config/ingress.py --ingress ingress.json --backends backends.json \
  --class-name rut --namespace demo > generated.rut
```

The backend table is an explicit list of exact namespace, service and numeric
service port bindings. Each binding names one IPv4 address and target port.

```json
{"version":1,"backends":[{"namespace":"demo","service":"main","port":80,"address":"127.0.0.1","targetPort":8080}]}
```

The input requires the configured class and namespace, one hostless HTTP rule,
and 1 to 12 Prefix paths. Paths consist of lowercase ASCII letters, digits and
hyphens in nonempty slash-separated segments, with at most 48 bytes. Backends
must resolve exactly in the table. The table accepts at most 128 unique bindings.
Names are lowercase ASCII DNS-label style names and ports are integers from 1 to
65535. Each input file is limited to 65536 bytes.

The translator rejects unknown fields, annotations, TLS, hosts, default backends,
Exact and implementation-specific paths, named ports, duplicate paths and
unresolved services. Longer prefixes are emitted first with a stable tie order.
The generated routes preserve the request path and query and use the existing
Rut segment-aware route matching. Unmatched paths return 404. The generated
source is checked against the K130 single-file source restrictions.

This is an offline subset and does not watch Kubernetes, resolve services,
manage certificates, implement the full Ingress specification, or reload a
running process. The trusted backend table and the process launching the
resulting source are deployment responsibilities.
