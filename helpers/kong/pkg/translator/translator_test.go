package translator

import (
	"fmt"
	"strings"
	"testing"

	"github.com/hurricane1026/Rut/helpers/kong/pkg/model"
)

func TestTranslateClassicKongFeatures(t *testing.T) {
	raw := `{
  "_format_version": "3.0",
  "upstreams": [
    {
      "name": "orders-pool",
      "algorithm": "round-robin",
      "host_header": "orders-pool:80",
      "targets": [
        {"target": "127.0.0.1:9001", "weight": 3},
        {"target": "127.0.0.1:9002", "weight": 1},
        {"target": "127.0.0.1:9003", "weight": 0}
      ]
    },
    {
      "name": "tenant-pool",
      "algorithm": "consistent-hashing",
      "hash_on": "header",
      "hash_on_header": "X-Tenant-ID",
      "targets": [
        {"target": "127.0.0.1:9101", "weight": 100},
        {"target": "127.0.0.1:9102", "weight": 100}
      ]
    }
  ],
  "consumers": [
    {
      "username": "alice",
      "custom_id": "cust-001",
      "keyauth_credentials": [{"key": "alice-secret"}],
      "acls": [{"group": "admins"}, {"group": "orders"}]
    },
    {
      "username": "bob",
      "custom_id": "cust-002",
      "keyauth_credentials": [{"key": "bob-secret"}],
      "acls": [{"group": "readonly"}]
    }
  ],
  "plugins": [
    {
      "name": "request-transformer",
      "config": {
        "remove": {"headers": ["X-Policy"]},
        "add": {"headers": ["X-Policy:global"]}
      }
    }
  ],
  "services": [
    {
      "name": "orders",
      "host": "orders-pool",
      "port": 80,
      "plugins": [
        {
          "name": "request-transformer",
          "config": {
            "remove": {"headers": ["X-Policy"]},
            "add": {"headers": ["X-Policy:service"]}
          }
        },
        {
          "name": "response-transformer",
          "config": {
            "remove": {"headers": ["X-Internal", "X-Powered-By"]},
            "add": {"headers": ["X-Powered-By:Rut-Kong"]}
          }
        }
      ],
      "routes": [
        {
          "name": "orders-api",
          "paths": ["/api/orders/"],
          "methods": ["GET"],
          "strip_path": true,
          "preserve_host": true,
          "plugins": [
            {"name": "key-auth", "config": {"key_names": ["apikey"], "key_in_query": false, "hide_credentials": true}},
            {"name": "acl", "config": {"allow": ["orders"]}},
            {"name": "ip-restriction", "config": {"allow": ["127.0.0.0/8"]}},
            {"name": "cors", "config": {"origins": ["https://app.example.com"], "methods": ["GET", "POST"], "credentials": true, "max_age": 600}},
            {"name": "correlation-id", "config": {"header_name": "X-Request-ID", "generator": "uuid", "echo_downstream": false}}
          ]
        },
        {
          "name": "orders-limited",
          "paths": ["/api/limited"],
          "methods": ["GET"],
          "strip_path": false,
          "plugins": [
            {"name": "rate-limiting", "config": {"minute": 60, "policy": "local", "limit_by": "ip"}}
          ]
        },
        {
          "name": "orders-override",
          "paths": ["/api/override"],
          "strip_path": false,
          "plugins": [
            {
              "name": "request-transformer",
              "config": {
                "remove": {"headers": ["X-Policy"]},
                "add": {"headers": ["X-Policy:route"]}
              }
            }
          ]
        },
        {
          "name": "orders-blocked",
          "paths": ["/api/admin"],
          "plugins": [
            {"name": "request-termination", "config": {"status_code": 403, "body": "blocked"}}
          ]
        }
      ]
    },
    {
      "name": "catalog-cache",
      "url": "http://127.0.0.1:9200",
      "routes": [
        {
          "name": "cached-catalog",
          "paths": ["/api/catalog"],
          "methods": ["GET"],
          "strip_path": false,
          "preserve_host": true,
          "plugins": [
            {"name": "proxy-cache", "config": {"cache_ttl": 30, "strategy": "memory"}},
            {"name": "request-transformer", "config": {}}
          ]
        }
      ]
    },
    {
      "name": "tenants",
      "host": "tenant-pool",
      "routes": [
        {
          "name": "tenant-route",
          "hosts": ["tenants.example.test"],
          "paths": ["/v1/items"],
          "headers": {"X-Variant": ["blue"]},
          "strip_path": false,
          "preserve_host": true
        }
      ]
    }
  ]
}`

	cfg, err := model.ParseConfig([]byte(raw))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	res, err := Translate(cfg, Options{
		ListenAddr:                     "127.0.0.1:8080",
		AllowSegmentPrefixPaths:        true,
		AllowGcraRateLimiting:          true,
		AllowHeaderOnlyHideCredentials: true,
		AllowBroadProxyCache:           true,
		AllowFirstHeaderMatch:          true,
		AllowDefaultServiceTimeouts:    true,
	})
	if err != nil {
		t.Fatalf("Translate failed: %v (diags=%+v)", err, res.Diagnostics)
	}

	mustContain := []string{
		`listen 127.0.0.1:8080`,
		`backends: ["127.0.0.1:9001": 3, "127.0.0.1:9002": 1, "127.0.0.1:9003": 0]`,
		`backends: ["127.0.0.1:9101": 100, "127.0.0.1:9102": 100]`,
		`resp.set("Access-Control-Allow-Origin", "https://app.example.com")`,
		`resp.remove("X-Internal")`,
		`resp.set("X-Powered-By", "Rut-Kong")`,
		`@rateLimit(limit: 60, window: 1m, burst: 60, by: ip, scope: global)`,
		`@cache(ttl: 30s)`,
		`route OPTIONS "/api/orders/"`,
		`ipInCidr(req.remoteAddr, "127.0.0.0/8")`,
		`let pending_cid = uuid()`,
		`req.remove("apikey")`,
		`req.set("X-Consumer-Username", auth_user)`,
		`req.remove("X-Consumer-ID")`,
		`req.remove("X-Credential-Identifier")`,
		`req.remove("X-Anonymous")`,
		`req.remove("X-Anonymous-Consumer")`,
		`func kongAuthGroups_orders_api(_ user: str) -> str`,
		`if user == "alice" { "admins, orders" }`,
		`req.set("X-Consumer-Groups", kongAuthGroups_orders_api(auth_user))`,
		`guard auth_user == "alice" else { return response(403, body: b"{\"message\":\"You cannot consume this service\"}", headers: { "Content-Type": "application/json; charset=utf-8" }) }`,
		`req.set("X-Policy", "service")`,
		`req.set("X-Policy", "route")`,
		`req.set("Host", "orders-pool:80")`,
		`return response(403, body: b"blocked")`,
		`@host("tenants.example.test")`,
		`let kong_hdr_pending_0 = req.header("X-Variant").or("").lower()`,
		`guard kong_hdr_val_0 == "blue" else { return 404 }`,
		`let kong_hash_key = kongPickNonEmpty(req.header("X-Tenant-ID").or(""), " ")`,
		`load_balance: .consistentHash, hash_key: kong_hash_key`,
		`target_transform: { strip_prefix: "/api/orders/", replace_prefix: "/", mode: .rawPrefix }`,
	}
	for _, needle := range mustContain {
		if !strings.Contains(res.RutSource, needle) {
			t.Errorf("generated .rut missing %q\n--- generated ---\n%s", needle, res.RutSource)
		}
	}
}

func TestPluginScopeOverrideAndDisable(t *testing.T) {
	raw := `{
  "_format_version": "3.0",
  "plugins": [
    {"name": "request-transformer", "config": {"remove": {"headers": ["X-Scope"]}, "add": {"headers": ["X-Scope:global"]}}}
  ],
  "services": [
    {
      "name": "svc",
      "url": "http://127.0.0.1:9000",
      "routes": [
        {
          "name": "disabled-route",
          "paths": ["/disabled"],
          "strip_path": false,
          "plugins": [
            {"name": "request-transformer", "enabled": false}
          ]
        },
        {
          "name": "inherited-route",
          "paths": ["/inherited"],
          "strip_path": false
        }
      ]
    }
  ]
}`
	cfg, err := model.ParseConfig([]byte(raw))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if strings.Count(res.RutSource, `req.set("X-Scope", "global")`) != 2 {
		t.Fatalf("expected disabled route plugin not to suppress global ancestor (want 2 occurrences of X-Scope:global), got:\n%s", res.RutSource)
	}
}

func TestReviewFixesBehavior(t *testing.T) {
	t.Run("strip_path non-trailing slash handles exact and descendant", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{"name": "api", "paths": ["/api"], "strip_path": true, "preserve_host": true}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		for _, want := range []string{
			`if req.pathOnly == "/api"`,
			`strip_prefix: "/api", replace_prefix: "/", mode: .rawPrefix`,
			`strip_prefix: "/api/", replace_prefix: "/", mode: .rawPrefix`,
		} {
			if !strings.Contains(res.RutSource, want) {
				t.Errorf("missing %q in:\n%s", want, res.RutSource)
			}
		}
	})

	t.Run("proxy-cache without methods retains uncached fallback", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "cached",
					"paths": ["/cache"],
					"preserve_host": true,
					"plugins": [{"name": "proxy-cache", "config": {"cache_ttl": 15, "strategy": "memory"}}]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowBroadProxyCache: true, AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		for _, want := range []string{
			"@cache(ttl: 15s)\nroute GET \"/cache\"",
			"\nroute \"/cache\"",
		} {
			if !strings.Contains(res.RutSource, want) {
				t.Errorf("missing %q in:\n%s", want, res.RutSource)
			}
		}
		if strings.Contains(res.RutSource, "@cache(ttl: 15s)\nroute \"/cache\"") {
			t.Errorf("fallback route must not carry @cache:\n%s", res.RutSource)
		}
	})

	t.Run("preserve_host false emits Host rewrite", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{"name": "r", "paths": ["/"], "preserve_host": false, "strip_path": false}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		if !strings.Contains(res.RutSource, `req.set("Host", "127.0.0.1:9000")`) {
			t.Fatalf("expected Host rewrite, got:\n%s", res.RutSource)
		}
	})

	t.Run("cors omits headers reflects Access-Control-Request-Headers", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/cors"],
					"methods": ["GET"],
					"preserve_host": true,
					"plugins": [{"name": "cors", "config": {"origins": ["https://a.example"], "methods": ["GET"]}}]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		for _, want := range []string{
			`guard req.header("Origin").or("") != "" && req.header("Access-Control-Request-Method").or("") != "" else { return 404 }`,
			`resp.set("Access-Control-Allow-Headers", req.header("Access-Control-Request-Headers"))`,
		} {
			if !strings.Contains(res.RutSource, want) {
				t.Errorf("missing %q in:\n%s", want, res.RutSource)
			}
		}
	})

	t.Run("consistent-hashing hash_on ip uses req.remoteAddr", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"upstreams": [{
				"name": "ip-pool",
				"algorithm": "consistent-hashing",
				"hash_on": "ip",
				"targets": [{"target": "127.0.0.1:9101", "weight": 100}]
			}],
			"services": [{
				"name": "s",
				"host": "ip-pool",
				"routes": [{"name": "r", "paths": ["/"], "preserve_host": true, "strip_path": false}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		if !strings.Contains(res.RutSource, "load_balance: .consistentHash, hash_key: req.remoteAddr") {
			t.Fatalf("expected hash_key: req.remoteAddr, got:\n%s", res.RutSource)
		}
	})

	t.Run("transformer append emits req.add and resp.add", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/append"],
					"preserve_host": true,
					"strip_path": false,
					"plugins": [
						{"name": "request-transformer", "config": {
							"remove": {"headers": ["X-Tag"]},
							"append": {"headers": ["X-Tag:one", "X-Tag:two"]}
						}},
						{"name": "response-transformer", "config": {
							"append": {"headers": ["Set-Cookie:a=1", "Set-Cookie:b=2"]}
						}}
					]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		for _, want := range []string{
			`req.remove("X-Tag")`,
			`req.add("X-Tag", "one")`,
			`req.add("X-Tag", "two")`,
			`resp.add("Set-Cookie", "a=1")`,
			`resp.add("Set-Cookie", "b=2")`,
		} {
			if !strings.Contains(res.RutSource, want) {
				t.Errorf("missing %q in:\n%s", want, res.RutSource)
			}
		}
	})

	t.Run("key-auth extracts every configured key_names entry", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"consumers": [{"username": "alice", "keyauth_credentials": [{"key": "secret"}]}],
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/auth"],
					"preserve_host": true,
					"strip_path": false,
					"plugins": [{
						"name": "key-auth",
						"config": {"key_names": ["apikey", "X-API-Key"], "key_in_query": false, "hide_credentials": false}
					}]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		want := `kongPickPresent(req.headerCount("apikey"), req.uniqueHeader("apikey").or(""), req.uniqueHeader("X-API-Key").or(""))`
		if !strings.Contains(res.RutSource, want) {
			t.Fatalf("missing %q in:\n%s", want, res.RutSource)
		}
		if !strings.Contains(res.RutSource, `if count != 0 { primary } else { fallback }`) {
			t.Errorf("expected kongPickPresent to stop at count != 0 in:\n%s", res.RutSource)
		}
		if strings.Contains(res.RutSource, `guard req.headerCount(`) {
			t.Errorf("unexpected unconditional duplicate header guard in:\n%s", res.RutSource)
		}
		if !strings.Contains(res.RutSource, `guard auth_user != "" else { return response(401, body: b"{\"message\":\"No API key found in request\"}", headers: { "Content-Type": "application/json; charset=utf-8", "WWW-Authenticate": "Key" }) }`) {
			t.Errorf("missing structured JSON auth_user guard in:\n%s", res.RutSource)
		}
	})

	t.Run("request-termination encodes exact-byte b literal", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/deny"],
					"plugins": [{"name": "request-termination", "config": {"status_code": 403, "message": "denied"}}]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		want := `return response(403, body: b"{\"message\":\"denied\"}", headers: { "Content-Type": "application/json; charset=utf-8" })`
		if !strings.Contains(res.RutSource, want) {
			t.Fatalf("missing %q in:\n%s", want, res.RutSource)
		}
		if strings.Contains(res.RutSource, `chain `) {
			t.Fatalf("request-termination Content-Type must not emit chain after in:\n%s", res.RutSource)
		}
	})

	t.Run("service path applies to root routes with default strip_path", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000/base",
				"routes": [{"name": "root", "paths": ["/"], "preserve_host": true}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		for _, want := range []string{
			`if req.pathOnly == "/"`,
			`target_transform: { strip_prefix: "/", replace_prefix: "/base", mode: .rawPrefix }`,
			`target_transform: { strip_prefix: "/", replace_prefix: "/base/", mode: .rawPrefix }`,
		} {
			if !strings.Contains(res.RutSource, want) {
				t.Errorf("missing %q in:\n%s", want, res.RutSource)
			}
		}
	})

	t.Run("https-only route emits req.isTls guard", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{"name": "tls", "paths": ["/secure"], "protocols": ["https"], "preserve_host": true, "strip_path": false}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		if !strings.Contains(res.RutSource, "guard req.isTls else { return 426 }") {
			t.Fatalf("missing req.isTls guard in:\n%s", res.RutSource)
		}
	})

	t.Run("routes emit fail-closed path normalization guards", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{"name": "api", "paths": ["/api/"], "preserve_host": true, "strip_path": false}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		for _, want := range []string{
			"guard let norm_path = req.normalizedPath else { return 400 }",
			"guard req.pathOnly == norm_path else { return 400 }",
		} {
			if !strings.Contains(res.RutSource, want) {
				t.Errorf("missing %q in:\n%s", want, res.RutSource)
			}
		}
	})

	t.Run("request-termination emits configured content_type", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "deny",
					"paths": ["/deny/"],
					"plugins": [{"name": "request-termination", "config": {"status_code": 403, "message": "denied", "content_type": "application/json"}}]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		if !strings.Contains(res.RutSource, `return response(403, body: b"{\"message\":\"denied\"}", headers: { "Content-Type": "application/json" })`) {
			t.Fatalf("missing Content-Type directly on termination response in:\n%s", res.RutSource)
		}
		if strings.Contains(res.RutSource, `chain `) {
			t.Fatalf("request-termination Content-Type must not emit chain after in:\n%s", res.RutSource)
		}
	})

	t.Run("service URL preserves percent-encoded path", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000/base%2Ftenant",
				"routes": [{"name": "r", "paths": ["/"], "preserve_host": true}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		for _, want := range []string{
			`if req.pathOnly == "/"`,
			`target_transform: { strip_prefix: "/", replace_prefix: "/base%2Ftenant", mode: .rawPrefix }`,
			`target_transform: { strip_prefix: "/", replace_prefix: "/base%2Ftenant/", mode: .rawPrefix }`,
		} {
			if !strings.Contains(res.RutSource, want) {
				t.Errorf("missing %q in:\n%s", want, res.RutSource)
			}
		}
	})

	t.Run("ip-restriction message encodes exact-byte b literal", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/"],
					"plugins": [{"name": "ip-restriction", "config": {"deny": ["10.0.0.0/8"], "message": "line1\n\"quoted\""}}]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		want := `return response(403, body: b"{\"message\":\"line1\\n\\\"quoted\\\"\"}", headers: { "Content-Type": "application/json; charset=utf-8" })`
		if !strings.Contains(res.RutSource, want) {
			t.Fatalf("missing %q in:\n%s", want, res.RutSource)
		}
	})

	t.Run("literal non-regex route header still translates", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{"name": "r", "paths": ["/"], "headers": {"X-Tenant": ["Acme-42"]}, "preserve_host": true}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowFirstHeaderMatch: true, AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		if !strings.Contains(res.RutSource, `guard kong_hdr_val_0 == "acme-42" else { return 404 }`) {
			t.Fatalf("missing literal header guard in:\n%s", res.RutSource)
		}
	})

	t.Run("acl hide_groups_header false populates trusted groups and true strips it", func(t *testing.T) {
		build := func(hide bool) string {
			hideStr := "false"
			if hide {
				hideStr = "true"
			}
			raw := `{
				"_format_version": "3.0",
				"consumers": [
					{"username": "alice", "keyauth_credentials": [{"key": "k1"}], "acls": [{"group": "orders"}, {"group": "admins"}, {"group": "orders"}]},
					{"username": "bob", "keyauth_credentials": [{"key": "k2"}], "acls": [{"group": "readonly"}]}
				],
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"name": "r",
						"paths": ["/"],
						"preserve_host": true,
						"plugins": [
							{"name": "key-auth", "config": {"key_names": ["apikey"], "key_in_query": false}},
							{"name": "acl", "config": {"allow": ["orders"], "hide_groups_header": ` + hideStr + `}}
						]
					}]
				}]
			}`
			cfg, err := model.ParseConfig([]byte(raw))
			if err != nil {
				t.Fatalf("ParseConfig failed: %v", err)
			}
			res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
			if err != nil {
				t.Fatalf("Translate failed: %v", err)
			}
			return res.RutSource
		}

		shown := build(false)
		for _, want := range []string{
			`func kongAuthGroups_r(_ user: str) -> str`,
			`if user == "alice" { "orders, admins" }`,
			`req.set("X-Consumer-Groups", kongAuthGroups_r(auth_user))`,
		} {
			if !strings.Contains(shown, want) {
				t.Errorf("hide_groups_header=false missing %q in:\n%s", want, shown)
			}
		}

		hidden := build(true)
		if strings.Contains(hidden, "kongAuthGroups_") {
			t.Errorf("hide_groups_header=true should not emit kongAuthGroups helper:\n%s", hidden)
		}
		if !strings.Contains(hidden, `req.remove("X-Consumer-Groups")`) {
			t.Errorf("hide_groups_header=true must remove X-Consumer-Groups:\n%s", hidden)
		}
	})

	t.Run("correlation-id runs before request-transformer mutating same header", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/"],
					"preserve_host": true,
					"plugins": [
						{"name": "correlation-id", "config": {"header_name": "X-Request-ID", "generator": "uuid", "echo_downstream": false}},
						{"name": "request-transformer", "config": {
							"remove": {"headers": ["X-Request-ID"]},
							"add": {"headers": ["X-Request-ID:fixed"]}
						}}
					]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		cidIdx := strings.Index(res.RutSource, `req.set("X-Request-ID", kongPickNonEmpty(req.header("X-Request-ID").or(""), generated_cid))`)
		xfIdx := strings.Index(res.RutSource, `req.set("X-Request-ID", "fixed")`)
		if cidIdx < 0 || xfIdx < 0 || cidIdx >= xfIdx {
			t.Fatalf("expected correlation-id set (idx=%d) before request-transformer set (idx=%d):\n%s", cidIdx, xfIdx, res.RutSource)
		}
	})

	t.Run("literal and ipv6 cors origins still translate", func(t *testing.T) {
		for _, origin := range []string{"*", "https://app.example.com", "http://[::1]:8080"} {
			raw := `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"name": "r",
						"paths": ["/"],
						"methods": ["GET"],
						"preserve_host": true,
						"plugins": [{"name": "cors", "config": {"origins": ["` + origin + `"]}}]
					}]
				}]
			}`
			cfg, err := model.ParseConfig([]byte(raw))
			if err != nil {
				t.Fatalf("ParseConfig(%q) failed: %v", origin, err)
			}
			res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
			if err != nil {
				t.Fatalf("Translate(%q) failed: %v", origin, err)
			}
			want := `resp.set("Access-Control-Allow-Origin", "` + origin + `")`
			if !strings.Contains(res.RutSource, want) {
				t.Errorf("missing %q in:\n%s", want, res.RutSource)
			}
		}
	})

	t.Run("wildcard host overlap helper handles leading trailing and disjoint hosts", func(t *testing.T) {
		tests := []struct {
			a, b string
			want bool
		}{
			{"api.example.test", "*.example.test", true},
			{"API.Example.Test.", "*.example.test", true},
			{"example.test", "*.example.test", false},
			{"*.sub.example.test", "*.example.test", true},
			{"*.other.test", "*.example.test", false},
			{"api.other.test", "*.example.test", false},
			{"example.com", "example.*", true},
			{"example.co.*", "example.*", true},
			{"other.*", "example.*", false},
			{"*.com", "api.*", true},
			{"*.example.com", "api.other.*", true},
			{"api.example.com", "web.example.com", false},
		}
		for _, tc := range tests {
			if got := hostsOverlap(tc.a, tc.b); got != tc.want {
				t.Errorf("hostsOverlap(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
			if got := hostsOverlap(tc.b, tc.a); got != tc.want {
				t.Errorf("hostsOverlap(%q, %q) = %v, want %v", tc.b, tc.a, got, tc.want)
			}
		}
	})

	t.Run("key-auth hide_credentials allowed with explicit header-only opt-in", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"consumers": [{"username": "alice", "keyauth_credentials": [{"key": "k"}]}],
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/"],
					"preserve_host": true,
					"plugins": [{"name": "key-auth", "config": {"key_names": ["apikey"], "key_in_query": false, "hide_credentials": true}}]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowHeaderOnlyHideCredentials: true, AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		if !strings.Contains(res.RutSource, `req.remove("apikey")`) {
			t.Fatalf("expected header removal in:\n%s", res.RutSource)
		}
	})

	t.Run("disabled narrower key-auth does not suppress enabled global key-auth", func(t *testing.T) {
		for _, scope := range []string{"route", "service"} {
			svcPlugins := `[]`
			rtPlugins := `[{"name": "key-auth", "enabled": false}]`
			if scope == "service" {
				svcPlugins = `[{"name": "key-auth", "enabled": false}]`
				rtPlugins = `[]`
			}
			raw := `{
				"_format_version": "3.0",
				"consumers": [{"username": "alice", "keyauth_credentials": [{"key": "k"}]}],
				"plugins": [{"name": "key-auth", "config": {"key_names": ["apikey"], "key_in_query": false}}],
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"plugins": ` + svcPlugins + `,
					"routes": [{"name": "r", "paths": ["/"], "preserve_host": true, "plugins": ` + rtPlugins + `}]
				}]
			}`
			cfg, err := model.ParseConfig([]byte(raw))
			if err != nil {
				t.Fatalf("ParseConfig(%s) failed: %v", scope, err)
			}
			res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
			if err != nil {
				t.Fatalf("Translate(%s) failed: %v", scope, err)
			}
			if !strings.Contains(res.RutSource, `guard auth_user != "" else { return response(401`) {
				t.Errorf("%s disabled plugin suppressed global key-auth:\n%s", scope, res.RutSource)
			}
		}
	})

	t.Run("request-termination applies Kong default JSON messages", func(t *testing.T) {
		cases := []struct {
			cfg  string
			want string
		}{
			{`{}`, `return response(503, body: b"{\"message\":\"Service unavailable\"}", headers: { "Content-Type": "application/json; charset=utf-8" })`},
			{`{"status_code": 401}`, `return response(401, body: b"{\"message\":\"Unauthorized\"}", headers: { "Content-Type": "application/json; charset=utf-8" })`},
			{`{"status_code": 404}`, `return response(404, body: b"{\"message\":\"Not found\"}", headers: { "Content-Type": "application/json; charset=utf-8" })`},
			{`{"status_code": 405}`, `return response(405, body: b"{\"message\":\"Method not allowed\"}", headers: { "Content-Type": "application/json; charset=utf-8" })`},
			{`{"status_code": 500}`, `return response(500, body: b"{\"message\":\"An unexpected error occurred\"}", headers: { "Content-Type": "application/json; charset=utf-8" })`},
			{`{"status_code": 502}`, `return response(502, body: b"{\"message\":\"An invalid response was received from the upstream server\"}", headers: { "Content-Type": "application/json; charset=utf-8" })`},
			{`{"status_code": 418}`, `return 418`},
		}
		for _, tc := range cases {
			raw := `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"name": "r", "paths": ["/"], "plugins": [{"name": "request-termination", "config": ` + tc.cfg + `}]}]
				}]
			}`
			cfg, err := model.ParseConfig([]byte(raw))
			if err != nil {
				t.Fatalf("ParseConfig(%s) failed: %v", tc.cfg, err)
			}
			res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
			if err != nil {
				t.Fatalf("Translate(%s) failed: %v", tc.cfg, err)
			}
			if !strings.Contains(res.RutSource, tc.want) {
				t.Errorf("%s missing %q in:\n%s", tc.cfg, tc.want, res.RutSource)
			}
		}
	})

	t.Run("transformer duplicate add.headers keeps first value", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/"],
					"preserve_host": true,
					"plugins": [
						{"name": "request-transformer", "config": {
							"remove": {"headers": ["x-policy"]},
							"add": {"headers": ["x-policy:first", "X-Policy:second"]}
						}},
						{"name": "response-transformer", "config": {
							"remove": {"headers": ["x-resp"]},
							"add": {"headers": ["x-resp:one", "X-Resp:two"]}
						}}
					]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		if !strings.Contains(res.RutSource, `req.set("x-policy", "first")`) || strings.Contains(res.RutSource, `"second"`) {
			t.Errorf("request-transformer did not keep first add.headers value:\n%s", res.RutSource)
		}
		if !strings.Contains(res.RutSource, `resp.set("x-resp", "one")`) || strings.Contains(res.RutSource, `"two"`) {
			t.Errorf("response-transformer did not keep first add.headers value:\n%s", res.RutSource)
		}
	})

	t.Run("key-auth anonymous fallback handles duplicate credentials and restores anonymous marker", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"consumers": [
				{"username": "alice", "keyauth_credentials": [{"key": "alice-key"}]},
				{"username": "guest"}
			],
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/"],
					"preserve_host": true,
					"plugins": [
						{"name": "key-auth", "config": {"key_names": ["apikey", "X-API-Key"], "key_in_query": false, "anonymous": "guest"}},
						{"name": "request-transformer", "config": {"remove": {"headers": ["X-After"]}, "add": {"headers": ["X-After:1"]}}}
					]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		mustContain := []string{
			`if count != 0 { primary } else { fallback }`,
			`func kongAuthIsAnonymous_r(_ key: str) -> bool`,
			`if key == "alice-key" { false } else { true }`,
			`req.remove("X-Anonymous")`,
			`req.remove("X-Anonymous-Consumer")`,
			`match kongAuthIsAnonymous_r(kongPickPresent(req.headerCount("apikey"), req.uniqueHeader("apikey").or(""), req.uniqueHeader("X-API-Key").or(""))) {`,
			`req.set("X-Anonymous-Consumer", "true")`,
			`req.set("X-Anonymous", "true")`,
		}
		for _, needle := range mustContain {
			if !strings.Contains(res.RutSource, needle) {
				t.Errorf("missing %q in:\n%s", needle, res.RutSource)
			}
		}
		if strings.Contains(res.RutSource, `guard req.headerCount(`) {
			t.Errorf("unexpected unconditional duplicate header guard in:\n%s", res.RutSource)
		}
		anonSetIdx := strings.Index(res.RutSource, `req.set("X-Anonymous", "true")`)
		rtSetIdx := strings.Index(res.RutSource, `req.set("X-After", "1")`)
		if anonSetIdx == -1 || rtSetIdx == -1 || rtSetIdx >= anonSetIdx {
			t.Errorf("expected unrelated request-transformer op in pre-guard step 2 (outside the 2-effect match arm) in:\n%s", res.RutSource)
		}
		falseIdx := strings.Index(res.RutSource, `false => {`)
		if falseIdx == -1 || strings.Contains(res.RutSource[falseIdx:], `req.set("X-Anonymous`) {
			t.Errorf("false arm must not set anonymous headers in:\n%s", res.RutSource)
		}
	})

	t.Run("cors routes sharing host and path with identical policy deduplicate cleanly", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [
					{
						"name": "r_get",
						"methods": ["GET"],
						"paths": ["/"],
						"preserve_host": true,
						"plugins": [{"name": "cors", "config": {"origins": ["https://app.example"], "methods": ["GET", "POST"]}}]
					},
					{
						"name": "r_post",
						"methods": ["POST"],
						"paths": ["/"],
						"preserve_host": true,
						"plugins": [{"name": "cors", "config": {"origins": ["https://app.example"], "methods": ["GET", "POST"]}}]
					}
				]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		if got := strings.Count(res.RutSource, `route OPTIONS "/"`); got != 1 {
			t.Errorf("expected 1 deduplicated OPTIONS route, got %d in:\n%s", got, res.RutSource)
		}
	})

	t.Run("correlation-id splits unrelated request-transformer ops outside match arm", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/"],
					"preserve_host": true,
					"plugins": [
						{"name": "correlation-id", "config": {"header_name": "X-Request-ID", "generator": "uuid"}},
						{"name": "request-transformer", "config": {
							"remove": {"headers": ["X-A", "X-B"]},
							"add": {"headers": ["X-A:1", "X-B:2"]}
						}}
					]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		matchIdx := strings.Index(res.RutSource, `match true {`)
		aIdx := strings.Index(res.RutSource, `req.set("X-A", "1")`)
		bIdx := strings.Index(res.RutSource, `req.set("X-B", "2")`)
		if matchIdx == -1 || aIdx == -1 || bIdx == -1 || aIdx >= matchIdx || bIdx >= matchIdx {
			t.Errorf("expected X-A and X-B before match true arm in:\n%s", res.RutSource)
		}
		if strings.Count(res.RutSource[matchIdx:], `req.set(`) != 1 {
			t.Errorf("expected only correlation-id req.set inside match true arm in:\n%s", res.RutSource)
		}
	})

	t.Run("service read_timeout 30000 accepted without opt-in", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"read_timeout": 30000,
				"routes": [{"name": "r", "paths": ["/"], "preserve_host": true}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		if _, err := Translate(cfg, Options{}); err != nil {
			t.Fatalf("expected read_timeout 30000 to succeed without opt-in, got: %v", err)
		}
	})

	t.Run("deeper path with method alongside shallower all-method route allowed", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [
					{"name": "r_specific", "methods": ["GET"], "paths": ["/api/orders"]},
					{"name": "r_fallback", "paths": ["/"]}
				]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		if _, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true}); err != nil {
			t.Fatalf("expected deeper method-constrained route + shallower all-method fallback to succeed, got: %v", err)
		}
	})

	t.Run("acl deny-all stops route emission", func(t *testing.T) {
		for _, extra := range []string{``, `, {"name": "request-termination", "config": {"status_code": 503}}`} {
			raw := `{
				"_format_version": "3.0",
				"consumers": [{"username": "bob", "keyauth_credentials": [{"key": "bob-key"}], "acls": [{"group": "readonly"}]}],
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"name": "r",
						"paths": ["/"],
						"preserve_host": true,
						"plugins": [
							{"name": "key-auth", "config": {"key_names": ["apikey"], "key_in_query": false}},
							{"name": "acl", "config": {"allow": ["orders"]}}` + extra + `
						]
					}]
				}]
			}`
			cfg, err := model.ParseConfig([]byte(raw))
			if err != nil {
				t.Fatalf("ParseConfig failed: %v", err)
			}
			res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
			if err != nil {
				t.Fatalf("Translate failed: %v", err)
			}
			want := `return response(403, body: b"{\"message\":\"You cannot consume this service\"}", headers: { "Content-Type": "application/json; charset=utf-8" })`
			if !strings.Contains(res.RutSource, want) {
				t.Fatalf("missing deny-all ACL 403 in:\n%s", res.RutSource)
			}
			if strings.Contains(res.RutSource, `return forward(`) || strings.Contains(res.RutSource, `return response(503`) {
				t.Fatalf("unexpected statement emitted after unconditional ACL denial in:\n%s", res.RutSource)
			}
		}
	})

	t.Run("declared upstream host header derivation", func(t *testing.T) {
		cases := []struct {
			name string
			json string
			want string
			deny string
		}{
			{
				name: "single target non-default port",
				json: `{
					"_format_version": "3.0",
					"upstreams": [{"name": "pool", "targets": [{"target": "127.0.0.1:9000", "weight": 100}]}],
					"services": [{"name": "s", "url": "http://pool", "routes": [{"paths": ["/"]}]}]
				}`,
				want: `req.set("Host", "127.0.0.1:9000")`,
			},
			{
				name: "single target port 80 omits port",
				json: `{
					"_format_version": "3.0",
					"upstreams": [{"name": "pool", "targets": [{"target": "127.0.0.1:80", "weight": 100}]}],
					"services": [{"name": "s", "url": "http://pool", "routes": [{"paths": ["/"]}]}]
				}`,
				want: `req.set("Host", "127.0.0.1")`,
			},
			{
				name: "multi target with explicit host_header",
				json: `{
					"_format_version": "3.0",
					"upstreams": [{"name": "pool", "host_header": "api.internal:8080", "targets": [
						{"target": "127.0.0.1:9001", "weight": 1},
						{"target": "127.0.0.1:9002", "weight": 1}
					]}],
					"services": [{"name": "s", "url": "http://pool", "routes": [{"paths": ["/"]}]}]
				}`,
				want: `req.set("Host", "api.internal:8080")`,
			},
			{
				name: "single target with explicit host_header appends backend port",
				json: `{
					"_format_version": "3.0",
					"upstreams": [{"name": "pool", "host_header": "origin.example", "targets": [
						{"target": "127.0.0.1:9000", "weight": 100}
					]}],
					"services": [{"name": "s", "url": "http://pool", "routes": [{"paths": ["/"]}]}]
				}`,
				want: `req.set("Host", "origin.example:9000")`,
			},
			{
				name: "single target port 80 with explicit host_header omits port",
				json: `{
					"_format_version": "3.0",
					"upstreams": [{"name": "pool", "host_header": "origin.example", "targets": [
						{"target": "127.0.0.1:80", "weight": 100}
					]}],
					"services": [{"name": "s", "url": "http://pool", "routes": [{"paths": ["/"]}]}]
				}`,
				want: `req.set("Host", "origin.example")`,
			},
			{
				name: "multi target shared port with explicit host_header appends port",
				json: `{
					"_format_version": "3.0",
					"upstreams": [{"name": "pool", "host_header": "origin.example", "targets": [
						{"target": "127.0.0.1:9000", "weight": 1},
						{"target": "127.0.0.2:9000", "weight": 1}
					]}],
					"services": [{"name": "s", "url": "http://pool", "routes": [{"paths": ["/"]}]}]
				}`,
				want: `req.set("Host", "origin.example:9000")`,
			},
			{
				name: "multi target without host_header allowed when preserve_host true",
				json: `{
					"_format_version": "3.0",
					"upstreams": [{"name": "pool", "targets": [
						{"target": "127.0.0.1:9001", "weight": 1},
						{"target": "127.0.0.1:9002", "weight": 1}
					]}],
					"services": [{"name": "s", "url": "http://pool", "routes": [{"paths": ["/"], "preserve_host": true}]}]
				}`,
				deny: `req.set("Host"`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg, err := model.ParseConfig([]byte(tc.json))
				if err != nil {
					t.Fatalf("ParseConfig failed: %v", err)
				}
				res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
				if err != nil {
					t.Fatalf("Translate failed: %v", err)
				}
				if tc.want != "" && !strings.Contains(res.RutSource, tc.want) {
					t.Errorf("missing %q in:\n%s", tc.want, res.RutSource)
				}
				if tc.deny != "" && strings.Contains(res.RutSource, tc.deny) {
					t.Errorf("unexpected %q in:\n%s", tc.deny, res.RutSource)
				}
			})
		}
	})

	t.Run("key-auth plus HTML request-termination keeps auth 401 JSON", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"consumers": [{"username": "alice", "keyauth_credentials": [{"key": "k"}]}],
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/"],
					"preserve_host": true,
					"plugins": [
						{"name": "key-auth", "config": {"key_names": ["apikey"], "key_in_query": false}},
						{"name": "request-termination", "config": {"status_code": 503, "body": "<h1>bye</h1>", "content_type": "text/html"}}
					]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		if strings.Contains(res.RutSource, `chain `) || strings.Contains(res.RutSource, `resp.set("Content-Type", "text/html")`) {
			t.Fatalf("termination content_type must not be emitted in chain after:\n%s", res.RutSource)
		}
		want := `return response(503, body: b"<h1>bye</h1>", headers: { "Content-Type": "text/html" })`
		if !strings.Contains(res.RutSource, want) {
			t.Fatalf("missing %q in:\n%s", want, res.RutSource)
		}
	})

	t.Run("response-transformer with exactly 16 remove headers allowed", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/"],
					"preserve_host": true,
					"plugins": [{"name": "response-transformer", "config": {
						"remove": {"headers": ["H1","H2","H3","H4","H5","H6","H7","H8","H9","H10","H11","H12","H13","H14","H15","H16"]}
					}}]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		if _, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true}); err != nil {
			t.Fatalf("expected 16 response header effects to succeed, got: %v", err)
		}
	})

	t.Run("request-transformer with 15 remove headers plus norm_path equals 16 locals allowed", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/"],
					"preserve_host": true,
					"plugins": [{"name": "request-transformer", "config": {
						"remove": {"headers": ["H1","H2","H3","H4","H5","H6","H7","H8","H9","H10","H11","H12","H13","H14","H15"]}
					}}]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		if _, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true}); err != nil {
			t.Fatalf("expected 16 route locals to succeed, got: %v", err)
		}
	})

	t.Run("ip-restriction 7 deny CIDRs combined into single guard", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/"],
					"preserve_host": true,
					"plugins": [{"name": "ip-restriction", "config": {
						"deny": ["10.0.0.0/8","10.1.0.0/16","10.2.0.0/16","10.3.0.0/16","10.4.0.0/16","10.5.0.0/16","10.6.0.0/16"]
					}}]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		if got := strings.Count(res.RutSource, `!ipInCidr(`); got != 7 {
			t.Fatalf("expected 7 !ipInCidr predicates, got %d in:\n%s", got, res.RutSource)
		}
		if got := strings.Count(res.RutSource, `guard !ipInCidr(`); got != 1 {
			t.Fatalf("expected all 7 deny CIDRs combined into 1 guard, got %d in:\n%s", got, res.RutSource)
		}
	})

	t.Run("80 authenticated routes emitting 320 helper functions do not exceed function budget", func(t *testing.T) {
		var routes []string
		for i := 0; i < 80; i++ {
			tag := string(rune('a'+i/26)) + string(rune('a'+i%26))
			routes = append(routes, `{"name": "r`+tag+`", "methods": ["GET"], "paths": ["/p`+tag+`/"], "strip_path": false, "preserve_host": true, "plugins": [{"name": "key-auth", "config": {"key_names": ["apikey"], "key_in_query": false}}, {"name": "acl", "config": {"allow": ["orders"]}}, {"name": "response-transformer", "config": {"remove": {"headers": ["X-Internal"]}}}]}`)
		}
		raw := `{"_format_version": "3.0", "consumers": [{"username": "alice", "custom_id": "c1", "keyauth_credentials": [{"key": "k"}], "acls": [{"group": "orders"}]}], "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [` + strings.Join(routes, ",") + `]}]}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err == nil {
			t.Fatalf("expected 80 full authenticated routes to hit UNSUPPORTED_TOKEN_BUDGET")
		}
		sawTokenBudget := false
		for _, d := range res.Diagnostics {
			if d.Code == "UNSUPPORTED_FUNCTION_BUDGET" {
				t.Fatalf("unexpected UNSUPPORTED_FUNCTION_BUDGET for 320 helper functions: %+v", res.Diagnostics)
			}
			if d.Code == "UNSUPPORTED_TOKEN_BUDGET" {
				sawTokenBudget = true
			}
		}
		if !sawTokenBudget {
			t.Fatalf("expected UNSUPPORTED_TOKEN_BUDGET, got %+v", res.Diagnostics)
		}
	})

	t.Run("81 authenticated routes emitting 324 helper functions rejected", func(t *testing.T) {
		var routes []string
		for i := 0; i < 81; i++ {
			tag := string(rune('a'+i/26)) + string(rune('a'+i%26))
			routes = append(routes, `{"name": "r`+tag+`", "methods": ["GET"], "paths": ["/p`+tag+`/"], "strip_path": false, "preserve_host": true, "plugins": [{"name": "key-auth", "config": {"key_names": ["apikey"], "key_in_query": false}}, {"name": "acl", "config": {"allow": ["orders"]}}, {"name": "response-transformer", "config": {"remove": {"headers": ["X-Internal"]}}}]}`)
		}
		raw := `{"_format_version": "3.0", "consumers": [{"username": "alice", "custom_id": "c1", "keyauth_credentials": [{"key": "k"}], "acls": [{"group": "orders"}]}], "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [` + strings.Join(routes, ",") + `]}]}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err == nil {
			t.Fatalf("expected UNSUPPORTED_FUNCTION_BUDGET, got success")
		}
		found := false
		for _, d := range res.Diagnostics {
			if d.Code == "UNSUPPORTED_FUNCTION_BUDGET" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected UNSUPPORTED_FUNCTION_BUDGET, got %+v", res.Diagnostics)
		}
	})

	t.Run("non-printing unicode uses Rut Swift \\u{hex} escape grammar", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/"],
					"preserve_host": true,
					"plugins": [{"name": "response-transformer", "config": {
						"remove": {"headers": ["X-Label"]},
						"add": {"headers": ["X-Label:hello\u00a0world\\(x)"]}
					}}]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		want := `resp.set("X-Label", "hello\u{a0}world\\(x)")`
		if !strings.Contains(res.RutSource, want) {
			t.Fatalf("missing %q in:\n%s", want, res.RutSource)
		}
	})

	t.Run("key-auth precedes ip-restriction precedes acl per Kong priority", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"consumers": [{"username": "alice", "keyauth_credentials": [{"key": "k"}], "acls": [{"group": "orders"}]}],
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"paths": ["/"],
					"preserve_host": true,
					"plugins": [
						{"name": "ip-restriction", "config": {"deny": ["10.0.0.0/8"]}},
						{"name": "acl", "config": {"allow": ["orders"]}},
						{"name": "key-auth", "config": {"key_names": ["apikey"], "key_in_query": false}}
					]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		kaIdx := strings.Index(res.RutSource, `guard auth_user != ""`)
		ipIdx := strings.Index(res.RutSource, `guard !ipInCidr(`)
		aclIdx := strings.Index(res.RutSource, `guard auth_user == "alice"`)
		if kaIdx == -1 || ipIdx == -1 || aclIdx == -1 || !(kaIdx < ipIdx && ipIdx < aclIdx) {
			t.Fatalf("expected guard order key-auth < ip-restriction < acl, got indices (%d, %d, %d) in:\n%s", kaIdx, ipIdx, aclIdx, res.RutSource)
		}
	})

	t.Run("request-termination 4096-byte body allowed", func(t *testing.T) {
		body := strings.Repeat("a", 4096)
		raw := `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "request-termination", "config": {"status_code": 503, "body": "` + body + `"}}]}]}]}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		if _, err := Translate(cfg, Options{AllowDefaultServiceTimeouts: true}); err != nil {
			t.Fatalf("expected 4096-byte body to succeed, got: %v", err)
		}
	})

	t.Run("route with exactly 20 statements allowed", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"routes": [{
					"name": "r",
					"methods": ["GET"],
					"paths": ["/"],
					"protocols": ["https"],
					"headers": {"X-Variant": ["blue"]},
					"preserve_host": true,
					"plugins": [
						{"name": "request-transformer", "config": {"remove": {"headers": ["H1","H2","H3","H4","H5","H6","H7","H8","H9","H10","H11","H12"]}}},
						{"name": "ip-restriction", "config": {"deny": ["10.0.0.0/8"]}}
					]
				}]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		if _, err := Translate(cfg, Options{AllowFirstHeaderMatch: true, AllowDefaultServiceTimeouts: true}); err != nil {
			t.Fatalf("expected 20-statement route to succeed, got: %v", err)
		}
	})

	t.Run("64 single-host CORS routes exceeding 6144 tokens rejected", func(t *testing.T) {
		var routes []string
		for i := 0; i < 64; i++ {
			tag := string(rune('a'+i/26)) + string(rune('a'+i%26))
			routes = append(routes, `{"name": "r`+tag+`", "hosts": ["api.example.test"], "methods": ["GET"], "paths": ["/p`+tag+`/"], "strip_path": false, "preserve_host": true, "plugins": [{"name": "cors", "config": {"origins": ["*"]}}]}`)
		}
		raw := `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [` + strings.Join(routes, ",") + `]}]}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err == nil {
			t.Fatalf("expected UNSUPPORTED_TOKEN_BUDGET, got success")
		}
		found := false
		for _, d := range res.Diagnostics {
			if d.Code == "UNSUPPORTED_TOKEN_BUDGET" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected UNSUPPORTED_TOKEN_BUDGET, got %+v", res.Diagnostics)
		}
	})

	t.Run("countRutTokens matches exact 6144 boundary", func(t *testing.T) {
		base := "listen 127.0.0.1:8080\n"
		// Each `// comment\n` is 0 tokens; each `route "/x" { return 200 }` is 7 tokens.
		gotBase := countRutTokens(base)
		// listen (1) 127 (2) . (3) 0 (4) . (5) 0 (6) . (7) 1 (8) : (9) 8080 (10) EOF (11)
		if gotBase != 11 {
			t.Fatalf("expected 11 tokens for %q, got %d", base, gotBase)
		}
		// Duration literals, b"..." byte strings (b + "x"), and 2-char operators:
		if got := countRutTokens(`b"x" 30s 100ms == => -> && || != <= >=`); got != 13 {
			t.Fatalf("expected 13 tokens (incl EOF), got %d", got)
		}
	})

	t.Run("86 routes emitting 259 top-level items rejected", func(t *testing.T) {
		var routes []string
		for i := 0; i < 86; i++ {
			routes = append(routes, fmt.Sprintf(
				`{"name": "r%d", "methods": ["GET"], "paths": ["/p%d"], "plugins": [{"name": "response-transformer", "config": {"remove": {"headers": ["X-Drop"]}}}, {"name": "request-termination", "config": {"status_code": 204}}]}`,
				i, i))
		}
		raw := `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [` + strings.Join(routes, ",") + `]}]}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true, AllowDefaultServiceTimeouts: true})
		if err == nil {
			t.Fatalf("expected UNSUPPORTED_TOP_LEVEL_ITEM_BUDGET, got success")
		}
		found := false
		for _, d := range res.Diagnostics {
			if d.Code == "UNSUPPORTED_TOP_LEVEL_ITEM_BUDGET" && strings.Contains(d.Message, "259") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected UNSUPPORTED_TOP_LEVEL_ITEM_BUDGET mentioning 259, got %+v", res.Diagnostics)
		}
	})

	t.Run("84 transformed routes plus 2 plain routes equals 256 items allowed", func(t *testing.T) {
		var routes []string
		for i := 0; i < 84; i++ {
			routes = append(routes, fmt.Sprintf(
				`{"name": "r%d", "methods": ["GET"], "paths": ["/p%d"], "plugins": [{"name": "response-transformer", "config": {"remove": {"headers": ["X-Drop"]}}}, {"name": "request-termination", "config": {"status_code": 204}}]}`,
				i, i))
		}
		for i := 0; i < 2; i++ {
			routes = append(routes, fmt.Sprintf(
				`{"name": "plain%d", "methods": ["GET"], "paths": ["/q%d"], "plugins": [{"name": "request-termination", "config": {"status_code": 204}}]}`,
				i, i))
		}
		raw := `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [` + strings.Join(routes, ",") + `]}]}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		if _, err := Translate(cfg, Options{
			ListenAddr:                  "127.0.0.1:8080",
			AllowSegmentPrefixPaths:     true,
			AllowDefaultServiceTimeouts: true,
		}); err != nil {
			t.Fatalf("expected exact 256 top-level items to succeed, got: %v", err)
		}
	})

	t.Run("service path with 127-byte segment equals 128-byte replace_prefix allowed", func(t *testing.T) {
		sp := "/" + strings.Repeat("a", 126) // len 127; appended "/" branch is len 128
		raw := fmt.Sprintf(`{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000%s", "read_timeout": 30000, "routes": [{"methods": ["GET"], "paths": ["/"]}]}]}`, sp)
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{})
		if err != nil {
			t.Fatalf("expected 128-byte replace_prefix boundary to succeed, got: %v", err)
		}
		if !strings.Contains(res.RutSource, `replace_prefix: "`+sp+`/"`) {
			t.Fatalf("expected 128-byte replace_prefix in output:\n%s", res.RutSource)
		}
	})

	t.Run("8 routes emitting 16 target_transforms allowed", func(t *testing.T) {
		var routes []string
		for i := 0; i < 8; i++ {
			routes = append(routes, fmt.Sprintf(`{"name": "r%d", "methods": ["GET"], "paths": ["/p%d"]}`, i, i))
		}
		raw := `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "read_timeout": 30000, "routes": [` + strings.Join(routes, ",") + `]}]}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		if _, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true}); err != nil {
			t.Fatalf("expected 16 distinct target_transforms to succeed, got: %v", err)
		}
	})

	t.Run("8 trailing-slash routes totalling 2040 target_transform bytes allowed", func(t *testing.T) {
		sp := "/" + strings.Repeat("b", 126) + "/" // 128 bytes
		var routes []string
		for i := 0; i < 8; i++ {
			p := "/" + strings.Repeat("a", 124) + string(rune('0'+i)) + "/" // 127 bytes (RouteEntry::kMaxPathLen - 1)
			routes = append(routes, fmt.Sprintf(`{"name": "r%d", "methods": ["GET"], "paths": ["%s"]}`, i, p))
		}
		raw := fmt.Sprintf(`{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000%s", "read_timeout": 30000, "routes": [%s]}]}`, sp, strings.Join(routes, ","))
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		if _, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true}); err != nil {
			t.Fatalf("expected 2040-byte target_transform storage to succeed, got: %v", err)
		}
	})

	t.Run("route path with 127 bytes allowed", func(t *testing.T) {
		p := "/" + strings.Repeat("a", 126) // 127 bytes = RouteEntry::kMaxPathLen - 1
		raw := fmt.Sprintf(`{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "read_timeout": 30000, "routes": [{"methods": ["GET"], "paths": ["%s"], "strip_path": false}]}]}`, p)
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		if _, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true}); err != nil {
			t.Fatalf("expected 127-byte route pattern to succeed, got: %v", err)
		}
	})

	t.Run("request-termination explicit empty body preserved", func(t *testing.T) {
		raw := `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "read_timeout": 30000, "routes": [{"paths": ["/"], "plugins": [{"name": "request-termination", "config": {"status_code": 503, "body": ""}}]}]}]}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		res, err := Translate(cfg, Options{})
		if err != nil {
			t.Fatalf("Translate failed: %v", err)
		}
		if !strings.Contains(res.RutSource, `let empty_body = b""`) || !strings.Contains(res.RutSource, `return response(503, body: empty_body)`) {
			t.Fatalf("expected explicit empty body response via local binding:\n%s", res.RutSource)
		}
		if strings.Contains(res.RutSource, "Service unavailable") || strings.Contains(res.RutSource, "application/json") {
			t.Fatalf("unexpected default JSON message/content-type for explicit empty body:\n%s", res.RutSource)
		}
	})

	t.Run("16 distinct host scopes allowed", func(t *testing.T) {
		var routes []string
		for i := 0; i < 16; i++ {
			routes = append(routes, fmt.Sprintf(`{"name": "r%d", "hosts": ["h%d.example.test"], "methods": ["GET"], "paths": ["/"]}`, i, i))
		}
		raw := `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "read_timeout": 30000, "routes": [` + strings.Join(routes, ",") + `]}]}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		if _, err := Translate(cfg, Options{}); err != nil {
			t.Fatalf("expected 16 distinct host scopes to succeed, got: %v", err)
		}
	})

	t.Run("CORS GET /public/ alongside GET / fallback allowed", func(t *testing.T) {
		raw := `{
			"_format_version": "3.0",
			"services": [{
				"name": "s",
				"url": "http://127.0.0.1:9000",
				"read_timeout": 30000,
				"routes": [
					{"name": "pub", "methods": ["GET"], "paths": ["/public/"], "plugins": [{"name": "cors", "config": {"origins": ["*"]}}]},
					{"name": "fb", "methods": ["GET"], "paths": ["/"], "strip_path": false}
				]
			}]
		}`
		cfg, err := model.ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		if _, err := Translate(cfg, Options{AllowSegmentPrefixPaths: true}); err != nil {
			t.Fatalf("expected CORS GET /public/ + GET / fallback to succeed, got: %v", err)
		}
	})
}

func TestFailClosedDiagnostics(t *testing.T) {
	cases := []struct {
		name                           string
		json                           string
		wantCode                       string
		allowSegmentPrefix             bool
		allowGcraRateLimiting          bool
		allowFirstHeaderMatch          bool
		allowHeaderOnlyHideCredentials bool
	}{
		{
			name:     "unknown json field",
			json:     `{"_format_version": "3.0", "unknown_top": 1}`,
			wantCode: "PARSE_ERROR",
		},
		{
			name: "unsupported plugin",
			json: `{
				"_format_version": "3.0",
				"plugins": [{"name": "aws-lambda"}],
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"]}]}]
			}`,
			wantCode: "UNSUPPORTED_PLUGIN",
		},
		{
			name: "acl without key-auth",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "acl", "config": {"allow": ["ops"]}}]}]
				}]
			}`,
			wantCode: "ACL_REQUIRES_AUTH",
		},
		{
			name: "all zero weight targets",
			json: `{
				"_format_version": "3.0",
				"upstreams": [{"name": "u", "targets": [{"target": "127.0.0.1:9001", "weight": 0}]}],
				"services": [{"name": "s", "host": "u", "routes": [{"paths": ["/"]}]}]
			}`,
			wantCode: "ALL_ZERO_WEIGHT",
		},
		{
			name: "conflicting ip-restriction",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "ip-restriction", "config": {"allow": ["127.0.0.1"], "deny": ["10.0.0.0/8"]}}]}]
				}]
			}`,
			wantCode: "CONFLICTING_IP_RESTRICTION",
		},
		{
			name: "duplicate route key",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "r1", "paths": ["/dup"], "methods": ["GET"]},
						{"name": "r2", "paths": ["/dup"], "methods": ["GET"]}
					]
				}]
			}`,
			wantCode:           "DUPLICATE_ROUTE_KEY",
			allowSegmentPrefix: true,
		},
		{
			name: "rate-limiting consumer limit_by rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "rate-limiting", "config": {"minute": 10, "limit_by": "consumer"}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_LIMIT_BY",
		},
		{
			name: "rate-limiting omitted limit_by defaults to consumer rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "rate-limiting", "config": {"minute": 10}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_LIMIT_BY",
		},
		{
			name: "rate-limiting gcra rejected by default",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "rate-limiting", "config": {"minute": 10, "limit_by": "ip"}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_RATE_LIMIT_ALGORITHM",
		},
		{
			name: "key-auth default key_in_query rejected",
			json: `{
				"_format_version": "3.0",
				"consumers": [{"username": "alice", "keyauth_credentials": [{"key": "k"}]}],
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "key-auth", "config": {"hide_credentials": true}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_QUERY_AUTH",
		},
		{
			name: "key-auth explicit key_in_query true rejected",
			json: `{
				"_format_version": "3.0",
				"consumers": [{"username": "alice", "keyauth_credentials": [{"key": "k"}]}],
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "key-auth", "config": {"key_in_query": true, "hide_credentials": true}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_QUERY_AUTH",
		},
		{
			name: "preserve_host false with proxy-cache rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "preserve_host": false, "plugins": [{"name": "proxy-cache", "config": {"cache_ttl": 10}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_PRESERVE_HOST",
		},
		{
			name: "overlapping header route shadows broader fallback",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "hdr", "paths": ["/api"], "headers": {"X-Variant": ["blue"]}},
						{"name": "fallback", "paths": ["/"]}
					]
				}]
			}`,
			wantCode:              "OVERLAPPING_HEADER_ROUTE",
			allowSegmentPrefix:    true,
			allowFirstHeaderMatch: true,
		},
		{
			name: "overlapping header route shadows trailing-slash canonical duplicate",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "hdr", "paths": ["/api"], "headers": {"X-Variant": ["blue"]}},
						{"name": "fallback", "paths": ["/api/"]}
					]
				}]
			}`,
			wantCode:              "OVERLAPPING_HEADER_ROUTE",
			allowSegmentPrefix:    true,
			allowFirstHeaderMatch: true,
		},
		{
			name: "duplicate route key across trailing slash canonicalization",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "r1", "paths": ["/api"], "methods": ["GET"]},
						{"name": "r2", "paths": ["/api/"], "methods": ["GET"]}
					]
				}]
			}`,
			wantCode:           "DUPLICATE_ROUTE_KEY",
			allowSegmentPrefix: true,
		},
		{
			name: "service connect_timeout rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "connect_timeout": 1000, "routes": [{"paths": ["/"]}]}]
			}`,
			wantCode: "UNSUPPORTED_SERVICE_TRANSPORT_OPTION",
		},
		{
			name: "service explicit connect_timeout zero rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "connect_timeout": 0, "routes": [{"paths": ["/"]}]}]
			}`,
			wantCode: "UNSUPPORTED_SERVICE_TRANSPORT_OPTION",
		},
		{
			name: "service read_timeout rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "read_timeout": 1000, "routes": [{"paths": ["/"]}]}]
			}`,
			wantCode: "UNSUPPORTED_SERVICE_TRANSPORT_OPTION",
		},
		{
			name: "service write_timeout rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "write_timeout": 1000, "routes": [{"paths": ["/"]}]}]
			}`,
			wantCode: "UNSUPPORTED_SERVICE_TRANSPORT_OPTION",
		},
		{
			name: "service explicit retries zero rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "retries": 0, "routes": [{"paths": ["/"]}]}]
			}`,
			wantCode: "UNSUPPORTED_SERVICE_TRANSPORT_OPTION",
		},
		{
			name: "proxy-cache request_method filter rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "preserve_host": true, "plugins": [{"name": "proxy-cache", "config": {"cache_ttl": 10, "request_method": ["POST"]}}]}]}]
			}`,
			wantCode: "UNSUPPORTED_CACHE_FILTER",
		},
		{
			name: "proxy-cache response_code filter rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "preserve_host": true, "plugins": [{"name": "proxy-cache", "config": {"cache_ttl": 10, "response_code": [201]}}]}]}]
			}`,
			wantCode: "UNSUPPORTED_CACHE_FILTER",
		},
		{
			name: "proxy-cache content_type filter rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "preserve_host": true, "plugins": [{"name": "proxy-cache", "config": {"cache_ttl": 10, "content_type": ["application/json"]}}]}]}]
			}`,
			wantCode: "UNSUPPORTED_CACHE_FILTER",
		},
		{
			name: "cors multi-origin rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "cors", "config": {"origins": ["https://a.test", "https://b.test"]}}]}]}]
			}`,
			wantCode: "UNSUPPORTED_MULTI_ORIGIN_CORS",
		},
		{
			name: "request-transformer standalone add rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "request-transformer", "config": {"add": {"headers": ["X-New:1"]}}}]}]}]
			}`,
			wantCode: "UNSUPPORTED_CONDITIONAL_TRANSFORMER",
		},
		{
			name: "request-transformer replace rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "request-transformer", "config": {"replace": {"headers": ["X-Old:2"]}}}]}]}]
			}`,
			wantCode: "UNSUPPORTED_CONDITIONAL_TRANSFORMER",
		},
		{
			name: "response-transformer standalone add rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "response-transformer", "config": {"add": {"headers": ["X-New:1"]}}}]}]}]
			}`,
			wantCode: "UNSUPPORTED_CONDITIONAL_TRANSFORMER",
		},
		{
			name: "response-transformer replace rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "response-transformer", "config": {"replace": {"headers": ["X-Old:2"]}}}]}]}]
			}`,
			wantCode: "UNSUPPORTED_CONDITIONAL_TRANSFORMER",
		},
		{
			name: "rate-limiting multi-path route rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/a", "/b"], "methods": ["GET"], "plugins": [{"name": "rate-limiting", "config": {"minute": 3, "limit_by": "ip"}}]}]}]
			}`,
			wantCode:              "UNSUPPORTED_MULTI_ROUTE_RATE_LIMIT",
			allowSegmentPrefix:    true,
			allowGcraRateLimiting: true,
		},
		{
			name: "rate-limiting with proxy-cache omitted methods rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/a"], "preserve_host": true, "plugins": [{"name": "rate-limiting", "config": {"minute": 3, "limit_by": "ip"}}, {"name": "proxy-cache", "config": {"cache_ttl": 10}}]}]}]
			}`,
			wantCode:              "UNSUPPORTED_MULTI_ROUTE_RATE_LIMIT",
			allowSegmentPrefix:    true,
			allowGcraRateLimiting: true,
		},
		{
			name: "consistent-hashing hash_fallback rejected",
			json: `{
				"_format_version": "3.0",
				"upstreams": [{"name": "u", "algorithm": "consistent-hashing", "hash_on": "header", "hash_on_header": "X-Tenant", "hash_fallback": "ip", "targets": [{"target": "127.0.0.1:9001"}]}],
				"services": [{"name": "s", "host": "u", "routes": [{"paths": ["/"]}]}]
			}`,
			wantCode: "UNSUPPORTED_HASH_FALLBACK",
		},
		{
			name: "non-trailing-slash byte-prefix path rejected by default",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/catalog"]}]}]
			}`,
			wantCode: "UNSUPPORTED_BYTE_PREFIX_PATH",
		},
		{
			name: "cors credentials with wildcard origin rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "cors", "config": {"origins": ["*"], "credentials": true}}]}]}]
			}`,
			wantCode: "INVALID_CORS_CREDENTIALS_WILDCARD",
		},
		{
			name: "cors credentials with omitted origins rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "cors", "config": {"credentials": true}}]}]}]
			}`,
			wantCode: "INVALID_CORS_CREDENTIALS_WILDCARD",
		},
		{
			name: "trailing-slash non-root path rejected by default",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/api/"]}]}]
			}`,
			wantCode: "UNSUPPORTED_BYTE_PREFIX_PATH",
		},
		{
			name: "service-level rate-limiting inherited by two routes rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"plugins": [{"name": "rate-limiting", "config": {"minute": 3, "limit_by": "ip"}}],
					"routes": [
						{"name": "r1", "paths": ["/a"], "methods": ["GET"]},
						{"name": "r2", "paths": ["/b"], "methods": ["GET"]}
					]
				}]
			}`,
			wantCode:              "UNSUPPORTED_MULTI_ROUTE_RATE_LIMIT",
			allowSegmentPrefix:    true,
			allowGcraRateLimiting: true,
		},
		{
			name: "global rate-limiting inherited by two routes rejected",
			json: `{
				"_format_version": "3.0",
				"plugins": [{"name": "rate-limiting", "config": {"minute": 3, "limit_by": "ip"}}],
				"services": [
					{"name": "s1", "url": "http://127.0.0.1:9000", "routes": [{"name": "r1", "paths": ["/a"], "methods": ["GET"]}]},
					{"name": "s2", "url": "http://127.0.0.1:9001", "routes": [{"name": "r2", "paths": ["/b"], "methods": ["GET"]}]}
				]
			}`,
			wantCode:              "UNSUPPORTED_MULTI_ROUTE_RATE_LIMIT",
			allowSegmentPrefix:    true,
			allowGcraRateLimiting: true,
		},
		{
			name: "request-transformer template expression rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"paths": ["/"],
						"plugins": [{"name": "request-transformer", "config": {
							"remove": {"headers": ["X-Tenant"]},
							"add": {"headers": ["X-Tenant:$(headers['X-Source-Tenant'])"]}
						}}]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_TRANSFORMER_TEMPLATE",
		},
		{
			name: "consistent-hashing mutated hash_on_header rejected",
			json: `{
				"_format_version": "3.0",
				"upstreams": [{"name": "u", "algorithm": "consistent-hashing", "hash_on": "header", "hash_on_header": "X-Tenant", "targets": [{"target": "127.0.0.1:9001"}]}],
				"services": [{
					"name": "s",
					"host": "u",
					"routes": [{
						"paths": ["/"],
						"plugins": [{"name": "request-transformer", "config": {
							"remove": {"headers": ["X-Tenant"]},
							"add": {"headers": ["X-Tenant:fixed"]}
						}}]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_MUTATED_HASH_HEADER",
		},
		{
			name: "cors route with explicit OPTIONS rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"paths": ["/"],
						"methods": ["GET", "OPTIONS"],
						"plugins": [{"name": "cors", "config": {"origins": ["https://a.example"], "methods": ["GET", "OPTIONS"]}}]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_CORS_WITH_OPTIONS_METHOD",
		},
		{
			name: "cors route with omitted methods rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"paths": ["/"],
						"plugins": [{"name": "cors", "config": {"origins": ["https://a.example"]}}]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_CORS_WITH_OPTIONS_METHOD",
		},
		{
			name: "regex route header predicate rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"paths": ["/"],
						"headers": {"X-Tenant": ["~*^acme-[0-9]+$"]}
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_REGEX_HEADER_PREDICATE",
		},
		{
			name: "cors single regex origin rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"paths": ["/"],
						"methods": ["GET"],
						"plugins": [{"name": "cors", "config": {"origins": ["^https://.*\\.example\\.com$"]}}]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_CORS_REGEX_ORIGIN",
		},
		{
			name: "cors multi-entry regex origin rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"paths": ["/"],
						"methods": ["GET"],
						"plugins": [{"name": "cors", "config": {"origins": ["https://a.example.com", "^https://.*\\.b\\.example\\.com$"]}}]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_CORS_REGEX_ORIGIN",
		},
		{
			name: "key-auth hide_credentials query scrub rejected by default",
			json: `{
				"_format_version": "3.0",
				"consumers": [{"username": "alice", "keyauth_credentials": [{"key": "k"}]}],
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"paths": ["/"],
						"plugins": [{"name": "key-auth", "config": {"key_names": ["apikey"], "key_in_query": false, "hide_credentials": true}}]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_HIDE_CREDENTIALS_QUERY_SCRUB",
		},
		{
			name: "correlation-id echo_downstream rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"paths": ["/"],
						"plugins": [{"name": "correlation-id", "config": {"header_name": "X-Request-ID", "generator": "uuid", "echo_downstream": true}}]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_CORRELATION_ID_ECHO_DOWNSTREAM",
		},
		{
			name: "header-constrained exact host shadows wildcard fallback",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "hdr", "hosts": ["api.example.test"], "paths": ["/"], "methods": ["GET"], "headers": {"X-Variant": ["blue"]}},
						{"name": "fallback", "hosts": ["*.example.test"], "paths": ["/"], "methods": ["GET"]}
					]
				}]
			}`,
			wantCode:              "OVERLAPPING_HEADER_ROUTE",
			allowFirstHeaderMatch: true,
		},
		{
			name: "exact-host all-method conflicts with wildcard-host GET route",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "wildcard_auth", "hosts": ["*.example.test"], "paths": ["/"], "methods": ["GET"]},
						{"name": "exact_open", "hosts": ["api.example.test"], "paths": ["/"]}
					]
				}]
			}`,
			wantCode: "OVERLAPPING_HOST_PRECEDENCE_CONFLICT",
		},
		{
			name: "exact-host root conflicts with hostless longer path route",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "exact_root", "hosts": ["api.example.test"], "paths": ["/"], "methods": ["GET"]},
						{"name": "hostless_deep", "paths": ["/api/v1"], "methods": ["GET"]}
					]
				}]
			}`,
			wantCode:           "OVERLAPPING_HOST_PRECEDENCE_CONFLICT",
			allowSegmentPrefix: true,
		},
		{
			name: "route header predicate first-match rejected by default",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"name": "hdr",
						"paths": ["/"],
						"headers": {"X-Tenant": ["blue"]}
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_MULTI_VALUE_HEADER_PREDICATE",
		},
		{
			name: "global rate-limiting still counts route with disabled override",
			json: `{
				"_format_version": "3.0",
				"plugins": [{"name": "rate-limiting", "config": {"minute": 3, "limit_by": "ip"}}],
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "r1", "paths": ["/a"], "methods": ["GET"]},
						{"name": "r2", "paths": ["/b"], "methods": ["GET"], "plugins": [{"name": "rate-limiting", "enabled": false}]}
					]
				}]
			}`,
			wantCode:              "UNSUPPORTED_MULTI_ROUTE_RATE_LIMIT",
			allowSegmentPrefix:    true,
			allowGcraRateLimiting: true,
		},
		{
			name: "correlation-id header colliding with key-auth identity header rejected",
			json: `{
				"_format_version": "3.0",
				"consumers": [{"username": "alice", "keyauth_credentials": [{"key": "k"}]}],
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"paths": ["/"],
						"plugins": [
							{"name": "key-auth", "config": {"key_names": ["apikey"], "key_in_query": false}},
							{"name": "correlation-id", "config": {"header_name": "X-Consumer-Username", "generator": "uuid"}}
						]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_CORRELATION_ID_AUTH_HEADER_CONFLICT",
		},
		{
			name: "proxy-cache default content_type rejected by default",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "preserve_host": true, "plugins": [{"name": "proxy-cache", "config": {"strategy": "memory", "cache_ttl": 30}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_PROXY_CACHE_CONTENT_TYPE_FILTER",
		},
		{
			name: "rate-limiting combined with key-auth rejected",
			json: `{
				"_format_version": "3.0",
				"consumers": [{"username": "alice", "keyauth_credentials": [{"key": "k"}]}],
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [
						{"name": "key-auth", "config": {"key_names": ["apikey"], "key_in_query": false}},
						{"name": "rate-limiting", "config": {"minute": 1, "limit_by": "ip"}}
					]}]
				}]
			}`,
			wantCode:              "UNSUPPORTED_RATE_LIMIT_PRE_GUARD_ORDER",
			allowGcraRateLimiting: true,
		},
		{
			name: "rate-limiting combined with ip-restriction rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [
						{"name": "ip-restriction", "config": {"allow": ["127.0.0.0/8"]}},
						{"name": "rate-limiting", "config": {"minute": 1, "limit_by": "ip"}}
					]}]
				}]
			}`,
			wantCode:              "UNSUPPORTED_RATE_LIMIT_PRE_GUARD_ORDER",
			allowGcraRateLimiting: true,
		},
		{
			name: "literal Kong path with Rut param syntax rejected even with segment prefix opt-in",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/users/:id"], "strip_path": false}]
				}]
			}`,
			wantCode:           "UNSUPPORTED_CAPTURE_LIKE_LITERAL_PATH",
			allowSegmentPrefix: true,
		},
		{
			name: "literal Kong path with Rut wildcard segment rejected even with segment prefix opt-in",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/files/*"], "strip_path": false}]
				}]
			}`,
			wantCode:           "UNSUPPORTED_CAPTURE_LIKE_LITERAL_PATH",
			allowSegmentPrefix: true,
		},
		{
			name: "request-transformer Host remove and add rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "preserve_host": true, "plugins": [{"name": "request-transformer", "config": {
						"remove": {"headers": ["Host"]},
						"add": {"headers": ["Host:forced.example"]}
					}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_HOST_HEADER_TRANSFORM",
		},
		{
			name: "request-transformer Host append rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "preserve_host": true, "plugins": [{"name": "request-transformer", "config": {
						"append": {"headers": ["host:forced.example"]}
					}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_HOST_HEADER_TRANSFORM",
		},
		{
			name: "correlation-id explicit uuid#counter generator rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "correlation-id", "config": {"generator": "uuid#counter"}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_CORRELATION_ID_GENERATOR",
		},
		{
			name: "correlation-id omitted generator defaults to uuid#counter rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "correlation-id", "config": {}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_CORRELATION_ID_GENERATOR",
		},
		{
			name: "cors routes sharing host and path with conflicting preflight policy rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "r_get", "methods": ["GET"], "paths": ["/"], "plugins": [{"name": "cors", "config": {"origins": ["https://read.example"], "methods": ["GET"]}}]},
						{"name": "r_post", "methods": ["POST"], "paths": ["/"], "plugins": [{"name": "cors", "config": {"origins": ["https://write.example"], "methods": ["POST"]}}]}
					]
				}]
			}`,
			wantCode: "CONFLICTING_CORS_PREFLIGHT_POLICY",
		},
		{
			name: "cors routes with overlapping hosts and conflicting preflight policy rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "r_exact", "hosts": ["api.example.test"], "methods": ["GET"], "paths": ["/"], "plugins": [{"name": "cors", "config": {"origins": ["https://a.example"], "methods": ["GET"]}}]},
						{"name": "r_wild", "hosts": ["*.example.test"], "methods": ["POST"], "paths": ["/"], "plugins": [{"name": "cors", "config": {"origins": ["https://b.example"], "methods": ["POST"]}}]}
					]
				}]
			}`,
			wantCode: "CONFLICTING_CORS_PREFLIGHT_POLICY",
		},
		{
			name: "anonymous key-auth combined with correlation-id rejected",
			json: `{
				"_format_version": "3.0",
				"consumers": [{"username": "guest"}],
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"name": "r",
						"paths": ["/"],
						"plugins": [
							{"name": "key-auth", "config": {"key_in_query": false, "anonymous": "guest"}},
							{"name": "correlation-id", "config": {"generator": "uuid"}}
						]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_ANONYMOUS_KEY_AUTH_EFFECT_BUDGET",
		},
		{
			name: "anonymous key-auth combined with request-transformer mutating X-Anonymous rejected",
			json: `{
				"_format_version": "3.0",
				"consumers": [{"username": "guest"}],
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"name": "r",
						"paths": ["/"],
						"plugins": [
							{"name": "key-auth", "config": {"key_in_query": false, "anonymous": "guest"}},
							{"name": "request-transformer", "config": {"remove": {"headers": ["X-Anonymous"]}}}
						]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_ANONYMOUS_KEY_AUTH_EFFECT_BUDGET",
		},
		{
			name: "correlation-id with 2+ request-transformer effects on correlation header rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"name": "r",
						"paths": ["/"],
						"preserve_host": true,
						"plugins": [
							{"name": "correlation-id", "config": {"header_name": "X-Request-ID", "generator": "uuid"}},
							{"name": "request-transformer", "config": {
								"remove": {"headers": ["X-Request-ID"]},
								"add": {"headers": ["X-Request-ID:fixed"]},
								"append": {"headers": ["X-Request-ID:extra"]}
							}}
						]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_CORRELATION_ID_EFFECT_BUDGET",
		},
		{
			name: "service omitted read_timeout rejected by default",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"]}]}]
			}`,
			wantCode: "UNSUPPORTED_SERVICE_TIMEOUT",
		},
		{
			name: "format_version 2.1 rejected",
			json: `{
				"_format_version": "2.1",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/users/[0-9]+"]}]}]
			}`,
			wantCode:           "UNSUPPORTED_FORMAT_VERSION",
			allowSegmentPrefix: true,
		},
		{
			name: "format_version 1.1 rejected",
			json: `{
				"_format_version": "1.1",
				"services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/users/[0-9]+"]}]}]
			}`,
			wantCode:           "UNSUPPORTED_FORMAT_VERSION",
			allowSegmentPrefix: true,
		},
		{
			name: "same-scope hostless GET root conflicts with all-method public path",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "r_auth", "methods": ["GET"], "paths": ["/"]},
						{"name": "r_public", "paths": ["/public/"]}
					]
				}]
			}`,
			wantCode:           "OVERLAPPING_METHOD_PATH_PRECEDENCE_CONFLICT",
			allowSegmentPrefix: true,
		},
		{
			name: "same-host GET root conflicts with all-method public path",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "r_auth", "hosts": ["app.example.test"], "methods": ["GET"], "paths": ["/"]},
						{"name": "r_public", "hosts": ["app.example.test"], "paths": ["/public/"]}
					]
				}]
			}`,
			wantCode:           "OVERLAPPING_METHOD_PATH_PRECEDENCE_CONFLICT",
			allowSegmentPrefix: true,
		},
		{
			name: "upstream IPv6 target rejected",
			json: `{
				"_format_version": "3.0",
				"upstreams": [{"name": "u", "targets": [{"target": "[::1]:9000", "weight": 100}]}],
				"services": [{"name": "s", "host": "u", "routes": [{"paths": ["/"]}]}]
			}`,
			wantCode: "UNSUPPORTED_IPV6_ENDPOINT",
		},
		{
			name: "direct service IPv6 URL rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{"name": "s", "url": "http://[::1]:9000", "routes": [{"paths": ["/"]}]}]
			}`,
			wantCode: "UNSUPPORTED_IPV6_ENDPOINT",
		},
		{
			name: "wildcard specificity GET api.* conflicts with all-method *.example.test",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "r_auth", "hosts": ["api.*"], "methods": ["GET"], "paths": ["/"]},
						{"name": "r_open", "hosts": ["*.example.test"], "paths": ["/"]}
					]
				}]
			}`,
			wantCode: "OVERLAPPING_HOST_PRECEDENCE_CONFLICT",
		},
		{
			name: "equal-score overlapping wildcards GET api.abcd.* conflicts with all-method *.abcd.test",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "r_auth", "hosts": ["api.abcd.*"], "methods": ["GET"], "paths": ["/"]},
						{"name": "r_open", "hosts": ["*.abcd.test"], "paths": ["/"]}
					]
				}]
			}`,
			wantCode: "OVERLAPPING_HOST_PRECEDENCE_CONFLICT",
		},
		{
			name: "multi-target upstream without host_header and preserve_host false rejected",
			json: `{
				"_format_version": "3.0",
				"upstreams": [{"name": "pool", "targets": [
					{"target": "127.0.0.1:9001", "weight": 1},
					{"target": "127.0.0.1:9002", "weight": 1}
				]}],
				"services": [{"name": "s", "url": "http://pool", "routes": [{"paths": ["/"]}]}]
			}`,
			wantCode: "UNSUPPORTED_DYNAMIC_UPSTREAM_HOST_HEADER",
		},
		{
			name: "equal-depth host+path without method conflicts with host+method omitted path",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [
						{"name": "r_auth", "hosts": ["api.example.test"], "paths": ["/"]},
						{"name": "r_open", "hosts": ["api.example.test"], "methods": ["GET"]}
					]
				}]
			}`,
			wantCode: "OVERLAPPING_METHOD_PATH_PRECEDENCE_CONFLICT",
		},
		{
			name: "response-transformer with 17 remove headers rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"name": "r",
						"paths": ["/"],
						"plugins": [{"name": "response-transformer", "config": {
							"remove": {"headers": ["H1","H2","H3","H4","H5","H6","H7","H8","H9","H10","H11","H12","H13","H14","H15","H16","H17"]}
						}}]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_RESPONSE_HEADER_EFFECT_BUDGET",
		},
		{
			name: "response-transformer plus cors exceeding 16 combined response effects rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"name": "r",
						"methods": ["GET"],
						"paths": ["/"],
						"plugins": [
							{"name": "cors", "config": {"origins": ["https://app.example"], "methods": ["GET"]}},
							{"name": "response-transformer", "config": {
								"remove": {"headers": ["H1","H2","H3","H4","H5","H6","H7","H8","H9","H10","H11","H12","H13","H14"]}
							}}
						]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_RESPONSE_HEADER_EFFECT_BUDGET",
		},
		{
			name: "port-qualified route host rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"hosts": ["api.example.test:8080"], "paths": ["/"]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_ROUTE_HOST_PATTERN",
		},
		{
			name: "request-transformer with 17 remove headers rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"name": "r",
						"paths": ["/"],
						"preserve_host": true,
						"plugins": [{"name": "request-transformer", "config": {
							"remove": {"headers": ["H1","H2","H3","H4","H5","H6","H7","H8","H9","H10","H11","H12","H13","H14","H15","H16","H17"]}
						}}]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_ROUTE_LOCAL_BUDGET",
		},
		{
			name: "request-transformer plus Host rewrite and key-auth exceeding 16 locals rejected",
			json: `{
				"_format_version": "3.0",
				"consumers": [{"username": "alice", "keyauth_credentials": [{"key": "k"}]}],
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"name": "r",
						"paths": ["/"],
						"plugins": [
							{"name": "key-auth", "config": {"key_names": ["apikey"], "key_in_query": false}},
							{"name": "request-transformer", "config": {
								"remove": {"headers": ["H1","H2","H3","H4","H5","H6","H7","H8"]}
							}}
						]
					}]
				}]
			}`,
			wantCode: "UNSUPPORTED_ROUTE_LOCAL_BUDGET",
		},
		{
			name: "unsupported route method PROPFIND rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"methods": ["PROPFIND"], "paths": ["/"]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_ROUTE_METHOD",
		},
		{
			name: "route exceeding 8 top-level guards rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"paths": ["/"],
						"headers": {
							"X-H1": ["a"], "X-H2": ["b"], "X-H3": ["c"], "X-H4": ["d"]
						}
					}]
				}]
			}`,
			wantCode:              "UNSUPPORTED_ROUTE_GUARD_BUDGET",
			allowFirstHeaderMatch: true,
		},
		{
			name: "request-transformer remove Content-Length rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "request-transformer", "config": {"remove": {"headers": ["Content-Length"]}}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_RESERVED_HEADER_MUTATION",
		},
		{
			name: "request-transformer remove and add Transfer-Encoding rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "request-transformer", "config": {"remove": {"headers": ["Transfer-Encoding"]}, "add": {"headers": ["Transfer-Encoding:chunked"]}}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_RESERVED_HEADER_MUTATION",
		},
		{
			name: "request-transformer append Connection rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "request-transformer", "config": {"append": {"headers": ["Connection:close"]}}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_RESERVED_HEADER_MUTATION",
		},
		{
			name: "response-transformer remove Content-Length rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "response-transformer", "config": {"remove": {"headers": ["Content-Length"]}}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_RESERVED_HEADER_MUTATION",
		},
		{
			name: "response-transformer remove and add Connection rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "response-transformer", "config": {"remove": {"headers": ["Connection"]}, "add": {"headers": ["Connection:close"]}}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_RESERVED_HEADER_MUTATION",
		},
		{
			name: "response-transformer append Transfer-Encoding rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{"paths": ["/"], "plugins": [{"name": "response-transformer", "config": {"append": {"headers": ["Transfer-Encoding:chunked"]}}}]}]
				}]
			}`,
			wantCode: "UNSUPPORTED_RESERVED_HEADER_MUTATION",
		},
		{
			name:     "request-termination 4097-byte body rejected",
			json:     `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "request-termination", "config": {"status_code": 503, "body": "` + strings.Repeat("a", 4097) + `"}}]}]}]}`,
			wantCode: "UNSUPPORTED_RESPONSE_BODY_TOO_LARGE",
		},
		{
			name:     "request-termination message whose JSON envelope exceeds 4096 bytes rejected",
			json:     `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "request-termination", "config": {"status_code": 503, "message": "` + strings.Repeat("m", 4090) + `"}}]}]}]}`,
			wantCode: "UNSUPPORTED_RESPONSE_BODY_TOO_LARGE",
		},
		{
			name:     "ip-restriction oversized JSON message rejected",
			json:     `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "ip-restriction", "config": {"deny": ["10.0.0.0/8"], "message": "` + strings.Repeat("x", 4090) + `"}}]}]}]}`,
			wantCode: "UNSUPPORTED_RESPONSE_BODY_TOO_LARGE",
		},
		{
			name: "route emitting 21 statements rejected",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"routes": [{
						"name": "r",
						"methods": ["GET"],
						"paths": ["/"],
						"protocols": ["https"],
						"headers": {"X-Variant": ["blue"]},
						"preserve_host": true,
						"plugins": [
							{"name": "request-transformer", "config": {"remove": {"headers": ["H1","H2","H3","H4","H5","H6","H7","H8","H9","H10","H11","H12","H13"]}}},
							{"name": "ip-restriction", "config": {"deny": ["10.0.0.0/8"]}}
						]
					}]
				}]
			}`,
			wantCode:              "UNSUPPORTED_ROUTE_STATEMENT_BUDGET",
			allowFirstHeaderMatch: true,
		},
		{
			name:                           "key-auth hide_credentials with reserved Connection rejected",
			json:                           `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "key-auth", "config": {"key_names": ["Connection"], "key_in_query": false, "hide_credentials": true}}]}]}]}`,
			wantCode:                       "UNSUPPORTED_RESERVED_HEADER_MUTATION",
			allowHeaderOnlyHideCredentials: true,
		},
		{
			name:                           "key-auth hide_credentials with reserved Content-Length rejected",
			json:                           `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "key-auth", "config": {"key_names": ["Content-Length"], "key_in_query": false, "hide_credentials": true}}]}]}]}`,
			wantCode:                       "UNSUPPORTED_RESERVED_HEADER_MUTATION",
			allowHeaderOnlyHideCredentials: true,
		},
		{
			name:                           "key-auth hide_credentials with reserved Transfer-Encoding rejected",
			json:                           `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "key-auth", "config": {"key_names": ["Transfer-Encoding"], "key_in_query": false, "hide_credentials": true}}]}]}]}`,
			wantCode:                       "UNSUPPORTED_RESERVED_HEADER_MUTATION",
			allowHeaderOnlyHideCredentials: true,
		},
		{
			name:     "request-termination content_type with control chars rejected",
			json:     `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "plugins": [{"name": "request-termination", "config": {"status_code": 403, "body": "denied", "content_type": "text/plain\r\nX-Injected: 1"}}]}]}]}`,
			wantCode: "UNSUPPORTED_RESERVED_HEADER_MUTATION",
		},
		{
			name:     "cors exposed_headers with control chars rejected",
			json:     `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"methods": ["GET"], "paths": ["/"], "plugins": [{"name": "cors", "config": {"origins": ["*"], "exposed_headers": ["X-Ok\r\nX-Bad"]}}]}]}]}`,
			wantCode: "UNSUPPORTED_RESERVED_HEADER_MUTATION",
		},
		{
			name:     "correlation-id header_name Host rejected",
			json:     `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"paths": ["/"], "preserve_host": false, "plugins": [{"name": "correlation-id", "config": {"header_name": "Host", "generator": "uuid"}}]}]}]}`,
			wantCode: "UNSUPPORTED_CORRELATION_ID_HOST_HEADER",
		},
		{
			name:     "multi-target upstream host_header without port and differing target ports rejected",
			json:     `{"_format_version": "3.0", "upstreams": [{"name": "pool", "host_header": "origin.example", "targets": [{"target": "127.0.0.1:9001", "weight": 1}, {"target": "127.0.0.1:9002", "weight": 1}]}], "services": [{"name": "s", "url": "http://pool", "routes": [{"paths": ["/"], "preserve_host": false}]}]}`,
			wantCode: "UNSUPPORTED_DYNAMIC_UPSTREAM_HOST_HEADER",
		},
		{
			name:     "proxy-cache combined with request-transformer removing X-Debug rejected",
			json:     `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"methods": ["GET"], "paths": ["/"], "preserve_host": true, "plugins": [{"name": "proxy-cache", "config": {"cache_ttl": 60}}, {"name": "request-transformer", "config": {"remove": {"headers": ["X-Debug"]}}}]}]}]}`,
			wantCode: "UNSUPPORTED_CACHE_WITH_REQUEST_MUTATION",
		},
		{
			name:     "proxy-cache combined with key-auth rejected",
			json:     `{"_format_version": "3.0", "consumers": [{"username": "alice", "keyauth_credentials": [{"key": "k"}]}], "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"methods": ["GET"], "paths": ["/"], "preserve_host": true, "plugins": [{"name": "proxy-cache", "config": {"cache_ttl": 60}}, {"name": "key-auth", "config": {"key_in_query": false}}]}]}]}`,
			wantCode: "UNSUPPORTED_CACHE_WITH_REQUEST_MUTATION",
		},
		{
			name:     "proxy-cache combined with correlation-id rejected",
			json:     `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "routes": [{"methods": ["GET"], "paths": ["/"], "preserve_host": true, "plugins": [{"name": "proxy-cache", "config": {"cache_ttl": 60}}, {"name": "correlation-id", "config": {"header_name": "X-Request-ID", "generator": "uuid"}}]}]}]}`,
			wantCode: "UNSUPPORTED_CACHE_WITH_REQUEST_MUTATION",
		},
		{
			name:     "service path with 128 a's exceeds 128-byte target_transform prefix limit",
			json:     `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000/` + strings.Repeat("a", 128) + `", "read_timeout": 30000, "routes": [{"methods": ["GET"], "paths": ["/"]}]}]}`,
			wantCode: "UNSUPPORTED_TARGET_TRANSFORM_PREFIX",
		},
		{
			name: "9 routes emitting 18 distinct target_transforms rejected",
			json: func() string {
				var routes []string
				for i := 0; i < 9; i++ {
					routes = append(routes, fmt.Sprintf(`{"name": "r%d", "methods": ["GET"], "paths": ["/p%d"]}`, i, i))
				}
				return `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "read_timeout": 30000, "routes": [` + strings.Join(routes, ",") + `]}]}`
			}(),
			wantCode:           "UNSUPPORTED_TARGET_TRANSFORM_BUDGET",
			allowSegmentPrefix: true,
		},
		{
			name: "9 trailing-slash routes exceeding 2048-byte target_transform storage rejected",
			json: func() string {
				sp := "/" + strings.Repeat("b", 126) + "/" // 128 bytes
				var routes []string
				for i := 0; i < 9; i++ {
					p := "/" + strings.Repeat("a", 124) + string(rune('0'+i)) + "/" // 127 bytes (RouteEntry::kMaxPathLen - 1)
					routes = append(routes, fmt.Sprintf(`{"name": "r%d", "methods": ["GET"], "paths": ["%s"]}`, i, p))
				}
				return fmt.Sprintf(`{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000%s", "read_timeout": 30000, "routes": [%s]}]}`, sp, strings.Join(routes, ","))
			}(),
			wantCode:           "UNSUPPORTED_TARGET_TRANSFORM_BUDGET",
			allowSegmentPrefix: true,
		},
		{
			name:               "route path with 128 bytes and strip_path false rejected",
			json:               `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "read_timeout": 30000, "routes": [{"methods": ["GET"], "paths": ["/` + strings.Repeat("a", 127) + `"], "strip_path": false}]}]}`,
			wantCode:           "UNSUPPORTED_ROUTE_PATH_TOO_LONG",
			allowSegmentPrefix: true,
		},
		{
			name:               "request-termination route path with 128 bytes rejected",
			json:               `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "read_timeout": 30000, "routes": [{"methods": ["GET"], "paths": ["/` + strings.Repeat("a", 127) + `"], "plugins": [{"name": "request-termination", "config": {"status_code": 204}}]}]}]}`,
			wantCode:           "UNSUPPORTED_ROUTE_PATH_TOO_LONG",
			allowSegmentPrefix: true,
		},
		{
			name: "17 distinct host scopes rejected",
			json: func() string {
				var routes []string
				for i := 0; i < 17; i++ {
					routes = append(routes, fmt.Sprintf(`{"name": "r%d", "hosts": ["h%d.example.test"], "methods": ["GET"], "paths": ["/"]}`, i, i))
				}
				return `{"_format_version": "3.0", "services": [{"name": "s", "url": "http://127.0.0.1:9000", "read_timeout": 30000, "routes": [` + strings.Join(routes, ",") + `]}]}`
			}(),
			wantCode: "UNSUPPORTED_HOST_SCOPE_BUDGET",
		},
		{
			name: "CORS GET /public/ conflicts with key-auth OPTIONS / fallback",
			json: `{
				"_format_version": "3.0",
				"consumers": [{"username": "alice", "keyauth_credentials": [{"key": "k"}]}],
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"read_timeout": 30000,
					"routes": [
						{"name": "pub", "methods": ["GET"], "paths": ["/public/"], "plugins": [{"name": "cors", "config": {"origins": ["*"]}}]},
						{"name": "fb", "methods": ["OPTIONS"], "paths": ["/"], "strip_path": false, "plugins": [{"name": "key-auth", "config": {"key_in_query": false}}]}
					]
				}]
			}`,
			wantCode:           "CONFLICTING_CORS_PREFLIGHT_OPTIONS_ROUTE",
			allowSegmentPrefix: true,
		},
		{
			name: "CORS GET /public/ conflicts with all-method / fallback",
			json: `{
				"_format_version": "3.0",
				"services": [{
					"name": "s",
					"url": "http://127.0.0.1:9000",
					"read_timeout": 30000,
					"routes": [
						{"name": "pub", "methods": ["GET"], "paths": ["/public/"], "plugins": [{"name": "cors", "config": {"origins": ["*"]}}]},
						{"name": "fb", "paths": ["/"], "strip_path": false}
					]
				}]
			}`,
			wantCode:           "CONFLICTING_CORS_PREFLIGHT_OPTIONS_ROUTE",
			allowSegmentPrefix: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := model.ParseConfig([]byte(tc.json))
			if tc.wantCode == "PARSE_ERROR" {
				if err == nil {
					t.Fatalf("expected parse error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}
			res, err := Translate(cfg, Options{
				AllowSegmentPrefixPaths:        tc.allowSegmentPrefix,
				AllowGcraRateLimiting:          tc.allowGcraRateLimiting,
				AllowFirstHeaderMatch:          tc.allowFirstHeaderMatch,
				AllowHeaderOnlyHideCredentials: tc.allowHeaderOnlyHideCredentials,
				AllowDefaultServiceTimeouts:    tc.wantCode != "UNSUPPORTED_SERVICE_TIMEOUT",
			})
			if err == nil {
				t.Fatalf("expected diagnostic %s, got success:\n%s", tc.wantCode, res.RutSource)
			}
			found := false
			for _, d := range res.Diagnostics {
				if d.Code == tc.wantCode {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected diagnostic code %s, got %+v", tc.wantCode, res.Diagnostics)
			}
		})
	}
}
