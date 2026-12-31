package translator

import (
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
            "remove": {"headers": ["X-Internal"]},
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
          "preserve_host": false,
          "plugins": [
            {"name": "key-auth", "config": {"key_names": ["apikey"], "hide_credentials": true}},
            {"name": "acl", "config": {"allow": ["orders"]}},
            {"name": "ip-restriction", "config": {"allow": ["127.0.0.0/8"]}},
            {"name": "rate-limiting", "config": {"minute": 60, "policy": "local"}},
            {"name": "cors", "config": {"origins": ["https://app.example.com"], "methods": ["GET", "POST"], "credentials": true, "max_age": 600}},
            {"name": "proxy-cache", "config": {"cache_ttl": 30, "strategy": "memory"}},
            {"name": "correlation-id", "config": {"header_name": "X-Request-ID", "generator": "uuid", "echo_downstream": true}}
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
	res, err := Translate(cfg, Options{ListenAddr: "127.0.0.1:8080"})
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
		`guard auth_user == "alice" else { return response(403, body: "You cannot consume this service") }`,
		`req.set("X-Policy", "service")`,
		`req.set("X-Policy", "route")`,
		`return response(403, body: "blocked")`,
		`@host("tenants.example.test")`,
		`guard req.header("X-Variant").or("") == "blue" else { return 404 }`,
		`load_balance: .consistentHash, hash_key: hash_key`,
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
    {"name": "request-transformer", "config": {"add": {"headers": ["X-Scope:global"]}}}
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
	res, err := Translate(cfg, Options{})
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if strings.Count(res.RutSource, `req.set("X-Scope", "global")`) != 1 {
		t.Fatalf("expected X-Scope:global exactly once (disabled on /disabled, inherited on /inherited), got:\n%s", res.RutSource)
	}
}

func TestFailClosedDiagnostics(t *testing.T) {
	cases := []struct {
		name     string
		json     string
		wantCode string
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
			wantCode: "DUPLICATE_ROUTE_KEY",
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
			res, err := Translate(cfg, Options{})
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
