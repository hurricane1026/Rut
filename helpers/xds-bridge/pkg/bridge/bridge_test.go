package bridge

import (
	"errors"
	"strings"
	"testing"

	"github.com/hurricane1026/Rut/helpers/xds-bridge/pkg/xds"
)

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }

func TestTranslateSnapshotFullFeatures(t *testing.T) {
	snap := &xds.Snapshot{
		VersionInfo: "v42",
		Listeners: []xds.Listener{
			{
				Name:            "http_ingress",
				Address:         "0.0.0.0",
				Port:            8080,
				Protocol:        "HTTP",
				RouteConfigName: "main_routes",
			},
		},
		Clusters: []xds.Cluster{
			{Name: "users_svc", Type: "EDS", LbPolicy: "LEAST_REQUEST"},
			{Name: "api_svc", Type: "EDS", LbPolicy: "ROUND_ROBIN"},
		},
		Endpoints: []xds.ClusterLoadAssignment{
			{
				ClusterName: "api_svc",
				Endpoints: []xds.LocalityLbEndpoints{
					{
						Zone: "us-east-1a",
						LbEndpoints: []xds.LbEndpoint{
							{Address: "10.0.1.10", Port: 9000, Weight: 2, HealthStatus: "HEALTHY"},
							{Address: "10.0.1.11", Port: 9000, Weight: 1, HealthStatus: "UNHEALTHY"},
						},
					},
				},
			},
			{
				ClusterName: "users_svc",
				Endpoints: []xds.LocalityLbEndpoints{
					{
						Zone: "us-east-1a",
						LbEndpoints: []xds.LbEndpoint{
							{Address: "10.0.2.20", Port: 8081, HealthStatus: "HEALTHY"},
							{Address: "10.0.2.21", Port: 8081, HealthStatus: "HEALTHY"},
						},
					},
				},
			},
		},
		RouteConfigs: []xds.RouteConfiguration{
			{
				Name: "main_routes",
				VirtualHosts: []xds.VirtualHost{
					{
						Name:    "api_vhost",
						Domains: []string{"API.Example.COM.:8080"},
						Routes: []xds.Route{
							{
								Name: "exact_health",
								Match: xds.RouteMatch{
									Path: "/api/health",
								},
								DirectResponse: &xds.DirectResponseAction{
									Status: 200,
									Body:   "ok",
								},
							},
							{
								Name: "header_canary",
								Match: xds.RouteMatch{
									Prefix: "/api/v1",
									Headers: []xds.HeaderMatcher{
										{Name: "X-Canary", ExactMatch: strPtr("")},
										{Name: "X-Trace", PresentMatch: boolPtr(true)},
									},
								},
								Route: &xds.RouteAction{
									WeightedClusters: &xds.WeightedCluster{
										Clusters: []xds.ClusterWeight{
											{Name: "users_svc", Weight: 100},
											{Name: "api_svc", Weight: 0},
										},
									},
									PrefixRewrite: "/v2",
								},
							},
							{
								Name: "api_fallback",
								Match: xds.RouteMatch{
									Prefix: "/api",
								},
								Route: &xds.RouteAction{
									Cluster: "api_svc",
								},
							},
						},
					},
					{
						Name:    "redirect_vhost",
						Domains: []string{"legacy.example.com"},
						Routes: []xds.Route{
							{
								Name: "preserve_path_redirect",
								Match: xds.RouteMatch{
									Prefix: "/docs",
								},
								Redirect: &xds.RedirectAction{
									HttpsRedirect: true,
									HostRedirect:  "docs.example.com",
									PortRedirect:  8443,
									ResponseCode:  308,
								},
							},
							{
								Name: "self_host_redirect",
								Match: xds.RouteMatch{
									Prefix: "/old",
								},
								Redirect: &xds.RedirectAction{
									SchemeRedirect: "https",
									PrefixRewrite:  "/new",
									ResponseCode:   301,
								},
							},
						},
					},
					{
						Name:    "default_vhost",
						Domains: []string{"*"},
						Routes: []xds.Route{
							{
								Name:  "root_direct",
								Match: xds.RouteMatch{Prefix: "/"},
								DirectResponse: &xds.DirectResponseAction{
									Status: 204,
								},
							},
						},
					},
				},
			},
		},
	}

	res, err := TranslateSnapshot(snap)
	if err != nil {
		t.Fatalf("TranslateSnapshot failed: %v", err)
	}

	// Deterministic alphabetical 1-based upstream_id assignment: api_svc=1, users_svc=2.
	if res.ListenPort != 8080 {
		t.Fatalf("expected listen port 8080, got %d", res.ListenPort)
	}
	if res.ClusterIDs["api_svc"] != 1 || res.ClusterIDs["users_svc"] != 2 {
		t.Fatalf("unexpected cluster IDs: %+v", res.ClusterIDs)
	}

	src := res.RutSource
	expectedSnippets := []string{
		"listen :8080",
		`upstream cluster_1 at "10.0.1.10:9000"`,
		`backends: ["10.0.2.20:8081", "10.0.2.21:8081"]`,
		`@host("api.example.com") route "/api/health"`,
		`req.pathOnly == "/api/health"`,
		`return response(200, body: "ok")`,
		`req.header("X-Canary") != nil && req.header("X-Canary").or("") == ""`,
		`req.header("X-Trace") != nil`,
		`load_balance: .leastRequests, target_transform: { strip_prefix: "/api/v1", replace_prefix: "/v2", mode: .rawPrefix }`,
		`load_balance: .roundRobin`,
		`@host("legacy.example.com") route "/docs"`,
		`"https://docs.example.com:8443" + req.path`,
		`let resp = response(308)`,
		`func redirectAuthorityHost(_ rawHost: str) -> str`,
		`"/new" + req.path.trimPrefix("/old")`,
		`return 204`,
	}
	for _, want := range expectedSnippets {
		if !strings.Contains(src, want) {
			t.Errorf("expected generated .rut source to contain %q\n--- generated ---\n%s", want, src)
		}
	}

	// Verify ancestor prefix fallback chaining: /api/health (Exact) and /api/v1 (header-guarded)
	// must fall back to /api (cluster_1) instead of returning 404.
	healthIdx := strings.Index(src, `@host("api.example.com") route "/api/health"`)
	if healthIdx < 0 {
		t.Fatalf("missing /api/health route")
	}
	healthBlock := src[healthIdx:]
	endIdx := strings.Index(healthBlock, "\n}\n")
	if endIdx > 0 {
		healthBlock = healthBlock[:endIdx]
	}
	if !strings.Contains(healthBlock, "return forward(cluster_1, load_balance: .roundRobin)") {
		t.Errorf("expected /api/health exact handler to fall back to ancestor /api prefix cluster_1:\n%s", healthBlock)
	}
	if strings.Contains(healthBlock, "return 404") {
		t.Errorf("expected /api/health exact handler NOT to return 404 when ancestor /api prefix exists:\n%s", healthBlock)
	}
}

func TestTranslateSnapshotFailClosedNegativeCases(t *testing.T) {
	baseCluster := []xds.Cluster{{Name: "svc_a", Type: "EDS"}}

	cases := []struct {
		name    string
		snap    *xds.Snapshot
		wantSub string
	}{
		{
			name: "tls_flag_listener_rejected",
			snap: &xds.Snapshot{
				Listeners: []xds.Listener{{Name: "https", Port: 443, TLS: true}},
			},
			wantSub: "TLS/HTTPS listener is rejected fail-closed",
		},
		{
			name: "https_protocol_listener_rejected",
			snap: &xds.Snapshot{
				Listeners: []xds.Listener{{Name: "https", Port: 443, Protocol: "HTTPS"}},
			},
			wantSub: "TLS/HTTPS listener is rejected fail-closed",
		},
		{
			name: "multi_port_http_rejected",
			snap: &xds.Snapshot{
				Listeners: []xds.Listener{
					{Name: "http1", Port: 8080, Protocol: "HTTP"},
					{Name: "http2", Port: 8081, Protocol: "HTTP"},
				},
			},
			wantSub: "multiple distinct HTTP listener ports",
		},
		{
			name: "safe_regex_path_rejected",
			snap: &xds.Snapshot{
				Clusters: baseCluster,
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*"},
						Routes: []xds.Route{{
							Match: xds.RouteMatch{SafeRegex: "^/v[0-9]+/items$"},
							Route: &xds.RouteAction{Cluster: "svc_a"},
						}},
					}},
				}},
			},
			wantSub: "safe_regex path match",
		},
		{
			name: "safe_regex_header_rejected",
			snap: &xds.Snapshot{
				Clusters: baseCluster,
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*"},
						Routes: []xds.Route{{
							Match: xds.RouteMatch{
								Prefix:  "/",
								Headers: []xds.HeaderMatcher{{Name: "X-Role", SafeRegexMatch: "^admin.*$"}},
							},
							Route: &xds.RouteAction{Cluster: "svc_a"},
						}},
					}},
				}},
			},
			wantSub: "safe_regex_match",
		},
		{
			name: "colon_literal_segment_rejected",
			snap: &xds.Snapshot{
				Clusters: baseCluster,
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*"},
						Routes: []xds.Route{{
							Match: xds.RouteMatch{Path: "/users/:id"},
							Route: &xds.RouteAction{Cluster: "svc_a"},
						}},
					}},
				}},
			},
			wantSub: "disallowed literal segment",
		},
		{
			name: "star_literal_segment_rejected",
			snap: &xds.Snapshot{
				Clusters: baseCluster,
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*"},
						Routes: []xds.Route{{
							Match: xds.RouteMatch{Prefix: "/files/*rest"},
							Route: &xds.RouteAction{Cluster: "svc_a"},
						}},
					}},
				}},
			},
			wantSub: "disallowed literal segment",
		},
		{
			name: "multi_cluster_weighted_rejected",
			snap: &xds.Snapshot{
				Clusters: []xds.Cluster{{Name: "svc_a"}, {Name: "svc_b"}},
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*"},
						Routes: []xds.Route{{
							Match: xds.RouteMatch{Prefix: "/"},
							Route: &xds.RouteAction{
								WeightedClusters: &xds.WeightedCluster{
									Clusters: []xds.ClusterWeight{
										{Name: "svc_a", Weight: 80},
										{Name: "svc_b", Weight: 20},
									},
								},
							},
						}},
					}},
				}},
			},
			wantSub: "weighted_clusters with 2 active clusters is unsupported",
		},
		{
			name: "unknown_cluster_ref_rejected",
			snap: &xds.Snapshot{
				Clusters: baseCluster,
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*"},
						Routes: []xds.Route{{
							Match: xds.RouteMatch{Prefix: "/"},
							Route: &xds.RouteAction{Cluster: "missing_cluster"},
						}},
					}},
				}},
			},
			wantSub: `unknown cluster reference "missing_cluster"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := TranslateSnapshot(tc.snap)
			if err == nil {
				t.Fatalf("expected fail-closed error containing %q, got nil", tc.wantSub)
			}
			var te *TranslationError
			if !errors.As(err, &te) {
				t.Fatalf("expected *TranslationError, got %T: %v", err, err)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

func TestStrictJSONDecoderRejectsUnknownFieldsAndTrailingData(t *testing.T) {
	if _, err := xds.DecodeSnapshotBytes([]byte(`{"version_info":"1","unknown_field":true}`)); err == nil {
		t.Fatalf("expected unknown field to be rejected")
	}
	if _, err := xds.DecodeSnapshotBytes([]byte(`{"version_info":"1"} {"extra":1}`)); err == nil {
		t.Fatalf("expected trailing JSON data to be rejected")
	}
	snap, err := xds.DecodeSnapshotBytes([]byte(`{"version_info":"1"}`))
	if err != nil || snap.VersionInfo != "1" {
		t.Fatalf("expected valid snapshot decode, got snap=%+v err=%v", snap, err)
	}
}
