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
				HttpFilters: []xds.HttpFilter{
					{Name: "envoy.filters.http.router"},
					{Name: "envoy.filters.http.lua", Disabled: true},
				},
			},
		},
		Clusters: []xds.Cluster{
			{Name: "users_svc", Type: "EDS", LbPolicy: "LEAST_REQUEST", ConnectTimeoutMs: 3000},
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
							{Address: "10.0.1.12", Port: 9000, Weight: 1, HealthStatus: "TIMEOUT"},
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
				Name:                     "main_routes",
				IgnorePortInHostMatching: true,
				VirtualHosts: []xds.VirtualHost{
					{
						Name:    "api_vhost",
						Domains: []string{"API.Example.COM."},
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
									Prefix: "/api/v1/",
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
									Prefix: "/api/",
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
									Prefix: "/docs/",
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
									Prefix: "/old/",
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

	// Deterministic alphabetical 0-based upstream_id assignment: api_svc=0, users_svc=1.
	if res.ListenPort != 8080 {
		t.Fatalf("expected listen port 8080, got %d", res.ListenPort)
	}
	if res.ClusterIDs["api_svc"] != 0 || res.ClusterIDs["users_svc"] != 1 {
		t.Fatalf("unexpected 0-based cluster IDs: %+v", res.ClusterIDs)
	}

	src := res.RutSource
	expectedSnippets := []string{
		"listen :8080",
		`upstream cluster_0 at "10.0.1.10:9000"`,
		`backends: ["10.0.2.20:8081", "10.0.2.21:8081"]`,
		`connect_timeout: 3s`,
		`@host("api.example.com") route "/api/health"`,
		`req.pathOnly == "/api/health"`,
		`return response(200, body: "ok")`,
		`req.pathOnly.hasPrefix("/api/v1/")`,
		`req.pathOnly.hasPrefix("/api/")`,
		`req.uniqueHeader("X-Canary") != nil && req.uniqueHeader("X-Canary").or("") == ""`,
		`req.headerCount("X-Trace") > 0`,
		`load_balance: .leastRequests, target_transform: { strip_prefix: "/api/v1/", replace_prefix: "/v2", mode: .rawPrefix }`,
		`load_balance: .roundRobin`,
		`@host("legacy.example.com") route "/docs"`,
		`"https://docs.example.com:8443" + req.path`,
		`let resp = response(308)`,
		`func redirectAuthorityPreservePort(_ rawHost: str, _ stripPortA: str, _ stripPortB: str) -> str`,
		`redirectAuthorityPreservePort(rawRedirectHost, ":80", ":443")`,
		`"/new" + req.path.trimPrefix("/old/")`,
		`return 204`,
	}
	for _, want := range expectedSnippets {
		if !strings.Contains(src, want) {
			t.Errorf("expected generated .rut source to contain %q\n--- generated ---\n%s", want, src)
		}
	}

	// Verify ancestor prefix fallback chaining within the same vhost:
	// /api/health (Exact) falls back to /api/ (cluster_0), and NOT to global '*' (return 204).
	healthIdx := strings.Index(src, `@host("api.example.com") route "/api/health"`)
	if healthIdx < 0 {
		t.Fatalf("missing /api/health route")
	}
	healthBlock := src[healthIdx:]
	if endIdx := strings.Index(healthBlock, "\n}\n"); endIdx > 0 {
		healthBlock = healthBlock[:endIdx]
	}
	if !strings.Contains(healthBlock, "return forward(cluster_0, load_balance: .roundRobin)") {
		t.Errorf("expected /api/health exact handler to fall back to ancestor /api/ prefix cluster_0:\n%s", healthBlock)
	}
	if strings.Contains(healthBlock, "return 204") {
		t.Errorf("expected /api/health handler NOT to inherit fallback from '*' vhost:\n%s", healthBlock)
	}
}

func TestTranslateSnapshotPreservesListenerBindAddress(t *testing.T) {
	snap := &xds.Snapshot{
		Listeners: []xds.Listener{
			{Name: "loopback", Address: "127.0.0.1", Port: 9090, Protocol: "HTTP"},
		},
		RouteConfigs: []xds.RouteConfiguration{{
			Name: "rc",
			VirtualHosts: []xds.VirtualHost{{
				Name:    "vh",
				Domains: []string{"*"},
				Routes: []xds.Route{{
					Match:          xds.RouteMatch{Prefix: "/"},
					DirectResponse: &xds.DirectResponseAction{Status: 200, Body: "ok"},
				}},
			}},
		}},
	}
	res, err := TranslateSnapshot(snap)
	if err != nil {
		t.Fatalf("TranslateSnapshot failed: %v", err)
	}
	if res.ListenAddress != "127.0.0.1" || res.ListenPort != 9090 {
		t.Fatalf("unexpected listen addr/port: %q:%d", res.ListenAddress, res.ListenPort)
	}
	if !strings.Contains(res.RutSource, "listen 127.0.0.1:9090\n") {
		t.Fatalf("expected `listen 127.0.0.1:9090`, got:\n%s", res.RutSource)
	}
}

func TestTranslateSnapshotPreservesDeclarationOrderAndVhostIsolation(t *testing.T) {
	snap := &xds.Snapshot{
		Listeners: []xds.Listener{{Name: "http", Port: 8080, Protocol: "HTTP"}},
		Clusters:  []xds.Cluster{{Name: "broad"}, {Name: "specific"}},
		Endpoints: []xds.ClusterLoadAssignment{
			{
				ClusterName: "broad",
				Endpoints:   []xds.LocalityLbEndpoints{{LbEndpoints: []xds.LbEndpoint{{Address: "10.0.0.1", Port: 80}}}},
			},
			{
				ClusterName: "specific",
				Endpoints:   []xds.LocalityLbEndpoints{{LbEndpoints: []xds.LbEndpoint{{Address: "10.0.0.2", Port: 80}}}},
			},
		},
		RouteConfigs: []xds.RouteConfiguration{{
			Name:                     "rc",
			IgnorePortInHostMatching: true,
			VirtualHosts: []xds.VirtualHost{
				{
					Name:    "api_vh",
					Domains: []string{"api.example.com"},
					Routes: []xds.Route{
						// Earlier broad prefix "/" MUST win over later exact "/api/health" (Envoy first-match-wins).
						{
							Name:  "broad_first",
							Match: xds.RouteMatch{Prefix: "/"},
							Route: &xds.RouteAction{Cluster: "broad"},
						},
						{
							Name:  "later_exact",
							Match: xds.RouteMatch{Path: "/api/health"},
							Route: &xds.RouteAction{Cluster: "specific"},
						},
					},
				},
				{
					Name:    "isolated_vh",
					Domains: []string{"isolated.example.com"},
					Routes: []xds.Route{
						{
							Name:  "only_exact",
							Match: xds.RouteMatch{Path: "/only"},
							Route: &xds.RouteAction{Cluster: "specific"},
						},
					},
				},
				{
					Name:    "wildcard_vh",
					Domains: []string{"*"},
					Routes: []xds.Route{
						{
							Name:           "wildcard_catchall",
							Match:          xds.RouteMatch{Prefix: "/"},
							DirectResponse: &xds.DirectResponseAction{Status: 200, Body: "wildcard"},
						},
					},
				},
			},
		}},
	}

	res, err := TranslateSnapshot(snap)
	if err != nil {
		t.Fatalf("TranslateSnapshot failed: %v", err)
	}
	src := res.RutSource

	// 1. In api.example.com, broad "/" (cluster_0) was declared BEFORE exact "/api/health" (cluster_1),
	// so route "/api/health" must unconditionally forward to cluster_0 (never cluster_1).
	apiHealthIdx := strings.Index(src, `@host("api.example.com") route "/api/health"`)
	if apiHealthIdx < 0 {
		t.Fatalf("missing /api/health handler:\n%s", src)
	}
	apiHealthBlock := src[apiHealthIdx:]
	if end := strings.Index(apiHealthBlock, "\n}\n"); end > 0 {
		apiHealthBlock = apiHealthBlock[:end]
	}
	if !strings.Contains(apiHealthBlock, "return forward(cluster_0, load_balance: .roundRobin)") {
		t.Errorf("expected earlier broad '/' (cluster_0) to win in declaration order:\n%s", apiHealthBlock)
	}
	if strings.Contains(apiHealthBlock, "cluster_1") {
		t.Errorf("expected shadowed later exact route (cluster_1) not to preempt earlier '/':\n%s", apiHealthBlock)
	}

	// 2. In isolated.example.com, failing to match "/only" must return 404 (NOT leak into '*' wildcard_catchall),
	// and isolated.example.com must have its own root 404 catch-all.
	isoIdx := strings.Index(src, `@host("isolated.example.com") route "/only"`)
	if isoIdx < 0 {
		t.Fatalf("missing isolated.example.com /only handler:\n%s", src)
	}
	isoBlock := src[isoIdx:]
	if end := strings.Index(isoBlock, "\n}\n"); end > 0 {
		isoBlock = isoBlock[:end]
	}
	if !strings.Contains(isoBlock, "return 404") || strings.Contains(isoBlock, "wildcard") {
		t.Errorf("expected isolated.example.com /only to fall back to 404, not '*' vhost:\n%s", isoBlock)
	}
	if !strings.Contains(src, `@host("isolated.example.com") route "/" { return 404 }`) {
		t.Errorf("expected isolated.example.com root 404 catch-all:\n%s", src)
	}
}

func TestTranslateSnapshotPreservesLiteralPrefixRewriteBoundaries(t *testing.T) {
	snap := &xds.Snapshot{
		Listeners: []xds.Listener{{Name: "http", Port: 8080, Protocol: "HTTP"}},
		Clusters:  []xds.Cluster{{Name: "svc"}},
		Endpoints: []xds.ClusterLoadAssignment{{
			ClusterName: "svc",
			Endpoints:   []xds.LocalityLbEndpoints{{LbEndpoints: []xds.LbEndpoint{{Address: "10.0.0.1", Port: 8080}}}},
		}},
		RouteConfigs: []xds.RouteConfiguration{{
			Name: "rc",
			VirtualHosts: []xds.VirtualHost{{
				Name:    "vh",
				Domains: []string{"*"},
				Routes: []xds.Route{
					{
						Name:  "slash_to_noslash",
						Match: xds.RouteMatch{Prefix: "/api/"},
						Route: &xds.RouteAction{Cluster: "svc", PrefixRewrite: "/v2"},
					},
					{
						Name:  "slash_to_slash",
						Match: xds.RouteMatch{Prefix: "/admin/"},
						Route: &xds.RouteAction{Cluster: "svc", PrefixRewrite: "/internal/"},
					},
					{
						Name:  "root_to_noslash",
						Match: xds.RouteMatch{Prefix: "/"},
						Route: &xds.RouteAction{Cluster: "svc", PrefixRewrite: "/pref"},
					},
				},
			}},
		}},
	}
	res, err := TranslateSnapshot(snap)
	if err != nil {
		t.Fatalf("TranslateSnapshot failed: %v", err)
	}
	for _, want := range []string{
		`target_transform: { strip_prefix: "/api/", replace_prefix: "/v2", mode: .rawPrefix }`,
		`target_transform: { strip_prefix: "/admin/", replace_prefix: "/internal/", mode: .rawPrefix }`,
		`target_transform: { strip_prefix: "/", replace_prefix: "/pref", mode: .rawPrefix }`,
	} {
		if !strings.Contains(res.RutSource, want) {
			t.Errorf("expected generated .rut source to contain %q\n--- generated ---\n%s", want, res.RutSource)
		}
	}
}

func TestTranslateSnapshotInvertedHeaderEmptyVhostQueryRedirectAndWeightedBackends(t *testing.T) {
	snap := &xds.Snapshot{
		Listeners: []xds.Listener{{Name: "http", Port: 8080, Protocol: "HTTP"}},
		Clusters:  []xds.Cluster{{Name: "weighted_svc"}},
		Endpoints: []xds.ClusterLoadAssignment{{
			ClusterName: "weighted_svc",
			Endpoints: []xds.LocalityLbEndpoints{{
				LbEndpoints: []xds.LbEndpoint{
					{Address: "10.0.0.1", Port: 8080, Weight: 9, HealthStatus: "HEALTHY"},
					{Address: "10.0.0.2", Port: 8080, Weight: 1, HealthStatus: "HEALTHY"},
				},
			}},
		}},
		RouteConfigs: []xds.RouteConfiguration{{
			Name:                     "rc",
			IgnorePortInHostMatching: true,
			VirtualHosts: []xds.VirtualHost{
				{
					// Empty virtual host must still emit @host("admin.example.com") route "/" { return 404 }
					// rather than falling through to "*".
					Name:    "empty_admin_vh",
					Domains: []string{"admin.example.com"},
				},
				{
					Name:    "main_vh",
					Domains: []string{"*"},
					Routes: []xds.Route{
						{
							Name: "inverted_exact_header",
							Match: xds.RouteMatch{
								Path: "/check",
								Headers: []xds.HeaderMatcher{
									{Name: "X-Mode", ExactMatch: strPtr("blocked"), InvertMatch: true},
								},
							},
							Route: &xds.RouteAction{Cluster: "weighted_svc"},
						},
						{
							Name: "redirect_with_explicit_query",
							Match: xds.RouteMatch{
								Path: "/go",
							},
							Redirect: &xds.RedirectAction{
								SchemeRedirect: "https",
								HostRedirect:   "target.example.com",
								PathRedirect:   "/landing?src=envoy",
								ResponseCode:   302,
							},
						},
					},
				},
			},
		}},
	}

	res, err := TranslateSnapshot(snap)
	if err != nil {
		t.Fatalf("TranslateSnapshot failed: %v", err)
	}
	src := res.RutSource

	// 1. Inverted exact header must keep presence check outside negation and use uniqueHeader.
	wantHeaderGuard := `req.uniqueHeader("X-Mode") != nil && req.uniqueHeader("X-Mode").or("") != "blocked"`
	if !strings.Contains(src, wantHeaderGuard) {
		t.Errorf("expected presence-preserving inverted header guard %q\n--- generated ---\n%s", wantHeaderGuard, src)
	}
	if strings.Contains(src, `!(req.uniqueHeader("X-Mode") != nil`) {
		t.Errorf("inverted exact header must not negate presence check:\n%s", src)
	}

	// 2. Empty virtual host must emit its own 404 root catch-all.
	wantEmptyVhost := `@host("admin.example.com") route "/" { return 404 }`
	if !strings.Contains(src, wantEmptyVhost) {
		t.Errorf("expected empty virtual host catch-all %q\n--- generated ---\n%s", wantEmptyVhost, src)
	}

	// 3. path_redirect containing '?' must override request query without appendQuery.
	wantRedirectLoc := `resp.set("Location", "https://target.example.com/landing?src=envoy")`
	if !strings.Contains(src, wantRedirectLoc) {
		t.Errorf("expected static Location with query %q\n--- generated ---\n%s", wantRedirectLoc, src)
	}
	if strings.Contains(src, "appendQuery(") {
		t.Errorf("expected no appendQuery when path_redirect already contains '?':\n%s", src)
	}

	// 4. Weighted backends must use Rut Swift dictionary literal syntax.
	wantWeighted := `backends: ["10.0.0.1:8080": 9, "10.0.0.2:8080": 1]`
	if !strings.Contains(src, wantWeighted) {
		t.Errorf("expected weighted backends dictionary %q\n--- generated ---\n%s", wantWeighted, src)
	}
}

func TestTranslateSnapshotPortSensitiveHostGuardAndHostOnlyRedirect(t *testing.T) {
	snap := &xds.Snapshot{
		Listeners: []xds.Listener{{Name: "http", Port: 8080, Protocol: "HTTP"}},
		Clusters:  []xds.Cluster{{Name: "svc"}},
		Endpoints: []xds.ClusterLoadAssignment{{
			ClusterName: "svc",
			Endpoints:   []xds.LocalityLbEndpoints{{LbEndpoints: []xds.LbEndpoint{{Address: "10.0.0.1", Port: 8080}}}},
		}},
		RouteConfigs: []xds.RouteConfiguration{{
			Name:                     "rc",
			IgnorePortInHostMatching: false,
			VirtualHosts: []xds.VirtualHost{
				{
					Name:    "strict_vh",
					Domains: []string{"admin.example.com"},
					Routes: []xds.Route{
						{
							Name:  "api",
							Match: xds.RouteMatch{Prefix: "/api/"},
							Route: &xds.RouteAction{Cluster: "svc"},
						},
						{
							Name:  "host_only_redirect",
							Match: xds.RouteMatch{Path: "/move"},
							Redirect: &xds.RedirectAction{
								HostRedirect: "new.example.com",
								ResponseCode: 302,
							},
						},
					},
				},
				{
					Name:    "ipv6_vh",
					Domains: []string{"[2001:db8::1]"},
					Routes: []xds.Route{
						{
							Name:  "v6_root",
							Match: xds.RouteMatch{Prefix: "/"},
							Route: &xds.RouteAction{Cluster: "svc"},
						},
					},
				},
			},
		}},
	}

	res, err := TranslateSnapshot(snap)
	if err != nil {
		t.Fatalf("TranslateSnapshot failed: %v", err)
	}
	src := res.RutSource

	// 1. Unqualified vhost with IgnorePortInHostMatching==false must reject Host with ':port'.
	if !strings.Contains(src, `req.host != nil && !req.host.or("").contains(":")`) {
		t.Errorf("expected strict no-port host guard in generated .rut:\n%s", src)
	}
	// 2. Bracketed IPv6 vhost must check ']:' rather than ':' so IPv6 colons are not rejected.
	if !strings.Contains(src, `@host("[2001:db8::1]")`) || !strings.Contains(src, `req.host != nil && !req.host.or("").contains("]:")`) {
		t.Errorf("expected bracketed IPv6 no-port guard using ']:' in generated .rut:\n%s", src)
	}
	// 2. Host-only redirect (PortRedirect==0) must NOT append local listener port :8080.
	if !strings.Contains(src, `"http://new.example.com" + req.path`) {
		t.Errorf("expected host-only redirect without listener port:\n%s", src)
	}
	if strings.Contains(src, "new.example.com:8080") {
		t.Errorf("host-only redirect must not append local listener port :8080:\n%s", src)
	}
}

func TestTranslateSnapshotEmitsTimeoutHealthCheckAndOutlierWarnings(t *testing.T) {
	snap := &xds.Snapshot{
		Listeners: []xds.Listener{{Name: "http", Port: 8080, Protocol: "HTTP"}},
		Clusters: []xds.Cluster{{
			Name:             "svc",
			HealthChecks:     []xds.HealthCheck{{Path: "/healthz"}},
			OutlierDetection: &xds.OutlierDetection{Consecutive5xx: 5},
		}},
		Endpoints: []xds.ClusterLoadAssignment{{
			ClusterName: "svc",
			Endpoints:   []xds.LocalityLbEndpoints{{LbEndpoints: []xds.LbEndpoint{{Address: "10.0.0.1", Port: 8080}}}},
		}},
		RouteConfigs: []xds.RouteConfiguration{{
			Name: "rc",
			VirtualHosts: []xds.VirtualHost{{
				Name:    "vh",
				Domains: []string{"*"},
				Routes: []xds.Route{{
					Name:  "timed",
					Match: xds.RouteMatch{Prefix: "/"},
					Route: &xds.RouteAction{Cluster: "svc", TimeoutMs: 1500},
				}},
			}},
		}},
	}

	res, err := TranslateSnapshot(snap)
	if err != nil {
		t.Fatalf("TranslateSnapshot failed: %v", err)
	}
	codes := make(map[string]bool)
	for _, d := range res.Diagnostics {
		codes[d.Code] = true
	}
	for _, want := range []string{
		"route_timeout_not_emitted",
		"cluster_health_check_not_emitted",
		"cluster_outlier_detection_not_emitted",
	} {
		if !codes[want] {
			t.Errorf("expected diagnostic warning code %q, got diagnostics=%+v", want, res.Diagnostics)
		}
	}
}

func TestAssignClusterIDsMatchesTranslateSnapshotWithUnreferencedCluster(t *testing.T) {
	snap := &xds.Snapshot{
		Listeners: []xds.Listener{{Name: "http", Port: 8080, Protocol: "HTTP", RouteConfigName: "rc"}},
		Clusters: []xds.Cluster{
			{Name: "a_unused", Type: "EDS"},
			{Name: "b_active", Type: "EDS"},
		},
		Endpoints: []xds.ClusterLoadAssignment{
			{
				ClusterName: "b_active",
				Endpoints: []xds.LocalityLbEndpoints{{
					LbEndpoints: []xds.LbEndpoint{{Address: "10.0.0.10", Port: 8080, HealthStatus: "HEALTHY"}},
				}},
			},
		},
		RouteConfigs: []xds.RouteConfiguration{{
			Name: "rc",
			VirtualHosts: []xds.VirtualHost{{
				Name:    "vh",
				Domains: []string{"*"},
				Routes: []xds.Route{{
					Name:  "root",
					Match: xds.RouteMatch{Prefix: "/"},
					Route: &xds.RouteAction{Cluster: "b_active"},
				}},
			}},
		}},
	}

	res, err := TranslateSnapshot(snap)
	if err != nil {
		t.Fatalf("TranslateSnapshot failed: %v", err)
	}
	binIDs, err := AssignClusterIDs(snap)
	if err != nil {
		t.Fatalf("AssignClusterIDs failed: %v", err)
	}

	if len(res.ClusterIDs) != 1 || res.ClusterIDs["b_active"] != 0 {
		t.Fatalf("expected TranslateSnapshot ClusterIDs={b_active:0}, got %+v", res.ClusterIDs)
	}
	if len(binIDs) != 1 || binIDs["b_active"] != 0 {
		t.Fatalf("expected AssignClusterIDs={b_active:0}, got %+v", binIDs)
	}
	if _, ok := binIDs["a_unused"]; ok {
		t.Fatalf("unreferenced cluster a_unused must not be assigned an ID: %+v", binIDs)
	}
}

func TestTranslateSnapshotFailClosedNegativeCases(t *testing.T) {
	baseCluster := []xds.Cluster{{Name: "svc_a", Type: "EDS"}}
	baseEndpoints := []xds.ClusterLoadAssignment{{
		ClusterName: "svc_a",
		Endpoints: []xds.LocalityLbEndpoints{{
			LbEndpoints: []xds.LbEndpoint{{Address: "10.0.0.1", Port: 8080, HealthStatus: "HEALTHY"}},
		}},
	}}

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
			wantSub: "multiple distinct HTTP listeners",
		},
		{
			name: "ipv6_listener_bind_rejected",
			snap: &xds.Snapshot{
				Listeners: []xds.Listener{{Name: "v6", Address: "::1", Port: 8080, Protocol: "HTTP"}},
			},
			wantSub: "unsupported non-IPv4 listener bind address",
		},
		{
			name: "enabled_unimplemented_http_filter_rejected",
			snap: &xds.Snapshot{
				Listeners: []xds.Listener{{
					Name:        "http",
					Port:        8080,
					Protocol:    "HTTP",
					HttpFilters: []xds.HttpFilter{{Name: "envoy.filters.http.ext_authz"}},
				}},
			},
			wantSub: `enabled HTTP filter "envoy.filters.http.ext_authz" is not implemented`,
		},
		{
			name: "top_level_enabled_http_filter_rejected",
			snap: &xds.Snapshot{
				HttpFilters: []xds.HttpFilter{{Name: "envoy.filters.http.jwt_authn"}},
			},
			wantSub: `enabled HTTP filter "envoy.filters.http.jwt_authn" is not implemented`,
		},
		{
			name: "non_root_prefix_without_trailing_slash_rejected",
			snap: &xds.Snapshot{
				Clusters:  baseCluster,
				Endpoints: baseEndpoints,
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*"},
						Routes: []xds.Route{{
							Match: xds.RouteMatch{Prefix: "/api"},
							Route: &xds.RouteAction{Cluster: "svc_a"},
						}},
					}},
				}},
			},
			wantSub: `non-root prefix "/api" without trailing '/' is unsupported`,
		},
		{
			name: "referenced_cluster_without_ipv4_endpoints_rejected",
			snap: &xds.Snapshot{
				Clusters: baseCluster,
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*"},
						Routes: []xds.Route{{
							Match: xds.RouteMatch{Prefix: "/"},
							Route: &xds.RouteAction{Cluster: "svc_a"},
						}},
					}},
				}},
			},
			wantSub: `referenced cluster "svc_a" has no ready IPv4 endpoints`,
		},
		{
			name: "nonzero_eds_priority_rejected",
			snap: &xds.Snapshot{
				Clusters: baseCluster,
				Endpoints: []xds.ClusterLoadAssignment{{
					ClusterName: "svc_a",
					Endpoints: []xds.LocalityLbEndpoints{
						{Zone: "az-a", Priority: 0, LbEndpoints: []xds.LbEndpoint{{Address: "10.0.0.1", Port: 8080}}},
						{Zone: "az-b", Priority: 1, LbEndpoints: []xds.LbEndpoint{{Address: "10.0.0.2", Port: 8080}}},
					},
				}},
			},
			wantSub: "nonzero EDS failover priority 1",
		},
		{
			name: "safe_regex_path_rejected",
			snap: &xds.Snapshot{
				Clusters:  baseCluster,
				Endpoints: baseEndpoints,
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
				Clusters:  baseCluster,
				Endpoints: baseEndpoints,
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
			name: "repeated_slashes_path_rejected",
			snap: &xds.Snapshot{
				Clusters:  baseCluster,
				Endpoints: baseEndpoints,
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*"},
						Routes: []xds.Route{{
							Match: xds.RouteMatch{Path: "/api//secret"},
							Route: &xds.RouteAction{Cluster: "svc_a"},
						}},
					}},
				}},
			},
			wantSub: "contains repeated slashes '//'",
		},
		{
			name: "colon_literal_segment_rejected",
			snap: &xds.Snapshot{
				Clusters:  baseCluster,
				Endpoints: baseEndpoints,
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
				Clusters:  baseCluster,
				Endpoints: baseEndpoints,
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*"},
						Routes: []xds.Route{{
							Match: xds.RouteMatch{Prefix: "/files/*rest/"},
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
				Clusters:  []xds.Cluster{{Name: "svc_a"}, {Name: "svc_b"}},
				Endpoints: baseEndpoints,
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
			name: "pseudo_header_method_rejected",
			snap: &xds.Snapshot{
				Clusters:  baseCluster,
				Endpoints: baseEndpoints,
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*"},
						Routes: []xds.Route{{
							Match: xds.RouteMatch{
								Prefix:  "/",
								Headers: []xds.HeaderMatcher{{Name: ":method", ExactMatch: strPtr("POST")}},
							},
							Route: &xds.RouteAction{Cluster: "svc_a"},
						}},
					}},
				}},
			},
			wantSub: `pseudo-header matcher ":method" is unsupported`,
		},
		{
			name: "port_qualified_vhost_domain_rejected",
			snap: &xds.Snapshot{
				Clusters:  baseCluster,
				Endpoints: baseEndpoints,
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"admin.example.com:8443"},
						Routes: []xds.Route{{
							Match: xds.RouteMatch{Prefix: "/"},
							Route: &xds.RouteAction{Cluster: "svc_a"},
						}},
					}},
				}},
			},
			wantSub: `port-qualified domain "admin.example.com:8443" is unsupported`,
		},
		{
			name: "port_qualified_wildcard_domain_rejected",
			snap: &xds.Snapshot{
				Clusters:  baseCluster,
				Endpoints: baseEndpoints,
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*:8080"},
						Routes: []xds.Route{{
							Match: xds.RouteMatch{Prefix: "/"},
							Route: &xds.RouteAction{Cluster: "svc_a"},
						}},
					}},
				}},
			},
			wantSub: `port-qualified wildcard domain "*:8080" is unsupported`,
		},
		{
			name: "degraded_health_status_rejected",
			snap: &xds.Snapshot{
				Clusters: baseCluster,
				Endpoints: []xds.ClusterLoadAssignment{{
					ClusterName: "svc_a",
					Endpoints: []xds.LocalityLbEndpoints{{
						LbEndpoints: []xds.LbEndpoint{{Address: "10.0.0.1", Port: 8080, HealthStatus: "DEGRADED"}},
					}},
				}},
			},
			wantSub: "DEGRADED health_status is unsupported",
		},
		{
			name: "unknown_health_status_rejected",
			snap: &xds.Snapshot{
				Clusters: baseCluster,
				Endpoints: []xds.ClusterLoadAssignment{{
					ClusterName: "svc_a",
					Endpoints: []xds.LocalityLbEndpoints{{
						LbEndpoints: []xds.LbEndpoint{{Address: "10.0.0.1", Port: 8080, HealthStatus: "BOGUS_STATUS"}},
					}},
				}},
			},
			wantSub: `unsupported health_status "BOGUS_STATUS"`,
		},
		{
			name: "more_than_8_static_ipv4_endpoints_rejected",
			snap: &xds.Snapshot{
				Clusters: baseCluster,
				Endpoints: []xds.ClusterLoadAssignment{{
					ClusterName: "svc_a",
					Endpoints: []xds.LocalityLbEndpoints{{
						LbEndpoints: []xds.LbEndpoint{
							{Address: "10.0.0.1", Port: 8080},
							{Address: "10.0.0.2", Port: 8080},
							{Address: "10.0.0.3", Port: 8080},
							{Address: "10.0.0.4", Port: 8080},
							{Address: "10.0.0.5", Port: 8080},
							{Address: "10.0.0.6", Port: 8080},
							{Address: "10.0.0.7", Port: 8080},
							{Address: "10.0.0.8", Port: 8080},
							{Address: "10.0.0.9", Port: 8080},
						},
					}},
				}},
			},
			wantSub: "exceeding Rut static upstream limit of 8",
		},
		{
			name: "subsecond_connect_timeout_ms_rejected",
			snap: &xds.Snapshot{
				Clusters:  []xds.Cluster{{Name: "svc_a", ConnectTimeoutMs: 500}},
				Endpoints: baseEndpoints,
			},
			wantSub: "connect_timeout_ms 500 is unsupported",
		},
		{
			name: "port_sensitive_vhost_with_wildcard_rejected",
			snap: &xds.Snapshot{
				Clusters:  baseCluster,
				Endpoints: baseEndpoints,
				RouteConfigs: []xds.RouteConfiguration{{
					Name:                     "rc",
					IgnorePortInHostMatching: false,
					VirtualHosts: []xds.VirtualHost{
						{Name: "admin", Domains: []string{"admin.example.com"}, Routes: []xds.Route{{Match: xds.RouteMatch{Prefix: "/"}, Route: &xds.RouteAction{Cluster: "svc_a"}}}},
						{Name: "wild", Domains: []string{"*"}, Routes: []xds.Route{{Match: xds.RouteMatch{Prefix: "/"}, DirectResponse: &xds.DirectResponseAction{Status: 200}}}},
					},
				}},
			},
			wantSub: "requires ignore_port_in_host_matching=true",
		},
		{
			name: "mixed_ipv4_ipv6_cluster_rejected",
			snap: &xds.Snapshot{
				Clusters: baseCluster,
				Endpoints: []xds.ClusterLoadAssignment{{
					ClusterName: "svc_a",
					Endpoints: []xds.LocalityLbEndpoints{{
						LbEndpoints: []xds.LbEndpoint{
							{Address: "10.0.0.1", Port: 8080, HealthStatus: "HEALTHY"},
							{Address: "2001:db8::1", Port: 8080, HealthStatus: "HEALTHY"},
						},
					}},
				}},
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*"},
						Routes:  []xds.Route{{Match: xds.RouteMatch{Prefix: "/"}, Route: &xds.RouteAction{Cluster: "svc_a"}}},
					}},
				}},
			},
			wantSub: "contains 1 active IPv6 endpoints",
		},
		{
			name: "unparseable_active_endpoint_rejected",
			snap: &xds.Snapshot{
				Clusters: baseCluster,
				Endpoints: []xds.ClusterLoadAssignment{{
					ClusterName: "svc_a",
					Endpoints: []xds.LocalityLbEndpoints{{
						LbEndpoints: []xds.LbEndpoint{
							{Address: "10.0.0.1", Port: 9000, HealthStatus: "HEALTHY"},
							{Address: "backend.internal", Port: 9000, HealthStatus: "HEALTHY"},
						},
					}},
				}},
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*"},
						Routes:  []xds.Route{{Match: xds.RouteMatch{Prefix: "/"}, Route: &xds.RouteAction{Cluster: "svc_a"}}},
					}},
				}},
			},
			wantSub: `endpoint "backend.internal": endpoint snapshot: invalid endpoint record`,
		},
		{
			name: "zero_port_active_endpoint_rejected",
			snap: &xds.Snapshot{
				Clusters: baseCluster,
				Endpoints: []xds.ClusterLoadAssignment{{
					ClusterName: "svc_a",
					Endpoints: []xds.LocalityLbEndpoints{{
						LbEndpoints: []xds.LbEndpoint{
							{Address: "10.0.0.1", Port: 9000, HealthStatus: "HEALTHY"},
							{Address: "10.0.0.2", Port: 0, HealthStatus: "HEALTHY"},
						},
					}},
				}},
				RouteConfigs: []xds.RouteConfiguration{{
					Name: "rc",
					VirtualHosts: []xds.VirtualHost{{
						Name:    "vh",
						Domains: []string{"*"},
						Routes:  []xds.Route{{Match: xds.RouteMatch{Prefix: "/"}, Route: &xds.RouteAction{Cluster: "svc_a"}}},
					}},
				}},
			},
			wantSub: "port must be > 0",
		},
		{
			name: "newline_in_cluster_name_rejected",
			snap: &xds.Snapshot{
				Clusters: []xds.Cluster{{Name: "svc\nlisten :9999"}},
			},
			wantSub: "contains disallowed control character 0x0a",
		},
		{
			name: "unknown_cluster_ref_rejected",
			snap: &xds.Snapshot{
				Clusters:  baseCluster,
				Endpoints: baseEndpoints,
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
