package bridge

import (
	"fmt"
	"testing"

	"github.com/hurricane1026/Rut/helpers/xds-bridge/pkg/xds"
)

func hasFinding(items []CompatibilityFinding, category, feature string) bool {
	for _, f := range items {
		if f.Category == category && f.Feature == feature {
			return true
		}
	}
	return false
}

func TestAnalyzeSnapshotClassifiesSupportedAdaptedUnsupported(t *testing.T) {
	snap := &xds.Snapshot{
		VersionInfo: "v99",
		Listeners: []xds.Listener{
			{
				Name:            "http_main",
				Port:            8080,
				Protocol:        "HTTP",
				RouteConfigName: "missing_rc",
				HttpFilters: []xds.HttpFilter{
					{Name: "envoy.filters.http.jwt_authn"},
					{Name: "envoy.filters.http.ext_authz"},
					{Name: "envoy.filters.http.cors"},
					{Name: "envoy.filters.http.health_check"},
					{Name: "envoy.filters.http.lua"},
					{Name: "envoy.filters.http.router"},
				},
			},
			{
				Name: "https_tls",
				Port: 8443,
				TLS:  true,
			},
		},
		HttpFilters: []xds.HttpFilter{
			{Name: "envoy.filters.http.wasm"},
			{Name: "envoy.filters.http.local_ratelimit"},
		},
		Clusters: []xds.Cluster{
			{
				Name:             "api",
				Type:             "EDS",
				LbPolicy:         "ROUND_ROBIN",
				OutlierDetection: &xds.OutlierDetection{Consecutive5xx: 5},
				HealthChecks:     []xds.HealthCheck{{Path: "/healthz"}},
			},
			{
				Name:             "sticky",
				Type:             "STRICT_DNS",
				LbPolicy:         "RING_HASH",
				ConnectTimeoutMs: 500,
			},
		},
		Endpoints: []xds.ClusterLoadAssignment{
			{
				ClusterName: "api",
				Endpoints: []xds.LocalityLbEndpoints{
					{Zone: "az-b", Priority: 1, LbEndpoints: []xds.LbEndpoint{{Address: "10.0.0.2", Port: 8080}}},
					{Zone: "az-a", Priority: 0, LbEndpoints: []xds.LbEndpoint{
						{Address: "10.0.0.3", Port: 8080, HealthStatus: "BOGUS"},
						{Address: "10.0.0.4", Port: 8080, HealthStatus: "DEGRADED"},
					}},
				},
			},
		},
		RouteConfigs: []xds.RouteConfiguration{
			{
				Name: "main",
				VirtualHosts: []xds.VirtualHost{
					{
						Name:    "app",
						Domains: []string{"app.example.com", "admin.example.com:8443"},
						Routes: []xds.Route{
							{
								Name:  "ok_route",
								Match: xds.RouteMatch{Prefix: "/api/"},
								Route: &xds.RouteAction{Cluster: "api", PrefixRewrite: "/v1", TimeoutMs: 1500},
							},
							{
								Name: "pseudo_header_route",
								Match: xds.RouteMatch{
									Prefix:  "/",
									Headers: []xds.HeaderMatcher{{Name: ":method", ExactMatch: strPtr("POST")}},
								},
								Route: &xds.RouteAction{Cluster: "api"},
							},
							{
								Name:  "repeated_slashes_path",
								Match: xds.RouteMatch{Path: "/api//secret"},
								Route: &xds.RouteAction{Cluster: "api"},
							},
							{
								Name:  "non_slash_prefix",
								Match: xds.RouteMatch{Prefix: "/v1"},
								Route: &xds.RouteAction{Cluster: "api"},
							},
							{
								Name:  "missing_single_weighted",
								Match: xds.RouteMatch{Path: "/missing-weighted"},
								Route: &xds.RouteAction{
									WeightedClusters: &xds.WeightedCluster{
										Clusters: []xds.ClusterWeight{
											{Name: "ghost_cluster", Weight: 100},
										},
									},
								},
							},
							{
								Name:  "regex_route",
								Match: xds.RouteMatch{SafeRegex: "^/legacy/[0-9]+$"},
								Route: &xds.RouteAction{Cluster: "api"},
							},
							{
								Name:  "weighted_split",
								Match: xds.RouteMatch{Prefix: "/canary/"},
								Route: &xds.RouteAction{
									WeightedClusters: &xds.WeightedCluster{
										Clusters: []xds.ClusterWeight{
											{Name: "api", Weight: 90},
											{Name: "sticky", Weight: 10},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	report := AnalyzeSnapshot(snap)
	if report.ReadyForDirectMigration {
		t.Fatalf("expected ReadyForDirectMigration=false when unsupported features exist")
	}
	if report.Summary.SupportedCount != len(report.Supported) ||
		report.Summary.AdaptedCount != len(report.Adapted) ||
		report.Summary.UnsupportedCount != len(report.Unsupported) {
		t.Fatalf("summary counts do not match slice lengths: %+v", report.Summary)
	}

	// Supported checks.
	if !hasFinding(report.Supported, "listener", "http_listener:8080") {
		t.Errorf("expected supported http_listener:8080")
	}
	if !hasFinding(report.Supported, "http_filter", "envoy.filters.http.router") {
		t.Errorf("expected supported envoy.filters.http.router")
	}
	if !hasFinding(report.Supported, "route", "action.prefix_rewrite") {
		t.Errorf("expected supported action.prefix_rewrite")
	}

	// Adapted checks.
	if !hasFinding(report.Adapted, "http_filter", "envoy.filters.http.jwt_authn") {
		t.Errorf("expected adapted envoy.filters.http.jwt_authn")
	}
	if !hasFinding(report.Adapted, "http_filter", "envoy.filters.http.ext_authz") {
		t.Errorf("expected adapted envoy.filters.http.ext_authz")
	}
	if !hasFinding(report.Adapted, "http_filter", "envoy.filters.http.local_ratelimit") {
		t.Errorf("expected adapted envoy.filters.http.local_ratelimit")
	}
	if !hasFinding(report.Adapted, "cluster", "outlier_detection") {
		t.Errorf("expected adapted outlier_detection")
	}
	if !hasFinding(report.Adapted, "cluster", "health_checks") {
		t.Errorf("expected adapted health_checks")
	}
	if !hasFinding(report.Adapted, "cluster", "lb_policy:RING_HASH") {
		t.Errorf("expected adapted lb_policy:RING_HASH")
	}

	// Unsupported checks.
	for _, want := range [][2]string{
		{"listener", "tls_listener"},
		{"listener", "route_config_name:missing_rc"},
		{"virtual_host", "domain:admin.example.com:8443"},
		{"http_filter", "envoy.filters.http.cors"},
		{"http_filter", "envoy.filters.http.health_check"},
		{"http_filter", "envoy.filters.http.lua"},
		{"http_filter", "envoy.filters.http.wasm"},
		{"route", "match.path"},
		{"route", "match.safe_regex"},
		{"route", "match.prefix.raw_non_slash"},
		{"route", "header.pseudo::method"},
		{"route", "action.weighted_clusters"},
		{"route", "action.weighted_clusters.cluster:ghost_cluster"},
		{"cluster", "connect_timeout_ms:500"},
		{"endpoint", "priority:1"},
		{"endpoint", "health_status:BOGUS"},
		{"endpoint", "health_status:DEGRADED"},
	} {
		if !hasFinding(report.Unsupported, want[0], want[1]) {
			t.Errorf("expected unsupported %s/%s", want[0], want[1])
		}
	}
}

func TestAnalyzeSnapshotReadyForDirectMigration(t *testing.T) {
	snap := &xds.Snapshot{
		VersionInfo: "v1",
		Listeners: []xds.Listener{
			{
				Name:     "http",
				Port:     8080,
				Protocol: "HTTP",
				HttpFilters: []xds.HttpFilter{
					{Name: "envoy.filters.http.jwt_authn"},
					{Name: "envoy.filters.http.router"},
				},
			},
		},
		Clusters: []xds.Cluster{
			{Name: "backend", Type: "EDS", LbPolicy: "ROUND_ROBIN"},
		},
		Endpoints: []xds.ClusterLoadAssignment{
			{
				ClusterName: "backend",
				Endpoints: []xds.LocalityLbEndpoints{
					{LbEndpoints: []xds.LbEndpoint{{Address: "10.0.0.10", Port: 8080, HealthStatus: "HEALTHY"}}},
				},
			},
		},
		RouteConfigs: []xds.RouteConfiguration{
			{
				Name: "main",
				VirtualHosts: []xds.VirtualHost{
					{
						Name:    "default",
						Domains: []string{"*"},
						Routes: []xds.Route{
							{
								Match: xds.RouteMatch{Prefix: "/"},
								Route: &xds.RouteAction{Cluster: "backend"},
							},
						},
					},
				},
			},
		},
	}

	report := AnalyzeSnapshot(snap)
	if !report.ReadyForDirectMigration {
		t.Fatalf("expected ReadyForDirectMigration=true, got unsupported=%+v", report.Unsupported)
	}
	if report.Summary.UnsupportedCount != 0 || report.Summary.AdaptedCount != 1 {
		t.Fatalf("unexpected summary: %+v", report.Summary)
	}
}

func TestAnalyzeSnapshotFlagsReferencedClusterWithNoReadyIPv4Endpoints(t *testing.T) {
	snap := &xds.Snapshot{
		VersionInfo: "v1",
		Listeners:   []xds.Listener{{Name: "http", Port: 8080, Protocol: "HTTP"}},
		Clusters: []xds.Cluster{
			{Name: "ipv6_only", Type: "EDS"},
			{Name: "dual_stack", Type: "EDS"},
		},
		Endpoints: []xds.ClusterLoadAssignment{
			{
				ClusterName: "ipv6_only",
				Endpoints: []xds.LocalityLbEndpoints{{
					LbEndpoints: []xds.LbEndpoint{{Address: "2001:db8::1", Port: 8080, HealthStatus: "HEALTHY"}},
				}},
			},
			{
				ClusterName: "dual_stack",
				Endpoints: []xds.LocalityLbEndpoints{{
					LbEndpoints: []xds.LbEndpoint{
						{Address: "10.0.0.1", Port: 8080, HealthStatus: "HEALTHY"},
						{Address: "2001:db8::2", Port: 8080, HealthStatus: "HEALTHY"},
					},
				}},
			},
		},
		RouteConfigs: []xds.RouteConfiguration{{
			Name: "main",
			VirtualHosts: []xds.VirtualHost{
				{
					Name:    "admin",
					Domains: []string{"admin.example.com"},
					Routes: []xds.Route{{
						Match: xds.RouteMatch{Prefix: "/"},
						Route: &xds.RouteAction{Cluster: "dual_stack"},
					}},
				},
				{
					Name:    "default",
					Domains: []string{"*"},
					Routes: []xds.Route{{
						Match: xds.RouteMatch{Prefix: "/"},
						Route: &xds.RouteAction{Cluster: "ipv6_only"},
					}},
				},
			},
		}},
	}

	report := AnalyzeSnapshot(snap)
	if report.ReadyForDirectMigration {
		t.Fatalf("expected ReadyForDirectMigration=false")
	}
	if !hasFinding(report.Unsupported, "cluster", "no_ready_ipv4_endpoints") {
		t.Fatalf("expected unsupported cluster/no_ready_ipv4_endpoints, got %+v", report.Unsupported)
	}
	if !hasFinding(report.Unsupported, "cluster", "ipv6_endpoint_in_static_rut") {
		t.Fatalf("expected unsupported cluster/ipv6_endpoint_in_static_rut, got %+v", report.Unsupported)
	}
	if !hasFinding(report.Unsupported, "route_config", "port_sensitive_vhost_with_wildcard") {
		t.Fatalf("expected unsupported route_config/port_sensitive_vhost_with_wildcard, got %+v", report.Unsupported)
	}
}

func TestAnalyzeSnapshotRejectsExceedingMaxRoutesCapacity(t *testing.T) {
	routes := make([]xds.Route, 0, MaxRoutes+1)
	for i := 0; i < MaxRoutes+1; i++ {
		routes = append(routes, xds.Route{
			Name:           fmt.Sprintf("r_%03d", i),
			Match:          xds.RouteMatch{Path: fmt.Sprintf("/p/%03d", i)},
			DirectResponse: &xds.DirectResponseAction{Status: 200},
		})
	}
	snap := &xds.Snapshot{
		VersionInfo: "v1",
		Listeners:   []xds.Listener{{Name: "http", Port: 8080, Protocol: "HTTP"}},
		RouteConfigs: []xds.RouteConfiguration{{
			Name: "main",
			VirtualHosts: []xds.VirtualHost{{
				Name:    "default",
				Domains: []string{"*"},
				Routes:  routes,
			}},
		}},
	}

	report := AnalyzeSnapshot(snap)
	if report.ReadyForDirectMigration {
		t.Fatalf("expected ReadyForDirectMigration=false when emitted routes exceed MaxRoutes (%d)", MaxRoutes)
	}
	if !hasFinding(report.Unsupported, "translation", "translation_capacity_or_constraint") {
		t.Fatalf("expected unsupported translation/translation_capacity_or_constraint, got %+v", report.Unsupported)
	}
}

func TestAnalyzeSnapshotRejectsUnparseableActiveEndpoint(t *testing.T) {
	snap := &xds.Snapshot{
		VersionInfo: "v1",
		Listeners:   []xds.Listener{{Name: "http", Port: 8080, Protocol: "HTTP"}},
		Clusters:    []xds.Cluster{{Name: "svc", Type: "EDS"}},
		Endpoints: []xds.ClusterLoadAssignment{{
			ClusterName: "svc",
			Endpoints: []xds.LocalityLbEndpoints{{
				LbEndpoints: []xds.LbEndpoint{
					{Address: "10.0.0.1", Port: 9000, HealthStatus: "HEALTHY"},
					{Address: "backend.internal", Port: 9000, HealthStatus: "HEALTHY"},
				},
			}},
		}},
		RouteConfigs: []xds.RouteConfiguration{{
			Name: "main",
			VirtualHosts: []xds.VirtualHost{{
				Name:    "default",
				Domains: []string{"*"},
				Routes: []xds.Route{{
					Match: xds.RouteMatch{Prefix: "/"},
					Route: &xds.RouteAction{Cluster: "svc"},
				}},
			}},
		}},
	}

	report := AnalyzeSnapshot(snap)
	if report.ReadyForDirectMigration {
		t.Fatalf("expected ReadyForDirectMigration=false for unparseable active endpoint")
	}
	if !hasFinding(report.Unsupported, "endpoint", "invalid_endpoint_address:backend.internal") {
		t.Fatalf("expected unsupported endpoint/invalid_endpoint_address:backend.internal, got %+v", report.Unsupported)
	}
}
