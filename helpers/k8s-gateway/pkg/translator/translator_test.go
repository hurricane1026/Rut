package translator

import (
	"regexp"
	"strings"
	"testing"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/model"
)

func boolPtr(v bool) *bool    { return &v }
func int32Ptr(v int32) *int32 { return &v }

func makeEndpointSlice(ns, svc string, port uint16, addrs ...string) model.EndpointSlice {
	return model.EndpointSlice{
		APIVersion:  "discovery.k8s.io/v1",
		Kind:        "EndpointSlice",
		Metadata:    model.ObjectMeta{Name: svc + "-slice", Namespace: ns, Labels: map[string]string{ServiceNameLabel: svc}},
		AddressType: "IPv4",
		Ports:       []model.EndpointPort{{Port: port}},
		Endpoints: []model.Endpoint{
			{Addresses: addrs, Conditions: model.EndpointConditions{Ready: boolPtr(true)}},
		},
	}
}

func TestDecodeClusterSnapshotRejectsUnknownFields(t *testing.T) {
	_, err := model.DecodeClusterSnapshot(strings.NewReader(`{"unknownField": 123}`))
	if err == nil {
		t.Fatal("expected error for unknown JSON field, got nil")
	}

	_, err = model.DecodeClusterSnapshot(strings.NewReader(`{}{}`))
	if err == nil {
		t.Fatal("expected error for trailing JSON token, got nil")
	}
}

func TestHTTPRouteOrderingAndReferenceGrant(t *testing.T) {
	snap := &model.ClusterSnapshot{
		Gateways: []model.Gateway{
			{
				Metadata: model.ObjectMeta{Name: "edge", Namespace: "prod"},
				Spec: model.GatewaySpec{
					GatewayClassName: "rut",
					Listeners: []model.Listener{
						{Name: "http", Port: 8080, Protocol: "HTTP"},
					},
				},
			},
		},
		ReferenceGrants: []model.ReferenceGrant{
			{
				Metadata: model.ObjectMeta{Name: "allow-prod-to-shared", Namespace: "shared"},
				Spec: model.ReferenceGrantSpec{
					From: []model.ReferenceGrantFrom{
						{Group: GatewayAPIGroup, Kind: "HTTPRoute", Namespace: "prod"},
					},
					To: []model.ReferenceGrantTo{
						{Group: "", Kind: "Service", Name: "auth-svc"},
					},
				},
			},
		},
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("prod", "api-v1", 8080, "10.0.1.10", "10.0.1.11"),
			makeEndpointSlice("prod", "api-root", 8080, "10.0.1.20"),
			makeEndpointSlice("shared", "auth-svc", 9000, "10.0.2.10"),
			makeEndpointSlice("secret", "private-svc", 9000, "10.0.3.10"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "main-route", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					ParentRefs: []model.ParentReference{{Name: "edge"}},
					Hostnames:  []string{"api.example.com"},
					Rules: []model.HTTPRouteRule{
						{
							Matches: []model.HTTPRouteMatch{
								{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/api"}},
							},
							BackendRefs: []model.HTTPBackendRef{
								{Name: "api-root", Port: 8080, Weight: int32Ptr(1)},
							},
						},
						{
							Matches: []model.HTTPRouteMatch{
								{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/api/v1"}},
							},
							Filters: []model.HTTPRouteFilter{
								{
									Type: "RequestHeaderModifier",
									RequestHeaderModifier: &model.HTTPHeaderFilter{
										Set:    []model.HTTPHeader{{Name: "X-Gateway", Value: "rut"}},
										Remove: []string{"X-Internal"},
									},
								},
								{
									Type: "URLRewrite",
									URLRewrite: &model.HTTPURLRewrite{
										Path: &model.HTTPPathModifier{
											Type:               "ReplacePrefixMatch",
											ReplacePrefixMatch: "/v1",
										},
									},
								},
							},
							BackendRefs: []model.HTTPBackendRef{
								{Name: "api-v1", Port: 8080},
							},
						},
						{
							Matches: []model.HTTPRouteMatch{
								{
									Path:    &model.HTTPPathMatch{Type: "Exact", Value: "/api/auth"},
									Method:  "POST",
									Headers: []model.HTTPHeaderMatch{{Type: "Exact", Name: "X-Tenant", Value: "acme"}},
								},
							},
							BackendRefs: []model.HTTPBackendRef{
								{Namespace: "shared", Name: "auth-svc", Port: 9000},
							},
						},
					},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "unpermitted-cross-ns", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					ParentRefs: []model.ParentReference{{Name: "edge"}},
					Rules: []model.HTTPRouteRule{
						{
							Matches: []model.HTTPRouteMatch{
								{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/secret"}},
							},
							BackendRefs: []model.HTTPBackendRef{
								{Namespace: "secret", Name: "private-svc", Port: 9000},
							},
						},
					},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "missing-backend", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					ParentRefs: []model.ParentReference{{Name: "edge"}},
					Rules: []model.HTTPRouteRule{
						{
							Matches: []model.HTTPRouteMatch{
								{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/missing"}},
							},
							BackendRefs: []model.HTTPBackendRef{
								{Name: "does-not-exist", Port: 80},
							},
						},
					},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}

	// Verify Gateway status attached routes count (3 HTTPRoutes attached).
	if len(res.GatewayStatuses) != 1 || res.GatewayStatuses[0].Listeners[0].AttachedRoutes != 3 {
		t.Fatalf("unexpected gateway statuses: %+v", res.GatewayStatuses)
	}

	// Verify HTTPRoute statuses.
	statusByName := make(map[string]HTTPRouteStatus)
	for _, st := range res.HTTPRouteStatuses {
		statusByName[st.Name] = st
	}
	if !statusByName["main-route"].Accepted || !statusByName["main-route"].ResolvedRefs {
		t.Fatalf("expected main-route Accepted & ResolvedRefs=true, got %+v", statusByName["main-route"])
	}
	if statusByName["unpermitted-cross-ns"].ResolvedRefs || statusByName["unpermitted-cross-ns"].Reason != ReasonRefNotPermitted {
		t.Fatalf("expected unpermitted-cross-ns RefNotPermitted, got %+v", statusByName["unpermitted-cross-ns"])
	}
	if statusByName["missing-backend"].ResolvedRefs || statusByName["missing-backend"].Reason != ReasonBackendNotFound {
		t.Fatalf("expected missing-backend BackendNotFound, got %+v", statusByName["missing-backend"])
	}

	// Verify route ordering: Exact (/api/auth) first, then longer prefixes (/missing, /secret, /api/v1) before /api.
	if len(res.Routes) != 5 {
		t.Fatalf("expected 5 resolved routes, got %d", len(res.Routes))
	}
	if res.Routes[0].PathType != "Exact" || res.Routes[0].PathValue != "/api/auth" {
		t.Fatalf("expected Exact /api/auth first, got %s %s", res.Routes[0].PathType, res.Routes[0].PathValue)
	}
	if res.Routes[len(res.Routes)-1].PathValue != "/api" {
		t.Fatalf("expected shortest prefix /api last, got %s", res.Routes[len(res.Routes)-1].PathValue)
	}

	// Verify cross-namespace without ReferenceGrant was NOT assigned an upstream_id.
	secretKey := model.BackendKey{Namespace: "secret", Service: "private-svc", Port: 9000}
	if _, ok := res.UpstreamIDs[secretKey]; ok {
		t.Fatalf("unpermitted backend %s must not receive an upstream_id", secretKey)
	}
	// Verify cross-namespace WITH ReferenceGrant WAS assigned an upstream_id.
	sharedKey := model.BackendKey{Namespace: "shared", Service: "auth-svc", Port: 9000}
	if id := res.UpstreamIDs[sharedKey]; id == 0 {
		t.Fatalf("permitted cross-namespace backend %s must receive an upstream_id", sharedKey)
	}

	// Verify generated .rut source uses @host("...") and explicit header presence checks.
	for _, want := range []string{
		"listen :8080",
		`@host("api.example.com") route POST "/api/auth"`,
		`req.pathOnly == "/api/auth"`,
		`req.header("X-Tenant") != nil && req.header("X-Tenant").or("") == "acme"`,
		`req.set("X-Gateway", "rut")`,
		`req.remove("X-Internal")`,
		`target_transform: { strip_prefix: "/api/v1", replace_prefix: "/v1", mode: .rawPrefix }`,
		`load_balance: .roundRobin`,
		`// backend error: RefNotPermitted`,
		`// backend error: BackendNotFound`,
		`return 500`,
		`route "/" { return 404 }`,
	} {
		if !strings.Contains(res.RutSource, want) {
			t.Errorf("generated .rut missing %q:\n%s", want, res.RutSource)
		}
	}
}

func TestRejectedHTTPRouteExcludedFromConfig(t *testing.T) {
	snap := &model.ClusterSnapshot{
		Gateways: []model.Gateway{
			{
				Metadata: model.ObjectMeta{Name: "edge", Namespace: "prod"},
				Spec: model.GatewaySpec{
					Listeners: []model.Listener{{Name: "http", Port: 8080, Protocol: "HTTP"}},
				},
			},
		},
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("prod", "orphan-svc", 8080, "10.0.9.1"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "orphan-route", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					ParentRefs: []model.ParentReference{{Name: "nonexistent-gw"}},
					Rules: []model.HTTPRouteRule{
						{
							Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/orphan"}}},
							BackendRefs: []model.HTTPBackendRef{{Name: "orphan-svc", Port: 8080}},
						},
					},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if len(res.HTTPRouteStatuses) != 1 || res.HTTPRouteStatuses[0].Accepted || res.HTTPRouteStatuses[0].Reason != ReasonNoMatchingParent {
		t.Fatalf("expected NoMatchingParent status, got %+v", res.HTTPRouteStatuses)
	}
	if len(res.Routes) != 0 || len(res.UpstreamIDs) != 0 {
		t.Fatalf("rejected route must not emit routes or upstream IDs: routes=%d upstreams=%d", len(res.Routes), len(res.UpstreamIDs))
	}
	if strings.Contains(res.RutSource, "/orphan") || strings.Contains(res.RutSource, "10.0.9.1") {
		t.Fatalf("rejected route leaked into .rut:\n%s", res.RutSource)
	}
}

func TestListenerAllowedRoutesNamespaces(t *testing.T) {
	snap := &model.ClusterSnapshot{
		Gateways: []model.Gateway{
			{
				Metadata: model.ObjectMeta{Name: "gw-same", Namespace: "infra"},
				Spec: model.GatewaySpec{
					Listeners: []model.Listener{{Name: "http", Port: 8080, Protocol: "HTTP"}}, // default = Same
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "gw-all", Namespace: "infra"},
				Spec: model.GatewaySpec{
					Listeners: []model.Listener{{
						Name: "http", Port: 8080, Protocol: "HTTP",
						AllowedRoutes: &model.AllowedRoutes{Namespaces: &model.RouteNamespaces{From: "All"}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "gw-selector", Namespace: "infra"},
				Spec: model.GatewaySpec{
					Listeners: []model.Listener{{
						Name: "http", Port: 8080, Protocol: "HTTP",
						AllowedRoutes: &model.AllowedRoutes{Namespaces: &model.RouteNamespaces{From: "Selector"}},
					}},
				},
			},
		},
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("app", "svc-a", 80, "10.1.1.1"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "blocked-by-same", Namespace: "app"},
				Spec: model.HTTPRouteSpec{
					ParentRefs: []model.ParentReference{{Namespace: "infra", Name: "gw-same"}},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/same"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc-a", Port: 80}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "allowed-by-all", Namespace: "app"},
				Spec: model.HTTPRouteSpec{
					ParentRefs: []model.ParentReference{{Namespace: "infra", Name: "gw-all"}},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/all"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc-a", Port: 80}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "blocked-by-selector", Namespace: "app"},
				Spec: model.HTTPRouteSpec{
					ParentRefs: []model.ParentReference{{Namespace: "infra", Name: "gw-selector"}},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/sel"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc-a", Port: 80}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	byName := make(map[string]HTTPRouteStatus)
	for _, st := range res.HTTPRouteStatuses {
		byName[st.Name] = st
	}
	if byName["blocked-by-same"].Accepted || byName["blocked-by-same"].Reason != ReasonNotAllowedByListeners {
		t.Fatalf("expected blocked-by-same NotAllowedByListeners, got %+v", byName["blocked-by-same"])
	}
	if !byName["allowed-by-all"].Accepted {
		t.Fatalf("expected allowed-by-all Accepted=true, got %+v", byName["allowed-by-all"])
	}
	if byName["blocked-by-selector"].Accepted || byName["blocked-by-selector"].Reason != ReasonNotAllowedByListeners {
		t.Fatalf("expected blocked-by-selector NotAllowedByListeners, got %+v", byName["blocked-by-selector"])
	}
	if strings.Contains(res.RutSource, "/same") || strings.Contains(res.RutSource, "/sel") {
		t.Fatalf("disallowed routes leaked into .rut:\n%s", res.RutSource)
	}
	if !strings.Contains(res.RutSource, `route "/all"`) {
		t.Fatalf("allowed route missing from .rut:\n%s", res.RutSource)
	}
}

func TestHTTPSAndTLSListenersExplicitlyRejected(t *testing.T) {
	snap := &model.ClusterSnapshot{
		Gateways: []model.Gateway{
			{
				Metadata: model.ObjectMeta{Name: "tls-only", Namespace: "prod"},
				Spec: model.GatewaySpec{
					Listeners: []model.Listener{
						{Name: "https", Port: 443, Protocol: "HTTPS"},
						{Name: "tls", Port: 8443, Protocol: "TLS"},
					},
				},
			},
		},
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("prod", "svc", 8080, "10.0.0.1"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "tls-route", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					ParentRefs: []model.ParentReference{{Name: "tls-only"}},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if len(res.GatewayStatuses) != 1 || res.GatewayStatuses[0].Accepted || res.GatewayStatuses[0].Reason != ReasonUnsupportedProtocol {
		t.Fatalf("expected Gateway Accepted=false UnsupportedProtocol, got %+v", res.GatewayStatuses)
	}
	for _, ls := range res.GatewayStatuses[0].Listeners {
		if ls.Accepted || ls.Reason != ReasonUnsupportedProtocol {
			t.Fatalf("expected listener %s UnsupportedProtocol, got %+v", ls.Name, ls)
		}
	}
	if res.ListenPort != 0 || strings.Contains(res.RutSource, "listen :") {
		t.Fatalf("must not emit cleartext listen for HTTPS/TLS-only Gateway:\n%s", res.RutSource)
	}
	if len(res.HTTPRouteStatuses) != 1 || res.HTTPRouteStatuses[0].Accepted {
		t.Fatalf("route targeting rejected TLS listener must not be accepted: %+v", res.HTTPRouteStatuses)
	}
}

func TestExactPathPreservesLessSpecificPrefixFallback(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "exact-svc", 8080, "10.2.0.1"),
			makeEndpointSlice("default", "root-svc", 8080, "10.2.0.2"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "fallback-test", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{
						{
							Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/api"}}},
							BackendRefs: []model.HTTPBackendRef{{Name: "exact-svc", Port: 8080}},
						},
						{
							Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
							BackendRefs: []model.HTTPBackendRef{{Name: "root-svc", Port: 8080}},
						},
					},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}

	// Inside route "/api", exact-svc is svc_1 and root-svc is svc_2.
	// When req.path == "/api" is false (e.g. /api/users), it must fall through to svc_2, NOT return 404!
	apiBlockIdx := strings.Index(res.RutSource, `route "/api" {`)
	rootBlockIdx := strings.Index(res.RutSource, `route "/" {`)
	if apiBlockIdx < 0 || rootBlockIdx < 0 {
		t.Fatalf("missing expected route blocks:\n%s", res.RutSource)
	}
	apiBlock := res.RutSource[apiBlockIdx:rootBlockIdx]
	if !strings.Contains(apiBlock, `if req.pathOnly == "/api"`) ||
		!strings.Contains(apiBlock, `return forward(svc_1, load_balance: .roundRobin)`) ||
		!strings.Contains(apiBlock, `return forward(svc_2, load_balance: .roundRobin)`) {
		t.Fatalf("route \"/api\" did not preserve less-specific fallback:\n%s", apiBlock)
	}
	if strings.Contains(apiBlock, "return 404") {
		t.Fatalf("route \"/api\" must not return 404 when unconditional \"/\" fallback exists:\n%s", apiBlock)
	}
}

func TestMultiBackendAndZeroWeightFailClosed(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "svc-a", 8080, "10.3.0.1"),
			makeEndpointSlice("default", "svc-b", 8080, "10.3.0.2"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "multi-backend", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/split"}}},
						BackendRefs: []model.HTTPBackendRef{
							{Name: "svc-a", Port: 8080, Weight: int32Ptr(80)},
							{Name: "svc-b", Port: 8080, Weight: int32Ptr(20)},
						},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "one-active-one-zero", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/active"}}},
						BackendRefs: []model.HTTPBackendRef{
							{Name: "svc-a", Port: 8080, Weight: int32Ptr(10)},
							{Name: "svc-b", Port: 8080, Weight: int32Ptr(0)},
						},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "all-zero", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/zero"}}},
						BackendRefs: []model.HTTPBackendRef{
							{Name: "svc-a", Port: 8080, Weight: int32Ptr(0)},
						},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	byName := make(map[string]HTTPRouteStatus)
	for _, st := range res.HTTPRouteStatuses {
		byName[st.Name] = st
	}
	if byName["multi-backend"].ResolvedRefs || byName["multi-backend"].Reason != ReasonUnsupportedValue {
		t.Fatalf("expected multi-backend UnsupportedValue, got %+v", byName["multi-backend"])
	}
	if !byName["one-active-one-zero"].ResolvedRefs {
		t.Fatalf("expected one-active-one-zero ResolvedRefs=true, got %+v", byName["one-active-one-zero"])
	}
	if byName["all-zero"].ResolvedRefs || byName["all-zero"].Reason != ReasonUnsupportedValue {
		t.Fatalf("expected all-zero UnsupportedValue, got %+v", byName["all-zero"])
	}
	if strings.Contains(res.RutSource, "/split") || strings.Contains(res.RutSource, "/zero") {
		t.Fatalf("rejected multi-backend/all-zero rules must be excluded from .rut:\n%s", res.RutSource)
	}
	if !strings.Contains(res.RutSource, `route "/active"`) {
		t.Fatalf("single active backend route missing:\n%s", res.RutSource)
	}
}

func TestRequestRedirectPreservesRequestPathWhenNoPathModifier(t *testing.T) {
	snap := &model.ClusterSnapshot{
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "https-redirect", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/app"}}},
						Filters: []model.HTTPRouteFilter{{
							Type: "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{
								Scheme:     "https",
								StatusCode: 301,
							},
						}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if strings.Contains(res.RutSource, `target_path: "/app"`) {
		t.Fatalf("redirect without Path modifier must not overwrite req.path with static match prefix:\n%s", res.RutSource)
	}
	if !strings.Contains(res.RutSource, `resp.set("Location", "https://" + redirectHost + req.path)`) {
		t.Fatalf("expected Location preserving req.path, got:\n%s", res.RutSource)
	}
}

func TestRejectColonParameterPathSegment(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "files", 8080, "10.0.0.1"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "colon-path", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/files/:name"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "files", Port: 8080}},
					}},
				},
			},
		},
	}

	if _, err := Translate(snap); err == nil {
		t.Fatal("expected error for literal path segment starting with ':', got nil")
	}
}

func TestHeaderMatchEmptyValueChecksPresenceExplicitly(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "svc", 8080, "10.0.0.1"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "empty-hdr", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{
							Path:    &model.HTTPPathMatch{Type: "PathPrefix", Value: "/flag"},
							Headers: []model.HTTPHeaderMatch{{Type: "Exact", Name: "X-Flag", Value: ""}},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	want := `req.header("X-Flag") != nil && req.header("X-Flag").or("") == ""`
	if !strings.Contains(res.RutSource, want) {
		t.Fatalf("expected explicit header presence check %q, got:\n%s", want, res.RutSource)
	}
}

func TestServicePortToEndpointSliceTargetPortMapping(t *testing.T) {
	snap := &model.ClusterSnapshot{
		Services: []model.Service{
			{
				Metadata: model.ObjectMeta{Name: "multi-port-svc", Namespace: "prod"},
				Spec: model.ServiceSpec{
					Ports: []model.ServicePort{
						{Name: "http", Port: 80, TargetPort: model.IntOrString{IntVal: 8080}},
						{Name: "metrics", Port: 9090, TargetPort: model.IntOrString{IntVal: 9100}},
					},
				},
			},
		},
		EndpointSlices: []model.EndpointSlice{
			{
				Metadata: model.ObjectMeta{
					Name:      "multi-port-svc-slice",
					Namespace: "prod",
					Labels:    map[string]string{ServiceNameLabel: "multi-port-svc"},
				},
				AddressType: "IPv4",
				Ports: []model.EndpointPort{
					{Name: "http", Port: 8080},
					{Name: "metrics", Port: 9100},
				},
				Endpoints: []model.Endpoint{
					{Addresses: []string{"10.5.0.1"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}},
				},
			},
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "web", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "multi-port-svc", Port: 80}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if len(res.OrderedBackends) != 1 || len(res.OrderedBackends[0].IPv4Endpoints) != 1 || res.OrderedBackends[0].IPv4Endpoints[0] != "10.5.0.1:8080" {
		t.Fatalf("expected Service port 80 -> EndpointSlice targetPort 8080, got %+v", res.OrderedBackends)
	}
}

func TestIngressV1TranslationAndDeterminism(t *testing.T) {
	snapA := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("web", "frontend", 80, "10.1.0.1"),
			makeEndpointSlice("web", "api", 8080, "10.1.0.2", "10.1.0.3"),
		},
		Ingresses: []model.Ingress{
			{
				APIVersion: "networking.k8s.io/v1",
				Kind:       "Ingress",
				Metadata:   model.ObjectMeta{Name: "app-ingress", Namespace: "web"},
				Spec: model.IngressSpec{
					IngressClassName: "rut",
					Rules: []model.IngressRule{
						{
							Host: "app.example.com",
							HTTP: &model.HTTPIngressRule{
								Paths: []model.HTTPIngressPath{
									{
										Path:     "/",
										PathType: "Prefix",
										Backend: model.IngressBackend{
											Service: &model.IngressServiceBackend{
												Name: "frontend",
												Port: model.ServiceBackendPort{Number: 80},
											},
										},
									},
									{
										Path:     "/api/v2",
										PathType: "Prefix",
										Backend: model.IngressBackend{
											Service: &model.IngressServiceBackend{
												Name: "api",
												Port: model.ServiceBackendPort{Number: 8080},
											},
										},
									},
									{
										Path:     "/healthz",
										PathType: "Exact",
										Backend: model.IngressBackend{
											Service: &model.IngressServiceBackend{
												Name: "api",
												Port: model.ServiceBackendPort{Number: 8080},
											},
										},
									},
								},
							},
						},
						{
							Host: "admin.example.com",
							HTTP: &model.HTTPIngressRule{
								Paths: []model.HTTPIngressPath{
									{
										Path:     "/api/v2",
										PathType: "Prefix",
										Backend: model.IngressBackend{
											Service: &model.IngressServiceBackend{
												Name: "api",
												Port: model.ServiceBackendPort{Number: 8080},
											},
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

	// Build reversed order snapshot to prove deterministic output.
	snapB := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			snapA.EndpointSlices[1],
			snapA.EndpointSlices[0],
		},
		Ingresses: []model.Ingress{
			{
				APIVersion: "networking.k8s.io/v1",
				Kind:       "Ingress",
				Metadata:   model.ObjectMeta{Name: "app-ingress", Namespace: "web"},
				Spec: model.IngressSpec{
					IngressClassName: "rut",
					Rules: []model.IngressRule{
						snapA.Ingresses[0].Spec.Rules[1],
						{
							Host: "app.example.com",
							HTTP: &model.HTTPIngressRule{
								Paths: []model.HTTPIngressPath{
									snapA.Ingresses[0].Spec.Rules[0].HTTP.Paths[2],
									snapA.Ingresses[0].Spec.Rules[0].HTTP.Paths[1],
									snapA.Ingresses[0].Spec.Rules[0].HTTP.Paths[0],
								},
							},
						},
					},
				},
			},
		},
	}

	resA, err := Translate(snapA)
	if err != nil {
		t.Fatalf("Translate(snapA) failed: %v", err)
	}
	resB, err := Translate(snapB)
	if err != nil {
		t.Fatalf("Translate(snapB) failed: %v", err)
	}

	if resA.RutSource != resB.RutSource {
		t.Fatalf("non-deterministic .rut output:\n--- A ---\n%s\n--- B ---\n%s", resA.RutSource, resB.RutSource)
	}

	// Exact /healthz must precede /api/v2 which must precede /.
	if resA.Routes[0].PathType != "Exact" || resA.Routes[0].PathValue != "/healthz" {
		t.Fatalf("expected Exact /healthz first, got %+v", resA.Routes[0])
	}
	if resA.Routes[1].PathValue != "/api/v2" || resA.Routes[2].PathValue != "/api/v2" {
		t.Fatalf("expected /api/v2 routes next, got %s, %s", resA.Routes[1].PathValue, resA.Routes[2].PathValue)
	}
	if resA.Routes[3].PathValue != "/" {
		t.Fatalf("expected / last, got %s", resA.Routes[3].PathValue)
	}

	// Each host uses normalized @host("...") scope.
	if !strings.Contains(resA.RutSource, `@host("app.example.com") route "/api/v2"`) ||
		!strings.Contains(resA.RutSource, `@host("admin.example.com") route "/api/v2"`) {
		t.Fatalf("expected @host scoped routes, got:\n%s", resA.RutSource)
	}
}

func TestListenerHostnameIntersectionAndRejection(t *testing.T) {
	snap := &model.ClusterSnapshot{
		Gateways: []model.Gateway{
			{
				Metadata: model.ObjectMeta{Name: "gw", Namespace: "prod"},
				Spec: model.GatewaySpec{
					Listeners: []model.Listener{
						{Name: "wild", Port: 8080, Protocol: "HTTP", Hostname: "*.example.com"},
					},
				},
			},
		},
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("prod", "svc", 8080, "10.0.0.1"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				// Empty route hostnames -> inherits listener's "*.example.com".
				Metadata: model.ObjectMeta{Name: "inherit-host", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					ParentRefs: []model.ParentReference{{Name: "gw"}},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/inherit"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					}},
				},
			},
			{
				// Disjoint hostname -> rejected with NoMatchingListenerHostname and excluded.
				Metadata: model.ObjectMeta{Name: "disjoint-host", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					ParentRefs: []model.ParentReference{{Name: "gw"}},
					Hostnames:  []string{"other.org"},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/disjoint"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					}},
				},
			},
			{
				// Specific hostname intersecting wildcard -> narrowed to "api.example.com".
				Metadata: model.ObjectMeta{Name: "narrow-host", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					ParentRefs: []model.ParentReference{{Name: "gw"}},
					Hostnames:  []string{"api.example.com", "other.org"},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/narrow"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	byName := make(map[string]HTTPRouteStatus)
	for _, st := range res.HTTPRouteStatuses {
		byName[st.Name] = st
	}
	if !byName["inherit-host"].Accepted || !byName["narrow-host"].Accepted {
		t.Fatalf("expected inherit-host and narrow-host accepted, got %+v", byName)
	}
	if byName["disjoint-host"].Accepted || byName["disjoint-host"].Reason != ReasonNoMatchingListenerHostname {
		t.Fatalf("expected disjoint-host NoMatchingListenerHostname, got %+v", byName["disjoint-host"])
	}
	if !strings.Contains(res.RutSource, `@host("*.example.com") route "/inherit"`) {
		t.Fatalf("expected inherited listener hostname in .rut:\n%s", res.RutSource)
	}
	if !strings.Contains(res.RutSource, `@host("api.example.com") route "/narrow"`) {
		t.Fatalf("expected narrowed hostname in .rut:\n%s", res.RutSource)
	}
	if strings.Contains(res.RutSource, "other.org") || strings.Contains(res.RutSource, "/disjoint") {
		t.Fatalf("disjoint hostname leaked into .rut:\n%s", res.RutSource)
	}
}

func TestRejectAdditionalDistinctHTTPListenerPorts(t *testing.T) {
	snap := &model.ClusterSnapshot{
		Gateways: []model.Gateway{
			{
				Metadata: model.ObjectMeta{Name: "multi-port-gw", Namespace: "prod"},
				Spec: model.GatewaySpec{
					Listeners: []model.Listener{
						{Name: "http-primary", Port: 8080, Protocol: "HTTP"},
						{Name: "http-secondary", Port: 8081, Protocol: "HTTP"},
					},
				},
			},
		},
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("prod", "svc", 8080, "10.0.0.1"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "secondary-route", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					ParentRefs: []model.ParentReference{{Name: "multi-port-gw", SectionName: "http-secondary"}},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/sec"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	gw := res.GatewayStatuses[0]
	if !gw.Listeners[0].Accepted || gw.Listeners[1].Accepted || gw.Listeners[1].Reason != ReasonUnsupportedValue {
		t.Fatalf("expected listener 0 accepted and listener 1 UnsupportedValue, got %+v", gw.Listeners)
	}
	if res.HTTPRouteStatuses[0].Accepted {
		t.Fatalf("route attached to rejected secondary listener port: %+v", res.HTTPRouteStatuses[0])
	}
	if strings.Contains(res.RutSource, "/sec") {
		t.Fatalf("secondary-port route leaked into .rut:\n%s", res.RutSource)
	}
}

func TestURLRewriteRejectsUnsupportedFields(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "svc", 8080, "10.0.0.1"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "rewrite-host", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/h"}}},
						Filters: []model.HTTPRouteFilter{{
							Type:       "URLRewrite",
							URLRewrite: &model.HTTPURLRewrite{Hostname: "backend.internal"},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "rewrite-full-path", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/f"}}},
						Filters: []model.HTTPRouteFilter{{
							Type: "URLRewrite",
							URLRewrite: &model.HTTPURLRewrite{
								Path: &model.HTTPPathModifier{Type: "ReplaceFullPath", ReplaceFullPath: "/new"},
							},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	for _, st := range res.HTTPRouteStatuses {
		if st.ResolvedRefs || st.Reason != ReasonUnsupportedValue {
			t.Fatalf("expected %s UnsupportedValue, got %+v", st.Name, st)
		}
	}
	if len(res.Routes) != 0 {
		t.Fatalf("expected 0 emitted routes for unsupported URLRewrite filters, got %d", len(res.Routes))
	}
}

func TestRequestRedirectReplaceFullPathHonorsHostnameAndPort(t *testing.T) {
	snap := &model.ClusterSnapshot{
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "full-redirect", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/old"}}},
						Filters: []model.HTTPRouteFilter{{
							Type: "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{
								Scheme:     "https",
								Hostname:   "new.example.com",
								Port:       8443,
								StatusCode: 301,
								Path: &model.HTTPPathModifier{
									Type:            "ReplaceFullPath",
									ReplaceFullPath: "/v2/home",
								},
							},
						}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	for _, want := range []string{
		`func appendQuery(_ path: str, _ query: str) -> str {`,
		`resp.set("Location", appendQuery("https://new.example.com:8443/v2/home", req.queryString.or("")))`,
	} {
		if !strings.Contains(res.RutSource, want) {
			t.Fatalf("expected %q in .rut:\n%s", want, res.RutSource)
		}
	}
}

func TestRejectUnsupportedHeaderMatchType(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "svc", 8080, "10.0.0.1"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "regex-hdr", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{
							Path:    &model.HTTPPathMatch{Type: "PathPrefix", Value: "/re"},
							Headers: []model.HTTPHeaderMatch{{Type: "RegularExpression", Name: "X-Env", Value: "prod-.*"}},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					}},
				},
			},
		},
	}

	if _, err := Translate(snap); err == nil {
		t.Fatal("expected error for RegularExpression header match type, got nil")
	}
}

func TestIngressNamedDefaultBackendPortResolutionAndRejection(t *testing.T) {
	// Resolvable named defaultBackend port via Services.
	snapOK := &model.ClusterSnapshot{
		Services: []model.Service{
			{
				Metadata: model.ObjectMeta{Name: "fallback-svc", Namespace: "web"},
				Spec: model.ServiceSpec{
					Ports: []model.ServicePort{{Name: "http", Port: 80, TargetPort: model.IntOrString{IntVal: 8080}}},
				},
			},
		},
		EndpointSlices: []model.EndpointSlice{
			{
				Metadata: model.ObjectMeta{
					Name:      "fallback-svc-slice",
					Namespace: "web",
					Labels:    map[string]string{ServiceNameLabel: "fallback-svc"},
				},
				AddressType: "IPv4",
				Ports:       []model.EndpointPort{{Name: "http", Port: 8080}},
				Endpoints:   []model.Endpoint{{Addresses: []string{"10.9.0.1"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}}},
			},
		},
		Ingresses: []model.Ingress{
			{
				Metadata: model.ObjectMeta{Name: "default-ing", Namespace: "web"},
				Spec: model.IngressSpec{
					DefaultBackend: &model.IngressBackend{
						Service: &model.IngressServiceBackend{
							Name: "fallback-svc",
							Port: model.ServiceBackendPort{Name: "http"},
						},
					},
				},
			},
		},
	}

	res, err := Translate(snapOK)
	if err != nil {
		t.Fatalf("Translate(snapOK) failed: %v", err)
	}
	if len(res.Routes) != 1 || !strings.Contains(res.RutSource, `return forward(svc_1, load_balance: .roundRobin)`) {
		t.Fatalf("expected resolved named defaultBackend route, got:\n%s", res.RutSource)
	}

	// Unresolvable named defaultBackend port must fail closed.
	snapBad := &model.ClusterSnapshot{
		Ingresses: []model.Ingress{
			{
				Metadata: model.ObjectMeta{Name: "bad-default-ing", Namespace: "web"},
				Spec: model.IngressSpec{
					DefaultBackend: &model.IngressBackend{
						Service: &model.IngressServiceBackend{
							Name: "missing-svc",
							Port: model.ServiceBackendPort{Name: "unknown-port"},
						},
					},
				},
			},
		},
	}
	if _, err := Translate(snapBad); err == nil {
		t.Fatal("expected error for unresolvable named defaultBackend port, got nil")
	}
}

func TestMethodlessExactBeatsMethodSpecificPrefixAtSamePath(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "exact-svc", 8080, "10.6.0.1"),
			makeEndpointSlice("default", "get-prefix-svc", 8080, "10.6.0.2"),
			makeEndpointSlice("default", "post-root-svc", 8080, "10.6.0.3"),
			makeEndpointSlice("default", "root-svc", 8080, "10.6.0.4"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "method-precedence", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{
						{
							Matches: []model.HTTPRouteMatch{{
								Path:   &model.HTTPPathMatch{Type: "PathPrefix", Value: "/api"},
								Method: "GET",
							}},
							BackendRefs: []model.HTTPBackendRef{{Name: "get-prefix-svc", Port: 8080}},
						},
						{
							Matches: []model.HTTPRouteMatch{{
								Path: &model.HTTPPathMatch{Type: "Exact", Value: "/api"},
							}},
							BackendRefs: []model.HTTPBackendRef{{Name: "exact-svc", Port: 8080}},
						},
						{
							Matches: []model.HTTPRouteMatch{{
								Path:   &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"},
								Method: "POST",
							}},
							BackendRefs: []model.HTTPBackendRef{{Name: "post-root-svc", Port: 8080}},
						},
						{
							Matches: []model.HTTPRouteMatch{{
								Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"},
							}},
							BackendRefs: []model.HTTPBackendRef{{Name: "root-svc", Port: 8080}},
						},
					},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}

	// Must not emit a separate method-specific route handler that RouteTrie
	// would prefer before evaluating the methodless Exact "/api" match.
	if strings.Contains(res.RutSource, `route GET "/api"`) {
		t.Fatalf("must collapse method-specific and methodless rules at /api into one handler:\n%s", res.RutSource)
	}
	if strings.Contains(res.RutSource, `route POST "/"`) {
		t.Fatalf("must collapse method-specific and methodless rules at / into one handler:\n%s", res.RutSource)
	}

	apiStart := strings.Index(res.RutSource, `route "/api" {`)
	rootStart := strings.Index(res.RutSource, `route "/" {`)
	if apiStart < 0 || rootStart < 0 {
		t.Fatalf("missing expected collapsed route blocks:\n%s", res.RutSource)
	}
	var apiBlock string
	if apiStart < rootStart {
		apiBlock = res.RutSource[apiStart:rootStart]
	} else {
		apiBlock = res.RutSource[apiStart:]
	}

	exactID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "exact-svc", Port: 8080}]
	getPrefixID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "get-prefix-svc", Port: 8080}]
	postRootID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "post-root-svc", Port: 8080}]
	rootID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "root-svc", Port: 8080}]

	exactClause := `guard !(req.pathOnly == "/api") else {`
	getClause := `if req.method == GET {`
	postClause := `if req.method == POST {`
	exactIdx := strings.Index(apiBlock, exactClause)
	getIdx := strings.Index(apiBlock, getClause)
	postIdx := strings.Index(apiBlock, postClause)
	exactFwd := "return forward(svc_" + itoaUint32(exactID) + ", load_balance: .roundRobin)"
	getFwd := "return forward(svc_" + itoaUint32(getPrefixID) + ", load_balance: .roundRobin)"
	postFwd := "return forward(svc_" + itoaUint32(postRootID) + ", load_balance: .roundRobin)"
	rootFwd := "return forward(svc_" + itoaUint32(rootID) + ", load_balance: .roundRobin)"

	if exactIdx < 0 || getIdx < 0 || postIdx < 0 {
		t.Fatalf("collapsed /api block missing expected conditions:\n%s", apiBlock)
	}
	if !(exactIdx < getIdx && getIdx < postIdx) {
		t.Fatalf("expected Exact before GET prefix before POST root fallback:\n%s", apiBlock)
	}
	for _, want := range []string{exactFwd, getFwd, postFwd, rootFwd} {
		if !strings.Contains(apiBlock, want) {
			t.Fatalf("collapsed /api block missing %q:\n%s", want, apiBlock)
		}
	}
	if strings.Count(apiBlock, getFwd) != 1 {
		t.Fatalf("GET prefix rule must not be duplicated in collapsed /api block:\n%s", apiBlock)
	}
}

func TestMethodlessExactTrailingSlashCollapsesWithPrefix(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "exact-svc", 8080, "10.6.1.1"),
			makeEndpointSlice("default", "get-prefix-svc", 8080, "10.6.1.2"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "trailing-slash-collapse", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{
						{
							Matches: []model.HTTPRouteMatch{{
								Path:   &model.HTTPPathMatch{Type: "PathPrefix", Value: "/api"},
								Method: "GET",
							}},
							BackendRefs: []model.HTTPBackendRef{{Name: "get-prefix-svc", Port: 8080}},
						},
						{
							Matches: []model.HTTPRouteMatch{{
								Path: &model.HTTPPathMatch{Type: "Exact", Value: "/api/"},
							}},
							BackendRefs: []model.HTTPBackendRef{{Name: "exact-svc", Port: 8080}},
						},
					},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if strings.Contains(res.RutSource, `route GET "/api"`) {
		t.Fatalf("expected trailing-slash Exact /api/ and GET PathPrefix /api to collapse:\n%s", res.RutSource)
	}
	exactIdx := strings.Index(res.RutSource, `if req.pathOnly == "/api/" {`)
	getIdx := strings.Index(res.RutSource, `if req.method == GET {`)
	if exactIdx < 0 || getIdx < 0 || exactIdx > getIdx {
		t.Fatalf("expected Exact /api/ condition before GET prefix condition:\n%s", res.RutSource)
	}
}

func TestRequestRedirectPortOnlyReplacesExistingAuthorityPort(t *testing.T) {
	snap := &model.ClusterSnapshot{
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "port-redirect", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/app"}}},
						Filters: []model.HTTPRouteFilter{{
							Type: "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{
								Scheme:     "https",
								Port:       8443,
								StatusCode: 302,
							},
						}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "port-redirect-static", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/home"}}},
						Filters: []model.HTTPRouteFilter{{
							Type: "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{
								Scheme: "https",
								Port:   8443,
								Path: &model.HTTPPathModifier{
									Type:            "ReplaceFullPath",
									ReplaceFullPath: "/v2/home",
								},
							},
						}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "scheme-only-redirect", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/plain"}}},
						Filters: []model.HTTPRouteFilter{{
							Type: "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{
								Scheme: "https",
							},
						}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}

	for _, want := range []string{
		`func redirectAuthorityHost(_ rawHost: str) -> str {`,
		`authority.hasPrefix("[")`,
		`authority.find("]")`,
		`let hostEnd = closeIdx + 1`,
		`guard !hostEnd.overflow else { nil }`,
		`guard tail == "" || tail.matches(re"^:[0-9]*$") else { nil }`,
		`authority.find(":")`,
		`guard let rawRedirectHost = req.host else { return 400 }`,
		`guard let redirectHost = redirectAuthorityHost(rawRedirectHost) else { return 400 }`,
		`resp.set("Location", "https://" + redirectHost + ":8443" + req.path)`,
		`resp.set("Location", "https://" + redirectHost + ":8443" + appendQuery("/v2/home", req.queryString.or("")))`,
	} {
		if !strings.Contains(res.RutSource, want) {
			t.Errorf("generated .rut missing %q:\n%s", want, res.RutSource)
		}
	}

	// Ensure the scheme-only redirect also strips any incoming Host port so the
	// well-known port for https (443) is used instead of the cleartext listener port.
	plainIdx := strings.Index(res.RutSource, `route "/plain" {`)
	if plainIdx < 0 {
		t.Fatalf("missing /plain route:\n%s", res.RutSource)
	}
	plainRelEnd := strings.Index(res.RutSource[plainIdx:], "\n}\n")
	if plainRelEnd < 0 {
		t.Fatalf("unterminated /plain route:\n%s", res.RutSource[plainIdx:])
	}
	plainBlock := res.RutSource[plainIdx : plainIdx+plainRelEnd+2]
	if !strings.Contains(plainBlock, "redirectAuthorityHost") {
		t.Fatalf("scheme-only redirect must strip incoming Host port:\n%s", plainBlock)
	}
	if !strings.Contains(plainBlock, `resp.set("Location", "https://" + redirectHost + req.path)`) {
		t.Fatalf("scheme-only https redirect should use default https port (omitted):\n%s", plainBlock)
	}

	// Validate the exact authority-parsing semantics represented by redirectAuthorityHost.
	cases := []struct {
		rawHost string
		want    string
		ok      bool
	}{
		{rawHost: "example.com:8080", want: "example.com", ok: true},
		{rawHost: "example.com", want: "example.com", ok: true},
		{rawHost: "example.com:", want: "example.com", ok: true},
		{rawHost: "[::1]:8080", want: "[::1]", ok: true},
		{rawHost: "[::1]", want: "[::1]", ok: true},
		{rawHost: "[2001:db8::1]:443", want: "[2001:db8::1]", ok: true},
		{rawHost: "[::1]:", want: "[::1]", ok: true},
		{rawHost: "", ok: false},
		{rawHost: "   ", ok: false},
		{rawHost: ":8080", ok: false},
		{rawHost: "[]", ok: false},
		{rawHost: "[::1", ok: false},
		{rawHost: "[::1]extra", ok: false},
		{rawHost: "example.com:80:90", ok: false},
		{rawHost: "example.com:abc", ok: false},
		{rawHost: "[::1]:abc", ok: false},
	}
	for _, tc := range cases {
		got, ok := evalRedirectAuthorityHostModel(tc.rawHost)
		if ok != tc.ok || got != tc.want {
			t.Errorf("evalRedirectAuthorityHostModel(%q) = (%q, %v), want (%q, %v)", tc.rawHost, got, ok, tc.want, tc.ok)
		}
		if ok {
			gotLoc := "https://" + got + ":8443/app/items?a=1"
			if tc.rawHost == "example.com:8080" && gotLoc != "https://example.com:8443/app/items?a=1" {
				t.Errorf("unexpected Location for %q: %q", tc.rawHost, gotLoc)
			}
			if tc.rawHost == "[::1]:8080" && gotLoc != "https://[::1]:8443/app/items?a=1" {
				t.Errorf("unexpected Location for %q: %q", tc.rawHost, gotLoc)
			}
		}
	}
}

func TestURLRewriteReplacePrefixMatchSegmentBoundaries(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "svc", 8080, "10.7.0.1"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "strip-to-root", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/strip"}}},
						Filters: []model.HTTPRouteFilter{{
							Type: "URLRewrite",
							URLRewrite: &model.HTTPURLRewrite{
								Path: &model.HTTPPathModifier{Type: "ReplacePrefixMatch", ReplacePrefixMatch: "/"},
							},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "trailing-slash-to-v2", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/trim/"}}},
						Filters: []model.HTTPRouteFilter{{
							Type: "URLRewrite",
							URLRewrite: &model.HTTPURLRewrite{
								Path: &model.HTTPPathModifier{Type: "ReplacePrefixMatch", ReplacePrefixMatch: "/v2"},
							},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "root-to-v2", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
						Filters: []model.HTTPRouteFilter{{
							Type: "URLRewrite",
							URLRewrite: &model.HTTPURLRewrite{
								Path: &model.HTTPPathModifier{Type: "ReplacePrefixMatch", ReplacePrefixMatch: "/v2"},
							},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}

	for _, want := range []string{
		`if req.pathOnly == "/strip" {`,
		`target_transform: { strip_prefix: "/strip", replace_prefix: "/", mode: .rawPrefix }`,
		`target_transform: { strip_prefix: "/strip/", replace_prefix: "/", mode: .rawPrefix }`,
		`target_transform: { strip_prefix: "/trim", replace_prefix: "/v2", mode: .rawPrefix }`,
		`target_transform: { strip_prefix: "/", replace_prefix: "/v2/", mode: .rawPrefix }`,
	} {
		if !strings.Contains(res.RutSource, want) {
			t.Errorf("generated .rut missing %q:\n%s", want, res.RutSource)
		}
	}

	// Verify Gateway API segment-boundary replacement outcomes across all plans.
	cases := []struct {
		match   string
		replace string
		target  string
		want    string
	}{
		{match: "/strip", replace: "/", target: "/strip", want: "/"},
		{match: "/strip", replace: "/", target: "/strip?a=1", want: "/?a=1"},
		{match: "/strip", replace: "/", target: "/strip/", want: "/"},
		{match: "/strip", replace: "/", target: "/strip/users", want: "/users"},
		{match: "/strip", replace: "/", target: "/strip/users?a=1", want: "/users?a=1"},
		{match: "/strip/", replace: "/v2", target: "/strip/users", want: "/v2/users"},
		{match: "/strip/", replace: "/v2", target: "/strip/", want: "/v2/"},
		{match: "/strip/", replace: "/v2", target: "/strip", want: "/v2"},
		{match: "/strip", replace: "/v2/", target: "/strip", want: "/v2/"},
		{match: "/strip", replace: "/v2/", target: "/strip/", want: "/v2/"},
		{match: "/strip", replace: "/v2/", target: "/strip/users", want: "/v2/users"},
		{match: "/", replace: "/v2", target: "/", want: "/v2/"},
		{match: "/", replace: "/v2", target: "/users", want: "/v2/users"},
		{match: "/", replace: "/", target: "/users", want: "/users"},
	}
	for _, tc := range cases {
		got := applyPrefixPlanModel(tc.match, tc.replace, tc.target)
		if got != tc.want {
			t.Errorf("applyPrefixPlanModel(%q, %q, %q) = %q, want %q", tc.match, tc.replace, tc.target, got, tc.want)
		}
	}

	// Root "/" -> "/" rewrite must emit a plain forward without target_transform.
	noopSnap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{makeEndpointSlice("default", "svc", 8080, "10.7.0.2")},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "noop-rewrite", Namespace: "default"},
			Spec: model.HTTPRouteSpec{
				Rules: []model.HTTPRouteRule{{
					Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
					Filters: []model.HTTPRouteFilter{{
						Type: "URLRewrite",
						URLRewrite: &model.HTTPURLRewrite{
							Path: &model.HTTPPathModifier{Type: "ReplacePrefixMatch", ReplacePrefixMatch: "/"},
						},
					}},
					BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
				}},
			},
		}},
	}
	noopRes, err := Translate(noopSnap)
	if err != nil {
		t.Fatalf("Translate(noop) failed: %v", err)
	}
	if strings.Contains(noopRes.RutSource, "target_transform") {
		t.Fatalf("root '/' -> '/' rewrite should emit no-op forward:\n%s", noopRes.RutSource)
	}
}

func TestRequestRedirectReplacePrefixMatchSegmentBoundaries(t *testing.T) {
	snap := &model.ClusterSnapshot{
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "redir-strip", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/strip"}}},
						Filters: []model.HTTPRouteFilter{{
							Type: "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{
								Scheme: "https",
								Port:   8443,
								Path: &model.HTTPPathModifier{
									Type:               "ReplacePrefixMatch",
									ReplacePrefixMatch: "/",
								},
							},
						}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "redir-trim", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/trim/"}}},
						Filters: []model.HTTPRouteFilter{{
							Type: "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{
								Scheme: "https",
								Path: &model.HTTPPathModifier{
									Type:               "ReplacePrefixMatch",
									ReplacePrefixMatch: "/v2",
								},
							},
						}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	for _, want := range []string{
		`func redirectAuthorityHost(_ rawHost: str) -> str {`,
		`func replacePathPrefix(_ path: str, _ pathOnly: str, _ matchTrim: str, _ matchSlash: str, _ replace: str) -> str {`,
		`resp.set("Location", "https://" + redirectHost + ":8443" + replacePathPrefix(req.path, req.pathOnly, "/strip", "/strip/", "/"))`,
		`resp.set("Location", "https://" + redirectHost + "/v2" + req.path.trimPrefix("/trim"))`,
	} {
		if !strings.Contains(res.RutSource, want) {
			t.Errorf("generated .rut missing %q:\n%s", want, res.RutSource)
		}
	}
}

func itoaUint32(v uint32) string {
	if v == 0 {
		return "0"
	}
	var buf [10]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

// evalRedirectAuthorityHostModel mirrors the emitted Rutlang redirectAuthorityHost helper.
func evalRedirectAuthorityHostModel(rawHost string) (string, bool) {
	authority := strings.Trim(rawHost, " \t\n\v\f\r")
	if authority == "" {
		return "", false
	}
	isPortTail := func(s string) bool {
		if len(s) == 0 || s[0] != ':' {
			return false
		}
		for i := 1; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		}
		return true
	}
	if strings.HasPrefix(authority, "[") {
		closeIdx := strings.IndexByte(authority, ']')
		if closeIdx <= 1 {
			return "", false
		}
		hostEnd := closeIdx + 1
		tail := authority[hostEnd:]
		if tail != "" && !isPortTail(tail) {
			return "", false
		}
		return authority[:hostEnd], true
	}
	if colonIdx := strings.IndexByte(authority, ':'); colonIdx >= 0 {
		if colonIdx == 0 {
			return "", false
		}
		if !isPortTail(authority[colonIdx:]) {
			return "", false
		}
		return authority[:colonIdx], true
	}
	return authority, true
}

// applyPrefixPlanModel mirrors the emitted Rutlang rawPrefix rewrite execution.
func applyPrefixPlanModel(matchPrefix, replacePrefix, target string) string {
	pathOnly := target
	if q := strings.IndexByte(target, '?'); q >= 0 {
		pathOnly = target[:q]
	}
	plan := planPrefixReplacement(matchPrefix, replacePrefix)
	switch plan.mode {
	case prefixReplaceNoOp:
		return target
	case prefixReplaceSingle:
		return plan.replace + strings.TrimPrefix(target, plan.matchTrim)
	case prefixReplaceSplitBoundary:
		if pathOnly == plan.matchTrim {
			return plan.replace + strings.TrimPrefix(target, plan.matchTrim)
		}
		return plan.replace + strings.TrimPrefix(target, plan.matchSlash)
	default:
		return target
	}
}

func TestMethodSpecificityPrecedesHeaderMatchCount(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "get-svc", 8080, "10.8.0.1"),
			makeEndpointSlice("default", "hdr-svc", 8080, "10.8.0.2"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "precedence", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"api.example.com"},
					Rules: []model.HTTPRouteRule{
						{
							Matches: []model.HTTPRouteMatch{{
								Path:    &model.HTTPPathMatch{Type: "PathPrefix", Value: "/items"},
								Headers: []model.HTTPHeaderMatch{{Type: "Exact", Name: "X-Role", Value: "admin"}},
							}},
							BackendRefs: []model.HTTPBackendRef{{Name: "hdr-svc", Port: 8080}},
						},
						{
							Matches: []model.HTTPRouteMatch{{
								Path:   &model.HTTPPathMatch{Type: "PathPrefix", Value: "/items"},
								Method: "GET",
							}},
							BackendRefs: []model.HTTPBackendRef{{Name: "get-svc", Port: 8080}},
						},
					},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if len(res.Routes) != 2 {
		t.Fatalf("expected 2 routes, got %d", len(res.Routes))
	}
	if res.Routes[0].Method != "GET" || len(res.Routes[1].Headers) != 1 {
		t.Fatalf("expected method-specific route before header-only route in IR, got %+v", res.Routes)
	}

	getID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "get-svc", Port: 8080}]
	hdrID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "hdr-svc", Port: 8080}]
	getIdx := strings.Index(res.RutSource, "if req.method == GET {")
	hdrIdx := strings.Index(res.RutSource, `if req.header("X-Role") != nil && req.header("X-Role").or("") == "admin" {`)
	if getIdx < 0 || hdrIdx < 0 || getIdx >= hdrIdx {
		t.Fatalf("expected GET condition before X-Role header condition in generated .rut:\n%s", res.RutSource)
	}
	getFwd := "return forward(svc_" + itoaUint32(getID) + ", load_balance: .roundRobin)"
	hdrFwd := "return forward(svc_" + itoaUint32(hdrID) + ", load_balance: .roundRobin)"
	if !strings.Contains(res.RutSource[getIdx:hdrIdx], getFwd) || !strings.Contains(res.RutSource[hdrIdx:], hdrFwd) {
		t.Fatalf("unexpected handler ordering in generated .rut:\n%s", res.RutSource)
	}
}

func TestExactHostRouteFallsBackToMatchingWildcardHostScope(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "exact-svc", 8080, "10.8.1.1"),
			makeEndpointSlice("default", "sub-wild-svc", 8080, "10.8.1.2"),
			makeEndpointSlice("default", "wild-svc", 8080, "10.8.1.3"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "exact-api", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"api.example.com"},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/api"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "exact-svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "sub-wild", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"*.sub.example.com"},
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{
							Path:    &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"},
							Headers: []model.HTTPHeaderMatch{{Type: "Exact", Name: "X-Tier", Value: "sub"}},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "sub-wild-svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "deep-exact", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"api.sub.example.com"},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/deep"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "exact-svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "wild-root", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"*.example.com"},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "wild-svc", Port: 8080}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}

	exactID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "exact-svc", Port: 8080}]
	subWildID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "sub-wild-svc", Port: 8080}]
	wildID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "wild-svc", Port: 8080}]
	exactFwd := "return forward(svc_" + itoaUint32(exactID) + ", load_balance: .roundRobin)"
	subWildFwd := "return forward(svc_" + itoaUint32(subWildID) + ", load_balance: .roundRobin)"
	wildFwd := "return forward(svc_" + itoaUint32(wildID) + ", load_balance: .roundRobin)"

	// api.example.com /api must fall back to *.example.com / instead of returning 404.
	apiMarker := `@host("api.example.com") route "/api" {`
	apiStart := strings.Index(res.RutSource, apiMarker)
	if apiStart < 0 {
		t.Fatalf("missing %s:\n%s", apiMarker, res.RutSource)
	}
	apiEnd := strings.Index(res.RutSource[apiStart:], "\n}\n")
	if apiEnd < 0 {
		t.Fatalf("unterminated %s:\n%s", apiMarker, res.RutSource[apiStart:])
	}
	apiBlock := res.RutSource[apiStart : apiStart+apiEnd+2]
	if !strings.Contains(apiBlock, `if req.pathOnly == "/api" {`) ||
		!strings.Contains(apiBlock, exactFwd) ||
		!strings.Contains(apiBlock, wildFwd) {
		t.Fatalf("exact host /api block missing wildcard fallback:\n%s", apiBlock)
	}
	if strings.Contains(apiBlock, subWildFwd) || strings.Contains(apiBlock, "return 404") {
		t.Fatalf("exact host /api block had unexpected sub-wildcard or 404:\n%s", apiBlock)
	}

	// api.sub.example.com /deep must try *.sub.example.com before *.example.com.
	deepMarker := `@host("api.sub.example.com") route "/deep" {`
	deepStart := strings.Index(res.RutSource, deepMarker)
	if deepStart < 0 {
		t.Fatalf("missing %s:\n%s", deepMarker, res.RutSource)
	}
	deepEnd := strings.Index(res.RutSource[deepStart:], "\n}\n")
	if deepEnd < 0 {
		t.Fatalf("unterminated %s:\n%s", deepMarker, res.RutSource[deepStart:])
	}
	deepBlock := res.RutSource[deepStart : deepStart+deepEnd+2]
	exactPos := strings.Index(deepBlock, exactFwd)
	subPos := strings.Index(deepBlock, subWildFwd)
	wildPos := strings.Index(deepBlock, wildFwd)
	if exactPos < 0 || subPos < 0 || wildPos < 0 || !(exactPos < subPos && subPos < wildPos) {
		t.Fatalf("expected Exact -> *.sub.example.com -> *.example.com fallback order:\n%s", deepBlock)
	}

	// Gateway API *.example.com wildcard route must stay multi-label (no single-label regex guard).
	gwWildMarker := `@host("*.example.com") route "/" {`
	gwWildStart := strings.Index(res.RutSource, gwWildMarker)
	if gwWildStart < 0 {
		t.Fatalf("missing %s:\n%s", gwWildMarker, res.RutSource)
	}
	gwWildEnd := strings.Index(res.RutSource[gwWildStart:], "\n}\n")
	if gwWildEnd < 0 {
		t.Fatalf("unterminated %s:\n%s", gwWildMarker, res.RutSource[gwWildStart:])
	}
	gwWildBlock := res.RutSource[gwWildStart : gwWildStart+gwWildEnd+2]
	if strings.Contains(gwWildBlock, "matches(re") {
		t.Fatalf("Gateway API wildcard route must not add single-label Ingress host guard:\n%s", gwWildBlock)
	}
}

func TestRequestRedirectReplaceFullPathPreservesQueryString(t *testing.T) {
	snap := &model.ClusterSnapshot{
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "full-redirects", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{
						{
							Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/path-only"}}},
							Filters: []model.HTTPRouteFilter{{
								Type: "RequestRedirect",
								RequestRedirect: &model.HTTPRequestRedirect{
									Path: &model.HTTPPathModifier{Type: "ReplaceFullPath", ReplaceFullPath: "/new"},
								},
							}},
						},
						{
							Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/scheme-only"}}},
							Filters: []model.HTTPRouteFilter{{
								Type: "RequestRedirect",
								RequestRedirect: &model.HTTPRequestRedirect{
									Scheme: "https",
									Path:   &model.HTTPPathModifier{Type: "ReplaceFullPath", ReplaceFullPath: "/new"},
								},
							}},
						},
						{
							Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/port-only"}}},
							Filters: []model.HTTPRouteFilter{{
								Type: "RequestRedirect",
								RequestRedirect: &model.HTTPRequestRedirect{
									Scheme: "https",
									Port:   8443,
									Path:   &model.HTTPPathModifier{Type: "ReplaceFullPath", ReplaceFullPath: "/new"},
								},
							}},
						},
						{
							Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/host-change"}}},
							Filters: []model.HTTPRouteFilter{{
								Type: "RequestRedirect",
								RequestRedirect: &model.HTTPRequestRedirect{
									Scheme:   "https",
									Hostname: "edge.example.com",
									Port:     8443,
									Path:     &model.HTTPPathModifier{Type: "ReplaceFullPath", ReplaceFullPath: "/new"},
								},
							}},
						},
					},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	for _, want := range []string{
		`func appendQuery(_ path: str, _ query: str) -> str {`,
		`resp.set("Location", "http://" + redirectHost + ":8080" + appendQuery("/new", req.queryString.or("")))`,
		`resp.set("Location", "https://" + redirectHost + appendQuery("/new", req.queryString.or("")))`,
		`resp.set("Location", "https://" + redirectHost + ":8443" + appendQuery("/new", req.queryString.or("")))`,
		`resp.set("Location", appendQuery("https://edge.example.com:8443/new", req.queryString.or("")))`,
	} {
		if !strings.Contains(res.RutSource, want) {
			t.Errorf("generated .rut missing %q:\n%s", want, res.RutSource)
		}
	}
}

func TestIngressDefaultBackendRankedBelowExplicitRootRule(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "default-svc", 8080, "10.8.2.1"),
			makeEndpointSlice("default", "explicit-svc", 8080, "10.8.2.2"),
		},
		Ingresses: []model.Ingress{
			{
				Metadata: model.ObjectMeta{Name: "a-default", Namespace: "default"},
				Spec: model.IngressSpec{
					DefaultBackend: &model.IngressBackend{
						Service: &model.IngressServiceBackend{
							Name: "default-svc",
							Port: model.ServiceBackendPort{Number: 8080},
						},
					},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "z-explicit", Namespace: "default"},
				Spec: model.IngressSpec{
					Rules: []model.IngressRule{{
						HTTP: &model.HTTPIngressRule{
							Paths: []model.HTTPIngressPath{{
								Path:     "/",
								PathType: "Prefix",
								Backend: model.IngressBackend{
									Service: &model.IngressServiceBackend{
										Name: "explicit-svc",
										Port: model.ServiceBackendPort{Number: 8080},
									},
								},
							}},
						},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if len(res.Routes) != 2 {
		t.Fatalf("expected 2 routes, got %d", len(res.Routes))
	}
	if res.Routes[0].SourceName != "z-explicit" || res.Routes[0].IsDefaultBackend {
		t.Fatalf("expected explicit root rule ranked first with IsDefaultBackend=false, got %+v", res.Routes[0])
	}
	if res.Routes[1].SourceName != "a-default" || !res.Routes[1].IsDefaultBackend {
		t.Fatalf("expected default backend ranked last with IsDefaultBackend=true, got %+v", res.Routes[1])
	}

	explicitID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "explicit-svc", Port: 8080}]
	defaultID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "default-svc", Port: 8080}]
	explicitFwd := "return forward(svc_" + itoaUint32(explicitID) + ", load_balance: .roundRobin)"
	defaultFwd := "return forward(svc_" + itoaUint32(defaultID) + ", load_balance: .roundRobin)"
	if !strings.Contains(res.RutSource, explicitFwd) {
		t.Fatalf("explicit root rule omitted from .rut:\n%s", res.RutSource)
	}
	if strings.Contains(res.RutSource, defaultFwd) {
		t.Fatalf("default backend must not shadow unconditional explicit root rule:\n%s", res.RutSource)
	}
}

func TestIngressWildcardSingleLabelGuardAndFallback(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "wild-ing-svc", 8080, "10.8.3.1"),
			makeEndpointSlice("default", "exact-single-svc", 8080, "10.8.3.2"),
			makeEndpointSlice("default", "exact-multi-svc", 8080, "10.8.3.3"),
			makeEndpointSlice("default", "global-svc", 8080, "10.8.3.4"),
		},
		Ingresses: []model.Ingress{
			{
				Metadata: model.ObjectMeta{Name: "wild-ing", Namespace: "default"},
				Spec: model.IngressSpec{
					Rules: []model.IngressRule{{
						Host: "*.example.com",
						HTTP: &model.HTTPIngressRule{
							Paths: []model.HTTPIngressPath{{
								Path:     "/",
								PathType: "Prefix",
								Backend: model.IngressBackend{
									Service: &model.IngressServiceBackend{
										Name: "wild-ing-svc",
										Port: model.ServiceBackendPort{Number: 8080},
									},
								},
							}},
						},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "exact-single", Namespace: "default"},
				Spec: model.IngressSpec{
					Rules: []model.IngressRule{{
						Host: "api.example.com",
						HTTP: &model.HTTPIngressRule{
							Paths: []model.HTTPIngressPath{{
								Path:     "/api",
								PathType: "Exact",
								Backend: model.IngressBackend{
									Service: &model.IngressServiceBackend{
										Name: "exact-single-svc",
										Port: model.ServiceBackendPort{Number: 8080},
									},
								},
							}},
						},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "exact-multi", Namespace: "default"},
				Spec: model.IngressSpec{
					Rules: []model.IngressRule{{
						Host: "foo.bar.example.com",
						HTTP: &model.HTTPIngressRule{
							Paths: []model.HTTPIngressPath{{
								Path:     "/api",
								PathType: "Exact",
								Backend: model.IngressBackend{
									Service: &model.IngressServiceBackend{
										Name: "exact-multi-svc",
										Port: model.ServiceBackendPort{Number: 8080},
									},
								},
							}},
						},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "global-root", Namespace: "default"},
				Spec: model.IngressSpec{
					Rules: []model.IngressRule{{
						HTTP: &model.HTTPIngressRule{
							Paths: []model.HTTPIngressPath{{
								Path:     "/",
								PathType: "Prefix",
								Backend: model.IngressBackend{
									Service: &model.IngressServiceBackend{
										Name: "global-svc",
										Port: model.ServiceBackendPort{Number: 8080},
									},
								},
							}},
						},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}

	wildIngID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "wild-ing-svc", Port: 8080}]
	globalID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "global-svc", Port: 8080}]
	wildIngFwd := "return forward(svc_" + itoaUint32(wildIngID) + ", load_balance: .roundRobin)"
	globalFwd := "return forward(svc_" + itoaUint32(globalID) + ", load_balance: .roundRobin)"

	// Wildcard Ingress handler must enforce single-label matching and fall through to global /.
	pattern := singleLabelWildcardRegex("*.example.com")
	wantGuard := `if req.host.or("").trim().matches(re"` + pattern + `") {`
	wildStart := strings.Index(res.RutSource, `@host("*.example.com") route "/" {`)
	if wildStart < 0 {
		t.Fatalf("missing wildcard Ingress route block:\n%s", res.RutSource)
	}
	wildEnd := strings.Index(res.RutSource[wildStart:], "\n}\n")
	if wildEnd < 0 {
		t.Fatalf("unterminated wildcard Ingress route block:\n%s", res.RutSource[wildStart:])
	}
	wildBlock := res.RutSource[wildStart : wildStart+wildEnd+2]
	guardIdx := strings.Index(wildBlock, wantGuard)
	wildFwdIdx := strings.Index(wildBlock, wildIngFwd)
	globalFwdIdx := strings.Index(wildBlock, globalFwd)
	if guardIdx < 0 || wildFwdIdx < 0 || globalFwdIdx < 0 || !(guardIdx < wildFwdIdx && wildFwdIdx < globalFwdIdx) {
		t.Fatalf("wildcard Ingress block missing single-label guard before global fallback:\n%s", wildBlock)
	}

	// Single-label exact host (api.example.com) falls back to Ingress *.example.com.
	singleStart := strings.Index(res.RutSource, `@host("api.example.com") route "/api" {`)
	if singleStart < 0 {
		t.Fatalf("missing api.example.com route block:\n%s", res.RutSource)
	}
	singleEnd := strings.Index(res.RutSource[singleStart:], "\n}\n")
	singleBlock := res.RutSource[singleStart : singleStart+singleEnd+2]
	if !strings.Contains(singleBlock, wildIngFwd) {
		t.Fatalf("single-label exact host should fall back to Ingress wildcard:\n%s", singleBlock)
	}
	if strings.Contains(singleBlock, "matches(re") {
		t.Fatalf("exact host fallback should not emit redundant wildcard regex:\n%s", singleBlock)
	}

	// Multi-label exact host (foo.bar.example.com) must NOT fall back to Ingress *.example.com.
	multiStart := strings.Index(res.RutSource, `@host("foo.bar.example.com") route "/api" {`)
	if multiStart < 0 {
		t.Fatalf("missing foo.bar.example.com route block:\n%s", res.RutSource)
	}
	multiEnd := strings.Index(res.RutSource[multiStart:], "\n}\n")
	multiBlock := res.RutSource[multiStart : multiStart+multiEnd+2]
	if strings.Contains(multiBlock, wildIngFwd) {
		t.Fatalf("multi-label exact host must not fall back to single-label Ingress wildcard:\n%s", multiBlock)
	}
	if !strings.Contains(multiBlock, globalFwd) {
		t.Fatalf("multi-label exact host should still fall back to global /:\n%s", multiBlock)
	}

	// Verify the emitted single-label regex semantics.
	re := regexp.MustCompile(pattern)
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"foo.example.com", true},
		{"a.example.com", true},
		{"FOO.Example.COM", true},
		{"foo.example.com:8080", true},
		{"foo.example.com.", true},
		{"foo.example.com.:8080", true},
		{"foo-1.example.com", true},
		{strings.Repeat("a", 63) + ".example.com", true},
		{strings.Repeat("a", 64) + ".example.com", false},
		{"foo.bar.example.com", false},
		{"FOO.BAR.EXAMPLE.COM:8080", false},
		{".example.com", false},
		{"example.com", false},
		{"-foo.example.com", false},
		{"foo-.example.com", false},
		{"foo..example.com", false},
		{"foo.example.com:", false},
	} {
		if got := re.MatchString(tc.host); got != tc.want {
			t.Errorf("regex %q match %q = %v, want %v", pattern, tc.host, got, tc.want)
		}
	}
}

func TestRequestRedirectOmittedPortDerivation(t *testing.T) {
	snap8080 := &model.ClusterSnapshot{
		Gateways: []model.Gateway{{
			Metadata: model.ObjectMeta{Name: "gw", Namespace: "default"},
			Spec: model.GatewaySpec{
				Listeners: []model.Listener{{Name: "http", Port: 8080, Protocol: "HTTP"}},
			},
		}},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "redirects", Namespace: "default"},
			Spec: model.HTTPRouteSpec{
				ParentRefs: []model.ParentReference{{Name: "gw"}},
				Rules: []model.HTTPRouteRule{
					{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/https-scheme"}}},
						Filters: []model.HTTPRouteFilter{{
							Type:            "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{Scheme: "https"},
						}},
					},
					{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/http-scheme"}}},
						Filters: []model.HTTPRouteFilter{{
							Type:            "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{Scheme: "http"},
						}},
					},
					{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/host-only"}}},
						Filters: []model.HTTPRouteFilter{{
							Type:            "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{Hostname: "other.example.com"},
						}},
					},
					{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/host-only-static"}}},
						Filters: []model.HTTPRouteFilter{{
							Type: "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{
								Hostname: "other.example.com",
								Path:     &model.HTTPPathModifier{Type: "ReplaceFullPath", ReplaceFullPath: "/v2"},
							},
						}},
					},
					{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/scheme-and-host"}}},
						Filters: []model.HTTPRouteFilter{{
							Type:            "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{Scheme: "https", Hostname: "other.example.com"},
						}},
					},
					{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/custom-scheme"}}},
						Filters: []model.HTTPRouteFilter{{
							Type:            "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{Scheme: "ws"},
						}},
					},
				},
			},
		}},
	}

	res8080, err := Translate(snap8080)
	if err != nil {
		t.Fatalf("Translate(snap8080) failed: %v", err)
	}
	for _, tc := range []struct {
		routePrefix string
		wantLoc     string
		wantStrip   bool
	}{
		{`route "/https-scheme" {`, `resp.set("Location", "https://" + redirectHost + req.path)`, true},
		{`route "/http-scheme" {`, `resp.set("Location", "http://" + redirectHost + req.path)`, true},
		{`route "/host-only" {`, `resp.set("Location", "http://other.example.com:8080" + req.path)`, false},
		{`route "/host-only-static" {`, `resp.set("Location", appendQuery("http://other.example.com:8080/v2", req.queryString.or("")))`, false},
		{`route "/scheme-and-host" {`, `resp.set("Location", "https://other.example.com" + req.path)`, false},
		{`route "/custom-scheme" {`, `resp.set("Location", "ws://" + redirectHost + ":8080" + req.path)`, true},
	} {
		start := strings.Index(res8080.RutSource, tc.routePrefix)
		if start < 0 {
			t.Fatalf("missing route %s:\n%s", tc.routePrefix, res8080.RutSource)
		}
		end := strings.Index(res8080.RutSource[start:], "\n}\n")
		if end < 0 {
			t.Fatalf("unterminated route %s:\n%s", tc.routePrefix, res8080.RutSource[start:])
		}
		block := res8080.RutSource[start : start+end+2]
		if !strings.Contains(block, tc.wantLoc) {
			t.Errorf("route %s missing %q:\n%s", tc.routePrefix, tc.wantLoc, block)
		}
		if tc.wantStrip && !strings.Contains(block, "redirectAuthorityHost") {
			t.Errorf("route %s must strip incoming authority port via redirectAuthorityHost:\n%s", tc.routePrefix, block)
		}
	}

	// On standard listener port 80, hostname-only redirect omits :80.
	snap80 := &model.ClusterSnapshot{
		Gateways: []model.Gateway{{
			Metadata: model.ObjectMeta{Name: "gw", Namespace: "default"},
			Spec: model.GatewaySpec{
				Listeners: []model.Listener{{Name: "http", Port: 80, Protocol: "HTTP"}},
			},
		}},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "host-redirect", Namespace: "default"},
			Spec: model.HTTPRouteSpec{
				ParentRefs: []model.ParentReference{{Name: "gw"}},
				Rules: []model.HTTPRouteRule{{
					Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/host-only"}}},
					Filters: []model.HTTPRouteFilter{{
						Type:            "RequestRedirect",
						RequestRedirect: &model.HTTPRequestRedirect{Hostname: "other.example.com"},
					}},
				}},
			},
		}},
	}
	res80, err := Translate(snap80)
	if err != nil {
		t.Fatalf("Translate(snap80) failed: %v", err)
	}
	if !strings.Contains(res80.RutSource, `resp.set("Location", "http://other.example.com" + req.path)`) {
		t.Fatalf("hostname-only redirect on port 80 should omit :80:\n%s", res80.RutSource)
	}
}

func TestHTTPRouteCreationTimestampPrecedence(t *testing.T) {
	rawJSON := `{
		"services": [
			{"metadata": {"name": "old-svc", "namespace": "z-ns"}, "spec": {"ports": [{"port": 8080}]}},
			{"metadata": {"name": "new-svc", "namespace": "a-ns"}, "spec": {"ports": [{"port": 8080}]}}
		],
		"endpointSlices": [
			{"metadata": {"name": "old-es", "namespace": "z-ns", "labels": {"kubernetes.io/service-name": "old-svc"}}, "addressType": "IPv4", "ports": [{"port": 8080}], "endpoints": [{"addresses": ["10.9.1.1"], "conditions": {"ready": true}}]},
			{"metadata": {"name": "new-es", "namespace": "a-ns", "labels": {"kubernetes.io/service-name": "new-svc"}}, "addressType": "IPv4", "ports": [{"port": 8080}], "endpoints": [{"addresses": ["10.9.1.2"], "conditions": {"ready": true}}]}
		],
		"httpRoutes": [
			{
				"metadata": {"name": "a-route", "namespace": "a-ns", "creationTimestamp": "2025-01-02T00:00:00Z"},
				"spec": {
					"hostnames": ["api.example.com"],
					"rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/api"}}], "backendRefs": [{"name": "new-svc", "port": 8080}]}]
				}
			},
			{
				"metadata": {"name": "z-route", "namespace": "z-ns", "creationTimestamp": "2025-01-01T02:00:00+02:00"},
				"spec": {
					"hostnames": ["api.example.com"],
					"rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/api"}}], "backendRefs": [{"name": "old-svc", "port": 8080}]}]
				}
			},
			{
				"metadata": {"name": "null-ts", "namespace": "a-ns", "creationTimestamp": null},
				"spec": {
					"hostnames": ["other.example.com"],
					"rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/x"}}], "backendRefs": [{"name": "new-svc", "port": 8080}]}]
				}
			}
		]
	}`

	snap, err := model.DecodeClusterSnapshot(strings.NewReader(rawJSON))
	if err != nil {
		t.Fatalf("DecodeClusterSnapshot failed: %v", err)
	}
	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if len(res.Routes) != 3 {
		t.Fatalf("expected 3 routes, got %d", len(res.Routes))
	}
	if res.Routes[0].SourceNamespace != "z-ns" || res.Routes[0].SourceName != "z-route" ||
		res.Routes[0].SourceCreationTimestamp != "2025-01-01T02:00:00+02:00" {
		t.Fatalf("expected older z-ns/z-route to beat newer a-ns/a-route, got %+v", res.Routes[0])
	}
	if res.Routes[1].SourceNamespace != "a-ns" || res.Routes[1].SourceName != "a-route" {
		t.Fatalf("expected newer a-ns/a-route second, got %+v", res.Routes[1])
	}
	oldID := res.UpstreamIDs[model.BackendKey{Namespace: "z-ns", Service: "old-svc", Port: 8080}]
	newID := res.UpstreamIDs[model.BackendKey{Namespace: "a-ns", Service: "new-svc", Port: 8080}]
	oldFwd := "return forward(svc_" + itoaUint32(oldID) + ", load_balance: .roundRobin)"
	newFwd := "return forward(svc_" + itoaUint32(newID) + ", load_balance: .roundRobin)"
	apiStart := strings.Index(res.RutSource, `@host("api.example.com") route "/api" {`)
	if apiStart < 0 {
		t.Fatalf("missing /api route block:\n%s", res.RutSource)
	}
	apiEnd := strings.Index(res.RutSource[apiStart:], "\n}\n")
	apiBlock := res.RutSource[apiStart : apiStart+apiEnd+2]
	if !strings.Contains(apiBlock, oldFwd) || strings.Contains(apiBlock, newFwd) {
		t.Fatalf("expected older route backend (%s) to win in emitted .rut:\n%s", oldFwd, apiBlock)
	}

	// Equal instants expressed in different RFC3339 formats fall back to namespace/name.
	tieSnap := &model.ClusterSnapshot{
		Services: []model.Service{
			{Metadata: model.ObjectMeta{Name: "svc-a", Namespace: "a-ns"}, Spec: model.ServiceSpec{Ports: []model.ServicePort{{Port: 80}}}},
			{Metadata: model.ObjectMeta{Name: "svc-z", Namespace: "z-ns"}, Spec: model.ServiceSpec{Ports: []model.ServicePort{{Port: 80}}}},
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "z-route", Namespace: "z-ns", CreationTimestamp: "2025-01-01T01:00:00+01:00"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"tie.example.com"},
					Rules:     []model.HTTPRouteRule{{BackendRefs: []model.HTTPBackendRef{{Name: "svc-z", Port: 80}}}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "a-route", Namespace: "a-ns", CreationTimestamp: "2025-01-01T00:00:00.000Z"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"tie.example.com"},
					Rules:     []model.HTTPRouteRule{{BackendRefs: []model.HTTPBackendRef{{Name: "svc-a", Port: 80}}}},
				},
			},
		},
	}
	tieRes, err := Translate(tieSnap)
	if err != nil {
		t.Fatalf("Translate(tieSnap) failed: %v", err)
	}
	if tieRes.Routes[0].SourceNamespace != "a-ns" || tieRes.Routes[0].SourceName != "a-route" {
		t.Fatalf("expected namespace/name tie-break on equal instants, got %+v", tieRes.Routes)
	}

	// Multi-hostname older route (including wildcard sorted before exact host) must
	// still beat a newer exact-only route within the shared exact @host scope.
	multiHostSnap := &model.ClusterSnapshot{
		Services: []model.Service{
			{Metadata: model.ObjectMeta{Name: "old-multi", Namespace: "z-ns"}, Spec: model.ServiceSpec{Ports: []model.ServicePort{{Port: 8080}}}},
			{Metadata: model.ObjectMeta{Name: "new-single", Namespace: "a-ns"}, Spec: model.ServiceSpec{Ports: []model.ServicePort{{Port: 8080}}}},
		},
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("z-ns", "old-multi", 8080, "10.9.2.1"),
			makeEndpointSlice("a-ns", "new-single", 8080, "10.9.2.2"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "old-multi-route", Namespace: "z-ns", CreationTimestamp: "2025-01-01T00:00:00Z"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"api.example.com", "*.example.com"},
					Rules:     []model.HTTPRouteRule{{BackendRefs: []model.HTTPBackendRef{{Name: "old-multi", Port: 8080}}}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "new-single-route", Namespace: "a-ns", CreationTimestamp: "2025-01-02T00:00:00Z"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"api.example.com"},
					Rules:     []model.HTTPRouteRule{{BackendRefs: []model.HTTPBackendRef{{Name: "new-single", Port: 8080}}}},
				},
			},
		},
	}
	multiRes, err := Translate(multiHostSnap)
	if err != nil {
		t.Fatalf("Translate(multiHostSnap) failed: %v", err)
	}
	oldMultiID := multiRes.UpstreamIDs[model.BackendKey{Namespace: "z-ns", Service: "old-multi", Port: 8080}]
	newSingleID := multiRes.UpstreamIDs[model.BackendKey{Namespace: "a-ns", Service: "new-single", Port: 8080}]
	oldMultiFwd := "return forward(svc_" + itoaUint32(oldMultiID) + ", load_balance: .roundRobin)"
	newSingleFwd := "return forward(svc_" + itoaUint32(newSingleID) + ", load_balance: .roundRobin)"
	mStart := strings.Index(multiRes.RutSource, `@host("api.example.com") route "/" {`)
	if mStart < 0 {
		t.Fatalf("missing multi-host api.example.com route block:\n%s", multiRes.RutSource)
	}
	mEnd := strings.Index(multiRes.RutSource[mStart:], "\n}\n")
	mBlock := multiRes.RutSource[mStart : mStart+mEnd+2]
	if !strings.Contains(mBlock, oldMultiFwd) || strings.Contains(mBlock, newSingleFwd) {
		t.Fatalf("expected older multi-hostname route (%s) to win in @host(\"api.example.com\"):\n%s", oldMultiFwd, mBlock)
	}

	// Timestamped route beats route with omitted creationTimestamp.
	missingSnap := &model.ClusterSnapshot{
		Services: []model.Service{
			{Metadata: model.ObjectMeta{Name: "stamped", Namespace: "z-ns"}, Spec: model.ServiceSpec{Ports: []model.ServicePort{{Port: 80}}}},
			{Metadata: model.ObjectMeta{Name: "unstamped", Namespace: "a-ns"}, Spec: model.ServiceSpec{Ports: []model.ServicePort{{Port: 80}}}},
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "a-unstamped", Namespace: "a-ns"},
				Spec:     model.HTTPRouteSpec{Rules: []model.HTTPRouteRule{{BackendRefs: []model.HTTPBackendRef{{Name: "unstamped", Port: 80}}}}},
			},
			{
				Metadata: model.ObjectMeta{Name: "z-stamped", Namespace: "z-ns", CreationTimestamp: "2025-01-01T00:00:00Z"},
				Spec:     model.HTTPRouteSpec{Rules: []model.HTTPRouteRule{{BackendRefs: []model.HTTPBackendRef{{Name: "stamped", Port: 80}}}}},
			},
		},
	}
	missingRes, err := Translate(missingSnap)
	if err != nil {
		t.Fatalf("Translate(missingSnap) failed: %v", err)
	}
	if missingRes.Routes[0].SourceName != "z-stamped" {
		t.Fatalf("expected timestamped route to precede unstamped route, got %+v", missingRes.Routes)
	}

	// Invalid creationTimestamp must fail closed.
	badSnap := &model.ClusterSnapshot{
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "bad-ts", Namespace: "default", CreationTimestamp: "not-a-timestamp"},
		}},
	}
	if _, err := Translate(badSnap); err == nil {
		t.Fatal("expected error for invalid creationTimestamp, got nil")
	}
}

func TestServiceExistsWithoutEndpointSlices(t *testing.T) {
	snap := &model.ClusterSnapshot{
		Services: []model.Service{
			{
				Metadata: model.ObjectMeta{Name: "api", Namespace: "prod"},
				Spec:     model.ServiceSpec{Ports: []model.ServicePort{{Name: "http", Port: 80}}},
			},
			{
				Metadata: model.ObjectMeta{Name: "healthy", Namespace: "prod"},
				Spec:     model.ServiceSpec{Ports: []model.ServicePort{{Name: "http", Port: 8080}}},
			},
		},
		EndpointSlices: []model.EndpointSlice{
			{
				APIVersion:  "discovery.k8s.io/v1",
				Kind:        "EndpointSlice",
				Metadata:    model.ObjectMeta{Name: "healthy-slice", Namespace: "prod", Labels: map[string]string{ServiceNameLabel: "healthy"}},
				AddressType: "IPv4",
				Ports:       []model.EndpointPort{{Name: "http", Port: 8080}},
				Endpoints:   []model.Endpoint{{Addresses: []string{"10.10.0.1"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}}},
			},
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "api-no-slices", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/api"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "api", Port: 80}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "healthy-route", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/ok"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "healthy", Port: 8080}},
					}},
				},
			},
		},
		Ingresses: []model.Ingress{
			{
				Metadata: model.ObjectMeta{Name: "api-ing", Namespace: "prod"},
				Spec: model.IngressSpec{
					Rules: []model.IngressRule{{
						HTTP: &model.HTTPIngressRule{
							Paths: []model.HTTPIngressPath{{
								Path:     "/ing-api",
								PathType: "Prefix",
								Backend: model.IngressBackend{
									Service: &model.IngressServiceBackend{
										Name: "api",
										Port: model.ServiceBackendPort{Number: 80},
									},
								},
							}},
						},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if res.HasRefErrors() {
		t.Fatalf("Service with matching port and no EndpointSlices must pass --strict (HasRefErrors=false), got statuses: %+v", res.HTTPRouteStatuses)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("Ingress referencing existing Service with no EndpointSlices must not emit warning, got: %v", res.Warnings)
	}
	apiKey := model.BackendKey{Namespace: "prod", Service: "api", Port: 80}
	apiID, ok := res.UpstreamIDs[apiKey]
	if !ok || apiID == 0 {
		t.Fatalf("expected endpointless Service %s to receive an upstream_id, got %+v", apiKey, res.UpstreamIDs)
	}
	for _, routePrefix := range []string{`route "/api" {`, `route "/ing-api" {`} {
		start := strings.Index(res.RutSource, routePrefix)
		if start < 0 {
			t.Fatalf("missing %s:\n%s", routePrefix, res.RutSource)
		}
		end := strings.Index(res.RutSource[start:], "\n}\n")
		block := res.RutSource[start : start+end+2]
		if !strings.Contains(block, "return 503") || strings.Contains(block, "return 500") {
			t.Fatalf("expected endpointless Service route %s to emit 503 (not 500):\n%s", routePrefix, block)
		}
	}
	healthyID := res.UpstreamIDs[model.BackendKey{Namespace: "prod", Service: "healthy", Port: 8080}]
	if !strings.Contains(res.RutSource, "return forward(svc_"+itoaUint32(healthyID)+", load_balance: .roundRobin)") {
		t.Fatalf("unrelated healthy route missing forward:\n%s", res.RutSource)
	}

	// Service exists, but referenced port does not -> BackendNotFound (HasRefErrors=true, 500),
	// even if a stale EndpointSlice advertises that port.
	badPortSnap := &model.ClusterSnapshot{
		Services: []model.Service{
			{
				Metadata: model.ObjectMeta{Name: "api", Namespace: "prod"},
				Spec:     model.ServiceSpec{Ports: []model.ServicePort{{Name: "http", Port: 80}}},
			},
		},
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("prod", "api", 8080, "10.10.0.2"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "wrong-port", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/bad"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "api", Port: 8080}},
					}},
				},
			},
		},
	}
	badRes, err := Translate(badPortSnap)
	if err != nil {
		t.Fatalf("Translate(badPortSnap) failed: %v", err)
	}
	if !badRes.HasRefErrors() || badRes.HTTPRouteStatuses[0].Reason != ReasonBackendNotFound {
		t.Fatalf("expected BackendNotFound for port absent from Service, got %+v", badRes.HTTPRouteStatuses)
	}
	if !strings.Contains(badRes.RutSource, "return 500") {
		t.Fatalf("expected return 500 for missing Service port:\n%s", badRes.RutSource)
	}
}

func TestHTTPRouteWithoutParentRefsRejectedWhenGatewayPresent(t *testing.T) {
	snap := &model.ClusterSnapshot{
		Gateways: []model.Gateway{{
			Metadata: model.ObjectMeta{Name: "edge", Namespace: "prod"},
			Spec: model.GatewaySpec{
				Listeners: []model.Listener{{Name: "http", Port: 8080, Protocol: "HTTP", Hostname: "allowed.example.com"}},
			},
		}},
		Services: []model.Service{{
			Metadata: model.ObjectMeta{Name: "orphan-svc", Namespace: "prod"},
			Spec:     model.ServiceSpec{Ports: []model.ServicePort{{Port: 8080}}},
		}},
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("prod", "orphan-svc", 8080, "10.12.0.1"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "orphan-redirect", Namespace: "other"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
						Filters: []model.HTTPRouteFilter{{
							Type:            "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{Scheme: "https"},
						}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "orphan-backend", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"forbidden.example.com"},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/secret"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "orphan-svc", Port: 8080}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if res.GatewayStatuses[0].Listeners[0].AttachedRoutes != 0 {
		t.Fatalf("expected 0 attached routes, got %d", res.GatewayStatuses[0].Listeners[0].AttachedRoutes)
	}
	if len(res.HTTPRouteStatuses) != 2 {
		t.Fatalf("expected 2 route statuses, got %+v", res.HTTPRouteStatuses)
	}
	for _, st := range res.HTTPRouteStatuses {
		if st.Accepted || st.Reason != ReasonNoMatchingParent {
			t.Fatalf("expected unattached route %s/%s rejected with NoMatchingParent, got %+v", st.Namespace, st.Name, st)
		}
	}
	if len(res.Routes) != 0 || len(res.UpstreamIDs) != 0 {
		t.Fatalf("unattached routes must not be emitted: routes=%d upstreams=%d", len(res.Routes), len(res.UpstreamIDs))
	}
	if strings.Contains(res.RutSource, "redirectAuthorityHost") || strings.Contains(res.RutSource, "forbidden.example.com") || strings.Contains(res.RutSource, "/secret") {
		t.Fatalf("unattached route leaked into generated .rut:\n%s", res.RutSource)
	}
}

func TestExactPathFallbackFromGlobalHostScope(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "host-svc", 8080, "10.12.1.1"),
			makeEndpointSlice("default", "global-exact-svc", 8080, "10.12.1.2"),
			makeEndpointSlice("default", "global-root-svc", 8080, "10.12.1.3"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "host-exact", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"api.example.com"},
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{
							Path:    &model.HTTPPathMatch{Type: "Exact", Value: "/api"},
							Headers: []model.HTTPHeaderMatch{{Type: "Exact", Name: "X-Flag", Value: "1"}},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "host-svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "global-exact", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/api"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "global-exact-svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "global-root", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "global-root-svc", Port: 8080}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	hostID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "host-svc", Port: 8080}]
	globalExactID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "global-exact-svc", Port: 8080}]
	globalRootID := res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "global-root-svc", Port: 8080}]

	hostFwd := "return forward(svc_" + itoaUint32(hostID) + ", load_balance: .roundRobin)"
	globalExactFwd := "return forward(svc_" + itoaUint32(globalExactID) + ", load_balance: .roundRobin)"
	globalRootFwd := "return forward(svc_" + itoaUint32(globalRootID) + ", load_balance: .roundRobin)"

	start := strings.Index(res.RutSource, `@host("api.example.com") route "/api" {`)
	if start < 0 {
		t.Fatalf("missing host-scoped /api route:\n%s", res.RutSource)
	}
	end := strings.Index(res.RutSource[start:], "\n}\n")
	block := res.RutSource[start : start+end+2]

	hostIdx := strings.Index(block, hostFwd)
	exactIdx := strings.Index(block, globalExactFwd)
	rootIdx := strings.Index(block, globalRootFwd)
	if hostIdx < 0 || exactIdx < 0 || rootIdx < 0 || !(hostIdx < exactIdx && exactIdx < rootIdx) {
		t.Fatalf("expected host Exact(header) -> global Exact -> global / fallback order:\n%s", block)
	}
	if !strings.Contains(block, `if req.pathOnly == "/api" {`) {
		t.Fatalf("exact fallback must keep explicit req.pathOnly guard:\n%s", block)
	}
	if strings.Contains(block, "return 404") {
		t.Fatalf("host-scoped /api route must not return 404 when global fallback exists:\n%s", block)
	}
}

func TestStaticUpstreamBackendLimitValidation(t *testing.T) {
	// 8 ready IPv4 endpoints (plus 1 unready endpoint) succeeds.
	okSnap := &model.ClusterSnapshot{
		Services: []model.Service{{
			Metadata: model.ObjectMeta{Name: "api", Namespace: "prod"},
			Spec:     model.ServiceSpec{Ports: []model.ServicePort{{Port: 8080}}},
		}},
		EndpointSlices: []model.EndpointSlice{{
			Metadata:    model.ObjectMeta{Name: "api-slice", Namespace: "prod", Labels: map[string]string{ServiceNameLabel: "api"}},
			AddressType: "IPv4",
			Ports:       []model.EndpointPort{{Port: 8080}},
			Endpoints: []model.Endpoint{
				{Addresses: []string{"10.13.0.1", "10.13.0.2", "10.13.0.3", "10.13.0.4", "10.13.0.5", "10.13.0.6", "10.13.0.7", "10.13.0.8"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}},
				{Addresses: []string{"10.13.0.9"}, Conditions: model.EndpointConditions{Ready: boolPtr(false)}},
			},
		}},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "api-route", Namespace: "prod"},
			Spec: model.HTTPRouteSpec{
				Rules: []model.HTTPRouteRule{{BackendRefs: []model.HTTPBackendRef{{Name: "api", Port: 8080}}}},
			},
		}},
	}
	if _, err := Translate(okSnap); err != nil {
		t.Fatalf("expected 8 ready IPv4 endpoints to succeed, got error: %v", err)
	}

	// 9 ready IPv4 endpoints fails before output files can be replaced.
	tooManySnap := &model.ClusterSnapshot{
		Services: okSnap.Services,
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("prod", "api", 8080,
				"10.13.0.1", "10.13.0.2", "10.13.0.3",
				"10.13.0.4", "10.13.0.5", "10.13.0.6",
				"10.13.0.7", "10.13.0.8", "10.13.0.9",
			),
		},
		HTTPRoutes: okSnap.HTTPRoutes,
	}
	_, err := Translate(tooManySnap)
	if err == nil {
		t.Fatal("expected error for 9 ready IPv4 endpoints exceeding static upstream limit of 8, got nil")
	}
	if !strings.Contains(err.Error(), "prod/api:8080") || !strings.Contains(err.Error(), "9") || !strings.Contains(err.Error(), "8") {
		t.Fatalf("unexpected error message for backend limit violation: %v", err)
	}
}

func TestHTTPBackendSelectsTCPPortAndRejectsNonTCP(t *testing.T) {
	// Service exposes UDP port 80 -> 9090 before TCP port 80 -> 8080; must select TCP 8080.
	snap := &model.ClusterSnapshot{
		Services: []model.Service{
			{
				Metadata: model.ObjectMeta{Name: "mixed", Namespace: "prod"},
				Spec: model.ServiceSpec{
					Ports: []model.ServicePort{
						{Name: "udp-alt", Protocol: "UDP", Port: 80, TargetPort: model.IntOrString{IntVal: 9090}},
						{Name: "http", Protocol: "TCP", Port: 80, TargetPort: model.IntOrString{IntVal: 8080}},
					},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "default-proto", Namespace: "prod"},
				Spec: model.ServiceSpec{
					Ports: []model.ServicePort{
						{Port: 80, TargetPort: model.IntOrString{IntVal: 8081}},
					},
				},
			},
		},
		EndpointSlices: []model.EndpointSlice{
			{
				Metadata:    model.ObjectMeta{Name: "mixed-slice", Namespace: "prod", Labels: map[string]string{ServiceNameLabel: "mixed"}},
				AddressType: "IPv4",
				Ports: []model.EndpointPort{
					{Name: "udp-alt", Protocol: "UDP", Port: 9090},
					{Name: "http", Protocol: "TCP", Port: 8080},
				},
				Endpoints: []model.Endpoint{{Addresses: []string{"10.14.0.1"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}}},
			},
			{
				Metadata:    model.ObjectMeta{Name: "default-proto-slice", Namespace: "prod", Labels: map[string]string{ServiceNameLabel: "default-proto"}},
				AddressType: "IPv4",
				Ports: []model.EndpointPort{
					{Protocol: "UDP", Port: 8081},
					{Port: 8081},
				},
				Endpoints: []model.Endpoint{{Addresses: []string{"10.14.0.2"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}}},
			},
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "mixed-route", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/mixed"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "mixed", Port: 80}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "default-proto-route", Namespace: "prod"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/default"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "default-proto", Port: 80}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if res.HasRefErrors() {
		t.Fatalf("expected HasRefErrors=false, got %+v", res.HTTPRouteStatuses)
	}
	if !strings.Contains(res.RutSource, `"10.14.0.1:8080"`) || strings.Contains(res.RutSource, "9090") {
		t.Fatalf("expected TCP target 10.14.0.1:8080 and no UDP port 9090:\n%s", res.RutSource)
	}
	if !strings.Contains(res.RutSource, `"10.14.0.2:8081"`) {
		t.Fatalf("expected omitted protocol to default to TCP 10.14.0.2:8081:\n%s", res.RutSource)
	}

	// UDP-only Service must be rejected with BackendNotFound.
	udpOnlySnap := &model.ClusterSnapshot{
		Services: []model.Service{{
			Metadata: model.ObjectMeta{Name: "dns", Namespace: "prod"},
			Spec: model.ServiceSpec{
				Ports: []model.ServicePort{{Name: "dns", Protocol: "UDP", Port: 53, TargetPort: model.IntOrString{IntVal: 5353}}},
			},
		}},
		EndpointSlices: []model.EndpointSlice{{
			Metadata:    model.ObjectMeta{Name: "dns-slice", Namespace: "prod", Labels: map[string]string{ServiceNameLabel: "dns"}},
			AddressType: "IPv4",
			Ports:       []model.EndpointPort{{Name: "dns", Protocol: "UDP", Port: 5353}},
			Endpoints:   []model.Endpoint{{Addresses: []string{"10.14.0.3"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}}},
		}},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "udp-route", Namespace: "prod"},
			Spec: model.HTTPRouteSpec{
				Rules: []model.HTTPRouteRule{{BackendRefs: []model.HTTPBackendRef{{Name: "dns", Port: 53}}}},
			},
		}},
	}
	udpRes, err := Translate(udpOnlySnap)
	if err != nil {
		t.Fatalf("Translate(udpOnlySnap) failed: %v", err)
	}
	if !udpRes.HasRefErrors() || udpRes.HTTPRouteStatuses[0].Reason != ReasonBackendNotFound {
		t.Fatalf("expected UDP-only Service rejected with BackendNotFound, got %+v", udpRes.HTTPRouteStatuses)
	}
	if strings.Contains(udpRes.RutSource, "10.14.0.3") {
		t.Fatalf("UDP endpoint must not be emitted:\n%s", udpRes.RutSource)
	}

	// EndpointSlice-only snapshot with only a UDP port must also be rejected.
	udpSliceOnlySnap := &model.ClusterSnapshot{
		EndpointSlices: udpOnlySnap.EndpointSlices,
		HTTPRoutes:     udpOnlySnap.HTTPRoutes,
	}
	udpSliceRes, err := Translate(udpSliceOnlySnap)
	if err != nil {
		t.Fatalf("Translate(udpSliceOnlySnap) failed: %v", err)
	}
	if !udpSliceRes.HasRefErrors() || udpSliceRes.HTTPRouteStatuses[0].Reason != ReasonBackendNotFound {
		t.Fatalf("expected UDP-only EndpointSlice rejected with BackendNotFound, got %+v", udpSliceRes.HTTPRouteStatuses)
	}

	// Ingress named defaultBackend port lookup must skip non-TCP ports.
	ingSnap := &model.ClusterSnapshot{
		Services: []model.Service{{
			Metadata: model.ObjectMeta{Name: "svc", Namespace: "web"},
			Spec: model.ServiceSpec{
				Ports: []model.ServicePort{
					{Name: "web", Protocol: "UDP", Port: 90, TargetPort: model.IntOrString{IntVal: 9090}},
					{Name: "web", Protocol: "TCP", Port: 80, TargetPort: model.IntOrString{IntVal: 8080}},
				},
			},
		}},
		EndpointSlices: []model.EndpointSlice{{
			Metadata:    model.ObjectMeta{Name: "svc-slice", Namespace: "web", Labels: map[string]string{ServiceNameLabel: "svc"}},
			AddressType: "IPv4",
			Ports: []model.EndpointPort{
				{Name: "web", Protocol: "UDP", Port: 9090},
				{Name: "web", Protocol: "TCP", Port: 8080},
			},
			Endpoints: []model.Endpoint{{Addresses: []string{"10.14.0.4"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}}},
		}},
		Ingresses: []model.Ingress{{
			Metadata: model.ObjectMeta{Name: "ing", Namespace: "web"},
			Spec: model.IngressSpec{
				DefaultBackend: &model.IngressBackend{
					Service: &model.IngressServiceBackend{
						Name: "svc",
						Port: model.ServiceBackendPort{Name: "web"},
					},
				},
			},
		}},
	}
	ingRes, err := Translate(ingSnap)
	if err != nil {
		t.Fatalf("Translate(ingSnap) failed: %v", err)
	}
	if len(ingRes.OrderedBackends) != 1 || ingRes.OrderedBackends[0].Key.Port != 80 ||
		len(ingRes.OrderedBackends[0].IPv4Endpoints) != 1 || ingRes.OrderedBackends[0].IPv4Endpoints[0] != "10.14.0.4:8080" {
		t.Fatalf("expected Ingress named port to resolve TCP 80 -> 8080, got %+v", ingRes.OrderedBackends)
	}
}

func TestDescendantPathFallbackFromLessSpecificHostScopes(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "host-root-svc", 8080, "10.15.0.1"),
			makeEndpointSlice("default", "global-exact-svc", 8080, "10.15.0.2"),
			makeEndpointSlice("default", "wild-v1-svc", 8080, "10.15.0.3"),
			makeEndpointSlice("default", "global-root-svc", 8080, "10.15.0.4"),
			makeEndpointSlice("default", "host-get-m-svc", 8080, "10.15.0.5"),
			makeEndpointSlice("default", "global-m-svc", 8080, "10.15.0.6"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "host-root", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"api.example.com"},
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{
							Path:    &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"},
							Headers: []model.HTTPHeaderMatch{{Type: "Exact", Name: "X-Flag", Value: "1"}},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "host-root-svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "global-exact", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/api"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "global-exact-svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "wild-v1", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"*.example.com"},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/v1"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "wild-v1-svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "global-root", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "global-root-svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "host-get-m", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"api.example.com"},
					Rules: []model.HTTPRouteRule{{
						Matches: []model.HTTPRouteMatch{{
							Path:   &model.HTTPPathMatch{Type: "Exact", Value: "/m"},
							Method: "GET",
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "host-get-m-svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "global-m", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/m"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "global-m-svc", Port: 8080}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}

	hostRootFwd := "return forward(svc_" + itoaUint32(res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "host-root-svc", Port: 8080}]) + ", load_balance: .roundRobin)"
	globalExactFwd := "return forward(svc_" + itoaUint32(res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "global-exact-svc", Port: 8080}]) + ", load_balance: .roundRobin)"
	wildV1Fwd := "return forward(svc_" + itoaUint32(res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "wild-v1-svc", Port: 8080}]) + ", load_balance: .roundRobin)"
	globalRootFwd := "return forward(svc_" + itoaUint32(res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "global-root-svc", Port: 8080}]) + ", load_balance: .roundRobin)"
	hostGetMFwd := "return forward(svc_" + itoaUint32(res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "host-get-m-svc", Port: 8080}]) + ", load_balance: .roundRobin)"
	globalMFwd := "return forward(svc_" + itoaUint32(res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "global-m-svc", Port: 8080}]) + ", load_balance: .roundRobin)"

	extractBlock := func(marker string) string {
		start := strings.Index(res.RutSource, marker)
		if start < 0 {
			t.Fatalf("missing route block %s:\n%s", marker, res.RutSource)
		}
		end := strings.Index(res.RutSource[start:], "\n}\n")
		if end < 0 {
			t.Fatalf("unterminated route block %s:\n%s", marker, res.RutSource[start:])
		}
		return res.RutSource[start : start+end+2]
	}

	// Materialized @host("api.example.com") route "/api" must evaluate hostname-specific
	// host / before falling back to global Exact /api and global /.
	apiBlock := extractBlock(`@host("api.example.com") route "/api" {`)
	hostIdx := strings.Index(apiBlock, hostRootFwd)
	exactIdx := strings.Index(apiBlock, globalExactFwd)
	rootIdx := strings.Index(apiBlock, globalRootFwd)
	if hostIdx < 0 || exactIdx < 0 || rootIdx < 0 || !(hostIdx < exactIdx && exactIdx < rootIdx) {
		t.Fatalf("expected host / -> global Exact /api -> global / order:\n%s", apiBlock)
	}
	if !strings.Contains(apiBlock, `if req.pathOnly == "/api" {`) || strings.Contains(apiBlock, "return 404") {
		t.Fatalf("materialized /api block missing pathOnly guard or returned 404:\n%s", apiBlock)
	}

	// Materialized @host("api.example.com") route "/v1" must evaluate guarded host /
	// before falling back to unconditional wildcard /v1.
	v1Block := extractBlock(`@host("api.example.com") route "/v1" {`)
	v1HostIdx := strings.Index(v1Block, hostRootFwd)
	v1WildIdx := strings.Index(v1Block, wildV1Fwd)
	if v1HostIdx < 0 || v1WildIdx < 0 || !(v1HostIdx < v1WildIdx) || strings.Contains(v1Block, "return 404") {
		t.Fatalf("expected guarded host / -> wildcard /v1 order:\n%s", v1Block)
	}

	// Direct @host("api.example.com") GET Exact /m must collapse with global methodless Exact /m,
	// preferring more-specific host matches (host GET Exact /m -> host /) before global Exact /m.
	if strings.Contains(res.RutSource, `@host("api.example.com") route GET "/m"`) {
		t.Fatalf("expected /m to collapse into methodless handler:\n%s", res.RutSource)
	}
	mBlock := extractBlock(`@host("api.example.com") route "/m" {`)
	mGetIdx := strings.Index(mBlock, hostGetMFwd)
	mRootIdx := strings.Index(mBlock, hostRootFwd)
	mGlobalIdx := strings.Index(mBlock, globalMFwd)
	if mGetIdx < 0 || mRootIdx < 0 || mGlobalIdx < 0 || !(mGetIdx < mRootIdx && mRootIdx < mGlobalIdx) {
		t.Fatalf("expected host GET Exact /m -> host / -> global Exact /m order:\n%s", mBlock)
	}
}

func TestUnconditionalHostRouteBeatsGlobalExactDescendant(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "host-svc", 8080, "10.17.0.1"),
			makeEndpointSlice("default", "global-exact-svc", 8080, "10.17.0.2"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "host-root", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"api.example.com"},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "host-svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "global-exact", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/api"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "global-exact-svc", Port: 8080}},
					}},
				},
			},
		},
	}
	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	hostFwd := "return forward(svc_" + itoaUint32(res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "host-svc", Port: 8080}]) + ", load_balance: .roundRobin)"
	globalExactFwd := "return forward(svc_" + itoaUint32(res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "global-exact-svc", Port: 8080}]) + ", load_balance: .roundRobin)"

	start := strings.Index(res.RutSource, `@host("api.example.com") route "/api" {`)
	if start < 0 {
		t.Fatalf("missing @host(\"api.example.com\") route \"/api\":\n%s", res.RutSource)
	}
	end := strings.Index(res.RutSource[start:], "\n}\n")
	block := res.RutSource[start : start+end+2]
	if !strings.Contains(block, hostFwd) || strings.Contains(block, globalExactFwd) {
		t.Fatalf("unconditional host route must beat hostless Exact /api:\n%s", block)
	}
}

func TestGeneratedStatementLimits(t *testing.T) {
	makeHeaders := func(n int) []model.HTTPHeader {
		out := make([]model.HTTPHeader, n)
		for i := 0; i < n; i++ {
			out[i] = model.HTTPHeader{Name: "X-H-" + itoaUint32(uint32(i)), Value: "v"}
		}
		return out
	}
	makeSnap := func(pathType, pathValue string, setCount int, redirect bool) *model.ClusterSnapshot {
		filters := []model.HTTPRouteFilter{{
			Type:                  "RequestHeaderModifier",
			RequestHeaderModifier: &model.HTTPHeaderFilter{Set: makeHeaders(setCount)},
		}}
		var backends []model.HTTPBackendRef
		if redirect {
			filters = append(filters, model.HTTPRouteFilter{
				Type:            "RequestRedirect",
				RequestRedirect: &model.HTTPRequestRedirect{Scheme: "https"},
			})
		} else {
			backends = []model.HTTPBackendRef{{Name: "svc", Port: 8080}}
		}
		return &model.ClusterSnapshot{
			EndpointSlices: []model.EndpointSlice{makeEndpointSlice("default", "svc", 8080, "10.18.0.1")},
			HTTPRoutes: []model.HTTPRoute{{
				Metadata: model.ObjectMeta{Name: "hdr-route", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: pathType, Value: pathValue}}},
						Filters:     filters,
						BackendRefs: backends,
					}},
				},
			}},
		}
	}

	// Conditional Exact /api block: 7 req.set + return forward = 8 (allowed).
	if _, err := Translate(makeSnap("Exact", "/api", 7, false)); err != nil {
		t.Fatalf("expected 7 req.set + forward (8 stmts) in conditional block to succeed, got: %v", err)
	}
	// Conditional Exact /api block: 8 req.set + return forward = 9 > 8 (rejected).
	if _, err := Translate(makeSnap("Exact", "/api", 8, false)); err == nil || !strings.Contains(err.Error(), "9") || !strings.Contains(err.Error(), "8") {
		t.Fatalf("expected 8 req.set + forward (9 stmts) in conditional block to fail with limit error, got: %v", err)
	}

	// Conditional Exact /api redirect emits top-level guards + direct Response
	// terminator (never inside an `if` block), and skips dead req.set mutations.
	redirRes, err := Translate(makeSnap("Exact", "/api", 3, true))
	if err != nil {
		t.Fatalf("expected conditional Exact /api redirect to succeed, got: %v", err)
	}
	if strings.Contains(redirRes.RutSource, `if req.pathOnly == "/api"`) {
		t.Fatalf("conditional redirect must use top-level guard rather than if block:\n%s", redirRes.RutSource)
	}
	if !strings.Contains(redirRes.RutSource, `guard req.pathOnly == "/api" else { return 404 }`) {
		t.Fatalf("conditional redirect missing top-level guard:\n%s", redirRes.RutSource)
	}

	// Unconditional PathPrefix / route body uses MaxRouteStatements (20): 8+1=9 allowed, 20+1=21 rejected.
	if _, err := Translate(makeSnap("PathPrefix", "/", 8, false)); err != nil {
		t.Fatalf("expected unconditional 8 req.set + forward (9 route stmts) to succeed, got: %v", err)
	}
	if _, err := Translate(makeSnap("PathPrefix", "/", 20, false)); err == nil || !strings.Contains(err.Error(), "21") || !strings.Contains(err.Error(), "20") {
		t.Fatalf("expected unconditional 20 req.set + forward (21 route stmts) to fail with limit error, got: %v", err)
	}

	// Route with 10 conditional rules (8 guards + nested if/else) succeeds;
	// 11 conditional rules requires 9 guards > MaxRouteGuards (8) and fails closed.
	makeMultiRuleSnap := func(n int) *model.ClusterSnapshot {
		rules := make([]model.HTTPRouteRule, n)
		for i := 0; i < n; i++ {
			rules[i] = model.HTTPRouteRule{
				Matches: []model.HTTPRouteMatch{{
					Path:    &model.HTTPPathMatch{Type: "PathPrefix", Value: "/multi"},
					Headers: []model.HTTPHeaderMatch{{Type: "Exact", Name: "X-R", Value: itoaUint32(uint32(i))}},
				}},
				BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
			}
		}
		return &model.ClusterSnapshot{
			EndpointSlices: []model.EndpointSlice{makeEndpointSlice("default", "svc", 8080, "10.18.0.1")},
			HTTPRoutes: []model.HTTPRoute{{
				Metadata: model.ObjectMeta{Name: "multi-rule", Namespace: "default"},
				Spec:     model.HTTPRouteSpec{Rules: rules},
			}},
		}
	}
	if _, err := Translate(makeMultiRuleSnap(10)); err != nil {
		t.Fatalf("expected 10 conditional rules (8 guards + nested if/else) to succeed, got: %v", err)
	}
	if _, err := Translate(makeMultiRuleSnap(11)); err == nil || !strings.Contains(err.Error(), "9") || !strings.Contains(err.Error(), "8") {
		t.Fatalf("expected 11 conditional rules (9 guards > 8) to fail with guard limit error, got: %v", err)
	}
}

func TestNamedServicePortDoesNotFallbackToUnrelatedNumericPort(t *testing.T) {
	svc := &model.Service{
		Metadata: model.ObjectMeta{Name: "web", Namespace: "prod"},
		Spec: model.ServiceSpec{
			Ports: []model.ServicePort{
				{Name: "frontend", Port: 80, TargetPort: model.IntOrString{StrVal: "http"}},
				{Name: "metrics", Port: 81, TargetPort: model.IntOrString{StrVal: "metrics"}},
				{Name: "alt", Port: 82, TargetPort: model.IntOrString{IntVal: 8080}},
				{Port: 83},
			},
		},
	}
	metricsSlice := model.EndpointSlice{
		Metadata:    model.ObjectMeta{Name: "web-slice", Namespace: "prod", Labels: map[string]string{ServiceNameLabel: "web"}},
		AddressType: "IPv4",
		Ports:       []model.EndpointPort{{Name: "metrics", Port: 80}},
		Endpoints:   []model.Endpoint{{Addresses: []string{"10.16.0.1"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}}},
	}

	if port, ok := model.ResolveEndpointSlicePort(metricsSlice, svc, 80); ok || port != 0 {
		t.Fatalf("named ServicePort frontend:80 must not match unrelated metrics:80, got (%d, %v)", port, ok)
	}

	metrics8080Slice := model.EndpointSlice{
		Metadata:    metricsSlice.Metadata,
		AddressType: "IPv4",
		Ports:       []model.EndpointPort{{Name: "metrics", Port: 8080}},
		Endpoints:   metricsSlice.Endpoints,
	}
	if port, ok := model.ResolveEndpointSlicePort(metrics8080Slice, svc, 82); ok || port != 0 {
		t.Fatalf("named ServicePort alt:82 must not match unrelated metrics:8080, got (%d, %v)", port, ok)
	}

	metrics83Slice := model.EndpointSlice{
		Metadata:    metricsSlice.Metadata,
		AddressType: "IPv4",
		Ports:       []model.EndpointPort{{Name: "metrics", Port: 83}},
		Endpoints:   metricsSlice.Endpoints,
	}
	if port, ok := model.ResolveEndpointSlicePort(metrics83Slice, svc, 83); ok || port != 0 {
		t.Fatalf("unnamed ServicePort 83 must not match named metrics:83, got (%d, %v)", port, ok)
	}

	unnamedSlice := model.EndpointSlice{
		Metadata:    metricsSlice.Metadata,
		AddressType: "IPv4",
		Ports:       []model.EndpointPort{{Port: 83}},
		Endpoints:   metricsSlice.Endpoints,
	}
	if port, ok := model.ResolveEndpointSlicePort(unnamedSlice, svc, 83); !ok || port != 83 {
		t.Fatalf("unnamed ServicePort 83 should match unnamed EndpointPort 83, got (%d, %v)", port, ok)
	}

	// End-to-end translation must emit 503 (no ready frontend endpoints) instead of routing to metrics:80.
	snap := &model.ClusterSnapshot{
		Services:       []model.Service{*svc},
		EndpointSlices: []model.EndpointSlice{metricsSlice},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "frontend", Namespace: "prod"},
			Spec: model.HTTPRouteSpec{
				Rules: []model.HTTPRouteRule{{
					Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
					BackendRefs: []model.HTTPBackendRef{{Name: "web", Port: 80}},
				}},
			},
		}},
	}
	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if res.HasRefErrors() {
		t.Fatalf("expected Service frontend:80 to pass ref check, got %+v", res.HTTPRouteStatuses)
	}
	if strings.Contains(res.RutSource, "10.16.0.1:80") || !strings.Contains(res.RutSource, "return 503") {
		t.Fatalf("expected 503 instead of misrouting frontend:80 to metrics 10.16.0.1:80:\n%s", res.RutSource)
	}
}

func TestPathOnlyRedirectAnchoredToOriginalAuthority(t *testing.T) {
	snap8080 := &model.ClusterSnapshot{
		Gateways: []model.Gateway{{
			Metadata: model.ObjectMeta{Name: "gw", Namespace: "default"},
			Spec: model.GatewaySpec{
				Listeners: []model.Listener{{Name: "http", Port: 8080, Protocol: "HTTP"}},
			},
		}},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "path-redirects", Namespace: "default"},
			Spec: model.HTTPRouteSpec{
				ParentRefs: []model.ParentReference{{Name: "gw"}},
				Rules: []model.HTTPRouteRule{
					{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/old"}}},
						Filters: []model.HTTPRouteFilter{{
							Type: "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{
								Path: &model.HTTPPathModifier{Type: "ReplacePrefixMatch", ReplacePrefixMatch: "/"},
							},
						}},
					},
					{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/static"}}},
						Filters: []model.HTTPRouteFilter{{
							Type: "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{
								Path: &model.HTTPPathModifier{Type: "ReplaceFullPath", ReplaceFullPath: "//attacker.example/path"},
							},
						}},
					},
				},
			},
		}},
	}

	res8080, err := Translate(snap8080)
	if err != nil {
		t.Fatalf("Translate(snap8080) failed: %v", err)
	}
	for _, want := range []string{
		`guard let rawRedirectHost = req.host else { return 400 }`,
		`guard let redirectHost = redirectAuthorityHost(rawRedirectHost) else { return 400 }`,
		`resp.set("Location", "http://" + redirectHost + ":8080" + replacePathPrefix(req.path, req.pathOnly, "/old", "/old/", "/"))`,
		`resp.set("Location", "http://" + redirectHost + ":8080" + appendQuery("//attacker.example/path", req.queryString.or("")))`,
	} {
		if !strings.Contains(res8080.RutSource, want) {
			t.Errorf("generated .rut missing %q:\n%s", want, res8080.RutSource)
		}
	}

	// Verify /old//attacker.example/path remains pinned to the original authority.
	replaced := applyPrefixPlanModel("/old", "/", "/old//attacker.example/path")
	host, ok := evalRedirectAuthorityHostModel("app.example.com:8080")
	if !ok {
		t.Fatal("expected valid authority host")
	}
	loc := "http://" + host + ":8080" + replaced
	if loc != "http://app.example.com:8080//attacker.example/path" {
		t.Fatalf("unexpected Location: %q", loc)
	}

	// On standard listener port 80, omit :80 while still anchoring to http:// + redirectHost.
	snap80 := &model.ClusterSnapshot{
		Gateways: []model.Gateway{{
			Metadata: model.ObjectMeta{Name: "gw", Namespace: "default"},
			Spec: model.GatewaySpec{
				Listeners: []model.Listener{{Name: "http", Port: 80, Protocol: "HTTP"}},
			},
		}},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "path-redirect", Namespace: "default"},
			Spec: model.HTTPRouteSpec{
				ParentRefs: []model.ParentReference{{Name: "gw"}},
				Rules: []model.HTTPRouteRule{{
					Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/old"}}},
					Filters: []model.HTTPRouteFilter{{
						Type: "RequestRedirect",
						RequestRedirect: &model.HTTPRequestRedirect{
							Path: &model.HTTPPathModifier{Type: "ReplacePrefixMatch", ReplacePrefixMatch: "/"},
						},
					}},
				}},
			},
		}},
	}
	res80, err := Translate(snap80)
	if err != nil {
		t.Fatalf("Translate(snap80) failed: %v", err)
	}
	want80 := `resp.set("Location", "http://" + redirectHost + replacePathPrefix(req.path, req.pathOnly, "/old", "/old/", "/"))`
	if !strings.Contains(res80.RutSource, want80) {
		t.Fatalf("expected %q on listener port 80:\n%s", want80, res80.RutSource)
	}
}

func TestUnnamedServicePortWithNamedTargetPort(t *testing.T) {
	svc := &model.Service{
		Metadata: model.ObjectMeta{Name: "web", Namespace: "prod"},
		Spec: model.ServiceSpec{
			Ports: []model.ServicePort{
				{Port: 80, TargetPort: model.IntOrString{StrVal: "http"}},
			},
		},
	}
	unnamedSlice := model.EndpointSlice{
		Metadata:    model.ObjectMeta{Name: "web-slice", Namespace: "prod", Labels: map[string]string{ServiceNameLabel: "web"}},
		AddressType: "IPv4",
		Ports:       []model.EndpointPort{{Port: 8080}},
		Endpoints:   []model.Endpoint{{Addresses: []string{"10.19.0.1"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}}},
	}

	if port, ok := model.ResolveEndpointSlicePort(unnamedSlice, svc, 80); !ok || port != 8080 {
		t.Fatalf("unnamed ServicePort 80 with targetPort=http should resolve unnamed EndpointPort 8080, got (%d, %v)", port, ok)
	}

	mixedProtoSlice := model.EndpointSlice{
		Metadata:    unnamedSlice.Metadata,
		AddressType: "IPv4",
		Ports: []model.EndpointPort{
			{Protocol: "UDP", Port: 9090},
			{Protocol: "TCP", Port: 8080},
		},
		Endpoints: unnamedSlice.Endpoints,
	}
	if port, ok := model.ResolveEndpointSlicePort(mixedProtoSlice, svc, 80); !ok || port != 8080 {
		t.Fatalf("should skip UDP and resolve single unnamed TCP EndpointPort 8080, got (%d, %v)", port, ok)
	}

	ambiguousSlice := model.EndpointSlice{
		Metadata:    unnamedSlice.Metadata,
		AddressType: "IPv4",
		Ports:       []model.EndpointPort{{Port: 8080}, {Port: 8081}},
		Endpoints:   unnamedSlice.Endpoints,
	}
	if port, ok := model.ResolveEndpointSlicePort(ambiguousSlice, svc, 80); ok || port != 0 {
		t.Fatalf("multiple unnamed TCP EndpointPorts must fail closed, got (%d, %v)", port, ok)
	}

	metricsSlice := model.EndpointSlice{
		Metadata:    unnamedSlice.Metadata,
		AddressType: "IPv4",
		Ports:       []model.EndpointPort{{Name: "metrics", Port: 80}},
		Endpoints:   unnamedSlice.Endpoints,
	}
	if port, ok := model.ResolveEndpointSlicePort(metricsSlice, svc, 80); ok || port != 0 {
		t.Fatalf("unnamed ServicePort must not match named metrics:80, got (%d, %v)", port, ok)
	}

	snap := &model.ClusterSnapshot{
		Services:       []model.Service{*svc},
		EndpointSlices: []model.EndpointSlice{unnamedSlice},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "web", Namespace: "prod"},
			Spec: model.HTTPRouteSpec{
				Rules: []model.HTTPRouteRule{{
					Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
					BackendRefs: []model.HTTPBackendRef{{Name: "web", Port: 80}},
				}},
			},
		}},
	}
	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	if res.HasRefErrors() {
		t.Fatalf("expected HasRefErrors=false, got %+v", res.HTTPRouteStatuses)
	}
	if !strings.Contains(res.RutSource, `"10.19.0.1:8080"`) || strings.Contains(res.RutSource, "return 503") {
		t.Fatalf("expected upstream 10.19.0.1:8080 instead of 503:\n%s", res.RutSource)
	}
}

func TestExactAncestorMaterializesDescendantFallback(t *testing.T) {
	snap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "host-api-svc", 8080, "10.20.0.1"),
			makeEndpointSlice("default", "global-users-svc", 8080, "10.20.0.2"),
		},
		HTTPRoutes: []model.HTTPRoute{
			{
				Metadata: model.ObjectMeta{Name: "host-api", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Hostnames: []string{"api.example.com"},
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/api"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "host-api-svc", Port: 8080}},
					}},
				},
			},
			{
				Metadata: model.ObjectMeta{Name: "global-users", Namespace: "default"},
				Spec: model.HTTPRouteSpec{
					Rules: []model.HTTPRouteRule{{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/api/users"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "global-users-svc", Port: 8080}},
					}},
				},
			},
		},
	}

	res, err := Translate(snap)
	if err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	hostAPIFwd := "return forward(svc_" + itoaUint32(res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "host-api-svc", Port: 8080}]) + ", load_balance: .roundRobin)"
	globalUsersFwd := "return forward(svc_" + itoaUint32(res.UpstreamIDs[model.BackendKey{Namespace: "default", Service: "global-users-svc", Port: 8080}]) + ", load_balance: .roundRobin)"

	start := strings.Index(res.RutSource, `@host("api.example.com") route "/api/users" {`)
	if start < 0 {
		t.Fatalf("missing materialized @host(\"api.example.com\") route \"/api/users\":\n%s", res.RutSource)
	}
	end := strings.Index(res.RutSource[start:], "\n}\n")
	block := res.RutSource[start : start+end+2]
	if !strings.Contains(block, `if req.pathOnly == "/api/users" {`) || !strings.Contains(block, globalUsersFwd) {
		t.Fatalf("materialized /api/users block missing guarded global Exact /api/users:\n%s", block)
	}
	if strings.Contains(block, hostAPIFwd) {
		t.Fatalf("Exact /api ancestor must not match /api/users:\n%s", block)
	}
}

func TestGuardedRedirectUsesDirectRouteTerminator(t *testing.T) {
	// 1. Exact /old + RequestRedirect to new.example.com (no fallback -> return 404).
	exactSnap := &model.ClusterSnapshot{
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "exact-redir", Namespace: "default"},
			Spec: model.HTTPRouteSpec{
				Rules: []model.HTTPRouteRule{{
					Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/old"}}},
					Filters: []model.HTTPRouteFilter{{
						Type: "RequestRedirect",
						RequestRedirect: &model.HTTPRequestRedirect{
							Scheme:   "https",
							Hostname: "new.example.com",
						},
					}},
				}},
			},
		}},
	}
	exactRes, err := Translate(exactSnap)
	if err != nil {
		t.Fatalf("Translate(exactSnap) failed: %v", err)
	}
	for _, want := range []string{
		`route "/old" {`,
		`    guard req.pathOnly == "/old" else { return 404 }`,
		`    let resp = response(302)`,
		`    resp.set("Location", "https://new.example.com" + req.path)`,
		`    return resp`,
	} {
		if !strings.Contains(exactRes.RutSource, want) {
			t.Errorf("exact redirect missing %q:\n%s", want, exactRes.RutSource)
		}
	}
	if strings.Contains(exactRes.RutSource, `if req.pathOnly == "/old"`) {
		t.Fatalf("redirect Response builder must not be placed inside an if block:\n%s", exactRes.RutSource)
	}

	// 2. Exact /old + scheme-only https redirect + unconditional "/" fallback.
	fallbackSnap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{makeEndpointSlice("default", "svc", 8080, "10.21.0.1")},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "redir-with-fallback", Namespace: "default"},
			Spec: model.HTTPRouteSpec{
				Rules: []model.HTTPRouteRule{
					{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/old"}}},
						Filters: []model.HTTPRouteFilter{{
							Type:            "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{Scheme: "https"},
						}},
					},
					{
						Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					},
				},
			},
		}},
	}
	fbRes, err := Translate(fallbackSnap)
	if err != nil {
		t.Fatalf("Translate(fallbackSnap) failed: %v", err)
	}
	start := strings.Index(fbRes.RutSource, `route "/old" {`)
	end := strings.Index(fbRes.RutSource[start:], "\n}\n")
	block := fbRes.RutSource[start : start+end+2]
	wantGuard := `    guard req.pathOnly == "/old" else { return forward(svc_1, load_balance: .roundRobin) }`
	if !strings.Contains(block, wantGuard) ||
		!strings.Contains(block, `    guard let rawRedirectHost = req.host else { return 400 }`) ||
		!strings.Contains(block, `    return resp`) {
		t.Fatalf("unexpected guarded redirect block with fallback:\n%s", block)
	}

	// 3. Preceding higher-specificity non-redirect rule + conditional redirect + conditional fallback.
	mixedSnap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{makeEndpointSlice("default", "svc", 8080, "10.21.0.2")},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "mixed-redir", Namespace: "default"},
			Spec: model.HTTPRouteSpec{
				Rules: []model.HTTPRouteRule{
					{
						Matches: []model.HTTPRouteMatch{{
							Path:    &model.HTTPPathMatch{Type: "Exact", Value: "/old"},
							Headers: []model.HTTPHeaderMatch{{Type: "Exact", Name: "X-Bypass", Value: "1"}},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					},
					{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/old"}}},
						Filters: []model.HTTPRouteFilter{{
							Type:            "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{Scheme: "https", Hostname: "new.example.com"},
						}},
					},
					{
						Matches: []model.HTTPRouteMatch{{
							Path:    &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"},
							Headers: []model.HTTPHeaderMatch{{Type: "Exact", Name: "X-Alt", Value: "1"}},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					},
				},
			},
		}},
	}
	mixedRes, err := Translate(mixedSnap)
	if err != nil {
		t.Fatalf("Translate(mixedSnap) failed: %v", err)
	}
	mStart := strings.Index(mixedRes.RutSource, `route "/old" {`)
	mEnd := strings.Index(mixedRes.RutSource[mStart:], "\n}\n")
	mBlock := mixedRes.RutSource[mStart : mStart+mEnd+2]
	if !strings.Contains(mBlock, `guard !(req.pathOnly == "/old" && req.header("X-Bypass") != nil && req.header("X-Bypass").or("") == "1") else { return forward(svc_1, load_balance: .roundRobin) }`) ||
		!strings.Contains(mBlock, `guard req.pathOnly == "/old" else { if req.header("X-Alt") != nil && req.header("X-Alt").or("") == "1" { return forward(svc_1, load_balance: .roundRobin) } else { return 404 } }`) {
		t.Fatalf("unexpected mixed guarded redirect block:\n%s", mBlock)
	}

	// 4. Multiple RequestRedirect rules in the same route handler must fail closed.
	multiRedirSnap := &model.ClusterSnapshot{
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "multi-redir", Namespace: "default"},
			Spec: model.HTTPRouteSpec{
				Rules: []model.HTTPRouteRule{
					{
						Matches: []model.HTTPRouteMatch{{
							Path:    &model.HTTPPathMatch{Type: "Exact", Value: "/old"},
							Headers: []model.HTTPHeaderMatch{{Type: "Exact", Name: "X-A", Value: "1"}},
						}},
						Filters: []model.HTTPRouteFilter{{
							Type:            "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{Scheme: "https", Hostname: "a.example.com"},
						}},
					},
					{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/old"}}},
						Filters: []model.HTTPRouteFilter{{
							Type:            "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{Scheme: "https", Hostname: "b.example.com"},
						}},
					},
				},
			},
		}},
	}
	if _, err := Translate(multiRedirSnap); err == nil || !strings.Contains(err.Error(), "multiple RequestRedirect") {
		t.Fatalf("expected fail-closed error for multiple RequestRedirect rules in one route, got: %v", err)
	}

	// 5. Non-redirect RequestHeaderModifier fallback combined with conditional RequestRedirect fails closed.
	hdrFallbackSnap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{makeEndpointSlice("default", "svc", 8080, "10.21.0.3")},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "hdr-fallback", Namespace: "default"},
			Spec: model.HTTPRouteSpec{
				Rules: []model.HTTPRouteRule{
					{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/old"}}},
						Filters: []model.HTTPRouteFilter{{
							Type:            "RequestRedirect",
							RequestRedirect: &model.HTTPRequestRedirect{Scheme: "https", Hostname: "new.example.com"},
						}},
					},
					{
						Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
						Filters: []model.HTTPRouteFilter{{
							Type:                  "RequestHeaderModifier",
							RequestHeaderModifier: &model.HTTPHeaderFilter{Set: []model.HTTPHeader{{Name: "X-Added", Value: "1"}}},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					},
				},
			},
		}},
	}
	if _, err := Translate(hdrFallbackSnap); err == nil || !strings.Contains(err.Error(), "RequestHeaderModifier") {
		t.Fatalf("expected fail-closed error for RequestHeaderModifier fallback with conditional RequestRedirect, got: %v", err)
	}
}

func TestCompleteTerminalBranchesForNonRedirectConditions(t *testing.T) {
	// 1. Single conditional Exact /api emits explicit if / else { return 404 }.
	singleSnap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{makeEndpointSlice("default", "svc", 8080, "10.22.0.1")},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "single-exact", Namespace: "default"},
			Spec: model.HTTPRouteSpec{
				Rules: []model.HTTPRouteRule{{
					Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "Exact", Value: "/api"}}},
					BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
				}},
			},
		}},
	}
	singleRes, err := Translate(singleSnap)
	if err != nil {
		t.Fatalf("Translate(singleSnap) failed: %v", err)
	}
	wantSingle := `route "/api" {
    if req.pathOnly == "/api" {
        return forward(svc_1, load_balance: .roundRobin)
    } else {
        return 404
    }
}`
	if !strings.Contains(singleRes.RutSource, wantSingle) {
		t.Fatalf("expected explicit if/else block:\n%s\ngot:\n%s", wantSingle, singleRes.RutSource)
	}

	// 2. Two conditionals emit nested if / else { if / else { return 404 } }.
	twoSnap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{
			makeEndpointSlice("default", "svc-a", 8080, "10.22.0.2"),
			makeEndpointSlice("default", "svc-b", 8080, "10.22.0.3"),
		},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "two-conds", Namespace: "default"},
			Spec: model.HTTPRouteSpec{
				Rules: []model.HTTPRouteRule{
					{
						Matches: []model.HTTPRouteMatch{{
							Path:   &model.HTTPPathMatch{Type: "PathPrefix", Value: "/two"},
							Method: "GET",
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc-a", Port: 8080}},
					},
					{
						Matches: []model.HTTPRouteMatch{{
							Path:    &model.HTTPPathMatch{Type: "PathPrefix", Value: "/two"},
							Headers: []model.HTTPHeaderMatch{{Type: "Exact", Name: "X-Role", Value: "admin"}},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc-b", Port: 8080}},
					},
				},
			},
		}},
	}
	twoRes, err := Translate(twoSnap)
	if err != nil {
		t.Fatalf("Translate(twoSnap) failed: %v", err)
	}
	start := strings.Index(twoRes.RutSource, `route "/two" {`)
	end := strings.Index(twoRes.RutSource[start:], "\n}\n")
	twoBlock := twoRes.RutSource[start : start+end+2]
	if !strings.Contains(twoBlock, "} else {\n        if req.header(\"X-Role\")") ||
		!strings.Contains(twoBlock, "        } else {\n            return 404\n        }") {
		t.Fatalf("expected nested if / else { if / else { return 404 } }:\n%s", twoBlock)
	}

	// 3. Leading rule with RequestHeaderModifier requiring a guard fails closed.
	hdrGuardSnap := &model.ClusterSnapshot{
		EndpointSlices: []model.EndpointSlice{makeEndpointSlice("default", "svc", 8080, "10.22.0.4")},
		HTTPRoutes: []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "hdr-guard", Namespace: "default"},
			Spec: model.HTTPRouteSpec{
				Rules: []model.HTTPRouteRule{
					{
						Matches: []model.HTTPRouteMatch{{
							Path:    &model.HTTPPathMatch{Type: "PathPrefix", Value: "/h"},
							Headers: []model.HTTPHeaderMatch{{Type: "Exact", Name: "X-A", Value: "1"}},
						}},
						Filters: []model.HTTPRouteFilter{{
							Type:                  "RequestHeaderModifier",
							RequestHeaderModifier: &model.HTTPHeaderFilter{Set: []model.HTTPHeader{{Name: "X-Set", Value: "1"}}},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					},
					{
						Matches: []model.HTTPRouteMatch{{
							Path:    &model.HTTPPathMatch{Type: "PathPrefix", Value: "/h"},
							Headers: []model.HTTPHeaderMatch{{Type: "Exact", Name: "X-B", Value: "1"}},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					},
					{
						Matches: []model.HTTPRouteMatch{{
							Path:    &model.HTTPPathMatch{Type: "PathPrefix", Value: "/h"},
							Headers: []model.HTTPHeaderMatch{{Type: "Exact", Name: "X-C", Value: "1"}},
						}},
						BackendRefs: []model.HTTPBackendRef{{Name: "svc", Port: 8080}},
					},
				},
			},
		}},
	}
	if _, err := Translate(hdrGuardSnap); err == nil || !strings.Contains(err.Error(), "RequestHeaderModifier") {
		t.Fatalf("expected fail-closed error for RequestHeaderModifier in leading guarded rule, got: %v", err)
	}
}

func TestUpstreamCountLimitValidation(t *testing.T) {
	makeSnap := func(totalServices, emptyServices int) *model.ClusterSnapshot {
		snap := &model.ClusterSnapshot{}
		var rules []model.HTTPRouteRule
		for i := 0; i < totalServices; i++ {
			name := "svc-" + itoaUint32(uint32(i))
			snap.Services = append(snap.Services, model.Service{
				Metadata: model.ObjectMeta{Name: name, Namespace: "default"},
				Spec:     model.ServiceSpec{Ports: []model.ServicePort{{Port: 8080}}},
			})
			if i >= emptyServices {
				snap.EndpointSlices = append(snap.EndpointSlices, makeEndpointSlice("default", name, 8080, "10.23.0."+itoaUint32(uint32(i+1))))
			}
			rules = append(rules, model.HTTPRouteRule{
				Matches:     []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/" + name}}},
				BackendRefs: []model.HTTPBackendRef{{Name: name, Port: 8080}},
			})
		}
		snap.HTTPRoutes = []model.HTTPRoute{{
			Metadata: model.ObjectMeta{Name: "many-services", Namespace: "default"},
			Spec:     model.HTTPRouteSpec{Rules: rules},
		}}
		return snap
	}

	// 32 emitted upstreams succeeds.
	if _, err := Translate(makeSnap(32, 0)); err != nil {
		t.Fatalf("expected 32 emitted upstreams to succeed, got: %v", err)
	}
	// 33 Services where 1 has no ready endpoints (only 32 upstream declarations emitted) succeeds.
	if _, err := Translate(makeSnap(33, 1)); err != nil {
		t.Fatalf("expected 33 Services with 32 emitted upstreams to succeed, got: %v", err)
	}
	// 33 Services with 1 ready IPv4 endpoint each fails closed before output files are replaced.
	_, err := Translate(makeSnap(33, 0))
	if err == nil || !strings.Contains(err.Error(), "33") || !strings.Contains(err.Error(), "32") {
		t.Fatalf("expected 33 emitted upstreams to fail with limit error (33 > 32), got: %v", err)
	}
}

func TestRouteCountLimitValidation(t *testing.T) {
	makeRedirectSnap := func(nonRootCount int, includeGlobalRoot bool) *model.ClusterSnapshot {
		rules := make([]model.HTTPRouteRule, 0, nonRootCount+1)
		if includeGlobalRoot {
			rules = append(rules, model.HTTPRouteRule{
				Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
				Filters: []model.HTTPRouteFilter{{
					Type:            "RequestRedirect",
					RequestRedirect: &model.HTTPRequestRedirect{Scheme: "https", Hostname: "edge.example.com"},
				}},
			})
		}
		for i := 0; i < nonRootCount; i++ {
			rules = append(rules, model.HTTPRouteRule{
				Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/r-" + itoaUint32(uint32(i))}}},
				Filters: []model.HTTPRouteFilter{{
					Type:            "RequestRedirect",
					RequestRedirect: &model.HTTPRequestRedirect{Scheme: "https", Hostname: "edge.example.com"},
				}},
			})
		}
		return &model.ClusterSnapshot{
			HTTPRoutes: []model.HTTPRoute{{
				Metadata: model.ObjectMeta{Name: "many-routes", Namespace: "default"},
				Spec:     model.HTTPRouteSpec{Rules: rules},
			}},
		}
	}

	// 127 distinct non-root routes + auto root fallback = 128 handlers (allowed).
	if _, err := Translate(makeRedirectSnap(127, false)); err != nil {
		t.Fatalf("expected 127 non-root routes + root fallback (128 handlers) to succeed, got: %v", err)
	}
	// 128 distinct non-root routes + auto root fallback = 129 handlers (rejected).
	if _, err := Translate(makeRedirectSnap(128, false)); err == nil || !strings.Contains(err.Error(), "129") || !strings.Contains(err.Error(), "128") {
		t.Fatalf("expected 128 non-root routes + root fallback (129 handlers) to fail with limit error, got: %v", err)
	}
	// 127 non-root routes + explicit global root = 128 handlers with no extra fallback (allowed).
	if _, err := Translate(makeRedirectSnap(127, true)); err != nil {
		t.Fatalf("expected 127 non-root routes + explicit global root (128 handlers) to succeed, got: %v", err)
	}

	// Synthetic hostname dispatch entries pushing total over 128 must fail closed.
	// 1 host-scoped "/" + 1 global "/" + 63 global "/p-N" + 63 synthetic "@host /p-N" = 128 (allowed);
	// 64 global "/p-N" yields 130 handlers (rejected).
	makeSyntheticSnap := func(nonRootGlobalCount int) *model.ClusterSnapshot {
		snap := makeRedirectSnap(nonRootGlobalCount, true)
		snap.HTTPRoutes = append(snap.HTTPRoutes, model.HTTPRoute{
			Metadata: model.ObjectMeta{Name: "host-root", Namespace: "default"},
			Spec: model.HTTPRouteSpec{
				Hostnames: []string{"api.example.com"},
				Rules: []model.HTTPRouteRule{{
					Matches: []model.HTTPRouteMatch{{Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"}}},
					Filters: []model.HTTPRouteFilter{{
						Type:            "RequestRedirect",
						RequestRedirect: &model.HTTPRequestRedirect{Scheme: "https", Hostname: "api.example.com"},
					}},
				}},
			},
		})
		return snap
	}
	if _, err := Translate(makeSyntheticSnap(63)); err != nil {
		t.Fatalf("expected 128 total handlers including synthetic entries to succeed, got: %v", err)
	}
	if _, err := Translate(makeSyntheticSnap(64)); err == nil || !strings.Contains(err.Error(), "130") || !strings.Contains(err.Error(), "128") {
		t.Fatalf("expected 130 total handlers including synthetic entries to fail with limit error, got: %v", err)
	}
}
