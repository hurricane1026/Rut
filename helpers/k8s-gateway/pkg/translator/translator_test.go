package translator

import (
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

	// Verify generated .rut source contains expected Rut constructs.
	for _, want := range []string{
		"listen :8080",
		`route POST "/api/auth"`,
		`req.path == "/api/auth"`,
		`host == "api.example.com"`,
		`req.header("X-Tenant").or("") == "acme"`,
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

	// Both hosts sharing /api/v2 must be grouped into a single top-level route "/api/v2" block.
	if strings.Count(resA.RutSource, `route "/api/v2"`) != 1 {
		t.Fatalf("expected single grouped route \"/api/v2\" block, got:\n%s", resA.RutSource)
	}
}
