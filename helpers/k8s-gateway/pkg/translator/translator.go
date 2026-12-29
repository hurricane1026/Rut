package translator

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/model"
)

const (
	GatewayAPIGroup  = "gateway.networking.k8s.io"
	ServiceNameLabel = "kubernetes.io/service-name"

	ReasonAccepted         = "Accepted"
	ReasonResolvedRefs     = "ResolvedRefs"
	ReasonRefNotPermitted  = "RefNotPermitted"
	ReasonBackendNotFound  = "BackendNotFound"
	ReasonNoMatchingParent = "NoMatchingParent"
)

// Condition mirrors standard Kubernetes status conditions.
type Condition struct {
	Type    string `json:"type"`
	Status  string `json:"status"` // "True" or "False"
	Reason  string `json:"reason"`
	Message string `json:"message,omitempty"`
}

// ListenerStatus summarizes a Gateway listener's attached routes.
type ListenerStatus struct {
	Name           string `json:"name"`
	Port           uint16 `json:"port"`
	Protocol       string `json:"protocol"`
	AttachedRoutes int    `json:"attachedRoutes"`
}

// GatewayStatus summarizes status for a Gateway resource.
type GatewayStatus struct {
	Namespace  string           `json:"namespace"`
	Name       string           `json:"name"`
	Accepted   bool             `json:"accepted"`
	Listeners  []ListenerStatus `json:"listeners,omitempty"`
	Conditions []Condition      `json:"conditions,omitempty"`
}

// HTTPRouteStatus summarizes status for an HTTPRoute resource.
type HTTPRouteStatus struct {
	Namespace    string      `json:"namespace"`
	Name         string      `json:"name"`
	Accepted     bool        `json:"accepted"`
	ResolvedRefs bool        `json:"resolvedRefs"`
	Reason       string      `json:"reason"`
	Conditions   []Condition `json:"conditions,omitempty"`
}

// ResolvedBackend represents a validated or rejected backend target for a route rule.
type ResolvedBackend struct {
	Key        model.BackendKey `json:"key"`
	UpstreamID uint32           `json:"upstreamId,omitempty"`
	Weight     uint16           `json:"weight"`
	RefError   string           `json:"refError,omitempty"` // "", RefNotPermitted, BackendNotFound
}

// ResolvedRoute is the unified sorted IR produced from both Gateway API HTTPRoutes
// and legacy networking.k8s.io/v1 Ingress resources.
type ResolvedRoute struct {
	SourceKind      string                  `json:"sourceKind"` // "HTTPRoute" or "Ingress"
	SourceNamespace string                  `json:"sourceNamespace"`
	SourceName      string                  `json:"sourceName"`
	Hostnames       []string                `json:"hostnames,omitempty"`
	Method          string                  `json:"method,omitempty"`
	PathType        string                  `json:"pathType"` // "Exact" or "PathPrefix"
	PathValue       string                  `json:"pathValue"`
	Headers         []model.HTTPHeaderMatch `json:"headers,omitempty"`
	Filters         []model.HTTPRouteFilter `json:"filters,omitempty"`
	Backends        []ResolvedBackend       `json:"backends,omitempty"`
}

// BackendBinding binds a Kubernetes Service backend to a deterministic Rut upstream_id
// and its ready IPv4 endpoints for static .rut emission.
type BackendBinding struct {
	Key           model.BackendKey `json:"key"`
	UpstreamID    uint32           `json:"upstreamId"`
	UpstreamName  string           `json:"upstreamName"`
	IPv4Endpoints []string         `json:"ipv4Endpoints,omitempty"`
	EndpointCount int              `json:"endpointCount"`
}

// TranslationResult is the complete deterministic output of translating a ClusterSnapshot.
type TranslationResult struct {
	ListenPort        uint16                      `json:"listenPort"`
	Routes            []ResolvedRoute             `json:"routes"`
	UpstreamIDs       map[model.BackendKey]uint32 `json:"-"`
	OrderedBackends   []BackendBinding            `json:"backends"`
	GatewayStatuses   []GatewayStatus             `json:"gatewayStatuses,omitempty"`
	HTTPRouteStatuses []HTTPRouteStatus           `json:"httpRouteStatuses,omitempty"`
	RutSource         string                      `json:"-"`
	Warnings          []string                    `json:"warnings,omitempty"`
}

// HasRefErrors reports whether any HTTPRoute failed ReferenceGrant or backend resolution.
func (r *TranslationResult) HasRefErrors() bool {
	for _, st := range r.HTTPRouteStatuses {
		if !st.ResolvedRefs {
			return true
		}
	}
	return false
}

type svcKey struct {
	ns  string
	svc string
}

// Translate deterministically converts a ClusterSnapshot into unified routes,
// upstream_id assignments, Kubernetes status summaries, and valid .rut source.
func Translate(snap *model.ClusterSnapshot) (*TranslationResult, error) {
	if snap == nil {
		return nil, errors.New("translate: nil cluster snapshot")
	}

	// Index EndpointSlices by (namespace, serviceName).
	slicesBySvc := indexEndpointSlices(snap.EndpointSlices)

	// Index Gateways by (namespace, name) for parentRef validation and status.
	type gwKey struct {
		ns   string
		name string
	}
	gwIndex := make(map[gwKey]int, len(snap.Gateways))
	gwStatuses := make([]GatewayStatus, len(snap.Gateways))
	listenPort := uint16(8080)
	listenPortSet := false

	for i, gw := range snap.Gateways {
		ns := defaultNamespace(gw.Metadata.Namespace)
		gwIndex[gwKey{ns: ns, name: gw.Metadata.Name}] = i
		st := GatewayStatus{
			Namespace: ns,
			Name:      gw.Metadata.Name,
			Accepted:  true,
			Listeners: make([]ListenerStatus, len(gw.Spec.Listeners)),
			Conditions: []Condition{
				{
					Type:   "Accepted",
					Status: "True",
					Reason: ReasonAccepted,
				},
			},
		}
		for j, l := range gw.Spec.Listeners {
			st.Listeners[j] = ListenerStatus{
				Name:     l.Name,
				Port:     l.Port,
				Protocol: l.Protocol,
			}
			if !listenPortSet && l.Port > 0 && (l.Protocol == "" || l.Protocol == "HTTP" || l.Protocol == "HTTPS") {
				listenPort = l.Port
				listenPortSet = true
			}
		}
		gwStatuses[i] = st
	}

	var routes []ResolvedRoute
	var warnings []string
	backendSet := make(map[model.BackendKey]struct{})
	routeStatuses := make([]HTTPRouteStatus, 0, len(snap.HTTPRoutes))

	// 1. Translate Gateway API HTTPRoutes.
	for _, hr := range snap.HTTPRoutes {
		routeNS := defaultNamespace(hr.Metadata.Namespace)
		accepted := true
		acceptedReason := ReasonAccepted
		acceptedMsg := ""

		// Validate parentRefs when Gateways are present in the snapshot.
		if len(hr.Spec.ParentRefs) > 0 && len(snap.Gateways) > 0 {
			matchedAny := false
			for _, pref := range hr.Spec.ParentRefs {
				if pref.Kind != "" && pref.Kind != "Gateway" {
					continue
				}
				if pref.Group != "" && pref.Group != GatewayAPIGroup {
					continue
				}
				parentNS := defaultNamespace(pref.Namespace)
				if pref.Namespace == "" {
					parentNS = routeNS
				}
				idx, ok := gwIndex[gwKey{ns: parentNS, name: pref.Name}]
				if !ok {
					continue
				}
				matchedAny = true
				for li := range gwStatuses[idx].Listeners {
					ls := &gwStatuses[idx].Listeners[li]
					if pref.SectionName != "" && ls.Name != pref.SectionName {
						continue
					}
					if pref.Port != 0 && ls.Port != pref.Port {
						continue
					}
					ls.AttachedRoutes++
				}
			}
			if !matchedAny {
				accepted = false
				acceptedReason = ReasonNoMatchingParent
				acceptedMsg = "no matching Gateway found for parentRefs"
			}
		}

		resolvedRefs := true
		refReason := ReasonResolvedRefs
		refMsg := ""

		hostnames := canonicalHostnames(hr.Spec.Hostnames)

		for _, rule := range hr.Spec.Rules {
			var resolvedBackends []ResolvedBackend
			for _, bref := range rule.BackendRefs {
				if bref.Kind != "" && bref.Kind != "Service" {
					resolvedRefs = false
					refReason = ReasonBackendNotFound
					refMsg = fmt.Sprintf("unsupported backend kind %q", bref.Kind)
					continue
				}
				if bref.Group != "" {
					resolvedRefs = false
					refReason = ReasonBackendNotFound
					refMsg = fmt.Sprintf("unsupported backend group %q", bref.Group)
					continue
				}
				targetNS := routeNS
				if bref.Namespace != "" {
					targetNS = bref.Namespace
				}
				key := model.BackendKey{
					Namespace: targetNS,
					Service:   bref.Name,
					Port:      bref.Port,
				}
				weight := uint16(1)
				if bref.Weight != nil {
					if *bref.Weight < 0 {
						return nil, fmt.Errorf("httpRoute %s/%s: negative backend weight %d", routeNS, hr.Metadata.Name, *bref.Weight)
					}
					if *bref.Weight == 0 {
						continue
					}
					if *bref.Weight > 65535 {
						weight = 65535
					} else {
						weight = uint16(*bref.Weight)
					}
				}

				// Fail-closed ReferenceGrant check for cross-namespace backendRef.
				if targetNS != routeNS {
					if !isReferencePermitted(snap.ReferenceGrants, routeNS, targetNS, bref.Name) {
						resolvedRefs = false
						refReason = ReasonRefNotPermitted
						refMsg = fmt.Sprintf("cross-namespace backendRef %s/%s not permitted by ReferenceGrant", targetNS, bref.Name)
						resolvedBackends = append(resolvedBackends, ResolvedBackend{
							Key:      key,
							Weight:   weight,
							RefError: ReasonRefNotPermitted,
						})
						continue
					}
				}

				// Verify backend exists in EndpointSlices when EndpointSlices are supplied
				// or check exact service+port presence.
				if !backendExists(slicesBySvc, key) {
					resolvedRefs = false
					if refReason == ReasonResolvedRefs {
						refReason = ReasonBackendNotFound
						refMsg = fmt.Sprintf("backend service %s not found in EndpointSlices", key.String())
					}
					resolvedBackends = append(resolvedBackends, ResolvedBackend{
						Key:      key,
						Weight:   weight,
						RefError: ReasonBackendNotFound,
					})
					continue
				}

				backendSet[key] = struct{}{}
				resolvedBackends = append(resolvedBackends, ResolvedBackend{
					Key:    key,
					Weight: weight,
				})
			}

			matches := rule.Matches
			if len(matches) == 0 {
				matches = []model.HTTPRouteMatch{{
					Path: &model.HTTPPathMatch{Type: "PathPrefix", Value: "/"},
				}}
			}

			for _, m := range matches {
				pathType := "PathPrefix"
				pathValue := "/"
				if m.Path != nil {
					if m.Path.Type != "" {
						pathType = m.Path.Type
					}
					if m.Path.Value != "" {
						pathValue = m.Path.Value
					}
				}
				if pathType != "PathPrefix" && pathType != "Exact" {
					return nil, fmt.Errorf("httpRoute %s/%s: unsupported path match type %q", routeNS, hr.Metadata.Name, pathType)
				}
				if err := validatePath(pathValue); err != nil {
					return nil, fmt.Errorf("httpRoute %s/%s: %w", routeNS, hr.Metadata.Name, err)
				}
				method, err := validateMethod(m.Method)
				if err != nil {
					return nil, fmt.Errorf("httpRoute %s/%s: %w", routeNS, hr.Metadata.Name, err)
				}
				headers := append([]model.HTTPHeaderMatch(nil), m.Headers...)
				sort.Slice(headers, func(i, j int) bool {
					if headers[i].Name != headers[j].Name {
						return headers[i].Name < headers[j].Name
					}
					return headers[i].Value < headers[j].Value
				})

				routes = append(routes, ResolvedRoute{
					SourceKind:      "HTTPRoute",
					SourceNamespace: routeNS,
					SourceName:      hr.Metadata.Name,
					Hostnames:       hostnames,
					Method:          method,
					PathType:        pathType,
					PathValue:       pathValue,
					Headers:         headers,
					Filters:         append([]model.HTTPRouteFilter(nil), rule.Filters...),
					Backends:        append([]ResolvedBackend(nil), resolvedBackends...),
				})
			}
		}

		statusReason := ReasonAccepted
		if !accepted {
			statusReason = acceptedReason
		} else if !resolvedRefs {
			statusReason = refReason
		}
		routeStatuses = append(routeStatuses, HTTPRouteStatus{
			Namespace:    routeNS,
			Name:         hr.Metadata.Name,
			Accepted:     accepted,
			ResolvedRefs: resolvedRefs,
			Reason:       statusReason,
			Conditions: []Condition{
				{
					Type:    "Accepted",
					Status:  boolStatus(accepted),
					Reason:  acceptedReason,
					Message: acceptedMsg,
				},
				{
					Type:    "ResolvedRefs",
					Status:  boolStatus(resolvedRefs),
					Reason:  refReason,
					Message: refMsg,
				},
			},
		})
	}

	// 2. Translate networking.k8s.io/v1 Ingress resources into the same IR.
	for _, ing := range snap.Ingresses {
		ingNS := defaultNamespace(ing.Metadata.Namespace)
		for _, rule := range ing.Spec.Rules {
			if rule.HTTP == nil {
				continue
			}
			var hostnames []string
			if rule.Host != "" {
				hostnames = []string{strings.ToLower(rule.Host)}
			}
			for _, p := range rule.HTTP.Paths {
				pathType, err := normalizeIngressPathType(p.PathType)
				if err != nil {
					return nil, fmt.Errorf("ingress %s/%s: %w", ingNS, ing.Metadata.Name, err)
				}
				pathVal := p.Path
				if pathVal == "" {
					pathVal = "/"
				}
				if err := validatePath(pathVal); err != nil {
					return nil, fmt.Errorf("ingress %s/%s: %w", ingNS, ing.Metadata.Name, err)
				}
				if p.Backend.Service == nil {
					return nil, fmt.Errorf("ingress %s/%s: missing service backend for path %q", ingNS, ing.Metadata.Name, pathVal)
				}
				portNum := p.Backend.Service.Port.Number
				if portNum == 0 {
					return nil, fmt.Errorf("ingress %s/%s: numeric service port required for %q", ingNS, ing.Metadata.Name, p.Backend.Service.Name)
				}
				key := model.BackendKey{
					Namespace: ingNS,
					Service:   p.Backend.Service.Name,
					Port:      portNum,
				}
				rb := ResolvedBackend{Key: key, Weight: 1}
				if !backendExists(slicesBySvc, key) {
					rb.RefError = ReasonBackendNotFound
					warnings = append(warnings, fmt.Sprintf("ingress %s/%s: backend %s not found in EndpointSlices", ingNS, ing.Metadata.Name, key.String()))
				} else {
					backendSet[key] = struct{}{}
				}

				routes = append(routes, ResolvedRoute{
					SourceKind:      "Ingress",
					SourceNamespace: ingNS,
					SourceName:      ing.Metadata.Name,
					Hostnames:       hostnames,
					PathType:        pathType,
					PathValue:       pathVal,
					Backends:        []ResolvedBackend{rb},
				})
			}
		}
		if ing.Spec.DefaultBackend != nil && ing.Spec.DefaultBackend.Service != nil {
			svc := ing.Spec.DefaultBackend.Service
			if svc.Port.Number > 0 {
				key := model.BackendKey{
					Namespace: ingNS,
					Service:   svc.Name,
					Port:      svc.Port.Number,
				}
				rb := ResolvedBackend{Key: key, Weight: 1}
				if !backendExists(slicesBySvc, key) {
					rb.RefError = ReasonBackendNotFound
				} else {
					backendSet[key] = struct{}{}
				}
				routes = append(routes, ResolvedRoute{
					SourceKind:      "Ingress",
					SourceNamespace: ingNS,
					SourceName:      ing.Metadata.Name,
					PathType:        "PathPrefix",
					PathValue:       "/",
					Backends:        []ResolvedBackend{rb},
				})
			}
		}
	}

	// 3. Assign deterministic 1-based upstream_ids sorted by (Namespace, Service, Port).
	sortedKeys := make([]model.BackendKey, 0, len(backendSet))
	for k := range backendSet {
		sortedKeys = append(sortedKeys, k)
	}
	sort.Slice(sortedKeys, func(i, j int) bool {
		if sortedKeys[i].Namespace != sortedKeys[j].Namespace {
			return sortedKeys[i].Namespace < sortedKeys[j].Namespace
		}
		if sortedKeys[i].Service != sortedKeys[j].Service {
			return sortedKeys[i].Service < sortedKeys[j].Service
		}
		return sortedKeys[i].Port < sortedKeys[j].Port
	})

	upstreamIDs := make(map[model.BackendKey]uint32, len(sortedKeys))
	orderedBackends := make([]BackendBinding, 0, len(sortedKeys))
	for idx, key := range sortedKeys {
		uid := uint32(idx + 1)
		upstreamIDs[key] = uid
		v4, total := collectReadyEndpoints(slicesBySvc, key)
		orderedBackends = append(orderedBackends, BackendBinding{
			Key:           key,
			UpstreamID:    uid,
			UpstreamName:  fmt.Sprintf("svc_%d", uid),
			IPv4Endpoints: v4,
			EndpointCount: total,
		})
	}

	// Populate resolved UpstreamIDs on routes.
	for i := range routes {
		for j := range routes[i].Backends {
			b := &routes[i].Backends[j]
			if b.RefError == "" {
				b.UpstreamID = upstreamIDs[b.Key]
			}
		}
	}

	// 4. Deterministic route sorting:
	//    Exact before PathPrefix, longer path first, specific host before wildcard,
	//    more header matches first, specific method before any-method, then stable
	//    lexicographic tie-break.
	sort.SliceStable(routes, func(i, j int) bool {
		return routeLess(routes[i], routes[j])
	})

	sort.Slice(gwStatuses, func(i, j int) bool {
		if gwStatuses[i].Namespace != gwStatuses[j].Namespace {
			return gwStatuses[i].Namespace < gwStatuses[j].Namespace
		}
		return gwStatuses[i].Name < gwStatuses[j].Name
	})
	sort.Slice(routeStatuses, func(i, j int) bool {
		if routeStatuses[i].Namespace != routeStatuses[j].Namespace {
			return routeStatuses[i].Namespace < routeStatuses[j].Namespace
		}
		return routeStatuses[i].Name < routeStatuses[j].Name
	})

	rutSource := emitRutSource(listenPort, orderedBackends, routes)

	return &TranslationResult{
		ListenPort:        listenPort,
		Routes:            routes,
		UpstreamIDs:       upstreamIDs,
		OrderedBackends:   orderedBackends,
		GatewayStatuses:   gwStatuses,
		HTTPRouteStatuses: routeStatuses,
		RutSource:         rutSource,
		Warnings:          warnings,
	}, nil
}

func indexEndpointSlices(slices []model.EndpointSlice) map[svcKey][]model.EndpointSlice {
	out := make(map[svcKey][]model.EndpointSlice)
	for _, es := range slices {
		ns := defaultNamespace(es.Metadata.Namespace)
		svc := es.Metadata.Labels[ServiceNameLabel]
		if svc == "" {
			svc = es.Metadata.Name
		}
		k := svcKey{ns: ns, svc: svc}
		out[k] = append(out[k], es)
	}
	return out
}

func backendExists(bySvc map[svcKey][]model.EndpointSlice, key model.BackendKey) bool {
	slices := bySvc[svcKey{ns: defaultNamespace(key.Namespace), svc: key.Service}]
	if len(slices) == 0 {
		return false
	}
	for _, es := range slices {
		if len(es.Ports) == 0 {
			return true
		}
		if len(es.Ports) == 1 && es.Ports[0].Port > 0 {
			return true
		}
		for _, p := range es.Ports {
			if p.Port == key.Port {
				return true
			}
		}
	}
	return false
}

func collectReadyEndpoints(bySvc map[svcKey][]model.EndpointSlice, key model.BackendKey) ([]string, int) {
	slices := bySvc[svcKey{ns: defaultNamespace(key.Namespace), svc: key.Service}]
	v4Set := make(map[string]struct{})
	total := 0
	for _, es := range slices {
		port := uint16(0)
		if len(es.Ports) == 0 {
			port = key.Port
		} else {
			for _, p := range es.Ports {
				if p.Port == key.Port {
					port = p.Port
					break
				}
			}
			if port == 0 && len(es.Ports) == 1 {
				port = es.Ports[0].Port
			}
		}
		if port == 0 {
			continue
		}
		for _, ep := range es.Endpoints {
			if ep.Conditions.Terminating != nil && *ep.Conditions.Terminating {
				continue
			}
			if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
				continue
			}
			for _, raw := range ep.Addresses {
				addr, err := netip.ParseAddr(raw)
				if err != nil {
					continue
				}
				total++
				if addr.Is4() {
					v4Set[fmt.Sprintf("%s:%d", addr.String(), port)] = struct{}{}
				}
			}
		}
	}
	v4 := make([]string, 0, len(v4Set))
	for ep := range v4Set {
		v4 = append(v4, ep)
	}
	sort.Strings(v4)
	return v4, total
}

func isReferencePermitted(
	grants []model.ReferenceGrant,
	fromNS string,
	toNS string,
	serviceName string,
) bool {
	for _, g := range grants {
		if defaultNamespace(g.Metadata.Namespace) != toNS {
			continue
		}
		fromOK := false
		for _, f := range g.Spec.From {
			if f.Group == GatewayAPIGroup && f.Kind == "HTTPRoute" && f.Namespace == fromNS {
				fromOK = true
				break
			}
		}
		if !fromOK {
			continue
		}
		for _, t := range g.Spec.To {
			if t.Group == "" && t.Kind == "Service" && (t.Name == "" || t.Name == serviceName) {
				return true
			}
		}
	}
	return false
}

func defaultNamespace(ns string) string {
	if ns == "" {
		return "default"
	}
	return ns
}

func boolStatus(b bool) string {
	if b {
		return "True"
	}
	return "False"
}

func canonicalHostnames(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(in))
	for _, h := range in {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			set[h] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func normalizeIngressPathType(pt string) (string, error) {
	switch pt {
	case "", "Prefix", "PathPrefix":
		return "PathPrefix", nil
	case "Exact":
		return "Exact", nil
	default:
		return "", fmt.Errorf("unsupported Ingress pathType %q", pt)
	}
}

func validatePath(p string) error {
	if p == "" || p[0] != '/' {
		return fmt.Errorf("path %q must start with '/'", p)
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f || p[i] == '"' || p[i] == '\\' {
			return fmt.Errorf("path %q contains disallowed byte 0x%02x", p, p[i])
		}
	}
	return nil
}

func validateMethod(m string) (string, error) {
	if m == "" {
		return "", nil
	}
	up := strings.ToUpper(m)
	switch up {
	case "GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS":
		return up, nil
	default:
		return "", fmt.Errorf("unsupported HTTP method %q", m)
	}
}

func routeLess(a, b ResolvedRoute) bool {
	// 1. Exact before PathPrefix.
	aExact := a.PathType == "Exact"
	bExact := b.PathType == "Exact"
	if aExact != bExact {
		return aExact
	}
	// 2. Longer path first.
	if len(a.PathValue) != len(b.PathValue) {
		return len(a.PathValue) > len(b.PathValue)
	}
	// 3. Specific hostnames before wildcard (empty hostnames).
	aHasHost := len(a.Hostnames) > 0
	bHasHost := len(b.Hostnames) > 0
	if aHasHost != bHasHost {
		return aHasHost
	}
	if aHasHost && bHasHost {
		aWild := strings.HasPrefix(a.Hostnames[0], "*.")
		bWild := strings.HasPrefix(b.Hostnames[0], "*.")
		if aWild != bWild {
			return !aWild
		}
	}
	// 4. More header matches first.
	if len(a.Headers) != len(b.Headers) {
		return len(a.Headers) > len(b.Headers)
	}
	// 5. Method-specific before method-wildcard.
	aHasMethod := a.Method != ""
	bHasMethod := b.Method != ""
	if aHasMethod != bHasMethod {
		return aHasMethod
	}
	// 6. Stable deterministic lexicographic tie-breaks.
	if a.PathValue != b.PathValue {
		return a.PathValue < b.PathValue
	}
	if a.Method != b.Method {
		return a.Method < b.Method
	}
	aHosts := strings.Join(a.Hostnames, ",")
	bHosts := strings.Join(b.Hostnames, ",")
	if aHosts != bHosts {
		return aHosts < bHosts
	}
	if a.SourceKind != b.SourceKind {
		return a.SourceKind < b.SourceKind
	}
	if a.SourceNamespace != b.SourceNamespace {
		return a.SourceNamespace < b.SourceNamespace
	}
	return a.SourceName < b.SourceName
}

// emitRutSource renders valid Rutlang (.rut) source matching docs/language-card.md.
func emitRutSource(
	listenPort uint16,
	backends []BackendBinding,
	routes []ResolvedRoute,
) string {
	var b strings.Builder
	b.WriteString("// Generated by rut-gateway-translate. Do not edit manually.\n")
	fmt.Fprintf(&b, "listen :%d\n\n", listenPort)

	backendByID := make(map[uint32]BackendBinding, len(backends))
	for _, be := range backends {
		backendByID[be.UpstreamID] = be
		fmt.Fprintf(&b, "// upstream_id=%d service=%s\n", be.UpstreamID, be.Key.String())
		switch len(be.IPv4Endpoints) {
		case 0:
			fmt.Fprintf(&b, "// no ready IPv4 endpoints for %s (snapshot-managed or empty)\n", be.UpstreamName)
		case 1:
			fmt.Fprintf(&b, "upstream %s at %s\n", be.UpstreamName, strconv.Quote(be.IPv4Endpoints[0]))
		default:
			b.WriteString("upstream ")
			b.WriteString(be.UpstreamName)
			b.WriteString(" {\n    backends: [")
			for i, ep := range be.IPv4Endpoints {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(strconv.Quote(ep))
			}
			b.WriteString("]\n}\n")
		}
	}
	if len(backends) > 0 {
		b.WriteString("\n")
	}

	// Group routes by (Method, PathValue) because indistinguishable top-level
	// route declarations are a compile error in Rut.
	type routeGroupKey struct {
		method string
		path   string
	}
	var groupOrder []routeGroupKey
	groups := make(map[routeGroupKey][]ResolvedRoute)
	hasRootCatchAll := false

	for _, r := range routes {
		k := routeGroupKey{method: r.Method, path: r.PathValue}
		if _, exists := groups[k]; !exists {
			groupOrder = append(groupOrder, k)
		}
		groups[k] = append(groups[k], r)
		if r.Method == "" && r.PathValue == "/" {
			hasRootCatchAll = true
		}
	}

	for _, gk := range groupOrder {
		grp := groups[gk]
		if gk.method != "" {
			fmt.Fprintf(&b, "route %s %s {\n", gk.method, strconv.Quote(gk.path))
		} else {
			fmt.Fprintf(&b, "route %s {\n", strconv.Quote(gk.path))
		}

		needsHost := false
		for _, r := range grp {
			if len(r.Hostnames) > 0 {
				needsHost = true
				break
			}
		}
		if needsHost {
			b.WriteString("    guard let host = req.host else { return 400 }\n")
		}

		unconditionalEmitted := false
		for _, r := range grp {
			conds := buildRouteConditions(r)
			if len(conds) == 0 {
				emitRouteAction(&b, "    ", r, backendByID)
				unconditionalEmitted = true
				break
			}
			fmt.Fprintf(&b, "    if %s {\n", strings.Join(conds, " && "))
			emitRouteAction(&b, "        ", r, backendByID)
			b.WriteString("    }\n")
		}
		if !unconditionalEmitted {
			b.WriteString("    return 404\n")
		}
		b.WriteString("}\n")
	}

	if !hasRootCatchAll {
		b.WriteString("route \"/\" { return 404 }\n")
	}

	return b.String()
}

func buildRouteConditions(r ResolvedRoute) []string {
	var conds []string
	if r.PathType == "Exact" {
		conds = append(conds, fmt.Sprintf("req.path == %s", strconv.Quote(r.PathValue)))
	}
	if len(r.Hostnames) > 0 {
		var hostParts []string
		for _, h := range r.Hostnames {
			if strings.HasPrefix(h, "*.") {
				suffix := h[1:] // ".example.com"
				hostParts = append(hostParts, fmt.Sprintf("host.hasSuffix(%s)", strconv.Quote(suffix)))
			} else {
				hostParts = append(hostParts, fmt.Sprintf("host == %s", strconv.Quote(h)))
			}
		}
		if len(hostParts) == 1 {
			conds = append(conds, hostParts[0])
		} else {
			conds = append(conds, "("+strings.Join(hostParts, " || ")+")")
		}
	}
	for _, h := range r.Headers {
		conds = append(conds, fmt.Sprintf("req.header(%s).or(\"\") == %s", strconv.Quote(h.Name), strconv.Quote(h.Value)))
	}
	return conds
}

func emitRouteAction(
	b *strings.Builder,
	indent string,
	r ResolvedRoute,
	backendByID map[uint32]BackendBinding,
) {
	// Apply RequestHeaderModifier and detect RequestRedirect / URLRewrite filters.
	var redirectFilter *model.HTTPRequestRedirect
	var rewriteFilter *model.HTTPURLRewrite

	for _, f := range r.Filters {
		switch f.Type {
		case "RequestHeaderModifier":
			if f.RequestHeaderModifier != nil {
				for _, s := range f.RequestHeaderModifier.Set {
					fmt.Fprintf(b, "%sreq.set(%s, %s)\n", indent, strconv.Quote(s.Name), strconv.Quote(s.Value))
				}
				for _, a := range f.RequestHeaderModifier.Add {
					fmt.Fprintf(b, "%sreq.add(%s, %s)\n", indent, strconv.Quote(a.Name), strconv.Quote(a.Value))
				}
				for _, rem := range f.RequestHeaderModifier.Remove {
					fmt.Fprintf(b, "%sreq.remove(%s)\n", indent, strconv.Quote(rem))
				}
			}
		case "RequestRedirect":
			if f.RequestRedirect != nil {
				redirectFilter = f.RequestRedirect
			}
		case "URLRewrite":
			if f.URLRewrite != nil {
				rewriteFilter = f.URLRewrite
			}
		}
	}

	if redirectFilter != nil {
		status := redirectFilter.StatusCode
		if status == 0 {
			status = 302
		}
		targetPath := r.PathValue
		if redirectFilter.Path != nil && redirectFilter.Path.ReplaceFullPath != "" {
			targetPath = redirectFilter.Path.ReplaceFullPath
		}
		scheme := ".http"
		if strings.EqualFold(redirectFilter.Scheme, "https") {
			scheme = ".https"
		}
		reason := "Found"
		if status == 301 {
			reason = "Moved Permanently"
		}
		fmt.Fprintf(b, "%sreturn redirect({\n", indent)
		fmt.Fprintf(b, "%s    scheme: %s, authority: .requestHost, port: .actualListener,\n", indent, scheme)
		fmt.Fprintf(b, "%s    path: .static, query: .preserveRaw, date: .current, connection: .close,\n", indent)
		fmt.Fprintf(b, "%s    status: %d, reason: %s, server: \"rut\",\n", indent, status, strconv.Quote(reason))
		fmt.Fprintf(b, "%s    content_type: \"text/plain\", target_path: %s, body: b\"\"\n", indent, strconv.Quote(targetPath))
		fmt.Fprintf(b, "%s})\n", indent)
		return
	}

	if len(r.Backends) == 0 {
		fmt.Fprintf(b, "%sreturn 500\n", indent)
		return
	}

	// Pick the primary resolved backend (or fail closed with 500 if RefNotPermitted/BackendNotFound).
	primary := r.Backends[0]
	if primary.RefError != "" {
		fmt.Fprintf(b, "%s// backend error: %s (%s)\n", indent, primary.RefError, primary.Key.String())
		fmt.Fprintf(b, "%sreturn 500\n", indent)
		return
	}
	be, ok := backendByID[primary.UpstreamID]
	if !ok || len(be.IPv4Endpoints) == 0 {
		fmt.Fprintf(b, "%s// upstream_id=%d has no ready IPv4 endpoints\n", indent, primary.UpstreamID)
		fmt.Fprintf(b, "%sreturn 503\n", indent)
		return
	}

	if rewriteFilter != nil && rewriteFilter.Path != nil && rewriteFilter.Path.Type == "ReplacePrefixMatch" {
		replacePrefix := rewriteFilter.Path.ReplacePrefixMatch
		if replacePrefix == "" {
			replacePrefix = "/"
		}
		fmt.Fprintf(
			b,
			"%sreturn forward(%s, load_balance: .roundRobin, target_transform: { strip_prefix: %s, replace_prefix: %s, mode: .rawPrefix })\n",
			indent,
			be.UpstreamName,
			strconv.Quote(r.PathValue),
			strconv.Quote(replacePrefix),
		)
		return
	}

	fmt.Fprintf(b, "%sreturn forward(%s, load_balance: .roundRobin)\n", indent, be.UpstreamName)
}
