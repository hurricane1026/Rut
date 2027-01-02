package translator

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/model"
)

const (
	GatewayAPIGroup  = "gateway.networking.k8s.io"
	ServiceNameLabel = "kubernetes.io/service-name"

	// MaxStaticUpstreamBackends, MaxUpstreams, MaxRoutes, MaxRouteStatements,
	// MaxBlockStatements, and MaxRouteGuards match Rut's default compiler/HIR
	// limits for static .rut source emission.
	MaxStaticUpstreamBackends = 8
	MaxUpstreams              = 32
	MaxRoutes                 = 128
	MaxRouteStatements        = 20
	MaxBlockStatements        = 8
	MaxRouteGuards            = 8

	ReasonAccepted                   = "Accepted"
	ReasonResolvedRefs               = "ResolvedRefs"
	ReasonRefNotPermitted            = "RefNotPermitted"
	ReasonBackendNotFound            = "BackendNotFound"
	ReasonNoMatchingParent           = "NoMatchingParent"
	ReasonNotAllowedByListeners      = "NotAllowedByListeners"
	ReasonNoMatchingListenerHostname = "NoMatchingListenerHostname"
	ReasonUnsupportedProtocol        = "UnsupportedProtocol"
	ReasonUnsupportedValue           = "UnsupportedValue"
)

// ErrUpstreamSlotsExhausted is returned when dense 0-based monotonic upstream
// slot allocation exceeds MaxUpstreams and requires a data-plane rolling
// restart to reclaim retired tombstone slots.
var ErrUpstreamSlotsExhausted = errors.New("translate: upstream slots exhausted; rolling restart required to reclaim retired slots")

// Condition mirrors standard Kubernetes status conditions.
type Condition struct {
	Type    string `json:"type"`
	Status  string `json:"status"` // "True" or "False"
	Reason  string `json:"reason"`
	Message string `json:"message,omitempty"`
}

// ListenerStatus summarizes a Gateway listener's acceptance and attached routes.
type ListenerStatus struct {
	Name           string      `json:"name"`
	Port           uint16      `json:"port"`
	Protocol       string      `json:"protocol"`
	Accepted       bool        `json:"accepted"`
	Reason         string      `json:"reason"`
	AttachedRoutes int         `json:"attachedRoutes"`
	Conditions     []Condition `json:"conditions,omitempty"`
}

// GatewayStatus summarizes status for a Gateway resource.
type GatewayStatus struct {
	Namespace  string           `json:"namespace"`
	Name       string           `json:"name"`
	Accepted   bool             `json:"accepted"`
	Reason     string           `json:"reason"`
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
	SourceKind              string                  `json:"sourceKind"` // "HTTPRoute" or "Ingress"
	SourceNamespace         string                  `json:"sourceNamespace"`
	SourceName              string                  `json:"sourceName"`
	SourceCreationTimestamp string                  `json:"sourceCreationTimestamp,omitempty"`
	IsDefaultBackend        bool                    `json:"isDefaultBackend,omitempty"`
	Hostnames               []string                `json:"hostnames,omitempty"`
	Method                  string                  `json:"method,omitempty"`
	PathType                string                  `json:"pathType"` // "Exact" or "PathPrefix"
	PathValue               string                  `json:"pathValue"`
	Headers                 []model.HTTPHeaderMatch `json:"headers,omitempty"`
	Filters                 []model.HTTPRouteFilter `json:"filters,omitempty"`
	Backends                []ResolvedBackend       `json:"backends,omitempty"`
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

// HasRefErrors reports whether any HTTPRoute failed ReferenceGrant, backend, or value resolution.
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

// TranslateOptions controls optional dynamic-hotload translation behaviors.
type TranslateOptions struct {
	// ZeroBasedUpstreamIDs assigns dense 0-based upstream_ids (0..N-1) matching
	// Rut's compiler-assigned upstream slot indices (src/compiler/analyze.cc)
	// and emits unreferenced tombstones for unoccupied gap slots `< maxSlot`.
	ZeroBasedUpstreamIDs bool

	// DynamicEndpoints ensures every referenced Service backend emits an
	// upstream declaration and forwarding handler even when it currently has
	// zero ready IPv4 endpoints (or IPv6-only endpoints), using a valid static
	// placeholder address (`127.0.0.1:<port>`). Only enable this when a live
	// RUTE EndpointTable is attached (--hotload-uds); in file-only mode, keep
	// DynamicEndpoints=false so zero-endpoint Services emit static `return 503`
	// instead of forwarding to `127.0.0.1:<port>`.
	DynamicEndpoints bool

	// PreferredUpstreamIDs preserves existing BackendKey -> upstream_id
	// assignments across reloads so surviving Services keep their numeric
	// upstream_id when other Services are added or removed. All IDs present in
	// PreferredUpstreamIDs are also reserved for this transition so newly added
	// Services never collide with IDs still referenced by the active program
	// during pre-commit RUTE publication.
	PreferredUpstreamIDs map[model.BackendKey]uint32
}

// Translate deterministically converts a ClusterSnapshot into unified routes,
// upstream_id assignments, Kubernetes status summaries, and valid .rut source.
func Translate(snap *model.ClusterSnapshot) (*TranslationResult, error) {
	return TranslateWithOptions(snap, TranslateOptions{})
}

// TranslateWithOptions deterministically converts a ClusterSnapshot using the
// specified dynamic-hotload options.
func TranslateWithOptions(snap *model.ClusterSnapshot, opts TranslateOptions) (*TranslationResult, error) {
	if snap == nil {
		return nil, errors.New("translate: nil cluster snapshot")
	}

	slicesBySvc := indexEndpointSlices(snap.EndpointSlices)
	servicesByKey := indexServices(snap.Services)

	type gwKey struct {
		ns   string
		name string
	}
	gwIndex := make(map[gwKey]int, len(snap.Gateways))
	gwStatuses := make([]GatewayStatus, len(snap.Gateways))
	listenPort := uint16(0)
	listenPortSet := false

	for i, gw := range snap.Gateways {
		ns := defaultNamespace(gw.Metadata.Namespace)
		gwIndex[gwKey{ns: ns, name: gw.Metadata.Name}] = i
		st := GatewayStatus{
			Namespace: ns,
			Name:      gw.Metadata.Name,
			Listeners: make([]ListenerStatus, len(gw.Spec.Listeners)),
		}
		anyListenerAccepted := false
		for j, l := range gw.Spec.Listeners {
			lAccepted := l.Protocol == "" || l.Protocol == "HTTP"
			lReason := ReasonAccepted
			lMsg := ""
			if !lAccepted {
				lReason = ReasonUnsupportedProtocol
				lMsg = fmt.Sprintf("protocol %q is not supported by cleartext translator", l.Protocol)
			} else if l.Port == 0 {
				lAccepted = false
				lReason = ReasonUnsupportedValue
				lMsg = "listener port must be > 0"
			} else if listenPortSet && l.Port != listenPort {
				lAccepted = false
				lReason = ReasonUnsupportedValue
				lMsg = fmt.Sprintf("multiple distinct HTTP listener ports (%d != %d) are unsupported by single-listener .rut output", l.Port, listenPort)
			}
			st.Listeners[j] = ListenerStatus{
				Name:     l.Name,
				Port:     l.Port,
				Protocol: l.Protocol,
				Accepted: lAccepted,
				Reason:   lReason,
				Conditions: []Condition{
					{
						Type:    "Accepted",
						Status:  boolStatus(lAccepted),
						Reason:  lReason,
						Message: lMsg,
					},
				},
			}
			if lAccepted {
				anyListenerAccepted = true
				if !listenPortSet {
					listenPort = l.Port
					listenPortSet = true
				}
			}
		}
		gwReason := ReasonAccepted
		gwMsg := ""
		if !anyListenerAccepted {
			gwReason = ReasonUnsupportedProtocol
			gwMsg = "no accepted HTTP listeners on Gateway"
		}
		st.Accepted = anyListenerAccepted
		st.Reason = gwReason
		st.Conditions = []Condition{
			{
				Type:    "Accepted",
				Status:  boolStatus(anyListenerAccepted),
				Reason:  gwReason,
				Message: gwMsg,
			},
		}
		gwStatuses[i] = st
	}

	// Default listen port to 8080 only when no Gateways are declared (e.g. Ingress-only snapshot).
	if len(snap.Gateways) == 0 {
		listenPort = 8080
	}

	var routes []ResolvedRoute
	var warnings []string
	backendSet := make(map[model.BackendKey]struct{})
	routeStatuses := make([]HTTPRouteStatus, 0, len(snap.HTTPRoutes))

	// 1. Translate Gateway API HTTPRoutes.
	for _, hr := range snap.HTTPRoutes {
		routeNS := defaultNamespace(hr.Metadata.Namespace)
		if hr.Metadata.CreationTimestamp != "" {
			if _, err := time.Parse(time.RFC3339Nano, hr.Metadata.CreationTimestamp); err != nil {
				return nil, fmt.Errorf("httpRoute %s/%s: invalid creationTimestamp %q: %w", routeNS, hr.Metadata.Name, hr.Metadata.CreationTimestamp, err)
			}
		}
		accepted := true
		acceptedReason := ReasonAccepted
		acceptedMsg := ""

		// Validate parentRefs, listener protocol/port, AllowedRoutes, and hostname intersection when Gateways are present.
		hostnames := canonicalHostnames(hr.Spec.Hostnames)
		if len(snap.Gateways) > 0 {
			foundParent := false
			allowedByAnyListener := false
			matchedAnyHostname := false
			attachedHasWildcard := false
			effectiveHostSet := make(map[string]struct{})

			for _, pref := range hr.Spec.ParentRefs {
				if pref.Kind != "" && pref.Kind != "Gateway" {
					continue
				}
				if pref.Group != "" && pref.Group != GatewayAPIGroup {
					continue
				}
				parentNS := routeNS
				if pref.Namespace != "" {
					parentNS = pref.Namespace
				}
				idx, ok := gwIndex[gwKey{ns: parentNS, name: pref.Name}]
				if !ok {
					continue
				}
				foundParent = true
				gw := snap.Gateways[idx]
				for li := range gwStatuses[idx].Listeners {
					ls := &gwStatuses[idx].Listeners[li]
					if !ls.Accepted {
						continue
					}
					if pref.SectionName != "" && ls.Name != pref.SectionName {
						continue
					}
					if pref.Port != 0 && ls.Port != pref.Port {
						continue
					}
					if !listenerAllowsNamespace(gw.Spec.Listeners[li], parentNS, routeNS) {
						continue
					}
					allowedByAnyListener = true
					eff, hostOK := intersectHostnames(gw.Spec.Listeners[li].Hostname, hostnames)
					if !hostOK {
						continue
					}
					matchedAnyHostname = true
					if len(eff) == 0 {
						attachedHasWildcard = true
					} else {
						for _, h := range eff {
							effectiveHostSet[h] = struct{}{}
						}
					}
					ls.AttachedRoutes++
				}
			}
			if !foundParent {
				accepted = false
				acceptedReason = ReasonNoMatchingParent
				if len(hr.Spec.ParentRefs) == 0 {
					acceptedMsg = "no parentRefs specified to attach HTTPRoute to a Gateway listener"
				} else {
					acceptedMsg = "no matching Gateway found for parentRefs"
				}
			} else if !allowedByAnyListener {
				accepted = false
				acceptedReason = ReasonNotAllowedByListeners
				acceptedMsg = "no accepted Gateway listener permits this HTTPRoute"
			} else if !matchedAnyHostname {
				accepted = false
				acceptedReason = ReasonNoMatchingListenerHostname
				acceptedMsg = "no Gateway listener hostname intersects with HTTPRoute hostnames"
			} else if attachedHasWildcard {
				hostnames = nil
			} else {
				effectiveHosts := make([]string, 0, len(effectiveHostSet))
				for h := range effectiveHostSet {
					effectiveHosts = append(effectiveHosts, h)
				}
				sort.Strings(effectiveHosts)
				hostnames = effectiveHosts
			}
		}

		// Exclude rejected (Accepted=false) HTTPRoutes and their backends from emitted config.
		if !accepted {
			routeStatuses = append(routeStatuses, HTTPRouteStatus{
				Namespace:    routeNS,
				Name:         hr.Metadata.Name,
				Accepted:     false,
				ResolvedRefs: true,
				Reason:       acceptedReason,
				Conditions: []Condition{
					{
						Type:    "Accepted",
						Status:  "False",
						Reason:  acceptedReason,
						Message: acceptedMsg,
					},
					{
						Type:   "ResolvedRefs",
						Status: "True",
						Reason: ReasonResolvedRefs,
					},
				},
			})
			continue
		}

		resolvedRefs := true
		refReason := ReasonResolvedRefs
		refMsg := ""

		for _, rule := range hr.Spec.Rules {
			if errMsg := validateRuleFilters(rule.Filters); errMsg != "" {
				resolvedRefs = false
				refReason = ReasonUnsupportedValue
				refMsg = errMsg
				continue
			}
			hasRedirect := ruleHasRedirectFilter(rule.Filters)

			// Filter out weight==0 backends and validate weights.
			var activeRefs []model.HTTPBackendRef
			for _, bref := range rule.BackendRefs {
				if bref.Weight != nil {
					if *bref.Weight < 0 {
						return nil, fmt.Errorf("httpRoute %s/%s: negative backend weight %d", routeNS, hr.Metadata.Name, *bref.Weight)
					}
					if *bref.Weight == 0 {
						continue
					}
				}
				activeRefs = append(activeRefs, bref)
			}

			// Fail-closed: reject rules with >1 active backendRef or all-zero weights
			// (unless the rule is a pure RequestRedirect with no backends).
			if !hasRedirect {
				if len(rule.BackendRefs) > 0 && len(activeRefs) == 0 {
					resolvedRefs = false
					refReason = ReasonUnsupportedValue
					refMsg = "all backendRefs have weight 0"
					continue
				}
				if len(activeRefs) > 1 {
					resolvedRefs = false
					refReason = ReasonUnsupportedValue
					refMsg = fmt.Sprintf("multiple active backendRefs (%d) are unsupported until cross-Service weighted dispatch is implemented", len(activeRefs))
					continue
				}
			}

			var resolvedBackends []ResolvedBackend
			for _, bref := range activeRefs {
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

				// Verify backend exists in Services (authoritative when supplied) or EndpointSlices.
				if !backendExists(slicesBySvc, servicesByKey, key) {
					resolvedRefs = false
					if refReason == ReasonResolvedRefs {
						refReason = ReasonBackendNotFound
						refMsg = fmt.Sprintf("backend service %s not found in Services or EndpointSlices", key.String())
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
				for _, h := range headers {
					if h.Type != "" && h.Type != "Exact" {
						return nil, fmt.Errorf("httpRoute %s/%s: unsupported header match type %q for header %q", routeNS, hr.Metadata.Name, h.Type, h.Name)
					}
				}
				sort.Slice(headers, func(i, j int) bool {
					if headers[i].Name != headers[j].Name {
						return headers[i].Name < headers[j].Name
					}
					return headers[i].Value < headers[j].Value
				})

				routes = append(routes, ResolvedRoute{
					SourceKind:              "HTTPRoute",
					SourceNamespace:         routeNS,
					SourceName:              hr.Metadata.Name,
					SourceCreationTimestamp: hr.Metadata.CreationTimestamp,
					Hostnames:               hostnames,
					Method:                  method,
					PathType:                pathType,
					PathValue:               pathValue,
					Headers:                 headers,
					Filters:                 append([]model.HTTPRouteFilter(nil), rule.Filters...),
					Backends:                append([]ResolvedBackend(nil), resolvedBackends...),
				})
			}
		}

		statusReason := ReasonAccepted
		if !resolvedRefs {
			statusReason = refReason
		}
		routeStatuses = append(routeStatuses, HTTPRouteStatus{
			Namespace:    routeNS,
			Name:         hr.Metadata.Name,
			Accepted:     true,
			ResolvedRefs: resolvedRefs,
			Reason:       statusReason,
			Conditions: []Condition{
				{
					Type:   "Accepted",
					Status: "True",
					Reason: ReasonAccepted,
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
		if ing.Metadata.CreationTimestamp != "" {
			if _, err := time.Parse(time.RFC3339Nano, ing.Metadata.CreationTimestamp); err != nil {
				return nil, fmt.Errorf("ingress %s/%s: invalid creationTimestamp %q: %w", ingNS, ing.Metadata.Name, ing.Metadata.CreationTimestamp, err)
			}
		}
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
				if !backendExists(slicesBySvc, servicesByKey, key) {
					rb.RefError = ReasonBackendNotFound
					warnings = append(warnings, fmt.Sprintf("ingress %s/%s: backend %s not found in Services or EndpointSlices", ingNS, ing.Metadata.Name, key.String()))
				} else {
					backendSet[key] = struct{}{}
				}

				routes = append(routes, ResolvedRoute{
					SourceKind:              "Ingress",
					SourceNamespace:         ingNS,
					SourceName:              ing.Metadata.Name,
					SourceCreationTimestamp: ing.Metadata.CreationTimestamp,
					Hostnames:               hostnames,
					PathType:                pathType,
					PathValue:               pathVal,
					Backends:                []ResolvedBackend{rb},
				})
			}
		}
		if ing.Spec.DefaultBackend != nil && ing.Spec.DefaultBackend.Service != nil {
			svc := ing.Spec.DefaultBackend.Service
			portNum := svc.Port.Number
			if portNum == 0 {
				if svc.Port.Name != "" {
					if svcObj := servicesByKey[svcKey{ns: ingNS, svc: svc.Name}]; svcObj != nil {
						for _, sp := range svcObj.Spec.Ports {
							if sp.Name == svc.Port.Name && sp.Port > 0 && model.IsTCPProtocol(sp.Protocol) {
								portNum = sp.Port
								break
							}
						}
					}
				}
				if portNum == 0 {
					return nil, fmt.Errorf("ingress %s/%s: defaultBackend service %q port %q could not be resolved", ingNS, ing.Metadata.Name, svc.Name, svc.Port.Name)
				}
			}
			key := model.BackendKey{
				Namespace: ingNS,
				Service:   svc.Name,
				Port:      portNum,
			}
			rb := ResolvedBackend{Key: key, Weight: 1}
			if !backendExists(slicesBySvc, servicesByKey, key) {
				rb.RefError = ReasonBackendNotFound
			} else {
				backendSet[key] = struct{}{}
			}
			routes = append(routes, ResolvedRoute{
				SourceKind:              "Ingress",
				SourceNamespace:         ingNS,
				SourceName:              ing.Metadata.Name,
				SourceCreationTimestamp: ing.Metadata.CreationTimestamp,
				IsDefaultBackend:        true,
				PathType:                "PathPrefix",
				PathValue:               "/",
				Backends:                []ResolvedBackend{rb},
			})
		}
	}

	// 3. Assign deterministic upstream_ids.
	// In static mode (DynamicEndpoints=false), IDs are 1-based (1..N) sorted by
	// (Namespace, Service, Port).
	// In dynamic hotload mode (DynamicEndpoints=true), IDs are 0-based (0..N-1)
	// so they match Rut's compiler-assigned 0-based upstream slot index
	// (src/compiler/analyze.cc) 1:1. When opts.PreferredUpstreamIDs is provided,
	// surviving Services keep their existing numeric upstream_id, and all IDs
	// present in PreferredUpstreamIDs (including Services removed in this
	// transition) are reserved so newly added Services never collide with an ID
	// still referenced by the active program during pre-commit RUTE publication.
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

	useZeroBased := opts.ZeroBasedUpstreamIDs || opts.DynamicEndpoints
	minID := uint32(1)
	if useZeroBased {
		minID = 0
	}

	type endpointInfo struct {
		v4    []string
		total int
	}
	epByKey := make(map[model.BackendKey]endpointInfo, len(sortedKeys))
	assignKeys := make([]model.BackendKey, 0, len(sortedKeys))
	for _, key := range sortedKeys {
		v4, total := collectReadyEndpoints(slicesBySvc, servicesByKey, key)
		epByKey[key] = endpointInfo{v4: v4, total: total}
		// In file-only zero-based mode (!DynamicEndpoints), empty Services do
		// not emit an `upstream` declaration (their routes emit static `return
		// 503`), so omit them from UpstreamIDs to keep 0-based slot indices
		// aligned 1:1 with Rut's compiler declaration order.
		if opts.ZeroBasedUpstreamIDs && !opts.DynamicEndpoints && len(v4) == 0 {
			continue
		}
		assignKeys = append(assignKeys, key)
	}

	upstreamIDs := make(map[model.BackendKey]uint32, len(assignKeys))
	reservedIDs := make(map[uint32]struct{}, len(opts.PreferredUpstreamIDs)+len(assignKeys))
	for _, id := range opts.PreferredUpstreamIDs {
		if id >= minID {
			reservedIDs[id] = struct{}{}
		}
	}
	claimedIDs := make(map[uint32]struct{}, len(assignKeys))
	for _, key := range assignKeys {
		if id, ok := opts.PreferredUpstreamIDs[key]; ok && id >= minID {
			if _, dup := claimedIDs[id]; !dup {
				upstreamIDs[key] = id
				claimedIDs[id] = struct{}{}
			}
		}
	}
	nextID := minID
	for _, key := range assignKeys {
		if _, ok := upstreamIDs[key]; ok {
			continue
		}
		for {
			_, inReserved := reservedIDs[nextID]
			_, inClaimed := claimedIDs[nextID]
			if !inReserved && !inClaimed {
				break
			}
			nextID++
		}
		upstreamIDs[key] = nextID
		claimedIDs[nextID] = struct{}{}
		reservedIDs[nextID] = struct{}{}
		nextID++
	}

	sort.Slice(assignKeys, func(i, j int) bool {
		return upstreamIDs[assignKeys[i]] < upstreamIDs[assignKeys[j]]
	})

	orderedBackends := make([]BackendBinding, 0, len(assignKeys))
	placeholderPort := uint16(1)
	if listenPort == 1 {
		placeholderPort = 2
	}
	for _, key := range assignKeys {
		uid := upstreamIDs[key]
		epInfo := epByKey[key]
		v4, total := epInfo.v4, epInfo.total
		if opts.DynamicEndpoints {
			if len(v4) == 0 {
				v4 = []string{fmt.Sprintf("127.0.0.1:%d", placeholderPort)}
			} else if len(v4) > MaxStaticUpstreamBackends {
				v4 = v4[:MaxStaticUpstreamBackends]
			}
		} else if len(v4) > MaxStaticUpstreamBackends {
			return nil, fmt.Errorf(
				"backend %s has %d ready IPv4 endpoints, exceeding Rut static upstream limit of %d",
				key.String(),
				len(v4),
				MaxStaticUpstreamBackends,
			)
		}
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

	// 4. Deterministic route sorting.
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

	rutSource, err := emitRutSource(listenPort, orderedBackends, routes, opts.DynamicEndpoints)
	if err != nil {
		return nil, err
	}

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

func listenerAllowsNamespace(l model.Listener, gwNS, routeNS string) bool {
	from := "Same"
	if l.AllowedRoutes != nil && l.AllowedRoutes.Namespaces != nil && l.AllowedRoutes.Namespaces.From != "" {
		from = l.AllowedRoutes.Namespaces.From
	}
	switch from {
	case "Same":
		return routeNS == gwNS
	case "All":
		return true
	default:
		// Fail-closed for "Selector" and unknown values.
		return false
	}
}

func ruleHasRedirectFilter(filters []model.HTTPRouteFilter) bool {
	for _, f := range filters {
		if f.Type == "RequestRedirect" && f.RequestRedirect != nil {
			return true
		}
	}
	return false
}

func validateRuleFilters(filters []model.HTTPRouteFilter) string {
	for _, f := range filters {
		if f.Type == "URLRewrite" {
			if f.URLRewrite == nil {
				return "URLRewrite filter missing urlRewrite configuration"
			}
			if f.URLRewrite.Hostname != "" {
				return fmt.Sprintf("URLRewrite hostname rewrite (%q) is unsupported", f.URLRewrite.Hostname)
			}
			if f.URLRewrite.Path != nil && f.URLRewrite.Path.Type != "ReplacePrefixMatch" {
				return fmt.Sprintf("URLRewrite path type %q is unsupported (only ReplacePrefixMatch is supported)", f.URLRewrite.Path.Type)
			}
		}
	}
	return ""
}

// intersectHostnames computes the Gateway API hostname intersection between a
// listener's Hostname and an HTTPRoute's canonical Hostnames.
func intersectHostnames(listenerHost string, routeHosts []string) ([]string, bool) {
	lh := strings.ToLower(strings.TrimSpace(listenerHost))
	if lh == "" {
		return routeHosts, true
	}
	if len(routeHosts) == 0 {
		return []string{lh}, true
	}
	set := make(map[string]struct{})
	for _, rh := range routeHosts {
		if inter, ok := intersectSingleHostname(lh, rh); ok {
			set[inter] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, true
}

func intersectSingleHostname(a, b string) (string, bool) {
	aWild := strings.HasPrefix(a, "*.")
	bWild := strings.HasPrefix(b, "*.")
	switch {
	case !aWild && !bWild:
		if a == b {
			return a, true
		}
		return "", false
	case aWild && !bWild:
		suffix := a[1:] // ".example.com"
		if strings.HasSuffix(b, suffix) && len(b) > len(suffix) {
			return b, true
		}
		return "", false
	case !aWild && bWild:
		suffix := b[1:]
		if strings.HasSuffix(a, suffix) && len(a) > len(suffix) {
			return a, true
		}
		return "", false
	default: // both wildcards
		if a == b {
			return a, true
		}
		aSuffix := a[1:]
		bSuffix := b[1:]
		if strings.HasSuffix(aSuffix, bSuffix) {
			return a, true
		}
		if strings.HasSuffix(bSuffix, aSuffix) {
			return b, true
		}
		return "", false
	}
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

func indexServices(services []model.Service) map[svcKey]*model.Service {
	out := make(map[svcKey]*model.Service, len(services))
	for i := range services {
		ns := defaultNamespace(services[i].Metadata.Namespace)
		out[svcKey{ns: ns, svc: services[i].Metadata.Name}] = &services[i]
	}
	return out
}

func backendExists(
	bySvc map[svcKey][]model.EndpointSlice,
	svcMap map[svcKey]*model.Service,
	key model.BackendKey,
) bool {
	sk := svcKey{ns: defaultNamespace(key.Namespace), svc: key.Service}
	if svcObj, ok := svcMap[sk]; ok {
		if key.Port == 0 {
			return false
		}
		for _, sp := range svcObj.Spec.Ports {
			if sp.Port == key.Port && model.IsTCPProtocol(sp.Protocol) {
				return true
			}
		}
		return false
	}
	slices := bySvc[sk]
	if len(slices) == 0 {
		return false
	}
	for _, es := range slices {
		if port, ok := model.ResolveEndpointSlicePort(es, nil, key.Port); ok && port > 0 {
			return true
		}
	}
	return false
}

func collectReadyEndpoints(
	bySvc map[svcKey][]model.EndpointSlice,
	svcMap map[svcKey]*model.Service,
	key model.BackendKey,
) ([]string, int) {
	sk := svcKey{ns: defaultNamespace(key.Namespace), svc: key.Service}
	slices := bySvc[sk]
	svcObj := svcMap[sk]
	v4Set := make(map[string]struct{})
	total := 0
	for _, es := range slices {
		port, ok := model.ResolveEndpointSlicePort(es, svcObj, key.Port)
		if !ok || port == 0 {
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
	// Reject segments starting with ':' or '*' because Rut's RouteTrie treats
	// them as route parameter / catch-all wildcards rather than literal segments.
	for _, seg := range strings.Split(p, "/") {
		if strings.HasPrefix(seg, ":") || strings.HasPrefix(seg, "*") {
			return fmt.Errorf("path %q contains disallowed route capture segment %q", p, seg)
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

func compareCreationTimestamp(a, b string) int {
	if a == b {
		return 0
	}
	ta, errA := time.Parse(time.RFC3339Nano, a)
	tb, errB := time.Parse(time.RFC3339Nano, b)
	hasA := a != "" && errA == nil
	hasB := b != "" && errB == nil
	if hasA != hasB {
		if hasA {
			return -1
		}
		return 1
	}
	if !hasA {
		return 0
	}
	if ta.Before(tb) {
		return -1
	}
	if tb.Before(ta) {
		return 1
	}
	return 0
}

func routeLess(a, b ResolvedRoute) bool {
	// 0. Explicit routes before Ingress defaultBackend fallbacks.
	if a.IsDefaultBackend != b.IsDefaultBackend {
		return !a.IsDefaultBackend
	}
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
	// 4. Method-specific before method-wildcard.
	aHasMethod := a.Method != ""
	bHasMethod := b.Method != ""
	if aHasMethod != bHasMethod {
		return aHasMethod
	}
	// 5. More header matches first.
	if len(a.Headers) != len(b.Headers) {
		return len(a.Headers) > len(b.Headers)
	}
	// 6. Stable deterministic tie-breaks: path, method, kind, oldest
	// creationTimestamp first, hostnames, namespace, and name.
	if a.PathValue != b.PathValue {
		return a.PathValue < b.PathValue
	}
	if a.Method != b.Method {
		return a.Method < b.Method
	}
	if a.SourceKind != b.SourceKind {
		return a.SourceKind < b.SourceKind
	}
	if cmp := compareCreationTimestamp(a.SourceCreationTimestamp, b.SourceCreationTimestamp); cmp != 0 {
		return cmp < 0
	}
	aHosts := strings.Join(a.Hostnames, ",")
	bHosts := strings.Join(b.Hostnames, ",")
	if aHosts != bHosts {
		return aHosts < bHosts
	}
	if a.SourceNamespace != b.SourceNamespace {
		return a.SourceNamespace < b.SourceNamespace
	}
	return a.SourceName < b.SourceName
}

// scopedRoute binds a ResolvedRoute to a single normalized @host scope ("" for global).
type scopedRoute struct {
	hostScope string
	route     ResolvedRoute
}

func scopedRouteLess(a, b scopedRoute) bool {
	if a.route.IsDefaultBackend != b.route.IsDefaultBackend {
		return !a.route.IsDefaultBackend
	}
	// Gateway API precedence ranks hostname specificity before path specificity:
	// specific host scope before global "", exact host before wildcard, and
	// longer wildcard suffix before shorter wildcard suffix.
	if (a.hostScope != "") != (b.hostScope != "") {
		return a.hostScope != ""
	}
	if a.hostScope != "" && b.hostScope != "" {
		aWild := strings.HasPrefix(a.hostScope, "*.")
		bWild := strings.HasPrefix(b.hostScope, "*.")
		if aWild != bWild {
			return !aWild
		}
		if aWild && len(a.hostScope) != len(b.hostScope) {
			return len(a.hostScope) > len(b.hostScope)
		}
	}
	if (a.route.PathType == "Exact") != (b.route.PathType == "Exact") {
		return a.route.PathType == "Exact"
	}
	if len(a.route.PathValue) != len(b.route.PathValue) {
		return len(a.route.PathValue) > len(b.route.PathValue)
	}
	if (a.route.Method != "") != (b.route.Method != "") {
		return a.route.Method != ""
	}
	if len(a.route.Headers) != len(b.route.Headers) {
		return len(a.route.Headers) > len(b.route.Headers)
	}
	// Compare creationTimestamp before falling through to routeLess so a route
	// listing multiple hostnames (e.g. ["*.example.com", "api.example.com"])
	// is not penalized against a newer exact-only route within the same scope.
	if a.route.PathValue == b.route.PathValue && a.route.Method == b.route.Method && a.route.SourceKind == b.route.SourceKind {
		if cmp := compareCreationTimestamp(a.route.SourceCreationTimestamp, b.route.SourceCreationTimestamp); cmp != 0 {
			return cmp < 0
		}
	}
	return routeLess(a.route, b.route)
}

// singleLabelMatchesWildcard reports whether an exact hostname matches a
// single-label wildcard pattern such as "*.example.com".
func singleLabelMatchesWildcard(host, wildcard string) bool {
	if !strings.HasPrefix(wildcard, "*.") || strings.HasPrefix(host, "*.") {
		return false
	}
	suffix := wildcard[1:] // ".example.com"
	if len(host) <= len(suffix) || !strings.HasSuffix(host, suffix) {
		return false
	}
	label := host[:len(host)-len(suffix)]
	return label != "" && !strings.Contains(label, ".")
}

// hostScopeMatchesCandidate reports whether requests routed into groupScope
// can also satisfy cand.hostScope.
func hostScopeMatchesCandidate(cand scopedRoute, groupScope string) bool {
	if cand.hostScope == groupScope || cand.hostScope == "" {
		return true
	}
	if !strings.HasPrefix(cand.hostScope, "*.") {
		return false
	}
	// Ingress wildcard hosts match exactly one DNS label.
	if cand.route.SourceKind == "Ingress" {
		return singleLabelMatchesWildcard(groupScope, cand.hostScope)
	}
	// Gateway API wildcard hosts match any non-empty label prefix before the suffix.
	suffix := cand.hostScope[1:]
	if strings.HasPrefix(groupScope, "*.") {
		groupSuffix := groupScope[1:]
		return len(groupSuffix) > len(suffix) && strings.HasSuffix(groupSuffix, suffix)
	}
	return len(groupScope) > len(suffix) && strings.HasSuffix(groupScope, suffix)
}

// singleLabelWildcardRegex builds a Vectorscan-compatible full-match regex
// enforcing single-label DNS wildcard semantics for an Ingress host pattern.
func singleLabelWildcardRegex(wildcard string) string {
	suffix := strings.TrimSuffix(wildcard[1:], ".")
	var b strings.Builder
	b.WriteString("(?i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
	for i := 0; i < len(suffix); i++ {
		ch := suffix[i]
		if ch == '.' {
			b.WriteString("[.]")
		} else if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('\\')
			b.WriteByte(ch)
		}
	}
	b.WriteString("[.]?(:[0-9]+)?$")
	return b.String()
}

// isStrictSegmentPrefix reports whether ancestor is a strict segment-boundary
// prefix of child (e.g., "/" < "/api" < "/api/v1", while "/api" is NOT a prefix
// of "/apifoo").
func isStrictSegmentPrefix(ancestor, child string) bool {
	if len(ancestor) >= len(child) {
		return false
	}
	if ancestor == "/" {
		return strings.HasPrefix(child, "/")
	}
	trimmed := strings.TrimSuffix(ancestor, "/")
	if !strings.HasPrefix(child, trimmed) {
		return false
	}
	return len(child) > len(trimmed) && child[len(trimmed)] == '/'
}

// routeTrieKey normalizes a literal route path to the segment sequence used by
// Rut's RouteTrie (dropping empty segments and trailing slashes).
func routeTrieKey(p string) string {
	parts := strings.Split(p, "/")
	kept := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg != "" {
			kept = append(kept, seg)
		}
	}
	if len(kept) == 0 {
		return "/"
	}
	return "/" + strings.Join(kept, "/")
}

type prefixReplacementMode int

const (
	prefixReplaceNoOp prefixReplacementMode = iota
	prefixReplaceSingle
	prefixReplaceSplitBoundary
)

type prefixReplacementPlan struct {
	mode       prefixReplacementMode
	matchTrim  string
	matchSlash string
	replace    string
}

// planPrefixReplacement maps Gateway API ReplacePrefixMatch semantics onto
// raw byte-prefix stripping without introducing double slashes or dropping the
// segment separator.
func planPrefixReplacement(matchPrefix, replacePrefix string) prefixReplacementPlan {
	if replacePrefix == "" {
		replacePrefix = "/"
	}
	matchTrim := strings.TrimRight(matchPrefix, "/")
	repTrim := strings.TrimRight(replacePrefix, "/")

	if matchTrim == "" {
		if repTrim == "" {
			return prefixReplacementPlan{mode: prefixReplaceNoOp}
		}
		return prefixReplacementPlan{
			mode:       prefixReplaceSingle,
			matchTrim:  "/",
			matchSlash: "/",
			replace:    repTrim + "/",
		}
	}

	if repTrim == "" {
		return prefixReplacementPlan{
			mode:       prefixReplaceSplitBoundary,
			matchTrim:  matchTrim,
			matchSlash: matchTrim + "/",
			replace:    "/",
		}
	}

	if strings.HasSuffix(replacePrefix, "/") {
		return prefixReplacementPlan{
			mode:       prefixReplaceSplitBoundary,
			matchTrim:  matchTrim,
			matchSlash: matchTrim + "/",
			replace:    repTrim + "/",
		}
	}

	return prefixReplacementPlan{
		mode:       prefixReplaceSingle,
		matchTrim:  matchTrim,
		matchSlash: matchTrim + "/",
		replace:    repTrim,
	}
}

const redirectAuthorityHostHelper = `func redirectAuthorityHost(_ rawHost: str) -> str {
    let authority = rawHost.trim()
    guard !authority.isEmpty else { nil }
    if authority.hasPrefix("[") {
        guard let closeIdx = authority.find("]") else { nil }
        guard closeIdx > 1 else { nil }
        let hostEnd = closeIdx + 1
        guard !hostEnd.overflow else { nil }
        guard let tail = authority.slice(hostEnd.value, authority.len) else { nil }
        guard tail == "" || tail.matches(re"^:[0-9]*$") else { nil }
        guard let host = authority.slice(0, hostEnd.value) else { nil }
        host
    } else {
        if let colonIdx = authority.find(":") {
            guard colonIdx > 0 else { nil }
            guard let tail = authority.slice(colonIdx, authority.len) else { nil }
            guard tail.matches(re"^:[0-9]*$") else { nil }
            guard let host = authority.slice(0, colonIdx) else { nil }
            host
        } else {
            authority
        }
    }
}
`

const replacePathPrefixHelper = `func replacePathPrefix(_ path: str, _ pathOnly: str, _ matchTrim: str, _ matchSlash: str, _ replace: str) -> str {
    if pathOnly == matchTrim {
        replace + path.trimPrefix(matchTrim)
    } else {
        replace + path.trimPrefix(matchSlash)
    }
}
`

const appendQueryHelper = `func appendQuery(_ path: str, _ query: str) -> str {
    if query == "" {
        path
    } else {
        path + "?" + query
    }
}
`

type rutEmitState struct {
	needsRedirectAuthorityHelper bool
	needsReplacePrefixHelper     bool
	needsAppendQueryHelper       bool
}

// emitRutSource renders valid Rutlang (.rut) source matching docs/language-card.md.
// When denseZeroBased is true, upstream declarations are emitted in exact dense
// 0-based slot order (0..maxSlot) with unreferenced tombstones filling any gap
// slot so Rut's compiler-assigned 0-based upstream index matches RUTE's
// upstream_id 1:1.
func emitRutSource(
	listenPort uint16,
	backends []BackendBinding,
	routes []ResolvedRoute,
	denseZeroBased bool,
) (string, error) {
	var b strings.Builder
	b.WriteString("// Generated by rut-gateway-translate. Do not edit manually.\n")
	if listenPort > 0 {
		fmt.Fprintf(&b, "listen :%d\n\n", listenPort)
	} else {
		b.WriteString("// no accepted HTTP listener configured\n\n")
	}

	backendByID := make(map[uint32]BackendBinding, len(backends))
	for _, be := range backends {
		backendByID[be.UpstreamID] = be
	}

	emitBackend := func(be BackendBinding) {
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

	if denseZeroBased && len(backends) > 0 {
		maxSlot := backends[len(backends)-1].UpstreamID
		totalSlots := int(maxSlot) + 1
		if totalSlots > MaxUpstreams {
			return "", fmt.Errorf(
				"%w: generated config requires %d upstream slots (including tombstones), exceeding Rut limit of %d",
				ErrUpstreamSlotsExhausted,
				totalSlots,
				MaxUpstreams,
			)
		}
		tombstonePort := uint16(1)
		if listenPort == 1 {
			tombstonePort = 2
		}
		for slot := uint32(0); slot <= maxSlot; slot++ {
			if be, ok := backendByID[slot]; ok {
				emitBackend(be)
			} else {
				fmt.Fprintf(&b, "// upstream_id=%d (retired slot tombstone)\n", slot)
				fmt.Fprintf(&b, "upstream rut_tombstone_%d at \"127.0.0.1:%d\"\n", slot, tombstonePort)
			}
		}
	} else {
		emittedUpstreams := 0
		for _, be := range backends {
			if len(be.IPv4Endpoints) > 0 {
				emittedUpstreams++
			}
		}
		if emittedUpstreams > MaxUpstreams {
			return "", fmt.Errorf(
				"generated config has %d upstream declarations, exceeding Rut limit of %d",
				emittedUpstreams,
				MaxUpstreams,
			)
		}
		for _, be := range backends {
			emitBackend(be)
		}
	}
	if len(backends) > 0 {
		b.WriteString("\n")
	}

	// Expand multi-hostname routes into per-@host scoped entries so Rut's built-in
	// @host("...") decorator handles case folding, trailing-dot, and :port stripping.
	var expanded []scopedRoute
	for _, r := range routes {
		if len(r.Hostnames) == 0 {
			expanded = append(expanded, scopedRoute{hostScope: "", route: r})
		} else {
			for _, h := range r.Hostnames {
				expanded = append(expanded, scopedRoute{hostScope: h, route: r})
			}
		}
	}

	// Detect RouteTrie nodes (hostScope, normalized path) that mix a methodless
	// rule with at least one method-specific rule. RouteTrie::match_key prefers
	// the method-specific slot before evaluating handler conditions, so such nodes
	// must collapse into a single methodless handler to preserve Exact/header/
	// path precedence across methods.
	type routeNodeKey struct {
		hostScope string
		triePath  string
	}
	type routeGroupKey struct {
		hostScope string
		method    string
		path      string
	}
	nodeHasAny := make(map[routeNodeKey]bool)
	nodeHasSpecific := make(map[routeNodeKey]bool)
	hostTriePaths := make(map[string]map[string]struct{})
	hostScopeSet := make(map[string]struct{})
	for _, sr := range expanded {
		triePath := routeTrieKey(sr.route.PathValue)
		nk := routeNodeKey{hostScope: sr.hostScope, triePath: triePath}
		if sr.route.Method == "" {
			nodeHasAny[nk] = true
		} else {
			nodeHasSpecific[nk] = true
		}
		if sr.hostScope != "" {
			hostScopeSet[sr.hostScope] = struct{}{}
			// Both PathPrefix and Exact register prefix-matching RouteTrie nodes in
			// RouteConfig::match_canonical, so either can intercept descendant paths
			// belonging to a fallback host scope.
			if hostTriePaths[sr.hostScope] == nil {
				hostTriePaths[sr.hostScope] = make(map[string]struct{})
			}
			hostTriePaths[sr.hostScope][triePath] = struct{}{}
		}
	}

	// Materialize synthetic dispatch nodes for descendant candidates in less-
	// specific host scopes (wildcard or global "") whenever a more-specific
	// hostScope declares a strict ancestor dispatch node. RouteConfig::match_canonical
	// picks the higher-scoring hostScope trie before running handler guards and
	// never retries fallback hostScopes afterward.
	sortedHostScopes := make([]string, 0, len(hostScopeSet))
	for hs := range hostScopeSet {
		sortedHostScopes = append(sortedHostScopes, hs)
	}
	sort.Strings(sortedHostScopes)

	type syntheticEntry struct {
		hostScope string
		method    string
		triePath  string
	}
	var syntheticEntries []syntheticEntry
	syntheticSeen := make(map[syntheticEntry]struct{})
	for _, hs := range sortedHostScopes {
		ancestors := hostTriePaths[hs]
		if len(ancestors) == 0 {
			continue
		}
		for _, cand := range expanded {
			if cand.hostScope == hs || !hostScopeMatchesCandidate(cand, hs) {
				continue
			}
			candTriePath := routeTrieKey(cand.route.PathValue)
			intercepted := false
			for p := range ancestors {
				if isStrictSegmentPrefix(p, candTriePath) {
					intercepted = true
					break
				}
			}
			if !intercepted {
				continue
			}
			nk := routeNodeKey{hostScope: hs, triePath: candTriePath}
			if cand.route.Method == "" {
				nodeHasAny[nk] = true
			} else {
				nodeHasSpecific[nk] = true
			}
			se := syntheticEntry{hostScope: hs, method: cand.route.Method, triePath: candTriePath}
			if _, dup := syntheticSeen[se]; !dup {
				syntheticSeen[se] = struct{}{}
				syntheticEntries = append(syntheticEntries, se)
			}
		}
	}

	collapseNode := make(map[routeNodeKey]bool)
	for nk := range nodeHasAny {
		if nodeHasSpecific[nk] {
			collapseNode[nk] = true
		}
	}

	var groupOrder []routeGroupKey
	groups := make(map[routeGroupKey][]scopedRoute)
	hasGlobalRootCatchAll := false

	for _, sr := range expanded {
		nk := routeNodeKey{hostScope: sr.hostScope, triePath: routeTrieKey(sr.route.PathValue)}
		method := sr.route.Method
		if collapseNode[nk] {
			method = ""
		}
		k := routeGroupKey{hostScope: nk.hostScope, method: method, path: nk.triePath}
		if _, exists := groups[k]; !exists {
			groupOrder = append(groupOrder, k)
			groups[k] = nil
		}
		groups[k] = append(groups[k], sr)
		if k.hostScope == "" && k.method == "" && k.path == "/" {
			hasGlobalRootCatchAll = true
		}
	}
	for _, se := range syntheticEntries {
		nk := routeNodeKey{hostScope: se.hostScope, triePath: se.triePath}
		method := se.method
		if collapseNode[nk] {
			method = ""
		}
		k := routeGroupKey{hostScope: nk.hostScope, method: method, path: nk.triePath}
		if _, exists := groups[k]; !exists {
			groupOrder = append(groupOrder, k)
			groups[k] = nil
		}
	}

	emittedRoutes := len(groupOrder)
	if !hasGlobalRootCatchAll {
		emittedRoutes++
	}
	if emittedRoutes > MaxRoutes {
		return "", fmt.Errorf(
			"generated config has %d route handlers, exceeding Rut limit of %d",
			emittedRoutes,
			MaxRoutes,
		)
	}

	var routesBuf strings.Builder
	var state rutEmitState

	for _, gk := range groupOrder {
		// Combine direct rules with all applicable less-specific ancestor prefix
		// fallbacks so requests whose Exact/header/method guards fail still fall
		// through to matching less-specific rules instead of returning 404.
		nk := routeNodeKey{hostScope: gk.hostScope, triePath: gk.path}
		direct := groups[gk]
		combined := make([]scopedRoute, 0, len(direct))
		combined = append(combined, direct...)

		for _, cand := range expanded {
			candTriePath := routeTrieKey(cand.route.PathValue)
			candNode := routeNodeKey{hostScope: cand.hostScope, triePath: candTriePath}
			if candNode == nk && (collapseNode[nk] || cand.route.Method == gk.method) {
				continue
			}
			// Host scope must match the group's hostScope, a matching wildcard scope,
			// or global "".
			if !hostScopeMatchesCandidate(cand, gk.hostScope) {
				continue
			}
			// Method-specific groups only admit matching or methodless fallbacks;
			// methodless (including collapsed) groups evaluate any method fallback.
			if gk.method != "" && cand.route.Method != gk.method && cand.route.Method != "" {
				continue
			}
			isAncestor := cand.route.PathType == "PathPrefix" && isStrictSegmentPrefix(candTriePath, gk.path)
			isLessSpecificSamePath := candTriePath == gk.path &&
				(cand.hostScope != gk.hostScope || cand.route.Method != gk.method)
			if !isAncestor && !isLessSpecificSamePath {
				continue
			}
			combined = append(combined, cand)
		}

		sort.SliceStable(combined, func(i, j int) bool {
			return scopedRouteLess(combined[i], combined[j])
		})

		if gk.hostScope != "" {
			fmt.Fprintf(&routesBuf, "@host(%s) ", strconv.Quote(gk.hostScope))
		}
		if gk.method != "" {
			fmt.Fprintf(&routesBuf, "route %s %s {\n", gk.method, strconv.Quote(gk.path))
		} else {
			fmt.Fprintf(&routesBuf, "route %s {\n", strconv.Quote(gk.path))
		}

		active := make([]activeRule, 0, len(combined))
		var redirectIndices []int
		unconditionalEmitted := false
		for _, sr := range combined {
			conds := buildRouteConditions(sr, gk.hostScope, gk.method)
			var redir *model.HTTPRequestRedirect
			for _, f := range sr.route.Filters {
				if f.Type == "RequestRedirect" && f.RequestRedirect != nil {
					redir = f.RequestRedirect
				}
			}
			if redir != nil {
				redirectIndices = append(redirectIndices, len(active))
			}
			active = append(active, activeRule{sr: sr, conds: conds, redirect: redir})
			if len(conds) == 0 {
				unconditionalEmitted = true
				break
			}
		}

		routeStmtCount := 0
		if len(redirectIndices) > 1 {
			return "", fmt.Errorf(
				"route handler %q (host=%q): multiple RequestRedirect rules (%d) in one route are unsupported because Rut allows at most one dynamic Response builder per route",
				gk.path,
				gk.hostScope,
				len(redirectIndices),
			)
		}
		if len(redirectIndices) == 1 {
			// Emit dynamic Response redirects as the direct route terminator after
			// guards (never inside an `if` block), matching src/compiler/analyze.cc.
			redirIdx := redirectIndices[0]
			redir := active[redirIdx]
			guardCount := redirIdx
			if len(redir.conds) > 0 {
				guardCount++
			}
			if redir.redirect.Hostname == "" {
				guardCount += 2
			}
			if guardCount > MaxRouteGuards {
				return "", fmt.Errorf(
					"route handler %q (host=%q): requires %d guard statements, exceeding Rut limit of %d",
					gk.path,
					gk.hostScope,
					guardCount,
					MaxRouteGuards,
				)
			}
			for i := 0; i < redirIdx; i++ {
				term, err := formatNonRedirectTerminator(active[i].sr.route, backendByID)
				if err != nil {
					return "", err
				}
				fmt.Fprintf(&routesBuf, "    guard !(%s) else { %s }\n", strings.Join(active[i].conds, " && "), term)
				routeStmtCount++
			}
			if len(redir.conds) > 0 {
				tail := active[redirIdx+1:]
				elseBody, err := formatRedirectElseBody(tail, unconditionalEmitted, backendByID, gk.path, gk.hostScope)
				if err != nil {
					return "", err
				}
				fmt.Fprintf(&routesBuf, "    guard %s else { %s }\n", strings.Join(redir.conds, " && "), elseBody)
				routeStmtCount++
			}
			routeStmtCount += emitRedirectAction(&routesBuf, "    ", listenPort, redir.sr.route, redir.redirect, &state)
		} else {
			stmts, err := emitNonRedirectChain(
				&routesBuf,
				gk.path,
				gk.hostScope,
				listenPort,
				active,
				unconditionalEmitted,
				backendByID,
				&state,
			)
			if err != nil {
				return "", err
			}
			routeStmtCount += stmts
		}
		if routeStmtCount > MaxRouteStatements {
			return "", fmt.Errorf(
				"route handler %q (host=%q): generated route has %d statements, exceeding Rut limit of %d",
				gk.path,
				gk.hostScope,
				routeStmtCount,
				MaxRouteStatements,
			)
		}
		routesBuf.WriteString("}\n")
	}

	if !hasGlobalRootCatchAll {
		routesBuf.WriteString("route \"/\" { return 404 }\n")
	}

	if state.needsRedirectAuthorityHelper {
		b.WriteString(redirectAuthorityHostHelper)
		b.WriteString("\n")
	}
	if state.needsReplacePrefixHelper {
		b.WriteString(replacePathPrefixHelper)
		b.WriteString("\n")
	}
	if state.needsAppendQueryHelper {
		b.WriteString(appendQueryHelper)
		b.WriteString("\n")
	}
	b.WriteString(routesBuf.String())

	return b.String(), nil
}

func buildRouteConditions(sr scopedRoute, groupHostScope, groupMethod string) []string {
	r := sr.route
	var conds []string
	// Enforce single-label DNS wildcard semantics for Ingress hosts when
	// executing inside a wildcard @host scope (exact @host scopes are checked
	// statically when selecting fallback candidates).
	if r.SourceKind == "Ingress" && strings.HasPrefix(sr.hostScope, "*.") && strings.HasPrefix(groupHostScope, "*.") {
		conds = append(conds, fmt.Sprintf("req.host.or(\"\").trim().matches(re%s)", strconv.Quote(singleLabelWildcardRegex(sr.hostScope))))
	}
	if groupMethod == "" && r.Method != "" {
		conds = append(conds, fmt.Sprintf("req.method == %s", r.Method))
	}
	if r.PathType == "Exact" {
		conds = append(conds, fmt.Sprintf("req.pathOnly == %s", strconv.Quote(r.PathValue)))
	}
	// Check header presence explicitly before value comparison so missing headers
	// never match empty-value header rules.
	for _, h := range r.Headers {
		qName := strconv.Quote(h.Name)
		qVal := strconv.Quote(h.Value)
		conds = append(conds, fmt.Sprintf("req.header(%s) != nil && req.header(%s).or(\"\") == %s", qName, qName, qVal))
	}
	return conds
}

type activeRule struct {
	sr       scopedRoute
	conds    []string
	redirect *model.HTTPRequestRedirect
}

// emitNonRedirectChain emits a compiler-accepted terminal control flow for a
// non-redirect route handler. Every `if` in Rut requires an explicit `else { ... }`,
// nested `if` inside an `else` arm is bounded to one inner `if` whose branches
// are direct terminators (src/compiler/parser.cc:3972-3977,
// src/compiler/analyze.cc:23911-23952), and leading rules beyond that window
// are emitted as negated `guard` statements (capped by HirRoute::kMaxGuards).
func emitNonRedirectChain(
	b *strings.Builder,
	routePath string,
	hostScope string,
	listenPort uint16,
	active []activeRule,
	unconditionalTail bool,
	backendByID map[uint32]BackendBinding,
	state *rutEmitState,
) (int, error) {
	conditionals := active
	hasExplicitFallback := false
	var explicitFallback ResolvedRoute
	if unconditionalTail {
		conditionals = active[:len(active)-1]
		hasExplicitFallback = true
		explicitFallback = active[len(active)-1].sr.route
	}

	if len(conditionals) == 0 {
		if !hasExplicitFallback {
			b.WriteString("    return 404\n")
			return 1, nil
		}
		return emitRouteAction(b, "    ", listenPort, explicitFallback, backendByID, state)
	}

	emitCheckedBlockAction := func(indent string, r ResolvedRoute) error {
		stmts, err := emitRouteAction(b, indent, listenPort, r, backendByID, state)
		if err != nil {
			return err
		}
		if stmts > MaxBlockStatements {
			return fmt.Errorf(
				"route %s/%s (%s %s): generated conditional block has %d statements, exceeding Rut limit of %d",
				r.SourceNamespace,
				r.SourceName,
				r.PathType,
				r.PathValue,
				stmts,
				MaxBlockStatements,
			)
		}
		return nil
	}

	emitFallbackBlock := func(indent string) error {
		if !hasExplicitFallback {
			fmt.Fprintf(b, "%sreturn 404\n", indent)
			return nil
		}
		return emitCheckedBlockAction(indent, explicitFallback)
	}

	if len(conditionals) == 1 {
		fmt.Fprintf(b, "    if %s {\n", strings.Join(conditionals[0].conds, " && "))
		if err := emitCheckedBlockAction("        ", conditionals[0].sr.route); err != nil {
			return 0, err
		}
		b.WriteString("    } else {\n")
		if err := emitFallbackBlock("        "); err != nil {
			return 0, err
		}
		b.WriteString("    }\n")
		return 1, nil
	}

	// With >= 2 conditionals, prefer keeping the last two in `if / else { if / else }`
	// when the inner branch and fallback are plain terminators (saves one guard slot).
	useNestedTail := false
	innerThenTerm := ""
	innerElseTerm := "return 404"
	if t, err := formatNonRedirectTerminator(conditionals[len(conditionals)-1].sr.route, backendByID); err == nil {
		if !hasExplicitFallback {
			useNestedTail = true
			innerThenTerm = t
		} else if ft, ferr := formatNonRedirectTerminator(explicitFallback, backendByID); ferr == nil {
			useNestedTail = true
			innerThenTerm = t
			innerElseTerm = ft
		}
	}

	tailCount := 1
	if useNestedTail {
		tailCount = 2
	}
	guardCount := len(conditionals) - tailCount
	if guardCount > MaxRouteGuards {
		return 0, fmt.Errorf(
			"route handler %q (host=%q): requires %d guard statements, exceeding Rut limit of %d",
			routePath,
			hostScope,
			guardCount,
			MaxRouteGuards,
		)
	}

	routeStmts := 0
	for i := 0; i < guardCount; i++ {
		term, err := formatNonRedirectTerminator(conditionals[i].sr.route, backendByID)
		if err != nil {
			return 0, err
		}
		fmt.Fprintf(b, "    guard !(%s) else { %s }\n", strings.Join(conditionals[i].conds, " && "), term)
		routeStmts++
	}

	if useNestedTail {
		outer := conditionals[guardCount]
		inner := conditionals[guardCount+1]
		fmt.Fprintf(b, "    if %s {\n", strings.Join(outer.conds, " && "))
		if err := emitCheckedBlockAction("        ", outer.sr.route); err != nil {
			return 0, err
		}
		b.WriteString("    } else {\n")
		fmt.Fprintf(b, "        if %s {\n", strings.Join(inner.conds, " && "))
		fmt.Fprintf(b, "            %s\n", innerThenTerm)
		b.WriteString("        } else {\n")
		fmt.Fprintf(b, "            %s\n", innerElseTerm)
		b.WriteString("        }\n")
		b.WriteString("    }\n")
		return routeStmts + 1, nil
	}

	last := conditionals[guardCount]
	fmt.Fprintf(b, "    if %s {\n", strings.Join(last.conds, " && "))
	if err := emitCheckedBlockAction("        ", last.sr.route); err != nil {
		return 0, err
	}
	b.WriteString("    } else {\n")
	if err := emitFallbackBlock("        "); err != nil {
		return 0, err
	}
	b.WriteString("    }\n")
	return routeStmts + 1, nil
}

func formatRedirectElseBody(
	tail []activeRule,
	unconditionalTail bool,
	backendByID map[uint32]BackendBinding,
	routePath string,
	hostScope string,
) (string, error) {
	if !unconditionalTail {
		switch len(tail) {
		case 0:
			return "return 404", nil
		case 1:
			term, err := formatNonRedirectTerminator(tail[0].sr.route, backendByID)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("if %s { %s } else { return 404 }", strings.Join(tail[0].conds, " && "), term), nil
		default:
			return "", fmt.Errorf(
				"route handler %q (host=%q): too many conditional fallback rules (%d) after RequestRedirect for Rut guard terminator",
				routePath, hostScope, len(tail),
			)
		}
	}
	switch len(tail) {
	case 1:
		return formatNonRedirectTerminator(tail[0].sr.route, backendByID)
	case 2:
		term1, err := formatNonRedirectTerminator(tail[0].sr.route, backendByID)
		if err != nil {
			return "", err
		}
		term2, err := formatNonRedirectTerminator(tail[1].sr.route, backendByID)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("if %s { %s } else { %s }", strings.Join(tail[0].conds, " && "), term1, term2), nil
	default:
		return "", fmt.Errorf(
			"route handler %q (host=%q): too many conditional fallback rules (%d) after RequestRedirect for Rut guard terminator",
			routePath, hostScope, len(tail)-1,
		)
	}
}

func formatNonRedirectTerminator(
	r ResolvedRoute,
	backendByID map[uint32]BackendBinding,
) (string, error) {
	for _, f := range r.Filters {
		if f.Type == "RequestHeaderModifier" && f.RequestHeaderModifier != nil &&
			(len(f.RequestHeaderModifier.Set) > 0 || len(f.RequestHeaderModifier.Add) > 0 || len(f.RequestHeaderModifier.Remove) > 0) {
			return "", fmt.Errorf(
				"route %s/%s (%s %s): RequestHeaderModifier cannot be combined with a conditional RequestRedirect in the same route handler",
				r.SourceNamespace, r.SourceName, r.PathType, r.PathValue,
			)
		}
	}
	var rewriteFilter *model.HTTPURLRewrite
	for _, f := range r.Filters {
		if f.Type == "URLRewrite" && f.URLRewrite != nil {
			rewriteFilter = f.URLRewrite
		}
	}
	if len(r.Backends) == 0 {
		return "return 500", nil
	}
	primary := r.Backends[0]
	if primary.RefError != "" {
		return "return 500", nil
	}
	be, ok := backendByID[primary.UpstreamID]
	if !ok || be.Key != primary.Key || len(be.IPv4Endpoints) == 0 {
		return "return 503", nil
	}
	if rewriteFilter != nil && rewriteFilter.Path != nil && rewriteFilter.Path.Type == "ReplacePrefixMatch" {
		plan := planPrefixReplacement(r.PathValue, rewriteFilter.Path.ReplacePrefixMatch)
		switch plan.mode {
		case prefixReplaceNoOp:
			return fmt.Sprintf("return forward(%s, load_balance: .roundRobin)", be.UpstreamName), nil
		case prefixReplaceSingle:
			return fmt.Sprintf(
				"return forward(%s, load_balance: .roundRobin, target_transform: { strip_prefix: %s, replace_prefix: %s, mode: .rawPrefix })",
				be.UpstreamName,
				strconv.Quote(plan.matchTrim),
				strconv.Quote(plan.replace),
			), nil
		case prefixReplaceSplitBoundary:
			return "", fmt.Errorf(
				"route %s/%s (%s %s): split-boundary URLRewrite cannot be combined with a conditional RequestRedirect in the same route handler",
				r.SourceNamespace, r.SourceName, r.PathType, r.PathValue,
			)
		}
	}
	return fmt.Sprintf("return forward(%s, load_balance: .roundRobin)", be.UpstreamName), nil
}

func emitRouteAction(
	b *strings.Builder,
	indent string,
	listenPort uint16,
	r ResolvedRoute,
	backendByID map[uint32]BackendBinding,
	state *rutEmitState,
) (int, error) {
	var redirectFilter *model.HTTPRequestRedirect
	var rewriteFilter *model.HTTPURLRewrite
	stmtCount := 0

	for _, f := range r.Filters {
		switch f.Type {
		case "RequestHeaderModifier":
			if f.RequestHeaderModifier != nil {
				for _, s := range f.RequestHeaderModifier.Set {
					fmt.Fprintf(b, "%sreq.set(%s, %s)\n", indent, strconv.Quote(s.Name), strconv.Quote(s.Value))
					stmtCount++
				}
				for _, a := range f.RequestHeaderModifier.Add {
					fmt.Fprintf(b, "%sreq.add(%s, %s)\n", indent, strconv.Quote(a.Name), strconv.Quote(a.Value))
					stmtCount++
				}
				for _, rem := range f.RequestHeaderModifier.Remove {
					fmt.Fprintf(b, "%sreq.remove(%s)\n", indent, strconv.Quote(rem))
					stmtCount++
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
		redirectStmts := emitRedirectAction(b, indent, listenPort, r, redirectFilter, state)
		return stmtCount + redirectStmts, nil
	}

	if len(r.Backends) == 0 {
		fmt.Fprintf(b, "%sreturn 500\n", indent)
		return stmtCount + 1, nil
	}

	primary := r.Backends[0]
	if primary.RefError != "" {
		fmt.Fprintf(b, "%s// backend error: %s (%s)\n", indent, primary.RefError, primary.Key.String())
		fmt.Fprintf(b, "%sreturn 500\n", indent)
		return stmtCount + 1, nil
	}
	be, ok := backendByID[primary.UpstreamID]
	if !ok || be.Key != primary.Key || len(be.IPv4Endpoints) == 0 {
		fmt.Fprintf(b, "%s// backend %s has no ready IPv4 endpoints\n", indent, primary.Key.String())
		fmt.Fprintf(b, "%sreturn 503\n", indent)
		return stmtCount + 1, nil
	}

	if rewriteFilter != nil && rewriteFilter.Path != nil && rewriteFilter.Path.Type == "ReplacePrefixMatch" {
		plan := planPrefixReplacement(r.PathValue, rewriteFilter.Path.ReplacePrefixMatch)
		switch plan.mode {
		case prefixReplaceNoOp:
			fmt.Fprintf(b, "%sreturn forward(%s, load_balance: .roundRobin)\n", indent, be.UpstreamName)
		case prefixReplaceSingle:
			fmt.Fprintf(
				b,
				"%sreturn forward(%s, load_balance: .roundRobin, target_transform: { strip_prefix: %s, replace_prefix: %s, mode: .rawPrefix })\n",
				indent,
				be.UpstreamName,
				strconv.Quote(plan.matchTrim),
				strconv.Quote(plan.replace),
			)
		case prefixReplaceSplitBoundary:
			fmt.Fprintf(b, "%sif req.pathOnly == %s {\n", indent, strconv.Quote(plan.matchTrim))
			fmt.Fprintf(
				b,
				"%s    return forward(%s, load_balance: .roundRobin, target_transform: { strip_prefix: %s, replace_prefix: %s, mode: .rawPrefix })\n",
				indent,
				be.UpstreamName,
				strconv.Quote(plan.matchTrim),
				strconv.Quote(plan.replace),
			)
			fmt.Fprintf(b, "%s} else {\n", indent)
			fmt.Fprintf(
				b,
				"%s    return forward(%s, load_balance: .roundRobin, target_transform: { strip_prefix: %s, replace_prefix: %s, mode: .rawPrefix })\n",
				indent,
				be.UpstreamName,
				strconv.Quote(plan.matchSlash),
				strconv.Quote(plan.replace),
			)
			fmt.Fprintf(b, "%s}\n", indent)
		}
		return stmtCount + 1, nil
	}

	fmt.Fprintf(b, "%sreturn forward(%s, load_balance: .roundRobin)\n", indent, be.UpstreamName)
	return stmtCount + 1, nil
}

func resolveRedirectPort(rawScheme, scheme string, explicitPort, listenPort uint16) uint16 {
	if explicitPort != 0 {
		return explicitPort
	}
	if rawScheme != "" {
		switch scheme {
		case "http":
			return 80
		case "https":
			return 443
		}
	}
	return listenPort
}

func emitRedirectAction(
	b *strings.Builder,
	indent string,
	listenPort uint16,
	r ResolvedRoute,
	rf *model.HTTPRequestRedirect,
	state *rutEmitState,
) int {
	status := rf.StatusCode
	if status == 0 {
		status = 302
	}

	// Compute the path portion: ReplaceFullPath (literal), ReplacePrefixMatch,
	// or preserve incoming req.path.
	pathExpr := "req.path"
	staticPath := ""
	isStaticPath := false
	if rf.Path != nil {
		switch rf.Path.Type {
		case "ReplaceFullPath":
			staticPath = rf.Path.ReplaceFullPath
			if staticPath == "" {
				staticPath = "/"
			}
			state.needsAppendQueryHelper = true
			pathExpr = fmt.Sprintf("appendQuery(%s, req.queryString.or(\"\"))", strconv.Quote(staticPath))
			isStaticPath = true
		case "ReplacePrefixMatch":
			plan := planPrefixReplacement(r.PathValue, rf.Path.ReplacePrefixMatch)
			switch plan.mode {
			case prefixReplaceNoOp:
				pathExpr = "req.path"
			case prefixReplaceSingle:
				pathExpr = fmt.Sprintf("%s + req.path.trimPrefix(%s)", strconv.Quote(plan.replace), strconv.Quote(plan.matchTrim))
			case prefixReplaceSplitBoundary:
				state.needsReplacePrefixHelper = true
				pathExpr = fmt.Sprintf(
					"replacePathPrefix(req.path, req.pathOnly, %s, %s, %s)",
					strconv.Quote(plan.matchTrim),
					strconv.Quote(plan.matchSlash),
					strconv.Quote(plan.replace),
				)
			}
		}
	}

	// Always emit an absolute Location anchored to the resolved or original
	// authority so path values beginning with "//" (e.g. /old//attacker.example)
	// cannot be interpreted by clients as network-path (protocol-relative) URLs.
	rawScheme := strings.ToLower(strings.TrimSpace(rf.Scheme))
	scheme := rawScheme
	if scheme == "" {
		scheme = "http"
	}
	port := resolveRedirectPort(rawScheme, scheme, rf.Port, listenPort)
	portSuffix := ""
	if port != 0 && !((scheme == "http" && port == 80) || (scheme == "https" && port == 443)) {
		portSuffix = fmt.Sprintf(":%d", port)
	}
	var locExpr string
	stmtCount := 0
	if rf.Hostname != "" {
		hostPart := rf.Hostname + portSuffix
		if isStaticPath {
			locExpr = fmt.Sprintf("appendQuery(%s, req.queryString.or(\"\"))", strconv.Quote(scheme+"://"+hostPart+staticPath))
		} else {
			locExpr = fmt.Sprintf("%s + %s", strconv.Quote(scheme+"://"+hostPart), pathExpr)
		}
	} else {
		state.needsRedirectAuthorityHelper = true
		fmt.Fprintf(b, "%sguard let rawRedirectHost = req.host else { return 400 }\n", indent)
		fmt.Fprintf(b, "%sguard let redirectHost = redirectAuthorityHost(rawRedirectHost) else { return 400 }\n", indent)
		stmtCount += 2
		if portSuffix != "" {
			locExpr = fmt.Sprintf("%s + redirectHost + %s + %s", strconv.Quote(scheme+"://"), strconv.Quote(portSuffix), pathExpr)
		} else {
			locExpr = fmt.Sprintf("%s + redirectHost + %s", strconv.Quote(scheme+"://"), pathExpr)
		}
	}

	fmt.Fprintf(b, "%slet resp = response(%d)\n", indent, status)
	fmt.Fprintf(b, "%sresp.set(\"Location\", %s)\n", indent, locExpr)
	fmt.Fprintf(b, "%sreturn resp\n", indent)
	return stmtCount + 3
}
