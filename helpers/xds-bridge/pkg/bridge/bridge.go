package bridge

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/hurricane1026/Rut/helpers/xds-bridge/pkg/xds"
)

const (
	// Rut compiler static emission bounds.
	MaxStaticUpstreamBackends = 8
	MaxUpstreams              = 32
	MaxRoutes                 = 128
	MaxRouteStatements        = 20
	MaxBlockStatements        = 8
	MaxRouteGuards            = 8
)

// Diagnostic reports a structured error or warning produced during translation.
type Diagnostic struct {
	Severity string `json:"severity"` // "error" or "warning"
	Code     string `json:"code,omitempty"`
	Resource string `json:"resource"`
	Message  string `json:"message"`
}

func (d Diagnostic) String() string {
	return fmt.Sprintf("[%s] %s: %s", d.Severity, d.Resource, d.Message)
}

// TranslationError wraps one or more fail-closed Diagnostics.
type TranslationError struct {
	Diagnostics []Diagnostic
}

func (e *TranslationError) Error() string {
	if len(e.Diagnostics) == 0 {
		return "xds bridge: translation failed"
	}
	parts := make([]string, len(e.Diagnostics))
	for i, d := range e.Diagnostics {
		parts[i] = d.String()
	}
	return "xds bridge: " + strings.Join(parts, "; ")
}

// WeightedEndpoint pairs a ready IPv4 host:port with its Envoy load-balancing weight.
type WeightedEndpoint struct {
	Address string `json:"address"`
	Weight  uint16 `json:"weight"`
}

// ClusterBinding binds an Envoy Cluster to a deterministic 0-based Rut upstream_id
// matching src/compiler/analyze.cc upstream declaration order.
type ClusterBinding struct {
	Name             string             `json:"name"`
	UpstreamID       uint32             `json:"upstreamId"`
	UpstreamName     string             `json:"upstreamName"`
	LbPolicy         string             `json:"lbPolicy"`
	ConnectTimeoutMs uint32             `json:"connectTimeoutMs,omitempty"`
	IPv4Endpoints    []string           `json:"ipv4Endpoints,omitempty"`
	WeightedIPv4     []WeightedEndpoint `json:"weightedIpv4,omitempty"`
	TotalEndpoints   int                `json:"totalEndpoints"`
}

// TranslationResult is the deterministic output of TranslateSnapshot.
type TranslationResult struct {
	VersionInfo     string            `json:"versionInfo,omitempty"`
	ListenAddress   string            `json:"listenAddress,omitempty"`
	ListenPort      uint16            `json:"listenPort"`
	ClusterIDs      map[string]uint32 `json:"clusterIds"`
	OrderedClusters []ClusterBinding  `json:"clusters"`
	RutSource       string            `json:"-"`
	Diagnostics     []Diagnostic      `json:"diagnostics,omitempty"`
}

type resolvedRoute struct {
	origIndex     int
	vhostName     string
	routeName     string
	hostScope     string // "" for wildcard "*", or normalized hostname / "*.domain"
	strictNoPort  bool   // true when IgnorePortInHostMatching==false on a non-wildcard hostScope
	isExact       bool
	pathValue     string
	headers       []xds.HeaderMatcher
	clusterName   string
	clusterID     uint32
	prefixRewrite string
	directResp    *xds.DirectResponseAction
	redirect      *xds.RedirectAction
}

// TranslateSnapshot deterministically translates an Envoy v3 xDS Snapshot into
// 0-based cluster->upstream_id bindings and valid Rutlang (.rut) source.
// Unsupported or unsafe configurations fail closed with a *TranslationError.
func TranslateSnapshot(snap *xds.Snapshot) (*TranslationResult, error) {
	if snap == nil {
		return nil, errors.New("xds bridge: nil snapshot")
	}

	var errs []Diagnostic
	var warnings []Diagnostic

	// 1. Validate LDS listeners (single primary cleartext HTTP port & IPv4 bind address,
	// fail-closed on TLS/multi-port/non-IPv4 bind/unimplemented HTTP filters).
	listenAddr := ""
	listenPort := uint16(8080)
	listenSet := false
	referencedRouteConfigs := make(map[string]struct{})

	for i, l := range snap.Listeners {
		resName := fmt.Sprintf("listener/%s", l.Name)
		if l.Name == "" {
			resName = fmt.Sprintf("listener[%d]", i)
		}
		if err := validateControlName("listener", l.Name); err != nil {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: fmt.Sprintf("listener[%d]", i),
				Message:  err.Error(),
			})
			continue
		}
		proto := strings.ToUpper(strings.TrimSpace(l.Protocol))
		if l.TLS || proto == "HTTPS" || proto == "TLS" {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: resName,
				Message:  "TLS/HTTPS listener is rejected fail-closed by cleartext xDS bridge (configure native Rut tls or SDS support)",
			})
			continue
		}
		if proto != "" && proto != "HTTP" {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: resName,
				Message:  fmt.Sprintf("unsupported listener protocol %q (only HTTP is supported)", l.Protocol),
			})
			continue
		}
		if l.Port == 0 {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: resName,
				Message:  "listener port must be > 0",
			})
			continue
		}
		normAddr, err := normalizeListenerAddress(l.Address)
		if err != nil {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: resName,
				Message:  err.Error(),
			})
			continue
		}
		if listenSet && (l.Port != listenPort || normAddr != listenAddr) {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: resName,
				Message:  fmt.Sprintf("multiple distinct HTTP listeners (%s:%d != %s:%d) are unsupported by single-listener .rut output", nonEmptyOr(normAddr, "0.0.0.0"), l.Port, nonEmptyOr(listenAddr, "0.0.0.0"), listenPort),
			})
			continue
		}
		listenAddr = normAddr
		listenPort = l.Port
		listenSet = true
		if l.RouteConfigName != "" {
			referencedRouteConfigs[l.RouteConfigName] = struct{}{}
		}

		for _, hf := range l.HttpFilters {
			if err := validateEnabledHttpFilter(hf); err != nil {
				errs = append(errs, Diagnostic{
					Severity: "error",
					Resource: fmt.Sprintf("%s/http_filter/%s", resName, hf.Name),
					Message:  err.Error(),
				})
			}
		}
	}

	// Validate top-level HTTP filters fail-closed.
	for _, hf := range snap.HttpFilters {
		if err := validateEnabledHttpFilter(hf); err != nil {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: fmt.Sprintf("http_filters/%s", hf.Name),
				Message:  err.Error(),
			})
		}
	}

	// 2. Validate EDS priorities fail-closed (reject nonzero failover priorities).
	edsByCluster := make(map[string][]xds.ClusterLoadAssignment, len(snap.Endpoints))
	for i, cla := range snap.Endpoints {
		if err := validateControlName("endpoint cluster_name", cla.ClusterName); err != nil {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: fmt.Sprintf("endpoint[%d]", i),
				Message:  err.Error(),
			})
			continue
		}
		for _, loc := range cla.Endpoints {
			if loc.Priority != 0 {
				errs = append(errs, Diagnostic{
					Severity: "error",
					Resource: fmt.Sprintf("endpoint/%s", cla.ClusterName),
					Message:  fmt.Sprintf("nonzero EDS failover priority %d in locality %q is unsupported (fail-closed; refusing to merge into active priority-0 pool)", loc.Priority, loc.Zone),
				})
			}
		}
		edsByCluster[cla.ClusterName] = append(edsByCluster[cla.ClusterName], cla)
	}

	// 3. Index CDS clusters.
	clusterByName := make(map[string]xds.Cluster, len(snap.Clusters))
	clusterNames := make([]string, 0, len(snap.Clusters))
	for i, c := range snap.Clusters {
		if strings.TrimSpace(c.Name) == "" {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: fmt.Sprintf("cluster[%d]", i),
				Message:  "cluster name must not be empty",
			})
			continue
		}
		if err := validateControlName("cluster", c.Name); err != nil {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: fmt.Sprintf("cluster[%d]", i),
				Message:  err.Error(),
			})
			continue
		}
		if _, dup := clusterByName[c.Name]; dup {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: fmt.Sprintf("cluster/%s", c.Name),
				Message:  "duplicate cluster name",
			})
			continue
		}
		clusterByName[c.Name] = c
		clusterNames = append(clusterNames, c.Name)
	}
	sort.Strings(clusterNames)

	// Determine route-referenced clusters so static .rut upstream declarations
	// and AssignClusterIDs assign identical 0-based upstream_ids.
	filterByRouteRefs := len(snap.RouteConfigs) > 0
	routeReferencedClusters := referencedClustersFromRouteConfigs(activeRouteConfigsFromSnapshot(snap))

	// Collect ready IPv4 endpoints per cluster and assign contiguous 0-based
	// upstream_ids strictly matching emitted `upstream` declarations in .rut
	// (matching src/compiler/analyze.cc 0-based upstream slot assignment).
	clusterIDs := make(map[string]uint32, len(clusterNames))
	clusterIPv6Counts := make(map[string]int, len(clusterNames))
	orderedClusters := make([]ClusterBinding, 0, len(clusterNames))
	for _, name := range clusterNames {
		if filterByRouteRefs {
			if _, referenced := routeReferencedClusters[name]; !referenced {
				continue
			}
		}
		c := clusterByName[name]
		if err := validateConnectTimeoutMs(c.ConnectTimeoutMs); err != nil {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: fmt.Sprintf("cluster/%s", name),
				Message:  err.Error(),
			})
			continue
		}
		weightedV4, v4, v6Count, total, err := collectReadyIPv4Endpoints(edsByCluster[name])
		if err != nil {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: fmt.Sprintf("endpoint/%s", name),
				Message:  err.Error(),
			})
			continue
		}
		clusterIPv6Counts[name] = v6Count
		if len(v4) == 0 {
			continue
		}
		if len(v4) > MaxStaticUpstreamBackends {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: fmt.Sprintf("cluster/%s", name),
				Message:  fmt.Sprintf("cluster %q has %d ready IPv4 endpoints, exceeding Rut static upstream limit of %d (fail-closed; refusing to truncate backends)", name, len(v4), MaxStaticUpstreamBackends),
			})
			continue
		}
		uid := uint32(len(orderedClusters))
		clusterIDs[name] = uid
		lbPolicy, adaptedNote := mapLbPolicy(c.LbPolicy)
		if adaptedNote != "" {
			warnings = append(warnings, Diagnostic{
				Severity: "warning",
				Code:     "lb_policy_adapted",
				Resource: fmt.Sprintf("cluster/%s", name),
				Message:  adaptedNote,
			})
		}
		if len(c.HealthChecks) > 0 {
			warnings = append(warnings, Diagnostic{
				Severity: "warning",
				Code:     "cluster_health_check_not_emitted",
				Resource: fmt.Sprintf("cluster/%s", name),
				Message:  fmt.Sprintf("cluster %q active health_checks (%d) are not emitted in static .rut output; configure Rut active health probes separately", name, len(c.HealthChecks)),
			})
		}
		if c.OutlierDetection != nil {
			warnings = append(warnings, Diagnostic{
				Severity: "warning",
				Code:     "cluster_outlier_detection_not_emitted",
				Resource: fmt.Sprintf("cluster/%s", name),
				Message:  fmt.Sprintf("cluster %q outlier_detection is not emitted in static .rut output; configure Rut circuit-breaker policy separately", name),
			})
		}
		orderedClusters = append(orderedClusters, ClusterBinding{
			Name:             name,
			UpstreamID:       uid,
			UpstreamName:     fmt.Sprintf("cluster_%d", uid),
			LbPolicy:         lbPolicy,
			ConnectTimeoutMs: c.ConnectTimeoutMs,
			IPv4Endpoints:    v4,
			WeightedIPv4:     weightedV4,
			TotalEndpoints:   total,
		})
	}

	// 4. Resolve active RDS RouteConfigurations.
	rcByName := make(map[string]xds.RouteConfiguration, len(snap.RouteConfigs))
	for _, rc := range snap.RouteConfigs {
		rcByName[rc.Name] = rc
	}
	var activeRCs []xds.RouteConfiguration
	if len(referencedRouteConfigs) > 0 {
		refNames := make([]string, 0, len(referencedRouteConfigs))
		for name := range referencedRouteConfigs {
			refNames = append(refNames, name)
		}
		sort.Strings(refNames)
		for _, name := range refNames {
			rc, ok := rcByName[name]
			if !ok {
				errs = append(errs, Diagnostic{
					Severity: "error",
					Resource: fmt.Sprintf("route_config/%s", name),
					Message:  "referenced route_config_name not found in snapshot.route_configs",
				})
				continue
			}
			activeRCs = append(activeRCs, rc)
		}
	} else {
		activeRCs = snap.RouteConfigs
	}

	// 5. Validate and expand RDS VirtualHosts & Routes.
	var routes []resolvedRoute
	var declaredHostScopes []string
	declaredHostScopeSeen := make(map[string]struct{})
	origIdx := 0
	claimedDomains := make(map[string]string)

	for rci, rc := range activeRCs {
		if err := validateControlName("route_config", rc.Name); err != nil {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: fmt.Sprintf("route_config[%d]", rci),
				Message:  err.Error(),
			})
			continue
		}
		rcHasWildcard := false
		rcHasNonWildcard := false
		for _, vh := range rc.VirtualHosts {
			for _, rawDomain := range vh.Domains {
				if norm, err := normalizeEnvoyDomain(rawDomain); err == nil {
					if norm == "" {
						rcHasWildcard = true
					} else {
						rcHasNonWildcard = true
					}
				}
			}
		}
		if !rc.IgnorePortInHostMatching && rcHasNonWildcard && rcHasWildcard {
			errs = append(errs, Diagnostic{
				Severity: "error",
				Resource: fmt.Sprintf("route_config/%s", rc.Name),
				Message:  "combining non-wildcard virtual hosts with '*' requires ignore_port_in_host_matching=true (fail-closed: Rut @host strips incoming ports before dispatch)",
			})
			continue
		}

		for vi, vh := range rc.VirtualHosts {
			vhRes := fmt.Sprintf("route_config/%s/virtual_host/%s", rc.Name, vh.Name)
			if vh.Name == "" {
				vhRes = fmt.Sprintf("route_config/%s/virtual_host[%d]", rc.Name, vi)
			}
			if err := validateControlName("virtual_host", vh.Name); err != nil {
				errs = append(errs, Diagnostic{
					Severity: "error",
					Resource: fmt.Sprintf("route_config/%s/virtual_host[%d]", rc.Name, vi),
					Message:  err.Error(),
				})
				continue
			}
			if len(vh.Domains) == 0 {
				errs = append(errs, Diagnostic{
					Severity: "error",
					Resource: vhRes,
					Message:  "virtual_host must declare at least one domain",
				})
				continue
			}

			hostScopes := make([]string, 0, len(vh.Domains))
			seenDomain := make(map[string]struct{}, len(vh.Domains))
			for _, rawDomain := range vh.Domains {
				norm, err := normalizeEnvoyDomain(rawDomain)
				if err != nil {
					errs = append(errs, Diagnostic{
						Severity: "error",
						Resource: vhRes,
						Message:  err.Error(),
					})
					continue
				}
				if prev, exists := claimedDomains[norm]; exists && prev != vhRes {
					errs = append(errs, Diagnostic{
						Severity: "error",
						Resource: vhRes,
						Message:  fmt.Sprintf("duplicate domain %q already claimed by %s", rawDomain, prev),
					})
					continue
				}
				claimedDomains[norm] = vhRes
				if _, dup := seenDomain[norm]; !dup {
					seenDomain[norm] = struct{}{}
					hostScopes = append(hostScopes, norm)
				}
				if _, seen := declaredHostScopeSeen[norm]; !seen {
					declaredHostScopeSeen[norm] = struct{}{}
					declaredHostScopes = append(declaredHostScopes, norm)
				}
			}

			for ri, r := range vh.Routes {
				rRes := fmt.Sprintf("%s/route[%d]", vhRes, ri)
				if r.Name != "" {
					rRes = fmt.Sprintf("%s/route/%s", vhRes, r.Name)
				}
				if err := validateControlName("route", r.Name); err != nil {
					errs = append(errs, Diagnostic{
						Severity: "error",
						Resource: fmt.Sprintf("%s/route[%d]", vhRes, ri),
						Message:  err.Error(),
					})
					continue
				}

				if r.Match.SafeRegex != "" {
					errs = append(errs, Diagnostic{
						Severity: "error",
						Resource: rRes,
						Message:  fmt.Sprintf("safe_regex path match %q is unsupported (fail-closed)", r.Match.SafeRegex),
					})
					continue
				}
				if r.Match.Path != "" && r.Match.Prefix != "" {
					errs = append(errs, Diagnostic{
						Severity: "error",
						Resource: rRes,
						Message:  "route match cannot specify both path and prefix",
					})
					continue
				}
				if r.Match.Path == "" && r.Match.Prefix == "" {
					errs = append(errs, Diagnostic{
						Severity: "error",
						Resource: rRes,
						Message:  "route match must specify either path or prefix",
					})
					continue
				}

				isExact := r.Match.Path != ""
				pathVal := r.Match.Prefix
				if isExact {
					pathVal = r.Match.Path
				}
				if err := validatePath(pathVal); err != nil {
					errs = append(errs, Diagnostic{
						Severity: "error",
						Resource: rRes,
						Message:  err.Error(),
					})
					continue
				}
				// Envoy prefix matches are raw string prefixes (e.g. "/api" matches "/apiv2").
				// Rut's segment-based RouteTrie can only preserve exact Envoy raw-prefix semantics
				// for "/" and "/"-terminated prefixes (e.g. "/api/"). Reject non-root prefixes
				// without a trailing "/" fail-closed.
				if !isExact && pathVal != "/" && !strings.HasSuffix(pathVal, "/") {
					errs = append(errs, Diagnostic{
						Severity: "error",
						Resource: rRes,
						Message:  fmt.Sprintf("non-root prefix %q without trailing '/' is unsupported (fail-closed: Rut RouteTrie is segment-based and cannot match sibling raw prefixes; use %q or exact path match)", pathVal, pathVal+"/"),
					})
					continue
				}

				headerOK := true
				for _, hm := range r.Match.Headers {
					if hm.SafeRegexMatch != "" {
						errs = append(errs, Diagnostic{
							Severity: "error",
							Resource: rRes,
							Message:  fmt.Sprintf("header %q safe_regex_match %q is unsupported (fail-closed)", hm.Name, hm.SafeRegexMatch),
						})
						headerOK = false
						continue
					}
					if err := validateHeaderName(hm.Name); err != nil {
						errs = append(errs, Diagnostic{
							Severity: "error",
							Resource: rRes,
							Message:  err.Error(),
						})
						headerOK = false
						continue
					}
					if (hm.ExactMatch == nil) == (hm.PresentMatch == nil) {
						errs = append(errs, Diagnostic{
							Severity: "error",
							Resource: rRes,
							Message:  fmt.Sprintf("header %q must specify exactly one of exact_match or present_match", hm.Name),
						})
						headerOK = false
						continue
					}
				}
				if !headerOK {
					continue
				}

				actionCount := 0
				if r.Route != nil {
					actionCount++
				}
				if r.DirectResponse != nil {
					actionCount++
				}
				if r.Redirect != nil {
					actionCount++
				}
				if actionCount != 1 {
					errs = append(errs, Diagnostic{
						Severity: "error",
						Resource: rRes,
						Message:  "route must specify exactly one of route, direct_response, or redirect",
					})
					continue
				}

				var clusterName string
				var clusterID uint32
				var prefixRewrite string
				if r.Route != nil {
					if r.Route.Cluster != "" && r.Route.WeightedClusters != nil {
						errs = append(errs, Diagnostic{
							Severity: "error",
							Resource: rRes,
							Message:  "route action cannot specify both cluster and weighted_clusters",
						})
						continue
					}
					if r.Route.WeightedClusters != nil {
						var activeClusters []xds.ClusterWeight
						for _, cw := range r.Route.WeightedClusters.Clusters {
							if cw.Weight > 0 {
								activeClusters = append(activeClusters, cw)
							}
						}
						if len(activeClusters) == 0 {
							errs = append(errs, Diagnostic{
								Severity: "error",
								Resource: rRes,
								Message:  "weighted_clusters has no clusters with weight > 0",
							})
							continue
						}
						if len(activeClusters) > 1 {
							errs = append(errs, Diagnostic{
								Severity: "error",
								Resource: rRes,
								Message:  fmt.Sprintf("weighted_clusters with %d active clusters is unsupported (fail-closed; refusing to drop clusters)", len(activeClusters)),
							})
							continue
						}
						clusterName = activeClusters[0].Name
					} else {
						clusterName = r.Route.Cluster
					}
					if clusterName == "" {
						errs = append(errs, Diagnostic{
							Severity: "error",
							Resource: rRes,
							Message:  "route action missing target cluster",
						})
						continue
					}
					if _, declared := clusterByName[clusterName]; !declared {
						errs = append(errs, Diagnostic{
							Severity: "error",
							Resource: rRes,
							Message:  fmt.Sprintf("unknown cluster reference %q", clusterName),
						})
						continue
					}
					uid, emitted := clusterIDs[clusterName]
					if !emitted {
						errs = append(errs, Diagnostic{
							Severity: "error",
							Resource: rRes,
							Message:  fmt.Sprintf("referenced cluster %q has no ready IPv4 endpoints for static .rut upstream declaration (fail-closed to keep .rut and RUTE upstream_id slots aligned)", clusterName),
						})
						continue
					}
					if v6 := clusterIPv6Counts[clusterName]; v6 > 0 {
						errs = append(errs, Diagnostic{
							Severity: "error",
							Resource: rRes,
							Message:  fmt.Sprintf("referenced cluster %q contains %d active IPv6 endpoints which cannot be emitted into standalone .rut upstreams (fail-closed; use RUTE v1 fast-path snapshots for IPv6/dual-stack pools)", clusterName, v6),
						})
						continue
					}
					clusterID = uid
					if r.Route.PrefixRewrite != "" {
						if err := validateRewritePath(r.Route.PrefixRewrite); err != nil {
							errs = append(errs, Diagnostic{
								Severity: "error",
								Resource: rRes,
								Message:  fmt.Sprintf("prefix_rewrite: %v", err),
							})
							continue
						}
						prefixRewrite = r.Route.PrefixRewrite
					}
					if r.Route.TimeoutMs > 0 {
						warnings = append(warnings, Diagnostic{
							Severity: "warning",
							Code:     "route_timeout_not_emitted",
							Resource: rRes,
							Message:  fmt.Sprintf("route timeout_ms=%d is not emitted in static .rut output; configure explicit runtime timeout policy", r.Route.TimeoutMs),
						})
					}
				}

				if r.DirectResponse != nil {
					if r.DirectResponse.Status < 100 || r.DirectResponse.Status > 599 {
						errs = append(errs, Diagnostic{
							Severity: "error",
							Resource: rRes,
							Message:  fmt.Sprintf("direct_response status %d out of range [100, 599]", r.DirectResponse.Status),
						})
						continue
					}
				}

				if r.Redirect != nil {
					if err := validateRedirect(r.Redirect); err != nil {
						errs = append(errs, Diagnostic{
							Severity: "error",
							Resource: rRes,
							Message:  err.Error(),
						})
						continue
					}
				}

				for _, hs := range hostScopes {
					routes = append(routes, resolvedRoute{
						origIndex:     origIdx,
						vhostName:     vh.Name,
						routeName:     r.Name,
						hostScope:     hs,
						strictNoPort:  hs != "" && !rc.IgnorePortInHostMatching,
						isExact:       isExact,
						pathValue:     pathVal,
						headers:       append([]xds.HeaderMatcher(nil), r.Match.Headers...),
						clusterName:   clusterName,
						clusterID:     clusterID,
						prefixRewrite: prefixRewrite,
						directResp:    r.DirectResponse,
						redirect:      r.Redirect,
					})
					origIdx++
				}
			}
		}
	}

	if len(errs) > 0 {
		return nil, &TranslationError{Diagnostics: errs}
	}

	rutSource, err := emitRutSource(listenAddr, listenPort, orderedClusters, declaredHostScopes, routes)
	if err != nil {
		return nil, &TranslationError{
			Diagnostics: []Diagnostic{{
				Severity: "error",
				Resource: "codegen",
				Message:  err.Error(),
			}},
		}
	}

	return &TranslationResult{
		VersionInfo:     snap.VersionInfo,
		ListenAddress:   listenAddr,
		ListenPort:      listenPort,
		ClusterIDs:      clusterIDs,
		OrderedClusters: orderedClusters,
		RutSource:       rutSource,
		Diagnostics:     warnings,
	}, nil
}

func validateEnabledHttpFilter(hf xds.HttpFilter) error {
	if hf.Disabled {
		return nil
	}
	name := strings.TrimSpace(hf.Name)
	switch name {
	case "envoy.filters.http.router", "envoy.router":
		return nil
	default:
		return fmt.Errorf("enabled HTTP filter %q is not implemented by xDS slow-path translation (fail-closed; disable filter or implement native .rut middleware)", name)
	}
}

func normalizeListenerAddress(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0.0.0.0" {
		return "", nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("invalid listener bind address %q: %v", raw, err)
	}
	if !addr.Is4() {
		return "", fmt.Errorf("unsupported non-IPv4 listener bind address %q (fail-closed: Rut `listen` only supports IPv4 bind addresses)", raw)
	}
	return addr.String(), nil
}

func validateControlName(kind, name string) error {
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return fmt.Errorf("%s name %q contains disallowed control character 0x%02x", kind, name, name[i])
		}
	}
	return nil
}

func validateConnectTimeoutMs(ms uint32) error {
	if ms == 0 {
		return nil
	}
	if ms%1000 != 0 || ms < 1000 || ms > 63000 {
		return fmt.Errorf("connect_timeout_ms %d is unsupported (Rut upstream connect_timeout accepts whole seconds 1s..63s)", ms)
	}
	return nil
}

func mapLbPolicy(raw string) (string, string) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "ROUND_ROBIN":
		return ".roundRobin", ""
	case "LEAST_REQUEST":
		return ".leastRequests", ""
	default:
		return ".roundRobin", fmt.Sprintf("lb_policy %q adapted to .roundRobin in static .rut emission", raw)
	}
}

func collectReadyIPv4Endpoints(assignments []xds.ClusterLoadAssignment) ([]WeightedEndpoint, []string, int, int, error) {
	v4Weights := make(map[string]uint16)
	v6Count := 0
	total := 0
	for _, cla := range assignments {
		for _, loc := range cla.Endpoints {
			if loc.Priority != 0 {
				continue
			}
			for _, ep := range loc.LbEndpoints {
				flags, include, err := endpointFlagsFromHealthStatus(ep.HealthStatus)
				if err != nil {
					return nil, nil, 0, 0, fmt.Errorf("endpoint %q: %w", ep.Address, err)
				}
				if !include || (flags&EndpointFlagDraining) != 0 {
					continue
				}
				if ep.Port == 0 {
					return nil, nil, 0, 0, fmt.Errorf("endpoint %q: %w (port must be > 0)", ep.Address, ErrInvalidEndpoint)
				}
				addr, err := netip.ParseAddr(strings.TrimSpace(ep.Address))
				if err != nil {
					return nil, nil, 0, 0, fmt.Errorf("endpoint %q: %w (%v)", ep.Address, ErrInvalidEndpoint, err)
				}
				if addr.Zone() != "" {
					return nil, nil, 0, 0, fmt.Errorf("endpoint %q: %w (scoped IPv6 zone not supported)", ep.Address, ErrInvalidEndpoint)
				}
				total++
				if addr.Is4() {
					key := fmt.Sprintf("%s:%d", addr.String(), ep.Port)
					w := ep.Weight
					if w == 0 {
						w = 1
					}
					if _, exists := v4Weights[key]; !exists {
						v4Weights[key] = w
					}
				} else if addr.Is6() {
					v6Count++
				}
			}
		}
	}
	v4 := make([]string, 0, len(v4Weights))
	for ep := range v4Weights {
		v4 = append(v4, ep)
	}
	sort.Strings(v4)
	weighted := make([]WeightedEndpoint, len(v4))
	for i, ep := range v4 {
		weighted[i] = WeightedEndpoint{Address: ep, Weight: v4Weights[ep]}
	}
	return weighted, v4, v6Count, total, nil
}

// normalizeEnvoyDomain normalizes an Envoy VirtualHost domain:
//   - "*" -> "" (global wildcard scope)
//   - ASCII lowercase, strips trailing dot "."
//   - Allows exact hostnames and "*.example.com" prefix wildcards
//   - Rejects empty domains, port-qualified domains (e.g. "host:8443", "*:8080"),
//     or suffix/mid wildcards fail-closed because Rut `@host(...)` strips incoming ports.
func normalizeEnvoyDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	if d == "" {
		return "", errors.New("empty virtual_host domain")
	}
	if d == "*" {
		return "", nil
	}
	if strings.HasPrefix(d, "*:") {
		return "", fmt.Errorf("port-qualified wildcard domain %q is unsupported (fail-closed: Rut @host strips incoming ports)", raw)
	}

	host := d
	if strings.HasPrefix(host, "[") {
		closeIdx := strings.IndexByte(host, ']')
		if closeIdx <= 1 {
			return "", fmt.Errorf("malformed bracketed domain %q", raw)
		}
		tail := host[closeIdx+1:]
		if tail != "" {
			return "", fmt.Errorf("port-qualified domain %q is unsupported (fail-closed: Rut @host strips incoming ports)", raw)
		}
	} else if strings.Contains(host, ":") {
		return "", fmt.Errorf("port-qualified domain %q is unsupported (fail-closed: Rut @host strips incoming ports)", raw)
	}

	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", fmt.Errorf("empty host in domain %q", raw)
	}

	if strings.Contains(host, "*") {
		if !strings.HasPrefix(host, "*.") || len(host) <= 2 || strings.Contains(host[2:], "*") {
			return "", fmt.Errorf("unsupported wildcard domain pattern %q (only '*' or '*.domain' supported)", raw)
		}
	}
	for i := 0; i < len(host); i++ {
		if host[i] < 0x20 || host[i] == 0x7f || host[i] == '"' || host[i] == '\\' || host[i] == ' ' {
			return "", fmt.Errorf("domain %q contains disallowed character", raw)
		}
	}
	return host, nil
}

func validatePath(p string) error {
	if p == "" || p[0] != '/' {
		return fmt.Errorf("path %q must start with '/'", p)
	}
	if strings.Contains(p, "//") {
		return fmt.Errorf("path %q contains repeated slashes '//' (fail-closed: Rut RouteTrie drops empty segments)", p)
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f || p[i] == '"' || p[i] == '\\' {
			return fmt.Errorf("path %q contains disallowed byte 0x%02x", p, p[i])
		}
	}
	// Reject segments starting with ':' or '*' so they cannot become RouteTrie
	// capture parameters or catch-all wildcards.
	for _, seg := range strings.Split(p, "/") {
		if strings.HasPrefix(seg, ":") || strings.HasPrefix(seg, "*") {
			return fmt.Errorf("path %q contains disallowed literal segment %q (would become RouteTrie capture)", p, seg)
		}
	}
	return nil
}

func validateRewritePath(p string) error {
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

func validateHeaderName(name string) error {
	if name == "" {
		return errors.New("header matcher name must not be empty")
	}
	if strings.HasPrefix(name, ":") {
		return fmt.Errorf("pseudo-header matcher %q is unsupported (fail-closed)", name)
	}
	for i := 0; i < len(name); i++ {
		if name[i] <= 0x20 || name[i] >= 0x7f || name[i] == '"' || name[i] == '\\' {
			return fmt.Errorf("header matcher name %q contains disallowed byte 0x%02x", name, name[i])
		}
	}
	return nil
}

func validateRedirect(rd *xds.RedirectAction) error {
	if rd.ResponseCode != 0 {
		switch rd.ResponseCode {
		case 301, 302, 303, 307, 308:
		default:
			return fmt.Errorf("unsupported redirect response_code %d", rd.ResponseCode)
		}
	}
	if rd.SchemeRedirect != "" {
		s := strings.ToLower(strings.TrimSpace(rd.SchemeRedirect))
		if s != "http" && s != "https" {
			return fmt.Errorf("unsupported redirect scheme %q", rd.SchemeRedirect)
		}
	}
	if rd.HostRedirect != "" {
		for i := 0; i < len(rd.HostRedirect); i++ {
			ch := rd.HostRedirect[i]
			if ch <= 0x20 || ch >= 0x7f || ch == '"' || ch == '\\' || ch == '/' || ch == '?' || ch == '#' {
				return fmt.Errorf("host_redirect %q contains disallowed character", rd.HostRedirect)
			}
		}
	}
	if rd.PathRedirect != "" && rd.PrefixRewrite != "" {
		return errors.New("redirect cannot specify both path_redirect and prefix_rewrite")
	}
	if rd.PathRedirect != "" {
		if err := validateRewritePath(rd.PathRedirect); err != nil {
			return fmt.Errorf("path_redirect: %v", err)
		}
	}
	if rd.PrefixRewrite != "" {
		if err := validateRewritePath(rd.PrefixRewrite); err != nil {
			return fmt.Errorf("prefix_rewrite: %v", err)
		}
	}
	return nil
}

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

const redirectAuthorityPreservePortHelper = `func redirectAuthorityPreservePort(_ rawHost: str, _ stripPortA: str, _ stripPortB: str) -> str {
    let authority = rawHost.trim()
    guard !authority.isEmpty else { nil }
    if authority.hasPrefix("[") {
        guard let closeIdx = authority.find("]") else { nil }
        guard closeIdx > 1 else { nil }
        let hostEnd = closeIdx + 1
        guard !hostEnd.overflow else { nil }
        guard let tail = authority.slice(hostEnd.value, authority.len) else { nil }
        guard tail == "" || tail.matches(re"^:[0-9]+$") else { nil }
        if tail == stripPortA || tail == stripPortB {
            guard let host = authority.slice(0, hostEnd.value) else { nil }
            host
        } else {
            authority
        }
    } else {
        if let colonIdx = authority.find(":") {
            guard colonIdx > 0 else { nil }
            guard let tail = authority.slice(colonIdx, authority.len) else { nil }
            guard tail.matches(re"^:[0-9]+$") else { nil }
            if tail == stripPortA || tail == stripPortB {
                guard let host = authority.slice(0, colonIdx) else { nil }
                host
            } else {
                authority
            }
        } else {
            authority
        }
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
	needsRedirectAuthorityHelper             bool
	needsRedirectAuthorityPreservePortHelper bool
	needsAppendQueryHelper                   bool
}

type activeRule struct {
	route    resolvedRoute
	conds    []string
	redirect *xds.RedirectAction
}

func emitRutSource(
	listenAddr string,
	listenPort uint16,
	clusters []ClusterBinding,
	declaredHostScopes []string,
	routes []resolvedRoute,
) (string, error) {
	var b strings.Builder
	b.WriteString("// Generated by rut-xds-bridge. Do not edit manually.\n")
	if listenAddr == "" {
		fmt.Fprintf(&b, "listen :%d\n\n", listenPort)
	} else {
		fmt.Fprintf(&b, "listen %s:%d\n\n", listenAddr, listenPort)
	}

	if len(clusters) > MaxUpstreams {
		return "", fmt.Errorf("generated config has %d upstream declarations, exceeding Rut limit of %d", len(clusters), MaxUpstreams)
	}

	clusterByID := make(map[uint32]ClusterBinding, len(clusters))
	for _, c := range clusters {
		clusterByID[c.UpstreamID] = c
		fmt.Fprintf(&b, "// upstream_id=%d cluster=%s\n", c.UpstreamID, strconv.Quote(c.Name))
		if len(c.IPv4Endpoints) == 1 && c.ConnectTimeoutMs == 0 {
			fmt.Fprintf(&b, "upstream %s at %s\n", c.UpstreamName, strconv.Quote(c.IPv4Endpoints[0]))
		} else {
			emitEps := c.WeightedIPv4
			if len(emitEps) == 0 {
				emitEps = make([]WeightedEndpoint, len(c.IPv4Endpoints))
				for i, ep := range c.IPv4Endpoints {
					emitEps[i] = WeightedEndpoint{Address: ep, Weight: 1}
				}
			}
			useWeightedDict := false
			if len(emitEps) > 1 {
				for _, ep := range emitEps {
					if ep.Weight != 1 {
						useWeightedDict = true
						break
					}
				}
			}
			b.WriteString("upstream ")
			b.WriteString(c.UpstreamName)
			b.WriteString(" {\n    backends: [")
			for i, ep := range emitEps {
				if i > 0 {
					b.WriteString(", ")
				}
				if useWeightedDict {
					fmt.Fprintf(&b, "%s: %d", strconv.Quote(ep.Address), ep.Weight)
				} else {
					b.WriteString(strconv.Quote(ep.Address))
				}
			}
			b.WriteString("]\n")
			if c.ConnectTimeoutMs > 0 {
				fmt.Fprintf(&b, "    connect_timeout: %ds\n", c.ConnectTimeoutMs/1000)
			}
			b.WriteString("}\n")
		}
	}
	if len(clusters) > 0 {
		b.WriteString("\n")
	}

	type routeGroupKey struct {
		hostScope string
		path      string
	}

	var groupOrder []routeGroupKey
	groups := make(map[routeGroupKey][]resolvedRoute)
	hostScopes := make([]string, 0, len(declaredHostScopes))
	hostScopeSeen := make(map[string]struct{}, len(declaredHostScopes))
	hostHasRoot := make(map[string]bool)

	for _, hs := range declaredHostScopes {
		if _, seen := hostScopeSeen[hs]; !seen {
			hostScopeSeen[hs] = struct{}{}
			hostScopes = append(hostScopes, hs)
		}
	}

	for _, r := range routes {
		if _, seen := hostScopeSeen[r.hostScope]; !seen {
			hostScopeSeen[r.hostScope] = struct{}{}
			hostScopes = append(hostScopes, r.hostScope)
		}
		gk := routeGroupKey{hostScope: r.hostScope, path: routeTrieKey(r.pathValue)}
		if _, exists := groups[gk]; !exists {
			groupOrder = append(groupOrder, gk)
			groups[gk] = nil
		}
		groups[gk] = append(groups[gk], r)
		if gk.path == "/" {
			hostHasRoot[r.hostScope] = true
		}
	}

	// Ensure every hostScope has a root catch-all returning 404 so unmatched paths
	// on a selected virtual host stay within that virtual host and never fall back
	// to a '*' virtual host.
	var extraRootScopes []string
	for _, hs := range hostScopes {
		if hs != "" && !hostHasRoot[hs] {
			extraRootScopes = append(extraRootScopes, hs)
		}
	}
	hasGlobalRootCatchAll := hostHasRoot[""]

	emittedRoutes := len(groupOrder) + len(extraRootScopes)
	if !hasGlobalRootCatchAll {
		emittedRoutes++
	}
	if emittedRoutes > MaxRoutes {
		return "", fmt.Errorf("generated config has %d route handlers, exceeding Rut limit of %d", emittedRoutes, MaxRoutes)
	}

	var routesBuf strings.Builder
	var state rutEmitState

	for _, gk := range groupOrder {
		direct := groups[gk]
		combined := make([]resolvedRoute, 0, len(direct))
		combined = append(combined, direct...)

		// Append ONLY same-virtual-host ancestor Prefix fallbacks (never from '*'
		// or another virtual host) and preserve Envoy's exact declaration order
		// (first match wins).
		for _, cand := range routes {
			if cand.hostScope != gk.hostScope {
				continue
			}
			candTrie := routeTrieKey(cand.pathValue)
			if candTrie == gk.path {
				continue
			}
			if !cand.isExact && isStrictSegmentPrefix(candTrie, gk.path) {
				combined = append(combined, cand)
			}
		}

		sort.SliceStable(combined, func(i, j int) bool {
			return combined[i].origIndex < combined[j].origIndex
		})

		if gk.hostScope != "" {
			fmt.Fprintf(&routesBuf, "@host(%s) ", strconv.Quote(gk.hostScope))
		}
		fmt.Fprintf(&routesBuf, "route %s {\n", strconv.Quote(gk.path))

		active := make([]activeRule, 0, len(combined))
		var redirectIndices []int
		unconditionalEmitted := false
		for _, r := range combined {
			conds := buildRouteConditions(r)
			if r.redirect != nil {
				redirectIndices = append(redirectIndices, len(active))
			}
			active = append(active, activeRule{route: r, conds: conds, redirect: r.redirect})
			if len(conds) == 0 {
				unconditionalEmitted = true
				break
			}
		}

		routeStmtCount := 0
		if len(redirectIndices) > 1 {
			return "", fmt.Errorf(
				"route handler %q (host=%q): multiple Redirect rules (%d) in one route are unsupported because Rut allows at most one dynamic Response builder per route",
				gk.path, gk.hostScope, len(redirectIndices),
			)
		}
		if len(redirectIndices) == 1 {
			redirIdx := redirectIndices[0]
			redir := active[redirIdx]
			guardCount := redirIdx
			if len(redir.conds) > 0 {
				guardCount++
			}
			if redir.redirect.HostRedirect == "" {
				guardCount += 2
			}
			if guardCount > MaxRouteGuards {
				return "", fmt.Errorf("route handler %q (host=%q): requires %d guard statements, exceeding Rut limit of %d", gk.path, gk.hostScope, guardCount, MaxRouteGuards)
			}
			for i := 0; i < redirIdx; i++ {
				term, err := formatNonRedirectTerminator(active[i].route, clusterByID)
				if err != nil {
					return "", err
				}
				fmt.Fprintf(&routesBuf, "    guard !(%s) else { %s }\n", strings.Join(active[i].conds, " && "), term)
				routeStmtCount++
			}
			if len(redir.conds) > 0 {
				tail := active[redirIdx+1:]
				elseBody, err := formatRedirectElseBody(tail, unconditionalEmitted, clusterByID, gk.path, gk.hostScope)
				if err != nil {
					return "", err
				}
				fmt.Fprintf(&routesBuf, "    guard %s else { %s }\n", strings.Join(redir.conds, " && "), elseBody)
				routeStmtCount++
			}
			routeStmtCount += emitRedirectAction(&routesBuf, "    ", redir.route, redir.redirect, &state)
		} else {
			stmts, err := emitNonRedirectChain(&routesBuf, gk.path, gk.hostScope, active, unconditionalEmitted, clusterByID, &state)
			if err != nil {
				return "", err
			}
			routeStmtCount += stmts
		}

		if routeStmtCount > MaxRouteStatements {
			return "", fmt.Errorf("route handler %q (host=%q): generated route has %d statements, exceeding Rut limit of %d", gk.path, gk.hostScope, routeStmtCount, MaxRouteStatements)
		}
		routesBuf.WriteString("}\n")
	}

	for _, hs := range extraRootScopes {
		fmt.Fprintf(&routesBuf, "@host(%s) route \"/\" { return 404 }\n", strconv.Quote(hs))
	}
	if !hasGlobalRootCatchAll {
		routesBuf.WriteString("route \"/\" { return 404 }\n")
	}

	if state.needsRedirectAuthorityHelper {
		b.WriteString(redirectAuthorityHostHelper)
		b.WriteString("\n")
	}
	if state.needsRedirectAuthorityPreservePortHelper {
		b.WriteString(redirectAuthorityPreservePortHelper)
		b.WriteString("\n")
	}
	if state.needsAppendQueryHelper {
		b.WriteString(appendQueryHelper)
		b.WriteString("\n")
	}
	b.WriteString(routesBuf.String())

	return b.String(), nil
}

func buildRouteConditions(r resolvedRoute) []string {
	var conds []string
	if r.strictNoPort {
		// Enforce Envoy's default port-sensitive host matching for unqualified
		// virtual-host domains when ignore_port_in_host_matching is false.
		// Bracketed IPv6 literals contain colons inside [...], so an explicit
		// authority port only appears as "]:".
		if strings.HasPrefix(r.hostScope, "[") {
			conds = append(conds, `req.host != nil && !req.host.or("").contains("]:")`)
		} else {
			conds = append(conds, `req.host != nil && !req.host.or("").contains(":")`)
		}
	}
	if r.isExact {
		conds = append(conds, fmt.Sprintf("req.pathOnly == %s", strconv.Quote(r.pathValue)))
	} else if r.pathValue != "/" {
		// Non-root Envoy prefix matches end in "/" (e.g. "/api/") and must NOT match
		// the bare segment without trailing slash ("/api").
		conds = append(conds, fmt.Sprintf("req.pathOnly.hasPrefix(%s)", strconv.Quote(r.pathValue)))
	}
	for _, h := range r.headers {
		qName := strconv.Quote(h.Name)
		if h.ExactMatch != nil {
			op := "=="
			if h.InvertMatch {
				op = "!="
			}
			// Use req.uniqueHeader so repeated headers fail closed (yield nil)
			// rather than spoofing the first field value against Envoy's comma-join semantics.
			conds = append(conds, fmt.Sprintf("req.uniqueHeader(%s) != nil && req.uniqueHeader(%s).or(\"\") %s %s", qName, qName, op, strconv.Quote(*h.ExactMatch)))
		} else if h.PresentMatch != nil {
			wantPresent := *h.PresentMatch != h.InvertMatch
			if wantPresent {
				conds = append(conds, fmt.Sprintf("req.headerCount(%s) > 0", qName))
			} else {
				conds = append(conds, fmt.Sprintf("req.headerCount(%s) == 0", qName))
			}
		}
	}
	return conds
}

func emitNonRedirectChain(
	b *strings.Builder,
	routePath string,
	hostScope string,
	active []activeRule,
	unconditionalTail bool,
	clusterByID map[uint32]ClusterBinding,
	state *rutEmitState,
) (int, error) {
	conditionals := active
	hasExplicitFallback := false
	var explicitFallback resolvedRoute
	if unconditionalTail {
		conditionals = active[:len(active)-1]
		hasExplicitFallback = true
		explicitFallback = active[len(active)-1].route
	}

	if len(conditionals) == 0 {
		if !hasExplicitFallback {
			b.WriteString("    return 404\n")
			return 1, nil
		}
		return emitRouteAction(b, "    ", explicitFallback, clusterByID)
	}

	emitCheckedBlock := func(indent string, r resolvedRoute) error {
		stmts, err := emitRouteAction(b, indent, r, clusterByID)
		if err != nil {
			return err
		}
		if stmts > MaxBlockStatements {
			return fmt.Errorf("route %q: conditional block has %d statements, exceeding Rut limit of %d", r.pathValue, stmts, MaxBlockStatements)
		}
		return nil
	}

	emitFallback := func(indent string) error {
		if !hasExplicitFallback {
			fmt.Fprintf(b, "%sreturn 404\n", indent)
			return nil
		}
		return emitCheckedBlock(indent, explicitFallback)
	}

	if len(conditionals) == 1 {
		fmt.Fprintf(b, "    if %s {\n", strings.Join(conditionals[0].conds, " && "))
		if err := emitCheckedBlock("        ", conditionals[0].route); err != nil {
			return 0, err
		}
		b.WriteString("    } else {\n")
		if err := emitFallback("        "); err != nil {
			return 0, err
		}
		b.WriteString("    }\n")
		return 1, nil
	}

	useNestedTail := false
	innerThenTerm := ""
	innerElseTerm := "return 404"
	if t, err := formatNonRedirectTerminator(conditionals[len(conditionals)-1].route, clusterByID); err == nil {
		if !hasExplicitFallback {
			useNestedTail = true
			innerThenTerm = t
		} else if ft, ferr := formatNonRedirectTerminator(explicitFallback, clusterByID); ferr == nil {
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
		return 0, fmt.Errorf("route handler %q (host=%q): requires %d guard statements, exceeding Rut limit of %d", routePath, hostScope, guardCount, MaxRouteGuards)
	}

	routeStmts := 0
	for i := 0; i < guardCount; i++ {
		term, err := formatNonRedirectTerminator(conditionals[i].route, clusterByID)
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
		if err := emitCheckedBlock("        ", outer.route); err != nil {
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
	if err := emitCheckedBlock("        ", last.route); err != nil {
		return 0, err
	}
	b.WriteString("    } else {\n")
	if err := emitFallback("        "); err != nil {
		return 0, err
	}
	b.WriteString("    }\n")
	return routeStmts + 1, nil
}

func formatRedirectElseBody(
	tail []activeRule,
	unconditionalTail bool,
	clusterByID map[uint32]ClusterBinding,
	routePath string,
	hostScope string,
) (string, error) {
	if !unconditionalTail {
		switch len(tail) {
		case 0:
			return "return 404", nil
		case 1:
			term, err := formatNonRedirectTerminator(tail[0].route, clusterByID)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("if %s { %s } else { return 404 }", strings.Join(tail[0].conds, " && "), term), nil
		default:
			return "", fmt.Errorf("route handler %q (host=%q): too many conditional fallback rules (%d) after Redirect", routePath, hostScope, len(tail))
		}
	}
	switch len(tail) {
	case 1:
		return formatNonRedirectTerminator(tail[0].route, clusterByID)
	case 2:
		t1, err := formatNonRedirectTerminator(tail[0].route, clusterByID)
		if err != nil {
			return "", err
		}
		t2, err := formatNonRedirectTerminator(tail[1].route, clusterByID)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("if %s { %s } else { %s }", strings.Join(tail[0].conds, " && "), t1, t2), nil
	default:
		return "", fmt.Errorf("route handler %q (host=%q): too many conditional fallback rules (%d) after Redirect", routePath, hostScope, len(tail)-1)
	}
}

func formatDirectResponseBody(body string) string {
	needsBytes := false
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c < 0x20 || c >= 0x7f || c == '"' || c == '\\' {
			needsBytes = true
			break
		}
	}
	if !needsBytes {
		return strconv.Quote(body)
	}
	var b strings.Builder
	b.WriteString(`b"`)
	for i := 0; i < len(body); i++ {
		switch c := body[i]; c {
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		default:
			if c < 0x20 || c >= 0x7f {
				fmt.Fprintf(&b, `\x%02x`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func formatNonRedirectTerminator(r resolvedRoute, clusterByID map[uint32]ClusterBinding) (string, error) {
	if r.directResp != nil {
		if r.directResp.Body == "" {
			return fmt.Sprintf("return %d", r.directResp.Status), nil
		}
		return fmt.Sprintf("return response(%d, body: %s)", r.directResp.Status, formatDirectResponseBody(r.directResp.Body)), nil
	}
	c, ok := clusterByID[r.clusterID]
	if !ok || len(c.IPv4Endpoints) == 0 {
		return "return 503", nil
	}
	if r.prefixRewrite != "" && r.prefixRewrite != r.pathValue {
		return fmt.Sprintf(
			"return forward(%s, load_balance: %s, target_transform: { strip_prefix: %s, replace_prefix: %s, mode: .rawPrefix })",
			c.UpstreamName, c.LbPolicy, strconv.Quote(r.pathValue), strconv.Quote(r.prefixRewrite),
		), nil
	}
	return fmt.Sprintf("return forward(%s, load_balance: %s)", c.UpstreamName, c.LbPolicy), nil
}

func emitRouteAction(
	b *strings.Builder,
	indent string,
	r resolvedRoute,
	clusterByID map[uint32]ClusterBinding,
) (int, error) {
	if r.directResp != nil {
		if r.directResp.Body == "" {
			fmt.Fprintf(b, "%sreturn %d\n", indent, r.directResp.Status)
		} else {
			fmt.Fprintf(b, "%sreturn response(%d, body: %s)\n", indent, r.directResp.Status, formatDirectResponseBody(r.directResp.Body))
		}
		return 1, nil
	}

	c, ok := clusterByID[r.clusterID]
	if !ok || len(c.IPv4Endpoints) == 0 {
		fmt.Fprintf(b, "%s// upstream_id=%d (%s) has no ready IPv4 endpoints\n", indent, r.clusterID, r.clusterName)
		fmt.Fprintf(b, "%sreturn 503\n", indent)
		return 1, nil
	}

	if r.prefixRewrite != "" && r.prefixRewrite != r.pathValue {
		fmt.Fprintf(
			b,
			"%sreturn forward(%s, load_balance: %s, target_transform: { strip_prefix: %s, replace_prefix: %s, mode: .rawPrefix })\n",
			indent, c.UpstreamName, c.LbPolicy, strconv.Quote(r.pathValue), strconv.Quote(r.prefixRewrite),
		)
		return 1, nil
	}

	fmt.Fprintf(b, "%sreturn forward(%s, load_balance: %s)\n", indent, c.UpstreamName, c.LbPolicy)
	return 1, nil
}

func emitRedirectAction(
	b *strings.Builder,
	indent string,
	r resolvedRoute,
	rd *xds.RedirectAction,
	state *rutEmitState,
) int {
	status := rd.ResponseCode
	if status == 0 {
		status = 301
	}

	pathExpr := "req.path"
	if rd.StripQuery {
		pathExpr = "req.pathOnly"
	}
	staticPath := ""
	isStaticPath := false
	omitStaticQuery := rd.StripQuery

	switch {
	case rd.PathRedirect != "":
		staticPath = rd.PathRedirect
		isStaticPath = true
		// Per Envoy RedirectAction semantics, a query string in path_redirect
		// overrides the incoming request query rather than appending it.
		if strings.Contains(staticPath, "?") {
			omitStaticQuery = true
		}
		if omitStaticQuery {
			pathExpr = strconv.Quote(staticPath)
		} else {
			state.needsAppendQueryHelper = true
			pathExpr = fmt.Sprintf("appendQuery(%s, req.queryString.or(\"\"))", strconv.Quote(staticPath))
		}
	case rd.PrefixRewrite != "":
		srcPath := "req.path"
		if rd.StripQuery {
			srcPath = "req.pathOnly"
		}
		if rd.PrefixRewrite == r.pathValue {
			pathExpr = srcPath
		} else {
			pathExpr = fmt.Sprintf("%s + %s.trimPrefix(%s)", strconv.Quote(rd.PrefixRewrite), srcPath, strconv.Quote(r.pathValue))
		}
	}

	rawScheme := strings.ToLower(strings.TrimSpace(rd.SchemeRedirect))
	if rd.HttpsRedirect {
		rawScheme = "https"
	}
	scheme := rawScheme
	if scheme == "" {
		scheme = "http"
	}
	portSuffix := ""
	if rd.PortRedirect != 0 && !((scheme == "http" && rd.PortRedirect == 80) || (scheme == "https" && rd.PortRedirect == 443)) {
		portSuffix = fmt.Sprintf(":%d", rd.PortRedirect)
	}

	var locExpr string
	stmtCount := 0
	if rd.HostRedirect != "" {
		hostPart := rd.HostRedirect + portSuffix
		if isStaticPath {
			if omitStaticQuery {
				locExpr = strconv.Quote(scheme + "://" + hostPart + staticPath)
			} else {
				locExpr = fmt.Sprintf("appendQuery(%s, req.queryString.or(\"\"))", strconv.Quote(scheme+"://"+hostPart+staticPath))
			}
		} else {
			locExpr = fmt.Sprintf("%s + %s", strconv.Quote(scheme+"://"+hostPart), pathExpr)
		}
	} else if rd.PortRedirect != 0 {
		state.needsRedirectAuthorityHelper = true
		fmt.Fprintf(b, "%sguard let rawRedirectHost = req.host else { return 400 }\n", indent)
		fmt.Fprintf(b, "%sguard let redirectHost = redirectAuthorityHost(rawRedirectHost) else { return 400 }\n", indent)
		stmtCount += 2
		if portSuffix != "" {
			locExpr = fmt.Sprintf("%s + redirectHost + %s + %s", strconv.Quote(scheme+"://"), strconv.Quote(portSuffix), pathExpr)
		} else {
			locExpr = fmt.Sprintf("%s + redirectHost + %s", strconv.Quote(scheme+"://"), pathExpr)
		}
	} else {
		// Preserve non-default incoming authority ports (e.g. Host: example.com:8443)
		// while stripping default ports (:80 / :443 for https, :80 for http).
		state.needsRedirectAuthorityPreservePortHelper = true
		stripA, stripB := ":80", ":80"
		if scheme == "https" {
			stripB = ":443"
		}
		fmt.Fprintf(b, "%sguard let rawRedirectHost = req.host else { return 400 }\n", indent)
		fmt.Fprintf(b, "%sguard let redirectAuthority = redirectAuthorityPreservePort(rawRedirectHost, %s, %s) else { return 400 }\n", indent, strconv.Quote(stripA), strconv.Quote(stripB))
		stmtCount += 2
		locExpr = fmt.Sprintf("%s + redirectAuthority + %s", strconv.Quote(scheme+"://"), pathExpr)
	}

	fmt.Fprintf(b, "%slet resp = response(%d)\n", indent, status)
	fmt.Fprintf(b, "%sresp.set(\"Location\", %s)\n", indent, locExpr)
	fmt.Fprintf(b, "%sreturn resp\n", indent)
	return stmtCount + 3
}
