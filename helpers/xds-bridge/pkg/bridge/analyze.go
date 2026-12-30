package bridge

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hurricane1026/Rut/helpers/xds-bridge/pkg/xds"
)

// SupportLevel classifies an Envoy xDS feature for Rut migration readiness.
type SupportLevel string

const (
	SupportLevelSupported   SupportLevel = "Supported"
	SupportLevelAdapted     SupportLevel = "Adapted"
	SupportLevelUnsupported SupportLevel = "Unsupported"
)

// CompatibilityFinding describes how a single Envoy resource or feature maps to Rut.
type CompatibilityFinding struct {
	Category    string       `json:"category"` // listener, http_filter, virtual_host, route, cluster
	Resource    string       `json:"resource"`
	Feature     string       `json:"feature"`
	Level       SupportLevel `json:"level"`
	Note        string       `json:"note,omitempty"`
	Remediation string       `json:"remediation,omitempty"`
}

// CompatibilitySummary aggregates counts across support tiers.
type CompatibilitySummary struct {
	SupportedCount   int `json:"supportedCount"`
	AdaptedCount     int `json:"adaptedCount"`
	UnsupportedCount int `json:"unsupportedCount"`
}

// CompatibilityReport is the structured migration readiness report produced by AnalyzeSnapshot.
type CompatibilityReport struct {
	VersionInfo             string                 `json:"versionInfo,omitempty"`
	ReadyForDirectMigration bool                   `json:"readyForDirectMigration"`
	Summary                 CompatibilitySummary   `json:"summary"`
	Supported               []CompatibilityFinding `json:"supported,omitempty"`
	Adapted                 []CompatibilityFinding `json:"adapted,omitempty"`
	Unsupported             []CompatibilityFinding `json:"unsupported,omitempty"`
}

// AnalyzeSnapshot inspects an Envoy v3 xDS Snapshot and classifies every
// listener, HTTP filter, virtual host, route, and cluster into Supported,
// Adapted, or Unsupported with actionable remediation guidance.
func AnalyzeSnapshot(snap *xds.Snapshot) *CompatibilityReport {
	report := &CompatibilityReport{}
	if snap == nil {
		report.Unsupported = append(report.Unsupported, CompatibilityFinding{
			Category:    "snapshot",
			Resource:    "snapshot",
			Feature:     "nil_snapshot",
			Level:       SupportLevelUnsupported,
			Remediation: "Provide a non-nil Envoy v3 xDS snapshot",
		})
		report.Summary.UnsupportedCount = 1
		report.ReadyForDirectMigration = false
		return report
	}

	report.VersionInfo = snap.VersionInfo

	add := func(f CompatibilityFinding) {
		switch f.Level {
		case SupportLevelSupported:
			report.Supported = append(report.Supported, f)
		case SupportLevelAdapted:
			report.Adapted = append(report.Adapted, f)
		default:
			f.Level = SupportLevelUnsupported
			report.Unsupported = append(report.Unsupported, f)
		}
	}

	clusterSet := make(map[string]struct{}, len(snap.Clusters))
	for _, c := range snap.Clusters {
		if c.Name != "" {
			clusterSet[c.Name] = struct{}{}
		}
	}

	routeConfigSet := make(map[string]struct{}, len(snap.RouteConfigs))
	for _, rc := range snap.RouteConfigs {
		if rc.Name != "" {
			routeConfigSet[rc.Name] = struct{}{}
		}
	}

	referencedClusters := make(map[string]struct{})

	// 1. Analyze Listeners (LDS).
	primaryPort := uint16(0)
	primaryAddr := ""
	primarySet := false
	for i, l := range snap.Listeners {
		res := fmt.Sprintf("listener/%s", l.Name)
		if l.Name == "" {
			res = fmt.Sprintf("listener[%d]", i)
		}
		proto := strings.ToUpper(strings.TrimSpace(l.Protocol))
		normAddr, addrErr := normalizeListenerAddress(l.Address)
		switch {
		case l.TLS || proto == "HTTPS" || proto == "TLS":
			add(CompatibilityFinding{
				Category:    "listener",
				Resource:    res,
				Feature:     "tls_listener",
				Level:       SupportLevelUnsupported,
				Note:        "TLS listener detected in xDS snapshot",
				Remediation: "Configure native Rut `tls` block or wait for SDS secret snapshot integration before direct migration",
			})
		case proto != "" && proto != "HTTP":
			add(CompatibilityFinding{
				Category:    "listener",
				Resource:    res,
				Feature:     fmt.Sprintf("protocol:%s", proto),
				Level:       SupportLevelUnsupported,
				Remediation: "Only HTTP L7 listeners are supported by rut-xds-bridge",
			})
		case l.Port == 0:
			add(CompatibilityFinding{
				Category:    "listener",
				Resource:    res,
				Feature:     "port:0",
				Level:       SupportLevelUnsupported,
				Remediation: "Specify a non-zero HTTP listener port",
			})
		case addrErr != nil:
			add(CompatibilityFinding{
				Category:    "listener",
				Resource:    res,
				Feature:     fmt.Sprintf("bind_address:%s", l.Address),
				Level:       SupportLevelUnsupported,
				Note:        addrErr.Error(),
				Remediation: "Use an IPv4 bind address (or omit / 0.0.0.0 for wildcard IPv4)",
			})
		case primarySet && (l.Port != primaryPort || normAddr != primaryAddr):
			add(CompatibilityFinding{
				Category:    "listener",
				Resource:    res,
				Feature:     fmt.Sprintf("multi_port:%d", l.Port),
				Level:       SupportLevelUnsupported,
				Note:        fmt.Sprintf("Additional HTTP listener %s:%d differs from primary %s:%d", nonEmptyOr(normAddr, "0.0.0.0"), l.Port, nonEmptyOr(primaryAddr, "0.0.0.0"), primaryPort),
				Remediation: "Split distinct listener ports/addresses into separate Rut instances or consolidate onto one HTTP listener",
			})
		default:
			primaryPort = l.Port
			primaryAddr = normAddr
			primarySet = true
			listenSpec := fmt.Sprintf(":%d", l.Port)
			if normAddr != "" {
				listenSpec = fmt.Sprintf("%s:%d", normAddr, l.Port)
			}
			add(CompatibilityFinding{
				Category: "listener",
				Resource: res,
				Feature:  fmt.Sprintf("http_listener:%d", l.Port),
				Level:    SupportLevelSupported,
				Note:     fmt.Sprintf("Maps directly to `listen %s`", listenSpec),
			})
		}

		if l.RouteConfigName != "" {
			if _, ok := routeConfigSet[l.RouteConfigName]; !ok {
				add(CompatibilityFinding{
					Category:    "listener",
					Resource:    res,
					Feature:     fmt.Sprintf("route_config_name:%s", l.RouteConfigName),
					Level:       SupportLevelUnsupported,
					Note:        "Referenced route_config_name is missing from snapshot.route_configs",
					Remediation: "Include the referenced RDS RouteConfiguration in snapshot.route_configs",
				})
			}
		}

		for _, hf := range l.HttpFilters {
			add(classifyHttpFilter(res, hf))
		}
	}

	// 2. Analyze top-level HTTP filters.
	for _, hf := range snap.HttpFilters {
		add(classifyHttpFilter("http_filters", hf))
	}

	// 3. Analyze RouteConfigs (RDS): VirtualHosts & Routes.
	for _, rc := range snap.RouteConfigs {
		rcHasWildcard := false
		rcHasNonWildcard := false
		for _, vh := range rc.VirtualHosts {
			for _, d := range vh.Domains {
				if norm, err := normalizeEnvoyDomain(d); err == nil {
					if norm == "" {
						rcHasWildcard = true
					} else {
						rcHasNonWildcard = true
					}
				}
			}
		}
		if !rc.IgnorePortInHostMatching && rcHasNonWildcard && rcHasWildcard {
			add(CompatibilityFinding{
				Category:    "route_config",
				Resource:    fmt.Sprintf("route_config/%s", rc.Name),
				Feature:     "port_sensitive_vhost_with_wildcard",
				Level:       SupportLevelUnsupported,
				Note:        "Combining non-wildcard virtual hosts with '*' while ignore_port_in_host_matching=false cannot be represented because Rut @host strips incoming ports",
				Remediation: "Set `ignore_port_in_host_matching: true` on the RouteConfiguration or remove the wildcard '*' virtual host",
			})
		}

		for vi, vh := range rc.VirtualHosts {
			vhRes := fmt.Sprintf("route_config/%s/virtual_host/%s", rc.Name, vh.Name)
			if vh.Name == "" {
				vhRes = fmt.Sprintf("route_config/%s/virtual_host[%d]", rc.Name, vi)
			}
			for _, d := range vh.Domains {
				if _, err := normalizeEnvoyDomain(d); err != nil {
					add(CompatibilityFinding{
						Category:    "virtual_host",
						Resource:    vhRes,
						Feature:     fmt.Sprintf("domain:%s", d),
						Level:       SupportLevelUnsupported,
						Note:        err.Error(),
						Remediation: "Use exact hostnames, '*.example.com', or '*' wildcard domains",
					})
				} else {
					add(CompatibilityFinding{
						Category: "virtual_host",
						Resource: vhRes,
						Feature:  fmt.Sprintf("domain:%s", d),
						Level:    SupportLevelSupported,
						Note:     "Maps to Rut `@host(...)` or global route scope",
					})
				}
			}

			for ri, r := range vh.Routes {
				rRes := fmt.Sprintf("%s/route[%d]", vhRes, ri)
				if r.Name != "" {
					rRes = fmt.Sprintf("%s/route/%s", vhRes, r.Name)
				}

				// Path matchers.
				switch {
				case r.Match.SafeRegex != "":
					add(CompatibilityFinding{
						Category:    "route",
						Resource:    rRes,
						Feature:     "match.safe_regex",
						Level:       SupportLevelUnsupported,
						Note:        fmt.Sprintf("SafeRegex path match %q is not directly translatable to RouteTrie", r.Match.SafeRegex),
						Remediation: "Replace safe_regex with explicit exact/prefix routes or a native `.rut` `req.pathOnly.matches(re\"...\")` guard",
					})
				case r.Match.Path != "" && r.Match.Prefix != "":
					add(CompatibilityFinding{
						Category:    "route",
						Resource:    rRes,
						Feature:     "match.ambiguous",
						Level:       SupportLevelUnsupported,
						Remediation: "Specify only one of `path` or `prefix` on a route match",
					})
				case r.Match.Path != "":
					if err := validatePath(r.Match.Path); err != nil {
						add(CompatibilityFinding{
							Category:    "route",
							Resource:    rRes,
							Feature:     "match.path",
							Level:       SupportLevelUnsupported,
							Note:        err.Error(),
							Remediation: "Avoid literal ':' or '*' path segments that collide with Rut RouteTrie capture syntax",
						})
					} else {
						add(CompatibilityFinding{
							Category: "route",
							Resource: rRes,
							Feature:  "match.path",
							Level:    SupportLevelSupported,
							Note:     "Maps to `req.pathOnly == ...` guard",
						})
					}
				case r.Match.Prefix != "":
					if err := validatePath(r.Match.Prefix); err != nil {
						add(CompatibilityFinding{
							Category:    "route",
							Resource:    rRes,
							Feature:     "match.prefix",
							Level:       SupportLevelUnsupported,
							Note:        err.Error(),
							Remediation: "Avoid literal ':' or '*' path segments that collide with Rut RouteTrie capture syntax",
						})
					} else if r.Match.Prefix != "/" && !strings.HasSuffix(r.Match.Prefix, "/") {
						add(CompatibilityFinding{
							Category:    "route",
							Resource:    rRes,
							Feature:     "match.prefix.raw_non_slash",
							Level:       SupportLevelUnsupported,
							Note:        fmt.Sprintf("Non-root raw prefix %q without trailing '/' cannot be represented accurately on Rut's segment-based RouteTrie", r.Match.Prefix),
							Remediation: fmt.Sprintf("Use trailing-'/' prefix %q or an exact `path` match", r.Match.Prefix+"/"),
						})
					} else {
						add(CompatibilityFinding{
							Category: "route",
							Resource: rRes,
							Feature:  "match.prefix",
							Level:    SupportLevelSupported,
							Note:     "Maps to Rut RouteTrie prefix route with exact raw-prefix guard",
						})
					}
				default:
					add(CompatibilityFinding{
						Category:    "route",
						Resource:    rRes,
						Feature:     "match.empty",
						Level:       SupportLevelUnsupported,
						Remediation: "Specify `path` or `prefix` on route match",
					})
				}

				// Header matchers.
				for _, hm := range r.Match.Headers {
					if strings.HasPrefix(hm.Name, ":") {
						add(CompatibilityFinding{
							Category:    "route",
							Resource:    rRes,
							Feature:     fmt.Sprintf("header.pseudo:%s", hm.Name),
							Level:       SupportLevelUnsupported,
							Note:        fmt.Sprintf("Pseudo-header matcher %q is not translated by xDS bridge", hm.Name),
							Remediation: "Replace pseudo-header matchers with native `.rut` guards (e.g. `req.method`, `@host`, `req.pathOnly`)",
						})
						continue
					}
					if err := validateHeaderName(hm.Name); err != nil {
						add(CompatibilityFinding{
							Category:    "route",
							Resource:    rRes,
							Feature:     fmt.Sprintf("header.invalid:%s", hm.Name),
							Level:       SupportLevelUnsupported,
							Note:        err.Error(),
							Remediation: "Use a valid HTTP header token name",
						})
						continue
					}
					if hm.SafeRegexMatch != "" {
						add(CompatibilityFinding{
							Category:    "route",
							Resource:    rRes,
							Feature:     fmt.Sprintf("header.safe_regex:%s", hm.Name),
							Level:       SupportLevelUnsupported,
							Note:        fmt.Sprintf("Header %q regex match %q is unsupported in automatic bridge", hm.Name, hm.SafeRegexMatch),
							Remediation: "Use exact_match/present_match or write a native `.rut` `req.header(...).or(\"\").matches(re\"...\")` guard",
						})
					} else if hm.ExactMatch != nil || hm.PresentMatch != nil {
						add(CompatibilityFinding{
							Category: "route",
							Resource: rRes,
							Feature:  fmt.Sprintf("header:%s", hm.Name),
							Level:    SupportLevelSupported,
							Note:     "Maps to presence-checked `req.header(...)` guard",
						})
					} else {
						add(CompatibilityFinding{
							Category:    "route",
							Resource:    rRes,
							Feature:     fmt.Sprintf("header:%s", hm.Name),
							Level:       SupportLevelUnsupported,
							Remediation: "Specify exact_match or present_match for header matcher",
						})
					}
				}

				// Actions.
				if r.Route != nil {
					if r.Route.WeightedClusters != nil {
						var activeClusters []xds.ClusterWeight
						for _, cw := range r.Route.WeightedClusters.Clusters {
							if cw.Weight > 0 {
								activeClusters = append(activeClusters, cw)
							}
						}
						if len(activeClusters) > 1 {
							add(CompatibilityFinding{
								Category:    "route",
								Resource:    rRes,
								Feature:     "action.weighted_clusters",
								Level:       SupportLevelUnsupported,
								Note:        fmt.Sprintf("Multi-cluster traffic split across %d active clusters", len(activeClusters)),
								Remediation: "Merge endpoints into a single weighted EDS group or wait for cross-cluster weighted dispatch",
							})
						} else if len(activeClusters) == 1 {
							target := activeClusters[0].Name
							if _, ok := clusterSet[target]; !ok {
								add(CompatibilityFinding{
									Category:    "route",
									Resource:    rRes,
									Feature:     fmt.Sprintf("action.weighted_clusters.cluster:%s", target),
									Level:       SupportLevelUnsupported,
									Note:        "Referenced weighted cluster is missing from snapshot.clusters",
									Remediation: "Include the target cluster definition in CDS snapshot",
								})
							} else {
								referencedClusters[target] = struct{}{}
								add(CompatibilityFinding{
									Category: "route",
									Resource: rRes,
									Feature:  "action.weighted_clusters.single",
									Level:    SupportLevelSupported,
									Note:     "Single active weighted cluster maps directly to `forward(...)`",
								})
							}
						} else {
							add(CompatibilityFinding{
								Category:    "route",
								Resource:    rRes,
								Feature:     "action.weighted_clusters.empty",
								Level:       SupportLevelUnsupported,
								Remediation: "Ensure at least one cluster has weight > 0",
							})
						}
					} else if r.Route.Cluster != "" {
						if _, ok := clusterSet[r.Route.Cluster]; !ok {
							add(CompatibilityFinding{
								Category:    "route",
								Resource:    rRes,
								Feature:     fmt.Sprintf("action.cluster:%s", r.Route.Cluster),
								Level:       SupportLevelUnsupported,
								Note:        "Referenced cluster is missing from snapshot.clusters",
								Remediation: "Include the target cluster definition in CDS snapshot",
							})
						} else {
							referencedClusters[r.Route.Cluster] = struct{}{}
							add(CompatibilityFinding{
								Category: "route",
								Resource: rRes,
								Feature:  fmt.Sprintf("action.cluster:%s", r.Route.Cluster),
								Level:    SupportLevelSupported,
								Note:     "Maps directly to `return forward(...)`",
							})
						}
					}
					if r.Route.PrefixRewrite != "" {
						add(CompatibilityFinding{
							Category: "route",
							Resource: rRes,
							Feature:  "action.prefix_rewrite",
							Level:    SupportLevelSupported,
							Note:     "Maps to Rut `target_transform: { strip_prefix, replace_prefix, mode: .rawPrefix }`",
						})
					}
					if r.Route.TimeoutMs > 0 {
						add(CompatibilityFinding{
							Category: "route",
							Resource: rRes,
							Feature:  "action.timeout_ms",
							Level:    SupportLevelAdapted,
							Note:     fmt.Sprintf("Route timeout %dms requires explicit Rut forward/runtime timeout policy", r.Route.TimeoutMs),
						})
					}
				}
				if r.DirectResponse != nil {
					add(CompatibilityFinding{
						Category: "route",
						Resource: rRes,
						Feature:  "action.direct_response",
						Level:    SupportLevelSupported,
						Note:     "Maps directly to Rut `return response(status, body: ...)`",
					})
				}
				if r.Redirect != nil {
					if err := validateRedirect(r.Redirect); err != nil {
						add(CompatibilityFinding{
							Category:    "route",
							Resource:    rRes,
							Feature:     "action.redirect",
							Level:       SupportLevelUnsupported,
							Note:        err.Error(),
							Remediation: "Use standard HTTP 301/302/303/307/308 redirects with http/https scheme",
						})
					} else {
						add(CompatibilityFinding{
							Category: "route",
							Resource: rRes,
							Feature:  "action.redirect",
							Level:    SupportLevelSupported,
							Note:     "Maps directly to Rut `response(code)` + `Location` header builder",
						})
					}
				}
			}
		}
	}

	// 4. Analyze Clusters (CDS).
	for i, c := range snap.Clusters {
		res := fmt.Sprintf("cluster/%s", c.Name)
		if c.Name == "" {
			res = fmt.Sprintf("cluster[%d]", i)
		}

		cType := strings.ToUpper(strings.TrimSpace(c.Type))
		switch cType {
		case "", "EDS", "STATIC":
			add(CompatibilityFinding{
				Category: "cluster",
				Resource: res,
				Feature:  fmt.Sprintf("type:%s", nonEmptyOr(cType, "EDS")),
				Level:    SupportLevelSupported,
				Note:     "Maps to Rut upstream + RUTE v1 EndpointTable fast-path",
			})
		case "STRICT_DNS", "LOGICAL_DNS":
			add(CompatibilityFinding{
				Category: "cluster",
				Resource: res,
				Feature:  fmt.Sprintf("type:%s", cType),
				Level:    SupportLevelAdapted,
				Note:     "Resolve DNS in control plane into RUTE v1 EDS snapshots or use Rut startup DNS snapshot",
			})
		default:
			add(CompatibilityFinding{
				Category:    "cluster",
				Resource:    res,
				Feature:     fmt.Sprintf("type:%s", cType),
				Level:       SupportLevelUnsupported,
				Remediation: "Convert cluster discovery type to EDS or STATIC",
			})
		}

		lb := strings.ToUpper(strings.TrimSpace(c.LbPolicy))
		switch lb {
		case "", "ROUND_ROBIN", "LEAST_REQUEST":
			add(CompatibilityFinding{
				Category: "cluster",
				Resource: res,
				Feature:  fmt.Sprintf("lb_policy:%s", nonEmptyOr(lb, "ROUND_ROBIN")),
				Level:    SupportLevelSupported,
				Note:     "Maps natively to Rut `.roundRobin` / `.leastRequests`",
			})
		case "RANDOM", "RING_HASH", "MAGLEV":
			add(CompatibilityFinding{
				Category: "cluster",
				Resource: res,
				Feature:  fmt.Sprintf("lb_policy:%s", lb),
				Level:    SupportLevelAdapted,
				Note:     "Adapted to `.roundRobin` or Rut `.consistentHash` (requires explicit `hash_key` and `hash_seed`)",
			})
		default:
			add(CompatibilityFinding{
				Category:    "cluster",
				Resource:    res,
				Feature:     fmt.Sprintf("lb_policy:%s", lb),
				Level:       SupportLevelUnsupported,
				Remediation: "Use ROUND_ROBIN, LEAST_REQUEST, or configure Rut `.consistentHash`",
			})
		}

		if c.ConnectTimeoutMs > 0 {
			if err := validateConnectTimeoutMs(c.ConnectTimeoutMs); err != nil {
				add(CompatibilityFinding{
					Category:    "cluster",
					Resource:    res,
					Feature:     fmt.Sprintf("connect_timeout_ms:%d", c.ConnectTimeoutMs),
					Level:       SupportLevelUnsupported,
					Note:        err.Error(),
					Remediation: "Use whole-second connect_timeout_ms between 1000 and 63000 (1s..63s)",
				})
			} else {
				add(CompatibilityFinding{
					Category: "cluster",
					Resource: res,
					Feature:  fmt.Sprintf("connect_timeout_ms:%d", c.ConnectTimeoutMs),
					Level:    SupportLevelSupported,
					Note:     fmt.Sprintf("Maps directly to `connect_timeout: %ds`", c.ConnectTimeoutMs/1000),
				})
			}
		}

		if c.OutlierDetection != nil {
			add(CompatibilityFinding{
				Category: "cluster",
				Resource: res,
				Feature:  "outlier_detection",
				Level:    SupportLevelAdapted,
				Note:     "Map to Rut upstream passive health / circuit-breaker policy",
			})
		}
		if len(c.HealthChecks) > 0 {
			add(CompatibilityFinding{
				Category: "cluster",
				Resource: res,
				Feature:  "health_checks",
				Level:    SupportLevelAdapted,
				Note:     "Map to Rut active health check probe configuration",
			})
		}
	}

	// 5. Analyze EDS Endpoints (failover priorities, health status, static backend limit).
	edsByCluster := make(map[string][]xds.ClusterLoadAssignment, len(snap.Endpoints))
	for _, cla := range snap.Endpoints {
		edsByCluster[cla.ClusterName] = append(edsByCluster[cla.ClusterName], cla)
		for _, loc := range cla.Endpoints {
			if loc.Priority != 0 {
				add(CompatibilityFinding{
					Category:    "endpoint",
					Resource:    fmt.Sprintf("endpoint/%s", cla.ClusterName),
					Feature:     fmt.Sprintf("priority:%d", loc.Priority),
					Level:       SupportLevelUnsupported,
					Note:        fmt.Sprintf("Nonzero EDS failover priority %d in locality %q is unsupported", loc.Priority, loc.Zone),
					Remediation: "Keep only priority-0 active endpoints in RUTE snapshots or manage failover in the control plane",
				})
			}
			for _, ep := range loc.LbEndpoints {
				_, include, err := endpointFlagsFromHealthStatus(ep.HealthStatus)
				if err != nil {
					add(CompatibilityFinding{
						Category:    "endpoint",
						Resource:    fmt.Sprintf("endpoint/%s", cla.ClusterName),
						Feature:     fmt.Sprintf("health_status:%s", ep.HealthStatus),
						Level:       SupportLevelUnsupported,
						Note:        err.Error(),
						Remediation: "Use standard Envoy health_status values (HEALTHY, UNKNOWN, DRAINING, UNHEALTHY, TIMEOUT)",
					})
					continue
				}
				if !include {
					continue
				}
				if ep.Port == 0 {
					add(CompatibilityFinding{
						Category:    "endpoint",
						Resource:    fmt.Sprintf("endpoint/%s", cla.ClusterName),
						Feature:     fmt.Sprintf("invalid_endpoint_port:%s", ep.Address),
						Level:       SupportLevelUnsupported,
						Note:        "Active endpoint port must be > 0",
						Remediation: "Configure a valid TCP port in range 1..65535 for every active endpoint",
					})
				} else if _, err := parseEndpointRecord(ep.Address, ep.Port, 1, 0, 0); err != nil {
					add(CompatibilityFinding{
						Category:    "endpoint",
						Resource:    fmt.Sprintf("endpoint/%s", cla.ClusterName),
						Feature:     fmt.Sprintf("invalid_endpoint_address:%s", ep.Address),
						Level:       SupportLevelUnsupported,
						Note:        err.Error(),
						Remediation: "Resolve hostnames to literal IPv4/IPv6 addresses in EDS before migration",
					})
				}
			}
		}
	}
	for _, c := range snap.Clusters {
		_, v4, v6Count, _, err := collectReadyIPv4Endpoints(edsByCluster[c.Name])
		if err != nil {
			continue
		}
		if len(v4) > MaxStaticUpstreamBackends {
			add(CompatibilityFinding{
				Category:    "cluster",
				Resource:    fmt.Sprintf("cluster/%s", c.Name),
				Feature:     "static_upstream_backend_limit",
				Level:       SupportLevelUnsupported,
				Note:        fmt.Sprintf("Cluster has %d ready IPv4 endpoints, exceeding Rut static .rut limit of %d", len(v4), MaxStaticUpstreamBackends),
				Remediation: "Use RUTE v1 fast-path endpoint snapshots for clusters with >8 backends",
			})
		}
		if _, isRef := referencedClusters[c.Name]; isRef {
			if len(v4) == 0 {
				add(CompatibilityFinding{
					Category:    "cluster",
					Resource:    fmt.Sprintf("cluster/%s", c.Name),
					Feature:     "no_ready_ipv4_endpoints",
					Level:       SupportLevelUnsupported,
					Note:        "Referenced cluster has no ready IPv4 endpoints for static .rut upstream declaration",
					Remediation: "Provide at least one HEALTHY/UNKNOWN IPv4 endpoint in EDS for the referenced cluster",
				})
			}
			if v6Count > 0 {
				add(CompatibilityFinding{
					Category:    "cluster",
					Resource:    fmt.Sprintf("cluster/%s", c.Name),
					Feature:     "ipv6_endpoint_in_static_rut",
					Level:       SupportLevelUnsupported,
					Note:        fmt.Sprintf("Referenced cluster has %d active IPv6 endpoints which cannot be emitted in standalone .rut upstreams", v6Count),
					Remediation: "Use RUTE v1 fast-path endpoint snapshots for IPv6 or dual-stack clusters",
				})
			}
		}
	}

	// 6. Final translation cross-check: verify emitted route/upstream/guard
	// capacity and structural constraints match TranslateSnapshot. HTTP filters
	// have already been classified above (including Adapted filters), so strip
	// them on the shallow copy used for structural/capacity verification.
	if len(report.Unsupported) == 0 {
		checkSnap := *snap
		checkSnap.HttpFilters = nil
		if len(snap.Listeners) > 0 {
			checkSnap.Listeners = make([]xds.Listener, len(snap.Listeners))
			for i, l := range snap.Listeners {
				l.HttpFilters = nil
				checkSnap.Listeners[i] = l
			}
		}
		if _, err := TranslateSnapshot(&checkSnap); err != nil {
			add(CompatibilityFinding{
				Category:    "translation",
				Resource:    "snapshot",
				Feature:     "translation_capacity_or_constraint",
				Level:       SupportLevelUnsupported,
				Note:        err.Error(),
				Remediation: "Reduce route/upstream/guard counts within Rut compiler limits or resolve the reported translation constraint",
			})
		}
	}

	sortFindings(report.Supported)
	sortFindings(report.Adapted)
	sortFindings(report.Unsupported)

	report.Summary = CompatibilitySummary{
		SupportedCount:   len(report.Supported),
		AdaptedCount:     len(report.Adapted),
		UnsupportedCount: len(report.Unsupported),
	}
	report.ReadyForDirectMigration = len(report.Unsupported) == 0
	return report
}

func classifyHttpFilter(scope string, hf xds.HttpFilter) CompatibilityFinding {
	name := strings.TrimSpace(hf.Name)
	res := fmt.Sprintf("%s/%s", scope, name)
	if hf.Disabled {
		return CompatibilityFinding{
			Category: "http_filter",
			Resource: res,
			Feature:  name,
			Level:    SupportLevelSupported,
			Note:     "Filter is disabled in Envoy config; no runtime action required",
		}
	}

	switch name {
	case "envoy.filters.http.router", "envoy.router":
		return CompatibilityFinding{
			Category: "http_filter",
			Resource: res,
			Feature:  name,
			Level:    SupportLevelSupported,
			Note:     "Handled natively by Rut HTTP router",
		}
	case "envoy.filters.http.health_check":
		return CompatibilityFinding{
			Category:    "http_filter",
			Resource:    res,
			Feature:     name,
			Level:       SupportLevelUnsupported,
			Note:        "Enabled health_check HTTP filter is not translated by xDS bridge",
			Remediation: "Define explicit `.rut` direct-response health routes or disable the filter before direct migration",
		}
	case "envoy.filters.http.cors":
		return CompatibilityFinding{
			Category:    "http_filter",
			Resource:    res,
			Feature:     name,
			Level:       SupportLevelUnsupported,
			Note:        "Enabled CORS HTTP filter is not translated by xDS bridge",
			Remediation: "Implement CORS preflight/response headers in native `.rut` or disable the filter before direct migration",
		}
	case "envoy.filters.http.jwt_authn":
		return CompatibilityFinding{
			Category: "http_filter",
			Resource: res,
			Feature:  name,
			Level:    SupportLevelAdapted,
			Note:     "Adapt to Rut built-in `jwtDecode` / JWKS verification middleware",
		}
	case "envoy.filters.http.ext_authz":
		return CompatibilityFinding{
			Category: "http_filter",
			Resource: res,
			Feature:  name,
			Level:    SupportLevelAdapted,
			Note:     "Adapt to Rut Forward Auth (`httpCall`) middleware",
		}
	case "envoy.filters.http.local_ratelimit", "envoy.filters.http.ratelimit":
		return CompatibilityFinding{
			Category: "http_filter",
			Resource: res,
			Feature:  name,
			Level:    SupportLevelAdapted,
			Note:     "Adapt to Rut per-shard `Cache<IP, i64>` / `Hash` rate limiter",
		}
	case "envoy.filters.http.rbac":
		return CompatibilityFinding{
			Category: "http_filter",
			Resource: res,
			Feature:  name,
			Level:    SupportLevelAdapted,
			Note:     "Adapt to Rut `ipInCidr` and header/claim guard middleware",
		}
	case "envoy.filters.http.compressor", "envoy.filters.http.gzip":
		return CompatibilityFinding{
			Category: "http_filter",
			Resource: res,
			Feature:  name,
			Level:    SupportLevelAdapted,
			Note:     "Adapt to Rut response compression configuration",
		}
	case "envoy.filters.http.lua":
		return CompatibilityFinding{
			Category:    "http_filter",
			Resource:    res,
			Feature:     name,
			Level:       SupportLevelUnsupported,
			Note:        "Embedded Lua scripting is not supported in Rut",
			Remediation: "Port Lua filter logic to native `.rut` middleware functions (compiled to LLVM native code)",
		}
	case "envoy.filters.http.wasm":
		return CompatibilityFinding{
			Category:    "http_filter",
			Resource:    res,
			Feature:     name,
			Level:       SupportLevelUnsupported,
			Note:        "Proxy-Wasm filters are not supported in Rut",
			Remediation: "Port Wasm filter logic to native `.rut` middleware or an external Forward Auth / sidecar service",
		}
	default:
		return CompatibilityFinding{
			Category:    "http_filter",
			Resource:    res,
			Feature:     name,
			Level:       SupportLevelUnsupported,
			Note:        "Unknown or custom Envoy HTTP filter",
			Remediation: "Audit filter behavior and re-implement in native `.rut` or remove before migration",
		}
	}
}

func nonEmptyOr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func sortFindings(items []CompatibilityFinding) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Category != items[j].Category {
			return items[i].Category < items[j].Category
		}
		if items[i].Resource != items[j].Resource {
			return items[i].Resource < items[j].Resource
		}
		if items[i].Feature != items[j].Feature {
			return items[i].Feature < items[j].Feature
		}
		return items[i].Note < items[j].Note
	})
}
