package xds

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Snapshot is a self-contained Envoy v3 xDS control-plane snapshot covering
// LDS (Listeners), RDS (RouteConfigs), CDS (Clusters), EDS (Endpoints), and
// HTTP filter chains for slow-path translation, fast-path endpoint updates,
// and migration compatibility analysis.
type Snapshot struct {
	VersionInfo  string                  `json:"version_info,omitempty"`
	Listeners    []Listener              `json:"listeners,omitempty"`
	RouteConfigs []RouteConfiguration    `json:"route_configs,omitempty"`
	Clusters     []Cluster               `json:"clusters,omitempty"`
	Endpoints    []ClusterLoadAssignment `json:"endpoints,omitempty"`
	HttpFilters  []HttpFilter            `json:"http_filters,omitempty"`
}

// Listener models an Envoy v3 LDS listener.
type Listener struct {
	Name            string       `json:"name"`
	Address         string       `json:"address,omitempty"`
	Port            uint16       `json:"port"`
	TLS             bool         `json:"tls,omitempty"`
	Protocol        string       `json:"protocol,omitempty"` // "", "HTTP", "HTTPS", "TLS", "TCP"
	RouteConfigName string       `json:"route_config_name,omitempty"`
	HttpFilters     []HttpFilter `json:"http_filters,omitempty"`
}

// HttpFilter models an Envoy HTTP connection manager filter entry.
type HttpFilter struct {
	Name        string         `json:"name"`
	Disabled    bool           `json:"disabled,omitempty"`
	TypedConfig map[string]any `json:"typed_config,omitempty"`
}

// RouteConfiguration models an Envoy v3 RDS RouteConfiguration.
type RouteConfiguration struct {
	Name                     string        `json:"name"`
	IgnorePortInHostMatching bool          `json:"ignore_port_in_host_matching,omitempty"`
	VirtualHosts             []VirtualHost `json:"virtual_hosts,omitempty"`
}

// VirtualHost models an Envoy v3 VirtualHost.
type VirtualHost struct {
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
	Routes  []Route  `json:"routes,omitempty"`
}

// Route models an Envoy v3 Route entry.
type Route struct {
	Name           string                `json:"name,omitempty"`
	Match          RouteMatch            `json:"match"`
	Route          *RouteAction          `json:"route,omitempty"`
	DirectResponse *DirectResponseAction `json:"direct_response,omitempty"`
	Redirect       *RedirectAction       `json:"redirect,omitempty"`
}

// RouteMatch models Envoy v3 route match criteria.
type RouteMatch struct {
	Prefix    string          `json:"prefix,omitempty"`
	Path      string          `json:"path,omitempty"`
	SafeRegex string          `json:"safe_regex,omitempty"`
	Headers   []HeaderMatcher `json:"headers,omitempty"`
}

// HeaderMatcher models Envoy v3 header matching criteria.
type HeaderMatcher struct {
	Name           string  `json:"name"`
	ExactMatch     *string `json:"exact_match,omitempty"`
	PresentMatch   *bool   `json:"present_match,omitempty"`
	SafeRegexMatch string  `json:"safe_regex_match,omitempty"`
	InvertMatch    bool    `json:"invert_match,omitempty"`
}

// RouteAction models Envoy v3 upstream forwarding action.
type RouteAction struct {
	Cluster          string           `json:"cluster,omitempty"`
	WeightedClusters *WeightedCluster `json:"weighted_clusters,omitempty"`
	PrefixRewrite    string           `json:"prefix_rewrite,omitempty"`
	TimeoutMs        uint32           `json:"timeout_ms,omitempty"`
}

// WeightedCluster models Envoy v3 weighted cluster routing.
type WeightedCluster struct {
	Clusters []ClusterWeight `json:"clusters,omitempty"`
}

// ClusterWeight pairs a cluster name with its traffic weight.
type ClusterWeight struct {
	Name   string `json:"name"`
	Weight uint32 `json:"weight"`
}

// DirectResponseAction models Envoy v3 direct local HTTP response.
type DirectResponseAction struct {
	Status uint16 `json:"status"`
	Body   string `json:"body,omitempty"`
}

// RedirectAction models Envoy v3 HTTP redirect response.
type RedirectAction struct {
	SchemeRedirect string `json:"scheme_redirect,omitempty"`
	HttpsRedirect  bool   `json:"https_redirect,omitempty"`
	HostRedirect   string `json:"host_redirect,omitempty"`
	PortRedirect   uint16 `json:"port_redirect,omitempty"`
	PathRedirect   string `json:"path_redirect,omitempty"`
	PrefixRewrite  string `json:"prefix_rewrite,omitempty"`
	ResponseCode   uint16 `json:"response_code,omitempty"`
	StripQuery     bool   `json:"strip_query,omitempty"`
}

// Cluster models an Envoy v3 CDS cluster definition.
type Cluster struct {
	Name             string            `json:"name"`
	Type             string            `json:"type,omitempty"` // EDS, STATIC, STRICT_DNS, LOGICAL_DNS
	ConnectTimeoutMs uint32            `json:"connect_timeout_ms,omitempty"`
	LbPolicy         string            `json:"lb_policy,omitempty"` // ROUND_ROBIN, LEAST_REQUEST, RANDOM, RING_HASH, MAGLEV
	OutlierDetection *OutlierDetection `json:"outlier_detection,omitempty"`
	HealthChecks     []HealthCheck     `json:"health_checks,omitempty"`
}

// OutlierDetection models Envoy v3 passive outlier detection settings.
type OutlierDetection struct {
	Consecutive5xx     uint32 `json:"consecutive_5xx,omitempty"`
	IntervalMs         uint32 `json:"interval_ms,omitempty"`
	BaseEjectionTimeMs uint32 `json:"base_ejection_time_ms,omitempty"`
}

// HealthCheck models Envoy v3 active health check configuration.
type HealthCheck struct {
	TimeoutMs          uint32 `json:"timeout_ms,omitempty"`
	IntervalMs         uint32 `json:"interval_ms,omitempty"`
	UnhealthyThreshold uint32 `json:"unhealthy_threshold,omitempty"`
	HealthyThreshold   uint32 `json:"healthy_threshold,omitempty"`
	Path               string `json:"path,omitempty"`
}

// ClusterLoadAssignment models an Envoy v3 EDS endpoint assignment for a cluster.
type ClusterLoadAssignment struct {
	ClusterName string                `json:"cluster_name"`
	Endpoints   []LocalityLbEndpoints `json:"endpoints,omitempty"`
}

// LocalityLbEndpoints groups endpoints by locality/zone and priority.
type LocalityLbEndpoints struct {
	Zone        string       `json:"zone,omitempty"`
	Priority    uint32       `json:"priority,omitempty"`
	LbEndpoints []LbEndpoint `json:"lb_endpoints,omitempty"`
}

// LbEndpoint models a single backend endpoint in EDS.
type LbEndpoint struct {
	Address      string `json:"address"`
	Port         uint16 `json:"port"`
	Weight       uint16 `json:"weight,omitempty"`
	Zone         string `json:"zone,omitempty"`
	HealthStatus string `json:"health_status,omitempty"` // "", "HEALTHY", "DEGRADED", "DRAINING", "UNHEALTHY"
}

// DecodeSnapshot strictly decodes a JSON xDS Snapshot, rejecting unknown
// fields and trailing data.
func DecodeSnapshot(r io.Reader) (*Snapshot, error) {
	if r == nil {
		return nil, errors.New("xds: nil reader")
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()

	var snap Snapshot
	if err := dec.Decode(&snap); err != nil {
		return nil, fmt.Errorf("xds: decode snapshot: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("xds: decode snapshot: unexpected trailing JSON data")
	}
	return &snap, nil
}

// DecodeSnapshotBytes strictly decodes a JSON xDS Snapshot from a byte slice.
func DecodeSnapshotBytes(data []byte) (*Snapshot, error) {
	return DecodeSnapshot(bytes.NewReader(data))
}
