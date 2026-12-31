// Package model defines strict Kong DB-less declarative configuration
// (format version 3.0) data structures for fail-closed translation to Rut.
package model

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Config represents a Kong DB-less declarative configuration document.
type Config struct {
	FormatVersion string     `json:"_format_version"`
	Transform     *bool      `json:"_transform,omitempty"`
	Services      []Service  `json:"services,omitempty"`
	Upstreams     []Upstream `json:"upstreams,omitempty"`
	Consumers     []Consumer `json:"consumers,omitempty"`
	Plugins       []Plugin   `json:"plugins,omitempty"`
}

// Service represents a Kong Service entity.
type Service struct {
	Name           string   `json:"name"`
	URL            string   `json:"url,omitempty"`
	Protocol       string   `json:"protocol,omitempty"`
	Host           string   `json:"host,omitempty"`
	Port           int      `json:"port,omitempty"`
	Path           string   `json:"path,omitempty"`
	ConnectTimeout *int     `json:"connect_timeout,omitempty"`
	ReadTimeout    *int     `json:"read_timeout,omitempty"`
	WriteTimeout   *int     `json:"write_timeout,omitempty"`
	Retries        *int     `json:"retries,omitempty"`
	Routes         []Route  `json:"routes,omitempty"`
	Plugins        []Plugin `json:"plugins,omitempty"`
}

// Route represents a Kong Route entity nested under a Service.
type Route struct {
	Name         string              `json:"name"`
	Protocols    []string            `json:"protocols,omitempty"`
	Methods      []string            `json:"methods,omitempty"`
	Hosts        []string            `json:"hosts,omitempty"`
	Paths        []string            `json:"paths,omitempty"`
	Headers      map[string][]string `json:"headers,omitempty"`
	StripPath    *bool               `json:"strip_path,omitempty"`
	PreserveHost *bool               `json:"preserve_host,omitempty"`
	PathHandling string              `json:"path_handling,omitempty"`
	Plugins      []Plugin            `json:"plugins,omitempty"`
}

// Upstream represents a Kong Upstream entity with load-balancing settings.
type Upstream struct {
	Name         string   `json:"name"`
	Algorithm    string   `json:"algorithm,omitempty"` // round-robin, consistent-hashing
	HashOn       string   `json:"hash_on,omitempty"`   // none, header, ip, consumer
	HashOnHeader string   `json:"hash_on_header,omitempty"`
	HashFallback string   `json:"hash_fallback,omitempty"`
	HostHeader   string   `json:"host_header,omitempty"`
	Slots        int      `json:"slots,omitempty"`
	Targets      []Target `json:"targets,omitempty"`
}

// Target represents a backend target inside a Kong Upstream.
type Target struct {
	Target string `json:"target"` // host:port
	Weight *int   `json:"weight,omitempty"`
}

// Consumer represents a Kong Consumer with credentials and ACL groups.
type Consumer struct {
	Username           string              `json:"username"`
	CustomID           string              `json:"custom_id,omitempty"`
	KeyAuthCredentials []KeyAuthCredential `json:"keyauth_credentials,omitempty"`
	ACLs               []ACLEntry          `json:"acls,omitempty"`
}

// KeyAuthCredential represents a Kong key-auth credential.
type KeyAuthCredential struct {
	Key string `json:"key"`
}

// ACLEntry represents a Kong ACL group membership on a Consumer.
type ACLEntry struct {
	Group string `json:"group"`
}

// Plugin represents a Kong Plugin attached at global, service, or route scope.
type Plugin struct {
	Name    string          `json:"name"`
	Enabled *bool           `json:"enabled,omitempty"`
	Config  json.RawMessage `json:"config,omitempty"`
}

// RequestTransformerConfig is the typed config for Kong's request-transformer plugin.
type RequestTransformerConfig struct {
	Remove  *HeaderListSpec `json:"remove,omitempty"`
	Replace *HeaderListSpec `json:"replace,omitempty"`
	Add     *HeaderListSpec `json:"add,omitempty"`
	Append  *HeaderListSpec `json:"append,omitempty"`
}

// ResponseTransformerConfig is the typed config for Kong's response-transformer plugin.
type ResponseTransformerConfig struct {
	Remove  *HeaderListSpec `json:"remove,omitempty"`
	Replace *HeaderListSpec `json:"replace,omitempty"`
	Add     *HeaderListSpec `json:"add,omitempty"`
	Append  *HeaderListSpec `json:"append,omitempty"`
}

// HeaderListSpec holds header lists for transformer plugins.
type HeaderListSpec struct {
	Headers []string `json:"headers,omitempty"`
}

// RequestTerminationConfig is the typed config for Kong's request-termination plugin.
type RequestTerminationConfig struct {
	StatusCode  int     `json:"status_code,omitempty"`
	Message     *string `json:"message,omitempty"`
	Body        *string `json:"body,omitempty"`
	ContentType string  `json:"content_type,omitempty"`
}

// KeyAuthConfig is the typed config for Kong's key-auth plugin.
type KeyAuthConfig struct {
	KeyNames        []string `json:"key_names,omitempty"`
	KeyInHeader     *bool    `json:"key_in_header,omitempty"`
	KeyInQuery      *bool    `json:"key_in_query,omitempty"`
	HideCredentials bool     `json:"hide_credentials,omitempty"`
	Anonymous       string   `json:"anonymous,omitempty"`
}

// ACLConfig is the typed config for Kong's acl plugin.
type ACLConfig struct {
	Allow            []string `json:"allow,omitempty"`
	Deny             []string `json:"deny,omitempty"`
	HideGroupsHeader bool     `json:"hide_groups_header,omitempty"`
}

// IPRestrictionConfig is the typed config for Kong's ip-restriction plugin.
type IPRestrictionConfig struct {
	Allow   []string `json:"allow,omitempty"`
	Deny    []string `json:"deny,omitempty"`
	Status  int      `json:"status,omitempty"`
	Message string   `json:"message,omitempty"`
}

// RateLimitingConfig is the typed config for Kong's rate-limiting plugin.
type RateLimitingConfig struct {
	Second  int    `json:"second,omitempty"`
	Minute  int    `json:"minute,omitempty"`
	Hour    int    `json:"hour,omitempty"`
	Policy  string `json:"policy,omitempty"`
	LimitBy string `json:"limit_by,omitempty"`
}

// CORSConfig is the typed config for Kong's cors plugin.
type CORSConfig struct {
	Origins        []string `json:"origins,omitempty"`
	Methods        []string `json:"methods,omitempty"`
	Headers        []string `json:"headers,omitempty"`
	ExposedHeaders []string `json:"exposed_headers,omitempty"`
	MaxAge         int      `json:"max_age,omitempty"`
	Credentials    bool     `json:"credentials,omitempty"`
}

// ProxyCacheConfig is the typed config for Kong's proxy-cache plugin.
type ProxyCacheConfig struct {
	CacheTTL      int      `json:"cache_ttl,omitempty"`
	RequestMethod []string `json:"request_method,omitempty"`
	ResponseCode  []int    `json:"response_code,omitempty"`
	ContentType   []string `json:"content_type,omitempty"`
	Strategy      string   `json:"strategy,omitempty"`
}

// CorrelationIDConfig is the typed config for Kong's correlation-id plugin.
type CorrelationIDConfig struct {
	HeaderName     string `json:"header_name,omitempty"`
	Generator      string `json:"generator,omitempty"`
	EchoDownstream bool   `json:"echo_downstream,omitempty"`
}

// ParseConfig strictly decodes a Kong DB-less JSON configuration document,
// rejecting any unknown fields so unsupported directives are never silently dropped.
func ParseConfig(data []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse kong config: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("parse kong config: trailing tokens after JSON document")
	}
	return &cfg, nil
}

// DecodeStrict strictly decodes a plugin's raw JSON config into dst.
func DecodeStrict(raw json.RawMessage, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}
