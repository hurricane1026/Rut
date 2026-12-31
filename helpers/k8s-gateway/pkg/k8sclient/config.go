package k8sclient

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	// DefaultInClusterTokenFile is the standard Kubernetes projected ServiceAccount token path.
	DefaultInClusterTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	// DefaultInClusterCAFile is the standard Kubernetes ServiceAccount root CA bundle path.
	DefaultInClusterCAFile = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	// DefaultInClusterNamespaceFile is the standard Kubernetes ServiceAccount namespace path.
	DefaultInClusterNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

	// DefaultHTTPTimeout is the default timeout for unary API requests (List, PatchStatus).
	DefaultHTTPTimeout = 30 * time.Second
	// DefaultWatchTimeout is the default server-side watch timeoutSeconds duration.
	DefaultWatchTimeout = 5 * time.Minute
	// DefaultUserAgent is sent in the User-Agent header when Config.UserAgent is empty.
	DefaultUserAgent = "rut-gateway-controller/1.0"
	// DefaultMaxLineBytes bounds a single NDJSON watch line to prevent unbounded memory growth.
	DefaultMaxLineBytes = 16 << 20 // 16 MiB
	// DefaultMaxResponseBytes bounds unary List / PatchStatus response bodies.
	DefaultMaxResponseBytes int64 = 64 << 20 // 64 MiB
	// DefaultBackoffInitial is the starting retry delay for transient watch/list failures.
	DefaultBackoffInitial = 200 * time.Millisecond
	// DefaultBackoffMax is the upper bound for exponential retry backoff.
	DefaultBackoffMax = 30 * time.Second
)

// Config configures a Kubernetes API Client.
//
// TLS verification is always strict (TLS 1.2+ with CA verification;
// InsecureSkipVerify is never enabled).
type Config struct {
	// APIServerURL is the base URL of the Kubernetes API server (e.g. "https://10.96.0.1:443").
	APIServerURL string
	// BearerToken is a static bearer token used when TokenFile is empty.
	BearerToken string
	// TokenFile is a path to a file containing a bearer token (e.g. Kubernetes
	// projected ServiceAccount token). When non-empty, the file is re-read on
	// each request so rotated tokens take effect automatically.
	TokenFile string
	// CAFile is a path to a PEM-encoded CA certificate bundle.
	CAFile string
	// CAData holds PEM-encoded CA certificates. If both CAData and CAFile are
	// set, both bundles are appended to the client's root CA pool.
	CAData []byte
	// Namespace is the default namespace used when callers pass an empty namespace
	// where a namespace is expected, or for informational context.
	Namespace string
	// HTTPTimeout is the per-request timeout for unary requests (List, PatchStatus).
	HTTPTimeout time.Duration
	// WatchTimeout is the server-side watch timeoutSeconds parameter.
	WatchTimeout time.Duration
	// UserAgent overrides DefaultUserAgent.
	UserAgent string
	// MaxLineBytes bounds a single watch NDJSON line (defaults to DefaultMaxLineBytes).
	MaxLineBytes int
	// MaxResponseBytes bounds unary API responses (defaults to DefaultMaxResponseBytes).
	MaxResponseBytes int64
}

// InClusterOptions allows tests or non-standard environments to override
// the default ServiceAccount paths and environment lookup used by InClusterConfig.
type InClusterOptions struct {
	TokenFile     string
	CAFile        string
	NamespaceFile string
	Getenv        func(string) string
}

// InClusterConfig builds a Config from the standard Kubernetes in-cluster
// ServiceAccount environment variables and mounted files.
func InClusterConfig() (Config, error) {
	return InClusterConfigWithOptions(InClusterOptions{})
}

// InClusterConfigWithOptions builds an in-cluster Config using custom paths/env lookup.
func InClusterConfigWithOptions(opts InClusterOptions) (Config, error) {
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	tokenFile := opts.TokenFile
	if tokenFile == "" {
		tokenFile = DefaultInClusterTokenFile
	}
	caFile := opts.CAFile
	if caFile == "" {
		caFile = DefaultInClusterCAFile
	}
	nsFile := opts.NamespaceFile
	if nsFile == "" {
		nsFile = DefaultInClusterNamespaceFile
	}

	host := strings.TrimSpace(getenv("KUBERNETES_SERVICE_HOST"))
	port := strings.TrimSpace(getenv("KUBERNETES_SERVICE_PORT"))
	if host == "" || port == "" {
		return Config{}, errors.New("k8sclient: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT must be set for in-cluster config")
	}

	if _, err := os.Stat(tokenFile); err != nil {
		return Config{}, fmt.Errorf("k8sclient: in-cluster token file %q: %w", tokenFile, err)
	}
	if _, err := os.Stat(caFile); err != nil {
		return Config{}, fmt.Errorf("k8sclient: in-cluster CA file %q: %w", caFile, err)
	}

	var namespace string
	if nsBytes, err := os.ReadFile(nsFile); err == nil {
		namespace = strings.TrimSpace(string(nsBytes))
	}

	return Config{
		APIServerURL: "https://" + net.JoinHostPort(host, port),
		TokenFile:    tokenFile,
		CAFile:       caFile,
		Namespace:    namespace,
		HTTPTimeout:  DefaultHTTPTimeout,
		WatchTimeout: DefaultWatchTimeout,
		UserAgent:    DefaultUserAgent,
	}, nil
}

func (c Config) withDefaults() Config {
	out := c
	if out.HTTPTimeout <= 0 {
		out.HTTPTimeout = DefaultHTTPTimeout
	}
	if out.WatchTimeout <= 0 {
		out.WatchTimeout = DefaultWatchTimeout
	}
	if out.UserAgent == "" {
		out.UserAgent = DefaultUserAgent
	}
	if out.MaxLineBytes <= 0 {
		out.MaxLineBytes = DefaultMaxLineBytes
	}
	if out.MaxResponseBytes <= 0 {
		out.MaxResponseBytes = DefaultMaxResponseBytes
	}
	return out
}

func (c Config) validateAndParseURL() (*url.URL, error) {
	raw := strings.TrimSpace(c.APIServerURL)
	if raw == "" {
		return nil, errors.New("k8sclient: APIServerURL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("k8sclient: invalid APIServerURL %q: %w", raw, err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("k8sclient: unsupported APIServerURL scheme %q (expected https or http)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("k8sclient: APIServerURL %q missing host", raw)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}

func (c Config) buildTLSConfig() (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: false,
	}

	if len(c.CAData) == 0 && c.CAFile == "" {
		return tlsCfg, nil
	}

	pool := x509.NewCertPool()
	if len(c.CAData) > 0 {
		if !pool.AppendCertsFromPEM(c.CAData) {
			return nil, errors.New("k8sclient: failed to parse any CA certificates from CAData")
		}
	}
	if c.CAFile != "" {
		pemBytes, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("k8sclient: read CAFile %q: %w", c.CAFile, err)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("k8sclient: failed to parse any CA certificates from CAFile %q", c.CAFile)
		}
	}
	tlsCfg.RootCAs = pool
	return tlsCfg, nil
}

// loadBearerToken resolves the current bearer token, re-reading TokenFile on
// every call so Kubernetes projected ServiceAccount token rotation is picked up
// immediately without restarting the controller.
func (c Config) loadBearerToken() (string, error) {
	if c.TokenFile != "" {
		data, err := os.ReadFile(c.TokenFile)
		if err != nil {
			return "", fmt.Errorf("k8sclient: read TokenFile %q: %w", c.TokenFile, err)
		}
		token := strings.TrimSpace(string(data))
		if token == "" {
			return "", fmt.Errorf("k8sclient: TokenFile %q is empty", c.TokenFile)
		}
		return token, nil
	}
	return strings.TrimSpace(c.BearerToken), nil
}
