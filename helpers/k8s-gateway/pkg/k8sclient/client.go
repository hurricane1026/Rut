package k8sclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Resource identifies a Kubernetes REST API resource collection.
type Resource struct {
	Group      string // "" for core v1 API
	Version    string
	Plural     string
	Namespaced bool
}

var (
	ResourceGatewayClass = Resource{
		Group:      "gateway.networking.k8s.io",
		Version:    "v1",
		Plural:     "gatewayclasses",
		Namespaced: false,
	}
	ResourceGateway = Resource{
		Group:      "gateway.networking.k8s.io",
		Version:    "v1",
		Plural:     "gateways",
		Namespaced: true,
	}
	ResourceHTTPRoute = Resource{
		Group:      "gateway.networking.k8s.io",
		Version:    "v1",
		Plural:     "httproutes",
		Namespaced: true,
	}
	ResourceReferenceGrant = Resource{
		Group:      "gateway.networking.k8s.io",
		Version:    "v1beta1",
		Plural:     "referencegrants",
		Namespaced: true,
	}
	ResourceIngress = Resource{
		Group:      "networking.k8s.io",
		Version:    "v1",
		Plural:     "ingresses",
		Namespaced: true,
	}
	ResourceService = Resource{
		Group:      "",
		Version:    "v1",
		Plural:     "services",
		Namespaced: true,
	}
	ResourceEndpointSlice = Resource{
		Group:      "discovery.k8s.io",
		Version:    "v1",
		Plural:     "endpointslices",
		Namespaced: true,
	}
	ResourceSecret = Resource{
		Group:      "",
		Version:    "v1",
		Plural:     "secrets",
		Namespaced: true,
	}
)

// CollectionPath returns the API path for listing or watching the resource.
// Passing an empty namespace lists/watches across all namespaces.
func (r Resource) CollectionPath(namespace string) (string, error) {
	if r.Version == "" || r.Plural == "" {
		return "", errors.New("k8sclient: resource version and plural are required")
	}
	if err := validatePathSegment("namespace", namespace, true); err != nil {
		return "", err
	}

	prefix := r.apiPrefix()
	if r.Namespaced && namespace != "" {
		return prefix + "/namespaces/" + url.PathEscape(namespace) + "/" + r.Plural, nil
	}
	return prefix + "/" + r.Plural, nil
}

// ObjectPath returns the API path for a single named resource object.
func (r Resource) ObjectPath(namespace, name string) (string, error) {
	if r.Version == "" || r.Plural == "" {
		return "", errors.New("k8sclient: resource version and plural are required")
	}
	if err := validatePathSegment("name", name, false); err != nil {
		return "", err
	}
	if r.Namespaced {
		if err := validatePathSegment("namespace", namespace, false); err != nil {
			return "", err
		}
		return r.apiPrefix() + "/namespaces/" + url.PathEscape(namespace) + "/" + r.Plural + "/" + url.PathEscape(name), nil
	}
	return r.apiPrefix() + "/" + r.Plural + "/" + url.PathEscape(name), nil
}

// StatusPath returns the /status subresource API path for a single named resource object.
func (r Resource) StatusPath(namespace, name string) (string, error) {
	objPath, err := r.ObjectPath(namespace, name)
	if err != nil {
		return "", err
	}
	return objPath + "/status", nil
}

func (r Resource) apiPrefix() string {
	if r.Group == "" {
		return "/api/" + r.Version
	}
	return "/apis/" + r.Group + "/" + r.Version
}

func validatePathSegment(field, value string, allowEmpty bool) error {
	if value == "" {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("k8sclient: %s is required", field)
	}
	if value == "." || value == ".." || strings.Contains(value, "/") || strings.Contains(value, "\\") {
		return fmt.Errorf("k8sclient: invalid %s %q", field, value)
	}
	return nil
}

// APIError represents an error response returned by the Kubernetes API server
// (either as an HTTP non-2xx status or as a Watch ERROR event Status object).
type APIError struct {
	StatusCode int
	Status     string
	Reason     string
	Message    string
	Code       int
}

func (e *APIError) Error() string {
	code := e.StatusCode
	if code == 0 {
		code = e.Code
	}
	switch {
	case e.Reason != "" && e.Message != "":
		return fmt.Sprintf("k8s API error (status=%d, reason=%s): %s", code, e.Reason, e.Message)
	case e.Message != "":
		return fmt.Sprintf("k8s API error (status=%d): %s", code, e.Message)
	case e.Reason != "":
		return fmt.Sprintf("k8s API error (status=%d, reason=%s)", code, e.Reason)
	default:
		return fmt.Sprintf("k8s API error (status=%d)", code)
	}
}

// IsGone reports whether err represents a Kubernetes 410 Gone / Expired
// resourceVersion error requiring a full relist.
func IsGone(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusGone ||
		apiErr.Code == http.StatusGone ||
		apiErr.Reason == "Expired"
}

type k8sStatus struct {
	Kind    string `json:"kind"`
	Status  string `json:"status"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
	Code    int    `json:"code"`
}

func parseAPIError(statusCode int, body []byte) *APIError {
	apiErr := &APIError{
		StatusCode: statusCode,
		Code:       statusCode,
	}
	var st k8sStatus
	if len(body) > 0 && json.Unmarshal(body, &st) == nil && (st.Reason != "" || st.Message != "" || st.Code != 0) {
		apiErr.Status = st.Status
		apiErr.Reason = st.Reason
		apiErr.Message = st.Message
		if st.Code != 0 {
			apiErr.Code = st.Code
		}
		return apiErr
	}
	msg := strings.TrimSpace(string(body))
	if len(msg) > 512 {
		msg = msg[:512]
	}
	apiErr.Message = msg
	return apiErr
}

// ListResult holds the raw JSON items and list-level resourceVersion returned by List.
type ListResult struct {
	ResourceVersion string
	Items           []json.RawMessage
}

type rawListResponse struct {
	Metadata struct {
		ResourceVersion string `json:"resourceVersion"`
	} `json:"metadata"`
	Items []json.RawMessage `json:"items"`
}

// Client is a pure-stdlib Kubernetes REST API client supporting List, Watch,
// and /status merge-patch operations with strict TLS and dynamic token reload.
type Client struct {
	cfg         Config
	baseURL     *url.URL
	transport   *http.Transport
	httpClient  *http.Client
	watchClient *http.Client
}

// NewClient constructs a hardened Kubernetes API Client from cfg.
func NewClient(cfg Config) (*Client, error) {
	cfg = cfg.withDefaults()
	baseURL, err := cfg.validateAndParseURL()
	if err != nil {
		return nil, err
	}
	tlsCfg, err := cfg.buildTLSConfig()
	if err != nil {
		return nil, err
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &Client{
		cfg:       cfg,
		baseURL:   baseURL,
		transport: transport,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   cfg.HTTPTimeout,
		},
		// Watch streams rely on context cancellation and server-side timeoutSeconds.
		watchClient: &http.Client{
			Transport: transport,
			Timeout:   0,
		},
	}, nil
}

// Close releases idle connections held by the underlying HTTP transport.
func (c *Client) Close() {
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

// Config returns a copy of the resolved Client configuration.
func (c *Client) Config() Config {
	return c.cfg
}

func (c *Client) buildURL(apiPath string, query url.Values) string {
	u := *c.baseURL
	u.Path = c.baseURL.Path + apiPath
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	return u.String()
}

func (c *Client) newRequest(ctx context.Context, method, fullURL string, body io.Reader, contentType string) (*http.Request, error) {
	token, err := c.cfg.loadBearerToken()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.cfg.UserAgent)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

func readBoundedAndClose(body io.ReadCloser, maxBytes int64) ([]byte, error) {
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(body, 64<<10))
		_ = body.Close()
	}()
	limited := io.LimitReader(body, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("k8sclient: response body exceeded limit of %d bytes", maxBytes)
	}
	return data, nil
}

// List performs a Kubernetes collection LIST request and returns the raw items
// together with metadata.resourceVersion.
func (c *Client) List(ctx context.Context, resource Resource, namespace string) (*ListResult, error) {
	apiPath, err := resource.CollectionPath(namespace)
	if err != nil {
		return nil, err
	}
	req, err := c.newRequest(ctx, http.MethodGet, c.buildURL(apiPath, nil), nil, "")
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	body, err := readBoundedAndClose(resp.Body, c.cfg.MaxResponseBytes)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseAPIError(resp.StatusCode, body)
	}

	var raw rawListResponse
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("k8sclient: decode list response: %w", err)
	}
	return &ListResult{
		ResourceVersion: raw.Metadata.ResourceVersion,
		Items:           raw.Items,
	}, nil
}
