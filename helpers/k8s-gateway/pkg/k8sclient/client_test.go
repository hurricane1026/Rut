package k8sclient

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/model"
)

func serverCertPEM(t *testing.T, srv *httptest.Server) []byte {
	t.Helper()
	cert := srv.Certificate()
	if cert == nil {
		t.Fatal("httptest server has no TLS certificate")
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})
}

func newTestClient(t *testing.T, srv *httptest.Server, token string) *Client {
	t.Helper()
	client, err := NewClient(Config{
		APIServerURL: srv.URL,
		BearerToken:  token,
		CAData:       serverCertPEM(t, srv),
		HTTPTimeout:  5 * time.Second,
		WatchTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	t.Cleanup(client.Close)
	return client
}

func TestConfigInClusterAndStrictTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"metadata":{"resourceVersion":"1"},"items":[]}`))
	}))
	defer srv.Close()

	// Strict TLS: without the test server CA, handshake MUST fail.
	untrustedClient, err := NewClient(Config{
		APIServerURL: srv.URL,
		BearerToken:  "test-token",
	})
	if err != nil {
		t.Fatalf("NewClient without CAData failed: %v", err)
	}
	defer untrustedClient.Close()

	if _, err := untrustedClient.List(context.Background(), ResourceGateway, "default"); err == nil {
		t.Fatal("expected TLS verification failure against self-signed server without CA cert")
	}
	if untrustedClient.transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify must never be true")
	}
	if untrustedClient.transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected MinVersion TLS 1.2, got %#x", untrustedClient.transport.TLSClientConfig.MinVersion)
	}

	// Invalid PEM CA must be rejected.
	if _, err := NewClient(Config{
		APIServerURL: srv.URL,
		CAData:       []byte("not-a-pem-cert"),
	}); err == nil {
		t.Fatal("expected error for invalid CAData")
	}

	// In-cluster auto-discovery with temp files (including IPv6 host formatting).
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	caFile := filepath.Join(dir, "ca.crt")
	nsFile := filepath.Join(dir, "namespace")
	if err := os.WriteFile(tokenFile, []byte("sa-token-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caFile, serverCertPEM(t, srv), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nsFile, []byte("gateway-system\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := InClusterConfigWithOptions(InClusterOptions{
		TokenFile:     tokenFile,
		CAFile:        caFile,
		NamespaceFile: nsFile,
		Getenv: func(k string) string {
			switch k {
			case "KUBERNETES_SERVICE_HOST":
				return "fd00:10:96::1"
			case "KUBERNETES_SERVICE_PORT":
				return "443"
			default:
				return ""
			}
		},
	})
	if err != nil {
		t.Fatalf("InClusterConfigWithOptions failed: %v", err)
	}
	if cfg.APIServerURL != "https://[fd00:10:96::1]:443" {
		t.Fatalf("unexpected IPv6 APIServerURL: %q", cfg.APIServerURL)
	}
	if cfg.Namespace != "gateway-system" {
		t.Fatalf("unexpected namespace: %q", cfg.Namespace)
	}

	// Point APIServerURL at the real test TLS server while keeping CAFile + TokenFile.
	cfg.APIServerURL = srv.URL
	caFileClient, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient with CAFile failed: %v", err)
	}
	defer caFileClient.Close()

	res, err := caFileClient.List(context.Background(), ResourceGateway, "default")
	if err != nil {
		t.Fatalf("List with CAFile failed: %v", err)
	}
	if res.ResourceVersion != "1" {
		t.Fatalf("expected resourceVersion 1, got %q", res.ResourceVersion)
	}
}

func TestResourcePaths(t *testing.T) {
	cases := []struct {
		res  Resource
		ns   string
		want string
	}{
		{ResourceGatewayClass, "", "/apis/gateway.networking.k8s.io/v1/gatewayclasses"},
		{ResourceGatewayClass, "ignored", "/apis/gateway.networking.k8s.io/v1/gatewayclasses"},
		{ResourceGateway, "prod", "/apis/gateway.networking.k8s.io/v1/namespaces/prod/gateways"},
		{ResourceGateway, "", "/apis/gateway.networking.k8s.io/v1/gateways"},
		{ResourceHTTPRoute, "prod", "/apis/gateway.networking.k8s.io/v1/namespaces/prod/httproutes"},
		{ResourceIngress, "prod", "/apis/networking.k8s.io/v1/namespaces/prod/ingresses"},
		{ResourceService, "prod", "/api/v1/namespaces/prod/services"},
		{ResourceEndpointSlice, "prod", "/apis/discovery.k8s.io/v1/namespaces/prod/endpointslices"},
		{ResourceSecret, "prod", "/api/v1/namespaces/prod/secrets"},
	}
	for _, tc := range cases {
		got, err := tc.res.CollectionPath(tc.ns)
		if err != nil {
			t.Fatalf("CollectionPath(%v, %q) error: %v", tc.res.Plural, tc.ns, err)
		}
		if got != tc.want {
			t.Errorf("CollectionPath(%v, %q) = %q, want %q", tc.res.Plural, tc.ns, got, tc.want)
		}
	}

	if _, err := ResourceGateway.CollectionPath("../kube-system"); err == nil {
		t.Error("expected path traversal rejection for namespace")
	}
	if _, err := ResourceGateway.StatusPath("default", "../other"); err == nil {
		t.Error("expected path traversal rejection for name")
	}
	if _, err := ResourceGateway.StatusPath("", "gw"); err == nil {
		t.Error("expected error for empty namespace on namespaced status path")
	}
}

func TestListAndWatchStreaming(t *testing.T) {
	var watchCalls atomic.Int32
	var seenRV2 atomic.Value

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes" {
			http.Error(w, "unexpected path: "+r.URL.Path, http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("watch") != "true" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"metadata":{"resourceVersion":"10"},
				"items":[{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"init-route","namespace":"default","resourceVersion":"10"}}]
			}`))
			return
		}

		if r.URL.Query().Get("allowWatchBookmarks") != "true" {
			http.Error(w, "missing allowWatchBookmarks=true", http.StatusBadRequest)
			return
		}

		call := watchCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		flusher, _ := w.(http.Flusher)

		if call == 1 {
			if got := r.URL.Query().Get("resourceVersion"); got != "10" {
				http.Error(w, "unexpected rv: "+got, http.StatusBadRequest)
				return
			}
			lines := []string{
				`{"type":"ADDED","object":{"metadata":{"name":"r1","namespace":"default","resourceVersion":"11"}}}`,
				`{"type":"MODIFIED","object":{"metadata":{"name":"r1","namespace":"default","resourceVersion":"12"}}}`,
				`{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"13"}}}`,
				`{"type":"DELETED","object":{"metadata":{"name":"r1","namespace":"default","resourceVersion":"14"}}}`,
			}
			for _, line := range lines {
				_, _ = io.WriteString(w, line+"\n")
				if flusher != nil {
					flusher.Flush()
				}
			}
			// End first watch cleanly (EOF) so Reflector reconnects with RV 14.
			return
		}

		seenRV2.Store(r.URL.Query().Get("resourceVersion"))
		_, _ = io.WriteString(w, `{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"15"}}}`+"\n")
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
	}))
	defer srv.Close()

	client := newTestClient(t, srv, "stream-token")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var listedCount int
	var events []EventType

	ref := &Reflector{
		Client:         client,
		Resource:       ResourceHTTPRoute,
		Namespace:      "default",
		BackoffInitial: 10 * time.Millisecond,
		BackoffMax:     50 * time.Millisecond,
		Handler: ReflectorHandler{
			OnList: func(_ context.Context, items []json.RawMessage, rv string) error {
				mu.Lock()
				listedCount += len(items)
				mu.Unlock()
				if rv != "10" {
					return fmt.Errorf("expected list RV 10, got %q", rv)
				}
				return nil
			},
			OnEvent: func(_ context.Context, ev WatchEvent) error {
				mu.Lock()
				events = append(events, ev.Type)
				mu.Unlock()
				if ev.Type == EventBookmark && ev.ResourceVersion == "15" {
					cancel()
				}
				return nil
			},
		},
	}

	err := ref.Run(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if listedCount != 1 {
		t.Fatalf("expected 1 initial listed item, got %d", listedCount)
	}
	wantEvents := []EventType{EventAdded, EventModified, EventBookmark, EventDeleted, EventBookmark}
	if len(events) != len(wantEvents) {
		t.Fatalf("events = %v, want %v", events, wantEvents)
	}
	for i := range wantEvents {
		if events[i] != wantEvents[i] {
			t.Errorf("event[%d] = %q, want %q", i, events[i], wantEvents[i])
		}
	}
	if got, _ := seenRV2.Load().(string); got != "14" {
		t.Fatalf("expected second watch to resume at resourceVersion=14, got %q", got)
	}
}

func TestReflector410GoneHTTPAndWatchError(t *testing.T) {
	tests := []struct {
		name      string
		watchMode string // "http410" or "event410"
	}{
		{name: "HTTP_410_Gone", watchMode: "http410"},
		{name: "Watch_ERROR_410", watchMode: "event410"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var listCalls atomic.Int32
			var watchCalls atomic.Int32

			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("watch") != "true" {
					n := listCalls.Add(1)
					rv := "100"
					if n >= 2 {
						rv = "200"
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = fmt.Fprintf(w, `{"metadata":{"resourceVersion":"%s"},"items":[]}`, rv)
					return
				}

				call := watchCalls.Add(1)
				if call == 1 {
					if tc.watchMode == "http410" {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusGone)
						_, _ = w.Write([]byte(`{"kind":"Status","status":"Failure","reason":"Expired","message":"too old resource version","code":410}`))
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"type":"ERROR","object":{"kind":"Status","status":"Failure","reason":"Expired","message":"too old resource version","code":410}}`+"\n")
					return
				}

				if got := r.URL.Query().Get("resourceVersion"); got != "200" {
					http.Error(w, "expected relisted rv 200, got "+got, http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"type":"ADDED","object":{"metadata":{"name":"after-relist","namespace":"default","resourceVersion":"201"}}}`+"\n")
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				<-r.Context().Done()
			}))
			defer srv.Close()

			client := newTestClient(t, srv, "gone-token")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			var sawGone atomic.Bool
			var listRVs []string
			var mu sync.Mutex

			ref := &Reflector{
				Client:         client,
				Resource:       ResourceEndpointSlice,
				Namespace:      "default",
				BackoffInitial: 10 * time.Millisecond,
				BackoffMax:     50 * time.Millisecond,
				Handler: ReflectorHandler{
					OnList: func(_ context.Context, _ []json.RawMessage, rv string) error {
						mu.Lock()
						listRVs = append(listRVs, rv)
						mu.Unlock()
						return nil
					},
					OnEvent: func(_ context.Context, ev WatchEvent) error {
						if ev.ResourceVersion == "201" {
							cancel()
						}
						return nil
					},
					OnError: func(err error) {
						if IsGone(err) {
							sawGone.Store(true)
						}
					},
				},
			}

			err := ref.Run(ctx)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled after relist, got %v", err)
			}
			if !sawGone.Load() {
				t.Fatal("expected IsGone(err) to be true on 410")
			}
			mu.Lock()
			defer mu.Unlock()
			if len(listRVs) != 2 || listRVs[0] != "100" || listRVs[1] != "200" {
				t.Fatalf("expected relist RVs [100 200], got %v", listRVs)
			}
		})
	}
}

func TestTokenRotationOnDisk(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("token-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var authHeaders []string

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch {
			_, _ = w.Write([]byte(`{"metadata":{"name":"gw1"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"metadata":{"resourceVersion":"1"},"items":[]}`))
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		APIServerURL: srv.URL,
		TokenFile:    tokenFile,
		CAData:       serverCertPEM(t, srv),
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	if _, err := client.List(context.Background(), ResourceService, "default"); err != nil {
		t.Fatalf("first List failed: %v", err)
	}

	// Simulate Kubernetes projected ServiceAccount token rotation on disk.
	if err := os.WriteFile(tokenFile, []byte("token-v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := client.List(context.Background(), ResourceService, "default"); err != nil {
		t.Fatalf("second List failed: %v", err)
	}
	if _, err := client.PatchStatus(context.Background(), ResourceGateway, "default", "gw1", map[string]any{"status": map[string]any{}}); err != nil {
		t.Fatalf("PatchStatus failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	want := []string{"Bearer token-v1", "Bearer token-v2", "Bearer token-v2"}
	if len(authHeaders) != len(want) {
		t.Fatalf("authHeaders = %v, want %v", authHeaders, want)
	}
	for i := range want {
		if authHeaders[i] != want[i] {
			t.Errorf("request %d Authorization = %q, want %q", i, authHeaders[i], want[i])
		}
	}
}

func TestReflectorReconnectBackoffAndNoGoroutineLeak(t *testing.T) {
	// Capture baseline goroutines after settling.
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	var attempts atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		// First 2 requests return 503 to exercise exponential backoff.
		if n <= 2 {
			http.Error(w, `{"kind":"Status","status":"Failure","reason":"ServiceUnavailable","code":503}`, http.StatusServiceUnavailable)
			return
		}
		if r.URL.Query().Get("watch") != "true" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"metadata":{"resourceVersion":"42"},"items":[]}`))
			return
		}
		// Third request (first watch) returns 500, next watch succeeds and blocks until cancelled.
		if n == 4 {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"type":"ADDED","object":{"metadata":{"name":"recovered","namespace":"default","resourceVersion":"43"}}}`+"\n")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		<-r.Context().Done()
	}))

	client := newTestClient(t, srv, "backoff-token")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var errCount atomic.Int32
	recovered := make(chan struct{}, 1)

	ref := &Reflector{
		Client:         client,
		Resource:       ResourceGateway,
		Namespace:      "default",
		BackoffInitial: 15 * time.Millisecond,
		BackoffMax:     60 * time.Millisecond,
		Handler: ReflectorHandler{
			OnEvent: func(_ context.Context, ev WatchEvent) error {
				if ev.ResourceVersion == "43" {
					select {
					case recovered <- struct{}{}:
					default:
					}
					cancel()
				}
				return nil
			},
			OnError: func(_ error) {
				errCount.Add(1)
			},
		},
	}

	start := time.Now()
	err := ref.Run(ctx)
	elapsed := time.Since(start)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if errCount.Load() < 3 {
		t.Fatalf("expected at least 3 transient errors before recovery, got %d", errCount.Load())
	}
	// Backoff sequence: 15ms + 30ms (for 2 List 503s) + 15ms (for Watch 500) = >= 45ms.
	if elapsed < 40*time.Millisecond {
		t.Fatalf("expected backoff delay >= 40ms, got %v", elapsed)
	}

	client.Close()
	srv.Close()

	// Wait briefly for server/transport goroutines to settle and ensure no leak.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("possible goroutine leak: baseline=%d, current=%d", baseGoroutines, runtime.NumGoroutine())
}

func TestWatchOversizedLineAndMalformedJSON(t *testing.T) {
	t.Run("OversizedLine", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"type":"ADDED","object":{"metadata":{"name":"`+strings.Repeat("a", 512)+`"}}}`+"\n")
		}))
		defer srv.Close()

		client, err := NewClient(Config{
			APIServerURL: srv.URL,
			CAData:       serverCertPEM(t, srv),
			MaxLineBytes: 128,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()

		_, err = client.Watch(context.Background(), ResourceSecret, "default", "1", func(_ context.Context, _ WatchEvent) error {
			return nil
		})
		if !errors.Is(err, ErrLineTooLong) {
			t.Fatalf("expected ErrLineTooLong, got %v", err)
		}
	})

	t.Run("MalformedJSON", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "{not valid json\n")
		}))
		defer srv.Close()

		client := newTestClient(t, srv, "tok")
		_, err := client.Watch(context.Background(), ResourceSecret, "default", "1", func(_ context.Context, _ WatchEvent) error {
			return nil
		})
		if err == nil {
			t.Fatal("expected error for malformed watch JSON")
		}
	})
}

func TestPatchStatus(t *testing.T) {
	type capturedReq struct {
		method      string
		path        string
		contentType string
		auth        string
		body        []byte
	}
	var mu sync.Mutex
	var reqs []capturedReq

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqs = append(reqs, capturedReq{
			method:      r.Method,
			path:        r.URL.Path,
			contentType: r.Header.Get("Content-Type"),
			auth:        r.Header.Get("Authorization"),
			body:        body,
		})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	client := newTestClient(t, srv, "patch-secret-token")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	gwPatch := BuildGatewayStatusPatch(
		3,
		now,
		[]StatusCondition{
			{Type: ConditionTypeAccepted, Status: ConditionStatusTrue, Reason: "Accepted", Message: "gateway accepted"},
			{Type: ConditionTypeProgrammed, Status: ConditionStatusTrue, Reason: "Programmed", Message: "programmed in rut"},
		},
		[]GatewayListenerStatusPatch{
			{
				Name:           "http",
				SupportedKinds: []RouteGroupKind{{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute"}},
				AttachedRoutes: 2,
				Conditions: []StatusCondition{
					{Type: ConditionTypeAccepted, Status: ConditionStatusTrue, Reason: "Accepted"},
					{Type: ConditionTypeProgrammed, Status: ConditionStatusTrue, Reason: "Programmed"},
				},
			},
		},
	)
	if _, err := client.PatchStatus(context.Background(), ResourceGateway, "default", "prod-gw", gwPatch); err != nil {
		t.Fatalf("PatchStatus Gateway failed: %v", err)
	}

	routePatch := BuildHTTPRouteStatusPatch(
		7,
		now,
		[]HTTPRouteParentStatusPatch{
			{
				ParentRef:      model.ParentReference{Name: "prod-gw", Namespace: "default"},
				ControllerName: "rut.dev/gateway-controller",
				Conditions: []StatusCondition{
					{Type: ConditionTypeAccepted, Status: ConditionStatusTrue, Reason: "Accepted"},
					{Type: ConditionTypeResolvedRefs, Status: ConditionStatusTrue, Reason: "ResolvedRefs"},
				},
			},
		},
	)
	if _, err := client.PatchStatus(context.Background(), ResourceHTTPRoute, "default", "api-route", routePatch); err != nil {
		t.Fatalf("PatchStatus HTTPRoute failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(reqs) != 2 {
		t.Fatalf("expected 2 PATCH requests, got %d", len(reqs))
	}

	// Verify Gateway PATCH request.
	r0 := reqs[0]
	if r0.method != http.MethodPatch {
		t.Errorf("req0 method = %q, want PATCH", r0.method)
	}
	if r0.path != "/apis/gateway.networking.k8s.io/v1/namespaces/default/gateways/prod-gw/status" {
		t.Errorf("req0 path = %q", r0.path)
	}
	if r0.contentType != MergePatchContentType {
		t.Errorf("req0 content-type = %q, want %q", r0.contentType, MergePatchContentType)
	}
	if r0.auth != "Bearer patch-secret-token" {
		t.Errorf("req0 auth = %q", r0.auth)
	}
	var decodedGW GatewayStatusPatch
	if err := json.Unmarshal(r0.body, &decodedGW); err != nil {
		t.Fatalf("unmarshal GatewayStatusPatch: %v", err)
	}
	if len(decodedGW.Status.Conditions) != 2 || decodedGW.Status.Conditions[0].ObservedGeneration != 3 {
		t.Fatalf("unexpected gateway status conditions: %+v", decodedGW.Status.Conditions)
	}
	if decodedGW.Status.Conditions[0].LastTransitionTime != "2026-06-01T12:00:00Z" {
		t.Fatalf("unexpected timestamp: %q", decodedGW.Status.Conditions[0].LastTransitionTime)
	}
	if len(decodedGW.Status.Listeners) != 1 || decodedGW.Status.Listeners[0].AttachedRoutes != 2 {
		t.Fatalf("unexpected gateway listeners: %+v", decodedGW.Status.Listeners)
	}

	// Verify HTTPRoute PATCH request.
	r1 := reqs[1]
	if r1.path != "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/api-route/status" {
		t.Errorf("req1 path = %q", r1.path)
	}
	var decodedRoute HTTPRouteStatusPatch
	if err := json.Unmarshal(r1.body, &decodedRoute); err != nil {
		t.Fatalf("unmarshal HTTPRouteStatusPatch: %v", err)
	}
	if len(decodedRoute.Status.Parents) != 1 || len(decodedRoute.Status.Parents[0].Conditions) != 2 {
		t.Fatalf("unexpected httproute parent status: %+v", decodedRoute.Status.Parents)
	}
	if decodedRoute.Status.Parents[0].Conditions[1].Type != ConditionTypeResolvedRefs ||
		decodedRoute.Status.Parents[0].Conditions[1].ObservedGeneration != 7 {
		t.Fatalf("unexpected ResolvedRefs condition: %+v", decodedRoute.Status.Parents[0].Conditions[1])
	}
}

func TestDecodeAdapters(t *testing.T) {
	// 1. Gateway with extra live K8s API fields (uid, resourceVersion, generation, status).
	gwRaw := json.RawMessage(`{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind": "Gateway",
		"metadata": {
			"name": "edge-gw",
			"namespace": "prod",
			"uid": "1234-5678",
			"resourceVersion": "99",
			"generation": 4
		},
		"spec": {
			"gatewayClassName": "rut",
			"listeners": [
				{
					"name": "https",
					"hostname": "api.example.com",
					"port": 443,
					"protocol": "HTTPS",
					"tls": {
						"mode": "Terminate",
						"certificateRefs": [{"name": "api-tls"}]
					}
				}
			]
		},
		"status": {"conditions": []}
	}`)
	hdr, err := ExtractObjectHeader(gwRaw)
	if err != nil {
		t.Fatalf("ExtractObjectHeader: %v", err)
	}
	if hdr.Name != "edge-gw" || hdr.Namespace != "prod" || hdr.ResourceVersion != "99" || hdr.Generation != 4 {
		t.Fatalf("unexpected header: %+v", hdr)
	}
	gw, err := DecodeGateway(gwRaw)
	if err != nil {
		t.Fatalf("DecodeGateway: %v", err)
	}
	if gw.Metadata.Name != "edge-gw" || gw.Spec.GatewayClassName != "rut" || len(gw.Spec.Listeners) != 1 {
		t.Fatalf("unexpected decoded Gateway: %+v", gw)
	}

	// 2. HTTPRoute
	routeRaw := json.RawMessage(`{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind": "HTTPRoute",
		"metadata": {"name": "api", "namespace": "prod", "uid": "abc"},
		"spec": {
			"parentRefs": [{"name": "edge-gw"}],
			"hostnames": ["api.example.com"],
			"rules": [{
				"matches": [{"path": {"type": "PathPrefix", "value": "/v1"}}],
				"backendRefs": [{"name": "api-svc", "port": 8080, "weight": 100}]
			}]
		}
	}`)
	route, err := DecodeHTTPRoute(routeRaw)
	if err != nil {
		t.Fatalf("DecodeHTTPRoute: %v", err)
	}
	if route.Metadata.Name != "api" || len(route.Spec.Rules) != 1 || route.Spec.Rules[0].BackendRefs[0].Port != 8080 {
		t.Fatalf("unexpected decoded HTTPRoute: %+v", route)
	}

	// 3. Ingress v1
	ingRaw := json.RawMessage(`{
		"apiVersion": "networking.k8s.io/v1",
		"kind": "Ingress",
		"metadata": {"name": "web", "namespace": "prod", "resourceVersion": "5"},
		"spec": {
			"ingressClassName": "rut",
			"tls": [{"hosts": ["web.example.com"], "secretName": "web-tls"}],
			"rules": [{
				"host": "web.example.com",
				"http": {
					"paths": [{
						"path": "/",
						"pathType": "Prefix",
						"backend": {"service": {"name": "web-svc", "port": {"number": 80}}}
					}]
				}
			}]
		}
	}`)
	ing, err := DecodeIngress(ingRaw)
	if err != nil {
		t.Fatalf("DecodeIngress: %v", err)
	}
	if ing.Metadata.Name != "web" || len(ing.Spec.TLS) != 1 || ing.Spec.TLS[0].SecretName != "web-tls" {
		t.Fatalf("unexpected decoded Ingress: %+v", ing)
	}

	// 4. Dual-stack EndpointSlices (IPv4 + IPv6) with ready / serving / unready conditions.
	esV4Raw := json.RawMessage(`{
		"apiVersion": "discovery.k8s.io/v1",
		"kind": "EndpointSlice",
		"metadata": {
			"name": "api-svc-v4",
			"namespace": "prod",
			"labels": {"kubernetes.io/service-name": "api-svc"}
		},
		"addressType": "IPv4",
		"endpoints": [
			{"addresses": ["10.0.0.1"], "conditions": {"ready": true, "serving": true, "terminating": false}, "zone": "us-east-1a"},
			{"addresses": ["10.0.0.2"], "conditions": {"ready": false, "serving": true, "terminating": true}, "zone": "us-east-1b"},
			{"addresses": ["10.0.0.3"], "conditions": {"ready": false, "serving": false}, "zone": "us-east-1c"}
		],
		"ports": [{"name": "http", "protocol": "TCP", "port": 8080}]
	}`)
	esV4, err := DecodeEndpointSlice(esV4Raw)
	if err != nil {
		t.Fatalf("DecodeEndpointSlice IPv4: %v", err)
	}
	targetsV4 := ExtractReadyServingEndpoints(esV4)
	if len(targetsV4) != 2 {
		t.Fatalf("expected 2 ready/serving IPv4 targets, got %d: %+v", len(targetsV4), targetsV4)
	}
	if targetsV4[0].Addr.String() != "10.0.0.1" || !targetsV4[0].Ready || targetsV4[0].Terminating {
		t.Fatalf("unexpected target[0]: %+v", targetsV4[0])
	}
	if targetsV4[1].Addr.String() != "10.0.0.2" || targetsV4[1].Ready || !targetsV4[1].Serving || !targetsV4[1].Terminating {
		t.Fatalf("unexpected target[1]: %+v", targetsV4[1])
	}

	esV6Raw := json.RawMessage(`{
		"apiVersion": "discovery.k8s.io/v1",
		"kind": "EndpointSlice",
		"metadata": {"name": "api-svc-v6", "namespace": "prod"},
		"addressType": "IPv6",
		"endpoints": [
			{"addresses": ["fd00:10:244::15"], "conditions": {"ready": true}, "zone": "us-east-1a"},
			{"addresses": ["10.0.0.99"], "conditions": {"ready": true}}
		],
		"ports": [{"name": "http", "protocol": "TCP", "port": 8080}]
	}`)
	esV6, err := DecodeEndpointSlice(esV6Raw)
	if err != nil {
		t.Fatalf("DecodeEndpointSlice IPv6: %v", err)
	}
	targetsV6 := ExtractReadyServingEndpoints(esV6)
	if len(targetsV6) != 1 || !targetsV6[0].Addr.Is6() || targetsV6[0].Addr.String() != "fd00:10:244::15" {
		t.Fatalf("expected single IPv6 target fd00:10:244::15, got %+v", targetsV6)
	}

	// 5. TLS Secret base64 decoding.
	certText := "-----BEGIN CERTIFICATE-----\nFAKECERT\n-----END CERTIFICATE-----\n"
	keyText := "-----BEGIN PRIVATE KEY-----\nFAKEKEY\n-----END PRIVATE KEY-----\n"
	secRaw := json.RawMessage(fmt.Sprintf(`{
		"apiVersion": "v1",
		"kind": "Secret",
		"metadata": {"name": "api-tls", "namespace": "prod", "resourceVersion": "77"},
		"type": "kubernetes.io/tls",
		"data": {
			"tls.crt": %q,
			"tls.key": %q
		}
	}`, base64.StdEncoding.EncodeToString([]byte(certText)), base64.StdEncoding.EncodeToString([]byte(keyText))))

	sec, err := DecodeTLSSecret(secRaw)
	if err != nil {
		t.Fatalf("DecodeTLSSecret: %v", err)
	}
	if string(sec.CertPEM) != certText || string(sec.KeyPEM) != keyText || sec.ResourceVersion != "77" {
		t.Fatalf("unexpected decoded TLSSecret: %+v", sec)
	}

	// Invalid base64 in Secret must fail cleanly.
	badSecRaw := json.RawMessage(`{
		"metadata": {"name": "bad-tls", "namespace": "prod"},
		"data": {"tls.crt": "!!!not-base64!!!", "tls.key": "YWJj"}
	}`)
	if _, err := DecodeTLSSecret(badSecRaw); err == nil {
		t.Fatal("expected error for invalid base64 in TLS Secret")
	}
}

func TestReflectorOnEventOnlyRelistSynthesizesDeleted(t *testing.T) {
	var listCalls atomic.Int32
	var watchCalls atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") != "true" {
			n := listCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = w.Write([]byte(`{
					"metadata":{"resourceVersion":"10"},
					"items":[
						{"apiVersion":"v1","kind":"Service","metadata":{"name":"svc-keep","namespace":"default","resourceVersion":"10"},"spec":{"ports":[{"port":80}]}},
						{"apiVersion":"v1","kind":"Service","metadata":{"name":"svc-remove","namespace":"default","resourceVersion":"10"},"spec":{"ports":[{"port":8080}]}}
					]
				}`))
				return
			}
			// Relist after 410: svc-remove was deleted while disconnected.
			_, _ = w.Write([]byte(`{
				"metadata":{"resourceVersion":"20"},
				"items":[
					{"apiVersion":"v1","kind":"Service","metadata":{"name":"svc-keep","namespace":"default","resourceVersion":"20"},"spec":{"ports":[{"port":80}]}}
				]
			}`))
			return
		}

		call := watchCalls.Add(1)
		if call == 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"kind":"Status","status":"Failure","reason":"Expired","code":410}`))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"21"}}}`+"\n")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		<-r.Context().Done()
	}))
	defer srv.Close()

	client := newTestClient(t, srv, "relist-delete-token")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	type recordedEvent struct {
		typ  EventType
		name string
	}
	var mu sync.Mutex
	var events []recordedEvent

	ref := &Reflector{
		Client:         client,
		Resource:       ResourceService,
		Namespace:      "default",
		BackoffInitial: 10 * time.Millisecond,
		BackoffMax:     50 * time.Millisecond,
		Handler: ReflectorHandler{
			// OnList intentionally nil: OnEvent-only mode.
			OnEvent: func(_ context.Context, ev WatchEvent) error {
				hdr, err := ExtractObjectHeader(ev.Object)
				if err != nil {
					return err
				}
				mu.Lock()
				events = append(events, recordedEvent{typ: ev.Type, name: hdr.Name})
				mu.Unlock()
				if ev.Type == EventBookmark && ev.ResourceVersion == "21" {
					cancel()
				}
				return nil
			},
		},
	}

	err := ref.Run(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	want := []recordedEvent{
		{typ: EventAdded, name: "svc-keep"},
		{typ: EventAdded, name: "svc-remove"},
		{typ: EventDeleted, name: "svc-remove"},
		{typ: EventAdded, name: "svc-keep"},
		{typ: EventBookmark, name: ""},
	}
	if len(events) != len(want) {
		t.Fatalf("events = %+v, want %+v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Errorf("event[%d] = %+v, want %+v", i, events[i], want[i])
		}
	}
}

func TestReflectorBacksOffImmediateEmptyWatchClose(t *testing.T) {
	var watchCalls atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") != "true" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"metadata":{"resourceVersion":"1"},"items":[]}`))
			return
		}
		watchCalls.Add(1)
		// Immediately close with HTTP 200 and empty body (0 events).
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := newTestClient(t, srv, "empty-watch-token")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()

	ref := &Reflector{
		Client:         client,
		Resource:       ResourceGateway,
		Namespace:      "default",
		BackoffInitial: 25 * time.Millisecond,
		BackoffMax:     100 * time.Millisecond,
		Handler: ReflectorHandler{
			OnEvent: func(_ context.Context, _ WatchEvent) error {
				return nil
			},
		},
	}

	err := ref.Run(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}

	calls := watchCalls.Load()
	if calls < 1 || calls > 5 {
		t.Fatalf("expected backoff to limit empty-watch reconnects to 1..5 over 120ms, got %d", calls)
	}
}
