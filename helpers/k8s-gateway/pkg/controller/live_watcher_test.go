package controller

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/k8sclient"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/uds"
)

type recordedStatusPatch struct {
	Path string
	Body json.RawMessage
}

type mockK8sAPIServer struct {
	t      *testing.T
	server *httptest.Server

	mu            sync.Mutex
	lists         map[string][]json.RawMessage
	watchChans    map[string][]chan string
	patches       []recordedStatusPatch
	failPatchOnce map[string]bool
	listGates     map[string]chan struct{}
	closed        bool
}

func newMockK8sAPIServer(t *testing.T) *mockK8sAPIServer {
	t.Helper()
	m := &mockK8sAPIServer{
		t:             t,
		lists:         make(map[string][]json.RawMessage),
		watchChans:    make(map[string][]chan string),
		failPatchOnce: make(map[string]bool),
		listGates:     make(map[string]chan struct{}),
	}
	m.server = httptest.NewTLSServer(http.HandlerFunc(m.handleHTTP))
	t.Cleanup(func() {
		m.closeAllWatches()
		m.server.Close()
	})
	return m
}

func (m *mockK8sAPIServer) closeAllWatches() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.closed = true
	for _, chs := range m.watchChans {
		for _, ch := range chs {
			close(ch)
		}
	}
	m.watchChans = make(map[string][]chan string)
}

func (m *mockK8sAPIServer) caPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: m.server.Certificate().Raw,
	})
}

func (m *mockK8sAPIServer) newClient(t *testing.T) *k8sclient.Client {
	t.Helper()
	client, err := k8sclient.NewClient(k8sclient.Config{
		APIServerURL: m.server.URL,
		BearerToken:  "test-sa-token",
		CAData:       m.caPEM(),
		HTTPTimeout:  5 * time.Second,
		WatchTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(client.Close)
	return client
}

func (m *mockK8sAPIServer) setList(path string, items ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	raw := make([]json.RawMessage, 0, len(items))
	for _, item := range items {
		raw = append(raw, json.RawMessage(item))
	}
	m.lists[path] = raw
}

func (m *mockK8sAPIServer) setListGate(path string) chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := make(chan struct{})
	m.listGates[path] = ch
	return ch
}

func (m *mockK8sAPIServer) setFailPatchOnce(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failPatchOnce[path] = true
}

func (m *mockK8sAPIServer) sendWatchEvent(path, evType, objJSON string) {
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(objJSON)); err != nil {
		m.t.Fatalf("compact watch event JSON: %v", err)
	}
	frame := fmt.Sprintf(`{"type":%q,"object":%s}`, evType, compact.String())
	m.mu.Lock()
	chs := append([]chan string(nil), m.watchChans[path]...)
	m.mu.Unlock()
	for _, ch := range chs {
		select {
		case ch <- frame:
		default:
		}
	}
}

func (m *mockK8sAPIServer) waitForWatcher(path string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		n := len(m.watchChans[path])
		m.mu.Unlock()
		if n > 0 {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func (m *mockK8sAPIServer) recordedPatches() []recordedStatusPatch {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]recordedStatusPatch, len(m.patches))
	copy(out, m.patches)
	return out
}

func (m *mockK8sAPIServer) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer test-sa-token" {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"kind":"Status","status":"Failure","reason":"Unauthorized","code":401}`))
		return
	}

	if r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/status") {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		if m.failPatchOnce[r.URL.Path] {
			delete(m.failPatchOnce, r.URL.Path)
			m.mu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"kind":"Status","status":"Failure","reason":"InternalError","message":"injected status patch error","code":500}`))
			return
		}
		m.patches = append(m.patches, recordedStatusPatch{
			Path: r.URL.Path,
			Body: json.RawMessage(body),
		})
		m.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		return
	}

	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	// Watch stream request.
	if r.URL.Query().Get("watch") == "true" {
		ch := make(chan string, 16)
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			w.WriteHeader(http.StatusOK)
			return
		}
		m.watchChans[r.URL.Path] = append(m.watchChans[r.URL.Path], ch)
		m.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		if flusher != nil {
			flusher.Flush()
		}

		for {
			select {
			case <-r.Context().Done():
				return
			case frame, ok := <-ch:
				if !ok {
					return
				}
				_, _ = io.WriteString(w, frame+"\n")
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
	}

	// List request.
	m.mu.Lock()
	gate := m.listGates[r.URL.Path]
	m.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-r.Context().Done():
			return
		}
	}

	m.mu.Lock()
	items := m.lists[r.URL.Path]
	m.mu.Unlock()
	if items == nil {
		items = []json.RawMessage{}
	}
	resp := struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Items []json.RawMessage `json:"items"`
	}{
		Items: items,
	}
	resp.Metadata.ResourceVersion = "10"

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s after %v", desc, timeout)
}

func makeTLSSecretJSON(ns, name, rv, certPEM, keyPEM string) string {
	return fmt.Sprintf(`{
  "apiVersion": "v1",
  "kind": "Secret",
  "metadata": { "name": %q, "namespace": %q, "resourceVersion": %q },
  "type": "kubernetes.io/tls",
  "data": {
    "tls.crt": %q,
    "tls.key": %q
  }
}`, name, ns, rv,
		base64.StdEncoding.EncodeToString([]byte(certPEM)),
		base64.StdEncoding.EncodeToString([]byte(keyPEM)))
}

func makeEndpointSliceJSON(ns, name, svcName, rv, addrType string, port uint16, ips ...string) string {
	eps := make([]string, 0, len(ips))
	for _, ip := range ips {
		eps = append(eps, fmt.Sprintf(`{"addresses":[%q],"conditions":{"ready":true}}`, ip))
	}
	return fmt.Sprintf(`{
  "apiVersion": "discovery.k8s.io/v1",
  "kind": "EndpointSlice",
  "metadata": {
    "name": %q,
    "namespace": %q,
    "resourceVersion": %q,
    "labels": { "kubernetes.io/service-name": %q }
  },
  "addressType": %q,
  "ports": [{ "port": %d, "protocol": "TCP" }],
  "endpoints": [%s]
}`, name, ns, rv, svcName, addrType, port, strings.Join(eps, ","))
}

func TestLiveControllerEndToEndWatchUDSStatusAndTLS(t *testing.T) {
	baselineGoroutines := runtime.NumGoroutine()

	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)

	// Populate initial cluster resources (including an unmanaged GatewayClass/Gateway,
	// an Opaque non-TLS secret, and a referenced TLS secret on an Ingress).
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"other","resourceVersion":"2"},"spec":{"controllerName":"other.dev/controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"edge","namespace":"default","generation":3,"resourceVersion":"3"},"spec":{"gatewayClassName":"rut","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"foreign","namespace":"default","generation":1,"resourceVersion":"4"},"spec":{"gatewayClassName":"other","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"api","namespace":"default","generation":5,"resourceVersion":"5"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/api"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"foreign-route","namespace":"default","generation":1,"resourceVersion":"6"},"spec":{"parentRefs":[{"name":"foreign"}],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/other"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
	)
	k8sSrv.setList("/apis/networking.k8s.io/v1/ingresses",
		`{"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":{"name":"web-tls","namespace":"default","resourceVersion":"7"},"spec":{"ingressClassName":"rut","tls":[{"hosts":["example.com"],"secretName":"edge-tls"}]}}`,
		`{"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":{"name":"nginx-ignored","namespace":"default","resourceVersion":"8"},"spec":{"ingressClassName":"nginx","tls":[{"hosts":["nginx.example.com"],"secretName":"foreign-tls"}],"rules":[{"host":"nginx.example.com","http":{"paths":[{"path":"/nginx-only","pathType":"Prefix","backend":{"service":{"name":"api-svc","port":{"number":80}}}}]}}]}}`,
	)
	k8sSrv.setList("/api/v1/services",
		`{"apiVersion":"v1","kind":"Service","metadata":{"name":"api-svc","namespace":"default","resourceVersion":"8"},"spec":{"ports":[{"port":80,"targetPort":8080,"protocol":"TCP"}]}}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "9", "IPv4", 8080, "10.0.0.1"),
	)
	k8sSrv.setList("/api/v1/secrets",
		`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"opaque-ignored","namespace":"default","resourceVersion":"9"},"type":"Opaque","data":{"foo":"YmFy"}}`,
		makeTLSSecretJSON("default", "edge-tls", "10", "CERT-V1", "KEY-V1"),
		makeTLSSecretJSON("default", "foreign-tls", "11", "FOREIGN-CERT", "FOREIGN-KEY"),
	)

	// Gate endpointslices initial list to verify the controller waits for full
	// initial sync before reconciling or pushing over UDS.
	esGate := k8sSrv.setListGate("/apis/discovery.k8s.io/v1/endpointslices")

	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")

	rec := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    udsSrv.sockPath,
		UdsTimeout:       2 * time.Second,
	})

	var (
		tlsMu      sync.Mutex
		tlsHistory []string
	)
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:                  k8sSrv.newClient(t),
		Reconciler:              rec,
		GatewayClassName:        "rut",
		PatchStatus:             true,
		Debounce:                25 * time.Millisecond,
		RetryInitial:            50 * time.Millisecond,
		ReflectorBackoffInitial: 20 * time.Millisecond,
		ReflectorBackoffMax:     100 * time.Millisecond,
		Now:                     func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
		OnTLSUpdate: func(_ context.Context, secrets map[string]k8sclient.TLSSecret) error {
			tlsMu.Lock()
			defer tlsMu.Unlock()
			if s, ok := secrets["default/edge-tls"]; ok {
				tlsHistory = append(tlsHistory, string(s.CertPEM)+"/"+string(s.KeyPEM))
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- liveCtrl.Run(ctx)
	}()

	// Wait until other reflectors are watching, and confirm NO reconciliation
	// has happened yet while endpointslices initial list is still gated.
	if !k8sSrv.waitForWatcher("/apis/gateway.networking.k8s.io/v1/gateways", 3*time.Second) {
		t.Fatal("gateways watcher did not start")
	}
	time.Sleep(60 * time.Millisecond)
	if liveCtrl.Status().Synced {
		t.Fatal("controller reported Synced before endpointslices initial list completed")
	}
	if activeGen, _, _ := udsSrv.snapshotStats(); activeGen != 0 {
		t.Fatalf("expected 0 UDS pushes before initial sync, got gen=%d", activeGen)
	}

	// Release endpointslices initial list gate -> triggers initial sync & reconcile.
	close(esGate)

	// 1. Verify initial sync -> compile/reconcile -> RUTE gen=1 pushed over UDS -> status patched.
	waitUntil(t, 5*time.Second, "initial UDS push gen 1 and status patches", func() bool {
		activeGen, _, _ := udsSrv.snapshotStats()
		return activeGen == 1 && len(k8sSrv.recordedPatches()) == 2
	})

	activeGen, pushedGens, epSnap := udsSrv.snapshotStats()
	if activeGen != 1 || len(pushedGens) != 1 || epSnap == nil || len(epSnap.Endpoints) != 1 {
		t.Fatalf("unexpected initial UDS state: activeGen=%d pushedGens=%v epSnap=%+v", activeGen, pushedGens, epSnap)
	}
	if gotIP := netip.AddrFrom4([4]byte(epSnap.Endpoints[0].Addr[:4])).String(); gotIP != "10.0.0.1" {
		t.Fatalf("initial endpoint IP = %s, want 10.0.0.1", gotIP)
	}
	if epSnap.Endpoints[0].Port != 8080 {
		t.Fatalf("initial endpoint port = %d, want 8080", epSnap.Endpoints[0].Port)
	}

	// Verify Gateway & HTTPRoute status patches (Accepted=True, Programmed=True, ResolvedRefs=True)
	// and confirm unmanaged Gateway/HTTPRoute were NOT patched.
	patches := k8sSrv.recordedPatches()
	if len(patches) != 2 {
		t.Fatalf("expected 2 status patches (Gateway + HTTPRoute), got %d", len(patches))
	}
	var sawGW, sawHR bool
	for _, p := range patches {
		switch p.Path {
		case "/apis/gateway.networking.k8s.io/v1/namespaces/default/gateways/edge/status":
			sawGW = true
			var body k8sclient.GatewayStatusPatch
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("decode Gateway status patch: %v", err)
			}
			assertCondition(t, body.Status.Conditions, "Accepted", "True", 3)
			assertCondition(t, body.Status.Conditions, "Programmed", "True", 3)
			assertCondition(t, body.Status.Conditions, "ResolvedRefs", "True", 3)
			if len(body.Status.Listeners) != 1 || body.Status.Listeners[0].AttachedRoutes != 1 {
				t.Fatalf("unexpected listener status: %+v", body.Status.Listeners)
			}
		case "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/api/status":
			sawHR = true
			var body k8sclient.HTTPRouteStatusPatch
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("decode HTTPRoute status patch: %v", err)
			}
			if len(body.Status.Parents) != 1 {
				t.Fatalf("expected 1 parent status, got %d", len(body.Status.Parents))
			}
			if body.Status.Parents[0].ControllerName != "rut.dev/gateway-controller" {
				t.Fatalf("controllerName = %q, want rut.dev/gateway-controller", body.Status.Parents[0].ControllerName)
			}
			assertCondition(t, body.Status.Parents[0].Conditions, "Accepted", "True", 5)
			assertCondition(t, body.Status.Parents[0].Conditions, "Programmed", "True", 5)
			assertCondition(t, body.Status.Parents[0].Conditions, "ResolvedRefs", "True", 5)
		default:
			t.Fatalf("unexpected status patch path: %s", p.Path)
		}
	}
	if !sawGW || !sawHR {
		t.Fatalf("missing expected status patches: sawGW=%v sawHR=%v", sawGW, sawHR)
	}

	// Verify initial .rut output exists on disk and excludes foreign nginx Ingress.
	rutBytesBefore, err := os.ReadFile(outRut)
	if err != nil || !strings.Contains(string(rutBytesBefore), "10.0.0.1:8080") {
		t.Fatalf("unexpected initial .rut file (err=%v): %s", err, string(rutBytesBefore))
	}
	if strings.Contains(string(rutBytesBefore), "/nginx-only") {
		t.Fatalf("foreign nginx Ingress route should not be present in .rut: %s", string(rutBytesBefore))
	}
	if _, leaked := liveCtrl.ResolvedTLSSecrets()["default/foreign-tls"]; leaked {
		t.Fatal("foreign nginx Ingress TLS secret should not be resolved by rut controller")
	}

	// 2. Live EndpointSlice MODIFIED watch event -> pushes updated RUTE gen=2 over UDS
	// with new Pod IP (and dual-stack IPv6 via ADDED slice) without re-pushing unchanged route topology
	// or sending redundant status patches.
	if !k8sSrv.waitForWatcher("/apis/discovery.k8s.io/v1/endpointslices", 3*time.Second) {
		t.Fatal("endpointslices watcher did not start")
	}
	k8sSrv.sendWatchEvent(
		"/apis/discovery.k8s.io/v1/endpointslices",
		"MODIFIED",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "11", "IPv4", 8080, "10.0.0.2"),
	)
	k8sSrv.sendWatchEvent(
		"/apis/discovery.k8s.io/v1/endpointslices",
		"ADDED",
		makeEndpointSliceJSON("default", "api-svc-v6", "api-svc", "12", "IPv6", 8080, "2001:db8::2"),
	)

	waitUntil(t, 5*time.Second, "UDS push gen 2 with updated dual-stack endpoints", func() bool {
		gen, _, snap := udsSrv.snapshotStats()
		return gen >= 2 && snap != nil && len(snap.Endpoints) == 2
	})

	_, _, epSnap2 := udsSrv.snapshotStats()
	var sawV4, sawV6 bool
	for _, ep := range epSnap2.Endpoints {
		switch ep.Family {
		case 4:
			if netip.AddrFrom4([4]byte(ep.Addr[:4])).String() == "10.0.0.2" {
				sawV4 = true
			}
		case 6:
			if netip.AddrFrom16(ep.Addr).String() == "2001:db8::2" {
				sawV6 = true
			}
		}
	}
	if !sawV4 || !sawV6 {
		t.Fatalf("expected dual-stack endpoints 10.0.0.2 + 2001:db8::2, got %+v", epSnap2.Endpoints)
	}
	// Confirm NO redundant status patches were emitted (still 2 total).
	if got := len(k8sSrv.recordedPatches()); got != 2 {
		t.Fatalf("expected 2 total status patches (no redundant patches), got %d", got)
	}
	// Confirm zero reconcile errors (topology hash remained invariant).
	if st := rec.Status(); st.ReconcileErrorsTotal != 0 {
		t.Fatalf("expected 0 reconcile errors after EndpointSlice update, got %d (%s)", st.ReconcileErrorsTotal, st.LastError)
	}

	// 3. Live Secret rotation watch event -> updates TLS material cleanly.
	if !k8sSrv.waitForWatcher("/api/v1/secrets", 3*time.Second) {
		t.Fatal("secrets watcher did not start")
	}
	k8sSrv.sendWatchEvent(
		"/api/v1/secrets",
		"MODIFIED",
		makeTLSSecretJSON("default", "edge-tls", "20", "CERT-V2", "KEY-V2"),
	)

	waitUntil(t, 5*time.Second, "TLS secret rotation v2", func() bool {
		sec, ok := liveCtrl.ResolvedTLSSecrets()["default/edge-tls"]
		return ok && string(sec.CertPEM) == "CERT-V2" && string(sec.KeyPEM) == "KEY-V2"
	})

	tlsMu.Lock()
	gotTLSHistory := append([]string(nil), tlsHistory...)
	tlsMu.Unlock()
	if len(gotTLSHistory) < 2 || gotTLSHistory[0] != "CERT-V1/KEY-V1" || gotTLSHistory[len(gotTLSHistory)-1] != "CERT-V2/KEY-V2" {
		t.Fatalf("unexpected TLS update history: %v", gotTLSHistory)
	}

	// 4. Context cancellation shuts down all reflectors cleanly with zero goroutine leaks.
	cancel()
	select {
	case err := <-runErrCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run returned %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("LiveController.Run did not shut down within 5s after context cancellation")
	}

	// Close mock server & client connections so HTTP transport goroutines exit cleanly.
	k8sSrv.closeAllWatches()
	k8sSrv.server.Close()
	liveCtrl.client.Close()

	// Verify goroutine count returns to near baseline (no leaked reflector/watch goroutines).
	waitUntil(t, 3*time.Second, "goroutines return to baseline", func() bool {
		runtime.GC()
		// Allow +2 slack for runtime/test-server background goroutines (mock UDS listener).
		return runtime.NumGoroutine() <= baselineGoroutines+2
	})
}

func TestLiveControllerStatusPatchErrorIsNonFatal(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"edge","namespace":"default","generation":1,"resourceVersion":"2"},"spec":{"gatewayClassName":"rut","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"api","namespace":"default","generation":1,"resourceVersion":"3"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/api"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "4", "IPv4", 80, "10.0.1.1"),
	)

	// Inject a transient 500 error on the first Gateway status patch.
	k8sSrv.setFailPatchOnce("/apis/gateway.networking.k8s.io/v1/namespaces/default/gateways/edge/status")

	rec := NewReconciler(Config{
		UdsSocketPath: udsSrv.sockPath,
		UdsTimeout:    2 * time.Second,
	})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:                  k8sSrv.newClient(t),
		Reconciler:              rec,
		GatewayClassName:        "rut",
		PatchStatus:             true,
		Debounce:                10 * time.Millisecond,
		RetryInitial:            30 * time.Millisecond,
		RetryMax:                100 * time.Millisecond,
		ReflectorBackoffInitial: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- liveCtrl.Run(ctx)
	}()

	// Initial reconcile succeeds over UDS (gen 1), Gateway status patch fails once
	// with 500, and the controller's bounded retry timer automatically retries and
	// succeeds WITHOUT any additional watch events or duplicate UDS pushes.
	waitUntil(t, 5*time.Second, "automatic retry of failed Gateway status patch without watch event", func() bool {
		gen, _, _ := udsSrv.snapshotStats()
		st := liveCtrl.Status()
		return gen == 1 && st.StatusPatchErrorsTotal == 1 && len(k8sSrv.recordedPatches()) == 2
	})

	if _, pushedGens, _ := udsSrv.snapshotStats(); len(pushedGens) != 1 {
		t.Fatalf("expected 1 UDS push (no duplicate push during status retry), got %v", pushedGens)
	}

	cancel()
	select {
	case err := <-runErrCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run returned %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not exit on cancel")
	}
}

func TestLiveControllerPreservesForeignHTTPRouteParentsAndOptimisticRV(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"edge","namespace":"default","generation":1,"resourceVersion":"2"},"spec":{"gatewayClassName":"rut","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{
  "apiVersion": "gateway.networking.k8s.io/v1",
  "kind": "HTTPRoute",
  "metadata": { "name": "shared-route", "namespace": "default", "generation": 4, "resourceVersion": "42" },
  "spec": {
    "parentRefs": [
      { "name": "edge" },
      { "name": "foreign-gw" }
    ],
    "rules": [{
      "matches": [{ "path": { "type": "PathPrefix", "value": "/shared" } }],
      "backendRefs": [{ "name": "api-svc", "port": 80 }]
    }]
  },
  "status": {
    "parents": [
      {
        "parentRef": { "name": "foreign-gw" },
        "controllerName": "other.dev/controller",
        "conditions": [
          { "type": "Accepted", "status": "True", "reason": "Accepted", "message": "owned by other controller", "lastTransitionTime": "2026-01-01T00:00:00Z" }
        ]
      }
    ]
  }
}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "5", "IPv4", 80, "10.0.2.1"),
	)

	rec := NewReconciler(Config{UdsSocketPath: udsSrv.sockPath, UdsTimeout: 2 * time.Second})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:           k8sSrv.newClient(t),
		Reconciler:       rec,
		GatewayClassName: "rut",
		PatchStatus:      true,
		Debounce:         10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- liveCtrl.Run(ctx) }()

	waitUntil(t, 5*time.Second, "Gateway and HTTPRoute status patches", func() bool {
		return len(k8sSrv.recordedPatches()) == 2
	})

	var foundHR bool
	for _, p := range k8sSrv.recordedPatches() {
		if p.Path != "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/shared-route/status" {
			continue
		}
		foundHR = true
		var decoded struct {
			Metadata struct {
				ResourceVersion string `json:"resourceVersion"`
			} `json:"metadata"`
			Status struct {
				Parents []k8sclient.HTTPRouteParentStatusPatch `json:"parents"`
			} `json:"status"`
		}
		if err := json.Unmarshal(p.Body, &decoded); err != nil {
			t.Fatalf("decode HTTPRoute status patch: %v", err)
		}
		if decoded.Metadata.ResourceVersion != "42" {
			t.Fatalf("expected metadata.resourceVersion=42, got %q", decoded.Metadata.ResourceVersion)
		}
		if len(decoded.Status.Parents) != 2 {
			t.Fatalf("expected 2 parents (foreign preserved + rut), got %d: %+v", len(decoded.Status.Parents), decoded.Status.Parents)
		}
		var sawForeign, sawRut bool
		for _, par := range decoded.Status.Parents {
			switch par.ControllerName {
			case "other.dev/controller":
				sawForeign = true
				if par.ParentRef.Name != "foreign-gw" {
					t.Fatalf("foreign parentRef corrupted: %+v", par.ParentRef)
				}
			case "rut.dev/gateway-controller":
				sawRut = true
				if par.ParentRef.Name != "edge" {
					t.Fatalf("rut parentRef unexpected: %+v", par.ParentRef)
				}
				assertCondition(t, par.Conditions, "Accepted", "True", 4)
				assertCondition(t, par.Conditions, "Programmed", "True", 4)
			}
		}
		if !sawForeign || !sawRut {
			t.Fatalf("missing expected parent statuses: sawForeign=%v sawRut=%v", sawForeign, sawRut)
		}
	}
	if !foundHR {
		t.Fatal("HTTPRoute status patch not recorded")
	}

	cancel()
	<-runErrCh
}

func TestLiveControllerPerParentRefAcceptance(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"edge","namespace":"default","generation":1,"resourceVersion":"2"},"spec":{"gatewayClassName":"rut","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{
  "apiVersion": "gateway.networking.k8s.io/v1",
  "kind": "HTTPRoute",
  "metadata": { "name": "multi-parent", "namespace": "default", "generation": 2, "resourceVersion": "3" },
  "spec": {
    "parentRefs": [
      { "name": "edge", "sectionName": "http" },
      { "name": "edge", "sectionName": "nonexistent" }
    ],
    "rules": [{
      "matches": [{ "path": { "type": "PathPrefix", "value": "/multi" } }],
      "backendRefs": [{ "name": "api-svc", "port": 80 }]
    }]
  }
}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "4", "IPv4", 80, "10.0.3.1"),
	)

	rec := NewReconciler(Config{UdsSocketPath: udsSrv.sockPath, UdsTimeout: 2 * time.Second})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:           k8sSrv.newClient(t),
		Reconciler:       rec,
		GatewayClassName: "rut",
		PatchStatus:      true,
		Debounce:         10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- liveCtrl.Run(ctx) }()

	waitUntil(t, 5*time.Second, "multi-parent HTTPRoute status patch", func() bool {
		return len(k8sSrv.recordedPatches()) == 2
	})

	var foundHR bool
	for _, p := range k8sSrv.recordedPatches() {
		if p.Path != "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/multi-parent/status" {
			continue
		}
		foundHR = true
		var body k8sclient.HTTPRouteStatusPatch
		if err := json.Unmarshal(p.Body, &body); err != nil {
			t.Fatalf("decode HTTPRoute status patch: %v", err)
		}
		if len(body.Status.Parents) != 2 {
			t.Fatalf("expected 2 parent statuses, got %d", len(body.Status.Parents))
		}
		for _, par := range body.Status.Parents {
			switch par.ParentRef.SectionName {
			case "http":
				assertCondition(t, par.Conditions, "Accepted", "True", 2)
				assertCondition(t, par.Conditions, "Programmed", "True", 2)
			case "nonexistent":
				assertCondition(t, par.Conditions, "Accepted", "False", 2)
				assertCondition(t, par.Conditions, "Programmed", "False", 2)
			default:
				t.Fatalf("unexpected sectionName %q", par.ParentRef.SectionName)
			}
		}
	}
	if !foundHR {
		t.Fatal("multi-parent HTTPRoute status patch not recorded")
	}

	cancel()
	<-runErrCh
}

func TestLiveControllerDryRunReportsProgrammedFalsePending(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"edge","namespace":"default","generation":1,"resourceVersion":"2"},"spec":{"gatewayClassName":"rut","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"api","namespace":"default","generation":1,"resourceVersion":"3"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/api"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "4", "IPv4", 80, "10.0.4.1"),
	)

	// Translation-only / dry-run reconciler: no UDS socket, no OutRutPath, no OutEndpointsPath.
	rec := NewReconciler(Config{})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:           k8sSrv.newClient(t),
		Reconciler:       rec,
		GatewayClassName: "rut",
		PatchStatus:      true,
		Debounce:         10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- liveCtrl.Run(ctx) }()

	waitUntil(t, 5*time.Second, "dry-run Gateway and HTTPRoute status patches", func() bool {
		return len(k8sSrv.recordedPatches()) == 2
	})

	for _, p := range k8sSrv.recordedPatches() {
		switch p.Path {
		case "/apis/gateway.networking.k8s.io/v1/namespaces/default/gateways/edge/status":
			var body k8sclient.GatewayStatusPatch
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("decode Gateway status patch: %v", err)
			}
			assertCondition(t, body.Status.Conditions, "Accepted", "True", 1)
			assertConditionWithReason(t, body.Status.Conditions, "Programmed", "False", "Pending", 1)
			if len(body.Status.Listeners) != 1 {
				t.Fatalf("expected 1 listener status, got %d", len(body.Status.Listeners))
			}
			assertConditionWithReason(t, body.Status.Listeners[0].Conditions, "Programmed", "False", "Pending", 1)
		case "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/api/status":
			var body k8sclient.HTTPRouteStatusPatch
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("decode HTTPRoute status patch: %v", err)
			}
			assertCondition(t, body.Status.Parents[0].Conditions, "Accepted", "True", 1)
			assertConditionWithReason(t, body.Status.Parents[0].Conditions, "Programmed", "False", "Pending", 1)
		}
	}

	cancel()
	<-runErrCh
}

func assertConditionWithReason(t *testing.T, conds []k8sclient.StatusCondition, condType, wantStatus, wantReason string, wantGen int64) {
	t.Helper()
	assertCondition(t, conds, condType, wantStatus, wantGen)
	for _, c := range conds {
		if c.Type == condType {
			if c.Reason != wantReason {
				t.Fatalf("condition %s reason = %q, want %q", condType, c.Reason, wantReason)
			}
			return
		}
	}
}

func TestLiveControllerCleansUpStaleHTTPRouteStatusWhenParentRemoved(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"edge","namespace":"default","generation":1,"resourceVersion":"2"},"spec":{"gatewayClassName":"rut","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{
  "apiVersion": "gateway.networking.k8s.io/v1",
  "kind": "HTTPRoute",
  "metadata": { "name": "detach-route", "namespace": "default", "generation": 1, "resourceVersion": "40" },
  "spec": {
    "parentRefs": [
      { "name": "edge" },
      { "name": "foreign-gw" }
    ],
    "rules": [{
      "matches": [{ "path": { "type": "PathPrefix", "value": "/detach" } }],
      "backendRefs": [{ "name": "api-svc", "port": 80 }]
    }]
  },
  "status": {
    "parents": [
      {
        "parentRef": { "name": "foreign-gw" },
        "controllerName": "other.dev/controller",
        "conditions": [
          { "type": "Accepted", "status": "True", "reason": "Accepted", "lastTransitionTime": "2026-01-01T00:00:00Z" }
        ]
      }
    ]
  }
}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "5", "IPv4", 80, "10.0.5.1"),
	)

	rec := NewReconciler(Config{UdsSocketPath: udsSrv.sockPath, UdsTimeout: 2 * time.Second})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:           k8sSrv.newClient(t),
		Reconciler:       rec,
		GatewayClassName: "rut",
		PatchStatus:      true,
		Debounce:         10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- liveCtrl.Run(ctx) }()

	waitUntil(t, 5*time.Second, "initial Gateway and HTTPRoute status patches", func() bool {
		return len(k8sSrv.recordedPatches()) == 2
	})

	if !k8sSrv.waitForWatcher("/apis/gateway.networking.k8s.io/v1/httproutes", 3*time.Second) {
		t.Fatal("httproutes watcher did not start")
	}

	// Remove the Rut parentRef ("edge") from the HTTPRoute while keeping the foreign parentRef;
	// its status.parents still carries the stale rut.dev/gateway-controller entry.
	k8sSrv.sendWatchEvent("/apis/gateway.networking.k8s.io/v1/httproutes", "MODIFIED", `{
  "apiVersion": "gateway.networking.k8s.io/v1",
  "kind": "HTTPRoute",
  "metadata": { "name": "detach-route", "namespace": "default", "generation": 2, "resourceVersion": "43" },
  "spec": {
    "parentRefs": [
      { "name": "foreign-gw" }
    ],
    "rules": [{
      "matches": [{ "path": { "type": "PathPrefix", "value": "/detach" } }],
      "backendRefs": [{ "name": "api-svc", "port": 80 }]
    }]
  },
  "status": {
    "parents": [
      {
        "parentRef": { "name": "foreign-gw" },
        "controllerName": "other.dev/controller",
        "conditions": [
          { "type": "Accepted", "status": "True", "reason": "Accepted", "lastTransitionTime": "2026-01-01T00:00:00Z" }
        ]
      },
      {
        "parentRef": { "name": "edge" },
        "controllerName": "rut.dev/gateway-controller",
        "conditions": [
          { "type": "Accepted", "status": "True", "reason": "Accepted", "lastTransitionTime": "2026-01-01T00:00:00Z" }
        ]
      }
    ]
  }
}`)

	waitUntil(t, 5*time.Second, "cleanup status patch for detached HTTPRoute", func() bool {
		patches := k8sSrv.recordedPatches()
		hrPatches := 0
		for _, p := range patches {
			if p.Path == "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/detach-route/status" {
				hrPatches++
			}
		}
		return hrPatches >= 2
	})

	var lastHRPatch json.RawMessage
	for _, p := range k8sSrv.recordedPatches() {
		if p.Path == "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/detach-route/status" {
			lastHRPatch = p.Body
		}
	}
	var decoded struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Status struct {
			Parents []k8sclient.HTTPRouteParentStatusPatch `json:"parents"`
		} `json:"status"`
	}
	if err := json.Unmarshal(lastHRPatch, &decoded); err != nil {
		t.Fatalf("decode cleanup patch: %v", err)
	}
	if decoded.Metadata.ResourceVersion != "43" {
		t.Fatalf("cleanup patch resourceVersion = %q, want 43", decoded.Metadata.ResourceVersion)
	}
	if len(decoded.Status.Parents) != 1 || decoded.Status.Parents[0].ControllerName != "other.dev/controller" {
		t.Fatalf("expected only foreign controller parent to remain after cleanup, got %+v", decoded.Status.Parents)
	}

	cancel()
	<-runErrCh
}

func TestLiveControllerPreservesAcceptedTrueWhenUDSPushFails(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)
	udsSrv.setForceNack(true, uds.StatusBusyRetiredFull)

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"edge","namespace":"default","generation":2,"resourceVersion":"2"},"spec":{"gatewayClassName":"rut","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"api","namespace":"default","generation":3,"resourceVersion":"3"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/api"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "4", "IPv4", 80, "10.0.6.1"),
	)

	rec := NewReconciler(Config{UdsSocketPath: udsSrv.sockPath, UdsTimeout: 2 * time.Second})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:           k8sSrv.newClient(t),
		Reconciler:       rec,
		GatewayClassName: "rut",
		PatchStatus:      true,
		Debounce:         10 * time.Millisecond,
		RetryInitial:     50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- liveCtrl.Run(ctx) }()

	waitUntil(t, 5*time.Second, "Gateway and HTTPRoute status patches after UDS push failure", func() bool {
		return len(k8sSrv.recordedPatches()) >= 2
	})

	var sawGW, sawHR bool
	for _, p := range k8sSrv.recordedPatches() {
		switch p.Path {
		case "/apis/gateway.networking.k8s.io/v1/namespaces/default/gateways/edge/status":
			sawGW = true
			var body k8sclient.GatewayStatusPatch
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("decode Gateway status patch: %v", err)
			}
			assertCondition(t, body.Status.Conditions, "Accepted", "True", 2)
			assertConditionWithReason(t, body.Status.Conditions, "Programmed", "False", "ProgrammedFailed", 2)
		case "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/api/status":
			sawHR = true
			var body k8sclient.HTTPRouteStatusPatch
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("decode HTTPRoute status patch: %v", err)
			}
			assertCondition(t, body.Status.Parents[0].Conditions, "Accepted", "True", 3)
			assertCondition(t, body.Status.Parents[0].Conditions, "ResolvedRefs", "True", 3)
			assertConditionWithReason(t, body.Status.Parents[0].Conditions, "Programmed", "False", "ProgrammedFailed", 3)
		}
	}
	if !sawGW || !sawHR {
		t.Fatalf("missing expected patches: sawGW=%v sawHR=%v", sawGW, sawHR)
	}

	cancel()
	<-runErrCh
}

func TestLiveControllerIsolatesUnsupportedHTTPRoute(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"edge","namespace":"default","generation":1,"resourceVersion":"2"},"spec":{"gatewayClassName":"rut","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"valid-api","namespace":"default","generation":1,"resourceVersion":"3"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/api"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"bad-regex","namespace":"default","generation":2,"resourceVersion":"4"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"type":"RegularExpression","value":"/v[0-9]+"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "5", "IPv4", 80, "10.0.7.1"),
	)

	rec := NewReconciler(Config{UdsSocketPath: udsSrv.sockPath, UdsTimeout: 2 * time.Second})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:           k8sSrv.newClient(t),
		Reconciler:       rec,
		GatewayClassName: "rut",
		PatchStatus:      true,
		Debounce:         10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- liveCtrl.Run(ctx) }()

	// Valid route + EndpointSlice still push gen=1 to UDS, and all 3 objects get status patched.
	waitUntil(t, 5*time.Second, "valid route UDS push gen 1 and 3 status patches", func() bool {
		gen, _, _ := udsSrv.snapshotStats()
		return gen == 1 && len(k8sSrv.recordedPatches()) == 3
	})

	var sawValid, sawBad bool
	for _, p := range k8sSrv.recordedPatches() {
		switch p.Path {
		case "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/valid-api/status":
			sawValid = true
			var body k8sclient.HTTPRouteStatusPatch
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("decode valid-api status: %v", err)
			}
			assertCondition(t, body.Status.Parents[0].Conditions, "Accepted", "True", 1)
			assertCondition(t, body.Status.Parents[0].Conditions, "Programmed", "True", 1)
		case "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/bad-regex/status":
			sawBad = true
			var body k8sclient.HTTPRouteStatusPatch
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("decode bad-regex status: %v", err)
			}
			assertConditionWithReason(t, body.Status.Parents[0].Conditions, "Accepted", "False", "UnsupportedValue", 2)
			assertConditionWithReason(t, body.Status.Parents[0].Conditions, "Programmed", "False", "UnsupportedValue", 2)
		}
	}
	if !sawValid || !sawBad {
		t.Fatalf("missing expected HTTPRoute patches: sawValid=%v sawBad=%v", sawValid, sawBad)
	}

	// Verify live EndpointSlice updates continue pushing cleanly even while bad-regex remains.
	if !k8sSrv.waitForWatcher("/apis/discovery.k8s.io/v1/endpointslices", 3*time.Second) {
		t.Fatal("endpointslices watcher did not start")
	}
	k8sSrv.sendWatchEvent(
		"/apis/discovery.k8s.io/v1/endpointslices",
		"MODIFIED",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "6", "IPv4", 80, "10.0.7.2"),
	)
	waitUntil(t, 5*time.Second, "EndpointSlice update gen 2 despite unsupported route", func() bool {
		gen, _, snap := udsSrv.snapshotStats()
		return gen == 2 && snap != nil && len(snap.Endpoints) == 1 &&
			netip.AddrFrom4([4]byte(snap.Endpoints[0].Addr[:4])).String() == "10.0.7.2"
	})

	cancel()
	<-runErrCh
}

func TestLiveControllerRelistInvalidatesStatusFingerprints(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"edge","namespace":"default","generation":1,"resourceVersion":"2"},"spec":{"gatewayClassName":"rut","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"api","namespace":"default","generation":1,"resourceVersion":"3"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/api"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "4", "IPv4", 80, "10.0.8.1"),
	)

	rec := NewReconciler(Config{UdsSocketPath: udsSrv.sockPath, UdsTimeout: 2 * time.Second})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:                  k8sSrv.newClient(t),
		Reconciler:              rec,
		GatewayClassName:        "rut",
		PatchStatus:             true,
		Debounce:                10 * time.Millisecond,
		ReflectorBackoffInitial: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- liveCtrl.Run(ctx) }()

	waitUntil(t, 5*time.Second, "initial status patches", func() bool {
		return len(k8sSrv.recordedPatches()) == 2
	})

	if !k8sSrv.waitForWatcher("/apis/gateway.networking.k8s.io/v1/gateways", 3*time.Second) {
		t.Fatal("gateways watcher did not start")
	}

	// Emit a 410 Gone watch ERROR on gateways, forcing Reflector to relist via OnList.
	k8sSrv.sendWatchEvent(
		"/apis/gateway.networking.k8s.io/v1/gateways",
		"ERROR",
		`{"kind":"Status","status":"Failure","reason":"Expired","code":410,"message":"too old resource version"}`,
	)

	// Relist clears cached Gateway status fingerprints so Gateway/edge is re-patched.
	waitUntil(t, 5*time.Second, "Gateway status re-patched after 410 relist", func() bool {
		gwPatches := 0
		for _, p := range k8sSrv.recordedPatches() {
			if p.Path == "/apis/gateway.networking.k8s.io/v1/namespaces/default/gateways/edge/status" {
				gwPatches++
			}
		}
		return gwPatches >= 2
	})

	cancel()
	<-runErrCh
}

func TestLiveControllerBoundedDebounceUnderContinuousTraffic(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"edge","namespace":"default","generation":1,"resourceVersion":"2"},"spec":{"gatewayClassName":"rut","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"api","namespace":"default","generation":1,"resourceVersion":"3"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/api"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "4", "IPv4", 80, "10.0.9.1"),
	)

	rec := NewReconciler(Config{UdsSocketPath: udsSrv.sockPath, UdsTimeout: 2 * time.Second})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:           k8sSrv.newClient(t),
		Reconciler:       rec,
		GatewayClassName: "rut",
		PatchStatus:      false,
		Debounce:         80 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- liveCtrl.Run(ctx) }()

	waitUntil(t, 5*time.Second, "initial gen 1", func() bool {
		gen, _, _ := udsSrv.snapshotStats()
		return gen == 1
	})

	if !k8sSrv.waitForWatcher("/apis/discovery.k8s.io/v1/endpointslices", 3*time.Second) {
		t.Fatal("endpointslices watcher did not start")
	}

	// Stream rapid EndpointSlice updates every 15ms (faster than 80ms Debounce).
	// With a bounded leading-edge debounce window, reconciliation MUST still
	// progress while events are arriving continuously.
	stopSpam := make(chan struct{})
	spamDone := make(chan struct{})
	go func() {
		defer close(spamDone)
		ticker := time.NewTicker(15 * time.Millisecond)
		defer ticker.Stop()
		i := 2
		for {
			select {
			case <-stopSpam:
				return
			case <-ticker.C:
				ip := fmt.Sprintf("10.0.9.%d", (i%200)+2)
				k8sSrv.sendWatchEvent(
					"/apis/discovery.k8s.io/v1/endpointslices",
					"MODIFIED",
					makeEndpointSliceJSON("default", "api-svc-1", "api-svc", fmt.Sprintf("%d", 10+i), "IPv4", 80, ip),
				)
				i++
			}
		}
	}()

	// Must advance to gen >= 2 well within 500ms even while continuous 15ms traffic runs.
	waitUntil(t, 500*time.Millisecond, "bounded debounce progress under continuous 15ms traffic", func() bool {
		gen, _, _ := udsSrv.snapshotStats()
		return gen >= 2
	})

	close(stopSpam)
	<-spamDone
	cancel()
	<-runErrCh
}

func TestLiveControllerInvalidIngressDoesNotPoisonValidHTTPRoute(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"edge","namespace":"default","generation":1,"resourceVersion":"2"},"spec":{"gatewayClassName":"rut","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"valid-api","namespace":"default","generation":1,"resourceVersion":"3"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/api"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
	)
	// Invalid Ingress referencing a named Service port without a matching Service port definition.
	k8sSrv.setList("/apis/networking.k8s.io/v1/ingresses",
		`{"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":{"name":"bad-ing","namespace":"default","resourceVersion":"4"},"spec":{"ingressClassName":"rut","rules":[{"host":"bad.example.com","http":{"paths":[{"path":"/bad","pathType":"Prefix","backend":{"service":{"name":"missing-svc","port":{"name":"http-unknown"}}}}]}}]}}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "5", "IPv4", 80, "10.0.10.1"),
	)

	rec := NewReconciler(Config{UdsSocketPath: udsSrv.sockPath, UdsTimeout: 2 * time.Second})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:           k8sSrv.newClient(t),
		Reconciler:       rec,
		GatewayClassName: "rut",
		PatchStatus:      true,
		Debounce:         10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- liveCtrl.Run(ctx) }()

	// Valid HTTPRoute + EndpointSlice must still push gen=1 to UDS and report Accepted=True, Programmed=True.
	waitUntil(t, 5*time.Second, "valid HTTPRoute UDS push gen 1 and status patches despite invalid Ingress", func() bool {
		gen, _, _ := udsSrv.snapshotStats()
		return gen == 1 && len(k8sSrv.recordedPatches()) == 2
	})

	var sawHR bool
	for _, p := range k8sSrv.recordedPatches() {
		if p.Path == "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/valid-api/status" {
			sawHR = true
			var body k8sclient.HTTPRouteStatusPatch
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("decode valid-api status: %v", err)
			}
			assertCondition(t, body.Status.Parents[0].Conditions, "Accepted", "True", 1)
			assertCondition(t, body.Status.Parents[0].Conditions, "Programmed", "True", 1)
		}
	}
	if !sawHR {
		t.Fatal("valid-api HTTPRoute status patch not recorded")
	}

	cancel()
	<-runErrCh
}

func TestLiveControllerRejectsUnsupportedHTTPRouteQueryParams(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"edge","namespace":"default","generation":1,"resourceVersion":"2"},"spec":{"gatewayClassName":"rut","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"valid-api","namespace":"default","generation":1,"resourceVersion":"3"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/api"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"preview-query","namespace":"default","generation":2,"resourceVersion":"4"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"queryParams":[{"name":"preview","value":"true"}]}],"backendRefs":[{"name":"preview-svc","port":80}]}]}}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "5", "IPv4", 80, "10.0.11.1"),
		makeEndpointSliceJSON("default", "preview-svc-1", "preview-svc", "6", "IPv4", 80, "10.0.11.99"),
	)

	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	rec := NewReconciler(Config{
		OutRutPath:    outRut,
		UdsSocketPath: udsSrv.sockPath,
		UdsTimeout:    2 * time.Second,
	})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:           k8sSrv.newClient(t),
		Reconciler:       rec,
		GatewayClassName: "rut",
		PatchStatus:      true,
		Debounce:         10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- liveCtrl.Run(ctx) }()

	// Valid route + EndpointSlice push gen=1 to UDS, and all 3 objects get status patched.
	waitUntil(t, 5*time.Second, "valid route UDS push and 3 status patches", func() bool {
		gen, _, _ := udsSrv.snapshotStats()
		return gen == 1 && len(k8sSrv.recordedPatches()) == 3
	})

	// Confirm preview-query was NOT emitted as an unconditional "/" route or backend in routes.rut.
	rutBytes, err := os.ReadFile(outRut)
	if err != nil {
		t.Fatalf("read routes.rut: %v", err)
	}
	if strings.Contains(string(rutBytes), "preview-svc") || strings.Contains(string(rutBytes), "10.0.11.99") {
		t.Fatalf("queryParams HTTPRoute must not be emitted into routes.rut:\n%s", string(rutBytes))
	}
	if !strings.Contains(string(rutBytes), "10.0.11.1") {
		t.Fatalf("valid-api backend missing from routes.rut:\n%s", string(rutBytes))
	}

	var sawValid, sawQuery bool
	for _, p := range k8sSrv.recordedPatches() {
		switch p.Path {
		case "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/valid-api/status":
			sawValid = true
			var body k8sclient.HTTPRouteStatusPatch
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("decode valid-api status: %v", err)
			}
			assertCondition(t, body.Status.Parents[0].Conditions, "Accepted", "True", 1)
			assertCondition(t, body.Status.Parents[0].Conditions, "Programmed", "True", 1)
		case "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/preview-query/status":
			sawQuery = true
			var body k8sclient.HTTPRouteStatusPatch
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("decode preview-query status: %v", err)
			}
			assertConditionWithReason(t, body.Status.Parents[0].Conditions, "Accepted", "False", "UnsupportedValue", 2)
			assertConditionWithReason(t, body.Status.Parents[0].Conditions, "Programmed", "False", "UnsupportedValue", 2)
			assertConditionWithReason(t, body.Status.Parents[0].Conditions, "ResolvedRefs", "False", "UnsupportedValue", 2)
		}
	}
	if !sawValid || !sawQuery {
		t.Fatalf("missing expected HTTPRoute patches: sawValid=%v sawQuery=%v", sawValid, sawQuery)
	}

	cancel()
	<-runErrCh
}

func TestLiveControllerListenerAllowedRoutesKindsEnforced(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{
  "apiVersion": "gateway.networking.k8s.io/v1",
  "kind": "Gateway",
  "metadata": { "name": "edge", "namespace": "default", "generation": 1, "resourceVersion": "2" },
  "spec": {
    "gatewayClassName": "rut",
    "listeners": [
      {
        "name": "grpc-only",
        "port": 8080,
        "protocol": "HTTP",
        "allowedRoutes": {
          "kinds": [{ "group": "gateway.networking.k8s.io", "kind": "GRPCRoute" }]
        }
      }
    ]
  }
}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"blocked-http","namespace":"default","generation":1,"resourceVersion":"3"},"spec":{"parentRefs":[{"name":"edge","sectionName":"grpc-only"}],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/blocked"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "4", "IPv4", 80, "10.0.12.1"),
	)

	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	rec := NewReconciler(Config{
		OutRutPath:    outRut,
		UdsSocketPath: udsSrv.sockPath,
		UdsTimeout:    2 * time.Second,
	})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:           k8sSrv.newClient(t),
		Reconciler:       rec,
		GatewayClassName: "rut",
		PatchStatus:      true,
		Debounce:         10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- liveCtrl.Run(ctx) }()

	waitUntil(t, 5*time.Second, "Gateway and blocked HTTPRoute status patches", func() bool {
		return len(k8sSrv.recordedPatches()) == 2
	})

	rutBytes, err := os.ReadFile(outRut)
	if err != nil {
		t.Fatalf("read routes.rut: %v", err)
	}
	if strings.Contains(string(rutBytes), "/blocked") || strings.Contains(string(rutBytes), "10.0.12.1") {
		t.Fatalf("HTTPRoute targeting GRPCRoute-only listener must not be emitted into routes.rut:\n%s", string(rutBytes))
	}

	var sawHR bool
	for _, p := range k8sSrv.recordedPatches() {
		if p.Path == "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/blocked-http/status" {
			sawHR = true
			var body k8sclient.HTTPRouteStatusPatch
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("decode blocked-http status: %v", err)
			}
			assertConditionWithReason(t, body.Status.Parents[0].Conditions, "Accepted", "False", "NotAllowedByListeners", 1)
			assertConditionWithReason(t, body.Status.Parents[0].Conditions, "Programmed", "False", "NotAllowedByListeners", 1)
		}
	}
	if !sawHR {
		t.Fatal("blocked-http HTTPRoute status patch not recorded")
	}

	cancel()
	<-runErrCh
}

func TestLiveControllerPreservesLastTransitionTimeWhenStatusUnchanged(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)

	const existingTS = "2025-01-01T00:00:00Z"
	nowTime := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{
  "apiVersion": "gateway.networking.k8s.io/v1",
  "kind": "Gateway",
  "metadata": { "name": "edge", "namespace": "default", "generation": 2, "resourceVersion": "2" },
  "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] },
  "status": {
    "conditions": [
      { "type": "Accepted", "status": "True", "reason": "Accepted", "lastTransitionTime": "`+existingTS+`" },
      { "type": "Programmed", "status": "False", "reason": "Pending", "lastTransitionTime": "`+existingTS+`" }
    ],
    "listeners": [
      {
        "name": "http",
        "conditions": [
          { "type": "Accepted", "status": "True", "reason": "Accepted", "lastTransitionTime": "`+existingTS+`" }
        ]
      }
    ]
  }
}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{
  "apiVersion": "gateway.networking.k8s.io/v1",
  "kind": "HTTPRoute",
  "metadata": { "name": "api", "namespace": "default", "generation": 2, "resourceVersion": "3" },
  "spec": {
    "parentRefs": [{ "name": "edge" }],
    "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/api" } }], "backendRefs": [{ "name": "api-svc", "port": 80 }] }]
  },
  "status": {
    "parents": [
      {
        "parentRef": { "name": "edge" },
        "controllerName": "rut.dev/gateway-controller",
        "conditions": [
          { "type": "Accepted", "status": "True", "reason": "Accepted", "lastTransitionTime": "`+existingTS+`" },
          { "type": "Programmed", "status": "False", "reason": "Pending", "lastTransitionTime": "`+existingTS+`" }
        ]
      }
    ]
  }
}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "4", "IPv4", 80, "10.0.13.1"),
	)

	rec := NewReconciler(Config{UdsSocketPath: udsSrv.sockPath, UdsTimeout: 2 * time.Second})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:           k8sSrv.newClient(t),
		Reconciler:       rec,
		GatewayClassName: "rut",
		PatchStatus:      true,
		Debounce:         10 * time.Millisecond,
		Now:              func() time.Time { return nowTime },
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- liveCtrl.Run(ctx) }()

	waitUntil(t, 5*time.Second, "Gateway and HTTPRoute status patches", func() bool {
		return len(k8sSrv.recordedPatches()) == 2
	})

	assertTS := func(conds []k8sclient.StatusCondition, condType, wantTS string) {
		t.Helper()
		for _, c := range conds {
			if c.Type == condType {
				if c.LastTransitionTime != wantTS {
					t.Fatalf("condition %s lastTransitionTime = %q, want %q", condType, c.LastTransitionTime, wantTS)
				}
				return
			}
		}
		t.Fatalf("condition %s not found", condType)
	}

	wantNowTS := nowTime.Format(time.RFC3339)
	for _, p := range k8sSrv.recordedPatches() {
		switch p.Path {
		case "/apis/gateway.networking.k8s.io/v1/namespaces/default/gateways/edge/status":
			var body k8sclient.GatewayStatusPatch
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("decode Gateway status: %v", err)
			}
			// Accepted stayed True -> preserves existingTS; Programmed flipped False->True -> updates to nowTime.
			assertTS(body.Status.Conditions, "Accepted", existingTS)
			assertTS(body.Status.Conditions, "Programmed", wantNowTS)
			assertTS(body.Status.Listeners[0].Conditions, "Accepted", existingTS)
		case "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes/api/status":
			var body k8sclient.HTTPRouteStatusPatch
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("decode HTTPRoute status: %v", err)
			}
			assertTS(body.Status.Parents[0].Conditions, "Accepted", existingTS)
			assertTS(body.Status.Parents[0].Conditions, "Programmed", wantNowTS)
		}
	}

	cancel()
	<-runErrCh
}

func assertCondition(t *testing.T, conds []k8sclient.StatusCondition, condType, wantStatus string, wantGen int64) {
	t.Helper()
	for _, c := range conds {
		if c.Type == condType {
			if c.Status != wantStatus {
				t.Fatalf("condition %s status = %q, want %q (reason=%q msg=%q)", condType, c.Status, wantStatus, c.Reason, c.Message)
			}
			if c.ObservedGeneration != wantGen {
				t.Fatalf("condition %s observedGeneration = %d, want %d", condType, c.ObservedGeneration, wantGen)
			}
			return
		}
	}
	t.Fatalf("condition %s not found in %+v", condType, conds)
}

func TestLiveControllerSlowPathHTTPRouteReloadOverUDS(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"edge","namespace":"default","generation":1,"resourceVersion":"2"},"spec":{"gatewayClassName":"rut","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"api","namespace":"default","generation":1,"resourceVersion":"3"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/api"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
	)
	k8sSrv.setList("/api/v1/services",
		`{"apiVersion":"v1","kind":"Service","metadata":{"name":"api-svc","namespace":"default","resourceVersion":"4"},"spec":{"ports":[{"port":80,"targetPort":8080,"protocol":"TCP"}]}}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "5", "IPv4", 8080, "10.30.0.1"),
	)

	rec := NewReconciler(Config{
		OutRutPath:    filepath.Join(t.TempDir(), "routes.rut"),
		UdsSocketPath: udsSrv.sockPath,
		UdsTimeout:    2 * time.Second,
		Compiler:      comp,
	})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:                  k8sSrv.newClient(t),
		Reconciler:              rec,
		GatewayClassName:        "rut",
		PatchStatus:             false,
		Debounce:                15 * time.Millisecond,
		RetryInitial:            30 * time.Millisecond,
		ReflectorBackoffInitial: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- liveCtrl.Run(ctx) }()

	// 1. Initial sync pushes endpoints gen 1 without invoking slow-path compiler.
	waitUntil(t, 5*time.Second, "initial endpoint push gen 1", func() bool {
		gen, _, _ := udsSrv.snapshotStats()
		return gen == 1
	})
	if comp.callCount() != 0 {
		t.Fatalf("expected 0 compiler calls after initial sync, got %d", comp.callCount())
	}

	// 2. EndpointSlice update takes fast-path (no compiler or Prepare/Commit).
	if !k8sSrv.waitForWatcher("/apis/discovery.k8s.io/v1/endpointslices", 3*time.Second) {
		t.Fatal("endpointslices watcher did not start")
	}
	k8sSrv.sendWatchEvent(
		"/apis/discovery.k8s.io/v1/endpointslices",
		"MODIFIED",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "6", "IPv4", 8080, "10.30.0.2"),
	)
	waitUntil(t, 5*time.Second, "fast-path endpoint push gen 2", func() bool {
		gen, _, _ := udsSrv.snapshotStats()
		return gen == 2
	})
	if comp.callCount() != 0 {
		t.Fatalf("expected 0 compiler calls after EndpointSlice update, got %d", comp.callCount())
	}

	// 3. HTTPRoute path change triggers slow-path: Compile -> PrepareProgram(1) -> CommitProgram(1).
	// Endpoints are unchanged from gen 2, so pre-commit deduplication preserves epGen == 2.
	if !k8sSrv.waitForWatcher("/apis/gateway.networking.k8s.io/v1/httproutes", 3*time.Second) {
		t.Fatal("httproutes watcher did not start")
	}
	k8sSrv.sendWatchEvent(
		"/apis/gateway.networking.k8s.io/v1/httproutes",
		"MODIFIED",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"api","namespace":"default","generation":2,"resourceVersion":"7"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/v2"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
	)
	waitUntil(t, 5*time.Second, "slow-path program commit gen 1", func() bool {
		progGen, _, _, _ := udsSrv.programStats()
		epGen, _, _ := udsSrv.snapshotStats()
		st := rec.Status()
		return progGen == 1 && epGen == 2 && st.LastProgramGeneration == 1 && st.LastAppliedGeneration == 2
	})

	if comp.callCount() != 1 {
		t.Fatalf("expected 1 compiler call after HTTPRoute change, got %d", comp.callCount())
	}
	st := rec.Status()
	if st.LastProgramGeneration != 1 || st.LastAppliedGeneration != 2 || st.ReconcileErrorsTotal != 0 {
		t.Fatalf("unexpected reconciler status after live slow-path reload: %+v", st)
	}

	cancel()
	<-runErrCh
}

func TestLiveControllerScalesServiceAboveEightEndpointsWithoutStrippingRoute(t *testing.T) {
	k8sSrv := newMockK8sAPIServer(t)
	udsSrv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}

	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gatewayclasses",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"rut","resourceVersion":"1"},"spec":{"controllerName":"rut.dev/gateway-controller"}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/gateways",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"edge","namespace":"default","generation":1,"resourceVersion":"2"},"spec":{"gatewayClassName":"rut","listeners":[{"name":"http","port":8080,"protocol":"HTTP"}]}}`,
	)
	k8sSrv.setList("/apis/gateway.networking.k8s.io/v1/httproutes",
		`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"api","namespace":"default","generation":1,"resourceVersion":"3"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/api"}}],"backendRefs":[{"name":"api-svc","port":80}]}]}}`,
	)
	k8sSrv.setList("/api/v1/services",
		`{"apiVersion":"v1","kind":"Service","metadata":{"name":"api-svc","namespace":"default","resourceVersion":"4"},"spec":{"ports":[{"port":80,"targetPort":8080,"protocol":"TCP"}]}}`,
	)
	k8sSrv.setList("/apis/discovery.k8s.io/v1/endpointslices",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "5", "IPv4", 8080, "10.40.0.1"),
	)

	rec := NewReconciler(Config{
		OutRutPath:    filepath.Join(t.TempDir(), "routes.rut"),
		UdsSocketPath: udsSrv.sockPath,
		UdsTimeout:    2 * time.Second,
		Compiler:      comp,
	})
	liveCtrl, err := NewLiveController(LiveControllerConfig{
		Client:                  k8sSrv.newClient(t),
		Reconciler:              rec,
		GatewayClassName:        "rut",
		PatchStatus:             false,
		Debounce:                15 * time.Millisecond,
		RetryInitial:            30 * time.Millisecond,
		ReflectorBackoffInitial: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveController: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- liveCtrl.Run(ctx) }()

	waitUntil(t, 5*time.Second, "initial endpoint push gen 1", func() bool {
		gen, _, _ := udsSrv.snapshotStats()
		return gen == 1
	})

	// Scale api-svc from 1 to 9 ready IPv4 endpoints (> MaxStaticUpstreamBackends=8):
	// live preflight MUST use DynamicEndpoints=true so the HTTPRoute is preserved
	// (NOT stripped to 404) and only RUTE updates with all 9 endpoints!
	if !k8sSrv.waitForWatcher("/apis/discovery.k8s.io/v1/endpointslices", 3*time.Second) {
		t.Fatal("endpointslices watcher did not start")
	}
	k8sSrv.sendWatchEvent(
		"/apis/discovery.k8s.io/v1/endpointslices",
		"MODIFIED",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "6", "IPv4", 8080,
			"10.40.0.1", "10.40.0.2", "10.40.0.3", "10.40.0.4", "10.40.0.5",
			"10.40.0.6", "10.40.0.7", "10.40.0.8", "10.40.0.9"),
	)
	waitUntil(t, 5*time.Second, "RUTE push with 9 endpoints", func() bool {
		gen, _, ep := udsSrv.snapshotStats()
		return gen == 2 && ep != nil && len(ep.Endpoints) == 9 && rec.Status().LastAppliedGeneration == 2
	})

	if comp.callCount() != 0 {
		t.Fatalf("expected 0 slow-path compiler calls when scaling endpoints to 9, got %d", comp.callCount())
	}
	if st := rec.Status(); st.ReconcileErrorsTotal != 0 || st.LastProgramGeneration != 0 {
		t.Fatalf("unexpected reconciler status after scaling to 9 endpoints: %+v", st)
	}

	cancel()
	<-runErrCh
}
