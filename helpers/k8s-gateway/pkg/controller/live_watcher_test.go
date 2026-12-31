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
		`{"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":{"name":"web-tls","namespace":"default","resourceVersion":"7"},"spec":{"tls":[{"hosts":["example.com"],"secretName":"edge-tls"}]}}`,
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

	// Verify initial .rut output exists on disk.
	rutBytesBefore, err := os.ReadFile(outRut)
	if err != nil || !strings.Contains(string(rutBytesBefore), "10.0.0.1:8080") {
		t.Fatalf("unexpected initial .rut file (err=%v): %s", err, string(rutBytesBefore))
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

	// Initial reconcile should still succeed over UDS, record 1 status patch error,
	// and still patch HTTPRoute status without crashing.
	waitUntil(t, 5*time.Second, "initial reconcile with non-fatal status patch error", func() bool {
		gen, _, _ := udsSrv.snapshotStats()
		st := liveCtrl.Status()
		return gen == 1 && st.StatusPatchErrorsTotal == 1 && len(k8sSrv.recordedPatches()) == 1
	})

	// Trigger a new EndpointSlice event -> Gateway status patch is retried and succeeds.
	if !k8sSrv.waitForWatcher("/apis/discovery.k8s.io/v1/endpointslices", 3*time.Second) {
		t.Fatal("endpointslices watcher did not start")
	}
	k8sSrv.sendWatchEvent(
		"/apis/discovery.k8s.io/v1/endpointslices",
		"MODIFIED",
		makeEndpointSliceJSON("default", "api-svc-1", "api-svc", "5", "IPv4", 80, "10.0.1.2"),
	)

	waitUntil(t, 5*time.Second, "subsequent reconcile and Gateway status patch retry", func() bool {
		gen, _, _ := udsSrv.snapshotStats()
		return gen == 2 && len(k8sSrv.recordedPatches()) == 2
	})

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
