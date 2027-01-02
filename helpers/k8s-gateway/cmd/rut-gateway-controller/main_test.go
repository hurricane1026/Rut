package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/snapshot"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/uds"
)

func TestRunHelpAndMissingSnapshot(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("--help exit code = %d, want 0", code)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--once"}, &stdout, &stderr); code != 2 {
		t.Fatalf("missing --snapshot exit code = %d, want 2", code)
	}
}

func TestRunOnceWithLiveUds(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "hotload.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var hdrBuf [snapshot.HotloadFrameHeaderSize]byte
		if _, err := io.ReadFull(conn, hdrBuf[:]); err != nil {
			return
		}
		payloadLen := binary.BigEndian.Uint32(hdrBuf[20:24])
		full := make([]byte, snapshot.HotloadFrameHeaderSize+int(payloadLen))
		copy(full[:snapshot.HotloadFrameHeaderSize], hdrBuf[:])
		if payloadLen > 0 {
			if _, err := io.ReadFull(conn, full[snapshot.HotloadFrameHeaderSize:]); err != nil {
				return
			}
		}
		reqHdr, _, err := snapshot.DecodeControlFrame(full)
		if err != nil {
			return
		}
		resp, _ := snapshot.EncodeControlFrame(snapshot.ControlOpAck, uds.StatusOk, reqHdr.Generation, nil)
		_, _ = conn.Write(resp)
	}()

	snapPath := filepath.Join(dir, "snapshot.json")
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")
	snapJSON := `{
  "gateways": [{
    "metadata": { "name": "gw", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [{
    "metadata": { "name": "r", "namespace": "default" },
    "spec": {
      "parentRefs": [{ "name": "gw" }],
      "rules": [{
        "matches": [{ "path": { "type": "PathPrefix", "value": "/" } }],
        "backendRefs": [{ "name": "svc", "port": 80 }]
      }]
    }
  }],
  "endpointSlices": [{
    "metadata": { "name": "svc-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "svc" } },
    "addressType": "IPv4",
    "ports": [{ "port": 80, "protocol": "TCP" }],
    "endpoints": [{ "addresses": ["10.0.0.9"], "conditions": { "ready": true } }]
  }]
}`
	if err := os.WriteFile(snapPath, []byte(snapJSON), 0o644); err != nil {
		t.Fatalf("write snapshot: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--snapshot", snapPath,
		"--out-rut", outRut,
		"--out-endpoints", outEndpoints,
		"--uds-socket", sockPath,
		"--once",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run --once exit code = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "applied generation=1") || !strings.Contains(stdout.String(), "uds_pushed=true") {
		t.Fatalf("unexpected stdout: %s", stdout.String())
	}
	if _, err := os.Stat(outRut); err != nil {
		t.Fatalf("expected %s to exist: %v", outRut, err)
	}
	if _, err := os.Stat(outEndpoints); err != nil {
		t.Fatalf("expected %s to exist: %v", outEndpoints, err)
	}
}

func TestRunWatchModeFlagValidationAndLiveSync(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--mode=invalid"}, &stdout, &stderr); code != 2 {
		t.Fatalf("invalid --mode exit code = %d, want 2", code)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--mode=watch", "--once"}, &stdout, &stderr); code != 2 {
		t.Fatalf("--mode=watch --once exit code = %d, want 2", code)
	}

	// Start a minimal mock K8s API TLS server that serves empty lists & open watches.
	var listCount atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cli-test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("watch") == "true" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			<-r.Context().Done()
			return
		}
		listCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"metadata":{"resourceVersion":"1"},"items":[]}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "token")
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(tokenPath, []byte("cli-test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan int, 1)
	go func() {
		var out, errBuf bytes.Buffer
		doneCh <- runWithContext(ctx, []string{
			"--mode=watch",
			"--namespace=default",
			"--gateway-class=rut",
			"--kube-apiserver=" + srv.URL,
			"--kube-token-file=" + tokenPath,
			"--kube-ca-file=" + caPath,
			"--patch-status=true",
			"--health-addr=",
			"--debounce=10ms",
		}, &out, &errBuf)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if listCount.Load() >= 8 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := listCount.Load(); got < 8 {
		cancel()
		t.Fatalf("expected all 8 watched resources to list, got %d", got)
	}

	cancel()
	select {
	case code := <-doneCh:
		if code != 0 {
			t.Fatalf("--mode=watch clean shutdown exit code = %d, want 0", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("--mode=watch did not exit cleanly after context cancellation")
	}
}

func TestSlowPathCompileFlagValidation(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{
			name: "OptLevelNegative",
			args: []string{"--snapshot", "s.json", "--opt-level", "-1"},
		},
		{
			name: "OptLevelTooHigh",
			args: []string{"--snapshot", "s.json", "--opt-level", "4"},
		},
		{
			name: "CompileTimeoutZero",
			args: []string{"--snapshot", "s.json", "--compile-timeout", "0s"},
		},
		{
			name: "CompileTimeoutNegative",
			args: []string{"--snapshot", "s.json", "--compile-timeout", "-5s"},
		},
		{
			name: "RutCompileWithUdsRequiresOutRut",
			args: []string{"--snapshot", "s.json", "--uds-socket", "/tmp/rut.sock", "--rut-compile-bin", "/usr/local/bin/rut-compile"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(tc.args, &stdout, &stderr); code != 2 {
				t.Fatalf("%s: exit code = %d, want 2 (stderr=%s)", tc.name, code, stderr.String())
			}
		})
	}

	// Valid slow-path flags parse cleanly in --once mode.
	dir := t.TempDir()
	snapPath := filepath.Join(dir, "snapshot.json")
	snapJSON := `{
  "gateways": [{
    "metadata": { "name": "gw", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [{
    "metadata": { "name": "r", "namespace": "default" },
    "spec": {
      "parentRefs": [{ "name": "gw" }],
      "rules": [{
        "matches": [{ "path": { "type": "PathPrefix", "value": "/" } }],
        "backendRefs": [{ "name": "svc", "port": 80 }]
      }]
    }
  }]
}`
	if err := os.WriteFile(snapPath, []byte(snapJSON), 0o644); err != nil {
		t.Fatalf("write snapshot: %v", err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--snapshot", snapPath,
		"--rut-compile-bin", "/usr/local/bin/rut-compile",
		"--opt-level", "3",
		"--compile-timeout", "15s",
		"--once",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("valid slow-path flags exit code = %d, want 0 (stderr=%s)", code, stderr.String())
	}
}
