package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
