package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hurricane1026/Rut/helpers/xds-bridge/pkg/bridge"
)

const validXDSJSON = `{
  "version_info": "v7",
  "listeners": [
    {
      "name": "http_8080",
      "port": 8080,
      "protocol": "HTTP",
      "route_config_name": "main",
      "http_filters": [
        { "name": "envoy.filters.http.jwt_authn", "disabled": true },
        { "name": "envoy.filters.http.router" }
      ]
    }
  ],
  "route_configs": [
    {
      "name": "main",
      "virtual_hosts": [
        {
          "name": "api",
          "domains": ["api.example.com"],
          "routes": [
            {
              "name": "health",
              "match": { "path": "/healthz" },
              "direct_response": { "status": 200, "body": "ok" }
            },
            {
              "name": "default",
              "match": { "prefix": "/" },
              "route": { "cluster": "backend" }
            }
          ]
        }
      ]
    }
  ],
  "clusters": [
    { "name": "backend", "type": "EDS", "lb_policy": "RING_HASH" }
  ],
  "endpoints": [
    {
      "cluster_name": "backend",
      "endpoints": [
        {
          "zone": "us-east-1a",
          "lb_endpoints": [
            { "address": "10.0.0.10", "port": 8081, "weight": 2, "health_status": "HEALTHY" },
            { "address": "10.0.0.11", "port": 8081, "weight": 1, "health_status": "HEALTHY" }
          ]
        }
      ]
    }
  ]
}`

func TestCLIEndToEndTranslateAndAnalyze(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "xds.json")
	outRut := filepath.Join(dir, "routes.rut")
	outEp := filepath.Join(dir, "endpoints.bin")
	outFrame := filepath.Join(dir, "frame.bin")

	if err := os.WriteFile(inPath, []byte(validXDSJSON), 0o644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--input", inPath,
		"--out-rut", outRut,
		"--out-endpoints", outEp,
		"--out-frame", outFrame,
		"--generation", "7",
		"--analyze",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "warning: [warning] cluster/backend:") {
		t.Fatalf("expected translation warning on stderr, got %q", stderr.String())
	}

	// Verify compatibility report JSON on stdout.
	var report bridge.CompatibilityReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal compatibility report: %v\nstdout=%s", err, stdout.String())
	}
	if !report.ReadyForDirectMigration || report.Summary.UnsupportedCount != 0 {
		t.Fatalf("unexpected compatibility report: %+v", report)
	}

	// Verify .rut output.
	rutBytes, err := os.ReadFile(outRut)
	if err != nil {
		t.Fatalf("read outRut: %v", err)
	}
	if !strings.Contains(string(rutBytes), "listen :8080") || !strings.Contains(string(rutBytes), `req.pathOnly == "/healthz"`) {
		t.Fatalf("unexpected .rut content:\n%s", string(rutBytes))
	}

	// Verify RUTE v1 and RUTH v1 outputs.
	epBytes, err := os.ReadFile(outEp)
	if err != nil {
		t.Fatalf("read outEp: %v", err)
	}
	epSnap, err := bridge.DecodeEndpointSnapshot(epBytes)
	if err != nil {
		t.Fatalf("DecodeEndpointSnapshot failed: %v", err)
	}
	if epSnap.Generation != 7 || len(epSnap.Groups) != 1 || epSnap.Groups[0].UpstreamID != 0 || len(epSnap.Endpoints) != 2 {
		t.Fatalf("unexpected endpoint snapshot: %+v", epSnap)
	}

	frameBytes, err := os.ReadFile(outFrame)
	if err != nil {
		t.Fatalf("read outFrame: %v", err)
	}
	hdr, payload, err := bridge.DecodeControlFrame(frameBytes)
	if err != nil {
		t.Fatalf("DecodeControlFrame failed: %v", err)
	}
	if hdr.Op != bridge.ControlOpApplyEndpointSnapshot || hdr.Generation != 7 || !bytes.Equal(payload, epBytes) {
		t.Fatalf("control frame mismatch: hdr=%+v", hdr)
	}
}

func TestCLIFailClosedAndHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("expected --help exit 0, got %d", code)
	}

	dir := t.TempDir()
	badPath := filepath.Join(dir, "bad.json")
	outRut := filepath.Join(dir, "routes.rut")
	if err := os.WriteFile(badPath, []byte(`{"listeners":[{"name":"tls","port":443,"tls":true}]}`), 0o644); err != nil {
		t.Fatalf("write bad input: %v", err)
	}

	// Translation must fail closed with non-zero exit code.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--input", badPath, "--out-rut", outRut}, &stdout, &stderr); code == 0 {
		t.Fatalf("expected non-zero exit code on TLS listener, got 0")
	}
	if _, err := os.Stat(outRut); !os.IsNotExist(err) {
		t.Fatalf("expected no output file created on fail-closed error")
	}

	// Analyze-only mode reports unsupported TLS listener cleanly as JSON.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--input", badPath, "--analyze"}, &stdout, &stderr); code != 0 {
		t.Fatalf("expected analyze-only exit 0, got %d (stderr=%s)", code, stderr.String())
	}
	var report bridge.CompatibilityReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if report.ReadyForDirectMigration || report.Summary.UnsupportedCount == 0 {
		t.Fatalf("expected unsupported finding in report: %+v", report)
	}
}

func TestCLIEndpointsOnlyBypassesStaticRutLimits(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "large-dual-stack.json")
	outEp := filepath.Join(dir, "endpoints.bin")
	outFrame := filepath.Join(dir, "frame.bin")

	// 9 IPv4 endpoints + 1 IPv6 endpoint (>8 static .rut limit and mixed-family)
	// must succeed when only --out-endpoints / --out-frame are requested.
	largeJSON := `{
  "version_info": "v10",
  "clusters": [{ "name": "large_pool", "type": "EDS" }],
  "endpoints": [{
    "cluster_name": "large_pool",
    "endpoints": [{
      "zone": "us-east-1a",
      "lb_endpoints": [
        { "address": "10.0.0.1", "port": 8080, "health_status": "HEALTHY" },
        { "address": "10.0.0.2", "port": 8080, "health_status": "HEALTHY" },
        { "address": "10.0.0.3", "port": 8080, "health_status": "HEALTHY" },
        { "address": "10.0.0.4", "port": 8080, "health_status": "HEALTHY" },
        { "address": "10.0.0.5", "port": 8080, "health_status": "HEALTHY" },
        { "address": "10.0.0.6", "port": 8080, "health_status": "HEALTHY" },
        { "address": "10.0.0.7", "port": 8080, "health_status": "HEALTHY" },
        { "address": "10.0.0.8", "port": 8080, "health_status": "HEALTHY" },
        { "address": "10.0.0.9", "port": 8080, "health_status": "HEALTHY" },
        { "address": "2001:db8::1", "port": 8080, "health_status": "HEALTHY" }
      ]
    }]
  }]
}`
	if err := os.WriteFile(inPath, []byte(largeJSON), 0o644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--input", inPath,
		"--out-endpoints", outEp,
		"--out-frame", outFrame,
		"--generation", "10",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected endpoints-only exit 0, got %d (stderr=%s)", code, stderr.String())
	}

	epBytes, err := os.ReadFile(outEp)
	if err != nil {
		t.Fatalf("read outEp: %v", err)
	}
	epSnap, err := bridge.DecodeEndpointSnapshot(epBytes)
	if err != nil {
		t.Fatalf("DecodeEndpointSnapshot failed: %v", err)
	}
	if epSnap.Generation != 10 || len(epSnap.Groups) != 1 || epSnap.Groups[0].UpstreamID != 0 || len(epSnap.Endpoints) != 10 {
		t.Fatalf("unexpected decoded endpoint snapshot: %+v", epSnap)
	}

	frameBytes, err := os.ReadFile(outFrame)
	if err != nil {
		t.Fatalf("read outFrame: %v", err)
	}
	hdr, payload, err := bridge.DecodeControlFrame(frameBytes)
	if err != nil {
		t.Fatalf("DecodeControlFrame failed: %v", err)
	}
	if hdr.Op != bridge.ControlOpApplyEndpointSnapshot || hdr.Generation != 10 || !bytes.Equal(payload, epBytes) {
		t.Fatalf("control frame mismatch: hdr=%+v", hdr)
	}
}
