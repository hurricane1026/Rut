package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunPreservesExistingOutputsWhenEndpointSnapshotFails(t *testing.T) {
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "snapshot.json")
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")
	outStatus := filepath.Join(dir, "status.json")

	const (
		prevRut       = "// previous routes\n"
		prevEndpoints = "previous-endpoints"
		prevStatus    = "{\"prev\":true}\n"
	)
	if err := os.WriteFile(outRut, []byte(prevRut), 0o644); err != nil {
		t.Fatalf("write prevRut: %v", err)
	}
	if err := os.WriteFile(outEndpoints, []byte(prevEndpoints), 0o644); err != nil {
		t.Fatalf("write prevEndpoints: %v", err)
	}
	if err := os.WriteFile(outStatus, []byte(prevStatus), 0o644); err != nil {
		t.Fatalf("write prevStatus: %v", err)
	}

	// EndpointSlice has one valid IPv4 address and one malformed address:
	// Translate succeeds (skipping malformed address), while BuildEndpointSnapshotWithServices fails.
	badInput := `{
		"services": [
			{"metadata": {"name": "api", "namespace": "default"}, "spec": {"ports": [{"port": 8080}]}}
		],
		"endpointSlices": [
			{
				"metadata": {"name": "api-slice", "namespace": "default", "labels": {"kubernetes.io/service-name": "api"}},
				"addressType": "IPv4",
				"ports": [{"port": 8080}],
				"endpoints": [{"addresses": ["10.0.0.1", "not-an-ip"], "conditions": {"ready": true}}]
			}
		],
		"httpRoutes": [
			{
				"metadata": {"name": "api", "namespace": "default"},
				"spec": {"rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]}
			}
		]
	}`
	if err := os.WriteFile(inputPath, []byte(badInput), 0o644); err != nil {
		t.Fatalf("write badInput: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--input", inputPath,
		"--out-rut", outRut,
		"--out-endpoints", outEndpoints,
		"--out-status", outStatus,
		"--generation", "2",
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit code 1, got %d (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "build endpoint snapshot") {
		t.Fatalf("expected build endpoint snapshot error in stderr, got: %s", stderr.String())
	}

	for path, want := range map[string]string{
		outRut:       prevRut,
		outEndpoints: prevEndpoints,
		outStatus:    prevStatus,
	} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if string(got) != want {
			t.Fatalf("file %s was modified despite failed run: got=%q want=%q", path, string(got), want)
		}
	}
}
