package controller

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/snapshot"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/uds"
)

type programOpRecord struct {
	op  snapshot.ControlOp
	gen uint64
}

type mockHotloadServer struct {
	sockPath string

	mu            sync.Mutex
	activeGen     uint64
	pushedGens    []uint64
	lastEndpoints *snapshot.EndpointSnapshot
	forceNack     bool
	nackStatus    uint16
	dropAckOnce   bool

	// Slow-path program hotload state mirroring LiveProgramHotload in src/main.cc.
	activeProgGen      uint64
	hasPrepared        bool
	preparedGen        uint64
	preparedArtifact   []byte
	activeArtifact     []byte
	progOps            []programOpRecord
	allOps             []programOpRecord
	committedProgGen   []uint64
	forcePrepareNack   bool
	prepareNackCode    uint16
	forceCommitNack    bool
	commitNackCode     uint16
	dropPrepareAckOnce bool
	dropCommitAckOnce  bool
	failRollbackOnce   bool
}

func newMockHotloadServer(t *testing.T) *mockHotloadServer {
	t.Helper()
	// Use a short temp dir independent of t.Name() so subtests never exceed
	// Linux/macOS sockaddr_un.sun_path length limits (108/104 bytes).
	dir, err := os.MkdirTemp("", "rut-uds-*")
	if err != nil {
		t.Fatalf("mkdtemp for uds socket: %v", err)
	}
	sockPath := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	srv := &mockHotloadServer{
		sockPath:   sockPath,
		nackStatus: uds.StatusBusyRetiredFull,
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
	})

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleConn(conn)
		}
	}()
	return srv
}

func (s *mockHotloadServer) handleConn(conn net.Conn) {
	defer conn.Close()
	var hdrBuf [snapshot.HotloadFrameHeaderSize]byte
	if _, err := io.ReadFull(conn, hdrBuf[:]); err != nil {
		return
	}
	payloadLen := binary.BigEndian.Uint32(hdrBuf[20:24])
	if payloadLen > uds.MaxPayloadBytes {
		s.sendResp(conn, snapshot.ControlOpNack, uds.StatusOversizedPayload, 0)
		return
	}
	full := make([]byte, snapshot.HotloadFrameHeaderSize+int(payloadLen))
	copy(full[:snapshot.HotloadFrameHeaderSize], hdrBuf[:])
	if payloadLen > 0 {
		if _, err := io.ReadFull(conn, full[snapshot.HotloadFrameHeaderSize:]); err != nil {
			return
		}
	}
	reqHdr, payload, err := snapshot.DecodeControlFrame(full)
	if err != nil {
		s.sendResp(conn, snapshot.ControlOpNack, uds.StatusMalformedFrame, 0)
		return
	}
	if reqHdr.Op == snapshot.ControlOpPrepareProgram ||
		reqHdr.Op == snapshot.ControlOpCommit ||
		reqHdr.Op == snapshot.ControlOpRollback {
		s.handleProgramOp(conn, reqHdr, payload)
		return
	}
	if reqHdr.Op != snapshot.ControlOpApplyEndpointSnapshot {
		s.sendResp(conn, snapshot.ControlOpNack, uds.StatusUnsupportedOp, reqHdr.Generation)
		return
	}
	epSnap, err := snapshot.DecodeEndpointSnapshot(payload)
	if err != nil {
		s.sendResp(conn, snapshot.ControlOpNack, uds.StatusInvalidSnapshot, reqHdr.Generation)
		return
	}
	if reqHdr.Generation == 0 || epSnap.Generation != reqHdr.Generation {
		s.sendResp(conn, snapshot.ControlOpNack, uds.StatusGenerationMismatch, reqHdr.Generation)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.forceNack {
		s.sendResp(conn, snapshot.ControlOpNack, s.nackStatus, reqHdr.Generation)
		return
	}
	if reqHdr.Generation <= s.activeGen {
		s.sendResp(conn, snapshot.ControlOpNack, uds.StatusNonMonotonicGeneration, reqHdr.Generation)
		return
	}
	s.activeGen = reqHdr.Generation
	s.pushedGens = append(s.pushedGens, reqHdr.Generation)
	s.allOps = append(s.allOps, programOpRecord{op: reqHdr.Op, gen: reqHdr.Generation})
	s.lastEndpoints = epSnap
	if s.dropAckOnce {
		s.dropAckOnce = false
		return
	}
	s.sendResp(conn, snapshot.ControlOpAck, uds.StatusOk, reqHdr.Generation)
}

func (s *mockHotloadServer) handleProgramOp(conn net.Conn, reqHdr snapshot.ControlHeader, payload []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.progOps = append(s.progOps, programOpRecord{op: reqHdr.Op, gen: reqHdr.Generation})
	s.allOps = append(s.allOps, programOpRecord{op: reqHdr.Op, gen: reqHdr.Generation})

	switch reqHdr.Op {
	case snapshot.ControlOpPrepareProgram:
		if reqHdr.Generation == 0 || reqHdr.Generation <= s.activeProgGen {
			s.sendResp(conn, snapshot.ControlOpNack, uds.StatusNonMonotonicGeneration, reqHdr.Generation)
			return
		}
		if len(payload) == 0 {
			s.sendResp(conn, snapshot.ControlOpNack, uds.StatusInvalidSnapshot, reqHdr.Generation)
			return
		}
		if s.hasPrepared {
			s.sendResp(conn, snapshot.ControlOpNack, uds.StatusTransactionInFlight, reqHdr.Generation)
			return
		}
		if s.forcePrepareNack {
			s.sendResp(conn, snapshot.ControlOpNack, s.prepareNackCode, reqHdr.Generation)
			return
		}
		s.hasPrepared = true
		s.preparedGen = reqHdr.Generation
		s.preparedArtifact = append([]byte(nil), payload...)
		if s.dropPrepareAckOnce {
			s.dropPrepareAckOnce = false
			return
		}
		s.sendResp(conn, snapshot.ControlOpAck, uds.StatusOk, reqHdr.Generation)

	case snapshot.ControlOpCommit:
		if len(payload) != 0 {
			s.sendResp(conn, snapshot.ControlOpNack, uds.StatusInvalidSnapshot, reqHdr.Generation)
			return
		}
		if !s.hasPrepared {
			s.sendResp(conn, snapshot.ControlOpNack, uds.StatusNoPreparedCandidate, reqHdr.Generation)
			return
		}
		if reqHdr.Generation != 0 && reqHdr.Generation != s.preparedGen {
			s.sendResp(conn, snapshot.ControlOpNack, uds.StatusGenerationMismatch, reqHdr.Generation)
			return
		}
		if s.forceCommitNack {
			// Leave hasPrepared=true when simulating begin_commit failure so
			// best-effort RollbackProgram cleans up the staged candidate.
			s.sendResp(conn, snapshot.ControlOpNack, s.commitNackCode, reqHdr.Generation)
			return
		}
		s.activeProgGen = s.preparedGen
		s.activeArtifact = append([]byte(nil), s.preparedArtifact...)
		s.committedProgGen = append(s.committedProgGen, s.preparedGen)
		s.hasPrepared = false
		s.preparedGen = 0
		s.preparedArtifact = nil
		if s.dropCommitAckOnce {
			s.dropCommitAckOnce = false
			return
		}
		s.sendResp(conn, snapshot.ControlOpAck, uds.StatusOk, reqHdr.Generation)

	case snapshot.ControlOpRollback:
		if len(payload) != 0 {
			s.sendResp(conn, snapshot.ControlOpNack, uds.StatusInvalidSnapshot, reqHdr.Generation)
			return
		}
		if s.failRollbackOnce {
			s.failRollbackOnce = false
			return
		}
		if !s.hasPrepared {
			s.sendResp(conn, snapshot.ControlOpNack, uds.StatusNoPreparedCandidate, reqHdr.Generation)
			return
		}
		if reqHdr.Generation != 0 && reqHdr.Generation != s.preparedGen {
			s.sendResp(conn, snapshot.ControlOpNack, uds.StatusGenerationMismatch, reqHdr.Generation)
			return
		}
		s.hasPrepared = false
		s.preparedGen = 0
		s.preparedArtifact = nil
		if s.dropCommitAckOnce {
			s.dropCommitAckOnce = false
			return
		}
		s.sendResp(conn, snapshot.ControlOpAck, uds.StatusOk, reqHdr.Generation)
	}
}

func (s *mockHotloadServer) programStats() (uint64, []uint64, []programOpRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	commits := append([]uint64(nil), s.committedProgGen...)
	ops := append([]programOpRecord(nil), s.progOps...)
	return s.activeProgGen, commits, ops, s.hasPrepared
}

func (s *mockHotloadServer) recordedAllOps() []programOpRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]programOpRecord(nil), s.allOps...)
}

func (s *mockHotloadServer) setForcePrepareNack(v bool, code uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forcePrepareNack = v
	s.prepareNackCode = code
}

func (s *mockHotloadServer) setForceCommitNack(v bool, code uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forceCommitNack = v
	s.commitNackCode = code
}

func (s *mockHotloadServer) sendResp(conn net.Conn, op snapshot.ControlOp, status uint16, gen uint64) {
	resp, err := snapshot.EncodeControlFrame(op, status, gen, nil)
	if err != nil {
		return
	}
	_, _ = conn.Write(resp)
}

func (s *mockHotloadServer) setForceNack(v bool, status uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forceNack = v
	s.nackStatus = status
}

func (s *mockHotloadServer) snapshotStats() (uint64, []uint64, *snapshot.EndpointSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	gens := append([]uint64(nil), s.pushedGens...)
	return s.activeGen, gens, s.lastEndpoints
}

func sampleSnapshotJSON(endpointIP string) []byte {
	return []byte(`{
  "gateways": [
    {
      "metadata": { "name": "edge", "namespace": "default" },
      "spec": {
        "gatewayClassName": "rut",
        "listeners": [
          { "name": "http", "port": 8080, "protocol": "HTTP" }
        ]
      }
    }
  ],
  "httpRoutes": [
    {
      "metadata": { "name": "api", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [
          {
            "matches": [{ "path": { "type": "PathPrefix", "value": "/api" } }],
            "backendRefs": [{ "name": "api-svc", "port": 80 }]
          }
        ]
      }
    }
  ],
  "services": [
    {
      "metadata": { "name": "api-svc", "namespace": "default" },
      "spec": {
        "ports": [{ "port": 80, "targetPort": 8080, "protocol": "TCP" }]
      }
    }
  ],
  "endpointSlices": [
    {
      "metadata": {
        "name": "api-svc-1",
        "namespace": "default",
        "labels": { "kubernetes.io/service-name": "api-svc" }
      },
      "addressType": "IPv4",
      "ports": [{ "port": 8080, "protocol": "TCP" }],
      "endpoints": [
        { "addresses": ["` + endpointIP + `"], "conditions": { "ready": true } }
      ]
    }
  ]
}`)
}

func httpGet(t *testing.T, handler http.Handler, path string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestReconcilerEndToEndFailClosedAndProbes(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")
	srv := newMockHotloadServer(t)

	rec := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
	})
	handler := rec.HealthHandler()

	// Before first reconcile: /healthz=200, /readyz=503.
	if code, _ := httpGet(t, handler, "/healthz"); code != http.StatusOK {
		t.Fatalf("/healthz before reconcile = %d, want 200", code)
	}
	if code, _ := httpGet(t, handler, "/readyz"); code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz before reconcile = %d, want 503", code)
	}

	// 1. First reconcile writes atomic .rut + endpoints.bin + pushes gen 1 over UDS.
	snap1 := sampleSnapshotJSON("10.0.0.1")
	res1, err := rec.ReconcileOnce(context.Background(), snap1)
	if err != nil {
		t.Fatalf("first ReconcileOnce failed: %v", err)
	}
	if !res1.Changed || res1.Generation != 1 || !res1.UdsPushed {
		t.Fatalf("unexpected first result: %+v", res1)
	}

	// Verify /readyz flipped from 503 -> 200.
	if code, _ := httpGet(t, handler, "/readyz"); code != http.StatusOK {
		t.Fatalf("/readyz after first reconcile = %d, want 200", code)
	}

	// Verify atomic outputs on disk.
	rutBytes1, err := os.ReadFile(outRut)
	if err != nil || !strings.Contains(string(rutBytes1), "10.0.0.1:8080") {
		t.Fatalf("unexpected .rut output (err=%v): %s", err, string(rutBytes1))
	}
	epBytes1, err := os.ReadFile(outEndpoints)
	if err != nil {
		t.Fatalf("read endpoints.bin: %v", err)
	}
	epDecoded1, err := snapshot.DecodeEndpointSnapshot(epBytes1)
	if err != nil || epDecoded1.Generation != 1 || len(epDecoded1.Endpoints) != 1 {
		t.Fatalf("unexpected endpoints.bin (err=%v): %+v", err, epDecoded1)
	}

	// 2. Identical snapshot is a no-op (generation stays 1, no duplicate UDS push).
	resDup, err := rec.ReconcileOnce(context.Background(), snap1)
	if err != nil {
		t.Fatalf("duplicate ReconcileOnce failed: %v", err)
	}
	if resDup.Changed || resDup.Generation != 1 || resDup.UdsPushed {
		t.Fatalf("expected no-op on identical snapshot, got %+v", resDup)
	}
	_, gens, _ := srv.snapshotStats()
	if len(gens) != 1 {
		t.Fatalf("expected 1 UDS push after identical snapshot, got %v", gens)
	}

	// 3. Updated snapshot bumps to gen 2 and pushes over UDS.
	snap2 := sampleSnapshotJSON("10.0.0.2")
	res2, err := rec.ReconcileOnce(context.Background(), snap2)
	if err != nil {
		t.Fatalf("second ReconcileOnce failed: %v", err)
	}
	if !res2.Changed || res2.Generation != 2 || !res2.UdsPushed {
		t.Fatalf("unexpected second result: %+v", res2)
	}
	stAfter2 := rec.Status()
	if stAfter2.LastAppliedGeneration != 2 {
		t.Fatalf("LastAppliedGeneration = %d, want 2", stAfter2.LastAppliedGeneration)
	}
	rutBytes2, err := os.ReadFile(outRut)
	if err != nil || !strings.Contains(string(rutBytes2), "10.0.0.2:8080") {
		t.Fatalf("unexpected updated .rut output (err=%v): %s", err, string(rutBytes2))
	}

	// 4. Invalid snapshot fails closed (preserves gen 2, hash, and disk outputs).
	if _, err := rec.ReconcileOnce(context.Background(), []byte(`{"unknownField": true}`)); err == nil {
		t.Fatal("expected error for invalid snapshot, got nil")
	}
	stAfterInvalid := rec.Status()
	if stAfterInvalid.LastAppliedGeneration != 2 || stAfterInvalid.LastSnapshotHash != stAfter2.LastSnapshotHash {
		t.Fatalf("invalid snapshot mutated state: got %+v, want gen=2 hash=%s", stAfterInvalid, stAfter2.LastSnapshotHash)
	}

	// 5. UDS Nack fails closed (preserves gen 2, hash, and disk outputs).
	srv.setForceNack(true, uds.StatusBusyRetiredFull)
	snap3 := sampleSnapshotJSON("10.0.0.3")
	if _, err := rec.ReconcileOnce(context.Background(), snap3); err == nil {
		t.Fatal("expected error on UDS Nack, got nil")
	}
	stAfterNack := rec.Status()
	if stAfterNack.LastAppliedGeneration != 2 || stAfterNack.LastSnapshotHash != stAfter2.LastSnapshotHash {
		t.Fatalf("UDS Nack mutated state: got %+v, want gen=2 hash=%s", stAfterNack, stAfter2.LastSnapshotHash)
	}
	rutAfterNack, err := os.ReadFile(outRut)
	if err != nil || string(rutAfterNack) != string(rutBytes2) {
		t.Fatalf("UDS Nack overwrote previous good .rut file")
	}

	// 6. Verify /metrics exposition.
	code, metricsBody := httpGet(t, handler, "/metrics")
	if code != http.StatusOK {
		t.Fatalf("/metrics status = %d, want 200", code)
	}
	wantMetrics := []string{
		"rut_gateway_reconciles_total 4",
		"rut_gateway_reconcile_errors_total 2",
		"rut_gateway_uds_pushes_total 3",
		"rut_gateway_uds_push_errors_total 1",
		"rut_gateway_last_applied_generation 2",
		"rut_gateway_ready 1",
	}
	for _, line := range wantMetrics {
		if !strings.Contains(metricsBody, line) {
			t.Errorf("/metrics missing %q\nfull output:\n%s", line, metricsBody)
		}
	}
}

func TestWatchFileDebounceCoalescing(t *testing.T) {
	dir := t.TempDir()
	snapPath := filepath.Join(dir, "snapshot.json")
	srv := newMockHotloadServer(t)

	if err := os.WriteFile(snapPath, sampleSnapshotJSON("10.1.0.1"), 0o644); err != nil {
		t.Fatalf("write initial snapshot: %v", err)
	}

	rec := NewReconciler(Config{
		SnapshotFile:  snapPath,
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
		PollInterval:  15 * time.Millisecond,
		Debounce:      90 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- rec.WatchFile(ctx)
	}()

	// Rapidly overwrite the file multiple times within the debounce window.
	time.Sleep(25 * time.Millisecond)
	if err := os.WriteFile(snapPath, sampleSnapshotJSON("10.1.0.2"), 0o644); err != nil {
		t.Fatalf("write update 2: %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	if err := os.WriteFile(snapPath, sampleSnapshotJSON("10.1.0.3"), 0o644); err != nil {
		t.Fatalf("write update 3: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rec.Status().Ready {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	<-done

	activeGen, gens, lastEp := srv.snapshotStats()
	if activeGen != 1 || len(gens) != 1 {
		t.Fatalf("expected debounced coalescing into 1 push (gen 1), got activeGen=%d gens=%v", activeGen, gens)
	}
	if lastEp == nil || len(lastEp.Endpoints) != 1 {
		t.Fatalf("unexpected pushed endpoints: %+v", lastEp)
	}
	wantAddr := [4]byte{10, 1, 0, 3}
	if [4]byte(lastEp.Endpoints[0].Addr[:4]) != wantAddr {
		t.Fatalf("expected coalesced final IP 10.1.0.3, got %v", lastEp.Endpoints[0].Addr[:4])
	}
}

func sampleSnapshotWithPathJSON(pathValue, endpointIP string) []byte {
	return []byte(`{
  "gateways": [
    {
      "metadata": { "name": "edge", "namespace": "default" },
      "spec": {
        "gatewayClassName": "rut",
        "listeners": [
          { "name": "http", "port": 8080, "protocol": "HTTP" }
        ]
      }
    }
  ],
  "httpRoutes": [
    {
      "metadata": { "name": "api", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [
          {
            "matches": [{ "path": { "type": "PathPrefix", "value": "` + pathValue + `" } }],
            "backendRefs": [{ "name": "api-svc", "port": 80 }]
          }
        ]
      }
    }
  ],
  "services": [
    {
      "metadata": { "name": "api-svc", "namespace": "default" },
      "spec": {
        "ports": [{ "port": 80, "targetPort": 8080, "protocol": "TCP" }]
      }
    }
  ],
  "endpointSlices": [
    {
      "metadata": {
        "name": "api-svc-1",
        "namespace": "default",
        "labels": { "kubernetes.io/service-name": "api-svc" }
      },
      "addressType": "IPv4",
      "ports": [{ "port": 8080, "protocol": "TCP" }],
      "endpoints": [
        { "addresses": ["` + endpointIP + `"], "conditions": { "ready": true } }
      ]
    }
  ]
}`)
}

func TestWatchFileRetriesAfterTransientUdsFailure(t *testing.T) {
	dir := t.TempDir()
	snapPath := filepath.Join(dir, "snapshot.json")
	srv := newMockHotloadServer(t)
	srv.setForceNack(true, uds.StatusBusyRetiredFull)

	if err := os.WriteFile(snapPath, sampleSnapshotJSON("10.2.0.1"), 0o644); err != nil {
		t.Fatalf("write snapshot: %v", err)
	}

	rec := NewReconciler(Config{
		SnapshotFile:  snapPath,
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
		PollInterval:  20 * time.Millisecond,
		Debounce:      10 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- rec.WatchFile(ctx)
	}()

	// Wait for at least one failed attempt while the server is Nacking.
	failDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(failDeadline) {
		if rec.Status().ReconcileErrorsTotal >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if rec.Status().ReconcileErrorsTotal == 0 {
		t.Fatal("expected at least one reconcile error while UDS server Nacks")
	}
	if rec.Status().Ready {
		t.Fatal("expected reconciler to remain not ready during Nack")
	}

	// Clear Nack WITHOUT changing the snapshot file; WatchFile must retry and succeed.
	srv.setForceNack(false, uds.StatusOk)
	readyDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(readyDeadline) {
		if rec.Status().Ready {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	<-done

	st := rec.Status()
	if !st.Ready || st.LastAppliedGeneration != 1 {
		t.Fatalf("expected WatchFile retry to succeed with gen 1, got %+v", st)
	}
}

func TestGenerationRecoveryFromExistingEndpointsBinAndNonMonotonicNack(t *testing.T) {
	dir := t.TempDir()
	outEndpoints := filepath.Join(dir, "endpoints.bin")
	srv := newMockHotloadServer(t)

	// 1. Seed disk with generation 10 via an offline reconciler (like initContainer).
	bootstrapRec := NewReconciler(Config{
		OutEndpointsPath: outEndpoints,
	})
	// Advance mock server to gen 10 as well.
	srv.mu.Lock()
	srv.activeGen = 10
	srv.mu.Unlock()
	epSnap, err := snapshot.BuildEndpointSnapshot(10, nil, nil, nil)
	if err != nil {
		t.Fatalf("build seed snapshot: %v", err)
	}
	seedBytes, err := snapshot.EncodeEndpointSnapshot(epSnap)
	if err != nil {
		t.Fatalf("encode seed snapshot: %v", err)
	}
	if err := snapshot.WriteAtomicSnapshot(outEndpoints, seedBytes); err != nil {
		t.Fatalf("write seed endpoints.bin: %v", err)
	}
	_ = bootstrapRec

	// Restarted controller with OutEndpointsPath must start at generation 11.
	restarted := NewReconciler(Config{
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
	})
	res, err := restarted.ReconcileOnce(context.Background(), sampleSnapshotJSON("10.3.0.1"))
	if err != nil {
		t.Fatalf("restarted ReconcileOnce failed: %v", err)
	}
	if res.Generation != 11 {
		t.Fatalf("restarted generation = %d, want 11", res.Generation)
	}

	// 2. Restarted controller WITHOUT persisted endpoints.bin against a server
	// already at generation 11: first push gets NonMonotonicGeneration Nack,
	// bumps generation floor, and second attempt recovers above 11.
	stateless := NewReconciler(Config{
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
	})
	if _, err := stateless.ReconcileOnce(context.Background(), sampleSnapshotJSON("10.3.0.2")); err == nil {
		t.Fatal("expected first push from stateless controller to fail with NonMonotonicGeneration")
	}
	resRecovered, err := stateless.ReconcileOnce(context.Background(), sampleSnapshotJSON("10.3.0.2"))
	if err != nil {
		t.Fatalf("recovery ReconcileOnce failed: %v", err)
	}
	if resRecovered.Generation <= 11 {
		t.Fatalf("recovered generation = %d, want > 11", resRecovered.Generation)
	}
}

func TestPreserveAckedGenerationAcrossOutputWriteFailure(t *testing.T) {
	dir := t.TempDir()
	// Make OutEndpointsPath a directory so WriteAtomicSnapshot rename fails.
	badOutPath := filepath.Join(dir, "endpoints-is-a-dir")
	if err := os.Mkdir(badOutPath, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	srv := newMockHotloadServer(t)

	rec := NewReconciler(Config{
		OutEndpointsPath: badOutPath,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
	})

	snap1 := sampleSnapshotJSON("10.4.0.1")
	if _, err := rec.ReconcileOnce(context.Background(), snap1); err == nil {
		t.Fatal("expected write failure when OutEndpointsPath is a directory")
	}

	stAfterErr := rec.Status()
	if stAfterErr.LastPushedGeneration != 1 {
		t.Fatalf("LastPushedGeneration = %d, want 1", stAfterErr.LastPushedGeneration)
	}
	if stAfterErr.LastAppliedGeneration != 0 || stAfterErr.Ready {
		t.Fatalf("expected unapplied state after disk write failure, got %+v", stAfterErr)
	}

	// Fix the destination path and retry the exact same snapshot: should NOT
	// re-push over UDS, and should complete disk write at generation 1.
	if err := os.Remove(badOutPath); err != nil {
		t.Fatalf("remove dir: %v", err)
	}
	res, err := rec.ReconcileOnce(context.Background(), snap1)
	if err != nil {
		t.Fatalf("retry after fixing output path failed: %v", err)
	}
	if res.Generation != 1 || res.UdsPushed {
		t.Fatalf("expected retry to reuse acked gen 1 without re-pushing, got %+v", res)
	}
	_, gens, _ := srv.snapshotStats()
	if len(gens) != 1 || gens[0] != 1 {
		t.Fatalf("expected exactly 1 UDS push [1], got %v", gens)
	}
}

func TestFailClosedOnRouteProgramChangeInLiveUdsMode(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")
	srv := newMockHotloadServer(t)

	rec := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
	})

	// Initial bootstrap reconcile succeeds.
	snap1 := sampleSnapshotWithPathJSON("/api", "10.5.0.1")
	if _, err := rec.ReconcileOnce(context.Background(), snap1); err != nil {
		t.Fatalf("initial reconcile failed: %v", err)
	}
	rutBefore, err := os.ReadFile(outRut)
	if err != nil {
		t.Fatalf("read initial routes.rut: %v", err)
	}

	// Pure EndpointSlice IP update (same route program) succeeds over UDS.
	snap2 := sampleSnapshotWithPathJSON("/api", "10.5.0.2")
	res2, err := rec.ReconcileOnce(context.Background(), snap2)
	if err != nil {
		t.Fatalf("pure endpoint update failed: %v", err)
	}
	if res2.Generation != 2 || !res2.UdsPushed {
		t.Fatalf("unexpected pure endpoint update result: %+v", res2)
	}
	rutAfterEP, err := os.ReadFile(outRut)
	if err != nil {
		t.Fatalf("read updated routes.rut: %v", err)
	}
	_ = rutBefore

	// Changing route path changes the .rut program -> must fail closed!
	snapRouteChange := sampleSnapshotWithPathJSON("/v2", "10.5.0.3")
	_, err = rec.ReconcileOnce(context.Background(), snapRouteChange)
	if err == nil || !strings.Contains(err.Error(), ErrRouteReloadUnsupported.Error()) {
		t.Fatalf("expected ErrRouteReloadUnsupported, got %v", err)
	}

	// Verify state and disk files were NOT mutated and no UDS push occurred.
	st := rec.Status()
	if st.LastAppliedGeneration != 2 {
		t.Fatalf("LastAppliedGeneration = %d, want 2", st.LastAppliedGeneration)
	}
	_, gens, _ := srv.snapshotStats()
	if len(gens) != 2 {
		t.Fatalf("expected no UDS push on route-program change, got gens=%v", gens)
	}
	rutAfterReject, err := os.ReadFile(outRut)
	if err != nil || string(rutAfterReject) != string(rutAfterEP) {
		t.Fatalf("routes.rut was overwritten despite ErrRouteReloadUnsupported")
	}
}

func TestRollbackAfterPartialUdsAckAndDiskWriteFailure(t *testing.T) {
	dir := t.TempDir()
	outEndpoints := filepath.Join(dir, "endpoints.bin")
	srv := newMockHotloadServer(t)

	rec := NewReconciler(Config{
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
	})

	// 1. Apply snapshot A cleanly (gen 1).
	snapA := sampleSnapshotJSON("10.6.0.1")
	resA, err := rec.ReconcileOnce(context.Background(), snapA)
	if err != nil {
		t.Fatalf("apply A failed: %v", err)
	}
	if resA.Generation != 1 || !resA.UdsPushed {
		t.Fatalf("unexpected A result: %+v", resA)
	}

	// 2. Replace outEndpoints with a directory so disk write fails after UDS Ack for B (gen 2).
	if err := os.Remove(outEndpoints); err != nil {
		t.Fatalf("remove endpoints.bin: %v", err)
	}
	if err := os.Mkdir(outEndpoints, 0o755); err != nil {
		t.Fatalf("mkdir endpoints.bin: %v", err)
	}
	snapB := sampleSnapshotJSON("10.6.0.2")
	if _, err := rec.ReconcileOnce(context.Background(), snapB); err == nil {
		t.Fatal("expected disk write failure for B")
	}
	stDiverged := rec.Status()
	if stDiverged.LastAppliedGeneration != 1 || stDiverged.LastPushedGeneration != 2 {
		t.Fatalf("expected diverged state (applied=1, pushed=2), got %+v", stDiverged)
	}

	// 3. Fix disk path and roll back input to A: must NOT be treated as a no-op!
	// Must push A at gen 3 over UDS so live runtime converges back to A.
	if err := os.Remove(outEndpoints); err != nil {
		t.Fatalf("remove dir: %v", err)
	}
	resRollback, err := rec.ReconcileOnce(context.Background(), snapA)
	if err != nil {
		t.Fatalf("rollback to A failed: %v", err)
	}
	if !resRollback.Changed || resRollback.Generation != 3 || !resRollback.UdsPushed {
		t.Fatalf("expected rollback to push gen 3, got %+v", resRollback)
	}

	activeGen, gens, lastEp := srv.snapshotStats()
	if activeGen != 3 || len(gens) != 3 || gens[0] != 1 || gens[1] != 2 || gens[2] != 3 {
		t.Fatalf("expected UDS pushes [1 2 3], got activeGen=%d gens=%v", activeGen, gens)
	}
	if lastEp == nil || len(lastEp.Endpoints) != 1 || [4]byte(lastEp.Endpoints[0].Addr[:4]) != [4]byte{10, 6, 0, 1} {
		t.Fatalf("expected runtime to converge back to A (10.6.0.1), got %+v", lastEp)
	}
	stConverged := rec.Status()
	if stConverged.LastAppliedGeneration != 3 || stConverged.LastPushedGeneration != 3 {
		t.Fatalf("expected converged state (applied=3, pushed=3), got %+v", stConverged)
	}
}

func TestUncertainUdsPushInvalidatesDeduplicationAndConvergesRollback(t *testing.T) {
	srv := newMockHotloadServer(t)
	rec := NewReconciler(Config{
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
	})

	// 1. Apply snapshot A cleanly (gen 1).
	snapA := sampleSnapshotJSON("10.7.0.1")
	resA, err := rec.ReconcileOnce(context.Background(), snapA)
	if err != nil {
		t.Fatalf("apply A failed: %v", err)
	}
	if resA.Generation != 1 || !resA.UdsPushed {
		t.Fatalf("unexpected A result: %+v", resA)
	}

	// 2. Server publishes B (gen 2) then drops connection without sending Ack.
	srv.mu.Lock()
	srv.dropAckOnce = true
	srv.mu.Unlock()
	snapB := sampleSnapshotJSON("10.7.0.2")
	if _, err := rec.ReconcileOnce(context.Background(), snapB); err == nil {
		t.Fatal("expected transport error when server drops Ack")
	}

	// 3. Input reverts to A: must NOT be treated as a no-op! Must push A at gen 3
	// so the live server converges back from B (gen 2) to A (gen 3).
	resRollback, err := rec.ReconcileOnce(context.Background(), snapA)
	if err != nil {
		t.Fatalf("rollback to A after uncertain push failed: %v", err)
	}
	if !resRollback.Changed || resRollback.Generation != 3 || !resRollback.UdsPushed {
		t.Fatalf("expected rollback push at gen 3, got %+v", resRollback)
	}

	activeGen, gens, lastEp := srv.snapshotStats()
	if activeGen != 3 || len(gens) != 3 || gens[0] != 1 || gens[1] != 2 || gens[2] != 3 {
		t.Fatalf("expected server pushes [1 2 3], got activeGen=%d gens=%v", activeGen, gens)
	}
	if lastEp == nil || len(lastEp.Endpoints) != 1 || [4]byte(lastEp.Endpoints[0].Addr[:4]) != [4]byte{10, 7, 0, 1} {
		t.Fatalf("expected server to converge back to A (10.7.0.1), got %+v", lastEp)
	}

	// 4. Subsequent identical A is once again a no-op after Ack cleared uncertainty.
	resNoop, err := rec.ReconcileOnce(context.Background(), snapA)
	if err != nil {
		t.Fatalf("post-recovery no-op failed: %v", err)
	}
	if resNoop.Changed || resNoop.Generation != 3 || resNoop.UdsPushed {
		t.Fatalf("expected no-op after recovery, got %+v", resNoop)
	}
}

func sampleSnapshotWithReadyJSON(pathValue, endpointIP string, ready bool) []byte {
	readyStr := "false"
	if ready {
		readyStr = "true"
	}
	return []byte(`{
  "gateways": [
    {
      "metadata": { "name": "edge", "namespace": "default" },
      "spec": {
        "gatewayClassName": "rut",
        "listeners": [
          { "name": "http", "port": 8080, "protocol": "HTTP" }
        ]
      }
    }
  ],
  "httpRoutes": [
    {
      "metadata": { "name": "api", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [
          {
            "matches": [{ "path": { "type": "PathPrefix", "value": "` + pathValue + `" } }],
            "backendRefs": [{ "name": "api-svc", "port": 80 }]
          }
        ]
      }
    }
  ],
  "services": [
    {
      "metadata": { "name": "api-svc", "namespace": "default" },
      "spec": {
        "ports": [{ "port": 80, "targetPort": 8080, "protocol": "TCP" }]
      }
    }
  ],
  "endpointSlices": [
    {
      "metadata": {
        "name": "api-svc-1",
        "namespace": "default",
        "labels": { "kubernetes.io/service-name": "api-svc" }
      },
      "addressType": "IPv4",
      "ports": [{ "port": 8080, "protocol": "TCP" }],
      "endpoints": [
        { "addresses": ["` + endpointIP + `"], "conditions": { "ready": ` + readyStr + ` } }
      ]
    }
  ]
}`)
}

func TestEndpointOnlyDrainToZeroAndRecoverInLiveUdsMode(t *testing.T) {
	srv := newMockHotloadServer(t)
	rec := NewReconciler(Config{
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
	})

	// 1. Start with 1 ready endpoint (gen 1).
	res1, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithReadyJSON("/api", "10.8.0.1", true))
	if err != nil {
		t.Fatalf("gen 1 failed: %v", err)
	}
	if res1.Generation != 1 || res1.EndpointCount != 1 || !res1.UdsPushed {
		t.Fatalf("unexpected gen 1 result: %+v", res1)
	}

	// 2. Drain last endpoint (ready=false -> 0 ready endpoints): must push gen 2
	// cleanly over UDS without triggering ErrRouteReloadUnsupported!
	res2, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithReadyJSON("/api", "10.8.0.1", false))
	if err != nil {
		t.Fatalf("drain to 0 endpoints failed: %v", err)
	}
	if res2.Generation != 2 || res2.EndpointCount != 0 || !res2.UdsPushed {
		t.Fatalf("unexpected gen 2 drain result: %+v", res2)
	}
	_, _, epAfterDrain := srv.snapshotStats()
	if epAfterDrain == nil || len(epAfterDrain.Groups) != 1 || epAfterDrain.Groups[0].Count != 0 || len(epAfterDrain.Endpoints) != 0 {
		t.Fatalf("expected empty endpoint group on server after drain, got %+v", epAfterDrain)
	}

	// 3. Scale back up (0 -> 1 ready endpoint): must push gen 3 cleanly!
	res3, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithReadyJSON("/api", "10.8.0.2", true))
	if err != nil {
		t.Fatalf("scale 0 -> 1 failed: %v", err)
	}
	if res3.Generation != 3 || res3.EndpointCount != 1 || !res3.UdsPushed {
		t.Fatalf("unexpected gen 3 scale-up result: %+v", res3)
	}

	// 4. Changing HTTPRoute path still fails closed with ErrRouteReloadUnsupported.
	_, err = rec.ReconcileOnce(context.Background(), sampleSnapshotWithReadyJSON("/v2", "10.8.0.2", true))
	if err == nil || !strings.Contains(err.Error(), ErrRouteReloadUnsupported.Error()) {
		t.Fatalf("expected ErrRouteReloadUnsupported on route change, got %v", err)
	}
}

func TestFileModeRollbackAfterPartialArtifactWrite(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")

	// File-only mode (UdsSocketPath == "").
	rec := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
	})

	// 1. Apply snapshot A cleanly (gen 1).
	snapA := sampleSnapshotJSON("10.9.0.1")
	resA, err := rec.ReconcileOnce(context.Background(), snapA)
	if err != nil {
		t.Fatalf("apply A failed: %v", err)
	}
	if !resA.Changed || resA.Generation != 1 {
		t.Fatalf("unexpected A result: %+v", resA)
	}

	// 2. Replace outEndpoints with a directory so B writes routes.rut then fails endpoints.bin.
	if err := os.Remove(outEndpoints); err != nil {
		t.Fatalf("remove endpoints.bin: %v", err)
	}
	if err := os.Mkdir(outEndpoints, 0o755); err != nil {
		t.Fatalf("mkdir endpoints.bin: %v", err)
	}
	snapB := sampleSnapshotJSON("10.9.0.2")
	if _, err := rec.ReconcileOnce(context.Background(), snapB); err == nil {
		t.Fatal("expected endpoints.bin write failure for B")
	}
	// Confirm routes.rut now contains B (diverged from endpoints.bin).
	rutMid, err := os.ReadFile(outRut)
	if err != nil || !strings.Contains(string(rutMid), "10.9.0.2:8080") {
		t.Fatalf("expected routes.rut to have been written with B, err=%v", err)
	}

	// 3. Fix outEndpoints path and revert input to A: must NOT be treated as a no-op!
	if err := os.Remove(outEndpoints); err != nil {
		t.Fatalf("remove dir: %v", err)
	}
	resRollback, err := rec.ReconcileOnce(context.Background(), snapA)
	if err != nil {
		t.Fatalf("rollback to A failed: %v", err)
	}
	if !resRollback.Changed || resRollback.Generation != 2 {
		t.Fatalf("expected rollback to rewrite artifacts at gen 2, got %+v", resRollback)
	}
	rutFinal, err := os.ReadFile(outRut)
	if err != nil || !strings.Contains(string(rutFinal), "10.9.0.1:8080") {
		t.Fatalf("expected routes.rut to be restored to A (10.9.0.1), err=%v", err)
	}
	epRaw, err := os.ReadFile(outEndpoints)
	if err != nil {
		t.Fatalf("read final endpoints.bin: %v", err)
	}
	epDecoded, err := snapshot.DecodeEndpointSnapshot(epRaw)
	if err != nil || epDecoded.Generation != 2 || len(epDecoded.Endpoints) != 1 ||
		[4]byte(epDecoded.Endpoints[0].Addr[:4]) != [4]byte{10, 9, 0, 1} {
		t.Fatalf("expected endpoints.bin restored to A at gen 2, err=%v ep=%+v", err, epDecoded)
	}

	// 4. Subsequent identical A is once again a no-op after artifactsDirty is cleared.
	resNoop, err := rec.ReconcileOnce(context.Background(), snapA)
	if err != nil {
		t.Fatalf("post-recovery no-op failed: %v", err)
	}
	if resNoop.Changed || resNoop.Generation != 2 {
		t.Fatalf("expected no-op after clean write, got %+v", resNoop)
	}
}

func TestUnusedGatewayAnnotationDoesNotTriggerRouteReloadInLiveUdsMode(t *testing.T) {
	srv := newMockHotloadServer(t)
	rec := NewReconciler(Config{
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
	})

	snap1 := sampleSnapshotJSON("10.10.0.1")
	if _, err := rec.ReconcileOnce(context.Background(), snap1); err != nil {
		t.Fatalf("initial reconcile failed: %v", err)
	}

	// Add an unused annotation on the Gateway alongside an endpoint IP update.
	snap2 := []byte(strings.Replace(
		string(sampleSnapshotJSON("10.10.0.2")),
		`"metadata": { "name": "edge", "namespace": "default" }`,
		`"metadata": { "name": "edge", "namespace": "default", "annotations": { "example.com/revision": "42" } }`,
		1,
	))
	res2, err := rec.ReconcileOnce(context.Background(), snap2)
	if err != nil {
		t.Fatalf("unused Gateway annotation should not fail live UDS update: %v", err)
	}
	if !res2.Changed || res2.Generation != 2 || !res2.UdsPushed {
		t.Fatalf("unexpected gen 2 result: %+v", res2)
	}
}

func TestPersistedTopologyHashEnforcedAcrossControllerRestart(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")
	srv := newMockHotloadServer(t)

	// 1. Simulate initContainer bootstrap writing /api routes.rut + endpoints.bin (gen 1).
	bootstrap := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
	})
	if _, err := bootstrap.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/api", "10.11.0.1")); err != nil {
		t.Fatalf("bootstrap reconcile failed: %v", err)
	}
	bootstrappedRut, err := os.ReadFile(outRut)
	if err != nil {
		t.Fatalf("read bootstrapped routes.rut: %v", err)
	}
	if !strings.HasPrefix(string(bootstrappedRut), topologyHeaderPrefix) {
		t.Fatalf("expected persisted topology header in routes.rut, got:\n%s", string(bootstrappedRut))
	}

	// 2. Simulate brand-new live UDS sidecar starting with the bootstrapped files
	// and immediately receiving a changed route (/v2): must fail closed!
	restarted := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
	})
	_, err = restarted.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/v2", "10.11.0.2"))
	if err == nil || !strings.Contains(err.Error(), ErrRouteReloadUnsupported.Error()) {
		t.Fatalf("expected ErrRouteReloadUnsupported after restart on route change, got %v", err)
	}
	rutAfterReject, err := os.ReadFile(outRut)
	if err != nil || string(rutAfterReject) != string(bootstrappedRut) {
		t.Fatalf("routes.rut was overwritten despite ErrRouteReloadUnsupported after restart")
	}

	// 3. Pure endpoint update on the original /api route succeeds cleanly at gen 2.
	resOK, err := restarted.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/api", "10.11.0.2"))
	if err != nil {
		t.Fatalf("pure endpoint update after restart failed: %v", err)
	}
	if !resOK.Changed || resOK.Generation != 2 || !resOK.UdsPushed {
		t.Fatalf("unexpected post-restart endpoint update result: %+v", resOK)
	}
}

type fakeProgramCompiler struct {
	mu      sync.Mutex
	calls   int
	sources []string
	failErr error
}

func (f *fakeProgramCompiler) Compile(_ context.Context, rutSource []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.sources = append(f.sources, string(rutSource))
	if f.failErr != nil {
		return nil, f.failErr
	}
	return append([]byte("FAKE-STREAM:"), rutSource...), nil
}

func (f *fakeProgramCompiler) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failErr = err
}

func (f *fakeProgramCompiler) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestSlowPathProgramHotloadAndFastPathBypass(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")
	srv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}

	rec := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
		Compiler:         comp,
	})

	// 1. Initial bootstrap reconcile: pushes initial endpoints gen=1, does NOT invoke compiler.
	snap1 := sampleSnapshotWithPathJSON("/api", "10.20.0.1")
	res1, err := rec.ReconcileOnce(context.Background(), snap1)
	if err != nil {
		t.Fatalf("initial reconcile failed: %v", err)
	}
	if !res1.Changed || res1.Generation != 1 || !res1.UdsPushed || res1.ProgramReloaded || res1.ProgramGeneration != 0 {
		t.Fatalf("unexpected initial result: %+v", res1)
	}
	if comp.callCount() != 0 {
		t.Fatalf("expected 0 compiler calls on initial bootstrap, got %d", comp.callCount())
	}

	// 2. Fast-path endpoint-only change: must NOT invoke compiler or PrepareProgram/CommitProgram.
	snap2 := sampleSnapshotWithPathJSON("/api", "10.20.0.2")
	res2, err := rec.ReconcileOnce(context.Background(), snap2)
	if err != nil {
		t.Fatalf("fast-path endpoint update failed: %v", err)
	}
	if !res2.Changed || res2.Generation != 2 || !res2.UdsPushed || res2.ProgramReloaded || res2.ProgramGeneration != 0 {
		t.Fatalf("unexpected fast-path result: %+v", res2)
	}
	if comp.callCount() != 0 {
		t.Fatalf("fast-path endpoint change must not call compiler, got %d calls", comp.callCount())
	}
	if _, _, ops, _ := srv.programStats(); len(ops) != 0 {
		t.Fatalf("fast-path endpoint change must not send program UDS ops, got %+v", ops)
	}

	// 3. Slow-path topology change (/api -> /v2): must Compile -> ApplyEndpointSnapshot -> PrepareProgram(1) -> CommitProgram(1).
	// Here the endpoints are identical to gen 2, so pre-commit deduplication reuses gen 2 and commits program gen 1!
	snap3 := sampleSnapshotWithPathJSON("/v2", "10.20.0.2")
	res3, err := rec.ReconcileOnce(context.Background(), snap3)
	if err != nil {
		t.Fatalf("slow-path topology change failed: %v", err)
	}
	if !res3.Changed || !res3.ProgramReloaded || res3.ProgramGeneration != 1 || res3.Generation != 2 {
		t.Fatalf("unexpected slow-path result: %+v", res3)
	}
	if comp.callCount() != 1 {
		t.Fatalf("expected 1 compiler call, got %d", comp.callCount())
	}
	activeProgGen, commits, ops, hasPrepared := srv.programStats()
	if activeProgGen != 1 || len(commits) != 1 || commits[0] != 1 || hasPrepared {
		t.Fatalf("unexpected program server state: active=%d commits=%v hasPrepared=%v", activeProgGen, commits, hasPrepared)
	}
	if len(ops) != 2 || ops[0] != (programOpRecord{op: snapshot.ControlOpPrepareProgram, gen: 1}) ||
		ops[1] != (programOpRecord{op: snapshot.ControlOpCommit, gen: 1}) {
		t.Fatalf("unexpected program op sequence: %+v", ops)
	}
	_, epGens, _ := srv.snapshotStats()
	if len(epGens) != 2 || epGens[1] != 2 {
		t.Fatalf("expected endpoint pushes [1 2], got %v", epGens)
	}
	rutDisk, err := os.ReadFile(outRut)
	if err != nil || !strings.Contains(string(rutDisk), "/v2") {
		t.Fatalf("expected updated /v2 routes.rut on disk, err=%v content=%s", err, string(rutDisk))
	}

	// 4. Verify Status and /metrics telemetry.
	st := rec.Status()
	if st.LastProgramGeneration != 1 || st.ProgramReloadsTotal != 1 || st.ProgramReloadErrorsTotal != 0 {
		t.Fatalf("unexpected status telemetry: %+v", st)
	}
	code, metricsBody := httpGet(t, rec.HealthHandler(), "/metrics")
	if code != http.StatusOK {
		t.Fatalf("/metrics status = %d, want 200", code)
	}
	for _, want := range []string{
		"rut_gateway_program_reloads_total 1",
		"rut_gateway_program_reload_errors_total 0",
		"rut_gateway_last_program_generation 1",
	} {
		if !strings.Contains(metricsBody, want) {
			t.Errorf("/metrics missing %q\n%s", want, metricsBody)
		}
	}
}

func TestSlowPathFailClosedOnCompilerPrepareAndCommitErrors(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")
	srv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}

	rec := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
		Compiler:         comp,
	})

	// Initial bootstrap at /api.
	if _, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/api", "10.21.0.1")); err != nil {
		t.Fatalf("initial reconcile failed: %v", err)
	}
	goodRut, err := os.ReadFile(outRut)
	if err != nil {
		t.Fatalf("read good routes.rut: %v", err)
	}

	// 1. Compiler failure -> fails closed, no UDS ops, disk preserved.
	comp.setErr(errors.New("synthetic compile failure"))
	if _, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/v2", "10.21.0.2")); err == nil {
		t.Fatal("expected compiler failure error, got nil")
	}
	if _, _, ops, _ := srv.programStats(); len(ops) != 0 {
		t.Fatalf("expected 0 program UDS ops after compiler failure, got %+v", ops)
	}
	if curRut, _ := os.ReadFile(outRut); string(curRut) != string(goodRut) {
		t.Fatal("routes.rut mutated after compiler failure")
	}
	comp.setErr(nil)

	// 2. PrepareProgram NACK (InvalidSnapshot) -> fails closed, no Commit, disk preserved.
	srv.setForcePrepareNack(true, uds.StatusInvalidSnapshot)
	if _, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/v2", "10.21.0.2")); err == nil {
		t.Fatal("expected PrepareProgram NACK error, got nil")
	}
	if activeProg, _, ops, hasPrepared := srv.programStats(); activeProg != 0 || hasPrepared || len(ops) != 1 || ops[0].op != snapshot.ControlOpPrepareProgram {
		t.Fatalf("unexpected server state after Prepare NACK: active=%d hasPrepared=%v ops=%+v", activeProg, hasPrepared, ops)
	}
	if curRut, _ := os.ReadFile(outRut); string(curRut) != string(goodRut) {
		t.Fatal("routes.rut mutated after PrepareProgram NACK")
	}
	srv.setForcePrepareNack(false, uds.StatusOk)

	// 3. CommitProgram NACK (PublishRejected) -> fails closed AND sends best-effort RollbackProgram!
	srv.setForceCommitNack(true, uds.StatusPublishRejected)
	if _, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/v2", "10.21.0.2")); err == nil {
		t.Fatal("expected CommitProgram NACK error, got nil")
	}
	activeProg, _, ops, hasPrepared := srv.programStats()
	if activeProg != 0 || hasPrepared {
		t.Fatalf("expected rollback to clear staged candidate after Commit NACK: active=%d hasPrepared=%v", activeProg, hasPrepared)
	}
	if len(ops) != 4 ||
		ops[1] != (programOpRecord{op: snapshot.ControlOpPrepareProgram, gen: 1}) ||
		ops[2] != (programOpRecord{op: snapshot.ControlOpCommit, gen: 1}) ||
		ops[3] != (programOpRecord{op: snapshot.ControlOpRollback, gen: 1}) {
		t.Fatalf("expected Prepare -> Commit -> Rollback sequence, got %+v", ops)
	}
	if curRut, _ := os.ReadFile(outRut); string(curRut) != string(goodRut) {
		t.Fatal("routes.rut mutated after CommitProgram NACK")
	}
	srv.setForceCommitNack(false, uds.StatusOk)

	// 4. Subsequent valid snapshot succeeds cleanly now that rollback cleared the candidate.
	resOK, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/v2", "10.21.0.2"))
	if err != nil {
		t.Fatalf("subsequent valid slow-path reconcile failed: %v", err)
	}
	if !resOK.Changed || !resOK.ProgramReloaded || resOK.ProgramGeneration != 1 || resOK.Generation != 2 {
		t.Fatalf("unexpected recovery result: %+v", resOK)
	}
	st := rec.Status()
	if st.ProgramReloadsTotal != 4 || st.ProgramReloadErrorsTotal != 3 || st.LastProgramGeneration != 1 {
		t.Fatalf("unexpected program reload counters: %+v", st)
	}
}

func TestSlowPathProgramNonMonotonicGenerationRecovery(t *testing.T) {
	srv := newMockHotloadServer(t)
	// Simulate a runtime that already has program generation 50 active (e.g. after controller restart).
	srv.mu.Lock()
	srv.activeProgGen = 50
	srv.mu.Unlock()

	comp := &fakeProgramCompiler{}
	rec := NewReconciler(Config{
		OutRutPath:    filepath.Join(t.TempDir(), "routes.rut"),
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
		Compiler:      comp,
	})

	// Bootstrap at /api.
	if _, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/api", "10.22.0.1")); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}

	// First topology change tries progGen=1 -> Nack NonMonotonicGeneration -> bumps programGenerationFloor.
	if _, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/v2", "10.22.0.2")); err == nil {
		t.Fatal("expected NonMonotonicGeneration NACK on first slow-path push")
	}

	// Second attempt recovers automatically with progGen > 50.
	res, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/v2", "10.22.0.2"))
	if err != nil {
		t.Fatalf("recovery slow-path reconcile failed: %v", err)
	}
	if !res.ProgramReloaded || res.ProgramGeneration <= 50 {
		t.Fatalf("expected recovered ProgramGeneration > 50, got %+v", res)
	}
}

func TestSlowPathZeroEndpointServiceCompilesForwardingHandlerAndRecovers(t *testing.T) {
	srv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}
	rec := NewReconciler(Config{
		OutRutPath:    filepath.Join(t.TempDir(), "routes.rut"),
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
		Compiler:      comp,
	})

	// 1. Bootstrap at /api with ready endpoint.
	if _, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithReadyJSON("/api", "10.23.0.1", true)); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}

	// 2. Topology change to /v2 while backend has 0 ready endpoints:
	// must emit an upstream declaration + forward handler (NOT static `return 503`)
	// AND push a 0-endpoint RUTE group so runtime returns 503 until pods become ready.
	resZero, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithReadyJSON("/v2", "10.23.0.1", false))
	if err != nil {
		t.Fatalf("zero-endpoint slow-path reconcile failed: %v", err)
	}
	if !resZero.ProgramReloaded || resZero.ProgramGeneration != 1 {
		t.Fatalf("expected slow-path reload gen 1, got %+v", resZero)
	}
	comp.mu.Lock()
	compiledSrc := comp.sources[len(comp.sources)-1]
	comp.mu.Unlock()
	if !strings.Contains(compiledSrc, "upstream svc_0 at \"127.0.0.1:1\"") {
		t.Fatalf("expected fail-closed placeholder 127.0.0.1:1 for zero-endpoint Service, got:\n%s", compiledSrc)
	}
	if strings.Contains(compiledSrc, "127.0.0.1:80") || strings.Contains(compiledSrc, "127.0.0.1:8080") {
		t.Fatalf("zero-endpoint placeholder must not use Service or listen port, got:\n%s", compiledSrc)
	}
	if !strings.Contains(compiledSrc, "forward(svc_0") || strings.Contains(compiledSrc, "return 503") {
		t.Fatalf("expected forwarding handler (not static return 503) for zero-endpoint Service, got:\n%s", compiledSrc)
	}
	_, _, epSnapZero := srv.snapshotStats()
	if epSnapZero == nil || len(epSnapZero.Groups) != 1 || epSnapZero.Groups[0].Count != 0 {
		t.Fatalf("expected RUTE snapshot with 0-endpoint group, got %+v", epSnapZero)
	}

	// 3. When a ready endpoint arrives, fast-path RUTE push updates the group with 0 compiler calls.
	resReady, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithReadyJSON("/v2", "10.23.0.9", true))
	if err != nil {
		t.Fatalf("fast-path recovery failed: %v", err)
	}
	if resReady.ProgramReloaded || !resReady.UdsPushed {
		t.Fatalf("expected fast-path RUTE push without program reload, got %+v", resReady)
	}
	if comp.callCount() != 1 {
		t.Fatalf("expected 1 total compiler call, got %d", comp.callCount())
	}
	_, _, epSnapReady := srv.snapshotStats()
	if epSnapReady == nil || len(epSnapReady.Groups) != 1 || epSnapReady.Groups[0].Count != 1 {
		t.Fatalf("expected RUTE snapshot with 1 ready endpoint, got %+v", epSnapReady)
	}
}

func TestSlowPathStableUpstreamIDsAndEndpointsBeforeCommit(t *testing.T) {
	srv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}
	rec := NewReconciler(Config{
		OutRutPath:    filepath.Join(t.TempDir(), "routes.rut"),
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
		Compiler:      comp,
	})

	// 1. Initial bootstrap with only bbb-svc -> gets upstream_id=1.
	snap1 := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [{
    "metadata": { "name": "bbb", "namespace": "default" },
    "spec": {
      "parentRefs": [{ "name": "edge" }],
      "rules": [{
        "matches": [{ "path": { "type": "PathPrefix", "value": "/bbb" } }],
        "backendRefs": [{ "name": "bbb-svc", "port": 80 }]
      }]
    }
  }],
  "endpointSlices": [{
    "metadata": { "name": "bbb-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "bbb-svc" } },
    "addressType": "IPv4",
    "ports": [{ "port": 80, "protocol": "TCP" }],
    "endpoints": [{ "addresses": ["10.24.0.1"], "conditions": { "ready": true } }]
  }]
}`)
	if _, err := rec.ReconcileOnce(context.Background(), snap1); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}

	// 2. Add lexicographically earlier aaa-svc alongside bbb-svc.
	// bbb-svc MUST keep upstream_id=1; aaa-svc MUST get upstream_id=2;
	// RUTE snapshot MUST be pushed BEFORE PrepareProgram and CommitProgram.
	snap2 := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [
    {
      "metadata": { "name": "aaa", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{
          "matches": [{ "path": { "type": "PathPrefix", "value": "/aaa" } }],
          "backendRefs": [{ "name": "aaa-svc", "port": 80 }]
        }]
      }
    },
    {
      "metadata": { "name": "bbb", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{
          "matches": [{ "path": { "type": "PathPrefix", "value": "/bbb" } }],
          "backendRefs": [{ "name": "bbb-svc", "port": 80 }]
        }]
      }
    }
  ],
  "endpointSlices": [
    {
      "metadata": { "name": "aaa-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "aaa-svc" } },
      "addressType": "IPv4",
      "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["10.24.0.2"], "conditions": { "ready": true } }]
    },
    {
      "metadata": { "name": "bbb-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "bbb-svc" } },
      "addressType": "IPv4",
      "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["10.24.0.1"], "conditions": { "ready": true } }]
    }
  ]
}`)
	res2, err := rec.ReconcileOnce(context.Background(), snap2)
	if err != nil {
		t.Fatalf("add aaa-svc slow-path failed: %v", err)
	}
	if !res2.ProgramReloaded || res2.ProgramGeneration != 1 {
		t.Fatalf("unexpected res2: %+v", res2)
	}
	comp.mu.Lock()
	src2 := comp.sources[len(comp.sources)-1]
	comp.mu.Unlock()
	if !strings.Contains(src2, "// upstream_id=0 service=default/bbb-svc:80") ||
		!strings.Contains(src2, "// upstream_id=1 service=default/aaa-svc:80") {
		t.Fatalf("expected bbb-svc=0 and aaa-svc=1 in compiled .rut, got:\n%s", src2)
	}

	// Verify exact UDS wire order: [ApplyEndpoint(1), ApplyEndpoint(2), Prepare(1), Commit(1)].
	ops := srv.recordedAllOps()
	wantOps := []programOpRecord{
		{op: snapshot.ControlOpApplyEndpointSnapshot, gen: 1},
		{op: snapshot.ControlOpApplyEndpointSnapshot, gen: 2},
		{op: snapshot.ControlOpPrepareProgram, gen: 1},
		{op: snapshot.ControlOpCommit, gen: 1},
	}
	if len(ops) != len(wantOps) {
		t.Fatalf("recordedAllOps len=%d (%+v), want %+v", len(ops), ops, wantOps)
	}
	for i := range wantOps {
		if ops[i] != wantOps[i] {
			t.Fatalf("ops[%d]=%+v, want %+v (full=%+v)", i, ops[i], wantOps[i], ops)
		}
	}

	// 3. Remove bbb-svc (ID 1) and add ccc-svc in the same reconcile:
	// aaa-svc keeps ID 2, ccc-svc gets fresh ID 3 (no collision with ID 1 during pre-commit!),
	// pre-commit RUTE pushes gen 3, Commit(2) runs, and post-commit RUTE cleanup pushes gen 4 with only {2, 3}.
	snap3 := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [
    {
      "metadata": { "name": "aaa", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{
          "matches": [{ "path": { "type": "PathPrefix", "value": "/aaa" } }],
          "backendRefs": [{ "name": "aaa-svc", "port": 80 }]
        }]
      }
    },
    {
      "metadata": { "name": "ccc", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{
          "matches": [{ "path": { "type": "PathPrefix", "value": "/ccc" } }],
          "backendRefs": [{ "name": "ccc-svc", "port": 80 }]
        }]
      }
    }
  ],
  "endpointSlices": [
    {
      "metadata": { "name": "aaa-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "aaa-svc" } },
      "addressType": "IPv4",
      "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["10.24.0.2"], "conditions": { "ready": true } }]
    },
    {
      "metadata": { "name": "ccc-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "ccc-svc" } },
      "addressType": "IPv4",
      "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["10.24.0.3"], "conditions": { "ready": true } }]
    }
  ]
}`)
	res3, err := rec.ReconcileOnce(context.Background(), snap3)
	if err != nil {
		t.Fatalf("replace bbb-svc with ccc-svc failed: %v", err)
	}
	if !res3.ProgramReloaded || res3.ProgramGeneration != 2 || res3.Generation != 4 {
		t.Fatalf("unexpected res3: %+v", res3)
	}
	comp.mu.Lock()
	src3 := comp.sources[len(comp.sources)-1]
	comp.mu.Unlock()
	if !strings.Contains(src3, "upstream rut_tombstone_0 at \"127.0.0.1:1\"") ||
		!strings.Contains(src3, "// upstream_id=1 service=default/aaa-svc:80") ||
		!strings.Contains(src3, "// upstream_id=2 service=default/ccc-svc:80") {
		t.Fatalf("expected tombstone at 0, aaa-svc=1, and ccc-svc=2 in compiled .rut, got:\n%s", src3)
	}
	_, _, finalEp := srv.snapshotStats()
	// Group 0 (retired bbb-svc) has Count=0 so any late suspended reader cleanly gets 503;
	// active groups 1 (aaa-svc) and 2 (ccc-svc) each have 1 ready endpoint.
	if finalEp == nil || len(finalEp.Groups) != 3 ||
		finalEp.Groups[0].UpstreamID != 0 || finalEp.Groups[0].Count != 0 ||
		finalEp.Groups[1].UpstreamID != 1 || finalEp.Groups[1].Count != 1 ||
		finalEp.Groups[2].UpstreamID != 2 || finalEp.Groups[2].Count != 1 {
		t.Fatalf("expected post-commit RUTE snapshot with groups [0(empty), 1(ready), 2(ready)], got %+v", finalEp)
	}
}

func TestSlowPathRejectsListenerChangeFailClosed(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	srv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}

	rec := NewReconciler(Config{
		OutRutPath:    outRut,
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
		Compiler:      comp,
	})

	// Bootstrap on listener port 8080.
	snap8080 := sampleSnapshotWithPathJSON("/api", "10.25.0.1")
	if _, err := rec.ReconcileOnce(context.Background(), snap8080); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	rutBefore, err := os.ReadFile(outRut)
	if err != nil {
		t.Fatalf("read routes.rut: %v", err)
	}

	// Change listener port 8080 -> 9090: must fail closed with ErrListenerReloadUnsupported!
	snap9090 := []byte(strings.Replace(string(snap8080), `"port": 8080, "protocol": "HTTP"`, `"port": 9090, "protocol": "HTTP"`, 1))
	_, err = rec.ReconcileOnce(context.Background(), snap9090)
	if !errors.Is(err, ErrListenerReloadUnsupported) {
		t.Fatalf("expected ErrListenerReloadUnsupported, got %v", err)
	}
	if comp.callCount() != 0 {
		t.Fatalf("expected 0 compiler calls on listener change, got %d", comp.callCount())
	}
	if _, _, ops, _ := srv.programStats(); len(ops) != 0 {
		t.Fatalf("expected 0 program UDS ops on listener change, got %+v", ops)
	}
	if curRut, _ := os.ReadFile(outRut); string(curRut) != string(rutBefore) {
		t.Fatal("routes.rut was overwritten despite ErrListenerReloadUnsupported")
	}
}

func TestSlowPathRetriesFailedRollbackBeforeNextPrepare(t *testing.T) {
	srv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}
	rec := NewReconciler(Config{
		OutRutPath:    filepath.Join(t.TempDir(), "routes.rut"),
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
		Compiler:      comp,
	})

	// Bootstrap at /api.
	if _, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/api", "10.26.0.1")); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}

	// Simulate PrepareProgram succeeding on server, Ack lost over socket, AND
	// immediate best-effort RollbackProgram also failing with a socket error.
	// Server remains stuck in Prepared state!
	srv.mu.Lock()
	srv.dropPrepareAckOnce = true
	srv.failRollbackOnce = true
	srv.mu.Unlock()

	snapV2 := sampleSnapshotWithPathJSON("/v2", "10.26.0.1")
	if _, err := rec.ReconcileOnce(context.Background(), snapV2); err == nil {
		t.Fatal("expected error when PrepareProgram Ack is dropped")
	}
	if _, _, _, hasPrepared := srv.programStats(); !hasPrepared {
		t.Fatal("expected server to still have stuck Prepared candidate after failed immediate rollback")
	}

	// Next ReconcileOnce MUST retry RollbackProgram(1) FIRST to clear the stuck
	// Prepared candidate, and then PrepareProgram(2) -> CommitProgram(2) succeeds!
	res, err := rec.ReconcileOnce(context.Background(), snapV2)
	if err != nil {
		t.Fatalf("recovery reconcile failed: %v", err)
	}
	if !res.ProgramReloaded || res.ProgramGeneration != 2 {
		t.Fatalf("expected recovered program reload at gen 2, got %+v", res)
	}
	activeProg, commits, ops, hasPrepared := srv.programStats()
	if activeProg != 2 || hasPrepared || len(commits) != 1 || commits[0] != 2 {
		t.Fatalf("unexpected server state after rollback retry recovery: active=%d hasPrepared=%v commits=%v", activeProg, hasPrepared, commits)
	}
	wantOps := []programOpRecord{
		{op: snapshot.ControlOpPrepareProgram, gen: 1},
		{op: snapshot.ControlOpRollback, gen: 1}, // immediate failed rollback
		{op: snapshot.ControlOpRollback, gen: 1}, // retried rollback on next reconcile
		{op: snapshot.ControlOpPrepareProgram, gen: 2},
		{op: snapshot.ControlOpCommit, gen: 2},
	}
	if len(ops) != len(wantOps) {
		t.Fatalf("progOps=%+v, want %+v", ops, wantOps)
	}
	for i := range wantOps {
		if ops[i] != wantOps[i] {
			t.Fatalf("progOps[%d]=%+v, want %+v (full=%+v)", i, ops[i], wantOps[i], ops)
		}
	}
}

func TestSlowPathMonotonicSlotsNeverReuseAcrossServices(t *testing.T) {
	srv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}
	rec := NewReconciler(Config{
		OutRutPath:    filepath.Join(t.TempDir(), "routes.rut"),
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
		Compiler:      comp,
	})

	// 1. Bootstrap with svc-a (slot 0) and svc-b (slot 1).
	snapAB := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [
    {
      "metadata": { "name": "a", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/a" } }], "backendRefs": [{ "name": "svc-a", "port": 80 }] }]
      }
    },
    {
      "metadata": { "name": "b", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/b" } }], "backendRefs": [{ "name": "svc-b", "port": 80 }] }]
      }
    }
  ],
  "endpointSlices": [
    {
      "metadata": { "name": "a-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "svc-a" } },
      "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["10.27.0.1"], "conditions": { "ready": true } }]
    },
    {
      "metadata": { "name": "b-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "svc-b" } },
      "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["10.27.0.2"], "conditions": { "ready": true } }]
    }
  ]
}`)
	if _, err := rec.ReconcileOnce(context.Background(), snapAB); err != nil {
		t.Fatalf("bootstrap AB failed: %v", err)
	}

	// 2. Remove svc-a (slot 0) while svc-b (slot 1) survives:
	// generated .rut MUST emit a tombstone at declaration index 0 and svc-b at declaration index 1,
	// and post-commit RUTE keeps group 0 as a 0-endpoint group so retired readers cleanly get 503.
	snapB := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [
    {
      "metadata": { "name": "b", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/b" } }], "backendRefs": [{ "name": "svc-b", "port": 80 }] }]
      }
    }
  ],
  "endpointSlices": [
    {
      "metadata": { "name": "b-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "svc-b" } },
      "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["10.27.0.2"], "conditions": { "ready": true } }]
    }
  ]
}`)
	if _, err := rec.ReconcileOnce(context.Background(), snapB); err != nil {
		t.Fatalf("remove svc-a failed: %v", err)
	}
	comp.mu.Lock()
	srcB := comp.sources[len(comp.sources)-1]
	comp.mu.Unlock()
	tombstoneIdx := strings.Index(srcB, `upstream rut_tombstone_0 at "127.0.0.1:1"`)
	svcBIdx := strings.Index(srcB, `upstream svc_1 at "10.27.0.2:80"`)
	if tombstoneIdx < 0 || svcBIdx < 0 || tombstoneIdx >= svcBIdx {
		t.Fatalf("expected rut_tombstone_0 at slot 0 before svc_1 at slot 1, got:\n%s", srcB)
	}
	_, _, epAfterB := srv.snapshotStats()
	if epAfterB == nil || len(epAfterB.Groups) != 2 ||
		epAfterB.Groups[0].UpstreamID != 0 || epAfterB.Groups[0].Count != 0 ||
		epAfterB.Groups[1].UpstreamID != 1 || epAfterB.Groups[1].Count != 1 {
		t.Fatalf("expected RUTE groups [0(empty), 1(ready)], got %+v", epAfterB)
	}

	// 3. Subsequent reload adds a DIFFERENT Service svc-c: MUST get fresh slot 2
	// (NEVER reuse svc-a's retired slot 0 so suspended svc-a readers cannot misroute to svc-c!).
	snapBC := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [
    {
      "metadata": { "name": "b", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/b" } }], "backendRefs": [{ "name": "svc-b", "port": 80 }] }]
      }
    },
    {
      "metadata": { "name": "c", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/c" } }], "backendRefs": [{ "name": "svc-c", "port": 80 }] }]
      }
    }
  ],
  "endpointSlices": [
    {
      "metadata": { "name": "b-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "svc-b" } },
      "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["10.27.0.2"], "conditions": { "ready": true } }]
    },
    {
      "metadata": { "name": "c-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "svc-c" } },
      "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["10.27.0.3"], "conditions": { "ready": true } }]
    }
  ]
}`)
	if _, err := rec.ReconcileOnce(context.Background(), snapBC); err != nil {
		t.Fatalf("add svc-c failed: %v", err)
	}
	comp.mu.Lock()
	srcBC := comp.sources[len(comp.sources)-1]
	comp.mu.Unlock()
	if !strings.Contains(srcBC, `upstream rut_tombstone_0 at "127.0.0.1:1"`) ||
		!strings.Contains(srcBC, "// upstream_id=1 service=default/svc-b:80") ||
		!strings.Contains(srcBC, "// upstream_id=2 service=default/svc-c:80") {
		t.Fatalf("expected tombstone at 0, svc-b at 1, svc-c at fresh slot 2, got:\n%s", srcBC)
	}

	// 4. Re-adding the SAME Service svc-a reuses its own slot 0 cleanly (no tombstone needed).
	if _, err := rec.ReconcileOnce(context.Background(), snapAB); err != nil {
		t.Fatalf("re-add svc-a failed: %v", err)
	}
	comp.mu.Lock()
	srcABAgain := comp.sources[len(comp.sources)-1]
	comp.mu.Unlock()
	if strings.Contains(srcABAgain, "rut_tombstone_") {
		t.Fatalf("expected svc-a to reclaim its own slot 0 without tombstone, got:\n%s", srcABAgain)
	}
	if !strings.Contains(srcABAgain, "// upstream_id=0 service=default/svc-a:80") ||
		!strings.Contains(srcABAgain, "// upstream_id=1 service=default/svc-b:80") {
		t.Fatalf("expected svc-a=0 and svc-b=1 on re-add, got:\n%s", srcABAgain)
	}
}

func TestControllerRestartRestoresActiveUpstreamIDs(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")
	srv := newMockHotloadServer(t)
	comp1 := &fakeProgramCompiler{}

	rec1 := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
		Compiler:         comp1,
	})

	// 1. Bootstrap with bbb-svc (slot 0), then add aaa-svc (slot 1) -> non-canonical IDs {bbb=0, aaa=1}.
	snapB := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [{
    "metadata": { "name": "bbb", "namespace": "default" },
    "spec": {
      "parentRefs": [{ "name": "edge" }],
      "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/bbb" } }], "backendRefs": [{ "name": "bbb-svc", "port": 80 }] }]
    }
  }],
  "endpointSlices": [{
    "metadata": { "name": "bbb-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "bbb-svc" } },
    "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
    "endpoints": [{ "addresses": ["10.28.0.1"], "conditions": { "ready": true } }]
  }]
}`)
	if _, err := rec1.ReconcileOnce(context.Background(), snapB); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}

	makeSnapBA := func(ipB, ipA string) []byte {
		return []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [
    {
      "metadata": { "name": "aaa", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/aaa" } }], "backendRefs": [{ "name": "aaa-svc", "port": 80 }] }]
      }
    },
    {
      "metadata": { "name": "bbb", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/bbb" } }], "backendRefs": [{ "name": "bbb-svc", "port": 80 }] }]
      }
    }
  ],
  "endpointSlices": [
    {
      "metadata": { "name": "aaa-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "aaa-svc" } },
      "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["` + ipA + `"], "conditions": { "ready": true } }]
    },
    {
      "metadata": { "name": "bbb-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "bbb-svc" } },
      "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["` + ipB + `"], "conditions": { "ready": true } }]
    }
  ]
}`)
	}
	if _, err := rec1.ReconcileOnce(context.Background(), makeSnapBA("10.28.0.1", "10.28.0.2")); err != nil {
		t.Fatalf("slow-path BA failed: %v", err)
	}
	persistedRut, err := os.ReadFile(outRut)
	if err != nil {
		t.Fatalf("read persisted routes.rut: %v", err)
	}
	if !strings.Contains(string(persistedRut), "// rut-upstream-ids: default/bbb-svc:80=0,default/aaa-svc:80=1") {
		t.Fatalf("expected persisted upstream IDs header, got:\n%s", string(persistedRut))
	}

	// 2. Restart controller from persisted files (even in endpoint-only mode without Compiler!)
	// and reconcile an endpoint-only update: must restore {bbb=0, aaa=1} and succeed on fast-path!
	comp2 := &fakeProgramCompiler{}
	rec2 := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
		Compiler:         comp2,
	})
	res, err := rec2.ReconcileOnce(context.Background(), makeSnapBA("10.28.0.11", "10.28.0.22"))
	if err != nil {
		t.Fatalf("post-restart endpoint update failed: %v", err)
	}
	if res.ProgramReloaded || !res.UdsPushed {
		t.Fatalf("expected fast-path endpoint update after restart, got %+v", res)
	}
	if comp2.callCount() != 0 {
		t.Fatalf("expected 0 compiler calls after restart on unchanged topology, got %d", comp2.callCount())
	}
	_, _, epSnap := srv.snapshotStats()
	if epSnap == nil || len(epSnap.Groups) != 2 || len(epSnap.Endpoints) != 2 {
		t.Fatalf("unexpected RUTE snapshot after restart: %+v", epSnap)
	}
	// Group 0 must still be bbb-svc (10.28.0.11), group 1 must still be aaa-svc (10.28.0.22).
	if epSnap.Groups[0].UpstreamID != 0 || [4]byte(epSnap.Endpoints[epSnap.Groups[0].Offset].Addr[:4]) != [4]byte{10, 28, 0, 11} {
		t.Fatalf("expected group 0 to remain bbb-svc (10.28.0.11), got group=%+v ep=%+v", epSnap.Groups[0], epSnap.Endpoints[epSnap.Groups[0].Offset])
	}
	if epSnap.Groups[1].UpstreamID != 1 || [4]byte(epSnap.Endpoints[epSnap.Groups[1].Offset].Addr[:4]) != [4]byte{10, 28, 0, 22} {
		t.Fatalf("expected group 1 to remain aaa-svc (10.28.0.22), got group=%+v ep=%+v", epSnap.Groups[1], epSnap.Endpoints[epSnap.Groups[1].Offset])
	}
}

func TestSlowPathSecondGatewaySamePortSucceedsWhilePortChangeFailsClosed(t *testing.T) {
	srv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}
	rec := NewReconciler(Config{
		OutRutPath:    filepath.Join(t.TempDir(), "routes.rut"),
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
		Compiler:      comp,
	})

	// 1. Bootstrap with Gateway "edge" on port 8080.
	snap1 := sampleSnapshotWithPathJSON("/api", "10.29.0.1")
	if _, err := rec.ReconcileOnce(context.Background(), snap1); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}

	// 2. Add a second managed Gateway "edge-2" sharing the SAME HTTP port 8080 + new route:
	// effective listen socket is unchanged -> MUST succeed via slow-path hotload!
	snapTwoGWsSamePort := []byte(`{
  "gateways": [
    {
      "metadata": { "name": "edge", "namespace": "default" },
      "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
    },
    {
      "metadata": { "name": "edge-2", "namespace": "default" },
      "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http-alt", "port": 8080, "protocol": "HTTP" }] }
    }
  ],
  "httpRoutes": [
    {
      "metadata": { "name": "api", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/api" } }], "backendRefs": [{ "name": "api-svc", "port": 80 }] }]
      }
    },
    {
      "metadata": { "name": "v2", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge-2" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/v2" } }], "backendRefs": [{ "name": "api-svc", "port": 80 }] }]
      }
    }
  ],
  "services": [{
    "metadata": { "name": "api-svc", "namespace": "default" },
    "spec": { "ports": [{ "port": 80, "targetPort": 8080, "protocol": "TCP" }] }
  }],
  "endpointSlices": [{
    "metadata": { "name": "api-svc-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "api-svc" } },
    "addressType": "IPv4", "ports": [{ "port": 8080, "protocol": "TCP" }],
    "endpoints": [{ "addresses": ["10.29.0.1"], "conditions": { "ready": true } }]
  }]
}`)
	res2, err := rec.ReconcileOnce(context.Background(), snapTwoGWsSamePort)
	if err != nil {
		t.Fatalf("second Gateway on same HTTP port should succeed via slow-path hotload, got: %v", err)
	}
	if !res2.ProgramReloaded || res2.ProgramGeneration != 1 {
		t.Fatalf("expected slow-path program reload gen 1, got %+v", res2)
	}

	// 3. Changing actual listen port to 9090 MUST still fail closed with ErrListenerReloadUnsupported!
	snapPort9090 := []byte(strings.ReplaceAll(string(snapTwoGWsSamePort), `"port": 8080, "protocol": "HTTP"`, `"port": 9090, "protocol": "HTTP"`))
	if _, err := rec.ReconcileOnce(context.Background(), snapPort9090); !errors.Is(err, ErrListenerReloadUnsupported) {
		t.Fatalf("expected ErrListenerReloadUnsupported on port change, got %v", err)
	}
}

func TestFileOnlyModeEmitsStatic503ForZeroEndpointService(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")

	// File-only mode (UdsSocketPath == "") has no attached EndpointTable in Rut,
	// so a 0-endpoint Service on port 8080 MUST emit static `return 503` (NOT
	// `upstream svc_0 at "127.0.0.1:8080"` which would self-loop on listen :8080).
	rec := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
	})
	snapZeroPort8080 := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [{
    "metadata": { "name": "api", "namespace": "default" },
    "spec": {
      "parentRefs": [{ "name": "edge" }],
      "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/api" } }], "backendRefs": [{ "name": "api-svc", "port": 8080 }] }]
    }
  }],
  "services": [{
    "metadata": { "name": "api-svc", "namespace": "default" },
    "spec": { "ports": [{ "port": 8080, "targetPort": 8080, "protocol": "TCP" }] }
  }],
  "endpointSlices": [{
    "metadata": { "name": "api-svc-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "api-svc" } },
    "addressType": "IPv4", "ports": [{ "port": 8080, "protocol": "TCP" }],
    "endpoints": [{ "addresses": ["10.31.0.1"], "conditions": { "ready": false } }]
  }]
}`)
	if _, err := rec.ReconcileOnce(context.Background(), snapZeroPort8080); err != nil {
		t.Fatalf("file-only reconcile failed: %v", err)
	}
	rutBytes, err := os.ReadFile(outRut)
	if err != nil {
		t.Fatalf("read routes.rut: %v", err)
	}
	rutStr := string(rutBytes)
	if strings.Contains(rutStr, `127.0.0.1:8080`) {
		t.Fatalf("file-only mode must not emit self-forwarding placeholder 127.0.0.1:8080, got:\n%s", rutStr)
	}
	if !strings.Contains(rutStr, "return 503") {
		t.Fatalf("file-only mode must emit static return 503 for 0-endpoint Service, got:\n%s", rutStr)
	}
}

func TestSlowPathReservesCandidateUpstreamIDsAfterIndeterminateCommit(t *testing.T) {
	srv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}
	rec := NewReconciler(Config{
		OutRutPath:    filepath.Join(t.TempDir(), "routes.rut"),
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
		Compiler:      comp,
	})

	makeSingleSvcSnap := func(svc, path, ip string) []byte {
		return []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [{
    "metadata": { "name": "` + svc + `", "namespace": "default" },
    "spec": {
      "parentRefs": [{ "name": "edge" }],
      "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "` + path + `" } }], "backendRefs": [{ "name": "` + svc + `", "port": 80 }] }]
    }
  }],
  "endpointSlices": [{
    "metadata": { "name": "` + svc + `-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "` + svc + `" } },
    "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
    "endpoints": [{ "addresses": ["` + ip + `"], "conditions": { "ready": true } }]
  }]
}`)
	}

	// 1. Bootstrap with A at slot 0.
	if _, err := rec.ReconcileOnce(context.Background(), makeSingleSvcSnap("svc-a", "/a", "10.32.0.1")); err != nil {
		t.Fatalf("bootstrap A failed: %v", err)
	}

	// 2. Slow-path to B (slot 1): server commits B, then drops Commit Ack!
	// Immediate Rollback returns NoPreparedCandidate -> controller MUST reserve B=1.
	srv.mu.Lock()
	srv.dropCommitAckOnce = true
	srv.mu.Unlock()
	if _, err := rec.ReconcileOnce(context.Background(), makeSingleSvcSnap("svc-b", "/b", "10.32.0.2")); err == nil {
		t.Fatal("expected error when CommitProgram Ack is dropped")
	}

	// 3. Slow-path to C while PrepareProgram NACKs (and svc-b's EndpointSlice is
	// still present in the cluster):
	// Both A=0 and B=1 MUST remain reserved, so C MUST get slot 2 (NOT 1!),
	// AND B's healthy endpoint 10.32.0.2 at slot 1 MUST stay populated in pre-commit
	// RUTE (NOT zeroed out or overwritten with C's endpoints) while B may be live!
	snapCWithBSlices := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [{
    "metadata": { "name": "svc-c", "namespace": "default" },
    "spec": {
      "parentRefs": [{ "name": "edge" }],
      "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/c" } }], "backendRefs": [{ "name": "svc-c", "port": 80 }] }]
    }
  }],
  "endpointSlices": [
    {
      "metadata": { "name": "svc-b-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "svc-b" } },
      "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["10.32.0.2"], "conditions": { "ready": true } }]
    },
    {
      "metadata": { "name": "svc-c-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "svc-c" } },
      "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["10.32.0.3"], "conditions": { "ready": true } }]
    }
  ]
}`)
	srv.setForcePrepareNack(true, uds.StatusInvalidSnapshot)
	if _, err := rec.ReconcileOnce(context.Background(), snapCWithBSlices); err == nil {
		t.Fatal("expected PrepareProgram NACK for C")
	}
	comp.mu.Lock()
	srcC := comp.sources[len(comp.sources)-1]
	comp.mu.Unlock()
	if !strings.Contains(srcC, "// upstream_id=2 service=default/svc-c:80") {
		t.Fatalf("expected C to be assigned slot 2 (preserving A=0 and uncertain B=1), got:\n%s", srcC)
	}
	_, _, epSnap := srv.snapshotStats()
	if epSnap == nil || len(epSnap.Groups) != 3 {
		t.Fatalf("expected pre-commit RUTE snapshot with 3 disjoint groups [0, 1, 2], got %+v", epSnap)
	}
	// Group 1 (possibly-live B's slot) MUST retain B's healthy IP 10.32.0.2 while programStateUncertain is true!
	if epSnap.Groups[1].UpstreamID != 1 || epSnap.Groups[1].Count != 1 ||
		[4]byte(epSnap.Endpoints[epSnap.Groups[1].Offset].Addr[:4]) != [4]byte{10, 32, 0, 2} {
		t.Fatalf("expected slot 1 (possibly-live B) to retain healthy IP 10.32.0.2, got group=%+v", epSnap.Groups[1])
	}
	// Group 2 (C's slot) must have C's IP 10.32.0.3.
	if epSnap.Groups[2].UpstreamID != 2 || epSnap.Groups[2].Count != 1 ||
		[4]byte(epSnap.Endpoints[epSnap.Groups[2].Offset].Addr[:4]) != [4]byte{10, 32, 0, 3} {
		t.Fatalf("expected slot 2 to hold C (10.32.0.3), got group=%+v", epSnap.Groups[2])
	}

	// 4. Once PrepareProgram succeeds and C definitively commits, post-commit RUTE
	// retains 0-endpoint groups for retired slots [0, 1] and active group [2] for C.
	srv.setForcePrepareNack(false, uds.StatusOk)
	resOK, err := rec.ReconcileOnce(context.Background(), snapCWithBSlices)
	if err != nil {
		t.Fatalf("subsequent commit of C failed: %v", err)
	}
	if !resOK.ProgramReloaded {
		t.Fatalf("expected C to commit cleanly, got %+v", resOK)
	}
	_, _, finalEp := srv.snapshotStats()
	if finalEp == nil || len(finalEp.Groups) != 3 ||
		finalEp.Groups[0].UpstreamID != 0 || finalEp.Groups[0].Count != 0 ||
		finalEp.Groups[1].UpstreamID != 1 || finalEp.Groups[1].Count != 0 ||
		finalEp.Groups[2].UpstreamID != 2 || finalEp.Groups[2].Count != 1 {
		t.Fatalf("expected post-commit RUTE snapshot with groups [0(empty), 1(empty), 2(ready)], got %+v", finalEp)
	}
}

func TestSlowPathWriteAheadJournalPreservesBindingsAcrossCommitCrash(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")
	srv := newMockHotloadServer(t)
	comp1 := &fakeProgramCompiler{}

	makeSingleSvcSnap := func(svc, path, ip string) []byte {
		return []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [{
    "metadata": { "name": "` + svc + `", "namespace": "default" },
    "spec": {
      "parentRefs": [{ "name": "edge" }],
      "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "` + path + `" } }], "backendRefs": [{ "name": "` + svc + `", "port": 80 }] }]
    }
  }],
  "endpointSlices": [{
    "metadata": { "name": "` + svc + `-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "` + svc + `" } },
    "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
    "endpoints": [{ "addresses": ["` + ip + `"], "conditions": { "ready": true } }]
  }]
}`)
	}

	rec1 := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
		Compiler:         comp1,
	})

	// 1. Bootstrap A=0 cleanly to disk.
	if _, err := rec1.ReconcileOnce(context.Background(), makeSingleSvcSnap("svc-a", "/a", "10.33.0.1")); err != nil {
		t.Fatalf("bootstrap A failed: %v", err)
	}
	staleRutA, err := os.ReadFile(outRut)
	if err != nil {
		t.Fatalf("read initial routes.rut: %v", err)
	}

	// 2. Replace outRut with a directory so CommitProgram(1) for B=1 SUCCEEDS on
	// the server, the write-ahead journal (routes.rut.upstream-ids) was ALREADY
	// persisted with {A:0, B:1}, and writing outRut fails (simulating crash after commit).
	if err := os.Remove(outRut); err != nil {
		t.Fatalf("remove outRut: %v", err)
	}
	if err := os.Mkdir(outRut, 0o755); err != nil {
		t.Fatalf("mkdir outRut: %v", err)
	}
	if _, err := rec1.ReconcileOnce(context.Background(), makeSingleSvcSnap("svc-b", "/b", "10.33.0.2")); err == nil {
		t.Fatal("expected outRut write error after CommitProgram succeeded")
	}
	// Restore stale outRut (A=0) on disk while keeping the write-ahead journal (A=0, B=1).
	if err := os.Remove(outRut); err != nil {
		t.Fatalf("remove dir outRut: %v", err)
	}
	if err := os.WriteFile(outRut, staleRutA, 0o644); err != nil {
		t.Fatalf("restore stale outRut: %v", err)
	}

	// 3. Restart controller from stale outRut + write-ahead journal:
	// MUST load {A:0, B:1} and assign C=2 (NOT 1!), preserving B=1!
	comp2 := &fakeProgramCompiler{}
	rec2 := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
		Compiler:         comp2,
	})
	// After a crash before disk persistence, the restarted controller recovers
	// both endpoint and program generation floors via NonMonotonicGeneration
	// NACK retries, and MUST preserve {A:0, B:1} from the journal so C gets slot 2.
	var resC Result
	for attempt := 0; attempt < 3; attempt++ {
		resC, err = rec2.ReconcileOnce(context.Background(), makeSingleSvcSnap("svc-c", "/c", "10.33.0.3"))
		if err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("post-restart slow-path C failed after retries: %v", err)
	}
	if !resC.ProgramReloaded {
		t.Fatalf("expected C to reload program, got %+v", resC)
	}
	comp2.mu.Lock()
	srcC := comp2.sources[len(comp2.sources)-1]
	comp2.mu.Unlock()
	if !strings.Contains(srcC, "// upstream_id=2 service=default/svc-c:80") {
		t.Fatalf("expected restarted controller to load journal {A:0,B:1} and assign C=2, got:\n%s", srcC)
	}
}

func TestSlowPathRestartRecoversPreparedTransactionBeforeNextPrepare(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")
	srv := newMockHotloadServer(t)
	comp1 := &fakeProgramCompiler{}

	rec1 := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
		Compiler:         comp1,
	})

	// 1. Bootstrap /api cleanly to disk.
	if _, err := rec1.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/api", "10.34.0.1")); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}

	// 2. Start slow-path to /v2: WAL persists PendingRollbackGen=1 before PrepareProgram.
	// Server accepts PrepareProgram(1), drops Ack, AND fails immediate RollbackProgram
	// (simulating controller crash right after PrepareProgram succeeded).
	srv.mu.Lock()
	srv.dropPrepareAckOnce = true
	srv.failRollbackOnce = true
	srv.mu.Unlock()
	if _, err := rec1.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/v2", "10.34.0.1")); err == nil {
		t.Fatal("expected error when PrepareProgram Ack is dropped")
	}
	if _, _, _, hasPrepared := srv.programStats(); !hasPrepared {
		t.Fatal("expected server to remain in Prepared state before restart")
	}

	// 3. Brand-new Reconciler restarts from disk: MUST load PendingRollbackGen=1
	// from the WAL, call RollbackProgram(1) FIRST to clear TransactionInFlight,
	// and then prepare & commit /v2 at gen 2!
	comp2 := &fakeProgramCompiler{}
	rec2 := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
		Compiler:         comp2,
	})
	res, err := rec2.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/v2", "10.34.0.1"))
	if err != nil {
		t.Fatalf("restarted controller failed to recover Prepared transaction: %v", err)
	}
	if !res.ProgramReloaded || res.ProgramGeneration != 2 {
		t.Fatalf("expected restarted reload at program gen 2, got %+v", res)
	}
	activeProg, commits, ops, hasPrepared := srv.programStats()
	if activeProg != 2 || hasPrepared || len(commits) != 1 || commits[0] != 2 {
		t.Fatalf("unexpected server state after restart recovery: active=%d hasPrepared=%v commits=%v", activeProg, hasPrepared, commits)
	}
	wantOps := []programOpRecord{
		{op: snapshot.ControlOpPrepareProgram, gen: 1},
		{op: snapshot.ControlOpRollback, gen: 1}, // failed immediate rollback before crash
		{op: snapshot.ControlOpRollback, gen: 1}, // retried after restart from WAL
		{op: snapshot.ControlOpPrepareProgram, gen: 2},
		{op: snapshot.ControlOpCommit, gen: 2},
	}
	if len(ops) != len(wantOps) {
		t.Fatalf("progOps=%+v, want %+v", ops, wantOps)
	}
	for i := range wantOps {
		if ops[i] != wantOps[i] {
			t.Fatalf("progOps[%d]=%+v, want %+v (full=%+v)", i, ops[i], wantOps[i], ops)
		}
	}
}

func TestSlowPathRestartRecoversUncertainTopologyAfterCommitCrash(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")
	srv := newMockHotloadServer(t)
	comp1 := &fakeProgramCompiler{}

	rec1 := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
		Compiler:         comp1,
	})

	// 1. Bootstrap /api cleanly to disk.
	snapAPI := sampleSnapshotWithPathJSON("/api", "10.35.0.1")
	if _, err := rec1.ReconcileOnce(context.Background(), snapAPI); err != nil {
		t.Fatalf("bootstrap /api failed: %v", err)
	}
	staleRutAPI, err := os.ReadFile(outRut)
	if err != nil {
		t.Fatalf("read initial routes.rut: %v", err)
	}

	// 2. Commit /v2 on server, but fail OutRutPath write (simulating crash right after CommitProgram).
	if err := os.Remove(outRut); err != nil {
		t.Fatalf("remove outRut: %v", err)
	}
	if err := os.Mkdir(outRut, 0o755); err != nil {
		t.Fatalf("mkdir outRut: %v", err)
	}
	if _, err := rec1.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/v2", "10.35.0.1")); err == nil {
		t.Fatal("expected outRut write error after CommitProgram succeeded")
	}
	// Restore stale /api routes.rut while keeping the WAL (which recorded /v2 commit + ProgramStateUncertain=true).
	if err := os.Remove(outRut); err != nil {
		t.Fatalf("remove dir outRut: %v", err)
	}
	if err := os.WriteFile(outRut, staleRutAPI, 0o644); err != nil {
		t.Fatalf("restore stale outRut: %v", err)
	}

	// 3. Brand-new Reconciler restarts and receives desired /api:
	// MUST NOT treat /api as a no-op! Must recompile & commit /api at gen 2 so /v2 is replaced!
	comp2 := &fakeProgramCompiler{}
	rec2 := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
		Compiler:         comp2,
	})
	res, err := rec2.ReconcileOnce(context.Background(), snapAPI)
	if err != nil {
		t.Fatalf("post-restart revert to /api failed: %v", err)
	}
	if !res.Changed || !res.ProgramReloaded || res.ProgramGeneration != 2 {
		t.Fatalf("expected post-restart revert to recompile & commit /api at gen 2, got %+v", res)
	}
	if comp2.callCount() != 1 {
		t.Fatalf("expected 1 compiler call to replace /v2 with /api, got %d", comp2.callCount())
	}
	activeProg, commits, _, _ := srv.programStats()
	if activeProg != 2 || len(commits) != 2 || commits[0] != 1 || commits[1] != 2 {
		t.Fatalf("expected commits [1 (/v2), 2 (/api)], got active=%d commits=%v", activeProg, commits)
	}
}

func TestSlowPathIgnoresRejectedUnsupportedListenerWithoutRestartError(t *testing.T) {
	srv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}
	rec := NewReconciler(Config{
		OutRutPath:    filepath.Join(t.TempDir(), "routes.rut"),
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
		Compiler:      comp,
	})

	// 1. Bootstrap with HTTP:8080 Gateway.
	if _, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/api", "10.36.0.1")); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}

	// 2. Add an unsupported HTTPS:443 listener to the Gateway alongside an endpoint update:
	// the translator rejects HTTPS:443 (Accepted=False) and keeps listen :8080 unchanged,
	// so ReconcileOnce MUST NOT return ErrListenerReloadUnsupported!
	snapWithRejectedHTTPS := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": {
      "gatewayClassName": "rut",
      "listeners": [
        { "name": "http", "port": 8080, "protocol": "HTTP" },
        { "name": "https-unsupported", "port": 443, "protocol": "HTTPS" }
      ]
    }
  }],
  "httpRoutes": [{
    "metadata": { "name": "api", "namespace": "default" },
    "spec": {
      "parentRefs": [{ "name": "edge" }],
      "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/api" } }], "backendRefs": [{ "name": "api-svc", "port": 80 }] }]
    }
  }],
  "services": [{
    "metadata": { "name": "api-svc", "namespace": "default" },
    "spec": { "ports": [{ "port": 80, "targetPort": 8080, "protocol": "TCP" }] }
  }],
  "endpointSlices": [{
    "metadata": { "name": "api-svc-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "api-svc" } },
    "addressType": "IPv4", "ports": [{ "port": 8080, "protocol": "TCP" }],
    "endpoints": [{ "addresses": ["10.36.0.2"], "conditions": { "ready": true } }]
  }]
}`)
	res, err := rec.ReconcileOnce(context.Background(), snapWithRejectedHTTPS)
	if err != nil {
		t.Fatalf("rejected unsupported HTTPS listener must not fail reconciliation: %v", err)
	}
	if !res.Changed || res.ProgramReloaded || !res.UdsPushed || res.Generation != 2 {
		t.Fatalf("expected fast-path endpoint update gen 2 without program reload, got %+v", res)
	}
	if comp.callCount() != 0 {
		t.Fatalf("expected 0 compiler calls when only a rejected listener was added, got %d", comp.callCount())
	}
}

func TestFileOnlyModeDoesNotExhaustUpstreamSlotsAcrossReplacements(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")

	rec := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
	})

	for i := 0; i < 40; i++ {
		svcName := "svc-" + string(rune('a'+(i/26))) + string(rune('a'+(i%26)))
		snap := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [{
    "metadata": { "name": "r", "namespace": "default" },
    "spec": {
      "parentRefs": [{ "name": "edge" }],
      "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/api" } }], "backendRefs": [{ "name": "` + svcName + `", "port": 80 }] }]
    }
  }],
  "endpointSlices": [{
    "metadata": { "name": "` + svcName + `-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "` + svcName + `" } },
    "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
    "endpoints": [{ "addresses": ["10.37.0.1"], "conditions": { "ready": true } }]
  }]
}`)
		if _, err := rec.ReconcileOnce(context.Background(), snap); err != nil {
			t.Fatalf("file-only replacement %d (%s) failed: %v", i, svcName, err)
		}
	}
}

func TestNewReconcilerFailsClosedOnCorruptOrUnreadableHotloadJournal(t *testing.T) {
	t.Run("UnreadableJournalDirectory", func(t *testing.T) {
		dir := t.TempDir()
		outRut := filepath.Join(dir, "routes.rut")
		// Place a directory at the journal path so os.ReadFile fails with EISDIR (even under root).
		if err := os.Mkdir(hotloadJournalPath(outRut), 0o755); err != nil {
			t.Fatalf("mkdir journal path: %v", err)
		}
		srv := newMockHotloadServer(t)
		comp := &fakeProgramCompiler{}
		rec := NewReconciler(Config{
			OutRutPath:    outRut,
			UdsSocketPath: srv.sockPath,
			UdsTimeout:    time.Second,
			Compiler:      comp,
		})
		if rec.Status().LastError == "" {
			t.Fatal("expected init error to be recorded in Status().LastError")
		}
		if _, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/api", "10.38.0.1")); err == nil {
			t.Fatal("expected ReconcileOnce to fail closed when hotload journal cannot be read")
		}
		if comp.callCount() != 0 || len(srv.recordedAllOps()) != 0 {
			t.Fatalf("expected 0 compiler calls and 0 UDS ops on unreadable journal, got comp=%d ops=%+v",
				comp.callCount(), srv.recordedAllOps())
		}
	})

	t.Run("TruncatedEmptyJournalFile", func(t *testing.T) {
		dir := t.TempDir()
		outRut := filepath.Join(dir, "routes.rut")
		if err := os.WriteFile(hotloadJournalPath(outRut), nil, 0o600); err != nil {
			t.Fatalf("write empty journal: %v", err)
		}
		srv := newMockHotloadServer(t)
		rec := NewReconciler(Config{
			OutRutPath:    outRut,
			UdsSocketPath: srv.sockPath,
			UdsTimeout:    time.Second,
		})
		if _, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/api", "10.38.0.1")); err == nil {
			t.Fatal("expected ReconcileOnce to fail closed on 0-byte corrupt journal")
		}
		if len(srv.recordedAllOps()) != 0 {
			t.Fatalf("expected 0 UDS ops on empty journal, got %+v", srv.recordedAllOps())
		}
	})

	t.Run("MalformedJSONJournalFile", func(t *testing.T) {
		dir := t.TempDir()
		outRut := filepath.Join(dir, "routes.rut")
		if err := os.WriteFile(hotloadJournalPath(outRut), []byte("{not-json"), 0o600); err != nil {
			t.Fatalf("write malformed journal: %v", err)
		}
		srv := newMockHotloadServer(t)
		rec := NewReconciler(Config{
			OutRutPath:    outRut,
			UdsSocketPath: srv.sockPath,
			UdsTimeout:    time.Second,
		})
		if _, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/api", "10.38.0.1")); err == nil {
			t.Fatal("expected ReconcileOnce to fail closed on malformed JSON journal")
		}
		if len(srv.recordedAllOps()) != 0 {
			t.Fatalf("expected 0 UDS ops on malformed journal, got %+v", srv.recordedAllOps())
		}
	})
}

func TestFileOnlyModeAllowsManyEmptyServicesAlongsideHealthyService(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")

	rec := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
	})

	// 1 healthy Service + 35 empty Services (> MaxUpstreams=32 total Services,
	// but only 1 emitted upstream declaration): file-only mode must succeed!
	var routes []string
	var slices []string
	routes = append(routes, `{
      "metadata": { "name": "healthy", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/healthy" } }], "backendRefs": [{ "name": "healthy-svc", "port": 80 }] }]
      }
    }`)
	slices = append(slices, `{
      "metadata": { "name": "healthy-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "healthy-svc" } },
      "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["10.39.0.1"], "conditions": { "ready": true } }]
    }`)
	for i := 0; i < 35; i++ {
		name := "empty-" + string(rune('a'+(i/26))) + string(rune('a'+(i%26)))
		routes = append(routes, `{
      "metadata": { "name": "`+name+`", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/`+name+`" } }], "backendRefs": [{ "name": "`+name+`-svc", "port": 80 }] }]
      }
    }`)
		slices = append(slices, `{
      "metadata": { "name": "`+name+`-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "`+name+`-svc" } },
      "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": []
    }`)
	}

	snap := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [` + strings.Join(routes, ",") + `],
  "endpointSlices": [` + strings.Join(slices, ",") + `]
}`)

	res, err := rec.ReconcileOnce(context.Background(), snap)
	if err != nil {
		t.Fatalf("file-only mode with 1 healthy + 35 empty Services failed: %v", err)
	}
	if !res.Changed || res.EndpointCount != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestBootstrapWithEmptyServiceAlignsSlotsOnLiveUdsUpgrade(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")

	// Snapshot has empty Service "aaa-svc" sorting lexicographically before
	// healthy Service "bbb-svc".
	snap := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [
    {
      "metadata": { "name": "aaa", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/aaa" } }], "backendRefs": [{ "name": "aaa-svc", "port": 80 }] }]
      }
    },
    {
      "metadata": { "name": "bbb", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/bbb" } }], "backendRefs": [{ "name": "bbb-svc", "port": 80 }] }]
      }
    }
  ],
  "endpointSlices": [
    {
      "metadata": { "name": "aaa-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "aaa-svc" } },
      "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": []
    },
    {
      "metadata": { "name": "bbb-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "bbb-svc" } },
      "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
      "endpoints": [{ "addresses": ["10.41.0.2"], "conditions": { "ready": true } }]
    }
  ]
}`)

	// 1. File-only bootstrap omits empty aaa-svc, emits bbb-svc at compiler slot 0,
	// and persists `// rut-upstream-ids: default/bbb-svc:80=0` (no aaa-svc).
	bootstrap := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
	})
	if _, err := bootstrap.ReconcileOnce(context.Background(), snap); err != nil {
		t.Fatalf("file-only bootstrap failed: %v", err)
	}
	bootRut, err := os.ReadFile(outRut)
	if err != nil {
		t.Fatalf("read bootstrapped routes.rut: %v", err)
	}
	if !strings.Contains(string(bootRut), "// rut-upstream-ids: default/bbb-svc:80=0\n") {
		t.Fatalf("expected bootstrapped header with only bbb-svc=0, got:\n%s", string(bootRut))
	}
	if !strings.Contains(string(bootRut), `upstream svc_0 at "10.41.0.2:80"`) {
		t.Fatalf("expected bbb-svc emitted at slot 0 in bootstrapped .rut, got:\n%s", string(bootRut))
	}

	// 2. Live UDS controller with compiler starts from bootstrapped files:
	// MUST detect topology difference (aaa-svc upgrading from static 503 to
	// dynamic forwarding), preserve bbb-svc at slot 0, assign aaa-svc to slot 1,
	// and compile + commit the upgraded program cleanly!
	srv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}
	live := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
		Compiler:         comp,
	})
	res, err := live.ReconcileOnce(context.Background(), snap)
	if err != nil {
		t.Fatalf("live UDS upgrade after bootstrap failed: %v", err)
	}
	if !res.ProgramReloaded || res.ProgramGeneration != 1 {
		t.Fatalf("expected slow-path upgrade reload gen 1, got %+v", res)
	}
	comp.mu.Lock()
	upgradedSrc := comp.sources[len(comp.sources)-1]
	comp.mu.Unlock()
	if !strings.Contains(upgradedSrc, "// upstream_id=0 service=default/bbb-svc:80") ||
		!strings.Contains(upgradedSrc, "// upstream_id=1 service=default/aaa-svc:80") {
		t.Fatalf("expected bbb-svc preserved at slot 0 and aaa-svc assigned slot 1, got:\n%s", upgradedSrc)
	}
	_, _, epSnap := srv.snapshotStats()
	if epSnap == nil || len(epSnap.Groups) != 2 ||
		epSnap.Groups[0].UpstreamID != 0 || epSnap.Groups[0].Count != 1 ||
		epSnap.Groups[1].UpstreamID != 1 || epSnap.Groups[1].Count != 0 {
		t.Fatalf("expected RUTE groups [0(bbb=1 ep), 1(aaa=0 ep)], got %+v", epSnap)
	}
}

func TestBootstrapMultiPortServiceEmptyPortUpgradesOnLiveUds(t *testing.T) {
	dir := t.TempDir()
	outRut := filepath.Join(dir, "routes.rut")
	outEndpoints := filepath.Join(dir, "endpoints.bin")

	// Single multi-port Service "multi-svc" with port 80 healthy and port 81 empty.
	snap := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [
    {
      "metadata": { "name": "p80", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/p80" } }], "backendRefs": [{ "name": "multi-svc", "port": 80 }] }]
      }
    },
    {
      "metadata": { "name": "p81", "namespace": "default" },
      "spec": {
        "parentRefs": [{ "name": "edge" }],
        "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/p81" } }], "backendRefs": [{ "name": "multi-svc", "port": 81 }] }]
      }
    }
  ],
  "services": [{
    "metadata": { "name": "multi-svc", "namespace": "default" },
    "spec": {
      "ports": [
        { "name": "http80", "port": 80, "targetPort": 8080, "protocol": "TCP" },
        { "name": "http81", "port": 81, "targetPort": 8081, "protocol": "TCP" }
      ]
    }
  }],
  "endpointSlices": [{
    "metadata": { "name": "multi-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "multi-svc" } },
    "addressType": "IPv4",
    "ports": [{ "name": "http80", "port": 8080, "protocol": "TCP" }],
    "endpoints": [{ "addresses": ["10.42.0.1"], "conditions": { "ready": true } }]
  }]
}`)

	// 1. File-only bootstrap emits only multi-svc:80 (slot 0); multi-svc:81 bakes static 503.
	bootstrap := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
	})
	if _, err := bootstrap.ReconcileOnce(context.Background(), snap); err != nil {
		t.Fatalf("file-only bootstrap failed: %v", err)
	}
	bootRut, err := os.ReadFile(outRut)
	if err != nil {
		t.Fatalf("read bootstrapped routes.rut: %v", err)
	}
	if !strings.Contains(string(bootRut), "// rut-upstream-ids: default/multi-svc:80=0\n") {
		t.Fatalf("expected bootstrapped header with only multi-svc:80=0, got:\n%s", string(bootRut))
	}

	// 2. Live UDS controller with compiler starts from bootstrapped files:
	// MUST detect topology mismatch for port 81 and run slow-path upgrade!
	srv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}
	live := NewReconciler(Config{
		OutRutPath:       outRut,
		OutEndpointsPath: outEndpoints,
		UdsSocketPath:    srv.sockPath,
		UdsTimeout:       time.Second,
		Compiler:         comp,
	})
	res, err := live.ReconcileOnce(context.Background(), snap)
	if err != nil {
		t.Fatalf("live UDS upgrade failed: %v", err)
	}
	if !res.ProgramReloaded || res.ProgramGeneration != 1 {
		t.Fatalf("expected ProgramReloaded=true to upgrade multi-svc:81 from static 503, got %+v", res)
	}
	comp.mu.Lock()
	upgradedSrc := comp.sources[len(comp.sources)-1]
	comp.mu.Unlock()
	if !strings.Contains(upgradedSrc, "// upstream_id=0 service=default/multi-svc:80") ||
		!strings.Contains(upgradedSrc, "// upstream_id=1 service=default/multi-svc:81") {
		t.Fatalf("expected multi-svc:80=0 and multi-svc:81=1 in upgraded .rut, got:\n%s", upgradedSrc)
	}
}

func TestNewReconcilerFailsClosedWithoutOutRutPathInSlowPathMode(t *testing.T) {
	srv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}
	rec := NewReconciler(Config{
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
		Compiler:      comp,
	})
	if rec.Status().LastError == "" {
		t.Fatal("expected init error recorded when OutRutPath is empty in live slow-path mode")
	}
	if _, err := rec.ReconcileOnce(context.Background(), sampleSnapshotWithPathJSON("/api", "10.43.0.1")); err == nil {
		t.Fatal("expected ReconcileOnce to fail closed without OutRutPath in live slow-path mode")
	}
	if comp.callCount() != 0 || len(srv.recordedAllOps()) != 0 {
		t.Fatalf("expected 0 compiler calls and 0 UDS ops, got comp=%d ops=%+v", comp.callCount(), srv.recordedAllOps())
	}
}

func TestSlowPathIngressOnlyAddingGatewayOnSamePortSucceeds(t *testing.T) {
	srv := newMockHotloadServer(t)
	comp := &fakeProgramCompiler{}
	rec := NewReconciler(Config{
		OutRutPath:    filepath.Join(t.TempDir(), "routes.rut"),
		UdsSocketPath: srv.sockPath,
		UdsTimeout:    time.Second,
		Compiler:      comp,
	})

	// 1. Bootstrap Ingress-only deployment (implicit HTTP listener on port 8080).
	snapIngressOnly := []byte(`{
  "ingresses": [{
    "metadata": { "name": "web", "namespace": "default" },
    "spec": {
      "ingressClassName": "rut",
      "rules": [{
        "http": {
          "paths": [{
            "path": "/ing",
            "pathType": "Prefix",
            "backend": { "service": { "name": "web-svc", "port": { "number": 80 } } }
          }]
        }
      }]
    }
  }],
  "endpointSlices": [{
    "metadata": { "name": "web-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "web-svc" } },
    "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
    "endpoints": [{ "addresses": ["10.44.0.1"], "conditions": { "ready": true } }]
  }]
}`)
	if _, err := rec.ReconcileOnce(context.Background(), snapIngressOnly); err != nil {
		t.Fatalf("Ingress-only bootstrap failed: %v", err)
	}

	// 2. Add a Gateway on the same HTTP port 8080 + HTTPRoute:
	// effective listen socket (:8080 HTTP) is unchanged -> MUST succeed via slow-path hotload!
	snapWithGateway := []byte(`{
  "gateways": [{
    "metadata": { "name": "edge", "namespace": "default" },
    "spec": { "gatewayClassName": "rut", "listeners": [{ "name": "http", "port": 8080, "protocol": "HTTP" }] }
  }],
  "httpRoutes": [{
    "metadata": { "name": "api", "namespace": "default" },
    "spec": {
      "parentRefs": [{ "name": "edge" }],
      "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/api" } }], "backendRefs": [{ "name": "web-svc", "port": 80 }] }]
    }
  }],
  "ingresses": [{
    "metadata": { "name": "web", "namespace": "default" },
    "spec": {
      "ingressClassName": "rut",
      "rules": [{
        "http": {
          "paths": [{
            "path": "/ing",
            "pathType": "Prefix",
            "backend": { "service": { "name": "web-svc", "port": { "number": 80 } } }
          }]
        }
      }]
    }
  }],
  "endpointSlices": [{
    "metadata": { "name": "web-1", "namespace": "default", "labels": { "kubernetes.io/service-name": "web-svc" } },
    "addressType": "IPv4", "ports": [{ "port": 80, "protocol": "TCP" }],
    "endpoints": [{ "addresses": ["10.44.0.1"], "conditions": { "ready": true } }]
  }]
}`)
	res, err := rec.ReconcileOnce(context.Background(), snapWithGateway)
	if err != nil {
		t.Fatalf("adding Gateway on same port 8080 after Ingress-only bootstrap should succeed, got: %v", err)
	}
	if !res.ProgramReloaded || res.ProgramGeneration != 1 {
		t.Fatalf("expected slow-path program reload gen 1, got %+v", res)
	}
}
