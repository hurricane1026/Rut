package snapshot

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/model"
)

func boolPtr(v bool) *bool { return &v }

func TestDualStackEndpointSnapshotRoundTripAndWireExactness(t *testing.T) {
	slices := []model.EndpointSlice{
		{
			Metadata: model.ObjectMeta{
				Name:      "api-v4",
				Namespace: "prod",
				Labels:    map[string]string{ServiceNameLabel: "api"},
			},
			AddressType: "IPv4",
			Ports:       []model.EndpointPort{{Port: 8080}},
			Endpoints: []model.Endpoint{
				{
					Addresses:  []string{"10.0.0.2"},
					Conditions: model.EndpointConditions{Ready: boolPtr(true)},
					Zone:       "us-east-1b",
					Weight:     5,
				},
				{
					Addresses:  []string{"10.0.0.1"},
					Conditions: model.EndpointConditions{Ready: boolPtr(false), Serving: boolPtr(true)},
					Zone:       "us-east-1a",
					Weight:     2,
				},
				{
					Addresses:  []string{"10.0.0.3"},
					Conditions: model.EndpointConditions{Ready: boolPtr(false), Terminating: boolPtr(true)},
					Zone:       "us-east-1a",
				},
				{
					// Not ready, not serving, not terminating -> must be excluded.
					Addresses:  []string{"10.0.0.4"},
					Conditions: model.EndpointConditions{Ready: boolPtr(false)},
					Zone:       "us-east-1a",
				},
			},
		},
		{
			Metadata: model.ObjectMeta{
				Name:      "api-v6",
				Namespace: "prod",
				Labels:    map[string]string{ServiceNameLabel: "api"},
			},
			AddressType: "IPv6",
			Ports:       []model.EndpointPort{{Port: 8080}},
			Endpoints: []model.Endpoint{
				{
					Addresses:  []string{"2001:db8::1"},
					Conditions: model.EndpointConditions{Ready: boolPtr(true)},
					Zone:       "us-east-1a",
					Weight:     3,
				},
			},
		},
	}

	upstreamIDs := map[model.BackendKey]uint32{
		{Namespace: "prod", Service: "api", Port: 8080}: 7,
	}

	snap, err := BuildEndpointSnapshot(42, slices, upstreamIDs, nil)
	if err != nil {
		t.Fatalf("BuildEndpointSnapshot failed: %v", err)
	}

	wire, err := EncodeEndpointSnapshot(snap)
	if err != nil {
		t.Fatalf("EncodeEndpointSnapshot failed: %v", err)
	}

	// Verify exact RUTE v1 header bytes (little-endian).
	expectedLen := EncodedSize(1, 4) // 3 IPv4 (10.0.0.1 draining, 10.0.0.2 ready, 10.0.0.3 terminating) + 1 IPv6
	if len(wire) != expectedLen {
		t.Fatalf("expected wire len %d, got %d", expectedLen, len(wire))
	}
	// Little-endian 0x52555445 -> bytes 0x45, 0x54, 0x55, 0x52 ("ETUR").
	if !bytes.Equal(wire[0:4], []byte{0x45, 0x54, 0x55, 0x52}) {
		t.Fatalf("unexpected magic bytes: %x", wire[0:4])
	}
	if got := binary.LittleEndian.Uint16(wire[4:6]); got != 1 {
		t.Fatalf("expected schema version 1, got %d", got)
	}
	if got := binary.LittleEndian.Uint16(wire[6:8]); got != 0 {
		t.Fatalf("expected reserved1=0, got %d", got)
	}
	if got := binary.LittleEndian.Uint64(wire[8:16]); got != 42 {
		t.Fatalf("expected generation=42, got %d", got)
	}
	if got := binary.LittleEndian.Uint32(wire[16:20]); got != 1 {
		t.Fatalf("expected group_count=1, got %d", got)
	}
	if got := binary.LittleEndian.Uint32(wire[20:24]); got != 4 {
		t.Fatalf("expected endpoint_count=4, got %d", got)
	}
	if got := binary.LittleEndian.Uint32(wire[24:28]); got != uint32(expectedLen-64) {
		t.Fatalf("expected payload_len=%d, got %d", expectedLen-64, got)
	}
	if got := binary.LittleEndian.Uint32(wire[28:32]); got != 0 {
		t.Fatalf("expected reserved2=0, got %d", got)
	}

	// Independently verify SHA-256 over (header with bytes [32..64) zeroed || payload).
	checkBuf := make([]byte, len(wire))
	copy(checkBuf, wire)
	for i := 32; i < 64; i++ {
		checkBuf[i] = 0
	}
	wantDigest := sha256.Sum256(checkBuf)
	if !bytes.Equal(wire[32:64], wantDigest[:]) {
		t.Fatalf("SHA-256 mismatch: got %x, want %x", wire[32:64], wantDigest)
	}

	// Round-trip decode and inspect records.
	decoded, err := DecodeEndpointSnapshot(wire)
	if err != nil {
		t.Fatalf("DecodeEndpointSnapshot failed: %v", err)
	}
	if decoded.Generation != 42 || len(decoded.Groups) != 1 || len(decoded.Endpoints) != 4 {
		t.Fatalf("unexpected decoded summary: gen=%d groups=%d eps=%d",
			decoded.Generation, len(decoded.Groups), len(decoded.Endpoints))
	}
	if decoded.Groups[0] != (GroupSlice{UpstreamID: 7, Offset: 0, Count: 4}) {
		t.Fatalf("unexpected group slice: %+v", decoded.Groups[0])
	}

	// Verify sorted order: IPv4 10.0.0.1 (draining), 10.0.0.2 (ready), 10.0.0.3 (terminating), IPv6 2001:db8::1.
	ep0 := decoded.Endpoints[0]
	if ep0.Family != EndpointFamilyIPv4 || !ep0.IsDraining() || ep0.IsTerminating() || ep0.ZoneID != 1 || ep0.Weight != 2 {
		t.Fatalf("unexpected ep0: %+v", ep0)
	}
	ep1 := decoded.Endpoints[1]
	if ep1.Family != EndpointFamilyIPv4 || !ep1.IsEligible() || ep1.ZoneID != 2 || ep1.Weight != 5 {
		t.Fatalf("unexpected ep1: %+v", ep1)
	}
	ep2 := decoded.Endpoints[2]
	if ep2.Family != EndpointFamilyIPv4 || !ep2.IsTerminating() || ep2.Weight != 1 {
		t.Fatalf("unexpected ep2: %+v", ep2)
	}
	ep3 := decoded.Endpoints[3]
	wantV6 := netip.MustParseAddr("2001:db8::1").As16()
	if ep3.Family != EndpointFamilyIPv6 || ep3.Addr != wantV6 || ep3.ZoneID != 1 || ep3.Weight != 3 {
		t.Fatalf("unexpected ep3: %+v", ep3)
	}
}

func TestEndpointSnapshotScale320Endpoints(t *testing.T) {
	const numGroups = 4
	const epsPerGroup = 80 // 320 total endpoints

	var slices []model.EndpointSlice
	upstreamIDs := make(map[model.BackendKey]uint32, numGroups)

	for g := 0; g < numGroups; g++ {
		svc := fmt.Sprintf("svc-%02d", g)
		upstreamIDs[model.BackendKey{Namespace: "scale", Service: svc, Port: 8080}] = uint32(g + 1)

		var eps []model.Endpoint
		for i := 0; i < epsPerGroup; i++ {
			eps = append(eps, model.Endpoint{
				Addresses:  []string{fmt.Sprintf("10.%d.%d.%d", g+1, i/250, (i%250)+1)},
				Conditions: model.EndpointConditions{Ready: boolPtr(true)},
				Zone:       fmt.Sprintf("zone-%d", i%3),
				Weight:     1,
			})
		}
		slices = append(slices, model.EndpointSlice{
			Metadata: model.ObjectMeta{
				Name:      svc + "-slice",
				Namespace: "scale",
				Labels:    map[string]string{ServiceNameLabel: svc},
			},
			AddressType: "IPv4",
			Ports:       []model.EndpointPort{{Port: 8080}},
			Endpoints:   eps,
		})
	}

	snap, err := BuildEndpointSnapshot(100, slices, upstreamIDs, nil)
	if err != nil {
		t.Fatalf("BuildEndpointSnapshot failed: %v", err)
	}
	wire, err := EncodeEndpointSnapshot(snap)
	if err != nil {
		t.Fatalf("EncodeEndpointSnapshot failed: %v", err)
	}
	decoded, err := DecodeEndpointSnapshot(wire)
	if err != nil {
		t.Fatalf("DecodeEndpointSnapshot failed: %v", err)
	}
	if len(decoded.Groups) != numGroups || len(decoded.Endpoints) != numGroups*epsPerGroup {
		t.Fatalf("expected %d groups and %d endpoints, got %d and %d",
			numGroups, numGroups*epsPerGroup, len(decoded.Groups), len(decoded.Endpoints))
	}
}

func TestEndpointSnapshotRejectsCorruption(t *testing.T) {
	snap := &EndpointSnapshot{
		Generation: 1,
		Groups:     []GroupSlice{{UpstreamID: 1, Offset: 0, Count: 1}},
		Endpoints: []EndpointRecord{
			{
				Family: EndpointFamilyIPv4,
				Flags:  0,
				Port:   8080,
				Weight: 1,
				Addr:   [16]byte{127, 0, 0, 1},
			},
		},
	}
	wire, err := EncodeEndpointSnapshot(snap)
	if err != nil {
		t.Fatalf("encode failed: %v", err)
	}

	// Bad magic.
	badMagic := append([]byte(nil), wire...)
	badMagic[0] ^= 0xff
	if _, err := DecodeEndpointSnapshot(badMagic); !errors.Is(err, ErrBadMagic) {
		t.Fatalf("expected ErrBadMagic, got %v", err)
	}

	// Checksum mismatch on payload bit flip.
	badPayload := append([]byte(nil), wire...)
	badPayload[len(badPayload)-1] ^= 0x01
	if _, err := DecodeEndpointSnapshot(badPayload); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}

	// Non-zero reserved byte.
	badRes := append([]byte(nil), wire...)
	badRes[6] = 1
	if _, err := DecodeEndpointSnapshot(badRes); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader, got %v", err)
	}

	// Truncated buffer.
	if _, err := DecodeEndpointSnapshot(wire[:63]); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader for truncated header, got %v", err)
	}
}

func TestHotloadControlFrameRoundTripAndCorruption(t *testing.T) {
	ops := []ControlOp{
		ControlOpPrepareProgram,
		ControlOpCommit,
		ControlOpApplyEndpointSnapshot,
		ControlOpApplySniSnapshot,
		ControlOpAck,
		ControlOpNack,
	}

	for i, op := range ops {
		var payload []byte
		if i%2 == 0 {
			payload = []byte(fmt.Sprintf("payload-for-op-%d", op))
		}
		frame, err := EncodeControlFrame(op, uint16(i), uint64(100+i), payload)
		if err != nil {
			t.Fatalf("EncodeControlFrame(op=%d) failed: %v", op, err)
		}

		// Verify big-endian "RUTH" magic on wire.
		if string(frame[0:4]) != "RUTH" {
			t.Fatalf("expected big-endian RUTH magic, got %q", frame[0:4])
		}
		if binary.BigEndian.Uint16(frame[4:6]) != 1 {
			t.Fatalf("expected version 1")
		}
		if frame[6] != uint8(op) || frame[7] != 0 {
			t.Fatalf("unexpected op/reserved0: %d/%d", frame[6], frame[7])
		}
		wantDigest := sha256.Sum256(payload)
		if !bytes.Equal(frame[24:56], wantDigest[:]) {
			t.Fatalf("payload SHA-256 mismatch for op %d", op)
		}

		hdr, decPayload, err := DecodeControlFrame(frame)
		if err != nil {
			t.Fatalf("DecodeControlFrame(op=%d) failed: %v", op, err)
		}
		if hdr.Op != op || hdr.StatusCode != uint16(i) || hdr.Generation != uint64(100+i) ||
			int(hdr.PayloadLen) != len(payload) || !bytes.Equal(decPayload, payload) {
			t.Fatalf("round-trip mismatch for op %d: hdr=%+v payload=%q", op, hdr, decPayload)
		}
	}

	// Corruption cases.
	valid, err := EncodeControlFrame(ControlOpApplyEndpointSnapshot, 0, 9, []byte("RUTE-data"))
	if err != nil {
		t.Fatalf("encode failed: %v", err)
	}

	badMagic := append([]byte(nil), valid...)
	badMagic[0] = 'X'
	if _, _, err := DecodeControlFrame(badMagic); !errors.Is(err, ErrFrameInvalidMagic) {
		t.Fatalf("expected ErrFrameInvalidMagic, got %v", err)
	}

	badReserved := append([]byte(nil), valid...)
	badReserved[11] = 1
	if _, _, err := DecodeControlFrame(badReserved); !errors.Is(err, ErrFrameNonZeroReserved) {
		t.Fatalf("expected ErrFrameNonZeroReserved, got %v", err)
	}

	badChecksum := append([]byte(nil), valid...)
	badChecksum[len(badChecksum)-1] ^= 0x80
	if _, _, err := DecodeControlFrame(badChecksum); !errors.Is(err, ErrFrameChecksumMismatch) {
		t.Fatalf("expected ErrFrameChecksumMismatch, got %v", err)
	}

	if _, _, err := DecodeControlFrame(valid[:len(valid)-1]); !errors.Is(err, ErrFrameTruncatedPayload) {
		t.Fatalf("expected ErrFrameTruncatedPayload, got %v", err)
	}
}

func TestWriteAtomicSnapshot(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sub", "endpoints.bin")

	first := []byte("generation-1-payload")
	if err := WriteAtomicSnapshot(target, first); err != nil {
		t.Fatalf("first WriteAtomicSnapshot failed: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, first) {
		t.Fatalf("first read mismatch: got=%q err=%v", got, err)
	}

	second := []byte("generation-2-payload-updated")
	if err := WriteAtomicSnapshot(target, second); err != nil {
		t.Fatalf("second WriteAtomicSnapshot failed: %v", err)
	}
	got, err = os.ReadFile(target)
	if err != nil || !bytes.Equal(got, second) {
		t.Fatalf("second read mismatch: got=%q err=%v", got, err)
	}

	// Ensure no leftover temporary files remain in the target directory.
	entries, err := os.ReadDir(filepath.Dir(target))
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "endpoints.bin" {
		t.Fatalf("unexpected files in directory: %v", entries)
	}
}

func TestBuildEndpointSnapshotWithServicesPortMapping(t *testing.T) {
	services := []model.Service{
		{
			Metadata: model.ObjectMeta{Name: "api", Namespace: "prod"},
			Spec: model.ServiceSpec{
				Ports: []model.ServicePort{
					{Name: "http", Port: 80, TargetPort: model.IntOrString{IntVal: 8080}},
					{Name: "grpc", Port: 443, TargetPort: model.IntOrString{StrVal: "grpc-port"}},
				},
			},
		},
	}
	slices := []model.EndpointSlice{
		{
			Metadata: model.ObjectMeta{
				Name:      "api-slice",
				Namespace: "prod",
				Labels:    map[string]string{ServiceNameLabel: "api"},
			},
			AddressType: "IPv4",
			Ports: []model.EndpointPort{
				{Name: "http", Port: 8080},
				{Name: "grpc", Port: 9090},
			},
			Endpoints: []model.Endpoint{
				{Addresses: []string{"10.10.0.1"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}},
			},
		},
	}
	upstreamIDs := map[model.BackendKey]uint32{
		{Namespace: "prod", Service: "api", Port: 80}:  1,
		{Namespace: "prod", Service: "api", Port: 443}: 2,
	}

	snap, err := BuildEndpointSnapshotWithServices(5, slices, services, upstreamIDs, nil)
	if err != nil {
		t.Fatalf("BuildEndpointSnapshotWithServices failed: %v", err)
	}
	if len(snap.Groups) != 2 || len(snap.Endpoints) != 2 {
		t.Fatalf("expected 2 groups & 2 endpoints, got %d & %d", len(snap.Groups), len(snap.Endpoints))
	}
	if snap.Endpoints[0].Port != 8080 || snap.Endpoints[1].Port != 9090 {
		t.Fatalf("expected mapped ports 8080 and 9090, got %d and %d", snap.Endpoints[0].Port, snap.Endpoints[1].Port)
	}
}

func TestBuildEndpointSnapshotSelectsTCPPortOnly(t *testing.T) {
	services := []model.Service{{
		Metadata: model.ObjectMeta{Name: "mixed", Namespace: "prod"},
		Spec: model.ServiceSpec{
			Ports: []model.ServicePort{
				{Name: "udp-alt", Protocol: "UDP", Port: 80, TargetPort: model.IntOrString{IntVal: 9090}},
				{Name: "http", Protocol: "TCP", Port: 80, TargetPort: model.IntOrString{IntVal: 8080}},
			},
		},
	}}
	slices := []model.EndpointSlice{
		{
			Metadata:    model.ObjectMeta{Name: "mixed-slice", Namespace: "prod", Labels: map[string]string{ServiceNameLabel: "mixed"}},
			AddressType: "IPv4",
			Ports: []model.EndpointPort{
				{Name: "udp-alt", Protocol: "UDP", Port: 9090},
				{Name: "http", Protocol: "TCP", Port: 8080},
			},
			Endpoints: []model.Endpoint{{Addresses: []string{"10.10.0.1"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}}},
		},
		{
			Metadata:    model.ObjectMeta{Name: "udp-only-slice", Namespace: "prod", Labels: map[string]string{ServiceNameLabel: "udp-only"}},
			AddressType: "IPv4",
			Ports:       []model.EndpointPort{{Name: "dns", Protocol: "UDP", Port: 53}},
			Endpoints:   []model.Endpoint{{Addresses: []string{"10.10.0.2"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}}},
		},
	}
	upstreamIDs := map[model.BackendKey]uint32{
		{Namespace: "prod", Service: "mixed", Port: 80}:    1,
		{Namespace: "prod", Service: "udp-only", Port: 53}: 2,
	}

	snap, err := BuildEndpointSnapshotWithServices(6, slices, services, upstreamIDs, nil)
	if err != nil {
		t.Fatalf("BuildEndpointSnapshotWithServices failed: %v", err)
	}
	if len(snap.Groups) != 2 || snap.Groups[0].Count != 1 || snap.Groups[1].Count != 0 {
		t.Fatalf("expected mixed=1 TCP endpoint and udp-only=0 endpoints, got groups=%+v", snap.Groups)
	}
	if snap.Endpoints[0].Port != 8080 {
		t.Fatalf("expected TCP target port 8080, got %d", snap.Endpoints[0].Port)
	}
}

func TestBuildEndpointSnapshotNamedServicePortMismatch(t *testing.T) {
	services := []model.Service{{
		Metadata: model.ObjectMeta{Name: "web", Namespace: "prod"},
		Spec: model.ServiceSpec{
			Ports: []model.ServicePort{
				{Name: "frontend", Port: 80, TargetPort: model.IntOrString{StrVal: "http"}},
				{Name: "metrics", Port: 81, TargetPort: model.IntOrString{StrVal: "metrics"}},
			},
		},
	}}
	slices := []model.EndpointSlice{{
		Metadata:    model.ObjectMeta{Name: "web-slice", Namespace: "prod", Labels: map[string]string{ServiceNameLabel: "web"}},
		AddressType: "IPv4",
		Ports:       []model.EndpointPort{{Name: "metrics", Port: 80}},
		Endpoints:   []model.Endpoint{{Addresses: []string{"10.10.0.1"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}}},
	}}
	upstreamIDs := map[model.BackendKey]uint32{
		{Namespace: "prod", Service: "web", Port: 80}: 1,
	}

	snap, err := BuildEndpointSnapshotWithServices(7, slices, services, upstreamIDs, nil)
	if err != nil {
		t.Fatalf("BuildEndpointSnapshotWithServices failed: %v", err)
	}
	if len(snap.Groups) != 1 || snap.Groups[0].Count != 0 || len(snap.Endpoints) != 0 {
		t.Fatalf("expected 0 endpoints when named frontend:80 port is absent, got groups=%+v endpoints=%+v", snap.Groups, snap.Endpoints)
	}
}

func TestBuildEndpointSnapshotUnnamedServicePortNamedTargetPort(t *testing.T) {
	services := []model.Service{{
		Metadata: model.ObjectMeta{Name: "web", Namespace: "prod"},
		Spec: model.ServiceSpec{
			Ports: []model.ServicePort{
				{Port: 80, TargetPort: model.IntOrString{StrVal: "http"}},
			},
		},
	}}
	slices := []model.EndpointSlice{{
		Metadata:    model.ObjectMeta{Name: "web-slice", Namespace: "prod", Labels: map[string]string{ServiceNameLabel: "web"}},
		AddressType: "IPv4",
		Ports:       []model.EndpointPort{{Port: 8080}},
		Endpoints:   []model.Endpoint{{Addresses: []string{"10.10.0.5"}, Conditions: model.EndpointConditions{Ready: boolPtr(true)}}},
	}}
	upstreamIDs := map[model.BackendKey]uint32{
		{Namespace: "prod", Service: "web", Port: 80}: 1,
	}

	snap, err := BuildEndpointSnapshotWithServices(8, slices, services, upstreamIDs, nil)
	if err != nil {
		t.Fatalf("BuildEndpointSnapshotWithServices failed: %v", err)
	}
	if len(snap.Groups) != 1 || snap.Groups[0].Count != 1 || len(snap.Endpoints) != 1 {
		t.Fatalf("expected 1 endpoint for unnamed Service port with named targetPort, got groups=%+v endpoints=%+v", snap.Groups, snap.Endpoints)
	}
	if snap.Endpoints[0].Port != 8080 {
		t.Fatalf("expected resolved unnamed EndpointPort 8080, got %d", snap.Endpoints[0].Port)
	}
}

func TestControlFrameRollbackRoundTrip(t *testing.T) {
	wire, err := EncodeControlFrame(ControlOpRollback, 0, 42, nil)
	if err != nil {
		t.Fatalf("EncodeControlFrame(ControlOpRollback) failed: %v", err)
	}
	hdr, payload, err := DecodeControlFrame(wire)
	if err != nil {
		t.Fatalf("DecodeControlFrame(ControlOpRollback) failed: %v", err)
	}
	if hdr.Op != ControlOpRollback || hdr.Generation != 42 || hdr.PayloadLen != 0 || len(payload) != 0 {
		t.Fatalf("unexpected decoded rollback frame: hdr=%+v payloadLen=%d", hdr, len(payload))
	}
}
