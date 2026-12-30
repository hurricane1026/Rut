package bridge

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/hurricane1026/Rut/helpers/xds-bridge/pkg/xds"
)

func TestDualStackEDSEndpointSnapshotAndControlFrameRoundTrip(t *testing.T) {
	assignments := []xds.ClusterLoadAssignment{
		{
			ClusterName: "payments",
			Endpoints: []xds.LocalityLbEndpoints{
				{
					Zone: "us-west-2b",
					LbEndpoints: []xds.LbEndpoint{
						{Address: "10.20.0.2", Port: 8080, Weight: 5, HealthStatus: "HEALTHY"},
						{Address: "10.20.0.4", Port: 8080, Weight: 1, HealthStatus: "UNHEALTHY"}, // skipped
					},
				},
				{
					Zone: "us-west-2a",
					LbEndpoints: []xds.LbEndpoint{
						{Address: "10.20.0.1", Port: 8080, Weight: 2, HealthStatus: "DRAINING"},
						{Address: "10.20.0.3", Port: 8080, Weight: 3, HealthStatus: "UNKNOWN"},
						{Address: "2001:db8::42", Port: 8443, Weight: 4, HealthStatus: "HEALTHY"},
					},
				},
			},
		},
	}

	clusterIDs := map[string]uint32{"payments": 7}
	snap, err := BuildEndpointSnapshot(42, assignments, clusterIDs, nil)
	if err != nil {
		t.Fatalf("BuildEndpointSnapshot failed: %v", err)
	}

	wire, err := EncodeEndpointSnapshot(snap)
	if err != nil {
		t.Fatalf("EncodeEndpointSnapshot failed: %v", err)
	}

	// Verify exact RUTE v1 header bytes (little-endian).
	expectedLen := EncodedSize(1, 4) // 3 IPv4 + 1 IPv6 (UNHEALTHY skipped)
	if len(wire) != expectedLen {
		t.Fatalf("expected wire len %d, got %d", expectedLen, len(wire))
	}
	if !bytes.Equal(wire[0:4], []byte{0x45, 0x54, 0x55, 0x52}) {
		t.Fatalf("unexpected RUTE magic bytes: %x", wire[0:4])
	}
	if got := binary.LittleEndian.Uint16(wire[4:6]); got != 1 {
		t.Fatalf("expected schema version 1, got %d", got)
	}
	if got := binary.LittleEndian.Uint64(wire[8:16]); got != 42 {
		t.Fatalf("expected generation 42, got %d", got)
	}
	if got := binary.LittleEndian.Uint32(wire[16:20]); got != 1 {
		t.Fatalf("expected group_count 1, got %d", got)
	}
	if got := binary.LittleEndian.Uint32(wire[20:24]); got != 4 {
		t.Fatalf("expected endpoint_count 4, got %d", got)
	}

	// Independently verify SHA-256 over (header with bytes [32..64) zeroed || payload).
	checkBuf := make([]byte, len(wire))
	copy(checkBuf, wire)
	for i := 32; i < 64; i++ {
		checkBuf[i] = 0
	}
	wantDigest := sha256.Sum256(checkBuf)
	if !bytes.Equal(wire[32:64], wantDigest[:]) {
		t.Fatalf("RUTE SHA-256 mismatch: got %x, want %x", wire[32:64], wantDigest)
	}

	// Wrap in RUTH v1 ApplyEndpointSnapshot control frame and verify exact wire bytes.
	frame, err := BuildControlFrame(42, snap)
	if err != nil {
		t.Fatalf("BuildControlFrame failed: %v", err)
	}
	if string(frame[0:4]) != "RUTH" {
		t.Fatalf("expected big-endian RUTH magic, got %q", frame[0:4])
	}
	if binary.BigEndian.Uint16(frame[4:6]) != 1 {
		t.Fatalf("expected RUTH version 1")
	}
	if ControlOp(frame[6]) != ControlOpApplyEndpointSnapshot {
		t.Fatalf("expected ApplyEndpointSnapshot op (3), got %d", frame[6])
	}
	if binary.BigEndian.Uint64(frame[12:20]) != 42 {
		t.Fatalf("expected frame generation 42")
	}
	framePayloadDigest := sha256.Sum256(wire)
	if !bytes.Equal(frame[24:56], framePayloadDigest[:]) {
		t.Fatalf("RUTH payload-only SHA-256 mismatch")
	}

	// Full round-trip: RUTH frame -> RUTE bytes -> EndpointSnapshot.
	hdr, payload, err := DecodeControlFrame(frame)
	if err != nil {
		t.Fatalf("DecodeControlFrame failed: %v", err)
	}
	if hdr.Op != ControlOpApplyEndpointSnapshot || hdr.Generation != 42 || !bytes.Equal(payload, wire) {
		t.Fatalf("unexpected decoded control frame header/payload: %+v", hdr)
	}

	decoded, err := DecodeEndpointSnapshot(payload)
	if err != nil {
		t.Fatalf("DecodeEndpointSnapshot failed: %v", err)
	}
	if decoded.Generation != 42 || len(decoded.Groups) != 1 || len(decoded.Endpoints) != 4 {
		t.Fatalf("unexpected decoded snapshot: gen=%d groups=%d eps=%d", decoded.Generation, len(decoded.Groups), len(decoded.Endpoints))
	}
	if decoded.Groups[0] != (GroupSlice{UpstreamID: 7, Offset: 0, Count: 4}) {
		t.Fatalf("unexpected group slice: %+v", decoded.Groups[0])
	}

	// Verify sorted order & zone IDs: us-west-2a -> 1, us-west-2b -> 2.
	ep0 := decoded.Endpoints[0]
	if ep0.Family != EndpointFamilyIPv4 || !ep0.IsDraining() || ep0.ZoneID != 1 || ep0.Weight != 2 {
		t.Fatalf("unexpected ep0 (10.20.0.1 draining): %+v", ep0)
	}
	ep1 := decoded.Endpoints[1]
	if ep1.Family != EndpointFamilyIPv4 || !ep1.IsEligible() || ep1.ZoneID != 2 || ep1.Weight != 5 {
		t.Fatalf("unexpected ep1 (10.20.0.2 healthy): %+v", ep1)
	}
	ep2 := decoded.Endpoints[2]
	if ep2.Family != EndpointFamilyIPv4 || !ep2.IsEligible() || ep2.ZoneID != 1 || ep2.Weight != 3 {
		t.Fatalf("unexpected ep2 (10.20.0.3 unknown/active): %+v", ep2)
	}
	ep3 := decoded.Endpoints[3]
	wantV6 := netip.MustParseAddr("2001:db8::42").As16()
	if ep3.Family != EndpointFamilyIPv6 || ep3.Addr != wantV6 || ep3.Port != 8443 || ep3.ZoneID != 1 || ep3.Weight != 4 {
		t.Fatalf("unexpected ep3 (2001:db8::42): %+v", ep3)
	}
}

func TestEndpointSnapshotScale300Endpoints(t *testing.T) {
	const numClusters = 3
	const epsPerCluster = 100 // 300 total endpoints

	var assignments []xds.ClusterLoadAssignment
	clusterIDs := make(map[string]uint32, numClusters)

	for c := 0; c < numClusters; c++ {
		name := fmt.Sprintf("svc_%02d", c)
		clusterIDs[name] = uint32(c + 1)
		var lbEps []xds.LbEndpoint
		for i := 0; i < epsPerCluster; i++ {
			lbEps = append(lbEps, xds.LbEndpoint{
				Address:      fmt.Sprintf("10.%d.%d.%d", c+1, i/250, (i%250)+1),
				Port:         8080,
				Weight:       uint16((i % 5) + 1),
				Zone:         fmt.Sprintf("az-%d", i%3),
				HealthStatus: "HEALTHY",
			})
		}
		assignments = append(assignments, xds.ClusterLoadAssignment{
			ClusterName: name,
			Endpoints:   []xds.LocalityLbEndpoints{{LbEndpoints: lbEps}},
		})
	}

	snap, err := BuildEndpointSnapshot(100, assignments, clusterIDs, nil)
	if err != nil {
		t.Fatalf("BuildEndpointSnapshot failed: %v", err)
	}
	frame, err := BuildControlFrame(100, snap)
	if err != nil {
		t.Fatalf("BuildControlFrame failed: %v", err)
	}
	hdr, payload, err := DecodeControlFrame(frame)
	if err != nil {
		t.Fatalf("DecodeControlFrame failed: %v", err)
	}
	if hdr.Op != ControlOpApplyEndpointSnapshot || hdr.Generation != 100 {
		t.Fatalf("unexpected frame header: %+v", hdr)
	}
	decoded, err := DecodeEndpointSnapshot(payload)
	if err != nil {
		t.Fatalf("DecodeEndpointSnapshot failed: %v", err)
	}
	if len(decoded.Groups) != numClusters || len(decoded.Endpoints) != numClusters*epsPerCluster {
		t.Fatalf("expected %d groups and %d endpoints, got %d and %d",
			numClusters, numClusters*epsPerCluster, len(decoded.Groups), len(decoded.Endpoints))
	}
}

func TestSnapshotAndFrameRejectCorruption(t *testing.T) {
	snap := &EndpointSnapshot{
		Generation: 5,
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
		t.Fatalf("EncodeEndpointSnapshot failed: %v", err)
	}

	// RUTE corruption cases.
	badMagic := append([]byte(nil), wire...)
	badMagic[0] ^= 0xff
	if _, err := DecodeEndpointSnapshot(badMagic); !errors.Is(err, ErrBadMagic) {
		t.Fatalf("expected ErrBadMagic, got %v", err)
	}
	badChecksum := append([]byte(nil), wire...)
	badChecksum[len(badChecksum)-1] ^= 0x01
	if _, err := DecodeEndpointSnapshot(badChecksum); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}
	if _, err := DecodeEndpointSnapshot(wire[:63]); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader, got %v", err)
	}

	// RUTH corruption cases.
	frame, err := BuildControlFrame(5, snap)
	if err != nil {
		t.Fatalf("BuildControlFrame failed: %v", err)
	}
	badFrameMagic := append([]byte(nil), frame...)
	badFrameMagic[0] = 'X'
	if _, _, err := DecodeControlFrame(badFrameMagic); !errors.Is(err, ErrFrameInvalidMagic) {
		t.Fatalf("expected ErrFrameInvalidMagic, got %v", err)
	}
	badFrameReserved := append([]byte(nil), frame...)
	badFrameReserved[7] = 1
	if _, _, err := DecodeControlFrame(badFrameReserved); !errors.Is(err, ErrFrameNonZeroReserved) {
		t.Fatalf("expected ErrFrameNonZeroReserved, got %v", err)
	}
	badFrameChecksum := append([]byte(nil), frame...)
	badFrameChecksum[len(badFrameChecksum)-1] ^= 0x40
	if _, _, err := DecodeControlFrame(badFrameChecksum); !errors.Is(err, ErrFrameChecksumMismatch) {
		t.Fatalf("expected ErrFrameChecksumMismatch, got %v", err)
	}
	if _, _, err := DecodeControlFrame(frame[:len(frame)-1]); !errors.Is(err, ErrFrameTruncatedPayload) {
		t.Fatalf("expected ErrFrameTruncatedPayload, got %v", err)
	}
}

func TestBuildEndpointSnapshotRejectsNonzeroPriority(t *testing.T) {
	assignments := []xds.ClusterLoadAssignment{
		{
			ClusterName: "payments",
			Endpoints: []xds.LocalityLbEndpoints{
				{
					Zone:        "us-west-2a",
					Priority:    0,
					LbEndpoints: []xds.LbEndpoint{{Address: "10.20.0.1", Port: 8080, HealthStatus: "HEALTHY"}},
				},
				{
					Zone:        "us-west-2b",
					Priority:    1,
					LbEndpoints: []xds.LbEndpoint{{Address: "10.20.0.2", Port: 8080, HealthStatus: "HEALTHY"}},
				},
			},
		},
	}
	_, err := BuildEndpointSnapshot(1, assignments, map[string]uint32{"payments": 0}, nil)
	if !errors.Is(err, ErrInvalidEndpoint) {
		t.Fatalf("expected ErrInvalidEndpoint for nonzero EDS priority, got %v", err)
	}
}

func TestBuildEndpointSnapshotRejectsDegradedHealthStatus(t *testing.T) {
	assignments := []xds.ClusterLoadAssignment{
		{
			ClusterName: "payments",
			Endpoints: []xds.LocalityLbEndpoints{
				{
					Zone:        "us-west-2a",
					LbEndpoints: []xds.LbEndpoint{{Address: "10.20.0.1", Port: 8080, HealthStatus: "DEGRADED"}},
				},
			},
		},
	}
	_, err := BuildEndpointSnapshot(1, assignments, map[string]uint32{"payments": 0}, nil)
	if !errors.Is(err, ErrInvalidEndpoint) {
		t.Fatalf("expected ErrInvalidEndpoint for DEGRADED health_status, got %v", err)
	}
}
