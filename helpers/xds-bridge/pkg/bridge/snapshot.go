package bridge

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hurricane1026/Rut/helpers/xds-bridge/pkg/xds"
)

// Exact binary wire constants matching include/rut/runtime/endpoint_table.h
// and include/rut/runtime/hotload_controller.h.
const (
	EndpointSnapshotMagic         uint32 = 0x52555445 // "RUTE" (little-endian on wire)
	EndpointSnapshotSchemaVersion uint16 = 1

	EndpointSnapshotHeaderBytes         = 64
	EndpointSnapshotGroupRecordBytes    = 12
	EndpointSnapshotEndpointRecordBytes = 24
	EndpointSnapshotDigestBytes         = 32

	MaxEndpointGroups = 4096
	MaxEndpoints      = 65536
	MaxPayloadBytes   = MaxEndpointGroups*EndpointSnapshotGroupRecordBytes + MaxEndpoints*EndpointSnapshotEndpointRecordBytes
	MaxFileBytes      = EndpointSnapshotHeaderBytes + MaxPayloadBytes

	EndpointFamilyIPv4 uint8 = 4
	EndpointFamilyIPv6 uint8 = 6

	EndpointFlagNone        uint8 = 0
	EndpointFlagDraining    uint8 = 1 << 0
	EndpointFlagTerminating uint8 = 1 << 1
	ValidEndpointFlagsMask  uint8 = EndpointFlagDraining | EndpointFlagTerminating

	HotloadFrameMagic         uint32 = 0x52555448 // "RUTH" (big-endian on wire)
	HotloadFrameVersion       uint16 = 1
	HotloadFrameHeaderSize           = 56
	HotloadFrameMaxPayloadLen        = 16 * 1024 * 1024
	HotloadFrameSHA256Size           = 32
)

// ControlOp mirrors rut::HotloadControlOp.
type ControlOp uint8

const (
	ControlOpPrepareProgram        ControlOp = 1
	ControlOpCommit                ControlOp = 2
	ControlOpApplyEndpointSnapshot ControlOp = 3
	ControlOpApplySniSnapshot      ControlOp = 4
	ControlOpAck                   ControlOp = 5
	ControlOpNack                  ControlOp = 6
)

func validControlOp(op ControlOp) bool {
	return op >= ControlOpPrepareProgram && op <= ControlOpNack
}

var (
	ErrInvalidHeader            = errors.New("endpoint snapshot: invalid header")
	ErrBadMagic                 = errors.New("endpoint snapshot: bad magic")
	ErrUnsupportedSchemaVersion = errors.New("endpoint snapshot: unsupported schema version")
	ErrInvalidGeneration        = errors.New("endpoint snapshot: generation must be > 0")
	ErrCapacityExceeded         = errors.New("endpoint snapshot: capacity exceeded")
	ErrPayloadLengthMismatch    = errors.New("endpoint snapshot: payload length mismatch")
	ErrChecksumMismatch         = errors.New("endpoint snapshot: sha256 checksum mismatch")
	ErrInvalidGroupOrder        = errors.New("endpoint snapshot: group upstream_id not strictly increasing")
	ErrInvalidGroupRange        = errors.New("endpoint snapshot: group slice out of bounds")
	ErrOverlappingGroupRange    = errors.New("endpoint snapshot: overlapping group slices")
	ErrInvalidEndpoint          = errors.New("endpoint snapshot: invalid endpoint record")

	ErrFrameTruncatedHeader    = errors.New("hotload frame: truncated header")
	ErrFrameInvalidMagic       = errors.New("hotload frame: invalid magic")
	ErrFrameUnsupportedVersion = errors.New("hotload frame: unsupported version")
	ErrFrameInvalidOp          = errors.New("hotload frame: invalid control op")
	ErrFrameNonZeroReserved    = errors.New("hotload frame: non-zero reserved field")
	ErrFrameOversizedPayload   = errors.New("hotload frame: payload exceeds maximum size")
	ErrFrameTruncatedPayload   = errors.New("hotload frame: truncated payload")
	ErrFrameChecksumMismatch   = errors.New("hotload frame: sha256 checksum mismatch")
)

// GroupSlice mirrors rut::EndpointGroupSlice on the wire.
type GroupSlice struct {
	UpstreamID uint32
	Offset     uint32
	Count      uint32
}

// EndpointRecord mirrors rut::EndpointAddr (24 bytes) on the wire.
type EndpointRecord struct {
	Family uint8
	Flags  uint8
	Port   uint16
	Weight uint16
	ZoneID uint16
	Addr   [16]byte // Network byte order (IPv4: first 4 bytes, trailing 12 bytes zero).
}

// IsDraining reports whether the Draining flag is set.
func (e EndpointRecord) IsDraining() bool {
	return (e.Flags & EndpointFlagDraining) != 0
}

// IsTerminating reports whether the Terminating flag is set.
func (e EndpointRecord) IsTerminating() bool {
	return (e.Flags & EndpointFlagTerminating) != 0
}

// IsEligible reports whether the endpoint is neither draining nor terminating.
func (e EndpointRecord) IsEligible() bool {
	return !e.IsDraining() && !e.IsTerminating()
}

// EndpointSnapshot is the in-memory representation of a RUTE v1 binary snapshot.
type EndpointSnapshot struct {
	Generation uint64
	Groups     []GroupSlice
	Endpoints  []EndpointRecord
}

// ControlHeader mirrors rut::HotloadControlHeader (56 bytes big-endian on wire).
type ControlHeader struct {
	Magic      uint32
	Version    uint16
	Op         ControlOp
	StatusCode uint16
	Generation uint64
	PayloadLen uint32
	SHA256     [HotloadFrameSHA256Size]byte
}

// EncodedSize returns the exact byte length of a RUTE v1 snapshot.
func EncodedSize(groupCount, endpointCount int) int {
	return EndpointSnapshotHeaderBytes +
		groupCount*EndpointSnapshotGroupRecordBytes +
		endpointCount*EndpointSnapshotEndpointRecordBytes
}

func activeRouteConfigsFromSnapshot(snap *xds.Snapshot) []xds.RouteConfiguration {
	refNames := make(map[string]struct{})
	for _, l := range snap.Listeners {
		if l.RouteConfigName != "" {
			refNames[l.RouteConfigName] = struct{}{}
		}
	}
	if len(refNames) == 0 {
		return snap.RouteConfigs
	}
	rcByName := make(map[string]xds.RouteConfiguration, len(snap.RouteConfigs))
	for _, rc := range snap.RouteConfigs {
		rcByName[rc.Name] = rc
	}
	sortedNames := make([]string, 0, len(refNames))
	for name := range refNames {
		sortedNames = append(sortedNames, name)
	}
	sort.Strings(sortedNames)
	out := make([]xds.RouteConfiguration, 0, len(sortedNames))
	for _, name := range sortedNames {
		if rc, ok := rcByName[name]; ok {
			out = append(out, rc)
		}
	}
	return out
}

func referencedClustersFromRouteConfigs(rcs []xds.RouteConfiguration) map[string]struct{} {
	refs := make(map[string]struct{})
	for _, rc := range rcs {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				if r.Route == nil {
					continue
				}
				if r.Route.WeightedClusters != nil {
					for _, cw := range r.Route.WeightedClusters.Clusters {
						if cw.Weight > 0 && cw.Name != "" {
							refs[cw.Name] = struct{}{}
						}
					}
				} else if r.Route.Cluster != "" {
					refs[r.Route.Cluster] = struct{}{}
				}
			}
		}
	}
	return refs
}

// AssignClusterIDs assigns deterministic 0-based upstream_ids sorted
// lexicographically by cluster name for standalone RUTE/RUTH fast-path builds
// without invoking static .rut translation limits. When RouteConfigs are
// present, only route-referenced clusters are numbered so IDs stay aligned
// with TranslateSnapshot's emitted .rut upstream declarations.
func AssignClusterIDs(snap *xds.Snapshot) (map[string]uint32, error) {
	if snap == nil {
		return nil, errors.New("xds bridge: nil snapshot")
	}
	declared := make(map[string]struct{})
	allNames := make([]string, 0)
	if len(snap.Clusters) > 0 {
		for i, c := range snap.Clusters {
			if strings.TrimSpace(c.Name) == "" {
				return nil, fmt.Errorf("cluster[%d]: cluster name must not be empty", i)
			}
			if err := validateControlName("cluster", c.Name); err != nil {
				return nil, fmt.Errorf("cluster[%d]: %w", i, err)
			}
			if _, dup := declared[c.Name]; dup {
				return nil, fmt.Errorf("cluster/%s: duplicate cluster name", c.Name)
			}
			declared[c.Name] = struct{}{}
			allNames = append(allNames, c.Name)
		}
	} else {
		for i, cla := range snap.Endpoints {
			if strings.TrimSpace(cla.ClusterName) == "" {
				return nil, fmt.Errorf("endpoint[%d]: cluster_name must not be empty", i)
			}
			if err := validateControlName("endpoint cluster_name", cla.ClusterName); err != nil {
				return nil, fmt.Errorf("endpoint[%d]: %w", i, err)
			}
			if _, dup := declared[cla.ClusterName]; !dup {
				declared[cla.ClusterName] = struct{}{}
				allNames = append(allNames, cla.ClusterName)
			}
		}
	}

	var names []string
	if len(snap.RouteConfigs) > 0 {
		refs := referencedClustersFromRouteConfigs(activeRouteConfigsFromSnapshot(snap))
		for name := range refs {
			if _, ok := declared[name]; !ok {
				return nil, fmt.Errorf("unknown cluster reference %q", name)
			}
			names = append(names, name)
		}
	} else {
		names = allNames
	}

	sort.Strings(names)
	ids := make(map[string]uint32, len(names))
	for i, name := range names {
		ids[name] = uint32(i)
	}
	return ids, nil
}

// BuildEndpointSnapshot converts Envoy EDS ClusterLoadAssignments and a
// deterministic cluster-name -> upstream_id map into a validated, sorted RUTE v1
// EndpointSnapshot. If zoneMap is nil, non-empty zones are assigned
// deterministic 1-based IDs in lexicographic order.
func BuildEndpointSnapshot(
	generation uint64,
	assignments []xds.ClusterLoadAssignment,
	clusterIDs map[string]uint32,
	zoneMap map[string]uint16,
) (*EndpointSnapshot, error) {
	if generation == 0 {
		return nil, ErrInvalidGeneration
	}
	if len(clusterIDs) > MaxEndpointGroups {
		return nil, ErrCapacityExceeded
	}

	resolvedZones := zoneMap
	if resolvedZones == nil {
		zoneSet := make(map[string]struct{})
		for _, cla := range assignments {
			for _, loc := range cla.Endpoints {
				if loc.Zone != "" {
					zoneSet[loc.Zone] = struct{}{}
				}
				for _, ep := range loc.LbEndpoints {
					if ep.Zone != "" {
						zoneSet[ep.Zone] = struct{}{}
					}
				}
			}
		}
		zoneNames := make([]string, 0, len(zoneSet))
		for z := range zoneSet {
			zoneNames = append(zoneNames, z)
		}
		sort.Strings(zoneNames)
		resolvedZones = make(map[string]uint16, len(zoneNames))
		for i, z := range zoneNames {
			if i+1 > 65535 {
				return nil, fmt.Errorf("too many distinct zones: %d", len(zoneNames))
			}
			resolvedZones[z] = uint16(i + 1)
		}
	}

	byCluster := make(map[string][]xds.ClusterLoadAssignment, len(assignments))
	for _, cla := range assignments {
		byCluster[cla.ClusterName] = append(byCluster[cla.ClusterName], cla)
	}

	type idBinding struct {
		id      uint32
		cluster string
	}
	bindings := make([]idBinding, 0, len(clusterIDs))
	for name, id := range clusterIDs {
		bindings = append(bindings, idBinding{id: id, cluster: name})
	}
	sort.Slice(bindings, func(i, j int) bool {
		return bindings[i].id < bindings[j].id
	})
	for i := 1; i < len(bindings); i++ {
		if bindings[i].id == bindings[i-1].id {
			return nil, fmt.Errorf("%w: duplicate upstream_id %d", ErrInvalidGroupOrder, bindings[i].id)
		}
	}

	snap := &EndpointSnapshot{
		Generation: generation,
		Groups:     make([]GroupSlice, 0, len(bindings)),
		Endpoints:  make([]EndpointRecord, 0),
	}

	for _, b := range bindings {
		var groupEps []EndpointRecord
		seen := make(map[EndpointRecord]struct{})

		for _, cla := range byCluster[b.cluster] {
			for _, loc := range cla.Endpoints {
				if loc.Priority != 0 {
					return nil, fmt.Errorf("cluster %q locality %q: %w (nonzero EDS failover priority %d is unsupported; refusing to merge into active priority-0 pool)", b.cluster, loc.Zone, ErrInvalidEndpoint, loc.Priority)
				}
				for _, ep := range loc.LbEndpoints {
					flags, include, err := endpointFlagsFromHealthStatus(ep.HealthStatus)
					if err != nil {
						return nil, fmt.Errorf("cluster %q endpoint %q: %w", b.cluster, ep.Address, err)
					}
					if !include {
						continue
					}
					if ep.Port == 0 {
						return nil, fmt.Errorf("cluster %q endpoint %q: %w (port must be > 0)", b.cluster, ep.Address, ErrInvalidEndpoint)
					}
					weight := ep.Weight
					if weight == 0 {
						weight = 1
					}
					zoneName := ep.Zone
					if zoneName == "" {
						zoneName = loc.Zone
					}
					zoneID := resolvedZones[zoneName]

					rec, err := parseEndpointRecord(ep.Address, ep.Port, weight, zoneID, flags)
					if err != nil {
						return nil, fmt.Errorf("cluster %q endpoint %q: %w", b.cluster, ep.Address, err)
					}
					if _, dup := seen[rec]; dup {
						continue
					}
					seen[rec] = struct{}{}
					groupEps = append(groupEps, rec)
				}
			}
		}

		sort.Slice(groupEps, func(i, j int) bool {
			if groupEps[i].Family != groupEps[j].Family {
				return groupEps[i].Family < groupEps[j].Family
			}
			if cmp := bytes.Compare(groupEps[i].Addr[:], groupEps[j].Addr[:]); cmp != 0 {
				return cmp < 0
			}
			if groupEps[i].Port != groupEps[j].Port {
				return groupEps[i].Port < groupEps[j].Port
			}
			if groupEps[i].ZoneID != groupEps[j].ZoneID {
				return groupEps[i].ZoneID < groupEps[j].ZoneID
			}
			if groupEps[i].Flags != groupEps[j].Flags {
				return groupEps[i].Flags < groupEps[j].Flags
			}
			return groupEps[i].Weight < groupEps[j].Weight
		})

		if len(snap.Endpoints)+len(groupEps) > MaxEndpoints {
			return nil, ErrCapacityExceeded
		}
		offset := uint32(len(snap.Endpoints))
		snap.Endpoints = append(snap.Endpoints, groupEps...)
		snap.Groups = append(snap.Groups, GroupSlice{
			UpstreamID: b.id,
			Offset:     offset,
			Count:      uint32(len(groupEps)),
		})
	}

	return snap, nil
}

func endpointFlagsFromHealthStatus(status string) (uint8, bool, error) {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "", "UNKNOWN", "HEALTHY":
		return EndpointFlagNone, true, nil
	case "DRAINING":
		return EndpointFlagDraining, true, nil
	case "UNHEALTHY", "TIMEOUT":
		return 0, false, nil
	case "DEGRADED":
		return 0, false, fmt.Errorf("%w: DEGRADED health_status is unsupported (fail-closed; Rut does not model Envoy degraded-priority spillover)", ErrInvalidEndpoint)
	default:
		return 0, false, fmt.Errorf("%w: unsupported health_status %q", ErrInvalidEndpoint, status)
	}
}

func parseEndpointRecord(
	rawAddr string,
	port uint16,
	weight uint16,
	zoneID uint16,
	flags uint8,
) (EndpointRecord, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawAddr))
	if err != nil {
		return EndpointRecord{}, fmt.Errorf("%w: %v", ErrInvalidEndpoint, err)
	}
	if addr.Zone() != "" {
		return EndpointRecord{}, fmt.Errorf("%w: scoped IPv6 zone not supported", ErrInvalidEndpoint)
	}

	var rec EndpointRecord
	rec.Flags = flags
	rec.Port = port
	rec.Weight = weight
	rec.ZoneID = zoneID

	if addr.Is4() {
		rec.Family = EndpointFamilyIPv4
		v4 := addr.As4()
		copy(rec.Addr[:4], v4[:])
		return rec, nil
	}
	if addr.Is6() {
		rec.Family = EndpointFamilyIPv6
		v6 := addr.As16()
		copy(rec.Addr[:], v6[:])
		return rec, nil
	}
	return EndpointRecord{}, ErrInvalidEndpoint
}

func computeSnapshotSHA256(headerPrefix []byte, payload []byte) [EndpointSnapshotDigestBytes]byte {
	var headerZeroed [EndpointSnapshotHeaderBytes]byte
	copy(headerZeroed[:32], headerPrefix[:32])
	h := sha256.New()
	h.Write(headerZeroed[:])
	if len(payload) > 0 {
		h.Write(payload)
	}
	var out [EndpointSnapshotDigestBytes]byte
	copy(out[:], h.Sum(nil))
	return out
}

// EncodeEndpointSnapshot encodes snap into the exact RUTE v1 binary format
// expected by rut::load_endpoint_snapshot_from_bytes.
func EncodeEndpointSnapshot(snap *EndpointSnapshot) ([]byte, error) {
	if snap == nil {
		return nil, ErrInvalidHeader
	}
	if snap.Generation == 0 {
		return nil, ErrInvalidGeneration
	}
	if len(snap.Groups) > MaxEndpointGroups || len(snap.Endpoints) > MaxEndpoints {
		return nil, ErrCapacityExceeded
	}

	var seen [MaxEndpoints / 8]byte
	for i, g := range snap.Groups {
		if i > 0 && g.UpstreamID <= snap.Groups[i-1].UpstreamID {
			return nil, ErrInvalidGroupOrder
		}
		if uint64(g.Offset) > uint64(len(snap.Endpoints)) ||
			uint64(g.Count) > uint64(len(snap.Endpoints))-uint64(g.Offset) {
			return nil, ErrInvalidGroupRange
		}
		for j := uint32(0); j < g.Count; j++ {
			idx := g.Offset + j
			mask := byte(1 << (idx & 7))
			if (seen[idx>>3] & mask) != 0 {
				return nil, ErrOverlappingGroupRange
			}
			seen[idx>>3] |= mask
		}
	}

	for _, ep := range snap.Endpoints {
		if ep.Family != EndpointFamilyIPv4 && ep.Family != EndpointFamilyIPv6 {
			return nil, ErrInvalidEndpoint
		}
		if (ep.Flags & ^ValidEndpointFlagsMask) != 0 {
			return nil, ErrInvalidEndpoint
		}
		if ep.Port == 0 || ep.Weight == 0 {
			return nil, ErrInvalidEndpoint
		}
		if ep.Family == EndpointFamilyIPv4 {
			for i := 4; i < 16; i++ {
				if ep.Addr[i] != 0 {
					return nil, ErrInvalidEndpoint
				}
			}
		}
	}

	totalSize := EncodedSize(len(snap.Groups), len(snap.Endpoints))
	payloadLen := totalSize - EndpointSnapshotHeaderBytes
	buf := make([]byte, totalSize)

	binary.LittleEndian.PutUint32(buf[0:4], EndpointSnapshotMagic)
	binary.LittleEndian.PutUint16(buf[4:6], EndpointSnapshotSchemaVersion)
	binary.LittleEndian.PutUint16(buf[6:8], 0)
	binary.LittleEndian.PutUint64(buf[8:16], snap.Generation)
	binary.LittleEndian.PutUint32(buf[16:20], uint32(len(snap.Groups)))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(len(snap.Endpoints)))
	binary.LittleEndian.PutUint32(buf[24:28], uint32(payloadLen))
	binary.LittleEndian.PutUint32(buf[28:32], 0)

	cursor := EndpointSnapshotHeaderBytes
	for _, g := range snap.Groups {
		binary.LittleEndian.PutUint32(buf[cursor+0:cursor+4], g.UpstreamID)
		binary.LittleEndian.PutUint32(buf[cursor+4:cursor+8], g.Offset)
		binary.LittleEndian.PutUint32(buf[cursor+8:cursor+12], g.Count)
		cursor += EndpointSnapshotGroupRecordBytes
	}

	for _, ep := range snap.Endpoints {
		buf[cursor+0] = ep.Family
		buf[cursor+1] = ep.Flags
		binary.LittleEndian.PutUint16(buf[cursor+2:cursor+4], ep.Port)
		binary.LittleEndian.PutUint16(buf[cursor+4:cursor+6], ep.Weight)
		binary.LittleEndian.PutUint16(buf[cursor+6:cursor+8], ep.ZoneID)
		copy(buf[cursor+8:cursor+24], ep.Addr[:])
		cursor += EndpointSnapshotEndpointRecordBytes
	}

	digest := computeSnapshotSHA256(buf[:32], buf[EndpointSnapshotHeaderBytes:])
	copy(buf[32:64], digest[:])
	return buf, nil
}

// DecodeEndpointSnapshot performs fail-closed validation and decoding of a RUTE v1
// binary snapshot, matching rut::load_endpoint_snapshot_from_bytes.
func DecodeEndpointSnapshot(data []byte) (*EndpointSnapshot, error) {
	if len(data) < EndpointSnapshotHeaderBytes {
		return nil, ErrInvalidHeader
	}
	if len(data) > MaxFileBytes {
		return nil, ErrCapacityExceeded
	}

	magic := binary.LittleEndian.Uint32(data[0:4])
	if magic != EndpointSnapshotMagic {
		return nil, ErrBadMagic
	}
	version := binary.LittleEndian.Uint16(data[4:6])
	if version != EndpointSnapshotSchemaVersion {
		return nil, ErrUnsupportedSchemaVersion
	}
	reserved1 := binary.LittleEndian.Uint16(data[6:8])
	generation := binary.LittleEndian.Uint64(data[8:16])
	groupCount := binary.LittleEndian.Uint32(data[16:20])
	endpointCount := binary.LittleEndian.Uint32(data[20:24])
	payloadLen := binary.LittleEndian.Uint32(data[24:28])
	reserved2 := binary.LittleEndian.Uint32(data[28:32])

	if reserved1 != 0 || reserved2 != 0 {
		return nil, ErrInvalidHeader
	}
	if generation == 0 {
		return nil, ErrInvalidGeneration
	}
	if groupCount > MaxEndpointGroups || endpointCount > MaxEndpoints {
		return nil, ErrCapacityExceeded
	}

	expectedTotal := EncodedSize(int(groupCount), int(endpointCount))
	expectedPayload := expectedTotal - EndpointSnapshotHeaderBytes
	if int(payloadLen) != expectedPayload || len(data) != expectedTotal {
		return nil, ErrPayloadLengthMismatch
	}

	payload := data[EndpointSnapshotHeaderBytes:]
	computed := computeSnapshotSHA256(data[:32], payload)
	if subtle.ConstantTimeCompare(computed[:], data[32:64]) != 1 {
		return nil, ErrChecksumMismatch
	}

	groups := make([]GroupSlice, groupCount)
	var seen [MaxEndpoints / 8]byte
	offset := 0
	for i := uint32(0); i < groupCount; i++ {
		uid := binary.LittleEndian.Uint32(payload[offset+0 : offset+4])
		sliceOff := binary.LittleEndian.Uint32(payload[offset+4 : offset+8])
		sliceCnt := binary.LittleEndian.Uint32(payload[offset+8 : offset+12])
		offset += EndpointSnapshotGroupRecordBytes

		if i > 0 && uid <= groups[i-1].UpstreamID {
			return nil, ErrInvalidGroupOrder
		}
		if sliceOff > endpointCount || sliceCnt > endpointCount-sliceOff {
			return nil, ErrInvalidGroupRange
		}
		for j := uint32(0); j < sliceCnt; j++ {
			idx := sliceOff + j
			mask := byte(1 << (idx & 7))
			if (seen[idx>>3] & mask) != 0 {
				return nil, ErrOverlappingGroupRange
			}
			seen[idx>>3] |= mask
		}
		groups[i] = GroupSlice{
			UpstreamID: uid,
			Offset:     sliceOff,
			Count:      sliceCnt,
		}
	}

	endpoints := make([]EndpointRecord, endpointCount)
	for i := uint32(0); i < endpointCount; i++ {
		family := payload[offset+0]
		flags := payload[offset+1]
		port := binary.LittleEndian.Uint16(payload[offset+2 : offset+4])
		weight := binary.LittleEndian.Uint16(payload[offset+4 : offset+6])
		zoneID := binary.LittleEndian.Uint16(payload[offset+6 : offset+8])
		var addr [16]byte
		copy(addr[:], payload[offset+8:offset+24])
		offset += EndpointSnapshotEndpointRecordBytes

		if family != EndpointFamilyIPv4 && family != EndpointFamilyIPv6 {
			return nil, ErrInvalidEndpoint
		}
		if (flags & ^ValidEndpointFlagsMask) != 0 {
			return nil, ErrInvalidEndpoint
		}
		if port == 0 || weight == 0 {
			return nil, ErrInvalidEndpoint
		}
		if family == EndpointFamilyIPv4 {
			for b := 4; b < 16; b++ {
				if addr[b] != 0 {
					return nil, ErrInvalidEndpoint
				}
			}
		}
		endpoints[i] = EndpointRecord{
			Family: family,
			Flags:  flags,
			Port:   port,
			Weight: weight,
			ZoneID: zoneID,
			Addr:   addr,
		}
	}

	return &EndpointSnapshot{
		Generation: generation,
		Groups:     groups,
		Endpoints:  endpoints,
	}, nil
}

// BuildControlFrame encodes a RUTE v1 EndpointSnapshot and wraps it in a RUTH v1
// ApplyEndpointSnapshot control frame.
func BuildControlFrame(generation uint64, snap *EndpointSnapshot) ([]byte, error) {
	if generation == 0 {
		return nil, ErrInvalidGeneration
	}
	payload, err := EncodeEndpointSnapshot(snap)
	if err != nil {
		return nil, err
	}
	return EncodeControlFrame(ControlOpApplyEndpointSnapshot, 0, generation, payload)
}

// EncodeControlFrame encodes a RUTH v1 HotloadControlFrame byte-for-byte
// identically to rut::encode_hotload_frame.
func EncodeControlFrame(
	op ControlOp,
	statusCode uint16,
	generation uint64,
	payload []byte,
) ([]byte, error) {
	if !validControlOp(op) {
		return nil, ErrFrameInvalidOp
	}
	if len(payload) > HotloadFrameMaxPayloadLen {
		return nil, ErrFrameOversizedPayload
	}

	digest := sha256.Sum256(payload)
	buf := make([]byte, HotloadFrameHeaderSize+len(payload))
	binary.BigEndian.PutUint32(buf[0:4], HotloadFrameMagic)
	binary.BigEndian.PutUint16(buf[4:6], HotloadFrameVersion)
	buf[6] = uint8(op)
	buf[7] = 0 // reserved0
	binary.BigEndian.PutUint16(buf[8:10], statusCode)
	binary.BigEndian.PutUint16(buf[10:12], 0) // reserved1
	binary.BigEndian.PutUint64(buf[12:20], generation)
	binary.BigEndian.PutUint32(buf[20:24], uint32(len(payload)))
	copy(buf[24:56], digest[:])
	if len(payload) > 0 {
		copy(buf[HotloadFrameHeaderSize:], payload)
	}
	return buf, nil
}

// DecodeControlFrame validates and decodes a RUTH v1 HotloadControlFrame,
// matching every check in rut::decode_hotload_frame.
func DecodeControlFrame(data []byte) (ControlHeader, []byte, error) {
	var hdr ControlHeader
	if len(data) < HotloadFrameHeaderSize {
		return hdr, nil, ErrFrameTruncatedHeader
	}

	magic := binary.BigEndian.Uint32(data[0:4])
	if magic != HotloadFrameMagic {
		return hdr, nil, ErrFrameInvalidMagic
	}
	version := binary.BigEndian.Uint16(data[4:6])
	if version != HotloadFrameVersion {
		return hdr, nil, ErrFrameUnsupportedVersion
	}
	op := ControlOp(data[6])
	if !validControlOp(op) {
		return hdr, nil, ErrFrameInvalidOp
	}
	reserved0 := data[7]
	statusCode := binary.BigEndian.Uint16(data[8:10])
	reserved1 := binary.BigEndian.Uint16(data[10:12])
	if reserved0 != 0 || reserved1 != 0 {
		return hdr, nil, ErrFrameNonZeroReserved
	}

	generation := binary.BigEndian.Uint64(data[12:20])
	payloadLen := binary.BigEndian.Uint32(data[20:24])
	if payloadLen > HotloadFrameMaxPayloadLen {
		return hdr, nil, ErrFrameOversizedPayload
	}
	required := HotloadFrameHeaderSize + int(payloadLen)
	if len(data) < required {
		return hdr, nil, ErrFrameTruncatedPayload
	}

	var payload []byte
	if payloadLen > 0 {
		payload = make([]byte, payloadLen)
		copy(payload, data[HotloadFrameHeaderSize:required])
	}
	computed := sha256.Sum256(payload)
	if subtle.ConstantTimeCompare(computed[:], data[24:56]) != 1 {
		return hdr, nil, ErrFrameChecksumMismatch
	}

	hdr = ControlHeader{
		Magic:      magic,
		Version:    version,
		Op:         op,
		StatusCode: statusCode,
		Generation: generation,
		PayloadLen: payloadLen,
	}
	copy(hdr.SHA256[:], data[24:56])
	return hdr, payload, nil
}

// WriteAtomicSnapshot atomically publishes data to path via temp file + fsync + rename.
func WriteAtomicSnapshot(path string, data []byte) error {
	if path == "" {
		return errors.New("write atomic snapshot: empty path")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("write atomic snapshot: mkdir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".rut-xds-*.tmp")
	if err != nil {
		return fmt.Errorf("write atomic snapshot: create temp: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write atomic snapshot: write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write atomic snapshot: sync: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write atomic snapshot: chmod: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write atomic snapshot: close: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("write atomic snapshot: rename: %w", err)
	}
	cleanup = false

	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
