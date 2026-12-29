package snapshot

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

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/model"
)

// Exact binary wire constants matching include/rut/runtime/endpoint_table.h.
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
)

// ServiceNameLabel is the standard Kubernetes EndpointSlice service-name label.
const ServiceNameLabel = "kubernetes.io/service-name"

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

// EncodedSize returns the exact byte length of a RUTE v1 snapshot.
func EncodedSize(groupCount, endpointCount int) int {
	return EndpointSnapshotHeaderBytes +
		groupCount*EndpointSnapshotGroupRecordBytes +
		endpointCount*EndpointSnapshotEndpointRecordBytes
}

// BuildEndpointSnapshot converts Kubernetes EndpointSlices and a deterministic
// BackendKey -> upstream_id mapping into a validated, sorted EndpointSnapshot.
// If zoneMap is nil, non-empty zones are assigned deterministic 1-based IDs in
// lexicographic order.
func BuildEndpointSnapshot(
	generation uint64,
	slices []model.EndpointSlice,
	upstreamIDs map[model.BackendKey]uint32,
	zoneMap map[string]uint16,
) (*EndpointSnapshot, error) {
	return BuildEndpointSnapshotWithServices(generation, slices, nil, upstreamIDs, zoneMap)
}

// BuildEndpointSnapshotWithServices converts Kubernetes EndpointSlices using
// optional Service port mappings (Port -> Name/TargetPort) into a validated,
// sorted EndpointSnapshot.
func BuildEndpointSnapshotWithServices(
	generation uint64,
	slices []model.EndpointSlice,
	services []model.Service,
	upstreamIDs map[model.BackendKey]uint32,
	zoneMap map[string]uint16,
) (*EndpointSnapshot, error) {
	if generation == 0 {
		return nil, ErrInvalidGeneration
	}
	if len(upstreamIDs) > MaxEndpointGroups {
		return nil, ErrCapacityExceeded
	}

	resolvedZones := zoneMap
	if resolvedZones == nil {
		zoneSet := make(map[string]struct{})
		for _, es := range slices {
			for _, ep := range es.Endpoints {
				if ep.Zone != "" {
					zoneSet[ep.Zone] = struct{}{}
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

	// Index EndpointSlices and Services by (namespace, serviceName).
	type svcKey struct {
		ns  string
		svc string
	}
	bySvc := make(map[svcKey][]model.EndpointSlice)
	for _, es := range slices {
		svcName := es.Metadata.Labels[ServiceNameLabel]
		if svcName == "" {
			svcName = es.Metadata.Name
		}
		ns := es.Metadata.Namespace
		if ns == "" {
			ns = "default"
		}
		k := svcKey{ns: ns, svc: svcName}
		bySvc[k] = append(bySvc[k], es)
	}

	svcMap := make(map[svcKey]*model.Service, len(services))
	for i := range services {
		ns := services[i].Metadata.Namespace
		if ns == "" {
			ns = "default"
		}
		svcMap[svcKey{ns: ns, svc: services[i].Metadata.Name}] = &services[i]
	}

	// Sort backend keys by strictly ascending upstream_id.
	type idBinding struct {
		id  uint32
		key model.BackendKey
	}
	bindings := make([]idBinding, 0, len(upstreamIDs))
	for k, id := range upstreamIDs {
		bindings = append(bindings, idBinding{id: id, key: k})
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
		ns := b.key.Namespace
		if ns == "" {
			ns = "default"
		}
		sk := svcKey{ns: ns, svc: b.key.Service}
		matchingSlices := bySvc[sk]
		svcObj := svcMap[sk]
		var groupEps []EndpointRecord
		seen := make(map[EndpointRecord]struct{})

		for _, es := range matchingSlices {
			targetPort, ok := model.ResolveEndpointSlicePort(es, svcObj, b.key.Port)
			if !ok || targetPort == 0 {
				continue
			}
			for _, ep := range es.Endpoints {
				flags, include := endpointFlagsFromConditions(ep.Conditions)
				if !include {
					continue
				}
				weight := ep.Weight
				if weight == 0 {
					weight = 1
				}
				zoneID := resolvedZones[ep.Zone]

				for _, rawAddr := range ep.Addresses {
					rec, err := parseEndpointRecord(rawAddr, es.AddressType, targetPort, weight, zoneID, flags)
					if err != nil {
						return nil, fmt.Errorf("endpoint slice %s/%s addr %q: %w", ns, es.Metadata.Name, rawAddr, err)
					}
					if _, dup := seen[rec]; dup {
						continue
					}
					seen[rec] = struct{}{}
					groupEps = append(groupEps, rec)
				}
			}
		}

		// Sort endpoints deterministically within each group.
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

func endpointFlagsFromConditions(cond model.EndpointConditions) (uint8, bool) {
	terminating := cond.Terminating != nil && *cond.Terminating
	ready := cond.Ready == nil || *cond.Ready
	serving := cond.Serving != nil && *cond.Serving

	if terminating {
		// Include terminating endpoints marked with Terminating flag so the runtime
		// can drain existing connections while excluding them from new picks.
		flags := EndpointFlagTerminating
		if !ready && serving {
			flags |= EndpointFlagDraining
		}
		return flags, true
	}
	if !ready {
		if serving {
			return EndpointFlagDraining, true
		}
		return 0, false
	}
	return EndpointFlagNone, true
}

func parseEndpointRecord(
	rawAddr string,
	addressType string,
	port uint16,
	weight uint16,
	zoneID uint16,
	flags uint8,
) (EndpointRecord, error) {
	addr, err := netip.ParseAddr(rawAddr)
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
		if addressType != "" && addressType != "IPv4" {
			return EndpointRecord{}, fmt.Errorf("%w: IPv4 address in %s EndpointSlice", ErrInvalidEndpoint, addressType)
		}
		rec.Family = EndpointFamilyIPv4
		v4 := addr.As4()
		copy(rec.Addr[:4], v4[:])
		return rec, nil
	}
	if addr.Is6() {
		if addressType != "" && addressType != "IPv6" {
			return EndpointRecord{}, fmt.Errorf("%w: IPv6 address in %s EndpointSlice", ErrInvalidEndpoint, addressType)
		}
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

	// Validate group order and non-overlapping ranges before encoding.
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

// WriteAtomicSnapshot atomically publishes data to path via temp file + fsync + rename.
func WriteAtomicSnapshot(path string, data []byte) error {
	if path == "" {
		return errors.New("write atomic snapshot: empty path")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("write atomic snapshot: mkdir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".rut-snapshot-*.tmp")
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

	// Best-effort parent directory fsync for crash durability.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
