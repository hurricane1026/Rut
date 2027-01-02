package snapshot

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

// Exact binary wire constants matching include/rut/runtime/hotload_controller.h.
const (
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
	ControlOpRollback              ControlOp = 7
)

func validControlOp(op ControlOp) bool {
	return op >= ControlOpPrepareProgram && op <= ControlOpRollback
}

var (
	ErrFrameTruncatedHeader    = errors.New("hotload frame: truncated header")
	ErrFrameInvalidMagic       = errors.New("hotload frame: invalid magic")
	ErrFrameUnsupportedVersion = errors.New("hotload frame: unsupported version")
	ErrFrameInvalidOp          = errors.New("hotload frame: invalid control op")
	ErrFrameNonZeroReserved    = errors.New("hotload frame: non-zero reserved field")
	ErrFrameOversizedPayload   = errors.New("hotload frame: payload exceeds maximum size")
	ErrFrameTruncatedPayload   = errors.New("hotload frame: truncated payload")
	ErrFrameChecksumMismatch   = errors.New("hotload frame: sha256 checksum mismatch")
)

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
