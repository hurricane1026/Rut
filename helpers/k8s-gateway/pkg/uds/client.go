package uds

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/snapshot"
)

const (
	// DefaultTimeout matches kHotloadUdsClientIoTimeoutMs in include/rut/runtime/hotload_uds.h.
	DefaultTimeout = 2 * time.Second

	// MaxPayloadBytes matches kHotloadUdsMaxPayloadBytes in include/rut/runtime/hotload_uds.h.
	MaxPayloadBytes = 1048576
)

// Status codes mirrored from rut::HotloadUdsStatus in include/rut/runtime/hotload_uds.h.
const (
	StatusOk                     uint16 = 0
	StatusMalformedFrame         uint16 = 1
	StatusUnsupportedOp          uint16 = 2
	StatusStoreUnavailable       uint16 = 3
	StatusInvalidSnapshot        uint16 = 4
	StatusGenerationMismatch     uint16 = 5
	StatusNonMonotonicGeneration uint16 = 6
	StatusBusyRetiredFull        uint16 = 7
	StatusIoTimeout              uint16 = 8
	StatusOversizedPayload       uint16 = 9
	StatusPublishRejected        uint16 = 10
	StatusTransactionInFlight    uint16 = 11
	StatusNoPreparedCandidate    uint16 = 12
	StatusRolledBack             uint16 = 13
	StatusDegraded               uint16 = 14
)

var (
	ErrEmptySocketPath      = errors.New("uds client: empty socket path")
	ErrEmptyPayload         = errors.New("uds client: empty payload")
	ErrOversizedPayload     = errors.New("uds client: payload exceeds maximum size")
	ErrGenerationMismatch   = errors.New("uds client: response generation mismatch")
	ErrUnexpectedResponseOp = errors.New("uds client: unexpected response control op")
)

// NackError is returned when the HotloadUdsServer responds with ControlOpNack.
type NackError struct {
	Generation uint64
	StatusCode uint16
}

func (e *NackError) Error() string {
	return fmt.Sprintf("uds client: server returned Nack (generation=%d, status_code=%d (%s))",
		e.Generation, e.StatusCode, StatusCodeName(e.StatusCode))
}

// StatusCodeName returns a human-readable name for a rut::HotloadUdsStatus code.
func StatusCodeName(code uint16) string {
	switch code {
	case StatusOk:
		return "Ok"
	case StatusMalformedFrame:
		return "MalformedFrame"
	case StatusUnsupportedOp:
		return "UnsupportedOp"
	case StatusStoreUnavailable:
		return "StoreUnavailable"
	case StatusInvalidSnapshot:
		return "InvalidSnapshot"
	case StatusGenerationMismatch:
		return "GenerationMismatch"
	case StatusNonMonotonicGeneration:
		return "NonMonotonicGeneration"
	case StatusBusyRetiredFull:
		return "BusyRetiredFull"
	case StatusIoTimeout:
		return "IoTimeout"
	case StatusOversizedPayload:
		return "OversizedPayload"
	case StatusPublishRejected:
		return "PublishRejected"
	case StatusTransactionInFlight:
		return "TransactionInFlight"
	case StatusNoPreparedCandidate:
		return "NoPreparedCandidate"
	case StatusRolledBack:
		return "RolledBack"
	case StatusDegraded:
		return "Degraded"
	default:
		return fmt.Sprintf("Unknown(%d)", code)
	}
}

// Client sends RUTH v1 control-plane frames to a Rut HotloadUdsServer over a
// Unix Domain Socket and validates its Ack/Nack response.
type Client struct {
	SocketPath string
	Timeout    time.Duration
}

func (c *Client) effectiveTimeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return DefaultTimeout
}

// SendFrame encodes and transmits a RUTH v1 frame to c.SocketPath, reads the
// exact 56-byte RUTH v1 response header plus any bounded response payload,
// verifies the SHA-256 digest, and rejects Nack, malformed frames, unexpected
// ops, or mismatched generations.
func (c *Client) SendFrame(
	ctx context.Context,
	op snapshot.ControlOp,
	generation uint64,
	payload []byte,
) (snapshot.ControlHeader, error) {
	var zero snapshot.ControlHeader
	if c == nil || c.SocketPath == "" {
		return zero, ErrEmptySocketPath
	}
	if len(payload) > MaxPayloadBytes {
		return zero, fmt.Errorf("%w: %d > %d", ErrOversizedPayload, len(payload), MaxPayloadBytes)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	frame, err := snapshot.EncodeControlFrame(op, 0, generation, payload)
	if err != nil {
		return zero, fmt.Errorf("uds client: encode frame: %w", err)
	}

	timeout := c.effectiveTimeout()
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		return zero, fmt.Errorf("uds client: dial %s: %w", c.SocketPath, err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(deadline); err != nil {
		return zero, fmt.Errorf("uds client: set deadline: %w", err)
	}
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Now())
		})
		defer stop()
	}

	if err := writeAll(conn, frame); err != nil {
		return zero, fmt.Errorf("uds client: write frame: %w", err)
	}

	var hdrBuf [snapshot.HotloadFrameHeaderSize]byte
	if _, err := io.ReadFull(conn, hdrBuf[:]); err != nil {
		return zero, fmt.Errorf("uds client: read response header: %w", err)
	}

	payloadLen := binary.BigEndian.Uint32(hdrBuf[20:24])
	if payloadLen > MaxPayloadBytes {
		return zero, fmt.Errorf("%w: response payload %d > %d", ErrOversizedPayload, payloadLen, MaxPayloadBytes)
	}

	var rawResp []byte
	if payloadLen > 0 {
		rawResp = make([]byte, snapshot.HotloadFrameHeaderSize+int(payloadLen))
		copy(rawResp[:snapshot.HotloadFrameHeaderSize], hdrBuf[:])
		if _, err := io.ReadFull(conn, rawResp[snapshot.HotloadFrameHeaderSize:]); err != nil {
			return zero, fmt.Errorf("uds client: read response payload: %w", err)
		}
	} else {
		rawResp = hdrBuf[:]
	}

	respHdr, _, err := snapshot.DecodeControlFrame(rawResp)
	if err != nil {
		return zero, fmt.Errorf("uds client: decode response frame: %w", err)
	}

	if respHdr.Op == snapshot.ControlOpNack {
		return respHdr, &NackError{
			Generation: respHdr.Generation,
			StatusCode: respHdr.StatusCode,
		}
	}
	if respHdr.Op != snapshot.ControlOpAck {
		return respHdr, fmt.Errorf("%w: %d", ErrUnexpectedResponseOp, respHdr.Op)
	}
	if respHdr.Generation != generation {
		return respHdr, fmt.Errorf("%w: expected %d, got %d", ErrGenerationMismatch, generation, respHdr.Generation)
	}

	return respHdr, nil
}

// PushEndpointSnapshot pushes an encoded RUTE v1 endpoint snapshot over UDS
// using ControlOpApplyEndpointSnapshot.
func (c *Client) PushEndpointSnapshot(ctx context.Context, generation uint64, rutesnap []byte) error {
	_, err := c.SendFrame(ctx, snapshot.ControlOpApplyEndpointSnapshot, generation, rutesnap)
	return err
}

// PrepareProgram stages a compiled native program stream (StreamHeader + .so)
// at generation over UDS using ControlOpPrepareProgram.
func (c *Client) PrepareProgram(ctx context.Context, generation uint64, payload []byte) error {
	if len(payload) == 0 {
		return ErrEmptyPayload
	}
	_, err := c.SendFrame(ctx, snapshot.ControlOpPrepareProgram, generation, payload)
	return err
}

// CommitProgram commits the previously prepared program candidate at generation
// over UDS using ControlOpCommit.
func (c *Client) CommitProgram(ctx context.Context, generation uint64) error {
	_, err := c.SendFrame(ctx, snapshot.ControlOpCommit, generation, nil)
	return err
}

// RollbackProgram aborts a previously prepared program candidate at generation
// over UDS using ControlOpRollback.
func (c *Client) RollbackProgram(ctx context.Context, generation uint64) error {
	_, err := c.SendFrame(ctx, snapshot.ControlOpRollback, generation, nil)
	return err
}

func writeAll(w io.Writer, buf []byte) error {
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		buf = buf[n:]
	}
	return nil
}
