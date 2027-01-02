package uds

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/snapshot"
)

func startMockUdsServer(t *testing.T, handler func(conn net.Conn)) string {
	t.Helper()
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
			go func(c net.Conn) {
				defer c.Close()
				handler(c)
			}(conn)
		}
	}()
	return sockPath
}

func readRequestFrame(t *testing.T, conn net.Conn) (snapshot.ControlHeader, []byte) {
	t.Helper()
	var hdrBuf [snapshot.HotloadFrameHeaderSize]byte
	if _, err := io.ReadFull(conn, hdrBuf[:]); err != nil {
		t.Errorf("server read header: %v", err)
		return snapshot.ControlHeader{}, nil
	}
	payloadLen := binary.BigEndian.Uint32(hdrBuf[20:24])
	full := make([]byte, snapshot.HotloadFrameHeaderSize+int(payloadLen))
	copy(full[:snapshot.HotloadFrameHeaderSize], hdrBuf[:])
	if payloadLen > 0 {
		if _, err := io.ReadFull(conn, full[snapshot.HotloadFrameHeaderSize:]); err != nil {
			t.Errorf("server read payload: %v", err)
			return snapshot.ControlHeader{}, nil
		}
	}
	hdr, payload, err := snapshot.DecodeControlFrame(full)
	if err != nil {
		t.Errorf("server decode request frame: %v", err)
		return snapshot.ControlHeader{}, nil
	}
	return hdr, payload
}

func TestClientSendFrameAckAndPushEndpointSnapshot(t *testing.T) {
	expectedPayload := []byte("RUTE-test-payload-v1")
	var gotOp snapshot.ControlOp
	var gotGen uint64
	var gotPayload []byte

	sockPath := startMockUdsServer(t, func(conn net.Conn) {
		hdr, payload := readRequestFrame(t, conn)
		gotOp = hdr.Op
		gotGen = hdr.Generation
		gotPayload = append([]byte(nil), payload...)

		resp, err := snapshot.EncodeControlFrame(snapshot.ControlOpAck, StatusOk, hdr.Generation, nil)
		if err != nil {
			t.Errorf("encode ack: %v", err)
			return
		}
		_, _ = conn.Write(resp)
	})

	client := &Client{SocketPath: sockPath, Timeout: time.Second}
	if err := client.PushEndpointSnapshot(context.Background(), 42, expectedPayload); err != nil {
		t.Fatalf("PushEndpointSnapshot failed: %v", err)
	}
	if gotOp != snapshot.ControlOpApplyEndpointSnapshot {
		t.Fatalf("got op %d, want %d", gotOp, snapshot.ControlOpApplyEndpointSnapshot)
	}
	if gotGen != 42 {
		t.Fatalf("got generation %d, want 42", gotGen)
	}
	if !bytes.Equal(gotPayload, expectedPayload) {
		t.Fatalf("got payload %q, want %q", gotPayload, expectedPayload)
	}
}

func TestClientSendFrameNack(t *testing.T) {
	sockPath := startMockUdsServer(t, func(conn net.Conn) {
		hdr, _ := readRequestFrame(t, conn)
		resp, err := snapshot.EncodeControlFrame(
			snapshot.ControlOpNack,
			StatusNonMonotonicGeneration,
			hdr.Generation,
			nil,
		)
		if err != nil {
			t.Errorf("encode nack: %v", err)
			return
		}
		_, _ = conn.Write(resp)
	})

	client := &Client{SocketPath: sockPath, Timeout: time.Second}
	hdr, err := client.SendFrame(context.Background(), snapshot.ControlOpApplyEndpointSnapshot, 7, []byte("abc"))
	if err == nil {
		t.Fatal("expected Nack error, got nil")
	}
	var nackErr *NackError
	if !errors.As(err, &nackErr) {
		t.Fatalf("expected *NackError, got %T: %v", err, err)
	}
	if nackErr.StatusCode != StatusNonMonotonicGeneration {
		t.Fatalf("got status code %d, want %d", nackErr.StatusCode, StatusNonMonotonicGeneration)
	}
	if nackErr.Generation != 7 || hdr.Generation != 7 {
		t.Fatalf("got generation %d / %d, want 7", nackErr.Generation, hdr.Generation)
	}
}

func TestClientSendFrameGenerationMismatch(t *testing.T) {
	sockPath := startMockUdsServer(t, func(conn net.Conn) {
		hdr, _ := readRequestFrame(t, conn)
		resp, err := snapshot.EncodeControlFrame(snapshot.ControlOpAck, StatusOk, hdr.Generation+1, nil)
		if err != nil {
			t.Errorf("encode ack: %v", err)
			return
		}
		_, _ = conn.Write(resp)
	})

	client := &Client{SocketPath: sockPath, Timeout: time.Second}
	_, err := client.SendFrame(context.Background(), snapshot.ControlOpApplyEndpointSnapshot, 5, []byte("abc"))
	if !errors.Is(err, ErrGenerationMismatch) {
		t.Fatalf("expected ErrGenerationMismatch, got %v", err)
	}
}

func TestClientSendFrameCorruptedResponseChecksum(t *testing.T) {
	sockPath := startMockUdsServer(t, func(conn net.Conn) {
		hdr, _ := readRequestFrame(t, conn)
		resp, err := snapshot.EncodeControlFrame(snapshot.ControlOpAck, StatusOk, hdr.Generation, []byte("ok"))
		if err != nil {
			t.Errorf("encode ack: %v", err)
			return
		}
		// Flip a bit in the SHA-256 digest field (bytes 24..55).
		resp[24] ^= 0xff
		_, _ = conn.Write(resp)
	})

	client := &Client{SocketPath: sockPath, Timeout: time.Second}
	_, err := client.SendFrame(context.Background(), snapshot.ControlOpApplyEndpointSnapshot, 3, []byte("payload"))
	if !errors.Is(err, snapshot.ErrFrameChecksumMismatch) {
		t.Fatalf("expected ErrFrameChecksumMismatch, got %v", err)
	}
}

func TestClientSendFrameDeadlineTimeout(t *testing.T) {
	unblock := make(chan struct{})
	t.Cleanup(func() { close(unblock) })

	sockPath := startMockUdsServer(t, func(conn net.Conn) {
		_, _ = readRequestFrame(t, conn)
		// Stall without replying until test cleanup.
		<-unblock
	})

	client := &Client{SocketPath: sockPath, Timeout: 80 * time.Millisecond}
	start := time.Now()
	_, err := client.SendFrame(context.Background(), snapshot.ControlOpApplyEndpointSnapshot, 1, []byte("payload"))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("expected net timeout error, got %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}
}

func TestClientSendFrameOversizedResponsePayloadRejected(t *testing.T) {
	sockPath := startMockUdsServer(t, func(conn net.Conn) {
		hdr, _ := readRequestFrame(t, conn)
		resp, err := snapshot.EncodeControlFrame(snapshot.ControlOpAck, StatusOk, hdr.Generation, nil)
		if err != nil {
			t.Errorf("encode ack: %v", err)
			return
		}
		// Claim a response payload exceeding MaxPayloadBytes.
		binary.BigEndian.PutUint32(resp[20:24], MaxPayloadBytes+1)
		_, _ = conn.Write(resp)
	})

	client := &Client{SocketPath: sockPath, Timeout: time.Second}
	_, err := client.SendFrame(context.Background(), snapshot.ControlOpApplyEndpointSnapshot, 9, []byte("payload"))
	if !errors.Is(err, ErrOversizedPayload) {
		t.Fatalf("expected ErrOversizedPayload, got %v", err)
	}
}

func TestClientProgramPrepareCommitRollbackSuccess(t *testing.T) {
	expectedArtifact := []byte("RUTNATIV-test-stream-payload")
	type seenReq struct {
		op      snapshot.ControlOp
		gen     uint64
		payload []byte
	}
	seenCh := make(chan seenReq, 3)

	sockPath := startMockUdsServer(t, func(conn net.Conn) {
		hdr, payload := readRequestFrame(t, conn)
		seenCh <- seenReq{
			op:      hdr.Op,
			gen:     hdr.Generation,
			payload: append([]byte(nil), payload...),
		}
		resp, err := snapshot.EncodeControlFrame(snapshot.ControlOpAck, StatusOk, hdr.Generation, nil)
		if err != nil {
			t.Errorf("encode ack: %v", err)
			return
		}
		_, _ = conn.Write(resp)
	})

	client := &Client{SocketPath: sockPath, Timeout: time.Second}

	if err := client.PrepareProgram(context.Background(), 10, expectedArtifact); err != nil {
		t.Fatalf("PrepareProgram failed: %v", err)
	}
	if err := client.CommitProgram(context.Background(), 10); err != nil {
		t.Fatalf("CommitProgram failed: %v", err)
	}
	if err := client.RollbackProgram(context.Background(), 11); err != nil {
		t.Fatalf("RollbackProgram failed: %v", err)
	}

	req1 := <-seenCh
	if req1.op != snapshot.ControlOpPrepareProgram || req1.gen != 10 || !bytes.Equal(req1.payload, expectedArtifact) {
		t.Fatalf("unexpected PrepareProgram request: op=%d gen=%d payload=%q", req1.op, req1.gen, req1.payload)
	}
	req2 := <-seenCh
	if req2.op != snapshot.ControlOpCommit || req2.gen != 10 || len(req2.payload) != 0 {
		t.Fatalf("unexpected CommitProgram request: op=%d gen=%d payloadLen=%d", req2.op, req2.gen, len(req2.payload))
	}
	req3 := <-seenCh
	if req3.op != snapshot.ControlOpRollback || req3.gen != 11 || len(req3.payload) != 0 {
		t.Fatalf("unexpected RollbackProgram request: op=%d gen=%d payloadLen=%d", req3.op, req3.gen, len(req3.payload))
	}
}

func TestClientProgramNackCodes(t *testing.T) {
	cases := []struct {
		name       string
		statusCode uint16
		call       func(c *Client) error
	}{
		{
			name:       "PrepareInvalidSnapshot",
			statusCode: StatusInvalidSnapshot,
			call:       func(c *Client) error { return c.PrepareProgram(context.Background(), 1, []byte("bad")) },
		},
		{
			name:       "PrepareNonMonotonicGeneration",
			statusCode: StatusNonMonotonicGeneration,
			call:       func(c *Client) error { return c.PrepareProgram(context.Background(), 1, []byte("dup")) },
		},
		{
			name:       "CommitGenerationMismatch",
			statusCode: StatusGenerationMismatch,
			call:       func(c *Client) error { return c.CommitProgram(context.Background(), 99) },
		},
		{
			name:       "CommitRolledBack",
			statusCode: StatusRolledBack,
			call:       func(c *Client) error { return c.CommitProgram(context.Background(), 2) },
		},
		{
			name:       "RollbackNoPreparedCandidate",
			statusCode: StatusNoPreparedCandidate,
			call:       func(c *Client) error { return c.RollbackProgram(context.Background(), 2) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sockPath := startMockUdsServer(t, func(conn net.Conn) {
				hdr, _ := readRequestFrame(t, conn)
				resp, err := snapshot.EncodeControlFrame(snapshot.ControlOpNack, tc.statusCode, hdr.Generation, nil)
				if err != nil {
					t.Errorf("encode nack: %v", err)
					return
				}
				_, _ = conn.Write(resp)
			})
			client := &Client{SocketPath: sockPath, Timeout: time.Second}
			err := tc.call(client)
			if err == nil {
				t.Fatalf("expected NackError for %s, got nil", tc.name)
			}
			var nackErr *NackError
			if !errors.As(err, &nackErr) {
				t.Fatalf("expected *NackError, got %T: %v", err, err)
			}
			if nackErr.StatusCode != tc.statusCode {
				t.Fatalf("got status %d (%s), want %d (%s)",
					nackErr.StatusCode, StatusCodeName(nackErr.StatusCode),
					tc.statusCode, StatusCodeName(tc.statusCode))
			}
		})
	}
}

func TestClientPrepareProgramValidationAndContextTimeout(t *testing.T) {
	client := &Client{SocketPath: "/tmp/unused.sock", Timeout: time.Second}

	if err := client.PrepareProgram(context.Background(), 1, nil); !errors.Is(err, ErrEmptyPayload) {
		t.Fatalf("expected ErrEmptyPayload for empty artifact, got %v", err)
	}

	oversized := make([]byte, MaxPayloadBytes+1)
	if err := client.PrepareProgram(context.Background(), 1, oversized); !errors.Is(err, ErrOversizedPayload) {
		t.Fatalf("expected ErrOversizedPayload, got %v", err)
	}

	unblock := make(chan struct{})
	t.Cleanup(func() { close(unblock) })
	sockPath := startMockUdsServer(t, func(conn net.Conn) {
		_, _ = readRequestFrame(t, conn)
		<-unblock
	})

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	client = &Client{SocketPath: sockPath, Timeout: 5 * time.Second}
	err := client.PrepareProgram(ctx, 1, []byte("artifact"))
	if err == nil {
		t.Fatal("expected context timeout error, got nil")
	}
}
