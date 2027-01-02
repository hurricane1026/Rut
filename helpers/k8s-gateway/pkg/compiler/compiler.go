package compiler

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/uds"
)

const (
	// MinOptLevel and MaxOptLevel match rut-compile's accepted OPT_LEVEL(0..3).
	MinOptLevel     = 0
	MaxOptLevel     = 3
	DefaultOptLevel = 2

	// DefaultTimeout bounds each rut-compile invocation.
	DefaultTimeout = 30 * time.Second

	// DefaultMaxOutputBytes matches kHotloadUdsMaxPayloadBytes (1 MiB) so
	// compiled program streams are bounded to what HotloadUdsServer accepts.
	DefaultMaxOutputBytes = uds.MaxPayloadBytes

	// NativeStreamMagic mirrors rut::native::kMagic in include/rut/native_artifact.h.
	NativeStreamMagic uint64 = 0x5255544e41544956

	// NativeStreamHeaderSize mirrors sizeof(rut::native::StreamHeader):
	// u64 magic (8) + u32 version (4) + char build_id[65] (65) + pad (3) + u64 artifact_size (8) = 88.
	NativeStreamHeaderSize = 88

	minArtifactPayloadBytes = 4
	maxStderrBytes          = 64 * 1024
)

var (
	ErrEmptyBinaryPath = errors.New("compiler: empty rut-compile binary path")
	ErrInvalidOptLevel = errors.New("compiler: opt-level must be between 0 and 3")
	ErrInvalidTimeout  = errors.New("compiler: timeout must be >= 0")
	ErrEmptySource     = errors.New("compiler: empty .rut source")
	ErrOutputTooLarge  = errors.New("compiler: compiled artifact exceeds maximum payload size")
	ErrEmptyOutput     = errors.New("compiler: rut-compile produced empty output")
	ErrInvalidStream   = errors.New("compiler: invalid native program stream")
)

// Compiler compiles a .rut route program into a rut-compile native stream
// (StreamHeader + shared library bytes) suitable for HotloadUdsServer
// ControlOpPrepareProgram.
type Compiler interface {
	Compile(ctx context.Context, rutSource []byte) ([]byte, error)
}

// ExecCompiler invokes an external rut-compile binary as a subprocess.
type ExecCompiler struct {
	BinaryPath     string
	OptLevel       int
	Timeout        time.Duration
	MaxOutputBytes int
	TempDir        string
}

// NewExecCompiler validates parameters and constructs an ExecCompiler.
func NewExecCompiler(binaryPath string, optLevel int, timeout time.Duration) (*ExecCompiler, error) {
	if strings.TrimSpace(binaryPath) == "" {
		return nil, ErrEmptyBinaryPath
	}
	if optLevel < MinOptLevel || optLevel > MaxOptLevel {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidOptLevel, optLevel)
	}
	if timeout < 0 {
		return nil, fmt.Errorf("%w: got %v", ErrInvalidTimeout, timeout)
	}
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	return &ExecCompiler{
		BinaryPath:     binaryPath,
		OptLevel:       optLevel,
		Timeout:        timeout,
		MaxOutputBytes: DefaultMaxOutputBytes,
	}, nil
}

// Compile writes rutSource to a private temporary file, runs
// `rut-compile <temp-source.rut> <opt-level>` with bounded timeout and bounded
// stdout/stderr capture, validates the native StreamHeader framing, and
// returns the raw binary stream bytes.
func (c *ExecCompiler) Compile(ctx context.Context, rutSource []byte) ([]byte, error) {
	if c == nil || strings.TrimSpace(c.BinaryPath) == "" {
		return nil, ErrEmptyBinaryPath
	}
	if c.OptLevel < MinOptLevel || c.OptLevel > MaxOptLevel {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidOptLevel, c.OptLevel)
	}
	if len(rutSource) == 0 {
		return nil, ErrEmptySource
	}
	if ctx == nil {
		ctx = context.Background()
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxOut := c.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = DefaultMaxOutputBytes
	}

	tmpFile, err := os.CreateTemp(c.TempDir, "rut-gateway-*.rut")
	if err != nil {
		return nil, fmt.Errorf("compiler: create temp source file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpFile.Write(rutSource); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("compiler: write temp source file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("compiler: close temp source file: %w", err)
	}

	compileCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(compileCtx, c.BinaryPath, tmpPath, strconv.Itoa(c.OptLevel))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 250 * time.Millisecond
	stdoutBuf := &limitWriter{max: maxOut}
	stderrBuf := &truncateWriter{max: maxStderrBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	runErr := cmd.Run()
	if stdoutBuf.overflowed {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrOutputTooLarge, maxOut)
	}
	if runErr != nil {
		if compileCtx.Err() != nil {
			return nil, fmt.Errorf("compiler: rut-compile failed (%v): %w", compileCtx.Err(), runErr)
		}
		stderrMsg := strings.TrimSpace(stderrBuf.buf.String())
		if stderrMsg != "" {
			return nil, fmt.Errorf("compiler: rut-compile failed: %w: %s", runErr, stderrMsg)
		}
		return nil, fmt.Errorf("compiler: rut-compile failed: %w", runErr)
	}

	out := stdoutBuf.buf.Bytes()
	if len(out) == 0 {
		return nil, ErrEmptyOutput
	}
	if err := ValidateNativeStream(out); err != nil {
		return nil, err
	}
	// Return a tightly sized copy independent of the buffer.
	result := make([]byte, len(out))
	copy(result, out)
	return result, nil
}

// ValidateNativeStream performs structural sanity checks on a rut-compile
// output stream matching src/native_program.cc's StreamHeader framing check:
//   - total length >= NativeStreamHeaderSize + 4
//   - little-endian magic == NativeStreamMagic
//   - little-endian version != 0
//   - little-endian artifact_size >= 4 and len(stream) == NativeStreamHeaderSize + artifact_size
func ValidateNativeStream(stream []byte) error {
	if len(stream) < NativeStreamHeaderSize+minArtifactPayloadBytes {
		return fmt.Errorf("%w: truncated stream (%d bytes)", ErrInvalidStream, len(stream))
	}
	magic := binary.LittleEndian.Uint64(stream[0:8])
	if magic != NativeStreamMagic {
		return fmt.Errorf("%w: bad magic 0x%016x", ErrInvalidStream, magic)
	}
	version := binary.LittleEndian.Uint32(stream[8:12])
	if version == 0 {
		return fmt.Errorf("%w: zero ABI version", ErrInvalidStream)
	}
	artifactSize := binary.LittleEndian.Uint64(stream[80:88])
	if artifactSize < minArtifactPayloadBytes {
		return fmt.Errorf("%w: artifact size %d too small", ErrInvalidStream, artifactSize)
	}
	if uint64(len(stream)) != uint64(NativeStreamHeaderSize)+artifactSize {
		return fmt.Errorf("%w: framing mismatch (stream=%d, header+artifact=%d)",
			ErrInvalidStream, len(stream), uint64(NativeStreamHeaderSize)+artifactSize)
	}
	return nil
}

// limitWriter captures up to max bytes and fails with ErrOutputTooLarge on overflow.
type limitWriter struct {
	max        int
	buf        bytes.Buffer
	overflowed bool
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.max {
		w.overflowed = true
		return 0, ErrOutputTooLarge
	}
	return w.buf.Write(p)
}

// truncateWriter captures up to max bytes and silently discards any excess.
type truncateWriter struct {
	max int
	buf bytes.Buffer
}

func (w *truncateWriter) Write(p []byte) (int, error) {
	if rem := w.max - w.buf.Len(); rem > 0 {
		if len(p) <= rem {
			_, _ = w.buf.Write(p)
		} else {
			_, _ = w.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}
