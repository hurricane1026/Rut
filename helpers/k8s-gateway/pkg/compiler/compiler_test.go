package compiler

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildValidNativeStream(version uint32, elfPayload []byte) []byte {
	buf := make([]byte, NativeStreamHeaderSize+len(elfPayload))
	binary.LittleEndian.PutUint64(buf[0:8], NativeStreamMagic)
	binary.LittleEndian.PutUint32(buf[8:12], version)
	copy(buf[12:76], strings.Repeat("a", 64))
	buf[76] = 0
	binary.LittleEndian.PutUint64(buf[80:88], uint64(len(elfPayload)))
	copy(buf[NativeStreamHeaderSize:], elfPayload)
	return buf
}

// TestCompilerHelperProcess is invoked as a subprocess by stub scripts in this
// test package so compiler tests run hermetically without requiring LLVM.
func TestCompilerHelperProcess(t *testing.T) {
	if os.Getenv("RUT_COMPILE_TEST_HELPER") != "1" {
		return
	}
	// Arguments after "--": <source-path> <opt-level>
	var args []string
	for i, a := range os.Args {
		if a == "--" {
			args = os.Args[i+1:]
			break
		}
	}
	mode := os.Getenv("RUT_COMPILE_TEST_MODE")
	switch mode {
	case "ok":
		if len(args) != 2 {
			fmt.Fprintf(os.Stderr, "expected 2 args, got %d\n", len(args))
			os.Exit(2)
		}
		src, err := os.ReadFile(args[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "read source failed: %v\n", err)
			os.Exit(1)
		}
		// Embed source + opt level in payload after ELF magic so caller can assert.
		payload := append([]byte{0x7f, 'E', 'L', 'F', ':', args[1][0], ':'}, src...)
		stream := buildValidNativeStream(52, payload)
		_, _ = os.Stdout.Write(stream)
		os.Exit(0)
	case "fail":
		fmt.Fprintln(os.Stderr, "syntax error at line 1: unexpected token")
		os.Exit(1)
	case "empty":
		os.Exit(0)
	case "bad-magic":
		stream := buildValidNativeStream(52, []byte{0x7f, 'E', 'L', 'F', 1, 2, 3, 4})
		stream[0] ^= 0xff
		_, _ = os.Stdout.Write(stream)
		os.Exit(0)
	case "bad-framing":
		stream := buildValidNativeStream(52, []byte{0x7f, 'E', 'L', 'F', 1, 2, 3, 4})
		// Claim artifact_size is larger than actual bytes written.
		binary.LittleEndian.PutUint64(stream[80:88], 9999)
		_, _ = os.Stdout.Write(stream)
		os.Exit(0)
	case "oversized":
		chunk := bytes.Repeat([]byte{'A'}, 4096)
		for i := 0; i < 16; i++ {
			if _, err := os.Stdout.Write(chunk); err != nil {
				break
			}
		}
		os.Exit(0)
	case "sleep":
		time.Sleep(5 * time.Second)
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown helper mode %q\n", mode)
		os.Exit(2)
	}
}

func writeStubCompilerScript(t *testing.T, mode string) string {
	t.Helper()
	scriptPath := filepath.Join(t.TempDir(), "fake-rut-compile.sh")
	script := fmt.Sprintf("#!/bin/sh\nRUT_COMPILE_TEST_HELPER=1 RUT_COMPILE_TEST_MODE=%q exec %q -test.run=^TestCompilerHelperProcess$ -- \"$@\"\n",
		mode, os.Args[0])
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write stub compiler script: %v", err)
	}
	return scriptPath
}

func TestNewExecCompilerValidation(t *testing.T) {
	if _, err := NewExecCompiler("", 2, time.Second); !errors.Is(err, ErrEmptyBinaryPath) {
		t.Fatalf("expected ErrEmptyBinaryPath, got %v", err)
	}
	if _, err := NewExecCompiler("/bin/true", -1, time.Second); !errors.Is(err, ErrInvalidOptLevel) {
		t.Fatalf("expected ErrInvalidOptLevel for -1, got %v", err)
	}
	if _, err := NewExecCompiler("/bin/true", 4, time.Second); !errors.Is(err, ErrInvalidOptLevel) {
		t.Fatalf("expected ErrInvalidOptLevel for 4, got %v", err)
	}
	if _, err := NewExecCompiler("/bin/true", 2, -time.Second); !errors.Is(err, ErrInvalidTimeout) {
		t.Fatalf("expected ErrInvalidTimeout, got %v", err)
	}

	c, err := NewExecCompiler("/bin/true", 3, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c.Timeout != DefaultTimeout || c.MaxOutputBytes != DefaultMaxOutputBytes || c.OptLevel != 3 {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestExecCompilerSuccessAndTempCleanup(t *testing.T) {
	tmpDir := t.TempDir()
	bin := writeStubCompilerScript(t, "ok")

	c, err := NewExecCompiler(bin, 2, 5*time.Second)
	if err != nil {
		t.Fatalf("NewExecCompiler: %v", err)
	}
	c.TempDir = tmpDir

	src := []byte("route /api -> 200 \"ok\"\n")
	stream, err := c.Compile(context.Background(), src)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if err := ValidateNativeStream(stream); err != nil {
		t.Fatalf("ValidateNativeStream failed: %v", err)
	}
	payload := stream[NativeStreamHeaderSize:]
	wantSuffix := append([]byte{0x7f, 'E', 'L', 'F', ':', '2', ':'}, src...)
	if !bytes.Equal(payload, wantSuffix) {
		t.Fatalf("unexpected compiled payload: got %q, want %q", payload, wantSuffix)
	}

	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("ReadDir temp dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected temp source file to be cleaned up, found %d entries", len(entries))
	}
}

func TestExecCompilerFailureModes(t *testing.T) {
	t.Run("EmptySource", func(t *testing.T) {
		c := &ExecCompiler{BinaryPath: "/bin/true", OptLevel: 2}
		if _, err := c.Compile(context.Background(), nil); !errors.Is(err, ErrEmptySource) {
			t.Fatalf("expected ErrEmptySource, got %v", err)
		}
	})

	t.Run("NonZeroExitCapturesStderr", func(t *testing.T) {
		c, _ := NewExecCompiler(writeStubCompilerScript(t, "fail"), 2, 5*time.Second)
		_, err := c.Compile(context.Background(), []byte("bad rut"))
		if err == nil || !strings.Contains(err.Error(), "syntax error at line 1") {
			t.Fatalf("expected stderr message in error, got %v", err)
		}
	})

	t.Run("EmptyOutput", func(t *testing.T) {
		c, _ := NewExecCompiler(writeStubCompilerScript(t, "empty"), 2, 5*time.Second)
		_, err := c.Compile(context.Background(), []byte("route / -> 200"))
		if !errors.Is(err, ErrEmptyOutput) {
			t.Fatalf("expected ErrEmptyOutput, got %v", err)
		}
	})

	t.Run("BadMagic", func(t *testing.T) {
		c, _ := NewExecCompiler(writeStubCompilerScript(t, "bad-magic"), 2, 5*time.Second)
		_, err := c.Compile(context.Background(), []byte("route / -> 200"))
		if !errors.Is(err, ErrInvalidStream) {
			t.Fatalf("expected ErrInvalidStream, got %v", err)
		}
	})

	t.Run("FramingMismatch", func(t *testing.T) {
		c, _ := NewExecCompiler(writeStubCompilerScript(t, "bad-framing"), 2, 5*time.Second)
		_, err := c.Compile(context.Background(), []byte("route / -> 200"))
		if !errors.Is(err, ErrInvalidStream) {
			t.Fatalf("expected ErrInvalidStream, got %v", err)
		}
	})

	t.Run("OversizedOutput", func(t *testing.T) {
		c, _ := NewExecCompiler(writeStubCompilerScript(t, "oversized"), 2, 5*time.Second)
		c.MaxOutputBytes = 1024
		_, err := c.Compile(context.Background(), []byte("route / -> 200"))
		if !errors.Is(err, ErrOutputTooLarge) {
			t.Fatalf("expected ErrOutputTooLarge, got %v", err)
		}
	})

	t.Run("Timeout", func(t *testing.T) {
		c, _ := NewExecCompiler(writeStubCompilerScript(t, "sleep"), 2, 100*time.Millisecond)
		start := time.Now()
		_, err := c.Compile(context.Background(), []byte("route / -> 200"))
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected timeout error, got nil")
		}
		if elapsed > 3*time.Second {
			t.Fatalf("compile timeout took too long: %v", elapsed)
		}
	})

	t.Run("TimeoutKillsProcessGroupHoldingPipes", func(t *testing.T) {
		scriptPath := filepath.Join(t.TempDir(), "spawn-descendant.sh")
		script := "#!/bin/sh\nsleep 5 &\nwait\n"
		if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
			t.Fatalf("write descendant script: %v", err)
		}
		c, _ := NewExecCompiler(scriptPath, 2, 50*time.Millisecond)
		start := time.Now()
		_, err := c.Compile(context.Background(), []byte("route / -> 200"))
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected timeout error, got nil")
		}
		if elapsed > 1*time.Second {
			t.Fatalf("compile timeout blocked on descendant holding pipes: %v", elapsed)
		}
	})
}
