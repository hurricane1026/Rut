package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/controller"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/uds"
)

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rut-gateway-controller", flag.ContinueOnError)
	fs.SetOutput(stderr)

	snapshotFile := fs.String("snapshot", "", "Path to ClusterSnapshot JSON file (required)")
	outRutPath := fs.String("out-rut", "", "Optional path to write generated .rut source atomically")
	outEndpointsPath := fs.String("out-endpoints", "", "Optional path to write RUTE v1 binary endpoint snapshot atomically")
	udsSocketPath := fs.String("uds-socket", "", "Optional path to Rut HotloadUdsServer Unix Domain Socket")
	udsTimeout := fs.Duration("uds-timeout", uds.DefaultTimeout, "UDS dial/read/write timeout")
	healthAddr := fs.String("health-addr", ":8081", "HTTP listen address for /healthz, /readyz, /metrics (empty disables)")
	pollInterval := fs.Duration("poll-interval", controller.DefaultPollInterval, "Interval for polling --snapshot")
	debounce := fs.Duration("debounce", controller.DefaultDebounce, "Debounce window for coalescing rapid snapshot updates")
	once := fs.Bool("once", false, "Run a single reconciliation pass and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: rut-gateway-controller --snapshot snapshot.json [options]\n\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *snapshotFile == "" {
		fmt.Fprintln(stderr, "error: --snapshot is required")
		fs.Usage()
		return 2
	}
	if *pollInterval <= 0 {
		fmt.Fprintln(stderr, "error: --poll-interval must be > 0")
		return 2
	}
	if *debounce < 0 {
		fmt.Fprintln(stderr, "error: --debounce must be >= 0")
		return 2
	}
	if *udsTimeout <= 0 {
		fmt.Fprintln(stderr, "error: --uds-timeout must be > 0")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	rec := controller.NewReconciler(controller.Config{
		SnapshotFile:     *snapshotFile,
		OutRutPath:       *outRutPath,
		OutEndpointsPath: *outEndpointsPath,
		UdsSocketPath:    *udsSocketPath,
		UdsTimeout:       *udsTimeout,
		Debounce:         *debounce,
		PollInterval:     *pollInterval,
		Logf: func(format string, args ...any) {
			fmt.Fprintf(stderr, "rut-gateway-controller: "+format+"\n", args...)
		},
	})

	if *once {
		res, err := rec.ReconcileFile(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "applied generation=%d routes=%d backends=%d endpoints=%d uds_pushed=%v\n",
			res.Generation, res.RouteCount, res.BackendCount, res.EndpointCount, res.UdsPushed)
		return 0
	}

	var healthSrv *http.Server
	serverErrCh := make(chan error, 1)
	if *healthAddr != "" {
		healthSrv = &http.Server{
			Addr:              *healthAddr,
			Handler:           rec.HealthHandler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			if err := healthSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				serverErrCh <- err
			}
		}()
	}

	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()

	watchErrCh := make(chan error, 1)
	go func() {
		watchErrCh <- rec.WatchFile(watchCtx)
	}()

	var exitCode int
	select {
	case <-ctx.Done():
		exitCode = 0
	case err := <-serverErrCh:
		fmt.Fprintf(stderr, "error: health server failed: %v\n", err)
		cancelWatch()
		exitCode = 1
	case err := <-watchErrCh:
		if err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintf(stderr, "error: watch loop failed: %v\n", err)
			exitCode = 1
		}
	}

	cancelWatch()
	if healthSrv != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = healthSrv.Shutdown(shutdownCtx)
	}

	return exitCode
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
