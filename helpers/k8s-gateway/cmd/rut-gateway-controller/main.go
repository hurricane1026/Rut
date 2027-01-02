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

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/compiler"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/controller"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/k8sclient"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/uds"
)

func run(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runWithContext(ctx, args, stdout, stderr)
}

func runWithContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rut-gateway-controller", flag.ContinueOnError)
	fs.SetOutput(stderr)

	mode := fs.String("mode", "file", "Controller mode: 'file' (snapshot file) or 'watch' (live Kubernetes API watch)")
	snapshotFile := fs.String("snapshot", "", "Path to ClusterSnapshot JSON file (required in --mode=file)")
	inputFile := fs.String("input", "", "Alias for --snapshot in --mode=file")
	outRutPath := fs.String("out-rut", "", "Optional path to write generated .rut source atomically")
	outEndpointsPath := fs.String("out-endpoints", "", "Optional path to write RUTE v1 binary endpoint snapshot atomically")
	udsSocketPath := fs.String("uds-socket", "", "Optional path to Rut HotloadUdsServer Unix Domain Socket")
	udsTimeout := fs.Duration("uds-timeout", uds.DefaultTimeout, "UDS dial/read/write timeout")
	rutCompileBin := fs.String("rut-compile-bin", "", "Optional path to rut-compile binary to enable slow-path .so program hotload over UDS (empty keeps endpoint-only mode)")
	optLevel := fs.Int("opt-level", compiler.DefaultOptLevel, "Optimization level passed to rut-compile (0..3)")
	compileTimeout := fs.Duration("compile-timeout", compiler.DefaultTimeout, "Timeout for each rut-compile invocation")
	healthAddr := fs.String("health-addr", ":8081", "HTTP listen address for /healthz, /readyz, /metrics (empty disables)")
	pollInterval := fs.Duration("poll-interval", controller.DefaultPollInterval, "Interval for polling --snapshot in --mode=file")
	debounce := fs.Duration("debounce", controller.DefaultDebounce, "Debounce window for coalescing rapid updates")
	once := fs.Bool("once", false, "Run a single reconciliation pass and exit (--mode=file only)")

	// Live Kubernetes API watch mode flags (--mode=watch).
	namespace := fs.String("namespace", "", "Kubernetes namespace to watch in --mode=watch (empty = all namespaces)")
	gatewayClass := fs.String("gateway-class", controller.DefaultGatewayClassName, "GatewayClass name to manage in --mode=watch")
	ingressClass := fs.String("ingress-class", "", "IngressClass name to manage in --mode=watch (empty inherits --gateway-class)")
	kubeAPIServer := fs.String("kube-apiserver", "", "Kubernetes API server URL in --mode=watch (empty = in-cluster auto-discovery)")
	kubeTokenFile := fs.String("kube-token-file", "", "Path to bearer token file for Kubernetes API authentication")
	kubeCAFile := fs.String("kube-ca-file", "", "Path to PEM CA bundle file for Kubernetes API TLS verification")
	patchStatus := fs.Bool("patch-status", true, "Patch Gateway and HTTPRoute .status back to Kubernetes API in --mode=watch")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage:\n"+
			"  rut-gateway-controller --snapshot snapshot.json [options]\n"+
			"  rut-gateway-controller --mode=watch [options]\n\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *mode != "file" && *mode != "watch" {
		fmt.Fprintf(stderr, "error: unsupported --mode %q (expected 'file' or 'watch')\n", *mode)
		fs.Usage()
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
	if *optLevel < compiler.MinOptLevel || *optLevel > compiler.MaxOptLevel {
		fmt.Fprintf(stderr, "error: --opt-level must be between %d and %d\n", compiler.MinOptLevel, compiler.MaxOptLevel)
		return 2
	}
	if *compileTimeout <= 0 {
		fmt.Fprintln(stderr, "error: --compile-timeout must be > 0")
		return 2
	}
	if *udsSocketPath != "" && *rutCompileBin != "" && *outRutPath == "" {
		fmt.Fprintln(stderr, "error: --rut-compile-bin with --uds-socket requires --out-rut for durable hotload recovery state")
		return 2
	}

	var progCompiler compiler.Compiler
	if *rutCompileBin != "" {
		var err error
		progCompiler, err = compiler.NewExecCompiler(*rutCompileBin, *optLevel, *compileTimeout)
		if err != nil {
			fmt.Fprintf(stderr, "error: configure rut-compile: %v\n", err)
			return 2
		}
	}

	effectiveSnapshot := *snapshotFile
	if effectiveSnapshot == "" {
		effectiveSnapshot = *inputFile
	}

	if *mode == "file" {
		if effectiveSnapshot == "" {
			fmt.Fprintln(stderr, "error: --snapshot (or --input) is required in --mode=file")
			fs.Usage()
			return 2
		}
		if *pollInterval <= 0 {
			fmt.Fprintln(stderr, "error: --poll-interval must be > 0")
			return 2
		}
	} else if *once {
		fmt.Fprintln(stderr, "error: --once is only supported in --mode=file")
		return 2
	}

	logf := func(format string, args ...any) {
		fmt.Fprintf(stderr, "rut-gateway-controller: "+format+"\n", args...)
	}

	rec := controller.NewReconciler(controller.Config{
		SnapshotFile:     effectiveSnapshot,
		OutRutPath:       *outRutPath,
		OutEndpointsPath: *outEndpointsPath,
		UdsSocketPath:    *udsSocketPath,
		UdsTimeout:       *udsTimeout,
		Debounce:         *debounce,
		PollInterval:     *pollInterval,
		Compiler:         progCompiler,
		RutCompileBin:    *rutCompileBin,
		OptLevel:         *optLevel,
		CompileTimeout:   *compileTimeout,
		Logf:             logf,
	})

	if *mode == "file" && *once {
		res, err := rec.ReconcileFile(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "applied generation=%d routes=%d backends=%d endpoints=%d uds_pushed=%v\n",
			res.Generation, res.RouteCount, res.BackendCount, res.EndpointCount, res.UdsPushed)
		return 0
	}

	var (
		k8sClient *k8sclient.Client
		liveCtrl  *controller.LiveController
	)
	if *mode == "watch" {
		var (
			k8sCfg k8sclient.Config
			err    error
		)
		if *kubeAPIServer != "" {
			k8sCfg = k8sclient.Config{
				APIServerURL: *kubeAPIServer,
				TokenFile:    *kubeTokenFile,
				CAFile:       *kubeCAFile,
				Namespace:    *namespace,
			}
		} else {
			k8sCfg, err = k8sclient.InClusterConfig()
			if err != nil {
				fmt.Fprintf(stderr, "error: in-cluster config discovery failed: %v\n", err)
				return 1
			}
			if *kubeTokenFile != "" {
				k8sCfg.TokenFile = *kubeTokenFile
			}
			if *kubeCAFile != "" {
				k8sCfg.CAFile = *kubeCAFile
			}
			if *namespace != "" {
				k8sCfg.Namespace = *namespace
			}
		}

		k8sClient, err = k8sclient.NewClient(k8sCfg)
		if err != nil {
			fmt.Fprintf(stderr, "error: create k8s client: %v\n", err)
			return 1
		}
		defer k8sClient.Close()

		liveCtrl, err = controller.NewLiveController(controller.LiveControllerConfig{
			Client:           k8sClient,
			Reconciler:       rec,
			Namespace:        *namespace,
			GatewayClassName: *gatewayClass,
			IngressClassName: *ingressClass,
			PatchStatus:      *patchStatus,
			Debounce:         *debounce,
			Logf:             logf,
		})
		if err != nil {
			fmt.Fprintf(stderr, "error: create live controller: %v\n", err)
			return 1
		}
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
		if *mode == "watch" {
			watchErrCh <- liveCtrl.Run(watchCtx)
			return
		}
		watchErrCh <- rec.WatchFile(watchCtx)
	}()

	var (
		exitCode  int
		watchDone bool
	)
	select {
	case <-ctx.Done():
		exitCode = 0
	case err := <-serverErrCh:
		fmt.Fprintf(stderr, "error: health server failed: %v\n", err)
		cancelWatch()
		exitCode = 1
	case err := <-watchErrCh:
		watchDone = true
		if err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintf(stderr, "error: watch loop failed: %v\n", err)
			exitCode = 1
		}
	}

	cancelWatch()
	if !watchDone {
		<-watchErrCh
	}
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
