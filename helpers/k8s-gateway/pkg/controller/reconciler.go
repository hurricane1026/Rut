package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/model"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/snapshot"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/translator"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/uds"
)

const (
	DefaultPollInterval = 500 * time.Millisecond
	DefaultDebounce     = 200 * time.Millisecond
)

// Config configures the debounced snapshot reconciler and UDS pusher.
type Config struct {
	SnapshotFile     string
	OutRutPath       string
	OutEndpointsPath string
	UdsSocketPath    string
	UdsTimeout       time.Duration
	Debounce         time.Duration
	PollInterval     time.Duration
	// Logf receives optional operational log lines; nil disables logging.
	Logf func(format string, args ...any)
}

// Result describes the outcome of a single ReconcileOnce call.
type Result struct {
	Changed       bool
	Generation    uint64
	SnapshotHash  string
	RouteCount    int
	BackendCount  int
	EndpointCount int
	UdsPushed     bool
}

// Status is a thread-safe snapshot of reconciler readiness and counters.
type Status struct {
	Ready                 bool
	LastAppliedGeneration uint64
	LastSnapshotHash      string
	ReconcilesTotal       uint64
	ReconcileErrorsTotal  uint64
	UdsPushesTotal        uint64
	UdsPushErrorsTotal    uint64
	LastError             string
}

// Reconciler translates ClusterSnapshot payloads into deterministic .rut and
// RUTE v1 endpoint snapshots and pushes updates to Rut over UDS.
type Reconciler struct {
	cfg       Config
	udsClient *uds.Client

	// reconcileMu serializes ReconcileOnce calls so generations and atomic
	// writes never race, while mu protects Status reads for HTTP probes.
	reconcileMu sync.Mutex

	mu                    sync.RWMutex
	ready                 bool
	lastAppliedGeneration uint64
	lastSnapshotHash      [sha256.Size]byte
	hasSnapshotHash       bool
	reconcilesTotal       uint64
	reconcileErrorsTotal  uint64
	udsPushesTotal        uint64
	udsPushErrorsTotal    uint64
	lastError             string
}

// NewReconciler creates a Reconciler with defaults applied for omitted durations.
func NewReconciler(cfg Config) *Reconciler {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultPollInterval
	}
	if cfg.Debounce < 0 {
		cfg.Debounce = 0
	}
	var client *uds.Client
	if cfg.UdsSocketPath != "" {
		client = &uds.Client{
			SocketPath: cfg.UdsSocketPath,
			Timeout:    cfg.UdsTimeout,
		}
	}
	return &Reconciler{
		cfg:       cfg,
		udsClient: client,
	}
}

// Status returns a consistent snapshot of the reconciler's readiness and counters.
func (r *Reconciler) Status() Status {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var hashHex string
	if r.hasSnapshotHash {
		hashHex = hex.EncodeToString(r.lastSnapshotHash[:])
	}
	return Status{
		Ready:                 r.ready,
		LastAppliedGeneration: r.lastAppliedGeneration,
		LastSnapshotHash:      hashHex,
		ReconcilesTotal:       r.reconcilesTotal,
		ReconcileErrorsTotal:  r.reconcileErrorsTotal,
		UdsPushesTotal:        r.udsPushesTotal,
		UdsPushErrorsTotal:    r.udsPushErrorsTotal,
		LastError:             r.lastError,
	}
}

// ReconcileOnce processes rawSnapshot end-to-end.
//
// Fail-closed guarantees:
//   - If rawSnapshot's SHA-256 matches the last applied snapshot, it returns a
//     no-op (Changed: false) without incrementing generation or pushing over UDS.
//   - Decode, translation, snapshot build/encode, or UDS push errors leave the
//     previous LastAppliedGeneration, LastSnapshotHash, Ready state, and on-disk
//     outputs untouched.
func (r *Reconciler) ReconcileOnce(ctx context.Context, rawSnapshot []byte) (Result, error) {
	r.reconcileMu.Lock()
	defer r.reconcileMu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}

	digest := sha256.Sum256(rawSnapshot)
	hashHex := hex.EncodeToString(digest[:])

	r.mu.RLock()
	unchanged := r.ready && r.hasSnapshotHash && r.lastSnapshotHash == digest
	curGen := r.lastAppliedGeneration
	r.mu.RUnlock()

	if unchanged {
		return Result{
			Changed:      false,
			Generation:   curGen,
			SnapshotHash: hashHex,
		}, nil
	}

	r.mu.Lock()
	r.reconcilesTotal++
	r.mu.Unlock()

	recordErr := func(err error) (Result, error) {
		r.mu.Lock()
		r.reconcileErrorsTotal++
		r.lastError = err.Error()
		r.mu.Unlock()
		return Result{}, err
	}

	clusterSnap, err := model.DecodeClusterSnapshot(bytes.NewReader(rawSnapshot))
	if err != nil {
		return recordErr(fmt.Errorf("reconcile: %w", err))
	}

	translated, err := translator.Translate(clusterSnap)
	if err != nil {
		return recordErr(fmt.Errorf("reconcile: translate: %w", err))
	}

	nextGen := curGen + 1
	epSnap, err := snapshot.BuildEndpointSnapshotWithServices(
		nextGen,
		clusterSnap.EndpointSlices,
		clusterSnap.Services,
		translated.UpstreamIDs,
		nil,
	)
	if err != nil {
		return recordErr(fmt.Errorf("reconcile: build endpoint snapshot: %w", err))
	}

	ruteBytes, err := snapshot.EncodeEndpointSnapshot(epSnap)
	if err != nil {
		return recordErr(fmt.Errorf("reconcile: encode endpoint snapshot: %w", err))
	}

	udsPushed := false
	if r.udsClient != nil {
		r.mu.Lock()
		r.udsPushesTotal++
		r.mu.Unlock()

		if err := r.udsClient.PushEndpointSnapshot(ctx, nextGen, ruteBytes); err != nil {
			r.mu.Lock()
			r.udsPushErrorsTotal++
			r.mu.Unlock()
			return recordErr(fmt.Errorf("reconcile: push endpoint snapshot gen %d: %w", nextGen, err))
		}
		udsPushed = true
	}

	if r.cfg.OutRutPath != "" {
		if err := snapshot.WriteAtomicSnapshot(r.cfg.OutRutPath, []byte(translated.RutSource)); err != nil {
			return recordErr(fmt.Errorf("reconcile: write rut source: %w", err))
		}
	}
	if r.cfg.OutEndpointsPath != "" {
		if err := snapshot.WriteAtomicSnapshot(r.cfg.OutEndpointsPath, ruteBytes); err != nil {
			return recordErr(fmt.Errorf("reconcile: write endpoint snapshot: %w", err))
		}
	}

	r.mu.Lock()
	r.lastAppliedGeneration = nextGen
	r.lastSnapshotHash = digest
	r.hasSnapshotHash = true
	r.ready = true
	r.lastError = ""
	r.mu.Unlock()

	return Result{
		Changed:       true,
		Generation:    nextGen,
		SnapshotHash:  hashHex,
		RouteCount:    len(translated.Routes),
		BackendCount:  len(translated.OrderedBackends),
		EndpointCount: len(epSnap.Endpoints),
		UdsPushed:     udsPushed,
	}, nil
}

// ReconcileFile reads cfg.SnapshotFile and reconciles it once.
func (r *Reconciler) ReconcileFile(ctx context.Context) (Result, error) {
	if r.cfg.SnapshotFile == "" {
		return Result{}, errors.New("reconcile: empty snapshot file path")
	}
	raw, err := os.ReadFile(r.cfg.SnapshotFile)
	if err != nil {
		r.mu.Lock()
		r.reconcilesTotal++
		r.reconcileErrorsTotal++
		r.lastError = err.Error()
		r.mu.Unlock()
		return Result{}, fmt.Errorf("reconcile: read snapshot file %s: %w", r.cfg.SnapshotFile, err)
	}
	return r.ReconcileOnce(ctx, raw)
}

// WatchFile polls cfg.SnapshotFile at cfg.PollInterval and coalesces rapid bursts
// of file updates over cfg.Debounce before calling ReconcileOnce.
func (r *Reconciler) WatchFile(ctx context.Context) error {
	if r.cfg.SnapshotFile == "" {
		return errors.New("watch file: empty snapshot file path")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var (
		hasObserved  bool
		observedHash [sha256.Size]byte
		pendingData  []byte
		hasPending   bool
		debounceT    *time.Timer
		debounceCh   <-chan time.Time
	)

	stopDebounce := func() {
		if debounceT != nil {
			if !debounceT.Stop() {
				select {
				case <-debounceT.C:
				default:
				}
			}
			debounceT = nil
			debounceCh = nil
		}
	}
	defer stopDebounce()

	scheduleDebounce := func(raw []byte) {
		pendingData = raw
		hasPending = true
		if r.cfg.Debounce <= 0 {
			res, err := r.ReconcileOnce(ctx, pendingData)
			hasPending = false
			pendingData = nil
			r.logReconcile(res, err)
			return
		}
		if debounceT == nil {
			debounceT = time.NewTimer(r.cfg.Debounce)
			debounceCh = debounceT.C
		} else {
			if !debounceT.Stop() {
				select {
				case <-debounceT.C:
				default:
				}
			}
			debounceT.Reset(r.cfg.Debounce)
		}
	}

	pollOnce := func() {
		raw, err := os.ReadFile(r.cfg.SnapshotFile)
		if err != nil {
			r.logf("watch: read %s failed: %v", r.cfg.SnapshotFile, err)
			return
		}
		digest := sha256.Sum256(raw)
		if hasObserved && digest == observedHash {
			return
		}
		hasObserved = true
		observedHash = digest
		scheduleDebounce(raw)
	}

	// Perform an immediate initial poll so startup readiness is fast.
	pollOnce()

	ticker := time.NewTicker(r.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			pollOnce()
		case <-debounceCh:
			debounceT = nil
			debounceCh = nil
			if hasPending {
				data := pendingData
				hasPending = false
				pendingData = nil
				res, err := r.ReconcileOnce(ctx, data)
				r.logReconcile(res, err)
			}
		}
	}
}

func (r *Reconciler) logf(format string, args ...any) {
	if r.cfg.Logf != nil {
		r.cfg.Logf(format, args...)
	}
}

func (r *Reconciler) logReconcile(res Result, err error) {
	if err != nil {
		r.logf("reconcile failed: %v", err)
		return
	}
	if res.Changed {
		r.logf("reconciled generation=%d routes=%d backends=%d endpoints=%d uds_pushed=%v",
			res.Generation, res.RouteCount, res.BackendCount, res.EndpointCount, res.UdsPushed)
	}
}

// HealthHandler returns an http.Handler serving /healthz, /readyz, and /metrics.
func (r *Reconciler) HealthHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.Status().Ready {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ready\n"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
	})

	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		st := r.Status()
		readyVal := 0
		if st.Ready {
			readyVal = 1
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w,
			"# HELP rut_gateway_reconciles_total Total number of reconciliation attempts.\n"+
				"# TYPE rut_gateway_reconciles_total counter\n"+
				"rut_gateway_reconciles_total %d\n"+
				"# HELP rut_gateway_reconcile_errors_total Total number of failed reconciliations.\n"+
				"# TYPE rut_gateway_reconcile_errors_total counter\n"+
				"rut_gateway_reconcile_errors_total %d\n"+
				"# HELP rut_gateway_uds_pushes_total Total number of UDS endpoint snapshot push attempts.\n"+
				"# TYPE rut_gateway_uds_pushes_total counter\n"+
				"rut_gateway_uds_pushes_total %d\n"+
				"# HELP rut_gateway_uds_push_errors_total Total number of failed UDS endpoint snapshot pushes.\n"+
				"# TYPE rut_gateway_uds_push_errors_total counter\n"+
				"rut_gateway_uds_push_errors_total %d\n"+
				"# HELP rut_gateway_last_applied_generation Last successfully applied snapshot generation.\n"+
				"# TYPE rut_gateway_last_applied_generation gauge\n"+
				"rut_gateway_last_applied_generation %d\n"+
				"# HELP rut_gateway_ready Whether at least one snapshot reconciliation has succeeded (1 or 0).\n"+
				"# TYPE rut_gateway_ready gauge\n"+
				"rut_gateway_ready %d\n",
			st.ReconcilesTotal,
			st.ReconcileErrorsTotal,
			st.UdsPushesTotal,
			st.UdsPushErrorsTotal,
			st.LastAppliedGeneration,
			readyVal,
		)
	})

	return mux
}
