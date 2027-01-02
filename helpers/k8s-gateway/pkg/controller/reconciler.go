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
	"strings"
	"sync"
	"time"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/compiler"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/model"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/snapshot"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/translator"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/uds"
)

const (
	DefaultPollInterval  = 500 * time.Millisecond
	DefaultDebounce      = 200 * time.Millisecond
	maxRetryBackoff      = 5 * time.Second
	topologyHeaderPrefix = "// rut-topology-sha256: "
)

// ErrRouteReloadUnsupported is returned in live UDS endpoint-only mode when a
// new ClusterSnapshot changes the compiled .rut route program (listeners,
// routes, filters, or upstream bindings), which requires a data-plane reload
// rather than an endpoint-only UDS snapshot push.
var ErrRouteReloadUnsupported = errors.New("reconcile: route program (.rut) changed in UDS endpoint-only mode; data-plane reload required")

// Config configures the debounced snapshot reconciler and UDS pusher.
type Config struct {
	SnapshotFile     string
	OutRutPath       string
	OutEndpointsPath string
	UdsSocketPath    string
	UdsTimeout       time.Duration
	Debounce         time.Duration
	PollInterval     time.Duration
	// Optional slow-path .so program hotload configuration. When Compiler is
	// provided (or RutCompileBin is non-empty), route topology changes compile
	// the .rut source and push PrepareProgram -> Commit over UDS before pushing
	// the matching RUTE endpoint snapshot. When nil/empty, route topology
	// changes fail closed with ErrRouteReloadUnsupported.
	Compiler       compiler.Compiler
	RutCompileBin  string
	OptLevel       int
	CompileTimeout time.Duration
	// Logf receives optional operational log lines; nil disables logging.
	Logf func(format string, args ...any)
}

// Result describes the outcome of a single ReconcileOnce call.
type Result struct {
	Changed           bool
	Generation        uint64
	SnapshotHash      string
	RouteCount        int
	BackendCount      int
	EndpointCount     int
	UdsPushed         bool
	ProgramReloaded   bool
	ProgramGeneration uint64
	GatewayStatuses   []translator.GatewayStatus
	HTTPRouteStatuses []translator.HTTPRouteStatus
}

// Status is a thread-safe snapshot of reconciler readiness and counters.
type Status struct {
	Ready                    bool
	LastAppliedGeneration    uint64
	LastPushedGeneration     uint64
	LastProgramGeneration    uint64
	LastSnapshotHash         string
	ReconcilesTotal          uint64
	ReconcileErrorsTotal     uint64
	UdsPushesTotal           uint64
	UdsPushErrorsTotal       uint64
	ProgramReloadsTotal      uint64
	ProgramReloadErrorsTotal uint64
	LastError                string
}

// Reconciler translates ClusterSnapshot payloads into deterministic .rut and
// RUTE v1 endpoint snapshots and pushes updates to Rut over UDS.
type Reconciler struct {
	cfg       Config
	udsClient *uds.Client
	compiler  compiler.Compiler

	// reconcileMu serializes ReconcileOnce calls so generations and atomic
	// writes never race, while mu protects Status reads for HTTP probes.
	reconcileMu sync.Mutex

	mu                       sync.RWMutex
	ready                    bool
	lastAppliedGeneration    uint64
	lastPushedGeneration     uint64
	generationFloor          uint64
	runtimeStateUncertain    bool
	lastAppliedProgramGen    uint64
	lastPushedProgramGen     uint64
	programGenerationFloor   uint64
	programStateUncertain    bool
	lastPushedTopologyHash   [sha256.Size]byte
	hasPushedTopology        bool
	artifactsDirty           bool
	lastPushedEndpointsHash  [sha256.Size]byte
	hasPushedEndpoints       bool
	lastSnapshotHash         [sha256.Size]byte
	hasSnapshotHash          bool
	appliedTopologyHash      [sha256.Size]byte
	hasAppliedTopology       bool
	reconcilesTotal          uint64
	reconcileErrorsTotal     uint64
	udsPushesTotal           uint64
	udsPushErrorsTotal       uint64
	programReloadsTotal      uint64
	programReloadErrorsTotal uint64
	lastError                string
	lastGatewayStatuses      []translator.GatewayStatus
	lastHTTPRouteStatuses    []translator.HTTPRouteStatus
}

// NewReconciler creates a Reconciler with defaults applied for omitted durations.
// If OutEndpointsPath or OutRutPath already exist on disk (e.g. from a bootstrap
// initContainer or prior controller run), it seeds the monotonic generation floor
// and applied route-topology hash from them.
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
	progCompiler := cfg.Compiler
	if progCompiler == nil && cfg.RutCompileBin != "" {
		progCompiler = &compiler.ExecCompiler{
			BinaryPath:     cfg.RutCompileBin,
			OptLevel:       cfg.OptLevel,
			Timeout:        cfg.CompileTimeout,
			MaxOutputBytes: uds.MaxPayloadBytes,
		}
	}
	r := &Reconciler{
		cfg:       cfg,
		udsClient: client,
		compiler:  progCompiler,
	}

	if cfg.OutEndpointsPath != "" {
		if data, err := os.ReadFile(cfg.OutEndpointsPath); err == nil {
			if epSnap, decErr := snapshot.DecodeEndpointSnapshot(data); decErr == nil && epSnap.Generation > 0 {
				r.lastAppliedGeneration = epSnap.Generation
				r.lastPushedGeneration = epSnap.Generation
				r.generationFloor = epSnap.Generation
			}
		}
	}
	if cfg.OutRutPath != "" {
		if data, err := os.ReadFile(cfg.OutRutPath); err == nil && len(data) > 0 {
			if h, ok := parseTopologyHashHeader(string(data)); ok {
				r.appliedTopologyHash = h
				r.hasAppliedTopology = true
			}
		}
	}
	return r
}

// HasDataPlaneTarget reports whether the Reconciler is configured to apply
// translated artifacts to at least one data-plane target (live UDS socket,
// atomic .rut output, or atomic RUTE endpoint snapshot output).
func (r *Reconciler) HasDataPlaneTarget() bool {
	return r.udsClient != nil || r.cfg.OutRutPath != "" || r.cfg.OutEndpointsPath != ""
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
		Ready:                    r.ready,
		LastAppliedGeneration:    r.lastAppliedGeneration,
		LastPushedGeneration:     r.lastPushedGeneration,
		LastProgramGeneration:    r.lastAppliedProgramGen,
		LastSnapshotHash:         hashHex,
		ReconcilesTotal:          r.reconcilesTotal,
		ReconcileErrorsTotal:     r.reconcileErrorsTotal,
		UdsPushesTotal:           r.udsPushesTotal,
		UdsPushErrorsTotal:       r.udsPushErrorsTotal,
		ProgramReloadsTotal:      r.programReloadsTotal,
		ProgramReloadErrorsTotal: r.programReloadErrorsTotal,
		LastError:                r.lastError,
	}
}

func (r *Reconciler) appliedHash() ([sha256.Size]byte, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	inSync := !r.artifactsDirty && (r.udsClient == nil ||
		(!r.runtimeStateUncertain && !r.programStateUncertain &&
			r.lastPushedGeneration == r.lastAppliedGeneration &&
			r.lastPushedProgramGen == r.lastAppliedProgramGen))
	return r.lastSnapshotHash, r.ready && r.hasSnapshotHash && inSync
}

func (r *Reconciler) rollbackTimeout() time.Duration {
	if r.cfg.UdsTimeout > 0 {
		return r.cfg.UdsTimeout
	}
	return uds.DefaultTimeout
}

// ReconcileOnce processes rawSnapshot end-to-end.
//
// Fail-closed guarantees:
//   - If rawSnapshot's SHA-256 matches the last applied snapshot, it returns a
//     no-op (Changed: false) without incrementing generation or pushing over UDS.
//   - In live UDS endpoint-only mode, if the compiled .rut route program changes
//     relative to the active/bootstrapped .rut program, it fails closed with
//     ErrRouteReloadUnsupported without pushing or overwriting disk outputs.
//   - Acknowledged UDS generations are preserved independently of disk-write
//     failures so retries do not re-push identical endpoint snapshots or collide
//     with the runtime's active generation.
//   - If the UDS server rejects a generation as non-monotonic (e.g. after a
//     controller restart without persisted endpoints.bin), the generation floor
//     is bumped to max(nextGen, time.Now().UnixMicro()) so the next retry
//     recovers automatically.
func (r *Reconciler) ReconcileOnce(ctx context.Context, rawSnapshot []byte) (Result, error) {
	r.reconcileMu.Lock()
	defer r.reconcileMu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}

	digest := sha256.Sum256(rawSnapshot)
	hashHex := hex.EncodeToString(digest[:])

	r.mu.RLock()
	uncertain := r.runtimeStateUncertain
	programUncertain := r.programStateUncertain
	inSync := !r.artifactsDirty && (r.udsClient == nil ||
		(!uncertain && !programUncertain &&
			r.lastPushedGeneration == r.lastAppliedGeneration &&
			r.lastPushedProgramGen == r.lastAppliedProgramGen))
	unchanged := r.ready && r.hasSnapshotHash && r.lastSnapshotHash == digest && inSync
	curAppliedGen := r.lastAppliedGeneration
	curPushedGen := r.lastPushedGeneration
	curGenFloor := r.generationFloor
	curAppliedProgGen := r.lastAppliedProgramGen
	curPushedProgGen := r.lastPushedProgramGen
	curProgGenFloor := r.programGenerationFloor
	hasPushedTopology := r.hasPushedTopology
	lastPushedTopologyHash := r.lastPushedTopologyHash
	hasPushedEps := r.hasPushedEndpoints
	lastPushedEpsHash := r.lastPushedEndpointsHash
	hasAppliedTopology := r.hasAppliedTopology
	appliedTopologyHash := r.appliedTopologyHash
	prevGwStatuses := r.lastGatewayStatuses
	prevHrStatuses := r.lastHTTPRouteStatuses
	r.mu.RUnlock()

	if unchanged {
		return Result{
			Changed:           false,
			Generation:        curAppliedGen,
			ProgramGeneration: curAppliedProgGen,
			SnapshotHash:      hashHex,
			GatewayStatuses:   prevGwStatuses,
			HTTPRouteStatuses: prevHrStatuses,
		}, nil
	}

	r.mu.Lock()
	r.reconcilesTotal++
	r.mu.Unlock()

	var partialRes Result
	recordErr := func(err error) (Result, error) {
		r.mu.Lock()
		r.reconcileErrorsTotal++
		r.lastError = err.Error()
		r.mu.Unlock()
		return partialRes, err
	}

	clusterSnap, err := model.DecodeClusterSnapshot(bytes.NewReader(rawSnapshot))
	if err != nil {
		return recordErr(fmt.Errorf("reconcile: %w", err))
	}

	translated, err := translator.Translate(clusterSnap)
	if err != nil {
		return recordErr(fmt.Errorf("reconcile: translate: %w", err))
	}
	partialRes.GatewayStatuses = translated.GatewayStatuses
	partialRes.HTTPRouteStatuses = translated.HTTPRouteStatuses

	topologyHash, err := routeTopologyHash(clusterSnap, translated)
	if err != nil {
		return recordErr(fmt.Errorf("reconcile: compute route topology hash: %w", err))
	}

	topologyChanged := (hasAppliedTopology && topologyHash != appliedTopologyHash) ||
		(hasPushedTopology && topologyHash != lastPushedTopologyHash) ||
		(programUncertain && hasAppliedTopology)

	programReloaded := false
	effectiveProgGen := curAppliedProgGen
	if r.udsClient != nil && topologyChanged {
		if r.compiler == nil {
			return recordErr(ErrRouteReloadUnsupported)
		}
		if !programUncertain && hasPushedTopology && lastPushedTopologyHash == topologyHash && curPushedProgGen > 0 {
			// Live runtime already committed this exact route topology at
			// curPushedProgGen (e.g. a subsequent endpoint push or disk write
			// failed on a previous attempt). Reuse it without recompiling.
			effectiveProgGen = curPushedProgGen
		} else {
			baseProgGen := curAppliedProgGen
			if curPushedProgGen > baseProgGen {
				baseProgGen = curPushedProgGen
			}
			if curProgGenFloor > baseProgGen {
				baseProgGen = curProgGenFloor
			}
			nextProgGen := baseProgGen + 1

			r.mu.Lock()
			r.programReloadsTotal++
			r.mu.Unlock()

			streamBytes, err := r.compiler.Compile(ctx, []byte(translated.RutSource))
			if err != nil {
				r.mu.Lock()
				r.programReloadErrorsTotal++
				r.mu.Unlock()
				return recordErr(fmt.Errorf("reconcile: compile program gen %d: %w", nextProgGen, err))
			}

			if err := r.udsClient.PrepareProgram(ctx, nextProgGen, streamBytes); err != nil {
				r.mu.Lock()
				r.programReloadErrorsTotal++
				var nackErr *uds.NackError
				if errors.As(err, &nackErr) {
					if nackErr.StatusCode == uds.StatusNonMonotonicGeneration {
						floor := nextProgGen
						if nowMicro := uint64(time.Now().UnixMicro()); nowMicro > floor {
							floor = nowMicro
						}
						if floor > r.programGenerationFloor {
							r.programGenerationFloor = floor
						}
					}
				} else {
					r.programStateUncertain = true
					if nextProgGen > r.programGenerationFloor {
						r.programGenerationFloor = nextProgGen
					}
				}
				r.mu.Unlock()
				if !errors.As(err, &nackErr) {
					// Best-effort abort in case PrepareProgram succeeded on the
					// runtime before the Ack was lost over the socket.
					rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), r.rollbackTimeout())
					if rbErr := r.udsClient.RollbackProgram(rbCtx, nextProgGen); rbErr != nil {
						r.logf("reconcile: best-effort rollback after prepare I/O error gen %d: %v", nextProgGen, rbErr)
					}
					rbCancel()
				}
				return recordErr(fmt.Errorf("reconcile: prepare program gen %d: %w", nextProgGen, err))
			}

			if err := r.udsClient.CommitProgram(ctx, nextProgGen); err != nil {
				rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), r.rollbackTimeout())
				if rbErr := r.udsClient.RollbackProgram(rbCtx, nextProgGen); rbErr != nil {
					r.logf("reconcile: best-effort rollback program gen %d: %v", nextProgGen, rbErr)
				}
				rbCancel()

				r.mu.Lock()
				r.programReloadErrorsTotal++
				var nackErr *uds.NackError
				if errors.As(err, &nackErr) {
					if nackErr.StatusCode == uds.StatusNonMonotonicGeneration {
						floor := nextProgGen
						if nowMicro := uint64(time.Now().UnixMicro()); nowMicro > floor {
							floor = nowMicro
						}
						if floor > r.programGenerationFloor {
							r.programGenerationFloor = floor
						}
					} else if nackErr.StatusCode == uds.StatusTransactionInFlight {
						r.programStateUncertain = true
						if nextProgGen > r.programGenerationFloor {
							r.programGenerationFloor = nextProgGen
						}
					}
				} else {
					r.programStateUncertain = true
					if nextProgGen > r.programGenerationFloor {
						r.programGenerationFloor = nextProgGen
					}
				}
				r.mu.Unlock()
				return recordErr(fmt.Errorf("reconcile: commit program gen %d: %w", nextProgGen, err))
			}

			// Preserve committed program generation immediately so subsequent
			// endpoint-push or disk-write failures never lose track of the
			// live program running in Rut.
			r.mu.Lock()
			r.programStateUncertain = false
			r.lastPushedProgramGen = nextProgGen
			if nextProgGen > r.programGenerationFloor {
				r.programGenerationFloor = nextProgGen
			}
			r.lastPushedTopologyHash = topologyHash
			r.hasPushedTopology = true
			r.mu.Unlock()
			programReloaded = true
			effectiveProgGen = nextProgGen
		}
	}

	baseGen := curAppliedGen
	if curPushedGen > baseGen {
		baseGen = curPushedGen
	}
	if curGenFloor > baseGen {
		baseGen = curGenFloor
	}
	nextGen := baseGen + 1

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
	endpointsContentHash := endpointSnapshotContentHash(ruteBytes)

	effectiveGen := nextGen
	udsPushed := false
	if r.udsClient != nil {
		if !uncertain && !programReloaded && hasPushedEps && lastPushedEpsHash == endpointsContentHash && curPushedGen > 0 {
			// Live runtime already acknowledged these exact endpoints at curPushedGen
			// (e.g. a previous attempt's disk write failed). Skip re-pushing and
			// re-encode at curPushedGen so any on-disk endpoints.bin matches.
			effectiveGen = curPushedGen
			epSnap.Generation = effectiveGen
			ruteBytes, err = snapshot.EncodeEndpointSnapshot(epSnap)
			if err != nil {
				return recordErr(fmt.Errorf("reconcile: re-encode endpoint snapshot: %w", err))
			}
		} else {
			r.mu.Lock()
			r.udsPushesTotal++
			r.mu.Unlock()

			if err := r.udsClient.PushEndpointSnapshot(ctx, nextGen, ruteBytes); err != nil {
				r.mu.Lock()
				r.udsPushErrorsTotal++
				var nackErr *uds.NackError
				if errors.As(err, &nackErr) {
					if nackErr.StatusCode == uds.StatusNonMonotonicGeneration {
						floor := nextGen
						if nowMicro := uint64(time.Now().UnixMicro()); nowMicro > floor {
							floor = nowMicro
						}
						if floor > r.generationFloor {
							r.generationFloor = floor
						}
					}
				} else {
					// Uncertain transport/I/O error (e.g. EOF, reset, timeout):
					// the server may have already published nextGen before the
					// Ack was lost. Invalidate deduplication and advance the
					// generation floor above nextGen.
					r.runtimeStateUncertain = true
					if nextGen > r.generationFloor {
						r.generationFloor = nextGen
					}
				}
				r.mu.Unlock()
				return recordErr(fmt.Errorf("reconcile: push endpoint snapshot gen %d: %w", nextGen, err))
			}

			// Preserve acknowledged generation immediately so subsequent disk
			// write failures never lose track of what the runtime accepted.
			r.mu.Lock()
			r.runtimeStateUncertain = false
			r.lastPushedGeneration = nextGen
			if nextGen > r.generationFloor {
				r.generationFloor = nextGen
			}
			r.lastPushedEndpointsHash = endpointsContentHash
			r.hasPushedEndpoints = true
			r.mu.Unlock()
			udsPushed = true
		}
	}

	wroteRut := false
	if r.cfg.OutRutPath != "" {
		rutWithHeader := fmt.Sprintf("%s%s\n%s", topologyHeaderPrefix, hex.EncodeToString(topologyHash[:]), translated.RutSource)
		if err := snapshot.WriteAtomicSnapshot(r.cfg.OutRutPath, []byte(rutWithHeader)); err != nil {
			return recordErr(fmt.Errorf("reconcile: write rut source: %w", err))
		}
		wroteRut = true
	}
	if r.cfg.OutEndpointsPath != "" {
		if err := snapshot.WriteAtomicSnapshot(r.cfg.OutEndpointsPath, ruteBytes); err != nil {
			if wroteRut {
				r.mu.Lock()
				r.artifactsDirty = true
				r.mu.Unlock()
			}
			return recordErr(fmt.Errorf("reconcile: write endpoint snapshot: %w", err))
		}
	}

	r.mu.Lock()
	r.artifactsDirty = false
	r.lastAppliedGeneration = effectiveGen
	if effectiveGen > r.generationFloor {
		r.generationFloor = effectiveGen
	}
	if effectiveProgGen > 0 {
		r.lastAppliedProgramGen = effectiveProgGen
		if effectiveProgGen > r.programGenerationFloor {
			r.programGenerationFloor = effectiveProgGen
		}
	}
	r.lastSnapshotHash = digest
	r.hasSnapshotHash = true
	r.appliedTopologyHash = topologyHash
	r.hasAppliedTopology = true
	r.ready = true
	r.lastError = ""
	r.lastGatewayStatuses = translated.GatewayStatuses
	r.lastHTTPRouteStatuses = translated.HTTPRouteStatuses
	r.mu.Unlock()

	return Result{
		Changed:           true,
		Generation:        effectiveGen,
		SnapshotHash:      hashHex,
		RouteCount:        len(translated.Routes),
		BackendCount:      len(translated.OrderedBackends),
		EndpointCount:     len(epSnap.Endpoints),
		UdsPushed:         udsPushed,
		ProgramReloaded:   programReloaded,
		ProgramGeneration: effectiveProgGen,
		GatewayStatuses:   translated.GatewayStatuses,
		HTTPRouteStatuses: translated.HTTPRouteStatuses,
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

// WatchFile polls cfg.SnapshotFile at cfg.PollInterval, coalesces rapid bursts
// of file updates over cfg.Debounce before calling ReconcileOnce, and retries
// failed reconciliations with bounded exponential backoff until applied or
// superseded by a newer file update.
func (r *Reconciler) WatchFile(ctx context.Context) error {
	if r.cfg.SnapshotFile == "" {
		return errors.New("watch file: empty snapshot file path")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	maxBackoff := maxRetryBackoff
	if r.cfg.PollInterval > maxBackoff {
		maxBackoff = r.cfg.PollInterval
	}

	var (
		hasObserved  bool
		observedHash [sha256.Size]byte
		pendingData  []byte
		hasPending   bool
		debounceT    *time.Timer
		debounceCh   <-chan time.Time
		retryT       *time.Timer
		retryCh      <-chan time.Time
		retryDelay   time.Duration
	)

	stopTimer := func(t **time.Timer, ch *<-chan time.Time) {
		if *t != nil {
			if !(*t).Stop() {
				select {
				case <-(*t).C:
				default:
				}
			}
			*t = nil
			*ch = nil
		}
	}
	defer func() {
		stopTimer(&debounceT, &debounceCh)
		stopTimer(&retryT, &retryCh)
	}()

	scheduleRetry := func() {
		if retryDelay <= 0 {
			retryDelay = r.cfg.PollInterval
		} else {
			retryDelay *= 2
			if retryDelay > maxBackoff {
				retryDelay = maxBackoff
			}
		}
		if retryT == nil {
			retryT = time.NewTimer(retryDelay)
			retryCh = retryT.C
		} else {
			if !retryT.Stop() {
				select {
				case <-retryT.C:
				default:
				}
			}
			retryT.Reset(retryDelay)
		}
	}

	attemptReconcile := func(data []byte) {
		res, err := r.ReconcileOnce(ctx, data)
		r.logReconcile(res, err)
		if err != nil {
			scheduleRetry()
			return
		}
		retryDelay = 0
		stopTimer(&retryT, &retryCh)
	}

	scheduleDebounce := func(raw []byte) {
		pendingData = raw
		hasPending = true
		if r.cfg.Debounce <= 0 {
			data := pendingData
			hasPending = false
			pendingData = nil
			attemptReconcile(data)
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
		if !hasObserved || digest != observedHash {
			hasObserved = true
			observedHash = digest
			retryDelay = 0
			stopTimer(&retryT, &retryCh)
			scheduleDebounce(raw)
			return
		}
		// File bytes unchanged since last poll: if not yet applied and no
		// debounce or retry timer is already armed, arm a retry.
		if appliedHash, ok := r.appliedHash(); (!ok || appliedHash != digest) && !hasPending && retryT == nil {
			scheduleRetry()
		}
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
				attemptReconcile(data)
			}
		case <-retryCh:
			retryT = nil
			retryCh = nil
			if hasPending {
				continue
			}
			raw, err := os.ReadFile(r.cfg.SnapshotFile)
			if err != nil {
				r.logf("watch: retry read %s failed: %v", r.cfg.SnapshotFile, err)
				scheduleRetry()
				continue
			}
			digest := sha256.Sum256(raw)
			hasObserved = true
			observedHash = digest
			if appliedHash, ok := r.appliedHash(); ok && appliedHash == digest {
				retryDelay = 0
				continue
			}
			attemptReconcile(raw)
		}
	}
}

// endpointSnapshotContentHash hashes the generation-independent portion of an
// encoded RUTE v1 binary snapshot (group/endpoint counts, payload length, and
// sorted group + endpoint records).
func endpointSnapshotContentHash(ruteBytes []byte) [sha256.Size]byte {
	h := sha256.New()
	if len(ruteBytes) >= snapshot.EndpointSnapshotHeaderBytes {
		h.Write(ruteBytes[16:28])
		h.Write(ruteBytes[snapshot.EndpointSnapshotHeaderBytes:])
	} else {
		h.Write(ruteBytes)
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// parseTopologyHashHeader extracts the persisted route-topology SHA-256 hash
// from the leading `// rut-topology-sha256: <64-hex>` comment line of a .rut file.
func parseTopologyHashHeader(rutContent string) ([sha256.Size]byte, bool) {
	var zero [sha256.Size]byte
	firstLine, _, _ := strings.Cut(rutContent, "\n")
	firstLine = strings.TrimSuffix(firstLine, "\r")
	if !strings.HasPrefix(firstLine, topologyHeaderPrefix) {
		return zero, false
	}
	hexStr := strings.TrimSpace(strings.TrimPrefix(firstLine, topologyHeaderPrefix))
	if len(hexStr) != sha256.Size*2 {
		return zero, false
	}
	decoded, err := hex.DecodeString(hexStr)
	if err != nil || len(decoded) != sha256.Size {
		return zero, false
	}
	var out [sha256.Size]byte
	copy(out[:], decoded)
	return out, true
}

// routeTopologyHash computes a canonical SHA-256 of the compiled .rut program
// using synthetic ready IPv4 EndpointSlices for every referenced Service
// backend. This makes the hash completely invariant to non-routing metadata
// (unused annotations/labels, resource ordering) AND invariant to EndpointSlice
// IP/readiness/0<->N scaling changes, while detecting any change to listeners,
// routes, filters, or service-port bindings.
func routeTopologyHash(snap *model.ClusterSnapshot, res *translator.TranslationResult) ([sha256.Size]byte, error) {
	type svcKey struct {
		ns  string
		svc string
	}
	svcByKey := make(map[svcKey]*model.Service, len(snap.Services))
	for i := range snap.Services {
		ns := snap.Services[i].Metadata.Namespace
		if ns == "" {
			ns = "default"
		}
		svcByKey[svcKey{ns: ns, svc: snap.Services[i].Metadata.Name}] = &snap.Services[i]
	}

	// Collect unique referenced Services in deterministic order from res.OrderedBackends.
	var orderedSvcs []svcKey
	portsBySvc := make(map[svcKey][]uint16)
	seenSvc := make(map[svcKey]struct{})
	for _, be := range res.OrderedBackends {
		ns := be.Key.Namespace
		if ns == "" {
			ns = "default"
		}
		sk := svcKey{ns: ns, svc: be.Key.Service}
		if _, ok := seenSvc[sk]; !ok {
			seenSvc[sk] = struct{}{}
			orderedSvcs = append(orderedSvcs, sk)
		}
		portsBySvc[sk] = append(portsBySvc[sk], be.Key.Port)
	}

	readyTrue := true
	syntheticSlices := make([]model.EndpointSlice, 0, len(orderedSvcs))
	for _, sk := range orderedSvcs {
		var esPorts []model.EndpointPort
		if svcObj := svcByKey[sk]; svcObj != nil && len(svcObj.Spec.Ports) > 0 {
			for _, sp := range svcObj.Spec.Ports {
				if !model.IsTCPProtocol(sp.Protocol) || sp.Port == 0 {
					continue
				}
				targetPort := sp.Port
				if sp.TargetPort.IntVal > 0 {
					targetPort = sp.TargetPort.IntVal
				}
				esPorts = append(esPorts, model.EndpointPort{
					Name:     sp.Name,
					Protocol: "TCP",
					Port:     targetPort,
				})
			}
		} else {
			for _, p := range portsBySvc[sk] {
				esPorts = append(esPorts, model.EndpointPort{
					Protocol: "TCP",
					Port:     p,
				})
			}
		}

		syntheticSlices = append(syntheticSlices, model.EndpointSlice{
			Metadata: model.ObjectMeta{
				Name:      "synthetic-" + sk.svc,
				Namespace: sk.ns,
				Labels:    map[string]string{snapshot.ServiceNameLabel: sk.svc},
			},
			AddressType: "IPv4",
			Ports:       esPorts,
			Endpoints: []model.Endpoint{
				{
					Addresses:  []string{"192.0.2.1"},
					Conditions: model.EndpointConditions{Ready: &readyTrue},
				},
			},
		})
	}

	syntheticSnap := *snap
	syntheticSnap.EndpointSlices = syntheticSlices
	syntheticRes, err := translator.Translate(&syntheticSnap)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256([]byte(syntheticRes.RutSource)), nil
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
		r.logf("reconciled generation=%d program_reloaded=%v program_gen=%d routes=%d backends=%d endpoints=%d uds_pushed=%v",
			res.Generation, res.ProgramReloaded, res.ProgramGeneration, res.RouteCount, res.BackendCount, res.EndpointCount, res.UdsPushed)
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
				"# HELP rut_gateway_program_reloads_total Total number of slow-path .so program hotload attempts.\n"+
				"# TYPE rut_gateway_program_reloads_total counter\n"+
				"rut_gateway_program_reloads_total %d\n"+
				"# HELP rut_gateway_program_reload_errors_total Total number of failed slow-path .so program hotloads.\n"+
				"# TYPE rut_gateway_program_reload_errors_total counter\n"+
				"rut_gateway_program_reload_errors_total %d\n"+
				"# HELP rut_gateway_last_program_generation Last successfully applied slow-path program generation.\n"+
				"# TYPE rut_gateway_last_program_generation gauge\n"+
				"rut_gateway_last_program_generation %d\n"+
				"# HELP rut_gateway_ready Whether at least one snapshot reconciliation has succeeded (1 or 0).\n"+
				"# TYPE rut_gateway_ready gauge\n"+
				"rut_gateway_ready %d\n",
			st.ReconcilesTotal,
			st.ReconcileErrorsTotal,
			st.UdsPushesTotal,
			st.UdsPushErrorsTotal,
			st.LastAppliedGeneration,
			st.ProgramReloadsTotal,
			st.ProgramReloadErrorsTotal,
			st.LastProgramGeneration,
			readyVal,
		)
	})

	return mux
}
