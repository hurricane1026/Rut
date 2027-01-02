package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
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
	DefaultPollInterval     = 500 * time.Millisecond
	DefaultDebounce         = 200 * time.Millisecond
	maxRetryBackoff         = 5 * time.Second
	topologyHeaderPrefix    = "// rut-topology-sha256: "
	listenerHeaderPrefix    = "// rut-listener-sha256: "
	upstreamIDsHeaderPrefix = "// rut-upstream-ids: "
)

// ErrRouteReloadUnsupported is returned in live UDS endpoint-only mode when a
// new ClusterSnapshot changes the compiled .rut route program (listeners,
// routes, filters, or upstream bindings), which requires a data-plane reload
// rather than an endpoint-only UDS snapshot push.
var ErrRouteReloadUnsupported = errors.New("reconcile: route program (.rut) changed in UDS endpoint-only mode; data-plane reload required")

// ErrListenerReloadUnsupported is returned in live UDS mode (both endpoint-only
// and slow-path .so hotload) when listener ports, protocols, or TLS bindings
// change, because LiveProgramHotload only swaps RouteConfig and cannot rebind
// listening sockets without a rolling restart.
var ErrListenerReloadUnsupported = errors.New("reconcile: listener configuration changed; live program hotload cannot rebind sockets (rolling restart required)")

// ErrUpstreamSlotsExhausted is returned when append-only monotonic upstream
// slot allocation exceeds translator.MaxUpstreams and requires a rolling
// restart to reclaim retired tombstone slots.
var ErrUpstreamSlotsExhausted = translator.ErrUpstreamSlotsExhausted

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
	pendingRollbackGen       uint64
	hasPendingRollback       bool
	lastPushedTopologyHash   [sha256.Size]byte
	hasPushedTopology        bool
	activeUpstreamIDs        map[model.BackendKey]uint32
	reservedUpstreamIDs      map[model.BackendKey]uint32
	initErr                  error
	artifactsDirty           bool
	lastPushedEndpointsHash  [sha256.Size]byte
	hasPushedEndpoints       bool
	lastSnapshotHash         [sha256.Size]byte
	hasSnapshotHash          bool
	appliedTopologyHash      [sha256.Size]byte
	hasAppliedTopology       bool
	appliedListenerHash      [sha256.Size]byte
	hasAppliedListener       bool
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

	if r.udsClient != nil && r.compiler != nil && cfg.OutRutPath == "" {
		r.initErr = errors.New("reconcile: live program hotload requires OutRutPath for durable recovery state")
		r.lastError = r.initErr.Error()
		return r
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
		data, err := os.ReadFile(cfg.OutRutPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				r.initErr = fmt.Errorf("reconcile: read persisted rut %s: %w", cfg.OutRutPath, err)
				r.lastError = r.initErr.Error()
			}
		} else if len(data) > 0 {
			content := string(data)
			if h, ok := parseTopologyHashHeader(content); ok {
				r.appliedTopologyHash = h
				r.hasAppliedTopology = true
			}
			if lh, ok := parseListenerHashHeader(content); ok {
				r.appliedListenerHash = lh
				r.hasAppliedListener = true
			}
			if ids, ok := parseUpstreamIDsHeader(content); ok {
				r.activeUpstreamIDs = copyUpstreamIDs(ids)
				r.reservedUpstreamIDs = copyUpstreamIDs(ids)
			}
		}

		journalPath := hotloadJournalPath(cfg.OutRutPath)
		jData, jReadErr := os.ReadFile(journalPath)
		if jReadErr != nil {
			if !errors.Is(jReadErr, os.ErrNotExist) && r.initErr == nil {
				r.initErr = fmt.Errorf("reconcile: read hotload journal %s: %w", journalPath, jReadErr)
				r.lastError = r.initErr.Error()
			}
		} else if r.initErr == nil {
			j, jIDs, jTopoHash, hasJTopoHash, jErr := parseHotloadJournal(jData)
			if jErr != nil {
				r.initErr = fmt.Errorf("reconcile: malformed hotload journal %s: %w", journalPath, jErr)
				r.lastError = r.initErr.Error()
			} else {
				merged, err := mergeUpstreamIDsChecked(r.reservedUpstreamIDs, jIDs)
				if err != nil {
					r.initErr = fmt.Errorf("reconcile: conflicting hotload journal %s: %w", journalPath, err)
					r.lastError = r.initErr.Error()
				} else {
					r.reservedUpstreamIDs = merged
					if j.PendingRollbackGen > 0 {
						r.pendingRollbackGen = j.PendingRollbackGen
						r.hasPendingRollback = true
					}
					if j.ProgramStateUncertain {
						r.programStateUncertain = true
					}
					if hasJTopoHash {
						r.lastPushedTopologyHash = jTopoHash
						r.hasPushedTopology = true
					}
					if j.LastPushedProgramGen > r.lastPushedProgramGen {
						r.lastPushedProgramGen = j.LastPushedProgramGen
					}
					if j.LastPushedProgramGen > r.programGenerationFloor {
						r.programGenerationFloor = j.LastPushedProgramGen
					}
					if j.PendingRollbackGen > r.programGenerationFloor {
						r.programGenerationFloor = j.PendingRollbackGen
					}
					if !r.programStateUncertain && !r.hasPendingRollback &&
						r.hasAppliedTopology && r.hasPushedTopology &&
						r.lastPushedTopologyHash == r.appliedTopologyHash {
						r.lastAppliedProgramGen = r.lastPushedProgramGen
					}
				}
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

func (r *Reconciler) preflightTranslateOptions() translator.TranslateOptions {
	return translator.TranslateOptions{
		ZeroBasedUpstreamIDs: true,
		DynamicEndpoints:     r.udsClient != nil,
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
		(!r.runtimeStateUncertain && !r.programStateUncertain && !r.hasPendingRollback &&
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
	initErr := r.initErr
	uncertain := r.runtimeStateUncertain
	programUncertain := r.programStateUncertain
	hasPendingRollback := r.hasPendingRollback
	curPendingRollbackGen := r.pendingRollbackGen
	inSync := !r.artifactsDirty && (r.udsClient == nil ||
		(!uncertain && !programUncertain && !hasPendingRollback &&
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
	curActiveUpstreamIDs := copyUpstreamIDs(r.activeUpstreamIDs)
	curReservedUpstreamIDs := copyUpstreamIDs(r.reservedUpstreamIDs)
	hasPushedEps := r.hasPushedEndpoints
	lastPushedEpsHash := r.lastPushedEndpointsHash
	hasAppliedTopology := r.hasAppliedTopology
	appliedTopologyHash := r.appliedTopologyHash
	hasAppliedListener := r.hasAppliedListener
	appliedListenerHash := r.appliedListenerHash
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

	if initErr != nil {
		return recordErr(initErr)
	}

	clusterSnap, err := model.DecodeClusterSnapshot(bytes.NewReader(rawSnapshot))
	if err != nil {
		return recordErr(fmt.Errorf("reconcile: %w", err))
	}

	var knownUpstreamIDs map[model.BackendKey]uint32
	if r.udsClient != nil {
		knownUpstreamIDs = mergeUpstreamIDs(curReservedUpstreamIDs, curActiveUpstreamIDs)
	}
	translateOpts := translator.TranslateOptions{
		ZeroBasedUpstreamIDs: true,
		DynamicEndpoints:     r.udsClient != nil,
		PreferredUpstreamIDs: knownUpstreamIDs,
	}
	translated, err := translator.TranslateWithOptions(clusterSnap, translateOpts)
	if err != nil {
		return recordErr(fmt.Errorf("reconcile: translate: %w", err))
	}
	partialRes.GatewayStatuses = translated.GatewayStatuses
	partialRes.HTTPRouteStatuses = translated.HTTPRouteStatuses

	curListenerHash := computeListenerHash(clusterSnap, translated)
	if r.udsClient != nil && hasAppliedListener && curListenerHash != appliedListenerHash {
		return recordErr(ErrListenerReloadUnsupported)
	}

	topologyHash, err := routeTopologyHash(clusterSnap, translated, translateOpts)
	if err != nil {
		return recordErr(fmt.Errorf("reconcile: compute route topology hash: %w", err))
	}

	// Retry any previously failed abort/rollback before attempting further
	// program operations so LiveProgramHotload does not remain stuck in
	// Prepared state (TransactionInFlight).
	if r.udsClient != nil && r.compiler != nil && hasPendingRollback {
		rbErr := r.udsClient.RollbackProgram(ctx, curPendingRollbackGen)
		if isRollbackCleared(rbErr) {
			r.mu.Lock()
			r.hasPendingRollback = false
			r.pendingRollbackGen = 0
			r.mu.Unlock()
			hasPendingRollback = false
			curPendingRollbackGen = 0
			_ = writeHotloadJournal(r.cfg.OutRutPath, hotloadJournal{
				ReservedUpstreamIDs:    encodeUpstreamIDMap(knownUpstreamIDs),
				PendingRollbackGen:     0,
				ProgramStateUncertain:  programUncertain,
				LastPushedTopologyHash: hexHashIf(hasPushedTopology, lastPushedTopologyHash),
				LastPushedProgramGen:   curPushedProgGen,
			})
		} else {
			r.mu.Lock()
			r.programReloadErrorsTotal++
			r.mu.Unlock()
			return recordErr(fmt.Errorf("reconcile: retry rollback program gen %d: %w", curPendingRollbackGen, rbErr))
		}
	}

	topologyChanged := (hasAppliedTopology && topologyHash != appliedTopologyHash) ||
		(hasPushedTopology && topologyHash != lastPushedTopologyHash) ||
		(programUncertain && hasAppliedTopology)

	if r.udsClient != nil && topologyChanged && r.compiler == nil {
		return recordErr(ErrRouteReloadUnsupported)
	}

	nextReservedUpstreamIDs := translated.UpstreamIDs
	if r.udsClient != nil {
		nextReservedUpstreamIDs = mergeUpstreamIDs(translated.UpstreamIDs, knownUpstreamIDs)
	}

	baseGen := curAppliedGen
	if curPushedGen > baseGen {
		baseGen = curPushedGen
	}
	if curGenFloor > baseGen {
		baseGen = curGenFloor
	}
	nextGen := baseGen + 1

	pushEndpointsOverUDS := func(gen uint64, payload []byte, contentHash [sha256.Size]byte) error {
		r.mu.Lock()
		r.udsPushesTotal++
		r.mu.Unlock()

		if err := r.udsClient.PushEndpointSnapshot(ctx, gen, payload); err != nil {
			r.mu.Lock()
			r.udsPushErrorsTotal++
			var nackErr *uds.NackError
			if errors.As(err, &nackErr) {
				if nackErr.StatusCode == uds.StatusNonMonotonicGeneration {
					floor := gen
					if nowMicro := uint64(time.Now().UnixMicro()); nowMicro > floor {
						floor = nowMicro
					}
					if floor > r.generationFloor {
						r.generationFloor = floor
					}
				}
			} else {
				// Uncertain transport/I/O error (e.g. EOF, reset, timeout):
				// the server may have already published gen before the Ack
				// was lost. Invalidate deduplication and advance the
				// generation floor above gen.
				r.runtimeStateUncertain = true
				if gen > r.generationFloor {
					r.generationFloor = gen
				}
			}
			r.mu.Unlock()
			return fmt.Errorf("reconcile: push endpoint snapshot gen %d: %w", gen, err)
		}

		// Preserve acknowledged generation immediately so subsequent failures
		// never lose track of what the runtime accepted.
		r.mu.Lock()
		r.runtimeStateUncertain = false
		r.lastPushedGeneration = gen
		if gen > r.generationFloor {
			r.generationFloor = gen
		}
		r.lastPushedEndpointsHash = contentHash
		r.hasPushedEndpoints = true
		r.mu.Unlock()
		return nil
	}

	var (
		epSnap            *snapshot.EndpointSnapshot
		ruteBytes         []byte
		effectiveGen      = nextGen
		udsPushed         bool
		programReloaded   bool
		effectiveProgGen  = curAppliedProgGen
		needProgramReload = r.udsClient != nil && topologyChanged && r.compiler != nil &&
			!(!programUncertain && hasPushedTopology && lastPushedTopologyHash == topologyHash && curPushedProgGen > 0)
	)

	if r.udsClient != nil && topologyChanged && r.compiler != nil && !needProgramReload {
		// Live runtime already committed this exact route topology at
		// curPushedProgGen (e.g. a subsequent endpoint push or disk write
		// failed on a previous attempt). Reuse it without recompiling.
		effectiveProgGen = curPushedProgGen
	}

	if needProgramReload {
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

		// 1. Compile first so compile errors fail closed without touching the
		// live runtime's endpoint table or program coordinator.
		streamBytes, err := r.compiler.Compile(ctx, []byte(translated.RutSource))
		if err != nil {
			r.mu.Lock()
			r.programReloadErrorsTotal++
			r.mu.Unlock()
			return recordErr(fmt.Errorf("reconcile: compile program gen %d: %w", nextProgGen, err))
		}

		// 1b. Durably persist the write-ahead hotload journal BEFORE sending
		// ANY UDS frames (pre-commit RUTE, PrepareProgram, CommitProgram) so a
		// crash after PrepareProgram or CommitProgram is fully recoverable on
		// restart without losing slot bindings, pending rollbacks, or uncertain
		// topology state.
		walProgGen := curPushedProgGen
		if nextProgGen > walProgGen {
			walProgGen = nextProgGen
		}
		if err := writeHotloadJournal(r.cfg.OutRutPath, hotloadJournal{
			ReservedUpstreamIDs:    encodeUpstreamIDMap(nextReservedUpstreamIDs),
			PendingRollbackGen:     nextProgGen,
			ProgramStateUncertain:  true,
			LastPushedTopologyHash: hexHashIf(hasPushedTopology, lastPushedTopologyHash),
			LastPushedProgramGen:   walProgGen,
		}); err != nil {
			r.mu.Lock()
			r.programReloadErrorsTotal++
			r.mu.Unlock()
			return recordErr(fmt.Errorf("reconcile: write hotload journal: %w", err))
		}

		// 2. Push the pre-commit RUTE snapshot BEFORE PrepareProgram/CommitProgram.
		// Surviving Services keep their exact upstream_ids, currently active
		// Services being removed retain their endpoints for the still-running
		// old program, any possibly-committed candidates during uncertain
		// program state also retain their live endpoints until the replacement
		// definitively commits, already-retired slots get 0-endpoint groups
		// (returning 503 to any late suspended readers), and newly added
		// Services are pre-populated at fresh disjoint IDs.
		preCommitActiveIDs := mergeUpstreamIDs(translated.UpstreamIDs, curActiveUpstreamIDs)
		if programUncertain {
			preCommitActiveIDs = mergeUpstreamIDs(preCommitActiveIDs, curReservedUpstreamIDs)
		}
		hasRemovedUpstreams := len(preCommitActiveIDs) > len(translated.UpstreamIDs)
		preSnap, err := snapshot.BuildEndpointSnapshotWithServices(
			nextGen,
			clusterSnap.EndpointSlices,
			clusterSnap.Services,
			preCommitActiveIDs,
			nil,
		)
		if err != nil {
			return recordErr(fmt.Errorf("reconcile: build pre-commit endpoint snapshot: %w", err))
		}
		appendRetiredZeroEndpointGroups(preSnap, preCommitActiveIDs, nextReservedUpstreamIDs)
		preBytes, err := snapshot.EncodeEndpointSnapshot(preSnap)
		if err != nil {
			return recordErr(fmt.Errorf("reconcile: encode pre-commit endpoint snapshot: %w", err))
		}
		preContentHash := endpointSnapshotContentHash(preBytes)
		// Lock in the new monotonic slot reservations in memory before sending
		// any UDS frames so even if Prepare/Commit fails, slots are never reused
		// by a different Service.
		r.mu.Lock()
		r.reservedUpstreamIDs = copyUpstreamIDs(nextReservedUpstreamIDs)
		r.mu.Unlock()
		if !uncertain && hasPushedEps && lastPushedEpsHash == preContentHash && curPushedGen > 0 {
			effectiveGen = curPushedGen
			preSnap.Generation = effectiveGen
			preBytes, err = snapshot.EncodeEndpointSnapshot(preSnap)
			if err != nil {
				return recordErr(fmt.Errorf("reconcile: re-encode pre-commit endpoint snapshot: %w", err))
			}
			epSnap = preSnap
			ruteBytes = preBytes
		} else {
			if err := pushEndpointsOverUDS(nextGen, preBytes, preContentHash); err != nil {
				return recordErr(err)
			}
			epSnap = preSnap
			ruteBytes = preBytes
			effectiveGen = nextGen
			udsPushed = true
		}

		// 3. PrepareProgram -> CommitProgram over UDS.
		if err := r.udsClient.PrepareProgram(ctx, nextProgGen, streamBytes); err != nil {
			var nackErr *uds.NackError
			isNack := errors.As(err, &nackErr)
			rollbackFailed := false
			if !isNack {
				// Best-effort abort in case PrepareProgram succeeded on the
				// runtime before the Ack was lost over the socket.
				rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), r.rollbackTimeout())
				rbErr := r.udsClient.RollbackProgram(rbCtx, nextProgGen)
				rbCancel()
				if !isRollbackCleared(rbErr) {
					rollbackFailed = true
					r.logf("reconcile: best-effort rollback after prepare I/O error gen %d: %v", nextProgGen, rbErr)
				}
			}

			r.mu.Lock()
			r.programReloadErrorsTotal++
			if isNack {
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
				if rollbackFailed {
					r.pendingRollbackGen = nextProgGen
					r.hasPendingRollback = true
				}
			}
			r.mu.Unlock()
			nextPendingRB := uint64(0)
			if !isNack && rollbackFailed {
				nextPendingRB = nextProgGen
			}
			nextUncertain := programUncertain || !isNack
			nextWalGen := curPushedProgGen
			if !isNack && nextProgGen > nextWalGen {
				nextWalGen = nextProgGen
			}
			_ = writeHotloadJournal(r.cfg.OutRutPath, hotloadJournal{
				ReservedUpstreamIDs:    encodeUpstreamIDMap(nextReservedUpstreamIDs),
				PendingRollbackGen:     nextPendingRB,
				ProgramStateUncertain:  nextUncertain,
				LastPushedTopologyHash: hexHashIf(hasPushedTopology, lastPushedTopologyHash),
				LastPushedProgramGen:   nextWalGen,
			})
			return recordErr(fmt.Errorf("reconcile: prepare program gen %d: %w", nextProgGen, err))
		}

		if err := r.udsClient.CommitProgram(ctx, nextProgGen); err != nil {
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), r.rollbackTimeout())
			rbErr := r.udsClient.RollbackProgram(rbCtx, nextProgGen)
			rbCancel()
			rollbackFailed := !isRollbackCleared(rbErr)
			if rollbackFailed {
				r.logf("reconcile: best-effort rollback program gen %d: %v", nextProgGen, rbErr)
			}

			r.mu.Lock()
			r.programReloadErrorsTotal++
			if rollbackFailed {
				r.pendingRollbackGen = nextProgGen
				r.hasPendingRollback = true
			}
			var nackErr *uds.NackError
			isNack := errors.As(err, &nackErr)
			if isNack {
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
					r.reservedUpstreamIDs = mergeUpstreamIDs(translated.UpstreamIDs, r.reservedUpstreamIDs)
				}
			} else {
				// Indeterminate CommitProgram transport/timeout error: the
				// server may have already committed this candidate (in which
				// case RollbackProgram returns NoPreparedCandidate). Reserve
				// the candidate's upstream IDs until a subsequent commit
				// definitively succeeds so later reloads never reuse/overwrite
				// its slots while it might be live.
				r.programStateUncertain = true
				if nextProgGen > r.programGenerationFloor {
					r.programGenerationFloor = nextProgGen
				}
				if rbErr != nil {
					r.reservedUpstreamIDs = mergeUpstreamIDs(translated.UpstreamIDs, r.reservedUpstreamIDs)
				}
			}
			nextUncertain := r.programStateUncertain
			r.mu.Unlock()
			nextPendingRB := uint64(0)
			if rollbackFailed {
				nextPendingRB = nextProgGen
			}
			_ = writeHotloadJournal(r.cfg.OutRutPath, hotloadJournal{
				ReservedUpstreamIDs:    encodeUpstreamIDMap(nextReservedUpstreamIDs),
				PendingRollbackGen:     nextPendingRB,
				ProgramStateUncertain:  nextUncertain,
				LastPushedTopologyHash: hexHashIf(hasPushedTopology, lastPushedTopologyHash),
				LastPushedProgramGen:   walProgGen,
			})
			return recordErr(fmt.Errorf("reconcile: commit program gen %d: %w", nextProgGen, err))
		}

		// Preserve committed program state immediately so subsequent failures
		// never lose track of the live program running in Rut.
		// reservedUpstreamIDs remains strictly append-only for the lifetime of
		// the data-plane process so retired readers never misroute to a reused slot.
		r.mu.Lock()
		r.programStateUncertain = false
		r.hasPendingRollback = false
		r.pendingRollbackGen = 0
		r.lastPushedProgramGen = nextProgGen
		if nextProgGen > r.programGenerationFloor {
			r.programGenerationFloor = nextProgGen
		}
		r.lastPushedTopologyHash = topologyHash
		r.hasPushedTopology = true
		r.activeUpstreamIDs = copyUpstreamIDs(translated.UpstreamIDs)
		r.reservedUpstreamIDs = copyUpstreamIDs(nextReservedUpstreamIDs)
		r.mu.Unlock()
		programReloaded = true
		effectiveProgGen = nextProgGen

		// Record the committed topology in the WAL with ProgramStateUncertain=true
		// until OutRutPath is durably written so a crash before OutRutPath write
		// knows the runtime is running topologyHash rather than the stale file.
		_ = writeHotloadJournal(r.cfg.OutRutPath, hotloadJournal{
			ReservedUpstreamIDs:    encodeUpstreamIDMap(nextReservedUpstreamIDs),
			PendingRollbackGen:     0,
			ProgramStateUncertain:  true,
			LastPushedTopologyHash: hex.EncodeToString(topologyHash[:]),
			LastPushedProgramGen:   nextProgGen,
		})

		// 4. If any old Services were removed, push a post-commit RUTE snapshot
		// that keeps 0-endpoint groups for retired slots (so any suspended
		// request on a retired program cleanly gets 503 rather than falling back
		// or routing to another Service).
		if hasRemovedUpstreams {
			postGen := effectiveGen + 1
			postSnap, err := snapshot.BuildEndpointSnapshotWithServices(
				postGen,
				clusterSnap.EndpointSlices,
				clusterSnap.Services,
				translated.UpstreamIDs,
				nil,
			)
			if err != nil {
				return recordErr(fmt.Errorf("reconcile: build post-commit endpoint snapshot: %w", err))
			}
			appendRetiredZeroEndpointGroups(postSnap, translated.UpstreamIDs, nextReservedUpstreamIDs)
			postBytes, err := snapshot.EncodeEndpointSnapshot(postSnap)
			if err != nil {
				return recordErr(fmt.Errorf("reconcile: encode post-commit endpoint snapshot: %w", err))
			}
			if err := pushEndpointsOverUDS(postGen, postBytes, endpointSnapshotContentHash(postBytes)); err != nil {
				return recordErr(err)
			}
			epSnap = postSnap
			ruteBytes = postBytes
			effectiveGen = postGen
		}
	} else {
		if r.udsClient != nil && r.cfg.OutRutPath != "" && len(nextReservedUpstreamIDs) > len(knownUpstreamIDs) {
			if err := writeHotloadJournal(r.cfg.OutRutPath, hotloadJournal{
				ReservedUpstreamIDs:    encodeUpstreamIDMap(nextReservedUpstreamIDs),
				PendingRollbackGen:     0,
				ProgramStateUncertain:  programUncertain,
				LastPushedTopologyHash: hexHashIf(hasPushedTopology, lastPushedTopologyHash),
				LastPushedProgramGen:   curPushedProgGen,
			}); err != nil {
				return recordErr(fmt.Errorf("reconcile: write hotload journal: %w", err))
			}
		}
		epSnap, err = snapshot.BuildEndpointSnapshotWithServices(
			nextGen,
			clusterSnap.EndpointSlices,
			clusterSnap.Services,
			translated.UpstreamIDs,
			nil,
		)
		if err != nil {
			return recordErr(fmt.Errorf("reconcile: build endpoint snapshot: %w", err))
		}
		if r.udsClient != nil {
			appendRetiredZeroEndpointGroups(epSnap, translated.UpstreamIDs, nextReservedUpstreamIDs)
		}

		ruteBytes, err = snapshot.EncodeEndpointSnapshot(epSnap)
		if err != nil {
			return recordErr(fmt.Errorf("reconcile: encode endpoint snapshot: %w", err))
		}
		endpointsContentHash := endpointSnapshotContentHash(ruteBytes)

		if r.udsClient != nil {
			if !uncertain && hasPushedEps && lastPushedEpsHash == endpointsContentHash && curPushedGen > 0 {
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
				if err := pushEndpointsOverUDS(nextGen, ruteBytes, endpointsContentHash); err != nil {
					return recordErr(err)
				}
				udsPushed = true
			}
		}
	}

	wroteRut := false
	if r.cfg.OutRutPath != "" {
		rutWithHeader := fmt.Sprintf("%s%s\n%s%s\n%s%s\n%s",
			topologyHeaderPrefix, hex.EncodeToString(topologyHash[:]),
			listenerHeaderPrefix, hex.EncodeToString(curListenerHash[:]),
			upstreamIDsHeaderPrefix, formatUpstreamIDsHeader(nextReservedUpstreamIDs),
			translated.RutSource)
		if err := snapshot.WriteAtomicSnapshot(r.cfg.OutRutPath, []byte(rutWithHeader)); err != nil {
			return recordErr(fmt.Errorf("reconcile: write rut source: %w", err))
		}
		wroteRut = true
		if r.udsClient != nil {
			_ = writeHotloadJournal(r.cfg.OutRutPath, hotloadJournal{
				ReservedUpstreamIDs:    encodeUpstreamIDMap(nextReservedUpstreamIDs),
				PendingRollbackGen:     0,
				ProgramStateUncertain:  false,
				LastPushedTopologyHash: hex.EncodeToString(topologyHash[:]),
				LastPushedProgramGen:   effectiveProgGen,
			})
		}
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
	r.activeUpstreamIDs = copyUpstreamIDs(translated.UpstreamIDs)
	if r.udsClient != nil {
		r.reservedUpstreamIDs = copyUpstreamIDs(nextReservedUpstreamIDs)
	} else {
		r.reservedUpstreamIDs = nil
	}
	r.lastSnapshotHash = digest
	r.hasSnapshotHash = true
	r.appliedTopologyHash = topologyHash
	r.hasAppliedTopology = true
	r.appliedListenerHash = curListenerHash
	r.hasAppliedListener = true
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
	firstLine, _, _ := strings.Cut(rutContent, "\n")
	return parseHexHashLine(firstLine, topologyHeaderPrefix)
}

// parseListenerHashHeader extracts the persisted listener SHA-256 hash from
// the leading comment headers (`// rut-listener-sha256: <64-hex>`) of a .rut file.
func parseListenerHashHeader(rutContent string) ([sha256.Size]byte, bool) {
	for _, line := range leadingCommentLines(rutContent) {
		if h, ok := parseHexHashLine(line, listenerHeaderPrefix); ok {
			return h, true
		}
	}
	return [sha256.Size]byte{}, false
}

// formatUpstreamIDsHeader serializes active BackendKey -> upstream_id bindings
// deterministically in ascending upstream_id order for persistence in .rut headers.
func formatUpstreamIDsHeader(ids map[model.BackendKey]uint32) string {
	if len(ids) == 0 {
		return ""
	}
	type entry struct {
		key model.BackendKey
		id  uint32
	}
	entries := make([]entry, 0, len(ids))
	for k, id := range ids {
		entries = append(entries, entry{key: k, id: id})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].id != entries[j].id {
			return entries[i].id < entries[j].id
		}
		return entries[i].key.String() < entries[j].key.String()
	})
	parts := make([]string, len(entries))
	for i, e := range entries {
		ns := e.key.Namespace
		if ns == "" {
			ns = "default"
		}
		parts[i] = fmt.Sprintf("%s/%s:%d=%d", ns, e.key.Service, e.key.Port, e.id)
	}
	return strings.Join(parts, ",")
}

// parseUpstreamIDsHeader restores persisted BackendKey -> upstream_id bindings
// from the leading `// rut-upstream-ids: ...` comment header of a .rut file.
func parseUpstreamIDsHeader(rutContent string) (map[model.BackendKey]uint32, bool) {
	for _, line := range leadingCommentLines(rutContent) {
		if !strings.HasPrefix(line, upstreamIDsHeaderPrefix) {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, upstreamIDsHeaderPrefix))
		if raw == "" {
			return nil, true
		}
		out := make(map[model.BackendKey]uint32)
		seenIDs := make(map[uint32]struct{})
		for _, tok := range strings.Split(raw, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				return nil, false
			}
			keyPart, idPart, ok := strings.Cut(tok, "=")
			if !ok {
				return nil, false
			}
			nsPart, svcPort, ok := strings.Cut(keyPart, "/")
			if !ok || nsPart == "" {
				return nil, false
			}
			colonIdx := strings.LastIndex(svcPort, ":")
			if colonIdx <= 0 || colonIdx >= len(svcPort)-1 {
				return nil, false
			}
			svcName := svcPort[:colonIdx]
			portVal, err := strconv.ParseUint(svcPort[colonIdx+1:], 10, 16)
			if err != nil {
				return nil, false
			}
			idVal, err := strconv.ParseUint(idPart, 10, 32)
			if err != nil {
				return nil, false
			}
			id32 := uint32(idVal)
			if _, dup := seenIDs[id32]; dup {
				return nil, false
			}
			bk := model.BackendKey{Namespace: nsPart, Service: svcName, Port: uint16(portVal)}
			if _, dup := out[bk]; dup {
				return nil, false
			}
			seenIDs[id32] = struct{}{}
			out[bk] = id32
		}
		return out, true
	}
	return nil, false
}

func leadingCommentLines(rutContent string) []string {
	var lines []string
	rest := rutContent
	for len(rest) > 0 {
		line, next, hasNL := strings.Cut(rest, "\n")
		line = strings.TrimSuffix(line, "\r")
		if !strings.HasPrefix(line, "//") {
			break
		}
		lines = append(lines, line)
		if !hasNL {
			break
		}
		rest = next
	}
	return lines
}

func parseHexHashLine(line, prefix string) ([sha256.Size]byte, bool) {
	var zero [sha256.Size]byte
	line = strings.TrimSuffix(line, "\r")
	if !strings.HasPrefix(line, prefix) {
		return zero, false
	}
	hexStr := strings.TrimSpace(strings.TrimPrefix(line, prefix))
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

func isRollbackCleared(err error) bool {
	if err == nil {
		return true
	}
	var nackErr *uds.NackError
	return errors.As(err, &nackErr) && nackErr.StatusCode == uds.StatusNoPreparedCandidate
}

func copyUpstreamIDs(src map[model.BackendKey]uint32) map[model.BackendKey]uint32 {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[model.BackendKey]uint32, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

const hotloadJournalVersion = 1

type hotloadJournal struct {
	Version                int               `json:"version"`
	ReservedUpstreamIDs    map[string]uint32 `json:"reserved_upstream_ids,omitempty"`
	PendingRollbackGen     uint64            `json:"pending_rollback_gen,omitempty"`
	ProgramStateUncertain  bool              `json:"program_state_uncertain,omitempty"`
	LastPushedTopologyHash string            `json:"last_pushed_topology_hash,omitempty"`
	LastPushedProgramGen   uint64            `json:"last_pushed_program_gen,omitempty"`
}

func hotloadJournalPath(outRutPath string) string {
	if outRutPath == "" {
		return ""
	}
	return outRutPath + ".hotload-state.json"
}

func hexHashIf(ok bool, h [sha256.Size]byte) string {
	if !ok {
		return ""
	}
	return hex.EncodeToString(h[:])
}

func encodeUpstreamIDMap(ids map[model.BackendKey]uint32) map[string]uint32 {
	if len(ids) == 0 {
		return nil
	}
	out := make(map[string]uint32, len(ids))
	for k, id := range ids {
		ns := k.Namespace
		if ns == "" {
			ns = "default"
		}
		out[fmt.Sprintf("%s/%s:%d", ns, k.Service, k.Port)] = id
	}
	return out
}

func writeHotloadJournal(outRutPath string, j hotloadJournal) error {
	if outRutPath == "" {
		return nil
	}
	j.Version = hotloadJournalVersion
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return snapshot.WriteAtomicSnapshot(hotloadJournalPath(outRutPath), data)
}

func parseHotloadJournal(data []byte) (hotloadJournal, map[model.BackendKey]uint32, [sha256.Size]byte, bool, error) {
	var (
		j        hotloadJournal
		zeroHash [sha256.Size]byte
	)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return j, nil, zeroHash, false, err
	}
	if j.Version != hotloadJournalVersion {
		return j, nil, zeroHash, false, fmt.Errorf("unsupported hotload journal version %d", j.Version)
	}
	ids := make(map[model.BackendKey]uint32, len(j.ReservedUpstreamIDs))
	seenIDs := make(map[uint32]struct{}, len(j.ReservedUpstreamIDs))
	for rawKey, id := range j.ReservedUpstreamIDs {
		nsPart, svcPort, ok := strings.Cut(rawKey, "/")
		if !ok || nsPart == "" {
			return j, nil, zeroHash, false, fmt.Errorf("invalid backend key %q", rawKey)
		}
		colonIdx := strings.LastIndex(svcPort, ":")
		if colonIdx <= 0 || colonIdx >= len(svcPort)-1 {
			return j, nil, zeroHash, false, fmt.Errorf("invalid backend key %q", rawKey)
		}
		portVal, err := strconv.ParseUint(svcPort[colonIdx+1:], 10, 16)
		if err != nil {
			return j, nil, zeroHash, false, fmt.Errorf("invalid backend port in %q: %w", rawKey, err)
		}
		if _, dup := seenIDs[id]; dup {
			return j, nil, zeroHash, false, fmt.Errorf("duplicate upstream_id %d in journal", id)
		}
		bk := model.BackendKey{Namespace: nsPart, Service: svcPort[:colonIdx], Port: uint16(portVal)}
		ids[bk] = id
		seenIDs[id] = struct{}{}
	}
	var topoHash [sha256.Size]byte
	hasTopoHash := false
	if j.LastPushedTopologyHash != "" {
		if len(j.LastPushedTopologyHash) != sha256.Size*2 {
			return j, nil, zeroHash, false, fmt.Errorf("invalid last_pushed_topology_hash length")
		}
		rawHash, err := hex.DecodeString(j.LastPushedTopologyHash)
		if err != nil || len(rawHash) != sha256.Size {
			return j, nil, zeroHash, false, fmt.Errorf("invalid last_pushed_topology_hash: %w", err)
		}
		copy(topoHash[:], rawHash)
		hasTopoHash = true
	}
	return j, ids, topoHash, hasTopoHash, nil
}

func mergeUpstreamIDsChecked(a, b map[model.BackendKey]uint32) (map[model.BackendKey]uint32, error) {
	merged := make(map[model.BackendKey]uint32, len(a)+len(b))
	byID := make(map[uint32]model.BackendKey, len(a)+len(b))
	addAll := func(src map[model.BackendKey]uint32) error {
		for k, id := range src {
			if prevID, ok := merged[k]; ok && prevID != id {
				return fmt.Errorf("backend %s has conflicting upstream_id %d vs %d", k.String(), prevID, id)
			}
			if prevKey, ok := byID[id]; ok && prevKey != k {
				return fmt.Errorf("upstream_id %d has conflicting backends %s vs %s", id, prevKey.String(), k.String())
			}
			merged[k] = id
			byID[id] = k
		}
		return nil
	}
	if err := addAll(a); err != nil {
		return nil, err
	}
	if err := addAll(b); err != nil {
		return nil, err
	}
	return merged, nil
}

// appendRetiredZeroEndpointGroups ensures every retired upstream slot in
// allReservedIDs that is absent from activeIDs has an explicit 0-endpoint group
// in snap.Groups (sorted by ascending UpstreamID) so any late suspended reader
// on a retired program cleanly receives 503 instead of falling back.
func appendRetiredZeroEndpointGroups(
	snap *snapshot.EndpointSnapshot,
	activeIDs map[model.BackendKey]uint32,
	allReservedIDs map[model.BackendKey]uint32,
) {
	if snap == nil || len(allReservedIDs) == 0 {
		return
	}
	present := make(map[uint32]struct{}, len(snap.Groups))
	for _, g := range snap.Groups {
		present[g.UpstreamID] = struct{}{}
	}
	added := false
	for k, id := range allReservedIDs {
		if _, isActive := activeIDs[k]; isActive {
			continue
		}
		if _, exists := present[id]; exists {
			continue
		}
		snap.Groups = append(snap.Groups, snapshot.GroupSlice{
			UpstreamID: id,
			Offset:     0,
			Count:      0,
		})
		present[id] = struct{}{}
		added = true
	}
	if added {
		sort.Slice(snap.Groups, func(i, j int) bool {
			return snap.Groups[i].UpstreamID < snap.Groups[j].UpstreamID
		})
	}
}

// mergeUpstreamIDs returns the union of nextIDs and prevIDs so a pre-commit
// RUTE snapshot retains endpoints for Services still referenced by the old
// program while pre-populating endpoints for newly added Services.
func mergeUpstreamIDs(nextIDs, prevIDs map[model.BackendKey]uint32) map[model.BackendKey]uint32 {
	merged := make(map[model.BackendKey]uint32, len(nextIDs)+len(prevIDs))
	for k, id := range prevIDs {
		merged[k] = id
	}
	for k, id := range nextIDs {
		merged[k] = id
	}
	return merged
}

// computeListenerHash computes a canonical SHA-256 over deduplicated ACCEPTED
// effective socket/TLS listener bindings that require a socket rebind / rolling
// restart (effective listen port, accepted listener ports, protocols, and
// deduplicated TLS certificate bindings). Rejected/unsupported listeners (e.g.
// HTTPS:443 rejected by the cleartext translator), Gateway identities, listener
// names, hostnames, and allowedRoutes are excluded so adding another Gateway on
// the same effective port or adding an unsupported listener does not trigger
// ErrListenerReloadUnsupported.
func computeListenerHash(snap *model.ClusterSnapshot, res *translator.TranslationResult) [sha256.Size]byte {
	h := sha256.New()
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], res.ListenPort)
	h.Write(portBuf[:])

	type gwListenerKey struct {
		ns   string
		gw   string
		name string
	}
	acceptedListeners := make(map[gwListenerKey]bool)
	for _, gwSt := range res.GatewayStatuses {
		ns := gwSt.Namespace
		if ns == "" {
			ns = "default"
		}
		for _, lSt := range gwSt.Listeners {
			if lSt.Accepted {
				acceptedListeners[gwListenerKey{ns: ns, gw: gwSt.Name, name: lSt.Name}] = true
			}
		}
	}

	bindingSet := make(map[string]struct{})
	for _, gw := range snap.Gateways {
		gwNS := gw.Metadata.Namespace
		if gwNS == "" {
			gwNS = "default"
		}
		for _, l := range gw.Spec.Listeners {
			if !acceptedListeners[gwListenerKey{ns: gwNS, gw: gw.Metadata.Name, name: l.Name}] {
				continue
			}
			proto := l.Protocol
			if proto == "" {
				proto = "HTTP"
			}
			var sb strings.Builder
			_, _ = fmt.Fprintf(&sb, "l:%d:%s", l.Port, proto)
			if l.TLS != nil {
				_, _ = fmt.Fprintf(&sb, ":tls:%s", l.TLS.Mode)
				certSet := make(map[string]struct{}, len(l.TLS.CertificateRefs))
				for _, ref := range l.TLS.CertificateRefs {
					refNS := ref.Namespace
					if refNS == "" {
						refNS = gwNS
					}
					certSet[fmt.Sprintf("%s/%s/%s/%s", ref.Group, ref.Kind, refNS, ref.Name)] = struct{}{}
				}
				certs := make([]string, 0, len(certSet))
				for c := range certSet {
					certs = append(certs, c)
				}
				sort.Strings(certs)
				for _, c := range certs {
					_, _ = fmt.Fprintf(&sb, ":cert:%s", c)
				}
			}
			bindingSet[sb.String()] = struct{}{}
		}
	}

	if len(bindingSet) == 0 && res.ListenPort > 0 {
		// Normalize implicit Ingress-only HTTP listener so adding a Gateway
		// sharing the same HTTP listen port hashes identically.
		bindingSet[fmt.Sprintf("l:%d:HTTP", res.ListenPort)] = struct{}{}
	}

	bindings := make([]string, 0, len(bindingSet))
	for b := range bindingSet {
		bindings = append(bindings, b)
	}
	sort.Strings(bindings)
	for _, b := range bindings {
		_, _ = fmt.Fprintf(h, "%s\n", b)
	}

	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// routeTopologyHash computes a canonical SHA-256 of the compiled .rut program
// using synthetic ready IPv4 EndpointSlices for every referenced Service
// backend. This makes the hash completely invariant to non-routing metadata
// (unused annotations/labels, resource ordering) AND invariant to EndpointSlice
// IP/readiness/0<->N scaling changes, while detecting any change to listeners,
// routes, filters, or service-port bindings.
func routeTopologyHash(
	snap *model.ClusterSnapshot,
	res *translator.TranslationResult,
	opts translator.TranslateOptions,
) ([sha256.Size]byte, error) {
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
			wantedPorts := make(map[uint16]struct{}, len(portsBySvc[sk]))
			for _, p := range portsBySvc[sk] {
				wantedPorts[p] = struct{}{}
			}
			for _, sp := range svcObj.Spec.Ports {
				if !model.IsTCPProtocol(sp.Protocol) || sp.Port == 0 {
					continue
				}
				if _, ok := wantedPorts[sp.Port]; !ok {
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
	syntheticRes, err := translator.TranslateWithOptions(&syntheticSnap, opts)
	if err != nil {
		if !opts.DynamicEndpoints {
			// In file-only mode with >MaxUpstreams total Services (where most
			// have 0 ready endpoints and emit static `return 503`), synthesizing
			// ready endpoints for every Service would exceed MaxUpstreams; fall
			// back to hashing the already-validated static RutSource.
			return sha256.Sum256([]byte(res.RutSource)), nil
		}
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
