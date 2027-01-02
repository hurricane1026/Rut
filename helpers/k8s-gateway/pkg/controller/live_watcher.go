package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/k8sclient"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/model"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/translator"
)

const (
	// DefaultGatewayClassName is the default GatewayClass name managed by LiveController.
	DefaultGatewayClassName = "rut"
	// DefaultControllerName is the fallback Gateway API controllerName used in
	// HTTPRoute status patches when no matching GatewayClass specifies one.
	DefaultControllerName = "rut.dev/gateway-controller"
)

// LiveControllerConfig configures a LiveController that watches live
// Kubernetes resources via k8sclient.Reflector, feeds ClusterSnapshots into
// Reconciler, tracks referenced TLS Secret material, and patches Gateway and
// HTTPRoute /status subresources back to the API server.
type LiveControllerConfig struct {
	Client           *k8sclient.Client
	Reconciler       *Reconciler
	Namespace        string // Empty watches all namespaces.
	GatewayClassName string // Defaults to DefaultGatewayClassName ("rut").
	IngressClassName string // Defaults to GatewayClassName when empty.
	ControllerName   string // Optional override; otherwise derived from GatewayClass or DefaultControllerName.
	PatchStatus      bool
	Debounce         time.Duration
	RetryInitial     time.Duration
	RetryMax         time.Duration

	ReflectorBackoffInitial time.Duration
	ReflectorBackoffMax     time.Duration

	// OnTLSUpdate is invoked whenever the set or PEM contents of TLS Secrets
	// referenced by managed Gateways or Ingresses changes.
	OnTLSUpdate func(ctx context.Context, secrets map[string]k8sclient.TLSSecret) error
	// Logf receives optional operational log lines; nil disables logging.
	Logf func(format string, args ...any)
	// Now overrides the clock used for status condition timestamps (defaults to time.Now).
	Now func() time.Time
}

// LiveStatus is a thread-safe operational summary of LiveController.
type LiveStatus struct {
	Synced                 bool
	StatusPatchesTotal     uint64
	StatusPatchErrorsTotal uint64
	TLSUpdatesTotal        uint64
	LastTLSHash            string
	ResolvedTLSCount       int
}

type storedGateway struct {
	obj                        model.Gateway
	generation                 int64
	disallowedHTTPRouteListens map[string]bool
	existingConditions         []k8sclient.StatusCondition
	existingListenerConditions map[string][]k8sclient.StatusCondition
}

type storedHTTPRoute struct {
	obj             model.HTTPRoute
	generation      int64
	resourceVersion string
	existingParents []json.RawMessage
	specErr         string
}

// LiveController watches Kubernetes networking resources concurrently, waits
// for initial list sync across all watched resources, reconciles deterministic
// ClusterSnapshots through Reconciler, and patches Gateway/HTTPRoute status.
type LiveController struct {
	cfg        LiveControllerConfig
	client     *k8sclient.Client
	reconciler *Reconciler

	storeMu         sync.RWMutex
	gatewayClasses  map[string]model.GatewayClass
	gateways        map[string]storedGateway
	httpRoutes      map[string]storedHTTPRoute
	referenceGrants map[string]model.ReferenceGrant
	ingresses       map[string]model.Ingress
	services        map[string]model.Service
	endpointSlices  map[string]model.EndpointSlice
	secrets         map[string]k8sclient.TLSSecret
	syncedResources map[string]bool

	syncedOnce sync.Once
	syncedCh   chan struct{}
	dirtyCh    chan struct{}

	// statusMu protects LiveStatus counters, resolved TLS material, and status
	// patch deduplication fingerprints.
	statusMu               sync.RWMutex
	synced                 bool
	statusPatchesTotal     uint64
	statusPatchErrorsTotal uint64
	tlsUpdatesTotal        uint64
	hasLastTLSHash         bool
	lastTLSHash            [sha256.Size]byte
	resolvedTLS            map[string]k8sclient.TLSSecret
	patchedStatusHashes    map[string][sha256.Size]byte
}

// NewLiveController validates cfg and constructs a LiveController.
func NewLiveController(cfg LiveControllerConfig) (*LiveController, error) {
	if cfg.Client == nil {
		return nil, errors.New("live controller: k8sclient.Client is required")
	}
	if cfg.Reconciler == nil {
		return nil, errors.New("live controller: Reconciler is required")
	}
	if cfg.GatewayClassName == "" {
		cfg.GatewayClassName = DefaultGatewayClassName
	}
	if cfg.IngressClassName == "" {
		cfg.IngressClassName = cfg.GatewayClassName
	}
	if cfg.Debounce < 0 {
		cfg.Debounce = 0
	}
	if cfg.RetryInitial <= 0 {
		cfg.RetryInitial = 200 * time.Millisecond
	}
	if cfg.RetryMax <= 0 {
		cfg.RetryMax = maxRetryBackoff
	}
	if cfg.RetryMax < cfg.RetryInitial {
		cfg.RetryMax = cfg.RetryInitial
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	return &LiveController{
		cfg:                 cfg,
		client:              cfg.Client,
		reconciler:          cfg.Reconciler,
		gatewayClasses:      make(map[string]model.GatewayClass),
		gateways:            make(map[string]storedGateway),
		httpRoutes:          make(map[string]storedHTTPRoute),
		referenceGrants:     make(map[string]model.ReferenceGrant),
		ingresses:           make(map[string]model.Ingress),
		services:            make(map[string]model.Service),
		endpointSlices:      make(map[string]model.EndpointSlice),
		secrets:             make(map[string]k8sclient.TLSSecret),
		syncedResources:     make(map[string]bool),
		syncedCh:            make(chan struct{}),
		dirtyCh:             make(chan struct{}, 1),
		resolvedTLS:         make(map[string]k8sclient.TLSSecret),
		patchedStatusHashes: make(map[string][sha256.Size]byte),
	}, nil
}

// Status returns a thread-safe operational summary of the LiveController.
func (c *LiveController) Status() LiveStatus {
	c.statusMu.RLock()
	defer c.statusMu.RUnlock()

	var hashHex string
	if c.hasLastTLSHash {
		hashHex = hex.EncodeToString(c.lastTLSHash[:])
	}
	return LiveStatus{
		Synced:                 c.synced,
		StatusPatchesTotal:     c.statusPatchesTotal,
		StatusPatchErrorsTotal: c.statusPatchErrorsTotal,
		TLSUpdatesTotal:        c.tlsUpdatesTotal,
		LastTLSHash:            hashHex,
		ResolvedTLSCount:       len(c.resolvedTLS),
	}
}

// ResolvedTLSSecrets returns a deep copy of the currently resolved TLS Secrets
// referenced by managed Gateways and Ingresses, keyed by "namespace/name".
func (c *LiveController) ResolvedTLSSecrets() map[string]k8sclient.TLSSecret {
	c.statusMu.RLock()
	defer c.statusMu.RUnlock()

	out := make(map[string]k8sclient.TLSSecret, len(c.resolvedTLS))
	for k, v := range c.resolvedTLS {
		cp := v
		cp.CertPEM = append([]byte(nil), v.CertPEM...)
		cp.KeyPEM = append([]byte(nil), v.KeyPEM...)
		out[k] = cp
	}
	return out
}

type watchedResource struct {
	name     string
	resource k8sclient.Resource
	handler  k8sclient.ReflectorHandler
}

func (c *LiveController) watchedResources() []watchedResource {
	return []watchedResource{
		{
			name:     "gatewayclasses",
			resource: k8sclient.ResourceGatewayClass,
			handler:  c.gatewayClassHandler(),
		},
		{
			name:     "gateways",
			resource: k8sclient.ResourceGateway,
			handler:  c.gatewayHandler(),
		},
		{
			name:     "httproutes",
			resource: k8sclient.ResourceHTTPRoute,
			handler:  c.httpRouteHandler(),
		},
		{
			name:     "referencegrants",
			resource: k8sclient.ResourceReferenceGrant,
			handler:  c.referenceGrantHandler(),
		},
		{
			name:     "ingresses",
			resource: k8sclient.ResourceIngress,
			handler:  c.ingressHandler(),
		},
		{
			name:     "services",
			resource: k8sclient.ResourceService,
			handler:  c.serviceHandler(),
		},
		{
			name:     "endpointslices",
			resource: k8sclient.ResourceEndpointSlice,
			handler:  c.endpointSliceHandler(),
		},
		{
			name:     "secrets",
			resource: k8sclient.ResourceSecret,
			handler:  c.secretHandler(),
		},
	}
}

// Run starts concurrent k8sclient.Reflector loops for all watched Kubernetes
// resources, waits until every resource completes its initial list sync, and
// then runs the debounced reconciliation and status-patching loop until ctx is
// cancelled. All reflector goroutines are guaranteed to exit before Run returns.
func (c *LiveController) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()

	resources := c.watchedResources()
	totalResources := len(resources)

	var wg sync.WaitGroup
	reflectorErrCh := make(chan error, totalResources)

	for _, wr := range resources {
		wr := wr
		wg.Add(1)
		go func() {
			defer wg.Done()
			ref := &k8sclient.Reflector{
				Client:         c.client,
				Resource:       wr.resource,
				Namespace:      c.cfg.Namespace,
				Handler:        wr.handler,
				BackoffInitial: c.cfg.ReflectorBackoffInitial,
				BackoffMax:     c.cfg.ReflectorBackoffMax,
			}
			if err := ref.Run(watchCtx); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				select {
				case reflectorErrCh <- fmt.Errorf("reflector %s: %w", wr.name, err):
				default:
				}
			}
		}()
	}

	defer func() {
		cancelWatch()
		wg.Wait()
	}()

	// Wait for initial list sync across all watched resources before running
	// the first reconciliation (avoiding partial-snapshot reconciliation).
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-reflectorErrCh:
		return err
	case <-c.syncedCh:
	}

	c.statusMu.Lock()
	c.synced = true
	c.statusMu.Unlock()
	c.logf("initial list sync complete across %d Kubernetes resource types", totalResources)

	var (
		debounceT  *time.Timer
		debounceCh <-chan time.Time
		retryT     *time.Timer
		retryCh    <-chan time.Time
		retryDelay time.Duration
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
			retryDelay = c.cfg.RetryInitial
		} else {
			retryDelay *= 2
			if retryDelay > c.cfg.RetryMax {
				retryDelay = c.cfg.RetryMax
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

	runReconcile := func() {
		if err := c.reconcileNow(watchCtx); err != nil {
			if watchCtx.Err() != nil {
				return
			}
			c.logf("live reconcile failed: %v", err)
			scheduleRetry()
			return
		}
		retryDelay = 0
		stopTimer(&retryT, &retryCh)
	}

	// Perform immediate initial reconciliation right after full list sync.
	runReconcile()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-reflectorErrCh:
			return err
		case <-c.dirtyCh:
			if c.cfg.Debounce <= 0 {
				retryDelay = 0
				stopTimer(&retryT, &retryCh)
				runReconcile()
				continue
			}
			// Leading-edge / bounded batching window: if a debounce timer is
			// already armed, keep its existing deadline so continuous watch
			// traffic cannot starve reconciliation indefinitely.
			if debounceT == nil {
				debounceT = time.NewTimer(c.cfg.Debounce)
				debounceCh = debounceT.C
			}
		case <-debounceCh:
			debounceT = nil
			debounceCh = nil
			runReconcile()
		case <-retryCh:
			retryT = nil
			retryCh = nil
			if debounceT != nil {
				continue
			}
			runReconcile()
		}
	}
}

func (c *LiveController) markSyncedLocked(resourceName string) {
	c.syncedResources[resourceName] = true
	if len(c.syncedResources) >= 8 {
		c.syncedOnce.Do(func() {
			close(c.syncedCh)
		})
	}
}

func (c *LiveController) isSyncedLocked() bool {
	return len(c.syncedResources) >= 8
}

func (c *LiveController) signalDirty() {
	select {
	case c.dirtyCh <- struct{}{}:
	default:
	}
}

func (c *LiveController) clearStatusFingerprint(kind, ns, name string) {
	c.statusMu.Lock()
	delete(c.patchedStatusHashes, kind+"/"+defaultNS(ns)+"/"+name)
	c.statusMu.Unlock()
}

func (c *LiveController) clearStatusFingerprintsByPrefix(prefix string) {
	c.statusMu.Lock()
	for k := range c.patchedStatusHashes {
		if strings.HasPrefix(k, prefix) {
			delete(c.patchedStatusHashes, k)
		}
	}
	c.statusMu.Unlock()
}

func (c *LiveController) gatewayClassHandler() k8sclient.ReflectorHandler {
	return k8sclient.ReflectorHandler{
		OnList: func(_ context.Context, items []json.RawMessage, _ string) error {
			next := make(map[string]model.GatewayClass, len(items))
			for _, raw := range items {
				obj, err := k8sclient.DecodeGatewayClass(raw)
				if err != nil {
					c.logf("skip malformed GatewayClass in list: %v", err)
					continue
				}
				next[obj.Metadata.Name] = obj
			}
			c.storeMu.Lock()
			c.gatewayClasses = next
			c.markSyncedLocked("gatewayclasses")
			synced := c.isSyncedLocked()
			c.storeMu.Unlock()
			if synced {
				c.signalDirty()
			}
			return nil
		},
		OnEvent: func(_ context.Context, ev k8sclient.WatchEvent) error {
			if ev.Type == k8sclient.EventBookmark {
				return nil
			}
			c.storeMu.Lock()
			switch ev.Type {
			case k8sclient.EventDeleted:
				if hdr, err := k8sclient.ExtractObjectHeader(ev.Object); err == nil && hdr.Name != "" {
					delete(c.gatewayClasses, hdr.Name)
				}
			case k8sclient.EventAdded, k8sclient.EventModified:
				obj, err := k8sclient.DecodeGatewayClass(ev.Object)
				if err != nil {
					c.storeMu.Unlock()
					c.logf("skip malformed GatewayClass event: %v", err)
					return nil
				}
				c.gatewayClasses[obj.Metadata.Name] = obj
			}
			synced := c.isSyncedLocked()
			c.storeMu.Unlock()
			if synced {
				c.signalDirty()
			}
			return nil
		},
		OnError: func(err error) {
			c.logf("gatewayclasses watch error: %v", err)
		},
	}
}

func (c *LiveController) gatewayHandler() k8sclient.ReflectorHandler {
	return k8sclient.ReflectorHandler{
		OnList: func(_ context.Context, items []json.RawMessage, _ string) error {
			next := make(map[string]storedGateway, len(items))
			for _, raw := range items {
				obj, err := k8sclient.DecodeGateway(raw)
				if err != nil {
					c.logf("skip malformed Gateway in list: %v", err)
					continue
				}
				hdr, _ := k8sclient.ExtractObjectHeader(raw)
				gwConds, listenerConds := extractGatewayStatusConditions(raw)
				next[namespacedKey(obj.Metadata.Namespace, obj.Metadata.Name)] = storedGateway{
					obj:                        obj,
					generation:                 hdr.Generation,
					disallowedHTTPRouteListens: extractDisallowedHTTPRouteListeners(raw),
					existingConditions:         gwConds,
					existingListenerConditions: listenerConds,
				}
			}
			c.storeMu.Lock()
			c.gateways = next
			c.markSyncedLocked("gateways")
			synced := c.isSyncedLocked()
			c.storeMu.Unlock()
			c.clearStatusFingerprintsByPrefix("Gateway/")
			if synced {
				c.signalDirty()
			}
			return nil
		},
		OnEvent: func(_ context.Context, ev k8sclient.WatchEvent) error {
			if ev.Type == k8sclient.EventBookmark {
				return nil
			}
			switch ev.Type {
			case k8sclient.EventDeleted:
				if hdr, err := k8sclient.ExtractObjectHeader(ev.Object); err == nil && hdr.Name != "" {
					c.storeMu.Lock()
					delete(c.gateways, namespacedKey(hdr.Namespace, hdr.Name))
					synced := c.isSyncedLocked()
					c.storeMu.Unlock()
					c.clearStatusFingerprint("Gateway", hdr.Namespace, hdr.Name)
					if synced {
						c.signalDirty()
					}
				}
			case k8sclient.EventAdded, k8sclient.EventModified:
				obj, err := k8sclient.DecodeGateway(ev.Object)
				if err != nil {
					c.logf("skip malformed Gateway event: %v", err)
					return nil
				}
				hdr, _ := k8sclient.ExtractObjectHeader(ev.Object)
				gwConds, listenerConds := extractGatewayStatusConditions(ev.Object)
				c.storeMu.Lock()
				c.gateways[namespacedKey(obj.Metadata.Namespace, obj.Metadata.Name)] = storedGateway{
					obj:                        obj,
					generation:                 hdr.Generation,
					disallowedHTTPRouteListens: extractDisallowedHTTPRouteListeners(ev.Object),
					existingConditions:         gwConds,
					existingListenerConditions: listenerConds,
				}
				synced := c.isSyncedLocked()
				c.storeMu.Unlock()
				if synced {
					c.signalDirty()
				}
			}
			return nil
		},
		OnError: func(err error) {
			c.logf("gateways watch error: %v", err)
		},
	}
}

func (c *LiveController) httpRouteHandler() k8sclient.ReflectorHandler {
	return k8sclient.ReflectorHandler{
		OnList: func(_ context.Context, items []json.RawMessage, _ string) error {
			next := make(map[string]storedHTTPRoute, len(items))
			for _, raw := range items {
				obj, err := k8sclient.DecodeHTTPRoute(raw)
				if err != nil {
					c.logf("skip malformed HTTPRoute in list: %v", err)
					continue
				}
				hdr, _ := k8sclient.ExtractObjectHeader(raw)
				specErr := ""
				if vErr := validateRawHTTPRouteSpec(raw); vErr != nil {
					specErr = vErr.Error()
					c.logf("rejecting HTTPRoute %s/%s with unsupported spec fields: %v", defaultNS(obj.Metadata.Namespace), obj.Metadata.Name, vErr)
				}
				next[namespacedKey(obj.Metadata.Namespace, obj.Metadata.Name)] = storedHTTPRoute{
					obj:             obj,
					generation:      hdr.Generation,
					resourceVersion: hdr.ResourceVersion,
					existingParents: extractHTTPRouteStatusParents(raw),
					specErr:         specErr,
				}
			}
			c.storeMu.Lock()
			c.httpRoutes = next
			c.markSyncedLocked("httproutes")
			synced := c.isSyncedLocked()
			c.storeMu.Unlock()
			c.clearStatusFingerprintsByPrefix("HTTPRoute/")
			if synced {
				c.signalDirty()
			}
			return nil
		},
		OnEvent: func(_ context.Context, ev k8sclient.WatchEvent) error {
			if ev.Type == k8sclient.EventBookmark {
				return nil
			}
			switch ev.Type {
			case k8sclient.EventDeleted:
				if hdr, err := k8sclient.ExtractObjectHeader(ev.Object); err == nil && hdr.Name != "" {
					c.storeMu.Lock()
					delete(c.httpRoutes, namespacedKey(hdr.Namespace, hdr.Name))
					synced := c.isSyncedLocked()
					c.storeMu.Unlock()
					c.clearStatusFingerprint("HTTPRoute", hdr.Namespace, hdr.Name)
					if synced {
						c.signalDirty()
					}
				}
			case k8sclient.EventAdded, k8sclient.EventModified:
				obj, err := k8sclient.DecodeHTTPRoute(ev.Object)
				if err != nil {
					c.logf("skip malformed HTTPRoute event: %v", err)
					return nil
				}
				hdr, _ := k8sclient.ExtractObjectHeader(ev.Object)
				specErr := ""
				if vErr := validateRawHTTPRouteSpec(ev.Object); vErr != nil {
					specErr = vErr.Error()
					c.logf("rejecting HTTPRoute %s/%s with unsupported spec fields: %v", defaultNS(obj.Metadata.Namespace), obj.Metadata.Name, vErr)
				}
				c.storeMu.Lock()
				c.httpRoutes[namespacedKey(obj.Metadata.Namespace, obj.Metadata.Name)] = storedHTTPRoute{
					obj:             obj,
					generation:      hdr.Generation,
					resourceVersion: hdr.ResourceVersion,
					existingParents: extractHTTPRouteStatusParents(ev.Object),
					specErr:         specErr,
				}
				synced := c.isSyncedLocked()
				c.storeMu.Unlock()
				if synced {
					c.signalDirty()
				}
			}
			return nil
		},
		OnError: func(err error) {
			c.logf("httproutes watch error: %v", err)
		},
	}
}

func (c *LiveController) referenceGrantHandler() k8sclient.ReflectorHandler {
	return k8sclient.ReflectorHandler{
		OnList: func(_ context.Context, items []json.RawMessage, _ string) error {
			next := make(map[string]model.ReferenceGrant, len(items))
			for _, raw := range items {
				obj, err := k8sclient.DecodeReferenceGrant(raw)
				if err != nil {
					c.logf("skip malformed ReferenceGrant in list: %v", err)
					continue
				}
				next[namespacedKey(obj.Metadata.Namespace, obj.Metadata.Name)] = obj
			}
			c.storeMu.Lock()
			c.referenceGrants = next
			c.markSyncedLocked("referencegrants")
			synced := c.isSyncedLocked()
			c.storeMu.Unlock()
			if synced {
				c.signalDirty()
			}
			return nil
		},
		OnEvent: func(_ context.Context, ev k8sclient.WatchEvent) error {
			if ev.Type == k8sclient.EventBookmark {
				return nil
			}
			c.storeMu.Lock()
			switch ev.Type {
			case k8sclient.EventDeleted:
				if hdr, err := k8sclient.ExtractObjectHeader(ev.Object); err == nil && hdr.Name != "" {
					delete(c.referenceGrants, namespacedKey(hdr.Namespace, hdr.Name))
				}
			case k8sclient.EventAdded, k8sclient.EventModified:
				obj, err := k8sclient.DecodeReferenceGrant(ev.Object)
				if err != nil {
					c.storeMu.Unlock()
					c.logf("skip malformed ReferenceGrant event: %v", err)
					return nil
				}
				c.referenceGrants[namespacedKey(obj.Metadata.Namespace, obj.Metadata.Name)] = obj
			}
			synced := c.isSyncedLocked()
			c.storeMu.Unlock()
			if synced {
				c.signalDirty()
			}
			return nil
		},
		OnError: func(err error) {
			c.logf("referencegrants watch error: %v", err)
		},
	}
}

func (c *LiveController) ingressHandler() k8sclient.ReflectorHandler {
	return k8sclient.ReflectorHandler{
		OnList: func(_ context.Context, items []json.RawMessage, _ string) error {
			next := make(map[string]model.Ingress, len(items))
			for _, raw := range items {
				obj, err := k8sclient.DecodeIngress(raw)
				if err != nil {
					c.logf("skip malformed Ingress in list: %v", err)
					continue
				}
				next[namespacedKey(obj.Metadata.Namespace, obj.Metadata.Name)] = obj
			}
			c.storeMu.Lock()
			c.ingresses = next
			c.markSyncedLocked("ingresses")
			synced := c.isSyncedLocked()
			c.storeMu.Unlock()
			if synced {
				c.signalDirty()
			}
			return nil
		},
		OnEvent: func(_ context.Context, ev k8sclient.WatchEvent) error {
			if ev.Type == k8sclient.EventBookmark {
				return nil
			}
			c.storeMu.Lock()
			switch ev.Type {
			case k8sclient.EventDeleted:
				if hdr, err := k8sclient.ExtractObjectHeader(ev.Object); err == nil && hdr.Name != "" {
					delete(c.ingresses, namespacedKey(hdr.Namespace, hdr.Name))
				}
			case k8sclient.EventAdded, k8sclient.EventModified:
				obj, err := k8sclient.DecodeIngress(ev.Object)
				if err != nil {
					c.storeMu.Unlock()
					c.logf("skip malformed Ingress event: %v", err)
					return nil
				}
				c.ingresses[namespacedKey(obj.Metadata.Namespace, obj.Metadata.Name)] = obj
			}
			synced := c.isSyncedLocked()
			c.storeMu.Unlock()
			if synced {
				c.signalDirty()
			}
			return nil
		},
		OnError: func(err error) {
			c.logf("ingresses watch error: %v", err)
		},
	}
}

func (c *LiveController) serviceHandler() k8sclient.ReflectorHandler {
	return k8sclient.ReflectorHandler{
		OnList: func(_ context.Context, items []json.RawMessage, _ string) error {
			next := make(map[string]model.Service, len(items))
			for _, raw := range items {
				obj, err := k8sclient.DecodeService(raw)
				if err != nil {
					c.logf("skip malformed Service in list: %v", err)
					continue
				}
				next[namespacedKey(obj.Metadata.Namespace, obj.Metadata.Name)] = obj
			}
			c.storeMu.Lock()
			c.services = next
			c.markSyncedLocked("services")
			synced := c.isSyncedLocked()
			c.storeMu.Unlock()
			if synced {
				c.signalDirty()
			}
			return nil
		},
		OnEvent: func(_ context.Context, ev k8sclient.WatchEvent) error {
			if ev.Type == k8sclient.EventBookmark {
				return nil
			}
			c.storeMu.Lock()
			switch ev.Type {
			case k8sclient.EventDeleted:
				if hdr, err := k8sclient.ExtractObjectHeader(ev.Object); err == nil && hdr.Name != "" {
					delete(c.services, namespacedKey(hdr.Namespace, hdr.Name))
				}
			case k8sclient.EventAdded, k8sclient.EventModified:
				obj, err := k8sclient.DecodeService(ev.Object)
				if err != nil {
					c.storeMu.Unlock()
					c.logf("skip malformed Service event: %v", err)
					return nil
				}
				c.services[namespacedKey(obj.Metadata.Namespace, obj.Metadata.Name)] = obj
			}
			synced := c.isSyncedLocked()
			c.storeMu.Unlock()
			if synced {
				c.signalDirty()
			}
			return nil
		},
		OnError: func(err error) {
			c.logf("services watch error: %v", err)
		},
	}
}

func (c *LiveController) endpointSliceHandler() k8sclient.ReflectorHandler {
	return k8sclient.ReflectorHandler{
		OnList: func(_ context.Context, items []json.RawMessage, _ string) error {
			next := make(map[string]model.EndpointSlice, len(items))
			for _, raw := range items {
				obj, err := k8sclient.DecodeEndpointSlice(raw)
				if err != nil {
					c.logf("skip malformed EndpointSlice in list: %v", err)
					continue
				}
				next[namespacedKey(obj.Metadata.Namespace, obj.Metadata.Name)] = obj
			}
			c.storeMu.Lock()
			c.endpointSlices = next
			c.markSyncedLocked("endpointslices")
			synced := c.isSyncedLocked()
			c.storeMu.Unlock()
			if synced {
				c.signalDirty()
			}
			return nil
		},
		OnEvent: func(_ context.Context, ev k8sclient.WatchEvent) error {
			if ev.Type == k8sclient.EventBookmark {
				return nil
			}
			c.storeMu.Lock()
			switch ev.Type {
			case k8sclient.EventDeleted:
				if hdr, err := k8sclient.ExtractObjectHeader(ev.Object); err == nil && hdr.Name != "" {
					delete(c.endpointSlices, namespacedKey(hdr.Namespace, hdr.Name))
				}
			case k8sclient.EventAdded, k8sclient.EventModified:
				obj, err := k8sclient.DecodeEndpointSlice(ev.Object)
				if err != nil {
					c.storeMu.Unlock()
					c.logf("skip malformed EndpointSlice event: %v", err)
					return nil
				}
				c.endpointSlices[namespacedKey(obj.Metadata.Namespace, obj.Metadata.Name)] = obj
			}
			synced := c.isSyncedLocked()
			c.storeMu.Unlock()
			if synced {
				c.signalDirty()
			}
			return nil
		},
		OnError: func(err error) {
			c.logf("endpointslices watch error: %v", err)
		},
	}
}

func (c *LiveController) secretHandler() k8sclient.ReflectorHandler {
	return k8sclient.ReflectorHandler{
		OnList: func(_ context.Context, items []json.RawMessage, _ string) error {
			next := make(map[string]k8sclient.TLSSecret)
			for _, raw := range items {
				sec, err := k8sclient.DecodeTLSSecret(raw)
				if err != nil {
					// Non-TLS secrets (e.g. ServiceAccount tokens, Opaque) are ignored.
					continue
				}
				next[namespacedKey(sec.Metadata.Namespace, sec.Metadata.Name)] = sec
			}
			c.storeMu.Lock()
			c.secrets = next
			c.markSyncedLocked("secrets")
			synced := c.isSyncedLocked()
			c.storeMu.Unlock()
			if synced {
				c.signalDirty()
			}
			return nil
		},
		OnEvent: func(_ context.Context, ev k8sclient.WatchEvent) error {
			if ev.Type == k8sclient.EventBookmark {
				return nil
			}
			changed := false
			c.storeMu.Lock()
			switch ev.Type {
			case k8sclient.EventDeleted:
				if hdr, err := k8sclient.ExtractObjectHeader(ev.Object); err == nil && hdr.Name != "" {
					key := namespacedKey(hdr.Namespace, hdr.Name)
					if _, existed := c.secrets[key]; existed {
						delete(c.secrets, key)
						changed = true
					}
				}
			case k8sclient.EventAdded, k8sclient.EventModified:
				sec, err := k8sclient.DecodeTLSSecret(ev.Object)
				if err != nil {
					// Non-TLS Secret: only mark dirty if it previously held TLS keys.
					if hdr, hErr := k8sclient.ExtractObjectHeader(ev.Object); hErr == nil && hdr.Name != "" {
						key := namespacedKey(hdr.Namespace, hdr.Name)
						if _, existed := c.secrets[key]; existed {
							delete(c.secrets, key)
							changed = true
						}
					}
				} else {
					c.secrets[namespacedKey(sec.Metadata.Namespace, sec.Metadata.Name)] = sec
					changed = true
				}
			}
			synced := c.isSyncedLocked()
			c.storeMu.Unlock()
			if synced && changed {
				c.signalDirty()
			}
			return nil
		},
		OnError: func(err error) {
			c.logf("secrets watch error: %v", err)
		},
	}
}

type staleHTTPRoute struct {
	namespace       string
	name            string
	resourceVersion string
	existingParents []json.RawMessage
}

type rejectedHTTPRoute struct {
	route  model.HTTPRoute
	errMsg string
}

type snapshotView struct {
	snapshot                model.ClusterSnapshot
	controllerName          string
	gatewayGenerations      map[string]int64
	gatewayTLSResolved      map[string]bool
	listenerTLSResolved     map[string]map[string]bool
	gatewayDisallowedListen map[string]map[string]bool
	gatewayExistingConds    map[string][]k8sclient.StatusCondition
	listenerExistingConds   map[string]map[string][]k8sclient.StatusCondition
	routeGenerations        map[string]int64
	routeResourceVers       map[string]string
	routeExistingParent     map[string][]json.RawMessage
	routeParentRefs         map[string][]model.ParentReference
	rejectedRoutes          []rejectedHTTPRoute
	staleRoutes             []staleHTTPRoute
	resolvedTLS             map[string]k8sclient.TLSSecret
	tlsHash                 [sha256.Size]byte
}

func (c *LiveController) buildSnapshotView() snapshotView {
	c.storeMu.RLock()
	defer c.storeMu.RUnlock()

	view := snapshotView{
		controllerName:          c.cfg.ControllerName,
		gatewayGenerations:      make(map[string]int64),
		gatewayTLSResolved:      make(map[string]bool),
		listenerTLSResolved:     make(map[string]map[string]bool),
		gatewayDisallowedListen: make(map[string]map[string]bool),
		gatewayExistingConds:    make(map[string][]k8sclient.StatusCondition),
		listenerExistingConds:   make(map[string]map[string][]k8sclient.StatusCondition),
		routeGenerations:        make(map[string]int64),
		routeResourceVers:       make(map[string]string),
		routeExistingParent:     make(map[string][]json.RawMessage),
		routeParentRefs:         make(map[string][]model.ParentReference),
		resolvedTLS:             make(map[string]k8sclient.TLSSecret),
	}

	// 1. GatewayClasses (filtered by GatewayClassName if configured).
	gcNames := make([]string, 0, len(c.gatewayClasses))
	for name := range c.gatewayClasses {
		if c.cfg.GatewayClassName == "" || name == c.cfg.GatewayClassName {
			gcNames = append(gcNames, name)
		}
	}
	sort.Strings(gcNames)
	for _, name := range gcNames {
		gc := c.gatewayClasses[name]
		view.snapshot.GatewayClasses = append(view.snapshot.GatewayClasses, gc)
		if view.controllerName == "" && gc.Spec.ControllerName != "" {
			view.controllerName = gc.Spec.ControllerName
		}
	}
	if view.controllerName == "" {
		view.controllerName = DefaultControllerName
	}

	// 2. ReferenceGrants (sorted deterministically).
	rgKeys := sortedKeys(c.referenceGrants)
	for _, k := range rgKeys {
		view.snapshot.ReferenceGrants = append(view.snapshot.ReferenceGrants, c.referenceGrants[k])
	}

	// 3. Gateways (filtered by GatewayClassName).
	managedGateways := make(map[string]struct{})
	gwKeys := sortedKeys(c.gateways)
	for _, k := range gwKeys {
		sgw := c.gateways[k]
		if c.cfg.GatewayClassName != "" && sgw.obj.Spec.GatewayClassName != c.cfg.GatewayClassName {
			continue
		}
		gwCopy := sgw.obj
		if len(sgw.disallowedHTTPRouteListens) > 0 {
			disallowedCopy := make(map[string]bool, len(sgw.disallowedHTTPRouteListens))
			for ln, v := range sgw.disallowedHTTPRouteListens {
				disallowedCopy[ln] = v
			}
			view.gatewayDisallowedListen[k] = disallowedCopy

			// Fail-closed: prevent translator from attaching HTTPRoutes to
			// listeners whose allowedRoutes.kinds excludes HTTPRoute.
			listenersCopy := make([]model.Listener, len(sgw.obj.Spec.Listeners))
			copy(listenersCopy, sgw.obj.Spec.Listeners)
			for li := range listenersCopy {
				if disallowedCopy[listenersCopy[li].Name] {
					listenersCopy[li].AllowedRoutes = &model.AllowedRoutes{
						Namespaces: &model.RouteNamespaces{From: "Selector"},
					}
				}
			}
			gwCopy.Spec.Listeners = listenersCopy
		}
		if len(sgw.existingConditions) > 0 {
			view.gatewayExistingConds[k] = append([]k8sclient.StatusCondition(nil), sgw.existingConditions...)
		}
		if len(sgw.existingListenerConditions) > 0 {
			lcCopy := make(map[string][]k8sclient.StatusCondition, len(sgw.existingListenerConditions))
			for ln, conds := range sgw.existingListenerConditions {
				lcCopy[ln] = append([]k8sclient.StatusCondition(nil), conds...)
			}
			view.listenerExistingConds[k] = lcCopy
		}
		view.snapshot.Gateways = append(view.snapshot.Gateways, gwCopy)
		view.gatewayGenerations[k] = sgw.generation
		managedGateways[k] = struct{}{}

		// Resolve referenced TLS Secrets for this Gateway's listeners.
		gwNS := defaultNS(sgw.obj.Metadata.Namespace)
		gwAllResolved := true
		listenerResolved := make(map[string]bool, len(sgw.obj.Spec.Listeners))
		for _, l := range sgw.obj.Spec.Listeners {
			lOK := true
			if l.TLS != nil {
				for _, ref := range l.TLS.CertificateRefs {
					if (ref.Group != "" && ref.Group != "core") || (ref.Kind != "" && ref.Kind != "Secret") {
						lOK = false
						continue
					}
					secNS := gwNS
					if ref.Namespace != "" {
						secNS = ref.Namespace
					}
					if secNS != gwNS && !secretRefPermitted(view.snapshot.ReferenceGrants, gwNS, secNS, ref.Name) {
						lOK = false
						continue
					}
					secKey := namespacedKey(secNS, ref.Name)
					sec, ok := c.secrets[secKey]
					if !ok {
						lOK = false
						continue
					}
					view.resolvedTLS[secKey] = cloneTLSSecret(sec)
				}
			}
			listenerResolved[l.Name] = lOK
			if !lOK {
				gwAllResolved = false
			}
		}
		view.gatewayTLSResolved[k] = gwAllResolved
		view.listenerTLSResolved[k] = listenerResolved
	}

	// 4. HTTPRoutes (filtered to routes targeting managed Gateways when GatewayClassName is set).
	hrKeys := sortedKeys(c.httpRoutes)
	for _, k := range hrKeys {
		shr := c.httpRoutes[k]
		routeNS := defaultNS(shr.obj.Metadata.Namespace)
		var matchedRefs []model.ParentReference
		for _, pref := range shr.obj.Spec.ParentRefs {
			if pref.Group != "" && pref.Group != translator.GatewayAPIGroup {
				continue
			}
			if pref.Kind != "" && pref.Kind != "Gateway" {
				continue
			}
			parentNS := routeNS
			if pref.Namespace != "" {
				parentNS = pref.Namespace
			}
			if _, ok := managedGateways[namespacedKey(parentNS, pref.Name)]; ok {
				matchedRefs = append(matchedRefs, pref)
			}
		}
		if c.cfg.GatewayClassName != "" && len(matchedRefs) == 0 {
			if hasControllerParentStatus(shr.existingParents, view.controllerName) {
				parentsCopy := make([]json.RawMessage, len(shr.existingParents))
				for i, p := range shr.existingParents {
					parentsCopy[i] = append(json.RawMessage(nil), p...)
				}
				view.staleRoutes = append(view.staleRoutes, staleHTTPRoute{
					namespace:       routeNS,
					name:            shr.obj.Metadata.Name,
					resourceVersion: shr.resourceVersion,
					existingParents: parentsCopy,
				})
			}
			continue
		}
		view.routeGenerations[k] = shr.generation
		view.routeResourceVers[k] = shr.resourceVersion
		if len(shr.existingParents) > 0 {
			parentsCopy := make([]json.RawMessage, len(shr.existingParents))
			for i, p := range shr.existingParents {
				parentsCopy[i] = append(json.RawMessage(nil), p...)
			}
			view.routeExistingParent[k] = parentsCopy
		}
		view.routeParentRefs[k] = matchedRefs
		if shr.specErr != "" {
			view.rejectedRoutes = append(view.rejectedRoutes, rejectedHTTPRoute{
				route:  shr.obj,
				errMsg: shr.specErr,
			})
			continue
		}
		view.snapshot.HTTPRoutes = append(view.snapshot.HTTPRoutes, shr.obj)
	}

	// 5. Ingresses (filtered by IngressClassName, resolving only owned TLS Secret references).
	ingKeys := sortedKeys(c.ingresses)
	for _, k := range ingKeys {
		ing := c.ingresses[k]
		if c.cfg.IngressClassName != "" && ing.Spec.IngressClassName != c.cfg.IngressClassName {
			continue
		}
		view.snapshot.Ingresses = append(view.snapshot.Ingresses, ing)
		ingNS := defaultNS(ing.Metadata.Namespace)
		for _, tlsCfg := range ing.Spec.TLS {
			if tlsCfg.SecretName == "" {
				continue
			}
			secKey := namespacedKey(ingNS, tlsCfg.SecretName)
			if sec, ok := c.secrets[secKey]; ok {
				view.resolvedTLS[secKey] = cloneTLSSecret(sec)
			}
		}
	}

	// 6. Services.
	svcKeys := sortedKeys(c.services)
	for _, k := range svcKeys {
		view.snapshot.Services = append(view.snapshot.Services, c.services[k])
	}

	// 7. EndpointSlices normalized into dual-stack ready/serving IPv4/IPv6 endpoints.
	esKeys := sortedKeys(c.endpointSlices)
	for _, k := range esKeys {
		es := c.endpointSlices[k]
		if es.AddressType != "" && es.AddressType != "IPv4" && es.AddressType != "IPv6" {
			continue
		}
		targets := k8sclient.ExtractReadyServingEndpoints(es)
		normalized := es
		normalized.Endpoints = make([]model.Endpoint, 0, len(targets))
		for _, tgt := range targets {
			ready := tgt.Ready
			serving := tgt.Serving
			terminating := tgt.Terminating
			normalized.Endpoints = append(normalized.Endpoints, model.Endpoint{
				Addresses: []string{tgt.Addr.String()},
				Conditions: model.EndpointConditions{
					Ready:       &ready,
					Serving:     &serving,
					Terminating: &terminating,
				},
				Zone:     tgt.Zone,
				NodeName: tgt.NodeName,
			})
		}
		view.snapshot.EndpointSlices = append(view.snapshot.EndpointSlices, normalized)
	}

	view.tlsHash = hashTLSSecrets(view.resolvedTLS)
	return view
}

func (c *LiveController) reconcileNow(ctx context.Context) error {
	view := c.buildSnapshotView()

	// Process TLS Secret material changes first so rotated certs are always
	// observed even when the .rut/RUTE ClusterSnapshot itself is unchanged.
	var tlsErr error
	c.statusMu.RLock()
	tlsChanged := !c.hasLastTLSHash || c.lastTLSHash != view.tlsHash
	c.statusMu.RUnlock()
	if tlsChanged {
		if c.cfg.OnTLSUpdate != nil {
			tlsErr = c.cfg.OnTLSUpdate(ctx, cloneTLSSecretMap(view.resolvedTLS))
		}
		if tlsErr == nil {
			c.statusMu.Lock()
			c.resolvedTLS = cloneTLSSecretMap(view.resolvedTLS)
			c.lastTLSHash = view.tlsHash
			c.hasLastTLSHash = true
			c.tlsUpdatesTotal++
			c.statusMu.Unlock()
		} else {
			c.logf("TLS material update failed: %v", tlsErr)
		}
	}

	// Isolate unsupported/invalid HTTPRoutes and Ingresses independently so a
	// single offending route or Ingress cannot poison valid routes or block
	// EndpointSlice UDS pushes.
	if len(view.snapshot.HTTPRoutes) > 0 || len(view.snapshot.Ingresses) > 0 {
		preflightOpts := c.reconciler.preflightTranslateOptions()
		if _, trErr := translator.TranslateWithOptions(&view.snapshot, preflightOpts); trErr != nil {
			if len(view.snapshot.HTTPRoutes) > 0 {
				validRoutes := make([]model.HTTPRoute, 0, len(view.snapshot.HTTPRoutes))
				for _, hr := range view.snapshot.HTTPRoutes {
					probe := view.snapshot
					probe.HTTPRoutes = []model.HTTPRoute{hr}
					probe.Ingresses = nil
					if _, hrErr := translator.TranslateWithOptions(&probe, preflightOpts); hrErr != nil {
						c.logf("isolating unsupported HTTPRoute %s/%s: %v", defaultNS(hr.Metadata.Namespace), hr.Metadata.Name, hrErr)
						view.rejectedRoutes = append(view.rejectedRoutes, rejectedHTTPRoute{
							route:  hr,
							errMsg: hrErr.Error(),
						})
						continue
					}
					validRoutes = append(validRoutes, hr)
				}
				view.snapshot.HTTPRoutes = validRoutes
			}
			if len(view.snapshot.Ingresses) > 0 {
				validIngresses := make([]model.Ingress, 0, len(view.snapshot.Ingresses))
				for _, ing := range view.snapshot.Ingresses {
					probe := view.snapshot
					probe.HTTPRoutes = nil
					probe.Ingresses = []model.Ingress{ing}
					if _, ingErr := translator.TranslateWithOptions(&probe, preflightOpts); ingErr != nil {
						c.logf("isolating unsupported Ingress %s/%s: %v", defaultNS(ing.Metadata.Namespace), ing.Metadata.Name, ingErr)
						continue
					}
					validIngresses = append(validIngresses, ing)
				}
				view.snapshot.Ingresses = validIngresses
			}
		}
	}

	snapBytes, err := json.Marshal(view.snapshot)
	if err != nil {
		return fmt.Errorf("marshal cluster snapshot: %w", err)
	}

	res, recErr := c.reconciler.ReconcileOnce(ctx, snapBytes)
	if recErr == nil && res.Changed {
		c.logf("live reconciled generation=%d routes=%d backends=%d endpoints=%d uds_pushed=%v",
			res.Generation, res.RouteCount, res.BackendCount, res.EndpointCount, res.UdsPushed)
	}

	var patchErr error
	if c.cfg.PatchStatus && ctx.Err() == nil {
		patchErr = c.patchStatuses(ctx, view, res, recErr)
	}

	return errors.Join(recErr, tlsErr, patchErr)
}

func (c *LiveController) patchStatuses(ctx context.Context, view snapshotView, res Result, recErr error) error {
	now := c.cfg.Now().UTC()
	hasDataPlane := c.reconciler.HasDataPlaneTarget()
	var patchErrs []error

	// Index managed Gateways and their translated statuses for per-parentRef evaluation.
	gwByKey := make(map[string]model.Gateway, len(view.snapshot.Gateways))
	for _, gw := range view.snapshot.Gateways {
		gwByKey[namespacedKey(gw.Metadata.Namespace, gw.Metadata.Name)] = gw
	}
	gwStatusByKey := make(map[string]translator.GatewayStatus, len(res.GatewayStatuses))
	for _, st := range res.GatewayStatuses {
		gwStatusByKey[namespacedKey(st.Namespace, st.Name)] = st
	}
	for _, gw := range view.snapshot.Gateways {
		gwNS := defaultNS(gw.Metadata.Namespace)
		gwKey := namespacedKey(gwNS, gw.Metadata.Name)
		obsGen := view.gatewayGenerations[gwKey]

		st, hasTranslated := gwStatusByKey[gwKey]
		accepted := hasTranslated && st.Accepted
		acceptedReason := st.Reason
		if !hasTranslated {
			acceptedReason = "Invalid"
		}
		if acceptedReason == "" {
			if accepted {
				acceptedReason = translator.ReasonAccepted
			} else {
				acceptedReason = "Invalid"
			}
		}

		programmed := accepted && recErr == nil && hasDataPlane
		programmedReason := "Programmed"
		programmedMsg := "Gateway programmed on Rut data plane"
		if !accepted {
			programmedReason = acceptedReason
			programmedMsg = "Gateway not accepted"
		} else if recErr != nil {
			programmedReason = "ProgrammedFailed"
			programmedMsg = recErr.Error()
		} else if !hasDataPlane {
			programmedReason = "Pending"
			programmedMsg = "No data-plane target (UDS socket or output path) configured"
		}

		refsResolved := view.gatewayTLSResolved[gwKey]
		refsReason := translator.ReasonResolvedRefs
		refsMsg := "All Gateway references resolved"
		if !refsResolved {
			refsReason = "InvalidCertificateRef"
			refsMsg = "One or more TLS certificateRefs could not be resolved"
		}

		conds := preserveLastTransitionTimes([]k8sclient.StatusCondition{
			{
				Type:    k8sclient.ConditionTypeAccepted,
				Status:  boolCondStatus(accepted),
				Reason:  acceptedReason,
				Message: gatewayAcceptedMessage(st, accepted),
			},
			{
				Type:    k8sclient.ConditionTypeProgrammed,
				Status:  boolCondStatus(programmed),
				Reason:  programmedReason,
				Message: programmedMsg,
			},
			{
				Type:    k8sclient.ConditionTypeResolvedRefs,
				Status:  boolCondStatus(refsResolved),
				Reason:  refsReason,
				Message: refsMsg,
			},
		}, view.gatewayExistingConds[gwKey])

		var listenerPatches []k8sclient.GatewayListenerStatusPatch
		if hasTranslated {
			listenerPatches = make([]k8sclient.GatewayListenerStatusPatch, 0, len(st.Listeners))
			for _, ls := range st.Listeners {
				lRefsOK := true
				if m, ok := view.listenerTLSResolved[gwKey]; ok {
					if v, ok2 := m[ls.Name]; ok2 {
						lRefsOK = v
					}
				}
				lProg := ls.Accepted && recErr == nil && hasDataPlane
				lProgReason := "Programmed"
				if !lProg {
					if !ls.Accepted {
						lProgReason = ls.Reason
					} else if recErr != nil {
						lProgReason = "ProgrammedFailed"
					} else {
						lProgReason = "Pending"
					}
				}
				lRefsReason := translator.ReasonResolvedRefs
				if !lRefsOK {
					lRefsReason = "InvalidCertificateRef"
				}
				var supportedKinds []k8sclient.RouteGroupKind
				if !view.gatewayDisallowedListen[gwKey][ls.Name] {
					supportedKinds = []k8sclient.RouteGroupKind{
						{Group: translator.GatewayAPIGroup, Kind: "HTTPRoute"},
					}
				}
				var existingLConds []k8sclient.StatusCondition
				if m, ok := view.listenerExistingConds[gwKey]; ok {
					existingLConds = m[ls.Name]
				}
				listenerPatches = append(listenerPatches, k8sclient.GatewayListenerStatusPatch{
					Name:           ls.Name,
					SupportedKinds: supportedKinds,
					AttachedRoutes: int32(ls.AttachedRoutes),
					Conditions: preserveLastTransitionTimes([]k8sclient.StatusCondition{
						{
							Type:   k8sclient.ConditionTypeAccepted,
							Status: boolCondStatus(ls.Accepted),
							Reason: ls.Reason,
						},
						{
							Type:   k8sclient.ConditionTypeProgrammed,
							Status: boolCondStatus(lProg),
							Reason: lProgReason,
						},
						{
							Type:   k8sclient.ConditionTypeResolvedRefs,
							Status: boolCondStatus(lRefsOK),
							Reason: lRefsReason,
						},
					}, existingLConds),
				})
			}
		}

		patch := k8sclient.BuildGatewayStatusPatch(obsGen, now, conds, listenerPatches)
		fingerprint := gatewayStatusFingerprint(patch)
		cacheKey := "Gateway/" + gwKey
		if c.isStatusAlreadyPatched(cacheKey, fingerprint) {
			continue
		}

		c.statusMu.Lock()
		c.statusPatchesTotal++
		c.statusMu.Unlock()

		if _, err := c.client.PatchStatus(ctx, k8sclient.ResourceGateway, gwNS, gw.Metadata.Name, patch); err != nil {
			c.statusMu.Lock()
			c.statusPatchErrorsTotal++
			c.statusMu.Unlock()
			c.logf("patch Gateway %s status failed: %v", gwKey, err)
			patchErrs = append(patchErrs, fmt.Errorf("patch Gateway %s status: %w", gwKey, err))
			continue
		}
		c.recordStatusPatched(cacheKey, fingerprint)
	}

	// Patch HTTPRoute statuses.
	hrStatusByKey := make(map[string]translator.HTTPRouteStatus, len(res.HTTPRouteStatuses))
	for _, st := range res.HTTPRouteStatuses {
		hrStatusByKey[namespacedKey(st.Namespace, st.Name)] = st
	}
	for _, hr := range view.snapshot.HTTPRoutes {
		hrNS := defaultNS(hr.Metadata.Namespace)
		hrKey := namespacedKey(hrNS, hr.Metadata.Name)
		obsGen := view.routeGenerations[hrKey]
		parentRefs := view.routeParentRefs[hrKey]
		if len(parentRefs) == 0 {
			continue
		}

		st, hasTranslated := hrStatusByKey[hrKey]
		resolvedRefs := hasTranslated && st.ResolvedRefs

		resolvedRefsReason := translator.ReasonResolvedRefs
		resolvedRefsMsg := "All backend references resolved"
		for _, cond := range st.Conditions {
			if cond.Type == k8sclient.ConditionTypeResolvedRefs {
				if cond.Reason != "" {
					resolvedRefsReason = cond.Reason
				}
				if cond.Message != "" {
					resolvedRefsMsg = cond.Message
				}
			}
		}
		if !hasTranslated && !resolvedRefs {
			resolvedRefsReason = "Invalid"
			resolvedRefsMsg = "HTTPRoute translation failed"
		}

		parentPatches := make([]k8sclient.HTTPRouteParentStatusPatch, 0, len(parentRefs))
		for _, pref := range parentRefs {
			parentAccepted, parentReason, parentMsg := evaluateParentRefAcceptance(
				hr,
				hrNS,
				pref,
				gwByKey,
				gwStatusByKey,
				view.gatewayDisallowedListen,
				hasTranslated,
			)

			programmed := parentAccepted && resolvedRefs && recErr == nil && hasDataPlane
			programmedReason := "Programmed"
			programmedMsg := "HTTPRoute programmed on Rut data plane"
			if !parentAccepted {
				programmedReason = parentReason
				programmedMsg = parentMsg
			} else if !resolvedRefs {
				programmedReason = resolvedRefsReason
				programmedMsg = resolvedRefsMsg
			} else if recErr != nil {
				programmedReason = "ProgrammedFailed"
				programmedMsg = recErr.Error()
			} else if !hasDataPlane {
				programmedReason = "Pending"
				programmedMsg = "No data-plane target (UDS socket or output path) configured"
			}

			existingPConds := findExistingParentConditions(view.routeExistingParent[hrKey], view.controllerName, pref)
			parentPatches = append(parentPatches, k8sclient.HTTPRouteParentStatusPatch{
				ParentRef:      pref,
				ControllerName: view.controllerName,
				Conditions: preserveLastTransitionTimes([]k8sclient.StatusCondition{
					{
						Type:    k8sclient.ConditionTypeAccepted,
						Status:  boolCondStatus(parentAccepted),
						Reason:  parentReason,
						Message: parentMsg,
					},
					{
						Type:    k8sclient.ConditionTypeProgrammed,
						Status:  boolCondStatus(programmed),
						Reason:  programmedReason,
						Message: programmedMsg,
					},
					{
						Type:    k8sclient.ConditionTypeResolvedRefs,
						Status:  boolCondStatus(resolvedRefs),
						Reason:  resolvedRefsReason,
						Message: resolvedRefsMsg,
					},
				}, existingPConds),
			})
		}

		ourPatch := k8sclient.BuildHTTPRouteStatusPatch(obsGen, now, parentPatches)
		fingerprint := httpRouteStatusFingerprint(ourPatch)
		cacheKey := "HTTPRoute/" + hrKey
		if c.isStatusAlreadyPatched(cacheKey, fingerprint) {
			continue
		}

		mergedPatch, err := buildMergedHTTPRouteStatusPatch(
			view.routeResourceVers[hrKey],
			view.controllerName,
			view.routeExistingParent[hrKey],
			ourPatch.Status.Parents,
		)
		if err != nil {
			c.logf("build HTTPRoute %s status patch failed: %v", hrKey, err)
			patchErrs = append(patchErrs, fmt.Errorf("build HTTPRoute %s status patch: %w", hrKey, err))
			continue
		}

		c.statusMu.Lock()
		c.statusPatchesTotal++
		c.statusMu.Unlock()

		if _, err := c.client.PatchStatus(ctx, k8sclient.ResourceHTTPRoute, hrNS, hr.Metadata.Name, mergedPatch); err != nil {
			c.statusMu.Lock()
			c.statusPatchErrorsTotal++
			c.statusMu.Unlock()
			c.logf("patch HTTPRoute %s status failed: %v", hrKey, err)
			patchErrs = append(patchErrs, fmt.Errorf("patch HTTPRoute %s status: %w", hrKey, err))
			continue
		}
		c.recordStatusPatched(cacheKey, fingerprint)
	}

	// Patch isolated/unsupported HTTPRoutes with Accepted=False, Programmed=False (UnsupportedValue).
	for _, rr := range view.rejectedRoutes {
		hr := rr.route
		hrNS := defaultNS(hr.Metadata.Namespace)
		hrKey := namespacedKey(hrNS, hr.Metadata.Name)
		obsGen := view.routeGenerations[hrKey]
		parentRefs := view.routeParentRefs[hrKey]
		if len(parentRefs) == 0 {
			continue
		}

		parentPatches := make([]k8sclient.HTTPRouteParentStatusPatch, 0, len(parentRefs))
		for _, pref := range parentRefs {
			existingPConds := findExistingParentConditions(view.routeExistingParent[hrKey], view.controllerName, pref)
			parentPatches = append(parentPatches, k8sclient.HTTPRouteParentStatusPatch{
				ParentRef:      pref,
				ControllerName: view.controllerName,
				Conditions: preserveLastTransitionTimes([]k8sclient.StatusCondition{
					{
						Type:    k8sclient.ConditionTypeAccepted,
						Status:  k8sclient.ConditionStatusFalse,
						Reason:  translator.ReasonUnsupportedValue,
						Message: rr.errMsg,
					},
					{
						Type:    k8sclient.ConditionTypeProgrammed,
						Status:  k8sclient.ConditionStatusFalse,
						Reason:  translator.ReasonUnsupportedValue,
						Message: rr.errMsg,
					},
					{
						Type:    k8sclient.ConditionTypeResolvedRefs,
						Status:  k8sclient.ConditionStatusFalse,
						Reason:  translator.ReasonUnsupportedValue,
						Message: rr.errMsg,
					},
				}, existingPConds),
			})
		}

		ourPatch := k8sclient.BuildHTTPRouteStatusPatch(obsGen, now, parentPatches)
		fingerprint := httpRouteStatusFingerprint(ourPatch)
		cacheKey := "HTTPRoute/" + hrKey
		if c.isStatusAlreadyPatched(cacheKey, fingerprint) {
			continue
		}

		mergedPatch, err := buildMergedHTTPRouteStatusPatch(
			view.routeResourceVers[hrKey],
			view.controllerName,
			view.routeExistingParent[hrKey],
			ourPatch.Status.Parents,
		)
		if err != nil {
			c.logf("build rejected HTTPRoute %s status patch failed: %v", hrKey, err)
			patchErrs = append(patchErrs, fmt.Errorf("build rejected HTTPRoute %s status patch: %w", hrKey, err))
			continue
		}

		c.statusMu.Lock()
		c.statusPatchesTotal++
		c.statusMu.Unlock()

		if _, err := c.client.PatchStatus(ctx, k8sclient.ResourceHTTPRoute, hrNS, hr.Metadata.Name, mergedPatch); err != nil {
			c.statusMu.Lock()
			c.statusPatchErrorsTotal++
			c.statusMu.Unlock()
			c.logf("patch rejected HTTPRoute %s status failed: %v", hrKey, err)
			patchErrs = append(patchErrs, fmt.Errorf("patch rejected HTTPRoute %s status: %w", hrKey, err))
			continue
		}
		c.recordStatusPatched(cacheKey, fingerprint)
	}

	// Clean up stale Rut-owned status.parents entries on HTTPRoutes that no
	// longer reference any managed Gateway (e.g. parentRef removed/switched
	// or Rut Gateway deleted), while preserving foreign controllers' entries.
	for _, sr := range view.staleRoutes {
		hrKey := namespacedKey(sr.namespace, sr.name)
		cacheKey := "HTTPRoute/" + hrKey
		fingerprint := sha256.Sum256([]byte("cleanup:" + view.controllerName))
		if c.isStatusAlreadyPatched(cacheKey, fingerprint) {
			continue
		}

		mergedPatch, err := buildMergedHTTPRouteStatusPatch(
			sr.resourceVersion,
			view.controllerName,
			sr.existingParents,
			nil,
		)
		if err != nil {
			c.logf("build HTTPRoute %s cleanup status patch failed: %v", hrKey, err)
			patchErrs = append(patchErrs, fmt.Errorf("build HTTPRoute %s cleanup status patch: %w", hrKey, err))
			continue
		}

		c.statusMu.Lock()
		c.statusPatchesTotal++
		c.statusMu.Unlock()

		if _, err := c.client.PatchStatus(ctx, k8sclient.ResourceHTTPRoute, sr.namespace, sr.name, mergedPatch); err != nil {
			c.statusMu.Lock()
			c.statusPatchErrorsTotal++
			c.statusMu.Unlock()
			c.logf("cleanup HTTPRoute %s status failed: %v", hrKey, err)
			patchErrs = append(patchErrs, fmt.Errorf("cleanup HTTPRoute %s status: %w", hrKey, err))
			continue
		}
		c.recordStatusPatched(cacheKey, fingerprint)
	}

	return errors.Join(patchErrs...)
}

func (c *LiveController) isStatusAlreadyPatched(cacheKey string, fp [sha256.Size]byte) bool {
	c.statusMu.RLock()
	defer c.statusMu.RUnlock()
	prev, ok := c.patchedStatusHashes[cacheKey]
	return ok && prev == fp
}

func (c *LiveController) recordStatusPatched(cacheKey string, fp [sha256.Size]byte) {
	c.statusMu.Lock()
	c.patchedStatusHashes[cacheKey] = fp
	c.statusMu.Unlock()
}

func (c *LiveController) logf(format string, args ...any) {
	if c.cfg.Logf != nil {
		c.cfg.Logf(format, args...)
	}
}

func defaultNS(ns string) string {
	if ns == "" {
		return "default"
	}
	return ns
}

func namespacedKey(ns, name string) string {
	return defaultNS(ns) + "/" + name
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func cloneTLSSecret(s k8sclient.TLSSecret) k8sclient.TLSSecret {
	cp := s
	cp.CertPEM = append([]byte(nil), s.CertPEM...)
	cp.KeyPEM = append([]byte(nil), s.KeyPEM...)
	return cp
}

func cloneTLSSecretMap(in map[string]k8sclient.TLSSecret) map[string]k8sclient.TLSSecret {
	out := make(map[string]k8sclient.TLSSecret, len(in))
	for k, v := range in {
		out[k] = cloneTLSSecret(v)
	}
	return out
}

func hashTLSSecrets(secrets map[string]k8sclient.TLSSecret) [sha256.Size]byte {
	h := sha256.New()
	keys := sortedKeys(secrets)
	for _, k := range keys {
		s := secrets[k]
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write([]byte(s.ResourceVersion))
		h.Write([]byte{0})
		h.Write(s.CertPEM)
		h.Write([]byte{0})
		h.Write(s.KeyPEM)
		h.Write([]byte{0})
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func secretRefPermitted(grants []model.ReferenceGrant, fromNS, toNS, secretName string) bool {
	for _, rg := range grants {
		if defaultNS(rg.Metadata.Namespace) != toNS {
			continue
		}
		fromOK := false
		for _, f := range rg.Spec.From {
			if f.Group == translator.GatewayAPIGroup && f.Kind == "Gateway" && defaultNS(f.Namespace) == fromNS {
				fromOK = true
				break
			}
		}
		if !fromOK {
			continue
		}
		for _, t := range rg.Spec.To {
			if (t.Group == "" || t.Group == "core") && t.Kind == "Secret" && (t.Name == "" || t.Name == secretName) {
				return true
			}
		}
	}
	return false
}

func boolCondStatus(v bool) string {
	if v {
		return k8sclient.ConditionStatusTrue
	}
	return k8sclient.ConditionStatusFalse
}

func gatewayAcceptedMessage(st translator.GatewayStatus, accepted bool) string {
	for _, c := range st.Conditions {
		if c.Type == k8sclient.ConditionTypeAccepted && c.Message != "" {
			return c.Message
		}
	}
	if accepted {
		return "Gateway accepted"
	}
	return "Gateway not accepted"
}

func stripConditionTimestamps(conds []k8sclient.StatusCondition) []k8sclient.StatusCondition {
	if len(conds) == 0 {
		return nil
	}
	out := make([]k8sclient.StatusCondition, len(conds))
	for i, c := range conds {
		c.LastTransitionTime = ""
		out[i] = c
	}
	return out
}

func gatewayStatusFingerprint(p k8sclient.GatewayStatusPatch) [sha256.Size]byte {
	norm := k8sclient.GatewayStatusPatch{
		Status: k8sclient.GatewayStatusBody{
			Conditions: stripConditionTimestamps(p.Status.Conditions),
		},
	}
	if len(p.Status.Listeners) > 0 {
		norm.Status.Listeners = make([]k8sclient.GatewayListenerStatusPatch, len(p.Status.Listeners))
		for i, l := range p.Status.Listeners {
			l.Conditions = stripConditionTimestamps(l.Conditions)
			norm.Status.Listeners[i] = l
		}
	}
	raw, _ := json.Marshal(norm)
	return sha256.Sum256(raw)
}

func httpRouteStatusFingerprint(p k8sclient.HTTPRouteStatusPatch) [sha256.Size]byte {
	norm := k8sclient.HTTPRouteStatusPatch{
		Status: k8sclient.HTTPRouteStatusBody{
			Parents: make([]k8sclient.HTTPRouteParentStatusPatch, len(p.Status.Parents)),
		},
	}
	for i, parent := range p.Status.Parents {
		parent.Conditions = stripConditionTimestamps(parent.Conditions)
		norm.Status.Parents[i] = parent
	}
	raw, _ := json.Marshal(norm)
	return sha256.Sum256(raw)
}

type rawHTTPRouteStatusExtract struct {
	Status struct {
		Parents []json.RawMessage `json:"parents"`
	} `json:"status"`
}

type rawHTTPRouteSpecExtract struct {
	Spec json.RawMessage `json:"spec"`
}

// validateRawHTTPRouteSpec strictly decodes an HTTPRoute's spec with
// DisallowUnknownFields so unsupported Gateway API fields (such as
// rules[].matches[].queryParams, rules[].timeouts, rules[].retry,
// rules[].sessionPersistence, rules[].backendRefs[].filters, or unsupported
// filter sub-objects) are rejected fail-closed instead of being silently
// dropped during json.Unmarshal.
func validateRawHTTPRouteSpec(raw json.RawMessage) error {
	var ext rawHTTPRouteSpecExtract
	if err := json.Unmarshal(raw, &ext); err != nil {
		return fmt.Errorf("decode HTTPRoute spec: %w", err)
	}
	if len(ext.Spec) == 0 || string(bytes.TrimSpace(ext.Spec)) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(ext.Spec))
	dec.DisallowUnknownFields()
	var strictSpec model.HTTPRouteSpec
	if err := dec.Decode(&strictSpec); err != nil {
		return fmt.Errorf("unsupported HTTPRoute spec field: %w", err)
	}
	return nil
}

type rawParentControllerName struct {
	ControllerName string `json:"controllerName"`
}

func extractHTTPRouteStatusParents(raw json.RawMessage) []json.RawMessage {
	var ext rawHTTPRouteStatusExtract
	if err := json.Unmarshal(raw, &ext); err != nil || len(ext.Status.Parents) == 0 {
		return nil
	}
	out := make([]json.RawMessage, len(ext.Status.Parents))
	for i, p := range ext.Status.Parents {
		out[i] = append(json.RawMessage(nil), p...)
	}
	return out
}

type patchObjectMeta struct {
	ResourceVersion string `json:"resourceVersion,omitempty"`
}

type mergedHTTPRouteStatusBody struct {
	Parents []json.RawMessage `json:"parents"`
}

type mergedHTTPRouteStatusPatch struct {
	Metadata *patchObjectMeta          `json:"metadata,omitempty"`
	Status   mergedHTTPRouteStatusBody `json:"status"`
}

func hasControllerParentStatus(existingParents []json.RawMessage, controllerName string) bool {
	for _, rawParent := range existingParents {
		var pc rawParentControllerName
		if err := json.Unmarshal(rawParent, &pc); err == nil && pc.ControllerName == controllerName {
			return true
		}
	}
	return false
}

// buildMergedHTTPRouteStatusPatch preserves status.parents entries owned by
// other controllers verbatim while replacing entries owned by controllerName,
// and attaches metadata.resourceVersion for optimistic concurrency control.
func buildMergedHTTPRouteStatusPatch(
	resourceVersion string,
	controllerName string,
	existingParents []json.RawMessage,
	ourParents []k8sclient.HTTPRouteParentStatusPatch,
) (json.RawMessage, error) {
	merged := make([]json.RawMessage, 0, len(existingParents)+len(ourParents))
	for _, rawParent := range existingParents {
		var pc rawParentControllerName
		if err := json.Unmarshal(rawParent, &pc); err == nil && pc.ControllerName == controllerName {
			continue
		}
		merged = append(merged, rawParent)
	}
	for _, op := range ourParents {
		b, err := json.Marshal(op)
		if err != nil {
			return nil, err
		}
		merged = append(merged, json.RawMessage(b))
	}

	payload := mergedHTTPRouteStatusPatch{
		Status: mergedHTTPRouteStatusBody{
			Parents: merged,
		},
	}
	if resourceVersion != "" {
		payload.Metadata = &patchObjectMeta{ResourceVersion: resourceVersion}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

func evaluateParentRefAcceptance(
	hr model.HTTPRoute,
	routeNS string,
	pref model.ParentReference,
	gwByKey map[string]model.Gateway,
	gwStatusByKey map[string]translator.GatewayStatus,
	disallowedListeners map[string]map[string]bool,
	hasTranslated bool,
) (accepted bool, reason string, msg string) {
	if !hasTranslated {
		return false, "Invalid", "HTTPRoute translation failed"
	}
	parentNS := routeNS
	if pref.Namespace != "" {
		parentNS = pref.Namespace
	}
	gwKey := namespacedKey(parentNS, pref.Name)
	gw, ok := gwByKey[gwKey]
	if !ok {
		return false, translator.ReasonNoMatchingParent, "referenced Gateway not found"
	}
	gwStatus, ok := gwStatusByKey[gwKey]
	if !ok {
		return false, translator.ReasonNoMatchingParent, "referenced Gateway status unavailable"
	}

	routeHosts := canonicalHostnames(hr.Spec.Hostnames)
	matchedListener := false
	allowedByListener := false
	matchedHostname := false

	for li, l := range gw.Spec.Listeners {
		if li >= len(gwStatus.Listeners) || !gwStatus.Listeners[li].Accepted {
			continue
		}
		if pref.SectionName != "" && l.Name != pref.SectionName {
			continue
		}
		if pref.Port != 0 && l.Port != pref.Port {
			continue
		}
		matchedListener = true
		if disallowedListeners[gwKey][l.Name] {
			continue
		}
		if !listenerAllowsNamespace(l, parentNS, routeNS) {
			continue
		}
		allowedByListener = true
		if _, hostOK := intersectHostnames(l.Hostname, routeHosts); !hostOK {
			continue
		}
		matchedHostname = true
	}

	if !matchedListener {
		return false, translator.ReasonNoMatchingParent, "no matching accepted listener on parent Gateway"
	}
	if !allowedByListener {
		return false, translator.ReasonNotAllowedByListeners, "route namespace not allowed by parent Gateway listener"
	}
	if !matchedHostname {
		return false, translator.ReasonNoMatchingListenerHostname, "no matching hostname on parent Gateway listener"
	}
	return true, translator.ReasonAccepted, "HTTPRoute accepted by parent Gateway"
}

func listenerAllowsNamespace(l model.Listener, gwNS, routeNS string) bool {
	from := "Same"
	if l.AllowedRoutes != nil && l.AllowedRoutes.Namespaces != nil && l.AllowedRoutes.Namespaces.From != "" {
		from = l.AllowedRoutes.Namespaces.From
	}
	switch from {
	case "Same":
		return routeNS == gwNS
	case "All":
		return true
	default:
		return false
	}
}

func canonicalHostnames(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, h := range in {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			out = append(out, h)
		}
	}
	return out
}

func intersectHostnames(listenerHost string, routeHosts []string) ([]string, bool) {
	lh := strings.ToLower(strings.TrimSpace(listenerHost))
	if lh == "" {
		return routeHosts, true
	}
	if len(routeHosts) == 0 {
		return []string{lh}, true
	}
	set := make(map[string]struct{})
	for _, rh := range routeHosts {
		if inter, ok := intersectSingleHostname(lh, rh); ok {
			set[inter] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, true
}

func intersectSingleHostname(a, b string) (string, bool) {
	aWild := strings.HasPrefix(a, "*.")
	bWild := strings.HasPrefix(b, "*.")
	switch {
	case !aWild && !bWild:
		if a == b {
			return a, true
		}
		return "", false
	case aWild && !bWild:
		suffix := a[1:]
		if strings.HasSuffix(b, suffix) && len(b) > len(suffix) {
			return b, true
		}
		return "", false
	case !aWild && bWild:
		suffix := b[1:]
		if strings.HasSuffix(a, suffix) && len(a) > len(suffix) {
			return a, true
		}
		return "", false
	default:
		if a == b {
			return a, true
		}
		aSuffix := a[1:]
		bSuffix := b[1:]
		if strings.HasSuffix(aSuffix, bSuffix) {
			return a, true
		}
		if strings.HasSuffix(bSuffix, aSuffix) {
			return b, true
		}
		return "", false
	}
}

type rawGatewayAllowedKindsExtract struct {
	Spec struct {
		Listeners []struct {
			Name          string `json:"name"`
			AllowedRoutes *struct {
				Kinds []struct {
					Group string `json:"group"`
					Kind  string `json:"kind"`
				} `json:"kinds"`
			} `json:"allowedRoutes"`
		} `json:"listeners"`
	} `json:"spec"`
}

func extractDisallowedHTTPRouteListeners(raw json.RawMessage) map[string]bool {
	var ext rawGatewayAllowedKindsExtract
	if err := json.Unmarshal(raw, &ext); err != nil {
		return nil
	}
	var disallowed map[string]bool
	for _, l := range ext.Spec.Listeners {
		if l.AllowedRoutes == nil || len(l.AllowedRoutes.Kinds) == 0 {
			continue
		}
		allowsHTTP := false
		for _, k := range l.AllowedRoutes.Kinds {
			if k.Kind == "HTTPRoute" && (k.Group == "" || k.Group == translator.GatewayAPIGroup) {
				allowsHTTP = true
				break
			}
		}
		if !allowsHTTP {
			if disallowed == nil {
				disallowed = make(map[string]bool)
			}
			disallowed[l.Name] = true
		}
	}
	return disallowed
}

type rawGatewayStatusExtract struct {
	Status struct {
		Conditions []k8sclient.StatusCondition `json:"conditions"`
		Listeners  []struct {
			Name       string                      `json:"name"`
			Conditions []k8sclient.StatusCondition `json:"conditions"`
		} `json:"listeners"`
	} `json:"status"`
}

func extractGatewayStatusConditions(raw json.RawMessage) ([]k8sclient.StatusCondition, map[string][]k8sclient.StatusCondition) {
	var ext rawGatewayStatusExtract
	if err := json.Unmarshal(raw, &ext); err != nil {
		return nil, nil
	}
	var listenerConds map[string][]k8sclient.StatusCondition
	if len(ext.Status.Listeners) > 0 {
		listenerConds = make(map[string][]k8sclient.StatusCondition, len(ext.Status.Listeners))
		for _, l := range ext.Status.Listeners {
			if len(l.Conditions) > 0 {
				listenerConds[l.Name] = l.Conditions
			}
		}
	}
	return ext.Status.Conditions, listenerConds
}

func findExistingParentConditions(
	existingParents []json.RawMessage,
	controllerName string,
	pref model.ParentReference,
) []k8sclient.StatusCondition {
	for _, rawParent := range existingParents {
		var p k8sclient.HTTPRouteParentStatusPatch
		if err := json.Unmarshal(rawParent, &p); err != nil {
			continue
		}
		if p.ControllerName == controllerName && p.ParentRef == pref {
			return p.Conditions
		}
	}
	return nil
}

func preserveLastTransitionTimes(
	conds []k8sclient.StatusCondition,
	existing []k8sclient.StatusCondition,
) []k8sclient.StatusCondition {
	if len(existing) == 0 {
		return conds
	}
	byType := make(map[string]k8sclient.StatusCondition, len(existing))
	for _, ec := range existing {
		byType[ec.Type] = ec
	}
	out := make([]k8sclient.StatusCondition, len(conds))
	for i, c := range conds {
		if prev, ok := byType[c.Type]; ok && prev.Status == c.Status && prev.LastTransitionTime != "" {
			c.LastTransitionTime = prev.LastTransitionTime
		}
		out[i] = c
	}
	return out
}
