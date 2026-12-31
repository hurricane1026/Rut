package k8sclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"
)

// EventType identifies the Kubernetes Watch event verb.
type EventType string

const (
	EventAdded    EventType = "ADDED"
	EventModified EventType = "MODIFIED"
	EventDeleted  EventType = "DELETED"
	EventBookmark EventType = "BOOKMARK"
	EventError    EventType = "ERROR"
)

// ErrLineTooLong is returned when a watch stream emits a single NDJSON line
// exceeding Config.MaxLineBytes.
var ErrLineTooLong = errors.New("k8sclient: watch stream line exceeds maximum allowed size")

// WatchEvent represents a single decoded NDJSON frame from a Kubernetes Watch stream.
type WatchEvent struct {
	Type            EventType
	Object          json.RawMessage
	ResourceVersion string
}

// WatchHandler receives each WatchEvent emitted by Client.Watch.
// Returning a non-nil error terminates the watch stream immediately.
type WatchHandler func(ctx context.Context, ev WatchEvent) error

type rawWatchFrame struct {
	Type   EventType       `json:"type"`
	Object json.RawMessage `json:"object"`
}

type metadataRV struct {
	Metadata struct {
		Name            string `json:"name"`
		Namespace       string `json:"namespace"`
		ResourceVersion string `json:"resourceVersion"`
	} `json:"metadata"`
}

func extractObjectKeyAndRV(raw json.RawMessage) (key string, rv string, ok bool) {
	var meta metadataRV
	if err := json.Unmarshal(raw, &meta); err != nil {
		return "", "", false
	}
	if meta.Metadata.Name == "" {
		return "", meta.Metadata.ResourceVersion, false
	}
	return meta.Metadata.Namespace + "/" + meta.Metadata.Name, meta.Metadata.ResourceVersion, true
}

// Watch opens a Kubernetes NDJSON watch stream starting at resourceVersion
// (with allowWatchBookmarks=true) and invokes handler for each event.
//
// It returns the latest observed resourceVersion along with any error.
// A clean server-side stream close (EOF) returns (lastResourceVersion, nil).
// HTTP 410 Gone or a Watch ERROR event with code 410 / reason "Expired" returns
// an *APIError for which IsGone(err) is true.
func (c *Client) Watch(
	ctx context.Context,
	resource Resource,
	namespace string,
	resourceVersion string,
	handler WatchHandler,
) (string, error) {
	if handler == nil {
		return resourceVersion, errors.New("k8sclient: watch handler is required")
	}
	apiPath, err := resource.CollectionPath(namespace)
	if err != nil {
		return resourceVersion, err
	}

	q := url.Values{}
	q.Set("watch", "true")
	q.Set("allowWatchBookmarks", "true")
	if resourceVersion != "" {
		q.Set("resourceVersion", resourceVersion)
	}
	if sec := int(c.cfg.WatchTimeout / time.Second); sec > 0 {
		q.Set("timeoutSeconds", strconv.Itoa(sec))
	}

	req, err := c.newRequest(ctx, http.MethodGet, c.buildURL(apiPath, q), nil, "")
	if err != nil {
		return resourceVersion, err
	}

	resp, err := c.watchClient.Do(req)
	if err != nil {
		return resourceVersion, err
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, readErr := readBoundedAndClose(resp.Body, c.cfg.MaxResponseBytes)
		if readErr != nil {
			return resourceVersion, readErr
		}
		return resourceVersion, parseAPIError(resp.StatusCode, body)
	}

	// For a live streaming body, close directly on exit without draining to EOF
	// so context cancellation does not block on an open server stream.
	defer func() {
		_ = resp.Body.Close()
	}()

	reader := bufio.NewReaderSize(resp.Body, 32<<10)
	lastRV := resourceVersion

	for {
		line, err := readBoundedLine(reader, c.cfg.MaxLineBytes)
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				var frame rawWatchFrame
				if uErr := json.Unmarshal(trimmed, &frame); uErr != nil {
					return lastRV, fmt.Errorf("k8sclient: decode watch event: %w", uErr)
				}
				if frame.Type == "" {
					return lastRV, errors.New("k8sclient: watch event missing type")
				}
				if len(frame.Object) == 0 || !json.Valid(frame.Object) {
					return lastRV, fmt.Errorf("k8sclient: watch event %q has invalid object", frame.Type)
				}
				if frame.Type == EventError {
					return lastRV, parseAPIError(0, frame.Object)
				}

				var meta metadataRV
				_ = json.Unmarshal(frame.Object, &meta)
				if meta.Metadata.ResourceVersion != "" {
					lastRV = meta.Metadata.ResourceVersion
				}

				if hErr := handler(ctx, WatchEvent{
					Type:            frame.Type,
					Object:          frame.Object,
					ResourceVersion: meta.Metadata.ResourceVersion,
				}); hErr != nil {
					return lastRV, hErr
				}
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				return lastRV, nil
			}
			return lastRV, err
		}
	}
}

// readBoundedLine reads a single '\n'-terminated line from r without exceeding maxBytes.
func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > maxBytes {
			return nil, ErrLineTooLong
		}
		if len(buf) == 0 && !errors.Is(err, bufio.ErrBufferFull) {
			// Copy out of bufio internal buffer before returning because callers
			// retain slices (e.g. json.RawMessage) across iterations.
			out := make([]byte, len(frag))
			copy(out, frag)
			return out, err
		}
		buf = append(buf, frag...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return buf, err
		}
	}
}

// ReflectorHandler receives initial List snapshots and subsequent Watch events
// from a Reflector.
type ReflectorHandler struct {
	// OnList is invoked after every initial or relist List call.
	// If nil, Reflector emits each listed item to OnEvent as EventAdded.
	OnList func(ctx context.Context, items []json.RawMessage, resourceVersion string) error
	// OnEvent is invoked for every WatchEvent (ADDED, MODIFIED, DELETED, BOOKMARK).
	OnEvent func(ctx context.Context, ev WatchEvent) error
	// OnError is an optional hook notified on transient List/Watch errors before retry.
	OnError func(err error)
}

// Reflector runs a resilient Kubernetes List+Watch loop for a single Resource.
// It handles 410 Gone relists, watch bookmarks, network disconnects, and 5xx
// errors with bounded exponential backoff respecting context cancellation.
type Reflector struct {
	Client         *Client
	Resource       Resource
	Namespace      string
	Handler        ReflectorHandler
	BackoffInitial time.Duration
	BackoffMax     time.Duration
}

// Run executes the List+Watch loop until ctx is cancelled or a handler returns
// a non-nil error.
func (r *Reflector) Run(ctx context.Context) error {
	if r.Client == nil {
		return errors.New("k8sclient: Reflector.Client is required")
	}
	if r.Handler.OnList == nil && r.Handler.OnEvent == nil {
		return errors.New("k8sclient: Reflector requires OnList or OnEvent handler")
	}

	initialBackoff := r.BackoffInitial
	if initialBackoff <= 0 {
		initialBackoff = DefaultBackoffInitial
	}
	maxBackoff := r.BackoffMax
	if maxBackoff <= 0 {
		maxBackoff = DefaultBackoffMax
	}
	if maxBackoff < initialBackoff {
		maxBackoff = initialBackoff
	}

	backoff := initialBackoff
	var resourceVersion string
	consecutiveGone := 0
	// Track delivered objects by namespace/name when running in OnEvent-only mode
	// so relists after 410 Gone can synthesize DELETED events for missing objects.
	var known map[string]json.RawMessage
	if r.Handler.OnList == nil && r.Handler.OnEvent != nil {
		known = make(map[string]json.RawMessage)
	}

	healthyWatchMin := r.Client.cfg.WatchTimeout / 2
	if healthyWatchMin > 10*time.Second {
		healthyWatchMin = 10 * time.Second
	}
	if healthyWatchMin < time.Second {
		healthyWatchMin = time.Second
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		// Step 1: Initial List or full relist after 410 Gone.
		if resourceVersion == "" {
			listRes, err := r.Client.List(ctx, r.Resource, r.Namespace)
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return ctxErr
				}
				if r.Handler.OnError != nil {
					r.Handler.OnError(err)
				}
				if waitErr := sleepWithContext(ctx, backoff); waitErr != nil {
					return waitErr
				}
				backoff = nextBackoff(backoff, maxBackoff)
				continue
			}

			resourceVersion = listRes.ResourceVersion
			backoff = initialBackoff

			if r.Handler.OnList != nil {
				if err := r.Handler.OnList(ctx, listRes.Items, resourceVersion); err != nil {
					return err
				}
			} else if r.Handler.OnEvent != nil {
				current := make(map[string]struct{}, len(listRes.Items))
				for _, item := range listRes.Items {
					if key, _, ok := extractObjectKeyAndRV(item); ok {
						current[key] = struct{}{}
					}
				}

				if len(known) > 0 {
					var deletedKeys []string
					for key := range known {
						if _, stillExists := current[key]; !stillExists {
							deletedKeys = append(deletedKeys, key)
						}
					}
					sort.Strings(deletedKeys)
					for _, key := range deletedKeys {
						prevRaw := known[key]
						_, prevRV, _ := extractObjectKeyAndRV(prevRaw)
						if err := r.Handler.OnEvent(ctx, WatchEvent{
							Type:            EventDeleted,
							Object:          prevRaw,
							ResourceVersion: prevRV,
						}); err != nil {
							return err
						}
						delete(known, key)
					}
				}

				for _, item := range listRes.Items {
					key, rv, ok := extractObjectKeyAndRV(item)
					if err := r.Handler.OnEvent(ctx, WatchEvent{
						Type:            EventAdded,
						Object:          item,
						ResourceVersion: rv,
					}); err != nil {
						return err
					}
					if ok {
						known[key] = item
					}
				}
			}
		}

		// Step 2: Watch from current resourceVersion.
		var handlerErr error
		eventsReceived := 0
		watchStart := time.Now()
		newRV, err := r.Client.Watch(ctx, r.Resource, r.Namespace, resourceVersion, func(wctx context.Context, ev WatchEvent) error {
			eventsReceived++
			if r.Handler.OnEvent != nil {
				if err := r.Handler.OnEvent(wctx, ev); err != nil {
					handlerErr = err
					return err
				}
			}
			if known != nil {
				switch ev.Type {
				case EventAdded, EventModified:
					if key, _, ok := extractObjectKeyAndRV(ev.Object); ok {
						known[key] = ev.Object
					}
				case EventDeleted:
					if key, _, ok := extractObjectKeyAndRV(ev.Object); ok {
						delete(known, key)
					}
				}
			}
			return nil
		})
		watchElapsed := time.Since(watchStart)
		if newRV != "" {
			resourceVersion = newRV
		}
		if handlerErr != nil {
			return handlerErr
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}

		if err == nil {
			// Reset backoff and re-watch immediately only if the stream delivered
			// at least one event or stayed open for a healthy duration.
			if eventsReceived > 0 || watchElapsed >= healthyWatchMin {
				backoff = initialBackoff
				consecutiveGone = 0
				continue
			}
			// Abnormal immediate empty 200 close: back off to avoid a hot reconnect loop.
			if waitErr := sleepWithContext(ctx, backoff); waitErr != nil {
				return waitErr
			}
			backoff = nextBackoff(backoff, maxBackoff)
			continue
		}

		if eventsReceived > 0 {
			backoff = initialBackoff
			consecutiveGone = 0
		}

		if r.Handler.OnError != nil {
			r.Handler.OnError(err)
		}

		if IsGone(err) {
			// Clear resourceVersion to force a clean relist on the next iteration.
			resourceVersion = ""
			consecutiveGone++
			if consecutiveGone == 1 {
				// First 410 Gone relists immediately without unnecessary delay.
				continue
			}
			if waitErr := sleepWithContext(ctx, backoff); waitErr != nil {
				return waitErr
			}
			backoff = nextBackoff(backoff, maxBackoff)
			continue
		}

		// Transient disconnect, EOF, or 5xx error: retry with bounded backoff.
		if waitErr := sleepWithContext(ctx, backoff); waitErr != nil {
			return waitErr
		}
		backoff = nextBackoff(backoff, maxBackoff)
	}
}

func nextBackoff(current, max time.Duration) time.Duration {
	next := current * 2
	if next <= 0 || next > max {
		return max
	}
	return next
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
