package k8sclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/model"
)

const (
	// MergePatchContentType is the Kubernetes JSON Merge Patch media type.
	MergePatchContentType = "application/merge-patch+json"

	// Standard Gateway API status condition types.
	ConditionTypeAccepted     = "Accepted"
	ConditionTypeProgrammed   = "Programmed"
	ConditionTypeResolvedRefs = "ResolvedRefs"

	// Standard Kubernetes condition status values.
	ConditionStatusTrue    = "True"
	ConditionStatusFalse   = "False"
	ConditionStatusUnknown = "Unknown"
)

// StatusCondition mirrors metav1.Condition for Kubernetes /status merge patches.
type StatusCondition struct {
	Type               string `json:"type"`
	Status             string `json:"status"`
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	LastTransitionTime string `json:"lastTransitionTime"`
	Reason             string `json:"reason"`
	Message            string `json:"message"`
}

// NewStatusCondition constructs a StatusCondition with an RFC3339 UTC timestamp.
func NewStatusCondition(
	condType string,
	status string,
	observedGeneration int64,
	now time.Time,
	reason string,
	message string,
) StatusCondition {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return StatusCondition{
		Type:               condType,
		Status:             status,
		ObservedGeneration: observedGeneration,
		LastTransitionTime: now.UTC().Format(time.RFC3339),
		Reason:             reason,
		Message:            message,
	}
}

// RouteGroupKind identifies a supported route Group/Kind in Gateway ListenerStatus.
type RouteGroupKind struct {
	Group string `json:"group,omitempty"`
	Kind  string `json:"kind"`
}

// GatewayListenerStatusPatch models one entry of Gateway.status.listeners.
type GatewayListenerStatusPatch struct {
	Name           string            `json:"name"`
	SupportedKinds []RouteGroupKind  `json:"supportedKinds,omitempty"`
	AttachedRoutes int32             `json:"attachedRoutes"`
	Conditions     []StatusCondition `json:"conditions"`
}

// GatewayStatusBody is the status object inside GatewayStatusPatch.
type GatewayStatusBody struct {
	Conditions []StatusCondition            `json:"conditions,omitempty"`
	Listeners  []GatewayListenerStatusPatch `json:"listeners,omitempty"`
}

// GatewayStatusPatch is the JSON Merge Patch payload for a Gateway /status subresource.
type GatewayStatusPatch struct {
	Status GatewayStatusBody `json:"status"`
}

// BuildGatewayStatusPatch builds a normalized Gateway /status merge-patch payload,
// populating ObservedGeneration and LastTransitionTime on conditions when omitted.
func BuildGatewayStatusPatch(
	observedGeneration int64,
	now time.Time,
	conditions []StatusCondition,
	listeners []GatewayListenerStatusPatch,
) GatewayStatusPatch {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ts := now.UTC().Format(time.RFC3339)

	normConds := normalizeConditions(conditions, observedGeneration, ts)
	var normListeners []GatewayListenerStatusPatch
	if len(listeners) > 0 {
		normListeners = make([]GatewayListenerStatusPatch, len(listeners))
		for i, l := range listeners {
			l.Conditions = normalizeConditions(l.Conditions, observedGeneration, ts)
			normListeners[i] = l
		}
	}
	return GatewayStatusPatch{
		Status: GatewayStatusBody{
			Conditions: normConds,
			Listeners:  normListeners,
		},
	}
}

// HTTPRouteParentStatusPatch models one entry of HTTPRoute.status.parents.
type HTTPRouteParentStatusPatch struct {
	ParentRef      model.ParentReference `json:"parentRef"`
	ControllerName string                `json:"controllerName"`
	Conditions     []StatusCondition     `json:"conditions"`
}

// HTTPRouteStatusBody is the status object inside HTTPRouteStatusPatch.
type HTTPRouteStatusBody struct {
	Parents []HTTPRouteParentStatusPatch `json:"parents"`
}

// HTTPRouteStatusPatch is the JSON Merge Patch payload for an HTTPRoute /status subresource.
type HTTPRouteStatusPatch struct {
	Status HTTPRouteStatusBody `json:"status"`
}

// BuildHTTPRouteStatusPatch builds a normalized HTTPRoute /status merge-patch payload,
// populating ObservedGeneration and LastTransitionTime on parent conditions when omitted.
func BuildHTTPRouteStatusPatch(
	observedGeneration int64,
	now time.Time,
	parents []HTTPRouteParentStatusPatch,
) HTTPRouteStatusPatch {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ts := now.UTC().Format(time.RFC3339)

	normParents := make([]HTTPRouteParentStatusPatch, len(parents))
	for i, p := range parents {
		p.Conditions = normalizeConditions(p.Conditions, observedGeneration, ts)
		normParents[i] = p
	}
	return HTTPRouteStatusPatch{
		Status: HTTPRouteStatusBody{
			Parents: normParents,
		},
	}
}

func normalizeConditions(in []StatusCondition, observedGeneration int64, ts string) []StatusCondition {
	if len(in) == 0 {
		return nil
	}
	out := make([]StatusCondition, len(in))
	for i, c := range in {
		if c.ObservedGeneration == 0 && observedGeneration > 0 {
			c.ObservedGeneration = observedGeneration
		}
		if c.LastTransitionTime == "" {
			c.LastTransitionTime = ts
		}
		out[i] = c
	}
	return out
}

// PatchStatus sends an HTTP PATCH to the /status subresource of the named object
// using Content-Type: application/merge-patch+json.
func (c *Client) PatchStatus(
	ctx context.Context,
	resource Resource,
	namespace string,
	name string,
	statusPatch any,
) (json.RawMessage, error) {
	if statusPatch == nil {
		return nil, errors.New("k8sclient: statusPatch must not be nil")
	}
	apiPath, err := resource.StatusPath(namespace, name)
	if err != nil {
		return nil, err
	}

	var payload []byte
	switch v := statusPatch.(type) {
	case []byte:
		if !json.Valid(v) {
			return nil, errors.New("k8sclient: statusPatch []byte is not valid JSON")
		}
		payload = v
	case json.RawMessage:
		if !json.Valid(v) {
			return nil, errors.New("k8sclient: statusPatch json.RawMessage is not valid JSON")
		}
		payload = v
	default:
		payload, err = json.Marshal(statusPatch)
		if err != nil {
			return nil, fmt.Errorf("k8sclient: marshal status patch: %w", err)
		}
	}

	req, err := c.newRequest(
		ctx,
		http.MethodPatch,
		c.buildURL(apiPath, nil),
		bytes.NewReader(payload),
		MergePatchContentType,
	)
	if err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	body, err := readBoundedAndClose(resp.Body, c.cfg.MaxResponseBytes)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseAPIError(resp.StatusCode, body)
	}
	return json.RawMessage(body), nil
}
