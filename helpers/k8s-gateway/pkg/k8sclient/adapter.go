package k8sclient

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/model"
)

// ObjectHeader holds minimal Kubernetes metadata extracted from any raw JSON object.
type ObjectHeader struct {
	APIVersion      string
	Kind            string
	Name            string
	Namespace       string
	ResourceVersion string
	Generation      int64
}

type rawObjectHeader struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name            string `json:"name"`
		Namespace       string `json:"namespace"`
		ResourceVersion string `json:"resourceVersion"`
		Generation      int64  `json:"generation"`
	} `json:"metadata"`
}

// ExtractObjectHeader extracts common metadata fields from a raw Kubernetes JSON object.
func ExtractObjectHeader(raw json.RawMessage) (ObjectHeader, error) {
	var h rawObjectHeader
	if err := json.Unmarshal(raw, &h); err != nil {
		return ObjectHeader{}, fmt.Errorf("k8sclient: decode object header: %w", err)
	}
	return ObjectHeader{
		APIVersion:      h.APIVersion,
		Kind:            h.Kind,
		Name:            h.Metadata.Name,
		Namespace:       h.Metadata.Namespace,
		ResourceVersion: h.Metadata.ResourceVersion,
		Generation:      h.Metadata.Generation,
	}, nil
}

// DecodeGatewayClass decodes a live Kubernetes GatewayClass JSON object into model.GatewayClass.
func DecodeGatewayClass(raw json.RawMessage) (model.GatewayClass, error) {
	var obj model.GatewayClass
	if err := json.Unmarshal(raw, &obj); err != nil {
		return model.GatewayClass{}, fmt.Errorf("k8sclient: decode GatewayClass: %w", err)
	}
	if obj.Metadata.Name == "" {
		return model.GatewayClass{}, errors.New("k8sclient: GatewayClass missing metadata.name")
	}
	return obj, nil
}

// DecodeGateway decodes a live Kubernetes Gateway JSON object into model.Gateway.
func DecodeGateway(raw json.RawMessage) (model.Gateway, error) {
	var obj model.Gateway
	if err := json.Unmarshal(raw, &obj); err != nil {
		return model.Gateway{}, fmt.Errorf("k8sclient: decode Gateway: %w", err)
	}
	if obj.Metadata.Name == "" {
		return model.Gateway{}, errors.New("k8sclient: Gateway missing metadata.name")
	}
	return obj, nil
}

// DecodeHTTPRoute decodes a live Kubernetes HTTPRoute JSON object into model.HTTPRoute.
func DecodeHTTPRoute(raw json.RawMessage) (model.HTTPRoute, error) {
	var obj model.HTTPRoute
	if err := json.Unmarshal(raw, &obj); err != nil {
		return model.HTTPRoute{}, fmt.Errorf("k8sclient: decode HTTPRoute: %w", err)
	}
	if obj.Metadata.Name == "" {
		return model.HTTPRoute{}, errors.New("k8sclient: HTTPRoute missing metadata.name")
	}
	return obj, nil
}

// DecodeReferenceGrant decodes a live Kubernetes ReferenceGrant JSON object into model.ReferenceGrant.
func DecodeReferenceGrant(raw json.RawMessage) (model.ReferenceGrant, error) {
	var obj model.ReferenceGrant
	if err := json.Unmarshal(raw, &obj); err != nil {
		return model.ReferenceGrant{}, fmt.Errorf("k8sclient: decode ReferenceGrant: %w", err)
	}
	if obj.Metadata.Name == "" {
		return model.ReferenceGrant{}, errors.New("k8sclient: ReferenceGrant missing metadata.name")
	}
	return obj, nil
}

// DecodeIngress decodes a live Kubernetes networking.k8s.io/v1 Ingress JSON object into model.Ingress.
func DecodeIngress(raw json.RawMessage) (model.Ingress, error) {
	var obj model.Ingress
	if err := json.Unmarshal(raw, &obj); err != nil {
		return model.Ingress{}, fmt.Errorf("k8sclient: decode Ingress: %w", err)
	}
	if obj.Metadata.Name == "" {
		return model.Ingress{}, errors.New("k8sclient: Ingress missing metadata.name")
	}
	return obj, nil
}

// DecodeService decodes a live Kubernetes core/v1 Service JSON object into model.Service.
func DecodeService(raw json.RawMessage) (model.Service, error) {
	var obj model.Service
	if err := json.Unmarshal(raw, &obj); err != nil {
		return model.Service{}, fmt.Errorf("k8sclient: decode Service: %w", err)
	}
	if obj.Metadata.Name == "" {
		return model.Service{}, errors.New("k8sclient: Service missing metadata.name")
	}
	return obj, nil
}

// DecodeEndpointSlice decodes a live Kubernetes discovery.k8s.io/v1 EndpointSlice
// JSON object into model.EndpointSlice.
func DecodeEndpointSlice(raw json.RawMessage) (model.EndpointSlice, error) {
	var obj model.EndpointSlice
	if err := json.Unmarshal(raw, &obj); err != nil {
		return model.EndpointSlice{}, fmt.Errorf("k8sclient: decode EndpointSlice: %w", err)
	}
	if obj.Metadata.Name == "" {
		return model.EndpointSlice{}, errors.New("k8sclient: EndpointSlice missing metadata.name")
	}
	return obj, nil
}

// EndpointTarget represents a validated IPv4 or IPv6 endpoint extracted from a
// Kubernetes EndpointSlice that is eligible to receive traffic (ready or serving).
type EndpointTarget struct {
	Addr        netip.Addr
	Zone        string
	NodeName    string
	Ready       bool
	Serving     bool
	Terminating bool
}

// ExtractReadyServingEndpoints returns all valid IPv4/IPv6 addresses from es
// whose conditions indicate the endpoint is ready or serving traffic.
// Per Kubernetes EndpointSlice semantics:
//   - nil Ready is treated as true unless Serving is explicitly false.
//   - An endpoint is eligible if Ready is true OR Serving is true.
func ExtractReadyServingEndpoints(es model.EndpointSlice) []EndpointTarget {
	var out []EndpointTarget
	for _, ep := range es.Endpoints {
		ready := true
		if ep.Conditions.Ready != nil {
			ready = *ep.Conditions.Ready
		}
		serving := ready
		if ep.Conditions.Serving != nil {
			serving = *ep.Conditions.Serving
		}
		terminating := ep.Conditions.Terminating != nil && *ep.Conditions.Terminating

		if !ready && !serving {
			continue
		}

		for _, rawAddr := range ep.Addresses {
			addr, err := netip.ParseAddr(rawAddr)
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if es.AddressType == "IPv4" && !addr.Is4() {
				continue
			}
			if es.AddressType == "IPv6" && !addr.Is6() {
				continue
			}
			out = append(out, EndpointTarget{
				Addr:        addr,
				Zone:        ep.Zone,
				NodeName:    ep.NodeName,
				Ready:       ready,
				Serving:     serving,
				Terminating: terminating,
			})
		}
	}
	return out
}

// TLSSecret holds decoded PEM certificate and private key material from a
// Kubernetes core/v1 Secret (typically type kubernetes.io/tls).
type TLSSecret struct {
	Metadata        model.ObjectMeta
	ResourceVersion string
	Type            string
	CertPEM         []byte
	KeyPEM          []byte
}

type rawSecret struct {
	Metadata struct {
		model.ObjectMeta
		ResourceVersion string `json:"resourceVersion,omitempty"`
	} `json:"metadata"`
	Type       string            `json:"type,omitempty"`
	Data       map[string]string `json:"data,omitempty"`
	StringData map[string]string `json:"stringData,omitempty"`
}

// DecodeTLSSecret decodes a Kubernetes Secret JSON object and base64-decodes
// its "tls.crt" and "tls.key" entries (with fallback to stringData).
func DecodeTLSSecret(raw json.RawMessage) (TLSSecret, error) {
	var s rawSecret
	if err := json.Unmarshal(raw, &s); err != nil {
		return TLSSecret{}, fmt.Errorf("k8sclient: decode Secret: %w", err)
	}
	if s.Metadata.Name == "" {
		return TLSSecret{}, errors.New("k8sclient: Secret missing metadata.name")
	}

	certPEM, err := decodeSecretField(s.Data, s.StringData, "tls.crt")
	if err != nil {
		return TLSSecret{}, fmt.Errorf("k8sclient: Secret %s/%s tls.crt: %w", s.Metadata.Namespace, s.Metadata.Name, err)
	}
	keyPEM, err := decodeSecretField(s.Data, s.StringData, "tls.key")
	if err != nil {
		return TLSSecret{}, fmt.Errorf("k8sclient: Secret %s/%s tls.key: %w", s.Metadata.Namespace, s.Metadata.Name, err)
	}

	return TLSSecret{
		Metadata:        s.Metadata.ObjectMeta,
		ResourceVersion: s.Metadata.ResourceVersion,
		Type:            s.Type,
		CertPEM:         certPEM,
		KeyPEM:          keyPEM,
	}, nil
}

func decodeSecretField(data, stringData map[string]string, key string) ([]byte, error) {
	if b64, ok := data[key]; ok {
		decoded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("invalid base64: %w", err)
		}
		if len(decoded) == 0 {
			return nil, errors.New("empty value")
		}
		return decoded, nil
	}
	if plain, ok := stringData[key]; ok {
		if len(plain) == 0 {
			return nil, errors.New("empty value")
		}
		return []byte(plain), nil
	}
	return nil, errors.New("missing key")
}
