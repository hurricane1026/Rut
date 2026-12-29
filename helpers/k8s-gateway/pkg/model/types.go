package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ObjectMeta holds standard Kubernetes object metadata fields.
type ObjectMeta struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// GatewayClass models gateway.networking.k8s.io/v1 GatewayClass.
type GatewayClass struct {
	APIVersion string           `json:"apiVersion,omitempty"`
	Kind       string           `json:"kind,omitempty"`
	Metadata   ObjectMeta       `json:"metadata"`
	Spec       GatewayClassSpec `json:"spec"`
}

type GatewayClassSpec struct {
	ControllerName string `json:"controllerName"`
}

// Gateway models gateway.networking.k8s.io/v1 Gateway.
type Gateway struct {
	APIVersion string      `json:"apiVersion,omitempty"`
	Kind       string      `json:"kind,omitempty"`
	Metadata   ObjectMeta  `json:"metadata"`
	Spec       GatewaySpec `json:"spec"`
}

type GatewaySpec struct {
	GatewayClassName string     `json:"gatewayClassName"`
	Listeners        []Listener `json:"listeners"`
}

type Listener struct {
	Name          string            `json:"name"`
	Hostname      string            `json:"hostname,omitempty"`
	Port          uint16            `json:"port"`
	Protocol      string            `json:"protocol"` // HTTP, HTTPS, TLS, TCP
	TLS           *GatewayTLSConfig `json:"tls,omitempty"`
	AllowedRoutes *AllowedRoutes    `json:"allowedRoutes,omitempty"`
}

type GatewayTLSConfig struct {
	Mode            string                  `json:"mode,omitempty"` // Terminate, Passthrough
	CertificateRefs []SecretObjectReference `json:"certificateRefs,omitempty"`
}

type SecretObjectReference struct {
	Group     string `json:"group,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

type AllowedRoutes struct {
	Namespaces *RouteNamespaces `json:"namespaces,omitempty"`
}

type RouteNamespaces struct {
	From string `json:"from,omitempty"` // All, Same, Selector
}

// HTTPRoute models gateway.networking.k8s.io/v1 HTTPRoute.
type HTTPRoute struct {
	APIVersion string        `json:"apiVersion,omitempty"`
	Kind       string        `json:"kind,omitempty"`
	Metadata   ObjectMeta    `json:"metadata"`
	Spec       HTTPRouteSpec `json:"spec"`
}

type HTTPRouteSpec struct {
	ParentRefs []ParentReference `json:"parentRefs,omitempty"`
	Hostnames  []string          `json:"hostnames,omitempty"`
	Rules      []HTTPRouteRule   `json:"rules,omitempty"`
}

type ParentReference struct {
	Group       string `json:"group,omitempty"`
	Kind        string `json:"kind,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Name        string `json:"name"`
	SectionName string `json:"sectionName,omitempty"`
	Port        uint16 `json:"port,omitempty"`
}

type HTTPRouteRule struct {
	Matches     []HTTPRouteMatch  `json:"matches,omitempty"`
	Filters     []HTTPRouteFilter `json:"filters,omitempty"`
	BackendRefs []HTTPBackendRef  `json:"backendRefs,omitempty"`
}

type HTTPRouteMatch struct {
	Path    *HTTPPathMatch    `json:"path,omitempty"`
	Headers []HTTPHeaderMatch `json:"headers,omitempty"`
	Method  string            `json:"method,omitempty"`
}

type HTTPPathMatch struct {
	Type  string `json:"type,omitempty"`  // PathPrefix, Exact
	Value string `json:"value,omitempty"` // e.g. "/api"
}

type HTTPHeaderMatch struct {
	Type  string `json:"type,omitempty"` // Exact
	Name  string `json:"name"`
	Value string `json:"value"`
}

type HTTPRouteFilter struct {
	Type                  string               `json:"type"` // RequestRedirect, URLRewrite, RequestHeaderModifier
	RequestRedirect       *HTTPRequestRedirect `json:"requestRedirect,omitempty"`
	URLRewrite            *HTTPURLRewrite      `json:"urlRewrite,omitempty"`
	RequestHeaderModifier *HTTPHeaderFilter    `json:"requestHeaderModifier,omitempty"`
}

type HTTPRequestRedirect struct {
	Scheme     string            `json:"scheme,omitempty"`
	Hostname   string            `json:"hostname,omitempty"`
	Path       *HTTPPathModifier `json:"path,omitempty"`
	Port       uint16            `json:"port,omitempty"`
	StatusCode uint16            `json:"statusCode,omitempty"`
}

type HTTPURLRewrite struct {
	Hostname string            `json:"hostname,omitempty"`
	Path     *HTTPPathModifier `json:"path,omitempty"`
}

type HTTPPathModifier struct {
	Type               string `json:"type"` // ReplaceFullPath, ReplacePrefixMatch
	ReplaceFullPath    string `json:"replaceFullPath,omitempty"`
	ReplacePrefixMatch string `json:"replacePrefixMatch,omitempty"`
}

type HTTPHeaderFilter struct {
	Set    []HTTPHeader `json:"set,omitempty"`
	Add    []HTTPHeader `json:"add,omitempty"`
	Remove []string     `json:"remove,omitempty"`
}

type HTTPHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type HTTPBackendRef struct {
	Group     string `json:"group,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	Port      uint16 `json:"port"`
	Weight    *int32 `json:"weight,omitempty"`
}

// ReferenceGrant models gateway.networking.k8s.io/v1beta1 ReferenceGrant.
type ReferenceGrant struct {
	APIVersion string             `json:"apiVersion,omitempty"`
	Kind       string             `json:"kind,omitempty"`
	Metadata   ObjectMeta         `json:"metadata"`
	Spec       ReferenceGrantSpec `json:"spec"`
}

type ReferenceGrantSpec struct {
	From []ReferenceGrantFrom `json:"from"`
	To   []ReferenceGrantTo   `json:"to"`
}

type ReferenceGrantFrom struct {
	Group     string `json:"group"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
}

type ReferenceGrantTo struct {
	Group string `json:"group"`
	Kind  string `json:"kind"`
	Name  string `json:"name,omitempty"`
}

// Ingress models networking.k8s.io/v1 Ingress.
type Ingress struct {
	APIVersion string      `json:"apiVersion,omitempty"`
	Kind       string      `json:"kind,omitempty"`
	Metadata   ObjectMeta  `json:"metadata"`
	Spec       IngressSpec `json:"spec"`
}

type IngressSpec struct {
	IngressClassName string          `json:"ingressClassName,omitempty"`
	TLS              []IngressTLS    `json:"tls,omitempty"`
	DefaultBackend   *IngressBackend `json:"defaultBackend,omitempty"`
	Rules            []IngressRule   `json:"rules,omitempty"`
}

type IngressTLS struct {
	Hosts      []string `json:"hosts,omitempty"`
	SecretName string   `json:"secretName,omitempty"`
}

type IngressRule struct {
	Host string           `json:"host,omitempty"`
	HTTP *HTTPIngressRule `json:"http,omitempty"`
}

type HTTPIngressRule struct {
	Paths []HTTPIngressPath `json:"paths"`
}

type HTTPIngressPath struct {
	Path     string         `json:"path"`
	PathType string         `json:"pathType"` // Prefix, Exact
	Backend  IngressBackend `json:"backend"`
}

type IngressBackend struct {
	Service *IngressServiceBackend `json:"service,omitempty"`
}

type IngressServiceBackend struct {
	Name string             `json:"name"`
	Port ServiceBackendPort `json:"port"`
}

type ServiceBackendPort struct {
	Name   string `json:"name,omitempty"`
	Number uint16 `json:"number,omitempty"`
}

// EndpointSlice models discovery.k8s.io/v1 EndpointSlice.
type EndpointSlice struct {
	APIVersion  string         `json:"apiVersion,omitempty"`
	Kind        string         `json:"kind,omitempty"`
	Metadata    ObjectMeta     `json:"metadata"`
	AddressType string         `json:"addressType"` // IPv4, IPv6
	Endpoints   []Endpoint     `json:"endpoints"`
	Ports       []EndpointPort `json:"ports"`
}

type Endpoint struct {
	Addresses  []string           `json:"addresses"`
	Conditions EndpointConditions `json:"conditions,omitempty"`
	Zone       string             `json:"zone,omitempty"`
	NodeName   string             `json:"nodeName,omitempty"`
	Weight     uint16             `json:"weight,omitempty"`
}

type EndpointConditions struct {
	Ready       *bool `json:"ready,omitempty"`
	Serving     *bool `json:"serving,omitempty"`
	Terminating *bool `json:"terminating,omitempty"`
}

type EndpointPort struct {
	Name     string `json:"name,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Port     uint16 `json:"port"`
}

// ClusterSnapshot is a self-contained bundle of Kubernetes networking resources
// translated offline or pushed from a watch loop.
type ClusterSnapshot struct {
	GatewayClasses  []GatewayClass   `json:"gatewayClasses,omitempty"`
	Gateways        []Gateway        `json:"gateways,omitempty"`
	HTTPRoutes      []HTTPRoute      `json:"httpRoutes,omitempty"`
	ReferenceGrants []ReferenceGrant `json:"referenceGrants,omitempty"`
	Ingresses       []Ingress        `json:"ingresses,omitempty"`
	EndpointSlices  []EndpointSlice  `json:"endpointSlices,omitempty"`
}

// BackendKey uniquely identifies a Kubernetes Service backend target.
type BackendKey struct {
	Namespace string
	Service   string
	Port      uint16
}

func (k BackendKey) String() string {
	return fmt.Sprintf("%s/%s:%d", k.Namespace, k.Service, k.Port)
}

// DecodeClusterSnapshot strictly decodes a JSON ClusterSnapshot, rejecting unknown
// fields and trailing garbage.
func DecodeClusterSnapshot(r io.Reader) (*ClusterSnapshot, error) {
	if r == nil {
		return nil, errors.New("nil reader")
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()

	var snap ClusterSnapshot
	if err := dec.Decode(&snap); err != nil {
		return nil, fmt.Errorf("decode cluster snapshot: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("decode cluster snapshot: unexpected trailing JSON data")
	}
	return &snap, nil
}
