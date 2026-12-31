// Package translator compiles a validated Kong DB-less 3.0 configuration into
// ordinary, idiomatic Rut (.rut) source code. Unsupported directives, plugins,
// or combinations fail closed with structured diagnostics rather than silently
// dropping behavior.
package translator

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/hurricane1026/Rut/helpers/kong/pkg/model"
)

const (
	// DefaultHashSeed is a deterministic non-zero 32-char lowercase hex seed
	// used when a Kong upstream selects consistent-hashing.
	DefaultHashSeed = "0123456789abcdef0123456789abcdef"

	// MaxStaticUpstreamBackends matches Rut's K017 static IPv4 backend limit.
	MaxStaticUpstreamBackends = 16
	// MaxUpstreams matches Rut's compiler upstream limit.
	MaxUpstreams = 32
	// MaxRoutes matches Rut's K015 compiler route limit.
	MaxRoutes = 128
	// MaxResponseHeaderEffects matches Rut's HirTerminator::kMaxHeaders limit
	// on response-phase chain after helpers.
	MaxResponseHeaderEffects = 16
	// MaxRouteLocals matches Rut's HirRoute::kMaxLocals limit on top-level
	// bindings and straight-line request header mutations per route.
	MaxRouteLocals = 16
	// MaxRouteGuards matches Rut's HirRoute::kMaxGuards limit on top-level
	// guard / guard let statements per route.
	MaxRouteGuards = 8
	// MaxFunctions matches Rut's HirModule::kMaxFunctions limit on total
	// top-level helper functions emitted into a single .rut module.
	MaxFunctions = 320
	// MaxLocalResponseBodyBytes matches Rut's kMaxStrictLocalResponseBodyLen
	// limit on decoded local response body bytes (include/rut/common/strict_local_response.h).
	MaxLocalResponseBodyBytes = 4096
	// MaxRouteStatements matches Rut's AstLimits::max_route_statements limit
	// on top-level statements inside a single route body (include/rut/compiler/ast.h).
	MaxRouteStatements = 20
	// MaxModuleTokens matches Rut's LexedTokens::kMaxTokens limit on total
	// lexed tokens per .rut module including the trailing EOF token (include/rut/compiler/lexer.h).
	MaxModuleTokens = 6144
	// MaxTopLevelItems matches Rut's AstLimits::max_items limit on total
	// top-level declarations per .rut file (include/rut/compiler/ast.h).
	MaxTopLevelItems = 256
	// MaxTargetTransformPrefixBytes matches Rut's kMaxForwardTargetTransformPrefixLen
	// limit on strip_prefix and replace_prefix bytes (include/rut/common/forward_target_transform.h).
	MaxTargetTransformPrefixBytes = 128
	// MaxTargetTransforms matches Rut's kMaxForwardTargetTransforms limit on
	// distinct interned target_transform entries per module (include/rut/common/forward_target_transform.h).
	MaxTargetTransforms = 16
	// MaxTargetTransformStorageBytes matches Rut's kForwardTargetTransformBytes limit
	// on shared strip_prefix + replace_prefix storage across distinct entries (include/rut/common/forward_target_transform.h).
	MaxTargetTransformStorageBytes = 2048
	// MaxRoutePatternBytes matches Rut's strict bound RouteEntry::kMaxPathLen - 1
	// enforced by register_verified_jit_routes (include/rut/runtime/compile_to_config.h).
	MaxRoutePatternBytes = 127
	// MaxHostScopes matches Rut's RouteConfig::kMaxHostScopes limit on distinct
	// non-empty @host scopes (include/rut/runtime/route_table.h).
	MaxHostScopes = 16
)

// Options controls translation output details.
type Options struct {
	// ListenAddr, when non-empty, emits a top-level `listen <addr>` directive.
	ListenAddr string
	// HashSeed overrides DefaultHashSeed for consistent-hashing upstreams.
	HashSeed string
	// AllowSegmentPrefixPaths allows non-root paths without a trailing '/'
	// (Kong uses byte-prefix matching; Rut normalizes trailing slashes and uses
	// segment-prefix matching).
	AllowSegmentPrefixPaths bool
	// AllowGcraRateLimiting allows lowering Kong rate-limiting plugins to Rut's
	// continuous GCRA @rateLimit instead of Kong's calendar-aligned fixed window.
	AllowGcraRateLimiting bool
	// AllowHeaderOnlyHideCredentials allows key-auth hide_credentials=true even
	// though Rut can only strip request headers and cannot scrub redundant query
	// parameters (Kong also calls clear_query_arg when key_in_query is false).
	AllowHeaderOnlyHideCredentials bool
	// AllowBroadProxyCache allows lowering Kong proxy-cache plugins even though
	// Rut @cache does not enforce Kong's default content_type restriction
	// (["text/plain", "application/json"]).
	AllowBroadProxyCache bool
	// AllowFirstHeaderMatch allows lowering route header predicates using Rut
	// req.header (which only inspects the first occurrence, whereas Kong checks
	// every repeated header field).
	AllowFirstHeaderMatch bool
	// AllowDefaultServiceTimeouts allows services that omit read_timeout
	// (Kong 3.9.1 defaults to 60000ms, while Rut defaults upstream_timeout to
	// 30000ms).
	AllowDefaultServiceTimeouts bool
}

// Diagnostic describes a fail-closed validation or translation error.
type Diagnostic struct {
	Location string `json:"location"`
	Code     string `json:"code"`
	Message  string `json:"message"`
}

func (d Diagnostic) Error() string {
	return fmt.Sprintf("%s [%s]: %s", d.Location, d.Code, d.Message)
}

// Result holds the generated Rut source and structured translation summary.
type Result struct {
	RutSource     string            `json:"rut_source"`
	Upstreams     []string          `json:"upstreams"`
	RoutesEmitted int               `json:"routes_emitted"`
	PluginsUsed   []string          `json:"plugins_used"`
	Diagnostics   []Diagnostic      `json:"diagnostics,omitempty"`
	Warnings      []string          `json:"warnings,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

type resolvedUpstream struct {
	ident        string
	kongName     string
	singleHost   string
	singlePort   int
	backends     []weightedBackend
	algorithm    string // "round-robin" or "consistent-hashing"
	hashOn       string // "", "header", "ip"
	hashOnHeader string
	hostHeader   string
	dynamicHost  bool
}

type weightedBackend struct {
	addr   string
	weight int
}

type headerKV struct {
	name  string
	value string
}

type parsedRequestTransformer struct {
	remove  []string
	replace []headerKV
	add     []headerKV
	append  []headerKV
}

type parsedResponseTransformer struct {
	remove  []string
	replace []headerKV
	add     []headerKV
	append  []headerKV
}

type effectivePlugins struct {
	requestTransformer  *parsedRequestTransformer
	responseTransformer *parsedResponseTransformer
	requestTermination  *model.RequestTerminationConfig
	keyAuth             *model.KeyAuthConfig
	acl                 *model.ACLConfig
	ipRestriction       *model.IPRestrictionConfig
	rateLimiting        *model.RateLimitingConfig
	cors                *model.CORSConfig
	proxyCache          *model.ProxyCacheConfig
	correlationID       *model.CorrelationIDConfig
}

type consumerEntry struct {
	username  string
	customID  string
	keys      []string
	groups    map[string]bool
	groupList []string
}

// Translate validates cfg and emits deterministic Rut source code.
// Any unsupported entity, plugin, or option returns an error with Diagnostics.
func Translate(cfg *model.Config, opts Options) (*Result, error) {
	if cfg == nil {
		return nil, Diagnostic{Location: "config", Code: "INVALID_CONFIG", Message: "config is nil"}
	}
	res := &Result{
		Metadata: map[string]string{},
	}
	var diags []Diagnostic
	addDiag := func(loc, code, msg string) {
		diags = append(diags, Diagnostic{Location: loc, Code: code, Message: msg})
	}

	if cfg.FormatVersion != "3.0" {
		addDiag("_format_version", "UNSUPPORTED_FORMAT_VERSION",
			fmt.Sprintf("unsupported Kong _format_version %q (only \"3.0\" is supported; legacy 1.1/2.1 path migration is not implemented)", cfg.FormatVersion))
	}

	hashSeed := opts.HashSeed
	if hashSeed == "" {
		hashSeed = DefaultHashSeed
	}
	if !isValidHexSeed(hashSeed) {
		addDiag("options.hash_seed", "INVALID_HASH_SEED",
			"hash_seed must be a non-zero 32-character lowercase hex string")
	}

	// 1. Parse Kong consumers (for key-auth and acl).
	consumers := make([]consumerEntry, 0, len(cfg.Consumers))
	consumerByName := make(map[string]consumerEntry, len(cfg.Consumers))
	for i, c := range cfg.Consumers {
		loc := fmt.Sprintf("consumers[%d]", i)
		if strings.TrimSpace(c.Username) == "" {
			addDiag(loc, "MISSING_USERNAME", "consumer username must be non-empty")
			continue
		}
		if _, dup := consumerByName[c.Username]; dup {
			addDiag(loc, "DUPLICATE_CONSUMER", fmt.Sprintf("duplicate consumer username %q", c.Username))
			continue
		}
		entry := consumerEntry{
			username: c.Username,
			customID: c.CustomID,
			groups:   make(map[string]bool, len(c.ACLs)),
		}
		for j, k := range c.KeyAuthCredentials {
			if k.Key == "" {
				addDiag(fmt.Sprintf("%s.keyauth_credentials[%d]", loc, j), "EMPTY_KEY", "key-auth key must be non-empty")
				continue
			}
			entry.keys = append(entry.keys, k.Key)
		}
		for j, a := range c.ACLs {
			if a.Group == "" {
				addDiag(fmt.Sprintf("%s.acls[%d]", loc, j), "EMPTY_GROUP", "ACL group must be non-empty")
				continue
			}
			if !entry.groups[a.Group] {
				entry.groups[a.Group] = true
				entry.groupList = append(entry.groupList, a.Group)
			}
		}
		consumers = append(consumers, entry)
		consumerByName[c.Username] = entry
	}

	// 2. Parse Kong Upstreams.
	kongUpstreams := make(map[string]*resolvedUpstream, len(cfg.Upstreams))
	usedIdents := make(map[string]bool)
	for i, u := range cfg.Upstreams {
		loc := fmt.Sprintf("upstreams[%d]", i)
		if strings.TrimSpace(u.Name) == "" {
			addDiag(loc, "MISSING_NAME", "upstream name must be non-empty")
			continue
		}
		if _, dup := kongUpstreams[u.Name]; dup {
			addDiag(loc, "DUPLICATE_UPSTREAM", fmt.Sprintf("duplicate upstream %q", u.Name))
			continue
		}
		algo := u.Algorithm
		if algo == "" {
			algo = "round-robin"
		}
		if algo != "round-robin" && algo != "consistent-hashing" {
			addDiag(loc+".algorithm", "UNSUPPORTED_ALGORITHM",
				fmt.Sprintf("unsupported upstream algorithm %q (supported: round-robin, consistent-hashing)", algo))
			continue
		}
		hashOn := u.HashOn
		if algo == "consistent-hashing" {
			if hashOn == "" {
				hashOn = "header"
			}
			if hashOn != "header" && hashOn != "ip" {
				addDiag(loc+".hash_on", "UNSUPPORTED_HASH_ON",
					fmt.Sprintf("unsupported hash_on %q for consistent-hashing (supported: header, ip)", hashOn))
				continue
			}
			if hashOn == "header" && strings.TrimSpace(u.HashOnHeader) == "" {
				addDiag(loc+".hash_on_header", "MISSING_HASH_HEADER",
					"consistent-hashing with hash_on=header requires hash_on_header")
				continue
			}
			if u.HashFallback != "" && u.HashFallback != "none" {
				addDiag(loc+".hash_fallback", "UNSUPPORTED_HASH_FALLBACK",
					fmt.Sprintf("unsupported hash_fallback %q for upstream %q (only none or omitted supported)", u.HashFallback, u.Name))
				continue
			}
		} else if hashOn != "" && hashOn != "none" {
			addDiag(loc+".hash_on", "UNSUPPORTED_HASH_ON",
				fmt.Sprintf("hash_on=%q is only supported with algorithm=consistent-hashing", hashOn))
			continue
		}
		if len(u.Targets) == 0 {
			addDiag(loc+".targets", "EMPTY_TARGETS", fmt.Sprintf("upstream %q has no targets", u.Name))
			continue
		}
		if len(u.Targets) > MaxStaticUpstreamBackends {
			addDiag(loc+".targets", "TOO_MANY_TARGETS",
				fmt.Sprintf("upstream %q has %d targets (max %d)", u.Name, len(u.Targets), MaxStaticUpstreamBackends))
			continue
		}
		var backends []weightedBackend
		positiveCount := 0
		activeAuthorities := make(map[string]bool)
		singleActiveAuthority := ""
		activePorts := make(map[int]bool)
		singleActivePort := 0
		for j, t := range u.Targets {
			tloc := fmt.Sprintf("%s.targets[%d]", loc, j)
			host, port, err := parseHostPort(t.Target)
			if err != nil {
				addDiag(tloc, "INVALID_TARGET", err.Error())
				continue
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				addDiag(tloc, "NON_LITERAL_IP_TARGET",
					fmt.Sprintf("target %q must use a literal IPv4 address for static Rut upstream", t.Target))
				continue
			}
			if !addr.Is4() {
				addDiag(tloc, "UNSUPPORTED_IPV6_ENDPOINT",
					fmt.Sprintf("target %q uses IPv6 address %q; static Rut upstreams support IPv4 only", t.Target, host))
				continue
			}
			weight := 100
			if t.Weight != nil {
				weight = *t.Weight
			}
			if weight < 0 || weight > 65535 {
				addDiag(tloc+".weight", "INVALID_WEIGHT",
					fmt.Sprintf("target weight %d out of range [0, 65535]", weight))
				continue
			}
			if weight > 0 {
				positiveCount++
				auth := host
				if port != 80 {
					auth = net.JoinHostPort(host, strconv.Itoa(port))
				}
				activeAuthorities[auth] = true
				singleActiveAuthority = auth
				activePorts[port] = true
				singleActivePort = port
			}
			backends = append(backends, weightedBackend{
				addr:   fmt.Sprintf("%s:%d", host, port),
				weight: weight,
			})
		}
		if positiveCount == 0 && len(backends) > 0 {
			addDiag(loc+".targets", "ALL_ZERO_WEIGHT",
				fmt.Sprintf("upstream %q has no target with positive weight", u.Name))
			continue
		}
		upHostHeader := u.HostHeader
		dynamicHost := false
		if upHostHeader == "" {
			if len(activeAuthorities) == 1 {
				upHostHeader = singleActiveAuthority
			} else if len(activeAuthorities) > 1 {
				dynamicHost = true
			}
		} else {
			// When host_header omits a port, Kong appends the selected backend's
			// non-default port (kong/runloop/balancer/init.lua:405-418).
			if _, _, err := net.SplitHostPort(upHostHeader); err != nil {
				if len(activePorts) == 1 {
					if singleActivePort != 80 {
						upHostHeader = net.JoinHostPort(upHostHeader, strconv.Itoa(singleActivePort))
					}
				} else if len(activePorts) > 1 {
					dynamicHost = true
				}
			}
		}
		ident := allocateIdent("up_"+u.Name, usedIdents)
		kongUpstreams[u.Name] = &resolvedUpstream{
			ident:        ident,
			kongName:     u.Name,
			backends:     backends,
			algorithm:    algo,
			hashOn:       hashOn,
			hashOnHeader: u.HashOnHeader,
			hostHeader:   upHostHeader,
			dynamicHost:  dynamicHost,
		}
	}

	// 3. Validate global plugins (disabled entries are ignored per Kong 3.9.1
	// plugins_iterator.lua so they do not suppress enabled ancestors).
	globalPlugins := make(map[string]model.Plugin)
	globalRateLimitScope := ""
	for i, p := range cfg.Plugins {
		loc := fmt.Sprintf("plugins[%d]", i)
		if !validatePlugin(p, loc, addDiag) {
			continue
		}
		if p.Enabled != nil && !*p.Enabled {
			continue
		}
		globalPlugins[p.Name] = p
		if p.Name == "rate-limiting" {
			globalRateLimitScope = "global"
		}
	}

	// 4. Parse Services & collect emitted upstreams and route specs.
	type routeSpec struct {
		serviceName       string
		serviceHostHeader string
		servicePath       string
		upstream          *resolvedUpstream
		route             model.Route
		routeLoc          string
		plugins           effectivePlugins
		rateLimitScope    string
		effectiveNames    []string
		stripPath         bool
		preserveHost      bool
		hasOriginalPaths  bool
	}

	var emittedUpstreams []*resolvedUpstream
	emittedUpstreamSeen := make(map[string]bool)
	var routeSpecs []routeSpec
	pluginsUsedSet := make(map[string]bool)

	for i, svc := range cfg.Services {
		sloc := fmt.Sprintf("services[%d]", i)
		if strings.TrimSpace(svc.Name) == "" {
			addDiag(sloc, "MISSING_NAME", "service name must be non-empty")
			continue
		}
		proto, host, port, svcPath, err := resolveServiceEndpoint(svc)
		if err != nil {
			addDiag(sloc, "INVALID_SERVICE_ENDPOINT", err.Error())
			continue
		}
		if proto != "http" {
			addDiag(sloc+".protocol", "UNSUPPORTED_PROTOCOL",
				fmt.Sprintf("service %q uses protocol %q (translator currently supports http)", svc.Name, proto))
			continue
		}
		transportUnsupported := false
		if svc.ConnectTimeout != nil {
			addDiag(sloc+".connect_timeout", "UNSUPPORTED_SERVICE_TRANSPORT_OPTION",
				fmt.Sprintf("service %q connect_timeout=%d is not supported by the translator", svc.Name, *svc.ConnectTimeout))
			transportUnsupported = true
		}
		if svc.ReadTimeout == nil {
			if !opts.AllowDefaultServiceTimeouts {
				addDiag(sloc+".read_timeout", "UNSUPPORTED_SERVICE_TIMEOUT",
					fmt.Sprintf("service %q omits read_timeout (Kong 3.9.1 defaults to 60000ms, while Rut defaults upstream_timeout to 30000ms); set read_timeout: 30000 or pass --allow-default-service-timeouts / Options{AllowDefaultServiceTimeouts: true}", svc.Name))
				transportUnsupported = true
			}
		} else if *svc.ReadTimeout != 30000 {
			addDiag(sloc+".read_timeout", "UNSUPPORTED_SERVICE_TRANSPORT_OPTION",
				fmt.Sprintf("service %q read_timeout=%d is not supported by the translator (Rut defaults upstream_timeout to 30000ms)", svc.Name, *svc.ReadTimeout))
			transportUnsupported = true
		}
		if svc.WriteTimeout != nil {
			addDiag(sloc+".write_timeout", "UNSUPPORTED_SERVICE_TRANSPORT_OPTION",
				fmt.Sprintf("service %q write_timeout=%d is not supported by the translator", svc.Name, *svc.WriteTimeout))
			transportUnsupported = true
		}
		if svc.Retries != nil {
			addDiag(sloc+".retries", "UNSUPPORTED_SERVICE_TRANSPORT_OPTION",
				fmt.Sprintf("service %q retries=%d is not supported by the translator", svc.Name, *svc.Retries))
			transportUnsupported = true
		}
		if transportUnsupported {
			continue
		}
		svcHostHeader := host
		if port != 80 {
			svcHostHeader = net.JoinHostPort(host, strconv.Itoa(port))
		}
		var up *resolvedUpstream
		if ku, ok := kongUpstreams[host]; ok {
			up = ku
			svcHostHeader = ku.hostHeader
			if !emittedUpstreamSeen[up.ident] {
				emittedUpstreams = append(emittedUpstreams, up)
				emittedUpstreamSeen[up.ident] = true
			}
		} else {
			addr, err := netip.ParseAddr(host)
			if err != nil {
				addDiag(sloc+".host", "UNRESOLVED_HOST",
					fmt.Sprintf("service %q host %q is neither a declared Kong upstream nor a literal IP address", svc.Name, host))
				continue
			}
			if !addr.Is4() {
				addDiag(sloc+".host", "UNSUPPORTED_IPV6_ENDPOINT",
					fmt.Sprintf("service %q uses IPv6 address %q; static Rut upstreams support IPv4 only", svc.Name, host))
				continue
			}
			ident := allocateIdent("svc_"+svc.Name, usedIdents)
			up = &resolvedUpstream{
				ident:      ident,
				kongName:   svc.Name,
				singleHost: host,
				singlePort: port,
				algorithm:  "round-robin",
			}
			emittedUpstreams = append(emittedUpstreams, up)
			emittedUpstreamSeen[up.ident] = true
		}

		// Merge global + service plugins.
		svcPlugins := make(map[string]model.Plugin, len(globalPlugins))
		for k, v := range globalPlugins {
			svcPlugins[k] = v
		}
		svcRateLimitScope := globalRateLimitScope
		for j, p := range svc.Plugins {
			ploc := fmt.Sprintf("%s.plugins[%d]", sloc, j)
			if !validatePlugin(p, ploc, addDiag) {
				continue
			}
			if p.Enabled != nil && !*p.Enabled {
				continue
			}
			svcPlugins[p.Name] = p
			if p.Name == "rate-limiting" {
				svcRateLimitScope = fmt.Sprintf("service:%d:%s", i, svc.Name)
			}
		}

		for j, rt := range svc.Routes {
			rloc := fmt.Sprintf("%s.routes[%d]", sloc, j)
			if rt.Name == "" {
				rt.Name = fmt.Sprintf("%s_route_%d", svc.Name, j)
			}
			for _, protoName := range rt.Protocols {
				if protoName != "http" && protoName != "https" {
					addDiag(rloc+".protocols", "UNSUPPORTED_ROUTE_PROTOCOL",
						fmt.Sprintf("route %q has unsupported protocol %q", rt.Name, protoName))
				}
			}
			for _, m := range rt.Methods {
				methodUpper := strings.ToUpper(strings.TrimSpace(m))
				if !isSupportedRutRouteMethod(methodUpper) {
					addDiag(rloc+".methods", "UNSUPPORTED_ROUTE_METHOD",
						fmt.Sprintf("route %q method %q is not supported by Rut route syntax (supported: GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS)", rt.Name, m))
				}
			}
			for _, h := range rt.Hosts {
				if !isValidRutRouteHost(h) {
					addDiag(rloc+".hosts", "UNSUPPORTED_ROUTE_HOST_PATTERN",
						fmt.Sprintf("route %q host %q is not a valid Rut @host pattern (port-qualified hosts and invalid characters are unsupported)", rt.Name, h))
				}
			}
			if rt.PathHandling != "" && rt.PathHandling != "v0" {
				addDiag(rloc+".path_handling", "UNSUPPORTED_PATH_HANDLING",
					fmt.Sprintf("route %q path_handling %q unsupported (only v0 supported)", rt.Name, rt.PathHandling))
			}
			if hasHeaderPredicate(rt.Headers) && !opts.AllowFirstHeaderMatch {
				addDiag(rloc+".headers", "UNSUPPORTED_MULTI_VALUE_HEADER_PREDICATE",
					fmt.Sprintf("route %q uses header predicates, but Rut req.header only inspects the first occurrence while Kong checks all repeated header fields; pass --allow-first-header-match / Options{AllowFirstHeaderMatch: true} to opt in", rt.Name))
			}
			for _, p := range rt.Paths {
				if pathHasRutCaptureSyntax(p) {
					addDiag(rloc+".paths", "UNSUPPORTED_CAPTURE_LIKE_LITERAL_PATH",
						fmt.Sprintf("route %q path %q contains a segment starting with ':' or '*', which Rut interprets as a dynamic capture/wildcard rather than Kong's literal path bytes", rt.Name, p))
				}
			}
			if !opts.AllowSegmentPrefixPaths {
				for _, p := range rt.Paths {
					if strings.HasPrefix(p, "/") && p != "/" {
						addDiag(rloc+".paths", "UNSUPPORTED_BYTE_PREFIX_PATH",
							fmt.Sprintf("route %q path %q uses Kong byte-prefix matching, whereas Rut normalizes trailing slashes and uses segment-prefix matching; pass --allow-segment-prefix-paths / Options{AllowSegmentPrefixPaths: true} to opt in", rt.Name, p))
					}
				}
			}
			if len(rt.Headers) > 0 {
				hdrNames := make([]string, 0, len(rt.Headers))
				for hn := range rt.Headers {
					hdrNames = append(hdrNames, hn)
				}
				sort.Strings(hdrNames)
				for _, hn := range hdrNames {
					vals := rt.Headers[hn]
					if len(vals) == 1 && strings.HasPrefix(vals[0], "~*") {
						addDiag(rloc+".headers", "UNSUPPORTED_REGEX_HEADER_PREDICATE",
							fmt.Sprintf("route %q header %q uses Kong regex predicate %q, which is unsupported in Rut route guards", rt.Name, hn, vals[0]))
					}
				}
			}
			// Merge service + route plugins (route overrides service overrides global).
			merged := make(map[string]model.Plugin, len(svcPlugins))
			for k, v := range svcPlugins {
				merged[k] = v
			}
			rtRateLimitScope := svcRateLimitScope
			for k, p := range rt.Plugins {
				ploc := fmt.Sprintf("%s.plugins[%d]", rloc, k)
				if !validatePlugin(p, ploc, addDiag) {
					continue
				}
				if p.Enabled != nil && !*p.Enabled {
					continue
				}
				merged[p.Name] = p
				if p.Name == "rate-limiting" {
					rtRateLimitScope = fmt.Sprintf("route:%d:%d:%s", i, j, rt.Name)
				}
			}

			eff, names := parseEffectivePlugins(merged, rloc, consumerByName, addDiag)
			for _, n := range names {
				pluginsUsedSet[n] = true
			}
			// Validate ACL requires key-auth.
			if eff.acl != nil && eff.keyAuth == nil {
				addDiag(rloc+".plugins.acl", "ACL_REQUIRES_AUTH",
					fmt.Sprintf("route %q enables acl without key-auth", rt.Name))
			}
			// Validate key-auth has at least one consumer or anonymous fallback.
			if eff.keyAuth != nil && len(consumers) == 0 && eff.keyAuth.Anonymous == "" {
				addDiag(rloc+".plugins.key-auth", "NO_CONSUMERS",
					fmt.Sprintf("route %q enables key-auth but no consumers are defined", rt.Name))
			}

			stripPath := true
			if rt.StripPath != nil {
				stripPath = *rt.StripPath
			}
			preserveHost := false
			if rt.PreserveHost != nil {
				preserveHost = *rt.PreserveHost
			}
			if !preserveHost && eff.proxyCache != nil && eff.requestTermination == nil {
				addDiag(rloc+".preserve_host", "UNSUPPORTED_PRESERVE_HOST",
					fmt.Sprintf("route %q sets preserve_host=false (default) with proxy-cache, which would emit req.set(\"Host\", ...) and bypass Rut @cache; set preserve_host: true", rt.Name))
			}
			hasGetMethod := len(rt.Methods) == 0
			for _, rm := range rt.Methods {
				if strings.EqualFold(rm, "GET") {
					hasGetMethod = true
					break
				}
			}
			if hasGetMethod && eff.proxyCache != nil && eff.requestTermination == nil {
				mutSource := ""
				switch {
				case eff.keyAuth != nil:
					mutSource = "key-auth"
				case eff.correlationID != nil:
					mutSource = "correlation-id"
				case eff.requestTransformer != nil && countRequestTransformerEffects(eff.requestTransformer, requestTransformerOverwritten(eff.requestTransformer)) > 0:
					mutSource = "request-transformer"
				}
				if mutSource != "" {
					addDiag(rloc+".plugins.proxy-cache", "UNSUPPORTED_CACHE_WITH_REQUEST_MUTATION",
						fmt.Sprintf("route %q combines proxy-cache with %s request-header mutations, which unconditionally bypass Rut @cache (http_cache_lookup returns Bypass when req_header_override_count != 0)", rt.Name, mutSource))
				}
			}
			if !preserveHost && eff.requestTermination == nil && up.dynamicHost {
				addDiag(rloc+".preserve_host", "UNSUPPORTED_DYNAMIC_UPSTREAM_HOST_HEADER",
					fmt.Sprintf("route %q sets preserve_host=false (default) against multi-target upstream %q whose Host authority varies across active backends (missing host_header or differing target ports without an explicit port); Kong derives Host from the selected backend target, which cannot be represented statically in Rut", rt.Name, up.kongName))
			}
			if eff.rateLimiting != nil && !opts.AllowGcraRateLimiting {
				addDiag(rloc+".plugins.rate-limiting", "UNSUPPORTED_RATE_LIMIT_ALGORITHM",
					fmt.Sprintf("route %q uses rate-limiting, but Rut @rateLimit uses continuous GCRA token replenishment instead of Kong calendar-aligned fixed-window counters; pass --allow-gcra-rate-limiting / Options{AllowGcraRateLimiting: true} to opt in", rt.Name))
			}
			if eff.rateLimiting != nil {
				if blocker := rateLimitPreGuardBlocker(rt, eff); blocker != "" {
					addDiag(rloc+".plugins.rate-limiting", "UNSUPPORTED_RATE_LIMIT_PRE_GUARD_ORDER",
						fmt.Sprintf("route %q combines rate-limiting with %s; Rut @rateLimit meters requests before handler guards run, whereas Kong evaluates %s before rate-limiting", rt.Name, blocker, blocker))
				}
			}
			if eff.keyAuth != nil && eff.keyAuth.HideCredentials && !opts.AllowHeaderOnlyHideCredentials {
				addDiag(rloc+".plugins.key-auth.hide_credentials", "UNSUPPORTED_HIDE_CREDENTIALS_QUERY_SCRUB",
					fmt.Sprintf("route %q sets key-auth hide_credentials=true, but Rut cannot scrub redundant query-string credentials (Kong calls clear_query_arg even when key_in_query is false); pass --allow-header-only-hide-credentials / Options{AllowHeaderOnlyHideCredentials: true} to accept header-only scrubbing", rt.Name))
			}
			if eff.proxyCache != nil && !opts.AllowBroadProxyCache {
				addDiag(rloc+".plugins.proxy-cache", "UNSUPPORTED_PROXY_CACHE_CONTENT_TYPE_FILTER",
					fmt.Sprintf("route %q uses proxy-cache, but Kong defaults content_type to [\"text/plain\", \"application/json\"] and response_code to [200, 301, 404], whereas Rut @cache does not restrict caching by Content-Type; pass --allow-broad-proxy-cache / Options{AllowBroadProxyCache: true} to opt in", rt.Name))
			}
			if eff.correlationID != nil && eff.keyAuth != nil && eff.requestTermination == nil {
				cidHdr := eff.correlationID.HeaderName
				if cidHdr == "" {
					cidHdr = "Kong-Request-ID"
				}
				if isAuthOwnedOrKeyHeader(cidHdr, eff.keyAuth) {
					addDiag(rloc+".plugins.correlation-id.header_name", "UNSUPPORTED_CORRELATION_ID_AUTH_HEADER_CONFLICT",
						fmt.Sprintf("route %q correlation-id header_name %q conflicts with key-auth/acl header handling", rt.Name, cidHdr))
				}
			}
			if up.algorithm == "consistent-hashing" && up.hashOn == "header" && eff.requestTermination == nil {
				if source := mutatedHashHeaderSource(up.hashOnHeader, eff, preserveHost); source != "" {
					addDiag(rloc, "UNSUPPORTED_MUTATED_HASH_HEADER",
						fmt.Sprintf("route %q mutates upstream hash_on_header %q via %s; Rut consistentHash reads the original incoming header before mutations", rt.Name, up.hashOnHeader, source))
				}
			}
			if eff.cors != nil && routeAcceptsOptions(rt) {
				addDiag(rloc+".plugins.cors", "UNSUPPORTED_CORS_WITH_OPTIONS_METHOD",
					fmt.Sprintf("route %q enables cors while accepting OPTIONS requests; ordinary non-preflight OPTIONS handling cannot be preserved alongside preflight short-circuiting", rt.Name))
			}

			routeSpecs = append(routeSpecs, routeSpec{
				serviceName:       svc.Name,
				serviceHostHeader: svcHostHeader,
				servicePath:       svcPath,
				upstream:          up,
				route:             rt,
				routeLoc:          rloc,
				plugins:           eff,
				rateLimitScope:    rtRateLimitScope,
				effectiveNames:    names,
				stripPath:         stripPath,
				preserveHost:      preserveHost,
				hasOriginalPaths:  len(rt.Paths) > 0,
			})
		}
	}

	if len(emittedUpstreams) > MaxUpstreams {
		addDiag("upstreams", "TOO_MANY_UPSTREAMS",
			fmt.Sprintf("emitted %d upstreams (max %d)", len(emittedUpstreams), MaxUpstreams))
	}

	// Reject header-constrained routes that would shadow a broader fallback route,
	// because Rut selects routes by host/method/path before running header guards.
	expandRouteHosts := func(rt model.Route) []string {
		if len(rt.Hosts) == 0 {
			return []string{""}
		}
		return rt.Hosts
	}
	expandRoutePaths := func(rt model.Route) []string {
		if len(rt.Paths) == 0 {
			return []string{"/"}
		}
		return rt.Paths
	}
	expandRouteMethods := func(rs routeSpec) []string {
		if len(rs.route.Methods) == 0 {
			if rs.plugins.proxyCache != nil {
				return []string{"GET", ""}
			}
			return []string{""}
		}
		out := make([]string, len(rs.route.Methods))
		for i, m := range rs.route.Methods {
			out[i] = strings.ToUpper(m)
		}
		return out
	}
	rateLimitCounts := make(map[string]int)
	for _, rs := range routeSpecs {
		if rs.plugins.rateLimiting != nil {
			expandedCount := len(expandRouteHosts(rs.route)) * len(expandRouteMethods(rs)) * len(expandRoutePaths(rs.route))
			rateLimitCounts[rs.rateLimitScope] += expandedCount
		}
	}
	for _, rs := range routeSpecs {
		if rs.plugins.rateLimiting != nil && rateLimitCounts[rs.rateLimitScope] > 1 {
			addDiag(rs.routeLoc+".plugins.rate-limiting", "UNSUPPORTED_MULTI_ROUTE_RATE_LIMIT",
				fmt.Sprintf("route %q shares rate-limiting scope %q across %d emitted Rut routes; shared rate-limit budgets across multiple routes, hosts, methods, or paths are unsupported", rs.route.Name, rs.rateLimitScope, rateLimitCounts[rs.rateLimitScope]))
		}
		if rs.plugins.keyAuth != nil && rs.plugins.keyAuth.Anonymous != "" && rs.plugins.requestTermination == nil {
			if rs.plugins.correlationID != nil {
				addDiag(rs.routeLoc+".plugins.key-auth", "UNSUPPORTED_ANONYMOUS_KEY_AUTH_EFFECT_BUDGET",
					fmt.Sprintf("route %q combines anonymous key-auth marker restoration (X-Anonymous-Consumer, X-Anonymous) with correlation-id; Rut's 2-effect match arm limit cannot emit all three conditional/post-guard mutations", rs.route.Name))
			} else if requestTransformerTouchesHeader(rs.plugins.requestTransformer, "X-Anonymous") ||
				requestTransformerTouchesHeader(rs.plugins.requestTransformer, "X-Anonymous-Consumer") {
				addDiag(rs.routeLoc+".plugins.request-transformer", "UNSUPPORTED_ANONYMOUS_KEY_AUTH_EFFECT_BUDGET",
					fmt.Sprintf("route %q mutates X-Anonymous or X-Anonymous-Consumer alongside anonymous key-auth; Rut's 2-effect match arm limit cannot preserve post-auth transformer ordering for those headers", rs.route.Name))
			}
		}
		if rs.plugins.correlationID != nil && rs.plugins.requestTransformer != nil && rs.plugins.requestTermination == nil {
			cidHdr := rs.plugins.correlationID.HeaderName
			if cidHdr == "" {
				cidHdr = "Kong-Request-ID"
			}
			_, cidOps := splitRequestTransformerByHeader(rs.plugins.requestTransformer, cidHdr)
			if countRequestTransformerEffects(cidOps, requestTransformerOverwritten(rs.plugins.requestTransformer)) > 1 {
				addDiag(rs.routeLoc+".plugins.request-transformer", "UNSUPPORTED_CORRELATION_ID_EFFECT_BUDGET",
					fmt.Sprintf("route %q emits %d request-transformer effects targeting correlation-id header %q; Rut's 2-effect match arm limit allows at most 1 transformer effect after correlation-id",
						rs.route.Name, countRequestTransformerEffects(cidOps, requestTransformerOverwritten(rs.plugins.requestTransformer)), cidHdr))
			}
		}
	}
	// Reject pairs where Rut's selection (host specificity score mirroring
	// include/rut/common/route_host.h:route_host_match_score, then deeper
	// canonical path terminal, then method-specific pick_terminal) picks a route
	// that Kong's traditional router ranks below an overlapping route according
	// to criteria count and category-bit tie-breaker (headers > host > path > method).
	for i, rs := range routeSpecs {
		hasHdrA := hasHeaderPredicate(rs.route.Headers)
		for j, other := range routeSpecs {
			if i == j {
				continue
			}
			hasHdrB := hasHeaderPredicate(other.route.Headers)
			reported := false
			for _, hA := range expandRouteHosts(rs.route) {
				if reported {
					break
				}
				normHA := normalizeKongHost(hA)
				scoreA := kongHostScore(hA)
				for _, mA := range expandRouteMethods(rs) {
					if reported {
						break
					}
					for _, pA := range expandRoutePaths(rs.route) {
						if reported {
							break
						}
						canonA := canonicalRoutePath(pA)
						countA, maskA := kongCategoryScore(hasHdrA, normHA != "", rs.hasOriginalPaths, mA != "")
						for _, hB := range expandRouteHosts(other.route) {
							normHB := normalizeKongHost(hB)
							scoreB := kongHostScore(hB)
							if scoreA < scoreB || !hostsOverlap(hA, hB) {
								continue
							}
							for _, mB := range expandRouteMethods(other) {
								if mA != "" && mB != "" && mA != mB {
									continue
								}
								for _, pB := range expandRoutePaths(other.route) {
									if !pathsOverlap(pA, pB) {
										continue
									}
									canonB := canonicalRoutePath(pB)
									countB, maskB := kongCategoryScore(hasHdrB, normHB != "", other.hasOriginalPaths, mB != "")
									kongBOutranksA := countB > countA || (countB == countA && maskB > maskA)
									moreSpecificMethod := mB != "" && mA == ""
									longerPath := len(canonB) > len(canonA)
									extraHeaders := hasHdrB && !hasHdrA
									if scoreA > scoreB || normHA != normHB {
										if moreSpecificMethod || longerPath || extraHeaders || kongBOutranksA {
											addDiag(rs.routeLoc, "OVERLAPPING_HOST_PRECEDENCE_CONFLICT",
												fmt.Sprintf("route %q on (host=%q, method=%q, path=%q) wins Rut host-scope selection before overlapping route %q on (host=%q, method=%q, path=%q), which Kong can rank higher",
													rs.route.Name, hA, mA, pA, other.route.Name, hB, mB, pB))
											reported = true
											break
										}
									} else if len(canonA) > len(canonB) && (moreSpecificMethod || kongBOutranksA) {
										addDiag(rs.routeLoc, "OVERLAPPING_METHOD_PATH_PRECEDENCE_CONFLICT",
											fmt.Sprintf("route %q on (host=%q, method=%q, path=%q) wins Rut deeper-path selection before overlapping route %q on (host=%q, method=%q, path=%q), which Kong can rank higher",
												rs.route.Name, hA, mA, pA, other.route.Name, hB, mB, pB))
										reported = true
										break
									} else if len(canonA) == len(canonB) && mA != "" && mB == "" && kongBOutranksA {
										addDiag(rs.routeLoc, "OVERLAPPING_METHOD_PATH_PRECEDENCE_CONFLICT",
											fmt.Sprintf("route %q on (host=%q, method=%q, path=%q) wins Rut method-specific tie-break before overlapping route %q on (host=%q, method=%q, path=%q), which Kong ranks higher",
												rs.route.Name, hA, mA, pA, other.route.Name, hB, mB, pB))
										reported = true
										break
									}
								}
								if reported {
									break
								}
							}
							if reported {
								break
							}
						}
					}
				}
			}
		}
	}
	for i, rs := range routeSpecs {
		if !hasHeaderPredicate(rs.route.Headers) {
			continue
		}
		for j, other := range routeSpecs {
			if i == j {
				continue
			}
			reported := false
			for _, hA := range expandRouteHosts(rs.route) {
				if reported {
					break
				}
				for _, mA := range expandRouteMethods(rs) {
					if reported {
						break
					}
					for _, pA := range expandRoutePaths(rs.route) {
						if reported {
							break
						}
						for _, hB := range expandRouteHosts(other.route) {
							if !hostsOverlap(hA, hB) {
								continue
							}
							for _, mB := range expandRouteMethods(other) {
								if mB != "" && mA != "" && mB != mA {
									continue
								}
								for _, pB := range expandRoutePaths(other.route) {
									if hB == hA && mB == mA && pB == pA {
										continue
									}
									if routePathCovers(pB, pA) {
										addDiag(rs.routeLoc, "OVERLAPPING_HEADER_ROUTE",
											fmt.Sprintf("route %q has header predicates on (host=%q, method=%q, path=%q) which shadow broader fallback route %q on (host=%q, method=%q, path=%q)",
												rs.route.Name, hA, mA, pA, other.route.Name, hB, mB, pB))
										reported = true
										break
									}
								}
								if reported {
									break
								}
							}
							if reported {
								break
							}
						}
					}
				}
			}
		}
	}

	if len(diags) > 0 {
		res.Diagnostics = diags
		return res, diags[0]
	}

	// 5. Emit deterministic .rut source.
	var b strings.Builder
	b.WriteString("// Generated by rut-kong-translate from Kong DB-less configuration.\n")
	b.WriteString("// Do not edit manually; regenerate from the source Kong JSON.\n\n")

	topLevelItems := 0
	if opts.ListenAddr != "" {
		b.WriteString(fmt.Sprintf("listen %s\n\n", opts.ListenAddr))
		topLevelItems++
	}

	// Emit upstreams.
	for _, up := range emittedUpstreams {
		res.Upstreams = append(res.Upstreams, up.ident)
		if len(up.backends) > 0 {
			b.WriteString(fmt.Sprintf("upstream %s {\n    backends: [", up.ident))
			for idx, bk := range up.backends {
				if idx > 0 {
					b.WriteString(", ")
				}
				b.WriteString(fmt.Sprintf("%s: %d", formatRutStringLiteral(bk.addr), bk.weight))
			}
			b.WriteString("]\n}\n")
		} else {
			b.WriteString(fmt.Sprintf("upstream %s { host: %s, port: %d }\n",
				up.ident, formatRutStringLiteral(up.singleHost), up.singlePort))
		}
		topLevelItems++
	}
	if len(emittedUpstreams) > 0 {
		b.WriteString("\n")
	}

	// Emit helper functions for correlation-id / consistent-hashing / multi-key key-auth if needed.
	needsPickHelper := false
	needsPickPresentHelper := false
	for _, rs := range routeSpecs {
		if rs.plugins.correlationID != nil ||
			(rs.plugins.requestTermination == nil && rs.upstream != nil && rs.upstream.algorithm == "consistent-hashing" && rs.upstream.hashOn == "header") {
			needsPickHelper = true
		}
		if ka := rs.plugins.keyAuth; ka != nil && (ka.KeyInHeader == nil || *ka.KeyInHeader) && len(ka.KeyNames) > 1 {
			needsPickPresentHelper = true
		}
	}
	functionsEmitted := 0
	if needsPickHelper {
		b.WriteString("func kongPickNonEmpty(_ primary: str, _ fallback: str) -> str {\n")
		b.WriteString("    if primary != \"\" { primary } else { fallback }\n")
		b.WriteString("}\n\n")
		functionsEmitted++
		topLevelItems++
	}
	if needsPickPresentHelper {
		b.WriteString("func kongPickPresent(_ count: i32, _ primary: str, _ fallback: str) -> str {\n")
		b.WriteString("    if count != 0 { primary } else { fallback }\n")
		b.WriteString("}\n\n")
		functionsEmitted++
		topLevelItems++
	}

	type keyAuthHelpers struct {
		resolveUserFn   string
		resolveCustomFn string
		resolveGroupsFn string
		isAnonFn        string
	}
	routeKeyAuthHelpers := make([]keyAuthHelpers, len(routeSpecs))
	for i, rs := range routeSpecs {
		if rs.plugins.keyAuth == nil {
			continue
		}
		ka := rs.plugins.keyAuth
		userFn := allocateIdent("kongAuthUser_"+rs.route.Name, usedIdents)
		defaultUser := `""`
		if ka.Anonymous != "" {
			defaultUser = formatRutStringLiteral(ka.Anonymous)
		}
		userExpr := defaultUser
		isAnonExpr := "true"
		anyCustomID := false
		for ci := len(consumers) - 1; ci >= 0; ci-- {
			c := consumers[ci]
			if c.customID != "" {
				anyCustomID = true
			}
			for ki := len(c.keys) - 1; ki >= 0; ki-- {
				userExpr = fmt.Sprintf("if key == %s { %s } else { %s }", formatRutStringLiteral(c.keys[ki]), formatRutStringLiteral(c.username), userExpr)
				isAnonExpr = fmt.Sprintf("if key == %s { false } else { %s }", formatRutStringLiteral(c.keys[ki]), isAnonExpr)
			}
		}
		b.WriteString(fmt.Sprintf("func %s(_ key: str) -> str {\n    %s\n}\n", userFn, userExpr))
		functionsEmitted++
		topLevelItems++

		isAnonFn := ""
		if ka.Anonymous != "" {
			isAnonFn = allocateIdent("kongAuthIsAnonymous_"+rs.route.Name, usedIdents)
			b.WriteString(fmt.Sprintf("func %s(_ key: str) -> bool {\n    %s\n}\n", isAnonFn, isAnonExpr))
			functionsEmitted++
			topLevelItems++
		}

		customFn := ""
		if anyCustomID {
			customFn = allocateIdent("kongAuthCustomId_"+rs.route.Name, usedIdents)
			cidExpr := `""`
			for ci := len(consumers) - 1; ci >= 0; ci-- {
				c := consumers[ci]
				if c.customID != "" {
					cidExpr = fmt.Sprintf("if user == %s { %s } else { %s }", formatRutStringLiteral(c.username), formatRutStringLiteral(c.customID), cidExpr)
				}
			}
			b.WriteString(fmt.Sprintf("func %s(_ user: str) -> str {\n    %s\n}\n", customFn, cidExpr))
			functionsEmitted++
			topLevelItems++
		}
		groupsFn := ""
		if rs.plugins.acl != nil && !rs.plugins.acl.HideGroupsHeader {
			anyGroups := false
			for _, c := range consumers {
				if len(c.groupList) > 0 {
					anyGroups = true
					break
				}
			}
			if anyGroups {
				groupsFn = allocateIdent("kongAuthGroups_"+rs.route.Name, usedIdents)
				grpExpr := `""`
				for ci := len(consumers) - 1; ci >= 0; ci-- {
					c := consumers[ci]
					if len(c.groupList) > 0 {
						grpExpr = fmt.Sprintf("if user == %s { %s } else { %s }", formatRutStringLiteral(c.username), formatRutStringLiteral(strings.Join(c.groupList, ", ")), grpExpr)
					}
				}
				b.WriteString(fmt.Sprintf("func %s(_ user: str) -> str {\n    %s\n}\n", groupsFn, grpExpr))
				functionsEmitted++
				topLevelItems++
			}
		}
		b.WriteString("\n")
		routeKeyAuthHelpers[i] = keyAuthHelpers{
			resolveUserFn:   userFn,
			resolveCustomFn: customFn,
			resolveGroupsFn: groupsFn,
			isAnonFn:        isAnonFn,
		}
	}

	// Emit response-phase chains (for response-transformer and cors).
	// request-termination Content-Type is emitted directly on its response(...)
	// literal so earlier auth/policy rejections retain their own Content-Type.
	type chainBinding struct {
		chainName string
	}
	routeChains := make([]chainBinding, len(routeSpecs))
	for i, rs := range routeSpecs {
		needsAfter := rs.plugins.responseTransformer != nil || rs.plugins.cors != nil
		if !needsAfter {
			continue
		}
		totalEffects := countCORSAfterEffects(rs.plugins.cors) + countResponseTransformerEffects(rs.plugins.responseTransformer)
		if totalEffects > MaxResponseHeaderEffects {
			addDiag(rs.routeLoc, "UNSUPPORTED_RESPONSE_HEADER_EFFECT_BUDGET",
				fmt.Sprintf("route %q emits %d response-phase chain after header effects (max %d = HirTerminator::kMaxHeaders)",
					rs.route.Name, totalEffects, MaxResponseHeaderEffects))
			continue
		}
		fnName := allocateIdent("after_"+rs.route.Name, usedIdents)
		chainName := allocateIdent("chain_"+rs.route.Name, usedIdents)
		routeChains[i] = chainBinding{chainName: chainName}

		b.WriteString(fmt.Sprintf("func %s(_ req: i32, _ resp: Response) -> i32 {\n", fnName))
		functionsEmitted++
		topLevelItems++
		if rs.plugins.cors != nil {
			emitCORSAfterBody(&b, rs.plugins.cors)
		}
		if rs.plugins.responseTransformer != nil {
			emitResponseTransformerBody(&b, rs.plugins.responseTransformer)
		}
		b.WriteString("    0\n}\n")
		b.WriteString(fmt.Sprintf("chain %s { after %s(req, resp) }\n\n", chainName, fnName))
		topLevelItems++
	}

	// Track emitted (host, method, path) keys to detect collisions cleanly.
	type routeKey struct {
		host   string
		method string
		path   string
	}
	type corsPreflightPolicy struct {
		origin         string
		methods        string
		headers        string
		exposedHeaders string
		maxAge         int
		credentials    bool
		protocolGuard  string
	}
	makePreflightPolicy := func(cfg *model.CORSConfig, protoGuard string) corsPreflightPolicy {
		origin := "*"
		if len(cfg.Origins) > 0 {
			origin = cfg.Origins[0]
		}
		methods := "GET, HEAD, PUT, PATCH, POST, DELETE, OPTIONS"
		if len(cfg.Methods) > 0 {
			methods = strings.Join(cfg.Methods, ", ")
		}
		maxAge := cfg.MaxAge
		if maxAge < 0 {
			maxAge = 0
		}
		return corsPreflightPolicy{
			origin:         origin,
			methods:        methods,
			headers:        strings.Join(cfg.Headers, ", "),
			exposedHeaders: strings.Join(cfg.ExposedHeaders, ", "),
			maxAge:         maxAge,
			credentials:    cfg.Credentials,
			protocolGuard:  protoGuard,
		}
	}
	type preflightEntry struct {
		routeName string
		policy    corsPreflightPolicy
	}
	seenRouteKeys := make(map[routeKey]string)
	preflightPolicies := make(map[routeKey]preflightEntry)
	seenTargetTransforms := make(map[targetTransformSpec]bool)
	seenHostScopes := make(map[string]bool)
	targetTransformBytes := 0
	routesEmitted := 0

	// Sort routes deterministically: more specific paths first, then host/method/name.
	order := make([]int, len(routeSpecs))
	for i := range routeSpecs {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		ra, rb := routeSpecs[order[a]], routeSpecs[order[b]]
		pa, pb := firstPath(ra.route.Paths), firstPath(rb.route.Paths)
		if len(pa) != len(pb) {
			return len(pa) > len(pb)
		}
		if pa != pb {
			return pa < pb
		}
		return ra.route.Name < rb.route.Name
	})

	for _, idx := range order {
		rs := routeSpecs[idx]
		paths := expandRoutePaths(rs.route)
		hosts := expandRouteHosts(rs.route)
		methods := expandRouteMethods(rs)

		// If CORS is enabled, emit an explicit OPTIONS preflight route per (host, path)
		// gated on Origin + Access-Control-Request-Method.
		protocolGuard := routeProtocolGuard(rs.route.Protocols)
		if rs.plugins.cors != nil {
			curPolicy := makePreflightPolicy(rs.plugins.cors, protocolGuard)
			for _, h := range hosts {
				for _, p := range paths {
					if len(p) > MaxRoutePatternBytes {
						continue
					}
					rk := routeKey{host: h, method: "OPTIONS", path: canonicalRoutePath(p)}
					if prev, exists := preflightPolicies[rk]; exists {
						if prev.policy != curPolicy {
							addDiag(rs.routeLoc+".plugins.cors", "CONFLICTING_CORS_PREFLIGHT_POLICY",
								fmt.Sprintf("route %q conflicts with %q on OPTIONS preflight (host=%q, path=%q) with different CORS policy",
									rs.route.Name, prev.routeName, h, p))
						}
						continue
					}
					conflict := false
					for prevKey, prev := range preflightPolicies {
						if prevKey.path == rk.path && prevKey.host != rk.host && hostsOverlap(prevKey.host, rk.host) && prev.policy != curPolicy {
							addDiag(rs.routeLoc+".plugins.cors", "CONFLICTING_CORS_PREFLIGHT_POLICY",
								fmt.Sprintf("route %q conflicts with %q on overlapping OPTIONS preflight hosts (%q vs %q, path=%q) with different CORS policy",
									rs.route.Name, prev.routeName, h, prevKey.host, p))
							conflict = true
							break
						}
					}
					if conflict {
						continue
					}
					for otherIdx, other := range routeSpecs {
						if otherIdx == idx || !routeAcceptsOptions(other.route) {
							continue
						}
						for _, oh := range expandRouteHosts(other.route) {
							if !hostsOverlap(h, oh) {
								continue
							}
							for _, op := range expandRoutePaths(other.route) {
								if pathsOverlap(p, op) {
									addDiag(rs.routeLoc+".plugins.cors", "CONFLICTING_CORS_PREFLIGHT_OPTIONS_ROUTE",
										fmt.Sprintf("route %q synthetic CORS OPTIONS preflight (host=%q, path=%q) overlaps existing OPTIONS-accepting route %q (host=%q, path=%q)",
											rs.route.Name, h, p, other.route.Name, oh, op))
									conflict = true
									break
								}
							}
							if conflict {
								break
							}
						}
						if conflict {
							break
						}
					}
					if conflict {
						continue
					}
					if _, exists := seenRouteKeys[rk]; !exists {
						seenRouteKeys[rk] = rs.route.Name + "#cors-preflight"
						preflightPolicies[rk] = preflightEntry{routeName: rs.route.Name, policy: curPolicy}
						if h != "" {
							b.WriteString(fmt.Sprintf("@host(%s)\n", formatRutStringLiteral(h)))
							seenHostScopes[strings.ToLower(h)] = true
						}
						b.WriteString(fmt.Sprintf("route OPTIONS %s use chain %s {\n", formatRutStringLiteral(p), routeChains[idx].chainName))
						b.WriteString("    guard let norm_path = req.normalizedPath else { return 400 }\n")
						b.WriteString("    guard req.pathOnly == norm_path else { return 400 }\n")
						if protocolGuard != "" {
							b.WriteString("    " + protocolGuard + "\n")
						}
						b.WriteString("    guard req.header(\"Origin\").or(\"\") != \"\" && req.header(\"Access-Control-Request-Method\").or(\"\") != \"\" else { return 404 }\n")
						b.WriteString("    return 204\n}\n\n")
						routesEmitted++
						topLevelItems++
					}
				}
			}
		}

		for _, h := range hosts {
			for _, m := range methods {
				methodUpper := strings.ToUpper(m)
				for _, p := range paths {
					if !strings.HasPrefix(p, "/") {
						addDiag(rs.routeLoc+".paths", "INVALID_PATH",
							fmt.Sprintf("route %q path %q must start with '/'", rs.route.Name, p))
						continue
					}
					if len(p) > MaxRoutePatternBytes {
						addDiag(rs.routeLoc+".paths", "UNSUPPORTED_ROUTE_PATH_TOO_LONG",
							fmt.Sprintf("route %q path %q is %d bytes (max %d = RouteEntry::kMaxPathLen - 1)",
								rs.route.Name, p, len(p), MaxRoutePatternBytes))
						continue
					}
					var routeTransforms []targetTransformSpec
					if rs.plugins.requestTermination == nil {
						routeTransforms = collectForwardTargetTransforms(p, rs.servicePath, rs.stripPath)
						for _, tt := range routeTransforms {
							if !isValidTargetTransformPrefix(tt.stripPrefix, false) || !isValidTargetTransformPrefix(tt.replacePrefix, true) {
								addDiag(rs.routeLoc+".paths", "UNSUPPORTED_TARGET_TRANSFORM_PREFIX",
									fmt.Sprintf("route %q target_transform (strip_prefix=%q len=%d, replace_prefix=%q len=%d) is invalid or exceeds Rut's %d-byte limit (kMaxForwardTargetTransformPrefixLen)",
										rs.route.Name, tt.stripPrefix, len(tt.stripPrefix), tt.replacePrefix, len(tt.replacePrefix), MaxTargetTransformPrefixBytes))
							}
						}
					}
					rk := routeKey{host: h, method: methodUpper, path: canonicalRoutePath(p)}
					if prev, exists := seenRouteKeys[rk]; exists {
						addDiag(rs.routeLoc, "DUPLICATE_ROUTE_KEY",
							fmt.Sprintf("route %q collides with %q on (host=%q, method=%q, path=%q)",
								rs.route.Name, prev, h, methodUpper, p))
						continue
					}
					seenRouteKeys[rk] = rs.route.Name

					// Emit decorators.
					if h != "" {
						b.WriteString(fmt.Sprintf("@host(%s)\n", formatRutStringLiteral(h)))
						seenHostScopes[strings.ToLower(h)] = true
					}
					if rs.plugins.rateLimiting != nil {
						emitRateLimitDecorator(&b, rs.plugins.rateLimiting)
					}
					if rs.plugins.proxyCache != nil && methodUpper == "GET" {
						ttl := rs.plugins.proxyCache.CacheTTL
						if ttl <= 0 {
							ttl = 300
						}
						b.WriteString(fmt.Sprintf("@cache(ttl: %ds)\n", ttl))
					}

					// Emit route header.
					b.WriteString("route ")
					if methodUpper != "" {
						b.WriteString(methodUpper + " ")
					}
					b.WriteString(formatRutStringLiteral(p))
					if routeChains[idx].chainName != "" {
						b.WriteString(" use chain " + routeChains[idx].chainName)
					}
					b.WriteString(" {\n")
					routeLocals := 0
					routeGuards := 0
					routeStatements := 0
					checkRouteBudgets := func() {
						if routeLocals > MaxRouteLocals {
							addDiag(rs.routeLoc, "UNSUPPORTED_ROUTE_LOCAL_BUDGET",
								fmt.Sprintf("route %q requires %d HirLocals (max %d = HirRoute::kMaxLocals) across bindings, path/header guards, and pre-guard request mutations",
									rs.route.Name, routeLocals, MaxRouteLocals))
						}
						if routeGuards > MaxRouteGuards {
							addDiag(rs.routeLoc, "UNSUPPORTED_ROUTE_GUARD_BUDGET",
								fmt.Sprintf("route %q requires %d top-level guards (max %d = HirRoute::kMaxGuards) across path/protocol/header/ip/auth/correlation guards",
									rs.route.Name, routeGuards, MaxRouteGuards))
						}
						if routeStatements > MaxRouteStatements {
							addDiag(rs.routeLoc, "UNSUPPORTED_ROUTE_STATEMENT_BUDGET",
								fmt.Sprintf("route %q emits %d top-level statements (max %d = AstLimits::max_route_statements)",
									rs.route.Name, routeStatements, MaxRouteStatements))
						}
					}

					// 1. Read any headers needed before mutations/guards.
					if rs.plugins.keyAuth != nil {
						emitKeyAuthExtract(&b, rs.plugins.keyAuth, routeKeyAuthHelpers[idx].resolveUserFn)
						routeLocals++
						routeStatements++
					}

					// 2. Emit all pre-guard req.remove() and req.set() mutations (Rut compiler rule).
					// Mutations have no observable effect if a subsequent guard rejects.
					// Because Rut's req.set(k, v) replaces any existing header k, skip redundant
					// req.remove(k) calls when k is immediately overwritten by req.set(k, v).
					overwritten := requestTransformerOverwritten(rs.plugins.requestTransformer)
					var otherRequestOps, cidRequestOps *parsedRequestTransformer
					if rs.plugins.requestTransformer != nil {
						if rs.plugins.correlationID != nil {
							cidHdr := rs.plugins.correlationID.HeaderName
							if cidHdr == "" {
								cidHdr = "Kong-Request-ID"
							}
							otherRequestOps, cidRequestOps = splitRequestTransformerByHeader(rs.plugins.requestTransformer, cidHdr)
						} else {
							otherRequestOps = rs.plugins.requestTransformer
						}
					}
					if rs.plugins.requestTermination == nil {
						if !rs.preserveHost && !overwritten["host"] {
							b.WriteString(fmt.Sprintf("    req.set(\"Host\", %s)\n", formatRutStringLiteral(rs.serviceHostHeader)))
							routeLocals++
							routeStatements++
						}
						if rs.plugins.keyAuth != nil {
							if rs.plugins.keyAuth.HideCredentials {
								for _, kn := range rs.plugins.keyAuth.KeyNames {
									b.WriteString(fmt.Sprintf("    req.remove(%s)\n", formatRutStringLiteral(kn)))
									routeLocals++
									routeStatements++
								}
							}
							b.WriteString("    req.set(\"X-Consumer-Username\", auth_user)\n")
							routeLocals++
							routeStatements++
							if routeKeyAuthHelpers[idx].resolveCustomFn != "" {
								b.WriteString(fmt.Sprintf("    req.set(\"X-Consumer-Custom-ID\", %s(auth_user))\n",
									routeKeyAuthHelpers[idx].resolveCustomFn))
							} else {
								b.WriteString("    req.remove(\"X-Consumer-Custom-ID\")\n")
							}
							routeLocals++
							routeStatements++
							b.WriteString("    req.remove(\"X-Consumer-ID\")\n")
							b.WriteString("    req.remove(\"X-Credential-Identifier\")\n")
							b.WriteString("    req.remove(\"X-Anonymous\")\n")
							b.WriteString("    req.remove(\"X-Anonymous-Consumer\")\n")
							routeLocals += 4
							routeStatements += 4
							if routeKeyAuthHelpers[idx].resolveGroupsFn != "" {
								b.WriteString(fmt.Sprintf("    req.set(\"X-Consumer-Groups\", %s(auth_user))\n",
									routeKeyAuthHelpers[idx].resolveGroupsFn))
							} else {
								b.WriteString("    req.remove(\"X-Consumer-Groups\")\n")
							}
							routeLocals++
							routeStatements++
						}
						// When correlation-id is present, emit unrelated request-transformer
						// ops here and defer only ops targeting correlation-id.header_name to
						// step 7 so Kong's priority order (correlation-id 100001 >
						// request-transformer 801) is preserved within Rut's 2-effect match arm
						// limit. Anonymous key-auth routes reaching emission never mutate
						// X-Anonymous or X-Anonymous-Consumer in request-transformer, so keeping
						// unrelated transformer ops here avoids the match arm limit as well.
						if otherRequestOps != nil {
							emitRequestTransformerOps(&b, "    ", otherRequestOps, overwritten)
							rtCount := countRequestTransformerEffects(otherRequestOps, overwritten)
							routeLocals += rtCount
							routeStatements += rtCount
						}
					}

					// 3. Fail-closed path normalization (rejects dot-segments, duplicate slashes,
					// and unreserved percent-encodings before auth/policy/forwarding).
					b.WriteString("    guard let norm_path = req.normalizedPath else { return 400 }\n")
					b.WriteString("    guard req.pathOnly == norm_path else { return 400 }\n")
					routeLocals++
					routeGuards += 2
					routeStatements += 2

					// 4. Transport protocol restriction (route.protocols).
					if protocolGuard != "" {
						b.WriteString("    " + protocolGuard + "\n")
						routeGuards++
						routeStatements++
					}

					// 5. Header match conditions (route.headers, case-insensitive value matching per Kong).
					if len(rs.route.Headers) > 0 {
						hdrNames := make([]string, 0, len(rs.route.Headers))
						for hn := range rs.route.Headers {
							hdrNames = append(hdrNames, hn)
						}
						sort.Strings(hdrNames)
						for hi, hn := range hdrNames {
							vals := rs.route.Headers[hn]
							if len(vals) == 0 {
								continue
							}
							pendingIdent := fmt.Sprintf("kong_hdr_pending_%d", hi)
							valIdent := fmt.Sprintf("kong_hdr_val_%d", hi)
							b.WriteString(fmt.Sprintf("    let %s = req.header(%s).or(\"\").lower()\n", pendingIdent, formatRutStringLiteral(hn)))
							b.WriteString(fmt.Sprintf("    guard let %s = %s else { return 503 }\n", valIdent, pendingIdent))
							routeLocals += 2
							routeGuards++
							routeStatements += 2
							var conds []string
							for _, v := range vals {
								conds = append(conds, fmt.Sprintf("%s == %s", valIdent, formatRutStringLiteral(strings.ToLower(v))))
							}
							b.WriteString(fmt.Sprintf("    guard %s else { return 404 }\n", strings.Join(conds, " || ")))
							routeGuards++
							routeStatements++
						}
					}

					// 5. Access-phase guards in Kong descending priority order:
					// key-auth (1250) -> ip-restriction (990) -> acl (950).
					if rs.plugins.keyAuth != nil {
						kg := emitKeyAuthGuard(&b, rs.plugins.keyAuth)
						routeGuards += kg
						routeStatements += kg
					}
					if rs.plugins.ipRestriction != nil {
						ig := emitIPRestriction(&b, rs.plugins.ipRestriction)
						routeGuards += ig
						routeStatements += ig
					}
					if rs.plugins.acl != nil {
						ag, terminated := emitACLGuard(&b, rs.plugins.acl, consumers)
						routeGuards += ag
						routeStatements += ag
						if terminated {
							routeStatements++
							checkRouteBudgets()
							b.WriteString("}\n\n")
							routesEmitted++
							topLevelItems++
							continue
						}
					}

					// 6. Request-Termination (short-circuit).
					if rs.plugins.requestTermination != nil {
						tl, ts := emitRequestTermination(&b, rs.plugins.requestTermination)
						routeLocals += tl
						routeStatements += ts
						checkRouteBudgets()
						b.WriteString("}\n\n")
						routesEmitted++
						topLevelItems++
						continue
					}

					// 7. Consistent-hash key binding, Anonymous marker restoration (key-auth), Correlation ID + Request-Transformer (when paired), and Forward statement.
					for _, tt := range routeTransforms {
						if !seenTargetTransforms[tt] {
							seenTargetTransforms[tt] = true
							targetTransformBytes += len(tt.stripPrefix) + len(tt.replacePrefix)
						}
					}
					if rs.upstream != nil && rs.upstream.algorithm == "consistent-hashing" && rs.upstream.hashOn == "header" {
						// Bind once via kongPickNonEmpty so empty/absent headers use the
						// non-colliding " " sentinel without adding nested if branches
						// inside match arms (Rut rejects 2-level nested if inside match arms).
						b.WriteString(fmt.Sprintf("    let kong_hash_key = kongPickNonEmpty(req.header(%s).or(\"\"), \" \")\n", formatRutStringLiteral(rs.upstream.hashOnHeader)))
						routeLocals++
						routeStatements++
					}
					if routeKeyAuthHelpers[idx].isAnonFn != "" {
						keyExpr := keyAuthExtractExpr(rs.plugins.keyAuth)
						b.WriteString(fmt.Sprintf("    match %s(%s) {\n", routeKeyAuthHelpers[idx].isAnonFn, keyExpr))
						b.WriteString("        true => {\n")
						b.WriteString("            req.set(\"X-Anonymous-Consumer\", \"true\")\n")
						b.WriteString("            req.set(\"X-Anonymous\", \"true\")\n")
						emitForwardIndented(&b, "            ", rs.upstream, p, rs.servicePath, rs.stripPath, rs.preserveHost, hashSeed)
						b.WriteString("        }\n")
						b.WriteString("        false => {\n")
						emitForwardIndented(&b, "            ", rs.upstream, p, rs.servicePath, rs.stripPath, rs.preserveHost, hashSeed)
						b.WriteString("        }\n")
						b.WriteString("    }\n")
						routeStatements++
					} else if rs.plugins.correlationID != nil {
						hdr := rs.plugins.correlationID.HeaderName
						if hdr == "" {
							hdr = "Kong-Request-ID"
						}
						b.WriteString("    let pending_cid = uuid()\n")
						b.WriteString("    guard let generated_cid = pending_cid else { return 503 }\n")
						routeLocals += 2
						routeGuards++
						routeStatements += 3
						b.WriteString("    match true {\n")
						b.WriteString("        true => {\n")
						b.WriteString(fmt.Sprintf("            req.set(%s, kongPickNonEmpty(req.header(%s).or(\"\"), generated_cid))\n", formatRutStringLiteral(hdr), formatRutStringLiteral(hdr)))
						if cidRequestOps != nil {
							emitRequestTransformerOps(&b, "            ", cidRequestOps, overwritten)
						}
						emitForwardIndented(&b, "            ", rs.upstream, p, rs.servicePath, rs.stripPath, rs.preserveHost, hashSeed)
						b.WriteString("        }\n")
						b.WriteString("        _ => { return 500 }\n")
						b.WriteString("    }\n")
					} else {
						emitForwardIndented(&b, "    ", rs.upstream, p, rs.servicePath, rs.stripPath, rs.preserveHost, hashSeed)
						routeStatements++
					}

					checkRouteBudgets()
					b.WriteString("}\n\n")
					routesEmitted++
					topLevelItems++
				}
			}
		}
	}

	if routesEmitted > MaxRoutes {
		addDiag("routes", "TOO_MANY_ROUTES",
			fmt.Sprintf("emitted %d routes (max %d)", routesEmitted, MaxRoutes))
	}
	if functionsEmitted > MaxFunctions {
		addDiag("functions", "UNSUPPORTED_FUNCTION_BUDGET",
			fmt.Sprintf("emitted %d helper functions (max %d = HirModule::kMaxFunctions)", functionsEmitted, MaxFunctions))
	}
	if topLevelItems > MaxTopLevelItems {
		addDiag("module", "UNSUPPORTED_TOP_LEVEL_ITEM_BUDGET",
			fmt.Sprintf("emitted %d top-level declarations (max %d = AstLimits::max_items)", topLevelItems, MaxTopLevelItems))
	}
	if len(seenTargetTransforms) > MaxTargetTransforms {
		addDiag("module", "UNSUPPORTED_TARGET_TRANSFORM_BUDGET",
			fmt.Sprintf("emitted %d distinct target_transform entries (max %d = kMaxForwardTargetTransforms)", len(seenTargetTransforms), MaxTargetTransforms))
	}
	if targetTransformBytes > MaxTargetTransformStorageBytes {
		addDiag("module", "UNSUPPORTED_TARGET_TRANSFORM_BUDGET",
			fmt.Sprintf("emitted %d bytes of distinct target_transform prefixes (max %d = kForwardTargetTransformBytes)", targetTransformBytes, MaxTargetTransformStorageBytes))
	}
	if len(seenHostScopes) > MaxHostScopes {
		addDiag("module", "UNSUPPORTED_HOST_SCOPE_BUDGET",
			fmt.Sprintf("emitted %d distinct host scopes (max %d = RouteConfig::kMaxHostScopes)", len(seenHostScopes), MaxHostScopes))
	}

	rutSource := b.String()
	if tokenCount := countRutTokens(rutSource); tokenCount > MaxModuleTokens {
		addDiag("module", "UNSUPPORTED_TOKEN_BUDGET",
			fmt.Sprintf("emitted %d lexer tokens (max %d = LexedTokens::kMaxTokens including EOF)", tokenCount, MaxModuleTokens))
	}

	if len(diags) > 0 {
		res.Diagnostics = diags
		return res, diags[0]
	}

	res.RutSource = rutSource
	res.RoutesEmitted = routesEmitted
	for name := range pluginsUsedSet {
		res.PluginsUsed = append(res.PluginsUsed, name)
	}
	sort.Strings(res.PluginsUsed)
	res.Metadata["format_version"] = cfg.FormatVersion
	res.Metadata["services"] = strconv.Itoa(len(cfg.Services))
	res.Metadata["upstreams"] = strconv.Itoa(len(emittedUpstreams))
	res.Metadata["consumers"] = strconv.Itoa(len(consumers))
	return res, nil
}

func validatePlugin(p model.Plugin, loc string, addDiag func(string, string, string)) bool {
	if strings.TrimSpace(p.Name) == "" {
		addDiag(loc, "MISSING_PLUGIN_NAME", "plugin name must be non-empty")
		return false
	}
	switch p.Name {
	case "request-transformer",
		"response-transformer",
		"request-termination",
		"key-auth",
		"acl",
		"ip-restriction",
		"rate-limiting",
		"cors",
		"proxy-cache",
		"correlation-id":
		return true
	default:
		addDiag(loc, "UNSUPPORTED_PLUGIN",
			fmt.Sprintf("unsupported Kong plugin %q; failing closed instead of ignoring it", p.Name))
		return false
	}
}

func parseEffectivePlugins(
	merged map[string]model.Plugin,
	rloc string,
	consumerByName map[string]consumerEntry,
	addDiag func(string, string, string),
) (effectivePlugins, []string) {
	var eff effectivePlugins
	var names []string
	pluginNames := make([]string, 0, len(merged))
	for n := range merged {
		pluginNames = append(pluginNames, n)
	}
	sort.Strings(pluginNames)

	for _, name := range pluginNames {
		p := merged[name]
		if p.Enabled != nil && !*p.Enabled {
			continue
		}
		ploc := rloc + ".plugins." + name
		names = append(names, name)
		switch name {
		case "request-transformer":
			var cfg model.RequestTransformerConfig
			if err := model.DecodeStrict(p.Config, &cfg); err != nil {
				addDiag(ploc, "INVALID_PLUGIN_CONFIG", err.Error())
				continue
			}
			parsed, err := parseTransformerHeaders(cfg.Remove, cfg.Replace, cfg.Add, cfg.Append)
			if err != nil {
				addDiag(ploc, "INVALID_TRANSFORMER_HEADER", err.Error())
				continue
			}
			if !validateNoHostHeaderTransform(parsed, ploc, addDiag) {
				continue
			}
			if !validateNoReservedOrInvalidHeaders(parsed, ploc, addDiag) {
				continue
			}
			if !validateNoTransformerTemplates(parsed, ploc, addDiag) {
				continue
			}
			if !validateUnconditionalTransformer(parsed, ploc, addDiag) {
				continue
			}
			eff.requestTransformer = parsed

		case "response-transformer":
			var cfg model.ResponseTransformerConfig
			if err := model.DecodeStrict(p.Config, &cfg); err != nil {
				addDiag(ploc, "INVALID_PLUGIN_CONFIG", err.Error())
				continue
			}
			parsed, err := parseTransformerHeaders(cfg.Remove, cfg.Replace, cfg.Add, cfg.Append)
			if err != nil {
				addDiag(ploc, "INVALID_TRANSFORMER_HEADER", err.Error())
				continue
			}
			if !validateNoReservedOrInvalidHeaders(parsed, ploc, addDiag) {
				continue
			}
			if !validateUnconditionalTransformer(parsed, ploc, addDiag) {
				continue
			}
			eff.responseTransformer = &parsedResponseTransformer{
				remove:  parsed.remove,
				replace: parsed.replace,
				add:     parsed.add,
				append:  parsed.append,
			}

		case "request-termination":
			var cfg model.RequestTerminationConfig
			if err := model.DecodeStrict(p.Config, &cfg); err != nil {
				addDiag(ploc, "INVALID_PLUGIN_CONFIG", err.Error())
				continue
			}
			if cfg.StatusCode == 0 {
				cfg.StatusCode = 503
			}
			if cfg.StatusCode < 100 || cfg.StatusCode > 599 {
				addDiag(ploc+".status_code", "INVALID_STATUS",
					fmt.Sprintf("status_code %d out of range [100, 599]", cfg.StatusCode))
				continue
			}
			if cfg.Body == nil && cfg.Message == nil {
				if defaultMsg, ok := kongDefaultTerminationMessages[cfg.StatusCode]; ok {
					msg := defaultMsg
					cfg.Message = &msg
				}
			}
			if cfg.Body == nil && cfg.Message != nil && cfg.ContentType == "" {
				cfg.ContentType = "application/json; charset=utf-8"
			}
			if cfg.ContentType != "" && !isValidRutHeaderValue(cfg.ContentType) {
				addDiag(ploc+".content_type", "UNSUPPORTED_RESERVED_HEADER_MUTATION",
					fmt.Sprintf("request-termination content_type %q contains invalid header value characters in Rut (control chars are rejected)", cfg.ContentType))
				continue
			}
			finalBody := ""
			if cfg.Body != nil {
				finalBody = *cfg.Body
			} else if cfg.Message != nil {
				finalBody = string(encodeJSONMessage(*cfg.Message))
			}
			if len(finalBody) > MaxLocalResponseBodyBytes {
				addDiag(ploc, "UNSUPPORTED_RESPONSE_BODY_TOO_LARGE",
					fmt.Sprintf("request-termination serialized body is %d bytes (max %d = kMaxStrictLocalResponseBodyLen)",
						len(finalBody), MaxLocalResponseBodyBytes))
				continue
			}
			eff.requestTermination = &cfg

		case "key-auth":
			var cfg model.KeyAuthConfig
			if err := model.DecodeStrict(p.Config, &cfg); err != nil {
				addDiag(ploc, "INVALID_PLUGIN_CONFIG", err.Error())
				continue
			}
			if len(cfg.KeyNames) == 0 {
				cfg.KeyNames = []string{"apikey"}
			}
			emptyKeyName := false
			for _, kn := range cfg.KeyNames {
				if strings.TrimSpace(kn) == "" {
					addDiag(ploc+".key_names", "EMPTY_KEY_NAME",
						"key-auth key_names entries must be non-empty")
					emptyKeyName = true
					break
				}
			}
			if emptyKeyName {
				continue
			}
			if cfg.HideCredentials {
				badKeyName := false
				for _, kn := range cfg.KeyNames {
					if isReservedRutHeaderName(kn) || !isValidRutHeaderName(kn) {
						addDiag(ploc+".key_names", "UNSUPPORTED_RESERVED_HEADER_MUTATION",
							fmt.Sprintf("key-auth hide_credentials cannot remove header %q because it is reserved or invalid in Rut (Content-Length, Transfer-Encoding, Connection, and non-token names are rejected)", kn))
						badKeyName = true
					}
				}
				if badKeyName {
					continue
				}
			}
			inHeader := cfg.KeyInHeader == nil || *cfg.KeyInHeader
			inQuery := cfg.KeyInQuery == nil || *cfg.KeyInQuery
			if inQuery {
				addDiag(ploc+".key_in_query", "UNSUPPORTED_QUERY_AUTH",
					"key-auth key_in_query is unsupported because Rut req.query preserves raw percent-encoding instead of URL-decoding (set key_in_query: false)")
				continue
			}
			if !inHeader {
				addDiag(ploc, "INVALID_KEY_AUTH_SOURCE",
					"key-auth requires key_in_header to be true (key_in_query is unsupported)")
				continue
			}
			if cfg.Anonymous != "" {
				if _, ok := consumerByName[cfg.Anonymous]; !ok {
					addDiag(ploc+".anonymous", "UNKNOWN_ANONYMOUS_CONSUMER",
						fmt.Sprintf("anonymous consumer %q not found in consumers", cfg.Anonymous))
					continue
				}
			}
			eff.keyAuth = &cfg

		case "acl":
			var cfg model.ACLConfig
			if err := model.DecodeStrict(p.Config, &cfg); err != nil {
				addDiag(ploc, "INVALID_PLUGIN_CONFIG", err.Error())
				continue
			}
			if len(cfg.Allow) > 0 && len(cfg.Deny) > 0 {
				addDiag(ploc, "CONFLICTING_ACL", "acl cannot specify both allow and deny")
				continue
			}
			if len(cfg.Allow) == 0 && len(cfg.Deny) == 0 {
				addDiag(ploc, "EMPTY_ACL", "acl requires either allow or deny groups")
				continue
			}
			eff.acl = &cfg

		case "ip-restriction":
			var cfg model.IPRestrictionConfig
			if err := model.DecodeStrict(p.Config, &cfg); err != nil {
				addDiag(ploc, "INVALID_PLUGIN_CONFIG", err.Error())
				continue
			}
			if len(cfg.Allow) > 0 && len(cfg.Deny) > 0 {
				addDiag(ploc, "CONFLICTING_IP_RESTRICTION", "ip-restriction cannot specify both allow and deny")
				continue
			}
			if len(cfg.Allow) == 0 && len(cfg.Deny) == 0 {
				addDiag(ploc, "EMPTY_IP_RESTRICTION", "ip-restriction requires allow or deny entries")
				continue
			}
			for _, cidr := range append(append([]string{}, cfg.Allow...), cfg.Deny...) {
				if _, err := normalizeCIDR(cidr); err != nil {
					addDiag(ploc, "INVALID_CIDR", fmt.Sprintf("invalid IP/CIDR %q: %v", cidr, err))
				}
			}
			ipMsg := cfg.Message
			if ipMsg == "" {
				ipMsg = "Your IP address is not allowed"
			}
			if bodyBytes := encodeJSONMessage(ipMsg); len(bodyBytes) > MaxLocalResponseBodyBytes {
				addDiag(ploc+".message", "UNSUPPORTED_RESPONSE_BODY_TOO_LARGE",
					fmt.Sprintf("ip-restriction serialized JSON error body is %d bytes (max %d = kMaxStrictLocalResponseBodyLen)",
						len(bodyBytes), MaxLocalResponseBodyBytes))
				continue
			}
			eff.ipRestriction = &cfg

		case "rate-limiting":
			var cfg model.RateLimitingConfig
			if err := model.DecodeStrict(p.Config, &cfg); err != nil {
				addDiag(ploc, "INVALID_PLUGIN_CONFIG", err.Error())
				continue
			}
			windows := 0
			if cfg.Second > 0 {
				windows++
			}
			if cfg.Minute > 0 {
				windows++
			}
			if cfg.Hour > 0 {
				windows++
			}
			if windows != 1 {
				addDiag(ploc, "INVALID_RATE_LIMIT_WINDOW",
					"rate-limiting requires exactly one positive window among second, minute, hour")
				continue
			}
			if cfg.Policy != "" && cfg.Policy != "local" {
				addDiag(ploc+".policy", "UNSUPPORTED_RATE_LIMIT_POLICY",
					fmt.Sprintf("rate-limiting policy %q unsupported in standalone translator (only local)", cfg.Policy))
				continue
			}
			if cfg.LimitBy == "" {
				cfg.LimitBy = "consumer"
			}
			if cfg.LimitBy != "ip" {
				addDiag(ploc+".limit_by", "UNSUPPORTED_LIMIT_BY",
					fmt.Sprintf("rate-limiting limit_by %q unsupported (only explicit \"ip\" supported; Kong defaults to \"consumer\", and @rateLimit evaluates before handler authentication)", cfg.LimitBy))
				continue
			}
			eff.rateLimiting = &cfg

		case "cors":
			var cfg model.CORSConfig
			if err := model.DecodeStrict(p.Config, &cfg); err != nil {
				addDiag(ploc, "INVALID_PLUGIN_CONFIG", err.Error())
				continue
			}
			hasRegexOrigin := false
			for _, origin := range cfg.Origins {
				if isRegexCORSOrigin(origin) {
					addDiag(ploc+".origins", "UNSUPPORTED_CORS_REGEX_ORIGIN",
						fmt.Sprintf("cors origin %q looks like a regex pattern, which is unsupported in the standalone translator", origin))
					hasRegexOrigin = true
				}
			}
			if hasRegexOrigin {
				continue
			}
			if len(cfg.Origins) > 1 {
				addDiag(ploc+".origins", "UNSUPPORTED_MULTI_ORIGIN_CORS",
					"cors supports at most one origin in the standalone translator (multi-origin requires custom request-Origin matching)")
				continue
			}
			if cfg.Credentials && (len(cfg.Origins) == 0 || cfg.Origins[0] == "*") {
				addDiag(ploc+".credentials", "INVALID_CORS_CREDENTIALS_WILDCARD",
					"cors credentials=true cannot be combined with wildcard '*' or omitted origins")
				continue
			}
			badCORSHeader := false
			if len(cfg.Origins) > 0 && !isValidRutHeaderValue(cfg.Origins[0]) {
				addDiag(ploc+".origins", "UNSUPPORTED_RESERVED_HEADER_MUTATION",
					fmt.Sprintf("cors origin %q contains invalid header value characters in Rut (control chars are rejected)", cfg.Origins[0]))
				badCORSHeader = true
			}
			if len(cfg.Methods) > 0 && !isValidRutHeaderValue(strings.Join(cfg.Methods, ", ")) {
				addDiag(ploc+".methods", "UNSUPPORTED_RESERVED_HEADER_MUTATION",
					"cors methods contain invalid header value characters in Rut (control chars are rejected)")
				badCORSHeader = true
			}
			if len(cfg.Headers) > 0 && !isValidRutHeaderValue(strings.Join(cfg.Headers, ", ")) {
				addDiag(ploc+".headers", "UNSUPPORTED_RESERVED_HEADER_MUTATION",
					"cors headers contain invalid header value characters in Rut (control chars are rejected)")
				badCORSHeader = true
			}
			if len(cfg.ExposedHeaders) > 0 && !isValidRutHeaderValue(strings.Join(cfg.ExposedHeaders, ", ")) {
				addDiag(ploc+".exposed_headers", "UNSUPPORTED_RESERVED_HEADER_MUTATION",
					"cors exposed_headers contain invalid header value characters in Rut (control chars are rejected)")
				badCORSHeader = true
			}
			if badCORSHeader {
				continue
			}
			eff.cors = &cfg

		case "proxy-cache":
			var cfg model.ProxyCacheConfig
			if err := model.DecodeStrict(p.Config, &cfg); err != nil {
				addDiag(ploc, "INVALID_PLUGIN_CONFIG", err.Error())
				continue
			}
			if cfg.Strategy != "" && cfg.Strategy != "memory" {
				addDiag(ploc+".strategy", "UNSUPPORTED_CACHE_STRATEGY",
					fmt.Sprintf("proxy-cache strategy %q unsupported (only memory)", cfg.Strategy))
				continue
			}
			if cfg.CacheTTL < 0 || cfg.CacheTTL > 86400 {
				addDiag(ploc+".cache_ttl", "INVALID_CACHE_TTL",
					fmt.Sprintf("proxy-cache cache_ttl %d out of range [1, 86400]", cfg.CacheTTL))
				continue
			}
			if len(cfg.RequestMethod) > 0 || len(cfg.ResponseCode) > 0 || len(cfg.ContentType) > 0 {
				addDiag(ploc, "UNSUPPORTED_CACHE_FILTER",
					"proxy-cache request_method, response_code, and content_type filters are unsupported by Rut @cache")
				continue
			}
			eff.proxyCache = &cfg

		case "correlation-id":
			var cfg model.CorrelationIDConfig
			if err := model.DecodeStrict(p.Config, &cfg); err != nil {
				addDiag(ploc, "INVALID_PLUGIN_CONFIG", err.Error())
				continue
			}
			if cfg.Generator == "" {
				cfg.Generator = "uuid#counter"
			}
			if cfg.Generator != "uuid" {
				addDiag(ploc+".generator", "UNSUPPORTED_CORRELATION_ID_GENERATOR",
					fmt.Sprintf("correlation-id generator %q unsupported (only explicit \"uuid\" supported; Kong defaults to \"uuid#counter\")", cfg.Generator))
				continue
			}
			if cfg.EchoDownstream {
				addDiag(ploc+".echo_downstream", "UNSUPPORTED_CORRELATION_ID_ECHO_DOWNSTREAM",
					"correlation-id echo_downstream=true is unsupported because Rut chain after helpers cannot capture gateway-generated uuid() values from the request phase")
				continue
			}
			cidHdr := cfg.HeaderName
			if cidHdr == "" {
				cidHdr = "Kong-Request-ID"
			}
			if isReservedRutHeaderName(cidHdr) || !isValidRutHeaderName(cidHdr) {
				addDiag(ploc+".header_name", "UNSUPPORTED_RESERVED_HEADER_MUTATION",
					fmt.Sprintf("correlation-id header_name %q is reserved or invalid in Rut (Content-Length, Transfer-Encoding, Connection, and non-token names are rejected)", cidHdr))
				continue
			}
			if strings.EqualFold(cidHdr, "host") {
				addDiag(ploc+".header_name", "UNSUPPORTED_CORRELATION_ID_HOST_HEADER",
					"correlation-id header_name \"Host\" is unsupported because Rut req.header(\"Host\") reads the original incoming request and would overwrite the service Host rewrite")
				continue
			}
			eff.correlationID = &cfg
		}
	}
	return eff, names
}

func parseTransformerHeaders(remove, replace, add, appendSpec *model.HeaderListSpec) (*parsedRequestTransformer, error) {
	out := &parsedRequestTransformer{}
	if remove != nil {
		for _, h := range remove.Headers {
			if strings.TrimSpace(h) == "" {
				return nil, fmt.Errorf("empty header name in remove.headers")
			}
			out.remove = append(out.remove, h)
		}
	}
	parsePairs := func(spec *model.HeaderListSpec) ([]headerKV, error) {
		if spec == nil {
			return nil, nil
		}
		var res []headerKV
		for _, item := range spec.Headers {
			idx := strings.IndexByte(item, ':')
			if idx <= 0 {
				return nil, fmt.Errorf("header entry %q must be in 'Name:Value' form", item)
			}
			name := strings.TrimSpace(item[:idx])
			val := strings.TrimSpace(item[idx+1:])
			res = append(res, headerKV{name: name, value: val})
		}
		return res, nil
	}
	var err error
	if out.replace, err = parsePairs(replace); err != nil {
		return nil, err
	}
	if out.add, err = parsePairs(add); err != nil {
		return nil, err
	}
	// Kong's add loop only assigns a header when absent, so the first entry for a
	// given case-insensitive header name wins and subsequent duplicates are ignored.
	seenAdd := make(map[string]bool, len(out.add))
	dedupAdd := make([]headerKV, 0, len(out.add))
	for _, kv := range out.add {
		lower := strings.ToLower(kv.name)
		if seenAdd[lower] {
			continue
		}
		seenAdd[lower] = true
		dedupAdd = append(dedupAdd, kv)
	}
	out.add = dedupAdd
	if out.append, err = parsePairs(appendSpec); err != nil {
		return nil, err
	}
	return out, nil
}

func isRegexCORSOrigin(origin string) bool {
	if origin == "*" {
		return false
	}
	if strings.ContainsAny(origin, `^$\*+?(){}|`) {
		return true
	}
	if strings.ContainsAny(origin, `[]`) {
		u, err := url.Parse(origin)
		if err != nil {
			return true
		}
		addr, err := netip.ParseAddr(u.Hostname())
		return err != nil || !addr.Is6()
	}
	return false
}

func countCORSAfterEffects(cfg *model.CORSConfig) int {
	if cfg == nil {
		return 0
	}
	n := 3 // Access-Control-Allow-Origin, Access-Control-Allow-Methods, Access-Control-Allow-Headers
	if len(cfg.ExposedHeaders) > 0 {
		n++
	}
	if cfg.MaxAge > 0 {
		n++
	}
	if cfg.Credentials {
		n++
	}
	return n
}

func emitCORSAfterBody(b *strings.Builder, cfg *model.CORSConfig) {
	origin := "*"
	if len(cfg.Origins) > 0 {
		origin = cfg.Origins[0]
	}
	methods := "GET, HEAD, PUT, PATCH, POST, DELETE, OPTIONS"
	if len(cfg.Methods) > 0 {
		methods = strings.Join(cfg.Methods, ", ")
	}
	b.WriteString(fmt.Sprintf("    resp.set(\"Access-Control-Allow-Origin\", %s)\n", formatRutStringLiteral(origin)))
	b.WriteString(fmt.Sprintf("    resp.set(\"Access-Control-Allow-Methods\", %s)\n", formatRutStringLiteral(methods)))
	if len(cfg.Headers) > 0 {
		b.WriteString(fmt.Sprintf("    resp.set(\"Access-Control-Allow-Headers\", %s)\n", formatRutStringLiteral(strings.Join(cfg.Headers, ", "))))
	} else {
		b.WriteString("    resp.set(\"Access-Control-Allow-Headers\", req.header(\"Access-Control-Request-Headers\"))\n")
	}
	if len(cfg.ExposedHeaders) > 0 {
		b.WriteString(fmt.Sprintf("    resp.set(\"Access-Control-Expose-Headers\", %s)\n", formatRutStringLiteral(strings.Join(cfg.ExposedHeaders, ", "))))
	}
	if cfg.MaxAge > 0 {
		b.WriteString(fmt.Sprintf("    resp.set(\"Access-Control-Max-Age\", %s)\n", formatRutStringLiteral(strconv.Itoa(cfg.MaxAge))))
	}
	if cfg.Credentials {
		b.WriteString("    resp.set(\"Access-Control-Allow-Credentials\", \"true\")\n")
	}
}

func isReservedRutHeaderName(name string) bool {
	switch strings.ToLower(name) {
	case "content-length", "transfer-encoding", "connection":
		return true
	default:
		return false
	}
}

func isValidRutHeaderName(name string) bool {
	if len(name) == 0 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isTchar := (c >= '0' && c <= '9') ||
			(c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !isTchar {
			return false
		}
	}
	return true
}

func isValidRutHeaderValue(val string) bool {
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c != '\t' && (c < 0x20 || c == 0x7f) {
			return false
		}
	}
	return true
}

func validateNoReservedOrInvalidHeaders(parsed *parsedRequestTransformer, ploc string, addDiag func(string, string, string)) bool {
	ok := true
	for _, h := range parsed.remove {
		if isReservedRutHeaderName(h) || !isValidRutHeaderName(h) {
			addDiag(ploc+".remove", "UNSUPPORTED_RESERVED_HEADER_MUTATION",
				fmt.Sprintf("header %q in remove.headers is reserved or invalid in Rut (Content-Length, Transfer-Encoding, Connection, and non-token names are rejected)", h))
			ok = false
		}
	}
	check := func(field string, kvs []headerKV) {
		for _, kv := range kvs {
			if isReservedRutHeaderName(kv.name) || !isValidRutHeaderName(kv.name) || !isValidRutHeaderValue(kv.value) {
				addDiag(ploc+"."+field, "UNSUPPORTED_RESERVED_HEADER_MUTATION",
					fmt.Sprintf("header %q in %s.headers is reserved or contains invalid characters in Rut (Content-Length, Transfer-Encoding, Connection, non-token names, and control chars are rejected)", kv.name, field))
				ok = false
			}
		}
	}
	check("replace", parsed.replace)
	check("add", parsed.add)
	check("append", parsed.append)
	return ok
}

func validateNoHostHeaderTransform(parsed *parsedRequestTransformer, ploc string, addDiag func(string, string, string)) bool {
	ok := true
	for _, h := range parsed.remove {
		if strings.EqualFold(h, "Host") {
			addDiag(ploc+".remove", "UNSUPPORTED_HOST_HEADER_TRANSFORM",
				"request-transformer cannot remove Host (Kong ignores Host in remove.headers)")
			ok = false
		}
	}
	check := func(field string, kvs []headerKV) {
		for _, kv := range kvs {
			if strings.EqualFold(kv.name, "Host") {
				addDiag(ploc+"."+field, "UNSUPPORTED_HOST_HEADER_TRANSFORM",
					fmt.Sprintf("request-transformer cannot transform Host via %s.headers (Kong skips Host mutations)", field))
				ok = false
			}
		}
	}
	check("replace", parsed.replace)
	check("add", parsed.add)
	check("append", parsed.append)
	return ok
}

func validateNoTransformerTemplates(parsed *parsedRequestTransformer, ploc string, addDiag func(string, string, string)) bool {
	ok := true
	check := func(field string, kvs []headerKV) {
		for _, kv := range kvs {
			if strings.Contains(kv.value, "$(") {
				addDiag(ploc+"."+field, "UNSUPPORTED_TRANSFORMER_TEMPLATE",
					fmt.Sprintf("request-transformer %s.headers entry %q uses unsupported template expression $(...)", field, kv.name))
				ok = false
			}
		}
	}
	check("replace", parsed.replace)
	check("add", parsed.add)
	check("append", parsed.append)
	return ok
}

func validateUnconditionalTransformer(parsed *parsedRequestTransformer, ploc string, addDiag func(string, string, string)) bool {
	removed := make(map[string]bool, len(parsed.remove))
	for _, h := range parsed.remove {
		removed[strings.ToLower(h)] = true
	}
	ok := true
	for _, kv := range parsed.replace {
		addDiag(ploc+".replace", "UNSUPPORTED_CONDITIONAL_TRANSFORMER",
			fmt.Sprintf("replace.headers entry %q is conditional in Kong (only replaces when present); list %q in remove.headers and add.headers for unconditional overwrite", kv.name, kv.name))
		ok = false
	}
	for _, kv := range parsed.add {
		if !removed[strings.ToLower(kv.name)] {
			addDiag(ploc+".add", "UNSUPPORTED_CONDITIONAL_TRANSFORMER",
				fmt.Sprintf("add.headers entry %q is conditional in Kong (only adds when absent); list %q in remove.headers and add.headers for unconditional overwrite, or use append.headers", kv.name, kv.name))
			ok = false
		}
	}
	return ok
}

func countResponseTransformerEffects(rt *parsedResponseTransformer) int {
	if rt == nil {
		return 0
	}
	overwritten := make(map[string]bool, len(rt.replace)+len(rt.add))
	for _, kv := range rt.replace {
		overwritten[strings.ToLower(kv.name)] = true
	}
	for _, kv := range rt.add {
		overwritten[strings.ToLower(kv.name)] = true
	}
	n := 0
	for _, h := range rt.remove {
		if !overwritten[strings.ToLower(h)] {
			n++
		}
	}
	return n + len(rt.replace) + len(rt.add) + len(rt.append)
}

func emitResponseTransformerBody(b *strings.Builder, rt *parsedResponseTransformer) {
	overwritten := make(map[string]bool, len(rt.replace)+len(rt.add))
	for _, kv := range rt.replace {
		overwritten[strings.ToLower(kv.name)] = true
	}
	for _, kv := range rt.add {
		overwritten[strings.ToLower(kv.name)] = true
	}
	for _, h := range rt.remove {
		if !overwritten[strings.ToLower(h)] {
			b.WriteString(fmt.Sprintf("    resp.remove(%s)\n", formatRutStringLiteral(h)))
		}
	}
	for _, kv := range rt.replace {
		b.WriteString(fmt.Sprintf("    resp.set(%s, %s)\n", formatRutStringLiteral(kv.name), formatRutStringLiteral(kv.value)))
	}
	for _, kv := range rt.add {
		b.WriteString(fmt.Sprintf("    resp.set(%s, %s)\n", formatRutStringLiteral(kv.name), formatRutStringLiteral(kv.value)))
	}
	for _, kv := range rt.append {
		b.WriteString(fmt.Sprintf("    resp.add(%s, %s)\n", formatRutStringLiteral(kv.name), formatRutStringLiteral(kv.value)))
	}
}

func emitRateLimitDecorator(b *strings.Builder, rl *model.RateLimitingConfig) {
	var limit int
	var window string
	switch {
	case rl.Second > 0:
		limit = rl.Second
		window = "1s"
	case rl.Minute > 0:
		limit = rl.Minute
		window = "1m"
	default:
		limit = rl.Hour
		window = "1h"
	}
	b.WriteString(fmt.Sprintf("@rateLimit(limit: %d, window: %s, burst: %d, by: ip, scope: global)\n",
		limit, window, limit))
}

func emitIPRestriction(b *strings.Builder, cfg *model.IPRestrictionConfig) int {
	guards := 0
	status := cfg.Status
	if status == 0 {
		status = 403
	}
	msg := cfg.Message
	if msg == "" {
		msg = "Your IP address is not allowed"
	}
	bodyBytes := encodeJSONMessage(msg)
	respExpr := fmt.Sprintf("response(%d, body: %s, headers: { \"Content-Type\": \"application/json; charset=utf-8\" })",
		status, formatRutByteLiteral(string(bodyBytes)))
	if len(cfg.Allow) > 0 {
		var conds []string
		for _, raw := range cfg.Allow {
			cidr, _ := normalizeCIDR(raw)
			conds = append(conds, fmt.Sprintf("ipInCidr(req.remoteAddr, %s)", formatRutStringLiteral(cidr)))
		}
		b.WriteString(fmt.Sprintf("    guard %s else { return %s }\n",
			strings.Join(conds, " || "), respExpr))
		guards++
	}
	if len(cfg.Deny) > 0 {
		var conds []string
		for _, raw := range cfg.Deny {
			cidr, _ := normalizeCIDR(raw)
			conds = append(conds, fmt.Sprintf("!ipInCidr(req.remoteAddr, %s)", formatRutStringLiteral(cidr)))
		}
		b.WriteString(fmt.Sprintf("    guard %s else { return %s }\n",
			strings.Join(conds, " && "), respExpr))
		guards++
	}
	return guards
}

func keyAuthExtractExpr(ka *model.KeyAuthConfig) string {
	// Extract credential by presence (not non-emptiness) across configured
	// key_names so an explicit empty, duplicate, or invalid header stops the
	// search (yielding "" for duplicate/error via req.uniqueHeader) rather than
	// falling through to a later key name.
	inHeader := ka.KeyInHeader == nil || *ka.KeyInHeader
	keyExpr := `""`
	if inHeader && len(ka.KeyNames) > 0 {
		for i := len(ka.KeyNames) - 1; i >= 0; i-- {
			kn := ka.KeyNames[i]
			valExpr := fmt.Sprintf("req.uniqueHeader(%s).or(\"\")", formatRutStringLiteral(kn))
			if i == len(ka.KeyNames)-1 {
				keyExpr = valExpr
			} else {
				keyExpr = fmt.Sprintf("kongPickPresent(req.headerCount(%s), %s, %s)", formatRutStringLiteral(kn), valExpr, keyExpr)
			}
		}
	}
	return keyExpr
}

func emitKeyAuthExtract(b *strings.Builder, ka *model.KeyAuthConfig, resolveUserFn string) {
	b.WriteString(fmt.Sprintf("    let auth_user = %s(%s)\n", resolveUserFn, keyAuthExtractExpr(ka)))
}

func emitKeyAuthGuard(b *strings.Builder, ka *model.KeyAuthConfig) int {
	if ka.Anonymous == "" {
		b.WriteString("    guard auth_user != \"\" else { return response(401, body: b\"{\\\"message\\\":\\\"No API key found in request\\\"}\", headers: { \"Content-Type\": \"application/json; charset=utf-8\", \"WWW-Authenticate\": \"Key\" }) }\n")
		return 1
	}
	return 0
}

func emitACLGuard(b *strings.Builder, acl *model.ACLConfig, consumers []consumerEntry) (int, bool) {
	var allowedUsers []string
	for _, c := range consumers {
		if consumerAllowedByACL(c, acl) {
			allowedUsers = append(allowedUsers, fmt.Sprintf("auth_user == %s", formatRutStringLiteral(c.username)))
		}
	}
	if len(allowedUsers) == 0 {
		b.WriteString("    return response(403, body: b\"{\\\"message\\\":\\\"You cannot consume this service\\\"}\", headers: { \"Content-Type\": \"application/json; charset=utf-8\" })\n")
		return 0, true
	}
	b.WriteString(fmt.Sprintf("    guard %s else { return response(403, body: b\"{\\\"message\\\":\\\"You cannot consume this service\\\"}\", headers: { \"Content-Type\": \"application/json; charset=utf-8\" }) }\n",
		strings.Join(allowedUsers, " || ")))
	return 1, false
}

func consumerAllowedByACL(c consumerEntry, acl *model.ACLConfig) bool {
	if len(acl.Allow) > 0 {
		for _, g := range acl.Allow {
			if c.groups[g] {
				return true
			}
		}
		return false
	}
	for _, g := range acl.Deny {
		if c.groups[g] {
			return false
		}
	}
	return true
}

var kongDefaultTerminationMessages = map[int]string{
	401: "Unauthorized",
	404: "Not found",
	405: "Method not allowed",
	500: "An unexpected error occurred",
	502: "An invalid response was received from the upstream server",
	503: "Service unavailable",
}

func rateLimitPreGuardBlocker(rt model.Route, eff effectivePlugins) string {
	switch {
	case eff.keyAuth != nil:
		return "key-auth"
	case eff.acl != nil:
		return "acl"
	case eff.ipRestriction != nil:
		return "ip-restriction"
	case routeProtocolGuard(rt.Protocols) != "":
		return "route.protocols"
	case hasHeaderPredicate(rt.Headers):
		return "route.headers"
	default:
		return ""
	}
}

func encodeJSONMessage(msg string) []byte {
	encoded, _ := json.Marshal(struct {
		Message string `json:"message"`
	}{Message: msg})
	return encoded
}

func emitRequestTermination(b *strings.Builder, rt *model.RequestTerminationConfig) (localsAdded, stmtsAdded int) {
	if rt.Body != nil {
		if *rt.Body == "" && rt.ContentType == "" {
			// lower_rir.cc ignores zero-length literal response bodies and falls back
			// to status reason phrases (e.g. "Service Unavailable"); binding b"" to a
			// local emits response_body_local_index so the wire body stays truly empty.
			b.WriteString("    let empty_body = b\"\"\n")
			b.WriteString(fmt.Sprintf("    return response(%d, body: empty_body)\n", rt.StatusCode))
			return 1, 2
		}
		if rt.ContentType != "" {
			b.WriteString(fmt.Sprintf("    return response(%d, body: %s, headers: { \"Content-Type\": %s })\n", rt.StatusCode, formatRutByteLiteral(*rt.Body), formatRutStringLiteral(rt.ContentType)))
		} else {
			b.WriteString(fmt.Sprintf("    return response(%d, body: %s)\n", rt.StatusCode, formatRutByteLiteral(*rt.Body)))
		}
		return 0, 1
	}
	if rt.Message != nil {
		body := string(encodeJSONMessage(*rt.Message))
		if rt.ContentType != "" {
			b.WriteString(fmt.Sprintf("    return response(%d, body: %s, headers: { \"Content-Type\": %s })\n", rt.StatusCode, formatRutByteLiteral(body), formatRutStringLiteral(rt.ContentType)))
		} else {
			b.WriteString(fmt.Sprintf("    return response(%d, body: %s)\n", rt.StatusCode, formatRutByteLiteral(body)))
		}
		return 0, 1
	}
	b.WriteString(fmt.Sprintf("    return %d\n", rt.StatusCode))
	return 0, 1
}

// countRutTokens mirrors src/compiler/lexer.cc token counting, including the
// trailing EOF token stored in LexedTokens (kMaxTokens = 6144).
func countRutTokens(src string) int {
	isSpace := func(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	isIdentStart := func(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' }
	isIdentCont := func(c byte) bool { return isIdentStart(c) || isDigit(c) }

	n := len(src)
	pos := 0
	count := 0
	for pos < n {
		c := src[pos]
		if isSpace(c) {
			pos++
			continue
		}
		if c == '/' && pos+1 < n && src[pos+1] == '/' {
			pos += 2
			for pos < n && src[pos] != '\n' {
				pos++
			}
			continue
		}
		if c == 'r' && pos+2 < n && src[pos+1] == 'e' && src[pos+2] == '"' {
			pos += 3
			for pos < n {
				cur := src[pos]
				if cur == '"' {
					pos++
					break
				}
				if cur == '\\' && pos+1 < n {
					pos += 2
					continue
				}
				pos++
			}
			count++
			continue
		}
		if isIdentStart(c) {
			pos++
			for pos < n && isIdentCont(src[pos]) {
				pos++
			}
			count++
			continue
		}
		if isDigit(c) {
			zeroByteSuffix := c == '0' && pos+1 < n && src[pos+1] == 'b' && (pos+2 >= n || !isIdentCont(src[pos+2]))
			if !zeroByteSuffix && c == '0' && pos+1 < n && (src[pos+1] == 'b' || src[pos+1] == 'o' || src[pos+1] == 'x') {
				pos += 2
				for pos < n && isIdentCont(src[pos]) {
					pos++
				}
				count++
				continue
			}
			pos++
			for pos < n && (isDigit(src[pos]) || src[pos] == '_') {
				pos++
			}
			isBoundary := func(idx int) bool { return idx >= n || !isIdentCont(src[idx]) }
			if pos+1 < n && src[pos] == 'm' && src[pos+1] == 's' && isBoundary(pos+2) {
				pos += 2
			} else if pos < n && isBoundary(pos+1) && (src[pos] == 's' || src[pos] == 'm' || src[pos] == 'h') {
				pos++
			}
			count++
			continue
		}
		if c == '"' {
			pos++
			for pos < n {
				cur := src[pos]
				if cur == '"' {
					pos++
					break
				}
				if cur == '\\' && pos+1 < n {
					pos += 2
					continue
				}
				pos++
			}
			count++
			continue
		}
		if c == '.' && pos+2 < n && src[pos+1] == '.' && (src[pos+2] == '<' || src[pos+2] == '.') {
			pos += 3
			count++
			continue
		}
		if pos+1 < n {
			next := src[pos+1]
			two := (c == '=' && (next == '=' || next == '>')) ||
				(c == '-' && next == '>') ||
				(c == '&' && (next == '+' || next == '-' || next == '*' || next == '&')) ||
				(c == '|' && next == '|') ||
				((c == '!' || c == '<' || c == '>') && next == '=')
			if two {
				pos += 2
				count++
				continue
			}
		}
		pos++
		count++
	}
	return count + 1 // trailing EOF token
}

// formatRutStringLiteral encodes s using Rut's Swift string-literal escape grammar
// (src/compiler/analyze.cc:decoded_expression_string): \\, \", \n, \r, \t, \0,
// printable ASCII verbatim, and \u{hex} for all other Unicode scalars.
func formatRutStringLiteral(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case 0:
			b.WriteString(`\0`)
		default:
			if r >= 0x20 && r <= 0x7e {
				b.WriteByte(byte(r))
			} else {
				fmt.Fprintf(&b, `\u{%x}`, r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func formatRutByteLiteral(s string) string {
	var b strings.Builder
	b.WriteString(`b"`)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c >= 0x20 && c <= 0x7e {
				b.WriteByte(c)
			} else {
				fmt.Fprintf(&b, `\x%02x`, c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func requestTransformerOverwritten(rt *parsedRequestTransformer) map[string]bool {
	overwritten := make(map[string]bool)
	if rt == nil {
		return overwritten
	}
	for _, kv := range rt.replace {
		overwritten[strings.ToLower(kv.name)] = true
	}
	for _, kv := range rt.add {
		overwritten[strings.ToLower(kv.name)] = true
	}
	return overwritten
}

func splitRequestTransformerByHeader(rt *parsedRequestTransformer, headerName string) (other, matching *parsedRequestTransformer) {
	if rt == nil {
		return nil, nil
	}
	o := &parsedRequestTransformer{}
	m := &parsedRequestTransformer{}
	for _, h := range rt.remove {
		if strings.EqualFold(h, headerName) {
			m.remove = append(m.remove, h)
		} else {
			o.remove = append(o.remove, h)
		}
	}
	for _, kv := range rt.replace {
		if strings.EqualFold(kv.name, headerName) {
			m.replace = append(m.replace, kv)
		} else {
			o.replace = append(o.replace, kv)
		}
	}
	for _, kv := range rt.add {
		if strings.EqualFold(kv.name, headerName) {
			m.add = append(m.add, kv)
		} else {
			o.add = append(o.add, kv)
		}
	}
	for _, kv := range rt.append {
		if strings.EqualFold(kv.name, headerName) {
			m.append = append(m.append, kv)
		} else {
			o.append = append(o.append, kv)
		}
	}
	if len(o.remove)+len(o.replace)+len(o.add)+len(o.append) > 0 {
		other = o
	}
	if len(m.remove)+len(m.replace)+len(m.add)+len(m.append) > 0 {
		matching = m
	}
	return other, matching
}

func countRequestTransformerEffects(rt *parsedRequestTransformer, overwritten map[string]bool) int {
	if rt == nil {
		return 0
	}
	n := 0
	for _, h := range rt.remove {
		if !overwritten[strings.ToLower(h)] {
			n++
		}
	}
	return n + len(rt.replace) + len(rt.add) + len(rt.append)
}

func requestTransformerTouchesHeader(rt *parsedRequestTransformer, headerName string) bool {
	if rt == nil {
		return false
	}
	for _, h := range rt.remove {
		if strings.EqualFold(h, headerName) {
			return true
		}
	}
	for _, kvs := range [][]headerKV{rt.replace, rt.add, rt.append} {
		for _, kv := range kvs {
			if strings.EqualFold(kv.name, headerName) {
				return true
			}
		}
	}
	return false
}

func emitRequestTransformerOps(b *strings.Builder, indent string, rt *parsedRequestTransformer, overwritten map[string]bool) {
	for _, h := range rt.remove {
		if !overwritten[strings.ToLower(h)] {
			b.WriteString(fmt.Sprintf("%sreq.remove(%s)\n", indent, formatRutStringLiteral(h)))
		}
	}
	for _, kv := range rt.replace {
		b.WriteString(fmt.Sprintf("%sreq.set(%s, %s)\n", indent, formatRutStringLiteral(kv.name), formatRutStringLiteral(kv.value)))
	}
	for _, kv := range rt.add {
		b.WriteString(fmt.Sprintf("%sreq.set(%s, %s)\n", indent, formatRutStringLiteral(kv.name), formatRutStringLiteral(kv.value)))
	}
	for _, kv := range rt.append {
		b.WriteString(fmt.Sprintf("%sreq.add(%s, %s)\n", indent, formatRutStringLiteral(kv.name), formatRutStringLiteral(kv.value)))
	}
}

func emitForwardIndented(
	b *strings.Builder,
	indent string,
	up *resolvedUpstream,
	routePath string,
	servicePath string,
	stripPath bool,
	preserveHost bool,
	hashSeed string,
) {
	var args []string
	args = append(args, up.ident)

	if up.algorithm == "consistent-hashing" {
		args = append(args, "load_balance: .consistentHash")
		if up.hashOn == "header" {
			args = append(args, "hash_key: kong_hash_key")
		} else {
			args = append(args, "hash_key: req.remoteAddr")
		}
		args = append(args, fmt.Sprintf("hash_seed: %s", formatRutStringLiteral(hashSeed)))
	} else {
		args = append(args, "load_balance: .roundRobin")
	}

	// preserve_host=false is handled via pre-guard req.set("Host", ...).
	_ = preserveHost

	emitForwardCall := func(callIndent string, extraArgs ...string) {
		callArgs := append(append([]string{}, args...), extraArgs...)
		b.WriteString(fmt.Sprintf("%sreturn forward(%s)\n", callIndent, strings.Join(callArgs, ", ")))
	}

	// Emit target_transform when strip_path is true (and routePath != "/") or servicePath is set.
	// For non-trailing-slash paths (e.g. "/api"), branch on req.pathOnly so both exact
	// "/api" (or "/api?x=1") and descendant "/api/..." requests rewrite cleanly.
	transforms := collectForwardTargetTransforms(routePath, servicePath, stripPath)
	if len(transforms) == 2 {
		b.WriteString(fmt.Sprintf("%sif req.pathOnly == %s {\n", indent, formatRutStringLiteral(routePath)))
		emitForwardCall(indent+"    ", fmt.Sprintf(
			"target_transform: { strip_prefix: %s, replace_prefix: %s, mode: .rawPrefix }",
			formatRutStringLiteral(transforms[0].stripPrefix), formatRutStringLiteral(transforms[0].replacePrefix)))
		b.WriteString(fmt.Sprintf("%s} else {\n", indent))
		emitForwardCall(indent+"    ", fmt.Sprintf(
			"target_transform: { strip_prefix: %s, replace_prefix: %s, mode: .rawPrefix }",
			formatRutStringLiteral(transforms[1].stripPrefix), formatRutStringLiteral(transforms[1].replacePrefix)))
		b.WriteString(fmt.Sprintf("%s}\n", indent))
		return
	}
	if len(transforms) == 1 {
		emitForwardCall(indent, fmt.Sprintf(
			"target_transform: { strip_prefix: %s, replace_prefix: %s, mode: .rawPrefix }",
			formatRutStringLiteral(transforms[0].stripPrefix), formatRutStringLiteral(transforms[0].replacePrefix)))
		return
	}

	emitForwardCall(indent)
}

type targetTransformSpec struct {
	stripPrefix   string
	replacePrefix string
}

func collectForwardTargetTransforms(routePath, servicePath string, stripPath bool) []targetTransformSpec {
	if stripPath && routePath != "/" {
		replaceDesc := "/"
		replaceExact := "/"
		if servicePath != "" && servicePath != "/" {
			sp := servicePath
			if !strings.HasPrefix(sp, "/") {
				sp = "/" + sp
			}
			replaceExact = sp
			replaceDesc = strings.TrimRight(sp, "/") + "/"
		}
		if !strings.HasSuffix(routePath, "/") {
			return []targetTransformSpec{
				{stripPrefix: routePath, replacePrefix: replaceExact},
				{stripPrefix: routePath + "/", replacePrefix: replaceDesc},
			}
		}
		return []targetTransformSpec{
			{stripPrefix: routePath, replacePrefix: replaceDesc},
		}
	}
	if servicePath != "" && servicePath != "/" {
		sp := servicePath
		if !strings.HasPrefix(sp, "/") {
			sp = "/" + sp
		}
		if routePath == "/" && !strings.HasSuffix(sp, "/") {
			return []targetTransformSpec{
				{stripPrefix: "/", replacePrefix: sp},
				{stripPrefix: "/", replacePrefix: sp + "/"},
			}
		}
		return []targetTransformSpec{
			{stripPrefix: "/", replacePrefix: strings.TrimRight(sp, "/") + "/"},
		}
	}
	return nil
}

// isValidTargetTransformPrefix mirrors Rut's forward_target_transform_spec_valid
// for RawPrefix mode (include/rut/common/forward_target_transform.h) and
// forward_target_valid (include/rut/common/forward_target.h).
func isValidTargetTransformPrefix(s string, allowQuery bool) bool {
	if len(s) == 0 || len(s) > MaxTargetTransformPrefixBytes || s[0] != '/' {
		return false
	}
	isHex := func(c byte) bool {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f || c == '#' || (!allowQuery && c == '?') {
			return false
		}
		if c == '%' {
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return false
			}
			i += 2
		}
	}
	return true
}

func resolveServiceEndpoint(svc model.Service) (proto, host string, port int, path string, err error) {
	if svc.URL != "" {
		u, err := url.Parse(svc.URL)
		if err != nil {
			return "", "", 0, "", fmt.Errorf("invalid service url %q: %w", svc.URL, err)
		}
		proto = u.Scheme
		host = u.Hostname()
		if p := u.Port(); p != "" {
			port, err = strconv.Atoi(p)
			if err != nil || port <= 0 || port > 65535 {
				return "", "", 0, "", fmt.Errorf("invalid port in service url %q", svc.URL)
			}
		} else if proto == "https" {
			port = 443
		} else {
			port = 80
		}
		path = u.EscapedPath()
		return proto, host, port, path, nil
	}
	proto = svc.Protocol
	if proto == "" {
		proto = "http"
	}
	host = svc.Host
	if host == "" {
		return "", "", 0, "", fmt.Errorf("service %q must specify url or host", svc.Name)
	}
	port = svc.Port
	if port == 0 {
		if proto == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	if port < 1 || port > 65535 {
		return "", "", 0, "", fmt.Errorf("service %q port %d out of range", svc.Name, port)
	}
	return proto, host, port, svc.Path, nil
}

func parseHostPort(target string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, fmt.Errorf("invalid target %q (expected host:port): %w", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port in target %q", target)
	}
	return host, port, nil
}

func normalizeCIDR(raw string) (string, error) {
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return "", err
		}
		if !p.Addr().Is4() {
			return "", fmt.Errorf("only IPv4 CIDR is supported")
		}
		return p.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return "", err
	}
	if !addr.Is4() {
		return "", fmt.Errorf("only IPv4 address is supported")
	}
	return addr.String() + "/32", nil
}

func isValidHexSeed(s string) bool {
	if len(s) != 32 {
		return false
	}
	nonZero := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			if c != '0' {
				nonZero = true
			}
			continue
		}
		return false
	}
	return nonZero
}

func allocateIdent(raw string, used map[string]bool) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	base := b.String()
	if base == "" || (base[0] >= '0' && base[0] <= '9') {
		base = "k_" + base
	}
	ident := base
	for suffix := 2; used[ident]; suffix++ {
		ident = fmt.Sprintf("%s_%d", base, suffix)
	}
	used[ident] = true
	return ident
}

func firstPath(paths []string) string {
	if len(paths) == 0 {
		return "/"
	}
	return paths[0]
}

func hasHeaderPredicate(headers map[string][]string) bool {
	for _, vals := range headers {
		if len(vals) > 0 {
			return true
		}
	}
	return false
}

func isAuthOwnedOrKeyHeader(hdr string, ka *model.KeyAuthConfig) bool {
	target := strings.ToLower(hdr)
	switch target {
	case "x-consumer-username",
		"x-consumer-custom-id",
		"x-consumer-id",
		"x-consumer-groups",
		"x-credential-identifier",
		"x-anonymous",
		"x-anonymous-consumer":
		return true
	}
	if ka != nil {
		for _, kn := range ka.KeyNames {
			if strings.ToLower(kn) == target {
				return true
			}
		}
	}
	return false
}

func routeAcceptsOptions(rt model.Route) bool {
	if len(rt.Methods) == 0 {
		return true
	}
	for _, m := range rt.Methods {
		if strings.EqualFold(m, "OPTIONS") {
			return true
		}
	}
	return false
}

func mutatedHashHeaderSource(hashHeader string, eff effectivePlugins, preserveHost bool) string {
	target := strings.ToLower(hashHeader)
	if !preserveHost && target == "host" {
		return "preserve_host=false"
	}
	if eff.requestTransformer != nil {
		for _, h := range eff.requestTransformer.remove {
			if strings.ToLower(h) == target {
				return "request-transformer remove.headers"
			}
		}
		for _, kv := range eff.requestTransformer.replace {
			if strings.ToLower(kv.name) == target {
				return "request-transformer replace.headers"
			}
		}
		for _, kv := range eff.requestTransformer.add {
			if strings.ToLower(kv.name) == target {
				return "request-transformer add.headers"
			}
		}
		for _, kv := range eff.requestTransformer.append {
			if strings.ToLower(kv.name) == target {
				return "request-transformer append.headers"
			}
		}
	}
	if eff.keyAuth != nil {
		if eff.keyAuth.HideCredentials {
			for _, kn := range eff.keyAuth.KeyNames {
				if strings.ToLower(kn) == target {
					return "key-auth hide_credentials"
				}
			}
		}
		switch target {
		case "x-consumer-username",
			"x-consumer-custom-id",
			"x-consumer-id",
			"x-credential-identifier",
			"x-anonymous",
			"x-anonymous-consumer",
			"x-consumer-groups":
			return "key-auth identity header"
		}
	}
	if eff.correlationID != nil {
		hdr := eff.correlationID.HeaderName
		if hdr == "" {
			hdr = "Kong-Request-ID"
		}
		if strings.ToLower(hdr) == target {
			return "correlation-id"
		}
	}
	return ""
}

func routeProtocolGuard(protocols []string) string {
	if len(protocols) == 0 {
		return ""
	}
	hasHTTP := false
	hasHTTPS := false
	for _, p := range protocols {
		if p == "http" {
			hasHTTP = true
		} else if p == "https" {
			hasHTTPS = true
		}
	}
	if hasHTTPS && !hasHTTP {
		return "guard req.isTls else { return 426 }"
	}
	if hasHTTP && !hasHTTPS {
		return "guard !req.isTls else { return 404 }"
	}
	return ""
}

func pathHasRutCaptureSyntax(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if strings.HasPrefix(seg, ":") || strings.HasPrefix(seg, "*") {
			return true
		}
	}
	return false
}

// kongHostScore mirrors include/rut/common/route_host.h:route_host_match_score:
// no host = 0, wildcard = fixed-part length (len - 1), exact host = 512.
func kongHostScore(h string) int {
	h = normalizeKongHost(h)
	if h == "" {
		return 0
	}
	if strings.HasPrefix(h, "*.") || strings.HasSuffix(h, ".*") {
		return len(h) - 1
	}
	return 512
}

// isSupportedRutRouteMethod mirrors src/compiler/parser.cc:is_method_keyword.
func isSupportedRutRouteMethod(methodUpper string) bool {
	switch methodUpper {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
		return true
	default:
		return false
	}
}

// isValidRutRouteHost mirrors include/rut/common/route_host.h:route_host_pattern_valid.
func isValidRutRouteHost(host string) bool {
	if len(host) < 1 || len(host) > 253 {
		return false
	}
	if host[0] == '[' {
		if host[len(host)-1] != ']' {
			return false
		}
		inner := host[1 : len(host)-1]
		if strings.ContainsRune(inner, '%') {
			return false
		}
		addr, err := netip.ParseAddr(inner)
		return err == nil && addr.Is6() && !addr.Is4In6()
	}
	s := host
	if len(s) > 2 && strings.HasPrefix(s, "*.") {
		s = s[2:]
	} else if len(s) > 2 && strings.HasSuffix(s, ".*") {
		s = s[:len(s)-2]
	}
	labelLen := 0
	var prev byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c == '.' {
			if labelLen == 0 || prev == '-' {
				return false
			}
			labelLen = 0
		} else {
			labelLen++
			if labelLen > 63 {
				return false
			}
			isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
			if (!isAlnum && c != '-') || (labelLen == 1 && c == '-') {
				return false
			}
		}
		prev = c
	}
	return labelLen != 0 && prev != '-'
}

// kongCategoryScore mirrors Kong 3.9.1 traditional router category ranking
// (kong/router/traditional.lua:674-680): headers > host > path > method.
func kongCategoryScore(hasHeaders, hasHost, hasOriginalPaths, hasMethod bool) (count, mask int) {
	if hasHeaders {
		count++
		mask |= 0x20
	}
	if hasHost {
		count++
		mask |= 0x10
	}
	if hasOriginalPaths {
		count++
		mask |= 0x08
	}
	if hasMethod {
		count++
		mask |= 0x04
	}
	return count, mask
}

func pathsOverlap(a, b string) bool {
	return routePathCovers(a, b) || routePathCovers(b, a)
}

func normalizeKongHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func hostsOverlap(a, b string) bool {
	a = normalizeKongHost(a)
	b = normalizeKongHost(b)
	if a == "" || b == "" || a == b {
		return true
	}
	aLead := strings.HasPrefix(a, "*.")
	aTrail := strings.HasSuffix(a, ".*")
	bLead := strings.HasPrefix(b, "*.")
	bTrail := strings.HasSuffix(b, ".*")

	// A leading wildcard (*.suffix) and a trailing wildcard (prefix.*) can both
	// match a host combining both affixes (e.g. *.com and api.* both match api.com).
	if (aLead && bTrail) || (bLead && aTrail) {
		return true
	}
	if aLead && bLead {
		sa, sb := a[1:], b[1:]
		return strings.HasSuffix(sa, sb) || strings.HasSuffix(sb, sa)
	}
	if aTrail && bTrail {
		pa, pb := a[:len(a)-1], b[:len(b)-1]
		return strings.HasPrefix(pa, pb) || strings.HasPrefix(pb, pa)
	}
	if aLead {
		return strings.HasSuffix(b, a[1:]) && len(b) > len(a[1:])
	}
	if bLead {
		return strings.HasSuffix(a, b[1:]) && len(a) > len(b[1:])
	}
	if aTrail {
		return strings.HasPrefix(b, a[:len(a)-1]) && len(b) > len(a[:len(a)-1])
	}
	if bTrail {
		return strings.HasPrefix(a, b[:len(b)-1]) && len(a) > len(b[:len(b)-1])
	}
	return false
}

func canonicalRoutePath(path string) string {
	trimmed := strings.TrimRight(path, "/")
	if trimmed == "" {
		return "/"
	}
	return trimmed
}

func routePathCovers(fallbackPath, candidatePath string) bool {
	normFallback := canonicalRoutePath(fallbackPath)
	normCandidate := canonicalRoutePath(candidatePath)
	if normFallback == "/" || normFallback == normCandidate {
		return true
	}
	return strings.HasPrefix(normCandidate, normFallback+"/")
}
