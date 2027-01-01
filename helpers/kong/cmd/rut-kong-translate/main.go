// Command rut-kong-translate converts a Kong DB-less 3.0 JSON configuration
// into idiomatic Rut (.rut) source code with fail-closed validation.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/hurricane1026/Rut/helpers/kong/pkg/model"
	"github.com/hurricane1026/Rut/helpers/kong/pkg/translator"
)

func main() {
	inputPath := flag.String("input", "", "Path to Kong DB-less JSON configuration file")
	outRut := flag.String("out-rut", "", "Path to write generated .rut source (stdout if omitted)")
	listenAddr := flag.String("listen", "", "Optional Rut listen address (e.g. 127.0.0.1:8080)")
	hashSeed := flag.String("hash-seed", "", "Optional 32-char lowercase hex seed for consistent-hashing upstreams")
	reportPath := flag.String("report", "", "Optional path to write JSON translation summary")
	allowSegmentPrefix := flag.Bool("allow-segment-prefix-paths", false, "Allow non-root paths using Rut segment-prefix matching and trailing-slash normalization instead of Kong byte-prefix matching")
	allowGcraRateLimiting := flag.Bool("allow-gcra-rate-limiting", false, "Allow lowering Kong rate-limiting plugins to Rut continuous GCRA @rateLimit instead of Kong calendar-aligned fixed-window counters")
	allowHeaderOnlyHideCredentials := flag.Bool("allow-header-only-hide-credentials", false, "Allow key-auth hide_credentials=true with header-only scrubbing (Rut cannot remove redundant query parameters)")
	allowBroadProxyCache := flag.Bool("allow-broad-proxy-cache", false, "Allow proxy-cache without enforcing Kong default content_type ([\"text/plain\", \"application/json\"]) or response_code restrictions")
	allowFirstHeaderMatch := flag.Bool("allow-first-header-match", false, "Allow route header predicates using Rut req.header (first occurrence only; Kong checks all repeated header fields)")
	allowDefaultServiceTimeouts := flag.Bool("allow-default-service-timeouts", false, "Allow services omitting read_timeout (Kong 3.9.1 defaults to 60000ms, while Rut defaults upstream_timeout to 30000ms)")
	flag.Parse()

	if *inputPath == "" {
		fmt.Fprintln(os.Stderr, "error: --input is required")
		os.Exit(2)
	}

	raw, err := os.ReadFile(*inputPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading %s: %v\n", *inputPath, err)
		os.Exit(1)
	}

	cfg, err := model.ParseConfig(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	res, err := translator.Translate(cfg, translator.Options{
		ListenAddr:                     *listenAddr,
		HashSeed:                       *hashSeed,
		AllowSegmentPrefixPaths:        *allowSegmentPrefix,
		AllowGcraRateLimiting:          *allowGcraRateLimiting,
		AllowHeaderOnlyHideCredentials: *allowHeaderOnlyHideCredentials,
		AllowBroadProxyCache:           *allowBroadProxyCache,
		AllowFirstHeaderMatch:          *allowFirstHeaderMatch,
		AllowDefaultServiceTimeouts:    *allowDefaultServiceTimeouts,
	})
	if *reportPath != "" && res != nil {
		repBytes, _ := json.MarshalIndent(res, "", "  ")
		_ = os.WriteFile(*reportPath, append(repBytes, '\n'), 0o644)
	}
	if err != nil {
		for _, d := range res.Diagnostics {
			fmt.Fprintf(os.Stderr, "diagnostic: %s\n", d.Error())
		}
		os.Exit(1)
	}

	if *outRut != "" {
		if err := os.WriteFile(*outRut, []byte(res.RutSource), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "error writing %s: %v\n", *outRut, err)
			os.Exit(1)
		}
	} else {
		fmt.Print(res.RutSource)
	}
}
