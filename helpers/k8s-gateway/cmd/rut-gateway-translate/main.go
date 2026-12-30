package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/model"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/snapshot"
	"github.com/hurricane1026/Rut/helpers/k8s-gateway/pkg/translator"
)

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rut-gateway-translate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	inputPath := fs.String("input", "", "Path to ClusterSnapshot JSON file (required)")
	outRutPath := fs.String("out-rut", "", "Path to write generated .rut source ('-' for stdout)")
	outEndpointsPath := fs.String("out-endpoints", "", "Path to write RUTE v1 binary endpoint snapshot")
	outStatusPath := fs.String("out-status", "", "Optional path to write JSON translation status summary")
	generation := fs.Uint64("generation", 1, "Monotonic snapshot generation (>= 1)")
	strict := fs.Bool("strict", false, "Exit non-zero if any HTTPRoute has RefNotPermitted or BackendNotFound")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: rut-gateway-translate --input snapshot.json [--out-rut routes.rut] [--out-endpoints endpoints.bin] [--generation N]\n\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *inputPath == "" {
		fmt.Fprintln(stderr, "error: --input is required")
		fs.Usage()
		return 2
	}
	if *generation == 0 {
		fmt.Fprintln(stderr, "error: --generation must be >= 1")
		return 2
	}

	f, err := os.Open(*inputPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: open input: %v\n", err)
		return 1
	}
	defer f.Close()

	clusterSnap, err := model.DecodeClusterSnapshot(f)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	res, err := translator.Translate(clusterSnap)
	if err != nil {
		fmt.Fprintf(stderr, "error: translate: %v\n", err)
		return 1
	}

	if *strict && res.HasRefErrors() {
		fmt.Fprintln(stderr, "error: strict mode enabled and one or more HTTPRoutes have unresolved/unpermitted references")
		return 1
	}

	// Build and encode all requested outputs in memory before replacing any
	// destination files so validation failures leave previous outputs intact.
	var encodedEndpoints []byte
	if *outEndpointsPath != "" {
		epSnap, err := snapshot.BuildEndpointSnapshotWithServices(*generation, clusterSnap.EndpointSlices, clusterSnap.Services, res.UpstreamIDs, nil)
		if err != nil {
			fmt.Fprintf(stderr, "error: build endpoint snapshot: %v\n", err)
			return 1
		}
		encodedEndpoints, err = snapshot.EncodeEndpointSnapshot(epSnap)
		if err != nil {
			fmt.Fprintf(stderr, "error: encode endpoint snapshot: %v\n", err)
			return 1
		}
	}

	var statusBytes []byte
	if *outStatusPath != "" {
		statusBytes, err = json.MarshalIndent(res, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "error: marshal status: %v\n", err)
			return 1
		}
		statusBytes = append(statusBytes, '\n')
	}

	if *outRutPath != "" {
		if *outRutPath == "-" {
			if _, err := io.WriteString(stdout, res.RutSource); err != nil {
				fmt.Fprintf(stderr, "error: write stdout: %v\n", err)
				return 1
			}
		} else {
			if err := snapshot.WriteAtomicSnapshot(*outRutPath, []byte(res.RutSource)); err != nil {
				fmt.Fprintf(stderr, "error: write rut source: %v\n", err)
				return 1
			}
		}
	}

	if *outEndpointsPath != "" {
		if err := snapshot.WriteAtomicSnapshot(*outEndpointsPath, encodedEndpoints); err != nil {
			fmt.Fprintf(stderr, "error: write endpoint snapshot: %v\n", err)
			return 1
		}
	}

	if *outStatusPath != "" {
		if err := snapshot.WriteAtomicSnapshot(*outStatusPath, statusBytes); err != nil {
			fmt.Fprintf(stderr, "error: write status: %v\n", err)
			return 1
		}
	}

	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
