package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/hurricane1026/Rut/helpers/xds-bridge/pkg/bridge"
	"github.com/hurricane1026/Rut/helpers/xds-bridge/pkg/xds"
)

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rut-xds-bridge", flag.ContinueOnError)
	fs.SetOutput(stderr)

	inputPath := fs.String("input", "", "Path to Envoy v3 xDS snapshot JSON file (required)")
	outRutPath := fs.String("out-rut", "", "Path to write generated .rut source ('-' for stdout)")
	outEndpointsPath := fs.String("out-endpoints", "", "Path to write RUTE v1 binary endpoint snapshot")
	outFramePath := fs.String("out-frame", "", "Path to write RUTH v1 ApplyEndpointSnapshot control frame")
	generation := fs.Uint64("generation", 1, "Monotonic snapshot generation (>= 1)")
	analyze := fs.Bool("analyze", false, "Print JSON Envoy migration compatibility report to stdout")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: rut-xds-bridge --input xds.json [--out-rut routes.rut] [--out-endpoints endpoints.bin] [--out-frame frame.bin] [--generation N] [--analyze]\n\n")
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
	if *analyze && *outRutPath == "-" {
		fmt.Fprintln(stderr, "error: --analyze and --out-rut - cannot both write to stdout")
		return 2
	}

	f, err := os.Open(*inputPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: open input: %v\n", err)
		return 1
	}
	defer f.Close()

	snap, err := xds.DecodeSnapshot(f)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if *analyze {
		report := bridge.AnalyzeSnapshot(snap)
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "error: marshal compatibility report: %v\n", err)
			return 1
		}
		data = append(data, '\n')
		if _, err := stdout.Write(data); err != nil {
			fmt.Fprintf(stderr, "error: write compatibility report: %v\n", err)
			return 1
		}
	}

	needRut := *outRutPath != "" || (!*analyze && *outEndpointsPath == "" && *outFramePath == "")
	needBinary := *outEndpointsPath != "" || *outFramePath != ""
	if !needRut && !needBinary {
		return 0
	}

	var res *bridge.TranslationResult
	var clusterIDs map[string]uint32
	if needRut {
		res, err = bridge.TranslateSnapshot(snap)
		if err != nil {
			fmt.Fprintf(stderr, "error: translate: %v\n", err)
			return 1
		}
		for _, d := range res.Diagnostics {
			fmt.Fprintf(stderr, "warning: [%s] %s: %s\n", d.Severity, d.Resource, d.Message)
		}
		clusterIDs = res.ClusterIDs
	} else {
		clusterIDs, err = bridge.AssignClusterIDs(snap)
		if err != nil {
			fmt.Fprintf(stderr, "error: assign cluster IDs: %v\n", err)
			return 1
		}
	}

	// Build and encode all requested outputs in memory before atomically
	// replacing any destination files so validation errors never leave partial state.
	var epSnap *bridge.EndpointSnapshot
	var encodedEndpoints []byte
	var encodedFrame []byte

	if needBinary {
		epSnap, err = bridge.BuildEndpointSnapshot(*generation, snap.Endpoints, clusterIDs, nil)
		if err != nil {
			fmt.Fprintf(stderr, "error: build endpoint snapshot: %v\n", err)
			return 1
		}
		if *outEndpointsPath != "" {
			encodedEndpoints, err = bridge.EncodeEndpointSnapshot(epSnap)
			if err != nil {
				fmt.Fprintf(stderr, "error: encode endpoint snapshot: %v\n", err)
				return 1
			}
		}
		if *outFramePath != "" {
			encodedFrame, err = bridge.BuildControlFrame(*generation, epSnap)
			if err != nil {
				fmt.Fprintf(stderr, "error: build control frame: %v\n", err)
				return 1
			}
		}
	}

	if *outRutPath != "" {
		if *outRutPath == "-" {
			if _, err := io.WriteString(stdout, res.RutSource); err != nil {
				fmt.Fprintf(stderr, "error: write stdout: %v\n", err)
				return 1
			}
		} else {
			if err := bridge.WriteAtomicSnapshot(*outRutPath, []byte(res.RutSource)); err != nil {
				fmt.Fprintf(stderr, "error: write rut source: %v\n", err)
				return 1
			}
		}
	}

	if *outEndpointsPath != "" {
		if err := bridge.WriteAtomicSnapshot(*outEndpointsPath, encodedEndpoints); err != nil {
			fmt.Fprintf(stderr, "error: write endpoint snapshot: %v\n", err)
			return 1
		}
	}

	if *outFramePath != "" {
		if err := bridge.WriteAtomicSnapshot(*outFramePath, encodedFrame); err != nil {
			fmt.Fprintf(stderr, "error: write control frame: %v\n", err)
			return 1
		}
	}

	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
