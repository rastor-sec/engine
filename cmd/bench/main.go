// Command bench runs the reachability benchmark and exits non-zero on a
// regression.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/rastor-sec/engine/benchmark"
)

func main() {
	jsonOut := flag.Bool("json", false, "emit the result as JSON")
	flag.Parse()

	result, err := benchmark.Run(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, "benchmark:", err)
		os.Exit(2)
	}
	if *jsonOut {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		_ = encoder.Encode(result)
	} else {
		fmt.Print(benchmark.FormatText(result))
	}
	if len(result.Failures) > 0 {
		os.Exit(1)
	}
}
