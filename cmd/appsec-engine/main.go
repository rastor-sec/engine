// Package main implements the appsec-engine CLI.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

// version is the engine version, injectable at build time with -ldflags.
var version = "0.1.0"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	args := os.Args[1:]
	if len(args) == 0 {
		printUsage()
		os.Exit(1)
	}

	switch args[0] {
	case "version", "--version", "-v":
		fmt.Println(version)
	case "scan":
		if err := runScan(ctx, args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `appsec-engine — software supply-chain analysis engine

Usage:
  appsec-engine scan      Analyze a repository
  appsec-engine version   Print the engine version
  appsec-engine help      Show this help

Run "appsec-engine scan --help" for scan options.
`)
}

// runScan is wired in stage 1, when the inventory pipeline is available.
func runScan(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	path := fs.String("path", ".", "repository path to analyze")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: appsec-engine scan --path <dir> [--format json|cyclonedx] [--out <file>]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	_ = path
	_ = ctx
	return fmt.Errorf("the inventory pipeline is not available in this build yet")
}
