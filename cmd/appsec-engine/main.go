// Package main implements the appsec-engine CLI.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/appsecuy/engine/internal/config"
	"github.com/appsecuy/engine/internal/manifests"
	"github.com/appsecuy/engine/internal/model"
	"github.com/appsecuy/engine/internal/report"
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

// runScan inventories a repository and writes the requested artifact.
func runScan(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	path := fs.String("path", ".", "repository path to analyze")
	format := fs.String("format", "json", "output format: json | cyclonedx")
	out := fs.String("out", "", "output file (default: stdout)")
	quiet := fs.Bool("quiet", false, "suppress the summary on stderr")
	var excludes []string
	fs.Func("exclude", "relative path prefix to exclude (repeatable)", func(v string) error {
		if v != "" {
			excludes = append(excludes, v)
		}
		return nil
	})
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: appsec-engine scan --path <dir> [--format json|cyclonedx] [--out <file>] [--exclude <prefix>]... [--quiet]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	cfg := config.Load()
	inventory, warnings, err := manifests.Analyze(*path, excludes, cfg.MaxFileBytes)
	if err != nil {
		return err
	}

	var artifact []byte
	switch *format {
	case "json":
		artifact, err = report.JSON(inventory)
	case "cyclonedx":
		artifact, err = report.CycloneDX(inventory, report.Options{EngineVersion: version})
	default:
		return fmt.Errorf("unsupported format %q (use json or cyclonedx)", *format)
	}
	if err != nil {
		return fmt.Errorf("render %s artifact: %w", *format, err)
	}

	if *out == "" {
		if _, err := os.Stdout.Write(artifact); err != nil {
			return err
		}
		fmt.Fprintln(os.Stdout)
	} else {
		if err := os.WriteFile(*out, artifact, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", *out, err)
		}
	}

	if !*quiet {
		ecosystems := inventory.EcosystemCount()
		fmt.Fprintf(os.Stderr, "appsec-engine %s\n", version)
		fmt.Fprintf(os.Stderr, "manifests:   %d\n", len(inventory.Manifests))
		fmt.Fprintf(os.Stderr, "dependencies: %d\n", len(inventory.Dependencies))
		for _, eco := range []model.Ecosystem{model.EcosystemNPM, model.EcosystemGo, model.EcosystemPyPI} {
			if n, ok := ecosystems[eco]; ok {
				fmt.Fprintf(os.Stderr, "  %-5s %d\n", eco, n)
			}
		}
		for _, w := range warnings {
			fmt.Fprintf(os.Stderr, "warning: %s: %s\n", w.Path, w.Err)
		}
	}
	return nil
}
