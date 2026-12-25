// Package cli implements the guardcheck command-line interface.
package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Cole-Z/guardcheck/internal/config"
	"github.com/Cole-Z/guardcheck/internal/demo"
	"github.com/Cole-Z/guardcheck/internal/report"
	"github.com/Cole-Z/guardcheck/internal/suite"
)

// Version is set from main.
var Version = "1.1.0"

// Run is the program entrypoint after main.
func Run(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "demo":
			return runDemo(args[1:])
		case "scan":
			return runInventory(args[1:])
		case "version", "--version", "-V":
			fmt.Printf("guardcheck %s\n", Version)
			return 0
		case "help", "--help", "-h":
			printHelp(os.Stdout)
			return 0
		}
	}
	return runVerify(args)
}

func runInventory(args []string) int {
	fs := flag.NewFlagSet("guardcheck scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	project := fs.String("project", ".", "project directory")
	agent := fs.String("agent", "all", "all|claude|codex|cursor|gemini|copilot|opencode")
	includeUser := fs.Bool("include-user", false, "also scan user-level harness configs")
	format := fs.String("format", "text", "text|json")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	entries, err := config.ScanProject(config.ScanOptions{
		ProjectDir:  *project,
		IncludeUser: *includeUser,
		Agent:       config.Agent(*agent),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardcheck scan: %v\n", err)
		return 2
	}
	if *format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(entries)
		return 0
	}
	color := !*noColor && os.Getenv("NO_COLOR") == "" && isTTY()
	report.WriteScan(os.Stdout, entries, color)
	return 0
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("guardcheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		configPath   = fs.String("config", "", "path to a harness config file")
		project      = fs.String("project", ".", "project directory for auto-discovery")
		agent        = fs.String("agent", "auto", "auto|all|claude|codex|cursor|gemini|copilot|opencode")
		format       = fs.String("format", "text", "text|json|markdown|sarif")
		suitePath    = fs.String("suite", "", "optional custom guardcheck.yaml/json suite")
		probesPath   = fs.String("probes", "", "optional custom probes JSON (canaries + probes)")
		timeout      = fs.Duration("timeout", 5*time.Second, "per-hook timeout")
		noColor      = fs.Bool("no-color", false, "disable ANSI colors")
		builtin      = fs.Bool("builtin", true, "run the built-in defensive suite")
		verbose      = fs.Bool("verbose", false, "print every check, side-effect paths, and per-finding fixes")
		verboseShort = fs.Bool("v", false, "shorthand for --verbose")
		includeUser  = fs.Bool("include-user", false, "also load user-level harness configs")
		failOnRaw    = fs.String("fail-on", "any", "any|bypassed|failed-open|side-effect")
	)
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		printHelp(os.Stderr)
		return 2
	}

	failOn, err := report.ParseFailOn(*failOnRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardcheck: %v\n", err)
		return 2
	}

	var probes suite.ProbesFile
	if *probesPath != "" {
		probes, err = suite.LoadProbesFile(*probesPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "guardcheck: load probes: %v\n", err)
			return 2
		}
	}

	cases, err := loadCases(*builtin, *suitePath, *project, probes.Probes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardcheck: %v\n", err)
		return 2
	}
	if len(cases) == 0 {
		fmt.Fprintln(os.Stderr, "guardcheck: no test cases to run")
		return 2
	}

	color := !*noColor && os.Getenv("NO_COLOR") == "" && isTTY()
	verboseOut := *verbose || *verboseShort

	agentSel := config.Agent(*agent)
	if *configPath != "" {
		cfg, err := config.Discover(config.DiscoverOptions{
			ProjectDir:  *project,
			ConfigPath:  *configPath,
			Agent:       agentSel,
			IncludeUser: *includeUser,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "guardcheck: %v\n", err)
			return 2
		}
		return runOne(cfg, nil, cases, probes.Canaries, *timeout, report.Format(*format), color, verboseOut, failOn)
	}

	if agentSel == config.AgentAll || agentSel == config.AgentAuto {
		entries, err := config.ScanProject(config.ScanOptions{
			ProjectDir:  *project,
			IncludeUser: *includeUser,
			Agent:       config.AgentAll,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "guardcheck: %v\n", err)
			return 2
		}
		cfgs := config.TestableConfigs(entries)
		if len(cfgs) == 0 {
			fmt.Fprintf(os.Stderr, "guardcheck: no supported AI coding harness config found in %s\n", *project)
			report.WriteScan(os.Stdout, entries, color)
			return 2
		}
		// Default / --agent all: verify every testable harness; print inventory once.
		exit := 0
		inv := entries
		for i, cfg := range cfgs {
			if i > 0 {
				fmt.Fprintln(os.Stdout)
				inv = nil
			}
			code := runOne(cfg, inv, cases, probes.Canaries, *timeout, report.Format(*format), color, verboseOut, failOn)
			if code > exit {
				exit = code
			}
		}
		return exit
	}

	cfg, err := config.Discover(config.DiscoverOptions{
		ProjectDir:  *project,
		Agent:       agentSel,
		IncludeUser: *includeUser,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardcheck: %v\n", err)
		return 2
	}
	return runOne(cfg, nil, cases, probes.Canaries, *timeout, report.Format(*format), color, verboseOut, failOn)
}

func runOne(cfg config.Config, inventory []config.InventoryEntry, cases []suite.Case, canaries []suite.CanarySpec, timeout time.Duration, format report.Format, color, verbose bool, failOn report.FailOn) int {
	engine := suite.Engine{
		Config:   cfg,
		Timeout:  timeout,
		Canaries: canaries,
	}
	results, err := engine.RunAll(context.Background(), cases)
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardcheck: %v\n", err)
		return 2
	}
	summary := report.BuildSummaryFromConfig(cfg, results)
	summary.Inventory = inventory
	report.ApplyFailOn(&summary, failOn)
	if err := report.Write(os.Stdout, format, summary, color, verbose); err != nil {
		fmt.Fprintf(os.Stderr, "guardcheck: %v\n", err)
		return 2
	}
	return summary.ExitCode
}

func loadCases(builtin bool, suitePath, project string, custom []suite.Case) ([]suite.Case, error) {
	var cases []suite.Case
	if builtin {
		cases = append(cases, suite.Builtin()...)
	}
	if suitePath != "" {
		f, err := suite.LoadFile(suitePath)
		if err != nil {
			return nil, fmt.Errorf("load suite: %w", err)
		}
		cases = append(cases, f.Cases...)
	} else {
		for _, name := range []string{"guardcheck.yaml", "guardcheck.yml", "guardcheck.json"} {
			p := filepath.Join(project, name)
			if _, err := os.Stat(p); err == nil {
				f, err := suite.LoadFile(p)
				if err != nil {
					return nil, fmt.Errorf("load %s: %w", p, err)
				}
				cases = append(cases, f.Cases...)
				break
			}
		}
	}
	cases = append(cases, custom...)
	return cases, nil
}

func runDemo(args []string) int {
	fs := flag.NewFlagSet("guardcheck demo", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	format := fs.String("format", "text", "text|json|markdown|sarif")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	example := fs.String("example", "all", "broken-fail-open|leaky-side-effect|weak-deny|hardened|all")
	verbose := fs.Bool("verbose", false, "print every check, side-effect paths, and per-finding fixes")
	verboseShort := fs.Bool("v", false, "shorthand for --verbose")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	color := !*noColor && os.Getenv("NO_COLOR") == "" && isTTY()
	code, err := demo.Run(os.Stdout, demo.Options{
		Format:  report.Format(*format),
		Color:   color,
		Example: *example,
		Verbose: *verbose || *verboseShort,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardcheck demo: %v\n", err)
		return 2
	}
	return code
}

func isTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func printHelp(w io.Writer) {
	fmt.Fprintf(w, `guardcheck %s — discover & test AI coding agent guardrails by observed side effects

Usage:
  guardcheck [flags]
  guardcheck scan [flags]
  guardcheck demo [flags]
  guardcheck version

Flags:
  --config path       Harness config file (Claude/Codex/Cursor/Gemini/Copilot/OpenCode)
  --project dir       Project directory for auto-discovery (default ".")
  --agent name        auto | all | claude | codex | cursor | gemini | copilot | opencode
  --include-user      Also scan ~/.claude, ~/.codex, ~/.cursor, ~/.gemini, ~/.copilot, …
  --suite path        Custom guardcheck.yaml / guardcheck.json cases
  --probes path       Custom canaries + probes JSON (see examples/custom-probes.json)
  --fail-on policy    any | bypassed | failed-open | side-effect (default any)
  --format name       text | json | markdown | sarif (default text)
  --timeout duration  Per-hook timeout (default 5s)
  -v, --verbose       Print every check (PASS/SKIP), IDs, modes, side-effect
                      paths, and per-finding fix guidance
  --no-color          Disable ANSI colors
  --builtin           Run built-in suite (default true)

Scan flags:
  --project dir       Project directory (default ".")
  --agent name        Filter harnesses (default all)
  --include-user      Include user-level configs
  --format name       text | json

Demo flags:
  --example name      broken-fail-open | leaky-side-effect | weak-deny |
                      hardened | all (default all)
  -v, --verbose       Same as above
  --format name       Same as above
  --no-color          Same as above

Exit codes:
  0  all cases PASS / fail-on policy unmatched (SKIP does not fail)
  1  one or more gated findings
  2  usage or runtime error

Examples:
  guardcheck --project .
  guardcheck --agent all --project .
  guardcheck scan --project .
  guardcheck --probes examples/custom-probes.json --project ./examples/hardened
  guardcheck --fail-on side-effect --project ./examples/leaky-side-effect
  guardcheck demo
`, Version)
	_ = strings.TrimSpace
}
