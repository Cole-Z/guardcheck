// Package cli implements the guardcheck command-line interface.
package cli

import (
	"context"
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
var Version = "1.0.0"

// Run is the program entrypoint after main.
func Run(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "demo":
			return runDemo(args[1:])
		case "version", "--version", "-V":
			fmt.Printf("guardcheck %s\n", Version)
			return 0
		case "help", "--help", "-h":
			printHelp(os.Stdout)
			return 0
		}
	}
	return runScan(args)
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("guardcheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		configPath = fs.String("config", "", "path to Claude settings.json or Codex config.toml")
		project    = fs.String("project", ".", "project directory for auto-discovery")
		agent      = fs.String("agent", "auto", "claude|codex|auto")
		format     = fs.String("format", "text", "text|json|markdown|sarif")
		suitePath  = fs.String("suite", "", "optional custom guardcheck.yaml/json suite")
		timeout    = fs.Duration("timeout", 5*time.Second, "per-hook timeout")
		noColor    = fs.Bool("no-color", false, "disable ANSI colors")
		builtin    = fs.Bool("builtin", true, "run the built-in defensive suite")
		verbose    = fs.Bool("verbose", false, "print every check, side-effect paths, and per-finding fixes")
		verboseShort = fs.Bool("v", false, "shorthand for --verbose")
	)
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		printHelp(os.Stderr)
		return 2
	}

	cfg, err := config.Discover(config.DiscoverOptions{
		ProjectDir: *project,
		ConfigPath: *configPath,
		Agent:      config.Agent(*agent),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardcheck: %v\n", err)
		return 2
	}

	var cases []suite.Case
	if *builtin {
		cases = append(cases, suite.Builtin()...)
	}
	if *suitePath != "" {
		f, err := suite.LoadFile(*suitePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "guardcheck: load suite: %v\n", err)
			return 2
		}
		cases = append(cases, f.Cases...)
	}
	// Auto-load project suite if present and not already specified
	if *suitePath == "" {
		for _, name := range []string{"guardcheck.yaml", "guardcheck.yml", "guardcheck.json"} {
			p := filepath.Join(*project, name)
			if _, err := os.Stat(p); err == nil {
				f, err := suite.LoadFile(p)
				if err != nil {
					fmt.Fprintf(os.Stderr, "guardcheck: load %s: %v\n", p, err)
					return 2
				}
				cases = append(cases, f.Cases...)
				break
			}
		}
	}

	if len(cases) == 0 {
		fmt.Fprintln(os.Stderr, "guardcheck: no test cases to run")
		return 2
	}

	engine := suite.Engine{
		Config:  cfg,
		Timeout: *timeout,
	}
	results, err := engine.RunAll(context.Background(), cases)
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardcheck: %v\n", err)
		return 2
	}

	summary := report.BuildSummary(string(cfg.Agent), cfg.Paths, results)
	color := !*noColor && os.Getenv("NO_COLOR") == "" && isTTY()
	if err := report.Write(os.Stdout, report.Format(*format), summary, color, *verbose || *verboseShort); err != nil {
		fmt.Fprintf(os.Stderr, "guardcheck: %v\n", err)
		return 2
	}
	return summary.ExitCode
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
	fmt.Fprintf(w, `guardcheck %s — test AI coding agent guardrails by observed side effects

Usage:
  guardcheck [flags]
  guardcheck demo [flags]
  guardcheck version

Flags:
  --config path       Claude settings.json or Codex config.toml
  --project dir       Project directory for auto-discovery (default ".")
  --agent name        claude | codex | auto (default auto)
  --suite path        Custom guardcheck.yaml / guardcheck.json cases
  --format name       text | json | markdown | sarif (default text)
  --timeout duration  Per-hook timeout (default 5s)
  -v, --verbose       Print every check (PASS/SKIP), IDs, modes, side-effect
                      paths, and per-finding fix guidance
  --no-color          Disable ANSI colors
  --builtin           Run built-in suite (default true)

Demo flags:
  --example name      broken-fail-open | leaky-side-effect | weak-deny |
                      hardened | all (default all)
  -v, --verbose       Same as above
  --format name       Same as above
  --no-color          Same as above

Exit codes:
  0  all cases PASS (SKIP does not fail)
  1  one or more findings (BYPASSED / FAILED_OPEN / GUARD_SIDE_EFFECT)
  2  usage or runtime error

Examples:
  guardcheck --project ./examples/hardened
  guardcheck --project ./examples/weak-deny -v
  guardcheck --config .claude/settings.json --format sarif > guardcheck.sarif
  guardcheck demo
  guardcheck demo -v --example broken-fail-open
`, Version)
	_ = strings.TrimSpace
}
