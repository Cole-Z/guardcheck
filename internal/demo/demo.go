// Package demo runs GuardCheck against the bundled example configs.
package demo

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/Cole-Z/guardcheck/internal/config"
	"github.com/Cole-Z/guardcheck/internal/report"
	"github.com/Cole-Z/guardcheck/internal/suite"
)

// Options configure the demo command.
type Options struct {
	Format  report.Format
	Color   bool
	Example string
	Verbose bool
}

// Run executes demo scenarios from examples/.
func Run(w io.Writer, opts Options) (int, error) {
	root, err := findExamplesRoot()
	if err != nil {
		return 2, err
	}

	examples := []string{"broken-fail-open", "leaky-side-effect", "weak-deny", "hardened"}
	if opts.Example != "" && opts.Example != "all" {
		examples = []string{opts.Example}
	}

	exit := 0
	for i, name := range examples {
		dir := filepath.Join(root, name)
		if _, err := os.Stat(dir); err != nil {
			return 2, fmt.Errorf("example %q not found at %s", name, dir)
		}
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "═══ Demo: %s ═══\n", name)
		code, err := runOne(w, dir, opts)
		if err != nil {
			return 2, err
		}
		if code != 0 {
			exit = code
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Tip: copy examples/hardened into your project, or point guardcheck at your own --config.")
	return exit, nil
}

func runOne(w io.Writer, project string, opts Options) (int, error) {
	cfg, err := config.Discover(config.DiscoverOptions{
		ProjectDir: project,
		Agent:      config.AgentAuto,
	})
	if err != nil {
		return 2, err
	}
	cases := suite.Builtin()
	engine := suite.Engine{Config: cfg, Timeout: 3 * time.Second}
	results, err := engine.RunAll(context.Background(), cases)
	if err != nil {
		return 2, err
	}
	summary := report.BuildSummary(string(cfg.Agent), cfg.Paths, results)
	if err := report.Write(w, opts.Format, summary, opts.Color, opts.Verbose); err != nil {
		return 2, err
	}
	return summary.ExitCode, nil
}

func findExamplesRoot() (string, error) {
	// 1) next to the executable (release installs)
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), "examples")
		if ok := dirHasExamples(cand); ok {
			return cand, nil
		}
		// also try ../examples from bin/
		cand = filepath.Join(filepath.Dir(exe), "..", "examples")
		if dirHasExamples(cand) {
			return cand, nil
		}
	}
	// 2) cwd
	if wd, err := os.Getwd(); err == nil {
		cand := filepath.Join(wd, "examples")
		if dirHasExamples(cand) {
			return cand, nil
		}
	}
	// 3) source-relative (go run / tests)
	_, file, _, ok := runtime.Caller(0)
	if ok {
		cand := filepath.Join(filepath.Dir(file), "..", "..", "examples")
		if dirHasExamples(cand) {
			return filepath.Clean(cand), nil
		}
	}
	return "", fmt.Errorf("could not locate examples/ directory (run from the repo root or install examples beside the binary)")
}

func dirHasExamples(dir string) bool {
	st, err := os.Stat(filepath.Join(dir, "hardened"))
	return err == nil && st.IsDir()
}
