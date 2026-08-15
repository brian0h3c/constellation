// Package sys runs external commands and parses their output. It is shared by
// the inventory collector and the on-demand browsers so neither owns the other.
package sys

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const DefaultTimeout = 15 * time.Second

// Run executes a command and returns its trimmed stdout. Failures return an
// empty string: a missing tool means that fact is unknown, not fatal.
func Run(ctx context.Context, name string, args ...string) string {
	return RunFor(ctx, DefaultTimeout, name, args...)
}

func RunFor(ctx context.Context, timeout time.Duration, name string, args ...string) string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil && len(out) == 0 {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// RunErr is for callers that need to tell "failed" from "returned nothing",
// which matters when the command is changing the system rather than reading it.
func RunErr(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return strings.TrimRight(string(out), "\n"), err
}

// RunTabular is for commands whose output is tab separated, one record per
// line. It trims only the trailing newline.
//
// Run cannot be used for this: TrimSpace eats a trailing tab, so the last
// record silently loses its final column whenever that column is empty. The
// record then looks malformed and gets dropped, which is how a real table
// disappears from a listing that is otherwise correct.
func RunTabular(ctx context.Context, name string, args ...string) []string {
	ctx, cancel := context.WithTimeout(ctx, DefaultTimeout)
	defer cancel()

	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil && len(out) == 0 {
		return nil
	}

	text := strings.TrimRight(string(out), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

// Shell is only for pipelines that are genuinely awkward to express as argv.
// Never interpolate caller input into the script.
func Shell(ctx context.Context, script string) string {
	return Run(ctx, "/bin/sh", "-c", script)
}

func Has(ctx context.Context, tool string) bool {
	return Run(ctx, "/bin/sh", "-c", "command -v "+tool) != ""
}

// Lines splits command output, dropping the empty trailing element.
func Lines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func Atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func Atoi64(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}

func Atof(s string) float64 {
	f, _ := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return f
}
