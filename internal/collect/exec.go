package collect

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const defaultTimeout = 15 * time.Second

// run executes a command and returns its trimmed stdout. Failures return an
// empty string: a missing tool means that fact is unknown, not fatal.
func run(ctx context.Context, name string, args ...string) string {
	return runFor(ctx, defaultTimeout, name, args...)
}

func runFor(ctx context.Context, timeout time.Duration, name string, args ...string) string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil && len(out) == 0 {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// shell is only for pipelines that are genuinely awkward to express as argv.
func shell(ctx context.Context, script string) string {
	return run(ctx, "/bin/sh", "-c", script)
}

func has(ctx context.Context, tool string) bool {
	return run(ctx, "/bin/sh", "-c", "command -v "+tool) != ""
}

// lines splits command output, dropping the empty trailing element.
func lines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func atoi64(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}

func atof(s string) float64 {
	f, _ := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return f
}
