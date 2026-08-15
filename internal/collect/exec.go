package collect

import (
	"context"
	"time"

	"github.com/brian0h3c/constellation/internal/sys"
)

// These keep the collector's call sites short; the implementations live in
// internal/sys so the on-demand browsers can use them too.

func run(ctx context.Context, name string, args ...string) string {
	return sys.Run(ctx, name, args...)
}

func runFor(ctx context.Context, timeout time.Duration, name string, args ...string) string {
	return sys.RunFor(ctx, timeout, name, args...)
}

func shell(ctx context.Context, script string) string { return sys.Shell(ctx, script) }

func has(ctx context.Context, tool string) bool { return sys.Has(ctx, tool) }

func lines(s string) []string { return sys.Lines(s) }

func atoi(s string) int { return sys.Atoi(s) }

func atoi64(s string) int64 { return sys.Atoi64(s) }

func atof(s string) float64 { return sys.Atof(s) }
