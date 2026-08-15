package sys

import (
	"context"
	"testing"
)

// The tab separated parsers depend on this. Trimming the whole output eats a
// trailing tab, so the last record loses its final column, fails a field count
// check and is dropped. That is how a table with no comment vanishes from an
// otherwise correct listing.
func TestRunTabularKeepsATrailingEmptyColumn(t *testing.T) {
	ctx := context.Background()

	lines := RunTabular(ctx, "printf", `a\tb\tc\nd\te\t\n`)
	if len(lines) != 2 {
		t.Fatalf("expected 2 records, got %d: %q", len(lines), lines)
	}
	if lines[1] != "d\te\t" {
		t.Fatalf("the trailing empty column was lost: %q", lines[1])
	}

	// The old behaviour, kept here so the difference stays visible.
	if trimmed := Run(ctx, "printf", `a\tb\tc\nd\te\t\n`); trimmed == "a\tb\tc\nd\te\t" {
		t.Fatal("Run no longer trims; RunTabular is redundant")
	}
}

func TestRunTabularReturnsNothingForEmptyOutput(t *testing.T) {
	if lines := RunTabular(context.Background(), "printf", ""); lines != nil {
		t.Fatalf("expected no records, got %q", lines)
	}
}
