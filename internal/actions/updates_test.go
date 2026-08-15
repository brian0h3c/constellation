package actions

import (
	"errors"
	"strings"
	"testing"
)

func TestCommandForRefusesShellMetacharacters(t *testing.T) {
	upgradable := map[string]bool{"curl": true}
	bad := []string{
		"curl; rm -rf /",
		"curl && reboot",
		"$(reboot)",
		"`reboot`",
		"curl|tee",
		"--reinstall",
		"../../etc/passwd",
		"CURL",
	}
	for _, name := range bad {
		_, err := commandFor(Request{Kind: "packages", Packages: []string{name}, Upgradable: upgradable})
		if err == nil {
			t.Errorf("accepted package name %q", name)
		}
	}
}

// The test above is also satisfied by the upgradable-set check, so this one
// puts each malicious name into that set. Only the name pattern can refuse it
// here, which is what makes this a test of the pattern.
func TestPackageNamesAreRefusedOnShapeAlone(t *testing.T) {
	bad := []string{
		"curl; rm -rf /",
		"curl && reboot",
		"$(reboot)",
		"curl|tee",
		"curl \n reboot",
		"--reinstall",
		"../../etc/passwd",
	}
	for _, name := range bad {
		_, err := commandFor(Request{
			Kind:       "packages",
			Packages:   []string{name},
			Upgradable: map[string]bool{name: true},
		})
		if !errors.Is(err, ErrBadPackage) {
			t.Errorf("accepted %q even though it is not a package name (err=%v)", name, err)
		}
	}
}

// A valid name is not enough: apt must already be offering that package, so a
// caller cannot use this route to install something new.
func TestCommandForRefusesPackagesWithNoUpdate(t *testing.T) {
	_, err := commandFor(Request{
		Kind:       "packages",
		Packages:   []string{"netcat-traditional"},
		Upgradable: map[string]bool{"curl": true},
	})
	if !errors.Is(err, ErrBadPackage) {
		t.Fatalf("expected the package to be refused, got %v", err)
	}
}

func TestCommandForBuildsAnExpectedUpgrade(t *testing.T) {
	argv, err := commandFor(Request{
		Kind:       "packages",
		Packages:   []string{"curl", "libssl3t64"},
		Upgradable: map[string]bool{"curl": true, "libssl3t64": true},
	})
	if err != nil {
		t.Fatal(err)
	}

	line := strings.Join(argv, " ")
	for _, want := range []string{"apt-get", "-y", "install --only-upgrade", "curl", "libssl3t64", "--force-confold"} {
		if !strings.Contains(line, want) {
			t.Fatalf("%q missing from %q", want, line)
		}
	}
	if strings.Contains(line, "dist-upgrade") || strings.Contains(line, "remove") {
		t.Fatalf("unexpected verb in %q", line)
	}
}

func TestCommandForRejectsUnknownVerbs(t *testing.T) {
	for _, kind := range []string{"remove", "purge", "dist-upgrade", "", "install"} {
		if _, err := commandFor(Request{Kind: kind}); err == nil {
			t.Errorf("accepted kind %q", kind)
		}
	}
}

func TestCommandForRequiresPackages(t *testing.T) {
	if _, err := commandFor(Request{Kind: "packages"}); !errors.Is(err, ErrNoPackages) {
		t.Fatalf("expected an empty selection to be refused, got %v", err)
	}
}

// The dry run is only a guardrail if removals are actually spotted in it.
func TestRemovedPackagesReadsAptSimulation(t *testing.T) {
	simulation := strings.Join([]string{
		"NOTE: This is only a simulation!",
		"Inst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])",
		"Remv php8.3-fpm [8.3.6-0ubuntu0.24.04.5]",
		"Remv libapache2-mod-php8.3 [8.3.6-0ubuntu0.24.04.5]",
		"Conf libssl3t64 (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])",
	}, "\n")

	removed := removedPackages(simulation)
	if len(removed) != 2 || removed[0] != "php8.3-fpm" || removed[1] != "libapache2-mod-php8.3" {
		t.Fatalf("got %v", removed)
	}
	if len(removedPackages("Inst curl [1] (2 x [amd64])")) != 0 {
		t.Fatal("a simulation with no removals reported one")
	}
}

func TestRunnerRefusesASecondJobWhileOneIsRunning(t *testing.T) {
	runner := NewRunner("")
	runner.running = true

	if _, err := runner.Start(Request{Kind: "refresh"}); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected the runner to be busy, got %v", err)
	}
}
