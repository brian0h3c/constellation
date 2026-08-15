package collect

import (
	"context"
	"os"
	"regexp"
	"strings"
	"time"
)

// aptInst matches the simulation lines apt prints for a package it would
// change, e.g.
//
//	Inst libssl3 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])
var aptInst = regexp.MustCompile(`^Inst (\S+) \[([^\]]*)\] \((\S+) (.*)\)$`)

// updateStatus asks apt what it would do without touching anything. Simulating
// needs no lock, so this is safe to run on a timer while apt is busy.
func updateStatus(ctx context.Context) *Updates {
	if !has(ctx, "apt-get") {
		return nil
	}

	status := &Updates{
		Packages:      []PackageUpdate{},
		WouldRemove:   []string{},
		RebootReasons: []string{},
	}

	out := runFor(ctx, 60*time.Second, "apt-get",
		"-s", "-q", "-o", "Debug::NoLocking=true", "upgrade")

	for _, line := range lines(out) {
		if match := aptInst.FindStringSubmatch(line); match != nil {
			security := strings.Contains(match[4], "-security")
			status.Packages = append(status.Packages, PackageUpdate{
				Name:     match[1],
				Current:  match[2],
				Latest:   match[3],
				Origin:   archiveOf(match[4]),
				Security: security,
			})
			if security {
				status.SecurityCount++
			}
			continue
		}
		// A plain upgrade that removes something is the case worth seeing before
		// it runs, not after.
		if name, ok := strings.CutPrefix(line, "Remv "); ok {
			status.WouldRemove = append(status.WouldRemove, strings.Fields(name)[0])
		}
		if strings.HasPrefix(line, "The following packages have been kept back:") {
			status.HeldBack = true
		}
	}
	status.Count = len(status.Packages)

	if data, err := os.ReadFile("/var/run/reboot-required.pkgs"); err == nil {
		seen := map[string]bool{}
		for _, pkg := range lines(strings.TrimSpace(string(data))) {
			if pkg != "" && !seen[pkg] {
				seen[pkg] = true
				status.RebootReasons = append(status.RebootReasons, pkg)
			}
		}
	}
	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		status.RebootRequired = true
	}

	status.Unattended = unattendedEnabled()
	if info, err := os.Stat("/var/lib/apt/periodic/update-success-stamp"); err == nil {
		status.LastChecked = info.ModTime().UTC().Format(time.RFC3339)
	}

	return status
}

// archiveOf pulls the readable archive name out of apt's parenthesised tail,
// preferring the security pocket when a package is in both.
func archiveOf(tail string) string {
	if index := strings.Index(tail, " ["); index >= 0 {
		tail = tail[:index]
	}
	best := ""
	for _, part := range strings.Split(tail, ",") {
		part = strings.TrimSpace(part)
		if _, archive, found := strings.Cut(part, "/"); found {
			if best == "" || strings.Contains(archive, "-security") {
				best = archive
			}
		}
	}
	return best
}

func unattendedEnabled() bool {
	entries, err := os.ReadDir("/etc/apt/apt.conf.d")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		data, err := os.ReadFile("/etc/apt/apt.conf.d/" + entry.Name())
		if err != nil {
			continue
		}
		for _, line := range lines(string(data)) {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "//") {
				continue
			}
			if strings.Contains(line, "Unattended-Upgrade") && strings.Contains(line, `"1"`) {
				return true
			}
		}
	}
	return false
}
