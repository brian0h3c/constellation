package collect

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func hostInfo(ctx context.Context) Host {
	h := Host{
		Hostname: run(ctx, "hostname"),
		Kernel:   run(ctx, "uname", "-r"),
		CPUCores: atoi(run(ctx, "nproc")),
	}

	if release, err := os.ReadFile("/etc/os-release"); err == nil {
		values := map[string]string{}
		for _, line := range strings.Split(string(release), "\n") {
			name, value, found := strings.Cut(line, "=")
			if found {
				values[name] = strings.Trim(value, `"`)
			}
		}
		h.OS = strings.TrimSpace(values["NAME"] + " " + values["VERSION_ID"])
	}

	if uptime, err := os.ReadFile("/proc/uptime"); err == nil {
		seconds, _, _ := strings.Cut(string(uptime), " ")
		h.UptimeSeconds = int64(atof(seconds))
	}

	if load, err := os.ReadFile("/proc/loadavg"); err == nil {
		for i, field := range strings.Fields(string(load)) {
			if i > 2 {
				break
			}
			h.Load = append(h.Load, atof(field))
		}
	}

	// Route lookup only, so this resolves the outbound address without sending traffic.
	if out := run(ctx, "ip", "-4", "route", "get", "1.1.1.1"); out != "" {
		if m := regexp.MustCompile(`src (\S+)`).FindStringSubmatch(out); m != nil {
			h.PublicIP = m[1]
		}
	}

	return h
}

func resourceInfo(ctx context.Context) Resources {
	r := Resources{}

	if meminfo, err := os.ReadFile("/proc/meminfo"); err == nil {
		re := regexp.MustCompile(`(?m)^(\w+):\s+(\d+) kB`)
		for _, m := range re.FindAllStringSubmatch(string(meminfo), -1) {
			value := atoi64(m[2]) * 1024
			switch m[1] {
			case "MemTotal":
				r.MemoryTotal = value
			case "MemAvailable":
				r.MemoryAvailable = value
			case "SwapTotal":
				r.SwapTotal = value
			case "SwapFree":
				r.SwapFree = value
			}
		}
	}

	var stat syscall.Statfs_t
	if err := syscall.Statfs("/", &stat); err == nil {
		blockSize := int64(stat.Bsize)
		r.DiskTotal = int64(stat.Blocks) * blockSize
		r.DiskAvailable = int64(stat.Bavail) * blockSize
		r.DiskUsed = r.DiskTotal - int64(stat.Bfree)*blockSize
		if r.DiskTotal > 0 {
			r.DiskPercent = int(float64(r.DiskUsed) / float64(r.DiskTotal) * 100)
		}
	}

	return r
}

func serviceInfo(ctx context.Context, unit string) *Service {
	if unit == "" || !has(ctx, "systemctl") {
		return nil
	}

	out := run(ctx, "systemctl", "show", unit,
		"-p", "ActiveState", "-p", "SubState", "-p", "MemoryCurrent",
		"-p", "CPUUsageNSec", "-p", "ExecMainStartTimestamp", "-p", "LoadState")

	values := map[string]string{}
	for _, line := range lines(out) {
		name, value, _ := strings.Cut(line, "=")
		values[name] = value
	}
	if values["LoadState"] == "not-found" || values["ActiveState"] == "" {
		return nil
	}

	service := &Service{
		Unit:      unit,
		State:     values["ActiveState"],
		SubState:  values["SubState"],
		StartedAt: values["ExecMainStartTimestamp"],
	}
	if memory, err := strconv.ParseInt(values["MemoryCurrent"], 10, 64); err == nil {
		service.MemoryBytes = &memory
	}
	if nanoseconds, err := strconv.ParseInt(values["CPUUsageNSec"], 10, 64); err == nil {
		seconds := float64(nanoseconds) / 1e9
		service.CPUSeconds = &seconds
	}

	return service
}

// unitForPort maps a listening port back to the systemd unit that owns it, which
// is how proxied apps are matched to their service and working directory.
func unitForPort(ctx context.Context, port int) (unit, process string) {
	if port == 0 {
		return "", ""
	}
	out := run(ctx, "ss", "-lntpH", "sport = :"+strconv.Itoa(port))
	if out == "" {
		return "", ""
	}
	first := lines(out)[0]

	if m := regexp.MustCompile(`users:\(\("([^"]+)"`).FindStringSubmatch(first); m != nil {
		process = m[1]
	}
	if m := regexp.MustCompile(`pid=(\d+)`).FindStringSubmatch(first); m != nil {
		if cgroup, err := os.ReadFile("/proc/" + m[1] + "/cgroup"); err == nil {
			if u := regexp.MustCompile(`/([^/\s]+\.service)`).FindStringSubmatch(string(cgroup)); u != nil {
				unit = u[1]
			}
		}
	}

	return unit, process
}

func workingDirectory(ctx context.Context, unit string) string {
	if unit == "" {
		return ""
	}
	dir := run(ctx, "systemctl", "show", "-p", "WorkingDirectory", "--value", unit)
	if dir == "" {
		return ""
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return ""
	}
	return dir
}

func gitInfo(ctx context.Context, dir string) *Git {
	if dir == "" || !has(ctx, "git") {
		return nil
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		return nil
	}

	summary := run(ctx, "git", "-C", dir, "log", "-1", "--format=%h|%cI|%s")
	if summary == "" {
		return nil
	}
	parts := strings.SplitN(summary, "|", 3)
	git := &Git{
		Branch: run(ctx, "git", "-C", dir, "rev-parse", "--abbrev-ref", "HEAD"),
		Dirty:  run(ctx, "git", "-C", dir, "status", "--porcelain") != "",
	}
	if len(parts) > 0 {
		git.Commit = parts[0]
	}
	if len(parts) > 1 {
		git.CommittedAt = parts[1]
	}
	if len(parts) > 2 {
		git.Subject = parts[2]
	}
	return git
}

func certificateInfo(path string) *TLS {
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}

	// Certificate files often hold a chain; the leaf comes first.
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}

	return &TLS{
		Path:      path,
		ExpiresAt: certificate.NotAfter.UTC().Format(time.RFC3339),
		DaysLeft:  int(time.Until(certificate.NotAfter).Hours() / 24),
		SANs:      certificate.DNSNames,
	}
}

func directorySize(ctx context.Context, dir string) *int64 {
	if dir == "" {
		return nil
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return nil
	}

	var total int64
	root := dir
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Staying on one filesystem keeps mounted volumes out of a project's size.
		if entry.IsDir() && path != root && isMountPoint(path) {
			return filepath.SkipDir
		}
		if entry.Type().IsRegular() {
			if info, err := entry.Info(); err == nil {
				total += info.Size()
			}
		}
		return nil
	})
	if err != nil {
		return nil
	}
	return &total
}

func isMountPoint(path string) bool {
	var here, parent syscall.Stat_t
	if err := syscall.Lstat(path, &here); err != nil {
		return false
	}
	if err := syscall.Lstat(filepath.Dir(path), &parent); err != nil {
		return false
	}
	return here.Dev != parent.Dev
}

func ownerOf(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	owner, err := user.LookupId(strconv.FormatUint(uint64(stat.Uid), 10))
	if err != nil {
		return ""
	}
	return owner.Username
}

// secretKey matches configuration names whose values must never be collected.
var secretKey = regexp.MustCompile(`(?i)(PASSWORD|SECRET|KEY|TOKEN|SEED|SALT|DSN|WEBHOOK|CREDENTIAL|PASS)`)

func envConfig(path string) map[string]string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()

	config := map[string]string{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, found := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !found || secretKey.MatchString(name) {
			continue
		}
		config[name] = strings.Trim(strings.TrimSpace(value), `"'`)
	}

	return config
}
