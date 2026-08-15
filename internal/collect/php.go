package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func debugEnabled() bool { return os.Getenv("CONSTELLATION_DEBUG") != "" }

type pool struct {
	Name           string
	Version        string
	Dir            string
	User           string
	ProcessManager string
	MaxChildren    int
	StatusPath     string
	Service        string
	Listen         string
}

// section identifies a pool within one pool.d directory. PHP-FPM reads every
// file in that directory and merges sections by name, so a single pool's
// settings are frequently spread across a base file and later drop-ins.
type section struct{ dir, name string }

func phpPools() map[string]pool {
	pools := map[string]pool{}

	files, err := filepath.Glob("/etc/php/*/*/pool.d/*.conf")
	if err != nil {
		return pools
	}
	sort.Strings(files)

	settings := map[section]map[string]string{}
	var order []section

	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		dir := filepath.Dir(file)
		current := ""

		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				current = strings.Trim(line, "[]")
				key := section{dir, current}
				if settings[key] == nil {
					settings[key] = map[string]string{}
					order = append(order, key)
				}
				continue
			}
			if current == "" {
				continue
			}
			name, value, found := strings.Cut(line, "=")
			if !found {
				continue
			}
			settings[section{dir, current}][strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
	}

	for _, key := range order {
		if key.name == "global" {
			continue
		}
		values := settings[key]
		listen := values["listen"]
		if listen == "" {
			continue
		}

		// /etc/php/<version>/<flavour>/pool.d
		version, flavour := "", "fpm"
		if parts := strings.Split(key.dir, string(os.PathSeparator)); len(parts) > 4 {
			version, flavour = parts[3], parts[4]
		}
		service := "php" + version + "-fpm"
		if flavour != "fpm" {
			service = "php" + version + "-" + flavour
		}

		pools[listen] = pool{
			Name:           key.name,
			Version:        version,
			Dir:            key.dir,
			User:           values["user"],
			ProcessManager: values["pm"],
			MaxChildren:    atoi(values["pm.max_children"]),
			StatusPath:     values["pm.status_path"],
			Service:        service,
			Listen:         listen,
		}
	}

	return pools
}

// poolStats asks the pool for its own status page over FastCGI, which avoids
// requiring the user to publish a status route through their web server.
func poolStats(ctx context.Context, p pool) *PoolStats {
	if p.StatusPath == "" {
		return nil
	}

	body, err := fcgiRequest(ctx, p.Listen, p.StatusPath, "json")
	if debugEnabled() {
		fmt.Fprintf(os.Stderr, "[debug] pool=%s listen=%s status=%s err=%v body=%q\n",
			p.Name, p.Listen, p.StatusPath, err, string(body))
	}
	if err != nil || len(body) == 0 {
		return nil
	}

	var raw struct {
		Active         int `json:"active processes"`
		Idle           int `json:"idle processes"`
		Accepted       int `json:"accepted conn"`
		Slow           int `json:"slow requests"`
		MaxChildrenHit int `json:"max children reached"`
		ListenQueue    int `json:"listen queue"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil
	}

	return &PoolStats{
		ActiveProcesses:   raw.Active,
		IdleProcesses:     raw.Idle,
		TotalRequests:     raw.Accepted,
		SlowRequests:      raw.Slow,
		MaxChildrenHit:    raw.MaxChildrenHit,
		ListenQueueLength: raw.ListenQueue,
	}
}
