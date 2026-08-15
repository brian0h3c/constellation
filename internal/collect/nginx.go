package collect

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type serverBlock struct {
	file  string
	lines []string
}

var (
	configFileRe = regexp.MustCompile(`^# configuration file (.+):$`)
	serverStart  = regexp.MustCompile(`^server\s*\{$`)
	includeRe    = regexp.MustCompile(`^include\s+([^;]+);`)
)

// nginxServers parses `nginx -T` into server blocks. nginx dumps included files
// as separate sections rather than inlining them, so includes are expanded
// afterwards or directives inside snippets stay invisible.
func nginxServers(ctx context.Context) []serverBlock {
	dump := run(ctx, "nginx", "-T")
	if dump == "" {
		return nil
	}

	var (
		blocks     []serverBlock
		file       string
		depth      int
		current    *serverBlock
		startDepth int
	)

	for _, raw := range strings.Split(dump, "\n") {
		line := strings.TrimSpace(raw)
		if m := configFileRe.FindStringSubmatch(line); m != nil {
			file = m[1]
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		isStart := current == nil && serverStart.MatchString(line)
		if isStart {
			current = &serverBlock{file: file}
			startDepth = depth
		} else if current != nil {
			current.lines = append(current.lines, line)
		}

		depth += strings.Count(line, "{") - strings.Count(line, "}")

		if current != nil && !isStart && depth == startDepth {
			current.lines = expandIncludes(current.lines, 0)
			blocks = append(blocks, *current)
			current = nil
		}
	}

	return blocks
}

func expandIncludes(in []string, depth int) []string {
	if depth > 2 {
		return in
	}
	out := make([]string, 0, len(in))
	for _, line := range in {
		m := includeRe.FindStringSubmatch(line)
		if m == nil {
			out = append(out, line)
			continue
		}
		pattern := strings.TrimSpace(m[1])
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join("/etc/nginx", pattern)
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		for _, path := range matches {
			body, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			var inner []string
			for _, l := range strings.Split(string(body), "\n") {
				l = strings.TrimSpace(l)
				if l != "" && !strings.HasPrefix(l, "#") {
					inner = append(inner, l)
				}
			}
			out = append(out, expandIncludes(inner, depth+1)...)
		}
	}
	return out
}

func directive(lines []string, name string) string {
	if all := directiveAll(lines, name); len(all) > 0 {
		return all[0]
	}
	return ""
}

func directiveAll(lines []string, name string) []string {
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(name) + `\s+([^;]+);`)
	var out []string
	seen := map[string]bool{}
	for _, line := range lines {
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		value := strings.TrimSpace(m[1])
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}
