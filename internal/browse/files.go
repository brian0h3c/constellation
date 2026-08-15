package browse

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// DefaultRoots are the places a server's own files actually live. Browsing is
// an allowlist rather than a denylist: a missed denial rule would expose the
// whole filesystem, a missed root only means one more flag to set.
var DefaultRoots = []string{"/var/www", "/etc", "/var/log", "/opt", "/srv", "/home"}

// MaxFileBytes is the most content one request will return.
const MaxFileBytes = 1 << 20

var (
	ErrOutsideRoot = errors.New("that path is outside the folders this server may browse")
	ErrBlocked     = errors.New("that file holds key material and is never readable here")
	ErrBinary      = errors.New("that file is binary")
	ErrTooLarge    = errors.New("that file is too large to display")
)

// blockedName never has its contents returned, whatever the capability flags
// say. These files are credentials in their entirety, so there is nothing left
// to show once they are redacted.
var blockedName = regexp.MustCompile(`(?i)(^|/)(shadow|gshadow|\.htpasswd|id_[a-z0-9]+|.*\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk))$`)

// envLike files are shown with their values masked: which settings exist is
// useful, what they are set to is not.
var envLike = regexp.MustCompile(`(?i)(^|/)(\.env(\..+)?|.*\.env|env\.local)$`)

// secretAssignment matches KEY=value and KEY: value lines whose key names a
// credential, so a stray secret in an ordinary config file is still covered.
var secretAssignment = regexp.MustCompile(`(?i)^(\s*(?:export\s+)?["']?[A-Za-z0-9_.\-]*(?:PASSWORD|PASSWD|SECRET|TOKEN|SEED|SALT|CREDENTIAL|PRIVATE_KEY|API_?KEY|ACCESS_?KEY|DSN|WEBHOOK)[A-Za-z0-9_.\-]*["']?\s*[:=]\s*)(.+)$`)

type Entry struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	IsDir      bool   `json:"is_dir"`
	Size       int64  `json:"size"`
	Mode       string `json:"mode"`
	Owner      string `json:"owner"`
	Group      string `json:"group"`
	ModifiedAt string `json:"modified_at"`
	SymlinkTo  string `json:"symlink_to,omitempty"`
	Readable   bool   `json:"readable"`
}

type Listing struct {
	Path    string   `json:"path"`
	Parent  string   `json:"parent,omitempty"`
	Roots   []string `json:"roots"`
	Entries []Entry  `json:"entries"`
}

type FileContent struct {
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	Mode       string `json:"mode"`
	Owner      string `json:"owner"`
	ModifiedAt string `json:"modified_at"`
	Content    string `json:"content"`
	Truncated  bool   `json:"truncated"`
	Redacted   bool   `json:"redacted"`
}

// Resolve turns a requested path into a real one and proves it sits inside an
// allowed root. Symlinks are followed first, so a link pointing out of a root
// cannot be used to escape it.
func Resolve(roots []string, path string) (string, error) {
	if path == "" {
		return "", ErrOutsideRoot
	}
	if !filepath.IsAbs(path) {
		return "", ErrOutsideRoot
	}

	clean := filepath.Clean(path)
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", err
	}

	for _, root := range roots {
		realRoot, err := filepath.EvalSymlinks(filepath.Clean(root))
		if err != nil {
			continue
		}
		if resolved == realRoot || strings.HasPrefix(resolved, realRoot+string(os.PathSeparator)) {
			return resolved, nil
		}
	}
	return "", ErrOutsideRoot
}

// List reads a directory. Entries are described but never opened, so listing a
// folder of secrets is harmless.
func List(roots []string, path string) (*Listing, error) {
	resolved, err := Resolve(roots, path)
	if err != nil {
		return nil, err
	}

	info, err := os.Stat(resolved)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is a file, not a folder", resolved)
	}

	entries, err := os.ReadDir(resolved)
	if err != nil {
		return nil, err
	}

	listing := &Listing{Path: resolved, Roots: roots, Entries: []Entry{}}
	if parent := filepath.Dir(resolved); parent != resolved {
		if _, err := Resolve(roots, parent); err == nil {
			listing.Parent = parent
		}
	}

	for _, entry := range entries {
		full := filepath.Join(resolved, entry.Name())
		item := Entry{Name: entry.Name(), Path: full, IsDir: entry.IsDir()}

		if entry.Type()&os.ModeSymlink != 0 {
			item.SymlinkTo, _ = os.Readlink(full)
			if target, err := os.Stat(full); err == nil {
				item.IsDir = target.IsDir()
			}
		}

		if info, err := entry.Info(); err == nil {
			item.Size = info.Size()
			item.Mode = info.Mode().Perm().String()
			item.ModifiedAt = info.ModTime().UTC().Format(time.RFC3339)
			item.Owner, item.Group = ownerOf(info)
		}
		item.Readable = !item.IsDir && !blockedName.MatchString(full)
		listing.Entries = append(listing.Entries, item)
	}

	sort.Slice(listing.Entries, func(i, j int) bool {
		if listing.Entries[i].IsDir != listing.Entries[j].IsDir {
			return listing.Entries[i].IsDir
		}
		return strings.ToLower(listing.Entries[i].Name) < strings.ToLower(listing.Entries[j].Name)
	})
	return listing, nil
}

// Read returns a text file's contents with credentials removed.
func Read(roots []string, path string) (*FileContent, error) {
	resolved, err := Resolve(roots, path)
	if err != nil {
		return nil, err
	}
	if blockedName.MatchString(resolved) {
		return nil, ErrBlocked
	}

	info, err := os.Stat(resolved)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a folder", resolved)
	}
	if info.Size() > MaxFileBytes*8 {
		return nil, ErrTooLarge
	}

	file, err := os.Open(resolved)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	buffer := make([]byte, MaxFileBytes)
	read, err := io.ReadFull(file, buffer)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	buffer = buffer[:read]

	if bytes.IndexByte(buffer, 0) >= 0 {
		return nil, ErrBinary
	}

	owner, _ := ownerOf(info)
	content := &FileContent{
		Path: resolved, Size: info.Size(), Mode: info.Mode().Perm().String(), Owner: owner,
		ModifiedAt: info.ModTime().UTC().Format(time.RFC3339),
		Truncated:  info.Size() > int64(read),
	}

	masked, redacted := redact(string(buffer), envLike.MatchString(resolved))
	content.Content, content.Redacted = masked, redacted
	return content, nil
}

// redact masks credential values line by line. In an env file every value is
// masked, because the whole point of the file is to hold settings that the
// application treats as sensitive.
func redact(text string, everything bool) (string, bool) {
	changed := false
	lines := strings.Split(text, "\n")

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}

		if match := secretAssignment.FindStringSubmatch(line); match != nil {
			lines[i] = match[1] + "••••••"
			changed = true
			continue
		}
		if everything {
			if key, _, found := strings.Cut(line, "="); found {
				lines[i] = key + "=••••••"
				changed = true
			}
		}
	}
	return strings.Join(lines, "\n"), changed
}

func ownerOf(info os.FileInfo) (string, string) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", ""
	}

	owner := strconv.FormatUint(uint64(stat.Uid), 10)
	if u, err := user.LookupId(owner); err == nil {
		owner = u.Username
	}
	group := strconv.FormatUint(uint64(stat.Gid), 10)
	if g, err := user.LookupGroupId(group); err == nil {
		group = g.Name
	}
	return owner, group
}
