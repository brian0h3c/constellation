package collect

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// systemUsers reads the account database directly rather than shelling out, so
// the result is the same whether or not `getent` and friends are installed.
//
// Nothing here exposes a credential: password hashes become a one word state
// and SSH keys become fingerprints.
func systemUsers(ctx context.Context) []SystemUser {
	passwd, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return []SystemUser{}
	}

	memberships, primaryNames := groupMemberships()
	states := passwordStates()
	logins := sshLogins(ctx)

	users := []SystemUser{}
	for _, line := range lines(strings.TrimSpace(string(passwd))) {
		f := strings.Split(line, ":")
		if len(f) < 7 || strings.HasPrefix(line, "#") {
			continue
		}

		name := f[0]
		uid, gid := atoi(f[2]), atoi(f[3])

		groups := append([]string{}, memberships[name]...)
		if primary := primaryNames[gid]; primary != "" && !contains(groups, primary) {
			groups = append(groups, primary)
		}
		sort.Strings(groups)

		state := states[name]
		if state == "" {
			state = "unknown"
		}

		user := SystemUser{
			Name:     name,
			UID:      uid,
			GID:      gid,
			Comment:  strings.TrimRight(f[4], ","),
			Home:     f[5],
			Shell:    f[6],
			Groups:   groups,
			Sudo:     contains(groups, "sudo") || contains(groups, "admin") || contains(groups, "wheel") || name == "root",
			CanLogin: loginShell(f[6]),
			System:   uid < 1000 && name != "root",
			Password: state,
			SSHKeys:  sshKeys(ctx, f[5]),
		}

		// The journal is the only record that sees SSH logins on current Ubuntu.
		// lastlog is kept as a fallback for consoles and older systems.
		if login, ok := logins[name]; ok {
			user.LastLogin, user.LastLoginFrom, user.LastLoginVia = login.at, login.from, login.method
		} else {
			user.LastLogin = lastLogin(uid)
		}

		users = append(users, user)
	}

	sort.Slice(users, func(i, j int) bool {
		if users[i].System != users[j].System {
			return !users[i].System
		}
		return users[i].UID < users[j].UID
	})
	return users
}

// loginShell decides whether an account can actually start a session. Accounts
// pinned to nologin exist to own files and processes, not to be logged into.
func loginShell(shell string) bool {
	switch filepath.Base(shell) {
	case "nologin", "false", "sync", "shutdown", "halt", "":
		return false
	}
	return true
}

func groupMemberships() (map[string][]string, map[int]string) {
	members := map[string][]string{}
	names := map[int]string{}

	data, err := os.ReadFile("/etc/group")
	if err != nil {
		return members, names
	}
	for _, line := range lines(strings.TrimSpace(string(data))) {
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		names[atoi(f[2])] = f[0]
		for _, member := range strings.Split(f[3], ",") {
			if member != "" {
				members[member] = append(members[member], f[0])
			}
		}
	}
	return members, names
}

// passwordStates reduces the shadow file to one of set/locked/none. The hash
// itself is never read into anything that leaves this function.
func passwordStates() map[string]string {
	states := map[string]string{}

	data, err := os.ReadFile("/etc/shadow")
	if err != nil {
		return states
	}
	for _, line := range lines(strings.TrimSpace(string(data))) {
		f := strings.Split(line, ":")
		if len(f) < 2 {
			continue
		}
		switch {
		case f[1] == "":
			states[f[0]] = "none"
		case strings.HasPrefix(f[1], "!"), strings.HasPrefix(f[1], "*"):
			states[f[0]] = "locked"
		default:
			states[f[0]] = "set"
		}
	}
	return states
}

func sshKeys(ctx context.Context, home string) []SSHKey {
	keys := []SSHKey{}
	if home == "" {
		return keys
	}

	path := filepath.Join(home, ".ssh", "authorized_keys")
	if _, err := os.Stat(path); err != nil {
		return keys
	}

	// ssh-keygen prints "<bits> <fingerprint> <comment> (<type>)" per key, which
	// identifies a key without ever handing over the key itself.
	for _, line := range lines(run(ctx, "ssh-keygen", "-l", "-f", path)) {
		parts := strings.Fields(line)
		if len(parts) < 3 {
			continue
		}
		key := SSHKey{Bits: atoi(parts[0]), Fingerprint: parts[1]}
		if strings.HasPrefix(parts[len(parts)-1], "(") {
			key.Type = strings.Trim(parts[len(parts)-1], "()")
			parts = parts[:len(parts)-1]
		}
		key.Comment = strings.Join(parts[2:], " ")
		keys = append(keys, key)
	}
	return keys
}

// lastLogin reads the fixed size record lastlog keeps per uid. Parsing the
// lastlog command's columns is ambiguous; the file layout is not.
//
// On Ubuntu 24.04 pam_lastlog is no longer in sshd's stack, so this file stops
// at the last console login and is only a fallback.
func lastLogin(uid int) string {
	const recordSize = 292 // int32 time + char[32] line + char[256] host

	file, err := os.Open("/var/log/lastlog")
	if err != nil {
		return ""
	}
	defer file.Close()

	buf := make([]byte, 4)
	if _, err := file.ReadAt(buf, int64(uid)*recordSize); err != nil {
		return ""
	}
	seconds := binary.LittleEndian.Uint32(buf)
	if seconds == 0 {
		return ""
	}
	return time.Unix(int64(seconds), 0).UTC().Format(time.RFC3339)
}

type loginRecord struct{ at, from, method string }

// sshLogins reads accepted logins out of the journal. Both lastlog and wtmp go
// stale on systems where sshd no longer writes them, and a last login date that
// is quietly years out of date is worse than none: it makes a live account look
// abandoned.
func sshLogins(ctx context.Context) map[string]loginRecord {
	logins := map[string]loginRecord{}
	if !has(ctx, "journalctl") {
		return logins
	}

	out := runFor(ctx, 30*time.Second, "journalctl",
		"-u", "ssh", "-u", "sshd", "--since", "-180 days",
		"-g", "Accepted", "-o", "short-iso", "--no-pager")

	for _, line := range lines(out) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		timestamp := fields[0]

		record := loginRecord{at: normaliseTime(timestamp)}
		var name string
		for i, field := range fields {
			switch field {
			case "Accepted":
				if i+1 < len(fields) {
					record.method = fields[i+1]
				}
			case "for":
				if i+1 < len(fields) {
					name = fields[i+1]
				}
			case "from":
				if i+1 < len(fields) {
					record.from = fields[i+1]
				}
			}
		}
		// "Accepted publickey for invalid user x" should not create an account.
		if name == "" || name == "invalid" || record.at == "" {
			continue
		}
		if previous, ok := logins[name]; !ok || previous.at < record.at {
			logins[name] = record
		}
	}
	return logins
}

func normaliseTime(value string) string {
	for _, layout := range []string{"2006-01-02T15:04:05-0700", time.RFC3339} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC().Format(time.RFC3339)
		}
	}
	return ""
}

func sshPolicy(ctx context.Context) *SSHPolicy {
	// -T prints the effective configuration, which is what actually applies
	// after includes and Match blocks are resolved.
	out := run(ctx, "sshd", "-T")
	if out == "" {
		out = run(ctx, "/usr/sbin/sshd", "-T")
	}
	if out == "" {
		return nil
	}

	policy := &SSHPolicy{AllowUsers: []string{}, AllowGroups: []string{}}
	for _, line := range lines(out) {
		key, value, found := strings.Cut(line, " ")
		if !found {
			continue
		}
		switch key {
		case "port":
			policy.Ports = append(policy.Ports, value)
		case "permitrootlogin":
			policy.PermitRootLogin = value
		case "passwordauthentication":
			policy.PasswordAuth = value == "yes"
		case "pubkeyauthentication":
			policy.PubkeyAuth = value == "yes"
		case "permitemptypasswords":
			policy.EmptyPasswords = value == "yes"
		case "allowusers":
			policy.AllowUsers = append(policy.AllowUsers, strings.Fields(value)...)
		case "allowgroups":
			policy.AllowGroups = append(policy.AllowGroups, strings.Fields(value)...)
		}
	}
	return policy
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
