// Package actions performs the few operations Constellation is allowed to
// change on a server. Everything here is deliberately narrow: a fixed set of
// verbs, an argument allowlist, a dry run before the real thing, and an audit
// record of who asked for what.
package actions

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// debianPackage is the set of characters a real package name uses. Names are
// also checked against what apt currently offers, so this is the first of two
// gates rather than the only one.
var debianPackage = regexp.MustCompile(`^[a-z0-9][a-z0-9+.:-]*$`)

const jobTimeout = 30 * time.Minute

var (
	ErrBusy        = errors.New("another update is already running")
	ErrUnknownKind = errors.New("unknown operation")
	ErrBadPackage  = errors.New("that is not a valid package name")
	ErrWouldRemove = errors.New("this would remove installed packages")
	ErrNoPackages  = errors.New("no packages were selected")
)

type Job struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`
	Packages   []string   `json:"packages,omitempty"`
	Command    string     `json:"command"`
	State      string     `json:"state"`
	Actor      string     `json:"actor,omitempty"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Output     string     `json:"output"`
	Error      string     `json:"error,omitempty"`
}

type Request struct {
	Kind          string
	Packages      []string
	AllowRemovals bool
	Actor         string
	// Upgradable is what apt currently reports as available. A package not in
	// this set is refused even if it is a valid name.
	Upgradable map[string]bool
}

type Runner struct {
	mu        sync.Mutex
	jobs      map[string]*Job
	order     []string
	running   bool
	auditPath string
}

func NewRunner(auditPath string) *Runner {
	return &Runner{jobs: map[string]*Job{}, auditPath: auditPath}
}

// Start validates the request, records it, and runs it in the background. apt
// routinely outruns an HTTP timeout, so callers poll the job instead of waiting.
func (r *Runner) Start(request Request) (*Job, error) {
	argv, err := commandFor(request)
	if err != nil {
		return nil, err
	}

	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return nil, ErrBusy
	}

	job := &Job{
		ID:        newID(),
		Kind:      request.Kind,
		Packages:  request.Packages,
		Command:   strings.Join(argv, " "),
		State:     "running",
		Actor:     request.Actor,
		StartedAt: time.Now().UTC(),
	}
	r.running = true
	r.jobs[job.ID] = job
	r.order = append(r.order, job.ID)
	for len(r.order) > 20 {
		delete(r.jobs, r.order[0])
		r.order = r.order[1:]
	}
	r.mu.Unlock()

	r.audit("started", job, "")
	go r.run(job, argv, request)
	return r.snapshot(job.ID), nil
}

func (r *Runner) run(job *Job, argv []string, request Request) {
	ctx, cancel := context.WithTimeout(context.Background(), jobTimeout)
	defer cancel()
	defer func() {
		r.mu.Lock()
		r.running = false
		r.mu.Unlock()
	}()

	// The dry run is the guardrail: apt says exactly what it would do, and a
	// plain upgrade that removes packages is how a working server goes down.
	if request.Kind != "refresh" && !request.AllowRemovals {
		preview, _ := r.exec(ctx, job, append([]string{"-s"}, argv[1:]...), true)
		if removals := removedPackages(preview); len(removals) > 0 {
			r.finish(job, fmt.Errorf("%w: %s", ErrWouldRemove, strings.Join(removals, ", ")))
			return
		}
	}

	_, err := r.exec(ctx, job, argv[1:], false)
	r.finish(job, err)
}

func (r *Runner) exec(ctx context.Context, job *Job, args []string, preview bool) (string, error) {
	command := exec.CommandContext(ctx, "apt-get", args...)
	command.Env = append(os.Environ(),
		"DEBIAN_FRONTEND=noninteractive",
		"APT_LISTCHANGES_FRONTEND=none",
		"LC_ALL=C",
	)

	if preview {
		r.append(job, "$ apt-get "+strings.Join(args, " ")+"\n")
	} else {
		r.append(job, "\n$ apt-get "+strings.Join(args, " ")+"\n")
	}

	output, err := command.CombinedOutput()
	r.append(job, string(output))
	return string(output), err
}

func (r *Runner) append(job *Job, text string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	job.Output += text
}

func (r *Runner) finish(job *Job, err error) {
	now := time.Now().UTC()

	r.mu.Lock()
	job.FinishedAt = &now
	if err != nil {
		job.State, job.Error = "failed", err.Error()
	} else {
		job.State = "succeeded"
	}
	r.mu.Unlock()

	r.audit("finished", job, func() string {
		if err != nil {
			return err.Error()
		}
		return ""
	}())
}

// commandFor turns a request into an exact argv. Package names never reach a
// shell, and the verbs are fixed.
func commandFor(request Request) ([]string, error) {
	base := []string{"apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "-o", "Dpkg::Options::=--force-confdef"}

	switch request.Kind {
	case "refresh":
		return []string{"apt-get", "-q", "update"}, nil

	case "security", "packages":
		// Both verbs upgrade a named set; the caller decides whether that set is
		// "everything" or "only what came from a security pocket".
		if len(request.Packages) == 0 {
			return nil, ErrNoPackages
		}
		if err := validate(request.Packages, request.Upgradable); err != nil {
			return nil, err
		}
		return append(append(base, "install", "--only-upgrade"), request.Packages...), nil

	case "all":
		return append(base, "upgrade"), nil
	}
	return nil, ErrUnknownKind
}

func validate(names []string, upgradable map[string]bool) error {
	for _, name := range names {
		if !debianPackage.MatchString(name) {
			return fmt.Errorf("%w: %q", ErrBadPackage, name)
		}
		if upgradable != nil && !upgradable[name] {
			return fmt.Errorf("%w: %q has no update available", ErrBadPackage, name)
		}
	}
	return nil
}

// removedPackages reads apt's simulation for lines describing a removal.
func removedPackages(output string) []string {
	var removed []string
	for _, line := range strings.Split(output, "\n") {
		if rest, ok := strings.CutPrefix(line, "Remv "); ok {
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				removed = append(removed, fields[0])
			}
		}
	}
	return removed
}

func (r *Runner) Job(id string) *Job { return r.snapshot(id) }

func (r *Runner) snapshot(id string) *Job {
	r.mu.Lock()
	defer r.mu.Unlock()
	job, ok := r.jobs[id]
	if !ok {
		return nil
	}
	copied := *job
	return &copied
}

func (r *Runner) Recent() []Job {
	r.mu.Lock()
	defer r.mu.Unlock()

	recent := make([]Job, 0, len(r.order))
	for i := len(r.order) - 1; i >= 0; i-- {
		if job, ok := r.jobs[r.order[i]]; ok {
			copied := *job
			copied.Output = "" // the list view does not need the transcript
			recent = append(recent, copied)
		}
	}
	return recent
}

// audit writes an append-only record. It goes to the journal as well as the
// file so that deleting the file does not erase the history.
func (r *Runner) audit(event string, job *Job, detail string) {
	record := map[string]any{
		"time": time.Now().UTC().Format(time.RFC3339), "event": event,
		"job": job.ID, "kind": job.Kind, "actor": job.Actor, "command": job.Command,
	}
	if detail != "" {
		record["detail"] = detail
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return
	}

	log.Printf("audit %s", encoded)
	if r.auditPath == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(r.auditPath), 0o750); err != nil {
		return
	}
	file, err := os.OpenFile(r.auditPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return
	}
	defer file.Close()
	file.Write(append(encoded, '\n'))
}

func newID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprint(time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}
