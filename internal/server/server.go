package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brian0h3c/constellation/internal/actions"
	"github.com/brian0h3c/constellation/internal/browse"
	"github.com/brian0h3c/constellation/internal/collect"
)

//go:embed all:web
var assets embed.FS

type Options struct {
	Listen      string
	Interval    time.Duration
	Username    string
	Password    string
	OIDC        OIDCOptions
	RequireAuth bool

	// Capabilities are off unless switched on. Listing folders and reading table
	// structure are always allowed; reading rows, reading file contents and
	// changing packages are not.
	AllowData    bool
	AllowFiles   bool
	AllowUpdates bool

	FileRoots []string
	AuditPath string
}

type Server struct {
	options Options
	runner  *actions.Runner
	token   string
	auth    *oidcAuth

	mu       sync.RWMutex
	report   collect.Report
	snapshot []byte
}

func New(options Options) *Server {
	if len(options.FileRoots) == 0 {
		options.FileRoots = browse.DefaultRoots
	}
	return &Server{
		options: options,
		runner:  actions.NewRunner(options.AuditPath),
		token:   randomToken(),
		auth:    newOIDCAuth(options.OIDC),
	}
}

// Run refreshes the inventory in the background and serves the last good
// snapshot, so a slow collection never blocks a page load.
func (s *Server) Run(ctx context.Context) error {
	if err := s.auth.validate(); err != nil {
		return err
	}
	if s.options.RequireAuth && !s.auth.enabled() && s.options.Username == "" {
		return errors.New("authentication is required but no provider or basic auth credentials are configured")
	}
	if s.auth.enabled() {
		discoveryContext, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if _, _, err := s.auth.providerConfig(discoveryContext); err != nil {
			return fmt.Errorf("OIDC discovery failed: %w", err)
		}
	}

	// The first collection runs in the background too. Doing it before binding
	// the port meant systemd reported the unit active while connections were
	// still refused, and asking apt what it would upgrade can take a minute.
	// Until a snapshot lands the API answers 503, which is the truth.
	go func() {
		s.refresh(ctx)

		ticker := time.NewTicker(s.options.Interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.refresh(ctx)
			}
		}
	}()

	ui, err := fs.Sub(assets, "web")
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("/api/session", s.handleSession)
	mux.HandleFunc("/api/inventory", s.handleInventory)
	mux.HandleFunc("/api/db/tables", s.handleTables)
	mux.HandleFunc("/api/db/schema", s.handleSchema)
	mux.HandleFunc("/api/db/rows", s.handleRows)
	mux.HandleFunc("/api/files", s.handleFiles)
	mux.HandleFunc("/api/files/content", s.handleFileContent)
	mux.HandleFunc("/api/updates/run", s.handleUpdateRun)
	mux.HandleFunc("/api/updates/jobs", s.handleUpdateJobs)
	mux.HandleFunc("/auth/login", s.auth.handleLogin)
	mux.HandleFunc("/auth/callback", s.auth.handleCallback)
	mux.HandleFunc("/auth/logout", s.handleLogout)
	mux.HandleFunc("/auth/signed-out", s.auth.handleSignedOut)
	mux.Handle("/", http.FileServer(http.FS(ui)))

	server := &http.Server{
		Addr:              s.options.Listen,
		Handler:           s.withAuth(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()

	log.Printf("constellation listening on %s (data=%v files=%v updates=%v)",
		s.options.Listen, s.options.AllowData, s.options.AllowFiles, s.options.AllowUpdates)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func (s *Server) refresh(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	started := time.Now()
	report := collect.Run(ctx)

	encoded, err := json.Marshal(report)
	if err != nil {
		log.Printf("inventory encode failed: %v", err)
		return
	}

	s.mu.Lock()
	s.report, s.snapshot = report, encoded
	s.mu.Unlock()

	log.Printf("inventory refreshed: %d projects, %d databases, %d accounts, %s",
		len(report.Projects), len(report.Databases), len(report.Users),
		time.Since(started).Round(time.Millisecond))
}

func (s *Server) current() collect.Report {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.report
}

func (s *Server) handleInventory(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	snapshot := s.snapshot
	s.mu.RUnlock()

	if snapshot == nil {
		http.Error(w, `{"error":"inventory not ready"}`, http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(snapshot)
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	identity, authenticated := principalFromRequest(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"csrf_token": s.token,
		"auth": map[string]any{
			"authenticated": authenticated,
			"email":         identity.Email,
		},
		"capabilities": map[string]bool{
			"data":    s.options.AllowData,
			"files":   s.options.AllowFiles,
			"updates": s.options.AllowUpdates,
		},
		"file_roots": s.options.FileRoots,
		"max_rows":   browse.MaxRows,
	})
}

// resolveTarget only ever returns a database the inventory already found. That
// keeps the browser out of system schemas, and stops a caller passing any path
// it likes as a SQLite file to read arbitrary bytes off the disk.
func (s *Server) resolveTarget(r *http.Request) (browse.Target, error) {
	name := r.URL.Query().Get("database")
	for _, database := range s.current().Databases {
		if database.Name == name {
			return browse.Target{Engine: database.Engine, Name: database.Name, Path: database.Path}, nil
		}
	}
	return browse.Target{}, errors.New("no such database")
}

func (s *Server) handleTables(w http.ResponseWriter, r *http.Request) {
	target, err := s.resolveTarget(r)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}

	tables, err := browse.Tables(r.Context(), target)
	if err != nil {
		writeError(w, statusFor(err), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"database": target.Name, "tables": tables})
}

func (s *Server) handleSchema(w http.ResponseWriter, r *http.Request) {
	target, err := s.resolveTarget(r)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}

	schema, err := browse.Describe(r.Context(), target, r.URL.Query().Get("table"))
	if err != nil {
		writeError(w, statusFor(err), err)
		return
	}
	writeJSON(w, http.StatusOK, schema)
}

func (s *Server) handleRows(w http.ResponseWriter, r *http.Request) {
	if !s.options.AllowData {
		writeError(w, http.StatusForbidden,
			errors.New("reading rows is switched off; start with -allow data to enable it"))
		return
	}

	target, err := s.resolveTarget(r)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}

	query := r.URL.Query()
	limit, _ := strconv.Atoi(query.Get("limit"))
	offset, _ := strconv.Atoi(query.Get("offset"))

	page, err := browse.Rows(r.Context(), target, query.Get("table"),
		query.Get("sort"), query.Get("dir"), limit, offset)
	if err != nil {
		writeError(w, statusFor(err), err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleFiles(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	if path == "" && len(s.options.FileRoots) > 0 {
		path = s.options.FileRoots[0]
	}

	listing, err := browse.List(s.options.FileRoots, path)
	if err != nil {
		writeError(w, statusFor(err), err)
		return
	}
	writeJSON(w, http.StatusOK, listing)
}

func (s *Server) handleFileContent(w http.ResponseWriter, r *http.Request) {
	if !s.options.AllowFiles {
		writeError(w, http.StatusForbidden,
			errors.New("reading file contents is switched off; start with -allow files to enable it"))
		return
	}

	content, err := browse.Read(s.options.FileRoots, r.URL.Query().Get("path"))
	if err != nil {
		writeError(w, statusFor(err), err)
		return
	}
	writeJSON(w, http.StatusOK, content)
}

func (s *Server) handleUpdateJobs(w http.ResponseWriter, r *http.Request) {
	if id := r.URL.Query().Get("id"); id != "" {
		job := s.runner.Job(id)
		if job == nil {
			writeError(w, http.StatusNotFound, errors.New("no such job"))
			return
		}
		writeJSON(w, http.StatusOK, job)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": s.runner.Recent()})
}

func (s *Server) handleUpdateRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("use POST"))
		return
	}
	if !s.options.AllowUpdates {
		writeError(w, http.StatusForbidden,
			errors.New("applying updates is switched off; start with -allow updates to enable it"))
		return
	}
	if !s.checkCSRF(r) {
		writeError(w, http.StatusForbidden, errors.New("missing or invalid request token"))
		return
	}

	var body struct {
		Kind          string   `json:"kind"`
		Packages      []string `json:"packages"`
		AllowRemovals bool     `json:"allow_removals"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	upgradable := map[string]bool{}
	if updates := s.current().Updates; updates != nil {
		for _, pkg := range updates.Packages {
			upgradable[pkg.Name] = true
		}
	}

	identity, authenticated := principalFromRequest(r)
	actor := identity.Email
	if !authenticated {
		actor, _, _ = r.BasicAuth()
	}
	if actor == "" {
		// A proxy in front may be the one holding the password. Recording who it
		// authenticated is the difference between an audit trail and a log line.
		actor = r.Header.Get("X-Forwarded-User")
	}
	job, err := s.runner.Start(actions.Request{
		Kind:          body.Kind,
		Packages:      body.Packages,
		AllowRemovals: body.AllowRemovals,
		Actor:         actor,
		Upgradable:    upgradable,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		writeError(w, http.StatusForbidden, errors.New("missing or invalid request token"))
		return
	}
	s.auth.handleLogout(w, r)
}

// checkCSRF defends the one route that changes the server. Basic auth means the
// browser attaches credentials to whatever request another site provokes, so a
// token that attacking page cannot read is what actually stops a forged POST.
func (s *Server) checkCSRF(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	got := r.Header.Get("X-Constellation-Token")
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func statusFor(err error) int {
	switch {
	case errors.Is(err, browse.ErrOutsideRoot), errors.Is(err, browse.ErrBlocked):
		return http.StatusForbidden
	case errors.Is(err, browse.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, browse.ErrBadIdentifier), errors.Is(err, browse.ErrUnsupported),
		errors.Is(err, browse.ErrBinary), errors.Is(err, browse.ErrTooLarge):
		return http.StatusBadRequest
	}
	if strings.Contains(err.Error(), "no such file") {
		return http.StatusNotFound
	}
	return http.StatusInternalServerError
}

func writeJSON(w http.ResponseWriter, statusCode int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(statusCode)
	json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, statusCode int, err error) {
	writeJSON(w, statusCode, map[string]string{"error": err.Error()})
}

func randomToken() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(buf)
}

func (s *Server) withAuth(next http.Handler) http.Handler {
	if s.auth.enabled() {
		return s.auth.middleware(next)
	}
	if s.options.Username == "" {
		return next
	}

	// Hashing first keeps the comparison constant time regardless of input length.
	wantUser := sha256.Sum256([]byte(s.options.Username))
	wantPass := sha256.Sum256([]byte(s.options.Password))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if ok {
			gotUser := sha256.Sum256([]byte(user))
			gotPass := sha256.Sum256([]byte(password))
			if subtle.ConstantTimeCompare(gotUser[:], wantUser[:]) == 1 &&
				subtle.ConstantTimeCompare(gotPass[:], wantPass[:]) == 1 {
				next.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="constellation", charset="UTF-8"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
}
