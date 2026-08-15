package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io/fs"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/brian0h3c/constellation/internal/collect"
)

//go:embed all:web
var assets embed.FS

type Options struct {
	Listen   string
	Interval time.Duration
	Username string
	Password string
}

type Server struct {
	options Options

	mu       sync.RWMutex
	snapshot []byte
}

func New(options Options) *Server {
	return &Server{options: options}
}

// Run refreshes the inventory in the background and serves the last good
// snapshot, so a slow collection never blocks a page load.
func (s *Server) Run(ctx context.Context) error {
	s.refresh(ctx)

	go func() {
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
	mux.HandleFunc("/api/inventory", s.handleInventory)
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

	log.Printf("constellation listening on %s", s.options.Listen)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func (s *Server) refresh(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	started := time.Now()
	report := collect.Run(ctx)

	encoded, err := json.Marshal(report)
	if err != nil {
		log.Printf("inventory encode failed: %v", err)
		return
	}

	s.mu.Lock()
	s.snapshot = encoded
	s.mu.Unlock()

	log.Printf("inventory refreshed: %d projects, %d databases, %s",
		len(report.Projects), len(report.Databases), time.Since(started).Round(time.Millisecond))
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

func (s *Server) withAuth(next http.Handler) http.Handler {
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
