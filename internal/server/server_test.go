package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestServer(options Options) *Server {
	server := New(options)
	server.report.Databases = nil
	return server
}

// Capabilities are the whole safety model, so each gated route must refuse by
// default rather than rely on the UI hiding a button.
func TestGatedRoutesAreClosedByDefault(t *testing.T) {
	server := newTestServer(Options{})

	cases := []struct {
		name    string
		request *http.Request
		handler http.HandlerFunc
	}{
		{"rows", httptest.NewRequest(http.MethodGet, "/api/db/rows?database=x&table=y", nil), server.handleRows},
		{"file content", httptest.NewRequest(http.MethodGet, "/api/files/content?path=/etc/hosts", nil), server.handleFileContent},
		{"updates", httptest.NewRequest(http.MethodPost, "/api/updates/run", strings.NewReader(`{"kind":"all"}`)), server.handleUpdateRun},
	}

	for _, test := range cases {
		recorder := httptest.NewRecorder()
		test.handler(recorder, test.request)
		if recorder.Code != http.StatusForbidden {
			t.Errorf("%s returned %d, want 403", test.name, recorder.Code)
		}
	}
}

// Basic auth credentials ride along on any request another site provokes, so
// the token is what actually separates a real click from a forged one.
func TestUpdateRunRequiresTheCSRFToken(t *testing.T) {
	server := newTestServer(Options{AllowUpdates: true})

	request := httptest.NewRequest(http.MethodPost, "/api/updates/run", strings.NewReader(`{"kind":"refresh"}`))
	recorder := httptest.NewRecorder()
	server.handleUpdateRun(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("a POST with no token returned %d, want 403", recorder.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/updates/run", strings.NewReader(`{"kind":"refresh"}`))
	request.Header.Set("X-Constellation-Token", "wrong")
	recorder = httptest.NewRecorder()
	server.handleUpdateRun(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("a POST with a wrong token returned %d, want 403", recorder.Code)
	}
}

func TestUpdateRunRejectsCrossSiteRequestsCarryingAToken(t *testing.T) {
	server := newTestServer(Options{AllowUpdates: true})

	request := httptest.NewRequest(http.MethodPost, "/api/updates/run", strings.NewReader(`{"kind":"refresh"}`))
	request.Header.Set("X-Constellation-Token", server.token)
	request.Header.Set("Sec-Fetch-Site", "cross-site")

	recorder := httptest.NewRecorder()
	server.handleUpdateRun(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("a cross-site POST returned %d, want 403", recorder.Code)
	}
}

func TestUpdateRunRejectsUnknownVerbsEvenWithAValidToken(t *testing.T) {
	server := newTestServer(Options{AllowUpdates: true})

	request := httptest.NewRequest(http.MethodPost, "/api/updates/run", strings.NewReader(`{"kind":"remove","packages":["nginx"]}`))
	request.Header.Set("X-Constellation-Token", server.token)

	recorder := httptest.NewRecorder()
	server.handleUpdateRun(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("returned %d, want 400", recorder.Code)
	}
}

func TestUpdateRunRejectsGet(t *testing.T) {
	server := newTestServer(Options{AllowUpdates: true})

	recorder := httptest.NewRecorder()
	server.handleUpdateRun(recorder, httptest.NewRequest(http.MethodGet, "/api/updates/run", nil))
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("returned %d, want 405", recorder.Code)
	}
}

// A database the inventory has not seen cannot be opened. Without this a caller
// could name any file as a SQLite database and read it.
func TestBrowsingIsLimitedToKnownDatabases(t *testing.T) {
	server := newTestServer(Options{AllowData: true})

	recorder := httptest.NewRecorder()
	server.handleTables(recorder, httptest.NewRequest(http.MethodGet, "/api/db/tables?database=/etc/passwd", nil))
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("returned %d, want 404", recorder.Code)
	}
}

func TestSessionReportsCapabilities(t *testing.T) {
	server := newTestServer(Options{AllowFiles: true})

	recorder := httptest.NewRecorder()
	server.handleSession(recorder, httptest.NewRequest(http.MethodGet, "/api/session", nil))

	body := recorder.Body.String()
	if !strings.Contains(body, `"files":true`) || !strings.Contains(body, `"updates":false`) {
		t.Fatalf("capabilities were not reported correctly: %s", body)
	}
	if !strings.Contains(body, server.token) {
		t.Fatal("the session did not carry a request token")
	}
}

func TestUnauthenticatedRequestsAreRefusedWhenAuthIsConfigured(t *testing.T) {
	server := newTestServer(Options{Username: "admin", Password: "secret"})
	handler := server.withAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("reached"))
	}))

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/inventory", nil))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("returned %d, want 401", recorder.Code)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/inventory", nil)
	request.SetBasicAuth("admin", "wrong")
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong password returned %d, want 401", recorder.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/inventory", nil)
	request.SetBasicAuth("admin", "secret")
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("valid credentials returned %d, want 200", recorder.Code)
	}
}
