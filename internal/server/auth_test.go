package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const testClientID = "cli_constellation_test"

type fakeIdentityProvider struct {
	server        *httptest.Server
	privateKey    ed25519.PrivateKey
	publicKey     ed25519.PublicKey
	nonce         string
	challenge     string
	subject       string
	emailVerified bool
	tokenRequests atomic.Int32
}

func newFakeIdentityProvider(t *testing.T) *fakeIdentityProvider {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	provider := &fakeIdentityProvider{
		privateKey: privateKey, publicKey: publicKey,
		subject: "sub_admin", emailVerified: true,
	}
	provider.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeTestJSON(w, map[string]any{
				"issuer":                                provider.server.URL,
				"authorization_endpoint":                provider.server.URL + "/authorize",
				"token_endpoint":                        provider.server.URL + "/token",
				"jwks_uri":                              provider.server.URL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"EdDSA"},
			})
		case "/jwks":
			writeTestJSON(w, map[string]any{"keys": []jose.JSONWebKey{{
				Key: provider.publicKey, KeyID: "test-key", Algorithm: string(jose.EdDSA), Use: "sig",
			}}})
		case "/token":
			provider.tokenRequests.Add(1)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			clientID, clientSecret, ok := r.BasicAuth()
			verifierHash := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if !ok || clientID != testClientID || clientSecret != "test-secret" ||
				base64.RawURLEncoding.EncodeToString(verifierHash[:]) != provider.challenge {
				http.Error(w, "invalid client or PKCE verifier", http.StatusUnauthorized)
				return
			}
			writeTestJSON(w, map[string]any{
				"access_token": "unused", "token_type": "Bearer", "expires_in": 600,
				"id_token": provider.idToken(t),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(provider.server.Close)
	return provider
}

func (provider *fakeIdentityProvider) idToken(t *testing.T) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.EdDSA, Key: provider.privateKey},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "test-key"),
	)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token, err := jwt.Signed(signer).Claims(map[string]any{
		"iss": provider.server.URL, "sub": provider.subject, "aud": testClientID,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "nonce": provider.nonce,
		"email": "admin@example.com", "email_verified": provider.emailVerified,
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func writeTestJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func oidcTestServer(t *testing.T, provider *fakeIdentityProvider) (*Server, *http.Cookie, url.Values) {
	t.Helper()
	server := newTestServer(Options{OIDC: OIDCOptions{
		Issuer: provider.server.URL, ClientID: testClientID, ClientSecret: "test-secret",
		AdminSubject: "sub_admin", RedirectURL: "https://c.example.com/projects/auth/callback",
	}})

	request := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	recorder := httptest.NewRecorder()
	server.auth.handleLogin(recorder, request)
	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("login returned %d: %s", recorder.Code, recorder.Body.String())
	}

	location, err := url.Parse(recorder.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	provider.nonce = location.Query().Get("nonce")
	provider.challenge = location.Query().Get("code_challenge")
	if provider.nonce == "" || provider.challenge == "" || location.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("authorization URL did not carry nonce and PKCE S256: %s", location.String())
	}

	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == flowCookieName {
			return server, cookie, location.Query()
		}
	}
	t.Fatal("login did not set a flow cookie")
	return nil, nil, nil
}

func runCallback(server *Server, flowCookie *http.Cookie, query url.Values) *httptest.ResponseRecorder {
	callback := url.Values{
		"code": {"one-time-code"}, "state": {query.Get("state")}, "iss": {server.auth.options.Issuer},
	}
	request := httptest.NewRequest(http.MethodGet, "/auth/callback?"+callback.Encode(), nil)
	request.AddCookie(flowCookie)
	recorder := httptest.NewRecorder()
	server.auth.handleCallback(recorder, request)
	return recorder
}

func TestOIDCCallbackCreatesASecureSessionForTheApprovedSubject(t *testing.T) {
	provider := newFakeIdentityProvider(t)
	server, flowCookie, query := oidcTestServer(t, provider)
	recorder := runCallback(server, flowCookie, query)

	if recorder.Code != http.StatusSeeOther || recorder.Header().Get("Location") != "/projects/" {
		t.Fatalf("callback returned %d location %q: %s", recorder.Code, recorder.Header().Get("Location"), recorder.Body.String())
	}
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name != sessionCookieName {
			continue
		}
		if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/projects/" {
			t.Fatalf("session cookie flags were wrong: %#v", cookie)
		}
		request := httptest.NewRequest(http.MethodGet, "/api/session", nil)
		request.AddCookie(cookie)
		identity, err := server.auth.session(request)
		if err != nil || identity.Subject != "sub_admin" || identity.Email != "admin@example.com" {
			t.Fatalf("session did not preserve the verified identity: %#v, %v", identity, err)
		}
		return
	}
	t.Fatal("callback did not set a session cookie")
}

func TestOIDCFlowCanOnlyBeExchangedOnce(t *testing.T) {
	provider := newFakeIdentityProvider(t)
	server, flowCookie, query := oidcTestServer(t, provider)
	first := runCallback(server, flowCookie, query)
	second := runCallback(server, flowCookie, query)

	if first.Code != http.StatusSeeOther || second.Code != http.StatusBadRequest {
		t.Fatalf("callbacks returned %d then %d", first.Code, second.Code)
	}
	if provider.tokenRequests.Load() != 1 {
		t.Fatalf("flow made %d token requests, want 1", provider.tokenRequests.Load())
	}
}

func TestOIDCLoginRefusesWhenPendingFlowsAreFull(t *testing.T) {
	provider := newFakeIdentityProvider(t)
	server := newTestServer(Options{OIDC: OIDCOptions{
		Issuer: provider.server.URL, ClientID: testClientID, ClientSecret: "test-secret",
		AdminSubject: "sub_admin", RedirectURL: "https://c.example.com/projects/auth/callback",
	}})
	for index := 0; index < maxPendingFlows; index++ {
		server.auth.pending[string(rune(index))] = time.Now().Add(time.Minute).Unix()
	}
	recorder := httptest.NewRecorder()
	server.auth.handleLogin(recorder, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("login returned %d, want 429", recorder.Code)
	}
}

func TestOIDCCallbackGuardsRunBeforeCreatingASession(t *testing.T) {
	tests := []struct {
		name       string
		change     func(*fakeIdentityProvider, url.Values)
		wantStatus int
		wantTokens int32
	}{
		{"state", func(_ *fakeIdentityProvider, query url.Values) { query.Set("state", "wrong") }, http.StatusBadRequest, 0},
		{"issuer", nil, http.StatusBadRequest, 0},
		{"nonce", func(provider *fakeIdentityProvider, _ url.Values) { provider.nonce = "wrong" }, http.StatusUnauthorized, 1},
		{"verified email", func(provider *fakeIdentityProvider, _ url.Values) { provider.emailVerified = false }, http.StatusUnauthorized, 1},
		{"approved subject", func(provider *fakeIdentityProvider, _ url.Values) { provider.subject = "sub_someone_else" }, http.StatusForbidden, 1},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider := newFakeIdentityProvider(t)
			server, flowCookie, query := oidcTestServer(t, provider)
			callbackQuery := url.Values{}
			for key, values := range query {
				callbackQuery[key] = append([]string{}, values...)
			}
			if test.name == "issuer" {
				server.auth.options.Issuer = provider.server.URL
				callbackQuery.Set("callback_issuer", "https://attacker.example")
			}
			if test.change != nil {
				test.change(provider, callbackQuery)
			}

			callback := url.Values{
				"code": {"one-time-code"}, "state": {callbackQuery.Get("state")}, "iss": {server.auth.options.Issuer},
			}
			if supplied := callbackQuery.Get("callback_issuer"); supplied != "" {
				callback.Set("iss", supplied)
			}
			request := httptest.NewRequest(http.MethodGet, "/auth/callback?"+callback.Encode(), nil)
			request.AddCookie(flowCookie)
			recorder := httptest.NewRecorder()
			server.auth.handleCallback(recorder, request)

			if recorder.Code != test.wantStatus {
				t.Fatalf("returned %d, want %d: %s", recorder.Code, test.wantStatus, recorder.Body.String())
			}
			if provider.tokenRequests.Load() != test.wantTokens {
				t.Fatalf("made %d token requests, want %d", provider.tokenRequests.Load(), test.wantTokens)
			}
			for _, cookie := range recorder.Result().Cookies() {
				if cookie.Name == sessionCookieName && cookie.MaxAge >= 0 {
					t.Fatal("a rejected callback created a session")
				}
			}
		})
	}
}

func TestRequiredAuthenticationFailsClosed(t *testing.T) {
	server := newTestServer(Options{RequireAuth: true})
	err := server.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "authentication is required") {
		t.Fatalf("server started without required authentication: %v", err)
	}
}

func TestSignedOutPageDoesNotRestartOIDC(t *testing.T) {
	server := newTestServer(Options{OIDC: OIDCOptions{
		Issuer: "https://id.example.com", ClientID: "client", ClientSecret: "secret",
		AdminSubject: "sub_admin", RedirectURL: "https://c.example.com/projects/auth/callback",
	}})
	handler := server.withAuth(http.HandlerFunc(server.auth.handleSignedOut))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/auth/signed-out", nil))

	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "Sign in again") {
		t.Fatalf("signed-out page returned %d: %s", recorder.Code, recorder.Body.String())
	}
}

func TestLogoutRequiresCSRFAndClearsTheSessionCookie(t *testing.T) {
	server := newTestServer(Options{OIDC: OIDCOptions{
		Issuer: "https://id.example.com", ClientID: "client", ClientSecret: "secret",
		AdminSubject: "sub_admin", RedirectURL: "https://c.example.com/projects/auth/callback",
	}})

	request := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	recorder := httptest.NewRecorder()
	server.handleLogout(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("logout without CSRF returned %d", recorder.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	request.Header.Set("X-Constellation-Token", server.token)
	recorder = httptest.NewRecorder()
	server.handleLogout(recorder, request)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("logout returned %d", recorder.Code)
	}
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == sessionCookieName && cookie.MaxAge < 0 && cookie.Path == "/projects/" {
			return
		}
	}
	t.Fatal("logout did not expire the scoped session cookie")
}
