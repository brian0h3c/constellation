package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// logoutToken mints a notice the way the provider documents one, so a test can
// change exactly one thing and prove that single check is what refuses it.
func (provider *fakeIdentityProvider) logoutToken(t *testing.T, edit func(map[string]any), typ string) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.EdDSA, Key: provider.privateKey},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", "test-key"),
	)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := map[string]any{
		"iss": provider.server.URL,
		"aud": testClientID,
		"sub": provider.subject,
		"sid": "sid_one",
		"iat": now.Unix(),
		"exp": now.Add(2 * time.Minute).Unix(),
		"jti": "jti_" + t.Name(),
		"events": map[string]any{
			"http://schemas.openid.net/event/backchannel-logout": map[string]any{},
		},
	}
	if edit != nil {
		edit(claims)
	}
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func postLogoutToken(server *Server, token string) *httptest.ResponseRecorder {
	form := url.Values{"logout_token": {token}}
	request := httptest.NewRequest(http.MethodPost, "/auth/backchannel-logout", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	server.auth.handleBackchannelLogout(recorder, request)
	return recorder
}

// signedIn mints a session cookie the way a real callback would, so revocation
// can be observed through the middleware rather than by reading internals.
func signedIn(server *Server, sid string) *http.Cookie {
	return &http.Cookie{Name: sessionCookieName, Value: server.auth.sign(principal{
		Subject: "sub_admin", Email: "admin@example.com", SID: sid,
		Expires: time.Now().Add(time.Hour).Unix(),
	})}
}

func reaches(server *Server, cookie *http.Cookie) int {
	handler := server.withAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	request := httptest.NewRequest(http.MethodGet, "/api/inventory", nil)
	request.AddCookie(cookie)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder.Code
}

func TestBackchannelLogoutEndsTheNamedSession(t *testing.T) {
	provider := newFakeIdentityProvider(t)
	server, _, _ := oidcTestServer(t, provider)

	cookie := signedIn(server, "sid_one")
	if code := reaches(server, cookie); code != http.StatusOK {
		t.Fatalf("session was not usable before the notice: %d", code)
	}

	if code := postLogoutToken(server, provider.logoutToken(t, nil, "logout+jwt")).Code; code != http.StatusOK {
		t.Fatalf("a valid notice returned %d, want 200", code)
	}

	if code := reaches(server, cookie); code != http.StatusUnauthorized {
		t.Fatalf("the session survived the notice: %d", code)
	}
}

// ⚠️ The test that matters most: a notice must end one session, not all of them.
// Asserting only on the named session cannot see what the receiver does to the
// rest, so this asserts on the session it must NOT touch.
func TestBackchannelLogoutLeavesOtherSessionsAlone(t *testing.T) {
	provider := newFakeIdentityProvider(t)
	server, _, _ := oidcTestServer(t, provider)

	named := signedIn(server, "sid_one")
	other := signedIn(server, "sid_two")

	if code := postLogoutToken(server, provider.logoutToken(t, nil, "logout+jwt")).Code; code != http.StatusOK {
		t.Fatalf("a valid notice returned %d, want 200", code)
	}

	if code := reaches(server, named); code != http.StatusUnauthorized {
		t.Fatalf("the named session survived: %d", code)
	}
	if code := reaches(server, other); code != http.StatusOK {
		t.Fatalf("an unrelated session was ended too: %d", code)
	}
}

func TestBackchannelLogoutRefusesEverythingItShould(t *testing.T) {
	cases := []struct {
		name string
		typ  string
		edit func(map[string]any)
	}{
		{"an ID token replayed here", "JWT", nil},
		{"a nonce, which means it is an ID token", "logout+jwt", func(c map[string]any) { c["nonce"] = "n" }},
		{"no logout event", "logout+jwt", func(c map[string]any) { delete(c, "events") }},
		{"some other event", "logout+jwt", func(c map[string]any) {
			c["events"] = map[string]any{"http://example.com/event/other": map[string]any{}}
		}},
		{"a stale token", "logout+jwt", func(c map[string]any) { c["iat"] = time.Now().Add(-time.Hour).Unix() }},
		{"no jti to replay-check", "logout+jwt", func(c map[string]any) { delete(c, "jti") }},
		{"another client's audience", "logout+jwt", func(c map[string]any) { c["aud"] = "cli_someone_else" }},
		{"a foreign issuer", "logout+jwt", func(c map[string]any) { c["iss"] = "https://attacker.example" }},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			provider := newFakeIdentityProvider(t)
			server, _, _ := oidcTestServer(t, provider)
			cookie := signedIn(server, "sid_one")

			if code := postLogoutToken(server, provider.logoutToken(t, test.edit, test.typ)).Code; code == http.StatusOK {
				t.Fatal("the receiver accepted it")
			}
			if code := reaches(server, cookie); code != http.StatusOK {
				t.Fatalf("a refused notice ended the session anyway: %d", code)
			}
		})
	}
}

func TestBackchannelLogoutRefusesAReplay(t *testing.T) {
	provider := newFakeIdentityProvider(t)
	server, _, _ := oidcTestServer(t, provider)

	token := provider.logoutToken(t, nil, "logout+jwt")
	if code := postLogoutToken(server, token).Code; code != http.StatusOK {
		t.Fatalf("the first notice returned %d, want 200", code)
	}
	if code := postLogoutToken(server, token).Code; code == http.StatusOK {
		t.Fatal("the same notice was accepted twice")
	}
}

func TestBackchannelLogoutRefusesAnUnsignedToken(t *testing.T) {
	provider := newFakeIdentityProvider(t)
	server, _, _ := oidcTestServer(t, provider)

	// Same claims, signed by a key the provider does not publish.
	other := newFakeIdentityProvider(t)
	other.server.URL = provider.server.URL
	forged := other.logoutToken(t, func(c map[string]any) { c["iss"] = provider.server.URL }, "logout+jwt")

	if code := postLogoutToken(server, forged).Code; code == http.StatusOK {
		t.Fatal("a token signed by the wrong key was accepted")
	}
}

func TestBackchannelLogoutRejectsGet(t *testing.T) {
	provider := newFakeIdentityProvider(t)
	server, _, _ := oidcTestServer(t, provider)

	recorder := httptest.NewRecorder()
	server.auth.handleBackchannelLogout(recorder, httptest.NewRequest(http.MethodGet, "/auth/backchannel-logout", nil))
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("returned %d, want 405", recorder.Code)
	}
}

// The receiver is deliberately outside the authenticated area: it is called
// server to server, with no browser, no cookie and no token of ours.
func TestBackchannelLogoutNeedsNoSession(t *testing.T) {
	provider := newFakeIdentityProvider(t)
	server, _, _ := oidcTestServer(t, provider)

	handler := server.withAuth(http.HandlerFunc(server.auth.handleBackchannelLogout))
	form := url.Values{"logout_token": {provider.logoutToken(t, nil, "logout+jwt")}}
	request := httptest.NewRequest(http.MethodPost, "/auth/backchannel-logout", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("an unauthenticated notice returned %d, want 200", recorder.Code)
	}
}
