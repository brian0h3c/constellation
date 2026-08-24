package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	sessionCookieName = "constellation_session"
	flowCookieName    = "constellation_oidc_flow"
	sessionLifetime   = 12 * time.Hour
	flowLifetime      = 10 * time.Minute
	maxPendingFlows   = 1024
)

type OIDCOptions struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	AdminSubject string
	RedirectURL  string
}

type principal struct {
	Subject string `json:"sub"`
	Email   string `json:"email"`
	SID     string `json:"sid,omitempty"`
	Expires int64  `json:"exp"`
}

type loginFlow struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Expires  int64  `json:"exp"`
}

type principalContextKey struct{}

type oidcAuth struct {
	options   OIDCOptions
	key       []byte
	client    *http.Client
	exchanges chan struct{}

	mu       sync.Mutex
	provider *oidc.Provider
	config   *oauth2.Config
	verifier *oidc.IDTokenVerifier
	pending  map[string]int64
	// Sessions are signed cookies with a per-process key, so a revocation that is
	// lost on restart costs nothing: every session it could block is already dead.
	revoked map[string]time.Time
	usedJTI map[string]time.Time
}

func newOIDCAuth(options OIDCOptions) *oidcAuth {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return &oidcAuth{
		options: options, key: key, client: &http.Client{Timeout: 10 * time.Second},
		exchanges: make(chan struct{}, 4), pending: map[string]int64{},
		revoked: map[string]time.Time{}, usedJTI: map[string]time.Time{},
	}
}

func (a *oidcAuth) enabled() bool {
	return a.options.Issuer != "" || a.options.ClientID != "" || a.options.ClientSecret != "" ||
		a.options.AdminSubject != "" || a.options.RedirectURL != ""
}

func (a *oidcAuth) validate() error {
	if !a.enabled() {
		return nil
	}
	missing := []string{}
	for name, value := range map[string]string{
		"issuer": a.options.Issuer, "client id": a.options.ClientID,
		"client secret": a.options.ClientSecret, "admin subject": a.options.AdminSubject,
		"redirect URL": a.options.RedirectURL,
	} {
		if strings.TrimSpace(value) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("OIDC is missing %s", strings.Join(missing, ", "))
	}
	redirect, err := url.Parse(a.options.RedirectURL)
	if err != nil || redirect.Scheme == "" || redirect.Host == "" {
		return errors.New("OIDC redirect URL must be an absolute URL")
	}
	if !strings.HasSuffix(redirect.Path, "/auth/callback") {
		return errors.New("OIDC redirect URL must end in /auth/callback")
	}
	return nil
}

func (a *oidcAuth) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/auth/login" ||
			r.URL.Path == "/auth/callback" || r.URL.Path == "/auth/signed-out" ||
			r.URL.Path == "/auth/backchannel-logout" {
			next.ServeHTTP(w, r)
			return
		}

		identity, err := a.session(r)
		if err == nil && !a.isRevoked(identity) &&
			subtle.ConstantTimeCompare([]byte(identity.Subject), []byte(a.options.AdminSubject)) == 1 {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalContextKey{}, identity)))
			return
		}

		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/auth/logout" {
			writeError(w, http.StatusUnauthorized, errors.New("authentication required"))
			return
		}
		http.Redirect(w, r, a.externalPath("auth/login"), http.StatusSeeOther)
	})
}

func (a *oidcAuth) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("use GET"))
		return
	}
	config, _, err := a.providerConfig(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, errors.New("identity provider discovery failed"))
		return
	}

	flow := loginFlow{
		State:    randomText(32),
		Nonce:    randomText(32),
		Verifier: oauth2.GenerateVerifier(),
		Expires:  time.Now().Add(flowLifetime).Unix(),
	}
	if !a.rememberFlow(flow) {
		writeError(w, http.StatusTooManyRequests, errors.New("too many sign-in attempts"))
		return
	}
	a.setCookie(w, flowCookieName, a.sign(flow), flowLifetime, a.authCookiePath())
	location := config.AuthCodeURL(
		flow.State,
		oauth2.SetAuthURLParam("nonce", flow.Nonce),
		oauth2.S256ChallengeOption(flow.Verifier),
	)
	http.Redirect(w, r, location, http.StatusSeeOther)
}

func (a *oidcAuth) handleCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("use GET"))
		return
	}
	a.clearCookie(w, flowCookieName, a.authCookiePath())

	flowCookie, err := r.Cookie(flowCookieName)
	if err != nil {
		writeError(w, http.StatusBadRequest, errors.New("sign-in state is missing or expired"))
		return
	}
	var flow loginFlow
	if err := a.verify(flowCookie.Value, &flow); err != nil || flow.Expires < time.Now().Unix() {
		writeError(w, http.StatusBadRequest, errors.New("sign-in state is missing or expired"))
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("state")), []byte(flow.State)) != 1 {
		writeError(w, http.StatusBadRequest, errors.New("sign-in state did not match"))
		return
	}
	if r.URL.Query().Get("iss") != a.options.Issuer {
		writeError(w, http.StatusBadRequest, errors.New("authorization response issuer did not match"))
		return
	}
	if r.URL.Query().Get("error") != "" || r.URL.Query().Get("code") == "" {
		writeError(w, http.StatusUnauthorized, errors.New("sign-in was not completed"))
		return
	}
	if !a.consumeFlow(flow.State) {
		writeError(w, http.StatusBadRequest, errors.New("sign-in state was already used"))
		return
	}
	select {
	case a.exchanges <- struct{}{}:
		defer func() { <-a.exchanges }()
	default:
		writeError(w, http.StatusTooManyRequests, errors.New("too many sign-in attempts"))
		return
	}

	config, verifier, err := a.providerConfig(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, errors.New("identity provider discovery failed"))
		return
	}
	exchangeContext, cancel := context.WithTimeout(
		context.WithValue(r.Context(), oauth2.HTTPClient, a.client), 10*time.Second,
	)
	defer cancel()
	token, err := config.Exchange(exchangeContext, r.URL.Query().Get("code"), oauth2.VerifierOption(flow.Verifier))
	if err != nil {
		writeError(w, http.StatusBadGateway, errors.New("identity provider token exchange failed"))
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		writeError(w, http.StatusBadGateway, errors.New("identity provider returned no ID token"))
		return
	}
	idToken, err := verifier.Verify(exchangeContext, rawIDToken)
	if err != nil || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(flow.Nonce)) != 1 {
		writeError(w, http.StatusUnauthorized, errors.New("identity token verification failed"))
		return
	}

	var claims struct {
		Subject       string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		SID           string `json:"sid"`
	}
	if err := idToken.Claims(&claims); err != nil || claims.Subject == "" || claims.Email == "" || !claims.EmailVerified {
		writeError(w, http.StatusUnauthorized, errors.New("identity token did not contain a verified email"))
		return
	}
	if subtle.ConstantTimeCompare([]byte(claims.Subject), []byte(a.options.AdminSubject)) != 1 {
		writeError(w, http.StatusForbidden, errors.New("this account is not authorized"))
		return
	}

	identity := principal{Subject: claims.Subject, Email: claims.Email, SID: claims.SID, Expires: time.Now().Add(sessionLifetime).Unix()}
	a.setCookie(w, sessionCookieName, a.sign(identity), sessionLifetime, a.sessionCookiePath())
	http.Redirect(w, r, a.externalPath(""), http.StatusSeeOther)
}

func (a *oidcAuth) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("use POST"))
		return
	}
	a.clearCookie(w, sessionCookieName, a.sessionCookiePath())
	w.WriteHeader(http.StatusNoContent)
}

func (a *oidcAuth) handleSignedOut(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("use GET"))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	const page = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Signed out - Constellation</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0f1419;color:#e6edf3;font:16px/1.5 ui-sans-serif,system-ui,sans-serif}main{width:min(32rem,calc(100% - 3rem))}h1{font-size:1.6rem}p{color:#9aa7b4}a{display:inline-block;margin-top:1rem;padding:.7rem 1rem;border:1px solid #3c79bd;border-radius:6px;color:#fff;background:#1b4f86;text-decoration:none}</style></head><body><main><h1>Signed out</h1><p>Your Constellation session has ended. Your session with the identity provider is unchanged.</p><a href="{{.}}">Sign in again</a></main></body></html>`
	_ = template.Must(template.New("signed-out").Parse(page)).Execute(w, a.externalPath("auth/login"))
}

func (a *oidcAuth) providerConfig(ctx context.Context) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.config != nil && a.verifier != nil {
		return a.config, a.verifier, nil
	}

	providerContext := context.WithValue(ctx, oauth2.HTTPClient, a.client)
	provider, err := oidc.NewProvider(providerContext, a.options.Issuer)
	if err != nil {
		return nil, nil, err
	}
	a.provider = provider
	a.config = &oauth2.Config{
		ClientID:     a.options.ClientID,
		ClientSecret: a.options.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  a.options.RedirectURL,
		Scopes:       []string{oidc.ScopeOpenID, "email"},
	}
	a.verifier = provider.Verifier(&oidc.Config{ClientID: a.options.ClientID})
	return a.config, a.verifier, nil
}

func (a *oidcAuth) session(r *http.Request) (principal, error) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return principal{}, err
	}
	var identity principal
	if err := a.verify(cookie.Value, &identity); err != nil {
		return principal{}, err
	}
	if identity.Expires < time.Now().Unix() || identity.Subject == "" {
		return principal{}, errors.New("session expired")
	}
	return identity, nil
}

func (a *oidcAuth) rememberFlow(flow loginFlow) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now().Unix()
	for state, expires := range a.pending {
		if expires < now {
			delete(a.pending, state)
		}
	}
	if len(a.pending) >= maxPendingFlows {
		return false
	}
	a.pending[flow.State] = flow.Expires
	return true
}

func (a *oidcAuth) consumeFlow(state string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	expires, ok := a.pending[state]
	delete(a.pending, state)
	return ok && expires >= time.Now().Unix()
}

func (a *oidcAuth) sign(value any) string {
	payload, err := json.Marshal(value)
	if err != nil {
		panic("session value could not be encoded: " + err.Error())
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, a.key)
	mac.Write([]byte(encoded))
	return encoded + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (a *oidcAuth) verify(signed string, target any) error {
	parts := strings.Split(signed, ".")
	if len(parts) != 2 {
		return errors.New("invalid signed value")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("invalid signed value")
	}
	mac := hmac.New(sha256.New, a.key)
	mac.Write([]byte(parts[0]))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return errors.New("invalid signed value")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("invalid signed value")
	}
	return json.Unmarshal(payload, target)
}

func (a *oidcAuth) setCookie(w http.ResponseWriter, name, value string, lifetime time.Duration, path string) {
	redirect, _ := url.Parse(a.options.RedirectURL)
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: path, MaxAge: int(lifetime.Seconds()),
		Expires: time.Now().Add(lifetime), HttpOnly: true, Secure: redirect.Scheme == "https",
		SameSite: http.SameSiteLaxMode,
	})
}

func (a *oidcAuth) clearCookie(w http.ResponseWriter, name, path string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Path: path, MaxAge: -1, Expires: time.Unix(1, 0),
		HttpOnly: true, Secure: strings.HasPrefix(a.options.RedirectURL, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
}

func (a *oidcAuth) externalPath(suffix string) string {
	redirect, _ := url.Parse(a.options.RedirectURL)
	base := strings.TrimSuffix(redirect.Path, "/auth/callback")
	return strings.TrimSuffix(base, "/") + "/" + strings.TrimPrefix(suffix, "/")
}

func (a *oidcAuth) sessionCookiePath() string {
	return a.externalPath("")
}

func (a *oidcAuth) authCookiePath() string {
	return a.externalPath("auth/")
}

func randomText(bytes int) string {
	value := make([]byte, bytes)
	if _, err := rand.Read(value); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(value)
}

func principalFromRequest(r *http.Request) (principal, bool) {
	identity, ok := r.Context().Value(principalContextKey{}).(principal)
	return identity, ok
}
