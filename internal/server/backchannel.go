package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// backchannelEvent is the key the provider puts in the events claim. Its
// presence is what distinguishes a logout notice from any other signed thing.
const backchannelEvent = "http://schemas.openid.net/event/backchannel-logout"

// logoutTokenSkew bounds how old a notice may be. The provider gives these a
// two minute life, so anything older is either a replay or badly delayed.
const logoutTokenSkew = 5 * time.Minute

// handleBackchannelLogout ends the session a logout notice names.
//
// ⚠️ This is the one route with no authentication and no CSRF token, because it
// is called server to server with no browser and no cookie. Every check below is
// therefore load-bearing: without them anyone who finds the URL could sign the
// administrator out at will, and everyone who has ever signed in holds an ID
// token that would otherwise pass for a notice.
func (a *oidcAuth) handleBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("use POST"))
		return
	}
	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, errors.New("could not read the form"))
		return
	}
	raw := r.PostFormValue("logout_token")
	if raw == "" {
		writeError(w, http.StatusBadRequest, errors.New("logout_token is required"))
		return
	}

	claims, err := a.verifyLogoutToken(r, raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	sid, _ := claims["sid"].(string)
	sub, _ := claims["sub"].(string)
	a.revoke(sub, sid)

	w.WriteHeader(http.StatusOK)
}

// verifyLogoutToken applies every check the provider documents, in an order that
// spends no work on a token that is not even shaped like a notice.
func (a *oidcAuth) verifyLogoutToken(r *http.Request, raw string) (map[string]any, error) {
	// typ comes from the header, so it is checked before the signature: it is the
	// cheapest way to reject an ID token replayed here.
	if typ, err := jwtHeaderType(raw); err != nil || typ != "logout+jwt" {
		return nil, errors.New("this is not a logout token")
	}

	_, verifier, err := a.providerConfig(r.Context())
	if err != nil {
		return nil, errors.New("identity provider discovery failed")
	}

	// Verify covers the signature against the published keys, the issuer, the
	// audience and expiry. Everything after this is specific to logout notices.
	token, err := verifier.Verify(r.Context(), raw)
	if err != nil {
		return nil, errors.New("the logout token did not verify")
	}

	claims := map[string]any{}
	if err := token.Claims(&claims); err != nil {
		return nil, errors.New("the logout token could not be read")
	}

	// ⚠️ A nonce means someone handed us an ID token. Everyone who has signed in
	// holds one of those, so without this check any of them could end a session.
	if _, present := claims["nonce"]; present {
		return nil, errors.New("a logout token must not carry a nonce")
	}

	if !hasBackchannelEvent(claims["events"]) {
		return nil, errors.New("the logout token does not declare a logout event")
	}

	issued, ok := claims["iat"].(float64)
	if !ok || time.Since(time.Unix(int64(issued), 0)) > logoutTokenSkew ||
		time.Until(time.Unix(int64(issued), 0)) > logoutTokenSkew {
		return nil, errors.New("the logout token is not recent")
	}

	jti, _ := claims["jti"].(string)
	if jti == "" || !a.claimJTI(jti) {
		return nil, errors.New("this logout token has already been used")
	}

	return claims, nil
}

func jwtHeaderType(raw string) (string, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", errors.New("not a JWT")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", err
	}
	var header struct {
		Type string `json:"typ"`
	}
	if err := json.Unmarshal(decoded, &header); err != nil {
		return "", err
	}
	return header.Type, nil
}

func hasBackchannelEvent(value any) bool {
	events, ok := value.(map[string]any)
	if !ok {
		return false
	}
	_, present := events[backchannelEvent]
	return present
}

// claimJTI records an identifier and reports whether it was new. A notice
// replayed inside its short life fails here rather than ending a session twice.
func (a *oidcAuth) claimJTI(jti string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := time.Now()
	for seen, at := range a.usedJTI {
		if now.Sub(at) > logoutTokenSkew*2 {
			delete(a.usedJTI, seen)
		}
	}
	if _, used := a.usedJTI[jti]; used {
		return false
	}
	a.usedJTI[jti] = now
	return true
}

// revoke ends the named session.
//
// ⚠️ Only the session the notice names. Ending every session for the subject
// would sign the person out on every device because they signed out on one,
// which is the behaviour that makes sign-out look broken in the other direction.
// A notice with no sid predates session identifiers, and only then is ending
// everything the safe reading.
func (a *oidcAuth) revoke(subject, sid string) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := time.Now()
	for value, at := range a.revoked {
		if now.Sub(at) > sessionLifetime {
			delete(a.revoked, value)
		}
	}
	if sid != "" {
		a.revoked["sid:"+sid] = now
		return
	}
	if subject != "" {
		a.revoked["sub:"+subject] = now
	}
}

func (a *oidcAuth) isRevoked(identity principal) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	if identity.SID != "" {
		if _, gone := a.revoked["sid:"+identity.SID]; gone {
			return true
		}
	}
	_, gone := a.revoked["sub:"+identity.Subject]
	return gone
}
