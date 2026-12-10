package authserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	dynamicClientPrefix = "dcr_"
	// DynamicClientTTL bounds how long a registered client exists. It is longer
	// than a grant, so a client never outlives the grants issued to it unnoticed.
	DynamicClientTTL  = 180 * 24 * time.Hour
	maxDynamicClients = 32
	registrationLimit = 20
)

// defaultDCRRedirectHosts are the HTTPS callback hosts of assistants that
// register dynamically instead of publishing a client metadata document that
// keymaster pins. Gemini's connected apps return to Google's account-linking
// hosts; Meta's Muse returns to agent.meta.ai.
var defaultDCRRedirectHosts = []string{
	"oauth-redirect.googleusercontent.com",
	"oauth-redirect-sandbox.googleusercontent.com",
	"oauth-redirect-test.googleusercontent.com",
	"agent.meta.ai",
}

func (c Config) dcrRedirectAllowed(raw string) bool {
	if !validRedirect(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Port() != "" {
		return false
	}
	host := u.Hostname()
	return contains(defaultDCRRedirectHosts, host) || contains(c.DCRRedirectHosts, host)
}

type registrationRequest struct {
	RedirectURIs            []string `json:"redirect_uris"`
	ClientName              string   `json:"client_name"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
}

func registrationError(w http.ResponseWriter, code, description string) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": code, "error_description": description})
}

// register implements a deliberately narrow RFC 7591 endpoint. It exists for
// assistants that cannot use a pinned client metadata document. Every callback
// must be a loopback address or an HTTPS host on the allowlist, registered
// clients are capped and expire, and nothing in the request is ever fetched.
// A registration grants nothing: the owner still signs in and approves.
func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		oauthError(w, http.StatusMethodNotAllowed, "invalid_request")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.URL.RawQuery != "" {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	var req registrationRequest
	if strictJSON(body, &req) != nil {
		registrationError(w, "invalid_client_metadata", "Registration metadata must be one JSON object.")
		return
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > 8 {
		registrationError(w, "invalid_redirect_uri", "Between 1 and 8 redirect_uris are required.")
		return
	}
	registered := make([]string, 0, len(req.RedirectURIs))
	for _, raw := range req.RedirectURIs {
		if base, ok := loopbackRedirectBase(raw); ok {
			// RFC 8252: a native client may use any port at login time.
			if !contains(registered, base) {
				registered = append(registered, base)
			}
			continue
		}
		if !s.config.dcrRedirectAllowed(raw) {
			host := ""
			if u, err := url.Parse(raw); err == nil {
				host = u.Hostname()
			}
			registrationError(w, "invalid_redirect_uri", "Callback host "+boundedHost(host)+" is not accepted. Add it to KEYMASTER_DCR_REDIRECT_HOSTS if you trust this assistant.")
			return
		}
		if !contains(registered, raw) {
			registered = append(registered, raw)
		}
	}
	method := req.TokenEndpointAuthMethod
	if method == "" {
		method = "client_secret_basic" // RFC 7591 section 2 default
	}
	if !contains(tokenAuthMethods, method) {
		registrationError(w, "invalid_client_metadata", "token_endpoint_auth_method must be none, client_secret_basic, or client_secret_post.")
		return
	}
	for _, grant := range req.GrantTypes {
		if grant != "authorization_code" && grant != "refresh_token" {
			registrationError(w, "invalid_client_metadata", "Only authorization_code and refresh_token grants are supported.")
			return
		}
	}
	if len(req.GrantTypes) > 0 && !contains(req.GrantTypes, "authorization_code") {
		registrationError(w, "invalid_client_metadata", "grant_types must include authorization_code.")
		return
	}
	if len(req.ResponseTypes) > 0 && (len(req.ResponseTypes) != 1 || req.ResponseTypes[0] != "code") {
		registrationError(w, "invalid_client_metadata", "response_types must be [\"code\"].")
		return
	}
	name := strings.TrimSpace(req.ClientName)
	if !boundedText(name, 128) {
		name = "Registered client"
	}
	if err := allowRegistration(r.Context(), s.store); err != nil {
		tokenStateError(w, err)
		return
	}
	id, err := opaqueToken()
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	client := Client{ID: dynamicClientPrefix + id, Name: name, RedirectURIs: registered, Dynamic: true}
	secret := ""
	if method != "none" {
		if secret, err = opaqueToken(); err != nil {
			oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		client.SecretHash = browserHash(secret)
	}
	now := s.now()
	if err := s.store.CreateClient(r.Context(), client, now, now.Add(DynamicClientTTL)); err != nil {
		if errors.Is(err, ErrConflict) {
			oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable")
			return
		}
		tokenStateError(w, err)
		return
	}
	response := map[string]any{
		"client_id": client.ID, "client_id_issued_at": now.Unix(), "client_name": name,
		"redirect_uris": req.RedirectURIs, "token_endpoint_auth_method": method,
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
	}
	if secret != "" {
		response["client_secret"] = secret
		response["client_secret_expires_at"] = now.Add(DynamicClientTTL).Unix()
	}
	writeJSON(w, http.StatusCreated, response)
}

func boundedHost(host string) string {
	if !boundedText(host, 253) || strings.ContainsAny(host, "<>\"'&") {
		return "(invalid)"
	}
	return host
}

func allowRegistration(ctx context.Context, store Store) error {
	allowed, err := store.Allow(ctx, "register", registrationLimit, time.Hour)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrRateLimited
	}
	return nil
}

// basicClientCredentials reads RFC 6749 section 2.3.1 HTTP Basic client
// credentials. present is false when no Authorization header was sent.
func basicClientCredentials(r *http.Request) (id, secret string, present bool, err error) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return "", "", false, nil
	}
	invalid := errors.New("invalid client authentication")
	scheme, value, ok := strings.Cut(values[0], " ")
	if len(values) != 1 || !ok || !strings.EqualFold(scheme, "Basic") {
		return "", "", true, invalid
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(value))
	if err != nil || len(raw) > 2048 {
		return "", "", true, invalid
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", "", true, invalid
	}
	id, err1 := url.QueryUnescape(user)
	secret, err2 := url.QueryUnescape(pass)
	if err1 != nil || err2 != nil || id == "" || secret == "" {
		return "", "", true, invalid
	}
	return id, secret, true, nil
}

// revoke implements RFC 7009. Revoking either token of a grant revokes the
// whole grant. The response is 200 whether or not the token was known, so the
// endpoint cannot be used to probe for valid tokens.
func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	params, ok := tokenForm(w, r)
	if !ok {
		return
	}
	client, ok := s.authenticateClient(w, r, params)
	if !ok {
		return
	}
	token := params.Get("token")
	if token == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	grantID := ""
	if validOpaque(token) {
		ref, err := s.store.GetRefresh(r.Context(), token)
		if err != nil && !errors.Is(err, ErrNotFound) {
			tokenStateError(w, err)
			return
		}
		if err == nil && ref.ClientID == client.ID {
			grantID = ref.GrantID
		}
	} else if claims, ok := s.verifyOwnAccess(token); ok && claims.ClientID == client.ID {
		grantID = claims.GrantID
	}
	if grantID != "" {
		if err := s.store.RevokeGrant(r.Context(), grantID); err != nil {
			tokenStateError(w, err)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

// verifyOwnAccess checks an access token signed by the active key. It is only
// used to find the grant to revoke; resource servers do their own validation.
func (s *Server) verifyOwnAccess(token string) (accessClaims, bool) {
	parts := strings.Split(token, ".")
	if len(token) > 16384 || len(parts) != 3 {
		return accessClaims{}, false
	}
	header, err1 := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	payload, err2 := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(sig) != 64 {
		return accessClaims{}, false
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if json.Unmarshal(header, &h) != nil || h.Alg != "ES256" || h.Kid != s.keys.kid {
		return accessClaims{}, false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&s.keys.private.PublicKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return accessClaims{}, false
	}
	var claims accessClaims
	if strictJSON(payload, &claims) != nil || claims.Issuer != s.config.Issuer || !validOpaque(claims.GrantID) {
		return accessClaims{}, false
	}
	return claims, true
}
