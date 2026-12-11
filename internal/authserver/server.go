package authserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"
)

type Server struct {
	config        Config
	store         Store
	keys          signingKeys
	browser       *Browser
	now           func() time.Time
	clientHTTP    *http.Client
	clientMu      sync.Mutex
	metadataCache map[string]metadataCacheEntry
}

// New never generates signing keys or substitutes an in-memory store. Invalid
// configuration leaves both login and token issuance unavailable.
func New(c Config, store Store) (*Server, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	if store == nil || (reflect.ValueOf(store).Kind() == reflect.Pointer && reflect.ValueOf(store).IsNil()) {
		return nil, errors.New("durable OAuth state required")
	}
	keys, err := loadSigningKeys(c)
	if err != nil {
		return nil, err
	}
	// Do not retain mutable caller-owned redirect slices or key maps.
	c.Clients = append([]Client(nil), c.Clients...)
	for i := range c.Clients {
		c.Clients[i].RedirectURIs = append([]string(nil), c.Clients[i].RedirectURIs...)
	}
	s := &Server{config: c, store: store, keys: keys, now: time.Now, clientHTTP: metadataHTTPClient(c.HTTPClient)}
	s.browser, err = NewBrowser(s)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) JWKS() []byte { return append([]byte(nil), s.keys.jwks...) }

// tokenAuthMethods lists public-client authentication first: Claude only uses a
// client ID metadata document when "none" is advertised. The secret methods
// exist only for confidential clients created by dynamic registration.
var tokenAuthMethods = []string{"none", "client_secret_basic", "client_secret_post"}

func (s *Server) metadata() map[string]any {
	// Servers are approved at runtime, so only the default scope is advertised;
	// clients take a server's scopes from its protected resource metadata.
	scopes := []string{DefaultScope}
	return map[string]any{
		"issuer": s.config.Issuer, "authorization_endpoint": s.config.Issuer + "/oauth/authorize", "token_endpoint": s.config.Issuer + "/oauth/token", "jwks_uri": s.config.Issuer + JWKSPath,
		"registration_endpoint": s.config.Issuer + RegisterPath, "revocation_endpoint": s.config.Issuer + RevokePath,
		"response_types_supported": []string{"code"}, "response_modes_supported": []string{"query"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": tokenAuthMethods,
		"revocation_endpoint_auth_methods_supported": tokenAuthMethods,
		"scopes_supported":                           scopes, "authorization_response_iss_parameter_supported": true,
		"client_id_metadata_document_supported": true,
	}
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if !s.config.MatchRequest(r) {
			oauthError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		switch r.URL.Path {
		case MetadataPath:
			if !getOnly(w, r) {
				return
			}
			// Public discovery may be cached briefly by clients and the CDN. It
			// changes only with a deployment.
			w.Header().Set("Cache-Control", "public, max-age=300")
			writeJSON(w, http.StatusOK, s.metadata())
		case JWKSPath:
			if !getOnly(w, r) {
				return
			}
			// Resource servers fetch this on a cold start. Let the CDN answer
			// repeat requests; rotation keeps the retiring key published longer
			// than this cache lifetime.
			w.Header().Set("Cache-Control", "public, max-age=300, s-maxage=300")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(s.JWKS())
		case "/oauth/authorize":
			s.authorize(w, r)
		case "/oauth/token":
			s.token(w, r)
		case RegisterPath:
			s.register(w, r)
		case RevokePath:
			s.revoke(w, r)
		default:
			s.browser.Handler().ServeHTTP(w, r)
		}
	})
}

// MatchRequest enforces the configured origin on every first-party route,
// including requests arriving over a platform's internal HTTP/loopback hop.
// An invalid trusted issuer denies every request; request headers never select it.
func (c Config) MatchRequest(r *http.Request) bool {
	host, err := issuerHost(c.Issuer)
	if err != nil {
		return false
	}
	if r.Host != host || (r.URL.Scheme != "" && r.URL.Scheme != "https") || (r.URL.Host != "" && r.URL.Host != host) {
		return false
	}
	// Vercel includes Forwarded on every request. Deliberately ignore it rather
	// than interpreting untrusted proxy claims; Host and X-Forwarded-* are
	// independently validated against the explicitly configured first-party issuer.
	for name, want := range map[string]string{"X-Forwarded-Host": host, "X-Forwarded-Proto": "https"} {
		values := r.Header.Values(name)
		if len(values) > 1 || (len(values) == 1 && values[0] != want) {
			return false
		}
	}
	return r.URL.RawPath == "" && len(r.URL.RawQuery) <= 8192
}

// AuthorizationRequest contains only validated data. Browser consent stores this
// server-side, bound to its owner session; posted hidden fields are never trusted.
type AuthorizationRequest struct {
	ClientID     string `json:"client_id"`
	ClientName   string `json:"client_name"`
	RedirectURI  string `json:"redirect_uri"`
	Resource     string `json:"resource"`
	ResourceName string `json:"resource_name"`
	// NewResource marks a server keymaster has not seen: approving the request
	// also adds the server.
	NewResource bool     `json:"new_resource,omitempty"`
	State       string   `json:"state"`
	Challenge   string   `json:"challenge"`
	Scopes      []string `json:"scopes"`
}

type AuthorizationCode struct {
	Subject     string   `json:"subject"`
	ClientID    string   `json:"client_id"`
	RedirectURI string   `json:"redirect_uri"`
	Resource    string   `json:"resource"`
	Scopes      []string `json:"scopes"`
	Challenge   string   `json:"challenge"`
	GrantID     string   `json:"grant_id"`
	ExpiresUnix int64    `json:"expires_unix"`
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	if !getOnly(w, r) {
		return
	}
	params, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !singleValues(params) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	client, err := s.resolveClient(r.Context(), params.Get("client_id"))
	if errors.Is(err, ErrUnavailable) || errors.Is(err, ErrRateLimited) {
		tokenStateError(w, err)
		return
	}
	if err != nil || !client.allowsRedirect(params.Get("redirect_uri")) {
		oauthError(w, http.StatusBadRequest, "invalid_client")
		return
	}
	a := AuthorizationRequest{ClientID: client.ID, ClientName: client.Name, RedirectURI: params.Get("redirect_uri"), Resource: params.Get("resource"), State: params.Get("state"), Challenge: params.Get("code_challenge")}
	// No untrusted callback is used before both client and exact redirect match.
	fail := func(code string) { http.Redirect(w, r, s.authorizationRedirect(a, "error", code), http.StatusSeeOther) }
	if !boundedText(a.State, 1024) {
		fail("invalid_request")
		return
	}
	if params.Get("response_type") != "code" {
		fail("unsupported_response_type")
		return
	}
	if !validResourceURL(a.Resource) {
		fail("invalid_target")
		return
	}
	resource, err := s.resource(r.Context(), a.Resource)
	if errors.Is(err, ErrNotFound) {
		// A server keymaster has not seen yet. The consent page says so, and
		// only the owner's approval adds it.
		resource, err = newResource(a.Resource, params.Get("scope"), s.now())
		if err != nil {
			fail("invalid_scope")
			return
		}
		a.NewResource = true
	} else if err != nil {
		fail("temporarily_unavailable")
		return
	}
	if params.Get("code_challenge_method") != "S256" || !validOpaque(a.Challenge) {
		fail("invalid_request")
		return
	}
	if mode := params.Get("response_mode"); mode != "" && mode != "query" {
		fail("invalid_request")
		return
	}
	for _, forbidden := range []string{"request", "request_uri", "client_secret", "client_assertion", "client_assertion_type"} {
		if _, ok := params[forbidden]; ok {
			fail("invalid_request")
			return
		}
	}
	a.ResourceName = resource.Name
	a.Scopes, err = parseScopes(resource, params.Get("scope"))
	if err != nil {
		fail("invalid_scope")
		return
	}
	s.browser.BeginAuthorization(w, r, a)
}

// requestResource is the server an authorization request names: the
// registered one, or for a new server, the one approving the request adds.
func (s *Server) requestResource(ctx context.Context, a AuthorizationRequest) (Resource, bool, error) {
	r, err := s.resource(ctx, a.Resource)
	if errors.Is(err, ErrNotFound) && a.NewResource {
		r, err = newResource(a.Resource, strings.Join(a.Scopes, " "), s.now())
		return r, true, err
	}
	return r, false, err
}

// ApproveAuthorization may only be called by the CSRF-protected browser flow
// after a live owner session approves these precise scopes. Approving a
// request for a new server adds that server.
func (s *Server) ApproveAuthorization(ctx context.Context, a AuthorizationRequest, subject string, approvedScopes []string) (string, error) {
	resource, isNew, err := s.requestResource(ctx, a)
	if subject != s.config.OwnerSubject || err != nil || !boundedText(a.State, 1024) || !validOpaque(a.Challenge) {
		return "", errors.New("invalid owner authorization")
	}
	client, err := s.resolveClient(ctx, a.ClientID)
	if err != nil || !client.allowsRedirect(a.RedirectURI) {
		return "", errors.New("invalid authorization client")
	}
	wanted, err := canonicalScopes(resource, a.Scopes)
	if err != nil {
		return "", err
	}
	approved, err := canonicalScopes(resource, approvedScopes)
	if err != nil || !scopeSubset(approved, wanted) {
		return "", errors.New("unapproved scopes")
	}
	if isNew {
		err = s.store.AddResource(ctx, resource)
		if errors.Is(err, ErrConflict) {
			// Added by a concurrent approval: use the stored server.
			if resource, err = s.resource(ctx, a.Resource); err == nil {
				_, err = canonicalScopes(resource, approved)
			}
		}
		if err != nil {
			return "", err
		}
	}
	grantID, err := opaqueToken()
	if err != nil {
		return "", err
	}
	code, err := opaqueToken()
	if err != nil {
		return "", err
	}
	now := s.now()
	grant := Grant{ID: grantID, Subject: subject, ClientID: client.ID, ClientName: client.Name, Resource: resource.URL, Scopes: approved, CreatedUnix: now.Unix(), ExpiresUnix: now.Add(GrantTTL).Unix()}
	if err := s.store.CreateGrant(ctx, grant); err != nil {
		return "", err
	}
	record := AuthorizationCode{Subject: subject, ClientID: client.ID, RedirectURI: a.RedirectURI, Resource: resource.URL, Scopes: approved, Challenge: a.Challenge, GrantID: grantID, ExpiresUnix: now.Add(CodeTTL).Unix()}
	encoded, err := json.Marshal(record)
	if err == nil {
		err = s.store.Put(ctx, "code", code, encoded, CodeTTL)
	}
	if err != nil {
		_ = s.store.RevokeGrant(ctx, grantID)
		return "", err
	}
	return s.authorizationRedirect(a, "code", code), nil
}

func (s *Server) DenyAuthorization(a AuthorizationRequest) string {
	return s.authorizationRedirect(a, "error", "access_denied")
}

func (s *Server) authorizationRedirect(a AuthorizationRequest, kind, value string) string {
	u, err := url.Parse(a.RedirectURI)
	if err != nil || !validCallback(a.RedirectURI) {
		return s.config.Issuer + "/oauth/login"
	}
	q := u.Query()
	q.Set(kind, value)
	q.Set("iss", s.config.Issuer)
	if a.State != "" {
		q.Set("state", a.State)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		oauthError(w, http.StatusMethodNotAllowed, "invalid_request")
		return
	}
	params, ok := tokenForm(w, r)
	if !ok {
		return
	}
	for _, key := range []string{"assertion", "username", "password"} {
		if params.Has(key) {
			oauthError(w, http.StatusBadRequest, "invalid_request")
			return
		}
	}
	client, ok := s.authenticateClient(w, r, params)
	if !ok {
		return
	}
	resource, err := s.resource(r.Context(), params.Get("resource"))
	if errors.Is(err, ErrNotFound) {
		oauthError(w, http.StatusBadRequest, "invalid_target")
		return
	}
	if err != nil {
		tokenStateError(w, err)
		return
	}
	switch params.Get("grant_type") {
	case "authorization_code":
		s.exchangeCode(w, r, params, client, resource)
	case "refresh_token":
		s.exchangeRefresh(w, r, params, client, resource)
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type")
	}
}

// tokenForm reads a bounded form-encoded POST body with no query string and
// no repeated parameters, as the token and revocation endpoints require.
func tokenForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		oauthError(w, http.StatusMethodNotAllowed, "invalid_request")
		return nil, false
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Authorization")) > 1 {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return nil, false
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return nil, false
	}
	params, err := url.ParseQuery(string(body))
	if err != nil || !singleValues(params) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return nil, false
	}
	return params, true
}

// authenticateClient identifies the client of a token or revocation request.
// A public client must not present a secret, and a confidential registered
// client must present exactly one valid secret. Client assertions are not
// supported and are never silently downgraded to public-client mode.
func (s *Server) authenticateClient(w http.ResponseWriter, r *http.Request, params url.Values) (Client, bool) {
	if params.Has("client_assertion") || params.Has("client_assertion_type") {
		oauthError(w, http.StatusBadRequest, "invalid_client")
		return Client{}, false
	}
	id, secret, basic, err := basicClientCredentials(r)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="keymaster"`)
		oauthError(w, http.StatusUnauthorized, "invalid_client")
		return Client{}, false
	}
	if basic {
		if params.Has("client_secret") || (params.Has("client_id") && params.Get("client_id") != id) {
			oauthError(w, http.StatusBadRequest, "invalid_request")
			return Client{}, false
		}
	} else {
		id = params.Get("client_id")
		secret = params.Get("client_secret")
	}
	client, err := s.tokenClient(r.Context(), id)
	if errors.Is(err, ErrUnavailable) {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return Client{}, false
	}
	presented := basic || params.Has("client_secret")
	if err != nil || (client.SecretHash == "") == presented || (presented && !equalSecret(browserHash(secret), client.SecretHash)) {
		if basic {
			w.Header().Set("WWW-Authenticate", `Basic realm="keymaster"`)
			oauthError(w, http.StatusUnauthorized, "invalid_client")
		} else {
			oauthError(w, http.StatusBadRequest, "invalid_client")
		}
		return Client{}, false
	}
	return client, true
}

func (s *Server) exchangeCode(w http.ResponseWriter, r *http.Request, p url.Values, client Client, resource Resource) {
	if !validOpaque(p.Get("code")) || !validVerifier(p.Get("code_verifier")) || !client.allowsRedirect(p.Get("redirect_uri")) || p.Has("refresh_token") || p.Has("scope") {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	// A public client ID proves nothing. Validate the unpredictable code and
	// PKCE before spending a grant's quota or consuming the one-time code.
	data, err := s.store.Get(r.Context(), "code", p.Get("code"))
	if err != nil {
		tokenStateError(w, err)
		return
	}
	var code AuthorizationCode
	if strictJSON(data, &code) != nil || code.Subject != s.config.OwnerSubject || code.ClientID != client.ID || code.Resource != resource.URL || code.RedirectURI != p.Get("redirect_uri") || code.ExpiresUnix <= s.now().Unix() || !verifyPKCE(p.Get("code_verifier"), code.Challenge) {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if _, err := canonicalScopes(resource, code.Scopes); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	grant, err := s.store.GetGrant(r.Context(), code.GrantID)
	if err != nil {
		tokenStateError(w, err)
		return
	}
	if grant.ID != code.GrantID || grant.Subject != code.Subject || grant.ClientID != client.ID || grant.Resource != resource.URL || grant.ExpiresUnix <= s.now().Unix() || !scopeSubset(code.Scopes, grant.Scopes) {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if err := allowRate(r.Context(), s.store, tokenRateBucket(grant.ID), tokenGrantLimit); err != nil {
		tokenStateError(w, err)
		return
	}
	consumed, err := s.store.Consume(r.Context(), "code", p.Get("code"))
	if err != nil {
		tokenStateError(w, err)
		return
	}
	// Codes are immutable NX records. Only the identical, atomically consumed
	// record may issue tokens; a racing exchange still has exactly one winner.
	if !bytes.Equal(data, consumed) || code.ExpiresUnix <= s.now().Unix() {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	access, err := s.signAccess(grant, resource, code.Scopes)
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	refresh, err := opaqueToken()
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	family, err := opaqueToken()
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	if err := s.store.CreateRefresh(r.Context(), refresh, Refresh{FamilyID: family, GrantID: grant.ID, Subject: code.Subject, ClientID: client.ID, Resource: resource.URL, Scopes: code.Scopes, ExpiresUnix: grant.ExpiresUnix}); err != nil {
		tokenStateError(w, err)
		return
	}
	if err := s.GrantActive(r.Context(), grant.ID, client.ID, code.Subject, code.Scopes); err != nil {
		tokenStateError(w, err)
		return
	}
	s.tokenResponse(w, access, refresh, code.Scopes, grant.ExpiresUnix)
}

func (s *Server) exchangeRefresh(w http.ResponseWriter, r *http.Request, p url.Values, client Client, resource Resource) {
	if !validOpaque(p.Get("refresh_token")) || p.Has("code") || p.Has("code_verifier") || p.Has("redirect_uri") {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	var requested []string
	if p.Has("scope") {
		var err error
		requested, err = parseScopes(resource, p.Get("scope"))
		if err != nil {
			oauthError(w, http.StatusBadRequest, "invalid_scope")
			return
		}
	}
	next, err := opaqueToken()
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	ref, err := s.store.RotateRefresh(r.Context(), p.Get("refresh_token"), next, client.ID, resource.URL, s.now())
	if err != nil {
		tokenStateError(w, err)
		return
	}
	if ref.Subject != s.config.OwnerSubject || ref.ClientID != client.ID || ref.Resource != resource.URL || ref.ExpiresUnix <= s.now().Unix() {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	scopes := ref.Scopes
	if requested != nil {
		if !scopeSubset(requested, scopes) {
			// Rotation has happened atomically. Do not leave an inaccessible new
			// token alive after an attempted scope expansion; reconnect with consent.
			_ = s.store.RevokeGrant(r.Context(), ref.GrantID)
			oauthError(w, http.StatusBadRequest, "invalid_scope")
			return
		}
		scopes = requested
	}
	grant, err := s.store.GetGrant(r.Context(), ref.GrantID)
	if err != nil {
		tokenStateError(w, err)
		return
	}
	if grant.ID != ref.GrantID || grant.ClientID != ref.ClientID || grant.Subject != ref.Subject || grant.Resource != resource.URL || !scopeSubset(scopes, grant.Scopes) {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	access, err := s.signAccess(grant, resource, scopes)
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	if err := s.GrantActive(r.Context(), grant.ID, client.ID, ref.Subject, scopes); err != nil {
		tokenStateError(w, err)
		return
	}
	s.tokenResponse(w, access, next, scopes, grant.ExpiresUnix)
}

func (s *Server) tokenResponse(w http.ResponseWriter, access, refresh string, scopes []string, expires int64) {
	writeJSON(w, http.StatusOK, map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": expiresIn(s.now(), expires), "refresh_token": refresh, "scope": strings.Join(scopes, " ")})
}

func singleValues(values url.Values) bool {
	for name, value := range values {
		if name == "" || len(value) != 1 {
			return false
		}
	}
	return true
}

func getOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet {
		return true
	}
	w.Header().Set("Allow", http.MethodGet)
	oauthError(w, http.StatusMethodNotAllowed, "invalid_request")
	return false
}

func oauthError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func tokenStateError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrRateLimited) {
		w.Header().Set("Retry-After", "60")
		oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable")
		return
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrReplay) || errors.Is(err, ErrConflict) {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
